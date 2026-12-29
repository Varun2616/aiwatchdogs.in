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
use aiwatchdogs_core::numbers::parse_decimal;
use aiwatchdogs_core::safety::{sanitize_external_neutrality_text, scrub_pii};
use aiwatchdogs_verifiers::reading_verifier::{try_amount_unit_cell, try_unit_to_inr_multiplier};
use chrono::{Datelike, NaiveDate};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_reason, first_non_blank_value, record_is_secondary,
    slice_scrubbed_char_window, truncate_scrubbed_then_neutralize, validate_safe_citation_url,
};
use crate::{Context, EngineError, EngineOutput, Record};

pub const SOVEREIGN_LIES_PROJECT_SLUG: &str = "sovereign-lies";
pub const SOVEREIGN_LIES_METHODOLOGY: &str = "P8";

pub const MIN_READABLE_DOC_CHARS: usize = 40;
pub const MIN_EVIDENCE_TOKENS: usize = 2;
pub const MAX_EVIDENCE_TOKENS: usize = 10;
pub const MAX_EVIDENCE_TOKEN_CHARS: usize = 256;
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
const SCALE_WORD: &str =
    r"(?:crores?|crs?|lakhs?|lacs?|thousands?|hundreds?|billions?|bn|millions?|mn)";
static SCALE_IN_LABEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)\b{SCALE_WORD}\b")).expect("valid amount scale"));
static EXPOSURE_CURRENCY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)(?:(\b(?:rs\.?|inr|rupees?)|₹)\s*|\b)([0-9]+(?:,[0-9]+)*(?:\.[0-9]+)?)(?:[ \t]*({SCALE_WORD}(?:[ \t]+{SCALE_WORD})*))?\b"
    )).expect("valid exposure amount")
});
static OTHER_CURRENCY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:usd|eur|gbp|aud|cad|dollars?|euros?|pounds?|pkr|bdt|npr|yen)\b|[$€£¥])",
    )
    .expect("valid currency marker")
});
static EXPOSURE_RATIO_OR_COUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:%|\b(?:pct|percent|percentage|ratio|count)\b)")
        .expect("valid ratio/count marker")
});
static EXPOSURE_META_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:number|serial|year|date|since)\b").expect("valid metadata key marker")
});
static MONETARY_COL_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:inr|rs|rupees?|amount|amounts|fund|funds|funding|outlay|grant|grants|expenditure|cost|budget|arrears?)\b|₹)",
    )
    .expect("valid MONETARY_COL_KEY_RE")
});
static CURRENCY_OR_AMOUNT_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:inr|rs|rupees?|amount|amounts|fund|funds|funding|outlay|grant|grants|expenditure|cost|budget|release|releases|released|crores?|crs?|lakhs?|lacs?|thousands?)\b|₹)",
    )
    .expect("valid CURRENCY_OR_AMOUNT_CUE_RE")
});
static NON_MONETARY_UNIT_NOUN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:houses?|households?|families|beneficiar(?:y|ies)|farmers?|students?|workers?|citizens?|persons?|people|women|youth|jobs?|posts?|vacancies|schools?|villages?|connections?|taps?|cards?|accounts?|applications?|tonnes?|metric\s+tonnes?|units?|mw|gw|km|hectares?|acres?)\b",
    )
    .expect("valid NON_MONETARY_UNIT_NOUN_RE")
});
static TRAILING_NON_MONETARY_NOUN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^\s+(?:(?:permanent|eligible|rural|urban|new|total|registered|covered|additional|active|poor|bpl)\s+){0,2}(?:houses?|households?|families|beneficiar(?:y|ies)|farmers?|students?|workers?|citizens?|persons?|people|women|youth|jobs?|posts?|vacancies|schools?|villages?|connections?|taps?|cards?|accounts?|applications?|tonnes?|metric\s+tonnes?|units?|mw|gw|km|hectares?|acres?)\b",
    )
    .expect("valid TRAILING_NON_MONETARY_NOUN_RE")
});
static PDF_HEADER_CURRENCY_SCALE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)(?:\b(?:rs\.?|inr|rupees?)|₹)\s*(?:\.\s*)?(?:in\s+)?({SCALE_WORD}(?:\s+{SCALE_WORD})*)\b"
    )).expect("valid currency scale heading")
});
static STATE_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:s\.?\s*no\.?\s+|sl\.?\s*no\.?\s+)?(?:name of (?:the )?)?(?:states?|uts?)\b(?:\s*(?:[/&|]|$)|\s+(?:(?:fy\s*)?20\d\d|ut|name|amount|budget|outlay|funds?|release|allocation|expenditure|beneficiaries)\b)")
        .expect("valid state table heading")
});
static TABLE_BREAK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:page|source|notes?|footnotes?|annex(?:ure)?|table|section|chapter|appendix)\b",
    )
    .expect("valid table boundary")
});
static PAGE_NUM_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^page\s+\d+(?:\s*(?:of|/)\s*\d+)?\s*$").expect("valid PAGE_NUM_HEADER_RE")
});
static CONTINUATION_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:contd\.?|continued)\b").expect("valid CONTINUATION_HEADER_RE")
});
static TOTAL_ROW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:(?:s\.?\s*no\.?|sl\.?\s*no\.?)\s*)?(?:grand\s+total|all[\s-]+india(?:\s+total)?|total)\b")
        .expect("valid TOTAL_ROW_RE")
});
static RS_DOT_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\brs\.\s+").expect("valid RS_DOT_SPACE_RE"));
static CR_DOT_LOWER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(crs?)\.\s+([a-z])").expect("valid CR_DOT_LOWER_RE"));
static PROSE_SENTENCE_VERB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:did|was|were|has|have|had|been|not|is|are|will|shall|would|could|should)\b",
    )
    .expect("valid PROSE_SENTENCE_VERB_RE")
});
static AND_SPLIT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:,?\s+\band\b\s+|\s*&\s*)").expect("valid AND_SPLIT_RE"));
static ARREARS_DOCUMENTARY_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:arrears?|overdue|pending|dues?|unpaid|outstanding|liabilit(?:y|ies)|shortfall|unfunded|unspent|unreleased|undisbursed|unutili[sz]ed|non[\s-]?utili[sz]ation|unrecovered|(?:has|have|had)\s+not\s+been\s+(?:disbursed|released|paid)|non[\s-]?payment|non[\s-]?disbursal|backlog|default|deficit|withheld|paused|stopped|stoppage|delay(?:ed)?|incomplete|prior\s+period\s+adjustment|cut|slashed|curtailed|less\s+than)\b",
    )
    .expect("valid ARREARS_DOCUMENTARY_CUE_RE")
});
static ARREARS_CLAUSE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)[;!\n?]|\.\s+|\b(?:but|however|whereas|yet|while)\b")
        .expect("valid payment clause")
});
static NEGATED_ARREARS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?ix)
        \b(?:no|nil|zero|without|not|cleared|settled|fully\s+(?:paid|disbursed))\s+
         (?:(?:information\s+on|data\s+on|pending|outstanding|overdue|unpaid|further|any)\s+){0,3}
         (?:arrears?|dues?|backlog|liabilit(?:y|ies)|shortfall|deficit|default|pending|delays?|overdue|outstanding|unpaid|unspent|cut)\b
         (?:(?:\s+(?:are|is|were|was|remain(?:ed|s)?|stand|stood))?\s+(?:pending|outstanding|overdue|unpaid|due)\b)?
        |\b(?:(?:pending|outstanding|overdue|unpaid)\s+){0,2}
         (?:arrears?|dues?|backlog|liabilit(?:y|ies)|shortfall|deficit|default|pending|outstanding|overdue)\b
         (?:\s+(?:dues?|claims?|amount|payments?|arrears?))?
         (?:\s+(?:are|is|were|was|have\s+been|has\s+been|had\s+been|stand|stood|remained?))?
         [\s:=]+(?:nil|zero|none|cleared|settled|not\s+(?:pending|due|overdue|outstanding|available))\b
        |\b(?:pending\s+(?:verification|confirmation|validation)|(?:arrears?|dues?)\s+(?:data|information|status)\s+(?:is\s+)?(?:unknown|unavailable|not\s+available)|cut[\s-]?off)\b")
        .expect("valid negative payment status")
});
static PAID_SETTLED_ARREARS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?ix)
        \b(?:(?:pending|outstanding|overdue|unpaid)\s+){0,2}
         (?:arrears?|dues?|backlog|liabilit(?:y|ies)|shortfall|deficit|default|pending|outstanding|overdue)\b
         (?:\s+(?:dues?|claims?|amount|payments?|arrears?))?
         (?:\s+(?:are|is|were|was|have\s+been|has\s+been|had\s+been)\s+|\s*[:=]\s*)
         (?:fully\s+(?:paid|disbursed)\b|(?:paid|disbursed)\s+in\s+full\b|(?:paid|disbursed)\s*\.?\s*$)")
        .expect("valid paid/disbursed arrears status")
});
static PARTIAL_PAYMENT_QUALIFIER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:only|part|partly|partially)\b").expect("valid partial qualifier")
});
static ZERO_ARREARS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:arrears?|dues?|pending|outstanding|backlog|shortfall|deficit|unpaid)\b(?:\s+(?:grant|grants|fund|funds|scheme|pension|wage|material|amount|payments?|claims?|dues?|arrears?|liabilit(?:y|ies)|balance)){0,3}(?:\s+(?:for|in|of|to|during|under|as\s+on|as\s+of)\s+(?:[A-Za-z0-9&/-]+\s+){1,6})?(?:\s*(?:are|is|was|were|of|stood\s+at|remained?))?[\s:=]+(?:(?:rs\.?|inr|₹)\s*)?0+(?:\.0+)?\b",
    )
    .expect("valid zero balance")
});
static ZERO_UNSPENT_BALANCE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:unspent|closing|opening|unutili[sz]ed|carry[\s-]?forward)\s+(?:balance|amount|funds?|grants?)(?:\s+(?:for|in|of|to|during|under|as\s+on|as\s+of)\s+(?:[A-Za-z0-9&/-]+\s+){1,6})?(?:\s*(?:are|is|was|were|of|stood\s+at|remained?))?[\s:=]+(?:(?:rs\.?|inr|₹)\s*)?0+(?:\.0+)?\b",
    )
    .expect("valid zero unspent balance")
});
static SETTLED_OR_NEGATED_ARREARS_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:no|not|paid|resolved|cleared|settled|disbursed|recovered|waived|cancelled)\b",
    )
    .expect("valid settled/negated arrears field")
});
static DATE_META_ARREARS_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:year|date|since)\b").expect("valid date metadata arrears field")
});
static ARREARS_COL_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:arrears?|pending|dues?|unpaid|outstanding|shortfall|deficit|backlog|liabilit(?:y|ies))\b")
        .expect("valid ARREARS_COL_KEY_RE")
});
static NON_RELEASE_COL_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:unspent|balance|arrears?|pending|dues?|shortfall|deficit|backlog|remark|remarks|note|notes|error|errors|beneficiar(?:y|ies)|houses?|households?|target|count|pct|percent|percentage|ratio)\b")
        .expect("valid NON_RELEASE_COL_KEY_RE")
});
static APPROVAL_COL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:sanction(?:s|ed)?|approv(?:al|ed)|budget(?:ed)?|allocat(?:ed|ions?)|outlays?|provisions?)\b")
        .expect("valid allocation column")
});
static RELEASE_COL_PRIORITY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:release(?:d|s)?|disburs(?:ed|al|ement|ements)?|actuals?|exp(?:enditure)?|transfer(?:red|s)?|paid|remit(?:ted|tance)?)\b")
        .expect("valid RELEASE_COL_PRIORITY_RE")
});
static LAUNCH_DATE_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:launched|commenced|started|introduced|initiated|notified|approved|instituted|began|effective\s+from|w\.?e\.?f\.?)\s+(?:on\s+|from\s+)?$",
    )
    .expect("valid LAUNCH_DATE_PREFIX_RE")
});
static RANGE_VALIDITY_CONTEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:scheme|valid|validity|period|tenure|duration|phase|mission|window|operational|effective|notified|approved|sanctioned|extended|applicable|programme|program)\b",
    )
    .expect("valid RANGE_VALIDITY_CONTEXT_RE")
});
static DASH_VARIANTS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{2010}-\u{2015}\u{2212}]").expect("valid static regex"));
static QUOTE_SINGLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\u{2018}\u{2019}\u{201a}\u{201b}]").expect("valid static regex")
});
static QUOTE_DOUBLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\u{201c}\u{201d}\u{201e}\u{201f}]").expect("valid static regex")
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
        r"(?i)(?:(?:\b(?:valid|effective|approved|notified|sanctioned|operational|scheduled|extended|applicable|open|active)\s+)?\b(?:(?:up\s*to|upto|until|till|through|ending\s+on|valid\s+till|valid\s+until|valid\s+up\s*to|originally\s+(?:notified|scheduled|approved|valid)(?:\s+(?:up\s*to|upto|until|till|to))?|sunset(?:\s+(?:date|on|of))?)\b|scheduled\s+(?:to\s+end|expiry|closure|sunset|completion)\b(?:\s*(?:on\b|of\b|:))?)\s*|(?:\bfrom\s+\d{1,2}(?:st|nd|rd|th)?\s+(?:january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)\.?,?\s+\d{4}\s*(?:to|–|—|-)\s*)|(?:\bfrom\s+\d{1,2}[./-]\d{1,2}[./-]\d{4}\s*(?:to|–|—|-)\s*)|(?:\(\s*\d{1,2}(?:st|nd|rd|th)?\s+(?:january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)\.?,?\s+\d{4}\s*(?:to|–|—|-)\s*))",
    )
    .expect("valid static regex")
});

static FY_RANGE_END_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:fy\s*)?(20\d{2})\s*[-–—]\s*(?:fy\s*)?(?:(20\d{2})|(\d{2}))\b")
        .expect("valid static regex")
});

static DISCONTINUATION_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:discontinu\w*|terminat\w*|wound\s+up|wind\s+up|suspend\w*|clos(?:ed|ing|ure)|stopp(?:ed|ing)|ended|lapsed|expir(?:ed|y|ing)|abolish\w*|withdrawn|withdrew|ceas(?:ed|ing)|curtail\w*|scrapp\w*|halted|cancel(?:led|ed)|sunset)\b",
    )
    .expect("valid static regex")
});

static DISCONTINUATION_NEGATION_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:not|never|no|neither|nor|without|cannot|can\s+not|(?:has|have|had)\s+not\s+been|(?:is|are|was|were)\s+not|(?:will|shall|would|should)\s+not\s+be|refus(?:ed|es|ing)\s+to|declin(?:ed|es|ing)\s+to)\s+(?:(?:being|been|to\s+be|prematurely|yet|officially|formally|further)\s+){0,2}$",
    )
    .expect("valid discontinuation negation prefix")
});

static TRAILING_TOTAL_COL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^[\s|:/\-–—]*(?:\([^)]{0,40}\)[\s|:/\-–—]*)?\b(?:grand\s+)?total(?:\s+(?:funds?|releases?|released|disbursed|allocation|amount|expenditure|outlay|grants?|central\s+share))?(?:\s*\([^)]{0,40}\))?[\s|*†‡.:]*$",
    )
    .expect("valid trailing total column")
});

// Keep zero rates, beneficiary counts and issuance counts separate from claims
// about a financial transfer. A decimal must match the entire zero amount.
static ZERO_FUNDING_CLAIM_RE: LazyLock<Regex> = LazyLock::new(|| {
    let funding = r"(?:funds?|funding|releases?|disbursements?|grants?|outlays?|allocations?|sanctions?|transfers?|payments?|expenditure|assistance|pdrdg)";
    Regex::new(&format!(r"(?ix)
        \b(?:zero|nil)\s+(?:(?:central|state|pension|cash|net|total|actual|benefit|scholarship|scheme|wage|financial|(?-i:[A-Z]{{2,10}})|fy\s*20\d\d[-–]\d\d)\s+){{0,4}}{funding}\b
        |\b(?:funds?|funding|grants?|amount|assistance|releases?|disbursements?|outlays?|allocations?|sanctions?|transfers?|payments?|expenditure|pdrdg)(?:\s+(?:released|disbursed|sanctioned|allocated|transferred))?(?:\s+(?:was|were|is|remained|stood\s+at|fell\s+to))?(?:\s*[:=]\s*|\s+)(?:zero|nil)\b
        |\bno\s+(?:(?:central|state|further|new|scheme|scholarship|wage|financial)\s+){{0,2}}(?:funds?|grants?|payments?|assistance|amount|releases?|disbursements?|allocations?)\s+(?:(?:were|was|has\s+been|have\s+been|had\s+been)\s+)?(?:released|allocated|disbursed|sanctioned|transferred|made)\b
        |\b(?:no\s+(?:releases?|disbursements?|allocations?)\s+of\s+(?:funds?|grants?|assistance)|(?:funds?|grants?|assistance)\s+(?:(?:was|were|has\s+been|have\s+been|had\s+been)\s+)?not\s+(?:been\s+)?(?:released|disbursed|sanctioned|allocated|transferred))\b
    ")).expect("valid zero funding claim")
});
static PROSE_DID_NOT_RELEASE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bdid\s+not\s+(?:release|disburse|sanction|recommend|allocate|transfer|pay)\b")
        .expect("valid PROSE_DID_NOT_RELEASE_RE")
});
static PROSE_NOT_BEEN_RELEASED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:has|have|had|was|were)\s+not\s+(?:been\s+)?(?:released|disbursed|sanctioned|allocated|transferred|paid)\b",
    )
    .expect("valid PROSE_NOT_BEEN_RELEASED_RE")
});
static PROSE_FUNDING_WAS_NIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:funds?|grants?|amount|assistance|releases?|disbursements?|payments?|outlays?|allocations?|expenditure)\b[^.;\n]{0,60}?\b(?:was|were|is|remained|stood\s+at|fell\s+to)\s+(?:zero|nil)\b",
    )
    .expect("valid PROSE_FUNDING_WAS_NIL_RE")
});
static PROSE_SCHEME_OR_ASSISTANCE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:scheme|pension|assistance|scholarship|wages?|benefits?)\b")
        .expect("valid PROSE_SCHEME_OR_ASSISTANCE_RE")
});
static ZERO_RUPEE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:(?:\b(?:inr|rs\.?|rupees?)|₹)\s*0+(?:\.0+)?\b|\b0+(?:\.0+)?\s*(?:crs?|crores?|lakhs?|lacs?|inr|rs|rupees?)\b)")
        .expect("valid zero amount")
});
static NON_TRANSFER_ZERO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:tax\s+deductions?|deductions?|receipts?|interest\s+rates?|rate\s+revision)\b",
    )
    .expect("valid non-transfer figure")
});
static CLAIM_BREAK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:[;\n]|,\s+(?:with|while|whereas|but|reflecting)\s+|\b(?:(?:up|down)\s+from|compared\s+(?:to|with)|versus|vs\.?)\s+)")
        .expect("valid comparison boundary")
});

static FUNDING_DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:fund(?:s|ing|ed)?|release(?:s|d)?|disburs(?:al|ed|ement|ements)?|grant(?:s)?|outlay(?:s)?|allocat(?:ed|ion|ions)?|sanction(?:ed)?|transfer(?:s|red)?|budget(?:ed)?|expenditure|remit(?:ted|tance)?)\b",
    )
    .expect("valid static regex")
});

static UNDERSCORE_FY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(20\d{2})_(\d{2,4})").expect("valid fiscal year column"));
static FY_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:fy\s*)?(20\d{2})\s*[-–—]\s*(\d{2,4})\b").expect("valid static regex")
});
static PROSE_FY_RANGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:fy\s*)?20\d{2}\s*[-–—]\s*\d{2,4}\s+(?:to|through|till|until|and)\s+(?:fy\s*)?20\d{2}\s*[-–—]\s*\d{2,4}\b",
    )
    .expect("valid PROSE_FY_RANGE_RE")
});

static NUM_OR_NIL_CELL_INNER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:nil|zero|n/?a|-?(?:\d{1,3}(?:,\d{2,3})*(?:\.\d+)?|\d+(?:\.\d+)?)|-|—|–)")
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

static COUNT_HEADING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:beneficiar\w*|applicants?|enrol\w*|persons?|families|households?|students?|farmers?|villages?|schools?|centres?|centers?|patients?|physical|number\s+of|units?|coverage|count)\b|\bno\.\s*of\b")
        .expect("valid count heading")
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

fn is_valid_evidence_token(tok: &str) -> bool {
    let ntok = norm_search(tok);
    ntok.chars().count() >= 3 && ntok.chars().filter(|c| c.is_alphanumeric()).count() >= 2
}

fn neutral_text(text: &str) -> String {
    sanitize_external_neutrality_text(&scrub_pii(text))
}

fn safe_https_url(val: Option<&Value>) -> String {
    validate_safe_citation_url(&val_to_str(val)).unwrap_or_default()
}

fn is_non_blank_val(val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        _ => true,
    }
}

fn first_non_blank_val<'a>(map: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter()
        .find_map(|k| map.get(*k).filter(|v| is_non_blank_val(v)))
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
    let processed = match max_len {
        Some(ml) => truncate_scrubbed_then_neutralize(&compact, ml, true),
        None => neutral_text(&compact),
    };
    MULTI_SPACE_RE
        .replace_all(&processed, " ")
        .trim()
        .to_string()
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
            NaiveDate::parse_from_str(iso_m.as_str(), "%Y-%m-%d")
                .ok()
                .and_then(|d| safe_date(d.year(), d.month(), d.day()))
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

fn date_corroborated_exact_in_text(dt: NaiveDate, text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    extract_dates_with_spans(text)
        .into_iter()
        .any(|(parsed, _, _)| parsed == dt)
}

fn date_corroborated_in_text(dt: NaiveDate, text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    let full_dates = extract_dates_with_spans(text);
    for &(parsed, _, _) in &full_dates {
        if parsed == dt {
            return true;
        }
    }
    for caps in MONTH_YEAR_RE.captures_iter(text) {
        let Some(full_m) = caps.get(0) else {
            continue;
        };
        // Skip month-year substring inside a full day-month-year date (e.g. "15 March 2025" must not corroborate "2025-03-31").
        if full_dates
            .iter()
            .any(|&(_, ds, de)| full_m.start() < de && full_m.end() > ds)
        {
            continue;
        }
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
    archive_member: Option<String>,
    doc_role: String,
    locator: String,
    page: Option<u32>,
    is_page_text: bool,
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
    promise_dt: Option<NaiveDate>,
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

    let explicit_raw = first_non_blank_val(
        spec,
        &[
            "announced_end_date",
            "scheduled_end_date",
            "promised_end_date",
        ],
    );
    if let Some(er) = explicit_raw {
        let Some(explicit_dt) = parse_iso_date(Some(er)) else {
            return (None, "invalid_explicit_announced_end_date");
        };
        if promise_dt.is_some_and(|p| explicit_dt <= p) {
            return (None, "announced_end_date_not_after_promise_date");
        }
        if date_corroborated_in_text(explicit_dt, &promise_text)
            || date_corroborated_in_text(explicit_dt, &all_text)
        {
            return (Some(explicit_dt), "spec_corroborated");
        }
        return (None, "announced_end_date_not_in_document");
    }

    for corpus in [&promise_text, &all_text] {
        if corpus.is_empty() {
            continue;
        }
        // Priority 1: Dates directly anchored to explicit sunset / validity-end cues.
        let mut cue_candidates: Vec<NaiveDate> = Vec::new();
        for cue in ANNOUNCED_END_CUE_RE.find_iter(corpus) {
            let mut end_idx = (cue.end() + 60).min(corpus.len());
            while end_idx > cue.end() && !corpus.is_char_boundary(end_idx) {
                end_idx -= 1;
            }
            let window = &corpus[cue.end()..end_idx];
            for (dt, start, _) in extract_dates_with_spans(window) {
                if start <= 24 && promise_dt.is_none_or(|p| dt > p) {
                    cue_candidates.push(dt);
                    break;
                }
            }
        }
        if let Some(&chosen) = cue_candidates.first() {
            return (Some(chosen), "document_extracted");
        }

        // Priority 2: Date ranges ("d1 to d2") anchored in a scheme/validity clause.
        let mut range_candidates: Vec<NaiveDate> = Vec::new();
        let dates_in_corpus = extract_dates_with_spans(corpus);
        for pair in dates_in_corpus.windows(2) {
            let (d1, s1, e1) = pair[0];
            let (d2, s2, e2) = pair[1];
            if s2 >= e1 && d2 > d1 && promise_dt.is_none_or(|p| d2 > p) {
                let between = corpus[e1..s2].trim().to_lowercase();
                if matches!(
                    between.as_str(),
                    "to" | "-" | "–" | "—" | "until" | "till" | "up to" | "upto" | "through"
                ) {
                    let mut ctx_s = s1.saturating_sub(100);
                    while ctx_s < s1 && !corpus.is_char_boundary(ctx_s) {
                        ctx_s += 1;
                    }
                    let mut ctx_e = (e2 + 60).min(corpus.len());
                    while ctx_e > e2 && !corpus.is_char_boundary(ctx_e) {
                        ctx_e -= 1;
                    }
                    if RANGE_VALIDITY_CONTEXT_RE.is_match(&corpus[ctx_s..ctx_e]) {
                        range_candidates.push(d2);
                    }
                }
            }
        }
        if let Some(&chosen) = range_candidates.first() {
            return (Some(chosen), "document_extracted");
        }
    }

    let mut fy_candidates: Vec<NaiveDate> = Vec::new();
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
                if promise_dt.is_none_or(|p| dt > p) {
                    fy_candidates.push(dt);
                }
            }
        }
    }
    if let Some(&chosen) = fy_candidates.first() {
        return (Some(chosen), "document_span_extracted");
    }
    (None, "missing_announced_end_date")
}

fn is_launch_date_span(text: &str, ds: usize) -> bool {
    let mut start = ds.saturating_sub(48);
    while start < ds && !text.is_char_boundary(start) {
        start += 1;
    }
    LAUNCH_DATE_PREFIX_RE.is_match(text[start..ds].trim_end())
}

fn affirmative_discontinuation_cue_spans(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for m in DISCONTINUATION_CUE_RE.find_iter(text) {
        let mut ctx_s = m.start().saturating_sub(80);
        while ctx_s < m.start() && !text.is_char_boundary(ctx_s) {
            ctx_s += 1;
        }
        let raw_before = &text[ctx_s..m.start()];
        let local_before = raw_before
            .rsplit(['\n', ';', '!'])
            .next()
            .unwrap_or(raw_before);
        let local_before = local_before.rsplit(". ").next().unwrap_or(local_before);
        if DISCONTINUATION_NEGATION_PREFIX_RE.is_match(local_before) {
            continue;
        }
        out.push((m.start(), m.end()));
    }
    out
}

fn extract_actual_end_date(
    spec: &Map<String, Value>,
    walkback_segments: &[TextSegment],
    promise_dt: Option<NaiveDate>,
) -> (Option<NaiveDate>, &'static str) {
    let walkback_text = walkback_segments
        .iter()
        .map(|s| s.raw_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let cue_spans = affirmative_discontinuation_cue_spans(&walkback_text);
    if walkback_text.is_empty() || cue_spans.is_empty() {
        return (None, "missing_discontinuation_evidence");
    }

    let explicit_raw = first_non_blank_val(spec, &["actual_end_date", "discontinuation_date"]);
    if let Some(er) = explicit_raw {
        let Some(explicit_dt) = parse_iso_date(Some(er)) else {
            return (None, "invalid_explicit_actual_end_date");
        };
        if promise_dt.is_some_and(|p| explicit_dt <= p) {
            return (None, "actual_end_date_not_after_promise_date");
        }
        if date_corroborated_in_text(explicit_dt, &walkback_text) {
            return (Some(explicit_dt), "spec_corroborated");
        }
        return (None, "actual_end_date_not_in_document");
    }

    // Collect (dt, appears_after_cue, distance_to_cue) excluding launch dates.
    let mut scored_dates: Vec<(NaiveDate, bool, usize)> = Vec::new();
    for (dt, ds, de) in extract_dates_with_spans(&walkback_text) {
        if promise_dt.is_some_and(|p| dt <= p) {
            continue;
        }
        if is_launch_date_span(&walkback_text, ds) {
            continue;
        }
        let mut best_after: Option<usize> = None;
        let mut best_before: Option<usize> = None;
        for &(cs, ce) in &cue_spans {
            if ds >= ce && ds - ce <= 140 {
                let between = &walkback_text[ce..ds];
                if !between.contains('\n') && !between.contains(". ") {
                    best_after = Some(best_after.map_or(ds - ce, |b| b.min(ds - ce)));
                }
            } else if cs >= de && cs - de <= 140 {
                let between = &walkback_text[de..cs];
                if !between.contains('\n') && !between.contains(". ") {
                    best_before = Some(best_before.map_or(cs - de, |b| b.min(cs - de)));
                }
            }
        }
        if let Some(dist) = best_after {
            scored_dates.push((dt, true, dist));
        } else if let Some(dist) = best_before {
            scored_dates.push((dt, false, dist));
        }
    }
    if !scored_dates.is_empty() {
        // When explicit date(s) appear immediately AFTER a discontinuation cue (e.g.
        // "discontinued on 31 March 2026"), prefer those over earlier circular/header dates
        // appearing BEFORE the cue (e.g. "Circular dated 28 March 2026").
        let has_after_cue = scored_dates.iter().any(|&(_, after, _)| after);
        let mut pool: Vec<(NaiveDate, bool, usize)> = if has_after_cue {
            scored_dates
                .into_iter()
                .filter(|&(_, after, _)| after)
                .collect()
        } else {
            scored_dates
        };
        let min_dist = pool
            .iter()
            .map(|&(_, _, dist)| dist)
            .min()
            .unwrap_or(usize::MAX);
        if let Some(wb_dt) = parse_iso_date(spec.get("walkback_date")) {
            if pool
                .iter()
                .any(|&(d, _, dist)| d == wb_dt && dist == min_dist)
            {
                return (Some(wb_dt), "document_extracted_matching_walkback");
            }
        }
        // Prefer closest distance to the discontinuation cue, then latest date.
        pool.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| b.0.cmp(&a.0))
        });
        return (Some(pool[0].0), "document_extracted");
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
    let t = tok.trim();
    // A dash keeps its column position but provides no measured value.
    t.eq_ignore_ascii_case("nil")
        || t.eq_ignore_ascii_case("zero")
        || parse_decimal(t).is_some_and(|v| v == 0.0) && !t.contains(['e', 'E'])
}

fn is_numeric_cell_token(tok: &str) -> bool {
    let t = tok.trim().to_lowercase();
    matches!(t.as_str(), "nil" | "zero" | "-" | "—" | "–" | "n/a" | "na")
        || parse_decimal(&t).is_some()
}

fn extract_num_or_nil_cells(text: &str) -> Vec<String> {
    // Prefer contiguous trailing numeric/nil cell runs so prose hyphens (e.g.
    // "Sikkim - Special Category  12.50  18.40  25.00") never shift FY columns!
    // Rust's `Iterator::max_by_key` returns the *last* (rightmost) maximum on ties.
    let ws_tokens: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || c == '|')
        .filter(|t| !t.is_empty())
        .collect();
    if !ws_tokens.is_empty() {
        let mut runs: Vec<Vec<String>> = Vec::new();
        let mut cur: Vec<String> = Vec::new();
        for tok in ws_tokens {
            let cleaned = tok
                .trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '*' | '†' | ','))
                .trim_start_matches('₹');
            let unit_cleaned = cleaned.trim_end_matches('.');
            if !cleaned.is_empty() && is_numeric_cell_token(cleaned) {
                cur.push(cleaned.to_string());
            } else if !cur.is_empty()
                && matches!(
                    unit_cleaned.to_ascii_lowercase().as_str(),
                    "cr" | "crs"
                        | "crore"
                        | "crores"
                        | "lakh"
                        | "lakhs"
                        | "lac"
                        | "lacs"
                        | "rs"
                        | "inr"
                )
            {
                continue;
            } else if !cur.is_empty() {
                runs.push(std::mem::take(&mut cur));
            }
        }
        if !cur.is_empty() {
            runs.push(cur);
        }
        if let Some(best) = runs
            .into_iter()
            .max_by_key(|run| run.len())
            .filter(|run| !run.is_empty())
        {
            return best;
        }
    }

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

fn monetary_metric_unit_multiplier(unit: &str) -> Option<f64> {
    let norm = unit.replace(['_', '/', '-'], " ").replace('₹', " inr ");
    if OTHER_CURRENCY_RE.is_match(&norm)
        || NON_MONETARY_UNIT_NOUN_RE.is_match(&norm) && !MONETARY_COL_KEY_RE.is_match(&norm)
    {
        return None;
    }
    try_unit_to_inr_multiplier(&norm)
}

/// In text, require a currency marker or an Indian monetary scale. Check
/// the entire amount, including compound scales such as lakh crore.
fn inline_exposure_inner(
    text: &str,
    require_explicit_scale: bool,
    matches_val: impl Fn(f64) -> bool,
) -> bool {
    EXPOSURE_CURRENCY_RE.captures_iter(text).any(|caps| {
        let Some(full) = caps.get(0) else {
            return false;
        };
        let prefix = &text[..full.start()];
        let suffix = &text[full.end()..];
        let before = prefix.trim_end();
        if prefix.ends_with(['-', '−'])
            || prefix.ends_with(['.', ','])
                && prefix
                    .trim_end_matches(['.', ','])
                    .ends_with(|c: char| c.is_ascii_digit())
            || suffix.starts_with(['.', ','])
                && suffix
                    .trim_start_matches(['.', ','])
                    .starts_with(|c: char| c.is_ascii_digit())
            || suffix.trim_start().starts_with('%')
        {
            return false;
        }
        if require_explicit_scale && caps.get(3).is_none() {
            return false;
        }
        if caps.get(1).is_none() && caps.get(3).is_none() {
            return false;
        }
        let Some(base) = parse_decimal(&caps[2]) else {
            return false;
        };
        let mult = if let Some(unit) = caps.get(3) {
            let Some(mult) = try_amount_unit_cell(unit.as_str()) else {
                return false;
            };
            mult
        } else {
            1.0
        };
        if caps.get(1).is_none()
            && (!matches!(mult, 1e5 | 1e7 | 1e10 | 1e12)
                || TRAILING_NON_MONETARY_NOUN_RE.is_match(suffix)
                || suffix
                    .split_whitespace()
                    .next()
                    .is_some_and(|s| OTHER_CURRENCY_RE.is_match(s))
                || before
                    .split_whitespace()
                    .next_back()
                    .is_some_and(|s| OTHER_CURRENCY_RE.is_match(s)))
        {
            return false;
        }
        matches_val(base * mult)
    })
}

fn inline_exposure(text: &str, matches_val: impl Fn(f64) -> bool) -> bool {
    inline_exposure_inner(text, false, matches_val)
}

/// A scaled column is one amount. Never retry the same cell as unscaled
/// rupees. An explicit unit inside the cell takes precedence.
fn exposure_cell_value(value: &Value, multiplier: f64) -> Option<f64> {
    if let Some(num) = value.as_f64() {
        return Some(num * multiplier);
    }
    let raw = value.as_str()?.trim();
    let mut scalar = strip_currency_prefix(raw);
    loop {
        let before = scalar;
        scalar = scalar
            .trim_end()
            .trim_end_matches(['*', '†', '‡'])
            .trim_end()
            .trim_end_matches("/-")
            .trim_end();
        if let Some(cut) = scalar.len().checked_sub(4) {
            if scalar.as_bytes()[cut..].eq_ignore_ascii_case(b"only")
                && cut > 0
                && !scalar[..cut].ends_with(|c: char| c.is_ascii_alphabetic())
            {
                scalar = scalar[..cut].trim_end();
            }
        }
        if scalar == before {
            break;
        }
    }
    let split = scalar
        .find(|c: char| c.is_alphabetic())
        .unwrap_or(scalar.len());
    let (num, unit) = scalar.split_at(split);
    let mult = if unit.is_empty() {
        multiplier
    } else {
        try_amount_unit_cell(unit)?
    };
    Some(parse_decimal(num)? * mult)
}

fn strip_currency_prefix(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        let before = s;
        if let Some(rest) = s.strip_prefix('₹') {
            s = rest.trim_start();
            continue;
        }
        let lower = s.to_ascii_lowercase();
        for pfx in ["rs.", "rs", "inr", "rupees", "rupee"] {
            if lower.starts_with(pfx) {
                let after = &s[pfx.len()..];
                if after.is_empty() || after.starts_with(|c: char| !c.is_ascii_alphabetic()) {
                    s = after.trim_start_matches(['.', ':', ' ', '\t']);
                    break;
                }
            }
        }
        if s == before {
            break;
        }
    }
    s
}

fn strip_currency_and_unit_for_amount(raw: &str) -> String {
    let mut s = strip_currency_prefix(raw).trim().to_string();
    for _ in 0..8 {
        let before = s.clone();
        s = strip_currency_prefix(&s).trim().to_string();
        if let Some(stripped) = s.strip_suffix("/-") {
            s = stripped.trim_end().to_string();
        }
        let lower = s.to_ascii_lowercase();
        for sfx in [
            "crores",
            "crore",
            "crs.",
            "crs",
            "cr.",
            "cr",
            "lakhs",
            "lakh",
            "lacs",
            "lac",
            "thousands",
            "thousand",
            "millions",
            "million",
            "mn.",
            "mn",
            "billions",
            "billion",
            "bn.",
            "bn",
            "only",
        ] {
            if lower.ends_with(sfx) {
                let cut = s.len() - sfx.len();
                if cut > 0 && !s[..cut].ends_with(|c: char| c.is_ascii_alphabetic()) {
                    s = s[..cut].trim_end().to_string();
                    break;
                }
            }
        }
        if s == before {
            break;
        }
    }
    s
}

fn is_monetary_exposure_col(k_spaced: &str, col_mult: Option<f64>) -> bool {
    if NON_MONETARY_UNIT_NOUN_RE.is_match(k_spaced) && !MONETARY_COL_KEY_RE.is_match(k_spaced) {
        return false;
    }
    col_mult.is_some()
        || MONETARY_COL_KEY_RE.is_match(k_spaced)
        || FUNDING_DOMAIN_RE.is_match(k_spaced)
        || RELEASE_COL_PRIORITY_RE.is_match(k_spaced)
        || ARREARS_COL_KEY_RE.is_match(k_spaced)
}

fn is_funding_or_bare_fy_col(k_spaced: &str) -> bool {
    if NON_RELEASE_COL_KEY_RE.is_match(k_spaced) {
        return false;
    }
    if RELEASE_COL_PRIORITY_RE.is_match(k_spaced)
        || FUNDING_DOMAIN_RE.is_match(k_spaced)
        || MONETARY_COL_KEY_RE.is_match(k_spaced)
    {
        return true;
    }
    if extract_fy_labels(k_spaced).is_empty() {
        return false;
    }
    let without_fys = FY_TOKEN_RE.replace_all(k_spaced, " ");
    without_fys
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .all(|tok| {
            matches!(
                tok.to_ascii_lowercase().as_str(),
                "fy" | "rs"
                    | "inr"
                    | "rupee"
                    | "rupees"
                    | "crore"
                    | "crores"
                    | "cr"
                    | "crs"
                    | "lakh"
                    | "lakhs"
                    | "lac"
                    | "lacs"
                    | "in"
            )
        })
}

const INDIAN_STATE_UT_ALIASES: &[(&str, &[&str])] = &[
    (
        "andaman and nicobar islands",
        &[
            "andaman and nicobar islands",
            "andaman & nicobar islands",
            "andaman nicobar islands",
            "andaman and nicobar",
            "andaman & nicobar",
            "andaman nicobar",
            "a. & n. islands",
            "a & n islands",
            "a&n islands",
            "a and n islands",
            "a.n. islands",
            "a n islands",
        ],
    ),
    ("andhra pradesh", &["andhra pradesh"]),
    ("arunachal pradesh", &["arunachal pradesh"]),
    ("assam", &["assam"]),
    ("bihar", &["bihar"]),
    ("chandigarh", &["chandigarh"]),
    ("chhattisgarh", &["chhattisgarh", "chattisgarh"]),
    (
        "dadra and nagar haveli and daman and diu",
        &[
            "the dadra and nagar haveli and daman and diu",
            "dadra and nagar haveli and daman and diu",
            "dadra & nagar haveli and daman & diu",
            "dadra & nagar haveli & daman & diu",
            "dadra & nagar haveli, daman & diu",
            "dadra and nagar haveli, daman and diu",
            "daman and diu and dadra and nagar haveli",
            "daman & diu and dadra & nagar haveli",
            "dadra nagar haveli and daman diu",
            "dadra nagar haveli daman diu",
            "d & n haveli and d & d",
            "d&n haveli and d&d",
            "d n haveli and d d",
            "dadra and nagar haveli",
            "dadra & nagar haveli",
            "dadra nagar haveli",
            "daman and diu",
            "daman & diu",
            "daman diu",
            "dnh and dd",
            "dnh & dd",
            "dnh&dd",
            "dnh dd",
            "dnhdd",
        ],
    ),
    (
        "delhi",
        &[
            "national capital territory of delhi",
            "nct of delhi",
            "nct delhi",
            "delhi",
        ],
    ),
    ("goa", &["goa"]),
    ("gujarat", &["gujarat"]),
    ("haryana", &["haryana"]),
    ("himachal pradesh", &["himachal pradesh"]),
    (
        "jammu and kashmir",
        &[
            "jammu and kashmir",
            "jammu & kashmir",
            "jammu kashmir",
            "j and k",
            "j. & k.",
            "j & k",
            "j&k",
            "j.k.",
            "j k",
        ],
    ),
    ("jharkhand", &["jharkhand"]),
    ("karnataka", &["karnataka"]),
    ("kerala", &["kerala"]),
    ("ladakh", &["ladakh"]),
    ("lakshadweep", &["lakshadweep"]),
    ("madhya pradesh", &["madhya pradesh"]),
    ("maharashtra", &["maharashtra"]),
    ("manipur", &["manipur"]),
    ("meghalaya", &["meghalaya"]),
    ("mizoram", &["mizoram"]),
    ("nagaland", &["nagaland"]),
    ("odisha", &["odisha", "orissa"]),
    ("puducherry", &["puducherry", "pondicherry"]),
    ("punjab", &["punjab"]),
    ("rajasthan", &["rajasthan"]),
    ("sikkim", &["sikkim"]),
    ("tamil nadu", &["tamil nadu", "tamilnadu"]),
    ("telangana", &["telangana"]),
    ("tripura", &["tripura"]),
    ("uttar pradesh", &["uttar pradesh"]),
    ("uttarakhand", &["uttarakhand", "uttaranchal"]),
    ("west bengal", &["west bengal"]),
];

fn fold_state_punct(norm: &str) -> String {
    let spaced = norm.replace(['&', '/', '.', ',', '-'], " ");
    MULTI_SPACE_RE.replace_all(&spaced, " ").trim().to_string()
}

fn canonical_indian_state(norm_state: &str) -> Option<&'static str> {
    let trimmed = norm_state.trim();
    if trimmed.is_empty() {
        return None;
    }
    let folded = fold_state_punct(trimmed);
    for &(canon, aliases) in INDIAN_STATE_UT_ALIASES {
        if trimmed == canon || folded == canon {
            return Some(canon);
        }
        if aliases
            .iter()
            .any(|&a| trimmed == a || folded == fold_state_punct(a))
        {
            return Some(canon);
        }
    }
    None
}

fn state_aliases(norm_state: &str) -> &'static [&'static str] {
    if let Some(canon) = canonical_indian_state(norm_state) {
        for &(c, aliases) in INDIAN_STATE_UT_ALIASES {
            if c == canon {
                return aliases;
            }
        }
    }
    &[]
}

fn state_matches_exact(val_norm: &str, target_norm: &str) -> bool {
    if val_norm == target_norm {
        return true;
    }
    match (
        canonical_indian_state(val_norm),
        canonical_indian_state(target_norm),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn mask_new_delhi_preserving_len(norm_text: &str) -> std::borrow::Cow<'_, str> {
    if !norm_text.contains("new delhi") {
        return std::borrow::Cow::Borrowed(norm_text);
    }
    let mut masked = norm_text.to_string();
    let mut search_from = 0usize;
    while let Some(rel) = masked[search_from..].find("new delhi") {
        let start = search_from + rel;
        let end = start + "new delhi".len();
        let left_ok = masked[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let right_ok = masked[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if left_ok && right_ok {
            // Both "new delhi" and 9 spaces are 9 ASCII bytes, keeping every byte offset identical.
            masked.replace_range(start..end, "         ");
        }
        search_from = end;
    }
    std::borrow::Cow::Owned(masked)
}

fn find_state_in_norm(norm_state: &str, norm_text: &str) -> Option<(usize, usize)> {
    if norm_state.is_empty() || norm_text.is_empty() {
        return None;
    }
    let aliases = state_aliases(norm_state);
    if !aliases.is_empty() {
        for &alias in aliases {
            let haystack = if alias == "delhi" {
                mask_new_delhi_preserving_len(norm_text)
            } else {
                std::borrow::Cow::Borrowed(norm_text)
            };
            if let Some(span) = find_token_in_norm(alias, haystack.as_ref()) {
                return Some(span);
            }
        }
        return None;
    }
    let haystack = if norm_state == "delhi" {
        mask_new_delhi_preserving_len(norm_text)
    } else {
        std::borrow::Cow::Borrowed(norm_text)
    };
    find_token_in_norm(norm_state, haystack.as_ref())
}

fn mentions_other_indian_state(norm_text: &str, target_norm_state: &str) -> bool {
    if norm_text.is_empty() {
        return false;
    }
    let target_canon = canonical_indian_state(target_norm_state);
    // Avoid treating Union ministry headquarters address "New Delhi" as the UT of Delhi.
    let cleaned = if target_canon == Some("delhi") {
        std::borrow::Cow::Borrowed(norm_text)
    } else {
        std::borrow::Cow::Owned(norm_text.replace("new delhi", " "))
    };
    let haystack = cleaned.as_ref();
    for &(canon, aliases) in INDIAN_STATE_UT_ALIASES {
        if target_canon == Some(canon) || canon == target_norm_state {
            continue;
        }
        for &alias in aliases {
            // Skip tiny 2-letter abbreviations when scanning for *other* states to avoid noise.
            if matches!(alias, "j k" | "j.k.") {
                continue;
            }
            if find_token_in_norm(alias, haystack).is_some() {
                return true;
            }
        }
    }
    false
}

fn is_state_column_key(key: &str) -> bool {
    let spaced = key.replace(['_', '/', '-'], " ");
    let label = MULTI_SPACE_RE
        .replace_all(&spaced, " ")
        .trim()
        .to_ascii_lowercase();
    matches!(
        label.as_str(),
        "state"
            | "states"
            | "state name"
            | "state ut"
            | "states uts"
            | "state uts"
            | "states ut"
            | "state or ut"
            | "state ut name"
            | "name of state"
            | "name of the state"
            | "name of state ut"
            | "name of the state ut"
            | "name of states uts"
            | "name of the states uts"
            | "state union territory"
    )
}

fn row_names_other_indian_state(row: &Record, norm_state: &str) -> bool {
    if norm_state.is_empty() {
        return false;
    }
    for (key, val) in row {
        if is_state_column_key(key) {
            return val
                .as_str()
                .is_some_and(|v| !state_matches_exact(&norm_search(v), norm_state));
        }
    }
    let flat = norm_search(&flatten_record_text(row, 0));
    mentions_other_indian_state(&flat, norm_state)
        && find_state_in_norm(norm_state, &flat).is_none()
}

fn row_matches_state(row: &Record, norm_state: &str, dataset_has_other_state: bool) -> bool {
    if norm_state.is_empty() {
        return true;
    }
    let mut identified = false;
    for (key, val) in row {
        if is_state_column_key(key) {
            identified = true;
            if val
                .as_str()
                .is_none_or(|v| !state_matches_exact(&norm_search(v), norm_state))
            {
                return false;
            }
        }
    }
    if identified {
        return true;
    }
    let flat = norm_search(&flatten_record_text(row, 0));
    if find_state_in_norm(norm_state, &flat).is_some() {
        return true;
    }
    if mentions_other_indian_state(&flat, norm_state) {
        return false;
    }
    !dataset_has_other_state
}

fn is_trailing_table_status_word(token: &str) -> bool {
    matches!(
        token.to_ascii_lowercase().as_str(),
        "pending"
            | "released"
            | "unpaid"
            | "overdue"
            | "provisional"
            | "revised"
            | "estimated"
            | "approved"
            | "sanctioned"
            | "actual"
            | "actuals"
            | "be"
            | "re"
            | "yes"
            | "no"
    )
}

/// A page can contain several tables, footnotes and unrelated counts.
/// Apply an unambiguous heading only to trailing value cells in labelled
/// rows of the following table, never to its serial numbers or fiscal years.
fn page_has_exposure(text: &str, state: &str, matches_val: impl Fn(f64) -> bool + Copy) -> bool {
    let mut scale = None;
    let mut state_table = false;
    for raw in text.lines() {
        let line = raw.trim().trim_matches('|').trim();
        if line.is_empty() || TABLE_BREAK_RE.is_match(line) {
            scale = None;
            state_table = false;
        }
        let mut headers = PDF_HEADER_CURRENCY_SCALE_RE.captures_iter(line);
        let heading = headers.next();
        let state_header = STATE_HEADER_RE.is_match(line);
        let line_norm = norm_search(line);
        let inline_state_ok = state.is_empty()
            || if state_table {
                find_state_in_norm(state, &line_norm).is_some()
            } else {
                find_state_in_norm(state, &line_norm).is_some()
                    || !mentions_other_indian_state(&line_norm, state)
            };
        if let Some(header) = heading {
            if inline_state_ok && inline_exposure(line, matches_val) {
                return true;
            }
            state_table |= state_header;
            scale = if headers.next().is_none() && !OTHER_CURRENCY_RE.is_match(line) {
                try_amount_unit_cell(&header[1])
            } else {
                None
            };
            continue;
        }
        if state_header {
            state_table = true;
            if (NON_MONETARY_UNIT_NOUN_RE.is_match(line)
                || EXPOSURE_RATIO_OR_COUNT_RE.is_match(line))
                && !MONETARY_COL_KEY_RE.is_match(line)
                && !FUNDING_DOMAIN_RE.is_match(line)
                && !RELEASE_COL_PRIORITY_RE.is_match(line)
            {
                scale = None;
            }
            continue;
        }
        if inline_state_ok && inline_exposure(line, matches_val) {
            return true;
        }
        let Some(mult) = scale else { continue };
        if OTHER_CURRENCY_RE.is_match(line) {
            scale = None;
            continue;
        }
        let has_any_digits = line.chars().any(|c| c.is_ascii_digit());
        if !has_any_digits
            && (NON_MONETARY_UNIT_NOUN_RE.is_match(line)
                || EXPOSURE_RATIO_OR_COUNT_RE.is_match(line))
            && !MONETARY_COL_KEY_RE.is_match(line)
            && !FUNDING_DOMAIN_RE.is_match(line)
            && !RELEASE_COL_PRIORITY_RE.is_match(line)
        {
            // Standalone section heading (e.g., "Beneficiaries") ends the monetary table.
            scale = None;
            continue;
        }
        if line.contains('%') || EXPOSURE_RATIO_OR_COUNT_RE.is_match(line) {
            // Skip percentage/ratio/count rows without clearing `scale` for subsequent rows.
            continue;
        }
        if SCALE_IN_LABEL_RE.is_match(line) {
            continue;
        }
        let fields = line.replace('|', " ");
        let mut label = fields.trim_end();
        let mut matched = false;
        let mut saw_number = false;
        for word in fields.split_whitespace().rev() {
            let stripped = word.trim_end_matches(['*', '†', '‡', '¹', '²', '³']);
            if stripped.is_empty() {
                label = label.strip_suffix(word).unwrap_or(label).trim_end();
                continue;
            }
            if let Some(inner) = stripped.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
                if let Some(base) = parse_decimal(inner) {
                    let year = !inner.contains(['.', ',']) && (1900.0..=2099.0).contains(&base);
                    let is_footnote_idx = !inner.contains(['.', ',']) && base <= 20.0;
                    if !year && !is_footnote_idx && base >= 0.0 {
                        matched |= matches_val(base * mult);
                        saw_number = true;
                    }
                    label = label.strip_suffix(word).unwrap_or(label).trim_end();
                    continue;
                }
                if !saw_number
                    && !inner.is_empty()
                    && inner.chars().all(|c| c.is_ascii_alphabetic() || c == '.')
                {
                    label = label.strip_suffix(word).unwrap_or(label).trim_end();
                    continue;
                }
                break;
            }
            if let Some(base) = parse_decimal(stripped) {
                let year = !stripped.contains(['.', ',']) && (1900.0..=2099.0).contains(&base);
                matched |= !year && matches_val(base * mult);
                saw_number = true;
            } else if is_numeric_cell_token(stripped) {
                saw_number = true;
            } else if !saw_number && is_trailing_table_status_word(stripped) {
                // Skip trailing status cells (e.g., "Pending", "Provisional") without aborting.
            } else {
                break;
            }
            label = label.strip_suffix(word).unwrap_or(label).trim_end();
        }
        if label.is_empty() || !label.contains(char::is_alphabetic) {
            continue;
        }
        let label_has_monetary = MONETARY_COL_KEY_RE.is_match(label)
            || RELEASE_COL_PRIORITY_RE.is_match(label)
            || FUNDING_DOMAIN_RE.is_match(label)
            || ARREARS_COL_KEY_RE.is_match(label);
        if NON_MONETARY_UNIT_NOUN_RE.is_match(label) && !label_has_monetary {
            continue;
        }
        let normalized = norm_search(label);
        if !state.is_empty() {
            if mentions_other_indian_state(&normalized, state)
                && find_state_in_norm(state, &normalized).is_none()
            {
                state_table = true;
                continue;
            }
            if state_table && find_state_in_norm(state, &normalized).is_none() {
                continue;
            }
        }
        if matched
            && (state_table
                || !state.is_empty()
                || label_has_monetary
                || matches!(normalized.as_str(), "total" | "grand total"))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
fn verify_exposure_inr_in_sources(
    exposure_inr: f64,
    segments: &[TextSegment],
    records: &[Record],
    metric_unit: &str,
) -> bool {
    verify_state_exposure(exposure_inr, segments, records, metric_unit, None)
}

fn verify_state_exposure(
    exposure_inr: f64,
    segments: &[TextSegment],
    records: &[Record],
    metric_unit: &str,
    state: Option<&str>,
) -> bool {
    if !exposure_inr.is_finite() || exposure_inr < 0.0 {
        return false;
    }
    let matches_val =
        |v: f64| v.is_finite() && v >= 0.0 && (v - exposure_inr).abs() <= exposure_inr * 0.005;
    let state = state.map(norm_search).unwrap_or_default();
    if segments
        .iter()
        .filter(|seg| seg.is_page_text)
        .any(|seg| page_has_exposure(&seg.raw_text, &state, matches_val))
    {
        return true;
    }
    let unit_mult = monetary_metric_unit_multiplier(metric_unit);
    let invalid_metric_unit = unit_mult.is_none()
        && (OTHER_CURRENCY_RE.is_match(metric_unit)
            || (SCALE_IN_LABEL_RE.is_match(metric_unit)
                && !NON_MONETARY_UNIT_NOUN_RE.is_match(metric_unit)));
    let dataset_has_other_state = !state.is_empty()
        && records
            .iter()
            .filter(|r| !is_page_text_record(r))
            .any(|r| row_names_other_indian_state(r, &state));
    for row in records {
        if is_page_text_record(row) || !row_matches_state(row, &state, dataset_has_other_state) {
            continue;
        }
        for (k, v) in row {
            if SKIP_FLATTEN_KEYS.contains(&k.as_str()) {
                continue;
            }
            let k_spaced = k.replace(['_', '/', '-'], " ").to_ascii_lowercase();
            if OTHER_CURRENCY_RE.is_match(&k_spaced)
                || EXPOSURE_RATIO_OR_COUNT_RE.is_match(&k_spaced)
            {
                continue;
            }
            let col_mult = monetary_metric_unit_multiplier(k);
            let is_monetary_col = is_monetary_exposure_col(&k_spaced, col_mult);
            if EXPOSURE_META_KEY_RE.is_match(&k_spaced) && !is_monetary_col {
                continue;
            }
            if !is_monetary_col {
                // Search narrative fields on their own. Flattening a row here can
                // join a currency marker from one field to a number in another.
                if !NON_MONETARY_UNIT_NOUN_RE.is_match(&k_spaced)
                    && v.as_str()
                        .is_some_and(|text| inline_exposure(text, matches_val))
                {
                    return true;
                }
                continue;
            }
            if col_mult.is_none() && (SCALE_IN_LABEL_RE.is_match(&k_spaced) || invalid_metric_unit)
            {
                continue;
            }
            let effective_mult = col_mult.or(unit_mult).unwrap_or(1.0);
            if let Some(cell_val) = exposure_cell_value(v, effective_mult) {
                if matches_val(cell_val) {
                    return true;
                }
                continue;
            }
            let require_explicit_scale = effective_mult > 1.0;
            if v.as_str().is_some_and(|text| {
                inline_exposure_inner(text, require_explicit_scale, matches_val)
            }) {
                return true;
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

fn mask_byte_spans_with_spaces(text: &str, spans: &[(usize, usize)]) -> String {
    if spans.is_empty() {
        return text.to_string();
    }
    let mut sorted = spans.to_vec();
    sorted.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (s, e) in sorted {
        let s = s.min(text.len());
        let e = e.min(text.len());
        if e <= cursor {
            continue;
        }
        if s > cursor {
            out.push_str(&text[cursor..s]);
        }
        out.push(' ');
        cursor = e;
    }
    if cursor < text.len() {
        out.push_str(&text[cursor..]);
    }
    out
}

fn has_positive_arrears_cue(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();
    let normalized = RS_DOT_SPACE_RE.replace_all(&lowered, "rs ");
    ARREARS_CLAUSE_RE.split(&normalized).any(|clause| {
        let mut excluded_spans: Vec<(usize, usize)> = Vec::new();
        for m in NEGATED_ARREARS_RE.find_iter(clause) {
            excluded_spans.push((m.start(), m.end()));
        }
        for m in PAID_SETTLED_ARREARS_RE.find_iter(clause) {
            if !PARTIAL_PAYMENT_QUALIFIER_RE.is_match(&clause[..m.start()]) {
                excluded_spans.push((m.start(), m.end()));
            }
        }
        for re in [&*ZERO_ARREARS_RE, &*ZERO_UNSPENT_BALANCE_RE] {
            for m in re.find_iter(clause) {
                if !clause[m.end()..]
                    .strip_prefix('.')
                    .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
                {
                    excluded_spans.push((m.start(), m.end()));
                }
            }
        }
        let masked_clause = mask_byte_spans_with_spaces(clause, &excluded_spans);
        if prose_zero_funding_years(&masked_clause).is_some() {
            return true;
        }
        ARREARS_DOCUMENTARY_CUE_RE.find_iter(clause).any(|cue| {
            let inside_excluded = excluded_spans
                .iter()
                .any(|&(es, ee)| cue.start() < ee && cue.end() > es);
            if inside_excluded {
                return false;
            }
            !matches!(cue.as_str(), "cut" | "less than")
                || FUNDING_DOMAIN_RE.is_match(clause)
                || MONETARY_COL_KEY_RE.is_match(clause)
        })
    })
}

fn affirmative_arrears_value(value: &Value) -> bool {
    match value {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|v| v.is_finite() && v > 0.0),
        Value::String(s) => {
            let amount = strip_currency_and_unit_for_amount(s);
            if let Some(num) = parse_decimal(&amount) {
                return num > 0.0;
            }
            matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "yes" | "true" | "partly paid" | "partially settled"
            ) || has_positive_arrears_cue(s)
        }
        _ => false,
    }
}

fn verify_arrears_documentary_evidence_with_state(
    walkback_tokens: &[String],
    walkback_segments: &[TextSegment],
    walkback_pool: &[Record],
    state_or_ut_hint: Option<&str>,
) -> (bool, &'static str) {
    if !walkback_tokens.is_empty() && walkback_tokens.iter().all(|t| is_bare_extension_token(t)) {
        return (false, "bare_extension_not_arrears");
    }
    // Generic language on an unrelated page is insufficient. Require
    // at least one of the selected revision terms on the supporting page.
    let tokens = walkback_tokens
        .iter()
        .filter(|t| !is_bare_extension_token(t))
        .map(|t| norm_search(t))
        .collect::<Vec<_>>();
    let seg_has_cue = walkback_segments
        .iter()
        .filter(|s| s.is_page_text)
        .any(|s| {
            (tokens.is_empty()
                || tokens
                    .iter()
                    .any(|t| find_token_in_norm(t, &s.norm_text).is_some()))
                && has_positive_arrears_cue(&s.raw_text)
        });
    if seg_has_cue {
        return (true, "");
    }
    let norm_state = state_or_ut_hint
        .map(norm_search)
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    let dataset_has_other_state = !norm_state.is_empty()
        && walkback_pool
            .iter()
            .filter(|r| !is_page_text_record(r))
            .any(|r| row_names_other_indian_state(r, &norm_state));
    for rec in walkback_pool {
        if is_page_text_record(rec) {
            continue;
        }
        if !row_matches_state(rec, &norm_state, dataset_has_other_state) {
            continue;
        }
        for (k, v) in rec {
            if SKIP_FLATTEN_KEYS.contains(&k.as_str()) {
                continue;
            }
            if matches!(v, Value::Bool(false)) {
                continue;
            }
            let s = val_to_str(Some(v));
            let trimmed = s.trim();
            if trimmed.is_empty() {
                continue;
            }
            let k_spaced = k.replace('_', " ");
            if ARREARS_COL_KEY_RE.is_match(&k_spaced) {
                // A field label alone cannot turn an unknown or already
                // settled value into positive evidence of arrears.
                let is_settled_or_neg = SETTLED_OR_NEGATED_ARREARS_FIELD_RE.is_match(&k_spaced);
                let is_non_monetary_date_meta = DATE_META_ARREARS_FIELD_RE.is_match(&k_spaced)
                    && !CURRENCY_OR_AMOUNT_CUE_RE.is_match(&k_spaced)
                    && monetary_metric_unit_multiplier(&k_spaced).is_none();
                if !is_settled_or_neg && !is_non_monetary_date_meta && affirmative_arrears_value(v)
                {
                    return (true, "");
                }
            } else if is_funding_or_bare_fy_col(&k_spaced) {
                let amt_clean = strip_currency_and_unit_for_amount(trimmed);
                if !amt_clean.is_empty() && is_zero_or_nil_token(&amt_clean) {
                    return (true, "");
                }
            } else if v.is_string() && has_positive_arrears_cue(trimmed) {
                return (true, "");
            }
        }
    }
    (false, "arrears_evidence_not_documented")
}

#[cfg(test)]
fn verify_arrears_documentary_evidence(
    walkback_tokens: &[String],
    walkback_segments: &[TextSegment],
    walkback_pool: &[Record],
) -> (bool, &'static str) {
    verify_arrears_documentary_evidence_with_state(
        walkback_tokens,
        walkback_segments,
        walkback_pool,
        None,
    )
}

fn extract_state_from_jurisdiction(jur_raw: &str) -> String {
    let trimmed = jur_raw.trim();
    let low = trimmed.to_lowercase();
    if let Some((_, rest)) = trimmed.split_once(':') {
        if low.starts_with("state:") || low.starts_with("ut:") {
            return rest.trim().to_string();
        }
    }
    String::new()
}

#[cfg(test)]
fn verify_numeric_funding_binding(
    spec: &Map<String, Value>,
    walkback_records: &[Record],
    walkback_segments: &[TextSegment],
) -> (bool, &'static str, Map<String, Value>) {
    verify_numeric_funding_binding_with_state(spec, walkback_records, walkback_segments, None)
}

fn has_nonzero_currency_amount(text: &str) -> bool {
    EXPOSURE_CURRENCY_RE.captures_iter(text).any(|c| {
        (c.get(1).is_some() || c.get(3).is_some()) && parse_decimal(&c[2]).is_some_and(|v| v > 0.0)
    })
}

fn find_zero_rupee_match(clause: &str) -> Option<regex::Match<'_>> {
    let mut non_release_zero_spans: Vec<(usize, usize)> = Vec::new();
    for re in [&*ZERO_ARREARS_RE, &*ZERO_UNSPENT_BALANCE_RE] {
        for m in re.find_iter(clause) {
            if !clause[m.end()..]
                .strip_prefix(['.', ','])
                .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
            {
                non_release_zero_spans.push((m.start(), m.end()));
            }
        }
    }
    ZERO_RUPEE_RE.find_iter(clause).find(|m| {
        if non_release_zero_spans
            .iter()
            .any(|&(s, e)| m.start() < e && m.end() > s)
        {
            return false;
        }
        let before = &clause[..m.start()];
        let after = &clause[m.end()..];
        // A word boundary also occurs at the decimal point in INR 0.10.
        !(before.ends_with(['.', ','])
            && before
                .chars()
                .rev()
                .nth(1)
                .is_some_and(|c| c.is_ascii_digit()))
            && !after
                .strip_prefix(['.', ','])
                .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
            && !TRAILING_NON_MONETARY_NOUN_RE.is_match(after)
    })
}

fn matches_official_prose_zero_funding(clause: &str) -> bool {
    if ZERO_FUNDING_CLAIM_RE.is_match(clause) || PROSE_FUNDING_WAS_NIL_RE.is_match(clause) {
        return true;
    }
    let has_funding_context = FUNDING_DOMAIN_RE.is_match(clause)
        || MONETARY_COL_KEY_RE.is_match(clause)
        || PROSE_SCHEME_OR_ASSISTANCE_RE.is_match(clause);
    if !has_funding_context {
        return false;
    }
    PROSE_DID_NOT_RELEASE_RE.is_match(clause) || PROSE_NOT_BEEN_RELEASED_RE.is_match(clause)
}

fn zero_funding_years_inner(
    claim_text: &str,
    allow_prose_phrasings: bool,
    target_norm_state: Option<&str>,
) -> Option<Vec<String>> {
    let mut found = false;
    let mut years = Vec::new();
    let mut eligible_clauses: Vec<&str> = Vec::new();
    let financial_context = FUNDING_DOMAIN_RE.is_match(claim_text)
        || (allow_prose_phrasings && PROSE_SCHEME_OR_ASSISTANCE_RE.is_match(claim_text));

    let match_zero_claim = |seg: &str| -> bool {
        if allow_prose_phrasings {
            matches_official_prose_zero_funding(seg)
        } else {
            ZERO_FUNDING_CLAIM_RE.is_match(seg)
        }
    };
    let active_state = target_norm_state.filter(|s| !s.is_empty());
    let belongs_to_other_state = |seg: &str| -> bool {
        let Some(t_state) = active_state else {
            return false;
        };
        let norm_seg = norm_search(seg);
        mentions_other_indian_state(&norm_seg, t_state)
            && find_state_in_norm(t_state, &norm_seg).is_none()
    };

    for clause in CLAIM_BREAK_RE.split(claim_text) {
        if belongs_to_other_state(clause) {
            continue;
        }
        eligible_clauses.push(clause);
        // When a clause pairs nonzero earlier-year figures with a zero figure
        // (e.g. "INR 311.29 Cr in FY 2023-24 and FY 2024-25 INR 0.00 Cr"), or
        // mentions both the target state and another distinct Indian state/UT
        // (e.g. "Kerala received full allocation and Goa received zero funds in FY 2024-25."),
        // split on `and`/`&` so only FY labels attached to the target's zero sub-segment are extracted.
        let mentions_target_and_other_state = active_state.is_some_and(|t_state| {
            let norm_clause = norm_search(clause);
            find_state_in_norm(t_state, &norm_clause).is_some()
                && mentions_other_indian_state(&norm_clause, t_state)
        });
        let sub_segments: Vec<&str> =
            if has_nonzero_currency_amount(clause) || mentions_target_and_other_state {
                AND_SPLIT_RE.split(clause).collect()
            } else {
                vec![clause]
            };
        let mut in_zero_segment = false;
        for sub in sub_segments {
            if belongs_to_other_state(sub) {
                in_zero_segment = false;
                continue;
            }
            let mut scope = sub;
            let is_claim = match_zero_claim(sub);
            if !is_claim {
                if has_nonzero_currency_amount(sub) {
                    in_zero_segment = false;
                }
                if !financial_context || NON_TRANSFER_ZERO_RE.is_match(sub) {
                    continue;
                }
                if let Some(amount) = find_zero_rupee_match(sub) {
                    in_zero_segment = true;
                    // Handle comma-separated nonzero + zero series within one sub-segment.
                    if FY_TOKEN_RE.is_match(&sub[amount.end()..])
                        && has_nonzero_currency_amount(&sub[..amount.start()])
                    {
                        scope = &sub[amount.end()..];
                    }
                } else if in_zero_segment && !has_nonzero_currency_amount(sub) {
                    // Trailing FY attached via "and" to an immediately preceding zero segment
                    // (e.g. "INR 0.00 Cr in FY 2023-24 and FY 2024-25").
                } else {
                    continue;
                }
            } else {
                in_zero_segment = true;
            }
            found = true;
            for year in extract_fy_labels(scope) {
                if !years.contains(&year) {
                    years.push(year);
                }
            }
        }
    }
    if !found {
        return None;
    }
    // Some manifests put the period only in the phase label. Retain it
    // when the zero claim itself has no fiscal-year qualifier.
    if years.is_empty() {
        let fallback_src = if active_state.is_some() {
            eligible_clauses.join(" ")
        } else {
            claim_text.to_string()
        };
        years = extract_fy_labels(&fallback_src);
    }
    Some(years)
}

fn zero_funding_years(claim_text: &str) -> Option<Vec<String>> {
    zero_funding_years_inner(claim_text, false, None)
}

fn prose_zero_funding_years(claim_text: &str) -> Option<Vec<String>> {
    zero_funding_years_inner(claim_text, true, None)
}

fn prose_zero_funding_years_for_state(
    claim_text: &str,
    target_norm_state: &str,
) -> Option<Vec<String>> {
    zero_funding_years_inner(claim_text, true, Some(target_norm_state))
}

fn is_explicit_fy_col_label(label: &str) -> bool {
    matches!(
        label,
        "fy" | "fy label"
            | "fy year"
            | "financial year"
            | "fin year"
            | "fiscal year"
            | "financial year label"
    )
}

fn is_generic_period_col_label(label: &str) -> bool {
    matches!(label, "year" | "period" | "reporting period")
}

/// Extract any FY labels mentioned in period/FY columns of a non-zero row so a
/// multi-year or malformed period string never causes fail-open discard.
fn extract_period_col_fys(row: &Record) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in row {
        let label = k.replace(['_', '-'], " ").to_ascii_lowercase();
        let trimmed = label.trim();
        if !is_explicit_fy_col_label(trimmed) && !is_generic_period_col_label(trimmed) {
            continue;
        }
        let Some(value) = v.as_str() else {
            continue;
        };
        let normalized = UNDERSCORE_FY_RE.replace_all(value, "$1-$2");
        for fy in extract_fy_labels(&normalized) {
            if !out.contains(&fy) {
                out.push(fy);
            }
        }
    }
    out
}

/// A long-format amount belongs to its period column. Years in comments
/// and reference numbers cannot supply or override that period, and a numeric
/// calendar `year` column does not invalidate an explicit `fy`/`financial_year` column.
fn funding_row_years(row: &Record) -> Option<Vec<String>> {
    let mut explicit_seen = false;
    let mut explicit_years = Vec::new();
    let mut generic_years = Vec::new();
    let mut generic_invalid = false;
    for (k, v) in row {
        let label = k.replace(['_', '-'], " ").to_ascii_lowercase();
        let trimmed = label.trim();
        if is_explicit_fy_col_label(trimmed) {
            explicit_seen = true;
            let value = v.as_str()?;
            let normalized = UNDERSCORE_FY_RE.replace_all(value, "$1-$2");
            let labels = extract_fy_labels(&normalized);
            if labels.len() != 1 || (!explicit_years.is_empty() && labels != explicit_years) {
                return None;
            }
            explicit_years = labels;
        } else if is_generic_period_col_label(trimmed) {
            let Some(value) = v.as_str() else {
                generic_invalid = true;
                continue;
            };
            let normalized = UNDERSCORE_FY_RE.replace_all(value, "$1-$2");
            let labels = extract_fy_labels(&normalized);
            if labels.len() != 1 || (!generic_years.is_empty() && labels != generic_years) {
                generic_invalid = true;
                continue;
            }
            generic_years = labels;
        }
    }
    if explicit_seen {
        return Some(explicit_years);
    }
    if generic_invalid {
        return None;
    }
    Some(generic_years)
}

fn covers_zero_years(
    actual: &HashSet<&String>,
    claimed: &[String],
    minimum: usize,
    consecutive: bool,
) -> bool {
    if actual.len() < minimum || !claimed.iter().all(|fy| actual.contains(fy)) {
        return false;
    }
    if !consecutive || minimum <= 1 {
        return true;
    }
    let start = |fy: &String| fy.split_once('-')?.0.parse::<i32>().ok();
    let mut years = actual.iter().filter_map(|fy| start(fy)).collect::<Vec<_>>();
    years.sort_unstable();
    years.windows(minimum).any(|window| {
        window[minimum - 1] - window[0] == minimum as i32 - 1
            && claimed
                .iter()
                .all(|fy| start(fy).is_some_and(|y| window.contains(&y)))
    })
}

/// A new table supersedes a previous one even when its columns are counts.
/// Keep repeated FY labels so a second value in the same year cannot be
/// mistaken for a second year. A range in a prose caption is not a header.
fn funding_columns(
    lines: &[&str],
    idx: usize,
    checks_release: bool,
) -> Option<(Vec<String>, bool)> {
    let line = lines[idx];
    if PROSE_FY_RANGE_RE.is_match(line) {
        return None;
    }
    let mut years = Vec::new();
    let mut last_fy_end = 0usize;
    for caps in FY_TOKEN_RE.captures_iter(line) {
        if let (Some(full), Some(m1), Some(m2)) = (caps.get(0), caps.get(1), caps.get(2)) {
            if let Some(label) = normalize_fy_label(m1.as_str(), m2.as_str()) {
                years.push(label);
                last_fy_end = full.end();
            }
        }
    }
    let funding = |s: &str| {
        FUNDING_DOMAIN_RE.is_match(s)
            || MONETARY_COL_KEY_RE.is_match(s)
            || RELEASE_COL_PRIORITY_RE.is_match(s)
            || PDF_HEADER_CURRENCY_SCALE_RE.is_match(s)
    };
    if years.is_empty()
        || (years.len() == 1
            && !STATE_HEADER_RE.is_match(line)
            && (PROSE_SENTENCE_VERB_RE.is_match(line)
                || (!funding(line) && !COUNT_HEADING_RE.is_match(line))))
    {
        return None;
    }
    // Only inherit a nearby caption when the column heading has no topic.
    // Check explicit funding/currency cues before generic count nouns so captions like
    // "Funds released for farmers (Rs. in Crore)" are not discarded as count tables.
    for &label in lines[idx.saturating_sub(2)..=idx].iter().rev() {
        if checks_release
            && APPROVAL_COL_RE.is_match(label)
            && !RELEASE_COL_PRIORITY_RE.is_match(label)
        {
            return Some((Vec::new(), false));
        }
        if funding(label) {
            break;
        }
        if COUNT_HEADING_RE.is_match(label) {
            return Some((Vec::new(), false));
        }
        if FY_TOKEN_RE.is_match(label) && label != line {
            break;
        }
    }
    let has_trailing_total = TRAILING_TOTAL_COL_RE.is_match(&line[last_fy_end..]);
    Some((years, has_trailing_total))
}

fn verify_numeric_funding_binding_with_state(
    spec: &Map<String, Value>,
    walkback_records: &[Record],
    walkback_segments: &[TextSegment],
    state_or_ut_hint: Option<&str>,
) -> (bool, &'static str, Map<String, Value>) {
    let claim_text = ["tranche_or_phase", "walkback_summary", "revised_metric"]
        .iter()
        .map(|k| val_to_str(spec.get(*k)))
        .collect::<Vec<_>>()
        .join("\n");
    let Some(claimed_fys) = zero_funding_years(&claim_text) else {
        return (true, "", Map::new());
    };
    let mut state_or_ut = val_to_str(spec.get("state_or_ut")).trim().to_string();
    if state_or_ut.is_empty() {
        state_or_ut = extract_state_from_jurisdiction(&val_to_str(spec.get("jurisdiction")));
    }
    if state_or_ut.is_empty() {
        if let Some(hint) = state_or_ut_hint.map(str::trim).filter(|s| !s.is_empty()) {
            state_or_ut = hint.to_string();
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
    }
    if THREE_YEARS_RE.is_match(&claim_text) {
        min_zero_years = min_zero_years.max(3);
    }
    let consecutive = claim_text.to_ascii_lowercase().contains("consecutive");
    let checks_release = RELEASE_COL_PRIORITY_RE.is_match(&claim_text);

    // 1. Structured rows first (CSV/JSON) — accumulate across ALL matching candidate rows
    //    before returning true so a second subplan/component zero row can never discard a non-zero release.
    let structured_rows: Vec<&Record> = walkback_records
        .iter()
        .filter(|r| !is_page_text_record(r))
        .collect();
    if !structured_rows.is_empty() {
        let dataset_has_other_state = !norm_state.is_empty()
            && structured_rows
                .iter()
                .any(|row| row_names_other_indian_state(row, &norm_state));
        let candidate_rows: Vec<&Record> = structured_rows
            .into_iter()
            .filter(|row| row_matches_state(row, &norm_state, dataset_has_other_state))
            .collect();
        if candidate_rows.is_empty() {
            let mut d = Map::new();
            d.insert("claimed_fys".into(), json!(claimed_fys));
            d.insert("entity".into(), json!(state_or_ut));
            return (false, "numeric_funding_entity_row_missing", d);
        }

        let mut first_struct_failure: Option<(&'static str, Map<String, Value>)> = None;
        let mut acc_zero_fys: HashSet<String> = HashSet::new();
        let mut acc_nonzero_fys: HashSet<String> = HashSet::new();
        let mut acc_bound_vals: Map<String, Value> = Map::new();
        let mut saw_wide_fy = false;
        let mut unlabeled_zero_rows: usize = 0;
        let mut unlabeled_nonzero_rows: usize = 0;

        for row in candidate_rows {
            // Preserve all same-FY columns keyed by (fy -> Vec<(col_key, value)>) so
            // alphabetical BTreeMap order never overwrites release columns with sanctioned/unspent!
            let mut fy_col_entries: HashMap<String, Vec<(String, String)>> = HashMap::new();
            let mut row_release_vals: Vec<String> = Vec::new();
            let mut row_funding_vals: Vec<String> = Vec::new();
            for (k, v) in row {
                if SKIP_FLATTEN_KEYS.contains(&k.as_str()) {
                    continue;
                }
                let k_spaced = UNDERSCORE_FY_RE.replace_all(k, "$1-$2").replace('_', " ");
                if checks_release
                    && APPROVAL_COL_RE.is_match(&k_spaced)
                    && !RELEASE_COL_PRIORITY_RE.is_match(&k_spaced)
                {
                    continue;
                }
                let k_fys = extract_fy_labels(&k_spaced);
                let v_str = val_to_str(Some(v)).trim().to_string();
                if !k_fys.is_empty() {
                    // One multi-year total cannot establish a value in every year.
                    if k_fys.len() != 1 || !is_funding_or_bare_fy_col(&k_spaced) {
                        continue;
                    }
                    fy_col_entries
                        .entry(k_fys[0].clone())
                        .or_default()
                        .push((k_spaced, v_str));
                } else if !NON_RELEASE_COL_KEY_RE.is_match(&k_spaced) {
                    if RELEASE_COL_PRIORITY_RE.is_match(&k_spaced) {
                        row_release_vals.push(v_str);
                    } else if FUNDING_DOMAIN_RE.is_match(&k_spaced)
                        || MONETARY_COL_KEY_RE.is_match(&k_spaced)
                    {
                        row_funding_vals.push(v_str);
                    }
                }
            }

            let pick_fy_vals = |fy: &str| -> Option<Vec<String>> {
                let entries = fy_col_entries.get(fy)?;
                let release_vals: Vec<String> = entries
                    .iter()
                    .filter(|(ck, _)| {
                        RELEASE_COL_PRIORITY_RE.is_match(ck) && !NON_RELEASE_COL_KEY_RE.is_match(ck)
                    })
                    .map(|(_, val)| val.clone())
                    .collect();
                if !release_vals.is_empty() {
                    return Some(release_vals);
                }
                let funding_vals: Vec<String> = entries
                    .iter()
                    .filter(|(ck, _)| is_funding_or_bare_fy_col(ck))
                    .map(|(_, val)| val.clone())
                    .collect();
                if !funding_vals.is_empty() {
                    return Some(funding_vals);
                }
                None
            };

            if !fy_col_entries.is_empty() {
                saw_wide_fy = true;
                let fys_to_check: Vec<String> = if claimed_fys.len() >= min_zero_years {
                    claimed_fys.clone()
                } else {
                    fy_col_entries.keys().cloned().collect()
                };
                let mut obs = Map::new();
                let mut any_claimed_nonzero = false;
                for fy in &fys_to_check {
                    if let Some(vals) = pick_fy_vals(fy) {
                        let is_nonzero = vals.iter().any(|val| {
                            let cleaned = strip_currency_and_unit_for_amount(val);
                            cleaned.is_empty() || !is_zero_or_nil_token(&cleaned)
                        });
                        let val_json = if vals.len() == 1 {
                            json!(vals[0])
                        } else {
                            json!(vals)
                        };
                        if is_nonzero {
                            acc_nonzero_fys.insert(fy.clone());
                            if claimed_fys.contains(fy) {
                                any_claimed_nonzero = true;
                            }
                            obs.insert(fy.clone(), val_json);
                        } else {
                            acc_zero_fys.insert(fy.clone());
                            acc_bound_vals.entry(fy.clone()).or_insert(val_json);
                        }
                    }
                }
                if any_claimed_nonzero && first_struct_failure.is_none() {
                    let mut d = Map::new();
                    d.insert("claimed_fys".into(), json!(claimed_fys));
                    d.insert("observed_values".into(), Value::Object(obs));
                    first_struct_failure = Some(("numeric_funding_nonzero_in_claimed_fy", d));
                }
                continue;
            }

            let effective_vals = if !row_release_vals.is_empty() {
                &row_release_vals
            } else {
                &row_funding_vals
            };
            if effective_vals.is_empty() {
                continue;
            }
            let all_zero = effective_vals.iter().all(|val| {
                let cleaned = strip_currency_and_unit_for_amount(val);
                !cleaned.is_empty() && is_zero_or_nil_token(&cleaned)
            });
            match funding_row_years(row) {
                Some(row_fys) => {
                    if !all_zero {
                        if row_fys.is_empty() {
                            unlabeled_nonzero_rows += 1;
                        } else {
                            for fy in &row_fys {
                                acc_nonzero_fys.insert(fy.clone());
                            }
                        }
                        if (claimed_fys.is_empty()
                            || row_fys.iter().any(|fy| claimed_fys.contains(fy)))
                            && first_struct_failure.is_none()
                        {
                            let mut d = Map::new();
                            d.insert("claimed_fys".into(), json!(claimed_fys));
                            d.insert("entity".into(), json!(state_or_ut));
                            first_struct_failure =
                                Some(("numeric_funding_nonzero_in_claimed_fy", d));
                        }
                        continue;
                    }
                    if row_fys.is_empty() {
                        unlabeled_zero_rows += 1;
                    } else {
                        for fy in row_fys {
                            acc_zero_fys.insert(fy);
                        }
                    }
                }
                None => {
                    if all_zero {
                        continue;
                    }
                    let fallback_fys = extract_period_col_fys(row);
                    if fallback_fys.is_empty() {
                        unlabeled_nonzero_rows += 1;
                    } else {
                        for fy in &fallback_fys {
                            acc_nonzero_fys.insert(fy.clone());
                        }
                    }
                    if (claimed_fys.is_empty()
                        || fallback_fys.iter().any(|fy| claimed_fys.contains(fy)))
                        && first_struct_failure.is_none()
                    {
                        let mut d = Map::new();
                        d.insert("claimed_fys".into(), json!(claimed_fys));
                        d.insert("entity".into(), json!(state_or_ut));
                        first_struct_failure = Some(("numeric_funding_nonzero_in_claimed_fy", d));
                    }
                }
            }
        }

        let clean_zero_fys: HashSet<&String> = acc_zero_fys
            .iter()
            .filter(|fy| !acc_nonzero_fys.contains(*fy))
            .collect();
        let covered = covers_zero_years(&clean_zero_fys, &claimed_fys, min_zero_years, consecutive);
        if !claimed_fys.is_empty() {
            if covered {
                let mut d = Map::new();
                d.insert("claimed_fys".into(), json!(claimed_fys));
                if saw_wide_fy && !acc_bound_vals.is_empty() {
                    d.insert("bound_values".into(), Value::Object(acc_bound_vals));
                    return (true, "structured_fy_bound", d);
                }
                d.insert("zero_cells".into(), json!(claimed_fys.len()));
                return (true, "structured_row_zero_bound", d);
            }
        } else if covered {
            let mut d = Map::new();
            d.insert("claimed_fys".into(), json!(claimed_fys));
            d.insert("zero_cells".into(), json!(clean_zero_fys.len()));
            return (true, "structured_row_zero_bound", d);
        } else if unlabeled_nonzero_rows == 0
            && acc_nonzero_fys.is_empty()
            && unlabeled_zero_rows > 0
            && min_zero_years <= 1
        {
            let mut d = Map::new();
            d.insert("claimed_fys".into(), json!(claimed_fys));
            d.insert("zero_cells".into(), json!(unlabeled_zero_rows));
            return (true, "structured_row_zero_bound", d);
        }

        if let Some((reason, detail)) = first_struct_failure {
            return (false, reason, detail);
        }
        let mut d = Map::new();
        d.insert("claimed_fys".into(), json!(claimed_fys));
        d.insert("entity".into(), json!(state_or_ut));
        return (false, "numeric_funding_claim_unverified", d);
    }

    // 2. Prose / PDF-extracted table segments — accumulate across ALL tables/segments
    //    before returning true so a second table's zero row cannot override an earlier non-zero release.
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

    let mut header = Vec::<String>::new();
    let mut has_total = false;
    let mut expected_page = None;
    let mut pdf_zero_fys = HashSet::<String>::new();
    let mut pdf_nonzero_fys = HashSet::<String>::new();
    let mut pdf_bound_vals = Map::new();
    let mut has_undated_statement = false;
    let mut ambiguous = false;

    let is_tabular_after_state = |after: &str| -> bool {
        let trimmed = after
            .trim()
            .trim_start_matches([':', '-', '–', '—', '|', '*', '†'])
            .trim();
        if trimmed.is_empty() {
            return true;
        }
        let tokens: Vec<&str> = trimmed
            .split(|c: char| c.is_whitespace() || c == '|')
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.is_empty() {
            return true;
        }
        let is_val_tok = |t: &str| -> bool {
            let cleaned =
                t.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '*' | '†' | ','));
            if cleaned.is_empty() {
                return false;
            }
            is_numeric_cell_token(cleaned)
                || (cleaned.chars().any(|c| c.is_ascii_digit())
                    && !cleaned.chars().any(char::is_alphabetic))
        };
        let Some(first_val_idx) = tokens.iter().position(|t| is_val_tok(t)) else {
            return false;
        };
        if first_val_idx > 3 {
            return false;
        }
        tokens[first_val_idx..].iter().all(|t| {
            let cleaned = t
                .trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '*' | '†' | ',' | '.'));
            cleaned.is_empty()
                || is_val_tok(t)
                || matches!(
                    cleaned.to_ascii_lowercase().as_str(),
                    "cr" | "crs" | "crore" | "crores" | "lakh" | "lakhs" | "rs" | "inr"
                )
        })
    };
    let has_table_row_prefix = |before: &str| -> bool {
        let alpha_words = before
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty() && w.chars().any(char::is_alphabetic))
            .count();
        alpha_words <= 1
    };

    for seg in walkback_segments {
        // Carry columns onto the next page only, never to page one of a
        // different record or across a gap in the selected page range.
        let page = seg.page.map(|n| (&seg.doc_role, &seg.archive_member, n));
        if page.is_none() || page != expected_page || seg.page == Some(1) {
            header.clear();
        }
        expected_page = page.and_then(|(role, member, n)| Some((role, member, n.checked_add(1)?)));

        // Unwrap consecutive non-table prose lines into paragraphs so 2-line wrapped
        // Parliament Q&A answers verify cleanly alongside single-line statements.
        let mut prose_paragraphs: Vec<String> = Vec::new();
        let mut cur_para: Vec<&str> = Vec::new();
        let raw_non_empty: Vec<&str> = seg
            .raw_text
            .lines()
            .map(str::trim)
            .filter(|ln| !ln.is_empty())
            .collect();
        let has_trailing_table_cells = |ln: &str| -> bool {
            if ln.ends_with('.') {
                return false;
            }
            let toks: Vec<&str> = ln
                .split(|c: char| c.is_whitespace() || c == '|')
                .filter(|t| !t.is_empty())
                .collect();
            if toks.len() < 3 {
                return false;
            }
            toks.iter()
                .rev()
                .take(2)
                .all(|t| is_numeric_cell_token(t.trim_end_matches(['*', '†'])))
        };
        for raw_ln in seg.raw_text.lines() {
            let ln = raw_ln.trim();
            if ln.is_empty() {
                if !cur_para.is_empty() {
                    prose_paragraphs.push(cur_para.join(" "));
                    cur_para.clear();
                }
                continue;
            }
            let ln_norm = norm_search(ln);
            let is_multi_fy_header = extract_fy_labels(ln).len() >= 2
                && !PROSE_FY_RANGE_RE.is_match(ln)
                && !PROSE_SENTENCE_VERB_RE.is_match(ln);
            let is_table_line = PAGE_NUM_HEADER_RE.is_match(ln)
                || TABLE_BREAK_RE.is_match(ln)
                || STATE_HEADER_RE.is_match(ln)
                || TOTAL_ROW_RE.is_match(ln)
                || is_multi_fy_header
                || is_numeric_cell_token(ln)
                || has_trailing_table_cells(ln)
                || find_state_in_norm(&norm_state, &ln_norm).is_some_and(|(s, e)| {
                    has_table_row_prefix(&ln_norm[..s])
                        && !ln_norm[e..].trim().is_empty()
                        && is_tabular_after_state(&ln_norm[e..])
                });
            if is_table_line {
                if !cur_para.is_empty() {
                    prose_paragraphs.push(cur_para.join(" "));
                    cur_para.clear();
                }
            } else {
                cur_para.push(ln);
            }
        }
        if !cur_para.is_empty() {
            prose_paragraphs.push(cur_para.join(" "));
        }
        let split_prose_sentences = |text: &str| -> String {
            let rs_norm = RS_DOT_SPACE_RE.replace_all(text, "Rs ");
            CR_DOT_LOWER_RE.replace_all(&rs_norm, "$1 $2").into_owned()
        };
        for para in &prose_paragraphs {
            let norm_para = norm_search(para);
            if !norm_state.is_empty() && find_state_in_norm(&norm_state, &norm_para).is_none() {
                continue;
            }
            let rs_norm = split_prose_sentences(para);
            for sentence in rs_norm.split(". ") {
                if !norm_state.is_empty()
                    && find_state_in_norm(&norm_state, &norm_search(sentence)).is_none()
                {
                    continue;
                }
                if let Some(years) = prose_zero_funding_years_for_state(sentence, &norm_state) {
                    has_undated_statement |= years.is_empty();
                    for year in years {
                        pdf_bound_vals
                            .entry(year.clone())
                            .or_insert(json!("zero funding statement"));
                        pdf_zero_fys.insert(year);
                    }
                }
            }
        }

        let lines = raw_non_empty;
        for (idx, &line) in lines.iter().enumerate() {
            if PAGE_NUM_HEADER_RE.is_match(line) {
                continue;
            }
            if TABLE_BREAK_RE.is_match(line) && !CONTINUATION_HEADER_RE.is_match(line) {
                header.clear();
            }
            let normalized = norm_search(line);
            let entity = find_state_in_norm(&norm_state, &normalized);
            // A narrative statement must supply its own year and payment
            // language. A nearby year or a count of complaints is insufficient.
            if norm_state.is_empty() || entity.is_some() {
                let mut statement = false;
                let rs_norm = split_prose_sentences(line);
                for sentence in rs_norm.split(". ") {
                    if !norm_state.is_empty()
                        && find_state_in_norm(&norm_state, &norm_search(sentence)).is_none()
                    {
                        continue;
                    }
                    if let Some(years) = prose_zero_funding_years_for_state(sentence, &norm_state) {
                        statement = true;
                        has_undated_statement |= years.is_empty();
                        for year in years {
                            pdf_bound_vals
                                .entry(year.clone())
                                .or_insert(json!("zero funding statement"));
                            pdf_zero_fys.insert(year);
                        }
                    }
                }
                if statement {
                    continue;
                }
            }
            if let Some(columns) = funding_columns(&lines, idx, checks_release) {
                (header, has_total) = columns;
                continue;
            }
            if !header.is_empty()
                && TOTAL_ROW_RE.is_match(line)
                && !extract_num_or_nil_cells(&normalized).is_empty()
            {
                header.clear();
                continue;
            }
            if header.is_empty() || norm_state.is_empty() {
                continue;
            }
            let Some((start, end)) = entity else { continue };
            if !has_table_row_prefix(&normalized[..start])
                || !is_tabular_after_state(&normalized[end..])
            {
                continue;
            }
            let mut cells = extract_num_or_nil_cells(&normalized[end..]);
            if cells.is_empty() {
                // Some PDF extractors produce one line per value.
                for &next in lines.iter().skip(idx + 1).take(header.len() + 2) {
                    if !is_numeric_cell_token(next) {
                        break;
                    }
                    cells.push(next.to_string());
                }
            }
            if cells.is_empty() {
                continue;
            }
            if has_total && cells.len() == header.len() + 1 {
                cells.pop();
            }
            if cells.len() != header.len() {
                // Without explicit subcolumn labels, a row may establish
                // all-zero years only when it has a full group for every year.
                if cells.len().is_multiple_of(header.len())
                    && cells.iter().all(|cell| is_zero_or_nil_token(cell))
                {
                    pdf_zero_fys.extend(header.iter().cloned());
                    for year in &header {
                        pdf_bound_vals
                            .entry(year.clone())
                            .or_insert(json!("all columns zero"));
                    }
                } else if claimed_fys.is_empty() || header.iter().any(|fy| claimed_fys.contains(fy))
                {
                    ambiguous = true;
                }
                continue;
            }
            for (year, cell) in header.iter().zip(cells) {
                if is_zero_or_nil_token(&cell) {
                    pdf_zero_fys.insert(year.clone());
                    pdf_bound_vals.entry(year.clone()).or_insert(json!(cell));
                } else {
                    pdf_nonzero_fys.insert(year.clone());
                }
            }
        }
    }

    let clean_pdf_zero_fys = pdf_zero_fys.difference(&pdf_nonzero_fys).collect();
    let mut detail = Map::new();
    let safe_entity = if state_or_ut.is_empty() {
        "Union of India".to_string()
    } else {
        clean_scheme_text(&state_or_ut, Some(120))
    };
    detail.insert("entity".into(), json!(safe_entity));
    detail.insert("claimed_fys".into(), json!(claimed_fys));
    if claimed_fys.iter().any(|fy| pdf_nonzero_fys.contains(fy)) {
        return (false, "numeric_funding_nonzero_in_claimed_fy", detail);
    }
    if ambiguous {
        return (false, "numeric_funding_ambiguous_columns", detail);
    }
    if covers_zero_years(
        &clean_pdf_zero_fys,
        &claimed_fys,
        min_zero_years,
        consecutive,
    ) {
        detail.insert("bound_values".into(), Value::Object(pdf_bound_vals));
        return (true, "table_fy_row_bound", detail);
    }
    if claimed_fys.is_empty()
        && min_zero_years == 1
        && has_undated_statement
        && pdf_nonzero_fys.is_empty()
    {
        return (true, "entity_prose_zero_bound", detail);
    }
    (false, "numeric_funding_claim_unverified", detail)
}

fn split_primary_and_secondary(records: &[Record]) -> (Vec<Record>, Vec<Record>, Option<String>) {
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    let mut sec_sha: Option<String> = None;

    for rec in records {
        if record_is_secondary(rec) {
            if sec_sha.is_none() {
                let s = val_to_str(first_non_blank_value(
                    rec,
                    &["secondary_sha256", "observed_sha256", "sha256"],
                ))
                .trim()
                .to_lowercase();
                if !s.is_empty() {
                    sec_sha = Some(s);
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
            archive_member: rec
                .get("archive_member")
                .and_then(Value::as_str)
                .map(str::to_owned),
            doc_role: doc_role.to_string(),
            locator,
            page: page_num,
            is_page_text: is_page_text_record(rec),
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
    let scrubbed = scrub_pii(&compact_raw);
    let norm_scrubbed = norm_search(&scrubbed);
    let norm_tok = norm_search(token);
    let Some((pos_bytes, _)) = find_token_in_norm(&norm_tok, &norm_scrubbed) else {
        return truncate_scrubbed_then_neutralize(&scrubbed, window_chars, true);
    };

    let scrubbed_char_len = scrubbed.chars().count();
    let norm_char_pos = norm_scrubbed[..pos_bytes].chars().count();
    let norm_char_len = norm_scrubbed.chars().count().max(1);
    let ratio = (scrubbed_char_len as f64) / (norm_char_len as f64);
    let approx_start = ((norm_char_pos as f64) * ratio) as usize;
    let half = window_chars / 2;
    let start = approx_start.saturating_sub(half);
    let end = (start + window_chars).min(scrubbed_char_len);
    slice_scrubbed_char_window(&scrubbed, start, end)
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
        if is_valid_evidence_token(tok) && find_token_in_norm(&ntok, &combined_norm).is_some() {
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

    let as_of_raw = first_non_blank_val(ctx, &["as_of_date"])
        .or_else(|| first_non_blank_val(spec, &["as_of_date"]));
    let as_of_dt = as_of_raw
        .and_then(Value::as_str)
        .and_then(aiwatchdogs_core::reporting::parse_reporting_date);
    let as_of_iso = as_of_dt.map(|d| d.format("%Y-%m-%d").to_string());

    let mut meta = Map::new();
    meta.insert("as_of_date".into(), json!(as_of_iso));
    meta.insert("amount_type".into(), json!("scheme_promises_and_revisions"));
    meta.insert("unevaluable_count".into(), json!(0));

    let case_key = val_to_str(spec.get("case_key")).trim().to_string();
    let safe_case_key = clean_scheme_text(&case_key, Some(160));

    let uneval = |mut meta: Map<String, Value>, reason: &str, summary: String| {
        meta.insert("verdict".into(), json!("unevaluable"));
        meta.insert("unevaluable_count".into(), json!(1));
        meta.insert("reason".into(), json!(reason));
        if !safe_case_key.is_empty() {
            meta.insert("case_key".into(), json!(safe_case_key));
        }
        meta.insert(
            "summary".into(),
            json!(clean_scheme_text(&summary, Some(1200))),
        );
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

    // Fail closed on digest verification failure or SHA-256 mismatch (AW-012 shared gate).
    if let Some(reason) = digest_gate_failure_reason(records, ctx) {
        let ck = if case_key.is_empty() {
            "unknown"
        } else {
            &case_key
        };
        let msg = match reason {
            "primary_sha256_mismatch" => {
                format!("P8 unevaluable ({ck}): primary document SHA-256 mismatch.")
            }
            "secondary_sha256_mismatch" => {
                format!("P8 unevaluable ({ck}): secondary document SHA-256 mismatch.")
            }
            _ => format!("P8 unevaluable ({ck}): artifact SHA-256 verification failed."),
        };
        return uneval(meta, reason, msg);
    }
    let expected_sha_early = val_to_str(ctx.get("expected_sha256")).trim().to_lowercase();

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

    let extract_tokens = |key: &str| -> (Vec<String>, usize, bool, bool) {
        let raw_list: Vec<String> = spec
            .get(key)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let raw_count = raw_list.len();
        let any_too_long = raw_list
            .iter()
            .any(|t| t.chars().count() > MAX_EVIDENCE_TOKEN_CHARS);
        let any_invalid = raw_list.iter().any(|t| !is_valid_evidence_token(t));
        let mut seen: HashSet<String> = HashSet::new();
        let mut deduped: Vec<String> = Vec::new();
        for tok in raw_list {
            let nt = norm_search(&tok);
            if is_valid_evidence_token(&tok) && seen.insert(nt) {
                deduped.push(tok);
            }
        }
        (deduped, raw_count, any_too_long, any_invalid)
    };
    let (promise_tokens, raw_p_cnt, p_too_long, p_invalid) =
        extract_tokens("promise_evidence_tokens");
    let (walkback_tokens, raw_w_cnt, w_too_long, w_invalid) =
        extract_tokens("walkback_evidence_tokens");
    if raw_p_cnt > MAX_EVIDENCE_TOKENS
        || raw_w_cnt > MAX_EVIDENCE_TOKENS
        || p_too_long
        || w_too_long
    {
        return uneval(
            meta,
            "excessive_evidence_tokens",
            format!(
                "P8 unevaluable ({case_key}): evidence tokens exceed maximum count ({MAX_EVIDENCE_TOKENS}) or per-token length ({MAX_EVIDENCE_TOKEN_CHARS} chars)."
            ),
        );
    }
    if p_invalid || w_invalid {
        return uneval(
            meta,
            "invalid_evidence_tokens",
            format!(
                "P8 unevaluable ({case_key}): every evidence token must contain at least 3 characters and 2 alphanumeric characters."
            ),
        );
    }
    if promise_tokens.len() < MIN_EVIDENCE_TOKENS || walkback_tokens.len() < MIN_EVIDENCE_TOKENS {
        return uneval(
            meta,
            "insufficient_evidence_tokens",
            format!(
                "P8 unevaluable ({case_key}): at least {MIN_EVIDENCE_TOKENS} distinct meaningful promise and walkback evidence tokens are required."
            ),
        );
    }

    let (mut primary_records, mut secondary_records, sec_sha_from_recs) =
        split_primary_and_secondary(records);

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

    let Some(secondary_role) =
        crate::registry::secondary_document_role(spec, VALID_SECONDARY_ROLES)
    else {
        return uneval(
            meta,
            "invalid_secondary_role",
            format!("P8 unevaluable ({case_key}): invalid secondary document role."),
        );
    };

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

    let raw_retrieval_url = val_to_str(first_non_blank_value(
        ctx,
        &["retrieval_url", "dataset_url"],
    ))
    .trim()
    .to_string();
    let raw_secondary_url = val_to_str(first_non_blank_value(
        ctx,
        &["secondary_url", "secondary_dataset_url"],
    ))
    .trim()
    .to_string();
    let retrieval_url = safe_https_url(first_non_blank_value(
        ctx,
        &["retrieval_url", "dataset_url"],
    ));
    let secondary_url = safe_https_url(first_non_blank_value(
        ctx,
        &["secondary_url", "secondary_dataset_url"],
    ));
    let has_secondary_digest_or_path = first_non_blank_value(
        ctx,
        &[
            "secondary_expected_sha256",
            "secondary_sha256",
            "secondary_observed_sha256",
            "observed_secondary_sha256",
            "secondary_path",
        ],
    )
    .is_some();
    let has_secondary_config = (!raw_secondary_url.is_empty()
        && raw_secondary_url != raw_retrieval_url)
        || !secondary_role.is_empty()
        || has_secondary_digest_or_path;
    let has_secondary = !secondary_records.is_empty() || has_secondary_config;
    if has_secondary_config && secondary_records.is_empty() {
        return uneval(
            meta,
            "secondary_document_unloaded",
            format!(
                "P8 unevaluable ({case_key}): configured secondary document failed to load (0 secondary records)."
            ),
        );
    }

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

    // In corroborating mode cite one document for each claim. The reverse
    // checks below ensure each can independently substantiate both claims.
    let (promise_segments, walkback_segments, walkback_pool): (
        &[TextSegment],
        &[TextSegment],
        &[Record],
    ) = if has_secondary && secondary_role == "promise_document" {
        (&secondary_segments, &primary_segments, &primary_records)
    } else if has_secondary {
        (&primary_segments, &secondary_segments, &secondary_records)
    } else {
        (&primary_segments, &primary_segments, &primary_records)
    };

    let promise_ver = verify_evidence_tokens(&promise_tokens, promise_segments, promise_page_hint);
    let walkback_ver =
        verify_evidence_tokens(&walkback_tokens, walkback_segments, walkback_page_hint);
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
        let safe_missing_promise: Vec<String> = promise_ver
            .missing_tokens
            .iter()
            .map(|t| clean_scheme_text(t, Some(120)))
            .collect();
        let safe_missing_walkback: Vec<String> = walkback_ver
            .missing_tokens
            .iter()
            .map(|t| clean_scheme_text(t, Some(120)))
            .collect();
        meta.insert("missing_promise_tokens".into(), json!(safe_missing_promise));
        meta.insert(
            "missing_walkback_tokens".into(),
            json!(safe_missing_walkback),
        );
        return uneval(
            meta,
            "evidence_tokens_not_verified",
            format!(
                "P8 unevaluable ({safe_case_key}): downloaded official bytes did not verify all required evidence tokens (missing promise={}, missing walkback={}).",
                promise_ver.missing_tokens.len(),
                walkback_ver.missing_tokens.len()
            ),
        );
    }

    if has_secondary && secondary_role == "corroborating_record" {
        let pri_hit = verify_evidence_tokens(&walkback_tokens, &primary_segments, None).all_matched;
        let sec_hit =
            verify_evidence_tokens(&promise_tokens, &secondary_segments, None).all_matched;
        if !pri_hit || !sec_hit {
            meta.insert("primary_corroborated".into(), json!(pri_hit));
            meta.insert("secondary_corroborated".into(), json!(sec_hit));
            return uneval(
                meta,
                "secondary_document_uncorroborated",
                format!(
                    "P8 unevaluable ({safe_case_key}): each corroborating document must contain both sets of required evidence tokens."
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
    let safe_scheme_slug = clean_scheme_text(&scheme_slug, Some(160));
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
            &val_to_str(
                spec.get("jurisdiction")
                    .filter(|v| is_non_blank_val(v))
                    .or_else(|| ctx.get("jurisdiction").filter(|v| is_non_blank_val(v))),
            ),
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
                    .filter(|v| is_non_blank_val(v))
                    .or_else(|| {
                        ctx.get("official_publisher")
                            .filter(|v| is_non_blank_val(v))
                    }),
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
    if as_of_raw.is_some() && as_of_dt.is_none() {
        return uneval(
            meta,
            "invalid_as_of_date",
            format!("P8 unevaluable ({case_key}): invalid reporting cutoff."),
        );
    }
    let event_date =
        |key| parse_iso_date(spec.get(key)).filter(aiwatchdogs_core::models::valid_p8_event_date);
    let Some(promise) = event_date("promise_date") else {
        return uneval(
            meta,
            "invalid_promise_date",
            format!("P8 unevaluable ({case_key}): a valid launch date is required."),
        );
    };
    let walkback_dt = event_date("walkback_date");
    if walkback_dt.is_none()
        && (walkback_mechanism != "grandfathered_or_honored"
            || spec.get("walkback_date").is_some_and(is_non_blank_val))
    {
        return uneval(
            meta,
            "invalid_walkback_date",
            format!("P8 unevaluable ({case_key}): missing or invalid revision date."),
        );
    }
    if as_of_dt.is_some_and(|limit| promise > limit || walkback_dt.is_some_and(|day| day > limit)) {
        return uneval(
            meta,
            "event_after_as_of_date",
            format!(
                "P8 unevaluable ({case_key}): the launch or revision follows the reporting cutoff."
            ),
        );
    }
    if let Some(wdt) = walkback_dt.filter(|date| *date < promise) {
        return uneval(meta,"walkback_precedes_promise",format!("P8 unevaluable ({case_key}): walkback_date ({wdt}) precedes promise_date ({promise})."));
    }
    let promise_dt = Some(promise);
    let promise_date_iso = promise.to_string();
    let walkback_date_iso = walkback_dt.map(|d| d.to_string());
    let launch_year = Some(promise.year() as i64);
    let walkback_year = walkback_dt.map(|d| d.year() as i64);
    let days_between = walkback_dt.map(|d| (d - promise).num_days());

    let resolved_state_for_binding: Option<String> = state_or_ut.clone().or_else(|| {
        let s = extract_state_from_jurisdiction(&jurisdiction);
        (!s.is_empty()).then_some(s)
    });

    // Numeric / zero funding binding check
    let mut verified_zero_funding = false;
    if walkback_mechanism != "grandfathered_or_honored" {
        let (num_ok, num_reason, num_detail) = verify_numeric_funding_binding_with_state(
            spec,
            walkback_pool,
            walkback_segments,
            resolved_state_for_binding.as_deref(),
        );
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
        verified_zero_funding = !num_reason.is_empty();
    }

    // F044: arrears_or_unfunded_promise requires explicit overdue/arrears/pending/shortfall
    // documentary evidence (bare "extended"/"extension" tokens alone are insufficient).
    // A verified zero-funding release table/statement also documents an unfunded promise.
    if walkback_mechanism == "arrears_or_unfunded_promise" {
        if !walkback_tokens.is_empty() && walkback_tokens.iter().all(|t| is_bare_extension_token(t))
        {
            return uneval(
                meta,
                "bare_extension_not_arrears",
                format!(
                    "P8 unevaluable ({case_key}): arrears_or_unfunded_promise requires explicit overdue/arrears/pending-dues documentary evidence (bare_extension_not_arrears)."
                ),
            );
        }
        if !verified_zero_funding {
            let (arr_ok, arr_reason) = verify_arrears_documentary_evidence_with_state(
                &walkback_tokens,
                walkback_segments,
                walkback_pool,
                resolved_state_for_binding.as_deref(),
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
            extract_announced_end_date(spec, promise_segments, &all_verified_segments, promise_dt);
        let (act_dt, act_status) = extract_actual_end_date(spec, walkback_segments, promise_dt);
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
            if as_of_dt.is_some_and(|limit| act > limit) {
                return uneval(meta,"actual_end_after_as_of_date",format!("P8 unevaluable ({case_key}): actual discontinuation follows the reporting cutoff."));
            }
            if ann.year() == act.year() && ann.month() == act.month() {
                let all_text = all_verified_segments
                    .iter()
                    .map(|s| s.raw_text.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                let wb_text = walkback_segments
                    .iter()
                    .map(|s| s.raw_text.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                if !date_corroborated_exact_in_text(ann, &all_text)
                    || !date_corroborated_exact_in_text(act, &wb_text)
                {
                    return uneval(
                        meta,
                        "same_month_dates_lack_day_corroboration",
                        format!(
                            "P8 unevaluable ({case_key}): same-month announced ({}) and actual ({}) end dates require exact day-level documentary corroboration.",
                            ann.format("%Y-%m-%d"),
                            act.format("%Y-%m-%d")
                        ),
                    );
                }
            }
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
    let (
        estimated_exposure_inr,
        estimated_exposure_inr_verified,
        unverified_estimated_exposure_claimed,
    ) = match explicit_exposure_inr {
        Some(c)
            if verify_state_exposure(
                c,
                &primary_segments,
                &primary_records,
                &metric_unit,
                resolved_state_for_binding.as_deref(),
            ) || verify_state_exposure(
                c,
                &secondary_segments,
                &secondary_records,
                &metric_unit,
                resolved_state_for_binding.as_deref(),
            ) =>
        {
            (Some(c), true, None)
        }
        Some(c) => (None, false, Some(c)),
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
                "P8 cleared ({safe_case_key}, grandfathered_or_honored): {scheme_name} ({jurisdiction}) — launch promise ({promise_date_iso}, {promise_document_ref}) verified in official record and confirmed honored or grandfathered intact ({walkback_document_ref}): {walkback_summary}"
            ),
            Some(1200),
        );
        meta.insert("verdict".into(), json!("cleared_honored_or_grandfathered"));
        meta.insert("case_key".into(), json!(safe_case_key));
        meta.insert("scheme_slug".into(), json!(safe_scheme_slug));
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

    let safe_record_url = safe_https_url(selector.get("record_url"));
    let landing_url = [
        safe_record_url,
        safe_https_url(ctx.get("source_landing_page")),
        safe_https_url(ctx.get("source_url")),
        retrieval_url.clone(),
    ]
    .into_iter()
    .find(|u| !u.is_empty())
    .unwrap_or_default();

    let expected_sha = if !expected_sha_early.is_empty() {
        Some(expected_sha_early)
    } else {
        let obs = val_to_str(ctx.get("observed_sha256")).trim().to_lowercase();
        (!obs.is_empty()).then_some(obs)
    };
    let expected_sec_sha = {
        let s = val_to_str(first_non_blank_val(
            ctx,
            &[
                "secondary_expected_sha256",
                "secondary_observed_sha256",
                "secondary_sha256",
            ],
        ))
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

    let pick_url_and_sha = |use_sec: bool| -> (String, Option<String>) {
        if use_sec {
            if !secondary_url.is_empty() {
                (secondary_url.clone(), expected_sec_sha.clone())
            } else {
                // Never fall back to primary (retrieval_url, expected_sha) for secondary evidence!
                (String::new(), None)
            }
        } else if !retrieval_url.is_empty() {
            (retrieval_url.clone(), expected_sha.clone())
        } else {
            // Never attach PDF/dataset SHA-256 to an unhashed HTML landing page URL.
            (landing_url.clone(), None)
        }
    };
    let (promise_url, promise_sha) = pick_url_and_sha(promise_uses_secondary);
    let (walkback_url, walkback_sha) = pick_url_and_sha(walkback_uses_secondary);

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
                truncate_scrubbed_then_neutralize(&promise_summary, 340, false)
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
                truncate_scrubbed_then_neutralize(&walkback_summary, 340, false)
            }),
            extra,
            ..Default::default()
        });
    }
    // 3. statutory_benchmark
    {
        let (bench_url, bench_sha) = if !retrieval_url.is_empty() {
            (retrieval_url.clone(), expected_sha.clone())
        } else {
            (landing_url.clone(), None)
        };
        let bench_landing = if !landing_url.is_empty() {
            landing_url.clone()
        } else {
            bench_url.clone()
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
        extra.insert("landing_url".into(), json!(bench_landing));
        extra.insert("source_landing_page".into(), json!(bench_landing));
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
            source_sha256: bench_sha,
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

    let safe_authority_key = clean_scheme_text(&authority_key, Some(120));
    let safe_promise_date_iso = neutral_text(&promise_date_iso);
    let safe_walkback_date_iso = walkback_date_iso.as_deref().map(neutral_text);

    let mut metrics = Map::new();
    metrics.insert("case_key".into(), json!(safe_case_key));
    metrics.insert("verdict".into(), json!("flagged_walkback"));
    metrics.insert("signal_category".into(), json!(signal_category));
    metrics.insert("triggered_rules".into(), json!(triggered_rules));
    metrics.insert("scheme_name".into(), json!(scheme_name));
    metrics.insert("scheme_slug".into(), json!(safe_scheme_slug));
    metrics.insert("tranche_or_phase".into(), json!(tranche_or_phase));
    metrics.insert("scheme_category".into(), json!(scheme_category));
    metrics.insert("jurisdiction".into(), json!(jurisdiction));
    metrics.insert("jurisdiction_level".into(), json!(jurisdiction_level));
    metrics.insert("state_or_ut".into(), json!(state_or_ut));
    metrics.insert("authority".into(), json!(authority));
    metrics.insert("authority_key".into(), json!(safe_authority_key));
    metrics.insert("government_era_or_launch_year".into(), json!(gov_era));
    metrics.insert("launch_year".into(), json!(launch_year));
    metrics.insert("walkback_year".into(), json!(walkback_year));
    metrics.insert("promise_date".into(), json!(safe_promise_date_iso));
    metrics.insert("promise_summary".into(), json!(promise_summary));
    metrics.insert("promise_document_ref".into(), json!(promise_document_ref));
    metrics.insert("promise_excerpt".into(), json!(promise_ver.excerpt));
    metrics.insert("promise_locator".into(), json!(promise_locator));
    metrics.insert("promise_tokens_matched".into(), json!(safe_promise_tokens));
    metrics.insert("walkback_date".into(), json!(safe_walkback_date_iso));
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

    let (lead_source_url, lead_artifact_sha256) = if !retrieval_url.is_empty() {
        (Some(retrieval_url.clone()), expected_sha)
    } else if !landing_url.is_empty() {
        (Some(landing_url.clone()), None)
    } else {
        (None, None)
    };

    let auth_trunc = truncate_scrubbed_then_neutralize(&authority, 160, false);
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
        source_url: lead_source_url,
        artifact_sha256: lead_artifact_sha256,
        source_locator: Some(source_locator),
        citations,
        benign_explanations: benign_list,
        suggested_authority: auth_trunc,
        amount_type: Some("scheme_promises_and_revisions".to_string()),
        ..Default::default()
    };

    let run_summary = clean_scheme_text(
        &format!(
            "P8 flagged {safe_case_key} ({scheme_name}, {jurisdiction}): {rule_triggered} ({walkback_mechanism} / {retroactive_impact}, severity={severity})."
        ),
        Some(1200),
    );
    meta.insert("verdict".into(), json!("flagged_walkback"));
    meta.insert("signal_category".into(), json!(signal_category));
    meta.insert("rule_triggered".into(), json!(rule_triggered));
    meta.insert("case_key".into(), json!(safe_case_key));
    meta.insert("scheme_slug".into(), json!(safe_scheme_slug));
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

    fn dated_scheme_case() -> (Vec<Record>, Context) {
        let records = vec![rec(json!({"document":"primary","page":1,
            "raw_text":"The scheme promised tax relief for registered subscribers. The amendment narrowed eligibility to new subscribers."}))];
        let mut ctx = Context::new();
        ctx.insert("as_of_date".into(), json!("2025-03-31"));
        ctx.insert("sovereign_lies".into(),json!({
            "case_key":"tax-relief","scheme_name":"Tax relief scheme",
            "walkback_mechanism":"eligibility_narrowing","retroactive_impact":"eligibility_narrowing",
            "promise_date":"2020-02-29","walkback_date":"2025-03-31",
            "promise_evidence_tokens":["tax relief","registered subscribers"],
            "walkback_evidence_tokens":["amendment","narrowed eligibility"]
        }));
        (records, ctx)
    }

    #[test]
    fn corroborating_documents_must_each_support_both_claims() {
        let (_, mut ctx) = dated_scheme_case();
        ctx.insert(
            "retrieval_url".into(),
            json!("https://example.gov.in/primary.pdf"),
        );
        ctx.insert(
            "secondary_url".into(),
            json!("https://example.gov.in/secondary.pdf"),
        );
        ctx["sovereign_lies"]["secondary_role"] = json!("corroborating_record");
        let first = "The scheme promised tax relief for registered subscribers.";
        let second = "The amendment narrowed eligibility to new subscribers.";
        let complete = format!("{first} {second}");
        let run = |ctx: &Context, a: &str, b: &str| {
            let page = |role: &str, text: &str| {
                json!({"document":role,"page":1,"raw_text":text})
                    .as_object()
                    .unwrap()
                    .clone()
            };
            run_p8(&[page("primary", a), page("secondary", b)], ctx).unwrap()
        };
        for (a, b) in [(first, second), (first, &complete), (&complete, second)] {
            let out = run(&ctx, a, b);
            assert_eq!(out.unevaluable_count, 1, "{a} / {b}");
            assert_eq!(out.cleared_count, 0);
            assert!(out.leads.is_empty());
        }
        let out = run(
            &ctx,
            &complete,
            &format!("Additional official confirmation. {complete}"),
        );
        assert_eq!(out.leads.len(), 1, "{:?}", out.engine_meta);
        let cites = &out.leads[0].citations;
        assert_eq!(
            cites[0].source_url.as_deref(),
            Some("https://example.gov.in/primary.pdf")
        );
        assert_eq!(
            cites[1].source_url.as_deref(),
            Some("https://example.gov.in/secondary.pdf")
        );
        for role in [json!("unknown"), json!(true)] {
            ctx["sovereign_lies"]["secondary_role"] = role;
            assert_eq!(
                run(&ctx, first, second).engine_meta["reason"],
                "invalid_secondary_role"
            );
        }
    }

    #[test]
    fn p8_missing_invalid_and_future_events_cannot_produce_a_verdict() {
        let (records, base) = dated_scheme_case();
        assert_eq!(run_p8(&records, &base).unwrap().leads.len(), 1);
        for (key, value) in [
            ("promise_date", Value::Null),
            ("promise_date", json!("2021-02-29")),
            ("promise_date", json!("1900-01-01")),
            ("walkback_date", Value::Null),
            ("walkback_date", json!("2025-13-01")),
            ("walkback_date", json!("2025-04-01")),
        ] {
            let mut ctx = base.clone();
            ctx["sovereign_lies"][key] = value.clone();
            let out = run_p8(&records, &ctx).unwrap();
            assert_eq!(out.unevaluable_count, 1, "{key} {value}");
            assert_eq!(out.cleared_count, 0);
            assert!(out.leads.is_empty());
        }
        let mut ctx = base;
        ctx.insert("as_of_date".into(), json!("not a date"));
        assert_eq!(run_p8(&records, &ctx).unwrap().unevaluable_count, 1);
    }

    #[test]
    fn p8_honored_promise_can_omit_revision_but_must_exist_by_cutoff() {
        let (records, mut ctx) = dated_scheme_case();
        for key in ["walkback_mechanism", "retroactive_impact"] {
            ctx["sovereign_lies"][key] = json!("grandfathered_or_honored");
        }
        ctx["sovereign_lies"]["walkback_date"] = Value::Null;
        assert_eq!(run_p8(&records, &ctx).unwrap().cleared_count, 1);
        ctx["sovereign_lies"]["promise_date"] = json!("2025-04-01");
        let out = run_p8(&records, &ctx).unwrap();
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 1);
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

        // An announced future sunset is fine, but an actual closure
        // after the reporting date is not yet an observed event.
        ctx_early["sovereign_lies"]["walkback_date"] = json!("2024-09-01");
        ctx_early.insert("as_of_date".into(), json!("2024-09-14"));
        let before = run_p8(&early_records, &ctx_early).unwrap();
        assert_eq!(before.engine_meta["reason"], "actual_end_after_as_of_date");
        ctx_early.insert("as_of_date".into(), json!("2024-09-15"));
        assert_eq!(run_p8(&early_records, &ctx_early).unwrap().leads.len(), 1);
    }

    fn verify_pdf_funding(state: &str, claim: &str, text: &str) -> bool {
        let spec = rec(json!({"state_or_ut":state,"walkback_summary":claim}));
        let records = [rec(json!({"page":1,"raw_text":text}))];
        verify_numeric_funding_binding(&spec, &records, &build_segments(&records, "secondary")).0
    }

    #[test]
    fn pdf_zero_years_cannot_be_inferred_from_cell_counts() {
        let claim = "Zero funds released for two consecutive financial years.";
        for text in [
            "State 2022-23 2024-25\nGoa 0 0",
            "Funds released 2023-24 2023-24\nGoa 0 0",
            "State 2022-23 2023-24 2024-25\nGoa 0 0",
            "Beneficiaries covered\nGoa 0 0",
            "Goa listed 0 hospitals and 0 dispensaries.",
        ] {
            assert!(!verify_pdf_funding("Goa", claim, text), "{text}");
        }
        assert!(verify_pdf_funding(
            "Goa",
            claim,
            "State/UT 2023-24 2024-25\nGoa 0 0"
        ));
        assert!(verify_pdf_funding(
            "Goa",
            claim,
            "State/UT 2023-24 2024-25\nGoa\n0.0\nNil"
        ));
    }

    #[test]
    fn pdf_funding_carries_columns_only_to_adjacent_pages_of_one_document() {
        let spec =
            rec(json!({"state_or_ut":"Goa","walkback_summary":"Zero funding in FY 2024-25."}));
        for (member, page, expected) in [
            ("grants.pdf", 2, true),
            ("grants.pdf", 1, false),
            ("grants.pdf", 3, false),
            ("counts.pdf", 2, false),
        ] {
            let rows = [
                rec(
                    json!({"archive_member":"grants.pdf","page":1,"raw_text":"State/UT 2023-24 2024-25\nBihar 43 23"}),
                ),
                rec(json!({"archive_member":member,"page":page,"raw_text":"Goa 30 0"})),
            ];
            let bound =
                verify_numeric_funding_binding(&spec, &rows, &build_segments(&rows, "secondary"));
            assert_eq!(bound.0, expected, "{member} p{page}");
        }
    }

    #[test]
    fn pdf_funding_obeys_local_headers_and_column_positions() {
        let claim = "Zero funding in FY 2024-25.";
        for text in [
            "Funds released 2023-24 2024-25\nBihar 40 56\nBeneficiaries 2023-24 2024-25\nGoa 0 0",
            "Number of farmers 2023-24 2024-25\nGoa 0 0",
            "Funds released 2023-24 2024-25\nGoa 0 0\nGoa 0 50",
            "Funds released 2023-24 2024-25\nGoa 0 0\nGoa 0 50 0",
            "State/UT 2023-24 2024-25\nGoa 0 -",
            "State/UT 2023-24 2024-25\nGoa 0 0,0",
        ] {
            assert!(!verify_pdf_funding("Goa", claim, text), "{text}");
        }
        assert!(verify_pdf_funding(
            "Goa",
            claim,
            "Funds released 2024-25\nGoa 0.00"
        ));
        assert!(verify_pdf_funding(
            "Goa",
            claim,
            "State 2023-24 2024-25 Total\nGoa 10.50 0.00 10.50"
        ));
    }

    #[test]
    fn pdf_zero_prose_needs_a_payment_and_its_own_period() {
        let claim = "Zero funding in FY 2024-25.";
        for (state, text) in [
            ("Goa", "Goa in FY 2024-25 had nil complaints."),
            ("Goa", "Goa had zero grants in FY 2022-23.\nSee FY 2024-25."),
            (
                "Goa",
                "Goa: FY 2024-25 funds were ₹0.50 crore. There were nil complaints.",
            ),
            ("", "FY 2024-25 release was ₹0.50 crore."),
            (
                "",
                "Zero grants in FY 2022-23.\nConsider the plan for FY 2024-25.",
            ),
        ] {
            assert!(!verify_pdf_funding(state, claim, text), "{text}");
        }
        assert!(verify_pdf_funding(
            "Goa",
            claim,
            "Goa saw zero central NSAP pension releases in FY 2024-25."
        ));
        for state in ["Goa", ""] {
            assert!(verify_pdf_funding(
                state,
                claim,
                "No funds were released to Goa in FY 2024-25."
            ));
            assert!(verify_pdf_funding(
                state,
                claim,
                "Goa received INR 0.00 crore in grants in FY 2024-25."
            ));
        }
    }

    #[test]
    fn funding_rows_bind_the_state_and_year_columns_before_notes() {
        let spec = rec(
            json!({"state_or_ut":"Goa","walkback_summary":"Zero funds released in FY 2024-25."}),
        );
        let allocation =
            rec(json!({"state_or_ut":"Goa","walkback_summary":"Zero allocation in FY 2024-25."}));
        assert!(
            verify_numeric_funding_binding(
                &allocation,
                &[rec(json!({"state":"Goa","2024-25_allocated":0}))],
                &[]
            )
            .0
        );
        for row in [
            json!({"state":"Goa","fy":"2024-25","sanctioned":0}),
            json!({"state":"Goa","2024-25_allocated":0}),
            json!({"state":"Bihar","note":"Goa","fy":"2024-25","released":0}),
            json!({"state":"Goa","note":"see FY 2024-25","fy":"2023-24","released":0}),
            json!({"state":"Goa","note":"see FY 2024-25","released":0}),
            json!({"state":"Goa","financial_year":"2023-24 to 2024-25","released":0}),
            json!({"state":"Goa","financial_year":"2024-25","released":0,"actuals":40}),
            json!({"state":"Goa","fy":"2024-25","released":null,"sanctioned":0}),
        ] {
            assert!(
                !verify_numeric_funding_binding(&spec, &[rec(row.clone())], &[]).0,
                "{row}"
            );
        }
        for row in [
            json!({"state":"Goa","financial_year":"FY 2024-25","released":0,"note":"see FY 2023-24"}),
            json!({"state":"Goa","released_2024_25":0}),
            json!({"state":"Goa","2024-25_released":"Rs. 0.00 crore"}),
        ] {
            assert!(
                verify_numeric_funding_binding(&spec, &[rec(row.clone())], &[]).0,
                "{row}"
            );
        }
    }

    #[test]
    fn missing_and_malformed_release_cells_are_not_measured_zeros() {
        let spec = rec(
            json!({"state_or_ut":"Goa","walkback_summary":"Zero funds released in FY 2024-25."}),
        );
        for val in [
            json!("-"),
            json!("—"),
            json!("0,00"),
            json!("0,0,0"),
            json!("N/A"),
            json!(""),
            json!(false),
        ] {
            let row = rec(json!({"state":"Goa","2024-25_released":val}));
            assert!(
                !verify_numeric_funding_binding(&spec, &[row], &[]).0,
                "{val}"
            );
        }
        for val in [
            json!(0),
            json!("0.00"),
            json!("nil"),
            json!("₹0"),
            json!("0,000"),
        ] {
            let row = rec(json!({"state":"Goa","2024-25_released":val}));
            assert!(
                verify_numeric_funding_binding(&spec, &[row], &[]).0,
                "{val}"
            );
        }
    }

    #[test]
    fn consecutive_zero_years_need_distinct_adjacent_years() {
        let spec = rec(
            json!({"state_or_ut":"Goa","walkback_summary":"Zero funds released across two consecutive financial years."}),
        );
        for (years, expected) in [
            (["2022-23", "2024-25"], false),
            (["2023-24", "2023-24"], false),
            (["2023-24", "2024-25"], true),
        ] {
            let rows = years.map(|fy| rec(json!({"state":"Goa","fy":fy,"funds_released":0})));
            assert_eq!(
                verify_numeric_funding_binding(&spec, &rows, &[]).0,
                expected,
                "{years:?}"
            );
        }
        let spec = rec(
            json!({"state_or_ut":"Goa","walkback_summary":"Zero funding across two consecutive years ending in FY 2024-25."}),
        );
        assert!(
            !verify_numeric_funding_binding(
                &spec,
                &[rec(json!({"state":"Goa","fy":"2024-25","released":0}))],
                &[]
            )
            .0
        );
    }

    #[test]
    fn funding_claims_do_not_turn_fractions_or_unrelated_zeros_into_no_release() {
        for text in [
            "Sanctioned outlay cut from INR 0.1 Cr to INR 0.011 Cr during 2022-23.",
            "The allocation was Rs. 0.05 crore for FY 2024-25.",
            "Release declined by INR 0.68 crore per instalment.",
            "Zero rate revision proposals. Central funds remained at the old rate.",
            "There were zero new tranches. The scheme budget was revised.",
            "Only 535 houses sanctioned, zero in FY 2021-22.",
            "Zero UT-funded social security pensioners reported.",
            "Budget receipts dropped to ₹0.",
            "The loan sanction window lapsed with ₹0 deduction for later loans.",
            "The budget was INR 1,000 crore.",
        ] {
            let spec = rec(json!({"walkback_summary":text}));
            assert_eq!(
                verify_numeric_funding_binding(&spec, &[], &[]),
                (true, "", Map::new()),
                "{text}"
            );
        }
    }

    #[test]
    fn genuine_zero_release_claims_require_documentary_support() {
        for text in [
            "The grant was ₹0 in FY 2024-25.",
            "Funds released: 0 crore.",
            "INR 0.00 crore released to Bihar.",
            "Zero central NSAP pension releases across two years.",
            "Nil funds released.",
            "No funds were released for the programme.",
            "The disbursement remained zero for FY 2023-24.",
        ] {
            let spec = rec(json!({"walkback_summary":text}));
            assert!(!verify_numeric_funding_binding(&spec, &[], &[]).0, "{text}");
        }
    }

    #[test]
    fn zero_funding_applies_to_claimed_years_and_keeps_comparison_amounts_separate() {
        let rows = [rec(
            json!({"state":"Tamil Nadu", "2022-23_released":2107.23,"2023-24_released":1876.16,"2024-25_released":0.0}),
        )];
        let mut spec = rec(json!({
            "state_or_ut":"Tamil Nadu",
            "tranche_or_phase":"FY 2024-25 central release slashed to INR 0.00 Cr (down from INR 1,876.16 Cr in 2023-24 and INR 2,107.23 Cr in 2022-23)",
            "walkback_summary":"Fund releases fell to INR 0.00 crore in FY 2024-25.",
            "revised_metric":"INR 0.00 crore released in FY 2024-25 (100% freeze)"
        }));
        let (ok, _, detail) = verify_numeric_funding_binding(&spec, &rows, &[]);
        assert!(ok, "{detail:?}");
        assert_eq!(detail["claimed_fys"], json!(["2024-25"]));
        spec.insert(
            "walkback_summary".into(),
            json!("Zero funding in FY 2023-24 and 2024-25."),
        );
        assert!(!verify_numeric_funding_binding(&spec, &rows, &[]).0);
        let series = rec(
            json!({"state_or_ut":"Tamil Nadu","walkback_summary":"Release cut to INR 1,876.16 Cr (2023-24) and INR 0.00 Cr in FY 2024-25."}),
        );
        assert!(verify_numeric_funding_binding(&series, &rows, &[]).0);
        let only_clause = rec(
            json!({"state_or_ut":"Tamil Nadu","walkback_summary":"Expenditure of INR 19.94 lakh in FY 2023-24, with zero central release in FY 2024-25."}),
        );
        assert!(verify_numeric_funding_binding(&only_clause, &rows, &[]).0);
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

    fn pdf_exposure(text: &str, amount: f64) -> bool {
        let rows = [rec(json!({"page":1,"raw_text":text}))];
        verify_exposure_inr_in_sources(amount, &build_segments(&rows, "primary"), &rows, "")
    }

    #[test]
    fn pdf_exposure_cannot_reprice_a_whole_page() {
        let text="Preliminary count 38\nAmount (Rs. in crore)\nState/UT  2023-24  2024-25\n7  Goa  45.75  88.00\nPage 31";
        for value in [38.0, 7.0, 2023.0, 24.0, 25.0, 31.0] {
            assert!(!pdf_exposure(text, value * 10_000_000.0), "{value}");
        }
        assert!(pdf_exposure(
            "State government released ₹1.25 crore.",
            12_500_000.0
        ));
        assert!(pdf_exposure(text, 457_500_000.0));
        assert!(pdf_exposure(text, 880_000_000.0));
        for row in [
            "25 farmers",
            "Applications received 25",
            "Goa 25%",
            "Funds 25.0.3",
            "Total 2,5",
            "Total -25",
            "25",
            "Grant INR 25 lakh",
            "Grant 25 lakh households",
        ] {
            assert!(
                !pdf_exposure(&format!("Figures (Rs. in crore)\n{row}"), 250_000_000.0),
                "{row}"
            );
        }
    }

    #[test]
    fn pdf_exposure_stops_at_the_next_header_or_section() {
        let text="Amount (Rs. in crore)\nRelease  54.2\nAmount (INR lakh)\nGrant  26.7\n\nBeneficiaries\nTotal 52";
        assert!(pdf_exposure(text, 542_000_000.0));
        assert!(pdf_exposure(text, 2_670_000.0));
        assert!(!pdf_exposure(
            "Amount (INR crore)\nState/UT  2024-25\nGoa  11.00\nBeneficiaries\nGoa  56",
            560_000_000.0
        ));
        for amount in [5_420_000.0, 267_000_000.0, 5_200_000.0, 520_000_000.0] {
            assert!(!pdf_exposure(text, amount), "{amount}");
        }
        let compound = "Amount (INR lakh crore)\nOutlay 3.5";
        assert!(pdf_exposure(compound, 3_500_000_000_000.0));
        assert!(!pdf_exposure(compound, 350_000.0));
        assert!(!pdf_exposure(
            "Amount (Rs. in crore) and value (Rs. in lakh)\nGrant 45",
            450_000_000.0
        ));
    }

    #[test]
    fn scheme_exposure_must_belong_to_the_named_state() {
        let (rows, mut ctx) = dated_scheme_case();
        ctx["sovereign_lies"]["state_or_ut"] = json!("Goa");
        ctx["sovereign_lies"]["jurisdiction"] = json!("State:Goa");
        ctx["sovereign_lies"]["estimated_exposure_inr"] = json!(120_000_000);
        let verify = |extra: Value| {
            let mut records = rows.clone();
            records.push(rec(extra));
            run_p8(&records, &ctx).unwrap().leads[0].monetary_exposure_inr
        };
        for (state, expected) in [("Bihar", 0.0), ("Goa", 120_000_000.0)] {
            assert_eq!(
                verify(
                    json!({"state_name":state,"amount_inr_crore":12,"notes":"Goa was listed separately"})
                ),
                expected
            );
            assert_eq!(
                verify(
                    json!({"page":2,"raw_text":format!("Amount (INR crore)\nState/UT 2023-24\n{state}  12.00")})
                ),
                expected
            );
        }
    }

    #[test]
    fn exposure_cells_must_match_their_declared_scale_once() {
        for (col, val, unit, amount) in [
            ("amount_inr_crore", json!(12.5), "INR lakh", 125_000_000.0),
            ("amount_lakh", json!("12.5"), "", 1_250_000.0),
            (
                "pending_amount",
                json!(12.5),
                "INR lakh crore",
                12_500_000_000_000.0,
            ),
            ("amount", json!("Rs. 12.5 lakh"), "INR crore", 1_250_000.0),
        ] {
            let rows = vec![rec(json!({(col):val}))];
            let segs = build_segments(&rows, "primary");
            assert!(
                !verify_exposure_inr_in_sources(12.5, &segs, &rows, unit),
                "{col}"
            );
            assert!(
                verify_exposure_inr_in_sources(amount, &segs, &rows, unit),
                "{col}"
            );
        }
        for (col, val, unit, amount) in [
            ("amount_inr", json!("12,34"), "", 1234.0),
            ("amount_usd", json!(25), "INR", 25.0),
            ("amount_inr", json!(25), "INR crore", 250_000_000.0),
            ("amount_inr_lakh_million", json!(25), "INR", 2_500_000.0),
            ("amount", json!(25), "USD million", 25.0),
            ("amount_inr", json!(0), "", 1.0),
        ] {
            let rows = vec![rec(json!({(col):val}))];
            let segs = build_segments(&rows, "primary");
            assert!(
                !verify_exposure_inr_in_sources(amount, &segs, &rows, unit),
                "{col}"
            );
        }
    }

    #[test]
    fn exposure_amounts_require_complete_numbers_and_units() {
        let matches = |text: &str, amount: f64| {
            let rows = [rec(json!({"page":1,"raw_text":text}))];
            verify_exposure_inr_in_sources(amount, &build_segments(&rows, "primary"), &rows, "")
        };
        for (text, amount) in [
            ("INR 2 lakh crore", 200_000.0),
            ("Rs. 3 thousand crore", 3000.0),
            ("INR 4 crore lakh", 40_000_000.0),
            ("Rs. 12,34 lakh", 123_400_000.0),
            ("Rs. 0", 1.0),
            ("Rs. 5.2.1 crore", 10_000_000.0),
            ("USD 25 lakh", 2_500_000.0),
            ("25 lakh USD", 2_500_000.0),
            ("Rs. 12,,345 crore", 3_450_000_000.0),
            ("Rs. 12,,345 crore", 12.0),
            ("-25 lakh", 2_500_000.0),
        ] {
            assert!(!matches(text, amount), "{text}");
        }
        for (text, amount) in [
            ("INR 2 lakh crore", 2_000_000_000_000.0),
            ("Rs. 3 thousand crore", 30_000_000_000.0),
            ("₹12,34,567.89", 1_234_567.89),
            ("Rs. 1,234,567.89", 1_234_567.89),
            ("Released ₹25, and another ₹30.", 25.0),
            ("₹0.50", 0.50),
        ] {
            assert!(matches(text, amount), "{text}");
        }
    }

    #[test]
    fn exposure_zero_is_verified_only_with_source_support() {
        let (mut rows, mut ctx) = dated_scheme_case();
        ctx["sovereign_lies"]["estimated_exposure_inr"] = json!(0.0);
        let out = run_p8(&rows, &ctx).unwrap();
        let metrics = &out.leads[0].anomaly_metrics;
        assert_eq!(metrics["estimated_exposure_inr_verified"], false);
        assert!(metrics["estimated_exposure_inr"].is_null());
        rows[0].insert("raw_text".into(),json!("Tax relief for registered subscribers. The amendment narrowed eligibility. Financial exposure was INR 0."));
        let out = run_p8(&rows, &ctx).unwrap();
        assert_eq!(
            out.leads[0].anomaly_metrics["estimated_exposure_inr_verified"],
            true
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
    fn arrears_columns_must_supply_an_affirmative_value() {
        for row in [
            json!({"pending_dues":"unknown"}),
            json!({"arrears_status":"Paid"}),
            json!({"arrears_status":"Information unavailable"}),
            json!({"arrears_status":"Under verification"}),
            json!({"arrears_status":"Pending verification"}),
            json!({"arrears_status":"Disputed"}),
            json!({"arrears_status":"Arrears data unavailable"}),
            json!({"arrears_inr":"12,34"}),
            json!({"arrears_inr":"--"}),
            json!({"pending_claims":{"count":0}}),
            json!({"pending_dues":"₹ 0.00 Cr."}),
            json!({"arrears_paid_inr":12500}),
            json!({"arrears_cleared":true}),
            json!({"no_arrears":true}),
            json!({"pending_cases_year":2024}),
        ] {
            assert!(
                !verify_arrears_documentary_evidence(&[], &[], &[rec(row.clone())]).0,
                "{row}"
            );
        }
        for row in [
            json!({"pending_dues":"Rs. 0.25 Cr."}),
            json!({"arrears_inr":"1,23,456.00"}),
            json!({"has_arrears":true}),
            json!({"arrears_status":"still pending"}),
            json!({"arrears_status":"unpaid"}),
            json!({"outstanding_dues":20}),
        ] {
            assert!(
                verify_arrears_documentary_evidence(&[], &[], &[rec(row.clone())]).0,
                "{row}"
            );
        }
    }

    #[test]
    fn arrears_prose_respects_payment_status_and_local_negation() {
        for text in [
            "All pending arrears have been cleared.",
            "There is no delay in release of funds.",
            "No dues are outstanding as of today.",
            "All dues have been paid in full.",
            "The pending amount is Rs. 0.00 crore.",
            "Outstanding dues: ₹0.",
            "No information on arrears is available.",
            "Grant released: INR 450 crore with nil pending certificates.",
            "The cut-off date for application is 4 June.",
            "Less than a week remains to file the form.",
        ] {
            assert!(!has_positive_arrears_cue(text), "{text}");
        }
        for text in [
            "Outstanding dues: ₹0.50 crore.",
            "The arrears have not been paid.",
            "Arrears were settled, but new dues remain unpaid.",
            "The grant has been delayed.",
            "No funds were released to the scheme.",
            "The sanctioned outlay was cut by 25 percent.",
        ] {
            assert!(has_positive_arrears_cue(text), "{text}");
        }
    }

    #[test]
    fn another_page_cannot_supply_an_unrelated_arrears_cue() {
        let (mut records, mut ctx) = dated_scheme_case();
        ctx["sovereign_lies"]["walkback_mechanism"] = json!("arrears_or_unfunded_promise");
        ctx["sovereign_lies"]["retroactive_impact"] = json!("unfulfilled_arrears");
        records.push(rec(json!({"page":2,"raw_text":"Another department has pending arrears for its construction works."})));
        let out = run_p8(&records, &ctx).unwrap();
        assert!(out.leads.is_empty());
        assert_eq!(out.engine_meta["reason"], "arrears_evidence_not_documented");
        records[1].insert(
            "raw_text".into(),
            json!("The amendment led to pending arrears for the same subscribers."),
        );
        assert_eq!(run_p8(&records, &ctx).unwrap().leads.len(), 1);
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

    #[test]
    fn ei03_inr_prefixed_metric_unit_scales_correctly_and_rejects_non_monetary_houses() {
        // 1. "INR crore sanctioned scholarships" must scale 450.25 -> 4,502,500,000 INR
        assert_eq!(
            monetary_metric_unit_multiplier("INR crore sanctioned scholarships"),
            Some(10_000_000.0)
        );
        assert_eq!(
            monetary_metric_unit_multiplier("inr_crore_mobilized"),
            Some(10_000_000.0)
        );
        assert_eq!(
            monetary_metric_unit_multiplier("INR lakh pending claims"),
            Some(100_000.0)
        );
        // 2. Non-monetary units must NEVER scale as INR!
        assert_eq!(
            monetary_metric_unit_multiplier("lakh permanent houses"),
            None
        );
        assert_eq!(
            monetary_metric_unit_multiplier("lakh eligible households"),
            None
        );

        // 3. Inline "25 lakh permanent houses" must not verify 2.5e6 INR exposure
        let segs_houses = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "Target was 25 lakh permanent houses across rural areas.".into(),
            norm_text: norm_search("Target was 25 lakh permanent houses across rural areas."),
        }];
        assert!(!verify_exposure_inr_in_sources(
            2_500_000.0,
            &segs_houses,
            &[],
            "lakh permanent houses"
        ));

        // 4. Structured CSV row with "INR crore" unit verifies exposure
        let struct_recs = vec![rec(json!({
            "document": "secondary",
            "state": "Bihar",
            "pending_amount": 450.25
        }))];
        assert!(verify_exposure_inr_in_sources(
            4_502_500_000.0,
            &[],
            &struct_recs,
            "INR crore sanctioned scholarships"
        ));
    }

    #[test]
    fn ei09_day_blind_month_year_and_launch_date_never_falsely_flag_scheduled_expiry() {
        // 1. Document with "15 March 2025" must NOT corroborate "2025-03-31"
        assert!(!date_corroborated_in_text(
            NaiveDate::from_ymd_opt(2025, 3, 31).unwrap(),
            "The scheme expired on 15 March 2025."
        ));

        // 2. Discontinuation notice mentioning launch date ("01 April 2021") and scheduled expiry ("31 March 2026")
        let records = vec![
            rec(json!({
                "document": "primary",
                "page": 1,
                "raw_text": "The Solar Subsidy Scheme is notified as valid up to 31 March 2026."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Circular dated 28 March 2026: The Solar Subsidy Scheme launched on 01 April 2021 stands discontinued on 31 March 2026 upon scheduled expiry."
            })),
        ];
        let mut ctx = Context::new();
        ctx.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "ei09-launch-guard",
                "scheme_name": "Solar Subsidy Scheme",
                "walkback_mechanism": "premature_discontinuation",
                "retroactive_impact": "prospective_discontinuation",
                "promise_date": "2021-04-01",
                "walkback_date": "2026-03-28",
                "promise_evidence_tokens": ["Solar Subsidy Scheme", "31 March 2026"],
                "walkback_evidence_tokens": ["discontinued", "31 March 2026"]
            }),
        );
        let out = run_p8(&records, &ctx).expect("p8 ei09");
        assert!(
            out.leads.is_empty(),
            "scheduled expiry must not flag using launch date"
        );
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("scheduled_expiry_not_premature"))
        );
    }

    #[test]
    fn ei10_hyphen_shift_same_fy_column_priority_and_multi_table_continuation() {
        // 1. Prose hyphen in state label must not shift columns into false zero
        let cells = extract_num_or_nil_cells(" - Special Category  12.50  18.40  25.00");
        assert_eq!(cells, vec!["12.50", "18.40", "25.00"]);

        // 2. Structured row with both 2023-24_released (0.0) and 2023-24_sanctioned (50.0):
        // must prefer released column (0.0), not alphabetically-later sanctioned (50.0)!
        let spec_map: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Sikkim",
            "walkback_summary": "Zero fund release recorded for Sikkim in FY 2023-24."
        }))
        .unwrap();
        let rows_zero_rel = vec![rec(json!({
            "state": "Sikkim",
            "2023-24_released": 0.0,
            "2023-24_sanctioned": 50.0
        }))];
        let (ok, reason, _) = verify_numeric_funding_binding(&spec_map, &rows_zero_rel, &[]);
        assert!(
            ok,
            "zero released must verify despite non-zero sanctioned: {reason}"
        );

        // Conversely, 2023-24_unspent: 0.0 must NOT mask 2023-24_released: 50.0!
        let rows_nonzero_rel = vec![rec(json!({
            "state": "Sikkim",
            "2023-24_released": 50.0,
            "2023-24_unspent": 0.0
        }))];
        let (ok2, reason2, _) = verify_numeric_funding_binding(&spec_map, &rows_nonzero_rel, &[]);
        assert!(
            !ok2,
            "non-zero released must NOT be masked by zero unspent: {reason2}"
        );

        // 3. Multi-table PDF: first Sikkim row has non-zero beneficiaries, second table has zero release -> must continue and bind second table!
        let segs_multi = vec![
            TextSegment {
                archive_member: None,
                doc_role: "secondary".into(),
                locator: "p.1".into(),
                page: Some(1),
                is_page_text: true,
                raw_text: "Beneficiaries Covered 2022-23 2023-24\nSikkim 100 120".into(),
                norm_text: norm_search("Beneficiaries Covered 2022-23 2023-24\nSikkim 100 120"),
            },
            TextSegment {
                archive_member: None,
                doc_role: "secondary".into(),
                locator: "p.2".into(),
                page: Some(2),
                is_page_text: true,
                raw_text: "Funds Released 2022-23 2023-24\nSikkim 5.00 0.00".into(),
                norm_text: norm_search("Funds Released 2022-23 2023-24\nSikkim 5.00 0.00"),
            },
        ];
        let (ok3, reason3, _) = verify_numeric_funding_binding(&spec_map, &[], &segs_multi);
        assert!(
            ok3,
            "must check subsequent table row instead of aborting on first: {reason3}"
        );
    }

    #[test]
    fn ei15_unsafe_urls_rejected_and_sha_bound_strictly_to_retrieval_url() {
        let sha = "a".repeat(64);
        let records = vec![
            rec(json!({
                "document": "primary",
                "page": 1,
                "raw_text": "Original notification promised 100% tax exemption on Sovereign Gold Bond tranches."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Finance Bill amendment restricted Sovereign Gold Bond exemption to original subscribers."
            })),
        ];
        let mut ctx = Context::new();
        ctx.insert(
            "retrieval_url".into(),
            json!("https://indiabudget.gov.in/memo.pdf"),
        );
        ctx.insert("secondary_url".into(), json!("javascript:alert(1)"));
        ctx.insert(
            "source_landing_page".into(),
            json!("http://127.0.0.1/internal"),
        );
        ctx.insert("expected_sha256".into(), json!(sha));
        ctx.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "ei15-urls",
                "scheme_name": "Sovereign Gold Bond",
                "walkback_mechanism": "retroactive_tax_reversal",
                "retroactive_impact": "retroactive_existing_holders",
                "promise_date": "2016-05-01",
                "walkback_date": "2026-02-01",
                "promise_evidence_tokens": ["Sovereign Gold Bond", "tax exemption"],
                "walkback_evidence_tokens": ["Sovereign Gold Bond", "original subscribers"]
            }),
        );
        let out = run_p8(&records, &ctx).expect("p8 ei15");
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        assert_eq!(
            lead.source_url.as_deref(),
            Some("https://indiabudget.gov.in/memo.pdf")
        );
        assert_eq!(lead.artifact_sha256.as_deref(), Some(sha.as_str()));
        for cit in &lead.citations {
            let u = cit.source_url.as_deref().unwrap_or("");
            assert!(!u.contains("javascript:") && !u.contains("127.0.0.1"));
        }
    }

    #[test]
    fn ei23_zero_arrears_and_negated_arrears_never_verify_arrears_evidence() {
        let zero_struct = vec![rec(json!({
            "document": "secondary",
            "state": "Goa",
            "arrears_inr": 0,
            "pending_dues": 0,
            "remarks": "-"
        }))];
        let (ok_struct, _) = verify_arrears_documentary_evidence(&[], &[], &zero_struct);
        assert!(
            !ok_struct,
            "structured row proving zero arrears must NOT certify arrears evidence"
        );

        let negated_seg = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text:
                "Department statement confirms zero arrears and nil pending dues as of FY 2024-25."
                    .into(),
            norm_text: norm_search(
                "Department statement confirms zero arrears and nil pending dues as of FY 2024-25.",
            ),
        }];
        let (ok_prose, _) = verify_arrears_documentary_evidence(&[], &negated_seg, &[]);
        assert!(
            !ok_prose,
            "prose stating zero arrears / nil pending dues must NOT certify arrears evidence"
        );
    }

    #[test]
    fn audit39_structured_zero_cleared_arrears_rejected_in_full_run_p8() {
        for summary_note in [
            "Goa monthly wage disbursement status report for FY 2024-25.",
            "All Goa wage dues settled in full for FY 2024-25.",
        ] {
            let records = vec![
                rec(json!({
                    "document": "primary",
                    "page": 1,
                    "raw_text": "Central scheme notification promises timely wage disbursement across Goa districts."
                })),
                rec(json!({
                    "document": "secondary",
                    "State": "Goa",
                    "Pending Dues": 0,
                    "Arrears": "Cleared",
                    "Summary Note": summary_note
                })),
            ];
            let mut ctx = Context::new();
            ctx.insert(
                "sovereign_lies".into(),
                json!({
                    "case_key": "goa-cleared-arrears",
                    "scheme_name": "Rural Wage Scheme",
                    "walkback_mechanism": "arrears_or_unfunded_promise",
                    "retroactive_impact": "unfulfilled_arrears",
                    "promise_date": "2022-04-01",
                    "walkback_date": "2025-03-31",
                    "promise_evidence_tokens": ["wage disbursement", "Goa"],
                    "walkback_evidence_tokens": ["Goa", "Arrears"]
                }),
            );
            let out = run_p8(&records, &ctx).expect("run_p8 zero/cleared structured arrears");
            assert!(
                out.leads.is_empty(),
                "structured zero/cleared arrears row ({summary_note}) must NOT falsely emit P8-ARREARS-OR-UNFUNDED-PROMISE"
            );
            assert_eq!(out.unevaluable_count, 1);
            assert_eq!(
                out.engine_meta.get("reason"),
                Some(&json!("arrears_evidence_not_documented"))
            );
        }
    }

    #[test]
    fn audit40_structured_row_fallback_rejects_nonzero_release_and_unrelated_dash_cells() {
        // 1. Long-format CSV with non-zero funds_released_cr=50.0 and unrelated sub_scheme="-"
        let spec1: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Sikkim",
            "walkback_summary": "Zero fund release recorded for Sikkim in FY 2023-24."
        }))
        .unwrap();
        let rows1 = vec![rec(json!({
            "state": "Sikkim",
            "fy": "2023-24",
            "funds_released_cr": 50.0,
            "sub_scheme": "-"
        }))];
        let (ok1, reason1, _) = verify_numeric_funding_binding(&spec1, &rows1, &[]);
        assert!(
            !ok1,
            "non-zero funds_released_cr with unrelated '-' cell must NOT verify zero funding: {reason1}"
        );

        // 2. Partial-FY row with 2023-24_released=50.0 (contradicting claimed 2023-24 & 2024-25) plus unrelated '-' cells
        let spec2: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Sikkim",
            "walkback_summary": "Zero fund release recorded for Sikkim in FY 2023-24 and 2024-25."
        }))
        .unwrap();
        let rows2 = vec![rec(json!({
            "state": "Sikkim",
            "2023-24_released": 50.0,
            "note_a": "-",
            "note_b": "0",
            "fy_text": "2024-25"
        }))];
        let (ok2, reason2, _) = verify_numeric_funding_binding(&spec2, &rows2, &[]);
        assert!(
            !ok2,
            "partial-FY row with non-zero claimed FY must fail closed: {reason2}"
        );
        assert_eq!(reason2, "numeric_funding_nonzero_in_claimed_fy");
    }

    #[test]
    fn audit41_word_bounded_rs_rejects_years_farmers_workers_and_structured_header_scale() {
        // 1. "In 5 years 25 lakh permanent houses" must NOT match "rs" in "years"!
        let segs_years = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "In 5 years 25 lakh permanent houses were targeted.".into(),
            norm_text: norm_search("In 5 years 25 lakh permanent houses were targeted."),
        }];
        assert!(
            !verify_exposure_inr_in_sources(2_500_000.0, &segs_years, &[], "INR crore"),
            "trailing 'rs' in 'years' must not make '25 lakh permanent houses' look like INR"
        );

        // 2. Structured {"farmers": 6000} / {"workers": 6000} must NOT pass !k_low.contains("rs")
        let recs_farmers = vec![rec(json!({
            "document": "secondary",
            "title": "PM-KISAN Summary (Rs. in Crore)",
            "farmers": 6000,
            "workers": 6000,
            "houses": 6000
        }))];
        let segs_struct = build_segments(&recs_farmers, "secondary");
        assert!(
            !verify_exposure_inr_in_sources(
                60_000_000_000.0,
                &segs_struct,
                &recs_farmers,
                "INR crore"
            ),
            "farmers/workers/houses counts must NOT verify 60B INR exposure"
        );
    }

    #[test]
    fn audit46_pdf_fy_table_header_skips_prose_range_heading() {
        let spec: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Sikkim",
            "walkback_summary": "Zero fund release recorded for Sikkim in FY 2024-25."
        }))
        .unwrap();
        let segs = vec![TextSegment {
            archive_member:None,
            doc_role: "secondary".into(),
            locator: "page=1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "Total funds released during 2022-23 to 2024-25 (Rs. in Crore)\nState/UT  2022-23  2023-24  2024-25\nSikkim  7.92  0.00  12.50".into(),
            norm_text: norm_search("Total funds released during 2022-23 to 2024-25 (Rs. in Crore)\nState/UT  2022-23  2023-24  2024-25\nSikkim  7.92  0.00  12.50"),
        }];
        let (ok, reason, _) = verify_numeric_funding_binding(&spec, &[], &segs);
        assert!(
            !ok,
            "prose heading '2022-23 to 2024-25' must not misalign 2023-24's 0.00 onto 2024-25 (12.50): {reason}"
        );
        assert_eq!(reason, "numeric_funding_nonzero_in_claimed_fy");
    }

    #[test]
    fn audit13_null_alias_dates_urls_and_primary_record_sha_mismatch() {
        let good_sha = "a".repeat(64);
        let bad_sha = "b".repeat(64);

        // 1. Primary record with observed_sha256: null, sha256: <bad> must fail closed!
        let records_bad_sha = vec![rec(json!({
            "document": "primary",
            "page": 1,
            "observed_sha256": null,
            "sha256": bad_sha,
            "raw_text": "The Solar Subsidy Scheme is notified as valid up to 31 March 2026 and discontinued on 15 September 2024."
        }))];
        let mut ctx_sha = Context::new();
        ctx_sha.insert("expected_sha256".into(), json!(good_sha));
        ctx_sha.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "null-sha-check",
                "scheme_name": "Solar Subsidy Scheme",
                "walkback_mechanism": "premature_discontinuation",
                "retroactive_impact": "prospective_discontinuation",
                "promise_date": "2023-04-01",
                "walkback_date": "2024-09-15",
                "promise_evidence_tokens": ["Solar Subsidy Scheme", "31 March 2026"],
                "walkback_evidence_tokens": ["discontinued", "15 September 2024"]
            }),
        );
        let out_sha = run_p8(&records_bad_sha, &ctx_sha).expect("null observed_sha256 fallback");
        assert!(out_sha.leads.is_empty());
        assert_eq!(out_sha.unevaluable_count, 1);
        assert_eq!(
            out_sha.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );

        // 2. Null primary alias keys fall back to scheduled_end_date, discontinuation_date, dataset_url, secondary_sha256.
        let records_ok = vec![
            rec(json!({
                "document": "primary",
                "page": 1,
                "raw_text": "The Solar Subsidy Scheme is notified as valid up to 31 March 2026 for rural households."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Office Memorandum: The Solar Subsidy Scheme is discontinued on 15 September 2024."
            })),
        ];
        let mut ctx_ok = Context::new();
        ctx_ok.insert("retrieval_url".into(), Value::Null);
        ctx_ok.insert(
            "dataset_url".into(),
            json!("https://mnre.gov.in/solar-promise.pdf"),
        );
        ctx_ok.insert("secondary_url".into(), Value::Null);
        ctx_ok.insert(
            "secondary_dataset_url".into(),
            json!("https://mnre.gov.in/solar-walkback.pdf"),
        );
        ctx_ok.insert("expected_sha256".into(), json!(good_sha));
        ctx_ok.insert("secondary_expected_sha256".into(), Value::Null);
        ctx_ok.insert("secondary_observed_sha256".into(), Value::Null);
        ctx_ok.insert("secondary_sha256".into(), json!(bad_sha));
        ctx_ok.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "null-alias-ok",
                "scheme_name": "Solar Subsidy Scheme",
                "walkback_mechanism": "premature_discontinuation",
                "retroactive_impact": "prospective_discontinuation",
                "promise_date": "2023-04-01",
                "walkback_date": "2024-09-15",
                "announced_end_date": null,
                "scheduled_end_date": "2026-03-31",
                "actual_end_date": null,
                "discontinuation_date": "2024-09-15",
                "promise_evidence_tokens": ["Solar Subsidy Scheme", "31 March 2026"],
                "walkback_evidence_tokens": ["discontinued", "15 September 2024"]
            }),
        );
        let out_ok = run_p8(&records_ok, &ctx_ok).expect("null alias fallback ok");
        assert_eq!(out_ok.leads.len(), 1);
        assert_eq!(
            out_ok.leads[0].source_url.as_deref(),
            Some("https://mnre.gov.in/solar-promise.pdf")
        );
        assert_eq!(
            out_ok.leads[0].citations[1].source_url.as_deref(),
            Some("https://mnre.gov.in/solar-walkback.pdf")
        );
        assert_eq!(
            out_ok.leads[0].citations[1].source_sha256.as_deref(),
            Some(bad_sha.as_str())
        );
    }

    #[test]
    fn audit12_registry_neutrality_lint_survives_forbidden_external_fields() {
        let records = vec![
            rec(json!({
                "document": "primary",
                "page": 1,
                "raw_text": "Original notification from Anti-Corruption & Fraud Monitoring Directorate promised subsidy support."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Subsequent circular narrowed eligibility under Anti-Corruption & Fraud Monitoring Directorate."
            })),
        ];
        let mut ctx = Context::new();
        ctx.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "anti-corruption-fraud-case-1",
                "scheme_name": "Fraud Prevention Grant",
                "scheme_slug": "fraud-prevention-grant",
                "authority": "Directorate of Anti-Corruption and Theft Prevention",
                "authority_key": "directorate-anti-corruption-theft",
                "walkback_mechanism": "eligibility_narrowing",
                "retroactive_impact": "eligibility_narrowing",
                "promise_date": "2022-04-01",
                "walkback_date": "2024-04-01",
                "promise_evidence_tokens": ["subsidy support", "Directorate"],
                "walkback_evidence_tokens": ["narrowed eligibility", "Directorate"]
            }),
        );
        let res = crate::registry::run_engine("P8", &records, &ctx)
            .expect("P8 via registry::run_engine must pass neutrality lint");
        assert_eq!(res.leads.len(), 1);
    }

    #[test]
    fn stack02_p8_secondary_provenance_token_caps_iso_bounds_and_all_four_h64_bypasses() {
        // 1. VB-I19: ISO dates in extract_dates_with_spans respect safe_date year bounds (1947-08-15..=2040-12-31).
        assert!(
            extract_dates_with_spans("Historical date 1200-01-01 and far future 2099-12-31")
                .is_empty()
        );
        assert_eq!(extract_dates_with_spans("Valid date 2024-07-23").len(), 1);

        // 2. VB-H63: secondary evidence with rejected secondary_url NEVER falls back to primary URL+SHA,
        //    and configured http:// secondary_url with unloaded secondary_records fails closed!
        let sha_pri = "a".repeat(64);
        let recs_both = vec![
            rec(json!({
                "document": "primary",
                "page": 1,
                "raw_text": "Original notification promised 100% tax exemption on Sovereign Gold Bond tranches."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Finance Bill amendment restricted Sovereign Gold Bond exemption to original subscribers."
            })),
        ];
        let mut ctx_sec_bad_url = Context::new();
        ctx_sec_bad_url.insert(
            "retrieval_url".into(),
            json!("https://indiabudget.gov.in/memo.pdf"),
        );
        ctx_sec_bad_url.insert(
            "secondary_url".into(),
            json!("http://indiabudget.gov.in/insecure.pdf"),
        );
        ctx_sec_bad_url.insert("expected_sha256".into(), json!(sha_pri));
        ctx_sec_bad_url.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "sec-no-primary-fallback",
                "scheme_name": "Sovereign Gold Bond",
                "walkback_mechanism": "retroactive_tax_reversal",
                "retroactive_impact": "retroactive_existing_holders",
                "promise_date": "2016-05-01",
                "walkback_date": "2026-02-01",
                "promise_evidence_tokens": ["Sovereign Gold Bond", "tax exemption"],
                "walkback_evidence_tokens": ["Sovereign Gold Bond", "original subscribers"]
            }),
        );
        let out_sec = run_p8(&recs_both, &ctx_sec_bad_url).expect("sec no primary fallback");
        assert_eq!(out_sec.leads.len(), 1);
        assert_eq!(out_sec.leads[0].citations[1].source_url, None);
        assert_eq!(out_sec.leads[0].citations[1].source_sha256, None);

        // Configured secondary_url (even http://) with 0 secondary records fails closed!
        let out_unloaded = run_p8(&recs_both[..1], &ctx_sec_bad_url).expect("unloaded secondary");
        assert!(out_unloaded.leads.is_empty());
        assert_eq!(out_unloaded.unevaluable_count, 1);
        assert_eq!(
            out_unloaded.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );

        // 3. VB-M109: > MAX_EVIDENCE_TOKENS or > 256-char token fails closed with excessive_evidence_tokens.
        let mut ctx_too_many = ctx_sec_bad_url.clone();
        ctx_too_many.remove("secondary_url");
        let many_tokens: Vec<String> = (0..=MAX_EVIDENCE_TOKENS)
            .map(|i| format!("tok{i}"))
            .collect();
        ctx_too_many
            .get_mut("sovereign_lies")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("promise_evidence_tokens".into(), json!(many_tokens));
        let out_many = run_p8(&recs_both[..1], &ctx_too_many).expect("too many tokens");
        assert_eq!(out_many.unevaluable_count, 1);
        assert_eq!(
            out_many.engine_meta.get("reason"),
            Some(&json!("excessive_evidence_tokens"))
        );

        // 4a. VB-H64(a): claimed FY absent from table headers must NOT fall through to table_row_zero_bound.
        let spec_fy25: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Sikkim",
            "walkback_summary": "Zero fund release recorded for Sikkim in FY 2024-25."
        }))
        .unwrap();
        let segs_wrong_fy = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "Note on 2024-25 status.\nState 2021-22 2022-23\nSikkim 0.00 0.00".into(),
            norm_text: norm_search(
                "Note on 2024-25 status.\nState 2021-22 2022-23\nSikkim 0.00 0.00",
            ),
        }];
        let (ok_a, _, _) = verify_numeric_funding_binding(&spec_fy25, &[], &segs_wrong_fy);
        assert!(
            !ok_a,
            "absent claimed FY 2024-25 must not certify via 2021-22 zero row"
        );

        // 4b. VB-H64(b): truncated PDF row (2 cells under 3 FY headers, with non-zero cell) is ambiguous.
        let segs_trunc = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "State 2022-23 2023-24 2024-25\nSikkim 0.00 12.50".into(),
            norm_text: norm_search("State 2022-23 2023-24 2024-25\nSikkim 0.00 12.50"),
        }];
        let (ok_b, reason_b, _) = verify_numeric_funding_binding(&spec_fy25, &[], &segs_trunc);
        assert!(
            !ok_b,
            "truncated PDF row must not pass entity_line_zero_bound: {reason_b}"
        );

        // 4c. VB-H64(c): multiple release cols for 1 FY require ALL to be zero; 2 zero cols of 1 FY
        //     must NOT satisfy min_zero_years=2; "Complaints 2023-24": 0 must be rejected.
        let spec_fy24: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Sikkim",
            "walkback_summary": "Zero fund release recorded for Sikkim in FY 2023-24."
        }))
        .unwrap();
        let rows_partial_zero = vec![rec(json!({
            "state": "Sikkim",
            "2023-24_central_released": 0.0,
            "2023-24_state_released": 50.0
        }))];
        assert!(!verify_numeric_funding_binding(&spec_fy24, &rows_partial_zero, &[]).0);

        let spec_two_yr: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Sikkim",
            "walkback_summary": "Zero fund release recorded for Sikkim across two consecutive financial years."
        }))
        .unwrap();
        let rows_one_fy_two_cols = vec![rec(json!({
            "state": "Sikkim",
            "2023-24_released": 0.0,
            "2023-24_disbursed": 0.0
        }))];
        assert!(!verify_numeric_funding_binding(&spec_two_yr, &rows_one_fy_two_cols, &[]).0);

        let rows_complaints = vec![rec(json!({
            "state": "Sikkim",
            "Complaints 2023-24": 0
        }))];
        assert!(!verify_numeric_funding_binding(&spec_fy24, &rows_complaints, &[]).0);

        // 4d. VB-H64(d): metadata integers (year, serial_no) must NOT scale by 1e7; "Rs. 0" is NOT positive arrears.
        let recs_meta_ints = vec![rec(json!({
            "document": "secondary",
            "serial_no": 50,
            "year": 2024,
            "state": "Goa"
        }))];
        assert!(!verify_exposure_inr_in_sources(
            500_000_000.0,
            &[],
            &recs_meta_ints,
            "INR crore"
        ));
        assert!(!verify_exposure_inr_in_sources(
            20_240_000_000.0,
            &[],
            &recs_meta_ints,
            "INR crore"
        ));
        let recs_rs_zero = vec![rec(json!({
            "document": "secondary",
            "state": "Goa",
            "arrears_inr": "Rs. 0",
            "pending_dues": "₹ 0.00 crore",
            "Complaints 2023-24": 0
        }))];
        assert!(!verify_arrears_documentary_evidence(&[], &[], &recs_rs_zero).0);
    }

    #[test]
    fn vb2_h26_h27_h28_h33_h34_m35_m36_m37_m38_m39_l17_p8_fixes() {
        // VB2-AWD-H26: punctuation / 1-char / duplicate evidence tokens rejected as unevaluable
        let unrelated_doc = vec![rec(json!({
            "page": 1,
            "raw_text": "Notification of holiday schedule, effective immediately across all administrative offices and regional centres."
        }))];
        let mut ctx_punct = Context::new();
        ctx_punct.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "punct-bypass",
                "scheme_name": "Holiday Scheme",
                "walkback_mechanism": "midstream_benefit_cut",
                "retroactive_impact": "retroactive_existing_holders",
                "promise_evidence_tokens": [".", ","],
                "walkback_evidence_tokens": [".", "."]
            }),
        );
        let out_punct = run_p8(&unrelated_doc, &ctx_punct).unwrap();
        assert!(out_punct.leads.is_empty());
        assert_eq!(
            out_punct.engine_meta["reason"],
            json!("invalid_evidence_tokens")
        );

        let mut ctx_dup = Context::new();
        ctx_dup.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "dup-tok",
                "scheme_name": "Holiday Scheme",
                "walkback_mechanism": "midstream_benefit_cut",
                "retroactive_impact": "retroactive_existing_holders",
                "promise_evidence_tokens": ["holiday", "HOLIDAY"],
                "walkback_evidence_tokens": ["schedule", "SCHEDULE"]
            }),
        );
        let out_dup = run_p8(&unrelated_doc, &ctx_dup).unwrap();
        assert!(out_dup.leads.is_empty());
        assert_eq!(
            out_dup.engine_meta["reason"],
            json!("insufficient_evidence_tokens")
        );

        // VB2-AWD-H33: wide CSV/JSON & multi-table PDF must NOT early-return true on second zero row
        let spec_kerala: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Kerala",
            "walkback_summary": "Zero funds released to Kerala in FY 2023-24"
        }))
        .unwrap();
        let wide_rows = vec![
            rec(json!({"state": "Kerala", "component": "General", "released_2023_24": 500.0})),
            rec(json!({"state": "Kerala", "component": "SC_Subplan", "released_2023_24": 0.0})),
        ];
        assert!(
            !verify_numeric_funding_binding(&spec_kerala, &wide_rows, &[]).0,
            "second zero subplan row must not override Rs 500 General release for Kerala"
        );
        let pdf_segs = vec![
            TextSegment {
                archive_member: None,
                doc_role: "primary".into(),
                page: Some(1),
                locator: "p.1".into(),
                is_page_text: true,
                raw_text: "State 2022-23 2023-24\nKerala 250.00 500.00".into(),
                norm_text: norm_search("State 2022-23 2023-24\nKerala 250.00 500.00"),
            },
            TextSegment {
                archive_member: None,
                doc_role: "primary".into(),
                page: Some(2),
                locator: "p.2".into(),
                is_page_text: true,
                raw_text: "State 2022-23 2023-24\nKerala 0.00 0.00".into(),
                norm_text: norm_search("State 2022-23 2023-24\nKerala 0.00 0.00"),
            },
        ];
        assert!(
            !verify_numeric_funding_binding(&spec_kerala, &[], &pdf_segs).0,
            "table 2 zero row must not override table 1 non-zero release for Kerala"
        );

        // VB2-AWD-H34: top-level ctx["jurisdiction"] binds state entity in verify_numeric_funding_binding
        let ctx_top_jur_recs = vec![
            rec(
                json!({"state": "Kerala", "released_2023_24": 500.0, "note": "Scheme Alpha promise walkback zero funding"}),
            ),
            rec(
                json!({"state": "Goa", "released_2023_24": 0.0, "note": "Scheme Alpha promise walkback zero funding"}),
            ),
        ];
        let mut ctx_h34 = Context::new();
        ctx_h34.insert("jurisdiction".into(), json!("State:Kerala"));
        ctx_h34.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "kerala-top-jur",
                "scheme_name": "Scheme Alpha",
                "walkback_mechanism": "arrears_or_unfunded_promise",
                "retroactive_impact": "unfulfilled_arrears",
                "walkback_summary": "Zero funds released in FY 2023-24",
                "promise_evidence_tokens": ["Scheme Alpha", "promise"],
                "walkback_evidence_tokens": ["walkback", "zero funding"]
            }),
        );
        let out_h34 = run_p8(&ctx_top_jur_recs, &ctx_h34).unwrap();
        assert!(
            out_h34.leads.is_empty(),
            "Goa's zero row must not satisfy State:Kerala when Kerala received 500.0"
        );

        // VB2-AWD-M35: F044 arrears gate rejects boolean false, negated strings, compound/million zero, and cross-state rows
        let neg_arrears = vec![
            rec(
                json!({"state": "Kerala", "has_arrears": false, "pending_dues": "Rs. 0.00 crore only"}),
            ),
            rec(
                json!({"state": "Kerala", "pending_dues": "INR 0 million", "arrears_status": "Paid in full"}),
            ),
            rec(json!({"state": "Kerala", "arrears_status": "Fully disbursed"})),
            rec(json!({"state": "Goa", "pending_dues": "Rs. 50 crore"})),
        ];
        assert!(
            !verify_arrears_documentary_evidence_with_state(&[], &[], &neg_arrears, Some("Kerala"))
                .0
        );

        // VB2-AWD-M36: prose with non-zero Rs. 450 crore grant and "nil pending utilization certificates" must NOT pass zero funding
        let prose_nonzero_seg = vec![TextSegment {
            archive_member:None,
            doc_role: "primary".into(),
            page: Some(1),
            locator: "p.1".into(),
            is_page_text: true,
            raw_text: "In FY 2023-24, Kerala received Rs. 450.00 crore grant with nil pending utilization certificates under Scheme X.".into(),
            norm_text: norm_search("In FY 2023-24, Kerala received Rs. 450.00 crore grant with nil pending utilization certificates under Scheme X."),
        }];
        assert!(!verify_numeric_funding_binding(&spec_kerala, &[], &prose_nonzero_seg).0);

        // VB2-AWD-M37: explicit actual_end_date <= promise_date rejected
        let spec_prelaunch: Map<String, Value> = serde_json::from_value(json!({
            "announced_end_date": "2027-03-31",
            "actual_end_date": "2021-01-15"
        }))
        .unwrap();
        let discont_seg = vec![TextSegment {
            archive_member: None,
            doc_role: "primary".into(),
            page: Some(1),
            locator: "p.1".into(),
            is_page_text: true,
            raw_text: "Ref Order dated 2021-01-15: Scheme X discontinued prior to 2027-03-31."
                .into(),
            norm_text: norm_search(
                "Ref Order dated 2021-01-15: Scheme X discontinued prior to 2027-03-31.",
            ),
        }];
        let p_dt = NaiveDate::from_ymd_opt(2022, 4, 1);
        assert_eq!(
            extract_actual_end_date(&spec_prelaunch, &discont_seg, p_dt).0,
            None
        );

        // VB2-AWD-M38: secondary_expected_sha256 without secondary records triggers secondary_document_unloaded
        let mut ctx_m38 = Context::new();
        ctx_m38.insert("secondary_expected_sha256".into(), json!("b".repeat(64)));
        ctx_m38.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "sec-sha-unloaded",
                "scheme_name": "Scheme X",
                "walkback_mechanism": "midstream_benefit_cut",
                "retroactive_impact": "retroactive_existing_holders",
                "promise_evidence_tokens": ["holiday", "schedule"],
                "walkback_evidence_tokens": ["effective", "administrative"]
            }),
        );
        let out_m38 = run_p8(&unrelated_doc, &ctx_m38).unwrap();
        assert_eq!(
            out_m38.engine_meta["reason"],
            json!("secondary_document_unloaded")
        );

        // VB2-AWD-M39 & H27 & H28 & L17: statutory titles preserved, PII scrubbed before window slicing, round_dp safe
        assert!(neutral_text("Prevention of Corruption Act 1988")
            .contains("Prevention of Corruption Act"));
        assert!(neutral_text("Anti-Corruption Bureau").contains("Anti-Corruption Bureau"));
        let pii_win = extract_verbatim_window(
            &format!(
                "{}Bank A/c No. 123456789012 target_token_xyz Aadhaar 2345 6789 0124 {}",
                "Intro clause. ".repeat(15),
                "Tail clause. ".repeat(15)
            ),
            "target_token_xyz",
            120,
        );
        assert!(!pii_win.contains("123456789012"));
        assert!(!pii_win.contains("2345 6789"));
        assert_eq!(round_dp(1e307, 2), 1e307);
    }

    #[test]
    fn dec13_audit_p8_c1_c2_c3_c4_exposure_prose_and_arrears_regressions() {
        // C1: Single-state PRS/CAG table (state_table == false) verifies exposure without
        // repeating the state name on every row, while headerless multi-state tables still
        // reject rows naming a *different* Indian state/UT.
        let single_state_seg = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "Goa Budget Estimates (Rs. in Crore)\nEducation 12.00\nHealth 8.50".into(),
            norm_text: norm_search(
                "Goa Budget Estimates (Rs. in Crore)\nEducation 12.00\nHealth 8.50",
            ),
        }];
        assert!(
            verify_state_exposure(
                120_000_000.0,
                &single_state_seg,
                &[],
                "INR crore",
                Some("Goa")
            ),
            "C1: single-state table without state column must verify Goa exposure"
        );
        let headerless_other_state_seg = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "Budget Estimates (Rs. in Crore)\nBihar 12.00".into(),
            norm_text: norm_search("Budget Estimates (Rs. in Crore)\nBihar 12.00"),
        }];
        assert!(
            !verify_state_exposure(
                120_000_000.0,
                &headerless_other_state_seg,
                &[],
                "INR crore",
                Some("Goa")
            ),
            "C1: headerless multi-state row naming Bihar must NOT verify Goa"
        );
        let single_state_rows = vec![rec(json!({
            "district": "North Goa",
            "outlay_cr": 12.0
        }))];
        assert!(
            verify_state_exposure(
                120_000_000.0,
                &[],
                &single_state_rows,
                "INR crore",
                Some("Goa")
            ),
            "C1: structured district row without state column must verify single-state dataset"
        );
        let other_state_row_no_col = vec![rec(json!({
            "district": "Patna",
            "remarks": "Bihar state allocation",
            "outlay_cr": 12.0
        }))];
        assert!(
            !verify_state_exposure(
                120_000_000.0,
                &[],
                &other_state_row_no_col,
                "INR crore",
                Some("Goa")
            ),
            "C1: row without state column naming Bihar must NOT verify Goa"
        );
        let multi_state_mixed_rows = vec![
            rec(json!({"state": "Bihar", "outlay_cr": 5.0})),
            rec(json!({"district": "Unlabeled District", "outlay_cr": 12.0})),
        ];
        assert!(
            !verify_state_exposure(
                120_000_000.0,
                &[],
                &multi_state_mixed_rows,
                "INR crore",
                Some("Goa")
            ),
            "C1: unlabeled row in a multi-state dataset must NOT verify Goa"
        );

        // C2: Official Parliament Q&A zero-funding phrasings, uppercase "RS. ", and wrapped 2-line sentences.
        let spec_sikkim: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Sikkim",
            "walkback_summary": "Zero fund release recorded for Sikkim in FY 2024-25."
        }))
        .unwrap();
        for text in [
            "During FY 2024-25, the Ministry of Education did not release\nany funds to Sikkim under the Samagra Shiksha scheme.",
            "No central scholarship funds have been\nreleased to Sikkim during FY 2024-25.",
            "Scholarship assistance to Sikkim has not been disbursed in FY 2024-25.",
            "Funds released to Sikkim in FY 2024-25 stood at Nil.",
            "Zero scholarship funds were provided to Sikkim in FY 2024-25.",
            "Nil central assistance was given to Sikkim during FY 2024-25.",
            "Sikkim received RS. 0.00 Cr. in FY 2024-25 under the grant.",
        ] {
            let segs = vec![TextSegment {
                archive_member: None,
                doc_role: "secondary".into(),
                locator: "p.1".into(),
                page: Some(1),
                is_page_text: true,
                raw_text: text.into(),
                norm_text: norm_search(text),
            }];
            let (ok, reason, _) = verify_numeric_funding_binding(&spec_sikkim, &[], &segs);
            assert!(
                ok,
                "C2: official prose zero-funding phrasing should verify: {text:?} -> {reason}"
            );
        }
        let non_funding_neg_seg = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "In FY 2024-25, Sikkim did not report any irregularities.".into(),
            norm_text: norm_search("In FY 2024-25, Sikkim did not report any irregularities."),
        }];
        assert!(
            !verify_numeric_funding_binding(&spec_sikkim, &[], &non_funding_neg_seg).0,
            "C2: non-funding negative sentence must NOT verify zero funding"
        );

        // C3: Verified zero-funding table satisfies arrears_or_unfunded_promise in run_p8 even
        // without the word "arrears" (matching nsap-nfbs-zero-release & samagra-shiksha-zero),
        // while bare extension tokens remain rejected and new arrears cues pass.
        let zero_table_records = vec![
            rec(json!({
                "document": "primary",
                "page": 1,
                "raw_text": "Samagra Shiksha framework promises annual central share grant to Tamil Nadu for school education."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Statement of central funds released under Samagra Shiksha (Rs. in Crore)\nState/UT  2023-24  2024-25\nTamil Nadu  1876.16  0.00"
            })),
        ];
        let mut ctx_c3 = Context::new();
        ctx_c3.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "tn-samagra-zero-2024-25",
                "scheme_name": "Samagra Shiksha",
                "jurisdiction_level": "state",
                "state_or_ut": "Tamil Nadu",
                "walkback_mechanism": "arrears_or_unfunded_promise",
                "retroactive_impact": "unfulfilled_arrears",
                "promise_date": "2018-04-01",
                "walkback_date": "2025-03-31",
                "walkback_summary": "Zero central fund release recorded for Tamil Nadu in FY 2024-25.",
                "promise_evidence_tokens": ["Samagra Shiksha", "Tamil Nadu"],
                "walkback_evidence_tokens": ["Tamil Nadu", "0.00"]
            }),
        );
        let out_c3 = run_p8(&zero_table_records, &ctx_c3).expect("C3 zero-release arrears");
        assert_eq!(
            out_c3.leads.len(),
            1,
            "C3: verified zero-release table must satisfy arrears_or_unfunded_promise: {:?}",
            out_c3.engine_meta
        );

        let mut ctx_c3_bare_ext = ctx_c3.clone();
        let ext_records = vec![
            zero_table_records[0].clone(),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Statement of central funds released under Samagra Shiksha (Rs. in Crore), scheme extended for continuation.\nState/UT  2023-24  2024-25\nTamil Nadu  1876.16  0.00"
            })),
        ];
        ctx_c3_bare_ext
            .get_mut("sovereign_lies")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert(
                "walkback_evidence_tokens".into(),
                json!(["extended", "continuation"]),
            );
        let out_c3_ext = run_p8(&ext_records, &ctx_c3_bare_ext).expect("C3 bare ext");
        assert!(out_c3_ext.leads.is_empty());
        assert_eq!(
            out_c3_ext.engine_meta.get("reason"),
            Some(&json!("bare_extension_not_arrears"))
        );

        for cue_text in [
            "Rs. 40 crore grant remained unutilized at the close of the year.",
            "Audit flagged non-utilization of central assistance.",
            "Unrecovered balances of Rs. 15 crore were highlighted by CAG.",
            "Assistance of Rs. 20 crore had not been disbursed to beneficiaries.",
        ] {
            assert!(
                has_positive_arrears_cue(cue_text),
                "C3: expanded arrears cue should match: {cue_text:?}"
            );
        }

        // C4: Span-level exclusion inside clauses + narrowed paid/disbursed + while split.
        for pos in [
            "Out of Rs. 500 crore, arrears paid was Rs. 200 crore and Rs. 300 crore remains pending.",
            "Claims Reported | Pending | Paid",
            "OROP arrears disbursed in 4 instalments were delayed.",
            "Only 40% of dues were paid, leaving 60% unpaid.",
            "While State A has nil arrears, State B has Rs. 500 crore in pending arrears.",
            "After the cut-off date, arrears of Rs. 120 crore remained unpaid.",
            "Pending verification of 100 cases, Rs. 200 crore dues remain overdue.",
        ] {
            assert!(
                has_positive_arrears_cue(pos),
                "C4: positive arrears text must NOT be falsely rejected: {pos:?}"
            );
        }
        for neg in [
            "All pending arrears have been cleared.",
            "All dues have been paid in full.",
            "Pending arrears were fully disbursed.",
            "No dues are outstanding.",
            "Pending verification of beneficiary applications.",
            "Cut-off date for registration was extended.",
        ] {
            assert!(
                !has_positive_arrears_cue(neg),
                "C4: negated/settled/cut-off-only text MUST stay rejected: {neg:?}"
            );
        }
    }

    #[test]
    fn dec13_audit_p8_h7_to_h12_m4_to_m8_l3_l4_regressions() {
        // H7: State/UT aliases and whitespace-collapsed "State / UT" column headers.
        for (col_key, col_val, target) in [
            ("State / UT", "A&N Islands", "Andaman and Nicobar Islands"),
            (
                "Name of the State / UT",
                "D&N Haveli and D&D",
                "Dadra and Nagar Haveli and Daman and Diu",
            ),
            ("States/UTs", "J&K", "Jammu and Kashmir"),
            ("Name of State/UT", "NCT of Delhi", "Delhi"),
            ("State / UT", "Orissa", "Odisha"),
            ("State / UT", "Pondicherry", "Puducherry"),
        ] {
            let row = rec(json!({
                col_key: col_val,
                "2024-25_released": 0.0
            }));
            let spec: Map<String, Value> = serde_json::from_value(json!({
                "state_or_ut": target,
                "walkback_summary": format!("Zero fund release recorded for {target} in FY 2024-25.")
            }))
            .unwrap();
            assert!(
                verify_numeric_funding_binding(&spec, &[row], &[]).0,
                "H7: structured alias {col_key}={col_val} must match {target}"
            );
            let pdf_seg = vec![TextSegment {
                archive_member: None,
                doc_role: "secondary".into(),
                locator: "p.1".into(),
                page: Some(1),
                is_page_text: true,
                raw_text: format!(
                    "Funds Released (Rs. in Crore)\nState/UT  2023-24  2024-25\n{col_val}  12.00  0.00"
                ),
                norm_text: norm_search(&format!(
                    "Funds Released (Rs. in Crore)\nState/UT  2023-24  2024-25\n{col_val}  12.00  0.00"
                )),
            }];
            assert!(
                verify_numeric_funding_binding(&spec, &[], &pdf_seg).0,
                "H7: PDF funding alias {col_val} must match {target}"
            );
            assert!(
                verify_state_exposure(120_000_000.0, &pdf_seg, &[], "INR crore", Some(target)),
                "H7: PDF exposure alias {col_val} must match {target}"
            );
        }

        // H8: Caption mentioning farmers/students/beneficiaries with (Rs. in Crore) keeps scale,
        // percentage row skips without clearing scale, standalone "Beneficiaries" heading clears scale.
        let h8_ok_seg = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "Funds released to farmers and students (Rs. in Crore)\nState/UT  2024-25\nShare (%)  45%\nGoa  12.00".into(),
            norm_text: norm_search("Funds released to farmers and students (Rs. in Crore)\nState/UT  2024-25\nShare (%)  45%\nGoa  12.00"),
        }];
        assert!(
            verify_state_exposure(120_000_000.0, &h8_ok_seg, &[], "INR crore", Some("Goa")),
            "H8: currency scale caption mentioning farmers and %-row must not clear scale"
        );
        let h8_clear_seg = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "Funds released (Rs. in Crore)\nBeneficiaries\nGoa  12.00".into(),
            norm_text: norm_search("Funds released (Rs. in Crore)\nBeneficiaries\nGoa  12.00"),
        }];
        assert!(
            !verify_state_exposure(120_000_000.0, &h8_clear_seg, &[], "INR crore", Some("Goa")),
            "H8: standalone Beneficiaries heading must still clear scale"
        );

        // H9: Non-zero multi-year structured row must NOT be discarded; numeric calendar `year`
        // alongside explicit `fy` must not invalidate `fy`.
        let spec_sikkim: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Sikkim",
            "walkback_summary": "Zero fund release recorded for Sikkim in FY 2024-25."
        }))
        .unwrap();
        let h9_multi_yr_nonzero = vec![
            rec(
                json!({"state": "Sikkim", "financial_year": "2023-24 to 2024-25", "funds_released": 50.0}),
            ),
            rec(json!({"state": "Sikkim", "financial_year": "2024-25", "funds_released": 0.0})),
        ];
        let (h9_ok, h9_reason, _) =
            verify_numeric_funding_binding(&spec_sikkim, &h9_multi_yr_nonzero, &[]);
        assert!(
            !h9_ok && h9_reason == "numeric_funding_nonzero_in_claimed_fy",
            "H9: non-zero multi-year row must not be silently discarded: {h9_reason}"
        );
        let h9_explicit_fy_with_cal_year = vec![rec(json!({
            "state": "Sikkim",
            "year": 2024,
            "fy": "2024-25",
            "funds_released": 0.0
        }))];
        assert!(
            verify_numeric_funding_binding(&spec_sikkim, &h9_explicit_fy_with_cal_year, &[]).0,
            "H9: numeric calendar year must not override explicit fy column"
        );

        // H10: funding_columns checks funding cue before COUNT_HEADING_RE while keeping approval rejection.
        let h10_release = ["Funds released for farmers", "State/UT  2023-24  2024-25"];
        assert_eq!(
            funding_columns(&h10_release, 1, true),
            Some((vec!["2023-24".into(), "2024-25".into()], false)),
            "H10: funding release caption mentioning farmers must keep FY columns"
        );
        let h10_alloc = ["Funds allocated for farmers", "State/UT  2023-24  2024-25"];
        assert_eq!(
            funding_columns(&h10_alloc, 1, true),
            Some((Vec::new(), false)),
            "H10: allocation-only caption must still be rejected when checks_release=true"
        );
        let h10_count = ["Beneficiaries covered", "State/UT  2023-24  2024-25"];
        assert_eq!(
            funding_columns(&h10_count, 1, true),
            Some((Vec::new(), false)),
            "H10: pure beneficiary count table must still return empty columns"
        );

        // H11 & H12: Page number & Contd. preserve header; Total clears header & post-table prose
        // with numbers does not trigger numeric_funding_ambiguous_columns.
        let h11_h12_segs = vec![
            TextSegment {
                archive_member: None,
                doc_role: "secondary".into(),
                locator: "p.1".into(),
                page: Some(1),
                is_page_text: true,
                raw_text: "Funds Released (Rs. in Crore)\nState/UT  2023-24  2024-25\nBihar  200.00  180.00".into(),
                norm_text: norm_search("Funds Released (Rs. in Crore)\nState/UT  2023-24  2024-25\nBihar  200.00  180.00"),
            },
            TextSegment {
                archive_member: None,
                doc_role: "secondary".into(),
                locator: "p.2".into(),
                page: Some(2),
                is_page_text: true,
                raw_text: "Page 2\nTable 1 (Contd.)\nSikkim  10.00  0.00\nGrand Total  210.00  180.00\nNote: Sikkim submitted 1 proposal covering 3 districts for review.".into(),
                norm_text: norm_search("Page 2\nTable 1 (Contd.)\nSikkim  10.00  0.00\nGrand Total  210.00  180.00\nNote: Sikkim submitted 1 proposal covering 3 districts for review."),
            },
        ];
        let (h11_ok, h11_reason, _) =
            verify_numeric_funding_binding(&spec_sikkim, &[], &h11_h12_segs);
        assert!(
            h11_ok,
            "H11/H12: Page 2 + Contd. must keep header, and post-Total prose must not set ambiguous: {h11_reason}"
        );

        // M4: Bullets, headings, and ranges are accepted; adjacent negative signs remain rejected.
        let m4_match = |target: f64| move |v: f64| (v - target).abs() <= target * 0.005;
        assert!(inline_exposure(
            "- Rs. 5,600 crore",
            m4_match(56_000_000_000.0)
        ));
        assert!(inline_exposure(
            "Scheme - ₹2,000 crore",
            m4_match(20_000_000_000.0)
        ));
        assert!(inline_exposure(
            "₹46,000 Cr - ₹26,500 Cr",
            m4_match(265_000_000_000.0)
        ));
        assert!(!inline_exposure("-25 lakh", m4_match(2_500_000.0)));
        assert!(!inline_exposure("-₹25 lakh", m4_match(2_500_000.0)));
        assert!(!inline_exposure("-Rs. 25 lakh", m4_match(2_500_000.0)));
        assert!(!inline_exposure("Rs.-25 lakh", m4_match(2_500_000.0)));

        // M5: Monetary columns containing `year` work for exposure & arrears; bare year metadata still rejected.
        let m5_rows = vec![rec(json!({
            "prior_year_arrears_inr": 15_000_000.0,
            "current_year_outlay": 25.0,
            "financial_year_2024_25_release": 35.0
        }))];
        assert!(verify_exposure_inr_in_sources(
            15_000_000.0,
            &[],
            &m5_rows,
            "INR crore"
        ));
        assert!(verify_exposure_inr_in_sources(
            250_000_000.0,
            &[],
            &m5_rows,
            "INR crore"
        ));
        assert!(verify_exposure_inr_in_sources(
            350_000_000.0,
            &[],
            &m5_rows,
            "INR crore"
        ));
        assert!(verify_arrears_documentary_evidence(&[], &[], &m5_rows).0);
        let m5_date_only = vec![rec(json!({"arrears_since_year": 2022}))];
        assert!(!verify_arrears_documentary_evidence(&[], &[], &m5_date_only).0);

        // M6: Non-monetary count `metric_unit` ("lakh permanent houses") does not block explicit inline INR cells.
        let m6_rows = vec![rec(json!({"outlay": "Rs. 50 crore"}))];
        assert!(
            verify_exposure_inr_in_sources(500_000_000.0, &[], &m6_rows, "lakh permanent houses"),
            "M6: explicit inline INR cell must verify even when metric_unit is non-monetary count"
        );

        // M7: Inline exposure on scale-header line, FY in data row, accounting parens, footnote/status tokens.
        for (raw, expected) in [
            ("Total Outlay Rs. 500 crore (Rs. in Crore)", 5_000_000_000.0),
            (
                "Grant Summary (Rs. in Crore)\nFY 2024-25 Release  1,876.16",
                18_761_600_000.0,
            ),
            (
                "Budget Summary (Rs. in Crore)\nDeficit  (1,999)",
                19_990_000_000.0,
            ),
            (
                "Arrears Statement (Rs. in Crore)\nShortfall  250.50* (RE) Pending",
                2_505_000_000.0,
            ),
        ] {
            let seg = vec![TextSegment {
                archive_member: None,
                doc_role: "secondary".into(),
                locator: "p.1".into(),
                page: Some(1),
                is_page_text: true,
                raw_text: raw.into(),
                norm_text: norm_search(raw),
            }];
            assert!(
                verify_exposure_inr_in_sources(expected, &seg, &[], "INR crore"),
                "M7: should extract exposure {expected} from {raw:?}"
            );
        }

        // M8: zero_funding_years extracts only the zero-segment FY even when FY precedes the zero amount.
        assert_eq!(
            zero_funding_years("Released INR 311.29 Cr in FY 2023-24 and FY 2024-25 INR 0.00 Cr"),
            Some(vec!["2024-25".to_string()]),
            "M8: must extract only FY 2024-25 from mixed nonzero+zero clause"
        );

        // L3: Direct run_p8 accepts RFC 3339 as_of_date timestamps.
        let l3_records = vec![rec(json!({
            "document": "primary",
            "page": 1,
            "raw_text": "Solar Subsidy Scheme promised support and was revised with narrowed eligibility."
        }))];
        let mut ctx_l3 = Context::new();
        ctx_l3.insert("as_of_date".into(), json!("2026-03-31T12:00:00Z"));
        ctx_l3.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "l3-rfc3339-as-of",
                "scheme_name": "Solar Subsidy Scheme",
                "walkback_mechanism": "eligibility_narrowing",
                "retroactive_impact": "eligibility_narrowing",
                "promise_date": "2023-04-01",
                "walkback_date": "2024-09-15",
                "promise_evidence_tokens": ["Solar Subsidy Scheme", "promised support"],
                "walkback_evidence_tokens": ["revised", "narrowed eligibility"]
            }),
        );
        let out_l3 = run_p8(&l3_records, &ctx_l3).expect("L3 RFC 3339 as_of_date");
        assert_eq!(
            out_l3.leads.len(),
            1,
            "L3: direct run_p8 must accept RFC 3339 as_of_date"
        );

        // L4: exposure_cell_value strips trailing *, †, and " only".
        assert_eq!(
            exposure_cell_value(&json!("Rs. 12.50 crore*"), 1.0),
            Some(125_000_000.0)
        );
        assert_eq!(
            exposure_cell_value(&json!("Rs. 12.50 crore†"), 1.0),
            Some(125_000_000.0)
        );
        assert_eq!(
            exposure_cell_value(&json!("Rs. 12.50 crore only"), 1.0),
            Some(125_000_000.0)
        );
    }

    #[test]
    fn eng01_exposure_cell_value_hindi_utf8_no_panic() {
        // 3-byte UTF-8 Hindi units ("करोड़", "लाख", "निल") and double em-dashes must never panic.
        for cell in ["12.50 करोड़", "5.00 लाख", "निल", "——", "₹ 12.50 करोड़"]
        {
            let _ = exposure_cell_value(&json!(cell), 1.0);
        }
        assert_eq!(
            exposure_cell_value(&json!("12.50 only"), 1e7),
            Some(125_000_000.0)
        );
    }

    #[test]
    fn eng17_zero_arrears_and_unspent_balance_do_not_trigger_zero_funding_or_arrears_cue() {
        let zero_arrears = "Pending grant arrears for Goa in FY 2024-25 are Rs. 0.00 crore.";
        assert!(
            !has_positive_arrears_cue(zero_arrears),
            "zero arrears sentence must not trigger positive arrears cue"
        );
        assert!(
            prose_zero_funding_years(zero_arrears).is_none(),
            "zero arrears sentence must not certify zero funding"
        );

        let zero_unspent = "Unspent balance for Goa in FY 2024-25 is Rs. 0.00 crore.";
        assert!(
            !has_positive_arrears_cue(zero_unspent),
            "zero unspent balance must not trigger positive arrears cue"
        );
        assert!(
            prose_zero_funding_years(zero_unspent).is_none(),
            "zero unspent balance must not certify zero funding"
        );

        let spec: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Goa",
            "walkback_summary": "Zero funding in FY 2024-25."
        }))
        .unwrap();
        let segs = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: zero_arrears.into(),
            norm_text: norm_search(zero_arrears),
        }];
        let (ok, _, _) = verify_numeric_funding_binding_with_state(&spec, &[], &segs, Some("Goa"));
        assert!(!ok, "zero arrears prose must not bind zero funding for Goa");
    }

    #[test]
    fn eng18_leading_total_column_does_not_pop_rightmost_fy_value() {
        let table = "State/UT  Total  2023-24  2024-25\nSikkim  50.00  0.00  50.00\n";
        let spec: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Sikkim",
            "walkback_summary": "Zero funding in FY 2024-25."
        }))
        .unwrap();
        let segs = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: table.into(),
            norm_text: norm_search(table),
        }];
        let (ok, reason, _) =
            verify_numeric_funding_binding_with_state(&spec, &[], &segs, Some("Sikkim"));
        assert!(
            !ok,
            "leading Total column must not pop 50.00 from FY 2024-25 and falsely certify zero funding (reason={reason})"
        );

        // Trailing Total column still works as expected.
        let trailing_table =
            "State/UT  2023-24  2024-25  Grand Total\nSikkim  50.00  0.00  50.00\n";
        let segs_ok = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: trailing_table.into(),
            norm_text: norm_search(trailing_table),
        }];
        let (ok2, reason2, _) =
            verify_numeric_funding_binding_with_state(&spec, &[], &segs_ok, Some("Sikkim"));
        assert!(
            ok2,
            "trailing Grand Total column must still align: {reason2}"
        );
    }

    #[test]
    fn eng19_extract_num_or_nil_cells_picks_rightmost_run_and_handles_pipes_and_units() {
        assert_eq!(
            extract_num_or_nil_cells("- Special Category  0.00"),
            vec!["0.00".to_string()],
            "equal-length tie must pick rightmost run '0.00', not prose hyphen '-'"
        );
        assert_eq!(
            extract_num_or_nil_cells("| 0.00 | 50.00"),
            vec!["0.00".to_string(), "50.00".to_string()],
            "pipe-delimited cells must remain a single run"
        );
        assert_eq!(
            extract_num_or_nil_cells("0.00 Cr  50.00 Cr"),
            vec!["0.00".to_string(), "50.00".to_string()],
            "unit tokens inside numeric runs must not break the run"
        );

        // 1-FY + extra column pipe table must fail closed as ambiguous rather than dropping 50.00.
        let pipe_table = "Funds | 2024-25 | State Share\nSikkim | 0.00 | 50.00\n";
        let spec: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Sikkim",
            "walkback_summary": "Zero funding in FY 2024-25."
        }))
        .unwrap();
        let segs = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: pipe_table.into(),
            norm_text: norm_search(pipe_table),
        }];
        let (ok, reason, _) =
            verify_numeric_funding_binding_with_state(&spec, &[], &segs, Some("Sikkim"));
        assert!(!ok);
        assert_eq!(reason, "numeric_funding_ambiguous_columns");
    }

    #[test]
    fn eng20_verify_state_exposure_enforces_scale_and_conflicting_unit_guards_before_inline() {
        let crore_row = rec(json!({"state": "Goa", "amount_inr_crore": "Rs. 12.5"}));
        assert!(
            verify_state_exposure(
                125_000_000.0,
                &[],
                std::slice::from_ref(&crore_row),
                "",
                Some("Goa")
            ),
            "Rs. 12.5 in amount_inr_crore must verify 12.5 Cr"
        );
        assert!(
            !verify_state_exposure(12.5, &[], &[crore_row], "", Some("Goa")),
            "Rs. 12.5 in amount_inr_crore must NOT also verify 12.5 INR via inline_exposure"
        );

        let conflict_row = rec(json!({"state": "Goa", "amount_inr_lakh_million": "Rs. 25"}));
        assert!(
            !verify_state_exposure(25.0, &[], &[conflict_row], "", Some("Goa")),
            "conflicting-scale column amount_inr_lakh_million must reject Rs. 25"
        );
    }

    #[test]
    fn eng41_page_has_exposure_preserves_state_table_across_currency_subheader() {
        let annexure = "\
State/UT       2023-24   2024-25
(Rs. in Crore)
Goa            5.00      5.00
Kerala         100.00    200.00
Grand Total    6000.00   6000.00
";
        let segs = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: annexure.into(),
            norm_text: norm_search(annexure),
        }];
        assert!(
            verify_state_exposure(50_000_000.0, &segs, &[], "", Some("Goa")),
            "Goa row 5.00 Cr must verify"
        );
        assert!(
            !verify_state_exposure(60_000_000_000.0, &segs, &[], "", Some("Goa")),
            "All-India Grand Total 6000.00 Cr must NOT verify for Goa after (Rs. in Crore) sub-header"
        );
    }

    #[test]
    fn eng42_cross_state_prose_and_new_delhi_dateline_do_not_leak_zero_funding() {
        // 1. Cross-state prose: Kerala got 500 Cr while Goa got 0 -> must NOT certify zero for Kerala!
        let cross_prose = "In FY 2024-25, Kerala received Rs. 500 crore, while Goa received zero funds in FY 2024-25.";
        let spec_kl: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Kerala",
            "walkback_summary": "Zero funding in FY 2024-25."
        }))
        .unwrap();
        let segs_kl = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: cross_prose.into(),
            norm_text: norm_search(cross_prose),
        }];
        let (ok_kl, _, _) =
            verify_numeric_funding_binding_with_state(&spec_kl, &[], &segs_kl, Some("Kerala"));
        assert!(
            !ok_kl,
            "Goa's zero funding clause must not leak into Kerala"
        );

        // 2. "New Delhi" dateline must NOT match UT of Delhi!
        let dateline =
            "New Delhi, 12 March 2025: No funds were released to West Bengal in FY 2024-25.";
        assert!(
            find_state_in_norm("delhi", &norm_search(dateline)).is_none(),
            "New Delhi dateline must not match UT of Delhi"
        );
        let spec_dl: Map<String, Value> = serde_json::from_value(json!({
            "state_or_ut": "Delhi",
            "walkback_summary": "Zero funding in FY 2024-25."
        }))
        .unwrap();
        let segs_dl = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: dateline.into(),
            norm_text: norm_search(dateline),
        }];
        let (ok_dl, _, _) =
            verify_numeric_funding_binding_with_state(&spec_dl, &[], &segs_dl, Some("Delhi"));
        assert!(
            !ok_dl,
            "New Delhi dateline + West Bengal zero funding must not verify Delhi"
        );

        // Genuine NCT of Delhi / Delhi mention still matches.
        let real_dl = "New Delhi, 12 March 2025: No funds were released to Delhi in FY 2024-25.";
        assert!(find_state_in_norm("delhi", &norm_search(real_dl)).is_some());
    }

    #[test]
    fn eng43_announced_end_and_discontinuation_cues_respect_boundaries_negation_and_distance() {
        let p_dt = NaiveDate::from_ymd_opt(2021, 4, 1);
        let empty_spec = Map::new();

        // 1. "still open as on 31 March 2026" must NOT match "till" inside "still".
        let seg_still = vec![TextSegment {
            archive_member: None,
            doc_role: "primary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "The scheme is still open as on 31 March 2026 with a major breakthrough on 30 June 2026.".into(),
            norm_text: norm_search("The scheme is still open as on 31 March 2026 with a major breakthrough on 30 June 2026."),
        }];
        assert_eq!(
            extract_announced_end_date(&empty_spec, &seg_still, &seg_still, p_dt).0,
            None,
            "ANNOUNCED_END_CUE_RE must not match 'till' inside 'still' or 'through' inside 'breakthrough'"
        );

        // 2. "quarter ending 30 September 2024" and negated "has not been discontinued on 30 September 2024"
        //    must NOT extract actual_end_date.
        for benign in [
            "Progress report for the quarter ending 30 September 2024 shows ongoing enrolment.",
            "The scheme has not been discontinued on 30 September 2024 and remains active.",
        ] {
            let seg = vec![TextSegment {
                archive_member: None,
                doc_role: "secondary".into(),
                locator: "p.1".into(),
                page: Some(1),
                is_page_text: true,
                raw_text: benign.into(),
                norm_text: norm_search(benign),
            }];
            assert_eq!(
                extract_actual_end_date(&empty_spec, &seg, p_dt).0,
                None,
                "must not extract discontinuation end date from: {benign}"
            );
        }

        // 3. Closer date to discontinuation cue beats farther walkback_date.
        let mut spec_wb = Map::new();
        spec_wb.insert("walkback_date".into(), json!("2024-09-15"));
        let seg_dist = vec![TextSegment {
            archive_member: None,
            doc_role: "secondary".into(),
            locator: "p.1".into(),
            page: Some(1),
            is_page_text: true,
            raw_text: "The scheme shall be discontinued on 31 March 2026 as per departmental review held on 15 September 2024.".into(),
            norm_text: norm_search("The scheme shall be discontinued on 31 March 2026 as per departmental review held on 15 September 2024."),
        }];
        assert_eq!(
            extract_actual_end_date(&spec_wb, &seg_dist, p_dt).0,
            NaiveDate::from_ymd_opt(2026, 3, 31),
            "closer date (31 March 2026) must beat farther walkback_date (15 September 2024)"
        );
    }

    #[test]
    fn eng56_direct_run_p8_sanitizes_engine_meta_identifiers_and_summary() {
        let recs = vec![rec(json!({
            "document": "primary",
            "page": 1,
            "raw_text": "Official notice for Citizen Benefit Scheme with verified launch terms and revised eligibility criteria."
        }))];
        let mut ctx = Context::new();
        ctx.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "fraud-case user@example.com",
                "scheme_slug": "corrupt-slug user@example.com",
                "scheme_name": "Citizen Benefit Scheme",
                "walkback_mechanism": "eligibility_narrowing",
                "retroactive_impact": "eligibility_narrowing",
                "promise_date": "2023-04-01",
                "walkback_date": "2024-09-15",
                "promise_evidence_tokens": ["missing fraud token user@example.com", "another missing token"],
                "walkback_evidence_tokens": ["revised eligibility", "criteria"]
            }),
        );
        let out_uneval = run_p8(&recs, &ctx).expect("eng56 uneval");
        assert_eq!(
            out_uneval.engine_meta.get("reason"),
            Some(&json!("evidence_tokens_not_verified"))
        );
        let meta_str = serde_json::to_string(&out_uneval.engine_meta).unwrap();
        assert!(
            !meta_str.contains("user@example.com"),
            "email PII leaked into direct run_p8 engine_meta: {meta_str}"
        );
        assert!(
            aiwatchdogs_core::safety::scan_forbidden_terms(&meta_str).is_empty(),
            "forbidden terms leaked into direct run_p8 uneval engine_meta: {meta_str}"
        );

        // Also test flagged direct run_p8 path.
        ctx.get_mut("sovereign_lies")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert(
                "promise_evidence_tokens".into(),
                json!(["Citizen Benefit Scheme", "verified launch terms"]),
            );
        let out_flag = run_p8(&recs, &ctx).expect("eng56 flagged");
        assert_eq!(out_flag.leads.len(), 1);
        let flag_meta_str = serde_json::to_string(&out_flag.engine_meta).unwrap();
        assert!(
            !flag_meta_str.contains("user@example.com"),
            "email PII leaked into flagged run_p8 engine_meta: {flag_meta_str}"
        );
        assert!(
            aiwatchdogs_core::safety::scan_forbidden_terms(&flag_meta_str).is_empty(),
            "forbidden terms leaked into flagged run_p8 engine_meta: {flag_meta_str}"
        );
    }

    #[test]
    fn eng20_eng42_and_lac_tokens_prevent_unscaled_fallthrough_and_cross_state_and_whereas_leaks() {
        // 1. ENG-42: `, whereas ` and `and` cross-state clauses without numeric amounts must not leak.
        for prose in [
            "Kerala received full allocation, whereas Goa received zero funds in FY 2024-25.",
            "Kerala received full allocation and Goa received zero funds in FY 2024-25.",
        ] {
            assert_eq!(
                prose_zero_funding_years_for_state(prose, "kerala"),
                None,
                "Goa's zero funding must not leak to Kerala: {prose}"
            );
            assert_eq!(
                prose_zero_funding_years_for_state(prose, "goa"),
                Some(vec!["2024-25".to_string()]),
                "Goa's own zero funding must still extract: {prose}"
            );
        }

        // 2. ENG-20: scaled column / metric_unit must NOT fall through to unscaled inline_exposure
        //    on bare currency values with trailing annotations ("Rs. 12.50 (provisional)").
        let prov_crore_row = rec(json!({
            "state": "Goa",
            "amount_inr_crore": "Rs. 12.50 (provisional)"
        }));
        assert!(
            !verify_state_exposure(12.5, &[], &[prov_crore_row], "", Some("Goa")),
            "Rs. 12.50 (provisional) in amount_inr_crore must NOT match unscaled 12.5 INR"
        );
        let prov_unit_row = rec(json!({
            "state": "Goa",
            "released_amount": "Rs. 12.50 (provisional)"
        }));
        assert!(
            !verify_state_exposure(12.5, &[], &[prov_unit_row], "INR crore", Some("Goa")),
            "Rs. 12.50 (provisional) under metric_unit='INR crore' must NOT match unscaled 12.5 INR"
        );
        // Explicit scale unit inside annotated cell still verifies at its declared scale.
        let explicit_unit_row = rec(json!({
            "state": "Goa",
            "amount_inr_crore": "Rs. 12.50 crore (provisional)"
        }));
        assert!(verify_state_exposure(
            125_000_000.0,
            &[],
            &[explicit_unit_row],
            "",
            Some("Goa")
        ));

        // 3. "lac" / "lacs" unit tokens inside numeric runs must not break extract_num_or_nil_cells.
        assert_eq!(
            extract_num_or_nil_cells("0.00 Lac  50.00 Lacs"),
            vec!["0.00".to_string(), "50.00".to_string()]
        );
    }
}
