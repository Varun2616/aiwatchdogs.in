//! Deterministic zero-cost verifier for AI-extracted public document tables (R1).
//!
//! Verifies both Union Budget SBE tables (`verify_budget_extraction`) and generalized
//! public-record extractions (`verify_document_extraction`) with NUL-stripping, DPDP PII &
//! BNS Sec 356 neutrality checks, column-header anchoring, vertical Grand Total closure,
//! horizontal triple checks, cross-line figure-mixing anti-spoofing, contextual scale-unit
//! grounding, and seeded golden calibration.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

use aiwatchdogs_core::numbers::is_valid_comma_grouping;
use aiwatchdogs_core::safety::{scan_forbidden_terms, scrub_pii_in_value_with_tags};
use aiwatchdogs_projects::reading::{
    eci_state_label, reading_page_count, ReadingPageSelection, ECI_SEGMENT_REPORT,
};
use aiwatchdogs_projects::SHA256_RE;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::VerificationOutcome;
mod eci;

pub const DEFAULT_ABS_TOLERANCE: f64 = 0.05;
pub const DEFAULT_REL_TOLERANCE: f64 = 0.001;
pub(crate) use aiwatchdogs_projects::reading::MAX_EXTRACTION_ROWS;
pub(crate) const MAX_FORBIDDEN_TERM_SCAN_DEPTH: usize = 32;
pub(crate) const MAX_SANITIZE_DEPTH: usize = 32;

static WS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").expect("valid WS_RE"));
static PUNCT_NORM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^\w.%₹/-]+").expect("valid PUNCT_NORM_RE"));
static COMPOUND_SCALE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(lakhs?|lacs?)\s+(crores?|crs?\.?)|(thousands?)\s+(crores?|crs?\.?)|(hundreds?)\s+(crores?|crs?\.?)|(hundreds?)\s+(lakhs?|lacs?))",
    )
    .expect("valid COMPOUND_SCALE_RE")
});
static DEVANAGARI_COMPOUND_SCALE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:(लाखों|लाख)\s+(करोड़ों|करोडों|करोड़|करोड)|(हज़ारों|हजारों|हज़ार|हजार)\s+(करोड़ों|करोडों|करोड़|करोड)|(सौ)\s+(करोड़ों|करोडों|करोड़|करोड)|(सौ)\s+(लाखों|लाख))")
        .expect("valid DEVANAGARI_COMPOUND_SCALE_RE")
});
static ACCOUNTING_NEG_PAREN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\(\s*(\d{1,3}(?:,\d{2,3})+(?:\.\d+)?|\d+\.\d+|\.\d+)\s*\)")
        .expect("valid ACCOUNTING_NEG_PAREN_RE")
});
static UNSCALED_CURRENCY_FIG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:₹|\b(?:rs\.?|inr|rupees?))\s*-?\d[\d,]*(?:\.\d+)?")
        .expect("valid UNSCALED_CURRENCY_FIG_RE")
});
static TRAILING_THOUSAND_SUFFIX_WS_RE: LazyLock<Regex> = LazyLock::new(|| {
    let apos = r"['\u{2018}\u{2019}\u{02BC}`\u{2032}]";
    let end_ok = r"(?:$|[^0-9,a-zA-Z.]|\.(?:$|[^0-9]))";
    let pat = format!(
        r"(?i)^(?:{apos}\s*000(?:{apos}?s)?{end_ok}|000(?:{apos}s?|s){end_ok}|\(\s*(?:in\s+)?(?:{apos}\s*000(?:{apos}?s)?|000(?:{apos}s?|s)?)\s*\))"
    );
    Regex::new(&pat).expect("valid TRAILING_THOUSAND_SUFFIX_WS_RE")
});
static TRAILING_THOUSAND_SUFFIX_TIGHT_RE: LazyLock<Regex> = LazyLock::new(|| {
    let apos = r"['\u{2018}\u{2019}\u{02BC}`\u{2032}]";
    let end_ok = r"(?:$|[^0-9,a-zA-Z.]|\.(?:$|[^0-9]))";
    let pat = format!(
        r"(?i)^(?:{apos}\s*000{apos}?s{end_ok}|\(\s*(?:in\s+)?(?:{apos}\s*000(?:{apos}?s)?|000(?:{apos}s?|s)?)\s*\))"
    );
    Regex::new(&pat).expect("valid TRAILING_THOUSAND_SUFFIX_TIGHT_RE")
});
static SUMMARY_QUOTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\bgrand\s+total\b|\bsub[\s-]*total\b|\bnet\s+total\b|\btotal\s*[-–—:]|\btotal\s+-?\d[\d,]*(?:\.\d+)?|^\s*(?:gross|net|revenue|capital)\s+(?:-?\d[\d,]*(?:\.\d+)?|\.{2,}))",
    )
    .expect("valid SUMMARY_QUOTE_RE")
});
static SUMMARY_LABEL_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:grand\s+total|sub[\s-]*total|net\s+total|total\s*[-–—:])")
        .expect("valid SUMMARY_LABEL_PREFIX_RE")
});
static LEADING_ROW_SERIAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^\s*(?:row\s*\d+\s*[:.\)\-]\s*|s\.?\s*no\.?\s*\d+\s*[:.\)\-]?\s+|\d{1,4}\s*[\.\)]\s+|\([a-z0-9]{1,3}\)\s+|[a-z]\)\s+)",
    )
    .expect("valid LEADING_ROW_SERIAL_RE")
});
static ENDS_WITH_FIGURE_OR_UNIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\d+(?:\.\d+)?\s*(?:%|percent|pct|crs?\.?|crores?|lakhs?|lacs?|thousands?|millions?|mn\.?|billions?|bn\.?|km|kms|mw|kw|ha|rs\.?|inr)?|[\)\]])$",
    )
    .expect("valid ENDS_WITH_FIGURE_OR_UNIT_RE")
});
static TEXT_SCALE_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(billions?|crores?|millions?|lakhs?|lacs?|thousands?)")
        .expect("valid TEXT_SCALE_WORD_RE")
});
static DEVANAGARI_SCALE_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(अरबों|अरब|करोड़ों|करोडों|करोड़|करोड|लाखों|लाख|हज़ारों|हजारों|हज़ार|हजार)")
        .expect("valid DEVANAGARI_SCALE_WORD_RE")
});
static UNIT_THOUSAND_MARKER_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Matches Indian statistical thousand notations in `unit` strings:
    //   - Apostrophe/prime prefix: `'000`, `’000`, `‘000`, `` `000 ``, `′000`, `'000s`, `'000's`,
    //     `Rs. '000`, `Rs.'000`, `₹ '000`, `INR '000`, `(in '000)`, `('000 Rs.)`
    //   - Plural / trailing apostrophe: `000s`, `000's`, `(000s)`, `000'`
    //   - Parenthesized / `in` / currency-prefixed bare `000`: `(000)`, `(in 000)`, `(Rs. 000)`,
    //     `Rs. in 000`, `in 000`, `Rs. 000`, `₹ 000`, `INR 000`, `(000 Rs.)`
    // Strictly rejects plain numbers like `50,000`, `Rs. 50,000`, `1,00,000`, `0.000`, `1000`,
    // `2000s`, `50'000`, `0000`, and `Rs. 000.00`.
    let apos = r"['\u{2018}\u{2019}\u{02BC}`\u{2032}]";
    let cur = r"(?:₹|\b(?:rs\.?|inr|rupees?))";
    let end_ok = r"(?:$|[^0-9,a-zA-Z.]|\.(?:$|[^0-9]))";
    let pat = format!(
        r"(?i)(?:(?:^|[^0-9]){apos}\s*000(?:{apos}?s)?{end_ok}|(?:^|[^0-9.,])000(?:{apos}s?|s){end_ok}|\(\s*(?:{cur}\s*)?(?:in\s+)?(?:{cur}\s*)?000(?:\s*{cur})?\s*\)|\bin\s+(?:{cur}\s*)?000{end_ok}|{cur}\s*(?:[/:\-]\s*)?000{end_ok})"
    );
    Regex::new(&pat).expect("valid UNIT_THOUSAND_MARKER_RE")
});
static TABLE_HEADER_THOUSAND_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Matches thousand-scale table headers in page text (also inherited across multi-page tables):
    //   - `Value (Rs. '000)`, `Rs.'000`, `Rs. ’000`, `Rs. ‘000`, `₹ '000`, `INR '000`, `Rs. in '000`
    //   - `(in '000)`, `(in '000s)`, `(in 000)`, `(in 000s)`, `('000)`, `('000s)`, `(000s)`, `(000's)`
    //   - `('000 Rs.)`, `(Rs. 000)`, `(Value in '000)`, `Rs. in 000`, `Unit: Rs. '000`, `Unit: '000`
    let apos = r"['\u{2018}\u{2019}\u{02BC}`\u{2032}]";
    let cur = r"(?:₹|\b(?:rs\.?|inr|rupees?))";
    let hdr_kw = r"(?:₹|\b(?:rs\.?|inr|rupees?|amounts?|figures?|values?|expenditure|outlay|allocation|cost|unit|units|all\s+(?:amounts?|figures?|values?)))";
    let th_tok = format!(r"(?:{apos}\s*000(?:{apos}?s)?|000(?:{apos}s?|s))");
    let end_ok = r"(?:$|[^0-9,a-zA-Z.]|\.(?:$|[^0-9]))";
    let pat = format!(
        r"(?i)(?:{cur}\s*(?:in\s+)?{apos}\s*000(?:{apos}?s)?{end_ok}|\(\s*(?:{hdr_kw}\s+)?(?:in\s+)?(?:{cur}\s*)?{th_tok}(?:\s*{cur})?\s*\)|\(\s*(?:{hdr_kw}\s+)?in\s+(?:{cur}\s*)?000(?:\s*{cur})?\s*\)|\(\s*{cur}\s+000\s*\)|{hdr_kw}\s*[:=\-]?\s*(?:in\s+)?(?:{cur}\s*)?{th_tok}{end_ok}|{cur}\s+in\s+000{end_ok}|\bin\s+{cur}\s+000{end_ok})"
    );
    Regex::new(&pat).expect("valid TABLE_HEADER_THOUSAND_RE")
});
static TEXT_THOUSAND_MARKER_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Standalone apostrophe/plural thousand markers and OCR-dropped `Rs. 000` in page text.
    // Never matches plain comma/decimal/digit numbers like `50,000`, `Rs. 50,000`, `1,00,000`,
    // `24,767,000`, `0.000`, `2000s`, or `50'000`.
    let apos = r"['\u{2018}\u{2019}\u{02BC}`\u{2032}]";
    let cur = r"(?:₹|\b(?:rs\.?|inr|rupees?))";
    let end_ok = r"(?:$|[^0-9,a-zA-Z.]|\.(?:$|[^0-9]))";
    let pat = format!(
        r"(?i)(?:(?:^|[^0-9]){apos}000(?:{apos}?s)?{end_ok}|(?:^|[^0-9.,])000{apos}?s(?:$|[^0-9a-zA-Z])|{cur}\s+000{end_ok})"
    );
    Regex::new(&pat).expect("valid TEXT_THOUSAND_MARKER_RE")
});
static CONTEXTUAL_CURRENCY_ABBREV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:₹|\b(?:rs\.?|inr|rupees?))\s*(?:in\s+)?(?:\d[\d,]*(?:\.\d+)?\s*)?(crs?\.?|mn\.?|bn\.?)",
    )
    .expect("valid CONTEXTUAL_CURRENCY_ABBREV_RE")
});
static CONTEXTUAL_NUM_CRS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b\d[\d,]*(?:\.\d+)?\s+(crs\.?)").expect("valid CONTEXTUAL_NUM_CRS_RE")
});
static CONTEXTUAL_NUM_CR_NODOT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b\d[\d,]*(?:\.\d+)?\s+(cr)").expect("valid CONTEXTUAL_NUM_CR_NODOT_RE")
});
static NON_ACCOUNTING_CREDIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:debit\s+cards?|credit\s+cards?|(?:input\s+)?tax\s+credits?|micro[\s-]+credit|credit\s+guarantees?|credit[\s-]+linked|(?:agricultural|farm|rural|crop|institutional|bank|priority\s+sector|export|housing|education|student|carbon)\s+credit|credit\s+(?:co-?operative|society|societies|facilit(?:y|ies)|scheme|programme|program|flow|growth|disbursement|offtake|rating|score|limit|line|subsidy|support|delivery|plan|target|deposit|ratio|worthiness|institution|agency|bureau|counsel)|(?:letter|line)\s+of\s+credit)\b",
    )
    .expect("valid NON_ACCOUNTING_CREDIT_RE")
});
static ACCOUNTING_DEBIT_CREDIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:debit|credit)\b").expect("valid ACCOUNTING_DEBIT_CREDIT_RE")
});
static ACCOUNTING_DR_LEDGER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)(?:\b\d[\d,]*(?:\.\d+)?\s*dr\.?[ \t]*(?:[\|\)\],;:/\-\n\r]|$)|\bdr\.?\s*[:\-]?\s*(?:₹|\b(?:rs\.?|inr)\s*)?\d|\bdr\.?\s*[/&,-]\s*cr\.?\b|\bcr\.?\s*[/&,-]\s*dr\.?\b|\(\s*dr\.?\s*\)|(?:^|\|)\s*dr\.?\s*(?:\||$))",
    )
    .expect("valid ACCOUNTING_DR_LEDGER_RE")
});

static TABLE_HEADER_SCALE_RE: LazyLock<Regex> = LazyLock::new(|| {
    let scale = r"(billions?|bn\.?|crores?|crs?\.?|millions?|mn\.?|lakhs?|lacs?|thousands?)";
    let pat = format!(
        r"(?i)(?:\(\s*(?:(?:₹|\b(?:rs\.?|inr|rupees?|amounts?|figures?|values?|expenditure|outlay|allocation|cost))\s+)?in\s+(?:(?:₹|\b(?:rs\.?|inr|rupees?))\s+)?{scale}|(?:₹|\b(?:rs\.?|inr|rupees?|amounts?|figures?|values?|expenditure|outlay|allocation|cost|unit|units|all\s+(?:amounts?|figures?|values?)))\s*[:\-]?\s*in\s+(?:(?:₹|\b(?:rs\.?|inr|rupees?))\s+)?{scale}|\bin\s+(?:₹|\b(?:rs\.?|inr|rupees?))\s+{scale}|\(\s*(?:₹|\b(?:rs\.?|inr|rupees?))\s+{scale}\s*\)|\bunit\s*[:=\-]\s*(?:(?:₹|\b(?:rs\.?|inr|rupees?))\s*(?:in\s+)?)?{scale})"
    );
    Regex::new(&pat).expect("valid TABLE_HEADER_SCALE_RE")
});

const SUMMARY_LABEL_EXACT: &[&str] = &[
    "grand total",
    "total",
    "sub total",
    "subtotal",
    "gross",
    "net",
    "revenue",
    "capital",
];

const META_NON_METRIC_KEYS: &[&str] = &[
    "page",
    "line_number",
    "label",
    "verbatim_quote",
    "year",
    "fy",
    "financial_year",
    "id",
    "serial_no",
    "s_no",
];

const UNIT_SCALE_MULTIPLIERS: &[(&str, f64)] = &[
    ("billions", 1_000_000_000.0),
    ("billion", 1_000_000_000.0),
    ("bn", 1_000_000_000.0),
    ("अरबों", 1_000_000_000.0),
    ("अरब", 1_000_000_000.0),
    ("crores", 10_000_000.0),
    ("crore", 10_000_000.0),
    ("crs", 10_000_000.0),
    ("cr", 10_000_000.0),
    ("करोड़ों", 10_000_000.0),
    ("करोडों", 10_000_000.0),
    ("करोड़", 10_000_000.0),
    ("करोड", 10_000_000.0),
    ("millions", 1_000_000.0),
    ("million", 1_000_000.0),
    ("mn", 1_000_000.0),
    ("lakhs", 100_000.0),
    ("lakh", 100_000.0),
    ("lacs", 100_000.0),
    ("lac", 100_000.0),
    ("लाखों", 100_000.0),
    ("लाख", 100_000.0),
    ("thousands", 1_000.0),
    ("thousand", 1_000.0),
    ("हज़ारों", 1_000.0),
    ("हजारों", 1_000.0),
    ("हज़ार", 1_000.0),
    ("हजार", 1_000.0),
];

const UNIT_BASE_CURRENCY_MARKERS: &[&str] = &[
    "rupees",
    "rupee",
    "rs",
    "inr",
    "रुपये",
    "रुपए",
    "रुपया",
    "रुपयों",
    "रु",
];

const ENTITY_GROUNDING_STOPWORDS: &[&str] = &[
    "the",
    "and",
    "for",
    "from",
    "with",
    "that",
    "this",
    "under",
    "into",
    "over",
    "about",
    "state",
    "union",
    "india",
    "govt",
    "government",
    "ministry",
    "department",
    "dept",
    "office",
    "directorate",
    "secretariat",
    "board",
    "authority",
    "commission",
    "corporation",
    "corp",
    "company",
    "council",
    "public",
    "national",
    "central",
    "municipal",
    "district",
    "scheme",
    "mission",
    "project",
    "programme",
    "program",
    "total",
    "year",
    "years",
    "limited",
    "ltd",
];

const GENERIC_METRIC_ROW_WORDS: &[&str] = &[
    "value",
    "values",
    "amount",
    "amounts",
    "rs",
    "rs.",
    "inr",
    "rupee",
    "rupees",
    "total",
    "grand",
    "sub",
    "net",
    "gross",
    "quantity",
    "qty",
    "production",
    "royalty",
    "revenue",
    "capital",
    "expenditure",
    "outlay",
    "allocation",
    "cost",
    "price",
    "in",
    "of",
    "for",
    "per",
    "crore",
    "crores",
    "cr",
    "cr.",
    "crs",
    "lakh",
    "lakhs",
    "lac",
    "lacs",
    "thousand",
    "thousands",
    "th",
    "th.",
    "million",
    "millions",
    "billion",
    "billions",
    "tonnes",
    "tonne",
    "mt",
    "kg",
    "unit",
    "units",
    "fy",
    "p",
];

fn is_standalone_profile_page_title(
    cand_lines: &[(String, String)],
    entity_norm: &str,
    entity_words: &[&str],
    norm_quote: &str,
) -> bool {
    if cand_lines.len() < 5 || entity_norm.is_empty() {
        return false;
    }
    let (raw_title, norm_title) = &cand_lines[0];
    let trimmed_title = raw_title.trim();
    if trimmed_title.is_empty()
        || trimmed_title.chars().count() > 64
        || trimmed_title.chars().any(|c| c.is_ascii_digit())
    {
        return false;
    }
    let alpha_chars: Vec<char> = trimmed_title
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .collect();
    if alpha_chars.len() < 3 {
        return false;
    }
    let upper_count = alpha_chars
        .iter()
        .filter(|c| c.is_ascii_uppercase())
        .count();
    // Require uppercase-dominant standalone page title (e.g. "BAUXITE", "SALT (Rock)", "SILVER*"),
    // never matching mixed-case notice headers like "Other Agency Notice".
    if (upper_count as f64) / (alpha_chars.len() as f64) < 0.6 {
        return false;
    }
    let title_words: Vec<&str> = norm_title
        .split_whitespace()
        .filter(|w| w.chars().count() >= 3)
        .collect();
    if title_words.is_empty() {
        return false;
    }
    let title_matches_entity = norm_title == entity_norm
        || (!norm_title.is_empty()
            && norm_quote_matches_text(norm_title, entity_norm)
            && norm_title.chars().count() >= 3)
        || (!entity_words.is_empty() && title_words.iter().all(|tw| entity_words.contains(tw)));
    if !title_matches_entity {
        return false;
    }
    // Only allow page-title entity grounding when the quoted row itself is purely a generic
    // metric/unit line (e.g. "Value (Rs. '000) 15784174 ... 24767048") with no competing subject
    // words on the quoted line.
    let quote_alpha_words: Vec<&str> = norm_quote
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric() && c != '.'))
        .filter(|w| !w.is_empty() && w.chars().any(char::is_alphabetic))
        .collect();
    !quote_alpha_words.is_empty()
        && quote_alpha_words
            .iter()
            .all(|w| GENERIC_METRIC_ROW_WORDS.contains(w))
}

fn sanitize_nul_chars_checked_inner(val: &Value, depth: usize) -> Result<Value, String> {
    if depth > MAX_SANITIZE_DEPTH {
        return Err(format!(
            "Submission JSON nesting depth exceeds maximum allowed limit ({MAX_SANITIZE_DEPTH})."
        ));
    }
    match val {
        Value::String(s) => Ok(Value::String(s.replace('\0', ""))),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(sanitize_nul_chars_checked_inner(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if k.contains('\0') {
                    return Err(
                        "Submission JSON object key must not contain NUL bytes (\\u0000)."
                            .to_string(),
                    );
                }
                let cleaned_v = sanitize_nul_chars_checked_inner(v, depth + 1)?;
                if out.insert(k.clone(), cleaned_v).is_some() {
                    return Err(format!(
                        "Submission JSON contains duplicate object key '{k}' after sanitization."
                    ));
                }
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

/// Fail-closed NUL sanitizer (`VB-C01`): rejects any JSON object key containing `'\0'` (preventing
/// `BTreeMap` key-shadowing overwrites), caps recursion depth at `MAX_SANITIZE_DEPTH` (32), and
/// strips `'\0'` from string values.
pub(crate) fn sanitize_nul_chars_checked(val: &Value) -> Result<Value, String> {
    sanitize_nul_chars_checked_inner(val, 0)
}

/// Return the first trimmed non-empty string among `keys` in `obj` (skipping explicit JSON `null`,
/// non-string values, and whitespace-only strings).
pub(crate) fn first_nonempty_str<'a>(
    obj: &'a Map<String, Value>,
    keys: &[&str],
) -> Option<&'a str> {
    for &k in keys {
        if let Some(s) = obj.get(k).and_then(Value::as_str).map(str::trim) {
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

/// Collapse commas ONLY inside valid Western (`1,234,567`) or Indian (`12,34,567`) digit groups
/// (never fusing invalid CSV tuples like `100,60,40` or `2024,500`), while normalizing Unicode
/// minus (`U+2212`) to ASCII `'-'`.
pub(crate) fn collapse_valid_digit_commas(text: &str) -> String {
    let normalized_minus = if text.contains('\u{2212}') {
        std::borrow::Cow::Owned(text.replace('\u{2212}', "-"))
    } else {
        std::borrow::Cow::Borrowed(text)
    };
    let s = normalized_minus.as_ref();
    if !s.contains(',') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut j = i;
            while j < len && bytes[j].is_ascii_digit() {
                j += 1;
            }
            while j < len && bytes[j] == b',' && bytes.get(j + 1).is_some_and(u8::is_ascii_digit) {
                j += 1;
                while j < len && bytes[j].is_ascii_digit() {
                    j += 1;
                }
            }
            let int_end = j;
            let has_comma = bytes[start..int_end].contains(&b',');
            let mut full_end = int_end;
            if full_end < len
                && bytes[full_end] == b'.'
                && bytes.get(full_end + 1).is_some_and(u8::is_ascii_digit)
            {
                full_end += 1;
                while full_end < len && bytes[full_end].is_ascii_digit() {
                    full_end += 1;
                }
            }
            let csv_comma_after = full_end < len
                && bytes[full_end] == b','
                && bytes.get(full_end + 1).is_some_and(u8::is_ascii_digit);
            let int_slice = &s[start..int_end];
            if has_comma && !csv_comma_after && is_valid_comma_grouping(int_slice) {
                for ch in s[start..full_end].chars() {
                    if ch != ',' {
                        out.push(ch);
                    }
                }
            } else {
                out.push_str(&s[start..full_end]);
            }
            i = full_end;
        } else {
            let ch = s[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

pub(crate) fn norm_text(text: &str) -> String {
    // Preserve accounting negative parentheses like `(50.00)`, `(1,250)`, or `(1,00,000)` as
    // `-50.00` / `-1250` / `-100000` BEFORE collapsing digit commas, guarding comma matches with
    // `is_valid_comma_grouping` so CSV tuples like `(100,60,40)` and footnotes/years like `(1)` /
    // `(2024)` are never negated (`VB-H35`).
    let neg_norm =
        ACCOUNTING_NEG_PAREN_RE.replace_all(text.trim(), |caps: &regex::Captures<'_>| {
            let inner = caps.get(1).map_or("", |m| m.as_str());
            if inner.contains(',') {
                let int_part = inner.split_once('.').map(|(ip, _)| ip).unwrap_or(inner);
                if !is_valid_comma_grouping(int_part) {
                    return caps[0].to_string();
                }
            }
            format!(" -{inner} ")
        });
    let comma_norm = collapse_valid_digit_commas(&neg_norm);
    let collapsed = WS_RE.replace_all(&comma_norm, " ").to_lowercase();
    let cleaned = PUNCT_NORM_RE.replace_all(&collapsed, " ");
    WS_RE.replace_all(cleaned.trim(), " ").into_owned()
}

fn is_meaningful_header(header: &str) -> bool {
    let norm = norm_text(header);
    norm.chars().filter(|c| c.is_alphanumeric()).count() >= 2
}

/// Reject punctuation-only text fields (`"."`, `"/"`, `"-"`, `"_"`, `"%"`, `"₹"`, `"???"`)
/// whose characters survive `PUNCT_NORM_RE` (`VER-02`). `unit` is exempted for `"₹"` / `"%"`.
fn has_meaningful_text_for_field(field_name: &str, trimmed: &str) -> bool {
    if trimmed.is_empty() || norm_text(trimmed).is_empty() {
        return false;
    }
    if field_name == "unit" {
        return trimmed
            .chars()
            .any(|c| c.is_alphanumeric() || matches!(c, '₹' | '%'));
    }
    trimmed.chars().any(char::is_alphanumeric)
}

pub(crate) fn round4(val: f64) -> f64 {
    if !val.is_finite() {
        return val;
    }
    if val.abs() >= 1e15 {
        return val.round();
    }
    (val * 10_000.0).round() / 10_000.0
}

pub(crate) fn round2(val: f64) -> f64 {
    if !val.is_finite() {
        return val;
    }
    if val.abs() >= 1e15 {
        return val.round();
    }
    (val * 100.0).round() / 100.0
}

fn is_allowed_currency_prefix(before: &str) -> bool {
    let prefix_slice = before.strip_suffix('.').unwrap_or(before);
    let word_len = prefix_slice
        .bytes()
        .rev()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    let word = &prefix_slice[prefix_slice.len() - word_len..];
    word.eq_ignore_ascii_case("rs") || word.eq_ignore_ascii_case("inr")
}

fn is_allowed_unit_suffix(after: &str) -> bool {
    let word_len = after
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    if word_len == 0 {
        return false;
    }
    matches!(
        after[..word_len].to_ascii_lowercase().as_str(),
        "cr" | "crs"
            | "crore"
            | "crores"
            | "l"
            | "lac"
            | "lacs"
            | "lakh"
            | "lakhs"
            | "k"
            | "m"
            | "mn"
            | "million"
            | "millions"
            | "b"
            | "bn"
            | "billion"
            | "billions"
            | "km"
            | "kms"
            | "cm"
            | "mm"
            | "ha"
            | "mw"
            | "kw"
            | "gw"
            | "kg"
            | "mt"
            | "ml"
            | "kl"
            | "mld"
            | "pct"
            | "rs"
            | "inr"
    )
}

fn is_followed_by_percent_marker(after: &str) -> bool {
    let trimmed = after.trim_start_matches([' ', '\t']);
    if trimmed.starts_with('%') {
        return true;
    }
    let word_len = trimmed
        .bytes()
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    if word_len == 0 {
        return false;
    }
    if trimmed
        .as_bytes()
        .get(word_len)
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return false;
    }
    matches!(
        trimmed[..word_len].to_ascii_lowercase().as_str(),
        "percent" | "percentage" | "pct"
    )
}

/// Extract numeric tokens together with their exact `(start_byte, end_byte, rounded_value, is_percent)`
/// spans into `text`.
fn extract_numeric_token_spans_detailed(text: &str) -> Vec<(usize, usize, f64, bool)> {
    const UNICODE_MINUS: &[u8] = "\u{2212}".as_bytes();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out: Vec<(usize, usize, f64, bool)> = Vec::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        let start = i;
        let is_unicode_minus = bytes[i..].starts_with(UNICODE_MINUS);
        let is_ascii_minus = b == b'-';
        let minus_len = if is_unicode_minus {
            UNICODE_MINUS.len()
        } else if is_ascii_minus {
            1
        } else {
            0
        };

        // Determine whether a numeric token begins at `i`.
        let (is_leading_dot, mut j) = if minus_len > 0 {
            if bytes.get(i + minus_len).is_some_and(u8::is_ascii_digit) {
                (false, i + minus_len)
            } else if bytes.get(i + minus_len) == Some(&b'.')
                && bytes.get(i + minus_len + 1).is_some_and(u8::is_ascii_digit)
                && !text[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            {
                (true, i + minus_len + 1)
            } else {
                i += minus_len;
                continue;
            }
        } else if b == b'.' {
            if bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
                && !text[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            {
                (true, i + 1)
            } else {
                i += 1;
                continue;
            }
        } else if b.is_ascii_digit() {
            (false, i)
        } else {
            i += 1;
            continue;
        };

        if is_leading_dot {
            while j < len && bytes[j].is_ascii_digit() {
                j += 1;
            }
        } else {
            while j < len && bytes[j].is_ascii_digit() {
                j += 1;
            }
            while j < len && bytes[j] == b',' && bytes.get(j + 1).is_some_and(u8::is_ascii_digit) {
                j += 1;
                while j < len && bytes[j].is_ascii_digit() {
                    j += 1;
                }
            }
            if j < len && bytes[j] == b'.' && bytes.get(j + 1).is_some_and(u8::is_ascii_digit) {
                j += 1;
                while j < len && bytes[j].is_ascii_digit() {
                    j += 1;
                }
            }
        }

        let end = j;
        let before = &text[..start];
        let after = &text[end..];

        // Reject multi-dot version/section/IP chains like `6.3.1.2` or `192.168.1.1`.
        if after.starts_with('.') && after.as_bytes().get(1).is_some_and(u8::is_ascii_digit) {
            i = end;
            while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            continue;
        }

        // Left boundary check: disallow word/underscore/dot unless standalone currency prefix (`Rs`/`Rs.`/`INR`/`INR.`).
        let prev_ch = before.chars().next_back();
        let left_ok = match prev_ch {
            None => true,
            Some(c) if c.is_ascii_alphanumeric() || c == '_' => {
                minus_len == 0 && !is_leading_dot && is_allowed_currency_prefix(before)
            }
            Some('.') => !is_leading_dot && is_allowed_currency_prefix(before),
            Some(_) => true,
        };
        if !left_ok {
            // Advance past ONLY the hyphen when `-` failed `left_ok` (e.g. `"50-100"` or `"Total-250.50"`)
            // so the positive figure immediately following the hyphen is still extracted (`VB-L44`).
            if minus_len > 0 {
                i += minus_len;
            } else {
                i = end;
            }
            continue;
        }

        // Right boundary check: disallow word/underscore unless recognized unit suffix (`Cr`/`L`/`km`/etc.).
        let next_ch = after.chars().next();
        let right_ok = match next_ch {
            None => true,
            Some(c) if c.is_ascii_alphanumeric() || c == '_' => is_allowed_unit_suffix(after),
            Some(_) => true,
        };
        if !right_ok {
            i = end;
            continue;
        }

        let is_pct = is_followed_by_percent_marker(after);
        let raw = &text[start..end];
        let raw_num_str: std::borrow::Cow<'_, str> = if is_unicode_minus {
            std::borrow::Cow::Owned(format!("-{}", &raw[UNICODE_MINUS.len()..]))
        } else {
            std::borrow::Cow::Borrowed(raw)
        };
        // Recognize accounting negative parentheses like `(50.00)` or `(1,250)` as negative figures
        // without flipping serials/footnotes/years like `(1)` or `(2024)`.
        let wrapped_in_parens = before.trim_end_matches([' ', '\t']).ends_with('(')
            && after.trim_start_matches([' ', '\t']).starts_with(')');
        let is_accounting_neg_paren = minus_len == 0
            && wrapped_in_parens
            && (raw_num_str.contains('.')
                || (raw_num_str.contains(',') && is_valid_comma_grouping(raw_num_str.as_ref())));

        let push_parsed = |s_off: usize,
                           e_off: usize,
                           slice: &str,
                           negate: bool,
                           pct: bool,
                           out: &mut Vec<(usize, usize, f64, bool)>| {
            if let Ok(mut f) = slice.replace(',', "").parse::<f64>() {
                if negate {
                    f = -f;
                }
                if f.is_finite() {
                    let r = round4(f);
                    if r.is_finite() {
                        let norm_zero = if r == 0.0 { 0.0 } else { r };
                        out.push((s_off, e_off, norm_zero, pct));
                    }
                }
            }
        };

        if raw_num_str.contains(',') {
            let body = raw_num_str
                .strip_prefix('-')
                .unwrap_or(raw_num_str.as_ref());
            let int_part = body.split_once('.').map(|(ip, _)| ip).unwrap_or(body);
            // If immediately followed by `,<digit>` (e.g. CSV `100,200.50,300`), or grouping is
            // neither valid Western nor valid Indian, split into separate CSV column numbers!
            let csv_comma_after =
                after.starts_with(',') && after.as_bytes().get(1).is_some_and(u8::is_ascii_digit);
            if !csv_comma_after && is_valid_comma_grouping(int_part) {
                push_parsed(
                    start,
                    end,
                    raw_num_str.as_ref(),
                    is_accounting_neg_paren,
                    is_pct,
                    &mut out,
                );
            } else {
                let mut seg_start = start;
                let pieces: Vec<&str> = raw.split(',').collect();
                for (p_idx, piece) in pieces.iter().enumerate() {
                    let seg_end = seg_start + piece.len();
                    if !piece.is_empty() {
                        let piece_clean: std::borrow::Cow<'_, str> = if p_idx == 0
                            && is_unicode_minus
                        {
                            std::borrow::Cow::Owned(format!("-{}", &piece[UNICODE_MINUS.len()..]))
                        } else {
                            std::borrow::Cow::Borrowed(piece)
                        };
                        let piece_pct = p_idx + 1 == pieces.len() && is_pct;
                        push_parsed(
                            seg_start,
                            seg_end,
                            piece_clean.as_ref(),
                            false,
                            piece_pct,
                            &mut out,
                        );
                    }
                    seg_start = seg_end + 1;
                }
            }
        } else {
            push_parsed(
                start,
                end,
                raw_num_str.as_ref(),
                is_accounting_neg_paren,
                is_pct,
                &mut out,
            );
        }

        i = end;
    }

    out
}

/// Extract numeric tokens together with their exact `(start_byte, end_byte, rounded_value)` spans.
///
/// Enforces valid Western (`1,234,567`) / Indian (`12,34,567`) comma grouping (splitting invalid
/// CSV comma runs like `100,60,40` or `2024,500` into distinct figures), supports leading-dot
/// decimals (`.75`, `-.75`), Unicode minus (`−50.00`), and accounting parentheses (`(50.00)`),
/// rejects dotted section chains (`6.3.1.2`), and permits currency prefixes (`Rs`/`INR`) and
/// unit suffixes (`Cr`/`L`/`km`).
pub(crate) fn extract_numeric_token_spans(text: &str) -> Vec<(usize, usize, f64)> {
    extract_numeric_token_spans_detailed(text)
        .into_iter()
        .map(|(s, e, v, _)| (s, e, v))
        .collect()
}

fn extract_non_percent_numeric_tokens(text: &str) -> Vec<f64> {
    let mut vals: Vec<f64> = Vec::new();
    let mut seen_bits: HashSet<u64> = HashSet::new();
    for (_, _, v, is_pct) in extract_numeric_token_spans_detailed(text) {
        if !is_pct && seen_bits.insert(v.to_bits()) {
            vals.push(v);
        }
    }
    vals
}

fn extract_non_percent_numeric_tokens_with_words(text: &str) -> Vec<f64> {
    let mut vals = extract_non_percent_numeric_tokens(text);
    let mut seen_bits: HashSet<u64> = vals.iter().map(|v| v.to_bits()).collect();
    for wv in extract_spelled_number_tokens(text) {
        if seen_bits.insert(wv.to_bits()) {
            vals.push(wv);
        }
    }
    vals
}

pub(crate) fn extract_numeric_tokens(text: &str) -> Vec<f64> {
    let mut vals: Vec<f64> = Vec::new();
    let mut seen_bits: HashSet<u64> = HashSet::new();
    for (_, _, v) in extract_numeric_token_spans(text) {
        if seen_bits.insert(v.to_bits()) {
            vals.push(v);
        }
    }
    vals
}

/// Extract unambiguous spelled-out English cardinal number words (0..=999, including hyphenated
/// compounds such as `"twenty-seven"`, `"twenty-four-hour"`, `"five-year"`, and `<unit> hundred`
/// forms such as `"two hundred"` / `"two hundred and fifty"`) from official prose so quotes like
/// `"nine stations"` ground extracted integer counts without merging across punctuation/newlines.
pub(crate) fn extract_spelled_number_tokens(text: &str) -> Vec<f64> {
    fn parse_small_word(w: &str) -> Option<u32> {
        match w {
            "zero" | "nil" => Some(0),
            "one" => Some(1),
            "two" => Some(2),
            "three" => Some(3),
            "four" => Some(4),
            "five" => Some(5),
            "six" => Some(6),
            "seven" => Some(7),
            "eight" => Some(8),
            "nine" => Some(9),
            "ten" => Some(10),
            "eleven" => Some(11),
            "twelve" => Some(12),
            "thirteen" => Some(13),
            "fourteen" => Some(14),
            "fifteen" => Some(15),
            "sixteen" => Some(16),
            "seventeen" => Some(17),
            "eighteen" => Some(18),
            "nineteen" => Some(19),
            _ => None,
        }
    }
    fn parse_tens_word(w: &str) -> Option<u32> {
        match w {
            "twenty" => Some(20),
            "thirty" => Some(30),
            "forty" => Some(40),
            "fifty" => Some(50),
            "sixty" => Some(60),
            "seventy" => Some(70),
            "eighty" => Some(80),
            "ninety" => Some(90),
            _ => None,
        }
    }
    fn parse_unit_word(w: &str) -> Option<u32> {
        match w {
            "one" => Some(1),
            "two" => Some(2),
            "three" => Some(3),
            "four" => Some(4),
            "five" => Some(5),
            "six" => Some(6),
            "seven" => Some(7),
            "eight" => Some(8),
            "nine" => Some(9),
            _ => None,
        }
    }

    let mut vals: Vec<f64> = Vec::new();
    let mut seen_bits: HashSet<u64> = HashSet::new();
    let mut push_val = |v: u32| {
        let f = f64::from(v);
        if seen_bits.insert(f.to_bits()) {
            vals.push(f);
        }
    };

    // Collect contiguous ASCII alphabetic word spans with exact byte offsets so we can verify the
    // raw separator between adjacent tokens (only `" "` or `"-"` may join compound numbers).
    let bytes = text.as_bytes();
    let mut tokens: Vec<(usize, usize, String)> = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos].is_ascii_alphabetic() {
            let start = pos;
            while pos < bytes.len() && bytes[pos].is_ascii_alphabetic() {
                pos += 1;
            }
            let end = pos;
            let prev_bad = text[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            let next_bad = text[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !prev_bad && !next_bad {
                tokens.push((start, end, text[start..end].to_ascii_lowercase()));
            }
        } else {
            pos += 1;
        }
    }

    let is_compound_sep = |idx_a: usize, idx_b: usize| -> bool {
        let sep = &text[tokens[idx_a].1..tokens[idx_b].0];
        sep == " " || sep == "-"
    };

    let parse_1_to_99 = |idx: usize| -> Option<(u32, usize)> {
        let w = tokens.get(idx)?.2.as_str();
        if let Some(t) = parse_tens_word(w) {
            if idx + 1 < tokens.len() && is_compound_sep(idx, idx + 1) {
                if let Some(u) = parse_unit_word(tokens[idx + 1].2.as_str()) {
                    return Some((t + u, idx + 2));
                }
            }
            return Some((t, idx + 1));
        }
        if let Some(s) = parse_small_word(w).filter(|&v| v >= 1) {
            return Some((s, idx + 1));
        }
        None
    };

    let mut i = 0usize;
    while i < tokens.len() {
        let w = tokens[i].2.as_str();
        if let Some(u) = parse_unit_word(w) {
            if i + 1 < tokens.len() && is_compound_sep(i, i + 1) && tokens[i + 1].2 == "hundred" {
                let mut total = u * 100;
                let mut next = i + 2;
                if next + 1 < tokens.len()
                    && is_compound_sep(next - 1, next)
                    && tokens[next].2 == "and"
                    && is_compound_sep(next, next + 1)
                {
                    if let Some((rem, after_rem)) = parse_1_to_99(next + 1) {
                        total += rem;
                        next = after_rem;
                    }
                } else if next < tokens.len() && is_compound_sep(next - 1, next) {
                    if let Some((rem, after_rem)) = parse_1_to_99(next) {
                        total += rem;
                        next = after_rem;
                    }
                }
                push_val(total);
                i = next;
                continue;
            }
        }
        if let Some(t) = parse_tens_word(w) {
            if i + 1 < tokens.len() && is_compound_sep(i, i + 1) {
                if let Some(u) = parse_unit_word(tokens[i + 1].2.as_str()) {
                    push_val(t + u);
                    i += 2;
                    continue;
                }
            }
            push_val(t);
        } else if let Some(n) = parse_small_word(w) {
            push_val(n);
        }
        i += 1;
    }
    vals
}

pub(crate) fn extract_numeric_tokens_with_words(text: &str) -> Vec<f64> {
    let mut vals = extract_numeric_tokens(text);
    let mut seen_bits: HashSet<u64> = vals.iter().map(|v| v.to_bits()).collect();
    for wv in extract_spelled_number_tokens(text) {
        if seen_bits.insert(wv.to_bits()) {
            vals.push(wv);
        }
    }
    vals
}

fn num_present_in_set(val: f64, token_set: &[f64], tol: f64) -> bool {
    let rounded = round4(val);
    token_set.iter().any(|&tok| (rounded - tok).abs() <= tol)
}

fn has_at_least_three_alpha(text: &str) -> bool {
    text.chars().filter(|c| c.is_alphabetic()).take(3).count() >= 3
}

fn strip_leading_row_serial(line: &str) -> (&str, bool) {
    if let Some(m) = LEADING_ROW_SERIAL_RE.find(line) {
        (&line[m.end()..], true)
    } else {
        (line, false)
    }
}

fn ends_with_prose_connector(trimmed: &str) -> bool {
    if trimmed.ends_with(',') {
        return true;
    }
    if let Some(last_word) = trimmed.split_whitespace().last() {
        let lw = last_word.trim_end_matches(|c: char| !c.is_alphabetic());
        if matches!(
            lw,
            "and"
                | "or"
                | "of"
                | "the"
                | "a"
                | "an"
                | "in"
                | "on"
                | "at"
                | "to"
                | "for"
                | "by"
                | "with"
                | "from"
                | "as"
                | "that"
                | "which"
                | "who"
                | "was"
                | "were"
                | "is"
                | "are"
                | "be"
                | "been"
                | "has"
                | "have"
                | "had"
                | "its"
                | "their"
                | "this"
                | "these"
                | "those"
                | "into"
                | "under"
                | "during"
                | "between"
                | "out"
                | "per"
        ) {
            return true;
        }
    }
    false
}

fn line_looks_like_data_row_in_span(
    line: &str,
    prev_line: Option<&str>,
    next_line: Option<&str>,
) -> bool {
    if !has_at_least_three_alpha(line) {
        return false;
    }
    let trimmed = line.trim();
    let (rest, has_serial) = strip_leading_row_serial(trimmed);
    let has_data_num = !extract_numeric_tokens(rest).is_empty();
    if !has_data_num {
        return false;
    }
    if has_serial {
        return true;
    }
    if trimmed.contains('|') || trimmed.contains('\t') || trimmed.contains("  ") {
        return true;
    }
    if trimmed.chars().next().is_some_and(char::is_lowercase) {
        return false;
    }
    if prev_line.is_some_and(|p| ends_with_prose_connector(p.trim()))
        || ends_with_prose_connector(trimmed)
    {
        return false;
    }
    if ENDS_WITH_FIGURE_OR_UNIT_RE.is_match(trimmed) {
        return true;
    }
    // Wrapped prose sentence: continues onto a lowercase next line without tabular delimiters
    if next_line.is_some_and(|n| n.trim().chars().next().is_some_and(char::is_lowercase)) {
        return false;
    }
    if !trimmed.ends_with('.') {
        return true;
    }
    // Period-terminated short tabular rows (e.g. "Gujarat 136 83 pending.\nMaharashtra 200 150 completed.")
    let tok_cnt = trimmed.split_whitespace().count();
    let num_cnt = extract_numeric_tokens(rest).len();
    if tok_cnt <= 10 && num_cnt >= 2 {
        return true;
    }
    if tok_cnt <= 10 {
        let neighbor_looks_tabular = |nb: Option<&str>| -> bool {
            let Some(n) = nb.map(str::trim).filter(|s| !s.is_empty()) else {
                return false;
            };
            let starts_upper = n.chars().next().is_some_and(char::is_uppercase);
            let nb_toks = n.split_whitespace().count();
            starts_upper
                && nb_toks <= 10
                && !ends_with_prose_connector(n)
                && has_at_least_three_alpha(n)
                && !extract_numeric_tokens(strip_leading_row_serial(n).0).is_empty()
        };
        if neighbor_looks_tabular(prev_line) || neighbor_looks_tabular(next_line) {
            return true;
        }
    }
    false
}

/// Find the next boundary-aware match span `(start, end)` of `norm_quote` inside `norm_haystack`
/// starting at byte offset `start_from`, preventing sign flips (`-50.00`), digit splicing (`150.00`),
/// decimal slicing (`.50`), and percentage stripping (`50.00` inside `50.00%`).
fn find_norm_quote_match_span_from(
    norm_quote: &str,
    norm_haystack: &str,
    start_from: usize,
) -> Option<(usize, usize)> {
    if norm_quote.is_empty() || norm_haystack.is_empty() || start_from >= norm_haystack.len() {
        return None;
    }
    let first = norm_quote.chars().next()?;
    let last = norm_quote.chars().next_back()?;

    let mut search_from = start_from;
    while let Some(rel_idx) = norm_haystack[search_from..].find(norm_quote) {
        let start = search_from + rel_idx;
        let end = start + norm_quote.len();
        let before = &norm_haystack[..start];
        let after = &norm_haystack[end..];
        let prev_ch = before.chars().next_back();
        let next_ch = after.chars().next();

        let left_ok = if first.is_ascii_digit() {
            let prev_word = prev_ch.is_some_and(|c| {
                c.is_alphanumeric() || c == '_' || is_devanagari_combining_mark(c)
            });
            let prev_minus = prev_ch == Some('-');
            let prev_decimal_dot = before.ends_with('.')
                && before[..before.len() - 1]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !c.is_alphabetic());
            !prev_word && !prev_minus && !prev_decimal_dot
        } else if first == '-' {
            !prev_ch
                .is_some_and(|c| c.is_alphanumeric() || c == '_' || is_devanagari_combining_mark(c))
        } else if first.is_alphanumeric() || first == '_' || is_devanagari_combining_mark(first) {
            let prev_word = prev_ch.is_some_and(|c| {
                c.is_alphanumeric() || c == '_' || is_devanagari_combining_mark(c)
            });
            let prev_digit_dot = before.ends_with('.')
                && before[..before.len() - 1]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_digit());
            !prev_word && !prev_digit_dot
        } else if first == '.' {
            !prev_ch.is_some_and(|c| c.is_ascii_digit() || c == '.')
        } else {
            true
        };

        let right_ok =
            if last.is_alphanumeric() || last == '_' || is_devanagari_combining_mark(last) {
                let next_word = next_ch.is_some_and(|c| {
                    c.is_alphanumeric() || c == '_' || is_devanagari_combining_mark(c)
                });
                let next_dot_digit = after.starts_with('.')
                    && after[1..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_digit());
                let next_pct = last.is_ascii_digit() && next_ch == Some('%');
                !next_word && !next_dot_digit && !next_pct
            } else if last == '.' {
                !next_ch.is_some_and(|c| c.is_ascii_digit())
            } else {
                true
            };

        if left_ok && right_ok {
            return Some((start, end));
        }
        let step = norm_haystack[start..]
            .chars()
            .next()
            .map(char::len_utf8)
            .unwrap_or(1);
        search_from = start + step;
    }
    None
}

/// Boundary-aware normalized quote matcher so `"50.00 Scheme Alpha"` cannot match inside
/// `"-50.00 Scheme Alpha"`, `"150.00 Scheme Alpha"`, `".50 Scheme Alpha"`, `"50.007"`, or `"50.00%"`.
pub(crate) fn norm_quote_matches_text(norm_quote: &str, norm_haystack: &str) -> bool {
    find_norm_quote_match_span_from(norm_quote, norm_haystack, 0).is_some()
}

/// Precomputed per-page normalized line index allowing `O(log L)` quote-to-line span lookup with
/// zero per-window allocations (`VB-H42`).
struct IndexedPageLines {
    lines: Vec<(String, String)>,
    joined_norm: String,
    line_ranges: Vec<(usize, usize, usize)>,
}

impl IndexedPageLines {
    fn from_raw(raw_page: &str) -> Self {
        let lines: Vec<(String, String)> = raw_page
            .lines()
            .filter(|ln| !ln.trim().is_empty())
            .map(|ln| (ln.to_string(), norm_text(ln)))
            .collect();
        let total_cap: usize = lines.iter().map(|(_, n)| n.len() + 1).sum();
        let mut joined_norm = String::with_capacity(total_cap);
        let mut line_ranges = Vec::with_capacity(lines.len());
        for (li, (_, norm_ln)) in lines.iter().enumerate() {
            if norm_ln.is_empty() {
                continue;
            }
            if !joined_norm.is_empty() {
                joined_norm.push(' ');
            }
            let start = joined_norm.len();
            joined_norm.push_str(norm_ln);
            let end = joined_norm.len();
            line_ranges.push((start, end, li));
        }
        Self {
            lines,
            joined_norm,
            line_ranges,
        }
    }

    /// Return `(single_line_indices, best_multi_line_span_inclusive)` in `O(matches * log L)` time.
    fn locate_quote_lines(
        &self,
        norm_q: &str,
        max_win_len: usize,
    ) -> (Vec<usize>, Option<(usize, usize)>) {
        if norm_q.is_empty() || self.line_ranges.is_empty() {
            return (Vec::new(), None);
        }
        let mut single_lines: Vec<usize> = Vec::new();
        let mut seen_single: HashSet<usize> = HashSet::new();
        let mut best_span: Option<(usize, usize)> = None;
        let mut cursor = 0usize;
        while let Some((m_start, m_end)) =
            find_norm_quote_match_span_from(norm_q, &self.joined_norm, cursor)
        {
            let first_pos = self.line_ranges.partition_point(|r| r.1 <= m_start);
            let last_pos = self
                .line_ranges
                .partition_point(|r| r.0 < m_end)
                .saturating_sub(1);
            if first_pos < self.line_ranges.len()
                && last_pos < self.line_ranges.len()
                && first_pos <= last_pos
            {
                let orig_first = self.line_ranges[first_pos].2;
                let orig_last = self.line_ranges[last_pos].2;
                if orig_first == orig_last {
                    if seen_single.insert(orig_first) {
                        single_lines.push(orig_first);
                    }
                } else {
                    let span_len = orig_last - orig_first + 1;
                    if span_len <= max_win_len {
                        let replace = best_span.is_none_or(|(bf, bl)| span_len < (bl - bf + 1));
                        if replace {
                            best_span = Some((orig_first, orig_last));
                        }
                    }
                }
            }
            let step = self.joined_norm[m_start..]
                .chars()
                .next()
                .map(char::len_utf8)
                .unwrap_or(1);
            cursor = m_start + step;
        }
        (single_lines, best_span)
    }
}

/// Fail-closed recursive BNS Sec 356 forbidden-term scanner for R1 extraction payloads.
///
/// Scans all keys and values up to `MAX_FORBIDDEN_TERM_SCAN_DEPTH` (failing closed above max
/// depth), exempting ONLY direct string values of `rows[idx].verbatim_quote` where `idx` is in
/// `grounded_row_indices` (verified verbatim on a text-backed page) and top-level
/// `evidence_quote`/`verbatim_quote` ONLY when verified verbatim on a text-backed page (`VB-H37`).
fn scan_r1_forbidden_terms(
    val: &Value,
    depth: usize,
    top_quote_skip_key: Option<&str>,
    grounded_row_indices: Option<&HashSet<usize>>,
    in_grounded_row_obj: bool,
    out: &mut BTreeSet<String>,
) {
    if depth > MAX_FORBIDDEN_TERM_SCAN_DEPTH {
        out.insert("max_nesting_depth_exceeded".to_string());
        return;
    }
    match val {
        Value::String(s) => {
            if !s.trim().is_empty() {
                for t in scan_forbidden_terms(s) {
                    out.insert(t);
                }
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let row_exempt =
                    depth == 1 && grounded_row_indices.is_some_and(|set| set.contains(&idx));
                scan_r1_forbidden_terms(item, depth + 1, None, None, row_exempt, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if !k.trim().is_empty() {
                    for t in scan_forbidden_terms(k) {
                        out.insert(t);
                    }
                }
                if depth == 0 && top_quote_skip_key == Some(k.as_str()) && v.is_string() {
                    continue;
                }
                if in_grounded_row_obj && depth == 2 && k == "verbatim_quote" && v.is_string() {
                    continue;
                }
                let pass_rows = if depth == 0 && k == "rows" {
                    grounded_row_indices
                } else {
                    None
                };
                scan_r1_forbidden_terms(v, depth + 1, None, pass_rows, false, out);
            }
        }
        _ => {}
    }
}

fn is_pure_numeric_continuation_line(raw_line: &str) -> bool {
    let s = raw_line.trim();
    if s.is_empty() || SUMMARY_QUOTE_RE.is_match(s) {
        return false;
    }
    if s.chars().any(char::is_alphabetic) {
        return false;
    }
    !extract_numeric_tokens(s).is_empty()
}

pub(crate) fn to_float(val: &Value) -> Option<f64> {
    match val {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            // Match explicit printed nil/dash markers BEFORE stripping currency prefixes (`VB-M66`).
            if matches!(
                trimmed,
                "-" | "—" | "–" | "nil" | "Nil" | "NIL" | "…" | "..."
            ) {
                return Some(0.0);
            }
            // Strip at most one leading currency prefix (case-insensitive: ₹, Rs., Rs, INR).
            let mut rest = trimmed;
            if let Some(after) = rest.strip_prefix('₹') {
                rest = after.trim_start();
            } else {
                let low = rest.to_ascii_lowercase();
                for prefix in ["rs.", "inr.", "rs", "inr"] {
                    if let Some(after_low) = low.strip_prefix(prefix) {
                        let boundary_ok = prefix.ends_with('.')
                            || after_low.is_empty()
                            || after_low.starts_with(|c: char| {
                                c.is_ascii_whitespace()
                                    || c.is_ascii_digit()
                                    || matches!(c, '-' | '+' | '.' | '\u{2212}')
                            });
                        if boundary_ok {
                            rest = rest[prefix.len()..].trim_start();
                            break;
                        }
                    }
                }
            }
            let normalized: std::borrow::Cow<'_, str> = if rest.contains('\u{2212}') {
                std::borrow::Cow::Owned(rest.replace('\u{2212}', "-"))
            } else {
                std::borrow::Cow::Borrowed(rest)
            };
            let rest = normalized.trim();
            if rest.is_empty() {
                return None;
            }
            if rest.contains(',') {
                let unsigned = rest
                    .strip_prefix('-')
                    .or_else(|| rest.strip_prefix('+'))
                    .unwrap_or(rest);
                let int_part = unsigned
                    .split_once('.')
                    .map(|(ip, _)| ip)
                    .unwrap_or(unsigned);
                if !is_valid_comma_grouping(int_part) {
                    return None;
                }
                rest.replace(',', "")
                    .parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite())
            } else {
                rest.parse::<f64>().ok().filter(|f| f.is_finite())
            }
        }
    }
}

fn strict_golden_float(val: &Value) -> Option<f64> {
    match val {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => {
            if !s.bytes().any(|b| b.is_ascii_digit()) {
                return None;
            }
            to_float(val)
        }
    }
}

pub(crate) fn within_tol(observed: f64, expected: f64, abs_tol: f64, rel_tol: f64) -> bool {
    if !observed.is_finite()
        || !expected.is_finite()
        || !abs_tol.is_finite()
        || !rel_tol.is_finite()
    {
        return false;
    }
    let diff = (observed - expected).abs();
    let limit = abs_tol.max(expected.abs() * rel_tol);
    diff.is_finite() && limit.is_finite() && diff <= limit
}

fn scale_token_to_multiplier(tok: &str) -> Option<f64> {
    let raw = tok.trim().trim_end_matches('.');
    UNIT_SCALE_MULTIPLIERS
        .iter()
        .find_map(|&(word, multiplier)| raw.eq_ignore_ascii_case(word).then_some(multiplier))
}

fn compound_scale(first: &str, second: &str) -> Option<f64> {
    match (
        scale_token_to_multiplier(first),
        is_hundred_token(first),
        scale_token_to_multiplier(second),
    ) {
        (Some(1e5), _, Some(1e7)) => Some(1e12), // lakh crore
        (Some(1e3), _, Some(1e7)) => Some(1e10), // thousand crore
        (_, true, Some(1e7)) => Some(1e9),       // hundred crore
        (_, true, Some(1e5)) => Some(1e7),       // hundred lakh
        _ => None,
    }
}

fn extract_compound_scale_multipliers_and_mask(text: &str) -> (BTreeSet<u64>, String) {
    let mut found = BTreeSet::new();
    let mut masked = text.to_string();
    let mut mask_ranges: Vec<(usize, usize)> = Vec::new();
    for caps in COMPOUND_SCALE_RE.captures_iter(text) {
        let Some(full) = caps.get(0) else { continue };
        let next_alnum = text[full.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric());
        if next_alnum {
            continue;
        }
        if caps.get(1).is_some() {
            found.insert(1_000_000_000_000.0_f64.to_bits()); // lakh crore = 1e12
        } else if caps.get(3).is_some() {
            found.insert(10_000_000_000.0_f64.to_bits()); // thousand crore = 1e10
        } else if caps.get(5).is_some() {
            found.insert(1_000_000_000.0_f64.to_bits()); // hundred crore = 1e9
        } else if caps.get(7).is_some() {
            found.insert(10_000_000.0_f64.to_bits()); // hundred lakh = 1e7
        }
        mask_ranges.push((full.start(), full.end()));
    }
    for caps in DEVANAGARI_COMPOUND_SCALE_RE.captures_iter(text) {
        let Some(full) = caps.get(0) else { continue };
        let prev_word = text[..full.start()]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphabetic() || is_devanagari_combining_mark(c));
        let next_word = text[full.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || is_devanagari_combining_mark(c));
        if prev_word || next_word {
            continue;
        }
        if caps.get(1).is_some() {
            found.insert(1_000_000_000_000.0_f64.to_bits()); // लाख करोड़ = 1e12
        } else if caps.get(3).is_some() {
            found.insert(10_000_000_000.0_f64.to_bits()); // हज़ार करोड़ = 1e10
        } else if caps.get(5).is_some() {
            found.insert(1_000_000_000.0_f64.to_bits()); // सौ करोड़ = 1e9
        } else if caps.get(7).is_some() {
            found.insert(10_000_000.0_f64.to_bits()); // सौ लाख = 1e7
        }
        mask_ranges.push((full.start(), full.end()));
    }
    if !mask_ranges.is_empty() {
        mask_ranges.sort_unstable();
        let mut rebuilt = String::with_capacity(text.len());
        let mut prev = 0usize;
        for (s, e) in mask_ranges {
            if s > prev {
                rebuilt.push_str(&text[prev..s]);
            }
            if e > prev {
                rebuilt.push(' ');
                prev = e;
            }
        }
        if prev < text.len() {
            rebuilt.push_str(&text[prev..]);
        }
        masked = rebuilt;
    }
    (found, masked)
}

fn has_accounting_dr_cr_context(raw: &str) -> bool {
    if ACCOUNTING_DR_LEDGER_RE.is_match(raw) {
        return true;
    }
    let masked = NON_ACCOUNTING_CREDIT_RE.replace_all(raw, " ");
    ACCOUNTING_DEBIT_CREDIT_RE.is_match(&masked)
}

pub(crate) fn is_devanagari_combining_mark(c: char) -> bool {
    matches!(c, '\u{0900}'..='\u{0903}' | '\u{093A}'..='\u{094F}' | '\u{0951}'..='\u{0957}' | '\u{0962}'..='\u{0963}')
}

fn extract_table_header_scale_multipliers_in_text(text: &str) -> BTreeSet<u64> {
    let (mut found, masked_text) = extract_compound_scale_multipliers_and_mask(text);
    for caps in TABLE_HEADER_SCALE_RE.captures_iter(&masked_text) {
        let Some(full) = caps.get(0) else { continue };
        let next_alnum = masked_text[full.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric());
        if next_alnum && !full.as_str().ends_with(')') {
            continue;
        }
        for i in 1..caps.len() {
            if let Some(m) = caps.get(i) {
                if let Some(mult) = scale_token_to_multiplier(m.as_str()) {
                    found.insert(mult.to_bits());
                }
            }
        }
    }
    if TABLE_HEADER_THOUSAND_RE.is_match(&masked_text) {
        found.insert(1_000.0_f64.to_bits());
    }
    found
}

pub(crate) fn extract_scale_multipliers_in_text(text: &str) -> BTreeSet<u64> {
    let (mut found, masked_text) = extract_compound_scale_multipliers_and_mask(text);
    let hdr_scales = extract_table_header_scale_multipliers_in_text(&masked_text);
    found.extend(hdr_scales);
    let scan_text = masked_text.as_str();

    // Unambiguous full scale words
    for caps in TEXT_SCALE_WORD_RE.captures_iter(scan_text) {
        let Some(m) = caps.get(1) else { continue };
        let prev_alpha = scan_text[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphabetic());
        let next_alnum = scan_text[m.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric());
        if !prev_alpha && !next_alnum {
            if let Some(mult) = scale_token_to_multiplier(m.as_str()) {
                found.insert(mult.to_bits());
            }
        }
    }

    // Devanagari Indian scale words (`लाख`, `करोड़`, `हज़ार`, `अरब`)
    for caps in DEVANAGARI_SCALE_WORD_RE.captures_iter(scan_text) {
        let Some(m) = caps.get(1) else { continue };
        let prev_word = scan_text[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphabetic() || is_devanagari_combining_mark(c));
        let next_word = scan_text[m.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || is_devanagari_combining_mark(c));
        if !prev_word && !next_word {
            if let Some(mult) = scale_token_to_multiplier(m.as_str()) {
                found.insert(mult.to_bits());
            }
        }
    }

    // Indian statistical thousand notations (`'000`, `’000`, `‘000`, `'000s`, `(000s)`, `Rs. 000`)
    if TEXT_THOUSAND_MARKER_RE.is_match(scan_text) {
        found.insert(1_000.0_f64.to_bits());
    }

    // Currency + optional "in" + optional figure + Cr/Crs/Mn/Bn
    // Guard singular `Cr`/`Cr.` against accounting Debit/Credit ledgers (`VB-H36`).
    let is_dr_cr_ledger = has_accounting_dr_cr_context(text);
    for caps in CONTEXTUAL_CURRENCY_ABBREV_RE.captures_iter(scan_text) {
        let Some(m) = caps.get(1) else { continue };
        let next_alnum = scan_text[m.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric());
        if !next_alnum {
            let abbrev = m.as_str().trim().trim_end_matches('.').to_ascii_lowercase();
            if abbrev == "cr" && is_dr_cr_ledger {
                continue;
            }
            if let Some(mult) = scale_token_to_multiplier(m.as_str()) {
                found.insert(mult.to_bits());
            }
        }
    }

    // Plural "Crs" after a figure (Credit is never plural)
    for caps in CONTEXTUAL_NUM_CRS_RE.captures_iter(scan_text) {
        let Some(m) = caps.get(1) else { continue };
        let next_alnum = scan_text[m.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric());
        if !next_alnum {
            if let Some(mult) = scale_token_to_multiplier(m.as_str()) {
                found.insert(mult.to_bits());
            }
        }
    }

    // Unpunctuated "<figure> Cr" only when no accounting Dr./Debit/Credit markers appear on page
    if !is_dr_cr_ledger {
        for caps in CONTEXTUAL_NUM_CR_NODOT_RE.captures_iter(scan_text) {
            let Some(m) = caps.get(1) else { continue };
            let next_bad = scan_text[m.end()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '.');
            if !next_bad {
                if let Some(mult) = scale_token_to_multiplier(m.as_str()) {
                    found.insert(mult.to_bits());
                }
            }
        }
    }

    found
}

pub(crate) fn has_trailing_thousand_suffix(raw_after: &str) -> bool {
    let after = raw_after.trim_start_matches([' ', '\t']);
    let had_ws_sep = after.len() < raw_after.len();
    (had_ws_sep && TRAILING_THOUSAND_SUFFIX_WS_RE.is_match(after))
        || (!had_ws_sep && TRAILING_THOUSAND_SUFFIX_TIGHT_RE.is_match(after))
}

/// Return true if `text` contains at least one currency-prefixed figure (e.g. `Rs. 50,000`, `₹500`)
/// that is NOT followed by a scale word (`crore`/`lakh`/`thousand`/`million`/`billion`), compound
/// Indian scale (`hundred crore`/`hundred lakh`), or thousand-scale notation (`'000`/`000s`), and
/// is NOT itself a thousand-scale table header marker (`(Rs. 000)`, `(Rs. 000s)`, `(₹ 000)`).
fn has_unscaled_currency_figure(text: &str) -> bool {
    for m in UNSCALED_CURRENCY_FIG_RE.find_iter(text) {
        let matched = m.as_str();
        // Skip thousand-scale header/marker tokens (`(Rs. 000)`, `(Rs. 000s)`, `(₹ 000)`,
        // `INR 000`, `Rs. 000's`) where the matched numeric portion is bare `000` (`W3-AWD-H11`).
        let num_part = matched
            .find(|c: char| c == '-' || c.is_ascii_digit())
            .map(|idx| &matched[idx..])
            .unwrap_or("");
        if num_part == "000" {
            continue;
        }
        let raw_after = &text[m.end()..];
        let after = raw_after.trim_start_matches([' ', '\t']);
        // Skip thousand-scale suffixes following the figure (`Rs. 50 '000`, `Rs. 50 ’000`,
        // `Rs. 50 000s`, `Rs. 50 ('000)`, `Rs. 50'000s`) without falsely skipping `Rs. 50'000`
        // (`W3-AWD-H11`).
        if has_trailing_thousand_suffix(raw_after) {
            continue;
        }
        let word: String = after
            .chars()
            .take_while(|c| c.is_alphabetic() || is_devanagari_combining_mark(*c) || *c == '.')
            .collect();
        let clean_word = word.trim_end_matches('.');
        if !clean_word.is_empty() {
            if scale_token_to_multiplier(clean_word).is_some() {
                continue;
            }
            // Skip two-word Indian compound scales starting with `hundred` (`Rs. 5 hundred crore`,
            // `Rs. 10 hundred lakh`, `Rs. 5 सौ करोड़`, `Rs. 10 सौ लाख`) (`W3-AWD-H11`).
            let lower_w1 = clean_word.to_ascii_lowercase();
            if is_hundred_token(lower_w1.as_str()) {
                let after_w1 = &after[word.len()..];
                let after_w1_trimmed = after_w1.trim_start_matches(char::is_whitespace);
                if after_w1_trimmed.len() < after_w1.len() {
                    let word2: String = after_w1_trimmed
                        .chars()
                        .take_while(|c| {
                            c.is_alphabetic() || is_devanagari_combining_mark(*c) || *c == '.'
                        })
                        .collect();
                    let clean_w2 = word2.trim_end_matches('.');
                    let lower_w2 = clean_w2.to_ascii_lowercase();
                    let is_crore_or_lakh = matches!(
                        lower_w2.as_str(),
                        "crore" | "crores" | "cr" | "crs" | "lakh" | "lakhs" | "lac" | "lacs"
                    ) || matches!(
                        clean_w2,
                        "करोड़"
                            | "करोड"
                            | "करोड़ों"
                            | "करोडों"
                            | "लाख"
                            | "लाखों"
                    );
                    if is_crore_or_lakh {
                        continue;
                    }
                }
            }
        }
        return true;
    }
    false
}

fn is_hundred_token(tok: &str) -> bool {
    matches!(tok, "hundred" | "hundreds" | "सौ")
}

const NON_INR_CURRENCY_TOKENS: &[&str] = &[
    "usd", "dollar", "dollars", "eur", "euro", "euros", "gbp", "pound", "pounds", "sterling",
    "jpy", "yen", "aud", "cad", "chf", "sgd", "hkd", "aed", "sar", "cny", "rmb", "yuan", "nzd",
    "zar", "bdt", "pkr", "npr", "lkr", "myr", "thb", "krw", "rub",
];

/// Strictly parse an Indian currency unit string into its INR multiplier (`None` if unrecognized).
///
/// Handles compound Indian fiscal units (`"lakh crore"` -> `1e12`, `"thousand crore"` -> `1e10`,
/// `"hundred crore"` -> `1e9`, `"hundred lakh"` -> `1e7`), rejects foreign currencies, rejects
/// cross-slash or conflicting multi-scale combinations, and matches exact singular/plural tokens
/// only (preventing place-name prefix false positives like `"lakhimpur"` or `"crorepati"`).
pub fn try_unit_to_inr_multiplier(unit: &str) -> Option<f64> {
    let raw = unit.trim();
    if raw.is_empty() {
        return None;
    }
    // Reject explicit non-INR currency symbols (`VER-09`).
    if raw
        .chars()
        .any(|c| matches!(c, '$' | '€' | '£' | '¥' | '₩' | '₽' | '฿'))
    {
        return None;
    }
    let norm = norm_text(raw);
    let mut all_tokens: Vec<&str> = Vec::new();
    let mut matched_scales: Vec<f64> = Vec::new();

    // Scan slash-separated segments independently so `compound_scale` never fuses scales across `/`
    // (e.g. `"Rs. in lakh/crore"` yields `[1e5, 1e7]` -> `None`), while splitting hyphens/dashes
    // within a segment so `"Rs. in lakh-crore"` resolves cleanly to `1e12` (`VER-09`).
    for segment in norm.split('/') {
        let seg_tokens: Vec<&str> = segment
            .split(|c: char| c.is_whitespace() || matches!(c, '-' | '\u{2013}' | '\u{2014}'))
            .map(|t| t.trim_matches(&['.', ',', ';', ':', '(', ')', '[', ']', '{', '}'][..]))
            .filter(|t| !t.is_empty())
            .collect();
        if seg_tokens
            .iter()
            .any(|tok| NON_INR_CURRENCY_TOKENS.contains(tok))
        {
            return None;
        }
        let mut idx = 0usize;
        while idx < seg_tokens.len() {
            let tok = seg_tokens[idx];
            if idx + 1 < seg_tokens.len() {
                if let Some(cmult) = compound_scale(tok, seg_tokens[idx + 1]) {
                    matched_scales.push(cmult);
                    idx += 2;
                    continue;
                }
            }
            if let Some(m) = scale_token_to_multiplier(tok) {
                matched_scales.push(m);
            }
            idx += 1;
        }
        all_tokens.extend(seg_tokens);
    }

    // Check Indian statistical thousand markers on raw text (preserving apostrophes, commas, and
    // parentheses so `"Rs. '000"`, `"(in '000)"`, `"(000s)"`, `"Rs. 000"` map to 1_000.0 while
    // plain numbers like `"50,000"` or `"Rs. 50,000"` never false-positive).
    let has_thousand_marker = UNIT_THOUSAND_MARKER_RE.is_match(raw);

    if !matched_scales.is_empty() {
        let first = matched_scales[0];
        if matched_scales
            .iter()
            .all(|&m| m.to_bits() == first.to_bits())
        {
            if has_thousand_marker && first.to_bits() != 1_000.0_f64.to_bits() {
                return None;
            }
            return Some(first);
        }
        return None;
    }

    if has_thousand_marker {
        return Some(1_000.0);
    }
    for tok in &all_tokens {
        if UNIT_BASE_CURRENCY_MARKERS.contains(tok) {
            return Some(1.0);
        }
    }
    if raw.contains('₹') {
        return Some(1.0);
    }
    None
}

fn collapse_parenthesized_plurals(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"(s)") && i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            out.push('s');
            i += 3;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Parse a dedicated amount-unit cell. A prose header may have other
/// text, but a unit cell such as "USD millions" or "INR per person"
/// cannot establish an INR amount. Keep the reading and import scales in sync.
pub fn try_amount_unit_cell(unit: &str) -> Option<f64> {
    let unit = unit.trim();
    if unit.is_empty() || unit.len() > 256 {
        return None;
    }
    let lowered = unit.to_lowercase();
    let collapsed = collapse_parenthesized_plurals(&lowered);
    let has_thousand_marker =
        UNIT_THOUSAND_MARKER_RE.is_match(unit) || UNIT_THOUSAND_MARKER_RE.is_match(&collapsed);
    let normalized = collapsed.replace('₹', " inr ");
    let mut currency = false;
    let mut scales: Vec<(usize, &str, bool)> = Vec::new();
    for (seg_idx, segment) in normalized.split(['/', ',', ':']).enumerate() {
        for token in segment.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '.' | '-' | '\u{2013}' | '\u{2014}' | '(' | ')' | '[' | ']'
                )
        }) {
            if matches!(token, "" | "in" | "amount" | "amounts" | "figures" | "में") {
                continue;
            }
            if UNIT_BASE_CURRENCY_MARKERS.contains(&token) {
                currency = true;
            } else if scale_token_to_multiplier(token).is_some() || is_hundred_token(token) {
                if scale_token_to_multiplier(token) == Some(1_000.0)
                    && scales
                        .last()
                        .is_some_and(|&(_, prev, from_zero)| from_zero && prev == "thousand")
                {
                    // Equivalent explicit annotation like `(000) Thousands`.
                    scales.pop();
                }
                scales.push((seg_idx, token, false));
            } else if token.contains("000")
                && has_thousand_marker
                && token
                    .trim_matches(['’', '‘', '′', '\'', '`', '\u{02bc}', 's'])
                    .eq("000")
            {
                if scales
                    .last()
                    .is_some_and(|&(_, prev, _)| scale_token_to_multiplier(prev) == Some(1_000.0))
                {
                    // Equivalent parenthesized notation like `Thousands (000)` or `Thousands ('000)`.
                    continue;
                }
                scales.push((seg_idx, "thousand", true));
            } else {
                return None;
            }
        }
    }
    match scales.as_slice() {
        [] => currency.then_some(1.0),
        [(_, scale, _)] => scale_token_to_multiplier(scale),
        [(seg1, first, _), (seg2, second, _)] if seg1 == seg2 => compound_scale(first, second),
        _ => None,
    }
}

/// Map an Indian currency unit string (`rupee`/`thousand`/`lakh`/`million`/`crore`/`billion`) to
/// its INR multiplier (`1.0`, `1e3`, `1e5`, `1e6`, `1e7`, `1e9`), defaulting to `1.0`.
pub fn unit_to_inr_multiplier(unit: &str) -> f64 {
    try_unit_to_inr_multiplier(unit).unwrap_or(1.0)
}

fn check_horizontal_triples(
    record: &Map<String, Value>,
    label_prefix: &str,
    abs_tol: f64,
    rel_tol: f64,
) -> (usize, usize, Vec<String>) {
    let mut checked = 0usize;
    let mut failed = 0usize;
    let mut errors = Vec::new();

    let mut triple_specs: Vec<(String, String, String)> = vec![
        ("revenue".into(), "capital".into(), "total".into()),
        ("plan".into(), "non_plan".into(), "total".into()),
        ("charged".into(), "voted".into(), "total".into()),
    ];
    let mut seen: HashSet<(String, String, String)> = triple_specs.iter().cloned().collect();

    for key in record.keys() {
        for &(left_suf, right_suf, tot_suf) in &[
            ("_revenue", "_capital", "_total"),
            ("_plan", "_non_plan", "_total"),
            ("_charged", "_voted", "_total"),
        ] {
            if let Some(prefix) = key.strip_suffix(left_suf) {
                if !prefix.is_empty() {
                    let triple = (
                        format!("{prefix}{left_suf}"),
                        format!("{prefix}{right_suf}"),
                        format!("{prefix}{tot_suf}"),
                    );
                    if seen.insert(triple.clone()) {
                        triple_specs.push(triple);
                    }
                }
            }
        }
        for &(left_pre, right_pre, tot_pre) in &[
            ("revenue_", "capital_", "total_"),
            ("plan_", "non_plan_", "total_"),
            ("charged_", "voted_", "total_"),
        ] {
            if let Some(suffix) = key.strip_prefix(left_pre) {
                if !suffix.is_empty() {
                    let triple = (
                        format!("{left_pre}{suffix}"),
                        format!("{right_pre}{suffix}"),
                        format!("{tot_pre}{suffix}"),
                    );
                    if seen.insert(triple.clone()) {
                        triple_specs.push(triple);
                    }
                }
            }
        }
    }

    for (k_left, k_right, k_tot) in triple_specs {
        let left_val = record.get(&k_left).and_then(to_float);
        let right_val = record.get(&k_right).and_then(to_float);
        let tot_val = record.get(&k_tot).and_then(to_float);
        if let (Some(l), Some(r), Some(t)) = (left_val, right_val, tot_val) {
            checked += 1;
            if !within_tol(l + r, t, abs_tol, rel_tol) {
                failed += 1;
                errors.push(format!(
                    "{label_prefix} horizontal mismatch: {k_left} ({l:.2}) + {k_right} ({r:.2}) != {k_tot} ({t:.2})."
                ));
            }
        }
    }
    (checked, failed, errors)
}

fn check_horizontal_triples_f64(
    record: &BTreeMap<String, f64>,
    label_prefix: &str,
    abs_tol: f64,
    rel_tol: f64,
) -> (usize, usize, Vec<String>) {
    let mut as_map = Map::new();
    let mut non_finite_errs = Vec::new();
    for (k, &v) in record {
        if !v.is_finite() {
            non_finite_errs.push(format!(
                "{label_prefix} column '{k}' overflowed to non-finite value."
            ));
        } else {
            as_map.insert(k.clone(), json!(v));
        }
    }
    let (checked, failed, mut errs) =
        check_horizontal_triples(&as_map, label_prefix, abs_tol, rel_tol);
    let nf_cnt = non_finite_errs.len();
    errs.extend(non_finite_errs);
    (checked + nf_cnt, failed + nf_cnt, errs)
}

fn golden_field_matches(g_val: &Value, s_val: &Value, abs_tol: f64, rel_tol: f64) -> bool {
    if let Some(gb) = g_val.as_bool() {
        return s_val.as_bool() == Some(gb);
    }
    if g_val.is_null() {
        return s_val.is_null();
    }
    if let Some(g_num) = strict_golden_float(g_val) {
        return to_float(s_val).is_some_and(|s_num| within_tol(s_num, g_num, abs_tol, rel_tol));
    }
    if s_val.is_boolean() || s_val.is_null() {
        return false;
    }
    let gs = g_val
        .as_str()
        .map(ToString::to_string)
        .unwrap_or_else(|| g_val.to_string());
    let ss = s_val
        .as_str()
        .map(ToString::to_string)
        .unwrap_or_else(|| s_val.to_string());
    // Check empty strings BEFORE norm_text so `"---"` never matches golden `""` (`VB-M75`).
    if gs.trim().is_empty() || ss.trim().is_empty() {
        return gs.trim().is_empty() && ss.trim().is_empty();
    }
    norm_text(&ss) == norm_text(&gs)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_golden_calibration(
    rows: &[Value],
    golden_expected: Option<&Value>,
    min_golden_accuracy: Option<f64>,
    min_golden_accuracy_invalid: bool,
    abs_tol: f64,
    rel_tol: f64,
    checks: &mut Map<String, Value>,
    errors: &mut Vec<String>,
) -> Option<f64> {
    if min_golden_accuracy_invalid {
        checks.insert("golden_calibration".into(), Value::String("fail".into()));
        errors.push("min_golden_accuracy must be a finite number between 0.0 and 1.0.".into());
        return None;
    }
    let exp_rows = golden_expected
        .and_then(Value::as_object)
        .and_then(|o| o.get("rows"))
        .and_then(Value::as_array)?;
    if exp_rows.is_empty() {
        return None;
    }
    let mut fields_checked = 0usize;
    let mut fields_matched = 0usize;
    let mut used_sub_indices: HashSet<usize> = HashSet::new();

    // Match each expected golden row by label/entity affinity + field match score rather than strict
    // positional index, so valid reordered extractions pass and extra fabricated rows are penalized.
    for (g_idx, g_val_row) in exp_rows.iter().enumerate() {
        let Some(g_row) = g_val_row.as_object() else {
            continue;
        };
        let g_label = g_row
            .get("label")
            .and_then(Value::as_str)
            .map(norm_text)
            .unwrap_or_default();
        let g_ent = g_row
            .get("entity_name")
            .and_then(Value::as_str)
            .map(norm_text)
            .unwrap_or_default();

        let best_sub_idx = rows
            .iter()
            .enumerate()
            .filter(|(si, _)| !used_sub_indices.contains(si))
            .filter_map(|(si, sv)| sv.as_object().map(|so| (si, so)))
            .max_by_key(|&(si, s_row)| {
                let s_label = s_row
                    .get("label")
                    .and_then(Value::as_str)
                    .map(norm_text)
                    .unwrap_or_default();
                let s_ent = s_row
                    .get("entity_name")
                    .and_then(Value::as_str)
                    .map(norm_text)
                    .unwrap_or_default();
                let ent_eq = u8::from(!g_ent.is_empty() && g_ent == s_ent);
                let lbl_eq = u8::from(!g_label.is_empty() && g_label == s_label);
                let field_hits = g_row
                    .iter()
                    .filter(|(k, _)| k.as_str() != "verbatim_quote")
                    .filter(|(k, gv)| {
                        s_row
                            .get(*k)
                            .is_some_and(|sv| golden_field_matches(gv, sv, abs_tol, rel_tol))
                    })
                    .count();
                let same_pos = u8::from(si == g_idx);
                (ent_eq, lbl_eq, field_hits, same_pos, std::cmp::Reverse(si))
            })
            .map(|(si, _)| si);

        let sub_row = best_sub_idx.and_then(|si| {
            used_sub_indices.insert(si);
            rows.get(si).and_then(Value::as_object)
        });

        for (k, g_val) in g_row {
            if k == "verbatim_quote" {
                continue;
            }
            fields_checked += 1;
            let Some(s_val) = sub_row.and_then(|sr| sr.get(k)) else {
                continue;
            };
            if golden_field_matches(g_val, s_val, abs_tol, rel_tol) {
                fields_matched += 1;
            }
        }
    }
    if fields_checked == 0 {
        return None;
    }
    // Penalize surplus unrequested/fabricated rows beyond `exp_rows.len()` (`VB-M75`).
    if rows.len() > exp_rows.len() {
        let extra_rows = rows.len() - exp_rows.len();
        let avg_fields = (fields_checked / exp_rows.len().max(1)).max(1);
        fields_checked += extra_rows * avg_fields;
    }
    let acc = round4((fields_matched as f64) / (fields_checked as f64));
    // Always enforce golden calibration when `golden_expected` has rows (defaulting to 0.85 if omitted).
    let min_acc = min_golden_accuracy.unwrap_or(0.85);
    if acc >= min_acc {
        checks.insert("golden_calibration".into(), Value::String("pass".into()));
    } else {
        checks.insert("golden_calibration".into(), Value::String("fail".into()));
        errors.push(format!(
            "Golden calibration accuracy {:.2}% below minimum required {:.2}%.",
            acc * 100.0,
            min_acc * 100.0
        ));
    }
    Some(acc)
}

struct VerifyOptions<'a> {
    document_type: String,
    expected_sha256: Option<String>,
    expected_grand_total: Option<&'a Map<String, Value>>,
    required_fields: Vec<String>,
    numeric_fields: Vec<String>,
    min_rows: usize,
    max_page: Option<usize>,
    require_text_verification: bool,
    golden_expected: Option<&'a Value>,
    min_golden_accuracy: Option<f64>,
    min_golden_accuracy_invalid: bool,
    abs_tolerance: f64,
    rel_tolerance: f64,
}

fn ctx_get<'a>(context: &'a Value, key: &str) -> Option<&'a Value> {
    context
        .get(key)
        .or_else(|| context.get("reading").and_then(|r| r.get(key)))
}

fn parse_options<'a>(context: &'a Value) -> VerifyOptions<'a> {
    let document_type = ctx_get(context, "document_type")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "union_budget_sbe".to_string());
    let expected_sha256 = ctx_get(context, "expected_sha256")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let expected_grand_total = ctx_get(context, "expected_grand_total").and_then(Value::as_object);
    let required_fields = ctx_get(context, "required_fields")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let numeric_fields = ctx_get(context, "numeric_fields")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let min_rows = ctx_get(context, "min_rows")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(1);
    let max_page = ctx_get(context, "max_page")
        .or_else(|| ctx_get(context, "page_count"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok());
    let require_text_verification = ctx_get(context, "require_text_verification")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let golden_expected = ctx_get(context, "golden_expected");
    let raw_mga = ctx_get(context, "min_golden_accuracy").filter(|v| !v.is_null());
    let mut min_golden_accuracy_invalid = false;
    let min_golden_accuracy = match raw_mga {
        None => None,
        Some(v) => match v.as_f64() {
            Some(f) if f.is_finite() && (0.0..=1.0).contains(&f) => Some(f),
            _ => {
                min_golden_accuracy_invalid = true;
                None
            }
        },
    };
    let abs_tolerance = ctx_get(context, "abs_tolerance")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(DEFAULT_ABS_TOLERANCE);
    let rel_tolerance = ctx_get(context, "rel_tolerance")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(DEFAULT_REL_TOLERANCE);

    VerifyOptions {
        document_type,
        expected_sha256,
        expected_grand_total,
        required_fields,
        numeric_fields,
        min_rows,
        max_page,
        require_text_verification,
        golden_expected,
        min_golden_accuracy,
        min_golden_accuracy_invalid,
        abs_tolerance,
        rel_tolerance,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_outcome(
    accepted: bool,
    verification_mode: &str,
    checks: Map<String, Value>,
    column_sums: &BTreeMap<String, f64>,
    printed_gt: &BTreeMap<String, f64>,
    errors: Vec<String>,
    warnings: Vec<String>,
    golden_accuracy: Option<f64>,
    sanitized: Value,
) -> VerificationOutcome {
    let finite_sums: BTreeMap<&String, f64> = column_sums
        .iter()
        .filter(|(_, v)| v.is_finite())
        .map(|(k, &v)| (k, v))
        .collect();
    let finite_gt: BTreeMap<&String, f64> = printed_gt
        .iter()
        .filter(|(_, v)| v.is_finite())
        .map(|(k, &v)| (k, v))
        .collect();
    let mut meta = Map::new();
    meta.insert(
        "verification_mode".into(),
        Value::String(verification_mode.to_string()),
    );
    meta.insert("column_sums".into(), json!(finite_sums));
    meta.insert("printed_grand_total".into(), json!(finite_gt));
    meta.insert("golden_accuracy".into(), json!(golden_accuracy));
    VerificationOutcome {
        accepted,
        errors,
        warnings,
        checks,
        sanitized,
        meta,
    }
}

fn check_document_digest(
    submission: &Map<String, Value>,
    expected: Option<&str>,
    checks: &mut Map<String, Value>,
    errors: &mut Vec<String>,
) {
    let digest = submission
        .get("document_sha256")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let valid = if !SHA256_RE.is_match(&digest) {
        errors.push("document_sha256 must be a valid 64-character hex SHA-256.".into());
        false
    } else if let Some(pin) = expected.filter(|&pin| pin != digest) {
        errors.push(format!(
            "document_sha256 mismatch (expected {}, got {}).",
            pin.chars().take(12).collect::<String>(),
            &digest[..12]
        ));
        false
    } else {
        true
    };
    checks.insert(
        "document_digest".into(),
        json!(if valid { "pass" } else { "fail" }),
    );
}

fn parse_pos_page(val: Option<&Value>) -> Option<usize> {
    match val {
        Some(Value::Number(n)) => n
            .as_i64()
            .filter(|&v| v >= 1)
            .and_then(|v| usize::try_from(v).ok()),
        _ => None,
    }
}

fn validate_pages_array(
    sub_obj: &Map<String, Value>,
    effective_max_page: Option<usize>,
    errors: &mut Vec<String>,
) -> Vec<usize> {
    let mut valid_pages = Vec::new();
    let Some(raw_pages) = sub_obj.get("pages").filter(|v| !v.is_null()) else {
        return valid_pages;
    };
    let Some(arr) = raw_pages.as_array() else {
        errors.push("'pages' must be a list of positive page integers.".into());
        return valid_pages;
    };
    for (pi, pval) in arr.iter().enumerate() {
        match parse_pos_page(Some(pval)) {
            None => errors.push(format!("pages[{pi}] must be a positive integer (>= 1).")),
            Some(p) => {
                if let Some(mp) = effective_max_page {
                    if p > mp {
                        errors.push(format!(
                            "pages[{pi}] ({p}) exceeds document page count ({mp})."
                        ));
                        continue;
                    }
                }
                valid_pages.push(p);
            }
        }
    }
    valid_pages
}

fn is_percent_or_ratio_col(col_key: &str) -> bool {
    let kl = col_key.trim().to_ascii_lowercase();
    matches!(
        kl.as_str(),
        "pct" | "percent" | "percentage" | "ratio" | "rate"
    ) || kl.ends_with("_pct")
        || kl.ends_with("_percent")
        || kl.ends_with("_percentage")
        || kl.ends_with("_ratio")
        || kl.ends_with("_rate")
}

fn is_benign_empty_alias(val: &Value) -> bool {
    match val {
        Value::Null => true,
        Value::Array(arr) => arr.is_empty(),
        _ => false,
    }
}

/// Resolve the legacy names for the row list once, without silently
/// discarding any part of a submission before computing reader agreement.
pub fn normalize_reading_rows(extraction: &mut Value) -> Result<(), String> {
    let obj = extraction
        .as_object_mut()
        .ok_or("Reading extraction must be a JSON object.")?;
    if obj
        .get("no_qualifying_records")
        .is_some_and(|v| !v.is_null() && !v.is_boolean())
    {
        return Err("'no_qualifying_records' must be a boolean.".into());
    }
    for key in ["page", "evidence_page"] {
        if let Some(val) = obj.get(key).filter(|v| !v.is_null()) {
            if parse_pos_page(Some(val)).is_none() {
                return Err(format!("'{key}' must be a positive integer."));
            }
        }
    }
    let mut errors = Vec::new();
    validate_pages_array(obj, None, &mut errors);
    if let Some(error) = errors.into_iter().next() {
        return Err(error);
    }
    for key in ["records", "sections", "findings"] {
        if let Some(alias_val) = obj.remove(key) {
            if obj.contains_key("rows") {
                if is_benign_empty_alias(&alias_val) {
                    continue;
                }
                if obj.get("rows").is_some_and(Value::is_null) {
                    obj.insert("rows".into(), alias_val);
                    continue;
                }
                return Err(format!(
                    "Ambiguous reading extraction: supply 'rows' or '{key}', not both."
                ));
            }
            if !alias_val.is_null() {
                obj.insert("rows".into(), alias_val);
            }
        }
    }
    let no_qualifying = obj.get("no_qualifying_records").and_then(Value::as_bool) == Some(true);
    let Some(raw) = obj.get("rows") else {
        return Ok(());
    };
    if raw.is_null() && no_qualifying {
        obj.remove("rows");
        return Ok(());
    }
    let rows = raw.as_array().ok_or("'rows' must be an array.")?;
    if rows.len() > MAX_EXTRACTION_ROWS {
        return Err(format!(
            "Submission exceeds maximum {MAX_EXTRACTION_ROWS} rows per document."
        ));
    }
    if !rows.is_empty() && no_qualifying {
        return Err("no_qualifying_records=true cannot be combined with non-empty 'rows'.".into());
    }
    for (idx, row) in rows.iter().enumerate() {
        if row.as_object().is_none_or(Map::is_empty) {
            return Err(format!("rows[{idx}] must be a non-empty object."));
        }
        if let Some(page_val) = row.get("page").filter(|v| !v.is_null()) {
            if parse_pos_page(Some(page_val)).is_none() {
                return Err(format!(
                    "rows[{idx}].page must be a positive integer (>= 1)."
                ));
            }
        }
    }
    Ok(())
}

/// Bind both structured citations and the text used for headings, units and
/// totals to the assignment. A full PDF may contain many other tables.
fn assigned_reading_pages<'a>(
    sub: &Value,
    pages: &'a BTreeMap<usize, String>,
    context: &Value,
) -> Result<Cow<'a, BTreeMap<usize, String>>, String> {
    let declared = reading_page_count(ctx_get(context, "page_count"))?;
    let maximum = ctx_get(context, "max_page")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok());
    let limit = declared.into_iter().chain(maximum).min();
    let selection = ReadingPageSelection::parse(
        ctx_get(context, "table_pages"),
        ctx_get(context, "target_pages"),
        limit,
    )?;
    let allowed = |page| selection.contains(page) && limit.is_none_or(|last| page <= last);
    let check = |value: Option<&Value>, field: &str| {
        if let Some(page) = parse_pos_page(value) {
            if !allowed(page) {
                return Err(format!("{field} ({page}) is outside the assigned pages."));
            }
        }
        Ok(())
    };
    for key in ["page", "evidence_page"] {
        check(sub.get(key), key)?;
    }
    if let Some(cited) = sub.get("pages").and_then(Value::as_array) {
        for (i, page) in cited.iter().enumerate() {
            check(Some(page), &format!("pages[{i}]"))?;
        }
    }
    if let Some(rows) = sub.get("rows").and_then(Value::as_array) {
        for (i, row) in rows.iter().enumerate() {
            check(row.get("page"), &format!("rows[{i}].page"))?;
        }
    }
    if sub.get("no_qualifying_records").and_then(Value::as_bool) == Some(true) {
        if let Some(count) = selection.selected_count() {
            if parse_pos_page(sub.get("pages_checked")) != Some(count) {
                return Err(format!(
                    "pages_checked must cover the {count} assigned pages."
                ));
            }
        }
    }

    if pages.keys().all(|&p| allowed(p)) {
        return Ok(Cow::Borrowed(pages));
    }
    let selected: BTreeMap<_, _> = pages
        .iter()
        .filter(|(p, _)| allowed(**p))
        .map(|(&p, text)| (p, text.clone()))
        .collect();
    if selected.is_empty() {
        return Err("No text pages from the document match the assigned pages.".into());
    }
    Ok(Cow::Owned(selected))
}

fn reading_shape_failure(mut checks: Map<String, Value>, message: String) -> VerificationOutcome {
    checks.insert("schema_fields".into(), json!("fail"));
    build_outcome(
        false,
        "rejected",
        checks,
        &BTreeMap::new(),
        &BTreeMap::new(),
        vec![message],
        Vec::new(),
        None,
        Value::Null,
    )
}

fn nonzero_total(totals: Option<&Map<String, Value>>) -> bool {
    totals.is_some_and(|m| m.values().filter_map(to_float).any(|v| v.abs() > 1e-6))
}

fn has_golden_rows(reference: Option<&Value>) -> bool {
    reference
        .and_then(|v| v.get("rows"))
        .and_then(Value::as_array)
        .is_some_and(|rows| !rows.is_empty())
}

/// Offer an empty extraction only for tasks where the verifier permits it.
/// The hub removes calibration answers before sharing the task.
pub fn allows_empty_reading(payload: &Map<String, Value>) -> bool {
    if payload
        .get("requires_matching_rows")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return false;
    }
    let ctx = aiwatchdogs_projects::reading::reading_settings(payload);
    let doc = ctx
        .get("document_type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim();
    !(doc.is_empty()
        || doc.eq_ignore_ascii_case("union_budget_sbe")
        || (doc.eq_ignore_ascii_case(ECI_SEGMENT_REPORT)
            && ctx.get("eci_state").is_some_and(|v| !v.is_null()))
        || nonzero_total(ctx.get("expected_grand_total").and_then(Value::as_object))
        || has_golden_rows(ctx.get("golden_expected")))
}

/// Return `true` when an R1 extraction explicitly declares that the verified document
/// contains no rows matching the project's extraction schema (`no_qualifying_records: true`).
pub fn is_no_qualifying_records_extraction(submission: &Value) -> bool {
    let unwrapped = unwrap_extraction_wrapper(submission);
    unwrapped
        .as_object()
        .and_then(|o| o.get("no_qualifying_records"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub(crate) fn unwrap_extraction_wrapper(submission: &Value) -> &Value {
    if let Some(obj) = submission.as_object() {
        let has_payload_keys = obj.contains_key("rows")
            || obj.contains_key("sections")
            || obj.contains_key("records")
            || obj.contains_key("findings")
            || obj.contains_key("document_sha256")
            || obj.contains_key("no_qualifying_records");
        if !has_payload_keys {
            if let Some(inner) = obj.get("extraction").filter(|v| v.is_object()) {
                return inner;
            }
        }
    }
    submission
}

/// Deterministically verify an AI-extracted Union Budget SBE table submission.
pub fn verify_budget_extraction(
    submission: &Value,
    page_texts: &BTreeMap<usize, String>,
    context: &Value,
) -> VerificationOutcome {
    let mut checks: Map<String, Value> = Map::new();
    for k in [
        "document_digest",
        "vertical_grand_total",
        "grand_total_anchor",
        "horizontal_row_totals",
        "column_headers_anchored",
        "verbatim_quotes",
        "row_figures_grounded",
        "neutrality_privacy",
    ] {
        checks.insert(k.into(), Value::String("unrecorded".into()));
    }

    if !submission.is_object() {
        return build_outcome(
            false,
            "rejected",
            checks,
            &BTreeMap::new(),
            &BTreeMap::new(),
            vec!["Submission must be a JSON object.".into()],
            Vec::new(),
            None,
            Value::Null,
        );
    }

    // Fail closed on NUL object keys or excessive nesting depth BEFORE unwrapping (`VB-C01`).
    let sanitized = match sanitize_nul_chars_checked(submission) {
        Ok(v) => v,
        Err(msg) => {
            checks.insert("neutrality_privacy".into(), Value::String("fail".into()));
            return build_outcome(
                false,
                "rejected",
                checks,
                &BTreeMap::new(),
                &BTreeMap::new(),
                vec![msg],
                Vec::new(),
                None,
                Value::Null,
            );
        }
    };
    let mut clean_sub = unwrap_extraction_wrapper(&sanitized).clone();
    if let Err(msg) = normalize_reading_rows(&mut clean_sub) {
        return reading_shape_failure(checks, msg);
    }
    let assigned = match assigned_reading_pages(&clean_sub, page_texts, context) {
        Ok(pages) => pages,
        Err(msg) => return reading_shape_failure(checks, msg),
    };
    let page_texts = assigned.as_ref();
    verify_budget_extraction_sanitized(&clean_sub, page_texts, context)
}

fn verify_budget_extraction_sanitized(
    clean_sub: &Value,
    page_texts: &BTreeMap<usize, String>,
    context: &Value,
) -> VerificationOutcome {
    let opts = parse_options(context);
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut checks: Map<String, Value> = Map::new();
    for k in [
        "document_digest",
        "vertical_grand_total",
        "grand_total_anchor",
        "horizontal_row_totals",
        "column_headers_anchored",
        "verbatim_quotes",
        "row_figures_grounded",
        "neutrality_privacy",
    ] {
        checks.insert(k.into(), Value::String("unrecorded".into()));
    }

    let sub_obj = match clean_sub.as_object() {
        Some(o) => o,
        None => {
            return build_outcome(
                false,
                "rejected",
                checks,
                &BTreeMap::new(),
                &BTreeMap::new(),
                vec!["Submission must be a JSON object.".into()],
                warnings,
                None,
                Value::Null,
            );
        }
    };

    // Build normalized text, indexed lines, and numeric token tables per page BEFORE neutrality
    // screening so `verbatim_quote` BNS exemption applies ONLY to text-backed grounded quotes (`VB-H37`).
    let mut page_indices: BTreeMap<usize, IndexedPageLines> = BTreeMap::new();
    let mut norm_pages: BTreeMap<usize, String> = BTreeMap::new();
    let mut page_num_tokens: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
    let mut page_non_pct_tokens: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
    for (&p_int, raw_p) in page_texts {
        page_indices.insert(p_int, IndexedPageLines::from_raw(raw_p));
        norm_pages.insert(p_int, norm_text(raw_p));
        page_num_tokens.insert(p_int, extract_numeric_tokens(raw_p));
        page_non_pct_tokens.insert(p_int, extract_non_percent_numeric_tokens(raw_p));
    }
    let text_backed_pages: BTreeSet<usize> = norm_pages
        .iter()
        .filter_map(|(&p, txt)| (txt.chars().count() >= 20).then_some(p))
        .collect();
    let combined_norm_text = text_backed_pages
        .iter()
        .filter_map(|p| norm_pages.get(p).map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    let has_text_layer = !text_backed_pages.is_empty();
    let mut page_scale_mults: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    let mut page_header_scale_mults: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    for &p in &text_backed_pages {
        if let Some(raw) = page_texts.get(&p) {
            page_scale_mults.insert(p, extract_scale_multipliers_in_text(raw));
            page_header_scale_mults.insert(p, extract_table_header_scale_multipliers_in_text(raw));
        }
    }
    let mut doc_header_scales: BTreeSet<u64> = BTreeSet::new();
    for s in page_header_scale_mults.values() {
        doc_header_scales.extend(s.iter().copied());
    }

    // 1. Document page binding + validate ALL `pages` entries (`VB-L45`)
    let mut effective_max_page = opts.max_page;
    if let Some(&max_known) = page_texts.keys().filter(|&&k| k >= 1).max() {
        effective_max_page = Some(effective_max_page.map_or(max_known, |m| m.max(max_known)));
    }
    let valid_pages = validate_pages_array(sub_obj, effective_max_page, &mut errors);
    let mut page_no = parse_pos_page(sub_obj.get("page"));
    if page_no.is_none() {
        page_no = valid_pages.first().copied();
    }

    // Identify rows whose `verbatim_quote` actually appears verbatim on a text-backed page (`VB-H37`).
    let mut grounded_row_indices: HashSet<usize> = HashSet::new();
    if has_text_layer {
        if let Some(raw_rows) = sub_obj.get("rows").and_then(Value::as_array) {
            for (idx, row_val) in raw_rows.iter().take(MAX_EXTRACTION_ROWS).enumerate() {
                let Some(row) = row_val.as_object() else {
                    continue;
                };
                let r_page = if row.contains_key("page") {
                    parse_pos_page(row.get("page")).unwrap_or_else(|| page_no.unwrap_or(1))
                } else {
                    page_no.unwrap_or(1)
                };
                if !text_backed_pages.contains(&r_page) {
                    continue;
                }
                let q = row
                    .get("verbatim_quote")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                let nq = norm_text(q);
                if !q.is_empty() && nq.chars().count() >= 6 {
                    let target_text = norm_pages.get(&r_page).map(String::as_str).unwrap_or("");
                    if norm_quote_matches_text(&nq, target_text) {
                        grounded_row_indices.insert(idx);
                    }
                }
            }
        }
    }

    // 2. Privacy & neutrality lint (fail-closed recursive scan across entire clean_sub)
    let (_, pii_hits) = scrub_pii_in_value_with_tags(clean_sub);
    let mut forbidden_hits: BTreeSet<String> = BTreeSet::new();
    scan_r1_forbidden_terms(
        clean_sub,
        0,
        None,
        Some(&grounded_row_indices),
        false,
        &mut forbidden_hits,
    );
    if !pii_hits.is_empty() || !forbidden_hits.is_empty() {
        checks.insert("neutrality_privacy".into(), Value::String("fail".into()));
        if !pii_hits.is_empty() {
            errors.push(format!(
                "PII detected in extracted fields ({} hit(s)).",
                pii_hits.len()
            ));
        }
        if !forbidden_hits.is_empty() {
            let list: Vec<String> = forbidden_hits.into_iter().collect();
            errors.push(format!("Non-neutral terms detected: {}.", list.join(", ")));
        }
    } else {
        checks.insert("neutrality_privacy".into(), Value::String("pass".into()));
    }

    // 3. Document digest + page bounds
    match page_no {
        None => errors.push("'page' must be a positive integer (>= 1).".into()),
        Some(p) => {
            if let Some(mp) = effective_max_page {
                if p > mp {
                    errors.push(format!("'page' ({p}) exceeds document page count ({mp})."));
                }
            }
        }
    }

    check_document_digest(
        sub_obj,
        opts.expected_sha256.as_deref(),
        &mut checks,
        &mut errors,
    );

    let Some(rows) = sub_obj
        .get("rows")
        .and_then(Value::as_array)
        .filter(|r| !r.is_empty())
    else {
        errors.push("'rows' must be a non-empty list of extracted table rows.".into());
        return build_outcome(
            false,
            "rejected",
            checks,
            &BTreeMap::new(),
            &BTreeMap::new(),
            errors,
            warnings,
            None,
            clean_sub.clone(),
        );
    };
    if rows.len() > MAX_EXTRACTION_ROWS {
        errors.push(format!(
            "Submission exceeds maximum {MAX_EXTRACTION_ROWS} rows per document (got {}).",
            rows.len()
        ));
        return build_outcome(
            false,
            "rejected",
            checks,
            &BTreeMap::new(),
            &BTreeMap::new(),
            errors,
            warnings,
            None,
            clean_sub.clone(),
        );
    }
    if opts.min_rows > 1 && rows.len() < opts.min_rows {
        errors.push(format!(
            "Expected at least {} extracted leaf rows for this multi-line statement, got {}.",
            opts.min_rows,
            rows.len()
        ));
    }

    if opts.require_text_verification && !has_text_layer {
        errors.push(
            "Server-side text verification is required for this document, but no page text layer was loaded.".into(),
        );
    }

    // 4. Column headers anchoring (strictly strings with >= 2 alnum chars, boundary-aware on cited pages)
    let mut cited_pages: BTreeSet<usize> = BTreeSet::new();
    if let Some(p) = page_no {
        cited_pages.insert(p);
    }
    cited_pages.extend(valid_pages.iter().copied());
    for row_val in rows {
        if let Some(p) = row_val
            .as_object()
            .and_then(|r| parse_pos_page(r.get("page")))
        {
            cited_pages.insert(p);
        }
    }
    let cited_norm_text = cited_pages
        .iter()
        .filter(|p| text_backed_pages.contains(p))
        .filter_map(|p| norm_pages.get(p).map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    let header_target_norm = if !cited_norm_text.is_empty() {
        cited_norm_text.as_str()
    } else {
        combined_norm_text.as_str()
    };

    let mut non_string_hdr = false;
    let nonempty_hdrs: Vec<String> = sub_obj
        .get("column_headers")
        .and_then(Value::as_array)
        .map(|arr| {
            let mut out = Vec::new();
            for h in arr {
                match h {
                    Value::String(s) => {
                        let t = s.trim();
                        if !t.is_empty() {
                            out.push(t.to_string());
                        }
                    }
                    Value::Null => {}
                    _ => {
                        non_string_hdr = true;
                    }
                }
            }
            out
        })
        .unwrap_or_default();
    if non_string_hdr {
        checks.insert(
            "column_headers_anchored".into(),
            Value::String("fail".into()),
        );
        errors.push(
            "'column_headers' entries must be strings quoting printed table headings.".into(),
        );
    } else if !nonempty_hdrs.is_empty() {
        let invalid_hdrs: Vec<&str> = nonempty_hdrs
            .iter()
            .map(String::as_str)
            .filter(|h| !is_meaningful_header(h))
            .collect();
        if !invalid_hdrs.is_empty() {
            checks.insert(
                "column_headers_anchored".into(),
                Value::String("fail".into()),
            );
            errors.push(format!(
                "Column header(s) must contain at least 2 alphanumeric characters, not punctuation-only or single-char strings: {}.",
                invalid_hdrs
                    .iter()
                    .take(3)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        } else if has_text_layer {
            let missing_hdrs: Vec<&str> = nonempty_hdrs
                .iter()
                .map(String::as_str)
                .filter(|h| !norm_quote_matches_text(&norm_text(h), header_target_norm))
                .collect();
            if !missing_hdrs.is_empty() {
                checks.insert(
                    "column_headers_anchored".into(),
                    Value::String("fail".into()),
                );
                errors.push(format!(
                    "Column header(s) not found on cited page(s): {}.",
                    missing_hdrs
                        .iter()
                        .take(3)
                        .copied()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            } else {
                checks.insert(
                    "column_headers_anchored".into(),
                    Value::String("pass".into()),
                );
            }
        } else {
            checks.insert(
                "column_headers_anchored".into(),
                Value::String("unrecorded".into()),
            );
            warnings.push(
                "No text layer provided; column headers require text verification or 2-model check.".into(),
            );
        }
    } else {
        checks.insert(
            "column_headers_anchored".into(),
            Value::String("fail".into()),
        );
        errors.push(
            "'column_headers' must quote the printed table column headings to prevent column swaps.".into(),
        );
    }

    // 5. Vertical Grand Total + Official Anchor + Horizontal checks (`VER-01`)
    let mut printed_gt: BTreeMap<String, f64> = BTreeMap::new();
    let mut invalid_gt_entry = false;
    if let Some(gt_obj) = sub_obj
        .get("printed_grand_total")
        .and_then(Value::as_object)
    {
        for (col, raw_val) in gt_obj {
            let trimmed_col = col.trim();
            if trimmed_col.is_empty() {
                invalid_gt_entry = true;
                errors.push("printed_grand_total contains an empty column name.".into());
                continue;
            }
            if col != trimmed_col {
                invalid_gt_entry = true;
                errors.push(format!(
                    "printed_grand_total column name {col:?} must not have leading or trailing whitespace."
                ));
                continue;
            }
            match to_float(raw_val) {
                Some(num) => {
                    if printed_gt.insert(trimmed_col.to_string(), num).is_some() {
                        invalid_gt_entry = true;
                        errors.push(format!(
                            "printed_grand_total contains duplicate column name '{trimmed_col}'."
                        ));
                    }
                }
                None => {
                    invalid_gt_entry = true;
                    errors.push(format!(
                        "printed_grand_total['{trimmed_col}'] is not a valid finite number ({raw_val})."
                    ));
                }
            }
        }
    }
    if invalid_gt_entry {
        checks.insert("vertical_grand_total".into(), Value::String("fail".into()));
    }
    if printed_gt.is_empty() {
        checks.insert("vertical_grand_total".into(), Value::String("fail".into()));
        errors.push(
            "'printed_grand_total' must provide at least one numeric printed column total.".into(),
        );
    }

    if let Some(exp_gt) = opts.expected_grand_total.filter(|m| !m.is_empty()) {
        let mut anchor_mismatches = Vec::new();
        for (col, raw_exp) in exp_gt {
            let Some(exp_val) = to_float(raw_exp) else {
                continue;
            };
            match printed_gt.get(col) {
                None => anchor_mismatches.push(format!(
                    "{col}: missing from printed_grand_total (expected {exp_val:.2})"
                )),
                Some(&obs_gt) => {
                    if !within_tol(obs_gt, exp_val, opts.abs_tolerance, opts.rel_tolerance) {
                        anchor_mismatches.push(format!(
                            "{col}: submitted Grand Total={obs_gt:.2} != official={exp_val:.2}"
                        ));
                    }
                }
            }
        }
        if !anchor_mismatches.is_empty() {
            checks.insert("grand_total_anchor".into(), Value::String("fail".into()));
            errors.push(format!(
                "Official Grand Total anchor mismatch: {}",
                anchor_mismatches.join("; ")
            ));
        } else {
            checks.insert("grand_total_anchor".into(), Value::String("pass".into()));
        }
    }

    let mut column_sums: BTreeMap<String, f64> =
        printed_gt.keys().map(|c| (c.clone(), 0.0)).collect();
    let mut horizontal_checked = 0usize;
    let mut horizontal_failed = 0usize;
    let mut quote_checked = 0usize;
    let mut quote_failed = 0usize;
    let mut grounded_checked = 0usize;
    let mut grounded_failed = 0usize;
    let mut non_zero_rows = 0usize;
    let mut unverified_scan_rows = 0usize;
    let mut seen_nonzero_quotes: HashSet<(usize, String)> = HashSet::new();

    if !printed_gt.is_empty() {
        let (hc, hf, herrs) = check_horizontal_triples_f64(
            &printed_gt,
            "printed_grand_total",
            opts.abs_tolerance,
            opts.rel_tolerance,
        );
        horizontal_checked += hc;
        horizontal_failed += hf;
        errors.extend(herrs);
    }

    for (idx, row_val) in rows.iter().enumerate() {
        let Some(row) = row_val.as_object() else {
            errors.push(format!("rows[{idx}] must be an object."));
            continue;
        };

        let row_page = if let Some(page_val) = row.get("page").filter(|v| !v.is_null()) {
            match parse_pos_page(Some(page_val)) {
                Some(p) => {
                    if let Some(mp) = effective_max_page {
                        if p > mp {
                            errors.push(format!(
                                "rows[{idx}].page ({p}) exceeds document page count ({mp})."
                            ));
                        }
                    }
                    p
                }
                None => {
                    errors.push(format!(
                        "rows[{idx}].page must be a positive integer (>= 1)."
                    ));
                    page_no.unwrap_or(1)
                }
            }
        } else {
            page_no.unwrap_or(1)
        };

        let mut row_nonzero_vals: Vec<(String, f64)> = Vec::new();
        let mut row_has_gt_nonzero = false;
        for col in printed_gt.keys() {
            match row.get(col).and_then(to_float) {
                None => errors.push(format!(
                    "rows[{idx}] is missing numeric value for column '{col}'."
                )),
                Some(val) => {
                    let entry = column_sums.entry(col.clone()).or_insert(0.0);
                    let next_sum = *entry + val;
                    if !next_sum.is_finite() {
                        errors.push(format!(
                            "rows[{idx}] column '{col}' sum overflowed finite IEEE-754 bounds."
                        ));
                    } else {
                        *entry = next_sum;
                    }
                    if val.abs() > 1e-6 {
                        row_has_gt_nonzero = true;
                        row_nonzero_vals.push((col.clone(), val));
                    }
                }
            }
        }
        // Also figure-ground every extra non-meta numeric field (number or numeric string) on the row
        // so omitted printed_grand_total columns cannot bypass grounding and feed X1 metric pools.
        for (k, v) in row {
            if META_NON_METRIC_KEYS.contains(&k.as_str()) || printed_gt.contains_key(k) {
                continue;
            }
            let extra_num =
                if let Some(fv) = v.as_f64().filter(|f| !v.is_boolean() && f.is_finite()) {
                    Some(fv)
                } else if let Some(s) = v.as_str() {
                    if s.bytes().any(|b| b.is_ascii_digit()) {
                        to_float(v)
                    } else {
                        None
                    }
                } else {
                    None
                };
            if let Some(val) = extra_num {
                if val.abs() > 1e-6 {
                    row_nonzero_vals.push((k.clone(), val));
                }
            }
        }
        if row_has_gt_nonzero {
            non_zero_rows += 1;
        }

        let raw_label = row
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let norm_label = norm_text(raw_label);
        if !has_meaningful_text_for_field("label", raw_label) {
            grounded_failed += 1;
            errors.push(format!("rows[{idx}] must include a non-empty 'label'."));
        } else if SUMMARY_LABEL_EXACT.contains(&norm_label.as_str())
            || SUMMARY_LABEL_PREFIX_RE.is_match(raw_label)
        {
            quote_failed += 1;
            errors.push(format!(
                "rows[{idx}] label {raw_label:?} looks like a summary/total line rather than a leaf budget entry."
            ));
        }
        if let Some(raw_ent) = row
            .get("entity_name")
            .and_then(Value::as_str)
            .map(str::trim)
        {
            if !raw_ent.is_empty() && !has_meaningful_text_for_field("entity_name", raw_ent) {
                grounded_failed += 1;
                errors.push(format!(
                    "rows[{idx}] field 'entity_name' must include alphanumeric text."
                ));
            }
        }

        let (hc, hf, herrs) = check_horizontal_triples(
            row,
            &format!("rows[{idx}]"),
            opts.abs_tolerance,
            opts.rel_tolerance,
        );
        horizontal_checked += hc;
        horizontal_failed += hf;
        errors.extend(herrs);

        let quote = row
            .get("verbatim_quote")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let norm_q = norm_text(quote);

        // Ground `rows[*].unit` scale against page/document scale multipliers on the SBE
        // path inside `verify_budget_extraction_sanitized` so both `verify_budget_extraction`
        // (called directly by Hub) and `verify_document_extraction` enforce `VB2-AWD-M22`
        // identically (`W3-AWD-M04`).
        if has_text_layer {
            if let Some(raw_unit) = row
                .get("unit")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Some(u_mult) = try_unit_to_inr_multiplier(raw_unit) {
                    let mult_bits = u_mult.to_bits();
                    if text_backed_pages.contains(&row_page) {
                        let quote_scales = extract_scale_multipliers_in_text(quote);
                        if !quote_scales.is_empty() {
                            let ok = if u_mult > 1.0 {
                                quote_scales.contains(&mult_bits)
                            } else {
                                has_unscaled_currency_figure(quote)
                            };
                            if !ok {
                                grounded_failed += 1;
                                errors.push(format!(
                                    "rows[{idx}].unit ({raw_unit:?}) conflicts with the currency scale printed in verbatim_quote on page {row_page}."
                                ));
                            }
                        } else if u_mult > 1.0 {
                            let p_scales = page_scale_mults.get(&row_page);
                            let ok = if let Some(ps) = p_scales.filter(|s| !s.is_empty()) {
                                ps.contains(&mult_bits)
                            } else {
                                let prev_ok = row_page
                                    .checked_sub(1)
                                    .and_then(|prev| page_header_scale_mults.get(&prev))
                                    .is_some_and(|s| s.contains(&mult_bits));
                                let doc_ok = doc_header_scales.len() == 1
                                    && doc_header_scales.contains(&mult_bits);
                                prev_ok || doc_ok
                            };
                            if !ok {
                                grounded_failed += 1;
                                errors.push(format!(
                                    "rows[{idx}].unit ({raw_unit:?}) scale is not grounded in page {row_page} text."
                                ));
                            }
                        } else {
                            let page_has_scaled_header = page_header_scale_mults
                                .get(&row_page)
                                .is_some_and(|s| !s.is_empty());
                            let inherited_scaled_header =
                                page_scale_mults.get(&row_page).is_none_or(|s| s.is_empty())
                                    && (row_page
                                        .checked_sub(1)
                                        .and_then(|prev| page_header_scale_mults.get(&prev))
                                        .is_some_and(|s| !s.is_empty())
                                        || doc_header_scales.len() == 1);
                            if page_has_scaled_header || inherited_scaled_header {
                                let page_raw =
                                    page_texts.get(&row_page).map(String::as_str).unwrap_or("");
                                if !has_unscaled_currency_figure(quote)
                                    && !has_unscaled_currency_figure(page_raw)
                                {
                                    grounded_failed += 1;
                                    errors.push(format!(
                                        "rows[{idx}].unit ({raw_unit:?}) conflicts with scaled table header on page {row_page}."
                                    ));
                                }
                            }
                        }
                    } else if u_mult > 1.0
                        && !doc_header_scales.is_empty()
                        && !doc_header_scales.contains(&mult_bits)
                    {
                        grounded_failed += 1;
                        errors.push(format!(
                            "rows[{idx}].unit ({raw_unit:?}) scale conflicts with document header scale(s) on unverified page {row_page}."
                        ));
                    }
                }
            }
        }
        if quote.is_empty()
            || norm_q.chars().count() < 6
            || !quote.chars().any(char::is_alphanumeric)
        {
            quote_failed += 1;
            errors.push(format!(
                "rows[{idx}] must include a non-empty 'verbatim_quote' (>= 6 chars)."
            ));
        } else if SUMMARY_QUOTE_RE.is_match(quote) {
            quote_failed += 1;
            errors.push(format!(
                "rows[{idx}] verbatim_quote must cite a leaf budget row, not a Total/Revenue/Capital summary line."
            ));
        } else {
            // Always reject duplicate quotes across non-zero rows on the same page, including scan pages!
            if !row_nonzero_vals.is_empty() {
                let q_key = (row_page, norm_q.clone());
                if !seen_nonzero_quotes.insert(q_key) {
                    quote_failed += 1;
                    errors.push(format!(
                        "rows[{idx}] duplicates verbatim_quote already used by another non-zero row on page {row_page}."
                    ));
                }
            }

            if has_text_layer {
                if !text_backed_pages.contains(&row_page) {
                    unverified_scan_rows += 1;
                } else {
                    quote_checked += 1;
                    let target_text = norm_pages.get(&row_page).map(String::as_str).unwrap_or("");
                    if !norm_quote_matches_text(&norm_q, target_text) {
                        quote_failed += 1;
                        errors.push(format!(
                            "rows[{idx}] verbatim_quote not found on page {row_page}."
                        ));
                    } else {
                        let empty_lines: [(String, String); 0] = [];
                        let (cand_lines, matching_line_indices, best_span) =
                            if let Some(pidx) = page_indices.get(&row_page) {
                                let (singles, span) = pidx.locate_quote_lines(&norm_q, 4);
                                (pidx.lines.as_slice(), singles, span)
                            } else {
                                (empty_lines.as_slice(), Vec::new(), None)
                            };
                        let matching_lines: Vec<&str> = matching_line_indices
                            .iter()
                            .map(|&li| cand_lines[li].0.as_str())
                            .collect();
                        let detail_matching_indices: Vec<usize> = matching_line_indices
                            .iter()
                            .copied()
                            .filter(|&li| !SUMMARY_QUOTE_RE.is_match(&cand_lines[li].0))
                            .collect();

                        let mut span_lines: Vec<&str> = Vec::new();
                        let mut spans_multiple_data_rows = false;
                        if matching_lines.is_empty() {
                            if let Some((s_first, s_last)) = best_span {
                                span_lines = cand_lines[s_first..=s_last]
                                    .iter()
                                    .map(|(rln, _)| rln.as_str())
                                    .collect();
                            }
                            if !span_lines.is_empty() {
                                let labeled_numeric = span_lines
                                    .iter()
                                    .filter(|ln| {
                                        let (rest, _) = strip_leading_row_serial(ln.trim());
                                        !extract_numeric_tokens(rest).is_empty()
                                            && has_at_least_three_alpha(ln)
                                    })
                                    .count();
                                let serial_labeled = span_lines
                                    .iter()
                                    .filter(|ln| {
                                        let (_, has_serial) = strip_leading_row_serial(ln.trim());
                                        has_serial && has_at_least_three_alpha(ln)
                                    })
                                    .count();
                                if labeled_numeric >= 2 || serial_labeled >= 2 {
                                    spans_multiple_data_rows = true;
                                }
                            }
                        }

                        let summary_check_lines = if !matching_lines.is_empty() {
                            &matching_lines
                        } else {
                            &span_lines
                        };
                        if !summary_check_lines.is_empty()
                            && summary_check_lines
                                .iter()
                                .all(|raw_ln| SUMMARY_QUOTE_RE.is_match(raw_ln))
                        {
                            quote_failed += 1;
                            errors.push(format!(
                                "rows[{idx}] verbatim_quote matches only a Total/Revenue/Capital summary line on page {row_page}, not a leaf row."
                            ));
                        } else if spans_multiple_data_rows {
                            grounded_failed += 1;
                            errors.push(format!(
                                "rows[{idx}] verbatim_quote spans multiple distinct data rows on page {row_page} (cross-line figure mixing is not allowed)."
                            ));
                        } else if matching_lines.is_empty() && span_lines.is_empty() {
                            grounded_failed += 1;
                            errors.push(format!(
                                "rows[{idx}] verbatim_quote spans more than 4 lines on page {row_page} (cross-line figure mixing is not allowed)."
                            ));
                        } else {
                            if !row_nonzero_vals.is_empty() {
                                grounded_checked += 1;
                                let empty_toks: Vec<f64> = Vec::new();
                                let page_nums =
                                    page_num_tokens.get(&row_page).unwrap_or(&empty_toks);
                                let page_non_pct =
                                    page_non_pct_tokens.get(&row_page).unwrap_or(&empty_toks);
                                let missing_on_page: Vec<String> = row_nonzero_vals
                                    .iter()
                                    .filter(|(col, val)| {
                                        let pool = if is_percent_or_ratio_col(col) {
                                            page_nums
                                        } else {
                                            page_non_pct
                                        };
                                        !num_present_in_set(*val, pool, 0.005)
                                    })
                                    .map(|(col, val)| format!("{col}={val:.2}"))
                                    .collect();
                                let quote_nums = extract_numeric_tokens(quote);
                                let quote_non_pct = extract_non_percent_numeric_tokens(quote);
                                let any_in_quote = row_nonzero_vals.iter().any(|(col, val)| {
                                    let pool = if is_percent_or_ratio_col(col) {
                                        &quote_nums
                                    } else {
                                        &quote_non_pct
                                    };
                                    num_present_in_set(*val, pool, 0.005)
                                });

                                let missing_in_line: Vec<String> = if !matching_lines.is_empty() {
                                    let mut best_missing: Option<Vec<String>> = None;
                                    // Exclude SUMMARY_QUOTE_RE lines and cap continuation lines to 4 (`VB-M69`).
                                    for &li in &detail_matching_indices {
                                        let mut single_line_nums =
                                            extract_numeric_tokens(&cand_lines[li].0);
                                        let mut single_line_non_pct =
                                            extract_non_percent_numeric_tokens(&cand_lines[li].0);
                                        let mut nxt = li + 1;
                                        let mut cont_lines = 0usize;
                                        while nxt < cand_lines.len()
                                            && cont_lines < 4
                                            && is_pure_numeric_continuation_line(&cand_lines[nxt].0)
                                        {
                                            single_line_nums
                                                .extend(extract_numeric_tokens(&cand_lines[nxt].0));
                                            single_line_non_pct.extend(
                                                extract_non_percent_numeric_tokens(
                                                    &cand_lines[nxt].0,
                                                ),
                                            );
                                            nxt += 1;
                                            cont_lines += 1;
                                        }
                                        let miss: Vec<String> = row_nonzero_vals
                                            .iter()
                                            .filter(|(col, val)| {
                                                let pool = if is_percent_or_ratio_col(col) {
                                                    &single_line_nums
                                                } else {
                                                    &single_line_non_pct
                                                };
                                                !num_present_in_set(*val, pool, 0.005)
                                            })
                                            .map(|(col, val)| format!("{col}={val:.2}"))
                                            .collect();
                                        if miss.is_empty() {
                                            best_missing = Some(Vec::new());
                                            break;
                                        }
                                        if best_missing
                                            .as_ref()
                                            .is_none_or(|prev| miss.len() < prev.len())
                                        {
                                            best_missing = Some(miss);
                                        }
                                    }
                                    best_missing.unwrap_or_default()
                                } else {
                                    let mut span_nums = Vec::new();
                                    let mut span_non_pct = Vec::new();
                                    for raw_ln in &span_lines {
                                        if !SUMMARY_QUOTE_RE.is_match(raw_ln) {
                                            span_nums.extend(extract_numeric_tokens(raw_ln));
                                            span_non_pct
                                                .extend(extract_non_percent_numeric_tokens(raw_ln));
                                        }
                                    }
                                    row_nonzero_vals
                                        .iter()
                                        .filter(|(col, val)| {
                                            let pool = if is_percent_or_ratio_col(col) {
                                                &span_nums
                                            } else {
                                                &span_non_pct
                                            };
                                            !num_present_in_set(*val, pool, 0.005)
                                        })
                                        .map(|(col, val)| format!("{col}={val:.2}"))
                                        .collect()
                                };

                                if !missing_on_page.is_empty() {
                                    grounded_failed += 1;
                                    errors.push(format!(
                                        "rows[{idx}] figure(s) not printed on page {row_page}: {}.",
                                        missing_on_page
                                            .iter()
                                            .take(3)
                                            .cloned()
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    ));
                                } else if !any_in_quote {
                                    grounded_failed += 1;
                                    errors.push(format!(
                                        "rows[{idx}] verbatim_quote does not contain any of the row's non-zero figures."
                                    ));
                                } else if !missing_in_line.is_empty() {
                                    grounded_failed += 1;
                                    errors.push(format!(
                                        "rows[{idx}] figure(s) not on the cited line of page {row_page}: {}.",
                                        missing_in_line
                                            .iter()
                                            .take(3)
                                            .cloned()
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    ));
                                }
                            }

                            if has_meaningful_text_for_field("label", raw_label)
                                && !norm_quote_matches_text(&norm_label, &norm_q)
                            {
                                let label_words: Vec<&str> = norm_label
                                    .split_whitespace()
                                    .filter(|w| w.chars().count() >= 3)
                                    .collect();
                                if label_words.is_empty() {
                                    if !norm_quote_matches_text(&norm_label, target_text) {
                                        grounded_failed += 1;
                                        let preview: String = raw_label.chars().take(60).collect();
                                        errors.push(format!(
                                            "rows[{idx}].label ({preview:?}) is not grounded in page {row_page} text."
                                        ));
                                    }
                                } else {
                                    let distinctive: Vec<&str> = label_words
                                        .iter()
                                        .copied()
                                        .filter(|w| !ENTITY_GROUNDING_STOPWORDS.contains(w))
                                        .collect();
                                    let eval_words: &[&str] = if !distinctive.is_empty() {
                                        &distinctive
                                    } else {
                                        &label_words
                                    };
                                    let hits = eval_words
                                        .iter()
                                        .filter(|&&w| norm_quote_matches_text(w, target_text))
                                        .count();
                                    if (hits as f64) / (eval_words.len() as f64) < 0.5 {
                                        grounded_failed += 1;
                                        let preview: String = raw_label.chars().take(60).collect();
                                        errors.push(format!(
                                            "rows[{idx}].label ({preview:?}) is not grounded in page {row_page} text."
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if opts.min_rows > 1
        && printed_gt.values().any(|v| v.abs() > 1e-6)
        && non_zero_rows < opts.min_rows
    {
        errors.push(format!(
            "Expected at least {} non-zero leaf rows for this multi-line statement, got {non_zero_rows}.",
            opts.min_rows
        ));
    }

    if !printed_gt.is_empty() && !invalid_gt_entry {
        let mut gt_mismatches = Vec::new();
        for (col, &expected_tot) in &printed_gt {
            let obs_tot = round4(*column_sums.get(col).unwrap_or(&0.0));
            column_sums.insert(col.clone(), obs_tot);
            if !within_tol(
                obs_tot,
                expected_tot,
                opts.abs_tolerance,
                opts.rel_tolerance,
            ) {
                gt_mismatches.push(format!(
                    "{col}: sum={obs_tot:.2} != printed_grand_total={expected_tot:.2}"
                ));
            }
        }
        if !gt_mismatches.is_empty() {
            checks.insert("vertical_grand_total".into(), Value::String("fail".into()));
            errors.push(format!(
                "Grand Total check failed: {}",
                gt_mismatches.join("; ")
            ));
        } else {
            checks.insert("vertical_grand_total".into(), Value::String("pass".into()));
        }
    }

    if horizontal_checked > 0 {
        checks.insert(
            "horizontal_row_totals".into(),
            Value::String(
                if horizontal_failed > 0 {
                    "fail"
                } else {
                    "pass"
                }
                .into(),
            ),
        );
    }

    if opts.require_text_verification && unverified_scan_rows > 0 {
        errors.push(format!(
            "Server-side text verification is required, but {unverified_scan_rows} row(s) reference page(s) without an extractable text layer."
        ));
    }

    if quote_failed > 0 || (opts.require_text_verification && unverified_scan_rows > 0) {
        checks.insert("verbatim_quotes".into(), Value::String("fail".into()));
    } else if unverified_scan_rows > 0 {
        checks.insert("verbatim_quotes".into(), Value::String("unrecorded".into()));
        warnings.push(format!(
            "Mixed scan document: {unverified_scan_rows} row(s) come from image-only page(s) without text; route to 2nd model."
        ));
    } else if quote_checked > 0 {
        checks.insert("verbatim_quotes".into(), Value::String("pass".into()));
    } else if !has_text_layer {
        checks.insert("verbatim_quotes".into(), Value::String("unrecorded".into()));
        warnings.push(
            "Image-only scan: verbatim quotes cannot be checked against a text layer; route to 2nd model.".into(),
        );
    }

    if grounded_failed > 0 || (opts.require_text_verification && unverified_scan_rows > 0) {
        checks.insert("row_figures_grounded".into(), Value::String("fail".into()));
    } else if unverified_scan_rows > 0 {
        checks.insert(
            "row_figures_grounded".into(),
            Value::String("unrecorded".into()),
        );
    } else if grounded_checked > 0 || has_text_layer {
        checks.insert("row_figures_grounded".into(), Value::String("pass".into()));
    }

    let golden_accuracy = evaluate_golden_calibration(
        rows,
        opts.golden_expected,
        opts.min_golden_accuracy,
        opts.min_golden_accuracy_invalid,
        opts.abs_tolerance,
        opts.rel_tolerance,
        &mut checks,
        &mut errors,
    );

    if !errors.is_empty() {
        return build_outcome(
            false,
            "rejected",
            checks,
            &column_sums,
            &printed_gt,
            errors,
            warnings,
            golden_accuracy,
            clean_sub.clone(),
        );
    }

    if has_text_layer && unverified_scan_rows == 0 {
        build_outcome(
            true,
            "deterministic_verified",
            checks,
            &column_sums,
            &printed_gt,
            Vec::new(),
            warnings,
            golden_accuracy,
            clean_sub.clone(),
        )
    } else {
        build_outcome(
            true,
            "requires_second_model",
            checks,
            &column_sums,
            &printed_gt,
            Vec::new(),
            warnings,
            golden_accuracy,
            clean_sub.clone(),
        )
    }
}

/// Universal deterministic verifier for R1 AI document extractions (SBE + generalized documents).
pub fn verify_document_extraction(
    submission: &Value,
    page_texts: &BTreeMap<usize, String>,
    context: &Value,
) -> VerificationOutcome {
    let mut opts = parse_options(context);
    let assigned_state = (opts.document_type == ECI_SEGMENT_REPORT)
        .then(|| ctx_get(context, "eci_state"))
        .flatten()
        .filter(|v| !v.is_null());
    if assigned_state.is_some() {
        opts.require_text_verification = true;
    }

    let mut checks: Map<String, Value> = Map::new();
    for k in [
        "document_digest",
        "schema_fields",
        "verbatim_quotes",
        "row_figures_grounded",
        "neutrality_privacy",
    ] {
        checks.insert(k.into(), Value::String("unrecorded".into()));
    }

    if !submission.is_object() {
        return build_outcome(
            false,
            "rejected",
            checks,
            &BTreeMap::new(),
            &BTreeMap::new(),
            vec!["Extraction submission must be a JSON object.".into()],
            Vec::new(),
            None,
            Value::Null,
        );
    }

    // Fail closed on NUL object keys or excessive nesting depth BEFORE unwrapping (`VB-C01`).
    let sanitized = match sanitize_nul_chars_checked(submission) {
        Ok(v) => v,
        Err(msg) => {
            checks.insert("neutrality_privacy".into(), Value::String("fail".into()));
            return build_outcome(
                false,
                "rejected",
                checks,
                &BTreeMap::new(),
                &BTreeMap::new(),
                vec![msg],
                Vec::new(),
                None,
                Value::Null,
            );
        }
    };
    let mut clean_sub = unwrap_extraction_wrapper(&sanitized).clone();
    if let Err(msg) = normalize_reading_rows(&mut clean_sub) {
        return reading_shape_failure(checks, msg);
    }
    let assigned = match assigned_reading_pages(&clean_sub, page_texts, context) {
        Ok(pages) => pages,
        Err(msg) => return reading_shape_failure(checks, msg),
    };
    let page_texts = assigned.as_ref();

    if opts.document_type == "union_budget_sbe" {
        let mut res = verify_budget_extraction_sanitized(&clean_sub, page_texts, context);
        if !res.accepted {
            return res;
        }
        let mut extra_errors = Vec::new();
        let mut extra_grounding_failed = false;
        let num_fields_set: HashSet<&str> =
            opts.numeric_fields.iter().map(String::as_str).collect();
        let sub_page_default = clean_sub
            .as_object()
            .and_then(|o| {
                parse_pos_page(o.get("page")).or_else(|| {
                    o.get("pages")
                        .and_then(Value::as_array)
                        .and_then(|a| parse_pos_page(a.first()))
                })
            })
            .unwrap_or(1);
        let sbe_norm_pages: BTreeMap<usize, String> = page_texts
            .iter()
            .map(|(&p, raw)| (p, norm_text(raw)))
            .collect();
        let sbe_text_backed: BTreeSet<usize> = sbe_norm_pages
            .iter()
            .filter_map(|(&p, nt)| (nt.chars().count() >= 20).then_some(p))
            .collect();
        if let Some(rows) = clean_sub.get("rows").and_then(Value::as_array) {
            for (idx, row_val) in rows.iter().enumerate() {
                let Some(row) = row_val.as_object() else {
                    continue;
                };
                let r_page = parse_pos_page(row.get("page")).unwrap_or(sub_page_default);
                let row_quote = row
                    .get("verbatim_quote")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                let norm_q = norm_text(row_quote);
                let page_norm = sbe_norm_pages
                    .get(&r_page)
                    .map(String::as_str)
                    .unwrap_or("");
                let has_page_text = sbe_text_backed.contains(&r_page);

                for req in &opts.required_fields {
                    let text_only_rf =
                        matches!(req.as_str(), "label" | "entity_name" | "verbatim_quote");
                    let field_invalid = match row.get(req) {
                        None | Some(Value::Null) => {
                            extra_errors
                                .push(format!("rows[{idx}] missing required field '{req}'."));
                            true
                        }
                        Some(Value::String(s)) => {
                            let trimmed = s.trim();
                            if !has_meaningful_text_for_field(req, trimmed) {
                                extra_errors
                                    .push(format!("rows[{idx}] missing required field '{req}'."));
                                true
                            } else {
                                false
                            }
                        }
                        Some(Value::Number(n)) => {
                            if text_only_rf || !n.as_f64().is_some_and(f64::is_finite) {
                                extra_errors.push(format!(
                                    "rows[{idx}] required field '{req}' must be a non-empty string."
                                ));
                                true
                            } else {
                                false
                            }
                        }
                        Some(Value::Bool(_)) | Some(Value::Array(_)) | Some(Value::Object(_)) => {
                            extra_errors.push(format!(
                                "rows[{idx}] required field '{req}' must be a non-empty string or finite number."
                            ));
                            true
                        }
                    };
                    if field_invalid {
                        continue;
                    }
                    // Ground non-numeric string required_fields on text-backed SBE rows (`VB-M68`, `VER-02`, `VER-03`).
                    if has_page_text
                        && req != "label"
                        && req != "verbatim_quote"
                        && !num_fields_set.contains(req.as_str())
                    {
                        if let Some(rv) = row.get(req).and_then(Value::as_str).map(str::trim) {
                            let is_numeric_str = rv.bytes().any(|b| b.is_ascii_digit())
                                && to_float(&Value::String(rv.to_string())).is_some();
                            let is_known_unit =
                                req == "unit" && try_unit_to_inr_multiplier(rv).is_some();
                            if !rv.is_empty() && !is_numeric_str && !is_known_unit {
                                let nf = norm_text(rv);
                                if !has_meaningful_text_for_field(req, rv) {
                                    extra_grounding_failed = true;
                                    let preview: String = rv.chars().take(60).collect();
                                    extra_errors.push(format!(
                                        "rows[{idx}].{req} ('{preview}') contains no groundable text on page {r_page}."
                                    ));
                                    continue;
                                }
                                if !norm_quote_matches_text(&nf, &norm_q) {
                                    let words: Vec<&str> = nf
                                        .split_whitespace()
                                        .filter(|w| w.chars().count() >= 3)
                                        .collect();
                                    let grounded = if words.is_empty() {
                                        norm_quote_matches_text(&nf, page_norm)
                                    } else {
                                        let distinctive: Vec<&str> = words
                                            .iter()
                                            .copied()
                                            .filter(|w| !ENTITY_GROUNDING_STOPWORDS.contains(w))
                                            .collect();
                                        let has_distinctive = !distinctive.is_empty();
                                        let eval_words: &[&str] = if has_distinctive {
                                            &distinctive
                                        } else {
                                            &words
                                        };
                                        let p_hits = eval_words
                                            .iter()
                                            .filter(|&&w| norm_quote_matches_text(w, page_norm))
                                            .count();
                                        let min_ratio = if req == "entity_name" && has_distinctive {
                                            0.8
                                        } else {
                                            0.5
                                        };
                                        (p_hits as f64) / (eval_words.len() as f64) >= min_ratio
                                    };
                                    if !grounded {
                                        extra_grounding_failed = true;
                                        let preview: String = rv.chars().take(60).collect();
                                        extra_errors.push(format!(
                                            "rows[{idx}].{req} ('{preview}') is not grounded in page {r_page} text."
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                for nf in &opts.numeric_fields {
                    if row.get(nf).and_then(to_float).is_none() {
                        extra_errors.push(format!(
                            "rows[{idx}]['{nf}'] must be a valid finite number."
                        ));
                    }
                }
            }
        }
        if !extra_errors.is_empty() {
            res.accepted = false;
            res.checks
                .insert("schema_fields".into(), Value::String("fail".into()));
            if extra_grounding_failed {
                res.checks
                    .insert("row_figures_grounded".into(), Value::String("fail".into()));
            }
            res.meta
                .insert("verification_mode".into(), Value::String("rejected".into()));
            res.errors = extra_errors;
        }
        return res;
    }

    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let Some(sub_obj) = clean_sub.as_object() else {
        return build_outcome(
            false,
            "rejected",
            checks,
            &BTreeMap::new(),
            &BTreeMap::new(),
            vec!["Extraction submission must be a JSON object.".into()],
            warnings,
            None,
            Value::Null,
        );
    };

    // 1. Document page bounds + validate ALL `pages` entries (`VB-L45`)
    let mut effective_max_page = opts.max_page;
    if let Some(&max_known) = page_texts.keys().filter(|&&k| k >= 1).max() {
        effective_max_page = Some(effective_max_page.map_or(max_known, |m| m.max(max_known)));
    }
    let valid_pages = validate_pages_array(sub_obj, effective_max_page, &mut errors);
    let page_num = parse_pos_page(sub_obj.get("page"))
        .or_else(|| parse_pos_page(sub_obj.get("evidence_page")))
        .or_else(|| valid_pages.first().copied());

    // 2. Text layer inspection (per page) BEFORE neutrality screening so quote BNS exemptions
    // apply strictly to verbatim quotes verified on text-backed pages (`VB-H37`, `VB-H42`).
    let mut page_indices: BTreeMap<usize, IndexedPageLines> = BTreeMap::new();
    let mut norm_page_texts: BTreeMap<usize, String> = BTreeMap::new();
    let mut page_num_tokens: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
    let mut page_non_pct_tokens: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
    let mut page_scale_mults: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    let mut page_header_scale_mults: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    let mut text_backed_pages: BTreeSet<usize> = BTreeSet::new();
    let mut sparse_pages: BTreeSet<usize> = BTreeSet::new();

    for (&p, raw) in page_texts {
        page_indices.insert(p, IndexedPageLines::from_raw(raw));
        let nt = norm_text(raw);
        let toks = extract_numeric_tokens_with_words(raw);
        let non_pct_toks = extract_non_percent_numeric_tokens_with_words(raw);
        if nt.chars().count() >= 20 {
            text_backed_pages.insert(p);
            page_scale_mults.insert(p, extract_scale_multipliers_in_text(raw));
            page_header_scale_mults.insert(p, extract_table_header_scale_multipliers_in_text(raw));
        } else {
            sparse_pages.insert(p);
        }
        norm_page_texts.insert(p, nt);
        page_num_tokens.insert(p, toks);
        page_non_pct_tokens.insert(p, non_pct_toks);
    }
    let mut doc_header_scales: BTreeSet<u64> = BTreeSet::new();
    for s in page_header_scale_mults.values() {
        doc_header_scales.extend(s.iter().copied());
    }
    let has_text_layer = !text_backed_pages.is_empty();

    // 3. Privacy & neutrality screening (fail-closed recursive scan across entire clean_sub)
    let is_no_qualifying_sub = sub_obj
        .get("no_qualifying_records")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let top_quote_skip_key: Option<&str> = if is_no_qualifying_sub && has_text_layer {
        let ev_key_and_val = ["evidence_quote", "verbatim_quote"]
            .into_iter()
            .find_map(|k| {
                sub_obj
                    .get(k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| (k, s))
            });
        let ev_page = parse_pos_page(sub_obj.get("evidence_page")).or(page_num);
        match (ev_key_and_val, ev_page) {
            (Some((k, ev_q)), Some(ep)) if text_backed_pages.contains(&ep) => {
                let norm_ev_q = norm_text(ev_q);
                let page_norm = norm_page_texts.get(&ep).map(String::as_str).unwrap_or("");
                if norm_ev_q.chars().count() >= 12 && norm_quote_matches_text(&norm_ev_q, page_norm)
                {
                    Some(k)
                } else {
                    None
                }
            }
            _ => None,
        }
    } else {
        None
    };

    let mut grounded_row_indices: HashSet<usize> = HashSet::new();
    if !is_no_qualifying_sub && has_text_layer {
        let default_pg = page_num.unwrap_or(0);
        if let Some(raw_rows) = sub_obj.get("rows").and_then(Value::as_array) {
            for (idx, row_val) in raw_rows.iter().take(MAX_EXTRACTION_ROWS).enumerate() {
                let Some(row) = row_val.as_object() else {
                    continue;
                };
                let r_page = if row.contains_key("page") {
                    parse_pos_page(row.get("page")).unwrap_or(default_pg)
                } else {
                    default_pg
                };
                if !text_backed_pages.contains(&r_page) {
                    continue;
                }
                let q = row
                    .get("verbatim_quote")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                let nq = norm_text(q);
                if !q.is_empty() && nq.chars().count() >= 6 {
                    let page_norm = norm_page_texts
                        .get(&r_page)
                        .map(String::as_str)
                        .unwrap_or("");
                    if norm_quote_matches_text(&nq, page_norm) {
                        grounded_row_indices.insert(idx);
                    }
                }
            }
        }
    }

    let (_, pii_cats) = scrub_pii_in_value_with_tags(&clean_sub);
    let mut bad_terms: BTreeSet<String> = BTreeSet::new();
    scan_r1_forbidden_terms(
        &clean_sub,
        0,
        top_quote_skip_key,
        Some(&grounded_row_indices),
        false,
        &mut bad_terms,
    );
    if !pii_cats.is_empty() || !bad_terms.is_empty() {
        checks.insert("neutrality_privacy".into(), Value::String("fail".into()));
        if !pii_cats.is_empty() {
            let uniq: BTreeSet<String> = pii_cats.into_iter().collect();
            errors.push(format!(
                "Submission contains personal data (DPDP Act 2023): {}.",
                uniq.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
        if !bad_terms.is_empty() {
            errors.push(format!(
                "Submission violates neutral wording (BNS Sec 356): {}.",
                bad_terms.into_iter().take(5).collect::<Vec<_>>().join(", ")
            ));
        }
    } else {
        checks.insert("neutrality_privacy".into(), Value::String("pass".into()));
    }

    match page_num {
        None => errors.push(
            "Submission must include a positive integer 'page' (or non-empty 'pages' list).".into(),
        ),
        Some(p) => {
            if let Some(mp) = effective_max_page {
                if p > mp {
                    errors.push(format!(
                        "Submission page {p} exceeds document page count ({mp})."
                    ));
                }
            }
        }
    }

    check_document_digest(
        sub_obj,
        opts.expected_sha256.as_deref(),
        &mut checks,
        &mut errors,
    );

    if opts.require_text_verification && !has_text_layer {
        errors.push("No extractable text layer available to verify verbatim quotes.".into());
    }

    // Optional column headers check (strictly strings with >= 2 alnum chars, boundary-aware on cited pages)
    if let Some(raw_hdrs) = sub_obj.get("column_headers").and_then(Value::as_array) {
        if !raw_hdrs.is_empty() {
            let mut non_string_hdr = false;
            let mut clean_headers: Vec<String> = Vec::new();
            for h in raw_hdrs {
                match h {
                    Value::String(s) => {
                        let t = s.trim();
                        if !t.is_empty() {
                            clean_headers.push(t.to_string());
                        }
                    }
                    Value::Null => {}
                    _ => {
                        non_string_hdr = true;
                    }
                }
            }
            if non_string_hdr {
                checks.insert(
                    "column_headers_anchored".into(),
                    Value::String("fail".into()),
                );
                errors.push(
                    "Quoted column_headers entries must be strings quoting printed table headings."
                        .into(),
                );
            } else {
                let invalid_headers: Vec<&str> = clean_headers
                    .iter()
                    .map(String::as_str)
                    .filter(|h| !is_meaningful_header(h))
                    .collect();
                if !invalid_headers.is_empty() {
                    checks.insert(
                        "column_headers_anchored".into(),
                        Value::String("fail".into()),
                    );
                    errors.push(format!(
                        "Column header(s) must contain at least 2 alphanumeric characters, not punctuation-only or single-char strings: {}.",
                        invalid_headers
                            .iter()
                            .take(3)
                            .copied()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                } else if !clean_headers.is_empty() && has_text_layer {
                    let mut cited_pages: BTreeSet<usize> = BTreeSet::new();
                    if let Some(p) = page_num {
                        cited_pages.insert(p);
                    }
                    cited_pages.extend(valid_pages.iter().copied());
                    if let Some(raw_rows) = sub_obj.get("rows").and_then(Value::as_array) {
                        for rv in raw_rows.iter().take(MAX_EXTRACTION_ROWS) {
                            if let Some(p) =
                                rv.as_object().and_then(|r| parse_pos_page(r.get("page")))
                            {
                                cited_pages.insert(p);
                            }
                        }
                    }
                    let cited_norm = cited_pages
                        .iter()
                        .filter(|p| text_backed_pages.contains(p))
                        .filter_map(|p| norm_page_texts.get(p).map(String::as_str))
                        .collect::<Vec<_>>()
                        .join(" ");
                    let combined_norm = text_backed_pages
                        .iter()
                        .filter_map(|p| norm_page_texts.get(p).map(String::as_str))
                        .collect::<Vec<_>>()
                        .join(" ");
                    let hdr_target = if !cited_norm.is_empty() {
                        cited_norm.as_str()
                    } else {
                        combined_norm.as_str()
                    };
                    let missing: Vec<&str> = clean_headers
                        .iter()
                        .map(String::as_str)
                        .filter(|h| !norm_quote_matches_text(&norm_text(h), hdr_target))
                        .collect();
                    if !missing.is_empty() {
                        checks.insert(
                            "column_headers_anchored".into(),
                            Value::String("fail".into()),
                        );
                        errors.push(format!(
                            "Quoted column_headers not found verbatim in document text: {}.",
                            missing
                                .iter()
                                .take(3)
                                .copied()
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                    } else {
                        checks.insert(
                            "column_headers_anchored".into(),
                            Value::String("pass".into()),
                        );
                    }
                }
            }
        }
    }

    // Optional printed_grand_total check + horizontal triple verification (`VB-L46`, `VER-01`)
    let mut printed_gt: BTreeMap<String, f64> = BTreeMap::new();
    let mut invalid_gt_entry = false;
    let mut horizontal_checked = 0usize;
    let mut horizontal_failed = false;
    if let Some(raw_gt) = sub_obj
        .get("printed_grand_total")
        .and_then(Value::as_object)
    {
        for (k, v) in raw_gt {
            let col = k.trim();
            if col.is_empty() {
                invalid_gt_entry = true;
                errors.push("printed_grand_total contains an empty column name.".into());
                continue;
            }
            if k != col {
                invalid_gt_entry = true;
                errors.push(format!(
                    "printed_grand_total column name {k:?} must not have leading or trailing whitespace."
                ));
                continue;
            }
            match to_float(v) {
                Some(num) => {
                    if printed_gt.insert(col.to_string(), num).is_some() {
                        invalid_gt_entry = true;
                        errors.push(format!(
                            "printed_grand_total contains duplicate column name '{col}'."
                        ));
                    }
                }
                None => {
                    invalid_gt_entry = true;
                    errors.push(format!(
                        "printed_grand_total['{col}'] is not a valid finite number ({v})."
                    ));
                }
            }
        }
    }
    if invalid_gt_entry {
        checks.insert("vertical_grand_total".into(), Value::String("fail".into()));
    }
    if !printed_gt.is_empty() {
        let (hc, hf, herrs) = check_horizontal_triples_f64(
            &printed_gt,
            "printed_grand_total",
            opts.abs_tolerance,
            opts.rel_tolerance,
        );
        horizontal_checked += hc;
        if hf > 0 || !herrs.is_empty() {
            horizontal_failed = true;
            errors.extend(herrs);
        }
    }

    if let Some(exp_gt) = opts.expected_grand_total.filter(|m| !m.is_empty()) {
        let mut anchor_failed = false;
        for (col, exp_val) in exp_gt {
            let Some(exp_num) = to_float(exp_val) else {
                continue;
            };
            match printed_gt.get(col) {
                None => {
                    anchor_failed = true;
                    errors.push(format!(
                        "printed_grand_total is missing expected official column '{col}'."
                    ));
                }
                Some(&obs) => {
                    if !within_tol(obs, exp_num, opts.abs_tolerance, opts.rel_tolerance) {
                        anchor_failed = true;
                        errors.push(format!(
                            "printed_grand_total['{col}']={obs:.2} does not match official total {exp_num:.2}."
                        ));
                    }
                }
            }
        }
        checks.insert(
            "grand_total_anchor".into(),
            Value::String(if anchor_failed { "fail" } else { "pass" }.into()),
        );
    }

    // 4. Evidence-backed negative extraction (`no_qualifying_records: true`) when an official
    // document genuinely contains no rows matching the extraction schema. Requires exact digest,
    // pages_checked >= 1, neutral explanation >= 20 chars, and a verbatim evidence_quote (>= 12 chars)
    // grounded on evidence_page (verified against page_texts when text layer exists). Still goes
    // through independent dual-model corroboration on the Hub before clearing the document.
    if is_no_qualifying_sub {
        if assigned_state.is_some() {
            checks.insert("schema_fields".into(), Value::String("fail".into()));
            errors.push("A state election assignment requires its printed segments and constituency totals.".into());
        }
        let expected_gt_nonzero = nonzero_total(opts.expected_grand_total);
        let printed_gt_nonzero = printed_gt.values().any(|v| v.abs() > 1e-6);
        if expected_gt_nonzero {
            checks.insert("vertical_grand_total".into(), Value::String("fail".into()));
            errors.push(
                "no_qualifying_records=true is not permitted when expected_grand_total requires non-zero column totals."
                    .into(),
            );
        } else if printed_gt_nonzero {
            checks.insert("vertical_grand_total".into(), Value::String("fail".into()));
            errors.push(
                "no_qualifying_records=true is inconsistent with non-zero printed_grand_total."
                    .into(),
            );
        }
        let golden_has_rows = has_golden_rows(opts.golden_expected);
        let golden_accuracy = evaluate_golden_calibration(
            &[],
            opts.golden_expected,
            opts.min_golden_accuracy,
            opts.min_golden_accuracy_invalid,
            opts.abs_tolerance,
            opts.rel_tolerance,
            &mut checks,
            &mut errors,
        );
        if golden_has_rows
            && checks.get("golden_calibration").and_then(Value::as_str) != Some("fail")
        {
            checks.insert("golden_calibration".into(), Value::String("fail".into()));
            errors.push(
                "no_qualifying_records=true is not permitted when golden_expected specifies expected rows."
                    .into(),
            );
        }
        let pages_checked = parse_pos_page(sub_obj.get("pages_checked"));
        match pages_checked {
            None => {
                checks.insert("schema_fields".into(), Value::String("fail".into()));
                errors.push(
                    "no_qualifying_records=true requires a positive integer 'pages_checked' (>= 1)."
                        .into(),
                );
            }
            Some(pc) => {
                if let Some(mp) = effective_max_page {
                    if pc > mp {
                        checks.insert("schema_fields".into(), Value::String("fail".into()));
                        errors.push(format!(
                            "pages_checked ({pc}) exceeds document page count ({mp})."
                        ));
                    }
                }
            }
        }
        let reason_txt =
            first_nonempty_str(sub_obj, &["no_qualifying_reason", "reason", "notes"]).unwrap_or("");
        if reason_txt.chars().count() < 20 {
            checks.insert("schema_fields".into(), Value::String("fail".into()));
            errors.push(
                "no_qualifying_records=true requires a factual 'no_qualifying_reason' (>= 20 chars) explaining what the document contains."
                    .into(),
            );
        } else if checks.get("schema_fields").and_then(Value::as_str) != Some("fail") {
            checks.insert("schema_fields".into(), Value::String("pass".into()));
        }

        let ev_quote =
            first_nonempty_str(sub_obj, &["evidence_quote", "verbatim_quote"]).unwrap_or("");
        let norm_ev_q = norm_text(ev_quote);
        let ev_page = parse_pos_page(sub_obj.get("evidence_page")).or(page_num);
        let mut quote_verified = false;
        if ev_quote.is_empty() || norm_ev_q.chars().count() < 12 {
            checks.insert("verbatim_quotes".into(), Value::String("fail".into()));
            errors.push(
                "no_qualifying_records=true requires a verbatim 'evidence_quote' (>= 12 chars) from the inspected document."
                    .into(),
            );
        } else if let Some(ep) = ev_page {
            if let Some(mp) = effective_max_page {
                if ep > mp {
                    checks.insert("verbatim_quotes".into(), Value::String("fail".into()));
                    errors.push(format!(
                        "evidence_page ({ep}) exceeds document page count ({mp})."
                    ));
                }
            }
            if has_text_layer && text_backed_pages.contains(&ep) {
                let page_norm = norm_page_texts.get(&ep).map(String::as_str).unwrap_or("");
                if !norm_quote_matches_text(&norm_ev_q, page_norm) {
                    checks.insert("verbatim_quotes".into(), Value::String("fail".into()));
                    errors.push(format!(
                        "evidence_quote for no_qualifying_records was not found verbatim on page {ep}."
                    ));
                } else {
                    checks.insert("verbatim_quotes".into(), Value::String("pass".into()));
                    quote_verified = true;
                }
            } else if opts.require_text_verification {
                checks.insert("verbatim_quotes".into(), Value::String("fail".into()));
                errors.push(format!(
                    "Server-side text verification is required, but evidence_page ({ep}) lacks an extractable text layer."
                ));
            }
        } else {
            checks.insert("verbatim_quotes".into(), Value::String("fail".into()));
            errors.push(
                "no_qualifying_records=true requires a positive integer 'evidence_page' (or 'page')."
                    .into(),
            );
        }
        if opts.require_text_verification && !quote_verified {
            checks.insert("verbatim_quotes".into(), Value::String("fail".into()));
            if errors.is_empty() {
                errors.push(
                    "Server-side text verification is required, but evidence_quote was not verified against a text-backed page."
                        .into(),
                );
            }
        }
        checks.insert(
            "row_figures_grounded".into(),
            Value::String("unrecorded".into()),
        );

        let accepted = errors.is_empty();
        let mode = if !accepted {
            "rejected"
        } else if quote_verified {
            "deterministic_verified"
        } else {
            "requires_second_model"
        };
        let mut out = build_outcome(
            accepted,
            mode,
            checks,
            &BTreeMap::new(),
            &printed_gt,
            errors,
            warnings,
            golden_accuracy,
            clean_sub,
        );
        out.meta
            .insert("no_qualifying_records".into(), Value::Bool(true));
        return out;
    }

    // 4. Validate extracted rows
    let has_gt_or_multi_golden = !printed_gt.is_empty()
        || opts.expected_grand_total.is_some_and(|m| !m.is_empty())
        || opts
            .golden_expected
            .and_then(Value::as_object)
            .and_then(|o| o.get("rows"))
            .and_then(Value::as_array)
            .is_some_and(|a| a.len() >= 2);
    let single_record_declared = sub_obj
        .get("single_record_document")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && first_nonempty_str(sub_obj, &["single_record_reason", "reason", "notes"])
            .is_some_and(|s| s.chars().count() >= 15);
    let is_single_page_doc =
        effective_max_page == Some(1) || (effective_max_page.is_none() && page_texts.len() == 1);
    let allow_single_row_relaxation = assigned_state.is_none()
        && opts.min_rows > 1
        && !has_gt_or_multi_golden
        && (is_single_page_doc || single_record_declared);
    let min_rows_eff = if allow_single_row_relaxation {
        1
    } else {
        opts.min_rows.max(1)
    };
    let rows_slice: &[Value] = match sub_obj.get("rows").and_then(Value::as_array) {
        Some(arr) if arr.len() >= min_rows_eff && arr.len() <= MAX_EXTRACTION_ROWS => {
            if allow_single_row_relaxation && arr.len() < opts.min_rows {
                warnings.push(format!(
                    "Accepted {} grounded row(s) despite min_rows={} (single-page or declared single-record document without grand total).",
                    arr.len(),
                    opts.min_rows
                ));
            }
            arr.as_slice()
        }
        Some(arr) if arr.len() > MAX_EXTRACTION_ROWS => {
            checks.insert("schema_fields".into(), Value::String("fail".into()));
            errors.push(format!(
                "Submission exceeds maximum {MAX_EXTRACTION_ROWS} rows per document."
            ));
            &[]
        }
        _ => {
            checks.insert("schema_fields".into(), Value::String("fail".into()));
            errors.push(format!(
                "Submission must include at least {min_rows_eff} extracted row(s)."
            ));
            &[]
        }
    };
    // Untrusted `single_record_document: true` on multi-page docs relaxing `min_rows > 1` must
    // always route to independent 2-model corroboration (`VB-M68`).
    let force_second_model =
        allow_single_row_relaxation && !is_single_page_doc && rows_slice.len() < opts.min_rows;

    let num_fields_set: HashSet<&str> = opts.numeric_fields.iter().map(String::as_str).collect();
    let expected_gt_keys: HashSet<&str> = opts
        .expected_grand_total
        .map(|m| m.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let mut column_sums: BTreeMap<String, f64> =
        printed_gt.keys().map(|c| (c.clone(), 0.0)).collect();
    let mut seen_quotes: HashSet<(usize, String)> = HashSet::new();
    let mut quote_checked = 0usize;
    let mut quote_failed = 0usize;
    let mut grounded_checked = 0usize;
    let mut grounded_failed = 0usize;
    let mut unverified_scan_rows = 0usize;
    let mut seen_col_unit_mults: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    let default_page = page_num.unwrap_or(0);
    let mut eci_report = (opts.document_type == ECI_SEGMENT_REPORT).then(|| {
        let state = assigned_state.map(|v| eci_state_label(v).unwrap_or_default());
        eci::Report::index(&page_indices, state)
    });

    for (idx, row_val) in rows_slice.iter().enumerate() {
        let Some(row) = row_val.as_object() else {
            errors.push(format!("rows[{idx}] must be an object."));
            continue;
        };
        let r_page = if let Some(page_val) = row.get("page").filter(|v| !v.is_null()) {
            match parse_pos_page(Some(page_val)) {
                Some(p) => {
                    if let Some(mp) = effective_max_page {
                        if p > mp {
                            errors.push(format!(
                                "rows[{idx}].page={p} is outside valid page bounds."
                            ));
                        }
                    }
                    p
                }
                None => {
                    errors.push(format!(
                        "rows[{idx}].page must be a positive integer (>= 1), got {page_val}."
                    ));
                    default_page
                }
            }
        } else {
            default_page
        };

        let raw_label_present = row
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let mut label = row
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if !has_meaningful_text_for_field("label", &label) {
            label.clear();
            if !raw_label_present {
                for rf in &opts.required_fields {
                    if rf == "unit" {
                        continue;
                    }
                    if let Some(cand) = row.get(rf).and_then(Value::as_str).map(str::trim) {
                        if has_meaningful_text_for_field("label", cand) {
                            label = cand.to_string();
                            break;
                        }
                    }
                }
            }
        }
        if !has_meaningful_text_for_field("label", &label) {
            errors.push(format!("rows[{idx}] must include a non-empty 'label'."));
        }
        if !opts.required_fields.iter().any(|rf| rf == "entity_name") {
            if let Some(raw_ent) = row
                .get("entity_name")
                .and_then(Value::as_str)
                .map(str::trim)
            {
                if !raw_ent.is_empty() && !has_meaningful_text_for_field("entity_name", raw_ent) {
                    errors.push(format!(
                        "rows[{idx}] field 'entity_name' must include alphanumeric text."
                    ));
                }
            }
        }

        let is_explicit_null_omitted_numeric = |field: &str| -> bool {
            row.get(field) == Some(&Value::Null)
                && num_fields_set.contains(field)
                && field != "amount_printed"
                && field != "amount_inr"
                && !printed_gt.contains_key(field)
                && !expected_gt_keys.contains(field)
        };
        for rf in &opts.required_fields {
            if is_explicit_null_omitted_numeric(rf) {
                continue;
            }
            let text_only_rf = matches!(rf.as_str(), "label" | "entity_name" | "verbatim_quote");
            match row.get(rf) {
                None | Some(Value::Null) => {
                    errors.push(format!("rows[{idx}] missing required field '{rf}'."));
                }
                Some(Value::String(s)) => {
                    let trimmed = s.trim();
                    if !has_meaningful_text_for_field(rf, trimmed) {
                        errors.push(format!("rows[{idx}] missing required field '{rf}'."));
                    }
                }
                Some(Value::Number(n)) => {
                    if text_only_rf || !n.as_f64().is_some_and(f64::is_finite) {
                        errors.push(format!(
                            "rows[{idx}] required field '{rf}' must be a non-empty string."
                        ));
                    }
                }
                Some(Value::Bool(_)) | Some(Value::Array(_)) | Some(Value::Object(_)) => {
                    errors.push(format!(
                        "rows[{idx}] required field '{rf}' must be a non-empty string or finite number."
                    ));
                }
            }
        }

        // Explicitly require presence of every declared numeric_fields & printed_grand_total key (`VB-M68`).
        let mut required_numeric_cols: BTreeSet<&str> = BTreeSet::new();
        for nf in &opts.numeric_fields {
            required_numeric_cols.insert(nf.as_str());
        }
        for col in printed_gt.keys() {
            required_numeric_cols.insert(col.as_str());
        }
        for req_num_col in required_numeric_cols {
            if !row.contains_key(req_num_col) {
                errors.push(format!(
                    "rows[{idx}] missing required numeric column '{req_num_col}'."
                ));
            }
        }

        let quote = row
            .get("verbatim_quote")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let norm_q = norm_text(quote);
        if quote.is_empty()
            || norm_q.chars().count() < 6
            || !quote.chars().any(char::is_alphanumeric)
        {
            quote_failed += 1;
            errors.push(format!(
                "rows[{idx}] must include a non-empty 'verbatim_quote' (>= 6 chars) from the source document."
            ));
        } else if !seen_quotes.insert((r_page, norm_q.clone())) {
            quote_failed += 1;
            errors.push(format!(
                "rows[{idx}] duplicates verbatim_quote already used on page {r_page}."
            ));
        }

        // Parse numeric fields (always including amount_printed / amount_inr even when numeric_fields omitted or string!)
        let mut row_nums: BTreeMap<String, f64> = BTreeMap::new();
        for (k, v) in row {
            if META_NON_METRIC_KEYS.contains(&k.as_str()) {
                continue;
            }
            let mut record_num = |col_name: &str, num: f64| {
                row_nums.insert(col_name.to_string(), num);
                let entry = column_sums.entry(col_name.to_string()).or_insert(0.0);
                let next_sum = *entry + num;
                if !next_sum.is_finite() {
                    errors.push(format!(
                        "rows[{idx}]['{col_name}'] sum overflowed finite IEEE-754 bounds."
                    ));
                } else {
                    *entry = next_sum;
                }
            };
            if printed_gt.contains_key(k) || num_fields_set.contains(k.as_str()) {
                if v.is_null() && is_explicit_null_omitted_numeric(k) {
                    continue;
                }
                match to_float(v) {
                    None => errors.push(format!(
                        "rows[{idx}]['{k}'] must be a valid finite number (got {v})."
                    )),
                    Some(num) => record_num(k, num),
                }
            } else if (k == "amount_printed" || k == "amount_inr") && !v.is_null() {
                if let Some(s) = v.as_str() {
                    if s.trim().is_empty() {
                        continue;
                    }
                }
                match to_float(v) {
                    None => errors.push(format!(
                        "rows[{idx}]['{k}'] must be a valid finite number (got {v})."
                    )),
                    Some(num) => record_num(k, num),
                }
            } else if let Some(fval) = v.as_f64().filter(|f| !v.is_boolean() && f.is_finite()) {
                record_num(k, fval);
            } else if let Some(s) = v.as_str() {
                if s.bytes().any(|b| b.is_ascii_digit()) {
                    if let Some(fval) = to_float(v) {
                        record_num(k, fval);
                    }
                }
            }
        }
        if !num_fields_set.is_empty()
            && num_fields_set
                .iter()
                .all(|key| row.get(*key) == Some(&Value::Null))
        {
            errors.push(format!(
                "rows[{idx}] cannot set all numeric fields to null; at least one printed numeric field is required."
            ));
        }

        // Unit-exact INR normalization + quote-local & page-contextual scale grounding (`VB-H36`, `VB-C02`, `VB-L46`)
        let mut row_computed_inr_verified = false;
        let raw_unit_str = row
            .get("unit")
            .and_then(|v| match v {
                Value::String(s) => Some(s.trim().to_string()),
                Value::Null => None,
                other => Some(other.to_string().trim().to_string()),
            })
            .unwrap_or_default();
        if !raw_unit_str.is_empty() {
            match try_unit_to_inr_multiplier(&raw_unit_str) {
                None => {
                    if row_nums.contains_key("amount_printed")
                        || row_nums.contains_key("amount_inr")
                    {
                        errors.push(format!(
                            "rows[{idx}].unit ({raw_unit_str:?}) is not a recognized Indian currency unit (use printed unit such as crore, lakh, thousand, million, billion, rupees, Rs, or ₹)."
                        ));
                    }
                }
                Some(u_mult) => {
                    let mut unit_scale_grounded = true;
                    if has_text_layer {
                        let mult_bits = u_mult.to_bits();
                        if text_backed_pages.contains(&r_page) {
                            let quote_scales = extract_scale_multipliers_in_text(quote);
                            if !quote_scales.is_empty() {
                                if u_mult > 1.0 {
                                    unit_scale_grounded = quote_scales.contains(&mult_bits);
                                } else {
                                    unit_scale_grounded = has_unscaled_currency_figure(quote);
                                }
                                if !unit_scale_grounded {
                                    grounded_failed += 1;
                                    errors.push(format!(
                                        "rows[{idx}].unit ({raw_unit_str:?}) conflicts with the currency scale printed in verbatim_quote on page {r_page}."
                                    ));
                                }
                            } else if u_mult > 1.0 {
                                let p_scales = page_scale_mults.get(&r_page);
                                if let Some(ps) = p_scales.filter(|s| !s.is_empty()) {
                                    unit_scale_grounded = ps.contains(&mult_bits);
                                } else {
                                    let prev_ok = r_page
                                        .checked_sub(1)
                                        .and_then(|prev| page_header_scale_mults.get(&prev))
                                        .is_some_and(|s| s.contains(&mult_bits));
                                    let doc_ok = doc_header_scales.len() == 1
                                        && doc_header_scales.contains(&mult_bits);
                                    unit_scale_grounded = prev_ok || doc_ok;
                                }
                                if !unit_scale_grounded {
                                    grounded_failed += 1;
                                    errors.push(format!(
                                        "rows[{idx}].unit ({raw_unit_str:?}) scale is not grounded in page {r_page} text."
                                    ));
                                }
                            } else {
                                // `u_mult == 1.0` (`unit: "rupees"` / `"Rs."` / `"INR"`) with no
                                // explicit scale in `verbatim_quote` (`VB2-AWD-H19`): reject when
                                // the page/table header declares a scaled unit (e.g. `(In ₹ Crores)`)
                                // unless an unscaled currency figure actually appears on the page.
                                let page_has_scaled_header = page_header_scale_mults
                                    .get(&r_page)
                                    .is_some_and(|s| !s.is_empty());
                                let inherited_scaled_header =
                                    page_scale_mults.get(&r_page).is_none_or(|s| s.is_empty())
                                        && (r_page
                                            .checked_sub(1)
                                            .and_then(|prev| page_header_scale_mults.get(&prev))
                                            .is_some_and(|s| !s.is_empty())
                                            || doc_header_scales.len() == 1);
                                if page_has_scaled_header || inherited_scaled_header {
                                    let page_raw =
                                        page_texts.get(&r_page).map(String::as_str).unwrap_or("");
                                    if !has_unscaled_currency_figure(quote)
                                        && !has_unscaled_currency_figure(page_raw)
                                    {
                                        unit_scale_grounded = false;
                                        grounded_failed += 1;
                                        errors.push(format!(
                                            "rows[{idx}].unit ({raw_unit_str:?}) conflicts with scaled table header on page {r_page}."
                                        ));
                                    }
                                }
                            }
                        } else if u_mult > 1.0
                            && !doc_header_scales.is_empty()
                            && !doc_header_scales.contains(&mult_bits)
                        {
                            unit_scale_grounded = false;
                            grounded_failed += 1;
                            errors.push(format!(
                                "rows[{idx}].unit ({raw_unit_str:?}) scale conflicts with document header scale(s) on unverified page {r_page}."
                            ));
                        }
                    }

                    for col_k in row_nums.keys() {
                        if col_k != "amount_inr" {
                            seen_col_unit_mults
                                .entry(col_k.clone())
                                .or_default()
                                .insert(u_mult.to_bits());
                        }
                    }

                    if let Some(&amt_printed) = row_nums.get("amount_printed") {
                        let raw_expected_inr = amt_printed * u_mult;
                        if !raw_expected_inr.is_finite() {
                            errors.push(format!(
                                "rows[{idx}].amount_printed * unit({raw_unit_str:?}) overflowed finite INR bounds."
                            ));
                        } else {
                            let expected_inr = round2(raw_expected_inr);
                            if let Some(&amt_inr) = row_nums.get("amount_inr") {
                                if !within_tol(
                                    amt_inr,
                                    expected_inr,
                                    opts.abs_tolerance.max(1.0),
                                    1e-4,
                                ) {
                                    errors.push(format!(
                                        "rows[{idx}].amount_inr={amt_inr} does not match amount_printed={amt_printed} * unit({raw_unit_str:?}) = {expected_inr}."
                                    ));
                                } else if unit_scale_grounded {
                                    row_computed_inr_verified = true;
                                }
                            } else {
                                let entry = column_sums.entry("amount_inr".into()).or_insert(0.0);
                                let next_sum = *entry + expected_inr;
                                if !next_sum.is_finite() {
                                    errors.push(format!(
                                        "rows[{idx}].amount_inr sum overflowed finite IEEE-754 bounds."
                                    ));
                                } else {
                                    *entry = next_sum;
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // Sentinel 0u64 prevents mixing unitless and unit-bearing rows in column_sums (`VB-L46`).
            for col_k in row_nums.keys() {
                if col_k != "amount_inr" {
                    seen_col_unit_mults
                        .entry(col_k.clone())
                        .or_default()
                        .insert(0u64);
                }
            }
        }

        // Horizontal triples
        if !row_nums.is_empty() {
            let (hc, hf, herrs) = check_horizontal_triples_f64(
                &row_nums,
                &format!("rows[{idx}]"),
                opts.abs_tolerance,
                opts.rel_tolerance,
            );
            horizontal_checked += hc;
            if hf > 0 || !herrs.is_empty() {
                horizontal_failed = true;
                errors.extend(herrs);
            }
        }

        // Ground verbatim quote, figures, and string fields against text layer
        if !quote.is_empty() && norm_q.chars().count() >= 6 {
            if !has_text_layer
                || sparse_pages.contains(&r_page)
                || !text_backed_pages.contains(&r_page)
            {
                unverified_scan_rows += 1;
            } else {
                quote_checked += 1;
                let page_norm = norm_page_texts
                    .get(&r_page)
                    .map(String::as_str)
                    .unwrap_or("");
                if !norm_quote_matches_text(&norm_q, page_norm) {
                    quote_failed += 1;
                    errors.push(format!(
                        "rows[{idx}] verbatim_quote was not found on page {r_page}."
                    ));
                } else {
                    let has_grand_total_table = !printed_gt.is_empty()
                        || opts.expected_grand_total.is_some_and(|m| !m.is_empty());
                    let max_win_len = if has_grand_total_table {
                        4usize
                    } else {
                        12usize
                    };
                    let empty_lines: [(String, String); 0] = [];
                    let (cand_lines, matching_indices, best_span) =
                        if let Some(pidx) = page_indices.get(&r_page) {
                            let (singles, span) = pidx.locate_quote_lines(&norm_q, max_win_len);
                            (pidx.lines.as_slice(), singles, span)
                        } else {
                            (empty_lines.as_slice(), Vec::new(), None)
                        };
                    let matching_lines: Vec<&str> = matching_indices
                        .iter()
                        .map(|&li| cand_lines[li].0.as_str())
                        .collect();

                    let mut span_lines: Vec<&str> = Vec::new();
                    let mut spans_multiple_data_rows = false;
                    if matching_lines.is_empty() {
                        if let Some((s_first, s_last)) = best_span {
                            span_lines = cand_lines[s_first..=s_last]
                                .iter()
                                .map(|(rln, _)| rln.as_str())
                                .collect();
                        }
                        if !span_lines.is_empty() {
                            let mut data_row_count = 0usize;
                            let mut serial_row_count = 0usize;
                            let mut labeled_numeric_count = 0usize;
                            let mut has_tabular_delim = false;
                            for (s_idx, &raw_ln) in span_lines.iter().enumerate() {
                                let prev = (s_idx > 0).then(|| span_lines[s_idx - 1]);
                                let next = span_lines.get(s_idx + 1).copied();
                                let trimmed = raw_ln.trim();
                                if trimmed.contains('|')
                                    || trimmed.contains('\t')
                                    || trimmed.contains("   ")
                                {
                                    has_tabular_delim = true;
                                }
                                let (rest, has_serial) = strip_leading_row_serial(trimmed);
                                if has_serial && has_at_least_three_alpha(raw_ln) {
                                    serial_row_count += 1;
                                }
                                if has_at_least_three_alpha(raw_ln)
                                    && !extract_numeric_tokens(rest).is_empty()
                                {
                                    labeled_numeric_count += 1;
                                }
                                if line_looks_like_data_row_in_span(raw_ln, prev, next) {
                                    data_row_count += 1;
                                }
                            }
                            if span_lines.len() <= 4 {
                                if data_row_count >= 2
                                    || serial_row_count >= 2
                                    || (has_grand_total_table && labeled_numeric_count >= 2)
                                {
                                    spans_multiple_data_rows = true;
                                }
                            } else {
                                // Spans > 4 lines are permitted ONLY for pure non-tabular prose
                                // (e.g. single-entity parliamentary answers like AU258), never for
                                // tables or multi-row blocks.
                                if has_grand_total_table
                                    || has_tabular_delim
                                    || data_row_count > 0
                                    || serial_row_count >= 2
                                {
                                    spans_multiple_data_rows = true;
                                }
                            }
                        }
                    }

                    if spans_multiple_data_rows {
                        grounded_failed += 1;
                        errors.push(format!(
                            "rows[{idx}] verbatim_quote spans multiple distinct data rows on page {r_page} (cross-line figure mixing is not allowed)."
                        ));
                    } else if matching_lines.is_empty()
                        && span_lines.is_empty()
                        && !cand_lines.is_empty()
                    {
                        grounded_failed += 1;
                        errors.push(format!(
                            "rows[{idx}] verbatim_quote spans more than {max_win_len} lines on page {r_page} (cross-line figure mixing is not allowed)."
                        ));
                    } else {
                        let empty_toks: Vec<f64> = Vec::new();
                        let page_nums = page_num_tokens.get(&r_page).unwrap_or(&empty_toks);
                        let page_non_pct = page_non_pct_tokens.get(&r_page).unwrap_or(&empty_toks);
                        let quote_nums = extract_numeric_tokens_with_words(quote);
                        let quote_non_pct = extract_non_percent_numeric_tokens_with_words(quote);
                        let nonzero_vals: Vec<(&str, f64)> = row_nums
                            .iter()
                            .filter(|(c, v)| {
                                v.abs() > 1e-6
                                    && !(c.as_str() == "amount_inr" && row_computed_inr_verified)
                            })
                            .map(|(c, &v)| (c.as_str(), v))
                            .collect();
                        if !nonzero_vals.is_empty() {
                            grounded_checked += 1;
                            let missing_on_page: Vec<String> = nonzero_vals
                                .iter()
                                .filter(|(c, v)| {
                                    let pool = if is_percent_or_ratio_col(c) {
                                        page_nums
                                    } else {
                                        page_non_pct
                                    };
                                    !num_present_in_set(*v, pool, 0.005)
                                })
                                .map(|(c, v)| format!("{c}={v}"))
                                .collect();
                            let missing_in_quote: Vec<String> = nonzero_vals
                                .iter()
                                .filter(|(c, v)| {
                                    let pool = if is_percent_or_ratio_col(c) {
                                        &quote_nums
                                    } else {
                                        &quote_non_pct
                                    };
                                    !num_present_in_set(*v, pool, 0.005)
                                })
                                .map(|(c, v)| format!("{c}={v}"))
                                .collect();
                            if !missing_on_page.is_empty() {
                                grounded_failed += 1;
                                errors.push(format!(
                                    "rows[{idx}] figure(s) not printed on page {r_page}: {}.",
                                    missing_on_page
                                        .iter()
                                        .take(3)
                                        .cloned()
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                ));
                            } else if !missing_in_quote.is_empty() {
                                grounded_failed += 1;
                                errors.push(format!(
                                    "rows[{idx}] figure(s) not present in verbatim_quote: {}.",
                                    missing_in_quote
                                        .iter()
                                        .take(3)
                                        .cloned()
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                ));
                            }
                        }

                        // Ground label and string required_fields against quote/page text (`VB-H43`, `VB-M67`, `VER-02`, `VER-03`)
                        let mut str_fields_to_check: Vec<(&str, &str)> =
                            vec![("label", label.as_str())];
                        for rf in &opts.required_fields {
                            if rf == "label"
                                || row_nums.contains_key(rf)
                                || num_fields_set.contains(rf.as_str())
                            {
                                continue;
                            }
                            if let Some(rv) = row.get(rf).and_then(Value::as_str).map(str::trim) {
                                if !rv.is_empty() {
                                    str_fields_to_check.push((rf.as_str(), rv));
                                }
                            }
                        }
                        let mut row_str_unquoted = false;
                        if let Some(report) = &mut eci_report {
                            if let Err(field) = report.check_row(r_page, &norm_q, row) {
                                grounded_failed += 1;
                                errors.push(format!(
                                    "rows[{idx}] {field} must match its printed election row on page {r_page}."
                                ));
                            }
                        }
                        for (fname, fval) in str_fields_to_check {
                            if eci_report.is_some()
                                && matches!(fname, "state" | "parliamentary_constituency" | "label")
                            {
                                continue;
                            }
                            let nf = norm_text(fval);
                            if !has_meaningful_text_for_field(fname, fval) {
                                grounded_failed += 1;
                                let preview: String = fval.chars().take(60).collect();
                                errors.push(format!(
                                    "rows[{idx}].{fname} ('{preview}') contains no groundable text on page {r_page}."
                                ));
                                continue;
                            }
                            if norm_quote_matches_text(&nf, &norm_q) {
                                continue;
                            }
                            // Recognized currency units are already grounded by the unit-scale checker above.
                            if fname == "unit" && try_unit_to_inr_multiplier(fval).is_some() {
                                continue;
                            }
                            let words: Vec<&str> = nf
                                .split_whitespace()
                                .filter(|w| w.chars().count() >= 3)
                                .collect();
                            if words.is_empty() {
                                // Short 1-2 char labels/entities (e.g. "UP", "MP", "TN", "ED", "MP HC"):
                                // require boundary-aware grounding (`VB-H43`).
                                if !norm_quote_matches_text(&nf, page_norm) {
                                    grounded_failed += 1;
                                    let preview: String = fval.chars().take(60).collect();
                                    errors.push(format!(
                                        "rows[{idx}].{fname} ('{preview}') is not grounded in page {r_page} text."
                                    ));
                                } else if fname != "unit" && fname != "label" {
                                    if opts.required_fields.iter().any(|rf| rf == fname) {
                                        grounded_failed += 1;
                                        let preview: String = fval.chars().take(60).collect();
                                        errors.push(format!(
                                            "rows[{idx}].{fname} ('{preview}') is not grounded in verbatim_quote on page {r_page}."
                                        ));
                                    } else {
                                        row_str_unquoted = true;
                                    }
                                }
                                continue;
                            }
                            let distinctive: Vec<&str> = words
                                .iter()
                                .copied()
                                .filter(|w| !ENTITY_GROUNDING_STOPWORDS.contains(w))
                                .collect();
                            let has_distinctive = !distinctive.is_empty();
                            let eval_words: &[&str] = if has_distinctive {
                                &distinctive
                            } else {
                                &words
                            };
                            let q_hits = eval_words
                                .iter()
                                .filter(|&&w| norm_quote_matches_text(w, &norm_q))
                                .count();
                            let p_hits = eval_words
                                .iter()
                                .filter(|&&w| norm_quote_matches_text(w, page_norm))
                                .count();
                            let in_quote_ratio = (q_hits as f64) / (eval_words.len() as f64);
                            let in_page_ratio = (p_hits as f64) / (eval_words.len() as f64);
                            let min_page_ratio = if fname == "entity_name" && has_distinctive {
                                0.8
                            } else {
                                0.5
                            };
                            if in_page_ratio < min_page_ratio {
                                grounded_failed += 1;
                                let preview: String = fval.chars().take(60).collect();
                                errors.push(format!(
                                    "rows[{idx}].{fname} ('{preview}') is not grounded in page {r_page} text."
                                ));
                            } else if in_quote_ratio < 0.6 && fname != "unit" && fname != "label" {
                                // Allow compound entity_name values (e.g. "CMRL Phase II Corridor 4
                                // Porur to Powerhouse") when the full name is grounded on the page
                                // (>= 80%) AND at least one distinctive non-stopword token (or >= 2
                                // distinctive tokens) matches inside verbatim_quote. Completely unquoted
                                // entity_name values (q_hits == 0, e.g. ec03) still fail closed.
                                let compound_entity_ok = fname == "entity_name"
                                    && in_page_ratio >= 0.8
                                    && ((has_distinctive && q_hits >= 2)
                                        || eval_words.iter().any(|&w| {
                                            w.chars().count() >= 4
                                                && !ENTITY_GROUNDING_STOPWORDS.contains(&w)
                                                && norm_quote_matches_text(w, &norm_q)
                                        })
                                        || is_standalone_profile_page_title(
                                            cand_lines, &nf, &words, &norm_q,
                                        ));
                                if !compound_entity_ok {
                                    if opts.required_fields.iter().any(|rf| rf == fname) {
                                        grounded_failed += 1;
                                        let preview: String = fval.chars().take(60).collect();
                                        errors.push(format!(
                                            "rows[{idx}].{fname} ('{preview}') is not grounded in verbatim_quote on page {r_page}."
                                        ));
                                    } else {
                                        row_str_unquoted = true;
                                    }
                                }
                            }
                        }
                        if row_str_unquoted {
                            unverified_scan_rows += 1;
                        }
                    }
                }
            }
        }
    }

    if let Some(report) = &eci_report {
        if let Err(message) = report.check_complete() {
            checks.insert("schema_fields".into(), Value::String("fail".into()));
            errors.push(message);
        }
    }
    if checks.get("schema_fields").and_then(Value::as_str) != Some("fail") {
        let schema_bad = errors.iter().any(|e| {
            e.contains("missing required field")
                || e.contains("required field '")
                || e.contains("field 'entity_name' must include alphanumeric text")
                || e.contains("missing required numeric column")
                || e.contains("must include a non-empty 'label'")
        });
        checks.insert(
            "schema_fields".into(),
            Value::String(if schema_bad { "fail" } else { "pass" }.into()),
        );
    }

    // Never sum mixed-unit raw columns (amount_inr is already unit-normalized)
    let mut mixed_unit_cols: BTreeSet<String> = BTreeSet::new();
    for (col_k, mults) in &seen_col_unit_mults {
        if mults.len() > 1 {
            column_sums.remove(col_k);
            mixed_unit_cols.insert(col_k.clone());
        }
    }

    for v in column_sums.values_mut() {
        *v = round4(*v);
    }

    if !printed_gt.is_empty()
        || opts.expected_grand_total.is_some_and(|m| !m.is_empty())
        || invalid_gt_entry
    {
        let mut target_gt = printed_gt.clone();
        if let Some(exp_gt) = opts.expected_grand_total {
            for (col, raw_v) in exp_gt {
                if let Some(fv) = to_float(raw_v) {
                    target_gt.insert(col.clone(), fv);
                }
            }
        }
        let mut gt_mismatches = Vec::new();
        for (col, expected_tot) in &target_gt {
            if mixed_unit_cols.contains(col) {
                gt_mismatches.push(format!(
                    "{col}: cannot verify printed_grand_total={expected_tot:.2} across mixed-unit rows"
                ));
                continue;
            }
            let obs_tot = *column_sums.get(col).unwrap_or(&0.0);
            if !within_tol(
                obs_tot,
                *expected_tot,
                opts.abs_tolerance,
                opts.rel_tolerance,
            ) {
                gt_mismatches.push(format!(
                    "{col}: sum={obs_tot:.2} != printed_grand_total={expected_tot:.2}"
                ));
            }
        }
        if !gt_mismatches.is_empty() {
            checks.insert("vertical_grand_total".into(), Value::String("fail".into()));
            errors.push(format!(
                "Grand Total check failed: {}",
                gt_mismatches.join("; ")
            ));
        } else if invalid_gt_entry {
            checks.insert("vertical_grand_total".into(), Value::String("fail".into()));
        } else {
            checks.insert("vertical_grand_total".into(), Value::String("pass".into()));
        }
    }

    if horizontal_checked > 0 {
        checks.insert(
            "horizontal_row_totals".into(),
            Value::String(if horizontal_failed { "fail" } else { "pass" }.into()),
        );
    }

    if opts.require_text_verification && unverified_scan_rows > 0 {
        errors.push(format!(
            "Server-side text verification is required, but {unverified_scan_rows} row(s) lack text-layer grounding."
        ));
    }

    if quote_failed > 0 || (opts.require_text_verification && unverified_scan_rows > 0) {
        checks.insert("verbatim_quotes".into(), Value::String("fail".into()));
    } else if unverified_scan_rows > 0 {
        checks.insert("verbatim_quotes".into(), Value::String("unrecorded".into()));
        warnings.push(format!(
            "{unverified_scan_rows} row(s) lack server-pinned text verification; routing to independent 2nd AI model."
        ));
    } else if quote_checked > 0 {
        checks.insert("verbatim_quotes".into(), Value::String("pass".into()));
    }

    if grounded_failed > 0 || (opts.require_text_verification && unverified_scan_rows > 0) {
        checks.insert("row_figures_grounded".into(), Value::String("fail".into()));
    } else if unverified_scan_rows > 0 {
        checks.insert(
            "row_figures_grounded".into(),
            Value::String("unrecorded".into()),
        );
    } else if grounded_checked > 0 || has_text_layer {
        checks.insert("row_figures_grounded".into(), Value::String("pass".into()));
    }

    let golden_accuracy = evaluate_golden_calibration(
        rows_slice,
        opts.golden_expected,
        opts.min_golden_accuracy,
        opts.min_golden_accuracy_invalid,
        opts.abs_tolerance,
        opts.rel_tolerance,
        &mut checks,
        &mut errors,
    );

    if !errors.is_empty() {
        return build_outcome(
            false,
            "rejected",
            checks,
            &column_sums,
            &printed_gt,
            errors,
            warnings,
            golden_accuracy,
            clean_sub,
        );
    }

    if has_text_layer && unverified_scan_rows == 0 && !force_second_model {
        build_outcome(
            true,
            "deterministic_verified",
            checks,
            &column_sums,
            &printed_gt,
            Vec::new(),
            warnings,
            golden_accuracy,
            clean_sub,
        )
    } else {
        build_outcome(
            true,
            "requires_second_model",
            checks,
            &column_sums,
            &printed_gt,
            Vec::new(),
            warnings,
            golden_accuracy,
            clean_sub,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn selected_pages_apply_to_every_citation_with_or_without_source_text() {
        let ctx = json!({"document_type":"public_record","page_count":5,
            "table_pages":[1,5],"target_pages":[2,4],"required_fields":["label"],"numeric_fields":["count"]});
        let text = "South district registered 14 cases";
        let pages = BTreeMap::from([
            (2, text.to_owned()),
            (3, text.to_owned()),
            (4, text.to_owned()),
        ]);
        let good = json!({"document_sha256":SHA_A,"page":2,"pages":[2,4],
            "rows":[{"page":4,"label":"South district","count":14,"verbatim_quote":text}]});
        for source in [&pages, &BTreeMap::new()] {
            let result = verify_document_extraction(&good, source, &ctx);
            assert!(result.accepted, "{:?}", result.errors);
            for location in ["/page", "/pages/1", "/rows/0/page"] {
                let mut wrong = good.clone();
                *wrong.pointer_mut(location).unwrap() = json!(3);
                let result = verify_document_extraction(&wrong, source, &ctx);
                assert!(!result.accepted, "{location}");
                assert!(
                    result.errors.iter().any(|e| e.contains("assigned pages")),
                    "{:?}",
                    result.errors
                );
            }
            let mut negative = json!({"document_sha256":SHA_A,"page":2,"pages_checked":2,"rows":[],
                "no_qualifying_records":true,"no_qualifying_reason":"Only district totals appear in this table.",
                "evidence_page":2,"evidence_quote":text});
            assert!(verify_document_extraction(&negative, source, &ctx).accepted);
            for n in [1, 3] {
                negative["pages_checked"] = json!(n);
                assert!(!verify_document_extraction(&negative, source, &ctx).accepted);
            }
            negative["pages_checked"] = json!(2);
            negative["evidence_page"] = json!(3);
            assert!(!verify_document_extraction(&negative, source, &ctx).accepted);
        }
        // More supplied text must never extend a declared document boundary.
        let shorter = json!({"document_type":"public_record","page_count":3});
        assert!(!verify_document_extraction(&good, &pages, &shorter).accepted);
        let nested = json!({"reading":{"document_type":"public_record","table_pages":[2,3]}});
        assert!(!verify_document_extraction(&good, &pages, &nested).accepted);
        let invalid = json!({"document_type":"public_record","target_pages":[2,null,4]});
        assert!(!verify_document_extraction(&good, &pages, &invalid).accepted);
    }

    #[test]
    fn selected_budget_tables_require_in_range_rows_and_anchors() {
        let text = "Budget 2024-25 Total\n1. Road Works 100.00\nGrand Total 100.00";
        let pages = BTreeMap::from([(1, text.to_string()), (2, text.to_string())]);
        let ctx = json!({"document_type":"union_budget_sbe","table_pages":[2,2],"expected_grand_total":{"be":100}});
        let mut sub = json!({"document_sha256":SHA_A,"page":2,"column_headers":["Budget 2024-25"],
            "printed_grand_total":{"be":100},"rows":[{"page":2,"label":"Road Works","be":100,"verbatim_quote":"1. Road Works 100.00"}]});
        for verify in [verify_document_extraction, verify_budget_extraction] {
            let ok = verify(&sub, &pages, &ctx);
            assert!(ok.accepted, "{:?}", ok.errors);
            sub["rows"][0]["page"] = json!(1);
            assert!(!verify(&sub, &pages, &ctx).accepted);
            sub["rows"][0]["page"] = json!(2);
            let only_outside = BTreeMap::from([
                (1, text.to_string()),
                (2, "1. Road Works 100.00".to_string()),
            ]);
            assert!(!verify(&sub, &only_outside, &ctx).accepted);
        }
    }

    #[test]
    fn reading_shape_rejects_conflicting_empty_and_invalid_page_claims() {
        let ctx = json!({"document_type":"public_record","expected_sha256":SHA_A});
        let good = json!({"document_sha256":SHA_A, "no_qualifying_records":true,
            "rows":[], "pages_checked":1,"page":1,"evidence_page":1,
            "evidence_quote":"Roster of workshop attendees",
            "no_qualifying_reason":"The document lists a training schedule only."});
        assert!(verify_document_extraction(&good, &BTreeMap::new(), &ctx).accepted);
        for (field, bad) in [
            ("records", json!([{"label":"District A"}])),
            ("rows", json!("empty")),
            ("page", json!(0)),
            ("evidence_page", json!("1")),
        ] {
            let mut sub = good.clone();
            sub[field] = bad;
            assert!(
                !verify_document_extraction(&sub, &BTreeMap::new(), &ctx).accepted,
                "{sub}"
            );
        }
    }

    #[test]
    fn reading_shape_requires_an_actual_declared_number() {
        let ctx = json!({"document_type":"public_record", "numeric_fields":["count","vacancies"]});
        let mut sub = json!({"document_sha256":SHA_A,"page":1,"rows":[{
            "label":"District A", "count":null, "vacancies":null, "extra":123,
            "verbatim_quote":"District A totals table"
        }]});
        assert!(!verify_document_extraction(&sub, &BTreeMap::new(), &ctx).accepted);
        sub["rows"][0]["count"] = json!(0);
        assert!(verify_document_extraction(&sub, &BTreeMap::new(), &ctx).accepted);
    }

    #[test]
    fn unit_cells_reject_rates_and_conflicting_currencies() {
        for unit in [
            "USD in millions",
            "INR per day",
            "crore / lakh",
            "Rs. 50,000",
            "Rs. million billion",
            "hundred million",
            "INR hundred",
            "Rs. 0.000",
        ] {
            assert_eq!(try_amount_unit_cell(unit), None, "{unit}");
        }
        for (unit, scale) in [
            ("Rs. (in 000)", 1e3),
            ("Rupees", 1.),
            ("₹ लाख", 1e5),
            ("Rs in lakh crore", 1e12),
            ("hundred lakh", 1e7),
            ("INR bn", 1e9),
        ] {
            assert_eq!(try_amount_unit_cell(unit), Some(scale), "{unit}");
        }
    }

    #[test]
    fn unit_multipliers_cover_all_indian_scales_and_compound_headers() {
        assert_eq!(unit_to_inr_multiplier("rupees"), 1.0);
        assert_eq!(unit_to_inr_multiplier("₹"), 1.0);
        assert_eq!(unit_to_inr_multiplier("thousand"), 1e3);
        assert_eq!(unit_to_inr_multiplier("Rs. in Lacs"), 1e5);
        assert_eq!(unit_to_inr_multiplier("INR million"), 1e6);
        assert_eq!(unit_to_inr_multiplier("₹ in Crs"), 1e7);
        assert_eq!(unit_to_inr_multiplier("billion"), 1e9);
        assert_eq!(try_unit_to_inr_multiplier("widgets"), None);
    }

    #[test]
    fn accounting_credit_and_central_railway_never_ground_crore() {
        for ledger_page in [
            "Municipal Cash Book Account\nDr. 50,000 | Cr. 50,000 | Ward Repair Work\n",
            "Central Railway (CR) Station Maintenance Register\nPlatform Repair Work | Amount: 50,000\n",
            "Closing Account Statement\nWard Repair Work | Balance: 50,000 Cr.\n",
        ] {
            let scales = extract_scale_multipliers_in_text(ledger_page);
            assert!(
                !scales.contains(&10_000_000.0_f64.to_bits()),
                "Accounting Cr./CR falsely grounded crore on: {ledger_page}"
            );
            let mut pages = BTreeMap::new();
            pages.insert(1, ledger_page.to_string());
            let second_line = ledger_page.lines().nth(1).unwrap_or("");
            let sub = json!({
                "document_sha256": SHA_A,
                "page": 1,
                "rows": [{
                    "page": 1,
                    "label": "Repair Work",
                    "amount_printed": 50000.0,
                    "amount_inr": 500_000_000_000.0,
                    "unit": "crore",
                    "verbatim_quote": second_line
                }]
            });
            let ctx = json!({"document_type": "public_record", "expected_sha256": SHA_A});
            let res = verify_document_extraction(&sub, &pages, &ctx);
            assert!(!res.accepted, "must reject ungrounded crore on {ledger_page}");
            assert!(res.errors.iter().any(|e| e.contains("scale is not grounded")));
        }

        // Genuine crore / million / billion contexts ground cleanly
        assert!(extract_scale_multipliers_in_text("Statement (Rs. in Cr.)")
            .contains(&10_000_000.0_f64.to_bits()));
        assert!(
            extract_scale_multipliers_in_text("Expenditure Rs. 12.50 Cr.")
                .contains(&10_000_000.0_f64.to_bits())
        );
        assert!(
            extract_scale_multipliers_in_text("Potka PHC | Sanctioned: 12.50 Cr")
                .contains(&10_000_000.0_f64.to_bits())
        );
        assert!(
            extract_scale_multipliers_in_text("Statement (Rs. in Millions)")
                .contains(&1_000_000.0_f64.to_bits())
        );
        assert!(extract_scale_multipliers_in_text("Summary (INR billion)")
            .contains(&1_000_000_000.0_f64.to_bits()));
    }

    #[test]
    fn golden_calibration_missing_row_does_not_match_false_or_blank() {
        let mut checks = Map::new();
        let mut errors = Vec::new();
        let rows = vec![json!({"label": "Row 1", "flag": true, "notes": ""})];
        let golden = json!({
            "rows": [
                {"label": "Row 1", "flag": true, "notes": ""},
                {"label": "Row 2", "flag": false, "notes": ""}
            ]
        });
        let acc = evaluate_golden_calibration(
            &rows,
            Some(&golden),
            Some(0.9),
            false,
            DEFAULT_ABS_TOLERANCE,
            DEFAULT_REL_TOLERANCE,
            &mut checks,
            &mut errors,
        );
        assert_eq!(acc, Some(0.5));
        assert_eq!(
            checks.get("golden_calibration").and_then(Value::as_str),
            Some("fail")
        );
    }

    #[test]
    fn tight_amount_inr_tolerance_and_string_amount_verification() {
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Table 1 (Rs. in crores): Scheme Alpha allocated 50.00 crore in FY2024-25".into(),
        );
        let bad_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": "50.00",
                "amount_inr": "502000000",
                "unit": "crore",
                "verbatim_quote": "Scheme Alpha allocated 50.00 crore in FY2024-25"
            }]
        });
        let ctx = json!({"document_type": "audit_report", "expected_sha256": SHA_A});
        let res = verify_document_extraction(&bad_sub, &pages, &ctx);
        assert!(
            !res.accepted,
            "0.4% error exceeds tight 1e-4 amount_inr tolerance"
        );
        assert!(res
            .errors
            .iter()
            .any(|e| e.contains("does not match amount_printed")));
    }

    #[test]
    fn sbe_rejects_cross_line_mixing_punctuation_headers_nul_required_fields_and_scan_duplicates() {
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Budget 2024-25 Total\n1. Road Works 100.00\n2. Bridge Works 200.00\nGrand Total 300.00\n"
                .into(),
        );
        // Cross-line mixing
        let mix_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget 2024-25"],
            "printed_grand_total": {"be": 300.0},
            "rows": [{
                "page": 1,
                "label": "Road Works",
                "be": 300.0,
                "verbatim_quote": "1. Road Works 100.00 2. Bridge Works 200.00"
            }]
        });
        let res_mix =
            verify_budget_extraction(&mix_sub, &pages, &json!({"expected_sha256": SHA_A}));
        assert!(!res_mix.accepted);
        assert!(res_mix
            .errors
            .iter()
            .any(|e| e.contains("cross-line figure mixing")));

        // Punctuation-only column headers
        let punct_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["---", "..."],
            "printed_grand_total": {"be": 100.0},
            "rows": [{
                "page": 1,
                "label": "Road Works",
                "be": 100.0,
                "verbatim_quote": "1. Road Works 100.00"
            }]
        });
        let res_p =
            verify_budget_extraction(&punct_sub, &pages, &json!({"expected_sha256": SHA_A}));
        assert!(!res_p.accepted);
        assert!(res_p.errors.iter().any(|e| e.contains("punctuation-only")));

        // Scan page duplicate quotes rejected even with empty page_texts
        let dup_scan = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget 2024-25"],
            "printed_grand_total": {"be": 200.0},
            "rows": [
                {"page": 1, "label": "Road Works", "be": 100.0, "verbatim_quote": "1. Road Works 100.00"},
                {"page": 1, "label": "Bridge Works", "be": 100.0, "verbatim_quote": "1. Road Works 100.00"}
            ]
        });
        let res_dup = verify_budget_extraction(
            &dup_scan,
            &BTreeMap::new(),
            &json!({"expected_sha256": SHA_A}),
        );
        assert!(!res_dup.accepted);
        assert!(res_dup
            .errors
            .iter()
            .any(|e| e.contains("duplicates verbatim_quote")));

        // NUL-only required field on SBE rejected via verify_document_extraction + comma-formatted expected_grand_total
        let nul_sbe = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget 2024-25"],
            "printed_grand_total": {"be": "300.00"},
            "rows": [
                {"page": 1, "label": "Road Works", "be": 100.0, "scheme_code": "\u{0000}\u{0000}", "verbatim_quote": "1. Road Works 100.00"},
                {"page": 1, "label": "Bridge Works", "be": 200.0, "scheme_code": "S2", "verbatim_quote": "2. Bridge Works 200.00"}
            ]
        });
        let ctx_sbe = json!({
            "document_type": "union_budget_sbe",
            "expected_sha256": SHA_A,
            "expected_grand_total": {"be": "300.00"},
            "required_fields": ["scheme_code"]
        });
        let res_nul = verify_document_extraction(&nul_sbe, &pages, &ctx_sbe);
        assert!(!res_nul.accepted);
        assert!(res_nul
            .errors
            .iter()
            .any(|e| e.contains("missing required field 'scheme_code'")));
    }

    #[test]
    fn reading_digest_rejects_matching_malformed_pins() {
        let pages = BTreeMap::from([(
            1,
            "Budget 2024-25 Total\n1. Road Works 100.00\nGrand Total 100.00\n".to_owned(),
        )]);
        for kind in ["union_budget_sbe", "public_record"] {
            for pin in ["short".to_string(), "z".repeat(64)] {
                let report = json!({
                    "document_sha256":pin, "page":1,
                    "column_headers":["Budget 2024-25"],"printed_grand_total":{"be":100.0},
                    "rows":[{"page":1,"label":"Road Works","be":100.0,
                        "verbatim_quote":"1. Road Works 100.00"}]
                });
                let ctx = json!({"document_type":kind,"expected_sha256":pin});
                let result = verify_document_extraction(&report, &pages, &ctx);
                assert_eq!(result.checks["document_digest"], "fail", "{kind}");
                assert!(!result.accepted);
            }
        }
    }

    #[test]
    fn f101_unwraps_extraction_wrapper_in_document_and_budget_verifiers() {
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Budget 2024-25 Total\n1. Road Works 100.00\nGrand Total 100.00\n".into(),
        );
        let wrapped_sbe = json!({
            "outcome": "reading_extraction",
            "whisper": "Read page 1 cleanly",
            "extraction": {
                "document_sha256": SHA_A,
                "page": 1,
                "column_headers": ["Budget 2024-25"],
                "printed_grand_total": {"be": 100.0},
                "rows": [{
                    "page": 1,
                    "label": "Road Works",
                    "be": 100.0,
                    "verbatim_quote": "1. Road Works 100.00"
                }]
            }
        });
        let sbe_ctx = json!({
            "document_type": "union_budget_sbe",
            "expected_sha256": SHA_A,
            "expected_grand_total": {"be": 100.0}
        });
        let res_sbe = verify_budget_extraction(&wrapped_sbe, &pages, &sbe_ctx);
        assert!(
            res_sbe.accepted,
            "wrapped SBE must pass: {:?}",
            res_sbe.errors
        );
        let res_doc_sbe = verify_document_extraction(&wrapped_sbe, &pages, &sbe_ctx);
        assert!(
            res_doc_sbe.accepted,
            "verify_document_extraction SBE wrapper must pass: {:?}",
            res_doc_sbe.errors
        );

        let mut gen_pages = BTreeMap::new();
        gen_pages.insert(1, "Scheme Alpha allocated 50.00 crore in FY2024-25.".into());
        let wrapped_gen = json!({
            "outcome": "reading_extraction",
            "extraction": {
                "document_sha256": SHA_A,
                "page": 1,
                "rows": [{
                    "page": 1,
                    "label": "Scheme Alpha",
                    "amount_printed": "50.00",
                    "amount_inr": 500_000_000.0,
                    "unit": "crore",
                    "verbatim_quote": "Scheme Alpha allocated 50.00 crore in FY2024-25."
                }]
            }
        });
        let gen_ctx = json!({"document_type": "audit_report", "expected_sha256": SHA_A});
        let res_gen = verify_document_extraction(&wrapped_gen, &gen_pages, &gen_ctx);
        assert!(
            res_gen.accepted,
            "wrapped generalized extraction must pass: {:?}",
            res_gen.errors
        );
    }

    #[test]
    fn ec03_require_text_verification_and_required_fields_quote_grounding() {
        // Mixed-scan PDF: page 1 has text layer, page 2 is sparse/image-only
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Budget 2024-25 Total\n1. Road Works 100.00\nGrand Total 100.00\n".into(),
        );
        pages.insert(2, "   ".into());

        let sbe_sub = json!({
            "document_sha256": SHA_A,
            "page": 2,
            "printed_grand_total": {"be": 100.0},
            "rows": [{
                "page": 2,
                "label": "Fabricated Scheme",
                "be": 100.0,
                "verbatim_quote": "Fabricated Scheme 100.00"
            }]
        });
        let sbe_ctx = json!({
            "expected_sha256": SHA_A,
            "require_text_verification": true
        });
        let sbe_res = verify_budget_extraction(&sbe_sub, &pages, &sbe_ctx);
        assert!(
            !sbe_res.accepted,
            "SBE require_text_verification must reject unverified page 2 rows"
        );
        assert_eq!(sbe_res.checks["verbatim_quotes"], json!("fail"));
        assert_eq!(sbe_res.checks["row_figures_grounded"], json!("fail"));

        // Generalized: required_fields entity_name on page 1 but NOT in verbatim_quote -> rejected!
        let mut gen_pages = BTreeMap::new();
        gen_pages.insert(
            1,
            "Other Agency Notice\nScheme Alpha allocated 50.00 crore in FY2024-25.\n".into(),
        );
        let gen_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "entity_name": "Other Agency Notice",
                "amount_printed": 50.0,
                "unit": "crore",
                "verbatim_quote": "Scheme Alpha allocated 50.00 crore in FY2024-25."
            }]
        });
        let gen_ctx = json!({
            "document_type": "audit_report",
            "expected_sha256": SHA_A,
            "required_fields": ["entity_name"]
        });
        let gen_res = verify_document_extraction(&gen_sub, &gen_pages, &gen_ctx);
        assert!(
            !gen_res.accepted,
            "required_field not grounded in verbatim_quote must be rejected"
        );
        assert_eq!(gen_res.checks["row_figures_grounded"], json!("fail"));
    }

    #[test]
    fn ec05_sbe_rejects_five_line_quote_and_ambiguous_multi_line_figure_mixing() {
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Header Line A\n1. Road Works 100.00\n2. Bridge Works 200.00\n3. Canal Works 300.00\n4. Dam Works 400.00\n5. Tunnel Works 500.00\n"
                .into(),
        );
        let five_line_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "printed_grand_total": {"be": 100.0},
            "rows": [{
                "page": 1,
                "label": "Road Works",
                "be": 100.0,
                "verbatim_quote": "1. Road Works 100.00 2. Bridge Works 200.00 3. Canal Works 300.00 4. Dam Works 400.00 5. Tunnel Works 500.00"
            }]
        });
        let res5 =
            verify_budget_extraction(&five_line_sub, &pages, &json!({"expected_sha256": SHA_A}));
        assert!(!res5.accepted, "quote spanning >4 lines must fail closed");

        // Two distinct lines with same prefix "1. Works": mixing 100.00 from line 1 and 200.00 from line 2 must fail!
        let mut dup_pages = BTreeMap::new();
        dup_pages.insert(
            1,
            "Budget 2024-25\n1. Works Alpha 100.00 100.00\n1. Works Alpha 200.00 200.00\n".into(),
        );
        let ambig_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "printed_grand_total": {"be": 100.0, "re": 200.0},
            "rows": [{
                "page": 1,
                "label": "Works Alpha",
                "be": 100.0,
                "re": 200.0,
                "verbatim_quote": "1. Works Alpha 100.00"
            }]
        });
        let res_ambig =
            verify_budget_extraction(&ambig_sub, &dup_pages, &json!({"expected_sha256": SHA_A}));
        assert!(
            !res_ambig.accepted,
            "mixing figures across two identically-prefixed lines must fail"
        );
    }

    #[test]
    fn ec09_ec21_row_cap_sbe_neutrality_numeric_fields_sparse_scale_and_mixed_col_sums() {
        // EC-09: >5000 rows rejected immediately in verify_budget_extraction
        let huge_rows: Vec<Value> = (0..=MAX_EXTRACTION_ROWS)
            .map(|i| json!({"page": 1, "label": format!("Row {i}"), "be": 1.0, "verbatim_quote": format!("Row {i} 1.0")}))
            .collect();
        let huge_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": huge_rows
        });
        let res_huge = verify_budget_extraction(
            &huge_sub,
            &BTreeMap::new(),
            &json!({"expected_sha256": SHA_A}),
        );
        assert!(!res_huge.accepted);
        assert!(res_huge
            .errors
            .iter()
            .any(|e| e.contains("exceeds maximum")));

        // EC-21a: SBE neutrality checks top-level summary and extra row string fields
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Budget 2024-25 Total\n1. Road Works 100.00\nGrand Total 100.00\n".into(),
        );
        let bad_neut = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget 2024-25"],
            "summary": "Funds were siphoned away",
            "printed_grand_total": {"be": 100.0},
            "rows": [{"page": 1, "label": "Road Works", "be": 100.0, "notes": "clean", "verbatim_quote": "1. Road Works 100.00"}]
        });
        let res_neut =
            verify_budget_extraction(&bad_neut, &pages, &json!({"expected_sha256": SHA_A}));
        assert!(!res_neut.accepted);
        assert_eq!(res_neut.checks["neutrality_privacy"], json!("fail"));

        // EC-21b: SBE dispatch enforces numeric_fields
        let bad_num_sbe = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget 2024-25"],
            "printed_grand_total": {"be": 100.0},
            "rows": [{"page": 1, "label": "Road Works", "be": 100.0, "extra_num": "abc", "verbatim_quote": "1. Road Works 100.00"}]
        });
        let res_nf = verify_document_extraction(
            &bad_num_sbe,
            &pages,
            &json!({"document_type": "union_budget_sbe", "expected_sha256": SHA_A, "numeric_fields": ["extra_num"]}),
        );
        assert!(!res_nf.accepted);
        assert_eq!(res_nf.checks["schema_fields"], json!("fail"));

        // EC-21c: Sparse page unit scale conflict with doc_header_scales
        let mut mix_pages = BTreeMap::new();
        mix_pages.insert(1, "Table 1 (Rs. in Crores)\nScheme A 10.00\n".into());
        mix_pages.insert(2, "".into());
        let sparse_scale_sub = json!({
            "document_sha256": SHA_A,
            "page": 2,
            "rows": [{
                "page": 2,
                "label": "Scheme B",
                "amount_printed": 10.0,
                "amount_inr": 1_000_000.0,
                "unit": "lakh",
                "verbatim_quote": "Scheme B 10.00"
            }]
        });
        let res_sp = verify_document_extraction(
            &sparse_scale_sub,
            &mix_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(!res_sp.accepted);
        assert!(res_sp
            .errors
            .iter()
            .any(|e| e.contains("conflicts with document header scale")));

        // EC-21d: Mixed-unit rows omit mixed custom numeric column from column_sums while keeping amount_inr
        let mut two_unit_pages = BTreeMap::new();
        two_unit_pages.insert(1, "Scheme A 10.00 crore\nScheme B 20.00 lakh\n".into());
        let two_unit_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [
                {"page": 1, "label": "Scheme A", "sanctioned": 10.0, "amount_printed": 10.0, "unit": "crore", "verbatim_quote": "Scheme A 10.00 crore"},
                {"page": 1, "label": "Scheme B", "sanctioned": 20.0, "amount_printed": 20.0, "unit": "lakh", "verbatim_quote": "Scheme B 20.00 lakh"}
            ]
        });
        let res_tu = verify_document_extraction(
            &two_unit_sub,
            &two_unit_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(res_tu.accepted, "errors: {:?}", res_tu.errors);
        let sums = res_tu.meta["column_sums"].as_object().expect("sums");
        assert!(
            !sums.contains_key("sanctioned"),
            "mixed-unit column must be omitted"
        );
        assert!(
            !sums.contains_key("amount_printed"),
            "mixed-unit amount_printed must be omitted"
        );
        assert_eq!(sums.get("amount_inr"), Some(&json!(102_000_000.0)));
    }

    #[test]
    fn spelled_number_words_ground_counts_and_no_qualifying_records_passes_deterministically() {
        // 1. Spelled-out number words (`nine stations`, `four stations`) ground integer counts.
        let mut cmrl_pages = BTreeMap::new();
        cmrl_pages.insert(
            1,
            "The 8 km Porur to Powerhouse viaduct has nine stations and its 4 km double-decker portion has four stations.".to_string(),
        );
        let cmrl_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Porur to Powerhouse",
                "length_km": 8.0,
                "stations": 9,
                "verbatim_quote": "The 8 km Porur to Powerhouse viaduct has nine stations"
            }]
        });
        let res_cmrl = verify_document_extraction(
            &cmrl_sub,
            &cmrl_pages,
            &json!({
                "document_type": "metro_corridor",
                "expected_sha256": SHA_A,
                "required_fields": ["label", "length_km", "stations"],
                "numeric_fields": ["length_km", "stations"]
            }),
        );
        assert!(res_cmrl.accepted, "errors: {:?}", res_cmrl.errors);

        // Fabricated count still fails!
        let bad_cmrl_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Porur to Powerhouse",
                "length_km": 8.0,
                "stations": 12,
                "verbatim_quote": "The 8 km Porur to Powerhouse viaduct has nine stations"
            }]
        });
        let res_bad = verify_document_extraction(
            &bad_cmrl_sub,
            &cmrl_pages,
            &json!({
                "document_type": "metro_corridor",
                "expected_sha256": SHA_A,
                "required_fields": ["label", "length_km", "stations"],
                "numeric_fields": ["length_km", "stations"]
            }),
        );
        assert!(
            !res_bad.accepted,
            "fabricated count 12 must still be rejected"
        );

        // 2. Evidence-backed no_qualifying_records=true passes deterministically with grounded quote
        let mut notice_pages = BTreeMap::new();
        notice_pages.insert(
            1,
            "Training Programme Invitation: Strengthening Social Security for Construction Workers. Nomination form attached.".to_string(),
        );
        let neg_sub = json!({
            "document_sha256": SHA_A,
            "no_qualifying_records": true,
            "rows": [],
            "pages_checked": 1,
            "evidence_page": 1,
            "evidence_quote": "Training Programme Invitation: Strengthening Social Security",
            "no_qualifying_reason": "The document is a training invitation and nomination form with no state cess figures."
        });
        let res_neg = verify_document_extraction(
            &neg_sub,
            &notice_pages,
            &json!({"document_type": "bocw_table", "expected_sha256": SHA_A}),
        );
        assert!(res_neg.accepted, "errors: {:?}", res_neg.errors);
        assert_eq!(
            res_neg.meta["verification_mode"],
            json!("deterministic_verified")
        );
        assert_eq!(res_neg.meta["no_qualifying_records"], json!(true));

        // Ungrounded evidence_quote must fail!
        let bad_neg = json!({
            "document_sha256": SHA_A,
            "no_qualifying_records": true,
            "rows": [],
            "pages_checked": 1,
            "evidence_page": 1,
            "evidence_quote": "This text does not appear anywhere in the PDF",
            "no_qualifying_reason": "The document is a training invitation and nomination form with no state cess figures."
        });
        let res_bad_neg = verify_document_extraction(
            &bad_neg,
            &notice_pages,
            &json!({"document_type": "bocw_table", "expected_sha256": SHA_A}),
        );
        assert!(!res_bad_neg.accepted, "ungrounded evidence_quote must fail");
    }

    #[test]
    fn audit_f01_string_encoded_custom_numeric_columns_grounded_and_horizontal_checked() {
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Road Scheme received 10.00 crore in FY 2024-25.\n".to_string(),
        );
        // Critical PoC from audit #1: fabricated string-encoded custom numeric columns
        let fake_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Road Scheme",
                "be": "99999.00",
                "actual": "1.00",
                "unspent_crore": "99998.00",
                "unit": "crore",
                "verbatim_quote": "Road Scheme received 10.00 crore in FY 2024-25"
            }]
        });
        let res_fake = verify_document_extraction(
            &fake_sub,
            &pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            !res_fake.accepted,
            "fabricated string-encoded numeric columns must be rejected"
        );
        assert_eq!(res_fake.checks["row_figures_grounded"], json!("fail"));

        // String-encoded horizontal triple mismatch must also be caught
        let mut h_pages = BTreeMap::new();
        h_pages.insert(
            1,
            "Road Scheme Revenue 10.00 Capital 20.00 Total 50.00 crore\n".to_string(),
        );
        let bad_horiz = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Road Scheme",
                "be_revenue": "10.00",
                "be_capital": "20.00",
                "be_total": "50.00",
                "unit": "crore",
                "verbatim_quote": "Road Scheme Revenue 10.00 Capital 20.00 Total 50.00 crore"
            }]
        });
        let res_horiz = verify_document_extraction(
            &bad_horiz,
            &h_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            !res_horiz.accepted,
            "string-encoded horizontal triple mismatch must fail"
        );
        assert_eq!(res_horiz.checks["horizontal_row_totals"], json!("fail"));

        // Legitimate string-encoded numeric columns present in quote still pass cleanly
        let ok_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Road Scheme",
                "sanctioned": "10.00",
                "unit": "crore",
                "verbatim_quote": "Road Scheme received 10.00 crore in FY 2024-25"
            }]
        });
        let res_ok = verify_document_extraction(
            &ok_sub,
            &pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            res_ok.accepted,
            "valid string-encoded figure must pass: {:?}",
            res_ok.errors
        );
    }

    #[test]
    fn audit_f02_budget_extraction_grounds_extra_row_numeric_columns() {
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Budget 2024-25 Total\n1. Road Works 100.00\nGrand Total 100.00\n".to_string(),
        );
        // Omitting 'actual' and 'unspent_crore' from printed_grand_total must NOT skip grounding!
        let fake_extra = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget 2024-25"],
            "printed_grand_total": {"be": 100.0},
            "rows": [{
                "page": 1,
                "label": "Road Works",
                "be": 100.0,
                "actual": 1.0,
                "unspent_crore": "99.00",
                "verbatim_quote": "1. Road Works 100.00"
            }]
        });
        let res = verify_budget_extraction(&fake_extra, &pages, &json!({"expected_sha256": SHA_A}));
        assert!(
            !res.accepted,
            "extra ungrounded numeric columns in SBE row must be rejected"
        );
        assert_eq!(res.checks["row_figures_grounded"], json!("fail"));
    }

    #[test]
    fn audit_f03_no_qualifying_records_blocks_sparse_page_and_expected_gt_or_golden() {
        // (a) Mixed-scan PDF: page 1 has text, page 2 is sparse/image-only
        let mut mix_pages = BTreeMap::new();
        mix_pages.insert(
            1,
            "Official Annual Report Cover Page for Financial Year 2024-25.".to_string(),
        );
        mix_pages.insert(2, "   ".to_string());
        let sparse_neg = json!({
            "document_sha256": SHA_A,
            "no_qualifying_records": true,
            "rows": [],
            "pages_checked": 2,
            "evidence_page": 2,
            "evidence_quote": "fabricated 12 chars quote",
            "no_qualifying_reason": "Claiming page 2 has no qualifying records without text layer."
        });
        let res_sparse = verify_document_extraction(
            &sparse_neg,
            &mix_pages,
            &json!({
                "document_type": "audit_report",
                "expected_sha256": SHA_A,
                "require_text_verification": true
            }),
        );
        assert!(
            !res_sparse.accepted,
            "no_qualifying_records on sparse page must fail when require_text_verification=true"
        );
        assert_eq!(res_sparse.checks["verbatim_quotes"], json!("fail"));

        // (b) Reject no_qualifying_records when expected_grand_total has non-zero totals
        let gt_neg = json!({
            "document_sha256": SHA_A,
            "no_qualifying_records": true,
            "rows": [],
            "printed_grand_total": {"be": 100.0},
            "pages_checked": 1,
            "evidence_page": 1,
            "evidence_quote": "Official Annual Report Cover Page",
            "no_qualifying_reason": "Attempting to bypass non-zero expected_grand_total check."
        });
        let res_gt = verify_document_extraction(
            &gt_neg,
            &mix_pages,
            &json!({
                "document_type": "audit_report",
                "expected_sha256": SHA_A,
                "expected_grand_total": {"be": 100.0}
            }),
        );
        assert!(
            !res_gt.accepted,
            "no_qualifying_records must fail when expected_grand_total is non-zero"
        );
        assert_eq!(res_gt.checks["vertical_grand_total"], json!("fail"));

        // (c) Reject no_qualifying_records when golden_expected specifies non-empty expected rows
        let golden_neg = json!({
            "document_sha256": SHA_A,
            "no_qualifying_records": true,
            "rows": [],
            "pages_checked": 1,
            "evidence_page": 1,
            "evidence_quote": "Official Annual Report Cover Page",
            "no_qualifying_reason": "Attempting to bypass golden calibration expected rows."
        });
        let res_golden = verify_document_extraction(
            &golden_neg,
            &mix_pages,
            &json!({
                "document_type": "audit_report",
                "expected_sha256": SHA_A,
                "golden_expected": {"rows": [{"label": "Scheme A", "amount": 50.0}]},
                "min_golden_accuracy": 0.9
            }),
        );
        assert!(
            !res_golden.accepted,
            "no_qualifying_records must fail golden calibration when golden_expected has rows"
        );
        assert_eq!(res_golden.checks["golden_calibration"], json!("fail"));
    }

    #[test]
    fn audit_f04_boundary_quote_matching_and_generalized_cross_line_guards() {
        // Boundary check: quoting "50.00 Scheme Alpha" must NOT match "-50.00 Scheme Alpha" or "150.00 Scheme Alpha"
        let mut neg_pages = BTreeMap::new();
        neg_pages.insert(
            1,
            "Row1: -50.00 Scheme Alpha\nRow2: Other 50.00\n".to_string(),
        );
        let sign_flip = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": 50.0,
                "verbatim_quote": "50.00 Scheme Alpha"
            }]
        });
        let res_flip = verify_document_extraction(
            &sign_flip,
            &neg_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            !res_flip.accepted,
            "sign-flipping substring quote '50.00 Scheme Alpha' inside '-50.00 Scheme Alpha' must fail"
        );

        let mut pref_pages = BTreeMap::new();
        pref_pages.insert(1, "Header\n150.00 Scheme Alpha\nOther 50.00\n".to_string());
        let res_pref = verify_document_extraction(
            &sign_flip,
            &pref_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            !res_pref.accepted,
            "digit-truncating substring quote '50.00 Scheme Alpha' inside '150.00 Scheme Alpha' must fail"
        );

        // Cross-line table mixing (2 distinct rows and >4 lines) rejected in verify_document_extraction
        let mut tbl_pages = BTreeMap::new();
        let mut lines = Vec::new();
        for i in 1..=10 {
            lines.push(format!("{i}. Scheme {i} | Allocation: {}.00 crore", i * 10));
        }
        tbl_pages.insert(1, lines.join("\n"));

        let two_row_mix = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Scheme 1",
                "amount_printed": 20.0,
                "unit": "crore",
                "verbatim_quote": "1. Scheme 1 | Allocation: 10.00 crore 2. Scheme 2 | Allocation: 20.00 crore"
            }]
        });
        let res_mix2 = verify_document_extraction(
            &two_row_mix,
            &tbl_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            !res_mix2.accepted,
            "generalized cross-line multi-row quote must be rejected"
        );

        let long_span = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Scheme 1",
                "amount_printed": 60.0,
                "unit": "crore",
                "verbatim_quote": lines[0..6].join(" ")
            }]
        });
        let res_long = verify_document_extraction(
            &long_span,
            &tbl_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            !res_long.accepted,
            "generalized quote spanning >4 lines must be rejected"
        );

        // Legitimate 2-line wrapped prose sentence STILL passes cleanly!
        let mut prose_pages = BTreeMap::new();
        prose_pages.insert(
            1,
            "During audit of Rural Road Agency in FY 2023-24, it was observed\nthat Rs. 50.00 crore remained unspent.\n"
                .to_string(),
        );
        let wrapped_prose = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Rural Road Agency",
                "amount_printed": 50.0,
                "unit": "crore",
                "verbatim_quote": "During audit of Rural Road Agency in FY 2023-24, it was observed that Rs. 50.00 crore remained unspent."
            }]
        });
        let res_prose = verify_document_extraction(
            &wrapped_prose,
            &prose_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            res_prose.accepted,
            "legitimate 2-line wrapped prose must pass: {:?}",
            res_prose.errors
        );
    }

    #[test]
    fn audit_f05_numeric_token_csv_commas_leading_dot_and_attached_currency_units() {
        // CSV comma-separated columns must NOT concatenate into giant numbers
        assert_eq!(extract_numeric_tokens("100,60,40"), vec![100.0, 60.0, 40.0]);
        assert_eq!(
            extract_numeric_tokens("District A,2024,500"),
            vec![2024.0, 500.0]
        );
        assert_eq!(extract_numeric_tokens("10,20.50"), vec![10.0, 20.5]);
        assert_eq!(extract_numeric_tokens("10,200,30"), vec![10.0, 200.0, 30.0]);
        assert_eq!(
            extract_numeric_tokens("100,200.50,300"),
            vec![100.0, 200.5, 300.0]
        );

        // Valid Indian and Western grouped numbers still parse as single values
        assert_eq!(extract_numeric_tokens("1,23,456.78"), vec![123456.78]);
        assert_eq!(extract_numeric_tokens("9,08,580"), vec![908580.0]);
        assert_eq!(extract_numeric_tokens("1,234,567.89"), vec![1234567.89]);
        assert_eq!(extract_numeric_tokens("50,000"), vec![50000.0]);

        // Leading-dot decimals parse as 0.75 (never inflated to 75.0)
        assert_eq!(extract_numeric_tokens("Rate is .75 crore"), vec![0.75]);
        assert_eq!(extract_numeric_tokens("Delta -.75"), vec![-0.75]);
        assert!(extract_numeric_tokens("foo.75 ..75 6.3.1.2").is_empty());

        // Attached currency prefixes and unit suffixes common in pdftotext extract cleanly
        assert_eq!(
            extract_numeric_tokens("Rs50.00 INR1,25,000 Rs.12.50Cr 50.00Cr 8km 50L 75%"),
            vec![50.0, 125000.0, 12.5, 8.0, 75.0]
        );
    }

    #[test]
    fn audit_f06_r1_recursive_fail_closed_neutrality_screening() {
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Budget 2024-25 Total\n1. Road Works 100.00\nGrand Total 100.00\n".to_string(),
        );
        // Arbitrary top-level key & nested object inside rows[*] must be caught
        let bad_commentary = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "commentary": "corrupt bribery discovered",
            "rows": [{
                "page": 1,
                "label": "Road Works",
                "amount_printed": 100.0,
                "verbatim_quote": "1. Road Works 100.00"
            }]
        });
        let res_c = verify_document_extraction(
            &bad_commentary,
            &pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(!res_c.accepted);
        assert_eq!(res_c.checks["neutrality_privacy"], json!("fail"));

        let bad_nested_row = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget 2024-25"],
            "printed_grand_total": {"be": 100.0},
            "rows": [{
                "page": 1,
                "label": "Road Works",
                "be": 100.0,
                "details": {"note": "siphoned funds"},
                "verbatim_quote": "1. Road Works 100.00"
            }]
        });
        let res_n =
            verify_budget_extraction(&bad_nested_row, &pages, &json!({"expected_sha256": SHA_A}));
        assert!(!res_n.accepted);
        assert_eq!(res_n.checks["neutrality_privacy"], json!("fail"));

        // Depth > 32 fails closed
        let mut deep = json!("benign text");
        for _ in 0..35 {
            deep = json!([deep]);
        }
        let deep_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "extra": deep,
            "rows": [{
                "page": 1,
                "label": "Road Works",
                "amount_printed": 100.0,
                "verbatim_quote": "1. Road Works 100.00"
            }]
        });
        let res_d = verify_document_extraction(
            &deep_sub,
            &pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(!res_d.accepted);
        assert_eq!(res_d.checks["neutrality_privacy"], json!("fail"));
    }

    #[test]
    fn audit_f12_doctor_titles_and_credit_schemes_do_not_suppress_crore_grounding() {
        for genuine_page in [
            "Dr. B.R. Ambedkar Housing Scheme | Sanctioned: 12.50 Cr",
            "1. Dr. Rajendra Prasad University | Outlay: 45.00 Cr",
            "Kisan Credit Card | Allocation: 50.00 Cr",
            "Input Tax Credit | Disputed Amount: 25.00 Cr",
            "Micro Credit Scheme | Released: 10.00 Cr",
            "Credit Guarantee Fund Trust | Corpus: 200.00 Cr",
        ] {
            let scales = extract_scale_multipliers_in_text(genuine_page);
            assert!(
                scales.contains(&10_000_000.0_f64.to_bits()),
                "Genuine Indian public record must ground crore: {genuine_page}"
            );
        }
        // Genuine accounting Dr/Cr ledgers must STILL suppress unpunctuated Cr
        for ledger_page in [
            "Ledger Statement (Dr./Cr.)\nBalance: 50,000 Cr",
            "Opening Balance: 50,000 Dr | Closing: 50,000 Cr",
            "Cash Book Debit 50,000 | Credit 50,000 | Balance 50,000 Cr",
        ] {
            let scales = extract_scale_multipliers_in_text(ledger_page);
            assert!(
                !scales.contains(&10_000_000.0_f64.to_bits()),
                "Accounting Dr/Cr ledger must NOT ground crore: {ledger_page}"
            );
        }
    }

    #[test]
    fn audit_f13_spelled_numbers_no_cross_punctuation_merge_and_support_hyphens_hundreds() {
        assert_eq!(
            extract_spelled_number_tokens("Out of twenty. One station closed"),
            vec![20.0, 1.0]
        );
        assert_eq!(
            extract_spelled_number_tokens("twenty\nfive stations"),
            vec![20.0, 5.0]
        );
        assert_eq!(
            extract_spelled_number_tokens("twenty 3 five"),
            vec![20.0, 5.0]
        );
        assert_eq!(extract_spelled_number_tokens("five-year plan"), vec![5.0]);
        assert_eq!(
            extract_spelled_number_tokens("twenty-four-hour helpline"),
            vec![24.0]
        );
        assert_eq!(
            extract_spelled_number_tokens("two hundred schools"),
            vec![200.0]
        );
        assert_eq!(
            extract_spelled_number_tokens("two hundred and forty-five clinics"),
            vec![245.0]
        );
        assert_eq!(
            extract_spelled_number_tokens("two hundred. Five closed"),
            vec![200.0, 5.0]
        );
    }

    #[test]
    fn audit_f14_unicode_sbe_cross_line_prefix_triples_invalid_gt_and_empty_label() {
        // (a) Hindi/Devanagari lines are NOT numeric continuation lines and trigger cross-line guard
        assert!(!is_pure_numeric_continuation_line("1. सड़क निर्माण 100.00"));
        assert!(!is_pure_numeric_continuation_line("शिक्षा विभाग 200.00"));

        let mut hi_pages = BTreeMap::new();
        hi_pages.insert(
            1,
            "बजट 2024-25 कुल\n1. सड़क निर्माण कार्य 100.00\n2. शिक्षा विभाग 200.00\nGrand Total 300.00\n"
                .to_string(),
        );
        let hi_mix = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["बजट 2024-25"],
            "printed_grand_total": {"be": 300.0},
            "rows": [{
                "page": 1,
                "label": "सड़क निर्माण कार्य",
                "be": 300.0,
                "verbatim_quote": "1. सड़क निर्माण कार्य 100.00 2. शिक्षा विभाग 200.00"
            }]
        });
        let res_hi =
            verify_budget_extraction(&hi_mix, &hi_pages, &json!({"expected_sha256": SHA_A}));
        assert!(
            !res_hi.accepted,
            "Hindi multi-row quote must trigger cross-line figure-mixing guard"
        );

        // (b) Prefix horizontal triples (revenue_be + capital_be == total_be)
        let mut p_pages = BTreeMap::new();
        p_pages.insert(
            1,
            "Budget 2024-25\n1. Road Works 10.00 20.00 50.00\nGrand Total 10.00 20.00 50.00\n"
                .to_string(),
        );
        let bad_prefix_triple = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget 2024-25"],
            "printed_grand_total": {"revenue_be": 10.0, "capital_be": 20.0, "total_be": 50.0},
            "rows": [{
                "page": 1,
                "label": "Road Works",
                "revenue_be": 10.0,
                "capital_be": 20.0,
                "total_be": 50.0,
                "verbatim_quote": "1. Road Works 10.00 20.00 50.00"
            }]
        });
        let res_pt = verify_budget_extraction(
            &bad_prefix_triple,
            &p_pages,
            &json!({"expected_sha256": SHA_A}),
        );
        assert!(
            !res_pt.accepted,
            "prefix horizontal triple mismatch (revenue_be + capital_be != total_be) must fail"
        );
        assert_eq!(res_pt.checks["horizontal_row_totals"], json!("fail"));

        // (c) Non-numeric printed_grand_total entry errors instead of silently dropping
        let mut s_pages = BTreeMap::new();
        s_pages.insert(
            1,
            "Budget 2024-25\n1. Road Works 100.00\nGrand Total 100.00\n".to_string(),
        );
        let bad_gt = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget 2024-25"],
            "printed_grand_total": {"be": 100.0, "re": "not-a-number"},
            "rows": [{
                "page": 1,
                "label": "Road Works",
                "be": 100.0,
                "verbatim_quote": "1. Road Works 100.00"
            }]
        });
        let res_gt =
            verify_budget_extraction(&bad_gt, &s_pages, &json!({"expected_sha256": SHA_A}));
        assert!(
            !res_gt.accepted,
            "non-numeric printed_grand_total entry must fail"
        );
        assert_eq!(res_gt.checks["vertical_grand_total"], json!("fail"));

        // (d) Empty SBE label rejected
        let empty_lbl = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget 2024-25"],
            "printed_grand_total": {"be": 100.0},
            "rows": [{
                "page": 1,
                "label": "   ",
                "be": 100.0,
                "verbatim_quote": "1. Road Works 100.00"
            }]
        });
        let res_lbl =
            verify_budget_extraction(&empty_lbl, &s_pages, &json!({"expected_sha256": SHA_A}));
        assert!(!res_lbl.accepted, "empty SBE row label must be rejected");
    }

    #[test]
    fn indian_thousand_unit_notations_devanagari_and_page_scale_grounding() {
        // 1. All Indian statistical thousand notations resolve to 1_000.0
        for raw_unit in [
            "Rs. '000",
            "Rs.'000",
            "Rs '000",
            "Rs. \u{2019}000",
            "Rs. \u{2018}000",
            "Rs. `000",
            "Rs. \u{2032}000",
            "₹ '000",
            "₹'000",
            "INR '000",
            "INR'000",
            "Rs. in '000",
            "Rs. in \u{2018}000",
            "Rs. (in '000)",
            "₹ (in '000)",
            "(in '000)",
            "in '000",
            "'000",
            "'000s",
            "'000's",
            "(000s)",
            "(000's)",
            "('000)",
            "('000 Rs.)",
            "(000)",
            "Rs. in 000",
            "Rs. in 000s",
            "Rs. 000",
            "Rs. 000s",
            "₹ 000",
            "INR 000",
            "Rupees in 000",
            "Value (Rs. '000)",
        ] {
            assert_eq!(
                try_unit_to_inr_multiplier(raw_unit),
                Some(1_000.0),
                "expected 1_000.0 for thousand unit notation {raw_unit:?}"
            );
        }

        // 2. Plain rupee figures / comma numbers / decimals / decades MUST NEVER false-positive as 1_000.0
        for non_thousand in [
            "50,000",
            "24,767,000",
            "1,000",
            "1000",
            "0.000",
            "2000s",
            "50'000",
            "0000",
        ] {
            assert_eq!(
                try_unit_to_inr_multiplier(non_thousand),
                None,
                "plain number {non_thousand:?} must NOT parse as a currency unit"
            );
        }
        for plain_rupee in ["Rs. 50,000", "₹ 1,00,000", "Rs. 000.50", "Rs. 2000"] {
            assert_eq!(
                try_unit_to_inr_multiplier(plain_rupee),
                Some(1.0),
                "plain rupee figure {plain_rupee:?} must stay 1.0, never 1_000.0"
            );
        }
        assert_eq!(
            try_unit_to_inr_multiplier("Rs. 10,000 crore"),
            Some(10_000_000.0)
        );

        // 3. Devanagari Indian currency & scale units
        assert_eq!(try_unit_to_inr_multiplier("रुपये"), Some(1.0));
        assert_eq!(try_unit_to_inr_multiplier("रुपए"), Some(1.0));
        assert_eq!(try_unit_to_inr_multiplier("रु."), Some(1.0));
        assert_eq!(try_unit_to_inr_multiplier("हज़ार रुपये"), Some(1_000.0));
        assert_eq!(try_unit_to_inr_multiplier("लाख रुपये"), Some(100_000.0));
        assert_eq!(try_unit_to_inr_multiplier("करोड़ रुपये"), Some(10_000_000.0));
        assert_eq!(try_unit_to_inr_multiplier("अरब"), Some(1_000_000_000.0));

        // 4. Page-text scale grounding: positive thousand & Hindi cases
        let th_bits = 1_000.0_f64.to_bits();
        for pos_page in [
            "Value (Rs. '000) 15784174 24767048",
            "Value ( Rs. \u{2018}000 ) 80995698 97349550",
            "Value (Rs. \u{2019}000) 347131039 963813280",
            "Statement (in '000)\nItem A 450",
            "Figures (000s)\nItem A 450",
            "Outlay Rs. in 000\nItem A 450",
            "Mineral Value Rs. 000\nItem A 450",
        ] {
            assert!(
                extract_scale_multipliers_in_text(pos_page).contains(&th_bits),
                "expected 1_000.0 scale grounded on: {pos_page}"
            );
        }
        assert!(extract_table_header_scale_multipliers_in_text(
            "Table 1 (Rs. in '000)\nItem A 450"
        )
        .contains(&th_bits));
        assert!(
            extract_scale_multipliers_in_text("कुल राशि (लाख रुपये में) 45.50")
                .contains(&100_000.0_f64.to_bits())
        );
        assert!(extract_scale_multipliers_in_text("कुल व्यय 12.50 करोड़ रुपये")
            .contains(&10_000_000.0_f64.to_bits()));

        // 5. Page-text scale grounding: negative cases NEVER ground 1_000.0
        for neg_page in [
            "Payment of Rs. 50,000 made to contractor",
            "Sanctioned amount ₹ 1,00,000 for ward work",
            "Total outlay 24,767,000 rupees",
            "Closing balance Rs. 000.00",
            "In the 2000s road spending rose",
            "Swiss format 50'000 francs",
            "Rs. 10,000 crore allocated in budget",
        ] {
            assert!(
                !extract_scale_multipliers_in_text(neg_page).contains(&th_bits),
                "must NOT falsely ground 1_000.0 on: {neg_page}"
            );
        }
        assert!(
            extract_scale_multipliers_in_text("Rs. 10,000 crore allocated in budget")
                .contains(&10_000_000.0_f64.to_bits())
        );

        // 6. End-to-end IBM Statistical Profiles of Minerals 2021-22 verification + ungrounded rejection
        let mut ibm_pages = BTreeMap::new();
        ibm_pages.insert(
            10,
            "BAUXITE\n\
             A) Total Resources 1-4-2020(p) : 592938 2886682 3479620\n\
             B) Mining Leases as on 31-3-2022(p) : 335 23817.25\n\
             C) Mines Reporting Production : 134 126 20381 22494\n\
             D) Production Trend : 2017-18 2018-19 2019-20 2020-21 2021-22(p)\n\
                Quantity (Th. tonnes) 22786 23690 21825 20381 22494\n\
                Value (Rs. '000) 15784174 17836033 16299333 16793448 24767048\n"
                .to_string(),
        );
        let ibm_sub = json!({
            "document_sha256": SHA_A,
            "page": 10,
            "rows": [{
                "page": 10,
                "entity_name": "Bauxite",
                "label": "Production Trend: Value, 2021-22(p)",
                "amount_printed": 24767048,
                "unit": "Rs. '000",
                "amount_inr": 24767048000_i64,
                "verbatim_quote": "Value (Rs. '000) 15784174 17836033 16299333 16793448 24767048"
            }]
        });
        let ibm_ctx = json!({
            "document_type": "ibm_mineral_royalty_table",
            "expected_sha256": SHA_A,
            "required_fields": ["label", "entity_name", "amount_printed", "unit", "amount_inr"],
            "numeric_fields": ["amount_printed", "amount_inr"]
        });
        let res_ibm = verify_document_extraction(&ibm_sub, &ibm_pages, &ibm_ctx);
        assert!(
            res_ibm.accepted,
            "IBM Minerals Rs. '000 row must pass: {:?}",
            res_ibm.errors
        );

        // Claiming Rs. '000 on a plain Rs. 50,000 page must STILL fail scale grounding!
        let mut plain_pages = BTreeMap::new();
        plain_pages.insert(1, "Scheme Alpha paid Rs. 50,000 in FY 2024-25.".to_string());
        let bad_scale_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": 50000,
                "unit": "Rs. '000",
                "amount_inr": 50_000_000_i64,
                "verbatim_quote": "Scheme Alpha paid Rs. 50,000 in FY 2024-25."
            }]
        });
        let res_bad_scale = verify_document_extraction(
            &bad_scale_sub,
            &plain_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            !res_bad_scale.accepted,
            "ungrounded Rs. '000 on plain Rs. 50,000 page must fail"
        );
        assert!(res_bad_scale
            .errors
            .iter()
            .any(|e| e.contains("scale is not grounded")));
    }

    #[test]
    fn live_swarm_friction_au258_prose_explicit_null_column_and_single_record_min_rows() {
        // 1. Single-page parliamentary prose answer (AU258) spanning 10 prose lines + min_rows=2
        let mut au258_pages = BTreeMap::new();
        au258_pages.insert(
            1,
            "RAJYA SABHA UNSTARRED QUESTION NO - 258\n\
             (a) to (c) Based on the road accident data provided by the Government of Madhya Pradesh\n\
             for the years 2016 - 2022, Ministry has identified 491 nos. of black spots on various National\n\
             Highways (NHs) in the State of Madhya Pradesh.\n\
             Immediate short-term measures like provision of road markings, signages, crash\n\
             barriers, raised pavement markers, delineators, closure of median openings, traffic calming\n\
             measures, etc. have already been completed on 438 black spot locations for reducing the road\n\
             accidents.\n\
             Long-term rectification measures requiring improvement of road geometrics, junction\n\
             improvements, spot widening of carriageway, construction of underpasses/overpasses, etc.\n\
             have already been completed on 371 black spot locations.\n"
                .to_string(),
        );
        let au258_quote = "(a) to (c) Based on the road accident data provided by the Government of Madhya Pradesh \
            for the years 2016 - 2022, Ministry has identified 491 nos. of black spots on various National \
            Highways (NHs) in the State of Madhya Pradesh. \
            Immediate short-term measures like provision of road markings, signages, crash \
            barriers, raised pavement markers, delineators, closure of median openings, traffic calming \
            measures, etc. have already been completed on 438 black spot locations for reducing the road \
            accidents. \
            Long-term rectification measures requiring improvement of road geometrics, junction \
            improvements, spot widening of carriageway, construction of underpasses/overpasses, etc. \
            have already been completed on 371 black spot locations.";
        let au258_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "entity_name": "Madhya Pradesh",
                "label": "National Highways black spots in Madhya Pradesh",
                "black_spots_identified": 491,
                "black_spots_rectified": 371,
                "verbatim_quote": au258_quote
            }]
        });
        let au258_ctx = json!({
            "document_type": "nh_black_spot_status_table",
            "expected_sha256": SHA_A,
            "page_count": 1,
            "min_rows": 2,
            "required_fields": ["label", "entity_name", "black_spots_identified", "black_spots_rectified"],
            "numeric_fields": ["black_spots_identified", "black_spots_rectified"]
        });
        let res_au258 = verify_document_extraction(&au258_sub, &au258_pages, &au258_ctx);
        assert!(
            res_au258.accepted,
            "AU258 10-line single-entity prose on 1-page doc must pass: {:?}",
            res_au258.errors
        );

        // 2. Explicit `null` for genuinely omitted numeric column (AS183) passes, while missing key or all-null fails!
        let mut as183_pages = BTreeMap::new();
        as183_pages.insert(
            5,
            "Sl. No. | State | No. of Black Spot identified\n\
             1 Andhra Pradesh 466\n\
             2 Arunachal Pradesh 5\n"
                .to_string(),
        );
        let as183_ctx = json!({
            "document_type": "nh_black_spot_status_table",
            "expected_sha256": SHA_A,
            "min_rows": 2,
            "required_fields": ["label", "entity_name", "black_spots_identified", "black_spots_rectified"],
            "numeric_fields": ["black_spots_identified", "black_spots_rectified"]
        });
        let as183_explicit_null = json!({
            "document_sha256": SHA_A,
            "page": 5,
            "rows": [
                {"page": 5, "entity_name": "Andhra Pradesh", "label": "No. of Black Spot identified", "black_spots_identified": 466, "black_spots_rectified": null, "verbatim_quote": "1 Andhra Pradesh 466"},
                {"page": 5, "entity_name": "Arunachal Pradesh", "label": "No. of Black Spot identified", "black_spots_identified": 5, "black_spots_rectified": null, "verbatim_quote": "2 Arunachal Pradesh 5"}
            ]
        });
        let res_null_ok =
            verify_document_extraction(&as183_explicit_null, &as183_pages, &as183_ctx);
        assert!(
            res_null_ok.accepted,
            "explicit null for omitted numeric column must pass: {:?}",
            res_null_ok.errors
        );

        // Omitting the key altogether MUST still fail!
        let as183_omitted_key = json!({
            "document_sha256": SHA_A,
            "page": 5,
            "rows": [
                {"page": 5, "entity_name": "Andhra Pradesh", "label": "No. of Black Spot identified", "black_spots_identified": 466, "verbatim_quote": "1 Andhra Pradesh 466"},
                {"page": 5, "entity_name": "Arunachal Pradesh", "label": "No. of Black Spot identified", "black_spots_identified": 5, "verbatim_quote": "2 Arunachal Pradesh 5"}
            ]
        });
        assert!(
            !verify_document_extraction(&as183_omitted_key, &as183_pages, &as183_ctx).accepted,
            "completely omitted required key must still fail"
        );

        // Setting ALL numeric fields to null MUST fail!
        let as183_all_null = json!({
            "document_sha256": SHA_A,
            "page": 5,
            "rows": [
                {"page": 5, "entity_name": "Andhra Pradesh", "label": "No. of Black Spot identified", "black_spots_identified": null, "black_spots_rectified": null, "verbatim_quote": "1 Andhra Pradesh 466"},
                {"page": 5, "entity_name": "Arunachal Pradesh", "label": "No. of Black Spot identified", "black_spots_identified": 5, "black_spots_rectified": null, "verbatim_quote": "2 Arunachal Pradesh 5"}
            ]
        });
        assert!(
            !verify_document_extraction(&as183_all_null, &as183_pages, &as183_ctx).accepted,
            "all-null numeric row must fail"
        );

        // 3. Compound entity_name grounded on page + distinctive token in quote (CMRL) passes
        let mut cmrl_pages = BTreeMap::new();
        cmrl_pages.insert(
            1,
            "Chennai Metro Rail Limited (CMRL) Phase II Corridor 4 Press Release\n\
             The 8 km Porur to Powerhouse viaduct has nine stations.\n"
                .to_string(),
        );
        cmrl_pages.insert(
            2,
            "End of press release contact details and annexure note.".to_string(),
        );
        let cmrl_ctx = json!({
            "document_type": "metro_corridor",
            "expected_sha256": SHA_A,
            "page_count": 2,
            "min_rows": 2,
            "required_fields": ["label", "entity_name", "length_km", "stations"],
            "numeric_fields": ["length_km", "stations"]
        });
        // Multi-page doc with 1 row WITHOUT single_record_document fails min_rows=2
        let cmrl_one_undeclared = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "entity_name": "CMRL Phase II Corridor 4 Porur to Powerhouse",
                "label": "Porur to Powerhouse viaduct",
                "length_km": 8.0,
                "stations": 9,
                "verbatim_quote": "The 8 km Porur to Powerhouse viaduct has nine stations."
            }]
        });
        assert!(
            !verify_document_extraction(&cmrl_one_undeclared, &cmrl_pages, &cmrl_ctx).accepted,
            "multi-page doc without single_record_document=true must enforce min_rows=2"
        );
        // Same 1 row WITH explicit single_record_document=true + factual reason passes cleanly!
        let mut cmrl_one_declared = cmrl_one_undeclared;
        cmrl_one_declared["single_record_document"] = json!(true);
        cmrl_one_declared["single_record_reason"] =
            json!("Press release only prints one complete corridor length and station count pair.");
        let res_cmrl_ok = verify_document_extraction(&cmrl_one_declared, &cmrl_pages, &cmrl_ctx);
        assert!(
            res_cmrl_ok.accepted,
            "declared single-record multi-page doc with compound entity_name must pass: {:?}",
            res_cmrl_ok.errors
        );

        // 4. Short-word uppercase headers ("S. NO.", "A B C", "FY I II") must NEVER vacuously
        //    ground an arbitrary unquoted entity_name via is_standalone_profile_page_title!
        for short_hdr in ["S. NO.", "A B C", "FY I II"] {
            let mut hdr_pages = BTreeMap::new();
            hdr_pages.insert(
                1,
                format!(
                    "{short_hdr}\n\
                     Some Unrelated Entity Mentioned Later\n\
                     Row A details\n\
                     Row B details\n\
                     Value (Rs. '000) 100 200 300\n"
                ),
            );
            let bad_ent_sub = json!({
                "document_sha256": SHA_A,
                "page": 1,
                "rows": [{
                    "page": 1,
                    "entity_name": "Some Unrelated Entity Mentioned Later",
                    "label": "Value",
                    "amount_printed": 300,
                    "unit": "Rs. '000",
                    "amount_inr": 300000,
                    "verbatim_quote": "Value (Rs. '000) 100 200 300"
                }]
            });
            let hdr_ctx = json!({
                "document_type": "ibm_mineral_royalty_table",
                "expected_sha256": SHA_A,
                "required_fields": ["label", "entity_name", "amount_printed", "unit", "amount_inr"],
                "numeric_fields": ["amount_printed", "amount_inr"]
            });
            let res_hdr = verify_document_extraction(&bad_ent_sub, &hdr_pages, &hdr_ctx);
            assert!(
                !res_hdr.accepted,
                "short uppercase header {short_hdr:?} must NOT vacuously ground unquoted entity_name"
            );
        }
    }

    #[test]
    fn stack01_r1_critical_high_medium_low_regressions() {
        // VB-C01: NUL key shadowing & excessive recursion depth fail closed BEFORE unwrapping
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Table 1 (Rs. in crore)\nScheme Alpha 50.00\nGrand Total 50.00".to_string(),
        );
        let nul_key_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": 50.0,
                "amount_printed\u{0000}": 9999.0,
                "unit": "crore",
                "verbatim_quote": "Scheme Alpha 50.00"
            }]
        });
        let res_nul = verify_document_extraction(
            &nul_key_sub,
            &pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(!res_nul.accepted, "NUL object key must fail closed");
        assert_eq!(res_nul.checks["neutrality_privacy"], json!("fail"));

        // VB-C02: f64::INFINITY overflow in round2/round4/within_tol & unit multiplication
        assert!(!within_tol(1.0, f64::INFINITY, 0.05, 0.01));
        assert!(!within_tol(f64::NAN, 1.0, 0.05, 0.01));
        assert!(round2(1e307).is_finite());
        assert!(round4(1e307).is_finite());
        let mut inf_pages = BTreeMap::new();
        inf_pages.insert(
            1,
            "Table 1 (Rs. in billion)\nScheme Alpha 1e300 billion budget".to_string(),
        );
        let inf_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": 1e300,
                "unit": "billion",
                "amount_inr": 1.0,
                "verbatim_quote": "Scheme Alpha 1e300 billion budget"
            }]
        });
        assert!(
            !verify_document_extraction(
                &inf_sub,
                &inf_pages,
                &json!({"document_type": "audit_report", "expected_sha256": SHA_A})
            )
            .accepted,
            "overflowing amount_printed * billion must NEVER accept fabricated amount_inr=1.0"
        );

        // VB-H34: compound "lakh crore" = 1e12, "thousand crore" = 1e10, and place names ("Lakhimpur") NOT 1e5
        assert_eq!(try_unit_to_inr_multiplier("Rs. in lakh crore"), Some(1e12));
        assert_eq!(try_unit_to_inr_multiplier("thousand crore"), Some(1e10));
        assert_eq!(try_unit_to_inr_multiplier("hundred crore"), Some(1e9));
        assert_eq!(try_unit_to_inr_multiplier("Lakhimpur District"), None);
        assert_eq!(try_unit_to_inr_multiplier("Millennium Fund"), None);
        assert_eq!(try_unit_to_inr_multiplier("Lakhpati Didi"), None);
        assert!(extract_scale_multipliers_in_text("Lakhimpur Kheri school report").is_empty());
        assert!(
            extract_scale_multipliers_in_text("Budget outlay Rs 48.21 lakh crore")
                .contains(&1e12_f64.to_bits())
        );

        // VB-H35: comma/Unicode minus/parens/% quote normalization
        assert!(norm_quote_matches_text(
            &norm_text("Scheme Alpha 1,00,000"),
            &norm_text("Scheme Alpha 100000")
        ));
        assert!(norm_quote_matches_text(
            &norm_text("Deficit -50.00"),
            &norm_text("Deficit \u{2212}50.00")
        ));
        assert!(norm_quote_matches_text(
            &norm_text("Deficit -50.00"),
            &norm_text("Deficit (50.00)")
        ));
        assert_eq!(norm_text("Deficit (1,250)"), "deficit -1250");
        assert_eq!(norm_text("Deficit (1,00,000)"), "deficit -100000");
        assert_eq!(norm_text("Tuple (100,60,40)"), "tuple 100 60 40");
        assert!(norm_quote_matches_text(
            &norm_text("Deficit -1250"),
            &norm_text("Deficit (1,250)")
        ));
        // "50.00" must NOT match "50.00%" in quote matcher!
        assert!(!norm_quote_matches_text("50.00", "utilization 50.00%"));
        // Non-percent numeric extraction excludes percentages from monetary columns
        let pct_toks = extract_non_percent_numeric_tokens("Utilization 50.00% of Rs 200 crore");
        assert!(!pct_toks.contains(&50.0));
        assert!(pct_toks.contains(&200.0));

        // VB-H36: quote-local unit scale beats page-level scale & accounting Cr. ignored
        let mut scale_pages = BTreeMap::new();
        scale_pages.insert(
            1,
            "Summary (Rs. in crore)\nItem A: Rs 50 lakh spent on repair\nItem B: Rs 2 crore spent"
                .to_string(),
        );
        let bad_unit_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Item A",
                "amount_printed": 50.0,
                "unit": "crore",
                "amount_inr": 500_000_000.0,
                "verbatim_quote": "Item A: Rs 50 lakh spent on repair"
            }]
        });
        assert!(
            !verify_document_extraction(
                &bad_unit_sub,
                &scale_pages,
                &json!({"document_type": "audit_report", "expected_sha256": SHA_A})
            )
            .accepted,
            "claiming unit=crore on quote printing 'Rs 50 lakh' must be rejected"
        );
        let bad_rupee_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Item B",
                "amount_printed": 2.0,
                "unit": "rupees",
                "amount_inr": 2.0,
                "verbatim_quote": "Item B: Rs 2 crore spent"
            }]
        });
        assert!(
            !verify_document_extraction(
                &bad_rupee_sub,
                &scale_pages,
                &json!({"document_type": "audit_report", "expected_sha256": SHA_A})
            )
            .accepted,
            "claiming unit=rupees on quote printing 'Rs 2 crore' must be rejected"
        );
        assert!(extract_scale_multipliers_in_text("Dr. 100.00 Cr. 100.00").is_empty());

        // VB-H37: ungrounded verbatim_quote with BNS Sec 356 defamatory term must fail neutrality_privacy
        let defam_ungrounded = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": 50.0,
                "unit": "crore",
                "verbatim_quote": "Corrupt minister stole 50.00 crore in kickbacks"
            }]
        });
        let res_defam = verify_document_extraction(
            &defam_ungrounded,
            &pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(!res_defam.accepted);
        assert_eq!(res_defam.checks["neutrality_privacy"], json!("fail"));

        // VB-H43: 2-letter entity_name ("UP", "MP", "TN") must NOT skip grounding!
        let mut state_pages = BTreeMap::new();
        state_pages.insert(
            1,
            "Audit Table\nKerala Road Project allocation 50.00 crore\n".to_string(),
        );
        let fake_up_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "entity_name": "UP",
                "label": "Kerala Road Project",
                "amount_printed": 50.0,
                "unit": "crore",
                "verbatim_quote": "Kerala Road Project allocation 50.00 crore"
            }]
        });
        let res_up = verify_document_extraction(
            &fake_up_sub,
            &state_pages,
            &json!({
                "document_type": "audit_report",
                "expected_sha256": SHA_A,
                "required_fields": ["entity_name", "label", "amount_printed", "unit"]
            }),
        );
        assert!(
            !res_up.accepted,
            "fabricated 2-letter entity_name 'UP' must be rejected on Kerala document"
        );

        // VB-M66: to_float rejects currency-only/comma-only/CSV-merged strings, accepts INR/rs./U+2212
        assert_eq!(to_float(&json!("")), None);
        assert_eq!(to_float(&json!("Rs.")), None);
        assert_eq!(to_float(&json!("₹")), None);
        assert_eq!(to_float(&json!(",")), None);
        assert_eq!(to_float(&json!("100,60,40")), None);
        assert_eq!(to_float(&json!("INR 50.25")), Some(50.25));
        assert_eq!(to_float(&json!("rs. 1,00,000")), Some(100_000.0));
        assert_eq!(to_float(&json!("\u{2212}42.5")), Some(-42.5));
        assert_eq!(to_float(&json!("-")), Some(0.0));
        assert_eq!(to_float(&json!("nil")), Some(0.0));

        // VB-M67: UTF-8 char length (2 Devanagari chars = 6 bytes must NOT satisfy >= 6 chars)
        let mut hindi_pages = BTreeMap::new();
        hindi_pages.insert(
            1,
            "योजना कख 50.00 करोड़ रुपये आवंटित किए गए थे बजट वर्ष में".to_string(),
        );
        let short_hindi_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "योजना कख",
                "verbatim_quote": "कख"
            }]
        });
        assert!(
            !verify_document_extraction(
                &short_hindi_sub,
                &hindi_pages,
                &json!({"document_type": "audit_report", "expected_sha256": SHA_A})
            )
            .accepted,
            "2-char Devanagari quote (6 UTF-8 bytes) must fail >= 6 chars check"
        );

        // VB-M68: missing numeric_fields column rejected + single_record_document forces requires_second_model
        let missing_num_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "verbatim_quote": "Scheme Alpha 50.00"
            }]
        });
        assert!(
            !verify_document_extraction(
                &missing_num_sub,
                &pages,
                &json!({
                    "document_type": "audit_report",
                    "expected_sha256": SHA_A,
                    "numeric_fields": ["amount_printed"]
                })
            )
            .accepted,
            "missing declared numeric_fields column must be rejected"
        );
        let mut two_pages = pages.clone();
        two_pages.insert(
            2,
            "Page 2 continuation details for other records.".to_string(),
        );
        let sr_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "single_record_document": true,
            "single_record_reason": "Only one scheme record is printed in this press release.",
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": 50.0,
                "unit": "crore",
                "verbatim_quote": "Scheme Alpha 50.00"
            }]
        });
        let res_sr = verify_document_extraction(
            &sr_sub,
            &two_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A, "min_rows": 2}),
        );
        assert!(res_sr.accepted, "errors: {:?}", res_sr.errors);
        assert_eq!(
            res_sr.meta["verification_mode"],
            json!("requires_second_model"),
            "multi-page single_record_document relaxation must force requires_second_model"
        );

        // VB-M69: 1-char header ["a"] and boolean header [true] rejected
        let mut sbe_pages = BTreeMap::new();
        sbe_pages.insert(
            1,
            "Demand No. 1 (Rs. in crore)\nParticulars Actual BE\n1.01 Scheme Alpha 50.00 60.00\nGrand Total 50.00 60.00".to_string(),
        );
        let single_char_hdr = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["a"],
            "printed_grand_total": {"actual": 50.0, "be": 60.0},
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "actual": 50.0,
                "be": 60.0,
                "verbatim_quote": "1.01 Scheme Alpha 50.00 60.00"
            }]
        });
        assert!(!verify_budget_extraction(&single_char_hdr, &sbe_pages, &json!({})).accepted);
        let mut bool_hdr = single_char_hdr;
        bool_hdr["column_headers"] = json!([true]);
        assert!(!verify_budget_extraction(&bool_hdr, &sbe_pages, &json!({})).accepted);

        // VB-M70: period-terminated short tabular rows detected as separate data rows
        assert!(line_looks_like_data_row_in_span(
            "Gujarat 136 83 pending.",
            None,
            Some("Maharashtra 200 150 completed.")
        ));

        // VB-M73: null alias does not short-circuit fallback keys
        let null_reason_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "no_qualifying_records": true,
            "pages_checked": 1,
            "no_qualifying_reason": null,
            "reason": "Document contains only summary index without matching rows.",
            "evidence_quote": null,
            "verbatim_quote": "Scheme Alpha 50.00"
        });
        let res_null_alias = verify_document_extraction(
            &null_reason_sub,
            &pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            res_null_alias.accepted,
            "explicit null alias must fall back to non-empty sibling key: {:?}",
            res_null_alias.errors
        );

        // VB-M75: golden calibration affinity matching + surplus row penalty + invalid min_golden_accuracy + "---" != ""
        let mut gc_checks = Map::new();
        let mut gc_errs = Vec::new();
        let reordered_rows = vec![
            json!({"label": "Row B", "be": 20.0}),
            json!({"label": "Row A", "be": 10.0}),
        ];
        let golden = json!({
            "rows": [
                {"label": "Row A", "be": 10.0},
                {"label": "Row B", "be": 20.0}
            ]
        });
        let acc_reord = evaluate_golden_calibration(
            &reordered_rows,
            Some(&golden),
            None,
            false,
            DEFAULT_ABS_TOLERANCE,
            DEFAULT_REL_TOLERANCE,
            &mut gc_checks,
            &mut gc_errs,
        );
        assert_eq!(acc_reord, Some(1.0));
        assert!(gc_errs.is_empty());

        let mut surplus_rows = reordered_rows;
        surplus_rows.push(json!({"label": "Fabricated Row C", "be": 999.0}));
        let acc_surplus = evaluate_golden_calibration(
            &surplus_rows,
            Some(&golden),
            None,
            false,
            DEFAULT_ABS_TOLERANCE,
            DEFAULT_REL_TOLERANCE,
            &mut Map::new(),
            &mut Vec::new(),
        );
        assert!(
            acc_surplus.unwrap() < 0.85,
            "surplus fabricated rows must reduce accuracy"
        );

        let mut bad_mga_errs = Vec::new();
        let _ = evaluate_golden_calibration(
            &surplus_rows,
            Some(&golden),
            None,
            true,
            DEFAULT_ABS_TOLERANCE,
            DEFAULT_REL_TOLERANCE,
            &mut Map::new(),
            &mut bad_mga_errs,
        );
        assert!(
            !bad_mga_errs.is_empty(),
            "out-of-range min_golden_accuracy must fail"
        );

        assert!(
            !golden_field_matches(&json!(""), &json!("---"), 0.01, 0.01),
            "'---' must NOT match empty golden string"
        );

        // VB-L44: hyphen range "50-100" extracts both 50 and 100; Unicode spelled-number boundary blocks "caféone"
        let range_toks = extract_numeric_tokens("Range 50-100 and Total-250.50");
        assert!(range_toks.contains(&50.0));
        assert!(range_toks.contains(&100.0));
        assert!(range_toks.contains(&250.5));
        assert!(extract_spelled_number_tokens("caféone").is_empty());

        // VB-L45: pages[1..] out-of-bounds rejected
        let bad_pages_sub = json!({
            "document_sha256": SHA_A,
            "pages": [1, 999],
            "rows": [{
                "page": 1,
                "label": "Scheme Alpha",
                "amount_printed": 50.0,
                "unit": "crore",
                "verbatim_quote": "Scheme Alpha 50.00"
            }]
        });
        assert!(
            !verify_document_extraction(
                &bad_pages_sub,
                &pages,
                &json!({"document_type": "audit_report", "expected_sha256": SHA_A, "max_page": 2})
            )
            .accepted,
            "out-of-bounds pages[1] must be rejected"
        );
    }

    #[test]
    fn wave2_vb2_awd_h19_m21_m22_rupees_header_mixed_gt_and_sbe_unit_scale() {
        // VB2-AWD-H19: unit="rupees" with unscaled row quote under a `(In ₹ Crores)` page header
        // must be rejected (preventing 10^7x deflation as deterministic_verified).
        let mut crore_hdr_pages = BTreeMap::new();
        crore_hdr_pages.insert(
            1,
            "Statement of Budget Estimates (In ₹ Crores)\nRoad Construction 500.00 450.00\n"
                .to_string(),
        );
        let deflated_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Road Construction",
                "amount_printed": 500.0,
                "unit": "rupees",
                "amount_inr": 500.0,
                "verbatim_quote": "Road Construction 500.00 450.00"
            }]
        });
        let res_deflated = verify_document_extraction(
            &deflated_sub,
            &crore_hdr_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            !res_deflated.accepted,
            "VB2-AWD-H19 must reject unit=rupees under (In ₹ Crores) header: {:?}",
            res_deflated.errors
        );

        // Legitimate crore row on the same page passes
        let valid_crore_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Road Construction",
                "amount_printed": 500.0,
                "unit": "crore",
                "amount_inr": 5_000_000_000.0,
                "verbatim_quote": "Road Construction 500.00 450.00"
            }]
        });
        assert!(
            verify_document_extraction(
                &valid_crore_sub,
                &crore_hdr_pages,
                &json!({"document_type": "audit_report", "expected_sha256": SHA_A})
            )
            .accepted
        );

        // When page explicitly carries an unscaled currency figure alongside scaled header, unit=rupees passes
        let mut mixed_fig_pages = BTreeMap::new();
        mixed_fig_pages.insert(
            1,
            "Budget Summary (In ₹ Crores)\nScheme Outlay 50.00\nStatutory Penalty Rs. 50,000 paid by contractor\n".to_string(),
        );
        let rupee_fine_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Statutory Penalty",
                "amount_printed": 50_000.0,
                "unit": "rupees",
                "amount_inr": 50_000.0,
                "verbatim_quote": "Statutory Penalty Rs. 50,000 paid by contractor"
            }]
        });
        assert!(
            verify_document_extraction(
                &rupee_fine_sub,
                &mixed_fig_pages,
                &json!({"document_type": "audit_report", "expected_sha256": SHA_A})
            )
            .accepted
        );

        // VB2-AWD-M21: mixed-unit rows must fail vertical_grand_total even when printed_grand_total[col] == 0.0
        let mut mixed_unit_pages = BTreeMap::new();
        mixed_unit_pages.insert(
            1,
            "Audit Table\nItem A: Rs 5 crore\nItem B: Rs 20 lakh\n".to_string(),
        );
        let mixed_gt_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "printed_grand_total": {"amount_printed": 0.0},
            "rows": [
                {
                    "page": 1,
                    "label": "Item A",
                    "amount_printed": 5.0,
                    "unit": "crore",
                    "amount_inr": 50_000_000.0,
                    "verbatim_quote": "Item A: Rs 5 crore"
                },
                {
                    "page": 1,
                    "label": "Item B",
                    "amount_printed": 20.0,
                    "unit": "lakh",
                    "amount_inr": 2_000_000.0,
                    "verbatim_quote": "Item B: Rs 20 lakh"
                }
            ]
        });
        let res_mixed = verify_document_extraction(
            &mixed_gt_sub,
            &mixed_unit_pages,
            &json!({"document_type": "audit_report", "expected_sha256": SHA_A}),
        );
        assert!(
            !res_mixed.accepted,
            "VB2-AWD-M21 mixed-unit column with printed_grand_total=0.0 must fail"
        );
        assert_eq!(res_mixed.checks["vertical_grand_total"], json!("fail"));

        // VB2-AWD-M22: union_budget_sbe path must validate `rows[*].unit` against page scale headers
        let mut sbe_pages = BTreeMap::new();
        sbe_pages.insert(
            1,
            "Demand No. 51 Ministry of Home Affairs\nStatement of Budget Estimates (In ₹ Crores)\nMajor Head | Budget Estimate | Revised Estimate | Actual\nMajor Head 2055 Police 100.00 120.00 110.00\nGrand Total 100.00 120.00 110.00\n".to_string(),
        );
        let sbe_bad_unit = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget Estimate", "Revised Estimate", "Actual"],
            "printed_grand_total": {"be": 100.0, "re": 120.0, "actual": 110.0},
            "rows": [{
                "page": 1,
                "label": "Major Head 2055 Police",
                "be": 100.0,
                "re": 120.0,
                "actual": 110.0,
                "unit": "billion",
                "verbatim_quote": "Major Head 2055 Police 100.00 120.00 110.00"
            }]
        });
        let res_sbe_bad = verify_document_extraction(
            &sbe_bad_unit,
            &sbe_pages,
            &json!({
                "document_type": "union_budget_sbe",
                "expected_sha256": SHA_A,
                "required_fields": ["label", "unit"]
            }),
        );
        assert!(
            !res_sbe_bad.accepted,
            "VB2-AWD-M22 must reject ungrounded unit='billion' on (In ₹ Crores) SBE page"
        );
        let mut sbe_rupees = sbe_bad_unit.clone();
        sbe_rupees["rows"][0]["unit"] = json!("rupees");
        assert!(
            !verify_document_extraction(
                &sbe_rupees,
                &sbe_pages,
                &json!({
                    "document_type": "union_budget_sbe",
                    "expected_sha256": SHA_A,
                    "required_fields": ["label", "unit"]
                })
            )
            .accepted,
            "VB2-AWD-M22 must reject unit='rupees' on (In ₹ Crores) SBE page"
        );
        let mut sbe_ok = sbe_bad_unit;
        sbe_ok["rows"][0]["unit"] = json!("crore");
        let res_sbe_ok = verify_document_extraction(
            &sbe_ok,
            &sbe_pages,
            &json!({
                "document_type": "union_budget_sbe",
                "expected_sha256": SHA_A,
                "required_fields": ["label", "unit"]
            }),
        );
        assert!(
            res_sbe_ok.accepted,
            "valid unit='crore' on (In ₹ Crores) SBE page must pass: {:?}",
            res_sbe_ok.errors
        );
    }

    #[test]
    fn wave3_w3_awd_h11_and_m04_unscaled_currency_and_direct_budget_unit_grounding() {
        // W3-AWD-H11: has_unscaled_currency_figure must NOT falsely match thousand-scale headers,
        // compound `hundred crore`/`hundred lakh`, or `'000` / `000s` thousand suffixes.
        assert!(!has_unscaled_currency_figure(
            "Statement of Expenditure (Rs. 000)\nRoad Construction 500.00"
        ));
        assert!(!has_unscaled_currency_figure(
            "Statement of Expenditure (Rs. 000s)\nRoad Construction 500.00"
        ));
        assert!(!has_unscaled_currency_figure(
            "Statement of Expenditure (₹ 000)\nRoad Construction 500.00"
        ));
        assert!(!has_unscaled_currency_figure(
            "Defence Outlay Rs. 5 hundred crore"
        ));
        assert!(!has_unscaled_currency_figure(
            "Grant Assistance Rs. 10 hundred lakh"
        ));
        assert!(!has_unscaled_currency_figure("Road Repair Rs. 50 '000"));
        assert!(!has_unscaled_currency_figure("Road Repair Rs. 50 ’000"));
        assert!(!has_unscaled_currency_figure("Road Repair Rs. 50 000s"));
        assert!(!has_unscaled_currency_figure("Road Repair Rs. 50 ('000)"));

        // Legitimate plain-rupee figures must still return true.
        assert!(has_unscaled_currency_figure("Fine paid Rs. 50,000"));
        assert!(has_unscaled_currency_figure(
            "Statement of Expenditure (Rs. 000)\nFine paid Rs. 250"
        ));
        assert!(has_unscaled_currency_figure("Fee Rs. 5 hundred only"));
        assert!(has_unscaled_currency_figure("Payment Rs. 50'000"));

        // End-to-end W3-AWD-H11 generalized extraction deflation bypasses must be rejected.
        let mut p_000 = BTreeMap::new();
        p_000.insert(
            1,
            "Statement of Expenditure (Rs. 000)\nRoad Construction 500.00\nGrand Total 500.00\n"
                .to_string(),
        );
        let sub_000_rupees = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Road Construction",
                "amount_printed": 500.0,
                "unit": "rupees",
                "amount_inr": 500.0,
                "verbatim_quote": "Road Construction 500.00"
            }]
        });
        assert!(
            !verify_document_extraction(
                &sub_000_rupees,
                &p_000,
                &json!({"document_type": "audit_table", "expected_sha256": SHA_A})
            )
            .accepted,
            "W3-AWD-H11 must reject unit='rupees' under (Rs. 000) header"
        );

        let mut p_hc = BTreeMap::new();
        p_hc.insert(
            1,
            "Annual Defence Review 2025\nDefence Outlay Rs. 5 hundred crore\n".to_string(),
        );
        let sub_hc_rupees = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Defence Outlay",
                "amount_printed": 5.0,
                "unit": "rupees",
                "amount_inr": 5.0,
                "verbatim_quote": "Defence Outlay Rs. 5 hundred crore"
            }]
        });
        assert!(
            !verify_document_extraction(
                &sub_hc_rupees,
                &p_hc,
                &json!({"document_type": "audit_table", "expected_sha256": SHA_A})
            )
            .accepted,
            "W3-AWD-H11 must reject unit='rupees' on 'Rs. 5 hundred crore'"
        );

        let mut p_apos = BTreeMap::new();
        p_apos.insert(
            1,
            "District Works Register 2025\nRoad Repair Rs. 50 '000\n".to_string(),
        );
        let sub_apos_rupees = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Road Repair",
                "amount_printed": 50.0,
                "unit": "rupees",
                "amount_inr": 50.0,
                "verbatim_quote": "Road Repair Rs. 50 '000"
            }]
        });
        assert!(
            !verify_document_extraction(
                &sub_apos_rupees,
                &p_apos,
                &json!({"document_type": "audit_table", "expected_sha256": SHA_A})
            )
            .accepted,
            "W3-AWD-H11 must reject unit='rupees' on \"Rs. 50 '000\""
        );

        // W3-AWD-M04: public `verify_budget_extraction` (called directly by Hub) must enforce
        // SBE `rows[*].unit` scale grounding identically to `verify_document_extraction`.
        let mut sbe_pages = BTreeMap::new();
        sbe_pages.insert(
            1,
            "Demand No. 51 Ministry of Home Affairs\nStatement of Budget Estimates (In ₹ Crores)\nMajor Head | Budget Estimate | Revised Estimate | Actual\nMajor Head 2055 Police 100.00 120.00 110.00\nGrand Total 100.00 120.00 110.00\n".to_string(),
        );
        let sbe_ctx = json!({
            "document_type": "union_budget_sbe",
            "expected_sha256": SHA_A
        });
        let sbe_billion = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget Estimate", "Revised Estimate", "Actual"],
            "printed_grand_total": {"be": 100.0, "re": 120.0, "actual": 110.0},
            "rows": [{
                "page": 1,
                "label": "Major Head 2055 Police",
                "be": 100.0,
                "re": 120.0,
                "actual": 110.0,
                "unit": "billion",
                "verbatim_quote": "Major Head 2055 Police 100.00 120.00 110.00"
            }]
        });
        let res_direct_billion = verify_budget_extraction(&sbe_billion, &sbe_pages, &sbe_ctx);
        assert!(
            !res_direct_billion.accepted,
            "W3-AWD-M04 direct verify_budget_extraction must reject ungrounded unit='billion'"
        );
        let mut sbe_rupees = sbe_billion.clone();
        sbe_rupees["rows"][0]["unit"] = json!("rupees");
        let res_direct_rupees = verify_budget_extraction(&sbe_rupees, &sbe_pages, &sbe_ctx);
        assert!(
            !res_direct_rupees.accepted,
            "W3-AWD-M04 direct verify_budget_extraction must reject unit='rupees' under (In ₹ Crores)"
        );
        let mut sbe_crore = sbe_billion;
        sbe_crore["rows"][0]["unit"] = json!("crore");
        let res_direct_crore = verify_budget_extraction(&sbe_crore, &sbe_pages, &sbe_ctx);
        assert!(
            res_direct_crore.accepted,
            "W3-AWD-M04 direct verify_budget_extraction must accept grounded unit='crore': {:?}",
            res_direct_crore.errors
        );
    }

    #[test]
    fn normalize_reading_rows_allows_explicit_null_optional_fields_and_benign_aliases_pr270() {
        let mut with_nulls = json!({
            "no_qualifying_records": null,
            "page": null,
            "evidence_page": null,
            "records": null,
            "sections": [],
            "findings": null,
            "rows": [{
                "page": null,
                "label": "District A",
                "count": 12
            }]
        });
        assert!(
            normalize_reading_rows(&mut with_nulls).is_ok(),
            "explicit null optional fields and benign empty aliases must be accepted"
        );
        assert!(with_nulls.get("records").is_none());
        assert!(with_nulls.get("sections").is_none());

        // `rows: null` allowed when `no_qualifying_records: true`, still rejected otherwise.
        let mut neg_null_rows = json!({
            "no_qualifying_records": true,
            "rows": null,
            "page": null,
            "evidence_page": 2
        });
        assert!(normalize_reading_rows(&mut neg_null_rows).is_ok());

        let mut pos_null_rows = json!({
            "no_qualifying_records": false,
            "rows": null
        });
        assert!(normalize_reading_rows(&mut pos_null_rows).is_err());

        // Non-empty alias alongside `rows` is still rejected as ambiguous.
        let mut hidden = json!({
            "rows": [],
            "records": [{"label": "Hidden"}]
        });
        assert!(normalize_reading_rows(&mut hidden).is_err());

        // Non-null invalid values for optional fields are still rejected.
        let mut bad_page = json!({"rows": [{"label": "A", "page": 0}]});
        assert!(normalize_reading_rows(&mut bad_page).is_err());
        let mut bad_flag = json!({"no_qualifying_records": "yes", "rows": []});
        assert!(normalize_reading_rows(&mut bad_flag).is_err());
    }

    #[test]
    fn try_amount_unit_cell_handles_parenthesized_plurals_delimiters_backtick_and_hindi_pr325() {
        for (unit, expected) in [
            ("Lakh(s)", 1e5),
            ("Crore(s)", 1e7),
            ("Rs. in Lakh(s)", 1e5),
            ("Rs. in Crore(s)", 1e7),
            ("Thousands (000)", 1e3),
            ("Rs. in Thousands (000)", 1e3),
            ("Rs. in Thousands ('000)", 1e3),
            ("Rs. `000", 1e3),
            ("(`000)", 1e3),
            ("Amount (Rs./Crore)", 1e7),
            ("Rs. - Lakh", 1e5),
            ("INR - Crores", 1e7),
            ("Rs. in Lakh,", 1e5),
            ("करोड़ में", 1e7),
            ("लाख में", 1e5),
            ("₹ लाख में", 1e5),
            ("हज़ार में", 1e3),
            ("Rs. in lakh crore", 1e12),
            ("Amount (Rs./Lakh Crore)", 1e12),
            ("Rs. in thousand crore", 1e10),
            ("Rs. in hundred crore", 1e9),
            ("Rs. in hundred lakh", 1e7),
        ] {
            assert_eq!(
                try_amount_unit_cell(unit),
                Some(expected),
                "expected {expected} for unit {unit:?}"
            );
        }
        // Negative controls must still fail closed.
        for bad in [
            "USD in millions",
            "INR per day",
            "crore / lakh",
            "Rs. in lakh/crore",
            "lakh/crore",
            "thousand/lakh",
            "thousand/crore",
            "crore/lakh",
            "Rs. in hundred/crore",
            "Rs. 50,000",
            "Rs. 0.000",
            "INR (s)",
        ] {
            assert_eq!(
                try_amount_unit_cell(bad),
                None,
                "invalid unit must remain None: {bad:?}"
            );
        }
    }

    #[test]
    fn ver01_printed_grand_total_rejects_whitespace_key_shadowing_and_empty_keys() {
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Demand No. 51 Ministry of Home Affairs\n\
             Statement of Budget Estimates (In ₹ Crores)\n\
             Major Head | Budget Estimate\n\
             Major Head 2055 Police 100.00\n\
             Grand Total 100.00\n"
                .to_string(),
        );
        let sbe_ctx = json!({
            "document_type": "union_budget_sbe",
            "expected_sha256": SHA_A,
            "expected_grand_total": {"be": 100.0}
        });
        let sbe_shadow = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget Estimate"],
            "printed_grand_total": {"be": 999_999.0, "be ": 100.0},
            "rows": [{
                "page": 1,
                "label": "Major Head 2055 Police",
                "be": 100.0,
                "verbatim_quote": "Major Head 2055 Police 100.00"
            }]
        });
        let res_sbe = verify_budget_extraction(&sbe_shadow, &pages, &sbe_ctx);
        assert!(
            !res_sbe.accepted,
            "VER-01: SBE printed_grand_total whitespace key shadowing must be rejected"
        );
        assert_eq!(
            res_sbe.checks.get("vertical_grand_total"),
            Some(&json!("fail"))
        );

        let gen_ctx = json!({
            "document_type": "audit_table",
            "expected_sha256": SHA_A,
            "expected_grand_total": {"be": 100.0}
        });
        let gen_shadow = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "printed_grand_total": {"be": 999_999.0, "be ": 100.0},
            "rows": [{
                "page": 1,
                "label": "Major Head 2055 Police",
                "be": 100.0,
                "verbatim_quote": "Major Head 2055 Police 100.00"
            }]
        });
        let res_gen = verify_document_extraction(&gen_shadow, &pages, &gen_ctx);
        assert!(
            !res_gen.accepted,
            "VER-01: generalized printed_grand_total whitespace key shadowing must be rejected"
        );
        assert_eq!(
            res_gen.checks.get("vertical_grand_total"),
            Some(&json!("fail"))
        );

        let gen_blank_key = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "printed_grand_total": {"be": 100.0, "   ": "not-a-number"},
            "rows": [{
                "page": 1,
                "label": "Major Head 2055 Police",
                "be": 100.0,
                "verbatim_quote": "Major Head 2055 Police 100.00"
            }]
        });
        let res_blank = verify_document_extraction(&gen_blank_key, &pages, &gen_ctx);
        assert!(
            !res_blank.accepted,
            "VER-01: whitespace-only printed_grand_total key must be rejected"
        );
        assert_eq!(
            res_blank.checks.get("vertical_grand_total"),
            Some(&json!("fail"))
        );

        let sbe_clean = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget Estimate"],
            "printed_grand_total": {"be": 100.0},
            "rows": [{
                "page": 1,
                "label": "Major Head 2055 Police",
                "be": 100.0,
                "verbatim_quote": "Major Head 2055 Police 100.00"
            }]
        });
        let res_ok = verify_budget_extraction(&sbe_clean, &pages, &sbe_ctx);
        assert!(
            res_ok.accepted,
            "clean printed_grand_total must pass: {:?}",
            res_ok.errors
        );
    }

    #[test]
    fn ver02_required_fields_reject_punctuation_only_and_non_string_values() {
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "State Audit Report 2025\n\
             Kerala Infrastructure Board Rs. 50.00 crore allocated\n"
                .to_string(),
        );
        let ctx = json!({
            "document_type": "audit_table",
            "expected_sha256": SHA_A,
            "required_fields": ["label", "entity_name", "amount_printed"],
            "numeric_fields": ["amount_printed"]
        });
        for (desc, bad_label, bad_entity) in [
            (
                "punctuation-only label & entity",
                json!("???"),
                json!("???"),
            ),
            (
                "PUNCT_NORM_RE-preserved dot label & slash entity",
                json!("."),
                json!("/"),
            ),
            (
                "PUNCT_NORM_RE-preserved hyphen label & underscore entity",
                json!("-"),
                json!("_"),
            ),
            (
                "PUNCT_NORM_RE-preserved symbol-only label & entity",
                json!("₹"),
                json!("%"),
            ),
            (
                "asterisk-only entity",
                json!("Kerala Infrastructure Board"),
                json!("***"),
            ),
            (
                "array entity_name",
                json!("Kerala Infrastructure Board"),
                json!(["Fabricated Agency"]),
            ),
            (
                "bool entity_name",
                json!("Kerala Infrastructure Board"),
                json!(true),
            ),
            (
                "object entity_name",
                json!("Kerala Infrastructure Board"),
                json!({"name": "Fabricated"}),
            ),
            (
                "numeric entity_name",
                json!("Kerala Infrastructure Board"),
                json!(50),
            ),
        ] {
            let sub = json!({
                "document_sha256": SHA_A,
                "page": 1,
                "rows": [{
                    "page": 1,
                    "label": bad_label,
                    "entity_name": bad_entity,
                    "amount_printed": 50.0,
                    "unit": "crore",
                    "verbatim_quote": "Kerala Infrastructure Board Rs. 50.00 crore allocated"
                }]
            });
            let res = verify_document_extraction(&sub, &pages, &ctx);
            assert!(!res.accepted, "VER-02 generalized must reject {desc}");
            assert_eq!(res.checks.get("schema_fields"), Some(&json!("fail")));
        }

        // Legitimate symbol-only `unit` values (`"₹"`, `"%"`) must remain accepted (`VER-02`).
        let mut sym_pages = BTreeMap::new();
        sym_pages.insert(
            1,
            "State Audit Report 2025\n\
             Kerala Infrastructure Board ₹ 50 allocated (12% utilization)\n"
                .to_string(),
        );
        let rupee_sym_ctx = json!({
            "document_type": "audit_table",
            "expected_sha256": SHA_A,
            "required_fields": ["label", "entity_name", "amount_printed", "unit"],
            "numeric_fields": ["amount_printed"]
        });
        let rupee_sym_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Kerala Infrastructure Board",
                "entity_name": "Kerala Infrastructure Board",
                "amount_printed": 50.0,
                "unit": "₹",
                "verbatim_quote": "Kerala Infrastructure Board ₹ 50 allocated (12% utilization)"
            }]
        });
        let res_rupee_sym = verify_document_extraction(&rupee_sym_sub, &sym_pages, &rupee_sym_ctx);
        assert!(
            res_rupee_sym.accepted,
            "VER-02 legitimate symbol unit '₹' must pass: {:?}",
            res_rupee_sym.errors
        );

        let pct_sym_ctx = json!({
            "document_type": "audit_table",
            "expected_sha256": SHA_A,
            "required_fields": ["label", "entity_name", "utilization_pct", "unit"],
            "numeric_fields": ["utilization_pct"]
        });
        let pct_sym_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Kerala Infrastructure Board",
                "entity_name": "Kerala Infrastructure Board",
                "utilization_pct": 12.0,
                "unit": "%",
                "verbatim_quote": "Kerala Infrastructure Board ₹ 50 allocated (12% utilization)"
            }]
        });
        let res_pct_sym = verify_document_extraction(&pct_sym_sub, &sym_pages, &pct_sym_ctx);
        assert!(
            res_pct_sym.accepted,
            "VER-02 legitimate symbol unit '%' must pass: {:?}",
            res_pct_sym.errors
        );

        // SBE dispatch path must also reject punctuation-only and non-string required_fields.
        let mut sbe_pages = BTreeMap::new();
        sbe_pages.insert(
            1,
            "Demand No. 10 Kerala Public Works\n\
             Statement of Budget Estimates (In ₹ Crores)\n\
             Major Head | Budget Estimate\n\
             Major Head 2055 Kerala Police 50.00\n\
             Grand Total 50.00\n"
                .to_string(),
        );
        let sbe_ctx = json!({
            "document_type": "union_budget_sbe",
            "expected_sha256": SHA_A,
            "required_fields": ["entity_name"]
        });
        for (desc, bad_entity) in [
            ("punctuation-only", json!("???")),
            ("slash-only", json!("/")),
            ("dot-only", json!(".")),
            ("array", json!(["Fabricated Agency"])),
            ("bool", json!(true)),
        ] {
            let sbe_sub = json!({
                "document_sha256": SHA_A,
                "page": 1,
                "column_headers": ["Budget Estimate"],
                "printed_grand_total": {"be": 50.0},
                "rows": [{
                    "page": 1,
                    "label": "Major Head 2055 Kerala Police",
                    "entity_name": bad_entity,
                    "be": 50.0,
                    "verbatim_quote": "Major Head 2055 Kerala Police 50.00"
                }]
            });
            let res = verify_document_extraction(&sbe_sub, &sbe_pages, &sbe_ctx);
            assert!(!res.accepted, "VER-02 SBE dispatch must reject {desc}");
        }
    }

    #[test]
    fn ver03_text_grounding_blocks_stopword_dilution_and_substring_spoofing() {
        let mut pages_kerala = BTreeMap::new();
        pages_kerala.insert(
            1,
            "Annual Audit Statement 2025\n\
             State Government of Kerala allocated 50.00 crore\n\
             Department of the Government of Kerala allocated 75.00 crore\n"
                .to_string(),
        );
        let ctx = json!({
            "document_type": "audit_table",
            "expected_sha256": SHA_A,
            "required_fields": ["label", "entity_name", "amount_printed"],
            "numeric_fields": ["amount_printed"]
        });

        let spoof_bihar = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Kerala allocation",
                "entity_name": "State Government of Bihar",
                "amount_printed": 50.0,
                "unit": "crore",
                "verbatim_quote": "State Government of Kerala allocated 50.00 crore"
            }]
        });
        assert!(
            !verify_document_extraction(&spoof_bihar, &pages_kerala, &ctx).accepted,
            "VER-03 must reject stopword-diluted 'State Government of Bihar' on Kerala page"
        );

        let spoof_dept_bihar = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Kerala allocation",
                "entity_name": "Department of the Government of Bihar",
                "amount_printed": 75.0,
                "unit": "crore",
                "verbatim_quote": "Department of the Government of Kerala allocated 75.00 crore"
            }]
        });
        assert!(
            !verify_document_extraction(&spoof_dept_bihar, &pages_kerala, &ctx).accepted,
            "VER-03 must reject 'Department of the Government of Bihar' on Kerala page"
        );

        let mut pages_goal = BTreeMap::new();
        pages_goal.insert(
            1,
            "Annual Progress Report 2025\n\
             Target goal achieved in Kerala: 50.00 crore\n"
                .to_string(),
        );
        let spoof_goa = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "Target goal achieved",
                "entity_name": "Goa",
                "amount_printed": 50.0,
                "unit": "crore",
                "verbatim_quote": "Target goal achieved in Kerala: 50.00 crore"
            }]
        });
        assert!(
            !verify_document_extraction(&spoof_goa, &pages_goal, &ctx).accepted,
            "VER-03 must reject substring-spoofed 'Goa' matching inside 'goal'"
        );

        // Legitimate Kerala entity still passes cleanly.
        let valid_kerala = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "State Government of Kerala",
                "entity_name": "State Government of Kerala",
                "amount_printed": 50.0,
                "unit": "crore",
                "verbatim_quote": "State Government of Kerala allocated 50.00 crore"
            }]
        });
        let res_ok = verify_document_extraction(&valid_kerala, &pages_kerala, &ctx);
        assert!(
            res_ok.accepted,
            "VER-03 legitimate Kerala entity must pass: {:?}",
            res_ok.errors
        );

        // SBE label grounding must also enforce word boundaries ("Goa" must not match "goal").
        let mut sbe_pages = BTreeMap::new();
        sbe_pages.insert(
            1,
            "Demand No. 12 Performance Statement\n\
             Budget Estimate\n\
             Target goal achieved 100.00\n\
             Grand Total 100.00\n"
                .to_string(),
        );
        let sbe_goa = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget Estimate"],
            "printed_grand_total": {"be": 100.0},
            "rows": [{
                "page": 1,
                "label": "Goa",
                "be": 100.0,
                "verbatim_quote": "Target goal achieved 100.00"
            }]
        });
        assert!(
            !verify_budget_extraction(
                &sbe_goa,
                &sbe_pages,
                &json!({"document_type": "union_budget_sbe", "expected_sha256": SHA_A})
            )
            .accepted,
            "VER-03 SBE label grounding must reject 'Goa' matching 'goal'"
        );
    }

    #[test]
    fn ver08_rows_explicit_null_page_falls_through_to_default_page() {
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "District Statistics Table 2025\n\
             Budget Estimate\n\
             District Alpha 12\n\
             Grand Total 12\n"
                .to_string(),
        );
        let gen_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": null,
                "label": "District Alpha",
                "count": 12,
                "verbatim_quote": "District Alpha 12"
            }]
        });
        let res_gen = verify_document_extraction(
            &gen_sub,
            &pages,
            &json!({"document_type": "audit_table", "expected_sha256": SHA_A}),
        );
        assert!(
            res_gen.accepted,
            "VER-08 generalized verifier must allow rows[*].page: null fallthrough: {:?}",
            res_gen.errors
        );

        let sbe_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Budget Estimate"],
            "printed_grand_total": {"be": 12.0},
            "rows": [{
                "page": null,
                "label": "District Alpha",
                "be": 12.0,
                "verbatim_quote": "District Alpha 12"
            }]
        });
        let res_sbe = verify_budget_extraction(
            &sbe_sub,
            &pages,
            &json!({"document_type": "union_budget_sbe", "expected_sha256": SHA_A}),
        );
        assert!(
            res_sbe.accepted,
            "VER-08 SBE verifier must allow rows[*].page: null fallthrough: {:?}",
            res_sbe.errors
        );

        let mut bad_zero = gen_sub;
        bad_zero["rows"][0]["page"] = json!(0);
        assert!(
            !verify_document_extraction(
                &bad_zero,
                &pages,
                &json!({"document_type": "audit_table", "expected_sha256": SHA_A})
            )
            .accepted,
            "VER-08 invalid rows[*].page: 0 must remain rejected"
        );
    }

    #[test]
    fn ver09_unit_multiplier_and_devanagari_sau_compound_scales() {
        for bad_unit in [
            "Rs. in lakh/crore",
            "Rs. in thousand/crore",
            "USD million",
            "$ 10 million",
            "EUR lakh",
            "GBP thousand",
            "Rs. in crore ('000)",
        ] {
            assert_eq!(
                try_unit_to_inr_multiplier(bad_unit),
                None,
                "VER-09 must reject ambiguous/foreign unit {bad_unit:?}"
            );
        }
        assert_eq!(try_unit_to_inr_multiplier("Rs. in lakh-crore"), Some(1e12));
        assert_eq!(
            try_unit_to_inr_multiplier("Rs. in hundred-crore"),
            Some(1e9)
        );
        assert_eq!(try_unit_to_inr_multiplier("सौ करोड़"), Some(1e9));
        assert_eq!(try_unit_to_inr_multiplier("सौ लाख"), Some(1e7));
        assert_eq!(
            try_unit_to_inr_multiplier("Thousands ('000)"),
            Some(1_000.0)
        );

        let sau_crore_scales = extract_scale_multipliers_in_text("रक्षा व्यय Rs. 5 सौ करोड़");
        assert!(sau_crore_scales.contains(&1_000_000_000.0_f64.to_bits()));
        assert!(!sau_crore_scales.contains(&10_000_000.0_f64.to_bits()));

        let sau_lakh_scales = extract_scale_multipliers_in_text("अनुदान Rs. 10 सौ लाख");
        assert!(sau_lakh_scales.contains(&10_000_000.0_f64.to_bits()));
        assert!(!sau_lakh_scales.contains(&100_000.0_f64.to_bits()));

        let mut hi_pages = BTreeMap::new();
        hi_pages.insert(
            1,
            "वार्षिक रक्षा समीक्षा 2025\nरक्षा व्यय Rs. 5 सौ करोड़\n".to_string(),
        );
        let ctx = json!({"document_type": "audit_table", "expected_sha256": SHA_A});
        let valid_hi = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "रक्षा व्यय",
                "amount_printed": 5.0,
                "unit": "सौ करोड़",
                "amount_inr": 5_000_000_000.0,
                "verbatim_quote": "रक्षा व्यय Rs. 5 सौ करोड़"
            }]
        });
        let res_ok = verify_document_extraction(&valid_hi, &hi_pages, &ctx);
        assert!(
            res_ok.accepted,
            "VER-09 Hindi 'सौ करोड़' must be grounded on page: {:?}",
            res_ok.errors
        );

        let deflated_hi = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "label": "रक्षा व्यय",
                "amount_printed": 5.0,
                "unit": "करोड़",
                "amount_inr": 50_000_000.0,
                "verbatim_quote": "रक्षा व्यय Rs. 5 सौ करोड़"
            }]
        });
        assert!(
            !verify_document_extraction(&deflated_hi, &hi_pages, &ctx).accepted,
            "VER-09 100x-deflated 'करोड़' must be rejected when page prints 'सौ करोड़'"
        );

        // VER-09: Devanagari nukta (`U+093C`) in `"हज़ार"` / `"हज़ार करोड़"` must NOT terminate
        // word scanning in `has_unscaled_currency_figure`, so `unit: "rupees"` cannot bypass
        // scale checks on `"Rs. 50 हज़ार"` / `"Rs. 50 हज़ार करोड़"`.
        assert!(!has_unscaled_currency_figure("अनुदान Rs. 50 हज़ार"));
        assert!(!has_unscaled_currency_figure("अनुदान Rs. 50 हज़ार करोड़"));
        assert!(has_unscaled_currency_figure("शुल्क Rs. 50 मात्र"));

        for scaled_quote in ["अनुदान Rs. 50 हज़ार", "अनुदान Rs. 50 हज़ार करोड़"]
        {
            let mut hazar_pages = BTreeMap::new();
            hazar_pages.insert(1, format!("वार्षिक समीक्षा 2025\n{scaled_quote}\n"));
            let rupees_bypass = json!({
                "document_sha256": SHA_A,
                "page": 1,
                "rows": [{
                    "page": 1,
                    "label": "अनुदान",
                    "amount_printed": 50.0,
                    "unit": "rupees",
                    "amount_inr": 50.0,
                    "verbatim_quote": scaled_quote
                }]
            });
            assert!(
                !verify_document_extraction(&rupees_bypass, &hazar_pages, &ctx).accepted,
                "VER-09 unit='rupees' must be rejected against {scaled_quote:?}"
            );
        }
    }

    #[test]
    fn ver12_eci_state_null_and_allows_empty_reading_default_doc_type() {
        // Omitted or empty document_type defaults to union_budget_sbe in parse_options, so
        // allows_empty_reading must return false for parity.
        assert!(!allows_empty_reading(json!({}).as_object().unwrap()));
        assert!(!allows_empty_reading(
            json!({"context": {"reading": {"document_type": ""}}})
                .as_object()
                .unwrap()
        ));

        // Explicit eci_state: null is unscoped (allows_empty_reading = true), while non-null
        // eci_state is scoped (allows_empty_reading = false).
        assert!(allows_empty_reading(
            json!({"context": {"reading": {
                "document_type": ECI_SEGMENT_REPORT,
                "eci_state": null
            }}})
            .as_object()
            .unwrap()
        ));
        assert!(!allows_empty_reading(
            json!({"context": {"reading": {
                "document_type": ECI_SEGMENT_REPORT,
                "eci_state": "Goa"
            }}})
            .as_object()
            .unwrap()
        ));

        // Unscoped ECI context with explicit `"eci_state": null` must NOT activate scoped mode
        // with `Some("")` or reject valid ECI rows.
        let mut eci_pages = BTreeMap::new();
        eci_pages.insert(
            1,
            "State: Goa\n\
             PC:- North Goa\n\
             Mandrem 100 110 0 210 1 0 0 1 2 0 2 213 150\n\
             PC:- North Goa 100 110 0 210 1 0 0 1 2 0 2 213 150\n"
                .to_string(),
        );
        let eci_ctx = json!({
            "document_type": ECI_SEGMENT_REPORT,
            "expected_sha256": SHA_A,
            "eci_state": null,
            "required_fields": ["label", "state", "parliamentary_constituency", "total_electors"],
            "numeric_fields": ["total_electors"]
        });
        let eci_sub = json!({
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [{
                "page": 1,
                "state": "Goa",
                "parliamentary_constituency": "North Goa",
                "label": "Mandrem",
                "total_electors": 213,
                "verbatim_quote": "Mandrem 100 110 0 210 1 0 0 1 2 0 2 213 150"
            }]
        });
        let res_eci = verify_document_extraction(&eci_sub, &eci_pages, &eci_ctx);
        assert!(
            res_eci.accepted,
            "VER-12: eci_state: null must not reject valid unscoped ECI rows: {:?}",
            res_eci.errors
        );
    }
}
