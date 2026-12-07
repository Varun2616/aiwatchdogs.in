//! Deterministic zero-cost verifier for AI-extracted public document tables (R1).
//!
//! Verifies both Union Budget SBE tables (`verify_budget_extraction`) and generalized
//! public-record extractions (`verify_document_extraction`) with NUL-stripping, DPDP PII &
//! BNS Sec 356 neutrality checks, column-header anchoring, vertical Grand Total closure,
//! horizontal triple checks, cross-line figure-mixing anti-spoofing, contextual scale-unit
//! grounding, and seeded golden calibration.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

use aiwatchdogs_core::safety::{scan_forbidden_terms, scrub_pii_in_value_with_tags};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::VerificationOutcome;

pub const DEFAULT_ABS_TOLERANCE: f64 = 0.05;
pub const DEFAULT_REL_TOLERANCE: f64 = 0.001;
pub(crate) const MAX_EXTRACTION_ROWS: usize = 5000;
pub(crate) const MAX_FORBIDDEN_TERM_SCAN_DEPTH: usize = 32;

static WS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").expect("valid WS_RE"));
static PUNCT_NORM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^\w.%₹/-]+").expect("valid PUNCT_NORM_RE"));
static SHA256_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").expect("valid SHA256_RE"));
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
    "india",
    "govt",
    "government",
    "ministry",
    "department",
    "dept",
    "office",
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
        .filter(|w| w.len() >= 3)
        .collect();
    if title_words.is_empty() {
        return false;
    }
    let title_matches_entity = norm_title == entity_norm
        || (!norm_title.is_empty()
            && entity_norm.contains(norm_title.as_str())
            && norm_title.len() >= 3)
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

pub(crate) fn strip_nul_chars_value(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(s.replace('\0', "")),
        Value::Array(arr) => Value::Array(arr.iter().map(strip_nul_chars_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.replace('\0', ""), strip_nul_chars_value(v));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub(crate) fn norm_text(text: &str) -> String {
    let collapsed = WS_RE.replace_all(text.trim(), " ").to_lowercase();
    let cleaned = PUNCT_NORM_RE.replace_all(&collapsed, " ");
    WS_RE.replace_all(cleaned.trim(), " ").into_owned()
}

fn is_meaningful_header(header: &str) -> bool {
    let norm = norm_text(header);
    !norm.is_empty() && norm.chars().any(char::is_alphanumeric)
}

fn round4(val: f64) -> f64 {
    (val * 10_000.0).round() / 10_000.0
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

fn is_valid_comma_grouping(int_part: &str) -> bool {
    let groups: Vec<&str> = int_part.split(',').collect();
    if groups.len() < 2 || groups.iter().any(|g| g.is_empty()) {
        return false;
    }
    let western = (1..=3).contains(&groups[0].len()) && groups[1..].iter().all(|g| g.len() == 3);
    let indian = groups.len() >= 3
        && (1..=2).contains(&groups[0].len())
        && groups[1..groups.len() - 1].iter().all(|g| g.len() == 2)
        && groups[groups.len() - 1].len() == 3;
    western || indian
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

/// Extract numeric tokens together with their exact `(start_byte, end_byte, rounded_value)` spans.
///
/// Enforces valid Western (`1,234,567`) / Indian (`12,34,567`) comma grouping (splitting invalid
/// CSV comma runs like `100,60,40` or `2024,500` into distinct figures), supports leading-dot
/// decimals (`.75`, `-.75`) without inflating them or breaking `Rs.50.00`, rejects dotted section
/// chains (`6.3.1.2`), and permits currency prefixes (`Rs`/`INR`) and unit suffixes (`Cr`/`L`/`km`).
pub(crate) fn extract_numeric_token_spans(text: &str) -> Vec<(usize, usize, f64)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out: Vec<(usize, usize, f64)> = Vec::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        let start = i;

        // Determine whether a numeric token begins at `i`.
        let (is_leading_dot, mut j) = if b == b'-' {
            if bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                (false, i + 1)
            } else if bytes.get(i + 1) == Some(&b'.')
                && bytes.get(i + 2).is_some_and(u8::is_ascii_digit)
                && !text[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            {
                (true, i + 2)
            } else {
                i += 1;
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
                b != b'-' && !is_leading_dot && is_allowed_currency_prefix(before)
            }
            Some('.') => !is_leading_dot && is_allowed_currency_prefix(before),
            Some(_) => true,
        };
        if !left_ok {
            i = end;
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

        let raw = &text[start..end];
        let push_parsed =
            |s_off: usize, e_off: usize, slice: &str, out: &mut Vec<(usize, usize, f64)>| {
                if let Ok(f) = slice.replace(',', "").parse::<f64>() {
                    if f.is_finite() {
                        let r = round4(f);
                        let norm_zero = if r == 0.0 { 0.0 } else { r };
                        out.push((s_off, e_off, norm_zero));
                    }
                }
            };

        if raw.contains(',') {
            let body = raw.strip_prefix('-').unwrap_or(raw);
            let int_part = body.split_once('.').map(|(ip, _)| ip).unwrap_or(body);
            // If immediately followed by `,<digit>` (e.g. CSV `100,200.50,300`), or grouping is
            // neither valid Western nor valid Indian, split into separate CSV column numbers!
            let csv_comma_after =
                after.starts_with(',') && after.as_bytes().get(1).is_some_and(u8::is_ascii_digit);
            if !csv_comma_after && is_valid_comma_grouping(int_part) {
                push_parsed(start, end, raw, &mut out);
            } else {
                let mut seg_start = start;
                for piece in raw.split(',') {
                    let seg_end = seg_start + piece.len();
                    if !piece.is_empty() {
                        push_parsed(seg_start, seg_end, piece, &mut out);
                    }
                    seg_start = seg_end + 1;
                }
            }
        } else {
            push_parsed(start, end, raw, &mut out);
        }

        i = end;
    }

    out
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
            let prev_bad =
                start > 0 && (bytes[start - 1].is_ascii_digit() || bytes[start - 1] == b'_');
            let next_bad = end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'_');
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
    // Non-sentence tabular row (no trailing sentence period, non-lowercase start, non-connector ending)
    !trimmed.ends_with('.')
}

/// Boundary-aware normalized quote matcher so `"50.00 Scheme Alpha"` cannot match inside
/// `"-50.00 Scheme Alpha"`, `"150.00 Scheme Alpha"`, `".50 Scheme Alpha"`, or `"50.007"`.
pub(crate) fn norm_quote_matches_text(norm_quote: &str, norm_haystack: &str) -> bool {
    if norm_quote.is_empty() || norm_haystack.is_empty() || !norm_haystack.contains(norm_quote) {
        return false;
    }
    let Some(first) = norm_quote.chars().next() else {
        return false;
    };
    let Some(last) = norm_quote.chars().next_back() else {
        return false;
    };

    let mut search_from = 0usize;
    while let Some(rel_idx) = norm_haystack[search_from..].find(norm_quote) {
        let start = search_from + rel_idx;
        let end = start + norm_quote.len();
        let before = &norm_haystack[..start];
        let after = &norm_haystack[end..];
        let prev_ch = before.chars().next_back();
        let next_ch = after.chars().next();

        let left_ok = if first.is_ascii_digit() {
            let prev_word = prev_ch.is_some_and(|c| c.is_alphanumeric() || c == '_');
            let prev_minus = prev_ch == Some('-');
            let prev_decimal_dot = before.ends_with('.')
                && before[..before.len() - 1]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !c.is_alphabetic());
            !prev_word && !prev_minus && !prev_decimal_dot
        } else if first == '-' {
            !prev_ch.is_some_and(|c| c.is_alphanumeric() || c == '_')
        } else if first.is_alphanumeric() || first == '_' {
            let prev_word = prev_ch.is_some_and(|c| c.is_alphanumeric() || c == '_');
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

        let right_ok = if last.is_alphanumeric() || last == '_' {
            let next_word = next_ch.is_some_and(|c| c.is_alphanumeric() || c == '_');
            let next_dot_digit = after.starts_with('.')
                && after[1..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit());
            !next_word && !next_dot_digit
        } else if last == '.' {
            !next_ch.is_some_and(|c| c.is_ascii_digit())
        } else {
            true
        };

        if left_ok && right_ok {
            return true;
        }
        let step = norm_haystack[start..]
            .chars()
            .next()
            .map(char::len_utf8)
            .unwrap_or(1);
        search_from = start + step;
    }
    false
}

/// Fail-closed recursive BNS Sec 356 forbidden-term scanner for R1 extraction payloads.
///
/// Scans all keys and values up to `MAX_FORBIDDEN_TERM_SCAN_DEPTH` (failing closed above max
/// depth), skipping only direct string values of `rows[*].verbatim_quote` (and top-level
/// `evidence_quote`/`verbatim_quote` when `skip_top_quote` is true for `no_qualifying_records`).
fn scan_r1_forbidden_terms(
    val: &Value,
    depth: usize,
    top_quote_skip_key: Option<&str>,
    allow_row_quote_skip: bool,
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
            let child_row_skip = allow_row_quote_skip && depth == 1;
            for item in arr {
                scan_r1_forbidden_terms(item, depth + 1, None, child_row_skip, out);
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
                if allow_row_quote_skip && depth == 2 && k == "verbatim_quote" && v.is_string() {
                    continue;
                }
                let next_row_skip = depth == 0 && k == "rows";
                scan_r1_forbidden_terms(v, depth + 1, None, next_row_skip, out);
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
            let cleaned = s
                .trim()
                .replace([',', '₹'], "")
                .replace("Rs.", "")
                .replace("Rs", "");
            let trimmed = cleaned.trim();
            if matches!(
                trimmed,
                "" | "-" | "—" | "–" | "nil" | "Nil" | "NIL" | "…" | "..."
            ) {
                return Some(0.0);
            }
            trimmed.parse::<f64>().ok().filter(|f| f.is_finite())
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
    (observed - expected).abs() <= abs_tol.max(expected.abs() * rel_tol)
}

fn scale_token_to_multiplier(tok: &str) -> Option<f64> {
    let raw = tok.trim().trim_end_matches('.');
    match raw {
        "अरब" | "अरबों" => return Some(1_000_000_000.0),
        "करोड़" | "करोड" | "करोड़ों" | "करोडों" => {
            return Some(10_000_000.0)
        }
        "लाख" | "लाखों" => return Some(100_000.0),
        "हजार" | "हज़ार" | "हजारों" | "हज़ारों" => {
            return Some(1_000.0)
        }
        _ => {}
    }
    let low = raw.to_ascii_lowercase();
    if low.starts_with("billion") || low == "bn" {
        Some(1_000_000_000.0)
    } else if low.starts_with("crore") || low.starts_with("cr") {
        Some(10_000_000.0)
    } else if low.starts_with("million") || low == "mn" {
        Some(1_000_000.0)
    } else if low.starts_with("lakh") || low.starts_with("lac") {
        Some(100_000.0)
    } else if low.starts_with("thousand") {
        Some(1_000.0)
    } else {
        None
    }
}

fn has_accounting_dr_cr_context(raw: &str) -> bool {
    if ACCOUNTING_DR_LEDGER_RE.is_match(raw) {
        return true;
    }
    let masked = NON_ACCOUNTING_CREDIT_RE.replace_all(raw, " ");
    ACCOUNTING_DEBIT_CREDIT_RE.is_match(&masked)
}

fn is_devanagari_combining_mark(c: char) -> bool {
    matches!(c, '\u{0900}'..='\u{0903}' | '\u{093A}'..='\u{094F}' | '\u{0951}'..='\u{0957}' | '\u{0962}'..='\u{0963}')
}

fn extract_table_header_scale_multipliers_in_text(text: &str) -> BTreeSet<u64> {
    let mut found = BTreeSet::new();
    for caps in TABLE_HEADER_SCALE_RE.captures_iter(text) {
        let Some(full) = caps.get(0) else { continue };
        let next_alnum = text[full.end()..]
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
    if TABLE_HEADER_THOUSAND_RE.is_match(text) {
        found.insert(1_000.0_f64.to_bits());
    }
    found
}

pub(crate) fn extract_scale_multipliers_in_text(text: &str) -> BTreeSet<u64> {
    let mut found = extract_table_header_scale_multipliers_in_text(text);

    // Unambiguous full scale words
    for caps in TEXT_SCALE_WORD_RE.captures_iter(text) {
        let Some(m) = caps.get(1) else { continue };
        let prev_alpha = text[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphabetic());
        let next_alnum = text[m.end()..]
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
    for caps in DEVANAGARI_SCALE_WORD_RE.captures_iter(text) {
        let Some(m) = caps.get(1) else { continue };
        let prev_word = text[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphabetic() || is_devanagari_combining_mark(c));
        let next_word = text[m.end()..]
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
    if TEXT_THOUSAND_MARKER_RE.is_match(text) {
        found.insert(1_000.0_f64.to_bits());
    }

    // Currency + optional "in" + optional figure + Cr/Crs/Mn/Bn
    for caps in CONTEXTUAL_CURRENCY_ABBREV_RE.captures_iter(text) {
        let Some(m) = caps.get(1) else { continue };
        let next_alnum = text[m.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric());
        if !next_alnum {
            if let Some(mult) = scale_token_to_multiplier(m.as_str()) {
                found.insert(mult.to_bits());
            }
        }
    }

    // Plural "Crs" after a figure (Credit is never plural)
    for caps in CONTEXTUAL_NUM_CRS_RE.captures_iter(text) {
        let Some(m) = caps.get(1) else { continue };
        let next_alnum = text[m.end()..]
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
    if !has_accounting_dr_cr_context(text) {
        for caps in CONTEXTUAL_NUM_CR_NODOT_RE.captures_iter(text) {
            let Some(m) = caps.get(1) else { continue };
            let next_bad = text[m.end()..]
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

/// Strictly parse an Indian currency unit string into its INR multiplier (`None` if unrecognized).
pub fn try_unit_to_inr_multiplier(unit: &str) -> Option<f64> {
    let raw = unit.trim();
    if raw.is_empty() {
        return None;
    }
    let norm = norm_text(raw);
    let tokens: Vec<&str> = norm
        .split(|c: char| c.is_whitespace() || c == '/')
        .map(|t| t.trim_matches(&['.', ',', ';', ':', '(', ')', '[', ']', '{', '}'][..]))
        .filter(|t| !t.is_empty())
        .collect();

    for tok in &tokens {
        for &(prefix, mult) in UNIT_SCALE_MULTIPLIERS {
            let prefix_chars = prefix.chars().count();
            if *tok == prefix || (prefix.is_ascii() && prefix_chars >= 4 && tok.starts_with(prefix))
            {
                return Some(mult);
            }
        }
    }
    // Check Indian statistical thousand markers on raw text (preserving apostrophes, commas, and
    // parentheses so `"Rs. '000"`, `"(in '000)"`, `"(000s)"`, `"Rs. 000"` map to 1_000.0 while
    // plain numbers like `"50,000"` or `"Rs. 50,000"` never false-positive).
    if UNIT_THOUSAND_MARKER_RE.is_match(raw) {
        return Some(1_000.0);
    }
    for tok in &tokens {
        for &prefix in UNIT_BASE_CURRENCY_MARKERS {
            let prefix_chars = prefix.chars().count();
            if *tok == prefix || (prefix.is_ascii() && prefix_chars >= 4 && tok.starts_with(prefix))
            {
                return Some(1.0);
            }
        }
    }
    if raw.contains('₹') {
        return Some(1.0);
    }
    None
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
    for (k, &v) in record {
        as_map.insert(k.clone(), json!(v));
    }
    check_horizontal_triples(&as_map, label_prefix, abs_tol, rel_tol)
}

fn evaluate_golden_calibration(
    rows: &[Value],
    golden_expected: Option<&Value>,
    min_golden_accuracy: Option<f64>,
    abs_tol: f64,
    rel_tol: f64,
    checks: &mut Map<String, Value>,
    errors: &mut Vec<String>,
) -> Option<f64> {
    let exp_rows = golden_expected
        .and_then(Value::as_object)
        .and_then(|o| o.get("rows"))
        .and_then(Value::as_array)?;
    let mut fields_checked = 0usize;
    let mut fields_matched = 0usize;

    for (g_idx, g_val_row) in exp_rows.iter().enumerate() {
        let Some(g_row) = g_val_row.as_object() else {
            continue;
        };
        let sub_row = rows.get(g_idx).and_then(Value::as_object);
        for (k, g_val) in g_row {
            if k == "verbatim_quote" {
                continue;
            }
            fields_checked += 1;
            let Some(s_val) = sub_row.and_then(|sr| sr.get(k)) else {
                continue;
            };
            if let Some(gb) = g_val.as_bool() {
                if s_val.as_bool() == Some(gb) {
                    fields_matched += 1;
                }
                continue;
            }
            if g_val.is_null() {
                if s_val.is_null() {
                    fields_matched += 1;
                }
                continue;
            }
            if let Some(g_num) = strict_golden_float(g_val) {
                if let Some(s_num) = to_float(s_val) {
                    if within_tol(s_num, g_num, abs_tol, rel_tol) {
                        fields_matched += 1;
                    }
                }
            } else {
                if s_val.is_boolean() || s_val.is_null() {
                    continue;
                }
                let gs = g_val
                    .as_str()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| g_val.to_string());
                let ss = s_val
                    .as_str()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| s_val.to_string());
                if norm_text(&ss) == norm_text(&gs) {
                    fields_matched += 1;
                }
            }
        }
    }
    if fields_checked == 0 {
        return None;
    }
    let acc = round4((fields_matched as f64) / (fields_checked as f64));
    if let Some(min_acc) = min_golden_accuracy {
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
        .map(|v| v as usize)
        .unwrap_or(1);
    let max_page = ctx_get(context, "max_page")
        .or_else(|| ctx_get(context, "page_count"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let require_text_verification = ctx_get(context, "require_text_verification")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let golden_expected = ctx_get(context, "golden_expected");
    let min_golden_accuracy = ctx_get(context, "min_golden_accuracy")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());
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
    let mut meta = Map::new();
    meta.insert(
        "verification_mode".into(),
        Value::String(verification_mode.to_string()),
    );
    meta.insert("column_sums".into(), json!(column_sums));
    meta.insert("printed_grand_total".into(), json!(printed_gt));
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

fn parse_pos_page(val: Option<&Value>) -> Option<usize> {
    match val {
        Some(Value::Number(n)) => n.as_u64().filter(|&v| v >= 1).map(|v| v as usize),
        _ => None,
    }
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

pub(crate) fn unwrap_extraction_wrapper(submission: &Value) -> Value {
    if let Some(obj) = submission.as_object() {
        let has_payload_keys = obj.contains_key("rows")
            || obj.contains_key("sections")
            || obj.contains_key("records")
            || obj.contains_key("findings")
            || obj.contains_key("document_sha256")
            || obj.contains_key("no_qualifying_records");
        if !has_payload_keys {
            if let Some(inner) = obj.get("extraction").filter(|v| v.is_object()) {
                return inner.clone();
            }
        }
    }
    submission.clone()
}

/// Deterministically verify an AI-extracted Union Budget SBE table submission.
pub fn verify_budget_extraction(
    submission: &Value,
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

    if !submission.is_object() {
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

    // Strip NUL bytes BEFORE privacy/neutrality/schema checks
    let clean_sub = strip_nul_chars_value(&unwrap_extraction_wrapper(submission));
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

    // 1. Privacy & neutrality lint (fail-closed recursive scan across entire clean_sub)
    let (_, pii_hits) = scrub_pii_in_value_with_tags(&clean_sub);
    let mut forbidden_hits: BTreeSet<String> = BTreeSet::new();
    scan_r1_forbidden_terms(&clean_sub, 0, None, false, &mut forbidden_hits);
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

    // 2. Document digest + page binding
    let sub_sha = sub_obj
        .get("document_sha256")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mut page_no = parse_pos_page(sub_obj.get("page"));
    if page_no.is_none() {
        if let Some(pages_arr) = sub_obj.get("pages").and_then(Value::as_array) {
            page_no = parse_pos_page(pages_arr.first());
        }
    }
    let mut effective_max_page = opts.max_page;
    if let Some(&max_known) = page_texts.keys().filter(|&&k| k >= 1).max() {
        effective_max_page = Some(effective_max_page.map_or(max_known, |m| m.max(max_known)));
    }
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

    if let Some(exp_sha) = &opts.expected_sha256 {
        if sub_sha == *exp_sha {
            checks.insert("document_digest".into(), Value::String("pass".into()));
        } else {
            checks.insert("document_digest".into(), Value::String("fail".into()));
            let exp_pre: String = exp_sha.chars().take(12).collect();
            let got_pre: String = if sub_sha.is_empty() {
                "missing".to_string()
            } else {
                sub_sha.chars().take(12).collect()
            };
            errors.push(format!(
                "document_sha256 mismatch (expected {exp_pre}, got {got_pre})."
            ));
        }
    } else if SHA256_RE.is_match(&sub_sha) {
        checks.insert("document_digest".into(), Value::String("pass".into()));
    } else {
        checks.insert("document_digest".into(), Value::String("fail".into()));
        errors.push("Missing valid 64-char hex 'document_sha256'.".into());
    }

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
            clean_sub,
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
            clean_sub,
        );
    }
    if opts.min_rows > 1 && rows.len() < opts.min_rows {
        errors.push(format!(
            "Expected at least {} extracted leaf rows for this multi-line statement, got {}.",
            opts.min_rows,
            rows.len()
        ));
    }

    // Build normalized text, raw lines, and numeric token tables per page
    let mut raw_pages_lines: BTreeMap<usize, Vec<(String, String)>> = BTreeMap::new();
    let mut norm_pages: BTreeMap<usize, String> = BTreeMap::new();
    let mut page_num_tokens: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
    for (&p_int, raw_p) in page_texts {
        let lines_vec: Vec<(String, String)> = raw_p
            .lines()
            .filter(|ln| !ln.trim().is_empty())
            .map(|ln| (ln.to_string(), norm_text(ln)))
            .collect();
        raw_pages_lines.insert(p_int, lines_vec);
        norm_pages.insert(p_int, norm_text(raw_p));
        page_num_tokens.insert(p_int, extract_numeric_tokens(raw_p));
    }
    let text_backed_pages: BTreeSet<usize> = norm_pages
        .iter()
        .filter_map(|(&p, txt)| (txt.len() >= 20).then_some(p))
        .collect();
    let combined_norm_text = text_backed_pages
        .iter()
        .filter_map(|p| norm_pages.get(p).map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    let has_text_layer = !text_backed_pages.is_empty();
    if opts.require_text_verification && !has_text_layer {
        errors.push(
            "Server-side text verification is required for this document, but no page text layer was loaded.".into(),
        );
    }

    // 3. Column headers anchoring
    let nonempty_hdrs: Vec<String> = sub_obj
        .get("column_headers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|h| match h {
                    Value::String(s) => {
                        let t = s.trim();
                        (!t.is_empty()).then(|| t.to_string())
                    }
                    Value::Null => None,
                    other => {
                        let t = other.to_string();
                        (!t.trim().is_empty()).then(|| t.trim().to_string())
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    if !nonempty_hdrs.is_empty() {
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
                "Column header(s) must contain alphanumeric text, not punctuation-only strings: {}.",
                invalid_hdrs.iter().take(3).copied().collect::<Vec<_>>().join(", ")
            ));
        } else if has_text_layer {
            let missing_hdrs: Vec<&str> = nonempty_hdrs
                .iter()
                .map(String::as_str)
                .filter(|h| !combined_norm_text.contains(&norm_text(h)))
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

    // 4. Vertical Grand Total + Official Anchor + Horizontal checks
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
            match to_float(raw_val) {
                Some(num) => {
                    printed_gt.insert(trimmed_col.to_string(), num);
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

        let row_page = if row.contains_key("page") {
            match parse_pos_page(row.get("page")) {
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
                    *column_sums.entry(col.clone()).or_insert(0.0) += val;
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
        if raw_label.is_empty() || norm_label.is_empty() {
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
        if quote.is_empty() || norm_q.len() < 6 {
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
                        let empty_lines: Vec<(String, String)> = Vec::new();
                        let cand_lines = raw_pages_lines.get(&row_page).unwrap_or(&empty_lines);
                        let matching_line_indices: Vec<usize> = cand_lines
                            .iter()
                            .enumerate()
                            .filter_map(|(li, (_, norm_ln))| {
                                norm_quote_matches_text(&norm_q, norm_ln).then_some(li)
                            })
                            .collect();
                        let matching_lines: Vec<&str> = matching_line_indices
                            .iter()
                            .map(|&li| cand_lines[li].0.as_str())
                            .collect();

                        let mut span_lines: Vec<&str> = Vec::new();
                        let mut spans_multiple_data_rows = false;
                        if matching_lines.is_empty() && !cand_lines.is_empty() {
                            'win: for win_len in [2usize, 3, 4] {
                                if cand_lines.len() < win_len {
                                    continue;
                                }
                                for start_i in 0..=(cand_lines.len() - win_len) {
                                    let joined_norm = cand_lines[start_i..start_i + win_len]
                                        .iter()
                                        .map(|(_, nln)| nln.as_str())
                                        .collect::<Vec<_>>()
                                        .join(" ");
                                    if norm_quote_matches_text(&norm_q, &joined_norm) {
                                        span_lines = cand_lines[start_i..start_i + win_len]
                                            .iter()
                                            .map(|(rln, _)| rln.as_str())
                                            .collect();
                                        break 'win;
                                    }
                                }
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
                                let missing_on_page: Vec<String> = row_nonzero_vals
                                    .iter()
                                    .filter(|(_, val)| !num_present_in_set(*val, page_nums, 0.005))
                                    .map(|(col, val)| format!("{col}={val:.2}"))
                                    .collect();
                                let quote_nums = extract_numeric_tokens(quote);
                                let any_in_quote = row_nonzero_vals
                                    .iter()
                                    .any(|(_, val)| num_present_in_set(*val, &quote_nums, 0.005));

                                let missing_in_line: Vec<String> = if !matching_lines.is_empty() {
                                    let mut best_missing: Option<Vec<String>> = None;
                                    for &li in &matching_line_indices {
                                        let mut single_line_nums =
                                            extract_numeric_tokens(&cand_lines[li].0);
                                        let mut nxt = li + 1;
                                        while nxt < cand_lines.len()
                                            && is_pure_numeric_continuation_line(&cand_lines[nxt].0)
                                        {
                                            single_line_nums
                                                .extend(extract_numeric_tokens(&cand_lines[nxt].0));
                                            nxt += 1;
                                        }
                                        let miss: Vec<String> = row_nonzero_vals
                                            .iter()
                                            .filter(|(_, val)| {
                                                !num_present_in_set(*val, &single_line_nums, 0.005)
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
                                    for raw_ln in &span_lines {
                                        if !SUMMARY_QUOTE_RE.is_match(raw_ln) {
                                            span_nums.extend(extract_numeric_tokens(raw_ln));
                                        }
                                    }
                                    row_nonzero_vals
                                        .iter()
                                        .filter(|(_, val)| {
                                            !num_present_in_set(*val, &span_nums, 0.005)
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

                            if norm_label.len() >= 3 && !norm_q.contains(&norm_label) {
                                let label_words: Vec<&str> = norm_label
                                    .split_whitespace()
                                    .filter(|w| w.len() >= 3)
                                    .collect();
                                if !label_words.is_empty() {
                                    let hits = label_words
                                        .iter()
                                        .filter(|&&w| target_text.contains(w))
                                        .count();
                                    if (hits as f64) / (label_words.len() as f64) < 0.5 {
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

/// Universal deterministic verifier for R1 AI document extractions (SBE + generalized documents).
pub fn verify_document_extraction(
    submission: &Value,
    page_texts: &BTreeMap<usize, String>,
    context: &Value,
) -> VerificationOutcome {
    let opts = parse_options(context);

    // Strip NUL bytes BEFORE dispatching to either SBE or generalized branches!
    let unwrapped_sub = unwrap_extraction_wrapper(submission);
    let clean_sub = if unwrapped_sub.is_object() {
        strip_nul_chars_value(&unwrapped_sub)
    } else {
        unwrapped_sub
    };

    if opts.document_type == "union_budget_sbe" {
        let mut res = verify_budget_extraction(&clean_sub, page_texts, context);
        if !res.accepted || (opts.required_fields.is_empty() && opts.numeric_fields.is_empty()) {
            return res;
        }
        let mut extra_errors = Vec::new();
        if let Some(rows) = clean_sub.get("rows").and_then(Value::as_array) {
            for (idx, row_val) in rows.iter().enumerate() {
                let Some(row) = row_val.as_object() else {
                    continue;
                };
                for req in &opts.required_fields {
                    let missing = match row.get(req) {
                        None | Some(Value::Null) => true,
                        Some(Value::String(s)) => s.trim().is_empty(),
                        _ => false,
                    };
                    if missing {
                        extra_errors.push(format!("rows[{idx}] missing required field '{req}'."));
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
            res.meta
                .insert("verification_mode".into(), Value::String("rejected".into()));
            res.errors = extra_errors;
        }
        return res;
    }

    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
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

    // 1. Privacy & neutrality screening (fail-closed recursive scan across entire clean_sub)
    let is_no_qualifying_sub = sub_obj
        .get("no_qualifying_records")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let top_quote_skip_key = if is_no_qualifying_sub {
        if sub_obj.get("evidence_quote").is_some() {
            Some("evidence_quote")
        } else {
            Some("verbatim_quote")
        }
    } else {
        None
    };
    let (_, pii_cats) = scrub_pii_in_value_with_tags(&clean_sub);
    let mut bad_terms: BTreeSet<String> = BTreeSet::new();
    scan_r1_forbidden_terms(&clean_sub, 0, top_quote_skip_key, false, &mut bad_terms);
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

    // 2. Document digest and page bounds
    let mut effective_max_page = opts.max_page;
    if let Some(&max_known) = page_texts.keys().filter(|&&k| k >= 1).max() {
        effective_max_page = Some(effective_max_page.map_or(max_known, |m| m.max(max_known)));
    }
    let page_num = parse_pos_page(sub_obj.get("page"))
        .or_else(|| parse_pos_page(sub_obj.get("evidence_page")))
        .or_else(|| {
            sub_obj
                .get("pages")
                .and_then(Value::as_array)
                .and_then(|a| parse_pos_page(a.first()))
        });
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

    let sub_sha = sub_obj
        .get("document_sha256")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if let Some(exp) = &opts.expected_sha256 {
        if sub_sha != *exp {
            checks.insert("document_digest".into(), Value::String("fail".into()));
            let got = if sub_sha.is_empty() {
                "<missing>"
            } else {
                &sub_sha
            };
            errors.push(format!(
                "document_sha256 mismatch: expected {exp}, got {got}."
            ));
        } else {
            checks.insert("document_digest".into(), Value::String("pass".into()));
        }
    } else if SHA256_RE.is_match(&sub_sha) {
        checks.insert("document_digest".into(), Value::String("pass".into()));
    } else {
        checks.insert("document_digest".into(), Value::String("fail".into()));
        errors.push("document_sha256 must be a valid 64-character lowercase hex SHA-256.".into());
    }

    // 3. Text layer inspection (per page)
    let mut raw_pages_lines: BTreeMap<usize, Vec<(String, String)>> = BTreeMap::new();
    let mut norm_page_texts: BTreeMap<usize, String> = BTreeMap::new();
    let mut page_num_tokens: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
    let mut page_scale_mults: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    let mut page_header_scale_mults: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    let mut text_backed_pages: BTreeSet<usize> = BTreeSet::new();
    let mut sparse_pages: BTreeSet<usize> = BTreeSet::new();

    for (&p, raw) in page_texts {
        let lines_vec: Vec<(String, String)> = raw
            .lines()
            .filter(|ln| !ln.trim().is_empty())
            .map(|ln| (ln.to_string(), norm_text(ln)))
            .collect();
        raw_pages_lines.insert(p, lines_vec);
        let nt = norm_text(raw);
        let toks = extract_numeric_tokens_with_words(raw);
        if nt.len() >= 20 {
            text_backed_pages.insert(p);
            page_scale_mults.insert(p, extract_scale_multipliers_in_text(raw));
            page_header_scale_mults.insert(p, extract_table_header_scale_multipliers_in_text(raw));
        } else {
            sparse_pages.insert(p);
        }
        norm_page_texts.insert(p, nt);
        page_num_tokens.insert(p, toks);
    }
    let mut doc_header_scales: BTreeSet<u64> = BTreeSet::new();
    for s in page_header_scale_mults.values() {
        doc_header_scales.extend(s.iter().copied());
    }
    let has_text_layer = !text_backed_pages.is_empty();
    if opts.require_text_verification && !has_text_layer {
        errors.push("No extractable text layer available to verify verbatim quotes.".into());
    }

    // Optional column headers check
    if let Some(raw_hdrs) = sub_obj.get("column_headers").and_then(Value::as_array) {
        if !raw_hdrs.is_empty() {
            let clean_headers: Vec<String> = raw_hdrs
                .iter()
                .filter_map(|h| match h {
                    Value::String(s) => {
                        let t = s.trim();
                        (!t.is_empty()).then(|| t.to_string())
                    }
                    Value::Null => None,
                    other => {
                        let t = other.to_string();
                        (!t.trim().is_empty()).then(|| t.trim().to_string())
                    }
                })
                .collect();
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
                    "Column header(s) must contain alphanumeric text, not punctuation-only strings: {}.",
                    invalid_headers.iter().take(3).copied().collect::<Vec<_>>().join(", ")
                ));
            } else if !clean_headers.is_empty() && has_text_layer {
                let combined_norm = text_backed_pages
                    .iter()
                    .filter_map(|p| norm_page_texts.get(p).map(String::as_str))
                    .collect::<Vec<_>>()
                    .join(" ");
                let missing: Vec<&str> = clean_headers
                    .iter()
                    .map(String::as_str)
                    .filter(|h| !combined_norm.contains(&norm_text(h)))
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

    // Optional printed_grand_total check
    let mut printed_gt: BTreeMap<String, f64> = BTreeMap::new();
    if let Some(raw_gt) = sub_obj
        .get("printed_grand_total")
        .and_then(Value::as_object)
    {
        for (k, v) in raw_gt {
            let col = k.trim();
            if col.is_empty() {
                continue;
            }
            match to_float(v) {
                Some(num) => {
                    printed_gt.insert(col.to_string(), num);
                }
                None => errors.push(format!(
                    "printed_grand_total['{col}'] is not a valid finite number ({v})."
                )),
            }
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
        if sub_obj
            .get("rows")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
        {
            checks.insert("schema_fields".into(), Value::String("fail".into()));
            errors.push(
                "no_qualifying_records=true cannot be combined with non-empty 'rows'.".into(),
            );
        }
        let expected_gt_nonzero = opts
            .expected_grand_total
            .is_some_and(|m| m.values().filter_map(to_float).any(|v| v.abs() > 1e-6));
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
        let golden_has_rows = opts
            .golden_expected
            .and_then(Value::as_object)
            .and_then(|o| o.get("rows"))
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty());
        let golden_accuracy = evaluate_golden_calibration(
            &[],
            opts.golden_expected,
            opts.min_golden_accuracy,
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
        let reason_txt = sub_obj
            .get("no_qualifying_reason")
            .or_else(|| sub_obj.get("reason"))
            .or_else(|| sub_obj.get("notes"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if reason_txt.chars().count() < 20 {
            checks.insert("schema_fields".into(), Value::String("fail".into()));
            errors.push(
                "no_qualifying_records=true requires a factual 'no_qualifying_reason' (>= 20 chars) explaining what the document contains."
                    .into(),
            );
        } else if checks.get("schema_fields").and_then(Value::as_str) != Some("fail") {
            checks.insert("schema_fields".into(), Value::String("pass".into()));
        }

        let ev_quote = sub_obj
            .get("evidence_quote")
            .or_else(|| sub_obj.get("verbatim_quote"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let norm_ev_q = norm_text(ev_quote);
        let ev_page = parse_pos_page(sub_obj.get("evidence_page")).or(page_num);
        let mut quote_verified = false;
        if ev_quote.is_empty() || norm_ev_q.len() < 12 {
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
        && sub_obj
            .get("single_record_reason")
            .or_else(|| sub_obj.get("reason"))
            .or_else(|| sub_obj.get("notes"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.trim().chars().count() >= 15);
    let is_single_page_doc =
        effective_max_page == Some(1) || (effective_max_page.is_none() && page_texts.len() == 1);
    let allow_single_row_relaxation = opts.min_rows > 1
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
    let mut horizontal_checked = 0usize;
    let mut horizontal_failed = false;
    let mut seen_col_unit_mults: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    let default_page = page_num.unwrap_or(0);

    for (idx, row_val) in rows_slice.iter().enumerate() {
        let Some(row) = row_val.as_object() else {
            errors.push(format!("rows[{idx}] must be an object."));
            continue;
        };
        let r_page = if row.contains_key("page") {
            match parse_pos_page(row.get("page")) {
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
                        "rows[{idx}].page must be a positive integer (>= 1), got {}.",
                        row.get("page").unwrap_or(&Value::Null)
                    ));
                    default_page
                }
            }
        } else {
            default_page
        };

        let mut label = row
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if label.is_empty() {
            for rf in &opts.required_fields {
                if let Some(cand) = row.get(rf).and_then(Value::as_str).map(str::trim) {
                    if !cand.is_empty() {
                        label = cand.to_string();
                        break;
                    }
                }
            }
        }
        if label.is_empty() {
            errors.push(format!("rows[{idx}] must include a non-empty 'label'."));
        }

        let is_explicit_null_omitted_numeric = |field: &str| -> bool {
            row.get(field) == Some(&Value::Null)
                && num_fields_set.contains(field)
                && field != "amount_printed"
                && field != "amount_inr"
                && !printed_gt.contains_key(field)
                && !expected_gt_keys.contains(field)
        };
        let mut explicit_null_num_fields = 0usize;
        for rf in &opts.required_fields {
            if is_explicit_null_omitted_numeric(rf) {
                explicit_null_num_fields += 1;
                continue;
            }
            let missing = match row.get(rf) {
                None | Some(Value::Null) => true,
                Some(Value::String(s)) => s.trim().is_empty(),
                _ => false,
            };
            if missing {
                errors.push(format!("rows[{idx}] missing required field '{rf}'."));
            }
        }

        let quote = row
            .get("verbatim_quote")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let norm_q = norm_text(quote);
        if quote.is_empty() || norm_q.len() < 6 {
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
            if printed_gt.contains_key(k) || num_fields_set.contains(k.as_str()) {
                if v.is_null() && is_explicit_null_omitted_numeric(k) {
                    continue;
                }
                match to_float(v) {
                    None => errors.push(format!(
                        "rows[{idx}]['{k}'] must be a valid finite number (got {v})."
                    )),
                    Some(num) => {
                        row_nums.insert(k.clone(), num);
                        *column_sums.entry(k.clone()).or_insert(0.0) += num;
                    }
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
                    Some(num) => {
                        row_nums.insert(k.clone(), num);
                        *column_sums.entry(k.clone()).or_insert(0.0) += num;
                    }
                }
            } else if let Some(fval) = v.as_f64().filter(|f| !v.is_boolean() && f.is_finite()) {
                row_nums.insert(k.clone(), fval);
                *column_sums.entry(k.clone()).or_insert(0.0) += fval;
            } else if let Some(s) = v.as_str() {
                if s.bytes().any(|b| b.is_ascii_digit()) {
                    if let Some(fval) = to_float(v) {
                        row_nums.insert(k.clone(), fval);
                        *column_sums.entry(k.clone()).or_insert(0.0) += fval;
                    }
                }
            }
        }
        if explicit_null_num_fields > 0 && row_nums.is_empty() {
            errors.push(format!(
                "rows[{idx}] cannot set all numeric fields to null; at least one printed numeric field is required."
            ));
        }

        // Unit-exact INR normalization + contextual scale grounding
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
                    if u_mult > 1.0 && has_text_layer {
                        let mult_bits = u_mult.to_bits();
                        if text_backed_pages.contains(&r_page) {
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
                        } else if !doc_header_scales.is_empty()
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
                        let expected_inr = round2(amt_printed * u_mult);
                        if let Some(&amt_inr) = row_nums.get("amount_inr") {
                            if !within_tol(amt_inr, expected_inr, opts.abs_tolerance.max(1.0), 1e-4)
                            {
                                errors.push(format!(
                                    "rows[{idx}].amount_inr={amt_inr} does not match amount_printed={amt_printed} * unit({raw_unit_str:?}) = {expected_inr}."
                                ));
                            } else if unit_scale_grounded {
                                row_computed_inr_verified = true;
                            }
                        } else {
                            *column_sums.entry("amount_inr".into()).or_insert(0.0) += expected_inr;
                        }
                    }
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
        if !quote.is_empty() && norm_q.len() >= 6 {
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
                    let empty_lines: Vec<(String, String)> = Vec::new();
                    let cand_lines = raw_pages_lines.get(&r_page).unwrap_or(&empty_lines);
                    let matching_lines: Vec<&str> = cand_lines
                        .iter()
                        .filter_map(|(raw_ln, norm_ln)| {
                            norm_quote_matches_text(&norm_q, norm_ln).then_some(raw_ln.as_str())
                        })
                        .collect();

                    let mut span_lines: Vec<&str> = Vec::new();
                    let mut spans_multiple_data_rows = false;
                    let has_grand_total_table = !printed_gt.is_empty()
                        || opts.expected_grand_total.is_some_and(|m| !m.is_empty());
                    let max_win_len = if has_grand_total_table {
                        4usize
                    } else {
                        12usize
                    };
                    if matching_lines.is_empty() && !cand_lines.is_empty() {
                        'doc_win: for win_len in 2..=max_win_len.min(cand_lines.len()) {
                            for start_i in 0..=(cand_lines.len() - win_len) {
                                let joined_norm = cand_lines[start_i..start_i + win_len]
                                    .iter()
                                    .map(|(_, nln)| nln.as_str())
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                if norm_quote_matches_text(&norm_q, &joined_norm) {
                                    span_lines = cand_lines[start_i..start_i + win_len]
                                        .iter()
                                        .map(|(rln, _)| rln.as_str())
                                        .collect();
                                    break 'doc_win;
                                }
                            }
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
                        let quote_nums = extract_numeric_tokens_with_words(quote);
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
                                .filter(|(_, v)| !num_present_in_set(*v, page_nums, 0.005))
                                .map(|(c, v)| format!("{c}={v}"))
                                .collect();
                            let missing_in_quote: Vec<String> = nonzero_vals
                                .iter()
                                .filter(|(_, v)| !num_present_in_set(*v, &quote_nums, 0.005))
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

                        // Ground label and string required_fields against quote/page text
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
                        for (fname, fval) in str_fields_to_check {
                            let nf = norm_text(fval);
                            if nf.len() < 3 || norm_q.contains(&nf) {
                                continue;
                            }
                            let words: Vec<&str> =
                                nf.split_whitespace().filter(|w| w.len() >= 3).collect();
                            if words.is_empty() {
                                continue;
                            }
                            let q_hits = words.iter().filter(|&&w| norm_q.contains(w)).count();
                            let p_hits = words.iter().filter(|&&w| page_norm.contains(w)).count();
                            let in_quote_ratio = (q_hits as f64) / (words.len() as f64);
                            let in_page_ratio = (p_hits as f64) / (words.len() as f64);
                            if in_page_ratio < 0.5 {
                                grounded_failed += 1;
                                let preview: String = fval.chars().take(60).collect();
                                errors.push(format!(
                                    "rows[{idx}].{fname} ('{preview}') is not grounded in page {r_page} text."
                                ));
                            } else if in_quote_ratio < 0.6 && fname != "unit" && fname != "label" {
                                // Allow compound entity_name values (e.g. "CMRL Phase II Corridor 4
                                // Porur to Powerhouse") when the full name is grounded on the page
                                // (>= 80%) AND at least one distinctive non-stopword token (or >= 2
                                // tokens) matches inside verbatim_quote. Completely unquoted
                                // entity_name values (q_hits == 0, e.g. ec03) still fail closed.
                                let compound_entity_ok = fname == "entity_name"
                                    && in_page_ratio >= 0.8
                                    && (q_hits >= 2
                                        || words.iter().any(|&w| {
                                            w.chars().count() >= 4
                                                && !ENTITY_GROUNDING_STOPWORDS.contains(&w)
                                                && norm_q.contains(w)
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

    if checks.get("schema_fields").and_then(Value::as_str) != Some("fail") {
        let schema_bad = errors.iter().any(|e| {
            e.contains("missing required field") || e.contains("must include a non-empty 'label'")
        });
        checks.insert(
            "schema_fields".into(),
            Value::String(if schema_bad { "fail" } else { "pass" }.into()),
        );
    }

    // Never sum mixed-unit raw columns (amount_inr is already unit-normalized)
    for (col_k, mults) in &seen_col_unit_mults {
        if mults.len() > 1 {
            column_sums.remove(col_k);
        }
    }

    for v in column_sums.values_mut() {
        *v = round4(*v);
    }

    if !printed_gt.is_empty() || opts.expected_grand_total.is_some_and(|m| !m.is_empty()) {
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
}
