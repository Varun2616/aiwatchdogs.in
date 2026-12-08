//! UB1: Union Budget lines — budget estimate vs revised estimate vs actual expenditure.
//!
//! Parses "Notes on Demands for Grants" (Statement of Budget Estimates) PDF page texts,
//! comparing Budget Estimate (BE), Revised Estimate (RE), and Actual expenditure printed
//! across consecutive Union Budgets.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

use aiwatchdogs_core::models::{AuditLead, Citation, Severity};
use aiwatchdogs_core::safety::{
    sanitize_external_neutrality_text, scrub_pii, validate_safe_http_url_opts,
};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_engine_output, first_non_blank_value, record_is_secondary,
    truncate_scrubbed_then_neutralize,
};
use crate::{Context, EngineError, EngineOutput, Record};

fn format_threshold_pct(threshold: f64) -> String {
    let clean = if !threshold.is_finite() || threshold.abs() < 1e-12 {
        0.0
    } else {
        threshold
    };
    if (clean - clean.round()).abs() < 1e-9 {
        format!("{:.0}", clean.round())
    } else {
        let s = format!("{clean:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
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

pub const CRORE: f64 = 1e7;
pub const VALUES_PER_ROW: usize = 12;
pub const NIL_TOKEN: &str = "...";
pub const SUBCOLUMNS_OLD: [&str; 3] = ["Plan", "Non-Plan", "Total"];
pub const SUBCOLUMNS_NEW: [&str; 3] = ["Revenue", "Capital", "Total"];
pub const COL_ACTUAL: usize = 2;
pub const COL_BUDGET_PREV: usize = 5;
pub const COL_REVISED_PREV: usize = 8;
pub const COL_BUDGET: usize = 11;
pub const MAX_LINES_PER_TASK: usize = 40;
pub const MAX_ROWS_PER_LINE: usize = 12;
pub const MAX_NAME_LENGTH: usize = 240;
pub const MAX_ENTITY_LENGTH: usize = 200;

pub const DEFAULT_UNSPENT_PCT: f64 = 10.0;
pub const DEFAULT_UNSPENT_CRORE: f64 = 1.0;
pub const NIL_ACTUAL_MAX_REVISED_SHARE: f64 = 0.25;
const FIGURE_TOLERANCE: f64 = 0.011;

static BOOK_ENTRY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:tran\w*fers?\s+(?:to|of)\b|appropriation\s+to\b|amount\s+met\s+from\b|met\s+(?:from|through)\b|less\b|deduct\b|ways\s+and\s+means\b|inter\s+railway\s+financial\s+adjus|inter\s+account\s+transfer|from\s+(?:railways'?\s+resources|general\s+revenues)\b|.*\bfund\s+transfer$|.*\bsuspense$|repayment\s+of\b|payment\s+of\s+interest\b|interest\s+payments?\b|interest\s+on\b|interest\s+under\b.*\b(?:loans?|ebr)\b|recoveries$|.*\bdividend\s+reliefs?\b.*)",
    )
    .expect("valid BOOK_ENTRY_RE")
});

static VALUE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^-?\d[\d,]*\.\d+$").expect("valid VALUE_RE"));
static TOP_NUMBER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{1,3})\.$").expect("valid TOP_NUMBER_RE"));
static SUB_NUMBER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{1,3}(?:\.\d{2}){1,2}$").expect("valid SUB_NUMBER_RE"));
static MAJOR_HEAD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4,5}$").expect("valid MAJOR_HEAD_RE"));
static BUDGET_TITLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Notes on Demands for Grants,\s*(\d{4})\s*-\s*(\d{4})")
        .expect("valid BUDGET_TITLE_RE")
});
static DEMAND_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:DEMAND\s+NO\.?|No\.)\s*(\d{1,3})(\s*\(APPROPRIATION\))?\s*$")
        .expect("valid DEMAND_RE")
});
static PERIOD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"Actual\s+(\d{4})-(\d{4})\W*\s+Budget\s+(\d{4})-(\d{4})\W*\s+Revised\s+(\d{4})-(\d{4})\W*\s+Budget\s+(\d{4})-(\d{4})",
    )
    .expect("valid PERIOD_RE")
});
static GRAND_TOTAL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*Grand\s+Total\b").expect("valid GRAND_TOTAL_RE"));
static TOTAL_LABEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:Total|Net)\b").expect("valid TOTAL_LABEL_RE"));
static NAME_NORMALISE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9]+").expect("valid NAME_NORMALISE_RE"));
static YEAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{4})-(\d{2})$").expect("valid YEAR_RE"));

static FURNITURE_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        Regex::new(r"Notes on Demands for Grants,\s*\d{4}\s*-\s*\d{4}").expect("valid"),
        Regex::new(r"^No\.\s*\d{1,3}\s*(?:\(APPROPRIATION\))?\s*/").expect("valid"),
        Regex::new(
            r"(?i)^\(\s*(?:in\s+.{0,12}\s*crores?|.{0,12}\s*in\s+crores?)(?:\s+of\s+Rupees)?\s*\)$",
        )
        .expect("valid"),
        Regex::new(r"^(?:Major|Head|Major\s+Head)$").expect("valid"),
        Regex::new(r"^Actual\s+\d{4}-\d{4}\W*\s+Budget\s+\d{4}-\d{4}").expect("valid"),
        Regex::new(r"^(?:Plan\s+Non-Plan\s+Total|Revenue\s+Capital\s+Total)\b").expect("valid"),
        Regex::new(r"^\d{1,4}$").expect("valid"),
    ]
});

static UNIT_OR_SECTION_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:\(\s*(?:in\s+.{0,15}\s*(?:crores?|lakhs?|thousands?)|.{0,15}\s*in\s+(?:crores?|lakhs?|thousands?))(?:\s+of\s+Rupees)?\s*\)|A\.\s*The\s+Budget\s+allocations\b|Gross\b)",
    )
    .expect("valid UNIT_OR_SECTION_HEADER_RE")
});

static ACB_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\banti[\s-]+corruption\b").expect("valid ACB_RE"));

const PART_LABELS: &[&str] = &["revenue", "capital", "loans", "loans and advances"];
const SMALL_WORDS: &[&str] = &["of", "and", "the", "for", "in", "to", "on", "with"];

/// Canonical Statement of Budget Estimates (SBE) section headings that start a new
/// grouping rather than continuing a wrapped line label immediately above them.
const SBE_SECTION_HEADINGS: &[&str] = &[
    "others",
    "other expenditure",
    "establishment expenditure of the centre",
    "central sector schemes/projects",
    "central sector schemes",
    "other central sector expenditure",
    "centrally sponsored schemes",
    "core of the core schemes",
    "core schemes",
    "major central sector schemes",
    "statutory grants",
    "finance commission grants",
    "other grants/loans/transfers",
    "transfers to states",
    "transfers to union territories",
    "transfers to uts",
    "assistance to states",
    "autonomous bodies",
    "public sector undertakings",
    "external aided projects",
    "externally aided projects",
    "recoveries",
    "deduct recoveries",
    "net",
    "gross",
    "plan",
    "non-plan",
    "major head",
];

fn is_sbe_section_heading(label: &str) -> bool {
    let low = collapse_ws(label).to_ascii_lowercase();
    if low.is_empty() {
        return true;
    }
    if SBE_SECTION_HEADINGS.contains(&low.as_str())
        || PART_LABELS.contains(&low.as_str())
        || TOTAL_LABEL_RE.is_match(label)
        || GRAND_TOTAL_RE.is_match(label)
        || UNIT_OR_SECTION_HEADER_RE.is_match(label)
        || is_page_furniture(label)
    {
        return true;
    }
    // Headings prefixed with "A. ", "B. ", "C. ", "Note:" start new document sections.
    let bytes = label.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_uppercase() && bytes[1] == b'.' && bytes[2] == b' ' {
        return true;
    }
    low.starts_with("note:") || low.starts_with("notes:")
}

fn looks_like_unindented_wrapped_continuation(prev_label: &str, next_label: &str) -> bool {
    if is_sbe_section_heading(next_label) {
        return false;
    }
    let prev = prev_label.trim();
    let next = next_label.trim();
    if prev.is_empty() || next.is_empty() {
        return false;
    }
    // Unclosed parenthesis or trailing hyphen/slash/comma in previous line.
    let open_parens = prev.chars().filter(|&c| c == '(').count();
    let close_parens = prev.chars().filter(|&c| c == ')').count();
    if open_parens > close_parens {
        return true;
    }
    if prev.ends_with(['-', '/', ',', '&', '(']) {
        return true;
    }
    // Previous line ends with a connector word (e.g. "National Institute of Rural Development and").
    if let Some(last_word) = prev.split_whitespace().last() {
        let lw = last_word
            .trim_matches(|c: char| !c.is_alphanumeric())
            .to_ascii_lowercase();
        if matches!(
            lw.as_str(),
            "and"
                | "of"
                | "for"
                | "to"
                | "in"
                | "on"
                | "the"
                | "with"
                | "by"
                | "at"
                | "under"
                | "from"
                | "as"
                | "or"
                | "through"
                | "their"
                | "its"
                | "other"
                | "related"
        ) {
            return true;
        }
    }
    // Continuation line begins with lowercase, punctuation, or parenthesis (e.g. "(NRDWP)").
    if let Some(first_ch) = next.chars().next() {
        if first_ch.is_ascii_lowercase() || matches!(first_ch, '(' | ')' | ',' | '-' | '/' | '&') {
            return true;
        }
    }
    // Long SBE description wrapped near the column width (~30+ chars) whose next unnumbered line
    // is not a known SBE section header.
    prev.chars().count() >= 28 && !next.ends_with(':')
}

const BENIGN_ACTUAL: &[&str] = &[
    "Spending can fall short of the budget estimate because of delayed approvals, tendering or land, vacant posts, or lower demand in a demand-driven scheme.",
    "Fresh releases are often held back while money released earlier is still unspent with States or implementing agencies, or their utilisation certificates are pending.",
    "A scheme may have been merged, renamed or moved to another Demand during the year, with its spending shown on another line.",
    "A line paid for from a cess or a reserve fund spends what the fund receives, and a body can be financed outside the budget for a year, for example by loans, which this statement does not show.",
    "The figures are gross of recoveries shown elsewhere in the statement; the Appropriation Accounts give the audited saving and the reasons recorded for it.",
];

const BENIGN_REVISED: &[&str] = &[
    "A revised estimate is the ministry's own mid-year reading of how much it can spend; it is lowered when a scheme starts late, approvals are pending or earlier releases are still unspent.",
    "Money can be re-appropriated to another line of the same Demand during the year, so a lower revised estimate on one line may match a higher one elsewhere.",
    "The actual expenditure for the year is printed only in the budget presented two years later, and can differ from the revised estimate.",
];

fn collapse_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_page_furniture(text: &str) -> bool {
    let clean = collapse_ws(text);
    FURNITURE_RES.iter().any(|rx| rx.is_match(&clean))
}

fn is_value(token: &str) -> bool {
    token == NIL_TOKEN || VALUE_RE.is_match(token)
}

fn to_number(token: &str) -> Option<f64> {
    if token == NIL_TOKEN {
        return None;
    }
    let val: f64 = token.replace(',', "").parse().ok()?;
    val.is_finite().then_some(val)
}

pub fn normalise_name(text: &str) -> String {
    NAME_NORMALISE_RE
        .replace_all(&text.to_lowercase(), "")
        .into_owned()
}

pub fn financial_year(start: i32) -> String {
    format!("{}-{:02}", start, (start + 1).rem_euclid(100))
}

fn round2(val: f64) -> f64 {
    if !val.is_finite() {
        return val;
    }
    let scaled = val * 100.0;
    if !scaled.is_finite() {
        return scaled;
    }
    let rounded = scaled.round() / 100.0;
    if rounded == 0.0 {
        0.0
    } else {
        rounded
    }
}

fn format_commas_2dp(value: f64) -> String {
    let abs = value.abs();
    let formatted = format!("{abs:.2}");
    let is_formatted_zero = formatted.bytes().all(|b| b == b'0' || b == b'.');
    let neg = value < 0.0 && !is_formatted_zero;
    let (int_part, frac_part) = formatted.split_once('.').unwrap_or((&formatted, "00"));
    let mut rev = String::with_capacity(int_part.len() + int_part.len() / 3);
    for (idx, ch) in int_part.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            rev.push(',');
        }
        rev.push(ch);
    }
    let grouped: String = rev.chars().rev().collect();
    if neg {
        format!("-{grouped}.{frac_part}")
    } else {
        format!("{grouped}.{frac_part}")
    }
}

fn format_crore(value: f64) -> String {
    format!("Rs {} crore", format_commas_2dp(value))
}

/// Replace BNS Sec 356 accusatory terms using the canonical neutrality sanitizer.
pub fn neutral_text(text: &str) -> String {
    let cleaned = ACB_RE.replace_all(text, "Vigilance");
    sanitize_external_neutrality_text(&scrub_pii(cleaned.as_ref()))
}

pub fn display_ministry(printed: &str) -> String {
    let words: Vec<&str> = printed.split_whitespace().collect();
    if words.is_empty() {
        return String::new();
    }
    let has_shout = words.iter().any(|w| {
        w.chars().count() > 3 && w.chars().all(|c| !c.is_alphabetic() || c.is_uppercase())
    });
    if !has_shout {
        return words.join(" ");
    }
    let mut out = Vec::with_capacity(words.len());
    for (i, word) in words.iter().enumerate() {
        let low = word.to_lowercase();
        if i > 0 && SMALL_WORDS.contains(&low.as_str()) {
            out.push(low);
        } else {
            let mut chars = low.chars();
            match chars.next() {
                Some(first) => {
                    let mut cap = first.to_uppercase().to_string();
                    cap.push_str(chars.as_str());
                    out.push(cap);
                }
                None => out.push(String::new()),
            }
        }
    }
    out.join(" ")
}

pub fn entity_label(name: &str, department: &str) -> String {
    let suffix = if department.is_empty() {
        String::new()
    } else {
        format!(" ({department})")
    };
    let full = format!("{name}{suffix}");
    if full.chars().count() <= MAX_ENTITY_LENGTH {
        return full;
    }
    let leaf = name
        .rsplit(" > ")
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(name);
    let suffix_len = suffix.chars().count();
    if leaf.chars().count() + suffix_len <= MAX_ENTITY_LENGTH {
        return format!("{leaf}{suffix}");
    }
    let room = MAX_ENTITY_LENGTH.saturating_sub(suffix_len + 1).max(20);
    let prefix = truncate_scrubbed_then_neutralize(leaf, room, false);
    let combined = format!("{}…{suffix}", prefix.trim_end());
    let final_str = if combined.chars().count() <= MAX_ENTITY_LENGTH {
        neutral_text(&combined)
    } else {
        truncate_scrubbed_then_neutralize(&combined, MAX_ENTITY_LENGTH, false)
    };
    neutral_text(&final_str)
}

fn severity_for(pct: f64, amount_crore: f64) -> Severity {
    if (pct >= 50.0 && amount_crore >= 100.0) || amount_crore >= 1000.0 {
        Severity::High
    } else if (pct >= 25.0 && amount_crore >= 10.0) || amount_crore >= 100.0 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SbeRow {
    pub page: i64,
    pub order: usize,
    pub text: String,
    pub label: String,
    pub number: Option<String>,
    pub major_head: Option<String>,
    pub values: Option<[Option<f64>; VALUES_PER_ROW]>,
    pub indent: usize,
    pub after_blank: bool,
}

impl SbeRow {
    pub fn has_values(&self) -> bool {
        self.values.is_some()
    }
}

#[derive(Debug, Clone, Default)]
pub struct SbeDocument {
    pub budget: String,
    pub demand_no: Option<i64>,
    pub appropriation: bool,
    pub ministry: String,
    pub department: String,
    pub periods: Option<[String; 4]>,
    pub subcolumns: Option<[&'static str; 3]>,
    pub rows: Vec<SbeRow>,
    pub table_start: Option<usize>,
    pub table_end: Option<usize>,
    pub pages: usize,
}

impl SbeDocument {
    pub fn demand_label(&self) -> String {
        match self.demand_no {
            None => "the Demand".to_string(),
            Some(no) => {
                let kind = if self.appropriation {
                    "Appropriation"
                } else {
                    "Demand"
                };
                format!("{kind} No. {no}")
            }
        }
    }

    pub fn table_rows(&self) -> Vec<&SbeRow> {
        let Some(end) = self.table_end else {
            return Vec::new();
        };
        let start = self.table_start.unwrap_or(0);
        self.rows
            .iter()
            .filter(|row| {
                row.order >= start
                    && row.order <= end
                    && !(!row.has_values() && is_page_furniture(&row.text))
            })
            .collect()
    }
}

fn is_label_decimal_prefix(prev_tok: &str) -> bool {
    let low = prev_tok.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "@" | "at"
            | "rs."
            | "rs"
            | "₹"
            | "inr"
            | "no."
            | "no"
            | "phase"
            | "stage"
            | "part"
            | "sec."
            | "section"
            | "clause"
            | "para"
            | "tier"
            | "grade"
            | "v."
            | "version"
            | "rate"
            | "interest"
    )
}

fn sbe_triples_consistent(vals: &[&str]) -> bool {
    if vals.len() != VALUES_PER_ROW {
        return false;
    }
    for triple in vals.as_chunks::<3>().0 {
        let a_nil = triple[0] == NIL_TOKEN;
        let b_nil = triple[1] == NIL_TOKEN;
        let c_nil = triple[2] == NIL_TOKEN;
        if a_nil && b_nil {
            if !c_nil {
                let Some(c) = to_number(triple[2]) else {
                    return false;
                };
                if c.abs() > 0.021 {
                    return false;
                }
            }
            continue;
        }
        if c_nil {
            let a = if a_nil {
                0.0
            } else {
                match to_number(triple[0]) {
                    Some(v) => v,
                    None => return false,
                }
            };
            let b = if b_nil {
                0.0
            } else {
                match to_number(triple[1]) {
                    Some(v) => v,
                    None => return false,
                }
            };
            if (a + b).abs() > 0.021 {
                return false;
            }
            continue;
        }
        let a = if a_nil {
            0.0
        } else {
            match to_number(triple[0]) {
                Some(v) => v,
                None => return false,
            }
        };
        let b = if b_nil {
            0.0
        } else {
            match to_number(triple[1]) {
                Some(v) => v,
                None => return false,
            }
        };
        let Some(c) = to_number(triple[2]) else {
            return false;
        };
        if !((a + b) - c).is_finite() || ((a + b) - c).abs() > 0.021 {
            return false;
        }
    }
    true
}

fn has_contiguous_row_values(tokens: &[&str]) -> bool {
    let mut streak = 0usize;
    for &tok in tokens {
        if is_value(tok) {
            streak += 1;
            if streak >= VALUES_PER_ROW {
                return true;
            }
        } else {
            streak = 0;
        }
    }
    false
}

fn is_summary_or_footnote_token(tok: &str, rest: &[&str]) -> bool {
    if tok.is_empty() {
        return true;
    }
    let low = tok.to_ascii_lowercase();
    if GRAND_TOTAL_RE.is_match(tok)
        || low == "sub-total"
        || low.starts_with("sub-total")
        || low == "subtotal"
        || low.starts_with("subtotal")
        || low.starts_with("total-")
        || low.starts_with("total:")
        || low.starts_with("total/")
        || low.starts_with("net-")
        || low.starts_with("gross-")
        || low.starts_with("grand-")
        || low == "note"
        || low == "notes"
        || low.starts_with("note:")
        || low.starts_with("notes:")
        || low.starts_with("note-")
        || low.starts_with("footnote")
    {
        return true;
    }
    if matches!(low.as_str(), "total" | "net" | "gross" | "grand")
        && (rest.is_empty() || is_value(rest[0]) || rest[0].eq_ignore_ascii_case("total"))
    {
        return true;
    }
    if tok.starts_with(['(', '[', '*', '#', '\u{2020}', '\u{2021}'])
        || !tok.chars().any(|c| c.is_ascii_alphabetic())
    {
        return true;
    }
    false
}

fn is_hierarchical_next_subnumber(label: &[String], candidate: &str) -> bool {
    let Some(first) = label.first().map(String::as_str) else {
        return false;
    };
    let cur_major: Option<u32> = if let Some(caps) = TOP_NUMBER_RE.captures(first) {
        caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok())
    } else if SUB_NUMBER_RE.is_match(first) {
        first.split('.').next().and_then(|s| s.parse::<u32>().ok())
    } else {
        None
    };
    let cand_major = candidate
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok());
    match (cur_major, cand_major) {
        (Some(cur), Some(cand)) => cand == cur || cand == cur.saturating_add(1),
        _ => false,
    }
}

/// Split one extracted text line into `(label_tokens, Some(12 value_tokens) | None)` segments.
///
/// Caps completed runs at `VALUES_PER_ROW = 12` so an adjacent dotted SBE sub-line number
/// (e.g. `12.03`) starting a second row on the same line never shifts columns left (CRIT-04),
/// while excluding label-embedded decimals before the trailing 12-value block (`VB-H65`).
pub fn split_segments(line: &str) -> Vec<(Vec<String>, Option<Vec<String>>)> {
    let mut segments: Vec<(Vec<String>, Option<Vec<String>>)> = Vec::new();
    let mut label: Vec<String> = Vec::new();
    let mut run: Vec<String> = Vec::new();
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let n = tokens.len();

    for (i, &token) in tokens.iter().enumerate() {
        if is_value(token) {
            // Exclude a label-embedded decimal immediately preceding a full 12-value block
            // (e.g. "1.01 Loan @ 7.50 1.00 ... 1.00 ...") so it never enters `run`.
            if run.is_empty()
                && token != NIL_TOKEN
                && label
                    .last()
                    .is_some_and(|prev| is_label_decimal_prefix(prev))
                && i + VALUES_PER_ROW < n
                && tokens[i + 1..i + 1 + VALUES_PER_ROW]
                    .iter()
                    .all(|t| is_value(t))
            {
                label.push(token.to_string());
                continue;
            }

            if run.len() >= VALUES_PER_ROW
                && SUB_NUMBER_RE.is_match(token)
                && !token.ends_with(".00")
            {
                // If taking `token` as the 12th value restores SBE Revenue+Capital==Total
                // consistency while splitting before `token` breaks it, `token` is the 12th
                // financial figure (after a label-embedded decimal), NOT a new sub-line number.
                let curr_12: Vec<&str> = run[run.len() - VALUES_PER_ROW..]
                    .iter()
                    .map(String::as_str)
                    .collect();
                let mut shifted_12: Vec<&str> = run[run.len() - VALUES_PER_ROW + 1..]
                    .iter()
                    .map(String::as_str)
                    .collect();
                shifted_12.push(token);
                let token_completes_valid_row =
                    !sbe_triples_consistent(&curr_12) && sbe_triples_consistent(&shifted_12);

                if !token_completes_valid_row {
                    let next_tok = tokens.get(i + 1).copied().unwrap_or("");
                    let rest = if i + 2 <= n { &tokens[i + 2..] } else { &[] };
                    let next_is_summary = is_summary_or_footnote_token(next_tok, rest);
                    let next_is_full_row = i + VALUES_PER_ROW < n
                        && tokens[i + 1..i + 1 + VALUES_PER_ROW]
                            .iter()
                            .all(|t| is_value(t));
                    let next_starts_valid_item = !next_tok.is_empty()
                        && !is_value(next_tok)
                        && !TOP_NUMBER_RE.is_match(next_tok)
                        && !next_is_summary
                        && next_tok.starts_with(|c: char| c.is_ascii_alphabetic())
                        && (has_contiguous_row_values(&tokens[i + 1..])
                            || (run.len() == VALUES_PER_ROW
                                && is_hierarchical_next_subnumber(&label, token)));

                    if next_starts_valid_item || next_is_full_row {
                        let split_at = run.len() - VALUES_PER_ROW;
                        let mut seg_label = std::mem::take(&mut label);
                        seg_label.extend(run.drain(..split_at));
                        let seg_vals = std::mem::take(&mut run);
                        segments.push((seg_label, Some(seg_vals)));
                        label.push(token.to_string());
                        continue;
                    }
                }
            }
            run.push(token.to_string());
            continue;
        }
        if run.len() >= VALUES_PER_ROW {
            let split_at = run.len() - VALUES_PER_ROW;
            let mut seg_label = std::mem::take(&mut label);
            seg_label.extend(run.drain(..split_at));
            let seg_vals = std::mem::take(&mut run);
            segments.push((seg_label, Some(seg_vals)));
        } else {
            label.append(&mut run);
        }
        label.push(token.to_string());
    }

    if run.len() >= VALUES_PER_ROW {
        let split_at = run.len() - VALUES_PER_ROW;
        let mut seg_label = std::mem::take(&mut label);
        seg_label.extend(run.drain(..split_at));
        segments.push((seg_label, Some(run)));
    } else if !label.is_empty() || !run.is_empty() {
        label.extend(run);
        segments.push((label, None));
    }
    segments
}

fn row_from_segment(
    page: i64,
    order: usize,
    label_tokens: &[String],
    value_tokens: Option<&[String]>,
    by_major_head: bool,
    indent: usize,
    after_blank: bool,
) -> SbeRow {
    let mut tokens: Vec<&str> = label_tokens.iter().map(String::as_str).collect();
    let mut number: Option<String> = None;
    if let Some(&first) = tokens.first() {
        if let Some(caps) = TOP_NUMBER_RE.captures(first) {
            if let Some(m) = caps.get(1) {
                number = Some(m.as_str().to_string());
                tokens.remove(0);
            }
        } else if SUB_NUMBER_RE.is_match(first) && (tokens.len() > 1 || value_tokens.is_some()) {
            number = Some(first.to_string());
            tokens.remove(0);
        }
    }
    let mut major_head: Option<String> = None;
    if by_major_head && value_tokens.is_some() {
        if let Some(&last) = tokens.last() {
            if MAJOR_HEAD_RE.is_match(last) {
                major_head = Some(last.to_string());
                tokens.pop();
            }
        }
    }
    let values = value_tokens.and_then(|vtoks| {
        if vtoks.len() != VALUES_PER_ROW {
            return None;
        }
        let mut arr = [None; VALUES_PER_ROW];
        for (idx, tok) in vtoks.iter().enumerate() {
            arr[idx] = to_number(tok);
        }
        Some(arr)
    });
    let mut all_text: Vec<&str> = label_tokens.iter().map(String::as_str).collect();
    if let Some(vtoks) = value_tokens {
        all_text.extend(vtoks.iter().map(String::as_str));
    }
    SbeRow {
        page,
        order,
        text: all_text.join(" "),
        label: tokens.join(" ").trim().to_string(),
        number,
        major_head,
        values,
        indent,
        after_blank,
    }
}

pub fn parse_statement(pages: &BTreeMap<i64, String>) -> SbeDocument {
    let mut doc = SbeDocument {
        pages: pages.len(),
        ..Default::default()
    };
    let mut order = 0usize;
    let mut previous_text_line = String::new();
    let mut await_department = false;

    for (&page, raw_page) in pages {
        let mut saw_blank = false;
        for raw_line in raw_page.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                saw_blank = true;
                continue;
            }
            let indent = raw_line.chars().take_while(|c| *c == ' ').count();
            let after_blank = saw_blank;
            saw_blank = false;
            if doc.budget.is_empty() {
                if let Some(caps) = BUDGET_TITLE_RE.captures(line) {
                    if let Some(y) = caps.get(1).and_then(|m| m.as_str().parse::<i32>().ok()) {
                        doc.budget = financial_year(y);
                    }
                }
            }
            if doc.demand_no.is_none() {
                if let Some(caps) = DEMAND_RE.captures(line) {
                    if let Some(dno) = caps.get(1).and_then(|m| m.as_str().parse::<i64>().ok()) {
                        doc.demand_no = Some(dno);
                        doc.appropriation = caps.get(2).is_some();
                        doc.ministry = collapse_ws(&previous_text_line);
                        await_department = true;
                        previous_text_line = line.to_string();
                        continue;
                    }
                }
            }
            if await_department {
                let candidate_dept = collapse_ws(line);
                let head3: Vec<&str> = candidate_dept.split_whitespace().take(3).collect();
                let is_subcol =
                    head3.as_slice() == SUBCOLUMNS_OLD || head3.as_slice() == SUBCOLUMNS_NEW;
                let has_seg_vals = split_segments(&candidate_dept)
                    .iter()
                    .any(|(_, vals)| vals.is_some());
                if !candidate_dept.is_empty()
                    && !is_page_furniture(&candidate_dept)
                    && !UNIT_OR_SECTION_HEADER_RE.is_match(&candidate_dept)
                    && !PERIOD_RE.is_match(&candidate_dept)
                    && !is_subcol
                    && !has_seg_vals
                {
                    doc.department = candidate_dept;
                }
                await_department = false;
            }
            if doc.periods.is_none() {
                if let Some(caps) = PERIOD_RE.captures(line) {
                    let y0 = caps.get(1).and_then(|m| m.as_str().parse::<i32>().ok());
                    let y1 = caps.get(3).and_then(|m| m.as_str().parse::<i32>().ok());
                    let y2 = caps.get(5).and_then(|m| m.as_str().parse::<i32>().ok());
                    let y3 = caps.get(7).and_then(|m| m.as_str().parse::<i32>().ok());
                    if let (Some(a), Some(b), Some(c), Some(d)) = (y0, y1, y2, y3) {
                        doc.periods = Some([
                            financial_year(a),
                            financial_year(b),
                            financial_year(c),
                            financial_year(d),
                        ]);
                    }
                }
            }
            if doc.subcolumns.is_none() {
                let head: Vec<&str> = line.split_whitespace().take(3).collect();
                if head.as_slice() == SUBCOLUMNS_OLD {
                    doc.subcolumns = Some(SUBCOLUMNS_OLD);
                } else if head.as_slice() == SUBCOLUMNS_NEW {
                    doc.subcolumns = Some(SUBCOLUMNS_NEW);
                }
            }
            let by_major_head = doc.subcolumns == Some(SUBCOLUMNS_OLD);
            for (seg_idx, (label_tokens, value_tokens)) in
                split_segments(line).into_iter().enumerate()
            {
                let row = row_from_segment(
                    page,
                    order,
                    &label_tokens,
                    value_tokens.as_deref(),
                    by_major_head,
                    if seg_idx == 0 { indent } else { 0 },
                    seg_idx == 0 && after_blank,
                );
                if doc.periods.is_some() && doc.table_end.is_none() {
                    if doc.table_start.is_none() && (row.number.is_some() || row.has_values()) {
                        doc.table_start = Some(row.order);
                    }
                    if row.has_values() && GRAND_TOTAL_RE.is_match(&row.label) {
                        doc.table_end = Some(row.order);
                    }
                }
                doc.rows.push(row);
                order += 1;
            }
            previous_text_line = line.to_string();
        }
    }
    doc
}

#[derive(Debug, Clone, PartialEq)]
pub struct LineReading {
    pub number: String,
    pub name: String,
    pub page: i64,
    pub printed: Vec<String>,
    pub values: [Option<f64>; VALUES_PER_ROW],
    pub basis: &'static str,
    pub orders: Vec<usize>,
    pub parents: Vec<String>,
}

impl LineReading {
    pub fn full_name(&self) -> String {
        if self.parents.is_empty() {
            self.name.clone()
        } else {
            let mut parts = self.parents.clone();
            parts.push(self.name.clone());
            parts.join(" > ")
        }
    }
}

fn add_rows(rows: &[&SbeRow]) -> [Option<f64>; VALUES_PER_ROW] {
    let mut out = [None; VALUES_PER_ROW];
    for (col, slot) in out.iter_mut().enumerate() {
        let mut sum = 0.0;
        let mut any = false;
        for row in rows {
            if let Some(vals) = row.values {
                if let Some(v) = vals[col] {
                    sum += v;
                    any = true;
                }
            }
        }
        if any {
            let rounded = round2(sum);
            *slot = Some(if rounded.is_finite() {
                rounded
            } else {
                f64::INFINITY
            });
        }
    }
    out
}

fn same_figures(
    a: &[Option<f64>; VALUES_PER_ROW],
    b: &[Option<f64>; VALUES_PER_ROW],
    tolerance: f64,
) -> bool {
    a.iter().zip(b.iter()).all(|(x, y)| {
        let xv = x.unwrap_or(0.0);
        let yv = y.unwrap_or(0.0);
        xv.is_finite() && yv.is_finite() && (xv - yv).abs() <= tolerance
    })
}

fn heading_name(head: &SbeRow, block: &[&SbeRow]) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if !head.label.is_empty() {
        parts.push(&head.label);
    }
    for row in block {
        if row.has_values() {
            break;
        }
        let lbl = row.label.trim();
        if !lbl.is_empty() {
            parts.push(lbl);
        }
    }
    parts.join(" ").trim().to_string()
}

fn read_line_block(head: &SbeRow, block: &[&SbeRow]) -> Option<LineReading> {
    let mut name_parts: Vec<&str> = Vec::new();
    if !head.label.is_empty() {
        name_parts.push(&head.label);
    }
    let mut figure_rows: Vec<&SbeRow> = Vec::new();
    if head.has_values() {
        figure_rows.push(head);
    }
    let mut closing_total: Option<&SbeRow> = None;

    for &row in block {
        let label = row.label.trim();
        if !row.has_values() {
            if !figure_rows.is_empty() {
                // Layout-preserving PDF extractors (e.g. `pdftotext -layout`) place figures on
                // the first wrapped line and indent continuation label lines immediately below it.
                // Non-layout extractors (e.g. pure-Rust `lopdf`) emit zero leading spaces, so
                // also detect wrapped continuation lines by SBE heading/wrap heuristics when both
                // head and row have zero indentation.
                let is_indented_continuation = row.indent > head.indent;
                let is_unindented_continuation = head.indent == 0
                    && row.indent == 0
                    && name_parts.last().is_some_and(|prev| {
                        looks_like_unindented_wrapped_continuation(prev, label)
                    });
                if head.has_values()
                    && figure_rows.len() == 1
                    && row.page == head.page
                    && !row.after_blank
                    && (is_indented_continuation || is_unindented_continuation)
                    && !label.is_empty()
                    && !TOTAL_LABEL_RE.is_match(label)
                    && !GRAND_TOTAL_RE.is_match(label)
                    && !PART_LABELS.contains(&label.to_ascii_lowercase().as_str())
                    && !is_sbe_section_heading(label)
                {
                    name_parts.push(label);
                    continue;
                }
                break;
            }
            if !label.is_empty() {
                name_parts.push(label);
            }
            continue;
        }
        if label.eq_ignore_ascii_case("total") {
            closing_total = Some(row);
            break;
        }
        if TOTAL_LABEL_RE.is_match(label) || GRAND_TOTAL_RE.is_match(label) {
            break;
        }
        if row.major_head.is_some() {
            let low = label.to_ascii_lowercase();
            if !label.is_empty() && figure_rows.is_empty() && !PART_LABELS.contains(&low.as_str()) {
                name_parts.push(label);
            }
            figure_rows.push(row);
            continue;
        }
        if !figure_rows.is_empty() {
            break;
        }
        if !label.is_empty() {
            name_parts.push(label);
        }
        figure_rows.push(row);
    }

    if figure_rows.is_empty() {
        return None;
    }
    let name = name_parts.join(" ").trim().to_string();
    let number = head.number.clone().unwrap_or_default();

    if figure_rows.len() == 1 {
        let row = figure_rows[0];
        let vals = row.values?;
        return Some(LineReading {
            number,
            name,
            page: row.page,
            printed: vec![row.text.clone()],
            values: vals,
            basis: "row",
            orders: vec![row.order],
            parents: Vec::new(),
        });
    }

    if let Some(tot) = closing_total {
        let vals = tot.values?;
        if !same_figures(&add_rows(&figure_rows), &vals, 0.021) {
            return None;
        }
        let mut printed: Vec<String> = figure_rows.iter().map(|r| r.text.clone()).collect();
        printed.push(tot.text.clone());
        let mut orders: Vec<usize> = figure_rows.iter().map(|r| r.order).collect();
        orders.push(tot.order);
        return Some(LineReading {
            number,
            name,
            page: tot.page,
            printed,
            values: vals,
            basis: "total",
            orders,
            parents: Vec::new(),
        });
    }

    if figure_rows[1..].iter().any(|r| !r.label.trim().is_empty()) {
        return None;
    }
    Some(LineReading {
        number,
        name,
        page: figure_rows[0].page,
        printed: figure_rows.iter().map(|r| r.text.clone()).collect(),
        values: add_rows(&figure_rows),
        basis: "sum",
        orders: figure_rows.iter().map(|r| r.order).collect(),
        parents: Vec::new(),
    })
}

pub fn numbered_lines(doc: &SbeDocument) -> Vec<LineReading> {
    let rows = doc.table_rows();
    let starts: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter_map(|(i, r)| r.number.is_some().then_some(i))
        .collect();
    let mut readings: Vec<LineReading> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut heading_names: HashMap<String, String> = HashMap::new();

    for (k, &i) in starts.iter().enumerate() {
        let head = rows[i];
        let number = head.number.clone().unwrap_or_default();
        if seen.contains(&number) {
            continue;
        }
        let stop = starts.get(k + 1).copied().unwrap_or(rows.len());
        let block = &rows[i + 1..stop];
        let reading = read_line_block(head, block);
        let h_name = reading
            .as_ref()
            .map(|r| r.name.clone())
            .unwrap_or_else(|| heading_name(head, block));
        heading_names.entry(number.clone()).or_insert(h_name);
        if let Some(mut r) = reading {
            let parts: Vec<&str> = number.split('.').collect();
            let mut parents = Vec::new();
            for depth in 1..parts.len() {
                let key = parts[..depth].join(".");
                if let Some(pname) = heading_names.get(&key) {
                    if !pname.is_empty() {
                        parents.push(pname.clone());
                    }
                }
            }
            r.parents = parents;
            readings.push(r);
            seen.insert(number);
        }
    }
    readings
}

fn pages_by_document(records: &[Record]) -> (BTreeMap<i64, String>, BTreeMap<i64, String>) {
    let mut primary = BTreeMap::new();
    let mut secondary = BTreeMap::new();
    for rec in records {
        let page = match rec.get("page") {
            Some(Value::Number(n)) => n.as_i64(),
            Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
            _ => None,
        };
        let Some(pg) = page else {
            continue;
        };
        let raw_text = first_non_blank_value(rec, &["raw_text", "text"])
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if record_is_secondary(rec) {
            secondary.insert(pg, raw_text);
        } else {
            primary.insert(pg, raw_text);
        }
    }
    (primary, secondary)
}

fn safe_url(raw: Option<&Value>) -> String {
    let text = raw.and_then(Value::as_str).map(str::trim).unwrap_or("");
    if text.is_empty() {
        return String::new();
    }
    validate_safe_http_url_opts(text, true, false, 2048).unwrap_or_default()
}

fn parse_threshold(raw: Option<&Value>, default: f64) -> f64 {
    match raw {
        Some(Value::Number(n)) => match n.as_f64() {
            Some(v) if v.is_finite() && v > 0.0 => v,
            _ => default,
        },
        _ => default,
    }
}

fn document_matches(doc: &SbeDocument, spec: Option<&Value>) -> bool {
    let Some(obj) = spec.and_then(Value::as_object) else {
        return true;
    };
    if let Some(budget_val) = obj.get("budget") {
        if !budget_val.is_null() {
            let b_str = match budget_val {
                Value::String(s) => s.trim().to_string(),
                other => other.to_string(),
            };
            if !b_str.is_empty() && b_str != doc.budget {
                return false;
            }
        }
    }
    if let Some(demand_val) = obj.get("demand_no") {
        if !demand_val.is_null() {
            match demand_val {
                Value::Bool(_) => return false,
                Value::Number(n) => {
                    let Some(d) = n.as_i64() else {
                        return false;
                    };
                    if Some(d) != doc.demand_no {
                        return false;
                    }
                }
                Value::String(s) => {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        let Ok(d) = trimmed.parse::<i64>() else {
                            return false;
                        };
                        if Some(d) != doc.demand_no {
                            return false;
                        }
                    }
                }
                _ => return false,
            }
        }
    }
    true
}

fn read_rows<'a>(
    lines_by_number: &'a HashMap<String, LineReading>,
    rows_val: Option<&Value>,
) -> Result<Vec<&'a LineReading>, String> {
    let Some(arr) = rows_val.and_then(Value::as_array) else {
        return Err("no row was specified".to_string());
    };
    if arr.is_empty() {
        return Err("no row was specified".to_string());
    }
    if arr.len() > MAX_ROWS_PER_LINE {
        return Err(format!(
            "row list exceeds maximum {MAX_ROWS_PER_LINE} rows per line (got {})",
            arr.len()
        ));
    }
    let mut found: Vec<&'a LineReading> = Vec::new();
    let mut seen_nums: HashSet<&str> = HashSet::new();

    for locator in arr {
        let Some(obj) = locator.as_object() else {
            return Err("a row was not specified as an object".to_string());
        };
        let number = obj
            .get("number")
            .and_then(|v| match v {
                Value::String(s) => Some(s.trim().to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .unwrap_or_default();
        let Some(reading) = lines_by_number.get(&number) else {
            let disp = if number.is_empty() { "?" } else { &number };
            return Err(format!(
                "line {disp} is not printed with figures in this statement"
            ));
        };
        if let Some(expected) = obj.get("name").and_then(Value::as_str) {
            if !expected.trim().is_empty()
                && normalise_name(&reading.full_name()) != normalise_name(expected)
            {
                return Err(format!(
                    "line {number} is printed under a different name than the task gives"
                ));
            }
        }
        if !seen_nums.insert(reading.number.as_str()) {
            return Err(format!("line {number} is listed twice"));
        }
        found.push(reading);
    }

    let spending: Vec<&'a LineReading> = found
        .into_iter()
        .filter(|r| !BOOK_ENTRY_RE.is_match(&r.name))
        .collect();
    if spending.is_empty() {
        Err("the listed rows contain only book entries".to_string())
    } else {
        Ok(spending)
    }
}

fn pair_allocations<'a>(
    estimates: &[&'a LineReading],
    actuals: &[&'a LineReading],
) -> (
    Vec<(&'a LineReading, &'a LineReading)>,
    Vec<String>,
    Vec<String>,
) {
    if estimates.len() == 1 && actuals.len() == 1 {
        let pairs = if estimates[0].values[COL_BUDGET_PREV].unwrap_or(0.0) > 0.0 {
            vec![(estimates[0], actuals[0])]
        } else {
            Vec::new()
        };
        return (pairs, Vec::new(), Vec::new());
    }

    let funded_estimates: Vec<&'a LineReading> = estimates
        .iter()
        .copied()
        .filter(|row| row.values[COL_BUDGET_PREV].unwrap_or(0.0) > 0.0)
        .collect();
    let mut unmatched_actuals: Vec<&'a LineReading> = actuals.to_vec();
    let mut pairs: Vec<(&'a LineReading, &'a LineReading)> = Vec::new();
    let mut after_pass1: Vec<&'a LineReading> = Vec::new();

    // Pass 1: exact normalized name AND matching next-year common BE.
    for row in funded_estimates {
        let name = normalise_name(&row.name);
        let est_common = row.values[COL_BUDGET].filter(|&v| v > 0.0);
        if let Some(ec) = est_common {
            if let Some(idx) = unmatched_actuals.iter().position(|act| {
                normalise_name(&act.name) == name
                    && act.values[COL_BUDGET_PREV].is_some_and(|v| {
                        v.is_finite() && ec.is_finite() && (v - ec).abs() <= FIGURE_TOLERANCE
                    })
            }) {
                let act = unmatched_actuals.remove(idx);
                pairs.push((row, act));
                continue;
            }
        }
        after_pass1.push(row);
    }

    // Pass 2: exact normalized name.
    let mut still_missing: Vec<&'a LineReading> = Vec::new();
    for row in after_pass1 {
        let name = normalise_name(&row.name);
        if let Some(idx) = unmatched_actuals
            .iter()
            .position(|act| normalise_name(&act.name) == name)
        {
            let act = unmatched_actuals.remove(idx);
            pairs.push((row, act));
        } else {
            still_missing.push(row);
        }
    }

    // Pass 3: matching next-year common BE (renamed component).
    let mut missing = Vec::new();
    for row in still_missing {
        if let Some(est_common) = row.values[COL_BUDGET] {
            if est_common > 0.0 {
                if let Some(idx) = unmatched_actuals.iter().position(|act| {
                    act.values[COL_BUDGET_PREV].is_some_and(|v| {
                        v.is_finite()
                            && est_common.is_finite()
                            && (v - est_common).abs() <= FIGURE_TOLERANCE
                    })
                }) {
                    let act = unmatched_actuals.remove(idx);
                    pairs.push((row, act));
                    continue;
                }
            }
        }
        missing.push(row.number.clone());
    }
    let extra_actuals: Vec<String> = unmatched_actuals
        .into_iter()
        .map(|a| a.number.clone())
        .collect();
    (pairs, missing, extra_actuals)
}

/// Funded estimate components whose actuals counterpart prints `'...'` (`None`) without
/// meeting the METHODOLOGY.md nil-actual criteria (carried into next year in both statements
/// with matching common figure, and revised estimate already cut to <= 25% of BE).
fn unevaluable_nil_actual_components(pairs: &[(&LineReading, &LineReading)]) -> Vec<String> {
    let mut bad = Vec::new();
    for &(est_row, act_row) in pairs {
        if act_row.values[COL_ACTUAL].is_some() {
            continue;
        }
        let comp_be = est_row.values[COL_BUDGET_PREV].unwrap_or(0.0);
        if comp_be <= 0.0 {
            continue;
        }
        let comp_re = est_row.values[COL_REVISED_PREV].unwrap_or(0.0);
        let comp_carried = match (est_row.values[COL_BUDGET], act_row.values[COL_BUDGET_PREV]) {
            (Some(ce), Some(ca)) => {
                ce.is_finite() && ca.is_finite() && (ce - ca).abs() <= FIGURE_TOLERANCE
            }
            _ => false,
        };
        if !comp_be.is_finite()
            || !comp_re.is_finite()
            || comp_re < 0.0
            || !comp_carried
            || comp_re > NIL_ACTUAL_MAX_REVISED_SHARE * comp_be
        {
            bad.push(act_row.number.clone());
        }
    }
    bad
}

fn column_sum(rows: &[&LineReading], column: usize) -> Option<f64> {
    let mut sum = 0.0;
    let mut any = false;
    for row in rows {
        if let Some(v) = row.values[column] {
            sum += v;
            any = true;
        }
    }
    any.then(|| round2(sum))
}

fn format_numbers(rows: &[&LineReading]) -> String {
    if rows.len() == 1 {
        return format!("line {}", rows[0].number);
    }
    let nums: Vec<&str> = rows.iter().map(|r| r.number.as_str()).collect();
    let last = nums[nums.len() - 1];
    format!(
        "lines {} and {last} (added together)",
        nums[..nums.len() - 1].join(", ")
    )
}

fn make_citations(
    url: &str,
    sha: &str,
    rows: &[&LineReading],
    role: &str,
    budget: &str,
) -> Vec<Citation> {
    let cit_source_url = (!url.is_empty()).then(|| url.to_string());
    let cit_source_sha = cit_source_url
        .as_ref()
        .and_then(|_| (!sha.is_empty()).then(|| sha.to_string()));
    rows.iter()
        .map(|row| {
            let mut extra = Map::new();
            extra.insert(
                "printed_line".into(),
                Value::String(neutral_text(&row.printed.join(" | "))),
            );
            extra.insert(
                "document".into(),
                Value::String(neutral_text(&format!(
                    "Notes on Demands for Grants, Union Budget {budget}"
                ))),
            );
            Citation {
                source_url: cit_source_url.clone(),
                source_sha256: cit_source_sha.clone(),
                role: Some(role.to_string()),
                page: u32::try_from(row.page).ok(),
                extra,
                ..Default::default()
            }
        })
        .collect()
}

fn source_locator_from_citations(cites: &[Citation]) -> String {
    let mut seen = HashSet::new();
    let mut parts = Vec::new();
    for c in cites {
        if let Some(p) = c.page {
            if seen.insert(p) {
                parts.push(format!("p.{p}"));
            }
        }
    }
    parts.join(", ")
}

/// Run the UB1 deterministic Union Budget engine.
pub fn run_ub1(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    if let Some(fail) =
        digest_gate_failure_engine_output("UB1", records, ctx, "budget_and_treasury_expenditure")
    {
        return Ok(fail);
    }

    let spec = ctx
        .get("union_budget")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let year = spec
        .get("financial_year")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let all_line_specs: Vec<&Map<String, Value>> = spec
        .get("lines")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();
    let split_at = all_line_specs.len().min(MAX_LINES_PER_TASK);
    let line_specs = &all_line_specs[..split_at];
    let overflow_line_specs = &all_line_specs[split_at..];

    let raw_thresholds = spec.get("thresholds").and_then(Value::as_object);
    let threshold_pct = parse_threshold(
        raw_thresholds.and_then(|t| t.get("unspent_pct")),
        DEFAULT_UNSPENT_PCT,
    );
    let threshold_crore = parse_threshold(
        raw_thresholds.and_then(|t| t.get("unspent_crore")),
        DEFAULT_UNSPENT_CRORE,
    );

    let estimates_url = safe_url(first_non_blank_value(
        ctx,
        &["retrieval_url", "dataset_url"],
    ));
    let estimates_sha = first_non_blank_value(ctx, &["expected_sha256", "observed_sha256"])
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let actuals_url = safe_url(first_non_blank_value(
        ctx,
        &["secondary_url", "secondary_dataset_url"],
    ));
    let actuals_sha = first_non_blank_value(
        ctx,
        &[
            "secondary_expected_sha256",
            "secondary_sha256",
            "secondary_observed_sha256",
            "observed_secondary_sha256",
        ],
    )
    .and_then(Value::as_str)
    .unwrap_or("")
    .trim()
    .to_ascii_lowercase();
    let jurisdiction = neutral_text(
        ctx.get("jurisdiction")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Union of India"),
    );
    let threshold_pct_str = format_threshold_pct(threshold_pct);
    let lead_source_url = (!estimates_url.is_empty()).then(|| estimates_url.clone());
    let lead_artifact_sha = lead_source_url
        .as_ref()
        .and_then(|_| (!estimates_sha.is_empty()).then(|| estimates_sha.clone()));

    let skip_all = |reason: &str| -> EngineOutput {
        let uneval = all_line_specs.len().max(1);
        let readings: Vec<Value> = all_line_specs
            .iter()
            .map(|item| {
                json!({
                    "key": item.get("key").and_then(Value::as_str).unwrap_or(""),
                    "status": "unevaluable",
                    "reason": reason,
                })
            })
            .collect();
        let summary = format!(
            "UB1 read 0 of {} budget lines: {reason}.",
            all_line_specs.len()
        );
        let mut meta = Map::new();
        meta.insert("unevaluable_count".into(), json!(uneval));
        meta.insert(
            "amount_type".into(),
            Value::String("budget_and_treasury_expenditure".into()),
        );
        meta.insert("readings".into(), Value::Array(readings));
        meta.insert("summary".into(), Value::String(summary));
        EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: uneval,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "budget_and_treasury_expenditure".into(),
            engine_meta: meta,
        }
    };

    if !YEAR_RE.is_match(&year) || line_specs.is_empty() {
        return Ok(skip_all("the task names no financial year or no lines"));
    }

    let (primary_pages, secondary_pages) = pages_by_document(records);
    let estimates_doc = parse_statement(&primary_pages);
    let actuals_doc = (!secondary_pages.is_empty()).then(|| parse_statement(&secondary_pages));

    match &estimates_doc.periods {
        Some(p) if p[1] == year && p[2] == year => {}
        _ => {
            return Ok(skip_all(&format!(
                "the estimates statement does not print budget and revised estimates for {year}"
            )));
        }
    }
    if !document_matches(&estimates_doc, spec.get("estimates_document")) {
        return Ok(skip_all(
            "the estimates statement is not the Demand the task names",
        ));
    }

    let actuals_usable = actuals_doc.as_ref().is_some_and(|doc| {
        doc.periods.as_ref().is_some_and(|p| p[0] == year)
            && document_matches(doc, spec.get("actuals_document"))
    });

    let estimates_lines: HashMap<String, LineReading> = numbered_lines(&estimates_doc)
        .into_iter()
        .map(|r| (r.number.clone(), r))
        .collect();
    let actuals_lines: HashMap<String, LineReading> = if actuals_usable {
        actuals_doc
            .as_ref()
            .map(numbered_lines)
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r.number.clone(), r))
            .collect()
    } else {
        HashMap::new()
    };

    let ministry_disp = neutral_text(&display_ministry(&estimates_doc.ministry));
    let ministry = if ministry_disp.is_empty() {
        "Ministry of Finance".to_string()
    } else {
        ministry_disp
    };
    let department = neutral_text(&estimates_doc.department);
    let demand_label = estimates_doc.demand_label();
    let where_str = if department.is_empty() {
        demand_label.clone()
    } else {
        format!("{demand_label}, {department}")
    };

    let mut readings: Vec<Value> = Vec::new();
    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared = 0usize;
    let mut unevaluable = 0usize;
    let mut audited_crore = 0.0f64;

    for item in line_specs {
        let key = item
            .get("key")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("line")
            .to_string();

        let est_rows = match read_rows(&estimates_lines, item.get("estimates")) {
            Ok(rows) => rows,
            Err(why) => {
                unevaluable += 1;
                readings.push(json!({"key": key, "status": "unevaluable", "reason": why}));
                continue;
            }
        };

        let Some(budget_estimate) = column_sum(&est_rows, COL_BUDGET_PREV) else {
            unevaluable += 1;
            readings.push(json!({
                "key": key,
                "status": "unevaluable",
                "reason": "no budget estimate is printed for the year",
            }));
            continue;
        };
        if !budget_estimate.is_finite()
            || budget_estimate <= 0.0
            || !(budget_estimate * CRORE).is_finite()
        {
            unevaluable += 1;
            readings.push(json!({
                "key": key,
                "status": "unevaluable",
                "reason": if !budget_estimate.is_finite() || !(budget_estimate * CRORE).is_finite() {
                    "the printed budget estimate overflows representable currency bounds"
                } else {
                    "no budget estimate is printed for the year"
                },
            }));
            continue;
        }

        let revised_printed = column_sum(&est_rows, COL_REVISED_PREV);
        let revised = revised_printed.unwrap_or(0.0);
        if !revised.is_finite() || !(revised * CRORE).is_finite() {
            unevaluable += 1;
            readings.push(json!({
                "key": key,
                "status": "unevaluable",
                "reason": "the printed revised estimate overflows representable currency bounds",
            }));
            continue;
        }

        let raw_name = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| est_rows[0].full_name());
        let name = neutral_text(&truncate_scrubbed_then_neutralize(
            &raw_name,
            MAX_NAME_LENGTH,
            false,
        ));
        let entity = entity_label(&name, &department);
        let on_lines = format_numbers(&est_rows);

        let scope = &est_rows[0].parents;
        let mut title_entity = entity.clone();
        if !scope.is_empty()
            && est_rows.iter().all(|r| &r.parents == scope)
            && normalise_name(name.rsplit(" > ").next().unwrap_or(&name))
                == normalise_name(&scope[scope.len() - 1])
            && estimates_lines.values().any(|row| {
                &row.parents == scope
                    && !est_rows.iter().any(|er| er.number == row.number)
                    && !BOOK_ENTRY_RE.is_match(&row.name)
                    && row.values[COL_BUDGET_PREV].unwrap_or(0.0) > 0.0
            })
        {
            let numbers = est_rows
                .iter()
                .map(|r| r.number.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let suffix = format!(" (budget lines {numbers})");
            let max_base = MAX_ENTITY_LENGTH
                .saturating_sub(suffix.chars().count())
                .max(40);
            let base = if entity.chars().count() <= max_base {
                entity.clone()
            } else {
                neutral_text(&truncate_scrubbed_then_neutralize(&entity, max_base, true))
            };
            title_entity = neutral_text(&format!("{base}{suffix}"));
        }

        let mut cites = make_citations(
            &estimates_url,
            &estimates_sha,
            &est_rows,
            "estimates",
            &estimates_doc.budget,
        );
        let mut reading_obj = Map::new();
        reading_obj.insert("key".into(), Value::String(key.clone()));
        reading_obj.insert("status".into(), Value::String("read".into()));
        reading_obj.insert(
            "rows".into(),
            Value::Array(
                est_rows
                    .iter()
                    .map(|r| Value::String(r.number.clone()))
                    .collect(),
            ),
        );
        reading_obj.insert("budget_estimate".into(), json!(budget_estimate));
        reading_obj.insert("revised_estimate".into(), json!(revised));
        reading_obj.insert("unit".into(), Value::String("crore".into()));

        let mut act_rows: Vec<&LineReading> = Vec::new();
        let has_actuals_spec = item.get("actuals").is_some_and(|v| !v.is_null());
        if has_actuals_spec {
            if !actuals_usable || actuals_doc.is_none() {
                unevaluable += 1;
                reading_obj.insert("status".into(), Value::String("unevaluable".into()));
                reading_obj.insert(
                    "reason".into(),
                    Value::String(format!(
                        "the actuals statement does not print actuals for {year}"
                    )),
                );
                readings.push(Value::Object(reading_obj));
                continue;
            }
            match read_rows(&actuals_lines, item.get("actuals")) {
                Ok(rows) => act_rows = rows,
                Err(why) => {
                    unevaluable += 1;
                    reading_obj.insert("status".into(), Value::String("unevaluable".into()));
                    reading_obj.insert("reason".into(), Value::String(format!("actuals: {why}")));
                    readings.push(Value::Object(reading_obj));
                    continue;
                }
            }
            let (matched_pairs, missing, extra_actuals) = pair_allocations(&est_rows, &act_rows);
            if !missing.is_empty() {
                unevaluable += 1;
                reading_obj.insert("status".into(), Value::String("unevaluable".into()));
                reading_obj.insert(
                    "reason".into(),
                    Value::String(format!(
                        "No actuals counterpart for estimates line(s) {}",
                        missing.join(", ")
                    )),
                );
                readings.push(Value::Object(reading_obj));
                continue;
            }
            if est_rows.len() > 1 && !extra_actuals.is_empty() {
                unevaluable += 1;
                reading_obj.insert("status".into(), Value::String("unevaluable".into()));
                reading_obj.insert(
                    "reason".into(),
                    Value::String(format!(
                        "Actuals line(s) {} could not be paired with an estimates component",
                        extra_actuals.join(", ")
                    )),
                );
                readings.push(Value::Object(reading_obj));
                continue;
            }
            let link = item
                .get("link")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("name+figure");
            let common_est = column_sum(&est_rows, COL_BUDGET);
            let common_act = column_sum(&act_rows, COL_BUDGET_PREV);
            let both_printed = common_est.is_some() && common_act.is_some();
            if let (Some(ce), Some(ca)) = (common_est, common_act) {
                if !ce.is_finite() || !ca.is_finite() || (ce - ca).abs() > FIGURE_TOLERANCE {
                    unevaluable += 1;
                    reading_obj.insert("status".into(), Value::String("unevaluable".into()));
                    reading_obj.insert(
                        "reason".into(),
                        Value::String(
                            "the two budgets print different budget estimates for the year in between, so the line was regrouped".into(),
                        ),
                    );
                    readings.push(Value::Object(reading_obj));
                    continue;
                }
            }
            if link != "name" && !both_printed {
                unevaluable += 1;
                reading_obj.insert("status".into(), Value::String("unevaluable".into()));
                reading_obj.insert(
                    "reason".into(),
                    Value::String(
                        "the two budgets do not print a common figure for this line".into(),
                    ),
                );
                readings.push(Value::Object(reading_obj));
                continue;
            }
            let link_used = if both_printed { "name+figure" } else { "name" };
            reading_obj.insert("link".into(), Value::String(link_used.into()));

            let nil_actual_components = unevaluable_nil_actual_components(&matched_pairs);
            let aggregate_nil_unevaluable = (column_sum(&act_rows, COL_ACTUAL).is_none()
                || (est_rows.len() == 1
                    && act_rows.len() > 1
                    && act_rows.iter().any(|r| r.values[COL_ACTUAL].is_none())))
                && (!both_printed
                    || revised < 0.0
                    || revised > NIL_ACTUAL_MAX_REVISED_SHARE * budget_estimate);
            if !nil_actual_components.is_empty() || aggregate_nil_unevaluable {
                unevaluable += 1;
                reading_obj.insert("status".into(), Value::String("unevaluable".into()));
                let reason = if !nil_actual_components.is_empty() && act_rows.len() > 1 {
                    format!(
                        "no actual is printed on component line(s) {} although its revised estimate stood or it was not carried into the next year, so it may be printed under another line",
                        nil_actual_components.join(", ")
                    )
                } else {
                    "no actual is printed on this line although its revised estimate stood, so it may be printed under another line".to_string()
                };
                reading_obj.insert("reason".into(), Value::String(reason));
                readings.push(Value::Object(reading_obj));
                continue;
            }
        }

        if let (false, Some(act_doc)) = (act_rows.is_empty(), actuals_doc.as_ref()) {
            let actual_printed = column_sum(&act_rows, COL_ACTUAL);
            let actual = actual_printed.unwrap_or(0.0);
            if !actual.is_finite() || !(actual * CRORE).is_finite() {
                unevaluable += 1;
                reading_obj.insert("status".into(), Value::String("unevaluable".into()));
                reading_obj.insert(
                    "reason".into(),
                    Value::String(
                        "the printed actual overflows representable currency bounds".into(),
                    ),
                );
                readings.push(Value::Object(reading_obj));
                continue;
            }
            if actual < 0.0 {
                unevaluable += 1;
                reading_obj.insert("status".into(), Value::String("unevaluable".into()));
                reading_obj.insert(
                    "reason".into(),
                    Value::String("the printed actual is negative (net of recoveries)".into()),
                );
                readings.push(Value::Object(reading_obj));
                continue;
            }
            if revised < 0.0 {
                unevaluable += 1;
                reading_obj.insert("status".into(), Value::String("unevaluable".into()));
                reading_obj.insert(
                    "reason".into(),
                    Value::String(
                        "the printed revised estimate is negative (net of recoveries)".into(),
                    ),
                );
                readings.push(Value::Object(reading_obj));
                continue;
            }
            let unspent = round2(budget_estimate - actual);
            let pct = (unspent / budget_estimate) * 100.0;
            let pct_r2 = round2(pct);
            if !unspent.is_finite()
                || !pct.is_finite()
                || !pct_r2.is_finite()
                || !(unspent * CRORE).is_finite()
            {
                unevaluable += 1;
                reading_obj.insert("status".into(), Value::String("unevaluable".into()));
                reading_obj.insert(
                    "reason".into(),
                    Value::String("computed unspent variance is not finite".into()),
                );
                readings.push(Value::Object(reading_obj));
                continue;
            }
            let link_val = reading_obj
                .get("link")
                .and_then(Value::as_str)
                .unwrap_or("name+figure")
                .to_string();
            reading_obj.insert("actual".into(), json!(actual));
            reading_obj.insert("unspent".into(), json!(unspent));
            reading_obj.insert("unspent_pct".into(), json!(pct_r2));
            readings.push(Value::Object(reading_obj));
            if ((audited_crore + budget_estimate) * CRORE).is_finite() {
                audited_crore += budget_estimate;
            }

            // Inclusive thresholds per METHODOLOGY.md: at least threshold_pct (10%) and at least threshold_crore (1 Cr).
            if unspent + 1e-9 < threshold_crore || pct + 1e-9 < threshold_pct {
                cleared += 1;
                continue;
            }
            cites.extend(make_citations(
                &actuals_url,
                &actuals_sha,
                &act_rows,
                "actuals",
                &act_doc.budget,
            ));
            let revised_cut = round2(budget_estimate - revised);
            let revised_words = match revised_printed {
                Some(_) => format!("a revised estimate of {}", format_crore(revised)),
                None => "no revised estimate ('...')".to_string(),
            };
            let (title, actual_words) = match actual_printed {
                Some(_) => (
                    format!(
                        "{title_entity}: actual expenditure in {year} was {pct:.1}% below the budget estimate"
                    ),
                    format!("an actual expenditure of {}", format_crore(actual)),
                ),
                None => (
                    format!(
                        "{title_entity}: no actual expenditure is printed for {year} against a budget estimate of {}",
                        format_crore(budget_estimate)
                    ),
                    "no actual expenditure ('...')".to_string(),
                ),
            };
            let matched_note = if link_val == "name+figure" {
                "The two statements print the same budget estimate for the year in between, which ties the rows together. "
            } else {
                "The two statements print no common figure for this line; the rows are matched by printed name and heading. "
            };
            let revised_drop_clause = if (0.01..=unspent).contains(&revised_cut) {
                format!(
                    ", of which {} was already dropped at the revised-estimate stage. ",
                    format_crore(revised_cut)
                )
            } else {
                ". ".to_string()
            };
            let summary = format!(
                "Union Budget {} prints a budget estimate of {} and {} for {year} on {on_lines} '{name}' of {where_str}. \
                 Union Budget {} prints {actual_words} for {year} on {}: {} ({pct:.1}%) below the budget estimate{revised_drop_clause}{matched_note}\
                 This is a comparison of figures printed in official budget documents for public review, not a finding of wrongdoing.",
                estimates_doc.budget,
                format_crore(budget_estimate),
                revised_words,
                act_doc.budget,
                format_numbers(&act_rows),
                format_crore(unspent),
            );
            let mut metrics = Map::new();
            metrics.insert("line_key".into(), Value::String(neutral_text(&key)));
            metrics.insert(
                "compare".into(),
                Value::String("actual_vs_budget_estimate".into()),
            );
            metrics.insert("budget_estimate".into(), json!(budget_estimate));
            metrics.insert("revised_estimate".into(), json!(revised));
            metrics.insert("actual".into(), json!(actual));
            metrics.insert("unspent".into(), json!(unspent));
            metrics.insert("unspent_pct".into(), json!(round2(pct)));
            metrics.insert("revised_cut".into(), json!(revised_cut));
            metrics.insert("actual_printed".into(), json!(actual_printed.is_some()));
            metrics.insert("rows_added".into(), json!(est_rows.len()));
            metrics.insert("unit".into(), Value::String("crore".into()));
            metrics.insert("threshold_pct".into(), json!(threshold_pct));
            metrics.insert("threshold_crore".into(), json!(threshold_crore));
            metrics.insert("link".into(), Value::String(link_val));

            let locator = source_locator_from_citations(&cites);
            leads.push(AuditLead {
                title,
                summary,
                methodology_code: "UB1".into(),
                entity_name: entity,
                jurisdiction: jurisdiction.clone(),
                fiscal_year: format!("FY{year}"),
                monetary_exposure_inr: unspent * CRORE,
                severity: severity_for(pct, unspent),
                rule_triggered: format!("UB1-ACTUAL-BELOW-BE>={threshold_pct_str}%"),
                anomaly_metrics: metrics,
                citations: cites,
                benign_explanations: BENIGN_ACTUAL.iter().map(|s| (*s).to_string()).collect(),
                suggested_authority: ministry.clone(),
                source_url: lead_source_url.clone(),
                artifact_sha256: lead_artifact_sha.clone(),
                source_locator: (!locator.is_empty()).then_some(locator),
                amount_type: Some("budget_and_treasury_expenditure".into()),
                ..Default::default()
            });
            continue;
        }

        // Estimates stage only (BE vs RE)
        if revised < 0.0 {
            unevaluable += 1;
            reading_obj.insert("status".into(), Value::String("unevaluable".into()));
            reading_obj.insert(
                "reason".into(),
                Value::String(
                    "the printed revised estimate is negative (net of recoveries)".into(),
                ),
            );
            readings.push(Value::Object(reading_obj));
            continue;
        }
        let missing_re_uncarried = est_rows.iter().any(|row| {
            row.values[COL_BUDGET_PREV].unwrap_or(0.0) > 0.0
                && row.values[COL_REVISED_PREV].is_none()
                && row.values[COL_BUDGET].is_none()
        });
        if (revised_printed.is_none() && column_sum(&est_rows, COL_BUDGET).is_none())
            || missing_re_uncarried
        {
            unevaluable += 1;
            reading_obj.insert("status".into(), Value::String("unevaluable".into()));
            reading_obj.insert(
                "reason".into(),
                Value::String(
                    "no revised estimate is printed and the line is not carried into the next year, so it may have been regrouped".into(),
                ),
            );
            readings.push(Value::Object(reading_obj));
            continue;
        }
        let cut = round2(budget_estimate - revised);
        let pct = (cut / budget_estimate) * 100.0;
        let pct_r2 = round2(pct);
        if !cut.is_finite() || !pct.is_finite() || !pct_r2.is_finite() || !(cut * CRORE).is_finite()
        {
            unevaluable += 1;
            reading_obj.insert("status".into(), Value::String("unevaluable".into()));
            reading_obj.insert(
                "reason".into(),
                Value::String("computed revised variance is not finite".into()),
            );
            readings.push(Value::Object(reading_obj));
            continue;
        }
        reading_obj.insert("revised_cut".into(), json!(cut));
        reading_obj.insert("revised_cut_pct".into(), json!(pct_r2));
        readings.push(Value::Object(reading_obj));
        if ((audited_crore + budget_estimate) * CRORE).is_finite() {
            audited_crore += budget_estimate;
        }

        // Inclusive thresholds per METHODOLOGY.md: at least threshold_pct (10%) and at least threshold_crore (1 Cr).
        if cut + 1e-9 < threshold_crore || pct + 1e-9 < threshold_pct {
            cleared += 1;
            continue;
        }
        let (title, revised_words) = match revised_printed {
            Some(_) => (
                format!(
                    "{title_entity}: revised estimate for {year} was {pct:.1}% below the budget estimate"
                ),
                format!("a revised estimate of {}", format_crore(revised)),
            ),
            None => (
                format!(
                    "{title_entity}: no revised estimate is printed for {year} against a budget estimate of {}",
                    format_crore(budget_estimate)
                ),
                "no revised estimate ('...')".to_string(),
            ),
        };
        let summary = format!(
            "Union Budget {} prints a budget estimate of {} and {} for {year} on {on_lines} '{name}' of {where_str}: \
             {} ({pct:.1}%) of the budget estimate was dropped at the revised-estimate stage. No actual expenditure for {year} is compared here. \
             This is a comparison of figures printed in an official budget document for public review, not a finding of wrongdoing.",
            estimates_doc.budget,
            format_crore(budget_estimate),
            revised_words,
            format_crore(cut),
        );
        let mut metrics = Map::new();
        metrics.insert("line_key".into(), Value::String(neutral_text(&key)));
        metrics.insert(
            "compare".into(),
            Value::String("revised_vs_budget_estimate".into()),
        );
        metrics.insert("budget_estimate".into(), json!(budget_estimate));
        metrics.insert("revised_estimate".into(), json!(revised));
        metrics.insert("revised_cut".into(), json!(cut));
        metrics.insert("revised_cut_pct".into(), json!(round2(pct)));
        metrics.insert("revised_printed".into(), json!(revised_printed.is_some()));
        metrics.insert("rows_added".into(), json!(est_rows.len()));
        metrics.insert("unit".into(), Value::String("crore".into()));
        metrics.insert("threshold_pct".into(), json!(threshold_pct));
        metrics.insert("threshold_crore".into(), json!(threshold_crore));

        let locator = source_locator_from_citations(&cites);
        leads.push(AuditLead {
            title,
            summary,
            methodology_code: "UB1".into(),
            entity_name: entity,
            jurisdiction: jurisdiction.clone(),
            fiscal_year: format!("FY{year}"),
            monetary_exposure_inr: cut * CRORE,
            severity: severity_for(pct, cut),
            rule_triggered: format!("UB1-RE-BELOW-BE>={threshold_pct_str}%"),
            anomaly_metrics: metrics,
            citations: cites,
            benign_explanations: BENIGN_REVISED.iter().map(|s| (*s).to_string()).collect(),
            suggested_authority: ministry.clone(),
            source_url: lead_source_url.clone(),
            artifact_sha256: lead_artifact_sha.clone(),
            source_locator: (!locator.is_empty()).then_some(locator),
            amount_type: Some("budget_and_treasury_expenditure".into()),
            ..Default::default()
        });
    }

    for item in overflow_line_specs {
        let key = item
            .get("key")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("line");
        unevaluable += 1;
        readings.push(json!({
            "key": key,
            "status": "unevaluable",
            "reason": format!("line exceeds maximum {MAX_LINES_PER_TASK} lines per task"),
        }));
    }

    leads.sort_by(|a, b| {
        b.monetary_exposure_inr
            .total_cmp(&a.monetary_exposure_inr)
            .then_with(|| a.title.cmp(&b.title))
    });

    let total_detected = leads.len();
    let max_leads = resolve_max_leads(ctx, 50);
    if leads.len() > max_leads {
        leads.truncate(max_leads);
    }
    let omitted = total_detected.saturating_sub(leads.len());

    let read_count = readings
        .iter()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("read"))
        .count();
    let mut summary = format!(
        "UB1 read {read_count} of {} budget lines for {year} ({where_str}): {total_detected} below the budget estimate by at least {threshold_pct_str}%, {cleared} within it, {unevaluable} unevaluable.",
        all_line_specs.len(),
    );
    if omitted > 0 {
        summary.push_str(&format!(" The configured limit omitted {omitted} signals."));
    }
    let mut meta = Map::new();
    meta.insert("omitted_leads".into(), json!(omitted));
    meta.insert("unevaluable_count".into(), json!(unevaluable));
    meta.insert(
        "amount_type".into(),
        Value::String("budget_and_treasury_expenditure".into()),
    );
    meta.insert("readings".into(), Value::Array(readings));
    meta.insert("summary".into(), Value::String(summary));

    Ok(EngineOutput {
        leads,
        cleared_count: cleared,
        unevaluable_count: unevaluable,
        monetary_audited_inr: audited_crore * CRORE,
        omitted_leads: omitted,
        amount_type: "budget_and_treasury_expenditure".into(),
        engine_meta: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_est_page() -> String {
        [
            "Notes on Demands for Grants, 2020-2021  57",
            "No. 42/Department of Health and Family Welfare",
            "MINISTRY OF HEALTH AND FAMILY WELFARE",
            "DEMAND NO. 42",
            "Department of Health and Family Welfare",
            "(In ` crores)",
            "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "A. The Budget allocations, net of recoveries, are given below:",
            "1. Secretariat 10.00 ... 10.00 12.00 ... 12.00 11.00 ... 11.00 13.00 ... 13.00",
            "2. National AIDS Control Programme 50.00 ... 50.00 100.00 ... 100.00 60.00 ... 60.00 120.00 ... 120.00",
            "Grand Total 60.00 ... 60.00 112.00 ... 112.00 71.00 ... 71.00 133.00 ... 133.00",
        ]
        .join("\n")
    }

    fn sample_act_page() -> String {
        [
            "Notes on Demands for Grants, 2021-2022  61",
            "No. 44/Department of Health and Family Welfare",
            "MINISTRY OF HEALTH AND FAMILY WELFARE",
            "DEMAND NO. 44",
            "Department of Health and Family Welfare",
            "(In ` crores)",
            "Actual 2019-2020 Budget 2020-2021 Revised 2020-2021 Budget 2021-2022",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "A. The Budget allocations, net of recoveries, are given below:",
            "1. Secretariat 11.50 ... 11.50 13.00 ... 13.00 12.00 ... 12.00 14.00 ... 14.00",
            "2. National AIDS Control Programme 55.00 ... 55.00 120.00 ... 120.00 110.00 ... 110.00 130.00 ... 130.00",
            "Grand Total 66.50 ... 66.50 133.00 ... 133.00 122.00 ... 122.00 144.00 ... 144.00",
        ]
        .join("\n")
    }

    #[test]
    fn split_segments_prevents_crit04_column_shift_on_adjacent_subline_number() {
        let line = "12.02 First Scheme 1.00 2.00 3.00 4.00 5.00 6.00 7.00 8.00 9.00 10.00 11.00 12.00 12.03 Second Scheme 13.00 ... 13.00 14.00 ... 14.00 15.00 ... 15.00 16.00 ... 16.00";
        let segs = split_segments(line);
        assert_eq!(
            segs.len(),
            2,
            "must split into 2 distinct rows, got {segs:?}"
        );
        assert_eq!(segs[0].0, vec!["12.02", "First", "Scheme"]);
        let v0 = segs[0].1.as_ref().expect("first row 12 values");
        assert_eq!(v0.len(), 12);
        assert_eq!(v0[0], "1.00");
        assert_eq!(v0[11], "12.00");
        assert_eq!(segs[1].0, vec!["12.03", "Second", "Scheme"]);
        let v1 = segs[1].1.as_ref().expect("second row 12 values");
        assert_eq!(v1.len(), 12);
        assert_eq!(v1[0], "13.00");
        assert_eq!(v1[11], "16.00");

        // Label ending with a decimal rate right before 12 values + adjacent dotted sub-row
        let line_rate = "12.02 Loan @ 7.50 1.00 ... 1.00 2.00 ... 2.00 3.00 ... 3.00 4.00 ... 4.00 12.03 Next Scheme 5.00 ... 5.00 6.00 ... 6.00 7.00 ... 7.00 8.00 ... 8.00";
        let segs_rate = split_segments(line_rate);
        assert_eq!(segs_rate.len(), 2);
        assert_eq!(segs_rate[0].0, vec!["12.02", "Loan", "@", "7.50"]);
        assert_eq!(segs_rate[1].0, vec!["12.03", "Next", "Scheme"]);
    }

    #[test]
    fn unit_header_never_captured_as_department() {
        for unit_line in [
            "(In crores)",
            "(In ` crores)",
            "(In ₹ crores)",
            "(In Rs. crores)",
            "(Rs. in crores)",
            "(In crores of Rupees)",
            "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
        ] {
            let mut pages = BTreeMap::new();
            pages.insert(
                1,
                [
                    "Notes on Demands for Grants, 2020-2021  12",
                    "MINISTRY OF HOME AFFAIRS",
                    "DEMAND NO. 51",
                    unit_line,
                    "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
                    "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
                    "1. Police 10.00 ... 10.00 20.00 ... 20.00 15.00 ... 15.00 25.00 ... 25.00",
                    "Grand Total 10.00 ... 10.00 20.00 ... 20.00 15.00 ... 15.00 25.00 ... 25.00",
                ]
                .join("\n"),
            );
            let doc = parse_statement(&pages);
            assert_eq!(doc.demand_no, Some(51));
            assert_eq!(
                doc.department, "",
                "Unit/header line {unit_line:?} leaked into department"
            );
        }
    }

    #[test]
    fn document_matches_normalizes_int_str_and_rejects_bool_and_re_only_inclusive_ge() {
        let doc = SbeDocument {
            budget: "2020-21".into(),
            demand_no: Some(62),
            ..Default::default()
        };
        assert!(document_matches(
            &doc,
            Some(&json!({"budget": "2020-21", "demand_no": 62}))
        ));
        assert!(document_matches(
            &doc,
            Some(&json!({"budget": " 2020-21 ", "demand_no": " 62 "}))
        ));
        assert!(!document_matches(
            &doc,
            Some(&json!({"budget": "2020-21", "demand_no": "63"}))
        ));
        assert!(!document_matches(
            &doc,
            Some(&json!({"budget": "2020-21", "demand_no": true}))
        ));
        assert!(!document_matches(
            &doc,
            Some(&json!({"budget": "2020-21", "demand_no": "bad"}))
        ));

        // D-40 RE-only stage: exact 10.0% flags UB1-RE-BELOW-BE>=10% per METHODOLOGY.md; <10% clears.
        let est = [
            "Notes on Demands for Grants, 2020-2021 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 62",
            "Department of Health",
            "(In ` crores)",
            "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1. Exact Boundary 80.00 ... 80.00 100.00 ... 100.00 90.00 ... 90.00 100.00 ... 100.00",
            "2. Below Boundary 80.00 ... 80.00 100.00 ... 100.00 90.01 ... 90.01 100.00 ... 100.00",
            "Grand Total 160.00 ... 160.00 200.00 ... 200.00 180.01 ... 180.01 200.00 ... 200.00",
        ]
        .join("\n");
        let rec: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": est, "document": "primary"}))
                .expect("rec");
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://www.indiabudget.gov.in/a.pdf",
            "union_budget": {
                "financial_year": "2019-20",
                "estimates_document": {"budget": "2020-21", "demand_no": "62"},
                "lines": [
                    {"key": "1", "estimates": [{"number": "1", "name": "Exact Boundary"}]},
                    {"key": "2", "estimates": [{"number": "2", "name": "Below Boundary"}]}
                ]
            }
        }))
        .expect("ctx");
        let out = run_ub1(&[rec], &ctx).expect("run_ub1 re");
        assert_eq!(out.cleared_count, 1);
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].rule_triggered, "UB1-RE-BELOW-BE>=10%");
        assert_eq!(out.leads[0].anomaly_metrics["line_key"], json!("1"));
    }

    #[test]
    fn run_ub1_detects_actual_shortfall_and_respects_inclusive_threshold() {
        let r1: Record = serde_json::from_value(json!({
            "page": 1, "raw_text": sample_est_page(), "document": "primary"
        }))
        .expect("record");
        let r2: Record = serde_json::from_value(json!({
            "page": 1, "raw_text": sample_act_page(), "document": "secondary"
        }))
        .expect("record");
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://www.indiabudget.gov.in/budget2020-21/doc/eb/sbe42.pdf",
            "expected_sha256": "a".repeat(64),
            "secondary_url": "https://www.indiabudget.gov.in/budget2021-22/doc/eb/sbe44.pdf",
            "secondary_expected_sha256": "b".repeat(64),
            "union_budget": {
                "financial_year": "2019-20",
                "estimates_document": {"budget": "2020-21", "demand_no": "42"},
                "actuals_document": {"budget": "2021-22", "demand_no": 44},
                "lines": [
                    {
                        "key": "1",
                        "estimates": [{"number": "1", "name": "Secretariat"}],
                        "actuals": [{"number": "1", "name": "Secretariat"}],
                        "link": "name+figure"
                    },
                    {
                        "key": "2",
                        "estimates": [{"number": "2", "name": "National AIDS Control Programme"}],
                        "actuals": [{"number": "2", "name": "National AIDS Control Programme"}],
                        "link": "name+figure"
                    }
                ]
            }
        }))
        .expect("ctx");

        let out = run_ub1(&[r1.clone(), r2.clone()], &ctx).expect("run_ub1");
        assert_eq!(out.cleared_count, 1);
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].rule_triggered, "UB1-ACTUAL-BELOW-BE>=10%");
        assert!((out.leads[0].monetary_exposure_inr - 45.0 * CRORE).abs() < 1.0);

        // D-40 inclusive `>=` threshold check: exact 45.0% unspent at threshold_pct == 45.0 MUST FLAG!
        let mut ctx_exact = ctx.clone();
        ctx_exact["union_budget"]["thresholds"] =
            json!({"unspent_pct": 45.0, "unspent_crore": 1.0});
        let out_exact = run_ub1(&[r1.clone(), r2.clone()], &ctx_exact).expect("run_ub1 exact");
        assert_eq!(out_exact.leads.len(), 1);
        assert_eq!(out_exact.cleared_count, 1);
        assert_eq!(
            out_exact.leads[0].rule_triggered,
            "UB1-ACTUAL-BELOW-BE>=45%"
        );

        // Just above 45.0% threshold (45.01%) -> must CLEAR!
        let mut ctx_above = ctx;
        ctx_above["union_budget"]["thresholds"] =
            json!({"unspent_pct": 45.01, "unspent_crore": 1.0});
        let out_above = run_ub1(&[r1, r2], &ctx_above).expect("run_ub1 above");
        assert_eq!(out_above.leads.len(), 0);
        assert_eq!(out_above.cleared_count, 2);
    }

    #[test]
    fn layout_wrapped_continuation_lines_preserved_without_swallowing_section_headers() {
        let layout_page = [
            "                                Notes on Demands for Grants, 2024-2025          299",
            "                            MINISTRY OF RURAL DEVELOPMENT",
            "                                    DEMAND NO. 87",
            "                            Department of Rural Development",
            "                                                                      (In ` crores)",
            "                     Actual 2022-2023   Budget 2023-2024   Revised 2023-2024   Budget 2024-2025",
            "               Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "A. The Budget allocations, net of recoveries, are given below:",
            "",
            "Establishment Expenditure of the Centre",
            "         1.   Secretariat                                     85.60 ... 85.60 60.50 3.52 64.02 93.26 3.64 96.90 101.54 4.14 105.68",
            "",
            "Central Sector Schemes/Projects",
            "         2.   Management Support to Rural Development        125.56 ... 125.56 113.49 ... 113.49 100.00 ... 100.00 153.00 ... 153.00",
            "              Programs and Strengthening of District Planning",
            "              Process",
            "         3.   Grants to NIRD                                  75.80 ... 75.80 ... ... ... ... ... ... 97.53 ... 97.53",
            "Total-Central Sector Schemes/Projects                        201.36 ... 201.36 113.49 ... 113.49 100.00 ... 100.00 250.53 ... 250.53",
            "",
            "Other Central Sector Expenditure",
            "         4.   National Institute of Rural Development and     ... ... ... 115.00 ... 115.00 91.38 ... 91.38 10.84 ... 10.84",
            "              Panchayati Raj, Hyderabad",
            "Others",
            "         5.   Recoveries                                      -8.21 ... -8.21 ... ... ... ... ... ... ... ... ...",
            "Grand Total                                                  278.75 ... 278.75 288.99 3.52 292.51 284.64 3.64 288.28 363.91 4.14 368.05",
        ]
        .join("\n");
        let mut pages = BTreeMap::new();
        pages.insert(1, layout_page);
        let doc = parse_statement(&pages);
        let by_num: HashMap<String, LineReading> = numbered_lines(&doc)
            .into_iter()
            .map(|r| (r.number.clone(), r))
            .collect();
        assert_eq!(by_num["1"].name, "Secretariat");
        assert_eq!(
            by_num["2"].name,
            "Management Support to Rural Development Programs and Strengthening of District Planning Process"
        );
        assert_eq!(
            by_num["4"].name,
            "National Institute of Rural Development and Panchayati Raj, Hyderabad"
        );
    }

    #[test]
    fn lopdf_unindented_wrapped_continuation_lines_preserved_without_swallowing_section_headers() {
        let lopdf_page = [
            "Notes on Demands for Grants, 2024-2025 299",
            "MINISTRY OF RURAL DEVELOPMENT",
            "DEMAND NO. 87",
            "Department of Rural Development",
            "(In ` crores)",
            "Actual 2022-2023 Budget 2023-2024 Revised 2023-2024 Budget 2024-2025",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "A. The Budget allocations, net of recoveries, are given below:",
            "Establishment Expenditure of the Centre",
            "1. Secretariat 85.60 ... 85.60 60.50 3.52 64.02 93.26 3.64 96.90 101.54 4.14 105.68",
            "Central Sector Schemes/Projects",
            "2. Management Support to Rural Development 125.56 ... 125.56 113.49 ... 113.49 100.00 ... 100.00 153.00 ... 153.00",
            "Programs and Strengthening of District Planning",
            "Process",
            "3. Grants to NIRD 75.80 ... 75.80 ... ... ... ... ... ... 97.53 ... 97.53",
            "Total-Central Sector Schemes/Projects 201.36 ... 201.36 113.49 ... 113.49 100.00 ... 100.00 250.53 ... 250.53",
            "Other Central Sector Expenditure",
            "4. National Institute of Rural Development and ... ... ... 115.00 ... 115.00 91.38 ... 91.38 10.84 ... 10.84",
            "Panchayati Raj, Hyderabad",
            "Others",
            "5. Recoveries -8.21 ... -8.21 ... ... ... ... ... ... ... ... ...",
            "Grand Total 278.75 ... 278.75 288.99 3.52 292.51 284.64 3.64 288.28 363.91 4.14 368.05",
        ]
        .join("\n");
        let mut pages = BTreeMap::new();
        pages.insert(1, lopdf_page);
        let doc = parse_statement(&pages);
        let by_num: HashMap<String, LineReading> = numbered_lines(&doc)
            .into_iter()
            .map(|r| (r.number.clone(), r))
            .collect();
        assert_eq!(by_num["1"].name, "Secretariat");
        assert_eq!(
            by_num["2"].name,
            "Management Support to Rural Development Programs and Strengthening of District Planning Process"
        );
        assert_eq!(
            by_num["4"].name,
            "National Institute of Rural Development and Panchayati Raj, Hyderabad"
        );
    }

    #[test]
    fn issue_47_recoveries_excluded_and_missing_counterpart_unevaluable() {
        let est = [
            "Notes on Demands for Grants, 2024-2025 1",
            "MINISTRY OF JAL SHAKTI",
            "DEMAND NO. 62",
            "Department of Water Resources",
            "(In ` crores)",
            "Actual 2022-2023 Budget 2023-2024 Revised 2023-2024 Budget 2024-2025",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "19. National Ganga Plan",
            "19.01 Programme Component 1000.00 ... 1000.00 4000.00 ... 4000.00 2400.00 ... 2400.00 3500.00 ... 3500.00",
            "8. National Coastal Mission",
            "8.01 Core Component 10.00 ... 10.00 100.00 ... 100.00 4.00 ... 4.00 50.00 ... 50.00",
            "8.02 EAP Component 5.00 ... 5.00 95.00 ... 95.00 ... ... ... 10.00 ... 10.00",
            "Grand Total 1015.00 ... 1015.00 4195.00 ... 4195.00 2404.00 ... 2404.00 3560.00 ... 3560.00",
        ]
        .join("\n");
        let act = [
            "Notes on Demands for Grants, 2025-2026 1",
            "MINISTRY OF JAL SHAKTI",
            "DEMAND NO. 62",
            "Department of Water Resources",
            "(In ` crores)",
            "Actual 2023-2024 Budget 2024-2025 Revised 2024-2025 Budget 2025-2026",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "20. National Ganga Plan",
            "20.01 Programme Component 2396.10 ... 2396.10 3500.00 ... 3500.00 2600.00 ... 2600.00 3400.00 ... 3400.00",
            "20.05 Recoveries -473.78 ... -473.78 ... ... ... ... ... ... ... ... ...",
            "8. National Coastal Mission",
            "8.01 Core Component 16.38 ... 16.38 50.00 ... 50.00 10.00 ... 10.00 40.00 ... 40.00",
            "Grand Total 1938.70 ... 1938.70 3550.00 ... 3550.00 2610.00 ... 2610.00 3440.00 ... 3440.00",
        ]
        .join("\n");
        let r1: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": est, "document": "primary"}))
                .expect("r1");
        let r2: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": act, "document": "secondary"}))
                .expect("r2");
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://www.indiabudget.gov.in/budget2024-25/doc/eb/sbe62.pdf",
            "expected_sha256": "a".repeat(64),
            "secondary_url": "https://www.indiabudget.gov.in/budget2025-26/doc/eb/sbe62.pdf",
            "secondary_expected_sha256": "b".repeat(64),
            "union_budget": {
                "financial_year": "2023-24",
                "estimates_document": {"budget": "2024-25", "demand_no": 62},
                "actuals_document": {"budget": "2025-26", "demand_no": 62},
                "lines": [
                    {
                        "key": "19.01",
                        "name": "National Ganga Plan",
                        "estimates": [{"number": "19.01", "name": "National Ganga Plan > Programme Component"}],
                        "actuals": [
                            {"number": "20.01", "name": "National Ganga Plan > Programme Component"},
                            {"number": "20.05", "name": "National Ganga Plan > Recoveries"}
                        ],
                        "link": "name+figure"
                    },
                    {
                        "key": "8.01",
                        "name": "National Coastal Mission",
                        "estimates": [
                            {"number": "8.01", "name": "National Coastal Mission > Core Component"},
                            {"number": "8.02", "name": "National Coastal Mission > EAP Component"}
                        ],
                        "actuals": [{"number": "8.01", "name": "National Coastal Mission > Core Component"}],
                        "link": "name+figure"
                    }
                ]
            }
        }))
        .expect("ctx");

        let out = run_ub1(&[r1, r2], &ctx).expect("run_ub1");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.unevaluable_count, 1);
        // Gross actual 2396.10 vs BE 4000.00 -> shortfall 1603.90 cr (40.1%), NOT 2077.68 cr
        assert!((out.leads[0].monetary_exposure_inr - 1603.90 * CRORE).abs() < 10.0);
        // Audited total includes ONLY National Ganga Plan (4000 cr), excluding unevaluable Coastal Mission (195 cr)
        assert!((out.monetary_audited_inr - 4000.0 * CRORE).abs() < 10.0);
    }

    #[test]
    fn multi_component_nil_actual_component_is_unevaluable_not_zero() {
        // D-11: In a 2-component scheme where Component 1 prints a numeric actual (95) and
        // Component 2 prints '...' (None) while its revised estimate stood (80 > 25% of 100),
        // the engine must mark the scheme unevaluable rather than treating '...' as 0.0.
        let est = [
            "Notes on Demands for Grants, 2024-2025 1",
            "MINISTRY OF JAL SHAKTI",
            "DEMAND NO. 62",
            "Department of Water Resources",
            "(In ` crores)",
            "Actual 2022-2023 Budget 2023-2024 Revised 2023-2024 Budget 2024-2025",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "10. Composite Scheme",
            "10.01 Core Component 80.00 ... 80.00 100.00 ... 100.00 95.00 ... 95.00 110.00 ... 110.00",
            "10.02 EAP Component 50.00 ... 50.00 100.00 ... 100.00 80.00 ... 80.00 110.00 ... 110.00",
            "11. Legitimate Nil Subcomponent",
            "11.01 Core Part 80.00 ... 80.00 100.00 ... 100.00 95.00 ... 95.00 110.00 ... 110.00",
            "11.02 Cut Part 10.00 ... 10.00 100.00 ... 100.00 10.00 ... 10.00 50.00 ... 50.00",
            "Grand Total 220.00 ... 220.00 400.00 ... 400.00 280.00 ... 280.00 380.00 ... 380.00",
        ]
        .join("\n");
        let act = [
            "Notes on Demands for Grants, 2025-2026 1",
            "MINISTRY OF JAL SHAKTI",
            "DEMAND NO. 62",
            "Department of Water Resources",
            "(In ` crores)",
            "Actual 2023-2024 Budget 2024-2025 Revised 2024-2025 Budget 2025-2026",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "10. Composite Scheme",
            "10.01 Core Component 95.00 ... 95.00 110.00 ... 110.00 100.00 ... 100.00 120.00 ... 120.00",
            "10.02 EAP Component ... ... ... 110.00 ... 110.00 100.00 ... 100.00 120.00 ... 120.00",
            "11. Legitimate Nil Subcomponent",
            "11.01 Core Part 95.00 ... 95.00 110.00 ... 110.00 100.00 ... 100.00 120.00 ... 120.00",
            "11.02 Cut Part ... ... ... 50.00 ... 50.00 40.00 ... 40.00 60.00 ... 60.00",
            "Grand Total 190.00 ... 190.00 380.00 ... 380.00 340.00 ... 340.00 420.00 ... 420.00",
        ]
        .join("\n");
        let r1: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": est, "document": "primary"}))
                .expect("r1");
        let r2: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": act, "document": "secondary"}))
                .expect("r2");
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://www.indiabudget.gov.in/budget2024-25/doc/eb/sbe62.pdf",
            "expected_sha256": "a".repeat(64),
            "secondary_url": "https://www.indiabudget.gov.in/budget2025-26/doc/eb/sbe62.pdf",
            "secondary_expected_sha256": "b".repeat(64),
            "union_budget": {
                "financial_year": "2023-24",
                "estimates_document": {"budget": "2024-25", "demand_no": 62},
                "actuals_document": {"budget": "2025-26", "demand_no": 62},
                "lines": [
                    {
                        "key": "10",
                        "name": "Composite Scheme",
                        "estimates": [
                            {"number": "10.01", "name": "Composite Scheme > Core Component"},
                            {"number": "10.02", "name": "Composite Scheme > EAP Component"}
                        ],
                        "actuals": [
                            {"number": "10.01", "name": "Composite Scheme > Core Component"},
                            {"number": "10.02", "name": "Composite Scheme > EAP Component"}
                        ],
                        "link": "name+figure"
                    },
                    {
                        "key": "11",
                        "name": "Legitimate Nil Subcomponent",
                        "estimates": [
                            {"number": "11.01", "name": "Legitimate Nil Subcomponent > Core Part"},
                            {"number": "11.02", "name": "Legitimate Nil Subcomponent > Cut Part"}
                        ],
                        "actuals": [
                            {"number": "11.01", "name": "Legitimate Nil Subcomponent > Core Part"},
                            {"number": "11.02", "name": "Legitimate Nil Subcomponent > Cut Part"}
                        ],
                        "link": "name+figure"
                    }
                ]
            }
        }))
        .expect("ctx");

        let out = run_ub1(&[r1, r2], &ctx).expect("run_ub1");
        assert_eq!(
            out.unevaluable_count, 1,
            "Composite Scheme must be unevaluable"
        );
        assert_eq!(
            out.leads.len(),
            1,
            "Only Legitimate Nil Subcomponent (RE cut <= 25% & carried) should evaluate"
        );
        assert_eq!(out.leads[0].anomaly_metrics["line_key"], json!("11"));
        assert!((out.monetary_audited_inr - 200.0 * CRORE).abs() < 10.0);
    }

    #[test]
    fn exact_ten_percent_and_exact_one_crore_boundaries_flag_per_methodology() {
        // D-40: Exact 10.0% shortfall AND exact 1.00 Cr unspent (including 2.9 / 29.0 floating edge)
        // must FLAG; 9.99% or 0.99 Cr must CLEAR.
        let est = [
            "Notes on Demands for Grants, 2020-2021 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 42",
            "Department of Health",
            "(In ` crores)",
            "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1. Exact 10pct 1Cr 9.00 ... 9.00 10.00 ... 10.00 9.00 ... 9.00 10.00 ... 10.00",
            "2. Exact 10pct 2.9Cr 25.00 ... 25.00 29.00 ... 29.00 26.10 ... 26.10 29.00 ... 29.00",
            "3. Just Under 10pct 90.00 ... 90.00 100.00 ... 100.00 90.01 ... 90.01 100.00 ... 100.00",
            "4. Just Under 1Cr 8.00 ... 8.00 9.90 ... 9.90 8.91 ... 8.91 9.90 ... 9.90",
            "Grand Total 132.00 ... 132.00 148.90 ... 148.90 134.02 ... 134.02 148.90 ... 148.90",
        ]
        .join("\n");
        let act = [
            "Notes on Demands for Grants, 2021-2022 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 44",
            "Department of Health",
            "(In ` crores)",
            "Actual 2019-2020 Budget 2020-2021 Revised 2020-2021 Budget 2021-2022",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1. Exact 10pct 1Cr 9.00 ... 9.00 10.00 ... 10.00 10.00 ... 10.00 10.00 ... 10.00",
            "2. Exact 10pct 2.9Cr 26.10 ... 26.10 29.00 ... 29.00 29.00 ... 29.00 29.00 ... 29.00",
            "3. Just Under 10pct 90.01 ... 90.01 100.00 ... 100.00 100.00 ... 100.00 100.00 ... 100.00",
            "4. Just Under 1Cr 8.91 ... 8.91 9.90 ... 9.90 9.90 ... 9.90 9.90 ... 9.90",
            "Grand Total 134.02 ... 134.02 148.90 ... 148.90 148.90 ... 148.90 148.90 ... 148.90",
        ]
        .join("\n");
        let r1: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": est, "document": "primary"}))
                .expect("r1");
        let r2: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": act, "document": "secondary"}))
                .expect("r2");
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://www.indiabudget.gov.in/budget2020-21/doc/eb/sbe42.pdf",
            "secondary_url": "https://www.indiabudget.gov.in/budget2021-22/doc/eb/sbe44.pdf",
            "union_budget": {
                "financial_year": "2019-20",
                "estimates_document": {"budget": "2020-21", "demand_no": 42},
                "actuals_document": {"budget": "2021-22", "demand_no": 44},
                "lines": [
                    {"key": "1", "estimates": [{"number": "1", "name": "Exact 10pct 1Cr"}], "actuals": [{"number": "1", "name": "Exact 10pct 1Cr"}]},
                    {"key": "2", "estimates": [{"number": "2", "name": "Exact 10pct 2.9Cr"}], "actuals": [{"number": "2", "name": "Exact 10pct 2.9Cr"}]},
                    {"key": "3", "estimates": [{"number": "3", "name": "Just Under 10pct"}], "actuals": [{"number": "3", "name": "Just Under 10pct"}]},
                    {"key": "4", "estimates": [{"number": "4", "name": "Just Under 1Cr"}], "actuals": [{"number": "4", "name": "Just Under 1Cr"}]}
                ]
            }
        }))
        .expect("ctx");
        let out = run_ub1(&[r1, r2], &ctx).expect("run_ub1 boundaries");
        assert_eq!(out.leads.len(), 2, "Exact 10%/1Cr and 2.9/29Cr must flag");
        assert_eq!(out.cleared_count, 2, "9.99% and 0.99Cr must clear");
        let flagged_keys: Vec<&str> = out
            .leads
            .iter()
            .filter_map(|l| l.anomaly_metrics.get("line_key").and_then(Value::as_str))
            .collect();
        assert!(flagged_keys.contains(&"1"));
        assert!(flagged_keys.contains(&"2"));
    }

    #[test]
    fn ec14_ec18_ub1_row_overflow_line_overflow_unmatched_actuals_neg_re_and_neutrality() {
        // EC-18: neutral_text catches siphoning/defrauding while preserving ACB->Vigilance
        assert_eq!(neutral_text("Anti-Corruption Branch"), "Vigilance Branch");
        let neut = neutral_text("Scheme for siphoning and defrauding");
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(&neut).is_empty());

        let est = [
            "Notes on Demands for Grants, 2020-2021 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 42",
            "Department of Health",
            "(In ` crores)",
            "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1. Comp A 10.00 ... 10.00 20.00 ... 20.00 18.00 ... 18.00 20.00 ... 20.00",
            "2. Comp B 10.00 ... 10.00 20.00 ... 20.00 18.00 ... 18.00 20.00 ... 20.00",
            "3. Neg RE 10.00 ... 10.00 20.00 ... 20.00 -5.00 ... -5.00 20.00 ... 20.00",
            "Grand Total 30.00 ... 30.00 60.00 ... 60.00 31.00 ... 31.00 60.00 ... 60.00",
        ]
        .join("\n");
        let act = [
            "Notes on Demands for Grants, 2021-2022 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 44",
            "Department of Health",
            "(In ` crores)",
            "Actual 2019-2020 Budget 2020-2021 Revised 2020-2021 Budget 2021-2022",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1. Comp A 10.00 ... 10.00 20.00 ... 20.00 20.00 ... 20.00 20.00 ... 20.00",
            "2. Comp B 10.00 ... 10.00 20.00 ... 20.00 20.00 ... 20.00 20.00 ... 20.00",
            "4. Extra Unmatched 1.00 ... 1.00 0.00 ... 0.00 0.00 ... 0.00 0.00 ... 0.00",
            "Grand Total 21.00 ... 21.00 40.00 ... 40.00 40.00 ... 40.00 40.00 ... 40.00",
        ]
        .join("\n");
        let r1: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": est, "document": "primary"}))
                .expect("r1");
        let r2: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": act, "document": "secondary"}))
                .expect("r2");

        // 13 rows (> MAX_ROWS_PER_LINE=12) + unmatched extra actuals + negative RE + >MAX_LINES_PER_TASK overflow
        let overflow_rows: Vec<Value> = (0..=MAX_ROWS_PER_LINE)
            .map(|i| json!({"number": format!("{}", i + 1)}))
            .collect();
        let mut lines = vec![
            json!({"key": "row_cap", "estimates": overflow_rows}),
            json!({
                "key": "extra_act",
                "estimates": [{"number": "1"}, {"number": "2"}],
                "actuals": [{"number": "1"}, {"number": "2"}, {"number": "4"}]
            }),
            json!({"key": "neg_re", "estimates": [{"number": "3"}]}),
        ];
        // Pad past MAX_LINES_PER_TASK (40) to test line overflow accounting
        while lines.len() < MAX_LINES_PER_TASK + 2 {
            lines.push(json!({"key": format!("pad_{}", lines.len()), "estimates": [{"number": "1"}], "actuals": [{"number": "1"}]}));
        }
        let ctx: Context = serde_json::from_value(json!({
            "union_budget": {
                "financial_year": "2019-20",
                "estimates_document": {"budget": "2020-21", "demand_no": 42},
                "actuals_document": {"budget": "2021-22", "demand_no": 44},
                "lines": lines
            }
        }))
        .expect("ctx");
        let out = run_ub1(&[r1, r2], &ctx).expect("run_ub1 ec14");
        // row_cap (1) + extra_act (1) + neg_re (1) + 2 overflow lines = 5 unevaluable!
        assert_eq!(out.unevaluable_count, 5);
        let readings = out.engine_meta["readings"].as_array().expect("readings");
        assert_eq!(readings.len(), MAX_LINES_PER_TASK + 2);
        assert!(readings[0]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("exceeds maximum"));
        assert!(readings[1]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("could not be paired"));
        assert!(readings[2]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("revised estimate is negative"));
    }

    #[test]
    fn audit_29_pair_allocations_uses_figure_tolerance_for_ieee754_0_01_diffs() {
        // #29: In IEEE-754 f64, (1.01 - 1.00).abs() = 0.010000000000000009 > 0.01 and
        // (10.03 - 10.02).abs() = 0.010000000000001563 > 0.01. Both Pass 1 (duplicate names)
        // and Pass 3 (renamed component) must use FIGURE_TOLERANCE (0.011).
        let est = [
            "Notes on Demands for Grants, 2020-2021 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 42",
            "Department of Health",
            "(In ` crores)",
            "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1.01 Duplicate Line 5.00 ... 5.00 10.00 ... 10.00 8.00 ... 8.00 1.00 ... 1.00",
            "1.02 Duplicate Line 5.00 ... 5.00 10.00 ... 10.00 8.00 ... 8.00 50.00 ... 50.00",
            "2.01 Old Name Comp 5.00 ... 5.00 20.00 ... 20.00 15.00 ... 15.00 10.02 ... 10.02",
            "2.02 Other Comp 5.00 ... 5.00 20.00 ... 20.00 15.00 ... 15.00 30.00 ... 30.00",
            "Grand Total 20.00 ... 20.00 60.00 ... 60.00 46.00 ... 46.00 91.02 ... 91.02",
        ]
        .join("\n");
        let act = [
            "Notes on Demands for Grants, 2021-2022 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 44",
            "Department of Health",
            "(In ` crores)",
            "Actual 2019-2020 Budget 2020-2021 Revised 2020-2021 Budget 2021-2022",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1.01 Duplicate Line 2.00 ... 2.00 50.00 ... 50.00 50.00 ... 50.00 50.00 ... 50.00",
            "1.02 Duplicate Line 4.00 ... 4.00 1.01 ... 1.01 1.01 ... 1.01 1.01 ... 1.01",
            "2.01 Renamed Comp 8.00 ... 8.00 10.03 ... 10.03 10.03 ... 10.03 10.03 ... 10.03",
            "2.02 Other Comp 10.00 ... 10.00 30.00 ... 30.00 30.00 ... 30.00 30.00 ... 30.00",
            "Grand Total 24.00 ... 24.00 91.04 ... 91.04 91.04 ... 91.04 91.04 ... 91.04",
        ]
        .join("\n");
        let r1: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": est, "document": "primary"}))
                .expect("r1");
        let r2: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": act, "document": "secondary"}))
                .expect("r2");

        // Verify direct pair_allocations disambiguates Pass 1 (1.00 <-> 1.01) and Pass 3 (10.02 <-> 10.03)
        let est_doc = parse_statement(&BTreeMap::from([(1, est.clone())]));
        let act_doc = parse_statement(&BTreeMap::from([(1, act.clone())]));
        let est_map: HashMap<String, LineReading> = numbered_lines(&est_doc)
            .into_iter()
            .map(|r| (r.number.clone(), r))
            .collect();
        let act_map: HashMap<String, LineReading> = numbered_lines(&act_doc)
            .into_iter()
            .map(|r| (r.number.clone(), r))
            .collect();

        let (pairs_p1, miss_p1, extra_p1) = pair_allocations(
            &[&est_map["1.01"], &est_map["1.02"]],
            &[&act_map["1.01"], &act_map["1.02"]],
        );
        assert!(miss_p1.is_empty() && extra_p1.is_empty());
        assert_eq!(pairs_p1.len(), 2);
        assert_eq!(pairs_p1[0].0.number, "1.01");
        assert_eq!(
            pairs_p1[0].1.number, "1.02",
            "Pass 1 must pair 1.00 with 1.01 within FIGURE_TOLERANCE"
        );

        let (pairs_p3, miss_p3, extra_p3) = pair_allocations(
            &[&est_map["2.01"], &est_map["2.02"]],
            &[&act_map["2.01"], &act_map["2.02"]],
        );
        assert!(miss_p3.is_empty() && extra_p3.is_empty());
        assert_eq!(pairs_p3.len(), 2);

        // End-to-end UB1 evaluation succeeds instead of unevaluable
        let ctx: Context = serde_json::from_value(json!({
            "union_budget": {
                "financial_year": "2019-20",
                "estimates_document": {"budget": "2020-21", "demand_no": 42},
                "actuals_document": {"budget": "2021-22", "demand_no": 44},
                "lines": [
                    {
                        "key": "dup",
                        "name": "Duplicate Scheme",
                        "estimates": [{"number": "1.01"}, {"number": "1.02"}],
                        "actuals": [{"number": "1.01"}, {"number": "1.02"}]
                    },
                    {
                        "key": "renamed",
                        "name": "Renamed Scheme",
                        "estimates": [{"number": "2.01"}, {"number": "2.02"}],
                        "actuals": [{"number": "2.01"}, {"number": "2.02"}]
                    }
                ]
            }
        }))
        .expect("ctx");
        let out = crate::run_engine("UB1", &[r1, r2], &ctx).expect("run_engine UB1");
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(out.leads.len(), 2);
    }

    #[test]
    fn audit_33_and_12_ub1_rejects_overflow_tokens_and_neutralizes_line_key() {
        // #33: 307-digit BE token overflows round2 (val * 100.0 -> Inf -> NaN pct); must be unevaluable!
        let huge_num = format!("1{}.00", "0".repeat(306));
        let est = [
            "Notes on Demands for Grants, 2020-2021 1",
            "MINISTRY OF ANTI-CORRUPTION AND FRAUD AFFAIRS",
            "DEMAND NO. 42",
            "Department of Anti-Corruption",
            "(In ` crores)",
            "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            &format!("1. Corrupted Huge Token 10.00 ... 10.00 {huge_num} ... {huge_num} 5.00 ... 5.00 10.00 ... 10.00"),
            "2. Fraud Detection Scheme 50.00 ... 50.00 100.00 ... 100.00 60.00 ... 60.00 120.00 ... 120.00",
            "Grand Total 60.00 ... 60.00 110.00 ... 110.00 65.00 ... 65.00 130.00 ... 130.00",
        ]
        .join("\n");
        let r1: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": est, "document": "primary"}))
                .expect("r1");
        let ctx: Context = serde_json::from_value(json!({
            "union_budget": {
                "financial_year": "2019-20",
                "estimates_document": {"budget": "2020-21", "demand_no": 42},
                "lines": [
                    {"key": "overflow_line", "estimates": [{"number": "1"}]},
                    {"key": "anti_corruption_fraud_cell", "estimates": [{"number": "2"}]}
                ]
            }
        }))
        .expect("ctx");

        let out = crate::run_engine("UB1", &[r1], &ctx)
            .expect("run_engine UB1 must neutralize external keys/fields and reject overflow");
        assert_eq!(
            out.unevaluable_count, 1,
            "oversized 307-digit token must be unevaluable, not emit NaN lead"
        );
        assert_eq!(out.leads.len(), 1);
        assert!(out.leads[0].monetary_exposure_inr.is_finite());
        assert!(!out.leads[0].title.contains("NaN"));
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(
            out.leads[0].anomaly_metrics["line_key"]
                .as_str()
                .unwrap_or("")
        )
        .is_empty());
    }

    #[test]
    fn vb_hardening_ub1_split_segments_label_decimals_secondary_case_neg_re_max_leads_and_shas() {
        // VB-H65: Label-embedded decimal followed by 12 columns ending in a SUB_NUMBER_RE value
        // + hyphenated Total-* / Sub-Total / footnote marker must NOT shift columns left!
        for trailing in [
            "Total-Schemes 1.00 ... 1.00 2.00 ... 2.00 3.00 ... 3.00 12.03 ... 12.03",
            "Sub-Total 1.00 ... 1.00 2.00 ... 2.00 3.00 ... 3.00 12.03 ... 12.03",
            "*",
            "Note: provisional",
            "Remarks",
        ] {
            let line = format!(
                "1.01 Loan @ 7.50 1.00 ... 1.00 2.00 ... 2.00 3.00 ... 3.00 12.03 ... 12.03 {trailing}"
            );
            let segs = split_segments(&line);
            assert!(!segs.is_empty(), "must parse row for trailing={trailing:?}");
            assert_eq!(segs[0].0, vec!["1.01", "Loan", "@", "7.50"]);
            let vals = segs[0].1.as_ref().expect("12 values");
            assert_eq!(vals.len(), 12);
            assert_eq!(
                vals[0], "1.00",
                "trailing={trailing:?} shifted vals={vals:?}"
            );
            assert_eq!(
                vals[11], "12.03",
                "trailing={trailing:?} shifted vals={vals:?}"
            );
        }
        // Even without "@" prefix, triple consistency prevents column shift on label-embedded decimal
        let line_no_at =
            "1.01 Bond 7.50 1.00 ... 1.00 2.00 ... 2.00 3.00 ... 3.00 12.03 ... 12.03 Provisional";
        let segs_no_at = split_segments(line_no_at);
        assert_eq!(segs_no_at[0].0, vec!["1.01", "Bond", "7.50"]);
        assert_eq!(segs_no_at[0].1.as_ref().expect("vals")[0], "1.00");
        assert_eq!(segs_no_at[0].1.as_ref().expect("vals")[11], "12.03");

        // VB-L73: negative zero formatting & > 0.0 thresholds
        assert_eq!(format_commas_2dp(-0.001), "0.00");
        assert_eq!(format_commas_2dp(-0.0), "0.00");
        assert_eq!(
            parse_threshold(Some(&json!(0.0)), DEFAULT_UNSPENT_PCT),
            DEFAULT_UNSPENT_PCT
        );
        assert_eq!(
            parse_threshold(Some(&json!(12.5)), DEFAULT_UNSPENT_PCT),
            12.5
        );
        assert_eq!(format_threshold_pct(12.5), "12.5");

        // VB-M101, VB-M111, VB-H62, VB-H63, VB-I19:
        // Case-insensitive/trimmed " Secondary ", negative RE rejected in Actuals stage,
        // nil-actual with negative RE rejected, max_leads honored with omitted_leads,
        // null fallback on URLs/SHAs, observed_sha256 fallback, and SHA omitted when URL absent.
        let est = [
            "Notes on Demands for Grants, 2020-2021 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 42",
            "Department of Health",
            "(In ` crores)",
            "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1. Good Shortfall A 10.00 ... 10.00 100.00 ... 100.00 80.00 ... 80.00 100.00 ... 100.00",
            "2. Good Shortfall B 10.00 ... 10.00 200.00 ... 200.00 150.00 ... 150.00 200.00 ... 200.00",
            "3. Neg RE With Actual 10.00 ... 10.00 100.00 ... 100.00 -5.00 ... -5.00 100.00 ... 100.00",
            "4. Neg RE Nil Actual 10.00 ... 10.00 100.00 ... 100.00 -5.00 ... -5.00 100.00 ... 100.00",
            "Grand Total 40.00 ... 40.00 500.00 ... 500.00 220.00 ... 220.00 500.00 ... 500.00",
        ]
        .join("\n");
        let act = [
            "Notes on Demands for Grants, 2021-2022 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 44",
            "Department of Health",
            "(In ` crores)",
            "Actual 2019-2020 Budget 2020-2021 Revised 2020-2021 Budget 2021-2022",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1. Good Shortfall A 50.00 ... 50.00 100.00 ... 100.00 100.00 ... 100.00 100.00 ... 100.00",
            "2. Good Shortfall B 100.00 ... 100.00 200.00 ... 200.00 200.00 ... 200.00 200.00 ... 200.00",
            "3. Neg RE With Actual 50.00 ... 50.00 100.00 ... 100.00 100.00 ... 100.00 100.00 ... 100.00",
            "4. Neg RE Nil Actual ... ... ... 100.00 ... 100.00 100.00 ... 100.00 100.00 ... 100.00",
            "Grand Total 200.00 ... 200.00 500.00 ... 500.00 500.00 ... 500.00 500.00 ... 500.00",
        ]
        .join("\n");
        let r1: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": est, "document": "primary"}))
                .expect("r1");
        let r2: Record =
            serde_json::from_value(json!({"page": 1, "raw_text": act, "document": " Secondary "}))
                .expect("r2");
        let est_sha = "A".repeat(64);
        let sec_sha = "B".repeat(64);
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": null,
            "dataset_url": "https://www.indiabudget.gov.in/est.pdf",
            "expected_sha256": null,
            "observed_sha256": format!("  {est_sha}  "),
            "secondary_url": null,
            "secondary_dataset_url": "https://www.indiabudget.gov.in/act.pdf",
            "secondary_expected_sha256": null,
            "secondary_sha256": format!("  {sec_sha}  "),
            "max_leads": 1,
            "union_budget": {
                "financial_year": "2019-20",
                "thresholds": {"unspent_pct": 12.5, "unspent_crore": 1.0},
                "estimates_document": {"budget": "2020-21", "demand_no": 42},
                "actuals_document": {"budget": "2021-22", "demand_no": 44},
                "lines": [
                    {"key": "1", "estimates": [{"number": "1"}], "actuals": [{"number": "1"}]},
                    {"key": "2", "estimates": [{"number": "2"}], "actuals": [{"number": "2"}]},
                    {"key": "3", "estimates": [{"number": "3"}], "actuals": [{"number": "3"}]},
                    {"key": "4", "estimates": [{"number": "4"}], "actuals": [{"number": "4"}]}
                ]
            }
        }))
        .expect("ctx");
        let out = run_ub1(&[r1.clone(), r2.clone()], &ctx).expect("run_ub1");
        assert_eq!(
            out.unevaluable_count, 2,
            "both neg-RE lines must be unevaluable"
        );
        assert_eq!(out.leads.len(), 1, "max_leads=1 must truncate to 1 lead");
        assert_eq!(
            out.omitted_leads, 1,
            "omitted_leads must record 1 omitted lead"
        );
        let lead = &out.leads[0];
        assert_eq!(lead.rule_triggered, "UB1-ACTUAL-BELOW-BE>=12.5%");
        assert_eq!(
            lead.source_url.as_deref(),
            Some("https://www.indiabudget.gov.in/est.pdf")
        );
        assert_eq!(
            lead.artifact_sha256.as_deref(),
            Some(est_sha.to_ascii_lowercase().as_str())
        );
        let act_cit = lead
            .citations
            .iter()
            .find(|c| c.role.as_deref() == Some("actuals"))
            .expect("actuals citation");
        assert_eq!(
            act_cit.source_url.as_deref(),
            Some("https://www.indiabudget.gov.in/act.pdf")
        );
        assert_eq!(
            act_cit.source_sha256.as_deref(),
            Some(sec_sha.to_ascii_lowercase().as_str())
        );

        // Without source URL, artifact_sha256 and citation source_sha256 must both be None
        let no_url_ctx: Context = serde_json::from_value(json!({
            "expected_sha256": est_sha,
            "secondary_expected_sha256": sec_sha,
            "union_budget": {
                "financial_year": "2019-20",
                "estimates_document": {"budget": "2020-21", "demand_no": 42},
                "actuals_document": {"budget": "2021-22", "demand_no": 44},
                "lines": [{"key": "1", "estimates": [{"number": "1"}], "actuals": [{"number": "1"}]}]
            }
        }))
        .expect("no_url_ctx");
        let no_url_out = run_ub1(&[r1, r2], &no_url_ctx).expect("no_url_out");
        assert_eq!(no_url_out.leads.len(), 1);
        assert_eq!(no_url_out.leads[0].source_url, None);
        assert_eq!(no_url_out.leads[0].artifact_sha256, None);
        assert!(no_url_out.leads[0]
            .citations
            .iter()
            .all(|c| c.source_sha256.is_none()));
    }

    #[test]
    fn vb2_h28_l10_ub1_post_truncation_neutrality_and_digest_gate() {
        // VB2-AWD-H28: truncating across "Prevention of Corruption Act" or "stealth" must still pass neutrality lint
        let long_prefix = "A".repeat(MAX_ENTITY_LENGTH - 18);
        let raw_statute = format!("{long_prefix} Prevention of Corruption Act 1988");
        let lbl = entity_label(&raw_statute, "Ministry of Finance");
        assert!(
            aiwatchdogs_core::safety::scan_forbidden_terms(&lbl).is_empty(),
            "truncated statutory phrase must not emit forbidden BNS term, got: {lbl}"
        );

        let long_stealth = format!(
            "{} stealth aircraft procurement",
            "B".repeat(MAX_NAME_LENGTH - 6)
        );
        let truncated_name =
            truncate_scrubbed_then_neutralize(&long_stealth, MAX_NAME_LENGTH, false);
        assert!(
            aiwatchdogs_core::safety::scan_forbidden_terms(&truncated_name).is_empty(),
            "truncating 'stealth' must not emit 'steal', got: {truncated_name}"
        );

        // VB2-AWD-L10: direct pub fn run_ub1 enforces internal digest gate
        let bad_ctx: Context = serde_json::from_value(json!({
            "expected_sha256": "a".repeat(64),
            "observed_sha256": "b".repeat(64),
            "digest_verified": false,
            "union_budget": {"financial_year": "2023-24", "lines": [{"key": "1", "estimates": [{"number": "1"}]}]}
        }))
        .unwrap();
        let out = run_ub1(&[], &bad_ctx).expect("run_ub1 bad digest");
        assert!(out.leads.is_empty());
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(out.engine_meta["verdict"], json!("unevaluable"));
    }

    #[test]
    fn w3_h17_ub1_leading_whitespace_multibyte_item_name_does_not_panic() {
        let est = [
            "Notes on Demands for Grants, 2020-2021 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 42",
            "Department of Health",
            "(In ` crores)",
            "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1. Road Development Scheme 10.00 ... 10.00 100.00 ... 100.00 50.00 ... 50.00 80.00 ... 80.00",
            "Grand Total 10.00 ... 10.00 100.00 ... 100.00 50.00 ... 50.00 80.00 ... 80.00",
        ]
        .join("\n");
        let act = [
            "Notes on Demands for Grants, 2021-2022 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 44",
            "Department of Health",
            "(In ` crores)",
            "Actual 2019-2020 Budget 2020-2021 Revised 2020-2021 Budget 2021-2022",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1. Road Development Scheme 20.00 ... 20.00 80.00 ... 80.00 60.00 ... 60.00 90.00 ... 90.00",
            "Grand Total 20.00 ... 20.00 80.00 ... 80.00 60.00 ... 60.00 90.00 ... 90.00",
        ]
        .join("\n");
        let est_sha = "1".repeat(64);
        let sec_sha = "2".repeat(64);
        let r1: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": est,
            "document": "primary",
            "observed_sha256": est_sha
        }))
        .expect("r1");
        let r2: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": act,
            "document": "secondary",
            "secondary_sha256": sec_sha
        }))
        .expect("r2");
        let long_leading_ws_name = format!(" {}₹₹", "a".repeat(MAX_NAME_LENGTH - 1));
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://indiabudget.gov.in/sbe42.pdf",
            "secondary_url": "https://indiabudget.gov.in/sbe44.pdf",
            "expected_sha256": est_sha,
            "secondary_expected_sha256": sec_sha,
            "union_budget": {
                "financial_year": "2019-20",
                "estimates_document": {"budget": "2020-21", "demand_no": 42},
                "actuals_document": {"budget": "2021-22", "demand_no": 44},
                "lines": [{
                    "key": "1",
                    "name": long_leading_ws_name,
                    "estimates": [{"number": "1"}],
                    "actuals": [{"number": "1"}]
                }]
            }
        }))
        .expect("ub1 ctx");
        let out = run_ub1(&[r1, r2], &ctx).expect("run_ub1 must not panic on leading ws + UTF-8");
        assert_eq!(out.leads.len(), 1);
        assert!(!out.leads[0].entity_name.starts_with(' '));
    }
}
