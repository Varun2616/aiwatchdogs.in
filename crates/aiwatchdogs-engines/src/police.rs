//! P1: Police budget-head variance from official budget documents (PDF pages).
//!
//! Reads Major Head 2055 ("Police") and 4055 ("Capital Outlay on Police") lines from
//! checksummed official budget PDFs at task-specified pages and regex patterns, with
//! ReDoS protection (`aiwatchdogs_projects::redos::is_unsafe_regex`) and strict `>` threshold
//! comparisons. A standalone `...` is not a figure position (see `NIL_TOKENS`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use aiwatchdogs_core::models::{AuditLead, Citation, Severity};
use aiwatchdogs_core::numbers::is_valid_comma_grouping;
use aiwatchdogs_core::safety::{
    sanitize_external_neutrality_text, unicode_nd_digit, validate_safe_http_url_opts,
};
use aiwatchdogs_projects::redos::is_unsafe_regex;
use regex::{Regex, RegexBuilder};
use serde_json::{json, Map, Value};

use crate::registry::{digest_gate_failure_engine_output, first_non_blank_value};
use crate::{Context, EngineError, EngineOutput, Record};

const RESERVED_P1_METRIC_KEYS: &[&str] = &[
    "line_key",
    "compare",
    "unit",
    "pct_difference",
    "threshold_pct",
    "verification_basis",
    "pdf_verified_all_figures",
    "static_reference_figures",
];

fn figure_metric_key(safe_name: &str) -> String {
    let trimmed = safe_name.trim();
    if trimmed.is_empty() || RESERVED_P1_METRIC_KEYS.contains(&trimmed) {
        format!("figure_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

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

static NUM_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[-\u{2212}]?\d[\d,]*(?:\.\d+)?$").expect("valid NUM_TOKEN_RE"));
static ACB_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\banti[\s-]+corruption\s+bureau\b").expect("valid ACB_RE"));

/// Standalone tokens that stand for a nil figure and occupy a value position.
///
/// `...` is deliberately absent: Union "Notes on Demands" print it in empty revenue/capital
/// cells, and every P1 task's `values` positions were authored with those cells skipped, as
/// METHODOLOGY.md documents. Counting it shifts every later figure one position to the right
/// (e.g. "Total- Modernisation of Police Forces 2658.59 ... 2658.59 3720.13 ..." would read
/// the actual as 0). UB1 has its own token rules and is unaffected.
const NIL_TOKENS: &[&str] = &["..", "–", "-", "—", "…"];

const BENIGN_RE_BE: &[&str] = &[
    "Mid-year revisions commonly reflect pay commission arrears, dearness allowance revisions or new posts sanctioned during the year.",
    "Capital works are often re-phased across years because of land, approvals or tendering timelines.",
    "Supplementary grants and re-appropriations approved by the legislature can move the revised estimate.",
];
const BENIGN_GROWTH: &[&str] = &[
    "Year-on-year growth can follow pay revisions, recruitment drives or newly sanctioned units.",
    "One-time capital projects (buildings, communication systems, vehicles) can raise a single year's budget.",
];
const BENIGN_ACTUAL: &[&str] = &[
    "Actual spending can differ from the budget because of savings on vacant posts, delayed procurement or late release of funds.",
    "Accounts are finalised after the year closes and may include book adjustments that are not visible in estimates.",
];
const BENIGN_RE_EQUALS_BE: &[&str] = &[
    "An unchanged revised estimate can mean spending tracked the budget closely and no revision was needed.",
    "Some budget books carry the BE forward as the RE for heads that are revised only at a higher level.",
];

fn unit_multiplier(unit: &str) -> Option<f64> {
    match unit {
        "crore" => Some(1e7),
        "lakh" => Some(1e5),
        "thousand" => Some(1e3),
        "rupee" => Some(1.0),
        _ => None,
    }
}

fn benign_for(kind: &str) -> Vec<String> {
    let slice = match kind {
        "growth" => BENIGN_GROWTH,
        "actual" => BENIGN_ACTUAL,
        "re_equals_be" => BENIGN_RE_EQUALS_BE,
        _ => BENIGN_RE_BE,
    };
    slice.iter().map(|s| (*s).to_string()).collect()
}

fn neutralize_text(text: &str) -> String {
    let cleaned = ACB_RE.replace_all(text, "Vigilance / ACB");
    sanitize_external_neutrality_text(cleaned.as_ref())
}

// Some state budgets print thousands or lakhs with two-digit groups
// after the major unit (351,12,33 or 10,763,07,20). The major unit may
// itself have standard grouping. Keep this convention local to P1.
fn valid_budget_groups(integer: &str) -> bool {
    let mut prefix = integer;
    while let Some((left, right)) = prefix.rsplit_once(',') {
        if right.len() != 2 {
            return is_valid_comma_grouping(prefix);
        }
        prefix = left;
    }
    !prefix.is_empty()
}

pub fn parse_number(token: &str) -> Option<f64> {
    if NIL_TOKENS.contains(&token) {
        return Some(0.0);
    }
    if NUM_TOKEN_RE.is_match(token) {
        // `\d` matches every Unicode decimal digit (e.g. Devanagari `३,७२०.१३` in bilingual
        // budget documents) but `f64::from_str` takes ASCII only, so map them first. Otherwise
        // the token would be dropped and every later figure on the line would shift a position.
        let normalized: String = token
            .chars()
            .map(|c| match c {
                '\u{2212}' => '-',
                c => unicode_nd_digit(c).unwrap_or(c),
            })
            .collect();
        let integer = normalized.split('.').next()?.trim_start_matches('-');
        if !valid_budget_groups(integer) {
            return None;
        }
        let val: f64 = normalized.replace(',', "").parse().ok()?;
        return val.is_finite().then_some(val);
    }
    None
}

fn is_non_amount_code_token(token: &str) -> bool {
    let norm: String = token
        .chars()
        .map(|c| match c {
            '\u{2212}' => '-',
            c => unicode_nd_digit(c).unwrap_or(c),
        })
        .collect();
    if norm.contains(',') || norm.contains('+') {
        return false;
    }
    // Trailing-dot section or item numbers (e.g., "5.", "1.1.", "1.2.3.") at any column position.
    if let Some(stem) = norm.strip_suffix('.') {
        if !stem.is_empty() && !stem.contains('-') {
            let segs: Vec<&str> = stem.split('.').collect();
            if segs
                .iter()
                .all(|s| !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()))
            {
                return true;
            }
        }
    }
    // Fiscal years ("2024-25", "2025-26", "2024-2025") and hyphenated Indian budget head codes
    // ("2055-00-109", "2055-00-109-01", "4055-00-207", "2055-00").
    if norm.contains('-') && !norm.contains('.') {
        let segs: Vec<&str> = norm.split('-').collect();
        if segs.len() >= 2
            && segs
                .iter()
                .all(|s| !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()))
        {
            if segs.len() == 2 {
                let is_fy = segs[0].len() == 4
                    && (segs[0].starts_with("19") || segs[0].starts_with("20"))
                    && (segs[1].len() == 2 || segs[1].len() == 4);
                let is_short_head = (segs[0].len() == 4 && (2..=3).contains(&segs[1].len()))
                    || (segs[0].len() == 2 && segs[1].len() == 3);
                if is_fy || is_short_head {
                    return true;
                }
            } else if segs[0].len() >= 2 && segs[1].len() >= 2 {
                return true;
            }
        }
    }
    // Dotted Indian Major/Sub-Major/Minor budget head codes ("2055.00.109", "00.109.01",
    // "2055.00.109.01"), excluding malformed decimal figures like "120.0.0".
    if norm.contains('.') && !norm.contains('-') {
        let segs: Vec<&str> = norm.split('.').collect();
        if segs.len() >= 3
            && segs
                .iter()
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            let is_major_dotted = segs[0].len() == 4
                && (segs[1].len() == 2 || segs[1].len() == 3)
                && segs[2..].iter().all(|s| (2..=3).contains(&s.len()));
            let is_submajor_dotted = segs[0].len() == 2
                && segs[1].len() == 3
                && segs[2..].iter().all(|s| (2..=3).contains(&s.len()));
            if is_major_dotted || is_submajor_dotted {
                return true;
            }
        }
    }
    false
}

fn checked_numbers(line: &str) -> Option<Vec<f64>> {
    let mut values = Vec::new();
    for token in line.split_whitespace() {
        if let Some(n) = parse_number(token) {
            values.push(n);
            continue;
        }
        // Section/item numbers ("5.", "1.1."), fiscal years ("2024-25"), and Indian
        // Major/Minor head codes ("2055-00-109", "2055.00.109") do not occupy figure positions.
        if is_non_amount_code_token(token) {
            continue;
        }
        let digit = |c: char| unicode_nd_digit(c).is_some();
        if token.chars().any(digit)
            && token
                .chars()
                .all(|c| digit(c) || matches!(c, '-' | '−' | '+' | ',' | '.'))
        {
            return None;
        }
    }
    Some(values)
}

pub fn numbers_on_line(line: &str) -> Vec<f64> {
    checked_numbers(line).unwrap_or_default()
}

struct PrintedRow {
    text: String,
    // (physical page line, position within the line, value)
    figures: Vec<(usize, usize, f64)>,
}

fn find_line(
    pages: &BTreeMap<(String, i64), String>,
    doc_role: &str,
    page: i64,
    pattern: &str,
    year_header: Option<&[&str]>,
    before: usize,
    after: usize,
) -> Option<PrintedRow> {
    let text = pages.get(&(doc_role.to_string(), page))?;
    if pattern.trim().is_empty() || is_unsafe_regex(pattern) {
        return None;
    }
    let rx = RegexBuilder::new(pattern)
        .size_limit(256 * 1024)
        .build()
        .ok()?;
    let lines: Vec<&str> = text.lines().collect();
    // Specifications may use single spaces where pdftotext pads columns.
    // Match within one physical row and take the evidence from the original.
    // A second match, even with different padding, makes the head ambiguous.
    let mut matches = lines.iter().enumerate().filter(|(_, line)| {
        rx.is_match(line) || rx.is_match(&line.split_whitespace().collect::<Vec<_>>().join(" "))
    });
    let (i, _) = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    // Some readers reverse the financial years. Only accept the printed
    // column mapping when its year sequence precedes the selected row.
    if let Some(expected) = year_header {
        if !lines[..i]
            .iter()
            .any(|l| l.split_whitespace().collect::<Vec<_>>().ends_with(expected))
        {
            return None;
        }
    }
    let start = i.saturating_sub(before);
    let end = i.saturating_add(after).saturating_add(1).min(lines.len());
    let mut figures = Vec::new();
    for (relative, line) in lines[start..end].iter().enumerate() {
        for (index, value) in checked_numbers(line)?.into_iter().enumerate() {
            figures.push((start + relative, index, value));
        }
    }
    let text = lines[start..end]
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    Some(PrintedRow { text, figures })
}

fn figure_label(name: &str, years: &Map<String, Value>) -> String {
    let base = match name {
        "actual" => "Actuals".to_string(),
        "be" | "be_next" | "be_of_actual_year" => "BE".to_string(),
        "re" => "RE".to_string(),
        other => other.to_uppercase().replace('_', " "),
    };
    let year = years
        .get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if name == "be_of_actual_year" {
                years.get("actual").and_then(Value::as_str)
            } else {
                None
            }
        })
        .unwrap_or("");
    if year.is_empty() {
        base
    } else {
        format!("{base} {year}")
    }
}

fn format_commas(value: f64, decimals: usize) -> String {
    let abs = value.abs();
    let formatted = format!("{abs:.decimals$}");
    let is_formatted_zero = formatted.bytes().all(|b| b == b'0' || b == b'.');
    let neg = value < 0.0 && !is_formatted_zero;
    let (int_part, frac_opt) = match formatted.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (formatted.as_str(), None),
    };
    let mut rev = String::with_capacity(int_part.len() + int_part.len() / 3);
    for (idx, ch) in int_part.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            rev.push(',');
        }
        rev.push(ch);
    }
    let grouped: String = rev.chars().rev().collect();
    let sign = if neg { "-" } else { "" };
    match frac_opt {
        Some(frac) => format!("{sign}{grouped}.{frac}"),
        None => format!("{sign}{grouped}"),
    }
}

fn fmt_val(value: f64, unit: &str) -> String {
    if unit == "thousand" {
        format!("{} thousand", format_commas(value, 0))
    } else {
        format!("{} {unit}", format_commas(value, 2))
    }
}

fn severity_for(pct: f64) -> Severity {
    let a = pct.abs();
    if a + 1e-9 >= 50.0 {
        Severity::High
    } else if a + 1e-9 >= 25.0 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

fn safe_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    validate_safe_http_url_opts(trimmed, true, false, 2048).unwrap_or_default()
}

fn round2(val: f64) -> f64 {
    if !val.is_finite() {
        return val;
    }
    let scaled = val * 100.0;
    if !scaled.is_finite() {
        return scaled;
    }
    scaled.round() / 100.0
}

fn parse_page_val(raw: Option<&Value>) -> Option<i64> {
    match raw {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

struct ComparisonEvidence {
    citations: Vec<Citation>,
    url: Option<String>,
    sha: Option<String>,
    locator: Option<String>,
}

fn comparison_evidence(
    citations: &[Citation],
    figure_sources: &BTreeMap<String, usize>,
    figures: [&str; 2],
) -> ComparisonEvidence {
    // Keep facing pages from the same document. One of them may be the
    // only place where the budget head is printed. Static references,
    // however, support only the particular figure named in the reference.
    let selected: Vec<_> = figures
        .iter()
        .filter_map(|name| figure_sources.get(*name).copied())
        .collect();
    let citations: Vec<_> = citations
        .iter()
        .enumerate()
        .filter(|(index, citation)| {
            selected.iter().any(|i| {
                i == index
                    || (citation.extra["verification_basis"] == "pdf_parsed"
                        && citations[*i].role == citation.role)
            })
        })
        .map(|(_, c)| c.clone())
        .collect();

    // PDF citations are collected before static references.
    let source = citations.iter().find(|c| c.source_url.is_some());
    let url = source.and_then(|c| c.source_url.clone());
    let sha = source.and_then(|c| c.source_sha256.clone());
    let mut pages = Vec::new();
    for c in &citations {
        let Some(page) = c.page.filter(|&p| p > 0) else {
            continue;
        };
        let locator = match c.role.as_deref() {
            Some(role) if role != "primary" => format!("{role} p.{page}"),
            _ => format!("p.{page}"),
        };
        if !pages.contains(&locator) {
            pages.push(locator);
        }
    }
    ComparisonEvidence {
        citations,
        url,
        sha,
        locator: (!pages.is_empty()).then(|| pages.join(", ")),
    }
}

fn invalid_configuration(heads: usize, reason: &str, detail: &str) -> EngineOutput {
    let amount_type = "budget_and_treasury_expenditure";
    let meta = Map::from_iter([
        ("verdict".into(), json!("unevaluable")),
        ("reason".into(), json!(reason)),
        ("omitted_leads".into(), json!(0)),
        ("unevaluable_count".into(), json!(heads)),
        ("amount_type".into(), json!(amount_type)),
        ("readings".into(), json!([])),
        (
            "summary".into(),
            json!(format!("P1 unevaluable: {detail}.")),
        ),
    ]);
    EngineOutput {
        unevaluable_count: heads,
        amount_type: amount_type.into(),
        engine_meta: meta,
        ..Default::default()
    }
}

type PrintedRowCoord = (String, i64, usize);
type AuditedHeadEntry = (BTreeSet<PrintedRowCoord>, f64);

/// Aggregate audited PDF outlays across evaluated budget lines: lines sharing any printed
/// PDF row `(document_role, page, line_index)` (e.g., total + capital subset extracted from
/// the same printed row) take `.max()` to prevent double-counting, while disjoint heads sum.
fn aggregate_audited_heads(entries: &[AuditedHeadEntry]) -> f64 {
    let n = entries.len();
    let mut visited = vec![false; n];
    let mut clusters: Vec<(Option<PrintedRowCoord>, f64)> = Vec::new();
    for i in 0..n {
        if visited[i] {
            continue;
        }
        visited[i] = true;
        let mut stack = vec![i];
        let mut cluster_max = 0.0f64;
        let mut min_row: Option<PrintedRowCoord> = None;
        while let Some(cur) = stack.pop() {
            cluster_max = cluster_max.max(entries[cur].1);
            if let Some(first_row) = entries[cur].0.iter().next() {
                if min_row.as_ref().is_none_or(|m| first_row < m) {
                    min_row = Some(first_row.clone());
                }
            }
            for j in 0..n {
                if !visited[j] && !entries[cur].0.is_disjoint(&entries[j].0) {
                    visited[j] = true;
                    stack.push(j);
                }
            }
        }
        clusters.push((min_row, cluster_max));
    }
    clusters.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
    let mut total = 0.0f64;
    for (_, val) in clusters {
        let next = total + val;
        if next.is_finite() {
            total = next;
        }
    }
    total
}

/// Run the P1 deterministic police budget-head variance engine.
pub fn run_p1(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    if let Some(fail) =
        digest_gate_failure_engine_output("P1", records, ctx, "budget_and_treasury_expenditure")
    {
        return Ok(fail);
    }

    let lines = ctx
        .get("budget_lines")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if lines.is_empty() {
        return Ok(invalid_configuration(
            1,
            "missing_budget_lines",
            "no budget lines supplied",
        ));
    }
    let mut seen = BTreeSet::new();
    for line in lines {
        let key = line
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if !line.is_object() || key.is_some_and(|k| !seen.insert(k)) {
            return Ok(invalid_configuration(
                lines.len(),
                "invalid_budget_lines",
                "a budget line is malformed or a key is repeated",
            ));
        }
    }
    let comparisons = match aiwatchdogs_projects::police::comparisons(ctx) {
        Ok(comparisons) => comparisons,
        Err(detail) => {
            return Ok(invalid_configuration(
                lines.len(),
                "invalid_comparisons",
                detail,
            ))
        }
    };
    let flag_equal = ctx
        .get("flag_re_equals_be")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let raw_src = first_non_blank_value(ctx, &["retrieval_url", "source_url"])
        .and_then(Value::as_str)
        .unwrap_or("");
    let source_url = safe_url(raw_src);
    let sha = ctx
        .get("expected_sha256")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let raw_sec_src = first_non_blank_value(ctx, &["secondary_url", "secondary_dataset_url"])
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut secondary_url = safe_url(raw_sec_src);
    let mut secondary_sha =
        first_non_blank_value(ctx, &["secondary_expected_sha256", "secondary_sha256"])
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
    let jurisdiction = neutralize_text(
        ctx.get("jurisdiction")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("India"),
    );
    let authority = neutralize_text(
        first_non_blank_value(ctx, &["suggested_authority", "official_publisher"])
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Finance Department"),
    );

    let mut pages: BTreeMap<(String, i64), String> = BTreeMap::new();
    let mut role_page_meta: BTreeMap<(String, i64), (String, String)> = BTreeMap::new();
    for rec in records {
        let doc_role = rec
            .get("document")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "primary".to_string());
        let rec_url = safe_url(
            first_non_blank_value(rec, &["source_url", "retrieval_url"])
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let sha_keys: &[&str] = if doc_role == "secondary" {
            &["secondary_sha256", "observed_sha256", "sha256"]
        } else {
            &["observed_sha256", "sha256"]
        };
        let rec_sha = first_non_blank_value(rec, sha_keys)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if doc_role == "secondary" {
            if secondary_url.is_empty() && !rec_url.is_empty() {
                secondary_url = rec_url.clone();
            }
            if secondary_sha.is_empty() && !rec_sha.is_empty() {
                secondary_sha = rec_sha.clone();
            }
        }
        if let Some(pg) = parse_page_val(rec.get("page")) {
            let txt = first_non_blank_value(rec, &["raw_text", "text"])
                .and_then(Value::as_str)
                .unwrap_or("");
            let page_key = (doc_role, pg);
            pages
                .entry(page_key.clone())
                .and_modify(|existing| {
                    if !txt.is_empty() {
                        if !existing.is_empty() {
                            existing.push('\n');
                        }
                        existing.push_str(txt);
                    }
                })
                .or_insert_with(|| txt.to_string());
            role_page_meta
                .entry(page_key)
                .and_modify(|(existing_url, existing_sha)| {
                    if existing_url.is_empty() && !rec_url.is_empty() {
                        *existing_url = rec_url.clone();
                    }
                    if existing_sha.is_empty() && !rec_sha.is_empty() {
                        *existing_sha = rec_sha.clone();
                    }
                })
                .or_insert((rec_url, rec_sha));
        }
    }

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared = 0usize;
    let mut unevaluable = 0usize;
    let mut audited_entries: Vec<AuditedHeadEntry> = Vec::new();
    let mut readings: Vec<Value> = Vec::new();

    for spec in lines.iter().filter_map(Value::as_object) {
        let key = spec
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or("line")
            .to_string();
        let entity = neutralize_text(spec.get("entity").and_then(Value::as_str).unwrap_or(&key));
        let label = neutralize_text(spec.get("label").and_then(Value::as_str).unwrap_or(&key));
        let unit = spec
            .get("unit")
            .and_then(Value::as_str)
            .unwrap_or("crore")
            .to_string();
        let mult = unit_multiplier(&unit);
        let empty_years = Map::new();
        let years = spec
            .get("years")
            .and_then(Value::as_object)
            .unwrap_or(&empty_years);
        let parts = match aiwatchdogs_projects::police::budget_parts(spec) {
            Ok(parts) => parts,
            Err(reason) => {
                unevaluable += 1;
                readings.push(
                    json!({"key": neutralize_text(&key), "status":"unevaluable","reason":reason}),
                );
                continue;
            }
        };
        let Some(mult_val) = mult else {
            unevaluable += 1;
            readings.push(json!({"key":neutralize_text(&key), "status":"unevaluable","reason":"unknown budget unit"}));
            continue;
        };
        let mut used_cells = BTreeSet::new();
        let mut used_rows: BTreeSet<PrintedRowCoord> = BTreeSet::new();
        let mut values: BTreeMap<String, f64> = BTreeMap::new();
        let mut cites: Vec<Citation> = Vec::new();
        let mut figure_sources = BTreeMap::new();
        let mut static_ref_figures: BTreeSet<String> = BTreeSet::new();
        let mut ok = true;

        for part in parts {
            let page = i64::from(part.page);
            let part_doc_role = part.document;
            let Some(row) = find_line(
                &pages,
                &part_doc_role,
                page,
                part.pattern,
                part.year_header.as_deref(),
                part.before,
                part.after,
            ) else {
                ok = false;
                break;
            };
            for (name, idx) in part.positions {
                let Some(&(line, column, value)) = row.figures.get(idx) else {
                    ok = false;
                    break;
                };
                // Overlapping windows can expose the same number at different
                // offsets. It cannot establish equality between two estimates.
                if !used_cells.insert((part_doc_role.clone(), page, line, column)) {
                    ok = false;
                    break;
                }
                used_rows.insert((part_doc_role.clone(), page, line));
                figure_sources.insert(name.to_owned(), cites.len());
                values.insert(name.to_owned(), value);
            }
            if !ok {
                break;
            }
            let line = row.text;
            let (rec_url, rec_sha) = role_page_meta
                .get(&(part_doc_role.clone(), page))
                .cloned()
                .unwrap_or_default();
            let cit_url = if !rec_url.is_empty() {
                rec_url
            } else if part_doc_role == "secondary" {
                secondary_url.clone()
            } else if part_doc_role == "primary" {
                source_url.clone()
            } else {
                String::new()
            };
            let cit_sha = if !rec_sha.is_empty() {
                rec_sha
            } else if part_doc_role == "secondary" {
                secondary_sha.clone()
            } else if part_doc_role == "primary" {
                sha.clone()
            } else {
                String::new()
            };
            let cit_source_url = (!cit_url.is_empty()).then_some(cit_url);
            let cit_source_sha = cit_source_url
                .as_ref()
                .and_then(|_| (!cit_sha.is_empty()).then_some(cit_sha));
            let safe_doc_role = neutralize_text(&part_doc_role);
            let mut extra = Map::new();
            extra.insert("printed_line".into(), Value::String(neutralize_text(&line)));
            extra.insert("document_role".into(), Value::String(safe_doc_role.clone()));
            extra.insert(
                "verification_basis".into(),
                Value::String("pdf_parsed".into()),
            );
            cites.push(Citation {
                role: Some(safe_doc_role),
                source_url: cit_source_url,
                source_sha256: cit_source_sha,
                page: u32::try_from(page).ok(),
                extra,
                ..Default::default()
            });
        }

        if !ok {
            unevaluable += 1;
            readings.push(json!({
                "key": neutralize_text(&key),
                "status": "unevaluable",
                "reason": "could not identify distinct figures on the specified printed lines"
            }));
            continue;
        }

        // Compute candidate audited outlay strictly from PDF-extracted figures (never static context references),
        // credited only if at least one comparison or flag_equal check evaluates cleanly (ENG-25).
        let pdf_max_v = values.values().copied().fold(0.0f64, f64::max);
        let scaled_max = pdf_max_v * mult_val;

        if let Some(refs) = spec.get("references").and_then(Value::as_object) {
            for (name, ref_val) in refs {
                // Static context references must never overwrite PDF-parsed figures.
                if values.contains_key(name) {
                    continue;
                }
                let Some(ref_obj) = ref_val.as_object() else {
                    continue;
                };
                let Some(fval) =
                    ref_obj
                        .get("value")
                        .and_then(|v| if v.is_boolean() { None } else { v.as_f64() })
                else {
                    continue;
                };
                if !fval.is_finite() || fval < 0.0 {
                    continue;
                }
                let ref_url = safe_url(
                    ref_obj
                        .get("source_url")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                );
                let ref_page =
                    parse_page_val(ref_obj.get("page")).and_then(|p| u32::try_from(p).ok());
                let ref_sha = ref_obj
                    .get("sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let ref_source_url = (!ref_url.is_empty()).then_some(ref_url);
                let ref_source_sha = ref_source_url
                    .as_ref()
                    .and_then(|_| (!ref_sha.is_empty()).then_some(ref_sha));
                let mut extra = Map::new();
                extra.insert(
                    "printed_line".into(),
                    Value::String(neutralize_text(
                        ref_obj
                            .get("printed_line")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    )),
                );
                extra.insert(
                    "verification_basis".into(),
                    Value::String("static_context_reference".into()),
                );
                values.insert(name.clone(), fval);
                static_ref_figures.insert(name.clone());
                figure_sources.insert(name.clone(), cites.len());
                cites.push(Citation {
                    source_url: ref_source_url,
                    source_sha256: ref_source_sha,
                    page: ref_page,
                    role: Some(format!("reference:{}", neutralize_text(name))),
                    extra,
                    ..Default::default()
                });
            }
        }

        let safe_reading_values: BTreeMap<String, f64> = values
            .iter()
            .map(|(k, &v)| (figure_metric_key(&neutralize_text(k)), v))
            .collect();
        let safe_static_ref_figures: Vec<String> = static_ref_figures
            .iter()
            .map(|s| neutralize_text(s))
            .collect();
        readings.push(json!({
            "key": neutralize_text(&key),
            "status": "read",
            "values": safe_reading_values,
            "unit": unit,
            "static_reference_figures": safe_static_ref_figures,
        }));

        let mut line_evaluated = false;

        for comp in &comparisons {
            let (a_name, b_name) = (comp.a, comp.b);
            let (Some(&a_val), Some(&b_val)) = (values.get(a_name), values.get(b_name)) else {
                unevaluable += 1;
                continue;
            };
            if a_val < 0.0 || b_val <= 0.0 {
                unevaluable += 1;
                continue;
            }
            let pct = (a_val - b_val) / b_val * 100.0;
            let pct_r2 = round2(pct);
            let diff_inr = (a_val - b_val).abs() * mult_val;
            if !pct.is_finite() || !pct_r2.is_finite() || !diff_inr.is_finite() {
                unevaluable += 1;
                continue;
            }
            let threshold = comp.threshold;
            let kind = comp.kind;

            // Strict `>` threshold comparison (with IEEE-754 epsilon): matches rule_triggered `>{threshold:.0}%`
            if pct.abs() <= threshold + 1e-9 {
                let will_flag_equal = flag_equal
                    && matches!((a_name, b_name), ("re", "be") | ("be", "re"))
                    && (a_val - b_val).abs() == 0.0;
                if !will_flag_equal {
                    cleared += 1;
                    line_evaluated = true;
                }
                continue;
            }

            line_evaluated = true;
            let default_comp_lbl = format!("{a_name} vs {b_name}");
            let comp_label = neutralize_text(comp.label.unwrap_or(&default_comp_lbl));
            let a_year = years
                .get(a_name)
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let b_year = years
                .get(b_name)
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let fy = neutralize_text(if !a_year.is_empty() {
                a_year
            } else if !b_year.is_empty() {
                b_year
            } else {
                ctx.get("fiscal_year")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Unspecified")
            });
            let direction = if pct > 0.0 { "above" } else { "below" };

            let a_is_static = static_ref_figures.contains(a_name);
            let b_is_static = static_ref_figures.contains(b_name);
            let uses_static_ref = a_is_static || b_is_static;
            let static_figs: Vec<&str> =
                [a_is_static.then_some(a_name), b_is_static.then_some(b_name)]
                    .into_iter()
                    .flatten()
                    .collect();

            let safe_key = neutralize_text(&key);
            let safe_a_name = neutralize_text(a_name);
            let safe_b_name = neutralize_text(b_name);
            let safe_a_metric_key = figure_metric_key(&safe_a_name);
            let safe_b_metric_key = figure_metric_key(&safe_b_name);
            let safe_a_label = neutralize_text(&figure_label(a_name, years));
            let safe_b_label = neutralize_text(&figure_label(b_name, years));
            let safe_static_figs: Vec<String> =
                static_figs.iter().map(|s| neutralize_text(s)).collect();
            let threshold_str = format_threshold_pct(threshold);

            let mut metrics = Map::new();
            metrics.insert(safe_a_metric_key, json!(a_val));
            metrics.insert(safe_b_metric_key, json!(b_val));
            metrics.insert("line_key".into(), Value::String(safe_key));
            metrics.insert(
                "compare".into(),
                Value::String(neutralize_text(&format!("{a_name}_vs_{b_name}"))),
            );
            metrics.insert("unit".into(), Value::String(unit.clone()));
            metrics.insert("pct_difference".into(), json!(pct_r2));
            metrics.insert("threshold_pct".into(), json!(threshold));
            metrics.insert(
                "verification_basis".into(),
                Value::String(
                    if uses_static_ref {
                        "static_context_reference"
                    } else {
                        "pdf_parsed"
                    }
                    .into(),
                ),
            );
            metrics.insert("pdf_verified_all_figures".into(), json!(!uses_static_ref));
            if !safe_static_figs.is_empty() {
                metrics.insert("static_reference_figures".into(), json!(safe_static_figs));
            }

            let lead_summary = if uses_static_ref {
                let a_note = if a_is_static {
                    " (unverified static context reference; PDF not parsed)"
                } else {
                    " (parsed from official budget PDF)"
                };
                let b_note = if b_is_static {
                    " (unverified static context reference; PDF not parsed)"
                } else {
                    " (parsed from official budget PDF)"
                };
                format!(
                    "Compares {} for {}{a_note} against {} for {}{b_note} on {label}, a difference of {:+.1}% (threshold >{threshold_str}%). Figures marked as static context references were supplied from task metadata rather than parsed from the cited PDF. Statistical divergence for public review, not a finding of wrongdoing.",
                    fmt_val(a_val, &unit),
                    safe_a_label,
                    fmt_val(b_val, &unit),
                    safe_b_label,
                    pct,
                )
            } else {
                format!(
                    "The official budget document prints {} for {} against {} for {} on {label}, a difference of {:+.1}% (threshold >{threshold_str}%). This is a statistical divergence in published figures for public review, not a finding of wrongdoing.",
                    fmt_val(a_val, &unit),
                    safe_a_label,
                    fmt_val(b_val, &unit),
                    safe_b_label,
                    pct,
                )
            };

            let evidence = comparison_evidence(&cites, &figure_sources, [a_name, b_name]);
            leads.push(AuditLead {
                title: format!(
                    "{entity}: {comp_label} is {:.1}% {direction} ({label})",
                    pct.abs()
                ),
                summary: lead_summary,
                methodology_code: "P1".into(),
                entity_name: entity.clone(),
                jurisdiction: jurisdiction.clone(),
                fiscal_year: fy,
                monetary_exposure_inr: diff_inr,
                severity: severity_for(pct),
                rule_triggered: neutralize_text(&format!(
                    "P1-{}-VS-{}>{threshold_str}%",
                    a_name.to_uppercase(),
                    b_name.to_uppercase()
                )),
                anomaly_metrics: metrics,
                citations: evidence.citations,
                benign_explanations: benign_for(kind),
                suggested_authority: authority.clone(),
                source_url: evidence.url,
                artifact_sha256: evidence.sha,
                source_locator: evidence.locator,
                amount_type: Some("budget_and_treasury_expenditure".into()),
                ..Default::default()
            });
        }

        if flag_equal {
            if let (Some(&re_val), Some(&be_val)) = (values.get("re"), values.get("be")) {
                if be_val > 0.0 && (re_val - be_val).abs() == 0.0 {
                    line_evaluated = true;
                    let re_yr = years
                        .get("re")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    let re_years = if re_yr.is_empty() {
                        String::new()
                    } else {
                        format!(" for {}", neutralize_text(re_yr))
                    };
                    let fy = neutralize_text(if !re_yr.is_empty() {
                        re_yr
                    } else {
                        ctx.get("fiscal_year")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("Unspecified")
                    });
                    let eq_static =
                        static_ref_figures.contains("re") || static_ref_figures.contains("be");
                    let mut metrics = Map::new();
                    metrics.insert("line_key".into(), Value::String(neutralize_text(&key)));
                    metrics.insert("be".into(), json!(be_val));
                    metrics.insert("re".into(), json!(re_val));
                    metrics.insert("unit".into(), Value::String(unit.clone()));
                    metrics.insert(
                        "verification_basis".into(),
                        Value::String(
                            if eq_static {
                                "static_context_reference"
                            } else {
                                "pdf_parsed"
                            }
                            .into(),
                        ),
                    );
                    metrics.insert("pdf_verified_all_figures".into(), json!(!eq_static));
                    if eq_static {
                        let names: Vec<_> = ["re", "be"]
                            .into_iter()
                            .filter(|k| static_ref_figures.contains(*k))
                            .collect();
                        metrics.insert("static_reference_figures".into(), json!(names));
                    }
                    let eq_summary = if eq_static {
                        format!(
                            "Compares identical BE and RE figures ({}){re_years} on {label} using an unverified static context reference (PDF not parsed for all figures). Statistical observation for public review.",
                            fmt_val(be_val, &unit)
                        )
                    } else {
                        format!(
                            "The official budget document prints the same figure, {}, as both BE and RE{re_years} on {label}. Worth checking whether the head was actually reviewed mid-year. Statistical observation for public review.",
                            fmt_val(be_val, &unit)
                        )
                    };
                    let evidence = comparison_evidence(&cites, &figure_sources, ["re", "be"]);
                    leads.push(AuditLead {
                        title: format!(
                            "{entity}: revised estimate repeats the budget estimate exactly ({label})"
                        ),
                        summary: eq_summary,
                        methodology_code: "P1".into(),
                        entity_name: entity,
                        jurisdiction: jurisdiction.clone(),
                        fiscal_year: fy,
                        monetary_exposure_inr: 0.0,
                        severity: Severity::Low,
                        rule_triggered: "P1-RE-EQUALS-BE".into(),
                        anomaly_metrics: metrics,
                        citations: evidence.citations,
                        benign_explanations: benign_for("re_equals_be"),
                        suggested_authority: authority.clone(),
                        source_url: evidence.url,
                        artifact_sha256: evidence.sha,
                        source_locator: evidence.locator,
                        amount_type: Some("budget_and_treasury_expenditure".into()),
                        ..Default::default()
                    });
                }
            }
        }

        if line_evaluated && scaled_max.is_finite() {
            audited_entries.push((used_rows, scaled_max));
        }
    }

    let audited_inr = aggregate_audited_heads(&audited_entries);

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
        "P1 read {read_count} of {} police budget heads; {total_detected} signals, {cleared} comparisons within threshold, {unevaluable} unevaluable.",
        lines.len()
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
        monetary_audited_inr: audited_inr,
        omitted_leads: omitted,
        amount_type: "budget_and_treasury_expenditure".into(),
        engine_meta: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn invalid_comparisons_cannot_become_default_signals_or_clearances() {
        let records: Vec<Record> =
            serde_json::from_value(json!([{"page":1,"raw_text":"Police 100 125"}])).unwrap();
        let comp = json!({"a":"re","b":"be"});
        let mut ctx: Context = serde_json::from_value(json!({"budget_lines":[
            {"page":1,"pattern":"Police","values":{"be":0,"re":1}}
        ]}))
        .unwrap();
        let default_out = run_p1(&records, &ctx).unwrap();
        assert_eq!(default_out.leads.len(), 1);
        assert_eq!(default_out.leads[0].rule_triggered, "P1-RE-VS-BE>10%");
        for comparisons in [
            json!(false),
            json!({}),
            json!([comp, null]),
            json!([comp, comp]),
            json!([{"a":"be","b":"be"}]),
            json!([{"a":"re","b":"be","threshold_pct":-5}]),
            json!([{"a":"re","b":"be","threshold_pct":true}]),
            json!([{"a":"re","b":"be","threshold_pct":"n/a"}]),
            json!([{"a":"re","b":"be","threshold_pct":"NaN"}]),
        ] {
            ctx.insert("comparisons".into(), comparisons.clone());
            let out = run_p1(&records, &ctx).unwrap();
            assert_eq!(out.unevaluable_count, 1, "{comparisons}");
            assert_eq!(out.cleared_count, 0);
            assert!(out.leads.is_empty());
        }
    }

    #[test]
    fn partially_malformed_heads_do_not_silently_disappear() {
        let records =
            serde_json::from_value::<Vec<Record>>(json!([{"page":1,"raw_text":"Police 100 107"}]))
                .unwrap();
        let valid = json!({"key":"A","page":1,"pattern":"Police","values":{"be":0,"re":1}});
        for heads in [json!([valid, "bad"]), json!([valid, valid])] {
            let ctx = serde_json::from_value(json!({"budget_lines":heads})).unwrap();
            let out = run_p1(&records, &ctx).unwrap();
            assert!(out.unevaluable_count > 0, "{heads}");
            assert!(out.cleared_count < 2);
        }
    }

    #[test]
    fn a_budget_figure_needs_a_distinct_printed_position() {
        let records: Vec<Record> = serde_json::from_value(json!([
            {"page":1,"raw_text":"Header 200\nPolice 100 130"},
            {"page":2,"raw_text":"Other 90"},
            {"page":0,"raw_text":"Police 110 110"},
        ]))
        .unwrap();
        let valid = json!({"page":1,"pattern":"Police","values":{"be":0,"re":1}});
        for parts in [
            json!([{"page":1,"pattern":"Police","values":{"be":0,"re":0}}]),
            json!([{"page":1,"pattern":"Police","values":{"be":0}},{"page":1,"pattern":"^Police","values":{"re":0}}]),
            json!([valid,{"page":2,"pattern":"Other","values":{"re":0}}]),
            json!([valid, false]),
            json!([{"page":1,"pattern":"Header","lines_after":1,"values":{"be":1}},
                    {"page":1,"pattern":"Police","values":{"re":0}}]),
            json!([{"page":0,"pattern":"Police","values":{"be":0,"re":1}}]),
            json!([{"page":1,"pattern":"Police","values":{"be":0,"re":1},"lines_after":99}]),
        ] {
            let ctx = serde_json::from_value(
                json!({"flag_re_equals_be":true, "budget_lines":[{"parts":parts}]}),
            )
            .unwrap();
            let out = run_p1(&records, &ctx).unwrap();
            assert!(out.leads.is_empty(), "{parts}");
            assert_eq!(
                (out.cleared_count, out.unevaluable_count),
                (0, 1),
                "{parts}"
            );
            assert_eq!(out.monetary_audited_inr, 0.0);
        }
    }

    #[test]
    fn comparisons_cite_only_used_editions_and_identify_the_reference_page() {
        let records = serde_json::from_value::<Vec<Record>>(json!([
            {"page":1,"raw_text":"Police 90 90 150 80"}
        ]))
        .unwrap();
        let ctx = serde_json::from_value(json!({
            "retrieval_url":"https://police.gov.in/new.pdf",
            "expected_sha256":"a".repeat(64), "flag_re_equals_be":true,
            "budget_lines":[{
                "key":"police", "unit":"crore",
                "parts":[{"page":1,"pattern":"Police", "values":{"be":0,"re":1,"be_next":2,"actual":3}}],
                "references":{"be_of_actual_year":{"value":100,"page":1,"printed_line":"Police 100",
                    "source_url":"https://police.gov.in/old.pdf","sha256":"b".repeat(64)}}
            }],
            "comparisons":[{"a":"be_next","b":"re"},{"a":"actual","b":"be_of_actual_year"}]
        })).unwrap();
        let out = run_p1(&records, &ctx).unwrap();
        assert_eq!(out.leads.len(), 3);
        for lead in out.leads {
            let prior = lead.anomaly_metrics["verification_basis"] == "static_context_reference";
            assert_eq!(
                lead.citations.len(),
                if prior { 2 } else { 1 },
                "{}",
                lead.rule_triggered
            );
            assert_eq!(
                lead.source_locator.as_deref(),
                Some(if prior {
                    "p.1, reference:be_of_actual_year p.1"
                } else {
                    "p.1"
                })
            );
            assert_eq!(
                lead.source_url.as_deref(),
                Some("https://police.gov.in/new.pdf")
            );
            if prior {
                assert_eq!(
                    lead.citations[1].source_url.as_deref(),
                    Some("https://police.gov.in/old.pdf")
                );
            }
        }
    }

    #[test]
    fn a_secondary_comparison_does_not_point_to_an_unrelated_primary_page() {
        let records = serde_json::from_value::<Vec<Record>>(json!([
            {"page":1,"raw_text":"Police 100"},
            {"page":2,"document":"secondary","raw_text":"Police 200 280"}
        ]))
        .unwrap();
        let ctx = serde_json::from_value(json!({
            "retrieval_url":"https://police.gov.in/new.pdf",
            "secondary_url":"https://police.gov.in/old.pdf",
            "budget_lines":[{"key":"police","unit":"crore","parts":[
                {"page":1,"pattern":"Police","values":{"be_next":0}},
                {"page":2,"document":"secondary","pattern":"Police","values":{"be":0,"re":1}}
            ]}]
        }))
        .unwrap();
        let out = run_p1(&records, &ctx).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].citations.len(), 1);
        assert_eq!(
            out.leads[0].source_url.as_deref(),
            Some("https://police.gov.in/old.pdf")
        );
        assert_eq!(
            out.leads[0].source_locator.as_deref(),
            Some("secondary p.2")
        );
    }

    #[test]
    fn layout_spacing_can_match_but_citations_keep_the_printed_line() {
        let printed =
            "13592452       29388908       15350148    2055  Police.  19819718   19819718";
        let records = vec![serde_json::from_value(json!({"page":11, "raw_text":printed})).unwrap()];
        let ctx = serde_json::from_value(json!({"budget_lines":[{
            "key":"ap","unit":"thousand","parts":[{"page":11,
                "pattern":r"^\d+ \d+ \d+ 2055 Police\.\s+\d", "values":{"be":1,"re":2}}]
        }]}))
        .unwrap();
        let out = run_p1(&records, &ctx).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].citations[0].extra["printed_line"], printed);
        assert_eq!(out.engine_meta["readings"][0]["values"]["re"], 15350148.0);
    }

    #[test]
    fn two_matching_lines_cannot_silently_choose_the_first_budget() {
        let mut pages = BTreeMap::new();
        pages.insert(
            ("primary".to_string(), 1),
            "2055 Police 100 180\n 2055   Police    500  600".to_string(),
        );
        assert_eq!(
            find_line(&pages, "primary", 1, r"^2055 Police ", None, 0, 0).map(|row| row.text),
            None
        );
        assert_eq!(
            find_line(&pages, "primary", 1, r"^2055 Police 500", None, 0, 0).map(|row| row.text),
            Some("2055   Police    500  600".to_string())
        );
        assert_eq!(
            find_line(&pages, "primary", 1, r"180 2055", None, 0, 0).map(|row| row.text),
            None
        );
    }

    #[test]
    fn regional_digit_groups_are_not_empty_or_broken_separators() {
        for (token, expected) in [
            ("47,46,878", 4746878.),
            ("10,763,07,20", 107630720.),
            ("9152,28.61", 915228.61),
            ("10900,00.32", 1090000.32),
            ("९,२७,८२", 92782.),
            ("351,12,33", 3511233.),
            ("1,490.25", 1490.25),
        ] {
            assert_eq!(parse_number(token), Some(expected), "{token}");
        }
        for token in [
            "1,",
            "1,,00",
            "1,3,456",
            "20,1",
            "१,,००",
            "2,3456.00",
            "17,.10",
        ] {
            assert_eq!(parse_number(token), None, "{token}");
        }
    }

    #[test]
    fn unreadable_numeric_cells_do_not_shift_later_columns() {
        let ctx = serde_json::from_value(json!({"budget_lines":[{"key":"line","page":1,
            "pattern":"Police","values":{"be":0,"re":1}}]}))
        .unwrap();
        for invalid in ["1,2,30", "120.0.0", "1,,2", "1.0,0", "10,,110.00", ",100"] {
            let rows: Vec<Record> = serde_json::from_value(
                json!([{"page":1,"raw_text":format!("5. Police {invalid} 150 150")}]),
            )
            .unwrap();
            let out = run_p1(&rows, &ctx).unwrap();
            assert_eq!(
                (out.leads.len(), out.cleared_count, out.unevaluable_count),
                (0, 0, 1),
                "{invalid}"
            );
            assert_eq!(out.monetary_audited_inr, 0.0);
        }
    }

    #[test]
    fn fiscal_years_budget_head_codes_and_section_numbers_do_not_reject_valid_rows() {
        for (line, expected) in [
            ("2055-00-109 District Police 100 130", vec![100.0, 130.0]),
            ("2055-00-109-01 District Police 100 130", vec![100.0, 130.0]),
            ("4055-00-207 Capital Outlay 50.5 75.5", vec![50.5, 75.5]),
            ("Total 2024-25 100 130", vec![100.0, 130.0]),
            ("Total 2024-2025 100 130", vec![100.0, 130.0]),
            ("2055.00.109 Police 100 130", vec![100.0, 130.0]),
            ("00.109.01 Police 100 130", vec![100.0, 130.0]),
            ("Police 1.1. 100 130", vec![100.0, 130.0]),
            ("Major Head 5. Police 100 130", vec![100.0, 130.0]),
        ] {
            assert_eq!(checked_numbers(line), Some(expected), "{line}");
        }
        // Genuine malformed amount figures must still return None.
        for bad in [
            "Police 1,2,30 100",
            "Police 120.0.0 100",
            "Police 1,,2 100",
            "Police 1.0,0 100",
            "Police 10,,110.00 100",
            "Police ,100 100",
            "Police 1, 100",
            "Police 17,.10 100",
            "Police 2,3456.00 100",
            "Police 100-130 150",
        ] {
            assert_eq!(checked_numbers(bad), None, "{bad}");
        }
        // End-to-end run_p1 verification with head code and FY on the line.
        let ctx = serde_json::from_value(json!({"budget_lines":[
            {"key":"head_code","page":1,"pattern":"2055-00-109 District Police","values":{"be":0,"re":1}},
            {"key":"fy_line","page":1,"pattern":"Total 2024-25","values":{"be":0,"re":1}},
            {"key":"dotted_head","page":1,"pattern":"2055\\.00\\.109 Police","values":{"be":0,"re":1}}
        ]}))
        .unwrap();
        let rows: Vec<Record> = serde_json::from_value(json!([{
            "page": 1,
            "raw_text": "2055-00-109 District Police 100 130\nTotal 2024-25 100 130\n2055.00.109 Police 100 130"
        }]))
        .unwrap();
        let out = run_p1(&rows, &ctx).unwrap();
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(out.leads.len(), 3);
    }

    #[test]
    fn unicode_digit_figures_keep_their_position() {
        assert_eq!(parse_number("३,७२०.१३"), Some(3720.13));
        assert_eq!(parse_number("\u{2212}२५"), Some(-25.0));
        assert_eq!(parse_number("１２"), Some(12.0));
        // A Devanagari figure mid-line must occupy its column, not vanish and shift the rest.
        assert_eq!(
            numbers_on_line("Modernisation 2658.59 ३७२०.१३ 2623.74 4069.24"),
            vec![2658.59, 3720.13, 2623.74, 4069.24]
        );
        // Superscripts (Unicode `No`, not `Nd`) are still not figures.
        assert_eq!(parse_number("12²"), None);
    }

    #[test]
    fn triple_dot_is_not_a_figure_position_but_double_dot_is_nil() {
        let nums = numbers_on_line("5. Delhi Police 100.00 ... 100.00 110.00 .. 110.00");
        assert_eq!(nums, vec![100.0, 100.0, 110.0, 0.0, 110.0]);
    }

    /// Printed lines from the SHA-pinned Union "Notes on Demands" 2025-26, Demand 51
    /// (sha256 8ea09244…), read with the `values` positions of the live P1 tasks
    /// `police-union-state-police-modernisation-2025-26`, `police-union-police-infrastructure-2025-26`
    /// and `police-union-jk-police-2025-26` in projects/police-finances.json.
    #[test]
    fn live_task_positions_read_the_printed_columns() {
        let at = |line: &str, pos: usize| numbers_on_line(line)[pos];

        let modernisation = "Total- Modernisation of Police Forces 2658.59 ... 2658.59 3720.13 ... 3720.13 2623.74 ... 2623.74 4069.24 ... 4069.24";
        // values {actual:1, be:3, re:5, be_next:7}
        assert_eq!(
            [1, 3, 5, 7].map(|p| at(modernisation, p)),
            [2658.59, 3720.13, 2623.74, 4069.24]
        );

        let infrastructure = "Total- Police Infrastructure ... 2447.76 2447.76 ... 3152.36 3152.36 ... 1986.28 1986.28 ... 4379.20 4379.20";
        // total {actual:1, be:3, re:5, be_next:7}; capital {actual:0, be:2, re:4, be_next:6}
        assert_eq!(
            [1, 3, 5, 7].map(|p| at(infrastructure, p)),
            [2447.76, 3152.36, 1986.28, 4379.20]
        );
        assert_eq!(
            [0, 2, 4, 6].map(|p| at(infrastructure, p)),
            [2447.76, 3152.36, 1986.28, 4379.20]
        );

        let jk = "6. Jammu & Kashmir Police  ... ... ... 9046.17 743.25 9789.42 8420.71 245.23 8665.94 8897.72 428.01 9325.73";
        // total {be:2, re:5, be_next:8}; capital {be:1, re:4, be_next:7}
        assert_eq!([2, 5, 8].map(|p| at(jk, p)), [9789.42, 8665.94, 9325.73]);
        assert_eq!([1, 4, 7].map(|p| at(jk, p)), [743.25, 245.23, 428.01]);
    }

    #[test]
    fn rejects_redos_pattern_as_unevaluable() {
        let rec: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": "5. Delhi Police 100.00 200.00"
        }))
        .expect("rec");
        let evil_patterns = [
            format!("{}{}", "a?".repeat(30), "a".repeat(30)),
            format!("{}{}!", "a{1,2}".repeat(20), "a".repeat(20)),
            "(.)+(.)+(.)+(.)+X".into(),
            "(a)+(a)+(a)+X".into(),
            r"[\s\S]+[\w\W]+[\d\D]+[\s\S]+!$".into(),
            r"[a-z]+[a-f]+!$".into(),
            r"[a-z]+\w+!$".into(),
            r"[0-9]+\d+!$".into(),
            r"\w+\d+!$".into(),
            r"\s+\D+\s+!$".into(),
            "(a+)+$".into(),
        ];
        for pat in evil_patterns {
            let ctx: Context = serde_json::from_value(json!({
                "budget_lines": [{
                    "key": "redos",
                    "entity": "Delhi Police",
                    "label": "Test",
                    "unit": "crore",
                    "parts": [{"page": 1, "pattern": pat, "values": {"be": 0, "re": 1}}]
                }]
            }))
            .expect("ctx");
            let out = run_p1(std::slice::from_ref(&rec), &ctx).expect("run_p1");
            assert_eq!(
                out.unevaluable_count, 1,
                "unsafe regex must fail closed: {pat}"
            );
            assert!(out.leads.is_empty());
        }
        // Legitimate P1 patterns still accepted
        for safe_pat in [
            r"^\s*5\.\s*Delhi Police\s+\d",
            r"^1\.\s.*\.\.\s+\d+\s+\d+\s*$",
            r"^2055\s+\D+\s\d",
            r"4055-Capital Outlay on Police\s+[\d,]+$",
            r"^\S+ 2055\s+\d+\s+\d+\s+\d+\s+\d+\s*$",
            r"^12,63,59,87\s+[\d,]+\s+[\d,]+\s+\(Voted\)\s+[\d,]+$",
        ] {
            assert!(
                !is_unsafe_regex(safe_pat),
                "legitimate pattern rejected: {safe_pat}"
            );
        }
    }

    #[test]
    fn strict_gt_threshold_clears_exact_boundary_and_flags_above() {
        let rec: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": "MH 2055 Delhi Police 100.00 110.00 120.00"
        }))
        .expect("rec");
        // Exactly 10% difference -> must CLEAR with threshold_pct=10
        let ctx_exact: Context = serde_json::from_value(json!({
            "jurisdiction": "NCT of Delhi",
            "budget_lines": [{
                "key": "dp",
                "entity": "Delhi Police",
                "label": "MH 2055",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": r"MH 2055 Delhi Police", "values": {"be": 1, "re": 2}}]
            }],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
        }))
        .expect("ctx");
        let out_exact = run_p1(std::slice::from_ref(&rec), &ctx_exact).expect("run_p1");
        assert_eq!(out_exact.cleared_count, 1);
        assert!(out_exact.leads.is_empty());

        // 20% difference -> must FLAG
        let ctx_flag: Context = serde_json::from_value(json!({
            "jurisdiction": "NCT of Delhi",
            "budget_lines": [{
                "key": "dp",
                "entity": "Delhi Police",
                "label": "MH 2055",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": r"MH 2055 Delhi Police", "values": {"be": 1, "re": 3}}]
            }],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
        }))
        .expect("ctx");
        let out_flag = run_p1(&[rec], &ctx_flag).expect("run_p1");
        assert_eq!(out_flag.leads.len(), 1);
        assert_eq!(out_flag.leads[0].rule_triggered, "P1-RE-VS-BE>10%");
        assert!((out_flag.leads[0].monetary_exposure_inr - 20.0 * 1e7).abs() < 1.0);
    }

    #[test]
    fn run_engine_p1_handles_devanagari_and_multibyte_fiscal_year_without_panic() {
        // D-35: Devanagari fiscal year labels begin with a 3-byte UTF-8 char; full run_engine
        // pipeline (including plain::p1::render) must never panic on char boundaries.
        let rec: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": "MH 2055 Police 100.00 130.00"
        }))
        .expect("rec");
        for fy_label in ["वर्ष 2024-25", "२०२४-२५", "अ", "é2024-25"] {
            let ctx: Context = serde_json::from_value(json!({
                "jurisdiction": "State:Maharashtra",
                "fiscal_year": fy_label,
                "budget_lines": [{
                    "key": "mh_police",
                    "entity": "Maharashtra Police",
                    "label": "MH 2055",
                    "unit": "crore",
                    "years": {"re": fy_label, "be": fy_label},
                    "parts": [{"page": 1, "pattern": r"MH 2055 Police", "values": {"be": 1, "re": 2}}]
                }],
                "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
            }))
            .expect("ctx");
            let out = crate::run_engine("P1", std::slice::from_ref(&rec), &ctx)
                .expect("run_engine P1 with Devanagari fiscal_year must succeed");
            assert_eq!(out.leads.len(), 1);
            assert_eq!(out.leads[0].fiscal_year, fy_label);
        }
    }

    #[test]
    fn f007_separates_primary_and_secondary_pages_and_binds_citation_sources() {
        let pri_sha = "a".repeat(64);
        let sec_sha = "b".repeat(64);
        let records: Vec<Record> = serde_json::from_value(json!([
            {
                "document": "primary",
                "page": 1,
                "raw_text": "MH 2055 Primary Police 100.00 130.00"
            },
            {
                "document": "secondary",
                "page": 1,
                "raw_text": "MH 2055 Secondary Audit 500.00 900.00",
                "source_url": "https://police.gov.in/secondary.pdf",
                "sha256": sec_sha
            }
        ]))
        .expect("records");

        // Primary part must match primary page 1 without being overwritten by secondary page 1
        let ctx_pri: Context = serde_json::from_value(json!({
            "retrieval_url": "https://police.gov.in/primary.pdf",
            "expected_sha256": pri_sha,
            "secondary_url": "https://police.gov.in/secondary.pdf",
            "secondary_expected_sha256": sec_sha,
            "budget_lines": [{
                "key": "pri_line",
                "entity": "State Police",
                "label": "MH 2055",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": r"MH 2055 Primary Police", "values": {"be": 1, "re": 2}}]
            }],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
        }))
        .expect("ctx_pri");
        let out_pri = run_p1(&records, &ctx_pri).expect("run_p1 primary");
        assert_eq!(out_pri.leads.len(), 1);
        assert_eq!(
            out_pri.leads[0].anomaly_metrics.get("be"),
            Some(&json!(100.0))
        );
        assert_eq!(
            out_pri.leads[0].citations[0].source_url.as_deref(),
            Some("https://police.gov.in/primary.pdf")
        );
        assert_eq!(
            out_pri.leads[0].citations[0].source_sha256.as_deref(),
            Some(pri_sha.as_str())
        );

        // Primary part searching for text that only exists on secondary page 1 must fail closed!
        let ctx_spoof: Context = serde_json::from_value(json!({
            "retrieval_url": "https://police.gov.in/primary.pdf",
            "expected_sha256": pri_sha,
            "budget_lines": [{
                "key": "spoof_line",
                "entity": "State Police",
                "label": "MH 2055",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": r"MH 2055 Secondary Audit", "values": {"be": 1, "re": 2}}]
            }]
        }))
        .expect("ctx_spoof");
        let out_spoof = run_p1(&records, &ctx_spoof).expect("run_p1 spoof");
        assert!(out_spoof.leads.is_empty());
        assert_eq!(out_spoof.unevaluable_count, 1);

        // Explicit document="secondary" part reads secondary page 1 and binds citation to secondary URL/sha256
        let ctx_sec: Context = serde_json::from_value(json!({
            "retrieval_url": "https://police.gov.in/primary.pdf",
            "expected_sha256": pri_sha,
            "secondary_url": "https://police.gov.in/secondary.pdf",
            "secondary_expected_sha256": sec_sha,
            "budget_lines": [{
                "key": "sec_line",
                "entity": "State Police",
                "label": "MH 2055",
                "unit": "crore",
                "parts": [{"document": "secondary", "page": 1, "pattern": r"MH 2055 Secondary Audit", "values": {"be": 1, "re": 2}}]
            }],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
        }))
        .expect("ctx_sec");
        let out_sec = run_p1(&records, &ctx_sec).expect("run_p1 secondary");
        assert_eq!(out_sec.leads.len(), 1);
        assert_eq!(
            out_sec.leads[0].citations[0].source_url.as_deref(),
            Some("https://police.gov.in/secondary.pdf")
        );
        assert_eq!(
            out_sec.leads[0].citations[0].source_sha256.as_deref(),
            Some(sec_sha.as_str())
        );
    }

    #[test]
    fn f078_marks_static_context_references_without_claiming_pdf_parsing() {
        let rec: Record = serde_json::from_value(json!({
            "document": "primary",
            "page": 1,
            "raw_text": "MH 2055 State Police 200.00 220.00"
        }))
        .expect("rec");
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://police.gov.in/actuals.pdf",
            "expected_sha256": "a".repeat(64),
            "budget_lines": [{
                "key": "police_actual",
                "entity": "State Police",
                "label": "MH 2055",
                "unit": "crore",
                "years": {"actual": "FY2023-24", "be_of_actual_year": "FY2023-24"},
                "parts": [{"page": 1, "pattern": r"MH 2055 State Police", "values": {"actual": 1}}],
                "references": {
                    "be_of_actual_year": {
                        "value": 100.0,
                        "source_url": "https://police.gov.in/be_2023_24.pdf",
                        "sha256": "b".repeat(64),
                        "page": 4,
                        "printed_line": "MH 2055 State Police 100.00"
                    }
                }
            }],
            "comparisons": [{"a": "actual", "b": "be_of_actual_year", "label": "Actuals vs BE", "threshold_pct": 10.0}]
        }))
        .expect("ctx");

        let out = crate::run_engine("P1", &[rec], &ctx).expect("run_engine P1");
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        assert_eq!(
            lead.anomaly_metrics.get("verification_basis"),
            Some(&json!("static_context_reference"))
        );
        assert_eq!(
            lead.anomaly_metrics.get("pdf_verified_all_figures"),
            Some(&json!(false))
        );
        assert_eq!(
            lead.anomaly_metrics.get("static_reference_figures"),
            Some(&json!(["be_of_actual_year"]))
        );
        assert!(
            !lead.summary.contains("The official budget document prints"),
            "must not claim PDF printed unparsed static ref: {}",
            lead.summary
        );
        assert!(lead.summary.contains("static context reference"));
        assert!(lead
            .plain_brief
            .as_deref()
            .is_some_and(|b| b.contains("static-reference") && b.contains("PDF not parsed")));
    }

    #[test]
    fn ec17_ec18_cp04_p1_missing_comp_flag_equal_not_cleared_regex_limit_and_neutrality() {
        // EC-18: neutralize_text handles Anti-Corruption Bureau + siphoning
        let nt = neutralize_text("Anti-Corruption Bureau siphoning check");
        assert!(nt.contains("Vigilance / ACB"));
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(&nt).is_empty());

        // EC-17: missing comparison key increments unevaluable; re==be with flag_equal=true is NOT also cleared!
        let rec: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": "MH 2055 Delhi Police 100.00 100.00"
        }))
        .expect("rec");
        let ctx: Context = serde_json::from_value(json!({
            "jurisdiction": "NCT of Delhi",
            "flag_re_equals_be": true,
            "budget_lines": [{
                "key": "dp",
                "entity": "Delhi Police",
                "label": "MH 2055",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": r"MH 2055 Delhi Police", "values": {"be": 1, "re": 2}}]
            }],
            "comparisons": [
                {"a": "re", "b": "be", "threshold_pct": 10.0},
                {"a": "actual", "b": "be", "threshold_pct": 10.0}
            ]
        }))
        .expect("ctx");
        let out = run_p1(std::slice::from_ref(&rec), &ctx).expect("run_p1 ec17");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].rule_triggered, "P1-RE-EQUALS-BE");
        assert_eq!(
            out.cleared_count, 0,
            "equal RE==BE flagged by P1-RE-EQUALS-BE must not also increment cleared_count"
        );
        assert_eq!(
            out.unevaluable_count, 1,
            "missing 'actual' comparison key must increment unevaluable_count"
        );

        // CP-04: oversized compiled regex pattern bounded by size_limit(256 KiB)
        let huge_pat = "a{1,1000}".repeat(20);
        let ctx_big: Context = serde_json::from_value(json!({
            "budget_lines": [{
                "key": "big",
                "entity": "Delhi Police",
                "label": "MH 2055",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": huge_pat, "values": {"be": 1}}]
            }]
        }))
        .expect("ctx_big");
        let out_big = run_p1(&[rec], &ctx_big).expect("run_p1 cp04");
        assert!(out_big.leads.is_empty());
        assert_eq!(out_big.unevaluable_count, 1);
    }

    #[test]
    fn audit_20_and_12_p1_ieee754_epsilon_finiteness_and_neutrality() {
        // #20: Exact 10% (4.00 -> 4.40 = 10.00000000000000888%) must CLEAR (>10%),
        // exact 15% (3.00 -> 3.45 = 15.00000000000000533%) must CLEAR (>15%),
        // exact 50% (1.10 -> 1.65 = 49.99999999999998%) must be Severity::High,
        // exact 25% (1.12 -> 1.40 = 24.999999999999982%) must be Severity::Medium,
        // and non-finite pct (overflow on tiny b_val) must be unevaluable.
        let raw_text = [
            "LINE_10 4.00 4.40",
            "LINE_15 3.00 3.45",
            "LINE_50 1.10 1.65",
            "LINE_25 1.12 1.40",
            "LINE_INF 100.00 200.00",
        ]
        .join("\n");
        let rec: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": raw_text
        }))
        .expect("rec");
        let ctx: Context = serde_json::from_value(json!({
            "jurisdiction": "NCT of Delhi",
            "suggested_authority": "Directorate of Anti-Corruption and Fraud Control",
            "budget_lines": [
                {
                    "key": "exact_10",
                    "entity": "Police A",
                    "label": "MH 2055",
                    "unit": "crore",
                    "parts": [{"page": 1, "pattern": "LINE_10", "values": {"be": 0, "re": 1}}]
                },
                {
                    "key": "exact_50_anti_corruption_fraud",
                    "entity": "Anti-Corruption Bureau Theft Cell",
                    "label": "MH 2055 Fraud Wing",
                    "unit": "crore",
                    "years": {"re": "FY2024-25", "be": "FY2024-25"},
                    "parts": [{"page": 1, "pattern": "LINE_50", "values": {"be": 0, "re": 1}}]
                },
                {
                    "key": "exact_25",
                    "entity": "Police C",
                    "label": "MH 2055",
                    "unit": "crore",
                    "parts": [{"page": 1, "pattern": "LINE_25", "values": {"be": 0, "re": 1}}]
                },
                {
                    "key": "tiny_b_overflow",
                    "entity": "Police D",
                    "label": "MH 2055",
                    "unit": "crore",
                    "parts": [{"page": 1, "pattern": "LINE_INF", "values": {"re": 1}}],
                    "references": {
                        "be": {"value": 1e-305},
                        "re": {"value": 1e305}
                    }
                }
            ],
            "comparisons": [
                {"a": "re", "b": "be", "label": "RE vs BE", "threshold_pct": 10.0}
            ]
        }))
        .expect("ctx");

        let out = crate::run_engine("P1", std::slice::from_ref(&rec), &ctx)
            .expect("run_engine P1 must pass neutrality lint and handle IEEE-754 bounds");
        assert_eq!(out.cleared_count, 1, "exact 4.00->4.40 (10%) must clear");
        assert_eq!(
            out.unevaluable_count, 1,
            "overflowing pct must be unevaluable"
        );
        assert_eq!(out.leads.len(), 2);
        let lead_50 = out
            .leads
            .iter()
            .find(|l| l.anomaly_metrics["be"] == json!(1.1))
            .expect("50% lead");
        assert_eq!(lead_50.severity, Severity::High);
        let lead_25 = out
            .leads
            .iter()
            .find(|l| l.anomaly_metrics["be"] == json!(1.12))
            .expect("25% lead");
        assert_eq!(lead_25.severity, Severity::Medium);

        // Verify exact 15% (3.00 -> 3.45) clears at threshold 15.0
        let ctx_15: Context = serde_json::from_value(json!({
            "budget_lines": [{
                "key": "exact_15",
                "entity": "Police B",
                "label": "MH 2055",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": "LINE_15", "values": {"be": 0, "re": 1}}]
            }],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 15.0}]
        }))
        .expect("ctx_15");
        let out_15 = crate::run_engine("P1", &[rec], &ctx_15).expect("run_engine P1 15%");
        assert_eq!(out_15.cleared_count, 1);
        assert!(out_15.leads.is_empty());
    }

    #[test]
    fn vb_hardening_p1_neutrality_provenance_null_fallback_static_refs_and_thresholds() {
        let pri_sha = "A".repeat(64);
        let sec_sha = "B".repeat(64);
        let ref_sha = "C".repeat(64);
        // Duplicate (secondary, page 1) chunks with "text" fallback + forbidden term in printed_line
        let records: Vec<Record> = serde_json::from_value(json!([
            {
                "document": "secondary",
                "page": 1,
                "raw_text": null,
                "text": "HEADER CHUNK",
                "source_url": null,
                "retrieval_url": "https://police.gov.in/secondary.pdf",
                "observed_sha256": null,
                "sha256": sec_sha
            },
            {
                "document": "secondary",
                "page": 1,
                "raw_text": "MH 2055 Fraud Siphoning Unit 100.00 130.00"
            }
        ]))
        .expect("records");

        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": null,
            "source_url": "https://police.gov.in/primary.pdf",
            "expected_sha256": pri_sha,
            "secondary_url": null,
            "secondary_dataset_url": "https://police.gov.in/secondary.pdf",
            "secondary_expected_sha256": null,
            "secondary_sha256": sec_sha,
            "suggested_authority": null,
            "official_publisher": "State Finance Dept",
            "max_leads": 0,
            "budget_lines": [
                {
                    "key": "sec_only_line",
                    "entity": "State Police",
                    "label": "MH 2055",
                    "unit": "crore",
                    "parts": [{
                        "document": "secondary",
                        "page": 1,
                        "pattern": r"MH 2055 .* Unit",
                        "values": {"line_key": 1, "re": 2}
                    }],
                    "references": {
                        // Must NOT overwrite PDF-parsed `re` (130.00) or inflate audited_inr
                        "re": {"value": 999999.0, "source_url": "https://police.gov.in/ref.pdf", "sha256": format!("  {ref_sha}  ")},
                        "extra_ref": {"value": 500000.0, "source_url": "https://police.gov.in/ref.pdf", "sha256": format!("  {ref_sha}  "), "printed_line": "Bribery line 500000"}
                    }
                },
                {
                    "key": "empty_values_line",
                    "entity": "State Police",
                    "label": "Empty",
                    "unit": "crore",
                    "parts": [{
                        "document": "secondary",
                        "page": 1,
                        "pattern": r"HEADER CHUNK",
                        "values": {}
                    }]
                }
            ],
            "comparisons": [{"a": "re", "b": "line_key", "label": "RE vs BE", "threshold_pct": 12.5}]
        }))
        .expect("ctx");

        let out = crate::run_engine("P1", &records, &ctx).expect(
            "P1 run_engine must pass neutrality lint on printed_line and preserve schema keys",
        );
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.unevaluable_count, 1,
            "empty values: {{}} must be unevaluable"
        );
        // audited_inr must only reflect PDF-parsed 130 Cr, NOT static ref 500,000 Cr or 999,999 Cr
        assert!((out.monetary_audited_inr - 130.0 * 1e7).abs() < 1.0);

        let lead = &out.leads[0];
        // Secondary-only reading must bind lead.source_url/artifact_sha256 to secondary, not primary
        assert_eq!(
            lead.source_url.as_deref(),
            Some("https://police.gov.in/secondary.pdf")
        );
        assert_eq!(
            lead.artifact_sha256.as_deref(),
            Some(sec_sha.to_ascii_lowercase().as_str())
        );
        // Fractional threshold 12.5 must not banker-round to 12%
        assert!(
            lead.rule_triggered.ends_with(">12.5%"),
            "got {}",
            lead.rule_triggered
        );
        assert!(lead.summary.contains(">12.5%"), "got {}", lead.summary);
        // Reserved schema key `line_key` must not be clobbered by figure named `line_key`
        assert_eq!(
            lead.anomaly_metrics.get("line_key"),
            Some(&json!("sec_only_line"))
        );
        assert_eq!(
            lead.anomaly_metrics.get("figure_line_key"),
            Some(&json!(100.0))
        );
        assert_eq!(lead.anomaly_metrics.get("re"), Some(&json!(130.0)));
        assert_eq!(lead.citations.len(), 1);
        // Verify reference normalization when the comparison actually uses it.
        let mut with_reference = ctx.clone();
        with_reference.insert("comparisons".into(), json!([{"a":"re","b":"extra_ref"}]));
        let compared = crate::run_engine("P1", &records, &with_reference).unwrap();
        let ref_cit = compared.leads[0]
            .citations
            .iter()
            .find(|c| c.role.as_deref() == Some("reference:extra_ref"))
            .expect("extra_ref citation");
        assert_eq!(
            ref_cit.source_sha256.as_deref(),
            Some(ref_sha.to_ascii_lowercase().as_str())
        );

        // Unbound SHA without source_url must be omitted
        let no_url_ctx: Context = serde_json::from_value(json!({
            "expected_sha256": pri_sha,
            "budget_lines": [{
                "key": "no_url",
                "entity": "State Police",
                "label": "MH 2055",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": r"MH 2055", "values": {"be": 1, "re": 2}}]
            }],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
        }))
        .expect("no_url_ctx");
        let pri_rec: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": "MH 2055 Police 100.00 130.00"
        }))
        .expect("pri_rec");
        let no_url_out = run_p1(&[pri_rec], &no_url_ctx).expect("run_p1 no_url");
        assert_eq!(no_url_out.leads.len(), 1);
        assert_eq!(no_url_out.leads[0].source_url, None);
        assert_eq!(no_url_out.leads[0].artifact_sha256, None);
        assert_eq!(no_url_out.leads[0].citations[0].source_url, None);
        assert_eq!(no_url_out.leads[0].citations[0].source_sha256, None);
    }

    #[test]
    fn vb2_h29_h30_m28_m29_l10_p1_fail_closed_and_provenance() {
        let pri_sha = "1".repeat(64);
        let sec_sha = "2".repeat(64);

        // VB2-AWD-H29 Case A: empty budget_lines -> unevaluable_count >= 1
        let rec: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": "2055 Police 100.00 250.00"
        }))
        .unwrap();
        let empty_lines_ctx: Context = serde_json::from_value(json!({
            "budget_lines": []
        }))
        .unwrap();
        let out_a = run_p1(std::slice::from_ref(&rec), &empty_lines_ctx).unwrap();
        assert!(out_a.leads.is_empty());
        assert_eq!(out_a.cleared_count, 0);
        assert_eq!(out_a.unevaluable_count, 1);
        assert_eq!(out_a.engine_meta["verdict"], json!("unevaluable"));

        // VB2-AWD-H29 Case B: non-object comparisons -> unevaluable_count >= 1
        let bad_comp_ctx: Context = serde_json::from_value(json!({
            "budget_lines": [{
                "key": "police",
                "page": 1,
                "pattern": "Police",
                "values": {"be": 1, "re": 2}
            }],
            "comparisons": ["invalid"]
        }))
        .unwrap();
        let out_b = run_p1(std::slice::from_ref(&rec), &bad_comp_ctx).unwrap();
        assert!(out_b.leads.is_empty());
        assert_eq!(out_b.cleared_count, 0);
        assert_eq!(out_b.unevaluable_count, 1);
        assert_eq!(out_b.engine_meta["verdict"], json!("unevaluable"));

        // VB2-AWD-H30: primary record carrying secondary_sha256 must NOT overwrite primary citation/lead SHA
        let pri_with_sec_rec: Record = serde_json::from_value(json!({
            "document": "primary",
            "page": 1,
            "raw_text": "2055 Police 100.00 180.00",
            "secondary_sha256": sec_sha
        }))
        .unwrap();
        let pri_ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://finance.state.gov.in/pri.pdf",
            "expected_sha256": pri_sha,
            "secondary_expected_sha256": sec_sha,
            "digest_verified": true,
            "secondary_digest_verified": true,
            "budget_lines": [{
                "key": "police",
                "page": 1,
                "pattern": "Police",
                "values": {"be": 1, "re": 2}
            }],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
        }))
        .unwrap();
        let out_h30 = run_p1(&[pri_with_sec_rec], &pri_ctx).unwrap();
        assert_eq!(out_h30.leads.len(), 1);
        assert_eq!(
            out_h30.leads[0].artifact_sha256.as_deref(),
            Some(pri_sha.as_str())
        );
        assert_eq!(
            out_h30.leads[0].citations[0].source_sha256.as_deref(),
            Some(pri_sha.as_str())
        );

        // VB2-AWD-M28: forbidden stem in figure names must be neutralized in readings[*].values so registry lint passes
        let m28_ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://finance.state.gov.in/pri.pdf",
            "expected_sha256": pri_sha,
            "budget_lines": [{
                "key": "anti_corruption_head",
                "page": 1,
                "pattern": "Police",
                "values": {"anti_corruption_be": 1, "anti_corruption_re": 2}
            }],
            "comparisons": [{"a": "anti_corruption_re", "b": "anti_corruption_be", "threshold_pct": 10.0}]
        }))
        .unwrap();
        let res_m28 = crate::registry::run_engine("P1", std::slice::from_ref(&rec), &m28_ctx)
            .expect("P1 must pass registry neutrality lint on anti_corruption figure names");
        assert_eq!(res_m28.leads.len(), 1);

        // VB2-AWD-M29: negative a_val (net of recoveries) must be unevaluable, not a >100% High lead
        let neg_rec: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": "2055 Police Net 100.00 -25.00"
        }))
        .unwrap();
        let neg_ctx: Context = serde_json::from_value(json!({
            "budget_lines": [{
                "key": "police_net",
                "page": 1,
                "pattern": "Police Net",
                "values": {"be": 1, "re": 2}
            }],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
        }))
        .unwrap();
        let out_m29 = run_p1(&[neg_rec], &neg_ctx).unwrap();
        assert!(out_m29.leads.is_empty());
        assert_eq!(out_m29.unevaluable_count, 1);

        // VB2-AWD-L10: direct pub fn run_p1 must enforce internal digest gate
        let bad_digest_ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://finance.state.gov.in/pri.pdf",
            "expected_sha256": pri_sha,
            "observed_sha256": sec_sha,
            "digest_verified": false,
            "budget_lines": [{
                "key": "police",
                "page": 1,
                "pattern": "Police",
                "values": {"be": 1, "re": 2}
            }]
        }))
        .unwrap();
        let out_l10 = run_p1(&[rec], &bad_digest_ctx).unwrap();
        assert!(out_l10.leads.is_empty());
        assert_eq!(out_l10.unevaluable_count, 1);
        assert_eq!(out_l10.engine_meta["verdict"], json!("unevaluable"));
    }

    #[test]
    fn eng25_monetary_audited_excludes_unevaluable_heads_and_sums_disjoint_heads() {
        // 1. Negative RE renders the single comparison unevaluable -> monetary_audited_inr MUST be 0.0
        let neg_rec: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": "2055 Police Net 100.00 -25.00"
        }))
        .unwrap();
        let neg_ctx: Context = serde_json::from_value(json!({
            "budget_lines": [{
                "key": "police_net",
                "page": 1,
                "pattern": "Police Net",
                "unit": "crore",
                "values": {"be": 1, "re": 2}
            }],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
        }))
        .unwrap();
        let neg_out = run_p1(&[neg_rec], &neg_ctx).unwrap();
        assert!(neg_out.leads.is_empty());
        assert_eq!(neg_out.cleared_count, 0);
        assert_eq!(neg_out.unevaluable_count, 1);
        assert_eq!(neg_out.monetary_audited_inr, 0.0);

        // 2. Same printed row (total + capital subset) MUST take max (no double counting)
        let subset_rec: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": "1.01 CRPF 900.00 100.00 1000.00 950.00 150.00 1100.00"
        }))
        .unwrap();
        let subset_ctx: Context = serde_json::from_value(json!({
            "budget_lines": [
                {
                    "key": "crpf-total",
                    "page": 1,
                    "pattern": r"1\.01 CRPF",
                    "unit": "crore",
                    "values": {"be": 3, "re": 6}
                },
                {
                    "key": "crpf-capital",
                    "page": 1,
                    "pattern": r"1\.01 CRPF",
                    "unit": "crore",
                    "values": {"be": 2, "re": 5}
                }
            ],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
        }))
        .unwrap();
        let subset_out = run_p1(&[subset_rec], &subset_ctx).unwrap();
        assert_eq!(subset_out.unevaluable_count, 0);
        assert!(
            (subset_out.monetary_audited_inr - 1100.0 * 1e7).abs() < 1.0,
            "subset row must take max (1100 Cr), not sum (1250 Cr): {}",
            subset_out.monetary_audited_inr
        );

        // 3. Disjoint multi-head task (Hyderabad-style separate pages & Mumbai-style separate sub-heads) MUST sum
        let disjoint_recs: Vec<Record> = serde_json::from_value(json!([
            {"page": 98, "raw_text": "Total 2055 800.00 1000.00"},
            {"page": 155, "raw_text": "Total 2055 200.00 260.00"},
            {"page": 157, "raw_text": "Total 4055 50.00 52.00"}
        ]))
        .unwrap();
        let disjoint_ctx: Context = serde_json::from_value(json!({
            "budget_lines": [
                {"key": "est-2055", "page": 98, "pattern": r"Total 2055\s+\d", "unit": "lakh", "values": {"be": 1, "re": 2}},
                {"key": "sch-2055", "page": 155, "pattern": r"Total 2055\s+\d", "unit": "lakh", "values": {"be": 1, "re": 2}},
                {"key": "cap-4055", "page": 157, "pattern": r"Total 4055\s+\d", "unit": "lakh", "values": {"be": 1, "re": 2}}
            ],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
        }))
        .unwrap();
        let disjoint_out = run_p1(&disjoint_recs, &disjoint_ctx).unwrap();
        assert_eq!(disjoint_out.unevaluable_count, 0);
        assert_eq!(disjoint_out.leads.len(), 2);
        assert_eq!(disjoint_out.cleared_count, 1);
        let expected_sum = (1000.0 + 260.0 + 52.0) * 1e5;
        assert!(
            (disjoint_out.monetary_audited_inr - expected_sum).abs() < 1.0,
            "disjoint heads must sum ({expected_sum}), got {}",
            disjoint_out.monetary_audited_inr
        );
    }
}
