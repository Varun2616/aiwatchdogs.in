//! Shared helpers for plain-language finding headlines and briefs.

use std::sync::OnceLock;

use chrono::{Datelike, NaiveDate};
use regex::Regex;
use serde_json::{Map, Value};

pub const HEADLINE_MAX: usize = 110;
pub const BRIEF_MAX: usize = 260;

pub const MONTHS: &[&str; 12] = &[
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn ws_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").expect("valid ws_re"))
}

fn title_prefixes_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\A(Public Examination Conduct Observation|Procurement Pattern Lead|Sovereign Scheme Commitment Divergence|Custody Release Compliance Observation|Public Record Anomaly Lead|Public Record Variance|Public Record Observation|Public Procurement Observation|Cleared audit)\s*(\([^)]*\))?\s*[:—-]\s*",
        )
        .expect("valid title_prefixes_re")
    })
}

fn sha256_clause_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\s*(?:\(\s*(?:(?:primary-source|source)\s+)?SHA-?256\s*[:=]?\s*[0-9a-f]{32,64}\s*\)|\(\s*[0-9a-f]{64}\s*\)|(?:primary-source\s+)?SHA-?256\s*[:=]?\s*[0-9a-f]{32,64})",
        )
        .expect("valid sha256_clause_re")
    })
}

fn task_id_paren_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\s*\(\s*tsk-[A-Za-z0-9_-]{6,}\s*\)").expect("valid task_id_paren_re")
    })
}

fn csv_row_paren_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\s*\(\s*(?:CSV\s+)?data\s+row\s+\d+(?:\s*,\s*0-indexed\s+\d+)?\s*\)")
            .expect("valid csv_row_paren_re")
    })
}

fn rust_some_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bSome\((\d+)\)").expect("valid rust_some_re"))
}

fn summary_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\A(Public Record Observation|Public Record Variance|Public Procurement Observation)\s*[:—-]\s*")
            .expect("valid summary_prefix_re")
    })
}

fn verified_sha256_lead_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\AVerified\s+(?:primary-source\s+|source\s+)?SHA-?256\s*(?:\(\s*[0-9a-f]{32,64}\s*\)|[:=]?\s*[0-9a-f]{32,64})\s*(?:and\s+|\.\s*)?",
        )
        .expect("valid verified_sha256_lead_re")
    })
}

fn raw_hex_digest_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b[0-9a-f]{64}\b").expect("valid raw_hex_digest_re"))
}

/// Remove raw cryptographic hashes, internal task IDs, CSV row indices, and Rust Debug tokens
/// from reader-facing headline/brief strings while preserving natural wording.
pub fn sanitize_reader_text(text: &str) -> String {
    let s = verified_sha256_lead_re().replace(text, "");
    let s = sha256_clause_re().replace_all(&s, "");
    let s = task_id_paren_re().replace_all(&s, "");
    let s = csv_row_paren_re().replace_all(&s, "");
    let s = rust_some_re().replace_all(&s, "$1");
    let s = s
        .replace(" .", ".")
        .replace(" ,", ",")
        .replace("( ", "(")
        .replace(" )", ")");
    clean_str(&s)
}

/// Return `true` when stored brief/detail text still carries raw machine artifacts
/// (SHA-256 hashes, Rust `Some(N)`, CSV row indices, `||` delimiters, robotic `(s)` plurals,
/// or engine prefixes) so callers can prefer freshly rendered plain copy.
pub fn has_raw_machine_artifacts(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    raw_hex_digest_re().is_match(trimmed)
        || trimmed.contains("Some(")
        || trimmed.contains("||")
        || trimmed.contains("(tsk-")
        || low.contains("0-indexed")
        || low.contains("csv data row")
        || low.contains("data row ")
        || low.contains("cleared_competitive")
        || low.contains("cleared_cancelled_or_retendered")
        || low.contains("cleared_exempt")
        || low.contains("cleared_de_minimis")
        || low.contains("window(s)")
        || low.contains("lead(s)")
        || low.contains("bid(s)")
        || low.contains("record(s)")
        || low.starts_with("p7 cleared (")
        || low.starts_with("or1 scanned ")
        || low.starts_with("cleared audit:")
        || low.starts_with("public record observation:")
        || low.starts_with("public record variance:")
}

/// Number of Unicode scalar values in `s`.
#[inline]
pub fn char_len(s: &str) -> usize {
    s.chars().count()
}

/// Take at most `max_chars` Unicode characters from `s` without panicking on UTF-8 boundaries.
#[inline]
pub fn take_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Capitalize only the first Unicode character of `s`, leaving the rest intact.
pub fn cap_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out = first.to_uppercase().to_string();
            out.push_str(chars.as_str());
            out
        }
    }
}

/// Title-case a single ASCII/Unicode word (`hello` -> `Hello`, `HELLO` -> `Hello`).
pub fn capitalize_word(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out = first.to_uppercase().to_string();
            out.push_str(&chars.as_str().to_lowercase());
            out
        }
    }
}

/// Title-case every word (whitespace-separated) in `s`.
pub fn title_case_words(s: &str) -> String {
    s.split_whitespace()
        .map(capitalize_word)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Round `x` to `digits` decimal places (using half-away-from-zero matching display expectations).
#[inline]
pub fn round_to(x: f64, digits: usize) -> f64 {
    let factor = 10f64.powi(digits as i32);
    let r = (x * factor).round() / factor;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

/// Collapse consecutive duplicate words (`"foo foo"` -> `"foo"`), optionally case-insensitively
/// and optionally handling comma-separated repeats (`"word, word"` -> `"word"`).
pub fn collapse_repeated_words(
    text: &str,
    min_len: usize,
    ignore_case: bool,
    allow_comma: bool,
) -> String {
    let tokens: Vec<&str> = text.split(' ').collect();
    if tokens.len() < 2 {
        return text.to_string();
    }
    let mut out: Vec<&str> = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let cur_clean = if allow_comma {
            tok.trim_end_matches(',')
        } else {
            tok
        };
        if let Some(&prev) = out.last() {
            let prev_clean = if allow_comma {
                prev.trim_end_matches(',')
            } else {
                prev
            };
            let is_word = !cur_clean.is_empty()
                && cur_clean.chars().count() >= min_len
                && cur_clean.chars().all(|c| c.is_alphanumeric() || c == '_');
            let same = if ignore_case {
                prev_clean.eq_ignore_ascii_case(cur_clean)
            } else {
                prev_clean == cur_clean
            };
            if is_word && same && (allow_comma || !prev.ends_with(',')) {
                if allow_comma && prev.ends_with(',') && !tok.ends_with(',') {
                    *out.last_mut().expect("non-empty") = cur_clean;
                }
                continue;
            }
        }
        out.push(tok);
    }
    out.join(" ")
}

/// Collapse repeated 2-word phrases (`"Central Jail Central Jail"` or `"Central Jail, Central Jail"`).
pub fn collapse_repeated_two_words(text: &str) -> String {
    let tokens: Vec<&str> = text.split(' ').collect();
    if tokens.len() < 4 {
        return text.to_string();
    }
    let mut out: Vec<&str> = Vec::with_capacity(tokens.len());
    let mut i = 0usize;
    while i < tokens.len() {
        out.push(tokens[i]);
        i += 1;
        while out.len() >= 2 && i + 1 < tokens.len() {
            let a1 = out[out.len() - 2];
            let a2_raw = out[out.len() - 1];
            let a2 = a2_raw.trim_end_matches(',');
            let b1 = tokens[i];
            let b2_raw = tokens[i + 1];
            let b2 = b2_raw.trim_end_matches(',');
            let all_words = [a1, a2, b1, b2]
                .iter()
                .all(|w| !w.is_empty() && w.chars().all(|c| c.is_alphanumeric() || c == '_'));
            if all_words && a1.eq_ignore_ascii_case(b1) && a2.eq_ignore_ascii_case(b2) {
                if a2_raw.ends_with(',') && !b2_raw.ends_with(',') {
                    *out.last_mut().expect("non-empty") = a2;
                }
                i += 2;
            } else {
                break;
            }
        }
    }
    out.join(" ")
}

/// Collapse whitespace and drop stray separators left by machine-built titles.
pub fn clean_str(s: &str) -> String {
    let collapsed = ws_re().replace_all(s, " ");
    let replaced = collapsed.trim().replace("||", ", ");
    replaced
        .trim_matches([' ', ',', ';', ':', '-', '—'])
        .to_string()
}

/// Clean an optional JSON scalar value into a trimmed string.
pub fn clean_val(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => clean_str(s),
        Some(Value::Number(n)) => clean_str(&n.to_string()),
        Some(Value::Bool(b)) => clean_str(if *b { "True" } else { "False" }),
        Some(other) => clean_str(&other.to_string()),
    }
}

fn redaction_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[REDACTED_[A-Z_]+\]").expect("valid redaction_token_re"))
}

/// Cut at a word boundary and end with an ellipsis when `text` exceeds `limit` Unicode chars,
/// never bisecting `[REDACTED_*]` tokens.
pub fn clip(text: &str, limit: usize) -> String {
    if limit == 0 {
        return String::new();
    }
    let cleaned = clean_str(text);
    if char_len(&cleaned) <= limit {
        return cleaned;
    }
    if limit == 1 {
        let candidate = take_chars(&cleaned, 1);
        if redaction_token_re()
            .find_iter(&cleaned)
            .any(|m| m.start() < candidate.len() && m.end() > candidate.len())
        {
            return String::new();
        }
        return candidate.to_string();
    }
    let mut cut = take_chars(&cleaned, limit - 1);
    // Avoid bisecting a `[REDACTED_*]` token: if the cut lands strictly inside a redaction token,
    // back up to right before the token starts.
    for m in redaction_token_re().find_iter(&cleaned) {
        if m.start() < cut.len() && cut.len() < m.end() {
            cut = &cleaned[..m.start()];
            break;
        }
    }
    if let Some(space_byte) = cut.rfind(' ') {
        let space_chars = char_len(&cut[..space_byte]);
        if (space_chars as f64) >= (limit as f64) * 0.6 {
            cut = &cut[..space_byte];
        }
    }
    let trimmed = cut.trim_end_matches([' ', ',', ';', ':', '-', '—', '(']);
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}…")
    }
}

/// Return the `anomaly_metrics` object from a finding JSON value, if present.
pub fn metrics(finding: &Value) -> Option<&Map<String, Value>> {
    finding.as_object()?.get("anomaly_metrics")?.as_object()
}

/// Return a finite `f64`, or `None` for missing, boolean, non-numeric, or non-finite values.
pub fn num(value: Option<&Value>) -> Option<f64> {
    let v = value?;
    match v {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

/// Format a number with Indian digit grouping (`223142` -> `"2,23,142"`) and no trailing zeros.
pub fn fmt_num_f64(n: f64, digits: usize) -> String {
    if !n.is_finite() {
        return String::new();
    }
    let rounded = round_to(n, digits);
    if !rounded.is_finite() {
        return String::new();
    }
    let sign = if rounded < 0.0 { "-" } else { "" };
    let formatted = format!("{:.*}", digits, rounded.abs());
    let (whole_raw, frac_raw) = match formatted.split_once('.') {
        Some((w, f)) => (w, f.trim_end_matches('0')),
        None => (formatted.as_str(), ""),
    };
    let whole = indian_group(whole_raw);
    if frac_raw.is_empty() {
        format!("{sign}{whole}")
    } else {
        format!("{sign}{whole}.{frac_raw}")
    }
}

/// Apply Indian digit grouping (`223142` -> `2,23,142`) to an ASCII digit string
/// (preserving any leading `-` sign and safely returning non-ASCII / non-digit inputs unchanged).
pub fn indian_group(whole: &str) -> String {
    let (sign, digits) = match whole.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", whole),
    };
    if !digits.is_ascii() || !digits.bytes().all(|b| b.is_ascii_digit()) || digits.len() <= 3 {
        return whole.to_string();
    }
    let split = digits.len() - 3;
    let mut head = &digits[..split];
    let tail = &digits[split..];
    let mut groups: Vec<&str> = Vec::new();
    while head.len() > 2 {
        let cut = head.len() - 2;
        groups.push(&head[cut..]);
        head = &head[..cut];
    }
    if !head.is_empty() {
        groups.push(head);
    }
    groups.reverse();
    groups.push(tail);
    format!("{sign}{}", groups.join(","))
}

/// Format a JSON value with Indian digit grouping.
pub fn fmt_num(value: Option<&Value>, digits: usize) -> String {
    match num(value) {
        Some(n) => fmt_num_f64(n, digits),
        None => String::new(),
    }
}

/// Format rupees in reader-friendly Indian units: `₹2.61 crore`, `₹4.5 lakh`, `₹12,500`.
pub fn fmt_inr_f64(n: f64) -> String {
    if !n.is_finite() || n < 0.5 {
        return String::new();
    }
    if n >= 1e7 {
        let crore = n / 1e7;
        let num_s = fmt_num_f64(crore, if crore < 100.0 { 2 } else { 0 });
        if num_s.is_empty() {
            return String::new();
        }
        return format!("₹{num_s} crore");
    }
    if n >= 1e5 || n.round() >= 100_000.0 {
        if round_to(n / 1e5, 1) >= 100.0 {
            return "₹1 crore".to_string();
        }
        let num_s = fmt_num_f64(n / 1e5, 1);
        if num_s.is_empty() {
            return String::new();
        }
        return format!("₹{num_s} lakh");
    }
    let num_s = fmt_num_f64(n, 0);
    if num_s.is_empty() {
        return String::new();
    }
    format!("₹{num_s}")
}

pub fn fmt_inr(value: Option<&Value>) -> String {
    match num(value) {
        Some(n) => fmt_inr_f64(n),
        None => String::new(),
    }
}

/// Format a figure already expressed in crore: `₹15.7 crore`, `₹1,114 crore`.
pub fn fmt_crore_f64(n: f64) -> String {
    if !n.is_finite() {
        return String::new();
    }
    let abs = n.abs();
    let digits = if abs < 100.0 { 2 } else { 0 };
    let rounded = round_to(abs, digits);
    if !rounded.is_finite() {
        return String::new();
    }
    let sign = if n < 0.0 && rounded > 0.0 { "-" } else { "" };
    let num_s = fmt_num_f64(rounded, digits);
    if num_s.is_empty() {
        return String::new();
    }
    format!("{sign}₹{num_s} crore")
}

pub fn fmt_crore(value: Option<&Value>) -> String {
    match num(value) {
        Some(n) => fmt_crore_f64(n),
        None => String::new(),
    }
}

pub fn fmt_pct_f64(n: f64) -> String {
    if !n.is_finite() {
        return String::new();
    }
    let abs = n.abs();
    let num_s = fmt_num_f64(abs, if abs < 100.0 { 1 } else { 0 });
    if num_s.is_empty() {
        return String::new();
    }
    format!("{num_s}%")
}

pub fn fmt_pct(value: Option<&Value>) -> String {
    match num(value) {
        Some(n) => fmt_pct_f64(n),
        None => String::new(),
    }
}

/// Parse a date in `%Y-%m-%d`, `%d.%m.%Y`, `%d-%m-%Y`, or `%d/%m/%Y` format.
pub fn parse_date_str(raw: &str) -> Option<NaiveDate> {
    let text = clean_str(raw);
    if text.is_empty() {
        return None;
    }
    let head = take_chars(&text, 10);
    for fmt in ["%Y-%m-%d", "%d.%m.%Y", "%d-%m-%Y", "%d/%m/%Y"] {
        if let Ok(d) = NaiveDate::parse_from_str(head, fmt) {
            return Some(d);
        }
    }
    None
}

pub fn parse_date(value: Option<&Value>) -> Option<NaiveDate> {
    let s = value?.as_str()?;
    parse_date_str(s)
}

/// Format a `NaiveDate` as `"16 Jul 2024"`.
pub fn fmt_naive_date(d: NaiveDate) -> String {
    let month_idx = (d.month() as usize).saturating_sub(1).min(11);
    format!("{} {} {}", d.day(), MONTHS[month_idx], d.year())
}

pub fn fmt_date_str(raw: &str) -> String {
    parse_date_str(raw).map(fmt_naive_date).unwrap_or_default()
}

pub fn fmt_date(value: Option<&Value>) -> String {
    parse_date(value).map(fmt_naive_date).unwrap_or_default()
}

/// Format day counts: `"1 day"`, `"120 days"`, `"1,095 days"`.
pub fn fmt_days_f64(n: f64) -> String {
    if !n.is_finite() || n < 0.0 {
        return String::new();
    }
    let rounded = n.round();
    if !rounded.is_finite() || rounded > 1_000_000.0 {
        return String::new();
    }
    let days = rounded as i64;
    if days == 1 {
        "1 day".to_string()
    } else {
        format!("{} days", fmt_num_f64(days as f64, 0))
    }
}

pub fn fmt_days(value: Option<&Value>) -> String {
    match num(value) {
        Some(n) => fmt_days_f64(n),
        None => String::new(),
    }
}

/// Jurisdiction as a reader says it: `"State:Assam"` -> `"Assam"`, Union -> `"Union government"`.
pub fn place(finding: &Value) -> String {
    let Some(obj) = finding.as_object() else {
        return String::new();
    };
    let m_place = metrics(finding).and_then(|m| {
        ["state_or_ut", "state_ut"]
            .into_iter()
            .filter_map(|k| m.get(k))
            .map(|v| clean_val(Some(v)))
            .find(|s| !s.is_empty())
    });
    let mut raw = m_place.unwrap_or_else(|| clean_val(obj.get("jurisdiction")));
    if let Some((_, rest)) = raw.split_once(':') {
        raw = clean_str(rest);
    }
    let low = raw.to_ascii_lowercase();
    if low.starts_with("union")
        || low.starts_with("central")
        || low.starts_with("india")
        || low.starts_with("national")
    {
        return "Union government".to_string();
    }
    raw
}

/// `"FY2024-25"` -> `"2024-25"`.
pub fn fiscal_year(finding: &Value) -> String {
    let raw = clean_val(finding.get("fiscal_year"));
    if raw
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("fy"))
    {
        raw[2..].to_string()
    } else {
        raw
    }
}

const SENTENCE_ABBREVS: &[&str] = &[
    "govt", "dept", "no", "nos", "sr", "sl", "dr", "mr", "mrs", "ms", "smt", "shri", "st", "sec",
    "art", "para", "rs", "cr", "vs", "v", "fig", "vol", "ltd", "pvt", "dist", "addl", "asst", "dy",
    "spl", "hon", "gen", "min", "prof", "pt", "pp", "p",
];

fn ends_with_sentence_abbrev(prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    let mut start = bytes.len();
    while start > 0 && bytes[start - 1].is_ascii_alphabetic() {
        start -= 1;
    }
    if start == bytes.len() {
        return false;
    }
    if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
        return false;
    }
    let word = &prefix[start..];
    SENTENCE_ABBREVS
        .iter()
        .any(|abbr| word.eq_ignore_ascii_case(abbr))
}

/// Extract the first sentence from `text` (splitting at `. ` after `[a-z0-9)]` before `[A-Z]`,
/// skipping common official/title abbreviations such as `Govt.`, `Dept.`, `No.`, `Dr.`, `Rs.`).
pub fn first_sentence(text: &str) -> String {
    let cleaned = clean_str(text);
    let bytes = cleaned.as_bytes();
    for i in 1..bytes.len().saturating_sub(2) {
        if bytes[i] == b'.' && bytes[i + 1] == b' ' {
            let prev = bytes[i - 1];
            let next = bytes[i + 2];
            if (prev.is_ascii_lowercase() || prev.is_ascii_digit() || prev == b')')
                && next.is_ascii_uppercase()
            {
                if ends_with_sentence_abbrev(&cleaned[..i]) {
                    continue;
                }
                return cleaned[..=i].to_string();
            }
        }
    }
    cleaned
}

/// Fallback for check types without a dedicated writer: trim boilerplate from stored text.
pub fn generic(finding: &Value) -> (String, String) {
    let Some(obj) = finding.as_object() else {
        return ("Public record observation".to_string(), String::new());
    };
    let raw_title = clean_val(obj.get("title"));
    let stripped = title_prefixes_re().replace(&raw_title, "").into_owned();
    let title_base = if stripped.is_empty() {
        raw_title
    } else {
        stripped
    };
    let title = sanitize_reader_text(&title_base);
    let raw_summary = clean_val(obj.get("summary"));
    let stripped_summary = summary_prefix_re().replace(&raw_summary, "").into_owned();
    let summary_base = if stripped_summary.is_empty() {
        raw_summary
    } else {
        stripped_summary
    };
    let summary = first_sentence(&sanitize_reader_text(&summary_base));
    let headline = if title.is_empty() {
        "Public record observation".to_string()
    } else {
        title
    };
    (headline, summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fiscal_year_handles_devanagari_and_multibyte_utf8_without_panic() {
        assert_eq!(fiscal_year(&json!({"fiscal_year": "FY2024-25"})), "2024-25");
        assert_eq!(fiscal_year(&json!({"fiscal_year": "fy2024-25"})), "2024-25");
        assert_eq!(
            fiscal_year(&json!({"fiscal_year": "वर्ष 2024-25"})),
            "वर्ष 2024-25"
        );
        assert_eq!(fiscal_year(&json!({"fiscal_year": "२०२४-२५"})), "२०२४-२५");
        assert_eq!(fiscal_year(&json!({"fiscal_year": "अ"})), "अ");
    }

    #[test]
    fn audit22_23_place_state_ut_and_numeric_edge_cases() {
        // #22: place() falls back to anomaly_metrics.state_ut when state_or_ut and jurisdiction are absent
        assert_eq!(
            place(&json!({"anomaly_metrics": {"state_ut": "Tamil Nadu"}})),
            "Tamil Nadu"
        );
        assert_eq!(
            place(&json!({"anomaly_metrics": {"state_or_ut": "", "state_ut": "State:Bihar"}})),
            "Bihar"
        );

        // #23: overflow in round_to never emits "inf", and tiny negative crore never emits "-₹0 crore"
        assert_eq!(fmt_num_f64(1e307, 2), "");
        assert_eq!(fmt_crore_f64(-0.004), "₹0 crore");
        assert_eq!(fmt_crore_f64(-0.001), "₹0 crore");
        assert_eq!(fmt_crore_f64(-0.0), "₹0 crore");
        assert_eq!(fmt_crore_f64(-15.7), "-₹15.7 crore");
        assert_eq!(fmt_days_f64(1e30), "");
    }

    #[test]
    fn sanitize_and_generic_strip_hashes_task_ids_and_boilerplate() {
        let f = json!({
            "title": "Public Record Variance: Rural Water Supply expenditure statement differs from annexure total (tsk-sw-r1-a9e984b0a462)",
            "summary": "Public Record Observation: The summary table reports INR 42.8 crore released across 14 blocks, whereas the district annexure sums to INR 38.1 crore (SHA-256 9b120e4471a0e32477bf19002fa33128e07c92a4ab35f2c27a1d512f84a62c11)."
        });
        let (hl, br) = generic(&f);
        assert_eq!(
            hl,
            "Rural Water Supply expenditure statement differs from annexure total"
        );
        assert!(!br.contains("Public Record Observation:"));
        assert!(!br.contains("9b120e4471a0e324"));
        assert!(br.starts_with("The summary table reports INR 42.8 crore"));

        assert!(has_raw_machine_artifacts(
            "P7 cleared (p7-rw-2022-15127, cleared_competitive): 2022_FCS_27644_37 drew Some(5) effective bid(s)."
        ));
        assert!(has_raw_machine_artifacts(
            "Verified SHA-256 d4a0846bbe9179f7e1c9df7e7cf275785c9a99ef1b1e573fa3104a4c9a170383."
        ));
        assert!(!has_raw_machine_artifacts(
            "Demand 10 spent 49% of its annual budget in Q4."
        ));
    }
}
