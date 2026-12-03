//! P9: Auditing Government Exams — deterministic audit engine for Indian public examination conduct.
//!
//! Reads checksummed official Union and State/UT public examination documents (single-document or
//! paired schedule + outcome/disruption notices covering the 3-year audit window from 2023-11-28
//! to 2026-11-28), verifies SHA-256 digests, enforces strict word-boundary normalized verbatim
//! documentary token checks inside >= 40 characters of extracted text (failing closed as
//! `unevaluable` on any missing/unverified bytes, selector miss, digest mismatch, or missing
//! token), and cross-checks declared disruption labels against verified outcome evidence text:
//! - Reclassifies `delayed`/`postponed`/`rescheduled` with `students_took_exam_before_cancellation=false`
//!   to `cancelled_before_conduct` + `P9-LABEL-EVIDENCE-CONFLICT` when verified evidence explicitly
//!   states withdrawal/cancellation without postponement/rescheduling language.
//! - Fails closed as `unevaluable` (`disruption_label_evidence_conflict`) when `flawless_conduct`
//!   conflicts with explicit disruption/cancellation evidence.
//! - Strips negated disruption phrases (`not/no/without/never cancelled/...`) before conflict checks.

use std::sync::LazyLock;

use aiwatchdogs_core::models::{AuditLead, Citation, Severity};
use aiwatchdogs_core::safety::{scrub_pii, validate_safe_http_url_opts};
use chrono::{Datelike, NaiveDate};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::{Context, EngineError, EngineOutput, Record};

pub const AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG: &str = "auditing-government-exams";
pub const AUDITING_GOVERNMENT_EXAMS_METHODOLOGY: &str = "P9";

pub const MIN_READABLE_DOC_CHARS: usize = 40;
pub const MIN_EVIDENCE_TOKENS: usize = 2;
pub const MAX_EVIDENCE_TOKENS: usize = 10;
pub const MAX_DELAY_DAYS: i64 = 1500;
pub const MAX_CANDIDATES_COUNT: i64 = 100_000_000;
pub const CRITICAL_CANDIDATE_COHORT: i64 = 500_000;
pub const HIGH_CANDIDATE_COHORT: i64 = 50_000;
pub const LARGE_CANDIDATE_RULE_COHORT: i64 = 100_000;
pub const PROLONGED_DELAY_DAYS: i64 = 90;
pub const HIGH_DELAY_DAYS: i64 = 60;

const VALID_JURISDICTION_LEVELS: &[&str] = &["union", "state", "ut"];

const VALID_DISRUPTION_TYPES: &[&str] = &[
    "cancelled_after_conduct",
    "postponed",
    "rescheduled",
    "delayed",
    "cancelled_before_conduct",
    "partial_reexam_or_glitch",
    "flawless_conduct",
];

const DISRUPTION_NO_SAT_BEFORE_CANCEL: &[&str] = &[
    "flawless_conduct",
    "cancelled_before_conduct",
    "postponed",
    "rescheduled",
    "delayed",
];

const VALID_AUTHORITY_TYPES: &[&str] = &[
    "central_testing_agency",
    "union_psc_or_recruitment",
    "railway_banking_psu",
    "defence_medical_technical",
    "state_psc",
    "state_police_or_subordinate",
    "state_teacher_or_entrance",
    "ut_recruitment_or_board",
];

const VALID_EXAM_CATEGORIES: &[&str] = &[
    "civil_services_and_psc",
    "police_and_defence",
    "teaching_and_faculty",
    "medical_and_health",
    "engineering_and_higher_ed",
    "banking_railways_ssc",
    "clerical_and_subordinate",
    "board_and_other_public",
];

const VALID_REASON_CATEGORIES: &[&str] = &[
    "paper_integrity_compromise",
    "administrative_or_logistical",
    "technical_or_cbt_glitch",
    "election_or_calendar_clash",
    "weather_or_disaster",
    "judicial_or_policy_review",
    "none_flawless",
];

const VALID_SECONDARY_ROLES: &[&str] = &[
    "",
    "outcome_document",
    "schedule_document",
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
    "Preventive cancellation, postponement, or re-examination may reflect lawful integrity safeguards under the Public Examinations (Prevention of Unfair Means) Act, 2024 or applicable State examination rules to protect candidate fairness upon receipt of unverified security alerts or preliminary inquiries.",
    "Schedule revisions, deferrals, or delays may arise from lawful administrative contingencies including General or State Assembly Election Model Code of Conduct overlaps, severe weather or disaster advisories, law-and-order deployment constraints, or calendar clashes with other national and state examinations.",
    "Technical disruptions, shift-level re-tests, or evaluation delays may result from third-party computer-based testing (CBT) server or biometric verification faults, or pending High Court, Supreme Court, or tribunal interim orders requiring policy, roster, or eligibility review.",
];

static ISO_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").expect("valid static regex"));
static CTRL_CHARS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f]+").expect("valid static regex"));
static MULTI_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("valid static regex"));
static NON_ALNUM_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9\s]+").expect("valid static regex"));
static DASH_VARIANTS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{2010}-\u{2015}\u{2212}]").expect("valid static regex"));
static QUOTE_SINGLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{2018}\u{2019}\u{201a}\u{201b}]").expect("valid static regex"));
static QUOTE_DOUBLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{201c}\u{201d}\u{201e}\u{201f}]").expect("valid static regex"));

static ACB_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\banti[\s-]+corruption\b").expect("valid static regex"));
static NEUTRAL_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:scam(?:s|med|mer|mers)?|corrupt(?:ed|ing|ly|ion)?|brib(?:e|es|ed|ing|ery)|fraud(?:s|ulent|ulently|ster|sters)?|kickback(?:s)?|guilty|stolen|rigged|crook(?:s|ed)?|loot(?:s|ed|ing|er|ers)?|embezzl(?:e|es|ed|ing|ement))",
    )
    .expect("valid static regex")
});

static NEGATED_DISRUPTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:not|no|without|never)\s+(?:been\s+)?(?:cancelled|canceled|withdrawn|postponed|deferred|rescheduled|delayed|disrupted)\b",
    )
    .expect("valid static regex")
});

static EXPLICIT_CANCEL_OR_WITHDRAW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:stands?\s+(?:withdrawn|cancelled|canceled)|hereby\s+(?:withdrawn|cancelled|canceled)|(?:is|was|been|be)\s+(?:withdrawn|cancelled|canceled)(?:\s+(?:with\s+immediate\s+effect|ab\s+initio|forthwith|prior|before|and\s+conducted\s+afresh))?|(?:recruitment|advertisement|notification|examination|exam|vacancy|vacancies|selection\s+process)\s+(?:is\s+|was\s+|has\s+been\s+|stands?\s+|hereby\s+)?(?:withdrawn|cancelled|canceled)|withdrawn\s+(?:with\s+immediate\s+effect|ab\s+initio|forthwith|prior|before)|(?:cancelled|canceled)\s+(?:before\s+conduct|prior\s+to\s+conduct|ab\s+initio))\b",
    )
    .expect("valid static regex")
});

static EXPLICIT_POSTPONE_DELAY_RESCHEDULE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:postponed|postponement|deferred|deferment|rescheduled|re-scheduled|rescheduling|revised\s+(?:date|schedule)|new\s+(?:exam|examination)?\s*date|delayed|delay\s+in\s+(?:conduct|result|examination))\b",
    )
    .expect("valid static regex")
});

static EXPLICIT_ANY_DISRUPTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:stands?\s+(?:withdrawn|cancelled|canceled)|hereby\s+(?:withdrawn|cancelled|canceled)|examination\s+(?:is|was|be|stands?)\s+(?:cancelled|canceled|withdrawn|postponed|deferred|rescheduled)|exam\s+(?:is|was|be|stands?)\s+(?:cancelled|canceled|withdrawn|postponed|deferred|rescheduled)|re-examination|re-exam|postponed|rescheduled|cancelled\s+and\s+conducted\s+afresh)\b",
    )
    .expect("valid static regex")
});

#[derive(Debug, Clone)]
struct TextSegment {
    doc_role: &'static str,
    locator: String,
    page: Option<u32>,
    raw_text: String,
    norm_text: String,
}

#[derive(Debug, Clone)]
struct TokenVerification {
    total_chars: usize,
    all_matched: bool,
    matched_tokens: Vec<String>,
    missing_tokens: Vec<String>,
    best_doc_role: &'static str,
    best_locator: String,
    best_page: Option<u32>,
    excerpt: String,
}

fn audit_window_start() -> Option<NaiveDate> {
    NaiveDate::from_ymd_opt(2023, 11, 28)
}

fn audit_window_end() -> Option<NaiveDate> {
    NaiveDate::from_ymd_opt(2026, 11, 28)
}

fn event_window_start() -> Option<NaiveDate> {
    NaiveDate::from_ymd_opt(2023, 11, 1)
}

fn event_window_end() -> Option<NaiveDate> {
    NaiveDate::from_ymd_opt(2027, 6, 30)
}

fn disruption_type_rule(disruption_type: &str) -> &'static str {
    match disruption_type {
        "cancelled_after_conduct" => "P9-CANCELLED-AFTER-CONDUCT",
        "postponed" => "P9-POSTPONED",
        "rescheduled" => "P9-RESCHEDULED",
        "delayed" => "P9-DELAYED",
        "cancelled_before_conduct" => "P9-CANCELLED-BEFORE-CONDUCT",
        "partial_reexam_or_glitch" => "P9-PARTIAL-REEXAM-OR-GLITCH",
        _ => "",
    }
}

fn disruption_type_label(disruption_type: &str) -> &'static str {
    match disruption_type {
        "cancelled_after_conduct" => "Took Exam, Then Cancelled",
        "postponed" => "Postponed",
        "rescheduled" => "Rescheduled",
        "delayed" => "Delayed",
        "cancelled_before_conduct" => "Cancelled Before Conduct",
        "partial_reexam_or_glitch" => "Technical Glitch / Partial Re-Exam",
        "flawless_conduct" => "Conducted Flawlessly (Cleared)",
        _ => "Examination Conduct Disruption",
    }
}

fn reason_category_label(reason: &str) -> &str {
    match reason {
        "paper_integrity_compromise" => "Paper Integrity / Question Security Safeguard",
        "administrative_or_logistical" => "Administrative or Logistical Reasons",
        "technical_or_cbt_glitch" => "Technical or CBT Server Glitch",
        "election_or_calendar_clash" => "Election Schedule or Calendar Clash",
        "weather_or_disaster" => "Severe Weather or Natural Disaster",
        "judicial_or_policy_review" => "Judicial Order or Policy Review",
        "none_flawless" => "None (Conducted as Scheduled)",
        other => other,
    }
}

fn nfkc_compat_fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => {
                out.push(' ');
            }
            '\u{FB00}' => out.push_str("ff"),
            '\u{FB01}' => out.push_str("fi"),
            '\u{FB02}' => out.push_str("fl"),
            '\u{FB03}' => out.push_str("ffi"),
            '\u{FB04}' => out.push_str("ffl"),
            '\u{FB05}' | '\u{FB06}' => out.push_str("st"),
            '\u{FF01}'..='\u{FF5E}' => {
                if let Some(ascii) = char::from_u32(ch as u32 - 0xFEE0) {
                    out.push(ascii);
                } else {
                    out.push(ch);
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

fn neutral_text(text: &str) -> String {
    let cleaned = ACB_RE.replace_all(text, "Vigilance");
    let src = cleaned.as_ref();
    let mut out = String::with_capacity(src.len());
    let mut last_end = 0usize;
    for m in NEUTRAL_WORD_RE.find_iter(src) {
        let start = m.start();
        let end = m.end();
        let prev_is_alpha = src[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphabetic());
        let next_is_alpha = src[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic());
        if !prev_is_alpha && !next_is_alpha {
            out.push_str(&src[last_end..start]);
            out.push_str("compliance-review");
            last_end = end;
        }
    }
    out.push_str(&src[last_end..]);
    out
}

fn truncate_chars_with_ellipsis(text: &str, max_len: usize) -> String {
    if text.chars().count() <= max_len {
        return text.to_string();
    }
    let keep = max_len.saturating_sub(1).max(1);
    let prefix: String = text.chars().take(keep).collect();
    format!("{}…", prefix.trim_end())
}

fn truncate_chars(text: &str, max_len: usize) -> String {
    text.chars().take(max_len).collect()
}

fn clean_exam_text(val: Option<&Value>, max_len: Option<usize>) -> String {
    let raw = match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Some(other) => other.to_string(),
    };
    clean_exam_str(&raw, max_len)
}

fn clean_exam_str(raw: &str, max_len: Option<usize>) -> String {
    let c1 = CTRL_CHARS_RE.replace_all(raw, " ");
    let c2 = MULTI_SPACE_RE.replace_all(&c1, " ");
    let trimmed = c2.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let scrubbed = scrub_pii(trimmed);
    let neut = neutral_text(&scrubbed);
    let collapsed = MULTI_SPACE_RE.replace_all(&neut, " ");
    let final_s = collapsed.trim();
    match max_len {
        Some(limit) => truncate_chars_with_ellipsis(final_s, limit),
        None => final_s.to_string(),
    }
}

fn canonical_key(name: &str, max_len: usize) -> String {
    let replaced = name.replace('&', " and ");
    let lower = MULTI_SPACE_RE
        .replace_all(&replaced, " ")
        .trim()
        .to_lowercase();
    let alnum = NON_ALNUM_SPACE_RE.replace_all(&lower, " ");
    let collapsed = MULTI_SPACE_RE.replace_all(&alnum, " ");
    let slug = collapsed.trim().replace(' ', "-");
    let clipped: String = slug.chars().take(max_len).collect();
    clipped.trim_matches('-').to_string()
}

fn parse_iso_date(val: Option<&Value>) -> Option<NaiveDate> {
    let raw = match val {
        Some(Value::String(s)) => s.trim(),
        _ => return None,
    };
    if !ISO_DATE_RE.is_match(raw) {
        return None;
    }
    NaiveDate::parse_from_str(raw, "%Y-%m-%d").ok()
}

fn norm_search(text: &str) -> String {
    let nfkc = nfkc_compat_fold(text);
    let d = DASH_VARIANTS_RE.replace_all(&nfkc, "-");
    let qs = QUOTE_SINGLE_RE.replace_all(&d, "'");
    let qd = QUOTE_DOUBLE_RE.replace_all(&qs, "\"");
    let ctrl = CTRL_CHARS_RE.replace_all(&qd, " ");
    let collapsed = MULTI_SPACE_RE.replace_all(&ctrl, " ");
    collapsed.trim().to_lowercase()
}

/// Find the byte span of `norm_tok` inside `norm_text`, enforcing alphanumeric word boundaries
/// on leading/trailing alphanumeric edges (matching Python `(?<![^\W_])` / `(?![^\W_])`).
fn match_token_in_norm(norm_tok: &str, norm_text: &str) -> Option<(usize, usize)> {
    if norm_tok.is_empty() || norm_text.is_empty() {
        return None;
    }
    let need_prefix = norm_tok.chars().next().is_some_and(|c| c.is_alphanumeric());
    let need_suffix = norm_tok
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric());

    let mut offset = 0usize;
    while offset <= norm_text.len() {
        let haystack = &norm_text[offset..];
        let rel = haystack.find(norm_tok)?;
        let start = offset + rel;
        let end = start + norm_tok.len();

        let prefix_ok = !need_prefix
            || norm_text[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
        let suffix_ok = !need_suffix
            || norm_text[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric());
        if prefix_ok && suffix_ok {
            return Some((start, end));
        }

        // Advance past the first character of this match to search further.
        let step = norm_text[start..]
            .chars()
            .next()
            .map(|c| c.len_utf8())
            .unwrap_or(1);
        offset = start + step;
    }
    None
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
    format!("FY{}-{:02}", fy_start, (fy_start + 1).rem_euclid(100))
}

fn parse_optional_nonneg_int(val: Option<&Value>, max_val: i64) -> Option<i64> {
    let v = val?;
    match v {
        Value::Null | Value::Bool(_) => None,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                return (0..=max_val).contains(&i).then_some(i);
            }
            if let Some(u) = n.as_u64() {
                return (u <= max_val as u64).then_some(u as i64);
            }
            if let Some(f) = n.as_f64() {
                if !f.is_finite() || f.fract() != 0.0 || f < 0.0 || f > max_val as f64 {
                    return None;
                }
                return Some(f as i64);
            }
            None
        }
        Value::String(s) => {
            let cleaned = s.trim().replace(',', "");
            if cleaned.is_empty() {
                return None;
            }
            let parsed = cleaned.parse::<i64>().ok()?;
            (0..=max_val).contains(&parsed).then_some(parsed)
        }
        _ => None,
    }
}

fn value_as_nonempty_str(val: Option<&Value>) -> Option<String> {
    match val {
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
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
                Value::Object(map) => {
                    cur = map.get(part)?;
                }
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
    rec.keys().all(|k| PAGE_RECORD_META_KEYS.contains(&k.as_str()))
}

fn flatten_value_text(val: &Value, depth: usize) -> String {
    if depth > 12 {
        return String::new();
    }
    match val {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr.iter().take(500) {
                let s = flatten_value_text(item, depth + 1);
                if !s.is_empty() {
                    parts.push(s);
                }
            }
            parts.join(" ")
        }
        Value::Object(map) => flatten_record_text(map, depth),
    }
}

fn flatten_record_text(rec: &Record, depth: usize) -> String {
    if depth > 12 {
        return String::new();
    }
    if depth == 0 && is_page_text_record(rec) {
        if let Some(Value::String(s)) = rec.get("raw_text") {
            if !s.trim().is_empty() {
                return s.clone();
            }
        }
        if let Some(Value::String(s)) = rec.get("text") {
            if !s.trim().is_empty() {
                return s.clone();
            }
        }
    }
    let mut parts = Vec::new();
    for (k, v) in rec {
        if SKIP_FLATTEN_KEYS.contains(&k.as_str())
            || matches!(v, Value::Null)
            || matches!(v, Value::String(s) if s.is_empty())
        {
            continue;
        }
        let val_txt = flatten_value_text(v, depth + 1);
        if !val_txt.is_empty() {
            parts.push(format!("{k}: {val_txt}"));
        }
    }
    parts.join(" | ")
}

fn pool_has_field(pool: &[&Record], field: &str) -> bool {
    for row in pool {
        if is_page_text_record(row) {
            continue;
        }
        if let Some(v) = lookup_path(row, field) {
            if !matches!(v, Value::Null) && !matches!(v, Value::String(s) if s.is_empty()) {
                return true;
            }
        }
    }
    false
}

fn value_to_match_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn apply_record_selector<'a>(
    pool: &[&'a Record],
    match_field: &str,
    match_value: &str,
) -> (Vec<&'a Record>, bool) {
    if match_field.is_empty() || match_value.is_empty() {
        return (pool.to_vec(), false);
    }
    let structured_rows: Vec<&'a Record> = pool
        .iter()
        .copied()
        .filter(|r| !is_page_text_record(r))
        .collect();
    if structured_rows.is_empty() {
        return (Vec::new(), true);
    }
    let expected = norm_search(match_value);
    let mut matched = Vec::new();
    for row in structured_rows {
        let Some(raw_val) = lookup_path(row, match_field) else {
            continue;
        };
        if matches!(raw_val, Value::Null) || matches!(raw_val, Value::String(s) if s.is_empty()) {
            continue;
        }
        if norm_search(&value_to_match_string(raw_val)) == expected {
            matched.push(row);
        }
    }
    if matched.is_empty() {
        (Vec::new(), true)
    } else {
        (matched, false)
    }
}

fn crosscheck_disruption_against_evidence(
    disruption_type: &str,
    students_took_exam_before_cancellation: bool,
    evidence_text: Option<&str>,
) -> (&'static str, bool, Option<String>) {
    let resolved_in: &'static str = match disruption_type {
        "cancelled_after_conduct" => "cancelled_after_conduct",
        "postponed" => "postponed",
        "rescheduled" => "rescheduled",
        "delayed" => "delayed",
        "cancelled_before_conduct" => "cancelled_before_conduct",
        "partial_reexam_or_glitch" => "partial_reexam_or_glitch",
        "flawless_conduct" => "flawless_conduct",
        _ => "",
    };
    let Some(ev) = evidence_text else {
        return (resolved_in, false, None);
    };
    if ev.trim().is_empty() {
        return (resolved_in, false, None);
    }

    let norm = norm_search(ev);
    let cleaned = NEGATED_DISRUPTION_RE.replace_all(&norm, " ");
    let has_cancel_withdraw = EXPLICIT_CANCEL_OR_WITHDRAW_RE.is_match(&cleaned);
    let has_postpone_delay = EXPLICIT_POSTPONE_DELAY_RESCHEDULE_RE.is_match(&cleaned);

    if resolved_in == "flawless_conduct" {
        if has_cancel_withdraw || EXPLICIT_ANY_DISRUPTION_RE.is_match(&cleaned) {
            return (
                "__conflict_flawless__",
                true,
                Some("flawless_conduct_conflicts_with_disruption_evidence".to_string()),
            );
        }
        return (resolved_in, false, None);
    }

    if matches!(resolved_in, "delayed" | "postponed" | "rescheduled")
        && !students_took_exam_before_cancellation
        && has_cancel_withdraw
        && !has_postpone_delay
    {
        return (
            "cancelled_before_conduct",
            true,
            Some(format!(
                "declared_{resolved_in}_reclassified_to_cancelled_before_conduct"
            )),
        );
    }

    (resolved_in, false, None)
}

fn evaluate_exam_disruption_rule(
    disruption_type: &str,
    disruption_reason_category: &str,
    students_took_exam_before_cancellation: bool,
    delay_days: Option<i64>,
    affected_candidates_count: Option<i64>,
    is_anchor_case: bool,
    evidence_text: Option<&str>,
) -> (bool, &'static str, &'static str, Vec<String>, Severity) {
    let (resolved_type, conflict_detected, _) = crosscheck_disruption_against_evidence(
        disruption_type,
        students_took_exam_before_cancellation,
        evidence_text,
    );
    if resolved_type == "__conflict_flawless__" {
        return (
            false,
            "",
            "",
            vec!["P9-LABEL-EVIDENCE-CONFLICT".to_string()],
            Severity::Low,
        );
    }

    if resolved_type == "flawless_conduct" || disruption_reason_category == "none_flawless" {
        return (false, "", "", Vec::new(), Severity::Low);
    }

    let rule_triggered = disruption_type_rule(resolved_type);
    if rule_triggered.is_empty() {
        return (false, "", "", Vec::new(), Severity::Low);
    }

    let signal_category = resolved_type;
    let mut triggered_rules = vec![rule_triggered.to_string()];
    if conflict_detected {
        triggered_rules.push("P9-LABEL-EVIDENCE-CONFLICT".to_string());
    }

    if students_took_exam_before_cancellation {
        triggered_rules.push("P9-POST-CONDUCT-CANCELLATION".to_string());
    }
    if disruption_reason_category == "paper_integrity_compromise" {
        triggered_rules.push("P9-PAPER-INTEGRITY-SAFEGUARD".to_string());
    } else if disruption_reason_category == "technical_or_cbt_glitch" {
        triggered_rules.push("P9-CBT-OR-TECHNICAL-GLITCH".to_string());
    }
    if delay_days.is_some_and(|d| d >= PROLONGED_DELAY_DAYS) {
        triggered_rules.push("P9-PROLONGED-DELAY-GE-90D".to_string());
    }
    if affected_candidates_count.is_some_and(|c| c >= LARGE_CANDIDATE_RULE_COHORT) {
        triggered_rules.push("P9-LARGE-CANDIDATE-COHORT-GE-100K".to_string());
    }
    if is_anchor_case {
        triggered_rules.push("P9-ANCHOR-CASE".to_string());
    }

    let severity = if resolved_type == "cancelled_after_conduct"
        || (is_anchor_case && disruption_reason_category == "paper_integrity_compromise")
        || affected_candidates_count.is_some_and(|c| c >= CRITICAL_CANDIDATE_COHORT)
    {
        Severity::Critical
    } else if matches!(
        resolved_type,
        "cancelled_before_conduct" | "partial_reexam_or_glitch"
    ) || disruption_reason_category == "paper_integrity_compromise"
        || delay_days.is_some_and(|d| d >= HIGH_DELAY_DAYS)
        || affected_candidates_count.is_some_and(|c| c >= HIGH_CANDIDATE_COHORT)
        || is_anchor_case
    {
        Severity::High
    } else {
        Severity::Medium
    };

    (
        true,
        rule_triggered,
        signal_category,
        triggered_rules,
        severity,
    )
}

fn split_primary_and_secondary(records: &[Record]) -> (Vec<&Record>, Vec<&Record>, Option<String>) {
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    let mut sec_sha: Option<String> = None;

    for rec in records {
        let doc_tag = rec
            .get("document")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if doc_tag == "secondary" {
            secondary.push(rec);
            if sec_sha.is_none() {
                if let Some(s) = rec
                    .get("secondary_sha256")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                {
                    sec_sha = Some(s);
                }
            }
        } else {
            primary.push(rec);
        }
    }

    (primary, secondary, sec_sha)
}

fn positive_u32_strict(val: Option<&Value>) -> Option<u32> {
    match val {
        Some(Value::Number(n)) => n
            .as_i64()
            .filter(|&i| i > 0)
            .and_then(|i| u32::try_from(i).ok()),
        _ => None,
    }
}

fn build_segments(pool: &[&Record], doc_role: &'static str) -> Vec<TextSegment> {
    let mut segments = Vec::new();
    for (idx, rec) in pool.iter().enumerate() {
        let raw_text = flatten_record_text(rec, 0);
        let norm_text = norm_search(&raw_text);
        if norm_text.is_empty() {
            continue;
        }
        let page_num = positive_u32_strict(rec.get("page"));
        let locator = if let Some(pg) = page_num {
            let fmt = rec
                .get("source_format")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if fmt == "html" && pg == 1 {
                "html_body".to_string()
            } else {
                format!("page={pg}")
            }
        } else {
            let row_num = positive_u32_strict(rec.get("source_row_index"))
                .map(|n| n as usize)
                .unwrap_or(idx + 1);
            format!("row={row_num}")
        };
        segments.push(TextSegment {
            doc_role,
            locator,
            page: page_num,
            raw_text,
            norm_text,
        });
    }
    segments
}

fn extract_verbatim_window(raw_text: &str, token: &str, window_chars: usize) -> String {
    let c1 = CTRL_CHARS_RE.replace_all(raw_text, " ");
    let compact_raw = MULTI_SPACE_RE.replace_all(&c1, " ").trim().to_string();
    if compact_raw.is_empty() {
        return String::new();
    }
    let norm_raw = norm_search(&compact_raw);
    let norm_tok = norm_search(token);
    let matched = if norm_tok.is_empty() {
        None
    } else {
        match_token_in_norm(&norm_tok, &norm_raw)
    };
    let compact_chars: Vec<char> = compact_raw.chars().collect();
    let Some((pos_byte, _)) = matched else {
        let prefix: String = compact_chars.iter().take(window_chars).collect();
        return clean_exam_str(&prefix, Some(window_chars));
    };

    let pos_chars = norm_raw[..pos_byte].chars().count();
    let norm_len = norm_raw.chars().count().max(1);
    let ratio = compact_chars.len() as f64 / norm_len as f64;
    let approx_start = (pos_chars as f64 * ratio) as usize;
    let half = window_chars / 2;
    let mut start = approx_start.saturating_sub(half);
    let end = (start + window_chars).min(compact_chars.len());
    if start > 0 {
        let search_end = (start + 24).min(compact_chars.len());
        if let Some(rel_space) = compact_chars[start..search_end]
            .iter()
            .position(|&c| c == ' ')
        {
            start += rel_space + 1;
        }
    }
    let body: String = compact_chars[start.min(end)..end].iter().collect();
    let mut snippet = body.trim().to_string();
    if start > 0 {
        snippet = format!("…{snippet}");
    }
    if end < compact_chars.len() {
        snippet = format!("{}…", snippet.trim_end());
    }
    clean_exam_str(&snippet, Some(window_chars + 16))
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
            best_doc_role: "",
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

    let mut matched_pairs: Vec<(String, String)> = Vec::new();
    let mut matched = Vec::new();
    let mut missing = Vec::new();
    for tok in tokens {
        let ntok = norm_search(tok);
        if !ntok.is_empty() && match_token_in_norm(&ntok, &combined_norm).is_some() {
            matched.push(tok.clone());
            matched_pairs.push((tok.clone(), ntok));
        } else {
            missing.push(tok.clone());
        }
    }

    if matched.is_empty() {
        return TokenVerification {
            total_chars,
            all_matched: false,
            matched_tokens: Vec::new(),
            missing_tokens: missing,
            best_doc_role: "",
            best_locator: String::new(),
            best_page: None,
            excerpt: String::new(),
        };
    }

    let mut best_seg = &segments[0];
    let mut best_hits: isize = -1;
    let mut best_first_tok = matched[0].as_str();
    for seg in segments {
        let mut seg_hit_count: isize = 0;
        let mut first_in_seg: Option<&str> = None;
        for (orig_tok, ntok) in &matched_pairs {
            if match_token_in_norm(ntok, &seg.norm_text).is_some() {
                if first_in_seg.is_none() {
                    first_in_seg = Some(orig_tok.as_str());
                }
                seg_hit_count += 1;
            }
        }
        let bonus = if preferred_page.is_some()
            && seg.page == preferred_page
            && seg_hit_count > 0
        {
            1
        } else {
            0
        };
        if (seg_hit_count + bonus) > best_hits {
            best_hits = seg_hit_count + bonus;
            best_seg = seg;
            if let Some(ft) = first_in_seg {
                best_first_tok = ft;
            }
        }
    }

    let excerpt = extract_verbatim_window(&best_seg.raw_text, best_first_tok, 340);
    TokenVerification {
        total_chars,
        all_matched: missing.is_empty(),
        matched_tokens: matched,
        missing_tokens: missing,
        best_doc_role: best_seg.doc_role,
        best_locator: best_seg.locator.clone(),
        best_page: best_seg.page,
        excerpt,
    }
}

fn format_commas(n: i64) -> String {
    let neg = n < 0;
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if neg {
        out.push('-');
    }
    let len = digits.len();
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn make_unevaluable(
    mut meta: Map<String, Value>,
    reason: &str,
    summary: String,
    case_key: &str,
) -> EngineOutput {
    meta.insert("verdict".into(), json!("unevaluable"));
    meta.insert("unevaluable_count".into(), json!(1));
    meta.insert("reason".into(), json!(reason));
    if !case_key.is_empty() || meta.contains_key("case_key") {
        meta.insert("case_key".into(), json!(case_key));
    }
    meta.insert("summary".into(), json!(summary));
    meta.insert("omitted_leads".into(), json!(0));
    EngineOutput {
        leads: Vec::new(),
        cleared_count: 0,
        unevaluable_count: 1,
        monetary_audited_inr: 0.0,
        omitted_leads: 0,
        amount_type: "public_examination_conduct".to_string(),
        engine_meta: meta,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_citation(
    role: &str,
    title: &str,
    document: String,
    source_url: String,
    landing_url: String,
    official_publisher: String,
    source_locator: String,
    sha256: Option<String>,
    excerpt: String,
    page: Option<u32>,
) -> Citation {
    let mut extra = Map::new();
    extra.insert("title".into(), json!(title));
    extra.insert("document".into(), json!(document));
    extra.insert("landing_url".into(), json!(landing_url));
    extra.insert("source_landing_page".into(), json!(landing_url));
    extra.insert("official_publisher".into(), json!(official_publisher));
    extra.insert("source_locator".into(), json!(source_locator));

    Citation {
        source_url: if source_url.is_empty() {
            None
        } else {
            Some(source_url)
        },
        source_sha256: sha256.clone(),
        locator: Some(source_locator),
        excerpt: Some(excerpt),
        role: Some(role.to_string()),
        page,
        source: None,
        quote: None,
        sha256,
        extra,
    }
}

/// Run deterministic, fail-closed P9 Indian government examination conduct verification.
pub fn run_p9(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    let empty_map = Map::new();
    let spec = ctx
        .get("auditing_government_exams")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);

    let as_of_dt = parse_iso_date(ctx.get("as_of_date")).or_else(|| parse_iso_date(spec.get("as_of_date")));
    let as_of_iso = as_of_dt.map(|d| d.format("%Y-%m-%d").to_string());

    let mut meta = Map::new();
    meta.insert("as_of_date".into(), json!(as_of_iso));
    meta.insert("amount_type".into(), json!("public_examination_conduct"));
    meta.insert("unevaluable_count".into(), json!(0));

    let case_key = spec
        .get("case_key")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    // Defense-in-depth fail-closed SHA-256 verification if digest flags/hashes were supplied in context.
    if ctx.get("digest_verified") == Some(&Value::Bool(false))
        || ctx.get("secondary_digest_verified") == Some(&Value::Bool(false))
    {
        let label = if case_key.is_empty() {
            "unknown"
        } else {
            &case_key
        };
        return Ok(make_unevaluable(
            meta,
            "digest_verification_failed",
            format!("P9 unevaluable ({label}): artifact SHA-256 verification failed."),
            &case_key,
        ));
    }

    let expected_sha = value_as_nonempty_str(ctx.get("expected_sha256"))
        .map(|s| s.to_ascii_lowercase());
    let observed_sha = value_as_nonempty_str(ctx.get("observed_sha256"))
        .map(|s| s.to_ascii_lowercase());
    if let (Some(exp), Some(obs)) = (&expected_sha, &observed_sha) {
        if exp != obs {
            let label = if case_key.is_empty() {
                "unknown"
            } else {
                &case_key
            };
            return Ok(make_unevaluable(
                meta,
                "primary_sha256_mismatch",
                format!("P9 unevaluable ({label}): primary document SHA-256 mismatch."),
                &case_key,
            ));
        }
    }

    if records.is_empty() || spec.is_empty() || case_key.is_empty() {
        return Ok(make_unevaluable(
            meta,
            "missing_records_or_spec",
            "P9 unevaluable: missing official document payload or auditing_government_exams specification.".to_string(),
            &case_key,
        ));
    }

    let mut disruption_type = spec
        .get("disruption_type")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let reason_category = spec
        .get("disruption_reason_category")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !VALID_DISRUPTION_TYPES.contains(&disruption_type.as_str())
        || !VALID_REASON_CATEGORIES.contains(&reason_category.as_str())
    {
        return Ok(make_unevaluable(
            meta,
            "invalid_disruption_or_reason",
            format!(
                "P9 unevaluable ({case_key}): unrecognized disruption_type or disruption_reason_category."
            ),
            &case_key,
        ));
    }

    if (disruption_type == "flawless_conduct") != (reason_category == "none_flawless") {
        return Ok(make_unevaluable(
            meta,
            "mismatched_flawless_reason_pair",
            format!(
                "P9 unevaluable ({case_key}): disruption_type='flawless_conduct' and disruption_reason_category='none_flawless' must be paired together."
            ),
            &case_key,
        ));
    }

    let Some(students_sat) = spec
        .get("students_took_exam_before_cancellation")
        .and_then(|v| v.as_bool())
    else {
        return Ok(make_unevaluable(
            meta,
            "invalid_sat_before_cancellation_flag",
            format!(
                "P9 unevaluable ({case_key}): students_took_exam_before_cancellation must be boolean."
            ),
            &case_key,
        ));
    };

    if disruption_type == "cancelled_after_conduct" && !students_sat {
        return Ok(make_unevaluable(
            meta,
            "cancelled_after_conduct_requires_sat_flag",
            format!(
                "P9 unevaluable ({case_key}): cancelled_after_conduct requires students_took_exam_before_cancellation=true."
            ),
            &case_key,
        ));
    }
    if DISRUPTION_NO_SAT_BEFORE_CANCEL.contains(&disruption_type.as_str()) && students_sat {
        return Ok(make_unevaluable(
            meta,
            "unexpected_sat_before_cancellation_flag",
            format!(
                "P9 unevaluable ({case_key}): students_took_exam_before_cancellation must be false for '{disruption_type}'."
            ),
            &case_key,
        ));
    }

    let sched_dt = parse_iso_date(spec.get("scheduled_date"));
    let event_dt = parse_iso_date(spec.get("actual_or_event_date"));
    let (Some(sched_dt), Some(event_dt)) = (sched_dt, event_dt) else {
        return Ok(make_unevaluable(
            meta,
            "invalid_exam_dates",
            format!(
                "P9 unevaluable ({case_key}): valid YYYY-MM-DD scheduled_date and actual_or_event_date are required."
            ),
            &case_key,
        ));
    };

    let (Some(win_start), Some(win_end), Some(ev_start), Some(ev_end)) = (
        audit_window_start(),
        audit_window_end(),
        event_window_start(),
        event_window_end(),
    ) else {
        return Err(EngineError::InvalidContext(
            "invalid P9 window constants".into(),
        ));
    };

    if !(win_start <= sched_dt && sched_dt <= win_end)
        || !(ev_start <= event_dt && event_dt <= ev_end)
    {
        return Ok(make_unevaluable(
            meta,
            "exam_dates_outside_audit_window",
            format!(
                "P9 unevaluable ({case_key}): scheduled_date ({}) or actual_or_event_date ({}) falls outside the P9 audit window.",
                sched_dt.format("%Y-%m-%d"),
                event_dt.format("%Y-%m-%d"),
            ),
            &case_key,
        ));
    }

    if disruption_type == "cancelled_after_conduct" && event_dt < sched_dt {
        return Ok(make_unevaluable(
            meta,
            "cancellation_precedes_scheduled_date",
            format!(
                "P9 unevaluable ({case_key}): actual_or_event_date ({}) precedes scheduled_date ({}) for cancelled_after_conduct.",
                event_dt.format("%Y-%m-%d"),
                sched_dt.format("%Y-%m-%d"),
            ),
            &case_key,
        ));
    }

    let delay_days_early = parse_optional_nonneg_int(spec.get("delay_days"), MAX_DELAY_DAYS);
    if disruption_type == "flawless_conduct" && delay_days_early.is_some_and(|d| d != 0) {
        let d = delay_days_early.unwrap_or(0);
        return Ok(make_unevaluable(
            meta,
            "flawless_conduct_nonzero_delay",
            format!(
                "P9 unevaluable ({case_key}): flawless_conduct conflicts with non-zero delay_days ({d})."
            ),
            &case_key,
        ));
    }

    let schedule_tokens: Vec<String> = spec
        .get("schedule_evidence_tokens")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let outcome_tokens: Vec<String> = spec
        .get("outcome_evidence_tokens")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    if schedule_tokens.len() < MIN_EVIDENCE_TOKENS || outcome_tokens.len() < MIN_EVIDENCE_TOKENS {
        return Ok(make_unevaluable(
            meta,
            "insufficient_evidence_tokens",
            format!(
                "P9 unevaluable ({case_key}): at least {MIN_EVIDENCE_TOKENS} schedule and outcome evidence tokens are required."
            ),
            &case_key,
        ));
    }

    let (mut primary_records, mut secondary_records, sec_sha_from_recs) =
        split_primary_and_secondary(records);

    // Verify both primary and secondary record-level & context-level observed SHA-256 digests.
    if let Some(exp) = &expected_sha {
        for rec in &primary_records {
            let rec_sha = value_as_nonempty_str(rec.get("observed_sha256"))
                .or_else(|| value_as_nonempty_str(rec.get("sha256")))
                .map(|s| s.to_ascii_lowercase());
            if let Some(rs) = rec_sha {
                if &rs != exp {
                    return Ok(make_unevaluable(
                        meta,
                        "primary_sha256_mismatch",
                        format!(
                            "P9 unevaluable ({case_key}): primary document SHA-256 mismatch."
                        ),
                        &case_key,
                    ));
                }
            }
        }
    }

    let expected_sec_sha = value_as_nonempty_str(ctx.get("secondary_expected_sha256"))
        .map(|s| s.to_ascii_lowercase());
    let mut observed_sec_candidates: Vec<String> = Vec::new();
    for k in [
        "secondary_observed_sha256",
        "observed_secondary_sha256",
        "secondary_sha256",
    ] {
        if let Some(v) = value_as_nonempty_str(ctx.get(k)) {
            observed_sec_candidates.push(v.to_ascii_lowercase());
        }
    }
    for rec in &secondary_records {
        for k in ["secondary_sha256", "observed_sha256", "sha256"] {
            if let Some(v) = value_as_nonempty_str(rec.get(k)) {
                observed_sec_candidates.push(v.to_ascii_lowercase());
            }
        }
    }
    let observed_sec_sha = observed_sec_candidates
        .first()
        .cloned()
        .or(sec_sha_from_recs);
    if let Some(exp_sec) = &expected_sec_sha {
        if observed_sec_candidates.iter().any(|obs| obs != exp_sec) {
            return Ok(make_unevaluable(
                meta,
                "secondary_sha256_mismatch",
                format!("P9 unevaluable ({case_key}): secondary document SHA-256 mismatch."),
                &case_key,
            ));
        }
    }

    let selector_val = spec.get("record_selector");
    if let Some(sv) = selector_val {
        if !sv.is_null() && !sv.is_object() {
            return Ok(make_unevaluable(
                meta,
                "invalid_record_selector",
                format!(
                    "P9 unevaluable ({case_key}): record_selector must be an object when provided."
                ),
                &case_key,
            ));
        }
    }
    let selector = selector_val
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);

    let mut secondary_role = spec
        .get("secondary_role")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !VALID_SECONDARY_ROLES.contains(&secondary_role.as_str()) {
        secondary_role = if !secondary_records.is_empty() {
            "outcome_document".to_string()
        } else {
            String::new()
        };
    }

    let mf_raw = selector.get("match_field");
    let mv_raw = selector.get("match_value");
    let mf_nonempty_raw = matches!(mf_raw, Some(v) if !v.is_null() && v.as_str() != Some(""));
    let mv_nonempty_raw = matches!(mv_raw, Some(v) if !v.is_null() && v.as_str() != Some(""));
    let mf_clean = mf_raw
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let mv_clean = mv_raw
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");

    if (mf_nonempty_raw != mv_nonempty_raw)
        || ((mf_nonempty_raw || mv_nonempty_raw) && (mf_clean.is_empty() || mv_clean.is_empty()))
    {
        return Ok(make_unevaluable(
            meta,
            "invalid_record_selector",
            format!(
                "P9 unevaluable ({case_key}): record_selector must provide non-empty match_field and match_value together."
            ),
            &case_key,
        ));
    }

    if !mf_clean.is_empty() && !mv_clean.is_empty() {
        let pri_has_field = pool_has_field(&primary_records, mf_clean);
        let sec_has_field = pool_has_field(&secondary_records, mf_clean);
        let mut matched_any = false;
        if pri_has_field {
            let (filtered_pri, pri_failed) =
                apply_record_selector(&primary_records, mf_clean, mv_clean);
            if pri_failed {
                return Ok(make_unevaluable(
                    meta,
                    "record_selector_no_match",
                    format!(
                        "P9 unevaluable ({case_key}): record_selector matched 0 rows in primary document bytes."
                    ),
                    &case_key,
                ));
            }
            primary_records = filtered_pri;
            matched_any = true;
        }
        if sec_has_field {
            let (filtered_sec, sec_failed) =
                apply_record_selector(&secondary_records, mf_clean, mv_clean);
            if sec_failed {
                return Ok(make_unevaluable(
                    meta,
                    "record_selector_no_match",
                    format!(
                        "P9 unevaluable ({case_key}): record_selector matched 0 rows in secondary document bytes."
                    ),
                    &case_key,
                ));
            }
            secondary_records = filtered_sec;
            matched_any = true;
        }
        if !matched_any {
            return Ok(make_unevaluable(
                meta,
                "record_selector_no_match",
                format!(
                    "P9 unevaluable ({case_key}): record_selector matched 0 rows in verified document bytes."
                ),
                &case_key,
            ));
        }
    }

    let primary_segments = build_segments(&primary_records, "primary");
    let secondary_segments = build_segments(&secondary_records, "secondary");

    let retrieval_url = value_as_nonempty_str(ctx.get("retrieval_url"))
        .or_else(|| value_as_nonempty_str(ctx.get("dataset_url")))
        .unwrap_or_default();
    let secondary_url = value_as_nonempty_str(ctx.get("secondary_url"))
        .or_else(|| value_as_nonempty_str(ctx.get("secondary_dataset_url")))
        .unwrap_or_default();
    let has_secondary = !secondary_records.is_empty()
        || (!secondary_url.is_empty() && secondary_url != retrieval_url);

    let schedule_page_hint = positive_u32_strict(selector.get("schedule_page"));
    let outcome_page_hint = positive_u32_strict(selector.get("outcome_page"));

    let combined_segments: Vec<TextSegment>;
    let (schedule_segments, outcome_segments): (&[TextSegment], &[TextSegment]) =
        if has_secondary && secondary_role == "schedule_document" {
            (&secondary_segments, &primary_segments)
        } else if has_secondary && (secondary_role.is_empty() || secondary_role == "outcome_document")
        {
            (&primary_segments, &secondary_segments)
        } else if has_secondary && secondary_role == "corroborating_record" {
            combined_segments = primary_segments
                .iter()
                .cloned()
                .chain(secondary_segments.iter().cloned())
                .collect();
            (&combined_segments, &combined_segments)
        } else {
            (&primary_segments, &primary_segments)
        };

    let schedule_ver =
        verify_evidence_tokens(&schedule_tokens, schedule_segments, schedule_page_hint);
    let outcome_ver = verify_evidence_tokens(&outcome_tokens, outcome_segments, outcome_page_hint);
    let schedule_uses_secondary = schedule_ver.best_doc_role == "secondary";
    let outcome_uses_secondary = outcome_ver.best_doc_role == "secondary";

    if schedule_ver.total_chars < MIN_READABLE_DOC_CHARS
        || outcome_ver.total_chars < MIN_READABLE_DOC_CHARS
    {
        meta.insert("schedule_chars".into(), json!(schedule_ver.total_chars));
        meta.insert("outcome_chars".into(), json!(outcome_ver.total_chars));
        return Ok(make_unevaluable(
            meta,
            "unreadable_or_empty_document",
            format!(
                "P9 unevaluable ({case_key}): official document lacks machine-readable text (<{MIN_READABLE_DOC_CHARS} chars)."
            ),
            &case_key,
        ));
    }

    if !schedule_ver.all_matched || !outcome_ver.all_matched {
        meta.insert(
            "missing_schedule_tokens".into(),
            json!(schedule_ver.missing_tokens),
        );
        meta.insert(
            "missing_outcome_tokens".into(),
            json!(outcome_ver.missing_tokens),
        );
        return Ok(make_unevaluable(
            meta,
            "evidence_tokens_not_verified",
            format!(
                "P9 unevaluable ({case_key}): downloaded official bytes did not verify all required evidence tokens (missing schedule={}, missing outcome={}).",
                schedule_ver.missing_tokens.len(),
                outcome_ver.missing_tokens.len(),
            ),
            &case_key,
        ));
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
            return Ok(make_unevaluable(
                meta,
                "unreadable_or_empty_document",
                format!(
                    "P9 unevaluable ({case_key}): corroborating primary or secondary document lacks readable text."
                ),
                &case_key,
            ));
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
        let pri_hit = schedule_tokens
            .iter()
            .chain(outcome_tokens.iter())
            .any(|t| match_token_in_norm(&norm_search(t), &pri_combined).is_some());
        let sec_hit = schedule_tokens
            .iter()
            .chain(outcome_tokens.iter())
            .any(|t| match_token_in_norm(&norm_search(t), &sec_combined).is_some());
        if !pri_hit || !sec_hit {
            meta.insert("primary_corroborated".into(), json!(pri_hit));
            meta.insert("secondary_corroborated".into(), json!(sec_hit));
            return Ok(make_unevaluable(
                meta,
                "secondary_document_uncorroborated",
                format!(
                    "P9 unevaluable ({case_key}): corroborating primary/secondary document lacked evidence token overlap."
                ),
                &case_key,
            ));
        }
    }

    // Extract & neutralize metadata fields.
    let exam_name = {
        let s = clean_exam_text(spec.get("exam_name"), Some(200));
        if s.is_empty() {
            "Public Examination".to_string()
        } else {
            s
        }
    };
    let exam_slug = value_as_nonempty_str(spec.get("exam_slug"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| canonical_key(&exam_name, 80));
    let cycle_or_stage = {
        let s = clean_exam_text(spec.get("cycle_or_stage"), Some(160));
        if s.is_empty() {
            "Scheduled Cycle".to_string()
        } else {
            s
        }
    };
    let exam_year = spec
        .get("exam_year")
        .and_then(|v| v.as_i64())
        .filter(|&y| (2023..=2026).contains(&y))
        .unwrap_or_else(|| sched_dt.year() as i64);

    let mut jurisdiction_level = spec
        .get("jurisdiction_level")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "union".to_string());
    if !VALID_JURISDICTION_LEVELS.contains(&jurisdiction_level.as_str()) {
        jurisdiction_level = "union".to_string();
    }
    let state_or_ut = if matches!(jurisdiction_level.as_str(), "state" | "ut") {
        let cleaned = clean_exam_text(spec.get("state_or_ut"), Some(80));
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    } else {
        None
    };

    let mut jurisdiction = clean_exam_text(
        spec.get("jurisdiction").or_else(|| ctx.get("jurisdiction")),
        Some(120),
    );
    if jurisdiction.is_empty() {
        jurisdiction = match (jurisdiction_level.as_str(), state_or_ut.as_deref()) {
            ("state", Some(st)) => format!("State:{st}"),
            ("ut", Some(ut)) => format!("UT:{ut}"),
            _ => "Union of India".to_string(),
        };
    }

    let authority = {
        let s = clean_exam_text(
            spec.get("authority")
                .or_else(|| ctx.get("official_publisher")),
            Some(200),
        );
        if s.is_empty() {
            "Examination Authority".to_string()
        } else {
            s
        }
    };
    let authority_key = value_as_nonempty_str(spec.get("authority_key"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| canonical_key(&authority, 80));

    let mut authority_type = spec
        .get("authority_type")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "central_testing_agency".to_string());
    if !VALID_AUTHORITY_TYPES.contains(&authority_type.as_str()) {
        authority_type = "central_testing_agency".to_string();
    }

    let mut exam_category = spec
        .get("exam_category")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "board_and_other_public".to_string());
    if !VALID_EXAM_CATEGORIES.contains(&exam_category.as_str()) {
        exam_category = "board_and_other_public".to_string();
    }

    let scheduled_date_iso = sched_dt.format("%Y-%m-%d").to_string();
    let actual_or_event_date_iso = event_dt.format("%Y-%m-%d").to_string();
    let delay_days = parse_optional_nonneg_int(spec.get("delay_days"), MAX_DELAY_DAYS);
    let explicit_conduct_dt = parse_iso_date(spec.get("conduct_date"));
    let explicit_notice_dt = parse_iso_date(
        spec.get("notice_date")
            .or_else(|| spec.get("outcome_publication_date")),
    );
    let conduct_dt = explicit_conduct_dt.unwrap_or_else(|| {
        if disruption_type == "flawless_conduct"
            && event_dt != sched_dt
            && delay_days.unwrap_or(0) == 0
        {
            sched_dt
        } else {
            event_dt
        }
    });
    let outcome_publication_dt = explicit_notice_dt.or_else(|| {
        if disruption_type == "flawless_conduct" && event_dt != conduct_dt {
            Some(event_dt)
        } else {
            None
        }
    });
    let conduct_date_iso = conduct_dt.format("%Y-%m-%d").to_string();
    let outcome_publication_date_iso =
        outcome_publication_dt.map(|d| d.format("%Y-%m-%d").to_string());
    let affected_candidates_count =
        parse_optional_nonneg_int(spec.get("affected_candidates_count"), MAX_CANDIDATES_COUNT);
    let affected_candidates_basis = {
        let s = clean_exam_text(spec.get("affected_candidates_basis"), Some(240));
        if s.is_empty() {
            "Not disclosed in cited official record".to_string()
        } else {
            s
        }
    };
    let schedule_summary = clean_exam_text(spec.get("schedule_summary"), Some(600));
    let schedule_document_ref = clean_exam_text(spec.get("schedule_document_ref"), Some(200));
    let outcome_summary = clean_exam_text(spec.get("outcome_summary"), Some(600));
    let outcome_document_ref = clean_exam_text(spec.get("outcome_document_ref"), Some(200));
    let statutory_anchor = {
        let s = clean_exam_text(spec.get("statutory_anchor"), Some(200));
        if s.is_empty() {
            "Public Examinations (Prevention of Unfair Means) Act, 2024".to_string()
        } else {
            s
        }
    };
    let is_anchor_case = spec.get("is_anchor_case") == Some(&Value::Bool(true));

    // Cross-check declared disruption_type against verified outcome evidence text.
    let verified_outcome_text = outcome_segments
        .iter()
        .map(|s| s.raw_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let declared_disruption_type = disruption_type.clone();
    let (resolved_disruption_type, label_conflict, label_conflict_reason) =
        crosscheck_disruption_against_evidence(
            &declared_disruption_type,
            students_sat,
            Some(&verified_outcome_text),
        );
    if resolved_disruption_type == "__conflict_flawless__" {
        meta.insert(
            "declared_disruption_type".into(),
            json!(declared_disruption_type),
        );
        meta.insert("label_conflict_detected".into(), json!(true));
        meta.insert("label_conflict_reason".into(), json!(label_conflict_reason));
        return Ok(make_unevaluable(
            meta,
            "disruption_label_evidence_conflict",
            format!(
                "P9 unevaluable ({case_key}): declared disruption_type='flawless_conduct' conflicts with explicit disruption/cancellation evidence in verified official document bytes."
            ),
            &case_key,
        ));
    }

    let (flagged, rule_triggered, signal_category, triggered_rules, severity) =
        evaluate_exam_disruption_rule(
            &declared_disruption_type,
            &reason_category,
            students_sat,
            delay_days,
            affected_candidates_count,
            is_anchor_case,
            Some(&verified_outcome_text),
        );
    if flagged && !signal_category.is_empty() {
        disruption_type = signal_category.to_string();
    }

    let safe_schedule_tokens: Vec<String> = schedule_ver
        .matched_tokens
        .iter()
        .map(|t| clean_exam_str(t, Some(120)))
        .collect();
    let safe_outcome_tokens: Vec<String> = outcome_ver
        .matched_tokens
        .iter()
        .map(|t| clean_exam_str(t, Some(120)))
        .collect();

    if !flagged {
        let cleared_summary = clean_exam_str(
            &match &outcome_publication_date_iso {
                Some(pub_iso) if pub_iso != &conduct_date_iso => format!(
                    "P9 cleared ({case_key}, flawless_conduct): {exam_name} ({cycle_or_stage}; {jurisdiction}) — scheduled for {scheduled_date_iso} ({schedule_document_ref}) and confirmed conducted on {conduct_date_iso} (post-conduct notice dated {pub_iso}, {outcome_document_ref}): {outcome_summary}"
                ),
                _ => format!(
                    "P9 cleared ({case_key}, flawless_conduct): {exam_name} ({cycle_or_stage}; {jurisdiction}) — scheduled for {scheduled_date_iso} ({schedule_document_ref}) and confirmed conducted as scheduled on {conduct_date_iso} ({outcome_document_ref}): {outcome_summary}"
                ),
            },
            Some(1200),
        );
        meta.insert("verdict".into(), json!("cleared_flawless_conduct"));
        meta.insert("case_key".into(), json!(case_key));
        meta.insert("exam_slug".into(), json!(exam_slug));
        meta.insert("disruption_type".into(), json!(disruption_type));
        meta.insert(
            "disruption_reason_category".into(),
            json!(reason_category),
        );
        meta.insert("scheduled_date".into(), json!(scheduled_date_iso));
        meta.insert("conduct_date".into(), json!(conduct_date_iso));
        meta.insert(
            "outcome_publication_date".into(),
            json!(outcome_publication_date_iso),
        );
        meta.insert("actual_or_event_date".into(), json!(actual_or_event_date_iso));
        meta.insert("schedule_tokens_matched".into(), json!(safe_schedule_tokens));
        meta.insert("outcome_tokens_matched".into(), json!(safe_outcome_tokens));
        meta.insert("unevaluable_count".into(), json!(0));
        meta.insert("omitted_leads".into(), json!(0));
        meta.insert("summary".into(), json!(cleared_summary));
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 1,
            unevaluable_count: 0,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "public_examination_conduct".to_string(),
            engine_meta: meta,
        });
    }

    let raw_record_url = value_as_nonempty_str(selector.get("record_url")).unwrap_or_default();
    let safe_record_url = if !raw_record_url.is_empty()
        && validate_safe_http_url_opts(&raw_record_url, false, false, 2048).is_ok()
    {
        raw_record_url
    } else {
        String::new()
    };

    let landing_url = if !safe_record_url.is_empty() {
        safe_record_url
    } else {
        value_as_nonempty_str(ctx.get("source_landing_page"))
            .or_else(|| value_as_nonempty_str(ctx.get("source_url")))
            .unwrap_or_else(|| retrieval_url.clone())
    };
    let pri_sha_resolved = expected_sha.or(observed_sha);
    let sec_sha_resolved = expected_sec_sha.or(observed_sec_sha);
    let official_publisher = {
        let s = clean_exam_text(ctx.get("official_publisher"), Some(200));
        if s.is_empty() {
            authority.clone()
        } else {
            s
        }
    };

    let schedule_url = if schedule_uses_secondary && !secondary_url.is_empty() {
        secondary_url.clone()
    } else if !retrieval_url.is_empty() {
        retrieval_url.clone()
    } else {
        landing_url.clone()
    };
    let schedule_sha = if schedule_uses_secondary {
        sec_sha_resolved.clone()
    } else {
        pri_sha_resolved.clone()
    };
    let outcome_url = if outcome_uses_secondary && !secondary_url.is_empty() {
        secondary_url.clone()
    } else if !retrieval_url.is_empty() {
        retrieval_url.clone()
    } else {
        landing_url.clone()
    };
    let outcome_sha = if outcome_uses_secondary {
        sec_sha_resolved.clone()
    } else {
        pri_sha_resolved.clone()
    };

    let section_hint = clean_exam_text(selector.get("section_hint"), Some(120));
    let schedule_locator = if section_hint.is_empty() {
        schedule_ver.best_locator.clone()
    } else {
        format!("{}; {section_hint}", schedule_ver.best_locator)
    };
    let outcome_locator = if section_hint.is_empty() {
        outcome_ver.best_locator.clone()
    } else {
        format!("{}; {section_hint}", outcome_ver.best_locator)
    };
    let source_locator = format!("schedule={schedule_locator} | outcome={outcome_locator}");

    let disruption_label = disruption_type_label(&disruption_type);
    let reason_label = reason_category_label(&reason_category);
    let lead_title = clean_exam_str(
        &format!(
            "Public Examination Conduct Observation ({disruption_label}): {exam_name} — {cycle_or_stage}"
        ),
        Some(195),
    );

    let delay_clause = match delay_days {
        Some(d) if d > 0 => format!(" Documented delay: {} day(s).", format_commas(d)),
        _ => String::new(),
    };
    let sat_clause = if students_sat {
        " Candidates sat/attempted the examination prior to the cancellation order."
    } else {
        ""
    };
    let cand_clause = match affected_candidates_count {
        Some(c) => format!(
            " Documented affected candidates: {} ({affected_candidates_basis}).",
            format_commas(c)
        ),
        None => format!(" Affected candidate count: {affected_candidates_basis}."),
    };

    let summary = clean_exam_str(
        &format!(
            "Official documentary record for {exam_name} ({cycle_or_stage}; {jurisdiction}; {authority}): Original schedule ({scheduled_date_iso}, {schedule_document_ref}) stated: {schedule_summary} Subsequent conduct/outcome record ({actual_or_event_date_iso}, {outcome_document_ref}) recorded: {outcome_summary} Classification: {disruption_label}; recorded reason category: {reason_label}.{sat_clause}{delay_clause}{cand_clause} Verified against checksummed official primary records for neutral public-interest review."
        ),
        Some(1500),
    );

    let mut benign_list: Vec<String> = BENIGN_EXPLANATIONS.iter().map(|s| s.to_string()).collect();
    let extra_benign = clean_exam_text(spec.get("benign_explanation_context"), Some(300));
    if !extra_benign.is_empty() {
        benign_list.insert(0, extra_benign);
    }

    let fy_event = indian_fy_from_date(Some(event_dt));
    let fy_start = indian_fy_from_date(Some(sched_dt.min(event_dt)));
    let fy_end = indian_fy_from_date(Some(sched_dt.max(event_dt)));

    let schedule_cit = build_citation(
        "original_schedule",
        "Original Examination Schedule",
        if schedule_document_ref.is_empty() {
            format!("{exam_name} Schedule Notice")
        } else {
            schedule_document_ref.clone()
        },
        schedule_url,
        landing_url.clone(),
        official_publisher.clone(),
        schedule_locator.clone(),
        schedule_sha,
        if schedule_ver.excerpt.is_empty() {
            truncate_chars(&schedule_summary, 340)
        } else {
            schedule_ver.excerpt.clone()
        },
        schedule_ver.best_page,
    );

    let outcome_cit = build_citation(
        "conduct_outcome",
        "Examination Disruption / Outcome Record",
        if outcome_document_ref.is_empty() {
            format!("{exam_name} Outcome Notice")
        } else {
            outcome_document_ref.clone()
        },
        outcome_url,
        landing_url.clone(),
        official_publisher.clone(),
        outcome_locator.clone(),
        outcome_sha,
        if outcome_ver.excerpt.is_empty() {
            truncate_chars(&outcome_summary, 340)
        } else {
            outcome_ver.excerpt.clone()
        },
        outcome_ver.best_page,
    );

    let bench_url = if !landing_url.is_empty() {
        landing_url.clone()
    } else {
        retrieval_url.clone()
    };
    let benchmark_cit = build_citation(
        "statutory_benchmark",
        "Audit Classification & Statutory Anchor",
        if statutory_anchor.is_empty() {
            format!("{rule_triggered} ({jurisdiction})")
        } else {
            statutory_anchor.clone()
        },
        bench_url.clone(),
        bench_url,
        official_publisher,
        format!("rule={rule_triggered}; disruption={disruption_type}; reason={reason_category}"),
        pri_sha_resolved.clone(),
        clean_exam_str(
            &format!(
                "{rule_triggered}: Scheduled {scheduled_date_iso} vs Event {actual_or_event_date_iso} ({disruption_label}); verified {} schedule token(s) and {} outcome token(s) via word-boundary match in official bytes.",
                schedule_ver.matched_tokens.len(),
                outcome_ver.matched_tokens.len(),
            ),
            Some(360),
        ),
        None,
    );

    let mut anomaly_metrics = Map::new();
    anomaly_metrics.insert("case_key".into(), json!(case_key));
    anomaly_metrics.insert("verdict".into(), json!("flagged_disruption"));
    anomaly_metrics.insert("signal_category".into(), json!(signal_category));
    anomaly_metrics.insert("triggered_rules".into(), json!(triggered_rules));
    anomaly_metrics.insert("exam_name".into(), json!(exam_name));
    anomaly_metrics.insert("exam_slug".into(), json!(exam_slug));
    anomaly_metrics.insert("cycle_or_stage".into(), json!(cycle_or_stage));
    anomaly_metrics.insert("exam_year".into(), json!(exam_year));
    anomaly_metrics.insert("jurisdiction".into(), json!(jurisdiction));
    anomaly_metrics.insert("jurisdiction_level".into(), json!(jurisdiction_level));
    anomaly_metrics.insert("state_or_ut".into(), json!(state_or_ut));
    anomaly_metrics.insert("authority".into(), json!(authority));
    anomaly_metrics.insert("authority_key".into(), json!(authority_key));
    anomaly_metrics.insert("authority_type".into(), json!(authority_type));
    anomaly_metrics.insert("exam_category".into(), json!(exam_category));
    anomaly_metrics.insert("scheduled_date".into(), json!(scheduled_date_iso));
    anomaly_metrics.insert("conduct_date".into(), json!(conduct_date_iso));
    anomaly_metrics.insert(
        "outcome_publication_date".into(),
        json!(outcome_publication_date_iso),
    );
    anomaly_metrics.insert("actual_or_event_date".into(), json!(actual_or_event_date_iso));
    anomaly_metrics.insert("delay_days".into(), json!(delay_days));
    anomaly_metrics.insert("disruption_type".into(), json!(disruption_type));
    anomaly_metrics.insert(
        "declared_disruption_type".into(),
        json!(declared_disruption_type),
    );
    anomaly_metrics.insert("label_conflict_detected".into(), json!(label_conflict));
    anomaly_metrics.insert("label_conflict_reason".into(), json!(label_conflict_reason));
    anomaly_metrics.insert("disruption_reason_category".into(), json!(reason_category));
    anomaly_metrics.insert(
        "students_took_exam_before_cancellation".into(),
        json!(students_sat),
    );
    anomaly_metrics.insert("schedule_summary".into(), json!(schedule_summary));
    anomaly_metrics.insert("schedule_document_ref".into(), json!(schedule_document_ref));
    anomaly_metrics.insert("schedule_excerpt".into(), json!(schedule_ver.excerpt));
    anomaly_metrics.insert("schedule_locator".into(), json!(schedule_locator));
    anomaly_metrics.insert("schedule_tokens_matched".into(), json!(safe_schedule_tokens));
    anomaly_metrics.insert("outcome_summary".into(), json!(outcome_summary));
    anomaly_metrics.insert("outcome_document_ref".into(), json!(outcome_document_ref));
    anomaly_metrics.insert("outcome_excerpt".into(), json!(outcome_ver.excerpt));
    anomaly_metrics.insert("outcome_locator".into(), json!(outcome_locator));
    anomaly_metrics.insert("outcome_tokens_matched".into(), json!(safe_outcome_tokens));
    anomaly_metrics.insert(
        "affected_candidates_count".into(),
        json!(affected_candidates_count),
    );
    anomaly_metrics.insert(
        "affected_candidates_basis".into(),
        json!(affected_candidates_basis),
    );
    anomaly_metrics.insert("statutory_anchor".into(), json!(statutory_anchor));
    anomaly_metrics.insert(
        "secondary_role".into(),
        if secondary_role.is_empty() {
            Value::Null
        } else {
            json!(secondary_role)
        },
    );
    anomaly_metrics.insert("is_anchor_case".into(), json!(is_anchor_case));
    anomaly_metrics.insert("as_of_date".into(), json!(as_of_iso));
    anomaly_metrics.insert("source_locator".into(), json!(source_locator));

    let entity_short = truncate_chars(&authority, 160);
    let lead = AuditLead {
        title: lead_title,
        summary,
        methodology_code: AUDITING_GOVERNMENT_EXAMS_METHODOLOGY.to_string(),
        entity_name: entity_short.clone(),
        jurisdiction: jurisdiction.clone(),
        fiscal_year: fy_event,
        fiscal_year_start: Some(fy_start),
        fiscal_year_end: Some(fy_end),
        monetary_exposure_inr: 0.0,
        severity,
        anomaly_metrics,
        rule_triggered: rule_triggered.to_string(),
        source_locator: Some(source_locator),
        citations: vec![schedule_cit, outcome_cit, benchmark_cit],
        benign_explanations: benign_list,
        suggested_authority: entity_short,
        source_url: if !landing_url.is_empty() {
            Some(landing_url)
        } else if !retrieval_url.is_empty() {
            Some(retrieval_url)
        } else {
            None
        },
        artifact_sha256: pri_sha_resolved,
        editorial_interpretation: None,
        plain_brief: None,
        plain_detail: None,
        amount_type: Some("public_examination_conduct".to_string()),
        ruleset_version: None,
    };

    let run_summary = format!(
        "P9 flagged {case_key} ({exam_name}, {jurisdiction}): {rule_triggered} ({disruption_type} / {reason_category}, severity={severity})."
    );
    meta.insert("verdict".into(), json!("flagged_disruption"));
    meta.insert("signal_category".into(), json!(signal_category));
    meta.insert("rule_triggered".into(), json!(rule_triggered));
    meta.insert("case_key".into(), json!(case_key));
    meta.insert("exam_slug".into(), json!(exam_slug));
    meta.insert("disruption_type".into(), json!(disruption_type));
    meta.insert(
        "declared_disruption_type".into(),
        json!(declared_disruption_type),
    );
    meta.insert("label_conflict_detected".into(), json!(label_conflict));
    meta.insert("unevaluable_count".into(), json!(0));
    meta.insert("omitted_leads".into(), json!(0));
    meta.insert("summary".into(), json!(run_summary));

    Ok(EngineOutput {
        leads: vec![lead],
        cleared_count: 0,
        unevaluable_count: 0,
        monetary_audited_inr: 0.0,
        omitted_leads: 0,
        amount_type: "public_examination_conduct".to_string(),
        engine_meta: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_spec(disruption_type: &str, reason: &str, sat: bool) -> Map<String, Value> {
        let mut spec = Map::new();
        spec.insert("case_key".into(), json!("nta-ugc-net-june-2024"));
        spec.insert("exam_name".into(), json!("UGC-NET June 2024"));
        spec.insert("exam_slug".into(), json!("ugc-net"));
        spec.insert("cycle_or_stage".into(), json!("June 2024 Cycle"));
        spec.insert("exam_year".into(), json!(2024));
        spec.insert("jurisdiction_level".into(), json!("union"));
        spec.insert("jurisdiction".into(), json!("Union of India"));
        spec.insert("authority".into(), json!("National Testing Agency"));
        spec.insert("authority_key".into(), json!("nta"));
        spec.insert("authority_type".into(), json!("central_testing_agency"));
        spec.insert("exam_category".into(), json!("teaching_and_faculty"));
        spec.insert("disruption_type".into(), json!(disruption_type));
        spec.insert("disruption_reason_category".into(), json!(reason));
        spec.insert(
            "students_took_exam_before_cancellation".into(),
            json!(sat),
        );
        spec.insert("scheduled_date".into(), json!("2024-06-18"));
        spec.insert("actual_or_event_date".into(), json!("2024-06-19"));
        spec.insert("delay_days".into(), json!(0));
        spec.insert("affected_candidates_count".into(), json!(908580));
        spec.insert(
            "affected_candidates_basis".into(),
            json!("Official NTA press release"),
        );
        spec.insert(
            "schedule_summary".into(),
            json!("Scheduled to be conducted on 18 June 2024 across India."),
        );
        spec.insert(
            "schedule_document_ref".into(),
            json!("NTA Public Notice dated 15.06.2024"),
        );
        spec.insert(
            "outcome_summary".into(),
            json!("Official conduct update published by authority."),
        );
        spec.insert(
            "outcome_document_ref".into(),
            json!("Ministry Press Release dated 19.06.2024"),
        );
        spec.insert(
            "schedule_evidence_tokens".into(),
            json!(["UGC-NET", "18.06.2024"]),
        );
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "19.06.2024"]),
        );
        spec.insert("is_anchor_case".into(), json!(true));
        spec
    }

    fn page_rec(doc: &str, text: &str, extra_sha: Option<(&str, &str)>) -> Record {
        let mut rec = Map::new();
        rec.insert("page".into(), json!(1));
        rec.insert("raw_text".into(), json!(text));
        if !doc.is_empty() {
            rec.insert("document".into(), json!(doc));
        }
        if let Some((k, v)) = extra_sha {
            rec.insert(k.into(), json!(v));
        }
        rec
    }

    #[test]
    fn reclassifies_delayed_with_withdrawal_evidence_to_cancelled_before_conduct() {
        let mut spec = base_spec("delayed", "administrative_or_logistical", false);
        spec.insert("secondary_role".into(), json!("outcome_document"));
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["stands withdrawn", "19.06.2024"]),
        );

        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        ctx.insert(
            "retrieval_url".into(),
            json!("https://nta.ac.in/schedule.pdf"),
        );
        ctx.insert(
            "secondary_url".into(),
            json!("https://nta.ac.in/withdrawal.pdf"),
        );

        let records = vec![
            page_rec(
                "primary",
                "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across centres.",
                None,
            ),
            page_rec(
                "secondary",
                "Notice dated 19.06.2024: The UGC-NET recruitment notification stands withdrawn with immediate effect prior to conduct.",
                None,
            ),
        ];

        let out = run_p9(&records, &ctx).expect("run_p9 succeeds");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.unevaluable_count, 0);
        let lead = &out.leads[0];
        assert_eq!(lead.rule_triggered, "P9-CANCELLED-BEFORE-CONDUCT");
        assert_eq!(
            lead.anomaly_metrics.get("disruption_type"),
            Some(&json!("cancelled_before_conduct"))
        );
        assert_eq!(
            lead.anomaly_metrics.get("declared_disruption_type"),
            Some(&json!("delayed"))
        );
        assert_eq!(
            lead.anomaly_metrics.get("label_conflict_detected"),
            Some(&json!(true))
        );
        let rules: Vec<&str> = lead
            .anomaly_metrics
            .get("triggered_rules")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        assert!(rules.contains(&"P9-LABEL-EVIDENCE-CONFLICT"));
    }

    #[test]
    fn fails_closed_when_flawless_conduct_conflicts_with_disruption_evidence() {
        let mut spec = base_spec("flawless_conduct", "none_flawless", false);
        spec.insert("secondary_role".into(), json!("outcome_document"));
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "19.06.2024"]),
        );

        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));

        let records = vec![
            page_rec(
                "primary",
                "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across India.",
                None,
            ),
            page_rec(
                "secondary",
                "Press Release dated 19.06.2024: The UGC-NET examination is cancelled and will be conducted afresh.",
                None,
            ),
        ];

        let out = run_p9(&records, &ctx).expect("run_p9 succeeds");
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("disruption_label_evidence_conflict"))
        );
    }

    #[test]
    fn negated_disruption_phrase_does_not_conflict_with_flawless_conduct() {
        let mut spec = base_spec("flawless_conduct", "none_flawless", false);
        spec.insert("secondary_role".into(), json!("outcome_document"));
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["UGC-NET", "19.06.2024"]),
        );

        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));

        let records = vec![
            page_rec(
                "primary",
                "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across India.",
                None,
            ),
            page_rec(
                "secondary",
                "Clarification dated 19.06.2024: The UGC-NET examination was not cancelled and was conducted smoothly without any disruption.",
                None,
            ),
        ];

        let out = run_p9(&records, &ctx).expect("run_p9 succeeds");
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 1);
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(
            out.engine_meta.get("verdict"),
            Some(&json!("cleared_flawless_conduct"))
        );
    }

    #[test]
    fn fails_closed_on_primary_and_secondary_sha256_mismatch_and_digest_flag() {
        let spec = base_spec("cancelled_after_conduct", "paper_integrity_compromise", true);

        // 1. digest_verified == false
        let mut ctx1 = Map::new();
        ctx1.insert(
            "auditing_government_exams".into(),
            Value::Object(spec.clone()),
        );
        ctx1.insert("digest_verified".into(), json!(false));
        let recs = vec![page_rec(
            "primary",
            "UGC-NET scheduled 18.06.2024 and cancelled on 19.06.2024 after integrity review.",
            None,
        )];
        let out1 = run_p9(&recs, &ctx1).expect("run_p9 succeeds");
        assert_eq!(out1.unevaluable_count, 1);
        assert_eq!(
            out1.engine_meta.get("reason"),
            Some(&json!("digest_verification_failed"))
        );

        // 2. primary record-level SHA mismatch
        let mut ctx2 = Map::new();
        ctx2.insert(
            "auditing_government_exams".into(),
            Value::Object(spec.clone()),
        );
        ctx2.insert("expected_sha256".into(), json!("aaa111"));
        let recs2 = vec![page_rec(
            "primary",
            "UGC-NET scheduled 18.06.2024 and cancelled on 19.06.2024 after integrity review.",
            Some(("observed_sha256", "bbb222")),
        )];
        let out2 = run_p9(&recs2, &ctx2).expect("run_p9 succeeds");
        assert_eq!(out2.unevaluable_count, 1);
        assert_eq!(
            out2.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );

        // 3. secondary record-level SHA mismatch
        let mut ctx3 = Map::new();
        ctx3.insert("auditing_government_exams".into(), Value::Object(spec));
        ctx3.insert("secondary_expected_sha256".into(), json!("ccc333"));
        let recs3 = vec![
            page_rec(
                "primary",
                "UGC-NET scheduled 18.06.2024 across centres in India.",
                None,
            ),
            page_rec(
                "secondary",
                "UGC-NET cancellation notice dated 19.06.2024 following integrity alert.",
                Some(("secondary_sha256", "ddd444")),
            ),
        ];
        let out3 = run_p9(&recs3, &ctx3).expect("run_p9 succeeds");
        assert_eq!(out3.unevaluable_count, 1);
        assert_eq!(
            out3.engine_meta.get("reason"),
            Some(&json!("secondary_sha256_mismatch"))
        );
    }

    #[test]
    fn word_boundary_prevents_substring_false_matches() {
        assert!(match_token_in_norm("net", "ugc-net examination").is_some());
        assert!(match_token_in_norm("net", "internet portal notice").is_none());
        assert!(match_token_in_norm("paper i", "paper ii answer key").is_none());
        assert!(match_token_in_norm("paper i", "paper i answer key").is_some());
        assert!(match_token_in_norm("2024", "id 20240 issued").is_none());
        assert!(match_token_in_norm("18.06.2024", "dated 18.06.2024 notice").is_some());
    }

    #[test]
    fn flawless_conduct_separates_conduct_date_from_post_conduct_notice_date() {
        let mut spec = base_spec("flawless_conduct", "none_flawless", false);
        spec.insert("scheduled_date".into(), json!("2025-04-07"));
        spec.insert("actual_or_event_date".into(), json!("2025-05-15"));
        spec.insert("delay_days".into(), json!(0));
        spec.insert(
            "schedule_evidence_tokens".into(),
            json!(["07.04.2025", "interview"]),
        );
        spec.insert(
            "outcome_evidence_tokens".into(),
            json!(["15.05.2025", "selected candidates"]),
        );
        let mut ctx = Map::new();
        ctx.insert("auditing_government_exams".into(), Value::Object(spec));
        let recs = vec![page_rec(
            "primary",
            "Public Service Commission notice dated 15.05.2025: Following the interview held on 07.04.2025 as scheduled, the list of selected candidates is published.",
            None,
        )];
        let out = run_p9(&recs, &ctx).expect("run_p9 succeeds");
        assert_eq!(out.cleared_count, 1);
        assert_eq!(out.engine_meta.get("conduct_date"), Some(&json!("2025-04-07")));
        assert_eq!(
            out.engine_meta.get("outcome_publication_date"),
            Some(&json!("2025-05-15"))
        );
        let summary = out
            .engine_meta
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            summary.contains("confirmed conducted on 2025-04-07")
                && summary.contains("post-conduct notice dated 2025-05-15"),
            "clearance summary must not report notice date as conduct date: {summary}"
        );
        assert!(!summary.contains("conducted as scheduled on 2025-05-15"));
    }
}
