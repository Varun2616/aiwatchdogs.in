//! P6: Parliament's To-Do List — formal ministerial assurances audit on Digital Sansad records.
//!
//! Deterministically verifies Lok Sabha and Rajya Sabha Government Assurance records
//! (and optional pinned Question Answer PDFs or Rajya Sabha Implementation Report PDFs):
//! - Exact assurance ID priority (`oassuNo` / `assuNo`) strictly before any fallback.
//! - Forbids fallback rows carrying conflicting IDs; enforces House, Lok Sabha number, and `SQ`/`USQ` consistency.
//! - Guards `"inf"`/`"nan"` numeric parsing and validates `irUrl`/`secondary_url`/`portal_url`/`retrieval_url` via `validate_safe_http_url_opts`.
//! - Fails closed as `unevaluable` on negative durations (`chronology_error`), unloaded IR PDFs, unknown statuses, or failed digest verification.

use std::sync::LazyLock;

use aiwatchdogs_core::models::{AuditLead, Citation, Severity};
use aiwatchdogs_core::safety::{
    sanitize_external_neutrality_text, scan_forbidden_terms, scrub_pii,
};
use chrono::{Datelike, NaiveDate};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_reason_for_code, parse_rfc3339_date_ist, slice_scrubbed_char_window,
    truncate_scrubbed_then_neutralize, validate_safe_citation_url,
};
use crate::{Context, EngineError, EngineOutput, Record};

pub const PARLIAMENTS_TO_DO_LIST_PROJECT_SLUG: &str = "parliaments-to-do-list";
pub const PARLIAMENTS_TO_DO_LIST_METHODOLOGY: &str = "P6";

pub const PARLIAMENTARY_NORM_DAYS: i64 = 90;
pub const HIGH_PENDING_DAYS: i64 = 180;
pub const CRITICAL_PENDING_DAYS: i64 = 365;
pub const FULFILLMENT_DELAY_DAYS: i64 = 180;
pub const SEVERE_FULFILLMENT_DELAY_DAYS: i64 = 365;
pub const MIN_READABLE_PDF_CHARS: usize = 40;

static MULTI_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("valid static regex"));
static CTRL_CHARS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f]+").expect("valid static regex"));
static NON_ALNUM_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9\s]+").expect("valid static regex"));
static MINISTRY_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:ministry|department)\s+of\s+").expect("valid static regex"));
static LS_IMP_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(\d{1,2})[./-](\d{1,2})[./-](20\d{2})\s*$").expect("valid static regex")
});
static ANY_ISO_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(20\d{2})-(\d{2})-(\d{2})\b").expect("valid static regex"));
static REMARKS_FULFILMENT_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:laid(?:\s+on|\s+before\s+(?:the\s+)?(?:house|lok\s+sabha|rajya\s+sabha))?|fulfil(?:led|ment)(?:\s+(?:on|report|date))?|implement(?:ed|ation)(?:\s+(?:on|report|statement|dated))?|complied(?:\s+on)?|action\s+taken(?:\s+on)?|reply\s+(?:dated|on)|dropped(?:\s+on)?|closed(?:\s+on)?|disposed(?:\s+on)?)\b[^\n.;]{0,40}?(?:(\d{1,2})[./-](\d{1,2})[./-](20\d{2})|(20\d{2})-(\d{2})-(\d{2}))",
    )
    .expect("valid static regex")
});
static MINISTER_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)ANSWER[\s\S]{0,260}?\(\s*((?:SHRI|SMT\.?|SHRIMATI|DR\.?|PROF\.?|MS\.?|MR\.?|KM\.?|KUMARI|SUSHRI)\s+[A-Za-z][A-Za-z.\s'\-]{2,80}?)\s*\)",
    )
    .expect("valid static regex")
});
static IR_FULFILMENT_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:laid\s+on|fulfilled\s+on|date\s+of\s+(?:fulfilment|fulfillment|implementation)|implementation\s+report\s*(?:dated|on)?)[^\n]{0,40}?(?:(\d{1,2})[./-](\d{1,2})[./-](20\d{2})|(20\d{2})-(\d{2})-(\d{2}))",
    )
    .expect("valid static regex")
});
static IR_SECTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:action\s+taken|how\s+fulfilled|fulfilment\s+details|implementation\s+(?:report|details|status)|status\s+of\s+implementation|reply\s+of\s+the\s+ministry|in\s+pursuance\s+of|the\s+assurance\s+has\s+been\s+fulfilled)",
    )
    .expect("valid static regex")
});
static EOFFICE_FULL_STAMP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b\d{4,10}/20\d{2}/[^\n]{2,80}?\s+\d{1,4}\s+)?File\s+No\.?\s+[A-Z0-9][A-Za-z0-9./\-()\s]{3,140}?\(Computer\s+No\.?\s*\d+\)\s*Generated\s+from\s+eOffice\s+by\s+.{2,240}?\bon\s+\d{1,2}[./-]\d{1,2}[./-]20\d{2}(?:\s+\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM))?",
    )
    .expect("valid static regex")
});
static EOFFICE_GENERATED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\bGenerated\s+from\s+eOffice\s+by\s+.{2,240}?\bon\s+\d{1,2}[./-]\d{1,2}[./-]20\d{2}(?:\s+\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM))?",
    )
    .expect("valid static regex")
});
static EOFFICE_FILE_NO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\bFile\s+No\.?\s+[A-Z0-9][A-Za-z0-9./\-()\s]{3,140}?\(Computer\s+No\.?\s*\d+\)",
    )
    .expect("valid static regex")
});
static EOFFICE_RECEIPT_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*\d{4,10}/20\d{2}/[^\n]{2,80}\s*$").expect("valid static regex")
});
static BARE_PAGE_NUM_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\d{1,4}\s*$").expect("valid static regex"));
static ALPHA_4_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z]{4,}").expect("valid static regex"));
static SUBJ_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9]{4,}").expect("valid static regex"));
static ANSWER_HEADING_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)ANSWER").expect("valid static regex"));

const DEPT_WITHOUT_MINISTRY_PREFIX: &[&str] = &["atomic energy", "space"];

const STANDALONE_AUTHORITIES: &[&str] = &[
    "prime minister's office",
    "prime ministers office",
    "cabinet secretariat",
    "niti aayog",
    "president's secretariat",
    "vice-president's secretariat",
    "lok sabha secretariat",
    "rajya sabha secretariat",
];

const BENIGN_EXPLANATIONS: &[&str] = &[
    "The Committee on Government Assurances (Lok Sabha Rule 323 / Rajya Sabha Rule 211A) routinely grants extensions when fulfillment requires Detailed Project Reports (DPRs), inter-ministerial consultation, state-government inputs, or land acquisition.",
    "A ministry may have transmitted an Implementation Report via the Ministry of Parliamentary Affairs (OAMS) portal that is awaiting tabling in the next parliamentary session or Digital Sansad register sync.",
    "Scanned Implementation Report PDFs or bare Implementation Statement references reflect legacy document digitization formats rather than the absence of an underlying reply laid on the Table of the House.",
];

fn neutral_text(text: &str) -> String {
    sanitize_external_neutrality_text(text)
}

fn is_non_empty_val(val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        _ => true,
    }
}

fn first_non_empty_val<'a>(map: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter()
        .find_map(|k| map.get(*k).filter(|v| is_non_empty_val(v)))
}

fn val_to_str(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => if *b { "True" } else { "False" }.to_string(),
        Some(other) => other.to_string(),
    }
}

fn clean_parliament_text(text: &str, max_len: Option<usize>) -> String {
    let no_ctrl = CTRL_CHARS_RE.replace_all(text, " ");
    let compact = MULTI_SPACE_RE.replace_all(&no_ctrl, " ").trim().to_string();
    if compact.is_empty() {
        return String::new();
    }
    let processed = match max_len {
        Some(ml) => truncate_scrubbed_then_neutralize(&compact, ml, true),
        None => neutral_text(&scrub_pii(&compact)),
    };
    MULTI_SPACE_RE
        .replace_all(&processed, " ")
        .trim()
        .to_string()
}

fn canonical_ministry_key(name: &str) -> String {
    let spaced = MULTI_SPACE_RE
        .replace_all(&name.replace('&', " and "), " ")
        .trim()
        .to_lowercase();
    let no_pfx = MINISTRY_PREFIX_RE.replace(&spaced, "");
    let alnum = NON_ALNUM_SPACE_RE.replace_all(&no_pfx, " ");
    let collapsed = MULTI_SPACE_RE.replace_all(&alnum, " ").trim().to_string();
    collapsed.replace(' ', "-").chars().take(80).collect()
}

fn format_ministry_entity(ministry: &str) -> String {
    let cleaned = clean_parliament_text(ministry, Some(140));
    if cleaned.is_empty() {
        return "Union Ministry (Government of India)".to_string();
    }
    let low = cleaned.to_lowercase();
    if low.starts_with("ministry of ") || low.starts_with("department of ") {
        return cleaned;
    }
    if DEPT_WITHOUT_MINISTRY_PREFIX.contains(&low.as_str()) {
        return format!("Department of {cleaned}");
    }
    if STANDALONE_AUTHORITIES.contains(&low.as_str())
        || low.contains("secretariat")
        || low.contains("office")
    {
        return cleaned;
    }
    format!("Ministry of {cleaned}")
}

fn normalize_recorded_status(raw_status: &str) -> String {
    let text = MULTI_SPACE_RE
        .replace_all(raw_status, " ")
        .trim()
        .to_uppercase();
    if text.is_empty() {
        return "unknown".to_string();
    }
    // Check partly-implemented and dropped BEFORE substring "PENDING" so statuses like
    // "PARTLY IMPLEMENTED (PENDING)" or "DROPPED (PENDING CONFIRMATION)" are classified accurately.
    if matches!(
        text.as_str(),
        "PARTLY IMPLEMENTED" | "PIMP" | "PARTIALLY IMPLEMENTED" | "PARTLY FULFILLED" | "PARTIAL"
    ) || (text.contains("PART")
        && (text.contains("IMPL") || text.contains("FULF"))
        && !text.contains("NOT PART"))
    {
        return "partly_implemented".to_string();
    }
    if matches!(text.as_str(), "DROPPED" | "DROP" | "DRP")
        || (text.contains("DROP") && !text.contains("NOT DROP"))
    {
        return "dropped".to_string();
    }
    if matches!(
        text.as_str(),
        "FULLY IMPLEMENTED" | "FIMP" | "IMPLEMENTED" | "FULFILLED" | "FULLY FULFILLED"
    ) {
        return "fully_implemented".to_string();
    }
    if text == "PENDING"
        || text == "P"
        || (text.contains("PENDING") && !text.contains("NOT PENDING"))
    {
        return "pending".to_string();
    }
    let fallback = NON_ALNUM_SPACE_RE
        .replace_all(&text.to_lowercase(), "_")
        .replace(' ', "_")
        .trim_matches('_')
        .to_string();
    if fallback.is_empty() {
        "unknown".to_string()
    } else {
        fallback
    }
}

fn parse_parliament_date(val: Option<&Value>) -> Option<NaiveDate> {
    let raw = val_to_str(val).trim().to_string();
    if raw.is_empty()
        || matches!(
            raw.to_lowercase().as_str(),
            "null" | "none" | "na" | "n/a" | "-" | "--"
        )
    {
        return None;
    }
    if let Some(ist_dt) = parse_rfc3339_date_ist(&raw) {
        return Some(ist_dt);
    }
    let head = raw
        .split('T')
        .next()
        .unwrap_or(&raw)
        .split(' ')
        .next()
        .unwrap_or(&raw)
        .trim();
    for fmt in [
        "%Y-%m-%d", "%d/%m/%Y", "%d.%m.%Y", "%d-%m-%Y", "%d-%b-%Y", "%d/%b/%Y",
    ] {
        if let Ok(dt) = NaiveDate::parse_from_str(head, fmt) {
            return Some(dt);
        }
    }
    for fmt in ["%d %b %Y", "%d %B %Y"] {
        if let Ok(dt) = NaiveDate::parse_from_str(&raw, fmt) {
            return Some(dt);
        }
    }
    None
}

fn parse_ls_imp_record_no(val: Option<&Value>) -> (Option<String>, Option<NaiveDate>) {
    let raw = val_to_str(val).trim().to_string();
    if raw.is_empty()
        || matches!(
            raw.to_lowercase().as_str(),
            "null" | "none" | "na" | "n/a" | "-"
        )
    {
        return (None, None);
    }
    if let Some(caps) = LS_IMP_DATE_RE.captures(&raw) {
        let d = caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok());
        let mo = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
        let y = caps.get(3).and_then(|m| m.as_str().parse::<i32>().ok());
        let dt = match (y, mo, d) {
            (Some(yr), Some(m), Some(day)) => NaiveDate::from_ymd_opt(yr, m, day),
            _ => None,
        };
        return (Some(raw), dt);
    }
    if let Some(caps) = ANY_ISO_DATE_RE.captures(&raw) {
        let y = caps.get(1).and_then(|m| m.as_str().parse::<i32>().ok());
        let mo = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
        let d = caps.get(3).and_then(|m| m.as_str().parse::<u32>().ok());
        let dt = match (y, mo, d) {
            (Some(yr), Some(m), Some(day)) => NaiveDate::from_ymd_opt(yr, m, day),
            _ => None,
        };
        return (Some(raw), dt);
    }
    (Some(raw), None)
}

fn parse_remarks_date(remarks: Option<&str>, promise_dt: Option<NaiveDate>) -> Option<NaiveDate> {
    let raw = remarks?.trim();
    if raw.is_empty() {
        return None;
    }
    for caps in REMARKS_FULFILMENT_DATE_RE.captures_iter(raw) {
        let candidate = if caps.get(1).is_some() {
            let d = caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok());
            let mo = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
            let y = caps.get(3).and_then(|m| m.as_str().parse::<i32>().ok());
            match (y, mo, d) {
                (Some(yr), Some(m), Some(day)) => NaiveDate::from_ymd_opt(yr, m, day),
                _ => None,
            }
        } else {
            let y = caps.get(4).and_then(|m| m.as_str().parse::<i32>().ok());
            let mo = caps.get(5).and_then(|m| m.as_str().parse::<u32>().ok());
            let d = caps.get(6).and_then(|m| m.as_str().parse::<u32>().ok());
            match (y, mo, d) {
                (Some(yr), Some(m), Some(day)) => NaiveDate::from_ymd_opt(yr, m, day),
                _ => None,
            }
        };
        if let Some(dt) = candidate {
            if promise_dt.is_some_and(|pd| dt == pd) {
                continue;
            }
            return Some(dt);
        }
    }
    None
}

fn indian_fy_from_date(dt: Option<NaiveDate>, fallback_session: &str) -> String {
    if let Some(d) = dt {
        let fy_start = if d.month() >= 4 {
            d.year()
        } else {
            d.year() - 1
        };
        return format!("FY {fy_start}-{:02}", (fy_start + 1).rem_euclid(100));
    }
    if !fallback_session.is_empty() {
        return format!("Session {fallback_session}");
    }
    "Unspecified".to_string()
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

fn title_case_person(raw: &str) -> String {
    let cleaned = MULTI_SPACE_RE.replace_all(raw, " ").trim().to_string();
    if cleaned
        .chars()
        .filter(|c| c.is_alphabetic())
        .all(char::is_uppercase)
    {
        title_case(&cleaned)
    } else {
        cleaned
    }
}

fn extract_minister_from_pdf(pdf_pages: &[Record]) -> Option<String> {
    let combined = pdf_pages
        .iter()
        .take(3)
        .map(|p| {
            first_non_empty_val(p, &["raw_text", "text"])
                .and_then(Value::as_str)
                .unwrap_or("")
        })
        .collect::<Vec<_>>()
        .join("\n");
    if combined.trim().is_empty() {
        return None;
    }
    let m = MINISTER_HEADER_RE.captures(&combined)?.get(1)?;
    let name = title_case_person(m.as_str());
    let clean = clean_parliament_text(&name, Some(120));
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn extract_question_pdf_excerpt(pdf_pages: &[Record], subject: &str) -> (u32, String, usize) {
    if pdf_pages.is_empty() {
        return (1, String::new(), 0);
    }
    let mut total_chars = 0_usize;
    let mut answer_match: Option<(u32, String)> = None;
    let mut subject_fallback: Option<(u32, String)> = None;
    let mut first_nonempty: Option<(u32, String)> = None;
    let subj_tokens: Vec<String> = SUBJ_TOKEN_RE
        .find_iter(subject)
        .take(6)
        .map(|m| m.as_str().to_lowercase())
        .collect();

    for (i, rec) in pdf_pages.iter().enumerate() {
        let idx = (i + 1) as u32;
        let page_num = rec
            .get("page")
            .and_then(|v| v.as_u64())
            .and_then(|p| u32::try_from(p).ok())
            .filter(|&p| p > 0)
            .unwrap_or(idx);
        let raw_txt = first_non_empty_val(rec, &["raw_text", "text"])
            .and_then(Value::as_str)
            .unwrap_or("");
        let compact = MULTI_SPACE_RE.replace_all(raw_txt, " ").trim().to_string();
        total_chars += compact.chars().count();
        if compact.is_empty() {
            continue;
        }
        let scrubbed = scrub_pii(&compact);
        if first_nonempty.is_none() {
            first_nonempty = Some((page_num, slice_scrubbed_char_window(&scrubbed, 0, 380)));
        }
        if answer_match.is_none() {
            if let Some(m) = ANSWER_HEADING_RE.find(&scrubbed) {
                answer_match = Some((
                    page_num,
                    slice_scrubbed_char_window(&scrubbed[m.start()..], 0, 380),
                ));
                continue;
            }
        }
        if subject_fallback.is_none() && !subj_tokens.is_empty() {
            let low = scrubbed.to_lowercase();
            if subj_tokens.iter().any(|tok| low.contains(tok)) {
                subject_fallback = Some((page_num, slice_scrubbed_char_window(&scrubbed, 0, 380)));
            }
        }
    }

    let (best_page, best_text) = answer_match
        .or(subject_fallback)
        .or(first_nonempty)
        .unwrap_or((1, String::new()));

    (
        best_page,
        clean_parliament_text(&best_text, Some(360)),
        total_chars,
    )
}

fn strip_eoffice_stamps(page_text: &str) -> String {
    if page_text.trim().is_empty() {
        return String::new();
    }
    let mut stripped_lines: Vec<String> = Vec::new();
    let mut had_eoffice = false;
    for line in page_text.lines() {
        if EOFFICE_RECEIPT_LINE_RE.is_match(line) {
            had_eoffice = true;
            continue;
        }
        let s1 = EOFFICE_FULL_STAMP_RE.replace_all(line, " ");
        let s2 = EOFFICE_GENERATED_RE.replace_all(&s1, " ");
        let s3 = EOFFICE_FILE_NO_RE.replace_all(&s2, " ");
        if s3.as_ref() != line {
            had_eoffice = true;
        }
        stripped_lines.push(s3.into_owned());
    }
    if had_eoffice {
        stripped_lines.retain(|ln| !BARE_PAGE_NUM_LINE_RE.is_match(ln));
    }
    let joined = MULTI_SPACE_RE
        .replace_all(&stripped_lines.join(" "), " ")
        .trim()
        .to_string();
    let c1 = EOFFICE_FULL_STAMP_RE.replace_all(&joined, " ");
    let c2 = EOFFICE_GENERATED_RE.replace_all(&c1, " ");
    let c3 = EOFFICE_FILE_NO_RE.replace_all(&c2, " ");
    if c3.as_ref() != joined {
        had_eoffice = true;
    }
    let collapsed = MULTI_SPACE_RE.replace_all(&c3, " ").trim().to_string();
    if had_eoffice && BARE_PAGE_NUM_LINE_RE.is_match(&collapsed) {
        return String::new();
    }
    collapsed
}

fn extract_ir_pdf_summary(
    pdf_pages: &[Record],
) -> (&'static str, usize, usize, String, Option<NaiveDate>) {
    let num_pages = pdf_pages.len();
    if num_pages == 0 {
        return ("ir_pdf_empty", 0, 0, String::new(), None);
    }

    let mut cleaned_pages: Vec<String> = Vec::new();
    let mut total_chars = 0_usize;
    for rec in pdf_pages {
        let txt = first_non_empty_val(rec, &["raw_text", "text"])
            .and_then(Value::as_str)
            .unwrap_or("");
        let compact = strip_eoffice_stamps(txt);
        total_chars += compact.chars().count();
        if !compact.is_empty() {
            cleaned_pages.push(compact);
        }
    }

    if total_chars < MIN_READABLE_PDF_CHARS {
        return (
            "scanned_ir_pdf_no_text_layer",
            num_pages,
            total_chars,
            String::new(),
            None,
        );
    }

    let combined = cleaned_pages.join(" ");
    let mut extracted_date: Option<NaiveDate> = None;
    if let Some(caps) = IR_FULFILMENT_DATE_RE.captures(&combined) {
        if let (Some(d), Some(mo), Some(y)) = (caps.get(1), caps.get(2), caps.get(3)) {
            if let (Ok(yr), Ok(m), Ok(day)) = (
                y.as_str().parse::<i32>(),
                mo.as_str().parse::<u32>(),
                d.as_str().parse::<u32>(),
            ) {
                extracted_date = NaiveDate::from_ymd_opt(yr, m, day);
            }
        } else if let (Some(y), Some(mo), Some(d)) = (caps.get(4), caps.get(5), caps.get(6)) {
            if let (Ok(yr), Ok(m), Ok(day)) = (
                y.as_str().parse::<i32>(),
                mo.as_str().parse::<u32>(),
                d.as_str().parse::<u32>(),
            ) {
                extracted_date = NaiveDate::from_ymd_opt(yr, m, day);
            }
        }
    }

    let scrubbed_combined = scrub_pii(&combined);
    let snippet = if let Some(m_sec) = IR_SECTION_RE.find(&scrubbed_combined) {
        let char_start = scrubbed_combined[..m_sec.start()].chars().count();
        slice_scrubbed_char_window(&scrubbed_combined, char_start, char_start + 420)
    } else {
        slice_scrubbed_char_window(&scrubbed_combined, 0, 420)
    };

    (
        "readable_ir_pdf",
        num_pages,
        total_chars,
        clean_parliament_text(&snippet, Some(380)),
        extracted_date,
    )
}

fn unwrap_possible_json_records(records: &[Record]) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    for rec in records {
        let mut unwrapped = false;
        let has_direct = [
            "assuNo",
            "oassuNo",
            "textOfAssurance",
            "extent",
            "page",
            "raw_text",
        ]
        .iter()
        .any(|k| rec.contains_key(*k));
        if !has_direct {
            for key in [
                "records",
                "data",
                "items",
                "assurances",
                "content",
                "listOfAssurances",
                "rows",
            ] {
                if let Some(Value::Array(arr)) = rec.get(key) {
                    let objs: Vec<Record> =
                        arr.iter().filter_map(|x| x.as_object().cloned()).collect();
                    if !objs.is_empty() {
                        out.extend(objs);
                        unwrapped = true;
                        break;
                    }
                }
            }
        }
        if !unwrapped {
            out.push(rec.clone());
        }
    }
    out
}

pub(crate) fn split_primary_and_secondary(
    records: &[Record],
) -> (Vec<Record>, Vec<Record>, Option<String>) {
    let mut primary: Vec<Record> = Vec::new();
    let mut secondary: Vec<Record> = Vec::new();
    let mut sec_sha: Option<String> = None;

    for rec in unwrap_possible_json_records(records) {
        let doc_tag = val_to_str(rec.get("document")).trim().to_lowercase();
        let is_pdf_row = rec.contains_key("page")
            && (rec.contains_key("raw_text") || rec.contains_key("text"))
            && !["assuNo", "oassuNo", "textOfAssurance", "extent"]
                .iter()
                .any(|k| rec.contains_key(*k));

        if doc_tag == "secondary" || (doc_tag != "primary" && is_pdf_row) {
            if sec_sha.is_none() {
                if let Some(s) = non_empty_sha_lower(first_non_empty_val(
                    &rec,
                    &["secondary_sha256", "observed_sha256", "sha256"],
                )) {
                    sec_sha = Some(s);
                }
            }
            secondary.push(rec);
        } else {
            primary.push(rec);
        }
    }
    (primary, secondary, sec_sha)
}

fn norm_ref(val: Option<&Value>) -> String {
    MULTI_SPACE_RE
        .replace_all(&val_to_str(val), "")
        .trim()
        .to_uppercase()
}

fn norm_qtype(val: Option<&Value>) -> String {
    let s = MULTI_SPACE_RE
        .replace_all(&val_to_str(val), " ")
        .trim()
        .to_uppercase();
    if s.is_empty() {
        return String::new();
    }
    if matches!(s.as_str(), "SQ" | "STARRED" | "STARRED QUESTION" | "S") || s.starts_with("STARRED")
    {
        return "SQ".to_string();
    }
    if matches!(
        s.as_str(),
        "USQ" | "UNSTARRED" | "UNSTARRED QUESTION" | "U" | "US"
    ) || s.starts_with("UNSTARRED")
    {
        return "USQ".to_string();
    }
    s
}

fn safe_http_url(val: Option<&Value>) -> Option<String> {
    validate_safe_citation_url(&val_to_str(val))
}

fn non_empty_sha_lower(val: Option<&Value>) -> Option<String> {
    let s = val_to_str(val).trim().to_lowercase();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn is_placeholder_extension_text(s: &str) -> bool {
    let low = s.trim().to_lowercase();
    low.is_empty()
        || matches!(
            low.as_str(),
            "null" | "none" | "na" | "n/a" | "nil" | "-" | "--" | "—" | "–" | "not applicable"
        )
}

fn extract_int_opt(val: Option<&Value>) -> i64 {
    let Some(v) = val else {
        return 0;
    };
    if matches!(
        v,
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_)
    ) {
        return 0;
    }
    let parsed_opt = match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                trimmed.parse::<f64>().ok()
            }
        }
        _ => None,
    };
    match parsed_opt {
        Some(f) if f.is_finite() && f >= 0.0 && f <= (i64::MAX as f64) => f as i64,
        _ => 0,
    }
}

fn extract_positive_int_opt(val: Option<&Value>) -> Option<i64> {
    let n = extract_int_opt(val);
    (n > 0).then_some(n)
}

enum RowMatchOutcome<'a> {
    Matched(&'a Record, Vec<&'a Record>),
    AmbiguousConflict,
    NotFound,
}

fn select_matching_assurance_rows<'a>(
    primary_rows: &'a [Record],
    spec: &Map<String, Value>,
) -> RowMatchOutcome<'a> {
    if primary_rows.is_empty() {
        return RowMatchOutcome::NotFound;
    }

    let house_code = val_to_str(spec.get("house_code")).trim().to_uppercase();
    let target_ref = norm_ref(spec.get("assurance_ref"));
    let target_oassu = {
        let explicit = norm_ref(spec.get("oassu_no"));
        if !explicit.is_empty() {
            explicit
        } else {
            target_ref
                .strip_prefix("RS-")
                .unwrap_or(&target_ref)
                .to_string()
        }
    };
    let target_ls = if house_code != "RS" {
        extract_int_opt(spec.get("loksabha"))
    } else {
        0
    };
    let target_session = val_to_str(spec.get("session")).trim().to_string();
    let target_qno = val_to_str(spec.get("question_no")).trim().to_string();
    let target_qtype = norm_qtype(spec.get("question_type"));
    let target_member = MULTI_SPACE_RE
        .replace_all(&val_to_str(spec.get("member")), " ")
        .trim()
        .to_lowercase();

    let mut exact_matches: Vec<&'a Record> = Vec::new();
    let mut fallback_matches: Vec<&'a Record> = Vec::new();

    for row in primary_rows {
        let has_oassu = !norm_ref(row.get("oassuNo")).is_empty();
        let has_assu = !norm_ref(row.get("assuNo")).is_empty();
        let row_ls_num = extract_int_opt(row.get("loksabha"));
        let row_house_raw = val_to_str(first_non_empty_val(row, &["house", "house_code"]))
            .trim()
            .to_uppercase();
        let is_rs_row =
            (has_oassu && !has_assu) || matches!(row_house_raw.as_str(), "RS" | "RAJYA SABHA");
        let is_ls_row = (has_assu && !has_oassu)
            || matches!(row_house_raw.as_str(), "LS" | "LOK SABHA")
            || (!has_oassu && row_ls_num > 0);

        if house_code == "RS" || (house_code.is_empty() && is_rs_row) {
            if is_ls_row {
                continue;
            }
            let row_oassu = norm_ref(row.get("oassuNo"));
            let row_sess = val_to_str(row.get("session")).trim().to_string();
            let row_qno = val_to_str(row.get("qno")).trim().to_string();
            let row_qtype = norm_qtype(first_non_empty_val(row, &["qtype", "questionType"]));

            if (!target_oassu.is_empty() && !row_oassu.is_empty() && row_oassu == target_oassu)
                || (!target_ref.is_empty()
                    && !row_oassu.is_empty()
                    && (row_oassu == target_ref || format!("RS-{row_oassu}") == target_ref))
            {
                exact_matches.push(row);
                continue;
            }

            let has_conflicting_id =
                !row_oassu.is_empty() && (!target_oassu.is_empty() || !target_ref.is_empty());
            if !has_conflicting_id
                && !target_session.is_empty()
                && !target_qno.is_empty()
                && row_sess == target_session
                && row_qno == target_qno
                && (target_qtype.is_empty() || (!row_qtype.is_empty() && row_qtype == target_qtype))
            {
                fallback_matches.push(row);
            }
        } else {
            if is_rs_row {
                continue;
            }
            let row_assu = norm_ref(row.get("assuNo"));
            let row_ls = extract_int_opt(row.get("loksabha"));
            let row_sess = val_to_str(row.get("session")).trim().to_string();
            let row_qno = val_to_str(row.get("qno")).trim().to_string();
            let row_qtype = norm_qtype(first_non_empty_val(row, &["qtype", "questionType"]));

            if target_ls > 0 && row_ls > 0 && row_ls != target_ls {
                continue;
            }

            if !target_ref.is_empty() && !row_assu.is_empty() && row_assu == target_ref {
                exact_matches.push(row);
                continue;
            }

            let has_conflicting_id = !row_assu.is_empty() && !target_ref.is_empty();
            if !has_conflicting_id
                && !target_session.is_empty()
                && !target_qno.is_empty()
                && row_sess == target_session
                && row_qno == target_qno
                && (target_ls == 0 || row_ls == 0 || row_ls == target_ls)
                && (target_qtype.is_empty() || (!row_qtype.is_empty() && row_qtype == target_qtype))
            {
                fallback_matches.push(row);
            }
        }
    }

    let used_fallback = exact_matches.is_empty();
    let matched = if !used_fallback {
        exact_matches
    } else {
        fallback_matches
    };
    if matched.is_empty() {
        return RowMatchOutcome::NotFound;
    }

    let mut ranked: Vec<(f64, usize, &'a Record)> = matched
        .iter()
        .enumerate()
        .map(|(idx, &r)| {
            let mut score = 0.0_f64;
            let rmem = MULTI_SPACE_RE
                .replace_all(&val_to_str(r.get("member")), " ")
                .trim()
                .to_lowercase();
            if !target_member.is_empty() && !rmem.is_empty() {
                if rmem == target_member {
                    score += 20.0;
                } else if rmem.contains(&target_member) || target_member.contains(&rmem) {
                    score += 10.0;
                }
            }
            let txt = val_to_str(first_non_empty_val(
                r,
                &["textOfAssurance", "extent", "assuranceText"],
            ));
            let txt_trimmed = txt.trim();
            if !txt_trimmed.is_empty() {
                score += 5.0;
                if ALPHA_4_RE.is_match(txt_trimmed) {
                    score += 3.0;
                }
                score += (txt_trimmed.chars().count().min(600) as f64) / 601.0;
            }
            (-score, idx, r)
        })
        .collect();
    ranked.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    // Fail closed if duplicate exact-ID rows carry conflicting known statuses, or if
    // fallback matching produced a tied top tier across rows with conflicting statuses.
    if ranked.len() > 1 {
        let has_conflicting_tie = if !used_fallback {
            let mut seen_status: Option<String> = None;
            ranked.iter().any(|&(_, _, rec)| {
                let st = normalize_recorded_status(&val_to_str(rec.get("status")));
                if st == "unknown" {
                    return false;
                }
                match &seen_status {
                    None => {
                        seen_status = Some(st);
                        false
                    }
                    Some(prev) => prev != &st,
                }
            })
        } else {
            let top_tier = (-ranked[0].0).floor();
            let mut seen_status: Option<String> = None;
            ranked.iter().any(|&(ns, _, rec)| {
                if ((-ns).floor() - top_tier).abs() >= 1e-9 {
                    return false;
                }
                let st = normalize_recorded_status(&val_to_str(rec.get("status")));
                if st == "unknown" {
                    return false;
                }
                match &seen_status {
                    None => {
                        seen_status = Some(st);
                        false
                    }
                    Some(prev) => prev != &st,
                }
            })
        };
        if has_conflicting_tie {
            return RowMatchOutcome::AmbiguousConflict;
        }
    }
    let best = ranked[0].2;
    RowMatchOutcome::Matched(best, matched)
}

fn evaluate_assurance(
    recorded_status: &str,
    days_elapsed: Option<i64>,
    fulfillment_days: Option<i64>,
    extensions_count: i64,
    followup_text_status: &str,
) -> (bool, Vec<String>, &'static str, &'static str, Severity) {
    if recorded_status == "pending" {
        if let Some(de) = days_elapsed {
            if de > PARLIAMENTARY_NORM_DAYS {
                let mut triggered = vec!["pending_exceeds_90d_norm".to_string()];
                if extensions_count >= 2 {
                    triggered.push("multiple_extensions_ge_2".to_string());
                }
                let severity = if de > CRITICAL_PENDING_DAYS || extensions_count >= 2 {
                    Severity::Critical
                } else if de > HIGH_PENDING_DAYS {
                    Severity::High
                } else {
                    Severity::Medium
                };
                return (
                    true,
                    triggered,
                    "overdue_pending_assurance",
                    "P6-OVERDUE-PENDING",
                    severity,
                );
            }
        }
        return (false, Vec::new(), "", "", Severity::Low);
    }

    if recorded_status == "partly_implemented" {
        let mut triggered = vec!["status_partly_implemented".to_string()];
        let severity = if days_elapsed.is_some_and(|de| de > HIGH_PENDING_DAYS) {
            triggered.push("elapsed_exceeds_180d".to_string());
            Severity::High
        } else {
            Severity::Medium
        };
        return (
            true,
            triggered,
            "partly_implemented_assurance",
            "P6-PARTLY-IMPLEMENTED",
            severity,
        );
    }

    if recorded_status == "dropped" {
        let closed_elapsed = fulfillment_days.or(days_elapsed);
        let severity = if closed_elapsed.is_some_and(|de| de > HIGH_PENDING_DAYS) {
            Severity::Medium
        } else {
            Severity::Low
        };
        return (
            true,
            vec!["dropped_without_fulfillment".to_string()],
            "dropped_without_fulfillment",
            "P6-DROPPED-ASSURANCE",
            severity,
        );
    }

    if recorded_status == "fully_implemented" {
        let mut triggered: Vec<String> = Vec::new();
        if fulfillment_days.is_some_and(|fd| fd > FULFILLMENT_DELAY_DAYS) {
            triggered.push("fulfillment_delay_gt_180d".to_string());
        }
        if followup_text_status == "scanned_ir_pdf_no_text_layer" {
            triggered.push("scanned_ir_pdf_no_text_layer".to_string());
        }
        if followup_text_status == "missing_followup_reference" {
            triggered.push("missing_followup_reference".to_string());
        }
        if !triggered.is_empty() {
            let severity = if fulfillment_days.is_some_and(|fd| fd > SEVERE_FULFILLMENT_DELAY_DAYS)
            {
                Severity::Medium
            } else {
                Severity::Low
            };
            return (
                true,
                triggered,
                "delayed_or_unreadable_followup",
                "P6-FOLLOWUP-GAP",
                severity,
            );
        }
        return (false, Vec::new(), "", "", Severity::Low);
    }

    (false, Vec::new(), "", "", Severity::Low)
}

fn format_commas_usize(n: usize) -> String {
    let s = n.to_string();
    let len = s.len();
    if len <= 3 {
        return s;
    }
    let mut out = String::with_capacity(len + len / 3);
    let rem = len % 3;
    if rem > 0 {
        out.push_str(&s[..rem]);
    }
    let mut i = rem;
    while i < len {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(&s[i..i + 3]);
        i += 3;
    }
    out
}

/// Run deterministic P6 parliamentary-assurance verification on Digital Sansad records.
pub fn run_p6(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    let spec_opt = ctx.get("parliaments_to_do_list").and_then(Value::as_object);
    let empty_spec = Map::new();
    let spec = spec_opt.unwrap_or(&empty_spec);

    let as_of_dt = parse_parliament_date(ctx.get("as_of_date"))
        .or_else(|| parse_parliament_date(spec.get("as_of_date")));
    let as_of_iso = as_of_dt.map(|d| d.format("%Y-%m-%d").to_string());

    let retrieval_url = safe_http_url(first_non_empty_val(ctx, &["retrieval_url", "dataset_url"]))
        .unwrap_or_default();
    let secondary_url = safe_http_url(first_non_empty_val(
        ctx,
        &["secondary_url", "secondary_dataset_url"],
    ))
    .unwrap_or_default();
    let portal_url = safe_http_url(spec.get("portal_url"))
        .or_else(|| safe_http_url(ctx.get("source_landing_page")))
        .unwrap_or_else(|| "https://sansad.in".to_string());

    let expected_sha = non_empty_sha_lower(ctx.get("expected_sha256"));
    let observed_sha = non_empty_sha_lower(ctx.get("observed_sha256"));
    let expected_sec_sha = non_empty_sha_lower(ctx.get("secondary_expected_sha256"));
    let ctx_sec_sha = non_empty_sha_lower(ctx.get("secondary_sha256"));
    let observed_sec_sha = non_empty_sha_lower(ctx.get("secondary_observed_sha256"));
    let official_publisher = {
        let s = clean_parliament_text(&val_to_str(ctx.get("official_publisher")), Some(160));
        if s.is_empty() {
            "Parliament of India — Digital Sansad (Lok Sabha / Rajya Sabha Secretariat)".to_string()
        } else {
            s
        }
    };

    let mut meta = Map::new();
    meta.insert("as_of_date".into(), json!(as_of_iso));
    meta.insert("amount_type".into(), json!("parliamentary_assurances"));
    meta.insert("unevaluable_count".into(), json!(0));

    let make_uneval = |mut meta: Map<String, Value>, reason: Option<&str>, summary: String| {
        meta.insert("unevaluable_count".into(), json!(1));
        meta.insert("summary".into(), json!(summary));
        if let Some(r) = reason {
            meta.insert("verdict".into(), json!("unevaluable"));
            meta.insert("reason".into(), json!(r));
        }
        Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: 1,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "parliamentary_assurances".to_string(),
            engine_meta: meta,
        })
    };

    if let Some(reason) = digest_gate_failure_reason_for_code("P6", records, ctx) {
        let msg = match reason {
            "primary_sha256_mismatch" => {
                "P6 unevaluable: primary artifact observed SHA-256 does not match expected_sha256."
            }
            "secondary_sha256_mismatch" => {
                "P6 unevaluable: secondary artifact observed SHA-256 does not match secondary_expected_sha256."
            }
            _ => "P6 unevaluable: artifact SHA-256 verification failed.",
        };
        return make_uneval(meta, Some(reason), msg.to_string());
    }

    let spec_ref = val_to_str(spec.get("assurance_ref")).trim().to_string();
    let safe_spec_ref = clean_parliament_text(&spec_ref, Some(120));
    if records.is_empty() || spec_opt.is_none() || spec_ref.is_empty() {
        return make_uneval(
            meta,
            None,
            "P6 read 0 assurance records: missing Digital Sansad payload or parliaments_to_do_list specification."
                .to_string(),
        );
    }

    let (primary_rows, secondary_pages, sec_sha_from_recs) = split_primary_and_secondary(records);
    let secondary_digest_explicit_false = matches!(
        ctx.get("secondary_digest_verified"),
        Some(Value::Bool(false))
    ) || ctx
        .get("secondary_digest_verified")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("false"));
    if !secondary_pages.is_empty() && secondary_digest_explicit_false {
        return make_uneval(
            meta,
            Some("digest_verification_failed"),
            "P6 unevaluable: secondary PDF digest verification failed.".to_string(),
        );
    }
    let mut pri_sha_from_recs: Option<String> = None;
    for r in &primary_rows {
        for key in ["observed_sha256", "sha256"] {
            if let Some(sha) = non_empty_sha_lower(r.get(key)) {
                if let Some(exp) = expected_sha.as_deref() {
                    if exp != sha {
                        return make_uneval(
                            meta,
                            Some("primary_sha256_mismatch"),
                            "P6 unevaluable: primary record SHA-256 does not match expected_sha256."
                                .to_string(),
                        );
                    }
                }
                if pri_sha_from_recs.is_none() {
                    pri_sha_from_recs = Some(sha);
                }
            }
        }
        if let Some(exp_sec) = expected_sec_sha.as_deref() {
            if let Some(sha) = non_empty_sha_lower(r.get("secondary_sha256")) {
                if exp_sec != sha {
                    return make_uneval(
                        meta,
                        Some("secondary_sha256_mismatch"),
                        "P6 unevaluable: primary row secondary_sha256 does not match secondary_expected_sha256."
                            .to_string(),
                    );
                }
            }
        }
    }
    if let Some(exp) = expected_sec_sha.as_deref() {
        for sr in &secondary_pages {
            for key in ["secondary_sha256", "observed_sha256", "sha256"] {
                if let Some(sha) = non_empty_sha_lower(sr.get(key)) {
                    if exp != sha {
                        return make_uneval(
                            meta,
                            Some("secondary_sha256_mismatch"),
                            "P6 unevaluable: secondary record SHA-256 does not match secondary_expected_sha256."
                                .to_string(),
                        );
                    }
                }
            }
        }
    }
    let resolved_pri_sha = observed_sha.or(expected_sha).or(pri_sha_from_recs);
    let (row, all_matched) = match select_matching_assurance_rows(&primary_rows, spec) {
        RowMatchOutcome::Matched(r, all) => (r, all),
        RowMatchOutcome::AmbiguousConflict => {
            return make_uneval(
                meta,
                Some("ambiguous_row_match"),
                format!(
                    "P6 unevaluable ({safe_spec_ref}): conflicting duplicate assurance rows matched in the Digital Sansad response."
                ),
            );
        }
        RowMatchOutcome::NotFound => {
            return make_uneval(
                meta,
                None,
                format!(
                    "P6 could not locate matching assurance {safe_spec_ref:?} in the Digital Sansad response."
                ),
            );
        }
    };

    let house_code = {
        let s = val_to_str(spec.get("house_code")).trim().to_uppercase();
        let has_oassu = !norm_ref(row.get("oassuNo")).is_empty();
        let has_assu = !norm_ref(row.get("assuNo")).is_empty();
        let row_house_raw = val_to_str(first_non_empty_val(row, &["house", "house_code"]))
            .trim()
            .to_uppercase();
        if !s.is_empty() {
            s
        } else if (has_oassu && !has_assu) || matches!(row_house_raw.as_str(), "RS" | "RAJYA SABHA")
        {
            "RS".to_string()
        } else {
            "LS".to_string()
        }
    };
    let house = if house_code == "RS" {
        "Rajya Sabha"
    } else {
        "Lok Sabha"
    };
    let loksabha: Option<i64> = if house_code == "LS" {
        extract_positive_int_opt(row.get("loksabha"))
            .or_else(|| extract_positive_int_opt(spec.get("loksabha")))
    } else {
        None
    };
    let session = {
        let r = val_to_str(row.get("session")).trim().to_string();
        if !r.is_empty() {
            r
        } else {
            val_to_str(spec.get("session")).trim().to_string()
        }
    };
    let safe_session = clean_parliament_text(&session, Some(60));
    let safe_secondary_url: Option<String> = (!secondary_url.is_empty()
        && scan_forbidden_terms(&secondary_url).is_empty())
    .then(|| secondary_url.clone());
    let question_type = {
        let r = val_to_str(first_non_empty_val(row, &["qtype", "questionType"]))
            .trim()
            .to_string();
        if !r.is_empty() {
            r
        } else {
            val_to_str(spec.get("question_type")).trim().to_string()
        }
    };
    let question_no = {
        let r = val_to_str(row.get("qno")).trim().to_string();
        if !r.is_empty() {
            r
        } else {
            val_to_str(spec.get("question_no")).trim().to_string()
        }
    };

    let mut raw_ref = val_to_str(row.get("assuNo")).trim().to_string();
    if raw_ref.is_empty() {
        let oassu = val_to_str(row.get("oassuNo")).trim().to_string();
        if !oassu.is_empty() {
            raw_ref = if oassu.to_uppercase().starts_with("RS-") {
                oassu
            } else {
                format!("RS-{oassu}")
            };
        }
    }
    let assurance_ref = if !spec_ref.is_empty() {
        spec_ref
    } else {
        raw_ref
    };
    let assurance_key = val_to_str(spec.get("assurance_key")).trim().to_string();

    let ministry_raw = {
        let sm = val_to_str(spec.get("ministry")).trim().to_string();
        if !sm.is_empty() {
            sm
        } else {
            title_case(val_to_str(row.get("ministry")).trim())
        }
    };
    let ministry = clean_parliament_text(&ministry_raw, Some(140));
    let ministry_key = {
        let mk = val_to_str(spec.get("ministry_key")).trim().to_string();
        if !mk.is_empty() {
            mk
        } else {
            canonical_ministry_key(&ministry)
        }
    };
    let entity_name = format_ministry_entity(&ministry);
    let member_raw = {
        let rm = val_to_str(row.get("member")).trim().to_string();
        if !rm.is_empty() {
            rm
        } else {
            let sm = val_to_str(spec.get("member")).trim().to_string();
            if !sm.is_empty() {
                sm
            } else {
                "Member of Parliament".to_string()
            }
        }
    };
    let member = clean_parliament_text(&member_raw, Some(120));
    let subject_raw = {
        let rs = val_to_str(row.get("subject")).trim().to_string();
        if !rs.is_empty() {
            rs
        } else {
            let ss = val_to_str(spec.get("subject")).trim().to_string();
            if !ss.is_empty() {
                ss
            } else {
                assurance_ref.clone()
            }
        }
    };
    let subject = clean_parliament_text(&subject_raw, Some(240));

    let promise_dt = parse_parliament_date(row.get("date"))
        .or_else(|| parse_parliament_date(spec.get("promise_date")));
    let promise_date_iso = promise_dt
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default();
    let mut chronology_error: Option<&'static str> = None;
    let days_elapsed: Option<i64> = match (promise_dt, as_of_dt) {
        (Some(pdt), Some(adt)) => {
            let raw_elapsed = (adt - pdt).num_days();
            if raw_elapsed < 0 {
                chronology_error = Some("as_of_date_precedes_promise_date");
                None
            } else {
                Some(raw_elapsed)
            }
        }
        _ => None,
    };
    let fiscal_year = indian_fy_from_date(promise_dt, &safe_session);

    let raw_status_src = {
        let r = val_to_str(row.get("status")).trim().to_string();
        if !r.is_empty() {
            r
        } else {
            val_to_str(spec.get("raw_status")).trim().to_string()
        }
    };
    let raw_status = clean_parliament_text(&raw_status_src, Some(60));
    let recorded_status = normalize_recorded_status(if !raw_status.is_empty() {
        &raw_status
    } else {
        spec.get("recorded_status")
            .and_then(Value::as_str)
            .unwrap_or("")
    });

    let secondary_role_raw = val_to_str(spec.get("secondary_role")).trim().to_lowercase();
    let secondary_role: Option<&str> = match secondary_role_raw.as_str() {
        "question_pdf" => Some("question_pdf"),
        "implementation_report_pdf" => Some("implementation_report_pdf"),
        _ => None,
    };

    let mut minister: Option<String> = None;
    let mut question_pdf_page: Option<u32> = None;
    let mut question_pdf_excerpt = String::new();
    let mut secondary_pdf_pages = secondary_pages.len();
    let mut secondary_pdf_chars = 0_usize;
    let mut ir_text_status = "";
    let mut ir_excerpt = String::new();
    let mut ir_extracted_date: Option<NaiveDate> = None;

    if secondary_role == Some("question_pdf") && !secondary_pages.is_empty() {
        minister = extract_minister_from_pdf(&secondary_pages);
        let (qpg, qex, qchars) = extract_question_pdf_excerpt(&secondary_pages, &subject);
        question_pdf_page = Some(qpg);
        question_pdf_excerpt = qex;
        secondary_pdf_chars = qchars;
    } else if secondary_role == Some("implementation_report_pdf") && !secondary_pages.is_empty() {
        let (st, np, nc, ex, dt) = extract_ir_pdf_summary(&secondary_pages);
        ir_text_status = st;
        secondary_pdf_pages = np;
        secondary_pdf_chars = nc;
        ir_excerpt = ex;
        ir_extracted_date = dt;
    }

    let raw_promise = val_to_str(first_non_empty_val(
        row,
        &["textOfAssurance", "extent", "assuranceText"],
    ));
    let mut original_promise = clean_parliament_text(&raw_promise, Some(460));
    if original_promise.is_empty() && !question_pdf_excerpt.is_empty() {
        original_promise = question_pdf_excerpt.clone();
    }
    if original_promise.is_empty() {
        original_promise = clean_parliament_text(
            &format!(
                "Assurance recorded on {house} {assurance_ref} regarding {subject} (verbatim text field empty in Digital Sansad API)."
            ),
            Some(460),
        );
    }

    let supplementary_rows_count = all_matched.len().saturating_sub(1);

    let extensions_count = extract_int_opt(first_non_empty_val(row, &["extNo", "extensions"]));
    let ext_upto_dt = parse_parliament_date(row.get("extUpto"))
        .or_else(|| parse_parliament_date(row.get("egranted")))
        .or_else(|| parse_parliament_date(row.get("esought")));
    let extension_upto: Option<String> = if let Some(d) = ext_upto_dt {
        Some(d.format("%Y-%m-%d").to_string())
    } else {
        ["extUpto", "egranted"].iter().find_map(|k| {
            let s = clean_parliament_text(&val_to_str(row.get(*k)), Some(32));
            (!is_placeholder_extension_text(&s)).then_some(s)
        })
    };
    let remarks_clean = {
        let s = clean_parliament_text(&val_to_str(row.get("remarks")), Some(280));
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };
    let (imp_record_no, imp_laid_date) = parse_ls_imp_record_no(row.get("impRecordNo"));
    let ir_url = safe_http_url(row.get("irUrl"));
    let safe_ir_url: Option<String> = ir_url
        .as_deref()
        .filter(|u| scan_forbidden_terms(u).is_empty())
        .map(ToString::to_string);

    let mut followup_date: Option<NaiveDate> = None;
    let mut fulfillment_days: Option<i64> = None;
    let compute_fulfillment_days =
        |fdt: Option<NaiveDate>, chron: &mut Option<&'static str>| -> Option<i64> {
            let fd = fdt?;
            if let Some(adt) = as_of_dt {
                if fd > adt {
                    if chron.is_none() {
                        *chron = Some("followup_date_after_as_of_date");
                    }
                    return None;
                }
            }
            let pd = promise_dt?;
            let delta = (fd - pd).num_days();
            if delta < 0 {
                if chron.is_none() {
                    *chron = Some("followup_date_precedes_promise_date");
                }
                None
            } else {
                Some(delta)
            }
        };

    let (followup_text_status, followup_answer) = if recorded_status == "pending" {
        let elapsed_clause = match days_elapsed {
            Some(de) => format!("{de} days elapsed since {promise_date_iso}"),
            None => "promise date unrecorded".to_string(),
        };
        let mut ext_parts: Vec<String> = Vec::new();
        if extensions_count > 0 {
            ext_parts.push(format!("{extensions_count} extension(s) recorded"));
        }
        if let Some(ref eu) = extension_upto {
            ext_parts.push(format!("extended up to {eu}"));
        }
        let ext_clause = if ext_parts.is_empty() {
            String::new()
        } else {
            format!("; {}", ext_parts.join("; "))
        };
        let as_of_clause = as_of_iso
            .as_deref()
            .map(|d| format!(" as of {d}"))
            .unwrap_or_default();
        let status_lbl = if raw_status.is_empty() {
            "PENDING"
        } else {
            raw_status.as_str()
        };
        (
            "no_implementation_statement",
            format!(
                "No Implementation Statement has been laid on the Table of the {house}{as_of_clause}; Digital Sansad still lists {assurance_ref} as {status_lbl} ({elapsed_clause}{ext_clause})."
            ),
        )
    } else if recorded_status == "partly_implemented" {
        followup_date = imp_laid_date
            .or(ir_extracted_date)
            .or_else(|| parse_remarks_date(remarks_clean.as_deref(), promise_dt));
        fulfillment_days = compute_fulfillment_days(followup_date, &mut chronology_error);
        if secondary_role == Some("implementation_report_pdf") && !secondary_pages.is_empty() {
            if ir_text_status == "readable_ir_pdf" && !ir_excerpt.is_empty() {
                (
                    "readable_ir_pdf",
                    format!(
                        "Partly implemented; Implementation Report PDF ({secondary_pdf_pages} page(s)) reports: {ir_excerpt}"
                    ),
                )
            } else {
                (
                    "scanned_ir_pdf_no_text_layer",
                    format!(
                        "Recorded as {raw_status}; linked Implementation Report PDF ({secondary_pdf_pages} page(s)) is a scanned image without a machine-readable text layer ({secondary_pdf_chars} chars extracted), and full fulfillment remains pending."
                    ),
                )
            }
        } else if let Some(ref imp) = imp_record_no {
            let date_clause = match (followup_date, fulfillment_days) {
                (Some(fd), Some(fday)) => format!(
                    " (laid {}, {fday} days after assurance)",
                    fd.format("%Y-%m-%d")
                ),
                (Some(fd), None) => format!(" (laid {})", fd.format("%Y-%m-%d")),
                _ => String::new(),
            };
            (
                "statement_ref_only",
                format!(
                    "Partly implemented under Implementation Statement {imp}{date_clause}; full fulfillment remains pending and Digital Sansad does not attach a full-text follow-up transcript to this record."
                ),
            )
        } else if ir_url.is_some()
            || (secondary_role == Some("implementation_report_pdf") && secondary_pages.is_empty())
        {
            let link_desc = safe_ir_url
                .as_deref()
                .or_else(|| {
                    (!secondary_url.is_empty() && scan_forbidden_terms(&secondary_url).is_empty())
                        .then_some(secondary_url.as_str())
                })
                .map(|u| format!(" ({u})"))
                .unwrap_or_default();
            let st_lbl = if raw_status.is_empty() {
                "PIMP"
            } else {
                raw_status.as_str()
            };
            (
                "ir_url_unloaded",
                format!(
                    "Recorded as {st_lbl} with official Implementation Report link{link_desc}; the PDF was not attached to this run for full-text extraction."
                ),
            )
        } else {
            (
                "missing_followup_reference",
                format!(
                    "Recorded as {raw_status} on Digital Sansad without a linked Implementation Statement reference or full-text follow-up answer; full fulfillment remains pending."
                ),
            )
        }
    } else if recorded_status == "dropped" {
        followup_date = parse_remarks_date(remarks_clean.as_deref(), promise_dt);
        fulfillment_days = compute_fulfillment_days(followup_date, &mut chronology_error);
        let remark_clause = remarks_clean
            .as_deref()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        let status_lbl = if raw_status.is_empty() {
            "DROPPED"
        } else {
            raw_status.as_str()
        };
        (
            "dropped_by_committee",
            format!(
                "Assurance was closed as {status_lbl} without a laid Implementation Statement{remark_clause}."
            ),
        )
    } else if recorded_status == "fully_implemented" {
        let mut explicit_rs_date: Option<NaiveDate> = None;
        for dkey in [
            "implDate",
            "impDate",
            "fulfilledDate",
            "fulfilmentDate",
            "dateOfFulfilment",
            "laidDate",
            "laidOn",
        ] {
            if let Some(d) = parse_parliament_date(row.get(dkey)) {
                explicit_rs_date = Some(d);
                break;
            }
        }
        followup_date = imp_laid_date
            .or(explicit_rs_date)
            .or(ir_extracted_date)
            .or_else(|| parse_remarks_date(remarks_clean.as_deref(), promise_dt));
        fulfillment_days = compute_fulfillment_days(followup_date, &mut chronology_error);

        if secondary_role == Some("implementation_report_pdf") && !secondary_pages.is_empty() {
            if ir_text_status == "readable_ir_pdf" && !ir_excerpt.is_empty() {
                let date_clause = match (followup_date, fulfillment_days) {
                    (Some(fd), Some(fday)) => {
                        format!(", fulfilled in {fday} days ({})", fd.format("%Y-%m-%d"))
                    }
                    _ => String::new(),
                };
                (
                    "readable_ir_pdf",
                    format!(
                        "Implementation Report PDF ({secondary_pdf_pages} page(s), {} chars{date_clause}) reports: {ir_excerpt}",
                        format_commas_usize(secondary_pdf_chars)
                    ),
                )
            } else {
                let st_lbl = if raw_status.is_empty() {
                    "FIMP"
                } else {
                    raw_status.as_str()
                };
                (
                    "scanned_ir_pdf_no_text_layer",
                    format!(
                        "Digital Sansad marks {assurance_ref} as {st_lbl} and links an Implementation Report PDF ({secondary_pdf_pages} page(s)), but it is a scanned image-only PDF ({secondary_pdf_chars} machine-readable chars extracted); what the follow-up actually answered cannot be verified without OCR or manual review."
                    ),
                )
            }
        } else if let Some(ref imp) = imp_record_no {
            let date_clause = match (followup_date, fulfillment_days) {
                (Some(fd), Some(fday)) => format!(
                    " (laid {}, {fday} days after assurance)",
                    fd.format("%Y-%m-%d")
                ),
                (Some(fd), None) => format!(" (laid {})", fd.format("%Y-%m-%d")),
                _ => String::new(),
            };
            let st_lbl = if raw_status.is_empty() {
                "FULLY IMPLEMENTED"
            } else {
                raw_status.as_str()
            };
            (
                "statement_ref_only",
                format!(
                    "Recorded as {st_lbl} under Implementation Statement {imp}{date_clause}; Digital Sansad lists the statement citation without attaching an inline answer transcript."
                ),
            )
        } else if ir_url.is_some()
            || (secondary_role == Some("implementation_report_pdf") && secondary_pages.is_empty())
        {
            let link_desc = safe_ir_url
                .as_deref()
                .or_else(|| {
                    (!secondary_url.is_empty() && scan_forbidden_terms(&secondary_url).is_empty())
                        .then_some(secondary_url.as_str())
                })
                .map(|u| format!(" ({u})"))
                .unwrap_or_default();
            let st_lbl = if raw_status.is_empty() {
                "FIMP"
            } else {
                raw_status.as_str()
            };
            (
                "ir_url_unloaded",
                format!(
                    "Recorded as {st_lbl} with official Implementation Report link{link_desc}; the PDF was not attached to this run for full-text extraction."
                ),
            )
        } else {
            let st_lbl = if raw_status.is_empty() {
                "FULLY IMPLEMENTED"
            } else {
                raw_status.as_str()
            };
            (
                "missing_followup_reference",
                format!(
                    "Recorded as {st_lbl} on Digital Sansad, but neither an Implementation Statement reference (impRecordNo) nor an Implementation Report PDF (irUrl) is linked."
                ),
            )
        }
    } else {
        let st_lbl = if raw_status.is_empty() {
            "unknown"
        } else {
            raw_status.as_str()
        };
        (
            "unknown_status",
            format!(
                "Digital Sansad records status '{st_lbl}' with no follow-up transcript attached."
            ),
        )
    };

    let followup_answer_clean = clean_parliament_text(&followup_answer, Some(520));
    let followup_date_iso = followup_date.map(|d| d.format("%Y-%m-%d").to_string());
    let raw_status_display = if raw_status.is_empty() {
        recorded_status.to_uppercase()
    } else {
        raw_status
    };

    let (flagged, triggered_rules, signal_category, rule_triggered, severity) = evaluate_assurance(
        &recorded_status,
        days_elapsed,
        fulfillment_days,
        extensions_count,
        followup_text_status,
    );

    let safe_assurance_key = neutral_text(&assurance_key);
    let safe_assurance_ref = neutral_text(&assurance_ref);
    let safe_house_code = neutral_text(&house_code);
    let safe_question_type = neutral_text(&question_type);
    let safe_question_no = neutral_text(&question_no);
    let safe_ministry_key = neutral_text(&ministry_key);
    let safe_promise_date_iso = neutral_text(&promise_date_iso);
    let safe_imp_record_no = imp_record_no.as_deref().map(neutral_text);
    let safe_ir_url_metric = safe_ir_url.clone();

    // Fail closed on negative durations (chronology_error)
    if let Some(cerr) = chronology_error {
        return make_uneval(
            meta,
            Some(cerr),
            format!(
                "P6 unevaluable ({safe_assurance_ref}): incompatible dates detected ({cerr}; promise_date={safe_promise_date_iso}, followup_date={}, as_of_date={}).",
                followup_date_iso.as_deref().unwrap_or("None"),
                as_of_iso.as_deref().unwrap_or("None")
            ),
        );
    }

    if recorded_status == "pending" && (as_of_iso.is_none() || days_elapsed.is_none()) {
        let reason = if as_of_iso.is_none() {
            "missing_as_of_date"
        } else {
            "missing_promise_date"
        };
        return make_uneval(
            meta,
            Some(reason),
            format!(
                "P6 unevaluable ({safe_assurance_ref}): explicit as_of_date and valid promise_date are required to evaluate elapsed days on a pending assurance deterministically."
            ),
        );
    }

    // Fail closed when a configured Implementation Report PDF was not loaded (for both
    // fully_implemented and partly_implemented) so unloaded PDFs never emit false accusations
    // or contradictory 0-page IR citations.
    if secondary_role == Some("implementation_report_pdf")
        && secondary_pdf_pages == 0
        && matches!(
            recorded_status.as_str(),
            "fully_implemented" | "partly_implemented"
        )
    {
        return make_uneval(
            meta,
            Some("ir_pdf_unloaded"),
            format!(
                "P6 unevaluable ({safe_assurance_ref}): Implementation Report PDF was configured for verification but 0 pages were loaded."
            ),
        );
    }

    // Do NOT falsely clear when Implementation Report PDF is unloaded or status is unrecognized!
    if !flagged && matches!(followup_text_status, "ir_url_unloaded" | "unknown_status") {
        let reason = if followup_text_status == "ir_url_unloaded" {
            "ir_pdf_unloaded"
        } else {
            "unknown_status"
        };
        return make_uneval(
            meta,
            Some(reason),
            format!(
                "P6 unevaluable ({safe_assurance_ref}): cannot clear assurance because follow-up verification is incomplete ({reason})."
            ),
        );
    }

    // Do NOT falsely clear fully_implemented assurances when fulfillment_days cannot be computed!
    if !flagged && recorded_status == "fully_implemented" && fulfillment_days.is_none() {
        return make_uneval(
            meta,
            Some("missing_fulfillment_date"),
            format!(
                "P6 unevaluable ({safe_assurance_ref}): valid promise_date and fulfillment date are required to evaluate a fully_implemented assurance against the {FULFILLMENT_DELAY_DAYS}-day delay threshold."
            ),
        );
    }

    let resolved_sec_sha = observed_sec_sha
        .or(expected_sec_sha)
        .or(ctx_sec_sha)
        .or(sec_sha_from_recs);
    let source_locator = format!(
        "{house} {assurance_ref} ({})",
        if promise_date_iso.is_empty() {
            "undated"
        } else {
            &promise_date_iso
        }
    );
    let safe_source_locator = neutral_text(&source_locator);

    if !flagged {
        let elapsed_part = match (days_elapsed, as_of_iso.as_deref()) {
            (Some(de), Some(a)) => format!(" ({de} days elapsed as of {a})"),
            (Some(de), None) => format!(" ({de} days elapsed)"),
            _ => String::new(),
        };
        let orig_short = truncate_scrubbed_then_neutralize(&original_promise, 220, false);
        let cleared_summary = clean_parliament_text(
            &format!(
                "P6 cleared {safe_house_code} {safe_assurance_ref} ({ministry}): Original promise ({safe_promise_date_iso}): \"{orig_short}\". Recorded status: {raw_status_display}{elapsed_part}. Follow-up: {followup_answer_clean}"
            ),
            Some(1200),
        );
        meta.insert("summary".into(), json!(cleared_summary));
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 1,
            unevaluable_count: 0,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "parliamentary_assurances".to_string(),
            engine_meta: meta,
        });
    }

    let subject_short = clean_parliament_text(&subject, Some(78));
    let raw_title = if signal_category == "overdue_pending_assurance" {
        format!(
            "{ministry} ({safe_house_code} {safe_assurance_ref}): assurance pending {} days — {subject_short}",
            days_elapsed.unwrap_or(0)
        )
    } else if signal_category == "partly_implemented_assurance" {
        let elapsed_txt = days_elapsed
            .map(|d| format!("{d} days"))
            .unwrap_or_else(|| "open".to_string());
        format!(
            "{ministry} ({safe_house_code} {safe_assurance_ref}): partly implemented ({elapsed_txt}) — {subject_short}"
        )
    } else if signal_category == "dropped_without_fulfillment" {
        format!(
            "{ministry} ({safe_house_code} {safe_assurance_ref}): assurance dropped without fulfillment — {subject_short}"
        )
    } else if followup_text_status == "scanned_ir_pdf_no_text_layer" {
        format!(
            "{ministry} ({safe_house_code} {safe_assurance_ref}): scanned Implementation Report PDF lacks text layer — {subject_short}"
        )
    } else if fulfillment_days.is_some_and(|fd| fd > FULFILLMENT_DELAY_DAYS) {
        format!(
            "{ministry} ({safe_house_code} {safe_assurance_ref}): fulfilled after {} days (>180d) — {subject_short}",
            fulfillment_days.unwrap_or(0)
        )
    } else {
        format!(
            "{ministry} ({safe_house_code} {safe_assurance_ref}): fulfilled without linked follow-up statement — {subject_short}"
        )
    };
    let title = clean_parliament_text(&raw_title, Some(180));

    let minister_clause = minister
        .as_deref()
        .map(|m| format!(", answered by {m}"))
        .unwrap_or_default();
    let supp_clause = if supplementary_rows_count > 0 {
        format!(
            " (+{supplementary_rows_count} supplementary assurance row(s) on the same question)"
        )
    } else {
        String::new()
    };
    let elapsed_clause = match (days_elapsed, as_of_iso.as_deref()) {
        (Some(de), Some(a)) => format!("{de} days elapsed as of {a}"),
        (Some(de), None) => format!("{de} days elapsed"),
        (None, Some(a)) => format!("checked as of {a}"),
        (None, None) => "as-of date unrecorded".to_string(),
    };
    let ext_clause = if extensions_count > 0 || extension_upto.is_some() {
        let upto = extension_upto
            .as_deref()
            .map(|u| format!(" up to {u}"))
            .unwrap_or_default();
        format!("; {extensions_count} extension(s){upto}")
    } else {
        String::new()
    };

    let summary = clean_parliament_text(
        &format!(
            "Original promise ({house} {safe_assurance_ref}, {safe_promise_date_iso}, {entity_name}, asked by {member}{minister_clause}): \"{original_promise}\"{supp_clause}. Recorded status: {raw_status_display} ({elapsed_clause}{ext_clause}). Follow-up answer: {followup_answer_clean} Published from official Digital Sansad parliamentary assurance records for public review."
        ),
        Some(1500),
    );

    let has_retrieval_url = !retrieval_url.is_empty();
    let primary_url = if has_retrieval_url {
        retrieval_url.clone()
    } else {
        portal_url.clone()
    };
    let primary_citation_sha = if has_retrieval_url {
        resolved_pri_sha.clone()
    } else {
        None
    };

    let mut citations: Vec<Citation> = Vec::new();

    // Citation 1: Original Promise
    {
        let mut extra = Map::new();
        extra.insert("title".into(), json!("Original Promise"));
        extra.insert(
            "document".into(),
            json!(format!(
                "Digital Sansad {house} Assurances API ({safe_assurance_ref})"
            )),
        );
        extra.insert("landing_url".into(), json!(portal_url));
        extra.insert("official_publisher".into(), json!(official_publisher));
        extra.insert(
            "source_locator".into(),
            json!(format!(
                "{house} {safe_assurance_ref} · {safe_promise_date_iso} · {ministry}"
            )),
        );
        citations.push(Citation {
            source_url: Some(primary_url.clone()),
            source_sha256: primary_citation_sha.clone(),
            role: Some("original_promise".to_string()),
            excerpt: Some(original_promise.clone()),
            extra,
            ..Default::default()
        });
    }

    // Optional Citation 1b: Lok Sabha Question & Answer PDF
    if secondary_role == Some("question_pdf")
        && !secondary_url.is_empty()
        && secondary_pdf_pages > 0
    {
        let qpg = question_pdf_page.unwrap_or(1);
        let qpdf_prefix = minister
            .as_deref()
            .map(|m| format!("Minister: {m}. "))
            .unwrap_or_default();
        let qpdf_body = if question_pdf_excerpt.is_empty() {
            subject.as_str()
        } else {
            question_pdf_excerpt.as_str()
        };
        let mut extra = Map::new();
        extra.insert("title".into(), json!("Original Question & Answer PDF"));
        extra.insert(
            "document".into(),
            json!(format!(
                "Lok Sabha {safe_question_type} {safe_question_no} Official Answer PDF"
            )),
        );
        extra.insert("landing_url".into(), json!(portal_url));
        extra.insert("official_publisher".into(), json!(official_publisher));
        extra.insert(
            "source_locator".into(),
            json!(format!("{safe_assurance_ref} Question PDF p.{qpg}")),
        );
        let qpdf_cit_url = safe_secondary_url
            .clone()
            .unwrap_or_else(|| portal_url.clone());
        let qpdf_cit_sha = safe_secondary_url
            .as_ref()
            .and_then(|_| resolved_sec_sha.clone());
        citations.push(Citation {
            source_url: Some(qpdf_cit_url),
            source_sha256: qpdf_cit_sha,
            role: Some("original_question_pdf".to_string()),
            page: Some(qpg),
            excerpt: Some(clean_parliament_text(
                &format!("{qpdf_prefix}{qpdf_body}"),
                Some(360),
            )),
            extra,
            ..Default::default()
        });
    }

    // Citation 2: Recorded Status
    {
        let mut status_parts = vec![
            format!("Status={raw_status_display}"),
            format!(
                "Promise Date={}",
                if safe_promise_date_iso.is_empty() {
                    "unrecorded"
                } else {
                    &safe_promise_date_iso
                }
            ),
            format!("As Of={}", as_of_iso.as_deref().unwrap_or("unrecorded")),
        ];
        if let Some(de) = days_elapsed {
            status_parts.push(format!("Elapsed={de} days (90-day norm)"));
        }
        if extensions_count > 0 {
            status_parts.push(format!("Extensions={extensions_count}"));
        }
        if let Some(ref eu) = extension_upto {
            status_parts.push(format!("Extended Upto={eu}"));
        }
        if let Some(ref imp) = safe_imp_record_no {
            status_parts.push(format!("Implementation Ref={imp}"));
        }
        if let Some(ref rem) = remarks_clean {
            status_parts.push(format!("Remarks={rem}"));
        }
        if supplementary_rows_count > 0 {
            status_parts.push(format!("Supplementary Rows={supplementary_rows_count}"));
        }

        let mut extra = Map::new();
        extra.insert("title".into(), json!("Recorded Status"));
        extra.insert(
            "document".into(),
            json!(format!(
                "Digital Sansad {house} Assurance Register ({safe_assurance_ref})"
            )),
        );
        extra.insert("landing_url".into(), json!(portal_url));
        extra.insert("official_publisher".into(), json!(official_publisher));
        extra.insert(
            "source_locator".into(),
            json!(format!(
                "{house} {safe_assurance_ref} · Status: {raw_status_display}"
            )),
        );
        citations.push(Citation {
            source_url: Some(primary_url.clone()),
            source_sha256: primary_citation_sha.clone(),
            role: Some("recorded_status".to_string()),
            excerpt: Some(clean_parliament_text(&status_parts.join(" | "), Some(400))),
            extra,
            ..Default::default()
        });
    }

    // Citation 3: Follow-Up / Implementation Statement
    {
        let is_ir_pdf = secondary_role == Some("implementation_report_pdf")
            && !secondary_url.is_empty()
            && secondary_pdf_pages > 0;
        let doc_title = if is_ir_pdf {
            format!("Rajya Sabha Implementation Report PDF ({safe_assurance_ref})")
        } else if let Some(ref imp) = safe_imp_record_no {
            format!("Lok Sabha Implementation Statement {imp}")
        } else {
            format!("Digital Sansad Follow-Up Status ({safe_assurance_ref})")
        };
        let loc = if is_ir_pdf {
            format!("RS Implementation Report PDF ({safe_assurance_ref}, {secondary_pdf_pages}p)")
        } else if let Some(ref imp) = safe_imp_record_no {
            format!("Implementation Statement {imp}")
        } else if let Some(ref a) = as_of_iso {
            format!("Follow-up check as of {a}")
        } else {
            "Follow-up status check".to_string()
        };

        let mut extra = Map::new();
        extra.insert(
            "title".into(),
            json!("Follow-Up / Implementation Statement"),
        );
        extra.insert("document".into(), json!(doc_title));
        extra.insert("landing_url".into(), json!(portal_url));
        extra.insert("official_publisher".into(), json!(official_publisher));
        extra.insert("source_locator".into(), json!(loc));

        let ir_use_sec = is_ir_pdf && safe_secondary_url.is_some();
        citations.push(Citation {
            source_url: Some(if ir_use_sec {
                safe_secondary_url
                    .clone()
                    .unwrap_or_else(|| primary_url.clone())
            } else {
                primary_url.clone()
            }),
            source_sha256: if ir_use_sec {
                resolved_sec_sha
            } else {
                primary_citation_sha.clone()
            },
            role: Some("follow_up_answer".to_string()),
            page: if is_ir_pdf { Some(1) } else { None },
            excerpt: Some(followup_answer_clean.clone()),
            extra,
            ..Default::default()
        });
    }

    let mut metrics = Map::new();
    metrics.insert("assurance_key".into(), json!(safe_assurance_key));
    metrics.insert("assurance_ref".into(), json!(safe_assurance_ref));
    metrics.insert("house".into(), json!(house));
    metrics.insert("house_code".into(), json!(safe_house_code));
    metrics.insert("loksabha".into(), json!(loksabha));
    metrics.insert("session".into(), json!(safe_session));
    metrics.insert("question_type".into(), json!(safe_question_type));
    metrics.insert("question_no".into(), json!(safe_question_no));
    metrics.insert("ministry".into(), json!(ministry));
    metrics.insert("ministry_key".into(), json!(safe_ministry_key));
    metrics.insert("member".into(), json!(member));
    metrics.insert("minister".into(), json!(minister));
    metrics.insert("subject".into(), json!(subject));
    metrics.insert(
        "promise_date".into(),
        if safe_promise_date_iso.is_empty() {
            Value::Null
        } else {
            json!(safe_promise_date_iso)
        },
    );
    metrics.insert("as_of_date".into(), json!(as_of_iso));
    metrics.insert("original_promise".into(), json!(original_promise));
    metrics.insert("recorded_status".into(), json!(recorded_status));
    metrics.insert("raw_status".into(), json!(raw_status_display));
    metrics.insert("followup_answer".into(), json!(followup_answer_clean));
    metrics.insert("followup_date".into(), json!(followup_date_iso));
    metrics.insert("followup_text_status".into(), json!(followup_text_status));
    metrics.insert("imp_record_no".into(), json!(safe_imp_record_no));
    metrics.insert("ir_url".into(), json!(safe_ir_url_metric));
    metrics.insert("remarks".into(), json!(remarks_clean));
    metrics.insert("days_elapsed".into(), json!(days_elapsed));
    metrics.insert("fulfillment_days".into(), json!(fulfillment_days));
    metrics.insert("extensions_count".into(), json!(extensions_count));
    metrics.insert("extension_upto".into(), json!(extension_upto));
    metrics.insert(
        "supplementary_rows_count".into(),
        json!(supplementary_rows_count),
    );
    metrics.insert("secondary_role".into(), json!(secondary_role));
    metrics.insert("secondary_pdf_pages".into(), json!(secondary_pdf_pages));
    metrics.insert("secondary_pdf_chars".into(), json!(secondary_pdf_chars));
    metrics.insert("signal_category".into(), json!(signal_category));
    metrics.insert("triggered_rules".into(), json!(triggered_rules));
    metrics.insert("norm_days".into(), json!(PARLIAMENTARY_NORM_DAYS));
    metrics.insert("source_locator".into(), json!(safe_source_locator));
    metrics.insert(
        "is_anchor_case".into(),
        json!(spec
            .get("is_anchor_case")
            .and_then(Value::as_bool)
            .unwrap_or(false)),
    );

    let entity_trunc = truncate_scrubbed_then_neutralize(&entity_name, 160, false);
    let lead = AuditLead {
        title,
        summary,
        methodology_code: PARLIAMENTS_TO_DO_LIST_METHODOLOGY.to_string(),
        entity_name: entity_trunc,
        jurisdiction: "Union of India".to_string(),
        fiscal_year,
        monetary_exposure_inr: 0.0,
        severity,
        anomaly_metrics: metrics,
        rule_triggered: rule_triggered.to_string(),
        source_url: Some(primary_url),
        artifact_sha256: primary_citation_sha,
        source_locator: Some(safe_source_locator),
        citations,
        benign_explanations: BENIGN_EXPLANATIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        suggested_authority: format!("{entity_name}, Government of India"),
        amount_type: Some("parliamentary_assurances".to_string()),
        ..Default::default()
    };

    let run_summary = format!(
        "P6 flagged {safe_house_code} {safe_assurance_ref} ({ministry}): {signal_category} (status={raw_status_display}, days_elapsed={}).",
        days_elapsed
            .map(|d| d.to_string())
            .unwrap_or_else(|| "None".to_string())
    );
    meta.insert("summary".into(), json!(run_summary));

    Ok(EngineOutput {
        leads: vec![lead],
        cleared_count: 0,
        unevaluable_count: 0,
        monetary_audited_inr: 0.0,
        omitted_leads: 0,
        amount_type: "parliamentary_assurances".to_string(),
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
    fn exact_id_priority_and_no_conflicting_id_or_cross_ls_or_sq_usq_fallback() {
        let records = vec![
            // Conflicting assuNo on same session+qno -> MUST NOT match as fallback!
            rec(
                json!({"assuNo": "LS-OTHER-99", "loksabha": 18, "session": "3", "qno": "100", "qtype": "SQ", "status": "FULLY IMPLEMENTED", "date": "2024-07-25"}),
            ),
            // Wrong Lok Sabha -> MUST NOT match
            rec(
                json!({"loksabha": 17, "session": "3", "qno": "100", "qtype": "SQ", "status": "PENDING", "date": "2024-07-25"}),
            ),
            // Wrong question type USQ vs SQ -> MUST NOT match
            rec(
                json!({"loksabha": 18, "session": "3", "qno": "100", "qtype": "USQ", "status": "PENDING", "date": "2024-07-25"}),
            ),
            // Exact assuNo match!
            rec(
                json!({"assuNo": "LS-TARGET-1", "loksabha": 18, "session": "3", "qno": "100", "qtype": "SQ", "status": "PENDING", "date": "2024-07-25", "textOfAssurance": "Detailed report will be laid on the table."}),
            ),
        ];
        let mut ctx = Context::new();
        ctx.insert("as_of_date".into(), json!("2025-05-01"));
        ctx.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_key": "ls-target-1",
                "assurance_ref": "LS-TARGET-1",
                "house": "Lok Sabha",
                "house_code": "LS",
                "loksabha": 18,
                "session": "3",
                "question_no": "100",
                "question_type": "SQ",
                "ministry": "Railways",
                "recorded_status": "pending"
            }),
        );
        let out = run_p6(&records, &ctx).expect("p6");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].rule_triggered, "P6-OVERDUE-PENDING");
        assert_eq!(
            out.leads[0].anomaly_metrics.get("supplementary_rows_count"),
            Some(&json!(0)),
            "conflicting-ID / wrong-LS / wrong-qtype rows must never merge as supplementary"
        );
    }

    #[test]
    fn guards_inf_nan_unsafe_urls_unloaded_ir_and_negative_durations() {
        assert_eq!(extract_int_opt(Some(&json!("inf"))), 0);
        assert_eq!(extract_int_opt(Some(&json!("nan"))), 0);
        assert!(safe_http_url(Some(&json!("javascript:alert(1)"))).is_none());
        assert!(safe_http_url(Some(&json!("http://127.0.0.1/secret"))).is_none());
        assert!(safe_http_url(Some(&json!("https://sansad.in/ir.pdf"))).is_some());

        // Negative duration (as_of_date < promise_date) -> unevaluable with chronology_error!
        let rows = vec![rec(json!({
            "assuNo": "LS-NEG-1",
            "status": "PENDING",
            "date": "2025-08-01",
            "irUrl": "javascript:alert(1)"
        }))];
        let mut ctx = Context::new();
        ctx.insert("as_of_date".into(), json!("2025-01-01"));
        ctx.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "LS-NEG-1",
                "house_code": "LS",
                "ministry": "Health"
            }),
        );
        let neg_out = run_p6(&rows, &ctx).expect("p6 neg");
        assert_eq!(neg_out.unevaluable_count, 1);
        assert_eq!(neg_out.cleared_count, 0);
        assert_eq!(
            neg_out.engine_meta.get("reason"),
            Some(&json!("as_of_date_precedes_promise_date"))
        );

        // Unloaded IR PDF on fully_implemented -> unevaluable (NOT cleared!)
        let ir_rows = vec![rec(json!({
            "oassuNo": "RS-1234",
            "status": "FIMP",
            "date": "2024-02-01",
            "irUrl": "https://sansad.in/getFile/ir.pdf"
        }))];
        let mut ir_ctx = Context::new();
        ir_ctx.insert("as_of_date".into(), json!("2025-01-01"));
        ir_ctx.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "RS-1234",
                "house_code": "RS",
                "ministry": "Finance"
            }),
        );
        let ir_out = run_p6(&ir_rows, &ir_ctx).expect("p6 unloaded ir");
        assert_eq!(ir_out.unevaluable_count, 1);
        assert_eq!(ir_out.cleared_count, 0);
        assert_eq!(
            ir_out.engine_meta.get("reason"),
            Some(&json!("ir_pdf_unloaded"))
        );
    }

    #[test]
    fn f066_f067_followup_date_enforces_as_of_bound_and_remarks_context() {
        let p_dt = NaiveDate::from_ymd_opt(2023, 2, 10);
        // F067: Bare non-fulfillment date or repeated promise_dt in remarks must be ignored
        assert_eq!(
            parse_remarks_date(
                Some("Assurance given on 10/02/2023; extended up to 31/12/2025."),
                p_dt
            ),
            None
        );
        // F067: Explicit fulfilment cue excluding promise_dt extracts the fulfillment date
        assert_eq!(
            parse_remarks_date(
                Some("Assurance dated 10/02/2023; fulfilled on 20/08/2023 by Ministry."),
                p_dt
            ),
            NaiveDate::from_ymd_opt(2023, 8, 20)
        );
        // F067: Authoritative ir_extracted_date beats bare remarks date even in partly_implemented
        let p6_ir_rows = vec![
            rec(json!({
                "assuNo": "LS-F067",
                "status": "PARTLY IMPLEMENTED",
                "date": "2023-02-10",
                "remarks": "Action taken on 15/03/2023 interim note."
            })),
            rec(json!({
                "document": "secondary",
                "text": "Implementation Report\nStatus of implementation: fulfilled on 15/11/2023."
            })),
        ];
        let mut ctx_ir = Context::new();
        ctx_ir.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_ir.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "LS-F067",
                "house_code": "LS",
                "ministry": "Health",
                "secondary_role": "implementation_report_pdf"
            }),
        );
        let ir_out = run_p6(&p6_ir_rows, &ctx_ir).expect("p6 f067");
        assert_eq!(ir_out.leads.len(), 1);
        assert_eq!(
            ir_out.leads[0].anomaly_metrics.get("followup_date"),
            Some(&json!("2023-11-15"))
        );

        // F066: followup_date > as_of_date must fail closed as unevaluable
        let future_followup_rows = vec![rec(json!({
            "oassuNo": "RS-F066",
            "status": "FIMP",
            "date": "2023-01-01",
            "implDate": "2024-04-01"
        }))];
        let mut ctx_f066 = Context::new();
        ctx_f066.insert("as_of_date".into(), json!("2023-12-31"));
        ctx_f066.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "RS-F066",
                "house_code": "RS",
                "ministry": "Finance"
            }),
        );
        let out_f066 = run_p6(&future_followup_rows, &ctx_f066).expect("p6 f066");
        assert!(out_f066.leads.is_empty());
        assert_eq!(out_f066.cleared_count, 0);
        assert_eq!(out_f066.unevaluable_count, 1);
        assert_eq!(
            out_f066.engine_meta.get("reason"),
            Some(&json!("followup_date_after_as_of_date"))
        );
    }

    #[test]
    fn ei05_fails_closed_on_observed_vs_expected_sha256_mismatch() {
        let rows = vec![rec(json!({
            "assuNo": "LS-SHA-1",
            "status": "PENDING",
            "date": "2024-01-01"
        }))];
        let mut ctx = Context::new();
        ctx.insert("as_of_date".into(), json!("2025-01-01"));
        ctx.insert("expected_sha256".into(), json!("a".repeat(64)));
        ctx.insert("observed_sha256".into(), json!("b".repeat(64)));
        ctx.insert(
            "parliaments_to_do_list".into(),
            json!({"assurance_ref": "LS-SHA-1", "house_code": "LS", "ministry": "Health"}),
        );
        let out = run_p6(&rows, &ctx).expect("p6 primary sha mismatch");
        assert!(out.leads.is_empty());
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );

        let rows_sec = vec![
            rec(json!({"assuNo": "LS-SHA-2", "status": "PENDING", "date": "2024-01-01"})),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "secondary_sha256": "c".repeat(64),
                "raw_text": "ANSWER: Details will be laid."
            })),
        ];
        let mut ctx_sec = Context::new();
        ctx_sec.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_sec.insert("secondary_expected_sha256".into(), json!("d".repeat(64)));
        ctx_sec.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "LS-SHA-2",
                "house_code": "LS",
                "ministry": "Health",
                "secondary_role": "question_pdf"
            }),
        );
        let out_sec = run_p6(&rows_sec, &ctx_sec).expect("p6 sec sha mismatch");
        assert!(out_sec.leads.is_empty());
        assert_eq!(out_sec.unevaluable_count, 1);
        assert_eq!(
            out_sec.engine_meta.get("reason"),
            Some(&json!("secondary_sha256_mismatch"))
        );
    }

    #[test]
    fn ei12_unloaded_ir_pdf_never_fabricates_missing_followup_reference() {
        // Case 1: fully_implemented with secondary_role=implementation_report_pdf and 0 pages
        // (and no row.irUrl) must fail closed as ir_pdf_unloaded, NOT flag missing_followup_reference.
        let fimp_rows = vec![rec(json!({
            "oassuNo": "RS-EI12-1",
            "status": "FIMP",
            "date": "2024-02-01"
        }))];
        let mut ctx1 = Context::new();
        ctx1.insert("as_of_date".into(), json!("2025-01-01"));
        ctx1.insert(
            "secondary_url".into(),
            json!("https://sansad.in/getFile/ir-unloaded.pdf"),
        );
        ctx1.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "RS-EI12-1",
                "house_code": "RS",
                "ministry": "Finance",
                "secondary_role": "implementation_report_pdf"
            }),
        );
        let out1 = run_p6(&fimp_rows, &ctx1).expect("p6 fimp unloaded ir");
        assert!(out1.leads.is_empty());
        assert_eq!(out1.unevaluable_count, 1);
        assert_eq!(
            out1.engine_meta.get("reason"),
            Some(&json!("ir_pdf_unloaded"))
        );

        // Case 2: partly_implemented with secondary_role=implementation_report_pdf and 0 pages
        // must fail closed as ir_pdf_unloaded instead of citing a 0p PDF.
        let pimp_rows = vec![rec(json!({
            "oassuNo": "RS-EI12-2",
            "status": "PARTLY IMPLEMENTED",
            "date": "2024-02-01",
            "irUrl": "https://sansad.in/getFile/ir-pimp.pdf"
        }))];
        let mut ctx2 = Context::new();
        ctx2.insert("as_of_date".into(), json!("2025-01-01"));
        ctx2.insert(
            "secondary_url".into(),
            json!("https://sansad.in/getFile/ir-pimp.pdf"),
        );
        ctx2.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "RS-EI12-2",
                "house_code": "RS",
                "ministry": "Finance",
                "secondary_role": "implementation_report_pdf"
            }),
        );
        let out2 = run_p6(&pimp_rows, &ctx2).expect("p6 pimp unloaded ir");
        assert!(out2.leads.is_empty());
        assert_eq!(out2.unevaluable_count, 1);
        assert_eq!(
            out2.engine_meta.get("reason"),
            Some(&json!("ir_pdf_unloaded"))
        );

        // Case 3: partly_implemented with row.irUrl (no secondary_role configured) reports
        // followup_text_status="ir_url_unloaded" rather than "missing_followup_reference".
        let mut ctx3 = Context::new();
        ctx3.insert("as_of_date".into(), json!("2025-01-01"));
        ctx3.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "RS-EI12-2",
                "house_code": "RS",
                "ministry": "Finance"
            }),
        );
        let out3 = run_p6(&pimp_rows, &ctx3).expect("p6 pimp irUrl only");
        assert_eq!(out3.leads.len(), 1);
        assert_eq!(
            out3.leads[0].anomaly_metrics.get("followup_text_status"),
            Some(&json!("ir_url_unloaded"))
        );
    }

    #[test]
    fn ei15_strict_https_and_sha_url_binding_on_lead_and_citations() {
        assert!(safe_http_url(Some(&json!("http://sansad.in/ir.pdf"))).is_none());
        let rows = vec![rec(json!({
            "assuNo": "LS-EI15",
            "status": "PENDING",
            "date": "2024-01-01",
            "textOfAssurance": "Detailed study will be placed on the table."
        }))];
        // When retrieval_url is omitted/unsafe and only portal_url is used, source_sha256 / artifact_sha256 must be None!
        let mut ctx_no_ret = Context::new();
        ctx_no_ret.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_no_ret.insert("retrieval_url".into(), json!("http://sansad.in/insecure"));
        ctx_no_ret.insert("expected_sha256".into(), json!("e".repeat(64)));
        ctx_no_ret.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "LS-EI15",
                "house_code": "LS",
                "ministry": "Railways",
                "portal_url": "https://sansad.in/ls/business/government-assurances"
            }),
        );
        let out_no_ret = run_p6(&rows, &ctx_no_ret).expect("p6 no https retrieval");
        assert_eq!(out_no_ret.leads.len(), 1);
        assert_eq!(
            out_no_ret.leads[0].source_url.as_deref(),
            Some("https://sansad.in/ls/business/government-assurances")
        );
        assert_eq!(out_no_ret.leads[0].artifact_sha256, None);
        assert!(out_no_ret.leads[0]
            .citations
            .iter()
            .all(|c| c.source_sha256.is_none()));

        // When retrieval_url is valid HTTPS, AuditLead.source_url and artifact_sha256 are bound together.
        let mut ctx_ret = ctx_no_ret;
        ctx_ret.insert(
            "retrieval_url".into(),
            json!("https://sansad.in/api_ls/govtAssurance/assurances?qNo=1"),
        );
        let out_ret = run_p6(&rows, &ctx_ret).expect("p6 https retrieval");
        assert_eq!(out_ret.leads.len(), 1);
        assert_eq!(
            out_ret.leads[0].source_url.as_deref(),
            Some("https://sansad.in/api_ls/govtAssurance/assurances?qNo=1")
        );
        assert_eq!(out_ret.leads[0].artifact_sha256, Some("e".repeat(64)));
    }

    #[test]
    fn ei17_handles_normalized_null_keys_without_cross_house_leakage() {
        // Unified-schema table where both oassuNo and assuNo keys exist with null on the unused column.
        let rows = vec![
            rec(json!({
                "assuNo": "LS-10",
                "oassuNo": null,
                "loksabha": 18,
                "session": "264",
                "qno": "55",
                "qtype": "SQ",
                "status": "PENDING",
                "date": "2024-02-01"
            })),
            rec(json!({
                "assuNo": null,
                "oassuNo": "2640055",
                "loksabha": null,
                "session": "264",
                "qno": "55",
                "qtype": "SQ",
                "status": "PENDING",
                "date": "2024-02-02",
                "textOfAssurance": "Rajya Sabha assurance text."
            })),
        ];
        // Auto-detect house_code (empty) must still find the normalized RS row!
        let mut ctx_rs = Context::new();
        ctx_rs.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_rs.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "RS-2640055",
                "ministry": "Health"
            }),
        );
        let out_rs = run_p6(&rows, &ctx_rs).expect("p6 normalized rs");
        assert_eq!(out_rs.leads.len(), 1);
        assert_eq!(
            out_rs.leads[0].anomaly_metrics.get("house_code"),
            Some(&json!("RS"))
        );

        // Explicit RS fallback query must NOT match a Lok Sabha row that has oassuNo: null.
        let ls_only = vec![rec(json!({
            "assuNo": null,
            "oassuNo": null,
            "loksabha": 18,
            "session": "264",
            "qno": "55",
            "qtype": "SQ",
            "status": "PENDING",
            "date": "2024-02-01"
        }))];
        let mut ctx_cross = Context::new();
        ctx_cross.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_cross.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "RS-MISSING",
                "house_code": "RS",
                "session": "264",
                "question_no": "55",
                "question_type": "SQ",
                "ministry": "Health"
            }),
        );
        let out_cross = run_p6(&ls_only, &ctx_cross).expect("p6 no cross-house");
        assert!(out_cross.leads.is_empty());
        assert_eq!(out_cross.unevaluable_count, 1);
    }

    #[test]
    fn ei18_status_precedence_dropped_severity_and_placeholder_extension_upto() {
        assert_eq!(
            normalize_recorded_status("PARTLY IMPLEMENTED (PENDING)"),
            "partly_implemented"
        );
        assert_eq!(
            normalize_recorded_status("DROPPED (PENDING CONFIRMATION)"),
            "dropped"
        );
        assert_eq!(normalize_recorded_status("NOT PENDING"), "not_pending");

        // Dropped 5 days after promise must remain Severity::Low even 2 years later!
        let rows = vec![rec(json!({
            "assuNo": "LS-DROP-1",
            "status": "DROPPED",
            "date": "2023-01-01",
            "remarks": "Dropped on 06/01/2023 by Committee.",
            "extUpto": "N/A"
        }))];
        let mut ctx = Context::new();
        ctx.insert("as_of_date".into(), json!("2025-06-01"));
        ctx.insert(
            "parliaments_to_do_list".into(),
            json!({"assurance_ref": "LS-DROP-1", "house_code": "LS", "ministry": "Finance"}),
        );
        let out = run_p6(&rows, &ctx).expect("p6 dropped");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].severity, Severity::Low);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("extension_upto"),
            Some(&Value::Null)
        );
        assert!(!out.leads[0].summary.contains("up to N/A"));
    }

    #[test]
    fn ei25_question_pdf_excerpt_handles_ligatures_before_answer() {
        let pages = vec![rec(json!({
            "page": 1,
            "raw_text": "Ofﬁcial notiﬁcation from Ofﬁce of Finance ANSWER: Detailed statement is laid on the Table."
        }))];
        let (pg, excerpt, _) = extract_question_pdf_excerpt(&pages, "Finance");
        assert_eq!(pg, 1);
        assert!(
            excerpt.starts_with("ANSWER: Detailed statement"),
            "ligatures before ANSWER must not shift byte/char slice: got {excerpt:?}"
        );
    }

    #[test]
    fn audit38_null_alias_chains_ir_pdf_extensions_promise_and_all_record_shas() {
        let good_sha = "a".repeat(64);
        let bad_sha = "b".repeat(64);

        // 1. Readable IR PDF with raw_text: null, text: "<readable>" must NOT falsely flag scanned_ir_pdf_no_text_layer!
        let ir_rows = vec![
            rec(json!({
                "oassuNo": "RS-NULL-1",
                "assuNo": null,
                "status": "FIMP",
                "date": "2024-02-01",
                "textOfAssurance": null,
                "extent": "Ministry will submit full implementation report on district clinics."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": null,
                "text": "Implementation Report\nAction taken: The assurance has been fulfilled on 01/04/2024 with full compliance across all districts."
            })),
        ];
        let mut ctx_ir = Context::new();
        ctx_ir.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_ir.insert("retrieval_url".into(), Value::Null);
        ctx_ir.insert("dataset_url".into(), json!("https://sansad.in/api/rs"));
        ctx_ir.insert("secondary_url".into(), Value::Null);
        ctx_ir.insert(
            "secondary_dataset_url".into(),
            json!("https://sansad.in/getFile/ir-readable.pdf"),
        );
        ctx_ir.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "RS-NULL-1",
                "house_code": "RS",
                "ministry": "Health",
                "secondary_role": "implementation_report_pdf"
            }),
        );
        let out_ir = run_p6(&ir_rows, &ctx_ir).expect("p6 readable IR with raw_text null");
        assert!(
            out_ir.leads.is_empty(),
            "readable IR PDF with raw_text: null must clear, not falsely flag scanned_ir_pdf_no_text_layer"
        );
        assert_eq!(out_ir.cleared_count, 1);

        // 2. Unified null extNo/textOfAssurance/qtype/loksabha/house fallback must preserve extensions >= 2 (Critical!) and RS promise text.
        let ext_rows = vec![rec(json!({
            "assuNo": null,
            "oassuNo": null,
            "house": null,
            "house_code": "LS",
            "loksabha": null,
            "session": "3",
            "qno": "220",
            "qtype": null,
            "questionType": "SQ",
            "status": "PENDING",
            "date": "2024-09-01",
            "extNo": null,
            "extensions": 3,
            "extUpto": null,
            "egranted": "2025-06-30",
            "textOfAssurance": null,
            "extent": "The Ministry will table the railway bridge safety audit report."
        }))];
        let mut ctx_ext = Context::new();
        ctx_ext.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_ext.insert("retrieval_url".into(), Value::Null);
        ctx_ext.insert("dataset_url".into(), json!("https://sansad.in/api/ls"));
        ctx_ext.insert("expected_sha256".into(), json!(good_sha));
        ctx_ext.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "LS-EXT-NULL",
                "house_code": "LS",
                "loksabha": 18,
                "session": "3",
                "question_no": "220",
                "question_type": "SQ",
                "ministry": "Railways"
            }),
        );
        let out_ext = run_p6(&ext_rows, &ctx_ext).expect("p6 null alias ext");
        assert_eq!(out_ext.leads.len(), 1);
        assert_eq!(out_ext.leads[0].severity, Severity::Critical);
        assert_eq!(
            out_ext.leads[0].anomaly_metrics.get("extensions_count"),
            Some(&json!(3))
        );
        assert_eq!(
            out_ext.leads[0].anomaly_metrics.get("loksabha"),
            Some(&json!(18))
        );
        assert!(out_ext.leads[0]
            .anomaly_metrics
            .get("original_promise")
            .and_then(Value::as_str)
            .unwrap_or("")
            .contains("railway bridge safety audit report"));
        assert_eq!(
            out_ext.leads[0].source_url.as_deref(),
            Some("https://sansad.in/api/ls")
        );

        // 3. Mismatched SHA on 2nd primary record with observed_sha256: null must fail closed!
        let sha_rows = vec![
            rec(json!({
                "assuNo": "LS-SHA-OK",
                "status": "PENDING",
                "date": "2024-01-01",
                "observed_sha256": good_sha
            })),
            rec(json!({
                "assuNo": "LS-SHA-OTHER",
                "status": "PENDING",
                "date": "2024-01-02",
                "observed_sha256": null,
                "sha256": bad_sha
            })),
        ];
        let mut ctx_sha = Context::new();
        ctx_sha.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_sha.insert("expected_sha256".into(), json!(good_sha));
        ctx_sha.insert(
            "parliaments_to_do_list".into(),
            json!({"assurance_ref": "LS-SHA-OK", "house_code": "LS", "ministry": "Health"}),
        );
        let out_sha = run_p6(&sha_rows, &ctx_sha).expect("p6 2nd rec sha mismatch");
        assert!(out_sha.leads.is_empty());
        assert_eq!(out_sha.unevaluable_count, 1);
        assert_eq!(
            out_sha.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );

        // 4. Mismatched SHA on 2nd secondary page must fail closed!
        let sec_sha_rows = vec![
            rec(json!({"assuNo": "LS-SEC-2", "status": "PENDING", "date": "2024-01-01"})),
            rec(
                json!({"document": "secondary", "page": 1, "secondary_sha256": good_sha, "raw_text": "Page 1 text"}),
            ),
            rec(
                json!({"document": "secondary", "page": 2, "secondary_sha256": null, "sha256": bad_sha, "raw_text": "ANSWER: Page 2"}),
            ),
        ];
        let mut ctx_sec = Context::new();
        ctx_sec.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_sec.insert("secondary_expected_sha256".into(), json!(good_sha));
        ctx_sec.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "LS-SEC-2",
                "house_code": "LS",
                "ministry": "Health",
                "secondary_role": "question_pdf"
            }),
        );
        let out_sec = run_p6(&sec_sha_rows, &ctx_sec).expect("p6 2nd sec sha mismatch");
        assert!(out_sec.leads.is_empty());
        assert_eq!(out_sec.unevaluable_count, 1);
        assert_eq!(
            out_sec.engine_meta.get("reason"),
            Some(&json!("secondary_sha256_mismatch"))
        );
    }

    #[test]
    fn audit49_question_pdf_excerpt_prefers_page2_answer_over_page1_subject_fallback() {
        let pages = vec![
            rec(json!({
                "page": 1,
                "raw_text": "LOK SABHA STARRED QUESTION NO. 101 REGARDING RURAL HIGHWAY BRIDGES. Will the Minister state the status?"
            })),
            rec(json!({
                "page": 2,
                "raw_text": "ANSWER (SHRI NITIN GADKARI): A detailed statement on rural highway bridges is laid on the Table of the House."
            })),
        ];
        let (pg, excerpt, _) = extract_question_pdf_excerpt(&pages, "Rural Highway Bridges");
        assert_eq!(
            pg, 2,
            "explicit ANSWER on page 2 must beat page-1 subject fallback"
        );
        assert!(excerpt.starts_with("ANSWER"));
    }

    #[test]
    fn audit12_registry_neutrality_lint_survives_forbidden_external_fields() {
        let rows = vec![rec(json!({
            "assuNo": "LS-FRAUD-99",
            "status": "PENDING",
            "date": "2024-01-01",
            "impRecordNo": "IMP-THEFT-2024",
            "irUrl": "https://sansad.in/getFile/anti-corruption-report.pdf"
        }))];
        let mut ctx = Context::new();
        ctx.insert("as_of_date".into(), json!("2025-01-01"));
        ctx.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_key": "anti-corruption-key-99",
                "assurance_ref": "LS-FRAUD-99",
                "house_code": "LS",
                "ministry": "Anti-Corruption & Vigilance",
                "ministry_key": "anti-corruption-vigilance",
                "subject": "Fraud prevention audit"
            }),
        );
        let res = crate::registry::run_engine("P6", &rows, &ctx)
            .expect("P6 via registry::run_engine must pass neutrality lint");
        assert_eq!(res.leads.len(), 1);
        // VB-H57: lead.source_locator uses neutralized safe_source_locator.
        let loc = res.leads[0].source_locator.as_deref().unwrap_or("");
        assert!(!loc.to_ascii_lowercase().contains("fraud"));
        // VB-L72: ir_url failing scan_forbidden_terms is omitted as null rather than mutated into a broken URL.
        assert_eq!(
            res.leads[0].anomaly_metrics.get("ir_url"),
            Some(&Value::Null)
        );

        // VB-L72: statutory agency names are preserved verbatim in prose (no ACB_RE rewrite),
        // and clean HTTPS ir_url is preserved verbatim without prose substitution.
        assert_eq!(
            neutral_text("Anti-Corruption Bureau report under Prevention of Corruption Act"),
            "Anti-Corruption Bureau report under Prevention of Corruption Act"
        );
        let rows_clean = vec![rec(json!({
            "assuNo": "LS-CLEAN-1",
            "status": "PENDING",
            "date": "2024-01-01",
            "irUrl": "https://sansad.in/getFile/assurances/LS-CLEAN-1-report.pdf"
        }))];
        let mut ctx_clean = Context::new();
        ctx_clean.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_clean.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "LS-CLEAN-1",
                "house_code": "LS",
                "ministry": "Personnel, Public Grievances and Pensions"
            }),
        );
        let res_clean = crate::registry::run_engine("P6", &rows_clean, &ctx_clean)
            .expect("clean irUrl must pass neutrality lint");
        assert_eq!(
            res_clean.leads[0].anomaly_metrics.get("ir_url"),
            Some(&json!(
                "https://sansad.in/getFile/assurances/LS-CLEAN-1-report.pdf"
            ))
        );
    }

    #[test]
    fn stack02_p6_ist_dates_missing_fulfillment_date_conflicting_exact_id_and_undated_promise() {
        // 1. VB-M112: midnight IST serialized as UTC shifts to next day in IST (2024-04-01, FY2024-25).
        assert_eq!(
            parse_parliament_date(Some(&json!("2024-03-31T18:30:00.000Z"))),
            NaiveDate::from_ymd_opt(2024, 4, 1)
        );

        // 2. VB-M117: fully_implemented with unparseable/missing fulfillment date fails closed as missing_fulfillment_date.
        let unparsed_fimp = vec![rec(json!({
            "assuNo": "LS-FIMP-NODATE",
            "status": "FULLY IMPLEMENTED",
            "date": "2024-01-01",
            "impRecordNo": "Statement-Without-Date"
        }))];
        let mut ctx = Context::new();
        ctx.insert("as_of_date".into(), json!("2025-01-01"));
        ctx.insert(
            "parliaments_to_do_list".into(),
            json!({"assurance_ref": "LS-FIMP-NODATE", "house_code": "LS", "ministry": "Health"}),
        );
        let out_nodate = run_p6(&unparsed_fimp, &ctx).expect("p6 missing fulfillment date");
        assert!(out_nodate.leads.is_empty());
        assert_eq!(out_nodate.cleared_count, 0);
        assert_eq!(out_nodate.unevaluable_count, 1);
        assert_eq!(
            out_nodate.engine_meta.get("reason"),
            Some(&json!("missing_fulfillment_date"))
        );

        // 3. VB-M117: duplicate exact-ID rows with conflicting statuses fail closed as ambiguous_row_match
        //    even when one row has a much longer textOfAssurance.
        let dup_exact = vec![
            rec(json!({
                "assuNo": "LS-DUP-1",
                "status": "PENDING",
                "date": "2024-01-01",
                "textOfAssurance": "Short pending assurance text."
            })),
            rec(json!({
                "assuNo": "LS-DUP-1",
                "status": "FULLY IMPLEMENTED",
                "date": "2024-01-01",
                "impRecordNo": "S-1 01-03-2024",
                "textOfAssurance": "Much longer assurance text describing the ministry promise in detail to beat length scoring."
            })),
        ];
        let mut ctx_dup = Context::new();
        ctx_dup.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_dup.insert(
            "parliaments_to_do_list".into(),
            json!({"assurance_ref": "LS-DUP-1", "house_code": "LS", "ministry": "Health"}),
        );
        let out_dup = run_p6(&dup_exact, &ctx_dup).expect("p6 conflicting exact id");
        assert!(out_dup.leads.is_empty());
        assert_eq!(out_dup.cleared_count, 0);
        assert_eq!(out_dup.unevaluable_count, 1);
        assert_eq!(
            out_dup.engine_meta.get("reason"),
            Some(&json!("ambiguous_row_match"))
        );

        // 4. VB-L72: unparseable spec.promise_date leaves promise_date null and locator "undated".
        let undated_drop = vec![rec(json!({
            "assuNo": "LS-UNDATED-1",
            "status": "DROPPED",
            "date": "not-a-date"
        }))];
        let mut ctx_undated = Context::new();
        ctx_undated.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_undated.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "LS-UNDATED-1",
                "house_code": "LS",
                "ministry": "Health",
                "promise_date": "TBD-raw-string"
            }),
        );
        let out_undated = run_p6(&undated_drop, &ctx_undated).expect("p6 undated");
        assert_eq!(out_undated.leads.len(), 1);
        assert_eq!(
            out_undated.leads[0].anomaly_metrics.get("promise_date"),
            Some(&Value::Null)
        );
        assert_eq!(
            out_undated.leads[0].source_locator.as_deref(),
            Some("Lok Sabha LS-UNDATED-1 (undated)")
        );
    }

    #[test]
    fn aw012_run_p6_loksabha_never_emits_zero_and_falls_back_to_spec() {
        for bad_row_val in [
            json!(false),
            json!(true),
            json!("N/A"),
            json!(0),
            json!("0"),
        ] {
            let rows = vec![rec(json!({
                "assuNo": "LS-100",
                "loksabha": bad_row_val,
                "status": "PENDING",
                "date": "2024-01-01"
            }))];
            let mut ctx_fallback = Context::new();
            ctx_fallback.insert("as_of_date".into(), json!("2025-01-01"));
            ctx_fallback.insert(
                "parliaments_to_do_list".into(),
                json!({
                    "assurance_ref": "LS-100",
                    "house_code": "LS",
                    "loksabha": 17,
                    "ministry": "Health"
                }),
            );
            let out_fallback = run_p6(&rows, &ctx_fallback).expect("p6 fallback to spec loksabha");
            assert_eq!(out_fallback.leads.len(), 1);
            assert_eq!(
                out_fallback.leads[0].anomaly_metrics.get("loksabha"),
                Some(&json!(17)),
                "invalid row loksabha {bad_row_val:?} must fall back to spec.loksabha=17"
            );

            let mut ctx_none = Context::new();
            ctx_none.insert("as_of_date".into(), json!("2025-01-01"));
            ctx_none.insert(
                "parliaments_to_do_list".into(),
                json!({
                    "assurance_ref": "LS-100",
                    "house_code": "LS",
                    "loksabha": "N/A",
                    "ministry": "Health"
                }),
            );
            let out_none = run_p6(&rows, &ctx_none).expect("p6 null loksabha when both invalid");
            assert_eq!(out_none.leads.len(), 1);
            assert_eq!(
                out_none.leads[0].anomaly_metrics.get("loksabha"),
                Some(&Value::Null),
                "invalid row and spec loksabha {bad_row_val:?} must emit null, never 0"
            );
        }
    }

    #[test]
    fn vb2_h27_h28_h32_m41_m42_p6_fixes() {
        let pri_sha = "1".repeat(64);
        let sec_sha = "2".repeat(64);

        // VB2-AWD-H32: untagged/wrapped secondary PDF with secondary_digest_verified: false MUST fail closed
        let untagged_fail = vec![
            rec(json!({"assuNo": "LS-100", "status": "FULLY IMPLEMENTED", "date": "2024-01-01"})),
            rec(
                json!({"page": 1, "raw_text": "Implementation Report laid on 01-02-2024 detailing full compliance with the parliamentary assurance."}),
            ),
        ];
        let mut ctx_fail = Context::new();
        ctx_fail.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_fail.insert("digest_verified".into(), json!(true));
        ctx_fail.insert("secondary_digest_verified".into(), json!(false));
        ctx_fail.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "LS-100",
                "house_code": "LS",
                "ministry": "Health",
                "secondary_role": "implementation_report_pdf"
            }),
        );
        let res_fail = crate::registry::run_engine("P6", &untagged_fail, &ctx_fail).unwrap();
        assert_eq!(res_fail.cleared_count, 0);
        assert!(res_fail.unevaluable_count >= 1);
        assert_eq!(
            res_fail.engine_meta["reason"],
            json!("digest_verification_failed")
        );

        // VB2-AWD-H32: valid untagged secondary PDF carrying sec_sha must NOT trigger primary_sha256_mismatch
        let untagged_valid = vec![
            rec(
                json!({"assuNo": "LS-100", "status": "FULLY IMPLEMENTED", "date": "2024-01-01", "sha256": pri_sha}),
            ),
            rec(
                json!({"page": 1, "raw_text": "Implementation Report laid on 01-02-2024 detailing full compliance with the parliamentary assurance.", "sha256": sec_sha}),
            ),
        ];
        let mut ctx_valid = Context::new();
        ctx_valid.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_valid.insert("expected_sha256".into(), json!(pri_sha));
        ctx_valid.insert("secondary_expected_sha256".into(), json!(sec_sha));
        ctx_valid.insert("digest_verified".into(), json!(true));
        ctx_valid.insert("secondary_digest_verified".into(), json!(true));
        ctx_valid.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "LS-100",
                "house_code": "LS",
                "ministry": "Health",
                "secondary_role": "implementation_report_pdf"
            }),
        );
        let res_valid = crate::registry::run_engine("P6", &untagged_valid, &ctx_valid).unwrap();
        assert_eq!(res_valid.cleared_count, 1);
        assert_eq!(res_valid.unevaluable_count, 0);

        // VB2-AWD-M41: undated DROPPED assurance with forbidden stem in session + secondary_url with forbidden stem passes registry lint
        let rows_m41 = vec![
            rec(json!({
                "assuNo": "LS-200",
                "status": "DROPPED",
                "session": "Special Fraud Session",
                "textOfAssurance": "Assurance under Prevention of Corruption Act 1988 for compliance tracking."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "ANSWER: Detailed parliamentary reply regarding compliance tracking and public oversight."
            })),
        ];
        let mut ctx_m41 = Context::new();
        ctx_m41.insert("as_of_date".into(), json!("2025-01-01"));
        ctx_m41.insert(
            "secondary_url".into(),
            json!("https://sansad.in/getFile/anti-corruption-report.pdf"),
        );
        ctx_m41.insert(
            "parliaments_to_do_list".into(),
            json!({
                "assurance_ref": "LS-200",
                "house_code": "LS",
                "ministry": "Health",
                "secondary_role": "question_pdf"
            }),
        );
        let res_m41 = crate::registry::run_engine("P6", &rows_m41, &ctx_m41)
            .expect("P6 must neutralize session and guard secondary_url so registry lint passes");
        assert_eq!(res_m41.leads.len(), 1);

        // VB2-AWD-M42: 599-char vs 600-char fallback rows and unknown top_status must still detect AmbiguousConflict
        let spec_m42: Map<String, Value> = serde_json::from_value(json!({
            "assurance_ref": "LS-999",
            "house_code": "LS",
            "session": "15",
            "question_no": "123",
            "ministry": "Health",
            "subject": "Hospital Staffing"
        }))
        .unwrap();
        let rows_cliff = vec![
            rec(json!({
                "session": "15",
                "qno": "123",
                "ministry": "Health",
                "subject": "Hospital Staffing",
                "status": "PENDING",
                "textOfAssurance": "a".repeat(599)
            })),
            rec(json!({
                "session": "15",
                "qno": "123",
                "ministry": "Health",
                "subject": "Hospital Staffing",
                "status": "FULLY IMPLEMENTED",
                "textOfAssurance": "a".repeat(600)
            })),
        ];
        assert!(matches!(
            select_matching_assurance_rows(&rows_cliff, &spec_m42),
            RowMatchOutcome::AmbiguousConflict
        ));
        let rows_unk_top = vec![
            rec(json!({
                "session": "15",
                "qno": "123",
                "ministry": "Health",
                "subject": "Hospital Staffing",
                "status": "",
                "textOfAssurance": "a".repeat(600)
            })),
            rec(json!({
                "session": "15",
                "qno": "123",
                "ministry": "Health",
                "subject": "Hospital Staffing",
                "status": "PENDING",
                "textOfAssurance": "a".repeat(500)
            })),
            rec(json!({
                "session": "15",
                "qno": "123",
                "ministry": "Health",
                "subject": "Hospital Staffing",
                "status": "FULLY IMPLEMENTED",
                "textOfAssurance": "a".repeat(450)
            })),
        ];
        assert!(matches!(
            select_matching_assurance_rows(&rows_unk_top, &spec_m42),
            RowMatchOutcome::AmbiguousConflict
        ));

        // VB2-AWD-H27 & H28: pre-scrubbed IR PDF excerpt does not leak bisected Aadhaar and neutralizes split statutory phrases
        let pii_pad = "Implementation details for parliamentary compliance ".repeat(7);
        let ir_pages = vec![rec(json!({
            "page": 1,
            "raw_text": format!("Action Taken: {pii_pad}Prevention of Corruption Act 1988 Aadhaar 2345 6789 0123")
        }))];
        let (_, _, _, exc, _) = extract_ir_pdf_summary(&ir_pages);
        assert!(!exc.contains("2345 6789"), "Aadhaar prefix leaked: {exc}");
        assert!(
            scan_forbidden_terms(&exc).is_empty(),
            "forbidden term leaked: {exc}"
        );
    }
}
