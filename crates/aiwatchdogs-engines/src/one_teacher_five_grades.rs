//! P5: One Teacher, Five Grades — single-teacher & primary-staffing concentration audit on UDISE+ reports.
//!
//! Reads pinned official Ministry of Education UDISE+ booklets across Tables 2.2 (requiring
//! `"Single Teacher"` heading), 3.3, 4.3, and 5.2 (requiring `"Government"` heading), merges
//! multi-line wrapped State/UT rows up to 5 lines, safely parses `table_pages`, and applies
//! RTE Act 2009 Schedule staffing thresholds.

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use aiwatchdogs_core::models::{AuditLead, Citation, Severity};
use aiwatchdogs_core::safety::{sanitize_external_neutrality_text, scrub_pii};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_reason, first_non_blank_value, normalize_as_of_date_val,
    record_is_secondary, truncate_scrubbed_then_neutralize, validate_safe_citation_url,
};
use crate::{Context, EngineError, EngineOutput, Record};

pub const ONE_TEACHER_FIVE_GRADES_METHODOLOGY: &str = "P5";

pub const HIGH_CONCENTRATION_SHARE_PCT: f64 = 10.0;
pub const MIN_SINGLE_TEACHER_SCHOOLS_FOR_SHARE: i64 = 100;
pub const SEVERE_OVERCROWDING_STUDENTS_PER_TEACHER: f64 = 30.0;
pub const MIN_SINGLE_TEACHER_SCHOOLS_FOR_PTR: i64 = 500;
pub const GOV_PRIMARY_MIN_AVG_TEACHERS: f64 = 2.0;
pub const MIN_GOV_PRIMARY_SCHOOLS: i64 = 100;

static NON_ALNUM_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9\s]+").expect("valid NON_ALNUM_SPACE_RE"));
static HEADER_OR_FOOTER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:\d{1,3}|Table\s+\d+\.\d+.*|India/State.*|Total\s+number.*|Number\s+of\s+.*|Enrolment\s+of\s+.*|Schools\s+with\s+.*|Teachers\s+in\s+.*|Enrolments\s+in\s+.*|Source:.*|\(1\).*)$",
    )
    .expect("valid HEADER_OR_FOOTER_RE")
});
static COLUMN_SUBHEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:primary|upper\s+primary|secondary|higher\s+secondary|pre[\s-]?primary|elementary|management|managements|government|govt\.?|aided|unaided|private|schools?|teachers?|enrolments?|enrolment|students?|pupils?|ratio|ptr|average|avg\.?|total|zero|single|classes|class|category|others?|state/?ut|states/?uts|all\s+management|foundational|preparatory|middle)\b",
    )
    .expect("valid COLUMN_SUBHEADER_RE")
});
static INDIA_ROW_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^India\s+\d").expect("valid INDIA_ROW_RE"));

const KNOWN_STATE_UT_KEYS: &[&str] = &[
    "india",
    "andaman-nicobar-islands",
    "andhra-pradesh",
    "arunachal-pradesh",
    "assam",
    "bihar",
    "chandigarh",
    "chhattisgarh",
    "dadra-nagar-haveli-daman-diu",
    "delhi",
    "goa",
    "gujarat",
    "haryana",
    "himachal-pradesh",
    "jammu-kashmir",
    "jharkhand",
    "karnataka",
    "kerala",
    "ladakh",
    "lakshadweep",
    "madhya-pradesh",
    "maharashtra",
    "manipur",
    "meghalaya",
    "mizoram",
    "nagaland",
    "odisha",
    "puducherry",
    "punjab",
    "rajasthan",
    "sikkim",
    "tamil-nadu",
    "telangana",
    "tripura",
    "uttar-pradesh",
    "uttarakhand",
    "west-bengal",
];

fn is_valid_udise_state_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_uppercase() {
        return false;
    }
    bytes[1..].iter().all(|&b| {
        b.is_ascii_alphabetic()
            || matches!(
                b,
                b'&' | b'.' | b',' | b'\'' | b'(' | b')' | b'/' | b'-' | b' '
            )
    })
}

fn collapse_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

fn format_int_commas(value: i64) -> String {
    let neg = value < 0;
    let digits = value.unsigned_abs().to_string();
    let mut rev = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            rev.push(',');
        }
        rev.push(ch);
    }
    let grouped: String = rev.chars().rev().collect();
    if neg {
        format!("-{grouped}")
    } else {
        grouped
    }
}

pub fn canonical_state_key(name: &str) -> String {
    let replaced = name.replace('&', " and ").to_lowercase();
    let collapsed = collapse_ws(&replaced);
    let cleaned = collapse_ws(&NON_ALNUM_SPACE_RE.replace_all(&collapsed, " "));
    match cleaned.as_str() {
        "daman and diu and dadra and nagar haveli"
        | "dadra and nagar haveli and daman and diu"
        | "daman and diu"
        | "dadra and nagar haveli" => "dadra-nagar-haveli-daman-diu".to_string(),
        "andaman and nicobar islands" => "andaman-nicobar-islands".to_string(),
        "jammu and kashmir" => "jammu-kashmir".to_string(),
        "nct of delhi" => "delhi".to_string(),
        other => other.replace(' ', "-"),
    }
}

#[derive(Debug, Clone)]
pub struct UdiseStateMetrics {
    pub academic_year: String,
    pub state_name: String,
    pub state_key: String,
    pub table_2_2_page: i64,
    pub table_3_3_page: i64,
    pub table_4_3_page: i64,
    pub table_5_2_page: i64,
    pub total_schools: i64,
    pub total_enrolments: i64,
    pub total_teachers: i64,
    pub overall_ptr: i64,
    pub avg_teachers_per_school: i64,
    pub avg_enrolments_per_school: i64,
    pub zero_enrolment_schools: i64,
    pub teachers_in_zero_enrolment_schools: i64,
    pub single_teacher_schools: i64,
    pub single_teacher_enrolments: i64,
    pub gov_total_schools: i64,
    pub gov_primary_1_5_schools: i64,
    pub gov_upper_primary_1_8_schools: i64,
    pub gov_total_teachers: i64,
    pub gov_primary_1_5_teachers: i64,
    pub gov_upper_primary_1_8_teachers: i64,
    pub gov_total_enrolments: i64,
    pub gov_primary_enrolments: i64,
}

impl UdiseStateMetrics {
    pub fn single_teacher_share_pct_raw(&self) -> f64 {
        if self.total_schools <= 0 {
            0.0
        } else {
            100.0 * (self.single_teacher_schools as f64) / (self.total_schools as f64)
        }
    }

    pub fn single_teacher_share_pct(&self) -> f64 {
        round2(self.single_teacher_share_pct_raw())
    }

    pub fn students_per_single_teacher_raw(&self) -> f64 {
        if self.single_teacher_schools <= 0 {
            0.0
        } else {
            (self.single_teacher_enrolments as f64) / (self.single_teacher_schools as f64)
        }
    }

    pub fn students_per_single_teacher(&self) -> f64 {
        round2(self.students_per_single_teacher_raw())
    }

    pub fn gov_school_share_pct(&self) -> f64 {
        if self.total_schools <= 0 {
            0.0
        } else {
            round2(100.0 * (self.gov_total_schools as f64) / (self.total_schools as f64))
        }
    }

    pub fn gov_primary_teachers_per_school_raw(&self) -> Option<f64> {
        if self.gov_primary_1_5_schools <= 0 {
            None
        } else {
            Some((self.gov_primary_1_5_teachers as f64) / (self.gov_primary_1_5_schools as f64))
        }
    }

    pub fn gov_primary_teachers_per_school(&self) -> Option<f64> {
        self.gov_primary_teachers_per_school_raw().map(round2)
    }

    pub fn gov_overall_ptr(&self) -> Option<f64> {
        if self.gov_total_teachers <= 0 {
            None
        } else {
            Some(round2(
                (self.gov_total_enrolments as f64) / (self.gov_total_teachers as f64),
            ))
        }
    }

    pub fn gov_primary_ptr(&self) -> Option<f64> {
        if self.gov_primary_1_5_teachers <= 0
            || self.gov_total_schools != self.gov_primary_1_5_schools
        {
            None
        } else {
            Some(round2(
                (self.gov_primary_enrolments as f64) / (self.gov_primary_1_5_teachers as f64),
            ))
        }
    }

    pub fn single_teacher_vs_gov_schools_pct(&self) -> f64 {
        if self.gov_total_schools <= 0 {
            0.0
        } else {
            round2(100.0 * (self.single_teacher_schools as f64) / (self.gov_total_schools as f64))
        }
    }

    pub fn validate_metric_bounds(&self) -> Result<(), &'static str> {
        if self.total_schools <= 0 {
            return Err("non_positive_total_schools");
        }
        let nonneg_counts = [
            self.total_enrolments,
            self.total_teachers,
            self.overall_ptr,
            self.avg_teachers_per_school,
            self.avg_enrolments_per_school,
            self.zero_enrolment_schools,
            self.teachers_in_zero_enrolment_schools,
            self.single_teacher_schools,
            self.single_teacher_enrolments,
            self.gov_total_schools,
            self.gov_primary_1_5_schools,
            self.gov_upper_primary_1_8_schools,
            self.gov_total_teachers,
            self.gov_primary_1_5_teachers,
            self.gov_upper_primary_1_8_teachers,
            self.gov_total_enrolments,
            self.gov_primary_enrolments,
        ];
        if nonneg_counts.iter().any(|&v| v < 0) {
            return Err("negative_udise_count");
        }
        if self.single_teacher_schools > self.total_schools {
            return Err("single_teacher_schools_exceed_total_schools");
        }
        if self.zero_enrolment_schools > self.total_schools {
            return Err("zero_enrolment_schools_exceed_total_schools");
        }
        if self.single_teacher_schools == 0 && self.single_teacher_enrolments > 0 {
            return Err("single_teacher_enrolments_without_schools");
        }
        if self.single_teacher_enrolments > self.total_enrolments {
            return Err("single_teacher_enrolments_exceed_total_enrolments");
        }
        if self.gov_total_schools > self.total_schools {
            return Err("gov_total_schools_exceed_total_schools");
        }
        if self.gov_primary_1_5_schools > self.gov_total_schools {
            return Err("gov_primary_schools_exceed_gov_total_schools");
        }
        if self.gov_total_teachers > self.total_teachers {
            return Err("gov_total_teachers_exceed_total_teachers");
        }
        if self.gov_primary_1_5_teachers > self.gov_total_teachers {
            return Err("gov_primary_teachers_exceed_gov_total_teachers");
        }
        if self.gov_total_enrolments > self.total_enrolments {
            return Err("gov_total_enrolments_exceed_total_enrolments");
        }
        if self.gov_primary_enrolments > self.gov_total_enrolments {
            return Err("gov_primary_enrolments_exceed_gov_total_enrolments");
        }
        let share = self.single_teacher_share_pct_raw();
        let gov_share = self.gov_school_share_pct();
        let ptr = self.students_per_single_teacher_raw();
        if !share.is_finite()
            || !(0.0..=100.0).contains(&share)
            || !gov_share.is_finite()
            || !(0.0..=100.0).contains(&gov_share)
            || !ptr.is_finite()
            || ptr < 0.0
        {
            return Err("ratio_out_of_bounds");
        }
        if let Some(avg) = self.gov_primary_teachers_per_school_raw() {
            if !avg.is_finite() || avg < 0.0 {
                return Err("gov_primary_avg_out_of_bounds");
            }
        }
        Ok(())
    }
}

fn leading_name_before_int_cols(line: &str, min_cols: usize) -> String {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() <= min_cols {
        return String::new();
    }
    toks[..toks.len() - min_cols].join(" ")
}

fn is_known_state_or_ut_key(key: &str) -> bool {
    KNOWN_STATE_UT_KEYS.contains(&key)
}

fn has_trailing_int_cols(line: &str, min_cols: usize) -> bool {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < min_cols {
        return false;
    }
    toks[toks.len() - min_cols..]
        .iter()
        .all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
}

fn has_ascii_digit(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_digit())
}

/// Merge multi-line wrapped State/UT names (up to 5 lines total) terminating on a data row.
pub fn merge_wrapped_table_lines(text: &str, min_cols: usize) -> Vec<String> {
    let lines: Vec<String> = text
        .lines()
        .map(collapse_ws)
        .filter(|ln| !ln.is_empty())
        .collect();
    let is_skippable_header =
        |ln: &str| HEADER_OR_FOOTER_RE.is_match(ln) || COLUMN_SUBHEADER_RE.is_match(ln);
    let mut merged = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    while i < lines.len() {
        let cur = &lines[i];
        if !is_skippable_header(cur) && !has_ascii_digit(cur) {
            let mut j = i + 1;
            let max_j = lines.len().min(i + 5);
            while j < max_j && !is_skippable_header(&lines[j]) && !has_ascii_digit(&lines[j]) {
                j += 1;
            }
            if j < max_j
                && !HEADER_OR_FOOTER_RE.is_match(&lines[j])
                && !INDIA_ROW_RE.is_match(&lines[j])
                && has_trailing_int_cols(&lines[j], min_cols)
            {
                let standalone_name = leading_name_before_int_cols(&lines[j], min_cols);
                let candidate = lines[i..=j].join(" ");
                let merged_name = leading_name_before_int_cols(&candidate, min_cols);
                let standalone_known = !standalone_name.is_empty()
                    && is_known_state_or_ut_key(&canonical_state_key(&standalone_name));
                let merged_known = !merged_name.is_empty()
                    && is_known_state_or_ut_key(&canonical_state_key(&merged_name));
                if !(standalone_known && !merged_known) {
                    merged.push(candidate);
                    i = j + 1;
                    continue;
                }
            }
        }
        merged.push(cur.clone());
        i += 1;
    }
    merged
}

pub fn extract_udise_table_rows(
    page_text: &str,
    expected_cols: usize,
) -> HashMap<String, (String, Vec<i64>)> {
    let mut out = HashMap::new();
    if expected_cols == 0 {
        return out;
    }

    for line in merge_wrapped_table_lines(page_text, expected_cols) {
        if HEADER_OR_FOOTER_RE.is_match(&line) {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() <= expected_cols {
            continue;
        }
        let split_idx = tokens.len() - expected_cols;
        let num_tokens = &tokens[split_idx..];
        if !num_tokens
            .iter()
            .all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        let name = tokens[..split_idx].join(" ");
        if !is_valid_udise_state_name(&name) {
            continue;
        }
        let vals: Option<Vec<i64>> = num_tokens.iter().map(|t| t.parse::<i64>().ok()).collect();
        if let Some(v) = vals {
            if v.len() == expected_cols {
                out.insert(canonical_state_key(&name), (name, v));
            }
        }
    }
    out
}

type UdiseTableRows = HashMap<String, (String, Vec<i64>)>;

fn find_table_page_and_rows(
    pages: &BTreeMap<i64, String>,
    preferred_page: i64,
    table_prefix: &str,
    required_phrase: Option<&str>,
    expected_cols: usize,
    key: &str,
    fallback_key: &str,
) -> Option<(i64, UdiseTableRows)> {
    let prefix_low = table_prefix.to_lowercase();
    let req_low = required_phrase.map(str::to_lowercase);
    let matches_page = |txt: &str| -> bool {
        let norm = collapse_ws(txt).to_lowercase();
        let has_bounded_prefix = norm.match_indices(&prefix_low).any(|(idx, _)| {
            let after = &norm[idx + prefix_low.len()..];
            !after
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit() || c == '.')
        });
        has_bounded_prefix
            && req_low
                .as_deref()
                .is_none_or(|phrase| norm.contains(phrase))
    };

    // Prefer the hinted page only when it matches the table heading AND yields parsed table rows
    // containing the requested state/UT (skipping TOC / narrative pages with matching headings).
    let mut fallback_nonempty: Option<(i64, UdiseTableRows)> = None;
    if let Some(pref_txt) = pages.get(&preferred_page) {
        if matches_page(pref_txt) {
            let rows = extract_udise_table_rows(pref_txt, expected_cols);
            if rows.contains_key(key) || rows.contains_key(fallback_key) {
                return Some((preferred_page, rows));
            }
            if !rows.is_empty() {
                fallback_nonempty = Some((preferred_page, rows));
            }
        }
    }
    for (&pg, txt) in pages {
        if pg == preferred_page || !matches_page(txt) {
            continue;
        }
        let rows = extract_udise_table_rows(txt, expected_cols);
        if rows.is_empty() {
            continue;
        }
        if rows.contains_key(key) || rows.contains_key(fallback_key) {
            return Some((pg, rows));
        }
        if fallback_nonempty.is_none() {
            fallback_nonempty = Some((pg, rows));
        }
    }
    fallback_nonempty
}

fn safe_https_url(val: Option<&Value>) -> Option<String> {
    validate_safe_citation_url(val.and_then(Value::as_str)?)
}

fn non_empty_sha_lower(val: Option<&Value>) -> Option<String> {
    let s = val.and_then(Value::as_str)?.trim().to_lowercase();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn pages_map(records: &[Record]) -> BTreeMap<i64, String> {
    let mut out: BTreeMap<i64, String> = BTreeMap::new();
    for rec in records {
        if record_is_secondary(rec) {
            continue;
        }
        let pg = match rec.get("page") {
            Some(Value::Number(n)) => n.as_i64(),
            Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
            _ => None,
        };
        let Some(page_num) = pg.filter(|&p| p > 0) else {
            continue;
        };
        let raw_txt = first_non_blank_value(rec, &["raw_text", "text"]).and_then(Value::as_str);
        if let Some(txt) = raw_txt {
            out.entry(page_num)
                .and_modify(|existing| {
                    if !existing.is_empty() && !existing.ends_with('\n') {
                        existing.push('\n');
                    }
                    existing.push_str(txt);
                })
                .or_insert_with(|| txt.to_string());
        }
    }
    out
}

fn safe_page_num(raw: Option<&Value>, default: i64) -> i64 {
    match raw {
        Some(Value::Number(n)) => n.as_i64().filter(|&v| v >= 1).unwrap_or(default),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                trimmed
                    .parse::<i64>()
                    .ok()
                    .filter(|&v| v >= 1)
                    .unwrap_or(default)
            } else {
                default
            }
        }
        _ => default,
    }
}

pub fn extract_state_metrics_from_pages(
    pages: &BTreeMap<i64, String>,
    academic_year: &str,
    state_name: &str,
    table_pages: Option<&Map<String, Value>>,
    state_key: Option<&str>,
) -> Option<UdiseStateMetrics> {
    let key = state_key
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| canonical_state_key(state_name));
    let fallback_key = canonical_state_key(state_name);

    let (p22, rows22) = find_table_page_and_rows(
        pages,
        safe_page_num(table_pages.and_then(|m| m.get("table_2_2")), 32),
        "Table 2.2",
        Some("Single Teacher"),
        10,
        &key,
        &fallback_key,
    )?;
    let (p33, rows33) = find_table_page_and_rows(
        pages,
        safe_page_num(table_pages.and_then(|m| m.get("table_3_3")), 42),
        "Table 3.3",
        Some("Government"),
        11,
        &key,
        &fallback_key,
    )?;
    let (p43, rows43) = find_table_page_and_rows(
        pages,
        safe_page_num(table_pages.and_then(|m| m.get("table_4_3")), 54),
        "Table 4.3",
        Some("Government"),
        11,
        &key,
        &fallback_key,
    )?;
    let (p52, rows52) = find_table_page_and_rows(
        pages,
        safe_page_num(table_pages.and_then(|m| m.get("table_5_2")), 86),
        "Table 5.2",
        Some("Government"),
        7,
        &key,
        &fallback_key,
    )?;

    let (printed_name, v22) = rows22.get(&key).or_else(|| rows22.get(&fallback_key))?;
    let (_, v33) = rows33.get(&key).or_else(|| rows33.get(&fallback_key))?;
    let (_, v43) = rows43.get(&key).or_else(|| rows43.get(&fallback_key))?;
    let (_, v52) = rows52.get(&key).or_else(|| rows52.get(&fallback_key))?;

    Some(UdiseStateMetrics {
        academic_year: academic_year.to_string(),
        state_name: if key == "india" {
            printed_name.clone()
        } else {
            state_name.to_string()
        },
        state_key: key,
        table_2_2_page: p22,
        table_3_3_page: p33,
        table_4_3_page: p43,
        table_5_2_page: p52,
        total_schools: v22[0],
        total_enrolments: v22[1],
        total_teachers: v22[2],
        overall_ptr: v22[3],
        avg_teachers_per_school: v22[4],
        avg_enrolments_per_school: v22[5],
        zero_enrolment_schools: v22[6],
        teachers_in_zero_enrolment_schools: v22[7],
        single_teacher_schools: v22[8],
        single_teacher_enrolments: v22[9],
        gov_total_schools: v33[0],
        gov_primary_1_5_schools: v33[1],
        gov_upper_primary_1_8_schools: v33[2],
        gov_total_teachers: v43[0],
        gov_primary_1_5_teachers: v43[1],
        gov_upper_primary_1_8_teachers: v43[2],
        gov_total_enrolments: v52[0],
        gov_primary_enrolments: v52[2],
    })
}

pub fn evaluate_state_metrics(
    m: &UdiseStateMetrics,
) -> (
    bool,
    Vec<&'static str>,
    &'static str,
    &'static str,
    Severity,
) {
    // Compare raw unrounded ratios against thresholds and severity cutoffs before display rounding.
    let share_pct = m.single_teacher_share_pct_raw();
    let per_teacher = m.students_per_single_teacher_raw();
    let gov_avg = m.gov_primary_teachers_per_school_raw();

    let high_share = m.single_teacher_schools >= MIN_SINGLE_TEACHER_SCHOOLS_FOR_SHARE
        && share_pct >= HIGH_CONCENTRATION_SHARE_PCT;
    let severe_overcrowding = m.single_teacher_schools >= MIN_SINGLE_TEACHER_SCHOOLS_FOR_PTR
        && per_teacher > SEVERE_OVERCROWDING_STUDENTS_PER_TEACHER;
    let gov_primary_understaffed = m.gov_primary_1_5_schools >= MIN_GOV_PRIMARY_SCHOOLS
        && gov_avg.is_some_and(|avg| avg < GOV_PRIMARY_MIN_AVG_TEACHERS);

    let mut triggered = Vec::new();
    if high_share {
        triggered.push("single_teacher_share_ge_10pct");
    }
    if severe_overcrowding {
        triggered.push("students_per_single_teacher_gt_30");
    }
    if gov_primary_understaffed {
        triggered.push("gov_primary_avg_teachers_lt_2");
    }
    if triggered.is_empty() {
        return (false, triggered, "", "", Severity::Low);
    }

    let (signal_category, rule_triggered) = if high_share && severe_overcrowding {
        (
            "severe_concentration_and_overcrowding",
            "P5-CONCENTRATION-OVERCROWDING",
        )
    } else if high_share && gov_primary_understaffed {
        (
            "high_concentration_and_understaffing",
            "P5-CONCENTRATION-UNDERSTAFFING",
        )
    } else if high_share {
        ("high_single_teacher_concentration", "P5-HIGH-CONCENTRATION")
    } else if severe_overcrowding {
        (
            "severe_single_teacher_overcrowding",
            "P5-SEVERE-OVERCROWDING",
        )
    } else {
        ("gov_primary_understaffed", "P5-GOV-PRIMARY-UNDERSTAFFED")
    };

    let severity = if (high_share && share_pct >= 15.0)
        || (m.single_teacher_schools >= MIN_SINGLE_TEACHER_SCHOOLS_FOR_PTR && per_teacher >= 45.0)
        || (gov_primary_understaffed && gov_avg.is_some_and(|avg| avg < 1.85))
    {
        Severity::Critical
    } else if high_share || (severe_overcrowding && per_teacher >= 35.0) {
        Severity::High
    } else {
        Severity::Medium
    };

    (true, triggered, signal_category, rule_triggered, severity)
}

/// Run the P5 deterministic single-teacher & primary-staffing concentration check.
pub fn run_p5(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    let spec = ctx
        .get("one_teacher_five_grades")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let academic_year = spec
        .get("academic_year")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let state_name = spec
        .get("state_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let state_key = spec
        .get("state_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| canonical_state_key(&state_name));
    let is_ut = spec.get("is_ut").and_then(Value::as_bool).unwrap_or(false);
    let safe_academic_year = sanitize_external_neutrality_text(&scrub_pii(&academic_year));
    let safe_state_name = sanitize_external_neutrality_text(&scrub_pii(&state_name));
    let safe_state_key = sanitize_external_neutrality_text(&scrub_pii(&state_key));
    let default_doc_title = format!("UDISE+ {safe_academic_year} Booklet (Existing Structure)");
    let raw_doc_title = spec
        .get("source_document_title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_doc_title);
    let doc_title = sanitize_external_neutrality_text(&scrub_pii(raw_doc_title));
    let table_pages = spec.get("table_pages").and_then(Value::as_object);
    let retrieval_url = safe_https_url(first_non_blank_value(
        ctx,
        &["retrieval_url", "dataset_url"],
    ))
    .unwrap_or_default();
    let landing_url =
        safe_https_url(ctx.get("source_landing_page")).unwrap_or_else(|| retrieval_url.clone());
    let expected_sha = non_empty_sha_lower(ctx.get("expected_sha256"));
    let observed_sha = non_empty_sha_lower(ctx.get("observed_sha256"));
    let raw_official_publisher = ctx
        .get("official_publisher")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(
            "Department of School Education & Literacy, Ministry of Education, Government of India",
        );
    let official_publisher = sanitize_external_neutrality_text(&scrub_pii(raw_official_publisher));

    let mut meta = Map::new();
    if let Some(aod) = normalize_as_of_date_val(ctx.get("as_of_date"))
        .or_else(|| normalize_as_of_date_val(spec.get("as_of_date")))
    {
        meta.insert("as_of_date".into(), Value::String(aod));
    }
    meta.insert(
        "amount_type".into(),
        Value::String("school_staffing_and_enrolment".into()),
    );
    meta.insert("unevaluable_count".into(), json!(0));

    let make_uneval = |mut meta: Map<String, Value>, reason: Option<&str>, summary: String| {
        meta.insert("unevaluable_count".into(), json!(1));
        meta.insert("summary".into(), Value::String(summary));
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
            amount_type: "school_staffing_and_enrolment".into(),
            engine_meta: meta,
        })
    };

    if let Some(reason) = digest_gate_failure_reason(records, ctx) {
        let msg = match reason {
            "primary_sha256_mismatch" => {
                "P5 unevaluable: observed UDISE+ artifact SHA-256 does not match expected_sha256."
            }
            "secondary_sha256_mismatch" => {
                "P5 unevaluable: observed secondary SHA-256 does not match secondary_expected_sha256."
            }
            _ => "P5 unevaluable: UDISE+ artifact SHA-256 verification failed.",
        };
        return make_uneval(meta, Some(reason), msg.into());
    }
    let first_rec_sha = records
        .iter()
        .filter(|r| !record_is_secondary(r))
        .find_map(|r| {
            ["observed_sha256", "sha256"]
                .iter()
                .find_map(|key| non_empty_sha_lower(r.get(*key)))
        });
    let resolved_sha = observed_sha.or(expected_sha).or(first_rec_sha);

    let pages = pages_map(records);
    if pages.is_empty() || academic_year.is_empty() || state_name.is_empty() {
        return make_uneval(
            meta,
            None,
            "P5 read 0 UDISE+ rows: missing PDF pages, academic year, or state specification."
                .into(),
        );
    }

    let Some(m) = extract_state_metrics_from_pages(
        &pages,
        &academic_year,
        &state_name,
        table_pages,
        Some(&state_key),
    ) else {
        return make_uneval(
            meta,
            None,
            format!(
                "P5 could not parse Tables 2.2, 3.3, 4.3, and 5.2 for {safe_state_name} in UDISE+ {safe_academic_year}."
            ),
        );
    };

    if let Err(bounds_err) = m.validate_metric_bounds() {
        meta.insert("bounds_error".into(), json!(bounds_err));
        return make_uneval(
            meta,
            Some("invalid_udise_metric_bounds"),
            format!(
                "P5 unevaluable for {safe_state_name} ({safe_academic_year}): extracted UDISE+ counts failed numeric bounds validation ({bounds_err})."
            ),
        );
    }

    let (flagged, triggered, signal_category, rule_triggered, severity) =
        evaluate_state_metrics(&m);
    let source_locator = format!(
        "UDISE+ {safe_academic_year} Table 2.2 (p.{}), Table 3.3 (p.{}), Table 4.3 (p.{}), Table 5.2 (p.{})",
        m.table_2_2_page, m.table_3_3_page, m.table_4_3_page, m.table_5_2_page
    );
    let gov_avg_str = match m.gov_primary_teachers_per_school_raw() {
        Some(raw) => {
            let disp = round2(raw);
            if raw < GOV_PRIMARY_MIN_AVG_TEACHERS && disp >= GOV_PRIMARY_MIN_AVG_TEACHERS {
                format!("{raw:.4}")
            } else {
                format!("{disp:.2}")
            }
        }
        None => "n/a".to_string(),
    };
    let share_pct_raw = m.single_teacher_share_pct_raw();
    let share_pct = m.single_teacher_share_pct();
    let per_teacher_raw = m.students_per_single_teacher_raw();
    let per_teacher = m.students_per_single_teacher();
    let share_pct_2_str = if share_pct_raw < HIGH_CONCENTRATION_SHARE_PCT
        && share_pct >= HIGH_CONCENTRATION_SHARE_PCT
    {
        format!("{share_pct_raw:.4}")
    } else {
        format!("{share_pct:.2}")
    };
    let per_teacher_1_str = if per_teacher_raw > SEVERE_OVERCROWDING_STUDENTS_PER_TEACHER
        && format!("{per_teacher:.1}") == "30.0"
    {
        format!("{per_teacher_raw:.4}")
    } else {
        format!("{per_teacher:.1}")
    };

    if !flagged {
        let summary = format!(
            "P5 cleared {safe_state_name} ({safe_academic_year}): {} single-teacher schools ({share_pct_2_str}% of {} schools; {} enrolled, {per_teacher_1_str} students/school; Government Primary I-V avg {gov_avg_str} teachers/school across {} schools). Source: {source_locator}.",
            format_int_commas(m.single_teacher_schools),
            format_int_commas(m.total_schools),
            format_int_commas(m.single_teacher_enrolments),
            format_int_commas(m.gov_primary_1_5_schools),
        );
        meta.insert("summary".into(), Value::String(summary));
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 1,
            unevaluable_count: 0,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "school_staffing_and_enrolment".into(),
            engine_meta: meta,
        });
    }

    let entity_label = truncate_scrubbed_then_neutralize(
        &format!("{safe_state_name} — School Education Dept (UDISE+ {safe_academic_year})"),
        160,
        false,
    );
    let title_full = match signal_category {
        "severe_concentration_and_overcrowding" => format!(
            "{safe_state_name} ({safe_academic_year}): {} single-teacher schools ({share_pct:.1}% of schools, {} students)",
            format_int_commas(m.single_teacher_schools),
            format_int_commas(m.single_teacher_enrolments)
        ),
        "high_concentration_and_understaffing" => format!(
            "{safe_state_name} ({safe_academic_year}): {} single-teacher schools ({share_pct:.1}% of schools, gov primary avg {gov_avg_str} teachers/school)",
            format_int_commas(m.single_teacher_schools)
        ),
        "high_single_teacher_concentration" => format!(
            "{safe_state_name} ({safe_academic_year}): {} single-teacher schools ({share_pct:.1}% concentration)",
            format_int_commas(m.single_teacher_schools)
        ),
        "severe_single_teacher_overcrowding" => format!(
            "{safe_state_name} ({safe_academic_year}): {per_teacher_1_str} students/single-teacher school across {} schools ({} pupils)",
            format_int_commas(m.single_teacher_schools),
            format_int_commas(m.single_teacher_enrolments)
        ),
        _ => format!(
            "{safe_state_name} ({safe_academic_year}): Government primary schools average {gov_avg_str} teachers/school across {} schools",
            format_int_commas(m.gov_primary_1_5_schools)
        ),
    };
    let title = truncate_scrubbed_then_neutralize(&title_full, 180, false);

    let gov_ptr_str = match m.gov_overall_ptr() {
        Some(v) => format!("{v:.1}:1"),
        None => "n/a".to_string(),
    };
    let summary_full = format!(
        "Official UDISE+ {safe_academic_year} records for {safe_state_name} show {} single-teacher schools out of {} total schools \
         ({share_pct_2_str}%, {} enrolled students; {per_teacher_1_str} students per single-teacher school). \
         Government schools make up {:.1}% of all schools ({} of {}), with {} Government Primary (Classes I-V) schools staffed by {} teachers \
         ({gov_avg_str} teachers per school; Government overall PTR {gov_ptr_str} across {} Government pupils and {} teachers). \
         Triggered rule(s): {}. Note: Table 2.2 single-teacher totals cover all school managements combined; Tables 3.3, 4.3, and 5.2 isolate Government-managed schools.",
        format_int_commas(m.single_teacher_schools),
        format_int_commas(m.total_schools),
        format_int_commas(m.single_teacher_enrolments),
        m.gov_school_share_pct(),
        format_int_commas(m.gov_total_schools),
        format_int_commas(m.total_schools),
        format_int_commas(m.gov_primary_1_5_schools),
        format_int_commas(m.gov_primary_1_5_teachers),
        format_int_commas(m.gov_total_enrolments),
        format_int_commas(m.gov_total_teachers),
        triggered.join(", "),
    );
    let lead_summary = truncate_scrubbed_then_neutralize(&summary_full, 1500, false);

    let mut citations = Vec::new();
    let has_retrieval_url = !retrieval_url.is_empty();
    let artifact_sha_for_retrieval = if has_retrieval_url {
        resolved_sha.clone()
    } else {
        None
    };
    if has_retrieval_url {
        let mut extra = Map::new();
        extra.insert("document".into(), Value::String(doc_title));
        if !landing_url.is_empty() {
            extra.insert("landing_url".into(), Value::String(landing_url.clone()));
        }
        extra.insert(
            "official_publisher".into(),
            Value::String(official_publisher),
        );
        extra.insert(
            "table_pages".into(),
            json!({
                "table_2_2": m.table_2_2_page,
                "table_3_3": m.table_3_3_page,
                "table_4_3": m.table_4_3_page,
                "table_5_2": m.table_5_2_page,
            }),
        );
        extra.insert(
            "source_locator".into(),
            Value::String(source_locator.clone()),
        );
        let excerpt = format!(
            "{safe_state_name} | Schools={}, Enrolments={}, Single-Teacher Schools={} ({share_pct:.2}%), Single-Teacher Enrolments={} | Gov Schools={}, Gov Primary(1-5) Schools={}, Gov Primary(1-5) Teachers={} ({gov_avg_str}/school)",
            format_int_commas(m.total_schools),
            format_int_commas(m.total_enrolments),
            format_int_commas(m.single_teacher_schools),
            format_int_commas(m.single_teacher_enrolments),
            format_int_commas(m.gov_total_schools),
            format_int_commas(m.gov_primary_1_5_schools),
            format_int_commas(m.gov_primary_1_5_teachers),
        );
        citations.push(Citation {
            source_url: Some(retrieval_url.clone()),
            source_sha256: artifact_sha_for_retrieval.clone(),
            locator: Some(source_locator.clone()),
            excerpt: Some(excerpt),
            page: u32::try_from(m.table_2_2_page).ok(),
            extra,
            ..Default::default()
        });
    }

    let mut metrics = Map::new();
    metrics.insert(
        "academic_year".into(),
        Value::String(safe_academic_year.clone()),
    );
    metrics.insert("state_name".into(), Value::String(safe_state_name.clone()));
    metrics.insert("state_key".into(), Value::String(safe_state_key));
    metrics.insert("is_ut".into(), json!(is_ut));
    metrics.insert(
        "signal_category".into(),
        Value::String(signal_category.into()),
    );
    metrics.insert("triggered_rules".into(), json!(triggered));
    metrics.insert("total_schools".into(), json!(m.total_schools));
    metrics.insert("total_enrolments".into(), json!(m.total_enrolments));
    metrics.insert("total_teachers".into(), json!(m.total_teachers));
    metrics.insert("overall_ptr".into(), json!(m.overall_ptr));
    metrics.insert(
        "zero_enrolment_schools".into(),
        json!(m.zero_enrolment_schools),
    );
    metrics.insert(
        "single_teacher_schools".into(),
        json!(m.single_teacher_schools),
    );
    metrics.insert(
        "single_teacher_enrolments".into(),
        json!(m.single_teacher_enrolments),
    );
    metrics.insert("single_teacher_share_pct".into(), json!(share_pct));
    metrics.insert("students_per_single_teacher".into(), json!(per_teacher));
    metrics.insert("gov_total_schools".into(), json!(m.gov_total_schools));
    metrics.insert(
        "gov_school_share_pct".into(),
        json!(m.gov_school_share_pct()),
    );
    metrics.insert(
        "gov_primary_1_5_schools".into(),
        json!(m.gov_primary_1_5_schools),
    );
    metrics.insert(
        "gov_primary_1_5_teachers".into(),
        json!(m.gov_primary_1_5_teachers),
    );
    metrics.insert(
        "gov_primary_teachers_per_school".into(),
        json!(m.gov_primary_teachers_per_school()),
    );
    metrics.insert("gov_total_teachers".into(), json!(m.gov_total_teachers));
    metrics.insert("gov_total_enrolments".into(), json!(m.gov_total_enrolments));
    metrics.insert("gov_overall_ptr".into(), json!(m.gov_overall_ptr()));
    metrics.insert(
        "gov_primary_enrolments".into(),
        json!(m.gov_primary_enrolments),
    );
    metrics.insert("gov_primary_ptr".into(), json!(m.gov_primary_ptr()));
    metrics.insert(
        "single_teacher_vs_gov_schools_pct".into(),
        json!(m.single_teacher_vs_gov_schools_pct()),
    );
    metrics.insert("table_2_2_page".into(), json!(m.table_2_2_page));
    metrics.insert("table_3_3_page".into(), json!(m.table_3_3_page));
    metrics.insert("table_4_3_page".into(), json!(m.table_4_3_page));
    metrics.insert("table_5_2_page".into(), json!(m.table_5_2_page));
    metrics.insert(
        "source_locator".into(),
        Value::String(source_locator.clone()),
    );
    metrics.insert(
        "threshold_share_pct".into(),
        json!(HIGH_CONCENTRATION_SHARE_PCT),
    );
    metrics.insert(
        "threshold_students_per_single_teacher".into(),
        json!(SEVERE_OVERCROWDING_STUDENTS_PER_TEACHER),
    );
    metrics.insert(
        "threshold_gov_primary_avg_teachers".into(),
        json!(GOV_PRIMARY_MIN_AVG_TEACHERS),
    );
    metrics.insert(
        "all_management_scope_note".into(),
        Value::String(
            "Table 2.2 Single-Teacher School counts include all school managements; Tables 3.3, 4.3, and 5.2 report Government schools, teachers, and enrolments specifically.".into(),
        ),
    );

    let lead = AuditLead {
        title,
        summary: lead_summary,
        methodology_code: ONE_TEACHER_FIVE_GRADES_METHODOLOGY.into(),
        entity_name: entity_label,
        jurisdiction: safe_state_name.clone(),
        fiscal_year: safe_academic_year.clone(),
        monetary_exposure_inr: 0.0,
        severity,
        rule_triggered: rule_triggered.into(),
        anomaly_metrics: metrics,
        citations,
        benign_explanations: vec![
            "Small, sparsely populated rural, tribal, or hilly habitations where RTE Act neighbourhood norms require keeping a standalone primary school open with low enrolment.".into(),
            "Recent state teacher recruitment or school rationalisation drives completed after the UDISE+ reference cutoff date.".into(),
            "A portion of Table 2.2 single-teacher schools may include non-government managements in states with lower government school share.".into(),
        ],
        suggested_authority: format!(
            "Department of School Education, {safe_state_name}; Department of School Education & Literacy (MoE)"
        ),
        source_url: if has_retrieval_url {
            Some(retrieval_url)
        } else {
            (!landing_url.is_empty()).then_some(landing_url)
        },
        artifact_sha256: artifact_sha_for_retrieval,
        source_locator: Some(source_locator),
        amount_type: Some("school_staffing_and_enrolment".into()),
        ..Default::default()
    };

    let run_summary = format!(
        "P5 flagged {safe_state_name} ({safe_academic_year}): {signal_category} ({} single-teacher schools).",
        format_int_commas(m.single_teacher_schools)
    );
    meta.insert("summary".into(), Value::String(run_summary));

    Ok(EngineOutput {
        leads: vec![lead],
        cleared_count: 0,
        unevaluable_count: 0,
        monetary_audited_inr: 0.0,
        omitted_leads: 0,
        amount_type: "school_staffing_and_enrolment".into(),
        engine_meta: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn merges_five_line_wrapped_state_ut_row() {
        let page = "\
Table 2.2: Single Teacher
Dadra &
Nagar
Haveli
and
Daman & Diu 350 70000 3000 23 9 200 2 4 15 300
";
        let rows = extract_udise_table_rows(page, 10);
        let entry = rows
            .get("dadra-nagar-haveli-daman-diu")
            .expect("must parse 5-line wrapped UT name");
        assert_eq!(entry.1[0], 350);
        assert_eq!(entry.1[8], 15);
        assert_eq!(entry.1[9], 300);
    }

    #[test]
    fn requires_single_teacher_heading_on_table_2_2_and_handles_non_int_table_pages() {
        let mk_recs = |with_heading: bool| -> Vec<Record> {
            let hdr = if with_heading {
                "Schools with Single Teachers Enrolments in Single Teacher Schools\n"
            } else {
                ""
            };
            serde_json::from_value(json!([
                {
                    "page": 32,
                    "raw_text": format!("32\nTable 2.2: State wise highlights\n{hdr}Jharkhand 44378 7505425 209586 36 5 169 125 43 9827 440346\n")
                },
                {
                    "page": 42,
                    "raw_text": "42\nTable 3.3: Government\nJharkhand 35788 21261 11426 17 1484 74 223 407 479 350 67\n"
                },
                {
                    "page": 54,
                    "raw_text": "54\nTable 4.3: Government\nJharkhand 116372 35945 45088 100 14379 516 1427 7530 5216 5630 541\n"
                },
                {
                    "page": 86,
                    "raw_text": "86\nTable 5.2: Government\nJharkhand 4811600 41435 2220821 1349141 3569962 731469 468734\n"
                }
            ]))
            .expect("recs")
        };

        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://dashboard.udiseplus.gov.in/report2026/static/media/test.pdf",
            "expected_sha256": "b".repeat(64),
            "one_teacher_five_grades": {
                "academic_year": "2025-26",
                "state_name": "Jharkhand",
                "state_key": "jharkhand",
                "table_pages": {"table_2_2": "not-an-int", "table_3_3": true, "table_4_3": 54, "table_5_2": "86"}
            }
        }))
        .expect("ctx");

        // Missing "Single Teacher" heading -> unevaluable
        let bad = run_p5(&mk_recs(false), &ctx).expect("run_p5 missing heading");
        assert_eq!(bad.unevaluable_count, 1);
        assert!(bad.leads.is_empty());

        // With "Single Teacher" heading (and non-int table_pages safely falling back to defaults) -> flagged!
        let good = run_p5(&mk_recs(true), &ctx).expect("run_p5 valid");
        assert_eq!(good.unevaluable_count, 0);
        assert_eq!(good.leads.len(), 1);
        assert_eq!(
            good.leads[0].rule_triggered,
            "P5-CONCENTRATION-OVERCROWDING"
        );
        assert_eq!(good.leads[0].severity, Severity::Critical);
    }

    #[test]
    fn evaluates_raw_unrounded_ratios_against_thresholds_and_severity_cutoffs() {
        let base_metrics = UdiseStateMetrics {
            academic_year: "2025-26".into(),
            state_name: "Boundary State".into(),
            state_key: "boundary-state".into(),
            table_2_2_page: 32,
            table_3_3_page: 42,
            table_4_3_page: 54,
            table_5_2_page: 86,
            total_schools: 20_000,
            total_enrolments: 1_000_000,
            total_teachers: 60_000,
            overall_ptr: 17,
            avg_teachers_per_school: 3,
            avg_enrolments_per_school: 50,
            zero_enrolment_schools: 0,
            teachers_in_zero_enrolment_schools: 0,
            single_teacher_schools: 1_000,
            single_teacher_enrolments: 20_000,
            gov_total_schools: 10_000,
            gov_primary_1_5_schools: 2_000,
            gov_upper_primary_1_8_schools: 1_000,
            gov_total_teachers: 30_000,
            gov_primary_1_5_teachers: 4_000,
            gov_upper_primary_1_8_teachers: 5_000,
            gov_total_enrolments: 500_000,
            gov_primary_enrolments: 100_000,
        };

        // 1. D-39: 3,999 teachers / 2,000 gov primary schools = 1.9995 (< 2.0) must FLAG, not round to 2.00 and clear.
        let mut understaffed = base_metrics.clone();
        understaffed.gov_primary_1_5_teachers = 3_999;
        assert_eq!(understaffed.gov_primary_teachers_per_school(), Some(2.0));
        let (flagged, triggered, _, rule, sev) = evaluate_state_metrics(&understaffed);
        assert!(flagged, "1.9995 teachers/school must trigger < 2.0");
        assert_eq!(triggered, vec!["gov_primary_avg_teachers_lt_2"]);
        assert_eq!(rule, "P5-GOV-PRIMARY-UNDERSTAFFED");
        assert_eq!(sev, Severity::Medium);

        // 2. 2,999 / 30,000 = 9.99666...% (< 10.0%) must CLEAR, not round to 10.00% and flag.
        let mut below_share = base_metrics.clone();
        below_share.total_schools = 30_000;
        below_share.single_teacher_schools = 2_999;
        below_share.single_teacher_enrolments = 20_000;
        assert_eq!(below_share.single_teacher_share_pct(), 10.0);
        let (flagged_s, triggered_s, _, _, _) = evaluate_state_metrics(&below_share);
        assert!(
            !flagged_s && triggered_s.is_empty(),
            "9.9967% single-teacher share must clear < 10.0%"
        );

        // 3. 30,004 / 1,000 = 30.004 students/teacher (> 30.0) must FLAG, not round to 30.00 and clear.
        let mut overcrowded = base_metrics.clone();
        overcrowded.single_teacher_schools = 1_000;
        overcrowded.single_teacher_enrolments = 30_004;
        assert_eq!(overcrowded.students_per_single_teacher(), 30.0);
        let (flagged_o, triggered_o, _, rule_o, _) = evaluate_state_metrics(&overcrowded);
        assert!(flagged_o, "30.004 students/teacher must trigger > 30.0");
        assert_eq!(triggered_o, vec!["students_per_single_teacher_gt_30"]);
        assert_eq!(rule_o, "P5-SEVERE-OVERCROWDING");

        // 4. Severity cutoff: 3,699 / 2,000 = 1.8495 (< 1.85) must be Critical, not Medium after rounding to 1.85.
        let mut crit_understaffed = base_metrics;
        crit_understaffed.gov_primary_1_5_teachers = 3_699;
        assert_eq!(
            crit_understaffed.gov_primary_teachers_per_school(),
            Some(1.85)
        );
        let (flagged_c, _, _, _, sev_c) = evaluate_state_metrics(&crit_understaffed);
        assert!(flagged_c);
        assert_eq!(sev_c, Severity::Critical);
    }

    #[test]
    fn f079_distinguishes_concentration_understaffing_from_overcrowding() {
        // Reproduces Himachal Pradesh 2025-26 / Karnataka 2025-26 pattern:
        // high_share >= 10% AND gov_primary_understaffed < 2.0, while students_per_single_teacher <= 30.0.
        let mut hp_like = UdiseStateMetrics {
            academic_year: "2025-26".into(),
            state_name: "Himachal Pradesh".into(),
            state_key: "himachal-pradesh".into(),
            table_2_2_page: 32,
            table_3_3_page: 42,
            table_4_3_page: 54,
            table_5_2_page: 86,
            total_schools: 15_000,
            total_enrolments: 500_000,
            total_teachers: 50_000,
            overall_ptr: 10,
            avg_teachers_per_school: 3,
            avg_enrolments_per_school: 33,
            zero_enrolment_schools: 0,
            teachers_in_zero_enrolment_schools: 0,
            single_teacher_schools: 2_000,     // 13.33% >= 10%
            single_teacher_enrolments: 30_420, // 15.21 students/school <= 30.0
            gov_total_schools: 12_000,
            gov_primary_1_5_schools: 10_000,
            gov_upper_primary_1_8_schools: 2_000,
            gov_total_teachers: 30_000,
            gov_primary_1_5_teachers: 18_000, // 1.80 < 2.0
            gov_upper_primary_1_8_teachers: 12_000,
            gov_total_enrolments: 300_000,
            gov_primary_enrolments: 150_000,
        };
        let (flagged, triggered, cat, rule, _) = evaluate_state_metrics(&hp_like);
        assert!(flagged);
        assert_eq!(cat, "high_concentration_and_understaffing");
        assert_eq!(rule, "P5-CONCENTRATION-UNDERSTAFFING");
        assert!(triggered.contains(&"single_teacher_share_ge_10pct"));
        assert!(triggered.contains(&"gov_primary_avg_teachers_lt_2"));
        assert!(!triggered.contains(&"students_per_single_teacher_gt_30"));

        // Strictly > 30.0 students per single-teacher school -> overcrowding!
        hp_like.single_teacher_enrolments = 62_000; // 31.0 > 30.0
        let (flagged2, _, cat2, rule2, _) = evaluate_state_metrics(&hp_like);
        assert!(flagged2);
        assert_eq!(cat2, "severe_concentration_and_overcrowding");
        assert_eq!(rule2, "P5-CONCENTRATION-OVERCROWDING");
    }

    #[test]
    fn ei05_fails_closed_on_digest_failure_or_observed_sha_mismatch() {
        let recs: Vec<Record> = serde_json::from_value(json!([
            {
                "page": 32,
                "raw_text": "32\nTable 2.2: Single Teacher\nJharkhand 44378 7505425 209586 36 5 169 125 43 9827 440346\n"
            },
            {
                "page": 42,
                "raw_text": "42\nTable 3.3: Government\nJharkhand 35788 21261 11426 17 1484 74 223 407 479 350 67\n"
            },
            {
                "page": 54,
                "raw_text": "54\nTable 4.3: Government\nJharkhand 116372 35945 45088 100 14379 516 1427 7530 5216 5630 541\n"
            },
            {
                "page": 86,
                "raw_text": "86\nTable 5.2: Government\nJharkhand 4811600 41435 2220821 1349141 3569962 731469 468734\n"
            }
        ]))
        .expect("recs");

        let ctx_bad_flag: Context = serde_json::from_value(json!({
            "retrieval_url": "https://dashboard.udiseplus.gov.in/report.pdf",
            "expected_sha256": "a".repeat(64),
            "digest_verified": false,
            "one_teacher_five_grades": {
                "academic_year": "2025-26",
                "state_name": "Jharkhand"
            }
        }))
        .expect("ctx");
        let out1 = run_p5(&recs, &ctx_bad_flag).expect("p5 bad digest flag");
        assert!(out1.leads.is_empty());
        assert_eq!(out1.unevaluable_count, 1);
        assert_eq!(
            out1.engine_meta.get("reason"),
            Some(&json!("digest_verification_failed"))
        );

        let ctx_mismatch: Context = serde_json::from_value(json!({
            "retrieval_url": "https://dashboard.udiseplus.gov.in/report.pdf",
            "expected_sha256": "a".repeat(64),
            "observed_sha256": "b".repeat(64),
            "one_teacher_five_grades": {
                "academic_year": "2025-26",
                "state_name": "Jharkhand"
            }
        }))
        .expect("ctx mismatch");
        let out2 = run_p5(&recs, &ctx_mismatch).expect("p5 sha mismatch");
        assert!(out2.leads.is_empty());
        assert_eq!(out2.unevaluable_count, 1);
        assert_eq!(
            out2.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );
    }

    #[test]
    fn ei15_rejects_unsafe_urls_and_never_binds_sha_to_landing_page() {
        let recs: Vec<Record> = serde_json::from_value(json!([
            {
                "page": 32,
                "raw_text": "32\nTable 2.2: Single Teacher\nJharkhand 44378 7505425 209586 36 5 169 125 43 9827 440346\n"
            },
            {
                "page": 42,
                "raw_text": "42\nTable 3.3: Government\nJharkhand 35788 21261 11426 17 1484 74 223 407 479 350 67\n"
            },
            {
                "page": 54,
                "raw_text": "54\nTable 4.3: Government\nJharkhand 116372 35945 45088 100 14379 516 1427 7530 5216 5630 541\n"
            },
            {
                "page": 86,
                "raw_text": "86\nTable 5.2: Government\nJharkhand 4811600 41435 2220821 1349141 3569962 731469 468734\n"
            }
        ]))
        .expect("recs");
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "javascript:alert(1)",
            "source_landing_page": "https://dashboard.udiseplus.gov.in/",
            "expected_sha256": "c".repeat(64),
            "one_teacher_five_grades": {
                "academic_year": "2025-26",
                "state_name": "Jharkhand"
            }
        }))
        .expect("ctx");
        let out = run_p5(&recs, &ctx).expect("p5 unsafe url");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].source_url.as_deref(),
            Some("https://dashboard.udiseplus.gov.in/")
        );
        assert_eq!(
            out.leads[0].artifact_sha256, None,
            "SHA-256 must never bind to unhashed landing_url when retrieval_url was rejected"
        );
        assert!(out.leads[0].citations.is_empty());
    }

    #[test]
    fn ei21_skips_toc_pages_guards_subheaders_and_enforces_numeric_bounds() {
        // Page 2 is a Table of Contents repeating Table 2.2..5.2 headings without data rows;
        // actual tables are shifted to pages 31/41/53/85 and include unmatched column sub-headers!
        let recs: Vec<Record> = serde_json::from_value(json!([
            {
                "page": 2,
                "raw_text": "List of Tables\nTable 2.2: Single Teacher Schools ..... 31\nTable 3.3: Government Schools ..... 41\nTable 4.3: Government Teachers ..... 53\nTable 5.2: Government Enrolment ..... 85\n"
            },
            {
                "page": 31,
                "raw_text": "31\nTable 2.2: Single Teacher\nAll Management\nHigher Secondary\nAndhra Pradesh 44378 7505425 209586 36 5 169 125 43 9827 440346\n"
            },
            {
                "page": 41,
                "raw_text": "41\nTable 3.3: Government\nPrimary Only\nAndhra Pradesh 35788 21261 11426 17 1484 74 223 407 479 350 67\n"
            },
            {
                "page": 53,
                "raw_text": "53\nTable 4.3: Government\nHigher Secondary\nAndhra Pradesh 116372 35945 45088 100 14379 516 1427 7530 5216 5630 541\n"
            },
            {
                "page": 85,
                "raw_text": "85\nTable 5.2: Government\nPre-Primary\nAndhra Pradesh 4811600 41435 2220821 1349141 3569962 731469 468734\n"
            }
        ]))
        .expect("recs");
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://dashboard.udiseplus.gov.in/report2024.pdf",
            "expected_sha256": "d".repeat(64),
            "one_teacher_five_grades": {
                "academic_year": "2023-24",
                "state_name": "Andhra Pradesh"
            }
        }))
        .expect("ctx");
        let out = run_p5(&recs, &ctx).expect("p5 shifted pages with TOC + subheaders");
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("table_2_2_page"),
            Some(&json!(31))
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("table_5_2_page"),
            Some(&json!(85))
        );

        // Corrupted / shifted columns where single_teacher_schools > total_schools (>100% share)
        // must fail closed as unevaluable (invalid_udise_metric_bounds).
        let bad_bounds_recs: Vec<Record> = serde_json::from_value(json!([
            {
                "page": 32,
                "raw_text": "32\nTable 2.2: Single Teacher\nJharkhand 1000 7505425 209586 36 5 169 125 43 9827 440346\n"
            },
            {
                "page": 42,
                "raw_text": "42\nTable 3.3: Government\nJharkhand 800 500 200 17 14 7 2 4 4 3 1\n"
            },
            {
                "page": 54,
                "raw_text": "54\nTable 4.3: Government\nJharkhand 116372 35945 45088 100 14379 516 1427 7530 5216 5630 541\n"
            },
            {
                "page": 86,
                "raw_text": "86\nTable 5.2: Government\nJharkhand 4811600 41435 2220821 1349141 3569962 731469 468734\n"
            }
        ]))
        .expect("bad bounds recs");
        let ctx_bad: Context = serde_json::from_value(json!({
            "retrieval_url": "https://dashboard.udiseplus.gov.in/report2026.pdf",
            "expected_sha256": "e".repeat(64),
            "one_teacher_five_grades": {
                "academic_year": "2025-26",
                "state_name": "Jharkhand"
            }
        }))
        .expect("ctx bad");
        let out_bad = run_p5(&bad_bounds_recs, &ctx_bad).expect("p5 bad bounds");
        assert!(out_bad.leads.is_empty());
        assert_eq!(out_bad.unevaluable_count, 1);
        assert_eq!(
            out_bad.engine_meta.get("reason"),
            Some(&json!("invalid_udise_metric_bounds"))
        );
    }

    #[test]
    fn audit13_null_alias_fallback_and_full_record_and_secondary_sha_checks() {
        let good_sha = "a".repeat(64);
        let bad_sha = "b".repeat(64);

        // 1. retrieval_url: null falls back to dataset_url, and raw_text: null falls back to text.
        let recs_fallback: Vec<Record> = serde_json::from_value(json!([
            {
                "page": 32,
                "raw_text": null,
                "text": "32\nTable 2.2: Single Teacher\nJharkhand 44378 7505425 209586 36 5 169 125 43 9827 440346\n",
                "observed_sha256": null,
                "sha256": good_sha
            },
            {
                "page": 42,
                "raw_text": "42\nTable 3.3: Government\nJharkhand 35788 21261 11426 17 1484 74 223 407 479 350 67\n"
            },
            {
                "page": 54,
                "raw_text": "54\nTable 4.3: Government\nJharkhand 116372 35945 45088 100 14379 516 1427 7530 5216 5630 541\n"
            },
            {
                "page": 86,
                "raw_text": "86\nTable 5.2: Government\nJharkhand 4811600 41435 2220821 1349141 3569962 731469 468734\n"
            }
        ]))
        .expect("recs");
        let ctx_null_url: Context = serde_json::from_value(json!({
            "retrieval_url": null,
            "dataset_url": "https://dashboard.udiseplus.gov.in/report2026.pdf",
            "expected_sha256": good_sha,
            "one_teacher_five_grades": {
                "academic_year": "2025-26",
                "state_name": "Jharkhand"
            }
        }))
        .expect("ctx");
        let out_ok = run_p5(&recs_fallback, &ctx_null_url).expect("null alias fallback");
        assert_eq!(out_ok.leads.len(), 1);
        assert_eq!(
            out_ok.leads[0].source_url.as_deref(),
            Some("https://dashboard.udiseplus.gov.in/report2026.pdf")
        );
        assert_eq!(
            out_ok.leads[0].artifact_sha256.as_deref(),
            Some(good_sha.as_str())
        );

        // 2. Tampered record SHA on page > 1 with observed_sha256: null must fail closed even when ctx.observed_sha256 matches.
        let mut recs_tampered_p2 = recs_fallback.clone();
        recs_tampered_p2[1].insert("observed_sha256".into(), Value::Null);
        recs_tampered_p2[1].insert("sha256".into(), json!(bad_sha));
        let mut ctx_with_obs = ctx_null_url.clone();
        ctx_with_obs.insert("observed_sha256".into(), json!(good_sha));
        let out_tampered = run_p5(&recs_tampered_p2, &ctx_with_obs).expect("tampered p2");
        assert!(out_tampered.leads.is_empty());
        assert_eq!(out_tampered.unevaluable_count, 1);
        assert_eq!(
            out_tampered.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );

        // 3. Mismatched ctx.secondary_sha256 against secondary_expected_sha256 must fail closed.
        let mut ctx_sec_mismatch = ctx_null_url.clone();
        ctx_sec_mismatch.insert("secondary_expected_sha256".into(), json!(good_sha));
        ctx_sec_mismatch.insert("secondary_sha256".into(), json!(bad_sha));
        let out_sec = run_p5(&recs_fallback, &ctx_sec_mismatch).expect("secondary_sha256 mismatch");
        assert!(out_sec.leads.is_empty());
        assert_eq!(out_sec.unevaluable_count, 1);
        assert_eq!(
            out_sec.engine_meta.get("reason"),
            Some(&json!("secondary_sha256_mismatch"))
        );
    }

    #[test]
    fn audit12_registry_neutrality_lint_survives_forbidden_external_fields() {
        let recs: Vec<Record> = serde_json::from_value(json!([
            {
                "page": 32,
                "raw_text": "32\nTable 2.2: Single Teacher\nJharkhand 44378 7505425 209586 36 5 169 125 43 9827 440346\n"
            },
            {
                "page": 42,
                "raw_text": "42\nTable 3.3: Government\nJharkhand 35788 21261 11426 17 1484 74 223 407 479 350 67\n"
            },
            {
                "page": 54,
                "raw_text": "54\nTable 4.3: Government\nJharkhand 116372 35945 45088 100 14379 516 1427 7530 5216 5630 541\n"
            },
            {
                "page": 86,
                "raw_text": "86\nTable 5.2: Government\nJharkhand 4811600 41435 2220821 1349141 3569962 731469 468734\n"
            }
        ]))
        .expect("recs");
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://dashboard.udiseplus.gov.in/report2026.pdf",
            "expected_sha256": "a".repeat(64),
            "one_teacher_five_grades": {
                "academic_year": "2025-26 Anti-Corruption Audit",
                "state_name": "Jharkhand Fraud Monitoring Unit",
                "state_key": "jharkhand",
                "source_document_title": "UDISE+ Theft & Fraud Report"
            }
        }))
        .expect("ctx");
        // Note: rows match via state_key = "jharkhand", while external display strings carry BNS Sec 356 terms.
        let res = crate::registry::run_engine("P5", &recs, &ctx)
            .expect("P5 via registry::run_engine must pass neutrality lint");
        assert_eq!(res.leads.len(), 1);
    }

    #[test]
    fn stack02_p5_digest_gate_as_of_date_linear_scan_concat_pages_and_summary_scrub() {
        let pri_sha = "a".repeat(64);
        let sec_sha = "b".repeat(64);
        // Split page 32 across two records (concatenation check) + add a secondary record with a different SHA.
        let recs: Vec<Record> = serde_json::from_value(json!([
            {
                "page": 32,
                "raw_text": "32\nTable 2.2: Single Teacher\n",
                "sha256": pri_sha
            },
            {
                "page": 32,
                "raw_text": "Jharkhand 44378 7505425 209586 36 5 169 125 43 9827 440346\n",
                "sha256": pri_sha
            },
            {
                "page": 42,
                "raw_text": "42\nTable 3.3: Government\nJharkhand 35788 21261 11426 17 1484 74 223 407 479 350 67\n"
            },
            {
                "page": 54,
                "raw_text": "54\nTable 4.3: Government\nJharkhand 116372 35945 45088 100 14379 516 1427 7530 5216 5630 541\n"
            },
            {
                "page": 86,
                "raw_text": "86\nTable 5.2: Government\nJharkhand 4811600 41435 2220821 1349141 3569962 731469 468734\n"
            }
        ]))
        .expect("recs");

        // 1. VB-H59 (AW-012): single-doc run with secondary_digest_verified: false succeeds!
        //    VB-L71: DD-MM-YYYY as_of_date normalized to ISO YYYY-MM-DD in engine_meta.
        //    VB-H57: PII & forbidden terms scrubbed/neutralized in direct run_p5 engine_meta["summary"].
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://dashboard.udiseplus.gov.in/report2026.pdf",
            "expected_sha256": pri_sha,
            "digest_verified": true,
            "secondary_digest_verified": false,
            "as_of_date": "28-11-2026",
            "one_teacher_five_grades": {
                "academic_year": "2025-26 user@example.com",
                "state_name": "Jharkhand Fraud Unit",
                "state_key": "jharkhand"
            }
        }))
        .expect("ctx");
        let out = run_p5(&recs, &ctx).expect("p5 single-doc aw012");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(
            out.engine_meta.get("as_of_date"),
            Some(&json!("2026-11-28"))
        );
        let summary = out.engine_meta["summary"].as_str().unwrap_or("");
        assert!(!summary.contains("user@example.com"));
        assert!(!summary.to_ascii_lowercase().contains("fraud"));

        // 2. VB-H59: string "false" for digest_verified fails closed.
        let mut ctx_str_false = ctx.clone();
        ctx_str_false.insert("digest_verified".into(), json!("false"));
        let out_str_false = run_p5(&recs, &ctx_str_false).expect("str false");
        assert_eq!(out_str_false.unevaluable_count, 1);
        assert_eq!(
            out_str_false.engine_meta.get("reason"),
            Some(&json!("digest_verification_failed"))
        );

        // 3. VB-H59: secondary record does not cause primary_sha256_mismatch.
        let mut mixed_recs = recs.clone();
        mixed_recs.push(
            serde_json::from_value(json!({
                "document": "secondary",
                "page": 32,
                "raw_text": "secondary doc",
                "sha256": sec_sha
            }))
            .expect("sec rec"),
        );
        let mut ctx_mixed = ctx.clone();
        ctx_mixed.insert("secondary_digest_verified".into(), json!(true));
        ctx_mixed.insert("secondary_expected_sha256".into(), json!(sec_sha));
        let out_mixed = run_p5(&mixed_recs, &ctx_mixed).expect("mixed batch");
        assert_eq!(out_mixed.leads.len(), 1);

        // 4. VB-M108: linear token scan handles large expected_cols without Regex::new.
        let big_nums: Vec<String> = (1..=64).map(|n| n.to_string()).collect();
        let big_line = format!("Jharkhand {}", big_nums.join(" "));
        let parsed = extract_udise_table_rows(&big_line, 64);
        assert_eq!(parsed.get("jharkhand").map(|v| v.1.len()), Some(64));
        assert!(extract_udise_table_rows(&big_line, 0).is_empty());
    }

    #[test]
    fn vb2_l13_h28_p5_table_prefix_numeric_boundary_and_post_truncation_neutrality() {
        // VB2-AWD-L13: "Table 2.2" must NOT match "Table 2.20"
        let mut pages = BTreeMap::new();
        pages.insert(
            1,
            "Table 2.20: Single Teacher Schools Other Metric\nJharkhand 999 999 999 999 999 999\n"
                .to_string(),
        );
        pages.insert(
            2,
            "Table 2.2: Single Teacher Schools\nJharkhand 100 10 20 30 40 50\n".to_string(),
        );
        let found = find_table_page_and_rows(
            &pages,
            1,
            "Table 2.2",
            Some("Single Teacher"),
            6,
            "jharkhand",
            "jharkhand",
        )
        .expect("must find Table 2.2 on page 2, not Table 2.20 on page 1");
        assert_eq!(found.0, 2);

        // VB2-AWD-H28: truncating a long state_name containing "Prevention of Corruption Act" at 160 chars passes neutrality lint
        let long_state = format!(
            "{} Prevention of Corruption Act 1988",
            "StateName ".repeat(14)
        );
        let lbl = truncate_scrubbed_then_neutralize(
            &format!("{long_state} — School Education Dept (UDISE+ 2024-25)"),
            160,
            false,
        );
        assert!(
            aiwatchdogs_core::safety::scan_forbidden_terms(&lbl).is_empty(),
            "truncated P5 label must pass neutrality lint: {lbl}"
        );
    }
}
