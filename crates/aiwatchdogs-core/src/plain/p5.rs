//! P5 plain-language writer: States and UTs with many single-teacher schools
//! or crowded single-teacher schools (UDISE+).

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::plain::common::{
    char_len, clean_str, fmt_num_f64, fmt_pct_f64, metrics, num, round_to, title_case_words,
};
use crate::safety::scan_forbidden_terms;

const HEADLINE_TARGET: usize = 95;
const STATE_MAX: usize = 45;
const NOT_TEXT: &[&str] = &[
    "none",
    "nan",
    "null",
    "inf",
    "true",
    "false",
    "n/a",
    "na",
    "unknown",
    "unspecified",
];

const SHARE: &str = "single_teacher_share_ge_10pct";
const CROWDED: &str = "students_per_single_teacher_gt_30";
const GOV: &str = "gov_primary_avg_teachers_lt_2";

fn year_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\d{4}-\d{2}").expect("valid year_re"))
}

fn name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[A-Za-z][A-Za-z .&'-]*\z").expect("valid name_re"))
}

fn entity_split_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s[—-]\s").expect("valid entity_split_re"))
}

fn text_val(value: Option<&Value>) -> String {
    let Some(s) = value.and_then(Value::as_str) else {
        return String::new();
    };
    let cleaned = clean_str(s);
    if NOT_TEXT.contains(&cleaned.to_ascii_lowercase().as_str()) {
        String::new()
    } else {
        cleaned
    }
}

fn state_name(finding: &Value) -> String {
    let entity_raw = text_val(finding.get("entity_name"));
    let entity = entity_split_re()
        .split(&entity_raw)
        .next()
        .unwrap_or(&entity_raw)
        .to_string();
    let m_state = metrics(finding)
        .map(|m| text_val(m.get("state_name")))
        .unwrap_or_default();
    let jur = text_val(finding.get("jurisdiction"));

    for raw in [m_state, jur, entity] {
        let mut name = raw;
        if let Some((_, rest)) = name.split_once(':') {
            name = clean_str(rest);
        }
        let all_upper = name.chars().any(char::is_alphabetic)
            && name
                .chars()
                .filter(|c| c.is_alphabetic())
                .all(char::is_uppercase);
        if all_upper && char_len(&name) > 3 {
            name = title_case_words(&name).replace(" And ", " and ");
        }
        if !name.is_empty() && char_len(&name) <= STATE_MAX && name_re().is_match(&name) {
            return name;
        }
    }
    String::new()
}

fn academic_year(finding: &Value) -> String {
    let m_yr = metrics(finding)
        .map(|m| text_val(m.get("academic_year")))
        .unwrap_or_default();
    let fy = text_val(finding.get("fiscal_year"));
    for raw in [m_yr, fy] {
        if let Some(m) = year_re().find(&raw) {
            return m.as_str().to_string();
        }
    }
    String::new()
}

fn int_count_opt(value: Option<&Value>, ceiling: f64) -> Option<f64> {
    num(value).filter(|&n| n >= 1.0 && n <= ceiling && n.fract() == 0.0)
}

fn ratio_opt(value: Option<&Value>, ceiling: f64, digits: usize) -> Option<f64> {
    num(value).filter(|&n| n > 0.0 && n <= ceiling && round_to(n, digits) > 0.0)
}

fn pct_opt(value: Option<&Value>) -> Option<f64> {
    num(value)
        .filter(|&n| n > 0.0 && n <= 100.0 && round_to(n, if n < 100.0 { 1 } else { 0 }) > 0.0)
}

fn signals(finding: &Value) -> HashSet<&'static str> {
    let mut out = HashSet::new();
    if let Some(arr) = metrics(finding)
        .and_then(|m| m.get("triggered_rules"))
        .and_then(Value::as_array)
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                match clean_str(s).as_str() {
                    SHARE => {
                        out.insert(SHARE);
                    }
                    CROWDED => {
                        out.insert(CROWDED);
                    }
                    GOV => {
                        out.insert(GOV);
                    }
                    _ => {}
                }
            }
        }
    }
    if out.is_empty() {
        match text_val(finding.get("rule_triggered"))
            .to_ascii_uppercase()
            .as_str()
        {
            "P5-CONCENTRATION-OVERCROWDING" => {
                out.insert(SHARE);
                out.insert(CROWDED);
            }
            "P5-CONCENTRATION-UNDERSTAFFING" => {
                out.insert(SHARE);
                out.insert(GOV);
            }
            "P5-HIGH-CONCENTRATION" => {
                out.insert(SHARE);
            }
            "P5-SEVERE-OVERCROWDING" => {
                out.insert(CROWDED);
            }
            "P5-GOV-PRIMARY-UNDERSTAFFED" => {
                out.insert(GOV);
            }
            _ => {}
        }
    }
    out
}

fn possessive(name: &str) -> String {
    if name.ends_with('s') {
        format!("{name}'")
    } else {
        format!("{name}'s")
    }
}

fn fit(candidates: &[String]) -> String {
    let filled: Vec<&String> = candidates.iter().filter(|c| !c.is_empty()).collect();
    for text in &filled {
        if char_len(text) <= HEADLINE_TARGET {
            return (*text).clone();
        }
    }
    filled
        .into_iter()
        .min_by_key(|t| char_len(t))
        .cloned()
        .unwrap_or_default()
}

/// Render `(headline, brief)` for one P5 finding.
pub fn render(finding: &Value) -> (String, String) {
    let Some(m) = metrics(finding) else {
        return (String::new(), String::new());
    };
    let state = state_name(finding);
    if state.is_empty() {
        return (String::new(), String::new());
    }
    let year = academic_year(finding);
    let in_year = if year.is_empty() {
        String::new()
    } else {
        format!(" in {year}")
    };
    let sigs = signals(finding);

    let schools = int_count_opt(m.get("single_teacher_schools"), 1e10);
    let mut total = int_count_opt(m.get("total_schools"), 1e10);
    if let (Some(s), Some(t)) = (schools, total) {
        if s > t {
            total = None;
        }
    }
    let raw_share = num(m.get("single_teacher_share_pct")).filter(|&n| n > 0.0 && n <= 100.0);
    let share = pct_opt(m.get("single_teacher_share_pct"));
    let mut enrolled = int_count_opt(m.get("single_teacher_enrolments"), 1e10);
    let raw_per_school =
        num(m.get("students_per_single_teacher")).filter(|&n| n > 0.0 && n <= 100_000.0);
    let per_school = ratio_opt(m.get("students_per_single_teacher"), 100_000.0, 1);
    let mut gov_schools = int_count_opt(m.get("gov_primary_1_5_schools"), 1e10);
    let mut gov_teachers = int_count_opt(m.get("gov_primary_1_5_teachers"), 1e10);
    let raw_gov_avg =
        num(m.get("gov_primary_teachers_per_school")).filter(|&n| n > 0.0 && n <= 1000.0);
    let gov_avg = ratio_opt(m.get("gov_primary_teachers_per_school"), 1000.0, 2);

    // Drop counts that contradict stored ratios.
    if let (Some(s), Some(t), Some(sh)) = (schools, total, raw_share) {
        if (100.0 * s / t - sh).abs() > 0.06 {
            total = None;
        }
    }
    if let (Some(s), Some(en), Some(ps)) = (schools, enrolled, raw_per_school) {
        if (en / s - ps).abs() > 0.06 {
            enrolled = None;
        }
    }
    if let (Some(gs), Some(gt), Some(ga)) = (gov_schools, gov_teachers, raw_gov_avg) {
        if (gt / gs - ga).abs() > 0.006 {
            gov_schools = None;
            gov_teachers = None;
        }
    }

    let n_schools = schools.map(|v| fmt_num_f64(v, 0)).unwrap_or_default();
    let share_text = share.map(fmt_pct_f64).unwrap_or_default();
    let per_text = per_school.map(|v| fmt_num_f64(v, 1)).unwrap_or_default();
    let gov_avg_text = gov_avg.map(|v| fmt_num_f64(v, 2)).unwrap_or_default();
    let own = possessive(&state);

    let gov_headline = if !gov_avg_text.is_empty() {
        fit(&[
            format!(
                "{state} government primary schools averaged {gov_avg_text} teachers each{in_year}"
            ),
            format!("{state} government primary schools averaged {gov_avg_text} teachers each"),
        ])
    } else {
        String::new()
    };

    let headline = if sigs.contains(SHARE)
        && sigs.contains(CROWDED)
        && !n_schools.is_empty()
        && !per_text.is_empty()
    {
        fit(&[
            format!("{state} had {n_schools} single-teacher schools{in_year}, averaging {per_text} students each"),
            format!("{state} had {n_schools} single-teacher schools averaging {per_text} students each"),
            format!("{state} had {n_schools} single-teacher schools, {per_text} students each"),
        ])
    } else if sigs.contains(SHARE) && !n_schools.is_empty() && !share_text.is_empty() {
        fit(&[
            format!("{state} had {n_schools} single-teacher schools{in_year}, {share_text} of all its schools"),
            format!("{state} had {n_schools} single-teacher schools, {share_text} of all its schools"),
        ])
    } else if sigs.contains(CROWDED) && !n_schools.is_empty() && !per_text.is_empty() {
        fit(&[
            format!("{own} {n_schools} single-teacher schools averaged {per_text} students each{in_year}"),
            format!("{own} {n_schools} single-teacher schools averaged {per_text} students each"),
        ])
    } else if sigs.contains(GOV) && !gov_avg_text.is_empty() {
        gov_headline.clone()
    } else if !n_schools.is_empty() {
        fit(&[
            format!("{state} had {n_schools} single-teacher schools{in_year}"),
            format!("{state} had {n_schools} single-teacher schools"),
        ])
    } else if !share_text.is_empty() {
        fit(&[
            format!("{share_text} of {own} schools had a single teacher{in_year}"),
            format!("{share_text} of {own} schools had a single teacher"),
        ])
    } else if !gov_avg_text.is_empty() {
        gov_headline.clone()
    } else {
        String::new()
    };

    if headline.is_empty() {
        return (String::new(), String::new());
    }

    let source = if year.is_empty() {
        "Official UDISE+ school data".to_string()
    } else {
        format!("Official UDISE+ {year} school data")
    };

    let mut sentences = Vec::new();
    let gov_first = !gov_headline.is_empty() && headline == gov_headline;
    let gov_sentence = if !gov_avg_text.is_empty() && (sigs.contains(GOV) || gov_first) {
        if gov_first {
            if let (Some(gs), Some(gt)) = (gov_schools, gov_teachers) {
                format!(
                    "{source} show {} teachers across {} government primary schools in {state}.",
                    fmt_num_f64(gt, 0),
                    fmt_num_f64(gs, 0)
                )
            } else {
                format!("{source} show government primary schools in {state} averaged {gov_avg_text} teachers each.")
            }
        } else {
            format!("Government primary schools averaged {gov_avg_text} teachers each.")
        }
    } else {
        String::new()
    };

    if gov_first {
        sentences.push(gov_sentence);
        if !n_schools.is_empty() {
            if let Some(t) = total {
                sentences.push(format!(
                    "Across all schools, {n_schools} of {} had one teacher.",
                    fmt_num_f64(t, 0)
                ));
            } else {
                sentences.push(format!("Across all schools, {n_schools} had one teacher."));
            }
        }
    } else {
        if !n_schools.is_empty() {
            if let Some(t) = total {
                let bracket = if share_text.is_empty() {
                    String::new()
                } else {
                    format!(" ({share_text})")
                };
                sentences.push(format!(
                    "{source} show {n_schools} of {own} {} schools{bracket} had one teacher.",
                    fmt_num_f64(t, 0)
                ));
            } else if !share_text.is_empty() && !sigs.contains(SHARE) {
                sentences.push(format!(
                    "{source} show {state} had {n_schools} single-teacher schools, {share_text} of the total."
                ));
            } else {
                sentences.push(format!(
                    "{source} show {state} had {n_schools} single-teacher schools."
                ));
            }
        } else {
            sentences.push(format!(
                "{source} show {share_text} of {own} schools had one teacher."
            ));
        }
        if let Some(en) = enrolled {
            if !per_text.is_empty() {
                sentences.push(format!(
                    "They enrolled {} students, about {per_text} per school.",
                    fmt_num_f64(en, 0)
                ));
            } else {
                sentences.push(format!("They enrolled {} students.", fmt_num_f64(en, 0)));
            }
        } else if !per_text.is_empty() {
            sentences.push(format!("They averaged {per_text} students per school."));
        }
        if !gov_sentence.is_empty() {
            sentences.push(gov_sentence);
        }
    }

    let brief = sentences
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if !scan_forbidden_terms(&format!("{headline} {brief}")).is_empty() {
        return (String::new(), String::new());
    }
    (headline, brief)
}
