//! P1 plain-language writer: police budget lines whose estimate, revised estimate,
//! and actuals differ sharply. Guards against rounding contradictions (e.g. ₹100 crore
//! vs ₹100.4 crore with a ₹40 lakh gap).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::plain::common::{
    char_len, clean_str, fmt_crore_f64, fmt_inr_f64, fmt_num_f64, fmt_pct_f64, metrics, num,
    round_to, title_case_words,
};
use crate::safety::scan_forbidden_terms;

const HEADLINE_TARGET: usize = 95;
const HEADLINE_MAX: usize = 100;
const NAME_MAX: usize = 80;
const LONG_NAME: usize = 50;
const PLACE_MAX: usize = 40;
const PCT_MAX: f64 = 100_000.0;
const CAPF: &str = "Central Armed Police Forces";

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
const FIGURES: &[&str] = &["be", "be_next", "re", "actual", "be_of_actual_year"];

fn year_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[0-9]{4}-[0-9]{2}\z").expect("valid year_re"))
}

fn summary_years_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"for (?:BE|RE|Actuals) FY(\d{4}-\d{2})(?:\s*\([^)]*\))? against [\d,.]+ \w+ for (?:BE|RE|Actuals) FY(\d{4}-\d{2})",
        )
        .expect("valid summary_years_re")
    })
}

fn summary_label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r" on (.+?), a difference of ").expect("valid summary_label_re"))
}

fn title_label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\(([^()]*(?:\([^()]*\)[^()]*)*)\)\s*\z").expect("valid title_label_re")
    })
}

fn union_note_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\s*\((?:Union|Central)\b[^()]*\)\s*\z").expect("valid union_note_re")
    })
}

fn paren_tail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s*\([^()]*\)\s*\z").expect("valid paren_tail_re"))
}

fn paren_after_comma_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\(([^(),]+),[^()]*\)").expect("valid paren_after_comma_re"))
}

fn place_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[A-Z][A-Za-z .&'-]*\z").expect("valid place_re"))
}

fn takes_article_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:Force|Guard|Bureau|Group|Border Police|[Ss]cheme)\z")
            .expect("valid takes_article_re")
    })
}

fn two_alpha_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z]{2}").expect("valid two_alpha_re"))
}

fn unit_rupees(unit: &str) -> Option<f64> {
    match unit {
        "crore" => Some(1e7),
        "lakh" => Some(1e5),
        "thousand" => Some(1e3),
        "rupee" => Some(1.0),
        _ => None,
    }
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

fn entity_name(finding: &Value) -> String {
    let mut name = text_val(finding.get("entity_name"));
    while union_note_re().is_match(&name) {
        name = clean_str(&union_note_re().replace(&name, ""));
    }
    let all_upper = name.chars().any(char::is_alphabetic)
        && name
            .chars()
            .filter(|c| c.is_alphabetic())
            .all(char::is_uppercase);
    if all_upper && char_len(&name) > 6 {
        let titled = title_case_words(&name);
        name = titled
            .split_whitespace()
            .enumerate()
            .map(|(i, w)| {
                if i == 0 {
                    w.to_string()
                } else {
                    match w {
                        "And" => "and",
                        "Of" => "of",
                        "For" => "for",
                        "The" => "the",
                        "In" => "in",
                        "On" => "on",
                        other => other,
                    }
                    .to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
    }
    if char_len(&name) > NAME_MAX || !two_alpha_re().is_match(&name) {
        return String::new();
    }
    name
}

fn headline_name(entity: &str, line_key: &str) -> String {
    if char_len(entity) <= LONG_NAME {
        return entity.to_string();
    }
    let mut short = paren_after_comma_re()
        .replace_all(entity, "($1)")
        .into_owned();
    if line_key.contains("capf") {
        short = short.replace(CAPF, "CAPFs");
    }
    short
}

fn budget_kind(finding: &Value) -> &'static str {
    let key = metrics(finding)
        .map(|m| text_val(m.get("line_key")).to_ascii_lowercase())
        .unwrap_or_default();
    let summary = text_val(finding.get("summary"));
    let label = if let Some(caps) = summary_label_re().captures(&summary) {
        caps.get(1)
            .map(|m| m.as_str().to_ascii_lowercase())
            .unwrap_or_default()
    } else {
        let title = text_val(finding.get("title"));
        title_label_re()
            .captures(&title)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_ascii_lowercase())
            .unwrap_or_default()
    };
    if label.contains("revenue + capital") || key.ends_with("-total") {
        return "";
    }
    if key.contains("4055")
        || label.contains("4055")
        || key.ends_with("-capital")
        || label.ends_with(", capital")
    {
        return "capital";
    }
    if key.contains("2055")
        || label.contains("2055")
        || key.ends_with("-revenue")
        || label.ends_with(", revenue")
    {
        return "revenue";
    }
    ""
}

fn papers(finding: &Value) -> String {
    let mut raw = text_val(finding.get("jurisdiction"));
    if let Some((_, rest)) = raw.split_once(':') {
        raw = clean_str(rest);
    }
    let low = raw.to_ascii_lowercase();
    if low.starts_with("union") || low.starts_with("central") {
        return "Union Budget papers".to_string();
    }
    let mut where_s = clean_str(&paren_tail_re().replace(&raw, ""));
    let all_upper = where_s.chars().any(char::is_alphabetic)
        && where_s
            .chars()
            .filter(|c| c.is_alphabetic())
            .all(char::is_uppercase);
    if all_upper && char_len(&where_s) > 3 {
        where_s = title_case_words(&where_s).replace(" And ", " and ");
    }
    if where_s.is_empty()
        || char_len(&where_s) > PLACE_MAX
        || !place_re().is_match(&where_s)
        || where_s.eq_ignore_ascii_case("india")
    {
        return "Budget papers".to_string();
    }
    format!("{where_s} budget papers")
}

fn year_val(value: Option<&Value>) -> String {
    let mut text = text_val(value);
    if text
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("fy"))
    {
        text = text[2..].to_string();
    }
    if year_re().is_match(&text) {
        text
    } else {
        String::new()
    }
}

fn amount_opt(value: Option<&Value>) -> Option<f64> {
    num(value).filter(|&n| (0.0..1e15).contains(&n))
}

fn named(entity: &str) -> String {
    if takes_article_re().is_match(entity) {
        format!("the {entity}")
    } else {
        entity.to_string()
    }
}

fn needs_exact_crore(a_val: f64, b_val: f64, diff_inr: Option<f64>) -> bool {
    if (a_val - b_val).abs() > 1e-6 && fmt_crore_f64(a_val) == fmt_crore_f64(b_val) {
        return true;
    }
    if let Some(d_inr) = diff_inr {
        let diff_cr = d_inr / 1e7;
        if diff_cr > 0.0 && diff_cr < 5.0 {
            let shown_a = round_to(a_val, if a_val.abs() < 100.0 { 2 } else { 0 });
            let shown_b = round_to(b_val, if b_val.abs() < 100.0 { 2 } else { 0 });
            let shown_d = round_to(diff_cr, if diff_cr.abs() < 100.0 { 2 } else { 0 });
            if ((shown_a - shown_b).abs() - shown_d).abs() > 0.1 * diff_cr {
                return true;
            }
        }
    }
    false
}

fn fmt_exact_crore(val: f64) -> String {
    let num_s = fmt_num_f64(val, 2);
    if num_s.is_empty() {
        String::new()
    } else {
        format!("₹{num_s} crore")
    }
}

fn fmt_p1_crore(val: f64, exact: bool) -> String {
    if !val.is_finite() || val < 0.0 {
        return String::new();
    }
    if val < 1.0 {
        return fmt_inr_f64(val * 1e7);
    }
    if exact {
        fmt_exact_crore(val)
    } else {
        fmt_crore_f64(val)
    }
}

fn adds_up(a_val: f64, b_val: f64, diff_inr: f64, exact_precision: bool) -> bool {
    let shown = |v: f64| {
        round_to(
            v,
            if exact_precision || v.abs() < 100.0 {
                2
            } else {
                0
            },
        )
    };
    ((shown(a_val) - shown(b_val)).abs() - shown(diff_inr / 1e7)).abs() <= 0.5
}

fn join_parts(parts: &[&str]) -> String {
    parts
        .iter()
        .copied()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn choose_headline(name: &str, sentence: &str, compact: &str, tight: &str) -> String {
    let mut forms: Vec<(String, usize)> = Vec::new();
    if !name.contains(" for ") {
        forms.push((format!("{name} {sentence}"), HEADLINE_TARGET));
    }
    forms.push((format!("{name}: {compact}"), HEADLINE_TARGET));
    if !tight.is_empty() {
        forms.push((format!("{name}: {tight}"), HEADLINE_MAX));
    }
    for (text, limit) in &forms {
        if char_len(text) <= *limit {
            return text.clone();
        }
    }
    forms
        .into_iter()
        .map(|(t, _)| t)
        .min_by_key(|t| char_len(t))
        .unwrap_or_default()
}

fn citation_is_static_ref(cit: &Value) -> bool {
    cit.get("verification_basis")
        .or_else(|| cit.get("extra").and_then(|e| e.get("verification_basis")))
        .and_then(Value::as_str)
        .is_some_and(|v| v.trim() == "static_context_reference")
}

fn has_static_context_reference(finding: &Value, figures: &[&str]) -> bool {
    if let Some(m) = metrics(finding) {
        if m.get("verification_basis")
            .and_then(Value::as_str)
            .is_some_and(|v| v.trim() == "static_context_reference")
        {
            return true;
        }
        if m.get("pdf_verified_all_figures").and_then(Value::as_bool) == Some(false) {
            return true;
        }
        if let Some(arr) = m.get("static_reference_figures").and_then(Value::as_array) {
            let matched = arr.iter().filter_map(Value::as_str).any(|s| {
                let fig = s.trim().strip_prefix("reference:").unwrap_or(s.trim());
                !fig.is_empty() && (figures.is_empty() || figures.contains(&fig))
            });
            if matched {
                return true;
            }
        }
    }
    let Some(cites) = finding.get("citations").and_then(Value::as_array) else {
        return false;
    };
    cites.iter().any(|c| {
        if !citation_is_static_ref(c) {
            return false;
        }
        if figures.is_empty() {
            return true;
        }
        match c.get("role").and_then(Value::as_str).map(str::trim) {
            Some(r) if !r.is_empty() => {
                let fig = r.strip_prefix("reference:").unwrap_or(r);
                figures.contains(&fig)
            }
            _ => true,
        }
    })
}

struct StaticRefStatus {
    any: bool,
    only_b: bool,
}

fn static_ref_status(finding: &Value, a_name: &str, b_name: &str) -> StaticRefStatus {
    let mut a_static = false;
    let mut b_static = false;
    let mut has_per_figure_info = false;
    let mut metrics_coarse = false;
    let mut unscoped_citation_static = false;

    if let Some(m) = metrics(finding) {
        if m.get("verification_basis")
            .and_then(Value::as_str)
            .is_some_and(|v| v.trim() == "static_context_reference")
            || m.get("pdf_verified_all_figures").and_then(Value::as_bool) == Some(false)
        {
            metrics_coarse = true;
        }
        if let Some(arr) = m.get("static_reference_figures").and_then(Value::as_array) {
            let figs: Vec<&str> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().strip_prefix("reference:").unwrap_or(s.trim()))
                .filter(|s| !s.is_empty())
                .collect();
            if !figs.is_empty() {
                has_per_figure_info = true;
                if figs.contains(&a_name) {
                    a_static = true;
                }
                if figs.contains(&b_name) {
                    b_static = true;
                }
            }
        }
    }

    if let Some(cites) = finding.get("citations").and_then(Value::as_array) {
        for c in cites {
            if !citation_is_static_ref(c) {
                continue;
            }
            match c.get("role").and_then(Value::as_str).map(str::trim) {
                Some(r) if !r.is_empty() => {
                    let fig = r.strip_prefix("reference:").unwrap_or(r);
                    has_per_figure_info = true;
                    if fig == a_name {
                        a_static = true;
                    }
                    if fig == b_name {
                        b_static = true;
                    }
                }
                _ => {
                    unscoped_citation_static = true;
                }
            }
        }
    }

    let any = a_static || b_static || metrics_coarse || unscoped_citation_static;
    let only_b = has_per_figure_info && !unscoped_citation_static && !a_static && b_static;
    StaticRefStatus { any, only_b }
}

fn render_equal(
    finding: &Value,
    entity: &str,
    head_name: &str,
    kind: &str,
    year: &str,
) -> (String, String) {
    let budget = join_parts(&[kind, "budget"]);
    let for_year = if year.is_empty() {
        String::new()
    } else {
        format!("for {year}")
    };
    let headline = choose_headline(
        head_name,
        &join_parts(&[
            &budget,
            &for_year,
            "unchanged at the revised estimate stage",
        ]),
        &format!(
            "{} unchanged at revised stage",
            join_parts(&[year, &budget])
        ),
        "",
    );
    let mut brief = if has_static_context_reference(finding, &["be", "re"]) {
        format!(
            "Figures for the {} of {} match at both budget and revised stages using an unverified static reference (PDF not parsed for all figures).",
            join_parts(&[year, &budget]),
            named(entity)
        )
    } else {
        format!(
            "{} print the same figure for the {} of {} as both the budget estimate and the revised estimate.",
            papers(finding),
            join_parts(&[year, &budget]),
            named(entity)
        )
    };
    if let Some(m) = metrics(finding) {
        let be = amount_opt(m.get("be"));
        if text_val(m.get("unit")).eq_ignore_ascii_case("crore") {
            if let Some(be_v) = be.filter(|&v| v > 0.0) {
                let be_text = fmt_p1_crore(be_v, false);
                if !be_text.is_empty() {
                    brief.push_str(&format!(" Both stand at {be_text}."));
                }
            }
        }
    }
    if !scan_forbidden_terms(&format!("{headline} {brief}")).is_empty() {
        return (String::new(), String::new());
    }
    (headline, brief)
}

/// Render `(headline, brief)` for one P1 finding.
pub fn render(finding: &Value) -> (String, String) {
    let Some(m) = metrics(finding) else {
        return (String::new(), String::new());
    };
    let entity = entity_name(finding);
    if entity.is_empty() {
        return (String::new(), String::new());
    }
    let line_key = text_val(m.get("line_key")).to_ascii_lowercase();
    let head_name = headline_name(&entity, &line_key);
    let kind = budget_kind(finding);
    let mut year = year_val(finding.get("fiscal_year"));
    let rule = text_val(finding.get("rule_triggered")).to_ascii_uppercase();
    let compare = text_val(m.get("compare")).to_ascii_lowercase();

    let be_only = amount_opt(m.get("be"));
    let re_only = amount_opt(m.get("re"));
    if rule == "P1-RE-EQUALS-BE"
        || (compare.is_empty() && be_only.is_some_and(|b| b > 0.0) && be_only == re_only)
    {
        if let (Some(b), Some(r)) = (be_only, re_only) {
            if (b - r).abs() > f64::EPSILON {
                return (String::new(), String::new());
            }
        }
        return render_equal(finding, &entity, &head_name, kind, &year);
    }

    let Some((a_name, b_name)) = compare.split_once("_vs_") else {
        return (String::new(), String::new());
    };
    if !FIGURES.contains(&a_name) || !FIGURES.contains(&b_name) || a_name == b_name {
        return (String::new(), String::new());
    }

    let summary_str = text_val(finding.get("summary"));
    let (mut summary_a, mut summary_b) = summary_years_re()
        .captures(&summary_str)
        .and_then(|c| {
            Some((
                c.get(1)?.as_str().to_string(),
                c.get(2)?.as_str().to_string(),
            ))
        })
        .unwrap_or_default();
    if !year.is_empty() && !summary_a.is_empty() && summary_a != year {
        summary_a.clear();
        summary_b.clear();
    }
    if year.is_empty() {
        year = summary_a;
    }
    let mut other = if b_name == "be_of_actual_year" {
        year.clone()
    } else {
        summary_b
    };
    if (a_name, b_name) == ("re", "be") && other.is_empty() {
        other = year.clone();
    }

    let a_val = amount_opt(m.get(a_name));
    let b_val = amount_opt(m.get(b_name));
    let stored = num(m.get("pct_difference"));
    let exact = match (a_val, b_val) {
        (Some(a), Some(b)) if b != 0.0 => Some((a - b) / b * 100.0),
        _ => None,
    };
    if let (Some(ex), Some(st)) = (exact, stored) {
        if (ex - st).abs() > 0.011 {
            return (String::new(), String::new());
        }
    }
    let Some(pct) = exact.or(stored) else {
        return (String::new(), String::new());
    };
    if pct == 0.0 || pct.abs() > PCT_MAX {
        return (String::new(), String::new());
    }
    let up = pct > 0.0;
    let pct_text = fmt_pct_f64(pct);
    if pct_text.is_empty() || pct_text == "0%" {
        return (String::new(), String::new());
    }
    let above = if up { "above" } else { "below" };

    let unit = text_val(m.get("unit")).to_ascii_lowercase();
    let mut gap_inr = num(finding.get("monetary_exposure_inr"));
    if let (Some(_), Some(a), Some(b), Some(scale)) = (exact, a_val, b_val, unit_rupees(&unit)) {
        let expected = (a - b).abs() * scale;
        if gap_inr.is_none_or(|g| (g - expected).abs() > 0.01 * expected) {
            gap_inr = Some(expected);
        }
    }
    let mut figures = exact.is_some()
        && unit == "crore"
        && a_val.is_some_and(|v| v != 0.0)
        && b_val.is_some_and(|v| v != 0.0);
    let exact_crore = figures
        && a_val
            .zip(b_val)
            .is_some_and(|(a, b)| needs_exact_crore(a, b, gap_inr));
    if figures {
        if let (Some(a), Some(b), Some(g)) = (a_val, b_val, gap_inr) {
            if g != 0.0 && !adds_up(a, b, g, exact_crore) {
                gap_inr = None;
            }
        }
    }
    let diff = gap_inr.map(fmt_inr_f64).unwrap_or_default();
    let (a_text, b_text) = if figures {
        match (a_val, b_val) {
            (Some(a), Some(b)) => (fmt_p1_crore(a, exact_crore), fmt_p1_crore(b, exact_crore)),
            _ => (String::new(), String::new()),
        }
    } else {
        (String::new(), String::new())
    };
    if figures && (a_text.is_empty() || b_text.is_empty() || a_text == b_text) {
        figures = false;
    }

    let budget = join_parts(&[kind, "budget"]);
    let spending = join_parts(&[kind, "spending"]);
    let for_year = if year.is_empty() {
        String::new()
    } else {
        format!("for {year}")
    };
    let in_year = if year.is_empty() {
        String::new()
    } else {
        format!("in {year}")
    };
    let year_budget = join_parts(&[&year, &budget]);
    let paper_src = papers(finding);
    let named_ent = named(&entity);
    let gap = if diff.is_empty() {
        String::new()
    } else {
        format!(", a difference of {diff}")
    };
    let static_ref = static_ref_status(finding, a_name, b_name);

    if (a_name, b_name) == ("re", "be") && other == year {
        let moved = if up { "up" } else { "down" };
        let tail = if diff.is_empty() {
            String::new()
        } else {
            format!(", a {} of {diff}", if up { "rise" } else { "fall" })
        };
        let headline = choose_headline(
            &head_name,
            &join_parts(&[&budget, &for_year, &format!("revised {moved} {pct_text}")]),
            &format!("{year_budget} revised {moved} {pct_text}"),
            "",
        );
        let brief = if static_ref.any {
            if figures {
                format!(
                    "For {named_ent}, the {year_budget} compares {b_text} against {a_text}{tail} using an unverified static reference (PDF not parsed for all figures)."
                )
            } else {
                format!(
                    "For {named_ent}, the {year_budget} was revised {moved} by {pct_text} against an unverified static reference (PDF not parsed for all figures){tail}."
                )
            }
        } else if figures {
            format!(
                "{paper_src} show the {year_budget} for {named_ent} was first set at {b_text} and later revised to {a_text}{tail}."
            )
        } else {
            format!(
                "{paper_src} show the {year_budget} for {named_ent} was revised {moved} by {pct_text} from the budget estimate{tail}."
            )
        };
        if !scan_forbidden_terms(&format!("{headline} {brief}")).is_empty() {
            return (String::new(), String::new());
        }
        return (headline, brief);
    }

    if a_name == "actual" && b_name == "be_of_actual_year" {
        let headline = choose_headline(
            &head_name,
            &join_parts(&[
                &spending,
                &in_year,
                &format!("was {pct_text} {above} budget"),
            ]),
            &format!(
                "{} {pct_text} {above} budget",
                join_parts(&[&year, &spending])
            ),
            "",
        );
        let in_y_sp = if in_year.is_empty() {
            String::new()
        } else {
            format!(" {in_year}")
        };
        let brief = if static_ref.any {
            if figures {
                let tail = if diff.is_empty() {
                    String::new()
                } else {
                    format!(", {diff} {}", if up { "more" } else { "less" })
                };
                if static_ref.only_b {
                    format!(
                        "{paper_src} show actual {spending} of {a_text} for {named_ent}{in_y_sp}, vs an unverified static-reference {budget} of {b_text} (PDF not parsed for that figure){tail}."
                    )
                } else {
                    format!(
                        "For {named_ent}{in_y_sp}, actual {spending} of {a_text} is compared against a {budget} of {b_text} using an unverified static-reference figure (PDF not parsed for all figures){tail}."
                    )
                }
            } else if static_ref.only_b {
                format!(
                    "{paper_src} show actual {spending} for {named_ent}{in_y_sp} was {pct_text} {above} an unverified static-reference budget estimate (PDF not parsed for that figure){gap}."
                )
            } else {
                format!(
                    "For {named_ent}{in_y_sp}, actual {spending} is compared as {pct_text} {above} the budget estimate using an unverified static-reference figure (PDF not parsed for all figures){gap}."
                )
            }
        } else if figures {
            let tail = if diff.is_empty() {
                String::new()
            } else {
                format!(", which is {diff} {}", if up { "more" } else { "less" })
            };
            format!(
                "{paper_src} show a {budget} of {b_text} for {named_ent}{in_y_sp}. Actual spending was {a_text}{tail}."
            )
        } else {
            format!(
                "{paper_src} show actual {spending} for {named_ent}{in_y_sp} was {pct_text} {above} the budget estimate{gap}."
            )
        };
        if !scan_forbidden_terms(&format!("{headline} {brief}")).is_empty() {
            return (String::new(), String::new());
        }
        return (headline, brief);
    }

    if !matches!(a_name, "be" | "be_next") {
        return (String::new(), String::new());
    }
    if other == year {
        other.clear();
    }

    let (base_head, base_tight, base_brief, base_sentence) = match b_name {
        "actual" => (
            join_parts(&["actual", &other, "spending"]),
            if other.is_empty() {
                "earlier spending".to_string()
            } else {
                join_parts(&[&other, "spending"])
            },
            if other.is_empty() {
                "actual spending in the earlier year".to_string()
            } else {
                format!("actual spending in {other}")
            },
            if other.is_empty() {
                "Actual spending in the earlier year was".to_string()
            } else {
                format!("Actual spending in {other} was")
            },
        ),
        "re" => (
            join_parts(&["revised", &other, "estimate"]),
            "revised estimate".to_string(),
            if other.is_empty() {
                "the revised estimate of the earlier year".to_string()
            } else {
                format!("the revised estimate for {other}")
            },
            if other.is_empty() {
                "The earlier revised estimate was".to_string()
            } else {
                format!("The revised estimate for {other} was")
            },
        ),
        "be" => (
            if other.is_empty() {
                "the earlier budget".to_string()
            } else {
                format!("the {other} budget")
            },
            if other.is_empty() {
                "earlier budget".to_string()
            } else {
                format!("{other} budget")
            },
            if other.is_empty() {
                "the earlier budget estimate".to_string()
            } else {
                format!("the budget estimate for {other}")
            },
            if other.is_empty() {
                "The earlier budget estimate was".to_string()
            } else {
                format!("The budget estimate for {other} was")
            },
        ),
        _ => return (String::new(), String::new()),
    };

    let verb = if a_name == "be_next" { "set" } else { "is" };
    let headline = choose_headline(
        &head_name,
        &join_parts(&[
            &budget,
            &for_year,
            &format!("{verb} {pct_text} {above} {base_head}"),
        ]),
        &format!("{year_budget} {pct_text} {above} {base_head}"),
        &format!("{year_budget} {pct_text} {above} {base_tight}"),
    );
    let brief = if static_ref.any {
        if figures {
            if static_ref.only_b {
                format!(
                    "{paper_src} list {a_text} for the {year_budget} of {named_ent}, vs an unverified static reference of {b_text} (PDF not parsed for that figure){gap}."
                )
            } else {
                format!(
                    "For {named_ent}, the {year_budget} of {a_text} is compared against {b_text} using an unverified static reference (PDF not parsed for all figures){gap}."
                )
            }
        } else if static_ref.only_b {
            format!(
                "{paper_src} show the {year_budget} for {named_ent} {pct_text} {above} an unverified static-reference figure (PDF not parsed for that figure){gap}."
            )
        } else {
            format!(
                "For {named_ent}, the {year_budget} is compared as {pct_text} {above} {base_brief} using an unverified static reference (PDF not parsed for all figures){gap}."
            )
        }
    } else if figures {
        format!("{paper_src} set the {year_budget} for {named_ent} at {a_text}. {base_sentence} {b_text}{gap}.")
    } else {
        format!("{paper_src} set the {year_budget} for {named_ent} {pct_text} {above} {base_brief}{gap}.")
    };

    if !scan_forbidden_terms(&format!("{headline} {brief}")).is_empty() {
        return (String::new(), String::new());
    }
    (headline, brief)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn year_val_handles_devanagari_and_multibyte_utf8_without_panic() {
        assert_eq!(year_val(Some(&json!("FY2024-25"))), "2024-25");
        assert_eq!(year_val(Some(&json!("fy2024-25"))), "2024-25");
        assert_eq!(year_val(Some(&json!("वर्ष 2024-25"))), "");
        assert_eq!(year_val(Some(&json!("२०२४-२५"))), "");
        assert_eq!(year_val(Some(&json!("अ"))), "");
        assert_eq!(year_val(Some(&json!("é2024-25"))), "");

        let finding = json!({
            "entity_name": "Maharashtra Police",
            "jurisdiction": "State:Maharashtra",
            "fiscal_year": "वर्ष 2024-25",
            "rule_triggered": "P1-RE-VS-BE>10%",
            "monetary_exposure_inr": 250_000_000.0,
            "anomaly_metrics": {
                "compare": "re_vs_be",
                "re": 125.0,
                "be": 100.0,
                "unit": "crore",
                "pct_difference": 25.0
            }
        });
        let (headline, brief) = render(&finding);
        assert!(!headline.is_empty());
        assert!(!brief.is_empty());
    }

    #[test]
    fn static_context_reference_citation_avoids_claiming_pdf_parsed_be() {
        let finding = json!({
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2023-24",
            "rule_triggered": "P1-ACTUAL-VS-BE_OF_ACTUAL_YEAR>10%",
            "monetary_exposure_inr": 250_000_000.0,
            "anomaly_metrics": {
                "compare": "actual_vs_be_of_actual_year",
                "actual": 125.0,
                "be_of_actual_year": 100.0,
                "unit": "crore",
                "pct_difference": 25.0
            },
            "citations": [
                {
                    "role": "actual",
                    "source_url": "https://goa.gov.in/budget.pdf",
                    "page": 12
                },
                {
                    "role": "reference:be_of_actual_year",
                    "source_url": "https://goa.gov.in/prev.pdf",
                    "page": 8,
                    "verification_basis": "static_context_reference"
                }
            ]
        });
        let (headline, brief) = render(&finding);
        assert!(!headline.is_empty());
        assert!(
            brief.contains("unverified static-reference"),
            "brief={brief}"
        );
        assert!(
            brief.contains("PDF not parsed"),
            "must state PDF was not parsed for static ref: {brief}"
        );
        assert!(
            !brief.contains("Goa budget papers show a budget of"),
            "must not claim PDF showed the static ref BE: {brief}"
        );
    }

    #[test]
    fn audit21_metrics_static_ref_summary_years_and_render_equal_neutrality() {
        // #21a: anomaly_metrics static-ref markers detected even without citations array
        let metrics_only_static = json!({
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2023-24",
            "rule_triggered": "P1-ACTUAL-VS-BE_OF_ACTUAL_YEAR>10%",
            "monetary_exposure_inr": 250_000_000.0,
            "anomaly_metrics": {
                "compare": "actual_vs_be_of_actual_year",
                "actual": 125.0,
                "be_of_actual_year": 100.0,
                "unit": "crore",
                "pct_difference": 25.0,
                "verification_basis": "static_context_reference",
                "pdf_verified_all_figures": false,
                "static_reference_figures": ["be_of_actual_year"]
            }
        });
        let (h_st, b_st) = render(&metrics_only_static);
        assert!(!h_st.is_empty());
        assert!(
            b_st.contains("unverified static-reference"),
            "b_st={b_st:?}"
        );
        assert!(b_st.contains("PDF not parsed"), "b_st={b_st:?}");

        // #21b: summary_years_re handles police.rs parenthetical note before "against"
        let cross_year_static = json!({
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "P1-BE-VS-ACTUAL>10%",
            "monetary_exposure_inr": 250_000_000.0,
            "summary": "Compares 125.00 crore for BE FY2024-25 (parsed from official budget PDF) against 100.00 crore for Actuals FY2022-23 (unverified static context reference; PDF not parsed) on Goa Police, a difference of +25.0%.",
            "anomaly_metrics": {
                "compare": "be_vs_actual",
                "be": 125.0,
                "actual": 100.0,
                "unit": "crore",
                "pct_difference": 25.0,
                "verification_basis": "static_context_reference",
                "pdf_verified_all_figures": false,
                "static_reference_figures": ["actual"]
            }
        });
        let (h_cy, b_cy) = render(&cross_year_static);
        assert!(
            h_cy.contains("2022-23"),
            "expected comparison year 2022-23 in headline: {h_cy:?}"
        );
        assert!(
            b_cy.contains("unverified static reference"),
            "b_cy={b_cy:?}"
        );

        // #21c: render_equal must run scan_forbidden_terms
        let equal_forbidden = json!({
            "entity_name": "Corrupt Police Force",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "P1-RE-EQUALS-BE",
            "anomaly_metrics": {
                "be": 100.0,
                "re": 100.0,
                "unit": "crore"
            }
        });
        assert_eq!(render(&equal_forbidden), (String::new(), String::new()));
    }

    #[test]
    fn plain06_and_plain07_p1_sub_crore_zero_pct_and_static_ref_provenance() {
        // PLAIN-06: sub-1 crore values format in lakh/rupees instead of collapsing to "₹0 crore"
        let sub_crore = json!({
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "P1-RE-VS-BE>10%",
            "monetary_exposure_inr": 60_000.0,
            "anomaly_metrics": {
                "compare": "re_vs_be",
                "be": 0.01,
                "re": 0.004,
                "unit": "crore",
                "pct_difference": -60.0
            }
        });
        let (h_sub, b_sub) = render(&sub_crore);
        assert!(h_sub.contains("60%"), "h_sub={h_sub:?}");
        assert!(
            !b_sub.contains("₹0 crore"),
            "PLAIN-06 emitted ₹0 crore: {b_sub:?}"
        );
        assert!(b_sub.contains("₹1 lakh"), "b_sub={b_sub:?}");
        assert!(b_sub.contains("₹40,000"), "b_sub={b_sub:?}");
        assert!(b_sub.contains("₹60,000"), "b_sub={b_sub:?}");

        // PLAIN-06: sub-0.05% deltas must not render as "0%"
        let tiny_pct = json!({
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "P1-RE-VS-BE>10%",
            "anomaly_metrics": {
                "compare": "re_vs_be",
                "be": 100.0,
                "re": 100.004,
                "unit": "crore",
                "pct_difference": 0.004
            }
        });
        assert_eq!(render(&tiny_pct), (String::new(), String::new()));

        // PLAIN-06: P1-RE-EQUALS-BE with < 0.005 crore renders in rupees, not "₹0 crore"
        let eq_small = json!({
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "P1-RE-EQUALS-BE",
            "anomaly_metrics": {
                "be": 0.004,
                "re": 0.004,
                "unit": "crore"
            }
        });
        let (_, b_eq) = render(&eq_small);
        assert!(
            !b_eq.contains("₹0 crore"),
            "PLAIN-06 equal emitted ₹0 crore: {b_eq:?}"
        );
        assert!(b_eq.contains("₹40,000"), "b_eq={b_eq:?}");

        // PLAIN-07: when a_name ("actual") is static, never claim PDF showed actual and b_name was static
        let a_static_actual = json!({
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2023-24",
            "rule_triggered": "P1-ACTUAL-VS-BE_OF_ACTUAL_YEAR>10%",
            "monetary_exposure_inr": 250_000_000.0,
            "anomaly_metrics": {
                "compare": "actual_vs_be_of_actual_year",
                "actual": 125.0,
                "be_of_actual_year": 100.0,
                "unit": "crore",
                "pct_difference": 25.0,
                "verification_basis": "static_context_reference",
                "pdf_verified_all_figures": false,
                "static_reference_figures": ["actual"]
            }
        });
        let (_, b_a_stat) = render(&a_static_actual);
        assert!(
            !b_a_stat.contains("Goa budget papers show actual spending of ₹125 crore"),
            "PLAIN-07 inverted provenance: {b_a_stat:?}"
        );
        assert!(
            b_a_stat.contains("PDF not parsed for all figures"),
            "PLAIN-07 expected neutral wording: {b_a_stat:?}"
        );

        // PLAIN-07: when a_name ("be") is static in be_vs_actual, never claim PDF listed be
        let a_static_be = json!({
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "P1-BE-VS-ACTUAL>10%",
            "monetary_exposure_inr": 250_000_000.0,
            "anomaly_metrics": {
                "compare": "be_vs_actual",
                "be": 125.0,
                "actual": 100.0,
                "unit": "crore",
                "pct_difference": 25.0,
                "verification_basis": "static_context_reference",
                "pdf_verified_all_figures": false,
                "static_reference_figures": ["be"]
            }
        });
        let (_, b_be_stat) = render(&a_static_be);
        assert!(
            !b_be_stat.contains("Goa budget papers list ₹125 crore"),
            "PLAIN-07 inverted be provenance: {b_be_stat:?}"
        );
        assert!(
            b_be_stat.contains("PDF not parsed for all figures"),
            "b_be_stat={b_be_stat:?}"
        );

        // PLAIN-07: coarse static_context_reference without per-figure array also uses neutral wording
        let coarse_static = json!({
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2023-24",
            "rule_triggered": "P1-ACTUAL-VS-BE_OF_ACTUAL_YEAR>10%",
            "monetary_exposure_inr": 250_000_000.0,
            "anomaly_metrics": {
                "compare": "actual_vs_be_of_actual_year",
                "actual": 125.0,
                "be_of_actual_year": 100.0,
                "unit": "crore",
                "pct_difference": 25.0,
                "verification_basis": "static_context_reference",
                "pdf_verified_all_figures": false
            }
        });
        let (_, b_coarse) = render(&coarse_static);
        assert!(
            !b_coarse.contains("Goa budget papers show actual spending"),
            "PLAIN-07 coarse static guessed provenance: {b_coarse:?}"
        );
        assert!(
            b_coarse.contains("PDF not parsed for all figures"),
            "b_coarse={b_coarse:?}"
        );
    }
}
