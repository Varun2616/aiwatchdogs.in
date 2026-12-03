//! P1: Police budget-head variance from official budget documents (PDF pages).
//!
//! Reads Major Head 2055 ("Police") and 4055 ("Capital Outlay on Police") lines from
//! checksummed official budget PDFs at task-specified pages and regex patterns, with
//! ReDoS protection (`aiwatchdogs_projects::redos::is_unsafe_regex`), `"..."` nil-token
//! parity (CRIT-06), and strict `>` threshold comparisons.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use aiwatchdogs_core::models::{AuditLead, Citation, Severity};
use aiwatchdogs_core::safety::validate_safe_http_url_opts;
use aiwatchdogs_projects::redos::is_unsafe_regex;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::{Context, EngineError, EngineOutput, Record};

const MAX_WINDOW_LINES: usize = 12;

static NUM_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[-\u{2212}]?\d[\d,]*(?:\.\d+)?$").expect("valid NUM_TOKEN_RE"));
static ACB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\banti[\s-]+corruption\s+bureau\b").expect("valid ACB_RE")
});
static FORBIDDEN_TERM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:scam(?:s|med|mer|mers)?|corrupt(?:ed|ing|ly|ion)?|brib(?:e|es|ed|ing|ery)|fraud(?:s|ulent|ulently|ster|sters)?|kickback(?:s)?|guilty|stolen|rigged|crook(?:s|ed)?|loot(?:s|ed|ing|er|ers)?|embezzl(?:e|es|ed|ing|ement))",
    )
    .expect("valid FORBIDDEN_TERM_RE")
});

const NIL_TOKENS: &[&str] = &["..", "...", "–", "-", "—", "…"];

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
    let src = cleaned.as_ref();
    let mut out = String::with_capacity(src.len());
    let mut last = 0usize;
    for m in FORBIDDEN_TERM_RE.find_iter(src) {
        let prev_alpha = src[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphabetic());
        let next_alpha = src[m.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic());
        if !prev_alpha && !next_alpha {
            out.push_str(&src[last..m.start()]);
            out.push_str("compliance-review");
            last = m.end();
        }
    }
    out.push_str(&src[last..]);
    out
}

pub fn parse_number(token: &str) -> Option<f64> {
    if NIL_TOKENS.contains(&token) {
        return Some(0.0);
    }
    if NUM_TOKEN_RE.is_match(token) {
        let normalized = token.replace('\u{2212}', "-").replace(',', "");
        let val: f64 = normalized.parse().ok()?;
        return val.is_finite().then_some(val);
    }
    None
}

pub fn numbers_on_line(line: &str) -> Vec<f64> {
    line.split_whitespace()
        .filter_map(|tok| parse_number(tok.trim()))
        .collect()
}

fn parse_window(raw: Option<&Value>) -> usize {
    match raw {
        Some(Value::Number(n)) => n
            .as_i64()
            .map(|v| v.clamp(0, MAX_WINDOW_LINES as i64) as usize)
            .unwrap_or(0),
        _ => 0,
    }
}

fn find_line(
    pages: &BTreeMap<i64, String>,
    page: i64,
    pattern: &str,
    before: usize,
    after: usize,
) -> Option<String> {
    let text = pages.get(&page)?;
    if pattern.trim().is_empty() || is_unsafe_regex(pattern) {
        return None;
    }
    let rx = Regex::new(pattern).ok()?;
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if rx.is_match(line) {
            if before > 0 || after > 0 {
                let start = i.saturating_sub(before);
                let end = (i + after + 1).min(lines.len());
                let joined = lines[start..end]
                    .iter()
                    .map(|p| p.trim())
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                return Some(joined);
            }
            return Some(line.trim().to_string());
        }
    }
    None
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
    let neg = value < 0.0;
    let abs = value.abs();
    let formatted = format!("{abs:.decimals$}");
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
    if a >= 50.0 {
        Severity::High
    } else if a >= 25.0 {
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
    (val * 100.0).round() / 100.0
}

fn parse_page_val(raw: Option<&Value>) -> Option<i64> {
    match raw {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Run the P1 deterministic police budget-head variance engine.
pub fn run_p1(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    let lines: Vec<&Map<String, Value>> = ctx
        .get("budget_lines")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();

    let default_comp_val = json!([
        {
            "a": "re",
            "b": "be",
            "label": "Revised estimate vs budget estimate (same year)",
            "threshold_pct": 10.0
        }
    ]);
    let comp_arr = ctx
        .get("comparisons")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .or_else(|| default_comp_val.as_array());
    let comparisons: Vec<&Map<String, Value>> = comp_arr
        .map(|arr| arr.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();

    let flag_equal = ctx
        .get("flag_re_equals_be")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let raw_src = ctx
        .get("retrieval_url")
        .or_else(|| ctx.get("source_url"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let source_url = safe_url(raw_src);
    let sha = ctx
        .get("expected_sha256")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let jurisdiction = ctx
        .get("jurisdiction")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("India")
        .to_string();
    let authority = neutralize_text(
        ctx.get("suggested_authority")
            .or_else(|| ctx.get("official_publisher"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Finance Department"),
    );

    let mut pages: BTreeMap<i64, String> = BTreeMap::new();
    for rec in records {
        if let Some(pg) = parse_page_val(rec.get("page")) {
            let txt = rec
                .get("raw_text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            pages.insert(pg, txt);
        }
    }

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared = 0usize;
    let mut unevaluable = 0usize;
    let mut audited_inr = 0.0f64;
    let mut readings: Vec<Value> = Vec::new();

    for spec in &lines {
        let key = spec
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or("line")
            .to_string();
        let entity = neutralize_text(
            spec.get("entity")
                .and_then(Value::as_str)
                .unwrap_or(&key),
        );
        let label = neutralize_text(
            spec.get("label")
                .and_then(Value::as_str)
                .unwrap_or(&key),
        );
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
        let parts: Vec<&Map<String, Value>> = match spec.get("parts").and_then(Value::as_array) {
            Some(arr) if !arr.is_empty() => arr.iter().filter_map(Value::as_object).collect(),
            _ => vec![*spec],
        };

        let Some(mult_val) = mult else {
            unevaluable += 1;
            continue;
        };
        if parts.is_empty() {
            unevaluable += 1;
            continue;
        }

        let mut values: BTreeMap<String, f64> = BTreeMap::new();
        let mut cites: Vec<Citation> = Vec::new();
        let mut ok = true;

        for part in parts {
            let Some(page) = parse_page_val(part.get("page")) else {
                ok = false;
                break;
            };
            let pattern = part
                .get("pattern")
                .and_then(Value::as_str)
                .unwrap_or("");
            let line_opt = find_line(
                &pages,
                page,
                pattern,
                parse_window(part.get("lines_before")),
                parse_window(part.get("lines_after")),
            );
            let Some(line) = line_opt else {
                ok = false;
                break;
            };
            let nums = numbers_on_line(&line);
            let Some(val_map) = part.get("values").and_then(Value::as_object) else {
                ok = false;
                break;
            };
            for (name, idx_val) in val_map {
                let idx_opt = idx_val
                    .as_i64()
                    .and_then(|v| usize::try_from(v).ok());
                match idx_opt {
                    Some(idx) if idx < nums.len() => {
                        values.insert(name.clone(), nums[idx]);
                    }
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                break;
            }
            let mut extra = Map::new();
            extra.insert("printed_line".into(), Value::String(line));
            cites.push(Citation {
                source_url: (!source_url.is_empty()).then(|| source_url.clone()),
                source_sha256: (!sha.is_empty()).then(|| sha.clone()),
                page: u32::try_from(page).ok(),
                extra,
                ..Default::default()
            });
        }

        if !ok {
            unevaluable += 1;
            readings.push(json!({
                "key": key,
                "status": "unevaluable",
                "reason": "printed line not found as specified"
            }));
            continue;
        }

        if let Some(refs) = spec.get("references").and_then(Value::as_object) {
            for (name, ref_val) in refs {
                let Some(ref_obj) = ref_val.as_object() else {
                    continue;
                };
                let Some(fval) = ref_obj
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
                let ref_page = parse_page_val(ref_obj.get("page"))
                    .and_then(|p| u32::try_from(p).ok());
                let ref_sha = ref_obj
                    .get("sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let mut extra = Map::new();
                extra.insert(
                    "printed_line".into(),
                    Value::String(
                        ref_obj
                            .get("printed_line")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    ),
                );
                extra.insert(
                    "verification_basis".into(),
                    Value::String("static_context_reference".into()),
                );
                values.insert(name.clone(), fval);
                cites.push(Citation {
                    source_url: (!ref_url.is_empty()).then_some(ref_url),
                    source_sha256: (!ref_sha.is_empty()).then(|| ref_sha.to_string()),
                    page: ref_page,
                    role: Some(format!("reference:{name}")),
                    extra,
                    ..Default::default()
                });
            }
        }

        let max_v = values.values().copied().fold(0.0f64, f64::max);
        audited_inr = audited_inr.max(max_v * mult_val);
        readings.push(json!({
            "key": key,
            "status": "read",
            "values": values,
            "unit": unit,
        }));

        let locator = cites
            .iter()
            .filter_map(|c| c.page.filter(|&p| p > 0).map(|p| format!("p.{p}")))
            .collect::<Vec<_>>()
            .join(", ");

        for comp in &comparisons {
            let a_name = comp.get("a").and_then(Value::as_str).unwrap_or("");
            let b_name = comp.get("b").and_then(Value::as_str).unwrap_or("");
            let (Some(&a_val), Some(&b_val)) = (values.get(a_name), values.get(b_name)) else {
                continue;
            };
            if b_val <= 0.0 {
                unevaluable += 1;
                continue;
            }
            let pct = (a_val - b_val) / b_val * 100.0;
            let threshold = comp
                .get("threshold_pct")
                .and_then(|v| match v {
                    Value::Number(n) => n.as_f64(),
                    Value::String(s) => s.trim().parse::<f64>().ok(),
                    _ => None,
                })
                .filter(|v| v.is_finite() && *v >= 0.0)
                .unwrap_or(10.0);
            let kind = comp.get("kind").and_then(Value::as_str).unwrap_or("re_be");

            // Strict `>` threshold comparison: matches rule_triggered `>{threshold:.0}%`
            if pct.abs() <= threshold {
                cleared += 1;
                continue;
            }

            let default_comp_lbl = format!("{a_name} vs {b_name}");
            let comp_label = neutralize_text(
                comp.get("label")
                    .and_then(Value::as_str)
                    .unwrap_or(&default_comp_lbl),
            );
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
            let fy = if !a_year.is_empty() {
                a_year.to_string()
            } else if !b_year.is_empty() {
                b_year.to_string()
            } else {
                ctx.get("fiscal_year")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Unspecified")
                    .to_string()
            };
            let direction = if pct > 0.0 { "above" } else { "below" };

            let mut metrics = Map::new();
            metrics.insert("line_key".into(), Value::String(key.clone()));
            metrics.insert("compare".into(), Value::String(format!("{a_name}_vs_{b_name}")));
            metrics.insert(a_name.to_string(), json!(a_val));
            metrics.insert(b_name.to_string(), json!(b_val));
            metrics.insert("unit".into(), Value::String(unit.clone()));
            metrics.insert("pct_difference".into(), json!(round2(pct)));
            metrics.insert("threshold_pct".into(), json!(threshold));

            leads.push(AuditLead {
                title: format!(
                    "{entity}: {comp_label} is {:.1}% {direction} ({label})",
                    pct.abs()
                ),
                summary: format!(
                    "The official budget document prints {} for {} against {} for {} on {label}, a difference of {:+.1}% (threshold >{threshold:.0}%). This is a statistical divergence in published figures for public review, not a finding of wrongdoing.",
                    fmt_val(a_val, &unit),
                    figure_label(a_name, years),
                    fmt_val(b_val, &unit),
                    figure_label(b_name, years),
                    pct,
                ),
                methodology_code: "P1".into(),
                entity_name: entity.clone(),
                jurisdiction: jurisdiction.clone(),
                fiscal_year: fy,
                monetary_exposure_inr: (a_val - b_val).abs() * mult_val,
                severity: severity_for(pct),
                rule_triggered: format!(
                    "P1-{}-VS-{}>{threshold:.0}%",
                    a_name.to_uppercase(),
                    b_name.to_uppercase()
                ),
                anomaly_metrics: metrics,
                citations: cites.clone(),
                benign_explanations: benign_for(kind),
                suggested_authority: authority.clone(),
                source_url: (!source_url.is_empty()).then(|| source_url.clone()),
                artifact_sha256: (!sha.is_empty()).then(|| sha.clone()),
                source_locator: (!locator.is_empty()).then(|| locator.clone()),
                amount_type: Some("budget_and_treasury_expenditure".into()),
                ..Default::default()
            });
        }

        if flag_equal {
            if let (Some(&re_val), Some(&be_val)) = (values.get("re"), values.get("be")) {
                if be_val > 0.0 && (re_val - be_val).abs() == 0.0 {
                    let re_yr = years
                        .get("re")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    let re_years = if re_yr.is_empty() {
                        String::new()
                    } else {
                        format!(" for {re_yr}")
                    };
                    let fy = if !re_yr.is_empty() {
                        re_yr.to_string()
                    } else {
                        ctx.get("fiscal_year")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("Unspecified")
                            .to_string()
                    };
                    let mut metrics = Map::new();
                    metrics.insert("line_key".into(), Value::String(key.clone()));
                    metrics.insert("be".into(), json!(be_val));
                    metrics.insert("re".into(), json!(re_val));
                    metrics.insert("unit".into(), Value::String(unit.clone()));
                    leads.push(AuditLead {
                        title: format!(
                            "{entity}: revised estimate repeats the budget estimate exactly ({label})"
                        ),
                        summary: format!(
                            "The official budget document prints the same figure, {}, as both BE and RE{re_years} on {label}. Worth checking whether the head was actually reviewed mid-year. Statistical observation for public review.",
                            fmt_val(be_val, &unit)
                        ),
                        methodology_code: "P1".into(),
                        entity_name: entity,
                        jurisdiction: jurisdiction.clone(),
                        fiscal_year: fy,
                        monetary_exposure_inr: 0.0,
                        severity: Severity::Low,
                        rule_triggered: "P1-RE-EQUALS-BE".into(),
                        anomaly_metrics: metrics,
                        citations: cites,
                        benign_explanations: benign_for("re_equals_be"),
                        suggested_authority: authority.clone(),
                        source_url: (!source_url.is_empty()).then(|| source_url.clone()),
                        artifact_sha256: (!sha.is_empty()).then(|| sha.clone()),
                        source_locator: (!locator.is_empty()).then_some(locator),
                        amount_type: Some("budget_and_treasury_expenditure".into()),
                        ..Default::default()
                    });
                }
            }
        }
    }

    leads.sort_by(|a, b| {
        b.monetary_exposure_inr
            .total_cmp(&a.monetary_exposure_inr)
            .then_with(|| a.title.cmp(&b.title))
    });
    let total_detected = leads.len();
    let max_leads = ctx
        .get("max_leads")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    if max_leads > 0 && leads.len() > max_leads {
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
        summary.push_str(&format!(
            " The configured limit omitted {omitted} signals."
        ));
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
    fn parses_triple_dot_nil_token_crit06() {
        let nums = numbers_on_line("5. Delhi Police 100.00 ... 100.00 110.00 .. 110.00");
        assert_eq!(nums, vec![100.0, 0.0, 100.0, 110.0, 0.0, 110.0]);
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
            assert_eq!(out.unevaluable_count, 1, "unsafe regex must fail closed: {pat}");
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
            assert!(!is_unsafe_regex(safe_pat), "legitimate pattern rejected: {safe_pat}");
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
}
