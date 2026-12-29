//! P6 plain-language writer: assurances ministers gave in Parliament and what happened to them.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::plain::common::{char_len, clean_str, clean_val, fmt_date, fmt_days_f64, metrics, num};
use crate::safety::scan_forbidden_terms;

const HEADLINE_AIM: usize = 94;
const HEADLINE_LONG: usize = 104;
const BRIEF_AIM: usize = 235;

const SMALL_WORDS: &[&str] = &[
    "a", "an", "and", "as", "at", "by", "for", "from", "in", "into", "of", "on", "or", "the", "to",
    "under", "upon", "via", "vs", "with", "without",
];

const ACRONYMS: &[&str] = &[
    "AI", "AIIA", "AIIMS", "AMRUT", "ATM", "AYUSH", "BHEL", "BPCL", "BSNL", "CAG", "CBI", "CCI",
    "CGHS", "CNG", "COTPA", "CRRI", "CSR", "DAE", "DNT", "DPDP", "DRDO", "ED", "ELI", "EMRS",
    "EPF", "EPFO", "ESIC", "EV", "EWS", "FCI", "FDI", "G20", "GDP", "GST", "HAL", "HPCL", "IBC",
    "ICDS", "ICMR", "IES", "IIM", "IIT", "IOCL", "ISRO", "ITI", "IVF", "KYC", "LIC", "LPG",
    "MGNREGA", "MSME", "MSP", "NAVIC", "NCDC", "NCM", "NE", "NEP", "NER", "NFSA", "NGO", "NHAI",
    "NIA", "NIT", "NPS", "NRI", "NTA", "NTPC", "OBC", "ONGC", "ORIDL", "OTT", "PAC", "PACS", "PDS",
    "PLI", "PM", "PMAY", "PMFBY", "PMGSY", "PMIS", "PMKVY", "POCSO", "PPP", "PSU", "QR", "RBI",
    "SAI", "SAIL", "SC", "SCL", "SCM", "SEBI", "SEZ", "SHG", "SPRM", "ST", "TDB", "TLP", "TRP",
    "UDAN", "UGC", "UPI", "USA", "VB",
];

fn special_case(upper: &str) -> Option<&'static str> {
    match upper {
        "INDIAAI" => Some("IndiaAI"),
        "G-RAM" => Some("G-RAM"),
        "NAVIC" => Some("NavIC"),
        "MSMES" => Some("MSMEs"),
        "PSUS" => Some("PSUs"),
        _ => None,
    }
}

fn roman_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A(II|III|IV|VI|VII|VIII|IX)\z").expect("valid roman_re"))
}

fn ordinal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A\d+(ST|ND|RD|TH)\z").expect("valid ordinal_re"))
}

fn supplementary_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\Asupplementary\s+by\s+[^:]{0,80}:\s*").expect("valid supplementary_re")
    })
}

fn quotes_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new("[\"\u{201c}\u{201d}\u{2018}\u{2019}`]").expect("valid quotes_re"))
}

fn dash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s*[–—]\s*").expect("valid dash_re"))
}

fn title_word(word: &str, first: bool) -> String {
    let bare = word.trim_matches(['(', ')', '.', ',', ':', ';', '\'']);
    if bare.is_empty() {
        return word.to_string();
    }
    let upper = bare.to_uppercase();
    if let Some(sc) = special_case(&upper) {
        return word.to_uppercase().replace(&upper, sc);
    }
    if ordinal_re().is_match(&upper) {
        return word.to_lowercase();
    }
    if ACRONYMS.contains(&upper.as_str())
        || roman_re().is_match(&upper)
        || bare.chars().any(|c| c.is_ascii_digit())
    {
        return word.to_uppercase();
    }
    if let Some(stem) = upper.strip_suffix('S') {
        if ACRONYMS.contains(&stem) {
            let wu = word.to_uppercase();
            if let Some(prefix) = wu.strip_suffix('S') {
                return format!("{prefix}s");
            }
            return wu;
        }
    }
    if bare.contains('-') {
        return word
            .split('-')
            .enumerate()
            .map(|(i, part)| title_word(part, first && i == 0))
            .collect::<Vec<_>>()
            .join("-");
    }
    let lower = word.to_lowercase();
    if !first && SMALL_WORDS.contains(&bare.to_lowercase().as_str()) {
        return lower;
    }
    let mut out = String::with_capacity(lower.len());
    let mut cap_done = false;
    for ch in lower.chars() {
        if !cap_done && ch.is_alphabetic() {
            out.push_str(&ch.to_uppercase().to_string());
            cap_done = true;
        } else {
            out.push(ch);
        }
    }
    out
}

fn subject(m: &Map<String, Value>) -> String {
    let raw = m.get("subject").and_then(Value::as_str).unwrap_or("");
    let mut text = clean_str(raw);
    text = supplementary_re().replace(&text, "").into_owned();
    text = quotes_re().replace_all(&text, "").into_owned();
    text = dash_re().replace_all(&text, ", ").replace(';', ",");
    text = clean_str(&text)
        .trim_end_matches(['.', '!', '?'])
        .trim()
        .to_string();
    let letters: Vec<char> = text.chars().filter(|c| c.is_alphabetic()).collect();
    if !letters.is_empty() {
        let upper_cnt = letters.iter().filter(|c| c.is_uppercase()).count();
        if (upper_cnt as f64) / (letters.len() as f64) > 0.8 {
            text = text
                .split(' ')
                .enumerate()
                .map(|(i, w)| title_word(w, i == 0))
                .collect::<Vec<_>>()
                .join(" ");
        }
    }
    text
}

fn house(m: &Map<String, Value>) -> &'static str {
    let h = clean_str(m.get("house").and_then(Value::as_str).unwrap_or(""));
    if h == "Lok Sabha" {
        return "Lok Sabha";
    }
    if h == "Rajya Sabha" {
        return "Rajya Sabha";
    }
    match clean_str(m.get("house_code").and_then(Value::as_str).unwrap_or(""))
        .to_ascii_uppercase()
        .as_str()
    {
        "LS" => "Lok Sabha",
        "RS" => "Rajya Sabha",
        _ => "",
    }
}

fn ministry(finding: &Value, m: &Map<String, Value>) -> String {
    let mut name = finding
        .get("entity_name")
        .and_then(Value::as_str)
        .map(clean_str)
        .unwrap_or_default();
    if name.is_empty() {
        let short = clean_str(m.get("ministry").and_then(Value::as_str).unwrap_or(""));
        if !short.is_empty() {
            name = format!("Ministry of {short}");
        }
    }
    if name.is_empty() {
        return "The ministry".to_string();
    }
    let low = name.to_ascii_lowercase();
    if low.starts_with("ministry") || low.starts_with("department") {
        format!("The {name}")
    } else {
        name
    }
}

fn count_opt(value: Option<&Value>) -> Option<u64> {
    let n = num(value)?;
    if (1.0..=1_000_000.0).contains(&n) && n.fract() == 0.0 {
        Some(n as u64)
    } else {
        None
    }
}

fn pos_days(value: Option<&Value>) -> String {
    let Some(n) = num(value) else {
        return String::new();
    };
    if n.fract() != 0.0 || n <= 0.0 {
        return String::new();
    }
    fmt_days_f64(n)
}

fn times(n: u64) -> String {
    match n {
        1 => "once".to_string(),
        2 => "twice".to_string(),
        k => format!("{k} times"),
    }
}

fn lead(house_s: &str, subj: &str, tails: &[String], min_s: &str) -> String {
    let owner = min_s.strip_prefix("The ").unwrap_or(min_s);
    let mut options: Vec<String> = Vec::new();
    if !subj.is_empty() {
        if !house_s.is_empty() {
            if let Some(t0) = tails.first() {
                options.push(format!("{house_s} promise on {subj} {t0}"));
            }
        }
        for t in tails {
            options.push(format!("Promise on {subj} {t}"));
        }
    }
    if !house_s.is_empty() {
        for t in tails {
            options.push(format!("{owner} promise to {house_s} {t}"));
        }
    }
    for t in tails {
        options.push(format!("{owner} promise in Parliament {t}"));
    }
    for opt in &options {
        if char_len(opt) <= HEADLINE_AIM {
            return opt.clone();
        }
    }
    for opt in &options {
        if char_len(opt) <= HEADLINE_LONG {
            let lowered = format!(" {}", opt.to_lowercase());
            if lowered.contains(" promise on ") {
                return opt.clone();
            }
        }
    }
    options
        .into_iter()
        .min_by_key(|o| char_len(o))
        .unwrap_or_default()
}

fn join_brief(sentences: Vec<String>) -> String {
    let mut kept: Vec<String> = sentences.into_iter().filter(|s| !s.is_empty()).collect();
    while kept.len() > 2 && char_len(&kept.join(" ")) > BRIEF_AIM {
        kept.pop();
    }
    kept.join(" ")
}

fn opening(min_s: &str, house_s: &str, subj: &str, promise_date: &str, headline: &str) -> String {
    let where_s = if house_s.is_empty() {
        " in Parliament".to_string()
    } else {
        format!(" in the {house_s}")
    };
    let when_s = if promise_date.is_empty() {
        String::new()
    } else {
        format!(" on {promise_date}")
    };
    if !subj.is_empty() && !headline.contains(subj) {
        let said = if !house_s.is_empty() && headline.contains(house_s) {
            ""
        } else {
            &where_s
        };
        return format!("The assurance was given{said}{when_s}. It was on {subj}.");
    }
    format!("{min_s} gave this assurance{where_s}{when_s}.")
}

/// Resolve the canonical P6 assurance status from `recorded_status` (never letting legacy
/// rule/category fallbacks override an explicit register label).
pub(crate) fn resolved_status(finding: &Value, raw_m: &Map<String, Value>) -> &'static str {
    let rule = clean_val(finding.get("rule_triggered")).to_ascii_uppercase();
    let category = raw_m
        .get("signal_category")
        .filter(|v| matches!(v, Value::String(_) | Value::Number(_)))
        .map(|v| clean_val(Some(v)).to_ascii_lowercase())
        .unwrap_or_default();
    let recorded = raw_m
        .get("recorded_status")
        .filter(|v| matches!(v, Value::String(_) | Value::Number(_)))
        .map(|v| clean_val(Some(v)))
        .unwrap_or_default();
    if recorded.is_empty() {
        match (rule.as_str(), category.as_str()) {
            ("P6-OVERDUE-PENDING", _) | (_, "overdue_pending_assurance") => "pending",
            ("P6-DROPPED-ASSURANCE", _) | (_, "dropped_without_fulfillment") => "dropped",
            ("P6-PARTLY-IMPLEMENTED", _) | (_, "partly_implemented_assurance") => {
                "partly_implemented"
            }
            ("P6-FOLLOWUP-GAP", _) | (_, "delayed_or_unreadable_followup") => "fully_implemented",
            _ => "unknown",
        }
    } else {
        crate::parliament::canonical_recorded_status(&recorded)
    }
}

fn render_inner(finding: &Value) -> (String, String) {
    let Some(raw_m) = metrics(finding) else {
        return (String::new(), String::new());
    };
    let mut m = Map::new();
    for (k, v) in raw_m {
        if matches!(v, Value::String(_) | Value::Number(_)) {
            m.insert(k.clone(), v.clone());
        }
    }
    for k in ["subject", "house", "house_code", "ministry"] {
        if !m.get(k).is_some_and(Value::is_string) {
            m.insert(k.to_string(), Value::String(String::new()));
        }
    }

    let status = resolved_status(finding, &m);
    let text_status = clean_val(m.get("followup_text_status")).to_ascii_lowercase();

    let subj = subject(&m);
    let house_s = house(&m);
    let min_s = ministry(finding, &m);
    if subj.is_empty() && min_s == "The ministry" && house_s.is_empty() {
        return (String::new(), String::new());
    }

    let promise_date = fmt_date(m.get("promise_date"));
    let as_of = fmt_date(m.get("as_of_date"));
    let followup_date = fmt_date(m.get("followup_date"));
    let elapsed = pos_days(m.get("days_elapsed"));
    let took = pos_days(m.get("fulfillment_days"));
    let interval = if num(m.get("fulfillment_days")) == Some(0.0) {
        " on the same day".to_string()
    } else if !took.is_empty() {
        format!(" after {took}")
    } else {
        String::new()
    };
    let norm = count_opt(m.get("norm_days"));
    let norm_note = norm
        .map(|n| format!("The norm is {n} days."))
        .unwrap_or_default();
    let extensions = count_opt(m.get("extensions_count"));
    let extended_to = fmt_date(m.get("extension_upto"));

    let named = |hl: &str| !subj.is_empty() && hl.contains(&subj);
    let open = |hl: &str| opening(&min_s, house_s, &subj, &promise_date, hl);

    if status == "pending" {
        let tails = if !elapsed.is_empty() {
            vec![
                format!("still pending after {elapsed}"),
                format!("pending {elapsed}"),
            ]
        } else {
            vec!["still pending".to_string()]
        };
        let headline = lead(house_s, &subj, &tails, &min_s);
        let by = if as_of.is_empty() {
            String::new()
        } else {
            format!(" as of {as_of}")
        };
        let second = format!("The register lists it as pending{by}.");
        let third = if let Some(ext) = extensions {
            let latest = if extended_to.is_empty() {
                String::new()
            } else {
                format!(", the latest to {extended_to}")
            };
            format!("The deadline was extended {}{latest}.", times(ext))
        } else if !extended_to.is_empty() {
            format!("The deadline was extended to {extended_to}.")
        } else {
            norm_note
        };
        return (
            headline.clone(),
            join_brief(vec![open(&headline), second, third]),
        );
    }

    if status == "dropped" || status == "partly_implemented" {
        let decision = if status == "dropped" {
            "dropped"
        } else {
            "partly implemented"
        };
        let tails = vec![format!("{decision}{interval}")];
        let headline = lead(house_s, &subj, &tails, &min_s);
        let when = if followup_date.is_empty() {
            String::new()
        } else {
            format!(" on {followup_date}")
        };
        let second = format!("The register records the assurance as {decision}{when}.");
        return (headline.clone(), join_brief(vec![open(&headline), second]));
    }

    if status != "fully_implemented" {
        return (String::new(), String::new());
    }

    if text_status == "scanned_ir_pdf_no_text_layer" {
        let tails = vec![
            "marked done, but the report is an unreadable scan".to_string(),
            "marked done, report unreadable".to_string(),
        ];
        let headline = lead(house_s, &subj, &tails, &min_s);
        let report = match count_opt(m.get("secondary_pdf_pages")) {
            Some(pages) => format!("{pages}-page report"),
            None => "report".to_string(),
        };
        let tail = if named(&headline) {
            "a scanned image with no readable text."
        } else {
            "an unreadable scan."
        };
        let second =
            format!("Records mark it fully implemented, but the linked {report} is {tail}");
        return (headline.clone(), join_brief(vec![open(&headline), second]));
    }

    let missing = text_status == "missing_followup_reference";
    let tails = if missing {
        vec!["marked fulfilled, follow-up reference missing".to_string()]
    } else {
        vec![
            format!("marked fulfilled{interval}"),
            format!("fulfilled{interval}"),
        ]
    };
    let headline = lead(house_s, &subj, &tails, &min_s);
    let when = if followup_date.is_empty() {
        String::new()
    } else {
        format!(" on {followup_date}")
    };
    let qualifier = match text_status.as_str() {
        "missing_followup_reference" => " The entry has no linked follow-up reference.",
        "statement_ref_only" => " The entry cites the statement without its text.",
        "ir_url_unloaded" => " The linked report was unavailable for this check.",
        _ => "",
    };
    let timing = if missing { interval.as_str() } else { "" };
    let second = format!("Records mark it fully implemented{timing}{when}.{qualifier}");
    (
        headline.clone(),
        join_brief(vec![open(&headline), second, norm_note]),
    )
}

/// Render `(headline, brief)` for one P6 finding.
pub fn render(finding: &Value) -> (String, String) {
    let (headline, brief) = render_inner(finding);
    if !headline.is_empty() && !scan_forbidden_terms(&format!("{headline} {brief}")).is_empty() {
        return (String::new(), String::new());
    }
    (headline, brief)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn briefing(status: &str, text: &str, after: Value) -> String {
        let (headline, brief) = render(&json!({
            "anomaly_metrics": {"house": "Lok Sabha", "subject":"RAIL ROUTES",
                "recorded_status": status, "days_elapsed": 997, "fulfillment_days": after,
                "followup_text_status": text},
        }));
        format!("{headline} {brief}")
    }

    #[test]
    fn missing_duration_does_not_mean_missing_document() {
        let same = briefing("FIMP", "readable_ir_pdf", json!(0));
        assert!(same.contains("same day"), "{same}");
        for value in [json!(-1), json!(5.7), json!(null)] {
            let report = briefing("fully_implemented", "readable_ir_pdf", value);
            assert!(report.contains("fully implemented"), "{report}");
            assert!(
                !report.contains("missing")
                    && !report.contains("no follow-up")
                    && !report.contains("days"),
                "{report}"
            );
        }
        let gap = briefing("fully_implemented", "missing_followup_reference", json!(6));
        assert!(gap.contains("reference"), "{gap}");
    }

    #[test]
    fn only_recorded_actions_support_a_completion_interval() {
        let partial = briefing("PIMP", "statement_ref_only", json!(11));
        assert!(
            partial.contains("11 days") && !partial.contains("997"),
            "{partial}"
        );
        let drop = briefing("dropped", "dropped_by_committee", json!(12));
        assert!(
            drop.contains("12 days") && !drop.contains("no implementation statement"),
            "{drop}"
        );
        let pending = briefing("pending", "no_implementation_statement", json!(5));
        assert!(
            pending.contains("997 days") && !pending.contains("No implementation"),
            "{pending}"
        );
        assert_eq!(briefing("unknown", "readable_ir_pdf", json!(20)).trim(), "");
    }

    #[test]
    fn legacy_recorded_status_aliases_render_plain_briefs_instead_of_blank() {
        for (legacy_status, expected_phrase) in [
            ("implemented", "fully implemented"),
            ("fulfilled", "fully implemented"),
            ("partly_fulfilled", "partly implemented"),
            ("partially fulfilled", "partly implemented"),
            ("partially implemented", "partly implemented"),
            ("in progress", "pending"),
            ("under consideration", "pending"),
            ("not fulfilled", "pending"),
            ("not_fulfilled", "pending"),
            ("pending", "pending"),
            ("dropped", "dropped"),
            ("withdrawn", "dropped"),
            ("lapsed", "dropped"),
        ] {
            let rendered = briefing(legacy_status, "readable_ir_pdf", json!(14));
            assert!(
                !rendered.trim().is_empty() && rendered.contains(expected_phrase),
                "legacy status {legacy_status:?} rendered {rendered:?}"
            );
        }
        assert_eq!(
            briefing("NOT PENDING", "readable_ir_pdf", json!(14)).trim(),
            ""
        );
    }
}
