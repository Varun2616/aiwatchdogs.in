//! OR1 plain-language writer: CAG audit report passages that use duplicate-billing
//! or agency-overlap wording. Always reports wording matches rather than claiming a
//! confirmed duplicate payment, and always preserves the caveat.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::plain::common::{
    cap_first, char_len, clean_str, fmt_inr_f64, fmt_num_f64, metrics, num, round_to,
    title_case_words,
};
use crate::safety::scan_forbidden_terms;

const HEADLINE_TARGET: usize = 95;
const BODY_MAX: usize = 44;
const SECTOR_MAX: usize = 60;
const SECTION_MAX: usize = 80;
const BRIEF_ROOM: usize = 240;
const AMOUNT_MAX: f64 = 1e14;
const CAVEAT: &str = "This is a match on wording, not a finding about any one payment.";
const CAVEAT_OVERLAP: &str =
    "This is a match on wording, not a finding about any one project or payment.";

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
const GENERIC_SECTIONS: &[&str] = &[
    "summing up",
    "conclusion",
    "conclusions",
    "introduction",
    "recommendation",
    "recommendations",
];

fn report_no_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)Report\s+No\.?\s*(\d{1,3})\s+of\s+((?:19|20)\d{2})\b")
            .expect("valid report_no_re")
    })
}

fn section_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"under section '(.+?)'\) records ").expect("valid section_re"))
}

fn sector_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\AUnion Government \(([^()]+)\)").expect("valid sector_re"))
}

fn leading_number_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\A(?:Chapter\s+[IVXLC\d]+|[\d.]+)\s*[:.-]?\s+")
            .expect("valid leading_number_re")
    })
}

fn para_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A\d{1,3}(?:\.\d{1,3}){1,4}\z").expect("valid para_re"))
}

fn year_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A(?:19|20)\d{2}\z").expect("valid year_re"))
}

fn quotable_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[a-z]+(?:[ -][a-z]+){0,3}\z").expect("valid quotable_re"))
}

fn body_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[A-Za-z][A-Za-z&' -]+\z").expect("valid body_re"))
}

fn sector_ok_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[A-Za-z][A-Za-z&, -]+\z").expect("valid sector_ok_re"))
}

fn trailing_joiner_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\s+(?:and|of|for|the)\z").expect("valid trailing_joiner_re"))
}

fn comma_ws_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s*,\s*").expect("valid comma_ws_re"))
}

fn split_the_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+The\s+").expect("valid split_the_re"))
}

fn three_alpha_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z]{3}").expect("valid three_alpha_re"))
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

fn strings(value: Option<&Value>) -> Vec<String> {
    let Some(arr) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let t = text_val(Some(item));
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

fn phrases(m: &Map<String, Value>) -> Vec<String> {
    strings(m.get("matched_signals"))
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .filter(|p| {
            let first_word_already = p == "already" || p.starts_with("already ");
            !first_word_already && quotable_re().is_match(p)
        })
        .collect()
}

fn bodies(m: &Map<String, Value>) -> Vec<String> {
    let mut out = Vec::new();
    for raw in strings(m.get("agencies_mentioned")) {
        let first_part = split_the_re().split(&raw).next().unwrap_or(&raw);
        let mut name = clean_str(first_part);
        name = clean_str(&trailing_joiner_re().replace(&name, ""));
        if !name.is_empty()
            && name.chars().any(char::is_alphabetic)
            && name
                .chars()
                .filter(|c| c.is_alphabetic())
                .all(char::is_uppercase)
            && char_len(&name) > 8
        {
            name = title_case_words(&name)
                .replace(" Of ", " of ")
                .replace(" And ", " and ");
        }
        if !name.is_empty()
            && char_len(&name) <= BODY_MAX
            && body_re().is_match(&name)
            && !out.contains(&name)
        {
            out.push(name);
        }
    }
    out
}

fn report(m: &Map<String, Value>) -> String {
    let rno = text_val(m.get("report_no"));
    if let Some(caps) = report_no_re().captures(&rno) {
        if let (Some(n_str), Some(yr)) = (caps.get(1), caps.get(2)) {
            if let Ok(n) = n_str.as_str().parse::<u32>() {
                return format!("CAG Report No. {n} of {}", yr.as_str());
            }
        }
    }
    let year = match m.get("report_year") {
        Some(Value::String(s)) => clean_str(s),
        Some(Value::Number(n)) => clean_str(&n.to_string()),
        _ => String::new(),
    };
    if year_re().is_match(&year) {
        format!("a {year} CAG audit report")
    } else {
        "a CAG audit report".to_string()
    }
}

fn sector(finding: &Value) -> String {
    let entity = text_val(finding.get("entity_name"));
    let Some(caps) = sector_re().captures(&entity) else {
        return String::new();
    };
    let raw = clean_str(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
    let text = comma_ws_re().replace_all(&raw, ", ").into_owned();
    if char_len(&text) > SECTOR_MAX || !sector_ok_re().is_match(&text) {
        return String::new();
    }
    let all_upper = text.chars().any(char::is_alphabetic)
        && text
            .chars()
            .filter(|c| c.is_alphabetic())
            .all(char::is_uppercase);
    if all_upper {
        return text.to_lowercase();
    }
    text.split_whitespace()
        .map(|w| {
            let w_upper = w.chars().any(char::is_alphabetic)
                && w.chars()
                    .filter(|c| c.is_alphabetic())
                    .all(char::is_uppercase);
            if w_upper && char_len(w) > 1 {
                w.to_string()
            } else {
                w.to_lowercase()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn section(finding: &Value) -> String {
    let summary = text_val(finding.get("summary"));
    let Some(caps) = section_re().captures(&summary) else {
        return String::new();
    };
    let inner = clean_str(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
    let mut text = clean_str(&leading_number_re().replace(&inner, ""));
    let all_upper = text.chars().any(char::is_alphabetic)
        && text
            .chars()
            .filter(|c| c.is_alphabetic())
            .all(char::is_uppercase);
    if all_upper {
        text = cap_first(&text.to_lowercase());
    }
    if char_len(&text) < 4
        || char_len(&text) > SECTION_MAX
        || text.contains('"')
        || !three_alpha_re().is_match(&text)
    {
        return String::new();
    }
    if GENERIC_SECTIONS.contains(&text.to_ascii_lowercase().as_str()) {
        String::new()
    } else {
        text
    }
}

fn page(m: &Map<String, Value>) -> u32 {
    let Some(n) = num(m.get("page")) else {
        return 0;
    };
    if n.fract() == 0.0 && n > 0.0 && n <= 20000.0 {
        n as u32
    } else {
        0
    }
}

fn amount(finding: &Value, m: &Map<String, Value>) -> String {
    if m.get("amount_disclosed").and_then(Value::as_bool) == Some(false) {
        return String::new();
    }
    let mut n = num(m.get("amount_inr")).filter(|&v| v > 0.0);
    if n.is_none() {
        n = num(finding.get("monetary_exposure_inr")).filter(|&v| v > 0.0);
    }
    let Some(val) = n.filter(|&v| v <= AMOUNT_MAX) else {
        return String::new();
    };
    if (1e5..1e7).contains(&val) {
        if round_to(val / 1e5, 2) >= 100.0 {
            return "₹1 crore".to_string();
        }
        return format!("₹{} lakh", fmt_num_f64(val / 1e5, 2));
    }
    fmt_inr_f64(val)
}

fn in_sentence(body: &str) -> String {
    if body.starts_with("Ministry of ") || body.starts_with("Department of ") {
        format!("the {body}")
    } else {
        body.to_string()
    }
}

fn list_names(names: &[String]) -> String {
    match names.len() {
        0 => String::new(),
        1 => names[0].clone(),
        n => format!("{} and {}", names[..n - 1].join(", "), names[n - 1]),
    }
}

/// Render `(headline, brief)` for one OR1 finding.
pub fn render(finding: &Value) -> (String, String) {
    let Some(m) = metrics(finding) else {
        return (String::new(), String::new());
    };
    let category = text_val(m.get("signal_category")).to_ascii_lowercase();
    let rule = text_val(finding.get("rule_triggered")).to_ascii_uppercase();
    let matched_phrases = phrases(m);
    if matched_phrases.is_empty() && category.is_empty() && !rule.starts_with("OR1") {
        return (String::new(), String::new());
    }
    let overlap = category == "dual_agency_or_scheme_overlap" || rule == "OR1-DUAL-AGENCY-OVERLAP";

    let said = if let Some(first) = matched_phrases.first() {
        format!("refers to \"{first}\"")
    } else if overlap {
        "has wording on overlapping work or funding".to_string()
    } else {
        "has wording on duplicate billing or payment".to_string()
    };

    let rep = report(m);
    let sec = sector(finding);
    let pg = page(m);
    let amt = amount(finding, m);

    let tail = if pg > 0 {
        if !amt.is_empty() {
            format!(" on page {pg}, cites {amt}")
        } else {
            format!(" on page {pg}")
        }
    } else if !amt.is_empty() {
        format!(" and cites {amt}")
    } else {
        String::new()
    };

    let by_report = format!("{} {said}{tail}", cap_first(&rep));
    let by_sector = if !sec.is_empty() {
        format!("CAG report on {sec} {said}{tail}")
    } else {
        String::new()
    };
    let headline = if !by_sector.is_empty() && char_len(&by_sector) <= HEADLINE_TARGET {
        by_sector
    } else {
        by_report
    };

    let mut where_str = if pg > 0 {
        format!("on page {pg} of {rep}")
    } else {
        format!("in {rep}")
    };
    let para = text_val(m.get("para_number"));
    if para_re().is_match(&para) {
        where_str.push_str(&format!(", in paragraph {para}"));
    }
    let sect = section(finding);
    let body_list: Vec<String> = bodies(m).into_iter().take(2).collect();
    let extra = matched_phrases.get(1).cloned().unwrap_or_default();

    let caveat = if overlap { CAVEAT_OVERLAP } else { CAVEAT };
    let options = [
        (true, true, true),
        (false, true, true),
        (false, false, true),
        (false, true, false),
        (false, false, false),
    ];
    let mut brief = String::new();
    for (use_extra, use_bodies, use_section) in options {
        let mut notes = Vec::new();
        if use_bodies && !body_list.is_empty() {
            let formatted: Vec<String> = body_list.iter().map(|b| in_sentence(b)).collect();
            notes.push(format!("mentions {}", list_names(&formatted)));
        }
        if use_extra && !extra.is_empty() {
            notes.push(format!("also uses \"{extra}\""));
        }
        if !amt.is_empty() {
            notes.push(format!("cites {amt}"));
        }
        let clause = if notes.is_empty() {
            String::new()
        } else {
            format!(", which {},", list_names(&notes))
        };
        let place_str = if use_section && !sect.is_empty() {
            format!("{where_str} under the heading \"{sect}\"")
        } else {
            where_str.clone()
        };
        brief = format!("The passage{clause} is {place_str}. {caveat}");
        if char_len(&brief) <= BRIEF_ROOM {
            break;
        }
    }

    if !scan_forbidden_terms(&format!("{headline} {brief}")).is_empty() {
        return (String::new(), String::new());
    }
    (headline, brief)
}
