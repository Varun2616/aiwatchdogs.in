//! P7 plain-language writer: public tenders with one bid, a repeated winner name,
//! or a thin bid record. Guards against unbounded percentage shares (`> 100%`) and
//! masks individuals / OPC (One Person Company) names.

use std::collections::HashSet;
use std::sync::OnceLock;

use chrono::Datelike;
use regex::Regex;
use serde_json::{Map, Value};

use crate::plain::common::{
    capitalize_word, char_len, clean_str, fmt_inr_f64 as common_fmt_inr_f64, fmt_naive_date,
    fmt_num_f64, fmt_pct_f64, metrics, num, parse_date, place, round_to, title_case_words,
};
use crate::safety::scan_forbidden_terms;

const HEADLINE_FIT: usize = 95;
const BRIEF_FIT: usize = 240;
const SHORT_WINDOW_DAYS: i64 = 14;
const SHARE_WORTH_SAYING_PCT: f64 = 10.0;
const MIN_PLAUSIBLE_INR: f64 = 1_000.0;
const MAX_PLAUSIBLE_INR: f64 = 1e13;
const MAX_PLAUSIBLE_COUNT: f64 = 1_000_000.0;
const NAME_MAX: usize = 80;
const TITLE_MIN_WORDS: usize = 4;
const TITLE_MAX: usize = 80;

const NULL_NAMES: &[&str] = &[
    "nan",
    "none",
    "null",
    "na",
    "n/a",
    "unknown",
    "unspecified",
    "true",
    "false",
    "inf",
];
const UMBRELLA_SEGMENTS: &[&str] = &["municipal bodies"];
const CODE_LEADS: &[&str] = &["home b"];
const LOWER_WORDS: &[&str] = &[
    "and", "of", "the", "for", "in", "at", "to", "on", "under", "by", "with", "cum",
];
const SHORT_PLAIN_WORDS: &[&str] = &[
    "NEW", "OLD", "OIL", "GAS", "TAX", "LAW", "DAM", "BUS", "AIR", "SEA", "ART", "TEA", "ALL",
];
const TITLE_STARTS: &[&str] = &[
    "construction",
    "improvement",
    "supply",
    "repair",
    "restoration",
    "procurement",
    "implementation",
    "establishment",
    "upgradation",
    "maintenance",
    "renovation",
    "installation",
    "development",
    "strengthening",
    "widening",
    "execution",
    "providing",
    "protection",
    "extension",
    "replacement",
];
const BODY_NOUNS: &[(&str, &str)] = &[
    ("municip", "civic body"),
    (" nac", "civic body"),
    ("department", "department"),
    ("pwd", "department"),
    ("council", "council"),
    ("corporation", "corporation"),
    ("company", "company"),
    ("ltd", "company"),
    ("authority", "authority"),
    ("agency", "agency"),
    ("society", "society"),
    ("mission", "mission"),
    ("university", "university"),
    ("board", "board"),
    ("directorate", "directorate"),
    ("circle", "circle"),
    ("division", "division"),
    ("jail", "jail"),
];

fn state_abbreviation(low: &str) -> Option<&'static str> {
    match low {
        "himachal pradesh" => Some("HP"),
        "madhya pradesh" => Some("MP"),
        "andhra pradesh" => Some("AP"),
        "uttar pradesh" => Some("UP"),
        _ => None,
    }
}

fn old_state_name(low: &str) -> Option<&'static str> {
    match low {
        "odisha" => Some("Orissa"),
        _ => None,
    }
}

fn authority_alias(low: &str) -> Option<&'static str> {
    match low {
        "ce rw i" => Some("Rural Works chief engineer's office"),
        "home b" => Some("Home B Department"),
        "pr. chief conservator of forest and head of forest force" => {
            Some("Principal Chief Conservator of Forest office")
        }
        "welfare of plain tribes and backward classes" => {
            Some("Welfare of Plain Tribes and Backward Classes Department")
        }
        _ => None,
    }
}

fn method_note_text(key: &str) -> &'static str {
    match key {
        "documented_pac_oem" => {
            "The record cites a single-source or proprietary-item basis for the purchase."
        }
        "documented_emergency_or_direct" => {
            "The record gives a stated reason for a direct or emergency purchase."
        }
        "direct" => "The record lists the purchase method as direct.",
        "limited" => "The record lists it as a limited tender.",
        _ => "",
    }
}

fn place_ok_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[A-Za-z][A-Za-z .&'-]{1,59}\z").expect("valid place_ok_re"))
}

fn cryptic_lead_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\A(CE|SE|EE)\b").expect("valid cryptic_lead_re"))
}

fn officer_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\A(?:S\.?E\.?|E\.?E\.?|C\.?E\.?|Director)\s*[-.]?\s+")
            .expect("valid officer_prefix_re")
    })
}

fn officer_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\A(?:chief|director\b|dy\b|deputy|superintending|executive|commissioner|[SEC]\.?E\b|DM\b)",
        )
        .expect("valid officer_start_re")
    })
}

fn institution_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(Corporation|Company|Mission|Society|Agency|Authority|Board|University|Municipality|Municipal|Council|Nigam|Trust|Ltd|Limited|NAC)\b",
        )
        .expect("valid institution_re")
    })
}

fn unit_tail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(Unit|Cell|Wing|Office|Project)\b").expect("valid unit_tail_re")
    })
}

fn place_last_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\A([^,]+ (?:Circle|Division|Zone|Range)), ([A-Z][A-Za-z]+)\z")
            .expect("valid place_last_re")
    })
}

fn local_body_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(Municipal|Municipality|NAC|Metropolitan|Smart City|Council|Circle|Division|District|Jail)\b",
        )
        .expect("valid local_body_re")
    })
}

fn company_end_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:ltd|limited|llp|inc)\.?\z").expect("valid company_end_re")
    })
}

fn person_mark_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:prop|proprietor|sole\s+proprietor(?:ship)?|opc|one\s+person\s+company|jv|shri|sri|smt|kumari|mr|mrs|ms|md|late|s/o|w/o|d/o|c/o)\b|[,/()\[\]]",
        )
        .expect("valid person_mark_re")
    })
}

fn work_kinds() -> &'static [(Regex, &'static str)] {
    static LIST: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    LIST.get_or_init(|| {
        [
            (r"\blift irrigation\b", "lift irrigation works"),
            (r"\broads?\b", "road works"),
            (r"\bbridges?\b", "bridge works"),
            (r"\bbuildings?\b", "building works"),
            (r"\bwater (?:works|supply)\b", "water works"),
            (r"\bcanals?\b", "canal works"),
            (r"\belectrical\b", "electrical works"),
            (r"\btoll\b", "toll gate works"),
            (r"\bsports goods\b", "sports goods"),
            (r"\boil\s*(?:/|&|and)\s*gas\b", "oil and gas"),
            (r"\bmaterials?\b", "goods supply"),
            (r"\bgoods\b", "goods supply"),
            (r"\bservices?\b", "services"),
            (r"\bconstruction\b", "construction works"),
            (r"\bcivil\b", "civil works"),
            (r"\bworks?\b", "works"),
        ]
        .into_iter()
        .map(|(p, label)| (Regex::new(p).expect("valid work_kind regex"), label))
        .collect()
    })
}

fn title_unsafe_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(house|residence|ghar|shop|land of|plot of|from|near|sri|shri|smt|md|late|s/o|w/o|prop|no|br|rd|ch|km|pkg)\b|[/_|#@\[\]]|\d[a-z]|[a-z]\d|compliance-review|redacted",
        )
        .expect("valid title_unsafe_re")
    })
}

fn award_total_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"of ([\d,]+) authority awards").expect("valid award_total_re"))
}

fn direct_method_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)direct|nomination|single[\s_-]*(?:source|tender)")
            .expect("valid direct_method_re")
    })
}

fn two_alpha_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z]{2}").expect("valid two_alpha_re"))
}

fn fy_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A20\d{2}-\d{2}\z").expect("valid fy_re"))
}

fn ms_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\AM\s*/\s*S\b\.?\s*").expect("valid ms_prefix_re"))
}

fn corp_dot_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(Pvt|Ltd|Co|Inc)\.").expect("valid corp_dot_re"))
}

fn rw_unit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\ARW(CIRCLE|DIVISION)\s*-\s*(.+)\z").expect("valid rw_unit_re")
    })
}

fn divn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bDivn\b\.?").expect("valid divn_re"))
}

fn irr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bIrr\b\.?").expect("valid irr_re"))
}

fn for_sc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bfor SC\z").expect("valid for_sc_re"))
}

fn dept_of_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\ADepartment of ([^,]+)\z").expect("valid dept_of_re"))
}

fn dash_ws_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s*-\s*").expect("valid dash_ws_re"))
}

struct Body {
    name: String,
    scoped: bool,
}

struct Slot {
    rank: usize,
    variants: Vec<String>,
}

fn slot(rank: usize, variants: &[String]) -> Slot {
    let mut uniq = Vec::new();
    for v in variants {
        if !v.is_empty() && !uniq.contains(v) {
            uniq.push(v.clone());
        }
    }
    Slot {
        rank,
        variants: uniq,
    }
}

fn compose(slots: &[Slot]) -> String {
    let mut picked: Vec<String> = slots
        .iter()
        .map(|s| {
            if s.rank == 0 {
                s.variants.last().cloned().unwrap_or_default()
            } else {
                String::new()
            }
        })
        .collect();
    let mut indices: Vec<usize> = (0..slots.len()).collect();
    indices.sort_by_key(|&i| (slots[i].rank, i));
    for idx in indices {
        let fallback = picked[idx].clone();
        for variant in &slots[idx].variants {
            picked[idx] = variant.clone();
            let joined = picked
                .iter()
                .filter(|p| !p.is_empty())
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            if char_len(&joined) <= BRIEF_FIT {
                break;
            }
            picked[idx] = fallback.clone();
        }
    }
    picked
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn fmt_inr(value: Option<&Value>) -> String {
    let Some(n) = num(value) else {
        return String::new();
    };
    if !(MIN_PLAUSIBLE_INR..=MAX_PLAUSIBLE_INR).contains(&n) {
        return String::new();
    }
    if n < 1e7 && round_to(n / 1e5, 1) >= 100.0 {
        return "₹1 crore".to_string();
    }
    common_fmt_inr_f64(n)
}

fn int_opt(value: Option<&Value>) -> Option<i64> {
    let n = num(value)?;
    if n.fract() == 0.0 && (0.0..=MAX_PLAUSIBLE_COUNT).contains(&n) {
        Some(n as i64)
    } else {
        None
    }
}

fn usable_name(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let trimmed = low.trim_matches([' ', '.', '-']);
    if NULL_NAMES.contains(&trimmed)
        || trimmed.starts_with("unspecified")
        || trimmed.contains("redacted")
    {
        return false;
    }
    two_alpha_re().is_match(text)
}

fn state_name(finding: &Value, m: &Map<String, Value>) -> String {
    let raw = [m.get("state_or_ut"), finding.get("jurisdiction")]
        .into_iter()
        .flatten()
        .find_map(|v| v.as_str().filter(|s| !s.trim().is_empty()))
        .unwrap_or("");
    let p = place(&serde_json::json!({ "jurisdiction": raw }));
    if p == "Union government" || !place_ok_re().is_match(&p) || !usable_name(&p) {
        return String::new();
    }
    let letters: Vec<char> = p.chars().filter(|c| c.is_alphabetic()).collect();
    if !letters.is_empty()
        && (letters.iter().all(|c| c.is_uppercase()) || letters.iter().all(|c| c.is_lowercase()))
    {
        title_case_words(&p)
    } else {
        p
    }
}

fn smart_title(text: &str) -> String {
    let letters: Vec<char> = text.chars().filter(|c| c.is_alphabetic()).collect();
    if letters.is_empty() {
        return text.to_string();
    }
    let upper_cnt = letters.iter().filter(|c| c.is_uppercase()).count();
    if (upper_cnt as f64) / (letters.len() as f64) < 0.8 {
        return text.to_string();
    }
    text.split(' ')
        .enumerate()
        .map(|(i, word)| {
            let core = word.trim_matches(['.', ',', '(', ')', '&', '-']);
            match core {
                "LTD" => word.replace(core, "Ltd"),
                "PVT" => word.replace(core, "Pvt"),
                "CO" => word.replace(core, "Co"),
                "INC" => word.replace(core, "Inc"),
                _ if i > 0 && LOWER_WORDS.contains(&core.to_lowercase().as_str()) => {
                    word.to_lowercase()
                }
                _ if char_len(core) <= 3 && !SHORT_PLAIN_WORDS.contains(&core) => word.to_string(),
                _ => word
                    .split('-')
                    .map(capitalize_word)
                    .collect::<Vec<_>>()
                    .join("-"),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn dedupe_words(text: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for word in text.split_whitespace() {
        if out
            .last()
            .is_none_or(|prev| !prev.eq_ignore_ascii_case(word))
        {
            out.push(word);
        }
    }
    if out.len() > 2
        && out
            .last()
            .is_some_and(|last| last.eq_ignore_ascii_case(out[0]))
    {
        out.pop();
    }
    out.join(" ")
}

fn is_state_token(text: &str, state: &str) -> bool {
    if state.is_empty() {
        return false;
    }
    let low = text.to_ascii_lowercase();
    let state_low = state.to_ascii_lowercase();
    low == state_low || state_abbreviation(&state_low).is_some_and(|abbr| text == abbr)
}

fn tidy_segment(segment: &str, state: &str) -> (String, bool) {
    let mut text = clean_str(segment);
    if let Some(alias) = authority_alias(&text.to_ascii_lowercase()) {
        return (alias.to_string(), false);
    }
    text = officer_prefix_re().replace(&text, "").into_owned();
    if let Some(caps) = rw_unit_re().captures(&text) {
        let kind = capitalize_word(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
        let rest = title_case_words(caps.get(2).map(|m| m.as_str()).unwrap_or(""));
        text = format!("Rural Works {kind} {rest}");
    }
    text = divn_re().replace_all(&text, "Division").into_owned();
    text = irr_re().replace_all(&text, "Irrigation").into_owned();
    text = for_sc_re()
        .replace(&text, "for Scheduled Castes")
        .into_owned();
    if !state.is_empty() {
        let lower_text = text.to_ascii_lowercase();
        let lower_state = state.to_ascii_lowercase();
        if let Some(prefix_len) = lower_text.strip_suffix(&lower_state).map(str::len) {
            let before = text[..prefix_len].trim_end();
            if let Some(stripped) = before.strip_suffix('-') {
                text = stripped.trim_end().to_string();
            }
        }
    }
    let parts: Vec<String> = text
        .split(',')
        .map(clean_str)
        .filter(|p| !p.is_empty() && !is_state_token(p, state))
        .collect();
    let trimmed = parts.len() > 1 && parts[1..].iter().all(|p| unit_tail_re().is_match(p));
    text = if trimmed {
        parts[0].clone()
    } else {
        parts.join(", ")
    };
    if let Some(caps) = dept_of_re().captures(&text) {
        let inner = clean_str(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
        text = format!("{inner} Department");
    }
    if let Some(caps) = place_last_re().captures(&text) {
        let a = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let b = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        text = format!("{b} {a}");
    }
    text = dash_ws_re().replace_all(&text, " ").into_owned();
    let final_s = clean_str(dedupe_words(&smart_title(&clean_str(&text))).trim_end_matches('.'));
    (final_s, trimmed)
}

fn stands_alone(segment: &str) -> bool {
    institution_re().is_match(segment)
        && !officer_start_re().is_match(segment)
        && !segment.contains(',')
        && char_len(segment) <= NAME_MAX
}

fn authority(finding: &Value, m: &Map<String, Value>, state: &str) -> Body {
    let source = finding
        .get("entity_name")
        .and_then(Value::as_str)
        .filter(|s| usable_name(s))
        .or_else(|| m.get("authority").and_then(Value::as_str));
    let Some(src) = source else {
        return Body {
            name: String::new(),
            scoped: false,
        };
    };
    let segments: Vec<String> = src
        .split("||")
        .map(clean_str)
        .filter(|s| usable_name(s))
        .collect();
    if segments.is_empty() {
        return Body {
            name: String::new(),
            scoped: false,
        };
    }
    let top = &segments[0];
    let leaf = &segments[segments.len() - 1];
    let top_low = top.to_ascii_lowercase();
    let names_leaf = UMBRELLA_SEGMENTS.contains(&top_low.as_str())
        || CODE_LEADS.contains(&top_low.as_str())
        || cryptic_lead_re().is_match(top)
        || stands_alone(leaf);
    let use_leaf = segments.len() == 1 || names_leaf;
    let (name, trimmed) = tidy_segment(if use_leaf { leaf } else { top }, state);
    if !usable_name(&name) || char_len(&name) > NAME_MAX {
        return Body {
            name: String::new(),
            scoped: false,
        };
    }
    Body {
        name,
        scoped: trimmed || !use_leaf,
    }
}

fn names_state(name: &str, state: &str) -> bool {
    if state.is_empty() {
        return true;
    }
    let low = state.to_ascii_lowercase();
    let name_low = name.to_ascii_lowercase();
    if name_low.contains(&low) {
        return true;
    }
    if let Some(old) = old_state_name(&low) {
        if name_low.contains(&old.to_ascii_lowercase()) {
            return true;
        }
    }
    if let Some(abbr) = state_abbreviation(&low) {
        return name
            .split(|c: char| !c.is_alphanumeric())
            .any(|tok| tok == abbr);
    }
    false
}

fn with_state(name: &str, state: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    if names_state(name, state) || local_body_re().is_match(name) {
        name.to_string()
    } else {
        format!("{state} {name}")
    }
}

fn body_noun(body: &Body) -> &'static str {
    if body.scoped {
        return "same office";
    }
    let low = format!(" {}", body.name.to_ascii_lowercase());
    for &(needle, noun) in BODY_NOUNS {
        if low.contains(needle) {
            return noun;
        }
    }
    "public body"
}

fn source_label(m: &Map<String, Value>, state: &str) -> String {
    let portal = m
        .get("portal")
        .and_then(Value::as_str)
        .map(|s| clean_str(s).to_ascii_lowercase())
        .unwrap_or_default();
    if portal.contains("world bank") {
        return "World Bank project procurement records".to_string();
    }
    if !state.is_empty() && portal.contains("tender") {
        return format!("{state} tender portal records");
    }
    "Public tender records".to_string()
}

fn brief_name(auth: &str, state: &str, src: &str) -> String {
    if !state.is_empty() && src.contains(state) {
        auth.to_string()
    } else {
        with_state(auth, state)
    }
}

fn work_kind(m: &Map<String, Value>) -> &'static str {
    let Some(raw) = m.get("item_category").and_then(Value::as_str) else {
        return "";
    };
    let cat = clean_str(raw).to_ascii_lowercase().replace('–', "-");
    if cat.is_empty() || char_len(&cat) > 45 {
        return "";
    }
    for (re, phrase) in work_kinds() {
        if re.is_match(&cat) {
            return phrase;
        }
    }
    ""
}

fn company(m: &Map<String, Value>) -> String {
    let Some(raw) = m.get("winner_name").and_then(Value::as_str) else {
        return String::new();
    };
    let stripped = ms_prefix_re().replace(&clean_str(raw), "").into_owned();
    if !usable_name(&stripped)
        || char_len(&stripped) > 60
        || person_mark_re().is_match(&stripped)
        || !company_end_re().is_match(&stripped)
    {
        return String::new();
    }
    let titled = smart_title(&stripped);
    let no_dots = corp_dot_re().replace_all(&titled, "$1").into_owned();
    clean_str(no_dots.trim_end_matches('.'))
}

fn quotable_title(m: &Map<String, Value>) -> String {
    let Some(raw) = m.get("tender_title").and_then(Value::as_str) else {
        return String::new();
    };
    let mut title = clean_str(raw).trim_end_matches('.').to_string();
    if title.is_empty()
        || char_len(&title) > TITLE_MAX
        || title.contains('"')
        || title_unsafe_re().is_match(&title)
    {
        return String::new();
    }
    let words: Vec<&str> = title.split_whitespace().collect();
    if words.len() < TITLE_MIN_WORDS
        || !TITLE_STARTS.contains(&words[0].to_ascii_lowercase().as_str())
    {
        return String::new();
    }
    title = title
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" ,", ",");
    if title.matches('(').count() != title.matches(')').count() {
        return String::new();
    }
    smart_title(&title)
}

fn title_sentence(m: &Map<String, Value>) -> String {
    let t = quotable_title(m);
    if t.is_empty() {
        String::new()
    } else {
        format!("The tender is titled \"{t}\".")
    }
}

fn tender_value(finding: &Value, m: &Map<String, Value>) -> (String, &'static str) {
    match m.get("amount_type").and_then(Value::as_str) {
        Some("award_value") => {
            let a = fmt_inr(m.get("award_value_inr"));
            if !a.is_empty() {
                return (a, "award");
            }
        }
        Some("tender_estimate") => {
            let e = fmt_inr(m.get("tender_estimate_inr"));
            if !e.is_empty() {
                return (e, "estimate");
            }
        }
        _ => {}
    }
    (fmt_inr(finding.get("monetary_exposure_inr")), "")
}

fn value_clause(amount: &str, kind: &str) -> String {
    if amount.is_empty() {
        return String::new();
    }
    match kind {
        "award" => format!("awarded for {amount}"),
        "estimate" => format!("estimated at {amount}"),
        _ => format!("valued at {amount}"),
    }
}

fn valid_date(value: Option<&Value>) -> String {
    match parse_date(value) {
        Some(d) if (2000..=2040).contains(&d.year()) => fmt_naive_date(d),
        _ => String::new(),
    }
}

fn fy_val(value: Option<&Value>) -> String {
    let Some(s) = value.and_then(Value::as_str) else {
        return String::new();
    };
    let mut text = clean_str(s);
    if text
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("fy"))
    {
        text = text[2..].to_string();
    }
    if fy_re().is_match(&text) {
        text
    } else {
        String::new()
    }
}

fn span_str(m: &Map<String, Value>) -> String {
    let start = fy_val(m.get("fiscal_year_start"));
    let end = fy_val(m.get("fiscal_year_end"));
    if !start.is_empty() && !end.is_empty() && start != end {
        if start < end {
            return format!(" from {start} to {end}");
        }
        return String::new();
    }
    if !start.is_empty() {
        format!(" in {start}")
    } else if !end.is_empty() {
        format!(" in {end}")
    } else {
        String::new()
    }
}

fn article(phrase: &str) -> &'static str {
    if phrase
        .chars()
        .next()
        .is_some_and(|c| matches!(c.to_ascii_lowercase(), 'a' | 'e' | 'i' | 'o' | 'u'))
    {
        "an"
    } else {
        "a"
    }
}

fn pick_headline(candidates: &[String]) -> String {
    let options: Vec<String> = candidates
        .iter()
        .map(|c| clean_str(c))
        .filter(|c| !c.is_empty())
        .collect();
    for opt in &options {
        if char_len(opt) <= HEADLINE_FIT {
            return opt.clone();
        }
    }
    options
        .into_iter()
        .min_by_key(|o| char_len(o))
        .unwrap_or_default()
}

fn triggers(m: &Map<String, Value>) -> HashSet<String> {
    m.get("triggered_rules")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn short_window(m: &Map<String, Value>) -> Option<i64> {
    let days = int_opt(m.get("bid_window_days"))?;
    if days >= SHORT_WINDOW_DAYS {
        return None;
    }
    if let (Some(start), Some(end)) = (
        parse_date(m.get("publish_date")),
        parse_date(m.get("close_date")),
    ) {
        if ((end - start).num_days() - days).abs() > 1 {
            return None;
        }
    }
    Some(days)
}

fn window_length(days: i64) -> String {
    match days {
        0 => "less than one day".to_string(),
        1 => "one day".to_string(),
        d => format!("{d} days"),
    }
}

fn window_sentence(days: Option<i64>) -> String {
    days.map(|d| format!("Bids were open for {}.", window_length(d)))
        .unwrap_or_default()
}

fn bids(m: &Map<String, Value>) -> (Option<i64>, Option<i64>) {
    (
        int_opt(m.get("bids_received")),
        int_opt(m.get("technically_qualified_bids")),
    )
}

fn is_single(m: &Map<String, Value>) -> bool {
    if int_opt(m.get("effective_bids")) != Some(1) {
        return false;
    }
    let (received, qualified) = bids(m);
    qualified == Some(1)
        || (matches!(received, None | Some(1)) && matches!(qualified, None | Some(0)))
}

fn single_kind(m: &Map<String, Value>) -> (&'static str, Option<i64>) {
    let (received, qualified) = bids(m);
    if qualified == Some(1) && received != Some(1) {
        ("qualified", received.filter(|&r| r >= 2))
    } else {
        ("received", None)
    }
}

fn bid_phrase(m: &Map<String, Value>) -> String {
    let (kind, received) = single_kind(m);
    if kind == "qualified" {
        match received {
            Some(r) => format!("{r} bids, of which one qualified,"),
            None => "one qualified bid".to_string(),
        }
    } else {
        "one bid".to_string()
    }
}

fn bids_sentence(m: &Map<String, Value>) -> String {
    let (Some(received), qualified) = bids(m) else {
        return String::new();
    };
    if received < 1 {
        return String::new();
    }
    if received == 1 {
        return "It drew one bid.".to_string();
    }
    if let Some(q) = qualified {
        if (1..received).contains(&q) {
            let q_str = if q == 1 {
                "one".to_string()
            } else {
                q.to_string()
            };
            return format!("It drew {received} bids, of which {q_str} qualified.");
        }
    }
    format!("It drew {received} bids.")
}

fn wins_opt(m: &Map<String, Value>) -> Option<i64> {
    int_opt(m.get("winner_total_wins")).filter(|&w| w >= 2)
}

/// Valid percentage share strictly within `(0, 100]` that does not round to `"0%"`.
fn pct_share(value: Option<&Value>) -> Option<f64> {
    num(value)
        .filter(|&n| n > 0.0 && n <= 100.0 && round_to(n, if n < 100.0 { 1 } else { 0 }) > 0.0)
}

fn award_total(finding: &Value, m: &Map<String, Value>, wins: i64) -> Option<i64> {
    let share = pct_share(m.get("winner_share_by_count_pct"))?;
    let total = if let Some(raw) = m.get("authority_awarded_tenders") {
        int_opt(Some(raw))?
    } else {
        // Earlier findings only recorded the denominator in the summary.
        let summary = finding.get("summary").and_then(Value::as_str)?;
        let caps = award_total_re().captures(summary)?;
        let raw = caps.get(1)?.as_str().replace(',', "");
        raw.parse::<i64>().ok()?
    };
    if total < wins
        || (total as f64) > MAX_PLAUSIBLE_COUNT
        || (round_to((wins as f64) / (total as f64) * 100.0, 2) - share).abs() > 0.011
    {
        return None;
    }
    Some(total)
}

fn method_key(m: &Map<String, Value>) -> &'static str {
    if let Some(ex) = m.get("exemption_status").and_then(Value::as_str) {
        if !method_note_text(ex).is_empty() {
            return match ex {
                "documented_pac_oem" => "documented_pac_oem",
                "documented_emergency_or_direct" => "documented_emergency_or_direct",
                "direct" => "direct",
                "limited" => "limited",
                _ => "",
            };
        }
    }
    let pm = m
        .get("procurement_method")
        .and_then(Value::as_str)
        .unwrap_or("");
    if direct_method_re().is_match(pm) {
        return "direct";
    }
    if pm.to_ascii_lowercase().contains("limited") {
        "limited"
    } else {
        ""
    }
}

fn purchase_noun(m: &Map<String, Value>) -> &'static str {
    if method_key(m) == "direct" {
        "contract"
    } else {
        "tender"
    }
}

fn single_valid_wording(m: &Map<String, Value>) -> &'static str {
    if bids(m).1.is_none() {
        "one bid"
    } else {
        "one bid or one qualified bid"
    }
}

fn cohort_slot(
    m: &Map<String, Value>,
    body: &Body,
    shown: &str,
    lead_str: &str,
    rank: usize,
) -> Slot {
    let Some(wins) = wins_opt(m) else {
        return slot(rank, &[]);
    };
    let count = fmt_num_f64(wins as f64, 0);
    let by_noun = if !body.scoped {
        format!("{count} of the {}'s contracts", body_noun(body))
    } else {
        format!("{count} contracts")
    };
    let named = if !shown.is_empty() {
        format!("{count} {shown} contracts")
    } else {
        by_noun.clone()
    };
    let single = int_opt(m.get("winner_single_bid_wins"));
    let extra = match single {
        Some(s) if s >= 2 && s < wins => format!(
            ", {} of them with {}",
            fmt_num_f64(s as f64, 0),
            single_valid_wording(m)
        ),
        Some(s) if s > 0 && s == wins => format!(
            ", {} with {}",
            if wins == 2 { "both" } else { "all" },
            single_valid_wording(m)
        ),
        _ => String::new(),
    };
    let sp = span_str(m);
    let shapes = [
        format!("{lead_str} is listed on {named}{sp}{extra}."),
        format!("{lead_str} is listed on {named}{sp}."),
        format!("{lead_str} is listed on {named}."),
        format!("{lead_str} is listed on {by_noun}."),
    ];
    slot(rank, &shapes)
}

fn tender_sentence(finding: &Value, m: &Map<String, Value>, opening: &str) -> String {
    let (amount, kind) = tender_value(finding, m);
    let award = valid_date(m.get("award_date"));
    let publish = valid_date(m.get("publish_date"));
    let vc = value_clause(&amount, kind);
    if !award.is_empty() && kind == "award" {
        return format!("{opening} was awarded on {award} for {amount}.");
    }
    if !award.is_empty() {
        let tail = if vc.is_empty() {
            String::new()
        } else {
            format!(" and {vc}")
        };
        return format!("{opening} was awarded on {award}{tail}.");
    }
    if !publish.is_empty() {
        let tail = if vc.is_empty() {
            String::new()
        } else {
            format!(" and {vc}")
        };
        return format!("{opening} was published on {publish}{tail}.");
    }
    if vc.is_empty() {
        String::new()
    } else {
        format!("{opening} was {vc}.")
    }
}

fn repeat_winner(
    finding: &Value,
    m: &Map<String, Value>,
    state: &str,
    body: &Body,
    bid_count_missing: bool,
) -> (String, String) {
    let Some(wins) = wins_opt(m) else {
        return (String::new(), String::new());
    };
    let count = fmt_num_f64(wins as f64, 0);
    let auth = &body.name;
    let full = with_state(auth, state);
    let trigs = triggers(m);
    let count_share = pct_share(m.get("winner_share_by_count_pct"));
    let value_share = pct_share(m.get("winner_share_by_value_pct"));
    let total = award_total(finding, m, wins);
    let noun = body_noun(body);
    let notable = trigs.contains("P7-HIGH-AWARD-COUNT-SHARE")
        || trigs.contains("P7-HIGH-AWARD-VALUE-SHARE")
        || count_share.is_some_and(|s| s >= SHARE_WORTH_SAYING_PCT);

    let mut plain = Vec::new();
    for name in [full.as_str(), auth.as_str()] {
        if !name.is_empty() {
            plain.push(format!(
                "Same winner name listed on {count} {name} contracts"
            ));
        }
    }
    let state_pref = if state.is_empty() {
        String::new()
    } else {
        format!("{state} ")
    };
    let fallback =
        format!("Same winner name listed on {count} contracts from one {state_pref}public body");
    let mut candidates = Vec::new();
    if bid_count_missing {
        for line in &plain {
            candidates.push(format!("{line}, bid count not shown"));
            candidates.push(line.clone());
        }
    } else {
        if !full.is_empty() && notable && !body.scoped {
            if let Some(tot) = total {
                let share = if tot == wins {
                    format!("all {count}")
                } else {
                    format!("{count} of {}", fmt_num_f64(tot as f64, 0))
                };
                candidates.push(format!(
                    "Same winner name listed on {share} {full} contracts"
                ));
            }
        }
        candidates.extend(plain);
    }
    candidates.push(fallback);
    let headline = pick_headline(&candidates);

    let src = source_label(m, state);
    let shown = brief_name(auth, state, &src);
    let comp = company(m);
    let who = if comp.is_empty() {
        "the same winner name"
    } else {
        &comp
    };
    let worth_raw = fmt_inr(m.get("winner_cohort_total_inr"));
    let worth = if worth_raw.is_empty() {
        String::new()
    } else {
        format!(", with {worth_raw} in recorded award value")
    };
    let contracts = if shown.is_empty() {
        "contracts from one public body".to_string()
    } else {
        format!("{shown} contracts")
    };
    let opening = format!("{src} list {who} on {count} {contracts}");
    let sp = span_str(m);
    let first = slot(
        0,
        &[
            format!("{opening}{sp}{worth}."),
            format!("{opening}{sp}."),
            format!("{opening}."),
        ],
    );

    let share_core = if total == Some(wins) {
        format!("Those are all {count} awards listed for the {noun}")
    } else if let Some(tot) = total {
        format!(
            "That is {count} of the {} awards listed for the {noun}",
            fmt_num_f64(tot as f64, 0)
        )
    } else if notable {
        count_share
            .map(|cs| {
                format!(
                    "That is {} of the awards listed for the {noun}",
                    fmt_pct_f64(cs)
                )
            })
            .unwrap_or_default()
    } else {
        String::new()
    };

    let mut share_variants = Vec::new();
    if !share_core.is_empty() {
        if let Some(vs) = value_share {
            if trigs.contains("P7-HIGH-AWARD-VALUE-SHARE") {
                share_variants.push(format!(
                    "{share_core}, and {} of recorded award value.",
                    fmt_pct_f64(vs)
                ));
            }
        }
        share_variants.push(format!("{share_core}."));
    }

    let wk = work_kind(m);
    let this_one = if !wk.is_empty() && wk != "works" {
        format!("This one, for {wk},")
    } else {
        "This one".to_string()
    };
    let gap = if bid_count_missing {
        "The award data does not show how many bids were received.".to_string()
    } else {
        String::new()
    };
    let bids_s = if bids(m).0.unwrap_or(0) >= 2 {
        bids_sentence(m)
    } else {
        String::new()
    };

    let brief = compose(&[
        first,
        slot(if notable { 1 } else { 3 }, &share_variants),
        slot(2, &[tender_sentence(finding, m, &this_one)]),
        slot(0, &[gap]),
        slot(4, &[bids_s]),
        slot(5, &[method_note_text(method_key(m)).to_string()]),
        slot(6, &[title_sentence(m)]),
    ]);
    (headline, brief)
}

fn rate_sentence(m: &Map<String, Value>, body: &Body) -> String {
    let Some(rate) = pct_share(m.get("authority_single_bid_rate_pct")) else {
        return String::new();
    };
    if !triggers(m).contains("P7-HIGH-AUTHORITY-SB-RATE") {
        return String::new();
    }
    format!(
        "Among the {}'s tenders with a bid count, {} had {}.",
        body_noun(body),
        fmt_pct_f64(rate),
        single_valid_wording(m)
    )
}

fn single_first(
    finding: &Value,
    m: &Map<String, Value>,
    state: &str,
    shown: &str,
    noun: &str,
    with_publish: bool,
) -> Slot {
    let (amount, kind) = tender_value(finding, m);
    let subject = ["this", shown, work_kind(m), noun]
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let val = value_clause(&amount, kind);
    let pub_d = valid_date(m.get("publish_date"));
    let publish = if pub_d.is_empty() {
        String::new()
    } else {
        format!("published on {pub_d}")
    };
    let opening = format!(
        "{} show {} for {subject}",
        source_label(m, state),
        bid_phrase(m)
    );
    let mut variants = Vec::new();
    let t1: Vec<&str> = [
        if with_publish { publish.as_str() } else { "" },
        val.as_str(),
    ]
    .into_iter()
    .filter(|s| !s.is_empty())
    .collect();
    let t1_joined = t1.join(" and ");
    variants.push(if t1_joined.is_empty() {
        format!("{opening}.")
    } else {
        format!("{opening}, {t1_joined}.")
    });
    variants.push(if val.is_empty() {
        format!("{opening}.")
    } else {
        format!("{opening}, {val}.")
    });
    slot(0, &variants)
}

fn single_bid(
    finding: &Value,
    m: &Map<String, Value>,
    state: &str,
    body: &Body,
) -> (String, String) {
    if !is_single(m) {
        return (String::new(), String::new());
    }
    let auth = &body.name;
    let (amount, kind) = tender_value(finding, m);
    let full = with_state(auth, state);
    let noun = purchase_noun(m);
    let headline_noun = if noun == "contract" {
        "direct contract"
    } else {
        noun
    };
    let (skind, received) = single_kind(m);
    let leads: (String, String) = if skind == "received" {
        (
            "Only one bid recorded for".to_string(),
            "One bid recorded for".to_string(),
        )
    } else if let Some(r) = received {
        (
            format!("Only one of {r} bids qualified for"),
            format!("One of {r} bids qualified for"),
        )
    } else {
        (
            "Only one qualified bid recorded for".to_string(),
            "One qualified bid recorded for".to_string(),
        )
    };

    let subject_fn = |name: &str, priced: bool| -> String {
        if priced && !amount.is_empty() {
            format!("a {amount} {name} {headline_noun}")
        } else {
            format!("{} {name} {headline_noun}", article(name))
        }
    };

    let fallback = if state.is_empty() {
        "public".to_string()
    } else {
        format!("{state} public")
    };
    let mut candidates = Vec::new();
    if !full.is_empty() {
        candidates.push(format!("{} {}", leads.0, subject_fn(&full, true)));
        candidates.push(format!("{} {}", leads.1, subject_fn(&full, true)));
        candidates.push(format!("{} {}", leads.0, subject_fn(&full, false)));
    }
    if !auth.is_empty() {
        for priced in [true, false] {
            candidates.push(format!("{} {}", leads.0, subject_fn(auth, priced)));
            candidates.push(format!("{} {}", leads.1, subject_fn(auth, priced)));
        }
    }
    for priced in [true, false] {
        candidates.push(format!("{} {}", leads.0, subject_fn(&fallback, priced)));
    }
    let headline = pick_headline(&candidates);

    let src = source_label(m, state);
    let comp = company(m);
    let winner_blank = m
        .get("winner_name")
        .and_then(Value::as_str)
        .is_some_and(|s| clean_str(s).is_empty());
    let no_winner = if winner_blank && kind == "estimate" {
        "The record does not name a winner.".to_string()
    } else {
        String::new()
    };
    let brief = compose(&[
        single_first(
            finding,
            m,
            state,
            &brief_name(auth, state, &src),
            noun,
            true,
        ),
        slot(0, &[method_note_text(method_key(m)).to_string()]),
        slot(1, &[window_sentence(short_window(m))]),
        slot(2, &[rate_sentence(m, body)]),
        slot(3, &[no_winner]),
        slot(4, &[title_sentence(m)]),
        slot(
            5,
            &[if comp.is_empty() {
                String::new()
            } else {
                format!("The winner is listed as {comp}.")
            }],
        ),
    ]);
    (headline, brief)
}

fn combined(finding: &Value, m: &Map<String, Value>, state: &str, body: &Body) -> (String, String) {
    let Some(wins) = wins_opt(m) else {
        return single_bid(finding, m, state, body);
    };
    if !is_single(m) {
        return single_bid(finding, m, state, body);
    }
    let count = fmt_num_f64(wins as f64, 0);
    let auth = &body.name;
    let full = with_state(auth, state);
    let (amount, _) = tender_value(finding, m);
    let noun = purchase_noun(m);
    let headline_noun = if noun == "contract" {
        "direct contract"
    } else {
        noun
    };
    let lead = if single_kind(m).0 == "qualified" {
        "One qualified bid for"
    } else {
        "One bid for"
    };
    let tail = format!(", winner name on {count} contracts");
    let subject_fn = |name: &str, priced: bool| -> String {
        if priced && !amount.is_empty() {
            format!("{amount} {name} {headline_noun}")
        } else {
            format!("{} {name} {headline_noun}", article(name))
        }
    };
    let fallback = if state.is_empty() {
        "public".to_string()
    } else {
        format!("{state} public")
    };
    let mut candidates = Vec::new();
    for name in [full.as_str(), auth.as_str(), fallback.as_str()] {
        if !name.is_empty() {
            for priced in [true, false] {
                candidates.push(format!("{lead} {}{tail}", subject_fn(name, priced)));
            }
        }
    }
    let headline = pick_headline(&candidates);

    let src = source_label(m, state);
    let shown = brief_name(auth, state, &src);
    let window = window_sentence(short_window(m));
    let comp = company(m);
    let winner = if comp.is_empty() {
        "The same winner name"
    } else {
        &comp
    };
    let brief = compose(&[
        single_first(finding, m, state, "", noun, window.is_empty()),
        slot(0, &[method_note_text(method_key(m)).to_string()]),
        slot(0, &[window]),
        cohort_slot(m, body, &shown, winner, 0),
        slot(2, &[rate_sentence(m, body)]),
        slot(3, &[title_sentence(m)]),
    ]);
    (headline, brief)
}

fn process_gap(
    finding: &Value,
    m: &Map<String, Value>,
    state: &str,
    body: &Body,
) -> (String, String) {
    let auth = &body.name;
    let (amount, kind) = tender_value(finding, m);
    let full = with_state(auth, state);
    let fallback = if state.is_empty() {
        "public".to_string()
    } else {
        format!("{state} public")
    };
    let names: Vec<&str> = [full.as_str(), auth.as_str(), fallback.as_str()]
        .into_iter()
        .filter(|n| !n.is_empty())
        .collect();
    let src = source_label(m, state);
    let shown = brief_name(auth, state, &src);
    let wk = work_kind(m);
    let window = short_window(m);
    let bid_count_missing = int_opt(m.get("effective_bids")).is_none();
    let not_shown = "The award data does not show how many bids were received.";

    let subject_fn = |name: &str, noun: &str| -> String {
        if !amount.is_empty() {
            format!("a {amount} {name} {noun}")
        } else {
            format!("{} {name} {noun}", article(name))
        }
    };

    if let Some(days) = window {
        let len_s = window_length(days);
        let heads: Vec<String> = names
            .iter()
            .map(|n| format!("Bids for {} were open for {len_s}", subject_fn(n, "tender")))
            .collect();
        let tender = ["this", shown.as_str(), wk, "tender"]
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let brief = compose(&[
            slot(
                0,
                &[format!(
                    "{src} show bids for {tender} were open for {len_s}."
                )],
            ),
            slot(1, &[tender_sentence(finding, m, "It")]),
            slot(
                2,
                &[if bid_count_missing {
                    not_shown.to_string()
                } else {
                    bids_sentence(m)
                }],
            ),
            cohort_slot(m, body, "", "The same winner name", 3),
        ]);
        return (pick_headline(&heads), brief);
    }

    if !bid_count_missing {
        return (String::new(), String::new());
    }
    if wins_opt(m).is_some() {
        return repeat_winner(finding, m, state, body, true);
    }
    let heads: Vec<String> = names
        .iter()
        .map(|n| format!("Bid count not shown for {}", subject_fn(n, "contract")))
        .collect();
    let contract = ["this", shown.as_str(), wk, "contract"]
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let award = valid_date(m.get("award_date"));
    let tail = if !award.is_empty() && kind == "award" {
        format!(", awarded on {award} for {amount}")
    } else {
        let f1 = if award.is_empty() {
            String::new()
        } else {
            format!("awarded on {award}")
        };
        let f2 = value_clause(&amount, kind);
        let facts: Vec<&str> = [f1.as_str(), f2.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        if facts.is_empty() {
            String::new()
        } else {
            format!(", {}", facts.join(" and "))
        }
    };
    let opening = format!("{src} do not show how many bids were received for {contract}");
    let brief = compose(&[
        slot(0, &[format!("{opening}{tail}."), format!("{opening}.")]),
        slot(1, &[title_sentence(m)]),
    ]);
    (pick_headline(&heads), brief)
}

/// Render `(headline, brief)` for one P7 finding.
pub fn render(finding: &Value) -> (String, String) {
    let Some(m) = metrics(finding) else {
        return (String::new(), String::new());
    };
    if m.is_empty() {
        return (String::new(), String::new());
    }
    let state = state_name(finding, m);
    let body = authority(finding, m, &state);
    let rule = finding
        .get("rule_triggered")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();
    let category = m
        .get("signal_category")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let (headline, brief) =
        if rule == "P7-COMBINED-SB-RW" || category == "single_bidder_repeat_winner" {
            combined(finding, m, &state, &body)
        } else if rule == "P7-SINGLE-BID" || category == "unexplained_single_bidder" {
            single_bid(finding, m, &state, &body)
        } else if rule == "P7-REPEAT-WINNER" || category == "repeat_winner_concentration" {
            repeat_winner(finding, m, &state, &body, false)
        } else if rule == "P7-PROCESS-GAP" || category == "short_window_or_process_gap" {
            process_gap(finding, m, &state, &body)
        } else {
            return (String::new(), String::new());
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
    fn allocations_use_the_checked_award_denominator_and_label_partial_values() {
        let mut finding = json!({
            "rule_triggered":"P7-REPEAT-WINNER","entity_name":"Public Works Department",
            "anomaly_metrics":{"winner_total_wins":3,"winner_share_by_count_pct":25,
                "winner_cohort_total_inr":2000000,"authority_awarded_tenders":12,
                "authority_valued_awards":4}
        });
        assert_eq!(
            award_total(&finding, metrics(&finding).unwrap(), 3),
            Some(12)
        );
        let (_, brief) = render(&finding);
        assert!(brief.contains("recorded"), "{brief}");
        assert!(!brief.contains("in all"), "{brief}");
        finding["summary"] = json!("25.0% of 12 authority awards");
        finding["anomaly_metrics"]["authority_awarded_tenders"] = json!(50);
        assert_eq!(award_total(&finding, metrics(&finding).unwrap(), 3), None);
        finding["anomaly_metrics"]
            .as_object_mut()
            .unwrap()
            .remove("authority_awarded_tenders");
        assert_eq!(
            award_total(&finding, metrics(&finding).unwrap(), 3),
            Some(12)
        );
    }

    #[test]
    fn fy_val_handles_devanagari_and_multibyte_utf8_without_panic() {
        assert_eq!(fy_val(Some(&json!("FY2024-25"))), "2024-25");
        assert_eq!(fy_val(Some(&json!("वर्ष 2024-25"))), "");
        assert_eq!(fy_val(Some(&json!("२०२४-२५"))), "");
        assert_eq!(fy_val(Some(&json!("अ"))), "");
    }
}
