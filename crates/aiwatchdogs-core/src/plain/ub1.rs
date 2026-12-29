//! UB1 plain-language writer: Union Budget lines that ended well below their budget estimate.
//!
//! Guards against negative/zero `word_cut` room and rounding contradictions (e.g.
//! ₹100.4 crore budgeted vs ₹100 crore actuals with a ₹40 lakh gap).

use std::sync::OnceLock;

use regex::{Captures, Regex};
use serde_json::{Map, Value};

use crate::plain::common::{
    capitalize_word, char_len, clean_str, clean_val, collapse_repeated_words, fiscal_year,
    fmt_inr_f64, fmt_num_f64, metrics, num, round_to, take_chars,
};
use crate::safety::scan_forbidden_terms;

const HEAD_TARGET: usize = 90;
const HEAD_SOFT: usize = 96;
const HEAD_LIMIT: usize = 104;
const HEAD_LAST_RESORT: usize = 108;
const BRIEF_TARGET: usize = 225;
const BRIEF_LIMIT: usize = 250;
const SHORT_NAME: usize = 22;

const SMALL_WORDS: &[&str] = &[
    "a", "an", "and", "as", "at", "by", "for", "in", "of", "on", "or", "the", "to", "under", "with",
];

const SHORT_PLAIN_WORDS: &[&str] = &[
    "aid", "air", "area", "army", "arts", "bank", "care", "cell", "city", "coal", "crop", "dam",
    "dams", "data", "debt", "drug", "fire", "fish", "food", "fund", "gas", "grid", "hill", "jute",
    "land", "law", "life", "loan", "main", "mass", "navy", "new", "oil", "pay", "plan", "port",
    "post", "rail", "road", "seed", "silk", "soil", "tax", "tea", "toll", "unit", "war", "west",
    "east", "wing", "wool", "work", "yoga", "zone",
];

const CLEAN_CUTS: &[&str] = &[
    " for ",
    " under ",
    " by ",
    " given ",
    " as ",
    " in ",
    " at ",
    " to ",
    " on ",
    " through ",
    " including ",
    " from ",
    " towards ",
    " with ",
    " - ",
    " / ",
    " (",
    "/",
];

const DANGLING_EXTRA: &[&str] = &[
    "already",
    "any",
    "those",
    "including",
    "its",
    "their",
    "other",
    "new",
    "based",
    "related",
    "engaged",
];

const TERRITORIES: &[&str] = &[
    "Andaman and Nicobar Islands",
    "Chandigarh",
    "Dadra and Nagar Haveli and Daman and Diu",
    "Dadra and Nagar Haveli",
    "Daman and Diu",
    "Delhi",
    "Jammu and Kashmir",
    "Ladakh",
    "Lakshadweep",
    "Puducherry",
];

const STATES: &[&str] = &[
    "Andhra Pradesh",
    "Arunachal Pradesh",
    "Assam",
    "Bihar",
    "Chhattisgarh",
    "Goa",
    "Gujarat",
    "Haryana",
    "Himachal Pradesh",
    "Jharkhand",
    "Karnataka",
    "Kerala",
    "Madhya Pradesh",
    "Maharashtra",
    "Manipur",
    "Meghalaya",
    "Mizoram",
    "Nagaland",
    "Odisha",
    "Punjab",
    "Rajasthan",
    "Sikkim",
    "Tamil Nadu",
    "Telangana",
    "Tripura",
    "Uttar Pradesh",
    "Uttarakhand",
    "West Bengal",
];

const ADJECTIVES: &[&str] = &[
    "Micro", "Small", "Medium", "New", "Rural", "Urban", "Social", "Public",
];

const GENERIC_WORDS: &[&str] = &[
    "activities",
    "administration",
    "administrative",
    "assistance",
    "attached",
    "autonomous",
    "bodies",
    "body",
    "building",
    "buildings",
    "capacity",
    "capital",
    "central",
    "charges",
    "communication",
    "component",
    "components",
    "conferences",
    "construction",
    "cooperation",
    "co-operation",
    "development",
    "direction",
    "economic",
    "education",
    "equipment",
    "establishment",
    "evaluation",
    "expenditure",
    "extension",
    "general",
    "grant",
    "grants",
    "headquarters",
    "human",
    "information",
    "infrastructure",
    "institutions",
    "international",
    "items",
    "loans",
    "machinery",
    "maintenance",
    "management",
    "mass",
    "members",
    "miscellaneous",
    "modernisation",
    "modernization",
    "monitoring",
    "office",
    "offices",
    "organisation",
    "organization",
    "other",
    "others",
    "outlay",
    "payments",
    "plan",
    "planning",
    "policy",
    "programme",
    "programmes",
    "program",
    "programs",
    "project",
    "projects",
    "provision",
    "provisions",
    "publications",
    "publicity",
    "purchase",
    "regulatory",
    "research",
    "residential",
    "resource",
    "resources",
    "revenue",
    "scheme",
    "schemes",
    "science",
    "secretariat",
    "services",
    "social",
    "special",
    "state",
    "states",
    "statutory",
    "strengthening",
    "studies",
    "subordinate",
    "sub-ordinate",
    "support",
    "survey",
    "technology",
    "training",
    "transfer",
    "transfers",
    "ut",
    "uts",
    "welfare",
    "works",
];

const NAME_MATCH_NOTE: &str = "The rows in the two budgets were matched by name.";
const NO_ACTUALS_NOTE: &str = "Actual spending for the year is not compared here.";
const SHORTENED_NOTE: &str = "The line's name is shortened here.";

fn spelling_fix(lower: &str) -> Option<&'static str> {
    match lower {
        "misson" => Some("mission"),
        "infrastracture" => Some("infrastructure"),
        "buidling" => Some("building"),
        "indsutry" => Some("industry"),
        "managment" => Some("management"),
        "strengthing" => Some("strengthening"),
        "accomodation" => Some("accommodation"),
        "orgnaisation" => Some("organisation"),
        "quaters" => Some("quarters"),
        "resarch" => Some("research"),
        "physcially" => Some("physically"),
        "capacitites" => Some("capacities"),
        "acclerator" => Some("accelerator"),
        _ => None,
    }
}

fn title_tail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i):\s+(?:actual expenditure in|revised estimate for|no (?:actual|revised)\b).*\z",
        )
        .expect("valid")
    })
}

fn wrapped_hyphen_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(pm|co|de|socio|para|non|sub|pre|post|multi|inter|intra|anti|semi|self|agro|bio|micro|macro|infra|tele|c|e)- (\w)",
        )
        .expect("valid")
    })
}

fn loose_dash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([\w)])- (\w)").expect("valid"))
}

fn trailing_bracket_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A(.{12,}?)\s*\(([^()]{2,})\)\z").expect("valid"))
}

fn spelling_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(misson|infrastracture|buidling|indsutry|managment|strengthing|accomodation|orgnaisation|quaters|resarch|physcially|capacitites|acclerator)\b",
        )
        .expect("valid")
    })
}

fn needs_article_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\A(Ministry|Department|Election Commission|Rajya Sabha|Lok Sabha|Indian Audit|Cabinet|Supreme Court|President|Vice[- ]President|Union Public Service Commission|Central Vigilance Commission)\b",
        )
        .expect("valid")
    })
}

fn places_sorted() -> &'static [String] {
    static PLACES: OnceLock<Vec<String>> = OnceLock::new();
    PLACES.get_or_init(|| {
        let mut all: Vec<String> = TERRITORIES
            .iter()
            .chain(STATES.iter())
            .map(|p| p.to_ascii_lowercase())
            .collect();
        all.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        all
    })
}

fn title_case(text: &str) -> String {
    let words: Vec<&str> = text.split(' ').collect();
    let long_caps = words
        .iter()
        .filter(|w| {
            char_len(w) > 5
                && w.chars().all(char::is_alphabetic)
                && w.chars().all(char::is_uppercase)
        })
        .count();
    if long_caps < 2 || long_caps * 2 < words.len() {
        return text.to_string();
    }
    words
        .into_iter()
        .enumerate()
        .map(|(i, word)| {
            let low = word.to_lowercase();
            let is_upper = word.chars().any(char::is_alphabetic)
                && word
                    .chars()
                    .filter(|c| c.is_alphabetic())
                    .all(char::is_uppercase);
            if i > 0 && SMALL_WORDS.contains(&low.as_str()) {
                low
            } else if is_upper && (char_len(word) > 4 || SHORT_PLAIN_WORDS.contains(&low.as_str()))
            {
                capitalize_word(&low)
            } else {
                word.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn tidy(raw: &str) -> String {
    let mut text = clean_str(raw).replace(['—', '–'], "-").replace(';', ",");
    if let Some((before, _)) = text.split_once('…') {
        let trimmed = before.trim_end();
        text = match trimmed.rfind(' ') {
            Some(sp) => trimmed[..sp].to_string(),
            None => trimmed.to_string(),
        };
    }
    text = wrapped_hyphen_re().replace_all(&text, "$1-$2").into_owned();
    text = loose_dash_re().replace_all(&text, "$1 - $2").into_owned();
    static ALPHA_LPAREN: OnceLock<Regex> = OnceLock::new();
    text = ALPHA_LPAREN
        .get_or_init(|| Regex::new(r"([A-Za-z])\((\w)").expect("valid"))
        .replace_all(&text, "$1 ($2")
        .into_owned();
    static LPAREN_SP: OnceLock<Regex> = OnceLock::new();
    text = LPAREN_SP
        .get_or_init(|| Regex::new(r"\(\s+").expect("valid"))
        .replace_all(&text, "(")
        .into_owned();
    static SP_CLOSE: OnceLock<Regex> = OnceLock::new();
    text = SP_CLOSE
        .get_or_init(|| Regex::new(r"\s+([),])").expect("valid"))
        .replace_all(&text, "$1")
        .into_owned();
    static SLASH_SP: OnceLock<Regex> = OnceLock::new();
    text = SLASH_SP
        .get_or_init(|| Regex::new(r"(\w)/ (\w)").expect("valid"))
        .replace_all(&text, "$1/$2")
        .into_owned();
    text = text.trim_end_matches(['.', '/', ' ']).to_string();
    text = collapse_repeated_words(&text, 2, true, false);
    text = spelling_re()
        .replace_all(&text, |caps: &Captures<'_>| {
            let word = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let fixed = spelling_fix(&word.to_ascii_lowercase()).unwrap_or(word);
            let all_upper = word.chars().all(char::is_uppercase);
            if all_upper {
                fixed.to_uppercase()
            } else if word.chars().next().is_some_and(char::is_uppercase) {
                capitalize_word(fixed)
            } else {
                fixed.to_string()
            }
        })
        .into_owned();
    if text.matches('(').count() != text.matches(')').count() {
        text = text.replace(['(', ')'], "");
    }
    title_case(&clean_str(&text))
}

fn is_abbreviation(text: &str) -> bool {
    let upper = text.chars().filter(|c| c.is_uppercase()).count();
    let lower = text.chars().filter(|c| c.is_lowercase()).count();
    let len = char_len(text);
    (2..=24).contains(&len) && upper >= 2 && upper >= lower
}

fn split_entity(finding: &Value) -> (Vec<String>, String, bool) {
    let mut raw = finding
        .get("entity_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if raw.trim().is_empty() {
        let title = finding.get("title").and_then(Value::as_str).unwrap_or("");
        raw = title_tail_re().replace(title, "").into_owned();
    }
    raw = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut department = String::new();
    if raw.ends_with(')') {
        let mut depth = 0usize;
        let bytes = raw.as_bytes();
        for i in (0..bytes.len()).rev() {
            if bytes[i] == b')' {
                depth += 1;
            } else if bytes[i] == b'(' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let inner = &raw[i + 1..raw.len() - 1];
                    if i > 0 && bytes[i - 1] == b' ' && !is_abbreviation(inner) {
                        department = inner.to_string();
                        raw = raw[..i].to_string();
                    }
                    break;
                }
            }
        }
    }
    let truncated = raw.contains('…');
    let mut parts: Vec<String> = Vec::new();
    for piece in raw.split(" > ") {
        let name = tidy(piece);
        if !name.is_empty() && parts.last().is_none_or(|p| !p.eq_ignore_ascii_case(&name)) {
            parts.push(name);
        }
    }
    (parts, tidy(&department), truncated)
}

fn territory(department: &str) -> &'static str {
    static END_PAREN: OnceLock<Regex> = OnceLock::new();
    let Some(caps) = END_PAREN
        .get_or_init(|| Regex::new(r"\(([^()]+)\)\z").expect("valid"))
        .captures(department)
    else {
        return "";
    };
    let inner = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
    for &name in TERRITORIES {
        if inner.eq_ignore_ascii_case(name) {
            return name;
        }
    }
    ""
}

fn the_territory(terr: &str) -> String {
    if terr.ends_with("Islands") {
        format!("the {terr}")
    } else {
        terr.to_string()
    }
}

fn with_article(department: &str) -> String {
    if needs_article_re().is_match(department) {
        format!("the {department}")
    } else {
        department.to_string()
    }
}

fn short_department(department: &str) -> String {
    if department.ends_with(')') {
        return String::new();
    }
    let head = department.split(',').next().unwrap_or("").trim();
    let words: Vec<&str> = head.split_whitespace().collect();
    if head == department || words.len() < 3 || words.last().is_some_and(|w| ADJECTIVES.contains(w))
    {
        return String::new();
    }
    head.to_string()
}

fn content_words(name: &str) -> Vec<String> {
    static WORD_RE: OnceLock<Regex> = OnceLock::new();
    WORD_RE
        .get_or_init(|| Regex::new(r"[a-z][a-z-]*").expect("valid"))
        .find_iter(&name.to_ascii_lowercase())
        .map(|m| m.as_str().to_string())
        .filter(|w| w.len() > 1 && !SMALL_WORDS.contains(&w.as_str()))
        .collect()
}

fn is_generic(name: &str) -> bool {
    let words = content_words(name);
    !words.is_empty() && words.iter().all(|w| GENERIC_WORDS.contains(&w.as_str()))
}

fn is_place_only(name: &str) -> bool {
    let mut text = name.to_ascii_lowercase();
    let mut found = false;
    for place in places_sorted() {
        if text.contains(place.as_str()) {
            text = text.replace(place.as_str(), " ");
            found = true;
        }
    }
    static ALPHA_RE: OnceLock<Regex> = OnceLock::new();
    found
        && ALPHA_RE
            .get_or_init(|| Regex::new(r"[a-z]+").expect("valid"))
            .find_iter(&text)
            .all(|m| m.as_str() == "and")
}

fn context_options(
    name: &str,
    parent: &str,
    department: &str,
    terr: &str,
) -> (Vec<String>, Vec<String>) {
    if !terr.is_empty() {
        return (vec![format!(" in {}", the_territory(terr))], Vec::new());
    }
    let mut options = Vec::new();
    let mut terse = Vec::new();
    if !parent.is_empty() && is_generic(name) && !is_generic(parent) && char_len(parent) <= 60 {
        options.push(format!(" under {parent}"));
    }
    if !department.is_empty()
        && !name
            .to_ascii_lowercase()
            .contains(&department.to_ascii_lowercase())
    {
        let with_art = with_article(department);
        options.push(format!(" under {with_art}"));
        let short = short_department(department);
        if !short.is_empty() {
            options.push(format!(" under {}", with_article(&short)));
        }
        if with_art != department {
            terse.push(format!(" under {department}"));
        }
    }
    (options, terse)
}

fn is_dangling(word_lower: &str) -> bool {
    SMALL_WORDS.contains(&word_lower) || DANGLING_EXTRA.contains(&word_lower)
}

fn drop_dangling(text: &str) -> String {
    let trimmed = text.trim_end_matches([' ', ',', '-', '/', '(', '&']);
    let mut words: Vec<&str> = trimmed.split(' ').collect();
    while words.len() > 1 && is_dangling(&words[words.len() - 1].to_ascii_lowercase()) {
        words.pop();
    }
    words
        .join(" ")
        .trim_end_matches([' ', ',', '-', '/', '(', '&'])
        .to_string()
}

fn positions_within_chars(text: &str, needle: &str, limit_chars: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while let Some(rel) = text[start..].find(needle) {
        let at = start + rel;
        if char_len(&text[..at]) > limit_chars {
            break;
        }
        out.push(at);
        start = at + 1;
    }
    out
}

fn opening(name: &str, byte_at: usize) -> String {
    let cut = drop_dangling(&name[..byte_at]);
    if cut.matches('(').count() == cut.matches(')').count() && char_len(&cut) >= 12 {
        cut
    } else {
        String::new()
    }
}

/// Cut `name` at the last word that fits within `room` Unicode characters.
/// Returns `""` cleanly for `room <= 0` instead of slicing from the end.
pub fn word_cut(name: &str, room: isize) -> String {
    if room <= 0 {
        return String::new();
    }
    let room_u = room as usize;
    let slice_plus1 = take_chars(name, room_u + 1);
    let mut cut = if char_len(slice_plus1) > 12 {
        let after12_byte = slice_plus1
            .char_indices()
            .nth(12)
            .map(|(i, _)| i)
            .unwrap_or(slice_plus1.len());
        if slice_plus1[after12_byte..].contains(' ') {
            match slice_plus1.rfind(' ') {
                Some(sp) => slice_plus1[..sp].to_string(),
                None => take_chars(name, room_u).to_string(),
            }
        } else {
            take_chars(name, room_u).to_string()
        }
    } else {
        take_chars(name, room_u).to_string()
    };

    if cut.matches('(').count() != cut.matches(')').count() {
        cut = match cut.rfind('(') {
            Some(open_idx) => cut[..open_idx].to_string(),
            None => cut.replace(')', ""),
        };
    }
    let trimmed = cut.trim_end_matches([' ', ',', '-', '/', '(', '&']);
    let mut words: Vec<&str> = trimmed.split(' ').collect();
    if words.len() > 4
        && matches!(
            words[words.len() - 2].to_ascii_lowercase().as_str(),
            "and" | "&"
        )
    {
        words.truncate(words.len() - 2);
    }
    drop_dangling(&words.join(" "))
}

fn cut_name(name: &str, room: isize) -> String {
    if room <= 0 {
        return String::new();
    }
    let room_u = room as usize;
    if char_len(name) <= room_u {
        return name.to_string();
    }
    let mut clean_cuts: Vec<String> = Vec::new();
    for &word in CLEAN_CUTS {
        for at in positions_within_chars(name, word, room_u) {
            let c = opening(name, at);
            if !c.is_empty() {
                clean_cuts.push(c);
            }
        }
    }
    for joiner in [" and ", " & "] {
        for at in positions_within_chars(name, joiner, room_u) {
            let before: Vec<&str> = name[..at].split_whitespace().collect();
            let after: Vec<&str> = name[at + joiner.len()..].split_whitespace().collect();
            if before.len() >= 3
                && after.len() >= 4
                && !SMALL_WORDS.contains(&before[before.len() - 1].to_ascii_lowercase().as_str())
            {
                let c = opening(name, at);
                if !c.is_empty() {
                    clean_cuts.push(c);
                }
            }
        }
    }
    for at in positions_within_chars(name, ", ", room_u) {
        let next3_has_and = name[at + 2..]
            .to_ascii_lowercase()
            .split_whitespace()
            .take(3)
            .any(|w| w == "and");
        if !next3_has_and {
            let c = opening(name, at);
            if !c.is_empty() {
                clean_cuts.push(c);
            }
        }
    }
    for at in positions_within_chars(name, " of ", room_u) {
        let before: Vec<&str> = name[..at].split_whitespace().collect();
        let prev2_is_of = before.len() >= 2 && before[before.len() - 2] == "of";
        if !prev2_is_of {
            let c = opening(name, at);
            if !c.is_empty() {
                clean_cuts.push(c);
            }
        }
    }
    let best = clean_cuts
        .into_iter()
        .max_by_key(|c| char_len(c))
        .unwrap_or_default();
    if char_len(&best) >= 18 {
        best
    } else {
        word_cut(name, room)
    }
}

fn without_short_form(name: &str) -> String {
    let Some(caps) = trailing_bracket_re().captures(name) else {
        return String::new();
    };
    let inner = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("");
    let low = inner.to_ascii_lowercase();
    if is_abbreviation(inner)
        || low.starts_with("erstwhile")
        || low.starts_with("formerly")
        || low.starts_with("earlier")
    {
        caps.get(1)
            .map(|m| m.as_str().trim().to_string())
            .unwrap_or_default()
    } else {
        String::new()
    }
}

fn is_whole(n: f64) -> bool {
    n >= 100.0 && ((n % 1.0) - 0.5).abs() > 1e-6
}

const MAX_CRORE: f64 = 1e12;

fn amount_crore(crore: Option<f64>, exact: bool) -> String {
    let Some(n) = crore else {
        return String::new();
    };
    if !n.is_finite() || n < 0.0 || n >= MAX_CRORE {
        return String::new();
    }
    if n < 1.0 {
        return fmt_inr_f64(n * 1e7);
    }
    let digits = if is_whole(n) && !exact { 0 } else { 2 };
    let num_s = fmt_num_f64(n, digits);
    if num_s.is_empty() {
        return String::new();
    }
    format!("₹{num_s} crore")
}

fn figures(
    budget: Option<f64>,
    other: Option<f64>,
    gap: Option<f64>,
) -> (String, String, String, bool) {
    let mut exact = false;
    if let (Some(b), Some(o), Some(g)) = (budget, other, gap) {
        let shown_b = if is_whole(b) { b.round() } else { b };
        let shown_o = if is_whole(o) { o.round() } else { o };
        let shown_g = if is_whole(g) { g.round() } else { g };
        let discrepancy = (shown_b - shown_o - shown_g).abs();
        let collapsed = (shown_b - shown_o).abs() < 1e-9 && (b - o).abs() > 1e-6;
        exact = collapsed || discrepancy > 0.5 || (g > 0.0 && discrepancy > 0.1 * g);
    }
    (
        amount_crore(budget, exact),
        amount_crore(other, exact),
        amount_crore(gap, exact),
        exact,
    )
}

fn pct_str(value: Option<f64>) -> String {
    let Some(n) = value else {
        return String::new();
    };
    if !n.is_finite() || n <= 0.0 {
        return String::new();
    }
    let rounded = round_to(n, 1);
    if !rounded.is_finite() || rounded <= 0.0 {
        return String::new();
    }
    if rounded >= 100.0 {
        return "100%".to_string();
    }
    let text = format!("{rounded:.1}");
    format!("{}%", text.strip_suffix(".0").unwrap_or(&text))
}

fn share(part: Option<f64>, whole: Option<f64>, stored: Option<&Value>) -> Option<f64> {
    if let (Some(p), Some(w)) = (part, whole) {
        if w != 0.0 {
            return Some(p / w * 100.0);
        }
    }
    num(stored)
}

fn fill(template: &str, subject: &str) -> String {
    template.replace("{s}", subject)
}

fn choose_headline(
    templates: &[String],
    name: &str,
    contexts: &[String],
    terse: &[String],
    needs_context: bool,
) -> (String, bool, String) {
    let rich = &templates[0];
    for ctx in contexts {
        let text = fill(rich, &format!("{name}{ctx}"));
        if char_len(&text) <= HEAD_TARGET {
            return (text, false, ctx.clone());
        }
    }
    if needs_context {
        let mut steps: Vec<(usize, &[String])> = vec![
            (HEAD_SOFT, contexts),
            (HEAD_LIMIT, contexts),
            (HEAD_LIMIT, terse),
        ];
        if char_len(name) <= 30 {
            steps.push((HEAD_LAST_RESORT, contexts));
            steps.push((HEAD_LAST_RESORT, terse));
        }
        for (limit, opts) in steps {
            for tmpl in templates {
                for ctx in opts {
                    let text = fill(tmpl, &format!("{name}{ctx}"));
                    if char_len(&text) <= limit {
                        return (text, false, ctx.clone());
                    }
                }
            }
        }
    } else if char_len(name) <= SHORT_NAME && name.split_whitespace().count() <= 3 {
        for ctx in contexts {
            let text = fill(rich, &format!("{name}{ctx}"));
            if char_len(&text) <= HEAD_SOFT {
                return (text, false, ctx.clone());
            }
        }
    }

    let base = without_short_form(name);
    let forms: Vec<&str> = if base.is_empty() {
        vec![name]
    } else {
        vec![name, &base]
    };
    for limit in [HEAD_SOFT, HEAD_LIMIT] {
        for tmpl in templates {
            for &form in &forms {
                let text = fill(tmpl, form);
                if char_len(&text) <= limit {
                    return (text, false, String::new());
                }
            }
        }
    }

    let cut_target = if base.is_empty() { name } else { &base };
    let mut best_name = String::new();
    let mut best_tmpl = String::new();
    for tmpl in templates {
        let room = (HEAD_LIMIT as isize) - (char_len(&fill(tmpl, "")) as isize);
        let cut = cut_name(cut_target, room);
        if !cut.is_empty() && (best_name.is_empty() || char_len(&cut) >= char_len(&best_name) + 12)
        {
            best_name = cut;
            best_tmpl = tmpl.clone();
        }
    }
    if !best_name.is_empty() {
        return (fill(&best_tmpl, &best_name), true, String::new());
    }
    let last_tmpl = &templates[templates.len() - 1];
    let room = ((HEAD_LIMIT as isize) - (char_len(&fill(last_tmpl, "")) as isize)).max(12) as usize;
    let fallback = take_chars(name, room).trim_end_matches([' ', ',', '-', '/', '(', '&']);
    (fill(last_tmpl, fallback), true, String::new())
}

fn budget_phrase(department: &str, terr: &str) -> String {
    if department.is_empty() {
        return String::new();
    }
    if !terr.is_empty() && department.starts_with("Ministry of Home Affairs") {
        return format!(
            "the Ministry of Home Affairs budget for {}",
            the_territory(terr)
        );
    }
    static MIN_DEPT: OnceLock<Regex> = OnceLock::new();
    if MIN_DEPT
        .get_or_init(|| Regex::new(r"\A(Ministry|Department)\b").expect("valid"))
        .is_match(department)
        || department.ends_with("Department")
    {
        return format!("the {department} budget");
    }
    format!("the budget for {}", with_article(department))
}

fn place_sentences(
    name: &str,
    parent: &str,
    department: &str,
    terr: &str,
    context: &str,
    cut: bool,
    truncated: bool,
) -> (Vec<String>, Vec<String>) {
    let budget = budget_phrase(department, terr);
    let mut named = Vec::new();
    if cut && !truncated {
        if !parent.is_empty() && !budget.is_empty() {
            named.push(format!(
                "The line is {name}, listed under {parent} in {budget}."
            ));
        }
        if !budget.is_empty() {
            named.push(format!("The line is {name}, in {budget}."));
        }
        named.push(format!("The line is {name}."));
    }
    let has_parent = !parent.is_empty() && context == format!(" under {parent}");
    let has_department = !department.is_empty()
        && (context == format!(" under {}", with_article(department))
            || context == format!(" under {department}"));
    let mut plain = Vec::new();
    if !parent.is_empty() && !budget.is_empty() && !has_parent && !has_department {
        plain.push(format!("The line is listed under {parent} in {budget}."));
    }
    if !budget.is_empty() && !has_department {
        plain.push(format!("The line is in {budget}."));
    }
    if !parent.is_empty() && !has_parent {
        plain.push(format!("The line is listed under {parent}."));
    }
    (named, plain)
}

fn join_nonempty(parts: &[&str]) -> String {
    parts
        .iter()
        .copied()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn choose_brief(
    leads: &[String],
    must: &str,
    optional: &str,
    named: &[String],
    plain: &[String],
    cut: bool,
) -> String {
    for limit in [BRIEF_TARGET, BRIEF_LIMIT] {
        for lead in leads {
            for p in named {
                let text = join_nonempty(&[lead, must, p]);
                if char_len(&text) <= limit {
                    return text;
                }
            }
        }
    }
    let note = if cut { SHORTENED_NOTE } else { "" };
    let extras: Vec<&str> = if optional.is_empty() {
        vec![""]
    } else {
        vec![optional, ""]
    };
    for limit in [BRIEF_TARGET, BRIEF_LIMIT] {
        for p in plain {
            for &extra in &extras {
                let text = join_nonempty(&[&leads[0], must, extra, note, p]);
                if char_len(&text) <= limit {
                    return text;
                }
            }
        }
    }
    for &extra in &extras {
        let text = join_nonempty(&[&leads[0], must, extra, note]);
        if char_len(&text) <= BRIEF_LIMIT {
            return text;
        }
    }
    join_nonempty(&[&leads[0], must])
}

fn is_revised_only(finding: &Value, m: &Map<String, Value>) -> bool {
    let compare = clean_val(m.get("compare")).to_ascii_lowercase();
    let rule = clean_val(finding.get("rule_triggered")).to_ascii_uppercase();
    if compare.starts_with("revised") || rule.starts_with("UB1-RE-") {
        return true;
    }
    if compare.starts_with("actual") || rule.starts_with("UB1-ACTUAL-") {
        return false;
    }
    !m.contains_key("actual") && !m.contains_key("unspent") && m.contains_key("revised_cut_pct")
}

fn positive(value: Option<&Value>) -> Option<f64> {
    num(value).filter(|&n| n > 0.0)
}

fn checked_crore(value: Option<&Value>) -> Result<Option<f64>, ()> {
    match num(value) {
        Some(n) if !n.is_finite() || n.abs() >= MAX_CRORE => Err(()),
        other => Ok(other),
    }
}

fn dedup_vec(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for s in items {
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

fn actual_texts(m: &Map<String, Value>, year: &str) -> Option<(Vec<String>, Vec<String>, String)> {
    let budget = checked_crore(m.get("budget_estimate"))
        .ok()?
        .filter(|&n| n > 0.0);
    let actual = checked_crore(m.get("actual")).ok()?;
    let revised = checked_crore(m.get("revised_estimate")).ok()?;
    let mut unspent = checked_crore(m.get("unspent")).ok()?;
    if let (Some(b), Some(a)) = (budget, actual) {
        unspent = Some(round_to(b - a, 6));
    }
    let pct = share(unspent, budget, m.get("unspent_pct"));
    if actual.is_some_and(|a| a < 0.0) || pct.is_some_and(|p| !p.is_finite() || p <= 0.0) {
        return None;
    }
    let printed = m.get("actual_printed").and_then(Value::as_bool) != Some(false)
        || actual.is_some_and(|a| a != 0.0);
    let in_year = if year.is_empty() {
        String::new()
    } else {
        format!(" in {year}")
    };
    let for_year = if year.is_empty() {
        String::new()
    } else {
        format!(" for {year}")
    };
    let nothing_spent = !printed || actual == Some(0.0);
    let (b_text, a_text, u_text, exact) = figures(
        budget,
        if nothing_spent { None } else { actual },
        if nothing_spent { None } else { unspent },
    );
    let b_round = amount_crore(budget, false);
    let a_round = amount_crore(actual, false);

    let templates = if nothing_spent {
        let verb = if printed { "recorded" } else { "shown" };
        let mut t = Vec::new();
        if !b_round.is_empty() {
            t.push(format!(
                "No spending {verb} on {{s}}{in_year} against a {b_round} budget"
            ));
            t.push(format!(
                "No spending {verb} on {{s}} against a {b_round} budget"
            ));
        }
        t.push(format!("No spending {verb} on {{s}}{in_year}"));
        t.push(format!("No spending {verb} on {{s}}"));
        t
    } else if pct.is_some_and(|p| p >= 99.95) && !a_round.is_empty() && !b_round.is_empty() {
        vec![
            format!("Spending on {{s}} was {a_round} against a {b_round} budget{in_year}"),
            format!("Spending on {{s}} was {a_round} against a {b_round} budget"),
        ]
    } else if !pct_str(pct).is_empty() {
        let ps = pct_str(pct);
        vec![
            format!("Spending on {{s}} was {ps} below budget{in_year}"),
            format!("Spending on {{s}} was {ps} below budget"),
        ]
    } else {
        vec![
            format!("Spending on {{s}} was below budget{in_year}"),
            "Spending on {s} was below budget".to_string(),
        ]
    };

    let mut r_text = match (revised, budget) {
        (Some(r), Some(b)) if r != 0.0 && (r - b).abs() >= 0.005 => {
            let r_exact = exact
                || actual.is_some_and(|a| {
                    let r_shown = if is_whole(r) { r.round() } else { r };
                    let a_shown = if exact || !is_whole(a) { a } else { a.round() };
                    (r > a && r_shown <= a_shown) || (r < a && r_shown >= a_shown)
                });
            amount_crore(Some(r), r_exact)
        }
        _ => String::new(),
    };
    if !r_text.is_empty() && (r_text == b_text || (!exact && r_text == b_round)) {
        r_text.clear();
    }
    let opening = if b_text.is_empty() {
        String::new()
    } else {
        format!("Union Budget papers show {b_text} was budgeted{for_year}")
    };
    let mut leads = Vec::new();
    if opening.is_empty() {
        leads.push(format!(
            "Union Budget papers show spending{for_year} was below the budget estimate."
        ));
    } else if nothing_spent {
        let tail = if !printed {
            "no actual spending is printed for this line"
        } else {
            "the actual spending printed is nil"
        };
        if !r_text.is_empty() {
            leads.push(format!("{opening}, later revised to {r_text}, and {tail}."));
        }
        leads.push(format!("{opening} and {tail}."));
    } else if !a_text.is_empty() {
        let spent = format!("{a_text} was spent");
        let gap = if u_text.is_empty() {
            String::new()
        } else {
            format!(", {u_text} below the budget")
        };
        if !r_text.is_empty() {
            leads.push(format!("{opening}, revised to {r_text}, and {spent}{gap}."));
            leads.push(format!("{opening}, revised to {r_text}, and {spent}."));
        }
        leads.push(format!("{opening} and {spent}{gap}."));
        leads.push(format!("{opening} and {spent}."));
    } else {
        leads.push(format!("{opening}."));
    }

    let caveat = if clean_val(m.get("link")).eq_ignore_ascii_case("name") {
        NAME_MATCH_NOTE.to_string()
    } else {
        String::new()
    };
    Some((dedup_vec(templates), dedup_vec(leads), caveat))
}

fn revised_texts(m: &Map<String, Value>, year: &str) -> Option<(Vec<String>, Vec<String>, String)> {
    let budget = checked_crore(m.get("budget_estimate"))
        .ok()?
        .filter(|&n| n > 0.0);
    let revised = checked_crore(m.get("revised_estimate")).ok()?;
    let mut cut = checked_crore(m.get("revised_cut")).ok()?;
    if let (Some(b), Some(r)) = (budget, revised) {
        cut = Some(round_to(b - r, 6));
    }
    let pct = share(cut, budget, m.get("revised_cut_pct"));
    if revised.is_some_and(|r| r < 0.0) || pct.is_some_and(|p| !p.is_finite() || p <= 0.0) {
        return None;
    }
    let printed = m.get("revised_printed").and_then(Value::as_bool) != Some(false)
        || revised.is_some_and(|r| r != 0.0);
    let with_year = if year.is_empty() {
        "Budget".to_string()
    } else {
        format!("{year} budget")
    };
    let for_year = if year.is_empty() {
        String::new()
    } else {
        format!(" for {year}")
    };
    let nil = !printed || revised == Some(0.0);
    let (b_text, r_text, c_text, _exact) = figures(
        budget,
        if nil { None } else { revised },
        if nil { None } else { cut },
    );
    let b_round = amount_crore(budget, false);
    let r_round = amount_crore(revised, false);

    let templates = if !printed {
        let no_est = if year.is_empty() {
            "No revised estimate shown for {s}".to_string()
        } else {
            format!("No {year} revised estimate shown for {{s}}")
        };
        let mut t = Vec::new();
        if !b_round.is_empty() {
            t.push(format!("{no_est} against a {b_round} budget"));
        }
        t.push(no_est);
        t.push("No revised estimate shown for {s}".to_string());
        t
    } else if revised == Some(0.0) && !b_round.is_empty() {
        vec![
            format!("{with_year} for {{s}} was revised from {b_round} to nil"),
            format!("{with_year} for {{s}} was revised to nil"),
            "Budget for {s} was revised to nil".to_string(),
        ]
    } else if pct.is_some_and(|p| p >= 99.95) && !r_round.is_empty() && !b_round.is_empty() {
        vec![
            format!("{with_year} for {{s}} was revised from {b_round} to {r_round}"),
            format!("{with_year} for {{s}} was revised to {r_round}"),
            format!("Budget for {{s}} was revised to {r_round}"),
        ]
    } else if !pct_str(pct).is_empty() {
        let ps = pct_str(pct);
        vec![
            format!("{with_year} for {{s}} was revised down by {ps}"),
            format!("Budget for {{s}} was revised down by {ps}"),
        ]
    } else {
        vec![
            format!("{with_year} for {{s}} was revised down"),
            "Budget for {s} was revised down".to_string(),
        ]
    };

    let opening = if b_text.is_empty() {
        String::new()
    } else {
        format!("Union Budget papers show {b_text} was budgeted{for_year}")
    };
    let leads = if opening.is_empty() {
        vec![format!(
            "Union Budget papers show the revised estimate{for_year} was below the budget estimate."
        )]
    } else if !printed {
        vec![format!(
            "{opening} and no revised estimate is printed for this line."
        )]
    } else if revised == Some(0.0) {
        vec![format!(
            "{opening} and the revised estimate printed is nil."
        )]
    } else if !r_text.is_empty() {
        let gap = if c_text.is_empty() {
            String::new()
        } else {
            format!(", {c_text} lower")
        };
        vec![
            format!("{opening} and the estimate was later revised to {r_text}{gap}."),
            format!("{opening} and the estimate was later revised to {r_text}."),
        ]
    } else {
        vec![format!("{opening}.")]
    };
    Some((dedup_vec(templates), dedup_vec(leads), String::new()))
}

/// Render `(headline, brief)` for one UB1 finding.
pub fn render(finding: &Value) -> (String, String) {
    let Some(m) = metrics(finding) else {
        return (String::new(), String::new());
    };
    let (parts, department, truncated) = split_entity(finding);
    if parts.is_empty() {
        return (String::new(), String::new());
    }
    if ["budget_estimate", "unspent_pct", "revised_cut_pct"]
        .iter()
        .all(|k| positive(m.get(*k)).is_none())
    {
        return (String::new(), String::new());
    }
    static YR_RE: OnceLock<Regex> = OnceLock::new();
    let fy_raw = fiscal_year(finding);
    let year = if YR_RE
        .get_or_init(|| Regex::new(r"\A[0-9]{4}-[0-9]{2,4}\z").expect("valid"))
        .is_match(&fy_raw)
    {
        fy_raw
    } else {
        String::new()
    };

    let revised_only = is_revised_only(finding, m);
    let Some((templates, leads, caveat)) = (if revised_only {
        revised_texts(m, &year)
    } else {
        actual_texts(m, &year)
    }) else {
        return (String::new(), String::new());
    };

    let mut name = parts[parts.len() - 1].clone();
    let mut parent = if parts.len() > 1 {
        parts[parts.len() - 2].clone()
    } else {
        String::new()
    };
    let terr = territory(&department);
    if !terr.is_empty() {
        let suffix = format!(" - {}", terr.to_ascii_lowercase());
        if name.to_ascii_lowercase().ends_with(&suffix) {
            let cut_len = name.len().saturating_sub(terr.len() + 3);
            let trimmed = name[..cut_len].trim_end();
            if !trimmed.is_empty() {
                name = trimmed.to_string();
            }
        }
    }
    if !parent.is_empty() && is_place_only(&name) && terr.is_empty() {
        name = format!("{parent} - {name}");
        parent.clear();
    }

    let (contexts, terse) = context_options(&name, &parent, &department, terr);
    let needs_context = !terr.is_empty() || is_generic(&name);
    let (headline, cut, context) =
        choose_headline(&templates, &name, &contexts, &terse, needs_context);
    let (named, plain) =
        place_sentences(&name, &parent, &department, terr, &context, cut, truncated);
    let brief = choose_brief(
        &leads,
        &caveat,
        if revised_only { NO_ACTUALS_NOTE } else { "" },
        &named,
        &plain,
        cut,
    );
    if !scan_forbidden_terms(&format!("{headline} {brief}")).is_empty() {
        return (String::new(), String::new());
    }
    (headline, brief)
}
