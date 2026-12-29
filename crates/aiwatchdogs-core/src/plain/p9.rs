//! P9 plain-language writer: government exams delayed, postponed, moved, cancelled, or re-run.
//!
//! Preserves multi-group parentheticals like `(Prelims) and (Mains)` and enforces
//! `_CAUTION` + BNS Sec 356 neutrality guards across both `_special` and standard paths.

use std::sync::OnceLock;

use regex::{Captures, Regex};
use serde_json::{Map, Value};

use crate::plain::common::{
    cap_first, capitalize_word, char_len, clean_str, collapse_repeated_words, fmt_date,
    fmt_date_str, fmt_days_f64, fmt_num_f64, metrics, num, parse_date, take_chars,
};
use crate::safety::scan_forbidden_terms;

const HEAD_SOFT: usize = 100;
const HEAD_HARD: usize = 110;
const BRIEF_SOFT: usize = 250;

const SHORT_UPPER_WORDS: &[&str] = &[
    "male", "female", "post", "posts", "test", "list", "the", "and", "for", "of", "to", "in", "on",
    "at", "by", "no", "cat", "advt", "date", "exam", "held", "with", "from", "against", "group",
    "notice",
];

const COMMON_WORDS: &[&str] = &[
    "absence",
    "access",
    "across",
    "action",
    "addendum",
    "addition",
    "additional",
    "advanced",
    "admission",
    "admissions",
    "admit",
    "admitted",
    "advertisement",
    "advertisements",
    "advisory",
    "affected",
    "affiliated",
    "affiliation",
    "against",
    "allocation",
    "allowed",
    "amendment",
    "and",
    "annexure",
    "announcement",
    "annual",
    "answer",
    "appeals",
    "appointment",
    "appointments",
    "approval",
    "approved",
    "attacks",
    "attending",
    "audit",
    "backlog",
    "bar",
    "barcode",
    "barred",
    "based",
    "before",
    "both",
    "bound",
    "cadre",
    "calendar",
    "cancellation",
    "cancelled",
    "candidate",
    "candidates",
    "cap",
    "card",
    "category",
    "centre",
    "centres",
    "certificate",
    "challenge",
    "change",
    "cities",
    "city",
    "clash",
    "code",
    "codes",
    "compliance",
    "conduct",
    "conducting",
    "confirmation",
    "consolidated",
    "constraints",
    "continuation",
    "continued",
    "controversy",
    "coordinated",
    "copies",
    "copying",
    "correction",
    "corrigendum",
    "counselling",
    "course",
    "cover",
    "cut",
    "cyber",
    "cycle",
    "data",
    "dated",
    "dates",
    "day",
    "deadline",
    "declaration",
    "deferment",
    "deferral",
    "deferred",
    "deficit",
    "delay",
    "delayed",
    "denied",
    "despite",
    "direct",
    "direction",
    "directives",
    "disaffiliated",
    "disclosure",
    "discontinued",
    "disruptions",
    "document",
    "documents",
    "down",
    "downgraded",
    "draft",
    "drive",
    "dropped",
    "edit",
    "eligible",
    "enquiry",
    "entry",
    "evaluation",
    "exam",
    "examination",
    "examinations",
    "exams",
    "exempting",
    "exemption",
    "expanding",
    "extended",
    "extending",
    "extension",
    "extra",
    "faculty",
    "fee",
    "filling",
    "final",
    "first",
    "flood",
    "for",
    "format",
    "four",
    "framework",
    "friction",
    "from",
    "further",
    "gap",
    "glitch",
    "grievance",
    "grievances",
    "guidelines",
    "hall",
    "halting",
    "heavy",
    "held",
    "historical",
    "hold",
    "hybrid",
    "implementation",
    "important",
    "in",
    "inclusion",
    "inconsistencies",
    "infrastructure",
    "initial",
    "inspection",
    "integration",
    "integrity",
    "interview",
    "judgment",
    "judicial",
    "jump",
    "jurisdiction",
    "key",
    "keys",
    "knowledge",
    "last",
    "lateral",
    "launched",
    "leak",
    "level",
    "levy",
    "linkage",
    "list",
    "lowering",
    "main",
    "mains",
    "mandating",
    "mandatory",
    "matrix",
    "measurement",
    "mid",
    "minute",
    "missing",
    "mode",
    "modified",
    "module",
    "month",
    "months",
    "multi",
    "multiple",
    "nationwide",
    "new",
    "no",
    "non",
    "notice",
    "notification",
    "of",
    "off",
    "official",
    "officials",
    "omission",
    "on",
    "online",
    "optional",
    "order",
    "ordered",
    "orders",
    "other",
    "over",
    "overhaul",
    "overhauled",
    "pan",
    "paper",
    "papers",
    "part",
    "peak",
    "pen",
    "pending",
    "per",
    "percentile",
    "personal",
    "petition",
    "petitioners",
    "phase",
    "physical",
    "placed",
    "policy",
    "portal",
    "post",
    "postponed",
    "postponement",
    "posts",
    "practical",
    "pre",
    "prelim",
    "preliminary",
    "prelims",
    "preparedness",
    "preponed",
    "procedure",
    "proceedings",
    "process",
    "processed",
    "promised",
    "proposal",
    "provisional",
    "provisionally",
    "put",
    "qualifying",
    "question",
    "quota",
    "rain",
    "rank",
    "re",
    "readvertisement",
    "reappearing",
    "recruitment",
    "reduction",
    "refund",
    "region",
    "regional",
    "registered",
    "registrants",
    "registration",
    "regular",
    "reintroduction",
    "release",
    "released",
    "relocation",
    "removal",
    "reopened",
    "reopening",
    "replacing",
    "reports",
    "representations",
    "requests",
    "requirement",
    "reschedule",
    "rescheduled",
    "rescheduling",
    "reservation",
    "reserve",
    "reserved",
    "residual",
    "restart",
    "result",
    "results",
    "retest",
    "review",
    "revised",
    "revision",
    "rolling",
    "round",
    "rule",
    "rules",
    "sanctioned",
    "scanned",
    "schedule",
    "scheduled",
    "schools",
    "screening",
    "scrutiny",
    "sealed",
    "seat",
    "seats",
    "second",
    "secondary",
    "section",
    "security",
    "select",
    "selected",
    "selection",
    "selections",
    "senior",
    "sequence",
    "session",
    "share",
    "shift",
    "shifts",
    "shortfall",
    "shortlist",
    "shortlisted",
    "single",
    "skill",
    "slot",
    "snowfall",
    "special",
    "specific",
    "sponsoring",
    "sports",
    "spot",
    "stage",
    "staged",
    "standing",
    "statutory",
    "still",
    "stray",
    "student",
    "subject",
    "supplementary",
    "suspension",
    "swapped",
    "syllabus",
    "system",
    "systemic",
    "table",
    "teaching",
    "technical",
    "tenure",
    "test",
    "testing",
    "the",
    "timeline",
    "to",
    "tracking",
    "transition",
    "two",
    "typing",
    "under",
    "unfilled",
    "update",
    "updates",
    "upload",
    "upto",
    "vacancies",
    "vacancy",
    "vacant",
    "verification",
    "week",
    "window",
    "winter",
    "wise",
    "with",
    "withheld",
    "without",
    "written",
    "year",
    "zero",
];

fn reason_label(key: &str) -> Option<&'static str> {
    match key {
        "judicial_or_policy_review" => Some("court order or policy review"),
        "technical_or_cbt_glitch" => Some("technical or computer-based test glitch"),
        "election_or_calendar_clash" => Some("election schedule or calendar clash"),
        "weather_or_disaster" => Some("severe weather or natural disaster"),
        "paper_integrity_compromise" => Some("question paper security"),
        _ => None,
    }
}

fn generic_stage_noun(low: &str) -> Option<&'static str> {
    match low {
        "recruitment examination" | "scheduled cycle" => Some("exam"),
        "preliminary examination" => Some("preliminary exam"),
        "mains written examination" => Some("mains exam"),
        "written examination" => Some("written exam"),
        "interview / viva-voce" => Some("interview"),
        "physical measurement / screening test" => Some("physical or screening test"),
        "screening test" => Some("screening test"),
        "skill / typing test" => Some("skill test"),
        "computer-based recruitment test" => Some("computer-based test"),
        "subject knowledge test" => Some("subject knowledge test"),
        "document verification / scrutiny" => Some("document verification"),
        _ => None,
    }
}

fn generic_stage_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A(.+?)\s*(?:\((\d{4})\))?\z").expect("valid"))
}

fn cycle_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\A((?:[A-Z][a-z]+ )?\d{4}(?:[–-]\d{2,4})?) Cycle\b(.*)\z").expect("valid")
    })
}

fn event_word_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)cancel|postpon|reschedul|delay|defer|withheld|withhold|re-?conduct|re-?test|re-?exam|glitch|corrigendum|extended|extension|revis|preponed|dropped|discontinu|suspen|swapped|change|shift|held in",
        )
        .expect("valid")
    })
}

fn garbage_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"ADDENDUM_|Download|[%<>|]|__|\.pdf\b|\[\d+\]|\b(?:IAS|IPS|Secretary|Secy|Controller|Coniroller)\b",
        )
        .expect("valid")
    })
}

fn notice_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\A(?:public\s+)?(?:notice|notification|corrigendum|addendum|announcement|declaration|revised?|final|syllabus|eligibility list|conducting|cancellation|supplementary|omr|schedule|result|important)\b",
        )
        .expect("valid")
    })
}

fn post_of_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\bposts?\s+of|\(P[MS]T\)\s+(?:of|for))\s+(?:the\s+)?(.+)\z")
            .expect("valid")
    })
}

fn post_tail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\s*(?:\(Advt|\bagainst\b|\bvide\b|\bin compliance\b|\bunder\b|\balong\s?with\b|,\s*Cat\b|\bCat\.? No\b|\bin the\b|\bin\s+[A-Z]|\bof\s+[A-Z][a-z]+\s+Department\b|\bfor\s+Rest\b|\bheld on\b|\bdated\b|\.\s).*\z",
        )
        .expect("valid")
    })
}

fn advt_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\AAdvt\.?\s*No\.?\s*[\w/.-]+(?:\s+of\s+\d{4})?\s*[-–—:]\s*")
            .expect("valid")
    })
}

fn trailing_notice_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\s*[-–,&]?\s*\(?\b(?:final|revised|supplementary|provisional|measurement)?\s*(?:answer keys?(?: challenge)?|viva[ -]voce|results?|notifications?|corrigendum|addendum|notice|rankings?)\b\)?)+\s*\z",
        )
        .expect("valid")
    })
}

fn advt_paren_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\s*\((?:Advt|Notif|GoAP)[^)]*\)?").expect("valid"))
}

fn paren_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s*\([^()]*\)").expect("valid"))
}

fn bracket_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[([^\[\]]{2,24})\]").expect("valid"))
}

fn iso_date_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d{4}-\d{2}-\d{2}\b").expect("valid"))
}

fn dot_date_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d{2}\.\d{2}\.\d{4}\b").expect("valid"))
}

fn caution_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)alleg|irregularit|arrest|malpractice|illegal|unfair means|cheat|copying|leak|accus")
            .expect("valid")
    })
}

fn text_val(value: Option<&Value>) -> String {
    let raw = match value {
        Some(Value::String(s)) => clean_str(s),
        Some(Value::Number(n)) => clean_str(&n.to_string()),
        _ => return String::new(),
    };
    static FIX_HARYANA: OnceLock<Regex> = OnceLock::new();
    static FIX_INTERVIEW: OnceLock<Regex> = OnceLock::new();
    static FIX_COLLEGE: OnceLock<Regex> = OnceLock::new();
    static FIX_CORRIG: OnceLock<Regex> = OnceLock::new();
    let s = FIX_HARYANA
        .get_or_init(|| Regex::new(r"\bIlaryana\b").expect("valid"))
        .replace_all(&raw, "Haryana");
    let s = FIX_INTERVIEW
        .get_or_init(|| Regex::new(r"(?i)\bInteview\b").expect("valid"))
        .replace_all(&s, "Interview");
    let s = FIX_COLLEGE
        .get_or_init(|| Regex::new(r"(?i)\bcoltege\b").expect("valid"))
        .replace_all(&s, "college");
    let s = FIX_CORRIG
        .get_or_init(|| Regex::new(r"(?i)\bCORRIGEN\w?UM\b").expect("valid"))
        .replace_all(&s, "Corrigendum");
    collapse_repeated_words(&s, 1, false, false)
}

fn days_opt(value: Option<&Value>) -> Option<i64> {
    let n = num(value)?;
    let rounded = n.round();
    if !rounded.is_finite() || !(1.0..=1_000_000.0).contains(&rounded) {
        None
    } else {
        Some(rounded as i64)
    }
}

fn count_str(raw: &str) -> Option<String> {
    let cleaned = raw.replace(',', "");
    let n = cleaned.trim().parse::<f64>().ok()?;
    if !n.is_finite() || !(0.0..1e15).contains(&n) {
        return None;
    }
    let formatted = fmt_num_f64(n, 0);
    if formatted.is_empty() {
        None
    } else {
        Some(formatted)
    }
}

fn plural(count_text: &str, singular: &str, plural_word: &str) -> String {
    format!(
        "{count_text} {}",
        if count_text == "1" {
            singular
        } else {
            plural_word
        }
    )
}

fn fix_caps(text: &str) -> String {
    let letters: Vec<char> = text.chars().filter(|c| c.is_alphabetic()).collect();
    if text.split_whitespace().count() < 4 || letters.is_empty() {
        return text.to_string();
    }
    let upper_cnt = letters.iter().filter(|c| c.is_uppercase()).count();
    if (upper_cnt as f64) / (letters.len() as f64) < 0.75 {
        return text.to_string();
    }
    let out = text
        .split(' ')
        .map(|word| {
            let core = word.trim_matches(['(', ')', '.', ',', '&', '/', '-']);
            let core_upper = !core.is_empty()
                && core.chars().any(char::is_alphabetic)
                && core
                    .chars()
                    .filter(|c| c.is_alphabetic())
                    .all(char::is_uppercase);
            if !core_upper {
                word.to_string()
            } else if SHORT_UPPER_WORDS.contains(&core.to_ascii_lowercase().as_str()) {
                let low = core.to_ascii_lowercase();
                if low == "group" || low == "notice" {
                    capitalize_word(word)
                } else {
                    word.to_lowercase()
                }
            } else if char_len(core) >= 5 && core.chars().all(char::is_alphabetic) {
                capitalize_word(word)
            } else {
                word.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    cap_first(&out)
}

fn sentence_case(text: &str) -> String {
    static WORD_RE: OnceLock<Regex> = OnceLock::new();
    WORD_RE
        .get_or_init(|| Regex::new(r"\b[A-Z][a-z]+\b").expect("valid"))
        .replace_all(text, |caps: &Captures<'_>| {
            let word = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            if COMMON_WORDS.contains(&word.to_ascii_lowercase().as_str()) {
                word.to_lowercase()
            } else {
                word.to_string()
            }
        })
        .into_owned()
}

fn tidy(text: &str) -> String {
    static PLUS_D: OnceLock<Regex> = OnceLock::new();
    static EM_DASH: OnceLock<Regex> = OnceLock::new();
    static SP_COMMA: OnceLock<Regex> = OnceLock::new();
    static DBL_COMMA: OnceLock<Regex> = OnceLock::new();

    let s = PLUS_D
        .get_or_init(|| Regex::new(r"\s*\(\+\d+d\)").expect("valid"))
        .replace_all(text, "")
        .replace("->", "to")
        .replace('→', "to");
    let s = EM_DASH
        .get_or_init(|| Regex::new(r"\s+[—–]\s+").expect("valid"))
        .replace_all(&s, ", ")
        .replace('—', ", ")
        .replace(';', ",");
    let s = SP_COMMA
        .get_or_init(|| Regex::new(r"\s+,").expect("valid"))
        .replace_all(&s, ",");
    let s = DBL_COMMA
        .get_or_init(|| Regex::new(r",\s*,").expect("valid"))
        .replace_all(&s, ",");
    clean_str(&s)
}

fn who_label(authority: &str) -> String {
    static SPLIT_AUTH: OnceLock<Regex> = OnceLock::new();
    let name = SPLIT_AUTH
        .get_or_init(|| Regex::new(r"\s+(?:&|/)\s+|,\s").expect("valid"))
        .split(authority)
        .next()
        .unwrap_or("")
        .trim();
    static ABBR_RE: OnceLock<Regex> = OnceLock::new();
    let abbr = ABBR_RE
        .get_or_init(|| Regex::new(r"\(([A-Za-z][A-Za-z .-]{1,14})\)").expect("valid"))
        .captures(name)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().split(' ').next())
        .unwrap_or("");
    let bare = clean_str(&paren_re().replace_all(name, ""));
    if let Some(prefix) = bare.strip_suffix(" Public Service Commission") {
        if !prefix.is_empty() && prefix != "Union" {
            return format!("{prefix} PSC");
        }
    }
    if let Some(prefix) = bare.strip_suffix(" Staff Selection Commission") {
        if !prefix.is_empty() {
            return format!("{prefix} SSC");
        }
    }
    let abbr_upper = !abbr.is_empty()
        && abbr.chars().any(char::is_alphabetic)
        && abbr
            .chars()
            .filter(|c| c.is_alphabetic())
            .all(char::is_uppercase);
    if !abbr.is_empty() && (char_len(&bare) > 30 || abbr_upper) {
        return abbr.to_string();
    }
    if char_len(&bare) <= 40 {
        bare
    } else {
        String::new()
    }
}

fn authority_phrase(authority: &str) -> String {
    if authority.is_empty() || authority.contains(['&', '/', ',']) {
        return String::new();
    }
    let bare = clean_str(&paren_re().replace_all(authority, ""));
    let first = bare.split(' ').next().unwrap_or("");
    let first_upper = !first.is_empty()
        && first.chars().any(char::is_alphabetic)
        && first
            .chars()
            .filter(|c| c.is_alphabetic())
            .all(char::is_uppercase);
    if bare.is_empty() || char_len(&bare) > 50 || first_upper {
        return String::new();
    }
    format!(" from the {bare}")
}

fn balanced(text: &str) -> String {
    let opens = text.matches('(').count();
    let closes = text.matches(')').count();
    if opens > closes {
        if let Some(idx) = text.rfind('(') {
            return clean_str(&text[..idx]);
        }
    } else if closes > opens {
        let mut depth = 0usize;
        let mut kept = String::with_capacity(text.len());
        for ch in text.chars() {
            if ch == '(' {
                depth += 1;
                kept.push(ch);
            } else if ch == ')' {
                if depth > 0 {
                    depth -= 1;
                    kept.push(ch);
                }
            } else {
                kept.push(ch);
            }
        }
        return clean_str(&kept);
    }
    clean_str(text)
}

/// Strip a single enclosing pair of parens ONLY when index 0 matches the final character.
/// Preserves multi-group strings such as `"(Prelims) and (Mains)"`.
pub fn unwrap_outer_parens(text: &str) -> &str {
    if text.len() >= 2 && text.starts_with('(') && text.ends_with(')') {
        let mut depth = 0usize;
        for (idx, ch) in text.char_indices() {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth = depth.saturating_sub(1);
                if depth == 0 && idx + ch.len_utf8() < text.len() {
                    return text;
                }
            }
        }
        if depth == 0 {
            return &text[1..text.len() - 1];
        }
    }
    text
}

fn exam_label(exam_name: &str, authority: &str, who: &str) -> String {
    let mut name = exam_name
        .trim_matches([' ', '|', '>', '"', '\''])
        .to_string();
    if name.is_empty() || garbage_re().is_match(&name) {
        return String::new();
    }
    static INVITED_RE: OnceLock<Regex> = OnceLock::new();
    if let Some(caps) = INVITED_RE
        .get_or_init(|| Regex::new(r"had invited applications .*? in (.+)\z").expect("valid"))
        .captures(&name)
    {
        if let Some(m) = caps.get(1) {
            name = m.as_str().to_string();
        }
    }
    for caps in bracket_re().captures_iter(&name) {
        if let Some(m) = caps.get(1) {
            let inner = m.as_str().trim();
            let upper = inner.to_ascii_uppercase();
            if upper.starts_with("REDACTED_") || upper == "REDACTED" {
                continue;
            }
            return inner.to_string();
        }
    }
    static REDACTED_BRACKET_RE: OnceLock<Regex> = OnceLock::new();
    name = REDACTED_BRACKET_RE
        .get_or_init(|| Regex::new(r"(?i)\s*\[REDACTED(?:_[A-Z_]+)?\]\s*").expect("valid"))
        .replace_all(&name, " ")
        .trim()
        .to_string();
    name = advt_prefix_re().replace(&name, "").into_owned();
    if let Some(caps) = post_of_re().captures(&name) {
        if notice_start_re().is_match(&name) || char_len(&name) > 60 {
            let p1 = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            name = post_tail_re().replace(p1, "").into_owned();
        }
    }
    name = advt_paren_re().replace_all(&name, "").into_owned();
    static TRAIL_POST: OnceLock<Regex> = OnceLock::new();
    name = TRAIL_POST
        .get_or_init(|| {
            Regex::new(r"(?i)\s+(?:notified|is given|postponed|uploaded on .*|against Advt.*)\z")
                .expect("valid")
        })
        .replace(&name, "")
        .into_owned();
    static RESULT_OF: OnceLock<Regex> = OnceLock::new();
    name = RESULT_OF
        .get_or_init(|| Regex::new(r"(?i)\A(?:final\s+)?result of (?:the\s+)?").expect("valid"))
        .replace(&name, "")
        .into_owned();
    static TRAIL_UNDERSCORE: OnceLock<Regex> = OnceLock::new();
    name = TRAIL_UNDERSCORE
        .get_or_init(|| Regex::new(r"_\S*\z").expect("valid"))
        .replace(&name, "")
        .into_owned();
    name = trailing_notice_re()
        .replace(&balanced(&name), "")
        .into_owned();
    name = fix_caps(&tidy(&name));
    static LONG_PAREN: OnceLock<Regex> = OnceLock::new();
    name = LONG_PAREN
        .get_or_init(|| Regex::new(r"\s*\([^()]{26,}\)").expect("valid"))
        .replace_all(&name, "")
        .into_owned();
    name = clean_str(&name);

    if char_len(&name) > 55 && !name.contains("in the subject of") {
        // Split on ` in ` followed by `the [A-Z]` or `[A-Z]`
        static IN_CAP: OnceLock<Regex> = OnceLock::new();
        if let Some(m) = IN_CAP
            .get_or_init(|| Regex::new(r"\s+in\s+(?:the\s+)?[A-Z]").expect("valid"))
            .find(&name)
        {
            let head = &name[..m.start()];
            if char_len(head) >= 10 {
                name = head.to_string();
            }
        }
    }

    static ROMAN_LEAD: OnceLock<Regex> = OnceLock::new();
    if ROMAN_LEAD
        .get_or_init(|| Regex::new(r"\A[IVX]{1,4}\b").expect("valid"))
        .is_match(&name)
        || (name.contains('/') && !name.chars().any(|c| c.is_ascii_lowercase()))
    {
        return String::new();
    }
    if name.is_empty() || char_len(&name) > 70 || notice_start_re().is_match(&name) {
        return String::new();
    }
    if !name.contains(' ') && char_len(&name) > 14 {
        return String::new();
    }
    let auth_bare = clean_str(&paren_re().replace_all(authority, ""));
    if !auth_bare.is_empty()
        && name
            .to_ascii_lowercase()
            .starts_with(&auth_bare.to_ascii_lowercase())
    {
        let rest = &name[auth_bare.len()..];
        static EXAM_FILL: OnceLock<Regex> = OnceLock::new();
        let rem = EXAM_FILL
            .get_or_init(|| Regex::new(r"(?i)\(?\d{4}\)?|examination|exam|\s").expect("valid"))
            .replace_all(rest, "");
        if rem.is_empty() {
            return String::new();
        }
    }
    static AUTH_ABBR: OnceLock<Regex> = OnceLock::new();
    if let Some(caps) = AUTH_ABBR
        .get_or_init(|| Regex::new(r"\(([A-Z]{2,10})\b[^)]*\)").expect("valid"))
        .captures(authority)
    {
        let abbr = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        if abbr != who {
            let p1 = format!("{abbr} ");
            let p2 = format!("{abbr}'s ");
            if name.starts_with(&p1) || name.starts_with(&p2) {
                if let Some((_, rest)) = name.split_once(' ') {
                    name = rest.to_string();
                }
            }
        }
    }
    let alpha_count = name.chars().filter(|c| c.is_ascii_alphabetic()).count();
    if alpha_count < 3 {
        return String::new();
    }
    name
}

fn contains_word_ci(haystack: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let h = haystack.to_ascii_lowercase();
    let w = word.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = h[pos..].find(&w) {
        let start = pos + rel;
        let end = start + w.len();
        let left_ok = !h[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let right_ok = !h[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if left_ok && right_ok {
            return true;
        }
        let step = h[start..].chars().next().map_or(1, char::len_utf8);
        pos = start + step;
    }
    false
}

fn contains_word_cs(haystack: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let mut pos = 0usize;
    while let Some(rel) = haystack[pos..].find(word) {
        let start = pos + rel;
        let end = start + word.len();
        let left_ok = !haystack[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let right_ok = !haystack[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if left_ok && right_ok {
            return true;
        }
        let step = haystack[start..].chars().next().map_or(1, char::len_utf8);
        pos = start + step;
    }
    false
}

fn needs_who(label: &str, who: &str, authority: &str) -> bool {
    if who.is_empty() {
        return false;
    }
    if contains_word_ci(label, who) {
        return false;
    }
    static AUTH_ABBR: OnceLock<Regex> = OnceLock::new();
    if let Some(caps) = AUTH_ABBR
        .get_or_init(|| Regex::new(r"\(([A-Z]{2,10})\b").expect("valid"))
        .captures(authority)
    {
        if let Some(m) = caps.get(1) {
            if contains_word_cs(label, m.as_str()) {
                return false;
            }
        }
    }
    let first = who.split(' ').next().unwrap_or("");
    !label.starts_with(&format!("{first} "))
}

fn shorter(desc: &str) -> Vec<String> {
    let mut out = vec![
        desc.to_string(),
        clean_str(&paren_re().replace_all(desc, "")),
    ];
    for sep in [" per ", ", ", " & "] {
        let base = out.last().cloned().unwrap_or_default();
        let head = base.split(sep).next().unwrap_or("");
        if char_len(head) >= 18 {
            out.push(head.to_string());
        }
    }
    let mut seen = Vec::new();
    for item in out {
        if !item.is_empty() && !seen.contains(&item) {
            seen.push(item);
        }
    }
    seen
}

fn fresh(desc: &str, label: &str) -> String {
    let mut parts: Vec<&str> = desc.split(", ").collect();
    let plain = format!(
        "{} {}",
        paren_re().replace_all(label, "").to_ascii_lowercase(),
        label.to_ascii_lowercase()
    );
    while parts.len() > 1 {
        let p0 = paren_re()
            .replace_all(parts[0], "")
            .trim()
            .to_ascii_lowercase();
        if plain.contains(&p0) {
            parts.remove(0);
        } else {
            break;
        }
    }
    parts.join(", ")
}

fn join_nonempty(parts: &[&str]) -> String {
    parts
        .iter()
        .copied()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn fit(candidates: &[String]) -> String {
    let usable: Vec<String> = candidates
        .iter()
        .map(|c| balanced(&clean_str(c)))
        .filter(|c| !c.is_empty())
        .collect();
    for limit in [HEAD_SOFT, HEAD_HARD] {
        for cand in &usable {
            if char_len(cand) <= limit {
                return cand.clone();
            }
        }
    }
    String::new()
}

fn verb_headline(
    who: &str,
    core: &str,
    named: bool,
    dtype: &str,
    days: Option<i64>,
    templated: bool,
) -> String {
    let article = if named { "the" } else { "a" };
    let span = days
        .map(|d| format!(" by {}", fmt_days_f64(d as f64)))
        .unwrap_or_default();
    let subject = join_nonempty(&[who, core]);
    match dtype {
        "delayed" => {
            if days.is_some() {
                format!("{subject} delayed{span}")
            } else if !who.is_empty() {
                format!("{who} issued a revision notice for {article} {core}")
            } else {
                format!("{core}: delay or revision on record")
            }
        }
        "postponed" => format!("{subject} postponed{span}"),
        "rescheduled" => format!("{subject} rescheduled{span}"),
        "cancelled_before_conduct" => format!("{subject} cancelled before being held"),
        "cancelled_after_conduct" => format!("{subject} cancelled after candidates had sat it"),
        "partial_reexam_or_glitch" => {
            if templated && !who.is_empty() {
                format!("{who} notified a partial re-test or special chance for {article} {core}")
            } else {
                format!("{subject} had a partial re-exam or glitch")
            }
        }
        _ => format!("{subject}: change on record"),
    }
}

fn source_info(m: &Map<String, Value>) -> (&'static str, String) {
    let ref_s = {
        let a = text_val(m.get("outcome_document_ref"));
        if a.is_empty() {
            text_val(m.get("schedule_document_ref"))
        } else {
            a
        }
    };
    let low = ref_s.to_ascii_lowercase();
    let kind = if low.contains("lok sabha") {
        "A Lok Sabha reply"
    } else if low.contains("rajya sabha") {
        "A Rajya Sabha reply"
    } else if low.contains("press release") {
        "A press release"
    } else if low.contains("cancellation notice") {
        "A cancellation notice"
    } else if low.contains("corrigendum") {
        "A corrigendum"
    } else if low.contains("public notice") {
        "A public notice"
    } else if low.contains("write-up") {
        "A result notice"
    } else {
        "An official notice"
    };
    static DATE_RE: OnceLock<Regex> = OnceLock::new();
    let mut when = DATE_RE
        .get_or_init(|| Regex::new(r"\b(\d{2}\.\d{2}\.\d{4}|\d{4}-\d{2}-\d{2})\b").expect("valid"))
        .captures(&ref_s)
        .and_then(|c| c.get(1))
        .map(|d| fmt_date_str(d.as_str()))
        .unwrap_or_default();
    if when.is_empty() {
        static SPELLED_RE: OnceLock<Regex> = OnceLock::new();
        if let Some(caps) = SPELLED_RE
            .get_or_init(|| {
                Regex::new(r"dated (\d{1,2}) ([A-Z][a-z]{2})[a-z]* (\d{4})").expect("valid")
            })
            .captures(&ref_s)
        {
            if let (Some(d), Some(mo), Some(yr)) = (caps.get(1), caps.get(2), caps.get(3)) {
                if let Ok(day) = d.as_str().parse::<u32>() {
                    when = format!("{day} {} {}", mo.as_str(), yr.as_str());
                }
            }
        }
    }
    (kind, when)
}

fn dated_source(kind: &str, when: &str) -> String {
    if when.is_empty() {
        kind.to_string()
    } else {
        format!("{kind} dated {when}")
    }
}

fn special(
    m: &Map<String, Value>,
    exam: &str,
    stage: &str,
    dtype: &str,
) -> Option<(String, String)> {
    let (kind, when) = source_info(m);
    let src = dated_source(kind, &when);

    static SPLIT_INST: OnceLock<Regex> = OnceLock::new();
    let inst_base = SPLIT_INST
        .get_or_init(|| Regex::new(r"\s+—\s+(?:AYUSH|Standing|NORCET|\d{4})").expect("valid"))
        .split(exam)
        .next()
        .unwrap_or(exam);
    let inst_pre = inst_base.split(" (").next().unwrap_or(inst_base);
    let inst = tidy(&clean_str(&paren_re().replace_all(inst_pre, "")));

    static PERIOD_RE: OnceLock<Regex> = OnceLock::new();
    let in_period = PERIOD_RE
        .get_or_init(|| Regex::new(r"\A(\d{4}(?:-\d{2})?)\b").expect("valid"))
        .captures(stage)
        .and_then(|c| c.get(1))
        .map(|p| format!(" in {}", p.as_str()))
        .unwrap_or_default();

    static VACANT_RE: OnceLock<Regex> = OnceLock::new();
    if !inst.is_empty() {
        if let Some(caps) = VACANT_RE
            .get_or_init(|| {
                Regex::new(r"\((\d[\d,]*) Vacant of (\d[\d,]*) Sanctioned Posts\)").expect("valid")
            })
            .captures(stage)
        {
            let combined = format!("{stage}{exam}");
            let sort = if combined.contains("Group B/C") || combined.contains("Non-Faculty") {
                "non-faculty "
            } else if stage.contains("Faculty") {
                "faculty "
            } else {
                ""
            };
            let n = count_str(caps.get(1)?.as_str())?;
            let total = count_str(caps.get(2)?.as_str())?;
            return Some((
                format!("{inst} had {n} of {total} {sort}posts vacant{in_period}"),
                format!(
                    "{src} lists {n} of {total} sanctioned {sort}posts at {inst} as vacant{in_period}. The audit files this under delayed recruitment."
                ),
            ));
        }

        static BOTH_RE: OnceLock<Regex> = OnceLock::new();
        if let Some(caps) = BOTH_RE
            .get_or_init(|| {
                Regex::new(r"\((\d[\d,]*) Faculty & (\d[\d,]*) Non-Faculty Still Vacant\)")
                    .expect("valid")
            })
            .captures(stage)
        {
            let fac = count_str(caps.get(1)?.as_str())?;
            let non = count_str(caps.get(2)?.as_str())?;
            return Some((
                format!("{inst} had {fac} faculty and {non} non-faculty posts vacant{in_period}"),
                format!(
                    "{src} lists {fac} faculty and {non} non-faculty posts at {inst} as vacant{in_period}. The audit files this under delayed recruitment."
                ),
            ));
        }

        static JUMP_RE: OnceLock<Regex> = OnceLock::new();
        if let Some(caps) = JUMP_RE
            .get_or_init(|| {
                Regex::new(r"\((\d[\d,]*) Vacant: (\d[\d,]*) Faculty & (\d[\d,]*) Non-Faculty\)")
                    .expect("valid")
            })
            .captures(stage)
        {
            let n = count_str(caps.get(1)?.as_str())?;
            let fac = count_str(caps.get(2)?.as_str())?;
            let non = count_str(caps.get(3)?.as_str())?;
            return Some((
                format!("{inst} had {n} posts vacant{in_period}"),
                format!(
                    "{src} lists {n} vacant posts at {inst}{in_period}, {fac} faculty and {non} non-faculty. The audit files this under delayed recruitment."
                ),
            ));
        }

        static PEND_RE: OnceLock<Regex> = OnceLock::new();
        if let Some(caps) = PEND_RE
            .get_or_init(|| {
                Regex::new(r"\((\d[\d,]*) Posts? Pending Advertisements").expect("valid")
            })
            .captures(stage)
        {
            let c = count_str(caps.get(1)?.as_str())?;
            let posts = plural(&c, "post", "posts");
            let vposts = plural(&c, "vacant post", "vacant posts");
            return Some((
                format!("{inst} had {posts} awaiting recruitment{in_period}"),
                format!(
                    "{src} lists {vposts} at {inst} at various stages of recruitment. The audit files this under delayed recruitment."
                ),
            ));
        }
    }

    let region = exam
        .rsplit_once(" — ")
        .map(|(_, r)| clean_str(r))
        .unwrap_or_default();

    static APAAR_RE: OnceLock<Regex> = OnceLock::new();
    if !region.is_empty() && exam.contains("APAAR") {
        if let Some(caps) = APAAR_RE
            .get_or_init(|| Regex::new(r"\((\d[\d,]*) Secondary Pending\)").expect("valid"))
            .captures(stage)
        {
            let n = count_str(caps.get(1)?.as_str())?;
            let students = plural(&n, "student", "students");
            let st_word = if n == "1" { "student" } else { "students" };
            let mut head =
                format!("{n} government school {st_word} in {region} had no APAAR ID yet");
            if char_len(&head) > HEAD_SOFT {
                head = format!("{region}: {students} had no APAAR ID yet");
            }
            let tail = if text_val(m.get("outcome_summary")).contains("not excluding") {
                " The ministry said no student lacking the ID would be kept out of board exams."
            } else {
                ""
            };
            return Some((
                head,
                format!(
                    "{src} shows APAAR IDs were pending for {n} secondary government school {st_word} in {region}.{tail}"
                ),
            ));
        }
    }

    static SEATS_RE: OnceLock<Regex> = OnceLock::new();
    static NEET_RE: OnceLock<Regex> = OnceLock::new();
    if !region.is_empty() {
        if let (Some(seats), Some(rn)) = (
            SEATS_RE
                .get_or_init(|| {
                    Regex::new(
                        r"Addition of (\d[\d,]*) PG Seats? \((\d[\d,]*) Govt, (\d[\d,]*) Pvt\)",
                    )
                    .expect("valid")
                })
                .captures(stage),
            NEET_RE
                .get_or_init(|| Regex::new(r"\A(NEET-PG \d{4}-\d{2})\b").expect("valid"))
                .captures(exam),
        ) {
            let n = count_str(seats.get(1)?.as_str())?;
            let govt = count_str(seats.get(2)?.as_str())?;
            let pvt = count_str(seats.get(3)?.as_str())?;
            let rname = rn.get(1)?.as_str();
            return Some((
                format!(
                    "{region} got {} during {rname} counselling",
                    plural(&n, "new PG medical seat", "new PG medical seats")
                ),
                format!(
                    "{src} shows {} added in {region} while {rname} counselling was under way, {govt} government and {pvt} private.",
                    plural(&n, "PG medical seat was", "PG medical seats were")
                ),
            ));
        }
    }

    static REG_RE: OnceLock<Regex> = OnceLock::new();
    static CUET_RE: OnceLock<Regex> = OnceLock::new();
    if let (Some(reg), Some(cuet)) = (
        REG_RE
            .get_or_init(|| {
                Regex::new(r"\((\d{1,2} [A-Z][a-z]+ \d{4}) Notice\) — (\d[\d,]*) Registered")
                    .expect("valid")
            })
            .captures(stage),
        CUET_RE
            .get_or_init(|| {
                Regex::new(r"\A(CUET \(UG\) \d{4}) Hybrid-Mode Examination — (.+)\z")
                    .expect("valid")
            })
            .captures(exam),
    ) {
        let n = count_str(reg.get(2)?.as_str())?;
        let people = plural(&n, "candidate", "candidates");
        let cname = cuet.get(1)?.as_str();
        let cplace = cuet.get(2)?.as_str();
        let mut head =
            format!("{cname} moved to hybrid pen-and-paper mode for {people} in {cplace}");
        if char_len(&head) > HEAD_SOFT {
            head = format!("{cplace}: {cname} format changed for {people}");
        }
        let c_word = if n == "1" { "candidate" } else { "candidates" };
        return Some((
            head,
            format!(
                "{src} lists {n} registered {cname} {c_word} in {cplace}. A notice of {} had moved the exam to a hybrid pen-and-paper format.",
                reg.get(1)?.as_str()
            ),
        ));
    }

    static CENTRES_RE: OnceLock<Regex> = OnceLock::new();
    static IMU_RE: OnceLock<Regex> = OnceLock::new();
    if let (Some(centres), Some(imu)) = (
        CENTRES_RE
            .get_or_init(|| {
                Regex::new(
                    r"Zero In-Jurisdiction CBT Centres Despite (\d[\d,]*) Registered Candidates?",
                )
                .expect("valid")
            })
            .captures(stage),
        IMU_RE
            .get_or_init(|| {
                Regex::new(r"\A(IMU-CET \d{4}) Examination — (.+?) Centre Deficit\z")
                    .expect("valid")
            })
            .captures(exam),
    ) {
        let n = count_str(centres.get(1)?.as_str())?;
        let people = plural(&n, "registered candidate", "registered candidates");
        let iname = imu.get(1)?.as_str();
        let iplace = imu.get(2)?.as_str();
        let mut head = format!("{iname} had no test centre in {iplace} for {people}");
        if char_len(&head) > HEAD_SOFT {
            head = format!("{iplace}: no {iname} test centre for {people}");
        }
        return Some((
            head,
            format!(
                "{src} shows {} from {iplace} registered for {iname}, with no computer-based test centre inside the state or union territory.",
                plural(&n, "candidate", "candidates")
            ),
        ));
    }

    if exam.starts_with("IBPS Common Recruitment Process")
        && stage.starts_with("IBPS Official Corrigendum")
    {
        static CRP_RE: OnceLock<Regex> = OnceLock::new();
        let head = if let Some(crp) = CRP_RE
            .get_or_init(|| {
                Regex::new(r"\bCRP[ _-]?(RRBs?|PO[ _/-]?MT|CSA|SPL|Clerks?)?[ _-]?(X[IVX]*)\b")
                    .expect("valid")
            })
            .captures(exam)
        {
            let stream = crp
                .get(1)
                .map(|s| s.as_str().replace(['_', ' '], "/"))
                .unwrap_or_default();
            let num_r = crp.get(2).map(|s| s.as_str()).unwrap_or("");
            let round_label = if stream.is_empty() {
                format!("CRP {num_r}")
            } else {
                format!("CRP {stream}-{num_r}")
            };
            format!("IBPS revised timelines for its {round_label} recruitment round")
        } else {
            "IBPS issued a corrigendum to a Common Recruitment Process notice".to_string()
        };
        return Some((
            head,
            "An IBPS corrigendum or extension notice revised online registration or recruitment timelines for this round. The record does not give the number of candidates affected."
                .to_string(),
        ));
    }

    static POST_CODE_RE: OnceLock<Regex> = OnceLock::new();
    if dtype == "cancelled_before_conduct" {
        if let Some(pc) = POST_CODE_RE
            .get_or_init(|| {
                Regex::new(r"\A(Phase-[IVXL]+/\d{4}) — Post Codes? [\w–-]+ \((.+)\)\z")
                    .expect("valid")
            })
            .captures(stage)
        {
            let phase = pc.get(1)?.as_str();
            let post = pc.get(2)?.as_str();
            return Some((
                format!("SSC cancelled Selection Posts {phase} recruitment for {post}"),
                format!(
                    "{src} cancelled or withdrew this post from the Selection Posts {phase} recruitment. The record does not give the number of candidates affected."
                ),
            ));
        }
    }

    if let Some(place_s) = exam.strip_prefix("CBSE Board Examination Affiliation Action — ") {
        if !place_s.is_empty() {
            let descs = shorter(&sentence_case(&tidy(stage)));
            if let Some(d0) = descs.first() {
                let full = format!("CBSE affiliation action in {place_s}: {d0}");
                let head = if char_len(&full) <= HEAD_HARD {
                    full
                } else {
                    let cands: Vec<String> = descs
                        .iter()
                        .map(|d| format!("CBSE affiliation action in {place_s}: {d}"))
                        .collect();
                    fit(&cands)
                };
                if !head.is_empty() {
                    return Some((head, String::new()));
                }
            }
        }
    }

    None
}

fn first_sentence_skip_abbr(text: &str) -> &str {
    const ABBRS: &[&str] = &["Dr", "Mr", "Ms", "St", "No", "Smt", "vs"];
    let bytes = text.as_bytes();
    for i in 1..bytes.len().saturating_sub(2) {
        if bytes[i] == b'.' && bytes[i + 1].is_ascii_whitespace() {
            let prev = bytes[i - 1];
            if !(prev.is_ascii_lowercase() || prev.is_ascii_digit() || prev == b')' || prev == b'%')
            {
                continue;
            }
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= bytes.len() || !bytes[j].is_ascii_uppercase() {
                continue;
            }
            let before = &text[..i];
            let last_word = before
                .rsplit(|c: char| !c.is_alphanumeric())
                .next()
                .unwrap_or("");
            if ABBRS.contains(&last_word) {
                continue;
            }
            return &text[..i];
        }
    }
    text
}

fn summary_brief(m: &Map<String, Value>) -> String {
    let sentence = |key: &str| -> String {
        let raw = text_val(m.get(key));
        static SEMI_WORD: OnceLock<Regex> = OnceLock::new();
        let text = SEMI_WORD
            .get_or_init(|| Regex::new(r";\s+(\w)").expect("valid"))
            .replace_all(&raw, |caps: &Captures<'_>| {
                format!(
                    ". {}",
                    caps.get(1).map(|x| x.as_str()).unwrap_or("").to_uppercase()
                )
            })
            .into_owned();
        let mut first = first_sentence_skip_abbr(&text).to_string();
        first = iso_date_re()
            .replace_all(&first, |caps: &Captures<'_>| {
                let s = caps.get(0).map(|x| x.as_str()).unwrap_or("");
                let d = fmt_date_str(s);
                if d.is_empty() {
                    s.to_string()
                } else {
                    d
                }
            })
            .into_owned();
        first = dot_date_re()
            .replace_all(&first, |caps: &Captures<'_>| {
                let s = caps.get(0).map(|x| x.as_str()).unwrap_or("");
                let d = fmt_date_str(s);
                if d.is_empty() {
                    s.to_string()
                } else {
                    d
                }
            })
            .into_owned();
        first = tidy(&first.replace("Hon'ble ", "").replace("Hon’ble ", ""));
        if first.is_empty()
            || caution_re().is_match(&first)
            || !scan_forbidden_terms(&first).is_empty()
            || first.contains('!')
            || first.contains('?')
        {
            return String::new();
        }
        format!("{}.", first.trim_end_matches('.'))
    };

    let before = sentence("schedule_summary");
    let after = sentence("outcome_summary");
    let combined = join_nonempty(&[&before, &after]);
    for cand in [&combined, &after, &before] {
        if !cand.is_empty() && char_len(cand) <= BRIEF_SOFT {
            return cand.clone();
        }
    }
    for long in [&after, &before] {
        if long.is_empty() {
            continue;
        }
        let cut = take_chars(long, BRIEF_SOFT);
        let stop = [cut.rfind(", "), cut.rfind(" while "), cut.rfind(" before ")]
            .into_iter()
            .flatten()
            .max();
        if let Some(pos) = stop {
            if char_len(&cut[..pos]) >= 110
                && cut[..pos].matches('(').count() == cut[..pos].matches(')').count()
            {
                return format!("{}.", cut[..pos].trim_end_matches([' ', ',']));
            }
        }
    }
    String::new()
}

fn template_brief(
    m: &Map<String, Value>,
    dtype: &str,
    days: Option<i64>,
    authority: &str,
    corrigendum: bool,
) -> String {
    let sched = fmt_date(m.get("scheduled_date"));
    let event = fmt_date(m.get("actual_or_event_date"));
    let sched_d = parse_date(m.get("scheduled_date"));
    let event_d = parse_date(m.get("actual_or_event_date"));
    let differ = !sched.is_empty() && !event.is_empty() && sched != event;
    let gap_matches = match (days, sched_d, event_d) {
        (Some(d), Some(sd), Some(ed)) => (ed - sd).num_days() == d,
        _ => false,
    };
    let auth_p = authority_phrase(authority);
    let notice = format!("An official notice{auth_p}");
    let dated = if event.is_empty() {
        notice.clone()
    } else {
        format!("{notice} dated {event}")
    };
    let listed = if sched.is_empty() {
        String::new()
    } else {
        format!("The official schedule listed it for {sched}.")
    };
    let span = days.map(|d| fmt_days_f64(d as f64)).unwrap_or_default();
    let extra = if span.is_empty() {
        String::new()
    } else {
        format!("The record puts the delay at {span}.")
    };

    let parts: Vec<String> = match dtype {
        "delayed" => {
            if corrigendum {
                vec![format!(
                    "An official corrigendum{auth_p} changed the notified exam or recruitment terms or timelines."
                )]
            } else if gap_matches {
                vec![
                    listed,
                    format!("{dated}, {span} later, records a delay or revision such as a revised result or corrigendum."),
                ]
            } else {
                vec![
                    if differ { listed } else { String::new() },
                    format!("{dated} records a delay or revision for this exam, such as a revised result or corrigendum."),
                    extra,
                ]
            }
        }
        "postponed" => vec![listed, format!("{dated} postponed or deferred it."), extra],
        "rescheduled" => {
            if differ {
                let shift = if span.is_empty() {
                    String::new()
                } else {
                    format!(", a shift of {span}")
                };
                vec![format!(
                    "{notice} changed the exam date or schedule from {sched} to {event}{shift}."
                )]
            } else {
                vec![format!("{dated} revised the exam date or schedule.")]
            }
        }
        "cancelled_before_conduct" => vec![
            format!("{dated} cancelled or withdrew the recruitment or exam before it was held."),
            if differ { listed } else { String::new() },
        ],
        "cancelled_after_conduct" => {
            let record = dated.replacen("An official notice", "An official record", 1);
            let held = if differ {
                format!("It had been scheduled for {sched}.")
            } else {
                String::new()
            };
            vec![
                format!("{record} shows the exam was cancelled after candidates had taken it."),
                held,
                extra,
            ]
        }
        "partial_reexam_or_glitch" => vec![
            format!("{dated} records a partial re-exam, a re-conduct for a centre or shift, or a special chance for candidates."),
            if differ {
                format!("The original date was {sched}.")
            } else {
                String::new()
            },
        ],
        _ => vec![
            if event.is_empty() {
                String::new()
            } else {
                format!("{dated} records a change to this exam.")
            },
            if differ { listed } else { String::new() },
        ],
    };

    let part_refs: Vec<&str> = parts.iter().map(String::as_str).collect();
    let mut brief = join_nonempty(&part_refs);
    if let Some(reason) = reason_label(&text_val(m.get("disruption_reason_category"))) {
        if !brief.is_empty() {
            let with_reason = format!("{brief} The record puts the reason under {reason}.");
            if char_len(&with_reason) <= BRIEF_SOFT {
                brief = with_reason;
            }
        }
    }
    brief
}

/// Render `(headline, brief)` for one P9 finding.
pub fn render(finding: &Value) -> (String, String) {
    let Some(m) = metrics(finding) else {
        return (String::new(), String::new());
    };
    let authority = {
        let a = text_val(m.get("authority"));
        if a.is_empty() {
            text_val(finding.get("entity_name"))
        } else {
            a
        }
    };
    let exam = text_val(m.get("exam_name"));
    let stage = text_val(m.get("cycle_or_stage"));
    let mut dtype = text_val(m.get("disruption_type"));
    if dtype.is_empty() {
        dtype = text_val(m.get("signal_category"));
    }
    if dtype.is_empty() {
        let rule = text_val(finding.get("rule_triggered")).to_ascii_uppercase();
        if let Some(rest) = rule.strip_prefix("P9-") {
            dtype = rest.to_ascii_lowercase().replace('-', "_");
        }
    }
    let days = days_opt(m.get("delay_days"));
    if dtype.is_empty() || (authority.is_empty() && exam.is_empty()) {
        return (String::new(), String::new());
    }

    let outcome = text_val(m.get("outcome_summary"));
    let templated = outcome.is_empty() || outcome.starts_with("Official ");
    let corrigendum = outcome.contains("modified notified examination/recruitment terms");

    let mut brief = if templated {
        String::new()
    } else {
        summary_brief(m)
    };
    if brief.is_empty() {
        brief = template_brief(m, &dtype, days, &authority, corrigendum);
    }

    if let Some((sp_h, sp_b)) = special(m, &exam, &stage, &dtype) {
        if !sp_h.is_empty() {
            let sp_head = cap_first(&sp_h).trim_end_matches('.').to_string();
            let mut sp_brief = if sp_b.is_empty() { brief.clone() } else { sp_b };
            if scan_forbidden_terms(&sp_head).is_empty() && !caution_re().is_match(&sp_head) {
                if !scan_forbidden_terms(&sp_brief).is_empty() || caution_re().is_match(&sp_brief) {
                    sp_brief = template_brief(m, &dtype, days, &authority, corrigendum);
                    if !scan_forbidden_terms(&sp_brief).is_empty()
                        || caution_re().is_match(&sp_brief)
                    {
                        sp_brief.clear();
                    }
                }
                return (sp_head, sp_brief);
            }
        }
    }

    let who = who_label(&authority);
    let label = exam_label(&exam, &authority, &who);
    let lead = if needs_who(&label, &who, &authority) {
        who.as_str()
    } else {
        ""
    };
    let bare_label = clean_str(&paren_re().replace_all(&label, ""));

    let noun = generic_stage_re()
        .captures(&stage)
        .and_then(|c| c.get(1))
        .and_then(|g| generic_stage_noun(&g.as_str().to_ascii_lowercase()));

    static YR_RE: OnceLock<Regex> = OnceLock::new();
    let yr_re = YR_RE.get_or_init(|| Regex::new(r"\b(20\d{2})\b").expect("valid"));
    let mut year = yr_re
        .captures(&stage)
        .and_then(|c| c.get(1))
        .map(|y| y.as_str().to_string())
        .unwrap_or_else(|| text_val(m.get("exam_year")));
    if year.len() != 4 || !year.starts_with("20") || !year.bytes().all(|b| b.is_ascii_digit()) {
        year.clear();
    }

    let core_of = |name_in: &str| -> String {
        let mut name = name_in.to_string();
        let mut stage_noun = match noun {
            Some(n) => n,
            None => {
                if templated {
                    "exam"
                } else {
                    ""
                }
            }
        };
        let plain = paren_re().replace_all(&name, "").to_ascii_lowercase();
        let last_stage_word = stage_noun.split(' ').next_back().unwrap_or("");
        let repeats_stage =
            !stage_noun.is_empty() && plain.split_whitespace().any(|w| w == last_stage_word);
        static EXAM_WORDS_RE: OnceLock<Regex> = OnceLock::new();
        let already_exam = stage_noun == "exam"
            && EXAM_WORDS_RE
                .get_or_init(|| {
                    Regex::new(r"\b(?:examinations?|exams|tests?|recruitment|interview)\b")
                        .expect("valid")
                })
                .is_match(&plain);
        if repeats_stage || already_exam {
            stage_noun = "";
        } else if !stage_noun.is_empty() && stage_noun != "exam" {
            static TRAIL_EXAM_RE: OnceLock<Regex> = OnceLock::new();
            let trimmed = TRAIL_EXAM_RE
                .get_or_init(|| {
                    Regex::new(r",?\s*\b(?:Examination|Exam)\b[^A-Za-z]*\z").expect("valid")
                })
                .replace(&name, "")
                .trim()
                .to_string();
            if !trimmed.is_empty() {
                name = trimmed;
            }
        }
        join_nonempty(&[&name, stage_noun])
    };

    let generic_noun = match noun {
        None | Some("exam") => "recruitment exam",
        Some(n) => n,
    };
    let generic_core = join_nonempty(&[&year, generic_noun]);
    let cores: Vec<String> = if label.is_empty() {
        vec![generic_core.clone()]
    } else {
        vec![core_of(&label), core_of(&bare_label)]
    };

    let mut verb_forms: Vec<String> = cores
        .iter()
        .map(|c| verb_headline(lead, c, !label.is_empty(), &dtype, days, templated))
        .collect();
    if !lead.is_empty() && !templated {
        for c in &cores {
            verb_forms.push(verb_headline(
                "",
                c,
                !label.is_empty(),
                &dtype,
                days,
                templated,
            ));
        }
    }
    verb_forms.push(verb_headline(
        &who,
        &generic_core,
        false,
        &dtype,
        days,
        templated,
    ));
    verb_forms.push(verb_headline(
        "",
        &generic_core,
        false,
        &dtype,
        days,
        templated,
    ));

    let mut candidates = Vec::new();
    if noun.is_none() && !stage.is_empty() {
        static HEAD_SPLIT: OnceLock<Regex> = OnceLock::new();
        let first_h = HEAD_SPLIT
            .get_or_init(|| Regex::new(r", | & ").expect("valid"))
            .split(&bare_label)
            .next()
            .unwrap_or("");
        let mut names = vec![label.as_str(), bare_label.as_str()];
        if char_len(first_h) >= 12 && first_h != bare_label {
            names.push(first_h);
        }
        let mut subjects: Vec<String> = Vec::new();
        if label.is_empty() {
            if !who.is_empty() {
                subjects.push(who.clone());
            }
        } else {
            for &n in &names {
                let s = join_nonempty(&[lead, n]);
                if !s.is_empty() && !subjects.contains(&s) {
                    subjects.push(s);
                }
            }
            for &n in &names {
                if !n.is_empty() && !subjects.iter().any(|x| x == n) {
                    subjects.push(n.to_string());
                }
            }
        }

        if let Some(cycle) = cycle_re().captures(&stage) {
            let cyc1 = cycle.get(1).map(|x| x.as_str()).unwrap_or("");
            let cyc2 = cycle.get(2).map(|x| x.as_str()).unwrap_or("");
            let rest = unwrap_outer_parens(cyc2.trim_matches([' ', '—', '–', '-']));
            let descs = if rest.is_empty() {
                Vec::new()
            } else {
                shorter(&sentence_case(&fresh(&tidy(rest), &label)))
            };
            let cyc_yr = cyc1.split(' ').next_back().unwrap_or("");
            let cyc_prefix4 = take_chars(cyc_yr, 4);
            let cycle_name = if !cyc_prefix4.is_empty() && label.contains(cyc_prefix4) {
                ""
            } else {
                cyc1
            };
            let span = days
                .map(|d| format!(" by {}", fmt_days_f64(d as f64)))
                .unwrap_or_default();
            let verb = match dtype.as_str() {
                "delayed" => {
                    if days.is_some() {
                        format!("delayed{span}")
                    } else {
                        String::new()
                    }
                }
                "postponed" => format!("postponed{span}"),
                "rescheduled" => format!("rescheduled{span}"),
                "cancelled_before_conduct" => "cancelled before being held".to_string(),
                "cancelled_after_conduct" => "cancelled after candidates had sat it".to_string(),
                _ => String::new(),
            };
            for subj in &subjects {
                let named = join_nonempty(&[subj, cycle_name]);
                for desc in &descs {
                    if event_word_re().is_match(desc) || verb.is_empty() {
                        candidates.push(format!("{named}: {desc}"));
                    } else {
                        candidates.push(format!("{named} {verb}: {desc}"));
                    }
                }
            }
            if !label.is_empty() {
                let mut prepended: Vec<String> = cores
                    .iter()
                    .map(|c| {
                        let wc = join_nonempty(&[c, cycle_name]);
                        verb_headline(lead, &wc, true, &dtype, days, templated)
                    })
                    .collect();
                prepended.extend(verb_forms);
                verb_forms = prepended;
            }
        } else {
            let descs = shorter(&sentence_case(&fresh(&tidy(&stage), &label)));
            for subj in &subjects {
                for desc in &descs {
                    candidates.push(format!("{subj}: {desc}"));
                }
            }
        }
    }

    let first_fit = fit(&candidates);
    let chosen = if first_fit.is_empty() {
        fit(&verb_forms)
    } else {
        first_fit
    };
    let mut headline = cap_first(&chosen);
    if !scan_forbidden_terms(&headline).is_empty() || caution_re().is_match(&headline) {
        headline = cap_first(&fit(&verb_forms));
        if !scan_forbidden_terms(&headline).is_empty() || caution_re().is_match(&headline) {
            headline = cap_first(&verb_headline(
                &who,
                &generic_core,
                false,
                &dtype,
                days,
                templated,
            ));
            if !scan_forbidden_terms(&headline).is_empty() || caution_re().is_match(&headline) {
                headline = cap_first(&verb_headline(
                    "",
                    &generic_core,
                    false,
                    &dtype,
                    days,
                    templated,
                ));
            }
            if !scan_forbidden_terms(&headline).is_empty() || caution_re().is_match(&headline) {
                headline = "Public examination schedule notice".to_string();
            }
        }
    }
    if headline.is_empty() {
        headline = "Public examination schedule notice".to_string();
    }
    if !scan_forbidden_terms(&brief).is_empty() || caution_re().is_match(&brief) {
        brief = template_brief(m, &dtype, days, &authority, corrigendum);
        if !scan_forbidden_terms(&brief).is_empty() || caution_re().is_match(&brief) {
            brief.clear();
        }
    }
    (headline.trim_end_matches('.').to_string(), brief)
}
