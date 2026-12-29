//! P10 plain-language writer: custody and release records from courts and oversight bodies.
//!
//! Preserves `"State and Central Jail"` while stripping trailing debris after an already-named
//! jail (`"Central Prison, Rongyek and to the Jail Authority"` -> `"Central Prison, Rongyek"`),
//! and enforces BNS Sec 356 + `_CAUTION` guards on both institutional documents and court orders.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::plain::common::{
    cap_first, char_len, clean_str, collapse_repeated_two_words, collapse_repeated_words, fmt_date,
    fmt_days_f64, fmt_inr, metrics, num, place, title_case_words,
};
use crate::safety::scan_forbidden_terms;

const HEAD_SOFT: usize = 100;
const HEAD_HARD: usize = 110;
const BRIEF_SOFT: usize = 255;

const SMALL_WORDS: &[&str] = &["of", "at", "and", "for", "the", "in"];

const TITLE_WORDS: &[&str] = &[
    "access",
    "action",
    "administration",
    "administrative",
    "aid",
    "among",
    "and",
    "annual",
    "assistance",
    "audit",
    "awareness",
    "bail",
    "campaign",
    "cases",
    "children",
    "clinics",
    "committee",
    "compliance",
    "connected",
    "constitutional",
    "correctional",
    "country",
    "courts",
    "custodial",
    "custody",
    "days",
    "death",
    "deaths",
    "decisions",
    "delay",
    "demands",
    "detention",
    "different",
    "due",
    "fast",
    "filing",
    "for",
    "free",
    "full",
    "functioning",
    "grants",
    "handbook",
    "illegal",
    "implementation",
    "in",
    "increase",
    "inquiry",
    "intensive",
    "jail",
    "jails",
    "judicial",
    "languishing",
    "legal",
    "lodged",
    "marginalised",
    "mission",
    "mode",
    "notices",
    "of",
    "on",
    "outreach",
    "overcrowded",
    "overcrowding",
    "oversight",
    "overview",
    "parole",
    "pending",
    "police",
    "premature",
    "prison",
    "prisoners",
    "prisons",
    "procedure",
    "project",
    "recommendation",
    "release",
    "releases",
    "report",
    "research",
    "review",
    "rights",
    "schemes",
    "sections",
    "solicitation",
    "standard",
    "statistical",
    "the",
    "through",
    "timely",
    "to",
    "torture",
    "track",
    "trial",
    "trials",
    "under",
    "undertrial",
    "undertrials",
    "unlawful",
    "verdicts",
    "violence",
    "visits",
    "with",
    "women",
    "writs",
    "across",
    "applications",
    "arrest",
    "communities",
    "compensation",
    "counsel",
    "counsels",
    "criminal",
    "defense",
    "despite",
    "encounters",
    "evaluation",
    "executive",
    "fake",
    "female",
    "framework",
    "from",
    "grant",
    "homes",
    "human",
    "incidents",
    "increasing",
    "inmates",
    "inspect",
    "law",
    "manual",
    "matters",
    "mechanism",
    "minority",
    "model",
    "modified",
    "monitoring",
    "need",
    "new",
    "not",
    "operating",
    "or",
    "persons",
    "phase",
    "procedures",
    "programme",
    "programmes",
    "protection",
    "rape",
    "reform",
    "reforms",
    "regulation",
    "released",
    "remand",
    "representation",
    "safeguards",
    "scheme",
    "status",
    "strengthening",
    "summary",
    "support",
    "system",
    "taken",
    "their",
];

fn paren_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s*\([^()]*\)").expect("valid paren_re"))
}

fn generic_prison_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\A(?:prison\s*/|correctional institutions|prison / correctional authority)",
        )
        .expect("valid generic_prison_re")
    })
}

fn prison_word_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:jail|prison|sub-jail|correctional home|police station)\b")
            .expect("valid prison_word_re")
    })
}

fn prison_kind_only_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\A(?:central|district|sub|special|open|model)[ -](?:jail|prison)\z")
            .expect("valid prison_kind_only_re")
    })
}

fn liberty_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)set at liberty|released forthwith|shall be released|be released from|directed to be released",
        )
        .expect("valid liberty_re")
    })
}

fn negation_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:not|no|never|cannot|unable|without|neither|nor|refused|denied|sought|seeks?|seeking|prays?|prayed|prayer)\b|n't\b",
        )
        .expect("valid negation_re")
    })
}

fn prison_debris_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\s+(?:page|respondent|advocate|to|through|who|is|where|vide|dated|th)\b.*\z",
        )
        .expect("valid prison_debris_re")
    })
}

fn prison_district_debris_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)([A-Za-z0-9_])[,\s-]+district\b.*\z")
            .expect("valid prison_district_debris_re")
    })
}

fn prison_trailing_and_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\s+and\b.*\z").expect("valid prison_trailing_and_re"))
}

fn other_case_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)any other case|other case/s|other criminal case")
            .expect("valid other_case_re")
    })
}

fn case_kinds() -> &'static [(Regex, &'static str)] {
    static LIST: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    LIST.get_or_init(|| {
        [
            (
                r"(?i)\A(?:CONT|CP|CPAN|CCP|CONTEMPT|MJC)\b|contempt",
                "contempt petition",
            ),
            (
                r"(?i)\A(?:HCP|WPHC|HABC|HC|WPA\(H\)|W\.?P\.?H\.?C)\b|habeas",
                "habeas corpus petition",
            ),
            (
                r"(?i)\A(?:W\.?P\.?\s*\(?CRL?\.?\)?|WPCR|WPCRL|CRWP|CRLWP|CR\.?WJC)",
                "criminal writ petition",
            ),
            (
                r"(?i)\A(?:CRL\.?\s*A|CRA|CRIMINAL APPEAL)",
                "criminal appeal",
            ),
            (r"(?i)\A(?:MCRC|BA|CRM)\b", "criminal application"),
        ]
        .into_iter()
        .map(|(p, label)| (Regex::new(p).expect("valid case_kind regex"), label))
        .collect()
    })
}

fn caution_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)illegal|unlawful|violat|egregious|contemnor|alleg")
            .expect("valid caution_re")
    })
}

fn court_seat_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\AHigh Court (?:of Judicature )?(?:of|at|for) (?:the State of )?(.+)\z")
            .expect("valid court_seat_re")
    })
}

fn vs_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(?:vs?\.?|versus)\b").expect("valid vs_re"))
}

fn house_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A(Lok Sabha|Rajya Sabha)\b").expect("valid house_re"))
}

fn question_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\A(Lok Sabha|Rajya Sabha) [US]Q \([^)]*\):\s*(.+)\z")
            .expect("valid question_re")
    })
}

fn month_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\((?:Vol\.[^)]*?[—–-]\s*)?([A-Z][a-z]+ \d{4})\)").expect("valid month_re")
    })
}

fn vol_paren_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s*\((?:Vol\.|No\.|HRC)[^)]*\)").expect("valid vol_paren_re"))
}

fn abbr_doc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A.+? \(([A-Z&]{3,8})\),? (.+)\z").expect("valid abbr_doc_re"))
}

fn title_word_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Z][a-z]+\b").expect("valid title_word_re"))
}

fn em_dash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+[—–]\s+").expect("valid em_dash_re"))
}

fn space_comma_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+,").expect("valid space_comma_re"))
}

fn record_kind(portal: &str) -> &'static str {
    match portal {
        "nhrc_shrc" => "human rights commission record",
        "nalsa_slsa" => "legal services authority record",
        "prison_portal" => "prison department record",
        "police_portal" => "police record",
        "govt_ministry" => "government record",
        "cag_audit" => "CAG audit report",
        _ => "official record",
    }
}

fn text_val(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => clean_str(s),
        Some(Value::Number(n)) => clean_str(&n.to_string()),
        _ => String::new(),
    }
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

fn directs_release(direction: &str) -> bool {
    for m in liberty_re().find_iter(direction) {
        let start = m.start();
        let before_start = direction[..start]
            .char_indices()
            .rev()
            .nth(39)
            .map(|(i, _)| i)
            .unwrap_or(0);
        let before = &direction[before_start..start];
        let clause = before.split(['.', ';', ':']).next_back().unwrap_or(before);
        if !negation_re().is_match(clause) {
            return true;
        }
    }
    false
}

fn court_name_clean(raw: &str) -> String {
    let name = clean_str(&paren_re().replace_all(raw, ""));
    if name.to_ascii_lowercase().starts_with("supreme court") {
        return "Supreme Court".to_string();
    }
    if let Some(caps) = court_seat_re().captures(&name) {
        if let Some(seat) = caps.get(1) {
            return format!("{} High Court", seat.as_str());
        }
    }
    name
}

/// Normalize a prison/jail name without breaking compound names like `"State and Central Jail"`,
/// while trimming scraping debris such as `"Central Prison, Rongyek and to the Jail Authority fo"`.
pub fn clean_prison_name(raw: &str) -> String {
    let mut name = clean_str(&paren_re().replace_all(raw, ""))
        .trim_end_matches([' ', '-', ',', '/'])
        .to_string();
    if name.is_empty() || generic_prison_re().is_match(&name) || !prison_word_re().is_match(&name) {
        return String::new();
    }
    name = prison_debris_re()
        .replace(&name, "")
        .trim_end_matches([' ', '-', ',', '/'])
        .to_string();
    name = prison_district_debris_re()
        .replace(&name, "$1")
        .trim_end_matches([' ', '-', ',', '/'])
        .to_string();
    if let Some(m) = prison_trailing_and_re().find(&name) {
        if prison_word_re().is_match(&name[..m.start()]) {
            name = name[..m.start()]
                .trim_end_matches([' ', '-', ',', '/'])
                .to_string();
        }
    }
    if !prison_word_re().is_match(&name) {
        return String::new();
    }
    let all_upper = name.chars().any(char::is_alphabetic)
        && name
            .chars()
            .filter(|c| c.is_alphabetic())
            .all(char::is_uppercase);
    if all_upper {
        name = title_case_words(&name);
    }
    name = collapse_repeated_two_words(&name);
    name = collapse_repeated_words(&name, 1, true, true);
    let words: Vec<&str> = name
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|w| !w.is_empty())
        .collect();
    if words.is_empty()
        || char_len(&name) > 48
        || words.len() > 7
        || prison_kind_only_re().is_match(&name)
    {
        return String::new();
    }
    if words[1..].iter().any(|w| {
        w.chars().next().is_some_and(char::is_lowercase)
            && !SMALL_WORDS.contains(&w.to_lowercase().as_str())
    }) {
        return String::new();
    }
    cap_first(&name)
}

fn case_kind(case_number: &str, contempt: bool, allow_contempt_prefix: bool) -> &'static str {
    if contempt {
        return "contempt petition";
    }
    for (re, kind) in case_kinds() {
        if *kind == "contempt petition" && !allow_contempt_prefix {
            continue;
        }
        if re.is_match(case_number) {
            return kind;
        }
    }
    "case"
}

fn fit(candidates: &[String]) -> String {
    let usable: Vec<String> = candidates
        .iter()
        .map(|c| clean_str(c))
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

fn short_courts(court: &str) -> Vec<String> {
    let mut out = vec![court.to_string()];
    if court.contains("Jammu & Kashmir") {
        out.push(court.replace("Jammu & Kashmir", "J&K"));
    }
    out
}

fn join_nonempty(parts: &[&str]) -> String {
    parts
        .iter()
        .copied()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn lower_title(text: &str) -> String {
    title_word_re()
        .replace_all(text, |caps: &regex::Captures<'_>| {
            let word = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            if TITLE_WORDS.contains(&word.to_ascii_lowercase().as_str()) {
                word.to_lowercase()
            } else {
                word.to_string()
            }
        })
        .into_owned()
}

fn tidy(text: &str) -> String {
    let a = em_dash_re()
        .replace_all(text, ", ")
        .replace('—', ", ")
        .replace(';', ",");
    clean_str(&space_comma_re().replace_all(&a, ","))
}

fn render_document(m: &Map<String, Value>, finding: &Value, rule: &str) -> (String, String) {
    let mut title = text_val(m.get("case_title"));
    let portal = text_val(m.get("portal_category"));
    let mut issuer = text_val(m.get("acquittal_court"));
    if issuer.is_empty() {
        issuer = text_val(finding.get("entity_name"));
    }
    let when = fmt_date(m.get("document_date"));
    if vs_re().is_match(&title) {
        title.clear();
    }

    let check_house = if title.is_empty() { &issuer } else { &title };
    let kind = if portal == "parliament" {
        if let Some(caps) = house_re().captures(check_house) {
            let h = caps.get(1).map(|x| x.as_str()).unwrap_or("");
            if title.contains("Committee") {
                format!("{h} committee report")
            } else {
                format!("{h} reply")
            }
        } else {
            record_kind(&portal).to_string()
        }
    } else {
        record_kind(&portal).to_string()
    };

    let mut headline = String::new();
    if let Some(caps) = question_re().captures(&title) {
        let h = caps.get(1).map(|x| x.as_str()).unwrap_or("");
        let topic = lower_title(&tidy(caps.get(2).map(|x| x.as_str()).unwrap_or("")));
        let no_paren = paren_re().replace_all(&topic, "").into_owned();
        headline = fit(&[
            format!("{h} reply on {topic}"),
            format!("{h} reply on {no_paren}"),
        ]);
    } else if !title.is_empty() {
        let month = month_re()
            .captures(&title)
            .and_then(|c| c.get(1))
            .map(|x| x.as_str().to_string());
        let (doc, topic_raw, link) = if let Some((d, t)) = title.rsplit_once(": ") {
            (d, t, " covers ")
        } else if let Some((d, t)) = title.split_once(" — ") {
            (d, t, ": ")
        } else {
            (title.as_str(), "", "")
        };
        let mut doc_name = tidy(&vol_paren_re().replace_all(doc, ""));
        if let Some(mo) = month {
            if doc.contains("Newsletter") {
                doc_name = format!("{doc_name}, {mo}");
            }
        }
        let topic = lower_title(&tidy(topic_raw));
        let mut names = vec![doc_name.clone()];
        if let Some(caps) = abbr_doc_re().captures(&doc_name) {
            let a = caps.get(1).map(|x| x.as_str()).unwrap_or("");
            let b = caps.get(2).map(|x| x.as_str()).unwrap_or("");
            names.push(format!("{a} {b}"));
        }
        let extra: Vec<String> = names
            .iter()
            .map(|n| clean_str(&paren_re().replace_all(n, "")))
            .collect();
        names.extend(extra);

        let forms: Vec<String> = if topic.is_empty() {
            names
        } else {
            let topic_no_paren = clean_str(&paren_re().replace_all(&topic, ""));
            let mut f = Vec::new();
            for n in &names {
                f.push(format!("{n}{link}{topic}"));
                f.push(format!("{n}{link}{topic_no_paren}"));
            }
            f
        };
        headline = fit(&forms);
    }

    if headline.is_empty() {
        let short = clean_str(&paren_re().replace_all(&issuer, ""));
        headline = fit(&[
            format!("{short} record on custody and release"),
            format!("{} on custody and release", cap_first(&kind)),
        ]);
    }

    let subject = match rule {
        "P10-STATUTORY-UNLAWFUL-DETENTION" => "detention, time spent in custody or release",
        "P10-WARRANT-TRANSMISSION-DELAY" => "release warrants and how they reach prisons",
        _ => "undertrial detention, release delays or custody rules",
    };
    let article = if kind
        .chars()
        .next()
        .is_some_and(|c| matches!(c.to_ascii_lowercase(), 'a' | 'e' | 'i' | 'o'))
    {
        "an"
    } else {
        "a"
    };
    let opening = if when.is_empty() {
        format!("This is {article} {kind}.")
    } else {
        format!("This is {article} {kind} dated {when}.")
    };
    let brief = format!(
        "{opening} The audit lists it as a general record on {subject}. It is not about one case and gives no count of extra days in custody."
    );
    (headline, brief)
}

fn render_overrun(
    m: &Map<String, Value>,
    court: &str,
    prison: &str,
    order_type: &str,
    days: i64,
    comp: &str,
) -> (String, String) {
    let span = fmt_days_f64(days as f64);
    let after = if order_type == "acquittal" {
        " after an acquittal"
    } else {
        ""
    };
    let courts = if court.is_empty() {
        vec![String::new()]
    } else {
        short_courts(court)
    };
    let mut heads = Vec::new();
    for c in &courts {
        let who = if c.is_empty() {
            "Court order".to_string()
        } else {
            format!("{c} order")
        };
        if !comp.is_empty() {
            heads.push(format!(
                "{who} records {span} of extra custody{after}, {comp} compensation"
            ));
        }
        heads.push(format!("{who} records {span} of extra custody{after}"));
    }
    let mut headline = fit(&heads);
    if headline.is_empty() && !court.is_empty() {
        let mut fallback_heads = Vec::new();
        if !comp.is_empty() {
            fallback_heads.push(format!(
                "Court order records {span} of extra custody{after}, {comp} compensation"
            ));
        }
        fallback_heads.push(format!(
            "Court order records {span} of extra custody{after}"
        ));
        fallback_heads.push(format!("Court order records {span} of extra custody"));
        headline = fit(&fallback_heads);
    }

    let doc_date = fmt_date(m.get("document_date"));
    let acq_date = if verified_or_legacy(m, "acquittal_order_date_verified") {
        fmt_date(m.get("acquittal_order_date"))
    } else {
        String::new()
    };
    let release = fmt_date(m.get("release_date"));
    let mut source = if court.is_empty() {
        "A court order".to_string()
    } else {
        format!("A {court} order")
    };
    if !doc_date.is_empty() {
        source.push_str(&format!(" dated {doc_date}"));
    }
    let where_s = if prison.is_empty() {
        String::new()
    } else {
        format!(" at {prison}")
    };
    let anchor = if order_type == "acquittal" && !acq_date.is_empty() && acq_date != doc_date {
        format!(" after an acquittal on {acq_date}")
    } else if order_type == "acquittal" {
        " after an acquittal".to_string()
    } else {
        String::new()
    };

    let mut parts = vec![format!(
        "{source} records {span} of extra custody{where_s}{anchor}."
    )];
    if !release.is_empty()
        && release != doc_date
        && m.get("release_verified").and_then(Value::as_bool) == Some(true)
        && verified_or_legacy(m, "release_date_verified")
    {
        parts.push(format!("Release is recorded on {release}."));
    }
    if !comp.is_empty() {
        parts.push(format!("The court ordered {comp} in compensation."));
    }
    if m.get("stage_3_contempt_verified").and_then(Value::as_bool) == Some(true) {
        parts.push("A contempt action is on record.".to_string());
    }

    let mut brief = String::new();
    for part in parts {
        let candidate = join_nonempty(&[&brief, &part]);
        if char_len(&candidate) <= BRIEF_SOFT {
            brief = candidate;
        }
    }
    if brief.is_empty() {
        brief = format!("A court order records {span} of extra custody{anchor}.");
    }
    (headline, brief)
}

/// Fail-closed verification check for boolean flags that may be absent in legacy findings:
/// returns `true` only when the key is absent or explicitly `Bool(true)`.
fn verified_or_legacy(m: &Map<String, Value>, key: &str) -> bool {
    !m.get(key).is_some_and(|v| v.as_bool() != Some(true))
}

#[allow(clippy::too_many_arguments)]
fn order_detail(
    court: &str,
    kind: &str,
    on_date: &str,
    prison: &str,
    order_type: &str,
    verified: bool,
    liberty: bool,
    other_case: bool,
    contempt: bool,
) -> String {
    let the_court = if court.is_empty() {
        "a court".to_string()
    } else {
        format!("the {court}")
    };
    let intro = if kind != "case" {
        format!("In a {kind}, {the_court}{on_date}")
    } else {
        format!("{}{on_date}", cap_first(&the_court))
    };
    let held = if prison.is_empty() {
        String::new()
    } else {
        format!(", held at {prison},")
    };
    let at = if prison.is_empty() {
        String::new()
    } else {
        format!(" for a person held at {prison}")
    };
    let unless = if other_case {
        " unless wanted in another case"
    } else {
        ""
    };
    if order_type == "detention_quashed" && verified {
        if liberty {
            return format!("{intro} set aside a detention order and directed that the detainee{held} be freed{unless}.");
        }
        return format!("{intro} set aside a detention order{at}.");
    }
    if order_type == "detention_quashed" {
        return format!("{intro} ruled on a challenge to a detention order{at}.");
    }
    if order_type == "acquittal" {
        return format!("{intro} gave an order that refers to an acquittal and deals with custody or release{at}.");
    }
    if order_type == "conviction_set_aside" {
        return format!("{intro} dealt with custody after a conviction was set aside.");
    }
    if contempt {
        let named = if prison.is_empty() {
            String::new()
        } else {
            format!(" The prison named is {prison}.")
        };
        return format!("{intro} dealt with whether an earlier release order was followed.{named}");
    }
    if liberty {
        return format!("{intro} directed that a person{held} be freed{unless}.");
    }
    let tail = if prison.is_empty() {
        ".".to_string()
    } else {
        format!(" of a prisoner at {prison}.")
    };
    format!("{intro} ruled on bail, remission or early release{tail}")
}

fn render_order(
    m: &Map<String, Value>,
    finding: &Value,
    court: &str,
    prison: &str,
    order_type: &str,
    comp: &str,
) -> (String, String) {
    let mut state = place(finding);
    if state == "Union government" {
        state.clear();
    }
    let direction = text_val(m.get("judicial_direction_summary"));
    let liberty = directs_release(&direction);
    let other_case = other_case_re().is_match(&direction);
    let stage_3_flag = m.get("stage_3_contempt_verified").and_then(Value::as_bool);
    let contempt = stage_3_flag == Some(true);
    let case_number = {
        let a = text_val(m.get("acquittal_case_number"));
        if a.is_empty() && contempt {
            text_val(m.get("contempt_case_number"))
        } else {
            a
        }
    };
    let allow_contempt_prefix = verified_or_legacy(m, "stage_3_contempt_verified");
    let kind = case_kind(
        &case_number,
        contempt && order_type == "bail_release_order",
        allow_contempt_prefix,
    );
    let verified = verified_or_legacy(m, "stage_1_acquittal_verified");
    let courts = if court.is_empty() {
        vec!["A court".to_string()]
    } else {
        short_courts(court)
    };
    let same_place = court
        .to_ascii_lowercase()
        .replace(" and ", " & ")
        .contains(&state.to_ascii_lowercase().replace(" and ", " & "));
    let in_state = if !state.is_empty() && !same_place {
        format!(" in {state}")
    } else {
        String::new()
    };
    let when = {
        let d = fmt_date(m.get("document_date"));
        if d.is_empty() && verified_or_legacy(m, "acquittal_order_date_verified") {
            fmt_date(m.get("acquittal_order_date"))
        } else {
            d
        }
    };
    let on_date = if when.is_empty() {
        String::new()
    } else {
        format!(" on {when}")
    };

    let build_court_heads = |c: &str, state_tail: &str| -> Vec<String> {
        let mut heads = Vec::new();
        let base: Vec<String> = if !comp.is_empty() {
            vec![format!(
                "{c} ordered {comp} compensation in a custody case{state_tail}"
            )]
        } else if order_type == "detention_quashed" && verified {
            let mut b = Vec::new();
            if liberty && !prison.is_empty() {
                heads.push(format!(
                    "{c} struck down a detention order and directed release from {prison}"
                ));
            }
            if !prison.is_empty() {
                heads.push(format!(
                    "{c} struck down a detention order for a person held at {prison}"
                ));
            }
            if liberty {
                b.push(format!(
                    "{c} struck down a detention order and directed the detainee's release"
                ));
            }
            b.push(format!("{c} struck down a detention order{state_tail}"));
            b
        } else if order_type == "detention_quashed" {
            if !prison.is_empty() {
                heads.push(format!(
                    "{c} ruled on a challenge to a detention order at {prison}"
                ));
            }
            vec![format!(
                "{c} ruled on a challenge to a detention order{state_tail}"
            )]
        } else if order_type == "acquittal" {
            if !prison.is_empty() {
                heads.push(format!(
                    "{c} order refers to an acquittal in a custody case at {prison}"
                ));
            }
            vec![format!(
                "{c} order refers to an acquittal in a custody case{state_tail}"
            )]
        } else if order_type == "conviction_set_aside" {
            vec![format!(
                "{c} order on custody after a conviction was set aside{state_tail}"
            )]
        } else if contempt {
            if !prison.is_empty() {
                heads.push(format!(
                    "{c} heard a contempt plea over a release order in a case from {prison}"
                ));
            }
            vec![format!(
                "{c} heard a contempt plea over a release order{state_tail}"
            )]
        } else if liberty {
            if !prison.is_empty() {
                heads.push(format!(
                    "{c} directed the release of a person held at {prison}"
                ));
            }
            vec![format!(
                "{c} directed a person's release in a custody case{state_tail}"
            )]
        } else {
            if !prison.is_empty() {
                heads.push(format!(
                    "{c} ruled on a bail or release plea from a prisoner at {prison}"
                ));
            }
            vec![format!("{c} ruled on a bail or release plea{state_tail}")]
        };
        for b in &base {
            heads.push(format!("{b}{on_date}"));
        }
        heads.extend(base);
        heads
    };

    let mut per_court: Vec<Vec<String>> = Vec::new();
    for c in &courts {
        per_court.push(build_court_heads(c, &in_state));
    }

    let depth = per_court.iter().map(Vec::len).max().unwrap_or(0);
    let mut interleaved = Vec::new();
    for i in 0..depth {
        for h in &per_court {
            if let Some(cand) = h.get(i) {
                interleaved.push(cand.clone());
            }
        }
    }
    let mut headline = fit(&interleaved);
    if headline.is_empty() && !court.is_empty() {
        let mut courtless = build_court_heads("A court", &in_state);
        if !in_state.is_empty() {
            courtless.extend(build_court_heads("A court", ""));
        }
        headline = fit(&courtless);
    }

    let has_unverified_or_uncounted_overrun = days_opt(m.get("overrun_days")).is_some()
        || days_opt(m.get("unverified_overrun_days_claimed")).is_some()
        || m.get("stage_2_continued_detention_verified")
            .and_then(Value::as_bool)
            == Some(true);
    let closing = if has_unverified_or_uncounted_overrun {
        "No verified count of extra days in custody is on record."
    } else {
        "No extra days in custody are on record."
    };
    let court_names = if court.is_empty() {
        vec![String::new()]
    } else {
        short_courts(court)
    };
    let comp_sent = if comp.is_empty() {
        String::new()
    } else {
        format!("The court ordered {comp} in compensation.")
    };
    let mut brief = String::new();
    let mut fitted = false;
    for name in &court_names {
        let detail = order_detail(
            name, kind, &on_date, prison, order_type, verified, liberty, other_case, contempt,
        );
        let cand = join_nonempty(&[&detail, &comp_sent, closing]);
        brief = cand;
        if char_len(&brief) <= BRIEF_SOFT {
            fitted = true;
            break;
        }
    }
    if !fitted {
        let detail = order_detail(
            "", kind, &on_date, "", order_type, verified, liberty, other_case, contempt,
        );
        brief = join_nonempty(&[&detail, closing]);
    }
    (headline, brief)
}

/// Render `(headline, brief)` for one P10 finding.
pub fn render(finding: &Value) -> (String, String) {
    let Some(m) = metrics(finding) else {
        return (String::new(), String::new());
    };
    if m.is_empty() {
        return (String::new(), String::new());
    }
    let rule = text_val(finding.get("rule_triggered")).to_ascii_uppercase();
    let order_type = text_val(m.get("acquittal_order_type")).to_ascii_lowercase();
    let portal = text_val(m.get("portal_category")).to_ascii_lowercase();
    let court_raw = {
        let a = text_val(m.get("acquittal_court"));
        if a.is_empty() {
            text_val(m.get("contempt_court"))
        } else {
            a
        }
    };
    if order_type.is_empty() && court_raw.is_empty() && text_val(m.get("case_title")).is_empty() {
        return (String::new(), String::new());
    }

    let court_low = court_raw.to_ascii_lowercase();
    let is_court = court_low.contains("court") && !court_low.contains("commission");
    if order_type == "institutional_compliance_review" && !(portal == "court_portal" && is_court) {
        let (mut headline, mut brief) = render_document(m, finding, &rule);
        if !scan_forbidden_terms(&headline).is_empty() || caution_re().is_match(&headline) {
            headline = "Official record on custody and release".to_string();
        }
        if !scan_forbidden_terms(&brief).is_empty() || caution_re().is_match(&brief) {
            brief.clear();
        }
        return (cap_first(&headline), brief);
    }

    let court = if is_court {
        court_name_clean(&court_raw)
    } else {
        String::new()
    };
    let prison = clean_prison_name(&text_val(m.get("prison_name")));
    let comp = if verified_or_legacy(m, "compensation_inr_verified") {
        fmt_inr(m.get("compensation_inr"))
    } else {
        String::new()
    };
    let stage_2_verified = m
        .get("stage_2_continued_detention_verified")
        .and_then(Value::as_bool);
    let days = if stage_2_verified == Some(true) && verified_or_legacy(m, "overrun_days_verified") {
        days_opt(m.get("overrun_days"))
    } else {
        None
    };

    let (mut headline, mut brief) = match days {
        Some(d) => render_overrun(m, &court, &prison, &order_type, d, &comp),
        None => render_order(m, finding, &court, &prison, &order_type, &comp),
    };

    if headline.is_empty() {
        headline = "Court order on custody and release".to_string();
    }
    if !scan_forbidden_terms(&headline).is_empty() || caution_re().is_match(&headline) {
        let court_fallback = format!("{court} order on custody and release");
        let fallback = if !court.is_empty()
            && char_len(&court_fallback) <= HEAD_HARD
            && scan_forbidden_terms(&court).is_empty()
            && !caution_re().is_match(&court)
        {
            court_fallback
        } else {
            "Court order on custody and release".to_string()
        };
        headline = fallback;
    }
    if !scan_forbidden_terms(&brief).is_empty() || caution_re().is_match(&brief) {
        brief.clear();
    }
    (cap_first(&headline), brief)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn d26_bail_release_order_not_labeled_contempt_when_stage_3_false() {
        // Mirrors checked-in task p10-court-2025-aftab-up-sc-2025-r-0021 (even if contempt_court is populated).
        let finding = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-WARRANT-TRANSMISSION-DELAY",
            "jurisdiction": "State:Uttar Pradesh",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "bail_release_order",
                "acquittal_court": "Supreme Court of India",
                "acquittal_case_number": "SLP (Crl.) No. 5365/2025",
                "document_date": "2025-04-29",
                "prison_name": "District Jail, Ghaziabad (Dasna), Uttar Pradesh",
                "overrun_days": null,
                "stage_1_acquittal_verified": true,
                "stage_2_continued_detention_verified": false,
                "stage_3_contempt_verified": false,
                "contempt_court": "Supreme Court of India",
                "contempt_case_number": "SLP (Crl.) No. 5365/2025",
                "judicial_direction_summary": "Official signed Supreme Court release order directing bail release."
            }
        });
        let (head, brief) = render(&finding);
        let combined = format!("{head} {brief}").to_ascii_lowercase();
        assert!(!head.is_empty());
        assert!(
            !combined.contains("contempt"),
            "stage_3_contempt_verified=false must not label bail order as contempt: head={head:?} brief={brief:?}"
        );

        // Caveat regression: even with a contempt-like case number prefix, stage_3_contempt_verified=false
        // must not infer "contempt petition".
        let prefix_finding = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-RELEASE-ORDER-CONTEMPT-OVERRUN",
            "jurisdiction": "State:Maharashtra",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "bail_release_order",
                "acquittal_court": "High Court of Judicature at Bombay",
                "acquittal_case_number": "CONT.CAS(C) 12/2024",
                "document_date": "2024-09-20",
                "overrun_days": null,
                "stage_3_contempt_verified": false,
                "contempt_court": "",
                "judicial_direction_summary": "Court disposed of petition after compliance report."
            }
        });
        let (p_head, p_brief) = render(&prefix_finding);
        let p_combined = format!("{p_head} {p_brief}").to_ascii_lowercase();
        assert!(
            !p_combined.contains("contempt"),
            "stage_3_contempt_verified=false must not infer contempt petition from case prefix: head={p_head:?} brief={p_brief:?}"
        );

        // Positive case: verified Stage 3 contempt DOES describe a contempt petition.
        let verified_contempt = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-RELEASE-ORDER-CONTEMPT-OVERRUN",
            "jurisdiction": "State:Maharashtra",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "bail_release_order",
                "acquittal_court": "High Court of Judicature at Bombay",
                "acquittal_case_number": "WP No. 1441 of 2023",
                "document_date": "2024-09-20",
                "overrun_days": null,
                "stage_3_contempt_verified": true,
                "contempt_court": "High Court of Judicature at Bombay",
                "judicial_direction_summary": "Court closed contempt petition after compliance."
            }
        });
        let (v_head, v_brief) = render(&verified_contempt);
        assert!(
            v_head.to_ascii_lowercase().contains("contempt"),
            "got {v_head:?}"
        );
        assert!(
            v_brief.to_ascii_lowercase().contains("contempt petition"),
            "got {v_brief:?}"
        );
    }

    #[test]
    fn d27_unverified_overrun_days_not_reported_as_court_established_fact() {
        // Case A: stage_2_continued_detention_verified is false despite overrun_days=208.
        let unverified_s2 = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-RELEASE-ORDER-CONTEMPT-OVERRUN",
            "jurisdiction": "State:Maharashtra",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "bail_release_order",
                "acquittal_court": "High Court of Judicature at Bombay",
                "acquittal_case_number": "WP No. 1441 of 2023",
                "document_date": "2024-09-20",
                "overrun_days": 208,
                "stage_2_continued_detention_verified": false,
                "stage_3_contempt_verified": true,
                "judicial_direction_summary": "Prison confirmed open-prison transfer."
            }
        });
        let (h1, b1) = render(&unverified_s2);
        let c1 = format!("{h1} {b1}").to_ascii_lowercase();
        assert!(
            !c1.contains("208"),
            "must not state unverified 208 days: {h1:?} / {b1:?}"
        );
        assert!(
            !c1.contains("extra custody"),
            "must not state extra custody: {h1:?} / {b1:?}"
        );
        assert!(
            b1.contains("No verified count of extra days in custody is on record."),
            "got {b1:?}"
        );

        // Case B: stage_2 is true, but overrun_days_verified is explicitly false.
        let unverified_num = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-POST-ACQUITTAL-CONTEMPT-OVERRUN",
            "jurisdiction": "UT:Jammu and Kashmir",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "detention_quashed",
                "acquittal_court": "High Court of Jammu & Kashmir and Ladakh",
                "document_date": "2024-04-04",
                "overrun_days": 208,
                "stage_2_continued_detention_verified": true,
                "overrun_days_verified": false,
                "stage_3_contempt_verified": false
            }
        });
        let (h2, b2) = render(&unverified_num);
        assert!(!format!("{h2} {b2}").contains("208"), "got {h2:?} / {b2:?}");

        // Case C: stage_2 is true AND overrun_days_verified is true -> renders verified overrun.
        let verified = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-POST-ACQUITTAL-CONTEMPT-OVERRUN",
            "jurisdiction": "UT:Jammu and Kashmir",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "detention_quashed",
                "acquittal_court": "High Court of Jammu & Kashmir and Ladakh",
                "document_date": "2024-04-04",
                "overrun_days": 98,
                "stage_2_continued_detention_verified": true,
                "overrun_days_verified": true,
                "stage_3_contempt_verified": true,
                "release_verified": true,
                "release_date": "2024-04-03",
                "release_date_verified": true
            }
        });
        let (h3, b3) = render(&verified);
        assert!(h3.contains("98 days of extra custody"), "got {h3:?}");
        assert!(
            b3.contains("Release is recorded on 3 Apr 2024."),
            "got {b3:?}"
        );
    }

    #[test]
    fn d3_d14_unverified_release_date_suppressed_and_compensation_excludes_costs() {
        let finding = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-RELEASE-ORDER-CONTEMPT-OVERRUN",
            "jurisdiction": "State:Karnataka",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "detention_quashed",
                "acquittal_court": "High Court of Karnataka",
                "document_date": "2026-01-23",
                "overrun_days": 10,
                "stage_2_continued_detention_verified": true,
                "overrun_days_verified": true,
                "stage_3_contempt_verified": true,
                "release_verified": true,
                "release_date": "2025-10-24",
                "release_date_verified": false,
                "compensation_inr": 200000.0
            }
        });
        let (head, brief) = render(&finding);
        assert!(head.contains("₹2 lakh"), "got {head:?}");
        assert!(!head.contains("₹2.5 lakh"), "got {head:?}");
        assert!(brief.contains("₹2 lakh in compensation"), "got {brief:?}");
        assert!(
            !brief.contains("Release is recorded on"),
            "release_date_verified=false must suppress release date sentence: {brief:?}"
        );
    }

    #[test]
    fn audit22_23_unverified_compensation_and_fractional_overrun_suppressed() {
        // #22: compensation_inr_verified: false must suppress compensation claim
        let unverified_comp = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-RELEASE-ORDER-CONTEMPT-OVERRUN",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "bail_release_order",
                "acquittal_court": "High Court of Karnataka",
                "state_ut": "Karnataka",
                "document_date": "2026-01-23",
                "compensation_inr": 200000.0,
                "compensation_inr_verified": false
            }
        });
        let (h, b) = render(&unverified_comp);
        let combined = format!("{h} {b}");
        assert!(!combined.contains("₹2 lakh"), "got {combined:?}");
        assert!(
            !combined.to_ascii_lowercase().contains("compensation"),
            "got {combined:?}"
        );

        // #23: fractional overrun_days (0.4) and huge overrun_days (1e30) never render "0 days" or saturate
        assert_eq!(days_opt(Some(&json!(0.4))), None);
        assert_eq!(days_opt(Some(&json!(1e30))), None);
        assert_eq!(days_opt(Some(&json!(0.5))), Some(1));
    }

    #[test]
    fn plain05_stage2_nulled_overrun_verdict_and_fail_closed_verification_flags() {
        // Stage-2 verified continued detention with nulled overrun_days must NOT say "No extra days"
        let stage2_nulled = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-POST-ACQUITTAL-CONTEMPT-OVERRUN",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "detention_quashed",
                "acquittal_court": "High Court of Karnataka",
                "document_date": "2024-04-04",
                "stage_2_continued_detention_verified": true,
                "overrun_days": null,
                "overrun_days_verified": false,
                "unverified_overrun_days_claimed": 208
            }
        });
        let (_, b_s2) = render(&stage2_nulled);
        assert!(
            b_s2.contains("No verified count of extra days in custody is on record."),
            "PLAIN-05 expected unverified-count phrasing: {b_s2:?}"
        );
        assert!(
            !b_s2.contains("No extra days in custody are on record."),
            "PLAIN-05 contradicted Stage-2 detention: {b_s2:?}"
        );

        // Non-bool verification flags (null / "false" / 0) must fail closed
        for bad_flag in [json!(null), json!("false"), json!(0)] {
            let finding = json!({
                "methodology_code": "P10",
                "rule_triggered": "P10-POST-ACQUITTAL-CONTEMPT-OVERRUN",
                "anomaly_metrics": {
                    "portal_category": "court_portal",
                    "acquittal_order_type": "detention_quashed",
                    "acquittal_court": "High Court of Karnataka",
                    "document_date": "2024-04-04",
                    "overrun_days": 45,
                    "stage_1_acquittal_verified": bad_flag,
                    "stage_2_continued_detention_verified": true,
                    "overrun_days_verified": bad_flag,
                    "compensation_inr": 200000.0,
                    "compensation_inr_verified": bad_flag
                }
            });
            let (h, b) = render(&finding);
            let combined = format!("{h} {b}");
            assert!(
                !combined.contains("45 days"),
                "failed open overrun: {combined:?}"
            );
            assert!(
                !combined.contains("₹2 lakh"),
                "failed open comp: {combined:?}"
            );
            assert!(
                !combined.contains("struck down") && !combined.contains("set aside"),
                "failed open stage_1: {combined:?}"
            );
        }

        // Unverified acquittal_order_date and release_date_verified=null must be suppressed
        let unverified_dates = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-POST-ACQUITTAL-CONTEMPT-OVERRUN",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "acquittal",
                "acquittal_court": "High Court of Karnataka",
                "document_date": "2024-04-04",
                "acquittal_order_date": "2024-01-10",
                "acquittal_order_date_verified": false,
                "release_verified": true,
                "release_date": "2024-04-01",
                "release_date_verified": null,
                "stage_2_continued_detention_verified": true,
                "overrun_days": 15,
                "overrun_days_verified": true
            }
        });
        let (_, b_dates) = render(&unverified_dates);
        assert!(
            !b_dates.contains("10 Jan 2024"),
            "PLAIN-05 leaked unverified acquittal_order_date: {b_dates:?}"
        );
        assert!(
            !b_dates.contains("1 Apr 2024"),
            "PLAIN-05 leaked release_date when release_date_verified=null: {b_dates:?}"
        );

        // render_order also suppresses acquittal_order_date when acquittal_order_date_verified=false
        let order_unverified_acq = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-POST-ACQUITTAL-CONTEMPT-OVERRUN",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "acquittal",
                "acquittal_court": "High Court of Karnataka",
                "acquittal_order_date": "2024-01-10",
                "acquittal_order_date_verified": false
            }
        });
        let (ho, bo) = render(&order_unverified_acq);
        assert!(
            !format!("{ho} {bo}").contains("10 Jan 2024"),
            "PLAIN-05 render_order leaked unverified acquittal_order_date: {ho:?} / {bo:?}"
        );
    }
}
