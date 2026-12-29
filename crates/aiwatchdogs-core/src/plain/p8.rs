//! P8 plain-language writer: scheme commitments that a later official record shows
//! changed or unmet.
//!
//! Preserves `lakh crore` intact (never truncating to `lakh`), protects PIN codes and
//! notification/order IDs from Indian comma regrouping, and never converts backticks to `₹`.

use std::sync::OnceLock;

use chrono::Datelike;
use regex::{Captures, Regex};
use serde_json::{Map, Value};

use crate::plain::common::{
    cap_first, char_len, clean_str, clean_val, fmt_date_str, fmt_inr, fmt_num_f64, indian_group,
    metrics, num, parse_date, place, round_to, MONTHS,
};
use crate::safety::scan_forbidden_terms;

const HEADLINE_AIM: usize = 96;
const HEADLINE_HARD: usize = 108;
const BRIEF_AIM: usize = 245;

const TEXT_FIELDS: &[&str] = &[
    "scheme_name",
    "tranche_or_phase",
    "promised_metric",
    "revised_metric",
    "metric_unit",
    "state_or_ut",
    "walkback_document_ref",
    "walkback_summary",
    "affected_group",
    "signal_category",
    "walkback_mechanism",
];

const LOWER_OK: &[&str] = &[
    "actual",
    "actuals",
    "ad-valorem",
    "annual",
    "automatic",
    "broad",
    "capped",
    "cashless",
    "central",
    "claim",
    "collateral-free",
    "completion",
    "conditional",
    "continuous",
    "current",
    "cut",
    "deadline",
    "declined",
    "dedicated",
    "defined-benefit",
    "delayed",
    "discontinued",
    "exclusion",
    "fell",
    "flat",
    "full",
    "funding-pattern",
    "general",
    "held",
    "high",
    "inflation-adjusted",
    "interest",
    "large",
    "mandatory",
    "mission",
    "multi-year",
    "nationwide",
    "no",
    "ongoing",
    "open-ended",
    "original",
    "original-subscriber-only",
    "parity",
    "pending",
    "phased",
    "placement-linked",
    "pre-2022",
    "predictable",
    "quarterly",
    "recovery",
    "recurring",
    "reduced",
    "regular",
    "repeated",
    "replaced",
    "restricted",
    "sanction",
    "secondary-market",
    "state",
    "statutory",
    "stayed",
    "successive",
    "suspended",
    "sustained",
    "tax-exempt",
    "timely",
    "transparent",
    "unconditional",
    "unfunded",
    "uniform",
    "uninterrupted",
    "universal",
    "unlimited",
    "up",
    "zero",
];

const GROUP_LOWER_OK: &[&str] = &[
    "adult",
    "battery",
    "bereaved",
    "citizens",
    "commuters",
    "constituency",
    "crisis-affected",
    "cultivating",
    "domestic",
    "drought-affected",
    "educated",
    "elderly",
    "electric",
    "electricity",
    "eligible",
    "enrolled",
    "existing",
    "farmers",
    "formal",
    "government",
    "households",
    "indebted",
    "individual",
    "industrial",
    "insured",
    "intellectually",
    "irrigating",
    "island",
    "leveraged",
    "low-consumption",
    "merchandise",
    "minority",
    "notified",
    "nutrition",
    "old-age",
    "post-2004",
    "private",
    "public",
    "residents",
    "retail",
    "rural",
    "salaried",
    "schoolchildren",
    "secondary-market",
    "senior",
    "small",
    "smallholder",
    "state",
    "targeted",
    "taxpayers",
    "traditional",
    "university",
    "urban",
    "vehicle",
    "women",
    "youth",
];

const CLAUSE_BREAKS: &[&str] = &[
    ";",
    " with ",
    " amid ",
    " following ",
    " despite ",
    " due to ",
    " citing ",
    " while ",
    " alongside ",
    " plus ",
    " leaving ",
    " resulted in ",
];

const CAG_DANGLING: &[&str] = &[
    "rural",
    "national",
    "child",
    "integrated",
    "of",
    "the",
    "and",
    "for",
    "through",
    "including",
    "on",
    "in",
    "to",
    "year",
    "period",
    "ended",
    "building",
];

fn flag_phrases(rule: &str) -> (&'static str, &'static str) {
    match rule {
        "P8-ARREARS-OR-UNFUNDED-PROMISE" => ("unpaid dues or unmet targets", "unmet promises"),
        "P8-MIDSTREAM-BENEFIT-CUT" => ("benefits changed mid-scheme", "changed benefits"),
        "P8-PREMATURE-DISCONTINUATION" => ("a scheme or benefit ended early", "early closure"),
        "P8-ELIGIBILITY-NARROWING" => ("tighter eligibility rules", "tighter eligibility"),
        "P8-LOCKIN-OR-EXIT-RESTRICTION" => ("changed lock-in or exit terms", "changed exit terms"),
        "P8-RETROACTIVE-TAX-REVERSAL" => {
            ("a tax benefit changed after launch", "changed tax terms")
        }
        _ => ("a changed scheme commitment", "a changed commitment"),
    }
}

fn month_num(abbr3: &str) -> Option<usize> {
    match abbr3.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn bucket_ref_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\s*\((LS|RS) (UQ|SQ) \d+, (\d{4}-\d{2}-\d{2})\)\s*\z")
            .expect("valid bucket_ref_re")
    })
}

fn paren_sp_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+\([^()]*\)").expect("valid paren_sp_re"))
}

fn paren_any_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s*\([^()]*\)").expect("valid paren_any_re"))
}

fn dotted_date_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(\d{1,2})\.(\d{1,2})\.(\d{4})\b").expect("valid dotted_date_re")
    })
}

fn big_int_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\d{1,3}(?:,\d{2,3})+|\d{5,}").expect("valid big_int_re"))
}

fn big_int_id_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:pin(?:\s*code)?|postal(?:\s*code)?|zip|no\.?|number|id|ref(?:erence)?|code|memo|order|notif(?:ication)?|circular|gazette|g\.?o\.?|advt\.?|file|docket|case|serial|sr\.?|report|clause|section|para(?:graph)?|question|uq|sq|q)\s*[:#=\-\u2010-\u2015]?\s*\z",
        )
        .expect("valid big_int_id_prefix_re")
    })
}

fn pin_sep_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:,\s*|-\s*)\z").expect("valid pin_sep_prefix_re"))
}

fn name_tails_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\s+(?:Frozen Beneficiary Cap and Rate|School Education Central Grant Reduction|Central Grant Reduction|Outlay Cut|Outlay Reduction|Allocation Reduction|Budget Execution Shortfall|Budget Delivery|Welfare Outlay Shortfall|Delivery Shortfall|Staffing Shortfall|Adoption Shortfall|Coverage Gap|Release and Utilisation Gap|Non-Implementation|Non-Disbursement|Bereavement Grant Non-Release|Non-Release|State Opt-Out|Restructuring|Complete Fund Freeze|Disbursement Contraction|Share-Sale Revision and Stay|Revenue Arrears Foregone|Subsidy Delivery|Pending Farmer Claims|Bi-Monthly Compensation Arrears|Demand|Rural Housing Completion)\z",
        )
        .expect("valid name_tails_re")
    })
}

fn cag_generic_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)compliance|sector|report of|comptroller|c&ag|auditor|\Aof the|government of|performance and|\Ageneral\b|\Asocial\b|public sector enterprises",
        )
        .expect("valid cag_generic_re")
    })
}

fn quote_signal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:not|no|short|shortfall|delay\w*|unspent|unutili[sz]ed|pending|excess|incomplete|idle|lapsed?|surrender\w*|outstanding|without|failed|lack\w*|arrears?|loss|denied|remained|savings|diver\w+|non-\w+|only|against)\b",
        )
        .expect("valid quote_signal_re")
    })
}

fn quote_avoid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)misappropriat|embezzl|fraud|corrupt|scam|bogus|fake|forg|siphon|collusi|favour|theft|criminal|illegal|\b(?:Shri|Smt|Mr|Mrs|Ms|Dr)\b\.?",
        )
        .expect("valid quote_avoid_re")
    })
}

fn quote_lead_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\A(?:However|Further|Thus|Also|Moreover|Besides|Similarly|Hence|Therefore),?\s+",
        )
        .expect("valid quote_lead_re")
    })
}

fn quote_rough_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"[;!?—–"“”…:]|[A-Za-z]{3,}\d|\d[A-Z][a-z]|\.[A-Za-z]|\s[a-z]{1,2}\s[a-z]{1,2}\s"#,
        )
        .expect("valid quote_rough_re")
    })
}

fn rupee_lakh_crore_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)₹\s?([\d,]+(?:\.\d+)?)\s*(lakh\s+crore|crore|lakh)\b")
            .expect("valid rupee_lakh_crore_re")
    })
}

fn regroup_big_ints(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut last = 0usize;
    for m in big_int_re().find_iter(text) {
        let s = m.start();
        let e = m.end();
        let raw = m.as_str();
        out.push_str(&text[last..s]);

        // Emulate (?<![\d.,/-]) ... (?![\d.,]*\d|-\d)
        let left_blocked = text[..s]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_digit() || matches!(c, '.' | ',' | '/' | '-'));
        let rest = &text[e..];
        let right_blocked = {
            let trimmed_punct = rest.trim_start_matches(['.', ',']);
            let has_following_digit = trimmed_punct
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit());
            let has_dash_digit = rest
                .strip_prefix('-')
                .and_then(|r| r.chars().next())
                .is_some_and(|c| c.is_ascii_digit());
            has_following_digit || has_dash_digit
        };

        if left_blocked || right_blocked {
            out.push_str(raw);
            last = e;
            continue;
        }

        let keep_raw = if raw.contains(',') {
            false
        } else {
            let pref_start = text[..s]
                .char_indices()
                .rev()
                .nth(31)
                .map(|(i, _)| i)
                .unwrap_or(0);
            let prefix = &text[pref_start..s];
            big_int_id_prefix_re().is_match(prefix)
                || text[..s]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c == '#' || c == '/')
                || rest.starts_with('/')
                || (raw.len() == 6
                    && raw
                        .as_bytes()
                        .first()
                        .is_some_and(|b| (b'1'..=b'8').contains(b))
                    && pin_sep_prefix_re().is_match(prefix))
        };

        if keep_raw {
            out.push_str(raw);
        } else {
            let stripped = raw.replace(',', "");
            if stripped.starts_with('0')
                || stripped.len() > 15
                || !stripped.bytes().all(|b| b.is_ascii_digit())
            {
                out.push_str(raw);
            } else {
                out.push_str(&indian_group(&stripped));
            }
        }
        last = e;
    }
    out.push_str(&text[last..]);
    out
}

fn replace_dotted_dates(text: &str) -> String {
    dotted_date_re()
        .replace_all(text, |caps: &Captures<'_>| {
            let d = caps
                .get(1)
                .and_then(|m| m.as_str().parse::<u32>().ok())
                .unwrap_or(0);
            let mo = caps
                .get(2)
                .and_then(|m| m.as_str().parse::<usize>().ok())
                .unwrap_or(0);
            let yr = caps.get(3).map(|m| m.as_str()).unwrap_or("");
            if (1..=12).contains(&mo) && (1..=31).contains(&d) {
                format!("{d} {} {yr}", MONTHS[mo - 1])
            } else {
                caps.get(0).map(|m| m.as_str()).unwrap_or("").to_string()
            }
        })
        .into_owned()
}

/// Tidy an engine phrase into reader text: rupee units (preserving `lakh crore`!),
/// Indian grouping (preserving PIN codes and IDs!), never turning backticks into `₹`.
pub fn tidy(raw: &str) -> String {
    tidy_opts(raw, false)
}

fn tidy_opts(raw: &str, keep_parens: bool) -> String {
    let mut text = clean_str(raw);
    if text.is_empty() {
        return String::new();
    }
    if !keep_parens {
        text = paren_sp_re().replace_all(&text, "").into_owned();
    }

    // \b(?:Rs\.?|INR)\s?(?=[\d~]) -> ₹ (word boundary prevents FIRs 120 -> FI₹120)
    static RS_INR_RE: OnceLock<Regex> = OnceLock::new();
    let rs_re = RS_INR_RE.get_or_init(|| Regex::new(r"\b(?:Rs\.?|INR)\s?([\d~])").expect("valid"));
    text = rs_re.replace_all(&text, "₹$1").into_owned();

    static TILDE_RS_RE: OnceLock<Regex> = OnceLock::new();
    text = TILDE_RS_RE
        .get_or_init(|| Regex::new(r"(?:~\s?₹|₹\s?~)").expect("valid"))
        .replace_all(&text, "about ₹")
        .into_owned();

    static RS_SP_RE: OnceLock<Regex> = OnceLock::new();
    text = RS_SP_RE
        .get_or_init(|| Regex::new(r"₹\s+(\d)").expect("valid"))
        .replace_all(&text, "₹$1")
        .into_owned();

    // Preserve `lakh crore` BEFORE converting standalone `Cr`/`L`/`Lakh`!
    static LAKH_CRORE_RE: OnceLock<Regex> = OnceLock::new();
    text = LAKH_CRORE_RE
        .get_or_init(|| Regex::new(r"(?i)(₹[\d,.]+)\s?(?:lakh\s+crore)\b").expect("valid"))
        .replace_all(&text, "$1 lakh crore")
        .into_owned();

    static CRORE_RE: OnceLock<Regex> = OnceLock::new();
    text = CRORE_RE
        .get_or_init(|| Regex::new(r"(₹[\d,.]+)\s?(?:Cr|cr|Crore)\b\.?").expect("valid"))
        .replace_all(&text, "$1 crore")
        .into_owned();

    // Convert `₹12.5 L` / `₹12.5 Lakh` ONLY when NOT followed by ` crore`!
    static LAKH_ONLY_RE: OnceLock<Regex> = OnceLock::new();
    let lakh_re =
        LAKH_ONLY_RE.get_or_init(|| Regex::new(r"(₹[\d,.]+)\s?(?:L|Lakh)\b").expect("valid"));
    {
        let mut rebuilt = String::with_capacity(text.len());
        let mut last = 0usize;
        for caps in lakh_re.captures_iter(&text) {
            let m0 = caps.get(0).expect("m0");
            let m1 = caps.get(1).expect("m1");
            rebuilt.push_str(&text[last..m0.start()]);
            let rest = text[m0.end()..].trim_start();
            let followed_by_crore = rest
                .get(..5)
                .is_some_and(|s| s.eq_ignore_ascii_case("crore"))
                && !rest
                    .as_bytes()
                    .get(5)
                    .is_some_and(|b| b.is_ascii_alphanumeric());
            if followed_by_crore {
                rebuilt.push_str(m0.as_str());
            } else {
                rebuilt.push_str(m1.as_str());
                rebuilt.push_str(" lakh");
            }
            last = m0.end();
        }
        rebuilt.push_str(&text[last..]);
        text = rebuilt;
    }

    static INR_UNIT_RE: OnceLock<Regex> = OnceLock::new();
    text = INR_UNIT_RE
        .get_or_init(|| Regex::new(r"\bINR (crore|lakh)").expect("valid"))
        .replace_all(&text, "₹ $1")
        .into_owned();

    static PER_YR_RE: OnceLock<Regex> = OnceLock::new();
    text = PER_YR_RE
        .get_or_init(|| Regex::new(r"/\s?(?:yr|year)\b").expect("valid"))
        .replace_all(&text, " a year")
        .into_owned();

    static PER_MO_RE: OnceLock<Regex> = OnceLock::new();
    text = PER_MO_RE
        .get_or_init(|| Regex::new(r"/\s?(?:mo|month)\b").expect("valid"))
        .replace_all(&text, " a month")
        .into_owned();

    static PER_DAY_RE: OnceLock<Regex> = OnceLock::new();
    text = PER_DAY_RE
        .get_or_init(|| Regex::new(r"/\s?[Dd]ay\b").expect("valid"))
        .replace_all(&text, " a day")
        .into_owned();

    static PER_UNIT_RE: OnceLock<Regex> = OnceLock::new();
    text = PER_UNIT_RE
        .get_or_init(|| {
            Regex::new(r"/(family|cylinder|unit|kWh|instalment|acre)\b").expect("valid")
        })
        .replace_all(&text, " per $1")
        .into_owned();

    static ARROW_RE: OnceLock<Regex> = OnceLock::new();
    text = ARROW_RE
        .get_or_init(|| Regex::new(r"\s*->\s*").expect("valid"))
        .replace_all(&text, " to ")
        .into_owned();

    static GT_NUM_RE: OnceLock<Regex> = OnceLock::new();
    text = GT_NUM_RE
        .get_or_init(|| Regex::new(r">\s?(\d)").expect("valid"))
        .replace_all(&text, "over $1")
        .into_owned();

    static NUM_PLUS_RE: OnceLock<Regex> = OnceLock::new();
    text = NUM_PLUS_RE
        .get_or_init(|| Regex::new(r"\b(\d[\d,]*)\+(\s)").expect("valid"))
        .replace_all(&text, "over $1$2")
        .into_owned();

    text = text.replace(" + ", " and ").replace(" & ", " and ");

    static FY_RE: OnceLock<Regex> = OnceLock::new();
    text = FY_RE
        .get_or_init(|| Regex::new(r"\bFY\s?(\d{4}-\d{2})").expect("valid"))
        .replace_all(&text, "$1")
        .into_owned();

    static BE_YR_RE: OnceLock<Regex> = OnceLock::new();
    text = BE_YR_RE
        .get_or_init(|| Regex::new(r"(\d{4}-\d{2}) BE\b").expect("valid"))
        .replace_all(&text, "$1 budget")
        .into_owned();

    static RE_YR_RE: OnceLock<Regex> = OnceLock::new();
    text = RE_YR_RE
        .get_or_init(|| Regex::new(r"(\d{4}-\d{2}) RE\b").expect("valid"))
        .replace_all(&text, "$1 revised estimate")
        .into_owned();

    static BE_RE: OnceLock<Regex> = OnceLock::new();
    text = BE_RE
        .get_or_init(|| Regex::new(r"\bBE\b").expect("valid"))
        .replace_all(&text, "budget")
        .into_owned();

    static SLASHED_RE: OnceLock<Regex> = OnceLock::new();
    text = SLASHED_RE
        .get_or_init(|| Regex::new(r"\b[Ss]lashed\b").expect("valid"))
        .replace_all(&text, |caps: &Captures<'_>| {
            if caps.get(0).is_some_and(|m| m.as_str().starts_with('S')) {
                "Cut"
            } else {
                "cut"
            }
        })
        .into_owned();

    text = replace_dotted_dates(&text);
    text = regroup_big_ints(&text);

    // (?<=\S)[–—](?=\S) -> '-'
    {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        for (i, &ch) in chars.iter().enumerate() {
            if (ch == '–' || ch == '—')
                && i > 0
                && !chars[i - 1].is_whitespace()
                && i + 1 < chars.len()
                && !chars[i + 1].is_whitespace()
            {
                out.push('-');
            } else {
                out.push(ch);
            }
        }
        text = out;
    }

    static ONLY_LEAD_RE: OnceLock<Regex> = OnceLock::new();
    let stripped_only = ONLY_LEAD_RE
        .get_or_init(|| Regex::new(r"\AOnly\s+").expect("valid"))
        .replace(&text, "")
        .into_owned();
    text = cap_first(&stripped_only);

    static PARL_Q_RE: OnceLock<Regex> = OnceLock::new();
    text = PARL_Q_RE
        .get_or_init(|| {
            Regex::new(r"\s*\b(?:reported |cited )?in (?:RS|LS) Q\s?\d+\b").expect("valid")
        })
        .replace_all(&text, "")
        .into_owned();

    static DASH_COMMA_RE: OnceLock<Regex> = OnceLock::new();
    text = DASH_COMMA_RE
        .get_or_init(|| Regex::new(r"\s*[–—]\s*").expect("valid"))
        .replace_all(&text, ", ")
        .into_owned();

    static SEMI_COMMA_RE: OnceLock<Regex> = OnceLock::new();
    text = SEMI_COMMA_RE
        .get_or_init(|| Regex::new(r"\s*;\s*").expect("valid"))
        .replace_all(&text, ", ")
        .into_owned();

    text = text.replace(['!', '?'], "");

    static SP_COMMA_RE: OnceLock<Regex> = OnceLock::new();
    text = SP_COMMA_RE
        .get_or_init(|| Regex::new(r"\s+,").expect("valid"))
        .replace_all(&text, ",")
        .into_owned();

    clean_str(&text).trim_end_matches('.').trim().to_string()
}

fn fit_clause(text: &str, limit: usize, floor: usize) -> String {
    let trimmed = text.trim();
    if char_len(trimmed) <= limit {
        return trimmed.to_string();
    }
    let mut best: Option<usize> = None;
    for sep in CLAUSE_BREAKS {
        let mut start = 0usize;
        while let Some(rel) = trimmed[start..].find(sep) {
            let pos = start + rel;
            let chars_before = char_len(&trimmed[..pos]);
            if chars_before >= floor && chars_before <= limit {
                best = Some(best.map_or(pos, |b| b.max(pos)));
            }
            start = pos + sep.len();
        }
    }
    match best {
        Some(pos) => trimmed[..pos].trim_end_matches([' ', ',']).to_string(),
        None => String::new(),
    }
}

fn fit_source(raw: Option<&Value>, limit: usize) -> String {
    let text = clean_val(raw);
    if text.is_empty() || limit == 0 {
        return String::new();
    }
    let whole = tidy(&text);
    if char_len(&whole) <= limit {
        return whole;
    }
    static SEMI_SPLIT: OnceLock<Regex> = OnceLock::new();
    let pieces: Vec<String> = SEMI_SPLIT
        .get_or_init(|| Regex::new(r"\s*;\s*").expect("valid"))
        .split(&text)
        .map(tidy)
        .filter(|p| !p.is_empty())
        .collect();
    let mut out = String::new();
    for piece in &pieces {
        let joined = if out.is_empty() {
            piece.clone()
        } else {
            format!("{out}, {piece}")
        };
        if char_len(&joined) > limit {
            break;
        }
        out = joined;
    }
    if !out.is_empty() {
        return out;
    }
    let first = pieces.first().map(String::as_str).unwrap_or(&whole);
    fit_clause(first, limit, 18)
}

fn lower_first(text: &str, allowed: &[&str]) -> String {
    if text.is_empty() {
        return String::new();
    }
    let first = text.split([' ', ',']).next().unwrap_or("");
    let mut chars = first.chars();
    let first_is_upper = chars.next().is_some_and(char::is_uppercase);
    let rest = chars.as_str();
    let rest_is_lower = rest == rest.to_lowercase();
    if first_is_upper && rest_is_lower && allowed.contains(&first.to_lowercase().as_str()) {
        let mut all = text.chars();
        if let Some(c0) = all.next() {
            return format!("{}{}", c0.to_lowercase(), all.as_str());
        }
    }
    text.to_string()
}

fn crore_str(raw: &str) -> String {
    let cleaned = raw.replace(',', "");
    let Ok(n) = cleaned.trim().parse::<f64>() else {
        return String::new();
    };
    if !n.is_finite() || n < 0.0 {
        return String::new();
    }
    if n > 0.0 && n < 1.0 {
        if round_to(n * 100.0, 2) >= 100.0 {
            return "₹1 crore".to_string();
        }
        let num_s = fmt_num_f64(n * 100.0, 2);
        if num_s.is_empty() {
            return String::new();
        }
        return format!("₹{num_s} lakh");
    }
    let num_s = fmt_num_f64(n, 2);
    if num_s.is_empty() {
        return String::new();
    }
    format!("₹{num_s} crore")
}

fn int_str(raw: &str) -> String {
    let cleaned = raw.replace(',', "");
    let Ok(n) = cleaned.trim().parse::<f64>() else {
        return String::new();
    };
    if !n.is_finite() || n < 0.0 {
        return String::new();
    }
    fmt_num_f64(n.trunc(), 0)
}

fn ref_date(ref_s: &str) -> String {
    static ISO_RE: OnceLock<Regex> = OnceLock::new();
    if let Some(caps) = ISO_RE
        .get_or_init(|| Regex::new(r"\((\d{4}-\d{2}-\d{2})\)").expect("valid"))
        .captures(ref_s)
    {
        return fmt_date_str(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
    }
    static WORDED_RE: OnceLock<Regex> = OnceLock::new();
    if let Some(caps) = WORDED_RE
        .get_or_init(|| Regex::new(r"\((\d{1,2}) ([A-Za-z]{3,9}) (\d{4})\)").expect("valid"))
        .captures(ref_s)
    {
        let day = caps
            .get(1)
            .and_then(|m| m.as_str().parse::<u32>().ok())
            .unwrap_or(0);
        let mon_str = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let yr = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        if let Some(mo) = mon_str.get(..3).and_then(month_num) {
            return format!("{day} {} {yr}", MONTHS[mo - 1]);
        }
    }
    String::new()
}

fn source_phrase(m: &Map<String, Value>) -> String {
    let ref_s = clean_val(m.get("walkback_document_ref"));
    let when = ref_date(&ref_s);
    let dated = if when.is_empty() {
        String::new()
    } else {
        format!(" of {when}")
    };
    let low = ref_s.to_ascii_lowercase();
    let padded = format!(" {low} ");
    if low.starts_with("lok sabha") || padded.contains(" lok sabha ") {
        return format!("a Lok Sabha answer{dated}");
    }
    if low.starts_with("rajya sabha") || padded.contains(" rajya sabha ") {
        return format!("a Rajya Sabha answer{dated}");
    }
    if low.contains("cag") || low.contains("comptroller") {
        return "a CAG audit report".to_string();
    }
    static BILL_RE: OnceLock<Regex> = OnceLock::new();
    if let Some(caps) = BILL_RE
        .get_or_init(|| Regex::new(r"Finance (?:\(No\. 2\) )?(Bill|Act),? (\d{4})").expect("valid"))
        .captures(&ref_s)
    {
        return format!(
            "the Finance {} {}",
            caps.get(1).map(|x| x.as_str()).unwrap_or(""),
            caps.get(2).map(|x| x.as_str()).unwrap_or("")
        );
    }
    static BUDGET_RE: OnceLock<Regex> = OnceLock::new();
    if let Some(caps) = BUDGET_RE
        .get_or_init(|| Regex::new(r"Union Budget (\d{4}-\d{2})").expect("valid"))
        .captures(&ref_s)
    {
        let kind = if low.contains("speech") {
            "speech"
        } else if low.contains("memorandum") {
            "memorandum"
        } else {
            "document"
        };
        return format!(
            "the Union Budget {} {kind}",
            caps.get(1).map(|x| x.as_str()).unwrap_or("")
        );
    }
    if low.starts_with("prs") {
        return "a PRS budget analysis".to_string();
    }
    if low.starts_with("pib") {
        return "a PIB factsheet".to_string();
    }
    "an official record".to_string()
}

fn state_name(finding: &Value, m: &Map<String, Value>) -> String {
    let st = clean_val(m.get("state_or_ut"));
    if !st.is_empty() {
        return st;
    }
    let where_s = place(finding);
    if where_s == "Union government" {
        String::new()
    } else {
        where_s
    }
}

fn rule_code(finding: &Value, m: &Map<String, Value>) -> String {
    let rule = clean_val(finding.get("rule_triggered")).to_ascii_uppercase();
    if matches!(
        rule.as_str(),
        "P8-ARREARS-OR-UNFUNDED-PROMISE"
            | "P8-MIDSTREAM-BENEFIT-CUT"
            | "P8-PREMATURE-DISCONTINUATION"
            | "P8-ELIGIBILITY-NARROWING"
            | "P8-LOCKIN-OR-EXIT-RESTRICTION"
            | "P8-RETROACTIVE-TAX-REVERSAL"
    ) {
        return rule;
    }
    let cat_raw = {
        let a = clean_val(m.get("signal_category"));
        if a.is_empty() {
            clean_val(m.get("walkback_mechanism"))
        } else {
            a
        }
    };
    let cat = cat_raw.to_ascii_uppercase().replace('_', "-");
    if cat.is_empty() {
        rule
    } else {
        format!("P8-{cat}")
    }
}

fn join_sentences(sentences: Vec<String>, limit: usize) -> String {
    let mut kept: Vec<String> = sentences
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    while kept.len() > 1 && char_len(&kept.join(" ")) > limit {
        kept.pop();
    }
    kept.join(" ")
}

fn pick_headline(options: &[String]) -> String {
    let filled: Vec<&String> = options.iter().filter(|o| !o.is_empty()).collect();
    for limit in [HEADLINE_AIM, HEADLINE_HARD] {
        for opt in &filled {
            if char_len(opt) <= limit {
                return (*opt).clone();
            }
        }
    }
    filled
        .into_iter()
        .min_by_key(|o| char_len(o))
        .cloned()
        .unwrap_or_default()
}

fn cag_subject(m: &Map<String, Value>, state: &str) -> String {
    let name = clean_val(m.get("scheme_name"));
    let mut topic = name
        .split_once('—')
        .map(|(_, r)| clean_str(r))
        .unwrap_or_default();
    static SF_RE: OnceLock<Regex> = OnceLock::new();
    if SF_RE
        .get_or_init(|| Regex::new(r"(?i)\AState Finances? Audit").expect("valid"))
        .is_match(&topic)
    {
        return if state.is_empty() {
            "state finances".to_string()
        } else {
            format!("{state} state finances")
        };
    }
    if topic.is_empty() || cag_generic_re().is_match(&topic) {
        return state.to_string();
    }
    static STRIP_HEAD: OnceLock<Regex> = OnceLock::new();
    topic = STRIP_HEAD
        .get_or_init(|| {
            Regex::new(r"\A(?:Report on Performance Audit of|Implementation of|Functioning of|Outcomes of)\s+")
                .expect("valid")
        })
        .replace(&topic, "")
        .into_owned();
    static FOR_PERIOD: OnceLock<Regex> = OnceLock::new();
    topic = FOR_PERIOD
        .get_or_init(|| Regex::new(r"\s+for the (?:year|period)\b.*\z").expect("valid"))
        .replace(&topic, "")
        .into_owned();
    static INCL_RE: OnceLock<Regex> = OnceLock::new();
    topic = INCL_RE
        .get_or_init(|| Regex::new(r"\s+including\b.*\z").expect("valid"))
        .replace(&topic, "")
        .into_owned();
    static IN_STATE_RE: OnceLock<Regex> = OnceLock::new();
    topic = IN_STATE_RE
        .get_or_init(|| Regex::new(r"\s+in the State\z").expect("valid"))
        .replace(&topic, "")
        .into_owned();
    topic = clean_str(&topic);
    let words: Vec<&str> = topic.split_whitespace().collect();
    if words.is_empty()
        || words
            .last()
            .is_some_and(|w| CAG_DANGLING.contains(&w.to_ascii_lowercase().as_str()))
    {
        return state.to_string();
    }
    if !state.is_empty() {
        let topic_low = topic.to_ascii_lowercase();
        let state_low = state.to_ascii_lowercase();
        let state_first = state_low.split_whitespace().next().unwrap_or("");
        if !topic_low.contains(&state_low) && !topic_low.contains(state_first) {
            topic = format!("{topic} in {state}");
        }
    }
    if char_len(&topic) <= 64 {
        topic
    } else {
        state.to_string()
    }
}

fn split_cag_sentences(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < chars.len() {
        let (b_idx, ch) = chars[i];
        if ch == '.' && i > 0 {
            let prev = chars[i - 1].1;
            let prev_ok = prev.is_ascii_alphanumeric() || matches!(prev, ')' | '%');
            let prev_sp_ok = prev == ' '
                && i >= 2
                && (chars[i - 2].1.is_ascii_alphanumeric() || matches!(chars[i - 2].1, ')' | '%'));
            if (prev_ok || prev_sp_ok) && i + 1 < chars.len() && chars[i + 1].1.is_whitespace() {
                let mut j = i + 1;
                while j < chars.len() && chars[j].1.is_whitespace() {
                    j += 1;
                }
                if j < chars.len() && (chars[j].1.is_ascii_uppercase() || chars[j].1 == '₹') {
                    parts.push(clean_str(&text[start..b_idx]));
                    start = chars[j].0;
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    if start < text.len() {
        parts.push(clean_str(&text[start..]));
    }
    parts
}

fn cag_quote(m: &Map<String, Value>) -> String {
    let mut text = clean_val(m.get("walkback_summary"));
    static CAG_PREF_RE: OnceLock<Regex> = OnceLock::new();
    text = CAG_PREF_RE
        .get_or_init(|| Regex::new(r"\ACAG Audit Finding\s*\([^)]*\):\s*").expect("valid"))
        .replace(&text, "")
        .into_owned();
    static PARA_PAREN_RE: OnceLock<Regex> = OnceLock::new();
    text = PARA_PAREN_RE
        .get_or_init(|| Regex::new(r"\(Paragraph[^)]*\)").expect("valid"))
        .replace_all(&text, "")
        .into_owned();
    text = clean_str(&text);
    static RS_SP: OnceLock<Regex> = OnceLock::new();
    text = RS_SP
        .get_or_init(|| Regex::new(r"₹\s+(\d)").expect("valid"))
        .replace_all(&text, "₹$1")
        .into_owned();
    static LP_SP: OnceLock<Regex> = OnceLock::new();
    text = LP_SP
        .get_or_init(|| Regex::new(r"\(\s+").expect("valid"))
        .replace_all(&text, "(")
        .into_owned();

    let mut sentences: Vec<String> = split_cag_sentences(&text)
        .into_iter()
        .filter(|p| !p.is_empty())
        .map(|p| {
            let stripped = quote_lead_re().replace(&p, "");
            cap_first(stripped.trim_end_matches('.').trim())
        })
        .collect();

    let rev = clean_val(m.get("revised_metric"));
    if let Some(caps) = rupee_lakh_crore_re().captures(&rev) {
        if let Some(fig) = caps.get(1) {
            let fig_s = fig.as_str();
            sentences.retain(|p| p.contains(fig_s));
        }
    }
    let Some(sentence) = sentences.into_iter().next() else {
        return String::new();
    };
    let slen = char_len(&sentence);
    if !(45..=185).contains(&slen) || (text.ends_with(&sentence) && !text.ends_with('.')) {
        return String::new();
    }
    if quote_rough_re().is_match(&sentence) {
        return String::new();
    }
    if [
        "Of these",
        "It ",
        "These ",
        "They ",
        "He ",
        "She ",
        "The same ",
    ]
    .iter()
    .any(|p| sentence.starts_with(p))
    {
        return String::new();
    }
    if !sentence.chars().next().is_some_and(char::is_uppercase)
        || !quote_signal_re().is_match(&sentence)
        || quote_avoid_re().is_match(&sentence)
    {
        return String::new();
    }
    if !scan_forbidden_terms(&sentence).is_empty() {
        return String::new();
    }
    sentence
}

fn family_cag(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    let name = clean_val(m.get("scheme_name"));
    let unit_str = clean_val(m.get("metric_unit"));
    if !name.contains("CAG Audit") && !unit_str.starts_with("CAG audited") {
        return None;
    }
    let state = state_name(finding, m);
    let subject = cag_subject(m, &state);
    let rev = clean_val(m.get("revised_metric"));
    let amount = if let Some(caps) = rupee_lakh_crore_re().captures(&rev) {
        let fig_raw = caps
            .get(1)
            .map(|x| x.as_str())
            .unwrap_or("")
            .replace(',', "");
        if let Ok(v) = fig_raw.parse::<f64>() {
            if v.is_finite() && v > 0.0 && round_to(v, 2) > 0.0 {
                let unit_raw = caps.get(2).map(|x| x.as_str()).unwrap_or("");
                let unit_norm = unit_raw
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .to_ascii_lowercase();
                let num_s = fmt_num_f64(v, 2);
                if num_s.is_empty() || num_s == "0" {
                    fmt_inr(finding.get("monetary_exposure_inr"))
                } else {
                    format!("₹{num_s} {unit_norm}")
                }
            } else {
                fmt_inr(finding.get("monetary_exposure_inr"))
            }
        } else {
            fmt_inr(finding.get("monetary_exposure_inr"))
        }
    } else {
        fmt_inr(finding.get("monetary_exposure_inr"))
    };

    let lead = if subject.is_empty() {
        "CAG audit report".to_string()
    } else {
        format!("CAG audit of {subject}")
    };
    let headline = if !amount.is_empty() {
        pick_headline(&[
            format!("{lead} records a finding involving {amount}"),
            format!("{lead}: finding involves {amount}"),
        ])
    } else {
        pick_headline(&[
            format!("{lead} records an observation on funds or delivery"),
            format!("{lead} records an observation"),
        ])
    };

    static PAGE_RE: OnceLock<Regex> = OnceLock::new();
    let page_haystack = format!("{} {}", clean_val(m.get("walkback_summary")), rev);
    let where_s = PAGE_RE
        .get_or_init(|| Regex::new(r"\bp\.\s?(\d+)").expect("valid"))
        .captures(&page_haystack)
        .and_then(|c| c.get(1))
        .map(|pg| format!("page {} of ", pg.as_str()))
        .unwrap_or_default();
    let on_state = if state.is_empty() {
        String::new()
    } else {
        format!(" on {state}")
    };
    let quote = cag_quote(m);
    if !quote.is_empty() {
        let brief =
            format!("From {where_s}a CAG audit report{on_state}. The report says: '{quote}'.");
        if char_len(&brief) <= 255 {
            return Some((headline, brief));
        }
    }
    let figure = if amount.is_empty() {
        String::new()
    } else {
        format!(" The figure cited is {amount}.")
    };
    let brief = format!(
        "From {where_s}a CAG audit report{on_state}.{figure} The audit agents filed it as a gap between sanctioned funds and what was delivered."
    );
    Some((headline, brief))
}

fn family_nsap_cap(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let rev = clean_val(m.get("revised_metric"));
    let caps = RE
        .get_or_init(|| {
            Regex::new(r"Capped at (\d{1,2}\.\d{1,2}\.\d{4}) ceiling \(([\d,]+) cohort\)")
                .expect("valid")
        })
        .captures(&rev)?;
    let state = state_name(finding, m);
    if state.is_empty() {
        return None;
    }
    let since = replace_dotted_dates(caps.get(1)?.as_str());
    let count = int_str(caps.get(2)?.as_str());
    if count.is_empty() {
        return None;
    }
    let headline = pick_headline(&[
        format!("Central pension cap for {state} held at {count} beneficiaries since {since}"),
        format!("Central pension cap for {state} held at {count} since {since}"),
    ]);
    let brief = join_sentences(
        vec![
            format!(
                "{} shows the National Social Assistance Programme cap for {state} fixed at {count} old-age pensioners since {since}.",
                cap_first(&source_phrase(m))
            ),
            "The central pension rate is unchanged and no revision is proposed.".to_string(),
        ],
        BRIEF_AIM,
    );
    Some((headline, brief))
}

fn family_minority_scholarship(
    finding: &Value,
    m: &Map<String, Value>,
) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let tr = clean_val(m.get("tranche_or_phase"));
    let caps = RE
        .get_or_init(|| {
            Regex::new(r"INR ([\d.,]+) Cr in (\d{4}-\d{2}) to INR ([\d.,]+) Cr in (\d{4}-\d{2})")
                .expect("valid")
        })
        .captures(&tr)?;
    let state = state_name(finding, m);
    if state.is_empty()
        || !clean_val(m.get("scheme_name"))
            .to_ascii_lowercase()
            .contains("scholarship")
    {
        return None;
    }
    let before = crore_str(caps.get(1)?.as_str());
    let y1 = caps.get(2)?.as_str();
    let after = crore_str(caps.get(3)?.as_str());
    let y2 = caps.get(4)?.as_str();
    if before.is_empty() || after.is_empty() {
        return None;
    }
    let headline = pick_headline(&[
        format!("Minority scholarship funds for {state} fell from {before} to {after} in {y2}"),
        format!("Minority scholarship funds for {state} fell to {after} in {y2}"),
    ]);
    let more = if clean_val(m.get("revised_metric")).contains("not approved beyond 2021-22") {
        "The record says the schemes were not approved beyond 2021-22.".to_string()
    } else {
        String::new()
    };
    let brief = join_sentences(
        vec![
            format!(
                "{} shows sanctioned minority scholarship funds for {state} fell from {before} in {y1} to {after} in {y2}.",
                cap_first(&source_phrase(m))
            ),
            more,
        ],
        BRIEF_AIM,
    );
    Some((headline, brief))
}

fn family_sgb_tranche(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let tr = clean_val(m.get("tranche_or_phase"));
    let caps = RE
        .get_or_init(|| {
            Regex::new(
                r"SGB (\d{4}-\d{2}) Series ([IVXLC]+) \(Issued (\d{4}-\d{2}-\d{2}), Matures (\d{4}-\d{2}-\d{2})",
            )
            .expect("valid")
        })
        .captures(&tr)?;
    let revised = clean_val(m.get("revised_metric"));
    if !revised.contains("riginal-subscriber-only") {
        return None;
    }
    let series = format!("{} Series {}", caps.get(1)?.as_str(), caps.get(2)?.as_str());
    let issued = fmt_date_str(caps.get(3)?.as_str());
    let matures = fmt_date_str(caps.get(4)?.as_str());
    static START_RE: OnceLock<Regex> = OnceLock::new();
    let since = START_RE
        .get_or_init(|| Regex::new(r"from (\d{1,2} [A-Z][a-z]{2} \d{4})").expect("valid"))
        .captures(&revised)
        .and_then(|c| c.get(1))
        .map(|s| format!(" from {}", s.as_str()))
        .unwrap_or_default();
    let headline = format!("Gold bond {series}: tax-free redemption now only for original buyers");
    let size = fmt_inr(finding.get("monetary_exposure_inr"));
    let brief = join_sentences(
        vec![
            format!(
                "{} limits the tax exemption at maturity to original subscribers{since}.",
                cap_first(&source_phrase(m))
            ),
            format!(
                "This Sovereign Gold Bond was issued on {issued} and matures on {matures}, and those who bought it on the exchange will be taxed."
            ),
            if size.is_empty() {
                String::new()
            } else {
                format!("The series raised {size}.")
            },
        ],
        BRIEF_AIM,
    );
    Some((headline, brief))
}

fn family_mgnrega_delay(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let tr = clean_val(m.get("tranche_or_phase"));
    let caps = RE
        .get_or_init(|| {
            Regex::new(r"([\d,]+) Delay Compensation Claims Logged vs ([\d,]+) Processed/Rejected")
                .expect("valid")
        })
        .captures(&tr)?;
    let state = state_name(finding, m);
    if state.is_empty() {
        return None;
    }
    let logged = int_str(caps.get(1)?.as_str());
    let done = int_str(caps.get(2)?.as_str());
    if logged.is_empty() || done.is_empty() {
        return None;
    }
    let claims = if logged == "1" { "claim" } else { "claims" };
    let headline = pick_headline(&[
        format!(
            "{state}: {logged} MGNREGA late-wage {claims} logged, {done} processed or rejected"
        ),
        format!("{state}: {logged} MGNREGA late-wage {claims} logged"),
    ]);
    let promised = clean_val(m.get("promised_metric"));
    let promise = if promised.contains("0.05%") && promised.contains("16 days") {
        "The law provides 0.05% a day in compensation when wages are more than 16 days late."
            .to_string()
    } else {
        String::new()
    };
    let brief = join_sentences(
        vec![
            format!(
                "{} shows {logged} compensation {claims} for late MGNREGA wages logged in {state}, with {done} shown as processed or rejected.",
                cap_first(&source_phrase(m))
            ),
            promise,
        ],
        BRIEF_AIM,
    );
    Some((headline, brief))
}

fn family_cho_vacancies(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let rev = clean_val(m.get("revised_metric"));
    let caps = RE
        .get_or_init(|| {
            Regex::new(
                r"([\d,]+) rural Community Health Officer \(CHO\) positions vacant as on (\d{1,2}\.\d{1,2}\.\d{4})",
            )
            .expect("valid")
        })
        .captures(&rev)?;
    let state = state_name(finding, m);
    if state.is_empty() {
        return None;
    }
    let count = int_str(caps.get(1)?.as_str());
    let as_on = replace_dotted_dates(caps.get(2)?.as_str());
    if count.is_empty() {
        return None;
    }
    let posts = if count == "1" { "post" } else { "posts" };
    let headline = pick_headline(&[
        format!("{state} has {count} vacant community health officer {posts} in rural centres"),
        format!("{state}: {count} rural community health officer {posts} vacant"),
    ]);
    let brief = join_sentences(
        vec![
            format!(
                "{} lists {count} vacant Community Health Officer {posts} in rural Ayushman Arogya Mandirs in {state} as on {as_on}.",
                cap_first(&source_phrase(m))
            ),
            "The scheme's aim is a health officer at every such centre.".to_string(),
        ],
        BRIEF_AIM,
    );
    Some((headline, brief))
}

fn family_pm_kusum(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    static SANC_RE: OnceLock<Regex> = OnceLock::new();
    static DONE_RE: OnceLock<Regex> = OnceLock::new();
    let prom = clean_val(m.get("promised_metric"));
    let rev = clean_val(m.get("revised_metric"));
    let sanctioned = SANC_RE
        .get_or_init(|| Regex::new(r"\A([\d,]+) sanctioned solar pumps/feeders").expect("valid"))
        .captures(&prom)?;
    let done = DONE_RE
        .get_or_init(|| {
            Regex::new(r"Only ([\d,]+) installed \(([\d.]+)% delivery; ([\d,]+) pending")
                .expect("valid")
        })
        .captures(&rev)?;
    let state = state_name(finding, m);
    if state.is_empty() {
        return None;
    }
    let total = int_str(sanctioned.get(1)?.as_str());
    let installed = int_str(done.get(1)?.as_str());
    let pct_val = done.get(2)?.as_str().parse::<f64>().ok()?;
    let pct = fmt_num_f64(pct_val, 1);
    let pending = int_str(done.get(3)?.as_str());
    if total.is_empty() || installed.is_empty() || pct.is_empty() || pending.is_empty() {
        return None;
    }
    let headline = pick_headline(&[
        format!(
            "{state}: {installed} of {total} sanctioned PM-KUSUM solar pumps and feeders installed"
        ),
        format!("{state}: {installed} of {total} PM-KUSUM solar units installed"),
    ]);
    let brief = join_sentences(
        vec![
            format!(
                "{} shows {installed} of {total} sanctioned solar pumps and feeders installed in {state} under PM-KUSUM, or {pct}%.",
                cap_first(&source_phrase(m))
            ),
            format!("That leaves {pending} pending."),
        ],
        BRIEF_AIM,
    );
    Some((headline, brief))
}

fn family_gst_compensation(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let tr = clean_val(m.get("tranche_or_phase"));
    let caps = RE
        .get_or_init(|| Regex::new(r"Compensation Pending: INR ([\d.,]+) Cr").expect("valid"))
        .captures(&tr)?;
    let state = state_name(finding, m);
    let rev = clean_val(m.get("revised_metric"));
    if state.is_empty() || !rev.contains("Apr–Nov 2020") {
        return None;
    }
    let due = crore_str(caps.get(1)?.as_str());
    if due.is_empty() {
        return None;
    }
    let headline = format!("{state} was owed {due} in GST compensation for April to November 2020");
    let borrowed = if rev.contains("special borrowing window") {
        "The record says the gap was moved to a special borrowing window.".to_string()
    } else {
        String::new()
    };
    let brief = join_sentences(
        vec![
            format!(
                "{} shows {due} of GST compensation for April to November 2020 was pending for {state}.",
                cap_first(&source_phrase(m))
            ),
            borrowed,
        ],
        BRIEF_AIM,
    );
    Some((headline, brief))
}

fn family_pm_kisan(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let tr = clean_val(m.get("tranche_or_phase"));
    let caps = RE
        .get_or_init(|| {
            Regex::new(
                r"Instalment Outlay Declined from INR ([\d.,]+) Cr to INR ([\d.,]+) Cr Across Recent Cycles(?: \(([\d,]+) Farmers\))?",
            )
            .expect("valid")
        })
        .captures(&tr)?;
    let state = state_name(finding, m);
    if state.is_empty() {
        return None;
    }
    let before = crore_str(caps.get(1)?.as_str());
    let after = crore_str(caps.get(2)?.as_str());
    if before.is_empty() || after.is_empty() {
        return None;
    }
    let farmers = caps.get(3).map(|f| int_str(f.as_str())).unwrap_or_default();
    let headline = pick_headline(&[
        format!("PM-KISAN payout per instalment in {state} fell from {before} to {after}"),
        format!("PM-KISAN instalment payout in {state} fell to {after}"),
    ]);
    let covering = if farmers.is_empty() {
        String::new()
    } else {
        format!(", covering {farmers} farmers")
    };
    let after_checks = if clean_val(m.get("revised_metric")).contains("e-KYC") {
        "The record places the fall after e-KYC and land record checks became compulsory."
            .to_string()
    } else {
        String::new()
    };
    let brief = join_sentences(
        vec![
            format!(
                "{} shows the PM-KISAN payout per instalment in {state} fell from {before} to {after}{covering}.",
                cap_first(&source_phrase(m))
            ),
            after_checks,
        ],
        BRIEF_AIM,
    );
    Some((headline, brief))
}

fn family_pmfby_pending(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let tr = clean_val(m.get("tranche_or_phase"));
    let caps = RE
        .get_or_init(|| {
            Regex::new(
                r"INR ([\d.,]+) Cr Pending Claims Out of INR ([\d.,]+) Cr Reported \(.*?as on (\d{1,2}\.\d{1,2}\.\d{4})\)",
            )
            .expect("valid")
        })
        .captures(&tr)?;
    let state = state_name(finding, m);
    if state.is_empty() {
        return None;
    }
    let pending = crore_str(caps.get(1)?.as_str());
    let total = crore_str(caps.get(2)?.as_str());
    let as_on = replace_dotted_dates(caps.get(3)?.as_str());
    if pending.is_empty() || total.is_empty() {
        return None;
    }
    let headline = format!("{state}: {pending} of {total} in crop insurance claims still unpaid");
    let brief = join_sentences(
        vec![
            format!(
                "{} shows {pending} of {total} in reported crop insurance claims for farmers in {state} was pending on {as_on}.",
                cap_first(&source_phrase(m))
            ),
            "The scheme's aim is timely settlement of every verified claim.".to_string(),
        ],
        BRIEF_AIM,
    );
    Some((headline, brief))
}

fn family_ev_share(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let tr = clean_val(m.get("tranche_or_phase"));
    let caps = RE
        .get_or_init(|| {
            Regex::new(
                r"([\d.]+)% EV Share \(([\d,]+) EVs of ([\d,]+) Total Vehicles Registered, vs ([\d.]+)% National Average\)",
            )
            .expect("valid")
        })
        .captures(&tr)?;
    let state = state_name(finding, m);
    if state.is_empty() {
        return None;
    }
    let share = caps.get(1)?.as_str();
    let evs = int_str(caps.get(2)?.as_str());
    let total = int_str(caps.get(3)?.as_str());
    let national = caps.get(4)?.as_str();
    if evs.is_empty() || total.is_empty() {
        return None;
    }
    let headline = pick_headline(&[
        format!("Electric vehicles were {share}% of registrations in {state}, against {national}% nationally"),
        format!("Electric vehicles were {share}% of registrations in {state}"),
    ]);
    let brief = join_sentences(
        vec![
            format!(
                "{} shows {evs} of {total} vehicles registered in {state} were electric over the FAME-II subsidy period.",
                cap_first(&source_phrase(m))
            ),
            format!("That is {share}%, against a national average of {national}%."),
        ],
        BRIEF_AIM,
    );
    Some((headline, brief))
}

fn family_nfbs(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let tr = clean_val(m.get("tranche_or_phase"));
    let caps = RE
        .get_or_init(|| {
            Regex::new(r"Zero Central NFBS Releases Across FY (\d{4}-\d{2}) & FY (\d{4}-\d{2})")
                .expect("valid")
        })
        .captures(&tr)?;
    let state = state_name(finding, m);
    if state.is_empty() {
        return None;
    }
    let y1 = caps.get(1)?.as_str();
    let y2 = caps.get(2)?.as_str();
    let headline = pick_headline(&[
        format!("{state} got no central family benefit scheme funds in {y1} or {y2}"),
        format!("{state}: no central family benefit funds in {y1} or {y2}"),
    ]);
    let grant = if clean_val(m.get("promised_metric")).contains("INR 20,000") {
        "The scheme gives ₹20,000 to poor families that lose their breadwinner.".to_string()
    } else {
        String::new()
    };
    let brief = join_sentences(
        vec![
            format!(
                "{} shows no central release to {state} under the National Family Benefit Scheme in {y1} or {y2}.",
                cap_first(&source_phrase(m))
            ),
            grant,
        ],
        BRIEF_AIM,
    );
    Some((headline, brief))
}

fn scheme_name(m: &Map<String, Value>, state: &str) -> String {
    let raw = clean_val(m.get("scheme_name"));
    if raw.is_empty() {
        return String::new();
    }
    static SPLIT_DASH: OnceLock<Regex> = OnceLock::new();
    let parts: Vec<String> = SPLIT_DASH
        .get_or_init(|| Regex::new(r"\s+[—–]\s+").expect("valid"))
        .split(&raw)
        .map(clean_str)
        .filter(|p| !p.is_empty())
        .collect();
    let mut name = raw;
    if parts.len() >= 2 {
        name = if !state.is_empty() && parts[0].eq_ignore_ascii_case(state) {
            format!("{} {}", parts[0], parts[1])
        } else {
            parts[0].clone()
        };
    }
    static ACRONYM_RE: OnceLock<Regex> = OnceLock::new();
    if let Some(caps) = ACRONYM_RE
        .get_or_init(|| Regex::new(r"\A(.{30,}?) \((PM-[A-Z]+|MGNREGA)\)\z").expect("valid"))
        .captures(&name)
    {
        if let Some(m2) = caps.get(2) {
            return m2.as_str().to_string();
        }
    }
    for _ in 0..3 {
        name = paren_any_re().replace_all(&name, "").into_owned();
    }
    static TRAIL_YR: OnceLock<Regex> = OnceLock::new();
    name = TRAIL_YR
        .get_or_init(|| Regex::new(r",? \d{4}\z").expect("valid"))
        .replace(&name, "")
        .into_owned();
    name = name.replace(" & ", " and ");
    static INR_NUM: OnceLock<Regex> = OnceLock::new();
    name = INR_NUM
        .get_or_init(|| Regex::new(r"\bINR\s?(\d)").expect("valid"))
        .replace_all(&name, "₹$1")
        .into_owned();
    static EMDASH_SP: OnceLock<Regex> = OnceLock::new();
    name = EMDASH_SP
        .get_or_init(|| Regex::new(r"\s*[—–]\s*").expect("valid"))
        .replace_all(&name, " ")
        .into_owned();
    name = name_tails_re().replace(&clean_str(&name), "").into_owned();
    static TRAIL_FY: OnceLock<Regex> = OnceLock::new();
    name = TRAIL_FY
        .get_or_init(|| Regex::new(r"\s+FY\s?\d{4}-\d{2}\z").expect("valid"))
        .replace(&name, "")
        .into_owned();
    clean_str(&name)
}

fn already_stated(rupees: Option<&Value>, text: &str) -> bool {
    let Some(target) = num(rupees).filter(|&t| t > 0.0) else {
        return false;
    };
    static RE: OnceLock<Regex> = OnceLock::new();
    for caps in RE
        .get_or_init(|| Regex::new(r"₹([\d,]+(?:\.\d+)?) (lakh crore|crore|lakh)").expect("valid"))
        .captures_iter(text)
    {
        let fig = caps
            .get(1)
            .map(|x| x.as_str())
            .unwrap_or("")
            .replace(',', "");
        let unit = caps.get(2).map(|x| x.as_str()).unwrap_or("");
        let scale = match unit {
            "lakh crore" => 1e12,
            "crore" => 1e7,
            "lakh" => 1e5,
            _ => continue,
        };
        if let Ok(val) = fig.parse::<f64>() {
            if (val * scale - target).abs() <= 0.01 * target {
                return true;
            }
        }
    }
    false
}

fn launch_year(m: &Map<String, Value>) -> String {
    if let Some(d) = parse_date(m.get("promise_date")) {
        return d.year().to_string();
    }
    if let Some(n) = num(m.get("launch_year")) {
        let i = n.trunc() as i64;
        if (1901..2100).contains(&i) {
            return i.to_string();
        }
    }
    String::new()
}

fn family_bucket(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    let tranche = clean_val(m.get("tranche_or_phase"));
    let caps = bucket_ref_re().captures(&tranche)?;
    let house = if caps.get(1)?.as_str() == "LS" {
        "Lok Sabha"
    } else {
        "Rajya Sabha"
    };
    let dated = fmt_date_str(caps.get(3)?.as_str());
    let subject_raw = clean_str(&bucket_ref_re().replace(&tranche, ""))
        .trim_end_matches('.')
        .to_string();
    let subject = subject_raw
        .replace([';', '!', '?', '"', '“', '”'], "")
        .replace(" & ", " and ");
    let scheme = scheme_name(m, "");
    let (long_flag, short_flag) = flag_phrases(&rule_code(finding, m));

    let mut headline = if !subject.is_empty() {
        pick_headline(&[
            format!("{house} reply on {subject} flagged for {long_flag}"),
            format!("{house} reply on {subject} flagged for {short_flag}"),
            format!("Reply on {subject} flagged for {short_flag}"),
        ])
    } else {
        String::new()
    };
    if headline.is_empty() || char_len(&headline) > HEADLINE_HARD {
        static FIRST_SPLIT: OnceLock<Regex> = OnceLock::new();
        let first = if scheme.is_empty() {
            String::new()
        } else {
            clean_str(
                FIRST_SPLIT
                    .get_or_init(|| Regex::new(r",| and | / ").expect("valid"))
                    .split(&scheme)
                    .next()
                    .unwrap_or(""),
            )
        };
        let mut fallback = Vec::new();
        for name in [scheme.as_str(), first.as_str()] {
            if !name.is_empty() {
                fallback.push(format!("{house} reply on {name} flagged for {short_flag}"));
            }
        }
        fallback.push(format!(
            "{house} reply on a central scheme flagged for {short_flag}"
        ));
        headline = pick_headline(&fallback);
    }

    let year = launch_year(m);
    let when = if year.is_empty() {
        String::new()
    } else {
        format!(" ({year})")
    };
    let tail = if dated.is_empty() {
        String::new()
    } else {
        format!("The reply is dated {dated}.")
    };
    let revised_raw = m.get("revised_metric");
    let promised_raw = m.get("promised_metric");
    let later_fitted = fit_source(revised_raw, 150);
    let later_base = if later_fitted.is_empty() {
        tidy(&clean_val(revised_raw))
    } else {
        later_fitted
    };
    let later = lower_first(&later_base, LOWER_OK);
    let scheme_or_default = if scheme.is_empty() { "Scheme" } else { &scheme };
    let promise_frame = format!("{scheme_or_default} promise{when}: ");

    if !later.is_empty() {
        let later_sentence = format!("Scheme record now notes: {later}.");
        let room = 250usize
            .saturating_sub(char_len(&later_sentence))
            .saturating_sub(char_len(&promise_frame))
            .saturating_sub(2);
        let promised = fit_source(promised_raw, room);
        if !promised.is_empty() {
            let brief = join_sentences(
                vec![
                    format!("{promise_frame}{}.", lower_first(&promised, LOWER_OK)),
                    later_sentence,
                    tail,
                ],
                255,
            );
            return Some((headline, brief));
        }
        let named = if scheme.is_empty() {
            "The scheme".to_string()
        } else {
            format!("Under {scheme}, the scheme")
        };
        return Some((
            headline,
            join_sentences(
                vec![format!("{named} record now notes: {later}."), tail],
                255,
            ),
        ));
    }
    let promised = fit_source(promised_raw, 150);
    if !promised.is_empty() {
        return Some((
            headline,
            join_sentences(
                vec![
                    format!("{promise_frame}{}.", lower_first(&promised, LOWER_OK)),
                    tail,
                ],
                255,
            ),
        ));
    }
    Some((
        headline,
        join_sentences(
            vec![
                format!(
                    "The reply was matched to {}.",
                    if scheme.is_empty() {
                        "a central scheme"
                    } else {
                        &scheme
                    }
                ),
                tail,
            ],
            BRIEF_AIM,
        ),
    ))
}

fn family_generic(finding: &Value, m: &Map<String, Value>) -> Option<(String, String)> {
    let state = state_name(finding, m);
    let name = scheme_name(m, &state);
    if name.is_empty() {
        return None;
    }
    let (long_flag, short_flag) = flag_phrases(&rule_code(finding, m));
    let revised_raw = m.get("revised_metric");
    let promised_raw = m.get("promised_metric");
    let whole = tidy(&clean_val(revised_raw));
    if whole.is_empty() && tidy(&clean_val(promised_raw)).is_empty() {
        return None;
    }

    let mut options = Vec::new();
    let mut carried = String::new();
    for limit in [HEADLINE_AIM, HEADLINE_HARD] {
        let room = limit.saturating_sub(char_len(&name)).saturating_sub(2);
        let what = fit_source(revised_raw, room);
        if !what.is_empty() {
            carried = what.clone();
            options.push(format!("{name}: {}", lower_first(&what, LOWER_OK)));
            break;
        }
    }
    if options.is_empty() && !state.is_empty() && char_len(&name) > 55 {
        let room = HEADLINE_HARD
            .saturating_sub(char_len(&state))
            .saturating_sub(2);
        let what = fit_source(revised_raw, room);
        if !what.is_empty() {
            carried = what.clone();
            options.push(format!("{state}: {}", lower_first(&what, LOWER_OK)));
        }
    }
    options.push(format!("{name}: flagged for {long_flag}"));
    options.push(format!("{name}: flagged for {short_flag}"));
    let headline = pick_headline(&options);
    let in_headline =
        !carried.is_empty() && !headline.ends_with(long_flag) && !headline.ends_with(short_flag);
    let full_in_headline = in_headline && carried == whole;

    let year = launch_year(m);
    let when = if year.is_empty() {
        String::new()
    } else {
        format!(" ({year})")
    };
    let source = source_phrase(m);
    let amount = fmt_inr(finding.get("monetary_exposure_inr"));
    let money = if amount.is_empty() {
        String::new()
    } else {
        format!("Amount involved: {amount}.")
    };
    let group = tidy(&clean_val(m.get("affected_group")));
    let affected = if !group.is_empty() && char_len(&group) <= 95 {
        format!("Those affected: {}.", lower_first(&group, GROUP_LOWER_OK))
    } else {
        String::new()
    };
    let recorded = format!("Recorded in {source}.");

    let mut sentences = Vec::new();
    if full_in_headline {
        let promised = fit_source(promised_raw, 140);
        if !promised.is_empty() {
            sentences.push(format!("Earlier commitment{when}: {promised}."));
        }
        sentences.push(recorded);
        sentences.push(money.clone());
        sentences.push(affected);
    } else {
        let fitted = fit_source(revised_raw, 150);
        let later = if fitted.is_empty() { whole } else { fitted };
        let promise_frame = format!("Earlier commitment{when}: ");
        let later_sentence = if !later.is_empty() {
            format!(
                "{} records: {}.",
                cap_first(&source),
                lower_first(&later, LOWER_OK)
            )
        } else {
            recorded
        };
        let room = 253usize
            .saturating_sub(char_len(&later_sentence))
            .saturating_sub(char_len(&promise_frame))
            .saturating_sub(2);
        let promised = fit_source(promised_raw, room);
        if !promised.is_empty() {
            sentences.push(format!("{promise_frame}{promised}."));
        }
        sentences.push(later_sentence);
        sentences.push(money.clone());
    }

    if !money.is_empty() {
        let mut said_parts = vec![headline.as_str()];
        for s in &sentences {
            if s != &money {
                said_parts.push(s.as_str());
            }
        }
        let said = said_parts.join(" ");
        if already_stated(finding.get("monetary_exposure_inr"), &said) {
            sentences.retain(|s| s != &money);
        }
    }
    let brief = join_sentences(sentences, 255);
    if headline.is_empty() || brief.is_empty() {
        None
    } else {
        Some((headline, brief))
    }
}

fn finish(headline: String, brief: String) -> (String, String) {
    let scrub = |text: &str| -> String {
        static DASH: OnceLock<Regex> = OnceLock::new();
        static SEMI: OnceLock<Regex> = OnceLock::new();
        static DOTS: OnceLock<Regex> = OnceLock::new();
        static SP_PUNCT: OnceLock<Regex> = OnceLock::new();
        static WS: OnceLock<Regex> = OnceLock::new();
        let s = DASH
            .get_or_init(|| Regex::new(r"\s*[—–]\s*").expect("valid"))
            .replace_all(text, ", ");
        let s = SEMI
            .get_or_init(|| Regex::new(r"\s*;\s*").expect("valid"))
            .replace_all(&s, ", ");
        let s = s.replace(['!', '?'], "");
        let s = DOTS
            .get_or_init(|| Regex::new(r"\.{2,}").expect("valid"))
            .replace_all(&s, ".");
        let s = SP_PUNCT
            .get_or_init(|| Regex::new(r"\s+([,.])").expect("valid"))
            .replace_all(&s, "$1");
        WS.get_or_init(|| Regex::new(r"\s+").expect("valid"))
            .replace_all(&s, " ")
            .trim()
            .to_string()
    };

    let h = scrub(&headline).trim_end_matches('.').trim().to_string();
    let mut b = scrub(&brief);
    if !b.is_empty() && !b.ends_with('.') {
        b.push('.');
    }
    (h, b)
}

/// Render `(headline, brief)` for one P8 finding.
pub fn render(finding: &Value) -> (String, String) {
    let Some(raw_m) = metrics(finding) else {
        return (String::new(), String::new());
    };
    let mut m = Map::new();
    for (k, v) in raw_m {
        if matches!(v, Value::String(_) | Value::Number(_)) {
            m.insert(k.clone(), v.clone());
        }
    }
    for &k in TEXT_FIELDS {
        if !m.get(k).is_some_and(Value::is_string) {
            m.insert(k.to_string(), Value::String(String::new()));
        }
    }
    if m.is_empty() {
        return (String::new(), String::new());
    }

    type FamilyFn = fn(&Value, &Map<String, Value>) -> Option<(String, String)>;
    let writers: &[FamilyFn] = &[
        family_cag,
        family_nsap_cap,
        family_minority_scholarship,
        family_sgb_tranche,
        family_mgnrega_delay,
        family_cho_vacancies,
        family_pm_kusum,
        family_gst_compensation,
        family_pm_kisan,
        family_pmfby_pending,
        family_ev_share,
        family_nfbs,
        family_bucket,
        family_generic,
    ];

    for writer in writers {
        if let Some((raw_h, raw_b)) = writer(finding, &m) {
            if raw_h.is_empty() || raw_b.is_empty() {
                continue;
            }
            let (headline, brief) = finish(raw_h, raw_b);
            if headline.is_empty()
                || brief.is_empty()
                || !scan_forbidden_terms(&format!("{headline} {brief}")).is_empty()
            {
                continue;
            }
            return (headline, brief);
        }
    }
    (String::new(), String::new())
}
