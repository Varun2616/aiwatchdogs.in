//! P10: Innocent But Locked Up — deterministic audit engine for post-acquittal detention overruns & contempt.
//!
//! Tracks the 4-stage custody chain across checksummed official court orders, prison/jail records,
//! police/ICJS records, NHRC/SHRC orders, NALSA/SLSA/UTRC reports, parliamentary records, ministry
//! advisories, and CAG reports:
//! - Stage 1: Acquittal / Discharge / Release Order
//! - Stage 2: Continued Prison Detention / Non-Release
//! - Stage 3: Contempt of Court / Habeas Corpus Contempt Action
//! - Stage 4: Subsequent Release & Remedial Outcome
//!
//! Hardened guarantees:
//! - Fails closed on `digest_verified == false`, `secondary_digest_verified == false`, or primary/
//!   secondary SHA-256 mismatch (context-level and record-level).
//! - Filters `secondary_records` by `archive_member` independently even when `primary_records` is
//!   not an archive, and handles `secondary_archive_member` explicitly.
//! - Contradiction guard prevents `overrun_mechanism == "timely_release_or_compliant"` from clearing
//!   whenever `overrun_days > 1`, `stage_2_continued_detention_verified`, or
//!   `stage_3_contempt_verified` is set.
//! - Enforces chronology consistency, NFKC + invisible Cf/Cc stripping, word-boundary evidence
//!   token matching, and BNS Sec 356 legal phrase neutralization.

use std::sync::LazyLock;

use aiwatchdogs_core::models::{clamp_nonneg_finite, AuditLead, Citation, Severity};
use aiwatchdogs_core::safety::{scrub_pii, validate_safe_http_url_opts};
use chrono::{Datelike, NaiveDate};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::{Context, EngineError, EngineOutput, Record};

pub const INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG: &str = "innocent-but-locked-up";
pub const INNOCENT_BUT_LOCKED_UP_METHODOLOGY: &str = "P10";

pub const MIN_YEAR: i64 = 2021;
pub const MAX_YEAR: i64 = 2026;
pub const MIN_READABLE_DOC_CHARS: usize = 40;
pub const MIN_EVIDENCE_TOKENS: usize = 2;
pub const MAX_EVIDENCE_TOKENS: usize = 10;
pub const LONG_OVERRUN_DAYS: i64 = 7;
pub const SEVERE_OVERRUN_DAYS: i64 = 30;
pub const EXTREME_OVERRUN_DAYS: i64 = 90;
pub const HIGH_COMPENSATION_INR: f64 = 100_000.0;
pub const MAJOR_COMPENSATION_INR: f64 = 500_000.0;

const VALID_PORTAL_CATEGORIES: &[&str] = &[
    "court_portal",
    "prison_portal",
    "police_portal",
    "nhrc_shrc",
    "nalsa_slsa",
    "parliament",
    "govt_ministry",
    "cag_audit",
];

const VALID_COURT_TIERS: &[&str] = &[
    "supreme_court",
    "high_court",
    "district_court",
    "statutory_body",
];

const VALID_OVERRUN_MECHANISMS: &[&str] = &[
    "post_acquittal_contempt_overrun",
    "bail_or_release_order_contempt",
    "warrant_or_faster_transmission_delay",
    "statutory_commission_detention_finding",
    "institutional_compliance_gap",
    "timely_release_or_compliant",
];

const VALID_ACQUITTAL_ORDER_TYPES: &[&str] = &[
    "acquittal",
    "discharge",
    "detention_quashed",
    "bail_release_order",
    "conviction_set_aside",
    "institutional_compliance_review",
];

const VALID_SECONDARY_ROLES: &[&str] = &[
    "",
    "contempt_order_document",
    "acquittal_order_document",
    "release_or_compliance_record",
    "corroborating_record",
];

const PAGE_RECORD_META_KEYS: &[&str] = &[
    "page",
    "raw_text",
    "text",
    "document",
    "secondary_sha256",
    "secondary_format",
    "secondary_url",
    "source_ref",
    "source_url",
    "source_row_index",
    "source_format",
    "archive_member",
    "jurisdiction",
    "sha256",
    "observed_sha256",
];

const SKIP_FLATTEN_KEYS: &[&str] = &[
    "document",
    "secondary_sha256",
    "secondary_format",
    "secondary_url",
    "source_ref",
    "source_url",
    "source_row_index",
    "source_format",
    "archive_member",
    "jurisdiction",
    "sha256",
    "observed_sha256",
];

const BENIGN_EXPLANATIONS: &[&str] = &[
    "Continued custody after an acquittal or release order in one criminal case can lawfully occur when the prisoner is simultaneously remanded, convicted, or subject to a valid production warrant in another pending case.",
    "Physical release delays may reflect bona fide administrative verification of identity, surety bonds, certified-copy receipt, or court-to-prison registry transmission gaps prior to full FASTER electronic rollout.",
    "Clerical mismatches in statutory section numbers, party spellings, or warrant particulars in judicial release orders (parwanas) may cause prison superintendents to seek clarification from the issuing court before release.",
];

static ISO_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").expect("valid static regex"));
static CTRL_CHARS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f]+").expect("valid static regex"));
static MULTI_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("valid static regex"));
static DASH_VARIANTS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{2010}-\u{2015}\u{2212}]").expect("valid static regex"));
static QUOTE_SINGLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{2018}\u{2019}\u{201a}\u{201b}]").expect("valid static regex"));
static QUOTE_DOUBLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{201c}\u{201d}\u{201e}\u{201f}]").expect("valid static regex"));

static NOT_GUILTY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)not[\s_-]+guilty").expect("valid static regex"));
static HELD_GUILTY_CONTEMPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:held|found)[\s_]+guilty[\s_]+of[\s_]+contempt")
        .expect("valid static regex")
});
static ACB_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\banti[\s-]+corruption\b").expect("valid static regex"));
static NEUTRAL_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:scam(?:s|med|mer|mers)?|corrupt(?:ed|ing|ly|ion)?|brib(?:e|es|ed|ing|ery)|fraud(?:s|ulent|ulently|ster|sters)?|kickback(?:s)?|guilty|stolen|rigged|crook(?:s|ed)?|loot(?:s|ed|ing|er|ers)?|embezzl(?:e|es|ed|ing|ement))",
    )
    .expect("valid static regex")
});

#[derive(Debug, Clone)]
struct TextSegment {
    doc_role: &'static str,
    locator: String,
    page: Option<u32>,
    raw_text: String,
    norm_text: String,
}

#[derive(Debug, Clone)]
struct TokenVerification {
    total_chars: usize,
    all_matched: bool,
    matched_tokens: Vec<String>,
    missing_tokens: Vec<String>,
    best_doc_role: &'static str,
    best_locator: String,
    best_page: Option<u32>,
    excerpt: String,
}

#[derive(Debug, Clone)]
struct StagePassageEvidence {
    stage: u8,
    claimed: bool,
    verified: bool,
    locator: Option<String>,
    excerpt: Option<String>,
    matched_cue: Option<String>,
}

static STAGE_1_PASSAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:acquit(?:ted|tal)|released?\s+forthwith|direct(?:ed|s|ing)?\s+(?:the\s+)?(?:prisoner|petitioner|appellant|accused|detenu|convict|applicant|he|she|him|her)\s+(?:to\s+)?be\s+released|enlarged?\s+on\s+bail|grant(?:ed|ing)?\s+(?:anticipatory\s+|interim\s+|regular\s+)?bail|bail\s+order|release\s+(?:order|warrant)|quash(?:ed|ing)?\s+(?:the\s+)?detention|detention\s+order[^.\n]{0,60}quashed|set\s+at\s+liberty|premature\s+release|completed\s+(?:the\s+)?(?:actual\s+)?(?:imprisonment|sentence)|sentence\s+completed|remission\s+(?:order|register|granted)|discharge(?:d)?\s+from\s+custody)\b",
    )
    .expect("valid STAGE_1_PASSAGE_RE")
});

static STAGE_2_PASSAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:delayed?\s+(?:in\s+)?releas(?:e|ing)|delay\s+in\s+releas(?:e|ing)|continued\s+(?:detention|incarceration|custody|confinement)|remained\s+(?:in\s+|under\s+)?(?:illegal\s+|unlawful\s+)?(?:jail|prison|custody|confinement|detention)|illegal\s+(?:confinement|detention|custody)|unlawful\s+(?:detention|custody|confinement)|wrongful\s+(?:confinement|detention)|custody\s+overrun|over[\s-]*detention|not\s+released|failed\s+to\s+release|non[\s-]*release|detained\s+(?:beyond|despite|illegally|unlawfully|till|until)|held\s+beyond|kept\s+in\s+(?:jail|prison|custody)|(?:willful|wilful)\s+disobedience|gross\s+violation\s+of\s+(?:the\s+)?(?:court|supreme\s+court|high\s+court)?\s*order|violation\s+of\s+(?:the\s+)?(?:bail|release|court)\s+order|contempt\s+of\s+(?:the\s+)?order|in\s+custody\s+despite|overstay(?:ed)?\s+in\s+(?:jail|prison|custody))\b",
    )
    .expect("valid STAGE_2_PASSAGE_RE")
});

static STAGE_3_PASSAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:contempt(?:\s+of\s+court|\s+petition|\s+case|\s+proceeding|\s+notice|\s+action|\s+jurisdiction)?|contemnor|cocp|cont\.?\s*cas|ccp\s*\(|article\s*215|art\.?\s*215|habeas\s+corpus|compensation|exemplary\s+costs|costs\s+of\s+(?:rs\.?|inr|₹)|show[\s-]*cause\s+notice|judicial\s+inquiry|departmental\s+enquir(?:y|ies)|disciplinary\s+action)\b",
    )
    .expect("valid STAGE_3_PASSAGE_RE")
});

static STAGE_4_PASSAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:actually\s+released|actual\s+release|has\s+been\s+released|was\s+(?:subsequently\s+|finally\s+|eventually\s+|duly\s+)?released|been\s+released|released\s+from\s+(?:prison|jail|custody|detention)|released\s+on\s+(?:bail|\d{1,2}[./-]\d{1,2}[./-]\d{2,4}|\d{4}-\d{2}-\d{2})|released\s+(?:the\s+)?(?:petitioner|appellant|prisoner|detenu|accused|convict)|set\s+at\s+liberty|handed\s+over|handover\s+of\s+(?:the\s+)?(?:detenu|prisoner)|release\s+(?:confirmed|complied|order\s+dated)|discharged\s+from\s+(?:prison|jail|custody)|not\s+to\s+surrender|complied\s+with\s+(?:the\s+)?(?:release|bail|acquittal)\s+order)\b",
    )
    .expect("valid STAGE_4_PASSAGE_RE")
});

fn parse_stage_tokens(spec: &Map<String, Value>, key: &str) -> Vec<String> {
    spec.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn verify_stage_passage(
    stage: u8,
    claimed: bool,
    explicit_tokens: &[String],
    segments: &[TextSegment],
    preferred_page: Option<u32>,
) -> StagePassageEvidence {
    if !claimed || segments.is_empty() {
        return StagePassageEvidence {
            stage,
            claimed,
            verified: false,
            locator: None,
            excerpt: None,
            matched_cue: None,
        };
    }

    // If explicit stage-specific tokens were supplied in the task spec, require all of them
    // to match in verified document bytes first.
    if !explicit_tokens.is_empty() {
        let tok_ver = verify_evidence_tokens(explicit_tokens, segments, preferred_page);
        if !tok_ver.all_matched {
            return StagePassageEvidence {
                stage,
                claimed,
                verified: false,
                locator: None,
                excerpt: None,
                matched_cue: None,
            };
        }
    }

    let stage_re: &Regex = match stage {
        1 => &STAGE_1_PASSAGE_RE,
        2 => &STAGE_2_PASSAGE_RE,
        3 => &STAGE_3_PASSAGE_RE,
        _ => &STAGE_4_PASSAGE_RE,
    };

    // Prefer preferred_page segment if it matches, else first segment containing a stage passage.
    let mut best: Option<(&TextSegment, String)> = None;
    for seg in segments {
        if let Some(m) = stage_re.find(&seg.raw_text) {
            let cue = m.as_str().trim().to_string();
            if preferred_page.is_some() && seg.page == preferred_page {
                best = Some((seg, cue));
                break;
            }
            if best.is_none() {
                best = Some((seg, cue));
            }
        }
    }

    if let Some((seg, cue)) = best {
        let excerpt = extract_verbatim_window(&seg.raw_text, &cue, 260);
        StagePassageEvidence {
            stage,
            claimed,
            verified: true,
            locator: Some(seg.locator.clone()),
            excerpt: Some(excerpt),
            matched_cue: Some(cue),
        }
    } else {
        StagePassageEvidence {
            stage,
            claimed,
            verified: false,
            locator: None,
            excerpt: None,
            matched_cue: None,
        }
    }
}

fn portal_category_label(cat: &str) -> &str {
    match cat {
        "court_portal" => "Court Portals (SCI & High Courts)",
        "prison_portal" => "Prison & Correctional Portals",
        "police_portal" => "Police & ICJS Portals",
        "nhrc_shrc" => "NHRC & State Human Rights Commissions",
        "nalsa_slsa" => "NALSA, SLSAs & UTRCs",
        "parliament" => "Parliament (Digital Sansad)",
        "govt_ministry" => "Union & State Government Ministries",
        "cag_audit" => "CAG Audit Reports",
        other => other,
    }
}

fn overrun_mechanism_rule(mech: &str) -> &'static str {
    match mech {
        "post_acquittal_contempt_overrun" => "P10-POST-ACQUITTAL-CONTEMPT-OVERRUN",
        "bail_or_release_order_contempt" => "P10-RELEASE-ORDER-CONTEMPT-OVERRUN",
        "warrant_or_faster_transmission_delay" => "P10-WARRANT-TRANSMISSION-DELAY",
        "statutory_commission_detention_finding" => "P10-STATUTORY-UNLAWFUL-DETENTION",
        "institutional_compliance_gap" => "P10-INSTITUTIONAL-COMPLIANCE-GAP",
        _ => "",
    }
}

fn mechanism_display(mech: &str) -> &'static str {
    match mech {
        "post_acquittal_contempt_overrun" => {
            "Post-Acquittal Detention Overrun & Contempt Proceeding"
        }
        "bail_or_release_order_contempt" => "Post-Release-Order Custody Overrun & Contempt Action",
        "warrant_or_faster_transmission_delay" => "Release Warrant / FASTER Transmission Delay",
        "statutory_commission_detention_finding" => {
            "Statutory Commission Unlawful-Detention Finding"
        }
        "institutional_compliance_gap" => "Institutional Custody-Release Compliance Gap",
        "timely_release_or_compliant" => "Timely Release / Verified Compliance",
        _ => "Post-Acquittal Custody Overrun Observation",
    }
}

fn is_invisible_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

fn strip_invisible_and_nfkc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if is_invisible_format_char(ch) {
            continue;
        }
        if ch.is_control() && !matches!(ch, '\n' | '\t' | ' ') {
            continue;
        }
        match ch {
            '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => {
                out.push(' ');
            }
            '\u{FB00}' => out.push_str("ff"),
            '\u{FB01}' => out.push_str("fi"),
            '\u{FB02}' => out.push_str("fl"),
            '\u{FB03}' => out.push_str("ffi"),
            '\u{FB04}' => out.push_str("ffl"),
            '\u{FB05}' | '\u{FB06}' => out.push_str("st"),
            '\u{FF01}'..='\u{FF5E}' => {
                if let Some(ascii) = char::from_u32(ch as u32 - 0xFEE0) {
                    out.push(ascii);
                } else {
                    out.push(ch);
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

fn replace_alpha_bounded(src: &str, re: &Regex, replacement: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut last_end = 0usize;
    for m in re.find_iter(src) {
        let start = m.start();
        let end = m.end();
        let prev_is_alpha = src[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphabetic());
        let next_is_alpha = src[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic());
        if !prev_is_alpha && !next_is_alpha {
            out.push_str(&src[last_end..start]);
            out.push_str(replacement);
            last_end = end;
        }
    }
    out.push_str(&src[last_end..]);
    out
}

fn neutral_text(text: &str) -> String {
    let s1 = strip_invisible_and_nfkc(text);
    let s2 = replace_alpha_bounded(&s1, &NOT_GUILTY_RE, "acquitted");
    let s3 = replace_alpha_bounded(&s2, &HELD_GUILTY_CONTEMPT_RE, "held in contempt");
    let s4 = ACB_RE.replace_all(&s3, "Vigilance");
    replace_alpha_bounded(&s4, &NEUTRAL_WORD_RE, "compliance-review")
}

fn truncate_chars_with_ellipsis(text: &str, max_len: usize) -> String {
    if text.chars().count() <= max_len {
        return text.to_string();
    }
    let keep = max_len.saturating_sub(1).max(1);
    let prefix: String = text.chars().take(keep).collect();
    format!("{}…", prefix.trim_end())
}

fn truncate_chars(text: &str, max_len: usize) -> String {
    text.chars().take(max_len).collect()
}

fn clean_custody_str(raw: &str, max_len: Option<usize>) -> String {
    let stripped = strip_invisible_and_nfkc(raw);
    let c1 = CTRL_CHARS_RE.replace_all(&stripped, " ");
    let c2 = MULTI_SPACE_RE.replace_all(&c1, " ");
    let trimmed = c2.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let scrubbed = scrub_pii(trimmed);
    let neut = neutral_text(&scrubbed);
    let collapsed = MULTI_SPACE_RE.replace_all(&neut, " ");
    let final_s = collapsed.trim();
    match max_len {
        Some(limit) => truncate_chars_with_ellipsis(final_s, limit),
        None => final_s.to_string(),
    }
}

fn clean_custody_text(val: Option<&Value>, max_len: Option<usize>) -> String {
    let raw = match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Some(other) => other.to_string(),
    };
    clean_custody_str(&raw, max_len)
}

fn parse_iso_date(val: Option<&Value>) -> Option<NaiveDate> {
    let raw = match val {
        Some(Value::String(s)) => s.trim(),
        _ => return None,
    };
    if !ISO_DATE_RE.is_match(raw) {
        return None;
    }
    NaiveDate::parse_from_str(raw, "%Y-%m-%d").ok()
}

fn norm_search(text: &str) -> String {
    let s1 = strip_invisible_and_nfkc(text);
    let d = DASH_VARIANTS_RE.replace_all(&s1, "-");
    let qs = QUOTE_SINGLE_RE.replace_all(&d, "'");
    let qd = QUOTE_DOUBLE_RE.replace_all(&qs, "\"");
    let ctrl = CTRL_CHARS_RE.replace_all(&qd, " ");
    let collapsed = MULTI_SPACE_RE.replace_all(&ctrl, " ");
    collapsed.trim().to_lowercase()
}

fn match_token_in_norm(norm_tok: &str, norm_text: &str) -> Option<(usize, usize)> {
    if norm_tok.is_empty() || norm_text.is_empty() {
        return None;
    }
    let need_prefix = norm_tok.chars().next().is_some_and(|c| c.is_alphanumeric());
    let need_suffix = norm_tok
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric());

    let mut offset = 0usize;
    while offset <= norm_text.len() {
        let haystack = &norm_text[offset..];
        let rel = haystack.find(norm_tok)?;
        let start = offset + rel;
        let end = start + norm_tok.len();

        let prefix_ok = !need_prefix
            || norm_text[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
        let suffix_ok = !need_suffix
            || norm_text[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric());
        if prefix_ok && suffix_ok {
            return Some((start, end));
        }

        let step = norm_text[start..]
            .chars()
            .next()
            .map(|c| c.len_utf8())
            .unwrap_or(1);
        offset = start + step;
    }
    None
}

fn format_commas_u64(n: u64) -> String {
    let digits = n.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn format_commas_f64_2(v: f64) -> String {
    let rounded = format!("{v:.2}");
    let Some((int_part, frac_part)) = rounded.split_once('.') else {
        return rounded;
    };
    let int_val = int_part.parse::<u64>().unwrap_or(0);
    format!("{}.{}", format_commas_u64(int_val), frac_part)
}

fn format_inr_brief(amount: Option<f64>) -> String {
    let Some(a) = amount else {
        return "none recorded".to_string();
    };
    if !a.is_finite() || a <= 0.0 {
        return "none recorded".to_string();
    }
    if a >= 10_000_000.0 {
        return format!("INR {} Cr", format_commas_f64_2(a / 10_000_000.0));
    }
    if a >= 100_000.0 {
        return format!("INR {} L", format_commas_f64_2(a / 100_000.0));
    }
    format!("INR {}", format_commas_u64(a.round() as u64))
}

fn indian_fy_from_date(dt: Option<NaiveDate>, fallback_year: Option<i64>) -> String {
    if let Some(d) = dt {
        let fy_start = if d.month() >= 4 {
            d.year()
        } else {
            d.year() - 1
        };
        return format!("FY{}-{:02}", fy_start, (fy_start + 1).rem_euclid(100));
    }
    if let Some(y) = fallback_year {
        if (MIN_YEAR..=MAX_YEAR).contains(&y) {
            return format!("FY{}-{:02}", y, (y + 1).rem_euclid(100));
        }
    }
    "Unspecified".to_string()
}

fn parse_optional_nonneg_float(val: Option<&Value>) -> Option<f64> {
    let v = val?;
    match v {
        Value::Null | Value::Bool(_) => None,
        Value::Number(n) => {
            let f = n.as_f64()?;
            if f.is_finite() && f >= 0.0 {
                Some((f * 100.0).round() / 100.0)
            } else {
                None
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            let f = trimmed.parse::<f64>().ok()?;
            if f.is_finite() && f >= 0.0 {
                Some((f * 100.0).round() / 100.0)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_optional_nonneg_int(val: Option<&Value>) -> Option<i64> {
    let v = val?;
    match v {
        Value::Null | Value::Bool(_) => None,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                return (i >= 0).then_some(i);
            }
            if let Some(u) = n.as_u64() {
                return i64::try_from(u).ok();
            }
            if let Some(f) = n.as_f64() {
                if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= i64::MAX as f64 {
                    return Some(f as i64);
                }
            }
            None
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            let parsed = trimmed.parse::<i64>().ok()?;
            (parsed >= 0).then_some(parsed)
        }
        _ => None,
    }
}

fn value_as_nonempty_str(val: Option<&Value>) -> Option<String> {
    match val {
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn positive_u32_strict(val: Option<&Value>) -> Option<u32> {
    match val {
        Some(Value::Number(n)) => n
            .as_i64()
            .filter(|&i| i > 0)
            .and_then(|i| u32::try_from(i).ok()),
        _ => None,
    }
}

fn lookup_path<'a>(rec: &'a Record, key: &str) -> Option<&'a Value> {
    if key.is_empty() {
        return None;
    }
    if let Some(v) = rec.get(key) {
        return Some(v);
    }
    if key.contains('.') {
        let mut parts = key.split('.');
        let first = parts.next()?;
        let mut cur = rec.get(first)?;
        for part in parts {
            match cur {
                Value::Object(map) => {
                    cur = map.get(part)?;
                }
                Value::Array(arr) => {
                    let idx = part.parse::<usize>().ok()?;
                    cur = arr.get(idx)?;
                }
                _ => return None,
            }
        }
        return Some(cur);
    }
    None
}

fn is_page_text_record(rec: &Record) -> bool {
    if !rec.contains_key("page") || (!rec.contains_key("raw_text") && !rec.contains_key("text")) {
        return false;
    }
    rec.keys().all(|k| PAGE_RECORD_META_KEYS.contains(&k.as_str()))
}

fn flatten_value_text(val: &Value, depth: usize) -> String {
    if depth > 12 {
        return String::new();
    }
    match val {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr.iter().take(500) {
                let s = flatten_value_text(item, depth + 1);
                if !s.is_empty() {
                    parts.push(s);
                }
            }
            parts.join(" ")
        }
        Value::Object(map) => flatten_record_text(map, depth),
    }
}

fn flatten_record_text(rec: &Record, depth: usize) -> String {
    if depth > 12 {
        return String::new();
    }
    if depth == 0 && is_page_text_record(rec) {
        if let Some(Value::String(s)) = rec.get("raw_text") {
            if !s.trim().is_empty() {
                return s.clone();
            }
        }
        if let Some(Value::String(s)) = rec.get("text") {
            if !s.trim().is_empty() {
                return s.clone();
            }
        }
    }
    let mut parts = Vec::new();
    for (k, v) in rec {
        if SKIP_FLATTEN_KEYS.contains(&k.as_str())
            || matches!(v, Value::Null)
            || matches!(v, Value::String(s) if s.is_empty())
        {
            continue;
        }
        let val_txt = flatten_value_text(v, depth + 1);
        if !val_txt.is_empty() {
            parts.push(format!("{k}: {val_txt}"));
        }
    }
    parts.join(" | ")
}

fn pool_has_field(pool: &[&Record], field: &str) -> bool {
    for row in pool {
        if is_page_text_record(row) {
            continue;
        }
        if let Some(v) = lookup_path(row, field) {
            if !matches!(v, Value::Null) && !matches!(v, Value::String(s) if s.is_empty()) {
                return true;
            }
        }
    }
    false
}

fn pool_has_archive_members(pool: &[&Record]) -> bool {
    pool.iter().any(|r| {
        r.get("archive_member")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty())
    })
}

fn split_primary_and_secondary(records: &[Record]) -> (Vec<&Record>, Vec<&Record>, Option<String>) {
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    let mut sec_sha: Option<String> = None;

    for rec in records {
        let doc_tag = rec
            .get("document")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if doc_tag == "secondary" {
            secondary.push(rec);
            if sec_sha.is_none() {
                if let Some(s) = rec
                    .get("secondary_sha256")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                {
                    sec_sha = Some(s);
                }
            }
        } else {
            primary.push(rec);
        }
    }

    (primary, secondary, sec_sha)
}

fn apply_archive_member_filter<'a>(
    pool: &[&'a Record],
    archive_member: &str,
) -> (Vec<&'a Record>, bool) {
    let normalized_target = archive_member.trim().replace('\\', "/");
    let target = normalized_target.trim_start_matches(['.', '/']);
    if target.is_empty() {
        return (pool.to_vec(), false);
    }
    let tagged: Vec<&'a Record> = pool
        .iter()
        .copied()
        .filter(|r| {
            r.get("archive_member")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
        })
        .collect();
    if tagged.is_empty() {
        return (pool.to_vec(), false);
    }
    let suffix_match = format!("/{target}");
    let matched: Vec<&'a Record> = tagged
        .into_iter()
        .filter(|r| {
            let raw = r
                .get("archive_member")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .replace('\\', "/");
            raw.trim_start_matches(['.', '/']) == target || raw.ends_with(&suffix_match)
        })
        .collect();
    if matched.is_empty() {
        (Vec::new(), true)
    } else {
        (matched, false)
    }
}

fn value_to_match_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn apply_record_selector<'a>(
    pool: &[&'a Record],
    match_field: &str,
    match_value: &str,
) -> (Vec<&'a Record>, bool) {
    if match_field.is_empty() || match_value.is_empty() {
        return (pool.to_vec(), false);
    }
    let structured_rows: Vec<&'a Record> = pool
        .iter()
        .copied()
        .filter(|r| !is_page_text_record(r))
        .collect();
    if structured_rows.is_empty() {
        return (Vec::new(), true);
    }
    let expected = norm_search(match_value);
    let mut matched = Vec::new();
    for row in structured_rows {
        let Some(raw_val) = lookup_path(row, match_field) else {
            continue;
        };
        if matches!(raw_val, Value::Null) || matches!(raw_val, Value::String(s) if s.is_empty()) {
            continue;
        }
        if norm_search(&value_to_match_string(raw_val)) == expected {
            matched.push(row);
        }
    }
    if matched.is_empty() {
        (Vec::new(), true)
    } else {
        (matched, false)
    }
}

fn build_segments(pool: &[&Record], doc_role: &'static str) -> Vec<TextSegment> {
    let mut segments = Vec::new();
    for (idx, rec) in pool.iter().enumerate() {
        let raw_text = flatten_record_text(rec, 0);
        let norm_text = norm_search(&raw_text);
        if norm_text.is_empty() {
            continue;
        }
        let page_num = positive_u32_strict(rec.get("page"));
        let member = rec
            .get("archive_member")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let base_loc = if let Some(pg) = page_num {
            let fmt = rec
                .get("source_format")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if fmt == "html" && pg == 1 {
                "html_body".to_string()
            } else {
                format!("page={pg}")
            }
        } else {
            let row_num = positive_u32_strict(rec.get("source_row_index"))
                .map(|n| n as usize)
                .unwrap_or(idx + 1);
            format!("row={row_num}")
        };
        let locator = if member.is_empty() {
            base_loc
        } else {
            format!("{member}:{base_loc}")
        };
        segments.push(TextSegment {
            doc_role,
            locator,
            page: page_num,
            raw_text,
            norm_text,
        });
    }
    segments
}

fn extract_verbatim_window(raw_text: &str, token: &str, window_chars: usize) -> String {
    let c1 = CTRL_CHARS_RE.replace_all(raw_text, " ");
    let compact_raw = MULTI_SPACE_RE.replace_all(&c1, " ").trim().to_string();
    if compact_raw.is_empty() {
        return String::new();
    }
    let norm_raw = norm_search(&compact_raw);
    let norm_tok = norm_search(token);
    let matched = if norm_tok.is_empty() {
        None
    } else {
        match_token_in_norm(&norm_tok, &norm_raw)
    };
    let compact_chars: Vec<char> = compact_raw.chars().collect();
    let Some((pos_byte, _)) = matched else {
        let prefix: String = compact_chars.iter().take(window_chars).collect();
        return clean_custody_str(&prefix, Some(window_chars));
    };

    let pos_chars = norm_raw[..pos_byte].chars().count();
    let norm_len = norm_raw.chars().count().max(1);
    let ratio = compact_chars.len() as f64 / norm_len as f64;
    let approx_start = (pos_chars as f64 * ratio) as usize;
    let half = window_chars / 2;
    let mut start = approx_start.saturating_sub(half);
    let end = (start + window_chars).min(compact_chars.len());
    if start > 0 {
        let search_end = (start + 24).min(compact_chars.len());
        if let Some(rel_space) = compact_chars[start..search_end]
            .iter()
            .position(|&c| c == ' ')
        {
            start += rel_space + 1;
        }
    }
    let body: String = compact_chars[start.min(end)..end].iter().collect();
    let mut snippet = body.trim().to_string();
    if start > 0 {
        snippet = format!("…{snippet}");
    }
    if end < compact_chars.len() {
        snippet = format!("{}…", snippet.trim_end());
    }
    clean_custody_str(&snippet, Some(window_chars + 16))
}

fn verify_evidence_tokens(
    tokens: &[String],
    segments: &[TextSegment],
    preferred_page: Option<u32>,
) -> TokenVerification {
    let total_chars: usize = segments.iter().map(|s| s.norm_text.chars().count()).sum();
    if segments.is_empty() || total_chars < MIN_READABLE_DOC_CHARS {
        return TokenVerification {
            total_chars,
            all_matched: false,
            matched_tokens: Vec::new(),
            missing_tokens: tokens.to_vec(),
            best_doc_role: "",
            best_locator: String::new(),
            best_page: None,
            excerpt: String::new(),
        };
    }

    let combined_norm = segments
        .iter()
        .map(|s| s.norm_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let mut matched_pairs: Vec<(String, String)> = Vec::new();
    let mut matched = Vec::new();
    let mut missing = Vec::new();
    for tok in tokens {
        let ntok = norm_search(tok);
        if !ntok.is_empty() && match_token_in_norm(&ntok, &combined_norm).is_some() {
            matched.push(tok.clone());
            matched_pairs.push((tok.clone(), ntok));
        } else {
            missing.push(tok.clone());
        }
    }

    if matched.is_empty() {
        return TokenVerification {
            total_chars,
            all_matched: false,
            matched_tokens: Vec::new(),
            missing_tokens: missing,
            best_doc_role: "",
            best_locator: String::new(),
            best_page: None,
            excerpt: String::new(),
        };
    }

    let mut best_seg = &segments[0];
    let mut best_hits: isize = -1;
    let mut best_first_tok = matched[0].as_str();
    for seg in segments {
        let mut seg_hit_count: isize = 0;
        let mut first_in_seg: Option<&str> = None;
        for (orig_tok, ntok) in &matched_pairs {
            if match_token_in_norm(ntok, &seg.norm_text).is_some() {
                if first_in_seg.is_none() {
                    first_in_seg = Some(orig_tok.as_str());
                }
                seg_hit_count += 1;
            }
        }
        let bonus = if preferred_page.is_some()
            && seg.page == preferred_page
            && seg_hit_count > 0
        {
            1
        } else {
            0
        };
        if (seg_hit_count + bonus) > best_hits {
            best_hits = seg_hit_count + bonus;
            best_seg = seg;
            if let Some(ft) = first_in_seg {
                best_first_tok = ft;
            }
        }
    }

    let excerpt = extract_verbatim_window(&best_seg.raw_text, best_first_tok, 340);
    TokenVerification {
        total_chars,
        all_matched: missing.is_empty(),
        matched_tokens: matched,
        missing_tokens: missing,
        best_doc_role: best_seg.doc_role,
        best_locator: best_seg.locator.clone(),
        best_page: best_seg.page,
        excerpt,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_custody_overrun_rule(
    overrun_mechanism: &str,
    stage_1_acquittal_verified: bool,
    stage_2_continued_detention_verified: bool,
    stage_3_contempt_verified: bool,
    stage_4_release_verified: bool,
    overrun_days: Option<i64>,
    compensation_inr: Option<f64>,
    is_anchor_case: bool,
) -> (bool, &'static str, &'static str, Vec<String>, Severity, usize, &'static str) {
    let stages_verified_count = [
        stage_1_acquittal_verified,
        stage_2_continued_detention_verified,
        stage_3_contempt_verified,
        stage_4_release_verified,
    ]
    .into_iter()
    .filter(|&f| f)
    .count();

    if overrun_mechanism == "timely_release_or_compliant" {
        return (
            false,
            "",
            "",
            Vec::new(),
            Severity::Low,
            stages_verified_count,
            "compliant_control",
        );
    }

    let rule_triggered = overrun_mechanism_rule(overrun_mechanism);
    if rule_triggered.is_empty() {
        return (
            false,
            "",
            "",
            Vec::new(),
            Severity::Low,
            stages_verified_count,
            "institutional_record",
        );
    }

    let chain_status = match stages_verified_count {
        4 => "full_4_stage_chain",
        3 => "partial_3_stage",
        _ => "institutional_record",
    };

    let signal_category: &'static str = match overrun_mechanism {
        "post_acquittal_contempt_overrun" => "post_acquittal_contempt_overrun",
        "bail_or_release_order_contempt" => "bail_or_release_order_contempt",
        "warrant_or_faster_transmission_delay" => "warrant_or_faster_transmission_delay",
        "statutory_commission_detention_finding" => "statutory_commission_detention_finding",
        "institutional_compliance_gap" => "institutional_compliance_gap",
        _ => "",
    };

    let mut triggered_rules = vec![rule_triggered.to_string()];
    if stages_verified_count == 4 {
        triggered_rules.push("P10-FULL-4-STAGE-CHAIN".to_string());
    }
    if stage_3_contempt_verified {
        triggered_rules.push("P10-CONTEMPT-ACTION-VERIFIED".to_string());
    }
    if let Some(d) = overrun_days {
        if d >= EXTREME_OVERRUN_DAYS {
            triggered_rules.push("P10-OVERRUN-GE-90D".to_string());
        } else if d >= SEVERE_OVERRUN_DAYS {
            triggered_rules.push("P10-OVERRUN-GE-30D".to_string());
        } else if d >= LONG_OVERRUN_DAYS {
            triggered_rules.push("P10-OVERRUN-GE-7D".to_string());
        }
    }
    let comp = compensation_inr
        .filter(|&c| c.is_finite() && c > 0.0)
        .unwrap_or(0.0);
    if comp > 0.0 {
        triggered_rules.push("P10-COMPENSATION-ORDERED".to_string());
    }
    if is_anchor_case {
        triggered_rules.push("P10-FLAGSHIP-ANCHOR-CASE".to_string());
    }

    let severity = if is_anchor_case
        || (overrun_mechanism == "post_acquittal_contempt_overrun"
            && stage_1_acquittal_verified
            && stage_2_continued_detention_verified
            && stage_3_contempt_verified)
        || overrun_days.is_some_and(|d| d >= SEVERE_OVERRUN_DAYS)
        || comp >= MAJOR_COMPENSATION_INR
    {
        Severity::Critical
    } else if matches!(
        overrun_mechanism,
        "post_acquittal_contempt_overrun"
            | "bail_or_release_order_contempt"
            | "statutory_commission_detention_finding"
    ) || stage_3_contempt_verified
        || overrun_days.is_some_and(|d| d >= LONG_OVERRUN_DAYS)
        || comp >= HIGH_COMPENSATION_INR
    {
        Severity::High
    } else {
        Severity::Medium
    };

    (
        true,
        rule_triggered,
        signal_category,
        triggered_rules,
        severity,
        stages_verified_count,
        chain_status,
    )
}

fn make_unevaluable(
    mut meta: Map<String, Value>,
    reason: &str,
    summary: String,
    case_key: &str,
) -> EngineOutput {
    meta.insert("verdict".into(), json!("unevaluable"));
    meta.insert("unevaluable_count".into(), json!(1));
    meta.insert("reason".into(), json!(reason));
    if !case_key.is_empty() || meta.contains_key("case_key") {
        meta.insert("case_key".into(), json!(case_key));
    }
    meta.insert("summary".into(), json!(summary));
    meta.insert("omitted_leads".into(), json!(0));
    EngineOutput {
        leads: Vec::new(),
        cleared_count: 0,
        unevaluable_count: 1,
        monetary_audited_inr: 0.0,
        omitted_leads: 0,
        amount_type: "custody_overrun_and_contempt".to_string(),
        engine_meta: meta,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_citation(
    role: &str,
    title: &str,
    document: String,
    source_url: String,
    landing_url: String,
    official_publisher: String,
    source_locator: String,
    sha256: Option<String>,
    excerpt: String,
    page: Option<u32>,
) -> Citation {
    let mut extra = Map::new();
    extra.insert("title".into(), json!(title));
    extra.insert("document".into(), json!(document));
    extra.insert("landing_url".into(), json!(landing_url));
    extra.insert("source_landing_page".into(), json!(landing_url));
    extra.insert("official_publisher".into(), json!(official_publisher));
    extra.insert("source_locator".into(), json!(source_locator));

    Citation {
        source_url: if source_url.is_empty() {
            None
        } else {
            Some(source_url)
        },
        source_sha256: sha256.clone(),
        locator: Some(source_locator),
        excerpt: Some(excerpt),
        role: Some(role.to_string()),
        page,
        source: None,
        quote: None,
        sha256,
        extra,
    }
}

/// Run deterministic, fail-closed P10 post-acquittal detention overrun & contempt verification.
pub fn run_p10(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    let empty_map = Map::new();
    let spec = ctx
        .get("innocent_but_locked_up")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);

    let as_of_dt = parse_iso_date(ctx.get("as_of_date")).or_else(|| parse_iso_date(spec.get("as_of_date")));
    let as_of_iso = as_of_dt.map(|d| d.format("%Y-%m-%d").to_string());

    let mut meta = Map::new();
    meta.insert("as_of_date".into(), json!(as_of_iso));
    meta.insert("amount_type".into(), json!("custody_overrun_and_contempt"));
    meta.insert("unevaluable_count".into(), json!(0));

    let case_key = spec
        .get("case_key")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    // Fail closed on primary or secondary SHA-256 verification failure or digest mismatch.
    if ctx.get("digest_verified") == Some(&Value::Bool(false))
        || ctx.get("secondary_digest_verified") == Some(&Value::Bool(false))
    {
        let label = if case_key.is_empty() {
            "unknown"
        } else {
            &case_key
        };
        return Ok(make_unevaluable(
            meta,
            "digest_verification_failed",
            format!("P10 unevaluable ({label}): artifact SHA-256 verification failed."),
            &case_key,
        ));
    }

    let expected_sha_early = value_as_nonempty_str(ctx.get("expected_sha256"))
        .map(|s| s.to_ascii_lowercase());
    let observed_sha_early = value_as_nonempty_str(ctx.get("observed_sha256"))
        .map(|s| s.to_ascii_lowercase());
    if let (Some(exp), Some(obs)) = (&expected_sha_early, &observed_sha_early) {
        if exp != obs {
            let label = if case_key.is_empty() {
                "unknown"
            } else {
                &case_key
            };
            return Ok(make_unevaluable(
                meta,
                "primary_sha256_mismatch",
                format!("P10 unevaluable ({label}): primary document SHA-256 mismatch."),
                &case_key,
            ));
        }
    }

    if records.is_empty() || spec.is_empty() || case_key.is_empty() {
        return Ok(make_unevaluable(
            meta,
            "missing_records_or_spec",
            "P10 unevaluable: missing official document payload or innocent_but_locked_up specification.".to_string(),
            &case_key,
        ));
    }

    let overrun_mechanism = spec
        .get("overrun_mechanism")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let portal_category = spec
        .get("portal_category")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let court_tier = spec
        .get("court_tier")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if !VALID_OVERRUN_MECHANISMS.contains(&overrun_mechanism.as_str())
        || !VALID_PORTAL_CATEGORIES.contains(&portal_category.as_str())
        || !VALID_COURT_TIERS.contains(&court_tier.as_str())
    {
        return Ok(make_unevaluable(
            meta,
            "invalid_taxonomy",
            format!(
                "P10 unevaluable ({case_key}): unrecognized overrun_mechanism, portal_category, or court_tier."
            ),
            &case_key,
        ));
    }

    let custody_tokens: Vec<String> = spec
        .get("custody_order_evidence_tokens")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let contempt_tokens: Vec<String> = spec
        .get("contempt_or_outcome_evidence_tokens")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    if custody_tokens.len() < MIN_EVIDENCE_TOKENS || contempt_tokens.len() < MIN_EVIDENCE_TOKENS {
        return Ok(make_unevaluable(
            meta,
            "insufficient_evidence_tokens",
            format!(
                "P10 unevaluable ({case_key}): at least {MIN_EVIDENCE_TOKENS} custody-order and contempt/outcome evidence tokens are required."
            ),
            &case_key,
        ));
    }

    // Parse dates & verify chronological consistency (fail closed on impossible timelines).
    let acq_dt = parse_iso_date(spec.get("acquittal_order_date"));
    let contempt_filing_dt = parse_iso_date(spec.get("contempt_filing_date"));
    let contempt_order_dt = parse_iso_date(spec.get("contempt_order_date"));
    let release_dt = parse_iso_date(spec.get("release_date"));
    let doc_dt = parse_iso_date(spec.get("document_date"));

    if let (Some(a), Some(r)) = (acq_dt, release_dt) {
        if r < a {
            return Ok(make_unevaluable(
                meta,
                "chronology_inconsistent",
                format!("P10 unevaluable ({case_key}): release_date precedes acquittal_order_date."),
                &case_key,
            ));
        }
    }
    if let (Some(cf), Some(co)) = (contempt_filing_dt, contempt_order_dt) {
        if co < cf {
            return Ok(make_unevaluable(
                meta,
                "chronology_inconsistent",
                format!(
                    "P10 unevaluable ({case_key}): contempt_order_date precedes contempt_filing_date."
                ),
                &case_key,
            ));
        }
    }

    let claimed_stage_1 = spec.get("stage_1_acquittal_verified") == Some(&Value::Bool(true));
    let claimed_stage_2 =
        spec.get("stage_2_continued_detention_verified") == Some(&Value::Bool(true));
    let claimed_stage_3 = spec.get("stage_3_contempt_verified") == Some(&Value::Bool(true));
    let claimed_stage_4 = spec.get("stage_4_release_verified") == Some(&Value::Bool(true));
    let claimed_release =
        (spec.get("release_verified") == Some(&Value::Bool(true))) || claimed_stage_4;

    let mut overrun_days = parse_optional_nonneg_int(spec.get("overrun_days"));
    if overrun_days.is_none() {
        if let (Some(a), Some(r)) = (acq_dt, release_dt) {
            overrun_days = Some((r - a).num_days().max(0));
        }
    }

    // Never clear timely_release_or_compliant when overrun_days > 1, stage_2, or stage_3 contempt is set.
    if overrun_mechanism == "timely_release_or_compliant"
        && (overrun_days.is_some_and(|d| d > 1) || claimed_stage_2 || claimed_stage_3)
    {
        return Ok(make_unevaluable(
            meta,
            "contradictory_compliant_spec",
            format!(
                "P10 unevaluable ({case_key}): timely_release_or_compliant conflicts with custody overrun > 1 day or continued detention/contempt."
            ),
            &case_key,
        ));
    }

    let (mut primary_records, mut secondary_records, sec_sha_from_recs) =
        split_primary_and_secondary(records);

    // Verify primary and secondary record-level & context-level observed SHA-256 digests.
    if let Some(exp) = &expected_sha_early {
        for rec in &primary_records {
            let rec_sha = value_as_nonempty_str(rec.get("observed_sha256"))
                .or_else(|| value_as_nonempty_str(rec.get("sha256")))
                .map(|s| s.to_ascii_lowercase());
            if let Some(rs) = rec_sha {
                if &rs != exp {
                    return Ok(make_unevaluable(
                        meta,
                        "primary_sha256_mismatch",
                        format!(
                            "P10 unevaluable ({case_key}): primary document SHA-256 mismatch."
                        ),
                        &case_key,
                    ));
                }
            }
        }
    }

    let expected_sec_sha_early = value_as_nonempty_str(ctx.get("secondary_expected_sha256"))
        .map(|s| s.to_ascii_lowercase());
    if let Some(exp_sec) = &expected_sec_sha_early {
        let mut observed_sec_candidates: Vec<String> = Vec::new();
        for k in [
            "secondary_observed_sha256",
            "observed_secondary_sha256",
            "secondary_sha256",
        ] {
            if let Some(v) = value_as_nonempty_str(ctx.get(k)) {
                observed_sec_candidates.push(v.to_ascii_lowercase());
            }
        }
        for rec in &secondary_records {
            for k in ["secondary_sha256", "observed_sha256", "sha256"] {
                if let Some(v) = value_as_nonempty_str(rec.get(k)) {
                    observed_sec_candidates.push(v.to_ascii_lowercase());
                }
            }
        }
        if observed_sec_candidates.iter().any(|obs| obs != exp_sec) {
            return Ok(make_unevaluable(
                meta,
                "secondary_sha256_mismatch",
                format!("P10 unevaluable ({case_key}): secondary document SHA-256 mismatch."),
                &case_key,
            ));
        }
    }

    let selector_val = spec.get("record_selector");
    if let Some(sv) = selector_val {
        if !sv.is_null() && !sv.is_object() {
            return Ok(make_unevaluable(
                meta,
                "invalid_record_selector",
                format!(
                    "P10 unevaluable ({case_key}): record_selector must be an object when provided."
                ),
                &case_key,
            ));
        }
    }
    let selector = selector_val
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);

    let mut secondary_role = spec
        .get("secondary_role")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !VALID_SECONDARY_ROLES.contains(&secondary_role.as_str()) {
        secondary_role = if !secondary_records.is_empty() {
            "contempt_order_document".to_string()
        } else {
            String::new()
        };
    }

    // Apply optional archive_member filter (filter secondary_records independently even when primary_records is NOT an archive).
    let archive_member = value_as_nonempty_str(selector.get("archive_member")).unwrap_or_default();
    let secondary_archive_member =
        value_as_nonempty_str(selector.get("secondary_archive_member")).unwrap_or_default();
    if !archive_member.is_empty() {
        let pri_is_arc = pool_has_archive_members(&primary_records);
        let sec_is_arc = pool_has_archive_members(&secondary_records);
        if pri_is_arc {
            let (filtered_pri, pri_arc_fail) =
                apply_archive_member_filter(&primary_records, &archive_member);
            if !pri_arc_fail {
                primary_records = filtered_pri;
            } else if sec_is_arc && secondary_archive_member.is_empty() {
                let (filtered_sec, sec_arc_fail) =
                    apply_archive_member_filter(&secondary_records, &archive_member);
                if !sec_arc_fail {
                    secondary_records = filtered_sec;
                } else {
                    return Ok(make_unevaluable(
                        meta,
                        "archive_member_not_found",
                        format!(
                            "P10 unevaluable ({case_key}): archive_member '{archive_member}' not found in verified archive."
                        ),
                        &case_key,
                    ));
                }
            } else {
                return Ok(make_unevaluable(
                    meta,
                    "archive_member_not_found",
                    format!(
                        "P10 unevaluable ({case_key}): archive_member '{archive_member}' not found in verified archive."
                    ),
                    &case_key,
                ));
            }
        } else if sec_is_arc && secondary_archive_member.is_empty() {
            let (filtered_sec, sec_arc_fail) =
                apply_archive_member_filter(&secondary_records, &archive_member);
            if !sec_arc_fail {
                secondary_records = filtered_sec;
            } else {
                return Ok(make_unevaluable(
                    meta,
                    "archive_member_not_found",
                    format!(
                        "P10 unevaluable ({case_key}): archive_member '{archive_member}' not found in secondary archive."
                    ),
                    &case_key,
                ));
            }
        }
    }

    if !secondary_archive_member.is_empty() {
        if secondary_records.is_empty() {
            return Ok(make_unevaluable(
                meta,
                "secondary_archive_member_not_found",
                format!(
                    "P10 unevaluable ({case_key}): secondary_archive_member '{secondary_archive_member}' requested without secondary records."
                ),
                &case_key,
            ));
        }
        let (filtered_sec_arc, sec_arc_only_fail) =
            apply_archive_member_filter(&secondary_records, &secondary_archive_member);
        if sec_arc_only_fail {
            return Ok(make_unevaluable(
                meta,
                "secondary_archive_member_not_found",
                format!(
                    "P10 unevaluable ({case_key}): secondary_archive_member '{secondary_archive_member}' not found in secondary archive."
                ),
                &case_key,
            ));
        }
        secondary_records = filtered_sec_arc;
    }

    // Apply structured record selector when match_field / match_value are specified.
    let mf_raw = selector.get("match_field");
    let mv_raw = selector.get("match_value");
    let mf_nonempty_raw = matches!(mf_raw, Some(v) if !v.is_null() && v.as_str() != Some(""));
    let mv_nonempty_raw = matches!(mv_raw, Some(v) if !v.is_null() && v.as_str() != Some(""));
    let mf_clean = mf_raw
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let mv_clean = mv_raw
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");

    if (mf_nonempty_raw != mv_nonempty_raw)
        || ((mf_nonempty_raw || mv_nonempty_raw) && (mf_clean.is_empty() || mv_clean.is_empty()))
    {
        return Ok(make_unevaluable(
            meta,
            "invalid_record_selector",
            format!(
                "P10 unevaluable ({case_key}): record_selector must provide non-empty match_field and match_value together."
            ),
            &case_key,
        ));
    }

    if !mf_clean.is_empty() && !mv_clean.is_empty() {
        let pri_has_field = pool_has_field(&primary_records, mf_clean);
        let sec_has_field = pool_has_field(&secondary_records, mf_clean);
        let mut matched_any = false;
        if pri_has_field {
            let (filtered_pri, pri_failed) =
                apply_record_selector(&primary_records, mf_clean, mv_clean);
            if pri_failed {
                return Ok(make_unevaluable(
                    meta,
                    "record_selector_no_match",
                    format!(
                        "P10 unevaluable ({case_key}): record_selector matched 0 rows in primary document bytes."
                    ),
                    &case_key,
                ));
            }
            primary_records = filtered_pri;
            matched_any = true;
        }
        if sec_has_field {
            let (filtered_sec, sec_failed) =
                apply_record_selector(&secondary_records, mf_clean, mv_clean);
            if sec_failed {
                return Ok(make_unevaluable(
                    meta,
                    "record_selector_no_match",
                    format!(
                        "P10 unevaluable ({case_key}): record_selector matched 0 rows in secondary document bytes."
                    ),
                    &case_key,
                ));
            }
            secondary_records = filtered_sec;
            matched_any = true;
        }
        if !matched_any {
            return Ok(make_unevaluable(
                meta,
                "record_selector_no_match",
                format!(
                    "P10 unevaluable ({case_key}): record_selector matched 0 rows in verified document bytes."
                ),
                &case_key,
            ));
        }
    }

    let primary_segments = build_segments(&primary_records, "primary");
    let secondary_segments = build_segments(&secondary_records, "secondary");

    let retrieval_url = value_as_nonempty_str(ctx.get("retrieval_url"))
        .or_else(|| value_as_nonempty_str(ctx.get("dataset_url")))
        .unwrap_or_default();
    let secondary_url = value_as_nonempty_str(ctx.get("secondary_url"))
        .or_else(|| value_as_nonempty_str(ctx.get("secondary_dataset_url")))
        .unwrap_or_default();
    let has_secondary = !secondary_records.is_empty()
        || (!secondary_url.is_empty() && secondary_url != retrieval_url);

    let order_page_hint = positive_u32_strict(selector.get("order_page"));
    let contempt_page_hint = positive_u32_strict(selector.get("contempt_page"));

    let combined_segments: Vec<TextSegment>;
    let (custody_segments, contempt_segments): (&[TextSegment], &[TextSegment]) =
        if has_secondary && secondary_role == "acquittal_order_document" {
            (&secondary_segments, &primary_segments)
        } else if has_secondary
            && matches!(
                secondary_role.as_str(),
                "" | "contempt_order_document" | "release_or_compliance_record"
            )
        {
            (&primary_segments, &secondary_segments)
        } else if has_secondary && secondary_role == "corroborating_record" {
            combined_segments = primary_segments
                .iter()
                .cloned()
                .chain(secondary_segments.iter().cloned())
                .collect();
            (&combined_segments, &combined_segments)
        } else {
            (&primary_segments, &primary_segments)
        };

    let custody_ver = verify_evidence_tokens(&custody_tokens, custody_segments, order_page_hint);
    let contempt_ver =
        verify_evidence_tokens(&contempt_tokens, contempt_segments, contempt_page_hint);
    let custody_uses_secondary = custody_ver.best_doc_role == "secondary";
    let contempt_uses_secondary = contempt_ver.best_doc_role == "secondary";

    if custody_ver.total_chars < MIN_READABLE_DOC_CHARS
        || contempt_ver.total_chars < MIN_READABLE_DOC_CHARS
    {
        meta.insert("custody_chars".into(), json!(custody_ver.total_chars));
        meta.insert("contempt_chars".into(), json!(contempt_ver.total_chars));
        return Ok(make_unevaluable(
            meta,
            "unreadable_or_empty_document",
            format!(
                "P10 unevaluable ({case_key}): official document lacks machine-readable text (<{MIN_READABLE_DOC_CHARS} chars)."
            ),
            &case_key,
        ));
    }

    if !custody_ver.all_matched || !contempt_ver.all_matched {
        meta.insert(
            "missing_custody_tokens".into(),
            json!(custody_ver.missing_tokens),
        );
        meta.insert(
            "missing_contempt_tokens".into(),
            json!(contempt_ver.missing_tokens),
        );
        return Ok(make_unevaluable(
            meta,
            "evidence_tokens_not_verified",
            format!(
                "P10 unevaluable ({case_key}): downloaded official bytes did not verify all required evidence tokens (missing custody_order={}, missing contempt_or_outcome={}).",
                custody_ver.missing_tokens.len(),
                contempt_ver.missing_tokens.len(),
            ),
            &case_key,
        ));
    }

    if has_secondary && secondary_role == "corroborating_record" {
        let pri_chars: usize = primary_segments
            .iter()
            .map(|s| s.norm_text.chars().count())
            .sum();
        let sec_chars: usize = secondary_segments
            .iter()
            .map(|s| s.norm_text.chars().count())
            .sum();
        if pri_chars < MIN_READABLE_DOC_CHARS || sec_chars < MIN_READABLE_DOC_CHARS {
            meta.insert("primary_chars".into(), json!(pri_chars));
            meta.insert("secondary_chars".into(), json!(sec_chars));
            return Ok(make_unevaluable(
                meta,
                "unreadable_or_empty_document",
                format!(
                    "P10 unevaluable ({case_key}): corroborating primary or secondary document lacks readable text."
                ),
                &case_key,
            ));
        }
        let pri_combined = primary_segments
            .iter()
            .map(|s| s.norm_text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let sec_combined = secondary_segments
            .iter()
            .map(|s| s.norm_text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let pri_hit = custody_tokens
            .iter()
            .chain(contempt_tokens.iter())
            .any(|t| match_token_in_norm(&norm_search(t), &pri_combined).is_some());
        let sec_hit = custody_tokens
            .iter()
            .chain(contempt_tokens.iter())
            .any(|t| match_token_in_norm(&norm_search(t), &sec_combined).is_some());
        if !pri_hit || !sec_hit {
            meta.insert("primary_corroborated".into(), json!(pri_hit));
            meta.insert("secondary_corroborated".into(), json!(sec_hit));
            return Ok(make_unevaluable(
                meta,
                "secondary_document_uncorroborated",
                format!(
                    "P10 unevaluable ({case_key}): corroborating primary/secondary document lacked evidence token overlap."
                ),
                &case_key,
            ));
        }
    }

    // Ground each claimed stage (1..4) to an actual passage in the verified document bytes
    // rather than trusting predeclared boolean flags in the task manifest.
    let all_stage_segments: Vec<TextSegment> = custody_segments
        .iter()
        .cloned()
        .chain(contempt_segments.iter().cloned())
        .collect();
    let s1_ev = verify_stage_passage(
        1,
        claimed_stage_1,
        &parse_stage_tokens(spec, "stage_1_evidence_tokens"),
        custody_segments,
        order_page_hint,
    );
    let s2_ev = verify_stage_passage(
        2,
        claimed_stage_2,
        &parse_stage_tokens(spec, "stage_2_evidence_tokens"),
        &all_stage_segments,
        contempt_page_hint.or(order_page_hint),
    );
    let s3_ev = verify_stage_passage(
        3,
        claimed_stage_3,
        &parse_stage_tokens(spec, "stage_3_evidence_tokens"),
        contempt_segments,
        contempt_page_hint,
    );
    let s4_ev = verify_stage_passage(
        4,
        claimed_stage_4 || claimed_release,
        &parse_stage_tokens(spec, "stage_4_evidence_tokens"),
        &all_stage_segments,
        contempt_page_hint,
    );

    let stage_1 = s1_ev.verified;
    let stage_2 = s2_ev.verified;
    let stage_3 = s3_ev.verified;
    let stage_4 = s4_ev.verified && claimed_stage_4;
    let release_verified = s4_ev.verified && claimed_release;
    let unverified_claimed_stages: Vec<u8> = [&s1_ev, &s2_ev, &s3_ev, &s4_ev]
        .iter()
        .filter(|ev| ev.claimed && !ev.verified)
        .map(|ev| ev.stage)
        .collect();
    let stage_passages_json = json!({
        "stage_1_order": {
            "claimed": s1_ev.claimed,
            "verified": stage_1,
            "locator": s1_ev.locator,
            "excerpt": s1_ev.excerpt,
            "matched_cue": s1_ev.matched_cue,
        },
        "stage_2_continued_detention": {
            "claimed": s2_ev.claimed,
            "verified": stage_2,
            "locator": s2_ev.locator,
            "excerpt": s2_ev.excerpt,
            "matched_cue": s2_ev.matched_cue,
        },
        "stage_3_contempt_or_action": {
            "claimed": s3_ev.claimed,
            "verified": stage_3,
            "locator": s3_ev.locator,
            "excerpt": s3_ev.excerpt,
            "matched_cue": s3_ev.matched_cue,
        },
        "stage_4_release_outcome": {
            "claimed": s4_ev.claimed,
            "verified": stage_4,
            "locator": s4_ev.locator,
            "excerpt": s4_ev.excerpt,
            "matched_cue": s4_ev.matched_cue,
        },
    });
    // Do not synthesize an overrun day count from spec dates when continued detention was not
    // grounded in document bytes.
    if !stage_2 && spec.get("overrun_days").is_none() {
        overrun_days = None;
    }

    // Clean & neutralize metadata fields.
    let case_title = {
        let s = clean_custody_text(spec.get("case_title"), Some(200));
        if s.is_empty() {
            "Custody Release Compliance Record".to_string()
        } else {
            s
        }
    };
    let state_ut = {
        let cleaned = clean_custody_text(spec.get("state_ut"), Some(80));
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    };
    let mut jurisdiction = clean_custody_text(
        spec.get("jurisdiction").or_else(|| ctx.get("jurisdiction")),
        Some(120),
    );
    if jurisdiction.is_empty() {
        jurisdiction = match &state_ut {
            Some(st) => format!("State:{st}"),
            None => "Union of India".to_string(),
        };
    }

    let year = spec
        .get("year")
        .and_then(|v| v.as_i64())
        .filter(|&y| (MIN_YEAR..=MAX_YEAR).contains(&y))
        .unwrap_or_else(|| {
            doc_dt
                .map(|d| d.year() as i64)
                .or_else(|| contempt_order_dt.map(|d| d.year() as i64))
                .unwrap_or(2025)
        });

    let document_date_iso = doc_dt
        .map(|d| d.format("%Y-%m-%d").to_string())
        .or_else(|| value_as_nonempty_str(spec.get("document_date")));
    let document_ref = {
        let s = clean_custody_text(spec.get("document_ref"), Some(200));
        if s.is_empty() {
            case_title.clone()
        } else {
            s
        }
    };

    let acquittal_order_date_iso = acq_dt
        .map(|d| d.format("%Y-%m-%d").to_string())
        .or_else(|| value_as_nonempty_str(spec.get("acquittal_order_date")));
    let acquittal_court = {
        let s = clean_custody_text(spec.get("acquittal_court"), Some(200));
        if s.is_empty() {
            "Competent Court".to_string()
        } else {
            s
        }
    };
    let acquittal_case_number = {
        let s = clean_custody_text(spec.get("acquittal_case_number"), Some(140));
        if s.is_empty() {
            truncate_chars(&document_ref, 120)
        } else {
            s
        }
    };
    let mut acquittal_order_type = spec
        .get("acquittal_order_type")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "acquittal".to_string());
    if !VALID_ACQUITTAL_ORDER_TYPES.contains(&acquittal_order_type.as_str()) {
        acquittal_order_type = "acquittal".to_string();
    }
    let acquittal_quote = clean_custody_text(spec.get("acquittal_quote"), Some(450));

    let prison_name = {
        let s = clean_custody_text(spec.get("prison_name"), Some(180));
        if s.is_empty() {
            "Prison / Correctional Authority".to_string()
        } else {
            s
        }
    };
    let custody_authority = {
        let s = clean_custody_text(
            spec.get("custody_authority")
                .or_else(|| ctx.get("official_publisher")),
            Some(200),
        );
        if s.is_empty() {
            prison_name.clone()
        } else {
            s
        }
    };
    let non_release_reason = clean_custody_text(spec.get("non_release_reason"), Some(360));
    let mut overrun_window = clean_custody_text(spec.get("overrun_window"), Some(160));
    if overrun_window.is_empty() {
        overrun_window = match (&acquittal_order_date_iso, release_dt, overrun_days) {
            (Some(a_iso), Some(r_dt), Some(d)) => {
                format!("{a_iso} to {} ({d} days)", r_dt.format("%Y-%m-%d"))
            }
            (_, _, Some(d)) => format!("{d} days documented"),
            _ => format!("CY {year} compliance record"),
        };
    }

    let contempt_case_number = {
        let s = clean_custody_text(spec.get("contempt_case_number"), Some(140));
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };
    let contempt_court = {
        let s = clean_custody_text(spec.get("contempt_court"), Some(200));
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };
    let contempt_filing_date_iso = contempt_filing_dt
        .map(|d| d.format("%Y-%m-%d").to_string())
        .or_else(|| value_as_nonempty_str(spec.get("contempt_filing_date")));
    let contempt_order_date_iso = contempt_order_dt
        .map(|d| d.format("%Y-%m-%d").to_string())
        .or_else(|| value_as_nonempty_str(spec.get("contempt_order_date")));
    let contempt_quote = {
        let s = clean_custody_text(spec.get("contempt_quote"), Some(450));
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };

    let release_date_iso = release_dt
        .map(|d| d.format("%Y-%m-%d").to_string())
        .or_else(|| value_as_nonempty_str(spec.get("release_date")));
    let compensation_inr = parse_optional_nonneg_float(spec.get("compensation_inr"));
    let audited_inr = clamp_nonneg_finite(compensation_inr.unwrap_or(0.0));
    let judicial_direction_summary =
        clean_custody_text(spec.get("judicial_direction_summary"), Some(600));
    let statutory_anchor = {
        let s = clean_custody_text(spec.get("statutory_anchor"), Some(240));
        if s.is_empty() {
            "Constitution of India Art. 21; Contempt of Courts Act 1971 Sec. 2(b)/12; SC FASTER Guidelines"
                .to_string()
        } else {
            s
        }
    };
    let is_anchor_case = spec.get("is_anchor_case") == Some(&Value::Bool(true));

    let (
        flagged,
        rule_triggered,
        signal_category,
        triggered_rules,
        severity,
        stages_verified_count,
        chain_status,
    ) = evaluate_custody_overrun_rule(
        &overrun_mechanism,
        stage_1,
        stage_2,
        stage_3,
        stage_4,
        overrun_days,
        compensation_inr,
        is_anchor_case,
    );

    let safe_custody_tokens: Vec<String> = custody_ver
        .matched_tokens
        .iter()
        .map(|t| clean_custody_str(t, Some(120)))
        .collect();
    let safe_contempt_tokens: Vec<String> = contempt_ver
        .matched_tokens
        .iter()
        .map(|t| clean_custody_str(t, Some(120)))
        .collect();

    if !flagged {
        let cleared_summary = clean_custody_str(
            &format!(
                "P10 cleared ({case_key}, timely_release_or_compliant): {case_title} ({jurisdiction}, {year}) — primary record ({document_ref}) verified in official bytes with compliant custody release / benchmark outcome: {judicial_direction_summary}"
            ),
            Some(1200),
        );
        meta.insert(
            "verdict".into(),
            json!("cleared_timely_release_or_compliant"),
        );
        meta.insert("case_key".into(), json!(case_key));
        meta.insert("overrun_mechanism".into(), json!(overrun_mechanism));
        meta.insert("portal_category".into(), json!(portal_category));
        meta.insert("court_tier".into(), json!(court_tier));
        meta.insert("chain_status".into(), json!(chain_status));
        meta.insert("stages_verified_count".into(), json!(stages_verified_count));
        meta.insert(
            "custody_order_tokens_matched".into(),
            json!(safe_custody_tokens),
        );
        meta.insert(
            "contempt_or_outcome_tokens_matched".into(),
            json!(safe_contempt_tokens),
        );
        meta.insert("unevaluable_count".into(), json!(0));
        meta.insert("omitted_leads".into(), json!(0));
        meta.insert("summary".into(), json!(cleared_summary));
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 1,
            unevaluable_count: 0,
            monetary_audited_inr: audited_inr,
            omitted_leads: 0,
            amount_type: "custody_overrun_and_contempt".to_string(),
            engine_meta: meta,
        });
    }

    let raw_record_url = value_as_nonempty_str(selector.get("record_url")).unwrap_or_default();
    let safe_record_url = if !raw_record_url.is_empty()
        && validate_safe_http_url_opts(&raw_record_url, false, false, 2048).is_ok()
    {
        raw_record_url
    } else {
        String::new()
    };

    let landing_url = if !safe_record_url.is_empty() {
        safe_record_url
    } else {
        value_as_nonempty_str(ctx.get("source_landing_page"))
            .or_else(|| value_as_nonempty_str(ctx.get("source_url")))
            .unwrap_or_else(|| retrieval_url.clone())
    };
    let expected_sha = expected_sha_early;
    let expected_sec_sha = expected_sec_sha_early
        .or_else(|| {
            value_as_nonempty_str(ctx.get("secondary_sha256")).map(|s| s.to_ascii_lowercase())
        })
        .or(sec_sha_from_recs);
    let official_publisher = {
        let s = clean_custody_text(ctx.get("official_publisher"), Some(200));
        if s.is_empty() {
            acquittal_court.clone()
        } else {
            s
        }
    };

    let custody_url = if custody_uses_secondary && !secondary_url.is_empty() {
        secondary_url.clone()
    } else if !retrieval_url.is_empty() {
        retrieval_url.clone()
    } else {
        landing_url.clone()
    };
    let custody_sha = if custody_uses_secondary {
        expected_sec_sha.clone()
    } else {
        expected_sha.clone()
    };
    let contempt_url = if contempt_uses_secondary && !secondary_url.is_empty() {
        secondary_url.clone()
    } else if !retrieval_url.is_empty() {
        retrieval_url.clone()
    } else {
        landing_url.clone()
    };
    let contempt_sha = if contempt_uses_secondary {
        expected_sec_sha.clone()
    } else {
        expected_sha.clone()
    };

    let section_hint = clean_custody_text(selector.get("section_hint"), Some(120));
    let custody_locator = if section_hint.is_empty() {
        custody_ver.best_locator.clone()
    } else {
        format!("{}; {section_hint}", custody_ver.best_locator)
    };
    let contempt_locator = if section_hint.is_empty() {
        contempt_ver.best_locator.clone()
    } else {
        format!("{}; {section_hint}", contempt_ver.best_locator)
    };
    let source_locator = format!("order={custody_locator} | outcome={contempt_locator}");

    let mech_label = mechanism_display(&overrun_mechanism);
    let overrun_tag = match overrun_days {
        Some(d) if d > 0 => format!(" (+{d}d)"),
        _ => String::new(),
    };
    let lead_title = clean_custody_str(
        &format!("Custody Release Compliance Observation ({mech_label}){overrun_tag}: {case_title}"),
        Some(195),
    );

    let acq_date_label = acquittal_order_date_iso
        .clone()
        .unwrap_or_else(|| year.to_string());
    let stage1_clause = format!(
        "Stage 1 (Order): {acquittal_court} ({acquittal_case_number}, {acq_date_label}) — {acquittal_quote}"
    );
    let stage2_reason_part = if non_release_reason.is_empty() {
        String::new()
    } else {
        format!("; recorded reason: {non_release_reason}")
    };
    let stage2_clause = format!(
        " Stage 2 (Detention): {prison_name} / {custody_authority}; overrun window: {overrun_window}{stage2_reason_part}."
    );
    let stage3_clause = if stage_3 || contempt_case_number.is_some() || contempt_quote.is_some() {
        let c_court = contempt_court.as_deref().unwrap_or(&acquittal_court);
        let c_case = contempt_case_number.as_deref().unwrap_or(&document_ref);
        let c_order_date = contempt_order_date_iso
            .clone()
            .or_else(|| document_date_iso.clone())
            .unwrap_or_else(|| year.to_string());
        let c_quote = contempt_quote
            .as_deref()
            .unwrap_or(&judicial_direction_summary);
        format!(" Stage 3 (Contempt/Action): {c_court} ({c_case}, order {c_order_date}) — {c_quote}")
    } else {
        String::new()
    };
    let comp_clause = if compensation_inr.is_some_and(|c| c > 0.0) {
        format!(
            " Ordered compensation: {}.",
            format_inr_brief(compensation_inr)
        )
    } else {
        String::new()
    };
    let release_date_part = match &release_date_iso {
        Some(r) => format!(" on {r}"),
        None => String::new(),
    };
    let stage4_clause = format!(
        " Stage 4 (Outcome): release {}{release_date_part}; direction: {judicial_direction_summary}{comp_clause}",
        if release_verified {
            "verified"
        } else {
            "status pending"
        },
    );
    let summary = clean_custody_str(
        &format!(
            "Primary-record custody compliance audit ({jurisdiction}; {}; {stages_verified_count}/4 stages verified): {stage1_clause}{stage2_clause}{stage3_clause}{stage4_clause} Verified deterministically against checksummed official primary records for public-interest review.",
            portal_category_label(&portal_category),
        ),
        Some(1500),
    );

    let mut benign_list: Vec<String> = BENIGN_EXPLANATIONS.iter().map(|s| s.to_string()).collect();
    let extra_benign = clean_custody_text(spec.get("benign_explanation_context"), Some(300));
    if !extra_benign.is_empty() {
        benign_list.insert(0, extra_benign);
    }

    let fy_primary = indian_fy_from_date(
        doc_dt.or(contempt_order_dt).or(release_dt).or(acq_dt),
        Some(year),
    );
    let fy_start = indian_fy_from_date(acq_dt.or(doc_dt), Some(year));
    let fy_end = indian_fy_from_date(release_dt.or(contempt_order_dt).or(doc_dt), Some(year));

    let custody_cit = build_citation(
        "acquittal_and_custody_order",
        "Acquittal / Release Order & Custody Record",
        format!("{acquittal_case_number} ({acquittal_court})"),
        custody_url,
        landing_url.clone(),
        official_publisher.clone(),
        custody_locator.clone(),
        custody_sha,
        if custody_ver.excerpt.is_empty() {
            truncate_chars(&acquittal_quote, 340)
        } else {
            custody_ver.excerpt.clone()
        },
        custody_ver.best_page,
    );

    let contempt_cit = build_citation(
        "contempt_and_release_outcome",
        "Contempt / Habeas Corpus Order & Release Outcome",
        format!(
            "{} ({})",
            contempt_case_number.as_deref().unwrap_or(&document_ref),
            contempt_court.as_deref().unwrap_or(&acquittal_court),
        ),
        contempt_url,
        landing_url.clone(),
        official_publisher.clone(),
        contempt_locator.clone(),
        contempt_sha,
        if contempt_ver.excerpt.is_empty() {
            truncate_chars(
                contempt_quote
                    .as_deref()
                    .unwrap_or(&judicial_direction_summary),
                340,
            )
        } else {
            contempt_ver.excerpt.clone()
        },
        contempt_ver.best_page,
    );

    let bench_url = if !landing_url.is_empty() {
        landing_url.clone()
    } else {
        retrieval_url.clone()
    };
    let overrun_disp = overrun_days
        .map(|d| d.to_string())
        .unwrap_or_else(|| "unquantified".to_string());
    let benchmark_cit = build_citation(
        "statutory_benchmark",
        "Constitutional & Statutory Compliance Anchor",
        statutory_anchor.clone(),
        bench_url.clone(),
        bench_url,
        official_publisher,
        format!("rule={rule_triggered}; mechanism={overrun_mechanism}; chain={chain_status}"),
        expected_sha.clone(),
        clean_custody_str(
            &format!(
                "{rule_triggered}: {stages_verified_count}/4 stages verified ({chain_status}); overrun={overrun_disp}d; verified {} custody-order token(s) and {} contempt/outcome token(s) in official bytes.",
                custody_ver.matched_tokens.len(),
                contempt_ver.matched_tokens.len(),
            ),
            Some(360),
        ),
        None,
    );

    let mut anomaly_metrics = Map::new();
    anomaly_metrics.insert("case_key".into(), json!(case_key));
    anomaly_metrics.insert("case_title".into(), json!(case_title));
    anomaly_metrics.insert("verdict".into(), json!("flagged_custody_overrun"));
    anomaly_metrics.insert("signal_category".into(), json!(signal_category));
    anomaly_metrics.insert("overrun_mechanism".into(), json!(overrun_mechanism));
    anomaly_metrics.insert("triggered_rules".into(), json!(triggered_rules));
    anomaly_metrics.insert("portal_category".into(), json!(portal_category));
    anomaly_metrics.insert("court_tier".into(), json!(court_tier));
    anomaly_metrics.insert("state_ut".into(), json!(state_ut));
    anomaly_metrics.insert("jurisdiction".into(), json!(jurisdiction));
    anomaly_metrics.insert("year".into(), json!(year));
    anomaly_metrics.insert("document_date".into(), json!(document_date_iso));
    anomaly_metrics.insert("document_ref".into(), json!(document_ref));
    anomaly_metrics.insert("is_anchor_case".into(), json!(is_anchor_case));
    anomaly_metrics.insert("stages_verified_count".into(), json!(stages_verified_count));
    anomaly_metrics.insert("chain_status".into(), json!(chain_status));
    anomaly_metrics.insert("stage_passages".into(), stage_passages_json.clone());
    anomaly_metrics.insert(
        "unverified_claimed_stages".into(),
        json!(unverified_claimed_stages),
    );
    anomaly_metrics.insert("stage_1_acquittal_verified".into(), json!(stage_1));
    anomaly_metrics.insert("acquittal_order_date".into(), json!(acquittal_order_date_iso));
    anomaly_metrics.insert("acquittal_court".into(), json!(acquittal_court));
    anomaly_metrics.insert("acquittal_case_number".into(), json!(acquittal_case_number));
    anomaly_metrics.insert("acquittal_order_type".into(), json!(acquittal_order_type));
    anomaly_metrics.insert("acquittal_quote".into(), json!(acquittal_quote));
    anomaly_metrics.insert(
        "stage_2_continued_detention_verified".into(),
        json!(stage_2),
    );
    anomaly_metrics.insert("prison_name".into(), json!(prison_name));
    anomaly_metrics.insert("custody_authority".into(), json!(custody_authority));
    anomaly_metrics.insert("non_release_reason".into(), json!(non_release_reason));
    anomaly_metrics.insert("overrun_days".into(), json!(overrun_days));
    anomaly_metrics.insert("overrun_window".into(), json!(overrun_window));
    anomaly_metrics.insert("stage_3_contempt_verified".into(), json!(stage_3));
    anomaly_metrics.insert("contempt_case_number".into(), json!(contempt_case_number));
    anomaly_metrics.insert("contempt_court".into(), json!(contempt_court));
    anomaly_metrics.insert("contempt_filing_date".into(), json!(contempt_filing_date_iso));
    anomaly_metrics.insert("contempt_order_date".into(), json!(contempt_order_date_iso));
    anomaly_metrics.insert("contempt_quote".into(), json!(contempt_quote));
    anomaly_metrics.insert("stage_4_release_verified".into(), json!(stage_4));
    anomaly_metrics.insert("release_date".into(), json!(release_date_iso));
    anomaly_metrics.insert("release_verified".into(), json!(release_verified));
    anomaly_metrics.insert("compensation_inr".into(), json!(compensation_inr));
    anomaly_metrics.insert(
        "judicial_direction_summary".into(),
        json!(judicial_direction_summary),
    );
    anomaly_metrics.insert("custody_order_excerpt".into(), json!(custody_ver.excerpt));
    anomaly_metrics.insert("custody_order_locator".into(), json!(custody_locator));
    anomaly_metrics.insert(
        "custody_order_tokens_matched".into(),
        json!(safe_custody_tokens),
    );
    anomaly_metrics.insert(
        "contempt_or_outcome_excerpt".into(),
        json!(contempt_ver.excerpt),
    );
    anomaly_metrics.insert(
        "contempt_or_outcome_locator".into(),
        json!(contempt_locator),
    );
    anomaly_metrics.insert(
        "contempt_or_outcome_tokens_matched".into(),
        json!(safe_contempt_tokens),
    );
    anomaly_metrics.insert("statutory_anchor".into(), json!(statutory_anchor));
    anomaly_metrics.insert(
        "secondary_role".into(),
        if secondary_role.is_empty() {
            Value::Null
        } else {
            json!(secondary_role)
        },
    );
    anomaly_metrics.insert("as_of_date".into(), json!(as_of_iso));
    anomaly_metrics.insert("source_locator".into(), json!(source_locator));

    let entity_short = truncate_chars(&custody_authority, 160);
    let rounded_audited = (audited_inr * 100.0).round() / 100.0;
    let lead = AuditLead {
        title: lead_title,
        summary,
        methodology_code: INNOCENT_BUT_LOCKED_UP_METHODOLOGY.to_string(),
        entity_name: entity_short.clone(),
        jurisdiction: jurisdiction.clone(),
        fiscal_year: fy_primary,
        fiscal_year_start: Some(fy_start),
        fiscal_year_end: Some(fy_end),
        monetary_exposure_inr: rounded_audited,
        severity,
        anomaly_metrics,
        rule_triggered: rule_triggered.to_string(),
        source_locator: Some(source_locator),
        citations: vec![custody_cit, contempt_cit, benchmark_cit],
        benign_explanations: benign_list,
        suggested_authority: entity_short,
        source_url: if !landing_url.is_empty() {
            Some(landing_url)
        } else if !retrieval_url.is_empty() {
            Some(retrieval_url)
        } else {
            None
        },
        artifact_sha256: expected_sha,
        editorial_interpretation: None,
        plain_brief: None,
        plain_detail: None,
        amount_type: Some("custody_overrun_and_contempt".to_string()),
        ruleset_version: None,
    };

    let run_summary = format!(
        "P10 flagged {case_key} ({case_title}, {jurisdiction}): {rule_triggered} ({overrun_mechanism}, {stages_verified_count}/4 stages, overrun={overrun_disp}d, severity={severity})."
    );
    meta.insert("verdict".into(), json!("flagged_custody_overrun"));
    meta.insert("signal_category".into(), json!(signal_category));
    meta.insert("rule_triggered".into(), json!(rule_triggered));
    meta.insert("case_key".into(), json!(case_key));
    meta.insert("portal_category".into(), json!(portal_category));
    meta.insert("court_tier".into(), json!(court_tier));
    meta.insert("chain_status".into(), json!(chain_status));
    meta.insert("stages_verified_count".into(), json!(stages_verified_count));
    meta.insert("stage_passages".into(), stage_passages_json);
    meta.insert(
        "unverified_claimed_stages".into(),
        json!(unverified_claimed_stages),
    );
    meta.insert("overrun_days".into(), json!(overrun_days));
    meta.insert("unevaluable_count".into(), json!(0));
    meta.insert("omitted_leads".into(), json!(0));
    meta.insert("summary".into(), json!(run_summary));

    Ok(EngineOutput {
        leads: vec![lead],
        cleared_count: 0,
        unevaluable_count: 0,
        monetary_audited_inr: audited_inr,
        omitted_leads: 0,
        amount_type: "custody_overrun_and_contempt".to_string(),
        engine_meta: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_spec(mech: &str) -> Map<String, Value> {
        let mut spec = Map::new();
        spec.insert("case_key".into(), json!("sc-aftab-ghaziabad-2025"));
        spec.insert("case_title".into(), json!("Aftab v. State of Uttar Pradesh"));
        spec.insert("portal_category".into(), json!("court_portal"));
        spec.insert("court_tier".into(), json!("supreme_court"));
        spec.insert("overrun_mechanism".into(), json!(mech));
        spec.insert("jurisdiction".into(), json!("State:Uttar Pradesh"));
        spec.insert("state_ut".into(), json!("Uttar Pradesh"));
        spec.insert("year".into(), json!(2025));
        spec.insert("document_date".into(), json!("2025-06-25"));
        spec.insert("document_ref".into(), json!("Contempt Petition (Crl) 44/2025"));
        spec.insert("acquittal_order_date".into(), json!("2025-05-27"));
        spec.insert("acquittal_court".into(), json!("Supreme Court of India"));
        spec.insert("acquittal_case_number".into(), json!("Crl.A. 1234/2025"));
        spec.insert("acquittal_order_type".into(), json!("bail_release_order"));
        spec.insert(
            "acquittal_quote".into(),
            json!("Petitioner directed to be released forthwith."),
        );
        spec.insert("prison_name".into(), json!("District Jail Ghaziabad"));
        spec.insert(
            "custody_authority".into(),
            json!("Superintendent, District Jail Ghaziabad"),
        );
        spec.insert(
            "non_release_reason".into(),
            json!("Sub-section citation typographical mismatch in release order."),
        );
        spec.insert("overrun_days".into(), json!(28));
        spec.insert("overrun_window".into(), json!("2025-05-27 to 2025-06-24 (28 days)"));
        spec.insert("contempt_case_number".into(), json!("Contempt Petition 44/2025"));
        spec.insert("contempt_court".into(), json!("Supreme Court of India"));
        spec.insert("contempt_filing_date".into(), json!("2025-06-18"));
        spec.insert("contempt_order_date".into(), json!("2025-06-25"));
        spec.insert(
            "contempt_quote".into(),
            json!("Court awarded interim compensation for 28-day post-order detention."),
        );
        spec.insert("release_date".into(), json!("2025-06-24"));
        spec.insert("release_verified".into(), json!(true));
        spec.insert("compensation_inr".into(), json!(500000));
        spec.insert(
            "judicial_direction_summary".into(),
            json!("State directed to pay INR 5 lakh interim compensation and conduct judicial inquiry."),
        );
        spec.insert("stage_1_acquittal_verified".into(), json!(true));
        spec.insert("stage_2_continued_detention_verified".into(), json!(true));
        spec.insert("stage_3_contempt_verified".into(), json!(true));
        spec.insert("stage_4_release_verified".into(), json!(true));
        spec.insert("is_anchor_case".into(), json!(true));
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["Crl.A. 1234/2025", "released forthwith"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["Ghaziabad", "compensation"]),
        );
        spec
    }

    fn make_rec(doc: &str, text: &str, archive_member: Option<&str>, sha: Option<(&str, &str)>) -> Record {
        let mut r = Map::new();
        r.insert("page".into(), json!(1));
        r.insert("raw_text".into(), json!(text));
        if !doc.is_empty() {
            r.insert("document".into(), json!(doc));
        }
        if let Some(am) = archive_member {
            r.insert("archive_member".into(), json!(am));
        }
        if let Some((k, v)) = sha {
            r.insert(k.into(), json!(v));
        }
        r
    }

    #[test]
    fn flags_full_4_stage_post_acquittal_contempt_overrun() {
        let spec = base_spec("post_acquittal_contempt_overrun");
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));
        ctx.insert("expected_sha256".into(), json!("abc123"));
        ctx.insert("observed_sha256".into(), json!("abc123"));

        let records = vec![make_rec(
            "primary",
            "Supreme Court order in Crl.A. 1234/2025 directed prisoner be released forthwith. District Jail Ghaziabad delayed release; Court ordered Rs 5 lakh compensation and recorded prisoner was subsequently released on 2025-06-24.",
            None,
            None,
        )];

        let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(out.monetary_audited_inr, 500_000.0);
        let lead = &out.leads[0];
        assert_eq!(lead.rule_triggered, "P10-POST-ACQUITTAL-CONTEMPT-OVERRUN");
        assert_eq!(lead.severity, Severity::Critical);
        assert_eq!(
            lead.anomaly_metrics.get("chain_status"),
            Some(&json!("full_4_stage_chain"))
        );
        assert_eq!(
            lead.anomaly_metrics.get("stages_verified_count"),
            Some(&json!(4))
        );
        assert_eq!(
            lead.anomaly_metrics.get("unverified_claimed_stages"),
            Some(&json!([]))
        );
    }

    #[test]
    fn rejects_predeclared_four_stage_flags_without_grounded_passages() {
        let mut spec = base_spec("bail_or_release_order_contempt");
        spec.insert("is_anchor_case".into(), json!(false));
        spec.insert("overrun_days".into(), Value::Null);
        spec.insert("compensation_inr".into(), Value::Null);
        spec.insert(
            "custody_order_evidence_tokens".into(),
            json!(["open prison since", "Open Prison"]),
        );
        spec.insert(
            "contempt_or_outcome_evidence_tokens".into(),
            json!(["disposed of", "petition"]),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));

        // Document only mentions open prison transfer and petition disposal — no acquittal/release
        // order, no continued detention overrun, no contempt action, and no actual release.
        let records = vec![make_rec(
            "primary",
            "Order of the Court: The prisoner has been sent in Open Prison since June 2024 and his name stands entered in the register. Accordingly the petition is disposed of.",
            None,
            None,
        )];

        let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        assert_eq!(
            lead.anomaly_metrics.get("stages_verified_count"),
            Some(&json!(0)),
            "predeclared stage flags without matching passages must not count as verified"
        );
        assert_eq!(
            lead.anomaly_metrics.get("chain_status"),
            Some(&json!("institutional_record"))
        );
        assert_eq!(
            lead.anomaly_metrics.get("stage_1_acquittal_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            lead.anomaly_metrics.get("stage_2_continued_detention_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            lead.anomaly_metrics.get("stage_3_contempt_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            lead.anomaly_metrics.get("stage_4_release_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            lead.anomaly_metrics.get("unverified_claimed_stages"),
            Some(&json!([1, 2, 3, 4]))
        );
    }

    #[test]
    fn contradiction_guard_blocks_timely_release_with_overrun_or_stage2_or_stage3() {
        // Case A: overrun_days = 5 with timely_release_or_compliant -> unevaluable
        let mut spec_a = base_spec("timely_release_or_compliant");
        spec_a.insert("overrun_days".into(), json!(5));
        spec_a.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_a.insert("stage_3_contempt_verified".into(), json!(false));
        let mut ctx_a = Map::new();
        ctx_a.insert("innocent_but_locked_up".into(), Value::Object(spec_a));

        let records = vec![make_rec(
            "primary",
            "Order Crl.A. 1234/2025 released forthwith at District Jail Ghaziabad without compensation issues.",
            None,
            None,
        )];
        let out_a = run_p10(&records, &ctx_a).expect("run_p10 succeeds");
        assert_eq!(out_a.cleared_count, 0);
        assert_eq!(out_a.unevaluable_count, 1);
        assert_eq!(
            out_a.engine_meta.get("reason"),
            Some(&json!("contradictory_compliant_spec"))
        );

        // Case B: overrun_days = 0 but stage_3_contempt_verified = true -> unevaluable
        let mut spec_b = base_spec("timely_release_or_compliant");
        spec_b.insert("overrun_days".into(), json!(0));
        spec_b.insert("stage_2_continued_detention_verified".into(), json!(false));
        spec_b.insert("stage_3_contempt_verified".into(), json!(true));
        let mut ctx_b = Map::new();
        ctx_b.insert("innocent_but_locked_up".into(), Value::Object(spec_b));
        let out_b = run_p10(&records, &ctx_b).expect("run_p10 succeeds");
        assert_eq!(out_b.cleared_count, 0);
        assert_eq!(out_b.unevaluable_count, 1);
        assert_eq!(
            out_b.engine_meta.get("reason"),
            Some(&json!("contradictory_compliant_spec"))
        );
    }

    #[test]
    fn filters_secondary_archive_member_even_when_primary_is_not_an_archive() {
        let mut spec = base_spec("bail_or_release_order_contempt");
        spec.insert("secondary_role".into(), json!("contempt_order_document"));
        spec.insert(
            "record_selector".into(),
            json!({ "archive_member": "orders/contempt_order.pdf" }),
        );
        let mut ctx = Map::new();
        ctx.insert("innocent_but_locked_up".into(), Value::Object(spec));

        let records = vec![
            // Primary is a plain PDF (no archive_member field)
            make_rec(
                "primary",
                "Supreme Court order in Crl.A. 1234/2025 directed petitioner be released forthwith immediately.",
                None,
                None,
            ),
            // Secondary archive contains two members; only orders/contempt_order.pdf should be searched
            make_rec(
                "secondary",
                "Unrelated cover letter for another district with no matching keywords at all.",
                Some("orders/other.pdf"),
                None,
            ),
            make_rec(
                "secondary",
                "Contempt order concerning District Jail Ghaziabad ordering interim compensation to the released petitioner.",
                Some("orders/contempt_order.pdf"),
                None,
            ),
        ];

        let out = run_p10(&records, &ctx).expect("run_p10 succeeds");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.unevaluable_count, 0);
        assert!(out.leads[0]
            .source_locator
            .as_deref()
            .unwrap_or("")
            .contains("orders/contempt_order.pdf"));

        // If archive_member refers to a non-existent secondary member, fail closed
        let mut spec_missing = base_spec("bail_or_release_order_contempt");
        spec_missing.insert("secondary_role".into(), json!("contempt_order_document"));
        spec_missing.insert(
            "record_selector".into(),
            json!({ "archive_member": "orders/does_not_exist.pdf" }),
        );
        let mut ctx_missing = Map::new();
        ctx_missing.insert("innocent_but_locked_up".into(), Value::Object(spec_missing));
        let out_missing = run_p10(&records, &ctx_missing).expect("run_p10 succeeds");
        assert_eq!(out_missing.unevaluable_count, 1);
        assert_eq!(
            out_missing.engine_meta.get("reason"),
            Some(&json!("archive_member_not_found"))
        );
    }

    #[test]
    fn fails_closed_on_primary_and_secondary_sha_mismatch() {
        let spec = base_spec("post_acquittal_contempt_overrun");
        let records = vec![
            make_rec(
                "primary",
                "Supreme Court order Crl.A. 1234/2025 released forthwith at Ghaziabad.",
                None,
                Some(("observed_sha256", "wrong_pri")),
            ),
            make_rec(
                "secondary",
                "Contempt order Ghaziabad ordering compensation for custody overrun.",
                None,
                Some(("secondary_sha256", "wrong_sec")),
            ),
        ];

        let mut ctx_pri = Map::new();
        ctx_pri.insert(
            "innocent_but_locked_up".into(),
            Value::Object(spec.clone()),
        );
        ctx_pri.insert("expected_sha256".into(), json!("good_pri"));
        let out_pri = run_p10(&records, &ctx_pri).expect("run_p10 succeeds");
        assert_eq!(out_pri.unevaluable_count, 1);
        assert_eq!(
            out_pri.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );

        let mut ctx_sec = Map::new();
        ctx_sec.insert("innocent_but_locked_up".into(), Value::Object(spec));
        ctx_sec.insert("secondary_expected_sha256".into(), json!("good_sec"));
        let out_sec = run_p10(&records, &ctx_sec).expect("run_p10 succeeds");
        assert_eq!(out_sec.unevaluable_count, 1);
        assert_eq!(
            out_sec.engine_meta.get("reason"),
            Some(&json!("secondary_sha256_mismatch"))
        );
    }

    #[test]
    fn neutralizes_legal_guilty_phrases_without_false_compliance_review() {
        assert_eq!(
            neutral_text("Accused was found not guilty and acquitted."),
            "Accused was found acquitted and acquitted."
        );
        assert_eq!(
            neutral_text("Superintendent held guilty of contempt by High Court."),
            "Superintendent held in contempt by High Court."
        );
    }
}
