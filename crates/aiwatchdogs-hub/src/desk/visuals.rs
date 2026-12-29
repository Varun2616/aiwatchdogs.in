use super::*;
use aiwatchdogs_core::road_exposure::RoadExposure;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

const MAX_SAFE_F64_INT: f64 = 9_007_199_254_740_992.0; // 2^53 exact integer range
const MAX_MONETARY_INR: f64 = 1e14; // ₹1 crore crore (100 lakh crore) hard domain cap
const MAX_SCHOOLS_OR_ENROLMENT: i64 = 500_000_000;
const MAX_EXAM_CANDIDATES: i64 = 100_000_000;
const MAX_EXAM_DELAY_DAYS: i64 = 1_500;
const MAX_OVERRUN_DAYS: i64 = 36_500;
const MAX_RELATED_TENDERS_PER_WINNER: usize = 25;
const PROTECTED_ANCHOR_KEYS: &[&str] = &[
    "source_url",
    "secondary_url",
    "portal_url",
    "source_sha256",
    "secondary_sha256",
    "archive_url",
    "record_url",
];

fn jstr(obj: &Value, key: &str) -> String {
    obj.get(key)
        .and_then(|v| match v {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
}

fn jopt_str(obj: &Value, key: &str) -> Option<String> {
    let s = jstr(obj, key);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn jopt_i64(obj: &Value, key: &str) -> Option<i64> {
    obj.get(key).and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| {
                v.as_f64()
                    .filter(|f| f.is_finite() && f.abs() <= MAX_SAFE_F64_INT)
                    .map(|f| f.round() as i64)
            })
    })
}

fn clamp_f64_nonneg(val: f64, max: f64) -> f64 {
    if val.is_finite() {
        val.clamp(0.0, max)
    } else {
        0.0
    }
}

fn jopt_f64(obj: &Value, key: &str) -> Option<f64> {
    obj.get(key)
        .and_then(|v| v.as_f64().or_else(|| v.as_i64().map(|n| n as f64)))
        .filter(|f| f.is_finite())
}

fn jbool(obj: &Value, key: &str) -> bool {
    obj.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn pct_of(done: i64, total: i64) -> f64 {
    if total <= 0 {
        0.0
    } else {
        round2(done as f64 * 100.0 / total as f64)
    }
}

fn extract_task_ctx<'a>(payload: &'a Value, ctx_key: &str) -> &'a Value {
    payload
        .get("context")
        .and_then(|c| c.get(ctx_key))
        .unwrap_or(&Value::Null)
}

struct TaskRecord {
    id: String,
    status: String,
    fiscal_year: String,
    payload: Value,
}

struct FindingRecord {
    id: String,
    task_id: String,
    created_at: String,
    entity_name: String,
    jurisdiction: String,
    title: String,
    summary: String,
    status: String,
    severity: String,
    fiscal_year: String,
    rule_triggered: String,
    source_url: String,
    exposure_inr: f64,
    metrics: Value,
}

struct LoadedVisualCorpus {
    tasks: Vec<TaskRecord>,
    task_by_id: HashMap<String, usize>,
    active_findings: Vec<FindingRecord>,
    cleared_findings: Vec<FindingRecord>,
    cleared_by_task_id: HashMap<String, usize>,
    verified: i64,
    peer_review: i64,
    cleared_tasks: i64,
    unevaluable_tasks: i64,
    by_signal: BTreeMap<String, i64>,
    generated_on: String,
    as_of_date: String,
    documents_url: String,
    coverage_url: String,
    coverage: Option<Value>,
}

fn is_excluded_finding_status(status: &str) -> bool {
    matches!(
        status,
        "quarantined"
            | "retracted"
            | "retracted_false_positive"
            | "disputed"
            | "under_review"
            | "under_editorial_review"
            | "editorial_review"
    )
}

fn is_cleared_finding_status(status: &str) -> bool {
    matches!(status, "cleared" | "resolved_explained")
}

fn is_verified_finding_status(status: &str) -> bool {
    matches!(
        status,
        "verified" | "rti_filed" | "corrected" | "official_response_logged"
    )
}

fn is_in_review_finding_status(status: &str) -> bool {
    matches!(status, "peer_review" | "raw_lead" | "needs_adjudication")
}

async fn load_project_coverage(projects_dir: &std::path::Path, canon_slug: &str) -> Option<Value> {
    let slug = canon_slug.trim();
    if slug.is_empty()
        || slug.contains('/')
        || slug.contains('\\')
        || slug.contains("..")
        || slug.contains('\0')
    {
        return None;
    }
    let canon_dir = tokio::fs::canonicalize(projects_dir).await.ok()?;
    let candidate = canon_dir.join(slug).join("coverage.json");
    let canon_path = tokio::fs::canonicalize(&candidate).await.ok()?;
    if !canon_path.starts_with(&canon_dir) {
        return None;
    }
    let raw = tokio::fs::read_to_string(canon_path).await.ok()?;
    serde_json::from_str(&raw).ok()
}

fn sanitize_visual_url(raw: Option<String>) -> Option<String> {
    let u = raw?;
    let trimmed = u.trim();
    if trimmed.is_empty() {
        return None;
    }
    aiwatchdogs_core::safety::validate_safe_http_url_opts(trimmed, false, false, 2048).ok()
}

fn is_trusted_anchor_case(t_spec: &Value, f: &FindingRecord, key: &str) -> bool {
    if jbool(t_spec, key) {
        return true;
    }
    // Never let an unverified peer_review/raw_lead submission self-promote into a curated anchor.
    is_verified_finding_status(&f.status) && jbool(&f.metrics, key)
}

fn task_for_finding<'a>(c: &'a LoadedVisualCorpus, f: &FindingRecord) -> Option<&'a TaskRecord> {
    c.task_by_id
        .get(&f.task_id)
        .and_then(|&idx| c.tasks.get(idx))
}

fn finding_source_urls(
    c: &LoadedVisualCorpus,
    f: &FindingRecord,
) -> (Option<String>, Option<String>) {
    let t_opt = task_for_finding(c, f);
    // Prefer trusted task-pinned official URLs over untrusted finding metrics, and validate all URLs.
    let primary = t_opt
        .and_then(|t| sanitize_visual_url(jopt_str(&t.payload, "retrieval_url")))
        .or_else(|| {
            sanitize_visual_url(
                (!f.source_url.trim().is_empty()).then(|| f.source_url.trim().to_string()),
            )
        })
        .or_else(|| sanitize_visual_url(jopt_str(&f.metrics, "source_url")));
    let secondary = t_opt
        .and_then(|t| sanitize_visual_url(jopt_str(&t.payload, "secondary_url")))
        .or_else(|| sanitize_visual_url(jopt_str(&f.metrics, "secondary_url")));
    (primary, secondary)
}

/// Merge finding-derived anchor updates into a task-derived anchor object without
/// overwriting official URLs (`source_url`, `secondary_url`, `portal_url`, `source_sha256`,
/// `record_url`) or losing higher-priority anchor data (`WV-11`, `VB-H13`).
fn merge_anchor_case(
    slot: &mut Option<Value>,
    task_opt: Option<&TaskRecord>,
    allow_replace_task: bool,
    updates: Value,
) {
    let upd_task_id = jstr(&updates, "task_id");
    let mut replace_different_task = false;
    if let Some(existing) = slot.as_ref() {
        let ex_task_id = jstr(existing, "task_id");
        let ex_has_finding = jopt_str(existing, "finding_id").is_some();
        let is_different_task = !ex_task_id.is_empty() && ex_task_id != upd_task_id;
        if is_different_task {
            if ex_has_finding || !allow_replace_task {
                return;
            }
            replace_different_task = true;
        }
    }
    let mut base = if replace_different_task {
        let _ = slot.take();
        serde_json::Map::new()
    } else {
        match slot.take() {
            Some(Value::Object(map)) => map,
            _ => serde_json::Map::new(),
        }
    };
    if let Some(t) = task_opt {
        for (dst, src, is_url) in [
            ("source_url", "retrieval_url", true),
            ("secondary_url", "secondary_url", true),
            ("portal_url", "source_landing_page", true),
            ("source_sha256", "expected_sha256", false),
        ] {
            let missing = base
                .get(dst)
                .map(|v| v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty()))
                .unwrap_or(true);
            if missing {
                let raw = jopt_str(&t.payload, src);
                let val = if is_url {
                    sanitize_visual_url(raw)
                } else {
                    raw
                };
                if let Some(val) = val {
                    base.insert(dst.to_string(), Value::String(val));
                }
            }
        }
    }
    if let Value::Object(upd_map) = updates {
        for (k, v) in upd_map {
            let is_empty_update = v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty());
            let has_existing = base.get(&k).is_some_and(|ev| {
                !ev.is_null() && !ev.as_str().is_some_and(|s| s.trim().is_empty())
            });
            if is_empty_update && has_existing {
                continue;
            }
            // VB-H13: Never allow finding updates to overwrite an existing curated official URL or SHA-256.
            if PROTECTED_ANCHOR_KEYS.contains(&k.as_str()) {
                if has_existing {
                    continue;
                }
                if k.ends_with("_url") {
                    if let Some(s) = v.as_str() {
                        if let Some(clean) = sanitize_visual_url(Some(s.to_string())) {
                            base.insert(k, Value::String(clean));
                        }
                    }
                    continue;
                }
            }
            base.insert(k, v);
        }
    }
    *slot = Some(Value::Object(base));
}

fn normalize_p7_year_key(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("FY")
        .or_else(|| trimmed.strip_prefix("fy"))
        .or_else(|| trimmed.strip_prefix("Fy"))
        .or_else(|| trimmed.strip_prefix("fY"))
        .unwrap_or(trimmed)
        .trim_start_matches(|c: char| !c.is_ascii_digit());
    let digits: String = stripped
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.len() >= 4 {
        digits[..4].to_string()
    } else {
        trimmed.chars().take(4).collect()
    }
}

fn canonicalize_p9_authority_key(raw_key: &str, authority: &str) -> String {
    let lo = raw_key.trim().to_ascii_lowercase();
    let mapped = match lo.as_str() {
        "cbse-india" | "central-board-of-secondary-education-cbse" => {
            "central-board-of-secondary-education"
        }
        "institute-of-banking-personnel-selection-ibps" | "ibps-india" => {
            "institute-of-banking-personnel-selection"
        }
        "nta-india" | "national-testing-agency-nta" => "national-testing-agency",
        "staff-selection-commission-ssc" | "ssc-india" => "staff-selection-commission",
        "upsc-india" | "union-public-service-commission-upsc" => "union-public-service-commission",
        "" => "",
        other => other,
    };
    if !mapped.is_empty() {
        mapped.to_string()
    } else {
        authority
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string()
    }
}

fn format_month_year(date_iso: &str) -> Option<String> {
    let mut parts = date_iso.trim().split('-');
    let year = parts.next()?.parse::<i32>().ok()?;
    let month = parts.next()?.parse::<u32>().ok()?;
    let mon = match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        12 => "Dec",
        _ => return None,
    };
    Some(format!("{mon} {year}"))
}

fn format_p9_audit_window_label(
    min_date: Option<&str>,
    max_date: Option<&str>,
    years: &[i64],
) -> String {
    if let (Some(a), Some(b)) = (
        min_date.and_then(format_month_year),
        max_date.and_then(format_month_year),
    ) {
        if a == b {
            return a;
        }
        return format!("{a} – {b}");
    }
    match (years.first(), years.last()) {
        (Some(a), Some(b)) if a != b => format!("{a}–{b}"),
        (Some(a), _) => a.to_string(),
        _ => "Exam Audit Window".to_string(),
    }
}

fn canonical_p9_disruption_type(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cancelled_after_conduct" => Some("cancelled_after_conduct"),
        "cancelled_before_conduct" => Some("cancelled_before_conduct"),
        "postponed" => Some("postponed"),
        "rescheduled" => Some("rescheduled"),
        "delayed" => Some("delayed"),
        "partial_reexam_or_glitch" => Some("partial_reexam_or_glitch"),
        "flawless_conduct" => Some("flawless_conduct"),
        _ => None,
    }
}

fn canonical_p9_reason_category(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "paper_integrity_compromise" => Some("paper_integrity_compromise"),
        "technical_or_cbt_glitch" => Some("technical_or_cbt_glitch"),
        "administrative_or_logistical" => Some("administrative_or_logistical"),
        "election_or_calendar_clash" => Some("election_or_calendar_clash"),
        "judicial_or_policy_review" => Some("judicial_or_policy_review"),
        "weather_or_disaster" => Some("weather_or_disaster"),
        "none_flawless" => Some("none_flawless"),
        _ => None,
    }
}

fn p9_disruption_severity_rank(dtype: &str) -> u8 {
    match dtype {
        "cancelled_after_conduct" => 7,
        "cancelled_before_conduct" => 6,
        "postponed" => 5,
        "rescheduled" => 4,
        "delayed" => 3,
        "partial_reexam_or_glitch" => 2,
        "flawless_conduct" => 0,
        _ => 1,
    }
}

fn canonical_p10_chain_status(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "full_4_stage_chain" => Some("full_4_stage_chain"),
        "partial_3_stage" => Some("partial_3_stage"),
        "institutional_record" => Some("institutional_record"),
        "compliant_control" => Some("compliant_control"),
        _ => None,
    }
}

fn derive_p10_chain_status(mech: &str, s1: bool, s2: bool, s3: bool, s4: bool) -> &'static str {
    if mech == "timely_release_or_compliant" {
        "compliant_control"
    } else {
        let stages = usize::from(s1) + usize::from(s2) + usize::from(s3) + usize::from(s4);
        if stages == 4 {
            "full_4_stage_chain"
        } else if stages == 3 {
            "partial_3_stage"
        } else {
            "institutional_record"
        }
    }
}

/// W3-AWD-H21: Strip leading single-state/UT prefix (e.g. `"Andhra Pradesh — "` or `"Rajasthan "`)
/// from a P8 scheme name when aggregating a multi-state scheme cohort.
fn strip_p8_state_prefix(name: &str, state_or_ut: Option<&str>, jurisdiction: &str) -> String {
    let trimmed = name.trim();
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(st) = state_or_ut.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(st);
    }
    if let Some(rest) = jurisdiction
        .trim()
        .strip_prefix("State:")
        .or_else(|| jurisdiction.trim().strip_prefix("UT:"))
    {
        let clean = rest.trim();
        if !clean.is_empty() && !candidates.iter().any(|c| c.eq_ignore_ascii_case(clean)) {
            candidates.push(clean);
        }
    }
    for prefix in candidates {
        if trimmed.len() > prefix.len()
            && trimmed
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        {
            let rest = &trimmed[prefix.len()..];
            let sep_stripped = rest
                .trim_start()
                .strip_prefix('—')
                .or_else(|| rest.trim_start().strip_prefix('–'))
                .or_else(|| rest.trim_start().strip_prefix('-'))
                .or_else(|| rest.trim_start().strip_prefix(':'))
                .map(str::trim_start);
            if let Some(after) = sep_stripped {
                if !after.is_empty() {
                    return after.to_string();
                }
            } else if rest.starts_with(char::is_whitespace) {
                let after = rest.trim_start();
                if !after.is_empty() {
                    return after.to_string();
                }
            }
        }
    }
    trimmed.to_string()
}

/// W3-AWD-H21: Compute a clean scheme cohort title across multi-state variants (stripping
/// per-state trailing parenthetical percentages like `(97.3%)` when variants share a common stem).
fn canonicalize_p8_multistate_scheme_name(stripped_counts: &BTreeMap<String, i64>) -> String {
    if stripped_counts.is_empty() {
        return "Scheme".to_string();
    }
    if stripped_counts.len() == 1 {
        return stripped_counts
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| "Scheme".to_string());
    }
    let names: Vec<&str> = stripped_counts.keys().map(String::as_str).collect();
    let first_chars: Vec<char> = names[0].chars().collect();
    let mut lcp_len = first_chars.len();
    for other in &names[1..] {
        let mut matched = 0usize;
        for (a, b) in first_chars.iter().take(lcp_len).zip(other.chars()) {
            if *a == b {
                matched += 1;
            } else {
                break;
            }
        }
        lcp_len = matched;
    }
    if lcp_len >= 12 {
        let raw_stem: String = first_chars[..lcp_len].iter().collect();
        let next_char = first_chars.get(lcp_len).copied();
        let clean_stem = raw_stem
            .trim_end_matches(|c: char| {
                c.is_whitespace() || matches!(c, '(' | '-' | '—' | '–' | ':' | ',')
            })
            .trim();
        let ends_cleanly = raw_stem.ends_with('(')
            || raw_stem.ends_with(char::is_whitespace)
            || next_char.is_none_or(|c| c == '(' || c.is_whitespace());
        if ends_cleanly && clean_stem.chars().count() >= 12 {
            return clean_stem.to_string();
        }
    }
    stripped_counts
        .iter()
        .max_by(|a, b| {
            a.1.cmp(b.1)
                .then_with(|| b.0.len().cmp(&a.0.len()))
                .then_with(|| b.0.cmp(a.0))
        })
        .map(|(k, _)| k.clone())
        .unwrap_or_else(|| "Scheme".to_string())
}

fn is_central_p9_authority_type(atype: &str) -> bool {
    matches!(
        atype.trim().to_ascii_lowercase().as_str(),
        "central_testing_agency"
            | "union_psc_or_recruitment"
            | "railway_banking_psu"
            | "defence_medical_technical"
    )
}

fn p9_tier_priority(jlevel: &str) -> u8 {
    match jlevel.trim().to_ascii_lowercase().as_str() {
        "union" => 3,
        "ut" => 2,
        "state" => 1,
        _ => 0,
    }
}

struct P9AnchorCandidate {
    severity_rank: u8,
    candidates: i64,
    tier_rank: u8,
    jlevel: String,
    state_or_ut: Option<String>,
    task_id: String,
    card: Value,
}

/// W3-AWD-H22: Deterministically rank and select up to `cap` P9 flagship anchor cases
/// prioritizing highest disruption severity, affected candidate count, and Union/State/UT
/// diversity (capping any single State/UT to 2 cards so one state's notices cannot crowd out
/// national anchors like UGC-NET June 2024).
fn select_p9_anchor_cases(mut candidates: Vec<P9AnchorCandidate>, cap: usize) -> Vec<Value> {
    if candidates.is_empty() || cap == 0 {
        return Vec::new();
    }
    candidates.sort_by(|a, b| {
        b.severity_rank
            .cmp(&a.severity_rank)
            .then_with(|| b.candidates.cmp(&a.candidates))
            .then_with(|| b.tier_rank.cmp(&a.tier_rank))
            .then_with(|| a.task_id.cmp(&b.task_id))
    });
    if candidates.len() <= cap {
        return candidates.into_iter().map(|c| c.card).collect();
    }

    let mut picked = vec![false; candidates.len()];
    let mut selected_idx: Vec<usize> = Vec::with_capacity(cap);
    let mut state_counts: HashMap<String, usize> = HashMap::new();

    // Pass 1: Guarantee top-ranked Union, State, and UT anchors when present.
    for target_tier in ["union", "state", "ut"] {
        if selected_idx.len() >= cap {
            break;
        }
        if let Some(idx) = candidates
            .iter()
            .enumerate()
            .position(|(i, c)| !picked[i] && c.jlevel.eq_ignore_ascii_case(target_tier))
        {
            picked[idx] = true;
            selected_idx.push(idx);
            if !candidates[idx].jlevel.eq_ignore_ascii_case("union") {
                if let Some(st) = candidates[idx]
                    .state_or_ut
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                {
                    *state_counts.entry(st).or_insert(0) += 1;
                }
            }
        }
    }

    // Pass 2: Fill remaining slots in severity/candidate rank order with max 2 per State/UT.
    for (i, c) in candidates.iter().enumerate() {
        if selected_idx.len() >= cap {
            break;
        }
        if picked[i] {
            continue;
        }
        if !c.jlevel.eq_ignore_ascii_case("union") {
            if let Some(st) = c
                .state_or_ut
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
            {
                if state_counts.get(&st).copied().unwrap_or(0) >= 2 {
                    continue;
                }
                *state_counts.entry(st).or_insert(0) += 1;
            }
        }
        picked[i] = true;
        selected_idx.push(i);
    }

    // Pass 3: Backfill if per-state cap left open slots.
    for (i, _) in candidates.iter().enumerate() {
        if selected_idx.len() >= cap {
            break;
        }
        if !picked[i] {
            picked[i] = true;
            selected_idx.push(i);
        }
    }

    // Preserve canonical rank order across the selected flagship strip.
    selected_idx.sort_unstable();
    selected_idx
        .into_iter()
        .map(|i| candidates[i].card.clone())
        .collect()
}

fn p10_prison_ocr_clause_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\s+(?:advocate\s+fo\w*|counsel\s+for\b.*|and\s+another\b.*|and\s+anr\b.*|opposite\s+party\b.*|respondent\b.*|on\s+dated\b.*|on\s+the\s+grounds\b.*|for\s+(?:a\s+period|six\s+months|three\s+mont|an\s+initial|information)\b.*|and\s+(?:quash|set\s+aside|also\s+to\s+the\s+jail|to\s+the\s+jail|it\s+is\s+likely|has\s+remained|then\s+transferred|others|tehsildar)\b.*|so\s+as\s+to\b.*|by\s+allegedly\b.*|to\s+(?:be\s+detained|release|any\s+jail)\b.*|that\s+no\s+family\b.*|has\s+been\s+filed\b.*|with\s+a\s+direction\b.*|which\s+(?:has\s+been|is\s+against)\b.*|submits\s+that\b.*|where\s+properly\b.*|declaring\s+him\b.*|in\s+the\s+night\s+of\b.*|serving\s+sentence\b.*|under\s+psa\b.*|since\b.*|and$|at$|on$|supdt$)).*$",
        )
        .expect("p10 prison ocr clause regex")
    })
}

fn p10_prison_generic_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:prison\s*/\s*correctional\s+authority|correctional\s+institutions?.*|state\s+prison(?:s)?\s*/\s*jail.*|all[\s-]india\s+prison.*|unspecified.*|not\s+specified.*|jail\s+authorities.*|prison\s+authorities.*|concerned\s+(?:jail|prison).*|state\s+prisons\s+and\s+correctional.*|union\s*/\s*state\s+prison.*|indian\s+prison.*|police\s*/\s*custody.*|custody\s*/\s*prison.*)$",
        )
        .expect("p10 prison generic regex")
    })
}

fn p10_prison_bare_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:the\s+)?(?:central|district|sub[\s-]?district|sub|circle|special|open|model|women(?:'s)?|modern)\s+(?:jail|prison|correctional\s+home)s?(?:\s+for\s+women|\s+and\s+correctional\s+home)?$",
        )
        .expect("p10 prison bare regex")
    })
}

fn p10_prison_trailing_single_cap_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+[A-Z]$").expect("p10 trailing single cap regex"))
}

/// W3-AWD-M13: Clean OCR-bleed legal clauses from P10 `prison_name` values and exclude
/// generic/un-located placeholders (matching `_is_named_prison` in the P10 corpus builder)
/// so `prisons_named` and `top_prisons` never emit corrupted court-header fragments.
fn clean_p10_prison_name(raw: &str) -> Option<String> {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let mut s = collapsed
        .replace("Am- bikapur", "Ambikapur")
        .replace("Rajamahendra- varam", "Rajamahendravaram")
        .replace("Kot- Bhalwal", "Kot Bhalwal")
        .replace("NAGALAN ", "NAGALAND ")
        .replace("AGRAHAR ", "AGRAHARA ");
    if s.ends_with("NAGALAN") {
        s.push('D');
    }
    // Strip doubled leading prefix like "Central Jail, Central Jail" or "Central Prison Central Prison ..."
    for prefix in ["Central Jail", "Central Prison"] {
        let low = s.to_ascii_lowercase();
        let p_low = prefix.to_ascii_lowercase();
        if let Some(rest_low) = low.strip_prefix(&p_low) {
            let trimmed_rest = rest_low.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
            if trimmed_rest.starts_with(&p_low) {
                let offset = s.len() - trimmed_rest.len();
                if let Some(tail) = s.get(offset..) {
                    s = tail.to_string();
                }
            }
        }
    }
    s = p10_prison_ocr_clause_re().replace(&s, "").into_owned();
    s = p10_prison_trailing_single_cap_re()
        .replace(&s, "")
        .into_owned();
    // Collapse immediate consecutive duplicate tokens (e.g. "DIMAPUR DIMAPUR", "Coimbatore Coimbatore")
    let mut dedup_words: Vec<&str> = Vec::new();
    for w in s.split_whitespace() {
        if let Some(&prev) = dedup_words.last() {
            let prev_clean = prev.trim_matches(',');
            let cur_clean = w.trim_matches(',');
            if !cur_clean.is_empty() && prev_clean.eq_ignore_ascii_case(cur_clean) {
                continue;
            }
        }
        dedup_words.push(w);
    }
    let clean = dedup_words
        .join(" ")
        .trim_matches(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':' | '-'))
        .to_string();
    if clean.len() < 5 {
        return None;
    }
    if p10_prison_generic_re().is_match(&clean) {
        return None;
    }
    let low = clean.to_ascii_lowercase();
    const GENERIC_PHRASES: &[&str] = &[
        "prison administration",
        "prison / correctional",
        "prison / custody",
        "custody facility",
        "correctional authority",
        "state prisons",
        "indian prisons",
        "all-india",
        "union / state",
        "undertrial prisoners",
        "custodial institutions",
        "jails department",
        "jail administration",
        "jail authorities",
        "prison authorities",
        "prisons across",
        "concerned jail",
        "concerned prison",
        "concerned superintendent",
        "not specified",
        "unspecified",
        "police custody",
        "judicial custody",
    ];
    if GENERIC_PHRASES.iter().any(|p| low.contains(p)) {
        return None;
    }
    if p10_prison_bare_re().is_match(&low) {
        return None;
    }
    const NAMED_KEYWORDS: &[&str] = &[
        "jail",
        "prison",
        "correctional home",
        "tihar",
        "mandoli",
        "rohini",
        "yerwada",
        "yerawada",
        "arthur road",
        "sabarmati",
        "puzhal",
        "kot bhalwal",
        "amphalla",
        "beur",
        "dasna",
        "naini",
        "burail",
        "parappana",
    ];
    if !NAMED_KEYWORDS.iter().any(|kw| low.contains(kw)) {
        return None;
    }
    Some(clean)
}

fn reporting_date(value: &Value) -> Option<chrono::NaiveDate> {
    aiwatchdogs_core::reporting::parse_reporting_date(value.as_str()?)
}

/// A single project cutoff is meaningful only when it agrees with the
/// dates used by the workers. A coverage file can supply a project-wide
/// cutoff for tasks without an explicit date.
fn common_reporting_date(
    tasks: &[TaskRecord],
    coverage: Option<&Value>,
) -> Option<chrono::NaiveDate> {
    let index_date = coverage
        .and_then(|cov| cov.get("as_of_date"))
        .and_then(reporting_date);
    let mut cutoff = index_date;
    for task in tasks {
        let mut dates =
            aiwatchdogs_core::reporting::task_reporting_dates(task.payload.as_object()?);
        let Some(first) = dates.next() else {
            index_date?;
            continue;
        };
        let date = reporting_date(first).or_else(|| dates.find_map(reporting_date))?;
        if cutoff.is_some_and(|prev| prev != date) {
            return None;
        }
        cutoff = Some(date);
    }
    cutoff
}

async fn load_visual_corpus(
    read: &crate::db::DbRead<'_>,
    method: &str,
    mid: &str,
    canon_slug: &str,
    mission: &Value,
    projects_dir: &std::path::Path,
) -> Result<LoadedVisualCorpus, DbError> {
    let t_rows = read
        .query_all(
            &format!(
                "SELECT t.id, t.status, t.payload_json FROM tasks t \
                 WHERE t.mission_id = ? AND t.task_type != 'peer_verify' AND t.status != 'retired' \
                 AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                 ORDER BY t.created_at ASC, t.id ASC"
            ),
            &[DbValue::from(mid)],
        )
        .await?;
    let mut task_by_id = HashMap::with_capacity(t_rows.len());
    let mut unevaluable_from_tasks = 0i64;
    let tasks: Vec<TaskRecord> = t_rows
        .into_iter()
        .enumerate()
        .map(|(idx, r)| {
            let payload = loads_json(r.get_opt_str("payload_json").as_deref(), json!({}));
            let fiscal_year = jstr(&payload, "fiscal_year");
            let id = r.get_str("id");
            let status = r.get_str("status");
            if status == "unevaluable" {
                unevaluable_from_tasks += 1;
            }
            task_by_id.insert(id.clone(), idx);
            TaskRecord {
                id,
                status,
                fiscal_year,
                payload,
            }
        })
        .collect();

    // VB2-AWD-C02: Exclude findings belonging to retired manifest tasks so removed tasks never
    // leak into published_leads/verified/visual metrics even if legacy finding rows remain.
    let f_rows = read
        .query_all(
            &format!("SELECT f.id, f.task_id, f.created_at, f.entity_name, f.jurisdiction, f.title, f.summary, f.status, \
             f.severity, f.fiscal_year, f.rule_triggered, f.source_url, f.monetary_exposure_inr, \
             f.anomaly_metrics_json \
             FROM findings f \
             WHERE f.mission_id = ? AND {} \
             ORDER BY COALESCE(f.monetary_exposure_inr, 0) DESC, f.created_at ASC, f.id ASC", super::reads::PROJECT_RESULT_SQL),
            &[DbValue::from(mid)],
        )
        .await?;

    let mut active_findings = Vec::new();
    let mut cleared_findings = Vec::new();
    let mut cleared_by_task_id = HashMap::new();
    let mut verified = 0i64;
    let mut peer_review = 0i64;
    let mut unlinked_clearances = 0i64;
    let mut by_signal = BTreeMap::new();

    for r in f_rows {
        let status = r.get_str("status");
        if is_excluded_finding_status(&status) {
            continue;
        }
        let metrics = loads_json(r.get_opt_str("anomaly_metrics_json").as_deref(), json!({}));
        let tid = r.get_str("task_id");
        let rec = FindingRecord {
            id: r.get_str("id"),
            task_id: tid.clone(),
            created_at: r.get_str("created_at"),
            entity_name: r.get_str("entity_name"),
            jurisdiction: r.get_str("jurisdiction"),
            title: r.get_str("title"),
            summary: r.get_str("summary"),
            status: status.clone(),
            severity: r.get_str("severity"),
            fiscal_year: r.get_str("fiscal_year"),
            rule_triggered: r.get_str("rule_triggered"),
            source_url: r.get_str("source_url"),
            exposure_inr: public_exposure_inr(method, r.get_f64("monetary_exposure_inr"), &metrics),
            metrics,
        };
        if is_cleared_finding_status(&status) {
            let idx = cleared_findings.len();
            if !tid.is_empty() {
                cleared_by_task_id.entry(tid).or_insert(idx);
            } else {
                unlinked_clearances += 1;
            }
            cleared_findings.push(rec);
            continue;
        }
        if is_verified_finding_status(&status) {
            verified += 1;
        } else if is_in_review_finding_status(&status) {
            peer_review += 1;
        }
        let sig = jstr(&rec.metrics, "signal_category");
        if !sig.is_empty() {
            *by_signal.entry(sig).or_insert(0) += 1;
        }
        active_findings.push(rec);
    }
    // Ranking uses the same exposure that is shown in the response.
    if matches!(method, "P8" | "OR1") {
        active_findings.sort_by(|a, b| {
            b.exposure_inr
                .total_cmp(&a.exposure_inr)
                .then_with(|| a.created_at.cmp(&b.created_at))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    let cleared_tasks = cleared_by_task_id.len() as i64 + unlinked_clearances;
    let mission_unevaluable = mission
        .get("unevaluable_count")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    let unevaluable_tasks = mission_unevaluable.max(unevaluable_from_tasks);
    let coverage = load_project_coverage(projects_dir, canon_slug).await;

    let generated_on = coverage
        .as_ref()
        .and_then(|cov| cov.get("generated_on"))
        .and_then(reporting_date)
        .map(|date| date.to_string())
        .unwrap_or_default();
    let as_of_date = common_reporting_date(&tasks, coverage.as_ref())
        .map(|date| date.to_string())
        .unwrap_or_default();

    Ok(LoadedVisualCorpus {
        as_of_date,
        tasks,
        task_by_id,
        active_findings,
        cleared_findings,
        cleared_by_task_id,
        verified,
        peer_review,
        cleared_tasks,
        unevaluable_tasks,
        by_signal,
        generated_on,
        documents_url: format!("/api/missions/{canon_slug}/documents.csv"),
        coverage_url: format!("/api/missions/{canon_slug}/coverage.json"),
        coverage,
    })
}

pub(super) async fn build_extended_visual_summary(
    read: &crate::db::DbRead<'_>,
    method: &str,
    mid: &str,
    canon_slug: &str,
    mission: &Value,
    projects_dir: &std::path::Path,
) -> Result<Option<(&'static str, Value)>, DbError> {
    let key = match method {
        "OR1" => "one_road_two_bills",
        "P5" => "one_teacher_five_grades",
        "P6" => "parliaments_to_do_list",
        "P7" => "only_one_bid",
        "P8" => "sovereign_lies",
        "P9" => "auditing_government_exams",
        "P10" => "innocent_but_locked_up",
        _ => return Ok(None),
    };
    let corpus = load_visual_corpus(read, method, mid, canon_slug, mission, projects_dir).await?;
    let val = match method {
        "OR1" => build_or1_visual(&corpus),
        "P5" => build_p5_visual(&corpus),
        "P6" => build_p6_visual(&corpus),
        "P7" => build_p7_visual(&corpus),
        "P8" => build_p8_visual(&corpus),
        "P9" => build_p9_visual(&corpus),
        "P10" => build_p10_visual(&corpus),
        _ => unreachable!(),
    };
    Ok(Some((key, val)))
}

fn build_or1_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct YearAgg {
        reports: HashSet<String>,
        pages: HashSet<String>,
        blocks: i64,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        exposure: RoadExposure,
    }

    let mut report_ids = HashSet::new();
    let mut all_pages = HashSet::new();
    let mut total_blocks = 0i64;
    let mut by_year: BTreeMap<String, YearAgg> = BTreeMap::new();

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "one_road_two_bills");
        let rep = spec.get("report").unwrap_or(&Value::Null);
        let cag_id = jopt_str(rep, "cag_id").unwrap_or_else(|| jstr(rep, "report_no"));
        let yr = jopt_str(rep, "year")
            .or_else(|| jopt_str(rep, "report_year"))
            .unwrap_or_else(|| t.fiscal_year.trim_start_matches("FY").to_string());
        let y_key = if yr.is_empty() {
            "unknown".to_string()
        } else {
            yr
        };
        let y = by_year.entry(y_key.clone()).or_default();
        y.tasks += 1;
        match t.status.as_str() {
            "completed" => y.done += 1,
            "claimed" => y.claimed += 1,
            _ => y.open += 1,
        }
        if !cag_id.is_empty() {
            report_ids.insert(cag_id.clone());
            y.reports.insert(cag_id.clone());
        }
        if let Some(wins) = spec.get("windows").and_then(Value::as_array) {
            let n = wins.len() as i64;
            total_blocks += n;
            y.blocks += n;
            for w in wins {
                if let Some(p) = jopt_i64(w, "page") {
                    let pk = format!("{cag_id}:{p}");
                    all_pages.insert(pk.clone());
                    y.pages.insert(pk);
                }
            }
        }
    }

    let mut exposure = RoadExposure::default();
    let mut seen_details: HashSet<(String, i128)> = HashSet::new();
    let mut top_leads = Vec::new();
    for f in &c.active_findings {
        let include_in_exposure = if is_verified_finding_status(&f.status) {
            let detail_key = f
                .metrics
                .get("exposure_reference_kind")
                .and_then(Value::as_str)
                .filter(|&k| k == "detail")
                .and_then(|_| {
                    f.metrics
                        .get("exposure_reference_key")
                        .and_then(Value::as_str)
                })
                .filter(|key| {
                    key.len() == 64
                        && key
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                .and_then(|key| {
                    aiwatchdogs_core::road_exposure::amount_to_paise(f.exposure_inr)
                        .map(|paise| (key.to_owned(), paise))
                });
            match detail_key {
                Some(dk) => seen_details.insert(dk),
                None => true,
            }
        } else {
            false
        };
        if include_in_exposure {
            exposure.record(f.exposure_inr, f.metrics.as_object());
        }
        let t_spec = task_for_finding(c, f)
            .map(|t| extract_task_ctx(&t.payload, "one_road_two_bills"))
            .unwrap_or(&Value::Null);
        let t_rep = t_spec.get("report").unwrap_or(&Value::Null);
        let yr_raw = jopt_str(t_rep, "year")
            .or_else(|| jopt_str(t_rep, "report_year"))
            .or_else(|| jopt_str(&f.metrics, "report_year"))
            .unwrap_or_else(|| f.fiscal_year.trim_start_matches("FY").to_string());
        if !yr_raw.is_empty() {
            let y = by_year.entry(yr_raw.clone()).or_default();
            y.leads += 1;
            if include_in_exposure {
                y.exposure.record(f.exposure_inr, f.metrics.as_object());
            }
        }
        if top_leads.len() < 25 {
            top_leads.push(json!({
                "finding_id": f.id,
                "title": f.title,
                "entity_name": f.entity_name,
                "fiscal_year": if yr_raw.is_empty() { f.fiscal_year.clone() } else { yr_raw },
                "status": f.status,
                "report_no": jopt_str(&f.metrics, "report_no").unwrap_or_else(|| jstr(t_rep, "report_no")),
                "page": f.metrics.get("page").cloned().unwrap_or(Value::Null),
                "para_number": jstr(&f.metrics, "para_number"),
                "signal_category": jstr(&f.metrics, "signal_category"),
                "flagged_inr": round2(f.exposure_inr),
                "flagged_inr_cr": round2(f.exposure_inr / 1e7),
            }));
        }
    }

    let report_years: Vec<String> = by_year
        .keys()
        .filter(|k| k.as_str() != "unknown")
        .cloned()
        .collect();
    let years: Vec<Value> = by_year
        .into_iter()
        .filter(|(k, _)| k != "unknown")
        .map(|(year, y)| {
            json!({
                "year": year,
                "reports": y.reports.len(),
                "pages": y.pages.len(),
                "blocks": y.blocks,
                "tasks": y.tasks,
                "done": y.done,
                "claimed": y.claimed,
                "open": y.open,
                "pct": pct_of(y.done, y.tasks),
                "leads": y.leads,
                "flagged_inr": round2(y.exposure.total_inr()),
                "flagged_inr_cr": round2(y.exposure.total_inr() / 1e7),
            })
        })
        .collect();

    json!({
        "total_tasks": c.tasks.len(),
        "reports": report_ids.len(),
        "pages": all_pages.len(),
        "blocks": total_blocks,
        "report_years": report_years,
        "generated_on": c.generated_on,
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "flagged_inr": round2(exposure.total_inr()),
        "flagged_inr_cr": round2(exposure.total_inr() / 1e7),
        "by_signal": c.by_signal,
        "years": years,
        "top_leads": top_leads,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}

fn school_count(row: &Value, key: &str) -> Option<i64> {
    aiwatchdogs_core::numbers::to_int_opt(row.get(key))
        .filter(|v| (0..=MAX_SCHOOLS_OR_ENROLMENT).contains(v))
}

fn single_teacher_counts(row: &Value) -> Option<(i64, i64)> {
    let schools = school_count(row, "single_teacher_schools")?;
    let pupils = school_count(row, "single_teacher_enrolments")?;
    if (schools == 0 && pupils > 0)
        || (row.get("total_schools").is_some() && schools > school_count(row, "total_schools")?)
        || (row.get("total_enrolments").is_some()
            && pupils > school_count(row, "total_enrolments")?)
    {
        return None;
    }
    Some((schools, pupils))
}

fn school_ratio(count: i64, schools: i64) -> Option<f64> {
    (schools > 0).then(|| round2(count as f64 / schools as f64))
}

#[derive(Clone, Copy, PartialEq)]
struct SchoolCounts {
    total: i64,
    single: i64,
    pupils: i64,
    gov_primary: Option<(i64, i64)>,
}

impl SchoolCounts {
    fn reviewed(metrics: &Value, year: &str, state: &str) -> Option<Self> {
        use aiwatchdogs_projects::udise::canonical_state_key;
        if jopt_str(metrics, "academic_year").is_some_and(|v| v != year)
            || ["state_key", "state_name"]
                .iter()
                .filter_map(|k| jopt_str(metrics, k))
                .any(|v| canonical_state_key(&v) != state)
        {
            return None;
        }
        let (single, pupils) = single_teacher_counts(metrics)?;
        let total = school_count(metrics, "total_schools").filter(|&n| n > 0)?;
        let has_gp_schools = metrics
            .get("gov_primary_1_5_schools")
            .is_some_and(|v| !v.is_null());
        let has_gp_teachers = metrics
            .get("gov_primary_1_5_teachers")
            .is_some_and(|v| !v.is_null());
        let gov_primary = if !has_gp_schools && !has_gp_teachers {
            None
        } else {
            let s = school_count(metrics, "gov_primary_1_5_schools")?;
            let t = school_count(metrics, "gov_primary_1_5_teachers")?;
            if s > total || (s == 0 && t > 0) {
                return None;
            }
            Some((s, t))
        };
        Some(Self {
            total,
            single,
            pupils,
            gov_primary,
        })
    }
}

fn school_baseline<'a>(coverage: Option<&'a Value>, year: &str) -> Option<(&'a Value, i64, i64)> {
    let coverage = coverage?;
    let row = coverage
        .get("by_year")
        .and_then(|v| v.get(year))
        .and_then(|v| v.get("all_india"))
        .or_else(|| {
            (year == "2025-26")
                .then(|| coverage.get("national_baseline_2025_26"))
                .flatten()
        })?;
    let (schools, pupils) = single_teacher_counts(row)?;
    Some((row, schools, pupils))
}

fn build_p5_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct YearAgg {
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        reviewed: i64,
        incomplete_primary: bool,
        single_schools: i64,
        single_enrolments: i64,
        total_schools: i64,
        gov_primary_schools: i64,
        gov_primary_teachers: i64,
    }

    let mut states_set = HashSet::new();
    let mut by_year: BTreeMap<String, YearAgg> = BTreeMap::new();

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "one_teacher_five_grades");
        let yr = jopt_str(spec, "academic_year").unwrap_or_else(|| t.fiscal_year.clone());
        let sk = jopt_str(spec, "state_key").unwrap_or_else(|| jstr(spec, "state_name"));
        if !sk.is_empty() {
            states_set.insert(aiwatchdogs_projects::udise::canonical_state_key(&sk));
        }
        let y = by_year.entry(yr).or_default();
        y.tasks += 1;
        match t.status.as_str() {
            "completed" => y.done += 1,
            "claimed" => y.claimed += 1,
            _ => y.open += 1,
        }
    }

    let mut flagged_students_total = 0i64;
    let mut top_states: Vec<(f64, i64, i64, Value)> = Vec::new();
    // Report counts include pending reviews. Ranks and pupil totals use at
    // most one comparable, reviewed observation for each state and year.
    let mut observations = BTreeMap::new();
    for f in &c.active_findings {
        let Some(task) = task_for_finding(c, f) else {
            continue;
        };
        let spec = extract_task_ctx(&task.payload, "one_teacher_five_grades");
        let yr = jopt_str(spec, "academic_year").unwrap_or_else(|| task.fiscal_year.clone());
        let Some(y) = by_year.get_mut(&yr) else {
            continue;
        };
        y.leads += 1;
        if yr.is_empty() || !is_verified_finding_status(&f.status) {
            continue;
        }
        let Some(state) = jopt_str(spec, "state_key").or_else(|| jopt_str(spec, "state_name"))
        else {
            continue;
        };
        let key = aiwatchdogs_projects::udise::canonical_state_key(&state);
        let counts = SchoolCounts::reviewed(&f.metrics, &yr, &key);
        let (prior, selected) = observations.entry((yr, key)).or_insert((f, counts));
        if prior.status == "corrected" && f.status != "corrected" {
            continue;
        }
        if prior.status != "corrected" && f.status == "corrected" {
            *prior = f;
            *selected = counts;
        } else if *selected != counts {
            // Withhold conflicting readings until they are reconciled.
            *selected = None;
        } else if f.id < prior.id {
            *prior = f;
        }
    }
    for ((yr, _), (f, counts)) in observations {
        let Some(counts) = counts else { continue };
        let Some(task) = task_for_finding(c, f) else {
            continue;
        };
        let spec = extract_task_ctx(&task.payload, "one_teacher_five_grades");
        let name = jopt_str(spec, "state_name").unwrap_or_else(|| jstr(spec, "state_key"));
        let share = pct_of(counts.single, counts.total);
        flagged_students_total = flagged_students_total.saturating_add(counts.pupils);
        let y = by_year.entry(yr.clone()).or_default();
        y.reviewed = y.reviewed.saturating_add(1);
        y.single_schools = y.single_schools.saturating_add(counts.single);
        y.single_enrolments = y.single_enrolments.saturating_add(counts.pupils);
        y.total_schools = y.total_schools.saturating_add(counts.total);
        if let Some((schools, teachers)) = counts.gov_primary {
            y.gov_primary_schools = y.gov_primary_schools.saturating_add(schools);
            y.gov_primary_teachers = y.gov_primary_teachers.saturating_add(teachers);
        } else {
            y.incomplete_primary = true;
        }
        let primary_avg = counts.gov_primary.and_then(|(s, t)| school_ratio(t, s));
        let row = json!({
            "finding_id": f.id,
            "state_name": name,
            "academic_year": yr,
            "status": f.status,
            "signal_category": jstr(&f.metrics, "signal_category"),
            "single_teacher_schools": counts.single,
            "total_schools": counts.total,
            "single_teacher_share_pct": share,
            "single_teacher_enrolments": counts.pupils,
            "students_per_single_teacher": school_ratio(counts.pupils, counts.single),
            "gov_primary_schools": counts.gov_primary.map(|(s, _)| s),
            "gov_primary_teachers_per_school": primary_avg,
        });
        top_states.push((share, counts.single, counts.pupils, row));
    }
    // WV-05: Rank by single-teacher share (%) DESC, tie-breaking by school count & enrolments.
    top_states.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
    });
    let top_states_vals: Vec<Value> = top_states.into_iter().map(|(_, _, _, v)| v).collect();

    let academic_years: Vec<String> = by_year.keys().filter(|k| !k.is_empty()).cloned().collect();
    // Never fill a missing national field with the flagged subset, or
    // carry the 2025–26 baseline forward under a different year.
    let official = academic_years.iter().rev().find_map(|yr| {
        let (row, _, _) = school_baseline(c.coverage.as_ref(), yr)?;
        let mut obj = row.as_object()?.clone();
        obj.insert("academic_year".into(), json!(yr));
        obj.insert("is_flagged_subset".into(), json!(false));
        obj.insert("scope".into(), json!("all_india"));
        Some(Value::Object(obj))
    });
    let national_baseline = official.unwrap_or_else(|| {
        let Some((yr, y)) = by_year.iter().rev().find(|(_, y)| y.reviewed > 0) else {
            return json!({});
        };
        let primary = (!y.incomplete_primary).then_some(y.gov_primary_schools);
        json!({
            "academic_year": yr,
            "is_flagged_subset": true,
            "scope": "flagged_states",
            "total_schools": y.total_schools,
            "single_teacher_schools": y.single_schools,
            "single_teacher_enrolments": y.single_enrolments,
            "single_teacher_share_pct": pct_of(y.single_schools, y.total_schools),
            "students_per_single_teacher": school_ratio(y.single_enrolments, y.single_schools),
            "gov_primary_1_5_schools": primary,
            "gov_primary_teachers_per_school": primary.and_then(|s| school_ratio(y.gov_primary_teachers, s)),
        })
    });

    let years: Vec<Value> = by_year
        .into_iter()
        .filter(|(k, _)| !k.is_empty())
        .map(|(year, y)| {
            let official = school_baseline(c.coverage.as_ref(), &year);
            json!({
                "year": year,
                "tasks": y.tasks,
                "done": y.done,
                "claimed": y.claimed,
                "open": y.open,
                "pct": pct_of(y.done, y.tasks),
                "leads": y.leads,
                "reviewed_state_years": y.reviewed,
                "all_india_single_teacher_schools": official.map(|(_, n, _)| n),
                "all_india_single_teacher_enrolments": official.map(|(_, _, n)| n),
                "flagged_single_teacher_schools": y.single_schools,
                "flagged_single_teacher_enrolments": y.single_enrolments,
                "has_official_all_india_baseline": official.is_some(),
            })
        })
        .collect();

    json!({
        "academic_years": academic_years,
        "states_covered": states_set.len(),
        "total_tasks": c.tasks.len(),
        "generated_on": c.generated_on,
        "national_baseline": national_baseline,
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "flagged_students_total": flagged_students_total,
        "by_signal": c.by_signal,
        "years": years,
        "top_states": top_states_vals,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}

fn p6_status(spec: &Value, metrics: &Value) -> &'static str {
    let status = jopt_str(metrics, "recorded_status")
        .or_else(|| jopt_str(spec, "recorded_status"))
        .unwrap_or_default();
    match aiwatchdogs_core::parliament::canonical_recorded_status(&status) {
        "fully_implemented" => "fully_implemented",
        "partly_implemented" => "partly_implemented",
        "dropped" => "dropped",
        "pending" => "pending",
        _ => "other",
    }
}

fn p6_group(spec: &Value, metrics: &Value) -> (String, String, String) {
    let name = |row: &Value| jopt_str(row, "house_code").or_else(|| jopt_str(row, "house"));
    let house = match name(spec)
        .or_else(|| name(metrics))
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "rs" | "rajya sabha" | "rajya_sabha" => "Rajya Sabha",
        "ls" | "lok sabha" | "lok_sabha" => "Lok Sabha",
        _ => "Unspecified",
    };
    let assigned = jopt_str(spec, "ministry");
    let key = jopt_str(spec, "ministry_key")
        .or_else(|| assigned.as_ref().map(|s| s.to_ascii_lowercase()))
        .or_else(|| jopt_str(metrics, "ministry_key"));
    let ministry = assigned
        .or_else(|| jopt_str(metrics, "ministry"))
        .unwrap_or_else(|| "Unspecified".into());
    let key = key.unwrap_or_else(|| ministry.to_ascii_lowercase());
    (house.to_string(), ministry, key)
}

fn reviewed_assurances(c: &LoadedVisualCorpus) -> HashMap<&str, &FindingRecord> {
    let mut selected: HashMap<&str, &FindingRecord> = HashMap::new();
    for f in &c.active_findings {
        if !is_verified_finding_status(&f.status) {
            continue;
        }
        let Some(t) = task_for_finding(c, f) else {
            continue;
        };
        let spec = extract_task_ctx(&t.payload, "parliaments_to_do_list");
        let reference = |v: &Value| {
            jopt_str(v, "assurance_ref").map(|s| {
                s.split_whitespace()
                    .collect::<String>()
                    .to_ascii_uppercase()
            })
        };
        if reference(spec)
            .zip(reference(&f.metrics))
            .is_some_and(|(a, b)| a != b)
        {
            continue;
        }
        if let (Some(a), Some(b)) = (
            jopt_str(spec, "house_code"),
            jopt_str(&f.metrics, "house_code"),
        ) {
            if !a.eq_ignore_ascii_case(&b) {
                continue;
            }
        }
        selected
            .entry(f.task_id.as_str())
            .and_modify(|current| {
                if prefers_reviewed_finding(f, current) {
                    *current = f;
                }
            })
            .or_insert(f);
    }
    selected
}

fn p6_days(metrics: &Value, key: &str) -> Option<i64> {
    aiwatchdogs_core::numbers::to_int_opt(metrics.get(key)).filter(|&n| n >= 0)
}

fn build_p6_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct HouseAgg {
        house: String,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        pending: i64,
        fulfilled: i64,
        partly: i64,
        dropped: i64,
        other: i64,
        leads: i64,
    }
    #[derive(Default)]
    struct MinAgg {
        ministry: String,
        ministry_key: String,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        lok_sabha_tasks: i64,
        rajya_sabha_tasks: i64,
        pending: i64,
        fulfilled: i64,
        partly: i64,
        dropped: i64,
        other: i64,
        leads: i64,
        verified: i64,
    }

    let reviewed = reviewed_assurances(c);
    let mut houses_set = BTreeSet::new();
    let mut by_house: BTreeMap<String, HouseAgg> = BTreeMap::new();
    let mut by_recorded_status: BTreeMap<String, i64> = BTreeMap::new();
    let mut ministries: BTreeMap<String, MinAgg> = BTreeMap::new();
    let mut anchor_case: Option<Value> = None;

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "parliaments_to_do_list");
        let report = reviewed.get(t.id.as_str()).copied();
        let metrics = report.map(|f| &f.metrics).unwrap_or(&Value::Null);
        let (house, ministry, mkey) = p6_group(spec, metrics);
        let house_key = house.to_ascii_lowercase().replace(' ', "_");
        houses_set.insert(house.clone());
        let rec_status = p6_status(spec, metrics);
        *by_recorded_status.entry(rec_status.into()).or_insert(0) += 1;
        let h = by_house.entry(house_key).or_insert_with(|| HouseAgg {
            house: house.clone(),
            ..Default::default()
        });
        h.tasks += 1;
        match t.status.as_str() {
            "completed" => h.done += 1,
            "claimed" => h.claimed += 1,
            _ => h.open += 1,
        }
        match rec_status {
            "fully_implemented" => h.fulfilled += 1,
            "partly_implemented" => h.partly += 1,
            "dropped" => h.dropped += 1,
            "pending" => h.pending += 1,
            _ => h.other += 1,
        }

        let m = ministries.entry(mkey.clone()).or_insert_with(|| MinAgg {
            ministry: ministry.clone(),
            ministry_key: mkey,
            ..Default::default()
        });
        m.tasks += 1;
        match t.status.as_str() {
            "completed" => m.done += 1,
            "claimed" => m.claimed += 1,
            _ => m.open += 1,
        }
        match house.as_str() {
            "Rajya Sabha" => m.rajya_sabha_tasks += 1,
            "Lok Sabha" => m.lok_sabha_tasks += 1,
            _ => {}
        }
        match rec_status {
            "fully_implemented" => m.fulfilled += 1,
            "partly_implemented" => m.partly += 1,
            "dropped" => m.dropped += 1,
            "pending" => m.pending += 1,
            _ => m.other += 1,
        }

        // A submitted report can be listed with its review status. Only
        // the reviewed assurance for this task may enrich the featured case.
        if jbool(spec, "is_anchor_case") || jbool(metrics, "is_anchor_case") {
            let (source, secondary) = report
                .map(|f| finding_source_urls(c, f))
                .unwrap_or_default();
            let field = |key| jopt_str(spec, key).or_else(|| jopt_str(metrics, key));
            merge_anchor_case(
                &mut anchor_case,
                Some(t),
                report.is_some(),
                json!({
                    "task_id": t.id,
                    "finding_id": report.map(|f| f.id.as_str()),
                    "assurance_ref": field("assurance_ref"),
                    "house": house,
                    "session": field("session"),
                    "promise_date": field("promise_date"),
                    "ministry": ministry,
                    "member": field("member"),
                    "minister": field("minister"),
                    "subject": field("subject").or_else(||report.map(|f|f.title.clone())),
                    "recorded_status": rec_status,
                    "days_elapsed": p6_days(metrics,"days_elapsed"),
                    "fulfillment_days": p6_days(metrics,"fulfillment_days"),
                    "followup_date": jopt_str(metrics,"followup_date"),
                    "original_promise": jopt_str(metrics,"original_promise"),
                    "followup_answer": jopt_str(metrics,"followup_answer"),
                    "source_url": source,
                    "secondary_url": secondary,
                    "portal_url": jopt_str(spec,"portal_url"),
                }),
            );
        }
    }

    let mut top_leads = Vec::new();
    for f in &c.active_findings {
        let t_opt = task_for_finding(c, f);
        let t_spec = t_opt
            .map(|t| extract_task_ctx(&t.payload, "parliaments_to_do_list"))
            .unwrap_or(&Value::Null);
        let (house, ministry, mkey) = p6_group(t_spec, &f.metrics);
        let hkey = house.to_ascii_lowercase().replace(' ', "_");
        if let Some(h) = by_house.get_mut(&hkey) {
            h.leads += 1;
        }
        if let Some(m) = ministries.get_mut(&mkey) {
            m.leads += 1;
            if is_verified_finding_status(&f.status) {
                m.verified += 1;
            }
        }
        if top_leads.len() < 25 {
            top_leads.push(json!({
                "finding_id": f.id,
                "title": f.title,
                "ministry": ministry,
                "house": house,
                "session": jopt_str(&f.metrics, "session").unwrap_or_else(|| jstr(t_spec, "session")),
                "assurance_ref": jopt_str(&f.metrics, "assurance_ref").unwrap_or_else(|| jstr(t_spec, "assurance_ref")),
                "promise_date": jopt_str(&f.metrics, "promise_date").unwrap_or_else(|| jstr(t_spec, "promise_date")),
                "recorded_status": jopt_str(&f.metrics, "recorded_status").unwrap_or_else(|| jstr(t_spec, "recorded_status")),
                "signal_category": jstr(&f.metrics, "signal_category"),
                "days_elapsed": p6_days(&f.metrics, "days_elapsed"),
                "fulfillment_days": p6_days(&f.metrics, "fulfillment_days"),
                "followup_date": jopt_str(&f.metrics, "followup_date"),
                "original_promise": jstr(&f.metrics, "original_promise"),
                "followup_answer": jstr(&f.metrics, "followup_answer"),
                "status": f.status,
            }));
        }
    }

    // WV-18 & WV-13: Order ministries by pending count DESC (matching UI caption) and keep all ministries.
    let mut min_list: Vec<MinAgg> = ministries.into_values().collect();
    min_list.sort_by(|a, b| {
        b.pending
            .cmp(&a.pending)
            .then(b.leads.cmp(&a.leads))
            .then(b.tasks.cmp(&a.tasks))
            .then(a.ministry.cmp(&b.ministry))
    });
    let ministries_out: Vec<Value> = min_list
        .iter()
        .map(|m| {
            json!({
                "ministry": m.ministry,
                "ministry_key": m.ministry_key,
                "tasks": m.tasks,
                "done": m.done,
                "claimed": m.claimed,
                "open": m.open,
                "pct": pct_of(m.done, m.tasks),
                "lok_sabha_tasks": m.lok_sabha_tasks,
                "rajya_sabha_tasks": m.rajya_sabha_tasks,
                "pending_count": m.pending,
                "fulfilled_count": m.fulfilled,
                "partly_implemented_count": m.partly,
                "dropped_count": m.dropped,
                "other_count": m.other,
                "leads": m.leads,
                "verified": m.verified,
            })
        })
        .collect();

    let by_house_out: serde_json::Map<String, Value> = by_house
        .into_iter()
        .map(|(k, h)| {
            (
                k,
                json!({
                    "house": h.house,
                    "tasks": h.tasks,
                    "done": h.done,
                    "claimed": h.claimed,
                    "open": h.open,
                    "pct": pct_of(h.done, h.tasks),
                    "pending_count": h.pending,
                    "fulfilled_count": h.fulfilled,
                    "partly_implemented_count": h.partly,
                    "dropped_count": h.dropped,
                    "other_count": h.other,
                    "leads": h.leads,
                }),
            )
        })
        .collect();

    json!({
        "total_tasks": c.tasks.len(),
        "ministries_covered": min_list.len(),
        "houses": houses_set.into_iter().collect::<Vec<_>>(),
        "by_house": by_house_out,
        "generated_on": c.generated_on,
        "as_of_date": c.as_of_date,
        "by_recorded_status": by_recorded_status,
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "by_signal": c.by_signal,
        "anchor_case": anchor_case,
        "ministries": ministries_out,
        "top_leads": top_leads,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}

fn build_p7_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct CohortAgg {
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        flagged_inr: f64,
    }
    #[derive(Default)]
    struct YearAgg {
        fiscal_year: String,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        sb: i64,
        rw: i64,
        both: i64,
        leads: i64,
        flagged_inr: f64,
    }
    #[derive(Default)]
    struct JurAgg {
        jurisdiction: String,
        level: String,
        portal: String,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        sb: i64,
        rw: i64,
        both: i64,
        authorities: HashSet<String>,
        leads: i64,
        flagged_inr: f64,
    }
    #[derive(Default)]
    struct AuthAgg {
        authority: String,
        authority_key: String,
        jurisdiction: String,
        level: String,
        portal: String,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        sb: i64,
        rw: i64,
        both: i64,
        leads: i64,
        verified: i64,
        flagged_inr: f64,
        winners: HashSet<String>,
        sb_rate: Option<f64>,
        sb_rate_verified: bool,
    }

    let reviewed = reviewed_findings_by_task(c);
    let mut portals = HashSet::new();
    let mut by_cohort: BTreeMap<String, CohortAgg> = BTreeMap::new();
    let mut by_year: BTreeMap<String, YearAgg> = BTreeMap::new();
    let mut by_jur: BTreeMap<String, JurAgg> = BTreeMap::new();
    let mut by_auth: BTreeMap<String, AuthAgg> = BTreeMap::new();
    let mut anchor_case: Option<Value> = None;

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "only_one_bid");
        let mode = jopt_str(spec, "audit_mode").unwrap_or_else(|| "single_bidder".to_string());
        let yr = jopt_str(spec, "year")
            .or_else(|| jopt_str(spec, "fiscal_year").map(|s| normalize_p7_year_key(&s)))
            .unwrap_or_else(|| normalize_p7_year_key(&t.fiscal_year));
        let fy_label = jopt_str(spec, "fiscal_year").unwrap_or_else(|| t.fiscal_year.clone());
        let portal = jstr(spec, "portal");
        if !portal.is_empty() {
            portals.insert(portal.clone());
        }
        let jur = jopt_str(spec, "jurisdiction").unwrap_or_else(|| "India".to_string());
        let jlevel = jopt_str(spec, "jurisdiction_level").unwrap_or_else(|| "central".to_string());
        let auth = jopt_str(spec, "authority").unwrap_or_else(|| jur.clone());
        let akey = jopt_str(spec, "authority_key").unwrap_or_else(|| auth.to_ascii_lowercase());

        let co = by_cohort.entry(mode.clone()).or_default();
        co.tasks += 1;
        match t.status.as_str() {
            "completed" => co.done += 1,
            "claimed" => co.claimed += 1,
            _ => co.open += 1,
        }

        if !yr.is_empty() {
            let y = by_year.entry(yr).or_default();
            if y.fiscal_year.is_empty() && !fy_label.is_empty() {
                y.fiscal_year = fy_label;
            }
            y.tasks += 1;
            match t.status.as_str() {
                "completed" => y.done += 1,
                "claimed" => y.claimed += 1,
                _ => y.open += 1,
            }
            match mode.as_str() {
                "repeat_winner" => y.rw += 1,
                "both" => y.both += 1,
                _ => y.sb += 1,
            }
        }

        let j = by_jur.entry(jur.clone()).or_insert_with(|| JurAgg {
            jurisdiction: jur.clone(),
            level: jlevel.clone(),
            portal: portal.clone(),
            ..Default::default()
        });
        j.tasks += 1;
        match t.status.as_str() {
            "completed" => j.done += 1,
            "claimed" => j.claimed += 1,
            _ => j.open += 1,
        }
        match mode.as_str() {
            "repeat_winner" => j.rw += 1,
            "both" => j.both += 1,
            _ => j.sb += 1,
        }
        j.authorities.insert(akey.clone());

        let a = by_auth.entry(akey.clone()).or_insert_with(|| AuthAgg {
            authority: auth.clone(),
            authority_key: akey.clone(),
            jurisdiction: jur.clone(),
            level: jlevel.clone(),
            portal: portal.clone(),
            ..Default::default()
        });
        a.tasks += 1;
        match t.status.as_str() {
            "completed" => a.done += 1,
            "claimed" => a.claimed += 1,
            _ => a.open += 1,
        }
        match mode.as_str() {
            "repeat_winner" => a.rw += 1,
            "both" => a.both += 1,
            _ => a.sb += 1,
        }

        if anchor_case.is_none() && jbool(spec, "is_anchor_case") {
            let f_opt = reviewed
                .get(t.id.as_str())
                .copied()
                .filter(|_| !c.cleared_by_task_id.contains_key(&t.id));
            anchor_case = Some(json!({
                "task_id": t.id,
                "case_key": jopt_str(spec, "case_key"),
                "finding_id": f_opt.map(|f| f.id.as_str()),
                "portal": portal,
                "authority": auth,
                "jurisdiction": jur,
                "jurisdiction_level": jlevel,
                "fiscal_year": jopt_str(spec, "fiscal_year"),
                "audit_mode": mode,
                "summary": f_opt.map(|f| f.summary.as_str()),
                "source_url": sanitize_visual_url(jopt_str(&t.payload, "retrieval_url")),
                "secondary_url": sanitize_visual_url(jopt_str(&t.payload, "secondary_url")),
                "portal_url": sanitize_visual_url(jopt_str(&t.payload, "source_landing_page")),
                "source_sha256": jopt_str(&t.payload, "expected_sha256"),
            }));
        }
    }

    struct RepeatWinnerAgg {
        winner_name: String,
        normalized_winner_key: String,
        authority: String,
        authority_key: String,
        jurisdiction: String,
        portal: String,
        winner_total_wins: i64,
        winner_single_bid_wins: i64,
        winner_cohort_total_inr: Option<f64>,
        winner_share_by_count_pct: Option<f64>,
        winner_share_by_value_pct: Option<f64>,
        consecutive_win_streak: Option<i64>,
        leads: i64,
        related_tender_ids: Vec<String>,
        related_seen: HashSet<String>,
        finding_id: String,
    }

    let mut flagged_inr = 0.0f64;
    let mut repeat_winners: BTreeMap<String, RepeatWinnerAgg> = BTreeMap::new();
    let mut distinct_winners = HashSet::new();
    let mut top_leads = Vec::new();

    for f in &c.active_findings {
        flagged_inr += f.exposure_inr;
        let t_opt = task_for_finding(c, f);
        let t_spec = t_opt
            .map(|t| extract_task_ctx(&t.payload, "only_one_bid"))
            .unwrap_or(&Value::Null);
        let mode = jopt_str(&f.metrics, "audit_mode")
            .or_else(|| jopt_str(t_spec, "audit_mode"))
            .unwrap_or_else(|| "single_bidder".to_string());
        if let Some(co) = by_cohort.get_mut(&mode) {
            co.leads += 1;
            co.flagged_inr += f.exposure_inr;
        }
        // WV-02: Strip "FY" prefix before mapping fiscal_year into by_year keys ("2016".."2026").
        let fy = jopt_str(&f.metrics, "fiscal_year")
            .or_else(|| jopt_str(t_spec, "fiscal_year"))
            .unwrap_or_else(|| f.fiscal_year.clone());
        let ykey = if by_year.contains_key(&fy) {
            fy.clone()
        } else if let Some(spec_yr) = jopt_str(t_spec, "year").filter(|y| by_year.contains_key(y)) {
            spec_yr
        } else {
            normalize_p7_year_key(&fy)
        };
        if let Some(y) = by_year.get_mut(&ykey) {
            y.leads += 1;
            y.flagged_inr += f.exposure_inr;
        }
        let jur = jopt_str(&f.metrics, "jurisdiction")
            .or_else(|| jopt_str(t_spec, "jurisdiction"))
            .unwrap_or_else(|| f.jurisdiction.clone());
        if let Some(j) = by_jur.get_mut(&jur) {
            j.leads += 1;
            j.flagged_inr += f.exposure_inr;
        }
        let auth = jopt_str(&f.metrics, "authority")
            .or_else(|| jopt_str(t_spec, "authority"))
            .unwrap_or_else(|| f.entity_name.clone());
        let akey = jopt_str(&f.metrics, "authority_key")
            .or_else(|| jopt_str(t_spec, "authority_key"))
            .unwrap_or_else(|| auth.to_ascii_lowercase());
        let portal = jopt_str(&f.metrics, "portal").unwrap_or_else(|| jstr(t_spec, "portal"));
        let wname = jstr(&f.metrics, "winner_name");
        let wkey = jopt_str(&f.metrics, "normalized_winner_key")
            .unwrap_or_else(|| wname.to_ascii_lowercase());
        if !wkey.is_empty() {
            distinct_winners.insert(wkey.clone());
        }
        if let Some(a) = by_auth.get_mut(&akey) {
            a.leads += 1;
            a.flagged_inr += f.exposure_inr;
            let f_ver = is_verified_finding_status(&f.status);
            if f_ver {
                a.verified += 1;
            }
            if !wkey.is_empty() {
                a.winners.insert(wkey.clone());
            }
            if let Some(raw_rate) = jopt_f64(&f.metrics, "authority_single_bid_rate_pct") {
                let clamped_rate = clamp_f64_nonneg(raw_rate, 100.0);
                if a.sb_rate.is_none() || (f_ver && !a.sb_rate_verified) {
                    a.sb_rate = Some(clamped_rate);
                    a.sb_rate_verified = f_ver;
                }
            }
        }
        let total_wins_opt =
            jopt_i64(&f.metrics, "winner_total_wins").map(|v| v.clamp(0, 10_000_000));
        let sb_wins_opt =
            jopt_i64(&f.metrics, "winner_single_bid_wins").map(|v| v.clamp(0, 10_000_000));
        let cohort_total = jopt_f64(&f.metrics, "winner_cohort_total_inr")
            .map(|v| clamp_f64_nonneg(v, MAX_MONETARY_INR));
        let share_cnt =
            jopt_f64(&f.metrics, "winner_share_by_count_pct").map(|v| clamp_f64_nonneg(v, 100.0));
        let share_val =
            jopt_f64(&f.metrics, "winner_share_by_value_pct").map(|v| clamp_f64_nonneg(v, 100.0));
        let streak = jopt_i64(&f.metrics, "consecutive_win_streak").map(|v| v.clamp(0, 10_000_000));
        let bid_window_days = jopt_i64(&f.metrics, "bid_window_days").map(|v| v.clamp(0, 36_500));
        let award_val =
            jopt_f64(&f.metrics, "award_value_inr").map(|v| clamp_f64_nonneg(v, MAX_MONETARY_INR));
        let tender_est = jopt_f64(&f.metrics, "tender_estimate_inr")
            .map(|v| clamp_f64_nonneg(v, MAX_MONETARY_INR));

        // WV-14: Aggregate ALL findings for each (authority_key, winner_key) pair instead of ignoring after first.
        if !wname.is_empty() {
            let rw_key = format!("{akey}::{wkey}");
            let total_wins = total_wins_opt.unwrap_or(1);
            let sb_wins = sb_wins_opt.unwrap_or(0);
            let mut new_tenders: Vec<String> = Vec::new();
            if let Some(arr) = f
                .metrics
                .get("related_tender_ids")
                .and_then(Value::as_array)
            {
                for item in arr.iter().take(MAX_RELATED_TENDERS_PER_WINNER) {
                    if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        new_tenders.push(s.chars().take(128).collect());
                    }
                }
            }
            let own_tid = jstr(&f.metrics, "tender_id");
            if !own_tid.is_empty() && new_tenders.len() < MAX_RELATED_TENDERS_PER_WINNER {
                new_tenders.push(own_tid.chars().take(128).collect());
            }
            repeat_winners
                .entry(rw_key)
                .and_modify(|agg| {
                    agg.leads += 1;
                    agg.winner_total_wins = agg.winner_total_wins.max(total_wins);
                    agg.winner_single_bid_wins = agg.winner_single_bid_wins.max(sb_wins);
                    if let Some(ct) = cohort_total {
                        agg.winner_cohort_total_inr =
                            Some(agg.winner_cohort_total_inr.map_or(ct, |cur| cur.max(ct)));
                    }
                    if agg.winner_share_by_count_pct.is_none() {
                        agg.winner_share_by_count_pct = share_cnt;
                    }
                    if agg.winner_share_by_value_pct.is_none() {
                        agg.winner_share_by_value_pct = share_val;
                    }
                    if let Some(st) = streak {
                        agg.consecutive_win_streak =
                            Some(agg.consecutive_win_streak.map_or(st, |cur| cur.max(st)));
                    }
                    if agg.portal.is_empty() && !portal.is_empty() {
                        agg.portal = portal.clone();
                    }
                    for tid in &new_tenders {
                        if agg.related_tender_ids.len() >= MAX_RELATED_TENDERS_PER_WINNER {
                            break;
                        }
                        if agg.related_seen.insert(tid.clone()) {
                            agg.related_tender_ids.push(tid.clone());
                        }
                    }
                })
                .or_insert_with(|| {
                    let mut related_tender_ids = Vec::new();
                    let mut related_seen = HashSet::new();
                    for tid in new_tenders {
                        if related_tender_ids.len() >= MAX_RELATED_TENDERS_PER_WINNER {
                            break;
                        }
                        if related_seen.insert(tid.clone()) {
                            related_tender_ids.push(tid);
                        }
                    }
                    RepeatWinnerAgg {
                        winner_name: wname.clone(),
                        normalized_winner_key: wkey.clone(),
                        authority: auth.clone(),
                        authority_key: akey.clone(),
                        jurisdiction: jur.clone(),
                        portal: portal.clone(),
                        winner_total_wins: total_wins,
                        winner_single_bid_wins: sb_wins,
                        winner_cohort_total_inr: cohort_total,
                        winner_share_by_count_pct: share_cnt,
                        winner_share_by_value_pct: share_val,
                        consecutive_win_streak: streak,
                        leads: 1,
                        related_tender_ids,
                        related_seen,
                        finding_id: f.id.clone(),
                    }
                });
        }
        let (src_url, sec_url) = finding_source_urls(c, f);
        if is_trusted_anchor_case(t_spec, f, "is_anchor_case")
            && is_verified_finding_status(&f.status)
            && !c.cleared_by_task_id.contains_key(&f.task_id)
            && !(f.task_id.is_empty()
                && anchor_case
                    .as_ref()
                    .is_some_and(|ex| !jstr(ex, "task_id").is_empty()))
            && reviewed
                .get(f.task_id.as_str())
                .is_none_or(|r| r.id == f.id)
        {
            merge_anchor_case(
                &mut anchor_case,
                t_opt,
                !f.task_id.is_empty(),
                json!({
                    "task_id": f.task_id,
                    "case_key": jopt_str(&f.metrics, "case_key").or_else(|| jopt_str(t_spec, "case_key")),
                    "finding_id": f.id,
                    "portal": portal,
                    "authority": auth,
                    "jurisdiction": jur,
                    "jurisdiction_level": jopt_str(&f.metrics, "jurisdiction_level").or_else(|| jopt_str(t_spec, "jurisdiction_level")),
                    "tender_id": jstr(&f.metrics, "tender_id"),
                    "ocid": jstr(&f.metrics, "ocid"),
                    "tender_title": jstr(&f.metrics, "tender_title"),
                    "title": f.title,
                    "fiscal_year": fy,
                    "audit_mode": mode,
                    "signal_category": jstr(&f.metrics, "signal_category"),
                    "procurement_method": jstr(&f.metrics, "procurement_method"),
                    "bids_received": f.metrics.get("bids_received").cloned().unwrap_or(Value::Null),
                    "technically_qualified_bids": f.metrics.get("technically_qualified_bids").cloned().unwrap_or(Value::Null),
                    "effective_bids": f.metrics.get("effective_bids").cloned().unwrap_or(Value::Null),
                    "single_bid_mechanism": jopt_str(&f.metrics, "single_bid_mechanism"),
                    "bid_window_days": bid_window_days,
                    "winner_name": wname,
                    "winner_total_wins": total_wins_opt,
                    "winner_single_bid_wins": sb_wins_opt,
                    "winner_share_by_count_pct": share_cnt,
                    "winner_share_by_value_pct": share_val,
                    "consecutive_win_streak": streak,
                    "amount_type": jstr(&f.metrics, "amount_type"),
                    "award_value_inr": award_val,
                    "tender_estimate_inr": tender_est,
                    "target_value_inr_cr": round2(f.exposure_inr / 1e7),
                    "winner_cohort_total_inr": cohort_total,
                    "governing_instrument": jstr(&f.metrics, "governing_instrument"),
                    "summary": f.summary,
                    "source_url": src_url,
                    "secondary_url": sec_url,
                }),
            );
        }
        if top_leads.len() < 25 {
            top_leads.push(json!({
                "finding_id": f.id,
                "title": f.title,
                "authority": auth,
                "entity_name": f.entity_name,
                "jurisdiction": jur,
                "portal": portal,
                "fiscal_year": fy,
                "tender_id": jstr(&f.metrics, "tender_id"),
                "ocid": jstr(&f.metrics, "ocid"),
                "audit_mode": mode,
                "signal_category": jstr(&f.metrics, "signal_category"),
                "verdict": jstr(&f.metrics, "verdict"),
                "bids_received": f.metrics.get("bids_received").cloned().unwrap_or(Value::Null),
                "technically_qualified_bids": f.metrics.get("technically_qualified_bids").cloned().unwrap_or(Value::Null),
                "effective_bids": f.metrics.get("effective_bids").cloned().unwrap_or(Value::Null),
                "single_bid_mechanism": jopt_str(&f.metrics, "single_bid_mechanism"),
                "bid_window_days": bid_window_days,
                "winner_name": wname,
                "winner_total_wins": total_wins_opt,
                "winner_single_bid_wins": sb_wins_opt,
                "winner_share_by_count_pct": share_cnt,
                "winner_share_by_value_pct": share_val,
                "consecutive_win_streak": streak,
                "winner_cohort_total_inr": cohort_total,
                "target_value_inr_cr": round2(f.exposure_inr / 1e7),
                "flagged_inr_cr": round2(f.exposure_inr / 1e7),
                "monetary_exposure_inr": f.exposure_inr,
                "source_url": src_url,
                "secondary_url": sec_url,
                "status": f.status,
            }));
        }
    }

    let year_keys: Vec<String> = by_year.keys().cloned().collect();
    let year_range = match (year_keys.first(), year_keys.last()) {
        (Some(a), Some(b)) if a != b => format!("{a}–{b}"),
        (Some(a), _) => a.clone(),
        _ => String::new(),
    };
    let by_cohort_out: serde_json::Map<String, Value> = by_cohort
        .into_iter()
        .map(|(k, v)| {
            (
                k.clone(),
                json!({
                    "cohort": k,
                    "tasks": v.tasks,
                    "done": v.done,
                    "claimed": v.claimed,
                    "open": v.open,
                    "pct": pct_of(v.done, v.tasks),
                    "leads": v.leads,
                    "flagged_inr_cr": round2(v.flagged_inr / 1e7),
                }),
            )
        })
        .collect();
    let years_out: Vec<Value> = by_year
        .into_iter()
        .map(|(yr, y)| {
            let fy_out = if y.fiscal_year.is_empty() {
                yr.clone()
            } else {
                y.fiscal_year
            };
            json!({
                "year": yr,
                "fiscal_year": fy_out,
                "tasks": y.tasks,
                "done": y.done,
                "claimed": y.claimed,
                "open": y.open,
                "pct": pct_of(y.done, y.tasks),
                "single_bidder_tasks": y.sb,
                "repeat_winner_tasks": y.rw,
                "both_tasks": y.both,
                "leads": y.leads,
                "flagged_inr_cr": round2(y.flagged_inr / 1e7),
            })
        })
        .collect();
    let jurisdictions_out: Vec<Value> = by_jur
        .into_values()
        .map(|j| {
            json!({
                "jurisdiction": j.jurisdiction,
                "jurisdiction_level": j.level,
                "portal": j.portal,
                "tasks": j.tasks,
                "done": j.done,
                "claimed": j.claimed,
                "open": j.open,
                "pct": pct_of(j.done, j.tasks),
                "single_bidder_tasks": j.sb,
                "repeat_winner_tasks": j.rw,
                "both_tasks": j.both,
                "authorities": j.authorities.len(),
                "leads": j.leads,
                "flagged_inr_cr": round2(j.flagged_inr / 1e7),
            })
        })
        .collect();
    let mut auth_vec: Vec<AuthAgg> = by_auth.into_values().collect();
    let authorities_covered = auth_vec.len();
    auth_vec.sort_by(|a, b| b.leads.cmp(&a.leads).then(b.tasks.cmp(&a.tasks)));
    // WV-13: Return all procuring authorities so jurisdiction cross-filters never empty out.
    let top_authorities: Vec<Value> = auth_vec
        .into_iter()
        .map(|a| {
            json!({
                "authority": a.authority,
                "authority_key": a.authority_key,
                "jurisdiction": a.jurisdiction,
                "jurisdiction_level": a.level,
                "portal": a.portal,
                "tasks": a.tasks,
                "done": a.done,
                "claimed": a.claimed,
                "open": a.open,
                "pct": pct_of(a.done, a.tasks),
                "single_bidder_tasks": a.sb,
                "repeat_winner_tasks": a.rw,
                "both_tasks": a.both,
                "single_bid_rate_pct": a.sb_rate,
                "distinct_repeat_winners": a.winners.len(),
                "leads": a.leads,
                "verified": a.verified,
                "flagged_inr_cr": round2(a.flagged_inr / 1e7),
            })
        })
        .collect();
    let mut rw_vec: Vec<RepeatWinnerAgg> = repeat_winners.into_values().collect();
    rw_vec.sort_by(|a, b| {
        b.winner_single_bid_wins
            .cmp(&a.winner_single_bid_wins)
            .then_with(|| b.winner_total_wins.cmp(&a.winner_total_wins))
            .then_with(|| b.leads.cmp(&a.leads))
    });
    let top_rw: Vec<Value> = rw_vec
        .into_iter()
        .take(200)
        .map(|rw| {
            json!({
                "winner_name": rw.winner_name,
                "normalized_winner_key": rw.normalized_winner_key,
                "authority": rw.authority,
                "authority_key": rw.authority_key,
                "jurisdiction": rw.jurisdiction,
                "portal": rw.portal,
                "winner_total_wins": rw.winner_total_wins,
                "winner_single_bid_wins": rw.winner_single_bid_wins,
                "winner_cohort_total_inr": rw.winner_cohort_total_inr,
                "winner_share_by_count_pct": rw.winner_share_by_count_pct,
                "winner_share_by_value_pct": rw.winner_share_by_value_pct,
                "consecutive_win_streak": rw.consecutive_win_streak,
                "leads": rw.leads,
                "related_tender_ids": rw.related_tender_ids,
                "finding_id": rw.finding_id,
            })
        })
        .collect();

    json!({
        "generated_on": c.generated_on,
        "as_of_date": c.as_of_date,
        "total_tasks": c.tasks.len(),
        "year_range": year_range,
        "portals_covered": portals.len(),
        "authorities_covered": authorities_covered,
        "distinct_repeat_winners": distinct_winners.len(),
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "flagged_total_inr_cr": round2(flagged_inr / 1e7),
        "by_cohort": by_cohort_out,
        "by_signal": c.by_signal,
        "years": years_out,
        "jurisdictions": jurisdictions_out,
        "top_authorities": top_authorities,
        "top_repeat_winners": top_rw,
        "anchor_case": anchor_case,
        "top_leads": top_leads,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}

// Resolve the same classification for task coverage and the leads counted
// against it. Pending proposals cannot move a task into a new category.
struct SchemeGroup {
    name: String,
    slug: String,
    jurisdiction: String,
    level: String,
    state: Option<String>,
    category: String,
    mechanism: String,
    impact: String,
}

fn scheme_field(spec: &Value, metrics: &Value, key: &str) -> Option<String> {
    // A field explicitly withdrawn in review must stay withdrawn.
    jopt_str(
        if metrics.get(key).is_some() {
            metrics
        } else {
            spec
        },
        key,
    )
}

fn scheme_days(f: &FindingRecord) -> Option<i64> {
    aiwatchdogs_core::numbers::to_int_opt(f.metrics.get("days_from_promise_to_walkback"))
        .filter(|n| *n >= 0)
}

impl SchemeGroup {
    fn read(task: Option<&Value>, metrics: &Value, default_jurisdiction: &str) -> Self {
        let field = |key| scheme_field(task.unwrap_or(&Value::Null), metrics, key);
        let default = |value: &str| {
            if task.is_none() {
                "unclassified".to_owned()
            } else {
                value.to_owned()
            }
        };
        let name = field("scheme_name").unwrap_or_else(|| "Scheme".into());
        Self {
            slug: field("scheme_slug").unwrap_or_else(|| name.to_ascii_lowercase()),
            name,
            jurisdiction: field("jurisdiction").unwrap_or_else(|| default_jurisdiction.to_owned()),
            level: field("jurisdiction_level").unwrap_or_else(|| default("union")),
            state: field("state_or_ut"),
            category: field("scheme_category")
                .unwrap_or_else(|| default("welfare_health_public_services")),
            mechanism: field("walkback_mechanism")
                .unwrap_or_else(|| default("midstream_benefit_cut")),
            impact: field("retroactive_impact")
                .unwrap_or_else(|| default("mid_stream_active_scheme")),
        }
    }
}

fn build_p8_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct Bucket {
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        cleared: i64,
        flagged_inr: f64,
    }
    #[derive(Default)]
    struct JurAgg {
        jurisdiction: String,
        level: String,
        state_or_ut: Option<String>,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        cleared: i64,
        flagged_inr: f64,
    }
    #[derive(Default)]
    struct SchemeAgg {
        scheme_name: String,
        scheme_slug: String,
        jurisdiction: String,
        level: String,
        state_or_ut: Option<String>,
        distinct_jurs: BTreeSet<String>,
        distinct_states_uts: BTreeSet<String>,
        levels: BTreeSet<String>,
        stripped_name_counts: BTreeMap<String, i64>,
        category: String,
        mechanism: String,
        impact: String,
        tasks: i64,
        done: i64,
        leads: i64,
        cleared: i64,
        is_sgb_anchor: bool,
    }

    impl From<&SchemeGroup> for JurAgg {
        fn from(group: &SchemeGroup) -> Self {
            Self {
                jurisdiction: group.jurisdiction.clone(),
                level: group.level.clone(),
                state_or_ut: group.state.clone(),
                ..Self::default()
            }
        }
    }
    impl From<&SchemeGroup> for SchemeAgg {
        fn from(group: &SchemeGroup) -> Self {
            Self {
                scheme_name: group.name.clone(),
                scheme_slug: group.slug.clone(),
                jurisdiction: group.jurisdiction.clone(),
                level: group.level.clone(),
                state_or_ut: group.state.clone(),
                category: group.category.clone(),
                mechanism: group.mechanism.clone(),
                impact: group.impact.clone(),
                ..Self::default()
            }
        }
    }

    let mut scheme_set = HashSet::new();
    let mut state_ut_set = HashSet::new();
    let mut sgb_tasks_count = 0i64;
    let mut cleared_controls = 0i64;
    let mut by_level: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut by_mech: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut by_impact: BTreeMap<String, i64> = BTreeMap::new();
    let mut by_cat: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut by_jur: BTreeMap<String, JurAgg> = BTreeMap::new();
    let mut by_scheme: BTreeMap<String, SchemeAgg> = BTreeMap::new();
    let reviewed = reviewed_findings_by_task(c);
    let mut groups = HashMap::new();
    let mut sgb_anchor_case: Option<Value> = None;

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "sovereign_lies");
        let is_cleared_task = c.cleared_by_task_id.contains_key(&t.id);
        let f_opt = reviewed
            .get(t.id.as_str())
            .copied()
            .filter(|_| !is_cleared_task);
        let metrics = f_opt.map(|f| &f.metrics).unwrap_or(&Value::Null);
        let group = SchemeGroup::read(Some(spec), metrics, "Union of India");
        let SchemeGroup {
            name: sname,
            slug: sslug,
            jurisdiction: jur,
            level: jlevel,
            state: st_ut,
            category: cat,
            mechanism: mech,
            impact,
        } = &group;
        scheme_set.insert(sslug.clone());
        if let Some(s) = st_ut {
            state_ut_set.insert(s.clone());
        }
        let is_sgb = jbool(spec, "is_sgb_anchor");
        // W3-AWD-H21: Count all SGB cohort tasks (`is_sgb_anchor` OR `scheme_slug == "sovereign-gold-bond"`).
        if is_sgb || sslug.eq_ignore_ascii_case("sovereign-gold-bond") {
            sgb_tasks_count += 1;
        }
        if mech == "grandfathered_or_honored" || impact == "grandfathered_or_honored" {
            cleared_controls += 1;
        }
        let is_done = t.status == "completed";
        let is_claimed = t.status == "claimed";

        for bucket in [
            by_level.entry(jlevel.clone()).or_default(),
            by_mech.entry(mech.clone()).or_default(),
            by_cat.entry(cat.clone()).or_default(),
        ] {
            bucket.tasks += 1;
            if is_done {
                bucket.done += 1;
            } else if is_claimed {
                bucket.claimed += 1;
            } else {
                bucket.open += 1;
            }
            if is_cleared_task {
                bucket.cleared += 1;
            }
        }
        *by_impact.entry(impact.clone()).or_insert(0) += 1;

        let j = by_jur
            .entry(jur.clone())
            .or_insert_with(|| JurAgg::from(&group));
        j.tasks += 1;
        if is_done {
            j.done += 1;
        } else if is_claimed {
            j.claimed += 1;
        } else {
            j.open += 1;
        }
        if is_cleared_task {
            j.cleared += 1;
        }

        let sc = by_scheme
            .entry(sslug.clone())
            .or_insert_with(|| SchemeAgg::from(&group));
        sc.distinct_jurs.insert(jur.clone());
        sc.levels.insert(jlevel.to_ascii_lowercase());
        if let Some(s) = st_ut {
            sc.distinct_states_uts.insert(s.clone());
        } else if let Some(rest) = jur
            .strip_prefix("State:")
            .or_else(|| jur.strip_prefix("UT:"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            sc.distinct_states_uts.insert(rest.to_string());
        }
        let stripped_sname = strip_p8_state_prefix(sname, st_ut.as_deref(), jur);
        *sc.stripped_name_counts.entry(stripped_sname).or_insert(0) += 1;
        sc.tasks += 1;
        if is_done {
            sc.done += 1;
        }
        if is_cleared_task {
            sc.cleared += 1;
        }
        if is_sgb {
            sc.is_sgb_anchor = true;
        }

        if sgb_anchor_case.is_none() && is_sgb {
            let field = |key| scheme_field(spec, metrics, key);
            sgb_anchor_case = Some(json!({
                "task_id": t.id,
                "finding_id": f_opt.map(|f| f.id.as_str()),
                "scheme_name": sname,
                "tranche_or_phase": field("tranche_or_phase"),
                "jurisdiction": jur,
                "authority": field("authority"),
                "promise_date": field("promise_date"),
                "promise_summary": field("promise_summary"),
                "promise_document_ref": field("promise_document_ref"),
                "walkback_date": field("walkback_date"),
                "walkback_summary": field("walkback_summary"),
                "walkback_document_ref": field("walkback_document_ref"),
                "walkback_mechanism": mech,
                "retroactive_impact": impact,
                "promised_metric": field("promised_metric"),
                "revised_metric": field("revised_metric"),
                "metric_unit": field("metric_unit"),
                "affected_group": field("affected_group"),
                "days_from_promise_to_walkback": f_opt.and_then(scheme_days),
                "source_url": sanitize_visual_url(jopt_str(&t.payload, "retrieval_url")),
                "secondary_url": sanitize_visual_url(jopt_str(&t.payload, "secondary_url")),
                "portal_url": sanitize_visual_url(jopt_str(&t.payload, "source_landing_page")),
                "source_sha256": jopt_str(&t.payload, "expected_sha256"),
            }));
        }
        groups.insert(t.id.as_str(), group);
    }

    // WV-15: Also attribute any orphan cleared findings not matched by a visible task row.
    for cf in &c.cleared_findings {
        if c.task_by_id.contains_key(&cf.task_id) {
            continue;
        }
        let group = SchemeGroup::read(None, &cf.metrics, &cf.jurisdiction);
        by_level.entry(group.level.clone()).or_default().cleared += 1;
        by_mech.entry(group.mechanism.clone()).or_default().cleared += 1;
        by_cat.entry(group.category.clone()).or_default().cleared += 1;
        by_jur
            .entry(group.jurisdiction.clone())
            .or_insert_with(|| JurAgg::from(&group))
            .cleared += 1;
        by_scheme
            .entry(group.slug.clone())
            .or_insert_with(|| SchemeAgg::from(&group))
            .cleared += 1;
    }

    let mut flagged_inr = 0.0f64;
    let mut top_leads = Vec::new();
    for f in &c.active_findings {
        flagged_inr += f.exposure_inr;
        let t_opt = task_for_finding(c, f);
        let t_spec = t_opt
            .map(|t| extract_task_ctx(&t.payload, "sovereign_lies"))
            .unwrap_or(&Value::Null);
        let orphan;
        let group = match groups.get(f.task_id.as_str()) {
            Some(group) => group,
            None => {
                orphan = SchemeGroup::read(None, &f.metrics, &f.jurisdiction);
                &orphan
            }
        };
        let SchemeGroup {
            name: sname,
            slug: sslug,
            jurisdiction: jur,
            level: jlevel,
            state: st_ut,
            category: cat,
            mechanism: mech,
            impact,
        } = group;
        let field = |key| scheme_field(t_spec, &f.metrics, key);
        let promise_summary = field("promise_summary");
        let walkback_summary = field("walkback_summary");
        let promise_doc_ref = field("promise_document_ref");
        let walkback_doc_ref = field("walkback_document_ref");
        let (src_url, sec_url) = finding_source_urls(c, f);

        // Findings without a linked task still contribute to the headline.
        // Give them a matching breakdown without increasing task coverage.
        for b in [
            by_level.entry(jlevel.clone()).or_default(),
            by_mech.entry(mech.clone()).or_default(),
            by_cat.entry(cat.clone()).or_default(),
        ] {
            b.leads += 1;
            b.flagged_inr += f.exposure_inr;
        }
        let j = by_jur
            .entry(jur.clone())
            .or_insert_with(|| JurAgg::from(group));
        j.leads += 1;
        j.flagged_inr += f.exposure_inr;
        by_scheme
            .entry(sslug.clone())
            .or_insert_with(|| SchemeAgg::from(group))
            .leads += 1;
        if is_trusted_anchor_case(t_spec, f, "is_sgb_anchor")
            && is_verified_finding_status(&f.status)
            && !c.cleared_by_task_id.contains_key(&f.task_id)
            && !(f.task_id.is_empty()
                && sgb_anchor_case
                    .as_ref()
                    .is_some_and(|ex| !jstr(ex, "task_id").is_empty()))
            && reviewed
                .get(f.task_id.as_str())
                .is_none_or(|r| r.id == f.id)
        {
            merge_anchor_case(
                &mut sgb_anchor_case,
                t_opt,
                !f.task_id.is_empty(),
                json!({
                    "task_id": f.task_id,
                    "finding_id": f.id,
                    "scheme_name": sname,
                    "tranche_or_phase": field("tranche_or_phase"),
                    "jurisdiction": jur,
                    "authority": field("authority"),
                    "promise_date": field("promise_date"),
                    "promise_summary": promise_summary,
                    "promise_document_ref": promise_doc_ref,
                    "walkback_date": field("walkback_date"),
                    "walkback_summary": walkback_summary,
                    "walkback_document_ref": walkback_doc_ref,
                    "walkback_mechanism": mech,
                    "retroactive_impact": impact,
                    "promised_metric": field("promised_metric"),
                    "revised_metric": field("revised_metric"),
                    "metric_unit": field("metric_unit"),
                    "affected_group": field("affected_group"),
                    "days_from_promise_to_walkback": scheme_days(f),
                    "source_url": src_url,
                    "secondary_url": sec_url,
                }),
            );
        }
        if top_leads.len() < 25 {
            top_leads.push(json!({
                "finding_id": f.id,
                "title": f.title,
                "scheme_name": sname,
                "scheme_slug": sslug,
                "tranche_or_phase": field("tranche_or_phase"),
                "entity_name": f.entity_name,
                "jurisdiction": jur,
                "jurisdiction_level": jlevel,
                "state_or_ut": st_ut,
                "scheme_category": cat,
                "walkback_mechanism": mech,
                "retroactive_impact": impact,
                "signal_category": jstr(&f.metrics, "signal_category"),
                "promise_date": field("promise_date"),
                "promise_summary": promise_summary,
                "promise_document_ref": promise_doc_ref,
                "walkback_date": field("walkback_date"),
                "walkback_summary": walkback_summary,
                "walkback_document_ref": walkback_doc_ref,
                "days_from_promise_to_walkback": scheme_days(f),
                "promised_metric": field("promised_metric"),
                "revised_metric": field("revised_metric"),
                "metric_unit": field("metric_unit"),
                "affected_group": field("affected_group"),
                // VB2-AWD-M13 / HR-11: Enforce `is_trusted_anchor_case` and verified status on P8 `top_leads`.
                "is_sgb_anchor": is_trusted_anchor_case(t_spec, f, "is_sgb_anchor")
                    && is_verified_finding_status(&f.status),
                "monetary_exposure_inr": f.exposure_inr,
                "flagged_inr_cr": round2(f.exposure_inr / 1e7),
                "source_url": src_url,
                "secondary_url": sec_url,
                "severity": f.severity,
                "status": f.status,
            }));
        }
    }

    let level_out: serde_json::Map<String, Value> = by_level
        .into_iter()
        .map(|(k, b)| {
            (
                k,
                json!({
                    "tasks": b.tasks,
                    "done": b.done,
                    "claimed": b.claimed,
                    "open": b.open,
                    "pct": pct_of(b.done, b.tasks),
                    "leads": b.leads,
                    "cleared": b.cleared,
                    "flagged_inr_cr": round2(b.flagged_inr / 1e7),
                }),
            )
        })
        .collect();
    let mech_out: serde_json::Map<String, Value> = by_mech
        .into_iter()
        .map(|(k, b)| {
            (
                k,
                json!({
                    "tasks": b.tasks,
                    "done": b.done,
                    "leads": b.leads,
                    "cleared": b.cleared,
                    "flagged_inr_cr": round2(b.flagged_inr / 1e7),
                }),
            )
        })
        .collect();
    let cat_out: Vec<Value> = by_cat
        .into_iter()
        .map(|(cat, b)| {
            json!({
                "category": cat,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "cleared": b.cleared,
                "flagged_inr_cr": round2(b.flagged_inr / 1e7),
            })
        })
        .collect();
    let jur_out: Vec<Value> = by_jur
        .into_values()
        .map(|j| {
            json!({
                "jurisdiction": j.jurisdiction,
                "jurisdiction_level": j.level,
                "state_or_ut": j.state_or_ut,
                "tasks": j.tasks,
                "done": j.done,
                "claimed": j.claimed,
                "open": j.open,
                "pct": pct_of(j.done, j.tasks),
                "leads": j.leads,
                "cleared": j.cleared,
                "flagged_inr_cr": round2(j.flagged_inr / 1e7),
            })
        })
        .collect();
    let mut sch_vec: Vec<SchemeAgg> = by_scheme.into_values().collect();
    sch_vec.sort_by(|a, b| {
        b.is_sgb_anchor
            .cmp(&a.is_sgb_anchor)
            .then(b.leads.cmp(&a.leads))
            .then(b.tasks.cmp(&a.tasks))
    });
    // WV-13 & W3-AWD-H21: Return all tracked schemes so State/UT cross-filters never empty out,
    // and emit accurate `multi_state` metadata + stripped cohort title for multi-state schemes.
    let top_schemes: Vec<Value> = sch_vec
        .into_iter()
        .map(|s| {
            let (scheme_name, jurisdiction, jurisdiction_level, state_or_ut) =
                if s.distinct_jurs.len() > 1 {
                    if s.distinct_states_uts.len() > 1 || !s.levels.contains("union") {
                        let n = if !s.distinct_states_uts.is_empty() {
                            s.distinct_states_uts.len()
                        } else {
                            s.distinct_jurs.len()
                        };
                        (
                            canonicalize_p8_multistate_scheme_name(&s.stripped_name_counts),
                            format!("Multi-State ({n} States & UTs)"),
                            "multi_state".to_string(),
                            None,
                        )
                    } else {
                        (
                            canonicalize_p8_multistate_scheme_name(&s.stripped_name_counts),
                            "Union of India".to_string(),
                            "union".to_string(),
                            None,
                        )
                    }
                } else {
                    (s.scheme_name, s.jurisdiction, s.level, s.state_or_ut)
                };
            json!({
                "scheme_name": scheme_name,
                "scheme_slug": s.scheme_slug,
                "jurisdiction": jurisdiction,
                "jurisdiction_level": jurisdiction_level,
                "state_or_ut": state_or_ut,
                "scheme_category": s.category,
                "walkback_mechanism": s.mechanism,
                "retroactive_impact": s.impact,
                "tasks": s.tasks,
                "done": s.done,
                "leads": s.leads,
                "cleared": s.cleared,
                "is_sgb_anchor": s.is_sgb_anchor,
            })
        })
        .collect();

    json!({
        "generated_on": c.generated_on,
        "as_of_date": c.as_of_date,
        "total_tasks": c.tasks.len(),
        "unique_schemes_covered": scheme_set.len(),
        "states_and_uts_covered": state_ut_set.len(),
        "sgb_tasks_count": sgb_tasks_count,
        "cleared_control_tasks_embedded": cleared_controls,
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "flagged_total_inr_cr": round2(flagged_inr / 1e7),
        "by_jurisdiction_level": level_out,
        "by_mechanism": mech_out,
        "by_signal": c.by_signal,
        "by_retroactive_impact": by_impact,
        "by_category": cat_out,
        "jurisdictions": jur_out,
        "top_schemes": top_schemes,
        "sgb_anchor_case": sgb_anchor_case,
        "top_leads": top_leads,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}

#[derive(Default)]
struct P9Agg {
    tasks: i64,
    done: i64,
    claimed: i64,
    open: i64,
    leads: i64,
    cleared: i64,
    not_flawless: i64,
    flawless: i64,
    cancelled_after: i64,
    postponed: i64,
    rescheduled: i64,
    delayed: i64,
    cancelled_before: i64,
    partial_glitch: i64,
    cohort_candidates: HashMap<String, i64>,
}

fn p9_cohort_dedup_key(spec: &Value, task_id: &str, eyear: Option<i64>) -> String {
    if let Some(explicit) = jopt_str(spec, "cohort_dedup_key") {
        let low = explicit.to_ascii_lowercase();
        if !low.is_empty() {
            return low;
        }
    }
    let exam_key = jopt_str(spec, "exam_slug")
        .or_else(|| jopt_str(spec, "exam_name"))
        .map(|s| {
            s.trim()
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect::<String>()
                .trim_matches('-')
                .to_string()
        })
        .unwrap_or_default();
    if exam_key.is_empty() {
        return format!("task:{task_id}");
    }
    let cycle_raw = jstr(spec, "cycle_or_stage").to_ascii_lowercase();
    let cycle_year = cycle_raw
        .split(|c: char| !c.is_ascii_digit())
        .find(|tok| tok.len() == 4 && tok.starts_with("20"));
    let cycle_month = [
        ("january", "january"),
        ("february", "february"),
        ("march", "march"),
        ("april", "april"),
        ("may", "may"),
        ("june", "june"),
        ("july", "july"),
        ("august", "august"),
        ("september", "september"),
        ("october", "october"),
        ("november", "november"),
        ("december", "december"),
        ("jan", "january"),
        ("feb", "february"),
        ("mar", "march"),
        ("apr", "april"),
        ("jun", "june"),
        ("jul", "july"),
        ("aug", "august"),
        ("sep", "september"),
        ("oct", "october"),
        ("nov", "november"),
        ("dec", "december"),
    ]
    .iter()
    .find_map(|(needle, canon)| {
        cycle_raw
            .split(|c: char| !c.is_ascii_alphabetic())
            .any(|w| w == *needle)
            .then_some(*canon)
    });
    let cycle_token = match (cycle_year, cycle_month, eyear) {
        (Some(yr), Some(mon), _) => format!("{yr}-{mon}"),
        (Some(yr), None, _) => format!("{yr}-cycle"),
        (None, Some(mon), Some(yr)) => format!("{yr}-{mon}"),
        (None, None, Some(yr)) => format!("{yr}-cycle"),
        _ => return format!("task:{task_id}"),
    };
    format!("{exam_key}:{cycle_token}")
}

/// Stratify P9 corpus-fallback `sample_leads` across every disruption type and every exam year
/// so clicking top disruption/year filter cards never returns 0 rows (`VF-H03`).
fn stratify_p9_sample_leads(samples: &[Value], cap: usize) -> Vec<Value> {
    if samples.len() <= cap {
        return samples.to_vec();
    }
    let mut picked = vec![false; samples.len()];
    let mut selected_indices: Vec<usize> = Vec::with_capacity(cap);

    let mut seen_years: HashSet<i64> = HashSet::new();
    let mut seen_dtypes: HashSet<String> = HashSet::new();

    // Pass 1: Guarantee at least 2 leads per distinct exam_year present in samples.
    let mut year_order: Vec<i64> = Vec::new();
    for s in samples {
        if let Some(yr) = jopt_i64(s, "exam_year") {
            if seen_years.insert(yr) {
                year_order.push(yr);
            }
        }
    }
    year_order.sort_unstable();
    for pass in 0..2 {
        for &yr in &year_order {
            if selected_indices.len() >= cap {
                break;
            }
            if let Some(idx) = samples
                .iter()
                .enumerate()
                .find_map(|(i, s)| {
                    (!picked[i]
                        && jopt_i64(s, "exam_year") == Some(yr)
                        && (pass > 0 || !seen_dtypes.contains(&jstr(s, "disruption_type"))))
                    .then_some(i)
                })
                .or_else(|| {
                    samples.iter().enumerate().find_map(|(i, s)| {
                        (!picked[i] && jopt_i64(s, "exam_year") == Some(yr)).then_some(i)
                    })
                })
            {
                picked[idx] = true;
                selected_indices.push(idx);
                let dt = jstr(&samples[idx], "disruption_type");
                if !dt.is_empty() {
                    seen_dtypes.insert(dt);
                }
            }
        }
    }

    // Pass 2: Group remaining indices by disruption_type and fill round-robin up to `cap`.
    let mut by_dtype: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, s) in samples.iter().enumerate() {
        if !picked[i] {
            let dt = jopt_str(s, "disruption_type").unwrap_or_else(|| "other".to_string());
            by_dtype.entry(dt).or_default().push(i);
        }
    }
    let priority_order = [
        "cancelled_after_conduct",
        "delayed",
        "partial_reexam_or_glitch",
        "postponed",
        "rescheduled",
        "cancelled_before_conduct",
        "flawless_conduct",
    ];
    let mut dtype_keys: Vec<String> = priority_order
        .iter()
        .map(|s| (*s).to_string())
        .filter(|k| by_dtype.contains_key(k))
        .collect();
    for k in by_dtype.keys() {
        if !dtype_keys.contains(k) {
            dtype_keys.push(k.clone());
        }
    }
    let mut cursors: HashMap<String, usize> = HashMap::new();
    while selected_indices.len() < cap {
        let mut progressed = false;
        for dt in &dtype_keys {
            if selected_indices.len() >= cap {
                break;
            }
            if let Some(list) = by_dtype.get(dt) {
                let cur = cursors.entry(dt.clone()).or_insert(0);
                if *cur < list.len() {
                    let idx = list[*cur];
                    *cur += 1;
                    if !picked[idx] {
                        picked[idx] = true;
                        selected_indices.push(idx);
                        progressed = true;
                    }
                }
            }
        }
        if !progressed {
            break;
        }
    }

    selected_indices
        .into_iter()
        .map(|i| samples[i].clone())
        .collect()
}

impl P9Agg {
    fn record_task(&mut self, status: &str, dtype: &str, cohort_key: &str, candidates: i64) {
        self.tasks += 1;
        match status {
            "completed" => self.done += 1,
            "claimed" => self.claimed += 1,
            _ => self.open += 1,
        }
        let clamped = candidates.clamp(0, MAX_EXAM_CANDIDATES);
        if clamped > 0 {
            let entry = self
                .cohort_candidates
                .entry(cohort_key.to_string())
                .or_insert(0);
            if clamped > *entry {
                *entry = clamped;
            }
        }
        match dtype {
            "flawless_conduct" => self.flawless += 1,
            "cancelled_after_conduct" => {
                self.not_flawless += 1;
                self.cancelled_after += 1;
            }
            "postponed" => {
                self.not_flawless += 1;
                self.postponed += 1;
            }
            "rescheduled" => {
                self.not_flawless += 1;
                self.rescheduled += 1;
            }
            "delayed" => {
                self.not_flawless += 1;
                self.delayed += 1;
            }
            "cancelled_before_conduct" => {
                self.not_flawless += 1;
                self.cancelled_before += 1;
            }
            "partial_reexam_or_glitch" => {
                self.not_flawless += 1;
                self.partial_glitch += 1;
            }
            _ => self.not_flawless += 1,
        }
    }

    fn affected_candidates_total(&self) -> i64 {
        self.cohort_candidates
            .values()
            .copied()
            .fold(0i64, |acc, v| acc.saturating_add(v))
    }
}

fn reviewed_status_rank(status: &str) -> u8 {
    match status {
        "corrected" | "official_response_logged" | "rti_filed" => 2,
        "verified" => 1,
        _ => 0,
    }
}

fn prefers_reviewed_finding(candidate: &FindingRecord, current: &FindingRecord) -> bool {
    (
        reviewed_status_rank(&candidate.status),
        candidate.created_at.as_str(),
        candidate.id.as_str(),
    ) > (
        reviewed_status_rank(&current.status),
        current.created_at.as_str(),
        current.id.as_str(),
    )
}

fn reviewed_findings_by_task(c: &LoadedVisualCorpus) -> HashMap<&str, &FindingRecord> {
    // Prefer curated editorial/post-verification statuses (`corrected`,
    // `official_response_logged`, `rti_filed`) over `verified`, then newest
    // `created_at` and highest `id`, completely independent of exposure ordering.
    let mut reviewed: HashMap<&str, &FindingRecord> = HashMap::new();
    for f in &c.active_findings {
        if !f.task_id.is_empty() && is_verified_finding_status(&f.status) {
            reviewed
                .entry(f.task_id.as_str())
                .and_modify(|current| {
                    if prefers_reviewed_finding(f, current) {
                        *current = f;
                    }
                })
                .or_insert(f);
        }
    }
    reviewed
}

struct ExamMeasures {
    candidates: Option<i64>,
    basis: Option<String>,
    delay: Option<i64>,
    notice_date: Option<String>,
}

impl ExamMeasures {
    fn read(spec: &Value, finding: Option<&FindingRecord>, cleared: bool) -> Self {
        // Explicit catalog withdrawals beat stale findings. Only reviewed
        // figures may fill an omitted field. A failed documentary count
        // check also vetoes the original claim and its descriptive text.
        let metrics = finding
            .filter(|f| is_verified_finding_status(&f.status))
            .map(|f| &f.metrics)
            .unwrap_or(&Value::Null);
        let integer = |key: &str, max| {
            aiwatchdogs_core::numbers::to_int_opt(spec.get(key).or_else(|| metrics.get(key)))
                .filter(|n| (0..=max).contains(n))
        };
        let rejected = metrics
            .get("affected_candidates_count_verified")
            .is_some_and(|v| v.as_bool() != Some(true))
            || metrics
                .get("affected_candidates_count")
                .is_some_and(Value::is_null);
        let candidates = if cleared || rejected {
            None
        } else {
            integer("affected_candidates_count", MAX_EXAM_CANDIDATES)
        };
        let basis = candidates.and_then(|_| {
            if spec.get("affected_candidates_count").is_some() {
                jopt_str(spec, "affected_candidates_basis")
            } else {
                jopt_str(metrics, "affected_candidates_basis")
            }
        });
        let delay = if cleared {
            None
        } else {
            integer("delay_days", MAX_EXAM_DELAY_DAYS)
        };
        let notice_date = spec
            .get("notice_date")
            .or_else(|| metrics.get("notice_date"))
            .and_then(Value::as_str)
            .and_then(|s| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
            .map(|d| d.to_string());
        Self {
            candidates,
            basis,
            delay,
            notice_date,
        }
    }
}

// A coverage file can outlive the task it describes. Only preview a
// linked example while its assignment is still public and unresolved.
fn p9_preview(c: &LoadedVisualCorpus, sample: &Value) -> Option<Value> {
    if !sample.is_object() || !sample["finding_id"].is_null() {
        return None;
    }
    let Some(id) = sample.get("task_id") else {
        // Early coverage files contain illustrative rows without task IDs.
        return Some(sample.clone());
    };
    let id = id.as_str()?.trim();
    let index = c
        .task_by_id
        .get(id)
        .or_else(|| c.task_by_id.get(&aiwatchdogs_projects::project_task_id(id)))?;
    let task = c.tasks.get(*index)?;
    if c.cleared_by_task_id.contains_key(&task.id) || task.status == "unevaluable" {
        return None;
    }
    let spec = extract_task_ctx(&task.payload, "auditing_government_exams");
    if spec["disruption_type"] == "flawless_conduct"
        || [
            "case_key",
            "exam_slug",
            "scheduled_date",
            "actual_or_event_date",
            "disruption_type",
            "disruption_reason_category",
        ]
        .iter()
        .any(|k| {
            sample
                .get(*k)
                .zip(spec.get(*k))
                .is_some_and(|(a, b)| a != b)
        })
    {
        return None;
    }
    let mut row = sample.clone();
    let measures = ExamMeasures::read(spec, None, false);
    if row["delay_days"] != json!(measures.delay)
        || row["affected_candidates_count"] != json!(measures.candidates)
    {
        // A catalog correction invalidates the score computed for the old inputs.
        row["severity"] = Value::Null;
    }
    row["delay_days"] = json!(measures.delay);
    row["notice_date"] = json!(measures.notice_date);
    row["affected_candidates_count"] = json!(measures.candidates);
    row["affected_candidates_basis"] = json!(measures.basis);
    row["status"] = json!("corpus_queued");
    for (field, key) in [
        ("source_url", "retrieval_url"),
        ("secondary_url", "secondary_url"),
        ("portal_url", "source_landing_page"),
    ] {
        let url = sanitize_visual_url(jopt_str(&task.payload, key));
        if let Some(previous) = jopt_str(sample, field) {
            if Some(&previous) != url.as_ref() {
                return None;
            }
        }
        row[field] = json!(url);
    }
    Some(row)
}

fn build_p9_visual(c: &LoadedVisualCorpus) -> Value {
    let mut exams_set = HashSet::new();
    let mut auth_set = HashSet::new();
    let mut docs_set = HashSet::new();
    let mut state_set = HashSet::new();
    let mut auth_name_to_key: HashMap<String, String> = HashMap::new();
    let mut completed_tasks = 0i64;
    let mut headline = P9Agg::default();
    let mut cohort_primary_dtype: HashMap<String, (u8, String)> = HashMap::new();
    let mut by_disruption: BTreeMap<String, P9Agg> = BTreeMap::new();
    let mut by_level: BTreeMap<String, P9Agg> = BTreeMap::new();
    let mut by_auth_type: BTreeMap<String, P9Agg> = BTreeMap::new();
    let mut by_exam_cat: BTreeMap<String, P9Agg> = BTreeMap::new();
    let mut by_year: BTreeMap<i64, P9Agg> = BTreeMap::new();
    let mut by_reason: BTreeMap<String, P9Agg> = BTreeMap::new();
    #[derive(Default)]
    struct P9AuthAgg {
        first_auth: String,
        first_atype: String,
        first_jur: String,
        first_level: String,
        distinct_jurs: BTreeSet<String>,
        distinct_states_uts: BTreeSet<String>,
        levels: BTreeSet<String>,
        union_tasks: i64,
        name_counts: BTreeMap<String, i64>,
        union_name_counts: BTreeMap<String, i64>,
        atype_counts: BTreeMap<String, i64>,
        state_partner_name_hits: i64,
        agg: P9Agg,
    }

    let mut by_jur: BTreeMap<String, (String, Option<String>, P9Agg)> = BTreeMap::new();
    let mut by_auth: BTreeMap<String, P9AuthAgg> = BTreeMap::new();
    let mut anchor_candidates: Vec<P9AnchorCandidate> = Vec::new();
    let mut min_date: Option<String> = None;
    let mut max_date: Option<String> = None;

    let resolve_auth_key =
        |auth_name_to_key: &mut HashMap<String, String>, raw_key: &str, auth: &str| -> String {
            let canon = canonicalize_p9_authority_key(raw_key, auth);
            let norm_name = auth.trim().to_ascii_lowercase();
            if !norm_name.is_empty() {
                if let Some(existing) = auth_name_to_key.get(&norm_name) {
                    return existing.clone();
                }
                if !canon.is_empty() {
                    auth_name_to_key.insert(norm_name, canon.clone());
                }
            }
            canon
        };

    let reviewed = reviewed_findings_by_task(c);
    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "auditing_government_exams");
        let eslug = jopt_str(spec, "exam_slug").unwrap_or_else(|| jstr(spec, "exam_name"));
        if !eslug.is_empty() {
            exams_set.insert(eslug);
        }
        if let Some(doc) = jopt_str(&t.payload, "expected_sha256")
            .or_else(|| jopt_str(&t.payload, "retrieval_url"))
            .or_else(|| jopt_str(spec, "schedule_document_ref"))
        {
            docs_set.insert(doc);
        }
        // W3-AWD-M15: Include secondary SHA-256-pinned documents in unique_documents_count.
        if let Some(sec_doc) = jopt_str(&t.payload, "secondary_expected_sha256") {
            docs_set.insert(sec_doc);
        }
        let auth = jopt_str(spec, "authority").unwrap_or_else(|| "Authority".to_string());
        let raw_akey = jopt_str(spec, "authority_key").unwrap_or_default();
        let akey = resolve_auth_key(&mut auth_name_to_key, &raw_akey, &auth);
        auth_set.insert(akey.clone());
        let st_ut = jopt_str(spec, "state_or_ut");
        if let Some(ref s) = st_ut {
            state_set.insert(s.clone());
        }
        let jur = jopt_str(spec, "jurisdiction").unwrap_or_else(|| "Union of India".to_string());
        let jlevel = jopt_str(spec, "jurisdiction_level").unwrap_or_else(|| "union".to_string());
        let atype = jopt_str(spec, "authority_type")
            .unwrap_or_else(|| "central_testing_agency".to_string());
        let ecat =
            jopt_str(spec, "exam_category").unwrap_or_else(|| "board_and_other_public".to_string());
        // WV-17 / VB2-AWD-M14 (HR-12): Reconcile live verdicts into headline & breakdowns ONLY
        // when the finding is verified (or cleared) AND uses a canonical bucket key, so unverified
        // `peer_review`/`raw_lead` findings cannot distort headline disruption metrics or inject
        // arbitrary breakdown buckets.
        let verified_active_f = reviewed.get(t.id.as_str()).copied();
        let cleared_f = c
            .cleared_by_task_id
            .get(&t.id)
            .and_then(|&idx| c.cleared_findings.get(idx));
        // W3-AWD-H01 / VB2-AWD-M14: Prefer curated manifest `disruption_type` and
        // `disruption_reason_category` when not cleared (falling back to verified finding metrics
        // only when the manifest omits them), so stale pre-correction findings never drift the scorecard.
        let dtype = if let Some(cf) = cleared_f {
            jopt_str(&cf.metrics, "disruption_type")
                .and_then(|s| canonical_p9_disruption_type(&s).map(ToString::to_string))
                .unwrap_or_else(|| "flawless_conduct".to_string())
        } else {
            jopt_str(spec, "disruption_type")
                .and_then(|s| canonical_p9_disruption_type(&s).map(ToString::to_string))
                .or_else(|| {
                    verified_active_f
                        .and_then(|f| jopt_str(&f.metrics, "disruption_type"))
                        .and_then(|s| canonical_p9_disruption_type(&s).map(ToString::to_string))
                })
                .or_else(|| jopt_str(spec, "disruption_type"))
                .unwrap_or_else(|| "delayed".to_string())
        };
        let rcat = jopt_str(spec, "disruption_reason_category")
            .and_then(|s| canonical_p9_reason_category(&s).map(ToString::to_string))
            .or_else(|| {
                verified_active_f
                    .and_then(|f| jopt_str(&f.metrics, "disruption_reason_category"))
                    .and_then(|s| canonical_p9_reason_category(&s).map(ToString::to_string))
            })
            .or_else(|| jopt_str(spec, "disruption_reason_category"))
            .unwrap_or_else(|| "administrative_or_logistical".to_string());
        // HD-16: Do not fabricate exam_year = 2024 when absent; omit missing year from by_year.
        let eyear = jopt_i64(spec, "exam_year").or_else(|| {
            jopt_str(spec, "scheduled_date")
                .or_else(|| jopt_str(spec, "actual_or_event_date"))
                .and_then(|d| d.get(0..4).and_then(|s| s.parse::<i64>().ok()))
        });
        let is_cleared = cleared_f.is_some();
        let measures = ExamMeasures::read(
            spec,
            verified_active_f,
            is_cleared || dtype == "flawless_conduct",
        );
        let cand = measures.candidates.unwrap_or(0);
        let cohort_key = p9_cohort_dedup_key(spec, &t.id, eyear);
        if cand > 0 {
            let rank = p9_disruption_severity_rank(&dtype);
            cohort_primary_dtype
                .entry(cohort_key.clone())
                .and_modify(|cur| {
                    if rank > cur.0 || (rank == cur.0 && dtype < cur.1) {
                        *cur = (rank, dtype.clone());
                    }
                })
                .or_insert_with(|| (rank, dtype.clone()));
        }
        if t.status == "completed" {
            completed_tasks += 1;
        }
        for d in [
            jopt_str(spec, "scheduled_date"),
            jopt_str(spec, "actual_or_event_date"),
        ]
        .into_iter()
        .flatten()
        {
            if min_date.as_ref().is_none_or(|m| d < *m) {
                min_date = Some(d.clone());
            }
            if max_date.as_ref().is_none_or(|m| d > *m) {
                max_date = Some(d);
            }
        }

        headline.record_task(&t.status, &dtype, &cohort_key, cand);
        if is_cleared {
            headline.cleared += 1;
        }
        let d_agg = by_disruption.entry(dtype.clone()).or_default();
        d_agg.record_task(&t.status, &dtype, &cohort_key, cand);
        if is_cleared {
            d_agg.cleared += 1;
        }
        let l_agg = by_level.entry(jlevel.clone()).or_default();
        l_agg.record_task(&t.status, &dtype, &cohort_key, cand);
        if is_cleared {
            l_agg.cleared += 1;
        }
        let at_agg = by_auth_type.entry(atype.clone()).or_default();
        at_agg.record_task(&t.status, &dtype, &cohort_key, cand);
        if is_cleared {
            at_agg.cleared += 1;
        }
        let ec_agg = by_exam_cat.entry(ecat.clone()).or_default();
        ec_agg.record_task(&t.status, &dtype, &cohort_key, cand);
        if is_cleared {
            ec_agg.cleared += 1;
        }
        if let Some(yr) = eyear {
            let y_agg = by_year.entry(yr).or_default();
            y_agg.record_task(&t.status, &dtype, &cohort_key, cand);
            if is_cleared {
                y_agg.cleared += 1;
            }
        }
        let r_agg = by_reason.entry(rcat.clone()).or_default();
        r_agg.record_task(&t.status, &dtype, &cohort_key, cand);
        if is_cleared {
            r_agg.cleared += 1;
        }
        let j_agg = &mut by_jur
            .entry(jur.clone())
            .or_insert_with(|| (jlevel.clone(), st_ut.clone(), P9Agg::default()))
            .2;
        j_agg.record_task(&t.status, &dtype, &cohort_key, cand);
        if is_cleared {
            j_agg.cleared += 1;
        }
        let a_entry = by_auth.entry(akey.clone()).or_insert_with(|| P9AuthAgg {
            first_auth: auth.clone(),
            first_atype: atype.clone(),
            first_jur: jur.clone(),
            first_level: jlevel.clone(),
            ..Default::default()
        });
        a_entry.distinct_jurs.insert(jur.clone());
        let jlevel_low = jlevel.to_ascii_lowercase();
        a_entry.levels.insert(jlevel_low.clone());
        if jlevel_low == "union" {
            a_entry.union_tasks += 1;
            *a_entry.union_name_counts.entry(auth.clone()).or_insert(0) += 1;
        }
        if let Some(ref s) = st_ut {
            a_entry.distinct_states_uts.insert(s.clone());
        } else if let Some(rest) = jur
            .strip_prefix("State:")
            .or_else(|| jur.strip_prefix("UT:"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            a_entry.distinct_states_uts.insert(rest.to_string());
        }
        *a_entry.name_counts.entry(auth.clone()).or_insert(0) += 1;
        *a_entry.atype_counts.entry(atype.clone()).or_insert(0) += 1;
        if auth.contains("Counselling Authority")
            || (auth.contains('&')
                && st_ut
                    .as_deref()
                    .is_some_and(|st| !st.is_empty() && auth.contains(st)))
        {
            a_entry.state_partner_name_hits += 1;
        }
        a_entry
            .agg
            .record_task(&t.status, &dtype, &cohort_key, cand);
        if is_cleared {
            a_entry.agg.cleared += 1;
        }

        // W3-AWD-H22: Collect ALL `is_anchor_case` candidates first, then deterministically rank
        // & select top 12 instead of latching the first 12 alphabetically by `t.id ASC`.
        if jbool(spec, "is_anchor_case") {
            let card = json!({
                "task_id": t.id,
                "case_key": jstr(spec, "case_key"),
                "finding_id": cleared_f.or(verified_active_f).map(|f| f.id.as_str()),
                "exam_name": jstr(spec, "exam_name"),
                "exam_slug": jopt_str(spec, "exam_slug"),
                "cycle_or_stage": jopt_str(spec, "cycle_or_stage"),
                "exam_year": eyear,
                "jurisdiction": jur,
                "jurisdiction_level": jlevel,
                "state_or_ut": st_ut,
                "authority": auth,
                "authority_key": akey,
                "authority_type": atype,
                "exam_category": ecat,
                "scheduled_date": jopt_str(spec, "scheduled_date"),
                "actual_or_event_date": jopt_str(spec, "actual_or_event_date"),
                "delay_days": measures.delay,
                "notice_date": measures.notice_date,
                "disruption_type": dtype,
                "disruption_reason_category": rcat,
                "students_took_exam_before_cancellation": jbool(spec, "students_took_exam_before_cancellation"),
                "schedule_summary": jstr(spec, "schedule_summary"),
                "schedule_document_ref": jopt_str(spec, "schedule_document_ref"),
                "outcome_summary": jstr(spec, "outcome_summary"),
                "outcome_document_ref": jopt_str(spec, "outcome_document_ref"),
                "affected_candidates_count": measures.candidates,
                "affected_candidates_basis": measures.basis,
                "statutory_anchor": jopt_str(spec, "statutory_anchor"),
                "source_url": sanitize_visual_url(jopt_str(&t.payload, "retrieval_url")),
                "secondary_url": sanitize_visual_url(jopt_str(&t.payload, "secondary_url")),
                "severity": verified_active_f.filter(|_| !is_cleared).map(|f| f.severity.as_str()),
            });
            anchor_candidates.push(P9AnchorCandidate {
                severity_rank: p9_disruption_severity_rank(&dtype),
                candidates: cand,
                tier_rank: p9_tier_priority(&jlevel),
                jlevel,
                state_or_ut: st_ut,
                task_id: t.id.clone(),
                card,
            });
        }
    }

    // WV-15: Attribute orphan cleared findings not linked to a visible task row.
    for cf in &c.cleared_findings {
        if c.task_by_id.contains_key(&cf.task_id) {
            continue;
        }
        let dtype = jopt_str(&cf.metrics, "disruption_type")
            .unwrap_or_else(|| "flawless_conduct".to_string());
        let jlevel = jstr(&cf.metrics, "jurisdiction_level");
        let jur = jopt_str(&cf.metrics, "jurisdiction").unwrap_or_else(|| cf.jurisdiction.clone());
        let auth = jopt_str(&cf.metrics, "authority").unwrap_or_else(|| cf.entity_name.clone());
        let raw_akey = jstr(&cf.metrics, "authority_key");
        let akey = resolve_auth_key(&mut auth_name_to_key, &raw_akey, &auth);
        if let Some(a) = by_disruption.get_mut(&dtype) {
            a.cleared += 1;
        }
        if let Some(a) = by_level.get_mut(&jlevel) {
            a.cleared += 1;
        }
        if let Some(j) = by_jur.get_mut(&jur) {
            j.2.cleared += 1;
        }
        if let Some(a) = by_auth.get_mut(&akey) {
            a.agg.cleared += 1;
        }
    }

    let mut leads = Vec::new();
    for f in &c.active_findings {
        let t_opt = task_for_finding(c, f);
        let t_spec = t_opt
            .map(|t| extract_task_ctx(&t.payload, "auditing_government_exams"))
            .unwrap_or(&Value::Null);
        // W3-AWD-H01 / VB2-AWD-L05 / HR-12: Prefer curated manifest `disruption_type` and
        // `disruption_reason_category`, falling back to verified finding metrics only when omitted.
        let is_verified_f = is_verified_finding_status(&f.status);
        let dtype = jopt_str(t_spec, "disruption_type")
            .and_then(|s| canonical_p9_disruption_type(&s).map(ToString::to_string))
            .or_else(|| {
                is_verified_f
                    .then(|| {
                        jopt_str(&f.metrics, "disruption_type")
                            .and_then(|s| canonical_p9_disruption_type(&s).map(ToString::to_string))
                    })
                    .flatten()
            })
            .or_else(|| jopt_str(t_spec, "disruption_type"))
            .unwrap_or_else(|| "delayed".to_string());
        let jlevel = jopt_str(&f.metrics, "jurisdiction_level")
            .or_else(|| jopt_str(t_spec, "jurisdiction_level"))
            .unwrap_or_else(|| "union".to_string());
        let atype = jopt_str(&f.metrics, "authority_type")
            .or_else(|| jopt_str(t_spec, "authority_type"))
            .unwrap_or_else(|| "central_testing_agency".to_string());
        let ecat = jopt_str(&f.metrics, "exam_category")
            .or_else(|| jopt_str(t_spec, "exam_category"))
            .unwrap_or_else(|| "board_and_other_public".to_string());
        let rcat = jopt_str(t_spec, "disruption_reason_category")
            .and_then(|s| canonical_p9_reason_category(&s).map(ToString::to_string))
            .or_else(|| {
                is_verified_f
                    .then(|| {
                        jopt_str(&f.metrics, "disruption_reason_category")
                            .and_then(|s| canonical_p9_reason_category(&s).map(ToString::to_string))
                    })
                    .flatten()
            })
            .or_else(|| jopt_str(t_spec, "disruption_reason_category"))
            .unwrap_or_else(|| "administrative_or_logistical".to_string());
        let eyear = jopt_i64(&f.metrics, "exam_year")
            .or_else(|| jopt_i64(t_spec, "exam_year"))
            .or_else(|| {
                jopt_str(&f.metrics, "scheduled_date")
                    .or_else(|| jopt_str(t_spec, "scheduled_date"))
                    .and_then(|d| d.get(0..4).and_then(|s| s.parse::<i64>().ok()))
            });
        let jur = jopt_str(&f.metrics, "jurisdiction")
            .or_else(|| jopt_str(t_spec, "jurisdiction"))
            .unwrap_or_else(|| f.jurisdiction.clone());
        let auth = jopt_str(&f.metrics, "authority")
            .or_else(|| jopt_str(t_spec, "authority"))
            .unwrap_or_else(|| f.entity_name.clone());
        let raw_akey =
            jopt_str(&f.metrics, "authority_key").unwrap_or_else(|| jstr(t_spec, "authority_key"));
        let akey = resolve_auth_key(&mut auth_name_to_key, &raw_akey, &auth);
        let (src_url, sec_url) = finding_source_urls(c, f);

        if let Some(a) = by_disruption.get_mut(&dtype) {
            a.leads += 1;
        }
        if let Some(a) = by_level.get_mut(&jlevel) {
            a.leads += 1;
        }
        if let Some(a) = by_auth_type.get_mut(&atype) {
            a.leads += 1;
        }
        if let Some(a) = by_exam_cat.get_mut(&ecat) {
            a.leads += 1;
        }
        if let Some(yr) = eyear {
            if let Some(a) = by_year.get_mut(&yr) {
                a.leads += 1;
            }
        }
        if let Some(a) = by_reason.get_mut(&rcat) {
            a.leads += 1;
        }
        if let Some(j) = by_jur.get_mut(&jur) {
            j.2.leads += 1;
        }
        if let Some(a) = by_auth.get_mut(&akey) {
            a.agg.leads += 1;
        }

        let measures = ExamMeasures::read(
            t_spec,
            Some(f),
            c.cleared_by_task_id.contains_key(&f.task_id) || dtype == "flawless_conduct",
        );
        leads.push(json!({
            "finding_id": f.id,
            "task_id": f.task_id,
            "case_key": jopt_str(&f.metrics, "case_key").unwrap_or_else(|| jstr(t_spec, "case_key")),
            "title": f.title,
            "exam_name": jopt_str(&f.metrics, "exam_name").unwrap_or_else(|| jstr(t_spec, "exam_name")),
            "exam_slug": jopt_str(&f.metrics, "exam_slug").or_else(|| jopt_str(t_spec, "exam_slug")),
            "cycle_or_stage": jopt_str(&f.metrics, "cycle_or_stage").or_else(|| jopt_str(t_spec, "cycle_or_stage")),
            "exam_year": eyear,
            "jurisdiction": jur,
            "jurisdiction_level": jlevel,
            "state_or_ut": jopt_str(&f.metrics, "state_or_ut").or_else(|| jopt_str(t_spec, "state_or_ut")),
            "authority": auth,
            "authority_key": akey,
            "authority_type": atype,
            "exam_category": ecat,
            "scheduled_date": jopt_str(&f.metrics, "scheduled_date").or_else(|| jopt_str(t_spec, "scheduled_date")),
            "actual_or_event_date": jopt_str(&f.metrics, "actual_or_event_date").or_else(|| jopt_str(t_spec, "actual_or_event_date")),
            "delay_days": measures.delay,
            "notice_date": measures.notice_date,
            "disruption_type": dtype,
            "disruption_reason_category": rcat,
            "signal_category": jstr(&f.metrics, "signal_category"),
            "rule_triggered": f.rule_triggered,
            // VB2-AWD-L05 / HR-15: Fall back to `t_spec` when finding metrics omit boolean flag.
            "students_took_exam_before_cancellation": f
                .metrics
                .get("students_took_exam_before_cancellation")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| jbool(t_spec, "students_took_exam_before_cancellation")),
            "schedule_summary": jopt_str(&f.metrics, "schedule_summary").or_else(|| jopt_str(t_spec, "schedule_summary")),
            "schedule_document_ref": jopt_str(&f.metrics, "schedule_document_ref").or_else(|| jopt_str(t_spec, "schedule_document_ref")),
            "outcome_summary": jopt_str(&f.metrics, "outcome_summary").or_else(|| jopt_str(t_spec, "outcome_summary")),
            "outcome_document_ref": jopt_str(&f.metrics, "outcome_document_ref").or_else(|| jopt_str(t_spec, "outcome_document_ref")),
            "affected_candidates_count": measures.candidates,
            "affected_candidates_basis": measures.basis,
            "statutory_anchor": jopt_str(&f.metrics, "statutory_anchor").or_else(|| jopt_str(t_spec, "statutory_anchor")),
            "source_url": src_url,
            "secondary_url": sec_url,
            "is_anchor_case": is_trusted_anchor_case(t_spec, f, "is_anchor_case"),
            "severity": f.severity,
            "status": f.status,
        }));
    }

    // WV-17 & VF-H03: Stratify live leads (>50) and corpus_fallback sample_leads across all
    // disruption types and years so minority types/years are always represented in the 50-row cap.
    let leads_source = if c.active_findings.is_empty() {
        "corpus_fallback"
    } else {
        "live"
    };
    let mut sample_leads_total = c.active_findings.len();
    if leads.len() > 50 {
        leads = stratify_p9_sample_leads(&leads, 50);
    } else if leads.is_empty() {
        if let Some(samples) = c
            .coverage
            .as_ref()
            .and_then(|cov| cov.get("sample_leads"))
            .and_then(Value::as_array)
        {
            let visible: Vec<_> = samples
                .iter()
                .filter_map(|row| p9_preview(c, row))
                .collect();
            sample_leads_total = visible.len();
            leads = stratify_p9_sample_leads(&visible, 50);
        }
    }
    let hook = c
        .coverage
        .as_ref()
        .and_then(|cov| jopt_str(cov, "hook"))
        .unwrap_or_else(|| {
            format!(
                "Out of {} Indian government exams audited, {} were disrupted.",
                headline.tasks, headline.not_flawless
            )
        });

    let years_nums: Vec<i64> = by_year.keys().copied().collect();
    let cov_window = c.coverage.as_ref().and_then(|cov| cov.get("audit_window"));
    let window_label = cov_window
        .and_then(|w| jopt_str(w, "label"))
        .filter(|l| !l.eq_ignore_ascii_case("audit window"))
        .unwrap_or_else(|| {
            format_p9_audit_window_label(min_date.as_deref(), max_date.as_deref(), &years_nums)
        });
    let audit_window = json!({
        "start_date": min_date
            .or_else(|| cov_window.and_then(|w| jopt_str(w, "start_date")))
            .unwrap_or_default(),
        "end_date": max_date
            .or_else(|| cov_window.and_then(|w| jopt_str(w, "end_date")))
            .unwrap_or_default(),
        "years": years_nums,
        "label": window_label,
    });
    let unique_documents_count = if !docs_set.is_empty() {
        docs_set.len() as i64
    } else {
        c.coverage
            .as_ref()
            .and_then(|cov| jopt_i64(cov, "unique_documents_count"))
            .unwrap_or(0)
    };
    let dry_run_summary = c
        .coverage
        .as_ref()
        .and_then(|cov| cov.get("dry_run_summary"))
        .cloned()
        .unwrap_or(Value::Null);
    let headline_counts = json!({
        "total_audited": headline.tasks,
        "not_flawless_count": headline.not_flawless,
        "flawless_count": headline.flawless,
        "not_flawless_rate_pct": pct_of(headline.not_flawless, headline.tasks),
        "flawless_rate_pct": pct_of(headline.flawless, headline.tasks),
        "cancelled_after_conduct": headline.cancelled_after,
        "postponed": headline.postponed,
        "rescheduled": headline.rescheduled,
        "delayed": headline.delayed,
        "cancelled_before_conduct": headline.cancelled_before,
        "partial_reexam_or_glitch": headline.partial_glitch,
        "documented_affected_candidates_total": headline.affected_candidates_total(),
    });
    // VF-W2-M10 alignment: Attribute each deduplicated cohort's candidates once to its highest-
    // severity disruption type so `sum(by_disruption_type[*].documented_affected_candidates)`
    // equals `headline_counts.documented_affected_candidates_total` identically to `coverage.json`.
    let mut primary_disruption_cands: HashMap<String, i64> = HashMap::new();
    for (cohort_key, &max_cand) in &headline.cohort_candidates {
        if let Some((_, primary_dt)) = cohort_primary_dtype.get(cohort_key) {
            let entry = primary_disruption_cands
                .entry(primary_dt.clone())
                .or_insert(0);
            *entry = entry.saturating_add(max_cand);
        }
    }
    let disruption_out: serde_json::Map<String, Value> = by_disruption
        .into_iter()
        .map(|(k, b)| {
            let attributed_cands = primary_disruption_cands.get(&k).copied().unwrap_or(0);
            (
                k.clone(),
                json!({
                    "disruption_type": k,
                    "tasks": b.tasks,
                    "done": b.done,
                    "leads": b.leads,
                    "cleared": b.cleared,
                    "pct": pct_of(b.tasks, headline.tasks),
                    "documented_affected_candidates": attributed_cands,
                }),
            )
        })
        .collect();
    let level_out: serde_json::Map<String, Value> = by_level
        .into_iter()
        .map(|(k, b)| {
            (
                k,
                json!({
                    "tasks": b.tasks,
                    "done": b.done,
                    "claimed": b.claimed,
                    "open": b.open,
                    "pct": pct_of(b.done, b.tasks),
                    "leads": b.leads,
                    "cleared": b.cleared,
                    "not_flawless": b.not_flawless,
                    "flawless": b.flawless,
                    "cancelled_after_conduct": b.cancelled_after,
                }),
            )
        })
        .collect();
    let auth_types_out: Vec<Value> = by_auth_type
        .into_iter()
        .map(|(k, b)| {
            json!({
                "authority_type": k,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "not_flawless": b.not_flawless,
                "flawless": b.flawless,
                "cancelled_after_conduct": b.cancelled_after,
            })
        })
        .collect();
    let exam_cats_out: Vec<Value> = by_exam_cat
        .into_iter()
        .map(|(k, b)| {
            json!({
                "exam_category": k,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "not_flawless": b.not_flawless,
                "flawless": b.flawless,
                "cancelled_after_conduct": b.cancelled_after,
            })
        })
        .collect();
    let years_out: Vec<Value> = by_year
        .into_iter()
        .map(|(yr, b)| {
            json!({
                "year": yr,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "not_flawless": b.not_flawless,
                "flawless": b.flawless,
                "cancelled_after_conduct": b.cancelled_after,
                "postponed": b.postponed,
                "rescheduled": b.rescheduled,
                "delayed": b.delayed,
                "cancelled_before_conduct": b.cancelled_before,
                "partial_reexam_or_glitch": b.partial_glitch,
            })
        })
        .collect();
    let reasons_out: Vec<Value> = by_reason
        .into_iter()
        .map(|(k, b)| json!({ "reason_category": k, "tasks": b.tasks, "leads": b.leads }))
        .collect();
    let jurisdictions_out: Vec<Value> = by_jur
        .into_iter()
        .map(|(jur, (level, st, b))| {
            json!({
                "jurisdiction": jur,
                "jurisdiction_level": level,
                "state_or_ut": st,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "cleared": b.cleared,
                "not_flawless": b.not_flawless,
                "flawless": b.flawless,
                "cancelled_after_conduct": b.cancelled_after,
                "postponed": b.postponed,
                "rescheduled": b.rescheduled,
                "delayed": b.delayed,
                "cancelled_before_conduct": b.cancelled_before,
                "partial_reexam_or_glitch": b.partial_glitch,
                "not_flawless_rate_pct": pct_of(b.not_flawless, b.tasks),
                "documented_affected_candidates": b.affected_candidates_total(),
            })
        })
        .collect();
    let anchor_cases = select_p9_anchor_cases(anchor_candidates, 12);

    // WV-17, WV-13 & W3-AWD-H20: Rank authorities by not_flawless DESC (matching UI caption),
    // promote Union / central agencies spanning multiple jurisdictions to `"Union of India"` /
    // `"union"` with their canonical name, and label multi-state partnerships (`marb-nmc`) as
    // `"Multi-State (N States & UTs)"` / `"multi_state"`.
    let pick_best_name = |counts: &BTreeMap<String, i64>, fallback: &str| -> String {
        counts
            .iter()
            .max_by(|a, b| {
                a.1.cmp(b.1)
                    .then_with(|| b.0.len().cmp(&a.0.len()))
                    .then_with(|| b.0.cmp(a.0))
            })
            .map(|(k, _)| k.clone())
            .unwrap_or_else(|| fallback.to_string())
    };
    let mut auth_vec: Vec<(String, P9AuthAgg)> = by_auth.into_iter().collect();
    auth_vec.sort_by(|a, b| {
        b.1.agg
            .not_flawless
            .cmp(&a.1.agg.not_flawless)
            .then(b.1.agg.leads.cmp(&a.1.agg.leads))
            .then(b.1.agg.tasks.cmp(&a.1.agg.tasks))
            .then(a.0.cmp(&b.0))
    });
    let top_authorities: Vec<Value> = auth_vec
        .into_iter()
        .map(|(akey, a)| {
            let (auth, atype, jur, level) = if a.distinct_jurs.len() > 1 {
                let best_central_atype = a
                    .atype_counts
                    .iter()
                    .filter(|(k, _)| is_central_p9_authority_type(k))
                    .max_by(|x, y| x.1.cmp(y.1).then_with(|| y.0.cmp(x.0)))
                    .map(|(k, _)| k.clone());
                let best_atype = best_central_atype.clone().unwrap_or_else(|| {
                    a.atype_counts
                        .iter()
                        .max_by(|x, y| x.1.cmp(y.1).then_with(|| y.0.cmp(x.0)))
                        .map(|(k, _)| k.clone())
                        .unwrap_or_else(|| a.first_atype.clone())
                });
                let is_multistate_partnership = (a.distinct_states_uts.len() > 1
                    && a.state_partner_name_hits > 1
                    && a.union_tasks * 2 < a.agg.tasks)
                    || (!a.levels.contains("union") && best_central_atype.is_none());
                if is_multistate_partnership {
                    let n = if !a.distinct_states_uts.is_empty() {
                        a.distinct_states_uts.len()
                    } else {
                        a.distinct_jurs.len()
                    };
                    let canon_name = if !a.union_name_counts.is_empty() {
                        pick_best_name(&a.union_name_counts, &a.first_auth)
                    } else {
                        let non_partner: BTreeMap<String, i64> = a
                            .name_counts
                            .iter()
                            .filter(|(k, _)| !k.contains("Counselling Authority"))
                            .map(|(k, &v)| (k.clone(), v))
                            .collect();
                        if !non_partner.is_empty() {
                            pick_best_name(&non_partner, &a.first_auth)
                        } else {
                            let stripped = a
                                .first_auth
                                .split('&')
                                .next()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or(&a.first_auth);
                            format!("{stripped} — State & UT Counselling Authorities")
                        }
                    };
                    (
                        canon_name,
                        best_atype,
                        format!("Multi-State ({n} States & UTs)"),
                        "multi_state".to_string(),
                    )
                } else {
                    let canon_name = if !a.union_name_counts.is_empty() {
                        pick_best_name(&a.union_name_counts, &a.first_auth)
                    } else {
                        pick_best_name(&a.name_counts, &a.first_auth)
                    };
                    (
                        canon_name,
                        best_atype,
                        "Union of India".to_string(),
                        "union".to_string(),
                    )
                }
            } else {
                (a.first_auth, a.first_atype, a.first_jur, a.first_level)
            };
            let b = a.agg;
            json!({
                "authority": auth,
                "authority_key": akey,
                "authority_type": atype,
                "jurisdiction": jur,
                "jurisdiction_level": level,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "cleared": b.cleared,
                "not_flawless": b.not_flawless,
                "flawless": b.flawless,
                "cancelled_after_conduct": b.cancelled_after,
                "postponed": b.postponed,
                "rescheduled": b.rescheduled,
                "delayed": b.delayed,
                "cancelled_before_conduct": b.cancelled_before,
                "partial_reexam_or_glitch": b.partial_glitch,
                "not_flawless_rate_pct": pct_of(b.not_flawless, b.tasks),
                "documented_affected_candidates": b.affected_candidates_total(),
            })
        })
        .collect();

    json!({
        "generated_on": c.generated_on,
        "as_of_date": c.as_of_date,
        "hook": hook,
        "audit_window": audit_window,
        "total_tasks": c.tasks.len(),
        "completed_tasks": completed_tasks,
        "published_leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "unevaluable_tasks": c.unevaluable_tasks,
        "unique_exams_covered": exams_set.len(),
        "unique_authorities_covered": auth_set.len(),
        "unique_documents_count": unique_documents_count,
        "states_and_uts_covered": state_set.len(),
        "leads_source": leads_source,
        "sample_leads_total": sample_leads_total,
        "preview_capped": leads.len() < sample_leads_total,
        "dry_run_summary": dry_run_summary,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
        "headline_counts": headline_counts,
        "disruption_candidate_attribution": "primary_highest_severity_cohort",
        "by_disruption_type": disruption_out,
        "by_jurisdiction_level": level_out,
        "by_authority_type": auth_types_out,
        "by_exam_category": exam_cats_out,
        "by_year": years_out,
        "by_reason_category": reasons_out,
        "jurisdictions": jurisdictions_out,
        "top_authorities": top_authorities,
        "anchor_cases": anchor_cases,
        "leads": leads,
    })
}

/// The corpus includes tasks without findings and legacy findings with sparse
/// metrics. Only an absent field can inherit a task value. An explicit null,
/// negative verification or out-of-domain number must stay unavailable.
struct CustodyEvidence {
    stages: [bool; 4],
    release: bool,
    days: Option<i64>,
    compensation: Option<f64>,
}

impl CustodyEvidence {
    fn read(spec: &Value, metrics: &Value) -> Self {
        let value = |key: &str| metrics.get(key).or_else(|| spec.get(key));
        let flag = |key: &str| value(key).map(|v| v.as_bool().unwrap_or(false));
        // Some legacy records supplied only one of these two flags. Read
        // both from the same assessment before using one as an alias.
        let outcome_source = if metrics.get("stage_4_release_verified").is_some()
            || metrics.get("release_verified").is_some()
        {
            metrics
        } else {
            spec
        };
        let outcome = outcome_source
            .get("stage_4_release_verified")
            .map(|v| v == true);
        let release = outcome_source.get("release_verified").map(|v| v == true);
        let assessed = |key, verification| {
            if metrics.get(verification).is_some() {
                metrics.get(key)
            } else {
                value(key)
            }
        };
        let detention = flag("stage_2_continued_detention_verified");
        let stages = [
            flag("stage_1_acquittal_verified").unwrap_or(false),
            detention.unwrap_or(false),
            flag("stage_3_contempt_verified").unwrap_or(false),
            outcome.or(release).unwrap_or(false),
        ];
        let days = assessed("overrun_days", "overrun_days_verified")
            .and_then(|v| aiwatchdogs_core::numbers::to_int_opt(Some(v)))
            .filter(|d| (0..=MAX_OVERRUN_DAYS).contains(d))
            .filter(|d| *d == 0 || detention != Some(false))
            .filter(|_| flag("overrun_days_verified") != Some(false));
        let compensation = assessed("compensation_inr", "compensation_inr_verified")
            .and_then(Value::as_f64)
            .filter(|n| (0.0..=MAX_MONETARY_INR).contains(n))
            .filter(|_| flag("compensation_inr_verified") != Some(false));
        Self {
            stages,
            release: release.or(outcome).unwrap_or(false),
            days,
            compensation,
        }
    }

    fn chain(&self, mechanism: &str) -> &'static str {
        let [s1, s2, s3, s4] = self.stages;
        derive_p10_chain_status(mechanism, s1, s2, s3, s4)
    }

    // Keep prose and dates from the same source as the assessment. Falling
    // back to the manifest for a missing quote can reintroduce rejected claims.
    fn add_details(&self, row: &mut Value, details: &Value) {
        let [s1, s2, s3, s4] = self.stages;
        let date = |key, verification| {
            jopt_str(details, key).filter(|_| details.get(verification).is_none_or(|v| v == true))
        };
        row["stages_verified_count"] = json!(self.stages.iter().filter(|&&v| v).count());
        row["stage_1_acquittal_verified"] = json!(s1);
        row["stage_2_continued_detention_verified"] = json!(s2);
        row["stage_3_contempt_verified"] = json!(s3);
        row["stage_4_release_verified"] = json!(s4);
        row["release_verified"] = json!(self.release);
        row["overrun_days"] = json!(self.days);
        row["compensation_inr"] = json!(self.compensation);
        row["acquittal_order_date"] =
            json!(date("acquittal_order_date", "acquittal_order_date_verified").filter(|_| s1));
        row["release_date"] =
            json!(date("release_date", "release_date_verified").filter(|_| self.release));
        row["overrun_window"] =
            json!(jopt_str(details, "overrun_window").filter(|_| self.days.is_some()));
        for (key, show) in [
            ("acquittal_quote", s1),
            ("non_release_reason", s2),
            ("contempt_case_number", s3),
            ("contempt_court", s3),
            ("contempt_filing_date", s3),
            ("contempt_order_date", s3),
            ("contempt_quote", s3),
            ("judicial_direction_summary", true),
        ] {
            row[key] = json!(jopt_str(details, key).filter(|_| show));
        }
    }
}

fn has_custody_detail_assessment(metrics: &Value) -> bool {
    [
        "stage_1_acquittal_verified",
        "stage_2_continued_detention_verified",
        "stage_3_contempt_verified",
        "stage_4_release_verified",
        "release_verified",
        "overrun_days_verified",
        "compensation_inr_verified",
        "acquittal_order_date_verified",
        "release_date_verified",
        "acquittal_order_date",
        "release_date",
        "overrun_window",
        "acquittal_quote",
        "non_release_reason",
        "contempt_case_number",
        "contempt_court",
        "contempt_filing_date",
        "contempt_order_date",
        "contempt_quote",
        "judicial_direction_summary",
    ]
    .iter()
    .any(|k| metrics.get(*k).is_some())
}

fn build_p10_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct Agg {
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        cleared: i64,
        full_4: i64,
        overrun_days: i64,
        comp_inr: f64,
    }

    let mut docs_set = HashSet::new();
    let mut state_set = HashSet::new();
    let mut court_set = HashSet::new();
    let mut prison_set = HashSet::new();
    let mut full_4_tasks = 0i64;
    let mut contempt_tasks = 0i64;
    let mut verified_release_tasks = 0i64;
    let mut cleared_controls = 0i64;
    let mut overrun_days_samples: Vec<i64> = Vec::new();
    let mut total_overrun_days = 0i64;
    let mut max_overrun_days: Option<i64> = None;
    let mut total_comp_inr = 0.0f64;

    let mut by_portal: BTreeMap<String, Agg> = BTreeMap::new();
    let mut by_year: BTreeMap<String, Agg> = BTreeMap::new();
    let mut by_tier: BTreeMap<String, Agg> = BTreeMap::new();
    let mut by_mech: BTreeMap<String, Agg> = BTreeMap::new();
    let mut by_chain: BTreeMap<String, i64> = BTreeMap::new();
    let mut by_state: BTreeMap<String, (Option<String>, Option<String>, Agg)> = BTreeMap::new();
    let mut by_court: BTreeMap<String, (String, Option<String>, Agg)> = BTreeMap::new();
    let mut by_prison: BTreeMap<String, (Option<String>, Agg)> = BTreeMap::new();
    let mut anchor_case: Option<Value> = None;
    let mut min_yr: Option<i64> = None;
    let mut max_yr: Option<i64> = None;

    let reviewed = reviewed_findings_by_task(c);
    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "innocent_but_locked_up");
        let pcat = jopt_str(spec, "portal_category").unwrap_or_else(|| "court_portal".to_string());
        let ctier = jopt_str(spec, "court_tier").unwrap_or_else(|| "high_court".to_string());
        let state_ut = jopt_str(spec, "state_ut");
        let jur = jopt_str(spec, "jurisdiction").unwrap_or_else(|| "Union of India".to_string());
        let skey = state_ut.clone().unwrap_or_else(|| jur.clone());
        if let Some(ref st) = state_ut {
            state_set.insert(st.clone());
        }
        let doc_ref = jstr(spec, "document_ref");
        // W3-AWD-M15: Count primary SHA-256 (falling back to URL/document_ref) AND
        // secondary_expected_sha256 so unique_documents_covered matches documents.csv & coverage.json (1,002).
        if let Some(doc) = jopt_str(&t.payload, "expected_sha256")
            .or_else(|| jopt_str(&t.payload, "retrieval_url"))
            .or_else(|| (!doc_ref.is_empty()).then(|| doc_ref.clone()))
        {
            docs_set.insert(doc);
        }
        if let Some(sec_doc) = jopt_str(&t.payload, "secondary_expected_sha256") {
            docs_set.insert(sec_doc);
        }
        let court = jopt_str(spec, "acquittal_court").or_else(|| jopt_str(spec, "contempt_court"));
        if let Some(ref ct) = court {
            court_set.insert(ct.clone());
        }
        // W3-AWD-M13: Clean OCR-bleed clauses and filter generic placeholders from `prison_name`.
        let prison = jopt_str(spec, "prison_name").and_then(|raw| clean_p10_prison_name(&raw));
        if let Some(ref pr) = prison {
            prison_set.insert(pr.clone());
        }
        let yr_num = jopt_i64(spec, "year");
        if let Some(y) = yr_num {
            min_yr = Some(min_yr.map_or(y, |m| m.min(y)));
            max_yr = Some(max_yr.map_or(y, |m| m.max(y)));
        }
        let yr_str = yr_num
            .map(|y| y.to_string())
            .unwrap_or_else(|| t.fiscal_year.clone());
        let mech = jopt_str(spec, "overrun_mechanism")
            .unwrap_or_else(|| "post_acquittal_contempt_overrun".to_string());
        if mech == "timely_release_or_compliant" {
            cleared_controls += 1;
        }
        let cleared = c
            .cleared_by_task_id
            .get(&t.id)
            .and_then(|&idx| c.cleared_findings.get(idx));
        let is_cleared_task = cleared.is_some();
        let active_f = reviewed.get(t.id.as_str()).copied();
        let metrics = cleared.or(active_f).map(|f| &f.metrics);
        let evidence = CustodyEvidence::read(spec, metrics.unwrap_or(&Value::Null));
        if evidence.stages[2] {
            contempt_tasks += 1;
        }
        if evidence.release {
            verified_release_tasks += 1;
        }
        let odays = evidence.days.unwrap_or(0);
        if odays > 0 {
            overrun_days_samples.push(odays);
            total_overrun_days = total_overrun_days.saturating_add(odays);
            max_overrun_days = Some(max_overrun_days.map_or(odays, |m| m.max(odays)));
        }
        let comp = evidence.compensation.unwrap_or(0.0);
        total_comp_inr += comp;

        let is_done = t.status == "completed";
        let is_claimed = t.status == "claimed";
        let task_chain = if is_cleared_task {
            "compliant_control"
        } else {
            evidence.chain(&mech)
        };
        let is_full4 = task_chain == "full_4_stage_chain";
        if is_full4 {
            full_4_tasks += 1;
        }
        *by_chain.entry(task_chain.to_string()).or_insert(0) += 1;

        let bump = |a: &mut Agg| {
            a.tasks += 1;
            if is_done {
                a.done += 1;
            } else if is_claimed {
                a.claimed += 1;
            } else {
                a.open += 1;
            }
            if is_cleared_task {
                a.cleared += 1;
            }
            if is_full4 {
                a.full_4 += 1;
            }
            a.overrun_days = a.overrun_days.saturating_add(odays);
            a.comp_inr += comp;
        };
        bump(by_portal.entry(pcat.clone()).or_default());
        if !yr_str.is_empty() {
            bump(by_year.entry(yr_str.clone()).or_default());
        }
        bump(by_tier.entry(ctier.clone()).or_default());
        bump(by_mech.entry(mech.clone()).or_default());
        bump(
            &mut by_state
                .entry(skey)
                .or_insert_with(|| (state_ut.clone(), Some(jur.clone()), Agg::default()))
                .2,
        );
        if let Some(ref ct) = court {
            bump(
                &mut by_court
                    .entry(ct.clone())
                    .or_insert_with(|| (ctier.clone(), state_ut.clone(), Agg::default()))
                    .2,
            );
        }
        if let Some(ref pr) = prison {
            bump(
                &mut by_prison
                    .entry(pr.clone())
                    .or_insert_with(|| (state_ut.clone(), Agg::default()))
                    .1,
            );
        }

        if anchor_case.is_none() && jbool(spec, "is_anchor_case") {
            let mut anchor = json!({
                "task_id": t.id,
                "finding_id": active_f.map(|f| f.id.as_str()),
                "status": cleared.or(active_f).map(|f| f.status.as_str()),
                "case_title": jstr(spec, "case_title"),
                "portal_category": pcat,
                "court_tier": ctier,
                "state_ut": state_ut,
                "jurisdiction": jur,
                "year": yr_num,
                "document_ref": doc_ref,
                "overrun_mechanism": mech,
                "chain_status": task_chain,
                "acquittal_court": jopt_str(spec, "acquittal_court"),
                "acquittal_case_number": jopt_str(spec, "acquittal_case_number"),
                "acquittal_order_type": jopt_str(spec, "acquittal_order_type"),
                "prison_name": prison,
                "custody_authority": jopt_str(spec, "custody_authority"),
                "source_url": sanitize_visual_url(jopt_str(&t.payload, "retrieval_url")),
                "secondary_url": sanitize_visual_url(jopt_str(&t.payload, "secondary_url")),
                "portal_url": sanitize_visual_url(jopt_str(&t.payload, "source_landing_page")),
                "source_sha256": jopt_str(&t.payload, "expected_sha256"),
            });
            let detail_src = metrics
                .filter(|m| has_custody_detail_assessment(m))
                .unwrap_or(spec);
            evidence.add_details(&mut anchor, detail_src);
            if let Some(m) = metrics.filter(|m| !has_custody_detail_assessment(m)) {
                if m.get("overrun_days").is_some()
                    && evidence.days
                        != aiwatchdogs_core::numbers::to_int_opt(spec.get("overrun_days"))
                {
                    anchor["overrun_window"] = Value::Null;
                }
            }
            anchor_case = Some(anchor);
        }
    }

    // WV-15: Attribute orphan cleared findings not linked to a visible task row.
    for cf in &c.cleared_findings {
        if c.task_by_id.contains_key(&cf.task_id) {
            continue;
        }
        *by_chain.entry("compliant_control".to_string()).or_insert(0) += 1;
        let pcat = jstr(&cf.metrics, "portal_category");
        let yr_str = cf
            .metrics
            .get("year")
            .and_then(|v| {
                v.as_i64().map(|n| n.to_string()).or_else(|| {
                    v.as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                })
            })
            .unwrap_or_else(|| cf.fiscal_year.clone());
        let ctier = jstr(&cf.metrics, "court_tier");
        let mech = jstr(&cf.metrics, "overrun_mechanism");
        if let Some(a) = by_portal.get_mut(&pcat) {
            a.cleared += 1;
        }
        if let Some(a) = by_year.get_mut(&yr_str) {
            a.cleared += 1;
        }
        if let Some(a) = by_tier.get_mut(&ctier) {
            a.cleared += 1;
        }
        if let Some(a) = by_mech.get_mut(&mech) {
            a.cleared += 1;
        }
        let st = jopt_str(&cf.metrics, "state_ut");
        let skey = st.unwrap_or_else(|| cf.jurisdiction.clone());
        if let Some(entry) = by_state.get_mut(&skey) {
            entry.2.cleared += 1;
        }
    }

    let mut flagged_comp_inr = 0.0f64;
    let mut top_leads = Vec::new();
    for f in &c.active_findings {
        let t_opt = task_for_finding(c, f);
        let t_spec = t_opt
            .map(|t| extract_task_ctx(&t.payload, "innocent_but_locked_up"))
            .unwrap_or(&Value::Null);
        // VB2-AWD-L05 / HR-15 & HR-12: Share P10 task-loop canonical default bucket keys and
        // restrict orphan `by_chain` updates to verified findings with canonical chain_status.
        let pcat = jopt_str(&f.metrics, "portal_category")
            .or_else(|| jopt_str(t_spec, "portal_category"))
            .unwrap_or_else(|| "court_portal".to_string());
        let yr_val = f
            .metrics
            .get("year")
            .cloned()
            .filter(|v| !v.is_null())
            .or_else(|| t_spec.get("year").cloned().filter(|v| !v.is_null()));
        let yr_str = yr_val
            .as_ref()
            .and_then(|v| {
                v.as_i64()
                    .map(|n| n.to_string())
                    .or_else(|| v.as_str().map(String::from))
            })
            .unwrap_or_else(|| f.fiscal_year.clone());
        let ctier = jopt_str(&f.metrics, "court_tier")
            .or_else(|| jopt_str(t_spec, "court_tier"))
            .unwrap_or_else(|| "high_court".to_string());
        let mech = jopt_str(&f.metrics, "overrun_mechanism")
            .or_else(|| jopt_str(t_spec, "overrun_mechanism"))
            .unwrap_or_else(|| "post_acquittal_contempt_overrun".to_string());
        // WV-16 & VB-M23: Accumulate flagged compensation strictly over active findings with domain cap.
        let evidence = CustodyEvidence::read(t_spec, &f.metrics);
        let has_stage_metrics = [
            "stage_1_acquittal_verified",
            "stage_2_continued_detention_verified",
            "stage_3_contempt_verified",
            "stage_4_release_verified",
            "release_verified",
        ]
        .iter()
        .any(|k| f.metrics.get(*k).is_some());
        let orphan_chain = if t_opt.is_none() && is_verified_finding_status(&f.status) {
            if has_stage_metrics {
                Some(evidence.chain(&mech).to_string())
            } else {
                jopt_str(&f.metrics, "chain_status")
                    .and_then(|s| canonical_p10_chain_status(&s).map(ToString::to_string))
                    .or_else(|| Some(evidence.chain(&mech).to_string()))
            }
        } else {
            None
        };
        if let Some(ref cstat) = orphan_chain {
            *by_chain.entry(cstat.clone()).or_insert(0) += 1;
        }
        // Keep `flagged_comp_inr` aligned with `CustodyEvidence::compensation` (used by
        // `top_leads` and `total_compensation_ordered_inr`); fall back to legacy `exposure_inr`
        // only when neither `t_spec` nor `f.metrics` mentions `compensation_inr*`.
        flagged_comp_inr += evidence.compensation.unwrap_or_else(|| {
            if t_spec.get("compensation_inr").is_none()
                && t_spec.get("compensation_inr_verified").is_none()
                && f.metrics.get("compensation_inr").is_none()
                && f.metrics.get("compensation_inr_verified").is_none()
            {
                clamp_f64_nonneg(f.exposure_inr, MAX_MONETARY_INR)
            } else {
                0.0
            }
        });

        if let Some(a) = by_portal.get_mut(&pcat) {
            a.leads += 1;
        }
        if let Some(a) = by_year.get_mut(&yr_str) {
            a.leads += 1;
        }
        if let Some(a) = by_tier.get_mut(&ctier) {
            a.leads += 1;
        }
        if let Some(a) = by_mech.get_mut(&mech) {
            a.leads += 1;
        }
        let st = jopt_str(&f.metrics, "state_ut").or_else(|| jopt_str(t_spec, "state_ut"));
        let skey = st
            .clone()
            .or_else(|| jopt_str(t_spec, "jurisdiction"))
            .unwrap_or_else(|| f.jurisdiction.clone());
        if let Some(entry) = by_state.get_mut(&skey) {
            entry.2.leads += 1;
        }
        if let Some(ct) = jopt_str(&f.metrics, "acquittal_court")
            .or_else(|| jopt_str(&f.metrics, "contempt_court"))
            .or_else(|| jopt_str(t_spec, "acquittal_court"))
            .or_else(|| jopt_str(t_spec, "contempt_court"))
        {
            if let Some(entry) = by_court.get_mut(&ct) {
                entry.2.leads += 1;
            }
        }
        let lead_prison = jopt_str(t_spec, "prison_name")
            .or_else(|| jopt_str(&f.metrics, "prison_name"))
            .and_then(|raw| clean_p10_prison_name(&raw));
        if let Some(ref pr) = lead_prison {
            if let Some(entry) = by_prison.get_mut(pr) {
                entry.1.leads += 1;
            }
        }

        let is_anchor = is_trusted_anchor_case(t_spec, f, "is_anchor_case");
        let update_anchor = is_anchor
            && is_verified_finding_status(&f.status)
            && !c.cleared_by_task_id.contains_key(&f.task_id)
            && reviewed
                .get(f.task_id.as_str())
                .is_none_or(|r| r.id == f.id);
        if top_leads.len() < 25 || update_anchor {
            let lead_chain_status = if let Some(ref cstat) = orphan_chain {
                cstat.as_str()
            } else {
                evidence.chain(&mech)
            };
            let (src_url, sec_url) = finding_source_urls(c, f);
            let mut row = json!({
                "task_id": f.task_id,
                "finding_id": f.id,
                "title": f.title,
                "case_key": jopt_str(&f.metrics, "case_key").or_else(|| jopt_str(t_spec, "case_key")),
                "case_title": jopt_str(&f.metrics, "case_title").or_else(|| jopt_str(t_spec, "case_title")).unwrap_or_else(|| f.title.clone()),
                "entity_name": f.entity_name,
                "portal_category": pcat,
                "court_tier": ctier,
                "state_ut": st,
                "jurisdiction": f.jurisdiction,
                "year": yr_val.unwrap_or(Value::Null),
                "document_ref": jopt_str(&f.metrics, "document_ref").or_else(|| jopt_str(t_spec, "document_ref")),
                "overrun_mechanism": mech,
                "signal_category": jstr(&f.metrics, "signal_category"),
                "chain_status": lead_chain_status,
                "acquittal_court": jopt_str(&f.metrics, "acquittal_court").or_else(|| jopt_str(t_spec, "acquittal_court")),
                "acquittal_case_number": jopt_str(&f.metrics, "acquittal_case_number").or_else(|| jopt_str(t_spec, "acquittal_case_number")),
                "acquittal_order_type": jopt_str(&f.metrics, "acquittal_order_type").or_else(|| jopt_str(t_spec, "acquittal_order_type")),
                "prison_name": lead_prison,
                "custody_authority": jopt_str(&f.metrics, "custody_authority").or_else(|| jopt_str(t_spec, "custody_authority")),
                "source_url": src_url,
                "secondary_url": sec_url,
                "is_anchor_case": is_anchor,
                "severity": f.severity,
                "status": f.status,
            });
            let detail_src = if has_custody_detail_assessment(&f.metrics) {
                &f.metrics
            } else {
                t_spec
            };
            evidence.add_details(&mut row, detail_src);
            if !has_custody_detail_assessment(&f.metrics)
                && f.metrics.get("overrun_days").is_some()
                && evidence.days
                    != aiwatchdogs_core::numbers::to_int_opt(t_spec.get("overrun_days"))
            {
                row["overrun_window"] = Value::Null;
            }
            if update_anchor {
                merge_anchor_case(&mut anchor_case, t_opt, !f.task_id.is_empty(), row.clone());
            }
            if top_leads.len() < 25 {
                top_leads.push(row);
            }
        }
    }

    // WV-16 & VB-M23: True statistical median (overflow-safe midpoint average for even sample sizes).
    overrun_days_samples.sort_unstable();
    let median_overrun_days: Value = if overrun_days_samples.is_empty() {
        Value::Null
    } else {
        let n = overrun_days_samples.len();
        if n % 2 == 1 {
            json!(overrun_days_samples[n / 2])
        } else {
            let a = overrun_days_samples[n / 2 - 1] as f64;
            let b = overrun_days_samples[n / 2] as f64;
            let avg = a / 2.0 + b / 2.0;
            json!((avg * 10.0).round() / 10.0)
        }
    };
    let year_range = match (min_yr, max_yr) {
        (Some(a), Some(b)) => json!([a, b]),
        _ => json!([]),
    };
    let portal_out: Vec<Value> = by_portal
        .into_iter()
        .map(|(k, a)| {
            json!({
                "portal_category": k,
                "tasks": a.tasks,
                "done": a.done,
                "claimed": a.claimed,
                "open": a.open,
                "pct": pct_of(a.done, a.tasks),
                "leads": a.leads,
                "cleared": a.cleared,
            })
        })
        .collect();
    let years_out: Vec<Value> = by_year
        .into_iter()
        .map(|(yr, a)| {
            json!({
                "year": yr.parse::<i64>().map(Value::from).unwrap_or(Value::String(yr)),
                "tasks": a.tasks,
                "done": a.done,
                "claimed": a.claimed,
                "open": a.open,
                "pct": pct_of(a.done, a.tasks),
                "leads": a.leads,
                "cleared": a.cleared,
                "full_4_stage": a.full_4,
                "overrun_days": a.overrun_days,
            })
        })
        .collect();
    let tier_out: serde_json::Map<String, Value> = by_tier
        .into_iter()
        .map(|(k, a)| {
            (
                k,
                json!({ "tasks": a.tasks, "done": a.done, "leads": a.leads, "cleared": a.cleared }),
            )
        })
        .collect();
    let mech_out: serde_json::Map<String, Value> = by_mech
        .into_iter()
        .map(|(k, a)| {
            (
                k,
                json!({ "tasks": a.tasks, "leads": a.leads, "done": a.done, "cleared": a.cleared }),
            )
        })
        .collect();
    let states_out: Vec<Value> = by_state
        .into_values()
        .map(|(st, jur, a)| {
            json!({
                "state_ut": st,
                "jurisdiction": jur,
                "tasks": a.tasks,
                "done": a.done,
                "leads": a.leads,
                "cleared": a.cleared,
                "full_4_stage": a.full_4,
                "total_overrun_days": a.overrun_days,
                "compensation_inr": a.comp_inr,
            })
        })
        .collect();
    let mut court_vec: Vec<_> = by_court.into_iter().collect();
    court_vec.sort_by(|a, b| {
        b.1 .2
            .leads
            .cmp(&a.1 .2.leads)
            .then(b.1 .2.tasks.cmp(&a.1 .2.tasks))
    });
    // WV-13: Return all courts and prisons so state cross-filters never empty out.
    let top_courts: Vec<Value> = court_vec
        .into_iter()
        .map(|(name, (tier, st, a))| {
            json!({
                "court_name": name,
                "court_tier": tier,
                "state_ut": st,
                "tasks": a.tasks,
                "leads": a.leads,
                "cleared": a.cleared,
                "full_4_stage": a.full_4,
            })
        })
        .collect();
    let mut prison_vec: Vec<_> = by_prison.into_iter().collect();
    prison_vec.sort_by(|a, b| {
        b.1 .1
            .leads
            .cmp(&a.1 .1.leads)
            .then(b.1 .1.tasks.cmp(&a.1 .1.tasks))
    });
    let top_prisons: Vec<Value> = prison_vec
        .into_iter()
        .map(|(name, (st, a))| {
            json!({
                "prison_name": name,
                "state_ut": st,
                "tasks": a.tasks,
                "leads": a.leads,
                "cleared": a.cleared,
                "total_overrun_days": a.overrun_days,
            })
        })
        .collect();

    json!({
        "generated_on": c.generated_on,
        "as_of_date": c.as_of_date,
        "year_range": year_range,
        "total_tasks": c.tasks.len(),
        "unique_documents_covered": docs_set.len(),
        "states_and_uts_covered": state_set.len(),
        "courts_covered": court_set.len(),
        "prisons_named": prison_set.len(),
        "full_4_stage_tasks": full_4_tasks,
        "contempt_tasks": contempt_tasks,
        "verified_release_tasks": verified_release_tasks,
        "cleared_control_tasks_embedded": cleared_controls,
        "total_overrun_days_documented": total_overrun_days,
        "median_overrun_days": median_overrun_days,
        "max_overrun_days": max_overrun_days,
        "total_compensation_ordered_inr": round2(total_comp_inr),
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "flagged_compensation_inr_cr": round2(flagged_comp_inr / 1e7),
        "by_portal_category": portal_out,
        "by_year": years_out,
        "by_court_tier": tier_out,
        "by_mechanism": mech_out,
        "by_signal": c.by_signal,
        "by_chain_status": by_chain,
        "states": states_out,
        "top_courts": top_courts,
        "top_prisons": top_prisons,
        "anchor_case": anchor_case,
        "top_leads": top_leads,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}

#[cfg(test)]
mod reporting_date_tests {
    use super::*;

    #[test]
    fn visual_cutoff_requires_one_reporting_date() {
        let task = |payload| TaskRecord {
            payload,
            id: "task".into(),
            status: "open".into(),
            fiscal_year: String::new(),
        };
        let first = task(json!({"context":{"as_of_date":"2024-04-01"}}));
        let second = task(json!({"as_of_date":"2024-03-31T19:01:00Z"}));
        let coverage = json!({"generated_on":"2024-05-30","as_of_date":"2024-04-01"});
        assert_eq!(
            common_reporting_date(&[first, second], None),
            reporting_date(&coverage["as_of_date"])
        );
        assert_eq!(
            common_reporting_date(&[task(json!({}))], Some(&coverage)),
            reporting_date(&coverage["as_of_date"])
        );
        let conflict = task(json!({"as_of_date":"2024-05-30"}));
        assert_eq!(common_reporting_date(&[conflict], Some(&coverage)), None);
        let mixed = [
            task(json!({"as_of_date":"2024-04-01"})),
            task(json!({"as_of_date":"2024-04-02"})),
        ];
        assert_eq!(common_reporting_date(&mixed, None), None);
        assert_eq!(common_reporting_date(&[task(json!({}))], None), None);
    }
}
