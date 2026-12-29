//! Registry and dispatcher for all 17 deterministic Indian civic-audit engines
//! (`M1`–`M8`, `P1`, `UB1`, `OR1`, `P5`–`P10`) plus standalone engine metadata for `W1` and `R1`
//! (19 engines total).
//!
//! Computes deterministic SHA-256 script/config fingerprints, propagates nested `as_of_date`,
//! scrubs DPDP Act 2023 PII, enforces BNS Sec 356 journalistic neutrality linting, and populates
//! deterministic plain-language briefs via `aiwatchdogs_core::plain::render_plain_finding`.

use std::sync::OnceLock;

pub(crate) use aiwatchdogs_core::reporting::{first_non_blank_value, parse_rfc3339_date_ist};
pub use aiwatchdogs_core::reporting::{parse_reporting_date, task_reporting_dates};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use aiwatchdogs_core::models::{
    AuditLead, Citation, EngineRunResult, AUDIT_CONTEXT_FIELDS, METHODOLOGY_CONTEXT_OWNERS,
};
use aiwatchdogs_core::plain::render_plain_finding;
use aiwatchdogs_core::safety::{
    compute_sha256, lint_lead_neutrality, sanitize_external_neutrality_text, scan_forbidden_terms,
    scrub_pii, scrub_pii_in_value_with_tags, scrub_pii_with_tags, validate_safe_http_url_opts,
    DEPTH_EXCEEDED_TAG,
};

use crate::{
    auditing_government_exams, fiscal, innocent_but_locked_up, one_road_two_bills,
    one_teacher_five_grades, only_one_bid, parliaments_to_do_list, police, procurement, proximity,
    schemes, sovereign_lies, union_budget, Context, EngineError, EngineOutput, Record,
};

pub const ENGINE_VERSION: &str = "3.1.0";

/// Ephemeral / non-rule context keys excluded from deterministic rule-config hash so
/// `get_engine_script_hash(code, ctx)` and `run_engine(code, records, ctx).script_hash`
/// always match identically.
const NON_RULE_CONTEXT_KEYS: &[&str] = &[
    "use_cache",
    "cache_dir",
    "max_download_bytes",
    "max_decompressed_bytes",
    "max_compression_ratio",
    "max_zip_members",
    "max_parse_rows",
    "max_pdf_pages",
    "max_pdf_chars",
    "dataset_url",
    "source_url",
    "canonical_url",
    "artifact_title",
    "secondary_url",
    "secondary_dataset_url",
    "secondary_path",
    "secondary_records",
    "expected_sha256",
    "secondary_expected_sha256",
    "secondary_sha256",
    "secondary_observed_sha256",
    "observed_secondary_sha256",
    "observed_sha256",
    "digest_verified",
    "secondary_digest_verified",
    "official_publisher",
    "source_landing_page",
    "mirror_name",
    "mirror_catalog_url",
    "retrieval_url",
    "allow_local_files",
    "allowed_local_dir",
    "allow_private_urls",
    "require_https",
    "as_of_date",
];

const CITATION_SECONDARY_URL_METHODS: &[&str] = &["P1", "UB1", "P6", "P7", "P8", "P9", "P10"];

const STRIPPED_ENGINE_CTX_KEYS: &[&str] = &[
    "allow_local_files",
    "allowed_local_dir",
    "allow_private_urls",
    "require_https",
    "use_cache",
    "cache_dir",
    "secondary_path",
    "secondary_url",
    "secondary_dataset_url",
    "max_download_bytes",
    "max_decompressed_bytes",
    "max_compression_ratio",
    "max_zip_members",
    "max_parse_rows",
    "max_pdf_pages",
    "max_pdf_chars",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineInfo {
    pub code: String,
    pub name: String,
    pub engine_version: String,
    pub ruleset_version: String,
}

struct CatalogEntry {
    code: &'static str,
    name: &'static str,
    ruleset_version: &'static str,
    dispatchable: bool,
}

const CATALOG: &[CatalogEntry] = &[
    CatalogEntry {
        code: "M1",
        name: "Single-Bidder & Shortened Bid-Window Concentration",
        ruleset_version: "M1-2026.12-v4",
        dispatchable: true,
    },
    CatalogEntry {
        code: "M2",
        name: "Split-Tendering & Jurisdiction-Aware Threshold Hugging",
        ruleset_version: "M2-2026.12-v4",
        dispatchable: true,
    },
    CatalogEntry {
        code: "M3",
        name: "Repeat-Winner Vendor Concentration & Bid-Spread Clustering",
        ruleset_version: "M3-2026.12-v4",
        dispatchable: true,
    },
    CatalogEntry {
        code: "M4",
        name: "Unit-Price Outlier, Award-vs-Estimate Variance & Post-Award Escalation",
        ruleset_version: "M4-2026.12-v4",
        dispatchable: true,
    },
    CatalogEntry {
        code: "M5",
        name: "March Rush Expenditure Pacing & Same-Year Budget Variance",
        ruleset_version: "M5-2026.12-v4",
        dispatchable: true,
    },
    CatalogEntry {
        code: "M6",
        name: "CAG Linked Audit Para & Dated Disposition Tracker",
        ruleset_version: "M6-2026.12-v5",
        dispatchable: true,
    },
    CatalogEntry {
        code: "M7",
        name: "PMGSY, MPLADS & MGNREGA Physical-Financial Verification",
        ruleset_version: "M7-2026.12-v4",
        dispatchable: true,
    },
    CatalogEntry {
        code: "M8",
        name: "Corporate-Electoral-Procurement Proximity Disclosure Lead",
        ruleset_version: "M8-2026.12-v4",
        dispatchable: true,
    },
    CatalogEntry {
        code: "P1",
        name: "Police Budget-Head Variance (official budget documents)",
        ruleset_version: "P1-2026.12-v4",
        dispatchable: true,
    },
    CatalogEntry {
        code: "UB1",
        name: "Union Budget Lines: Budget Estimate vs Revised Estimate vs Actual",
        ruleset_version: "UB1-2026.12-v4",
        dispatchable: true,
    },
    CatalogEntry {
        code: "OR1",
        name: "One Road, Two Bills: Union Duplicate Billing & Dual-Agency Claims",
        ruleset_version: "OR1-2026.12-v4",
        dispatchable: true,
    },
    CatalogEntry {
        code: "P5",
        name: "One Teacher, Five Grades: Single-Teacher & Primary School Concentration",
        ruleset_version: "P5-2026.12-v3",
        dispatchable: true,
    },
    CatalogEntry {
        code: "P6",
        name: "Parliament's To-Do List: Ministerial Assurances & Follow-Up Verification",
        ruleset_version: "P6-2026.12-v3",
        dispatchable: true,
    },
    CatalogEntry {
        code: "P7",
        name: "Only One Bid: Single-Bidder Tenders & Repeat-Winner Procurement Patterns",
        ruleset_version: "P7-2026.12-v4",
        dispatchable: true,
    },
    CatalogEntry {
        code: "P8",
        name: "Sovereign Lies: Indian Government Scheme Promises vs Subsequent Walk-Backs",
        ruleset_version: "P8-2026.12-v3",
        dispatchable: true,
    },
    CatalogEntry {
        code: "P9",
        name: "Auditing Government Exams: Indian Public Examination Conduct & Disruption Audit",
        ruleset_version: "P9-2026.12-v3",
        dispatchable: true,
    },
    CatalogEntry {
        code: "P10",
        name: "Innocent But Locked Up: Post-Acquittal Detention Overruns & Contempt of Court Compliance",
        ruleset_version: "P10-2026.12-v3",
        dispatchable: true,
    },
    CatalogEntry {
        code: "W1",
        name: "Government Public-Information Website Observation (GIGW 3.0)",
        ruleset_version: "W1-2026.12-v3",
        dispatchable: false,
    },
    CatalogEntry {
        code: "R1",
        name: "AI Document Reading & Extraction Deterministic Verifier",
        ruleset_version: "R1-2026.12-v4",
        dispatchable: false,
    },
];

pub const DISPATCHABLE_METHODOLOGIES: &[&str] = &[
    "M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "P1", "UB1", "OR1", "P5", "P6", "P7", "P8",
    "P9", "P10",
];

fn lookup_dispatchable(code: &str) -> Option<&'static CatalogEntry> {
    CATALOG.iter().find(|e| e.dispatchable && e.code == code)
}

fn lookup_catalog(code: &str) -> Option<&'static CatalogEntry> {
    CATALOG.iter().find(|e| e.code == code)
}

fn engine_module_sha256(code: &str) -> Option<&'static str> {
    macro_rules! cached_sha {
        ($src:expr) => {{
            static HASH: OnceLock<String> = OnceLock::new();
            HASH.get_or_init(|| compute_sha256($src.as_bytes()))
                .as_str()
        }};
    }
    match code {
        "M1" | "M2" | "M3" | "M4" => Some(cached_sha!(include_str!("procurement.rs"))),
        "M5" | "M6" => Some(cached_sha!(include_str!("fiscal.rs"))),
        "M7" => Some(cached_sha!(include_str!("schemes.rs"))),
        "M8" => Some(cached_sha!(include_str!("proximity.rs"))),
        "P1" => Some(cached_sha!(include_str!("police.rs"))),
        "UB1" => Some(cached_sha!(include_str!("union_budget.rs"))),
        "OR1" => Some(cached_sha!(include_str!("one_road_two_bills.rs"))),
        "P5" => Some(cached_sha!(include_str!("one_teacher_five_grades.rs"))),
        "P6" => Some(cached_sha!(include_str!("parliaments_to_do_list.rs"))),
        "P7" => Some(cached_sha!(include_str!("only_one_bid.rs"))),
        "P8" => Some(cached_sha!(include_str!("sovereign_lies.rs"))),
        "P9" => Some(cached_sha!(include_str!("auditing_government_exams.rs"))),
        "P10" => Some(cached_sha!(include_str!("innocent_but_locked_up.rs"))),
        "W1" => {
            static W1_HASH: OnceLock<String> = OnceLock::new();
            Some(
                W1_HASH
                    .get_or_init(|| {
                        source_digest(&[
                            ("gov_pages.rs", include_str!("gov_pages.rs")),
                            (
                                "aiwatchdogs-verifiers/gigw_matrix.rs",
                                include_str!("../../aiwatchdogs-verifiers/src/gigw_matrix.rs"),
                            ),
                            (
                                "w1-non-union.sha256",
                                aiwatchdogs_verifiers::gigw_matrix::non_union_hosts_sha256(),
                            ),
                        ])
                    })
                    .as_str(),
            )
        }
        "R1" => {
            static HASH: OnceLock<String> = OnceLock::new();
            Some(
                HASH.get_or_init(|| source_digest(&READING_SOURCES))
                    .as_str(),
            )
        }
        _ => None,
    }
}

fn source_digest(sources: &[(&str, &str)]) -> String {
    let mut hasher = Sha256::new();
    for (path, src) in sources {
        hasher.update(path.as_bytes());
        hasher.update(b"\0");
        hasher.update(src.as_bytes());
        hasher.update(b"\0");
    }
    hex::encode(hasher.finalize())
}

// These rules are compiled into the engines and verifiers, independently of
// the data in each project manifest. Keep the two inputs distinguishable.
fn projects_source_sha256() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        source_digest(&[
            (
                "police.rs",
                include_str!("../../aiwatchdogs-projects/src/police.rs"),
            ),
            (
                "reading.rs",
                include_str!("../../aiwatchdogs-projects/src/reading.rs"),
            ),
            (
                "reading/bundle.rs",
                include_str!("../../aiwatchdogs-projects/src/reading/bundle.rs"),
            ),
            (
                "redos.rs",
                include_str!("../../aiwatchdogs-projects/src/redos.rs"),
            ),
            (
                "schema.rs",
                include_str!("../../aiwatchdogs-projects/src/schema.rs"),
            ),
            (
                "udise.rs",
                include_str!("../../aiwatchdogs-projects/src/udise.rs"),
            ),
        ])
    })
    .as_str()
}

const READING_SOURCES: [(&str, &str); 2] = [
    (
        "reading_verifier.rs",
        include_str!("../../aiwatchdogs-verifiers/src/reading_verifier.rs"),
    ),
    (
        "reading_verifier/eci.rs",
        include_str!("../../aiwatchdogs-verifiers/src/reading_verifier/eci.rs"),
    ),
];

fn verifiers_source_sha256() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        source_digest(&[
            (
                "lib.rs",
                include_str!("../../aiwatchdogs-verifiers/src/lib.rs"),
            ),
            (
                "gigw_matrix.rs",
                include_str!("../../aiwatchdogs-verifiers/src/gigw_matrix.rs"),
            ),
            (
                "reading_verifier.sha256",
                engine_module_sha256("R1").expect("R1 module"),
            ),
            (
                "swarm_verifier.rs",
                include_str!("../../aiwatchdogs-verifiers/src/swarm_verifier.rs"),
            ),
            (
                "website_directory.rs",
                include_str!("../../aiwatchdogs-verifiers/src/website_directory.rs"),
            ),
            (
                "../build.rs",
                include_str!("../../aiwatchdogs-verifiers/build.rs"),
            ),
        ])
    })
    .as_str()
}

// Cargo can resolve a new shared protocol revision without changing its
// version. Restrict this input to the resolved package identity fields
// (name, version, source, checksum) so unrelated workspace dependency updates
// that re-disambiguate `dependencies = [...]` cannot invalidate peer checks.
// If Cargo changes the lockfile format, retain provenance by falling back to
// the complete lock.
fn protocol_dependency_digest(lock: &str) -> String {
    let lock = lock.replace("\r\n", "\n");
    let mut packages: Vec<String> = Vec::new();
    for section in lock.split("[[package]]").skip(1) {
        let mut identity: Vec<&str> = Vec::new();
        let mut is_protocol = false;
        for raw_line in section.lines() {
            let line = raw_line.trim();
            if line.starts_with('[') {
                break;
            }
            if line == r#"name = "crowdsourcecompute""# {
                is_protocol = true;
            }
            if line.starts_with("name = ")
                || line.starts_with("version = ")
                || line.starts_with("source = ")
                || line.starts_with("checksum = ")
            {
                identity.push(line);
            }
        }
        if is_protocol && identity.len() >= 2 {
            packages.push(identity.join("\n"));
        }
    }
    if packages.is_empty() {
        compute_sha256(lock.as_bytes())
    } else {
        packages.sort();
        compute_sha256(packages.join("\n\n").as_bytes())
    }
}

fn protocol_dependency_sha256() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| protocol_dependency_digest(include_str!("../../../Cargo.lock")))
        .as_str()
}

fn registry_source_sha256() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        source_digest(&[
            ("registry.rs", include_str!("registry.rs")),
            ("lib.rs", include_str!("lib.rs")),
        ])
    })
    .as_str()
}

fn dispatch_engine(
    code: &str,
    records: &[Record],
    ctx: &Context,
) -> Result<EngineOutput, EngineError> {
    match code {
        "M1" => procurement::run_m1(records, ctx),
        "M2" => procurement::run_m2(records, ctx),
        "M3" => procurement::run_m3(records, ctx),
        "M4" => procurement::run_m4(records, ctx),
        "M5" => fiscal::run_m5(records, ctx),
        "M6" => fiscal::run_m6(records, ctx),
        "M7" => schemes::run_m7(records, ctx),
        "M8" => proximity::run_m8(records, ctx),
        "P1" => police::run_p1(records, ctx),
        "UB1" => union_budget::run_ub1(records, ctx),
        "OR1" => one_road_two_bills::run_or1(records, ctx),
        "P5" => one_teacher_five_grades::run_p5(records, ctx),
        "P6" => parliaments_to_do_list::run_p6(records, ctx),
        "P7" => only_one_bid::run_p7(records, ctx),
        "P8" => sovereign_lies::run_p8(records, ctx),
        "P9" => auditing_government_exams::run_p9(records, ctx),
        "P10" => innocent_but_locked_up::run_p10(records, ctx),
        other => Err(EngineError::UnknownMethodology(other.to_string())),
    }
}

/// Return metadata for all 19 civic-audit engines (17 dispatchable + standalone `W1` and `R1`).
pub fn list_engines() -> Vec<EngineInfo> {
    CATALOG
        .iter()
        .map(|entry| EngineInfo {
            code: entry.code.to_string(),
            name: entry.name.to_string(),
            engine_version: ENGINE_VERSION.to_string(),
            ruleset_version: entry.ruleset_version.to_string(),
        })
        .collect()
}

/// Return `true` when `code` is one of the 17 registered deterministic engines dispatched by `run_engine`.
pub fn is_supported_methodology(code: &str) -> bool {
    let norm = code.trim().to_ascii_uppercase();
    lookup_dispatchable(&norm).is_some()
}

/// Return `true` when `code` is any of the 19 cataloged methodologies (17 dispatchable + `W1` + `R1`).
pub(crate) fn is_cataloged_methodology(code: &str) -> bool {
    let norm = code.trim().to_ascii_uppercase();
    lookup_catalog(&norm).is_some()
}

/// Validate a citation/source URL strictly as a safe public HTTPS URL (max 2,048 chars).
pub(crate) fn validate_safe_citation_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    validate_safe_http_url_opts(trimmed, true, false, 2048).ok()
}

/// Locate byte spans `(start, end)` of complete `[REDACTED_[A-Z0-9_]+]` tokens so truncation
/// never leaves an incomplete redaction placeholder.
fn redaction_token_byte_spans(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let prefix = b"[REDACTED_";
    let mut spans = Vec::new();
    let mut i = 0;
    while i + prefix.len() < bytes.len() {
        if bytes[i..].starts_with(prefix) {
            let mut j = i + prefix.len();
            while j < bytes.len()
                && (bytes[j].is_ascii_uppercase() || bytes[j].is_ascii_digit() || bytes[j] == b'_')
            {
                j += 1;
            }
            if j > i + prefix.len() && j < bytes.len() && bytes[j] == b']' {
                spans.push((i, j + 1));
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    spans
}

/// Scrub DPDP PII on full un-sliced text, truncate without bisecting `[REDACTED_*]` tokens or
/// alphanumeric words, and run BNS Sec 356 neutrality sanitization *after* final truncation so
/// split statutory phrases ("Prevention of Corruption…") or words ("stealth" -> "steal") never
/// trip `scan_forbidden_terms`.
pub(crate) fn truncate_scrubbed_then_neutralize(
    raw: &str,
    max_chars: usize,
    append_ellipsis: bool,
) -> String {
    let scrubbed_owned = scrub_pii(raw);
    let scrubbed = scrubbed_owned.trim();
    if max_chars == 0 {
        return String::new();
    }
    if scrubbed.chars().count() <= max_chars {
        return sanitize_external_neutrality_text(scrubbed);
    }
    let budget = if append_ellipsis && max_chars > 1 {
        max_chars - 1
    } else {
        max_chars
    };
    let mut cut = aiwatchdogs_core::safety::truncate_preserving_redaction_tokens(scrubbed, budget);
    let redaction_spans = redaction_token_byte_spans(scrubbed);
    if let Some(&(rs, _)) = redaction_spans
        .iter()
        .find(|&&(rs, re)| rs < cut.len() && cut.len() < re)
    {
        if let Some(prefix) = scrubbed.get(..rs) {
            cut = prefix.trim_end().to_string();
        }
    }
    if cut.len() < scrubbed.len() {
        let ends_alnum = cut.chars().last().is_some_and(char::is_alphanumeric);
        let next_alnum = scrubbed
            .get(cut.len()..)
            .and_then(|s| s.chars().next())
            .is_some_and(char::is_alphanumeric);
        if ends_alnum && next_alnum {
            if let Some(ws_idx) = cut.rfind(|c: char| !c.is_alphanumeric()) {
                let end_idx = if cut[ws_idx..].starts_with(']') {
                    ws_idx + 1
                } else {
                    ws_idx
                };
                let candidate = cut[..end_idx].trim_end();
                let splits_redaction = redaction_spans
                    .iter()
                    .any(|&(rs, re)| rs < candidate.len() && candidate.len() < re);
                if !candidate.is_empty() && !candidate.ends_with('[') && !splits_redaction {
                    cut = candidate.to_string();
                }
            }
        }
    }
    if append_ellipsis {
        let trimmed = cut.trim_end();
        cut = format!("{trimmed}…");
    }
    sanitize_external_neutrality_text(&scrub_pii(&cut))
}

/// Extract a character window `[start_c..end_c]` from an already-PII-scrubbed string without
/// bisecting `[REDACTED_*]` placeholders or alphanumeric words on either edge, then apply
/// BNS Sec 356 neutrality sanitization *after* final slicing.
pub(crate) fn slice_scrubbed_char_window(scrubbed: &str, start_c: usize, end_c: usize) -> String {
    let chars: Vec<char> = scrubbed.chars().collect();
    let total = chars.len();
    if total == 0 {
        return String::new();
    }
    let mut s = start_c.min(total);
    let mut e = end_c.min(total);
    if e < s {
        e = s;
    }

    // Locate all `[REDACTED_...]` char spans so neither boundary can ever bisect one.
    let mut redaction_spans: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < total {
        if chars[i] == '[' {
            let prefix = ['[', 'R', 'E', 'D', 'A', 'C', 'T', 'E', 'D', '_'];
            if i + prefix.len() < total && chars[i..i + prefix.len()] == prefix {
                let mut j = i + prefix.len();
                while j < total
                    && (chars[j].is_ascii_uppercase()
                        || chars[j].is_ascii_digit()
                        || chars[j] == '_')
                {
                    j += 1;
                }
                if j < total && chars[j] == ']' {
                    redaction_spans.push((i, j + 1));
                    i = j + 1;
                    continue;
                }
            }
        }
        i += 1;
    }

    for &(rs, re) in &redaction_spans {
        if rs < s && s < re {
            // Prefer moving left boundary past the bisected placeholder if content remains; else include whole token.
            s = if re < e { re } else { rs };
        }
        if rs < e && e < re {
            // Never emit a truncated placeholder tail: snap end back to start of token (or end if window would empty).
            e = if rs > s { rs } else { re };
        }
    }

    // Avoid splitting an alphanumeric word mid-token on the left edge.
    if s > 0 && s < e && chars[s - 1].is_alphanumeric() && chars[s].is_alphanumeric() {
        let mut cand = s;
        while cand < e && chars[cand].is_alphanumeric() {
            cand += 1;
        }
        while cand < e && chars[cand].is_whitespace() {
            cand += 1;
        }
        if cand < e
            && !redaction_spans
                .iter()
                .any(|&(rs, re)| rs < cand && cand < re)
        {
            s = cand;
        }
    }

    // Avoid splitting an alphanumeric word mid-token on the right edge (e.g., "stealth" -> "steal").
    if e < total && e > s && chars[e - 1].is_alphanumeric() && chars[e].is_alphanumeric() {
        let mut cand = e;
        while cand > s && chars[cand - 1].is_alphanumeric() {
            cand -= 1;
        }
        if cand > s
            && !redaction_spans
                .iter()
                .any(|&(rs, re)| rs < cand && cand < re)
        {
            e = cand;
        }
    }

    let raw_slice: String = chars[s..e].iter().collect();
    let trimmed = raw_slice.trim();
    let lead_ell = if s > 0 { "…" } else { "" };
    let trail_ell = if e < total { "…" } else { "" };
    let combined = format!("{lead_ell}{trimmed}{trail_ell}");
    sanitize_external_neutrality_text(&scrub_pii(&combined))
}

/// Missing roles use the methodology's default. An invalid role must never
/// silently change which document is responsible for a piece of evidence.
pub(crate) fn secondary_document_role(
    spec: &Map<String, Value>,
    valid_roles: &[&str],
) -> Option<String> {
    let raw = match spec.get("secondary_role") {
        None | Some(Value::Null) => "",
        Some(value) => value.as_str()?,
    };
    let role = raw.trim().to_ascii_lowercase();
    valid_roles.contains(&role.as_str()).then_some(role)
}

/// Full date and timestamp formats used in public tenders and scheme exports.
/// Offset timestamps follow the same India-time conversion as reporting dates.
pub(crate) fn parse_portal_date(val: Option<&Value>) -> Option<chrono::NaiveDate> {
    parse_portal_datetime(val).map(|dt| dt.date())
}

/// Keep sub-day precision for elapsed bid windows. Date-only values
/// represent local midnight. A malformed timestamp cannot fall back to
/// a valid date prefix.
pub(crate) fn parse_portal_datetime(val: Option<&Value>) -> Option<chrono::NaiveDateTime> {
    use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime};
    let raw = val?.as_str()?.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw)
        .or_else(|_| DateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f%z"))
    {
        let ist = FixedOffset::east_opt(5 * 3600 + 30 * 60)?;
        return dt.naive_utc().checked_add_offset(ist);
    }
    for fmt in [
        "%Y-%m-%d", "%d-%b-%Y", "%d/%b/%Y", "%d-%m-%Y", "%d/%m/%Y", "%Y/%m/%d",
    ] {
        if let Ok(date) = NaiveDate::parse_from_str(raw, fmt) {
            return date.and_hms_opt(0, 0, 0);
        }
    }
    [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M",
        "%d-%b-%Y %I:%M %p",
        "%d-%b-%Y %H:%M",
        "%d/%b/%Y %I:%M %p",
        "%d/%b/%Y %H:%M",
        "%d-%m-%Y %H:%M:%S",
        "%d-%m-%Y %H:%M",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d %H:%M",
    ]
    .iter()
    .find_map(|fmt| NaiveDateTime::parse_from_str(raw, fmt).ok())
}

pub(crate) fn normalize_as_of_date_val(val: Option<&Value>) -> Option<String> {
    parse_reporting_date(val?.as_str()?).map(|date| date.to_string())
}

fn invalid_cutoff() -> EngineError {
    EngineError::InvalidContext("as_of_date must be a complete calendar date or timestamp".into())
}

fn resolve_as_of_date(code: &str, ctx: &Context) -> Result<Option<String>, EngineError> {
    let top = first_non_blank_value(ctx, &["as_of_date"]);
    if let Some(date) = normalize_as_of_date_val(top) {
        return Ok(Some(date));
    }
    let own = METHODOLOGY_CONTEXT_OWNERS
        .iter()
        .find_map(|&(key, owner)| (owner == code).then_some(key))
        .and_then(|key| ctx.get(key))
        .and_then(Value::as_object)
        .and_then(|obj| first_non_blank_value(obj, &["as_of_date"]));
    if let Some(date) = normalize_as_of_date_val(own) {
        return Ok(Some(date));
    }
    // Legacy snapshots also stored the cutoff under arbitrary metadata keys.
    // Only consider generic rule context, in deterministic key order.
    let mut keys: Vec<&String> = ctx.keys().collect();
    keys.sort();
    for key in keys {
        if NON_RULE_CONTEXT_KEYS.contains(&key.as_str())
            || STRIPPED_ENGINE_CTX_KEYS.contains(&key.as_str())
            || METHODOLOGY_CONTEXT_OWNERS
                .iter()
                .any(|&(block, _)| block == key)
        {
            continue;
        }
        if let Some(date) = normalize_as_of_date_val(ctx[key].get("as_of_date")) {
            return Ok(Some(date));
        }
    }
    if top.is_some() || own.is_some() {
        return Err(invalid_cutoff());
    }
    Ok(None)
}

fn canonicalize_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), canonicalize_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

fn clamp_limit_keys(ctx: &mut Map<String, Value>) {
    if let Some(raw_rows) = ctx.get("max_rows").cloned() {
        let parsed = match raw_rows {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        };
        if let Some(n) = parsed {
            ctx.insert("max_rows".to_string(), Value::from(n.clamp(1, 50_000)));
        } else {
            ctx.remove("max_rows");
        }
    }
    if let Some(raw_leads) = ctx.get("max_leads").cloned() {
        let parsed = match raw_leads {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        };
        if let Some(n) = parsed {
            ctx.insert("max_leads".to_string(), Value::from(n.clamp(1, 50)));
        } else {
            ctx.remove("max_leads");
        }
    }
}

fn is_foreign_methodology_block(key: &str, code: &str) -> bool {
    METHODOLOGY_CONTEXT_OWNERS
        .iter()
        .any(|&(blk_key, owner_code)| blk_key == key && owner_code != code)
}

fn canonical_rule_config(code: &str, ctx: &Context) -> Map<String, Value> {
    let mut keys: Vec<&String> = ctx.keys().collect();
    keys.sort();
    let mut out = Map::new();
    for k in keys {
        if NON_RULE_CONTEXT_KEYS.contains(&k.as_str())
            || is_foreign_methodology_block(k.as_str(), code)
        {
            continue;
        }
        if let Some(v) = ctx.get(k) {
            out.insert(k.clone(), canonicalize_value(v));
        }
    }
    clamp_limit_keys(&mut out);
    out
}

fn canonical_json_string(val: &Value) -> String {
    serde_json::to_string(&canonicalize_value(val)).unwrap_or_default()
}

/// Build the complete deterministic fingerprint manifest for any cataloged methodology engine
/// (all 17 dispatchable engines plus standalone `W1` and `R1`).
pub fn get_engine_fingerprint(
    code: &str,
    ctx: &Context,
    as_of_override: Option<&str>,
) -> Result<Value, EngineError> {
    let norm_code = code.trim().to_ascii_uppercase();
    let Some(entry) = lookup_catalog(&norm_code) else {
        return Err(EngineError::UnknownMethodology(code.to_string()));
    };
    let Some(engine_module_sha256) = engine_module_sha256(&norm_code) else {
        return Err(EngineError::UnknownMethodology(code.to_string()));
    };

    let normalized_as_of = match as_of_override {
        Some(raw) => Some(
            parse_reporting_date(raw)
                .ok_or_else(invalid_cutoff)?
                .to_string(),
        ),
        None => resolve_as_of_date(&norm_code, ctx)?,
    };
    let rule_cfg = canonical_rule_config(&norm_code, ctx);
    let cfg_json = canonical_json_string(&Value::Object(rule_cfg.clone()));
    let config_hash = compute_sha256(cfg_json.as_bytes());

    let registry_sha256 = registry_source_sha256();
    let core_sha256 = aiwatchdogs_core::source_fingerprint();
    let connectors_sha256 = aiwatchdogs_connectors::source_fingerprint();
    let verifiers_sha256 = verifiers_source_sha256();

    let mut core_map = Map::new();
    core_map.insert("methodology_code".into(), Value::String(norm_code));
    core_map.insert(
        "engine_version".into(),
        Value::String(ENGINE_VERSION.into()),
    );
    core_map.insert(
        "ruleset_version".into(),
        Value::String(entry.ruleset_version.into()),
    );
    core_map.insert(
        "engine_module_sha256".into(),
        Value::String(engine_module_sha256.to_string()),
    );
    core_map.insert(
        "registry_sha256".into(),
        Value::String(registry_sha256.to_string()),
    );
    core_map.insert("core_sha256".into(), Value::String(core_sha256.to_string()));
    core_map.insert(
        "projects_sha256".into(),
        Value::String(projects_source_sha256().to_string()),
    );
    core_map.insert(
        "connectors_sha256".into(),
        Value::String(connectors_sha256.to_string()),
    );
    core_map.insert(
        "verifiers_sha256".into(),
        Value::String(verifiers_sha256.to_string()),
    );
    core_map.insert(
        "crowdsourcecompute_sha256".into(),
        Value::String(protocol_dependency_sha256().to_string()),
    );
    core_map.insert("config_hash".into(), Value::String(config_hash));
    core_map.insert(
        "as_of_date".into(),
        normalized_as_of.map(Value::String).unwrap_or(Value::Null),
    );

    let core_json = canonical_json_string(&Value::Object(core_map.clone()));
    let combined_hash = compute_sha256(core_json.as_bytes());

    core_map.insert("effective_config".into(), Value::Object(rule_cfg));
    core_map.insert("combined_hash".into(), Value::String(combined_hash));
    Ok(Value::Object(core_map))
}

/// Build the canonical task fingerprint/execution context from a task `payload` object.
///
/// Mirrors `aiwatchdogs_cli::runner::build_task_context` for rule-affecting keys so
/// `reproduce_suite`, `get_engine_script_hash`, and live CLI `run_engine` compute identical
/// `script_hash` values across every manifest task:
/// 1. Starts from `payload.context` excluding non-rule transport and limit keys.
/// 2. Uses the first valid task reporting date in the worker's priority order.
///    Promotes other non-null audit fields from the snapshot or payload when absent.
/// 3. Clamps `max_rows` and `max_leads` identically to the worker.
pub fn build_canonical_fingerprint_context(payload: &Value) -> Map<String, Value> {
    let mut ctx = Map::new();
    let Some(payload_obj) = payload.as_object() else {
        return ctx;
    };

    if let Some(nested) = payload_obj.get("context").and_then(Value::as_object) {
        for (k, v) in nested {
            if !STRIPPED_ENGINE_CTX_KEYS.contains(&k.as_str())
                && !NON_RULE_CONTEXT_KEYS.contains(&k.as_str())
            {
                ctx.insert(k.clone(), v.clone());
            }
        }
    }

    let inputs = payload_obj
        .get("audit_context_fields")
        .and_then(Value::as_object)
        .unwrap_or(payload_obj);
    if let Some(date) =
        task_reporting_dates(payload_obj).find_map(|v| normalize_as_of_date_val(Some(v)))
    {
        ctx.insert("as_of_date".into(), Value::String(date));
    } else if let Some(raw) = task_reporting_dates(payload_obj).next() {
        // Keep explicit invalid cutoffs visible to run_engine and hash validation.
        ctx.insert("as_of_date".into(), raw.clone());
    }
    for &key in AUDIT_CONTEXT_FIELDS {
        if STRIPPED_ENGINE_CTX_KEYS.contains(&key) || NON_RULE_CONTEXT_KEYS.contains(&key) {
            continue;
        }
        if let Some(v) = inputs.get(key).filter(|val| !val.is_null()) {
            if !ctx.contains_key(key) {
                ctx.insert(key.to_string(), v.clone());
            }
        }
    }

    if let Some(explicit_method) = ctx
        .get("methodology_code")
        .or_else(|| payload_obj.get("methodology_code"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase)
    {
        for &(blk_key, owner_code) in METHODOLOGY_CONTEXT_OWNERS {
            if explicit_method != owner_code {
                ctx.remove(blk_key);
            }
        }
    }

    clamp_limit_keys(&mut ctx);

    ctx
}

const MAX_FORBIDDEN_TERM_SCAN_DEPTH: usize = 32;

fn sanitize_value_neutrality(val: &Value, depth: usize) -> Result<Value, EngineError> {
    if depth > MAX_FORBIDDEN_TERM_SCAN_DEPTH {
        return Err(EngineError::InvalidContext(format!(
            "engine_meta nesting depth exceeds maximum ({MAX_FORBIDDEN_TERM_SCAN_DEPTH})"
        )));
    }
    match val {
        Value::String(s) => Ok(Value::String(sanitize_external_neutrality_text(s))),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(sanitize_value_neutrality(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(k.clone(), sanitize_value_neutrality(v, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

fn scan_value_forbidden_terms(val: &Value, path: &str, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_FORBIDDEN_TERM_SCAN_DEPTH {
        out.push(format!(
            "{path}: nesting depth exceeds maximum ({MAX_FORBIDDEN_TERM_SCAN_DEPTH})"
        ));
        return;
    }
    match val {
        Value::String(s) => {
            if !s.trim().is_empty() {
                for term in scan_forbidden_terms(s) {
                    out.push(format!("{path}: forbidden term '{term}'"));
                }
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                scan_value_forbidden_terms(item, &format!("{path}[{idx}]"), depth + 1, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if !k.trim().is_empty() {
                    for term in scan_forbidden_terms(k) {
                        out.push(format!("{path}.{k}: forbidden key term '{term}'"));
                    }
                }
                scan_value_forbidden_terms(v, &format!("{path}.{k}"), depth + 1, out);
            }
        }
        _ => {}
    }
}

/// Compute the deterministic combined SHA-256 script/config fingerprint for a methodology engine.
pub fn get_engine_script_hash(code: &str, ctx: &Context) -> Result<String, EngineError> {
    let manifest = get_engine_fingerprint(code, ctx, None)?;
    Ok(manifest
        .get("combined_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string())
}

fn scrub_opt_string(opt: Option<String>) -> Option<String> {
    opt.map(|s| scrub_pii(&s))
}

fn url_contains_email_pii(clean_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(clean_url) else {
        return true;
    };
    let raw_path = parsed.path();
    if scrub_pii_with_tags(raw_path).1.iter().any(|t| t == "email") {
        return true;
    }
    let decoded_path = percent_encoding::percent_decode_str(raw_path).decode_utf8_lossy();
    if scrub_pii_with_tags(&decoded_path)
        .1
        .iter()
        .any(|t| t == "email")
    {
        return true;
    }
    if parsed.query_pairs().any(|(k, v)| {
        scrub_pii_with_tags(&k).1.iter().any(|t| t == "email")
            || scrub_pii_with_tags(&v).1.iter().any(|t| t == "email")
    }) {
        return true;
    }
    if let Some(frag) = parsed.fragment() {
        let decoded = percent_encoding::percent_decode_str(frag).decode_utf8_lossy();
        if scrub_pii_with_tags(&decoded).1.iter().any(|t| t == "email") {
            return true;
        }
    }
    false
}

/// Validate canonical citation/lead URLs via `validate_safe_citation_url` (which rejects
/// non-HTTPS, private hosts, and embedded userinfo/credentials) without running free-text PII
/// replacement over URL path/ID segments (ENG-26). Rejects URLs whose path/query/fragment carries
/// email PII and clears the paired SHA-256 (plus legacy `sha256` on citations) rather than
/// emitting a corrupted `[REDACTED_*]` URL.
fn sanitize_verified_source_url(
    url: &mut Option<String>,
    sha256: &mut Option<String>,
    legacy_sha256: Option<&mut Option<String>>,
) {
    if let Some(raw_url) = url.take() {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            *url = None;
        } else if let Some(clean_url) = validate_safe_citation_url(trimmed) {
            if url_contains_email_pii(&clean_url) {
                *url = None;
                *sha256 = None;
                if let Some(legacy) = legacy_sha256 {
                    *legacy = None;
                }
            } else {
                *url = Some(clean_url);
            }
        } else {
            *url = None;
            *sha256 = None;
            if let Some(legacy) = legacy_sha256 {
                *legacy = None;
            }
        }
    }
}

fn scrub_citation_in_place(cit: &mut Citation, method: &str) -> Result<(), EngineError> {
    cit.source_sha256 = scrub_opt_string(cit.source_sha256.take());
    cit.locator = scrub_opt_string(cit.locator.take());
    cit.excerpt = scrub_opt_string(cit.excerpt.take());
    cit.role = scrub_opt_string(cit.role.take());
    cit.source = scrub_opt_string(cit.source.take());
    cit.quote = scrub_opt_string(cit.quote.take());
    cit.sha256 = scrub_opt_string(cit.sha256.take());

    sanitize_verified_source_url(
        &mut cit.source_url,
        &mut cit.source_sha256,
        Some(&mut cit.sha256),
    );

    if !cit.extra.is_empty() {
        let extra_val = Value::Object(std::mem::take(&mut cit.extra));
        let (scrubbed_extra, tags) = scrub_pii_in_value_with_tags(&extra_val);
        if tags.iter().any(|t| t == DEPTH_EXCEEDED_TAG) {
            return Err(EngineError::InvalidContext(format!(
                "Engine {method} emitted citation.extra exceeding PII scrub depth limit"
            )));
        }
        match scrubbed_extra {
            Value::Object(map) => cit.extra = map,
            _ => {
                return Err(EngineError::InvalidContext(format!(
                    "Engine {method} citation.extra PII scrub produced non-object value"
                )));
            }
        }
    }
    Ok(())
}

fn sanitize_and_lint_lead(
    mut lead: AuditLead,
    ruleset_version: &str,
) -> Result<AuditLead, EngineError> {
    lead.sanitize();
    lead.title = scrub_pii(&lead.title);
    lead.summary = scrub_pii(&lead.summary);
    lead.entity_name = scrub_pii(&lead.entity_name);
    lead.suggested_authority = scrub_pii(&lead.suggested_authority);
    lead.rule_triggered = scrub_pii(&lead.rule_triggered);
    lead.jurisdiction = scrub_pii(&lead.jurisdiction);
    lead.fiscal_year = scrub_pii(&lead.fiscal_year);
    lead.fiscal_year_start = scrub_opt_string(lead.fiscal_year_start.take());
    lead.fiscal_year_end = scrub_opt_string(lead.fiscal_year_end.take());
    lead.amount_type = scrub_opt_string(lead.amount_type.take());
    lead.source_locator = scrub_opt_string(lead.source_locator.take());
    lead.editorial_interpretation = scrub_opt_string(lead.editorial_interpretation.take());
    lead.plain_brief = scrub_opt_string(lead.plain_brief.take());
    lead.plain_detail = scrub_opt_string(lead.plain_detail.take());
    lead.artifact_sha256 = scrub_opt_string(lead.artifact_sha256.take());
    lead.benign_explanations = lead
        .benign_explanations
        .into_iter()
        .map(|s| scrub_pii(&s))
        .collect();

    // Defense-in-depth URL validation on lead.source_url (VB-H58 / ENG-26).
    sanitize_verified_source_url(&mut lead.source_url, &mut lead.artifact_sha256, None);

    // Recursively scrub anomaly_metrics (fail closed on depth-exceeded tag).
    let (scrubbed_metrics, metric_tags) =
        scrub_pii_in_value_with_tags(&Value::Object(lead.anomaly_metrics));
    if metric_tags.iter().any(|t| t == DEPTH_EXCEEDED_TAG) {
        return Err(EngineError::InvalidContext(format!(
            "Engine {} emitted anomaly_metrics exceeding PII scrub depth limit",
            lead.methodology_code
        )));
    }
    if let Value::Object(m) = scrubbed_metrics {
        lead.anomaly_metrics = m;
    } else {
        return Err(EngineError::InvalidContext(format!(
            "Engine {} anomaly_metrics PII scrub produced non-object value",
            lead.methodology_code
        )));
    }

    // Scrub and URL-validate every Citation in-place (never fail open on deserialization error).
    let method_code = lead.methodology_code.clone();
    for cit in &mut lead.citations {
        scrub_citation_in_place(cit, &method_code)?;
    }

    if lead.ruleset_version.as_deref().unwrap_or("").is_empty() {
        lead.ruleset_version = Some(ruleset_version.to_string());
    }

    let citation_excerpts = lead
        .citations
        .iter()
        .filter_map(|c| c.excerpt.as_deref())
        .filter(|s| !s.trim().is_empty())
        .collect::<Vec<_>>()
        .join(" ");

    let mut extra_fields: Vec<(&str, &str)> = vec![
        ("entity_name", lead.entity_name.as_str()),
        ("suggested_authority", lead.suggested_authority.as_str()),
        ("rule_triggered", lead.rule_triggered.as_str()),
        ("jurisdiction", lead.jurisdiction.as_str()),
        ("fiscal_year", lead.fiscal_year.as_str()),
    ];
    if let Some(fys) = lead
        .fiscal_year_start
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        extra_fields.push(("fiscal_year_start", fys));
    }
    if let Some(fye) = lead
        .fiscal_year_end
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        extra_fields.push(("fiscal_year_end", fye));
    }
    if let Some(loc) = lead
        .source_locator
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        extra_fields.push(("source_locator", loc));
    }
    if let Some(ed) = lead
        .editorial_interpretation
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        extra_fields.push(("editorial_interpretation", ed));
    }
    if let Some(pb) = lead
        .plain_brief
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        extra_fields.push(("plain_brief", pb));
    }
    if let Some(pd) = lead
        .plain_detail
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        extra_fields.push(("plain_detail", pd));
    }
    if !citation_excerpts.trim().is_empty() {
        extra_fields.push(("citations.excerpt", citation_excerpts.as_str()));
    }

    let lint = lint_lead_neutrality(
        &lead.title,
        &lead.summary,
        &lead.benign_explanations,
        Some(&extra_fields),
    );
    let mut violations = lint.violations;
    scan_value_forbidden_terms(
        &Value::Object(lead.anomaly_metrics.clone()),
        "anomaly_metrics",
        0,
        &mut violations,
    );
    let cits_val = serde_json::to_value(&lead.citations).map_err(|e| {
        EngineError::InvalidContext(format!(
            "Engine {} failed serializing citations for neutrality lint: {e}",
            lead.methodology_code
        ))
    })?;
    scan_value_forbidden_terms(&cits_val, "citations", 0, &mut violations);
    if !violations.is_empty() {
        return Err(EngineError::InvalidContext(format!(
            "Engine {} emitted lead failing neutrality lint: {:?}",
            lead.methodology_code, violations
        )));
    }

    if let Ok(lead_val) = serde_json::to_value(&lead) {
        let plain = render_plain_finding(&lead_val);
        if lead
            .plain_brief
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
            && !plain.brief.is_empty()
        {
            let clean_brief = sanitize_external_neutrality_text(&scrub_pii(&plain.brief));
            lead.plain_brief = Some(clean_brief);
        }
        if lead
            .plain_detail
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
            && !plain.detail.is_empty()
        {
            let clean_detail = sanitize_external_neutrality_text(&scrub_pii(&plain.detail));
            lead.plain_detail = Some(clean_detail);
        }
    }

    Ok(lead)
}

fn non_empty_sha_lower(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

fn has_non_empty_str(val: Option<&Value>) -> bool {
    val.and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
}

fn is_explicit_false(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(false)) => true,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("false"),
        _ => false,
    }
}

pub(crate) fn record_is_secondary(rec: &Record) -> bool {
    rec.get("document")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|d| d.eq_ignore_ascii_case("secondary"))
}

pub(crate) fn digest_gate_failure_reason(
    records: &[Record],
    ctx: &Context,
) -> Option<&'static str> {
    let expected_sha = non_empty_sha_lower(ctx.get("expected_sha256"));
    let observed_sha = non_empty_sha_lower(ctx.get("observed_sha256"));
    let primary_ctx_mismatch = expected_sha
        .as_ref()
        .zip(observed_sha.as_ref())
        .is_some_and(|(exp, obs)| exp != obs);
    let primary_rec_mismatch = expected_sha.as_deref().is_some_and(|exp| {
        records.iter().any(|rec| {
            !record_is_secondary(rec)
                && ["observed_sha256", "sha256"]
                    .iter()
                    .any(|k| non_empty_sha_lower(rec.get(*k)).is_some_and(|sha| sha != exp))
        })
    });
    let primary_sha_mismatch = primary_ctx_mismatch || primary_rec_mismatch;
    let primary_digest_failed = is_explicit_false(ctx.get("digest_verified"));

    let expected_sec_sha = non_empty_sha_lower(ctx.get("secondary_expected_sha256"));
    let has_secondary_records_ctx = ctx
        .get("secondary_records")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    let has_secondary_doc_record = records.iter().any(record_is_secondary);
    let has_secondary_context = expected_sec_sha.is_some()
        || has_non_empty_str(ctx.get("secondary_sha256"))
        || has_non_empty_str(ctx.get("secondary_observed_sha256"))
        || has_non_empty_str(ctx.get("observed_secondary_sha256"))
        || has_non_empty_str(ctx.get("secondary_url"))
        || has_non_empty_str(ctx.get("secondary_dataset_url"))
        || has_non_empty_str(ctx.get("secondary_path"))
        || has_secondary_records_ctx
        || has_secondary_doc_record;

    let secondary_digest_failed =
        has_secondary_context && is_explicit_false(ctx.get("secondary_digest_verified"));
    let secondary_ctx_sha_mismatch = has_secondary_context
        && expected_sec_sha.as_deref().is_some_and(|exp| {
            [
                "secondary_observed_sha256",
                "observed_secondary_sha256",
                "secondary_sha256",
            ]
            .iter()
            .any(|k| non_empty_sha_lower(ctx.get(*k)).is_some_and(|sha| sha != exp))
        });
    let secondary_rec_sha_mismatch = has_secondary_context
        && expected_sec_sha.as_deref().is_some_and(|exp| {
            let rec_mismatch = records.iter().any(|rec| {
                let keys: &[&str] = if record_is_secondary(rec) {
                    &["secondary_sha256", "observed_sha256", "sha256"]
                } else {
                    &["secondary_sha256"]
                };
                keys.iter()
                    .any(|k| non_empty_sha_lower(rec.get(*k)).is_some_and(|sha| sha != exp))
            });
            let ctx_sec_recs_mismatch = ctx
                .get("secondary_records")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter().filter_map(Value::as_object).any(|sr| {
                        ["secondary_sha256", "observed_sha256", "sha256"]
                            .iter()
                            .any(|k| non_empty_sha_lower(sr.get(*k)).is_some_and(|sha| sha != exp))
                    })
                });
            rec_mismatch || ctx_sec_recs_mismatch
        });
    let secondary_sha_mismatch = secondary_ctx_sha_mismatch || secondary_rec_sha_mismatch;

    if primary_sha_mismatch {
        Some("primary_sha256_mismatch")
    } else if secondary_sha_mismatch {
        Some("secondary_sha256_mismatch")
    } else if primary_digest_failed || secondary_digest_failed {
        Some("digest_verification_failed")
    } else {
        None
    }
}

pub(crate) fn digest_gate_failure_reason_for_code(
    code: &str,
    records: &[Record],
    ctx: &Context,
) -> Option<&'static str> {
    if code.eq_ignore_ascii_case("P6") {
        let (primary_rows, secondary_pages, _) =
            crate::parliaments_to_do_list::split_primary_and_secondary(records);
        let mut tagged: Vec<Record> =
            Vec::with_capacity(records.len() + primary_rows.len() + secondary_pages.len());
        // Preserve outer wrapper SHA metadata (if a wrapper object itself carried sha256/secondary_sha256)
        // without misclassifying untagged secondary PDF rows as primary.
        for rec in records {
            let is_direct_p6_row = [
                "assuNo",
                "oassuNo",
                "textOfAssurance",
                "extent",
                "page",
                "raw_text",
            ]
            .iter()
            .any(|k| rec.contains_key(*k));
            if !is_direct_p6_row
                && ["observed_sha256", "sha256", "secondary_sha256"]
                    .iter()
                    .any(|k| rec.contains_key(*k))
            {
                tagged.push(rec.clone());
            }
        }
        for mut pri in primary_rows {
            pri.insert("document".into(), Value::String("primary".to_string()));
            tagged.push(pri);
        }
        for mut sec in secondary_pages {
            sec.insert("document".into(), Value::String("secondary".to_string()));
            tagged.push(sec);
        }
        return digest_gate_failure_reason(&tagged, ctx);
    }
    digest_gate_failure_reason(records, ctx)
}

pub(crate) fn digest_gate_failure_engine_output(
    code: &str,
    records: &[Record],
    ctx: &Context,
    amount_type: &str,
) -> Option<EngineOutput> {
    let reason = digest_gate_failure_reason_for_code(code, records, ctx)?;
    let uneval_count = records.len().max(1);
    let summary = format!("{code} unevaluable: artifact SHA-256 verification failed ({reason}).");
    let mut engine_meta = Map::new();
    engine_meta.insert("verdict".into(), Value::String("unevaluable".to_string()));
    engine_meta.insert("reason".into(), Value::String(reason.to_string()));
    engine_meta.insert("unevaluable_count".into(), Value::from(uneval_count));
    engine_meta.insert("summary".into(), Value::String(summary.clone()));
    Some(EngineOutput {
        leads: Vec::new(),
        cleared_count: 0,
        unevaluable_count: uneval_count,
        monetary_audited_inr: 0.0,
        omitted_leads: 0,
        amount_type: amount_type.to_string(),
        engine_meta,
    })
}

/// Run one of the 17 registered deterministic civic-audit engines with fingerprint manifest,
/// nested `as_of_date` propagation, DPDP PII scrub, BNS Sec 356 neutrality lint, and plain briefs.
pub fn run_engine(
    code: &str,
    records: &[Record],
    ctx: &Context,
) -> Result<EngineRunResult, EngineError> {
    let norm_code = code.trim().to_ascii_uppercase();
    let Some(entry) = lookup_dispatchable(&norm_code) else {
        return Err(EngineError::UnknownMethodology(code.to_string()));
    };

    let digest_failure = digest_gate_failure_reason_for_code(&norm_code, records, ctx);
    let secondary_path_unloaded = matches!(norm_code.as_str(), "P8" | "P9" | "P10")
        && first_non_blank_value(ctx, &["secondary_path"]).is_some()
        && !records.iter().any(record_is_secondary);

    let keep_secondary_url = CITATION_SECONDARY_URL_METHODS.contains(&norm_code.as_str());
    let mut effective_ctx = Context::new();
    for (k, v) in ctx {
        let strip = (STRIPPED_ENGINE_CTX_KEYS.contains(&k.as_str())
            && !(keep_secondary_url && (k == "secondary_url" || k == "secondary_dataset_url")))
            || is_foreign_methodology_block(k.as_str(), &norm_code);
        if !strip {
            effective_ctx.insert(k.clone(), v.clone());
        }
    }
    clamp_limit_keys(&mut effective_ctx);

    let normalized_as_of = resolve_as_of_date(&norm_code, &effective_ctx)?;
    if let Some(aod) = &normalized_as_of {
        effective_ctx.insert("as_of_date".into(), Value::String(aod.clone()));
    } else {
        effective_ctx.remove("as_of_date");
    }

    if let Some(reason) = digest_failure {
        let fingerprint =
            get_engine_fingerprint(&norm_code, &effective_ctx, normalized_as_of.as_deref())?;
        let script_hash = fingerprint
            .get("combined_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let uneval_count = records.len().max(1);
        let summary =
            format!("{norm_code} unevaluable: artifact SHA-256 verification failed ({reason}).");
        let mut engine_meta = Map::new();
        engine_meta.insert("verdict".into(), Value::String("unevaluable".to_string()));
        engine_meta.insert("reason".into(), Value::String(reason.to_string()));
        engine_meta.insert("unevaluable_count".into(), Value::from(uneval_count));
        engine_meta.insert("summary".into(), Value::String(summary.clone()));
        if let Some(ref aod) = normalized_as_of {
            engine_meta.insert("as_of_date".into(), Value::String(aod.clone()));
        }
        let mut res = EngineRunResult {
            methodology_code: norm_code,
            engine_version: ENGINE_VERSION.to_string(),
            ruleset_version: entry.ruleset_version.to_string(),
            script_hash,
            summary,
            records_scanned: records.len(),
            monetary_audited_inr: 0.0,
            leads: Vec::new(),
            omitted_leads: 0,
            cleared_count: 0,
            unevaluable_count: uneval_count,
            as_of_date: normalized_as_of,
            fingerprint_manifest: fingerprint,
            engine_meta,
            amount_type: String::new(),
        };
        res.sanitize();
        return Ok(res);
    }

    if secondary_path_unloaded {
        let fingerprint =
            get_engine_fingerprint(&norm_code, &effective_ctx, normalized_as_of.as_deref())?;
        let script_hash = fingerprint
            .get("combined_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let amount_type = match norm_code.as_str() {
            "P8" => "public_commitment_reversal",
            "P9" => "public_examination_conduct",
            "P10" => "custody_overrun_and_contempt",
            _ => "",
        };
        let summary = format!(
            "{norm_code} unevaluable: configured secondary document failed to load (0 secondary records)."
        );
        let mut engine_meta = Map::new();
        engine_meta.insert("verdict".into(), Value::String("unevaluable".to_string()));
        engine_meta.insert(
            "reason".into(),
            Value::String("secondary_document_unloaded".to_string()),
        );
        engine_meta.insert("unevaluable_count".into(), Value::from(1_usize));
        engine_meta.insert("summary".into(), Value::String(summary.clone()));
        if let Some(ref aod) = normalized_as_of {
            engine_meta.insert("as_of_date".into(), Value::String(aod.clone()));
        }
        let mut res = EngineRunResult {
            methodology_code: norm_code,
            engine_version: ENGINE_VERSION.to_string(),
            ruleset_version: entry.ruleset_version.to_string(),
            script_hash,
            summary,
            records_scanned: records.len(),
            monetary_audited_inr: 0.0,
            leads: Vec::new(),
            omitted_leads: 0,
            cleared_count: 0,
            unevaluable_count: 1,
            as_of_date: normalized_as_of,
            fingerprint_manifest: fingerprint,
            engine_meta,
            amount_type: amount_type.to_string(),
        };
        res.sanitize();
        return Ok(res);
    }

    let mut output = dispatch_engine(&norm_code, records, &effective_ctx)?;
    let ruleset_version = entry.ruleset_version;

    // Enforce hard lead-count ceiling (VB-M102) so no engine can return unbounded leads.
    let effective_max_leads = effective_ctx
        .get("max_leads")
        .and_then(Value::as_u64)
        .map(|v| (v as usize).clamp(1, 50))
        .unwrap_or(50);
    if output.leads.len() > effective_max_leads {
        let extra_omitted = output.leads.len() - effective_max_leads;
        output.leads.truncate(effective_max_leads);
        output.omitted_leads = output.omitted_leads.saturating_add(extra_omitted);
    }

    let mut verified_leads = Vec::with_capacity(output.leads.len());
    for lead in output.leads {
        verified_leads.push(sanitize_and_lint_lead(lead, ruleset_version)?);
    }

    // Compute deterministic fingerprint strictly from input `normalized_as_of` (VB-H61)
    // so `get_engine_script_hash(code, ctx)` and `run_engine(code, records, ctx).script_hash`
    // always match identically.
    let fingerprint =
        get_engine_fingerprint(&norm_code, &effective_ctx, normalized_as_of.as_deref())?;
    let script_hash = fingerprint
        .get("combined_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let resolved_as_of =
        normalized_as_of.or_else(|| normalize_as_of_date_val(output.engine_meta.get("as_of_date")));

    // Scrub DPDP PII and enforce BNS Sec 356 neutrality on engine_meta & summary (VB-H57).
    let (scrubbed_meta_val, meta_pii_tags) =
        scrub_pii_in_value_with_tags(&Value::Object(output.engine_meta));
    if meta_pii_tags.iter().any(|t| t == DEPTH_EXCEEDED_TAG) {
        return Err(EngineError::InvalidContext(format!(
            "Engine {norm_code} emitted engine_meta exceeding PII scrub depth limit"
        )));
    }
    let neutralized_meta_val = sanitize_value_neutrality(&scrubbed_meta_val, 0)?;
    let mut meta_violations = Vec::new();
    scan_value_forbidden_terms(
        &neutralized_meta_val,
        "engine_meta",
        0,
        &mut meta_violations,
    );
    if !meta_violations.is_empty() {
        return Err(EngineError::InvalidContext(format!(
            "Engine {norm_code} emitted engine_meta failing neutrality lint: {meta_violations:?}"
        )));
    }
    let scrubbed_engine_meta = match neutralized_meta_val {
        Value::Object(m) => m,
        _ => {
            return Err(EngineError::InvalidContext(format!(
                "Engine {norm_code} engine_meta scrub produced non-object value"
            )));
        }
    };

    let raw_summary = scrubbed_engine_meta
        .get("summary")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            format!(
                "{norm_code} scanned {} record(s): {} lead(s), {} cleared, {} unevaluable.",
                records.len(),
                verified_leads.len(),
                output.cleared_count,
                output.unevaluable_count
            )
        });
    let summary = sanitize_external_neutrality_text(&scrub_pii(&raw_summary));
    let summary_violations = scan_forbidden_terms(&summary);
    if !summary_violations.is_empty() {
        return Err(EngineError::InvalidContext(format!(
            "Engine {norm_code} emitted summary failing neutrality lint: {summary_violations:?}"
        )));
    }
    let amount_type = if !output.amount_type.is_empty() {
        scrub_pii(&output.amount_type)
    } else {
        scrubbed_engine_meta
            .get("amount_type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };

    let mut res = EngineRunResult {
        methodology_code: norm_code,
        engine_version: ENGINE_VERSION.to_string(),
        ruleset_version: ruleset_version.to_string(),
        script_hash,
        summary,
        records_scanned: records.len(),
        monetary_audited_inr: output.monetary_audited_inr,
        leads: verified_leads,
        omitted_leads: output.omitted_leads,
        cleared_count: output.cleared_count,
        unevaluable_count: output.unevaluable_count,
        as_of_date: resolved_as_of,
        fingerprint_manifest: fingerprint,
        engine_meta: scrubbed_engine_meta,
        amount_type,
    };
    res.sanitize();
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_the_protocol_dependency_pin_affects_its_digest() {
        let pinned = include_str!("../../../Cargo.lock");
        let hash = protocol_dependency_digest(pinned);
        assert_ne!(hash, compute_sha256(pinned.as_bytes()));
        assert_eq!(
            hash,
            protocol_dependency_digest(&pinned.replace('\n', "\r\n"))
        );
        let edited = pinned.replace(
            "crowdsourcecompute.git?rev=",
            "crowdsourcecompute.git?rev=other",
        );
        assert_ne!(hash, protocol_dependency_digest(&edited));
        let unrelated =
            format!("{pinned}\n[[package]]\nname = \"unrelated\"\nversion = \"0.1.0\"\n");
        assert_eq!(hash, protocol_dependency_digest(&unrelated));
        // Unrelated workspace dep disambiguation inside crowdsourcecompute's dependencies
        // array or trailing non-package TOML tables must not churn the protocol digest.
        let disambiguated_deps = pinned.replace("\"base64 0.22.1\"", "\"base64\"");
        assert_ne!(disambiguated_deps, pinned);
        assert_eq!(hash, protocol_dependency_digest(&disambiguated_deps));
        let trailing_table = format!("{pinned}\n[metadata]\nfoo = \"bar\"\n");
        assert_eq!(hash, protocol_dependency_digest(&trailing_table));
        let unknown = "unrecognized lock format";
        assert_eq!(
            protocol_dependency_digest(unknown),
            compute_sha256(unknown.as_bytes())
        );
    }

    #[test]
    fn list_engines_returns_all_19_and_supported_matches_17() {
        let engines = list_engines();
        assert_eq!(
            engines.len(),
            19,
            "Expected 17 deterministic + W1 + R1 = 19 engines"
        );
        assert!(engines.iter().any(|e| e.code == "W1"));
        assert!(engines.iter().any(|e| e.code == "R1"));
        assert!(is_supported_methodology("UB1"));
        assert!(is_supported_methodology("p1"));
        assert!(is_supported_methodology("P10"));
        assert!(!is_supported_methodology("W1"));
        assert!(!is_supported_methodology("R1"));
        assert!(!is_supported_methodology("UNKNOWN"));
    }

    #[test]
    fn portal_timestamps_must_be_valid_in_full() {
        for bad in [
            "2024-03-31Tbad",
            "2024-03-31T24:99",
            "2024-03-31T00:00:00+65:20",
            "2024-03-31T",
            "31-Mar-2024Tunknown",
            "2024-03-31 25:99",
        ] {
            assert_eq!(parse_portal_date(Some(&json!(bad))), None, "{bad}");
        }
        for good in [
            "2024-03-31T18:30:00Z",
            "2024-03-31T18:30:00z",
            "2024-03-31T18:30:00+0000",
            "2024/04/01 01:30:45",
            "2024-04-01T00:00",
            "2024-04-01 00:00:00.125",
            "01-Apr-2024",
            "01/Apr/2024",
            "01-Apr-2024 12:00 AM",
            "01/04/2024 10:10",
            "2024/04/01",
        ] {
            assert_eq!(
                parse_portal_date(Some(&json!(good))),
                chrono::NaiveDate::from_ymd_opt(2024, 4, 1),
                "{good}"
            );
        }
    }

    #[test]
    fn reporting_cutoff_requires_complete_dates_but_keeps_valid_nested_fallbacks() {
        for bad in [
            "2025-01-01Tgarbage",
            "2025-01-01T34:65:00",
            "2025-01-01T",
            "2025-01-01T12:45:00+99:00",
        ] {
            let mut ctx = Context::new();
            ctx.insert("as_of_date".into(), json!(bad));
            assert!(
                normalize_as_of_date_val(ctx.get("as_of_date")).is_none(),
                "{bad}"
            );
            assert!(matches!(
                run_engine("M1", &[], &ctx),
                Err(EngineError::InvalidContext(_))
            ));
            assert!(get_engine_script_hash("M1", &ctx).is_err());
            let snapshot = build_canonical_fingerprint_context(&json!({"context":ctx}));
            assert!(get_engine_script_hash("M1", &snapshot).is_err());
            assert!(get_engine_fingerprint("M1", &Context::new(), Some(bad)).is_err());
            ctx.insert("nested_meta".into(), json!({"as_of_date":"28-11-2025"}));
            let res = run_engine("M1", &[], &ctx).unwrap();
            assert_eq!(res.as_of_date.as_deref(), Some("2025-11-28"));
            assert_eq!(res.script_hash, get_engine_script_hash("M1", &ctx).unwrap());
        }
    }

    #[test]
    fn reporting_cutoff_ignores_foreign_methodology_blocks() {
        let ctx = Context::from_iter([(
            "auditing_government_exams".to_owned(),
            json!({"as_of_date":"2025-01-02"}),
        )]);
        assert_eq!(run_engine("M1", &[], &ctx).unwrap().as_of_date, None);
        assert_eq!(
            get_engine_fingerprint("P9", &ctx, None).unwrap()["as_of_date"],
            "2025-01-02"
        );
    }

    #[test]
    fn reporting_cutoff_matches_the_server_pinned_date_used_by_workers() {
        let payload = json!({"as_of_date":"2025-02-01","context":{"as_of_date":"2025-01-01"}});
        let ctx = build_canonical_fingerprint_context(&payload);
        assert_eq!(ctx["as_of_date"], "2025-02-01");
    }

    #[test]
    fn script_hash_matches_run_engine_with_non_rule_keys_and_nested_as_of_date() {
        let rec: Record = serde_json::from_value(json!({
            "page": 1,
            "raw_text": "DEMAND NO. 51 POLICE\n5. Delhi Police 10000.00 500.00 10500.00 11000.00 600.00 11600.00 13000.00 700.00 13700.00 12000.00 800.00 12800.00\n"
        }))
        .expect("rec");
        let ctx: Context = serde_json::from_value(json!({
            "jurisdiction": "NCT of Delhi",
            "max_pdf_chars": 500000,
            "digest_verified": true,
            "observed_sha256": "a".repeat(64),
            "secondary_digest_verified": false,
            "nested_meta": {"as_of_date": "28-11-2026"},
            "budget_lines": [{
                "key": "delhi-police-total",
                "entity": "Delhi Police",
                "label": "Demand No. 51 line 5 'Delhi Police'",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": r"^\s*5\.\s*Delhi Police\b", "values": {"actual": 2, "be": 5, "re": 8, "be_next": 11}}],
                "years": {"actual": "FY2023-24", "be": "FY2024-25", "re": "FY2024-25", "be_next": "FY2025-26"}
            }],
            "comparisons": [{"a": "re", "b": "be", "label": "RE vs BE", "threshold_pct": 10}]
        }))
        .expect("ctx");

        let pre_hash = get_engine_script_hash("P1", &ctx).expect("script hash");
        let res = run_engine("P1", &[rec], &ctx).expect("run_engine");
        assert_eq!(
            pre_hash, res.script_hash,
            "get_engine_script_hash and run_engine.script_hash MUST match identically"
        );
        assert_eq!(res.as_of_date.as_deref(), Some("2026-11-28"));
        assert_eq!(res.fingerprint_manifest["as_of_date"], json!("2026-11-28"));
        assert_eq!(res.leads.len(), 1);
        assert!(res.leads[0]
            .plain_brief
            .as_deref()
            .is_some_and(|s| !s.is_empty()));
        assert!(res.leads[0]
            .plain_detail
            .as_deref()
            .is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn f077_fp2_engine_version_and_shared_crate_fingerprints() {
        assert_eq!(ENGINE_VERSION, "3.1.0");
        let engines = list_engines();
        assert_eq!(engines.len(), 19);
        let expected_rulesets = [
            ("M1", "M1-2026.12-v4"),
            ("M2", "M2-2026.12-v4"),
            ("M3", "M3-2026.12-v4"),
            ("M4", "M4-2026.12-v4"),
            ("M5", "M5-2026.12-v4"),
            ("M6", "M6-2026.12-v5"),
            ("M7", "M7-2026.12-v4"),
            ("M8", "M8-2026.12-v4"),
            ("P1", "P1-2026.12-v4"),
            ("UB1", "UB1-2026.12-v4"),
            ("OR1", "OR1-2026.12-v4"),
            ("P5", "P5-2026.12-v3"),
            ("P6", "P6-2026.12-v3"),
            ("P7", "P7-2026.12-v4"),
            ("P8", "P8-2026.12-v3"),
            ("P9", "P9-2026.12-v3"),
            ("P10", "P10-2026.12-v3"),
            ("W1", "W1-2026.12-v3"),
            ("R1", "R1-2026.12-v4"),
        ];
        for (code, expected_rs) in expected_rulesets {
            let info = engines
                .iter()
                .find(|e| e.code == code)
                .unwrap_or_else(|| panic!("missing engine {code}"));
            assert_eq!(info.engine_version, "3.1.0");
            assert_eq!(info.ruleset_version, expected_rs);
        }

        let fp = get_engine_fingerprint("P1", &Context::new(), None).expect("fp");
        let core_sha = fp.get("core_sha256").and_then(Value::as_str).unwrap_or("");
        let conn_sha = fp
            .get("connectors_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert_eq!(core_sha, aiwatchdogs_core::source_fingerprint());
        assert_eq!(conn_sha, aiwatchdogs_connectors::source_fingerprint());
        assert_eq!(core_sha.len(), 64);
        assert_eq!(conn_sha.len(), 64);
    }

    #[test]
    fn ec04_sanitize_and_lint_lead_blocks_rule_editorial_and_metrics_forbidden_terms() {
        let base = AuditLead {
            title: "Statistical divergence in procurement".into(),
            summary: "Observed variance across tenders warrants public review.".into(),
            methodology_code: "M3".into(),
            entity_name: "Public Works Department".into(),
            jurisdiction: "Union of India".into(),
            fiscal_year: "FY2024-25".into(),
            rule_triggered: "CCI Competition Indicators".into(),
            ..Default::default()
        };

        let mut bad_rule = base.clone();
        bad_rule.rule_triggered = "CCI Bid-Rigging Indicators".into();
        assert!(
            sanitize_and_lint_lead(bad_rule, "M3-2026.12-v4").is_err(),
            "rule_triggered with forbidden term must fail lint"
        );

        let mut bad_ed = base.clone();
        bad_ed.editorial_interpretation = Some("Indicates a corrupt scheme".into());
        assert!(
            sanitize_and_lint_lead(bad_ed, "M3-2026.12-v4").is_err(),
            "editorial_interpretation with forbidden term must fail lint"
        );

        let mut bad_metric_val = base.clone();
        bad_metric_val
            .anomaly_metrics
            .insert("note".into(), json!({"nested": ["siphoned funds"]}));
        assert!(
            sanitize_and_lint_lead(bad_metric_val, "M3-2026.12-v4").is_err(),
            "nested anomaly_metrics string with forbidden term must fail lint"
        );

        let mut bad_metric_key = base;
        bad_metric_key
            .anomaly_metrics
            .insert("bribe_indicator".into(), json!(1.0));
        assert!(
            sanitize_and_lint_lead(bad_metric_key, "M3-2026.12-v4").is_err(),
            "anomaly_metrics key with forbidden term must fail lint"
        );
    }

    #[test]
    fn ec10_ve01_build_canonical_fingerprint_context_matches_runner_rules() {
        let payload = json!({
            "fiscal_year": "FY2024-25",
            "jurisdiction": "Union of India",
            "max_rows": 999_999,
            "context": {
                "expected_sha256": "a".repeat(64),
                "dataset_url": "https://data.gov.in/x.csv",
                "mirror_catalog_url": "https://raw.githubusercontent.com/org/repo/sha/cat.json",
                "as_of_date": "2026-12-01",
                "secondary_path": "/tmp/evil",
                "max_leads": 0,
                "threshold_pct": 15.0
            }
        });
        let ctx = build_canonical_fingerprint_context(&payload);
        assert_eq!(ctx.get("fiscal_year"), Some(&json!("FY2024-25")));
        assert_eq!(ctx.get("jurisdiction"), Some(&json!("Union of India")));
        assert_eq!(ctx.get("threshold_pct"), Some(&json!(15.0)));
        assert_eq!(ctx.get("max_rows"), Some(&json!(50_000)));
        assert_eq!(ctx.get("max_leads"), Some(&json!(1)));
        assert_eq!(
            ctx.get("as_of_date"),
            Some(&json!("2026-12-01")),
            "as_of_date must be preserved for script_hash parity while excluded from config_hash"
        );
        for stripped in [
            "expected_sha256",
            "dataset_url",
            "mirror_catalog_url",
            "secondary_path",
        ] {
            assert!(
                !ctx.contains_key(stripped),
                "context key '{stripped}' must be stripped"
            );
        }

        // Snapshot audit_context_fields takes precedence over top-level payload
        let snap_payload = json!({
            "fiscal_year": "FY2020-21",
            "audit_context_fields": {
                "fiscal_year": "FY2025-26",
                "filter_buyer": "PWD",
                "jurisdiction": null
            }
        });
        let snap_ctx = build_canonical_fingerprint_context(&snap_payload);
        assert_eq!(snap_ctx.get("fiscal_year"), Some(&json!("FY2025-26")));
        assert_eq!(snap_ctx.get("filter_buyer"), Some(&json!("PWD")));
        assert!(!snap_ctx.contains_key("jurisdiction"));
    }

    #[test]
    fn ec17_ve04_p1_preserves_secondary_citation_url() {
        let pri_sha = "a".repeat(64);
        let sec_sha = "b".repeat(64);
        let records: Vec<Record> = serde_json::from_value(json!([
            {
                "document": "primary",
                "page": 1,
                "raw_text": "MH 2055 State Police 100.00"
            },
            {
                "document": "secondary",
                "page": 1,
                "raw_text": "MH 2055 State Police 150.00",
                "source_url": "https://police.gov.in/secondary.pdf",
                "sha256": sec_sha
            }
        ]))
        .expect("records");
        let ctx: Context = serde_json::from_value(json!({
            "retrieval_url": "https://police.gov.in/primary.pdf",
            "expected_sha256": pri_sha,
            "secondary_url": "https://police.gov.in/secondary.pdf",
            "secondary_expected_sha256": sec_sha,
            "budget_lines": [{
                "key": "p1_sec_url",
                "entity": "State Police",
                "label": "MH 2055",
                "unit": "crore",
                "parts": [
                    {"document": "primary", "page": 1, "pattern": r"MH 2055 State Police", "values": {"be": 1}},
                    {"document": "secondary", "page": 1, "pattern": r"MH 2055 State Police", "values": {"re": 1}}
                ]
            }],
            "comparisons": [{"a": "re", "b": "be", "threshold_pct": 10.0}]
        }))
        .expect("ctx");
        let res = run_engine("P1", &records, &ctx).expect("run_engine P1");
        assert_eq!(res.leads.len(), 1);
        assert!(
            res.leads[0]
                .citations
                .iter()
                .any(|c| c.source_url.as_deref() == Some("https://police.gov.in/secondary.pdf")),
            "P1 citations must preserve secondary_url through registry provenance enforcement: {:?}",
            res.leads[0].citations
        );
    }

    #[test]
    fn audit_f06_scan_value_forbidden_terms_fails_closed_above_depth_32() {
        let base = AuditLead {
            title: "Statistical divergence in procurement".into(),
            summary: "Observed variance across tenders warrants public review.".into(),
            methodology_code: "M3".into(),
            entity_name: "Public Works Department".into(),
            jurisdiction: "Union of India".into(),
            fiscal_year: "FY2024-25".into(),
            rule_triggered: "CCI Competition Indicators".into(),
            ..Default::default()
        };

        // Depth 17..31 (previously silently skipped at depth > 16) MUST now catch forbidden terms!
        let mut nested_17 = json!("Corrupt minister stole crores");
        for _ in 0..17 {
            nested_17 = json!([nested_17]);
        }
        let mut lead_17 = base.clone();
        lead_17.anomaly_metrics.insert("deep".into(), nested_17);
        assert!(
            sanitize_and_lint_lead(lead_17, "M3-2026.12-v4").is_err(),
            "depth-17 forbidden term in anomaly_metrics must fail lint"
        );

        // Depth > 32 MUST fail closed even if leaf text is benign!
        let mut nested_35 = json!("benign leaf text");
        for _ in 0..35 {
            nested_35 = json!([nested_35]);
        }
        let mut lead_35 = base;
        lead_35.anomaly_metrics.insert("too_deep".into(), nested_35);
        assert!(
            sanitize_and_lint_lead(lead_35, "M3-2026.12-v4").is_err(),
            "depth > 32 in anomaly_metrics must fail closed"
        );
    }

    #[test]
    fn audit_f08_build_canonical_fingerprint_context_preserves_as_of_date_parity() {
        let payload = json!({
            "jurisdiction": "Union of India",
            "fiscal_year": "FY2024-25",
            "context": {
                "as_of_date": "28-11-2026",
                "expected_sha256": "a".repeat(64),
                "min_tenders": 4
            }
        });
        let canon_ctx = build_canonical_fingerprint_context(&payload);
        assert_eq!(canon_ctx.get("as_of_date"), Some(&json!("2026-11-28")));

        // Simulated live CLI context (includes payload.context.as_of_date and non-rule transport keys)
        let mut live_ctx = canon_ctx.clone();
        live_ctx.insert("expected_sha256".into(), json!("a".repeat(64)));
        live_ctx.insert("dataset_url".into(), json!("https://data.gov.in/x.csv"));
        live_ctx.insert("as_of_date".into(), json!("28-11-2026"));

        let canon_hash = get_engine_script_hash("M1", &canon_ctx).expect("canon hash");
        let live_hash = get_engine_script_hash("M1", &live_ctx).expect("live hash");
        assert_eq!(
            canon_hash, live_hash,
            "canonical fingerprint context and live CLI context with as_of_date must produce identical script_hash"
        );

        // Confirm as_of_date is hashed into combined_hash (changing it changes script_hash)
        // while staying excluded from effective_config / config_hash
        let fp = get_engine_fingerprint("M1", &canon_ctx, None).expect("fp");
        assert_eq!(fp["as_of_date"], json!("2026-11-28"));
        assert!(
            fp["effective_config"].get("as_of_date").is_none(),
            "as_of_date must remain excluded from effective_config"
        );
        let run_res = run_engine("M1", &[], &live_ctx).expect("run_engine");
        assert_eq!(
            run_res.script_hash, canon_hash,
            "run_engine script_hash must match get_engine_script_hash(build_canonical_fingerprint_context)"
        );

        // Top-level payload.as_of_date fallback also preserved
        let top_payload = json!({
            "as_of_date": "2026-11-27",
            "jurisdiction": "Union of India"
        });
        let top_ctx = build_canonical_fingerprint_context(&top_payload);
        assert_eq!(top_ctx.get("as_of_date"), Some(&json!("2026-11-27")));
    }

    #[test]
    fn aw012_central_digest_gate_fails_closed_for_legacy_engines_and_secondary_context() {
        let m1_records: Vec<Record> = (0..4)
            .map(|i| {
                serde_json::from_value(json!({
                    "tender_id": format!("T-10{i}"),
                    "buyer_name": "PWD Division I",
                    "vendor_name": "Acme Infra Pvt Ltd",
                    "procurement_method": "open",
                    "bid_count": 1,
                    "award_value_inr": 5_000_000.0,
                    "fiscal_year": "FY2024-25"
                }))
                .expect("record")
            })
            .collect();

        // 1. digest_verified: false fails closed on legacy engine M1
        let mut ctx_false = Context::new();
        ctx_false.insert("digest_verified".into(), json!(false));
        let res_false = run_engine("M1", &m1_records, &ctx_false).expect("M1 digest false");
        assert!(res_false.leads.is_empty());
        assert_eq!(res_false.unevaluable_count, 4);
        assert_eq!(res_false.engine_meta["verdict"], json!("unevaluable"));
        assert_eq!(
            res_false.engine_meta["reason"],
            json!("digest_verification_failed")
        );

        // 2. Primary ctx observed_sha256 vs expected_sha256 mismatch fails closed on M1
        let mut ctx_pri_mismatch = Context::new();
        ctx_pri_mismatch.insert("expected_sha256".into(), json!("a".repeat(64)));
        ctx_pri_mismatch.insert("observed_sha256".into(), json!("b".repeat(64)));
        let res_pri =
            run_engine("M1", &m1_records, &ctx_pri_mismatch).expect("M1 primary mismatch");
        assert!(res_pri.leads.is_empty());
        assert_eq!(res_pri.unevaluable_count, 4);
        assert_eq!(
            res_pri.engine_meta["reason"],
            json!("primary_sha256_mismatch")
        );

        // 3. Per-record sha256 mismatch fails closed on M1
        let mut recs_bad_sha = m1_records.clone();
        recs_bad_sha[1].insert("sha256".into(), json!("c".repeat(64)));
        let mut ctx_exp_only = Context::new();
        ctx_exp_only.insert("expected_sha256".into(), json!("a".repeat(64)));
        let res_rec = run_engine("M1", &recs_bad_sha, &ctx_exp_only).expect("M1 rec sha mismatch");
        assert!(res_rec.leads.is_empty());
        assert_eq!(res_rec.unevaluable_count, 4);
        assert_eq!(
            res_rec.engine_meta["reason"],
            json!("primary_sha256_mismatch")
        );

        // 4. secondary_digest_verified: false fails closed when secondary_url is present (even on
        //    engines where STRIPPED_ENGINE_CTX_KEYS strips secondary_url before dispatch)
        let mut ctx_sec_url = Context::new();
        ctx_sec_url.insert("digest_verified".into(), json!(true));
        ctx_sec_url.insert("secondary_digest_verified".into(), json!(false));
        ctx_sec_url.insert(
            "secondary_url".into(),
            json!("https://eprocure.gov.in/secondary.csv"),
        );
        let res_sec_url = run_engine("M1", &m1_records, &ctx_sec_url).expect("M1 secondary_url");
        assert!(res_sec_url.leads.is_empty());
        assert_eq!(res_sec_url.unevaluable_count, 4);
        assert_eq!(
            res_sec_url.engine_meta["reason"],
            json!("digest_verification_failed")
        );

        // 5. Secondary SHA mismatch fails closed on P1 when secondary_expected_sha256 + secondary_sha256 mismatch
        let mut ctx_sec_sha = Context::new();
        ctx_sec_sha.insert("secondary_expected_sha256".into(), json!("a".repeat(64)));
        ctx_sec_sha.insert("secondary_sha256".into(), json!("b".repeat(64)));
        let res_sec_sha = run_engine("P1", &[], &ctx_sec_sha).expect("P1 secondary sha mismatch");
        assert!(res_sec_sha.leads.is_empty());
        assert_eq!(res_sec_sha.unevaluable_count, 1);
        assert_eq!(
            res_sec_sha.engine_meta["reason"],
            json!("secondary_sha256_mismatch")
        );

        // 6. expected_sha256 alone without observed_sha256 or digest_verified: false still evaluates normally
        let res_ok = run_engine("M1", &m1_records, &ctx_exp_only).expect("M1 expected_sha256 only");
        assert_eq!(res_ok.unevaluable_count, 0);
        assert_eq!(res_ok.leads.len(), 1);
    }

    #[test]
    fn vb_h57_h58_sanitize_and_lint_covers_all_fields_citations_and_urls() {
        let base = AuditLead {
            title: "Statistical divergence in procurement".into(),
            summary: "Observed variance across tenders warrants public review.".into(),
            methodology_code: "M3".into(),
            entity_name: "Public Works Department".into(),
            jurisdiction: "Union of India".into(),
            fiscal_year: "FY2024-25".into(),
            rule_triggered: "CCI Competition Indicators".into(),
            benign_explanations: vec![
                "Procurement concentration may reflect specialized technical specifications."
                    .into(),
            ],
            ..Default::default()
        };

        // Forbidden term in jurisdiction / fiscal_year / source_locator / plain_brief / citations.extra must fail closed
        let mut bad_jur = base.clone();
        bad_jur.jurisdiction = "Corrupt State".into();
        assert!(sanitize_and_lint_lead(bad_jur, "M3-2026.12-v4").is_err());

        let mut bad_fy = base.clone();
        bad_fy.fiscal_year_start = Some("FY2024 fraud".into());
        assert!(sanitize_and_lint_lead(bad_fy, "M3-2026.12-v4").is_err());

        let mut bad_loc = base.clone();
        bad_loc.source_locator = Some("Row 1 scam".into());
        assert!(sanitize_and_lint_lead(bad_loc, "M3-2026.12-v4").is_err());

        let mut bad_pb = base.clone();
        bad_pb.plain_brief = Some("This agency committed bribery.".into());
        assert!(sanitize_and_lint_lead(bad_pb, "M3-2026.12-v4").is_err());

        let mut bad_cit_extra = base.clone();
        let mut cit = Citation::default();
        cit.extra
            .insert("printed_line".into(), json!("Alleged scam in tender"));
        bad_cit_extra.citations.push(cit);
        assert!(sanitize_and_lint_lead(bad_cit_extra, "M3-2026.12-v4").is_err());

        // Pre-populated plain_brief/plain_detail PII must be scrubbed, and unsafe URLs stripped (VB-H58)
        let mut pii_and_urls = base;
        pii_and_urls.plain_brief = Some("Contact officer@example.org for audit record.".into());
        pii_and_urls.plain_detail = Some("Phone 9876543210 listed in tender.".into());
        pii_and_urls.source_url = Some("javascript:alert(1)".into());
        pii_and_urls.artifact_sha256 = Some("a".repeat(64));
        pii_and_urls.citations.push(Citation {
            source_url: Some("http://169.254.169.254/latest/meta-data".into()),
            source_sha256: Some("b".repeat(64)),
            excerpt: Some("Email citizen@example.com for tender info".into()),
            ..Default::default()
        });
        pii_and_urls.citations.push(Citation {
            source_url: Some("https://eprocure.gov.in/tender/123".into()),
            source_sha256: Some("c".repeat(64)),
            ..Default::default()
        });
        let clean = sanitize_and_lint_lead(pii_and_urls, "M3-2026.12-v4").expect("clean lead");
        assert!(!clean
            .plain_brief
            .as_deref()
            .unwrap_or("")
            .contains("officer@example.org"));
        assert!(!clean
            .plain_detail
            .as_deref()
            .unwrap_or("")
            .contains("9876543210"));
        assert!(clean.source_url.is_none());
        assert!(clean.artifact_sha256.is_none());
        assert!(clean.citations[0].source_url.is_none());
        assert!(clean.citations[0].source_sha256.is_none());
        assert!(!clean.citations[0]
            .excerpt
            .as_deref()
            .unwrap_or("")
            .contains("citizen@example.com"));
        assert_eq!(
            clean.citations[1].source_url.as_deref(),
            Some("https://eprocure.gov.in/tender/123")
        );

        // EngineRunResult.summary & engine_meta must scrub PII and neutralize BNS-356 terms
        let mut p5_ctx = Context::new();
        p5_ctx.insert(
            "one_teacher_five_grades".into(),
            json!({
                "state_name": "Corrupt State citizen@example.org 9876543210",
                "academic_year": "2025-26 scam"
            }),
        );
        let p5_res = run_engine("P5", &[], &p5_ctx).expect("P5 scrubbed summary/meta");
        let meta_json = serde_json::to_string(&p5_res.engine_meta).unwrap_or_default();
        assert!(!p5_res.summary.contains("citizen@example.org"));
        assert!(!p5_res.summary.contains("9876543210"));
        assert!(scan_forbidden_terms(&p5_res.summary).is_empty());
        assert!(!meta_json.contains("citizen@example.org"));
        assert!(!meta_json.contains("9876543210"));
        assert!(scan_forbidden_terms(&meta_json).is_empty());
    }

    #[test]
    fn vb_h61_m102_i18_script_hash_parity_clamping_and_w1_r1_fingerprints() {
        let mut base_ctx = Context::new();
        base_ctx.insert("as_of_date".into(), json!("TBD"));
        base_ctx.insert("max_leads".into(), json!(0));
        base_ctx.insert("max_rows".into(), json!(999_999));
        base_ctx.insert("nested".into(), json!({"as_of_date": "2026-11-20"}));

        let mut with_sec_obs = base_ctx.clone();
        with_sec_obs.insert("secondary_observed_sha256".into(), json!("d".repeat(64)));
        with_sec_obs.insert("observed_secondary_sha256".into(), json!("e".repeat(64)));

        let h1 = get_engine_script_hash("M1", &base_ctx).expect("h1");
        let h2 = get_engine_script_hash("M1", &with_sec_obs).expect("h2");
        assert_eq!(
            h1, h2,
            "secondary_observed_sha256 / observed_secondary_sha256 must not alter script_hash"
        );

        let fp = get_engine_fingerprint("M1", &base_ctx, None).expect("fp");
        assert_eq!(
            fp["as_of_date"],
            json!("2026-11-20"),
            "invalid top-level as_of_date must fall back to valid nested date"
        );
        assert_eq!(fp["effective_config"]["max_leads"], json!(1));
        assert_eq!(fp["effective_config"]["max_rows"], json!(50_000));

        let run_res = run_engine("M1", &[], &with_sec_obs).expect("run_engine");
        assert_eq!(run_res.script_hash, h1);

        // VB-I18 & VB2-AWD-M27: W1 and R1 have deterministic verifier-backed fingerprint coverage
        // while remaining non-dispatchable.
        for code in ["W1", "R1"] {
            assert!(!is_supported_methodology(code));
            assert!(is_cataloged_methodology(code));
            let mfp = get_engine_fingerprint(code, &Context::new(), None).expect("W1/R1 fp");
            assert_eq!(
                mfp["combined_hash"].as_str().map(str::len),
                Some(64),
                "{code} combined_hash must be 64-char SHA-256 hex"
            );
            assert_eq!(
                mfp["verifiers_sha256"].as_str(),
                Some(verifiers_source_sha256()),
                "{code} fingerprint must bind verifiers_sha256"
            );
        }
        let r1_fp = get_engine_fingerprint("R1", &Context::new(), None).expect("R1 fp");
        assert_eq!(
            r1_fp["engine_module_sha256"],
            source_digest(&READING_SOURCES),
            "R1 must include the ECI table reader"
        );
        assert_ne!(
            r1_fp["engine_module_sha256"],
            source_digest(&READING_SOURCES[..1])
        );
        let w1_fp = get_engine_fingerprint("W1", &Context::new(), None).expect("W1 fp");
        let gov_pages_only_sha = compute_sha256(include_str!("gov_pages.rs").as_bytes());
        assert_ne!(
            w1_fp["engine_module_sha256"].as_str(),
            Some(gov_pages_only_sha.as_str()),
            "W1 engine_module_sha256 must include gigw_matrix.rs alongside gov_pages.rs"
        );
    }

    #[test]
    fn w3_h17_m07_truncate_scrubbed_leading_ws_utf8_and_redaction_boundary() {
        // W3-AWD-H17: leading whitespace + multi-byte UTF-8 must never panic on char boundary.
        let rupee_case = format!(" {}₹₹", "a".repeat(239));
        let rupee_out = truncate_scrubbed_then_neutralize(&rupee_case, 240, false);
        assert_eq!(rupee_out.chars().count(), 240);
        assert!(rupee_out.ends_with('₹'));

        let devanagari_case = format!("\t\n  {}अआइ", "a".repeat(239));
        let dev_out = truncate_scrubbed_then_neutralize(&devanagari_case, 240, false);
        assert_eq!(dev_out.chars().count(), 240);
        assert!(dev_out.ends_with('अ'));

        let nbsp_case = format!("\u{00A0} {}——", "b".repeat(19));
        let nbsp_out = truncate_scrubbed_then_neutralize(&nbsp_case, 20, true);
        assert!(nbsp_out.ends_with('…'));

        // W3-AWD-M07: [REDACTED_*] followed by truncated alphanumeric text must keep closing ']'.
        let email_dev = truncate_scrubbed_then_neutralize("Contact user@gmail.comभवनसदन", 28, true);
        assert_eq!(email_dev, "Contact [REDACTED_EMAIL]…");

        let email_ascii =
            truncate_scrubbed_then_neutralize("Contact [REDACTED_EMAIL]abcdef", 27, true);
        assert_eq!(email_ascii, "Contact [REDACTED_EMAIL]…");

        let leading_tok = truncate_scrubbed_then_neutralize("[REDACTED_EMAIL]abcdef", 20, true);
        assert_eq!(leading_tok, "[REDACTED_EMAIL]…");

        // Sweep every budget across mixed leading whitespace, PII, digit-redaction tokens, and UTF-8.
        let tricky = " \t Contact user@gmail.comभवनसदन [REDACTED_123] tail₹₹ —";
        for append_ellipsis in [false, true] {
            for max_chars in 0..=tricky.chars().count() + 2 {
                let out = truncate_scrubbed_then_neutralize(tricky, max_chars, append_ellipsis);
                let mut search_from = 0;
                while let Some(rel) = out[search_from..].find("[REDACTED") {
                    let abs = search_from + rel;
                    let after = &out[abs..];
                    let close = after.find(']');
                    assert!(
                        close.is_some(),
                        "bisected redaction token at max_chars={max_chars}, ellipsis={append_ellipsis}: {out:?}"
                    );
                    search_from = abs + close.unwrap() + 1;
                }
            }
        }
    }

    #[test]
    fn w3_m09_run_engine_enforces_secondary_path_before_stripping_for_p8_p9_p10() {
        // P8 with secondary_path and 0 secondary records must fail closed via run_engine.
        let p8_pri: Vec<Record> = serde_json::from_value(json!([{
            "document": "primary",
            "page": 1,
            "raw_text": "Original notification promised 100% tax exemption on Sovereign Gold Bond tranches and later restricted Sovereign Gold Bond exemption to original subscribers."
        }]))
        .expect("p8_pri");
        let p8_both: Vec<Record> = serde_json::from_value(json!([
            {
                "document": "primary",
                "page": 1,
                "raw_text": "Original notification promised 100% tax exemption on Sovereign Gold Bond tranches."
            },
            {
                "document": "secondary",
                "page": 1,
                "raw_text": "Finance Bill amendment restricted Sovereign Gold Bond exemption to original subscribers."
            }
        ]))
        .expect("p8_both");
        let p8_ctx: Context = serde_json::from_value(json!({
            "secondary_path": "/tmp/secret-secondary-p8.pdf",
            "retrieval_url": "https://indiabudget.gov.in/memo.pdf",
            "sovereign_lies": {
                "case_key": "p8-sec-path-test",
                "scheme_name": "Sovereign Gold Bond",
                "walkback_mechanism": "retroactive_tax_reversal",
                "retroactive_impact": "retroactive_existing_holders",
                "promise_date": "2016-05-01",
                "walkback_date": "2026-02-01",
                "promise_evidence_tokens": ["Sovereign Gold Bond", "tax exemption"],
                "walkback_evidence_tokens": ["Sovereign Gold Bond", "original subscribers"]
            }
        }))
        .expect("p8_ctx");
        let p8_unloaded = run_engine("P8", &p8_pri, &p8_ctx).expect("p8 unloaded");
        assert!(p8_unloaded.leads.is_empty());
        assert_eq!(p8_unloaded.cleared_count, 0);
        assert_eq!(p8_unloaded.unevaluable_count, 1);
        assert_eq!(
            p8_unloaded.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );
        assert!(!p8_unloaded.summary.contains("secret-secondary-p8"));
        assert_eq!(
            p8_unloaded.script_hash,
            get_engine_script_hash("P8", &p8_ctx).expect("p8 hash")
        );
        let p8_loaded = run_engine("P8", &p8_both, &p8_ctx).expect("p8 loaded");
        assert_eq!(p8_loaded.leads.len(), 1);
        assert_eq!(p8_loaded.unevaluable_count, 0);

        // Blank secondary_path must NOT falsely fail closed.
        let mut p8_blank = p8_ctx.clone();
        p8_blank.insert("secondary_path".into(), json!("   "));
        let p8_blank_res = run_engine("P8", &p8_pri, &p8_blank).expect("p8 blank path");
        assert_ne!(
            p8_blank_res.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );

        // P9 with secondary_path and 0 secondary records must fail closed via run_engine.
        let p9_pri: Vec<Record> = serde_json::from_value(json!([{
            "document": "primary",
            "page": 1,
            "raw_text": "National Testing Agency Public Notice: UGC-NET scheduled 18.06.2024 cancelled on 19.06.2024 after integrity alert."
        }]))
        .expect("p9_pri");
        let p9_both: Vec<Record> = serde_json::from_value(json!([
            {
                "document": "primary",
                "page": 1,
                "raw_text": "National Testing Agency Public Notice: UGC-NET examination scheduled on 18.06.2024 across India."
            },
            {
                "document": "secondary",
                "page": 1,
                "raw_text": "Press Release dated 19.06.2024: UGC-NET examination is cancelled following integrity alert."
            }
        ]))
        .expect("p9_both");
        let p9_ctx: Context = serde_json::from_value(json!({
            "secondary_path": "/tmp/secret-secondary-p9.pdf",
            "retrieval_url": "https://nta.ac.in/notice.pdf",
            "auditing_government_exams": {
                "case_key": "p9-sec-path-test",
                "exam_name": "UGC-NET June 2024",
                "authority": "National Testing Agency",
                "jurisdiction": "Union of India",
                "disruption_type": "cancelled_after_conduct",
                "disruption_reason_category": "paper_integrity_compromise",
                "students_took_exam_before_cancellation": true,
                "scheduled_date": "2024-06-18",
                "actual_or_event_date": "2024-06-19",
                "schedule_evidence_tokens": ["UGC-NET", "18.06.2024"],
                "outcome_evidence_tokens": ["cancelled", "19.06.2024"]
            }
        }))
        .expect("p9_ctx");
        let p9_unloaded = run_engine("P9", &p9_pri, &p9_ctx).expect("p9 unloaded");
        assert!(p9_unloaded.leads.is_empty());
        assert_eq!(p9_unloaded.cleared_count, 0);
        assert_eq!(p9_unloaded.unevaluable_count, 1);
        assert_eq!(
            p9_unloaded.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );
        assert!(!p9_unloaded.summary.contains("secret-secondary-p9"));
        assert_eq!(
            p9_unloaded.script_hash,
            get_engine_script_hash("P9", &p9_ctx).expect("p9 hash")
        );
        let p9_loaded = run_engine("P9", &p9_both, &p9_ctx).expect("p9 loaded");
        assert_eq!(p9_loaded.leads.len(), 1);
        assert_eq!(p9_loaded.unevaluable_count, 0);

        // P10 with secondary_path and 0 secondary records must fail closed via run_engine.
        let p10_pri: Vec<Record> = serde_json::from_value(json!([{
            "document": "primary",
            "page": 1,
            "raw_text": "Supreme Court order Crl.A. 1234/2025 released forthwith at Ghaziabad; District Jail Ghaziabad record confirms continued detention of prisoner."
        }]))
        .expect("p10_pri");
        let p10_both: Vec<Record> = serde_json::from_value(json!([
            {
                "document": "primary",
                "page": 1,
                "raw_text": "Supreme Court order Crl.A. 1234/2025 directed petitioner at Ghaziabad Jail to be released forthwith from detention."
            },
            {
                "document": "secondary",
                "page": 1,
                "raw_text": "Contempt order noted continued detention of prisoner at District Jail Ghaziabad."
            }
        ]))
        .expect("p10_both");
        let p10_ctx: Context = serde_json::from_value(json!({
            "secondary_path": "/tmp/secret-secondary-p10.pdf",
            "retrieval_url": "https://sci.gov.in/order.pdf",
            "innocent_but_locked_up": {
                "case_key": "p10-sec-path-test",
                "case_title": "Petitioner v. State of Uttar Pradesh",
                "portal_category": "court_portal",
                "court_tier": "supreme_court",
                "jurisdiction": "State:Uttar Pradesh",
                "state_ut": "Uttar Pradesh",
                "year": 2025,
                "document_date": "2025-06-25",
                "document_ref": "Contempt Petition (Crl) 44/2025",
                "prison_name": "District Jail Ghaziabad",
                "custody_authority": "Superintendent, District Jail Ghaziabad",
                "overrun_mechanism": "bail_or_release_order_contempt",
                "stage_2_continued_detention_verified": true,
                "custody_order_evidence_tokens": ["Ghaziabad", "detention"],
                "contempt_or_outcome_evidence_tokens": ["continued detention", "Jail"]
            }
        }))
        .expect("p10_ctx");
        let p10_unloaded = run_engine("P10", &p10_pri, &p10_ctx).expect("p10 unloaded");
        assert!(p10_unloaded.leads.is_empty());
        assert_eq!(p10_unloaded.cleared_count, 0);
        assert_eq!(p10_unloaded.unevaluable_count, 1);
        assert_eq!(
            p10_unloaded.engine_meta.get("reason"),
            Some(&json!("secondary_document_unloaded"))
        );
        assert!(!p10_unloaded.summary.contains("secret-secondary-p10"));
        assert_eq!(
            p10_unloaded.script_hash,
            get_engine_script_hash("P10", &p10_ctx).expect("p10 hash")
        );
        let p10_loaded = run_engine("P10", &p10_both, &p10_ctx).expect("p10 loaded");
        assert_eq!(p10_loaded.leads.len(), 1);
        assert_eq!(p10_loaded.unevaluable_count, 0);
    }

    #[test]
    fn eng26_source_urls_with_numeric_ids_and_uuids_are_not_corrupted_by_pii_scrub() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let sha_c = "c".repeat(64);
        let sha_d = "d".repeat(64);
        let lead = AuditLead {
            title: "Statistical divergence in procurement".into(),
            summary: "Observed variance across tenders warrants public review.".into(),
            methodology_code: "M3".into(),
            entity_name: "Public Works Department".into(),
            jurisdiction: "Union of India".into(),
            fiscal_year: "FY2024-25".into(),
            rule_triggered: "CCI Competition Indicators".into(),
            source_url: Some("https://eprocure.gov.in/tenders/9876543210.pdf".into()),
            artifact_sha256: Some(sha_a.clone()),
            citations: vec![
                Citation {
                    source_url: Some(
                        "https://sansad.in/getFile/annex/266/c152c5cb-c99f-435a-96e5-202420252025?source=dsp2rs"
                            .into(),
                    ),
                    source_sha256: Some(sha_b.clone()),
                    ..Default::default()
                },
                Citation {
                    source_url: Some(
                        "https://eprocure.gov.in/tenders/ABCDE1234F?id=8765432109".into(),
                    ),
                    source_sha256: Some(sha_c.clone()),
                    ..Default::default()
                },
                Citation {
                    source_url: Some(
                        "https://eprocure.gov.in/tenders/doc.pdf?contact=citizen@example.com"
                            .into(),
                    ),
                    source_sha256: Some(sha_d),
                    ..Default::default()
                },
            ],
            benign_explanations: vec![
                "Routine administrative variation or phased procurement schedule may explain the observed distribution."
                    .into(),
            ],
            ..Default::default()
        };

        let clean = sanitize_and_lint_lead(lead, "M3-2026.12-v4").expect("clean lead");
        assert_eq!(
            clean.source_url.as_deref(),
            Some("https://eprocure.gov.in/tenders/9876543210.pdf")
        );
        assert_eq!(clean.artifact_sha256.as_deref(), Some(sha_a.as_str()));
        assert_eq!(
            clean.citations[0].source_url.as_deref(),
            Some("https://sansad.in/getFile/annex/266/c152c5cb-c99f-435a-96e5-202420252025?source=dsp2rs")
        );
        assert_eq!(
            clean.citations[0].source_sha256.as_deref(),
            Some(sha_b.as_str())
        );
        assert_eq!(
            clean.citations[1].source_url.as_deref(),
            Some("https://eprocure.gov.in/tenders/ABCDE1234F?id=8765432109")
        );
        assert_eq!(
            clean.citations[1].source_sha256.as_deref(),
            Some(sha_c.as_str())
        );
        // Query carrying email PII must clear both URL and SHA-256 rather than emitting [REDACTED_EMAIL].
        assert!(clean.citations[2].source_url.is_none());
        assert!(clean.citations[2].source_sha256.is_none());
    }

    #[test]
    fn eng26_url_path_raw_and_percent_encoded_emails_rejected_and_clear_legacy_sha256() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let sha_c = "c".repeat(64);
        let sha_d = "d".repeat(64);
        let sha_leg = "e".repeat(64);
        let lead = AuditLead {
            title: "Statistical divergence in procurement".into(),
            summary: "Observed variance across tenders warrants public review.".into(),
            methodology_code: "M3".into(),
            entity_name: "Public Works Department".into(),
            jurisdiction: "Union of India".into(),
            fiscal_year: "FY2024-25".into(),
            rule_triggered: "CCI Competition Indicators".into(),
            source_url: Some("https://ministry.gov.in/users/citizen@example.com/order.pdf".into()),
            artifact_sha256: Some(sha_a),
            citations: vec![
                Citation {
                    source_url: Some(
                        "https://ministry.gov.in/users/citizen@example.com/order.pdf".into(),
                    ),
                    source_sha256: Some(sha_b),
                    sha256: Some(sha_leg.clone()),
                    ..Default::default()
                },
                Citation {
                    source_url: Some(
                        "https://ministry.gov.in/users/officer%40nic.in/doc.pdf".into(),
                    ),
                    source_sha256: Some(sha_c),
                    sha256: Some(sha_leg.clone()),
                    ..Default::default()
                },
                Citation {
                    source_url: Some("https://ministry.gov.in/orders/9876543210.pdf".into()),
                    source_sha256: Some(sha_d.clone()),
                    sha256: Some(sha_leg.clone()),
                    ..Default::default()
                },
            ],
            benign_explanations: vec![
                "Routine administrative variation or phased procurement schedule may explain the observed distribution."
                    .into(),
            ],
            ..Default::default()
        };

        let clean = sanitize_and_lint_lead(lead, "M3-2026.12-v4").expect("clean lead");
        assert!(clean.source_url.is_none());
        assert!(clean.artifact_sha256.is_none());
        assert!(clean.citations[0].source_url.is_none());
        assert!(clean.citations[0].source_sha256.is_none());
        assert!(clean.citations[0].sha256.is_none());
        assert!(clean.citations[1].source_url.is_none());
        assert!(clean.citations[1].source_sha256.is_none());
        assert!(clean.citations[1].sha256.is_none());
        assert_eq!(
            clean.citations[2].source_url.as_deref(),
            Some("https://ministry.gov.in/orders/9876543210.pdf")
        );
        assert_eq!(
            clean.citations[2].source_sha256.as_deref(),
            Some(sha_d.as_str())
        );

        // Direct `scrub_citation_in_place` also clears legacy `sha256` on rejected URLs while preserving clean ones.
        let mut bad_cit = Citation {
            source_url: Some("https://ministry.gov.in/users/officer%40nic.in/doc.pdf".into()),
            sha256: Some(sha_leg.clone()),
            ..Default::default()
        };
        scrub_citation_in_place(&mut bad_cit, "M3").expect("scrub bad cit");
        assert!(bad_cit.source_url.is_none());
        assert!(bad_cit.sha256.is_none());

        let mut ok_cit = Citation {
            source_url: Some("https://ministry.gov.in/orders/9876543210.pdf".into()),
            sha256: Some(sha_leg.clone()),
            ..Default::default()
        };
        scrub_citation_in_place(&mut ok_cit, "M3").expect("scrub ok cit");
        assert_eq!(ok_cit.sha256.as_deref(), Some(sha_leg.as_str()));
    }

    #[test]
    fn eng50_non_rule_transport_keys_and_foreign_methodology_blocks_stripped_for_fingerprint_parity(
    ) {
        let base_ctx: Context = serde_json::from_value(json!({
            "jurisdiction": "Union of India",
            "fiscal_year": "FY2024-25",
            "min_tenders": 4
        }))
        .expect("base_ctx");

        let mut noisy_ctx = base_ctx.clone();
        noisy_ctx.insert("allowed_local_dir".into(), json!("/home/user/local-cache"));
        noisy_ctx.insert("allow_private_urls".into(), json!(true));
        noisy_ctx.insert("require_https".into(), json!(false));
        noisy_ctx.insert("cache_dir".into(), json!("/tmp/worker-a-cache"));
        noisy_ctx.insert(
            "sovereign_lies".into(),
            json!({"case_key": "foreign-p8-block", "as_of_date": "2025-01-01"}),
        );

        let base_fp = get_engine_fingerprint("M1", &base_ctx, None).expect("base_fp");
        let noisy_fp = get_engine_fingerprint("M1", &noisy_ctx, None).expect("noisy_fp");
        assert_eq!(
            base_fp["config_hash"], noisy_fp["config_hash"],
            "forbidden transport keys and foreign methodology blocks must not affect config_hash"
        );
        assert_eq!(
            base_fp["combined_hash"], noisy_fp["combined_hash"],
            "forbidden transport keys and foreign methodology blocks must not affect combined_hash"
        );
        assert_eq!(
            run_engine("M1", &[], &noisy_ctx)
                .expect("run_engine")
                .script_hash,
            base_fp["combined_hash"].as_str().unwrap()
        );

        // Owned methodology block IS retained for its own methodology (P8).
        let p8_fp = get_engine_fingerprint("P8", &noisy_ctx, None).expect("p8_fp");
        assert!(
            p8_fp["effective_config"].get("sovereign_lies").is_some(),
            "P8 must retain its own sovereign_lies block in effective_config"
        );

        // build_canonical_fingerprint_context also strips the 4 transport keys and foreign blocks.
        let payload = json!({
            "methodology_code": "M1",
            "jurisdiction": "Union of India",
            "context": {
                "allowed_local_dir": "/var/tmp/dir",
                "allow_private_urls": true,
                "require_https": false,
                "cache_dir": "/var/tmp/cache",
                "sovereign_lies": {"case_key": "foreign"},
                "min_tenders": 4
            }
        });
        let canon = build_canonical_fingerprint_context(&payload);
        for key in [
            "allowed_local_dir",
            "allow_private_urls",
            "require_https",
            "cache_dir",
            "sovereign_lies",
        ] {
            assert!(!canon.contains_key(key), "key '{key}' must be stripped");
        }
        assert_eq!(canon.get("min_tenders"), Some(&json!(4)));
    }
}
