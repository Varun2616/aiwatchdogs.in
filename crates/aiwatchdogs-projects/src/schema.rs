//! Project manifest schema validation, GitHub commit-SHA immutability enforcement,
//! BNS Sec 356 neutrality linting, DPDP Act 2023 PII scanning, and task/UB1 helpers.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use aiwatchdogs_core::models::METHODOLOGY_CONTEXT_OWNERS;
use aiwatchdogs_core::safety::{
    is_classified_sensitive_key, normalize_sensitive_key, scan_forbidden_terms,
    scrub_pii_in_value_with_tags, validate_safe_http_url_opts,
};
use aiwatchdogs_core::usage::{DEFAULT_WORK_TYPE, MAX_TOKENS, WORK_TYPES};
use chrono::NaiveDate;
use percent_encoding::percent_decode_str;
use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value};
use url::Url;

use crate::reading::{resolved_fields, MAX_EXTRACTION_ROWS};
use crate::redos::{is_unsafe_regex, MAX_PATTERN_LEN};

pub const PROJECT_ID_PREFIX: &str = "project-";
pub const PROJECT_TASK_ID_PREFIX: &str = "prj-";

pub const MAX_FORMER_SLUGS: usize = 10;
pub const MAX_PART_WINDOW_LINES: i64 = 12;
pub const MAX_FALLBACK_URLS: usize = 5;
pub const MAX_WEBSITE_PROJECT_TASKS: usize = 1000;
const REGEX_COMPILE_SIZE_LIMIT_BYTES: usize = 256 * 1024;
pub const MAX_PROJECT_TASKS: usize = 20_000;
pub const DEFAULT_PRIORITY: u32 = 5;

pub const UNION_BUDGET_METHODOLOGY: &str = "UB1";
pub const READING_EXTRACTION_METHODOLOGY: &str = "R1";
pub const SWARM_DISCOVERY_METHODOLOGY: &str = "S1";
pub const SWARM_CROSS_CHECK_METHODOLOGY: &str = "X1";
pub const ONE_ROAD_TWO_BILLS_METHODOLOGY: &str = "OR1";
pub const ONE_TEACHER_FIVE_GRADES_METHODOLOGY: &str = "P5";
pub const PARLIAMENTS_TO_DO_LIST_METHODOLOGY: &str = "P6";
pub const ONLY_ONE_BID_METHODOLOGY: &str = "P7";
pub const SOVEREIGN_LIES_METHODOLOGY: &str = "P8";
pub const AUDITING_GOVERNMENT_EXAMS_METHODOLOGY: &str = "P9";
pub const INNOCENT_BUT_LOCKED_UP_METHODOLOGY: &str = "P10";

pub const KNOWN_METHODOLOGIES: &[&str] = &[
    "M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "P1", "UB1", "OR1", "P5", "P6", "P7", "P8",
    "P9", "P10", "W1", "R1", "S1", "X1",
];

pub const VALID_PILLARS: &[&str] = &[
    "audit",
    "budget",
    "disclosure",
    "infra",
    "justice",
    "parliament",
    "procurement",
    "scheme",
];

pub const VALID_STATUSES: &[&str] = &["active", "needs_data", "paused"];

/// How often a project's audit is worth repeating. `one_time` is a single, finished audit;
/// every other value is recurring.
pub const VALID_AUDIT_FREQUENCIES: &[&str] = &[
    "one_time",
    "daily",
    "weekly",
    "monthly",
    "quarterly",
    "yearly",
];

pub const MAX_FREQUENCY_BASIS_CHARS: usize = 200;

pub const VALID_QUANTITY_TYPES: &[&str] = &[
    "awarded_contract_values",
    "budget_and_treasury_expenditure",
    "cag_report_monetary_figures",
    "consumer_prices",
    "custody_overrun_and_contempt",
    "electoral_bond_disclosures",
    "not_applicable",
    "parliamentary_assurances",
    "public_examination_conduct",
    "public_record_audit",
    "public_website_information",
    "scheme_outlay_and_expenditure",
    "scheme_promises_and_revisions",
    "school_staffing_and_enrolment",
    "tender_estimates",
];

pub const REQUIRED_TOP_LEVEL: &[&str] = &[
    "slug",
    "title",
    "summary",
    "posted_by",
    "pillar",
    "jurisdiction",
    "authority",
];

/// Reserved legacy seed mission slugs that community projects cannot collide with.
pub const RESERVED_MISSION_SLUGS: &[&str] = &[
    "single-bidder-procurement-scrutiny",
    "split-order-threshold-audit",
    "vendor-concentration-hhi-watch",
    "price-escalation-estimate-gap",
    "fiscal-pacing-march-rush-audit",
    "cag-pending-atn-accountability",
    "scheme-delivery-utilization-gap",
    "electoral-bond-csr-proximity",
];

/// Loader-control keys that community project `payload.context` MUST NOT set.
pub const FORBIDDEN_CONTEXT_KEYS: &[&str] = &[
    "allow_local_files",
    "use_cache",
    "secondary_path",
    "secondary_records",
    "secondary_dataset_url",
    "secondary_sha256",
    "observed_sha256",
    "digest_verified",
    "secondary_digest_verified",
    "max_download_bytes",
    "max_decompressed_bytes",
    "max_compression_ratio",
    "max_zip_members",
    "max_parse_rows",
    "max_pdf_pages",
    "max_pdf_chars",
    "_archive_member",
    "_extract_html_text",
    "source_discovery",
    "audit_context_fields",
];

/// Permanent codes for reviewed projects. Multiple projects can use the same methodology.
pub const CANONICAL_PROJECT_CODES: &[(&str, &str)] = &[
    ("police-finances", "P1"),
    ("gov-in-public-information", "P2"),
    ("union-budget-unspent-funds", "P3"),
    ("one-road-two-bills", "P4"),
    ("one-teacher-five-grades", "P5"),
    ("parliaments-to-do-list", "P6"),
    ("only-one-bid", "P7"),
    ("sovereign-lies", "P8"),
    ("auditing-government-exams", "P9"),
    ("innocent-but-locked-up", "P10"),
    ("flagged-and-forgotten", "P11"),
    ("no-doctor-on-duty", "P12"),
    ("empty-benches", "P13"),
    ("right-to-wait", "P14"),
    ("written-off-never-recovered", "P15"),
    ("cess-without-benefit", "P16"),
    ("off-the-tracks", "P17"),
    ("fined-on-paper", "P18"),
    ("deadly-highways", "P19"),
    ("smart-on-paper", "P20"),
    ("empty-lecture-halls", "P21"),
    ("subsidies-ranked", "P22"),
    ("sewer-deaths-vs-manual-scavenging-count", "P23"),
    ("road-black-spots-rectification-audit", "P24"),
    ("karnataka-public-health-procurement-cag", "P25"),
    ("east-singhbhum-public-spending", "P26"),
    ("chennai-metro-phase-2-porur-connectivity", "P27"),
    ("just-released", "P28"),
    ("ap-liquor-procurement", "P29"),
    ("only-one-bid-round-2", "P30"),
    ("only-one-bid-round-3", "P31"),
    ("greater-hyderabad-municipal-ulb-coverage", "P32"),
    ("constituency-size-before-delimitation", "P33"),
    ("jharkhand-nh-toll-and-cag-highways", "P34"),
    ("east-singhbhum-rcd-highway-tenders", "P35"),
    ("east-singhbhum-highway-blackspots-safety", "P36"),
    ("east-singhbhum-highway-land-acquisition", "P37"),
    ("east-singhbhum-nh33-elevated-corridor", "P38"),
];

const HUB_SPAWNED_REF_KEYS: &[&str] = &[
    "second_model_for_task_id",
    "corroborates_task_id",
    "corroborates_task_ids",
    "parent_task_id",
    "discovered_by_task_id",
    "trigger_reading_task_id",
    "prior_reading_task_ids",
];

const FORBIDDEN_HUB_LINEAGE_KEYS: &[&str] = &[
    "hub_spawned",
    "second_model_for_task_id",
    "corroborates_task_id",
    "corroborates_task_ids",
    "parent_task_id",
    "discovered_by_task_id",
    "trigger_reading_task_id",
    "prior_reading_task_ids",
    "review_type",
    "finding_id",
];

const FORBIDDEN_READING_DISPATCH_KEYS: &[&str] = &["slot", "tiebreaker", "pair_key"];

const FORBIDDEN_PAYLOAD_ALIAS_KEYS: &[&str] = &[
    "url",
    "file_path",
    "dataset_path",
    "artifact_path",
    "path",
    "canonical_url",
    "source_ref",
    "provenance",
    "artifact",
    "finding",
    "allow_secondary_pages",
    "methodology",
    "audit_context_fields",
];

const FORBIDDEN_CONTEXT_ALIAS_KEYS: &[&str] = &[
    "file_path",
    "dataset_path",
    "artifact_path",
    "path",
    "canonical_url",
    "source_ref",
];

const S1_INTERNAL_TLD_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "lan",
    "home",
    "arpa",
    "localdomain",
    "corp",
    "intranet",
    "test",
    "invalid",
    "example",
    "onion",
    "alt",
];

pub const S1_BARE_PUBLIC_SUFFIXES: &[&str] = &[
    "gov.in",
    "nic.in",
    "co.in",
    "org.in",
    "ac.in",
    "edu.in",
    "net.in",
    "res.in",
    "mil.in",
    "gen.in",
    "firm.in",
    "ind.in",
    "co.uk",
    "gov.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "gov.au",
    "org.au",
    "edu.au",
    "co.jp",
    "go.jp",
    "com.sg",
    "gov.sg",
    "com.cn",
    "gov.cn",
    "github.io",
    "githubusercontent.com",
    "cloudfront.net",
    "amazonaws.com",
    "s3.amazonaws.com",
    "blob.core.windows.net",
    "r2.dev",
    "storage.cloud.google.com",
    "storage.googleapis.com",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "blogspot.com",
    "herokuapp.com",
    "appspot.com",
    "azurewebsites.net",
];

/// Return `true` if `host` is a bare public suffix, multi-tenant cloud endpoint
/// (including regional `s3.<region>.amazonaws.com`), or unscoped GitHub host.
pub fn is_disallowed_bare_public_suffix(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return true;
    }
    if S1_BARE_PUBLIC_SUFFIXES.contains(&norm.as_str()) {
        return true;
    }
    if norm == "github.com"
        || norm.ends_with(".github.com")
        || norm == "githubusercontent.com"
        || norm.ends_with(".githubusercontent.com")
    {
        return true;
    }
    let labels: Vec<&str> = norm.split('.').collect();
    // Regional bare AWS S3 endpoints like `s3.ap-south-1.amazonaws.com` or `s3-ap-south-1.amazonaws.com`.
    if labels.len() == 4 && labels[0] == "s3" && labels[2] == "amazonaws" && labels[3] == "com" {
        return true;
    }
    if labels.len() == 3
        && labels[0].starts_with("s3-")
        && labels[1] == "amazonaws"
        && labels[2] == "com"
    {
        return true;
    }
    false
}

const SINGLE_URL_CTX_KEYS: &[&str] = &[
    "url",
    "retrieval_url",
    "dataset_url",
    "source_url",
    "source_landing_page",
    "secondary_url",
    "secondary_dataset_url",
    "archive_url",
    "secondary_archive_url",
    "mirror_catalog_url",
    "portal_url",
    "record_url",
    "canonical_url",
    "landing_url",
    "pdf_url",
];

const LIST_URL_CTX_KEYS: &[&str] = &["fallback_urls", "secondary_fallback_urls", "seed_urls"];

fn is_single_url_ctx_key(k: &str) -> bool {
    SINGLE_URL_CTX_KEYS.contains(&k) || k.ends_with("_url")
}

fn is_list_url_ctx_key(k: &str) -> bool {
    LIST_URL_CTX_KEYS.contains(&k) || k.ends_with("_urls")
}

fn is_url_like_ctx_key(k: &str) -> bool {
    is_single_url_ctx_key(k) || is_list_url_ctx_key(k)
}

/// All ASCII stems covering every forbidden term family in `aiwatchdogs_core::safety::scan_forbidden_terms`.
const TERM_STEMS: &[&str] = &[
    "scam", "corrupt", "brib", "fraud", "kickback", "guilty", "steal", "stole", "theft", "thie",
    "rigg", "crook", "loot", "embezzl", "siphon", "collud", "collus",
];

/// Strict `\A...\z` slug regex (3+ chars, lowercase words joined by hyphens; rejects trailing `\n` / `\r`).
pub static SLUG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A(?:[a-z0-9]{3,}|[a-z0-9]{1,2}-[a-z0-9]+)(?:-[a-z0-9]+)*\z")
        .expect("valid SLUG_RE")
});

/// Strict `\A...\z` project code regex (`P1`, `P2`, ...).
pub static PROJECT_CODE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\AP[1-9][0-9]*\z").expect("valid PROJECT_CODE_RE"));

/// Strict `\A...\z` task ID regex (rejects trailing `\n` / `\r`).
pub static TASK_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[a-z0-9]+(?:-[a-z0-9]+)*\z").expect("valid TASK_ID_RE"));

/// Strict `\A...\z` 64-character lowercase SHA-256 regex (rejects trailing `\n` / `\r`).
pub static SHA256_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[0-9a-f]{64}\z").expect("valid SHA256_RE"));

pub static PINNED_GITHUB_RAW_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A/[^/]+/[^/]+/[0-9a-f]{40}/.+\z").expect("valid PINNED_GITHUB_RAW_PATH_RE")
});

pub static ENLISTED_PR_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\Ahttps://github\.com/aiwatchdogsindia/aiwatchdogs\.in/pull/[1-9][0-9]*\z")
        .expect("valid ENLISTED_PR_URL_RE")
});

pub static COMMIT_SHA40_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[0-9a-f]{40}\z").expect("valid COMMIT_SHA40_RE"));

static HTML_ENTITY_IN_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"&(?:#\d+|#x[0-9a-fA-F]+|amp|apos|quot|lt|gt|nbsp|ndash|mdash);")
        .expect("valid HTML_ENTITY_IN_URL_RE")
});

// Engine-specific ID and key regexes
pub static P7_TASK_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\Ap7-(sb|rw|bo)-(20\d{2})-(\d{5})\z").expect("valid P7_TASK_ID_RE")
});

pub static P8_TASK_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\Ap8-(union|state|ut)-[a-z0-9][a-z0-9-]{1,40}-\d{4}\z")
        .expect("valid P8_TASK_ID_RE")
});

pub static P9_TASK_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\Ap9-(union|state|ut)-[a-z0-9][a-z0-9-]{1,40}-\d{4}\z")
        .expect("valid P9_TASK_ID_RE")
});

pub static P10_TASK_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\Ap10-(court|prison|police|nhrc|nalsa|parl|govt|cag)-(202[1-6])-[a-z0-9]+(?:-[a-z0-9]+)*-\d{4}\z")
        .expect("valid P10_TASK_ID_RE")
});

static UB_YEAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A(\d{4})-(\d{2})\z").expect("valid UB_YEAR_RE"));
static UB_LINE_NUMBER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A\d{1,3}(?:\.\d{2}){0,2}\z").expect("valid UB_LINE_NUMBER_RE"));
static OR1_YEAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A20\d{2}\z").expect("valid OR1_YEAR_RE"));
static OR1_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[a-z0-9][a-z0-9-]{0,39}\z").expect("valid OR1_KEY_RE"));
static P5_YEAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A(20\d{2})-(\d{2})\z").expect("valid P5_YEAR_RE"));
static P5_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[a-z0-9][a-z0-9-]{0,48}\z").expect("valid P5_KEY_RE"));
static CASE_KEY_59_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[a-z0-9][a-z0-9-]{0,58}\z").expect("valid CASE_KEY_59_RE"));
static SLUG_KEY_80_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[a-z0-9][a-z0-9-]{0,79}\z").expect("valid SLUG_KEY_80_RE"));
static ISO_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A\d{4}-\d{2}-\d{2}\z").expect("valid ISO_DATE_RE"));

// F043: Explicit notice date extraction helpers for P9 outcome_document_ref validation.
static P9_NOTICE_CODE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:notice|advt\.?|notification)\s+no\.?\s*[:.]?\s*[A-Za-z0-9/_-]+")
        .expect("valid P9_NOTICE_CODE_RE")
});
static P9_REF_ISO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(20\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b").expect("valid P9_REF_ISO_RE")
});
static P9_REF_DMY_NUM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(0?[1-9]|[12]\d|3[01])[./-](0?[1-9]|1[0-2])[./-](20\d{2})\b")
        .expect("valid P9_REF_DMY_NUM_RE")
});
static P9_REF_D_MON_Y_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(0?[1-9]|[12]\d|3[01])(?:st|nd|rd|th)?\s+(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?,?\s+(20\d{2})\b")
        .expect("valid P9_REF_D_MON_Y_RE")
});
static P9_REF_MON_D_Y_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+(0?[1-9]|[12]\d|3[01])(?:st|nd|rd|th)?,?\s+(20\d{2})\b")
        .expect("valid P9_REF_MON_D_Y_RE")
});

// F009: Person-context-anchored residential / parentage PII patterns (exempting public-work R/o titles).
static PII_PARENTAGE_CODE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:S/o|D/o|W/o)\b\.?\s*[A-Za-z]").expect("valid PII_PARENTAGE_CODE_RE")
});
static PII_PARENTAGE_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?i:son|daughter|wife)\s+(?i:of)\s+(?:(?i:Sh\.?|Shri|Smt\.?|Thiru\.?|Late)\s+)?[A-Z]",
    )
    .expect("valid PII_PARENTAGE_WORD_RE")
});
static PII_RESIDENTIAL_RO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bR/[Oo]\.?\s+([A-Za-z0-9#][A-Za-z0-9\s.,/#-]{0,60})")
        .expect("valid PII_RESIDENTIAL_RO_RE")
});
static PII_INVISIBLE_STRIP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\p{Cf}\p{Mn}\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")
        .expect("valid PII_INVISIBLE_STRIP_RE")
});
static PII_RO_PUBLIC_WORK_ALLOW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\A(?:street\s+from|road\b|culvert|drain|bridge|school|building|pipe|water|central\s+jail|district\s+jail|sub[\s-]*jail|prison)")
        .expect("valid PII_RO_PUBLIC_WORK_ALLOW_RE")
});
static PII_PERSON_ADDR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:aged\s+(?:about\s+)?\d+\s+years|detenue?|petitioner)\b[^\n]{0,120}\b(?:mohalla|leikai|ward\s+no\.?|tehsil)\b")
        .expect("valid PII_PERSON_ADDR_RE")
});

/// Canonical internal mission ID for a community project slug.
pub fn project_mission_id(slug: &str) -> String {
    format!("{PROJECT_ID_PREFIX}{slug}")
}

/// Canonical internal task ID for a project manifest task ID.
pub fn project_task_id(task_id: &str) -> String {
    format!("{PROJECT_TASK_ID_PREFIX}{task_id}")
}

/// Earlier slugs of a project listed under `formerly` (invalid entries are ignored).
pub fn former_slugs(data: &Value) -> Vec<String> {
    let Some(arr) = data.get("formerly").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(Value::as_str)
        .filter(|s| SLUG_RE.is_match(s) && (3..=64).contains(&s.chars().count()))
        .map(ToString::to_string)
        .collect()
}

/// Reject raw HTML entities (e.g. `&#039;`, `&amp;`) or unexpected `#` fragments in artifact URLs.
pub fn validate_url_clean(url: &str, allow_fragment: bool) -> Option<String> {
    if HTML_ENTITY_IN_URL_RE.is_match(url) {
        return Some(
            "contains an unescaped HTML entity (such as &#039; or &amp;); unescape the URL."
                .to_string(),
        );
    }
    if !allow_fragment && url.contains('#') {
        return Some("must not contain a '#' URL fragment.".to_string());
    }
    None
}

/// Iteratively percent-decode a URL path up to `max_passes` times until stable.
pub fn decode_url_path_fully(path: &str, max_passes: usize) -> String {
    let mut cur = path.to_string();
    for _ in 0..max_passes {
        let nxt = percent_decode_str(&cur).decode_utf8_lossy().into_owned();
        if nxt == cur {
            break;
        }
        cur = nxt;
    }
    cur
}

/// Iteratively percent-decode a URL component up to `max_passes` times, failing closed if
/// decoding does not stabilize within `max_passes` (rejecting 4x+ nested `%25...` smuggling)
/// or if any raw/decoded pass contains NUL bytes (`\0`) or backslashes (`\`).
pub fn decode_url_path_checked(path: &str, max_passes: usize) -> Result<String, String> {
    if path.contains('\0') {
        return Err("must not contain NUL bytes.".to_string());
    }
    if path.contains('\\') {
        return Err("must not contain backslash path segments.".to_string());
    }
    let mut cur = path.to_string();
    for _ in 0..max_passes {
        let nxt = percent_decode_str(&cur).decode_utf8_lossy().into_owned();
        if nxt.contains('\0') {
            return Err("must not contain percent-encoded NUL bytes.".to_string());
        }
        if nxt.contains('\\') {
            return Err("must not contain percent-encoded backslash characters.".to_string());
        }
        if nxt == cur {
            return Ok(cur);
        }
        cur = nxt;
    }
    // Verify stabilization after `max_passes` passes.
    let probe = percent_decode_str(&cur).decode_utf8_lossy().into_owned();
    if probe != cur {
        return Err("must not contain nested multi-pass percent-encoding.".to_string());
    }
    if cur.contains('\0') || cur.contains('\\') {
        return Err("must not contain NUL or backslash characters.".to_string());
    }
    Ok(cur)
}

/// Extract the unnormalized raw path from a URL string before `Url::parse` resolves dot segments.
fn extract_raw_url_path(url: &str) -> String {
    let trimmed = url.trim();
    let Some((_, after_scheme)) = trimmed.split_once("://") else {
        return String::new();
    };
    let authority_end = after_scheme
        .find(['/', '\\', '?', '#'])
        .unwrap_or(after_scheme.len());
    let rest = &after_scheme[authority_end..];
    if !rest.starts_with(['/', '\\']) {
        return String::new();
    }
    let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
    rest[..path_end].to_string()
}

/// Return an error string if a GitHub/Gist raw URL is not pinned to a 40-char lowercase hex
/// commit SHA or contains path-traversal (`..` / `%2e%2e` / backslash / NUL / nested `%25`) segments.
pub fn validate_github_immutability(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.contains('\0') {
        return Some("must not contain NUL characters.".to_string());
    }
    if trimmed.contains('\\') {
        return Some("must not contain backslash characters.".to_string());
    }
    let parsed = match Url::parse(trimmed) {
        Ok(u) => u,
        Err(_) => return Some("must be a valid URL.".to_string()),
    };
    let host = parsed
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
    let raw_path = extract_raw_url_path(trimmed);
    let decoded_path = match decode_url_path_checked(&raw_path, 4) {
        Ok(p) => p,
        Err(err) => return Some(err),
    };
    let parsed_path = parsed.path().to_string();
    let parsed_decoded = match decode_url_path_checked(&parsed_path, 4) {
        Ok(p) => p,
        Err(err) => return Some(err),
    };
    let decoded_query = if let Some(q) = parsed.query() {
        match decode_url_path_checked(q, 4) {
            Ok(dq) => Some(dq),
            Err(err) => return Some(err),
        }
    } else {
        None
    };

    for candidate in [&raw_path, &decoded_path, &parsed_path, &parsed_decoded] {
        let norm = candidate.replace('\\', "/");
        if norm.split('/').any(|seg| seg == "..") {
            return Some("must not contain '..' path segments.".to_string());
        }
        if candidate.contains('\\') {
            return Some("must not contain backslash path segments.".to_string());
        }
        if candidate.contains('\0') {
            return Some("must not contain NUL characters.".to_string());
        }
    }

    if host == "raw.github.com" {
        return Some(
            "must use raw.githubusercontent.com pinned to a 40-character commit SHA.".to_string(),
        );
    }
    if matches!(
        host.as_str(),
        "codeload.github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "github-releases.githubusercontent.com"
            | "user-images.githubusercontent.com"
    ) {
        return Some(format!(
            "must not use mutable GitHub download host '{host}'; pin a 40-character commit SHA on raw.githubusercontent.com."
        ));
    }
    if host == "media.githubusercontent.com" {
        let check_media = |p: &str| {
            let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
            parts.len() >= 5
                && parts[0].eq_ignore_ascii_case("media")
                && COMMIT_SHA40_RE.is_match(parts[3])
        };
        if !check_media(&raw_path)
            || !check_media(&decoded_path)
            || !check_media(&parsed_path)
            || !check_media(&parsed_decoded)
        {
            return Some(
                "must pin a full 40-character commit SHA (lowercase hex) on media.githubusercontent.com."
                    .to_string(),
            );
        }
    }
    if host == "raw.githubusercontent.com"
        && (!PINNED_GITHUB_RAW_PATH_RE.is_match(&raw_path)
            || !PINNED_GITHUB_RAW_PATH_RE.is_match(&decoded_path)
            || !PINNED_GITHUB_RAW_PATH_RE.is_match(&parsed_path)
            || !PINNED_GITHUB_RAW_PATH_RE.is_match(&parsed_decoded))
    {
        return Some(
            "must pin a full 40-character commit SHA (lowercase hex), not a branch name."
                .to_string(),
        );
    }
    if host == "github.com" || host == "www.github.com" {
        let has_raw_query_in = |q_str: &str| -> bool {
            q_str.split('&').any(|pair| {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                k.trim().eq_ignore_ascii_case("raw")
                    && !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false")
            })
        };
        let has_raw_query = parsed.query_pairs().any(|(k, v)| {
            k.eq_ignore_ascii_case("raw")
                && !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false")
        }) || decoded_query.as_deref().is_some_and(has_raw_query_in);

        for cand in [&decoded_path, &parsed_decoded] {
            let parts: Vec<String> = cand
                .split('/')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .collect();
            // Reject mutable download routes regardless of trailing slash
            // (`/org/repo/tarball`, `/org/repo/zipball`, `/org/repo/archive/...`, `/org/repo/releases/...`).
            if parts
                .iter()
                .skip(2)
                .any(|seg| matches!(seg.as_str(), "archive" | "releases" | "tarball" | "zipball"))
            {
                return Some(
                    "must not use mutable GitHub /archive/, /releases/, /tarball, or /zipball download URLs."
                        .to_string(),
                );
            }
            let route = parts.get(2).map(String::as_str);
            let is_ref_route = matches!(route, Some("raw" | "blob" | "tree" | "blame"));
            if is_ref_route || has_raw_query {
                let min_parts = if route == Some("tree") { 4 } else { 5 };
                let pinned = parts.len() >= min_parts
                    && matches!(route, Some("raw" | "blob" | "tree" | "blame"))
                    && parts
                        .get(3)
                        .is_some_and(|sha| COMMIT_SHA40_RE.is_match(sha));
                if !pinned {
                    return Some(
                        "must pin a full 40-character commit SHA (lowercase hex), not a mutable GitHub branch."
                            .to_string(),
                    );
                }
            }
        }
    }
    if host == "gist.githubusercontent.com" {
        let check_gist = |p: &str| {
            let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
            parts.len() >= 4
                && parts[2].eq_ignore_ascii_case("raw")
                && COMMIT_SHA40_RE.is_match(parts[3])
        };
        if !check_gist(&decoded_path) || !check_gist(&parsed_decoded) {
            return Some(
                "must pin a full 40-character commit SHA (lowercase hex) on gist.githubusercontent.com."
                    .to_string(),
            );
        }
    }
    if host == "api.github.com" {
        return Some(
            "must not use mutable api.github.com endpoints; pin a 40-character commit SHA on raw.githubusercontent.com."
                .to_string(),
        );
    }
    if host == "gist.github.com" {
        for cand in [&decoded_path, &parsed_decoded] {
            let parts: Vec<&str> = cand.split('/').filter(|p| !p.is_empty()).collect();
            for (idx, seg) in parts.iter().enumerate() {
                if seg.eq_ignore_ascii_case("download") {
                    return Some(
                        "must not use mutable gist.github.com /download URLs; pin a 40-character commit SHA."
                            .to_string(),
                    );
                }
                if seg.eq_ignore_ascii_case("archive") {
                    let next_sha = parts
                        .get(idx + 1)
                        .is_some_and(|s| COMMIT_SHA40_RE.is_match(s));
                    if !next_sha {
                        return Some(
                            "must pin a full 40-character commit SHA (lowercase hex) on gist.github.com /archive/ URLs."
                                .to_string(),
                        );
                    }
                }
                if seg.eq_ignore_ascii_case("raw") {
                    let next_sha = parts
                        .get(idx + 1)
                        .is_some_and(|s| COMMIT_SHA40_RE.is_match(s));
                    if !next_sha {
                        return Some(
                            "must pin a full 40-character commit SHA (lowercase hex) on gist.github.com."
                                .to_string(),
                        );
                    }
                }
            }
            // Bare `https://gist.github.com/<user>/<gist_id>` resolves to mutable latest revision.
            let pinned_gist = (parts.len() >= 3 && COMMIT_SHA40_RE.is_match(parts[2]))
                || (parts.len() >= 4
                    && (parts[2].eq_ignore_ascii_case("raw")
                        || parts[2].eq_ignore_ascii_case("archive"))
                    && COMMIT_SHA40_RE.is_match(parts[3]));
            if !pinned_gist {
                return Some(
                    "must pin a full 40-character commit SHA (lowercase hex) on gist.github.com."
                        .to_string(),
                );
            }
        }
    }
    None
}

fn value_is_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n
            .as_i64()
            .map(|i| i != 0)
            .or_else(|| n.as_u64().map(|u| u != 0))
            .or_else(|| n.as_f64().map(|f| f != 0.0))
            .unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn map_has_hub_spawned_marker(obj: &Map<String, Value>) -> bool {
    if obj.get("hub_spawned").is_some_and(value_is_truthy) {
        return true;
    }
    for key in HUB_SPAWNED_REF_KEYS {
        if let Some(val) = obj.get(*key) {
            let has_text = match val {
                Value::String(s) => !s.trim().is_empty(),
                Value::Number(_) => true,
                Value::Array(arr) => !arr.is_empty(),
                _ => false,
            };
            if has_text {
                return true;
            }
        }
    }
    false
}

/// Return `true` ONLY for dynamically Hub-spawned tasks (`tsk-sw-*` swarm stages or tasks carrying
/// explicit origin markers `hub_spawned`, `second_model_for_task_id`, `corroborates_task_id`,
/// `parent_task_id`, or `discovered_by_task_id` in top-level payload, `payload.context`, or
/// `payload.context.{reading, cross_check, discovery}`).
///
/// Manifest tasks whose ID happens to end in `-r2` are NOT treated as hub-spawned unless their
/// payload carries explicit hub-spawned/parent-reference markers.
pub fn is_hub_spawned_task(task_id: &str, payload: &Value) -> bool {
    if task_id.starts_with("tsk-sw-") {
        return true;
    }
    let parsed_owned: Option<Value> = match payload {
        Value::String(s) if !s.trim().is_empty() => serde_json::from_str(s).ok(),
        _ => None,
    };
    let effective = parsed_owned.as_ref().unwrap_or(payload);
    let Some(obj) = effective.as_object() else {
        return false;
    };
    if map_has_hub_spawned_marker(obj) {
        return true;
    }
    if let Some(ctx) = obj.get("context").and_then(Value::as_object) {
        if map_has_hub_spawned_marker(ctx) {
            return true;
        }
        for sub_key in ["reading", "cross_check", "discovery", "source_discovery"] {
            if let Some(sub) = ctx.get(sub_key).and_then(Value::as_object) {
                if map_has_hub_spawned_marker(sub) {
                    return true;
                }
            }
        }
    }
    false
}

fn scalar_to_trimmed_string(val: Option<&Value>) -> String {
    match val {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

/// Distinguish BE-vs-RE (`revised_vs_budget_estimate`) from Actuals-vs-BE (`actual_vs_budget_estimate`).
pub fn ub_line_stage(ub: &Map<String, Value>, line: &Map<String, Value>) -> String {
    // The engine chooses from the row locators. A stale stage label
    // cannot turn an actuals upgrade into an already completed RE check.
    // Legacy keys without row locators still use their explicit stage.
    if !line.contains_key("estimates") && !line.contains_key("actuals") {
        for candidate in [line.get("stage"), ub.get("stage"), ub.get("comparison")] {
            let explicit = scalar_to_trimmed_string(candidate).to_ascii_lowercase();
            if !explicit.is_empty() {
                return explicit;
            }
        }
    }
    let has_actuals_doc = ub.get("actuals_document").is_some_and(|v| !v.is_null());
    let has_line_actuals = line.get("actuals").is_some_and(|v| !v.is_null());
    if has_actuals_doc && has_line_actuals {
        "actual_vs_budget_estimate".to_string()
    } else {
        "revised_vs_budget_estimate".to_string()
    }
}

/// Extract canonical `(financial_year, demand_no, line_key, stage)` tuples from a UB1 payload.
///
/// Including the comparison stage (`revised_vs_budget_estimate` vs `actual_vs_budget_estimate`)
/// guarantees that completing a BE-vs-RE check never suppresses a later Actuals-vs-BE upgrade task.
pub fn ub_line_keys(payload: &Value) -> Vec<(String, String, String, String)> {
    let Some(ub) = payload
        .as_object()
        .and_then(|o| o.get("context"))
        .and_then(Value::as_object)
        .and_then(|c| c.get("union_budget"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    let fy = scalar_to_trimmed_string(ub.get("financial_year"));
    let demand = ub
        .get("estimates_document")
        .and_then(Value::as_object)
        .map(|d| scalar_to_trimmed_string(d.get("demand_no")))
        .unwrap_or_default();
    let Some(lines) = ub.get("lines").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut keys = BTreeSet::new();
    for line in lines {
        let Some(lobj) = line.as_object() else {
            continue;
        };
        let lkey = scalar_to_trimmed_string(lobj.get("key"));
        if !lkey.is_empty() {
            keys.insert((fy.clone(), demand.clone(), lkey, ub_line_stage(ub, lobj)));
        }
    }
    keys.into_iter().collect()
}

/// Remove UB1 budget lines already completed at the matching comparison stage.
///
/// Returns `(updated_payload, has_remaining_lines)`.
pub fn filter_completed_ub_payload(
    payload: &Value,
    completed_ub_keys: &HashSet<(String, String, String, String)>,
) -> (Value, bool) {
    let lines_explicitly_empty = payload
        .as_object()
        .and_then(|o| o.get("context"))
        .and_then(Value::as_object)
        .and_then(|c| c.get("union_budget"))
        .and_then(Value::as_object)
        .and_then(|ub| ub.get("lines"))
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    if lines_explicitly_empty {
        return (payload.clone(), false);
    }
    if completed_ub_keys.is_empty() {
        return (payload.clone(), true);
    }
    let new_keys = ub_line_keys(payload);
    if new_keys.is_empty() || !new_keys.iter().any(|k| completed_ub_keys.contains(k)) {
        return (payload.clone(), true);
    }
    let Some(pl_obj) = payload.as_object() else {
        return (payload.clone(), true);
    };
    let Some(ctx_obj) = pl_obj.get("context").and_then(Value::as_object) else {
        return (payload.clone(), true);
    };
    let Some(ub_obj) = ctx_obj.get("union_budget").and_then(Value::as_object) else {
        return (payload.clone(), true);
    };
    let fy = scalar_to_trimmed_string(ub_obj.get("financial_year"));
    let demand = ub_obj
        .get("estimates_document")
        .and_then(Value::as_object)
        .map(|d| scalar_to_trimmed_string(d.get("demand_no")))
        .unwrap_or_default();
    let Some(lines) = ub_obj.get("lines").and_then(Value::as_array) else {
        return (payload.clone(), true);
    };

    let remaining_lines: Vec<Value> = lines
        .iter()
        .filter(|line| {
            let Some(lobj) = line.as_object() else {
                return true;
            };
            let lkey = scalar_to_trimmed_string(lobj.get("key"));
            if lkey.is_empty() {
                return true;
            }
            let tuple = (
                fy.clone(),
                demand.clone(),
                lkey,
                ub_line_stage(ub_obj, lobj),
            );
            !completed_ub_keys.contains(&tuple)
        })
        .cloned()
        .collect();

    if remaining_lines.is_empty() {
        return (payload.clone(), false);
    }

    let mut updated_ub = ub_obj.clone();
    updated_ub.insert("lines".to_string(), Value::Array(remaining_lines));
    let mut updated_ctx = ctx_obj.clone();
    updated_ctx.insert("union_budget".to_string(), Value::Object(updated_ub));
    let mut updated_pl = pl_obj.clone();
    updated_pl.insert("context".to_string(), Value::Object(updated_ctx));
    (Value::Object(updated_pl), true)
}

// ============================================================================
// Internal Validation Caches & Helpers
// ============================================================================

struct ValidationCaches<'a> {
    https_cache: HashMap<&'a str, bool>,
    github_cache: HashMap<&'a str, Option<String>>,
    terms_cache: HashMap<&'a str, Vec<String>>,
}

impl<'a> ValidationCaches<'a> {
    fn new() -> Self {
        Self {
            https_cache: HashMap::new(),
            github_cache: HashMap::new(),
            terms_cache: HashMap::new(),
        }
    }

    fn is_https_str(&mut self, url: &'a str) -> bool {
        if let Some(&cached) = self.https_cache.get(url) {
            return cached;
        }
        let ok = validate_safe_http_url_opts(url, true, false, 2048).is_ok();
        self.https_cache.insert(url, ok);
        ok
    }

    fn is_https_val(&mut self, val: Option<&'a Value>) -> bool {
        match val.and_then(Value::as_str) {
            Some(s) => self.is_https_str(s),
            None => false,
        }
    }

    fn github_immutability(&mut self, url: &'a str) -> Option<String> {
        if let Some(cached) = self.github_cache.get(url) {
            return cached.clone();
        }
        let res = validate_github_immutability(url);
        self.github_cache.insert(url, res.clone());
        res
    }

    fn scan_terms_str(&mut self, text: &'a str) -> &[String] {
        if !self.terms_cache.contains_key(text) {
            let found = scan_terms_fast(text);
            self.terms_cache.insert(text, found);
        }
        self.terms_cache.get(text).map(Vec::as_slice).unwrap_or(&[])
    }
}

#[inline]
fn is_ascii_split_punct(b: u8) -> bool {
    matches!(
        b,
        b'.' | b'-' | b'_' | b'*' | b'/' | b'\'' | b',' | b'|' | b'+' | b'~' | b'`' | b'\\' | b'"'
    )
}

/// Return `true` when `lb` contains `>= 4` consecutive single ASCII letters separated by
/// 1+ whitespace or intra-word split punctuation bytes (matching
/// `aiwatchdogs_core::safety::spaced_single_letter_runs`).
fn has_spaced_single_letter_run(lb: &[u8]) -> bool {
    let mut i = 0usize;
    while i < lb.len() {
        if lb[i].is_ascii_alphabetic()
            && (i == 0 || !lb[i - 1].is_ascii_alphabetic())
            && (i + 1 == lb.len() || !lb[i + 1].is_ascii_alphabetic())
        {
            let mut count = 1usize;
            let mut cur = i;
            loop {
                let mut k = cur + 1;
                while k < lb.len()
                    && (matches!(lb[k], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
                        || is_ascii_split_punct(lb[k]))
                {
                    k += 1;
                }
                if k > cur + 1
                    && k < lb.len()
                    && lb[k].is_ascii_alphabetic()
                    && (k + 1 == lb.len() || !lb[k + 1].is_ascii_alphabetic())
                {
                    count += 1;
                    if count >= 4 {
                        return true;
                    }
                    cur = k;
                } else {
                    break;
                }
            }
            i = cur + 1;
        } else {
            i += 1;
        }
    }
    false
}

/// Fast ASCII-aware wrapper around `aiwatchdogs_core::safety::scan_forbidden_terms`.
///
/// Guarantees exact semantic equivalence: for pure printable ASCII inputs (without `\r` or other
/// stripped control chars), checks the ASCII-lowercased string, spaced single-letter runs
/// (`>= 4` single ASCII letters separated by whitespace/split-punct), and the intra-word-punctuation-
/// collapsed view against every stem in `TERM_STEMS`; invokes the full
/// normalizer/regex scan whenever any stem or spaced run is present or the input contains
/// non-ASCII or control bytes.
fn scan_terms_fast(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    let is_plain_ascii = bytes
        .iter()
        .all(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n'));
    if is_plain_ascii {
        let lower = text.to_ascii_lowercase();
        let lb = lower.as_bytes();
        let has_in_lower = TERM_STEMS.iter().any(|stem| lower.contains(stem));
        if !has_in_lower && !has_spaced_single_letter_run(lb) {
            let mut has_intraword_punct = false;
            let mut i = 0usize;
            while i < lb.len() {
                if is_ascii_split_punct(lb[i]) {
                    let mut j = i;
                    while j < lb.len() && is_ascii_split_punct(lb[j]) {
                        j += 1;
                    }
                    if i > 0
                        && lb[i - 1].is_ascii_alphabetic()
                        && j < lb.len()
                        && lb[j].is_ascii_alphabetic()
                    {
                        has_intraword_punct = true;
                        break;
                    }
                    i = j;
                } else {
                    i += 1;
                }
            }
            if !has_intraword_punct {
                return Vec::new();
            }
            // Collapse intra-word split punctuation runs and check stems again before falling back.
            let mut collapsed = String::with_capacity(lower.len());
            let mut k = 0usize;
            while k < lb.len() {
                if is_ascii_split_punct(lb[k]) {
                    let mut j = k;
                    while j < lb.len() && is_ascii_split_punct(lb[j]) {
                        j += 1;
                    }
                    let prev_alpha = k > 0 && lb[k - 1].is_ascii_alphabetic();
                    let next_alpha = j < lb.len() && lb[j].is_ascii_alphabetic();
                    if prev_alpha && next_alpha {
                        k = j;
                        continue;
                    }
                    collapsed.push_str(&lower[k..j]);
                    k = j;
                } else {
                    collapsed.push(lb[k] as char);
                    k += 1;
                }
            }
            if !TERM_STEMS.iter().any(|stem| collapsed.contains(stem)) {
                return Vec::new();
            }
        }
    }
    scan_forbidden_terms(text)
}

fn is_missing_or_empty_value(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Object(m)) => m.is_empty(),
        _ => false,
    }
}

fn is_null_or_empty_str(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        _ => false,
    }
}

fn parse_iso_date(raw: &str) -> Option<NaiveDate> {
    let s = raw.trim();
    if !ISO_DATE_RE.is_match(s) {
        return None;
    }
    NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()
}

fn is_valid_year_span(label: &str, rx: &Regex) -> bool {
    if label.trim() != label {
        return false;
    }
    let Some(caps) = rx.captures(label) else {
        return false;
    };
    let Some(start) = caps.get(1).and_then(|m| m.as_str().parse::<i32>().ok()) else {
        return false;
    };
    let Some(suffix) = caps.get(2).and_then(|m| m.as_str().parse::<i32>().ok()) else {
        return false;
    };
    (start + 1).rem_euclid(100) == suffix
}

fn ub_shift_year(label: &str, by: i32) -> Option<String> {
    if !is_valid_year_span(label, &UB_YEAR_RE) {
        return None;
    }
    let caps = UB_YEAR_RE.captures(label.trim())?;
    let start: i32 = caps.get(1)?.as_str().parse().ok()?;
    let shifted = start + by;
    Some(format!("{shifted}-{:02}", (shifted + 1).rem_euclid(100)))
}

fn month_name_num(raw: &str) -> Option<u32> {
    let low = raw.trim_end_matches('.').to_ascii_lowercase();
    if low.starts_with("jan") {
        Some(1)
    } else if low.starts_with("feb") {
        Some(2)
    } else if low.starts_with("mar") {
        Some(3)
    } else if low.starts_with("apr") {
        Some(4)
    } else if low == "may" {
        Some(5)
    } else if low.starts_with("jun") {
        Some(6)
    } else if low.starts_with("jul") {
        Some(7)
    } else if low.starts_with("aug") {
        Some(8)
    } else if low.starts_with("sep") {
        Some(9)
    } else if low.starts_with("oct") {
        Some(10)
    } else if low.starts_with("nov") {
        Some(11)
    } else if low.starts_with("dec") {
        Some(12)
    } else {
        None
    }
}

fn extract_p9_ref_dates(raw_ref: &str) -> Vec<NaiveDate> {
    let cleaned = P9_NOTICE_CODE_RE.replace_all(raw_ref, " ");
    let mut dates = Vec::new();
    for caps in P9_REF_ISO_RE.captures_iter(&cleaned) {
        if let (Some(y), Some(m), Some(d)) = (
            caps.get(1).and_then(|v| v.as_str().parse::<i32>().ok()),
            caps.get(2).and_then(|v| v.as_str().parse::<u32>().ok()),
            caps.get(3).and_then(|v| v.as_str().parse::<u32>().ok()),
        ) {
            if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                dates.push(dt);
            }
        }
    }
    for caps in P9_REF_DMY_NUM_RE.captures_iter(&cleaned) {
        if let (Some(d), Some(m), Some(y)) = (
            caps.get(1).and_then(|v| v.as_str().parse::<u32>().ok()),
            caps.get(2).and_then(|v| v.as_str().parse::<u32>().ok()),
            caps.get(3).and_then(|v| v.as_str().parse::<i32>().ok()),
        ) {
            if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                dates.push(dt);
            }
        }
    }
    for caps in P9_REF_D_MON_Y_RE.captures_iter(&cleaned) {
        if let (Some(d), Some(m), Some(y)) = (
            caps.get(1).and_then(|v| v.as_str().parse::<u32>().ok()),
            caps.get(2).and_then(|v| month_name_num(v.as_str())),
            caps.get(3).and_then(|v| v.as_str().parse::<i32>().ok()),
        ) {
            if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                dates.push(dt);
            }
        }
    }
    for caps in P9_REF_MON_D_Y_RE.captures_iter(&cleaned) {
        if let (Some(m), Some(d), Some(y)) = (
            caps.get(1).and_then(|v| month_name_num(v.as_str())),
            caps.get(2).and_then(|v| v.as_str().parse::<u32>().ok()),
            caps.get(3).and_then(|v| v.as_str().parse::<i32>().ok()),
        ) {
            if let Some(dt) = NaiveDate::from_ymd_opt(y, m, d) {
                dates.push(dt);
            }
        }
    }
    dates
}

// ============================================================================
// Deduplicated PII Scan over Project Value
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ScalarKey {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    FloatBits(u64),
    Str(String),
}

impl ScalarKey {
    fn from_value(v: &Value) -> Option<Self> {
        match v {
            Value::Null => Some(Self::Null),
            Value::Bool(b) => Some(Self::Bool(*b)),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Some(Self::Int(i))
                } else if let Some(u) = n.as_u64() {
                    Some(Self::Uint(u))
                } else {
                    n.as_f64().map(|f| Self::FloatBits(f.to_bits()))
                }
            }
            Value::String(s) => Some(Self::Str(s.clone())),
            Value::Array(_) | Value::Object(_) => None,
        }
    }

    fn to_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(*b),
            Self::Int(i) => Value::Number((*i).into()),
            Self::Uint(u) => Value::Number((*u).into()),
            Self::FloatBits(bits) => serde_json::Number::from_f64(f64::from_bits(*bits))
                .map(Value::Number)
                .unwrap_or(Value::Null),
            Self::Str(s) => Value::String(s.clone()),
        }
    }
}

const EXPLICIT_MEASURE_SUFFIXES: &[&str] = &[
    "_inr",
    "_rupees",
    "_rs",
    "_crore",
    "_cr",
    "_lakh",
    "_lakhs",
    "_usd",
    "_amt",
    "_amount",
    "_cost",
    "_price",
    "_budget",
    "_spend",
    "_outlay",
    "_exposure",
    "_pct",
    "_percent",
    "_ratio",
    "_rate",
    "_share",
    "_days",
    "_months",
    "_years",
    "_year",
    "_ms",
    "_sec",
    "_seconds",
    "_bytes",
];

fn is_sensitive_ancestor_key(k: &str) -> bool {
    is_classified_sensitive_key(k)
}

fn is_explicit_measure_key(k: &str) -> bool {
    let norm = normalize_sensitive_key(k);
    !norm.is_empty() && EXPLICIT_MEASURE_SUFFIXES.iter().any(|s| norm.ends_with(s))
}

fn has_personal_data(data: &Map<String, Value>) -> (bool, Vec<String>) {
    let mut pairs: HashSet<(String, ScalarKey)> = HashSet::new();
    let mut bare: HashSet<ScalarKey> = HashSet::new();
    let mut depth_exceeded = false;

    fn walk(
        item: &Value,
        key: Option<&str>,
        inherited_sensitive: Option<&str>,
        depth: usize,
        pairs: &mut HashSet<(String, ScalarKey)>,
        bare: &mut HashSet<ScalarKey>,
        depth_exceeded: &mut bool,
    ) {
        if depth > 32 {
            *depth_exceeded = true;
            return;
        }
        match item {
            Value::Object(map) => {
                if map.is_empty() {
                    if let Some(k) = key {
                        pairs.insert((k.to_string(), ScalarKey::Null));
                    }
                    return;
                }
                for (k, v) in map {
                    // Skip posted_by.url (GitHub/org profile links) at top-level posted_by,
                    // matching Python's `pii_payload["posted_by"] = {k: v for k, v in posted_by.items() if k != "url"}`.
                    if depth == 1 && key == Some("posted_by") && k == "url" {
                        continue;
                    }
                    // Ensure key names themselves are always checked even when holding containers.
                    if matches!(v, Value::Object(_) | Value::Array(_)) {
                        pairs.insert((k.clone(), ScalarKey::Null));
                    }
                    let next_inherited = if is_sensitive_ancestor_key(k) {
                        Some(k.as_str())
                    } else if is_explicit_measure_key(k) {
                        None
                    } else {
                        inherited_sensitive
                    };
                    walk(
                        v,
                        Some(k.as_str()),
                        next_inherited,
                        depth + 1,
                        pairs,
                        bare,
                        depth_exceeded,
                    );
                }
            }
            Value::Array(arr) => {
                for v in arr {
                    walk(
                        v,
                        key,
                        inherited_sensitive,
                        depth + 1,
                        pairs,
                        bare,
                        depth_exceeded,
                    );
                }
            }
            _ => {
                if let Some(sk) = ScalarKey::from_value(item) {
                    if let Some(anc) = inherited_sensitive {
                        if key != Some(anc) {
                            pairs.insert((anc.to_string(), sk.clone()));
                        }
                    }
                    match key {
                        Some(k) => {
                            pairs.insert((k.to_string(), sk));
                        }
                        None => {
                            bare.insert(sk);
                        }
                    }
                }
            }
        }
    }

    for (k, v) in data {
        if matches!(v, Value::Object(_) | Value::Array(_)) {
            pairs.insert((k.clone(), ScalarKey::Null));
        }
        let inherited = is_sensitive_ancestor_key(k).then_some(k.as_str());
        walk(
            v,
            Some(k.as_str()),
            inherited,
            1,
            &mut pairs,
            &mut bare,
            &mut depth_exceeded,
        );
    }

    let mut dedup_items = Vec::with_capacity(pairs.len() + bare.len());
    let mut anchored_tags: Vec<String> = Vec::new();
    if depth_exceeded {
        anchored_tags.push("max_depth_exceeded".to_string());
    }
    let mut check_person_anchored = |raw_s: &str| {
        let stripped = PII_INVISIBLE_STRIP_RE.replace_all(raw_s, "");
        let s = stripped.as_ref();
        if PII_PARENTAGE_CODE_RE.is_match(s) || PII_PARENTAGE_WORD_RE.is_match(s) {
            anchored_tags.push("parentage_name".to_string());
        }
        for caps in PII_RESIDENTIAL_RO_RE.captures_iter(s) {
            if let Some(rest) = caps.get(1).map(|m| m.as_str().trim()) {
                if !PII_RO_PUBLIC_WORK_ALLOW_RE.is_match(rest) {
                    anchored_tags.push("residential_address".to_string());
                    break;
                }
            }
        }
        if PII_PERSON_ADDR_RE.is_match(s) {
            anchored_tags.push("residential_address".to_string());
        }
    };
    for (k, v) in pairs {
        check_person_anchored(&k);
        if let ScalarKey::Str(ref s) = v {
            check_person_anchored(s);
        }
        let mut obj = Map::with_capacity(1);
        obj.insert(k, v.to_value());
        dedup_items.push(Value::Object(obj));
    }
    for v in bare {
        if let ScalarKey::Str(ref s) = v {
            check_person_anchored(s);
        }
        dedup_items.push(v.to_value());
    }

    let (_, mut tags) = scrub_pii_in_value_with_tags(&Value::Array(dedup_items));
    tags.extend(anchored_tags);
    tags.sort();
    tags.dedup();
    (!tags.is_empty(), tags)
}

// ============================================================================
// Methodology Context Validators
// ============================================================================

fn validate_p1_part(part: &Map<String, Value>, pwhere: &str, errors: &mut Vec<String>) {
    match part.get("pattern").and_then(Value::as_str) {
        None => errors.push(format!(
            "{pwhere}.pattern must be a regex string <= {MAX_PATTERN_LEN} characters."
        )),
        Some(pat) if pat.trim().is_empty() || pat.chars().count() > MAX_PATTERN_LEN => {
            errors.push(format!(
                "{pwhere}.pattern must be a regex string <= {MAX_PATTERN_LEN} characters."
            ));
        }
        Some(pat) if is_unsafe_regex(pat) => {
            errors.push(format!(
                "{pwhere}.pattern uses unsafe backtracking constructs (ReDoS risk)."
            ));
        }
        Some(pat) => {
            if let Err(exc) = RegexBuilder::new(pat)
                .size_limit(REGEX_COMPILE_SIZE_LIMIT_BYTES)
                .build()
            {
                errors.push(format!("{pwhere}.pattern is not a valid regex: {exc}"));
            }
        }
    }
    if let Some(idx_val) = part.get("index") {
        let valid_idx = idx_val.as_i64().is_some_and(|v| (0..=50).contains(&v));
        if !valid_idx {
            errors.push(format!(
                "{pwhere}.index must be a non-negative integer <= 50."
            ));
        }
    }
}

fn validate_p1_context<'a>(
    ctx: Option<&'a Map<String, Value>>,
    has_secondary_url: bool,
    where_: &str,
    caches: &mut ValidationCaches<'a>,
    errors: &mut Vec<String>,
) {
    let Some(ctx) = ctx else {
        errors.push(format!(
            "{where_}.payload.context.budget_lines is required for P1 tasks."
        ));
        return;
    };
    if let Err(reason) = crate::police::comparisons(ctx) {
        errors.push(format!("{where_}.payload.context.comparisons {reason}."));
    }
    let Some(budget_lines) = ctx.get("budget_lines").and_then(Value::as_array) else {
        errors.push(format!(
            "{where_}.payload.context.budget_lines must be a non-empty list of 1 to 50 entries."
        ));
        return;
    };
    if budget_lines.is_empty() || budget_lines.len() > 50 {
        errors.push(format!(
            "{where_}.payload.context.budget_lines must be a non-empty list of 1 to 50 entries."
        ));
        return;
    }
    let mut seen_bl_keys: HashSet<&str> = HashSet::new();
    for (bi, spec_val) in budget_lines.iter().enumerate() {
        let bwhere = format!("{where_}.payload.context.budget_lines[{bi}]");
        let Some(spec) = spec_val.as_object() else {
            errors.push(format!("{bwhere} must be an object."));
            continue;
        };
        if let Some(bkey) = spec
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !seen_bl_keys.insert(bkey) {
                errors.push(format!("{bwhere}.key '{bkey}' is used twice."));
            }
        }
        if let Some(unit_val) = spec.get("unit").filter(|v| !v.is_null()) {
            let unit_ok = unit_val
                .as_str()
                .is_some_and(|u| matches!(u, "crore" | "lakh" | "thousand" | "rupee"));
            if !unit_ok {
                errors.push(format!(
                    "{bwhere}.unit must be one of ['crore', 'lakh', 'thousand', 'rupee']."
                ));
            }
        }
        match crate::police::budget_parts(spec) {
            Err(reason) => errors.push(format!("{bwhere}: {reason}.")),
            Ok(parts) => {
                if parts.iter().any(|p| p.document == "secondary") && !has_secondary_url {
                    errors.push(format!(
                        "{where_}.payload.secondary_url is required when {bwhere} uses document 'secondary'."
                    ));
                }
            }
        }
        let parts_val = spec.get("parts");
        let parts_opt = match parts_val {
            None | Some(Value::Null) => Some(&[][..]),
            Some(Value::Array(arr)) if arr.len() <= 30 => Some(arr.as_slice()),
            _ => None,
        };
        match parts_opt {
            None => errors.push(format!(
                "{bwhere}.parts must be a list of at most 30 items."
            )),
            Some([]) => {
                // Single-part shorthand: `police.rs` treats `spec` itself as the sole part.
                validate_p1_part(spec, &bwhere, errors);
            }
            Some(parts) => {
                for (pi, part_val) in parts.iter().enumerate() {
                    let pwhere = format!("{bwhere}.parts[{pi}]");
                    let Some(part) = part_val.as_object() else {
                        errors.push(format!("{pwhere} must be an object."));
                        continue;
                    };
                    validate_p1_part(part, &pwhere, errors);
                }
            }
        }

        if let Some(refs_val) = spec.get("references") {
            if !refs_val.is_null() {
                match refs_val.as_object() {
                    None => errors.push(format!("{bwhere}.references must be an object.")),
                    Some(refs) => {
                        for (rname, ref_val) in refs {
                            let Some(r_obj) = ref_val.as_object() else {
                                errors.push(format!(
                                    "{bwhere}.references.{rname} must be an object."
                                ));
                                continue;
                            };
                            if let Some(val) = r_obj.get("value") {
                                if !val.is_null()
                                    && !val.as_f64().is_some_and(|v| v.is_finite() && v >= 0.0)
                                {
                                    errors.push(format!(
                                        "{bwhere}.references.{rname}.value must be a finite non-negative number."
                                    ));
                                }
                            }
                            let ref_url = r_obj.get("source_url");
                            if !is_null_or_empty_str(ref_url) {
                                if !caches.is_https_val(ref_url) {
                                    errors.push(format!(
                                        "{bwhere}.references.{rname}.source_url must be a public https:// link."
                                    ));
                                } else if let Some(u) = ref_url.and_then(Value::as_str) {
                                    if let Some(clean_err) = validate_url_clean(u, true) {
                                        errors.push(format!(
                                            "{bwhere}.references.{rname}.source_url {clean_err}"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn valid_min_rows(v: &Value) -> bool {
    v.as_u64()
        .is_some_and(|n| (1..=MAX_EXTRACTION_ROWS as u64).contains(&n))
}

fn validate_extraction_schema_fields(
    obj: &Map<String, Value>,
    prefix: &str,
    max_goal_chars: usize,
    errors: &mut Vec<String>,
) {
    if let Some(dt) = obj.get("document_type").filter(|v| !v.is_null()) {
        if !dt
            .as_str()
            .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 64)
        {
            errors.push(format!(
                "{prefix}.document_type must be a short non-empty string."
            ));
        }
    }
    if let Some(mr) = obj.get("min_rows").filter(|v| !v.is_null()) {
        if !valid_min_rows(mr) {
            errors.push(format!(
                "{prefix}.min_rows must be a positive integer up to {MAX_EXTRACTION_ROWS}."
            ));
        }
    }
    if let Some(eg) = obj.get("extraction_goal").filter(|v| !v.is_null()) {
        let ok = eg
            .as_str()
            .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= max_goal_chars);
        if !ok {
            errors.push(format!(
                "{prefix}.extraction_goal must be a non-empty string (<= {max_goal_chars} chars)."
            ));
        }
    }
    for list_key in ["required_fields", "numeric_fields"] {
        if let Some(lv) = obj.get(list_key).filter(|v| !v.is_null()) {
            let ok = lv.as_array().is_some_and(|arr| {
                arr.len() <= 20
                    && arr
                        .iter()
                        .all(|x| x.as_str().is_some_and(|s| !s.trim().is_empty()))
            });
            if !ok {
                errors.push(format!(
                    "{prefix}.{list_key} must be a list of up to 20 non-empty field names."
                ));
            }
        }
    }
    if let Some(scc) = obj.get("spawn_cross_check").filter(|v| !v.is_null()) {
        if !scc.is_boolean() {
            errors.push(format!("{prefix}.spawn_cross_check must be a boolean."));
        }
    }
    if let Some(gt_val) = obj.get("expected_grand_total").filter(|v| !v.is_null()) {
        match gt_val.as_object() {
            None => errors.push(format!(
                "{prefix}.expected_grand_total must be a non-empty object."
            )),
            Some(gt_map) if gt_map.is_empty() => errors.push(format!(
                "{prefix}.expected_grand_total must be a non-empty object."
            )),
            Some(gt_map) => {
                for (col, val) in gt_map {
                    if col.trim().is_empty() {
                        errors.push(format!(
                            "{prefix}.expected_grand_total keys must be strings."
                        ));
                    }
                    if !val.as_f64().is_some_and(f64::is_finite) {
                        errors.push(format!(
                            "{prefix}.expected_grand_total['{col}'] must be finite."
                        ));
                    }
                }
            }
        }
    }
}

fn validate_r1_context(ctx: Option<&Map<String, Value>>, where_: &str, errors: &mut Vec<String>) {
    let Some(raw_reading_val) = ctx.and_then(|c| c.get("reading")) else {
        errors.push(format!(
            "{where_}.payload.context.reading is required for {READING_EXTRACTION_METHODOLOGY} tasks."
        ));
        return;
    };
    let Some(raw_reading) = raw_reading_val.as_object() else {
        errors.push(format!(
            "{where_}.payload.context.reading is required for {READING_EXTRACTION_METHODOLOGY} tasks."
        ));
        return;
    };
    let reading_prefix = format!("{where_}.payload.context.reading");
    let mut nested_es_map: Option<&Map<String, Value>> = None;
    if let Some(es) = raw_reading
        .get("extraction_schema")
        .filter(|v| !v.is_null())
    {
        match es.as_object() {
            None => errors.push(format!(
                "{reading_prefix}.extraction_schema must be an object."
            )),
            Some(es_map) => {
                nested_es_map = Some(es_map);
                validate_extraction_schema_fields(
                    es_map,
                    &format!("{reading_prefix}.extraction_schema"),
                    500,
                    errors,
                );
            }
        }
    }
    // Validate raw direct reading fields BEFORE `resolved_fields` masks blank/invalid values.
    validate_extraction_schema_fields(raw_reading, &reading_prefix, 500, errors);

    let reading = resolved_fields(raw_reading_val);
    let doc_type = reading
        .get("document_type")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let has_non_null_raw_doc_type = raw_reading
        .get("document_type")
        .is_some_and(|v| !v.is_null())
        || nested_es_map
            .and_then(|m| m.get("document_type"))
            .is_some_and(|v| !v.is_null());
    if (doc_type.is_empty() || doc_type.chars().count() > 64) && !has_non_null_raw_doc_type {
        errors.push(format!(
            "{reading_prefix}.document_type must be a short non-empty string."
        ));
    }
    if let Some(value) = raw_reading.get("eci_state") {
        if !doc_type.eq_ignore_ascii_case(crate::reading::ECI_SEGMENT_REPORT)
            || crate::reading::eci_state_label(value).is_none()
        {
            errors.push(format!(
                "{reading_prefix}.eci_state requires a printed state name in an ECI assembly segment report."
            ));
        }
    }
    let page_count = match crate::reading::reading_page_count(raw_reading.get("page_count")) {
        Ok(limit) => limit,
        Err(error) => {
            errors.push(format!("{reading_prefix}.{error}"));
            None
        }
    };
    // A checked-in table range must also be valid when explicit targets
    // currently override it. Removing the targets should remain safe.
    for (table, target) in [
        (raw_reading.get("table_pages"), None),
        (None, raw_reading.get("target_pages")),
    ] {
        if let Err(error) = crate::reading::ReadingPageSelection::parse(table, target, page_count) {
            errors.push(format!("{reading_prefix}.{error}"));
        }
    }
    let exp_gt = reading.get("expected_grand_total");
    if doc_type == "union_budget_sbe"
        && !exp_gt
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty())
    {
        errors.push(format!(
            "{reading_prefix}.expected_grand_total is required for union_budget_sbe tasks."
        ));
    }
    if let Some(pt_val) = raw_reading.get("page_texts_path") {
        if !pt_val.is_null() {
            let safe_path = pt_val
                .as_str()
                .is_some_and(crate::reading::safe_page_texts_path);
            if !safe_path {
                errors.push(format!(
                    "{reading_prefix}.page_texts_path must be a safe relative path under projects/."
                ));
            }
            let sha_ok = raw_reading
                .get("page_texts_sha256")
                .and_then(Value::as_str)
                .is_some_and(|s| SHA256_RE.is_match(s));
            if !sha_ok {
                errors.push(format!(
                    "{reading_prefix}.page_texts_sha256 must be a 64-character lowercase SHA-256 when page_texts_path is set."
                ));
            }
        }
    }
    if raw_reading
        .get("page_texts_path")
        .is_none_or(Value::is_null)
        && raw_reading
            .get("page_texts_sha256")
            .is_some_and(|v| !v.is_null())
    {
        errors.push(format!(
            "{reading_prefix}.page_texts_path is required with page_texts_sha256."
        ));
    }
    if let Some(mga) = raw_reading.get("min_golden_accuracy") {
        if !mga.is_null()
            && !mga
                .as_f64()
                .is_some_and(|v| v.is_finite() && (0.0..=1.0).contains(&v))
        {
            errors.push(format!(
                "{reading_prefix}.min_golden_accuracy must be between 0.0 and 1.0."
            ));
        }
    }
    if let Some(dr) = raw_reading.get("dual_reading") {
        if !dr.is_null() && !dr.is_boolean() {
            errors.push(format!(
                "{reading_prefix}.dual_reading must be a boolean when provided."
            ));
        }
    }
}

pub fn is_valid_s1_allowed_domain(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || raw != trimmed
        || trimmed.len() > 253
        || !trimmed.is_ascii()
        || trimmed.contains("://")
        || trimmed.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'@' | b'?' | b'#' | b'\\' | b':')
        })
    {
        return false;
    }
    let entry = trimmed.to_ascii_lowercase();
    if entry.contains('/') {
        let parts: Vec<&str> = entry.split('/').collect();
        if parts.len() != 3 {
            return false;
        }
        if !matches!(parts[0], "github.com" | "raw.githubusercontent.com") {
            return false;
        }
        let owner = parts[1];
        let repo = parts[2];
        let owner_ok = (1..=39).contains(&owner.len())
            && !owner.starts_with('-')
            && !owner.ends_with('-')
            && owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let repo_ok = (1..=100).contains(&repo.len())
            && repo != "."
            && repo != ".."
            && repo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        return owner_ok && repo_ok;
    }

    if entry.starts_with('.') || entry.ends_with('.') || entry.contains("..") {
        return false;
    }
    if entry.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    // Reject bare or subdomain GitHub hosts unless repo-scoped (`github.com/<o>/<r>` or
    // `raw.githubusercontent.com/<o>/<r>`), preventing unscoped attacker repo allowlisting.
    if entry == "github.com"
        || entry.ends_with(".github.com")
        || entry == "githubusercontent.com"
        || entry.ends_with(".githubusercontent.com")
    {
        return false;
    }
    let labels: Vec<&str> = entry.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    let tld_ok = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || (tld.starts_with("xn--") && tld.len() >= 6);
    if !tld_ok {
        return false;
    }
    if S1_INTERNAL_TLD_SUFFIXES.contains(&tld) || is_disallowed_bare_public_suffix(&entry) {
        return false;
    }
    validate_safe_http_url_opts(&format!("https://{entry}/"), true, false, 2048).is_ok()
}

fn validate_s1_context<'a>(
    ctx: Option<&'a Map<String, Value>>,
    where_: &str,
    caches: &mut ValidationCaches<'a>,
    errors: &mut Vec<String>,
) {
    let Some(disc) = ctx
        .and_then(|c| c.get("discovery"))
        .and_then(Value::as_object)
    else {
        errors.push(format!(
            "{where_}.payload.context.discovery is required for {SWARM_DISCOVERY_METHODOLOGY} tasks."
        ));
        return;
    };
    let question = disc
        .get("audit_question")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let qlen = question.chars().count();
    if !(10..=600).contains(&qlen) {
        errors.push(format!(
            "{where_}.payload.context.discovery.audit_question must be 10..600 characters."
        ));
    }
    match disc.get("seed_urls").and_then(Value::as_array) {
        Some(seed_urls) if (1..=10).contains(&seed_urls.len()) => {
            for (idx, su) in seed_urls.iter().enumerate() {
                if !caches.is_https_val(Some(su)) {
                    errors.push(format!(
                        "{where_}.payload.context.discovery.seed_urls[{idx}] must be a public https:// link."
                    ));
                } else if let Some(s) = su.as_str() {
                    if let Some(clean_err) = validate_url_clean(s, false) {
                        errors.push(format!(
                            "{where_}.payload.context.discovery.seed_urls[{idx}] {clean_err}"
                        ));
                    }
                }
            }
        }
        _ => errors.push(format!(
            "{where_}.payload.context.discovery.seed_urls must be a list of 1..10 public https:// URLs."
        )),
    }
    if let Some(ad) = disc.get("allowed_domains") {
        if !ad.is_null() {
            let ok = ad.as_array().is_some_and(|arr| {
                arr.len() <= 20
                    && arr
                        .iter()
                        .all(|d| d.as_str().is_some_and(is_valid_s1_allowed_domain))
            });
            if !ok {
                errors.push(format!(
                    "{where_}.payload.context.discovery.allowed_domains must be a list of up to 20 valid public multi-label domains or scoped github.com/<owner>/<repo> entries."
                ));
            }
        }
    }
    if let Some(ms) = disc.get("max_sources") {
        if !ms.is_null() && !ms.as_i64().is_some_and(|v| (1..=25).contains(&v)) {
            errors.push(format!(
                "{where_}.payload.context.discovery.max_sources must be an integer between 1 and 25."
            ));
        }
    }
    validate_extraction_schema_fields(
        disc,
        &format!("{where_}.payload.context.discovery"),
        1000,
        errors,
    );
    if let Some(es) = disc.get("extraction_schema") {
        if !es.is_null() {
            match es.as_object() {
                None => errors.push(format!(
                    "{where_}.payload.context.discovery.extraction_schema must be an object."
                )),
                Some(es_map) => {
                    validate_extraction_schema_fields(
                        es_map,
                        &format!("{where_}.payload.context.discovery.extraction_schema"),
                        1000,
                        errors,
                    );
                }
            }
        }
    }
}

fn validate_x1_context(ctx: Option<&Map<String, Value>>, where_: &str, errors: &mut Vec<String>) {
    let Some(cc) = ctx
        .and_then(|c| c.get("cross_check"))
        .and_then(Value::as_object)
    else {
        errors.push(format!(
            "{where_}.payload.context.cross_check is required for {SWARM_CROSS_CHECK_METHODOLOGY} tasks."
        ));
        return;
    };
    let question = cc
        .get("audit_question")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !question.is_empty() && question.chars().count() > 600 {
        errors.push(format!(
            "{where_}.payload.context.cross_check.audit_question must be <= 600 characters."
        ));
    }
}

/// The hub filters completed lines by year, demand, key and stage. A second
/// assignment at the same stage cannot claim the same key or printed row.
#[derive(PartialEq, Eq, Hash)]
enum BudgetItem<'a> {
    Key(&'a str),
    Estimate(&'a str),
    Actual(&'a str),
}

#[derive(Default)]
struct BudgetAssignments<'a> {
    seen: HashSet<(&'a str, i64, bool, BudgetItem<'a>)>,
}

impl<'a> BudgetAssignments<'a> {
    fn check(&mut self, spec: &'a Map<String, Value>, task: &str, errors: &mut Vec<String>) {
        let demand = |doc: &str| spec.get(doc)?.get("demand_no")?.as_i64();
        let (Some(fy), Some(estimates), Some(lines)) = (
            spec.get("financial_year")
                .and_then(Value::as_str)
                .map(str::trim),
            demand("estimates_document"),
            spec.get("lines").and_then(Value::as_array),
        ) else {
            return;
        };
        for (i, line) in lines.iter().enumerate() {
            let actuals = demand("actuals_document");
            let with_actuals =
                actuals.is_some() && line.get("actuals").is_some_and(|v| !v.is_null());
            if let Some(key) = line["key"].as_str().map(str::trim) {
                if !self
                    .seen
                    .insert((fy, estimates, with_actuals, BudgetItem::Key(key)))
                {
                    errors.push(format!("{task}.payload.context.union_budget.lines[{i}] repeats line key '{key}' for this demand and stage."));
                }
            }
            for (side, source) in [("estimates", Some(estimates)), ("actuals", actuals)] {
                let (Some(rows), Some(source)) = (line[side].as_array(), source) else {
                    continue;
                };
                for row in rows {
                    let Some(number) = row["number"].as_str() else {
                        continue;
                    };
                    let item = if side == "estimates" {
                        BudgetItem::Estimate(number)
                    } else {
                        BudgetItem::Actual(number)
                    };
                    if !self.seen.insert((fy, source, with_actuals, item)) {
                        errors.push(format!("{task}.payload.context.union_budget.lines[{i}] repeats {side} row {number} for this demand and stage."));
                    }
                }
            }
        }
    }
}

fn validate_ub1_rows(rows_val: Option<&Value>, where_: &str, errors: &mut Vec<String>) {
    const MAX_ROWS_PER_LINE: usize = 12;
    let Some(rows) = rows_val.and_then(Value::as_array) else {
        errors.push(format!(
            "{where_} must list 1 to {MAX_ROWS_PER_LINE} printed rows, each with 'number' and 'name'."
        ));
        return;
    };
    if rows.is_empty() || rows.len() > MAX_ROWS_PER_LINE {
        errors.push(format!(
            "{where_} must list 1 to {MAX_ROWS_PER_LINE} printed rows, each with 'number' and 'name'."
        ));
        return;
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for (i, loc_val) in rows.iter().enumerate() {
        let rwhere = format!("{where_}[{i}]");
        let Some(loc) = loc_val.as_object() else {
            errors.push(format!(
                "{rwhere} must be an object with 'number' and 'name'."
            ));
            continue;
        };
        match loc.get("number").and_then(Value::as_str) {
            Some(num) if UB_LINE_NUMBER_RE.is_match(num) => {
                if !seen.insert(num) {
                    errors.push(format!("{rwhere}.number '{num}' is listed twice."));
                }
            }
            _ => errors.push(format!(
                "{rwhere}.number must be a printed line number such as '12' or '12.03'."
            )),
        }
        let name_ok = loc
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 600);
        if !name_ok {
            errors.push(format!(
                "{rwhere}.name must be the printed name of the row."
            ));
        }
    }
}

fn validate_ub1_context(ctx: Option<&Map<String, Value>>, where_: &str, errors: &mut Vec<String>) {
    const MAX_LINES_PER_TASK: usize = 40;
    let Some(spec) = ctx
        .and_then(|c| c.get("union_budget"))
        .and_then(Value::as_object)
    else {
        errors.push(format!(
            "{where_}.payload.context.union_budget is required for UB1 tasks."
        ));
        return;
    };
    let base = format!("{where_}.payload.context.union_budget");
    let year = spec.get("financial_year").and_then(Value::as_str);
    let valid_year = year.is_some_and(|y| is_valid_year_span(y, &UB_YEAR_RE));
    if !valid_year {
        errors.push(format!("{base}.financial_year must look like '2019-20'."));
    }
    for (doc_key, required) in [("estimates_document", true), ("actuals_document", false)] {
        let doc_val = spec.get(doc_key);
        if (doc_val.is_none() || doc_val.is_some_and(Value::is_null)) && !required {
            continue;
        }
        let Some(doc) = doc_val.and_then(Value::as_object) else {
            errors.push(format!(
                "{base}.{doc_key} must be an object with 'budget' and 'demand_no'."
            ));
            continue;
        };
        let budget_ok = doc
            .get("budget")
            .and_then(Value::as_str)
            .is_some_and(|b| is_valid_year_span(b, &UB_YEAR_RE));
        if !budget_ok {
            errors.push(format!("{base}.{doc_key}.budget must look like '2020-21'."));
        }
        let demand_ok = doc
            .get("demand_no")
            .and_then(Value::as_i64)
            .is_some_and(|d| (1..=200).contains(&d));
        if !demand_ok {
            errors.push(format!(
                "{base}.{doc_key}.demand_no must be the Demand number."
            ));
        }
    }
    if let Some(y) = year.filter(|_| valid_year) {
        if let Some(est) = spec.get("estimates_document").and_then(Value::as_object) {
            if est.get("budget").and_then(Value::as_str) != ub_shift_year(y, 1).as_deref() {
                errors.push(format!(
                    "{base}.estimates_document.budget must be the budget after {y}."
                ));
            }
        }
        if let Some(act) = spec.get("actuals_document").and_then(Value::as_object) {
            if act.get("budget").and_then(Value::as_str) != ub_shift_year(y, 2).as_deref() {
                errors.push(format!(
                    "{base}.actuals_document.budget must be the second budget after {y}."
                ));
            }
        }
    }
    let Some(lines) = spec.get("lines").and_then(Value::as_array) else {
        errors.push(format!(
            "{base}.lines must list 1 to {MAX_LINES_PER_TASK} budget lines."
        ));
        return;
    };
    if lines.is_empty() || lines.len() > MAX_LINES_PER_TASK {
        errors.push(format!(
            "{base}.lines must list 1 to {MAX_LINES_PER_TASK} budget lines."
        ));
        return;
    }
    let has_actuals_doc = spec.get("actuals_document").is_some_and(|v| !v.is_null());
    let mut seen: HashSet<&str> = HashSet::new();
    for (i, item_val) in lines.iter().enumerate() {
        let lwhere = format!("{base}.lines[{i}]");
        let Some(item) = item_val.as_object() else {
            errors.push(format!("{lwhere} must be an object."));
            continue;
        };
        match item.get("key").and_then(Value::as_str) {
            Some(k) if !k.trim().is_empty() && k.chars().count() <= 40 && seen.insert(k.trim()) => {
            }
            _ => errors.push(format!(
                "{lwhere}.key must be a short key, unique in the task."
            )),
        }
        if let Some(lname) = item.get("name") {
            if !lname.is_null() {
                let ok = lname
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 600);
                if !ok {
                    errors.push(format!(
                        "{lwhere}.name must be the name the line is reported under."
                    ));
                }
            }
        }
        validate_ub1_rows(
            item.get("estimates"),
            &format!("{lwhere}.estimates"),
            errors,
        );
        if let Some(actuals) = item.get("actuals") {
            if !actuals.is_null() {
                validate_ub1_rows(Some(actuals), &format!("{lwhere}.actuals"), errors);
                if !has_actuals_doc {
                    errors.push(format!("{lwhere}.actuals needs {base}.actuals_document."));
                }
                let link_ok = match item.get("link") {
                    None => true,
                    Some(Value::String(s)) => matches!(s.as_str(), "name+figure" | "name"),
                    _ => false,
                };
                if !link_ok {
                    errors.push(format!("{lwhere}.link must be one of: name+figure, name."));
                }
            }
        }
    }
    if let Some(th_val) = spec.get("thresholds") {
        if !th_val.is_null() {
            match th_val.as_object() {
                None => errors.push(format!("{base}.thresholds must be an object.")),
                Some(th) => {
                    for tkey in ["unspent_pct", "unspent_crore"] {
                        if let Some(v) = th.get(tkey) {
                            if !v.is_null() && !v.as_f64().is_some_and(|f| f.is_finite() && f > 0.0)
                            {
                                errors.push(format!(
                                    "{base}.thresholds.{tkey} must be a positive number."
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn validate_or1_context(ctx: Option<&Map<String, Value>>, where_: &str, errors: &mut Vec<String>) {
    const MAX_WINDOWS_PER_TASK: usize = 20;
    let Some(spec) = ctx
        .and_then(|c| c.get("one_road_two_bills"))
        .and_then(Value::as_object)
    else {
        errors.push(format!(
            "{where_}.payload.context.one_road_two_bills is required for OR1 tasks."
        ));
        return;
    };
    let base = format!("{where_}.payload.context.one_road_two_bills");

    match spec.get("report").and_then(Value::as_object) {
        None => errors.push(format!(
            "{base}.report must be an object with 'cag_id', 'report_no', 'year', and 'title'."
        )),
        Some(report) => {
            for req_key in ["cag_id", "report_no", "title"] {
                let ok = report
                    .get(req_key)
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if !ok {
                    errors.push(format!("{base}.report.{req_key} is required."));
                }
            }
            let year_ok = report
                .get("year")
                .and_then(Value::as_str)
                .is_some_and(|y| OR1_YEAR_RE.is_match(y.trim()));
            if !year_ok {
                errors.push(format!(
                    "{base}.report.year must be a 4-digit year such as '2026'."
                ));
            }
        }
    }

    match spec.get("windows").and_then(Value::as_array) {
        Some(windows) if !windows.is_empty() && windows.len() <= MAX_WINDOWS_PER_TASK => {
            let mut seen_keys: HashSet<&str> = HashSet::new();
            let mut spans_by_page: HashMap<i64, Vec<(i64, i64, usize)>> = HashMap::new();
            for (i, win_val) in windows.iter().enumerate() {
                let w_where = format!("{base}.windows[{i}]");
                let Some(win) = win_val.as_object() else {
                    errors.push(format!("{w_where} must be an object."));
                    continue;
                };
                match win.get("key").and_then(Value::as_str) {
                    Some(k) if OR1_KEY_RE.is_match(k) => {
                        if !seen_keys.insert(k) {
                            errors.push(format!("{w_where}.key '{k}' is listed twice."));
                        }
                    }
                    _ => errors.push(format!(
                        "{w_where}.key must be a lowercase alphanumeric/hyphen identifier <= 40 chars."
                    )),
                }
                let page = win.get("page").and_then(Value::as_i64);
                let block_index = win.get("block_index").and_then(Value::as_i64);
                let line_start = win.get("line_start").and_then(Value::as_i64);
                let line_end = win.get("line_end").and_then(Value::as_i64);
                if !page.is_some_and(|v| v >= 1) {
                    errors.push(format!("{w_where}.page must be an integer >= 1."));
                }
                if !block_index.is_some_and(|v| v >= 0) {
                    errors.push(format!("{w_where}.block_index must be an integer >= 0."));
                }
                if !line_start.is_some_and(|v| v >= 0) {
                    errors.push(format!("{w_where}.line_start must be an integer >= 0."));
                }
                let end_invalid = match (line_start, line_end) {
                    (Some(ls), Some(le)) => le <= ls,
                    (_, None) => true,
                    (None, Some(_)) => false,
                };
                if end_invalid {
                    errors.push(format!(
                        "{w_where}.line_end must be an integer > line_start."
                    ));
                }
                if let (Some(p), Some(ls), Some(le)) = (page, line_start, line_end) {
                    if p >= 1 && ls >= 0 && le > ls {
                        let spans = spans_by_page.entry(p).or_default();
                        for &(es, ee, eidx) in spans.iter() {
                            if ls < ee && es < le {
                                errors.push(format!(
                                    "{w_where} overlaps window[{eidx}] on page {p} (lines {ls}..{le} vs {es}..{ee})."
                                ));
                                break;
                            }
                        }
                        spans.push((ls, le, i));
                    }
                }
            }
        }
        _ => errors.push(format!(
            "{base}.windows must list 1 to {MAX_WINDOWS_PER_TASK} non-overlapping page blocks."
        )),
    }

    if let Some(th_val) = spec.get("thresholds") {
        if !th_val.is_null() {
            match th_val.as_object() {
                None => errors.push(format!("{base}.thresholds must be an object.")),
                Some(th) => {
                    if let Some(min_amt) = th.get("min_amount_inr") {
                        if !min_amt.is_null()
                            && !min_amt.as_f64().is_some_and(|f| f.is_finite() && f >= 0.0)
                        {
                            errors.push(format!(
                                "{base}.thresholds.min_amount_inr must be a finite number >= 0."
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn validate_p5_context<'a>(
    ctx: Option<&'a Map<String, Value>>,
    where_: &str,
    caches: &mut ValidationCaches<'a>,
    errors: &mut Vec<String>,
) {
    let Some(ctx) = ctx else {
        errors.push(format!(
            "{where_}.payload.context.one_teacher_five_grades is required for P5 tasks."
        ));
        return;
    };
    let Some(spec) = ctx
        .get("one_teacher_five_grades")
        .and_then(Value::as_object)
    else {
        errors.push(format!(
            "{where_}.payload.context.one_teacher_five_grades must be an object."
        ));
        return;
    };
    let base = format!("{where_}.payload.context.one_teacher_five_grades");

    let yr = spec
        .get("academic_year")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !is_valid_year_span(yr, &P5_YEAR_RE) {
        errors.push(format!(
            "{base}.academic_year must be YYYY-YY (e.g. '2025-26')."
        ));
    }
    let sname_ok = spec
        .get("state_name")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 120);
    if !sname_ok {
        errors.push(format!("{base}.state_name is required (<= 120 chars)."));
    }
    let skey_ok = spec
        .get("state_key")
        .and_then(Value::as_str)
        .is_some_and(|s| P5_KEY_RE.is_match(s));
    if !skey_ok {
        errors.push(format!(
            "{base}.state_key must match [a-z0-9-] (<= 49 chars)."
        ));
    }
    if sname_ok && skey_ok {
        let name = spec["state_name"].as_str().unwrap_or_default();
        let key = spec["state_key"].as_str().unwrap_or_default();
        if crate::udise::canonical_state_key(name) != crate::udise::canonical_state_key(key) {
            errors.push(format!("{base}.state_key does not identify state_name."));
        }
    }
    match spec.get("table_pages").and_then(Value::as_object) {
        None => errors.push(format!("{base}.table_pages must be an object.")),
        Some(tp) => {
            for tkey in ["table_2_2", "table_3_3", "table_4_3", "table_5_2"] {
                let ok = tp
                    .get(tkey)
                    .and_then(Value::as_i64)
                    .is_some_and(|v| (1..=500).contains(&v));
                if !ok {
                    errors.push(format!(
                        "{base}.table_pages.{tkey} must be an integer 1..500."
                    ));
                }
            }
        }
    }
    let title_ok = spec
        .get("source_document_title")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 240);
    if !title_ok {
        errors.push(format!(
            "{base}.source_document_title is required (<= 240 chars)."
        ));
    }
    let ref_url = ctx.get("retrieval_url");
    if !is_null_or_empty_str(ref_url) && !caches.is_https_val(ref_url) {
        errors.push(format!(
            "{where_}.payload.context.retrieval_url must be a public https:// URL."
        ));
    }
}

fn validate_p6_context<'a>(
    ctx: Option<&'a Map<String, Value>>,
    where_: &str,
    caches: &mut ValidationCaches<'a>,
    errors: &mut Vec<String>,
) {
    let Some(ctx) = ctx else {
        errors.push(format!(
            "{where_}.payload.context.parliaments_to_do_list is required for P6 tasks."
        ));
        return;
    };
    let Some(spec) = ctx.get("parliaments_to_do_list").and_then(Value::as_object) else {
        errors.push(format!(
            "{where_}.payload.context.parliaments_to_do_list must be an object."
        ));
        return;
    };
    let base = format!("{where_}.payload.context.parliaments_to_do_list");

    let akey_ok = spec
        .get("assurance_key")
        .and_then(Value::as_str)
        .is_some_and(|s| CASE_KEY_59_RE.is_match(s));
    if !akey_ok {
        errors.push(format!(
            "{base}.assurance_key must match [a-z0-9-] (<= 59 chars)."
        ));
    }
    let house = spec.get("house").and_then(Value::as_str);
    let house_code = spec.get("house_code").and_then(Value::as_str);
    if !matches!(house, Some("Lok Sabha" | "Rajya Sabha")) {
        errors.push(format!(
            "{base}.house must be 'Lok Sabha' or 'Rajya Sabha'."
        ));
    }
    if !matches!(house_code, Some("LS" | "RS")) {
        errors.push(format!("{base}.house_code must be 'LS' or 'RS'."));
    } else if (house == Some("Lok Sabha") && house_code != Some("LS"))
        || (house == Some("Rajya Sabha") && house_code != Some("RS"))
    {
        errors.push(format!("{base}.house and house_code do not match."));
    }
    for (fname, max_len) in [("session", 32), ("assurance_ref", 64), ("ministry", 160)] {
        let ok = spec
            .get(fname)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= max_len);
        if !ok {
            errors.push(format!("{base}.{fname} is required (<= {max_len} chars)."));
        }
    }
    let mkey_ok = spec
        .get("ministry_key")
        .and_then(Value::as_str)
        .is_some_and(|s| SLUG_KEY_80_RE.is_match(s));
    if !mkey_ok {
        errors.push(format!(
            "{base}.ministry_key must match [a-z0-9-] (<= 80 chars)."
        ));
    }
    let rec_status_ok = spec
        .get("recorded_status")
        .and_then(Value::as_str)
        .is_some_and(|s| {
            matches!(
                s,
                "pending" | "fully_implemented" | "partly_implemented" | "dropped"
            )
        });
    if !rec_status_ok {
        errors.push(format!(
            "{base}.recorded_status must be one of ['dropped', 'fully_implemented', 'partly_implemented', 'pending']."
        ));
    }
    let pdate = spec.get("promise_date");
    if !is_null_or_empty_str(pdate)
        && !pdate
            .and_then(Value::as_str)
            .is_some_and(|s| parse_iso_date(s).is_some())
    {
        errors.push(format!(
            "{base}.promise_date must be a valid YYYY-MM-DD date."
        ));
    }
    if let Some(sec_role) = spec.get("secondary_role") {
        if !sec_role.is_null() {
            let ok = sec_role
                .as_str()
                .is_some_and(|s| matches!(s, "" | "question_pdf" | "implementation_report_pdf"));
            if !ok {
                errors.push(format!(
                    "{base}.secondary_role must be 'question_pdf', 'implementation_report_pdf', or null."
                ));
            }
        }
    }
    let portal_url = spec.get("portal_url");
    if !is_null_or_empty_str(portal_url) {
        if !caches.is_https_val(portal_url) {
            errors.push(format!("{base}.portal_url must be a public https:// URL."));
        } else if let Some(u) = portal_url.and_then(Value::as_str) {
            if let Some(clean_err) = validate_url_clean(u, true) {
                errors.push(format!("{base}.portal_url {clean_err}"));
            }
        }
    }
    let ref_url = ctx.get("retrieval_url");
    if !is_null_or_empty_str(ref_url) && !caches.is_https_val(ref_url) {
        errors.push(format!(
            "{where_}.payload.context.retrieval_url must be a public https:// URL."
        ));
    }
}

fn validate_p7_context<'a>(
    ctx: Option<&'a Map<String, Value>>,
    where_: &str,
    caches: &mut ValidationCaches<'a>,
    errors: &mut Vec<String>,
) {
    const MAX_RELATED_RECORD_IDS: usize = 25;
    const MAX_FIELD_MAP_KEYS: usize = 32;
    let Some(ctx) = ctx else {
        errors.push(format!(
            "{where_}.payload.context.only_one_bid is required for P7 tasks."
        ));
        return;
    };
    let Some(spec) = ctx.get("only_one_bid").and_then(Value::as_object) else {
        errors.push(format!(
            "{where_}.payload.context.only_one_bid must be an object."
        ));
        return;
    };
    let base = format!("{where_}.payload.context.only_one_bid");

    if !spec
        .get("case_key")
        .and_then(Value::as_str)
        .is_some_and(|s| CASE_KEY_59_RE.is_match(s))
    {
        errors.push(format!(
            "{base}.case_key must match [a-z0-9-] (<= 59 chars)."
        ));
    }
    if !spec
        .get("audit_mode")
        .and_then(Value::as_str)
        .is_some_and(|s| matches!(s, "single_bidder" | "repeat_winner" | "both"))
    {
        errors.push(format!(
            "{base}.audit_mode must be one of ['both', 'repeat_winner', 'single_bidder']."
        ));
    }
    for fmt_key in ["source_format", "secondary_source_format"] {
        let fv = spec.get(fmt_key);
        if !is_null_or_empty_str(fv) {
            let ok = fv.and_then(Value::as_str).is_some_and(|s| {
                matches!(
                    s,
                    "ocp_jsonl_gz"
                        | "ocds_v3_json_zip"
                        | "gepnic_aoc_csv"
                        | "worldbank_procnotices_json"
                )
            });
            if !ok {
                errors.push(format!(
                    "{base}.{fmt_key} must be one of ['gepnic_aoc_csv', 'ocds_v3_json_zip', 'ocp_jsonl_gz', 'worldbank_procnotices_json']."
                ));
            }
        }
    }
    for (fname, max_len) in [("portal", 120), ("jurisdiction", 120), ("authority", 200)] {
        match spec.get(fname).and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() && s.chars().count() <= max_len => {}
            _ => errors.push(format!(
                "{base}.{fname} must be non-empty text (<= {max_len} chars)."
            )),
        }
    }
    for kname in ["portal_key", "authority_key"] {
        if !spec
            .get(kname)
            .and_then(Value::as_str)
            .is_some_and(|s| SLUG_KEY_80_RE.is_match(s))
        {
            errors.push(format!(
                "{base}.{kname} must match [a-z0-9-] (<= 80 chars)."
            ));
        }
    }
    if !spec
        .get("jurisdiction_level")
        .and_then(Value::as_str)
        .is_some_and(|s| matches!(s, "central" | "state"))
    {
        errors.push(format!(
            "{base}.jurisdiction_level must be 'central' or 'state'."
        ));
    }
    if !spec
        .get("year")
        .and_then(Value::as_i64)
        .is_some_and(|y| (2015..=2027).contains(&y))
    {
        errors.push(format!(
            "{base}.year must be an integer between 2015 and 2027."
        ));
    }
    if !spec
        .get("fiscal_year")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 20)
    {
        errors.push(format!("{base}.fiscal_year is required."));
    }
    match spec.get("record_selector").and_then(Value::as_object) {
        None => errors.push(format!("{base}.record_selector must be an object.")),
        Some(sel) => {
            if !sel
                .get("match_field")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 80)
            {
                errors.push(format!("{base}.record_selector.match_field is required."));
            }
            if !sel
                .get("match_value")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 160)
            {
                errors.push(format!("{base}.record_selector.match_value is required."));
            }
            let rurl = sel.get("record_url");
            if !is_null_or_empty_str(rurl) {
                if !caches.is_https_val(rurl) {
                    errors.push(format!("{base}.record_selector.record_url invalid."));
                } else if let Some(u) = rurl.and_then(Value::as_str) {
                    if let Some(clean_err) = validate_url_clean(u, true) {
                        errors.push(format!("{base}.record_selector.record_url {clean_err}"));
                    }
                }
            }
        }
    }
    if let Some(cohort_val) = spec.get("cohort_filter") {
        if !cohort_val.is_null() {
            match cohort_val.as_object() {
                None => errors.push(format!("{base}.cohort_filter must be an object.")),
                Some(cohort) => {
                    let st_eq = cohort.get("status_equals");
                    if !is_null_or_empty_str(st_eq)
                        && !st_eq
                            .and_then(Value::as_str)
                            .is_some_and(|s| s.chars().count() <= 80)
                    {
                        errors.push(format!(
                            "{base}.cohort_filter.status_equals must be a short string (<= 80 chars)."
                        ));
                    }
                    if let Some(rel_ids) = cohort.get("related_record_ids") {
                        if !rel_ids.is_null() {
                            let ok = rel_ids.as_array().is_some_and(|arr| {
                                arr.len() <= MAX_RELATED_RECORD_IDS
                                    && arr.iter().all(|x| {
                                        x.as_str().is_some_and(|s| {
                                            !s.trim().is_empty() && s.chars().count() <= 160
                                        })
                                    })
                            });
                            if !ok {
                                errors.push(format!(
                                    "{base}.cohort_filter.related_record_ids must be a list of at most {MAX_RELATED_RECORD_IDS} non-empty IDs."
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(fmap_val) = spec.get("field_map") {
        if !fmap_val.is_null() {
            let ok = fmap_val.as_object().is_some_and(|m| {
                m.len() <= MAX_FIELD_MAP_KEYS
                    && m.iter().all(|(k, v)| {
                        !k.trim().is_empty()
                            && (v.is_null()
                                || v.as_str().is_some_and(|s| {
                                    !s.trim().is_empty() && s.chars().count() <= 120
                                }))
                    })
            });
            if !ok {
                errors.push(format!(
                    "{base}.field_map must map <= {MAX_FIELD_MAP_KEYS} non-empty string keys to source column names (or null to disable)."
                ));
            }
        }
    }
}

fn validate_p8_context<'a>(
    ctx: Option<&'a Map<String, Value>>,
    payload_as_of: Option<NaiveDate>,
    where_: &str,
    caches: &mut ValidationCaches<'a>,
    errors: &mut Vec<String>,
) {
    let Some(ctx) = ctx else {
        errors.push(format!(
            "{where_}.payload.context.sovereign_lies is required for P8 tasks."
        ));
        return;
    };
    let Some(spec) = ctx.get("sovereign_lies").and_then(Value::as_object) else {
        errors.push(format!(
            "{where_}.payload.context.sovereign_lies must be an object."
        ));
        return;
    };
    let base = format!("{where_}.payload.context.sovereign_lies");

    let ctx_as_of = ctx
        .get("as_of_date")
        .and_then(Value::as_str)
        .and_then(parse_iso_date);
    let spec_as_of_val = spec.get("as_of_date");
    let spec_as_of = if is_null_or_empty_str(spec_as_of_val) {
        None
    } else {
        let parsed = spec_as_of_val
            .and_then(Value::as_str)
            .and_then(parse_iso_date);
        if parsed.is_none() {
            errors.push(format!(
                "{base}.as_of_date must be a valid YYYY-MM-DD date when provided."
            ));
        }
        parsed
    };
    if let (Some(spec_dt), Some(outer_dt)) = (spec_as_of, payload_as_of.or(ctx_as_of)) {
        if spec_dt != outer_dt {
            errors.push(format!(
                "{base}.as_of_date must match task as_of_date when both are set."
            ));
        }
    }
    if !spec
        .get("case_key")
        .and_then(Value::as_str)
        .is_some_and(|s| CASE_KEY_59_RE.is_match(s))
    {
        errors.push(format!(
            "{base}.case_key must match [a-z0-9-] (<= 59 chars)."
        ));
    }
    if !spec
        .get("scheme_slug")
        .and_then(Value::as_str)
        .is_some_and(|s| SLUG_KEY_80_RE.is_match(s))
    {
        errors.push(format!(
            "{base}.scheme_slug must match [a-z0-9-] (<= 80 chars)."
        ));
    }
    let akey = spec.get("authority_key");
    if !is_null_or_empty_str(akey)
        && !akey
            .and_then(Value::as_str)
            .is_some_and(|s| SLUG_KEY_80_RE.is_match(s))
    {
        errors.push(format!(
            "{base}.authority_key must match [a-z0-9-] (<= 80 chars)."
        ));
    }
    let jlevel = spec.get("jurisdiction_level").and_then(Value::as_str);
    if !matches!(jlevel, Some("union" | "state" | "ut")) {
        errors.push(format!(
            "{base}.jurisdiction_level must be one of ['state', 'union', 'ut']."
        ));
    }
    let state_or_ut = spec.get("state_or_ut");
    let clean_state_or_ut = state_or_ut
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if matches!(jlevel, Some("state" | "ut")) {
        match state_or_ut.and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() && s.chars().count() <= 80 => {}
            _ => errors.push(format!(
                "{base}.state_or_ut is required (<= 80 chars) for state/ut tasks."
            )),
        }
    } else if jlevel == Some("union") {
        if state_or_ut.is_some_and(|v| !v.is_null()) {
            errors.push(format!(
                "{base}.state_or_ut must be null when jurisdiction_level is 'union'."
            ));
        }
    } else if let Some(v) = state_or_ut.filter(|v| !v.is_null()) {
        if !v.as_str().is_some_and(|s| s.chars().count() <= 80) {
            errors.push(format!(
                "{base}.state_or_ut must be null or a short string."
            ));
        }
    }

    match spec.get("jurisdiction").and_then(Value::as_str) {
        Some(jur) if !jur.trim().is_empty() && jur.chars().count() <= 120 => {
            let jur_t = jur.trim();
            if jlevel == Some("union") && jur_t != "Union of India" {
                errors.push(format!(
                    "{base}.jurisdiction must be 'Union of India' when jurisdiction_level is 'union'."
                ));
            } else if jlevel == Some("state") {
                if !jur_t.starts_with("State:") || jur_t[6..].trim().is_empty() {
                    errors.push(format!(
                        "{base}.jurisdiction must be 'State:<Name>' when jurisdiction_level is 'state'."
                    ));
                } else if !clean_state_or_ut.is_empty()
                    && jur_t != format!("State:{clean_state_or_ut}")
                {
                    errors.push(format!(
                        "{base}.jurisdiction ('{jur_t}') must match 'State:{clean_state_or_ut}'."
                    ));
                }
            } else if jlevel == Some("ut") {
                if !jur_t.starts_with("UT:") || jur_t[3..].trim().is_empty() {
                    errors.push(format!(
                        "{base}.jurisdiction must be 'UT:<Name>' when jurisdiction_level is 'ut'."
                    ));
                } else if !clean_state_or_ut.is_empty()
                    && jur_t != format!("UT:{clean_state_or_ut}")
                {
                    errors.push(format!(
                        "{base}.jurisdiction ('{jur_t}') must match 'UT:{clean_state_or_ut}'."
                    ));
                }
            }
        }
        _ => errors.push(format!(
            "{base}.jurisdiction must be non-empty text (<= 120 chars)."
        )),
    }

    let scat_ok = spec
        .get("scheme_category")
        .and_then(Value::as_str)
        .is_some_and(|s| {
            matches!(
                s,
                "sovereign_bonds_small_savings"
                    | "pensions_retirement"
                    | "tax_exempt_instruments"
                    | "cash_transfers_guarantees"
                    | "ev_housing_farm_subsidies"
                    | "scholarships_education"
                    | "industrial_export_incentives"
                    | "welfare_health_public_services"
            )
        });
    if !scat_ok {
        errors.push(format!("{base}.scheme_category is invalid."));
    }

    let mech = spec.get("walkback_mechanism").and_then(Value::as_str);
    let mech_ok = mech.is_some_and(|s| {
        matches!(
            s,
            "retroactive_tax_reversal"
                | "midstream_benefit_cut"
                | "premature_discontinuation"
                | "eligibility_narrowing"
                | "lockin_or_exit_restriction"
                | "arrears_or_unfunded_promise"
                | "grandfathered_or_honored"
        )
    });
    if !mech_ok {
        errors.push(format!("{base}.walkback_mechanism is invalid."));
    }

    let impact = spec.get("retroactive_impact").and_then(Value::as_str);
    let impact_ok = impact.is_some_and(|s| {
        matches!(
            s,
            "retroactive_existing_holders"
                | "mid_stream_active_scheme"
                | "prospective_discontinuation"
                | "eligibility_narrowing"
                | "unfulfilled_arrears"
                | "grandfathered_or_honored"
        )
    });
    if !impact_ok {
        errors.push(format!("{base}.retroactive_impact is invalid."));
    }

    if (mech == Some("grandfathered_or_honored")) != (impact == Some("grandfathered_or_honored")) {
        errors.push(format!(
            "{base}.walkback_mechanism and retroactive_impact must both be 'grandfathered_or_honored' for Cleared benchmark tasks (or neither)."
        ));
    }

    let required_text_fields: &[(&str, usize)] = &[
        ("scheme_name", 200),
        ("tranche_or_phase", 160),
        ("authority", 200),
        ("government_era_or_launch_year", 64),
        ("promise_summary", 600),
        ("promise_document_ref", 200),
        ("walkback_summary", 600),
        ("walkback_document_ref", 200),
        ("promised_metric", 160),
        ("revised_metric", 160),
        ("metric_unit", 64),
        ("affected_group", 160),
    ];
    for &(fname, max_len) in required_text_fields {
        match spec.get(fname).and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() && s.chars().count() <= max_len => {}
            _ => errors.push(format!(
                "{base}.{fname} must be non-empty text (<= {max_len} chars)."
            )),
        }
    }
    for &(opt_fname, max_len) in &[
        ("exposure_basis", 200usize),
        ("statutory_anchor", 200usize),
        ("benign_explanation_context", 300usize),
    ] {
        let val = spec.get(opt_fname);
        if !is_null_or_empty_str(val) {
            match val.and_then(Value::as_str) {
                Some(s) if s.chars().count() <= max_len => {}
                _ => errors.push(format!(
                    "{base}.{opt_fname} must be text (<= {max_len} chars)."
                )),
            }
        }
    }

    let cutoff = [payload_as_of, ctx_as_of, spec_as_of]
        .into_iter()
        .flatten()
        .min();
    for key in [
        "promise_date",
        "walkback_date",
        "actual_end_date",
        "discontinuation_date",
    ] {
        let event = spec
            .get(key)
            .and_then(Value::as_str)
            .and_then(parse_iso_date);
        if event.zip(cutoff).is_some_and(|(day, limit)| day > limit) {
            errors.push(format!("{base}.{key} must not be after as_of_date."));
        }
    }
    let pdt = spec
        .get("promise_date")
        .and_then(Value::as_str)
        .and_then(parse_iso_date);
    let pdt_valid = pdt
        .as_ref()
        .is_some_and(aiwatchdogs_core::models::valid_p8_event_date);
    if !pdt_valid {
        errors.push(format!(
            "{base}.promise_date must be a valid YYYY-MM-DD date (1947-08-15 to 2027-12-31)."
        ));
    }

    let wdate_val = spec.get("walkback_date");
    if is_null_or_empty_str(wdate_val) {
        if mech != Some("grandfathered_or_honored") {
            errors.push(format!(
                "{base}.walkback_date is required unless walkback_mechanism is 'grandfathered_or_honored'."
            ));
        }
    } else {
        let wdt = wdate_val.and_then(Value::as_str).and_then(parse_iso_date);
        let wdt_valid = wdt
            .as_ref()
            .is_some_and(aiwatchdogs_core::models::valid_p8_event_date);
        if !wdt_valid {
            errors.push(format!(
                "{base}.walkback_date must be a valid YYYY-MM-DD date."
            ));
        } else if let (Some(p), Some(w)) = (pdt, wdt) {
            if w < p {
                errors.push(format!(
                    "{base}.walkback_date ({w}) must not precede promise_date ({p})."
                ));
            }
        }
    }

    for tok_field in ["promise_evidence_tokens", "walkback_evidence_tokens"] {
        let ok = spec
            .get(tok_field)
            .and_then(Value::as_array)
            .is_some_and(|toks| {
                (2..=10).contains(&toks.len())
                    && toks.iter().all(|t| {
                        t.as_str()
                            .is_some_and(|s| (3..=120).contains(&s.trim().chars().count()))
                    })
            });
        if !ok {
            errors.push(format!(
                "{base}.{tok_field} must list 2 to 10 verbatim documentary tokens (each 3..120 chars)."
            ));
        }
    }

    if let Some(exp) = spec.get("estimated_exposure_inr") {
        if !exp.is_null() && !exp.as_f64().is_some_and(|f| f.is_finite() && f >= 0.0) {
            errors.push(format!(
                "{base}.estimated_exposure_inr must be null or a finite non-negative number."
            ));
        }
    }
    if !spec.get("is_sgb_anchor").is_some_and(Value::is_boolean) {
        errors.push(format!("{base}.is_sgb_anchor must be a boolean."));
    }
    if let Some(iac) = spec.get("is_anchor_case") {
        if !iac.is_null() && !iac.is_boolean() {
            errors.push(format!(
                "{base}.is_anchor_case must be a boolean when provided."
            ));
        }
    }
    if let Some(ly) = spec.get("launch_year") {
        if !ly.is_null() && !ly.as_i64().is_some_and(|y| (1947..=2027).contains(&y)) {
            errors.push(format!(
                "{base}.launch_year must be an integer between 1947 and 2027 when provided."
            ));
        }
    }
    for end_key in [
        "announced_end_date",
        "scheduled_end_date",
        "promised_end_date",
        "actual_end_date",
        "discontinuation_date",
    ] {
        let ev = spec.get(end_key);
        if !is_null_or_empty_str(ev)
            && !ev
                .and_then(Value::as_str)
                .is_some_and(|s| parse_iso_date(s).is_some())
        {
            errors.push(format!(
                "{base}.{end_key} must be a valid YYYY-MM-DD date when provided."
            ));
        }
    }
    for fmt_key in ["source_format", "secondary_source_format"] {
        let fv = spec.get(fmt_key);
        if !is_null_or_empty_str(fv)
            && !fv
                .and_then(Value::as_str)
                .is_some_and(|s| matches!(s, "pdf" | "html" | "json" | "csv" | "txt"))
        {
            errors.push(format!(
                "{base}.{fmt_key} must be one of ['csv', 'html', 'json', 'pdf', 'txt']."
            ));
        }
    }
    if let Some(sr) = spec.get("secondary_role") {
        if !sr.is_null()
            && !sr.as_str().is_some_and(|s| {
                matches!(
                    s,
                    "" | "walkback_document" | "promise_document" | "corroborating_record"
                )
            })
        {
            errors.push(format!("{base}.secondary_role is invalid."));
        }
    }
    if let Some(sel_val) = spec.get("record_selector") {
        if !sel_val.is_null() {
            match sel_val.as_object() {
                None => errors.push(format!("{base}.record_selector must be an object.")),
                Some(sel) => {
                    validate_common_record_selector(
                        sel,
                        &format!("{base}.record_selector"),
                        &["promise_page", "walkback_page"],
                        false,
                        caches,
                        errors,
                    );
                }
            }
        }
    }
}

fn validate_p9_context<'a>(
    ctx: Option<&'a Map<String, Value>>,
    where_: &str,
    caches: &mut ValidationCaches<'a>,
    errors: &mut Vec<String>,
) {
    const MAX_DELAY_DAYS: i64 = 1500;
    const MAX_CANDIDATES_COUNT: i64 = 100_000_000;
    let Some(ctx) = ctx else {
        errors.push(format!(
            "{where_}.payload.context.auditing_government_exams is required for P9 tasks."
        ));
        return;
    };
    let Some(spec) = ctx
        .get("auditing_government_exams")
        .and_then(Value::as_object)
    else {
        errors.push(format!(
            "{where_}.payload.context.auditing_government_exams must be an object."
        ));
        return;
    };
    let prefix = format!("{where_}.payload.context.auditing_government_exams");

    if !spec
        .get("case_key")
        .and_then(Value::as_str)
        .is_some_and(|s| CASE_KEY_59_RE.is_match(s))
    {
        errors.push(format!(
            "{prefix}.case_key must match [a-z0-9-] (<= 59 chars)."
        ));
    }
    for kname in ["exam_slug", "authority_key"] {
        if !spec
            .get(kname)
            .and_then(Value::as_str)
            .is_some_and(|s| SLUG_KEY_80_RE.is_match(s))
        {
            errors.push(format!(
                "{prefix}.{kname} must match [a-z0-9-] (<= 80 chars)."
            ));
        }
    }
    if !spec
        .get("exam_year")
        .and_then(Value::as_i64)
        .is_some_and(|y| (2023..=2026).contains(&y))
    {
        errors.push(format!(
            "{prefix}.exam_year must be an integer between 2023 and 2026."
        ));
    }

    let jlevel = spec.get("jurisdiction_level").and_then(Value::as_str);
    if !matches!(jlevel, Some("union" | "state" | "ut")) {
        errors.push(format!(
            "{prefix}.jurisdiction_level must be one of ['state', 'union', 'ut']."
        ));
    }
    let state_or_ut = spec.get("state_or_ut");
    let clean_state_or_ut = state_or_ut
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if matches!(jlevel, Some("state" | "ut")) {
        match state_or_ut.and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() && s.chars().count() <= 80 => {}
            _ => errors.push(format!(
                "{prefix}.state_or_ut is required (<= 80 chars) for state/ut tasks."
            )),
        }
    } else if jlevel == Some("union") {
        if state_or_ut.is_some_and(|v| !v.is_null()) {
            errors.push(format!(
                "{prefix}.state_or_ut must be null when jurisdiction_level is 'union'."
            ));
        }
    } else if let Some(v) = state_or_ut.filter(|v| !v.is_null()) {
        if !v.as_str().is_some_and(|s| s.chars().count() <= 80) {
            errors.push(format!(
                "{prefix}.state_or_ut must be null or a short string."
            ));
        }
    }

    match spec.get("jurisdiction").and_then(Value::as_str) {
        Some(jur) if !jur.trim().is_empty() && jur.chars().count() <= 120 => {
            let jur_t = jur.trim();
            if jlevel == Some("union") && jur_t != "Union of India" {
                errors.push(format!(
                    "{prefix}.jurisdiction must be 'Union of India' when jurisdiction_level is 'union'."
                ));
            } else if jlevel == Some("state") {
                if !jur_t.starts_with("State:") || jur_t[6..].trim().is_empty() {
                    errors.push(format!(
                        "{prefix}.jurisdiction must be 'State:<Name>' when jurisdiction_level is 'state'."
                    ));
                } else if !clean_state_or_ut.is_empty()
                    && jur_t != format!("State:{clean_state_or_ut}")
                {
                    errors.push(format!(
                        "{prefix}.jurisdiction ('{jur_t}') must match 'State:{clean_state_or_ut}'."
                    ));
                }
            } else if jlevel == Some("ut") {
                if !jur_t.starts_with("UT:") || jur_t[3..].trim().is_empty() {
                    errors.push(format!(
                        "{prefix}.jurisdiction must be 'UT:<Name>' when jurisdiction_level is 'ut'."
                    ));
                } else if !clean_state_or_ut.is_empty()
                    && jur_t != format!("UT:{clean_state_or_ut}")
                {
                    errors.push(format!(
                        "{prefix}.jurisdiction ('{jur_t}') must match 'UT:{clean_state_or_ut}'."
                    ));
                }
            }
        }
        _ => errors.push(format!(
            "{prefix}.jurisdiction must be non-empty text (<= 120 chars)."
        )),
    }

    let atype_ok = spec
        .get("authority_type")
        .and_then(Value::as_str)
        .is_some_and(|s| {
            matches!(
                s,
                "central_testing_agency"
                    | "union_psc_or_recruitment"
                    | "railway_banking_psu"
                    | "defence_medical_technical"
                    | "state_psc"
                    | "state_police_or_subordinate"
                    | "state_teacher_or_entrance"
                    | "ut_recruitment_or_board"
            )
        });
    if !atype_ok {
        errors.push(format!("{prefix}.authority_type is invalid."));
    }

    let ecat_ok = spec
        .get("exam_category")
        .and_then(Value::as_str)
        .is_some_and(|s| {
            matches!(
                s,
                "civil_services_and_psc"
                    | "police_and_defence"
                    | "teaching_and_faculty"
                    | "medical_and_health"
                    | "engineering_and_higher_ed"
                    | "banking_railways_ssc"
                    | "clerical_and_subordinate"
                    | "board_and_other_public"
            )
        });
    if !ecat_ok {
        errors.push(format!("{prefix}.exam_category is invalid."));
    }

    let dtype = spec.get("disruption_type").and_then(Value::as_str);
    let dtype_ok = dtype.is_some_and(|s| {
        matches!(
            s,
            "cancelled_after_conduct"
                | "postponed"
                | "rescheduled"
                | "delayed"
                | "cancelled_before_conduct"
                | "partial_reexam_or_glitch"
                | "flawless_conduct"
        )
    });
    if !dtype_ok {
        errors.push(format!("{prefix}.disruption_type is invalid."));
    }

    let rcat = spec
        .get("disruption_reason_category")
        .and_then(Value::as_str);
    let rcat_ok = rcat.is_some_and(|s| {
        matches!(
            s,
            "paper_integrity_compromise"
                | "administrative_or_logistical"
                | "technical_or_cbt_glitch"
                | "election_or_calendar_clash"
                | "weather_or_disaster"
                | "judicial_or_policy_review"
                | "none_flawless"
        )
    });
    if !rcat_ok {
        errors.push(format!("{prefix}.disruption_reason_category is invalid."));
    }

    if dtype_ok
        && rcat_ok
        && ((dtype == Some("flawless_conduct")) != (rcat == Some("none_flawless")))
    {
        errors.push(format!(
            "{prefix}.disruption_type and disruption_reason_category must pair 'flawless_conduct' with 'none_flawless' (or neither)."
        ));
    }

    match spec
        .get("students_took_exam_before_cancellation")
        .and_then(Value::as_bool)
    {
        None => errors.push(format!(
            "{prefix}.students_took_exam_before_cancellation must be a boolean."
        )),
        Some(false) if dtype == Some("cancelled_after_conduct") => {
            errors.push(format!(
                "{prefix}.students_took_exam_before_cancellation must be true when disruption_type is 'cancelled_after_conduct'."
            ));
        }
        Some(true)
            if matches!(
                dtype,
                Some(
                    "flawless_conduct"
                        | "cancelled_before_conduct"
                        | "postponed"
                        | "rescheduled"
                        | "delayed"
                )
            ) =>
        {
            errors.push(format!(
                "{prefix}.students_took_exam_before_cancellation must be false when disruption_type is '{}'.",
                dtype.unwrap_or("")
            ));
        }
        _ => {}
    }

    let audit_start = NaiveDate::from_ymd_opt(2023, 11, 28);
    let audit_end = NaiveDate::from_ymd_opt(2026, 11, 28);
    let event_start = NaiveDate::from_ymd_opt(2023, 11, 1);
    let event_end = NaiveDate::from_ymd_opt(2027, 6, 30);

    let sdt = spec
        .get("scheduled_date")
        .and_then(Value::as_str)
        .and_then(parse_iso_date);
    let sdt_ok = sdt
        .zip(audit_start)
        .zip(audit_end)
        .is_some_and(|((d, lo), hi)| d >= lo && d <= hi);
    if !sdt_ok {
        errors.push(format!(
            "{prefix}.scheduled_date must be a valid YYYY-MM-DD date within the 3-year audit window (2023-11-28 to 2026-11-28)."
        ));
    }

    let edt = spec
        .get("actual_or_event_date")
        .and_then(Value::as_str)
        .and_then(parse_iso_date);
    let edt_ok = edt
        .zip(event_start)
        .zip(event_end)
        .is_some_and(|((d, lo), hi)| d >= lo && d <= hi);
    if !edt_ok {
        errors.push(format!(
            "{prefix}.actual_or_event_date must be a valid YYYY-MM-DD date (2023-11-01 to 2027-06-30)."
        ));
    } else if let (Some(s), Some(e)) = (sdt, edt) {
        if dtype == Some("cancelled_after_conduct") && e < s {
            errors.push(format!(
                "{prefix}.actual_or_event_date ({e}) must not precede scheduled_date ({s}) when disruption_type is 'cancelled_after_conduct'."
            ));
        }
    }

    if let Some(delay_val) = spec.get("delay_days") {
        if !delay_val.is_null() {
            match delay_val.as_i64() {
                Some(d) if (0..=MAX_DELAY_DAYS).contains(&d) => {
                    if dtype == Some("flawless_conduct") && d != 0 {
                        errors.push(format!(
                            "{prefix}.delay_days must be null or 0 when disruption_type is 'flawless_conduct'."
                        ));
                    }
                    // Mirror the unconditional pre-document check in run_p9.
                    // Smaller differences may be explained by an explicit duration.
                    if d > 0 && matches!(dtype, Some("delayed" | "postponed" | "rescheduled")) {
                        if let Some((start, end)) = sdt.zip(edt).filter(|(s, e)| e >= s) {
                            let span = (end - start).num_days();
                            if (d - span).abs() > 30 {
                                errors.push(format!(
                                    "{prefix}.delay_days ({d}) differs from the scheduled-to-event interval ({span} days) by more than 30 days. Check the date pair or leave the delay null if unmeasured."
                                ));
                            }
                        }
                    }
                }
                _ => errors.push(format!(
                    "{prefix}.delay_days must be null or an integer from 0 to {MAX_DELAY_DAYS}."
                )),
            }
        }
    }

    if let Some(cand_val) = spec.get("affected_candidates_count") {
        if !cand_val.is_null()
            && !cand_val
                .as_i64()
                .is_some_and(|c| (0..=MAX_CANDIDATES_COUNT).contains(&c))
        {
            errors.push(format!(
                "{prefix}.affected_candidates_count must be null or a non-negative integer <= {MAX_CANDIDATES_COUNT}."
            ));
        }
    }

    let required_text_fields: &[(&str, usize)] = &[
        ("exam_name", 200),
        ("cycle_or_stage", 160),
        ("authority", 200),
        ("schedule_summary", 600),
        ("schedule_document_ref", 200),
        ("outcome_summary", 600),
        ("outcome_document_ref", 200),
        ("affected_candidates_basis", 240),
        ("statutory_anchor", 200),
        ("benign_explanation_context", 300),
    ];
    for &(fname, max_len) in required_text_fields {
        match spec.get(fname).and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() && s.chars().count() <= max_len => {}
            _ => errors.push(format!(
                "{prefix}.{fname} must be non-empty text (<= {max_len} chars)."
            )),
        }
    }

    for tok_field in ["schedule_evidence_tokens", "outcome_evidence_tokens"] {
        let ok = spec
            .get(tok_field)
            .and_then(Value::as_array)
            .is_some_and(|toks| {
                (2..=10).contains(&toks.len())
                    && toks.iter().all(|t| {
                        t.as_str()
                            .is_some_and(|s| (3..=120).contains(&s.trim().chars().count()))
                    })
            });
        if !ok {
            errors.push(format!(
                "{prefix}.{tok_field} must list 2 to 10 verbatim documentary tokens (each 3..120 chars)."
            ));
        }
    }

    let notice_dt_val = spec.get("notice_date");
    if !is_null_or_empty_str(notice_dt_val) {
        match notice_dt_val
            .and_then(Value::as_str)
            .and_then(parse_iso_date)
        {
            None => errors.push(format!(
                "{prefix}.notice_date must be null or a valid YYYY-MM-DD date."
            )),
            Some(nd) => {
                if let Some(ref_str) = spec.get("outcome_document_ref").and_then(Value::as_str) {
                    let ref_dates = extract_p9_ref_dates(ref_str);
                    if !ref_dates.is_empty() && !ref_dates.contains(&nd) {
                        errors.push(format!(
                            "{prefix}.notice_date ({nd}) disagrees with explicit date(s) in outcome_document_ref."
                        ));
                    }
                }
            }
        }
    }

    if !spec.get("is_anchor_case").is_some_and(Value::is_boolean) {
        errors.push(format!("{prefix}.is_anchor_case must be a boolean."));
    }
    if !spec
        .get("source_format")
        .and_then(Value::as_str)
        .is_some_and(|s| matches!(s, "pdf" | "html" | "json" | "csv" | "txt"))
    {
        errors.push(format!(
            "{prefix}.source_format must be one of ['csv', 'html', 'json', 'pdf', 'txt']."
        ));
    }
    let sec_fmt = spec.get("secondary_source_format");
    if !is_null_or_empty_str(sec_fmt)
        && !sec_fmt
            .and_then(Value::as_str)
            .is_some_and(|s| matches!(s, "pdf" | "html" | "json" | "csv" | "txt"))
    {
        errors.push(format!(
            "{prefix}.secondary_source_format must be one of ['csv', 'html', 'json', 'pdf', 'txt']."
        ));
    }
    if let Some(sr) = spec.get("secondary_role") {
        if !sr.is_null()
            && !sr.as_str().is_some_and(|s| {
                matches!(
                    s,
                    "" | "outcome_document" | "schedule_document" | "corroborating_record"
                )
            })
        {
            errors.push(format!("{prefix}.secondary_role is invalid."));
        }
    }
    if let Some(sel_val) = spec.get("record_selector") {
        if !sel_val.is_null() {
            match sel_val.as_object() {
                None => errors.push(format!("{prefix}.record_selector must be an object.")),
                Some(sel) => {
                    validate_common_record_selector(
                        sel,
                        &format!("{prefix}.record_selector"),
                        &["schedule_page", "outcome_page"],
                        false,
                        caches,
                        errors,
                    );
                }
            }
        }
    }
}

fn p10_portal_category_id_code(cat: &str) -> Option<&'static str> {
    match cat {
        "court_portal" => Some("court"),
        "prison_portal" => Some("prison"),
        "police_portal" => Some("police"),
        "nhrc_shrc" => Some("nhrc"),
        "nalsa_slsa" => Some("nalsa"),
        "parliament" => Some("parl"),
        "govt_ministry" => Some("govt"),
        "cag_audit" => Some("cag"),
        _ => None,
    }
}

fn validate_p10_context<'a>(
    ctx: Option<&'a Map<String, Value>>,
    where_: &str,
    caches: &mut ValidationCaches<'a>,
    errors: &mut Vec<String>,
) {
    const MIN_YEAR: i64 = 2021;
    const MAX_YEAR: i64 = 2026;
    let Some(ctx) = ctx else {
        errors.push(format!(
            "{where_}.payload.context.innocent_but_locked_up is required for P10 tasks."
        ));
        return;
    };
    let Some(spec) = ctx.get("innocent_but_locked_up").and_then(Value::as_object) else {
        errors.push(format!(
            "{where_}.payload.context.innocent_but_locked_up must be an object."
        ));
        return;
    };
    let prefix = format!("{where_}.payload.context.innocent_but_locked_up");

    if !spec
        .get("case_key")
        .and_then(Value::as_str)
        .is_some_and(|s| CASE_KEY_59_RE.is_match(s))
    {
        errors.push(format!(
            "{prefix}.case_key must match [a-z0-9-] (<= 59 chars)."
        ));
    }
    if !spec
        .get("portal_category")
        .and_then(Value::as_str)
        .is_some_and(|s| p10_portal_category_id_code(s).is_some())
    {
        errors.push(format!("{prefix}.portal_category is invalid."));
    }
    if !spec
        .get("court_tier")
        .and_then(Value::as_str)
        .is_some_and(|s| {
            matches!(
                s,
                "supreme_court" | "high_court" | "district_court" | "statutory_body"
            )
        })
    {
        errors.push(format!("{prefix}.court_tier is invalid."));
    }
    let mech = spec.get("overrun_mechanism").and_then(Value::as_str);
    if !mech.is_some_and(|s| {
        matches!(
            s,
            "post_acquittal_contempt_overrun"
                | "bail_or_release_order_contempt"
                | "warrant_or_faster_transmission_delay"
                | "statutory_commission_detention_finding"
                | "institutional_compliance_gap"
                | "timely_release_or_compliant"
        )
    }) {
        errors.push(format!("{prefix}.overrun_mechanism is invalid."));
    }
    if !spec
        .get("year")
        .and_then(Value::as_i64)
        .is_some_and(|y| (MIN_YEAR..=MAX_YEAR).contains(&y))
    {
        errors.push(format!(
            "{prefix}.year must be an integer between {MIN_YEAR} and {MAX_YEAR}."
        ));
    }

    let state_ut = spec.get("state_ut");
    let clean_state_ut = state_ut
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    match spec.get("jurisdiction").and_then(Value::as_str) {
        Some(jur) if !jur.trim().is_empty() && jur.chars().count() <= 120 => {
            let jur_s = jur.trim();
            if jur_s == "Union of India" {
                if state_ut.is_some_and(|v| !v.is_null()) {
                    errors.push(format!(
                        "{prefix}.state_ut must be null when jurisdiction is 'Union of India'."
                    ));
                }
            } else if let Some(rest) = jur_s.strip_prefix("State:") {
                let rest_t = rest.trim();
                if rest_t.is_empty() {
                    errors.push(format!("{prefix}.jurisdiction must be 'State:<Name>'."));
                } else if clean_state_ut.is_empty()
                    || clean_state_ut != rest_t
                    || jur_s != format!("State:{clean_state_ut}")
                {
                    errors.push(format!(
                        "{prefix}.jurisdiction ('{jur_s}') must match 'State:{clean_state_ut}'."
                    ));
                }
            } else if let Some(rest) = jur_s.strip_prefix("UT:") {
                let rest_t = rest.trim();
                if rest_t.is_empty() {
                    errors.push(format!("{prefix}.jurisdiction must be 'UT:<Name>'."));
                } else if clean_state_ut.is_empty()
                    || clean_state_ut != rest_t
                    || jur_s != format!("UT:{clean_state_ut}")
                {
                    errors.push(format!(
                        "{prefix}.jurisdiction ('{jur_s}') must match 'UT:{clean_state_ut}'."
                    ));
                }
            } else {
                errors.push(format!(
                    "{prefix}.jurisdiction must be 'Union of India', 'State:<Name>', or 'UT:<Name>'."
                ));
            }
        }
        _ => errors.push(format!(
            "{prefix}.jurisdiction must be non-empty text (<= 120 chars)."
        )),
    }

    if let Some(sv) = state_ut.filter(|v| !v.is_null()) {
        match sv.as_str() {
            Some(s) if !s.trim().is_empty() && s.chars().count() <= 80 => {}
            _ => errors.push(format!(
                "{prefix}.state_ut must be null or non-empty text (<= 80 chars)."
            )),
        }
    }

    let required_text_fields: &[(&str, usize)] = &[
        ("case_title", 200),
        ("document_ref", 200),
        ("acquittal_court", 200),
        ("acquittal_case_number", 140),
        ("acquittal_quote", 450),
        ("prison_name", 180),
        ("custody_authority", 200),
        ("non_release_reason", 360),
        ("overrun_window", 160),
        ("judicial_direction_summary", 600),
    ];
    for &(fname, max_len) in required_text_fields {
        match spec.get(fname).and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() && s.chars().count() <= max_len => {}
            _ => errors.push(format!(
                "{prefix}.{fname} must be non-empty text (<= {max_len} chars)."
            )),
        }
    }
    let optional_text_fields: &[(&str, usize)] = &[
        ("contempt_case_number", 140),
        ("contempt_court", 200),
        ("contempt_quote", 450),
        ("statutory_anchor", 240),
        ("benign_explanation_context", 300),
    ];
    for &(fname, max_len) in optional_text_fields {
        let val = spec.get(fname);
        if !is_null_or_empty_str(val) {
            match val.and_then(Value::as_str) {
                Some(s) if s.chars().count() <= max_len => {}
                _ => errors.push(format!(
                    "{prefix}.{fname} must be text (<= {max_len} chars)."
                )),
            }
        }
    }

    if !spec
        .get("acquittal_order_type")
        .and_then(Value::as_str)
        .is_some_and(|s| {
            matches!(
                s,
                "acquittal"
                    | "discharge"
                    | "detention_quashed"
                    | "bail_release_order"
                    | "conviction_set_aside"
                    | "institutional_compliance_review"
            )
        })
    {
        errors.push(format!("{prefix}.acquittal_order_type is invalid."));
    }

    for bfield in [
        "is_anchor_case",
        "stage_1_acquittal_verified",
        "stage_2_continued_detention_verified",
        "stage_3_contempt_verified",
        "stage_4_release_verified",
        "release_verified",
    ] {
        if !spec.get(bfield).is_some_and(Value::is_boolean) {
            errors.push(format!("{prefix}.{bfield} must be a boolean."));
        }
    }

    let d_2021 = NaiveDate::from_ymd_opt(2021, 1, 1);
    let d_2026 = NaiveDate::from_ymd_opt(2026, 12, 31);
    let d_1990 = NaiveDate::from_ymd_opt(1990, 1, 1);
    let d_2000 = NaiveDate::from_ymd_opt(2000, 1, 1);

    let doc_dt = spec
        .get("document_date")
        .and_then(Value::as_str)
        .and_then(parse_iso_date);
    if !doc_dt
        .zip(d_2021)
        .zip(d_2026)
        .is_some_and(|((d, lo), hi)| d >= lo && d <= hi)
    {
        errors.push(format!(
            "{prefix}.document_date must be a valid YYYY-MM-DD date ({MIN_YEAR}-01-01 to {MAX_YEAR}-12-31)."
        ));
    }

    let parse_opt_date =
        |field: &str, lo: Option<NaiveDate>, errs: &mut Vec<String>| -> Option<NaiveDate> {
            let raw = spec.get(field);
            if is_null_or_empty_str(raw) {
                return None;
            }
            let dt = raw.and_then(Value::as_str).and_then(parse_iso_date);
            let ok = dt
                .zip(lo)
                .zip(d_2026)
                .is_some_and(|((d, min_d), max_d)| d >= min_d && d <= max_d);
            if !ok {
                errs.push(format!(
                    "{prefix}.{field} must be null or a valid YYYY-MM-DD date."
                ));
            }
            dt
        };

    let acq_dt = parse_opt_date("acquittal_order_date", d_1990, errors);
    let cf_dt = parse_opt_date("contempt_filing_date", d_2000, errors);
    let co_dt = parse_opt_date("contempt_order_date", d_2000, errors);
    let rel_dt = parse_opt_date("release_date", d_2000, errors);

    let rel_ver = spec.get("release_verified").and_then(Value::as_bool);
    let s4_rel_ver = spec
        .get("stage_4_release_verified")
        .and_then(Value::as_bool);
    if let (Some(rv), Some(s4)) = (rel_ver, s4_rel_ver) {
        if rv != s4 {
            errors.push(format!(
                "{prefix}.release_verified ({rv}) must match stage_4_release_verified ({s4})."
            ));
        }
    }
    if !is_null_or_empty_str(spec.get("release_date")) && rel_ver == Some(false) {
        errors.push(format!(
            "{prefix}.release_verified must be true when release_date is set."
        ));
    }

    if let (Some(a), Some(r)) = (acq_dt, rel_dt) {
        if r < a {
            errors.push(format!(
                "{prefix}.release_date ({r}) must not precede acquittal_order_date ({a})."
            ));
        }
    }
    if let (Some(cf), Some(co)) = (cf_dt, co_dt) {
        if co < cf {
            errors.push(format!(
                "{prefix}.contempt_order_date ({co}) must not precede contempt_filing_date ({cf})."
            ));
        }
    }

    let overrun_val = spec.get("overrun_days");
    let mut overrun_int: Option<i64> = None;
    if let Some(ov) = overrun_val.filter(|v| !v.is_null()) {
        match ov.as_i64() {
            Some(v) if (0..=20_000).contains(&v) => overrun_int = Some(v),
            _ => errors.push(format!(
                "{prefix}.overrun_days must be null or a non-negative integer (<= 20000)."
            )),
        }
    }

    let date_overrun = match (acq_dt, rel_dt) {
        (Some(a), Some(r)) if r >= a => Some((r - a).num_days()),
        _ => None,
    };
    if mech == Some("timely_release_or_compliant")
        && (overrun_int.is_some_and(|d| d > 1)
            || date_overrun.is_some_and(|d| d > 1)
            || spec.get("stage_2_continued_detention_verified") == Some(&Value::Bool(true))
            || spec.get("stage_3_contempt_verified") == Some(&Value::Bool(true)))
    {
        errors.push(format!(
            "{prefix} timely_release_or_compliant cannot combine with custody overrun > 1 day or continued detention/contempt."
        ));
    }

    if let Some(comp) = spec.get("compensation_inr") {
        if !comp.is_null() && !comp.as_f64().is_some_and(|f| f.is_finite() && f >= 0.0) {
            errors.push(format!(
                "{prefix}.compensation_inr must be null or a finite non-negative number."
            ));
        }
    }

    for tok_field in [
        "custody_order_evidence_tokens",
        "contempt_or_outcome_evidence_tokens",
    ] {
        let ok = spec
            .get(tok_field)
            .and_then(Value::as_array)
            .is_some_and(|toks| {
                (2..=10).contains(&toks.len())
                    && toks.iter().all(|t| {
                        t.as_str()
                            .is_some_and(|s| (3..=120).contains(&s.trim().chars().count()))
                    })
            });
        if !ok {
            errors.push(format!(
                "{prefix}.{tok_field} must list 2 to 10 verbatim documentary tokens (each 3..120 chars)."
            ));
        }
    }

    for fmt_key in ["source_format", "secondary_source_format"] {
        let fv = spec.get(fmt_key);
        if !is_null_or_empty_str(fv)
            && !fv.and_then(Value::as_str).is_some_and(|s| {
                matches!(
                    s,
                    "pdf" | "html" | "json" | "jsonl" | "csv" | "txt" | "zip" | "tar"
                )
            })
        {
            errors.push(format!("{prefix}.{fmt_key} is invalid."));
        }
    }

    if let Some(sr) = spec.get("secondary_role") {
        if !sr.is_null()
            && !sr.as_str().is_some_and(|s| {
                matches!(
                    s,
                    "" | "contempt_order_document"
                        | "acquittal_order_document"
                        | "release_or_compliance_record"
                        | "corroborating_record"
                )
            })
        {
            errors.push(format!("{prefix}.secondary_role is invalid."));
        }
    }

    if let Some(sel_val) = spec.get("record_selector") {
        if !sel_val.is_null() {
            match sel_val.as_object() {
                None => errors.push(format!("{prefix}.record_selector must be an object.")),
                Some(sel) => {
                    validate_common_record_selector(
                        sel,
                        &format!("{prefix}.record_selector"),
                        &["order_page", "contempt_page"],
                        true,
                        caches,
                        errors,
                    );
                }
            }
        }
    }
}

fn validate_archive_member_fields(
    map: &Map<String, Value>,
    prefix: &str,
    errors: &mut Vec<String>,
) {
    for mkey in ["archive_member", "secondary_archive_member"] {
        let amem = map.get(mkey);
        if !is_null_or_empty_str(amem) {
            match amem.and_then(Value::as_str) {
                Some(s) if s.chars().count() <= 260 => {
                    let norm = s.replace('\\', "/");
                    let bytes = norm.as_bytes();
                    let has_drive_prefix =
                        bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
                    if s.contains('\0')
                        || has_drive_prefix
                        || norm.starts_with('/')
                        || norm.split('/').any(|seg| seg == "..")
                    {
                        errors.push(format!(
                            "{prefix}.{mkey} must be a safe relative archive path."
                        ));
                    }
                }
                _ => errors.push(format!("{prefix}.{mkey} must be <= 260 chars.")),
            }
        }
    }
}

fn validate_common_record_selector<'a>(
    sel: &'a Map<String, Value>,
    prefix: &str,
    page_keys: &[&str],
    check_archive_members: bool,
    caches: &mut ValidationCaches<'a>,
    errors: &mut Vec<String>,
) {
    let mf = sel.get("match_field");
    let mv = sel.get("match_value");
    let mf_present = mf
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let mv_present = mv
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if (!is_null_or_empty_str(mf) || !is_null_or_empty_str(mv)) && !(mf_present && mv_present) {
        errors.push(format!(
            "{prefix} must provide non-empty string match_field and match_value together."
        ));
    }
    if !is_null_or_empty_str(mf)
        && !mf
            .and_then(Value::as_str)
            .is_some_and(|s| s.chars().count() <= 80)
    {
        errors.push(format!("{prefix}.match_field must be <= 80 chars."));
    }
    if !is_null_or_empty_str(mv)
        && !mv
            .and_then(Value::as_str)
            .is_some_and(|s| s.chars().count() <= 160)
    {
        errors.push(format!("{prefix}.match_value must be <= 160 chars."));
    }
    if check_archive_members {
        validate_archive_member_fields(sel, prefix, errors);
    }
    for &pkey in page_keys {
        if let Some(pval) = sel.get(pkey) {
            if !pval.is_null() && !pval.as_i64().is_some_and(|v| (1..=5000).contains(&v)) {
                errors.push(format!(
                    "{prefix}.{pkey} must be a positive page integer (1..5000)."
                ));
            }
        }
    }
    let shint = sel.get("section_hint");
    if !is_null_or_empty_str(shint) {
        match shint.and_then(Value::as_str) {
            Some(s) if s.chars().count() <= 120 => {}
            _ => errors.push(format!("{prefix}.section_hint must be <= 120 chars.")),
        }
    }
    let rurl = sel.get("record_url");
    if !is_null_or_empty_str(rurl) {
        if !caches.is_https_val(rurl) {
            errors.push(format!("{prefix}.record_url invalid."));
        } else if let Some(u) = rurl.and_then(Value::as_str) {
            if let Some(clean_err) = validate_url_clean(u, true) {
                errors.push(format!("{prefix}.record_url {clean_err}"));
            }
        }
    }
}

/// Strict P9 rule (`VF-M10`): rejects `"delay_days": 0` when `disruption_type == "delayed"`.
///
/// Exported separately from `validate_project` so PR 1 stays green against `main`'s existing
/// `projects/auditing-government-exams.json` before `stack-07` remediates the 130 legacy rows;
/// `validate_project_strict` enforces this unconditionally.
pub fn validate_p9_delayed_nonzero(
    spec: &Map<String, Value>,
    prefix: &str,
    errors: &mut Vec<String>,
) {
    let dtype = spec.get("disruption_type").and_then(Value::as_str);
    let delay_days = spec.get("delay_days").and_then(Value::as_i64);
    if dtype == Some("delayed") && delay_days == Some(0) {
        errors.push(format!(
            "{prefix}.delay_days must be null or > 0 when disruption_type is 'delayed'."
        ));
    }
}

/// Strict P10 rule (`VF-M09`): enforces `contempt_filing_date >= acquittal_order_date` and
/// `contempt_order_date >= acquittal_order_date` when both dates are present.
///
/// Exported separately from `validate_project` so PR 1 stays green against `main`'s existing
/// `projects/innocent-but-locked-up.json` before `stack-07` fixes the 3 legacy date inversions;
/// `validate_project_strict` enforces this unconditionally.
pub fn validate_p10_contempt_chronology(
    spec: &Map<String, Value>,
    prefix: &str,
    errors: &mut Vec<String>,
) {
    let acq_dt = spec
        .get("acquittal_order_date")
        .and_then(Value::as_str)
        .and_then(parse_iso_date);
    let cf_dt = spec
        .get("contempt_filing_date")
        .and_then(Value::as_str)
        .and_then(parse_iso_date);
    let co_dt = spec
        .get("contempt_order_date")
        .and_then(Value::as_str)
        .and_then(parse_iso_date);
    if let (Some(a), Some(cf)) = (acq_dt, cf_dt) {
        if cf < a {
            errors.push(format!(
                "{prefix}.contempt_filing_date ({cf}) must not precede acquittal_order_date ({a})."
            ));
        }
    }
    if let (Some(a), Some(co)) = (acq_dt, co_dt) {
        if co < a {
            errors.push(format!(
                "{prefix}.contempt_order_date ({co}) must not precede acquittal_order_date ({a})."
            ));
        }
    }
}

fn validate_estimate(item: &Map<String, Value>, where_: &str, errors: &mut Vec<String>) {
    let est_ok = item
        .get("estimated_tokens")
        .and_then(Value::as_u64)
        .is_some_and(|v| (1..=MAX_TOKENS).contains(&v));
    if !est_ok {
        errors.push(format!(
            "{where_}.estimated_tokens must be a whole number of tokens, at least 1."
        ));
    }
    let basis_ok = item
        .get("estimate_basis")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 200);
    if !basis_ok {
        errors.push(format!(
            "{where_}.estimate_basis must say how the estimate was made (200 characters at most)."
        ));
    }
}

// ============================================================================
// Top-Level Project Validation
// ============================================================================

/// Validate one parsed project JSON value. Returns an empty `Vec` if valid, or a list of
/// human-readable error strings. Handles non-object top-level JSON (such as arrays) cleanly.
pub fn validate_project(value: &Value, filename_stem: Option<&str>) -> Vec<String> {
    let mut errors: Vec<String> = Vec::new();
    let Some(data) = value.as_object() else {
        return vec!["The file must contain one JSON object.".to_string()];
    };
    let mut caches = ValidationCaches::new();

    for &key in REQUIRED_TOP_LEVEL {
        if is_missing_or_empty_value(data.get(key)) {
            errors.push(format!("Missing required field '{key}'."));
        }
    }

    let slug_val = data.get("slug");
    let slug_str = slug_val.and_then(Value::as_str);
    if let Some(sv) = slug_val.filter(|v| !v.is_null()) {
        match sv.as_str() {
            None => errors
                .push("'slug' must be a string (lowercase words joined by hyphens).".to_string()),
            Some(slug) => {
                if !SLUG_RE.is_match(slug) || !(3..=64).contains(&slug.chars().count()) {
                    errors.push(
                        "'slug' must be lowercase words joined by hyphens (3 to 64 characters)."
                            .to_string(),
                    );
                }
                if RESERVED_MISSION_SLUGS.contains(&slug) {
                    errors.push(format!(
                        "'slug' '{slug}' is reserved for a built-in mission; choose a distinct slug."
                    ));
                }
                if let Some(stem) = filename_stem {
                    if stem != slug {
                        errors.push(format!(
                            "File name must match the slug: rename it to '{slug}.json'."
                        ));
                    }
                }
            }
        }
    }

    let project_code = data.get("project_code");
    if !is_null_or_empty_str(project_code) {
        let code_str = project_code.and_then(Value::as_str).filter(|s| {
            !s.contains('\n') && !s.contains('\r') && PROJECT_CODE_RE.is_match(s.trim())
        });
        match code_str {
            None => {
                errors.push(
                    "'project_code' must be a sequential project code like P1, P2, P3.".to_string(),
                );
            }
            Some(raw_code) => {
                let trimmed_code = raw_code.trim();
                if trimmed_code[1..].parse::<u32>().is_err() {
                    errors.push("'project_code' number exceeds the supported range.".to_string());
                }
                if let Some((_, expected)) = CANONICAL_PROJECT_CODES
                    .iter()
                    .find(|(s, _)| Some(*s) == slug_str)
                {
                    if trimmed_code != *expected {
                        errors.push(format!(
                            "This project's assigned 'project_code' is {expected}."
                        ));
                    }
                }
                if let Some(&(owner_slug, _)) = CANONICAL_PROJECT_CODES
                    .iter()
                    .find(|&&(_, c)| c.eq_ignore_ascii_case(trimmed_code))
                {
                    if slug_str.is_some_and(|s| !s.eq_ignore_ascii_case(owner_slug)) {
                        errors.push(format!(
                            "'project_code' '{trimmed_code}' is reserved for canonical project '{owner_slug}'."
                        ));
                    }
                }
            }
        }
    }

    if let Some(formerly_val) = data.get("formerly") {
        match formerly_val.as_array() {
            Some(arr) if arr.len() <= MAX_FORMER_SLUGS => {
                let mut distinct: HashSet<&str> = HashSet::new();
                let mut valid_count = 0usize;
                for old_val in arr {
                    match old_val.as_str() {
                        Some(old)
                            if SLUG_RE.is_match(old) && (3..=64).contains(&old.chars().count()) =>
                        {
                            valid_count += 1;
                            distinct.insert(old);
                            if Some(old) == slug_str {
                                errors.push(
                                    "'formerly' must not repeat the project's current slug."
                                        .to_string(),
                                );
                            } else if RESERVED_MISSION_SLUGS.contains(&old) {
                                errors.push(format!(
                                    "'formerly' entry '{old}' is reserved for a built-in mission."
                                ));
                            }
                        }
                        _ => errors.push(
                            "'formerly' entries must be slugs (lowercase words joined by hyphens)."
                                .to_string(),
                        ),
                    }
                }
                if distinct.len() != valid_count {
                    errors.push("'formerly' lists the same slug twice.".to_string());
                }
            }
            _ => errors.push(format!(
                "'formerly' must be a list of at most {MAX_FORMER_SLUGS} earlier slugs."
            )),
        }
    }

    for (key, limit) in [("title", 120usize), ("summary", 600usize)] {
        if let Some(val) = data.get(key).filter(|v| !v.is_null()) {
            let ok = val
                .as_str()
                .is_some_and(|s| s.trim().chars().count() >= 10 && s.chars().count() <= limit);
            if !ok {
                errors.push(format!(
                    "'{key}' must be text between 10 and {limit} characters."
                ));
            }
        }
    }

    for (key, limit) in [("jurisdiction", 120usize), ("authority", 200usize)] {
        if let Some(val) = data.get(key).filter(|v| !v.is_null()) {
            let ok = val
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= limit);
            if !ok {
                errors.push(format!("'{key}' must be text up to {limit} characters."));
            }
        }
    }

    let enlisted_pr_url = data.get("enlisted_pr_url");
    if !is_null_or_empty_str(enlisted_pr_url) {
        let ok = enlisted_pr_url.and_then(Value::as_str).is_some_and(|s| {
            !s.contains('\n') && !s.contains('\r') && ENLISTED_PR_URL_RE.is_match(s.trim())
        });
        if !ok {
            errors.push(
                "'enlisted_pr_url' must be an official PR URL (https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/<number>)."
                    .to_string(),
            );
        }
    }

    let posted_by = data.get("posted_by");
    if let Some(pb_val) = posted_by.filter(|v| !v.is_null()) {
        let pb_obj = pb_val.as_object();
        let name_str = pb_obj.and_then(|o| o.get("name")).and_then(Value::as_str);
        match (pb_obj, name_str) {
            (Some(pb), Some(name)) if !name.trim().is_empty() => {
                if name.chars().count() > 120 {
                    errors.push("'posted_by.name' must be at most 120 characters.".to_string());
                }
                let url_val = pb.get("url");
                if !is_null_or_empty_str(url_val) {
                    if !caches.is_https_val(url_val) {
                        errors.push("'posted_by.url' must be a public https:// link.".to_string());
                    } else if let Some(u) = url_val.and_then(Value::as_str) {
                        if let Some(clean_err) = validate_url_clean(u, true) {
                            errors.push(format!("'posted_by.url' {clean_err}"));
                        }
                    }
                }
                let handle_val = pb.get("handle");
                if !is_null_or_empty_str(handle_val)
                    && !handle_val
                        .and_then(Value::as_str)
                        .is_some_and(|h| h.chars().count() <= 40)
                {
                    errors.push(
                        "'posted_by.handle' must be a short handle such as '@copwatchIN'."
                            .to_string(),
                    );
                }
            }
            _ => errors.push("'posted_by.name' is required.".to_string()),
        }
    }

    if let Some(pillar_val) = data.get("pillar").filter(|v| !v.is_null()) {
        if !pillar_val
            .as_str()
            .is_some_and(|p| VALID_PILLARS.contains(&p))
        {
            errors.push(format!(
                "'pillar' must be one of: {}.",
                VALID_PILLARS.join(", ")
            ));
        }
    }

    if let Some(prio_val) = data.get("priority") {
        let ok = prio_val.as_i64().is_some_and(|p| (1..=10).contains(&p));
        if !ok {
            errors
                .push("'priority' must be a whole number from 1 (first) to 10 (last).".to_string());
        }
    }

    let status_str = match data.get("status") {
        None => Some("active"),
        Some(v) => v.as_str(),
    };
    if !status_str.is_some_and(|s| VALID_STATUSES.contains(&s)) {
        errors.push(format!(
            "'status' must be one of: {}.",
            VALID_STATUSES.join(", ")
        ));
    }

    if let Some(val) = data.get("audit_frequency") {
        if !val
            .as_str()
            .is_some_and(|f| VALID_AUDIT_FREQUENCIES.contains(&f))
        {
            errors.push(format!(
                "'audit_frequency' must be one of: {}.",
                VALID_AUDIT_FREQUENCIES.join(", ")
            ));
        }
    }
    if let Some(val) = data.get("frequency_basis") {
        let ok = val.as_str().is_some_and(|s| {
            !s.trim().is_empty() && s.chars().count() <= MAX_FREQUENCY_BASIS_CHARS
        });
        if !ok {
            errors.push(format!(
                "'frequency_basis' must be 1 to {MAX_FREQUENCY_BASIS_CHARS} characters saying why the audit repeats that often."
            ));
        }
        if data.get("audit_frequency").is_none() {
            errors.push("'frequency_basis' needs an 'audit_frequency'.".to_string());
        }
    }

    for key in ["scope", "out_of_scope", "statutory_anchors"] {
        if let Some(val) = data.get(key) {
            let ok = val.as_array().is_some_and(|arr| {
                arr.len() <= 30
                    && arr.iter().all(|x| {
                        x.as_str()
                            .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 300)
                    })
            });
            if !ok {
                errors.push(format!("'{key}' must be a list of short text items."));
            }
        }
    }

    let sources_arr = data.get("sources").and_then(Value::as_array);
    match sources_arr {
        Some(sources) if !sources.is_empty() && sources.len() <= 30 => {
            for (i, src_val) in sources.iter().enumerate() {
                let valid = src_val.as_object().is_some_and(|src| {
                    let has_name = src
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 200);
                    let pub_ok = src.get("publisher").is_none_or(|p| {
                        p.is_null() || p.as_str().is_some_and(|s| s.chars().count() <= 300)
                    });
                    has_name && pub_ok && caches.is_https_val(src.get("url"))
                });
                if !valid {
                    errors.push(format!(
                        "sources[{i}] needs a 'name' (<= 200 chars) and a public https:// 'url'."
                    ));
                } else if let Some(u) = src_val
                    .as_object()
                    .and_then(|s| s.get("url"))
                    .and_then(Value::as_str)
                {
                    if let Some(clean_err) = validate_url_clean(u, true) {
                        errors.push(format!("sources[{i}].url {clean_err}"));
                    }
                }
            }
        }
        _ => errors.push(
            "'sources' must list at least one official public source (name, publisher, url)."
                .to_string(),
        ),
    }

    let methodology_val = data.get("methodology_code");
    let methodology = methodology_val.and_then(Value::as_str);
    let tasks: &[Value] = match data.get("tasks") {
        None => &[],
        Some(Value::Array(arr)) => arr.as_slice(),
        Some(_) => {
            errors.push(
                "'tasks' must be a list (it can be empty while data is still being found)."
                    .to_string(),
            );
            &[]
        }
    };
    let planned: &[Value] = match data.get("planned_tasks") {
        None => &[],
        Some(Value::Array(arr)) => arr.as_slice(),
        Some(_) => {
            errors.push("'planned_tasks' must be a list.".to_string());
            &[]
        }
    };

    let is_website = slug_str == Some("gov-in-public-information") && methodology == Some("W1");
    if (slug_str == Some("gov-in-public-information") || methodology == Some("W1")) && !is_website {
        errors.push("Methodology W1 is reserved for gov-in-public-information.".to_string());
    }
    if tasks.len() + planned.len() > MAX_PROJECT_TASKS {
        errors.push(format!(
            "A project can list at most {MAX_PROJECT_TASKS} tasks ('tasks' and 'planned_tasks' together)."
        ));
    }
    if is_website && tasks.len() + planned.len() > MAX_WEBSITE_PROJECT_TASKS {
        errors.push(format!(
            "A website audit project can list at most {MAX_WEBSITE_PROJECT_TASKS} tasks ('tasks' and 'planned_tasks' together)."
        ));
    }
    if tasks.is_empty() && planned.is_empty() {
        errors.push(
            "'planned_tasks' must list at least one task with a type and estimated_tokens."
                .to_string(),
        );
    }

    for (i, item_val) in planned.iter().enumerate() {
        let where_ = format!("planned_tasks[{i}]");
        let Some(item) = item_val.as_object() else {
            errors.push(format!("{where_} must be an object."));
            continue;
        };
        let title_ok = item
            .get("title")
            .and_then(Value::as_str)
            .is_some_and(|s| s.trim().chars().count() >= 10 && s.chars().count() <= 160);
        if !title_ok {
            errors.push(format!(
                "{where_}.title must be text between 10 and 160 characters."
            ));
        }
        let type_ok = item
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| WORK_TYPES.contains(&t));
        if !type_ok {
            errors.push(format!(
                "{where_}.type must be one of: {}.",
                WORK_TYPES.join(", ")
            ));
        }
        validate_estimate(item, &where_, &mut errors);
    }

    if !tasks.is_empty() && !methodology.is_some_and(|m| KNOWN_METHODOLOGIES.contains(&m)) {
        errors.push(format!(
            "'methodology_code' must be one of {:?} when tasks are included.",
            KNOWN_METHODOLOGIES
        ));
    } else if tasks.is_empty() {
        let valid_when_empty = match methodology_val {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) if s.is_empty() => true,
            Some(Value::String(s)) if KNOWN_METHODOLOGIES.contains(&s.as_str()) => true,
            _ => false,
        };
        if !valid_when_empty {
            errors.push(format!(
                "'methodology_code' must be null, empty, or one of {:?}.",
                KNOWN_METHODOLOGIES
            ));
        }
    }
    if tasks.is_empty() && status_str == Some("active") {
        errors.push("A project with no tasks yet must use \"status\": \"needs_data\".".to_string());
    }

    let mut budget_assignments = BudgetAssignments::default();
    let mut seen_task_ids: HashSet<&str> = HashSet::new();
    let mut seen_p6_assurance_keys: HashSet<String> = HashSet::new();
    let mut seen_p7_case_keys: HashSet<String> = HashSet::new();
    let mut seen_p8_case_keys: HashSet<String> = HashSet::new();
    let mut seen_p9_case_keys: HashSet<String> = HashSet::new();
    let mut seen_p10_case_keys: HashSet<String> = HashSet::new();

    for (i, task_val) in tasks.iter().enumerate() {
        let where_ = format!("tasks[{i}]");
        let Some(task) = task_val.as_object() else {
            errors.push(format!("{where_} must be an object."));
            continue;
        };
        let tid = task.get("id").and_then(Value::as_str);
        match tid {
            Some(id) if TASK_ID_RE.is_match(id) && id.chars().count() <= 60 => {
                if !seen_task_ids.insert(id) {
                    errors.push(format!("{where_}.id '{id}' is used twice."));
                }
            }
            _ => errors.push(format!(
                "{where_}.id must be lowercase words joined by hyphens."
            )),
        }
        for (req_k, max_len) in [
            ("title", 300usize),
            ("instructions", 2000usize),
            ("dataset_key", 120usize),
            ("financial_quantity_type", 80usize),
        ] {
            match task.get(req_k).and_then(Value::as_str) {
                Some(s) if !s.trim().is_empty() => {
                    if s.chars().count() > max_len {
                        errors.push(format!(
                            "{where_}.{req_k} must be at most {max_len} characters."
                        ));
                    }
                }
                _ => errors.push(format!("{where_}.{req_k} is required.")),
            }
        }
        let fqt_val = task.get("financial_quantity_type");
        let fqt_str = fqt_val.and_then(Value::as_str);
        if !is_null_or_empty_str(fqt_val)
            && !fqt_str.is_some_and(|q| VALID_QUANTITY_TYPES.contains(&q))
        {
            errors.push(format!(
                "{where_}.financial_quantity_type must be one of {:?}.",
                VALID_QUANTITY_TYPES
            ));
        }
        let work_type = match task.get("type") {
            None => Some(DEFAULT_WORK_TYPE),
            Some(v) => v.as_str(),
        };
        if !work_type.is_some_and(|t| WORK_TYPES.contains(&t)) {
            errors.push(format!(
                "{where_}.type must be one of: {}.",
                WORK_TYPES.join(", ")
            ));
        }
        validate_estimate(task, &where_, &mut errors);

        let code = match task.get("methodology_code") {
            None => methodology,
            Some(v) => v.as_str(),
        };
        if !code.is_some_and(|c| KNOWN_METHODOLOGIES.contains(&c)) {
            errors.push(format!(
                "{where_}.methodology_code must be one of {:?}.",
                KNOWN_METHODOLOGIES
            ));
        }
        if (code == Some("W1")) != is_website
            || (is_website && fqt_str != Some("public_website_information"))
        {
            errors.push(format!(
                "{where_} must use the website audit project, methodology and quantity type together."
            ));
        }
        if code == Some(UNION_BUDGET_METHODOLOGY)
            && fqt_str != Some("budget_and_treasury_expenditure")
        {
            errors.push(format!(
                "{where_} must use the budget_and_treasury_expenditure quantity type with {UNION_BUDGET_METHODOLOGY}."
            ));
        }
        if code == Some(ONE_ROAD_TWO_BILLS_METHODOLOGY)
            && fqt_str != Some("cag_report_monetary_figures")
        {
            errors.push(format!(
                "{where_} must use the cag_report_monetary_figures quantity type with {ONE_ROAD_TWO_BILLS_METHODOLOGY}."
            ));
        }
        if code == Some(ONE_TEACHER_FIVE_GRADES_METHODOLOGY)
            && fqt_str != Some("school_staffing_and_enrolment")
        {
            errors.push(format!(
                "{where_} must use the school_staffing_and_enrolment quantity type with {ONE_TEACHER_FIVE_GRADES_METHODOLOGY}."
            ));
        }
        if code == Some(PARLIAMENTS_TO_DO_LIST_METHODOLOGY)
            && fqt_str != Some("parliamentary_assurances")
        {
            errors.push(format!(
                "{where_} must use the parliamentary_assurances quantity type with {PARLIAMENTS_TO_DO_LIST_METHODOLOGY}."
            ));
        }
        if code == Some(ONLY_ONE_BID_METHODOLOGY) {
            if !matches!(
                fqt_str,
                Some("awarded_contract_values" | "tender_estimates")
            ) {
                errors.push(format!(
                    "{where_} must use awarded_contract_values or tender_estimates with {ONLY_ONE_BID_METHODOLOGY}."
                ));
            }
            if let Some(id) = tid {
                if !P7_TASK_ID_RE.is_match(id) {
                    errors.push(format!(
                        "{where_}.id must match 'p7-(sb|rw|bo)-YYYY-NNNNN' for {ONLY_ONE_BID_METHODOLOGY} tasks."
                    ));
                }
            }
        }
        if code == Some(SOVEREIGN_LIES_METHODOLOGY) {
            if fqt_str != Some("scheme_promises_and_revisions") {
                errors.push(format!(
                    "{where_} must use the scheme_promises_and_revisions quantity type with {SOVEREIGN_LIES_METHODOLOGY}."
                ));
            }
            if let Some(id) = tid {
                if !P8_TASK_ID_RE.is_match(id) {
                    errors.push(format!(
                        "{where_}.id must match 'p8-(union|state|ut)-<slug>-NNNN' for {SOVEREIGN_LIES_METHODOLOGY} tasks."
                    ));
                }
            }
        }
        if code == Some(AUDITING_GOVERNMENT_EXAMS_METHODOLOGY) {
            if fqt_str != Some("public_examination_conduct") {
                errors.push(format!(
                    "{where_} must use the public_examination_conduct quantity type with {AUDITING_GOVERNMENT_EXAMS_METHODOLOGY}."
                ));
            }
            if let Some(id) = tid {
                if !P9_TASK_ID_RE.is_match(id) {
                    errors.push(format!(
                        "{where_}.id must match 'p9-(union|state|ut)-<slug>-NNNN' for {AUDITING_GOVERNMENT_EXAMS_METHODOLOGY} tasks."
                    ));
                }
            }
        }
        if code == Some(INNOCENT_BUT_LOCKED_UP_METHODOLOGY) {
            if fqt_str != Some("custody_overrun_and_contempt") {
                errors.push(format!(
                    "{where_} must use the custody_overrun_and_contempt quantity type with {INNOCENT_BUT_LOCKED_UP_METHODOLOGY}."
                ));
            }
            if let Some(id) = tid {
                if !P10_TASK_ID_RE.is_match(id) {
                    errors.push(format!(
                        "{where_}.id must match 'p10-(court|prison|police|nhrc|nalsa|parl|govt|cag)-YYYY-<slug>-NNNN' for {INNOCENT_BUT_LOCKED_UP_METHODOLOGY} tasks."
                    ));
                }
            }
        }
        if task.contains_key("depends_on") {
            errors.push(format!(
                "{where_}.depends_on is not supported: every task must stand on its own."
            ));
        }
        if let Some(tt) = task.get("task_type").filter(|v| !v.is_null()) {
            if tt.as_str() != Some("anomaly_scan") {
                errors.push(format!(
                    "{where_}.task_type is Hub-internal and must be omitted or 'anomaly_scan'."
                ));
            }
        }
        if task.get("work_type").is_some_and(|v| !v.is_null()) {
            errors.push(format!(
                "{where_}.work_type is Hub-internal; use 'type' instead."
            ));
        }
        let mut forbidden_task_lineage: Vec<&str> = FORBIDDEN_HUB_LINEAGE_KEYS
            .iter()
            .copied()
            .filter(|k| task.contains_key(*k))
            .collect();
        forbidden_task_lineage.sort_unstable();
        if !forbidden_task_lineage.is_empty() {
            errors.push(format!(
                "{where_} must not set Hub-internal lineage keys: {}.",
                forbidden_task_lineage.join(", ")
            ));
        }

        let Some(payload) = task.get("payload").and_then(Value::as_object) else {
            errors.push(format!("{where_}.payload is required."));
            continue;
        };

        let mut forbidden_payload_present: Vec<&str> = FORBIDDEN_CONTEXT_KEYS
            .iter()
            .chain(FORBIDDEN_PAYLOAD_ALIAS_KEYS.iter())
            .chain(FORBIDDEN_HUB_LINEAGE_KEYS.iter())
            .copied()
            .filter(|k| payload.contains_key(*k))
            .collect();
        forbidden_payload_present.sort_unstable();
        forbidden_payload_present.dedup();
        if !forbidden_payload_present.is_empty() {
            errors.push(format!(
                "{where_}.payload must not set forbidden loader, lineage, or unvalidated reference alias keys: {}.",
                forbidden_payload_present.join(", ")
            ));
        }
        if let Some(pl_mc) = payload.get("methodology_code") {
            let matches_task_code = code.is_some()
                && code.is_some_and(|c| KNOWN_METHODOLOGIES.contains(&c))
                && pl_mc.as_str() == code;
            if !matches_task_code {
                errors.push(format!(
                    "{where_}.payload.methodology_code must match the task methodology_code '{}' (or be omitted).",
                    code.unwrap_or("")
                ));
            }
        }

        let url_val = payload.get("retrieval_url");
        let requires_pinned_file = !matches!(
            code,
            Some(SWARM_DISCOVERY_METHODOLOGY | SWARM_CROSS_CHECK_METHODOLOGY)
        );
        if requires_pinned_file || !is_null_or_empty_str(url_val) {
            if !caches.is_https_val(url_val) {
                errors.push(format!(
                    "{where_}.payload.retrieval_url must be a public https:// link to the exact file."
                ));
            } else if let Some(u) = url_val.and_then(Value::as_str) {
                if let Some(clean_err) = validate_url_clean(u, false) {
                    errors.push(format!("{where_}.payload.retrieval_url {clean_err}"));
                }
                if let Some(gh_err) = caches.github_immutability(u) {
                    errors.push(format!("{where_}.payload.retrieval_url {gh_err}"));
                }
            }
        }

        for extra_url_key in [
            "dataset_url",
            "source_url",
            "archive_url",
            "secondary_archive_url",
            "mirror_catalog_url",
        ] {
            let extra_val = payload.get(extra_url_key);
            if !is_null_or_empty_str(extra_val) {
                if !caches.is_https_val(extra_val) {
                    errors.push(format!(
                        "{where_}.payload.{extra_url_key} must be a public https:// link."
                    ));
                } else if let Some(u) = extra_val.and_then(Value::as_str) {
                    let allow_catalog =
                        matches!(extra_url_key, "source_url" | "mirror_catalog_url");
                    if let Some(clean_err) = validate_url_clean(u, allow_catalog) {
                        errors.push(format!("{where_}.payload.{extra_url_key} {clean_err}"));
                    }
                    if let Some(gh_err) = caches.github_immutability(u) {
                        errors.push(format!("{where_}.payload.{extra_url_key} {gh_err}"));
                    }
                }
            }
        }

        for fb_key in ["fallback_urls", "secondary_fallback_urls"] {
            if let Some(fb_val) = payload.get(fb_key).filter(|v| !v.is_null()) {
                match fb_val.as_array() {
                    None => errors.push(format!(
                        "{where_}.payload.{fb_key} must be a list of at most {MAX_FALLBACK_URLS} public https:// URLs."
                    )),
                    Some(arr) if arr.len() > MAX_FALLBACK_URLS => errors.push(format!(
                        "{where_}.payload.{fb_key} must contain at most {MAX_FALLBACK_URLS} URLs (got {}).",
                        arr.len()
                    )),
                    Some(arr) => {
                        for (fi, item) in arr.iter().enumerate() {
                            if !caches.is_https_val(Some(item)) {
                                errors.push(format!(
                                    "{where_}.payload.{fb_key}[{fi}] must be a public https:// link."
                                ));
                            } else if let Some(u) = item.as_str() {
                                if let Some(clean_err) = validate_url_clean(u, false) {
                                    errors.push(format!(
                                        "{where_}.payload.{fb_key}[{fi}] {clean_err}"
                                    ));
                                }
                                if let Some(gh_err) = caches.github_immutability(u) {
                                    errors.push(format!(
                                        "{where_}.payload.{fb_key}[{fi}] {gh_err}"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }

        let sec_url = payload.get("secondary_url");
        if !is_null_or_empty_str(sec_url) {
            if !caches.is_https_val(sec_url) {
                errors.push(format!(
                    "{where_}.payload.secondary_url must be a public https:// link."
                ));
            } else if let Some(u) = sec_url.and_then(Value::as_str) {
                if let Some(clean_err) = validate_url_clean(u, false) {
                    errors.push(format!("{where_}.payload.secondary_url {clean_err}"));
                }
                if let Some(gh_err) = caches.github_immutability(u) {
                    errors.push(format!("{where_}.payload.secondary_url {gh_err}"));
                }
            }
        }

        let pl_sec_sha = payload.get("secondary_expected_sha256");
        let ctx_obj_pre = payload.get("context").and_then(Value::as_object);
        let has_non_empty_url_list = |v: Option<&Value>| -> bool {
            v.and_then(Value::as_array).is_some_and(|a| !a.is_empty())
        };

        if !is_null_or_empty_str(pl_sec_sha) {
            let sec_sha_ok = pl_sec_sha
                .and_then(Value::as_str)
                .is_some_and(|s| SHA256_RE.is_match(s));
            if !sec_sha_ok {
                errors.push(format!(
                    "{where_}.payload.secondary_expected_sha256 must be a 64-character lowercase SHA-256."
                ));
            }
        }

        let has_any_secondary_url = !is_null_or_empty_str(sec_url)
            || !is_null_or_empty_str(payload.get("secondary_archive_url"))
            || has_non_empty_url_list(payload.get("secondary_fallback_urls"))
            || !is_null_or_empty_str(ctx_obj_pre.and_then(|c| c.get("secondary_archive_url")))
            || has_non_empty_url_list(ctx_obj_pre.and_then(|c| c.get("secondary_fallback_urls")));
        if has_any_secondary_url {
            let ctx_sec_sha_pre = ctx_obj_pre.and_then(|c| c.get("secondary_expected_sha256"));
            let eff_sec_sha = if !is_null_or_empty_str(pl_sec_sha) {
                pl_sec_sha
            } else {
                ctx_sec_sha_pre
            };
            let sec_sha_ok = eff_sec_sha
                .and_then(Value::as_str)
                .is_some_and(|s| SHA256_RE.is_match(s));
            if !sec_sha_ok {
                errors.push(format!(
                    "{where_}.payload.secondary_expected_sha256 must be a 64-character lowercase SHA-256 when secondary_url is set."
                ));
            }
        }

        let sha_val = payload.get("expected_sha256");
        let has_any_primary_url = !is_null_or_empty_str(url_val)
            || !is_null_or_empty_str(payload.get("dataset_url"))
            || !is_null_or_empty_str(payload.get("archive_url"))
            || has_non_empty_url_list(payload.get("fallback_urls"))
            || !is_null_or_empty_str(ctx_obj_pre.and_then(|c| c.get("retrieval_url")))
            || !is_null_or_empty_str(ctx_obj_pre.and_then(|c| c.get("dataset_url")))
            || !is_null_or_empty_str(ctx_obj_pre.and_then(|c| c.get("archive_url")))
            || has_non_empty_url_list(ctx_obj_pre.and_then(|c| c.get("fallback_urls")))
            || !is_null_or_empty_str(ctx_obj_pre.and_then(|c| c.get("url")));
        if requires_pinned_file || has_any_primary_url || !is_null_or_empty_str(sha_val) {
            let sha_ok = sha_val
                .and_then(Value::as_str)
                .is_some_and(|s| SHA256_RE.is_match(s));
            if !sha_ok {
                errors.push(format!(
                    "{where_}.payload.expected_sha256 must be the 64-character lowercase SHA-256 of the file."
                ));
            }
        }

        match payload.get("official_publisher").and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() => {
                if s.chars().count() > 200 {
                    errors.push(format!(
                        "{where_}.payload.official_publisher must be at most 200 characters."
                    ));
                }
            }
            _ => errors.push(format!("{where_}.payload.official_publisher is required.")),
        }
        let pl_landing = payload.get("source_landing_page");
        if !caches.is_https_val(pl_landing) {
            errors.push(format!(
                "{where_}.payload.source_landing_page must be a public https:// link."
            ));
        } else if let Some(u) = pl_landing.and_then(Value::as_str) {
            if let Some(clean_err) = validate_url_clean(u, true) {
                errors.push(format!("{where_}.payload.source_landing_page {clean_err}"));
            }
        }

        // Validate top-level payload archive member selectors and reporting cutoff across ALL methodologies.
        validate_archive_member_fields(payload, &format!("{where_}.payload"), &mut errors);
        let pl_as_of_val = payload.get("as_of_date");
        let payload_as_of_date = if is_null_or_empty_str(pl_as_of_val) {
            None
        } else {
            let parsed = pl_as_of_val
                .and_then(Value::as_str)
                .and_then(parse_iso_date);
            if parsed.is_none() {
                errors.push(format!(
                    "{where_}.payload.as_of_date must be a valid YYYY-MM-DD date when provided."
                ));
            }
            parsed
        };

        let ctx_val = payload.get("context");
        let mut ctx_map: Option<&Map<String, Value>> = None;
        if let Some(cv) = ctx_val.filter(|v| !v.is_null()) {
            match cv.as_object() {
                None => errors.push(format!("{where_}.payload.context must be an object.")),
                Some(ctx) => {
                    ctx_map = Some(ctx);
                    validate_archive_member_fields(
                        ctx,
                        &format!("{where_}.payload.context"),
                        &mut errors,
                    );
                    let ctx_as_of_val = ctx.get("as_of_date");
                    let ctx_as_of_date = if is_null_or_empty_str(ctx_as_of_val) {
                        None
                    } else {
                        let parsed = ctx_as_of_val
                            .and_then(Value::as_str)
                            .and_then(parse_iso_date);
                        if parsed.is_none() {
                            errors.push(format!(
                                "{where_}.payload.context.as_of_date must be a valid YYYY-MM-DD date when provided."
                            ));
                        }
                        parsed
                    };
                    if let (Some(pl_dt), Some(ctx_dt)) = (payload_as_of_date, ctx_as_of_date) {
                        if pl_dt != ctx_dt {
                            errors.push(format!(
                                "{where_}.payload.as_of_date must match payload.context.as_of_date when both are set."
                            ));
                        }
                    }
                    let mut forbidden_present: Vec<&str> = FORBIDDEN_CONTEXT_KEYS
                        .iter()
                        .chain(FORBIDDEN_HUB_LINEAGE_KEYS.iter())
                        .copied()
                        .filter(|k| ctx.contains_key(*k))
                        .collect();
                    forbidden_present.sort_unstable();
                    forbidden_present.dedup();
                    if !forbidden_present.is_empty() {
                        errors.push(format!(
                            "{where_}.payload.context must not override loader controls or Hub lineage keys: {}.",
                            forbidden_present.join(", ")
                        ));
                    }
                    for sub_key in ["reading", "cross_check", "discovery", "source_discovery"] {
                        if let Some(sub_obj) = ctx.get(sub_key).and_then(Value::as_object) {
                            let mut sub_lineage: Vec<&str> = FORBIDDEN_HUB_LINEAGE_KEYS
                                .iter()
                                .copied()
                                .filter(|k| sub_obj.contains_key(*k))
                                .collect();
                            if sub_key == "reading" {
                                sub_lineage.extend(
                                    FORBIDDEN_READING_DISPATCH_KEYS
                                        .iter()
                                        .copied()
                                        .filter(|k| sub_obj.contains_key(*k)),
                                );
                            }
                            sub_lineage.sort_unstable();
                            sub_lineage.dedup();
                            if !sub_lineage.is_empty() {
                                errors.push(format!(
                                    "{where_}.payload.context.{sub_key} must not set Hub-internal lineage keys: {}.",
                                    sub_lineage.join(", ")
                                ));
                            }
                        }
                    }
                    let mut forbidden_ctx_aliases: Vec<&str> = FORBIDDEN_CONTEXT_ALIAS_KEYS
                        .iter()
                        .copied()
                        .filter(|k| ctx.contains_key(*k))
                        .collect();
                    forbidden_ctx_aliases.sort_unstable();
                    if !forbidden_ctx_aliases.is_empty() {
                        errors.push(format!(
                            "{where_}.payload.context must not set unvalidated reference alias keys: {}.",
                            forbidden_ctx_aliases.join(", ")
                        ));
                    }

                    // Validate and enforce SHA-256 pinning for context URL/digest overrides across ALL methodologies.
                    let ctx_sec_url = ctx.get("secondary_url");
                    if !is_null_or_empty_str(ctx_sec_url) {
                        if !caches.is_https_val(ctx_sec_url) {
                            errors.push(format!(
                                "{where_}.payload.context.secondary_url must be a public https:// link."
                            ));
                        } else if let Some(u) = ctx_sec_url.and_then(Value::as_str) {
                            if let Some(clean_err) = validate_url_clean(u, false) {
                                errors.push(format!(
                                    "{where_}.payload.context.secondary_url {clean_err}"
                                ));
                            }
                            if let Some(gh_err) = caches.github_immutability(u) {
                                errors.push(format!(
                                    "{where_}.payload.context.secondary_url {gh_err}"
                                ));
                            }
                        }
                        if !is_null_or_empty_str(sec_url) && ctx_sec_url != sec_url {
                            errors.push(format!(
                                "{where_}.payload.context.secondary_url must match payload.secondary_url when both are set."
                            ));
                        }
                        let ctx_sec_sha_val = ctx.get("secondary_expected_sha256");
                        let pl_sec_sha_val = payload.get("secondary_expected_sha256");
                        let eff_sec_sha = if !is_null_or_empty_str(ctx_sec_sha_val) {
                            ctx_sec_sha_val
                        } else {
                            pl_sec_sha_val
                        };
                        let eff_ok = eff_sec_sha
                            .and_then(Value::as_str)
                            .is_some_and(|s| SHA256_RE.is_match(s));
                        if !eff_ok {
                            errors.push(format!(
                                "{where_}.payload.context.secondary_expected_sha256 must be a 64-character lowercase SHA-256 when secondary_url is set."
                            ));
                        }
                    }

                    let ctx_sec_sha_only = ctx.get("secondary_expected_sha256");
                    if !is_null_or_empty_str(ctx_sec_sha_only) {
                        let ok = ctx_sec_sha_only
                            .and_then(Value::as_str)
                            .is_some_and(|s| SHA256_RE.is_match(s));
                        if !ok {
                            errors.push(format!(
                                "{where_}.payload.context.secondary_expected_sha256 must be a 64-character lowercase SHA-256."
                            ));
                        } else if !is_null_or_empty_str(payload.get("secondary_expected_sha256"))
                            && ctx_sec_sha_only != payload.get("secondary_expected_sha256")
                        {
                            errors.push(format!(
                                "{where_}.payload.context.secondary_expected_sha256 must match payload.secondary_expected_sha256."
                            ));
                        }
                    }

                    let ctx_exp_sha = ctx.get("expected_sha256");
                    if !is_null_or_empty_str(ctx_exp_sha) {
                        let ok = ctx_exp_sha
                            .and_then(Value::as_str)
                            .is_some_and(|s| SHA256_RE.is_match(s));
                        if !ok {
                            errors.push(format!(
                                "{where_}.payload.context.expected_sha256 must be a 64-character lowercase SHA-256."
                            ));
                        } else if !is_null_or_empty_str(sha_val) && ctx_exp_sha != sha_val {
                            errors.push(format!(
                                "{where_}.payload.context.expected_sha256 must match payload.expected_sha256."
                            ));
                        }
                    }

                    let ctx_ret_url = ctx.get("retrieval_url");
                    if !is_null_or_empty_str(ctx_ret_url) {
                        if !caches.is_https_val(ctx_ret_url) {
                            errors.push(format!(
                                "{where_}.payload.context.retrieval_url must be a public https:// link."
                            ));
                        } else if let Some(u) = ctx_ret_url.and_then(Value::as_str) {
                            if let Some(clean_err) = validate_url_clean(u, false) {
                                errors.push(format!(
                                    "{where_}.payload.context.retrieval_url {clean_err}"
                                ));
                            }
                            if let Some(gh_err) = caches.github_immutability(u) {
                                errors.push(format!(
                                    "{where_}.payload.context.retrieval_url {gh_err}"
                                ));
                            }
                        }
                        if !is_null_or_empty_str(url_val) && ctx_ret_url != url_val {
                            errors.push(format!(
                                "{where_}.payload.context.retrieval_url must match payload.retrieval_url."
                            ));
                        }
                    }

                    let ctx_landing = ctx.get("source_landing_page");
                    if !is_null_or_empty_str(ctx_landing) {
                        if !caches.is_https_val(ctx_landing) {
                            errors.push(format!(
                                "{where_}.payload.context.source_landing_page must be a public https:// link."
                            ));
                        } else if let Some(u) = ctx_landing.and_then(Value::as_str) {
                            if let Some(clean_err) = validate_url_clean(u, true) {
                                errors.push(format!(
                                    "{where_}.payload.context.source_landing_page {clean_err}"
                                ));
                            }
                        }
                    }

                    for ctx_url_key in [
                        "url",
                        "dataset_url",
                        "source_url",
                        "archive_url",
                        "secondary_archive_url",
                        "mirror_catalog_url",
                    ] {
                        let cval = ctx.get(ctx_url_key);
                        if !is_null_or_empty_str(cval) {
                            if !caches.is_https_val(cval) {
                                errors.push(format!(
                                    "{where_}.payload.context.{ctx_url_key} must be a public https:// link."
                                ));
                            } else if let Some(u) = cval.and_then(Value::as_str) {
                                let allow_catalog =
                                    matches!(ctx_url_key, "source_url" | "mirror_catalog_url");
                                if let Some(clean_err) = validate_url_clean(u, allow_catalog) {
                                    errors.push(format!(
                                        "{where_}.payload.context.{ctx_url_key} {clean_err}"
                                    ));
                                }
                                if let Some(gh_err) = caches.github_immutability(u) {
                                    errors.push(format!(
                                        "{where_}.payload.context.{ctx_url_key} {gh_err}"
                                    ));
                                }
                            }
                        }
                    }

                    for fb_key in ["fallback_urls", "secondary_fallback_urls"] {
                        if let Some(fb_val) = ctx.get(fb_key).filter(|v| !v.is_null()) {
                            match fb_val.as_array() {
                                None => errors.push(format!(
                                    "{where_}.payload.context.{fb_key} must be a list of at most {MAX_FALLBACK_URLS} public https:// URLs."
                                )),
                                Some(arr) if arr.len() > MAX_FALLBACK_URLS => errors.push(format!(
                                    "{where_}.payload.context.{fb_key} must contain at most {MAX_FALLBACK_URLS} URLs (got {}).",
                                    arr.len()
                                )),
                                Some(arr) => {
                                    for (fi, item) in arr.iter().enumerate() {
                                        if !caches.is_https_val(Some(item)) {
                                            errors.push(format!(
                                                "{where_}.payload.context.{fb_key}[{fi}] must be a public https:// link."
                                            ));
                                        } else if let Some(u) = item.as_str() {
                                            if let Some(clean_err) = validate_url_clean(u, false) {
                                                errors.push(format!(
                                                    "{where_}.payload.context.{fb_key}[{fi}] {clean_err}"
                                                ));
                                            }
                                            if let Some(gh_err) = caches.github_immutability(u) {
                                                errors.push(format!(
                                                    "{where_}.payload.context.{fb_key}[{fi}] {gh_err}"
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Reject foreign methodology-specific context blocks and loader-hijack keys (CP-11).
                    for ctrl_key in ["allow_secondary_pages", "methodology", "methodology_code"] {
                        let present = if ctrl_key == "methodology_code" {
                            ctx.contains_key(ctrl_key)
                        } else {
                            ctx.get(ctrl_key).is_some_and(|v| !v.is_null())
                        };
                        if present {
                            errors.push(format!(
                                "{where_}.payload.context must not set internal loader key '{ctrl_key}'."
                            ));
                        }
                    }
                    for &(blk_key, owner_code) in METHODOLOGY_CONTEXT_OWNERS {
                        if ctx.get(blk_key).is_some_and(|v| !v.is_null())
                            && code != Some(owner_code)
                        {
                            errors.push(format!(
                                "{where_}.payload.context.{blk_key} is only permitted for methodology '{owner_code}' (task has '{}').",
                                code.unwrap_or("")
                            ));
                        }
                    }

                    let reads_two = ctx.get("secondary_document");
                    if let Some(rt) = reads_two.filter(|v| !v.is_null()) {
                        if code != Some(UNION_BUDGET_METHODOLOGY) || rt.as_str() != Some("pages") {
                            errors.push(format!(
                                "{where_}.payload.context.secondary_document is only 'pages', and only for {UNION_BUDGET_METHODOLOGY}."
                            ));
                        }
                    }
                    if code == Some(UNION_BUDGET_METHODOLOGY)
                        && (reads_two.and_then(Value::as_str) == Some("pages"))
                            != !is_null_or_empty_str(sec_url)
                    {
                        errors.push(format!(
                            "{where_} must set payload.secondary_url and context.secondary_document 'pages' together."
                        ));
                    }
                }
            }
        }

        if code == Some("P1") {
            let has_p1_secondary_url = !is_null_or_empty_str(sec_url)
                || !is_null_or_empty_str(ctx_map.and_then(|c| c.get("secondary_url")));
            validate_p1_context(
                ctx_map,
                has_p1_secondary_url,
                &where_,
                &mut caches,
                &mut errors,
            );
        }
        if code == Some(UNION_BUDGET_METHODOLOGY) {
            validate_ub1_context(ctx_map, &where_, &mut errors);
            if let Some(spec) = ctx_map
                .and_then(|c| c.get("union_budget"))
                .and_then(Value::as_object)
            {
                budget_assignments.check(spec, &where_, &mut errors);
                let has_act = spec.get("actuals_document").is_some_and(|v| !v.is_null());
                if has_act != !is_null_or_empty_str(sec_url) {
                    errors.push(format!(
                        "{where_} must pin the actuals statement as payload.secondary_url exactly when it names one."
                    ));
                }
            }
        }
        if code == Some(READING_EXTRACTION_METHODOLOGY) {
            validate_r1_context(ctx_map, &where_, &mut errors);
        }
        if code == Some(SWARM_DISCOVERY_METHODOLOGY) {
            validate_s1_context(ctx_map, &where_, &mut caches, &mut errors);
        }
        if code == Some(SWARM_CROSS_CHECK_METHODOLOGY) {
            validate_x1_context(ctx_map, &where_, &mut errors);
        }
        if code == Some(ONE_ROAD_TWO_BILLS_METHODOLOGY) {
            validate_or1_context(ctx_map, &where_, &mut errors);
        }
        if code == Some(ONE_TEACHER_FIVE_GRADES_METHODOLOGY) {
            validate_p5_context(ctx_map, &where_, &mut caches, &mut errors);
        }
        if code == Some(PARLIAMENTS_TO_DO_LIST_METHODOLOGY) {
            validate_p6_context(ctx_map, &where_, &mut caches, &mut errors);
            if let Some(p6_spec) = ctx_map
                .and_then(|c| c.get("parliaments_to_do_list"))
                .and_then(Value::as_object)
            {
                if let Some(akey) = p6_spec
                    .get("assurance_key")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !seen_p6_assurance_keys.insert(akey.to_string()) {
                        errors.push(format!(
                            "{where_}.payload.context.parliaments_to_do_list.assurance_key '{akey}' is used twice."
                        ));
                    }
                }
                let sec_role = p6_spec
                    .get("secondary_role")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if !sec_role.is_empty() && is_null_or_empty_str(sec_url) {
                    errors.push(format!(
                        "{where_}.payload.secondary_url is required when payload.context.parliaments_to_do_list.secondary_role is '{sec_role}'."
                    ));
                }
            }
        }
        if code == Some(ONLY_ONE_BID_METHODOLOGY) {
            validate_p7_context(ctx_map, &where_, &mut caches, &mut errors);
            if let Some(p7_spec) = ctx_map
                .and_then(|c| c.get("only_one_bid"))
                .and_then(Value::as_object)
            {
                if let Some(id) = tid {
                    if let Some(caps) = P7_TASK_ID_RE.captures(id) {
                        let id_mode = caps.get(1).map(|m| m.as_str());
                        let id_year = caps.get(2).and_then(|m| m.as_str().parse::<i64>().ok());
                        let expected_mode = match p7_spec.get("audit_mode").and_then(Value::as_str)
                        {
                            Some("single_bidder") => Some("sb"),
                            Some("repeat_winner") => Some("rw"),
                            Some("both") => Some("bo"),
                            _ => None,
                        };
                        if expected_mode.is_some() && id_mode != expected_mode {
                            errors.push(format!(
                                "{where_}.id mode '{}' does not match payload.context.only_one_bid.audit_mode '{}' (expected '{}').",
                                id_mode.unwrap_or(""),
                                p7_spec.get("audit_mode").and_then(Value::as_str).unwrap_or(""),
                                expected_mode.unwrap_or("")
                            ));
                        }
                        if let (Some(iy), Some(sy)) =
                            (id_year, p7_spec.get("year").and_then(Value::as_i64))
                        {
                            if iy != sy {
                                errors.push(format!(
                                    "{where_}.id year '{iy}' does not match payload.context.only_one_bid.year {sy}."
                                ));
                            }
                        }
                    }
                }
                if let Some(ckey) = p7_spec
                    .get("case_key")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !seen_p7_case_keys.insert(ckey.to_string()) {
                        errors.push(format!(
                            "{where_}.payload.context.only_one_bid.case_key '{ckey}' is used twice."
                        ));
                    }
                }
            }
        }
        if code == Some(SOVEREIGN_LIES_METHODOLOGY) {
            validate_p8_context(
                ctx_map,
                payload_as_of_date,
                &where_,
                &mut caches,
                &mut errors,
            );
            if let Some(p8_spec) = ctx_map
                .and_then(|c| c.get("sovereign_lies"))
                .and_then(Value::as_object)
            {
                if let Some(id) = tid {
                    if let Some(caps) = P8_TASK_ID_RE.captures(id) {
                        let id_tier = caps.get(1).map(|m| m.as_str());
                        let jlevel = p8_spec.get("jurisdiction_level").and_then(Value::as_str);
                        if matches!(jlevel, Some("union" | "state" | "ut")) && id_tier != jlevel {
                            errors.push(format!(
                                "{where_}.id tier '{}' does not match payload.context.sovereign_lies.jurisdiction_level '{}'.",
                                id_tier.unwrap_or(""),
                                jlevel.unwrap_or("")
                            ));
                        }
                    }
                }
                if let Some(ckey) = p8_spec
                    .get("case_key")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !seen_p8_case_keys.insert(ckey.to_string()) {
                        errors.push(format!(
                            "{where_}.payload.context.sovereign_lies.case_key '{ckey}' is used twice."
                        ));
                    }
                }
                let sec_role = p8_spec
                    .get("secondary_role")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if !sec_role.is_empty() && is_null_or_empty_str(sec_url) {
                    errors.push(format!(
                        "{where_}.payload.secondary_url is required when payload.context.sovereign_lies.secondary_role is '{sec_role}'."
                    ));
                }
            }
        }
        if code == Some(AUDITING_GOVERNMENT_EXAMS_METHODOLOGY) {
            validate_p9_context(ctx_map, &where_, &mut caches, &mut errors);
            let ctx_sec_url = ctx_map.and_then(|c| c.get("secondary_url"));
            let effective_sec_url = if !is_null_or_empty_str(sec_url) {
                sec_url
            } else {
                ctx_sec_url
            };
            if let Some(p9_spec) = ctx_map
                .and_then(|c| c.get("auditing_government_exams"))
                .and_then(Value::as_object)
            {
                if let Some(id) = tid {
                    if let Some(caps) = P9_TASK_ID_RE.captures(id) {
                        let id_tier = caps.get(1).map(|m| m.as_str());
                        let jlevel = p9_spec.get("jurisdiction_level").and_then(Value::as_str);
                        if matches!(jlevel, Some("union" | "state" | "ut")) && id_tier != jlevel {
                            errors.push(format!(
                                "{where_}.id tier '{}' does not match payload.context.auditing_government_exams.jurisdiction_level '{}'.",
                                id_tier.unwrap_or(""),
                                jlevel.unwrap_or("")
                            ));
                        }
                    }
                }
                if let Some(ckey) = p9_spec
                    .get("case_key")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !seen_p9_case_keys.insert(ckey.to_string()) {
                        errors.push(format!(
                            "{where_}.payload.context.auditing_government_exams.case_key '{ckey}' is used twice."
                        ));
                    }
                }
                let sec_role = p9_spec
                    .get("secondary_role")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if !sec_role.is_empty() && is_null_or_empty_str(effective_sec_url) {
                    errors.push(format!(
                        "{where_}.payload.secondary_url is required when payload.context.auditing_government_exams.secondary_role is '{sec_role}'."
                    ));
                }
            }
        }
        if code == Some(INNOCENT_BUT_LOCKED_UP_METHODOLOGY) {
            validate_p10_context(ctx_map, &where_, &mut caches, &mut errors);
            if let Some(p10_spec) = ctx_map
                .and_then(|c| c.get("innocent_but_locked_up"))
                .and_then(Value::as_object)
            {
                if let Some(id) = tid {
                    if let Some(caps) = P10_TASK_ID_RE.captures(id) {
                        let id_portal = caps.get(1).map(|m| m.as_str());
                        let id_year = caps.get(2).and_then(|m| m.as_str().parse::<i64>().ok());
                        let pcat = p10_spec
                            .get("portal_category")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let expected_code = p10_portal_category_id_code(pcat);
                        if expected_code.is_some() && id_portal != expected_code {
                            errors.push(format!(
                                "{where_}.id portal code '{}' does not match payload.context.innocent_but_locked_up.portal_category '{pcat}' (expected '{}').",
                                id_portal.unwrap_or(""),
                                expected_code.unwrap_or("")
                            ));
                        }
                        let yr = p10_spec.get("year").and_then(Value::as_i64);
                        if let (Some(iy), Some(sy)) = (id_year, yr) {
                            if iy != sy {
                                errors.push(format!(
                                    "{where_}.id year '{iy}' does not match payload.context.innocent_but_locked_up.year {sy}."
                                ));
                            }
                        }
                    }
                }
                if let Some(ckey) = p10_spec
                    .get("case_key")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !seen_p10_case_keys.insert(ckey.to_string()) {
                        errors.push(format!(
                            "{where_}.payload.context.innocent_but_locked_up.case_key '{ckey}' is used twice."
                        ));
                    }
                }
                let sec_role = p10_spec
                    .get("secondary_role")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if !sec_role.is_empty() && is_null_or_empty_str(sec_url) {
                    errors.push(format!(
                        "{where_}.payload.secondary_url is required when payload.context.innocent_but_locked_up.secondary_role is '{sec_role}'."
                    ));
                }
            }
        }
    }

    // Neutral framing (BNS Sec 356) across all human-written text fields.
    let check_text = |where_label: &str, text: &str, errs: &mut Vec<String>| {
        for term in scan_terms_fast(text) {
            errs.push(format!(
                "{where_label} uses the accusatory term '{term}'. Describe what to check, not who to blame."
            ));
        }
    };
    for key in [
        "title",
        "summary",
        "authority",
        "jurisdiction",
        "frequency_basis",
    ] {
        if let Some(s) = data.get(key).and_then(Value::as_str) {
            check_text(key, s, &mut errors);
        }
    }
    for key in ["scope", "out_of_scope", "statutory_anchors"] {
        if let Some(arr) = data.get(key).and_then(Value::as_array) {
            let joined: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
            if !joined.is_empty() {
                check_text(key, &joined.join(" "), &mut errors);
            }
        } else if let Some(s) = data.get(key).and_then(Value::as_str) {
            check_text(key, s, &mut errors);
        }
    }
    if let Some(pb) = posted_by.and_then(Value::as_object) {
        if let Some(s) = pb.get("name").and_then(Value::as_str) {
            check_text("posted_by.name", s, &mut errors);
        }
        if let Some(s) = pb.get("handle").and_then(Value::as_str) {
            check_text("posted_by.handle", s, &mut errors);
        }
    }
    if let Some(sources) = sources_arr {
        for (i, src_val) in sources.iter().enumerate() {
            if let Some(src) = src_val.as_object() {
                for (sk, sv) in src {
                    if sk != "url" {
                        if let Some(s) = sv.as_str().filter(|s| !s.trim().is_empty()) {
                            let label = format!("sources[{i}].{sk}");
                            check_text(&label, s, &mut errors);
                        }
                    }
                }
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Ub1MatcherState {
        None,
        RootContext,
        InUnionBudget,
        InLinesArray,
        InLineObj,
        InRowsArray,
        InRowObj,
    }

    fn validate_url_like_ctx_value<'a>(
        key: &str,
        val: &'a Value,
        label: &str,
        caches: &mut ValidationCaches<'a>,
        errors: &mut Vec<String>,
    ) -> bool {
        let is_list = is_list_url_ctx_key(key);
        let allow_fragment = matches!(
            key,
            "source_landing_page"
                | "source_url"
                | "mirror_catalog_url"
                | "portal_url"
                | "record_url"
                | "landing_url"
                | "url"
        );
        let check_one = |item: &'a Value,
                         item_label: &str,
                         caches: &mut ValidationCaches<'a>,
                         errors: &mut Vec<String>|
         -> bool {
            let Some(u) = item.as_str() else {
                errors.push(format!("{item_label} must be a public https:// link."));
                return false;
            };
            if u.trim().is_empty() {
                return true;
            }
            if !caches.is_https_val(Some(item)) {
                errors.push(format!("{item_label} must be a public https:// link."));
                return false;
            }
            let mut ok = true;
            if let Some(clean_err) = validate_url_clean(u, allow_fragment) {
                errors.push(format!("{item_label} {clean_err}"));
                ok = false;
            }
            if let Some(gh_err) = caches.github_immutability(u) {
                errors.push(format!("{item_label} {gh_err}"));
                ok = false;
            }
            ok
        };
        if is_list {
            match val {
                Value::Null => true,
                Value::Array(arr) => {
                    let mut all_valid = true;
                    for (idx, it) in arr.iter().enumerate() {
                        if it.is_null() {
                            continue;
                        }
                        let item_label = format!("{label}[{idx}]");
                        if !check_one(it, &item_label, caches, errors) {
                            all_valid = false;
                        }
                    }
                    all_valid
                }
                _ => {
                    errors.push(format!("{label} must be a list of public https:// links."));
                    false
                }
            }
        } else {
            match val {
                Value::Null => true,
                Value::String(_) => check_one(val, label, caches, errors),
                _ => {
                    errors.push(format!("{label} must be a public https:// link."));
                    false
                }
            }
        }
    }

    fn scan_context_blobs<'a>(
        obj: &'a Value,
        prefix: &str,
        is_ub1_task: bool,
        ub_state: Ub1MatcherState,
        depth: usize,
        caches: &mut ValidationCaches<'a>,
        errors: &mut Vec<String>,
    ) {
        if depth > 24 {
            errors.push(format!(
                "{prefix} exceeds maximum allowed JSON nesting depth (24)."
            ));
            return;
        }
        match obj {
            Value::String(s) => {
                if !s.trim().is_empty() {
                    let terms: Vec<String> = caches.scan_terms_str(s.as_str()).to_vec();
                    for term in terms {
                        errors.push(format!(
                            "{prefix} uses the accusatory term '{term}'. Describe what to check, not who to blame."
                        ));
                    }
                }
            }
            Value::Object(map) => {
                for (ck, cv) in map {
                    let child_prefix = format!("{prefix}.{ck}");
                    if !ck.trim().is_empty() {
                        let key_terms: Vec<String> = caches.scan_terms_str(ck.as_str()).to_vec();
                        for term in key_terms {
                            errors.push(format!(
                                "{child_prefix} uses the accusatory term '{term}'. Describe what to check, not who to blame."
                            ));
                        }
                    }
                    if is_url_like_ctx_key(ck.as_str())
                        && validate_url_like_ctx_value(
                            ck.as_str(),
                            cv,
                            &child_prefix,
                            caches,
                            errors,
                        )
                    {
                        continue;
                    }
                    // Verbatim official printed Union Budget head names under
                    // payload.context.union_budget.lines[*].{estimates,actuals}[*].name
                    // (direct string values ONLY) must match MoF PDFs verbatim
                    // (e.g. "Losses due to Frauds", "International Corruption Hunters Alliance").
                    if is_ub1_task
                        && ub_state == Ub1MatcherState::InRowObj
                        && ck == "name"
                        && cv.is_string()
                    {
                        continue;
                    }
                    let next_ub_state = if !is_ub1_task {
                        Ub1MatcherState::None
                    } else {
                        match (ub_state, ck.as_str()) {
                            (Ub1MatcherState::RootContext, "union_budget") => {
                                Ub1MatcherState::InUnionBudget
                            }
                            (Ub1MatcherState::InUnionBudget, "lines") => {
                                Ub1MatcherState::InLinesArray
                            }
                            (Ub1MatcherState::InLineObj, "estimates" | "actuals") => {
                                Ub1MatcherState::InRowsArray
                            }
                            _ => Ub1MatcherState::None,
                        }
                    };
                    scan_context_blobs(
                        cv,
                        &child_prefix,
                        is_ub1_task,
                        next_ub_state,
                        depth + 1,
                        caches,
                        errors,
                    );
                }
            }
            Value::Array(arr) => {
                let elem_ub_state = if !is_ub1_task {
                    Ub1MatcherState::None
                } else {
                    match ub_state {
                        Ub1MatcherState::InLinesArray => Ub1MatcherState::InLineObj,
                        Ub1MatcherState::InRowsArray => Ub1MatcherState::InRowObj,
                        _ => Ub1MatcherState::None,
                    }
                };
                for (idx, item) in arr.iter().enumerate() {
                    let child_prefix = format!("{prefix}[{idx}]");
                    scan_context_blobs(
                        item,
                        &child_prefix,
                        is_ub1_task,
                        elem_ub_state,
                        depth + 1,
                        caches,
                        errors,
                    );
                }
            }
            _ => {}
        }
    }

    // Scan any extra top-level keys/fields (and extra keys on posted_by / sources) for BNS Sec 356 neutrality.
    if let Some(pb) = posted_by.and_then(Value::as_object) {
        for (pk, pv) in pb {
            if matches!(pk.as_str(), "name" | "handle") {
                continue;
            }
            if pk == "url" && (pv.is_null() || caches.is_https_val(Some(pv))) {
                continue;
            }
            let key_terms: Vec<String> = caches.scan_terms_str(pk.as_str()).to_vec();
            for term in key_terms {
                errors.push(format!(
                    "posted_by.{pk} uses the accusatory term '{term}'. Describe what to check, not who to blame."
                ));
            }
            let label = format!("posted_by.{pk}");
            scan_context_blobs(
                pv,
                &label,
                false,
                Ub1MatcherState::None,
                0,
                &mut caches,
                &mut errors,
            );
        }
    }
    if let Some(sources) = sources_arr {
        for (i, src_val) in sources.iter().enumerate() {
            if let Some(src) = src_val.as_object() {
                for (sk, sv) in src {
                    let key_terms: Vec<String> = caches.scan_terms_str(sk.as_str()).to_vec();
                    for term in key_terms {
                        errors.push(format!(
                            "sources[{i}].{sk} uses the accusatory term '{term}'. Describe what to check, not who to blame."
                        ));
                    }
                    if sk == "url" && (sv.is_null() || caches.is_https_val(Some(sv))) {
                        continue;
                    }
                    if !sv.is_string() {
                        let label = format!("sources[{i}].{sk}");
                        scan_context_blobs(
                            sv,
                            &label,
                            false,
                            Ub1MatcherState::None,
                            0,
                            &mut caches,
                            &mut errors,
                        );
                    }
                }
            }
        }
    }
    for (tk, tv) in data {
        if matches!(
            tk.as_str(),
            "title"
                | "summary"
                | "authority"
                | "jurisdiction"
                | "scope"
                | "out_of_scope"
                | "statutory_anchors"
                | "posted_by"
                | "sources"
                | "tasks"
                | "planned_tasks"
        ) {
            continue;
        }
        let key_terms: Vec<String> = caches.scan_terms_str(tk.as_str()).to_vec();
        for term in key_terms {
            errors.push(format!(
                "{tk} uses the accusatory term '{term}'. Describe what to check, not who to blame."
            ));
        }
        if tk == "enlisted_pr_url" && (tv.is_null() || caches.is_https_val(Some(tv))) {
            continue;
        }
        scan_context_blobs(
            tv,
            tk,
            false,
            Ub1MatcherState::None,
            0,
            &mut caches,
            &mut errors,
        );
    }

    for (i, task_val) in tasks.iter().enumerate() {
        if let Some(task) = task_val.as_object() {
            let proj_method = data.get("methodology_code").and_then(Value::as_str);
            let task_code = task
                .get("methodology_code")
                .and_then(Value::as_str)
                .or(proj_method);
            let is_ub1_task = task_code == Some(UNION_BUDGET_METHODOLOGY);
            for fk in [
                "id",
                "title",
                "instructions",
                "dataset_key",
                "estimate_basis",
            ] {
                if let Some(s) = task.get(fk).and_then(Value::as_str) {
                    let terms: Vec<String> = caches.scan_terms_str(s).to_vec();
                    for term in terms {
                        errors.push(format!(
                            "tasks[{i}].{fk} uses the accusatory term '{term}'. Describe what to check, not who to blame."
                        ));
                    }
                }
            }
            for (tk, tv) in task {
                if matches!(
                    tk.as_str(),
                    "title"
                        | "instructions"
                        | "dataset_key"
                        | "estimate_basis"
                        | "payload"
                        | "id"
                        | "type"
                        | "methodology_code"
                        | "financial_quantity_type"
                        | "estimated_tokens"
                ) {
                    continue;
                }
                let key_terms: Vec<String> = caches.scan_terms_str(tk.as_str()).to_vec();
                for term in key_terms {
                    errors.push(format!(
                        "tasks[{i}].{tk} uses the accusatory term '{term}'. Describe what to check, not who to blame."
                    ));
                }
                let label = format!("tasks[{i}].{tk}");
                scan_context_blobs(
                    tv,
                    &label,
                    false,
                    Ub1MatcherState::None,
                    0,
                    &mut caches,
                    &mut errors,
                );
            }
            if let Some(pl) = task.get("payload").and_then(Value::as_object) {
                for (pk, pv) in pl {
                    if pk == "context" {
                        continue;
                    }
                    let key_terms: Vec<String> = caches.scan_terms_str(pk.as_str()).to_vec();
                    for term in key_terms {
                        errors.push(format!(
                            "tasks[{i}].payload.{pk} uses the accusatory term '{term}'. Describe what to check, not who to blame."
                        ));
                    }
                    let label = format!("tasks[{i}].payload.{pk}");
                    if is_url_like_ctx_key(pk.as_str())
                        && validate_url_like_ctx_value(
                            pk.as_str(),
                            pv,
                            &label,
                            &mut caches,
                            &mut errors,
                        )
                    {
                        continue;
                    }
                    if matches!(pk.as_str(), "expected_sha256" | "secondary_expected_sha256")
                        && pv.as_str().is_some_and(|s| SHA256_RE.is_match(s))
                    {
                        continue;
                    }
                    scan_context_blobs(
                        pv,
                        &label,
                        false,
                        Ub1MatcherState::None,
                        0,
                        &mut caches,
                        &mut errors,
                    );
                }
                if let Some(ctx_val) = pl.get("context").filter(|v| v.is_object()) {
                    let prefix = format!("tasks[{i}].payload.context");
                    scan_context_blobs(
                        ctx_val,
                        &prefix,
                        is_ub1_task,
                        if is_ub1_task {
                            Ub1MatcherState::RootContext
                        } else {
                            Ub1MatcherState::None
                        },
                        0,
                        &mut caches,
                        &mut errors,
                    );
                }
            }
        }
    }

    for (i, item_val) in planned.iter().enumerate() {
        if let Some(item) = item_val.as_object() {
            for fk in ["title", "estimate_basis"] {
                if let Some(s) = item.get(fk).and_then(Value::as_str) {
                    let terms: Vec<String> = caches.scan_terms_str(s).to_vec();
                    for term in terms {
                        errors.push(format!(
                            "planned_tasks[{i}].{fk} uses the accusatory term '{term}'. Describe what to check, not who to blame."
                        ));
                    }
                }
            }
            for (pk, pv) in item {
                if matches!(
                    pk.as_str(),
                    "title" | "estimate_basis" | "type" | "estimated_tokens"
                ) {
                    continue;
                }
                let key_terms: Vec<String> = caches.scan_terms_str(pk.as_str()).to_vec();
                for term in key_terms {
                    errors.push(format!(
                        "planned_tasks[{i}].{pk} uses the accusatory term '{term}'. Describe what to check, not who to blame."
                    ));
                }
                let label = format!("planned_tasks[{i}].{pk}");
                scan_context_blobs(
                    pv,
                    &label,
                    false,
                    Ub1MatcherState::None,
                    0,
                    &mut caches,
                    &mut errors,
                );
            }
        }
    }

    // DPDP Act 2023 PII check across all fields (exempting only posted_by.url).
    let (has_pii, mut tags) = has_personal_data(data);
    if has_pii {
        tags.sort();
        tags.dedup();
        errors.push(format!(
            "Remove personal data from the project ({}).",
            tags.join(", ")
        ));
    }

    // Enforce strict VF-M09 (P10 contempt chronology) and VF-M10 (P9 delayed non-zero delay_days)
    // rules directly during standard manifest validation now that P9/P10 manifests are remediated.
    let proj_method = data.get("methodology_code").and_then(Value::as_str);
    if let Some(tasks) = data.get("tasks").and_then(Value::as_array) {
        for (i, task_val) in tasks.iter().enumerate() {
            let Some(task) = task_val.as_object() else {
                continue;
            };
            let code = task
                .get("methodology_code")
                .and_then(Value::as_str)
                .or(proj_method);
            let ctx = task
                .get("payload")
                .and_then(Value::as_object)
                .and_then(|p| p.get("context"))
                .and_then(Value::as_object);
            if code == Some(AUDITING_GOVERNMENT_EXAMS_METHODOLOGY) {
                if let Some(spec) = ctx
                    .and_then(|c| c.get("auditing_government_exams"))
                    .and_then(Value::as_object)
                {
                    let prefix = format!("tasks[{i}].payload.context.auditing_government_exams");
                    validate_p9_delayed_nonzero(spec, &prefix, &mut errors);
                }
            } else if code == Some(INNOCENT_BUT_LOCKED_UP_METHODOLOGY) {
                if let Some(spec) = ctx
                    .and_then(|c| c.get("innocent_but_locked_up"))
                    .and_then(Value::as_object)
                {
                    let prefix = format!("tasks[{i}].payload.context.innocent_but_locked_up");
                    validate_p10_contempt_chronology(spec, &prefix, &mut errors);
                }
            }
        }
    }

    errors
}

/// Strict project manifest validation including `VF-M09` (P10 contempt chronology) and `VF-M10`
/// (P9 `delayed` non-zero `delay_days`) rules (now enforced directly by [`validate_project`]).
pub fn validate_project_strict(value: &Value, filename_stem: Option<&str>) -> Vec<String> {
    validate_project(value, filename_stem)
}
