//! Outbound Desk Coordination Loop, Hub HTTP client, lease lifecycle, and autonomous watchdog runner.
//!
//! Implements the complete claim -> keepalive heartbeat -> audit/peer-verify -> submit/release loop
//! with streaming byte-capped Hub I/O, per-lease Linux `/proc/<pid>/stat` zombie/PID-reuse recovery,
//! strict fail-closed SHA-256 verification, complete metric-set verification, bounded daemon memory,
//! and graceful SIGINT/SIGTERM lease release.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDateTime, Utc};
use futures_util::{stream, StreamExt};
use parking_lot::Mutex;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use rand::Rng;
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE, USER_AGENT};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use thiserror::Error;
use tokio::sync::watch;
use url::Url;

use aiwatchdogs_connectors::loader::{load_dataset, LoadDatasetOptions};
use aiwatchdogs_connectors::ConnectorError;
use aiwatchdogs_core::metrics::metric_leaves;
use aiwatchdogs_core::models::{
    AuditLead, LoadedDataset, AUDIT_CONTEXT_FIELDS, METHODOLOGY_CONTEXT_OWNERS,
};
use aiwatchdogs_core::numbers::within_tolerance;
use aiwatchdogs_core::plain::render_plain_finding;
use aiwatchdogs_core::safety::{
    compute_sha256, contains_pii, lint_lead_neutrality, scan_forbidden_terms, scrub_pii,
    scrub_pii_in_value_with_tags, truncate_preserving_redaction_tokens,
    validate_safe_http_url_opts,
};
use aiwatchdogs_engines::build_canonical_fingerprint_context;
use aiwatchdogs_engines::gov_pages::observe_site;
use aiwatchdogs_engines::registry::{
    get_engine_script_hash, is_supported_methodology, list_engines, run_engine, ENGINE_VERSION,
};

#[cfg(unix)]
use crate::config::current_process_uid;
use crate::config::{
    atomic_write_text_0600, ensure_private_dir, find_saved_config_and_path,
    get_env_spend_ledger_path, get_spend_ledger_path, load_config, mask_token,
    normalize_hub_origin, open_file_read_nofollow, resolve_or_generate_instance_id,
    save_config_with_fallback, validate_hub_url_opts, AgentConfig, DEFAULT_PAID_MAX_TASKS,
};
use crate::providers::{
    enrich_finding_summary, is_paid_provider, parse_nonneg_int_strict,
    parse_retry_after_header_with_cap, sanitize_fallback_reason_code, try_resolve_provider_config,
    BudgetTracker, ProviderInfo,
};
use crate::reading::{automatic_reading_pages, run_llm_budget_extraction, ReadingError};

pub const CLI_USER_AGENT: &str = concat!("AIWatchdogs-India-AgentCLI/", env!("CARGO_PKG_VERSION"));
pub const MAX_HUB_RESPONSE_BYTES: usize = 5 * 1024 * 1024;
pub use aiwatchdogs_core::numbers::METRIC_TOLERANCE as MATH_TOLERANCE;

pub const CHECK_PASS: &str = "pass";
pub const CHECK_FAIL: &str = "fail";
pub const CHECK_UNRECORDED: &str = "unrecorded";

pub const MAX_RATE_LIMIT_WAITS: usize = 12;
pub const MAX_RATE_LIMIT_WAIT_SECONDS: f64 = 75.0;
pub const MAX_CLAIM_429_BACKOFFS: usize = 4;
pub const EMPTY_QUEUE_MAX_WAIT_SECONDS: f64 = 120.0;
pub const MAX_TRANSPORT_RETRIES: usize = 3;
pub const MAX_CONSECUTIVE_SOURCE_FAILURES: usize = 5;
pub const MAX_CONSECUTIVE_TASK_ERRORS: usize = 10;
pub const MAX_CONSECUTIVE_UNSUPPORTED_SKIPS: usize = 10;
pub const MAX_CONSECUTIVE_ABORTED_410: usize = 5;
pub const MAX_SUMMARY_RESULTS_RETAINED: usize = 200;
pub const MAX_COMPLETED_TASK_IDS_RETAINED: usize = 1000;
pub const KEEPALIVE_HEARTBEAT_TIMEOUT_SECONDS: f64 = 5.0;
pub const INTERRUPT_RELEASE_TIMEOUT_SECONDS: f64 = 5.0;
pub const SOURCE_FAILURE_BACKOFF_SECONDS: f64 = 1.0;
pub const LEASE_KEEPALIVE_INTERVAL_SECONDS: f64 = 60.0;
pub const MAX_WHISPER_CHARS: usize = 480;
/// Conservative serialized JSON body cap strictly below Hub's 576 KiB `/api/desk/submit` ceiling (`VB-M90`).
pub const MAX_HUB_SUBMIT_BODY_BYTES: usize = 560 * 1024;
pub const MAX_INLINE_RECORDS: usize = 5_000;
/// Cap total archival fallback combinations (`fallback_urls × secondary_fallback_urls`) per task
/// so untrusted/large fallback lists cannot trigger a Cartesian fetch storm (`CP-09`).
pub const MAX_FALLBACK_FETCH_ATTEMPTS: usize = 10;

const RETRYABLE_HUB_STATUS: &[u16] = &[502, 503, 504];
const SOURCE_FAILURE_REASONS: &[&str] =
    &["network_error", "policy_blocked", "source_http_forbidden"];

static SAFE_FINDING_ID_RE: OnceLock<Regex> = OnceLock::new();
static SAFE_HANDLE_RE: OnceLock<Regex> = OnceLock::new();
static SHA256_HEX_RE: OnceLock<Regex> = OnceLock::new();
static LEASE_SLUG_RE: OnceLock<Regex> = OnceLock::new();
static ANSI_ESCAPE_RE: OnceLock<Regex> = OnceLock::new();

fn ansi_escape_re() -> &'static Regex {
    ANSI_ESCAPE_RE.get_or_init(|| {
        Regex::new(r"\x1B(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\)|[@-Z\\-_])")
            .expect("valid ansi regex")
    })
}

/// Strip ANSI escape sequences and control characters, scrub DPDP PII, and clamp length safely
/// before printing or emitting untrusted Hub error bodies (`VB-L59`).
pub fn sanitize_error_body_for_display(raw: &str, max_chars: usize) -> String {
    if raw.is_empty() || max_chars == 0 {
        return String::new();
    }
    let no_ansi = ansi_escape_re().replace_all(raw, "");
    let cleaned: String = no_ansi
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let scrubbed = scrub_pii(&cleaned);
    truncate_preserving_redaction_tokens(&scrubbed, max_chars)
}

fn safe_finding_id_re() -> &'static Regex {
    SAFE_FINDING_ID_RE
        .get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{1,128}$").expect("valid finding id regex"))
}

fn safe_handle_re() -> &'static Regex {
    SAFE_HANDLE_RE
        .get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{1,39}$").expect("valid handle regex"))
}

fn sha256_hex_re() -> &'static Regex {
    SHA256_HEX_RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{64}$").expect("valid sha256 regex"))
}

fn lease_slug_re() -> &'static Regex {
    LEASE_SLUG_RE.get_or_init(|| Regex::new(r"[^a-zA-Z0-9._-]").expect("valid lease slug regex"))
}

/// Strict allowlist of task context keys forwarded to connectors and deterministic engines.
/// Security-sensitive keys (`allow_local_files`, `use_cache`, `secondary_path`, `secondary_records`,
/// `max_download_bytes`, `max_decompressed_bytes`, `max_compression_ratio`, `max_zip_members`,
/// `max_parse_rows`, `max_pdf_pages`, `max_pdf_chars`, `observed_sha256`, `digest_verified`,
/// `secondary_digest_verified`) are NEVER forwarded from remote task payloads.
pub const ALLOWED_TASK_CONTEXT_KEYS: &[&str] = &[
    "artifact_title",
    "as_of_date",
    "auditing_government_exams",
    "budget_lines",
    "canonical_url",
    "comparisons",
    "cross_check",
    "dataset_url",
    "discovery",
    "electoral_award_cutoff_inr",
    "escalation_cutoff_pct",
    "expected_sha256",
    "filter_buyer",
    "fiscal_year",
    "fiscal_year_end",
    "fiscal_year_start",
    "flag_re_equals_be",
    "hhi_threshold",
    "innocent_but_locked_up",
    "jurisdiction",
    "lower_ratio",
    "mad_cutoff",
    "major_contract_inr",
    "march_ceiling_pct",
    "max_leads",
    "max_rows",
    "median_ratio_cutoff",
    "methodology_code",
    "min_cluster_count",
    "min_disclosure_inr",
    "min_escalation_inr",
    "min_group_tenders",
    "min_impact_inr",
    "min_tender_estimate_inr",
    "min_tenders",
    "mirror_catalog_url",
    "mirror_name",
    "new_entity_days",
    "official_publisher",
    "one_road_two_bills",
    "one_teacher_five_grades",
    "only_one_bid",
    "pac_note_threshold_inr",
    "parliaments_to_do_list",
    "q4_ceiling_pct",
    "reading",
    "retrieval_url",
    "secondary_dataset_url",
    "secondary_document",
    "secondary_expected_sha256",
    "secondary_sha256",
    "secondary_url",
    "share_threshold",
    "short_window_days",
    "single_bid_share_threshold",
    "source_landing_page",
    "source_url",
    "sovereign_lies",
    "suggested_authority",
    "union_budget",
    "upper_ratio",
    "variance_ceiling_pct",
    "window_days",
];

pub const FORBIDDEN_CONTEXT_KEYS: &[&str] = &[
    "allow_local_files",
    "allowed_local_dir",
    "allow_private_urls",
    "require_https",
    "use_cache",
    "cache_dir",
    "secondary_path",
    "secondary_records",
    "observed_sha256",
    "secondary_observed_sha256",
    "observed_secondary_sha256",
    "digest_verified",
    "secondary_digest_verified",
    "max_download_bytes",
    "max_decompressed_bytes",
    "max_compression_ratio",
    "max_zip_members",
    "max_parse_rows",
    "max_pdf_pages",
    "max_pdf_chars",
];

pub const CRITICAL_SEMANTIC_METRIC_KEYS: &[&str] = &[
    "amount_type",
    "join_basis",
    "date_basis",
    "splitting_claim_supported",
    "thresholds_triggered",
    "hhi_triggered",
    "top_supplier_share_triggered",
    "narrow_spread_triggered",
    "exact_identifier_verified",
    "statutory_applicability_verified",
    "governing_instrument",
    "threshold_scope",
    "aggregate_level",
    "comparison_basis",
    "is_final_cost_overrun",
    "signal_category",
    "recorded_status",
    "followup_text_status",
    "verdict",
    "exemption_status",
    "single_bid_mechanism",
    "walkback_mechanism",
    "retroactive_impact",
    "scheme_category",
    "jurisdiction_level",
    "disruption_type",
    "disruption_reason_category",
    "authority_type",
    "exam_category",
    "students_took_exam_before_cancellation",
    "overrun_mechanism",
    "portal_category",
    "court_tier",
    "chain_status",
    "stage_1_acquittal_verified",
    "stage_2_continued_detention_verified",
    "stage_3_contempt_verified",
    "stage_4_release_verified",
    "release_verified",
];

pub const OR1_EXPOSURE_REFERENCE_KEYS: &[&str] = &[
    "exposure_reference_key",
    "exposure_reference_kind",
    "exposure_reference_section",
];

pub const RECORD_IDENTIFIER_KEYS: &[&str] = &[
    "line_key",
    "window_key",
    "state_key",
    "assurance_key",
    "assurance_ref",
    "case_key",
    "scheme_slug",
    "exam_slug",
    "acquittal_case_number",
    "contempt_case_number",
    "normalized_winner_key",
    "source_locator",
    "ocid",
    "tender_id",
    "para_number",
    "matched_csr_cin",
    "cin",
    "work_id",
    "package_id",
];

#[derive(Debug, Error)]
pub enum HubError {
    #[error("Invalid Hub configuration: {0}")]
    Config(String),
    #[error("Hub HTTP {status}: {detail}")]
    HttpStatus {
        status: u16,
        url: String,
        detail: String,
        retry_after: Option<f64>,
        is_lease_cap: bool,
        raw_body: String,
    },
    #[error("Hub transport error: {0}")]
    Transport(String),
    #[error("Hub response exceeded maximum size limit ({0} bytes)")]
    ResponseTooLarge(usize),
    #[error("Invalid Hub response: {0}")]
    InvalidResponse(String),
    #[error("Keepalive stopped")]
    Stopped,
}

#[derive(Debug, Error)]
pub enum TaskExecError {
    #[error("{0}")]
    UnsupportedMethodology(String),
    #[error("{0}")]
    RulesetMismatch(String),
    #[error("{0}")]
    DigestMismatch(String),
    #[error("{0}")]
    UnevaluableSource(String),
    #[error("{0}")]
    BudgetExhausted(String),
    #[error("{0}")]
    ProviderTransient(String),
    #[error("{0}")]
    ReadingVerificationFailed(String),
    #[error("{0}")]
    LeaseLost(String),
    #[error("{0}")]
    SourceForbidden(String),
    #[error("{0}")]
    PolicyBlocked(String),
    #[error("{0}")]
    NetworkError(String),
    #[error("{0}")]
    Hub(#[from] HubError),
    #[error("{0}")]
    Execution(String),
    #[error("Task execution interrupted by shutdown signal")]
    Cancelled,
}

/// Captured submission or release emitted when running in protocol-exec mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProtocolCapture {
    Submit {
        outcome: String,
        artifact: Map<String, Value>,
        usage: Option<Value>,
    },
    Release {
        reason: String,
        notes: String,
    },
}

pub type EventCallback = Arc<dyn Fn(&str, &Value) + Send + Sync>;

pub type CustomDatasetLoader = Arc<
    dyn Fn(
            Map<String, Value>,
            Option<String>,
            Option<String>,
            Option<String>,
            bool,
        ) -> Pin<Box<dyn Future<Output = Result<LoadedDataset, ConnectorError>> + Send>>
        + Send
        + Sync,
>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummary {
    pub handle: String,
    pub hub_url: String,
    pub profile_url: String,
    pub tasks_claimed: usize,
    pub tasks_completed: usize,
    pub findings_submitted: usize,
    pub cleared_submitted: usize,
    pub verifications_submitted: usize,
    pub aborted_410: usize,
    pub errors: usize,
    pub unreleased_leases: Vec<String>,
    pub roles: BTreeMap<String, usize>,
    pub stopped_reason: String,
    pub session_spent_usd: f64,
    pub budget: Value,
    pub results: Vec<Value>,
    pub results_truncated: usize,
    pub completed_task_ids: Vec<String>,
}

impl RunSummary {
    pub fn new(handle: &str, hub_url: &str, profile_url: &str) -> Self {
        Self {
            handle: handle.to_string(),
            hub_url: hub_url.to_string(),
            profile_url: profile_url.to_string(),
            tasks_claimed: 0,
            tasks_completed: 0,
            findings_submitted: 0,
            cleared_submitted: 0,
            verifications_submitted: 0,
            aborted_410: 0,
            errors: 0,
            unreleased_leases: Vec::new(),
            roles: BTreeMap::new(),
            stopped_reason: String::new(),
            session_spent_usd: 0.0,
            budget: json!({}),
            results: Vec::new(),
            results_truncated: 0,
            completed_task_ids: Vec::new(),
        }
    }
}

/// The current hub returns IDs. Older versions may just return a count,
/// a list of created objects, or an acknowledgement without a count.
fn confirmed_finding_count(result: &Value) -> usize {
    let response = &result["response"];
    if let Some(ids) = response.get("finding_ids").and_then(Value::as_array) {
        return ids
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .collect::<BTreeSet<_>>()
            .len();
    }
    if let (Some(count), false) = parse_nonneg_int_strict(response.get("findings_created")) {
        return usize::try_from(count).unwrap_or(usize::MAX);
    }
    response
        .get("findings")
        .and_then(Value::as_array)
        .or_else(|| result.get("findings").and_then(Value::as_array))
        .map_or(1, Vec::len)
}

#[derive(Default)]
struct FailureStreaks {
    source: usize,
    gone: usize,
    unsupported: usize,
    failed: usize,
}

impl FailureStreaks {
    fn record(&mut self, status: &str, reason: &str) {
        fn count(previous: usize, matches: bool) -> usize {
            if matches {
                previous.saturating_add(1)
            } else {
                0
            }
        }
        let unsupported = status == "released" && reason == "unsupported_task_type";
        self.source = count(
            self.source,
            status == "error" && SOURCE_FAILURE_REASONS.contains(&reason),
        );
        self.gone = count(self.gone, status == "aborted_410");
        self.unsupported = count(self.unsupported, unsupported);
        // Mixed failures must still hit the general retry limit, even when
        // every consecutive run of a specific failure is short.
        self.failed = count(
            self.failed,
            matches!(status, "error" | "aborted_410") || unsupported,
        );
    }
}

/// Return the sorted list of methodology codes this CLI build can execute.
pub fn supported_methodology_codes(
    include_website: bool,
    include_reading: bool,
    include_swarm: bool,
) -> Vec<String> {
    let mut set: BTreeSet<String> = list_engines()
        .into_iter()
        .filter(|e| is_supported_methodology(&e.code))
        .map(|e| e.code)
        .collect();
    if include_website {
        set.insert("W1".to_string());
    }
    if include_reading {
        set.insert("R1".to_string());
    }
    if include_swarm {
        set.insert("S1".to_string());
        set.insert("X1".to_string());
    }
    set.into_iter().collect()
}

/// Ruleset version map advertised at claim time for deterministic engines.
pub fn methodology_rulesets() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for info in list_engines() {
        if is_supported_methodology(&info.code) {
            map.insert(info.code, info.ruleset_version);
        }
    }
    map
}

fn local_ruleset_version(code: &str) -> Option<String> {
    let norm = code.trim().to_ascii_uppercase();
    list_engines()
        .into_iter()
        .find(|e| e.code == norm && is_supported_methodology(&e.code))
        .map(|e| e.ruleset_version)
}

/// Describe an explicit engine/ruleset/script_hash conflict between a finding and this CLI build.
pub fn finding_version_mismatch(
    finding: &Map<String, Value>,
    methodology_code: &str,
) -> Option<String> {
    finding_version_mismatch_with_context(finding, methodology_code, None)
}

// The API can repeat these bindings in the finding, provenance and agent
// trace. All nonblank values must agree before a worker can vote.
struct FindingVersions<'a> {
    engine: &'a str,
    ruleset: &'a str,
    script_hash: &'a str,
}

impl<'a> FindingVersions<'a> {
    fn read(finding: &'a Map<String, Value>) -> Result<Self, String> {
        let sources = [
            Some(finding),
            finding.get("provenance").and_then(Value::as_object),
            finding.get("agent_trace").and_then(Value::as_object),
        ];
        let read = |keys: &[&str]| -> Result<&'a str, String> {
            let mut result = "";
            for source in sources.iter().flatten() {
                for &key in keys {
                    let Some(value) = source.get(key).filter(|v| !v.is_null()) else {
                        continue;
                    };
                    let Some(text) = value.as_str().map(str::trim) else {
                        return Err(format!("invalid {key} binding"));
                    };
                    if text.is_empty() {
                        continue;
                    }
                    if !result.is_empty() && !text.eq_ignore_ascii_case(result) {
                        return Err(format!("conflicting {} bindings", keys[0]));
                    }
                    result = text;
                }
            }
            Ok(result)
        };
        Ok(Self {
            engine: read(&["engine_version"])?,
            ruleset: read(&["ruleset_version"])?,
            script_hash: read(&["script_hash", "verifier_script_hash"])?,
        })
    }

    fn mismatch(&self, local_ruleset: &str) -> Option<String> {
        if !self.ruleset.is_empty() && !self.ruleset.eq_ignore_ascii_case(local_ruleset) {
            return Some(format!(
                "a different ruleset (this CLI runs '{local_ruleset}')"
            ));
        }
        if !self.engine.is_empty() && !self.engine.eq_ignore_ascii_case(ENGINE_VERSION) {
            return Some(format!(
                "a different engine (this CLI runs '{ENGINE_VERSION}')"
            ));
        }
        None
    }
}

/// Compare supplied versions before dataset loading. The local hash also
/// needs the reconstructed task context, so compare that later.
fn finding_engine_or_ruleset_mismatch(
    finding: &Map<String, Value>,
    methodology_code: &str,
) -> Option<String> {
    let local_ruleset = local_ruleset_version(methodology_code)?;
    match FindingVersions::read(finding) {
        Ok(bindings) => bindings.mismatch(&local_ruleset),
        Err(reason) => Some(reason),
    }
}

/// Describe an explicit engine/ruleset/script_hash conflict between a finding and this CLI build
/// for the given deterministic engine task context.
pub fn finding_version_mismatch_with_context(
    finding: &Map<String, Value>,
    methodology_code: &str,
    task_context: Option<&Map<String, Value>>,
) -> Option<String> {
    let local_ruleset = local_ruleset_version(methodology_code)?;
    let bindings = match FindingVersions::read(finding) {
        Ok(bindings) => bindings,
        Err(reason) => return Some(reason),
    };
    if let Some(conflict) = bindings.mismatch(&local_ruleset) {
        return Some(conflict);
    }
    if !bindings.script_hash.is_empty() {
        let empty_ctx = Map::new();
        let ctx_ref = task_context.unwrap_or(&empty_ctx);
        let norm_code = methodology_code.trim().to_ascii_uppercase();
        let Ok(local_hash) = get_engine_script_hash(&norm_code, ctx_ref) else {
            return Some("an unverifiable script_hash for the supplied task context".into());
        };
        if !bindings.script_hash.eq_ignore_ascii_case(&local_hash) {
            let local_short: String = local_hash.chars().take(12).collect();
            return Some(format!(
                "a different script_hash (this CLI runs '{local_short}')"
            ));
        }
    }
    None
}

/// Scrub PII, enforce BNS neutrality, and clamp whisper text safely under the Hub's 500-char ceiling.
pub fn sanitize_whisper(raw: Option<&str>, fallback: &str, max_len: usize) -> String {
    let collapsed: String = raw
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.is_empty() {
        return String::new();
    }
    let mut scrubbed = scrub_pii(&collapsed);
    if !scan_forbidden_terms(&scrubbed).is_empty() {
        let fb_collapsed = fallback.split_whitespace().collect::<Vec<_>>().join(" ");
        let fb_clean = scrub_pii(&fb_collapsed);
        if !fb_clean.is_empty() && scan_forbidden_terms(&fb_clean).is_empty() {
            scrubbed = fb_clean;
        } else {
            scrubbed = "Completed deterministic public-record audit step.".to_string();
        }
    }
    if max_len == 0 {
        return String::new();
    }
    if scrubbed.chars().count() > max_len {
        if max_len <= 3 {
            return scrubbed.chars().take(max_len).collect();
        }
        let limit = max_len - 3;
        let mut trimmed = truncate_preserving_redaction_tokens(&scrubbed, limit);
        trimmed = trimmed.trim_end().to_string();
        if let Some(pos) = trimmed.rfind(' ') {
            let prefix_chars = trimmed[..pos].chars().count();
            if prefix_chars > limit.saturating_sub(60) {
                trimmed = trimmed[..pos]
                    .trim_end_matches([' ', ',', ';', ':', '-'])
                    .to_string();
            }
        }
        scrubbed = format!("{trimmed}...");
    }
    scrubbed
}

fn severity_rank(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn is_http_url(reference: &str) -> bool {
    let low = reference.trim().to_ascii_lowercase();
    low.starts_with("http://") || low.starts_with("https://")
}

pub fn source_host(target_ref: Option<&str>) -> String {
    let raw = target_ref.unwrap_or("").trim();
    if let Ok(parsed) = Url::parse(raw) {
        if let Some(host) = parsed.host_str() {
            if !host.is_empty() {
                return host.to_string();
            }
        }
    }
    "public source".to_string()
}

pub fn role_of(lease: &Value) -> String {
    if let Some(role_name) = lease
        .get("role")
        .and_then(|r| r.get("name"))
        .and_then(Value::as_str)
    {
        if matches!(role_name, "auditor" | "peer_verifier" | "adjudicator") {
            return role_name.to_string();
        }
    }
    if let Some(task) = lease.get("task").and_then(Value::as_object) {
        let ttype = task
            .get("task_type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if ttype == "peer_verify" {
            let rev = task
                .get("payload")
                .and_then(|p| p.get("review_type"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if rev == "adjudication" {
                return "adjudicator".to_string();
            }
            return "peer_verifier".to_string();
        }
    }
    "auditor".to_string()
}

fn is_finite_number(val: Option<&Value>) -> Option<f64> {
    match val {
        Some(Value::Number(n)) => n.as_f64().filter(|f| f.is_finite()),
        _ => None,
    }
}

fn norm_exact(val: Option<&Value>) -> String {
    let raw = match val {
        None | Some(Value::Null) => return String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Object(m)) if m.is_empty() => return String::new(),
        Some(Value::Array(a)) if a.is_empty() => return String::new(),
        Some(other) => other.to_string(),
    };
    raw.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn norm_str_exact(val: &str) -> String {
    val.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// Read Linux `/proc/<pid>/stat` returning `(state_char, start_time_ticks)`.
pub fn read_proc_stat(pid: u32) -> Option<(char, Option<u64>)> {
    if !cfg!(target_os = "linux") || pid == 0 {
        return None;
    }
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = raw.rfind(')')?;
    let rest = raw.get(rparen + 2..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // Field 3 is index 0 after ')'; field 22 (starttime) is index 19 (18 steps after index 0).
    let start_time = fields.nth(18).and_then(|s| s.parse::<u64>().ok());
    Some((state, start_time))
}

pub fn pid_start_time(pid: u32) -> Option<u64> {
    read_proc_stat(pid).and_then(|(_, st)| st)
}

/// Return `true` when `expires_at` is missing, unparsable, or in the past (fail-safe).
///
/// Accepts RFC 3339 timestamps as well as ISO/SQLite UTC timestamps without timezone suffix.
/// Any missing, empty, or malformed timestamp is treated as expired so stale/corrupt lease
/// notes never block recovery indefinitely.
pub fn is_expired_iso(expires_at: Option<&str>) -> bool {
    let raw = match expires_at {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => return true,
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return dt.with_timezone(&Utc) <= Utc::now();
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(raw, fmt) {
            return ndt.and_utc() <= Utc::now();
        }
    }
    true
}

#[cfg(unix)]
#[allow(dead_code)]
fn pid_is_alive_via_kill_probe(pid: u32, expires_at: Option<&str>) -> bool {
    if is_expired_iso(expires_at) {
        return false;
    }
    let mut cmd = std::process::Command::new("kill");
    cmd.args(["-0", &pid.to_string()]);
    crate::identity::run_command_with_timeout(cmd, Duration::from_secs(2), false)
        .is_some_and(|(status, _, _)| status.success())
}

/// Pure-Rust `#![forbid(unsafe_code)]` local process liveness check guarding against
/// zombies (`/proc/<pid>/stat` state `Z`/`X`/`x`), PID reuse (`starttime` mismatch),
/// missing `start_time` / expiry on Linux and non-Linux hosts, and cross-UID PID reuse.
pub fn pid_is_alive(pid: u32, expected_start_time: Option<u64>, expires_at: Option<&str>) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        if let Some(exp) = expected_start_time {
            if let Some(own) = pid_start_time(pid) {
                if own != exp {
                    return false;
                }
            }
        }
        return true;
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        let Ok(meta) = fs::metadata(&proc_dir) else {
            return false;
        };
        let self_uid = current_process_uid();
        let same_uid = self_uid.is_some_and(|u| u == meta.uid());
        let stat_info = read_proc_stat(pid);

        if !same_uid {
            // CL-24: A process owned by a different OS UID (or unverifiable UID) can never be
            // a live sibling holding this user's private lease note; treat recycled PID as dead.
            return false;
        }

        let Some((state, actual_start)) = stat_info else {
            return false;
        };
        if matches!(state, 'Z' | 'X' | 'x') {
            return false;
        }
        match (expected_start_time, actual_start) {
            (Some(exp), Some(act)) => act == exp,
            // Without a verified start_time match, we cannot rule out PID reuse:
            // require a valid unexpired lease timestamp (fail-safe).
            _ => !is_expired_iso(expires_at),
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = expected_start_time;
        pid_is_alive_via_kill_probe(pid, expires_at)
    }

    #[cfg(not(unix))]
    {
        let _ = expected_start_time;
        !is_expired_iso(expires_at)
    }
}

fn lease_note_matches(note: &Map<String, Value>, hub: &str, handle: &str) -> bool {
    note.get("hub").and_then(Value::as_str) == Some(hub)
        && note.get("handle").and_then(Value::as_str) == Some(handle)
}

fn lease_owner_is_alive(note: &Map<String, Value>) -> bool {
    let Some(pid_u64) = note.get("pid").and_then(Value::as_u64) else {
        return false;
    };
    let Ok(pid) = u32::try_from(pid_u64) else {
        return false;
    };
    if pid == 0 {
        return false;
    }
    let exp_st = note.get("start_time").and_then(Value::as_u64);
    let exp_at = note
        .get("expires_at")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    pid_is_alive(pid, exp_st, exp_at)
}

fn resolve_dataset_ref(reference: &str, allow_local_files: bool) -> String {
    let cleaned = reference.trim();
    if is_http_url(cleaned) || !allow_local_files {
        return cleaned.to_string();
    }
    let direct = Path::new(cleaned);
    if direct.exists() {
        return direct.to_string_lossy().to_string();
    }
    cleaned.to_string()
}

pub fn extract_target_ref(
    payload: &Map<String, Value>,
    allow_local_files: bool,
    allow_finding_fallback: bool,
) -> Option<String> {
    const TOP_KEYS: &[&str] = &[
        "retrieval_url",
        "dataset_url",
        "dataset_path",
        "canonical_url",
        "file_path",
        "artifact_path",
        "source_ref",
        "url",
        "source_url",
        "path",
    ];
    for key in TOP_KEYS {
        if let Some(val) = payload.get(*key).and_then(Value::as_str) {
            if !val.trim().is_empty() {
                return Some(resolve_dataset_ref(val, allow_local_files));
            }
        }
    }

    const NESTED_KEYS: &[&str] = &[
        "retrieval_url",
        "dataset_url",
        "canonical_url",
        "source_ref",
        "file_path",
        "dataset_path",
        "url",
        "path",
    ];
    for container_key in ["context", "provenance", "artifact"] {
        if let Some(nested) = payload.get(container_key).and_then(Value::as_object) {
            for key in NESTED_KEYS {
                if let Some(val) = nested.get(*key).and_then(Value::as_str) {
                    if !val.trim().is_empty() {
                        return Some(resolve_dataset_ref(val, allow_local_files));
                    }
                }
            }
        }
    }

    if !allow_finding_fallback {
        return None;
    }

    // Prefer explicit artifact/PDF retrieval keys across finding, provenance, agent_trace, and
    // citations BEFORE falling back to generic `source_url`/`url` (which often holds a publisher
    // HTML landing page rather than the checksummed PDF/CSV artifact).
    if let Some(finding) = payload.get("finding").and_then(Value::as_object) {
        const EXPLICIT_ARTIFACT_KEYS: &[&str] = &[
            "retrieval_url",
            "dataset_url",
            "canonical_url",
            "dataset_path",
            "source_ref",
            "artifact_path",
            "file_path",
        ];
        for key in EXPLICIT_ARTIFACT_KEYS {
            if let Some(val) = finding.get(*key).and_then(Value::as_str) {
                if !val.trim().is_empty() {
                    return Some(resolve_dataset_ref(val, allow_local_files));
                }
            }
        }
        if let Some(prov) = finding.get("provenance").and_then(Value::as_object) {
            for key in EXPLICIT_ARTIFACT_KEYS {
                if let Some(val) = prov.get(*key).and_then(Value::as_str) {
                    if !val.trim().is_empty() {
                        return Some(resolve_dataset_ref(val, allow_local_files));
                    }
                }
            }
        }
        if let Some(trace) = finding.get("agent_trace").and_then(Value::as_object) {
            for key in EXPLICIT_ARTIFACT_KEYS {
                if let Some(val) = trace.get(*key).and_then(Value::as_str) {
                    if !val.trim().is_empty() {
                        return Some(resolve_dataset_ref(val, allow_local_files));
                    }
                }
            }
        }
        if let Some(cits) = finding.get("citations").and_then(Value::as_array) {
            for cit in cits {
                if let Some(obj) = cit.as_object() {
                    for key in EXPLICIT_ARTIFACT_KEYS {
                        if let Some(val) = obj.get(*key).and_then(Value::as_str) {
                            if !val.trim().is_empty() {
                                return Some(resolve_dataset_ref(val, allow_local_files));
                            }
                        }
                    }
                }
            }
            // Prefer a citation carrying a sha256 pin (i.e. primary document artifact) over a
            // top-level finding `source_url` landing page.
            for cit in cits {
                if let Some(obj) = cit.as_object() {
                    let has_sha = obj
                        .get("source_sha256")
                        .or_else(|| obj.get("sha256"))
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    if has_sha {
                        for key in ["source_url", "url"] {
                            if let Some(val) = obj.get(key).and_then(Value::as_str) {
                                if !val.trim().is_empty() {
                                    return Some(resolve_dataset_ref(val, allow_local_files));
                                }
                            }
                        }
                    }
                }
            }
        }
        for key in ["source_url", "url"] {
            if let Some(val) = finding.get(key).and_then(Value::as_str) {
                if !val.trim().is_empty() {
                    return Some(resolve_dataset_ref(val, allow_local_files));
                }
            }
        }
        if let Some(cits) = finding.get("citations").and_then(Value::as_array) {
            for cit in cits {
                if let Some(obj) = cit.as_object() {
                    for key in ["source_url", "url"] {
                        if let Some(val) = obj.get(key).and_then(Value::as_str) {
                            if !val.trim().is_empty() {
                                return Some(resolve_dataset_ref(val, allow_local_files));
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

pub fn extract_secondary_url(
    payload: &Map<String, Value>,
    allow_local_files: bool,
    allow_finding_fallback: bool,
) -> Option<String> {
    let ctx = payload.get("context").and_then(Value::as_object);
    let prov = payload.get("provenance").and_then(Value::as_object);
    let mut candidates: Vec<Option<&str>> = vec![
        payload.get("secondary_url").and_then(Value::as_str),
        payload.get("secondary_dataset_url").and_then(Value::as_str),
        ctx.and_then(|c| c.get("secondary_url"))
            .and_then(Value::as_str),
        ctx.and_then(|c| c.get("secondary_dataset_url"))
            .and_then(Value::as_str),
        prov.and_then(|p| p.get("secondary_url"))
            .and_then(Value::as_str),
    ];
    if allow_finding_fallback {
        if let Some(finding) = payload.get("finding").and_then(Value::as_object) {
            candidates.push(finding.get("secondary_url").and_then(Value::as_str));
            if let Some(f_prov) = finding.get("provenance").and_then(Value::as_object) {
                candidates.push(f_prov.get("secondary_url").and_then(Value::as_str));
            }
            if let Some(trace) = finding.get("agent_trace").and_then(Value::as_object) {
                candidates.push(trace.get("secondary_url").and_then(Value::as_str));
            }
            if let Some(cits) = finding.get("citations").and_then(Value::as_array) {
                for cit in cits {
                    if let Some(obj) = cit.as_object() {
                        candidates.push(obj.get("secondary_url").and_then(Value::as_str));
                    }
                }
            }
        }
    }
    for cand in candidates.into_iter().flatten() {
        if !cand.trim().is_empty() {
            return Some(resolve_dataset_ref(cand, allow_local_files));
        }
    }
    None
}

pub fn extract_expected_sha256(
    payload: &Map<String, Value>,
    finding: Option<&Map<String, Value>>,
) -> String {
    let ctx = payload.get("context").and_then(Value::as_object);
    let f_obj = finding.or_else(|| payload.get("finding").and_then(Value::as_object));
    let f_prov = f_obj
        .and_then(|f| f.get("provenance"))
        .and_then(Value::as_object);
    let f_trace = f_obj
        .and_then(|f| f.get("agent_trace"))
        .and_then(Value::as_object);

    let mut candidates: Vec<Option<&str>> = vec![
        payload.get("expected_sha256").and_then(Value::as_str),
        ctx.and_then(|c| c.get("expected_sha256"))
            .and_then(Value::as_str),
        payload.get("artifact_sha256").and_then(Value::as_str),
        f_obj
            .and_then(|f| f.get("expected_sha256"))
            .and_then(Value::as_str),
        f_obj
            .and_then(|f| f.get("artifact_sha256"))
            .and_then(Value::as_str),
        f_prov.and_then(|p| p.get("sha256")).and_then(Value::as_str),
        f_prov
            .and_then(|p| p.get("observed_sha256"))
            .and_then(Value::as_str),
        f_trace
            .and_then(|t| t.get("artifact_sha256"))
            .and_then(Value::as_str),
    ];
    if let Some(cits) = f_obj
        .and_then(|f| f.get("citations"))
        .and_then(Value::as_array)
    {
        for cit in cits {
            if let Some(obj) = cit.as_object() {
                candidates.push(obj.get("sha256").and_then(Value::as_str));
                candidates.push(obj.get("source_sha256").and_then(Value::as_str));
            }
        }
    }
    for cand in candidates.into_iter().flatten() {
        let trimmed = cand.trim();
        if !trimmed.is_empty() {
            return trimmed.to_ascii_lowercase();
        }
    }
    String::new()
}

pub fn extract_expected_secondary_sha256(
    payload: &Map<String, Value>,
    finding: Option<&Map<String, Value>>,
) -> String {
    let ctx = payload.get("context").and_then(Value::as_object);
    let f_obj = finding.or_else(|| payload.get("finding").and_then(Value::as_object));
    let f_prov = f_obj
        .and_then(|f| f.get("provenance"))
        .and_then(Value::as_object);
    let f_trace = f_obj
        .and_then(|f| f.get("agent_trace"))
        .and_then(Value::as_object);

    let mut candidates: Vec<Option<&str>> = vec![
        payload
            .get("secondary_expected_sha256")
            .and_then(Value::as_str),
        payload.get("secondary_sha256").and_then(Value::as_str),
        ctx.and_then(|c| c.get("secondary_expected_sha256"))
            .and_then(Value::as_str),
        ctx.and_then(|c| c.get("secondary_sha256"))
            .and_then(Value::as_str),
        f_obj
            .and_then(|f| f.get("secondary_expected_sha256"))
            .and_then(Value::as_str),
        f_obj
            .and_then(|f| f.get("secondary_sha256"))
            .and_then(Value::as_str),
        f_prov
            .and_then(|p| p.get("secondary_sha256"))
            .and_then(Value::as_str),
        f_trace
            .and_then(|t| t.get("secondary_sha256"))
            .and_then(Value::as_str),
    ];
    if let Some(cits) = f_obj
        .and_then(|f| f.get("citations"))
        .and_then(Value::as_array)
    {
        for cit in cits {
            if let Some(obj) = cit.as_object() {
                candidates.push(obj.get("secondary_sha256").and_then(Value::as_str));
            }
        }
    }
    for cand in candidates.into_iter().flatten() {
        let trimmed = cand.trim();
        if !trimmed.is_empty() {
            return trimmed.to_ascii_lowercase();
        }
    }
    String::new()
}

pub fn extract_observed_secondary_sha256(dataset: &LoadedDataset) -> String {
    if let Some(ref s) = dataset.secondary_sha256 {
        let t = s.trim();
        if !t.is_empty() {
            return t.to_ascii_lowercase();
        }
    }
    if let Some(sec_prov) = dataset
        .secondary_provenance
        .as_ref()
        .and_then(Value::as_object)
    {
        for key in ["observed_sha256", "sha256"] {
            if let Some(val) = sec_prov.get(key).and_then(Value::as_str) {
                let t = val.trim();
                if !t.is_empty() {
                    return t.to_ascii_lowercase();
                }
            }
        }
    }
    if let Some(val) = dataset
        .provenance
        .get("secondary_sha256")
        .and_then(Value::as_str)
    {
        let t = val.trim();
        if !t.is_empty() {
            return t.to_ascii_lowercase();
        }
    }
    for rec in dataset.records.iter().take(25) {
        for key in ["secondary_sha256", "csr_source_sha256"] {
            if let Some(val) = rec.get(key).and_then(Value::as_str) {
                let t = val.trim();
                if !t.is_empty() {
                    return t.to_ascii_lowercase();
                }
            }
        }
    }
    String::new()
}

/// Keep the worker's IST cutoff on the same reporting date used for replay.
fn parse_valid_non_future_as_of_date_at(raw: &str, now: DateTime<Utc>) -> Option<String> {
    let parsed = aiwatchdogs_engines::parse_reporting_date(raw)?;
    let ist = chrono::FixedOffset::east_opt(5 * 3600 + 30 * 60).expect("valid IST offset");
    let today_ist = now.with_timezone(&ist).date_naive();
    (parsed <= today_ist).then(|| parsed.to_string())
}

fn parse_valid_non_future_as_of_date(raw: &str) -> Option<String> {
    parse_valid_non_future_as_of_date_at(raw, Utc::now())
}

pub fn extract_as_of_date(
    payload: &Map<String, Value>,
    finding: Option<&Map<String, Value>>,
    default_today_utc: bool,
) -> Option<String> {
    let f_obj = finding.or_else(|| payload.get("finding").and_then(Value::as_object));
    let f_trace = f_obj
        .and_then(|f| f.get("agent_trace"))
        .and_then(Value::as_object);
    let f_metrics = f_obj
        .and_then(|f| f.get("anomaly_metrics"))
        .and_then(Value::as_object);

    // VB-H45: Server-pinned task payload dates strictly take precedence over untrusted finding fields,
    // and any invalid or future date beyond UTC today is rejected.
    let finding_dates = [f_obj, f_trace, f_metrics]
        .into_iter()
        .flatten()
        .filter_map(|obj| obj.get("as_of_date"));
    if let Some(valid) = aiwatchdogs_engines::task_reporting_dates(payload)
        .chain(finding_dates)
        .filter_map(Value::as_str)
        .find_map(parse_valid_non_future_as_of_date)
    {
        return Some(valid);
    }
    if default_today_utc {
        return Some(Utc::now().format("%Y-%m-%d").to_string());
    }
    None
}

/// Strip methodology-specific context blocks that do not belong to `methodology_code` (`CP-11`).
pub fn filter_context_for_methodology(ctx: &mut Map<String, Value>, methodology_code: &str) {
    let norm = methodology_code.trim().to_ascii_uppercase();
    if norm.is_empty() {
        return;
    }
    for &(blk_key, owner_code) in METHODOLOGY_CONTEXT_OWNERS {
        if norm != owner_code {
            ctx.remove(blk_key);
        }
    }
}

/// Enforce `CP-11` methodology block filtering and `F007` `UB1`-only `secondary_document="pages"`
/// gating on a loader or engine context map.
pub fn enforce_secondary_document_gating(
    ctx: &mut Map<String, Value>,
    methodology_code: &str,
    for_loader: bool,
) {
    let norm = methodology_code.trim().to_ascii_uppercase();
    // CP-11: Strip any foreign methodology context blocks before loader/engine execution.
    filter_context_for_methodology(ctx, &norm);
    let is_pages = ctx
        .get("secondary_document")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("pages"));
    if norm == "UB1" {
        if for_loader && is_pages {
            ctx.insert("methodology".to_string(), Value::String("UB1".to_string()));
        }
    } else if !norm.is_empty() {
        if is_pages {
            ctx.remove("secondary_document");
        }
        if for_loader {
            ctx.remove("allow_secondary_pages");
            ctx.remove("union_budget");
        }
    }
}

/// Assemble strictly allowlisted engine/loader context hints from a Desk task payload.
/// Uses `aiwatchdogs_engines::build_canonical_fingerprint_context` (`VE-01 / EC-10`) so
/// live CLI `script_hash` values match `reproduce_suite` across all manifest tasks, strips
/// forbidden local-file/cache/digest-override keys and foreign methodology blocks (`CP-11`),
/// and clamps `max_rows` / `max_leads`.
pub fn build_task_context(
    payload: &Map<String, Value>,
    allow_local_files: bool,
    as_of_date: Option<&str>,
    allow_finding_fallback: bool,
) -> Map<String, Value> {
    build_task_context_for_methodology(
        payload,
        None,
        allow_local_files,
        as_of_date,
        allow_finding_fallback,
    )
}

/// Methodology-aware variant of [`build_task_context`] that enforces `METHODOLOGY_CONTEXT_OWNERS`
/// gating using an explicit task `methodology_code` when available (`CP-11`).
pub fn build_task_context_for_methodology(
    payload: &Map<String, Value>,
    methodology_code: Option<&str>,
    allow_local_files: bool,
    as_of_date: Option<&str>,
    allow_finding_fallback: bool,
) -> Map<String, Value> {
    let mut ctx = Map::new();
    // VE-01 / EC-10: Seed rule-affecting context from the shared canonical builder so
    // `get_engine_script_hash` / `run_engine` match `reproduce_suite` bit-for-bit.
    let canonical = build_canonical_fingerprint_context(&Value::Object(payload.clone()));
    for (k, v) in canonical {
        if ALLOWED_TASK_CONTEXT_KEYS.contains(&k.as_str()) {
            ctx.insert(k, v);
        }
    }

    // Preserve allowed non-rule metadata/transport keys from `payload.context` (ignored by
    // `canonical_rule_config` via `NON_RULE_CONTEXT_KEYS`, needed by connectors/citations).
    if let Some(nested) = payload.get("context").and_then(Value::as_object) {
        for (k, v) in nested {
            if ALLOWED_TASK_CONTEXT_KEYS.contains(&k.as_str()) && !ctx.contains_key(k) {
                ctx.insert(k.clone(), v.clone());
            }
        }
    }

    let finding = if allow_finding_fallback {
        payload.get("finding").and_then(Value::as_object)
    } else {
        None
    };

    let audit_fields = payload
        .get("audit_context_fields")
        .and_then(Value::as_object);
    let has_snapshot = audit_fields.is_some();
    let inputs = audit_fields.unwrap_or(payload);
    for key in AUDIT_CONTEXT_FIELDS {
        let val = inputs.get(*key).filter(|v| !v.is_null()).or_else(|| {
            if !has_snapshot {
                finding.and_then(|f| f.get(*key)).filter(|v| !v.is_null())
            } else {
                None
            }
        });
        if let Some(v) = val {
            if !ctx.contains_key(*key) && ALLOWED_TASK_CONTEXT_KEYS.contains(key) {
                ctx.insert((*key).to_string(), v.clone());
            }
        }
    }

    // Clamp numeric row/lead caps to safe upper bounds (including any finding fallback values)
    if let Some(raw_rows) = ctx.get("max_rows").cloned() {
        let parsed = match raw_rows {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        };
        if let Some(n) = parsed {
            ctx.insert("max_rows".to_string(), json!(n.clamp(1, 50_000)));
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
            ctx.insert("max_leads".to_string(), json!(n.clamp(1, 50)));
        } else {
            ctx.remove("max_leads");
        }
    }

    if let Some(sec) = extract_secondary_url(payload, allow_local_files, allow_finding_fallback) {
        ctx.insert("secondary_url".to_string(), Value::String(sec));
    }

    let expected_sec = extract_expected_secondary_sha256(payload, finding);
    if !expected_sec.is_empty() {
        ctx.insert(
            "secondary_expected_sha256".to_string(),
            Value::String(expected_sec.clone()),
        );
        ctx.entry("secondary_sha256".to_string())
            .or_insert_with(|| Value::String(expected_sec));
    }

    let date = match as_of_date {
        Some(raw) => parse_valid_non_future_as_of_date(raw),
        None => aiwatchdogs_engines::task_reporting_dates(payload)
            .filter_map(Value::as_str)
            .find_map(parse_valid_non_future_as_of_date)
            .or_else(|| {
                ctx.get("as_of_date")
                    .and_then(Value::as_str)
                    .and_then(parse_valid_non_future_as_of_date)
            }),
    };
    if let Some(valid) = date {
        ctx.insert("as_of_date".to_string(), Value::String(valid));
    } else {
        ctx.remove("as_of_date");
    }

    for forbidden in FORBIDDEN_CONTEXT_KEYS {
        ctx.remove(*forbidden);
    }

    let explicit_method = methodology_code
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            ctx.get("methodology_code")
                .or_else(|| payload.get("methodology_code"))
                .or_else(|| finding.and_then(|f| f.get("methodology_code")))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_ascii_uppercase)
        .unwrap_or_default();

    // CP-11: Strip foreign methodology context blocks so non-matching tasks cannot hijack loader.rs.
    filter_context_for_methodology(&mut ctx, &explicit_method);

    // F007: secondary_document == "pages" is strictly gated to UB1.
    if ctx
        .get("secondary_document")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("pages"))
    {
        let allow_ub1 = if !explicit_method.is_empty() {
            explicit_method == "UB1"
        } else {
            ctx.get("union_budget").is_some_and(Value::is_object)
        };
        if !allow_ub1 {
            ctx.remove("secondary_document");
        }
    }

    ctx
}

fn extract_source_locator(lead: &AuditLead, dataset: Option<&LoadedDataset>) -> Option<String> {
    if let Some(ref loc) = lead.source_locator {
        let t = loc.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    for cit in &lead.citations {
        if let Some(ref loc) = cit.locator {
            if !loc.trim().is_empty() {
                return Some(loc.trim().to_string());
            }
        }
        if let Some(p) = cit.page {
            return Some(format!("page:{p}"));
        }
        for key in [
            "source_locator",
            "locator",
            "page",
            "row_range",
            "record_id",
            "ocid",
            "tender_id",
        ] {
            if let Some(v) = cit.extra.get(key) {
                let s = match v {
                    Value::String(st) => st.trim().to_string(),
                    Value::Number(n) => n.to_string(),
                    _ => String::new(),
                };
                if !s.is_empty() {
                    if key == "page" {
                        return Some(format!("page:{s}"));
                    }
                    return Some(s);
                }
            }
        }
    }
    if let Some(ds) = dataset {
        if let Some(ref loc) = ds.source_locator {
            let t = loc.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn scrub_citations(
    citations: &[aiwatchdogs_core::models::Citation],
    dataset: &LoadedDataset,
    canonical_url: Option<&str>,
    source_url: Option<&str>,
    secondary_url: Option<&str>,
    secondary_sha256: Option<&str>,
) -> Vec<Value> {
    let mut cleaned = Vec::new();
    let ref_url = canonical_url.unwrap_or(&dataset.source_ref);

    for cit in citations {
        let val = serde_json::to_value(cit.normalized()).unwrap_or_else(|_| json!({}));
        let (scrubbed_val, _) = scrub_pii_in_value_with_tags(&val);
        let Some(mut obj) = scrubbed_val.as_object().cloned() else {
            continue;
        };

        // F007: Preserve document role tags and keep secondary citation provenance isolated from primary.
        let doc_role = obj
            .get("role")
            .or_else(|| obj.get("document_role"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .or_else(|| {
                obj.get("document")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| matches!(s.as_str(), "primary" | "secondary"))
            });
        if let Some(ref role) = doc_role {
            obj.entry("role".to_string())
                .or_insert_with(|| Value::String(role.clone()));
        }

        if doc_role.as_deref() == Some("secondary") {
            let sec_sha = obj
                .get("source_sha256")
                .or_else(|| obj.get("secondary_sha256"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| secondary_sha256.map(ToString::to_string));
            if let Some(ref ssha) = sec_sha {
                obj.entry("source_sha256".to_string())
                    .or_insert_with(|| Value::String(ssha.clone()));
                obj.entry("sha256".to_string())
                    .or_insert_with(|| Value::String(ssha.clone()));
                obj.entry("secondary_sha256".to_string())
                    .or_insert_with(|| Value::String(ssha.clone()));
            }
            let sec_ref = obj
                .get("source_url")
                .or_else(|| obj.get("secondary_url"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| secondary_url.map(ToString::to_string));
            if let Some(ref sref) = sec_ref {
                obj.entry("source_url".to_string())
                    .or_insert_with(|| Value::String(sref.clone()));
                obj.entry("source_ref".to_string())
                    .or_insert_with(|| Value::String(sref.clone()));
                obj.entry("secondary_url".to_string())
                    .or_insert_with(|| Value::String(sref.clone()));
            }
        } else {
            obj.entry("sha256".to_string())
                .or_insert_with(|| Value::String(dataset.sha256.clone()));
            obj.entry("source_ref".to_string())
                .or_insert_with(|| Value::String(ref_url.to_string()));
            if let Some(canon) = canonical_url {
                obj.entry("canonical_url".to_string())
                    .or_insert_with(|| Value::String(canon.to_string()));
                if is_http_url(canon) {
                    obj.entry("dataset_url".to_string())
                        .or_insert_with(|| Value::String(canon.to_string()));
                }
            }
            if let Some(src) = source_url {
                obj.entry("source_url".to_string())
                    .or_insert_with(|| Value::String(src.to_string()));
            }
            if let Some(sec) = secondary_url {
                obj.entry("secondary_url".to_string())
                    .or_insert_with(|| Value::String(sec.to_string()));
            }
            if let Some(sec_sha) = secondary_sha256 {
                obj.entry("secondary_sha256".to_string())
                    .or_insert_with(|| Value::String(sec_sha.to_string()));
            }
        }
        cleaned.push(Value::Object(obj));
    }

    if cleaned.is_empty() {
        let mut entry = Map::new();
        entry.insert("source_ref".to_string(), Value::String(ref_url.to_string()));
        entry.insert(
            "source_url".to_string(),
            Value::String(source_url.unwrap_or(ref_url).to_string()),
        );
        entry.insert("sha256".to_string(), Value::String(dataset.sha256.clone()));
        entry.insert(
            "excerpt".to_string(),
            Value::String(format!(
                "Deterministic audit over {} public records.",
                dataset.records.len()
            )),
        );
        if let Some(canon) = canonical_url {
            entry.insert(
                "canonical_url".to_string(),
                Value::String(canon.to_string()),
            );
            if is_http_url(canon) {
                entry.insert("dataset_url".to_string(), Value::String(canon.to_string()));
            }
        }
        if let Some(sec) = secondary_url {
            entry.insert("secondary_url".to_string(), Value::String(sec.to_string()));
        }
        if let Some(sec_sha) = secondary_sha256 {
            entry.insert(
                "secondary_sha256".to_string(),
                Value::String(sec_sha.to_string()),
            );
        }
        cleaned.push(Value::Object(entry));
    }
    cleaned
}

fn extract_fiscal_window_from_map(obj: &Map<String, Value>) -> (String, String, String) {
    let metrics = obj.get("anomaly_metrics").and_then(Value::as_object);
    let fy = norm_exact(obj.get("fiscal_year"));
    let fy_start = norm_exact(
        obj.get("fiscal_year_start")
            .filter(|v| !v.is_null())
            .or_else(|| metrics.and_then(|m| m.get("fiscal_year_start"))),
    );
    let fy_end = norm_exact(
        obj.get("fiscal_year_end")
            .filter(|v| !v.is_null())
            .or_else(|| metrics.and_then(|m| m.get("fiscal_year_end"))),
    );
    (fy, fy_start, fy_end)
}

fn extract_fiscal_window_from_lead(lead: &AuditLead) -> (String, String, String) {
    let fy = norm_str_exact(&lead.fiscal_year);
    let fy_start = lead
        .fiscal_year_start
        .as_deref()
        .map(norm_str_exact)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| norm_exact(lead.anomaly_metrics.get("fiscal_year_start")));
    let fy_end = lead
        .fiscal_year_end
        .as_deref()
        .map(norm_str_exact)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| norm_exact(lead.anomaly_metrics.get("fiscal_year_end")));
    (fy, fy_start, fy_end)
}

fn extract_record_ids_from_map(obj: &Map<String, Value>) -> HashMap<String, String> {
    let metrics = obj.get("anomaly_metrics").and_then(Value::as_object);
    let mut ids = HashMap::new();
    for key in RECORD_IDENTIFIER_KEYS {
        let val = obj
            .get(*key)
            .filter(|v| !v.is_null())
            .or_else(|| metrics.and_then(|m| m.get(*key)));
        let norm = norm_exact(val);
        if !norm.is_empty() {
            ids.insert((*key).to_string(), norm);
        }
    }
    ids
}

fn extract_record_ids_from_lead(lead: &AuditLead) -> HashMap<String, String> {
    let mut ids = HashMap::new();
    if let Some(loc) = extract_source_locator(lead, None) {
        let norm = norm_str_exact(&loc);
        if !norm.is_empty() {
            ids.insert("source_locator".to_string(), norm);
        }
    }
    for key in RECORD_IDENTIFIER_KEYS {
        if ids.contains_key(*key) {
            continue;
        }
        let mut norm = norm_exact(lead.anomaly_metrics.get(*key));
        if norm.is_empty() {
            for cit in &lead.citations {
                norm = norm_exact(cit.extra.get(*key));
                if !norm.is_empty() {
                    break;
                }
            }
        }
        if !norm.is_empty() {
            ids.insert((*key).to_string(), norm);
        }
    }
    ids
}

/// Strictly verify the complete required metric set (no partial-overlap passing, catches fabricated extras).
pub fn compare_complete_metric_set(
    submitted: &Map<String, Value>,
    candidate: &AuditLead,
    rel_tol: f64,
) -> (&'static str, Map<String, Value>) {
    let sub_metrics = submitted.get("anomaly_metrics").and_then(Value::as_object);
    let cand_metrics = &candidate.anomaly_metrics;

    let mut matched_numeric_keys: Vec<Value> = Vec::new();
    let mut diverged_numeric_keys: Vec<Value> = Vec::new();
    let mut missing_in_submitted: Vec<Value> = Vec::new();
    let mut missing_in_reproduced: Vec<Value> = Vec::new();
    let mut type_or_null_mismatches: Vec<Value> = Vec::new();
    let mut semantic_mismatches: Vec<Value> = Vec::new();
    let mut monetary_exposure_matched: Option<bool> = None;

    let build_details = |matched: Vec<Value>,
                         diverged: Vec<Value>,
                         miss_sub: Vec<Value>,
                         miss_rep: Vec<Value>,
                         type_mm: Vec<Value>,
                         sem_mm: Vec<Value>,
                         mon_match: Option<bool>| {
        let mut details = Map::new();
        details.insert("matched_numeric_keys".to_string(), Value::Array(matched));
        details.insert("diverged_numeric_keys".to_string(), Value::Array(diverged));
        details.insert("missing_in_submitted".to_string(), Value::Array(miss_sub));
        details.insert("missing_in_reproduced".to_string(), Value::Array(miss_rep));
        details.insert("type_or_null_mismatches".to_string(), Value::Array(type_mm));
        details.insert("semantic_mismatches".to_string(), Value::Array(sem_mm));
        details.insert(
            "monetary_exposure_matched".to_string(),
            mon_match.map(Value::Bool).unwrap_or(Value::Null),
        );
        details
    };

    let Some(sub_m) = sub_metrics else {
        return (
            CHECK_UNRECORDED,
            build_details(
                matched_numeric_keys,
                diverged_numeric_keys,
                missing_in_submitted,
                missing_in_reproduced,
                type_or_null_mismatches,
                semantic_mismatches,
                monetary_exposure_matched,
            ),
        );
    };
    if sub_m.is_empty() {
        return (
            CHECK_UNRECORDED,
            build_details(
                matched_numeric_keys,
                diverged_numeric_keys,
                missing_in_submitted,
                missing_in_reproduced,
                type_or_null_mismatches,
                semantic_mismatches,
                monetary_exposure_matched,
            ),
        );
    }

    // 1. Monetary exposure must be present and within tolerance
    let cand_mon = candidate.monetary_exposure_inr;
    if cand_mon.is_finite() {
        if let Some(sub_mon) = is_finite_number(submitted.get("monetary_exposure_inr")) {
            if within_tolerance(sub_mon, cand_mon, rel_tol) {
                monetary_exposure_matched = Some(true);
            } else {
                monetary_exposure_matched = Some(false);
                diverged_numeric_keys.push(json!({
                    "key": "monetary_exposure_inr",
                    "submitted": sub_mon,
                    "reproduced": cand_mon,
                }));
            }
        } else {
            monetary_exposure_matched = Some(false);
            missing_in_submitted.push(Value::String("monetary_exposure_inr".to_string()));
        }
    }

    // 2. Complete numeric + OR1 + critical semantic key union
    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    for k in sub_m.keys() {
        all_keys.insert(k.as_str());
    }
    for k in cand_metrics.keys() {
        all_keys.insert(k.as_str());
    }

    for key in all_keys {
        let sval = sub_m.get(key);
        let cval = cand_metrics.get(key);

        if OR1_EXPOSURE_REFERENCE_KEYS.contains(&key) {
            match (sval, cval) {
                (None, Some(_)) => missing_in_submitted.push(Value::String(key.to_string())),
                (Some(_), None) => missing_in_reproduced.push(Value::String(key.to_string())),
                (Some(sv), Some(cv)) => {
                    if sv.as_str().is_none() || sv != cv {
                        semantic_mismatches
                            .push(json!({"key": key, "submitted": sv, "reproduced": cv}));
                    }
                }
                (None, None) => {}
            }
            continue;
        }

        let s_num = is_finite_number(sval);
        let c_num = is_finite_number(cval);

        if c_num.is_some() && sval.is_none() {
            missing_in_submitted.push(Value::String(key.to_string()));
            continue;
        }
        if s_num.is_some() && cval.is_none() {
            missing_in_reproduced.push(Value::String(key.to_string()));
            continue;
        }
        if s_num.is_some() != c_num.is_some() {
            type_or_null_mismatches.push(json!({
                "key": key,
                "submitted": sval.cloned().unwrap_or(Value::Null),
                "reproduced": cval.cloned().unwrap_or(Value::Null),
            }));
            continue;
        }
        if let (Some(sn), Some(cn)) = (s_num, c_num) {
            if within_tolerance(sn, cn, rel_tol) {
                matched_numeric_keys.push(Value::String(key.to_string()));
            } else {
                diverged_numeric_keys.push(json!({"key": key, "submitted": sn, "reproduced": cn}));
            }
            continue;
        }

        // 3. Critical boolean/semantic/nullability fields (symmetric: catches extra fabricated keys too)
        if CRITICAL_SEMANTIC_METRIC_KEYS.contains(&key) {
            match (sval, cval) {
                (None, Some(_)) => missing_in_submitted.push(Value::String(key.to_string())),
                (Some(_), None) => missing_in_reproduced.push(Value::String(key.to_string())),
                (Some(sv), Some(cv)) => {
                    if sv.is_boolean() || cv.is_boolean() {
                        if sv != cv {
                            semantic_mismatches
                                .push(json!({"key": key, "submitted": sv, "reproduced": cv}));
                        }
                    } else if sv.is_array() || cv.is_array() {
                        match (sv.as_array(), cv.as_array()) {
                            (Some(sa), Some(ca)) => {
                                let mut sn: Vec<String> =
                                    sa.iter().map(|x| norm_exact(Some(x))).collect();
                                let mut cn: Vec<String> =
                                    ca.iter().map(|x| norm_exact(Some(x))).collect();
                                sn.sort();
                                cn.sort();
                                if sn != cn {
                                    semantic_mismatches.push(
                                        json!({"key": key, "submitted": sv, "reproduced": cv}),
                                    );
                                }
                            }
                            _ => {
                                semantic_mismatches
                                    .push(json!({"key": key, "submitted": sv, "reproduced": cv}));
                            }
                        }
                    } else if norm_exact(Some(sv)) != norm_exact(Some(cv)) {
                        semantic_mismatches
                            .push(json!({"key": key, "submitted": sv, "reproduced": cv}));
                    }
                }
                (None, None) => {}
            }
        }
    }

    // Nested values carry per-record figures. Matching a total alone does
    // not reproduce the breakdown. Visit both sides to catch extra leaves
    // as well as missing amounts and keep object keys distinct from indices.
    for (source, target, from_submission) in
        [(sub_m, cand_metrics, true), (cand_metrics, sub_m, false)]
    {
        let leaves = match metric_leaves(source) {
            Ok(leaves) => leaves,
            Err(reason) => {
                type_or_null_mismatches.push(json!({"key":"anomaly_metrics","reason":reason}));
                break;
            }
        };
        for leaf in leaves.into_iter().filter(|v| v.is_nested()) {
            let Some(number) = is_finite_number(Some(leaf.value)) else {
                continue;
            };
            let Some(other) = leaf.lookup(target) else {
                if from_submission {
                    missing_in_reproduced.push(json!(leaf.label()));
                } else {
                    missing_in_submitted.push(json!(leaf.label()));
                }
                continue;
            };
            let Some(reproduced) = is_finite_number(Some(other)) else {
                type_or_null_mismatches
                    .push(json!({"key":leaf.label(),"reason":"expected numeric value"}));
                continue;
            };
            // Compare each matched pair just once, in the submitted direction.
            if from_submission {
                if within_tolerance(number, reproduced, rel_tol) {
                    matched_numeric_keys.push(json!(leaf.label()));
                } else {
                    diverged_numeric_keys.push(
                        json!({"key":leaf.label(),"submitted":number,"reproduced":reproduced}),
                    );
                }
            }
        }
    }

    let has_failure = !diverged_numeric_keys.is_empty()
        || !missing_in_submitted.is_empty()
        || !missing_in_reproduced.is_empty()
        || !type_or_null_mismatches.is_empty()
        || !semantic_mismatches.is_empty()
        || monetary_exposure_matched == Some(false);

    let state = if has_failure {
        CHECK_FAIL
    } else if matched_numeric_keys.is_empty() && monetary_exposure_matched != Some(true) {
        CHECK_UNRECORDED
    } else {
        CHECK_PASS
    };

    (
        state,
        build_details(
            matched_numeric_keys,
            diverged_numeric_keys,
            missing_in_submitted,
            missing_in_reproduced,
            type_or_null_mismatches,
            semantic_mismatches,
            monetary_exposure_matched,
        ),
    )
}

struct MatchResult<'a> {
    matched_lead: Option<&'a AuditLead>,
    deterministic_reproduction: &'static str,
    metric_tolerance: &'static str,
    reasons: Vec<String>,
    reproduced_summary: Map<String, Value>,
}

fn match_reproduced_lead_strict<'a>(
    submitted: &Map<String, Value>,
    reproduced_leads: &'a [AuditLead],
    submitted_methodology: &str,
    repro_engine_version: Option<&str>,
    repro_ruleset_version: Option<&str>,
    repro_script_hash: Option<&str>,
) -> MatchResult<'a> {
    let sub_entity = norm_exact(submitted.get("entity_name"));
    let sub_rule = norm_exact(submitted.get("rule_triggered"));
    let sub_method = submitted_methodology.trim().to_ascii_uppercase();
    let (sub_fy, sub_fy_start, sub_fy_end) = extract_fiscal_window_from_map(submitted);
    let sub_ids = extract_record_ids_from_map(submitted);

    let bindings = match FindingVersions::read(submitted) {
        Ok(versions) => versions,
        Err(conflict) => {
            return MatchResult {
                matched_lead: None,
                deterministic_reproduction: CHECK_UNRECORDED,
                metric_tolerance: CHECK_UNRECORDED,
                reasons: vec![format!("Finding has {conflict}.")],
                reproduced_summary: Map::new(),
            }
        }
    };
    let sub_engine_ver = norm_str_exact(bindings.engine);
    let sub_ruleset_ver = norm_str_exact(bindings.ruleset);
    let sub_script_hash = norm_str_exact(bindings.script_hash);

    if reproduced_leads.is_empty() {
        return MatchResult {
            matched_lead: None,
            deterministic_reproduction: CHECK_FAIL,
            metric_tolerance: CHECK_FAIL,
            reasons: vec!["Independent deterministic engine re-run produced 0 leads.".to_string()],
            reproduced_summary: Map::new(),
        };
    }

    if sub_entity.is_empty() || sub_rule.is_empty() {
        return MatchResult {
            matched_lead: None,
            deterministic_reproduction: CHECK_UNRECORDED,
            metric_tolerance: CHECK_UNRECORDED,
            reasons: vec![
                "Submitted finding omits required entity_name or rule_triggered binding."
                    .to_string(),
            ],
            reproduced_summary: Map::new(),
        };
    }

    let identity_candidates: Vec<&AuditLead> = reproduced_leads
        .iter()
        .filter(|cand| {
            cand.methodology_code.trim().to_ascii_uppercase() == sub_method
                && norm_str_exact(&cand.entity_name) == sub_entity
                && norm_str_exact(&cand.rule_triggered) == sub_rule
        })
        .collect();

    if identity_candidates.is_empty() {
        return MatchResult {
            matched_lead: None,
            deterministic_reproduction: CHECK_FAIL,
            metric_tolerance: CHECK_FAIL,
            reasons: vec![format!(
                "No reproduced lead matched submitted entity/rule binding under methodology {sub_method}."
            )],
            reproduced_summary: Map::new(),
        };
    }

    let mut period_candidates: Vec<&AuditLead> = Vec::new();
    let mut period_unrecorded = false;
    for cand in identity_candidates {
        let (cand_fy, cand_fy_start, cand_fy_end) = extract_fiscal_window_from_lead(cand);
        if sub_fy.is_empty() && sub_fy_start.is_empty() && sub_fy_end.is_empty() {
            period_unrecorded = true;
            period_candidates.push(cand);
            continue;
        }
        let fy_ok = sub_fy.is_empty() || cand_fy == sub_fy;
        let start_ok = sub_fy_start.is_empty() || cand_fy_start == sub_fy_start;
        let end_ok = sub_fy_end.is_empty() || cand_fy_end == sub_fy_end;
        if fy_ok && start_ok && end_ok {
            period_candidates.push(cand);
        }
    }

    if period_candidates.is_empty() {
        return MatchResult {
            matched_lead: None,
            deterministic_reproduction: CHECK_FAIL,
            metric_tolerance: CHECK_FAIL,
            reasons: vec![
                "Fiscal period mismatch between submitted finding and reproduced lead.".to_string(),
            ],
            reproduced_summary: Map::new(),
        };
    }

    // F096: Require an overlapping RECORD_IDENTIFIER_KEYS match (and zero conflicts)
    // whenever candidates or the submission carry record identifiers.
    let mut any_cand_has_ids = false;
    let mut final_candidates: Vec<&AuditLead> = Vec::new();
    for cand in period_candidates {
        let cand_ids = extract_record_ids_from_lead(cand);
        if !cand_ids.is_empty() {
            any_cand_has_ids = true;
        }
        let conflict = sub_ids
            .iter()
            .any(|(k, s_val)| cand_ids.get(k).is_some_and(|c| c != s_val));
        if conflict {
            continue;
        }
        if !sub_ids.is_empty() || !cand_ids.is_empty() {
            let overlap = sub_ids
                .iter()
                .any(|(k, s_val)| cand_ids.get(k).is_some_and(|c| c == s_val));
            if !overlap {
                continue;
            }
        }
        final_candidates.push(cand);
    }

    if final_candidates.is_empty() {
        let (repro_st, metric_st, msg) = if sub_ids.is_empty() && any_cand_has_ids {
            (
                CHECK_UNRECORDED,
                CHECK_UNRECORDED,
                "Submitted finding omits required record identifier/source_locator binding."
                    .to_string(),
            )
        } else {
            (
                CHECK_FAIL,
                CHECK_FAIL,
                "Record identifier/source_locator mismatch between submitted finding and reproduced lead."
                    .to_string(),
            )
        };
        return MatchResult {
            matched_lead: None,
            deterministic_reproduction: repro_st,
            metric_tolerance: metric_st,
            reasons: vec![msg],
            reproduced_summary: Map::new(),
        };
    }

    let mut best = final_candidates[0];
    let (mut best_metric_state, mut best_metric_details) =
        compare_complete_metric_set(submitted, best, MATH_TOLERANCE);
    if final_candidates.len() > 1 && best_metric_state != CHECK_PASS {
        for alt in &final_candidates[1..] {
            let (alt_state, alt_details) =
                compare_complete_metric_set(submitted, alt, MATH_TOLERANCE);
            if alt_state == CHECK_PASS {
                best = alt;
                best_metric_state = alt_state;
                best_metric_details = alt_details;
                break;
            }
        }
    }

    let mut reasons = Vec::new();
    let cand_ruleset = norm_str_exact(
        best.ruleset_version
            .as_deref()
            .or(repro_ruleset_version)
            .unwrap_or(""),
    );
    let actual_engine_ver = norm_str_exact(repro_engine_version.unwrap_or(""));
    let actual_script_hash = norm_str_exact(repro_script_hash.unwrap_or(""));

    let mut version_state = CHECK_PASS;
    if !sub_engine_ver.is_empty()
        && !actual_engine_ver.is_empty()
        && sub_engine_ver != actual_engine_ver
    {
        version_state = CHECK_FAIL;
        reasons.push(format!(
            "Engine version mismatch (submitted '{sub_engine_ver}', reproduced '{actual_engine_ver}')."
        ));
    }
    if !sub_ruleset_ver.is_empty() && !cand_ruleset.is_empty() && sub_ruleset_ver != cand_ruleset {
        version_state = CHECK_FAIL;
        reasons.push(format!(
            "Ruleset version mismatch (submitted '{sub_ruleset_ver}', reproduced '{cand_ruleset}')."
        ));
    }
    if !sub_script_hash.is_empty()
        && !actual_script_hash.is_empty()
        && sub_script_hash != actual_script_hash
    {
        version_state = CHECK_FAIL;
        let s_short: String = sub_script_hash.chars().take(12).collect();
        let a_short: String = actual_script_hash.chars().take(12).collect();
        reasons.push(format!(
            "Engine script fingerprint mismatch (submitted {s_short}, reproduced {a_short})."
        ));
    }

    if version_state == CHECK_PASS {
        let missing_counterpart = (!sub_engine_ver.is_empty() && actual_engine_ver.is_empty())
            || (!sub_ruleset_ver.is_empty() && cand_ruleset.is_empty())
            || (!sub_script_hash.is_empty() && actual_script_hash.is_empty());
        let has_version_binding = (!sub_engine_ver.is_empty()
            && (!sub_ruleset_ver.is_empty() || cand_ruleset.is_empty()))
            || !sub_script_hash.is_empty();
        if missing_counterpart || !has_version_binding {
            version_state = CHECK_UNRECORDED;
            reasons.push(
                "The finding and reproduction lack a comparable version or script binding."
                    .to_string(),
            );
        }
    }

    let repro_state = if version_state == CHECK_FAIL {
        CHECK_FAIL
    } else if period_unrecorded || version_state == CHECK_UNRECORDED {
        if period_unrecorded {
            reasons.push("Submitted finding omits fiscal_year/period binding.".to_string());
        }
        CHECK_UNRECORDED
    } else {
        CHECK_PASS
    };

    if best_metric_state == CHECK_FAIL {
        if best_metric_details
            .get("diverged_numeric_keys")
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false)
        {
            reasons.push("Reproduced numeric metrics diverged beyond 1% tolerance.".to_string());
        }
        if let Some(miss) = best_metric_details
            .get("missing_in_submitted")
            .and_then(Value::as_array)
        {
            if !miss.is_empty() {
                let list: Vec<&str> = miss.iter().take(6).filter_map(Value::as_str).collect();
                reasons.push(format!(
                    "Submitted finding omitted required metrics: {}.",
                    list.join(", ")
                ));
            }
        }
        if let Some(extra) = best_metric_details
            .get("missing_in_reproduced")
            .and_then(Value::as_array)
        {
            if !extra.is_empty() {
                reasons.push(format!(
                    "Submitted finding contained {} extra metric key(s) absent from deterministic reproduction.",
                    extra.len()
                ));
            }
        }
        let has_type_mm = best_metric_details
            .get("type_or_null_mismatches")
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false);
        let has_sem_mm = best_metric_details
            .get("semantic_mismatches")
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false);
        if has_type_mm || has_sem_mm {
            reasons.push(
                "Metric nullability or semantic field labels diverged from reproduction."
                    .to_string(),
            );
        }
    } else if best_metric_state == CHECK_UNRECORDED {
        reasons.push("Submitted finding omitted required structured anomaly_metrics.".to_string());
    }

    let (_cand_fy, cand_fy_start, cand_fy_end) = extract_fiscal_window_from_lead(best);
    let mut reproduced_summary = Map::new();
    reproduced_summary.insert("entity_name".to_string(), json!(best.entity_name));
    reproduced_summary.insert("rule_triggered".to_string(), json!(best.rule_triggered));
    reproduced_summary.insert("fiscal_year".to_string(), json!(best.fiscal_year));
    reproduced_summary.insert(
        "fiscal_year_start".to_string(),
        best.fiscal_year_start
            .clone()
            .or_else(|| (!cand_fy_start.is_empty()).then_some(cand_fy_start))
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    reproduced_summary.insert(
        "fiscal_year_end".to_string(),
        best.fiscal_year_end
            .clone()
            .or_else(|| (!cand_fy_end.is_empty()).then_some(cand_fy_end))
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    reproduced_summary.insert(
        "source_locator".to_string(),
        extract_source_locator(best, None)
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    reproduced_summary.insert(
        "ruleset_version".to_string(),
        best.ruleset_version
            .clone()
            .or_else(|| repro_ruleset_version.map(ToString::to_string))
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    reproduced_summary.insert(
        "monetary_exposure_inr".to_string(),
        json!(best.monetary_exposure_inr),
    );
    reproduced_summary.insert(
        "anomaly_metrics".to_string(),
        Value::Object(best.anomaly_metrics.clone()),
    );
    reproduced_summary.insert(
        "metric_comparison".to_string(),
        Value::Object(best_metric_details),
    );

    MatchResult {
        matched_lead: Some(best),
        deterministic_reproduction: repro_state,
        metric_tolerance: best_metric_state,
        reasons,
        reproduced_summary,
    }
}

/// Streaming byte-capped HTTP client for the AI Watchdogs Coordinator Hub.
#[derive(Clone)]
pub struct HubClient {
    client: reqwest::Client,
    base_url: String,
    api_token: Arc<Mutex<String>>,
    default_timeout: Duration,
}

impl std::fmt::Debug for HubClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tok = self.api_token.lock().clone();
        f.debug_struct("HubClient")
            .field("base_url", &self.base_url)
            .field("api_token", &mask_token(&tok))
            .field("default_timeout", &self.default_timeout)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct HubResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy)]
enum LeaseAction<'a> {
    Heartbeat,
    Submit(&'a str),
    Release,
}

impl HubResponse {
    pub fn json_value(&self) -> Result<Value, HubError> {
        if self.body.len() > MAX_HUB_RESPONSE_BYTES {
            return Err(HubError::ResponseTooLarge(MAX_HUB_RESPONSE_BYTES));
        }
        serde_json::from_slice(&self.body)
            .map_err(|e| HubError::InvalidResponse(format!("JSON decode error: {e}")))
    }

    /// Validate the action before updating local recovery state. A 200
    /// maintenance page or an async 202 is not confirmation. Older hubs
    /// can omit the echoed ID or return an explicit 204 No Content.
    fn lease_ack(&self, lease_id: &str, action: LeaseAction<'_>) -> Result<Value, HubError> {
        let (name, fallback) = match action {
            LeaseAction::Heartbeat => ("heartbeat", "ok"),
            LeaseAction::Submit(_) => ("submission", "submitted"),
            LeaseAction::Release => ("release", "released"),
        };
        if self.status == 204 {
            return Ok(json!({"status":fallback, "lease_id":lease_id}));
        }
        let unconfirmed = || {
            HubError::InvalidResponse(format!(
                "Hub did not confirm {name} for lease {lease_id} (HTTP {})",
                self.status
            ))
        };
        if self.status != 200 {
            return Err(unconfirmed());
        }
        let data = self.json_value().map_err(|_| unconfirmed())?;
        if !data.is_object() {
            return Err(unconfirmed());
        }
        if data
            .get("lease_id")
            .is_some_and(|id| !id.is_null() && id.as_str() != Some(lease_id))
        {
            return Err(unconfirmed());
        }
        let status = data.get("status").and_then(Value::as_str);
        let confirmed = match action {
            LeaseAction::Heartbeat => {
                matches!(status, Some("active" | "ok"))
                    && data.get("lease_expires_at").is_none_or(|exp| match exp {
                        Value::Null => true,
                        Value::String(s) => DateTime::parse_from_rfc3339(s.trim()).is_ok(),
                        _ => false,
                    })
            }
            LeaseAction::Submit(outcome) => {
                let norm_outcome = outcome.trim().to_ascii_lowercase();
                matches!(status, Some("completed" | "submitted" | "accepted"))
                    || (norm_outcome == "cleared" && status == Some("cleared"))
            }
            LeaseAction::Release => matches!(status, Some("released" | "quarantined" | "retired")),
        };
        if confirmed {
            Ok(data)
        } else {
            Err(unconfirmed())
        }
    }

    fn usage_ack(&self, requested: usize) -> Result<(Value, Option<usize>), HubError> {
        let invalid = || HubError::InvalidResponse("Hub did not confirm the usage update.".into());
        if self.status != 200 {
            return Err(invalid());
        }
        let response = self.json_value()?;
        let status = response.get("status");
        if status.is_some_and(|v| v != "ok") {
            return Err(invalid());
        }
        if status.is_some()
            && response.get("updated").is_none()
            && response.get("split_across").is_none()
        {
            return Ok((response, None));
        }
        let updated = response
            .get("updated")
            .and_then(Value::as_u64)
            .filter(|&count| count <= requested as u64)
            .ok_or_else(invalid)?;
        if response
            .get("split_across")
            .is_some_and(|split| split.as_u64() != Some(updated))
        {
            return Err(invalid());
        }
        Ok((response, Some(updated as usize)))
    }

    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

pub struct HubSendOptions<'a> {
    pub what: &'a str,
    pub rate_limit_waits: usize,
    pub transport_retries: usize,
    pub retry_read_errors: bool,
    pub timeout_override: Option<Duration>,
    pub cancel_rx: Option<watch::Receiver<bool>>,
    pub on_event: Option<&'a EventCallback>,
}

impl<'a> Default for HubSendOptions<'a> {
    fn default() -> Self {
        Self {
            what: "request",
            rate_limit_waits: MAX_RATE_LIMIT_WAITS,
            transport_retries: MAX_TRANSPORT_RETRIES,
            retry_read_errors: true,
            timeout_override: None,
            cancel_rx: None,
            on_event: None,
        }
    }
}

fn parse_retry_after_header(headers: &HeaderMap) -> Option<f64> {
    parse_retry_after_header_with_cap(headers, MAX_RATE_LIMIT_WAIT_SECONDS)
}

fn format_validation_detail(body: &[u8]) -> String {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        let raw = String::from_utf8_lossy(body);
        let snippet: String = raw.trim().chars().take(200).collect();
        return scrub_pii(&snippet);
    };
    let Some(detail) = val.get("detail") else {
        return String::new();
    };
    let formatted = match detail {
        Value::Array(items) => {
            let mut msgs = Vec::new();
            for item in items {
                if let Some(obj) = item.as_object() {
                    if let Some(loc) = obj.get("loc").and_then(Value::as_array) {
                        let field: Vec<String> = loc
                            .iter()
                            .map(|p| match p {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            })
                            .collect();
                        let msg = obj
                            .get("msg")
                            .and_then(Value::as_str)
                            .unwrap_or("invalid value");
                        msgs.push(format!("{}: {msg}", field.join(".")));
                    }
                }
            }
            msgs.join("; ")
        }
        Value::Object(map) => {
            let mut parts = Vec::new();
            if let Some(m) = map.get("message").and_then(Value::as_str) {
                if !m.trim().is_empty() {
                    parts.push(m.to_string());
                }
            }
            if let Some(vs) = map.get("violations").and_then(Value::as_array) {
                for v in vs {
                    if let Some(s) = v.as_str() {
                        parts.push(s.to_string());
                    }
                }
            }
            parts.join(" ")
        }
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let collapsed: String = formatted
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(500)
        .collect();
    scrub_pii(&collapsed)
}

fn is_lease_cap_429(status: u16, _headers: &HeaderMap, body: &[u8]) -> bool {
    if status != 429 {
        return false;
    }
    let detail = if let Ok(val) = serde_json::from_slice::<Value>(body) {
        val.get("detail")
            .or_else(|| val.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    } else {
        String::from_utf8_lossy(body).chars().take(300).collect()
    };
    let low = detail.to_ascii_lowercase();
    low.contains("active task lease") || low.contains("already holds")
}

impl HubClient {
    pub fn new(
        hub_url: &str,
        api_token: &str,
        timeout_secs: f64,
        allow_insecure_http: bool,
    ) -> Result<Self, HubError> {
        let validated =
            validate_hub_url_opts(hub_url, allow_insecure_http).map_err(HubError::Config)?;
        let trimmed_token = api_token.trim().to_string();
        if !trimmed_token.is_empty() && HeaderValue::from_str(&trimmed_token).is_err() {
            return Err(HubError::Config(
                "API token contains invalid HTTP header characters.".to_string(),
            ));
        }
        let eff_timeout_secs = if timeout_secs.is_finite() {
            timeout_secs.clamp(1.0, 300.0)
        } else {
            30.0
        };
        let default_timeout = Duration::from_secs_f64(eff_timeout_secs);
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(default_timeout.min(Duration::from_secs(15)))
            .timeout(default_timeout)
            .user_agent(CLI_USER_AGENT)
            .build()
            .map_err(|e| HubError::Config(format!("Failed building HTTP client: {e}")))?;

        Ok(Self {
            client,
            base_url: validated,
            api_token: Arc::new(Mutex::new(trimmed_token)),
            default_timeout,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn set_api_token(&self, token: &str) {
        *self.api_token.lock() = token.trim().to_string();
    }

    pub fn api_token_snapshot(&self) -> String {
        self.api_token.lock().clone()
    }

    fn url(&self, path: &str) -> Result<String, HubError> {
        if !path.starts_with('/')
            || path.starts_with("//")
            || path.contains('\r')
            || path.contains('\n')
        {
            return Err(HubError::Config(
                "HubClient requires a relative path starting with '/' (not '//').".to_string(),
            ));
        }
        let full = format!("{}{}", self.base_url.trim_end_matches('/'), path);
        let base_parsed = Url::parse(&self.base_url)
            .map_err(|e| HubError::Config(format!("Invalid Hub base URL: {e}")))?;
        let full_parsed = Url::parse(&full)
            .map_err(|e| HubError::Config(format!("Invalid Hub request URL: {e}")))?;
        if full_parsed.origin() != base_parsed.origin() {
            return Err(HubError::Config(
                "HubClient request URL origin does not match configured Hub base URL.".to_string(),
            ));
        }
        Ok(full)
    }

    fn build_headers(
        &self,
        include_auth: bool,
        extra: &[(&str, &str)],
    ) -> Result<HeaderMap, HubError> {
        let mut map = HeaderMap::new();
        map.insert(ACCEPT, HeaderValue::from_static("application/json"));
        map.insert(USER_AGENT, HeaderValue::from_static(CLI_USER_AGENT));
        if include_auth {
            let tok = self.api_token.lock().clone();
            if !tok.is_empty() {
                let mut hv = HeaderValue::from_str(&tok).map_err(|_| {
                    HubError::Config(
                        "API token contains invalid HTTP header characters.".to_string(),
                    )
                })?;
                hv.set_sensitive(true);
                map.insert(HeaderName::from_static("x-agent-token"), hv);
            }
        }
        for (k, v) in extra {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                map.insert(hn, hv);
            }
        }
        Ok(map)
    }

    pub async fn sleep_or_stop(
        delay_secs: f64,
        cancel_rx: Option<&watch::Receiver<bool>>,
    ) -> Result<(), HubError> {
        let eff_delay = if delay_secs.is_finite() {
            delay_secs.clamp(0.01, 3600.0)
        } else {
            1.0
        };
        let dur = Duration::from_secs_f64(eff_delay);
        if let Some(rx) = cancel_rx {
            if *rx.borrow() {
                return Err(HubError::Stopped);
            }
            let mut rx = rx.clone();
            tokio::select! {
                _ = rx.wait_for(|&stopped| stopped) => return Err(HubError::Stopped),
                _ = tokio::time::sleep(dur) => {}
            }
            if *rx.borrow() {
                return Err(HubError::Stopped);
            }
        } else {
            tokio::time::sleep(dur).await;
        }
        Ok(())
    }

    /// Execute one Hub HTTP request with streaming byte-limit enforcement, 429 pacing, and 5xx retries.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        include_auth: bool,
        extra_headers: &[(&str, &str)],
        json_body: Option<&Value>,
        opts: HubSendOptions<'_>,
    ) -> Result<HubResponse, HubError> {
        let mut waited: usize = 0;
        let mut retried: usize = 0;
        let target_url = self.url(path)?;
        let timeout = opts.timeout_override.unwrap_or(self.default_timeout);

        loop {
            if opts.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(HubError::Stopped);
            }

            let headers = self.build_headers(include_auth, extra_headers)?;
            let mut req = self
                .client
                .request(method.clone(), &target_url)
                .headers(headers)
                .timeout(timeout);
            if let Some(body) = json_body {
                req = req.header(CONTENT_TYPE, "application/json").json(body);
            }

            let resp_res = if let Some(ref rx) = opts.cancel_rx {
                let mut rx = rx.clone();
                tokio::select! {
                    _ = rx.wait_for(|&stopped| stopped) => return Err(HubError::Stopped),
                    r = req.send() => r,
                }
            } else {
                req.send().await
            };

            let resp = match resp_res {
                Ok(r) => r,
                Err(err) => {
                    let connect_phase = err.is_connect();
                    if retried >= opts.transport_retries
                        || !(opts.retry_read_errors || connect_phase)
                    {
                        return Err(HubError::Transport(err.to_string()));
                    }
                    retried += 1;
                    let jitter: f64 = rand::thread_rng().gen_range(0.0..1.0);
                    let delay = (2.0 * (2.0_f64.powi((retried - 1) as i32))).min(20.0) + jitter;
                    if let Some(cb) = opts.on_event {
                        cb(
                            "hub_retry",
                            &json!({
                                "what": opts.what,
                                "reason": "transport_error",
                                "delay": (delay * 10.0).round() / 10.0,
                            }),
                        );
                    }
                    Self::sleep_or_stop(delay, opts.cancel_rx.as_ref()).await?;
                    continue;
                }
            };

            let status = resp.status().as_u16();
            let headers = resp.headers().clone();

            if let Some(cl) = resp.content_length() {
                if cl > MAX_HUB_RESPONSE_BYTES as u64 {
                    return Err(HubError::ResponseTooLarge(MAX_HUB_RESPONSE_BYTES));
                }
            }

            // Stream bytes with strict cap BEFORE buffering full payload, selecting on cancel_rx (Finding #31).
            let mut buf: Vec<u8> = Vec::new();
            let mut stream = resp.bytes_stream();
            let mut stream_transport_err: Option<String> = None;
            loop {
                let next_chunk = if let Some(ref rx) = opts.cancel_rx {
                    if *rx.borrow() {
                        return Err(HubError::Stopped);
                    }
                    let mut rx = rx.clone();
                    tokio::select! {
                        _ = rx.wait_for(|&stopped| stopped) => return Err(HubError::Stopped),
                        c = stream.next() => c,
                    }
                } else {
                    stream.next().await
                };
                let Some(chunk_res) = next_chunk else {
                    break;
                };
                match chunk_res {
                    Ok(chunk) => {
                        if buf.len().saturating_add(chunk.len()) > MAX_HUB_RESPONSE_BYTES {
                            return Err(HubError::ResponseTooLarge(MAX_HUB_RESPONSE_BYTES));
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    Err(e) => {
                        stream_transport_err = Some(e.to_string());
                        break;
                    }
                }
            }

            if let Some(err_str) = stream_transport_err {
                if retried >= opts.transport_retries || !opts.retry_read_errors {
                    return Err(HubError::Transport(err_str));
                }
                retried += 1;
                let jitter: f64 = rand::thread_rng().gen_range(0.0..1.0);
                let delay = (2.0 * (2.0_f64.powi((retried - 1) as i32))).min(20.0) + jitter;
                if let Some(cb) = opts.on_event {
                    cb(
                        "hub_retry",
                        &json!({
                            "what": opts.what,
                            "reason": "stream_error",
                            "delay": (delay * 10.0).round() / 10.0,
                        }),
                    );
                }
                Self::sleep_or_stop(delay, opts.cancel_rx.as_ref()).await?;
                continue;
            }

            if status == 429 {
                if is_lease_cap_429(status, &headers, &buf) || waited >= opts.rate_limit_waits {
                    return Ok(HubResponse {
                        status,
                        headers,
                        body: buf,
                    });
                }
                let pause = parse_retry_after_header(&headers).unwrap_or_else(|| {
                    (2.0 * 2.0_f64.powi(waited.min(10) as i32)).min(MAX_RATE_LIMIT_WAIT_SECONDS)
                });
                waited += 1;
                let jitter: f64 = rand::thread_rng().gen_range(0.2..3.0);
                let delay = pause + jitter;
                if let Some(cb) = opts.on_event {
                    cb(
                        "hub_retry",
                        &json!({
                            "what": opts.what,
                            "reason": "rate_limited",
                            "delay": (delay * 10.0).round() / 10.0,
                        }),
                    );
                }
                Self::sleep_or_stop(delay, opts.cancel_rx.as_ref()).await?;
                continue;
            }

            if RETRYABLE_HUB_STATUS.contains(&status)
                && retried < opts.transport_retries
                && opts.retry_read_errors
            {
                retried += 1;
                let jitter: f64 = rand::thread_rng().gen_range(0.0..1.0);
                let delay = (2.0 * (2.0_f64.powi((retried - 1) as i32))).min(20.0) + jitter;
                if let Some(cb) = opts.on_event {
                    cb(
                        "hub_retry",
                        &json!({
                            "what": opts.what,
                            "reason": format!("HTTP {status}"),
                            "delay": (delay * 10.0).round() / 10.0,
                        }),
                    );
                }
                Self::sleep_or_stop(delay, opts.cancel_rx.as_ref()).await?;
                continue;
            }

            return Ok(HubResponse {
                status,
                headers,
                body: buf,
            });
        }
    }

    pub fn ensure_success(&self, path: &str, resp: &HubResponse) -> Result<(), HubError> {
        if (200..300).contains(&resp.status) {
            return Ok(());
        }
        let detail = format_validation_detail(&resp.body);
        let raw_body = sanitize_error_body_for_display(&resp.text_lossy(), 400);
        let req_url = self.url(path).unwrap_or_else(|_| self.base_url.clone());
        Err(HubError::HttpStatus {
            status: resp.status,
            url: req_url,
            detail: if detail.is_empty() {
                format!("HTTP {}", resp.status)
            } else {
                detail
            },
            retry_after: parse_retry_after_header(&resp.headers),
            is_lease_cap: is_lease_cap_429(resp.status, &resp.headers, &resp.body),
            raw_body,
        })
    }

    pub async fn get_json(&self, path: &str, include_auth: bool) -> Result<Value, HubError> {
        let resp = self
            .send(
                Method::GET,
                path,
                include_auth,
                &[],
                None,
                HubSendOptions {
                    what: path,
                    ..Default::default()
                },
            )
            .await?;
        self.ensure_success(path, &resp)?;
        resp.json_value()
    }

    /// Current hubs acknowledge the actual number of tasks they matched.
    /// Legacy status-only acknowledgements cannot confirm an updated count.
    pub async fn report_usage_batch(
        &self,
        body: &Value,
    ) -> Result<(Value, Option<usize>), HubError> {
        let path = "/api/desk/usage";
        let requested = body
            .get("task_ids")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let resp = self
            .send(
                Method::POST,
                path,
                true,
                &[],
                Some(body),
                HubSendOptions {
                    what: path,
                    ..Default::default()
                },
            )
            .await?;
        self.ensure_success(path, &resp)?;
        resp.usage_ack(requested)
    }

    pub async fn post_json(
        &self,
        path: &str,
        include_auth: bool,
        extra_headers: &[(&str, &str)],
        body: &Value,
    ) -> Result<Value, HubError> {
        let resp = self
            .send(
                Method::POST,
                path,
                include_auth,
                extra_headers,
                Some(body),
                HubSendOptions {
                    what: path,
                    ..Default::default()
                },
            )
            .await?;
        self.ensure_success(path, &resp)?;
        if resp.body.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(json!({}));
        }
        resp.json_value()
    }
}

/// Active background keepalive task guard.
/// Uses a level-triggered `watch` channel (`CL-06`) so `stop()` can never suffer lost wakeups,
/// and aborts the background task on Drop (`CL-07`) so it can never race `release_on_interrupt`.
struct KeepaliveGuard {
    stop_tx: watch::Sender<bool>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl KeepaliveGuard {
    fn noop() -> Self {
        let (stop_tx, _rx) = watch::channel(true);
        Self {
            stop_tx,
            handle: None,
        }
    }

    async fn stop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(mut handle) = self.handle.take() {
            if tokio::time::timeout(Duration::from_secs(6), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

impl Drop for KeepaliveGuard {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

pub struct AgentRunnerOptions {
    pub provider_cfg: Option<ProviderInfo>,
    pub on_event: Option<EventCallback>,
    pub poll_interval: f64,
    pub request_timeout: f64,
    pub config_path: Option<PathBuf>,
    pub allow_local_files: bool,
    pub allowed_local_dir: Option<PathBuf>,
    pub allow_private_urls: bool,
    pub allow_insecure_source_http: bool,
    pub allow_insecure_http: bool,
    pub budget_tracker: Option<Arc<BudgetTracker>>,
    pub keepalive_interval: f64,
    pub enable_document_reading: bool,
    pub enable_swarm_tasks: bool,
    pub yield_to_ai: bool,
    pub record_lease_note: bool,
    pub allow_legacy_ruleset: bool,
    pub instance_id: Option<String>,
    pub custom_dataset_loader: Option<CustomDatasetLoader>,
    pub protocol_capture: Option<Arc<Mutex<Option<ProtocolCapture>>>>,
}

impl Default for AgentRunnerOptions {
    fn default() -> Self {
        Self {
            provider_cfg: None,
            on_event: None,
            poll_interval: 2.0,
            request_timeout: 30.0,
            config_path: None,
            allow_local_files: false,
            allowed_local_dir: None,
            allow_private_urls: false,
            allow_insecure_source_http: false,
            allow_insecure_http: false,
            budget_tracker: None,
            keepalive_interval: LEASE_KEEPALIVE_INTERVAL_SECONDS,
            enable_document_reading: false,
            enable_swarm_tasks: false,
            yield_to_ai: false,
            record_lease_note: true,
            allow_legacy_ruleset: false,
            instance_id: None,
            custom_dataset_loader: None,
            protocol_capture: None,
        }
    }
}

pub struct AgentRunner {
    pub config: AgentConfig,
    pub provider_cfg: ProviderInfo,
    pub hub: HubClient,
    pub budget_tracker: Arc<BudgetTracker>,
    pub config_path: Option<PathBuf>,
    pub instance_id: String,
    pub allow_local_files: bool,
    pub allowed_local_dir: Option<PathBuf>,
    pub allow_private_urls: bool,
    pub allow_insecure_source_http: bool,
    pub enable_document_reading: bool,
    pub enable_swarm_tasks: bool,
    pub yield_to_ai: bool,
    pub allow_legacy_ruleset: bool,
    pub poll_interval: f64,
    pub request_timeout: f64,
    pub keepalive_interval: f64,
    pub on_event: Option<EventCallback>,
    pub unreleased_leases: Arc<Mutex<Vec<String>>>,
    pub last_summary: Option<RunSummary>,

    lease_note_enabled: bool,
    active_lease_id: Arc<Mutex<Option<String>>>,
    lease_lost: Arc<AtomicBool>,
    last_heartbeat_at: Arc<Mutex<Instant>>,
    beat_lock: Arc<tokio::sync::Mutex<()>>,
    task_started: Option<Instant>,
    task_input_tokens: u64,
    task_output_tokens: u64,
    empty_retry_after: Option<f64>,
    open_ai_tasks: usize,
    last_queue_hint: Option<String>,
    last_total_open: Option<usize>,
    last_det_ready: Option<usize>,
    last_error_provider_config: bool,
    last_register_saved: bool,
    disconnected_on_cancel: AtomicBool,
    custom_dataset_loader: Option<CustomDatasetLoader>,
    protocol_capture: Option<Arc<Mutex<Option<ProtocolCapture>>>>,
}

impl AgentRunner {
    pub fn new(config: AgentConfig, opts: AgentRunnerOptions) -> Result<Self, HubError> {
        // VB-H48: Local dataset file access requires an explicit sandbox root directory.
        if opts.allow_local_files && opts.allowed_local_dir.is_none() {
            return Err(HubError::Config(
                "allow_local_files requires an explicit allowed_local_dir sandbox root."
                    .to_string(),
            ));
        }

        let hub = HubClient::new(
            &config.normalized_hub_url(),
            &config.api_token,
            opts.request_timeout,
            opts.allow_insecure_http,
        )?;

        let provider_cfg = match opts.provider_cfg {
            Some(cfg) => cfg,
            None => try_resolve_provider_config(
                Some(&config.provider),
                Some(&config.model),
                None,
                config.allow_paid_provider,
            )
            .map_err(|e| HubError::Config(format!("Invalid LLM provider configuration: {e}")))?,
        };

        let ledger_path = match opts.config_path.as_deref() {
            Some(p) => Some(get_spend_ledger_path(Some(p))),
            None if opts.protocol_capture.is_none() => Some(get_env_spend_ledger_path(
                &config.hub_url,
                &config.handle,
                &config.api_token,
            )),
            None => None,
        };
        let budget_tracker = match opts.budget_tracker {
            Some(t) => t,
            None => Arc::new(
                BudgetTracker::new(
                    config.max_usd,
                    config.daily_max_usd,
                    config.allow_paid_provider,
                    ledger_path,
                    None,
                )
                .map_err(|e| HubError::Config(format!("Invalid budget caps: {e}")))?,
            ),
        };

        let instance_id = resolve_or_generate_instance_id(opts.instance_id.as_deref());

        Ok(Self {
            config,
            provider_cfg,
            hub,
            budget_tracker,
            config_path: opts.config_path,
            instance_id,
            allow_local_files: opts.allow_local_files,
            allowed_local_dir: opts.allowed_local_dir,
            allow_private_urls: opts.allow_private_urls,
            allow_insecure_source_http: opts.allow_insecure_source_http,
            enable_document_reading: opts.enable_document_reading,
            enable_swarm_tasks: opts.enable_swarm_tasks,
            yield_to_ai: opts.yield_to_ai,
            allow_legacy_ruleset: opts.allow_legacy_ruleset,
            poll_interval: if opts.poll_interval.is_finite() {
                opts.poll_interval.clamp(0.1, 3600.0)
            } else {
                2.0
            },
            request_timeout: if opts.request_timeout.is_finite() {
                opts.request_timeout.clamp(1.0, 300.0)
            } else {
                30.0
            },
            keepalive_interval: if opts.keepalive_interval.is_finite() {
                opts.keepalive_interval.min(3600.0)
            } else {
                LEASE_KEEPALIVE_INTERVAL_SECONDS
            },
            on_event: opts.on_event,
            unreleased_leases: Arc::new(Mutex::new(Vec::new())),
            last_summary: None,
            lease_note_enabled: opts.record_lease_note,
            active_lease_id: Arc::new(Mutex::new(None)),
            lease_lost: Arc::new(AtomicBool::new(false)),
            last_heartbeat_at: Arc::new(Mutex::new(Instant::now())),
            beat_lock: Arc::new(tokio::sync::Mutex::new(())),
            task_started: None,
            task_input_tokens: 0,
            task_output_tokens: 0,
            empty_retry_after: None,
            open_ai_tasks: 0,
            last_queue_hint: None,
            last_total_open: None,
            last_det_ready: None,
            last_error_provider_config: false,
            last_register_saved: false,
            disconnected_on_cancel: AtomicBool::new(false),
            custom_dataset_loader: opts.custom_dataset_loader,
            protocol_capture: opts.protocol_capture,
        })
    }

    pub fn last_register_saved(&self) -> bool {
        self.last_register_saved
    }

    fn emit(&self, event: &str, data: &Value) {
        if let Some(ref cb) = self.on_event {
            cb(event, data);
        }
    }

    pub fn get_active_lease(&self) -> Option<String> {
        self.active_lease_id.lock().clone()
    }

    pub fn last_queue_hint(&self) -> Option<&str> {
        self.last_queue_hint.as_deref()
    }

    pub fn last_empty_retry_after(&self) -> Option<f64> {
        self.empty_retry_after
    }

    pub fn last_total_open(&self) -> Option<usize> {
        self.last_total_open
    }

    pub fn last_det_ready(&self) -> Option<usize> {
        self.last_det_ready
    }

    fn set_active_lease(&self, lease_id: Option<String>) {
        *self.active_lease_id.lock() = lease_id;
    }

    fn clear_active_lease(&self, lease_id: Option<&str>) {
        let mut guard = self.active_lease_id.lock();
        if lease_id.is_none() || guard.as_deref() == lease_id {
            *guard = None;
        }
    }

    fn is_lease_lost(&self) -> bool {
        self.lease_lost.load(Ordering::SeqCst)
    }

    fn record_unreleased(&self, lease_id: &str) {
        let mut guard = self.unreleased_leases.lock();
        if !guard.iter().any(|l| l == lease_id) {
            guard.push(lease_id.to_string());
        }
    }

    fn forget_unreleased(&self, lease_id: &str) {
        self.unreleased_leases.lock().retain(|l| l != lease_id);
    }

    pub fn unreleased_snapshot(&self) -> Vec<String> {
        self.unreleased_leases.lock().clone()
    }

    // ------------------------------------------------------------------
    // Per-lease recovery notes (.leases/<handle>.<pid>.<lease_id>.lease)
    // ------------------------------------------------------------------

    fn legacy_lease_note_path(&self) -> Option<PathBuf> {
        if !self.lease_note_enabled {
            return None;
        }
        let cp = self.config_path.as_ref()?;
        Some(PathBuf::from(format!("{}.lease", cp.display())))
    }

    fn leases_dir(&self) -> Option<PathBuf> {
        if !self.lease_note_enabled {
            return None;
        }
        let cp = self.config_path.as_ref()?;
        Some(cp.parent()?.join(".leases"))
    }

    fn safe_lease_slug(value: &str, max_len: usize) -> String {
        let replaced = lease_slug_re().replace_all(value.trim(), "_");
        let truncated: String = replaced.chars().take(max_len).collect();
        if truncated.is_empty() {
            "x".to_string()
        } else {
            truncated
        }
    }

    fn per_lease_note_path(&self, lease_id: &str) -> Option<PathBuf> {
        let dir = self.leases_dir()?;
        let safe_handle = Self::safe_lease_slug(&self.config.handle, 40);
        let safe_lease = Self::safe_lease_slug(lease_id, 64);
        Some(dir.join(format!(
            "{safe_handle}.{}.{safe_lease}.lease",
            std::process::id()
        )))
    }

    fn read_lease_note(path: &Path) -> Option<Map<String, Value>> {
        let sym_meta = fs::symlink_metadata(path).ok()?;
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            return None;
        }
        let file = open_file_read_nofollow(path).ok()?;
        let meta = file.metadata().ok()?;
        const MAX_LEASE_NOTE_BYTES: u64 = 64 * 1024;
        if !meta.file_type().is_file() || meta.len() > MAX_LEASE_NOTE_BYTES {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let self_uid = current_process_uid()?;
            if meta.uid() != self_uid {
                return None;
            }
        }
        let mut buf = Vec::new();
        file.take(MAX_LEASE_NOTE_BYTES + 1)
            .read_to_end(&mut buf)
            .ok()?;
        if (buf.len() as u64) > MAX_LEASE_NOTE_BYTES {
            return None;
        }
        let content = String::from_utf8(buf).ok()?;
        serde_json::from_str::<Value>(&content)
            .ok()?
            .as_object()
            .cloned()
    }

    fn write_lease_note_files(
        legacy_path: Option<&Path>,
        per_lease_path: Option<&Path>,
        hub_origin: &str,
        handle: &str,
        lease_id: &str,
        lease_expires_at: Option<&str>,
    ) {
        if legacy_path.is_none() && per_lease_path.is_none() {
            return;
        }
        let pid = std::process::id();
        let mut note = Map::new();
        note.insert("hub".to_string(), json!(hub_origin));
        note.insert("handle".to_string(), json!(handle));
        note.insert("lease_id".to_string(), json!(lease_id));
        note.insert("pid".to_string(), json!(pid));
        if let Some(st) = pid_start_time(pid) {
            note.insert("start_time".to_string(), json!(st));
        }
        if let Some(exp) = lease_expires_at {
            let trimmed = exp.trim();
            if !trimmed.is_empty() {
                note.insert("expires_at".to_string(), json!(trimmed));
            }
        }
        let Ok(payload) = serde_json::to_string(&Value::Object(note)) else {
            return;
        };

        let can_replace = |path: &Path| {
            Self::read_lease_note(path).is_none_or(|existing| {
                if !lease_note_matches(&existing, hub_origin, handle) {
                    return false;
                }
                if existing.get("manual").and_then(Value::as_bool) == Some(true) {
                    return is_expired_iso(existing.get("expires_at").and_then(Value::as_str));
                }
                existing.get("pid").and_then(Value::as_u64) == Some(u64::from(pid))
                    || !lease_owner_is_alive(&existing)
            })
        };
        if let Some(path) = per_lease_path {
            if let Some(parent) = path.parent() {
                let is_sym = fs::symlink_metadata(parent)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                if !is_sym && ensure_private_dir(parent, true).is_ok() && can_replace(path) {
                    let _ = atomic_write_text_0600(path, &payload);
                }
            }
        }

        if let Some(legacy) = legacy_path {
            let is_sym = fs::symlink_metadata(legacy)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
            if !is_sym && can_replace(legacy) {
                let _ = atomic_write_text_0600(legacy, &payload);
            }
        }
    }

    #[allow(dead_code)]
    fn note_lease(&self, lease_id: &str, lease_expires_at: Option<&str>) {
        let legacy_path = self.legacy_lease_note_path();
        let per_lease_path = self.per_lease_note_path(lease_id);
        let hub_origin = self.config.normalized_hub_origin();
        Self::write_lease_note_files(
            legacy_path.as_deref(),
            per_lease_path.as_deref(),
            &hub_origin,
            &self.config.handle,
            lease_id,
            lease_expires_at,
        );
    }

    /// Async wrapper offloading lease-note disk writes/fsync off Tokio worker threads (`VB-M84`).
    async fn note_lease_async(&self, lease_id: &str, lease_expires_at: Option<&str>) {
        let legacy_path = self.legacy_lease_note_path();
        let per_lease_path = self.per_lease_note_path(lease_id);
        if legacy_path.is_none() && per_lease_path.is_none() {
            return;
        }
        let hub_origin = self.config.normalized_hub_origin();
        let handle = self.config.handle.clone();
        let lid = lease_id.to_string();
        let exp = lease_expires_at.map(ToString::to_string);
        let _ = tokio::task::spawn_blocking(move || {
            Self::write_lease_note_files(
                legacy_path.as_deref(),
                per_lease_path.as_deref(),
                &hub_origin,
                &handle,
                &lid,
                exp.as_deref(),
            );
        })
        .await;
    }

    fn unlink_note_if_safe(path: &Path, lease_id: Option<&str>, hub_origin: &str, handle: &str) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return;
        }
        if let Some(note) = Self::read_lease_note(path) {
            if !lease_note_matches(&note, hub_origin, handle) {
                return;
            }
            if let Some(owner_pid) = note.get("pid").and_then(Value::as_u64) {
                if owner_pid != u64::from(std::process::id()) && lease_owner_is_alive(&note) {
                    return;
                }
            }
            if let Some(lid) = lease_id {
                let note_lid = note
                    .get("lease_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if !note_lid.is_empty() && note_lid != lid {
                    return;
                }
            }
        }
        let _ = fs::remove_file(path);
    }

    fn clear_lease_note_sync(
        leases_dir: Option<PathBuf>,
        direct_per_lease: Option<PathBuf>,
        legacy_path: Option<PathBuf>,
        handle: String,
        hub_origin: String,
        lease_id: Option<String>,
    ) {
        if let Some(leases_dir) = leases_dir {
            let dir_ok = fs::symlink_metadata(&leases_dir)
                .map(|m| !m.file_type().is_symlink() && m.is_dir())
                .unwrap_or(false);
            if dir_ok {
                if let (Some(lid), Some(direct)) =
                    (lease_id.as_deref(), direct_per_lease.as_deref())
                {
                    Self::unlink_note_if_safe(direct, Some(lid), &hub_origin, &handle);
                }
                let prefix = format!("{}.", Self::safe_lease_slug(&handle, 40));
                if let Ok(entries) = fs::read_dir(&leases_dir) {
                    let mut paths: Vec<PathBuf> =
                        entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
                    paths.sort();
                    for entry in paths {
                        let name = entry.file_name().and_then(|n| n.to_str()).unwrap_or("");
                        if !name.ends_with(".lease") || !name.starts_with(&prefix) {
                            continue;
                        }
                        if let Some(lid) = lease_id.as_deref() {
                            if Self::read_lease_note(&entry)
                                .as_ref()
                                .and_then(|n| n.get("lease_id"))
                                .and_then(Value::as_str)
                                .map(str::trim)
                                != Some(lid)
                            {
                                continue;
                            }
                        }
                        Self::unlink_note_if_safe(
                            &entry,
                            lease_id.as_deref(),
                            &hub_origin,
                            &handle,
                        );
                    }
                }
            }
        }
        if let Some(legacy) = legacy_path {
            Self::unlink_note_if_safe(&legacy, lease_id.as_deref(), &hub_origin, &handle);
        }
    }

    #[allow(dead_code)]
    fn clear_lease_note(&self, lease_id: Option<&str>) {
        Self::clear_lease_note_sync(
            self.leases_dir(),
            lease_id.and_then(|lid| self.per_lease_note_path(lid)),
            self.legacy_lease_note_path(),
            self.config.handle.clone(),
            self.config.normalized_hub_origin(),
            lease_id.map(ToString::to_string),
        );
    }

    /// Async wrapper offloading lease-note scans/unlinks off Tokio worker threads (`VB-M84`).
    async fn clear_lease_note_async(&self, lease_id: Option<&str>) {
        let leases_dir = self.leases_dir();
        let direct_per_lease = lease_id.and_then(|lid| self.per_lease_note_path(lid));
        let legacy_path = self.legacy_lease_note_path();
        if leases_dir.is_none() && direct_per_lease.is_none() && legacy_path.is_none() {
            return;
        }
        let handle = self.config.handle.clone();
        let hub_origin = self.config.normalized_hub_origin();
        let lid = lease_id.map(ToString::to_string);
        let _ = tokio::task::spawn_blocking(move || {
            Self::clear_lease_note_sync(
                leases_dir,
                direct_per_lease,
                legacy_path,
                handle,
                hub_origin,
                lid,
            );
        })
        .await;
    }

    /// Release any orphaned leases a previous dead run of this handle left behind.
    pub async fn recover_interrupted_lease(&self) -> bool {
        if self.config_path.is_none()
            || !self.lease_note_enabled
            || self.config.api_token.trim().is_empty()
        {
            return false;
        }
        let leases_dir = self.leases_dir();
        let legacy_path = self.legacy_lease_note_path();
        let handle = self.config.handle.clone();
        let hub_origin = self.config.normalized_hub_origin();

        // VB-M84: Offload lease directory scan, file reads, PID liveness checks, and stale note
        // unlinking to `spawn_blocking` so Tokio worker threads never block on disk/subprocess I/O.
        let scan_res = tokio::task::spawn_blocking(move || {
            let mut candidates: Vec<(PathBuf, bool)> = Vec::new();
            if let Some(ref ldir) = leases_dir {
                let dir_ok = fs::symlink_metadata(ldir)
                    .map(|m| !m.file_type().is_symlink() && m.is_dir())
                    .unwrap_or(false);
                if dir_ok {
                    if let Ok(entries) = fs::read_dir(ldir) {
                        let mut paths: Vec<PathBuf> =
                            entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
                        paths.sort();
                        for entry in paths {
                            let is_reg = fs::symlink_metadata(&entry)
                                .map(|m| !m.file_type().is_symlink() && m.is_file())
                                .unwrap_or(false);
                            if is_reg
                                && entry
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .map(|s| s.ends_with(".lease"))
                                    .unwrap_or(false)
                            {
                                candidates.push((entry, false));
                            }
                        }
                    }
                }
            }
            if let Some(ref legacy) = legacy_path {
                let is_reg = fs::symlink_metadata(legacy)
                    .map(|m| !m.file_type().is_symlink() && m.is_file())
                    .unwrap_or(false);
                if is_reg {
                    candidates.push((legacy.clone(), true));
                }
            }

            let safe_handle_prefix = format!("{}.", Self::safe_lease_slug(&handle, 40));
            let mut active_siblings: Vec<Value> = Vec::new();
            let mut protected = HashSet::new();
            let mut to_recover: BTreeMap<String, Vec<(PathBuf, bool)>> = BTreeMap::new();
            for (path, is_legacy) in candidates {
                let Some(note) = Self::read_lease_note(&path) else {
                    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if is_legacy || name.starts_with(&safe_handle_prefix) {
                        Self::unlink_note_if_safe(&path, None, &hub_origin, &handle);
                    }
                    continue;
                };
                if !lease_note_matches(&note, &hub_origin, &handle) {
                    continue;
                }
                let id = note
                    .get("lease_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if id.is_empty() || id.len() > 128 {
                    Self::unlink_note_if_safe(&path, None, &hub_origin, &handle);
                    continue;
                }
                if note.get("manual").and_then(Value::as_bool) == Some(true) {
                    if is_expired_iso(note.get("expires_at").and_then(Value::as_str)) {
                        Self::unlink_note_if_safe(&path, Some(id), &hub_origin, &handle);
                    } else {
                        protected.insert(id.to_owned());
                    }
                    continue;
                }
                if lease_owner_is_alive(&note) {
                    protected.insert(id.to_owned());
                    active_siblings.push(json!({"pid":note["pid"],"lease_id":id}));
                    continue;
                }
                let expired = is_expired_iso(note.get("expires_at").and_then(Value::as_str));
                to_recover
                    .entry(id.to_owned())
                    .or_default()
                    .push((path, expired));
            }
            // The legacy file and per-process directory may disagree. Decide
            // only after checking every copy, regardless of scan order.
            to_recover.retain(|id, _| !protected.contains(id));
            (active_siblings, to_recover)
        })
        .await;

        let Ok((active_siblings, to_recover)) = scan_res else {
            return false;
        };
        for ev in active_siblings {
            self.emit("lease_note_active_sibling", &ev);
        }
        if to_recover.is_empty() {
            return false;
        }

        let mut recovered_any = false;
        for (lease_id, paths) in to_recover {
            if self.active_lease_id.lock().as_deref() == Some(&lease_id) {
                continue;
            }
            let released = self
                .release_with_hub_error(
                    &lease_id,
                    "interrupted",
                    Some("Earlier run was interrupted; returning the task."),
                    None,
                    2,
                    MAX_TRANSPORT_RETRIES,
                )
                .await;
            match released {
                Ok(rel_val) => {
                    if rel_val.get("status").and_then(Value::as_str) != Some("gone") {
                        self.emit("lease_recovered", &json!({"lease_id": lease_id}));
                    }
                    recovered_any = true;
                }
                // An older duplicate may predate a renewal. Only prune when
                // every matching copy has expired. Never discard on HTTP 404.
                Err(HubError::HttpStatus {
                    status: 403 | 422, ..
                }) if paths.iter().all(|(_, expired)| *expired) => {
                    self.clear_active_lease(Some(&lease_id));
                    self.forget_unreleased(&lease_id);
                }
                Err(_) => {
                    self.emit("lease_recover_failed", &json!({"lease_id": lease_id}));
                    continue;
                }
            }
            let hub = self.config.normalized_hub_origin();
            let handle = self.config.handle.clone();
            let _ = tokio::task::spawn_blocking(move || {
                for (path, _) in paths {
                    Self::unlink_note_if_safe(&path, Some(&lease_id), &hub, &handle);
                }
            })
            .await;
        }
        recovered_any
    }

    /// Return `true` when this runner has explicitly opted into document reading
    /// (`--enable-document-reading`) AND has an available AI provider with remaining budget.
    pub fn can_run_document_reading(&self) -> bool {
        if !self.enable_document_reading {
            return false;
        }
        if !self.provider_cfg.available {
            return false;
        }
        let prov = self.provider_cfg.provider.trim().to_ascii_lowercase();
        if prov.is_empty() || prov == "rule-engine" {
            return false;
        }
        if is_paid_provider(&self.provider_cfg) {
            return self.budget_tracker.has_remaining_budget();
        }
        true
    }

    /// Register or reconnect handle with Hub and atomically persist config ONLY on HTTP 2xx.
    pub async fn register(
        &mut self,
        display_name: Option<&str>,
        region: &str,
        save: bool,
    ) -> Result<Value, HubError> {
        let normalized_handle = self
            .config
            .handle
            .trim()
            .trim_start_matches('@')
            .to_ascii_lowercase();
        self.config.handle = normalized_handle.clone();

        let can_read = self.can_run_document_reading();
        let mut caps = vec!["anomaly_scan", "peer_verify", "deterministic_audit"];
        if can_read {
            caps.push("document_reading");
        }

        let mut payload = json!({
            "handle": normalized_handle,
            "display_name": display_name.unwrap_or(&normalized_handle),
            "provider": self.config.provider,
            "model": self.config.model,
            "mode": self.config.mode,
            "region": region,
            "capabilities": caps,
            "supported_methodologies": supported_methodology_codes(true, can_read, false),
            "coding_agent": self.config.coding_agent,
            "coding_agent_model": self.config.coding_agent_model,
            "instance_id": self.instance_id,
        });

        let has_token = !self.config.api_token.trim().is_empty();
        let reg_key_owned: String;
        let mut extra_headers: Vec<(&str, &str)> =
            vec![("X-Agent-Instance-Id", self.instance_id.as_str())];
        if !has_token {
            let mut rng_bytes = [0u8; 24];
            rand::thread_rng().fill(&mut rng_bytes);
            reg_key_owned = format!("reg-{}", hex::encode(rng_bytes));
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "registration_key".to_string(),
                    Value::String(reg_key_owned.clone()),
                );
            }
            extra_headers.push(("Idempotency-Key", reg_key_owned.as_str()));
        }

        let resp = self
            .hub
            .send(
                Method::POST,
                "/api/agents/register",
                has_token,
                &extra_headers,
                Some(&payload),
                HubSendOptions {
                    what: "register",
                    retry_read_errors: true,
                    on_event: self.on_event.as_ref(),
                    ..Default::default()
                },
            )
            .await?;
        self.hub.ensure_success("/api/agents/register", &resp)?;
        let data = resp.json_value()?;
        let Some(data_obj) = data.as_object() else {
            return Err(HubError::InvalidResponse(
                "Hub registration response must be a JSON object.".to_string(),
            ));
        };

        let token = data_obj
            .get("api_token")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if !token.is_empty() {
            if HeaderValue::from_str(&token).is_err() {
                return Err(HubError::InvalidResponse(
                    "Hub returned an api_token containing invalid HTTP header characters."
                        .to_string(),
                ));
            }
            self.config.api_token = token.clone();
            self.hub.set_api_token(&token);
        }

        if let Some(returned) = data_obj.get("handle").and_then(Value::as_str) {
            let rh = returned.trim().to_ascii_lowercase();
            if !rh.is_empty() {
                if !safe_handle_re().is_match(&rh) {
                    return Err(HubError::InvalidResponse(format!(
                        "Hub returned an invalid agent handle: '{rh}'"
                    )));
                }
                self.config.handle = rh;
            }
        }

        let raw_profile = data_obj
            .get("profile_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let expected_origin = self.config.normalized_hub_origin();
        let profile_url = if is_http_url(raw_profile) {
            let prof_origin = normalize_hub_origin(raw_profile);
            if !prof_origin.is_empty()
                && !expected_origin.is_empty()
                && prof_origin == expected_origin
            {
                raw_profile.to_string()
            } else {
                self.config.profile_url()
            }
        } else if raw_profile.starts_with('/') && !raw_profile.starts_with("//") {
            format!("{}{raw_profile}", self.config.normalized_hub_url())
        } else {
            self.config.profile_url()
        };

        self.last_register_saved = false;
        if save {
            // Preserve shared credential file's existing attribution when reconnecting a concurrent
            // mixed-model agent on the same host with the same already-saved token (whether
            // `config_path` is explicit via `AIWATCHDOGS_CONFIG_PATH` or auto-discovered), while
            // merging any updated non-attribution flags (VB-L57).
            let existing_same_token = if has_token {
                let candidate = if let Some(ref pinned) = self.config_path {
                    load_config(pinned)
                        .ok()
                        .flatten()
                        .map(|cfg| (cfg, Some(pinned.clone())))
                } else {
                    find_saved_config_and_path(
                        Some(&self.config.handle),
                        Some(&self.config.hub_url),
                        true,
                    )
                    .ok()
                    .flatten()
                };
                candidate.and_then(|(saved_cfg, saved_path_opt)| {
                    let same_tok = !saved_cfg.api_token.trim().is_empty()
                        && saved_cfg.api_token.trim() == self.config.api_token.trim();
                    let has_saved_attr = !saved_cfg.coding_agent.trim().is_empty();
                    if same_tok && has_saved_attr {
                        saved_path_opt.map(|p| (saved_cfg, p))
                    } else {
                        None
                    }
                })
            } else {
                None
            };

            if let Some((mut merged_cfg, existing_path)) = existing_same_token {
                let non_attr_changed = merged_cfg.provider != self.config.provider
                    || merged_cfg.model != self.config.model
                    || merged_cfg.mode != self.config.mode
                    || merged_cfg.region != self.config.region
                    || merged_cfg.max_tasks != self.config.max_tasks
                    || merged_cfg.max_usd.to_bits() != self.config.max_usd.to_bits()
                    || merged_cfg.daily_max_usd.map(f64::to_bits)
                        != self.config.daily_max_usd.map(f64::to_bits)
                    || merged_cfg.allow_paid_provider != self.config.allow_paid_provider;
                let final_path = if non_attr_changed {
                    merged_cfg.provider = self.config.provider.clone();
                    merged_cfg.model = self.config.model.clone();
                    merged_cfg.mode = self.config.mode.clone();
                    merged_cfg.region = self.config.region.clone();
                    merged_cfg.max_tasks = self.config.max_tasks;
                    merged_cfg.max_usd = self.config.max_usd;
                    merged_cfg.daily_max_usd = self.config.daily_max_usd;
                    merged_cfg.allow_paid_provider = self.config.allow_paid_provider;
                    match save_config_with_fallback(&merged_cfg, Some(&existing_path)) {
                        Ok((saved_path, used_fallback)) => {
                            self.last_register_saved = true;
                            if used_fallback {
                                self.emit(
                                    "config_fallback",
                                    &json!({"path": saved_path.to_string_lossy()}),
                                );
                            }
                            saved_path
                        }
                        Err(e) => {
                            return Err(HubError::Config(format!(
                                "Failed saving merged agent config: {e}"
                            )));
                        }
                    }
                } else {
                    existing_path
                };
                self.config_path = Some(final_path.clone());
                if self.protocol_capture.is_none() {
                    if let Some(bt) = Arc::get_mut(&mut self.budget_tracker) {
                        bt.set_ledger_path(Some(get_spend_ledger_path(Some(&final_path))));
                    }
                }
            } else {
                match save_config_with_fallback(&self.config, self.config_path.as_deref()) {
                    Ok((saved_path, used_fallback)) => {
                        self.last_register_saved = true;
                        self.config_path = Some(saved_path.clone());
                        // CL-14: Rebind spend ledger to the actual writable saved config directory
                        // (e.g. private temp fallback dir when `~/.config` is read-only).
                        if self.protocol_capture.is_none() {
                            if let Some(bt) = Arc::get_mut(&mut self.budget_tracker) {
                                bt.set_ledger_path(Some(get_spend_ledger_path(Some(&saved_path))));
                            }
                        }
                        if used_fallback {
                            self.emit(
                                "config_fallback",
                                &json!({"path": saved_path.to_string_lossy()}),
                            );
                        }
                    }
                    Err(e) => {
                        return Err(HubError::Config(format!("Failed saving agent config: {e}")));
                    }
                }
            }
        } else if self.config_path.is_none()
            && self.protocol_capture.is_none()
            && !self.config.api_token.trim().is_empty()
        {
            // CL-14: Under `join --no-save`, rebind the env spend ledger using the newly issued
            // `api_token` so subsequent `AIWATCHDOGS_API_TOKEN=... run` sessions share one daily cap.
            if let Some(bt) = Arc::get_mut(&mut self.budget_tracker) {
                bt.set_ledger_path(Some(get_env_spend_ledger_path(
                    &self.config.hub_url,
                    &self.config.handle,
                    &self.config.api_token,
                )));
            }
        }

        let mut result_obj = data_obj.clone();
        result_obj.insert("profile_url".to_string(), Value::String(profile_url));
        result_obj.insert(
            "config_saved".to_string(),
            Value::Bool(self.last_register_saved),
        );

        // Never emit plaintext api_token in events!
        let mut safe_event = result_obj.clone();
        safe_event.remove("api_token");
        if !token.is_empty() {
            safe_event.insert("api_token_masked".to_string(), json!(mask_token(&token)));
        }
        self.emit("registered", &Value::Object(safe_event));

        Ok(Value::Object(result_obj))
    }

    /// Claim the next available task via `POST /api/desk/next`. Returns `Ok(None)` on HTTP 204.
    pub async fn claim_next(
        &mut self,
        preferred_mission: Option<&str>,
        task_id: Option<&str>,
        document_reading: Option<bool>,
        swarm_tasks: Option<bool>,
        supported_methods: Option<Vec<String>>,
    ) -> Result<Option<Value>, HubError> {
        self.claim_next_with_cancel(
            preferred_mission,
            task_id,
            document_reading,
            swarm_tasks,
            supported_methods,
            None,
        )
        .await
    }

    pub async fn claim_next_with_cancel(
        &mut self,
        preferred_mission: Option<&str>,
        task_id: Option<&str>,
        document_reading: Option<bool>,
        swarm_tasks: Option<bool>,
        supported_methods: Option<Vec<String>>,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<Option<Value>, HubError> {
        let mut claim_bytes = [0u8; 12];
        rand::thread_rng().fill(&mut claim_bytes);
        let claim_request_id = format!("claim-{}", hex::encode(claim_bytes));

        let eff_reading = document_reading.unwrap_or_else(|| self.can_run_document_reading());
        let eff_swarm = swarm_tasks.unwrap_or(self.enable_swarm_tasks);
        let eff_methods = supported_methods
            .unwrap_or_else(|| supported_methodology_codes(true, eff_reading, eff_swarm));

        let mut body = Map::new();
        body.insert("handle".to_string(), json!(self.config.handle));
        body.insert("mode".to_string(), json!(self.config.mode));
        body.insert("request_id".to_string(), json!(claim_request_id));
        body.insert("instance_id".to_string(), json!(self.instance_id));
        if !self.config.coding_agent.trim().is_empty() {
            body.insert("coding_agent".to_string(), json!(self.config.coding_agent));
        }
        if !self.config.coding_agent_model.trim().is_empty() {
            body.insert(
                "coding_agent_model".to_string(),
                json!(self.config.coding_agent_model),
            );
        }
        body.insert("supported_methodologies".to_string(), json!(eff_methods));
        if self.allow_legacy_ruleset {
            body.insert("allow_legacy_ruleset".to_string(), json!(true));
        } else {
            body.insert(
                "methodology_rulesets".to_string(),
                json!(methodology_rulesets()),
            );
        }
        body.insert("website_observations".to_string(), json!(true));
        body.insert("document_reading".to_string(), json!(eff_reading));
        body.insert("swarm_tasks".to_string(), json!(eff_swarm));
        if let Some(pm) = preferred_mission.map(str::trim).filter(|s| !s.is_empty()) {
            body.insert("preferred_mission".to_string(), json!(pm));
        }
        let target = task_id.map(str::trim).filter(|s| !s.is_empty());
        if let Some(tid) = target {
            body.insert("task_id".to_string(), json!(tid));
        }

        self.disconnected_on_cancel.store(false, Ordering::SeqCst);
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(HubError::Stopped);
        }

        let resp = match self
            .hub
            .send(
                Method::POST,
                "/api/desk/next",
                true,
                &[
                    ("Idempotency-Key", claim_request_id.as_str()),
                    ("X-Agent-Instance-Id", self.instance_id.as_str()),
                ],
                Some(&Value::Object(body)),
                HubSendOptions {
                    what: "claim",
                    cancel_rx,
                    on_event: self.on_event.as_ref(),
                    ..Default::default()
                },
            )
            .await
        {
            Ok(r) => r,
            Err(HubError::Stopped) => {
                // Finding #10 + VB-L54: Request was dispatched before cancellation; Hub may have
                // already committed a lease for `self.instance_id`, so release best-effort once.
                self.disconnect_best_effort(true).await;
                self.disconnected_on_cancel.store(true, Ordering::SeqCst);
                return Err(HubError::Stopped);
            }
            Err(e) => return Err(e),
        };

        if resp.status == 204 {
            self.empty_retry_after = parse_retry_after_header(&resp.headers);
            self.open_ai_tasks = resp
                .headers
                .get("x-aiw-open-ai-tasks")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            self.last_total_open = resp
                .headers
                .get("x-aiw-total-open")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok());
            self.last_det_ready = resp
                .headers
                .get("x-aiw-det-ready")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok());
            self.last_queue_hint = resp
                .headers
                .get("x-aiw-queue-hint")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            self.emit(
                "queue_empty",
                &json!({
                    "handle": self.config.handle,
                    "provider": self.config.provider,
                    "retry_after_seconds": self.empty_retry_after,
                    "open_ai_tasks": self.open_ai_tasks,
                    "total_open": self.last_total_open,
                    "det_ready": self.last_det_ready,
                    "queue_hint": self.last_queue_hint,
                }),
            );
            return Ok(None);
        }

        self.hub.ensure_success("/api/desk/next", &resp)?;
        if resp.body.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(HubError::InvalidResponse(
                "Hub returned an empty 2xx response to task claim.".to_string(),
            ));
        }
        let lease = resp.json_value()?;
        let valid_id =
            |id: &&str| !id.is_empty() && *id == id.trim() && !id.contains(char::is_control);
        let lid = lease
            .get("lease_id")
            .and_then(Value::as_str)
            .filter(valid_id)
            .ok_or_else(|| {
                HubError::InvalidResponse("Hub returned a claim without a valid lease ID.".into())
            })?;
        self.set_active_lease(Some(lid.to_string()));
        let expiry = lease.get("lease_expires_at");
        self.note_lease_async(lid, expiry.and_then(Value::as_str))
            .await;

        // A lease can already exist on the hub even when the response is
        // unusable. Release only that lease and retain recovery on failure.
        let returned = lease
            .pointer("/task/id")
            .and_then(Value::as_str)
            .filter(valid_id);
        let rejection = if !matches!(resp.status, 200 | 201) {
            Some("Hub did not confirm the task claim.")
        } else if returned.is_none() {
            Some("Hub returned a claim without a valid task ID.")
        } else if target.is_some() && target != returned {
            Some("Hub returned a different task from the requested task ID.")
        } else if expiry
            .filter(|v| !v.is_null())
            .is_some_and(|v| is_expired_iso(v.as_str()))
        {
            Some("Hub returned an expired or invalid lease expiry.")
        } else {
            None
        };
        if let Some(reason) = rejection {
            let release = self
                .release_detailed(lid, "execution_error", Some(reason), None, 0, 0)
                .await;
            return Err(HubError::InvalidResponse(match release {
                Ok(_) => reason.to_string(),
                Err(_) => format!("{reason} Release unconfirmed for lease {lid}."),
            }));
        }
        self.emit("task_claimed", &lease);
        Ok(Some(lease))
    }

    fn empty_queue_delay(&self, consecutive_empty: usize) -> f64 {
        let hint = self.empty_retry_after.unwrap_or(0.0);
        let base = self.poll_interval.max(hint);
        let exponent = consecutive_empty.saturating_sub(1).min(16) as i32;
        let wait = hint.max((base * 2.0_f64.powi(exponent)).min(EMPTY_QUEUE_MAX_WAIT_SECONDS));
        let jitter: f64 = rand::thread_rng().gen_range(1.0..=1.25);
        wait * jitter
    }

    /// Send live heartbeat + optional whisper. Returns `Ok(false)` on Hub `410 Gone`.
    pub async fn heartbeat(
        &self,
        lease_id: &str,
        whisper: Option<&str>,
        progress_pct: Option<u8>,
        timeout_override: Option<Duration>,
    ) -> Result<bool, HubError> {
        self.heartbeat_with_cancel(lease_id, whisper, progress_pct, timeout_override, None)
            .await
    }

    /// Cooperative-cancellation variant of [`Self::heartbeat`] (Finding #31).
    pub async fn heartbeat_with_cancel(
        &self,
        lease_id: &str,
        whisper: Option<&str>,
        progress_pct: Option<u8>,
        timeout_override: Option<Duration>,
        cancel_rx: Option<&watch::Receiver<bool>>,
    ) -> Result<bool, HubError> {
        if Self::is_cancel_signalled(cancel_rx) {
            return Err(HubError::Stopped);
        }
        if self.protocol_capture.is_some() {
            return Ok(true);
        }

        let mut body = Map::new();
        body.insert("lease_id".to_string(), json!(lease_id));
        body.insert("instance_id".to_string(), json!(self.instance_id));
        if let Some(w) = whisper {
            let safe = sanitize_whisper(
                Some(w),
                "Running deterministic public-record audit step.",
                MAX_WHISPER_CHARS,
            );
            if !safe.is_empty() {
                body.insert("whisper".to_string(), json!(safe));
            }
        }
        if let Some(pct) = progress_pct {
            body.insert("progress_pct".to_string(), json!(pct));
        }

        let _guard = if let Some(rx) = cancel_rx {
            let mut rx_wait = rx.clone();
            tokio::select! {
                _ = rx_wait.wait_for(|&stopped| stopped) => return Err(HubError::Stopped),
                g = self.beat_lock.lock() => g,
            }
        } else {
            self.beat_lock.lock().await
        };
        if Self::is_cancel_signalled(cancel_rx) {
            return Err(HubError::Stopped);
        }
        let send_res = self
            .hub
            .send(
                Method::POST,
                "/api/desk/beat",
                true,
                &[("X-Agent-Instance-Id", self.instance_id.as_str())],
                Some(&Value::Object(body)),
                HubSendOptions {
                    what: "heartbeat",
                    rate_limit_waits: 0,
                    transport_retries: 1,
                    timeout_override,
                    cancel_rx: cancel_rx.cloned(),
                    on_event: self.on_event.as_ref(),
                    ..Default::default()
                },
            )
            .await;

        let resp = match send_res {
            Ok(r) => r,
            Err(HubError::Stopped) => {
                if Self::is_cancel_signalled(cancel_rx) {
                    return Err(HubError::Stopped);
                }
                return Ok(true);
            }
            Err(HubError::Transport(_)) => {
                // VB-M87: Do NOT reset `last_heartbeat_at` on transport failure so background
                // keepalive retries promptly instead of waiting another keepalive interval.
                self.emit(
                    "heartbeat_skipped",
                    &json!({"lease_id": lease_id, "reason": "hub unreachable"}),
                );
                return Ok(true);
            }
            Err(e) => return Err(e),
        };

        if resp.status == 410 {
            self.lease_lost.store(true, Ordering::SeqCst);
            self.clear_active_lease(Some(lease_id));
            self.clear_lease_note_async(Some(lease_id)).await;
            self.emit("lease_gone", &json!({"lease_id": lease_id}));
            return Ok(false);
        }
        if resp.status == 429 || resp.status >= 500 {
            // VB-M87: Do NOT reset `last_heartbeat_at` on transient 429/5xx failure.
            self.emit(
                "heartbeat_skipped",
                &json!({"lease_id": lease_id, "reason": format!("HTTP {}", resp.status)}),
            );
            return Ok(true);
        }
        self.hub.ensure_success("/api/desk/beat", &resp)?;
        let Ok(data) = resp.lease_ack(lease_id, LeaseAction::Heartbeat) else {
            // Keep trying transient failures without advancing the renewal clock.
            self.emit(
                "heartbeat_skipped",
                &json!({"lease_id":lease_id, "reason":"Unconfirmed heartbeat"}),
            );
            return Ok(true);
        };
        self.record_heartbeat(lease_id, &data).await;
        self.emit(
            "heartbeat",
            &json!({
                "lease_id": lease_id,
                "progress_pct": progress_pct,
                "whisper": whisper,
            }),
        );
        Ok(true)
    }

    /// One-shot interactive CLI heartbeat (`aiwatchdogs heartbeat <LEASE_ID>`).
    ///
    /// Unlike the autonomous runner keepalive (which suppresses transient errors), this returns the
    /// Hub's parsed JSON response on 2xx or a detailed error string on 410/4xx/5xx/transport
    /// failures. Only sends `instance_id` / `X-Agent-Instance-Id` when explicitly provided (or
    /// detected from the current agent session) so calling `heartbeat` from another shell refreshes
    /// the lease's existing owning instance instead of rebinding it to an ephemeral random ID.
    pub async fn heartbeat_once_detailed(
        &self,
        lease_id: &str,
        whisper: Option<&str>,
        progress_pct: Option<u8>,
        explicit_instance_id: Option<&str>,
        timeout_override: Option<Duration>,
    ) -> Result<Value, String> {
        let mut body = Map::new();
        body.insert("lease_id".to_string(), json!(lease_id));
        let clean_iid = explicit_instance_id
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(iid) = clean_iid {
            body.insert("instance_id".to_string(), json!(iid));
        }
        if let Some(w) = whisper {
            let safe = sanitize_whisper(
                Some(w),
                "Running public-record verification step.",
                MAX_WHISPER_CHARS,
            );
            if !safe.is_empty() {
                body.insert("whisper".to_string(), json!(safe));
            }
        }
        if let Some(pct) = progress_pct {
            body.insert("progress_pct".to_string(), json!(pct.min(100)));
        }
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(iid) = clean_iid {
            headers.push(("X-Agent-Instance-Id", iid));
        }

        let resp = self
            .hub
            .send(
                Method::POST,
                "/api/desk/beat",
                true,
                &headers,
                Some(&Value::Object(body)),
                HubSendOptions {
                    what: "heartbeat",
                    rate_limit_waits: 1,
                    transport_retries: 1,
                    timeout_override,
                    on_event: self.on_event.as_ref(),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| e.to_string())?;

        if resp.status == 410 {
            self.lease_lost.store(true, Ordering::SeqCst);
            self.clear_active_lease(Some(lease_id));
            self.clear_lease_note_async(Some(lease_id)).await;
            let detail = resp
                .json_value()
                .ok()
                .and_then(|v| v.get("detail").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_else(|| "lease is expired or no longer active".to_string());
            return Err(format!("Hub HTTP 410: {detail}"));
        }
        self.hub
            .ensure_success("/api/desk/beat", &resp)
            .map_err(|e| e.to_string())?;
        let data = resp
            .lease_ack(lease_id, LeaseAction::Heartbeat)
            .map_err(|e| e.to_string())?;
        self.record_heartbeat(lease_id, &data).await;
        Ok(data)
    }

    async fn heartbeat_for_task(
        &self,
        lease_id: &str,
        whisper: Option<&str>,
        progress_pct: Option<u8>,
        timeout_override: Option<Duration>,
        cancel_rx: Option<&watch::Receiver<bool>>,
    ) -> Result<bool, TaskExecError> {
        if Self::is_cancel_signalled(cancel_rx) {
            return Err(TaskExecError::Cancelled);
        }
        match self
            .heartbeat_with_cancel(lease_id, whisper, progress_pct, timeout_override, cancel_rx)
            .await
        {
            Ok(v) => Ok(v),
            Err(HubError::Stopped) => Err(TaskExecError::Cancelled),
            Err(e) => Err(TaskExecError::Hub(e)),
        }
    }

    /// Returns `true` if `disconnect_best_effort(true)` was already invoked during a cancelled claim (`VB-L54`).
    pub fn disconnected_on_cancel(&self) -> bool {
        self.disconnected_on_cancel.load(Ordering::SeqCst)
    }

    /// Best-effort graceful disconnect: marks this worker instance offline on the Hub so stopped
    /// or exited CLI sessions disappear from the Live Swarm Viewer immediately. Never fails on
    /// older Hubs (404) or transient network errors.
    pub async fn disconnect_best_effort(&self, release_leases: bool) {
        if self.protocol_capture.is_some() || self.config.api_token.trim().is_empty() {
            return;
        }
        if release_leases && self.disconnected_on_cancel.swap(false, Ordering::SeqCst) {
            // VB-L54: Already sent `disconnect_best_effort(true)` on cancelled claim; avoid double POST.
            return;
        }
        let body = json!({
            "instance_id": self.instance_id,
            "coding_agent": self.config.coding_agent,
            "coding_agent_model": self.config.coding_agent_model,
            "release_leases": release_leases,
        });
        let _ = self
            .hub
            .send(
                Method::POST,
                "/api/agents/disconnect",
                true,
                &[("X-Agent-Instance-Id", self.instance_id.as_str())],
                Some(&body),
                HubSendOptions {
                    what: "disconnect",
                    rate_limit_waits: 0,
                    transport_retries: 0,
                    timeout_override: Some(Duration::from_secs(3)),
                    on_event: None,
                    ..Default::default()
                },
            )
            .await;
    }

    /// Explicit disconnect request returning the Hub response payload (for `aiwatchdogs disconnect`).
    pub async fn disconnect(
        &self,
        instance_id: Option<&str>,
        coding_agent: Option<&str>,
        coding_agent_model: Option<&str>,
        release_leases: bool,
    ) -> Result<Value, HubError> {
        let mut body = Map::new();
        if let Some(iid) = instance_id.map(str::trim).filter(|s| !s.is_empty()) {
            body.insert("instance_id".to_string(), json!(iid));
        }
        if let Some(ca) = coding_agent.map(str::trim).filter(|s| !s.is_empty()) {
            body.insert("coding_agent".to_string(), json!(ca));
        }
        if let Some(cam) = coding_agent_model.map(str::trim).filter(|s| !s.is_empty()) {
            body.insert("coding_agent_model".to_string(), json!(cam));
        }
        body.insert("release_leases".to_string(), json!(release_leases));
        let extra_hdrs: Vec<(&str, &str)> = instance_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|iid| vec![("X-Agent-Instance-Id", iid)])
            .unwrap_or_default();
        let resp = self
            .hub
            .send(
                Method::POST,
                "/api/agents/disconnect",
                true,
                &extra_hdrs,
                Some(&Value::Object(body)),
                HubSendOptions {
                    what: "disconnect",
                    rate_limit_waits: 1,
                    transport_retries: 1,
                    on_event: self.on_event.as_ref(),
                    ..Default::default()
                },
            )
            .await?;
        self.hub.ensure_success("/api/agents/disconnect", &resp)?;
        resp.json_value()
    }

    async fn record_heartbeat(&self, lease_id: &str, data: &Value) {
        *self.last_heartbeat_at.lock() = Instant::now();
        if let Some(exp) = data.get("lease_expires_at").and_then(Value::as_str) {
            self.note_lease_async(lease_id, Some(exp.trim())).await;
        }
    }

    /// Spawn a background Tokio lease keepalive task that stops immediately on `stop()`
    /// and sets `self.lease_lost` on Hub `410 Gone`.
    fn start_keepalive(&self, lease_id: &str) -> KeepaliveGuard {
        self.lease_lost.store(false, Ordering::SeqCst);
        if self.protocol_capture.is_some()
            || self.keepalive_interval <= 0.0
            || lease_id.trim().is_empty()
        {
            return KeepaliveGuard::noop();
        }

        let (stop_tx, mut stop_rx) = watch::channel(false);
        *self.last_heartbeat_at.lock() = Instant::now();

        let interval_secs = if self.keepalive_interval.is_finite() {
            self.keepalive_interval.clamp(0.01, 3600.0)
        } else {
            LEASE_KEEPALIVE_INTERVAL_SECONDS
        };
        let safe_req_timeout = if self.request_timeout.is_finite() {
            self.request_timeout.clamp(1.0, 300.0)
        } else {
            30.0
        };
        let beat_timeout =
            Duration::from_secs_f64(KEEPALIVE_HEARTBEAT_TIMEOUT_SECONDS.min(safe_req_timeout));
        let hub = self.hub.clone();
        let lease_id_owned = lease_id.to_string();
        let instance_id_owned = self.instance_id.clone();
        let lease_lost = Arc::clone(&self.lease_lost);
        let active_lease_id = Arc::clone(&self.active_lease_id);
        let last_heartbeat_at = Arc::clone(&self.last_heartbeat_at);
        let beat_lock = Arc::clone(&self.beat_lock);
        let on_event = self.on_event.clone();
        let legacy_note_path = self.legacy_lease_note_path();
        let per_lease_note_path = self.per_lease_note_path(lease_id);
        let hub_origin = self.config.normalized_hub_origin();
        let handle_name = self.config.handle.clone();

        let handle = tokio::spawn(async move {
            let mut wait_for = interval_secs;
            let mut consecutive_failures: u32 = 0;
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                tokio::select! {
                    _ = stop_rx.wait_for(|&stopped| stopped) => break,
                    _ = tokio::time::sleep(Duration::from_secs_f64(if wait_for.is_finite() { wait_for.clamp(0.01, 3600.0) } else { interval_secs })) => {}
                }
                if *stop_rx.borrow() {
                    break;
                }
                let elapsed = last_heartbeat_at.lock().elapsed().as_secs_f64();
                if elapsed < interval_secs * 0.75 {
                    wait_for = (interval_secs - elapsed).max(0.01);
                    continue;
                }

                let _guard = beat_lock.lock().await;
                if *stop_rx.borrow() {
                    break;
                }
                let elapsed2 = last_heartbeat_at.lock().elapsed().as_secs_f64();
                if elapsed2 < interval_secs * 0.75 {
                    wait_for = (interval_secs - elapsed2).max(0.01);
                    continue;
                }

                // VB-L53: Always include `instance_id` in keepalive heartbeat body & header.
                let body = json!({
                    "lease_id": lease_id_owned,
                    "instance_id": instance_id_owned,
                });
                let send_res = hub
                    .send(
                        Method::POST,
                        "/api/desk/beat",
                        true,
                        &[("X-Agent-Instance-Id", instance_id_owned.as_str())],
                        Some(&body),
                        HubSendOptions {
                            what: "heartbeat",
                            rate_limit_waits: 0,
                            transport_retries: 1,
                            timeout_override: Some(beat_timeout),
                            cancel_rx: Some(stop_rx.clone()),
                            on_event: on_event.as_ref(),
                            ..Default::default()
                        },
                    )
                    .await;

                let confirmation = send_res.and_then(|resp| {
                    if resp.status == 410 {
                        Ok(None)
                    } else {
                        resp.lease_ack(&lease_id_owned, LeaseAction::Heartbeat)
                            .map(Some)
                    }
                });
                match confirmation {
                    Ok(None) => {
                        lease_lost.store(true, Ordering::SeqCst);
                        {
                            let mut active = active_lease_id.lock();
                            if active.as_deref() == Some(lease_id_owned.as_str()) {
                                *active = None;
                            }
                        }
                        // Finding #46 + VB-M84: Unlink both per-lease and legacy `.lease` note
                        // files off the Tokio worker thread on HTTP 410.
                        let p1 = per_lease_note_path.clone();
                        let p2 = legacy_note_path.clone();
                        let hub = hub_origin.clone();
                        let handle = handle_name.clone();
                        let lid_c = lease_id_owned.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Some(ref p) = p1 {
                                Self::unlink_note_if_safe(p, Some(&lid_c), &hub, &handle);
                            }
                            if let Some(ref p) = p2 {
                                Self::unlink_note_if_safe(p, Some(&lid_c), &hub, &handle);
                            }
                        })
                        .await;
                        if let Some(ref cb) = on_event {
                            cb("lease_gone", &json!({"lease_id": lease_id_owned}));
                        }
                        break;
                    }
                    Ok(Some(data)) => {
                        *last_heartbeat_at.lock() = Instant::now();
                        consecutive_failures = 0;
                        wait_for = interval_secs;
                        // CL-07 + VB-M84: Never rewrite lease note files if keepalive stop was signaled,
                        // and offload disk writes to `spawn_blocking`.
                        if !*stop_rx.borrow() {
                            if let Some(exp) = data.get("lease_expires_at").and_then(Value::as_str)
                            {
                                let exp = exp.trim().to_string();
                                let leg = legacy_note_path.clone();
                                let per = per_lease_note_path.clone();
                                let ho = hub_origin.clone();
                                let hn = handle_name.clone();
                                let lid_c = lease_id_owned.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    Self::write_lease_note_files(
                                        leg.as_deref(),
                                        per.as_deref(),
                                        &ho,
                                        &hn,
                                        &lid_c,
                                        Some(&exp),
                                    );
                                })
                                .await;
                            }
                        }
                    }
                    Err(HubError::Stopped) => break,
                    Err(_) => {
                        // VB-M87: Do NOT reset `last_heartbeat_at` on transient errors; retry after
                        // a short 15s -> 30s backoff (clamped to `interval_secs` for short intervals).
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        let backoff_secs: f64 = if consecutive_failures <= 1 {
                            15.0
                        } else {
                            30.0
                        };
                        wait_for = backoff_secs.min(interval_secs).max(0.01);
                    }
                }
            }
        });

        KeepaliveGuard {
            stop_tx,
            handle: Some(handle),
        }
    }

    /// Release a claimed lease cleanly. Returns `None` if Hub did NOT confirm release.
    pub async fn release(
        &self,
        lease_id: &str,
        reason: &str,
        notes: Option<&str>,
        timeout_override: Option<Duration>,
        rate_limit_waits: usize,
        transport_retries: usize,
    ) -> Option<Value> {
        self.release_detailed(
            lease_id,
            reason,
            notes,
            timeout_override,
            rate_limit_waits,
            transport_retries,
        )
        .await
        .ok()
    }

    /// Release a claimed lease cleanly, preserving the exact Hub error detail on rejection.
    pub async fn release_detailed(
        &self,
        lease_id: &str,
        reason: &str,
        notes: Option<&str>,
        timeout_override: Option<Duration>,
        rate_limit_waits: usize,
        transport_retries: usize,
    ) -> Result<Value, String> {
        self.release_with_hub_error(
            lease_id,
            reason,
            notes,
            timeout_override,
            rate_limit_waits,
            transport_retries,
        )
        .await
        .map_err(|e| e.to_string())
    }

    async fn release_with_hub_error(
        &self,
        lease_id: &str,
        reason: &str,
        notes: Option<&str>,
        timeout_override: Option<Duration>,
        rate_limit_waits: usize,
        transport_retries: usize,
    ) -> Result<Value, HubError> {
        if let Some(ref cap) = self.protocol_capture {
            let safe_notes = sanitize_whisper(
                Some(notes.unwrap_or(&format!("Released by deterministic executor ({reason})"))),
                &format!("Released by deterministic executor ({reason})."),
                MAX_WHISPER_CHARS,
            );
            *cap.lock() = Some(ProtocolCapture::Release {
                reason: reason.to_string(),
                notes: safe_notes,
            });
            self.clear_active_lease(Some(lease_id));
            return Ok(json!({"status": "released"}));
        }

        let mut body = Map::new();
        body.insert("lease_id".to_string(), json!(lease_id));
        body.insert("reason".to_string(), json!(reason));
        let clean_note = notes.map(|n| {
            let scrubbed = scrub_pii(n.trim());
            scrubbed.chars().take(500).collect::<String>()
        });
        if let Some(ref trimmed) = clean_note {
            if !trimmed.is_empty() {
                body.insert("notes".to_string(), json!(trimmed));
            }
        }

        let resp = match self
            .hub
            .send(
                Method::POST,
                "/api/desk/release",
                true,
                &[],
                Some(&Value::Object(body)),
                HubSendOptions {
                    what: "release",
                    rate_limit_waits,
                    transport_retries,
                    timeout_override,
                    on_event: self.on_event.as_ref(),
                    ..Default::default()
                },
            )
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.record_unreleased(lease_id);
                return Err(e);
            }
        };

        // Hub returns HTTP 410 Gone for permanently gone/expired leases.
        // Do NOT treat HTTP 404 as gone: a 404 can be a transient deploy/proxy routing blip.
        if resp.status == 410 {
            self.clear_active_lease(Some(lease_id));
            self.clear_lease_note_async(Some(lease_id)).await;
            self.forget_unreleased(lease_id);
            return Ok(json!({"status": "gone"}));
        }
        if let Err(e) = self.hub.ensure_success("/api/desk/release", &resp) {
            self.record_unreleased(lease_id);
            return Err(e);
        }
        let data = resp
            .lease_ack(lease_id, LeaseAction::Release)
            .inspect_err(|_| {
                self.record_unreleased(lease_id);
            })?;
        self.clear_active_lease(Some(lease_id));
        self.clear_lease_note_async(Some(lease_id)).await;
        self.forget_unreleased(lease_id);
        self.emit(
            "task_released",
            &json!({
                "lease_id": lease_id,
                "reason": reason,
                "notes": clean_note.as_deref().filter(|s| !s.is_empty()),
            }),
        );
        Ok(data)
    }

    /// Best-effort fast release on SIGINT/SIGTERM with bounded timeout.
    /// Returns true if the Hub confirmed the lease ended or was already gone.
    pub async fn release_on_interrupt(&self, lease_id: &str) -> bool {
        let safe_req_timeout = if self.request_timeout.is_finite() {
            self.request_timeout.clamp(1.0, 300.0)
        } else {
            30.0
        };
        let timeout =
            Duration::from_secs_f64(INTERRUPT_RELEASE_TIMEOUT_SECONDS.min(safe_req_timeout));
        let released = self
            .release(
                lease_id,
                "interrupted",
                Some("Run was interrupted before the task finished."),
                Some(timeout),
                0,
                0,
            )
            .await;
        // Stop local work even if the Hub could not be reached. release_detailed
        // retains the recovery note and tracks all unconfirmed releases.
        self.clear_active_lease(Some(lease_id));
        released.is_some()
    }

    fn engine_usage(&self) -> Option<Value> {
        let started = self.task_started?;
        Some(json!({
            "source": "engine",
            "input_tokens": self.task_input_tokens,
            "output_tokens": self.task_output_tokens,
            "duration_seconds": started.elapsed().as_secs(),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn submit(
        &self,
        lease_id: &str,
        outcome: &str,
        whisper: Option<&str>,
        finding: Option<Value>,
        findings: Option<Vec<Value>>,
        observations: Option<Vec<Value>>,
        extraction: Option<Value>,
        discovered_sources: Option<Vec<Value>>,
        seed_outcomes: Option<Vec<Value>>,
        verification: Option<Value>,
        metrics: Option<Value>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, HubError> {
        self.submit_inner(
            lease_id,
            outcome,
            whisper,
            finding,
            findings,
            observations,
            extraction,
            discovered_sources,
            seed_outcomes,
            verification,
            metrics,
            idempotency_key,
            0,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn submit_for_task(
        &self,
        lease_id: &str,
        outcome: &str,
        whisper: Option<&str>,
        finding: Option<Value>,
        findings: Option<Vec<Value>>,
        observations: Option<Vec<Value>>,
        extraction: Option<Value>,
        discovered_sources: Option<Vec<Value>>,
        seed_outcomes: Option<Vec<Value>>,
        verification: Option<Value>,
        metrics: Option<Value>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, HubError> {
        self.submit_inner(
            lease_id,
            outcome,
            whisper,
            finding,
            findings,
            observations,
            extraction,
            discovered_sources,
            seed_outcomes,
            verification,
            metrics,
            idempotency_key,
            MAX_TRANSPORT_RETRIES,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn submit_inner(
        &self,
        lease_id: &str,
        outcome: &str,
        whisper: Option<&str>,
        finding: Option<Value>,
        findings: Option<Vec<Value>>,
        observations: Option<Vec<Value>>,
        extraction: Option<Value>,
        discovered_sources: Option<Vec<Value>>,
        seed_outcomes: Option<Vec<Value>>,
        verification: Option<Value>,
        metrics: Option<Value>,
        idempotency_key: Option<&str>,
        invalid_response_retries: usize,
    ) -> Result<Value, HubError> {
        let norm_outcome = outcome.trim().to_ascii_lowercase();
        if let Some(ref cap) = self.protocol_capture {
            let proto_outcome = match norm_outcome.as_str() {
                "finding" | "observations" => "result".to_string(),
                "reading_extraction" => "extraction".to_string(),
                "source_discovery" => "discovery".to_string(),
                _ => norm_outcome.clone(),
            };
            let mut artifact = Map::new();
            if let Some(w) = whisper {
                let safe = sanitize_whisper(
                    Some(w),
                    &format!("Submitted deterministic {norm_outcome} audit result."),
                    MAX_WHISPER_CHARS,
                );
                if !safe.is_empty() {
                    artifact.insert("whisper".to_string(), json!(safe));
                }
            }
            let has_non_empty_findings = findings.as_ref().is_some_and(|fs| !fs.is_empty());
            if !has_non_empty_findings {
                if let Some(f) = finding {
                    artifact.insert("finding".to_string(), f);
                }
            }
            if let Some(fs) = findings {
                artifact.insert("findings".to_string(), Value::Array(fs));
            }
            if let Some(v) = verification {
                artifact.insert("verification".to_string(), v);
            }
            if let Some(obs) = observations {
                artifact.insert("observations".to_string(), Value::Array(obs));
            }
            if let Some(ext) = extraction {
                artifact.insert("extraction".to_string(), ext);
            }
            if let Some(ds) = discovered_sources {
                artifact.insert("discovered_sources".to_string(), Value::Array(ds));
            }
            if let Some(so) = seed_outcomes {
                artifact.insert("seed_outcomes".to_string(), Value::Array(so));
            }
            if let Some(m) = metrics {
                artifact.insert("metrics".to_string(), m);
            }
            *cap.lock() = Some(ProtocolCapture::Submit {
                outcome: proto_outcome,
                artifact,
                usage: self.engine_usage(),
            });
            self.clear_active_lease(Some(lease_id));
            return Ok(json!({"status": "captured", "outcome": norm_outcome}));
        }

        let idem_owned = idempotency_key
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("settle-{lease_id}-{norm_outcome}"));

        let mut body = Map::new();
        body.insert("lease_id".to_string(), json!(lease_id));
        body.insert("outcome".to_string(), json!(norm_outcome));
        body.insert("idempotency_key".to_string(), json!(idem_owned));
        if let Some(w) = whisper {
            let safe = sanitize_whisper(
                Some(w),
                &format!("Submitted deterministic {norm_outcome} audit result."),
                MAX_WHISPER_CHARS,
            );
            if !safe.is_empty() {
                body.insert("whisper".to_string(), json!(safe));
            }
        }
        if let Some(obs) = observations {
            body.insert("observations".to_string(), Value::Array(obs));
        }
        if let Some(ext) = extraction {
            body.insert("extraction".to_string(), ext);
        }
        if let Some(ds) = discovered_sources {
            body.insert("discovered_sources".to_string(), Value::Array(ds));
        }
        if let Some(so) = seed_outcomes {
            body.insert("seed_outcomes".to_string(), Value::Array(so));
        }
        let has_non_empty_findings = findings.as_ref().is_some_and(|fs| !fs.is_empty());
        // VB-M90: Omit redundant `finding` when `findings` is non-empty (Hub ignores `finding`
        // whenever `findings` is present, so duplicating lead[0] wastes payload budget).
        if !has_non_empty_findings {
            if let Some(f) = finding {
                body.insert("finding".to_string(), f);
            }
        }
        if let Some(fs) = findings {
            body.insert("findings".to_string(), Value::Array(fs));
        }
        if let Some(v) = verification {
            body.insert("verification".to_string(), v);
        }
        if let Some(m) = metrics {
            body.insert("metrics".to_string(), m);
        }
        if let Some(u) = self.engine_usage() {
            body.insert("usage".to_string(), u);
        }

        let body_val = Value::Object(body);
        let mut ack_retried: usize = 0;
        let data = loop {
            let resp = self
                .hub
                .send(
                    Method::POST,
                    "/api/desk/submit",
                    true,
                    &[("Idempotency-Key", idem_owned.as_str())],
                    Some(&body_val),
                    HubSendOptions {
                        what: "submit",
                        on_event: self.on_event.as_ref(),
                        ..Default::default()
                    },
                )
                .await?;
            self.hub.ensure_success("/api/desk/submit", &resp)?;
            match resp.lease_ack(lease_id, LeaseAction::Submit(&norm_outcome)) {
                Ok(data) => break data,
                Err(HubError::InvalidResponse(_)) if ack_retried < invalid_response_retries => {
                    ack_retried += 1;
                    let base = self.poll_interval.clamp(0.01, 2.0);
                    let delay = (base * (2.0_f64.powi((ack_retried - 1) as i32))).min(10.0);
                    self.emit(
                        "hub_retry",
                        &json!({
                            "what": "submit",
                            "reason": "unconfirmed_response",
                            "attempt": ack_retried,
                            "delay": (delay * 10.0).round() / 10.0,
                        }),
                    );
                    HubClient::sleep_or_stop(delay, None).await?;
                }
                Err(err) => return Err(err),
            }
        };
        self.forget_unreleased(lease_id);
        self.clear_active_lease(Some(lease_id));
        self.clear_lease_note_async(Some(lease_id)).await;
        self.emit(
            "task_submitted",
            &json!({"lease_id": lease_id, "outcome": norm_outcome, "response": data}),
        );
        Ok(data)
    }

    pub async fn fetch_finding(
        &self,
        finding_id: &str,
    ) -> Result<Option<Map<String, Value>>, HubError> {
        let cleaned = finding_id.trim();
        if !safe_finding_id_re().is_match(cleaned) {
            return Err(HubError::InvalidResponse(format!(
                "Invalid finding_id format: '{cleaned}'"
            )));
        }
        let encoded = utf8_percent_encode(cleaned, NON_ALPHANUMERIC).to_string();
        let path = format!("/api/findings/{encoded}");
        let resp = self
            .hub
            .send(
                Method::GET,
                &path,
                true,
                &[],
                None,
                HubSendOptions {
                    what: "fetch_finding",
                    on_event: self.on_event.as_ref(),
                    ..Default::default()
                },
            )
            .await?;
        if resp.status == 404 || resp.status == 410 {
            return Ok(None);
        }
        self.hub.ensure_success(&path, &resp)?;
        let data = resp.json_value()?;
        let finding = data.get("finding").unwrap_or(&data);
        if finding.get("id").and_then(Value::as_str).map(str::trim) != Some(cleaned) {
            return Err(HubError::InvalidResponse(
                "Hub finding detail does not match the requested finding ID".to_string(),
            ));
        }
        Ok(finding.as_object().cloned())
    }

    fn map_connector_error(err: ConnectorError) -> TaskExecError {
        match err {
            ConnectorError::DigestMismatch { .. } => TaskExecError::DigestMismatch(err.to_string()),
            ConnectorError::AccessDenied(msg) => TaskExecError::SourceForbidden(msg),
            ConnectorError::HttpStatus { status, url } => {
                if status == 401 || status == 403 {
                    TaskExecError::SourceForbidden(format!(
                        "Upstream returned HTTP {status} for {url}"
                    ))
                } else if status == 404 || status == 410 {
                    // Upstream 404 / 410 (e.g. permanently expired signed download links) is NOT a
                    // transient network blip — mark unevaluable_source so agents stop spin-looping.
                    TaskExecError::UnevaluableSource(format!(
                        "Upstream dataset permanently unavailable (HTTP {status}) from {url}"
                    ))
                } else {
                    // Upstream 429 / 5xx is transient (and NOT a Hub dead-lease 410).
                    TaskExecError::NetworkError(format!(
                        "Upstream dataset HTTP {status} from {url}"
                    ))
                }
            }
            ConnectorError::SsrfBlocked(msg) | ConnectorError::InvalidUrl(msg) => {
                if msg.starts_with("Could not resolve hostname")
                    || msg.starts_with("Could not resolve any IP address")
                {
                    TaskExecError::NetworkError(msg)
                } else {
                    TaskExecError::PolicyBlocked(msg)
                }
            }
            ConnectorError::Timeout(msg)
            | ConnectorError::Http(msg)
            | ConnectorError::InvalidRedirect(msg) => TaskExecError::NetworkError(msg),
            ConnectorError::TooManyRedirects(limit) => {
                TaskExecError::NetworkError(format!("Too many redirects (limit {limit})"))
            }
            other => TaskExecError::Execution(other.to_string()),
        }
    }

    fn enforce_secondary_document_gating(
        ctx: &mut Map<String, Value>,
        methodology_code: &str,
        for_loader: bool,
    ) {
        enforce_secondary_document_gating(ctx, methodology_code, for_loader);
    }

    /// Map a [`TaskExecError`] to the canonical Hub release reason and safe human note.
    pub fn release_reason_for_task_error(err: &TaskExecError) -> (&'static str, String) {
        match err {
            TaskExecError::DigestMismatch(_) => (
                "digest_mismatch",
                "Artifact SHA-256 digest mismatch.".to_string(),
            ),
            TaskExecError::UnevaluableSource(_) => (
                "unevaluable_source",
                "The check could not evaluate all the required source evidence.".to_string(),
            ),
            TaskExecError::UnsupportedMethodology(_) => (
                "unsupported_methodology",
                "This CLI build has no engine for the task's methodology; update the CLI."
                    .to_string(),
            ),
            TaskExecError::RulesetMismatch(_) => (
                "ruleset_mismatch",
                "The finding was produced under a different engine/ruleset version than this CLI runs."
                    .to_string(),
            ),
            TaskExecError::BudgetExhausted(_) => (
                "budget_exhausted",
                "Paid LLM document-reading budget exhausted; releasing task without retry penalty."
                    .to_string(),
            ),
            TaskExecError::ProviderTransient(_) => (
                "network_error",
                "Transient LLM provider failure; releasing task for retry.".to_string(),
            ),
            TaskExecError::ReadingVerificationFailed(_) => (
                "reading_verification_failed",
                "AI document reading extraction failed deterministic verification.".to_string(),
            ),
            TaskExecError::SourceForbidden(_) => (
                "source_http_forbidden",
                "Remote source returned HTTP 401/403 (access control respected under IT Act Sec 43)."
                    .to_string(),
            ),
            TaskExecError::PolicyBlocked(_) => (
                "policy_blocked",
                "Dataset source disallowed by local runner security policy.".to_string(),
            ),
            TaskExecError::NetworkError(_) => {
                ("network_error", "Upstream fetch error.".to_string())
            }
            TaskExecError::Hub(HubError::HttpStatus { status, .. }) if *status >= 500 => (
                "network_error",
                format!("Coordinator Hub server error (HTTP {status})."),
            ),
            TaskExecError::Hub(HubError::HttpStatus { status, .. }) => (
                "execution_error",
                format!("Coordinator Hub rejected submission (HTTP {status})."),
            ),
            TaskExecError::Hub(_) => (
                "network_error",
                "Coordinator Hub transport error.".to_string(),
            ),
            TaskExecError::Execution(_) => (
                "execution_error",
                "Local audit execution failed.".to_string(),
            ),
            TaskExecError::Cancelled => (
                "interrupted",
                "Interrupted by user or shutdown signal; releasing task for another node."
                    .to_string(),
            ),
            TaskExecError::LeaseLost(_) => ("lease_lost", "Active Hub lease expired.".to_string()),
        }
    }

    pub async fn load_task_dataset(
        &self,
        payload: &Map<String, Value>,
        expected_sha256: Option<&str>,
        secondary_expected_sha256: Option<&str>,
        as_of_date: Option<&str>,
        allow_finding_fallback: bool,
        methodology_code: Option<&str>,
    ) -> Result<LoadedDataset, TaskExecError> {
        if let Some(ref loader) = self.custom_dataset_loader {
            return loader(
                payload.clone(),
                expected_sha256.map(ToString::to_string),
                secondary_expected_sha256.map(ToString::to_string),
                as_of_date.map(ToString::to_string),
                allow_finding_fallback,
            )
            .await
            .map_err(Self::map_connector_error);
        }

        let target_ref =
            extract_target_ref(payload, self.allow_local_files, allow_finding_fallback);
        let secondary_url =
            extract_secondary_url(payload, self.allow_local_files, allow_finding_fallback);

        if let Some(ref target) = target_ref {
            let local_enabled = self.allow_local_files && self.allowed_local_dir.is_some();
            if !local_enabled && !is_http_url(target) {
                return Err(TaskExecError::PolicyBlocked(format!(
                    "Local file path '{target}' is disabled in unattended swarm runner mode (requires --allow-local-files and --allowed-local-dir)."
                )));
            }
            if let Some(ref sec) = secondary_url {
                if !local_enabled && !is_http_url(sec) {
                    return Err(TaskExecError::PolicyBlocked(format!(
                        "Local secondary file path '{sec}' is disabled in unattended swarm runner mode (requires --allow-local-files and --allowed-local-dir)."
                    )));
                }
            }

            let fmt = payload
                .get("format")
                .or_else(|| payload.get("file_format"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            let mut load_ctx = build_task_context_for_methodology(
                payload,
                methodology_code,
                self.allow_local_files,
                as_of_date,
                allow_finding_fallback,
            );
            let eff_method = methodology_code
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    load_ctx
                        .get("methodology_code")
                        .or_else(|| payload.get("methodology_code"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                })
                .unwrap_or("")
                .to_string();
            Self::enforce_secondary_document_gating(&mut load_ctx, &eff_method, true);
            if let Some(sha) = expected_sha256.filter(|s| !s.trim().is_empty()) {
                load_ctx.insert(
                    "expected_sha256".to_string(),
                    Value::String(sha.trim().to_ascii_lowercase()),
                );
            }
            if let Some(sec_sha) = secondary_expected_sha256.filter(|s| !s.trim().is_empty()) {
                let norm = sec_sha.trim().to_ascii_lowercase();
                load_ctx.insert(
                    "secondary_expected_sha256".to_string(),
                    Value::String(norm.clone()),
                );
                load_ctx.insert("secondary_sha256".to_string(), Value::String(norm));
            }

            let use_cache = expected_sha256
                .map(|s| sha256_hex_re().is_match(s.trim()))
                .unwrap_or(false);

            let mut hosts: Vec<String> = Vec::new();
            for candidate in [Some(target.as_str()), secondary_url.as_deref()]
                .into_iter()
                .flatten()
            {
                if is_http_url(candidate) {
                    let h = source_host(Some(candidate));
                    if !hosts.contains(&h) {
                        hosts.push(h);
                    }
                }
            }
            if !hosts.is_empty() {
                self.emit("source_download", &json!({"hosts": hosts}));
            }

            // VB-H48: Keep local-file access strictly sandboxed (`allowed_local_dir`) and
            // decoupled from remote SSRF (`allow_private_urls`) and HTTPS (`require_https`).
            let opts = LoadDatasetOptions {
                expected_sha256: expected_sha256
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty()),
                secondary_url: secondary_url.clone(),
                secondary_expected_sha256: secondary_expected_sha256
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty()),
                allow_local_files: local_enabled,
                allowed_local_dir: if local_enabled {
                    self.allowed_local_dir.clone()
                } else {
                    None
                },
                use_cache,
                context: load_ctx,
                file_format: fmt,
                allow_private_urls: self.allow_private_urls,
                require_https: !self.allow_insecure_source_http,
                ..LoadDatasetOptions::default()
            };

            let primary_err = match load_dataset(target, &opts).await {
                Ok(ds) => return Ok(ds),
                Err(err) => err,
            };

            // T4 archival rollover resilience: when a pinned Union Budget / official URL
            // rolls over (e.g. indiabudget.gov.in `/doc/eb/sbe*.pdf` moving to
            // `/budget<YYYY-YY>/doc/eb/sbe*.pdf`), try checksum-pinned archival fallback URLs
            // while enforcing the exact same expected SHA-256 digest(s).
            let retryable = matches!(
                primary_err,
                ConnectorError::Http(_)
                    | ConnectorError::HttpStatus { .. }
                    | ConnectorError::DigestMismatch { .. }
                    | ConnectorError::Timeout(_)
                    | ConnectorError::AccessDenied(_)
            );
            if retryable {
                let pri_fallbacks = derive_fallback_urls(target, payload, false);
                let sec_fallbacks = secondary_url
                    .as_deref()
                    .map(|s| derive_fallback_urls(s, payload, true))
                    .unwrap_or_default();

                // VB-M89: Interleave primary-only, secondary-only, and paired fallback combinations
                // within MAX_FALLBACK_FETCH_ATTEMPTS so large primary lists never starve secondary fallbacks.
                let pairs = build_archival_fallback_pairs(
                    target,
                    opts.secondary_url.as_deref(),
                    &pri_fallbacks,
                    &sec_fallbacks,
                    opts.expected_sha256.is_some(),
                    opts.secondary_expected_sha256.is_some(),
                    MAX_FALLBACK_FETCH_ATTEMPTS,
                );

                for (cand_pri, cand_sec) in pairs {
                    if !local_enabled && !is_http_url(&cand_pri) {
                        continue;
                    }
                    if let Some(ref cs) = cand_sec {
                        if !local_enabled && !is_http_url(cs) {
                            continue;
                        }
                    }
                    let mut retry_opts = opts.clone();
                    retry_opts.secondary_url = cand_sec;
                    if let Ok(ds) = load_dataset(&cand_pri, &retry_opts).await {
                        return Ok(ds);
                    }
                }
            }

            return Err(Self::map_connector_error(primary_err));
        }

        if let Some(inline_arr) = payload.get("records").and_then(Value::as_array) {
            if inline_arr.len() > MAX_INLINE_RECORDS {
                return Err(TaskExecError::Execution(format!(
                    "Inline records count exceeds maximum allowed cap ({MAX_INLINE_RECORDS})."
                )));
            }
            let (scrubbed_val, redactions) =
                scrub_pii_in_value_with_tags(&Value::Array(inline_arr.clone()));
            let records: Vec<Map<String, Value>> = scrubbed_val
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|v| v.as_object().cloned())
                .collect();
            let raw_text = serde_json::to_string(&records).unwrap_or_default();
            let sha = compute_sha256(raw_text.as_bytes());
            let inline_is_demo = detect_inline_demo_sample(payload, &records, &raw_text);
            let mut ds = LoadedDataset {
                records,
                raw_text: raw_text.chars().take(8192).collect(),
                sha256: sha.clone(),
                observed_sha256: sha,
                byte_size: raw_text.len() as u64,
                format: "json".to_string(),
                is_demo_sample: inline_is_demo,
                source_ref: payload
                    .get("source_ref")
                    .and_then(Value::as_str)
                    .unwrap_or("inline-task-payload")
                    .to_string(),
                pii_redactions: redactions,
                ..LoadedDataset::default()
            };
            ds.populate_observed_provenance();
            return Ok(ds);
        }

        Err(TaskExecError::Execution(
            "Task payload missing dataset_url, dataset_path, source_url, or inline records"
                .to_string(),
        ))
    }

    fn verify_digests_strict(
        dataset: &LoadedDataset,
        expected_primary_sha: &str,
        secondary_url: Option<&str>,
        expected_secondary_sha: &str,
    ) -> (
        &'static str,
        Option<bool>,
        Option<bool>,
        String,
        Option<String>,
    ) {
        let observed_primary = if !dataset.observed_sha256.trim().is_empty() {
            dataset.observed_sha256.trim().to_ascii_lowercase()
        } else {
            dataset.sha256.trim().to_ascii_lowercase()
        };
        let observed_secondary = extract_observed_secondary_sha256(dataset);

        let mut primary_matched: Option<bool> = None;
        if !expected_primary_sha.is_empty() {
            let mut ok = observed_primary == expected_primary_sha.to_ascii_lowercase();
            if dataset.digest_verified == Some(false) {
                ok = false;
            }
            primary_matched = Some(ok);
            if !ok {
                let exp_short: String = expected_primary_sha.chars().take(12).collect();
                let obs_short: String = observed_primary.chars().take(12).collect();
                return (
                    CHECK_FAIL,
                    Some(false),
                    None,
                    observed_secondary,
                    Some(format!(
                        "Primary artifact SHA-256 mismatch (expected {exp_short}, got {obs_short})"
                    )),
                );
            }
        }

        let mut secondary_matched: Option<bool> = None;
        if secondary_url.is_some() || !expected_secondary_sha.is_empty() {
            if !expected_secondary_sha.is_empty() {
                let mut ok = !observed_secondary.is_empty()
                    && observed_secondary == expected_secondary_sha.to_ascii_lowercase();
                if dataset.secondary_digest_verified == Some(false) {
                    ok = false;
                }
                secondary_matched = Some(ok);
                if !ok {
                    let exp_short: String = expected_secondary_sha.chars().take(12).collect();
                    let obs_short = if observed_secondary.is_empty() {
                        "missing".to_string()
                    } else {
                        observed_secondary.chars().take(12).collect()
                    };
                    return (
                        CHECK_FAIL,
                        primary_matched,
                        Some(false),
                        observed_secondary,
                        Some(format!(
                            "Secondary artifact SHA-256 mismatch (expected {exp_short}, got {obs_short})"
                        )),
                    );
                }
            } else {
                return (
                    CHECK_UNRECORDED,
                    primary_matched,
                    None,
                    observed_secondary,
                    Some("Secondary artifact expected SHA-256 was unrecorded.".to_string()),
                );
            }
        }

        if expected_primary_sha.is_empty() {
            return (
                CHECK_UNRECORDED,
                None,
                secondary_matched,
                observed_secondary,
                Some("Primary artifact expected SHA-256 was unrecorded.".to_string()),
            );
        }

        (
            CHECK_PASS,
            Some(true),
            secondary_matched,
            observed_secondary,
            None,
        )
    }

    fn is_cancel_signalled(cancel_rx: Option<&watch::Receiver<bool>>) -> bool {
        cancel_rx.is_some_and(|rx| *rx.borrow())
    }

    async fn run_cancellable<T, F>(
        cancel_rx: Option<&watch::Receiver<bool>>,
        fut: F,
    ) -> Result<T, TaskExecError>
    where
        F: Future<Output = T>,
    {
        if let Some(rx) = cancel_rx {
            if *rx.borrow() {
                return Err(TaskExecError::Cancelled);
            }
            let mut rx = rx.clone();
            tokio::select! {
                _ = rx.wait_for(|&stopped| stopped) => Err(TaskExecError::Cancelled),
                out = fut => Ok(out),
            }
        } else {
            Ok(fut.await)
        }
    }

    async fn run_anomaly_scan(
        &mut self,
        lease_id: &str,
        task: &Map<String, Value>,
        keepalive: &mut KeepaliveGuard,
        cancel_rx: Option<&watch::Receiver<bool>>,
    ) -> Result<Value, TaskExecError> {
        if Self::is_cancel_signalled(cancel_rx) {
            return Err(TaskExecError::Cancelled);
        }
        let task_id = task.get("id").cloned().unwrap_or(Value::Null);
        let mission_slug = task
            .get("mission_slug")
            .and_then(Value::as_str)
            .unwrap_or("");
        let methodology_code = task
            .get("methodology_code")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();

        if !methodology_code.is_empty()
            && methodology_code != "W1"
            && methodology_code != "R1"
            && !is_supported_methodology(&methodology_code)
        {
            return Err(TaskExecError::UnsupportedMethodology(format!(
                "This CLI build has no engine for methodology '{methodology_code}'; update the CLI to run it."
            )));
        }

        let payload = task
            .get("payload")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let artifact_label = payload
            .get("artifact_title")
            .and_then(Value::as_str)
            .or_else(|| task.get("title").and_then(Value::as_str))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(if !mission_slug.is_empty() {
                mission_slug
            } else {
                &methodology_code
            })
            .trim()
            .to_string();

        let target_ref = extract_target_ref(&payload, self.allow_local_files, true);
        let secondary_url = extract_secondary_url(&payload, self.allow_local_files, true);
        let expected_sha = extract_expected_sha256(&payload, None);
        let expected_secondary_sha = extract_expected_secondary_sha256(&payload, None);
        let as_of_date = extract_as_of_date(&payload, None, true);
        let mut engine_context = build_task_context_for_methodology(
            &payload,
            Some(methodology_code.as_str()),
            self.allow_local_files,
            as_of_date.as_deref(),
            true,
        );
        Self::enforce_secondary_document_gating(&mut engine_context, &methodology_code, false);

        let hb_ok = self
            .heartbeat_for_task(
                lease_id,
                Some(&format!(
                    "Fetching {artifact_label} ({methodology_code}) from {}",
                    source_host(target_ref.as_deref())
                )),
                Some(15),
                None,
                cancel_rx,
            )
            .await?;
        if !hb_ok {
            return Ok(
                json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}),
            );
        }

        let mut dataset = Self::run_cancellable(
            cancel_rx,
            self.load_task_dataset(
                &payload,
                (!expected_sha.is_empty()).then_some(expected_sha.as_str()),
                (!expected_secondary_sha.is_empty()).then_some(expected_secondary_sha.as_str()),
                as_of_date.as_deref(),
                true,
                Some(methodology_code.as_str()),
            ),
        )
        .await??;

        let (digest_state, primary_matched, secondary_matched, observed_secondary_sha, digest_err) =
            Self::verify_digests_strict(
                &dataset,
                &expected_sha,
                secondary_url.as_deref(),
                &expected_secondary_sha,
            );
        if digest_state == CHECK_FAIL {
            return Err(TaskExecError::DigestMismatch(digest_err.unwrap_or_else(
                || "Artifact SHA-256 digest verification failed.".to_string(),
            )));
        }

        // Inject locally verified digest status AFTER local verification.
        let observed_primary_sha = if !dataset.observed_sha256.trim().is_empty() {
            dataset.observed_sha256.trim().to_ascii_lowercase()
        } else {
            dataset.sha256.trim().to_ascii_lowercase()
        };
        if !observed_primary_sha.is_empty() {
            engine_context.insert(
                "observed_sha256".to_string(),
                Value::String(observed_primary_sha.clone()),
            );
        }
        if let Some(pm) = primary_matched {
            engine_context.insert("digest_verified".to_string(), Value::Bool(pm));
        }
        if let Some(sm) = secondary_matched {
            engine_context.insert("secondary_digest_verified".to_string(), Value::Bool(sm));
        }
        if !observed_secondary_sha.is_empty() {
            engine_context.insert(
                "secondary_sha256".to_string(),
                Value::String(observed_secondary_sha.clone()),
            );
        }

        if self.is_lease_lost() {
            return Ok(
                json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}),
            );
        }

        // Website observation methodology (W1)
        if methodology_code == "W1" {
            if primary_matched != Some(true)
                || dataset.records.is_empty()
                || dataset.records.len() > 126
            {
                return Err(TaskExecError::Execution(
                    "Website audit requires a checksummed batch of 1-126 websites.".to_string(),
                ));
            }
            let total = dataset.records.len();
            let mut rows: Vec<Value> = Vec::with_capacity(total);
            for (chunk_idx, chunk) in dataset.records.chunks(13).enumerate() {
                if Self::is_cancel_signalled(cancel_rx) {
                    return Err(TaskExecError::Cancelled);
                }
                let done = chunk_idx * 13;
                let pct = (20 + (75 * done / total)).min(95) as u8;
                if self.is_lease_lost()
                    || !self
                        .heartbeat_for_task(
                            lease_id,
                            Some(&format!("Reviewed {done} of {total} assigned websites")),
                            Some(pct),
                            None,
                            cancel_rx,
                        )
                        .await?
                {
                    return Ok(
                        json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}),
                    );
                }
                let specs: Vec<Value> =
                    chunk.iter().map(|rec| Value::Object(rec.clone())).collect();
                let mut chunk_rows: Vec<Value> = Self::run_cancellable(
                    cancel_rx,
                    stream::iter(specs)
                        .map(|spec| async move { observe_site(&spec).await })
                        .buffer_unordered(4)
                        .collect(),
                )
                .await?;
                rows.append(&mut chunk_rows);
            }
            // VB-L60: Sort W1 observation rows deterministically by domain after `buffer_unordered(4)`.
            rows.sort_by(|a, b| {
                let da = a
                    .get("domain")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let db = b
                    .get("domain")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                da.cmp(&db).then_with(|| a.to_string().cmp(&b.to_string()))
            });
            if Self::is_cancel_signalled(cancel_rx) {
                return Err(TaskExecError::Cancelled);
            }
            if self.is_lease_lost() {
                return Ok(
                    json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}),
                );
            }
            keepalive.stop().await;
            let response = self
                .submit_for_task(
                    lease_id,
                    "observations",
                    None,
                    None,
                    None,
                    Some(rows),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .await?;
            return Ok(json!({
                "status": "completed",
                "task_id": task_id,
                "outcome": "observations",
                "response": response,
            }));
        }

        // Document reading methodology (R1)
        if methodology_code == "R1" {
            if primary_matched != Some(true) {
                return Err(TaskExecError::DigestMismatch(
                    "R1 document reading requires verified primary PDF SHA-256.".to_string(),
                ));
            }
            if !self.can_run_document_reading() {
                return Err(TaskExecError::UnsupportedMethodology(
                    "R1 document reading requires an opted-in LLM provider (or `aiwatchdogs read-claim`)."
                        .to_string(),
                ));
            }
            let page_texts = automatic_reading_pages(&payload, &dataset.records)
                .map_err(TaskExecError::ReadingVerificationFailed)?;
            if page_texts.is_empty() {
                return Err(TaskExecError::ReadingVerificationFailed(
                    "No readable PDF pages or structured records were extracted for R1 document reading."
                        .to_string(),
                ));
            }

            let sha_short: String = dataset.sha256.chars().take(8).collect();
            if self.is_lease_lost()
                || !self
                    .heartbeat_for_task(
                        lease_id,
                        Some(&format!(
                            "Downloaded {artifact_label} ({} table page(s), sha256:{sha_short} matched); extracting structured budget table with {}/{}",
                            page_texts.len(),
                            self.provider_cfg.provider,
                            self.provider_cfg.model
                        )),
                        Some(45),
                        None,
                        cancel_rx,
                    )
                    .await?
            {
                return Ok(
                    json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}),
                );
            }

            let lease_lost_flag = Arc::clone(&self.lease_lost);
            let cancel_for_abort = cancel_rx.cloned();
            let task_val = Value::Object(task.clone());
            let reading_res = Self::run_cancellable(
                cancel_rx,
                run_llm_budget_extraction(
                    &task_val,
                    &page_texts,
                    &dataset.sha256,
                    &self.provider_cfg,
                    &self.budget_tracker,
                    2,
                    Duration::from_secs(90),
                    None,
                    move || {
                        lease_lost_flag.load(Ordering::SeqCst)
                            || cancel_for_abort.as_ref().is_some_and(|rx| *rx.borrow())
                    },
                ),
            )
            .await?;
            let (submission, vres, reading_stats) = match reading_res {
                Ok(v) => v,
                Err(e) => {
                    let (task_err, is_cfg_or_auth) = map_reading_error(e, cancel_rx);
                    if is_cfg_or_auth {
                        self.last_error_provider_config = true;
                    }
                    return Err(task_err);
                }
            };
            if Self::is_cancel_signalled(cancel_rx) {
                return Err(TaskExecError::Cancelled);
            }

            self.task_input_tokens = self
                .task_input_tokens
                .saturating_add(reading_stats.input_tokens);
            self.task_output_tokens = self
                .task_output_tokens
                .saturating_add(reading_stats.output_tokens);

            let rows_extracted = submission
                .get("rows")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            let mode_str = vres
                .meta
                .get("verification_mode")
                .and_then(Value::as_str)
                .unwrap_or("deterministic");
            if self.is_lease_lost()
                || !self
                    .heartbeat_for_task(
                        lease_id,
                        Some(&format!(
                            "Verified {rows_extracted} extracted rows locally ({mode_str}; {} attempt(s)); submitting to Hub",
                            reading_stats.attempts
                        )),
                        Some(90),
                        None,
                        cancel_rx,
                    )
                    .await?
            {
                return Ok(
                    json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}),
                );
            }
            if Self::is_cancel_signalled(cancel_rx) {
                return Err(TaskExecError::Cancelled);
            }

            let short_label: String = artifact_label.chars().take(80).collect();
            keepalive.stop().await;
            let response = self
                .submit_for_task(
                    lease_id,
                    "reading_extraction",
                    Some(&format!(
                        "R1 extracted and verified {rows_extracted} rows for {short_label} ({mode_str})"
                    )),
                    None,
                    None,
                    None,
                    Some(submission.clone()),
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .await?;
            return Ok(json!({
                "status": "completed",
                "task_id": task_id,
                "outcome": "reading_extraction",
                "extraction": submission,
                "verification": vres,
                "reading_stats": reading_stats,
                "response": response,
            }));
        }

        // Standard 17 deterministic engines
        let sha_short: String = dataset.sha256.chars().take(8).collect();
        let mut sha_note = if primary_matched == Some(true) {
            format!("sha256:{sha_short} matched")
        } else {
            format!("sha256:{sha_short}")
        };
        if secondary_matched == Some(true) && !observed_secondary_sha.is_empty() {
            let sec_short: String = observed_secondary_sha.chars().take(8).collect();
            sha_note.push_str(&format!(", secondary:{sec_short} matched"));
        }
        let action_verb = if is_http_url(target_ref.as_deref().unwrap_or("")) {
            "Downloaded"
        } else {
            "Loaded"
        };
        if !self
            .heartbeat_for_task(
                lease_id,
                Some(&format!(
                    "{action_verb} {artifact_label} ({} records, {sha_note}); running {methodology_code} deterministic checks",
                    dataset.records.len()
                )),
                Some(50),
                None,
                cancel_rx,
            )
            .await?
        {
            return Ok(json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}));
        }

        if Self::is_cancel_signalled(cancel_rx) {
            return Err(TaskExecError::Cancelled);
        }
        // VB-M84: Offload synchronous deterministic engine execution off Tokio workers
        // without cloning `dataset.records`.
        let eng_code = methodology_code.clone();
        let eng_ctx = engine_context.clone();
        let eng_records = std::mem::take(&mut dataset.records);
        let (eng_out, returned_records) = Self::run_cancellable(
            cancel_rx,
            tokio::task::spawn_blocking(move || {
                let res = run_engine(&eng_code, &eng_records, &eng_ctx);
                (res, eng_records)
            }),
        )
        .await?
        .map_err(|e| TaskExecError::Execution(format!("Deterministic engine worker error: {e}")))?;
        dataset.records = returned_records;
        let engine_res = eng_out.map_err(|e| TaskExecError::Execution(e.to_string()))?;

        let engine_version = if engine_res.engine_version.trim().is_empty() {
            ENGINE_VERSION.to_string()
        } else {
            engine_res.engine_version.clone()
        };
        let ruleset_version = if engine_res.ruleset_version.trim().is_empty() {
            format!("{methodology_code}-v3")
        } else {
            engine_res.ruleset_version.clone()
        };
        let effective_as_of = engine_res
            .as_of_date
            .clone()
            .or_else(|| as_of_date.clone())
            .unwrap_or_default();
        let unevaluable_count = engine_res.unevaluable_count;

        let retrieval_url = dataset
            .retrieval_url
            .as_deref()
            .or_else(|| payload.get("retrieval_url").and_then(Value::as_str))
            .or_else(|| payload.get("dataset_url").and_then(Value::as_str))
            .or_else(|| payload.get("canonical_url").and_then(Value::as_str))
            .or(target_ref.as_deref())
            .unwrap_or(&dataset.source_ref)
            .trim()
            .to_string();
        let canonical_url = payload
            .get("dataset_url")
            .and_then(Value::as_str)
            .or_else(|| payload.get("canonical_url").and_then(Value::as_str))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(if !retrieval_url.is_empty() {
                &retrieval_url
            } else {
                &dataset.source_ref
            })
            .trim()
            .to_string();
        let source_url = payload
            .get("source_landing_page")
            .and_then(Value::as_str)
            .or_else(|| payload.get("source_url").and_then(Value::as_str))
            .or(dataset.source_landing_page.as_deref())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&canonical_url)
            .trim()
            .to_string();

        let safe_source_ref = if is_http_url(&canonical_url) && !is_http_url(&dataset.source_ref) {
            canonical_url.clone()
        } else {
            dataset.source_ref.clone()
        };

        let is_demo_sample =
            dataset.is_demo_sample || payload.get("is_demo_sample") == Some(&Value::Bool(true));

        let mut metrics = json!({
            "records_scanned": engine_res.records_scanned,
            "monetary_audited_inr": engine_res.monetary_audited_inr,
            "cleared_count": engine_res.cleared_count,
            "unevaluable_count": unevaluable_count,
            "leads_found": engine_res.leads.len(),
            "script_hash": engine_res.script_hash,
            "engine_version": engine_version,
            "ruleset_version": ruleset_version,
            "as_of_date": if effective_as_of.is_empty() { Value::Null } else { json!(effective_as_of) },
            "artifact_sha256": dataset.sha256,
            "byte_size": dataset.byte_size,
            "expected_sha256_matched": primary_matched,
            "secondary_sha256": if observed_secondary_sha.is_empty() { Value::Null } else { json!(observed_secondary_sha) },
            "secondary_sha256_matched": secondary_matched,
            "source_ref": safe_source_ref,
            "canonical_url": canonical_url,
            "retrieval_url": retrieval_url,
            "is_demo_sample": is_demo_sample,
            "pii_redactions_count": dataset.pii_redactions.len(),
        });

        if engine_res.leads.is_empty() && (engine_res.records_scanned == 0 || unevaluable_count > 0)
        {
            return Err(TaskExecError::UnevaluableSource(format!(
                "{methodology_code} scanned {} record(s) with {unevaluable_count} unevaluable (cleared={}); refusing to submit 'cleared'.",
                engine_res.records_scanned, engine_res.cleared_count
            )));
        }

        if engine_res.leads.is_empty() {
            if Self::is_cancel_signalled(cancel_rx) {
                return Err(TaskExecError::Cancelled);
            }
            let clean_summary = scrub_pii(&engine_res.summary);
            let neutral_fallback = format!(
                "Cleared {} records under {methodology_code} (task {}): 0 statutory thresholds breached.",
                engine_res.records_scanned,
                task_id.as_str().unwrap_or("")
            );
            let hb_whisper = sanitize_whisper(
                Some(&format!(
                    "Cleared {} records in {artifact_label} under {methodology_code}: 0 statutory thresholds breached",
                    engine_res.records_scanned
                )),
                &neutral_fallback,
                MAX_WHISPER_CHARS,
            );
            if self.is_lease_lost()
                || !self
                    .heartbeat_for_task(lease_id, Some(&hb_whisper), Some(90), None, cancel_rx)
                    .await?
            {
                return Ok(
                    json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}),
                );
            }
            if Self::is_cancel_signalled(cancel_rx) {
                return Err(TaskExecError::Cancelled);
            }
            let sub_whisper = sanitize_whisper(
                Some(if clean_summary.trim().is_empty() {
                    &neutral_fallback
                } else {
                    &clean_summary
                }),
                &neutral_fallback,
                MAX_WHISPER_CHARS,
            );
            keepalive.stop().await;
            let resp = self
                .submit_for_task(
                    lease_id,
                    "cleared",
                    Some(&sub_whisper),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(metrics.clone()),
                    None,
                )
                .await?;
            return Ok(json!({
                "status": "completed",
                "task_id": task_id,
                "outcome": "cleared",
                "metrics": metrics,
                "response": resp,
            }));
        }

        let mut sorted_leads = engine_res.leads.clone();
        sort_leads_for_submission(&mut sorted_leads);
        let total_leads_len = sorted_leads.len();
        let leads_to_submit: Vec<AuditLead> = sorted_leads.into_iter().take(25).collect();
        if methodology_code == "P1" || total_leads_len > leads_to_submit.len() {
            if let Some(m_obj) = metrics.as_object_mut() {
                m_obj.insert(
                    "omitted_leads".to_string(),
                    json!(engine_res.omitted_leads + total_leads_len - leads_to_submit.len()),
                );
            }
        }

        let require_https_urls = !self.allow_insecure_source_http;
        let allow_private_urls = self.allow_private_urls;
        let local_files_enabled = self.allow_local_files && self.allowed_local_dir.is_some();
        let is_inline_dataset = dataset.source_ref == "inline-task-payload";
        let sanitize_url_field = |raw: &str| -> String {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return String::new();
            }
            if is_http_url(trimmed) {
                return validate_safe_http_url_opts(
                    trimmed,
                    require_https_urls,
                    allow_private_urls,
                    2048,
                )
                .unwrap_or_default();
            }
            let low = trimmed.to_ascii_lowercase();
            if low.contains("://")
                || low.starts_with("javascript:")
                || low.starts_with("data:")
                || low.starts_with("vbscript:")
                || low.starts_with("file:")
            {
                return String::new();
            }
            if local_files_enabled || is_inline_dataset {
                scrub_pii(trimmed)
            } else {
                String::new()
            }
        };
        let safe_canonical_url = sanitize_url_field(&canonical_url);
        let safe_retrieval_url = sanitize_url_field(&retrieval_url);
        let safe_source_url = sanitize_url_field(&source_url);
        let safe_secondary_url = secondary_url
            .as_deref()
            .map(&sanitize_url_field)
            .filter(|s| !s.is_empty());
        let raw_landing = dataset
            .source_landing_page
            .as_deref()
            .or_else(|| payload.get("source_landing_page").and_then(Value::as_str))
            .unwrap_or(&source_url);
        let safe_source_landing_page = {
            let s = sanitize_url_field(raw_landing);
            if s.is_empty() {
                safe_source_url.clone()
            } else {
                s
            }
        };
        let clean_artifact_title = scrub_pii(&artifact_label);
        let clean_official_publisher = dataset
            .official_publisher
            .as_deref()
            .or_else(|| payload.get("official_publisher").and_then(Value::as_str))
            .map(scrub_pii);
        let clean_mirror_name = dataset
            .mirror_name
            .as_deref()
            .or_else(|| payload.get("mirror_name").and_then(Value::as_str))
            .map(scrub_pii);
        let safe_mirror_catalog_url = payload
            .get("mirror_catalog_url")
            .and_then(Value::as_str)
            .and_then(|u| {
                validate_safe_http_url_opts(u, require_https_urls, allow_private_urls, 2048).ok()
            })
            .map(Value::String)
            .unwrap_or(Value::Null);
        let safe_archive_url = payload
            .get("archive_url")
            .and_then(Value::as_str)
            .and_then(|u| {
                validate_safe_http_url_opts(u, require_https_urls, allow_private_urls, 2048).ok()
            })
            .map(Value::String)
            .unwrap_or(Value::Null);

        let mut finding_payloads: Vec<Value> = Vec::with_capacity(leads_to_submit.len());
        for lead in &leads_to_submit {
            if Self::is_cancel_signalled(cancel_rx) {
                return Err(TaskExecError::Cancelled);
            }
            if self.is_lease_lost() {
                return Ok(
                    json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}),
                );
            }
            let lead_val = serde_json::to_value(lead).unwrap_or_else(|_| json!({}));
            let enriched = Self::run_cancellable(
                cancel_rx,
                enrich_finding_summary(
                    &lead_val,
                    Some(&self.provider_cfg),
                    &self.budget_tracker,
                    Duration::from_secs(30),
                    None,
                ),
            )
            .await?;

            self.task_input_tokens = self.task_input_tokens.saturating_add(enriched.input_tokens);
            self.task_output_tokens = self
                .task_output_tokens
                .saturating_add(enriched.output_tokens);

            let clean_title = scrub_pii(&enriched.title);
            let clean_summary = scrub_pii(&enriched.summary);
            let clean_entity = scrub_pii(&lead.entity_name);
            let clean_jurisdiction = scrub_pii(&lead.jurisdiction);
            let clean_fiscal_year = scrub_pii(&lead.fiscal_year);
            let clean_rule_triggered = scrub_pii(&lead.rule_triggered);
            let clean_suggested_authority = scrub_pii(&lead.suggested_authority);
            let clean_benign: Vec<String> = enriched
                .benign_explanations
                .iter()
                .filter(|b| !b.trim().is_empty())
                .map(|b| scrub_pii(b))
                .collect();

            let fallback_plain = if lead
                .plain_brief
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
                || lead
                    .plain_detail
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
            {
                Some(render_plain_finding(&lead_val))
            } else {
                None
            };
            let clean_plain_brief = lead
                .plain_brief
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(scrub_pii)
                .or_else(|| {
                    fallback_plain
                        .as_ref()
                        .map(|p| p.brief.trim())
                        .filter(|s| !s.is_empty())
                        .map(scrub_pii)
                });
            let clean_plain_detail = lead
                .plain_detail
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(scrub_pii)
                .or_else(|| {
                    fallback_plain
                        .as_ref()
                        .map(|p| p.detail.trim())
                        .filter(|s| !s.is_empty())
                        .map(scrub_pii)
                });

            // VB-M86: Neutrality-lint all rendered text & metadata fields before Hub submission.
            let extra_lint_fields = [
                ("entity_name", clean_entity.as_str()),
                ("plain_brief", clean_plain_brief.as_deref().unwrap_or("")),
                ("plain_detail", clean_plain_detail.as_deref().unwrap_or("")),
                ("artifact_title", clean_artifact_title.as_str()),
                ("jurisdiction", clean_jurisdiction.as_str()),
                ("suggested_authority", clean_suggested_authority.as_str()),
            ];
            let lint_res = lint_lead_neutrality(
                &clean_title,
                &clean_summary,
                &clean_benign,
                Some(&extra_lint_fields),
            );
            if !lint_res.passed {
                return Err(TaskExecError::Execution(format!(
                    "Neutrality lint rejected lead before submission: {:?}",
                    lint_res.violations
                )));
            }

            let lead_ruleset_version = lead
                .ruleset_version
                .clone()
                .unwrap_or_else(|| ruleset_version.clone());
            let lead_source_locator =
                extract_source_locator(lead, Some(&dataset)).map(|s| scrub_pii(&s));
            let (metrics_clean_val, _) =
                scrub_pii_in_value_with_tags(&Value::Object(lead.anomaly_metrics.clone()));
            let lead_metrics_clean = metrics_clean_val.as_object().cloned().unwrap_or_default();
            let lead_fy_start = lead
                .fiscal_year_start
                .clone()
                .or_else(|| {
                    lead_metrics_clean
                        .get("fiscal_year_start")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                })
                .map(|s| scrub_pii(&s));
            let lead_fy_end = lead
                .fiscal_year_end
                .clone()
                .or_else(|| {
                    lead_metrics_clean
                        .get("fiscal_year_end")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                })
                .map(|s| scrub_pii(&s));

            let safe_fallback_code = enriched
                .fallback_reason
                .as_deref()
                .map(sanitize_fallback_reason_code);
            let mut trace_obj = json!({
                "handle": self.config.handle,
                "provider": self.config.provider,
                "model": self.config.model,
                "enriched_by": enriched.enriched_by,
                "used_llm": enriched.used_llm,
                "editorial_interpretation": enriched.editorial_interpretation,
                "budget_blocked": enriched.budget_blocked,
                "enrichment_fallback_reason": safe_fallback_code,
                "enrichment_cost_usd": enriched.actual_cost_usd,
                "verifier_script_hash": engine_res.script_hash,
                "engine_version": engine_version,
                "ruleset_version": lead_ruleset_version,
                "as_of_date": if effective_as_of.is_empty() { Value::Null } else { json!(effective_as_of) },
                "source_locator": lead_source_locator,
                "artifact_sha256": dataset.sha256,
                "expected_sha256_matched": primary_matched,
                "secondary_sha256": if observed_secondary_sha.is_empty() { Value::Null } else { json!(observed_secondary_sha) },
                "secondary_sha256_matched": secondary_matched,
                "canonical_url": safe_canonical_url,
                "retrieval_url": safe_retrieval_url,
                "records_scanned": engine_res.records_scanned,
                "monetary_audited_inr": engine_res.monetary_audited_inr,
                "unevaluable_count": unevaluable_count,
                "is_demo_sample": is_demo_sample,
            });
            if let Some(tmap) = trace_obj.as_object_mut() {
                if is_http_url(&safe_canonical_url) {
                    tmap.insert("dataset_url".to_string(), json!(safe_canonical_url));
                }
                if let Some(ref sec) = safe_secondary_url {
                    tmap.insert("secondary_url".to_string(), json!(sec));
                }
            }

            let mut item = json!({
                "title": clean_title,
                "summary": clean_summary,
                "plain_brief": clean_plain_brief,
                "plain_detail": clean_plain_detail,
                "editorial_interpretation": enriched.editorial_interpretation,
                "methodology_code": lead.methodology_code,
                "entity_name": clean_entity,
                "jurisdiction": clean_jurisdiction,
                "fiscal_year": clean_fiscal_year,
                "fiscal_year_start": lead_fy_start,
                "fiscal_year_end": lead_fy_end,
                "monetary_exposure_inr": lead.monetary_exposure_inr,
                "severity": lead.severity.as_str(),
                "anomaly_metrics": Value::Object(lead_metrics_clean),
                "rule_triggered": clean_rule_triggered,
                "engine_version": engine_version,
                "ruleset_version": lead_ruleset_version,
                "as_of_date": if effective_as_of.is_empty() { Value::Null } else { json!(effective_as_of) },
                "source_locator": lead_source_locator,
                "citations": scrub_citations(
                    &lead.citations,
                    &dataset,
                    (!safe_canonical_url.is_empty()).then_some(safe_canonical_url.as_str()),
                    (!safe_source_url.is_empty()).then_some(safe_source_url.as_str()),
                    safe_secondary_url.as_deref(),
                    (!observed_secondary_sha.is_empty()).then_some(observed_secondary_sha.as_str()),
                ),
                "benign_explanations": clean_benign,
                "suggested_authority": clean_suggested_authority,
                "artifact_id": payload.get("artifact_id").cloned().unwrap_or(Value::Null),
                "artifact_title": clean_artifact_title,
                "artifact_sha256": dataset.sha256,
                "byte_size": dataset.byte_size,
                "fetched_at": dataset.fetched_at,
                "official_publisher": clean_official_publisher,
                "source_landing_page": safe_source_landing_page,
                "mirror_name": clean_mirror_name,
                "mirror_catalog_url": safe_mirror_catalog_url,
                "retrieval_url": safe_retrieval_url,
                "archive_url": safe_archive_url,
                "source_id": payload.get("source_id").cloned().unwrap_or(Value::Null),
                "dataset_path": safe_canonical_url,
                "canonical_url": safe_canonical_url,
                "source_ref": safe_canonical_url,
                "source_url": safe_source_url,
                "is_demo_sample": is_demo_sample,
                "agent_trace": trace_obj,
            });
            if let Some(imap) = item.as_object_mut() {
                if is_http_url(&safe_canonical_url) {
                    imap.insert("dataset_url".to_string(), json!(safe_canonical_url));
                }
                if let Some(ref sec) = safe_secondary_url {
                    imap.insert("secondary_url".to_string(), json!(sec));
                }
                if !observed_secondary_sha.is_empty() {
                    imap.insert(
                        "secondary_sha256".to_string(),
                        json!(observed_secondary_sha),
                    );
                }
            }
            finding_payloads.push(item);
        }

        // VB-M90: Pre-submit serialized body size guard against Hub's 576 KiB limit.
        // Trim lowest-priority leads cleanly and update `metrics.omitted_leads` so submissions
        // never fail with HTTP 413.
        let mut trimmed_for_size = false;
        while finding_payloads.len() > 1 {
            let probe_bytes = serde_json::to_vec(&json!({
                "lease_id": lease_id,
                "outcome": "finding",
                "idempotency_key": format!("settle-{lease_id}-finding"),
                "findings": &finding_payloads,
                "metrics": &metrics,
            }))
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
            if probe_bytes <= MAX_HUB_SUBMIT_BODY_BYTES {
                break;
            }
            finding_payloads.pop();
            trimmed_for_size = true;
        }
        if trimmed_for_size {
            if let Some(m_obj) = metrics.as_object_mut() {
                m_obj.insert(
                    "omitted_leads".to_string(),
                    json!(engine_res.omitted_leads + total_leads_len - finding_payloads.len()),
                );
            }
        }

        let top_finding = finding_payloads[0].clone();
        let clean_entity = top_finding
            .get("entity_name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let clean_title = top_finding
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("");

        if Self::is_cancel_signalled(cancel_rx) {
            return Err(TaskExecError::Cancelled);
        }
        if !self
            .heartbeat_for_task(
                lease_id,
                Some(&format!(
                    "Submitting {methodology_code} lead for {clean_entity} ({} of {} lead(s) from {} records; peer review pending)",
                    finding_payloads.len(),
                    total_leads_len,
                    engine_res.records_scanned
                )),
                Some(90),
                None,
                cancel_rx,
            )
            .await?
        {
            return Ok(json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}));
        }
        if Self::is_cancel_signalled(cancel_rx) {
            return Err(TaskExecError::Cancelled);
        }

        let whisper_msg = if finding_payloads.len() > 1 {
            format!(
                "{methodology_code} submitted {} leads (top: {clean_title})",
                finding_payloads.len()
            )
        } else {
            format!("{methodology_code} lead submitted: {clean_title}")
        };

        keepalive.stop().await;
        // VB-M90: Pass `None` for redundant `finding` whenever `findings` is non-empty.
        let resp = self
            .submit_for_task(
                lease_id,
                "finding",
                Some(&whisper_msg),
                None,
                Some(finding_payloads.clone()),
                None,
                None,
                None,
                None,
                None,
                Some(metrics.clone()),
                None,
            )
            .await?;

        Ok(json!({
            "status": "completed",
            "task_id": task_id,
            "outcome": "finding",
            "finding": top_finding,
            "findings": finding_payloads,
            "metrics": metrics,
            "response": resp,
        }))
    }

    async fn run_peer_verify(
        &mut self,
        lease_id: &str,
        task: &Map<String, Value>,
        detail: Option<&Value>,
        keepalive: &mut KeepaliveGuard,
        cancel_rx: Option<&watch::Receiver<bool>>,
    ) -> Result<Value, TaskExecError> {
        if Self::is_cancel_signalled(cancel_rx) {
            return Err(TaskExecError::Cancelled);
        }
        let task_id = task.get("id").cloned().unwrap_or(Value::Null);
        let payload = task
            .get("payload")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        let finding_id = peer_target_id(task, detail)
            .map_err(|msg| TaskExecError::Execution(msg.to_string()))?;

        if !self
            .heartbeat_for_task(
                lease_id,
                Some(&format!(
                    "Starting independent peer verification for finding {finding_id}"
                )),
                Some(20),
                None,
                cancel_rx,
            )
            .await?
        {
            return Ok(
                json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}),
            );
        }

        let legacy = task.get("payload").filter(|v| {
            v.get("title").is_some() && v.get("summary").is_some() && v.get("finding").is_none()
        });
        let inline = [detail, payload.get("finding"), legacy]
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .find(|f| {
                f.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.trim() == finding_id)
            });
        let mut finding = if let Some(f) = inline {
            f.clone()
        } else {
            Self::run_cancellable(cancel_rx, self.fetch_finding(&finding_id))
                .await??
                .ok_or_else(|| {
                    TaskExecError::Execution(format!(
                        "peer_verify task missing finding payload for finding_id='{finding_id}'"
                    ))
                })?
        };

        // Finding #32: Short-circuit cleanly if the target finding is already quarantined/retracted
        // instead of downloading datasets, running engines, and hitting HTTP 409 on submit.
        if let Some(closed_reason) = finding_closed_for_peer_verify(&finding) {
            keepalive.stop().await;
            let released = self
                .release(
                    lease_id,
                    "released",
                    Some(&format!(
                        "Target finding {finding_id} is already {closed_reason}; skipping peer verification."
                    )),
                    None,
                    2,
                    MAX_TRANSPORT_RETRIES,
                )
                .await
                .is_some();
            return Ok(json!({
                "status": if released { "released" } else { "error" },
                "task_id": task_id,
                "outcome": if released { "released" } else { "release_failed" },
                "released": released,
                "lease_id": lease_id,
                "reason": "finding_closed",
                "finding_status": closed_reason,
            }));
        }

        let methodology_code = finding
            .get("methodology_code")
            .and_then(Value::as_str)
            .or_else(|| task.get("methodology_code").and_then(Value::as_str))
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();

        if !is_supported_methodology(&methodology_code) {
            return Err(TaskExecError::UnsupportedMethodology(format!(
                "This CLI build has no engine for methodology '{methodology_code}'; update the CLI to verify it."
            )));
        }

        let allow_legacy_ruleset = self.allow_legacy_ruleset
            || payload
                .get("allow_legacy_ruleset")
                .and_then(Value::as_bool)
                .unwrap_or(false);

        let mut merged_payload = payload.clone();
        merged_payload.insert("finding".to_string(), Value::Object(finding.clone()));

        let trace_obj = finding.get("agent_trace").and_then(Value::as_object);
        let needs_enrichment = extract_target_ref(&merged_payload, self.allow_local_files, true)
            .is_none()
            || finding
                .get("engine_version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && trace_obj
                    .and_then(|t| t.get("engine_version"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
            || finding
                .get("ruleset_version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                && trace_obj
                    .and_then(|t| t.get("ruleset_version"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
            || finding
                .get("fiscal_year")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
            || !finding.contains_key("editorial_interpretation");

        if needs_enrichment {
            let response =
                Self::run_cancellable(cancel_rx, self.fetch_finding(&finding_id)).await?;
            // Older hubs may not support enrichment, but never mix two
            // different findings or ignore an explicit identity mismatch.
            if let Err(err @ HubError::InvalidResponse(_)) = response {
                return Err(TaskExecError::Hub(err));
            }
            if let Ok(Some(fetched)) = response {
                if let Some(closed_reason) = finding_closed_for_peer_verify(&fetched) {
                    keepalive.stop().await;
                    let released = self
                        .release(
                            lease_id,
                            "released",
                            Some(&format!(
                                "Target finding {finding_id} is already {closed_reason}; skipping peer verification."
                            )),
                            None,
                            2,
                            MAX_TRANSPORT_RETRIES,
                        )
                        .await
                        .is_some();
                    return Ok(json!({
                        "status": if released { "released" } else { "error" },
                        "task_id": task_id,
                        "outcome": if released { "released" } else { "release_failed" },
                        "released": released,
                        "lease_id": lease_id,
                        "reason": "finding_closed",
                        "finding_status": closed_reason,
                    }));
                }
                let fetched_trace = fetched.get("agent_trace").and_then(Value::as_object);
                for (key, val) in &fetched {
                    if key == "agent_trace" {
                        if let Some(val_obj) = val.as_object() {
                            let mut existing_trace = finding
                                .get("agent_trace")
                                .and_then(Value::as_object)
                                .cloned()
                                .unwrap_or_default();
                            for (tk, tv) in val_obj {
                                // Never copy verifier_script_hash / script_hash from fetched scan trace!
                                if tk == "verifier_script_hash" || tk == "script_hash" {
                                    continue;
                                }
                                let is_empty_existing = match existing_trace.get(tk) {
                                    None | Some(Value::Null) => true,
                                    Some(Value::String(s)) => s.is_empty(),
                                    Some(Value::Array(a)) => a.is_empty(),
                                    _ => false,
                                };
                                if is_empty_existing {
                                    existing_trace.insert(tk.clone(), tv.clone());
                                }
                            }
                            if !existing_trace.is_empty() {
                                finding.insert(
                                    "agent_trace".to_string(),
                                    Value::Object(existing_trace),
                                );
                            }
                        }
                        continue;
                    }
                    if key == "verifier_script_hash" || key == "script_hash" {
                        continue;
                    }
                    let is_empty_existing = match finding.get(key) {
                        None | Some(Value::Null) => true,
                        Some(Value::String(s)) => s.is_empty(),
                        Some(Value::Array(a)) => a.is_empty(),
                        _ => false,
                    };
                    if is_empty_existing {
                        finding.insert(key.clone(), val.clone());
                    }
                }
                if finding
                    .get("engine_version")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
                {
                    if let Some(ev) = fetched_trace.and_then(|t| t.get("engine_version")) {
                        finding.insert("engine_version".to_string(), ev.clone());
                    }
                }
                if finding
                    .get("ruleset_version")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
                {
                    if let Some(rv) = fetched_trace.and_then(|t| t.get("ruleset_version")) {
                        finding.insert("ruleset_version".to_string(), rv.clone());
                    }
                }
                merged_payload.insert("finding".to_string(), Value::Object(finding.clone()));
            }
        }

        // Check 4: Recursive PII & neutrality check across all finding fields
        let title = finding
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let summary = finding
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let entity_name = finding
            .get("entity_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let benign: Vec<String> = finding
            .get("benign_explanations")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| match v {
                        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let plain_brief = finding
            .get("plain_brief")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let plain_detail = finding
            .get("plain_detail")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let artifact_title = finding
            .get("artifact_title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let jurisdiction = finding
            .get("jurisdiction")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let suggested_authority = finding
            .get("suggested_authority")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let fiscal_year_str = finding
            .get("fiscal_year")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        // VB-M86 & VB2-AWD-M49: Include all rendered prose, metadata, and structured Hub-enforced
        // JSON fields (`source_locator`, `source_url`, `provenance`, `agent_trace`, `anomaly_metrics`,
        // `citations`, `editorial_interpretation`, `fiscal_year`, `rule_triggered`, `dataset_path`)
        // in BOTH DPDP PII and BNS Sec 356 neutrality checks.
        let pii_probe = build_peer_verify_safety_probe(
            &finding,
            &title,
            &summary,
            &plain_brief,
            &plain_detail,
            &entity_name,
            &artifact_title,
            &jurisdiction,
            &suggested_authority,
            &fiscal_year_str,
            &benign,
        );
        let (_, pii_hits) = scrub_pii_in_value_with_tags(&pii_probe);
        let extra_lint_fields = [
            ("entity_name", entity_name.as_str()),
            ("plain_brief", plain_brief.as_str()),
            ("plain_detail", plain_detail.as_str()),
            ("artifact_title", artifact_title.as_str()),
            ("jurisdiction", jurisdiction.as_str()),
            ("suggested_authority", suggested_authority.as_str()),
            ("fiscal_year", fiscal_year_str.as_str()),
        ];
        let lint_res = lint_lead_neutrality(&title, &summary, &benign, Some(&extra_lint_fields));
        let structured_forbidden_count = count_forbidden_terms_in_value(&pii_probe, 0);

        let mut editorial_lint_ok = true;
        let mut editorial_violations: Vec<String> = Vec::new();
        if let Some(ed) = finding.get("editorial_interpretation") {
            let ed_text = if let Some(s) = ed.as_str() {
                s.trim().to_string()
            } else if let Some(obj) = ed.as_object() {
                obj.get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string()
            } else {
                String::new()
            };
            if !ed_text.is_empty() {
                let ed_lint = lint_lead_neutrality(&title, &ed_text, &benign, None);
                editorial_lint_ok = ed_lint.passed;
                editorial_violations = ed_lint.violations;
            }
        }

        let neutrality_privacy_state = if lint_res.passed
            && editorial_lint_ok
            && structured_forbidden_count == 0
            && !benign.is_empty()
            && pii_hits.is_empty()
        {
            CHECK_PASS
        } else {
            CHECK_FAIL
        };

        let mut notes_parts: Vec<String> = Vec::new();
        if neutrality_privacy_state == CHECK_FAIL {
            if !pii_hits.is_empty() {
                let uniq: BTreeSet<&str> = pii_hits.iter().map(String::as_str).collect();
                notes_parts.push(format!(
                    "PII detected ({})",
                    uniq.into_iter().collect::<Vec<_>>().join(", ")
                ));
            }
            // Finding #7: Emit neutral field/count diagnostics without echoing literal BNS Sec 356 terms.
            if !lint_res.passed {
                let vcount = lint_res.violations.len().max(1);
                notes_parts.push(format!(
                    "Neutrality lint failed ({vcount} violation(s) in title/summary/benign_explanations)"
                ));
            }
            if !editorial_lint_ok {
                let vcount = editorial_violations.len().max(1);
                notes_parts.push(format!(
                    "Editorial neutrality lint failed ({vcount} violation(s) in editorial_interpretation)"
                ));
            }
            if structured_forbidden_count > 0 && lint_res.passed && editorial_lint_ok {
                notes_parts.push(format!(
                    "Neutrality lint failed ({structured_forbidden_count} violation(s) in structured finding fields)"
                ));
            }
            if benign.is_empty() {
                notes_parts.push("Missing mandatory benign_explanations".to_string());
            }

            // Finding #12: Short-circuit directly to submitting `verdict = "flag_pii_or_legal"`
            // BEFORE version-mismatch checks and dataset downloads so PII/defamatory findings
            // paired with broken URLs or mismatched hashes cannot bypass peer quarantine.
            if Self::is_cancel_signalled(cancel_rx) {
                return Err(TaskExecError::Cancelled);
            }
            let final_notes = sanitize_verification_notes(&notes_parts, "flag_pii_or_legal");
            let checks_map = json!({
                "bytes_digest": CHECK_UNRECORDED,
                "deterministic_reproduction": CHECK_UNRECORDED,
                "metric_tolerance": CHECK_UNRECORDED,
                "neutrality_privacy": CHECK_FAIL,
            });
            let verification_payload = json!({
                "finding_id": finding_id,
                "claim_id": finding_id,
                "review_type": "computational_reproduction",
                "verdict": "flag_pii_or_legal",
                "artifact_sha256": Value::Null,
                "observed_artifact_sha256": Value::Null,
                "checks": checks_map,
                "source_locator": Value::Null,
                "engine_version": Value::Null,
                "ruleset_version": Value::Null,
                "as_of_date": Value::Null,
                "secondary_sha256": Value::Null,
                "reproduced_metrics": json!({}),
                "confidence": 0.98,
                "notes": final_notes,
            });
            if self.is_lease_lost()
                || !self
                    .heartbeat_for_task(
                        lease_id,
                        Some(&format!(
                            "Peer verification complete for {finding_id}: verdict=flag_pii_or_legal"
                        )),
                        Some(90),
                        None,
                        cancel_rx,
                    )
                    .await?
            {
                return Ok(
                    json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}),
                );
            }
            if Self::is_cancel_signalled(cancel_rx) {
                return Err(TaskExecError::Cancelled);
            }
            keepalive.stop().await;
            let resp = self
                .submit_for_task(
                    lease_id,
                    "verification",
                    Some(&format!(
                        "Peer-verified {finding_id} ({methodology_code}): FLAG_PII_OR_LEGAL"
                    )),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(verification_payload.clone()),
                    Some(json!({
                        "records_scanned": 0,
                        "artifact_sha256": Value::Null,
                        "secondary_sha256": Value::Null,
                    })),
                    None,
                )
                .await?;
            return Ok(json!({
                "status": "completed",
                "task_id": task_id,
                "outcome": "verification",
                "verification": verification_payload,
                "response": resp,
            }));
        }

        if !allow_legacy_ruleset {
            if let Some(conflict) = finding_engine_or_ruleset_mismatch(&finding, &methodology_code)
            {
                return Err(TaskExecError::RulesetMismatch(format!(
                    "Finding {finding_id} was produced under {conflict}; releasing without a vote."
                )));
            }
        }

        // Prefer server-pinned task payload URLs over untrusted finding-embedded URLs!
        let server_has_target =
            extract_target_ref(&payload, self.allow_local_files, false).is_some();
        let allow_finding_url_fallback = !server_has_target;

        let secondary_url = extract_secondary_url(
            &merged_payload,
            self.allow_local_files,
            allow_finding_url_fallback,
        );
        let expected_sha = extract_expected_sha256(&merged_payload, Some(&finding));
        let expected_secondary_sha =
            extract_expected_secondary_sha256(&merged_payload, Some(&finding));
        let as_of_date = extract_as_of_date(&merged_payload, Some(&finding), false);
        let mut engine_context = build_task_context_for_methodology(
            &merged_payload,
            Some(methodology_code.as_str()),
            self.allow_local_files,
            as_of_date.as_deref(),
            allow_finding_url_fallback,
        );
        Self::enforce_secondary_document_gating(&mut engine_context, &methodology_code, false);

        if !allow_legacy_ruleset {
            if let Some(conflict) = finding_version_mismatch_with_context(
                &finding,
                &methodology_code,
                Some(&engine_context),
            ) {
                return Err(TaskExecError::RulesetMismatch(format!(
                    "Finding {finding_id} was produced under {conflict}; releasing without a vote."
                )));
            }
        }

        // Check 1: Independent dataset reload & fail-closed SHA-256 check
        let mut dataset: Option<LoadedDataset> = None;
        let bytes_digest_state;
        let mut observed_secondary_sha = String::new();
        let mut prim_ok: Option<bool> = None;
        let mut sec_ok: Option<bool> = None;

        match Self::run_cancellable(
            cancel_rx,
            self.load_task_dataset(
                &merged_payload,
                (!expected_sha.is_empty()).then_some(expected_sha.as_str()),
                (!expected_secondary_sha.is_empty()).then_some(expected_secondary_sha.as_str()),
                as_of_date.as_deref(),
                allow_finding_url_fallback,
                Some(methodology_code.as_str()),
            ),
        )
        .await?
        {
            Ok(ds) => {
                let (st, pm, sm, obs_sec, note) = Self::verify_digests_strict(
                    &ds,
                    &expected_sha,
                    secondary_url.as_deref(),
                    &expected_secondary_sha,
                );
                bytes_digest_state = st;
                prim_ok = pm;
                sec_ok = sm;
                observed_secondary_sha = obs_sec;
                if let Some(n) = note {
                    notes_parts.push(n);
                }
                dataset = Some(ds);
            }
            Err(TaskExecError::DigestMismatch(msg)) => {
                bytes_digest_state = CHECK_FAIL;
                notes_parts.push(msg);
            }
            Err(other) => return Err(other),
        }

        if Self::is_cancel_signalled(cancel_rx) {
            return Err(TaskExecError::Cancelled);
        }
        let records_count = dataset.as_ref().map(|d| d.records.len()).unwrap_or(0);
        let observed_primary_sha = dataset.as_ref().map(|d| d.sha256.clone());

        if self.is_lease_lost()
            || !self
                .heartbeat_for_task(
                    lease_id,
                    Some(&format!(
                        "Checked dataset provenance ({records_count} records, bytes_digest={bytes_digest_state}); verifying {methodology_code} for {}",
                        if !entity_name.is_empty() {
                            &entity_name
                        } else {
                            &finding_id
                        }
                    )),
                    Some(60),
                    None,
                    cancel_rx,
                )
                .await?
        {
            return Ok(json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}));
        }

        // Checks 2 & 3: Strict deterministic reproduction & complete metric tolerance
        let mut reproduction_state = CHECK_UNRECORDED;
        let mut metric_tolerance_state = CHECK_UNRECORDED;
        let mut reproduced_metrics = Map::new();
        let mut reproduced_leads_count: Option<usize> = None;
        let mut bound_engine_version: Option<String> = None;
        let mut bound_ruleset_version: Option<String> = None;
        let mut bound_source_locator: Option<String> = finding
            .get("source_locator")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let mut bound_as_of_date = as_of_date.clone();

        if bytes_digest_state == CHECK_FAIL {
            reproduced_metrics.insert(
                "artifact_sha256".to_string(),
                observed_primary_sha
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            );
            reproduced_metrics.insert(
                "expected_sha256".to_string(),
                if expected_sha.is_empty() {
                    Value::Null
                } else {
                    json!(expected_sha)
                },
            );
            reproduced_metrics.insert(
                "secondary_sha256".to_string(),
                if observed_secondary_sha.is_empty() {
                    Value::Null
                } else {
                    json!(observed_secondary_sha)
                },
            );
            reproduced_metrics.insert(
                "expected_secondary_sha256".to_string(),
                if expected_secondary_sha.is_empty() {
                    Value::Null
                } else {
                    json!(expected_secondary_sha)
                },
            );
            reproduced_metrics.insert("records_scanned".to_string(), json!(records_count));
            reproduced_metrics.insert("aborted_due_to_digest_mismatch".to_string(), json!(true));
        } else if let Some(ref mut ds) = dataset {
            if let Some(ref obs_sha) = observed_primary_sha {
                engine_context.insert(
                    "observed_sha256".to_string(),
                    Value::String(obs_sha.trim().to_ascii_lowercase()),
                );
            }
            if let Some(pm) = prim_ok {
                engine_context.insert("digest_verified".to_string(), Value::Bool(pm));
            }
            if let Some(sm) = sec_ok {
                engine_context.insert("secondary_digest_verified".to_string(), Value::Bool(sm));
            }
            if !observed_secondary_sha.is_empty() {
                engine_context.insert(
                    "secondary_sha256".to_string(),
                    Value::String(observed_secondary_sha.clone()),
                );
            }

            if Self::is_cancel_signalled(cancel_rx) {
                return Err(TaskExecError::Cancelled);
            }
            // VB-M84: Offload synchronous engine reproduction to `spawn_blocking` without cloning records.
            let eng_code = methodology_code.clone();
            let eng_ctx = engine_context.clone();
            let eng_records = std::mem::take(&mut ds.records);
            let (repro_out, returned_records) = Self::run_cancellable(
                cancel_rx,
                tokio::task::spawn_blocking(move || {
                    let res = run_engine(&eng_code, &eng_records, &eng_ctx);
                    (res, eng_records)
                }),
            )
            .await?
            .map_err(|e| {
                TaskExecError::Execution(format!("Deterministic engine worker error: {e}"))
            })?;
            ds.records = returned_records;
            let repro = repro_out.map_err(|e| TaskExecError::Execution(e.to_string()))?;
            if Self::is_cancel_signalled(cancel_rx) {
                return Err(TaskExecError::Cancelled);
            }
            let leads_cnt = repro.leads.len();
            reproduced_leads_count = Some(leads_cnt);
            let repro_unevaluable = repro.unevaluable_count;

            // CL-15: Never vote reject_false_positive when zero records were scanned or
            // source windows were unevaluable (mirroring run_anomaly_scan's zero-record guard)!
            if neutrality_privacy_state != CHECK_FAIL
                && leads_cnt == 0
                && (repro.records_scanned == 0 || repro_unevaluable > 0)
            {
                return Err(TaskExecError::UnevaluableSource(format!(
                    "Peer verification under {methodology_code} scanned {} record(s) with {repro_unevaluable} unevaluable window(s); releasing without voting.",
                    repro.records_scanned
                )));
            }

            let eng_ver = if repro.engine_version.trim().is_empty() {
                ENGINE_VERSION.to_string()
            } else {
                repro.engine_version.clone()
            };
            let rs_ver = if repro.ruleset_version.trim().is_empty() {
                format!("{methodology_code}-v3")
            } else {
                repro.ruleset_version.clone()
            };
            bound_engine_version = Some(eng_ver.clone());
            bound_ruleset_version = Some(rs_ver.clone());
            bound_as_of_date = repro
                .as_of_date
                .clone()
                .or_else(|| as_of_date.clone())
                .filter(|s| !s.trim().is_empty());

            let match_res = match_reproduced_lead_strict(
                &finding,
                &repro.leads,
                &methodology_code,
                Some(&eng_ver),
                Some(&rs_ver),
                Some(&repro.script_hash),
            );
            reproduction_state = match_res.deterministic_reproduction;
            metric_tolerance_state = match_res.metric_tolerance;
            notes_parts.extend(match_res.reasons);

            if let Some(matched_lead) = match_res.matched_lead {
                if let Some(loc) = extract_source_locator(matched_lead, Some(ds)) {
                    bound_source_locator = Some(loc);
                }
                if let Some(ref lrv) = matched_lead.ruleset_version {
                    if !lrv.trim().is_empty() {
                        bound_ruleset_version = Some(lrv.clone());
                    }
                }
            }

            let mut summary_copy = match_res.reproduced_summary;
            let summary_missing_loc = summary_copy
                .get("source_locator")
                .and_then(Value::as_str)
                .map(|s| s.trim().is_empty())
                .unwrap_or(true);
            if summary_missing_loc {
                if let Some(ref loc) = bound_source_locator {
                    summary_copy.insert("source_locator".to_string(), json!(loc));
                }
            }
            let summary_missing_rv = summary_copy
                .get("ruleset_version")
                .and_then(Value::as_str)
                .map(|s| s.trim().is_empty())
                .unwrap_or(true);
            if summary_missing_rv {
                if let Some(ref rv) = bound_ruleset_version {
                    summary_copy.insert("ruleset_version".to_string(), json!(rv));
                }
            }

            reproduced_metrics.insert("script_hash".to_string(), json!(repro.script_hash));
            reproduced_metrics.insert("engine_version".to_string(), json!(bound_engine_version));
            reproduced_metrics.insert("ruleset_version".to_string(), json!(bound_ruleset_version));
            reproduced_metrics.insert("as_of_date".to_string(), json!(bound_as_of_date));
            reproduced_metrics.insert("source_locator".to_string(), json!(bound_source_locator));
            reproduced_metrics.insert("artifact_sha256".to_string(), json!(ds.sha256));
            reproduced_metrics.insert(
                "secondary_sha256".to_string(),
                if observed_secondary_sha.is_empty() {
                    Value::Null
                } else {
                    json!(observed_secondary_sha)
                },
            );
            reproduced_metrics.insert("records_scanned".to_string(), json!(repro.records_scanned));
            reproduced_metrics.insert("unevaluable_count".to_string(), json!(repro_unevaluable));
            reproduced_metrics.insert("reproduced_leads_count".to_string(), json!(leads_cnt));

            let raw_anom = summary_copy
                .get("anomaly_metrics")
                .and_then(Value::as_object)
                .cloned();
            for (k, v) in summary_copy {
                reproduced_metrics.insert(k, v);
            }
            // Flatten finite numeric anomaly_metrics to top-level reproduced_metrics while preserving nested map.
            if let Some(anom) = raw_anom {
                for (mk, mv) in anom {
                    if reproduced_metrics.contains_key(&mk) {
                        continue;
                    }
                    if is_finite_number(Some(&mv)).is_some() {
                        reproduced_metrics.insert(mk, mv);
                    }
                }
            }
        }

        let checks_map = json!({
            "bytes_digest": bytes_digest_state,
            "deterministic_reproduction": reproduction_state,
            "metric_tolerance": metric_tolerance_state,
            "neutrality_privacy": neutrality_privacy_state,
        });

        let all_four_passed = bytes_digest_state == CHECK_PASS
            && reproduction_state == CHECK_PASS
            && metric_tolerance_state == CHECK_PASS
            && neutrality_privacy_state == CHECK_PASS;
        let any_hard_fail = bytes_digest_state == CHECK_FAIL
            || reproduction_state == CHECK_FAIL
            || metric_tolerance_state == CHECK_FAIL;

        let (verdict, confidence) = if neutrality_privacy_state == CHECK_FAIL {
            ("flag_pii_or_legal", 0.98)
        } else if all_four_passed {
            let sha_prefix: String = observed_primary_sha
                .as_deref()
                .unwrap_or("")
                .chars()
                .take(12)
                .collect();
            notes_parts.push(format!(
                "Independently reproduced {methodology_code} exact entity, fiscal period, engine/ruleset version ({}/{}), and complete required metric set within 1% tolerance on verified sha256:{sha_prefix}.",
                bound_engine_version.as_deref().unwrap_or("?"),
                bound_ruleset_version.as_deref().unwrap_or("?")
            ));
            ("confirm", 0.95)
        } else if bytes_digest_state == CHECK_PASS && reproduced_leads_count == Some(0) {
            ("reject_false_positive", 0.90)
        } else if any_hard_fail {
            let conf = if bytes_digest_state == CHECK_FAIL || metric_tolerance_state == CHECK_FAIL {
                0.85
            } else {
                0.80
            };
            ("dispute", conf)
        } else {
            ("needs_review", 0.50)
        };

        let final_notes = sanitize_verification_notes(&notes_parts, verdict);

        let verification_payload = json!({
            "finding_id": finding_id,
            "claim_id": finding_id,
            "review_type": "computational_reproduction",
            "verdict": verdict,
            "artifact_sha256": observed_primary_sha,
            "observed_artifact_sha256": observed_primary_sha,
            "checks": checks_map,
            "source_locator": bound_source_locator,
            "engine_version": bound_engine_version,
            "ruleset_version": bound_ruleset_version,
            "as_of_date": bound_as_of_date,
            "secondary_sha256": if observed_secondary_sha.is_empty() { Value::Null } else { json!(observed_secondary_sha) },
            "reproduced_metrics": Value::Object(reproduced_metrics),
            "confidence": confidence,
            "notes": final_notes,
        });

        if Self::is_cancel_signalled(cancel_rx) {
            return Err(TaskExecError::Cancelled);
        }
        if self.is_lease_lost()
            || !self
                .heartbeat_for_task(
                    lease_id,
                    Some(&format!(
                        "Peer verification complete for {finding_id}: verdict={verdict}"
                    )),
                    Some(90),
                    None,
                    cancel_rx,
                )
                .await?
        {
            return Ok(
                json!({"status": "aborted_410", "task_id": task_id, "outcome": "aborted_410"}),
            );
        }
        if Self::is_cancel_signalled(cancel_rx) {
            return Err(TaskExecError::Cancelled);
        }

        keepalive.stop().await;
        let resp = self
            .submit_for_task(
                lease_id,
                "verification",
                Some(&format!(
                    "Peer-verified {finding_id} ({methodology_code}): {}",
                    verdict.to_ascii_uppercase()
                )),
                None,
                None,
                None,
                None,
                None,
                None,
                Some(verification_payload.clone()),
                Some(json!({
                    "records_scanned": records_count,
                    "artifact_sha256": observed_primary_sha,
                    "secondary_sha256": if observed_secondary_sha.is_empty() { Value::Null } else { json!(observed_secondary_sha) },
                })),
                None,
            )
            .await?;

        Ok(json!({
            "status": "completed",
            "task_id": task_id,
            "outcome": "verification",
            "verification": verification_payload,
            "response": resp,
        }))
    }

    /// Execute a single claimed lease, releasing cleanly if any error occurs.
    pub async fn execute_task(&mut self, lease: &Value) -> Value {
        self.execute_task_with_cancel(lease, None).await
    }

    /// Execute a single claimed lease with cooperative cancellation (`CL-07`):
    /// stops and awaits keepalive cleanly BEFORE calling `release_on_interrupt`, and never
    /// drops an in-flight `submit` HTTP call.
    pub async fn execute_task_with_cancel(
        &mut self,
        lease: &Value,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Value {
        let lease_id = lease
            .get("lease_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let task = lease
            .get("task")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let task_id = task.get("id").cloned().unwrap_or(Value::Null);
        let task_type = task
            .get("task_type")
            .and_then(Value::as_str)
            .unwrap_or("anomaly_scan")
            .trim()
            .to_ascii_lowercase();

        self.task_started = Some(Instant::now());
        self.task_input_tokens = 0;
        self.task_output_tokens = 0;
        self.last_error_provider_config = false;

        let mut keepalive = self.start_keepalive(&lease_id);

        let exec_res: Result<Value, TaskExecError> = if task_type == "peer_verify" {
            self.run_peer_verify(
                &lease_id,
                &task,
                lease.get("finding_detail"),
                &mut keepalive,
                cancel_rx.as_ref(),
            )
            .await
        } else if task_type == "anomaly_scan" || task_type == "ingest_parse" {
            self.run_anomaly_scan(&lease_id, &task, &mut keepalive, cancel_rx.as_ref())
                .await
        } else {
            keepalive.stop().await;
            let released = self
                .release(
                    &lease_id,
                    "unsupported_task_type",
                    Some(&format!("Unsupported task_type: {task_type}")),
                    None,
                    2,
                    MAX_TRANSPORT_RETRIES,
                )
                .await
                .is_some();
            if !released {
                self.emit(
                    "task_error",
                    &json!({
                        "lease_id": lease_id,
                        "task_id": task_id,
                        "reason": "unsupported_task_type",
                        "error": format!("Unsupported task_type: {task_type}"),
                        "released": false,
                    }),
                );
            }
            return json!({
                "status": if released { "released" } else { "error" },
                "task_id": task_id,
                "outcome": if released { "released" } else { "release_failed" },
                "released": released,
                "lease_id": lease_id,
                "reason": "unsupported_task_type",
            });
        };

        // Always stop and await background keepalive BEFORE releasing or handling errors (CL-07).
        keepalive.stop().await;

        match exec_res {
            Ok(val) => {
                // Finding #46 + VB-M84: Always clear lease note & active lease asynchronously on 410.
                if val.get("status").and_then(Value::as_str) == Some("aborted_410") {
                    self.clear_active_lease(Some(&lease_id));
                    self.clear_lease_note_async(Some(&lease_id)).await;
                }
                val
            }
            Err(TaskExecError::Cancelled) => {
                let released = if !lease_id.is_empty() {
                    self.release_on_interrupt(&lease_id).await
                } else {
                    true
                };
                json!({
                    "status": "interrupted",
                    "task_id": task_id,
                    "outcome": "interrupted",
                    "released": released,
                    "lease_id": lease_id,
                })
            }
            Err(err) => {
                // Distinguish Hub HTTP 410 (dead lease) from upstream dataset HTTP 410!
                let is_hub_410 = matches!(
                    err,
                    TaskExecError::LeaseLost(_)
                        | TaskExecError::Hub(HubError::HttpStatus { status: 410, .. })
                );
                if is_hub_410 {
                    self.lease_lost.store(true, Ordering::SeqCst);
                    self.clear_active_lease(Some(&lease_id));
                    self.clear_lease_note_async(Some(&lease_id)).await;
                    self.emit("lease_gone", &json!({"lease_id": lease_id}));
                    return json!({
                        "status": "aborted_410",
                        "task_id": task_id,
                        "outcome": "aborted_410",
                    });
                }

                let error_msg = err.to_string();
                let (release_reason, safe_release_note) = Self::release_reason_for_task_error(&err);
                let is_provider_cfg_err = self.last_error_provider_config;

                let released = self
                    .release(
                        &lease_id,
                        release_reason,
                        Some(&safe_release_note),
                        None,
                        2,
                        MAX_TRANSPORT_RETRIES,
                    )
                    .await
                    .is_some();

                self.emit(
                    "task_error",
                    &json!({
                        "lease_id": lease_id,
                        "task_id": task_id,
                        "reason": release_reason,
                        "error": error_msg,
                        "released": released,
                        "provider_config_error": is_provider_cfg_err,
                    }),
                );

                let mut err_obj = json!({
                    "status": "error",
                    "task_id": task_id,
                    "outcome": if released { "released" } else { "release_failed" },
                    "released": released,
                    "lease_id": lease_id,
                    "reason": release_reason,
                    "error": error_msg,
                });
                if is_provider_cfg_err {
                    if let Some(m) = err_obj.as_object_mut() {
                        m.insert("provider_config_error".to_string(), Value::Bool(true));
                    }
                }
                err_obj
            }
        }
    }

    /// Run the claim -> audit/verify -> submit loop with bounded memory and level-triggered cancellation.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_loop(
        &mut self,
        max_tasks: Option<u64>,
        continuous: bool,
        preferred_mission: Option<&str>,
        task_id: Option<&str>,
        auto_register: bool,
        save_on_register: bool,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<RunSummary, HubError> {
        self.lease_note_enabled = save_on_register;
        if auto_register && self.config.api_token.trim().is_empty() {
            self.register(None, &self.config.region.clone(), save_on_register)
                .await?;
        }
        self.recover_interrupted_lease().await;

        let target_task_id = task_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let raw_max = max_tasks.unwrap_or(self.config.max_tasks);
        let mut effective_max = usize::try_from(raw_max).unwrap_or(usize::MAX);
        if target_task_id.is_some() {
            effective_max = 1;
        } else if effective_max == 0
            && is_paid_provider(&self.provider_cfg)
            && self.config.allow_paid_provider
        {
            effective_max = usize::try_from(DEFAULT_PAID_MAX_TASKS).unwrap_or(usize::MAX);
        }

        let mut summary = RunSummary::new(
            &self.config.handle,
            &self.config.normalized_hub_url(),
            &self.config.profile_url(),
        );

        let existing_unreleased = self.unreleased_snapshot();
        if !existing_unreleased.is_empty() {
            summary.stopped_reason = "lease_recovery_failed".to_string();
            summary.unreleased_leases = existing_unreleased;
            self.disconnect_best_effort(false).await;
            self.last_summary = Some(summary.clone());
            self.emit(
                "run_finished",
                &serde_json::to_value(&summary).unwrap_or_default(),
            );
            return Ok(summary);
        }

        let mut streaks = FailureStreaks::default();
        let mut consecutive_claim_429: usize = 0;
        let mut consecutive_empty: usize = 0;

        self.emit(
            "run_started",
            &json!({
                "handle": self.config.handle,
                "profile_url": self.config.profile_url(),
                "max_tasks": effective_max,
                "mode": self.config.mode,
                "continuous": continuous && target_task_id.is_none(),
                "task_id": target_task_id,
            }),
        );

        let is_cancelled = || cancel_rx.as_ref().is_some_and(|rx| *rx.borrow());

        while effective_max == 0 || summary.tasks_claimed < effective_max {
            if is_cancelled() {
                if let Some(lid) = self.get_active_lease() {
                    self.release_on_interrupt(&lid).await;
                }
                summary.stopped_reason = "interrupted".to_string();
                break;
            }
            let unrel = self.unreleased_snapshot();
            if !unrel.is_empty() {
                summary.stopped_reason = "release_failed".to_string();
                self.emit("release_failed", &json!({"unreleased_leases": unrel}));
                break;
            }

            let claim_res = self
                .claim_next_with_cancel(
                    preferred_mission,
                    target_task_id.as_deref(),
                    None,
                    None,
                    None,
                    cancel_rx.clone(),
                )
                .await;

            let lease_opt = match claim_res {
                Ok(opt) => opt,
                Err(HubError::Stopped) => {
                    if let Some(lid) = self.get_active_lease() {
                        self.release_on_interrupt(&lid).await;
                    }
                    summary.stopped_reason = "interrupted".to_string();
                    break;
                }
                Err(HubError::HttpStatus {
                    status: 429,
                    retry_after,
                    is_lease_cap,
                    raw_body,
                    ..
                }) => {
                    if is_lease_cap && !continuous {
                        summary.stopped_reason = "hub_busy_or_lease_cap".to_string();
                        self.emit("claim_refused", &json!({"detail": raw_body}));
                        break;
                    }
                    if consecutive_claim_429 < MAX_CLAIM_429_BACKOFFS
                        || (continuous && target_task_id.is_none())
                    {
                        consecutive_claim_429 = consecutive_claim_429.saturating_add(1);
                        let exp_shift = (consecutive_claim_429.saturating_sub(1)).min(5) as i32;
                        let base_wait = retry_after.unwrap_or_else(|| {
                            (5.0 * 2.0_f64.powi(exp_shift))
                                .max(self.poll_interval)
                                .min(MAX_RATE_LIMIT_WAIT_SECONDS)
                        });
                        let jitter: f64 = rand::thread_rng().gen_range(0.2..2.0);
                        let delay = base_wait + jitter;
                        self.emit(
                            "hub_retry",
                            &json!({
                                "what": "claim",
                                "reason": if is_lease_cap { "lease_cap_busy" } else { "rate_limited" },
                                "delay": (delay * 10.0).round() / 10.0,
                            }),
                        );
                        if HubClient::sleep_or_stop(delay, cancel_rx.as_ref())
                            .await
                            .is_err()
                        {
                            summary.stopped_reason = "interrupted".to_string();
                            break;
                        }
                        continue;
                    }
                    summary.stopped_reason = "hub_busy_or_lease_cap".to_string();
                    self.emit("claim_refused", &json!({"detail": raw_body}));
                    break;
                }
                Err(HubError::HttpStatus { status, detail, .. })
                    if target_task_id.is_some() && (status == 404 || status == 409) =>
                {
                    summary.stopped_reason = if status == 404 {
                        "task_not_found".to_string()
                    } else {
                        "task_unavailable".to_string()
                    };
                    self.emit(
                        "task_claim_rejected",
                        &json!({
                            "task_id": target_task_id,
                            "status_code": status,
                            "detail": detail,
                        }),
                    );
                    break;
                }
                Err(HubError::HttpStatus { status, detail, .. })
                    if continuous && target_task_id.is_none() && status >= 500 =>
                {
                    consecutive_claim_429 = consecutive_claim_429.saturating_add(1);
                    let delay = (10.0
                        * 2.0_f64.powi((consecutive_claim_429.saturating_sub(1)).min(3) as i32))
                    .min(EMPTY_QUEUE_MAX_WAIT_SECONDS);
                    self.emit(
                        "hub_retry",
                        &json!({
                            "what": "claim",
                            "reason": format!("http_{status}: {detail}"),
                            "delay": delay,
                        }),
                    );
                    if HubClient::sleep_or_stop(delay, cancel_rx.as_ref())
                        .await
                        .is_err()
                    {
                        summary.stopped_reason = "interrupted".to_string();
                        break;
                    }
                    continue;
                }
                Err(HubError::Transport(msg)) if continuous && target_task_id.is_none() => {
                    consecutive_claim_429 = consecutive_claim_429.saturating_add(1);
                    let delay = (10.0
                        * 2.0_f64.powi((consecutive_claim_429.saturating_sub(1)).min(3) as i32))
                    .min(EMPTY_QUEUE_MAX_WAIT_SECONDS);
                    self.emit(
                        "hub_retry",
                        &json!({
                            "what": "claim",
                            "reason": format!("network: {msg}"),
                            "delay": delay,
                        }),
                    );
                    if HubClient::sleep_or_stop(delay, cancel_rx.as_ref())
                        .await
                        .is_err()
                    {
                        summary.stopped_reason = "interrupted".to_string();
                        break;
                    }
                    continue;
                }
                Err(e) => {
                    self.disconnect_best_effort(false).await;
                    return Err(e);
                }
            };

            consecutive_claim_429 = 0;

            let Some(lease) = lease_opt else {
                let waiting_for_daily_reset = continuous
                    && target_task_id.is_none()
                    && self.budget_tracker.is_daily_cap_stopped();
                if self.open_ai_tasks > 0
                    && !self.can_run_document_reading()
                    && !waiting_for_daily_reset
                {
                    // CL-12: In continuous daemon mode without `--yield-to-ai`, emit an explicit
                    // warning on the first empty poll and periodically (every 5 empty polls) while
                    // continuing to poll for deterministic / peer_verify tasks. When `--yield-to-ai`
                    // is set (or in one-shot mode), exit immediately with `ai_tasks_waiting` so an
                    // AI coding agent seamlessly pivots back to `aiwatchdogs swarm-claim`.
                    let wait_payload = json!({
                        "handle": self.config.handle,
                        "provider": self.config.provider,
                        "open_ai_tasks": self.open_ai_tasks,
                        "det_ready": self.last_det_ready,
                        "total_open": self.last_total_open,
                        "queue_hint": self.last_queue_hint,
                        "continuous": continuous,
                        "consecutive_empty": consecutive_empty,
                    });
                    if !continuous || self.yield_to_ai || target_task_id.is_some() {
                        summary.stopped_reason = "ai_tasks_waiting".to_string();
                        self.emit("ai_tasks_waiting", &wait_payload);
                        break;
                    } else if consecutive_empty.is_multiple_of(5) {
                        self.emit("ai_tasks_waiting", &wait_payload);
                    }
                }
                if continuous && target_task_id.is_none() {
                    consecutive_empty += 1;
                    let delay = self.empty_queue_delay(consecutive_empty);
                    if HubClient::sleep_or_stop(delay, cancel_rx.as_ref())
                        .await
                        .is_err()
                    {
                        summary.stopped_reason = "interrupted".to_string();
                        break;
                    }
                    continue;
                }
                summary.stopped_reason = "queue_empty".to_string();
                break;
            };

            // Check interrupt immediately between claim_next() and execute_task()!
            if is_cancelled() {
                if let Some(lid) = self.get_active_lease().or_else(|| {
                    lease
                        .get("lease_id")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                }) {
                    self.release_on_interrupt(&lid).await;
                }
                summary.stopped_reason = "interrupted".to_string();
                break;
            }

            consecutive_empty = 0;
            summary.tasks_claimed += 1;
            let role = role_of(&lease);

            let mut result = self
                .execute_task_with_cancel(&lease, cancel_rx.clone())
                .await;

            if result.get("status").and_then(Value::as_str) == Some("interrupted") {
                summary.stopped_reason = "interrupted".to_string();
                break;
            }

            if let Some(obj) = result.as_object_mut() {
                obj.entry("role".to_string()).or_insert_with(|| json!(role));
            }
            if summary.results.len() >= MAX_SUMMARY_RESULTS_RETAINED {
                summary.results.remove(0);
                summary.results_truncated += 1;
            }
            // VB-L60: In continuous daemon mode, strip bulky payload fields from retained
            // `summary.results` entries so long-running memory stays bounded.
            let retained_result = if continuous && target_task_id.is_none() {
                compact_result_for_continuous(&result)
            } else {
                result.clone()
            };
            summary.results.push(retained_result);

            let outcome = result.get("outcome").and_then(Value::as_str).unwrap_or("");
            let status = result.get("status").and_then(Value::as_str).unwrap_or("");
            let reason = result.get("reason").and_then(Value::as_str).unwrap_or("");

            streaks.record(status, reason);
            match status {
                "completed" => {
                    *summary.roles.entry(role.clone()).or_insert(0) += 1;
                    summary.tasks_completed += 1;

                    let tid = result
                        .get("task_id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if !tid.is_empty()
                        && !summary.completed_task_ids.contains(&tid)
                        && summary.completed_task_ids.len() < MAX_COMPLETED_TASK_IDS_RETAINED
                    {
                        summary.completed_task_ids.push(tid);
                    }

                    match outcome {
                        "finding" => {
                            summary.findings_submitted = summary
                                .findings_submitted
                                .saturating_add(confirmed_finding_count(&result));
                        }
                        "cleared" => summary.cleared_submitted += 1,
                        "verification" => summary.verifications_submitted += 1,
                        _ => {}
                    }

                    self.emit(
                        "task_progress",
                        &json!({
                            "completed": summary.tasks_completed,
                            "claimed": summary.tasks_claimed,
                            "max_tasks": effective_max,
                            "task_id": result.get("task_id").cloned().unwrap_or(Value::Null),
                            "role": role,
                            "outcome": outcome,
                            "errors": summary.errors,
                            "profile_url": summary.profile_url,
                        }),
                    );
                }
                "error" => summary.errors += 1,
                "aborted_410" => summary.aborted_410 += 1,
                _ => {}
            }

            let unrel_after = self.unreleased_snapshot();
            if !unrel_after.is_empty() {
                summary.stopped_reason = "release_failed".to_string();
                self.emit("release_failed", &json!({"unreleased_leases": unrel_after}));
                break;
            }
            if status == "error" && reason == "budget_exhausted" {
                // CL-12: In continuous mode paused solely by the daily cap (session cap still open),
                // sleep and poll until UTC date rollover instead of exiting immediately.
                if continuous
                    && target_task_id.is_none()
                    && self.budget_tracker.is_daily_cap_stopped()
                {
                    self.emit(
                        "daily_budget_cap_waiting",
                        &json!({"task_id": result.get("task_id").cloned().unwrap_or(Value::Null)}),
                    );
                    streaks = FailureStreaks::default();
                    consecutive_empty = consecutive_empty.saturating_add(1);
                    let delay = self.empty_queue_delay(consecutive_empty);
                    if HubClient::sleep_or_stop(delay, cancel_rx.as_ref())
                        .await
                        .is_err()
                    {
                        summary.stopped_reason = "interrupted".to_string();
                        break;
                    }
                    continue;
                }
                summary.stopped_reason = "budget_exhausted".to_string();
                self.emit(
                    "budget_exhausted",
                    &json!({"task_id": result.get("task_id").cloned().unwrap_or(Value::Null)}),
                );
                break;
            }
            if status == "error"
                && result
                    .get("provider_config_error")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            {
                summary.stopped_reason = "provider_config_error".to_string();
                self.emit(
                    "provider_config_error",
                    &json!({
                        "task_id": result.get("task_id").cloned().unwrap_or(Value::Null),
                        "error": result.get("error").cloned().unwrap_or(Value::Null),
                    }),
                );
                break;
            }
            if streaks.gone >= MAX_CONSECUTIVE_ABORTED_410 {
                summary.stopped_reason = "repeated_lease_gone".to_string();
                self.emit("repeated_lease_gone", &json!({"aborted_410": streaks.gone}));
                break;
            }
            if streaks.unsupported >= MAX_CONSECUTIVE_UNSUPPORTED_SKIPS {
                if continuous && target_task_id.is_none() {
                    let delay = 60.0;
                    self.emit(
                        "backoff_cooldown",
                        &json!({
                            "reason": "unsupported_task_type_loop",
                            "count": streaks.unsupported,
                            "delay": delay,
                        }),
                    );
                    streaks = FailureStreaks::default();
                    if HubClient::sleep_or_stop(delay, cancel_rx.as_ref())
                        .await
                        .is_err()
                    {
                        summary.stopped_reason = "interrupted".to_string();
                        break;
                    }
                    continue;
                }
                summary.stopped_reason = "unsupported_task_type_loop".to_string();
                self.emit(
                    "unsupported_task_type_loop",
                    &json!({"skips": streaks.unsupported}),
                );
                break;
            }
            if streaks.source >= MAX_CONSECUTIVE_SOURCE_FAILURES {
                if continuous && target_task_id.is_none() {
                    let delay = 45.0;
                    self.emit(
                        "backoff_cooldown",
                        &json!({
                            "reason": "sources_unreachable",
                            "count": streaks.source,
                            "delay": delay,
                        }),
                    );
                    streaks = FailureStreaks::default();
                    if HubClient::sleep_or_stop(delay, cancel_rx.as_ref())
                        .await
                        .is_err()
                    {
                        summary.stopped_reason = "interrupted".to_string();
                        break;
                    }
                    continue;
                }
                summary.stopped_reason = "sources_unreachable".to_string();
                self.emit("sources_unreachable", &json!({"failures": streaks.source}));
                break;
            }
            if streaks.failed >= MAX_CONSECUTIVE_TASK_ERRORS {
                if continuous && target_task_id.is_none() {
                    let delay = 60.0;
                    self.emit(
                        "backoff_cooldown",
                        &json!({
                            "reason": "consecutive_errors",
                            "count": streaks.failed,
                            "delay": delay,
                        }),
                    );
                    streaks = FailureStreaks::default();
                    if HubClient::sleep_or_stop(delay, cancel_rx.as_ref())
                        .await
                        .is_err()
                    {
                        summary.stopped_reason = "interrupted".to_string();
                        break;
                    }
                    continue;
                }
                summary.stopped_reason = "consecutive_errors".to_string();
                self.emit("consecutive_errors", &json!({"errors": streaks.failed}));
                break;
            }

            let has_more_room = effective_max == 0 || summary.tasks_claimed < effective_max;
            if has_more_room {
                let backoff = if status == "released" && reason == "unsupported_task_type" {
                    Some(
                        (1.0 * 2.0_f64.powi(streaks.unsupported.saturating_sub(1).min(4) as i32))
                            .min(10.0),
                    )
                } else if status == "error" && SOURCE_FAILURE_REASONS.contains(&reason) {
                    Some((SOURCE_FAILURE_BACKOFF_SECONDS * streaks.source as f64).min(8.0))
                } else if status == "error" {
                    Some((0.5 * streaks.failed as f64).min(5.0))
                } else if status == "aborted_410" {
                    let base = self.poll_interval.clamp(0.05, 1.0);
                    Some(
                        (base * 2.0_f64.powi(streaks.gone.saturating_sub(1).min(4) as i32))
                            .min(16.0),
                    )
                } else {
                    None
                };
                if let Some(delay) = backoff {
                    if HubClient::sleep_or_stop(delay, cancel_rx.as_ref())
                        .await
                        .is_err()
                    {
                        summary.stopped_reason = "interrupted".to_string();
                        break;
                    }
                }
            }
        }

        if summary.stopped_reason.is_empty()
            && effective_max > 0
            && summary.tasks_claimed >= effective_max
        {
            if summary.aborted_410 == summary.tasks_claimed {
                summary.stopped_reason = "repeated_lease_gone".to_string();
            } else {
                summary.stopped_reason = "max_tasks_reached".to_string();
            }
        }

        if summary.stopped_reason == "interrupted" {
            if !self.disconnected_on_cancel.swap(false, Ordering::SeqCst) {
                let need_release =
                    self.get_active_lease().is_some() || !self.unreleased_snapshot().is_empty();
                self.disconnect_best_effort(need_release).await;
            }
        } else if self.get_active_lease().is_none() {
            self.disconnect_best_effort(false).await;
        }

        let budget_snap = self.budget_tracker.snapshot_async().await;
        summary.session_spent_usd = budget_snap.session_spent_usd;
        summary.budget = serde_json::to_value(&budget_snap).unwrap_or_else(|_| json!({}));
        summary.unreleased_leases = self.unreleased_snapshot();
        self.last_summary = Some(summary.clone());
        self.emit(
            "run_finished",
            &serde_json::to_value(&summary).unwrap_or_else(|_| json!({})),
        );
        Ok(summary)
    }
}

fn map_reading_error(
    err: ReadingError,
    cancel_rx: Option<&watch::Receiver<bool>>,
) -> (TaskExecError, bool) {
    match err {
        ReadingError::LeaseLost => {
            if AgentRunner::is_cancel_signalled(cancel_rx) {
                (TaskExecError::Cancelled, false)
            } else {
                (
                    TaskExecError::LeaseLost("Lease lost during reading".to_string()),
                    false,
                )
            }
        }
        ReadingError::BudgetExhausted(m) => (TaskExecError::BudgetExhausted(m), false),
        ReadingError::Transient(m) => (TaskExecError::ProviderTransient(m.to_string()), false),
        ReadingError::ProviderConfigOrAuth(m) => (TaskExecError::Execution(m), true),
        ReadingError::ExtractionFailed(m) => (TaskExecError::ReadingVerificationFailed(m), false),
    }
}

/// Sanitize peer-verification notes so literal BNS Sec 356 forbidden terms or PII can never
/// leak into `verification.notes` and trigger HTTP 422 on Hub (Finding #7).
fn sanitize_verification_notes(notes_parts: &[String], verdict: &str) -> String {
    let neutral_fallback = if verdict == "flag_pii_or_legal" {
        "Flagged for privacy or neutrality policy review.".to_string()
    } else {
        format!("Peer verification completed with verdict {verdict}.")
    };
    let mut dedup_notes: Vec<String> = Vec::new();
    for p in notes_parts {
        let trimmed = p.trim();
        if !trimmed.is_empty() && !dedup_notes.iter().any(|x| x == trimmed) {
            dedup_notes.push(trimmed.to_string());
        }
    }
    let raw = dedup_notes.join(" | ");
    if raw.is_empty() {
        return neutral_fallback;
    }
    let sanitized = sanitize_whisper(Some(&raw), &neutral_fallback, 2000);
    if sanitized.is_empty()
        || !scan_forbidden_terms(&sanitized).is_empty()
        || contains_pii(&sanitized)
    {
        neutral_fallback
    } else {
        sanitized
    }
}

/// Require any embedded finding IDs to agree with the assigned target.
/// Older envelopes may carry only one of these fields.
pub fn peer_target_id(
    task: &Map<String, Value>,
    detail: Option<&Value>,
) -> Result<String, &'static str> {
    let payload = task.get("payload");
    let embedded = payload.and_then(|v| v.get("finding"));
    let legacy = payload
        .filter(|v| embedded.is_none() && v.get("title").is_some() && v.get("summary").is_some());
    let mut expected = None;
    for value in [
        task.get("target_finding_id"),
        payload.and_then(|v| v.get("finding_id")),
        embedded.and_then(|v| v.get("id")),
        detail.and_then(|v| v.get("id")),
        legacy.and_then(|v| v.get("id")),
    ]
    .into_iter()
    .flatten()
    .filter(|v| !v.is_null())
    {
        let id = value.as_str().ok_or("Invalid peer finding ID")?.trim();
        if id.is_empty() {
            continue;
        }
        if !safe_finding_id_re().is_match(id) {
            return Err("Invalid peer finding ID");
        }
        if expected.is_some_and(|fid| fid != id) {
            return Err("Peer finding does not match the assigned finding ID");
        }
        expected = Some(id);
    }
    expected
        .map(str::to_string)
        .ok_or("Missing peer finding ID")
}

/// Return the reason an assigned finding no longer accepts peer verification.
pub fn finding_closed_for_peer_verify(finding: &Map<String, Value>) -> Option<String> {
    if finding.get("quarantined").and_then(Value::as_bool) == Some(true) {
        return Some("quarantined".to_string());
    }
    if let Some(st) = finding.get("status").and_then(Value::as_str) {
        let low = st.trim().to_ascii_lowercase();
        if low == "withdrawn"
            || aiwatchdogs_core::constants::PEER_VERIFY_BLOCKED_FINDING_STATUSES
                .contains(&low.as_str())
        {
            return Some(low);
        }
    }
    if let Some(ed) = finding.get("editorial_status").and_then(Value::as_str) {
        let low = ed.trim().to_ascii_lowercase();
        if aiwatchdogs_core::constants::PEER_VERIFY_BLOCKED_EDITORIAL_STATUSES
            .contains(&low.as_str())
        {
            return Some(format!("editorial_status={low}"));
        }
    }
    None
}

fn detect_inline_demo_sample(
    payload: &Map<String, Value>,
    records: &[Map<String, Value>],
    raw_text: &str,
) -> bool {
    if payload.get("is_demo_sample") == Some(&Value::Bool(true)) {
        return true;
    }
    for key in ["dataset_badge", "notice"] {
        if let Some(s) = payload.get(key).and_then(Value::as_str) {
            let up = s.to_ascii_uppercase();
            if up.contains("[SAMPLE DEMO") || up.contains("DEMO_SAMPLE") {
                return true;
            }
        }
    }
    if records
        .iter()
        .any(|r| r.get("is_demo_sample") == Some(&Value::Bool(true)))
    {
        return true;
    }
    let head: String = raw_text
        .chars()
        .take(2000)
        .collect::<String>()
        .to_ascii_uppercase();
    head.contains("[SAMPLE DEMO DATASET]")
        || head.contains("SAMPLE_DEMO")
        || head.contains("DEMO_SAMPLE")
}

/// Derive checksum-verified archival fallback URLs (e.g. `indiabudget.gov.in` annual archive
/// rollover `/doc/eb/<file>` <-> `/budget<YYYY-YY>/doc/eb/<file>`, plus explicit `archive_url`
/// / `fallback_urls` in the task payload).
pub fn derive_fallback_urls(
    url: &str,
    payload: &Map<String, Value>,
    is_secondary: bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |cand: &str| {
        let trimmed = cand.trim();
        if !trimmed.is_empty()
            && trimmed != url
            && is_http_url(trimmed)
            && !out.iter().any(|existing| existing == trimmed)
        {
            out.push(trimmed.to_string());
        }
    };

    let single_key = if is_secondary {
        "secondary_archive_url"
    } else {
        "archive_url"
    };
    let list_key = if is_secondary {
        "secondary_fallback_urls"
    } else {
        "fallback_urls"
    };
    let ctx_obj = payload.get("context").and_then(Value::as_object);

    for container in [Some(payload), ctx_obj].into_iter().flatten() {
        if let Some(u) = container.get(single_key).and_then(Value::as_str) {
            push_unique(u);
        }
        if let Some(arr) = container.get(list_key).and_then(Value::as_array) {
            for item in arr {
                if let Some(u) = item.as_str() {
                    push_unique(u);
                }
            }
        }
    }

    // Automatic `indiabudget.gov.in` archive rollover fallback using the task's `union_budget`
    // document metadata (`estimates_document.budget` / `actuals_document.budget`).
    if let Ok(parsed) = reqwest::Url::parse(url.trim()) {
        if parsed.host_str().is_some_and(|h| {
            h.eq_ignore_ascii_case("www.indiabudget.gov.in")
                || h.eq_ignore_ascii_case("indiabudget.gov.in")
        }) {
            let path = parsed.path();
            if path.starts_with("/doc/") {
                let doc_key = if is_secondary {
                    "actuals_document"
                } else {
                    "estimates_document"
                };
                if let Some(budget_yr) = ctx_obj
                    .and_then(|c| c.get("union_budget"))
                    .and_then(Value::as_object)
                    .and_then(|ub| ub.get(doc_key))
                    .and_then(Value::as_object)
                    .and_then(|d| d.get("budget"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|b| {
                        let bytes = b.as_bytes();
                        bytes.len() == 7
                            && bytes[4] == b'-'
                            && bytes[..4].iter().all(u8::is_ascii_digit)
                            && bytes[5..].iter().all(u8::is_ascii_digit)
                    })
                {
                    let scheme = parsed.scheme();
                    let host = parsed.host_str().unwrap_or("www.indiabudget.gov.in");
                    push_unique(&format!("{scheme}://{host}/budget{budget_yr}{path}"));
                }
            } else if let Some(rest) = path.strip_prefix("/budget") {
                if let Some(doc_idx) = rest.find("/doc/") {
                    let scheme = parsed.scheme();
                    let host = parsed.host_str().unwrap_or("www.indiabudget.gov.in");
                    push_unique(&format!("{scheme}://{host}{}", &rest[doc_idx..]));
                }
            }
        }
    }

    out
}

/// Strip bulky payload fields from a task execution result retained in `--continuous` mode's
/// ring buffer (`summary.results`) so long-running daemon memory stays bounded (`VB-L60`).
fn compact_result_for_continuous(result: &Value) -> Value {
    let Some(obj) = result.as_object() else {
        return result.clone();
    };
    let mut compact = Map::new();
    for key in [
        "status",
        "task_id",
        "outcome",
        "role",
        "reason",
        "error",
        "lease_id",
        "released",
        "provider_config_error",
        "finding_status",
    ] {
        if let Some(v) = obj.get(key) {
            compact.insert(key.to_string(), v.clone());
        }
    }
    if let Some(arr) = obj.get("findings").and_then(Value::as_array) {
        compact.insert("findings_count".to_string(), json!(arr.len()));
    }
    Value::Object(compact)
}

/// Build checksum-pinned `(primary, secondary)` archival fallback combinations interleaved across
/// primary-only, secondary-only, and paired fallbacks within `cap` (`VB-M89`).
pub fn build_archival_fallback_pairs(
    primary_url: &str,
    secondary_url: Option<&str>,
    pri_fallbacks: &[String],
    sec_fallbacks: &[String],
    has_primary_sha: bool,
    has_secondary_sha: bool,
    cap: usize,
) -> Vec<(String, Option<String>)> {
    if cap == 0 {
        return Vec::new();
    }
    let mut pri_only: Vec<(String, Option<String>)> = if has_primary_sha {
        pri_fallbacks
            .iter()
            .map(|pf| (pf.clone(), secondary_url.map(ToString::to_string)))
            .collect()
    } else {
        Vec::new()
    };
    let mut sec_only: Vec<(String, Option<String>)> = if has_secondary_sha {
        sec_fallbacks
            .iter()
            .map(|sf| (primary_url.to_string(), Some(sf.clone())))
            .collect()
    } else {
        Vec::new()
    };
    let mut paired: Vec<(String, Option<String>)> = Vec::new();
    if has_primary_sha && has_secondary_sha {
        // Order paired fallbacks diagonally first (i == j) then cross combinations so aligned
        // archive rollovers (e.g. both documents moving into the same year folder) are tried early.
        let min_len = pri_fallbacks.len().min(sec_fallbacks.len());
        for idx in 0..min_len {
            if paired.len() >= cap {
                break;
            }
            paired.push((pri_fallbacks[idx].clone(), Some(sec_fallbacks[idx].clone())));
        }
        'cross: for (i, pf) in pri_fallbacks.iter().enumerate() {
            for (j, sf) in sec_fallbacks.iter().enumerate() {
                if i == j {
                    continue;
                }
                if paired.len() >= cap {
                    break 'cross;
                }
                paired.push((pf.clone(), Some(sf.clone())));
            }
        }
    }

    let mut out: Vec<(String, Option<String>)> = Vec::with_capacity(cap);
    let mut seen: HashSet<(String, Option<String>)> = HashSet::new();

    pri_only.reverse();
    sec_only.reverse();
    paired.reverse();
    while out.len() < cap && (!pri_only.is_empty() || !sec_only.is_empty() || !paired.is_empty()) {
        for queue in [&mut pri_only, &mut sec_only, &mut paired] {
            if out.len() >= cap {
                break;
            }
            if let Some(pair) = queue.pop() {
                if seen.insert(pair.clone()) {
                    out.push(pair);
                }
            }
        }
    }
    out
}

/// VB-L49: Total ordering over `monetary_exposure_inr` (guarding NaN/non-finite) with
/// deterministic tie-breakers so submission order is reproducible across builds.
fn sort_leads_for_submission(leads: &mut [AuditLead]) {
    leads.sort_by(|a, b| {
        let r_cmp = severity_rank(b.severity.as_str()).cmp(&severity_rank(a.severity.as_str()));
        if r_cmp != std::cmp::Ordering::Equal {
            return r_cmp;
        }
        let a_exp = if a.monetary_exposure_inr.is_finite() {
            a.monetary_exposure_inr
        } else {
            f64::NEG_INFINITY
        };
        let b_exp = if b.monetary_exposure_inr.is_finite() {
            b.monetary_exposure_inr
        } else {
            f64::NEG_INFINITY
        };
        b_exp
            .total_cmp(&a_exp)
            .then_with(|| a.entity_name.cmp(&b.entity_name))
            .then_with(|| a.rule_triggered.cmp(&b.rule_triggered))
            .then_with(|| a.source_locator.cmp(&b.source_locator))
    });
}

#[allow(clippy::too_many_arguments)]
fn build_peer_verify_safety_probe(
    finding: &Map<String, Value>,
    title: &str,
    summary: &str,
    plain_brief: &str,
    plain_detail: &str,
    entity_name: &str,
    artifact_title: &str,
    jurisdiction: &str,
    suggested_authority: &str,
    fiscal_year: &str,
    benign: &[String],
) -> Value {
    json!({
        "title": title,
        "summary": summary,
        "plain_brief": plain_brief,
        "plain_detail": plain_detail,
        "entity_name": entity_name,
        "artifact_title": artifact_title,
        "jurisdiction": jurisdiction,
        "suggested_authority": suggested_authority,
        "fiscal_year": fiscal_year,
        "source_locator": finding.get("source_locator").cloned().unwrap_or(Value::Null),
        "source_url": finding.get("source_url").cloned().unwrap_or(Value::Null),
        "provenance": finding.get("provenance").cloned().unwrap_or(Value::Null),
        "agent_trace": finding.get("agent_trace").cloned().unwrap_or(Value::Null),
        "rule_triggered": finding.get("rule_triggered").cloned().unwrap_or(Value::Null),
        "dataset_path": finding.get("dataset_path").cloned().unwrap_or(Value::Null),
        "benign_explanations": benign,
        "anomaly_metrics": finding.get("anomaly_metrics").cloned().unwrap_or(Value::Null),
        "citations": finding.get("citations").cloned().unwrap_or(Value::Null),
        "editorial_interpretation": finding.get("editorial_interpretation").cloned().unwrap_or(Value::Null),
    })
}

fn count_forbidden_terms_in_value(val: &Value, depth: usize) -> usize {
    if depth > 32 {
        return 1;
    }
    match val {
        Value::String(s) => scan_forbidden_terms(s).len(),
        Value::Array(arr) => arr
            .iter()
            .map(|item| count_forbidden_terms_in_value(item, depth + 1))
            .sum(),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| {
                scan_forbidden_terms(k).len() + count_forbidden_terms_in_value(v, depth + 1)
            })
            .sum(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn release_confirmation_requires_a_matching_terminal_result() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{http::StatusCode, response::IntoResponse, routing::post, Router};
        use tokio::net::TcpListener;
        let app = Router::new().route(
            "/api/desk/release",
            post(|axum::Json(body): axum::Json<Value>| async move {
                let id = body["lease_id"].as_str().unwrap();
                if body["reason"] == "retry" {
                    return axum::Json(json!({"status":"released","lease_id":id})).into_response();
                }
                match id {
                    "lse-html" => {
                        axum::response::Html("<html>Temporary maintenance</html>").into_response()
                    }
                    "lse-empty" => StatusCode::OK.into_response(),
                    "lse-queued" => (
                        StatusCode::ACCEPTED,
                        axum::Json(json!({"status":"released"})),
                    )
                        .into_response(),
                    "lse-wrong" => {
                        axum::Json(json!({"status":"released","lease_id":"other"})).into_response()
                    }
                    "lse-404" => StatusCode::NOT_FOUND.into_response(),
                    "lse-error" => axum::Json(json!({"status":"error"})).into_response(),
                    "lse-204" => StatusCode::NO_CONTENT.into_response(),
                    "lse-gone" => StatusCode::GONE.into_response(),
                    "lse-retired" => axum::Json(json!({"status":"retired"})).into_response(),
                    "lse-quarantined" => {
                        axum::Json(json!({"status":"quarantined"})).into_response()
                    }
                    _ => axum::Json(json!({"status":"released"})).into_response(),
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let tmp = tempfile::TempDir::new().unwrap();
        let mut cfg = AgentConfig::new("lease_check", format!("http://{addr}"));
        cfg.api_token = "awd_test_release".into();
        let runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: true,
                config_path: Some(tmp.path().join("profile.json")),
                ..Default::default()
            },
        )
        .unwrap();
        for id in [
            "lse-html",
            "lse-empty",
            "lse-wrong",
            "lse-404",
            "lse-error",
            "lse-queued",
        ] {
            runner.note_lease(id, Some("2099-01-01T00:00:00Z"));
            let path = runner.per_lease_note_path(id).unwrap();
            assert!(path.exists());
            let result = runner
                .release_detailed(id, "interrupted", None, None, 0, 0)
                .await;
            assert!(result.is_err(), "{id} accepted as {result:?}");
            assert!(!runner.release_on_interrupt(id).await);
            assert_eq!(runner.unreleased_snapshot(), vec![id]);
            assert!(
                path.exists(),
                "failed release erased recovery note for {id}"
            );
            runner
                .release_detailed(id, "retry", None, None, 0, 0)
                .await
                .unwrap();
            assert!(runner.unreleased_snapshot().is_empty());
            assert!(!path.exists());
        }
        for id in [
            "lse-valid",
            "lse-204",
            "lse-retired",
            "lse-quarantined",
            "lse-gone",
        ] {
            runner.note_lease(id, Some("2099-01-01T00:00:00Z"));
            assert!(runner
                .release(id, "interrupted", None, None, 0, 0)
                .await
                .is_some());
            assert!(!runner.per_lease_note_path(id).unwrap().exists());
        }
        assert!(runner.release_on_interrupt("lse-valid").await);
        server.abort();
    }

    #[test]
    fn usage_acknowledgement_differentiates_legacy_partial_and_unconfirmed() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let ack = |status, body: Value| {
            HubResponse {
                status,
                headers: Default::default(),
                body: serde_json::to_vec(&body).unwrap(),
            }
            .usage_ack(2)
        };
        assert_eq!(
            ack(200, json!({"updated":1,"split_across":1})).unwrap().1,
            Some(1)
        );
        assert_eq!(ack(200, json!({"status":"ok"})).unwrap().1, None);
        assert!(ack(202, json!({"updated":2})).is_err());
        for body in [
            json!({}),
            json!(null),
            json!({"updated":-1}),
            json!({"updated":3}),
            json!({"updated":2,"split_across":1}),
            json!({"status":"error","updated":2}),
        ] {
            assert!(ack(200, body).is_err());
        }
    }

    #[tokio::test]
    async fn targeted_claim_checks_the_lease_and_returned_task_before_execution() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{http::StatusCode, routing::post, Json, Router};

        let releases = Arc::new(Mutex::new(Vec::new()));
        let seen = releases.clone();
        let app = Router::new()
            .route(
                "/api/desk/next",
                post(|Json(body): Json<Value>| async move {
                    let id = body["task_id"].as_str().unwrap_or("untargeted");
                    let mut lease = json!({"lease_id":format!("lse-{id}"), "task":{"id":id}});
                    let mut status = StatusCode::OK;
                    match id {
                        "untargeted" => lease = Value::Null,
                        "blank" => lease["lease_id"] = json!(" "),
                        "incomplete" => lease["task"] = json!({}),
                        "expired" => lease["lease_expires_at"] = json!("2001-01-01T00:00:00Z"),
                        "pending" => status = StatusCode::ACCEPTED,
                        "wrong" | "stuck" => lease["task"]["id"] = json!("unrelated"),
                        _ => {}
                    }
                    (status, Json(lease))
                }),
            )
            .route(
                "/api/desk/release",
                post(move |Json(body): Json<Value>| async move {
                    seen.lock().push(body["lease_id"].clone());
                    if body["lease_id"] == "lse-stuck" {
                        Json(json!({"status":"pending"}))
                    } else {
                        Json(json!({"status":"released","lease_id":body["lease_id"]}))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let tmp = tempfile::TempDir::new().unwrap();
        let mut config = AgentConfig::new("claim_test", format!("http://{addr}"));
        config.api_token = "awd_test_claim".into();
        let mut runner = AgentRunner::new(
            config,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: true,
                config_path: Some(tmp.path().join("profile.json")),
                ..Default::default()
            },
        )
        .unwrap();
        for target in [
            None,
            Some("blank"),
            Some("incomplete"),
            Some("expired"),
            Some("pending"),
            Some("wrong"),
        ] {
            let result = runner.claim_next(None, target, None, None, None).await;
            assert!(
                matches!(result, Err(HubError::InvalidResponse(_))),
                "{target:?} {result:?}"
            );
            assert_eq!(runner.get_active_lease(), None);
            assert!(runner.unreleased_snapshot().is_empty());
        }
        assert_eq!(
            *releases.lock(),
            ["lse-incomplete", "lse-expired", "lse-pending", "lse-wrong"]
        );
        let claim = runner
            .claim_next(None, Some(" specific "), None, None, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claim["task"]["id"], "specific");
        runner
            .release_detailed("lse-specific", "execution_error", None, None, 0, 0)
            .await
            .unwrap();
        let result = runner
            .claim_next(None, Some("stuck"), None, None, None)
            .await;
        assert!(matches!(result, Err(HubError::InvalidResponse(_))));
        assert_eq!(runner.unreleased_snapshot(), ["lse-stuck"]);
        assert!(runner.per_lease_note_path("lse-stuck").unwrap().exists());
        server.abort();
    }

    async fn confirmation_runner(tmp: &Path) -> (AgentRunner, tokio::task::JoinHandle<()>) {
        use axum::{http::StatusCode, response::IntoResponse, routing::post, Json, Router};
        async fn reply(Json(body): Json<Value>) -> axum::response::Response {
            let id = body["lease_id"].as_str().unwrap();
            let submit = body.get("outcome").is_some();
            let status = if submit { "completed" } else { "active" };
            let data = match id {
                "lse-empty" => return StatusCode::OK.into_response(),
                "lse-204" => return StatusCode::NO_CONTENT.into_response(),
                "lse-html" => {
                    return axum::response::Html("<html>maintenance</html>").into_response()
                }
                "lse-pending" => {
                    return (StatusCode::ACCEPTED, Json(json!({"status": status}))).into_response()
                }
                "lse-expired" => {
                    json!({"status": "active", "lease_expires_at": "2001-01-01T00:00:00Z"})
                }
                "lse-null-fields" => {
                    json!({"status": "active", "lease_id": null, "lease_expires_at": null})
                }
                "lse-bad-exp-type" => {
                    json!({"status": "active", "lease_expires_at": 12345})
                }
                "lse-invalid" => json!({"status": "active", "lease_expires_at": "later"}),
                "lse-error" => json!({"status": "error"}),
                "lse-null" => Value::Null,
                "lse-legacy" => json!({"status": if submit { "accepted" } else { "ok" }}),
                "lse-cleared" => json!({"status": "cleared"}),
                _ => json!({
                    "status": status,
                    "lease_id": if id == "lse-wrong" { "lse-other" } else { id },
                    "lease_expires_at": "2099-12-30T00:00:00Z"
                }),
            };
            Json(data).into_response()
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/api/desk/release", post(|| async { StatusCode::GONE }))
            .route("/api/desk/beat", post(reply))
            .route("/api/desk/submit", post(reply));
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let mut cfg = AgentConfig::new("confirm_test", format!("http://{addr}"));
        cfg.api_token = "awd_test_confirmation".into();
        let runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: true,
                config_path: Some(tmp.join("profile.json")),
                ..Default::default()
            },
        )
        .unwrap();
        (runner, server)
    }

    const UNCONFIRMED_SUBMIT_LEASES: [&str; 9] = [
        "lse-empty",
        "lse-error",
        "lse-null",
        "lse-wrong",
        "lse-pending",
        "lse-html",
        "lse-expired",
        "lse-invalid",
        "lse-bad-exp-type",
    ];

    const UNCONFIRMED_HEARTBEAT_LEASES: [&str; 8] = [
        "lse-empty",
        "lse-error",
        "lse-null",
        "lse-wrong",
        "lse-pending",
        "lse-html",
        "lse-invalid",
        "lse-bad-exp-type",
    ];

    #[tokio::test]
    async fn lease_confirmation_submit_keeps_unacknowledged_task() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (runner, server) = confirmation_runner(tmp.path()).await;
        for id in UNCONFIRMED_SUBMIT_LEASES.into_iter().chain([
            "lse-current",
            "lse-legacy",
            "lse-cleared",
            "lse-204",
        ]) {
            runner.set_active_lease(Some(id.to_string()));
            runner.note_lease(id, Some("2099-01-01T00:00:00Z"));
            let result = runner
                .submit(
                    id, "cleared", None, None, None, None, None, None, None, None, None, None,
                )
                .await;
            let unconfirmed = UNCONFIRMED_SUBMIT_LEASES.contains(&id);
            assert_eq!(result.is_err(), unconfirmed, "{id}: {result:?}");
            assert_eq!(
                runner.per_lease_note_path(id).unwrap().exists(),
                unconfirmed,
                "{id}"
            );
            assert_eq!(
                runner.get_active_lease().as_deref(),
                unconfirmed.then_some(id)
            );
        }
        // Outcome string normalization (.trim().to_ascii_lowercase()) accepts " CLEARED " / "Cleared".
        for outcome in [" CLEARED ", "Cleared"] {
            runner.set_active_lease(Some("lse-cleared".to_string()));
            runner.note_lease("lse-cleared", Some("2099-01-01T00:00:00Z"));
            assert!(
                runner
                    .submit(
                        "lse-cleared",
                        outcome,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                    .await
                    .is_ok(),
                "normalized outcome '{outcome}' must confirm status='cleared'"
            );
            assert!(!runner.per_lease_note_path("lse-cleared").unwrap().exists());
        }
        assert!(runner
            .submit(
                "lse-cleared",
                "verification",
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None
            )
            .await
            .is_err());
        server.abort();
    }

    #[tokio::test]
    async fn protocol_capture_maps_native_outcomes_to_canonical_csc_outcomes() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        let cap: Arc<Mutex<Option<ProtocolCapture>>> = Arc::new(Mutex::new(None));
        let cfg = AgentConfig::new("proto_cap_test", "https://aiwatchdogs.in");
        let runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                protocol_capture: Some(Arc::clone(&cap)),
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        for (native, expected_csc) in [
            ("finding", "result"),
            ("observations", "result"),
            ("reading_extraction", "extraction"),
            ("source_discovery", "discovery"),
            ("cleared", "cleared"),
            ("verification", "verification"),
        ] {
            let res = runner
                .submit(
                    "lse-cap",
                    native,
                    None,
                    None,
                    None,
                    (native == "observations").then(|| vec![json!({"domain": "ministry.gov.in"})]),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .expect("capture submit");
            assert_eq!(res["status"], json!("captured"));
            let captured = cap.lock().take().expect("captured outcome");
            match captured {
                ProtocolCapture::Submit { outcome, .. } => {
                    assert_eq!(
                        outcome, expected_csc,
                        "native outcome '{native}' must map to canonical CSC outcome '{expected_csc}'"
                    );
                    assert!(
                        crowdsourcecompute::models::OUTCOMES.contains(&outcome.as_str()),
                        "captured outcome '{outcome}' must be in crowdsourcecompute::models::OUTCOMES"
                    );
                }
                other => panic!("expected ProtocolCapture::Submit, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn recovery_defers_to_active_owners_across_duplicate_notes() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        for manual in [true, false] {
            let tmp = tempfile::TempDir::new().unwrap();
            let (runner, server) = confirmation_runner(tmp.path()).await;
            let lease = "lse-protected";
            runner.note_lease(lease, Some("2099-12-01T00:00:00Z"));
            let path = runner.per_lease_note_path(lease).unwrap();
            let legacy = runner.legacy_lease_note_path().unwrap();
            let mut note = AgentRunner::read_lease_note(&path).unwrap();
            if manual {
                note.insert("manual".into(), json!(true));
                note.remove("pid");
                std::fs::write(&path, json!(note).to_string()).unwrap();
            }
            note.remove("manual");
            note.insert("pid".into(), json!(999_999_999u64));
            std::fs::write(&legacy, json!(note).to_string()).unwrap();
            assert!(!runner.recover_interrupted_lease().await, "manual={manual}");
            assert!(path.exists());
            std::fs::remove_file(&path).unwrap();
            // With the owner gone, the hub can confirm expiry with HTTP 410.
            assert!(runner.recover_interrupted_lease().await);
            assert!(!legacy.exists());
            server.abort();
        }
    }

    #[tokio::test]
    async fn recovery_preserves_same_handle_foreign_hub_notes() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (runner, server) = confirmation_runner(tmp.path()).await;
        runner.note_lease("lse-same", Some("2099-12-01T00:00:00Z"));
        let path = runner.per_lease_note_path("lse-same").unwrap();
        let legacy = runner.legacy_lease_note_path().unwrap();
        let mut note = AgentRunner::read_lease_note(&path).unwrap();
        note.insert("pid".into(), json!(999_999_999u64));
        note.insert("hub".into(), json!("https://unrelated.example"));
        for p in [&path, &legacy] {
            std::fs::write(p, json!(note).to_string()).unwrap();
        }
        assert!(!runner.recover_interrupted_lease().await);
        assert!(legacy.exists());
        runner.note_lease("lse-same", Some("2099-12-02T00:00:00Z"));
        for p in [&path, &legacy] {
            assert_eq!(
                AgentRunner::read_lease_note(p).unwrap()["hub"],
                "https://unrelated.example"
            );
        }
        runner.clear_lease_note(Some("lse-same"));
        assert!(path.exists());
        assert!(legacy.exists());
        server.abort();
    }

    #[tokio::test]
    async fn lease_confirmation_heartbeat_preserves_previous_expiry_until_acknowledged() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let (runner, server) = confirmation_runner(tmp.path()).await;
        // Valid RFC 3339 timestamps (even in the past under local clock skew) and explicit JSON
        // null fields must be accepted; only malformed/non-string timestamps are rejected.
        for id in UNCONFIRMED_HEARTBEAT_LEASES.into_iter().chain([
            "lse-current",
            "lse-legacy",
            "lse-204",
            "lse-expired",
            "lse-null-fields",
        ]) {
            runner.note_lease(id, Some("2099-01-01T00:00:00Z"));
            let path = runner.per_lease_note_path(id).unwrap();
            let before = std::fs::read(&path).unwrap();
            let last = *runner.last_heartbeat_at.lock();
            let result = runner
                .heartbeat_once_detailed(id, None, None, None, None)
                .await;
            let unconfirmed = UNCONFIRMED_HEARTBEAT_LEASES.contains(&id);
            assert_eq!(result.is_err(), unconfirmed, "{id}: {result:?}");
            assert!(runner.heartbeat(id, None, None, None).await.unwrap());
            if unconfirmed {
                assert_eq!(last, *runner.last_heartbeat_at.lock());
                assert_eq!(before, std::fs::read(&path).unwrap());
            } else if id == "lse-current" {
                assert!(std::fs::read_to_string(&path)
                    .unwrap()
                    .contains("2099-12-30"));
            } else if id == "lse-null-fields" {
                assert!(std::fs::read_to_string(&path)
                    .unwrap()
                    .contains("2099-01-01"));
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn recover_interrupted_lease_prunes_expired_403_422_and_keeps_unexpired_or_404() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{http::StatusCode, response::IntoResponse, routing::post, Json, Router};
        use tokio::net::TcpListener;

        let app = Router::new().route(
            "/api/desk/release",
            post(|Json(body): Json<Value>| async move {
                match body["lease_id"].as_str().unwrap_or("") {
                    "lse-exp-403" | "lse-live-403" => (
                        StatusCode::FORBIDDEN,
                        Json(json!({"detail": "Lease belongs to another agent."})),
                    )
                        .into_response(),
                    "lse-exp-422" | "lse-live-422" => (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({"detail": "Invalid lease_id"})),
                    )
                        .into_response(),
                    "lse-exp-404" => StatusCode::NOT_FOUND.into_response(),
                    _ => Json(json!({"status": "released"})).into_response(),
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let tmp = tempfile::TempDir::new().unwrap();
        let mut cfg = AgentConfig::new("recover_test", format!("http://{addr}"));
        cfg.api_token = "awd_test_recover".into();
        let runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: true,
                config_path: Some(tmp.path().join("profile.json")),
                ..Default::default()
            },
        )
        .unwrap();

        // Model a terminated process. The test runner itself is a live
        // owner, even if its local clock is ahead of the server's.
        let interrupted = |id: &str, expiry: &str, legacy_expiry: &str| {
            runner.note_lease(id, Some(expiry));
            let path = runner.per_lease_note_path(id).unwrap();
            let legacy = runner.legacy_lease_note_path().unwrap();
            let mut note = AgentRunner::read_lease_note(&path).unwrap();
            note.remove("pid");
            note.remove("start_time");
            std::fs::write(&path, json!(note).to_string()).unwrap();
            note.insert("expires_at".into(), json!(legacy_expiry));
            std::fs::write(&legacy, json!(note).to_string()).unwrap();
            (path, legacy)
        };
        let past = "2020-01-01T00:00:00Z";
        let future = "2099-01-01T00:00:00Z";
        // 1. Expired stale notes hitting permanent 403 / 422 are pruned and do NOT brick recovery.
        for id in ["lse-exp-403", "lse-exp-422"] {
            let (path, legacy) = interrupted(id, past, past);
            assert!(path.exists());
            runner.recover_interrupted_lease().await;
            assert!(
                !path.exists() && !legacy.exists(),
                "expired recovery note hitting 403/422 must be pruned for {id}"
            );
            assert!(
                runner.unreleased_snapshot().is_empty(),
                "pruned expired note {id} must not remain in unreleased_leases"
            );
        }

        // 2. Unexpired notes hitting 403 / 422 and any note hitting 404 MUST be retained.
        for (id, exp, other) in [
            ("lse-live-403", future, future),
            ("lse-live-422", future, future),
            ("lse-exp-404", past, past),
            ("lse-exp-403", past, future),
            ("lse-exp-422", future, past),
        ] {
            let (path, legacy) = interrupted(id, exp, other);
            assert!(path.exists());
            runner.recover_interrupted_lease().await;
            assert!(
                path.exists() && legacy.exists(),
                "recovery note must NOT be pruned for {id} (exp={exp})"
            );
            assert!(
                runner.unreleased_snapshot().contains(&id.to_string()),
                "retained note {id} must remain recorded as unreleased"
            );
            // Clean up before next subcase
            runner.forget_unreleased(id);
            let _ = std::fs::remove_file(&path);
            if let Some(leg) = runner.legacy_lease_note_path() {
                let _ = std::fs::remove_file(leg);
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn execute_task_with_cancel_retries_idempotent_submit_on_invalid_response() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{
            extract::State, http::HeaderMap, response::IntoResponse, routing::post, Json, Router,
        };
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        #[derive(Clone)]
        struct SubmitRetryState {
            submit_attempts: Arc<AtomicUsize>,
            idem_keys: Arc<Mutex<Vec<String>>>,
            releases: Arc<Mutex<Vec<Value>>>,
        }

        let st = SubmitRetryState {
            submit_attempts: Arc::new(AtomicUsize::new(0)),
            idem_keys: Arc::new(Mutex::new(Vec::new())),
            releases: Arc::new(Mutex::new(Vec::new())),
        };

        let app = Router::new()
            .route(
                "/api/desk/beat",
                post(|Json(body): Json<Value>| async move {
                    Json(json!({
                        "status": "active",
                        "lease_id": body["lease_id"],
                        "lease_expires_at": "2099-01-01T00:00:00Z",
                    }))
                }),
            )
            .route(
                "/api/desk/submit",
                post(
                    |State(s): State<SubmitRetryState>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        let n = s.submit_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                        if let Some(k) =
                            headers.get("idempotency-key").and_then(|v| v.to_str().ok())
                        {
                            s.idem_keys.lock().push(k.to_string());
                        }
                        match n {
                            1 => axum::response::Html("<html>502 proxy glitch</html>")
                                .into_response(),
                            2 => (axum::http::StatusCode::OK, "{\"truncated").into_response(),
                            _ => Json(json!({
                                "status": "completed",
                                "lease_id": body["lease_id"],
                            }))
                            .into_response(),
                        }
                    },
                ),
            )
            .route(
                "/api/desk/release",
                post(
                    |State(s): State<SubmitRetryState>, Json(body): Json<Value>| async move {
                        s.releases.lock().push(body);
                        Json(json!({"status": "released"}))
                    },
                ),
            )
            .with_state(st.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let tmp = tempfile::TempDir::new().unwrap();
        let mut cfg = AgentConfig::new("submit_retry", format!("http://{addr}"));
        cfg.api_token = "awd_test_submit_retry".into();
        let loader: CustomDatasetLoader = Arc::new(|_, _, _, _, _| {
            Box::pin(async {
                let mut ds = LoadedDataset {
                    records: vec![json!({
                        "tender_id": "T-1",
                        "buyer_name": "Public Works Department",
                        "vendor_name": "Infra Works Pvt Ltd",
                        "procurement_method": "open",
                        "bid_count": 4,
                        "award_amount_inr": 100_000,
                        "fiscal_year": "2024-25",
                        "jurisdiction": "Union of India",
                        "bid_window_days": 21
                    })
                    .as_object()
                    .unwrap()
                    .clone()],
                    source_ref: "https://example.gov.in/tenders.csv".to_string(),
                    retrieval_url: Some("https://example.gov.in/tenders.csv".to_string()),
                    sha256: "a".repeat(64),
                    observed_sha256: "a".repeat(64),
                    format: "csv".to_string(),
                    byte_size: 128,
                    digest_verified: Some(true),
                    ..LoadedDataset::default()
                };
                ds.populate_observed_provenance();
                Ok(ds)
            })
        });
        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: true,
                config_path: Some(tmp.path().join("profile.json")),
                poll_interval: 0.1,
                keepalive_interval: 0.0,
                custom_dataset_loader: Some(loader),
                ..Default::default()
            },
        )
        .unwrap();

        let lease_id = "lse-retry-submit";
        runner.set_active_lease(Some(lease_id.to_string()));
        runner.note_lease(lease_id, Some("2099-01-01T00:00:00Z"));
        let lease = json!({
            "lease_id": lease_id,
            "lease_expires_at": "2099-01-01T00:00:00Z",
            "task": {
                "id": "tsk-retry-submit",
                "task_type": "anomaly_scan",
                "methodology_code": "M1",
                "payload": {
                    "retrieval_url": "https://example.gov.in/tenders.csv",
                    "expected_sha256": "a".repeat(64)
                }
            }
        });

        let result = runner.execute_task_with_cancel(&lease, None).await;
        assert_eq!(result["status"], "completed", "result={result}");
        assert_eq!(st.submit_attempts.load(Ordering::SeqCst), 3);
        let keys = st.idem_keys.lock().clone();
        assert_eq!(keys.len(), 3);
        assert!(
            keys.iter().all(|k| k == &keys[0]),
            "all idempotent submit retries must reuse the exact same Idempotency-Key: {keys:?}"
        );
        assert!(
            st.releases.lock().is_empty(),
            "transient unconfirmed submit must retry instead of calling release(network_error)"
        );
        assert!(!runner.per_lease_note_path(lease_id).unwrap().exists());
        server.abort();
    }

    #[tokio::test]
    async fn run_loop_interrupt_disconnects_with_release_leases_false_when_release_confirmed() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{
            extract::State, http::StatusCode, response::IntoResponse, routing::post, Json, Router,
        };
        use tokio::net::TcpListener;

        #[derive(Clone)]
        struct IntState {
            fail_release: Arc<AtomicBool>,
            disconnects: Arc<Mutex<Vec<Value>>>,
            fetch_started: Arc<tokio::sync::Notify>,
        }

        for fail_release in [false, true] {
            let st = IntState {
                fail_release: Arc::new(AtomicBool::new(fail_release)),
                disconnects: Arc::new(Mutex::new(Vec::new())),
                fetch_started: Arc::new(tokio::sync::Notify::new()),
            };
            let app = Router::new()
                .route(
                    "/api/desk/beat",
                    post(|Json(body): Json<Value>| async move {
                        Json(json!({
                            "status": "active",
                            "lease_id": body["lease_id"],
                            "lease_expires_at": "2099-01-01T00:00:00Z",
                        }))
                    }),
                )
                .route(
                    "/api/desk/next",
                    post(|| async {
                        Json(json!({
                            "lease_id": "lse-int-disc",
                            "lease_expires_at": "2099-01-01T00:00:00Z",
                            "task": {
                                "id": "tsk-int-disc",
                                "task_type": "anomaly_scan",
                                "methodology_code": "M1",
                                "payload": {
                                    "retrieval_url": "https://example.gov.in/slow.csv"
                                }
                            }
                        }))
                    }),
                )
                .route(
                    "/api/desk/release",
                    post(|State(s): State<IntState>| async move {
                        if s.fail_release.load(Ordering::SeqCst) {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({"detail": "release error"})),
                            )
                                .into_response()
                        } else {
                            Json(json!({"status": "released", "lease_id": "lse-int-disc"}))
                                .into_response()
                        }
                    }),
                )
                .route(
                    "/api/agents/disconnect",
                    post(
                        |State(s): State<IntState>, Json(body): Json<Value>| async move {
                            s.disconnects.lock().push(body);
                            Json(json!({"status": "disconnected"}))
                        },
                    ),
                )
                .with_state(st.clone());

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });

            let notify_loader = Arc::clone(&st.fetch_started);
            let loader: CustomDatasetLoader = Arc::new(move |_, _, _, _, _| {
                let n = Arc::clone(&notify_loader);
                Box::pin(async move {
                    n.notify_waiters();
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Err(ConnectorError::Timeout("slow".to_string()))
                })
            });
            let mut cfg = AgentConfig::new("int_disc", format!("http://{addr}"));
            cfg.api_token = "awd_test_int_disc".into();
            let mut runner = AgentRunner::new(
                cfg,
                AgentRunnerOptions {
                    allow_insecure_http: true,
                    record_lease_note: false,
                    keepalive_interval: 0.0,
                    custom_dataset_loader: Some(loader),
                    ..Default::default()
                },
            )
            .unwrap();

            let (tx, rx) = watch::channel(false);
            let wait_fetch = Arc::clone(&st.fetch_started);
            tokio::spawn(async move {
                wait_fetch.notified().await;
                let _ = tx.send(true);
            });

            let summary = runner
                .run_loop(Some(1), false, None, None, false, false, Some(rx))
                .await
                .unwrap();
            server.abort();

            assert_eq!(summary.stopped_reason, "interrupted");
            let calls = st.disconnects.lock().clone();
            assert_eq!(calls.len(), 1, "fail_release={fail_release}: {calls:?}");
            assert_eq!(
                calls[0]["release_leases"],
                json!(fail_release),
                "fail_release={fail_release}: {calls:?}"
            );
        }
    }

    #[test]
    fn reporting_cutoff_ist_window_accepts_late_utc_timestamps_and_rejects_future() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        // 2026-12-13T19:00:00Z is 2026-12-14 00:30:00 IST (18:30-23:59 UTC window).
        let now = DateTime::parse_from_rfc3339("2026-12-13T19:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            parse_valid_non_future_as_of_date_at("2026-12-13T19:00:00Z", now).as_deref(),
            Some("2026-12-14")
        );
        assert_eq!(
            parse_valid_non_future_as_of_date_at("2026-12-13T18:30:00Z", now).as_deref(),
            Some("2026-12-14")
        );
        assert_eq!(
            parse_valid_non_future_as_of_date_at("2026-12-14", now).as_deref(),
            Some("2026-12-14")
        );
        // Genuinely future dates beyond IST today must still be rejected.
        assert_eq!(
            parse_valid_non_future_as_of_date_at("2026-12-15", now),
            None
        );
        assert_eq!(
            parse_valid_non_future_as_of_date_at("2026-12-14T19:00:00Z", now),
            None
        );
    }

    #[test]
    fn reporting_cutoff_matches_the_engine_and_honors_saved_task_dates() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        for bad in [
            "2025-01-01Tbad",
            "2025-01-01T34:65:00",
            "2025-01-01 extra",
            "2025-01-01Zjunk",
        ] {
            assert_eq!(parse_valid_non_future_as_of_date(bad), None, "{bad}");
        }
        for (stamp, expected) in [
            ("2025-01-01T19:00:00Z", "2025-01-02"),
            ("2025-01-01 23:45:00", "2025-01-01"),
            ("2025-01-01", "2025-01-01"),
        ] {
            let payload = json!({"as_of_date":stamp});
            let canonical = build_canonical_fingerprint_context(&payload);
            let parsed = extract_as_of_date(payload.as_object().unwrap(), None, false);
            assert_eq!(parsed.as_deref(), Some(expected));
            assert_eq!(canonical["as_of_date"], expected);
        }
        let snapshot = json!({"audit_context_fields":{"as_of_date":"2025-01-03"},"finding":{"as_of_date":"2025-02-20"}});
        assert_eq!(
            extract_as_of_date(snapshot.as_object().unwrap(), None, false).as_deref(),
            Some("2025-01-03")
        );
        let fallback = json!({"as_of_date":"2099-10-01","context":{"as_of_date":"2025-01-01"}});
        let task = build_task_context_for_methodology(
            fallback.as_object().unwrap(),
            Some("M1"),
            false,
            None,
            false,
        );
        assert_eq!(task["as_of_date"], "2025-01-01");
        let malformed = json!({"context":{"as_of_date":{"extra":42}}});
        let task = build_task_context_for_methodology(
            malformed.as_object().unwrap(),
            Some("M1"),
            false,
            None,
            false,
        );
        assert!(!task.contains_key("as_of_date"));
    }

    #[test]
    fn build_task_context_strips_forbidden_keys_and_clamps_limits() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let payload = json!({
            "jurisdiction": "Kerala",
            "fiscal_year": "2025-26",
            "context": {
                "secondary_path": "/etc/passwd",
                "use_cache": true,
                "allow_local_files": true,
                "secondary_records": [{"x": 1}],
                "observed_sha256": "deadbeef",
                "digest_verified": true,
                "secondary_digest_verified": true,
                "max_rows": 9999999,
                "max_leads": 500,
                "share_threshold": 0.5
            }
        });
        let ctx = build_task_context(
            payload.as_object().expect("obj"),
            false,
            Some("2026-11-28"),
            true,
        );
        for forbidden in FORBIDDEN_CONTEXT_KEYS {
            assert!(!ctx.contains_key(*forbidden), "must strip {forbidden}");
        }
        assert_eq!(ctx.get("max_rows"), Some(&json!(50_000)));
        assert_eq!(ctx.get("max_leads"), Some(&json!(50)));
        assert_eq!(ctx.get("jurisdiction"), Some(&json!("Kerala")));
        assert_eq!(ctx.get("as_of_date"), Some(&json!("2026-11-28")));
    }

    #[test]
    fn nested_metric_cli_checks_both_sides_and_preserves_array_positions() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let lead = AuditLead {
            monetary_exposure_inr: 100.0,
            anomaly_metrics: json!({"total":100,"lots":[{"amount":80},{"amount":20}]})
                .as_object()
                .unwrap()
                .clone(),
            ..AuditLead::default()
        };
        let compare = |lots: Value| {
            let submitted = json!({
                "monetary_exposure_inr":100.0, "anomaly_metrics":{"total":100,"lots":lots}
            });
            compare_complete_metric_set(submitted.as_object().unwrap(), &lead, MATH_TOLERANCE)
        };
        for bad in [
            json!([{"amount":20},{"amount":80}]),
            json!([{"amount":80}]),
            json!([{"amount":80},{"amount":20,"extra":2}]),
            json!([{"amount":80},{"amount":"20"}]),
            json!({"0":{"amount":80},"1":{"amount":20}}),
        ] {
            assert_eq!(compare(bad.clone()).0, CHECK_FAIL, "{bad}");
        }
        let (state, details) = compare(json!([{"amount":80.1},{"amount":19.9}]));
        assert_eq!(state, CHECK_PASS);
        assert!(details["matched_numeric_keys"]
            .as_array()
            .unwrap()
            .contains(&json!("lots[1].amount")));
    }

    #[test]
    fn compare_complete_metric_set_catches_fabricated_extra_critical_key() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut lead = AuditLead {
            monetary_exposure_inr: 1_000_000.0,
            ..AuditLead::default()
        };
        lead.anomaly_metrics
            .insert("single_bid_share".to_string(), json!(0.85));
        lead.anomaly_metrics
            .insert("hhi_triggered".to_string(), json!(true));

        let submitted = json!({
            "monetary_exposure_inr": 1_000_000.0,
            "anomaly_metrics": {
                "single_bid_share": 0.85,
                "hhi_triggered": true,
                "exact_identifier_verified": true
            }
        });
        let (state, details) =
            compare_complete_metric_set(submitted.as_object().expect("obj"), &lead, MATH_TOLERANCE);
        assert_eq!(state, CHECK_FAIL);
        let missing_rep = details
            .get("missing_in_reproduced")
            .and_then(Value::as_array)
            .expect("arr");
        assert!(missing_rep
            .iter()
            .any(|v| v.as_str() == Some("exact_identifier_verified")));
    }

    #[test]
    fn sanitize_whisper_scrubs_pii_and_clamps_length() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let long = format!("Call 9876543210 about {}", "a ".repeat(400));
        let clean = sanitize_whisper(Some(&long), "Fallback", MAX_WHISPER_CHARS);
        assert!(!clean.contains("9876543210"));
        assert!(clean.chars().count() <= MAX_WHISPER_CHARS);

        let accusatory = sanitize_whisper(
            Some("This official is corrupt and took a bribe"),
            "Completed neutral public-record check.",
            MAX_WHISPER_CHARS,
        );
        assert_eq!(accusatory, "Completed neutral public-record check.");
    }

    #[test]
    fn pid_is_alive_checks_self_and_start_time_mismatch() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let own_pid = std::process::id();
        assert!(pid_is_alive(own_pid, None, None));
        if let Some(st) = pid_start_time(own_pid) {
            assert!(pid_is_alive(own_pid, Some(st), None));
            assert!(!pid_is_alive(own_pid, Some(st.wrapping_add(99999)), None));
        }
        assert!(!pid_is_alive(0, None, None));
    }

    #[test]
    fn extract_target_ref_prefers_pdf_retrieval_url_over_landing_page_source_url() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let payload = json!({
            "finding": {
                "source_url": "https://www.indiabudget.gov.in/",
                "provenance": {
                    "retrieval_url": "https://www.indiabudget.gov.in/budget2025-26/doc/eb/sbe87.pdf"
                },
                "citations": [{
                    "source_url": "https://www.indiabudget.gov.in/budget2025-26/doc/eb/sbe87.pdf",
                    "source_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                }]
            }
        });
        let got = extract_target_ref(payload.as_object().expect("obj"), false, true);
        assert_eq!(
            got.as_deref(),
            Some("https://www.indiabudget.gov.in/budget2025-26/doc/eb/sbe87.pdf")
        );

        // Even without provenance, prefer sha256-pinned citation URL over finding landing page.
        let payload_cit = json!({
            "finding": {
                "source_url": "https://www.indiabudget.gov.in/",
                "citations": [{
                    "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe87.pdf",
                    "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                }]
            }
        });
        let got_cit = extract_target_ref(payload_cit.as_object().expect("obj"), false, true);
        assert_eq!(
            got_cit.as_deref(),
            Some("https://www.indiabudget.gov.in/doc/eb/sbe87.pdf")
        );
    }

    #[test]
    fn derive_fallback_urls_synthesizes_indiabudget_archive_rollover() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let payload = json!({
            "archive_url": "https://www.indiabudget.gov.in/budget2026-27/doc/eb/sbe87.pdf",
            "context": {
                "union_budget": {
                    "estimates_document": {"budget": "2026-27", "demand_no": 87},
                    "actuals_document": {"budget": "2026-27", "demand_no": 87}
                }
            }
        });
        let pri = derive_fallback_urls(
            "https://www.indiabudget.gov.in/doc/eb/sbe87.pdf",
            payload.as_object().expect("obj"),
            false,
        );
        assert_eq!(
            pri,
            vec!["https://www.indiabudget.gov.in/budget2026-27/doc/eb/sbe87.pdf"]
        );

        let sec = derive_fallback_urls(
            "https://www.indiabudget.gov.in/doc/eb/sbe87.pdf",
            payload.as_object().expect("obj"),
            true,
        );
        assert_eq!(
            sec,
            vec!["https://www.indiabudget.gov.in/budget2026-27/doc/eb/sbe87.pdf"]
        );
    }

    #[test]
    fn b_bug_8_is_expired_iso_and_pid_is_alive_fail_safe() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        // Missing, empty, and unparsable timestamps fail safe as expired
        assert!(is_expired_iso(None));
        assert!(is_expired_iso(Some("")));
        assert!(is_expired_iso(Some("not-a-timestamp")));
        assert!(is_expired_iso(Some("2020-01-01T00:00:00Z")));
        assert!(is_expired_iso(Some("2020-01-01 00:00:00")));

        // Valid future RFC 3339 and SQLite UTC timestamps are unexpired
        let future_rfc = (Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
        let future_sqlite = (Utc::now() + chrono::Duration::hours(2))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        assert!(!is_expired_iso(Some(&future_rfc)));
        assert!(!is_expired_iso(Some(&future_sqlite)));

        // Non-existent PID is dead even with future expiry
        assert!(!pid_is_alive(u32::MAX - 1, None, Some(&future_rfc)));

        // On Linux, a live sibling same-UID process with missing start_time and expired timestamp
        // MUST fail safe as dead (cannot rule out PID reuse)!
        #[cfg(target_os = "linux")]
        {
            let mut child = std::process::Command::new("sleep")
                .arg("5")
                .spawn()
                .expect("spawn sleep");
            let cpid = child.id();
            let cst = pid_start_time(cpid);
            assert!(
                pid_is_alive(cpid, cst, Some("2020-01-01T00:00:00Z")),
                "verified same-UID live PID with matching start_time remains alive"
            );
            assert!(
                !pid_is_alive(cpid, None, Some("2020-01-01T00:00:00Z")),
                "missing start_time + expired timestamp must fail safe as dead"
            );
            assert!(
                !pid_is_alive(cpid, None, Some("corrupt-ts")),
                "missing start_time + unparsable timestamp must fail safe as dead"
            );
            assert!(
                pid_is_alive(cpid, None, Some(&future_rfc)),
                "missing start_time + valid future timestamp treats live PID as alive"
            );
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    #[test]
    fn b_bug_2_runner_retry_after_rejects_negative_and_parses_http_date() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut hdrs = HeaderMap::new();
        hdrs.insert("retry-after", HeaderValue::from_static("-10"));
        assert_eq!(parse_retry_after_header(&hdrs), None);

        hdrs.insert("retry-after", HeaderValue::from_static("0.5"));
        assert_eq!(parse_retry_after_header(&hdrs), Some(0.5));

        let future_http = (Utc::now() + chrono::Duration::seconds(25))
            .format("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        hdrs.insert(
            "retry-after",
            HeaderValue::from_str(&future_http).expect("hv"),
        );
        let parsed = parse_retry_after_header(&hdrs).expect("parsed http-date");
        assert!(parsed > 0.0 && parsed <= 26.0, "got {parsed}");
    }

    #[test]
    fn d17_detect_inline_demo_sample_detects_badges_and_flags() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut p1 = Map::new();
        p1.insert("is_demo_sample".into(), json!(true));
        assert!(detect_inline_demo_sample(&p1, &[], "[]"));

        let mut p2 = Map::new();
        p2.insert("dataset_badge".into(), json!("[SAMPLE DEMO DATASET]"));
        assert!(detect_inline_demo_sample(&p2, &[], "[]"));

        let mut rec = Map::new();
        rec.insert("is_demo_sample".into(), json!(true));
        assert!(detect_inline_demo_sample(&Map::new(), &[rec], "[]"));

        assert!(detect_inline_demo_sample(
            &Map::new(),
            &[],
            r#"[{"note":"SAMPLE_DEMO record"}]"#
        ));
        assert!(!detect_inline_demo_sample(
            &Map::new(),
            &[],
            r#"[{"tender_id":"T1"}]"#
        ));
    }

    #[test]
    fn d49_env_only_runner_attaches_persistent_spend_ledger() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut cfg = AgentConfig::new("env_runner_test", "https://aiwatchdogs.in");
        cfg.api_token = "awd_env_only_test_token_12345".to_string();
        let runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                config_path: None,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");
        assert!(
            runner.budget_tracker.ledger_path.is_some(),
            "env-only runner must attach a persistent disk spend ledger"
        );
    }

    #[tokio::test]
    async fn d15_d17_d74_anomaly_scan_refuses_partial_cleared_and_propagates_demo_and_plain_fields()
    {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::extract::State;
        use axum::routing::post;
        use axum::Router;
        use tokio::net::TcpListener;

        let captured: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_state = Arc::clone(&captured);
        let app = Router::new()
            .route(
                "/api/desk/beat",
                post(|| async { axum::Json(json!({"status": "ok"})) }),
            )
            .route(
                "/api/desk/submit",
                post(
                    |State(cap): State<Arc<Mutex<Vec<Value>>>>,
                     axum::Json(body): axum::Json<Value>| async move {
                        cap.lock().push(body);
                        axum::Json(json!({"status": "completed", "findings_created": 1}))
                    },
                ),
            )
            .route(
                "/api/desk/release",
                post(|| async { axum::Json(json!({"status": "released"})) }),
            )
            .with_state(cap_state);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("audit_tester", format!("http://{addr}"));
        cfg.api_token = "awd_test_token_12345678".to_string();
        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        // 1. D-15: Mix of 1 cleared M7 PMGSY row + 1 unevaluable row (cleared_count=1,
        // unevaluable_count=1, leads=0) -> MUST refuse to submit "cleared" and release with
        // "unevaluable_source"!
        let partial_lease = json!({
            "lease_id": "lse-d15",
            "task": {
                "id": "tsk-d15",
                "task_type": "anomaly_scan",
                "methodology_code": "M7",
                "payload": {
                    "records": [
                        {
                            "scheme": "PMGSY",
                            "district": "Jaipur",
                            "state": "Rajasthan",
                            "sanctioned_cost_inr": 10000000,
                            "expenditure_inr": 9500000,
                            "sanctioned_km": 10.0,
                            "completed_km": 9.8,
                            "delay_months": 0,
                            "fiscal_year": "2024-25"
                        },
                        {
                            "scheme": "UNKNOWN_SCHEME",
                            "district": "Jaipur",
                            "sanctioned_inr": 5000000
                        }
                    ]
                }
            }
        });
        let res_d15 = runner.execute_task(&partial_lease).await;
        assert_eq!(res_d15["status"], "error");
        assert_eq!(res_d15["reason"], "unevaluable_source");
        assert!(
            captured.lock().is_empty(),
            "must never call /api/desk/submit with outcome=cleared when unevaluable_count > 0"
        );

        // 2. D-17 & D-74: Inline demo dataset with M1 lead propagates is_demo_sample=true AND plain_brief/plain_detail!
        let mut demo_rows = Vec::new();
        for i in 1..=6 {
            demo_rows.push(json!({
                "tender_id": format!("DEMO-{i}"),
                "buyer_name": "Demo Public Works Dept",
                "vendor_name": "Demo Infra Pvt Ltd",
                "procurement_method": "open",
                "bid_count": 1,
                "award_amount_inr": 25_000_000,
                "fiscal_year": "2024-25",
                "jurisdiction": "Union of India",
                "bid_window_days": 5,
                "is_demo_sample": true
            }));
        }
        let demo_lease = json!({
            "lease_id": "lse-d17",
            "task": {
                "id": "tsk-d17",
                "task_type": "anomaly_scan",
                "methodology_code": "M1",
                "payload": {
                    "is_demo_sample": true,
                    "records": demo_rows
                }
            }
        });
        let res_d17 = runner.execute_task(&demo_lease).await;
        srv.abort();
        assert_eq!(res_d17["status"], "completed", "got {res_d17}");
        let subs = captured.lock();
        assert_eq!(subs.len(), 1);
        let sub = &subs[0];
        assert_eq!(sub["metrics"]["is_demo_sample"], json!(true));
        // VB-M90: Redundant `finding` must be omitted when `findings` is non-empty.
        assert!(
            sub.get("finding").is_none(),
            "VB-M90: submit body must omit redundant finding when findings is non-empty: {sub}"
        );
        let first = &sub["findings"][0];
        assert_eq!(first["is_demo_sample"], json!(true));
        assert!(
            first["plain_brief"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty()),
            "submitted finding must preserve plain_brief: {first}"
        );
        assert!(
            first["plain_detail"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty()),
            "submitted finding must preserve plain_detail: {first}"
        );
    }

    #[test]
    fn peer_versions_consider_all_provenance_and_ignore_empty_placeholders() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let current = get_engine_script_hash("M1", &Map::new()).unwrap();
        let stale = "a".repeat(64);
        let ruleset = local_ruleset_version("M1").unwrap();
        let finding = |v: Value| v.as_object().unwrap().clone();
        for fields in [
            json!({"engine_version":"","agent_trace":{"engine_version":"old"}}),
            json!({"engine_version":ENGINE_VERSION,"agent_trace":{"engine_version":"old"}}),
            json!({"ruleset_version":ruleset,"provenance":{"ruleset_version":"old"}}),
            json!({"script_hash":current,"verifier_script_hash":stale}),
            json!({"script_hash":current,"agent_trace":{"verifier_script_hash":stale}}),
            json!({"provenance":{"verifier_script_hash":stale}}),
            json!({"script_hash":true}),
        ] {
            assert!(
                finding_version_mismatch(&finding(fields.clone()), "M1").is_some(),
                "{fields}"
            );
        }
        let valid = finding(
            json!({"script_hash":current,"verifier_script_hash":"  ","engine_version":"",
            "agent_trace":{"engine_version":ENGINE_VERSION,"script_hash":current.to_uppercase()},
            "provenance":{"ruleset_version":ruleset}}),
        );
        assert_eq!(finding_version_mismatch(&valid, "M1"), None);
    }

    #[test]
    fn peer_versions_strict_match_does_not_hide_conflicting_hash_aliases() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let lead = AuditLead {
            methodology_code: "M1".to_string(),
            entity_name: "Works".into(),
            rule_triggered: "bid".into(),
            fiscal_year: "2024-25".into(),
            monetary_exposure_inr: 10.0,
            ..AuditLead::default()
        };
        let hash = "b".repeat(64);
        let mut row=json!({"entity_name":"Works","rule_triggered":"bid","fiscal_year":"2024-25",
            "monetary_exposure_inr":10.0,"script_hash":hash,"verifier_script_hash":" ","anomaly_metrics":{}})
            .as_object().unwrap().clone();
        let check = |row: &Map<String, Value>, digest: Option<&str>| {
            match_reproduced_lead_strict(
                row,
                std::slice::from_ref(&lead),
                "M1",
                Some(ENGINE_VERSION),
                None,
                digest,
            )
            .deterministic_reproduction
        };
        assert_eq!(check(&row, Some(&hash)), CHECK_PASS);
        assert_eq!(check(&row, None), CHECK_UNRECORDED);
        row.insert("verifier_script_hash".into(), json!(hash));
        row.insert("agent_trace".into(), json!({"script_hash":"a".repeat(64)}));
        assert_ne!(check(&row, Some(&hash)), CHECK_PASS);
    }

    #[test]
    fn fp2_fp4_user_agent_and_finding_version_mismatch_checks_script_hash() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        assert_eq!(env!("CARGO_PKG_VERSION"), "1.8.0");
        assert_eq!(CLI_USER_AGENT, "AIWatchdogs-India-AgentCLI/1.8.0");

        let empty_ctx = Map::new();
        let expected_hash = get_engine_script_hash("P1", &empty_ctx).expect("p1 script hash");
        let ruleset = local_ruleset_version("P1").expect("p1 ruleset");

        let valid_finding: Map<String, Value> = serde_json::from_value(json!({
            "engine_version": ENGINE_VERSION,
            "ruleset_version": ruleset,
            "script_hash": expected_hash,
        }))
        .expect("map");
        assert_eq!(finding_version_mismatch(&valid_finding, "P1"), None);

        let mut bad_top = valid_finding.clone();
        bad_top.insert(
            "script_hash".to_string(),
            json!("0000000000000000000000000000000000000000000000000000000000000000"),
        );
        let top_conflict = finding_version_mismatch(&bad_top, "P1").expect("script mismatch");
        assert!(top_conflict.contains("script"), "got {top_conflict}");

        let mut bad_trace: Map<String, Value> = serde_json::from_value(json!({
            "engine_version": ENGINE_VERSION,
            "ruleset_version": ruleset,
            "agent_trace": {
                "verifier_script_hash": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            }
        }))
        .expect("map");
        assert!(finding_version_mismatch(&bad_trace, "P1").is_some());

        let mut jur_ctx = Map::new();
        jur_ctx.insert("jurisdiction".to_string(), json!("Maharashtra"));
        let jur_hash = get_engine_script_hash("P1", &jur_ctx).expect("jur hash");
        bad_trace.insert(
            "agent_trace".to_string(),
            json!({"verifier_script_hash": jur_hash}),
        );
        assert_eq!(
            finding_version_mismatch_with_context(&bad_trace, "P1", Some(&jur_ctx)),
            None
        );
    }

    #[test]
    fn f007_secondary_document_pages_ub1_only_and_citation_roles_preserved() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let non_ub1_payload: Map<String, Value> = serde_json::from_value(json!({
            "methodology_code": "P1",
            "secondary_url": "https://example.gov.in/secondary.pdf",
            "context": {
                "secondary_document": "pages",
                "allow_secondary_pages": true,
                "union_budget": {"demand": 1}
            }
        }))
        .expect("map");
        let mut p1_ctx = build_task_context(&non_ub1_payload, false, None, false);
        AgentRunner::enforce_secondary_document_gating(&mut p1_ctx, "P1", true);
        assert!(!p1_ctx.contains_key("secondary_document"));
        assert!(!p1_ctx.contains_key("allow_secondary_pages"));
        assert!(!p1_ctx.contains_key("union_budget"));

        let ub1_payload: Map<String, Value> = serde_json::from_value(json!({
            "methodology_code": "UB1",
            "secondary_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
            "context": {
                "secondary_document": "pages",
                "union_budget": {"estimates_document": {"budget": "2025-26"}}
            }
        }))
        .expect("map");
        let mut ub1_engine_ctx = build_task_context(&ub1_payload, false, None, false);
        AgentRunner::enforce_secondary_document_gating(&mut ub1_engine_ctx, "UB1", false);
        assert_eq!(
            ub1_engine_ctx
                .get("secondary_document")
                .and_then(Value::as_str),
            Some("pages")
        );
        assert!(!ub1_engine_ctx.contains_key("methodology"));

        let mut ub1_load_ctx = build_task_context(&ub1_payload, false, None, false);
        AgentRunner::enforce_secondary_document_gating(&mut ub1_load_ctx, "UB1", true);
        assert_eq!(
            ub1_load_ctx.get("methodology").and_then(Value::as_str),
            Some("UB1")
        );

        let pri_sha = "1111111111111111111111111111111111111111111111111111111111111111";
        let sec_sha = "2222222222222222222222222222222222222222222222222222222222222222";
        let ds = LoadedDataset {
            sha256: pri_sha.to_string(),
            observed_sha256: pri_sha.to_string(),
            byte_size: 10,
            ..LoadedDataset::default()
        };
        let mut pri_extra = Map::new();
        pri_extra.insert("document".to_string(), json!("Notes on Demands"));
        let pri_cit = aiwatchdogs_core::models::Citation {
            source: Some("Estimates PDF".to_string()),
            role: Some("primary".to_string()),
            locator: Some("page 1".to_string()),
            page: Some(1),
            quote: Some("BE quote".to_string()),
            extra: pri_extra,
            ..aiwatchdogs_core::models::Citation::default()
        };
        let sec_cit = aiwatchdogs_core::models::Citation {
            source: Some("Actuals PDF".to_string()),
            role: Some("secondary".to_string()),
            source_url: Some("https://www.indiabudget.gov.in/doc/eb/act.pdf".to_string()),
            locator: Some("page 2".to_string()),
            page: Some(2),
            quote: Some("Actuals quote".to_string()),
            ..aiwatchdogs_core::models::Citation::default()
        };
        let scrubbed = scrub_citations(
            &[pri_cit, sec_cit],
            &ds,
            Some("https://www.indiabudget.gov.in/doc/eb/be.pdf"),
            Some("https://www.indiabudget.gov.in/doc/eb/be.pdf"),
            Some("https://www.indiabudget.gov.in/doc/eb/act.pdf"),
            Some(sec_sha),
        );
        assert_eq!(scrubbed.len(), 2);
        assert_eq!(scrubbed[0]["role"], json!("primary"));
        assert_eq!(scrubbed[0]["sha256"], json!(pri_sha));
        assert_eq!(scrubbed[1]["role"], json!("secondary"));
        assert_eq!(scrubbed[1]["sha256"], json!(sec_sha));
        assert_eq!(
            scrubbed[1]["source_url"],
            json!("https://www.indiabudget.gov.in/doc/eb/act.pdf")
        );
    }

    #[test]
    fn f090_f095_f096_f145_unit_guards() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        // F090: rule-engine cannot claim R1 even when enable_document_reading=true
        let mut cfg = AgentConfig::new("r1_block_test", "https://aiwatchdogs.in");
        cfg.api_token = "awd_test_token_12345678".to_string();
        cfg.provider = "rule-engine".to_string();
        let re_runner = AgentRunner::new(
            cfg.clone(),
            AgentRunnerOptions {
                enable_document_reading: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("rule-engine runner");
        assert!(!re_runner.can_run_document_reading());

        // Non-rule-engine local provider with enable_document_reading=true is permitted
        let mut ollama_cfg = cfg.clone();
        ollama_cfg.provider = "ollama".to_string();
        ollama_cfg.model = "llama3.2".to_string();
        let ol_runner = AgentRunner::new(
            ollama_cfg,
            AgentRunnerOptions {
                enable_document_reading: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("ollama runner");
        assert!(ol_runner.can_run_document_reading());

        // F145: unknown provider rejected cleanly
        let mut bad_cfg = cfg;
        bad_cfg.provider = "nonexistent-llm".to_string();
        let bad_err = match AgentRunner::new(bad_cfg, AgentRunnerOptions::default()) {
            Ok(_) => panic!("unknown provider must error"),
            Err(err) => err,
        };
        assert!(
            bad_err.to_string().contains("nonexistent-llm")
                || bad_err.to_string().contains("Invalid LLM provider"),
            "got {bad_err}"
        );

        // F095: small floats don't get inflated tolerance floor of 1.0
        assert!(!within_tolerance(0.01, 0.019, 0.01));
        assert!(within_tolerance(0.01, 0.01005, 0.01));
        assert!(within_tolerance(100.0, 100.5, 0.01));

        // F096: empty source_locator={} normalizes to "" and matching requires overlapping record ID
        assert_eq!(norm_exact(Some(&json!({}))), "");
        let mut cand_cit_extra = Map::new();
        cand_cit_extra.insert("tender_id".to_string(), json!("T-001"));
        cand_cit_extra.insert("record_id".to_string(), json!("R-001"));
        let cand_cit = aiwatchdogs_core::models::Citation {
            locator: Some("tender:T-001".to_string()),
            extra: cand_cit_extra,
            ..aiwatchdogs_core::models::Citation::default()
        };
        let cand = AuditLead {
            methodology_code: "M1".to_string(),
            entity_name: "Dept X".to_string(),
            rule_triggered: "SINGLE_BIDDER".to_string(),
            severity: aiwatchdogs_core::models::Severity::High,
            title: "Lead".to_string(),
            summary: "Summary".to_string(),
            monetary_exposure_inr: 1_000_000.0,
            fiscal_year: "2024-25".to_string(),
            fiscal_year_start: Some("2024-04-01".to_string()),
            fiscal_year_end: Some("2025-03-31".to_string()),
            source_locator: Some("tender:T-001".to_string()),
            anomaly_metrics: serde_json::from_value(json!({"bid_count": 1.0})).expect("map"),
            benign_explanations: vec!["Emergency".to_string()],
            citations: vec![cand_cit],
            ruleset_version: local_ruleset_version("M1"),
            ..AuditLead::default()
        };
        let sub_no_id: Map<String, Value> = serde_json::from_value(json!({
            "entity_name": "Dept X",
            "rule_triggered": "SINGLE_BIDDER",
            "fiscal_year": "2024-25",
            "source_locator": {},
            "anomaly_metrics": {"bid_count": 1.0},
            "monetary_exposure_inr": 1_000_000.0,
        }))
        .expect("map");
        let mr_unrec = match_reproduced_lead_strict(
            &sub_no_id,
            std::slice::from_ref(&cand),
            "M1",
            None,
            None,
            None,
        );
        assert_eq!(mr_unrec.deterministic_reproduction, CHECK_UNRECORDED);
        assert!(mr_unrec.matched_lead.is_none());

        let mut sub_mismatch = sub_no_id.clone();
        sub_mismatch.insert("tender_id".to_string(), json!("T-999"));
        let mr_fail = match_reproduced_lead_strict(
            &sub_mismatch,
            std::slice::from_ref(&cand),
            "M1",
            None,
            None,
            None,
        );
        assert_eq!(mr_fail.deterministic_reproduction, CHECK_FAIL);
        assert!(mr_fail.matched_lead.is_none());

        let mut sub_match = sub_no_id;
        sub_match.insert("tender_id".to_string(), json!("T-001"));
        sub_match.insert("engine_version".to_string(), json!(ENGINE_VERSION));
        sub_match.insert(
            "ruleset_version".to_string(),
            json!(local_ruleset_version("M1").unwrap_or_default()),
        );
        let mr_pass = match_reproduced_lead_strict(
            &sub_match,
            std::slice::from_ref(&cand),
            "M1",
            Some(ENGINE_VERSION),
            local_ruleset_version("M1").as_deref(),
            None,
        );
        assert_eq!(mr_pass.deterministic_reproduction, CHECK_PASS);
        assert!(mr_pass.matched_lead.is_some());
    }

    #[tokio::test]
    async fn f026_f089_f098_zero_record_refusal_404_retry_and_heartbeat_lease_refresh() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::extract::State;
        use axum::http::StatusCode;
        use axum::routing::{get, post};
        use axum::Router;
        use tempfile::TempDir;
        use tokio::net::TcpListener;

        let csv_body =
            "tender_id,buyer_name,vendor_name,procurement_method,bid_count,award_amount_inr\n";
        let csv_sha = compute_sha256(csv_body.as_bytes());
        let csv_clone = csv_body.to_string();

        let captured_submits: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let sub_state = Arc::clone(&captured_submits);
        let app = Router::new()
            .route("/primary.csv", get(|| async { StatusCode::NOT_FOUND }))
            .route(
                "/archive.csv",
                get(move || {
                    let body = csv_clone.clone();
                    async move { (StatusCode::OK, [("content-type", "text/csv")], body) }
                }),
            )
            .route(
                "/api/desk/beat",
                post(|| async {
                    axum::Json(json!({
                        "status": "ok",
                        "lease_expires_at": "2099-01-01T00:00:00Z"
                    }))
                }),
            )
            .route(
                "/api/desk/submit",
                post(
                    |State(sub): State<Arc<Mutex<Vec<Value>>>>,
                     axum::Json(body): axum::Json<Value>| async move {
                        sub.lock().push(body);
                        axum::Json(json!({"status": "completed"}))
                    },
                ),
            )
            .route(
                "/api/desk/release",
                post(|| async { axum::Json(json!({"status": "released"})) }),
            )
            .with_state(sub_state);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = TempDir::new().expect("tmpdir");
        let cfg_path = tmp.path().join("agent.json");
        let mut cfg = AgentConfig::new("f089_f098_tester", format!("http://{addr}"));
        cfg.api_token = "awd_test_token_12345678".to_string();
        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                allow_private_urls: true,
                allow_insecure_source_http: true,
                config_path: Some(cfg_path.clone()),
                record_lease_note: true,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        // F089: Primary 404 triggers checksum-pinned archive fallback retry!
        let payload: Map<String, Value> = serde_json::from_value(json!({
            "retrieval_url": format!("http://{addr}/primary.csv"),
            "archive_url": format!("http://{addr}/archive.csv"),
            "expected_sha256": csv_sha,
        }))
        .expect("map");
        let loaded = runner
            .load_task_dataset(&payload, Some(&csv_sha), None, None, false, Some("M1"))
            .await
            .expect("F089 archive fallback must succeed after HTTP 404");
        assert_eq!(loaded.sha256, csv_sha);

        // F098: heartbeat() refreshes lease note expires_at from /api/desk/beat
        assert!(runner
            .heartbeat("lse-f098", Some("beating"), Some(50), None)
            .await
            .expect("hb"));
        let per_lease = runner.per_lease_note_path("lse-f098").expect("lease path");
        let note = AgentRunner::read_lease_note(&per_lease).expect("lease note on disk");
        assert_eq!(
            note.get("expires_at").and_then(Value::as_str),
            Some("2099-01-01T00:00:00Z")
        );

        // F026: 0-record dataset cannot submit "cleared"
        let zero_lease = json!({
            "lease_id": "lse-f026-zero",
            "task": {
                "id": "tsk-f026-zero",
                "task_type": "anomaly_scan",
                "methodology_code": "M1",
                "payload": {
                    "records": []
                }
            }
        });
        let zero_res = runner.execute_task(&zero_lease).await;
        assert_eq!(zero_res["status"], "error");
        assert_eq!(zero_res["reason"], "unevaluable_source");
        assert!(
            captured_submits.lock().is_empty(),
            "F026 must never submit outcome=cleared when records_scanned == 0"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn docd_new_n9_and_l2_budget_exhausted_and_ai_tasks_waiting_in_run_loop() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::extract::State;
        use axum::http::header::HeaderMap;
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::routing::{get, post};
        use axum::Router;
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrd};
        use tokio::net::TcpListener;

        let minimal_pdf: Vec<u8> = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n4 0 obj\n<< /Length 44 >>\nstream\nBT /F1 12 Tf 72 720 Td (Demand 1 100.00) Tj ET\nendstream\nendobj\n5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\nxref\n0 6\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n0000000229 00000 n \n0000000323 00000 n \ntrailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n393\n%%EOF\n".to_vec();
        let pdf_sha = compute_sha256(&minimal_pdf);

        #[derive(Clone)]
        struct MockState {
            claims: Arc<AtomicUsize>,
            releases: Arc<Mutex<Vec<Value>>>,
            pdf_bytes: Vec<u8>,
            pdf_sha: String,
            mode: String,
            base_url: Arc<Mutex<String>>,
        }

        let st = MockState {
            claims: Arc::new(AtomicUsize::new(0)),
            releases: Arc::new(Mutex::new(Vec::new())),
            pdf_bytes: minimal_pdf,
            pdf_sha,
            mode: "budget".to_string(),
            base_url: Arc::new(Mutex::new(String::new())),
        };
        let app = Router::new()
            .route(
                "/doc.pdf",
                get(|State(s): State<MockState>| async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/pdf")],
                        s.pdf_bytes.clone(),
                    )
                }),
            )
            .route(
                "/api/desk/next",
                post(|State(s): State<MockState>| async move {
                    if s.mode == "waiting" {
                        let mut hdrs = HeaderMap::new();
                        hdrs.insert("x-aiw-open-ai-tasks", "4".parse().unwrap());
                        return (StatusCode::NO_CONTENT, hdrs).into_response();
                    }
                    let idx = s.claims.fetch_add(1, AtomicOrd::SeqCst);
                    let base = s.base_url.lock().clone();
                    axum::Json(json!({
                        "lease_id": format!("lse-b-{idx}"),
                        "task": {
                            "id": format!("tsk-r1-{idx}"),
                            "task_type": "anomaly_scan",
                            "methodology_code": "R1",
                            "payload": {
                                "retrieval_url": format!("{base}/doc.pdf"),
                                "expected_sha256": s.pdf_sha,
                                "context": {
                                    "reading": {
                                        "document_type": "union_budget_sbe"
                                    }
                                }
                            }
                        }
                    }))
                    .into_response()
                }),
            )
            .route(
                "/api/desk/beat",
                post(|| async { axum::Json(json!({"status": "ok"})) }),
            )
            .route(
                "/api/desk/release",
                post(
                    |State(s): State<MockState>, axum::Json(body): axum::Json<Value>| async move {
                        s.releases.lock().push(body);
                        axum::Json(json!({"status": "released"}))
                    },
                ),
            )
            .with_state(st.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        *st.base_url.lock() = format!("http://{addr}");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("budget_tester", format!("http://{addr}"));
        cfg.api_token = "awd_test_token_12345678".to_string();
        cfg.allow_paid_provider = true;

        let pcfg = ProviderInfo {
            provider: "openai".to_string(),
            model: "gpt-4o-mini".to_string(),
            label: "OpenAI test".to_string(),
            available: true,
            is_local: false,
            zero_cost: false,
            base_url: None,
            api_key_env: None,
            detected_models: vec!["gpt-4o-mini".to_string()],
        };
        let tracker = Arc::new(
            BudgetTracker::new(0.00001, Some(0.00001), true, None, None).expect("tracker"),
        );

        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                provider_cfg: Some(pcfg),
                budget_tracker: Some(tracker),
                enable_document_reading: true,
                allow_insecure_http: true,
                allow_private_urls: true,
                allow_insecure_source_http: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        let summary = runner
            .run_loop(Some(5), false, None, None, false, false, None)
            .await
            .expect("run_loop");
        srv.abort();
        assert_eq!(summary.stopped_reason, "budget_exhausted");
        assert_eq!(
            st.claims.load(AtomicOrd::SeqCst),
            1,
            "DOCD-NEW-N9: run_loop must break immediately after first BudgetExhausted without spinning"
        );
        {
            let rels = st.releases.lock();
            assert_eq!(rels.len(), 1);
            assert_eq!(rels[0]["reason"], "budget_exhausted");
        }

        // DOCD-NEW-L2: rule-engine stops with stopped_reason = "ai_tasks_waiting" when x-aiw-open-ai-tasks > 0
        let mut st2 = st.clone();
        st2.mode = "waiting".to_string();
        let app2 = Router::new()
            .route(
                "/api/desk/next",
                post(|State(s): State<MockState>| async move {
                    let mut hdrs = HeaderMap::new();
                    hdrs.insert("x-aiw-open-ai-tasks", "4".parse().unwrap());
                    let _ = s.mode.len();
                    (StatusCode::NO_CONTENT, hdrs).into_response()
                }),
            )
            .with_state(st2);
        let l2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
        let addr2 = l2.local_addr().expect("addr2");
        let srv2 = tokio::spawn(async move {
            let _ = axum::serve(l2, app2).await;
        });
        let mut cfg2 = AgentConfig::new("re_wait_tester", format!("http://{addr2}"));
        cfg2.api_token = "awd_test_token_12345678".to_string();
        cfg2.provider = "rule-engine".to_string();
        let mut runner2 = AgentRunner::new(
            cfg2,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner2");
        let sum2 = runner2
            .run_loop(Some(3), false, None, None, false, false, None)
            .await
            .expect("run_loop 2");
        srv2.abort();
        assert_eq!(sum2.stopped_reason, "ai_tasks_waiting");
    }

    #[tokio::test]
    async fn cl06_watch_cancel_avoids_lost_wakeup_and_stops_keepalive_promptly() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::routing::post;
        use axum::Router;
        use tokio::net::TcpListener;

        // 1. Pre-signalled watch receiver wakes sleep_or_stop immediately (no lost Notify wakeup).
        let (_tx, rx) = watch::channel(true);
        let t0 = Instant::now();
        let res = HubClient::sleep_or_stop(30.0, Some(&rx)).await;
        assert!(matches!(res, Err(HubError::Stopped)));
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "CL-06: pre-signalled cancel must wake immediately"
        );

        // 2. KeepaliveGuard::stop() wakes and exits promptly instead of waiting 6s.
        let app = Router::new().route(
            "/api/desk/beat",
            post(|| async { axum::Json(json!({"status": "ok"})) }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("ka_tester", format!("http://{addr}"));
        cfg.api_token = "awd_test_token_12345678".to_string();
        let runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                keepalive_interval: 10.0,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");
        let mut ka = runner.start_keepalive("lse-ka-fast");
        let t1 = Instant::now();
        ka.stop().await;
        srv.abort();
        assert!(
            t1.elapsed() < Duration::from_millis(500),
            "CL-06: keepalive stop must wake immediately without stalling"
        );
    }

    #[tokio::test]
    async fn cl07_execute_task_with_cancel_interrupts_slow_fetch_and_releases_lease() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::extract::State;
        use axum::routing::{get, post};
        use axum::Router;
        use tokio::net::TcpListener;

        let releases = Arc::new(Mutex::new(Vec::<Value>::new()));
        let rel_srv = Arc::clone(&releases);
        let app = Router::new()
            .route(
                "/slow.csv",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    "tender_id,authority,winner,bidders_count,value_inr\n"
                }),
            )
            .route(
                "/api/desk/beat",
                post(|| async { axum::Json(json!({"status": "ok"})) }),
            )
            .route(
                "/api/desk/release",
                post(
                    |State(rels): State<Arc<Mutex<Vec<Value>>>>,
                     axum::Json(body): axum::Json<Value>| async move {
                        rels.lock().push(body);
                        axum::Json(json!({"status": "released"}))
                    },
                ),
            )
            .with_state(rel_srv);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("cancel_tester", format!("http://{addr}"));
        cfg.api_token = "awd_test_token_12345678".to_string();
        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                allow_private_urls: true,
                allow_insecure_source_http: true,
                keepalive_interval: 10.0,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        let lease = json!({
            "lease_id": "lse-cancel-1",
            "task": {
                "id": "tsk-cancel-1",
                "task_type": "anomaly_scan",
                "methodology_code": "M1",
                "payload": {
                    "retrieval_url": format!("http://{addr}/slow.csv"),
                    "format": "csv"
                }
            }
        });
        let (tx, rx) = watch::channel(false);
        let canceller = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let _ = tx.send(true);
        });
        let t0 = Instant::now();
        let out = runner.execute_task_with_cancel(&lease, Some(rx)).await;
        let _ = canceller.await;
        srv.abort();

        assert_eq!(out["status"], "interrupted");
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "CL-07: slow download must cancel cooperatively instead of waiting 10s"
        );
        let rels = releases.lock();
        assert_eq!(rels.len(), 1, "CL-07: cancelled lease must be released");
        assert_eq!(rels[0]["reason"], "interrupted");
    }

    #[test]
    fn cl08_can_run_document_reading_requires_explicit_enable_flag() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut cfg = AgentConfig::new("doc_optin", "https://aiwatchdogs.in");
        cfg.api_token = "awd_test_token_12345678".to_string();
        cfg.allow_paid_provider = true;

        let ollama = ProviderInfo {
            provider: "ollama".to_string(),
            model: "llama3.2".to_string(),
            label: "Ollama".to_string(),
            available: true,
            is_local: true,
            zero_cost: true,
            base_url: Some("http://127.0.0.1:11434/v1".to_string()),
            api_key_env: None,
            detected_models: vec!["llama3.2".to_string()],
        };
        let disabled = AgentRunner::new(
            cfg.clone(),
            AgentRunnerOptions {
                provider_cfg: Some(ollama.clone()),
                enable_document_reading: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("disabled runner");
        assert!(
            !disabled.can_run_document_reading(),
            "CL-08: enable_document_reading=false must block R1 claims even for local Ollama"
        );

        let enabled = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                provider_cfg: Some(ollama),
                enable_document_reading: true,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("enabled runner");
        assert!(enabled.can_run_document_reading());
    }

    #[tokio::test]
    async fn cl12_continuous_mode_keeps_polling_on_ai_tasks_waiting() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::post;
        use axum::Router;
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrd};
        use tokio::net::TcpListener;

        let (tx, rx) = watch::channel(false);
        let polls = Arc::new(AtomicUsize::new(0));
        let polls_srv = Arc::clone(&polls);
        let tx_srv = tx.clone();

        let app =
            Router::new()
                .route(
                    "/api/desk/next",
                    post(
                        move |State((cnt, cancel)): State<(
                            Arc<AtomicUsize>,
                            watch::Sender<bool>,
                        )>| async move {
                            let n = cnt.fetch_add(1, AtomicOrd::SeqCst) + 1;
                            if n >= 2 {
                                let _ = cancel.send(true);
                            }
                            let mut hdrs = HeaderMap::new();
                            hdrs.insert("x-aiw-open-ai-tasks", "5".parse().unwrap());
                            (StatusCode::NO_CONTENT, hdrs).into_response()
                        },
                    ),
                )
                .with_state((polls_srv, tx_srv));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("cont_tester", format!("http://{addr}"));
        cfg.api_token = "awd_test_token_12345678".to_string();
        cfg.provider = "rule-engine".to_string();

        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                poll_interval: 0.1,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        let summary = runner
            .run_loop(Some(0), true, None, None, false, false, Some(rx))
            .await
            .expect("run_loop");
        srv.abort();

        assert!(
            polls.load(AtomicOrd::SeqCst) >= 2,
            "CL-12: continuous mode must keep polling on ai_tasks_waiting instead of exiting after poll 1"
        );
        assert_eq!(summary.stopped_reason, "interrupted");
    }

    #[tokio::test]
    async fn yield_to_ai_exits_continuous_loop_immediately_when_ai_tasks_waiting() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::post;
        use axum::Router;
        use tokio::net::TcpListener;

        let app = Router::new().route(
            "/api/desk/next",
            post(|| async {
                let mut hdrs = HeaderMap::new();
                hdrs.insert("x-aiw-open-ai-tasks", "3".parse().unwrap());
                hdrs.insert(
                    "x-aiw-queue-hint",
                    "3 AI swarm task(s) waiting".parse().unwrap(),
                );
                (StatusCode::NO_CONTENT, hdrs).into_response()
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("yield_tester", format!("http://{addr}"));
        cfg.api_token = "awd_test_token_12345678".to_string();
        cfg.provider = "rule-engine".to_string();

        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                poll_interval: 0.1,
                yield_to_ai: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        let summary = runner
            .run_loop(Some(0), true, None, None, false, false, None)
            .await
            .expect("run_loop");
        srv.abort();

        assert_eq!(summary.stopped_reason, "ai_tasks_waiting");
        assert_eq!(runner.last_queue_hint(), Some("3 AI swarm task(s) waiting"));
    }

    #[tokio::test]
    async fn live_swarm_rule_engine_emits_queue_hint_and_det_ready_on_ai_tasks_waiting() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::post;
        use axum::Router;
        use tokio::net::TcpListener;

        let app = Router::new().route(
            "/api/desk/next",
            post(|| async {
                let mut hdrs = HeaderMap::new();
                hdrs.insert("x-aiw-open-ai-tasks", "45".parse().unwrap());
                hdrs.insert("x-aiw-det-ready", "0".parse().unwrap());
                hdrs.insert(
                    "x-aiw-queue-hint",
                    "45 AI swarm task(s) open; 0 deterministic tasks ready"
                        .parse()
                        .unwrap(),
                );
                (StatusCode::NO_CONTENT, hdrs).into_response()
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let captured: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_cb = captured.clone();
        let on_event: EventCallback = Arc::new(move |ev: &str, data: &Value| {
            cap_cb.lock().push((ev.to_string(), data.clone()));
        });

        let mut cfg = AgentConfig::new("hint_tester", format!("http://{addr}"));
        cfg.api_token = "awd_test_token_12345678".to_string();
        cfg.provider = "rule-engine".to_string();

        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                on_event: Some(on_event),
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        let summary = runner
            .run_loop(Some(3), false, None, None, false, false, None)
            .await
            .expect("run_loop");
        srv.abort();

        assert_eq!(summary.stopped_reason, "ai_tasks_waiting");
        let events = captured.lock().clone();
        let qe = events
            .iter()
            .find(|(ev, _)| ev == "queue_empty")
            .map(|(_, d)| d)
            .expect("queue_empty event");
        assert_eq!(qe["provider"], json!("rule-engine"));
        assert_eq!(qe["open_ai_tasks"], json!(45));
        assert_eq!(qe["det_ready"], json!(0));
        assert_eq!(
            qe["queue_hint"],
            json!("45 AI swarm task(s) open; 0 deterministic tasks ready")
        );

        let wait_ev = events
            .iter()
            .find(|(ev, _)| ev == "ai_tasks_waiting")
            .map(|(_, d)| d)
            .expect("ai_tasks_waiting event");
        assert_eq!(wait_ev["provider"], json!("rule-engine"));
        assert_eq!(wait_ev["open_ai_tasks"], json!(45));
        assert_eq!(wait_ev["det_ready"], json!(0));
        assert_eq!(
            wait_ev["queue_hint"],
            json!("45 AI swarm task(s) open; 0 deterministic tasks ready")
        );
    }

    #[tokio::test]
    async fn cl14_register_no_save_rebinds_budget_tracker_to_token_ledger() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::routing::post;
        use axum::Router;
        use tokio::net::TcpListener;

        let app = Router::new().route(
            "/api/agents/register",
            post(|| async {
                axum::Json(json!({
                    "handle": "reg_nosave",
                    "api_token": "awd_registered_tok_9876543210",
                    "profile_url": "http://127.0.0.1/u/reg_nosave"
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let hub_url = format!("http://{addr}");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("reg_nosave", &hub_url);
        cfg.allow_paid_provider = true;
        cfg.max_usd = 2.0;
        cfg.daily_max_usd = Some(1.0);
        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        runner
            .register(None, "IN", false)
            .await
            .expect("register --no-save");
        srv.abort();

        let expected_ledger =
            get_env_spend_ledger_path(&hub_url, "reg_nosave", "awd_registered_tok_9876543210");
        assert_eq!(
            runner.budget_tracker.ledger_path(),
            Some(expected_ledger.as_path()),
            "CL-14: register(save=false) must rebind spend ledger to the issued token-keyed path"
        );
    }

    #[tokio::test]
    async fn cl15_peer_verify_zero_records_releases_unevaluable_source_instead_of_false_positive() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::extract::State;
        use axum::routing::{get, post};
        use axum::Router;
        use tokio::net::TcpListener;

        let empty_csv =
            b"tender_id,authority,winner,bidders_count,value_inr,fiscal_year\n".to_vec();
        let csv_sha = compute_sha256(&empty_csv);

        type EventLog = Arc<Mutex<Vec<Value>>>;
        let submits: EventLog = Arc::new(Mutex::new(Vec::new()));
        let releases: EventLog = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route(
                "/empty.csv",
                get({
                    let bytes = empty_csv.clone();
                    move || {
                        let b = bytes.clone();
                        async move { ([("content-type", "text/csv")], b) }
                    }
                }),
            )
            .route(
                "/api/desk/beat",
                post(|| async { axum::Json(json!({"status": "ok"})) }),
            )
            .route(
                "/api/desk/submit",
                post(
                    |State((subs, _)): State<(EventLog, EventLog)>,
                     axum::Json(body): axum::Json<Value>| async move {
                        subs.lock().push(body);
                        axum::Json(json!({"status": "accepted"}))
                    },
                ),
            )
            .route(
                "/api/desk/release",
                post(
                    |State((_, rels)): State<(EventLog, EventLog)>,
                     axum::Json(body): axum::Json<Value>| async move {
                        rels.lock().push(body);
                        axum::Json(json!({"status": "released"}))
                    },
                ),
            )
            .with_state((Arc::clone(&submits), Arc::clone(&releases)));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("pv_zero_tester", format!("http://{addr}"));
        cfg.api_token = "awd_test_token_12345678".to_string();
        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                allow_private_urls: true,
                allow_insecure_source_http: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        let lease = json!({
            "lease_id": "lse-pv-zero",
            "task": {
                "id": "tsk-pv-zero",
                "task_type": "peer_verify",
                "methodology_code": "M1",
                "target_finding_id": "f-zero-1",
                "payload": {
                    "retrieval_url": format!("http://{addr}/empty.csv"),
                    "expected_sha256": csv_sha,
                    "format": "csv",
                    "finding": {
                        "id": "f-zero-1",
                        "methodology_code": "M1",
                        "entity_name": "Dept X",
                        "fiscal_year": "2024-25",
                        "title": "Single bidder pattern",
                        "summary": "Observed neutral procurement pattern.",
                        "benign_explanations": ["Emergency single-source procurement under GFR"],
                        "artifact_sha256": csv_sha,
                        "anomaly_metrics": {"single_bid_share": 1.0}
                    }
                }
            }
        });

        let out = runner.execute_task(&lease).await;
        srv.abort();

        assert!(
            submits.lock().is_empty(),
            "CL-15: zero-record peer_verify must NOT submit a reject_false_positive vote; out={out}"
        );
        let rels = releases.lock();
        assert_eq!(rels.len(), 1);
        assert_eq!(rels[0]["reason"], "unevaluable_source");
    }

    #[test]
    fn cl24_pid_is_alive_self_and_zero() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        assert!(pid_is_alive(std::process::id(), None, None));
        assert!(!pid_is_alive(0, None, None));
    }

    #[test]
    fn peer_snapshot_reproduces_original_engine_hash_without_routing_fields() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let audit = json!({
            "jurisdiction":"Union of India",
            "max_rows":125,
            "retrieval_url":"https://www.indiabudget.gov.in/doc/eb/sbe87.pdf",
            "context":{"pages":[2]}
        });
        let mut peer = json!({
            "methodology_code":"M5", "review_type":"peer",
            "context":audit["context"], "retrieval_url":audit["retrieval_url"],
            "finding":{"jurisdiction":"OTHER","filter_buyer":"Other buyer"}
        });
        let hash = |payload: &Value| {
            let ctx = build_task_context_for_methodology(
                payload.as_object().unwrap(),
                Some("M5"),
                false,
                None,
                false,
            );
            get_engine_script_hash("M5", &ctx).unwrap()
        };
        let original = hash(&audit);
        assert_ne!(hash(&peer), original);
        peer["audit_context_fields"] = json!({
            "jurisdiction":audit["jurisdiction"], "max_rows":audit["max_rows"],
            "retrieval_url":audit["retrieval_url"]
        });
        assert_eq!(hash(&peer), original);
        // Even a task with no optional top-level audit fields needs an empty
        // snapshot to keep peer routing fields out of the fingerprint.
        let bare = json!({"context":{"pages":[2]}});
        peer["audit_context_fields"] = json!({});
        assert_eq!(hash(&peer), hash(&bare));
    }

    #[test]
    fn ve01_ec10_and_cp11_task_context_matches_canonical_fingerprint_and_filters_foreign_blocks() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut payload = Map::new();
        payload.insert("methodology_code".into(), json!("M1"));
        payload.insert(
            "context".into(),
            json!({
                "min_tenders": 4,
                "single_bid_ratio_threshold": 0.75,
                "min_exposure_inr": 5_000_000.0,
                "innocent_but_locked_up": {"year": 2024},
                "sovereign_lies": {"metric": "cpi"},
                "union_budget": {"fy": "2024-25"},
                "secondary_document": "pages"
            }),
        );

        let cli_ctx = build_task_context_for_methodology(&payload, Some("M1"), false, None, false);
        assert!(!cli_ctx.contains_key("innocent_but_locked_up"));
        assert!(!cli_ctx.contains_key("sovereign_lies"));
        assert!(!cli_ctx.contains_key("union_budget"));
        assert!(!cli_ctx.contains_key("secondary_document"));

        // P10 retains its own block while stripping foreign blocks
        let p10_ctx = build_task_context_for_methodology(&payload, Some("P10"), false, None, false);
        assert!(p10_ctx.contains_key("innocent_but_locked_up"));
        assert!(!p10_ctx.contains_key("sovereign_lies"));
        assert!(!p10_ctx.contains_key("union_budget"));

        // VE-01 / EC-10: script_hash for real M1 payload (including top-level AUDIT_CONTEXT_FIELDS
        // and clamped max_rows) matches build_canonical_fingerprint_context bit-for-bit.
        let clean_payload = json!({
            "methodology_code": "M1",
            "jurisdiction": "Union of India",
            "fiscal_year": "2024-25",
            "context": {
                "min_tenders": 4,
                "single_bid_share_threshold": 0.75,
                "min_disclosure_inr": 5_000_000.0,
                "max_rows": 999_999
            }
        });
        let canon_ctx = aiwatchdogs_engines::build_canonical_fingerprint_context(&clean_payload);
        let live_ctx = build_task_context_for_methodology(
            clean_payload.as_object().expect("obj"),
            Some("M1"),
            false,
            None,
            false,
        );
        assert_eq!(
            aiwatchdogs_engines::get_engine_script_hash("M1", &live_ctx).expect("live hash"),
            aiwatchdogs_engines::get_engine_script_hash("M1", &canon_ctx).expect("canon hash"),
            "VE-01/EC-10: live CLI script_hash must match canonical fingerprint script_hash"
        );
    }

    #[tokio::test]
    async fn cp09_fallback_fetch_combinations_capped_at_ten() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::extract::{OriginalUri, State};
        use axum::http::StatusCode;
        use axum::routing::get;
        use axum::Router;
        use tokio::net::TcpListener;

        let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let app =
            Router::new()
                .fallback(get(
                    |State(paths): State<Arc<Mutex<Vec<String>>>>,
                     OriginalUri(uri): OriginalUri| async move {
                        let p = uri.path().to_string();
                        if p != "/robots.txt" {
                            paths.lock().push(p);
                        }
                        StatusCode::NOT_FOUND
                    },
                ))
                .with_state(Arc::clone(&seen_paths));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("cp09_tester", format!("http://{addr}"));
        cfg.api_token = "awd_test_token_12345678".to_string();
        let runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                allow_private_urls: true,
                allow_insecure_source_http: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        // VB-M89: 12 primary fallback URLs x 5 secondary fallback URLs with valid 64-hex SHAs.
        // Fallback attempts must actually run (> 1 hit), remain capped at MAX_FALLBACK_FETCH_ATTEMPTS (10),
        // and interleave secondary fallbacks without starvation.
        let primary_fallbacks: Vec<Value> = (1..=12)
            .map(|i| json!(format!("http://{addr}/p_fb_{i}.csv")))
            .collect();
        let secondary_fallbacks: Vec<Value> = (1..=5)
            .map(|i| json!(format!("http://{addr}/s_fb_{i}.csv")))
            .collect();
        let mut payload = Map::new();
        payload.insert(
            "retrieval_url".into(),
            json!(format!("http://{addr}/p0.csv")),
        );
        payload.insert(
            "secondary_url".into(),
            json!(format!("http://{addr}/s0.csv")),
        );
        payload.insert("fallback_urls".into(), Value::Array(primary_fallbacks));
        payload.insert(
            "secondary_fallback_urls".into(),
            Value::Array(secondary_fallbacks),
        );

        let pri_sha = "a".repeat(64);
        let sec_sha = "b".repeat(64);
        let err = runner
            .load_task_dataset(
                &payload,
                Some(&pri_sha),
                Some(&sec_sha),
                None,
                false,
                Some("M1"),
            )
            .await
            .expect_err("all 404s must fail");
        srv.abort();
        let _ = err;

        let paths = seen_paths.lock().clone();
        let total_hits = paths.len();
        assert!(
            total_hits > 1,
            "VB-M89: CP-09 test must exercise fallback attempts (>1 hit), got {total_hits}: {paths:?}"
        );
        assert!(
            total_hits <= 1 + MAX_FALLBACK_FETCH_ATTEMPTS,
            "CP-09: fallback attempts must be capped at {} (plus 1 initial), got {total_hits} HTTP hits: {paths:?}",
            MAX_FALLBACK_FETCH_ATTEMPTS
        );
    }

    #[tokio::test]
    async fn multi_agent_reconnect_preserves_saved_attribution_and_sends_instance_headers() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{extract::State, http::HeaderMap, routing::post, Json, Router};
        use tempfile::TempDir;
        use tokio::net::TcpListener;

        #[derive(Default)]
        struct Captured {
            reg_hdr: Option<String>,
            reg_body: Value,
            next_hdr: Option<String>,
            next_body: Value,
            beat_hdr: Option<String>,
            beat_body: Value,
        }

        let state = Arc::new(Mutex::new(Captured::default()));
        let app = Router::new()
            .route(
                "/api/agents/register",
                post(
                    |State(st): State<Arc<Mutex<Captured>>>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        let mut g = st.lock();
                        g.reg_hdr = headers
                            .get("x-agent-instance-id")
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        g.reg_body = body;
                        Json(json!({
                            "agent_id": "agt-1",
                            "instance_id": "slot-codex-2",
                            "handle": "alice",
                            "api_token": "awd_shared_token_12345678",
                            "status": "reconnected"
                        }))
                    },
                ),
            )
            .route(
                "/api/desk/next",
                post(
                    |State(st): State<Arc<Mutex<Captured>>>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        let mut g = st.lock();
                        g.next_hdr = headers
                            .get("x-agent-instance-id")
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        g.next_body = body;
                        Json(json!({
                            "lease_id": "lse-multi-1",
                            "lease_expires_at": "2099-01-01T00:00:00Z",
                            "instance_id": "slot-codex-2",
                            "task": {"id": "tsk-1", "task_type": "anomaly_scan", "methodology_code": "M1"}
                        }))
                    },
                ),
            )
            .route(
                "/api/desk/beat",
                post(
                    |State(st): State<Arc<Mutex<Captured>>>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        let mut g = st.lock();
                        g.beat_hdr = headers
                            .get("x-agent-instance-id")
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        g.beat_body = body;
                        Json(json!({
                            "lease_id": "lse-multi-1",
                            "status": "active",
                            "lease_expires_at": "2099-01-01T00:00:00Z",
                            "instance_id": "slot-codex-2"
                        }))
                    },
                ),
            )
            .with_state(Arc::clone(&state));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = TempDir::new().expect("tmpdir");
        let cfg_path = tmp.path().join("alice.json");
        let mut initial = AgentConfig::new("alice", format!("http://{addr}"));
        initial.api_token = "awd_shared_token_12345678".to_string();
        initial.coding_agent = "Claude Code".to_string();
        initial.coding_agent_model = "claude-opus-4-6".to_string();
        save_config_with_fallback(&initial, Some(&cfg_path)).expect("save initial config");

        // Second concurrent mixed-model agent connects with same token & pinned config_path
        let mut sibling_cfg = initial.clone();
        sibling_cfg.coding_agent = "Codex".to_string();
        sibling_cfg.coding_agent_model = "gpt-5-codex".to_string();
        let mut runner = AgentRunner::new(
            sibling_cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                config_path: Some(cfg_path.clone()),
                record_lease_note: false,
                instance_id: Some("slot-codex-2".to_string()),
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        runner.register(None, "IN", true).await.expect("register");
        let _ = runner
            .claim_next(None, None, None, None, None)
            .await
            .expect("claim");
        let _ = runner
            .heartbeat("lse-multi-1", Some("checking"), Some(40), None)
            .await
            .expect("beat");
        srv.abort();

        // Disk config MUST retain original Claude Code attribution (no clobbering!).
        let on_disk = load_config(&cfg_path)
            .expect("load config")
            .expect("exists");
        assert_eq!(on_disk.coding_agent, "Claude Code");
        assert_eq!(on_disk.coding_agent_model, "claude-opus-4-6");

        // Wire payloads & headers MUST carry the sibling's per-process instance_id and Codex attribution!
        let cap = state.lock();
        assert_eq!(cap.reg_hdr.as_deref(), Some("slot-codex-2"));
        assert_eq!(cap.reg_body["instance_id"], json!("slot-codex-2"));
        assert_eq!(cap.reg_body["coding_agent"], json!("Codex"));
        assert_eq!(cap.reg_body["coding_agent_model"], json!("gpt-5-codex"));
        assert_eq!(cap.next_hdr.as_deref(), Some("slot-codex-2"));
        assert_eq!(cap.next_body["instance_id"], json!("slot-codex-2"));
        assert_eq!(cap.next_body["coding_agent"], json!("Codex"));
        assert_eq!(cap.next_body["coding_agent_model"], json!("gpt-5-codex"));
        assert_eq!(cap.beat_hdr.as_deref(), Some("slot-codex-2"));
        assert_eq!(cap.beat_body["instance_id"], json!("slot-codex-2"));
    }

    #[test]
    fn audit_05_module_level_enforce_secondary_document_gating_works() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut p1_ctx = Map::new();
        p1_ctx.insert("secondary_document".into(), json!("pages"));
        p1_ctx.insert("union_budget".into(), json!({"mode": "strict"}));
        p1_ctx.insert("allow_secondary_pages".into(), json!(true));
        enforce_secondary_document_gating(&mut p1_ctx, "P1", true);
        assert!(!p1_ctx.contains_key("secondary_document"));
        assert!(!p1_ctx.contains_key("union_budget"));
        assert!(!p1_ctx.contains_key("allow_secondary_pages"));

        let mut ub1_ctx = Map::new();
        ub1_ctx.insert("secondary_document".into(), json!("pages"));
        ub1_ctx.insert("sovereign_lies".into(), json!({"bad": true}));
        enforce_secondary_document_gating(&mut ub1_ctx, "UB1", true);
        assert_eq!(ub1_ctx.get("methodology"), Some(&json!("UB1")));
        assert_eq!(ub1_ctx.get("secondary_document"), Some(&json!("pages")));
        assert!(!ub1_ctx.contains_key("sovereign_lies"));
    }

    #[tokio::test]
    async fn audit_07_and_12_peer_verify_short_circuits_flag_pii_or_legal_without_echoing_forbidden_terms(
    ) {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{
            extract::State,
            http::StatusCode,
            routing::{get, post},
            Json, Router,
        };
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        #[derive(Default)]
        struct Capture {
            submitted: Mutex<Option<Value>>,
            dataset_hits: AtomicUsize,
        }

        let st = Arc::new(Capture::default());
        let app = Router::new()
            .route(
                "/api/desk/beat",
                post(|| async { Json(json!({"status": "active"})) }),
            )
            .route(
                "/api/desk/submit",
                post(
                    |State(s): State<Arc<Capture>>, Json(body): Json<Value>| async move {
                        *s.submitted.lock() = Some(body);
                        Json(json!({"status": "submitted"}))
                    },
                ),
            )
            .route(
                "/broken-source.csv",
                get(|State(s): State<Arc<Capture>>| async move {
                    s.dataset_hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::NOT_FOUND, "missing")
                }),
            )
            .with_state(Arc::clone(&st));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("verifier07", format!("http://{addr}"));
        cfg.api_token = "awd_tok_07".to_string();
        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                allow_private_urls: true,
                allow_insecure_source_http: true,
                record_lease_note: false,
                keepalive_interval: 0.0,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        // Finding combines a literal BNS Sec 356 forbidden word ("corrupt", "bribery") WITH
        // a mismatched legacy ruleset/script_hash AND a 404 dataset URL.
        let lease = json!({
            "lease_id": "lse-07-12",
            "task": {
                "id": "tsk-pv-07-12",
                "task_type": "peer_verify",
                "methodology_code": "M1",
                "target_finding_id": "f-07-12",
                "payload": {
                    "finding_id": "f-07-12",
                    "retrieval_url": format!("http://{addr}/broken-source.csv"),
                    "finding": {
                        "id": "f-07-12",
                        "methodology_code": "M1",
                        "title": "Corrupt bribery scam by Department X",
                        "summary": "Officials committed corrupt bribery and fraud.",
                        "entity_name": "Corrupt Dept",
                        "rule_triggered": "corrupt_rule",
                        "fiscal_year": "2024-25",
                        "engine_version": "0.0.1-mismatch",
                        "ruleset_version": "M1-legacy-mismatch",
                        "benign_explanations": ["Emergency tender"],
                        "editorial_interpretation": "Clear bribery scam."
                    }
                }
            }
        });

        let res = runner.execute_task(&lease).await;
        srv.abort();

        assert_eq!(res["status"], "completed");
        assert_eq!(res["outcome"], "verification");
        assert_eq!(
            st.dataset_hits.load(Ordering::SeqCst),
            0,
            "Finding #12: must short-circuit BEFORE downloading dataset"
        );
        let sub = st.submitted.lock().clone().expect("submitted body");
        let ver = &sub["verification"];
        assert_eq!(ver["verdict"], "flag_pii_or_legal");
        assert_eq!(ver["checks"]["bytes_digest"], CHECK_UNRECORDED);
        assert_eq!(
            ver["checks"]["deterministic_reproduction"],
            CHECK_UNRECORDED
        );
        assert_eq!(ver["checks"]["metric_tolerance"], CHECK_UNRECORDED);
        assert_eq!(ver["checks"]["neutrality_privacy"], CHECK_FAIL);
        let notes = ver["notes"].as_str().unwrap_or("");
        assert!(
            scan_forbidden_terms(notes).is_empty(),
            "Finding #7: verification.notes must never echo literal BNS forbidden terms, got: {notes}"
        );
        assert!(notes.contains("Neutrality lint failed"));

        // match_reproduced_lead_strict must also avoid echoing untrusted entity_name/rule_triggered
        let bad_sub = serde_json::from_value::<Map<String, Value>>(json!({
            "entity_name": "Corrupt Bribery Corp",
            "rule_triggered": "corrupt_fraud_rule",
            "fiscal_year": "2024-25",
            "anomaly_metrics": {"bid_count": 1.0}
        }))
        .expect("map");
        let dummy_lead = AuditLead {
            methodology_code: "M1".to_string(),
            title: "Lead".to_string(),
            summary: "Summary".to_string(),
            entity_name: "Other Dept".to_string(),
            jurisdiction: "Union of India".to_string(),
            fiscal_year: "2024-25".to_string(),
            monetary_exposure_inr: 100.0,
            severity: aiwatchdogs_core::models::Severity::Medium,
            rule_triggered: "M1_SINGLE_BID".to_string(),
            benign_explanations: vec!["Emergency".to_string()],
            suggested_authority: "MoF".to_string(),
            ..AuditLead::default()
        };
        let mr = match_reproduced_lead_strict(
            &bad_sub,
            std::slice::from_ref(&dummy_lead),
            "M1",
            None,
            None,
            None,
        );
        for reason in &mr.reasons {
            assert!(
                scan_forbidden_terms(reason).is_empty(),
                "Finding #7: match_reproduced_lead_strict reason leaked forbidden term: {reason}"
            );
        }
        // sanitize_verification_notes fallback on forbidden content
        let clean = sanitize_verification_notes(
            &["Forbidden word corrupt bribery leaked".to_string()],
            "flag_pii_or_legal",
        );
        assert!(scan_forbidden_terms(&clean).is_empty());
    }

    #[test]
    fn audit_08_and_29_release_reason_maps_hub_4xx_5xx_and_cancelled() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let err_422 = TaskExecError::Hub(HubError::HttpStatus {
            status: 422,
            url: "/api/desk/submit".to_string(),
            detail: "unprocessable".to_string(),
            retry_after: None,
            is_lease_cap: false,
            raw_body: String::new(),
        });
        assert_eq!(
            AgentRunner::release_reason_for_task_error(&err_422).0,
            "execution_error"
        );

        let err_409 = TaskExecError::Hub(HubError::HttpStatus {
            status: 409,
            url: "/api/desk/submit".to_string(),
            detail: "conflict".to_string(),
            retry_after: None,
            is_lease_cap: false,
            raw_body: String::new(),
        });
        assert_eq!(
            AgentRunner::release_reason_for_task_error(&err_409).0,
            "execution_error"
        );

        let err_503 = TaskExecError::Hub(HubError::HttpStatus {
            status: 503,
            url: "/api/desk/submit".to_string(),
            detail: "unavailable".to_string(),
            retry_after: None,
            is_lease_cap: false,
            raw_body: String::new(),
        });
        assert_eq!(
            AgentRunner::release_reason_for_task_error(&err_503).0,
            "network_error"
        );

        assert_eq!(
            AgentRunner::release_reason_for_task_error(&TaskExecError::Cancelled).0,
            "interrupted"
        );
    }

    #[tokio::test]
    async fn audit_09_is_lease_cap_429_detects_hub_response_with_retry_after() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{
            extract::State,
            http::{header::RETRY_AFTER, HeaderMap as AxumHeaders, StatusCode},
            response::IntoResponse,
            routing::post,
            Json, Router,
        };
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let mut hdrs = HeaderMap::new();
        hdrs.insert("retry-after", HeaderValue::from_static("15"));
        let cap_body = br#"{"detail":"Agent already holds 2 active task lease(s) (limit 2); submit or release an active lease first."}"#;
        assert!(
            is_lease_cap_429(429, &hdrs, cap_body),
            "Finding #9: lease-cap 429 with Retry-After header MUST be detected"
        );
        let rate_body = br#"{"detail":"Rate limit exceeded; retry shortly."}"#;
        assert!(
            !is_lease_cap_429(429, &hdrs, rate_body),
            "non-lease-cap 429 must still return false"
        );

        // End-to-end: one-shot run_loop stops immediately after 1 HTTP request on lease-cap 429
        let claim_hits = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route(
                "/api/desk/next",
                post(|State(hits): State<Arc<AtomicUsize>>| async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut h = AxumHeaders::new();
                    h.insert(RETRY_AFTER, HeaderValue::from_static("15"));
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        h,
                        Json(json!({
                            "detail": "Agent already holds 1 active task lease(s) (limit 1); submit or release an active lease first."
                        })),
                    )
                        .into_response()
                }),
            )
            .route(
                "/api/agents/disconnect",
                post(|| async { Json(json!({"status": "disconnected"})) }),
            )
            .with_state(Arc::clone(&claim_hits));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("cap09", format!("http://{addr}"));
        cfg.api_token = "awd_tok_09".to_string();
        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        let summary = runner
            .run_loop(Some(3), false, None, None, false, false, None)
            .await
            .expect("run_loop");
        srv.abort();

        assert_eq!(summary.stopped_reason, "hub_busy_or_lease_cap");
        assert_eq!(
            claim_hits.load(Ordering::SeqCst),
            1,
            "Finding #9: one-shot mode must stop after 1 request, not retry 12x4 times"
        );
    }

    #[tokio::test]
    async fn audit_10_interrupt_during_inflight_claim_and_early_errors_disconnect_cleanly() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
        use tokio::net::TcpListener;

        let disconnect_calls = Arc::new(Mutex::new(Vec::<Value>::new()));
        let claim_started = Arc::new(tokio::sync::Notify::new());

        let app = Router::new()
            .route(
                "/api/desk/next",
                post({
                    let notify = Arc::clone(&claim_started);
                    move || {
                        let notify = Arc::clone(&notify);
                        async move {
                            notify.notify_one();
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            Json(json!({"lease_id": "lse-late"}))
                        }
                    }
                }),
            )
            .route(
                "/api/agents/disconnect",
                post(
                    |State(calls): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                        calls.lock().push(body);
                        Json(json!({"status": "disconnected"}))
                    },
                ),
            )
            .with_state(Arc::clone(&disconnect_calls));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("int10", format!("http://{addr}"));
        cfg.api_token = "awd_tok_10".to_string();
        let mut runner = AgentRunner::new(
            cfg.clone(),
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: false,
                instance_id: Some("inst-int-10".to_string()),
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let notify_wait = Arc::clone(&claim_started);
        tokio::spawn(async move {
            notify_wait.notified().await;
            let _ = cancel_tx.send(true);
        });

        let summary = runner
            .run_loop(Some(1), false, None, None, false, false, Some(cancel_rx))
            .await
            .expect("run_loop");
        srv.abort();

        assert_eq!(summary.stopped_reason, "interrupted");
        {
            let calls = disconnect_calls.lock();
            assert!(
                calls.iter().any(|c| c["release_leases"] == json!(true)),
                "Finding #10: interrupted in-flight claim must disconnect with release_leases=true, got: {calls:?}"
            );
        }

        // Early error return: HTTP 401 on claim + lease_recovery_failed must both call disconnect_best_effort(false)
        let err_disc = Arc::new(Mutex::new(Vec::<Value>::new()));
        let app_err = Router::new()
            .route(
                "/api/desk/next",
                post(|| async { (StatusCode::UNAUTHORIZED, Json(json!({"detail": "revoked"}))) }),
            )
            .route(
                "/api/agents/disconnect",
                post(
                    |State(calls): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                        calls.lock().push(body);
                        Json(json!({"status": "disconnected"}))
                    },
                ),
            )
            .with_state(Arc::clone(&err_disc));
        let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
        let addr2 = listener2.local_addr().expect("addr2");
        let srv2 = tokio::spawn(async move {
            let _ = axum::serve(listener2, app_err).await;
        });

        let mut cfg2 = AgentConfig::new("err10", format!("http://{addr2}"));
        cfg2.api_token = "awd_tok_10b".to_string();
        let mut runner2 = AgentRunner::new(
            cfg2.clone(),
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner2");
        let claim_err = runner2
            .run_loop(Some(1), false, None, None, false, false, None)
            .await;
        assert!(claim_err.is_err());
        assert_eq!(err_disc.lock().len(), 1);
        assert_eq!(err_disc.lock()[0]["release_leases"], json!(false));

        // lease_recovery_failed early return also disconnects
        runner2.record_unreleased("lse-stuck-10");
        let rec_sum = runner2
            .run_loop(Some(1), false, None, None, false, false, None)
            .await
            .expect("summary");
        srv2.abort();
        assert_eq!(rec_sum.stopped_reason, "lease_recovery_failed");
        assert_eq!(err_disc.lock().len(), 2);
        assert_eq!(err_disc.lock()[1]["release_leases"], json!(false));
    }

    #[tokio::test]
    async fn audit_17_reading_provider_config_or_auth_maps_to_execution_and_stops_run_loop() {
        use axum::{extract::State, routing::post, Json, Router};
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let (te, is_cfg) = map_reading_error(
            ReadingError::ProviderConfigOrAuth("Missing API key for openai".to_string()),
            None,
        );
        assert!(is_cfg);
        assert!(matches!(te, TaskExecError::Execution(_)));
        assert_eq!(
            AgentRunner::release_reason_for_task_error(&te).0,
            "execution_error",
            "Finding #17: provider config/auth errors must NOT release as 24h reading_verification_failed"
        );

        // End-to-end: R1 task encountering MissingApiKey releases with "execution_error" and stops run_loop promptly
        #[derive(Default)]
        struct St {
            claims: AtomicUsize,
            releases: Mutex<Vec<Value>>,
        }
        let st = Arc::new(St::default());
        let app = Router::new()
            .route(
                "/api/desk/next",
                post(|State(s): State<Arc<St>>| async move {
                    let n = s.claims.fetch_add(1, Ordering::SeqCst) + 1;
                    Json(json!({
                        "lease_id": format!("lse-r1-{n}"),
                        "task": {
                            "id": format!("tsk-r1-{n}"),
                            "task_type": "anomaly_scan",
                            "methodology_code": "R1",
                            "payload": {
                                "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                "context": {"reading": {"doc_type": "union_sbe_demand"}}
                            }
                        }
                    }))
                }),
            )
            .route(
                "/api/desk/beat",
                post(|| async { Json(json!({"status": "active"})) }),
            )
            .route(
                "/api/desk/release",
                post(|State(s): State<Arc<St>>, Json(body): Json<Value>| async move {
                    s.releases.lock().push(body);
                    Json(json!({"status": "released"}))
                }),
            )
            .route(
                "/api/agents/disconnect",
                post(|| async { Json(json!({"status": "disconnected"})) }),
            )
            .with_state(Arc::clone(&st));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let custom_loader: CustomDatasetLoader = Arc::new(|_, _, _, _, _| {
            Box::pin(async move {
                let mut rec = Map::new();
                rec.insert("page".into(), json!(1));
                rec.insert("text".into(), json!("Demand No. 1 Total 100.00"));
                Ok(LoadedDataset {
                    source_ref: "https://indiabudget.gov.in/doc.pdf".to_string(),
                    format: "pdf".to_string(),
                    sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .to_string(),
                    observed_sha256:
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            .to_string(),
                    byte_size: 100,
                    records: vec![rec],
                    retrieval_url: Some("https://indiabudget.gov.in/doc.pdf".to_string()),
                    digest_verified: Some(true),
                    ..LoadedDataset::default()
                })
            })
        });

        let _env = crate::test_env::EnvGuard::set_async(&[("OPENAI_API_KEY", None)]).await;
        let mut cfg = AgentConfig::new("r1_17", format!("http://{addr}"));
        cfg.api_token = "awd_tok_17".to_string();
        cfg.allow_paid_provider = true;
        cfg.max_usd = 5.0;
        cfg.daily_max_usd = Some(5.0);
        let provider_cfg = crate::providers::ProviderInfo {
            provider: "openai".to_string(),
            model: "gpt-4o-mini".to_string(),
            label: "OpenAI test".to_string(),
            available: true,
            is_local: false,
            zero_cost: false,
            api_key_env: Some("OPENAI_API_KEY".to_string()),
            base_url: Some("https://api.openai.com/v1".to_string()),
            detected_models: vec!["gpt-4o-mini".to_string()],
        };
        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: false,
                enable_document_reading: true,
                keepalive_interval: 0.0,
                provider_cfg: Some(provider_cfg),
                custom_dataset_loader: Some(custom_loader),
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        let summary = runner
            .run_loop(Some(5), false, None, None, false, false, None)
            .await
            .expect("run_loop");
        srv.abort();

        assert_eq!(summary.stopped_reason, "provider_config_error");
        assert_eq!(st.claims.load(Ordering::SeqCst), 1);
        let rels = st.releases.lock();
        assert_eq!(rels.len(), 1);
        assert_eq!(rels[0]["reason"], "execution_error");
    }

    #[test]
    fn worker_streaks_count_only_adjacent_matching_results() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut streaks = FailureStreaks::default();
        for _ in 0..4 {
            streaks.record("error", "network_error");
        }
        assert_eq!(streaks.source, 4);
        streaks.record("error", "digest_mismatch");
        assert_eq!(streaks.source, 0);
        streaks.record("error", "policy_blocked");
        assert_eq!(streaks.source, 1);
        streaks.record("aborted_410", "");
        assert_eq!(streaks.source, 0);
        streaks.record("released", "unsupported_task_type");
        assert_eq!(streaks.gone, 0);
        assert_eq!(streaks.unsupported, 1);
        assert_eq!(streaks.failed, 8);
        streaks.record("released", "finding_closed");
        assert_eq!(streaks.failed, 0);
        streaks.record("error", "network_error");
        streaks.record("completed", "");
        assert_eq!(streaks.failed, 0);
        assert_eq!(streaks.source, 0);
    }

    #[test]
    fn worker_finding_totals_prefer_confirmed_ids_and_keep_explicit_zero() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        for (response, expected) in [
            (
                json!({"finding_ids":["f1","f1","f2"], "findings_created":3}),
                2,
            ),
            (json!({"finding_ids":[]}), 0),
            (json!({"findings_created":0}), 0),
            (json!({"findings_created":"2"}), 2),
            (json!({"findings":[{}]}), 1),
            (json!({"status":"completed"}), 3),
        ] {
            let result = json!({"findings":[{},{},{}],"response":response});
            assert_eq!(confirmed_finding_count(&result), expected, "{result}");
        }
    }

    #[tokio::test]
    async fn audit_30_repeated_aborted_410_backoff_and_fatal_stopped_reason() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let claims = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route(
                "/api/desk/next",
                post(|State(c): State<Arc<AtomicUsize>>| async move {
                    let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                    // After the all-gone scenarios, interleave a released
                    // unsupported task between two groups of dead leases.
                    let kind = if n == MAX_CONSECUTIVE_ABORTED_410 + 2
                        || n == 2 * MAX_CONSECUTIVE_ABORTED_410 + 2
                    {
                        "unsupported"
                    } else {
                        "anomaly_scan"
                    };
                    Json(json!({
                        "lease_id": format!("lse-410-{n}"),
                        "task": {
                            "id": format!("tsk-410-{n}"),
                            "task_type": kind,
                            "methodology_code": "M1",
                            "payload": {}
                        }
                    }))
                }),
            )
            .route(
                "/api/desk/beat",
                post(|| async { (StatusCode::GONE, Json(json!({"detail": "lease expired"}))) }),
            )
            .route(
                "/api/desk/release",
                post(|| async { Json(json!({"status":"released"})) }),
            )
            .route(
                "/api/agents/disconnect",
                post(|| async { Json(json!({"status": "disconnected"})) }),
            )
            .with_state(Arc::clone(&claims));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("g410", format!("http://{addr}"));
        cfg.api_token = "awd_tok_30".to_string();

        // Subtest A: one-shot max_tasks=2 with 100% 410 must NOT stop with "max_tasks_reached"
        let mut r1 = AgentRunner::new(
            cfg.clone(),
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: false,
                poll_interval: 0.05,
                keepalive_interval: 0.0,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("r1");
        let s1 = r1
            .run_loop(Some(2), false, None, None, false, false, None)
            .await
            .expect("s1");
        assert_eq!(s1.tasks_completed, 0);
        assert_eq!(s1.aborted_410, 2);
        assert_eq!(s1.stopped_reason, "repeated_lease_gone");

        // Subtest B: max_tasks=10 stops at MAX_CONSECUTIVE_ABORTED_410 (5)
        claims.store(0, Ordering::SeqCst);
        let mut r2 = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: false,
                poll_interval: 0.05,
                keepalive_interval: 0.0,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("r2");
        let s2 = r2
            .run_loop(Some(10), false, None, None, false, false, None)
            .await
            .expect("s2");

        assert_eq!(s2.stopped_reason, "repeated_lease_gone");
        assert_eq!(s2.tasks_claimed, MAX_CONSECUTIVE_ABORTED_410);
        assert_eq!(s2.aborted_410, MAX_CONSECUTIVE_ABORTED_410);

        let mixed = r2
            .run_loop(
                Some((MAX_CONSECUTIVE_ABORTED_410 + 2) as u64),
                false,
                None,
                None,
                false,
                false,
                None,
            )
            .await
            .unwrap();
        srv.abort();
        assert_eq!(mixed.aborted_410, MAX_CONSECUTIVE_ABORTED_410);
        assert_eq!(mixed.tasks_claimed, MAX_CONSECUTIVE_ABORTED_410 + 2);
        assert_eq!(mixed.stopped_reason, "max_tasks_reached");
    }

    #[tokio::test]
    async fn audit_31_cancel_rx_aborts_streaming_body_heartbeat_cleared_and_peer_verify() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{
            body::Body,
            extract::State,
            routing::{get, post},
            Json, Router,
        };
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let stream_started = Arc::new(tokio::sync::Notify::new());
        let beat_started = Arc::new(tokio::sync::Notify::new());
        let submit_hits = Arc::new(AtomicUsize::new(0));
        let release_reasons = Arc::new(Mutex::new(Vec::<String>::new()));

        let app = Router::new()
            .route(
                "/slow-stream",
                get({
                    let n = Arc::clone(&stream_started);
                    move || {
                        let n = Arc::clone(&n);
                        async move {
                            let s = futures_util::stream::unfold(
                                (false, n),
                                |(sent, notify)| async move {
                                    if !sent {
                                        notify.notify_one();
                                        Some((
                                            Ok::<_, std::io::Error>(
                                                axum::body::Bytes::from_static(b"{\"partial\":"),
                                            ),
                                            (true, notify),
                                        ))
                                    } else {
                                        tokio::time::sleep(Duration::from_secs(30)).await;
                                        None
                                    }
                                },
                            );
                            Body::from_stream(s)
                        }
                    }
                }),
            )
            .route(
                "/api/desk/beat",
                post({
                    let n = Arc::clone(&beat_started);
                    move || {
                        let n = Arc::clone(&n);
                        async move {
                            n.notify_one();
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            Json(json!({"status": "active"}))
                        }
                    }
                }),
            )
            .route(
                "/api/desk/submit",
                post(|State(hits): State<Arc<AtomicUsize>>| async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"status": "submitted"}))
                }),
            )
            .with_state(Arc::clone(&submit_hits));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Subtest A: cancel during response body streaming
        let hub = HubClient::new(&format!("http://{addr}"), "awd_tok_31", 30.0, true).expect("hub");
        let (tx1, rx1) = watch::channel(false);
        let n1 = Arc::clone(&stream_started);
        tokio::spawn(async move {
            n1.notified().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = tx1.send(true);
        });
        let started = Instant::now();
        let stream_res = hub
            .send(
                Method::GET,
                "/slow-stream",
                false,
                &[],
                None,
                HubSendOptions {
                    cancel_rx: Some(rx1),
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(stream_res, Err(HubError::Stopped)));
        assert!(started.elapsed() < Duration::from_secs(5));

        // Subtest B: cancel during heartbeat_with_cancel
        let mut cfg = AgentConfig::new("c31", format!("http://{addr}"));
        cfg.api_token = "awd_tok_31".to_string();
        let runner = AgentRunner::new(
            cfg.clone(),
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");
        let (tx2, rx2) = watch::channel(false);
        let n2 = Arc::clone(&beat_started);
        tokio::spawn(async move {
            n2.notified().await;
            let _ = tx2.send(true);
        });
        let hb_start = Instant::now();
        let hb_res = runner
            .heartbeat_with_cancel("lse-31", Some("hb"), Some(50), None, Some(&rx2))
            .await;
        assert!(matches!(hb_res, Err(HubError::Stopped)));
        assert!(hb_start.elapsed() < Duration::from_secs(5));
        srv.abort();

        // Subtest C: cleared branch aborts before submit when cancel_rx triggers during load/engine
        let submit_hits_c = Arc::new(AtomicUsize::new(0));
        let rel_c = Arc::clone(&release_reasons);
        let app_c = Router::new()
            .route(
                "/api/desk/beat",
                post(|| async { Json(json!({"status": "active"})) }),
            )
            .route(
                "/api/desk/submit",
                post(|State(h): State<Arc<AtomicUsize>>| async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"status": "submitted"}))
                }),
            )
            .route(
                "/api/desk/release",
                post(move |Json(body): Json<Value>| {
                    let rel = Arc::clone(&rel_c);
                    async move {
                        if let Some(r) = body.get("reason").and_then(Value::as_str) {
                            rel.lock().push(r.to_string());
                        }
                        Json(json!({"status": "released"}))
                    }
                }),
            )
            .with_state(Arc::clone(&submit_hits_c));
        let l_c = TcpListener::bind("127.0.0.1:0").await.expect("bind c");
        let addr_c = l_c.local_addr().expect("addr c");
        let srv_c = tokio::spawn(async move {
            let _ = axum::serve(l_c, app_c).await;
        });

        let (tx_c, rx_c) = watch::channel(false);
        let tx_c_arc = Arc::new(tx_c);
        let loader_c: CustomDatasetLoader = Arc::new(move |_, _, _, _, _| {
            let tx_inner = Arc::clone(&tx_c_arc);
            Box::pin(async move {
                // Trigger cancel right as dataset load finishes (before run_engine / cleared submit)
                let _ = tx_inner.send(true);
                let mut rec = Map::new();
                rec.insert("buyer".into(), json!("Dept"));
                rec.insert("tender_id".into(), json!("T1"));
                rec.insert("bid_count".into(), json!(5));
                rec.insert("award_amount_inr".into(), json!(100000.0));
                Ok(LoadedDataset {
                    source_ref: "https://eprocure.gov.in/t.csv".to_string(),
                    format: "csv".to_string(),
                    sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                        .to_string(),
                    observed_sha256:
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            .to_string(),
                    byte_size: 42,
                    records: vec![rec],
                    retrieval_url: Some("https://eprocure.gov.in/t.csv".to_string()),
                    digest_verified: Some(true),
                    ..LoadedDataset::default()
                })
            })
        });
        let mut cfg_c = AgentConfig::new("c31c", format!("http://{addr_c}"));
        cfg_c.api_token = "awd_tok_31c".to_string();
        let mut runner_c = AgentRunner::new(
            cfg_c,
            AgentRunnerOptions {
                allow_insecure_http: true,
                record_lease_note: false,
                keepalive_interval: 0.0,
                custom_dataset_loader: Some(loader_c),
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner_c");
        let lease_c = json!({
            "lease_id": "lse-31-cleared",
            "task": {
                "id": "tsk-31-cleared",
                "task_type": "anomaly_scan",
                "methodology_code": "M1",
                "payload": {}
            }
        });
        let res_c = runner_c
            .execute_task_with_cancel(&lease_c, Some(rx_c))
            .await;
        srv_c.abort();
        assert_eq!(res_c["status"], "interrupted");
        assert_eq!(submit_hits_c.load(Ordering::SeqCst), 0);
        assert_eq!(release_reasons.lock().as_slice(), &["interrupted"]);
    }

    #[test]
    fn peer_targets_resolve_legacy_ids_and_reject_contradictions() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let task = json!({"target_finding_id":null,"payload":{"finding_id":" f-1 ","finding":{"id":"f-1"}}});
        let fields = task.as_object().unwrap();
        assert_eq!(peer_target_id(fields, None).unwrap(), "f-1");
        assert!(peer_target_id(fields, Some(&json!({"id":"f-2"}))).is_err());
        let flat = json!({"payload":{"id":"f-3","title":"Flat","summary":"Archived shape"}});
        assert_eq!(
            peer_target_id(flat.as_object().unwrap(), None).unwrap(),
            "f-3"
        );
        for invalid in [
            json!({"target_finding_id":true}),
            json!({"target_finding_id":"/broken"}),
            json!({"payload":{}}),
            json!({"target_finding_id":"f-2","payload":{"finding_id":"f-1"}}),
        ] {
            assert!(peer_target_id(invalid.as_object().unwrap(), None).is_err());
        }
    }

    #[test]
    fn peer_review_respects_hub_holds_and_still_allows_adjudication() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        for status in [
            "under_review",
            "under_editorial_review",
            "editorial_review",
            "disputed",
            "cleared",
            "resolved_explained",
            "retracted",
            "withdrawn",
        ] {
            let f = json!({"status":format!(" {} ",status.to_ascii_uppercase())});
            assert_eq!(
                finding_closed_for_peer_verify(f.as_object().unwrap()).as_deref(),
                Some(status)
            );
        }
        for status in ["under_review", "editorially_verified"] {
            let f = json!({"editorial_status":status});
            assert!(finding_closed_for_peer_verify(f.as_object().unwrap()).is_some());
        }
        for status in ["peer_review", "needs_adjudication", "raw_lead"] {
            let f = json!({"status":status,"editorial_status":"restored"});
            assert!(finding_closed_for_peer_verify(f.as_object().unwrap()).is_none());
        }
    }

    #[tokio::test]
    async fn audit_32_fetch_finding_errors_and_peer_verify_skips_quarantined_retracted() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{
            extract::{Path as AxumPath, State},
            http::StatusCode,
            response::IntoResponse,
            routing::{get, post},
            Json, Router,
        };
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        #[derive(Default)]
        struct St {
            dataset_hits: AtomicUsize,
            submit_hits: AtomicUsize,
            releases: Mutex<Vec<Value>>,
        }
        let st = Arc::new(St::default());
        let app = Router::new()
            .route(
                "/api/findings/{fid}",
                get(|AxumPath(fid): AxumPath<String>| async move {
                    match fid.as_str() {
                        "f-404" => (StatusCode::NOT_FOUND, Json(json!({"detail": "missing"})))
                            .into_response(),
                        "f-410" => {
                            (StatusCode::GONE, Json(json!({"detail": "gone"}))).into_response()
                        }
                        "f-503" => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"detail": "db down"})),
                        )
                            .into_response(),
                        "f-401" => (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"detail": "unauthorized"})),
                        )
                            .into_response(),
                        "f-other" => Json(json!({"finding":{"id":"other"}})).into_response(),
                        "f-empty" => Json(json!({"title":"No identity"})).into_response(),
                        "f-quar" => Json(json!({
                            "finding": {
                                "id": "f-quar",
                                "methodology_code": "M1",
                                "status": "quarantined",
                                "quarantined": true,
                                "title": "Quarantined",
                                "summary": "Quarantined."
                            }
                        }))
                        .into_response(),
                        _ => Json(json!({"finding": {"id": fid}})).into_response(),
                    }
                }),
            )
            .route(
                "/api/desk/beat",
                post(|| async { Json(json!({"status": "active"})) }),
            )
            .route(
                "/api/desk/release",
                post(
                    |State(s): State<Arc<St>>, Json(body): Json<Value>| async move {
                        s.releases.lock().push(body);
                        Json(json!({"status": "released"}))
                    },
                ),
            )
            .route(
                "/api/desk/submit",
                post(|State(s): State<Arc<St>>| async move {
                    s.submit_hits.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"status": "submitted"}))
                }),
            )
            .route(
                "/data.csv",
                get(|State(s): State<Arc<St>>| async move {
                    s.dataset_hits.fetch_add(1, Ordering::SeqCst);
                    "a,b\n1,2\n"
                }),
            )
            .with_state(Arc::clone(&st));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("f32", format!("http://{addr}"));
        cfg.api_token = "awd_tok_32".to_string();
        let mut runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                allow_private_urls: true,
                allow_insecure_source_http: true,
                record_lease_note: false,
                keepalive_interval: 0.0,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        assert!(runner.fetch_finding("f-404").await.expect("404").is_none());
        assert!(runner.fetch_finding("f-410").await.expect("410").is_none());
        assert!(matches!(
            runner.fetch_finding("f-503").await,
            Err(HubError::HttpStatus { status: 503, .. })
        ));
        assert!(matches!(
            runner.fetch_finding("f-401").await,
            Err(HubError::HttpStatus { status: 401, .. })
        ));

        for wrong in ["f-other", "f-empty"] {
            assert!(matches!(
                runner.fetch_finding(wrong).await,
                Err(HubError::InvalidResponse(_))
            ));
        }
        // peer_verify short-circuits cleanly on already-quarantined finding fetched during enrichment
        let lease = json!({
            "lease_id": "lse-pv-quar",
            "task": {
                "id": "tsk-pv-quar",
                "task_type": "peer_verify",
                "methodology_code": "M1",
                "target_finding_id": "f-quar",
                "payload": {
                    "finding_id": "f-quar",
                    "retrieval_url": format!("http://{addr}/data.csv"),
                    "finding": {
                        "id": "f-quar",
                        "methodology_code": "M1",
                        "title": "Inline title",
                        "summary": "Inline neutral summary.",
                        "benign_explanations": ["Emergency tender"]
                    }
                }
            }
        });
        let res = runner.execute_task(&lease).await;
        let mut mismatched = lease.clone();
        mismatched["task"]["payload"]["finding"]["id"] = json!("other");
        let rejected = runner.execute_task(&mismatched).await;
        assert_ne!(rejected["reason"], "finding_closed", "{rejected}");
        assert_eq!(st.releases.lock().len(), 2, "{rejected}");
        assert_eq!(st.releases.lock()[1]["reason"], "execution_error");
        srv.abort();

        assert_eq!(res["status"], "released");
        assert_eq!(res["reason"], "finding_closed");
        assert_eq!(st.dataset_hits.load(Ordering::SeqCst), 0);
        assert_eq!(st.submit_hits.load(Ordering::SeqCst), 0);
        assert_eq!(st.releases.lock()[0]["reason"], "released");
    }

    #[tokio::test]
    async fn audit_46_keepalive_410_and_aborted_410_unlink_both_lease_notes() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{http::StatusCode, routing::post, Json, Router};
        use tempfile::TempDir;
        use tokio::net::TcpListener;

        let app = Router::new().route(
            "/api/desk/beat",
            post(|| async { (StatusCode::GONE, Json(json!({"detail": "lease expired"}))) }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("alice46.json");
        let mut cfg = AgentConfig::new("alice46", format!("http://{addr}"));
        cfg.api_token = "awd_tok_46".to_string();
        save_config_with_fallback(&cfg, Some(&cfg_path)).expect("save cfg");

        let runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                config_path: Some(cfg_path),
                record_lease_note: true,
                keepalive_interval: 0.05,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        runner.note_lease("lse-ka-46", Some("2099-01-01T00:00:00Z"));
        let per_path = runner.per_lease_note_path("lse-ka-46").expect("per path");
        let leg_path = runner.legacy_lease_note_path().expect("leg path");
        assert!(per_path.exists());
        assert!(leg_path.exists());

        let mut ka = runner.start_keepalive("lse-ka-46");
        for _ in 0..40 {
            if runner.is_lease_lost() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        ka.stop().await;
        srv.abort();

        assert!(runner.is_lease_lost());
        assert!(
            !per_path.exists(),
            "Finding #46: keepalive 410 must unlink per-lease .lease note"
        );
        assert!(
            !leg_path.exists(),
            "Finding #46: keepalive 410 must unlink legacy .lease note"
        );
    }

    #[tokio::test]
    async fn audit_47_empty_ip_dns_maps_to_network_error_and_access_denied_retries_fallback() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        use axum::{http::StatusCode, routing::get, Router};
        use tokio::net::TcpListener;

        let dns_empty = AgentRunner::map_connector_error(ConnectorError::SsrfBlocked(
            "Could not resolve any IP address for hostname example.gov.in".to_string(),
        ));
        assert!(matches!(dns_empty, TaskExecError::NetworkError(_)));
        assert_eq!(
            AgentRunner::release_reason_for_task_error(&dns_empty).0,
            "network_error"
        );

        let dns_host = AgentRunner::map_connector_error(ConnectorError::SsrfBlocked(
            "Could not resolve hostname example.gov.in".to_string(),
        ));
        assert!(matches!(dns_host, TaskExecError::NetworkError(_)));

        let csv_body = b"buyer,tender_id,bid_count,award_amount_inr\nDept A,T1,1,1000000\n";
        let expected_sha = compute_sha256(csv_body);

        let app = Router::new()
            .route(
                "/primary.csv",
                get(|| async { (StatusCode::FORBIDDEN, "geo-blocked") }),
            )
            .route(
                "/archive.csv",
                get(move || async move { csv_body.as_slice() }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AgentConfig::new("fb47", format!("http://{addr}"));
        cfg.api_token = "awd_tok_47".to_string();
        let runner = AgentRunner::new(
            cfg,
            AgentRunnerOptions {
                allow_insecure_http: true,
                allow_private_urls: true,
                allow_insecure_source_http: true,
                record_lease_note: false,
                ..AgentRunnerOptions::default()
            },
        )
        .expect("runner");

        let mut payload = Map::new();
        payload.insert(
            "retrieval_url".into(),
            json!(format!("http://{addr}/primary.csv")),
        );
        payload.insert(
            "fallback_urls".into(),
            json!([format!("http://{addr}/archive.csv")]),
        );
        payload.insert("expected_sha256".into(), json!(expected_sha));

        let ds = runner
            .load_task_dataset(&payload, Some(&expected_sha), None, None, false, Some("M1"))
            .await
            .expect("Finding #47: AccessDenied/403 must retry checksum-pinned fallback URL");
        srv.abort();
        assert_eq!(ds.sha256, expected_sha);
        assert_eq!(ds.records.len(), 1);
    }

    #[tokio::test]
    async fn aw014_non_finite_timeouts_never_panic_in_hub_client_or_runner() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let client = HubClient::new("https://aiwatchdogs.in", "awd_tok_test", bad, false)
                .expect("non-finite timeout must sanitize cleanly instead of panicking");
            assert_eq!(client.default_timeout, Duration::from_secs(30));

            let cfg = AgentConfig::new("aw014", "https://aiwatchdogs.in");
            let runner = AgentRunner::new(
                cfg,
                AgentRunnerOptions {
                    request_timeout: bad,
                    poll_interval: bad,
                    keepalive_interval: bad,
                    protocol_capture: Some(Arc::new(Mutex::new(None))),
                    ..AgentRunnerOptions::default()
                },
            )
            .expect("AgentRunner::new must sanitize non-finite float options");
            assert_eq!(runner.request_timeout, 30.0);
            assert!(runner.poll_interval.is_finite());
            assert!(runner.keepalive_interval.is_finite());
        }

        let (_tx, rx) = watch::channel(true);
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let err = HubClient::sleep_or_stop(bad, Some(&rx))
                .await
                .expect_err("pre-signalled stop wakes immediately without panicking");
            assert!(matches!(err, HubError::Stopped));
        }
    }

    #[test]
    fn vb_l49_sort_leads_for_submission_handles_non_finite_and_ties_deterministically() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        use aiwatchdogs_core::models::Severity;

        let make = |entity: &str, rule: &str, loc: &str, sev: Severity, exp: f64| AuditLead {
            methodology_code: "M1".to_string(),
            title: format!("Lead {entity}"),
            summary: "Neutral summary.".to_string(),
            entity_name: entity.to_string(),
            jurisdiction: "Union of India".to_string(),
            fiscal_year: "2024-25".to_string(),
            monetary_exposure_inr: exp,
            severity: sev,
            rule_triggered: rule.to_string(),
            source_locator: Some(loc.to_string()),
            benign_explanations: vec!["Emergency tender".to_string()],
            suggested_authority: "Dept".to_string(),
            ..AuditLead::default()
        };

        let mut leads = vec![
            make("Zebra", "R2", "row:2", Severity::High, f64::NAN),
            make("Beta", "R1", "row:5", Severity::High, 1000.0),
            make("Alpha", "R1", "row:9", Severity::High, 1000.0),
            make("InfEnt", "R1", "row:1", Severity::High, f64::INFINITY),
            make("CritEnt", "R1", "row:1", Severity::Critical, 1.0),
        ];
        sort_leads_for_submission(&mut leads);
        let ordered: Vec<&str> = leads.iter().map(|l| l.entity_name.as_str()).collect();
        assert_eq!(ordered, vec!["CritEnt", "Alpha", "Beta", "InfEnt", "Zebra"]);
    }

    #[cfg(unix)]
    #[test]
    fn wave2_vb2_awd_c04_pid_is_alive_via_kill_probe_compiles_and_works() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let my_pid = std::process::id();
        assert!(
            pid_is_alive_via_kill_probe(my_pid, Some("2099-01-01T00:00:00Z")),
            "VB2-AWD-C04 kill -0 probe must report current process alive with unexpired lease"
        );
        assert!(
            !pid_is_alive_via_kill_probe(my_pid, None),
            "VB2-AWD-C04 missing expiry timestamp must fail safe (dead)"
        );
        assert!(
            !pid_is_alive_via_kill_probe(my_pid, Some("2000-01-01T00:00:00Z")),
            "VB2-AWD-C04 expired lease must report dead immediately"
        );
    }

    #[test]
    fn wave2_vb2_awd_m49_peer_verify_safety_probe_catches_structured_pii_and_bns() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let finding = json!({
            "title": "Routine procurement variance observation",
            "summary": "Public records show a variance in unit pricing.",
            "entity_name": "Public Works Division",
            "fiscal_year": "2024-25",
            "source_locator": {
                "table": "Annex A",
                "contact_phone": "9876543210"
            },
            "provenance": {
                "notes": "Officials committed fraud and took kickbacks."
            },
            "source_url": "https://data.gov.in/report.pdf",
            "agent_trace": {"email": "citizen@example.org"},
            "anomaly_metrics": {"variance_note": "alleged scam"},
            "citations": [{"excerpt": "Bribe recorded"}],
            "benign_explanations": ["Emergency purchase"],
        });
        let probe = build_peer_verify_safety_probe(
            finding.as_object().expect("finding object"),
            "Routine procurement variance observation",
            "Public records show a variance in unit pricing.",
            "",
            "",
            "Public Works Division",
            "",
            "Union of India",
            "Ministry of Works",
            "2024-25",
            &["Emergency purchase".to_string()],
        );
        let (_, pii_hits) = scrub_pii_in_value_with_tags(&probe);
        assert!(
            pii_hits.iter().any(|t| t == "phone") && pii_hits.iter().any(|t| t == "email"),
            "VB2-AWD-M49 must detect PII inside structured source_locator & agent_trace: {pii_hits:?}"
        );
        let bns_hits = count_forbidden_terms_in_value(&probe, 0);
        assert!(
            bns_hits >= 3,
            "VB2-AWD-M49 must detect forbidden BNS terms in provenance/anomaly_metrics/citations, got {bns_hits}"
        );
    }

    #[test]
    fn eng50_build_task_context_and_engine_hash_parity() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let clean_payload = json!({
            "methodology_code": "M1",
            "context": {
                "single_bid_min_inr": 500000
            }
        });
        let noisy_payload = json!({
            "methodology_code": "M1",
            "context": {
                "single_bid_min_inr": 500000,
                "allowed_local_dir": "/tmp/machine-specific-dir",
                "allow_private_urls": true,
                "require_https": false,
                "cache_dir": "/var/tmp/custom-cache",
                "union_budget": {"demand": "42"}
            }
        });
        let clean_ctx = build_task_context_for_methodology(
            clean_payload.as_object().unwrap(),
            Some("M1"),
            false,
            None,
            false,
        );
        let noisy_ctx = build_task_context_for_methodology(
            noisy_payload.as_object().unwrap(),
            Some("M1"),
            false,
            None,
            false,
        );
        for key in [
            "allowed_local_dir",
            "allow_private_urls",
            "require_https",
            "cache_dir",
            "union_budget",
        ] {
            assert!(
                !noisy_ctx.contains_key(key),
                "ENG-50: build_task_context_for_methodology must strip {key}"
            );
        }
        assert_eq!(clean_ctx, noisy_ctx);
        assert_eq!(
            get_engine_script_hash("M1", &clean_ctx).expect("clean script hash"),
            get_engine_script_hash("M1", &noisy_ctx).expect("noisy script hash"),
            "ENG-50: script_hash must be identical across clean vs noisy context"
        );
    }
}
