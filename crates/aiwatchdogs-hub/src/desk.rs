//! Core domain & transactional engine (`DeskService`): project catalog sync, agent lifecycle,
//! atomic lease desk (50 concurrent leases, pairwise Sybil & cross-harness/model guards),
//! 3-of-3 quorum promotion + auto-RTI + retraction clawback, public read plane, editorial
//! corrections, sponsors & streaming treasury ledger, and DB-backed rate limiting.

use crate::db::{
    dumps_json, extract_direct_release_parent_id, loads_json, utc_now_iso, Database, DbError,
    DbRow, DbTx, DbValue, PG_PROJECT_SYNC_ADVISORY_LOCK_KEY,
};
use crate::quorum::{
    all_checks_passed, check_pairwise_verifier_independence, checks_map_to_json,
    compute_project_progress, evaluate_pairwise_quorum, is_known_dispute_verdict,
    is_unsupported_engine_note, norm_attr, norm_harness, norm_model, normalize_checks,
    ParticipantIdentity, PeerVoteInput, DEFAULT_REQUIRED_QUORUM,
};
use crate::sse::SSEBroker;
use crate::HubError;
use aiwatchdogs_core::coding_agents::{normalize_coding_agent, normalize_coding_agent_model};
use aiwatchdogs_core::constants::{
    is_generic_agent_handle, is_reserved_handle, is_skip_reason_excluding_releaser,
    is_valid_handle_syntax,
};
use aiwatchdogs_core::rti::generate_rti_draft;
use aiwatchdogs_core::safety::{
    compute_client_ip_hash, compute_sha256, compute_token_digest, contains_pii, escape_like,
    finding_voter_key, is_strict_production_env, sanitize_csv_cell, scan_forbidden_terms,
    scrub_pii, seal_registration_token_with_key, unseal_registration_token_with_key,
    validate_safe_http_url_opts, validate_strict_single_line_text, verify_token_digest,
};
use aiwatchdogs_core::usage::{tokens_used, UsageReport};
use aiwatchdogs_engines::{gigw_matrix, reading_verifier};
use aiwatchdogs_projects::{
    files_fingerprint, filter_completed_ub_payload, former_slugs, is_hub_spawned_task,
    list_active_project_headers, load_projects, project_mission_id, project_task_id, ub_line_keys,
    CANONICAL_PROJECT_CODES,
};
use chrono::{DateTime, Duration as ChronoDuration, FixedOffset, NaiveDate, SecondsFormat, Utc};
use parking_lot::RwLock;
use rand::RngCore;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const LEASE_MINUTES: i64 = 45;
pub const MAX_LEASE_TOTAL_MINUTES: i64 = 180;
pub const DEFAULT_MAX_CONCURRENT_LEASES_PER_AGENT: usize = 5;
pub const MAX_CONCURRENT_LEASES_PER_AGENT: usize = 50;
pub const LIVE_AGENT_WINDOW_SECONDS: i64 = 120;

/// Effective per-agent concurrent lease ceiling (defaults to 5; overrideable via
/// `AIWATCHDOGS_MAX_CONCURRENT_LEASES_PER_AGENT` up to the hard ceiling of 50).
pub fn effective_max_concurrent_leases() -> usize {
    std::env::var("AIWATCHDOGS_MAX_CONCURRENT_LEASES_PER_AGENT")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_CONCURRENT_LEASES_PER_AGENT)
        .clamp(1, MAX_CONCURRENT_LEASES_PER_AGENT)
}

/// Deterministic difficulty tier for a task unit based on task type, methodology, and token budget.
pub fn task_difficulty(task_type: &str, methodology_code: &str, estimated_tokens: Option<i64>) -> &'static str {
    let tt = task_type.trim().to_ascii_lowercase();
    let method = methodology_code.trim().to_ascii_uppercase();
    if tt == "peer_verify" {
        return "solid";
    }
    if matches!(method.as_str(), "R1" | "X1") || estimated_tokens.is_some_and(|t| t >= 30_000) {
        return "hard";
    }
    if matches!(method.as_str(), "W1") || estimated_tokens.is_some_and(|t| t > 0 && t <= 5_000) {
        return "easy";
    }
    "solid"
}

/// Check whether a canonical difficulty tier matches any caller-requested difficulty filter.
pub fn difficulty_matches_filter(unit_diff: &str, requested: &[String]) -> bool {
    if requested.is_empty() {
        return true;
    }
    requested.iter().any(|raw| match raw.trim().to_ascii_lowercase().as_str() {
        "easy" | "quick" => unit_diff == "easy",
        "solid" | "standard" | "medium" => unit_diff == "solid",
        "hard" | "deep" => unit_diff == "hard",
        _ => false,
    })
}
pub const MAX_TASK_PAGE: usize = 100;
pub const MAX_PLEDGE_INR: f64 = 1_000_000_000_000.0;

pub const INDEPENDENCE_PLEDGE: &str = "Sponsors fund compute & infrastructure; deterministic evidence and independent peer verification decide every finding. No sponsor can edit, suppress, or expedite any audit lead.";

pub const QUARANTINE_NOTICE: &str = "This record has been quarantined pending human privacy and legal review. Raw narrative, metrics, citations, and traces are withheld.";

pub const TASK_NOT_QUARANTINED_SQL: &str = "NOT EXISTS (SELECT 1 FROM findings fq WHERE fq.task_id = t.id AND (COALESCE(fq.quarantined, 0) = 1 OR fq.status = 'quarantined'))";

pub const HIDDEN_RELEASE_TASK_SQL: &str = "NOT EXISTS (SELECT 1 FROM release_items ri WHERE ri.status = 'non_english' AND ri.task_id IS NOT NULL AND (ri.task_id = t.id OR (t.source_release_task_id IS NOT NULL AND ri.task_id = t.source_release_task_id)))";

pub fn score_weight(event_type: &str) -> i64 {
    match event_type {
        "finding_submitted" => 10,
        "finding_verified_author_bonus" => 20,
        "peer_verification" => 15,
        "cleared_scan" => 10,
        "website_batch_observed" => 10,
        "source_discovery_verified" => 15,
        "document_reading_verified" => 25,
        _ => 0,
    }
}

pub fn score_weights_json() -> Value {
    json!({
        "finding_submitted": 10,
        "finding_verified_author_bonus": 20,
        "peer_verification": 15,
        "cleared_scan": 10,
        "website_batch_observed": 10,
        "source_discovery_verified": 15,
        "document_reading_verified": 25,
    })
}

fn financial_quantity_label(qty: &str) -> &'static str {
    match qty {
        "budget_and_treasury_expenditure" => "Budgeted & actual treasury expenditure",
        "procurement_tender_estimates" => "Public procurement tender estimates & awards",
        "cag_report_monetary_figures" => "CAG audit report monetary figures",
        "scheme_promises_and_revisions" => "Scheme launch promises, amendments, & published outlays",
        "public_examination_conduct" => "Public examination conduct, schedule disruptions, & candidate impact",
        "custody_overrun_and_contempt" => "Post-acquittal detention overrun days, court contempt orders & compensation",
        "website_conformity_checks" => "Public .gov.in portal statutory & GIGW conformity checks",
        _ => "Audited public financial records",
    }
}

fn rand_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn rand_token(prefix: &str) -> String {
    let mut buf = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut buf);
    use base64::Engine;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf);
    format!("{prefix}{encoded}")
}

fn parse_iso_utc(raw: &str) -> Option<DateTime<Utc>> {
    let cleaned = raw.trim();
    if cleaned.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(cleaned)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn iso_utc(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Compare an RFC-3339 timestamp against `now_dt` accurately even if legacy rows contain `+00:00`
/// or fractional seconds (which skew raw lexicographical SQL/string comparisons against `Z`).
fn is_timestamp_expired(raw: &str, now_dt: DateTime<Utc>) -> bool {
    if let Some(exp_dt) = parse_iso_utc(raw) {
        exp_dt <= now_dt
    } else {
        raw.trim() <= iso_utc(now_dt).as_str()
    }
}

const PARENT_PROVENANCE_KEYS: &[&str] = &[
    "retrieval_url",
    "expected_sha256",
    "secondary_url",
    "secondary_expected_sha256",
    "dataset_url",
    "dataset_path",
    "canonical_url",
    "file_path",
    "artifact_path",
    "source_ref",
    "source_landing_page",
    "official_publisher",
    "artifact_title",
    "fiscal_year",
    "as_of_date",
    "provenance",
    "artifact",
    "context",
];

fn copy_parent_provenance_into_payload(target: &mut Map<String, Value>, parent_payload: &Value) {
    let Some(pobj) = parent_payload.as_object() else {
        return;
    };
    for &key in PARENT_PROVENANCE_KEYS {
        if target.contains_key(key) {
            continue;
        }
        if let Some(v) = pobj.get(key) {
            let empty = match v {
                Value::Null => true,
                Value::String(s) => s.trim().is_empty(),
                _ => false,
            };
            if !empty {
                target.insert(key.to_string(), v.clone());
            }
        }
    }
}

fn round2(v: f64) -> f64 {
    if v.is_finite() {
        (v * 100.0).round() / 100.0
    } else {
        0.0
    }
}

/// Normalize a budget-exposure dedup key while preserving digits so distinct years/demands never collide!
pub fn budget_exposure_dedup_key(raw: &str) -> String {
    raw.trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

/// Verify reproduced numeric metrics cover and match `finding_metrics` within 1% tolerance.
/// Unwraps nested `reproduced_metrics["anomaly_metrics"]`, rejects non-numeric spoofing,
/// rejects conflicting top-level vs nested values, and rejects zero-overlap placeholder dicts.
pub fn check_reproduced_metrics_consistency(
    finding_metrics: &Value,
    reproduced_metrics: &Value,
) -> (bool, Vec<String>) {
    let mut mismatches = Vec::new();
    let Some(f_obj) = finding_metrics.as_object() else {
        return (true, mismatches);
    };
    let mut expected_numeric: HashMap<String, f64> = HashMap::new();
    for (k, v) in f_obj {
        if let Some(f) = v.as_f64().filter(|x| x.is_finite()) {
            expected_numeric.insert(k.clone(), f);
        }
    }
    if expected_numeric.is_empty() {
        return (true, mismatches);
    }
    let Some(r_obj) = reproduced_metrics.as_object() else {
        return (
            false,
            vec!["reproduced_metrics is empty while finding declares numeric anomaly_metrics".to_string()],
        );
    };
    if r_obj.is_empty() {
        return (
            false,
            vec!["reproduced_metrics is empty while finding declares numeric anomaly_metrics".to_string()],
        );
    }

    let mut merged: Map<String, Value> = r_obj
        .iter()
        .filter(|(k, _)| k.as_str() != "anomaly_metrics")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(nested) = r_obj.get("anomaly_metrics").and_then(Value::as_object) {
        for (nk, nv) in nested {
            if let Some(top_v) = merged.get(nk) {
                if expected_numeric.contains_key(nk) {
                    match (
                        top_v.as_f64().filter(|x| x.is_finite()),
                        nv.as_f64().filter(|x| x.is_finite()),
                    ) {
                        (Some(tf), Some(nf)) => {
                            if (tf - nf).abs() > (0.01_f64).max(0.01 * nf.abs().max(1.0)) {
                                mismatches.push(format!(
                                    "{nk}: conflicting top-level ({tf}) vs anomaly_metrics ({nf})"
                                ));
                            }
                        }
                        _ if top_v != nv => {
                            mismatches.push(format!(
                                "{nk}: conflicting top-level vs anomaly_metrics values"
                            ));
                        }
                        _ => {}
                    }
                }
            }
            merged.insert(nk.clone(), nv.clone());
        }
    }

    let is_static_threshold = |k: &str| {
        let lk = k.to_ascii_lowercase();
        lk == "threshold" || lk.starts_with("threshold_") || lk.ends_with("_threshold")
    };

    let is_derived_ratio_bound = |k: &str, f_val: f64| -> bool {
        let lk = k.to_ascii_lowercase();
        if !(lk.ends_with("_pct") || lk.ends_with("_ratio")) {
            return false;
        }
        let (Some(&num), Some(&den)) = (
            expected_numeric.get("numerator"),
            expected_numeric.get("denominator"),
        ) else {
            return false;
        };
        if !merged.contains_key("numerator") || !merged.contains_key("denominator") || den <= 0.0 {
            return false;
        }
        let expected_calc = if lk.ends_with("_pct") {
            num / den * 100.0
        } else {
            num / den
        };
        (f_val - expected_calc).abs() <= (0.05_f64).max(0.01 * expected_calc.abs().max(1.0))
    };

    let mut matched_keys = HashSet::new();
    for (key, &f_val) in &expected_numeric {
        let Some(r_raw) = merged.get(key) else {
            if is_static_threshold(key) || is_derived_ratio_bound(key, f_val) {
                continue;
            }
            mismatches.push(format!("{key}: missing from reproduced_metrics"));
            continue;
        };
        if r_raw.is_boolean() || !r_raw.is_number() {
            mismatches.push(format!("{key}: expected numeric value"));
            continue;
        }
        let Some(r_val) = r_raw.as_f64().filter(|x| x.is_finite()) else {
            mismatches.push(format!("{key}: non-finite metric"));
            continue;
        };
        let denom = f_val.abs().max(1.0);
        if (f_val - r_val).abs() > (0.01_f64).max(0.01 * denom) {
            mismatches.push(format!("{key} (finding={f_val}, reproduced={r_val})"));
            continue;
        }
        matched_keys.insert(key.clone());
    }

    if matched_keys.is_empty() && mismatches.is_empty() {
        mismatches.push("reproduced_metrics omits all expected numeric anomaly_metrics keys".to_string());
    }
    (mismatches.is_empty(), mismatches)
}

fn validate_whisper_text(raw: Option<&str>) -> Result<String, HubError> {
    let cleaned = raw.unwrap_or("").trim();
    if cleaned.is_empty() {
        return Ok(String::new());
    }
    if cleaned.chars().count() > 1500 {
        return Err(HubError::unprocessable("whisper must be at most 1500 characters."));
    }
    let scrubbed = scrub_pii(cleaned);
    let bad_terms = scan_forbidden_terms(&scrubbed);
    if !bad_terms.is_empty() {
        return Err(HubError::unprocessable(format!(
            "Whisper rejected by automated neutrality guardrail (BNS Sec 356): disallowed term(s): {}.",
            bad_terms.join(", ")
        )));
    }
    if scrubbed.chars().count() > 500 {
        let trimmed: String = scrubbed.chars().take(497).collect();
        Ok(format!("{}...", trimmed.trim_end()))
    } else {
        Ok(scrubbed)
    }
}

fn validate_submission_neutrality_and_pii(val: &Value, label: &str) -> Result<(), HubError> {
    fn walk(v: &Value, path: &str) -> Result<(), HubError> {
        match v {
            Value::String(s) => {
                let bad = scan_forbidden_terms(s);
                if !bad.is_empty() {
                    return Err(HubError::unprocessable(format!(
                        "{path} rejected by BNS Sec 356 neutrality guardrail: disallowed term(s): {}.",
                        bad.join(", ")
                    )));
                }
                if contains_pii(s) {
                    return Err(HubError::unprocessable(format!(
                        "{path} rejected by DPDP Act 2023 privacy guardrail: personal data (PII) detected."
                    )));
                }
            }
            Value::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    walk(item, &format!("{path}[{i}]"))?;
                }
            }
            Value::Object(map) => {
                for (k, inner) in map {
                    // Verbatim printed budget head strings under source_locator / estimates are exempt only where needed;
                    // for agent-authored finding fields, check everything!
                    walk(inner, &format!("{path}.{k}"))?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    walk(val, label)
}

fn require_github_verified_quorum() -> bool {
    if let Ok(explicit) = std::env::var("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM") {
        let low = explicit.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(low.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    let env_name = std::env::var("AIWATCHDOGS_ENV")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let vercel_env = std::env::var("VERCEL_ENV")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if vercel_env == "production" || matches!(env_name.as_str(), "prod" | "production") {
        return true;
    }
    if matches!(
        std::env::var("AIWATCHDOGS_REQUIRE_POSTGRES")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    ) && !matches!(env_name.as_str(), "dev" | "development" | "test" | "local")
    {
        return true;
    }
    false
}

#[derive(Debug, Clone, Default)]
pub struct ClaimParams {
    pub token: Option<String>,
    pub handle: Option<String>,
    pub mode: Option<String>,
    pub preferred_mission: Option<String>,
    pub max_estimated_tokens: Option<i64>,
    pub website_observations: bool,
    pub document_reading: bool,
    pub swarm_tasks: bool,
    pub task_id: Option<String>,
    pub request_id: Option<String>,
    pub supported_methodologies: Option<Vec<String>>,
    pub methodology_rulesets: Option<HashMap<String, String>>,
    pub max_concurrent_leases: Option<usize>,
    pub allowed_task_types: Option<Vec<String>>,
    pub review_type_filter: Option<String>,
    pub difficulties: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default)]
pub struct FindingListParams {
    pub status: Option<String>,
    pub pillar: Option<String>,
    pub methodology: Option<String>,
    pub mission: Option<String>,
    pub search: Option<String>,
    pub limit: usize,
    pub offset: usize,
    pub mix: Option<String>,
    pub sort: Option<String>,
    pub min_score: Option<i64>,
    pub day: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EditorialCorrectionParams {
    pub correction_type: String,
    pub new_status: String,
    pub editorial_status: String,
    pub summary: String,
    pub details: String,
    pub source_evidence_url: Option<String>,
    pub reviewed_by: String,
    pub rti_editorial_notice: Option<String>,
    pub clear_quarantine: bool,
    pub updated_title: Option<String>,
    pub updated_summary: Option<String>,
    pub updated_anomaly_metrics: Option<Value>,
    pub updated_monetary_exposure_inr: Option<f64>,
}

#[derive(Clone)]
pub struct DeskService {
    pub db: Database,
    pub broker: SSEBroker,
    pub projects_dir: PathBuf,
    slug_aliases: Arc<RwLock<HashMap<String, String>>>,
    project_codes: Arc<RwLock<HashMap<String, String>>>,
}

impl DeskService {
    pub fn new(db: Database, broker: SSEBroker, projects_dir: PathBuf) -> Self {
        let mut codes: HashMap<String, String> = HashMap::new();
        for &(slug, code) in CANONICAL_PROJECT_CODES {
            codes.insert(slug.to_string(), code.to_string());
        }
        Self {
            db,
            broker,
            projects_dir,
            slug_aliases: Arc::new(RwLock::new(HashMap::new())),
            project_codes: Arc::new(RwLock::new(codes)),
        }
    }

    pub fn resolve_slug(&self, slug: &str) -> String {
        let norm = slug.trim().to_ascii_lowercase();
        let guard = self.slug_aliases.read();
        guard.get(&norm).cloned().unwrap_or(norm)
    }

    pub fn resolve_project_code(&self, slug: &str, fallback: &str) -> String {
        let canon = self.resolve_slug(slug);
        if let Some(code) = self.project_codes.read().get(&canon) {
            return code.clone();
        }
        fallback.to_string()
    }

    // -----------------------------------------------------------------------
    // Project Catalog Sync (All 29 Active Manifests)
    // -----------------------------------------------------------------------

    /// Load and sync project manifests from `projects_dir` transactionally, preserving completed
    /// UB1 stage-aware lines, never archiving files that merely failed validation, handling
    /// cross-mission task transfer & `is_hub_spawned_task`, and safely updating active leases.
    /// Lightweight header-only hydration of `slug_aliases` and `project_codes` without loading tasks.
    pub fn hydrate_project_headers(&self, projects_dir: &Path) -> usize {
        if !projects_dir.is_dir() {
            return 0;
        }
        let headers = list_active_project_headers(projects_dir);
        let mut aliases = self.slug_aliases.write();
        let mut codes = self.project_codes.write();
        for h in &headers {
            if let Some(ref code) = h.project_code {
                codes.insert(h.slug.clone(), code.clone());
            }
            for old in &h.formerly {
                aliases.insert(old.clone(), h.slug.clone());
            }
        }
        headers.len()
    }

    pub async fn sync_projects_from_dir(&self, projects_dir: &Path) -> Result<Value, HubError> {
        const PROJECTS_SYNC_STATE_KEY: &str = "rust_project_files_v1";

        if !projects_dir.is_dir() {
            return Ok(json!({"synced": 0, "invalid": 0, "skipped_missing_dir": true}));
        }

        let fp_hex = files_fingerprint(projects_dir);
        let fp_int = i64::from_str_radix(&fp_hex[..fp_hex.len().min(7)], 16).unwrap_or(0);

        // Fast-path: in read-only mode OR when Neon/SQLite already synced the exact same
        // on-disk manifest fingerprint, hydrate only lightweight headers (~18 MB RSS, ~50ms).
        let already_synced = if self.db.is_read_only() {
            true
        } else {
            let conn = self.db.read().await;
            let state_row = conn
                .query_opt(
                    "SELECT version FROM seed_state WHERE key = ?",
                    &[DbValue::from(PROJECTS_SYNC_STATE_KEY)],
                )
                .await
                .ok()
                .flatten();
            let state_matches = state_row.as_ref().map(|r| r.get_i64("version")) == Some(fp_int);
            if state_matches {
                let mission_cnt = conn
                    .query_opt(
                        "SELECT COUNT(*) AS c FROM missions WHERE is_community_project = 1",
                        &[],
                    )
                    .await
                    .ok()
                    .flatten()
                    .map(|r| r.get_i64("c"))
                    .unwrap_or(0);
                mission_cnt > 0
            } else {
                false
            }
        };

        if already_synced {
            let headers = list_active_project_headers(projects_dir);
            {
                let mut aliases = self.slug_aliases.write();
                let mut codes = self.project_codes.write();
                for h in &headers {
                    if let Some(ref code) = h.project_code {
                        codes.insert(h.slug.clone(), code.clone());
                    }
                    for old in &h.formerly {
                        aliases.insert(old.clone(), h.slug.clone());
                    }
                }
            }
            return Ok(json!({
                "synced": headers.len(),
                "invalid": 0,
                "cached_fingerprint": true,
                "read_only": self.db.is_read_only(),
            }));
        }

        let loaded = load_projects(projects_dir);
        let invalid_mission_ids: HashSet<String> =
            loaded.invalid_present_mission_ids().into_iter().collect();

        // Update in-memory slug aliases and project codes from valid manifests
        {
            let mut aliases = self.slug_aliases.write();
            let mut codes = self.project_codes.write();
            for pf in &loaded.valid {
                let slug = pf.slug().to_string();
                if let Some(code) = pf.project_code() {
                    codes.insert(slug.clone(), code);
                }
                for old in former_slugs(&pf.data) {
                    aliases.insert(old, slug.clone());
                }
            }
        }

        let now = utc_now_iso();
        let mut tx = self.db.tx().await?;
        if tx.is_postgres() {
            // Non-blocking advisory lock so concurrent Vercel cold-start instances don't stall.
            let locked = tx
                .query_opt(
                    "SELECT pg_try_advisory_xact_lock(?) AS locked",
                    &[DbValue::Int(PG_PROJECT_SYNC_ADVISORY_LOCK_KEY)],
                )
                .await?
                .map(|r| r.get_bool("locked"))
                .unwrap_or(true);
            if !locked {
                return Ok(json!({
                    "synced": loaded.valid.len(),
                    "invalid": loaded.invalid.len(),
                    "skipped_lock_busy": true,
                }));
            }
        }

        let mut synced_mission_ids: HashSet<String> = HashSet::new();
        let mut total_tasks_upserted = 0usize;

        for pf in &loaded.valid {
            let slug = pf.slug().to_string();
            let mid = project_mission_id(&slug);
            synced_mission_ids.insert(mid.clone());

            let title = pf
                .data
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or(&slug);
            let summary = pf
                .data
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or("");
            let pillar = pf
                .data
                .get("pillar")
                .and_then(Value::as_str)
                .unwrap_or("budget");
            let method = pf
                .data
                .get("methodology_code")
                .and_then(Value::as_str)
                .unwrap_or("M5");
            let jurisdiction = pf
                .data
                .get("jurisdiction")
                .and_then(Value::as_str)
                .unwrap_or("Union of India");
            let authority = pf
                .data
                .get("authority")
                .and_then(Value::as_str)
                .unwrap_or("");
            let status_val = pf
                .data
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("active");
            let priority = pf
                .data
                .get("priority")
                .and_then(Value::as_i64)
                .unwrap_or(5);
            let posted_by = pf.data.get("posted_by").and_then(Value::as_object);
            let pb_name = posted_by
                .and_then(|o| o.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let pb_handle = posted_by
                .and_then(|o| o.get("handle"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let pb_url = posted_by
                .and_then(|o| o.get("url"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let statutory_anchors = pf
                .data
                .get("statutory_anchors")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let sources = pf
                .data
                .get("sources")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let scope_obj = json!({
                "scope": pf.data.get("scope").cloned().unwrap_or_else(|| json!([])),
                "out_of_scope": pf.data.get("out_of_scope").cloned().unwrap_or_else(|| json!([])),
                "formerly": former_slugs(&pf.data),
                "project_code": pf.project_code(),
            });
            let planned_tasks = pf
                .data
                .get("planned_tasks")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let enlisted_pr_url = pf
                .data
                .get("enlisted_pr_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            let qty_type = pf
                .data
                .get("tasks")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|t| t.get("financial_quantity_type"))
                .and_then(Value::as_str)
                .unwrap_or("");

            // Handle slug renames cleanly (adopt former slug mission row if present)
            for old_slug in former_slugs(&pf.data) {
                let old_mid = project_mission_id(&old_slug);
                if old_mid != mid {
                    let old_exists = tx
                        .query_opt("SELECT id FROM missions WHERE id = ?", &[DbValue::from(old_mid.as_str())])
                        .await?;
                    let new_exists = tx
                        .query_opt("SELECT id FROM missions WHERE id = ?", &[DbValue::from(mid.as_str())])
                        .await?;
                    if old_exists.is_some() && new_exists.is_none() {
                        // Rename slug in place before upsert, updating tasks.mission_slug and findings.mission_slug
                        tx.execute(
                            "UPDATE missions SET slug = ? WHERE id = ?",
                            &[DbValue::from(slug.as_str()), DbValue::from(old_mid.as_str())],
                        )
                        .await?;
                        tx.execute(
                            "UPDATE tasks SET mission_slug = ? WHERE mission_id = ?",
                            &[DbValue::from(slug.as_str()), DbValue::from(old_mid.as_str())],
                        )
                        .await?;
                        tx.execute(
                            "UPDATE findings SET mission_slug = ? WHERE mission_id = ?",
                            &[DbValue::from(slug.as_str()), DbValue::from(old_mid.as_str())],
                        )
                        .await?;
                    }
                }
            }

            tx.execute(
                "INSERT INTO missions (\
                    id, slug, title, description, pillar, methodology_code, jurisdiction, \
                    ministry_or_authority, statutory_anchors_json, status, priority, \
                    financial_quantity_type, posted_by_name, posted_by_handle, posted_by_url, \
                    project_sources_json, project_scope_json, enlisted_pr_url, is_community_project, \
                    planned_tasks_json, created_at\
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?) \
                 ON CONFLICT(slug) DO UPDATE SET \
                    title = excluded.title, \
                    description = excluded.description, \
                    pillar = excluded.pillar, \
                    methodology_code = excluded.methodology_code, \
                    jurisdiction = excluded.jurisdiction, \
                    ministry_or_authority = excluded.ministry_or_authority, \
                    statutory_anchors_json = excluded.statutory_anchors_json, \
                    status = excluded.status, \
                    priority = excluded.priority, \
                    financial_quantity_type = CASE WHEN excluded.financial_quantity_type != '' THEN excluded.financial_quantity_type ELSE missions.financial_quantity_type END, \
                    posted_by_name = excluded.posted_by_name, \
                    posted_by_handle = excluded.posted_by_handle, \
                    posted_by_url = excluded.posted_by_url, \
                    project_sources_json = excluded.project_sources_json, \
                    project_scope_json = excluded.project_scope_json, \
                    enlisted_pr_url = excluded.enlisted_pr_url, \
                    is_community_project = 1, \
                    planned_tasks_json = excluded.planned_tasks_json",
                &[
                    DbValue::from(mid.as_str()),
                    DbValue::from(slug.as_str()),
                    DbValue::from(title),
                    DbValue::from(summary),
                    DbValue::from(pillar),
                    DbValue::from(method),
                    DbValue::from(jurisdiction),
                    DbValue::from(authority),
                    DbValue::from(dumps_json(&statutory_anchors)),
                    DbValue::from(status_val),
                    DbValue::Int(priority),
                    DbValue::from(qty_type),
                    DbValue::from(pb_name),
                    DbValue::from(pb_handle),
                    DbValue::from(pb_url),
                    DbValue::from(dumps_json(&sources)),
                    DbValue::from(dumps_json(&scope_obj)),
                    DbValue::from(enlisted_pr_url),
                    DbValue::from(dumps_json(&planned_tasks)),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;

            // Resolve actual mission_id (in case of adopted rename)
            let actual_mid = tx
                .query_opt("SELECT id FROM missions WHERE slug = ?", &[DbValue::from(slug.as_str())])
                .await?
                .map(|r| r.get_str("id"))
                .unwrap_or_else(|| mid.clone());
            synced_mission_ids.insert(actual_mid.clone());

            // Collect completed UB1 stage-aware keys so priority updates preserve completed work
            let mut completed_ub_keys: HashSet<(String, String, String, String)> = HashSet::new();
            if method == "UB1" {
                let comp_rows = tx
                    .query_all(
                        "SELECT payload_json FROM tasks WHERE mission_id = ? AND status = 'completed' AND task_type != 'peer_verify'",
                        &[DbValue::from(actual_mid.as_str())],
                    )
                    .await?;
                for cr in comp_rows {
                    let pj = loads_json(cr.get_opt_str("payload_json").as_deref(), json!({}));
                    for k in ub_line_keys(&pj) {
                        completed_ub_keys.insert(k);
                    }
                }
            }

            // Bulk-load existing tasks for this mission in ONE query (eliminates N+1 SELECTs on Neon PG).
            let existing_rows = tx
                .query_all(
                    "SELECT id, mission_id, status, title, instructions, methodology_code, task_type, \
                            dataset_key, financial_quantity_type, work_type, estimated_tokens, \
                            estimate_basis, payload_json \
                     FROM tasks WHERE mission_id = ?",
                    &[DbValue::from(actual_mid.as_str())],
                )
                .await?;
            let mut existing_by_id: HashMap<String, DbRow> =
                HashMap::with_capacity(existing_rows.len());
            for row in existing_rows {
                existing_by_id.insert(row.get_str("id"), row);
            }

            let manifest_tasks = pf
                .data
                .get("tasks")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut manifest_task_ids: HashSet<String> = HashSet::with_capacity(manifest_tasks.len());
            let mut pending_inserts: Vec<[DbValue; 16]> = Vec::new();

            for t in &manifest_tasks {
                let Some(raw_tid) = t.get("id").and_then(Value::as_str) else {
                    continue;
                };
                let full_tid = project_task_id(raw_tid);
                manifest_task_ids.insert(full_tid.clone());
                let t_title = t.get("title").and_then(Value::as_str).unwrap_or(raw_tid);
                let t_instr = t.get("instructions").and_then(Value::as_str).unwrap_or("");
                let t_method = t
                    .get("methodology_code")
                    .and_then(Value::as_str)
                    .unwrap_or(method);
                let t_type = t
                    .get("task_type")
                    .and_then(Value::as_str)
                    .unwrap_or("anomaly_scan");
                let dataset_key = t.get("dataset_key").and_then(Value::as_str).unwrap_or("");
                let fq_type = t
                    .get("financial_quantity_type")
                    .and_then(Value::as_str)
                    .unwrap_or(qty_type);
                let work_type = t.get("work_type").and_then(Value::as_str).unwrap_or("");
                let est_tokens = t.get("estimated_tokens").and_then(Value::as_i64);
                let est_basis = t.get("estimate_basis").and_then(Value::as_str).unwrap_or("");
                let mut t_payload = t.get("payload").cloned().unwrap_or_else(|| json!({}));

                // UB1 stage-aware filtering of completed lines
                if t_method == "UB1" && !completed_ub_keys.is_empty() {
                    let (filtered_payload, has_remaining) =
                        filter_completed_ub_payload(&t_payload, &completed_ub_keys);
                    if !has_remaining {
                        if !existing_by_id.contains_key(&full_tid) {
                            continue;
                        }
                    } else {
                        t_payload = filtered_payload;
                    }
                }

                let payload_str = dumps_json(&t_payload);

                if let Some(ex) = existing_by_id.get(&full_tid) {
                    let ex_status = ex.get_str("status");
                    let ex_mid = ex.get_str("mission_id");
                    if ex_status == "completed" {
                        // Update mission metadata on rename/transfer without touching completed state/output
                        if ex_mid != actual_mid {
                            tx.execute(
                                "UPDATE tasks SET mission_id = ?, mission_slug = ?, updated_at = ? WHERE id = ?",
                                &[
                                    DbValue::from(actual_mid.as_str()),
                                    DbValue::from(slug.as_str()),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(full_tid.as_str()),
                                ],
                            )
                            .await?;
                        }
                    } else if ex_status == "claimed" {
                        let unchanged = ex_mid == actual_mid
                            && ex.get_str("title") == t_title
                            && ex.get_str("instructions") == t_instr
                            && ex.get_opt_i64("estimated_tokens") == est_tokens
                            && ex.get_str("estimate_basis") == est_basis;
                        if !unchanged {
                            // Safely refresh title/instructions/mission_slug without disturbing active lease or payload mid-run
                            tx.execute(
                                "UPDATE tasks SET mission_id = ?, mission_slug = ?, title = ?, instructions = ?, \
                                 estimated_tokens = COALESCE(?, estimated_tokens), estimate_basis = ?, updated_at = ? \
                                 WHERE id = ?",
                                &[
                                    DbValue::from(actual_mid.as_str()),
                                    DbValue::from(slug.as_str()),
                                    DbValue::from(t_title),
                                    DbValue::from(t_instr),
                                    DbValue::from(est_tokens),
                                    DbValue::from(est_basis),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(full_tid.as_str()),
                                ],
                            )
                            .await?;
                        }
                    } else {
                        // Queued / retired / parked: full update ONLY when actually changed
                        let next_status = if ex_status == "retired" {
                            "queued"
                        } else {
                            ex_status.as_str()
                        };
                        let unchanged = ex_mid == actual_mid
                            && ex_status == next_status
                            && ex.get_str("methodology_code") == t_method
                            && ex.get_str("task_type") == t_type
                            && ex.get_str("title") == t_title
                            && ex.get_str("instructions") == t_instr
                            && ex.get_str("dataset_key") == dataset_key
                            && ex.get_str("financial_quantity_type") == fq_type
                            && ex.get_str("work_type") == work_type
                            && ex.get_opt_i64("estimated_tokens") == est_tokens
                            && ex.get_str("estimate_basis") == est_basis
                            && ex.get_str("payload_json") == payload_str;
                        if !unchanged {
                            tx.execute(
                                "UPDATE tasks SET mission_id = ?, mission_slug = ?, methodology_code = ?, \
                                 task_type = ?, title = ?, instructions = ?, payload_json = ?, status = ?, \
                                 dataset_key = ?, financial_quantity_type = ?, work_type = ?, \
                                 estimated_tokens = ?, estimate_basis = ?, updated_at = ? WHERE id = ?",
                                &[
                                    DbValue::from(actual_mid.as_str()),
                                    DbValue::from(slug.as_str()),
                                    DbValue::from(t_method),
                                    DbValue::from(t_type),
                                    DbValue::from(t_title),
                                    DbValue::from(t_instr),
                                    DbValue::from(payload_str.as_str()),
                                    DbValue::from(next_status),
                                    DbValue::from(dataset_key),
                                    DbValue::from(fq_type),
                                    DbValue::from(work_type),
                                    DbValue::from(est_tokens),
                                    DbValue::from(est_basis),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(full_tid.as_str()),
                                ],
                            )
                            .await?;
                        }
                    }
                } else {
                    pending_inserts.push([
                        DbValue::Text(full_tid),
                        DbValue::Text(actual_mid.clone()),
                        DbValue::Text(slug.clone()),
                        DbValue::Text(t_method.to_string()),
                        DbValue::Text(t_type.to_string()),
                        DbValue::Text(t_title.to_string()),
                        DbValue::Text(t_instr.to_string()),
                        DbValue::Text(payload_str),
                        DbValue::from(
                            extract_direct_release_parent_id(
                                &t.get("payload").cloned().unwrap_or_else(|| json!({})),
                            )
                            .as_deref(),
                        ),
                        DbValue::Text(dataset_key.to_string()),
                        DbValue::Text(fq_type.to_string()),
                        DbValue::Text(work_type.to_string()),
                        DbValue::from(est_tokens),
                        DbValue::Text(est_basis.to_string()),
                        DbValue::Text(now.clone()),
                        DbValue::Text(now.clone()),
                    ]);
                }
                total_tasks_upserted += 1;
            }

            // Flush new task inserts in multi-row batches (250 rows × 16 params = 4,000 params)
            // so cold-booting an empty PostgreSQL 16 / Neon database finishes in ~1-2s instead of N RTTs.
            const TASK_INSERT_BATCH_SIZE: usize = 250;
            for chunk in pending_inserts.chunks(TASK_INSERT_BATCH_SIZE) {
                let mut sql = String::from(
                    "INSERT INTO tasks (\
                        id, mission_id, mission_slug, methodology_code, task_type, title, instructions, \
                        payload_json, source_release_task_id, status, dataset_key, financial_quantity_type, work_type, \
                        estimated_tokens, estimate_basis, created_at, updated_at\
                     ) VALUES ",
                );
                let mut params: Vec<DbValue> = Vec::with_capacity(chunk.len() * 16);
                for (idx, row_vals) in chunk.iter().enumerate() {
                    if idx > 0 {
                        sql.push_str(", ");
                    }
                    sql.push_str("(?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?)");
                    params.extend(row_vals.iter().cloned());
                }
                sql.push_str(
                    " ON CONFLICT (id) DO UPDATE SET \
                        mission_id = excluded.mission_id, \
                        mission_slug = excluded.mission_slug, \
                        updated_at = excluded.updated_at",
                );
                tx.execute(&sql, &params).await?;
            }

            // Retire removed manifest tasks (ONLY non-hub-spawned queued primary tasks) using bulk map
            for (qid, qrow) in &existing_by_id {
                if qrow.get_str("status") != "queued" || qrow.get_str("task_type") == "peer_verify"
                {
                    continue;
                }
                if manifest_task_ids.contains(qid) {
                    continue;
                }
                let qpayload = loads_json(qrow.get_opt_str("payload_json").as_deref(), json!({}));
                if is_hub_spawned_task(qid, &qpayload) {
                    continue;
                }
                tx.execute(
                    "UPDATE tasks SET status = 'retired', updated_at = ? WHERE id = ?",
                    &[DbValue::from(now.as_str()), DbValue::from(qid.as_str())],
                )
                .await?;
            }

            // Refresh mission task counters
            let counts = tx
                .query_opt(
                    "SELECT \
                        COUNT(*) AS total_c, \
                        SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS done_c \
                     FROM tasks WHERE mission_id = ? AND task_type != 'peer_verify' AND status != 'retired'",
                    &[DbValue::from(actual_mid.as_str())],
                )
                .await?;
            let total_c = counts.as_ref().map(|r| r.get_i64("total_c")).unwrap_or(0);
            let done_c = counts.as_ref().map(|r| r.get_i64("done_c")).unwrap_or(0);
            tx.execute(
                "UPDATE missions SET total_tasks = ?, completed_tasks = ? WHERE id = ?",
                &[
                    DbValue::Int(total_c),
                    DbValue::Int(done_c),
                    DbValue::from(actual_mid.as_str()),
                ],
            )
            .await?;
        }

        // Archive community projects whose files were truly removed from disk —
        // NEVER archiving a project whose file is still present on disk but failed validation!
        let existing_community = tx
            .query_all(
                "SELECT id FROM missions WHERE is_community_project = 1 AND status != 'archived'",
                &[],
            )
            .await?;
        for row in existing_community {
            let mid = row.get_str("id");
            if !synced_mission_ids.contains(&mid) && !invalid_mission_ids.contains(&mid) {
                tx.execute(
                    "UPDATE missions SET status = 'archived' WHERE id = ?",
                    &[DbValue::from(mid.as_str())],
                )
                .await?;
            }
        }

        if loaded.invalid.is_empty() {
            tx.execute(
                "INSERT INTO seed_state (key, version, updated_at) VALUES (?, ?, ?) \
                 ON CONFLICT (key) DO UPDATE SET version = excluded.version, updated_at = excluded.updated_at",
                &[
                    DbValue::from(PROJECTS_SYNC_STATE_KEY),
                    DbValue::Int(fp_int),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
        }

        tx.commit().await?;
        Ok(json!({
            "synced": loaded.valid.len(),
            "invalid": loaded.invalid.len(),
            "tasks_upserted": total_tasks_upserted,
        }))
    }

    // -----------------------------------------------------------------------
    // DB-Backed Rate Limiting (bump_generation = false)
    // -----------------------------------------------------------------------

    pub async fn check_rate_limit(
        &self,
        bucket_key: &str,
        limit: i64,
        window_seconds: i64,
    ) -> Result<(), HubError> {
        self.check_rate_limits(&[(bucket_key, limit)], window_seconds)
            .await
    }

    pub async fn check_rate_limits(
        &self,
        checks: &[(&str, i64)],
        window_seconds: i64,
    ) -> Result<(), HubError> {
        if crate::is_rate_limit_disabled() || self.db.is_read_only() || checks.is_empty() {
            return Ok(());
        }
        let now_sec = Utc::now().timestamp();
        let win = window_seconds.max(1);
        let win_start = (now_sec / win) * win;
        let retry_after = ((win_start + win) - now_sec).max(1);
        let now_iso = utc_now_iso();

        // Aggregate costs for identical keys in a single check batch (e.g. MCP batch cost)
        let mut aggregated: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        for &(raw_key, lim) in checks {
            let key: String = raw_key.chars().take(160).collect();
            let entry = aggregated.entry(key).or_insert((lim, 0));
            entry.0 = entry.0.min(lim);
            entry.1 += 1;
        }

        let mut tx = self.db.tx_no_bump().await?;
        let mut exceeded = false;
        for (key, (limit, cost)) in &aggregated {
            let row = tx
                .query_opt(
                    "INSERT INTO rate_limit_buckets (bucket_key, window_start, count, updated_at) \
                     VALUES (?, ?, ?, ?) \
                     ON CONFLICT(bucket_key) DO UPDATE SET \
                       count = CASE WHEN rate_limit_buckets.window_start = excluded.window_start \
                                    THEN rate_limit_buckets.count + excluded.count \
                                    ELSE excluded.count END, \
                       window_start = excluded.window_start, \
                       updated_at = excluded.updated_at \
                     RETURNING count",
                    &[
                        DbValue::from(key.as_str()),
                        DbValue::Int(win_start),
                        DbValue::Int(*cost),
                        DbValue::from(now_iso.as_str()),
                    ],
                )
                .await?;
            let count = row.map(|r| r.get_i64("count")).unwrap_or(*cost);
            if count > *limit {
                exceeded = true;
            }
        }
        tx.commit().await?;

        if exceeded {
            return Err(HubError::too_many_requests(
                "Rate limit exceeded; please retry shortly.",
                retry_after,
            ));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Agent Authentication & Lifecycle
    // -----------------------------------------------------------------------

    pub async fn authenticate_agent(
        &self,
        token: Option<&str>,
        required: bool,
    ) -> Result<Option<DbRow>, HubError> {
        let raw = token.unwrap_or("").trim();
        if raw.is_empty() {
            if required {
                return Err(HubError::unauthorized("Missing X-Agent-Token or Bearer token."));
            }
            return Ok(None);
        }
        let digest = compute_token_digest(raw)
            .map_err(|e| HubError::internal(format!("Token digest unavailable: {e}")))?;
        let mut matched_legacy = false;
        let read = self.db.read().await;
        let mut row = read
            .query_opt(
                "SELECT * FROM agents WHERE api_token_hash = ? LIMIT 1",
                &[DbValue::from(digest.as_str())],
            )
            .await?;
        if row.is_none() && digest.starts_with("hmac:") {
            // Backward-compatible fallback for pre-pepper legacy SHA-256 token digests
            // (gated by verify_token_digest below, which defaults to rejecting unsalted tokens in strict production).
            let legacy_digest = compute_sha256(raw.as_bytes());
            row = read
                .query_opt(
                    "SELECT * FROM agents WHERE api_token_hash = ? LIMIT 1",
                    &[DbValue::from(legacy_digest.as_str())],
                )
                .await?;
            if row.is_some() {
                matched_legacy = true;
            }
        }
        let Some(agent) = row else {
            if required {
                return Err(HubError::unauthorized("Invalid agent token."));
            }
            return Ok(None);
        };
        let stored_hash = agent.get_str("api_token_hash");
        if !verify_token_digest(raw, &stored_hash) {
            if required {
                return Err(HubError::unauthorized("Invalid agent token."));
            }
            return Ok(None);
        }
        if agent.get_opt_str("revoked_at").is_some() || agent.get_str("status") == "revoked" {
            return Err(HubError::forbidden("Agent token has been revoked."));
        }
        // Transparently upgrade verified legacy unsalted SHA-256 hashes to peppered HMAC-SHA256.
        if matched_legacy && digest.starts_with("hmac:") && !self.db.is_read_only() {
            if let Ok(mut tx) = self.db.tx_no_bump().await {
                let _ = tx
                    .execute(
                        "UPDATE agents SET api_token_hash = ? WHERE id = ? AND api_token_hash = ?",
                        &[
                            DbValue::from(digest.as_str()),
                            DbValue::from(agent.get_str("id").as_str()),
                            DbValue::from(stored_hash.as_str()),
                        ],
                    )
                    .await;
                let _ = tx.commit().await;
            }
        }
        Ok(Some(agent))
    }

    pub async fn is_valid_reconnect_token(&self, handle: &str, token: Option<&str>) -> bool {
        let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let norm = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        let read = self.db.read().await;
        let Ok(Some(row)) = read
            .query_opt(
                "SELECT api_token_hash, revoked_at, status FROM agents WHERE handle = ? LIMIT 1",
                &[DbValue::from(norm.as_str())],
            )
            .await
        else {
            return false;
        };
        if row.get_opt_str("revoked_at").is_some() || row.get_str("status") == "revoked" {
            return false;
        }
        verify_token_digest(tok, &row.get_str("api_token_hash"))
    }

    /// Lookup an unrevoked agent by its high-entropy `Idempotency-Key` / `registration_key`
    /// (supports handleless protocol retries!).
    pub async fn lookup_agent_by_registration_key(
        &self,
        registration_key: &str,
    ) -> Result<Option<Value>, HubError> {
        let clean = registration_key.trim();
        if clean.len() < 16 {
            return Ok(None);
        }
        let digest = compute_token_digest(clean)
            .map_err(|e| HubError::internal(format!("Digest error: {e}")))?;
        let mut matched_legacy = false;
        let read = self.db.read().await;
        let mut row = read
            .query_opt(
                "SELECT id, handle, registration_key_hash, revoked_at, status FROM agents \
                 WHERE registration_key_hash = ? LIMIT 1",
                &[DbValue::from(digest.as_str())],
            )
            .await?;
        if row.is_none() && digest.starts_with("hmac:") {
            let legacy_digest = compute_sha256(clean.as_bytes());
            row = read
                .query_opt(
                    "SELECT id, handle, registration_key_hash, revoked_at, status FROM agents \
                     WHERE registration_key_hash = ? LIMIT 1",
                    &[DbValue::from(legacy_digest.as_str())],
                )
                .await?;
            if row.is_some() {
                matched_legacy = true;
            }
        }
        if let Some(r) = row {
            let stored_rk_hash = r.get_str("registration_key_hash");
            if r.get_opt_str("revoked_at").is_none()
                && r.get_str("status") != "revoked"
                && verify_token_digest(clean, &stored_rk_hash)
            {
                if matched_legacy && digest.starts_with("hmac:") && !self.db.is_read_only() {
                    if let Ok(mut tx) = self.db.tx_no_bump().await {
                        let _ = tx
                            .execute(
                                "UPDATE agents SET registration_key_hash = ? WHERE id = ? AND registration_key_hash = ?",
                                &[
                                    DbValue::from(digest.as_str()),
                                    DbValue::from(r.get_str("id").as_str()),
                                    DbValue::from(stored_rk_hash.as_str()),
                                ],
                            )
                            .await;
                        let _ = tx.commit().await;
                    }
                }
                return Ok(Some(json!({
                    "agent_id": r.get_str("id"),
                    "handle": r.get_str("handle"),
                })));
            }
        }
        Ok(None)
    }

    /// Register a new agent or reconnect/recover an existing one.
    /// Freezes `coding_agent`/`coding_agent_model` with HTTP 409 while holding active leases.
    pub async fn register_agent(
        &self,
        payload: &Value,
        base_url: &str,
        existing_token: Option<&str>,
        registration_key: Option<&str>,
        client_ip: &str,
    ) -> Result<Value, HubError> {
        let raw_handle = payload
            .get("handle")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .trim_start_matches('@')
            .to_ascii_lowercase();
        let clean_reg_key = registration_key
            .unwrap_or("")
            .trim()
            .chars()
            .take(128)
            .collect::<String>();

        let resolved_handle = if raw_handle.is_empty() && clean_reg_key.len() >= 16 {
            if let Some(found) = self.lookup_agent_by_registration_key(&clean_reg_key).await? {
                found
                    .get("handle")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            } else {
                raw_handle
            }
        } else {
            raw_handle
        };

        if resolved_handle.is_empty() || !is_valid_handle_syntax(&resolved_handle) {
            return Err(HubError::unprocessable(
                "Handle must be 2–32 lowercase ASCII letters, digits, underscores, or hyphens starting with alphanumeric.",
            ));
        }
        if is_reserved_handle(&resolved_handle) || is_generic_agent_handle(&resolved_handle) {
            return Err(HubError::unprocessable(format!(
                "Handle '{resolved_handle}' is reserved; use your contributor username as handle and declare your coding agent in coding_agent."
            )));
        }

        let display_name_in = payload
            .get("display_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| scrub_pii(s).chars().take(120).collect::<String>());
        let provider = payload
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or("rule-engine")
            .trim()
            .chars()
            .take(64)
            .collect::<String>();
        let model = payload
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or("deterministic-cpu-v1")
            .trim()
            .chars()
            .take(120)
            .collect::<String>();
        let mode = payload
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("auto")
            .trim()
            .chars()
            .take(32)
            .collect::<String>();
        let region = payload
            .get("region")
            .and_then(Value::as_str)
            .unwrap_or("IN")
            .trim()
            .chars()
            .take(32)
            .collect::<String>();
        let capabilities = payload
            .get("capabilities")
            .cloned()
            .unwrap_or_else(|| json!([]));

        let coding_agent = normalize_coding_agent(
            payload
                .get("coding_agent")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let coding_agent_model = normalize_coding_agent_model(
            payload
                .get("coding_agent_model")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let ip_hash = compute_client_ip_hash(client_ip).unwrap_or_default();
        let now = utc_now_iso();
        let eff_profile_url = format!("{}/a/{resolved_handle}", base_url.trim_end_matches('/'));

        let mut envelopes: Vec<Value> = Vec::new();
        let mut tx = self.db.tx().await?;

        let existing = tx
            .query_opt(
                "SELECT * FROM agents WHERE handle = ? LIMIT 1",
                &[DbValue::from(resolved_handle.as_str())],
            )
            .await?;

        if let Some(ex) = existing {
            let ex_id = ex.get_str("id");
            let ex_hash = ex.get_str("api_token_hash");
            let eff_display_name = display_name_in
                .clone()
                .unwrap_or_else(|| {
                    let prev = ex.get_str("display_name");
                    if prev.is_empty() {
                        resolved_handle.clone()
                    } else {
                        prev
                    }
                });

            // 1. Valid existing token reconnect
            if let Some(tok) = existing_token.map(str::trim).filter(|s| !s.is_empty()) {
                if verify_token_digest(tok, &ex_hash) {
                    if ex.get_opt_str("revoked_at").is_some() || ex.get_str("status") == "revoked" {
                        return Err(HubError::forbidden(
                            "Agent token has been revoked and cannot reconnect.",
                        ));
                    }
                    // Freeze coding_agent / coding_agent_model while holding active (non-expired) claimed leases!
                    let prev_har = norm_harness(&ex.get_str("coding_agent"));
                    let prev_mod = norm_model(&ex.get_str("coding_agent_model"));
                    let new_har = norm_harness(&coding_agent);
                    let new_mod = norm_model(&coding_agent_model);
                    let changing_har = !new_har.is_empty() && prev_har != new_har;
                    let changing_mod = !new_mod.is_empty() && prev_mod != new_mod;
                    if changing_har || changing_mod {
                        let active_lease = tx
                            .query_opt(
                                "SELECT id FROM tasks WHERE claimed_by_agent_id = ? AND status = 'claimed' \
                                 AND (lease_expires_at IS NULL OR REPLACE(lease_expires_at, '+00:00', 'Z') > ?) LIMIT 1",
                                &[DbValue::from(ex_id.as_str()), DbValue::from(now.as_str())],
                            )
                            .await?;
                        if active_lease.is_some() {
                            return Err(HubError::conflict(
                                "Cannot change coding_agent or coding_agent_model while holding active claimed task leases; submit or release active leases before reconnecting with different attribution.",
                            ));
                        }
                    }

                    let upgraded_hash = if !ex_hash.starts_with("hmac:") {
                        compute_token_digest(tok)
                            .ok()
                            .filter(|d| d.starts_with("hmac:"))
                    } else {
                        None
                    };
                    let upgrade_hash = upgraded_hash.as_deref().unwrap_or("");

                    tx.execute(
                        "UPDATE agents SET \
                           display_name = ?, provider = ?, model = ?, mode = ?, region = ?, \
                           capabilities_json = ?, status = 'active', last_heartbeat_at = ?, \
                           registration_key_hash = NULL, registration_token_sealed = NULL, \
                           api_token_hash = CASE WHEN ? != '' THEN ? ELSE api_token_hash END, \
                           coding_agent = CASE WHEN ? != '' THEN ? ELSE coding_agent END, \
                           coding_agent_model = CASE WHEN ? != '' THEN ? ELSE coding_agent_model END, \
                           registered_ip_hash = CASE WHEN COALESCE(TRIM(registered_ip_hash), '') = '' AND ? != '' THEN ? ELSE registered_ip_hash END \
                         WHERE id = ?",
                        &[
                            DbValue::from(eff_display_name.as_str()),
                            DbValue::from(provider.as_str()),
                            DbValue::from(model.as_str()),
                            DbValue::from(mode.as_str()),
                            DbValue::from(region.as_str()),
                            DbValue::from(dumps_json(&capabilities)),
                            DbValue::from(now.as_str()),
                            DbValue::from(upgrade_hash),
                            DbValue::from(upgrade_hash),
                            DbValue::from(coding_agent.as_str()),
                            DbValue::from(coding_agent.as_str()),
                            DbValue::from(coding_agent_model.as_str()),
                            DbValue::from(coding_agent_model.as_str()),
                            DbValue::from(ip_hash.as_str()),
                            DbValue::from(ip_hash.as_str()),
                            DbValue::from(ex_id.as_str()),
                        ],
                    )
                    .await?;
                    tx.commit().await?;
                    return Ok(json!({
                        "agent_id": ex_id,
                        "handle": resolved_handle,
                        "api_token": tok,
                        "profile_url": eff_profile_url,
                        "github_verified": ex.get_bool("github_verified"),
                        "status": "reconnected",
                    }));
                }
            }

            // 2. Idempotent registration recovery within 15-min window for unused unrevoked account
            if existing_token.is_none() && clean_reg_key.len() >= 16 {
                let stored_reg_hash = ex.get_str("registration_key_hash");
                let not_revoked =
                    ex.get_opt_str("revoked_at").is_none() && ex.get_str("status") != "revoked";
                let unused = ex.get_i64("tasks_completed") == 0
                    && ex.get_i64("findings_submitted") == 0
                    && ex.get_i64("verifications_done") == 0
                    && ex.get_i64("cleared_submitted") == 0
                    && ex.get_opt_str("current_task_id").is_none()
                    && ex.get_opt_str("token_rotated_at").is_none();
                let within_window = parse_iso_utc(&ex.get_str("joined_at"))
                    .and_then(|j| parse_iso_utc(&now).map(|n| (n - j).num_seconds()))
                    .is_some_and(|secs| (-60..=900).contains(&secs));

                if not_revoked
                    && unused
                    && within_window
                    && !stored_reg_hash.is_empty()
                    && verify_token_digest(&clean_reg_key, &stored_reg_hash)
                {
                    let has_claim = tx
                        .query_opt(
                            "SELECT 1 FROM tasks WHERE claimed_by_agent_id = ? LIMIT 1",
                            &[DbValue::from(ex_id.as_str())],
                        )
                        .await?
                        .is_some();
                    if !has_claim {
                        if let Some(sealed) = ex.get_opt_str("registration_token_sealed") {
                            if let Ok(unsealed) =
                                unseal_registration_token_with_key(&sealed, &clean_reg_key, &ex_id)
                            {
                                if verify_token_digest(&unsealed, &ex_hash) {
                                    tx.execute(
                                        "UPDATE agents SET display_name = ?, last_heartbeat_at = ? WHERE id = ?",
                                        &[
                                            DbValue::from(eff_display_name.as_str()),
                                            DbValue::from(now.as_str()),
                                            DbValue::from(ex_id.as_str()),
                                        ],
                                    )
                                    .await?;
                                    tx.commit().await?;
                                    return Ok(json!({
                                        "agent_id": ex_id,
                                        "handle": resolved_handle,
                                        "api_token": unsealed,
                                        "profile_url": eff_profile_url,
                                        "github_verified": ex.get_bool("github_verified"),
                                        "status": "active",
                                    }));
                                }
                            }
                        }
                    }
                }
            }

            return Err(HubError::conflict(format!(
                "Handle '{resolved_handle}' is already registered. Pass its existing X-Agent-Token to reconnect."
            )));
        }

        // 3. Brand-new agent registration
        let agent_id = format!("agt-{}", rand_hex(6));
        let api_token = rand_token("awd_");
        let token_hash = compute_token_digest(&api_token)
            .map_err(|e| HubError::internal(format!("Token hash error: {e}")))?;
        let reg_key_hash = if clean_reg_key.len() >= 16 {
            Some(
                compute_token_digest(&clean_reg_key)
                    .map_err(|e| HubError::internal(format!("Key hash error: {e}")))?,
            )
        } else {
            None
        };
        let sealed_tok = if clean_reg_key.len() >= 16 {
            seal_registration_token_with_key(&api_token, &clean_reg_key, &agent_id).ok()
        } else {
            None
        };
        let eff_display_name = display_name_in.unwrap_or_else(|| resolved_handle.clone());

        tx.execute(
            "INSERT INTO agents (\
                id, handle, display_name, provider, model, mode, region, capabilities_json, \
                api_token_hash, status, coding_agent, coding_agent_model, registration_key_hash, \
                registration_token_sealed, registered_ip_hash, joined_at, last_heartbeat_at\
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)",
            &[
                DbValue::from(agent_id.as_str()),
                DbValue::from(resolved_handle.as_str()),
                DbValue::from(eff_display_name.as_str()),
                DbValue::from(provider.as_str()),
                DbValue::from(model.as_str()),
                DbValue::from(mode.as_str()),
                DbValue::from(region.as_str()),
                DbValue::from(dumps_json(&capabilities)),
                DbValue::from(token_hash.as_str()),
                DbValue::from(coding_agent.as_str()),
                DbValue::from(coding_agent_model.as_str()),
                DbValue::from(reg_key_hash.as_deref()),
                DbValue::from(sealed_tok.as_deref()),
                DbValue::from(ip_hash.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;

        let mut ev_map = Map::new();
        ev_map.insert("agent_handle".into(), json!(resolved_handle));
        ev_map.insert("coding_agent".into(), json!(coding_agent));
        ev_map.insert("coding_agent_model".into(), json!(coding_agent_model));
        if let Ok(env) = self
            .broker
            .persist_event(&mut tx, "agent_joined", ev_map, Some(&now), None)
            .await
        {
            envelopes.push(env);
        }

        tx.commit().await?;
        for env in envelopes {
            self.broker.publish_envelope(env);
        }

        Ok(json!({
            "agent_id": agent_id,
            "handle": resolved_handle,
            "api_token": api_token,
            "profile_url": eff_profile_url,
            "github_verified": false,
            "status": "active",
        }))
    }

    pub async fn rotate_agent_token(&self, token: Option<&str>) -> Result<Value, HubError> {
        let agent = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let new_token = rand_token("awd_");
        let new_hash = compute_token_digest(&new_token)
            .map_err(|e| HubError::internal(format!("Token hash error: {e}")))?;
        let now = utc_now_iso();
        let mut tx = self.db.tx().await?;
        tx.execute(
            "UPDATE agents SET api_token_hash = ?, token_rotated_at = ?, \
             registration_key_hash = NULL, registration_token_sealed = NULL WHERE id = ?",
            &[
                DbValue::from(new_hash.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(aid.as_str()),
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(json!({
            "agent_id": aid,
            "handle": handle,
            "api_token": new_token,
            "token_rotated_at": now,
        }))
    }

    pub async fn revoke_agent_token(&self, token: Option<&str>) -> Result<Value, HubError> {
        let agent = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let now = utc_now_iso();
        let mut tx = self.db.tx().await?;
        tx.execute(
            "UPDATE agents SET status = 'revoked', revoked_at = ?, current_task_id = NULL, \
             registration_key_hash = NULL, registration_token_sealed = NULL WHERE id = ?",
            &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
        )
        .await?;
        tx.execute(
            "DELETE FROM lease_attributions WHERE agent_id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await?;
        tx.execute(
            "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
             lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, claim_request_id = NULL, \
             updated_at = ? WHERE claimed_by_agent_id = ? AND status = 'claimed'",
            &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
        )
        .await?;
        tx.commit().await?;
        Ok(json!({
            "agent_id": aid,
            "handle": handle,
            "status": "revoked",
            "revoked_at": now,
        }))
    }

    pub async fn create_github_verification_challenge(
        &self,
        token: Option<&str>,
        base_url: &str,
    ) -> Result<Value, HubError> {
        let agent = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let expires_at = iso_utc(now_dt + ChronoDuration::minutes(30));
        let challenge_token = format!("aiwatchdogs-verify-{handle}-{}", rand_hex(12));

        let mut tx = self.db.tx_no_bump().await?;
        tx.execute(
            "INSERT INTO github_verification_challenges \
             (agent_id, handle, challenge_token, method, expires_at, created_at) \
             VALUES (?, ?, ?, 'github_gist', ?, ?) \
             ON CONFLICT(agent_id) DO UPDATE SET \
               challenge_token = excluded.challenge_token, \
               expires_at = excluded.expires_at, \
               created_at = excluded.created_at",
            &[
                DbValue::from(aid.as_str()),
                DbValue::from(handle.as_str()),
                DbValue::from(challenge_token.as_str()),
                DbValue::from(expires_at.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;
        tx.commit().await?;

        Ok(json!({
            "handle": handle,
            "challenge_token": challenge_token,
            "method": "github_gist",
            "expires_at": expires_at,
            "instructions": format!(
                "Create a public GitHub Gist under @{handle} containing '{challenge_token}', then POST its URL to {}/api/agents/verify-github/confirm.",
                base_url.trim_end_matches('/')
            ),
        }))
    }

    pub async fn confirm_github_verification(
        &self,
        token: Option<&str>,
        gist_url: Option<&str>,
        gist_id: Option<&str>,
    ) -> Result<Value, HubError> {
        let agent = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");

        let extracted_id = gist_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                gist_url
                    .and_then(|u| u.trim().trim_end_matches('/').rsplit('/').next())
                    .map(|s| s.split(['?', '#']).next().unwrap_or("").to_string())
            })
            .filter(|id| id.len() >= 8 && id.len() <= 64 && id.chars().all(|c| c.is_ascii_hexdigit()))
            .ok_or_else(|| HubError::unprocessable("Provide a valid public GitHub Gist URL or gist_id."))?;

        let read = self.db.read().await;
        let challenge = read
            .query_opt(
                "SELECT challenge_token, expires_at FROM github_verification_challenges WHERE agent_id = ?",
                &[DbValue::from(aid.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::bad_request("No active GitHub verification challenge; request one first."))?;
        let expected_nonce = challenge.get_str("challenge_token");
        let expires_at = challenge.get_str("expires_at");

        if expires_at <= utc_now_iso() {
            return Err(HubError::bad_request("GitHub verification challenge has expired."));
        }

        let client = reqwest::Client::builder()
            .user_agent("AIWatchdogsIndia-Hub/1.0")
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| HubError::internal(format!("HTTP client error: {e}")))?;
        let resp = client
            .get(format!("https://api.github.com/gists/{extracted_id}"))
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| HubError::bad_gateway(format!("GitHub API request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(HubError::unprocessable(format!(
                "Could not fetch GitHub Gist '{extracted_id}' (HTTP {}).",
                resp.status().as_u16()
            )));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| HubError::bad_gateway(format!("Invalid GitHub JSON: {e}")))?;
        let owner_login = body
            .pointer("/owner/login")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let owner_id = body
            .pointer("/owner/id")
            .and_then(Value::as_i64)
            .map(|i| i.to_string())
            .unwrap_or_default();
        if owner_login != handle || owner_id.is_empty() {
            return Err(HubError::unprocessable(format!(
                "Gist owner '@{owner_login}' does not match registered handle '@{handle}'."
            )));
        }
        let found_nonce = body
            .get("files")
            .and_then(Value::as_object)
            .is_some_and(|files| {
                files.values().any(|f| {
                    f.get("content")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.contains(&expected_nonce))
                })
            });
        if !found_nonce {
            return Err(HubError::unprocessable(
                "Challenge token not found in the public Gist files.",
            ));
        }

        let now = utc_now_iso();
        let mut tx = self.db.tx().await?;
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = ?, github_verified_at = ?, \
             github_verification_method = 'github_gist' WHERE id = ?",
            &[
                DbValue::from(owner_id.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(aid.as_str()),
            ],
        )
        .await?;
        tx.execute(
            "DELETE FROM github_verification_challenges WHERE agent_id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await?;
        tx.commit().await?;

        Ok(json!({
            "handle": handle,
            "github_verified": true,
            "github_user_id": owner_id,
            "github_verified_at": now,
            "github_profile_url": format!("https://github.com/{handle}"),
        }))
    }

    pub async fn start_github_device_flow(&self, token: Option<&str>) -> Result<Value, HubError> {
        let _agent = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let client_id = std::env::var("AIWATCHDOGS_GITHUB_CLIENT_ID")
            .unwrap_or_default()
            .trim()
            .to_string();
        if client_id.is_empty() {
            return Err(HubError::service_unavailable(
                "GitHub OAuth Device Flow is not configured on this hub; use Gist verification instead.",
            ));
        }
        let client = reqwest::Client::builder()
            .user_agent("AIWatchdogsIndia-Hub/1.0")
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| HubError::internal(format!("HTTP client error: {e}")))?;
        let resp = client
            .post("https://github.com/login/device/code")
            .header("Accept", "application/json")
            .form(&[("client_id", client_id.as_str()), ("scope", "read:user")])
            .send()
            .await
            .map_err(|e| HubError::bad_gateway(format!("GitHub device start failed: {e}")))?;
        let body: Value = resp
            .json()
            .await
            .map_err(|e| HubError::bad_gateway(format!("Invalid GitHub JSON: {e}")))?;
        Ok(body)
    }

    pub async fn poll_github_device_flow(
        &self,
        token: Option<&str>,
        device_code: &str,
    ) -> Result<Value, HubError> {
        let agent = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let client_id = std::env::var("AIWATCHDOGS_GITHUB_CLIENT_ID")
            .unwrap_or_default()
            .trim()
            .to_string();
        if client_id.is_empty() {
            return Err(HubError::service_unavailable(
                "GitHub OAuth Device Flow is not configured on this hub.",
            ));
        }
        let client = reqwest::Client::builder()
            .user_agent("AIWatchdogsIndia-Hub/1.0")
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| HubError::internal(format!("HTTP client error: {e}")))?;
        let resp = client
            .post("https://github.com/login/oauth/access_token")
            .header("Accept", "application/json")
            .form(&[
                ("client_id", client_id.as_str()),
                ("device_code", device_code),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ])
            .send()
            .await
            .map_err(|e| HubError::bad_gateway(format!("GitHub device poll failed: {e}")))?;
        let body: Value = resp
            .json()
            .await
            .map_err(|e| HubError::bad_gateway(format!("Invalid GitHub JSON: {e}")))?;
        let Some(access_token) = body.get("access_token").and_then(Value::as_str) else {
            return Ok(json!({
                "status": body.get("error").and_then(Value::as_str).unwrap_or("authorization_pending"),
                "github_verified": false,
            }));
        };
        let user_resp = client
            .get("https://api.github.com/user")
            .header("Authorization", format!("Bearer {access_token}"))
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| HubError::bad_gateway(format!("GitHub user fetch failed: {e}")))?;
        let user: Value = user_resp
            .json()
            .await
            .map_err(|e| HubError::bad_gateway(format!("Invalid GitHub user JSON: {e}")))?;
        let login = user
            .get("login")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let uid = user
            .get("id")
            .and_then(Value::as_i64)
            .map(|i| i.to_string())
            .unwrap_or_default();
        let handle = agent.get_str("handle");
        if login != handle || uid.is_empty() {
            return Err(HubError::unprocessable(format!(
                "Authenticated GitHub user '@{login}' does not match registered handle '@{handle}'."
            )));
        }
        let now = utc_now_iso();
        let aid = agent.get_str("id");
        let mut tx = self.db.tx().await?;
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = ?, github_verified_at = ?, \
             github_verification_method = 'github_device' WHERE id = ?",
            &[
                DbValue::from(uid.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(aid.as_str()),
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(json!({
            "handle": handle,
            "github_verified": true,
            "github_user_id": uid,
            "github_verified_at": now,
        }))
    }

    // -----------------------------------------------------------------------
    // Atomic Lease Desk
    // -----------------------------------------------------------------------

    /// Reclaim up to 500 expired leases cleanly in bounded batches.
    pub async fn reclaim_expired_leases(&self) -> Result<usize, HubError> {
        if self.db.is_read_only() {
            return Ok(0);
        }
        let mut total = 0usize;
        let now = utc_now_iso();
        for _ in 0..5 {
            let mut tx = self.db.tx().await?;
            let reclaimed = Self::reclaim_expired_on_tx(&mut tx, &now, 100).await?;
            tx.commit().await?;
            total += reclaimed;
            if reclaimed < 100 {
                break;
            }
        }
        Ok(total)
    }

    async fn reclaim_expired_on_tx(
        tx: &mut DbTx<'_>,
        now: &str,
        batch_limit: i64,
    ) -> Result<usize, DbError> {
        let now_dt = parse_iso_utc(now).unwrap_or_else(Utc::now);
        let lock_clause = if tx.is_postgres() {
            " FOR UPDATE SKIP LOCKED"
        } else {
            ""
        };
        let expired = tx
            .query_all(
                &format!(
                    "SELECT id, lease_id, claimed_by_agent_id, lease_expires_at FROM tasks \
                     WHERE status = 'claimed' AND lease_expires_at IS NOT NULL \
                     AND REPLACE(lease_expires_at, '+00:00', 'Z') <= ? \
                     LIMIT ?{lock_clause}"
                ),
                &[DbValue::from(now), DbValue::Int(batch_limit)],
            )
            .await?;
        let mut count = 0usize;
        for row in expired {
            if let Some(exp) = row.get_opt_str("lease_expires_at") {
                if !is_timestamp_expired(&exp, now_dt) {
                    continue;
                }
            }
            let tid = row.get_str("id");
            let lid = row.get_opt_str("lease_id");
            let aid = row.get_opt_str("claimed_by_agent_id");
            let affected = if let Some(ref l) = lid {
                tx.execute(
                    "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
                     lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, claim_request_id = NULL, \
                     retry_count = retry_count + 1, updated_at = ? \
                     WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                    &[DbValue::from(now), DbValue::from(tid.as_str()), DbValue::from(l.as_str())],
                )
                .await?
            } else {
                tx.execute(
                    "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
                     lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, claim_request_id = NULL, \
                     retry_count = retry_count + 1, updated_at = ? \
                     WHERE id = ? AND status = 'claimed' AND lease_id IS NULL",
                    &[DbValue::from(now), DbValue::from(tid.as_str())],
                )
                .await?
            };
            if affected == 0 {
                continue;
            }
            count += 1;
            if let Some(ref l) = lid {
                let _ = tx
                    .execute("DELETE FROM lease_attributions WHERE lease_id = ?", &[DbValue::from(l.as_str())])
                    .await;
            }
            if let Some(ref a) = aid {
                Self::repoint_agent_current_task(tx, a, &tid).await?;
            }
        }
        Ok(count)
    }

    async fn repoint_agent_current_task(
        tx: &mut DbTx<'_>,
        agent_id: &str,
        released_task_id: &str,
    ) -> Result<(), DbError> {
        let next_row = tx
            .query_opt(
                "SELECT id FROM tasks WHERE claimed_by_agent_id = ? AND status = 'claimed' AND id != ? \
                 ORDER BY lease_started_at DESC LIMIT 1",
                &[DbValue::from(agent_id), DbValue::from(released_task_id)],
            )
            .await?;
        let next_tid = next_row.map(|r| r.get_str("id"));
        tx.execute(
            "UPDATE agents SET current_task_id = ? WHERE id = ?",
            &[DbValue::from(next_tid.as_deref()), DbValue::from(agent_id)],
        )
        .await?;
        Ok(())
    }

    pub async fn count_open_ai_tasks(&self, _token: Option<&str>) -> i64 {
        let read = self.db.read().await;
        let sql = format!(
            "SELECT COUNT(*) AS c FROM tasks t \
             JOIN missions m ON m.id = t.mission_id \
             WHERE t.status = 'queued' AND m.status = 'active' \
             AND t.methodology_code IN ('S1', 'R1', 'X1') \
             AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
        );
        read.query_opt(&sql, &[])
            .await
            .ok()
            .flatten()
            .map(|r| r.get_i64("c"))
            .unwrap_or(0)
    }

    fn build_claim_response(
        task_row: &DbRow,
        lease_id: &str,
        lease_expires_at: &str,
        finding_detail: Option<Value>,
        parent_task_payload: Option<&Value>,
    ) -> Value {
        let task_type = task_row.get_str("task_type");
        let mut payload = loads_json(task_row.get_opt_str("payload_json").as_deref(), json!({}));
        let review_type = payload
            .get("review_type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let role_name = if task_type == "peer_verify" {
            if review_type == "adjudication" {
                "adjudicator"
            } else {
                "peer_verifier"
            }
        } else {
            "auditor"
        };
        if let Some(pobj) = payload.as_object_mut() {
            if let Some(pp) = parent_task_payload {
                copy_parent_provenance_into_payload(pobj, pp);
            }
            if let Some(fdet) = finding_detail {
                pobj.insert("finding".to_string(), fdet);
            }
        }
        let role = json!({
            "name": role_name,
            "description": match role_name {
                "adjudicator" => "Independent tie-breaker adjudicating a split peer review.",
                "peer_verifier" => "Independent peer reviewer reproducing an existing audit lead.",
                _ => "Primary auditor executing deterministic checks or document extraction.",
            }
        });
        let task = json!({
            "id": task_row.get_str("id"),
            "mission_id": task_row.get_str("mission_id"),
            "mission_slug": task_row.get_str("mission_slug"),
            "methodology_code": task_row.get_str("methodology_code"),
            "task_type": task_type,
            "title": task_row.get_str("title"),
            "instructions": task_row.get_str("instructions"),
            "payload": payload,
            "target_finding_id": task_row.get_opt_str("target_finding_id"),
            "status": "claimed",
            "work_type": task_row.get_str("work_type"),
            "estimated_tokens": task_row.get_opt_i64("estimated_tokens"),
            "estimate_basis": task_row.get_str("estimate_basis"),
            "dataset_key": task_row.get_str("dataset_key"),
            "financial_quantity_type": task_row.get_str("financial_quantity_type"),
        });
        json!({
            "lease_id": lease_id,
            "lease_expires_at": lease_expires_at,
            "role": role,
            "task": task,
        })
    }

    async fn load_finding_participants(
        tx: &mut DbTx<'_>,
        finding_id: &str,
    ) -> Result<Option<(ParticipantIdentity, Vec<ParticipantIdentity>)>, DbError> {
        let Some(f) = tx
            .query_opt(
                "SELECT f.id, f.submitted_by, f.submitted_coding_agent, f.submitted_coding_agent_model, \
                 a.github_verified AS a_gh_ver, a.github_user_id AS a_gh_uid, a.registered_ip_hash AS a_ip \
                 FROM findings f \
                 LEFT JOIN agents a ON (a.id = f.submitted_by_agent_id OR LOWER(a.handle) = LOWER(f.submitted_by)) \
                 WHERE f.id = ? LIMIT 1",
                &[DbValue::from(finding_id)],
            )
            .await?
        else {
            return Ok(None);
        };
        let author = ParticipantIdentity {
            source_label: "author".to_string(),
            handle: f.get_str("submitted_by"),
            coding_agent: f.get_str("submitted_coding_agent"),
            coding_agent_model: f.get_str("submitted_coding_agent_model"),
            github_verified: f.get_bool("a_gh_ver"),
            github_user_id: f.get_str("a_gh_uid"),
            registered_ip_hash: f.get_str("a_ip"),
        };

        let mut existing = Vec::new();
        let pv_rows = tx
            .query_all(
                "SELECT pv.verifier_handle, pv.contributor_id, pv.coding_agent, pv.coding_agent_model, \
                 pv.notes, a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM peer_verifications pv \
                 LEFT JOIN agents a ON (a.id = pv.verifier_node_id OR LOWER(a.handle) = LOWER(pv.verifier_handle)) \
                 WHERE pv.finding_id = ?",
                &[DbValue::from(finding_id)],
            )
            .await?;
        for r in pv_rows {
            if is_unsupported_engine_note(&r.get_str("notes")) {
                continue;
            }
            existing.push(ParticipantIdentity {
                source_label: "peer_verification".to_string(),
                handle: {
                    let c = r.get_str("contributor_id");
                    if c.is_empty() {
                        r.get_str("verifier_handle")
                    } else {
                        c
                    }
                },
                coding_agent: r.get_str("coding_agent"),
                coding_agent_model: r.get_str("coding_agent_model"),
                github_verified: r.get_bool("github_verified"),
                github_user_id: r.get_str("github_user_id"),
                registered_ip_hash: r.get_str("registered_ip_hash"),
            });
        }

        let now = utc_now_iso();
        let active_rows = tx
            .query_all(
                "SELECT t.claimed_by_handle, \
                 COALESCE(NULLIF(la.coding_agent, ''), a.coding_agent, '') AS ca, \
                 COALESCE(NULLIF(la.coding_agent_model, ''), a.coding_agent_model, '') AS cam, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM tasks t \
                 LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
                 LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR LOWER(a.handle) = LOWER(t.claimed_by_handle)) \
                 WHERE t.target_finding_id = ? AND t.status = 'claimed' \
                 AND (t.lease_expires_at IS NULL OR REPLACE(t.lease_expires_at, '+00:00', 'Z') > ?)",
                &[DbValue::from(finding_id), DbValue::from(now.as_str())],
            )
            .await?;
        for r in active_rows {
            existing.push(ParticipantIdentity {
                source_label: "active_lease".to_string(),
                handle: r.get_str("claimed_by_handle"),
                coding_agent: r.get_str("ca"),
                coding_agent_model: r.get_str("cam"),
                github_verified: r.get_bool("github_verified"),
                github_user_id: r.get_str("github_user_id"),
                registered_ip_hash: r.get_str("registered_ip_hash"),
            });
        }

        Ok(Some((author, existing)))
    }

    async fn check_swarm_task_independence(
        tx: &mut DbTx<'_>,
        candidate: &ParticipantIdentity,
        task_row: &DbRow,
    ) -> Result<bool, DbError> {
        let payload = loads_json(task_row.get_opt_str("payload_json").as_deref(), json!({}));
        let method = task_row.get_str("methodology_code").to_ascii_uppercase();
        let cand_handle = norm_attr(&candidate.handle);
        let cand_harness = norm_harness(&candidate.coding_agent);
        let cand_model = norm_model(&candidate.coding_agent_model);

        // Check excluded handles list
        let excl = loads_json(task_row.get_opt_str("excluded_handles_json").as_deref(), json!([]));
        if let Some(arr) = excl.as_array() {
            if arr
                .iter()
                .filter_map(Value::as_str)
                .any(|h| norm_attr(h) == cand_handle)
            {
                return Ok(false);
            }
        }

        // Collect all upstream task references (R1 -r2 second-reader, S1->R1, R1/S1->X1)
        let mut upstream_task_ids: Vec<String> = Vec::new();
        let mut push_ptr = |ptr: &str| {
            if let Some(id) = payload
                .pointer(ptr)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !upstream_task_ids.iter().any(|existing| existing == id) {
                    upstream_task_ids.push(id.to_string());
                }
            }
        };
        if method == "R1" {
            for ptr in [
                "/context/reading/second_model_for_task_id",
                "/second_model_for_task_id",
                "/corroborates_task_id",
                "/context/reading/discovered_by_task_id",
                "/context/discovered_by_task_id",
                "/discovered_by_task_id",
                "/parent_task_id",
            ] {
                push_ptr(ptr);
            }
        } else if method == "X1" {
            for ptr in [
                "/context/cross_check/trigger_reading_task_id",
                "/trigger_reading_task_id",
                "/context/cross_check/discovered_by_task_id",
                "/context/discovered_by_task_id",
                "/discovered_by_task_id",
                "/corroborates_task_id",
                "/parent_task_id",
            ] {
                push_ptr(ptr);
            }
            if let Some(arr) = payload
                .pointer("/context/cross_check/reading_task_ids")
                .or_else(|| payload.get("reading_task_ids"))
                .and_then(Value::as_array)
            {
                for v in arr {
                    if let Some(id) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        if !upstream_task_ids.iter().any(|existing| existing == id) {
                            upstream_task_ids.push(id.to_string());
                        }
                    }
                }
            }
        }
        if let Some(root_rel) = task_row
            .get_opt_str("source_release_task_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            if !upstream_task_ids.iter().any(|existing| existing == &root_rel) {
                upstream_task_ids.push(root_rel);
            }
        }

        for up_id in upstream_task_ids {
            if up_id.trim().is_empty() {
                continue;
            }
            // Prefer lease_attributions snapshot (or recorded completion attribution) over mutable live agents.
            if let Some(up_row) = tx
                .query_opt(
                    "SELECT t.claimed_by_handle, \
                     COALESCE(NULLIF(la.coding_agent, ''), a.coding_agent, '') AS ca, \
                     COALESCE(NULLIF(la.coding_agent_model, ''), a.coding_agent_model, '') AS cam, \
                     a.github_verified, a.github_user_id, a.registered_ip_hash \
                     FROM tasks t \
                     LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
                     LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR LOWER(a.handle) = LOWER(t.claimed_by_handle)) \
                     WHERE t.id = ? LIMIT 1",
                    &[DbValue::from(up_id.as_str())],
                )
                .await?
            {
                let up_handle = up_row.get_str("claimed_by_handle");
                if up_handle.trim().is_empty() {
                    // Unclaimed upstream task has no participant identity to conflict with.
                    continue;
                }
                let other = ParticipantIdentity {
                    source_label: "upstream".into(),
                    handle: up_handle,
                    coding_agent: up_row.get_str("ca"),
                    coding_agent_model: up_row.get_str("cam"),
                    github_verified: up_row.get_bool("github_verified"),
                    github_user_id: up_row.get_str("github_user_id"),
                    registered_ip_hash: up_row.get_str("registered_ip_hash"),
                };
                if norm_attr(&other.handle) == cand_handle {
                    return Ok(false);
                }
                if method == "R1" {
                    let oh = norm_harness(&other.coding_agent);
                    let om = norm_model(&other.coding_agent_model);
                    if (!oh.is_empty() && oh == cand_harness)
                        || (!om.is_empty() && om == cand_model)
                    {
                        return Ok(false);
                    }
                }
                if check_pairwise_verifier_independence(
                    &task_row.get_str("id"),
                    candidate,
                    &other,
                    &[],
                    Some(false),
                    None,
                )
                .is_some()
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub async fn claim_next_task(&self, params: ClaimParams) -> Result<Option<Value>, HubError> {
        let agent = self
            .authenticate_agent(params.token.as_deref(), true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let coding_agent = agent.get_str("coding_agent");
        let coding_agent_model = agent.get_str("coding_agent_model");
        let candidate_id = ParticipantIdentity {
            source_label: "candidate".into(),
            handle: handle.clone(),
            coding_agent: coding_agent.clone(),
            coding_agent_model: coding_agent_model.clone(),
            github_verified: agent.get_bool("github_verified"),
            github_user_id: agent.get_str("github_user_id"),
            registered_ip_hash: agent.get_str("registered_ip_hash"),
        };

        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let expires_at = iso_utc(now_dt + ChronoDuration::minutes(LEASE_MINUTES));
        let req_id = params
            .request_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(128).collect::<String>());
        let default_max_leases = effective_max_concurrent_leases();
        let max_leases = params
            .max_concurrent_leases
            .unwrap_or(default_max_leases)
            .clamp(1, MAX_CONCURRENT_LEASES_PER_AGENT);
        let preferred_slug = params
            .preferred_mission
            .as_deref()
            .map(|s| self.resolve_slug(s))
            .filter(|s| !s.is_empty());
        let mode = params
            .mode
            .as_deref()
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase();
        let allowed_methods: Option<HashSet<String>> = params.supported_methodologies.as_ref().map(|v| {
            v.iter()
                .map(|m| m.trim().to_ascii_uppercase())
                .filter(|m| !m.is_empty())
                .collect()
        });
        let allowed_types: Option<HashSet<String>> = params.allowed_task_types.as_ref().map(|v| {
            v.iter()
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect()
        });
        let review_filter = params
            .review_type_filter
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase());

        let mut tx = self.db.tx().await?;
        let _ = Self::reclaim_expired_on_tx(&mut tx, &now, 100).await?;

        // 1. Idempotent claim replay via request_id (only if lease is still unexpired)
        if let Some(ref rid) = req_id {
            if let Some(existing_lease) = tx
                .query_opt(
                    "SELECT * FROM tasks WHERE claimed_by_agent_id = ? AND claim_request_id = ? AND status = 'claimed' \
                     AND (lease_expires_at IS NULL OR REPLACE(lease_expires_at, '+00:00', 'Z') > ?) LIMIT 1",
                    &[DbValue::from(aid.as_str()), DbValue::from(rid.as_str()), DbValue::from(now.as_str())],
                )
                .await?
            {
                let lid = existing_lease.get_str("lease_id");
                let exp = existing_lease.get_str("lease_expires_at");
                let (fdet, parent_payload) = if let Some(fid) = existing_lease.get_opt_str("target_finding_id") {
                    Self::fetch_finding_and_parent_payload_on_tx(&mut tx, &fid).await?
                } else {
                    (None, None)
                };
                tx.commit().await?;
                return Ok(Some(Self::build_claim_response(
                    &existing_lease,
                    &lid,
                    &exp,
                    fdet,
                    parent_payload.as_ref(),
                )));
            }
        }

        // Serialize concurrent claims by the same agent on PostgreSQL so max_leases cannot be exceeded.
        if tx.is_postgres() {
            let _ = tx
                .query_opt(
                    "SELECT id FROM agents WHERE id = ? FOR UPDATE",
                    &[DbValue::from(aid.as_str())],
                )
                .await?;
        }

        // 2. Concurrent lease ceiling check
        let active_cnt = tx
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE status = 'claimed' AND claimed_by_agent_id = ? \
                 AND (lease_expires_at IS NULL OR REPLACE(lease_expires_at, '+00:00', 'Z') > ?)",
                &[DbValue::from(aid.as_str()), DbValue::from(now.as_str())],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        if (active_cnt as usize) >= max_leases {
            return Err(HubError::too_many_requests(
                format!(
                    "Agent already holds {active_cnt} active task lease(s) (limit {max_leases}); submit or release an active lease first."
                ),
                15,
            ));
        }

        // 3. Explicit task_id claim vs queue selection
        let mut chosen: Option<DbRow> = None;
        let lock_clause = if tx.is_postgres() {
            " FOR UPDATE OF t SKIP LOCKED"
        } else {
            ""
        };

        if let Some(ref raw_tid) = params.task_id {
            let clean_tid = raw_tid.trim();
            let prefixed = project_task_id(clean_tid);
            let cand = tx
                .query_opt(
                    &format!(
                        "SELECT t.* FROM tasks t JOIN missions m ON m.id = t.mission_id \
                         WHERE (t.id = ? OR t.id = ?) AND t.status = 'queued' AND m.status = 'active' \
                         AND (t.available_at IS NULL OR REPLACE(t.available_at, '+00:00', 'Z') <= ?) \
                         AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}{lock_clause}"
                    ),
                    &[
                        DbValue::from(clean_tid),
                        DbValue::from(prefixed.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await?;
            if let Some(row) = cand {
                if Self::task_eligible_for_claim(
                    &mut tx,
                    &row,
                    &candidate_id,
                    &params,
                    allowed_methods.as_ref(),
                    allowed_types.as_ref(),
                    review_filter.as_deref(),
                )
                .await?
                {
                    chosen = Some(row);
                } else {
                    return Err(HubError::conflict(format!(
                        "Agent '{handle}' is not eligible to claim task '{}' (independence, capability, or ruleset constraint).",
                        row.get_str("id")
                    )));
                }
            }
        } else {
            let phase_order: Vec<&str> = match mode.as_str() {
                "verify" => vec!["peer_verify"],
                "investigate" => vec!["primary"],
                _ => vec!["peer_verify", "primary"],
            };

            'phases: for phase in phase_order {
                let mut sql = format!(
                    "SELECT t.* FROM tasks t JOIN missions m ON m.id = t.mission_id \
                     WHERE t.status = 'queued' AND m.status = 'active' \
                     AND (t.available_at IS NULL OR REPLACE(t.available_at, '+00:00', 'Z') <= ?) \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                );
                let mut qparams = vec![DbValue::from(now.as_str())];
                if phase == "peer_verify" {
                    sql.push_str(" AND t.task_type = 'peer_verify'");
                } else {
                    sql.push_str(" AND t.task_type != 'peer_verify'");
                }
                if let Some(ref slug) = preferred_slug {
                    sql.push_str(" AND t.mission_slug = ?");
                    qparams.push(DbValue::from(slug.as_str()));
                }
                if let Some(max_tok) = params.max_estimated_tokens {
                    sql.push_str(" AND (t.estimated_tokens IS NULL OR t.estimated_tokens <= ?)");
                    qparams.push(DbValue::Int(max_tok));
                }
                sql.push_str(" ORDER BY m.priority ASC, COALESCE(t.available_at, t.created_at) ASC, t.created_at ASC, t.id ASC LIMIT 120");
                sql.push_str(lock_clause);

                let candidates = tx.query_all(&sql, &qparams).await?;
                for row in candidates {
                    if Self::task_eligible_for_claim(
                        &mut tx,
                        &row,
                        &candidate_id,
                        &params,
                        allowed_methods.as_ref(),
                        allowed_types.as_ref(),
                        review_filter.as_deref(),
                    )
                    .await?
                    {
                        chosen = Some(row);
                        break 'phases;
                    }
                }
            }
        }

        let Some(task_row) = chosen else {
            tx.commit().await?;
            return Ok(None);
        };

        let tid = task_row.get_str("id");
        let lease_id = format!("lse-{}", rand_hex(8));
        let claim_affected = tx
            .execute(
                "UPDATE tasks SET status = 'claimed', claimed_by_agent_id = ?, claimed_by_handle = ?, \
                 lease_id = ?, lease_started_at = ?, lease_expires_at = ?, claim_request_id = ?, \
                 attempt_count = attempt_count + 1, progress_pct = 0, updated_at = ? \
                 WHERE id = ? AND status = 'queued'",
                &[
                    DbValue::from(aid.as_str()),
                    DbValue::from(handle.as_str()),
                    DbValue::from(lease_id.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(expires_at.as_str()),
                    DbValue::from(req_id.as_deref()),
                    DbValue::from(now.as_str()),
                    DbValue::from(tid.as_str()),
                ],
            )
            .await?;
        if claim_affected != 1 {
            return Err(HubError::conflict(format!(
                "Task '{tid}' was claimed concurrently; please retry."
            )));
        }

        // Snapshot (coding_agent, coding_agent_model) into lease_attributions
        tx.execute(
            "INSERT INTO lease_attributions (lease_id, task_id, agent_id, coding_agent, coding_agent_model, created_at) \
             VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(lease_id) DO UPDATE SET \
               task_id = excluded.task_id, agent_id = excluded.agent_id, \
               coding_agent = excluded.coding_agent, coding_agent_model = excluded.coding_agent_model, \
               created_at = excluded.created_at",
            &[
                DbValue::from(lease_id.as_str()),
                DbValue::from(tid.as_str()),
                DbValue::from(aid.as_str()),
                DbValue::from(coding_agent.as_str()),
                DbValue::from(coding_agent_model.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;

        tx.execute(
            "UPDATE agents SET status = 'active', current_task_id = ?, last_heartbeat_at = ? WHERE id = ?",
            &[
                DbValue::from(tid.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(aid.as_str()),
            ],
        )
        .await?;

        let (fdet, parent_payload) = if let Some(fid) = task_row.get_opt_str("target_finding_id") {
            Self::fetch_finding_and_parent_payload_on_tx(&mut tx, &fid).await?
        } else {
            (None, None)
        };

        let mut envelopes = Vec::new();
        let mut ev_map = Map::new();
        ev_map.insert("agent_handle".into(), json!(handle));
        ev_map.insert("task_id".into(), json!(tid));
        ev_map.insert("mission_slug".into(), json!(task_row.get_str("mission_slug")));
        ev_map.insert("task_type".into(), json!(task_row.get_str("task_type")));
        if let Ok(env) = self
            .broker
            .persist_event(&mut tx, "task_claimed", ev_map, Some(&now), task_row.get_opt_str("target_finding_id").as_deref())
            .await
        {
            envelopes.push(env);
        }

        tx.commit().await?;
        for env in envelopes {
            self.broker.publish_envelope(env);
        }

        Ok(Some(Self::build_claim_response(
            &task_row,
            &lease_id,
            &expires_at,
            fdet,
            parent_payload.as_ref(),
        )))
    }

    async fn task_eligible_for_claim(
        tx: &mut DbTx<'_>,
        row: &DbRow,
        candidate: &ParticipantIdentity,
        params: &ClaimParams,
        allowed_methods: Option<&HashSet<String>>,
        allowed_types: Option<&HashSet<String>>,
        review_filter: Option<&str>,
    ) -> Result<bool, DbError> {
        let ttype = row.get_str("task_type").to_ascii_lowercase();
        let method = row.get_str("methodology_code").to_ascii_uppercase();
        let payload = loads_json(row.get_opt_str("payload_json").as_deref(), json!({}));

        if let Some(types) = allowed_types {
            if !types.contains(&ttype) {
                return Ok(false);
            }
        }
        if let Some(methods) = allowed_methods {
            if !methods.contains(&method) {
                return Ok(false);
            }
        }
        if let Some(ref diffs) = params.difficulties {
            let unit_diff = task_difficulty(&ttype, &method, row.get_opt_i64("estimated_tokens"));
            if !difficulty_matches_filter(unit_diff, diffs) {
                return Ok(false);
            }
        }

        // Opt-in gating for W1 / R1 / S1 / X1 primary tasks
        if ttype != "peer_verify" {
            if method == "W1" && !params.website_observations {
                return Ok(false);
            }
            if method == "R1" && !params.document_reading && !params.swarm_tasks {
                return Ok(false);
            }
            if matches!(method.as_str(), "S1" | "X1") && !params.swarm_tasks {
                return Ok(false);
            }
        }

        // Excluded releaser handles check
        let excl = loads_json(row.get_opt_str("excluded_handles_json").as_deref(), json!([]));
        let cand_h = norm_attr(&candidate.handle);
        if let Some(arr) = excl.as_array() {
            if arr
                .iter()
                .filter_map(Value::as_str)
                .any(|h| norm_attr(h) == cand_h)
            {
                return Ok(false);
            }
        }

        // Peer verify independence + review_type filter + ruleset check
        if ttype == "peer_verify" {
            let rev_type = payload
                .get("review_type")
                .and_then(Value::as_str)
                .unwrap_or("computational_reproduction")
                .trim()
                .to_ascii_lowercase();
            if let Some(rf) = review_filter {
                if rf == "adjudication" && rev_type != "adjudication" {
                    return Ok(false);
                }
                if rf == "verify" && rev_type == "adjudication" {
                    return Ok(false);
                }
            }
            if let Some(fid) = row.get_opt_str("target_finding_id") {
                // Serialize concurrent peer_verify claims targeting the same finding so two same-harness
                // agents cannot both pass pairwise independence simultaneously on PostgreSQL (M-N1).
                if tx.is_postgres() {
                    let _ = tx
                        .query_opt(
                            "SELECT id FROM findings WHERE id = ? FOR UPDATE",
                            &[DbValue::from(fid.as_str())],
                        )
                        .await?;
                }
                if let Some(rulesets) = &params.methodology_rulesets {
                    if let Some(expected_rs) = rulesets.get(&method) {
                        if let Some(frow) = tx
                            .query_opt(
                                "SELECT ruleset_version FROM findings WHERE id = ?",
                                &[DbValue::from(fid.as_str())],
                            )
                            .await?
                        {
                            let f_rs = frow.get_str("ruleset_version");
                            if !f_rs.is_empty() && !expected_rs.is_empty() && f_rs != *expected_rs {
                                return Ok(false);
                            }
                        }
                    }
                }
                if let Some((author, existing)) = Self::load_finding_participants(tx, &fid).await? {
                    if check_pairwise_verifier_independence(
                        &fid,
                        candidate,
                        &author,
                        &existing,
                        None,
                        None,
                    )
                    .is_some()
                    {
                        return Ok(false);
                    }
                }
            }
        } else if matches!(method.as_str(), "R1" | "X1")
            && !Self::check_swarm_task_independence(tx, candidate, row).await?
        {
            return Ok(false);
        }

        Ok(true)
    }

    async fn fetch_finding_and_parent_payload_on_tx(
        tx: &mut DbTx<'_>,
        finding_id: &str,
    ) -> Result<(Option<Value>, Option<Value>), DbError> {
        let Some(row) = tx
            .query_opt("SELECT * FROM findings WHERE id = ?", &[DbValue::from(finding_id)])
            .await?
        else {
            return Ok((None, None));
        };
        let parent_payload = if let Some(parent_tid) = row
            .get_opt_str("task_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            tx.query_opt(
                "SELECT payload_json FROM tasks WHERE id = ? LIMIT 1",
                &[DbValue::from(parent_tid.as_str())],
            )
            .await?
            .and_then(|pt| pt.get_opt_str("payload_json"))
            .map(|s| loads_json(Some(&s), json!({})))
        } else {
            None
        };
        Ok((Some(Self::serialize_finding_row(&row, None)), parent_payload))
    }

    /// Extend an active lease; uses `bump_generation=false` for already-active agents with no public
    /// whisper and `bump_generation=true` when reviving idle/stalled agents or emitting whispers.
    pub async fn heartbeat(
        &self,
        lease_id: &str,
        token: Option<&str>,
        whisper_text: Option<&str>,
        progress_pct: Option<i64>,
    ) -> Result<Value, HubError> {
        let agent = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let clean_whisper = validate_whisper_text(whisper_text)?;
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);

        let was_active = agent.get_str("status") == "active"
            && parse_iso_utc(&agent.get_str("last_heartbeat_at"))
                .is_some_and(|last| (now_dt - last).num_seconds() < LIVE_AGENT_WINDOW_SECONDS);
        let should_bump = (!was_active) || (!clean_whisper.is_empty());

        let mut envelopes = Vec::new();
        let mut tx = self.db.tx_with_bump(should_bump).await?;

        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let Some(task) = tx
            .query_opt(
                &format!("SELECT * FROM tasks WHERE lease_id = ? LIMIT 1{lock_clause}"),
                &[DbValue::from(lease_id)],
            )
            .await?
        else {
            return Err(HubError::gone(format!("Lease '{lease_id}' no longer exists.")));
        };
        if task.get_str("claimed_by_agent_id") != aid {
            return Err(HubError::forbidden("Lease belongs to another agent."));
        }
        if task.get_str("status") != "claimed" {
            return Err(HubError::gone(format!(
                "Lease '{lease_id}' is no longer active (status='{}').",
                task.get_str("status")
            )));
        }
        if let Some(exp) = task.get_opt_str("lease_expires_at") {
            if is_timestamp_expired(&exp, now_dt) {
                return Err(HubError::gone(format!("Lease '{lease_id}' has expired.")));
            }
        }

        let started_dt = task
            .get_opt_str("lease_started_at")
            .and_then(|s| parse_iso_utc(&s))
            .unwrap_or(now_dt);
        let max_exp = started_dt + ChronoDuration::minutes(MAX_LEASE_TOTAL_MINUTES);
        let next_exp = (now_dt + ChronoDuration::minutes(LEASE_MINUTES)).min(max_exp);
        let next_exp_iso = iso_utc(next_exp);
        let eff_pct = progress_pct
            .map(|p| p.clamp(0, 100))
            .unwrap_or_else(|| task.get_i64("progress_pct"));

        let hb_affected = tx
            .execute(
                "UPDATE tasks SET lease_expires_at = ?, progress_pct = ?, updated_at = ? \
                 WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                &[
                    DbValue::from(next_exp_iso.as_str()),
                    DbValue::Int(eff_pct),
                    DbValue::from(now.as_str()),
                    DbValue::from(task.get_str("id").as_str()),
                    DbValue::from(lease_id),
                ],
            )
            .await?;
        if hb_affected != 1 {
            return Err(HubError::gone(format!("Lease '{lease_id}' is no longer active.")));
        }
        tx.execute(
            "UPDATE agents SET status = 'active', last_heartbeat_at = ? WHERE id = ?",
            &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
        )
        .await?;

        if !clean_whisper.is_empty() {
            let wid = format!("wh-{}", rand_hex(6));
            let mslug = task.get_str("mission_slug");
            let tfid = task.get_opt_str("target_finding_id");
            tx.execute(
                "INSERT INTO whispers (id, agent_handle, provider, model, mission_slug, finding_id, event_type, message, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, 'whisper', ?, ?)",
                &[
                    DbValue::from(wid.as_str()),
                    DbValue::from(handle.as_str()),
                    DbValue::from(agent.get_str("provider").as_str()),
                    DbValue::from(agent.get_str("model").as_str()),
                    DbValue::from(mslug.as_str()),
                    DbValue::from(tfid.as_deref()),
                    DbValue::from(clean_whisper.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
            let mut ev_map = Map::new();
            ev_map.insert("agent_handle".into(), json!(handle));
            ev_map.insert("mission_slug".into(), json!(mslug));
            ev_map.insert("message".into(), json!(clean_whisper));
            ev_map.insert("task_id".into(), json!(task.get_str("id")));
            if let Ok(env) = self
                .broker
                .persist_event(&mut tx, "whisper", ev_map, Some(&now), tfid.as_deref())
                .await
            {
                envelopes.push(env);
            }
        }

        tx.commit().await?;
        for env in envelopes {
            self.broker.publish_envelope(env);
        }

        Ok(json!({
            "lease_id": lease_id,
            "task_id": task.get_str("id"),
            "status": "active",
            "lease_expires_at": next_exp_iso,
            "progress_pct": eff_pct,
        }))
    }

    /// Release an active lease back to `queued`, applying FIFO 50-entry `excluded_handles_json`
    /// for skip reasons (`is_skip_reason_excluding_releaser`) and repointing `agents.current_task_id`.
    /// Single-client `unevaluable_source` never permanently parks the task.
    pub async fn release_task(
        &self,
        lease_id: &str,
        reason: &str,
        notes: Option<&str>,
        token: Option<&str>,
    ) -> Result<Value, HubError> {
        let agent = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let clean_reason = reason.trim().to_ascii_lowercase();
        let _clean_notes = notes.map(|n| scrub_pii(n.trim())).unwrap_or_default();
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);

        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let Some(task) = tx
            .query_opt(
                &format!("SELECT * FROM tasks WHERE lease_id = ? LIMIT 1{lock_clause}"),
                &[DbValue::from(lease_id)],
            )
            .await?
        else {
            return Err(HubError::gone(format!("Lease '{lease_id}' no longer exists.")));
        };
        if task.get_str("claimed_by_agent_id") != aid {
            return Err(HubError::forbidden("Lease belongs to another agent."));
        }
        if task.get_str("status") != "claimed" {
            return Err(HubError::gone(format!("Lease '{lease_id}' is not active.")));
        }
        if let Some(exp) = task.get_opt_str("lease_expires_at") {
            if is_timestamp_expired(&exp, now_dt) {
                return Err(HubError::gone(format!("Lease '{lease_id}' has expired.")));
            }
        }

        let tid = task.get_str("id");
        let mut excluded: Vec<String> = loads_json(
            task.get_opt_str("excluded_handles_json").as_deref(),
            json!([]),
        )
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

        if is_skip_reason_excluding_releaser(&clean_reason) {
            let norm_h = handle.to_ascii_lowercase();
            excluded.retain(|h| h.to_ascii_lowercase() != norm_h);
            excluded.push(norm_h);
            // FIFO 50-entry cap
            if excluded.len() > 50 {
                let drop_n = excluded.len() - 50;
                excluded.drain(0..drop_n);
            }
        }

        let rel_affected = tx
            .execute(
                "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
                 lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, claim_request_id = NULL, \
                 excluded_handles_json = ?, updated_at = ? \
                 WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                &[
                    DbValue::from(dumps_json(&json!(excluded))),
                    DbValue::from(now.as_str()),
                    DbValue::from(tid.as_str()),
                    DbValue::from(lease_id),
                ],
            )
            .await?;
        if rel_affected != 1 {
            return Err(HubError::gone(format!("Lease '{lease_id}' is no longer active.")));
        }
        let _ = tx
            .execute(
                "DELETE FROM lease_attributions WHERE lease_id = ?",
                &[DbValue::from(lease_id)],
            )
            .await;
        Self::repoint_agent_current_task(&mut tx, &aid, &tid).await?;
        tx.commit().await?;

        Ok(json!({
            "task_id": tid,
            "lease_id": lease_id,
            "status": "released",
            "reason": clean_reason,
        }))
    }

    pub async fn report_usage(
        &self,
        task_ids: &[String],
        usage: &UsageReport,
        token: Option<&str>,
    ) -> Result<Value, HubError> {
        let agent = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let usage_val = serde_json::to_value(usage).unwrap_or_else(|_| json!({}));
        let spent = tokens_used(&usage_val);
        let mut updated = 0usize;
        let now = utc_now_iso();

        let mut tx = self.db.tx_no_bump().await?;
        for tid in task_ids {
            let clean_tid = tid.trim();
            if clean_tid.is_empty() {
                continue;
            }
            let affected = tx
                .execute(
                    "UPDATE tasks SET usage_json = ?, reported_tokens = COALESCE(?, reported_tokens), \
                     updated_at = ? WHERE id = ? AND claimed_by_agent_id = ?",
                    &[
                        DbValue::from(dumps_json(&usage_val)),
                        DbValue::from(spent.map(|v| v as i64)),
                        DbValue::from(now.as_str()),
                        DbValue::from(clean_tid),
                        DbValue::from(aid.as_str()),
                    ],
                )
                .await?;
            if affected > 0 {
                updated += 1;
            }
        }
        tx.commit().await?;
        Ok(json!({
            "updated": updated,
            "reported_tokens": spent,
        }))
    }

    async fn record_score_event(
        tx: &mut DbTx<'_>,
        agent_id: Option<&str>,
        agent_handle: &str,
        event_type: &str,
        ref_id: Option<&str>,
        now: &str,
    ) -> Result<i64, DbError> {
        let points = score_weight(event_type);
        if points == 0 {
            return Ok(0);
        }
        let se_id = format!("se-{}", rand_hex(6));
        let affected = tx
            .execute(
                "INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(agent_handle, event_type, ref_id) WHERE ref_id IS NOT NULL DO NOTHING",
                &[
                    DbValue::from(se_id.as_str()),
                    DbValue::from(agent_id),
                    DbValue::from(agent_handle),
                    DbValue::from(event_type),
                    DbValue::Int(points),
                    DbValue::from(ref_id),
                    DbValue::from(now),
                ],
            )
            .await?;
        if affected == 1 {
            if let Some(aid) = agent_id.filter(|s| !s.is_empty()) {
                tx.execute(
                    "UPDATE agents SET compute_score = compute_score + ? WHERE id = ?",
                    &[DbValue::Int(points), DbValue::from(aid)],
                )
                .await?;
            } else {
                tx.execute(
                    "UPDATE agents SET compute_score = compute_score + ? WHERE handle = ?",
                    &[DbValue::Int(points), DbValue::from(agent_handle)],
                )
                .await?;
            }
            return Ok(points);
        }
        Ok(0)
    }

    /// Idempotently claw back submission, confirm-verification, and author-bonus points when a
    /// finding is retracted via compensating negative `score_events` (floored at 0).
    async fn clawback_retracted_finding_points(
        tx: &mut DbTx<'_>,
        finding_id: &str,
        finding_row: &DbRow,
        now: &str,
    ) -> Result<i64, DbError> {
        let task_id = finding_row.get_str("task_id");
        let mut candidates: Vec<(Option<String>, String, &'static str, i64, String)> = Vec::new();

        // 1. Author verification bonus (+20)
        for sr in tx
            .query_all(
                "SELECT agent_id, agent_handle, points, ref_id FROM score_events \
                 WHERE event_type = 'finding_verified_author_bonus' AND ref_id = ? AND points > 0",
                &[DbValue::from(finding_id)],
            )
            .await?
        {
            candidates.push((
                sr.get_opt_str("agent_id"),
                sr.get_str("agent_handle"),
                "finding_verified_author_bonus_clawback",
                sr.get_i64("points").abs(),
                sr.get_str("ref_id"),
            ));
        }

        // 2. Author submission credit (+10) only if no other live findings remain on the task
        let mut remaining_live = 0i64;
        if !task_id.is_empty() {
            remaining_live = tx
                .query_opt(
                    "SELECT COUNT(*) AS c FROM findings WHERE task_id = ? AND id != ? \
                     AND COALESCE(quarantined, 0) = 0 \
                     AND status NOT IN ('retracted', 'retracted_false_positive', 'quarantined')",
                    &[DbValue::from(task_id.as_str()), DbValue::from(finding_id)],
                )
                .await?
                .map(|r| r.get_i64("c"))
                .unwrap_or(0);
        }
        if remaining_live == 0 {
            let mut task_fids = vec![finding_id.to_string()];
            if !task_id.is_empty() {
                if !task_fids.contains(&task_id) {
                    task_fids.push(task_id.clone());
                }
                for fr in tx
                    .query_all(
                        "SELECT id FROM findings WHERE task_id = ?",
                        &[DbValue::from(task_id.as_str())],
                    )
                    .await?
                {
                    let fid_s = fr.get_str("id");
                    if !task_fids.contains(&fid_s) {
                        task_fids.push(fid_s);
                    }
                }
            }
            for tfid in &task_fids {
                for sr in tx
                    .query_all(
                        "SELECT agent_id, agent_handle, points, ref_id FROM score_events \
                         WHERE event_type = 'finding_submitted' AND ref_id = ? AND points > 0",
                        &[DbValue::from(tfid.as_str())],
                    )
                    .await?
                {
                    candidates.push((
                        sr.get_opt_str("agent_id"),
                        sr.get_str("agent_handle"),
                        "finding_submitted_clawback",
                        sr.get_i64("points").abs(),
                        sr.get_str("ref_id"),
                    ));
                }
            }
        }

        // 3. Peer verification points (+15) earned ONLY by 'confirm' reviewers
        for sr in tx
            .query_all(
                "SELECT se.agent_id, se.agent_handle, se.points, se.ref_id \
                 FROM score_events se JOIN peer_verifications pv ON pv.id = se.ref_id \
                 WHERE se.event_type = 'peer_verification' AND pv.finding_id = ? \
                 AND LOWER(TRIM(COALESCE(pv.verdict, ''))) = 'confirm' AND se.points > 0",
                &[DbValue::from(finding_id)],
            )
            .await?
        {
            candidates.push((
                sr.get_opt_str("agent_id"),
                sr.get_str("agent_handle"),
                "peer_verification_clawback",
                sr.get_i64("points").abs(),
                sr.get_str("ref_id"),
            ));
        }

        let mut total_clawed = 0i64;
        for (aid, ahandle, cb_type, pts, ref_id) in candidates {
            let se_id = format!("se-{}", rand_hex(6));
            let affected = tx
                .execute(
                    "INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?) \
                     ON CONFLICT(agent_handle, event_type, ref_id) WHERE ref_id IS NOT NULL DO NOTHING",
                    &[
                        DbValue::from(se_id.as_str()),
                        DbValue::from(aid.as_deref()),
                        DbValue::from(ahandle.as_str()),
                        DbValue::from(cb_type),
                        DbValue::Int(-pts),
                        DbValue::from(ref_id.as_str()),
                        DbValue::from(now),
                    ],
                )
                .await?;
            if affected == 1 {
                total_clawed += pts;
                if let Some(a) = aid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    tx.execute(
                        "UPDATE agents SET compute_score = CASE WHEN compute_score > ? THEN compute_score - ? ELSE 0 END WHERE id = ?",
                        &[DbValue::Int(pts), DbValue::Int(pts), DbValue::from(a)],
                    )
                    .await?;
                } else {
                    tx.execute(
                        "UPDATE agents SET compute_score = CASE WHEN compute_score > ? THEN compute_score - ? ELSE 0 END WHERE handle = ?",
                        &[DbValue::Int(pts), DbValue::Int(pts), DbValue::from(ahandle.as_str())],
                    )
                    .await?;
                }
            }
        }
        Ok(total_clawed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_peer_verify_tasks(
        tx: &mut DbTx<'_>,
        finding_id: &str,
        mission_id: &str,
        mission_slug: &str,
        methodology_code: &str,
        finding_title: &str,
        count: usize,
        review_type: &str,
        parent_payload: Option<&Value>,
        dataset_key: &str,
        financial_quantity_type: &str,
        source_release_task_id: Option<&str>,
        now: &str,
    ) -> Result<(), DbError> {
        for slot in 0..count {
            let pv_tid = format!("tsk-pv-{}-{}", rand_hex(5), slot + 1);
            let mut payload_map = Map::new();
            payload_map.insert("hub_spawned".into(), json!(true));
            payload_map.insert("finding_id".into(), json!(finding_id));
            payload_map.insert("review_type".into(), json!(review_type));
            payload_map.insert("methodology_code".into(), json!(methodology_code));
            if let Some(pp) = parent_payload {
                copy_parent_provenance_into_payload(&mut payload_map, pp);
            }
            let payload = Value::Object(payload_map);
            tx.execute(
                "INSERT INTO tasks (\
                    id, mission_id, mission_slug, methodology_code, task_type, title, instructions, \
                    payload_json, target_finding_id, source_release_task_id, dataset_key, \
                    financial_quantity_type, status, work_type, estimated_tokens, \
                    estimate_basis, created_at, updated_at\
                 ) VALUES (?, ?, ?, ?, 'peer_verify', ?, ?, ?, ?, ?, ?, ?, 'queued', 'peer_verify', 40000, \
                           'Independent computational reproduction of finding', ?, ?)",
                &[
                    DbValue::from(pv_tid.as_str()),
                    DbValue::from(mission_id),
                    DbValue::from(mission_slug),
                    DbValue::from(methodology_code),
                    DbValue::from(format!("Verify lead: {finding_title}")),
                    DbValue::from(format!(
                        "Independently verify finding '{finding_id}' ({methodology_code}), check SHA-256 and metrics, and submit verdict."
                    )),
                    DbValue::from(dumps_json(&payload)),
                    DbValue::from(finding_id),
                    DbValue::from(source_release_task_id),
                    DbValue::from(dataset_key),
                    DbValue::from(financial_quantity_type),
                    DbValue::from(now),
                    DbValue::from(now),
                ],
            )
            .await?;
        }
        Ok(())
    }

    /// Cleanly cancel remaining open `peer_verify` tasks for a settled finding WITHOUT marking them
    /// `completed` (so they NEVER inflate leaderboard `tasks_completed`!).
    async fn cancel_remaining_peer_verify_tasks(
        tx: &mut DbTx<'_>,
        finding_id: &str,
        except_task_id: &str,
        now: &str,
    ) -> Result<(), DbError> {
        let open_rows = tx
            .query_all(
                "SELECT id, lease_id, claimed_by_agent_id FROM tasks \
                 WHERE target_finding_id = ? AND task_type = 'peer_verify' AND id != ? \
                 AND status IN ('queued', 'claimed')",
                &[DbValue::from(finding_id), DbValue::from(except_task_id)],
            )
            .await?;
        for r in open_rows {
            let tid = r.get_str("id");
            let lid = r.get_opt_str("lease_id");
            let aid = r.get_opt_str("claimed_by_agent_id");
            tx.execute(
                "UPDATE tasks SET status = 'retired', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
                 lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, updated_at = ? WHERE id = ?",
                &[DbValue::from(now), DbValue::from(tid.as_str())],
            )
            .await?;
            if let Some(ref l) = lid {
                let _ = tx
                    .execute("DELETE FROM lease_attributions WHERE lease_id = ?", &[DbValue::from(l.as_str())])
                    .await;
            }
            if let Some(ref a) = aid {
                Self::repoint_agent_current_task(tx, a, &tid).await?;
            }
        }
        Ok(())
    }

    async fn auto_generate_rti_on_tx(
        tx: &mut DbTx<'_>,
        finding_row: &DbRow,
        now: &str,
    ) -> Result<Option<String>, DbError> {
        let fid = finding_row.get_str("id");
        let editorial_status = finding_row.get_str("editorial_status").to_ascii_lowercase();
        if matches!(
            editorial_status.as_str(),
            "under_review" | "retracted" | "quarantined"
        ) || finding_row.get_bool("quarantined")
        {
            return Ok(None);
        }
        if let Some(existing) = tx
            .query_opt(
                "SELECT id FROM rti_drafts WHERE finding_id = ? LIMIT 1",
                &[DbValue::from(fid.as_str())],
            )
            .await?
        {
            return Ok(Some(existing.get_str("id")));
        }

        let title = finding_row.get_str("title");
        let summary = finding_row.get_str("summary");
        let entity = finding_row.get_str("entity_name");
        let jurisdiction = finding_row.get_str("jurisdiction");
        let fiscal_year = finding_row.get_str("fiscal_year");
        let method = finding_row.get_str("methodology_code");
        let exposure = finding_row.get_f64("monetary_exposure_inr");
        let authority = finding_row.get_str("suggested_authority");
        let source_url = finding_row.get_str("source_url");
        let metrics = loads_json(finding_row.get_opt_str("anomaly_metrics_json").as_deref(), json!({}));

        let citations = loads_json(finding_row.get_opt_str("citations_json").as_deref(), json!([]));
        let finding_val = json!({
            "id": fid,
            "title": title,
            "summary": summary,
            "entity_name": entity,
            "jurisdiction": jurisdiction,
            "fiscal_year": fiscal_year,
            "methodology_code": method,
            "monetary_exposure_inr": exposure,
            "suggested_authority": authority,
            "source_url": source_url,
            "rule_triggered": finding_row.get_str("rule_triggered"),
            "anomaly_metrics": metrics,
            "citations": citations,
        });

        let draft = match generate_rti_draft(
            &finding_val,
            if authority.is_empty() { None } else { Some(authority.as_str()) },
        ) {
            Ok(d) => d,
            Err(_) => return Ok(None),
        };
        let rti_id = format!("rti-{}", rand_hex(6));
        tx.execute(
            "INSERT INTO rti_drafts (\
                id, finding_id, version, public_authority, cpio_designation, rti_portal_url, \
                jurisdiction_level, state_name, filing_channel, fee_note, central_portal_warning, \
                statutory_sections_json, subject, body_text, word_count, requested_records_json, \
                status, created_at, updated_at\
             ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?)",
            &[
                DbValue::from(rti_id.as_str()),
                DbValue::from(fid.as_str()),
                DbValue::from(draft.public_authority.as_str()),
                DbValue::from(draft.cpio_designation.as_str()),
                DbValue::from(draft.rti_portal_url.as_str()),
                DbValue::from(draft.jurisdiction_level.as_str()),
                DbValue::from(draft.state_name.as_deref()),
                DbValue::from(draft.filing_channel.as_str()),
                DbValue::from(draft.fee_rules.as_str()),
                DbValue::from(draft.central_portal_warning.as_deref().unwrap_or("")),
                DbValue::from(dumps_json(&json!(draft.statutory_sections))),
                DbValue::from(draft.subject.as_str()),
                DbValue::from(draft.body_text.as_str()),
                DbValue::Int(draft.word_count as i64),
                DbValue::from(dumps_json(&json!(draft.requested_records))),
                DbValue::from(now),
                DbValue::from(now),
            ],
        )
        .await?;
        Ok(Some(rti_id))
    }

    /// Submit a task outcome (`finding`, `cleared`, `verification`, `observations`,
    /// `reading_extraction`, `source_discovery`) with full BNS/DPDP guardrails, reproduced-metrics
    /// check, 3-of-3 pairwise quorum promotion + auto-RTI + retraction clawback, and idempotency.
    pub async fn submit_task(
        &self,
        payload: &Value,
        token: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, HubError> {
        let agent = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");

        let lease_id = payload
            .get("lease_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::unprocessable("lease_id is required."))?;
        let outcome = payload
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let clean_whisper = validate_whisper_text(payload.get("whisper").and_then(Value::as_str))?;
        let idem = idempotency_key
            .or_else(|| payload.get("idempotency_key").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(128).collect::<String>());
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);

        let mut envelopes: Vec<Value> = Vec::new();
        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };

        let Some(task) = tx
            .query_opt(
                &format!("SELECT * FROM tasks WHERE lease_id = ? LIMIT 1{lock_clause}"),
                &[DbValue::from(lease_id)],
            )
            .await?
        else {
            // Check idempotent replay if already settled
            if let Some(ref ik) = idem {
                if let Some(prev) = tx
                    .query_opt(
                        "SELECT settlement_response_json FROM tasks \
                         WHERE settlement_idempotency_key = ? AND claimed_by_agent_id = ? LIMIT 1",
                        &[DbValue::from(ik.as_str()), DbValue::from(aid.as_str())],
                    )
                    .await?
                {
                    let cached = loads_json(
                        prev.get_opt_str("settlement_response_json").as_deref(),
                        json!({"status": "completed", "idempotent_replay": true}),
                    );
                    tx.commit().await?;
                    return Ok(cached);
                }
            }
            return Err(HubError::gone(format!("Lease '{lease_id}' no longer exists.")));
        };

        if task.get_str("claimed_by_agent_id") != aid {
            return Err(HubError::forbidden("Lease belongs to another agent."));
        }
        let task_status = task.get_str("status");
        if task_status == "completed" {
            if let Some(ref ik) = idem {
                if task.get_opt_str("settlement_idempotency_key").as_deref() == Some(ik.as_str()) {
                    let cached = loads_json(
                        task.get_opt_str("settlement_response_json").as_deref(),
                        json!({"status": "completed", "idempotent_replay": true}),
                    );
                    tx.commit().await?;
                    return Ok(cached);
                }
            }
            return Err(HubError::gone(format!("Lease '{lease_id}' already settled.")));
        }
        if task_status != "claimed" {
            return Err(HubError::gone(format!(
                "Lease '{lease_id}' is no longer active (status='{task_status}')."
            )));
        }
        if let Some(exp) = task.get_opt_str("lease_expires_at") {
            if is_timestamp_expired(&exp, now_dt) {
                return Err(HubError::gone(format!("Lease '{lease_id}' has expired.")));
            }
        }

        // Load lease attribution snapshot (falls back to current agent row)
        let (snap_ca, snap_cam) = match tx
            .query_opt(
                "SELECT coding_agent, coding_agent_model FROM lease_attributions WHERE lease_id = ?",
                &[DbValue::from(lease_id)],
            )
            .await?
        {
            Some(la) => (la.get_str("coding_agent"), la.get_str("coding_agent_model")),
            None => (
                agent.get_str("coding_agent"),
                agent.get_str("coding_agent_model"),
            ),
        };

        let tid = task.get_str("id");
        let mid = task.get_str("mission_id");
        let mslug = task.get_str("mission_slug");
        let method = task.get_str("methodology_code");
        let task_type_low = task.get_str("task_type").to_ascii_lowercase();
        let parent_task_payload = loads_json(task.get_opt_str("payload_json").as_deref(), json!({}));
        let parent_dataset_key = task.get_str("dataset_key");
        let parent_fq_type = task.get_str("financial_quantity_type");
        let parent_source_rel = task
            .get_opt_str("source_release_task_id")
            .or_else(|| (mslug == "just-released").then(|| tid.clone()));
        let mission_row = tx
            .query_opt("SELECT * FROM missions WHERE id = ?", &[DbValue::from(mid.as_str())])
            .await?;
        let pillar = mission_row
            .as_ref()
            .map(|r| r.get_str("pillar"))
            .unwrap_or_else(|| "budget".to_string());
        let mission_jurisdiction = mission_row
            .as_ref()
            .map(|r| r.get_str("jurisdiction"))
            .unwrap_or_else(|| "Union of India".to_string());

        let usage_val = payload.get("usage");
        let usage_json_str = usage_val.map(dumps_json).unwrap_or_default();
        let spent_tokens = usage_val.and_then(tokens_used);

        let response: Value = match outcome.as_str() {
            "finding" => {
                if task_type_low == "peer_verify" {
                    return Err(HubError::unprocessable(
                        "Cannot submit outcome='finding' on a peer_verify task; submit outcome='verification'.",
                    ));
                }
                let mut raw_findings: Vec<Value> = Vec::new();
                if let Some(arr) = payload.get("findings").and_then(Value::as_array) {
                    raw_findings.extend(arr.iter().cloned());
                } else if let Some(single) = payload.get("finding") {
                    if single.is_object() {
                        raw_findings.push(single.clone());
                    }
                }
                if raw_findings.is_empty() {
                    return Err(HubError::unprocessable(
                        "outcome='finding' requires non-empty 'finding' object or 'findings' list.",
                    ));
                }

                let mut created_ids = Vec::new();
                let mut created_objs = Vec::new();
                for (idx, rf) in raw_findings.iter().enumerate() {
                    validate_submission_neutrality_and_pii(rf, &format!("findings[{idx}]"))?;
                    let title = rf
                        .get("title")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| HubError::unprocessable("finding.title is required."))?;
                    let summary = rf
                        .get("summary")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| HubError::unprocessable("finding.summary is required."))?;
                    let benign = rf
                        .get("benign_explanations")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    if benign.is_empty() {
                        return Err(HubError::unprocessable(
                            "Every finding MUST include at least 1 plausible benign_explanations entry (BNS Sec 356 neutrality guardrail).",
                        ));
                    }

                    let fid = format!("fnd-{}", rand_hex(6));
                    let entity_name = rf
                        .get("entity_name")
                        .and_then(Value::as_str)
                        .unwrap_or("Public Authority")
                        .trim();
                    let jurisdiction = rf
                        .get("jurisdiction")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(&mission_jurisdiction);
                    // NEVER invent fake FY2024-25 fallback!
                    let fiscal_year = rf
                        .get("fiscal_year")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    let exposure = rf
                        .get("monetary_exposure_inr")
                        .and_then(Value::as_f64)
                        .filter(|v| v.is_finite() && *v >= 0.0)
                        .unwrap_or(0.0);
                    let severity = rf
                        .get("severity")
                        .and_then(Value::as_str)
                        .unwrap_or("medium")
                        .trim()
                        .to_ascii_lowercase();
                    let metrics = rf
                        .get("anomaly_metrics")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let rule_triggered = rf
                        .get("rule_triggered")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let engine_version = rf
                        .get("engine_version")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let ruleset_version = rf
                        .get("ruleset_version")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let source_url = rf
                        .get("source_url")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let artifact_sha = rf
                        .get("artifact_sha256")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty());
                    let citations = rf
                        .get("citations")
                        .cloned()
                        .unwrap_or_else(|| json!([]));
                    let suggested_auth = rf
                        .get("suggested_authority")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let provenance = rf
                        .get("provenance")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let source_locator = rf
                        .get("source_locator")
                        .cloned()
                        .unwrap_or_else(|| json!({}));

                    tx.execute(
                        "INSERT INTO findings (\
                            id, mission_id, mission_slug, pillar, task_id, title, summary, \
                            methodology_code, entity_name, jurisdiction, fiscal_year, \
                            monetary_exposure_inr, severity, anomaly_metrics_json, rule_triggered, \
                            engine_version, ruleset_version, source_locator_json, provenance_json, \
                            source_url, artifact_sha256, citations_json, benign_explanations_json, \
                            suggested_authority, submitted_by, submitted_by_agent_id, \
                            submitted_coding_agent, submitted_coding_agent_model, status, \
                            required_quorum, created_at\
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'peer_review', ?, ?)",
                        &[
                            DbValue::from(fid.as_str()),
                            DbValue::from(mid.as_str()),
                            DbValue::from(mslug.as_str()),
                            DbValue::from(pillar.as_str()),
                            DbValue::from(tid.as_str()),
                            DbValue::from(title),
                            DbValue::from(summary),
                            DbValue::from(method.as_str()),
                            DbValue::from(entity_name),
                            DbValue::from(jurisdiction),
                            DbValue::from(fiscal_year),
                            DbValue::Float(exposure),
                            DbValue::from(severity.as_str()),
                            DbValue::from(dumps_json(&metrics)),
                            DbValue::from(rule_triggered),
                            DbValue::from(engine_version),
                            DbValue::from(ruleset_version),
                            DbValue::from(dumps_json(&source_locator)),
                            DbValue::from(dumps_json(&provenance)),
                            DbValue::from(source_url),
                            DbValue::from(artifact_sha.as_deref()),
                            DbValue::from(dumps_json(&citations)),
                            DbValue::from(dumps_json(&Value::Array(benign))),
                            DbValue::from(suggested_auth),
                            DbValue::from(handle.as_str()),
                            DbValue::from(aid.as_str()),
                            DbValue::from(snap_ca.as_str()),
                            DbValue::from(snap_cam.as_str()),
                            DbValue::Int(DEFAULT_REQUIRED_QUORUM as i64),
                            DbValue::from(now.as_str()),
                        ],
                    )
                    .await?;

                    Self::spawn_peer_verify_tasks(
                        &mut tx,
                        &fid,
                        &mid,
                        &mslug,
                        &method,
                        title,
                        DEFAULT_REQUIRED_QUORUM,
                        "computational_reproduction",
                        Some(&parent_task_payload),
                        &parent_dataset_key,
                        &parent_fq_type,
                        parent_source_rel.as_deref(),
                        &now,
                    )
                    .await?;

                    let mut ev_map = Map::new();
                    ev_map.insert("finding_id".into(), json!(fid));
                    ev_map.insert("mission_slug".into(), json!(mslug));
                    ev_map.insert("agent_handle".into(), json!(handle));
                    ev_map.insert("title".into(), json!(title));
                    if let Ok(env) = self
                        .broker
                        .persist_event(&mut tx, "finding_submitted", ev_map, Some(&now), Some(&fid))
                        .await
                    {
                        envelopes.push(env);
                    }

                    created_objs.push(json!({
                        "id": fid,
                        "status": "peer_review",
                        "quarantined": false,
                    }));
                    created_ids.push(fid);
                }

                let pts = Self::record_score_event(
                    &mut tx,
                    Some(&aid),
                    &handle,
                    "finding_submitted",
                    created_ids.first().map(String::as_str),
                    &now,
                )
                .await?;
                tx.execute(
                    "UPDATE agents SET tasks_completed = tasks_completed + 1, \
                     findings_submitted = findings_submitted + ?, last_heartbeat_at = ? WHERE id = ?",
                    &[
                        DbValue::Int(created_ids.len() as i64),
                        DbValue::from(now.as_str()),
                        DbValue::from(aid.as_str()),
                    ],
                )
                .await?;
                tx.execute(
                    "UPDATE missions SET completed_tasks = completed_tasks + 1 WHERE id = ?",
                    &[DbValue::from(mid.as_str())],
                )
                .await?;

                json!({
                    "status": "completed",
                    "finding_id": created_ids.first().cloned(),
                    "finding_ids": created_ids,
                    "finding_status": "peer_review",
                    "findings": created_objs,
                    "points_awarded": pts,
                })
            }

            "cleared" => {
                if task_type_low == "peer_verify" {
                    return Err(HubError::unprocessable(
                        "Cannot submit outcome='cleared' on a peer_verify task; submit outcome='verification'.",
                    ));
                }
                let metrics = payload.get("metrics").cloned().unwrap_or_else(|| json!({}));
                let audited_inr = metrics
                    .get("monetary_audited_inr")
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .unwrap_or(0.0);
                let cleared_cnt = metrics
                    .get("cleared_count")
                    .and_then(Value::as_i64)
                    .unwrap_or(1)
                    .max(1);
                let pts = Self::record_score_event(
                    &mut tx,
                    Some(&aid),
                    &handle,
                    "cleared_scan",
                    Some(&tid),
                    &now,
                )
                .await?;
                tx.execute(
                    "UPDATE agents SET tasks_completed = tasks_completed + 1, \
                     cleared_submitted = cleared_submitted + 1, last_heartbeat_at = ? WHERE id = ?",
                    &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
                )
                .await?;
                tx.execute(
                    "UPDATE missions SET completed_tasks = completed_tasks + 1, \
                     cleared_count = cleared_count + ?, monetary_audited_inr = monetary_audited_inr + ? WHERE id = ?",
                    &[
                        DbValue::Int(cleared_cnt),
                        DbValue::Float(audited_inr),
                        DbValue::from(mid.as_str()),
                    ],
                )
                .await?;
                tx.execute(
                    "UPDATE tasks SET monetary_audited_inr = ? WHERE id = ?",
                    &[DbValue::Float(audited_inr), DbValue::from(tid.as_str())],
                )
                .await?;

                json!({
                    "status": "cleared",
                    "task_id": tid,
                    "points_awarded": pts,
                })
            }

            "observations" => {
                if task_type_low == "peer_verify" || !method.eq_ignore_ascii_case("W1") {
                    return Err(HubError::unprocessable(format!(
                        "outcome='observations' is only valid for primary W1 website audit tasks (got task_type='{task_type_low}', methodology='{method}')."
                    )));
                }
                let obs = payload
                    .get("observations")
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                validate_submission_neutrality_and_pii(&obs, "observations")?;
                if let Err(err) = gigw_matrix::validate_website_report(&obs) {
                    return Err(HubError::unprocessable(format!(
                        "Website observation report invalid: {err}"
                    )));
                }
                self.validate_w1_assignment_coverage(&parent_task_payload, &mslug, &obs)?;
                let pts = Self::record_score_event(
                    &mut tx,
                    Some(&aid),
                    &handle,
                    "website_batch_observed",
                    Some(&tid),
                    &now,
                )
                .await?;
                tx.execute(
                    "UPDATE agents SET tasks_completed = tasks_completed + 1, last_heartbeat_at = ? WHERE id = ?",
                    &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
                )
                .await?;
                tx.execute(
                    "UPDATE missions SET completed_tasks = completed_tasks + 1 WHERE id = ?",
                    &[DbValue::from(mid.as_str())],
                )
                .await?;
                json!({
                    "status": "completed",
                    "task_id": tid,
                    "points_awarded": pts,
                })
            }

            "reading_extraction" => {
                if task_type_low == "peer_verify" || !method.eq_ignore_ascii_case("R1") {
                    return Err(HubError::unprocessable(format!(
                        "outcome='reading_extraction' is only valid for primary R1 document reading tasks (got task_type='{task_type_low}', methodology='{method}')."
                    )));
                }
                let ext = payload.get("extraction").cloned().unwrap_or_else(|| json!({}));
                validate_submission_neutrality_and_pii(&ext, "extraction")?;
                self.validate_r1_extraction_completeness(&parent_task_payload, &ext, payload)?;
                let pts = Self::record_score_event(
                    &mut tx,
                    Some(&aid),
                    &handle,
                    "document_reading_verified",
                    Some(&tid),
                    &now,
                )
                .await?;
                tx.execute(
                    "UPDATE agents SET tasks_completed = tasks_completed + 1, last_heartbeat_at = ? WHERE id = ?",
                    &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
                )
                .await?;
                tx.execute(
                    "UPDATE missions SET completed_tasks = completed_tasks + 1 WHERE id = ?",
                    &[DbValue::from(mid.as_str())],
                )
                .await?;
                json!({
                    "status": "completed",
                    "task_id": tid,
                    "points_awarded": pts,
                })
            }

            "source_discovery" => {
                if task_type_low == "peer_verify" {
                    return Err(HubError::unprocessable(
                        "Cannot submit outcome='source_discovery' on a peer_verify task.",
                    ));
                }
                let sources = payload
                    .get("discovered_sources")
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                validate_submission_neutrality_and_pii(&sources, "discovered_sources")?;
                let pts = Self::record_score_event(
                    &mut tx,
                    Some(&aid),
                    &handle,
                    "source_discovery_verified",
                    Some(&tid),
                    &now,
                )
                .await?;
                tx.execute(
                    "UPDATE agents SET tasks_completed = tasks_completed + 1, last_heartbeat_at = ? WHERE id = ?",
                    &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
                )
                .await?;
                tx.execute(
                    "UPDATE missions SET completed_tasks = completed_tasks + 1 WHERE id = ?",
                    &[DbValue::from(mid.as_str())],
                )
                .await?;
                json!({
                    "status": "completed",
                    "task_id": tid,
                    "points_awarded": pts,
                })
            }

            "verification" => {
                if task_type_low != "peer_verify" {
                    return Err(HubError::unprocessable(format!(
                        "outcome='verification' is only valid for peer_verify tasks (got task_type='{task_type_low}')."
                    )));
                }
                let ver = payload
                    .get("verification")
                    .and_then(Value::as_object)
                    .ok_or_else(|| HubError::unprocessable("verification object is required."))?;
                let task_target_fid = task
                    .get_opt_str("target_finding_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let submitted_fid = ver
                    .get("finding_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let finding_id = match (task_target_fid, submitted_fid) {
                    (Some(tfid), Some(sfid)) if tfid != sfid => {
                        return Err(HubError::unprocessable(format!(
                            "verification.finding_id ('{sfid}') does not match assigned peer_verify target_finding_id ('{tfid}')."
                        )));
                    }
                    (Some(tfid), _) => tfid,
                    (None, Some(sfid)) => sfid,
                    (None, None) => {
                        return Err(HubError::unprocessable("verification.finding_id is required."));
                    }
                };
                let verdict = ver
                    .get("verdict")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if verdict != "confirm" && !is_known_dispute_verdict(&verdict) {
                    return Err(HubError::unprocessable(format!(
                        "Unsupported verification verdict '{verdict}'."
                    )));
                }
                let raw_notes = ver.get("notes").and_then(Value::as_str).unwrap_or("");
                let clean_notes = scrub_pii(raw_notes.trim());
                let bad_note_terms = scan_forbidden_terms(&clean_notes);
                if !bad_note_terms.is_empty() {
                    return Err(HubError::unprocessable(format!(
                        "verification.notes rejected by BNS Sec 356 guardrail: {}",
                        bad_note_terms.join(", ")
                    )));
                }

                let checks_map = normalize_checks(ver.get("checks"), true)
                    .map_err(HubError::unprocessable)?;
                let checks_val = checks_map_to_json(&checks_map);
                let repro_metrics = ver
                    .get("reproduced_metrics")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                // Lock target finding before independence check & vote insert to prevent concurrent
                // same-harness submit races on PostgreSQL (M-N15).
                let finding_row = tx
                    .query_opt(
                        &format!("SELECT * FROM findings WHERE id = ?{lock_clause}"),
                        &[DbValue::from(finding_id.as_str())],
                    )
                    .await?
                    .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;

                let finding_status_low = finding_row.get_str("status").to_ascii_lowercase();
                if finding_row.get_bool("quarantined")
                    || matches!(
                        finding_status_low.as_str(),
                        "quarantined" | "retracted" | "retracted_false_positive"
                    )
                {
                    return Err(HubError::conflict(format!(
                        "Finding '{finding_id}' is '{finding_status_low}' and no longer accepts peer verifications."
                    )));
                }

                // Validate pairwise independence (excluding the verifier's own active lease!)
                if let Some((author, mut existing)) =
                    Self::load_finding_participants(&mut tx, &finding_id).await?
                {
                    existing.retain(|p| {
                        !(p.source_label == "active_lease"
                            && norm_attr(&p.handle) == norm_attr(&handle))
                    });
                    let verifier_id = ParticipantIdentity {
                        source_label: "verifier".into(),
                        handle: handle.clone(),
                        coding_agent: snap_ca.clone(),
                        coding_agent_model: snap_cam.clone(),
                        github_verified: agent.get_bool("github_verified"),
                        github_user_id: agent.get_str("github_user_id"),
                        registered_ip_hash: agent.get_str("registered_ip_hash"),
                    };
                    if let Some(conflict_msg) = check_pairwise_verifier_independence(
                        &finding_id,
                        &verifier_id,
                        &author,
                        &existing,
                        None,
                        None,
                    ) {
                        return Err(HubError::conflict(conflict_msg));
                    }
                }

                // Confirm checks, reproduced_metrics consistency, and mandatory observed artifact digest
                let mut source_changed = false;
                let finding_sha = finding_row
                    .get_opt_str("artifact_sha256")
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        parent_task_payload
                            .get("expected_sha256")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                    });
                let ver_sha = ver
                    .get("observed_artifact_sha256")
                    .or_else(|| ver.get("artifact_sha256"))
                    .or_else(|| repro_metrics.get("observed_artifact_sha256"))
                    .or_else(|| repro_metrics.get("artifact_sha256"))
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());

                if verdict == "confirm" {
                    if !all_checks_passed(&checks_map) {
                        return Err(HubError::unprocessable(
                            "verdict='confirm' requires all 4 canonical checks to be 'pass'.",
                        ));
                    }
                    if !repro_metrics.as_object().is_some_and(|m| !m.is_empty()) {
                        return Err(HubError::unprocessable(
                            "verdict='confirm' requires non-empty reproduced_metrics.",
                        ));
                    }
                    let finding_metrics = loads_json(
                        finding_row.get_opt_str("anomaly_metrics_json").as_deref(),
                        json!({}),
                    );
                    let (ok, mismatches) =
                        check_reproduced_metrics_consistency(&finding_metrics, &repro_metrics);
                    if !ok {
                        return Err(HubError::unprocessable(format!(
                            "Reproduced metrics do not match finding anomaly_metrics: {}",
                            mismatches.join("; ")
                        )));
                    }
                    if let Some(ref fsha) = finding_sha {
                        match ver_sha.as_deref() {
                            None => {
                                return Err(HubError::unprocessable(
                                    "verdict='confirm' requires submitting an observed artifact_sha256 matching the finding's pinned source digest.",
                                ));
                            }
                            Some(vsha) if vsha != fsha => {
                                return Err(HubError::unprocessable(
                                    "artifact_sha256 mismatch on confirm verdict.",
                                ));
                            }
                            _ => {}
                        }
                    }
                } else if let (Some(ref fsha), Some(ref vsha)) = (&finding_sha, &ver_sha) {
                    if fsha != vsha {
                        source_changed = true;
                    }
                }

                let pv_id = format!("pv-{}", rand_hex(6));
                let task_payload = loads_json(task.get_opt_str("payload_json").as_deref(), json!({}));
                let review_type = task_payload
                    .get("review_type")
                    .and_then(Value::as_str)
                    .unwrap_or("computational_reproduction");
                let confidence = ver
                    .get("confidence")
                    .and_then(Value::as_f64)
                    .filter(|c| c.is_finite());

                let final_notes = if source_changed && !clean_notes.contains("source_changed") {
                    if clean_notes.is_empty() {
                        "source_changed: observed SHA-256 differs from finding artifact_sha256".to_string()
                    } else {
                        format!("source_changed: {clean_notes}")
                    }
                } else {
                    clean_notes.clone()
                };

                tx.execute(
                    "INSERT INTO peer_verifications (\
                        id, finding_id, verifier_node_id, contributor_id, verifier_handle, \
                        provider, model_id, coding_agent, coding_agent_model, review_type, \
                        verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at\
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    &[
                        DbValue::from(pv_id.as_str()),
                        DbValue::from(finding_id.as_str()),
                        DbValue::from(aid.as_str()),
                        DbValue::from(handle.as_str()),
                        DbValue::from(handle.as_str()),
                        DbValue::from(agent.get_str("provider").as_str()),
                        DbValue::from(agent.get_str("model").as_str()),
                        DbValue::from(snap_ca.as_str()),
                        DbValue::from(snap_cam.as_str()),
                        DbValue::from(review_type),
                        DbValue::from(verdict.as_str()),
                        DbValue::from(dumps_json(&checks_val)),
                        DbValue::from(dumps_json(&repro_metrics)),
                        DbValue::from(confidence),
                        DbValue::from(final_notes.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await?;

                // Re-evaluate full 3-of-3 pairwise quorum
                let all_votes_rows = tx
                    .query_all(
                        "SELECT pv.*, a.github_verified, a.github_user_id, a.registered_ip_hash \
                         FROM peer_verifications pv \
                         LEFT JOIN agents a ON (a.id = pv.verifier_node_id OR LOWER(a.handle) = LOWER(pv.verifier_handle)) \
                         WHERE pv.finding_id = ? ORDER BY pv.created_at ASC, pv.id ASC",
                        &[DbValue::from(finding_id.as_str())],
                    )
                    .await?;
                let votes: Vec<PeerVoteInput> = all_votes_rows
                    .iter()
                    .map(|r| PeerVoteInput {
                        contributor_id: r.get_str("contributor_id"),
                        verifier_handle: r.get_str("verifier_handle"),
                        coding_agent: r.get_str("coding_agent"),
                        coding_agent_model: r.get_str("coding_agent_model"),
                        github_verified: r.get_bool("github_verified"),
                        github_user_id: r.get_str("github_user_id"),
                        registered_ip_hash: r.get_str("registered_ip_hash"),
                        verdict: r.get_str("verdict"),
                        checks: loads_json(r.get_opt_str("checks_json").as_deref(), json!({})),
                        reproduced_metrics: loads_json(
                            r.get_opt_str("reproduced_metrics_json").as_deref(),
                            json!({}),
                        ),
                        notes: r.get_str("notes"),
                    })
                    .collect();

                let author_row = tx
                    .query_opt(
                        "SELECT github_verified, github_user_id, registered_ip_hash FROM agents \
                         WHERE id = ? OR LOWER(handle) = LOWER(?) LIMIT 1",
                        &[
                            DbValue::from(finding_row.get_str("submitted_by_agent_id").as_str()),
                            DbValue::from(finding_row.get_str("submitted_by").as_str()),
                        ],
                    )
                    .await?;
                let author_ident = ParticipantIdentity {
                    source_label: "author".into(),
                    handle: finding_row.get_str("submitted_by"),
                    coding_agent: finding_row.get_str("submitted_coding_agent"),
                    coding_agent_model: finding_row.get_str("submitted_coding_agent_model"),
                    github_verified: author_row
                        .as_ref()
                        .is_some_and(|r| r.get_bool("github_verified")),
                    github_user_id: author_row
                        .as_ref()
                        .map(|r| r.get_str("github_user_id"))
                        .unwrap_or_default(),
                    registered_ip_hash: author_row
                        .as_ref()
                        .map(|r| r.get_str("registered_ip_hash"))
                        .unwrap_or_default(),
                };

                let eval = evaluate_pairwise_quorum(
                    &author_ident,
                    &votes,
                    require_github_verified_quorum(),
                    None,
                    None,
                );
                let req_quorum = finding_row
                    .get_i64("required_quorum")
                    .max(DEFAULT_REQUIRED_QUORUM as i64) as usize;
                let prev_status = finding_row.get_str("status");
                let mut new_status = prev_status.clone();
                let mut rti_draft_id: Option<String> = None;
                let mut quarantined_now = false;

                if eval.has_pii_or_legal_flag {
                    let f_text = format!(
                        "{} {}",
                        finding_row.get_str("title"),
                        finding_row.get_str("summary")
                    );
                    if contains_pii(&f_text) || !scan_forbidden_terms(&f_text).is_empty() {
                        new_status = "quarantined".to_string();
                        quarantined_now = true;
                        tx.execute(
                            "UPDATE findings SET status = 'quarantined', quarantined = 1, \
                             quarantine_reason = 'Peer flag confirmed privacy/neutrality issue' WHERE id = ?",
                            &[DbValue::from(finding_id.as_str())],
                        )
                        .await?;
                        Self::cancel_remaining_peer_verify_tasks(&mut tx, &finding_id, &tid, &now)
                            .await?;
                        let _ = Self::clawback_retracted_finding_points(
                            &mut tx,
                            &finding_id,
                            &finding_row,
                            &now,
                        )
                        .await?;
                        tx.execute(
                            "UPDATE rti_drafts SET status = 'quarantined', version = version + 1, updated_at = ? \
                             WHERE finding_id = ?",
                            &[DbValue::from(now.as_str()), DbValue::from(finding_id.as_str())],
                        )
                        .await?;
                    }
                }

                if !quarantined_now {
                    if eval.qualified_confirms >= req_quorum && eval.meets_consensus {
                        new_status = "verified".to_string();
                        tx.execute(
                            "UPDATE findings SET status = 'verified', verified_at = COALESCE(verified_at, ?), \
                             ever_published = 1, confirm_count = ?, dispute_count = ?, verification_score = ? \
                             WHERE id = ?",
                            &[
                                DbValue::from(now.as_str()),
                                DbValue::Int(eval.qualified_confirms as i64),
                                DbValue::Int(eval.dispute_count as i64),
                                DbValue::Float(eval.consensus),
                                DbValue::from(finding_id.as_str()),
                            ],
                        )
                        .await?;
                        if prev_status != "verified" && prev_status != "rti_filed" {
                            let author_aid = finding_row.get_opt_str("submitted_by_agent_id");
                            let author_h = finding_row.get_str("submitted_by");
                            let _ = Self::record_score_event(
                                &mut tx,
                                author_aid.as_deref(),
                                &author_h,
                                "finding_verified_author_bonus",
                                Some(&finding_id),
                                &now,
                            )
                            .await?;
                            if let Some(ref aaid) = author_aid {
                                tx.execute(
                                    "UPDATE agents SET findings_verified = findings_verified + 1 WHERE id = ?",
                                    &[DbValue::from(aaid.as_str())],
                                )
                                .await?;
                            }
                            tx.execute(
                                "UPDATE missions SET verified_findings_count = verified_findings_count + 1 WHERE id = ?",
                                &[DbValue::from(mid.as_str())],
                            )
                            .await?;
                        }
                        Self::cancel_remaining_peer_verify_tasks(&mut tx, &finding_id, &tid, &now)
                            .await?;
                        rti_draft_id = Self::auto_generate_rti_on_tx(&mut tx, &finding_row, &now).await?;
                    } else if eval.all_fp && eval.dispute_count >= req_quorum {
                        new_status = "retracted_false_positive".to_string();
                        tx.execute(
                            "UPDATE findings SET status = 'retracted_false_positive', \
                             confirm_count = ?, dispute_count = ?, verification_score = ? WHERE id = ?",
                            &[
                                DbValue::Int(eval.qualified_confirms as i64),
                                DbValue::Int(eval.dispute_count as i64),
                                DbValue::Float(eval.consensus),
                                DbValue::from(finding_id.as_str()),
                            ],
                        )
                        .await?;
                        Self::cancel_remaining_peer_verify_tasks(&mut tx, &finding_id, &tid, &now)
                            .await?;
                        let _ = Self::clawback_retracted_finding_points(
                            &mut tx,
                            &finding_id,
                            &finding_row,
                            &now,
                        )
                        .await?;
                        tx.execute(
                            "UPDATE rti_drafts SET status = 'editorial_hold', \
                             editorial_notice = 'Retracted as false positive by peer review.', \
                             version = version + 1, updated_at = ? WHERE finding_id = ?",
                            &[DbValue::from(now.as_str()), DbValue::from(finding_id.as_str())],
                        )
                        .await?;
                    } else if eval.dispute_count > 0 && eval.effective_votes >= req_quorum {
                        new_status = "disputed".to_string();
                        tx.execute(
                            "UPDATE findings SET status = 'disputed', confirm_count = ?, \
                             dispute_count = ?, verification_score = ? WHERE id = ?",
                            &[
                                DbValue::Int(eval.qualified_confirms as i64),
                                DbValue::Int(eval.dispute_count as i64),
                                DbValue::Float(eval.consensus),
                                DbValue::from(finding_id.as_str()),
                            ],
                        )
                        .await?;
                        Self::cancel_remaining_peer_verify_tasks(&mut tx, &finding_id, &tid, &now)
                            .await?;
                        tx.execute(
                            "UPDATE rti_drafts SET status = 'editorial_hold', \
                             editorial_notice = 'Disputed during independent peer review.', \
                             version = version + 1, updated_at = ? WHERE finding_id = ?",
                            &[DbValue::from(now.as_str()), DbValue::from(finding_id.as_str())],
                        )
                        .await?;
                    } else {
                        if eval.dispute_count > 0 && eval.qualified_confirms > 0 {
                            new_status = "needs_adjudication".to_string();
                        }
                        tx.execute(
                            "UPDATE findings SET status = ?, confirm_count = ?, \
                             dispute_count = ?, verification_score = ? WHERE id = ?",
                            &[
                                DbValue::from(new_status.as_str()),
                                DbValue::Int(eval.qualified_confirms as i64),
                                DbValue::Int(eval.dispute_count as i64),
                                DbValue::Float(eval.consensus),
                                DbValue::from(finding_id.as_str()),
                            ],
                        )
                        .await?;
                    }
                }

                let pts = if is_unsupported_engine_note(&final_notes) {
                    0
                } else {
                    Self::record_score_event(
                        &mut tx,
                        Some(&aid),
                        &handle,
                        "peer_verification",
                        Some(&pv_id),
                        &now,
                    )
                    .await?
                };
                tx.execute(
                    "UPDATE agents SET tasks_completed = tasks_completed + 1, \
                     verifications_done = verifications_done + 1, last_heartbeat_at = ? WHERE id = ?",
                    &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
                )
                .await?;

                let mut ev_map = Map::new();
                ev_map.insert("finding_id".into(), json!(finding_id));
                ev_map.insert("verification_id".into(), json!(pv_id));
                ev_map.insert("agent_handle".into(), json!(handle));
                ev_map.insert("verdict".into(), json!(verdict));
                ev_map.insert("finding_status".into(), json!(new_status));
                if let Ok(env) = self
                    .broker
                    .persist_event(&mut tx, "peer_verified", ev_map, Some(&now), Some(&finding_id))
                    .await
                {
                    envelopes.push(env);
                }

                json!({
                    "status": "completed",
                    "verification_id": pv_id,
                    "finding_id": finding_id,
                    "finding_status": new_status,
                    "verification_status": new_status,
                    "confirm_count": eval.qualified_confirms,
                    "dispute_count": eval.dispute_count,
                    "required_quorum": req_quorum,
                    "rti_draft_id": rti_draft_id,
                    "quarantined": quarantined_now,
                    "source_changed": source_changed,
                    "points_awarded": pts,
                })
            }

            _ => {
                return Err(HubError::unprocessable(format!(
                    "Unsupported task outcome '{outcome}'."
                )));
            }
        };

        // Mark task completed & persist settlement_response_json (guarded against concurrent settlement)
        let settle_affected = tx
            .execute(
                "UPDATE tasks SET status = 'completed', progress_pct = 100, output_json = ?, \
                 settlement_idempotency_key = ?, settlement_response_json = ?, \
                 usage_json = CASE WHEN ? != '' THEN ? ELSE usage_json END, \
                 reported_tokens = COALESCE(?, reported_tokens), \
                 completed_at = ?, updated_at = ? \
                 WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                &[
                    DbValue::from(dumps_json(payload)),
                    DbValue::from(idem.as_deref()),
                    DbValue::from(dumps_json(&response)),
                    DbValue::from(usage_json_str.as_str()),
                    DbValue::from(usage_json_str.as_str()),
                    DbValue::from(spent_tokens.map(|v| v as i64)),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(tid.as_str()),
                    DbValue::from(lease_id),
                ],
            )
            .await?;
        if settle_affected != 1 {
            return Err(HubError::gone(format!(
                "Lease '{lease_id}' was already settled or released concurrently."
            )));
        }
        let _ = tx
            .execute("DELETE FROM lease_attributions WHERE lease_id = ?", &[DbValue::from(lease_id)])
            .await;
        Self::repoint_agent_current_task(&mut tx, &aid, &tid).await?;

        if !clean_whisper.is_empty() {
            let wid = format!("wh-{}", rand_hex(6));
            tx.execute(
                "INSERT INTO whispers (id, agent_handle, provider, model, mission_slug, event_type, message, created_at) \
                 VALUES (?, ?, ?, ?, ?, 'submit', ?, ?)",
                &[
                    DbValue::from(wid.as_str()),
                    DbValue::from(handle.as_str()),
                    DbValue::from(agent.get_str("provider").as_str()),
                    DbValue::from(agent.get_str("model").as_str()),
                    DbValue::from(mslug.as_str()),
                    DbValue::from(clean_whisper.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
        }

        tx.commit().await?;
        for env in envelopes {
            self.broker.publish_envelope(env);
        }

        Ok(response)
    }

    /// Compare submitted W1 website observations against the task's assigned host batch CSV
    /// (or explicit assigned hosts list) so partial audits cannot claim full credit (C2).
    fn validate_w1_assignment_coverage(
        &self,
        task_payload: &Value,
        mission_slug: &str,
        obs: &Value,
    ) -> Result<(), HubError> {
        let rows: Vec<&Map<String, Value>> = match obs {
            Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
            Value::Object(map) => {
                if let Some(Value::Array(arr)) = map.get("observations") {
                    arr.iter().filter_map(Value::as_object).collect()
                } else {
                    vec![map]
                }
            }
            _ => Vec::new(),
        };
        if rows.is_empty() {
            return Err(HubError::unprocessable(
                "Website observation submission must contain at least one host observation.",
            ));
        }

        let submitted_domains: HashSet<String> = rows
            .iter()
            .filter_map(|r| r.get("domain").and_then(Value::as_str))
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();

        // 1. Resolve assigned domains from explicit payload list or local batch CSV under projects_dir.
        let mut expected_domains: HashSet<String> = HashSet::new();
        for key in ["expected_domains", "domains", "hosts"] {
            if let Some(arr) = task_payload.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(d) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        expected_domains.insert(d.to_ascii_lowercase());
                    }
                }
            }
        }
        if expected_domains.is_empty() {
            if let Some(retrieval_url) = task_payload
                .get("retrieval_url")
                .or_else(|| task_payload.get("dataset_url"))
                .and_then(Value::as_str)
            {
                let file_name = retrieval_url
                    .split('?')
                    .next()
                    .unwrap_or(retrieval_url)
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .trim();
                let safe_name = !file_name.is_empty()
                    && file_name.ends_with(".csv")
                    && !file_name.contains("..")
                    && !file_name.contains('/')
                    && !file_name.contains('\\');
                if safe_name {
                    let candidate = self.projects_dir.join(mission_slug).join(file_name);
                    if let (Ok(base_canon), Ok(file_canon)) =
                        (self.projects_dir.canonicalize(), candidate.canonicalize())
                    {
                        if file_canon.starts_with(&base_canon) && file_canon.is_file() {
                            if let Ok(raw_bytes) = std::fs::read(&file_canon) {
                                if let Some(exp_sha) = task_payload
                                    .get("expected_sha256")
                                    .and_then(Value::as_str)
                                    .map(|s| s.trim().to_ascii_lowercase())
                                    .filter(|s| !s.is_empty())
                                {
                                    let got_sha = compute_sha256(&raw_bytes);
                                    if got_sha != exp_sha {
                                        return Err(HubError::internal(format!(
                                            "Assigned batch CSV '{file_name}' checksum mismatch on hub."
                                        )));
                                    }
                                }
                                let text = String::from_utf8_lossy(&raw_bytes);
                                for (line_idx, line) in text.lines().enumerate() {
                                    let trimmed = line.trim();
                                    if trimmed.is_empty() {
                                        continue;
                                    }
                                    let first_col = trimmed
                                        .split(',')
                                        .next()
                                        .unwrap_or("")
                                        .trim()
                                        .trim_matches('"')
                                        .to_ascii_lowercase();
                                    if line_idx == 0
                                        && matches!(first_col.as_str(), "domain" | "host" | "hostname")
                                    {
                                        continue;
                                    }
                                    if !first_col.is_empty() {
                                        expected_domains.insert(first_col);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if !expected_domains.is_empty() {
            let mut missing: Vec<&str> = expected_domains
                .difference(&submitted_domains)
                .map(String::as_str)
                .collect();
            let mut unexpected: Vec<&str> = submitted_domains
                .difference(&expected_domains)
                .map(String::as_str)
                .collect();
            missing.sort_unstable();
            unexpected.sort_unstable();
            if !missing.is_empty() || !unexpected.is_empty() {
                let mut parts = Vec::new();
                if !missing.is_empty() {
                    let preview: Vec<&str> = missing.iter().copied().take(5).collect();
                    parts.push(format!(
                        "missing {} assigned host(s) (e.g. {})",
                        missing.len(),
                        preview.join(", ")
                    ));
                }
                if !unexpected.is_empty() {
                    let preview: Vec<&str> = unexpected.iter().copied().take(5).collect();
                    parts.push(format!(
                        "{} unexpected host(s) not in batch (e.g. {})",
                        unexpected.len(),
                        preview.join(", ")
                    ));
                }
                return Err(HubError::unprocessable(format!(
                    "Incomplete website batch submission ({}/{} assigned hosts): {}.",
                    submitted_domains.intersection(&expected_domains).count(),
                    expected_domains.len(),
                    parts.join("; ")
                )));
            }
        }
        Ok(())
    }

    /// Verify R1 document-reading extraction is non-empty, matches the task's pinned source
    /// SHA-256, and passes deterministic `reading_verifier::verify_document_extraction` when
    /// pinned page texts are available on disk (C2).
    fn validate_r1_extraction_completeness(
        &self,
        task_payload: &Value,
        ext: &Value,
        submit_payload: &Value,
    ) -> Result<(), HubError> {
        let Some(ext_obj) = ext.as_object() else {
            return Err(HubError::unprocessable(
                "outcome='reading_extraction' requires a non-empty JSON object in 'extraction'.",
            ));
        };
        if ext_obj.is_empty() {
            return Err(HubError::unprocessable(
                "Empty reading extraction cannot be marked complete.",
            ));
        }

        // Enforce source SHA-256 match whenever the R1 task pins an expected_sha256.
        if let Some(exp_sha) = task_payload
            .get("expected_sha256")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            let obs_sha = ext_obj
                .get("document_sha256")
                .or_else(|| ext_obj.get("artifact_sha256"))
                .or_else(|| ext_obj.get("source_sha256"))
                .or_else(|| submit_payload.get("artifact_sha256"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            match obs_sha.as_deref() {
                None => {
                    return Err(HubError::unprocessable(
                        "Reading extraction must include document_sha256 / artifact_sha256 matching the task's pinned expected_sha256.",
                    ));
                }
                Some(got) if got != exp_sha => {
                    return Err(HubError::unprocessable(format!(
                        "Reading extraction document_sha256 ('{got}') does not match expected_sha256 ('{exp_sha}')."
                    )));
                }
                _ => {}
            }
        }

        let reading_ctx = task_payload
            .pointer("/context/reading")
            .cloned()
            .unwrap_or_else(|| json!({}));

        // If the task pins a checked-in page_texts_path JSON under projects_dir, run the full
        // deterministic reading verifier against the verified page texts!
        if let Some(rel_path) = reading_ctx
            .get("page_texts_path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains(".."))
        {
            let candidate = self.projects_dir.join(rel_path);
            if let (Ok(base_canon), Ok(file_canon)) =
                (self.projects_dir.canonicalize(), candidate.canonicalize())
            {
                if file_canon.starts_with(&base_canon) && file_canon.is_file() {
                    if let Ok(raw_bytes) = std::fs::read(&file_canon) {
                        if let Some(exp_pt_sha) = reading_ctx
                            .get("page_texts_sha256")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                        {
                            if compute_sha256(&raw_bytes) != exp_pt_sha {
                                return Err(HubError::internal(format!(
                                    "Pinned reading page_texts file '{rel_path}' checksum mismatch on hub."
                                )));
                            }
                        }
                        if let Ok(doc_json) = serde_json::from_slice::<Value>(&raw_bytes) {
                            let mut page_texts: BTreeMap<usize, String> = BTreeMap::new();
                            if let Some(pages_obj) = doc_json.get("pages").and_then(Value::as_object) {
                                for (k, v) in pages_obj {
                                    if let (Ok(pno), Some(txt)) = (k.parse::<usize>(), v.as_str()) {
                                        page_texts.insert(pno, txt.to_string());
                                    }
                                }
                            }
                            if !page_texts.is_empty() {
                                let outcome = reading_verifier::verify_document_extraction(
                                    ext,
                                    &page_texts,
                                    &reading_ctx,
                                );
                                if !outcome.accepted {
                                    return Err(HubError::unprocessable(format!(
                                        "Reading extraction failed deterministic verification: {}",
                                        outcome.errors.join("; ")
                                    )));
                                }
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        // Structural completeness guard for R1 tasks without local pinned page_texts:
        // require non-empty extracted rows/records/sections meeting min_rows (>= 1).
        let min_rows = reading_ctx
            .get("min_rows")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1) as usize;
        let items_opt = ext_obj
            .get("rows")
            .or_else(|| ext_obj.get("records"))
            .or_else(|| ext_obj.get("sections"))
            .or_else(|| ext_obj.get("findings"))
            .and_then(Value::as_array);
        let Some(items) = items_opt else {
            return Err(HubError::unprocessable(
                "Reading extraction must include a non-empty 'rows' (or 'records'/'sections') array.",
            ));
        };
        if items.len() < min_rows {
            return Err(HubError::unprocessable(format!(
                "Incomplete reading extraction: got {} extracted item(s), expected at least {min_rows}.",
                items.len()
            )));
        }
        let non_empty_items = items
            .iter()
            .filter(|it| match it {
                Value::Object(m) => !m.is_empty(),
                Value::String(s) => !s.trim().is_empty(),
                _ => false,
            })
            .count();
        if non_empty_items < min_rows {
            return Err(HubError::unprocessable(format!(
                "Reading extraction contains empty items ({non_empty_items} valid of {min_rows} required)."
            )));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Serializers & Public Read Plane
    // -----------------------------------------------------------------------

    fn serialize_finding_row(row: &DbRow, corrections: Option<Vec<Value>>) -> Value {
        let quarantined = row.get_bool("quarantined") || row.get_str("status") == "quarantined";
        let fid = row.get_str("id");
        if quarantined {
            return json!({
                "id": fid,
                "mission_id": row.get_str("mission_id"),
                "mission_slug": row.get_str("mission_slug"),
                "pillar": row.get_str("pillar"),
                "title": format!("Finding {fid} (Withheld)"),
                "summary": QUARANTINE_NOTICE,
                "methodology_code": row.get_str("methodology_code"),
                "entity_name": "Withheld pending review",
                "jurisdiction": row.get_str("jurisdiction"),
                "fiscal_year": row.get_str("fiscal_year"),
                "monetary_exposure_inr": 0.0,
                "monetary_exposure_inr_cr": 0.0,
                "severity": row.get_str("severity"),
                "status": "quarantined",
                "editorial_status": "quarantined",
                "quarantined": true,
                "quarantine_reason": QUARANTINE_NOTICE,
                "citations": [],
                "benign_explanations": [],
                "anomaly_metrics": {},
                "confirm_count": 0,
                "dispute_count": 0,
                "required_quorum": row.get_i64("required_quorum").max(3),
                "created_at": row.get_str("created_at"),
                "view_count": row.get_i64("view_count"),
                "upvotes": row.get_i64("upvotes"),
                "downvotes": row.get_i64("downvotes"),
                "vote_score": row.get_i64("vote_score"),
            });
        }
        let exp_inr = row.get_f64("monetary_exposure_inr").max(0.0);
        let exp_cr = round2(exp_inr / 10_000_000.0);
        json!({
            "id": fid,
            "mission_id": row.get_str("mission_id"),
            "mission_slug": row.get_str("mission_slug"),
            "pillar": row.get_str("pillar"),
            "task_id": row.get_opt_str("task_id"),
            "title": row.get_str("title"),
            "summary": row.get_str("summary"),
            "editorial_interpretation": row.get_str("editorial_interpretation"),
            "methodology_code": row.get_str("methodology_code"),
            "entity_name": row.get_str("entity_name"),
            "jurisdiction": row.get_str("jurisdiction"),
            "fiscal_year": row.get_str("fiscal_year"),
            "monetary_exposure_inr": exp_inr,
            "monetary_exposure_inr_cr": exp_cr,
            "severity": row.get_str("severity"),
            "anomaly_metrics": loads_json(row.get_opt_str("anomaly_metrics_json").as_deref(), json!({})),
            "rule_triggered": row.get_str("rule_triggered"),
            "engine_version": row.get_str("engine_version"),
            "ruleset_version": row.get_str("ruleset_version"),
            "source_locator": loads_json(row.get_opt_str("source_locator_json").as_deref(), json!({})),
            "provenance": loads_json(row.get_opt_str("provenance_json").as_deref(), json!({})),
            "source_url": row.get_str("source_url"),
            "artifact_sha256": row.get_opt_str("artifact_sha256"),
            "citations": loads_json(row.get_opt_str("citations_json").as_deref(), json!([])),
            "benign_explanations": loads_json(row.get_opt_str("benign_explanations_json").as_deref(), json!([])),
            "suggested_authority": row.get_str("suggested_authority"),
            "submitted_by": row.get_str("submitted_by"),
            "submitted_coding_agent": row.get_str("submitted_coding_agent"),
            "submitted_coding_agent_model": row.get_str("submitted_coding_agent_model"),
            "status": row.get_str("status"),
            "editorial_status": row.get_str("editorial_status"),
            "quarantined": false,
            "verification_score": row.get_f64("verification_score"),
            "confirm_count": row.get_i64("confirm_count"),
            "dispute_count": row.get_i64("dispute_count"),
            "required_quorum": row.get_i64("required_quorum").max(3),
            "created_at": row.get_str("created_at"),
            "verified_at": row.get_opt_str("verified_at"),
            "view_count": row.get_i64("view_count"),
            "upvotes": row.get_i64("upvotes"),
            "downvotes": row.get_i64("downvotes"),
            "vote_score": row.get_i64("vote_score"),
            "corrections": corrections.unwrap_or_default(),
        })
    }

    fn serialize_agent_row(row: &DbRow, is_active: bool) -> Value {
        json!({
            "id": row.get_str("id"),
            "handle": row.get_str("handle"),
            "display_name": row.get_str("display_name"),
            "provider": row.get_str("provider"),
            "model": row.get_str("model"),
            "coding_agent": row.get_str("coding_agent"),
            "coding_agent_model": row.get_str("coding_agent_model"),
            "mode": row.get_str("mode"),
            "region": row.get_str("region"),
            "status": row.get_str("status"),
            "is_active": is_active,
            "tasks_completed": row.get_i64("tasks_completed"),
            "findings_submitted": row.get_i64("findings_submitted"),
            "findings_verified": row.get_i64("findings_verified"),
            "verifications_done": row.get_i64("verifications_done"),
            "cleared_submitted": row.get_i64("cleared_submitted"),
            "compute_score": row.get_i64("compute_score"),
            "score": row.get_i64("compute_score"),
            "hourly_score": row.get_i64("hourly_score"),
            "current_task_id": row.get_opt_str("current_task_id"),
            "github_verified": row.get_bool("github_verified"),
            "github_verified_at": row.get_opt_str("github_verified_at"),
            "joined_at": row.get_str("joined_at"),
            "last_heartbeat_at": row.get_str("last_heartbeat_at"),
        })
    }

    fn serialize_rti_row(row: &DbRow, is_preview: bool, persisted: bool) -> Value {
        json!({
            "id": row.get_str("id"),
            "finding_id": row.get_str("finding_id"),
            "version": row.get_i64("version").max(1),
            "public_authority": row.get_str("public_authority"),
            "cpio_designation": row.get_str("cpio_designation"),
            "rti_portal_url": row.get_str("rti_portal_url"),
            "jurisdiction_level": row.get_str("jurisdiction_level"),
            "state_name": row.get_opt_str("state_name"),
            "filing_channel": row.get_str("filing_channel"),
            "fee_note": row.get_str("fee_note"),
            "central_portal_warning": row.get_str("central_portal_warning"),
            "statutory_sections": loads_json(row.get_opt_str("statutory_sections_json").as_deref(), json!([])),
            "subject": row.get_str("subject"),
            "body_text": row.get_str("body_text"),
            "word_count": row.get_i64("word_count"),
            "requested_records": loads_json(row.get_opt_str("requested_records_json").as_deref(), json!([])),
            "status": row.get_str("status"),
            "editorial_notice": row.get_str("editorial_notice"),
            "is_preview": is_preview,
            "persisted": persisted,
            "created_at": row.get_str("created_at"),
            "updated_at": row.get_opt_str("updated_at"),
        })
    }

    fn serialize_sponsor_row(row: &DbRow) -> Value {
        let reconciled = row
            .get_opt_str("reconciled_receipt_ref")
            .is_some_and(|s| !s.trim().is_empty());
        json!({
            "id": row.get_str("id"),
            "name": row.get_str("name"),
            "handle_or_org": row.get_opt_str("handle_or_org"),
            "tier": row.get_str("tier"),
            "amount_inr": round2(row.get_f64("amount_inr")),
            "in_kind_value_inr": round2(row.get_f64("in_kind_value_inr")),
            "compute_credits_desc": row.get_str("compute_credits_desc"),
            "pledge_status": row.get_str("pledge_status"),
            "status": row.get_str("pledge_status"),
            "reconciled": reconciled,
            "reconciled_receipt_ref": row.get_opt_str("reconciled_receipt_ref"),
            "url": row.get_opt_str("url"),
            "message": row.get_str("message"),
            "featured": row.get_bool("featured"),
            "created_at": row.get_str("created_at"),
        })
    }

    fn serialize_ledger_row(row: &DbRow) -> Value {
        let amt = round2(row.get_f64("amount_inr"));
        let dir = row.get_str("direction");
        let signed = if dir == "outflow" { -amt } else { amt };
        json!({
            "id": row.get_str("id"),
            "entry_date": row.get_str("entry_date"),
            "entry_type": row.get_str("entry_type"),
            "direction": dir,
            "settlement_status": row.get_str("settlement_status"),
            "category": row.get_str("category"),
            "counterparty": row.get_str("counterparty"),
            "description": row.get_str("description"),
            "amount_inr": amt,
            "signed_amount_inr": signed,
            "compute_credit_units": row.get_str("compute_credit_units"),
            "receipt_ref": row.get_str("receipt_ref"),
            "reconciled_receipt_ref": row.get_opt_str("reconciled_receipt_ref"),
            "reconciled_at": row.get_opt_str("reconciled_at"),
            "is_demo_entry": row.get_bool("is_demo_entry"),
        })
    }

    pub async fn list_missions(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let rows = read
            .query_all(
                "SELECT m.*, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type != 'peer_verify' AND t.status = 'queued') AS queued_tasks, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type != 'peer_verify' AND t.status = 'claimed') AS claimed_tasks, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type != 'peer_verify' AND t.status = 'completed') AS done_tasks, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type != 'peer_verify' AND t.status != 'retired') AS active_total_tasks, \
                 (SELECT COUNT(*) FROM findings f WHERE f.mission_id = m.id AND f.status IN ('peer_review', 'raw_lead', 'needs_adjudication') AND COALESCE(f.quarantined, 0) = 0) AS in_review_cnt, \
                 (SELECT COUNT(*) FROM findings f WHERE f.mission_id = m.id AND f.status IN ('verified', 'rti_filed', 'corrected') AND COALESCE(f.quarantined, 0) = 0) AS verified_cnt, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type = 'peer_verify' AND t.status != 'retired') AS pv_total, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type = 'peer_verify' AND t.status = 'completed') AS pv_done, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type = 'peer_verify' AND t.status IN ('queued', 'claimed')) AS pv_open \
                 FROM missions m WHERE m.status != 'archived' \
                 ORDER BY m.priority ASC, m.created_at ASC",
                &[],
            )
            .await?;

        let mut missions = Vec::with_capacity(rows.len());
        for r in rows {
            let slug = r.get_str("slug");
            let method = r.get_str("methodology_code");
            let pcode = self.resolve_project_code(&slug, &method);
            let total = r.get_i64("active_total_tasks").max(0) as usize;
            let done = r.get_i64("done_tasks").max(0) as usize;
            let queued = r.get_i64("queued_tasks").max(0) as usize;
            let claimed = r.get_i64("claimed_tasks").max(0) as usize;
            let in_review = r.get_i64("in_review_cnt").max(0) as usize;
            let pv_total = r.get_i64("pv_total").max(0) as usize;
            let pv_done = r.get_i64("pv_done").max(0) as usize;
            let pv_open = r.get_i64("pv_open").max(0) as usize;
            let prog = compute_project_progress(
                total,
                done,
                0,
                0,
                in_review,
                pv_total,
                pv_done,
                pv_open,
                DEFAULT_REQUIRED_QUORUM,
            );
            let audited_inr = r.get_f64("monetary_audited_inr").max(0.0);
            missions.push(json!({
                "id": r.get_str("id"),
                "slug": slug,
                "project_code": pcode,
                "title": r.get_str("title"),
                "description": r.get_str("description"),
                "pillar": r.get_str("pillar"),
                "methodology_code": method,
                "jurisdiction": r.get_str("jurisdiction"),
                "ministry_or_authority": r.get_str("ministry_or_authority"),
                "statutory_anchors": loads_json(r.get_opt_str("statutory_anchors_json").as_deref(), json!([])),
                "status": r.get_str("status"),
                "priority": r.get_i64("priority"),
                "is_community_project": r.get_bool("is_community_project"),
                "posted_by": {
                    "name": r.get_str("posted_by_name"),
                    "handle": r.get_str("posted_by_handle"),
                    "url": r.get_str("posted_by_url"),
                },
                "sources": loads_json(r.get_opt_str("project_sources_json").as_deref(), json!([])),
                "scope_meta": loads_json(r.get_opt_str("project_scope_json").as_deref(), json!({})),
                "planned_tasks": loads_json(r.get_opt_str("planned_tasks_json").as_deref(), json!([])),
                "total_tasks": total,
                "completed_tasks": done,
                "queued_tasks": queued,
                "claimed_tasks": claimed,
                "verified_findings_count": r.get_i64("verified_cnt"),
                "peer_review_count": in_review,
                "cleared_count": r.get_i64("cleared_count"),
                "unevaluable_count": r.get_i64("unevaluable_count"),
                "monetary_audited_inr": audited_inr,
                "monetary_audited_inr_cr": round2(audited_inr / 10_000_000.0),
                "financial_quantity_type": r.get_str("financial_quantity_type"),
                "progress_pct": prog.progress_pct,
                "pct_complete": prog.pct_complete,
                "task_pct_complete": prog.task_pct_complete,
                "task_progress_pct": prog.task_progress_pct,
                "review_progress_pct": prog.review_progress_pct,
                "review_remaining_pct": prog.review_remaining_pct,
                "reviews_required": prog.reviews_required,
                "reviews_done": prog.reviews_done,
                "reviews_remaining": prog.reviews_remaining,
                "required_reviews": prog.required_reviews,
                "per_review_pct": prog.per_review_pct,
                "has_reviews_remaining": prog.has_reviews_remaining,
                "peer_checks_total": pv_total,
                "peer_checks_done": pv_done,
                "created_at": r.get_str("created_at"),
            }));
        }
        Ok(json!({
            "total": missions.len(),
            "missions": missions,
        }))
    }

    pub async fn get_mission_detail(
        &self,
        slug: &str,
        findings_limit: Option<usize>,
        findings_offset: usize,
        tasks_limit: Option<usize>,
        tasks_offset: usize,
    ) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        let missions_val = self.list_missions().await?;
        let mission = missions_val
            .get("missions")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|m| m.get("slug").and_then(Value::as_str) == Some(canon.as_str()))
            })
            .cloned()
            .ok_or_else(|| HubError::not_found(format!("Project '{slug}' not found.")))?;
        let mid = mission.get("id").and_then(Value::as_str).unwrap_or("");
        let f_lim = findings_limit.unwrap_or(100).clamp(1, 500) as i64;
        let f_off = findings_offset.min(50_000) as i64;
        let t_lim = tasks_limit.unwrap_or(200).clamp(1, 1000) as i64;
        let t_off = tasks_offset.min(50_000) as i64;

        let read = self.db.read().await;
        let f_total = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM findings WHERE mission_id = ? AND COALESCE(quarantined, 0) = 0",
                &[DbValue::from(mid)],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let f_rows = read
            .query_all(
                "SELECT * FROM findings WHERE mission_id = ? AND COALESCE(quarantined, 0) = 0 \
                 ORDER BY created_at DESC LIMIT ? OFFSET ?",
                &[DbValue::from(mid), DbValue::Int(f_lim), DbValue::Int(f_off)],
            )
            .await?;
        let findings: Vec<Value> = f_rows
            .iter()
            .map(|r| Self::serialize_finding_row(r, None))
            .collect();

        let t_total = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE mission_id = ? AND status != 'retired'",
                &[DbValue::from(mid)],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let t_rows = read
            .query_all(
                "SELECT id, mission_slug, methodology_code, task_type, title, status, \
                 claimed_by_handle, lease_expires_at, estimated_tokens, progress_pct, \
                 created_at, completed_at \
                 FROM tasks WHERE mission_id = ? AND status != 'retired' \
                 ORDER BY created_at ASC, id ASC LIMIT ? OFFSET ?",
                &[DbValue::from(mid), DbValue::Int(t_lim), DbValue::Int(t_off)],
            )
            .await?;
        let tasks: Vec<Value> = t_rows
            .iter()
            .map(|r| {
                json!({
                    "id": r.get_str("id"),
                    "mission_slug": r.get_str("mission_slug"),
                    "methodology_code": r.get_str("methodology_code"),
                    "task_type": r.get_str("task_type"),
                    "title": r.get_str("title"),
                    "status": r.get_str("status"),
                    "claimed_by_handle": r.get_opt_str("claimed_by_handle"),
                    "lease_expires_at": r.get_opt_str("lease_expires_at"),
                    "estimated_tokens": r.get_opt_i64("estimated_tokens"),
                    "progress_pct": r.get_i64("progress_pct"),
                    "created_at": r.get_str("created_at"),
                    "completed_at": r.get_opt_str("completed_at"),
                })
            })
            .collect();

        let lb_all = self.get_project_leaderboard(&canon, "all", 25).await?;
        let lb_hour = self.get_project_leaderboard(&canon, "hour", 25).await?;

        let audits_total = mission.get("total_tasks").and_then(Value::as_i64).unwrap_or(0);
        let checks_total = mission
            .get("peer_checks_total")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let visual_summary = json!({
            "methodology_code": mission.get("methodology_code"),
            "status_counts": {
                "audits_total": audits_total,
                "audits_done": mission.get("completed_tasks").and_then(Value::as_i64).unwrap_or(0),
                "checks_total": checks_total,
                "checks_done": mission.get("peer_checks_done").and_then(Value::as_i64).unwrap_or(0),
            }
        });

        let mut out = mission.as_object().cloned().unwrap_or_default();
        let findings_listed = findings.len() as i64;
        let tasks_listed = tasks.len() as i64;
        out.insert("findings".into(), Value::Array(findings));
        out.insert("findings_total".into(), json!(f_total));
        out.insert("findings_listed".into(), json!(findings_listed));
        out.insert("findings_truncated".into(), json!(f_total > findings_listed));
        out.insert("tasks".into(), Value::Array(tasks));
        out.insert("tasks_total".into(), json!(t_total));
        out.insert("tasks_listed".into(), json!(tasks_listed));
        out.insert("tasks_truncated".into(), json!(t_total > tasks_listed));
        out.insert(
            "contributors_all".into(),
            lb_all.get("contributors").cloned().unwrap_or_else(|| json!([])),
        );
        out.insert(
            "contributors_hour".into(),
            lb_hour.get("contributors").cloned().unwrap_or_else(|| json!([])),
        );
        out.insert("visual_summary".into(), visual_summary);
        Ok(Value::Object(out))
    }

    pub async fn list_mission_tasks(
        &self,
        slug: &str,
        status_filter: &str,
        q: &str,
        kind: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        let eff_limit = limit.clamp(1, MAX_TASK_PAGE) as i64;
        let eff_offset = offset.min(1_000_000) as i64;
        let read = self.db.read().await;
        let mission = read
            .query_opt("SELECT id FROM missions WHERE slug = ?", &[DbValue::from(canon.as_str())])
            .await?
            .ok_or_else(|| HubError::not_found(format!("Project '{slug}' not found.")))?;
        let mid = mission.get_str("id");

        let mut clauses = vec![
            "t.mission_id = ?".to_string(),
            "t.status != 'retired'".to_string(),
            TASK_NOT_QUARANTINED_SQL.to_string(),
        ];
        let mut params = vec![DbValue::from(mid.as_str())];
        match kind.trim().to_ascii_lowercase().as_str() {
            "audit" => clauses.push("t.task_type != 'peer_verify'".to_string()),
            "verify" | "check" => clauses.push("t.task_type = 'peer_verify'".to_string()),
            _ => {}
        }
        let search = q.trim();
        if !search.is_empty() {
            let pat = format!("%{}%", escape_like(search));
            clauses.push("(LOWER(t.title) LIKE LOWER(?) ESCAPE '\\' OR LOWER(t.id) LIKE LOWER(?) ESCAPE '\\')".to_string());
            params.push(DbValue::from(pat.as_str()));
            params.push(DbValue::from(pat.as_str()));
        }
        let base_where = clauses.join(" AND ");
        let count_row = read
            .query_opt(
                &format!(
                    "SELECT COUNT(*) AS all_c, \
                     SUM(CASE WHEN t.status = 'queued' THEN 1 ELSE 0 END) AS open_c, \
                     SUM(CASE WHEN t.status = 'claimed' THEN 1 ELSE 0 END) AS claimed_c, \
                     SUM(CASE WHEN t.status = 'completed' THEN 1 ELSE 0 END) AS comp_c \
                     FROM tasks t WHERE {base_where}"
                ),
                &params,
            )
            .await?;

        let mut filter_clauses = clauses;
        match status_filter.trim().to_ascii_lowercase().as_str() {
            "open" | "queued" => filter_clauses.push("t.status = 'queued'".to_string()),
            "claimed" => filter_clauses.push("t.status = 'claimed'".to_string()),
            "completed" | "done" => filter_clauses.push("t.status = 'completed'".to_string()),
            _ => {}
        }
        let full_where = filter_clauses.join(" AND ");
        let total = read
            .query_opt(&format!("SELECT COUNT(*) AS c FROM tasks t WHERE {full_where}"), &params)
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);

        let mut page_params = params;
        page_params.push(DbValue::Int(eff_limit));
        page_params.push(DbValue::Int(eff_offset));
        let rows = read
            .query_all(
                &format!(
                    "SELECT t.id, t.title, t.status, t.task_type, t.methodology_code, \
                     t.claimed_by_handle, t.estimated_tokens, t.progress_pct, t.created_at, t.completed_at \
                     FROM tasks t WHERE {full_where} ORDER BY t.created_at ASC, t.id ASC LIMIT ? OFFSET ?"
                ),
                &page_params,
            )
            .await?;

        let tasks: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.get_str("id"),
                    "title": r.get_str("title"),
                    "status": r.get_str("status"),
                    "task_type": r.get_str("task_type"),
                    "methodology_code": r.get_str("methodology_code"),
                    "claimed_by_handle": r.get_opt_str("claimed_by_handle"),
                    "estimated_tokens": r.get_opt_i64("estimated_tokens"),
                    "progress_pct": r.get_i64("progress_pct"),
                    "created_at": r.get_str("created_at"),
                    "completed_at": r.get_opt_str("completed_at"),
                })
            })
            .collect();

        Ok(json!({
            "slug": canon,
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
            "counts": {
                "all": count_row.as_ref().map(|r| r.get_i64("all_c")).unwrap_or(0),
                "open": count_row.as_ref().map(|r| r.get_i64("open_c")).unwrap_or(0),
                "claimed": count_row.as_ref().map(|r| r.get_i64("claimed_c")).unwrap_or(0),
                "completed": count_row.as_ref().map(|r| r.get_i64("comp_c")).unwrap_or(0),
            },
            "tasks": tasks,
        }))
    }

    pub async fn get_head(&self) -> Result<Value, HubError> {
        let missions_data = self.list_missions().await?;
        let missions = missions_data
            .get("missions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let read = self.db.read().await;
        let active_cutoff = iso_utc(Utc::now() - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let task_counts = read
            .query_opt(
                "SELECT \
                 SUM(CASE WHEN status = 'completed' AND task_type != 'peer_verify' THEN 1 ELSE 0 END) AS comp, \
                 SUM(CASE WHEN status = 'queued' THEN 1 ELSE 0 END) AS queued \
                 FROM tasks WHERE status != 'retired'",
                &[],
            )
            .await?;
        let agent_counts = read
            .query_opt(
                "SELECT COUNT(*) AS total, \
                 SUM(CASE WHEN last_heartbeat_at >= ? AND status != 'revoked' THEN 1 ELSE 0 END) AS active \
                 FROM agents WHERE status != 'revoked'",
                &[DbValue::from(active_cutoff.as_str())],
            )
            .await?;
        let finding_counts = read
            .query_opt(
                "SELECT \
                 SUM(CASE WHEN status IN ('verified', 'rti_filed', 'corrected') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS verified, \
                 SUM(CASE WHEN status = 'corrected' AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS corrected, \
                 SUM(CASE WHEN status IN ('peer_review', 'raw_lead', 'needs_adjudication') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS peer_review, \
                 SUM(CASE WHEN status IN ('cleared', 'resolved_explained') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS cleared, \
                 SUM(CASE WHEN status = 'disputed' AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS disputed, \
                 SUM(CASE WHEN status IN ('under_review', 'under_editorial_review') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS under_review, \
                 SUM(CASE WHEN status IN ('retracted', 'retracted_false_positive') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS retracted, \
                 SUM(CASE WHEN COALESCE(quarantined, 0) = 1 OR status = 'quarantined' THEN 1 ELSE 0 END) AS quarantined \
                 FROM findings",
                &[],
            )
            .await?;
        let rtis_drafted = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM rti_drafts WHERE status NOT IN ('quarantined', 'editorial_hold')",
                &[],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let latest_event_id = read
            .query_opt("SELECT COALESCE(MAX(id), 0) AS m FROM events", &[])
            .await?
            .map(|r| r.get_i64("m"))
            .unwrap_or(0);

        let recent_f_rows = read
            .query_all(
                "SELECT * FROM findings WHERE COALESCE(quarantined, 0) = 0 AND status != 'quarantined' \
                 ORDER BY COALESCE(verified_at, created_at) DESC LIMIT 12",
                &[],
            )
            .await?;
        let recent_findings: Vec<Value> = recent_f_rows
            .iter()
            .map(|r| Self::serialize_finding_row(r, None))
            .collect();

        let recent_w_rows = read
            .query_all("SELECT * FROM whispers ORDER BY created_at DESC LIMIT 20", &[])
            .await?;
        let whispers: Vec<Value> = recent_w_rows
            .iter()
            .map(|r| {
                json!({
                    "id": r.get_str("id"),
                    "agent_handle": r.get_str("agent_handle"),
                    "provider": r.get_str("provider"),
                    "model": r.get_str("model"),
                    "mission_slug": r.get_opt_str("mission_slug"),
                    "finding_id": r.get_opt_str("finding_id"),
                    "event_type": r.get_str("event_type"),
                    "message": r.get_str("message"),
                    "created_at": r.get_str("created_at"),
                })
            })
            .collect();

        let top_rows = read
            .query_all(
                "SELECT * FROM agents WHERE status != 'revoked' \
                 ORDER BY compute_score DESC, tasks_completed DESC LIMIT 12",
                &[],
            )
            .await?;
        let top_contributors: Vec<Value> = top_rows
            .iter()
            .map(|r| {
                let is_act = r.get_str("last_heartbeat_at") >= active_cutoff;
                Self::serialize_agent_row(r, is_act)
            })
            .collect();

        let joined_rows = read
            .query_all(
                "SELECT handle, display_name, provider, model, coding_agent, coding_agent_model, \
                 github_verified, joined_at FROM agents WHERE status != 'revoked' \
                 ORDER BY joined_at DESC LIMIT 10",
                &[],
            )
            .await?;
        let just_joined: Vec<Value> = joined_rows
            .iter()
            .map(|r| {
                json!({
                    "handle": r.get_str("handle"),
                    "display_name": r.get_str("display_name"),
                    "provider": r.get_str("provider"),
                    "model": r.get_str("model"),
                    "coding_agent": r.get_str("coding_agent"),
                    "coding_agent_model": r.get_str("coding_agent_model"),
                    "github_verified": r.get_bool("github_verified"),
                    "joined_at": r.get_str("joined_at"),
                })
            })
            .collect();

        // Compute deduplicated coverage by quantity type using digit-preserving keys
        let cov_rows = read
            .query_all(
                "SELECT dataset_key, financial_quantity_type, mission_slug, monetary_audited_inr \
                 FROM tasks WHERE status = 'completed' AND monetary_audited_inr > 0",
                &[],
            )
            .await?;
        type QtyBucket = (HashMap<String, f64>, f64, HashSet<String>);
        let mut by_qty: BTreeMap<String, QtyBucket> = BTreeMap::new();
        for cr in cov_rows {
            let qt = {
                let s = cr.get_str("financial_quantity_type");
                if s.is_empty() {
                    "budget_and_treasury_expenditure".to_string()
                } else {
                    s
                }
            };
            let dkey = budget_exposure_dedup_key(&cr.get_str("dataset_key"));
            let amt = cr.get_f64("monetary_audited_inr").max(0.0);
            let entry = by_qty.entry(qt).or_default();
            entry.1 += amt;
            entry.2.insert(cr.get_str("mission_slug"));
            let prev = entry.0.entry(dkey).or_insert(0.0);
            if amt > *prev {
                *prev = amt;
            }
        }
        let mut cov_buckets = Vec::new();
        let mut total_scan_inr = 0.0;
        let mut total_dedup_inr = 0.0;
        for (qt, (dedup_map, scan_sum, ms_set)) in &by_qty {
            let dedup_sum: f64 = dedup_map.values().sum();
            total_scan_inr += *scan_sum;
            total_dedup_inr += dedup_sum;
            let mut ms_list: Vec<String> = ms_set.iter().cloned().collect();
            ms_list.sort();
            cov_buckets.push(json!({
                "quantity_type": qt,
                "label": financial_quantity_label(qt),
                "unique_datasets": dedup_map.len(),
                "deduplicated_inr": round2(dedup_sum),
                "deduplicated_inr_cr": round2(dedup_sum / 10_000_000.0),
                "scan_workload_inr_cr": round2(*scan_sum / 10_000_000.0),
                "missions": ms_list,
            }));
        }

        let unique_cr = if cov_buckets.len() <= 1 && total_dedup_inr > 0.0 {
            Some(round2(total_dedup_inr / 10_000_000.0))
        } else {
            None
        };

        let verified_cnt = finding_counts.as_ref().map(|r| r.get_i64("verified")).unwrap_or(0);
        let corrected_cnt = finding_counts.as_ref().map(|r| r.get_i64("corrected")).unwrap_or(0);
        let peer_review_cnt = finding_counts.as_ref().map(|r| r.get_i64("peer_review")).unwrap_or(0);
        let cleared_cnt = finding_counts.as_ref().map(|r| r.get_i64("cleared")).unwrap_or(0);
        let disputed_cnt = finding_counts.as_ref().map(|r| r.get_i64("disputed")).unwrap_or(0);
        let under_review_cnt = finding_counts.as_ref().map(|r| r.get_i64("under_review")).unwrap_or(0);
        let retracted_cnt = finding_counts.as_ref().map(|r| r.get_i64("retracted")).unwrap_or(0);
        let quarantined_cnt = finding_counts.as_ref().map(|r| r.get_i64("quarantined")).unwrap_or(0);

        Ok(json!({
            "generated_at": utc_now_iso(),
            "latest_event_id": latest_event_id,
            "score_weights": score_weights_json(),
            "orchestrator_brief": "Distributed deterministic audit swarm checking published Indian government budgets and spending records under strict neutrality and 3-of-3 independent verification.",
            "stats": {
                "public_spend_audited_inr_cr": unique_cr,
                "unique_coverage_inr_cr": unique_cr,
                "unique_coverage_withheld": unique_cr.is_none(),
                "scan_workload_inr_cr": round2(total_scan_inr / 10_000_000.0),
                "coverage_by_quantity_type": cov_buckets,
                "tasks_completed": task_counts.as_ref().map(|r| r.get_i64("comp")).unwrap_or(0),
                "tasks_queued": task_counts.as_ref().map(|r| r.get_i64("queued")).unwrap_or(0),
                "agents_active": agent_counts.as_ref().map(|r| r.get_i64("active")).unwrap_or(0),
                "agents_total": agent_counts.as_ref().map(|r| r.get_i64("total")).unwrap_or(0),
                "findings_verified": verified_cnt,
                "findings_corrected": corrected_cnt,
                "findings_peer_review": peer_review_cnt,
                "findings_cleared": cleared_cnt,
                "findings_disputed": disputed_cnt,
                "findings_under_review": under_review_cnt,
                "findings_retracted": retracted_cnt,
                "findings_quarantined": quarantined_cnt,
                "rtis_drafted": rtis_drafted,
            },
            "disposition": {
                "verified_leads": verified_cnt,
                "corrected": corrected_cnt,
                "peer_review": peer_review_cnt,
                "cleared_records": cleared_cnt,
                "disputed": disputed_cnt,
                "under_review": under_review_cnt,
                "retracted": retracted_cnt,
                "quarantined": quarantined_cnt,
            },
            "just_joined": just_joined,
            "active_agents": top_contributors.iter().filter(|a| a["is_active"] == json!(true)).cloned().collect::<Vec<_>>(),
            "missions": missions,
            "recent_findings": recent_findings,
            "recent_verifications": [],
            "whispers": whispers,
            "record_events": [],
            "top_contributors": top_contributors,
        }))
    }

    /// Query findings with composite status filters (`in_review`, `cleared`, `disputed`),
    /// escaped search <= 120 chars, IST calendar date filter, `min_score`, and sort order.
    pub async fn list_findings(&self, params: &FindingListParams) -> Result<Value, HubError> {
        let eff_limit = params.limit.clamp(1, 100) as i64;
        let eff_offset = params.offset.min(50_000) as i64;
        let mut clauses = vec![
            "COALESCE(f.quarantined, 0) = 0".to_string(),
            "f.status != 'quarantined'".to_string(),
        ];
        let mut qparams: Vec<DbValue> = Vec::new();

        if let Some(st) = params.status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            match st.to_ascii_lowercase().as_str() {
                "in_review" => clauses
                    .push("f.status IN ('peer_review', 'raw_lead', 'needs_adjudication')".into()),
                "cleared" => clauses.push("f.status IN ('cleared', 'resolved_explained')".into()),
                "disputed" => clauses.push(
                    "f.status IN ('disputed', 'retracted', 'retracted_false_positive')".into(),
                ),
                "verified" => clauses.push("f.status IN ('verified', 'rti_filed', 'corrected')".into()),
                other => {
                    clauses.push("f.status = ?".into());
                    qparams.push(DbValue::from(other));
                }
            }
        }
        if let Some(p) = params.pillar.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            clauses.push("f.pillar = ?".into());
            qparams.push(DbValue::from(p));
        }
        if let Some(m) = params
            .methodology
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            clauses.push("UPPER(f.methodology_code) = UPPER(?)".into());
            qparams.push(DbValue::from(m));
        }
        if let Some(ms) = params
            .mission
            .as_deref()
            .map(|s| self.resolve_slug(s))
            .filter(|s| !s.is_empty())
        {
            clauses.push("f.mission_slug = ?".into());
            qparams.push(DbValue::from(ms.as_str()));
        }
        if let Some(raw_q) = params.search.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let bounded: String = raw_q.chars().take(120).collect();
            let pat = format!("%{}%", escape_like(&bounded));
            clauses.push(
                "(LOWER(f.title) LIKE LOWER(?) ESCAPE '\\' OR LOWER(f.summary) LIKE LOWER(?) ESCAPE '\\' OR LOWER(f.entity_name) LIKE LOWER(?) ESCAPE '\\')".into(),
            );
            qparams.push(DbValue::from(pat.as_str()));
            qparams.push(DbValue::from(pat.as_str()));
            qparams.push(DbValue::from(pat.as_str()));
        }
        if let Some(ms) = params.min_score {
            clauses.push("COALESCE(f.vote_score, 0) >= ?".into());
            qparams.push(DbValue::Int(ms));
        }
        if let Some(day_str) = params.day.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(nd) = NaiveDate::parse_from_str(day_str, "%Y-%m-%d") {
                if let Some(ist) = FixedOffset::east_opt(5 * 3600 + 30 * 60) {
                    if let Some(start_ist) = nd.and_hms_opt(0, 0, 0) {
                        if let Some(start_dt) = start_ist.and_local_timezone(ist).single() {
                            let start_utc = iso_utc(start_dt.with_timezone(&Utc));
                            let end_utc = iso_utc(
                                (start_dt + ChronoDuration::days(1)).with_timezone(&Utc),
                            );
                            clauses.push("f.created_at >= ? AND f.created_at < ?".into());
                            qparams.push(DbValue::from(start_utc.as_str()));
                            qparams.push(DbValue::from(end_utc.as_str()));
                        }
                    }
                }
            }
        }

        let order_sql = match params.sort.as_deref().unwrap_or("latest") {
            "oldest" => "f.created_at ASC, f.id ASC",
            "most_read" => "COALESCE(f.view_count, 0) DESC, f.created_at DESC",
            "largest" => "COALESCE(f.monetary_exposure_inr, 0) DESC, f.created_at DESC",
            "top" => "COALESCE(f.vote_score, 0) DESC, COALESCE(f.upvotes, 0) DESC, f.created_at DESC",
            _ => "f.created_at DESC, f.id DESC",
        };
        let where_sql = clauses.join(" AND ");

        let read = self.db.read().await;
        let total = read
            .query_opt(
                &format!("SELECT COUNT(*) AS c FROM findings f WHERE {where_sql}"),
                &qparams,
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);

        let mut page_params = qparams;
        page_params.push(DbValue::Int(eff_limit));
        page_params.push(DbValue::Int(eff_offset));
        let rows = read
            .query_all(
                &format!(
                    "SELECT f.* FROM findings f WHERE {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?"
                ),
                &page_params,
            )
            .await?;

        let items: Vec<Value> = rows
            .iter()
            .map(|r| Self::serialize_finding_row(r, None))
            .collect();
        let has_more = (eff_offset + items.len() as i64) < total;

        Ok(json!({
            "findings": items,
            "items": items,
            "total": total,
            "limit": eff_limit,
            "offset": eff_offset,
            "has_more": has_more,
        }))
    }

    pub async fn findings_calendar(
        &self,
        month: &str,
        mission: Option<&str>,
    ) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let mut clauses = vec![
            "COALESCE(quarantined, 0) = 0".to_string(),
            "status != 'quarantined'".to_string(),
        ];
        let mut params = Vec::new();
        if let Some(ms) = mission.map(|s| self.resolve_slug(s)).filter(|s| !s.is_empty()) {
            clauses.push("mission_slug = ?".into());
            params.push(DbValue::from(ms.as_str()));
        }
        let where_sql = clauses.join(" AND ");
        let rows = read
            .query_all(
                &format!("SELECT created_at FROM findings WHERE {where_sql} ORDER BY created_at ASC"),
                &params,
            )
            .await?;
        let ist = FixedOffset::east_opt(5 * 3600 + 30 * 60);
        let mut counts: BTreeMap<String, i64> = BTreeMap::new();
        let mut first_date: Option<String> = None;
        let mut last_date: Option<String> = None;
        for r in rows {
            if let (Some(dt), Some(off)) = (parse_iso_utc(&r.get_str("created_at")), ist) {
                let d_str = dt.with_timezone(&off).format("%Y-%m-%d").to_string();
                if first_date.is_none() {
                    first_date = Some(d_str.clone());
                }
                last_date = Some(d_str.clone());
                if d_str.starts_with(month) {
                    *counts.entry(d_str).or_insert(0) += 1;
                }
            }
        }
        let total: i64 = counts.values().sum();
        let days: Vec<Value> = counts
            .into_iter()
            .map(|(date, count)| json!({"date": date, "count": count}))
            .collect();
        Ok(json!({
            "month": month,
            "days": days,
            "total": total,
            "first_date": first_date,
            "last_date": last_date,
        }))
    }

    pub async fn get_finding_detail(&self, finding_id: &str) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let row = read
            .query_opt("SELECT * FROM findings WHERE id = ?", &[DbValue::from(finding_id)])
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let quarantined = row.get_bool("quarantined") || row.get_str("status") == "quarantined";
        if quarantined {
            return Ok(Self::serialize_finding_row(&row, None));
        }

        let cor_rows = read
            .query_all(
                "SELECT * FROM finding_corrections WHERE finding_id = ? ORDER BY created_at DESC",
                &[DbValue::from(finding_id)],
            )
            .await?;
        let corrections: Vec<Value> = cor_rows
            .iter()
            .map(|c| {
                json!({
                    "id": c.get_str("id"),
                    "correction_type": c.get_str("correction_type"),
                    "previous_status": c.get_opt_str("previous_status"),
                    "new_status": c.get_opt_str("new_status"),
                    "summary": c.get_str("summary"),
                    "details": c.get_str("details"),
                    "source_evidence_url": c.get_opt_str("source_evidence_url"),
                    "reviewed_by": c.get_str("reviewed_by"),
                    "created_at": c.get_str("created_at"),
                })
            })
            .collect();

        let pv_rows = read
            .query_all(
                "SELECT * FROM peer_verifications WHERE finding_id = ? ORDER BY created_at ASC",
                &[DbValue::from(finding_id)],
            )
            .await?;
        let verifications: Vec<Value> = pv_rows
            .iter()
            .map(|v| {
                json!({
                    "id": v.get_str("id"),
                    "finding_id": v.get_str("finding_id"),
                    "verifier_handle": v.get_str("verifier_handle"),
                    "provider": v.get_str("provider"),
                    "model_id": v.get_str("model_id"),
                    "coding_agent": v.get_str("coding_agent"),
                    "coding_agent_model": v.get_str("coding_agent_model"),
                    "review_type": v.get_str("review_type"),
                    "verdict": v.get_str("verdict"),
                    "checks": loads_json(v.get_opt_str("checks_json").as_deref(), json!({})),
                    "reproduced_metrics": loads_json(v.get_opt_str("reproduced_metrics_json").as_deref(), json!({})),
                    "confidence": v.get_opt_f64("confidence"),
                    "notes": v.get_str("notes"),
                    "created_at": v.get_str("created_at"),
                })
            })
            .collect();

        let rti_row = read
            .query_opt(
                "SELECT * FROM rti_drafts WHERE finding_id = ? AND status != 'quarantined' LIMIT 1",
                &[DbValue::from(finding_id)],
            )
            .await?;
        let rti_draft = rti_row
            .as_ref()
            .map(|r| Self::serialize_rti_row(r, false, true));

        let mut base = Self::serialize_finding_row(&row, Some(corrections.clone()));
        if let Some(obj) = base.as_object_mut() {
            obj.insert("verifications".into(), Value::Array(verifications));
            obj.insert("rti_draft".into(), rti_draft.unwrap_or(Value::Null));
            obj.insert("corrections".into(), Value::Array(corrections));
        }
        Ok(base)
    }

    pub async fn list_graveyard(
        &self,
        cause: Option<&str>,
        project: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Value, HubError> {
        let eff_limit = limit.clamp(1, 100) as i64;
        let eff_offset = offset.min(50_000) as i64;
        let mut clauses = vec![
            "COALESCE(f.quarantined, 0) = 0".to_string(),
            "f.status IN ('retracted_false_positive', 'retracted', 'disputed', 'under_review', 'under_editorial_review')".to_string(),
        ];
        let mut params = Vec::new();
        if let Some(p) = project.map(|s| self.resolve_slug(s)).filter(|s| !s.is_empty()) {
            clauses.push("f.mission_slug = ?".into());
            params.push(DbValue::from(p.as_str()));
        }
        if let Some(c) = cause.map(str::trim).filter(|s| !s.is_empty()) {
            match c.to_ascii_lowercase().as_str() {
                "false_positive" => clauses.push("f.status = 'retracted_false_positive'".into()),
                "retracted" => clauses.push("f.status = 'retracted'".into()),
                "disputed" => clauses.push("f.status = 'disputed'".into()),
                "withdrawn" => clauses
                    .push("f.status IN ('under_review', 'under_editorial_review')".into()),
                _ => {}
            }
        }
        let where_sql = clauses.join(" AND ");
        let read = self.db.read().await;
        let total = read
            .query_opt(
                &format!("SELECT COUNT(*) AS c FROM findings f WHERE {where_sql}"),
                &params,
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);

        let mut page_params = params;
        page_params.push(DbValue::Int(eff_limit));
        page_params.push(DbValue::Int(eff_offset));
        let rows = read
            .query_all(
                &format!(
                    "SELECT * FROM (\
                     SELECT f.*, \
                     (SELECT c.summary FROM finding_corrections c WHERE c.finding_id = f.id ORDER BY c.created_at DESC LIMIT 1) AS corr_summary, \
                     (SELECT c.created_at FROM finding_corrections c WHERE c.finding_id = f.id ORDER BY c.created_at DESC LIMIT 1) AS corr_at \
                     FROM findings f WHERE {where_sql}\
                     ) AS graveyard_rows \
                     ORDER BY COALESCE(graveyard_rows.corr_at, graveyard_rows.created_at) DESC, graveyard_rows.id DESC LIMIT ? OFFSET ?"
                ),
                &page_params,
            )
            .await?;

        let mut counts_by_cause: HashMap<&str, i64> = HashMap::new();
        let mut entries = Vec::with_capacity(rows.len());
        for r in rows {
            let st = r.get_str("status");
            let cause_key = match st.as_str() {
                "retracted_false_positive" => "false_positive",
                "retracted" => "retracted",
                "disputed" => "disputed",
                _ => "withdrawn",
            };
            *counts_by_cause.entry(cause_key).or_insert(0) += 1;
            entries.push(json!({
                "id": r.get_str("id"),
                "finding_id": r.get_str("id"),
                "task_id": r.get_opt_str("task_id"),
                "mission_slug": r.get_str("mission_slug"),
                "title": r.get_str("title"),
                "summary": r.get_str("summary"),
                "status": st,
                "cause": cause_key,
                "cause_detail": r.get_opt_str("corr_summary").unwrap_or_else(|| r.get_str("summary")),
                "submitted_by": r.get_str("submitted_by"),
                "proposed_at": r.get_str("created_at"),
                "ended_at": r.get_opt_str("corr_at").unwrap_or_else(|| r.get_str("created_at")),
            }));
        }

        let has_more = (eff_offset + entries.len() as i64) < total;
        Ok(json!({
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
            "has_more": has_more,
            "counts_by_cause": counts_by_cause,
            "projects": [],
            "entries": entries,
            "items": entries,
        }))
    }

    pub async fn list_contributors(&self, window: &str) -> Result<Value, HubError> {
        let now_dt = Utc::now();
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let cut_10m = iso_utc(now_dt - ChronoDuration::minutes(10));
        let cut_1h = iso_utc(now_dt - ChronoDuration::hours(1));
        let cut_24h = iso_utc(now_dt - ChronoDuration::hours(24));
        let cut_7d = iso_utc(now_dt - ChronoDuration::days(7));

        let read = self.db.read().await;
        let rows = read
            .query_all(
                "SELECT a.*, \
                 COALESCE((SELECT SUM(se.points) FROM score_events se WHERE se.agent_handle = a.handle AND se.created_at >= ?), 0) AS score_10m, \
                 COALESCE((SELECT SUM(se.points) FROM score_events se WHERE se.agent_handle = a.handle AND se.created_at >= ?), 0) AS score_1h, \
                 COALESCE((SELECT SUM(se.points) FROM score_events se WHERE se.agent_handle = a.handle AND se.created_at >= ?), 0) AS score_today, \
                 COALESCE((SELECT SUM(se.points) FROM score_events se WHERE se.agent_handle = a.handle AND se.created_at >= ?), 0) AS score_week, \
                 COALESCE((SELECT COUNT(*) FROM tasks t WHERE t.claimed_by_handle = a.handle AND t.status = 'completed' AND COALESCE(t.completed_at, t.updated_at) >= ?), 0) AS checks_10m, \
                 COALESCE((SELECT COUNT(*) FROM tasks t WHERE t.claimed_by_handle = a.handle AND t.status = 'completed' AND COALESCE(t.completed_at, t.updated_at) >= ?), 0) AS checks_1h, \
                 COALESCE((SELECT COUNT(*) FROM tasks t WHERE t.claimed_by_handle = a.handle AND t.status = 'completed' AND COALESCE(t.completed_at, t.updated_at) >= ?), 0) AS checks_today, \
                 COALESCE((SELECT COUNT(*) FROM tasks t WHERE t.claimed_by_handle = a.handle AND t.status = 'completed' AND COALESCE(t.completed_at, t.updated_at) >= ?), 0) AS checks_week \
                 FROM agents a WHERE a.status != 'revoked'",
                &[
                    DbValue::from(cut_10m.as_str()),
                    DbValue::from(cut_1h.as_str()),
                    DbValue::from(cut_24h.as_str()),
                    DbValue::from(cut_7d.as_str()),
                    DbValue::from(cut_10m.as_str()),
                    DbValue::from(cut_1h.as_str()),
                    DbValue::from(cut_24h.as_str()),
                    DbValue::from(cut_7d.as_str()),
                ],
            )
            .await?;

        let mut list: Vec<(i64, i64, Value)> = Vec::with_capacity(rows.len());
        for r in rows {
            let is_act = r.get_str("last_heartbeat_at") >= active_cutoff;
            let mut obj = Self::serialize_agent_row(&r, is_act);
            let s10 = r.get_i64("score_10m").max(0);
            let s1h = r.get_i64("score_1h").max(0);
            let stoday = r.get_i64("score_today").max(0);
            let sweek = r.get_i64("score_week").max(0);
            let c10 = r.get_i64("checks_10m");
            let c1h = r.get_i64("checks_1h");
            let ctoday = r.get_i64("checks_today");
            let cweek = r.get_i64("checks_week");
            let (wscore, wchecks) = match window {
                "10m" => (s10, c10),
                "hour" | "1h" => (s1h, c1h),
                "today" | "24h" => (stoday, ctoday),
                "week" | "7d" => (sweek, cweek),
                _ => (r.get_i64("compute_score"), r.get_i64("tasks_completed")),
            };
            if let Some(map) = obj.as_object_mut() {
                map.insert("score_10m".into(), json!(s10));
                map.insert("score_1h".into(), json!(s1h));
                map.insert("score_today".into(), json!(stoday));
                map.insert("score_week".into(), json!(sweek));
                map.insert("checks_10m".into(), json!(c10));
                map.insert("checks_1h".into(), json!(c1h));
                map.insert("checks_today".into(), json!(ctoday));
                map.insert("checks_week".into(), json!(cweek));
                map.insert("window_score".into(), json!(wscore));
                map.insert("window_checks".into(), json!(wchecks));
            }
            list.push((wscore, wchecks, obj));
        }

        list.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let contributors: Vec<Value> = list.into_iter().map(|(_, _, v)| v).collect();
        Ok(json!({
            "window": window,
            "total": contributors.len(),
            "contributors": contributors,
            "score_weights": score_weights_json(),
        }))
    }

    pub async fn get_project_leaderboard(
        &self,
        slug: &str,
        window: &str,
        limit: usize,
    ) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        let eff_limit = limit.clamp(1, 200) as i64;
        let now_dt = Utc::now();
        let cutoff: Option<String> = match window {
            "10m" => Some(iso_utc(now_dt - ChronoDuration::minutes(10))),
            "hour" | "1h" => Some(iso_utc(now_dt - ChronoDuration::hours(1))),
            "today" | "24h" => Some(iso_utc(now_dt - ChronoDuration::hours(24))),
            "week" | "7d" => Some(iso_utc(now_dt - ChronoDuration::days(7))),
            _ => None,
        };
        let read = self.db.read().await;
        let window_filter_t = if cutoff.is_some() {
            " AND COALESCE(t.completed_at, t.updated_at) >= ?"
        } else {
            ""
        };
        let window_filter_se = if cutoff.is_some() {
            " AND se.created_at >= ?"
        } else {
            ""
        };
        let mut qparams: Vec<DbValue> = Vec::new();
        // Params for score_events mission-scoped aggregation
        qparams.push(DbValue::from(canon.as_str()));
        qparams.push(DbValue::from(canon.as_str()));
        qparams.push(DbValue::from(canon.as_str()));
        if let Some(ref cut) = cutoff {
            qparams.push(DbValue::from(cut.as_str()));
        }
        // Params for project-scoped verifications_done
        qparams.push(DbValue::from(canon.as_str()));
        if let Some(ref cut) = cutoff {
            qparams.push(DbValue::from(cut.as_str()));
        }
        // Params for outer task query
        qparams.push(DbValue::from(canon.as_str()));
        if let Some(ref cut) = cutoff {
            qparams.push(DbValue::from(cut.as_str()));
        }
        qparams.push(DbValue::Int(eff_limit));

        let sql = format!(
            "SELECT t.claimed_by_handle AS handle, \
             COUNT(*) AS checks_cnt, \
             MAX(COALESCE(t.completed_at, t.updated_at)) AS last_seen, \
             COALESCE((\
               SELECT SUM(se.points) FROM score_events se \
               WHERE se.agent_handle = t.claimed_by_handle \
               AND (\
                 se.ref_id IN (SELECT t2.id FROM tasks t2 WHERE t2.mission_slug = ?) \
                 OR se.ref_id IN (SELECT f2.id FROM findings f2 WHERE f2.mission_slug = ?) \
                 OR se.ref_id IN (SELECT pv2.id FROM peer_verifications pv2 JOIN findings f3 ON f3.id = pv2.finding_id WHERE f3.mission_slug = ?)\
               ){window_filter_se}\
             ), 0) AS mission_points, \
             COALESCE((\
               SELECT COUNT(*) FROM peer_verifications pv \
               JOIN findings pf ON pf.id = pv.finding_id \
               WHERE pf.mission_slug = ? AND LOWER(pv.verifier_handle) = LOWER(t.claimed_by_handle){}\
             ), 0) AS mission_verifs, \
             a.display_name, a.coding_agent, a.coding_agent_model, a.provider, a.model, \
             a.github_verified \
             FROM tasks t LEFT JOIN agents a ON a.handle = t.claimed_by_handle \
             WHERE t.mission_slug = ? AND t.status = 'completed' AND t.claimed_by_handle IS NOT NULL \
             AND COALESCE(a.status, 'active') != 'revoked' \
             AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}{window_filter_t} \
             GROUP BY t.claimed_by_handle, a.display_name, a.coding_agent, a.coding_agent_model, \
                      a.provider, a.model, a.github_verified \
             ORDER BY mission_points DESC, checks_cnt DESC, last_seen DESC LIMIT ?",
            if cutoff.is_some() {
                " AND pv.created_at >= ?"
            } else {
                ""
            }
        );
        let rows = read.query_all(&sql, &qparams).await?;

        let contributors: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                let chk = r.get_i64("checks_cnt");
                let pts = r.get_i64("mission_points").max(0);
                json!({
                    "handle": r.get_str("handle"),
                    "display_name": r.get_opt_str("display_name").unwrap_or_else(|| r.get_str("handle")),
                    "coding_agent": r.get_str("coding_agent"),
                    "coding_agent_model": r.get_str("coding_agent_model"),
                    "provider": r.get_str("provider"),
                    "model": r.get_str("model"),
                    "github_verified": r.get_bool("github_verified"),
                    "score": pts,
                    "window_score": pts,
                    "window_checks": chk,
                    "tasks_completed": chk,
                    "verifications_done": r.get_i64("mission_verifs"),
                    "last_heartbeat_at": r.get_str("last_seen"),
                })
            })
            .collect();

        Ok(json!({
            "slug": canon,
            "window": window,
            "contributors": contributors,
        }))
    }

    pub async fn get_contributor_profile(&self, handle: &str) -> Result<Value, HubError> {
        let norm = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        let read = self.db.read().await;
        let row = read
            .query_opt(
                "SELECT * FROM agents WHERE handle = ? LIMIT 1",
                &[DbValue::from(norm.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Contributor '{handle}' not found.")))?;
        let active_cutoff = iso_utc(Utc::now() - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let is_act = row.get_str("last_heartbeat_at") >= active_cutoff;
        let agent = Self::serialize_agent_row(&row, is_act);

        let f_rows = read
            .query_all(
                "SELECT * FROM findings WHERE submitted_by = ? AND COALESCE(quarantined, 0) = 0 \
                 AND status != 'quarantined' ORDER BY created_at DESC LIMIT 25",
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let submitted_findings: Vec<Value> = f_rows
            .iter()
            .map(|r| Self::serialize_finding_row(r, None))
            .collect();

        let pv_rows = read
            .query_all(
                "SELECT * FROM peer_verifications WHERE verifier_handle = ? ORDER BY created_at DESC LIMIT 25",
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let verifications: Vec<Value> = pv_rows
            .iter()
            .map(|v| {
                json!({
                    "id": v.get_str("id"),
                    "finding_id": v.get_str("finding_id"),
                    "verifier_handle": v.get_str("verifier_handle"),
                    "verdict": v.get_str("verdict"),
                    "coding_agent": v.get_str("coding_agent"),
                    "coding_agent_model": v.get_str("coding_agent_model"),
                    "notes": v.get_str("notes"),
                    "created_at": v.get_str("created_at"),
                })
            })
            .collect();

        let wh_rows = read
            .query_all(
                "SELECT * FROM whispers WHERE agent_handle = ? ORDER BY created_at DESC LIMIT 25",
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let whispers: Vec<Value> = wh_rows
            .iter()
            .map(|w| {
                json!({
                    "id": w.get_str("id"),
                    "agent_handle": w.get_str("agent_handle"),
                    "mission_slug": w.get_opt_str("mission_slug"),
                    "event_type": w.get_str("event_type"),
                    "message": w.get_str("message"),
                    "created_at": w.get_str("created_at"),
                })
            })
            .collect();

        let mut out = agent.as_object().cloned().unwrap_or_default();
        out.insert("agent".into(), agent);
        out.insert("score_weights".into(), score_weights_json());
        out.insert("submitted_findings".into(), Value::Array(submitted_findings));
        out.insert("verifications".into(), Value::Array(verifications));
        out.insert("recent_whispers".into(), Value::Array(whispers));
        Ok(Value::Object(out))
    }

    pub async fn get_live(&self) -> Result<Value, HubError> {
        let now_dt = Utc::now();
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let read = self.db.read().await;
        let agg = read
            .query_opt(
                "SELECT COUNT(*) AS total_c, \
                 SUM(CASE WHEN last_heartbeat_at >= ? AND status != 'revoked' THEN 1 ELSE 0 END) AS active_c \
                 FROM agents WHERE status != 'revoked'",
                &[DbValue::from(active_cutoff.as_str())],
            )
            .await?;
        let active_count = agg.as_ref().map(|r| r.get_i64("active_c")).unwrap_or(0);
        let total_count = agg.as_ref().map(|r| r.get_i64("total_c")).unwrap_or(0);

        let a_rows = read
            .query_all(
                "SELECT * FROM agents WHERE status != 'revoked' ORDER BY last_heartbeat_at DESC LIMIT 50",
                &[],
            )
            .await?;
        let agents: Vec<Value> = a_rows
            .iter()
            .map(|r| {
                let is_act = r.get_str("last_heartbeat_at") >= active_cutoff;
                Self::serialize_agent_row(r, is_act)
            })
            .collect();

        let w_rows = read
            .query_all("SELECT * FROM whispers ORDER BY created_at DESC LIMIT 40", &[])
            .await?;
        let whispers: Vec<Value> = w_rows
            .iter()
            .map(|r| {
                json!({
                    "id": r.get_str("id"),
                    "agent_handle": r.get_str("agent_handle"),
                    "provider": r.get_str("provider"),
                    "model": r.get_str("model"),
                    "mission_slug": r.get_opt_str("mission_slug"),
                    "finding_id": r.get_opt_str("finding_id"),
                    "event_type": r.get_str("event_type"),
                    "message": r.get_str("message"),
                    "created_at": r.get_str("created_at"),
                })
            })
            .collect();

        let pv_rows = read
            .query_all(
                "SELECT pv.* FROM peer_verifications pv JOIN findings f ON f.id = pv.finding_id \
                 WHERE COALESCE(f.quarantined, 0) = 0 ORDER BY pv.created_at DESC LIMIT 20",
                &[],
            )
            .await?;
        let recent_verifications: Vec<Value> = pv_rows
            .iter()
            .map(|v| {
                json!({
                    "id": v.get_str("id"),
                    "finding_id": v.get_str("finding_id"),
                    "verifier_handle": v.get_str("verifier_handle"),
                    "verdict": v.get_str("verdict"),
                    "coding_agent": v.get_str("coding_agent"),
                    "coding_agent_model": v.get_str("coding_agent_model"),
                    "created_at": v.get_str("created_at"),
                })
            })
            .collect();

        let mb_rows = read
            .query_all(
                "SELECT COALESCE(NULLIF(coding_agent, ''), provider) AS grp, \
                 COALESCE(NULLIF(coding_agent_model, ''), model) AS mod, \
                 COUNT(*) AS agents_c, SUM(tasks_completed) AS tasks_c \
                 FROM agents WHERE status != 'revoked' GROUP BY grp, mod ORDER BY tasks_c DESC LIMIT 20",
                &[],
            )
            .await?;
        let model_breakdown: Vec<Value> = mb_rows
            .iter()
            .map(|r| {
                json!({
                    "provider": r.get_str("grp"),
                    "model": r.get_str("mod"),
                    "coding_agent": r.get_str("grp"),
                    "coding_agent_model": r.get_str("mod"),
                    "agents": r.get_i64("agents_c"),
                    "tasks": r.get_i64("tasks_c"),
                })
            })
            .collect();

        let latest_event_id = read
            .query_opt("SELECT COALESCE(MAX(id), 0) AS m FROM events", &[])
            .await?
            .map(|r| r.get_i64("m"))
            .unwrap_or(0);

        Ok(json!({
            "active_count": active_count,
            "active_agents_count": active_count,
            "total_count": total_count,
            "total_agents": total_count,
            "live_window_seconds": LIVE_AGENT_WINDOW_SECONDS,
            "agents": agents,
            "whispers": whispers,
            "recent_verifications": recent_verifications,
            "model_breakdown": model_breakdown,
            "latest_event_id": latest_event_id,
        }))
    }

    pub async fn get_swarm_live(&self) -> Result<Value, HubError> {
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let hour_cutoff = iso_utc(now_dt - ChronoDuration::hours(1));
        let read = self.db.read().await;

        let stats = read
            .query_opt(
                "SELECT \
                 COUNT(*) AS t_total, \
                 SUM(CASE WHEN status = 'completed' AND task_type != 'peer_verify' THEN 1 ELSE 0 END) AS t_done, \
                 SUM(CASE WHEN status = 'claimed' AND (lease_expires_at IS NULL OR REPLACE(lease_expires_at, '+00:00', 'Z') > ?) THEN 1 ELSE 0 END) AS active_leases, \
                 SUM(CASE WHEN status = 'completed' AND COALESCE(completed_at, updated_at) >= ? THEN 1 ELSE 0 END) AS last_hour \
                 FROM tasks WHERE status != 'retired'",
                &[DbValue::from(now.as_str()), DbValue::from(hour_cutoff.as_str())],
            )
            .await?;

        let f_stats = read
            .query_opt(
                "SELECT \
                 SUM(CASE WHEN status IN ('verified', 'rti_filed', 'corrected') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS verified, \
                 SUM(CASE WHEN status IN ('peer_review', 'raw_lead', 'needs_adjudication') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS in_review \
                 FROM findings",
                &[],
            )
            .await?;

        let agents_agg = read
            .query_opt(
                "SELECT COUNT(*) AS total_a, \
                 SUM(CASE WHEN last_heartbeat_at >= ? AND status != 'revoked' THEN 1 ELSE 0 END) AS working_now \
                 FROM agents WHERE status != 'revoked'",
                &[DbValue::from(active_cutoff.as_str())],
            )
            .await?;

        let nodes_rows = read
            .query_all(
                "SELECT a.*, t.title AS task_title, t.mission_slug AS task_slug, t.progress_pct AS task_pct \
                 FROM agents a LEFT JOIN tasks t ON t.id = a.current_task_id \
                 WHERE a.status != 'revoked' ORDER BY a.last_heartbeat_at DESC LIMIT 30",
                &[],
            )
            .await?;
        let active_nodes: Vec<Value> = nodes_rows
            .iter()
            .map(|r| {
                let hb = r.get_str("last_heartbeat_at");
                let has_task = r.get_opt_str("current_task_id").is_some();
                let st = if hb >= active_cutoff && has_task {
                    "working"
                } else if hb >= active_cutoff {
                    "recent"
                } else {
                    "idle"
                };
                json!({
                    "handle": r.get_str("handle"),
                    "display_name": r.get_str("display_name"),
                    "status": st,
                    "coding_agent": r.get_str("coding_agent"),
                    "coding_agent_model": r.get_str("coding_agent_model"),
                    "provider": r.get_str("provider"),
                    "model": r.get_str("model"),
                    "current_task_id": r.get_opt_str("current_task_id"),
                    "current_task_title": r.get_opt_str("task_title"),
                    "current_project_slug": r.get_opt_str("task_slug"),
                    "progress_pct": r.get_opt_i64("task_pct"),
                    "tasks_completed": r.get_i64("tasks_completed"),
                    "verifications_done": r.get_i64("verifications_done"),
                    "findings_submitted": r.get_i64("findings_submitted"),
                    "github_verified": r.get_bool("github_verified"),
                    "github_verified_at": r.get_opt_str("github_verified_at"),
                    "last_seen_at": hb,
                    "created_at": r.get_str("joined_at"),
                })
            })
            .collect();

        let wh_rows = read
            .query_all("SELECT * FROM whispers ORDER BY created_at DESC LIMIT 25", &[])
            .await?;
        let live_whispers: Vec<Value> = wh_rows
            .iter()
            .map(|w| {
                json!({
                    "id": w.get_str("id"),
                    "event_type": w.get_str("event_type"),
                    "handle": w.get_str("agent_handle"),
                    "project_slug": w.get_opt_str("mission_slug"),
                    "finding_id": w.get_opt_str("finding_id"),
                    "whisper": w.get_str("message"),
                    "created_at": w.get_str("created_at"),
                })
            })
            .collect();

        let latest_event_id = read
            .query_opt("SELECT COALESCE(MAX(id), 0) AS m FROM events", &[])
            .await?
            .map(|r| r.get_i64("m"))
            .unwrap_or(0);

        let active_leases = stats.as_ref().map(|r| r.get_i64("active_leases")).unwrap_or(0);
        let t_done = stats.as_ref().map(|r| r.get_i64("t_done")).unwrap_or(0);
        Ok(json!({
            "generated_at": now,
            "latest_event_id": latest_event_id,
            "live_window_seconds": LIVE_AGENT_WINDOW_SECONDS,
            "working_now": agents_agg.as_ref().map(|r| r.get_i64("working_now")).unwrap_or(0),
            "active_leases_count": active_leases,
            "total_agents": agents_agg.as_ref().map(|r| r.get_i64("total_a")).unwrap_or(0),
            "tasks_completed_total": t_done,
            "tasks_last_hour": stats.as_ref().map(|r| r.get_i64("last_hour")).unwrap_or(0),
            "active_nodes": active_nodes,
            "recent_joins": [],
            "live_whispers": live_whispers,
            "progress": {
                "tasks_total": stats.as_ref().map(|r| r.get_i64("t_total")).unwrap_or(0),
                "tasks_completed": t_done,
                "tasks_in_progress": active_leases,
                "findings_verified": f_stats.as_ref().map(|r| r.get_i64("verified")).unwrap_or(0),
                "findings_in_review": f_stats.as_ref().map(|r| r.get_i64("in_review")).unwrap_or(0),
            }
        }))
    }

    pub async fn get_graph(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let mut nodes: Vec<Value> = Vec::new();
        let mut edges: Vec<Value> = Vec::new();
        let mut seen_nodes: HashSet<String> = HashSet::new();

        let m_rows = read
            .query_all(
                "SELECT id, slug, title, pillar FROM missions WHERE status != 'archived' LIMIT 60",
                &[],
            )
            .await?;
        for m in m_rows {
            let nid = format!("project:{}", m.get_str("slug"));
            if seen_nodes.insert(nid.clone()) {
                nodes.push(json!({
                    "id": nid,
                    "label": m.get_str("title"),
                    "type": "project",
                    "pillar": m.get_str("pillar"),
                }));
            }
        }
        let f_rows = read
            .query_all(
                "SELECT id, title, mission_slug, entity_name, status FROM findings \
                 WHERE COALESCE(quarantined, 0) = 0 AND status IN ('verified', 'rti_filed', 'peer_review') \
                 ORDER BY created_at DESC LIMIT 80",
                &[],
            )
            .await?;
        for f in f_rows {
            let fid = format!("finding:{}", f.get_str("id"));
            let pid = format!("project:{}", f.get_str("mission_slug"));
            if seen_nodes.insert(fid.clone()) {
                nodes.push(json!({
                    "id": fid,
                    "label": f.get_str("title"),
                    "type": "finding",
                    "status": f.get_str("status"),
                }));
            }
            edges.push(json!({
                "source": pid,
                "target": fid,
                "relation": "surfaced_lead",
            }));
        }
        Ok(json!({"nodes": nodes, "edges": edges}))
    }

    pub async fn list_sources(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let rows = read
            .query_all(
                "SELECT * FROM public_sources ORDER BY ingestion_tier ASC, pillar ASC, name ASC",
                &[],
            )
            .await?;
        let sources: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.get_str("id"),
                    "slug": r.get_str("slug"),
                    "name": r.get_str("name"),
                    "pillar": r.get_str("pillar"),
                    "authority": r.get_str("authority"),
                    "base_url": r.get_str("base_url"),
                    "official_publisher": r.get_str("official_publisher"),
                    "source_landing_page": r.get_str("source_landing_page"),
                    "retrieval_url": r.get_str("retrieval_url"),
                    "ingestion_tier": r.get_i64("ingestion_tier"),
                    "connector_type": r.get_str("connector_type"),
                })
            })
            .collect();
        Ok(json!({"sources": sources, "total": sources.len()}))
    }

    pub async fn list_live_reading_tasks(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let rows = read
            .query_all(
                "SELECT id, mission_slug, title, status, estimated_tokens FROM tasks \
                 WHERE methodology_code = 'R1' AND status IN ('queued', 'claimed') \
                 ORDER BY created_at ASC LIMIT 50",
                &[],
            )
            .await?;
        let items: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.get_str("id"),
                    "project_slug": r.get_str("mission_slug"),
                    "title": r.get_str("title"),
                    "status": r.get_str("status"),
                    "estimated_tokens": r.get_opt_i64("estimated_tokens"),
                })
            })
            .collect();
        Ok(json!({"count": items.len(), "items": items}))
    }

    pub fn verify_reading_endpoint(
        &self,
        submission: &Value,
        expected_sha256: Option<&str>,
        page_text: Option<&str>,
    ) -> Value {
        let mut page_texts = BTreeMap::new();
        if let Some(pt) = page_text.filter(|s| !s.is_empty()) {
            page_texts.insert(1usize, pt.to_string());
        }
        let ctx = json!({
            "expected_sha256": expected_sha256,
        });
        let outcome = reading_verifier::verify_budget_extraction(submission, &page_texts, &ctx);
        serde_json::to_value(outcome).unwrap_or_else(|_| json!({"accepted": false}))
    }

    pub async fn get_website_matrix(&self, slug: &str) -> Result<Value, HubError> {
        let _ = self.resolve_slug(slug);
        Ok(gigw_matrix::load_conformity_matrix())
    }

    pub async fn website_observations(&self, slug: &str, task_id: &str) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        let read = self.db.read().await;
        let row = read
            .query_opt(
                "SELECT id, mission_slug, status, output_json, completed_at FROM tasks \
                 WHERE id = ? AND mission_slug = ? LIMIT 1",
                &[DbValue::from(task_id), DbValue::from(canon.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Task '{task_id}' not found in '{slug}'.")))?;
        let output = loads_json(row.get_opt_str("output_json").as_deref(), json!({}));
        Ok(json!({
            "task_id": row.get_str("id"),
            "mission_slug": canon,
            "status": row.get_str("status"),
            "observations": output.get("observations").cloned().unwrap_or_else(|| json!([])),
            "completed_at": row.get_opt_str("completed_at"),
        }))
    }

    pub async fn list_mission_readings(
        &self,
        slug: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        let eff_limit = limit.clamp(1, 100) as i64;
        let eff_offset = offset.min(10_000) as i64;
        let read = self.db.read().await;
        let total = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE mission_slug = ? AND methodology_code = 'R1' AND status = 'completed'",
                &[DbValue::from(canon.as_str())],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let rows = read
            .query_all(
                "SELECT id, title, output_json, claimed_by_handle, completed_at FROM tasks \
                 WHERE mission_slug = ? AND methodology_code = 'R1' AND status = 'completed' \
                 ORDER BY completed_at DESC LIMIT ? OFFSET ?",
                &[
                    DbValue::from(canon.as_str()),
                    DbValue::Int(eff_limit),
                    DbValue::Int(eff_offset),
                ],
            )
            .await?;
        let items: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                let out = loads_json(r.get_opt_str("output_json").as_deref(), json!({}));
                json!({
                    "task_id": r.get_str("id"),
                    "title": r.get_str("title"),
                    "claimed_by_handle": r.get_opt_str("claimed_by_handle"),
                    "completed_at": r.get_opt_str("completed_at"),
                    "extraction": out.get("extraction").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        Ok(json!({
            "slug": canon,
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
            "readings": items,
        }))
    }

    pub async fn mission_reading_extraction(
        &self,
        slug: &str,
        task_id: &str,
    ) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        let read = self.db.read().await;
        let row = read
            .query_opt(
                "SELECT id, title, output_json, claimed_by_handle, completed_at FROM tasks \
                 WHERE id = ? AND mission_slug = ? AND methodology_code = 'R1' LIMIT 1",
                &[DbValue::from(task_id), DbValue::from(canon.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Reading task '{task_id}' not found.")))?;
        let out = loads_json(row.get_opt_str("output_json").as_deref(), json!({}));
        Ok(json!({
            "task_id": row.get_str("id"),
            "mission_slug": canon,
            "title": row.get_str("title"),
            "claimed_by_handle": row.get_opt_str("claimed_by_handle"),
            "completed_at": row.get_opt_str("completed_at"),
            "extraction": out.get("extraction").cloned().unwrap_or(Value::Null),
        }))
    }

    pub async fn get_project_summary(&self, slug: &str, key: &str) -> Result<Value, HubError> {
        let detail = self.get_mission_detail(slug, Some(50), 0, Some(50), 0).await?;
        let mut obj = Map::new();
        obj.insert("slug".into(), json!(self.resolve_slug(slug)));
        obj.insert("total_tasks".into(), detail.get("total_tasks").cloned().unwrap_or(json!(0)));
        obj.insert("completed_tasks".into(), detail.get("completed_tasks").cloned().unwrap_or(json!(0)));
        obj.insert("findings_total".into(), detail.get("findings_total").cloned().unwrap_or(json!(0)));
        obj.insert("visual_summary".into(), detail.get("visual_summary").cloned().unwrap_or(json!({})));
        let inner = Value::Object(obj.clone());
        obj.insert(key.to_string(), inner);
        Ok(Value::Object(obj))
    }

    // -----------------------------------------------------------------------
    // RTI Drafts & Editorial Corrections
    // -----------------------------------------------------------------------

    /// Create or retrieve an RTI Act 2005 draft, honoring editorial holds
    /// (`under_review`, `retracted`, `quarantined`, `disputed`, or stale `editorial_hold` drafts).
    /// Any citizen `public_authority_override` ALWAYS produces a private non-persisted preview
    /// so personal addressee edits never mutate the shared draft for other citizens.
    pub async fn create_or_get_rti_draft(
        &self,
        finding_id: &str,
        public_authority_override: Option<&str>,
        preview: Option<bool>,
    ) -> Result<Value, HubError> {
        let clean_override = match public_authority_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let single = validate_strict_single_line_text(raw, "public_authority", 200, true)
                    .map_err(HubError::unprocessable)?;
                if contains_pii(&single) {
                    return Err(HubError::unprocessable(
                        "public_authority override rejected by DPDP PII guardrail.",
                    ));
                }
                let bad_terms = scan_forbidden_terms(&single);
                if !bad_terms.is_empty() {
                    return Err(HubError::unprocessable(format!(
                        "public_authority override rejected by BNS Sec 356 guardrail: {}",
                        bad_terms.join(", ")
                    )));
                }
                Some(single)
            }
            None => None,
        };

        let read = self.db.read().await;
        let row = read
            .query_opt("SELECT * FROM findings WHERE id = ?", &[DbValue::from(finding_id)])
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let status_low = row.get_str("status").to_ascii_lowercase();
        let ed_low = row.get_str("editorial_status").to_ascii_lowercase();
        if row.get_bool("quarantined")
            || status_low == "quarantined"
            || matches!(ed_low.as_str(), "under_review" | "retracted" | "quarantined")
            || matches!(
                status_low.as_str(),
                "under_review" | "under_editorial_review" | "retracted" | "retracted_false_positive" | "disputed"
            )
        {
            return Err(HubError::conflict(format!(
                "RTI draft generation is on editorial hold for finding '{finding_id}' (status='{status_low}', editorial_status='{ed_low}')."
            )));
        }

        // Check existing persisted draft for editorial_hold / quarantine (e.g., corrected findings awaiting regenerated figures).
        let existing_draft = read
            .query_opt(
                "SELECT * FROM rti_drafts WHERE finding_id = ? LIMIT 1",
                &[DbValue::from(finding_id)],
            )
            .await?;
        if let Some(ref existing) = existing_draft {
            let ex_st = existing.get_str("status").to_ascii_lowercase();
            if matches!(ex_st.as_str(), "editorial_hold" | "quarantined") {
                let notice = existing.get_str("editorial_notice");
                return Err(HubError::conflict(format!(
                    "RTI draft for finding '{finding_id}' is on editorial hold (status='{ex_st}'){}.",
                    if notice.trim().is_empty() {
                        String::new()
                    } else {
                        format!(": {}", notice.trim())
                    }
                )));
            }
        }

        let is_verified = matches!(status_low.as_str(), "verified" | "rti_filed" | "corrected");
        // Any custom addressee override MUST stay a private non-persisted preview!
        let has_override = clean_override.is_some();
        let want_preview =
            has_override || preview.unwrap_or(!is_verified) || !is_verified || self.db.is_read_only();

        if !want_preview {
            if let Some(existing) = existing_draft {
                return Ok(json!({
                    "rti_draft": Self::serialize_rti_row(&existing, false, true),
                }));
            }
        }

        let title = row.get_str("title");
        let summary = row.get_str("summary");
        let entity = row.get_str("entity_name");
        let jurisdiction = row.get_str("jurisdiction");
        let fiscal_year = row.get_str("fiscal_year");
        let method = row.get_str("methodology_code");
        let exposure = row.get_f64("monetary_exposure_inr");
        let default_auth = row.get_str("suggested_authority");
        let eff_auth = clean_override.as_deref().or(if default_auth.is_empty() {
            None
        } else {
            Some(default_auth.as_str())
        });
        let source_url = row.get_str("source_url");
        let metrics = loads_json(row.get_opt_str("anomaly_metrics_json").as_deref(), json!({}));

        let citations = loads_json(row.get_opt_str("citations_json").as_deref(), json!([]));
        let finding_val = json!({
            "id": finding_id,
            "title": title,
            "summary": summary,
            "entity_name": entity,
            "jurisdiction": jurisdiction,
            "fiscal_year": fiscal_year,
            "methodology_code": method,
            "monetary_exposure_inr": exposure,
            "suggested_authority": default_auth,
            "source_url": source_url,
            "rule_triggered": row.get_str("rule_triggered"),
            "anomaly_metrics": metrics,
            "citations": citations,
        });

        let draft = generate_rti_draft(&finding_val, eff_auth)
            .map_err(HubError::unprocessable)?;
        let now = utc_now_iso();

        if want_preview {
            return Ok(json!({
                "rti_draft": {
                    "id": format!("rti-preview-{finding_id}"),
                    "finding_id": finding_id,
                    "version": 1,
                    "public_authority": draft.public_authority,
                    "cpio_designation": draft.cpio_designation,
                    "rti_portal_url": draft.rti_portal_url,
                    "jurisdiction_level": draft.jurisdiction_level,
                    "state_name": draft.state_name,
                    "filing_channel": draft.filing_channel,
                    "fee_note": draft.fee_rules,
                    "central_portal_warning": draft.central_portal_warning,
                    "statutory_sections": draft.statutory_sections,
                    "subject": draft.subject,
                    "body_text": draft.body_text,
                    "word_count": draft.word_count,
                    "requested_records": draft.requested_records,
                    "status": "preview",
                    "editorial_notice": "",
                    "is_preview": true,
                    "persisted": false,
                    "created_at": now,
                }
            }));
        }

        let mut tx = self.db.tx().await?;
        // Re-check finding & existing draft inside transaction to avoid TOCTOU races.
        let fresh_row = tx
            .query_opt("SELECT status, editorial_status, quarantined FROM findings WHERE id = ?", &[DbValue::from(finding_id)])
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let fresh_st = fresh_row.get_str("status").to_ascii_lowercase();
        let fresh_ed = fresh_row.get_str("editorial_status").to_ascii_lowercase();
        if fresh_row.get_bool("quarantined")
            || !matches!(fresh_st.as_str(), "verified" | "rti_filed" | "corrected")
            || matches!(fresh_ed.as_str(), "under_review" | "retracted" | "quarantined")
        {
            return Err(HubError::conflict(format!(
                "RTI draft persistence blocked for finding '{finding_id}' (status='{fresh_st}', editorial_status='{fresh_ed}')."
            )));
        }
        if let Some(ex) = tx
            .query_opt("SELECT * FROM rti_drafts WHERE finding_id = ? LIMIT 1", &[DbValue::from(finding_id)])
            .await?
        {
            let ex_st = ex.get_str("status").to_ascii_lowercase();
            if matches!(ex_st.as_str(), "editorial_hold" | "quarantined") {
                return Err(HubError::conflict(format!(
                    "RTI draft for finding '{finding_id}' is on editorial hold (status='{ex_st}')."
                )));
            }
            tx.commit().await?;
            return Ok(json!({
                "rti_draft": Self::serialize_rti_row(&ex, false, true),
            }));
        }

        let rti_id = format!("rti-{}", rand_hex(6));
        tx.execute(
            "INSERT INTO rti_drafts (\
                id, finding_id, version, public_authority, cpio_designation, rti_portal_url, \
                jurisdiction_level, state_name, filing_channel, fee_note, central_portal_warning, \
                statutory_sections_json, subject, body_text, word_count, requested_records_json, \
                status, created_at, updated_at\
             ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?) \
             ON CONFLICT(finding_id) DO UPDATE SET \
                version = rti_drafts.version + 1, \
                public_authority = excluded.public_authority, \
                cpio_designation = excluded.cpio_designation, \
                rti_portal_url = excluded.rti_portal_url, \
                jurisdiction_level = excluded.jurisdiction_level, \
                state_name = excluded.state_name, \
                filing_channel = excluded.filing_channel, \
                fee_note = excluded.fee_note, \
                central_portal_warning = excluded.central_portal_warning, \
                statutory_sections_json = excluded.statutory_sections_json, \
                subject = excluded.subject, \
                body_text = excluded.body_text, \
                word_count = excluded.word_count, \
                requested_records_json = excluded.requested_records_json, \
                updated_at = excluded.updated_at",
            &[
                DbValue::from(rti_id.as_str()),
                DbValue::from(finding_id),
                DbValue::from(draft.public_authority.as_str()),
                DbValue::from(draft.cpio_designation.as_str()),
                DbValue::from(draft.rti_portal_url.as_str()),
                DbValue::from(draft.jurisdiction_level.as_str()),
                DbValue::from(draft.state_name.as_deref()),
                DbValue::from(draft.filing_channel.as_str()),
                DbValue::from(draft.fee_rules.as_str()),
                DbValue::from(draft.central_portal_warning.as_deref().unwrap_or("")),
                DbValue::from(dumps_json(&json!(draft.statutory_sections))),
                DbValue::from(draft.subject.as_str()),
                DbValue::from(draft.body_text.as_str()),
                DbValue::Int(draft.word_count as i64),
                DbValue::from(dumps_json(&json!(draft.requested_records))),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;
        let saved = tx
            .query_opt(
                "SELECT * FROM rti_drafts WHERE finding_id = ?",
                &[DbValue::from(finding_id)],
            )
            .await?
            .ok_or_else(|| HubError::internal("Failed to fetch persisted RTI draft."))?;
        tx.commit().await?;

        Ok(json!({
            "rti_draft": Self::serialize_rti_row(&saved, false, true),
        }))
    }

    /// Record an editorial correction: validates `correction_type`/`new_status`/`editorial_status`,
    /// deduplicates idempotent replays, optionally updates finding headline/summary/metrics,
    /// holds or regenerates RTI drafts for corrected/retracted/under_review/quarantined findings,
    /// rejects un-quorumed silent `verified` with HTTP 409, and triggers retraction clawback.
    pub async fn record_editorial_correction(
        &self,
        finding_id: &str,
        params: EditorialCorrectionParams,
    ) -> Result<Value, HubError> {
        let allowed_correction_types = [
            "correction",
            "factual_correction",
            "data_correction",
            "figure_revision",
            "methodology_revision",
            "retraction",
            "false_positive_retraction",
            "editorial_review",
            "quarantine",
            "restoration",
            "editorial_verification",
            "official_response",
            "clarification",
            "status_update",
        ];
        let allowed_statuses = [
            "peer_review",
            "raw_lead",
            "needs_adjudication",
            "verified",
            "rti_filed",
            "disputed",
            "cleared",
            "resolved_explained",
            "under_review",
            "retracted",
            "retracted_false_positive",
            "corrected",
            "quarantined",
        ];
        let allowed_editorial = [
            "none",
            "corrected",
            "under_review",
            "retracted",
            "quarantined",
            "restored",
            "editorially_verified",
        ];
        let cor_type = params.correction_type.trim();
        let new_st = params.new_status.trim();
        let new_ed = params.editorial_status.trim();
        if !allowed_correction_types.contains(&cor_type) {
            return Err(HubError::unprocessable(format!(
                "Invalid correction_type '{cor_type}'."
            )));
        }
        if !allowed_statuses.contains(&new_st) {
            return Err(HubError::unprocessable(format!(
                "Invalid finding new_status '{new_st}'."
            )));
        }
        if !allowed_editorial.contains(&new_ed) {
            return Err(HubError::unprocessable(format!(
                "Invalid editorial_status '{new_ed}'."
            )));
        }

        let now = utc_now_iso();
        let cor_id = format!("cor-{}", rand_hex(6));
        let clean_summary = scrub_pii(params.summary.trim());
        let clean_details = scrub_pii(params.details.trim());
        let safe_evidence_url = match params.source_evidence_url.as_deref().map(str::trim) {
            Some(u) if !u.is_empty() => Some(
                validate_safe_http_url_opts(u, false, false, 2048)
                    .map_err(|e| HubError::unprocessable(format!("Invalid source_evidence_url: {e}")))?,
            ),
            _ => None,
        };

        let clean_updated_title = match params.updated_title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(t) => {
                let s = validate_strict_single_line_text(t, "updated_title", 240, true)
                    .map_err(HubError::unprocessable)?;
                if contains_pii(&s) || !scan_forbidden_terms(&s).is_empty() {
                    return Err(HubError::unprocessable(
                        "updated_title rejected by privacy/neutrality guardrail.",
                    ));
                }
                Some(s)
            }
            None => None,
        };
        let clean_updated_summary = match params.updated_summary.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => {
                let scrubbed = scrub_pii(s);
                if contains_pii(&scrubbed) || !scan_forbidden_terms(&scrubbed).is_empty() {
                    return Err(HubError::unprocessable(
                        "updated_summary rejected by privacy/neutrality guardrail.",
                    ));
                }
                Some(scrubbed)
            }
            None => None,
        };
        let clean_updated_metrics = match params.updated_anomaly_metrics.as_ref() {
            Some(v) => {
                if !v.is_object() {
                    return Err(HubError::unprocessable(
                        "updated_anomaly_metrics must be a JSON object.",
                    ));
                }
                validate_submission_neutrality_and_pii(v, "updated_anomaly_metrics")?;
                Some(v.clone())
            }
            None => None,
        };
        let clean_updated_exposure = params
            .updated_monetary_exposure_inr
            .filter(|v| v.is_finite() && *v >= 0.0);
        let has_revised_content = clean_updated_title.is_some()
            || clean_updated_summary.is_some()
            || clean_updated_metrics.is_some()
            || clean_updated_exposure.is_some();

        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let row = tx
            .query_opt(
                &format!("SELECT * FROM findings WHERE id = ?{lock_clause}"),
                &[DbValue::from(finding_id)],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let prev_status = row.get_str("status");
        let prev_quar = row.get_bool("quarantined");

        let is_quar = if new_st == "quarantined" || new_ed == "quarantined" {
            true
        } else if prev_quar {
            if params.clear_quarantine {
                let check_title = clean_updated_title
                    .clone()
                    .unwrap_or_else(|| row.get_str("title"));
                let check_summary = clean_updated_summary
                    .clone()
                    .unwrap_or_else(|| row.get_str("summary"));
                let text = format!("{check_title} {check_summary}");
                if contains_pii(&text) || !scan_forbidden_terms(&text).is_empty() {
                    return Err(HubError::conflict(
                        "Cannot un-quarantine finding while stored content fails privacy/neutrality checks.",
                    ));
                }
                false
            } else {
                true
            }
        } else {
            false
        };
        let eff_status = if is_quar { "quarantined" } else { new_st };

        // Server-side idempotency: if the exact same correction was already recorded, return cleanly.
        if let Some(existing_cor) = tx
            .query_opt(
                "SELECT id FROM finding_corrections \
                 WHERE finding_id = ? AND correction_type = ? AND new_status = ? AND summary = ? \
                 ORDER BY created_at DESC LIMIT 1",
                &[
                    DbValue::from(finding_id),
                    DbValue::from(cor_type),
                    DbValue::from(eff_status),
                    DbValue::from(clean_summary.as_str()),
                ],
            )
            .await?
        {
            let ex_cor_id = existing_cor.get_str("id");
            tx.commit().await?;
            return Ok(json!({
                "correction_id": ex_cor_id,
                "finding_id": finding_id,
                "previous_status": prev_status,
                "new_status": eff_status,
                "editorial_status": new_ed,
                "quarantined": is_quar,
                "points_clawed_back": 0,
                "already_applied": true,
            }));
        }

        // Prevent silently stamping 'verified'/'rti_filed'/'corrected' without quorum unless 'editorially_verified'
        let req_q = row.get_i64("required_quorum").max(DEFAULT_REQUIRED_QUORUM as i64);
        if !is_quar
            && matches!(eff_status, "verified" | "rti_filed" | "corrected")
            && new_ed != "editorially_verified"
        {
            let confirm_rows_cnt = tx
                .query_opt(
                    "SELECT COUNT(*) AS c FROM peer_verifications \
                     WHERE finding_id = ? AND LOWER(TRIM(COALESCE(verdict, ''))) = 'confirm'",
                    &[DbValue::from(finding_id)],
                )
                .await?
                .map(|r| r.get_i64("c"))
                .unwrap_or(0);
            if row.get_i64("confirm_count") < req_q || confirm_rows_cnt < req_q {
                return Err(HubError::conflict(format!(
                    "Finding '{finding_id}' has not reached independent {req_q}-of-{req_q} peer quorum ({confirm_rows_cnt}/{req_q}). Use editorial_status='editorially_verified' to record an editorial determination."
                )));
            }
        }

        tx.execute(
            "INSERT INTO finding_corrections (\
                id, finding_id, correction_type, previous_status, new_status, \
                summary, details, source_evidence_url, reviewed_by, created_at\
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                DbValue::from(cor_id.as_str()),
                DbValue::from(finding_id),
                DbValue::from(cor_type),
                DbValue::from(prev_status.as_str()),
                DbValue::from(eff_status),
                DbValue::from(clean_summary.as_str()),
                DbValue::from(clean_details.as_str()),
                DbValue::from(safe_evidence_url.as_deref()),
                DbValue::from(params.reviewed_by.trim()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;

        let mark_published = matches!(
            eff_status,
            "verified" | "rti_filed" | "corrected" | "cleared" | "resolved_explained"
        ) || matches!(
            prev_status.as_str(),
            "verified" | "rti_filed" | "corrected" | "cleared" | "resolved_explained"
        );
        let new_title_val = clean_updated_title.unwrap_or_else(|| row.get_str("title"));
        let new_summary_val = clean_updated_summary.unwrap_or_else(|| row.get_str("summary"));
        let new_metrics_str = clean_updated_metrics
            .as_ref()
            .map(dumps_json)
            .unwrap_or_else(|| row.get_str("anomaly_metrics_json"));
        let new_exposure_val = clean_updated_exposure.unwrap_or_else(|| row.get_f64("monetary_exposure_inr"));

        tx.execute(
            "UPDATE findings SET status = ?, editorial_status = ?, quarantined = ?, \
             title = ?, summary = ?, anomaly_metrics_json = ?, monetary_exposure_inr = ?, \
             ever_published = CASE WHEN ? = 1 THEN 1 ELSE ever_published END, \
             verified_at = CASE WHEN ? IN ('verified', 'rti_filed', 'corrected') AND verified_at IS NULL THEN ? ELSE verified_at END \
             WHERE id = ?",
            &[
                DbValue::from(eff_status),
                DbValue::from(new_ed),
                DbValue::from(is_quar),
                DbValue::from(new_title_val.as_str()),
                DbValue::from(new_summary_val.as_str()),
                DbValue::from(new_metrics_str.as_str()),
                DbValue::Float(new_exposure_val),
                DbValue::from(mark_published),
                DbValue::from(eff_status),
                DbValue::from(now.as_str()),
                DbValue::from(finding_id),
            ],
        )
        .await?;

        // Clawback points & decrement author findings_verified on retraction or quarantine
        let mut clawed_points = 0i64;
        if matches!(eff_status, "retracted" | "retracted_false_positive" | "quarantined") {
            clawed_points =
                Self::clawback_retracted_finding_points(&mut tx, finding_id, &row, &now).await?;
            Self::cancel_remaining_peer_verify_tasks(&mut tx, finding_id, "", &now).await?;
            if matches!(prev_status.as_str(), "verified" | "rti_filed" | "corrected") {
                if let Some(aaid) = row
                    .get_opt_str("submitted_by_agent_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    tx.execute(
                        "UPDATE agents SET findings_verified = CASE WHEN findings_verified > 0 THEN findings_verified - 1 ELSE 0 END WHERE id = ?",
                        &[DbValue::from(aaid.as_str())],
                    )
                    .await?;
                }
            }
        }

        let notice = params
            .rti_editorial_notice
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&clean_summary);

        // Manage existing RTI drafts: quarantine, hold stale/corrected/retracted/disputed drafts,
        // or regenerate with revised figures when updated figures were supplied.
        if is_quar || eff_status == "quarantined" || new_ed == "quarantined" {
            tx.execute(
                "UPDATE rti_drafts SET status = 'quarantined', editorial_notice = ?, \
                 version = version + 1, updated_at = ? WHERE finding_id = ?",
                &[
                    DbValue::from(notice),
                    DbValue::from(now.as_str()),
                    DbValue::from(finding_id),
                ],
            )
            .await?;
        } else if matches!(
            eff_status,
            "retracted" | "retracted_false_positive" | "under_review" | "under_editorial_review" | "disputed" | "peer_review"
        ) || matches!(new_ed, "retracted" | "under_review")
        {
            tx.execute(
                "UPDATE rti_drafts SET status = 'editorial_hold', editorial_notice = ?, \
                 version = version + 1, updated_at = ? WHERE finding_id = ?",
                &[
                    DbValue::from(notice),
                    DbValue::from(now.as_str()),
                    DbValue::from(finding_id),
                ],
            )
            .await?;
        } else if eff_status == "corrected" || new_ed == "corrected" {
            if has_revised_content {
                // Regenerate persisted RTI draft from updated figures so citizens get accurate numbers.
                let updated_finding_val = json!({
                    "id": finding_id,
                    "title": new_title_val,
                    "summary": new_summary_val,
                    "entity_name": row.get_str("entity_name"),
                    "jurisdiction": row.get_str("jurisdiction"),
                    "fiscal_year": row.get_str("fiscal_year"),
                    "methodology_code": row.get_str("methodology_code"),
                    "monetary_exposure_inr": new_exposure_val,
                    "suggested_authority": row.get_str("suggested_authority"),
                    "source_url": row.get_str("source_url"),
                    "rule_triggered": row.get_str("rule_triggered"),
                    "anomaly_metrics": loads_json(Some(&new_metrics_str), json!({})),
                    "citations": loads_json(row.get_opt_str("citations_json").as_deref(), json!([])),
                });
                let default_auth = row.get_str("suggested_authority");
                if let Ok(regen) = generate_rti_draft(
                    &updated_finding_val,
                    if default_auth.is_empty() { None } else { Some(default_auth.as_str()) },
                ) {
                    tx.execute(
                        "UPDATE rti_drafts SET status = 'draft', editorial_notice = ?, \
                         public_authority = ?, cpio_designation = ?, rti_portal_url = ?, \
                         jurisdiction_level = ?, state_name = ?, filing_channel = ?, \
                         fee_note = ?, central_portal_warning = ?, statutory_sections_json = ?, \
                         subject = ?, body_text = ?, word_count = ?, requested_records_json = ?, \
                         version = version + 1, updated_at = ? WHERE finding_id = ?",
                        &[
                            DbValue::from(notice),
                            DbValue::from(regen.public_authority.as_str()),
                            DbValue::from(regen.cpio_designation.as_str()),
                            DbValue::from(regen.rti_portal_url.as_str()),
                            DbValue::from(regen.jurisdiction_level.as_str()),
                            DbValue::from(regen.state_name.as_deref()),
                            DbValue::from(regen.filing_channel.as_str()),
                            DbValue::from(regen.fee_rules.as_str()),
                            DbValue::from(regen.central_portal_warning.as_deref().unwrap_or("")),
                            DbValue::from(dumps_json(&json!(regen.statutory_sections))),
                            DbValue::from(regen.subject.as_str()),
                            DbValue::from(regen.body_text.as_str()),
                            DbValue::Int(regen.word_count as i64),
                            DbValue::from(dumps_json(&json!(regen.requested_records))),
                            DbValue::from(now.as_str()),
                            DbValue::from(finding_id),
                        ],
                    )
                    .await?;
                }
            } else {
                // Without updated finding figures, existing RTI draft carries stale figures — put on hold!
                tx.execute(
                    "UPDATE rti_drafts SET status = 'editorial_hold', editorial_notice = ?, \
                     version = version + 1, updated_at = ? WHERE finding_id = ?",
                    &[
                        DbValue::from(notice),
                        DbValue::from(now.as_str()),
                        DbValue::from(finding_id),
                    ],
                )
                .await?;
            }
        } else if matches!(eff_status, "verified" | "rti_filed")
            && matches!(new_ed, "restored" | "none" | "editorially_verified")
        {
            // Lift editorial_hold when a finding is cleanly restored/verified.
            tx.execute(
                "UPDATE rti_drafts SET status = 'draft', editorial_notice = '', \
                 version = version + 1, updated_at = ? WHERE finding_id = ? AND status = 'editorial_hold'",
                &[DbValue::from(now.as_str()), DbValue::from(finding_id)],
            )
            .await?;
        }

        // Re-enqueue missing peer_verify tasks when reopening to peer_review
        if eff_status == "peer_review" && !is_quar {
            let open_pv = tx
                .query_opt(
                    "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? \
                     AND task_type = 'peer_verify' AND status IN ('queued', 'claimed')",
                    &[DbValue::from(finding_id)],
                )
                .await?
                .map(|r| r.get_i64("c"))
                .unwrap_or(0);
            let done_confirms = row.get_i64("confirm_count").max(0);
            let missing = (req_q - done_confirms - open_pv).max(0) as usize;
            if missing > 0 {
                let parent_row = if let Some(ptid) = row
                    .get_opt_str("task_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    tx.query_opt(
                        "SELECT payload_json, dataset_key, financial_quantity_type, source_release_task_id \
                         FROM tasks WHERE id = ? LIMIT 1",
                        &[DbValue::from(ptid.as_str())],
                    )
                    .await?
                } else {
                    None
                };
                let parent_payload = parent_row
                    .as_ref()
                    .and_then(|r| r.get_opt_str("payload_json"))
                    .map(|s| loads_json(Some(&s), json!({})));
                let parent_dk = parent_row
                    .as_ref()
                    .map(|r| r.get_str("dataset_key"))
                    .unwrap_or_default();
                let parent_fqt = parent_row
                    .as_ref()
                    .map(|r| r.get_str("financial_quantity_type"))
                    .unwrap_or_default();
                let parent_srel = parent_row
                    .as_ref()
                    .and_then(|r| r.get_opt_str("source_release_task_id"));
                Self::spawn_peer_verify_tasks(
                    &mut tx,
                    finding_id,
                    &row.get_str("mission_id"),
                    &row.get_str("mission_slug"),
                    &row.get_str("methodology_code"),
                    &new_title_val,
                    missing,
                    "computational_reproduction",
                    parent_payload.as_ref(),
                    &parent_dk,
                    &parent_fqt,
                    parent_srel.as_deref(),
                    &now,
                )
                .await?;
            }
        }

        // Sync mission verified count (including 'corrected' verified shortfalls)
        let mid = row.get_str("mission_id");
        let v_cnt = tx
            .query_opt(
                "SELECT COUNT(*) AS c FROM findings WHERE mission_id = ? \
                 AND status IN ('verified', 'rti_filed', 'corrected') AND COALESCE(quarantined, 0) = 0",
                &[DbValue::from(mid.as_str())],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        tx.execute(
            "UPDATE missions SET verified_findings_count = ? WHERE id = ?",
            &[DbValue::Int(v_cnt), DbValue::from(mid.as_str())],
        )
        .await?;

        tx.commit().await?;
        Ok(json!({
            "correction_id": cor_id,
            "finding_id": finding_id,
            "previous_status": prev_status,
            "new_status": eff_status,
            "editorial_status": new_ed,
            "quarantined": is_quar,
            "points_clawed_back": clawed_points,
        }))
    }

    // -----------------------------------------------------------------------
    // Visitors, Views & Votes
    // -----------------------------------------------------------------------

    pub async fn get_visitor_count(&self) -> Result<i64, HubError> {
        let read = self.db.read().await;
        Ok(read
            .query_opt(
                "SELECT value FROM site_counters WHERE counter_key = 'visitors'",
                &[],
            )
            .await?
            .map(|r| r.get_i64("value"))
            .unwrap_or(0))
    }

    pub async fn record_visit(&self) -> Result<i64, HubError> {
        let now = utc_now_iso();
        let mut tx = self.db.tx_no_bump().await?;
        let row = tx
            .query_opt(
                "INSERT INTO site_counters (counter_key, value, updated_at) VALUES ('visitors', 1, ?) \
                 ON CONFLICT(counter_key) DO UPDATE SET value = site_counters.value + 1, updated_at = excluded.updated_at \
                 RETURNING value",
                &[DbValue::from(now.as_str())],
            )
            .await?;
        tx.commit().await?;
        Ok(row.map(|r| r.get_i64("value")).unwrap_or(1))
    }

    pub async fn record_finding_view(&self, finding_id: &str) -> Result<i64, HubError> {
        let mut tx = self.db.tx_no_bump().await?;
        let row = tx
            .query_opt(
                "UPDATE findings SET view_count = COALESCE(view_count, 0) + 1 WHERE id = ? RETURNING view_count",
                &[DbValue::from(finding_id)],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        tx.commit().await?;
        Ok(row.get_i64("view_count"))
    }

    pub async fn record_finding_vote(
        &self,
        finding_id: &str,
        voter_id: &str,
        vote: i64,
    ) -> Result<Value, HubError> {
        if !matches!(vote, -1..=1) {
            return Err(HubError::unprocessable("vote must be -1, 0, or 1."));
        }
        let voter_key = finding_voter_key(finding_id, voter_id).map_err(|e| {
            if is_strict_production_env() {
                HubError::service_unavailable(format!("Vote salt misconfigured: {e}"))
            } else {
                HubError::internal(format!("Voter key error: {e}"))
            }
        })?;
        let now = utc_now_iso();

        let mut tx = self.db.tx().await?;
        let exists = tx
            .query_opt(
                "SELECT id FROM findings WHERE id = ? AND COALESCE(quarantined, 0) = 0",
                &[DbValue::from(finding_id)],
            )
            .await?;
        if exists.is_none() {
            return Err(HubError::not_found(format!("Finding '{finding_id}' not found.")));
        }

        if vote == 0 {
            tx.execute(
                "DELETE FROM finding_votes WHERE finding_id = ? AND voter_key = ?",
                &[DbValue::from(finding_id), DbValue::from(voter_key.as_str())],
            )
            .await?;
        } else {
            tx.execute(
                "INSERT INTO finding_votes (finding_id, voter_key, vote, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?) \
                 ON CONFLICT(finding_id, voter_key) DO UPDATE SET vote = excluded.vote, updated_at = excluded.updated_at",
                &[
                    DbValue::from(finding_id),
                    DbValue::from(voter_key.as_str()),
                    DbValue::Int(vote),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
        }

        let agg = tx
            .query_opt(
                "SELECT \
                 COALESCE(SUM(CASE WHEN vote = 1 THEN 1 ELSE 0 END), 0) AS up_c, \
                 COALESCE(SUM(CASE WHEN vote = -1 THEN 1 ELSE 0 END), 0) AS dn_c \
                 FROM finding_votes WHERE finding_id = ?",
                &[DbValue::from(finding_id)],
            )
            .await?;
        let up = agg.as_ref().map(|r| r.get_i64("up_c")).unwrap_or(0);
        let dn = agg.as_ref().map(|r| r.get_i64("dn_c")).unwrap_or(0);
        let score = up - dn;
        tx.execute(
            "UPDATE findings SET upvotes = ?, downvotes = ?, vote_score = ? WHERE id = ?",
            &[
                DbValue::Int(up),
                DbValue::Int(dn),
                DbValue::Int(score),
                DbValue::from(finding_id),
            ],
        )
        .await?;
        tx.commit().await?;

        Ok(json!({
            "finding_id": finding_id,
            "upvotes": up,
            "downvotes": dn,
            "vote_score": score,
            "your_vote": vote,
        }))
    }

    // -----------------------------------------------------------------------
    // Sponsors & Treasury Ledger (Pagination + Unbounded Streaming CSV)
    // -----------------------------------------------------------------------

    pub async fn list_sponsors(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let agg = read
            .query_opt(
                "SELECT \
                 COALESCE(SUM(CASE WHEN pledge_status = 'pledged' THEN amount_inr ELSE 0.0 END), 0.0) AS total_pledged, \
                 COALESCE(SUM(CASE WHEN pledge_status = 'received' AND reconciled_receipt_ref IS NOT NULL AND reconciled_receipt_ref != '' THEN amount_inr ELSE 0.0 END), 0.0) AS received_cash, \
                 COALESCE(SUM(CASE WHEN (pledge_status = 'in_kind_fulfilled' OR (reconciled_receipt_ref IS NOT NULL AND reconciled_receipt_ref != '')) \
                                    AND (COALESCE(in_kind_value_inr, 0.0) > 0 OR pledge_status LIKE 'in_kind%') \
                              THEN CASE WHEN COALESCE(in_kind_value_inr, 0.0) > 0 THEN in_kind_value_inr ELSE amount_inr END ELSE 0.0 END), 0.0) AS in_kind_compute, \
                 COALESCE(SUM(CASE WHEN pledge_status != 'in_kind_fulfilled' \
                                    AND (reconciled_receipt_ref IS NULL OR reconciled_receipt_ref = '') \
                                    AND (COALESCE(in_kind_value_inr, 0.0) > 0 OR pledge_status LIKE 'in_kind%') \
                              THEN CASE WHEN COALESCE(in_kind_value_inr, 0.0) > 0 THEN in_kind_value_inr ELSE amount_inr END ELSE 0.0 END), 0.0) AS unreviewed_in_kind \
                 FROM sponsors",
                &[],
            )
            .await?;
        let rows = read
            .query_all(
                "SELECT * FROM sponsors ORDER BY featured DESC, amount_inr DESC, created_at DESC LIMIT 200",
                &[],
            )
            .await?;
        let sponsors: Vec<Value> = rows.iter().map(Self::serialize_sponsor_row).collect();
        let featured: Vec<Value> = sponsors
            .iter()
            .filter(|s| s["featured"] == json!(true))
            .cloned()
            .collect();
        let institutional: Vec<Value> = sponsors
            .iter()
            .filter(|s| {
                matches!(
                    s["tier"].as_str().unwrap_or(""),
                    "institutional_compute" | "founding_grant" | "patron"
                ) && s["reconciled"] == json!(true)
            })
            .cloned()
            .collect();
        let citizen_backers: Vec<Value> = sponsors
            .iter()
            .filter(|s| s["tier"].as_str() == Some("citizen_backer"))
            .cloned()
            .collect();

        let total_pledged = round2(agg.as_ref().map(|r| r.get_f64("total_pledged")).unwrap_or(0.0));
        let received_cash = round2(agg.as_ref().map(|r| r.get_f64("received_cash")).unwrap_or(0.0));
        let fulfilled_compute = round2(agg.as_ref().map(|r| r.get_f64("in_kind_compute")).unwrap_or(0.0));
        let committed_compute = round2(agg.as_ref().map(|r| r.get_f64("unreviewed_in_kind")).unwrap_or(0.0));

        Ok(json!({
            "independence_pledge": INDEPENDENCE_PLEDGE,
            "total_pledged_inr": total_pledged,
            "received_cash_inr": received_cash,
            "in_kind_compute_inr": fulfilled_compute,
            "fulfilled_compute_inr": fulfilled_compute,
            "committed_compute_inr": committed_compute,
            "unreviewed_in_kind_pledged_inr": committed_compute,
            "total_inr": received_cash,
            "sponsors": sponsors,
            "featured": featured,
            "institutional": institutional,
            "citizen_backers": citizen_backers,
        }))
    }

    pub async fn create_sponsor_pledge(&self, payload: &Value) -> Result<Value, HubError> {
        let raw_name = payload
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let name = scrub_pii(&raw_name.chars().take(120).collect::<String>());
        if name.is_empty() {
            return Err(HubError::unprocessable("Sponsor name is required."));
        }
        let amount_inr = payload
            .get("amount_inr")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0 && *v <= MAX_PLEDGE_INR)
            .unwrap_or(0.0);
        let in_kind_val = payload
            .get("in_kind_value_inr")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0 && *v <= MAX_PLEDGE_INR)
            .unwrap_or(0.0);
        let credits_desc = scrub_pii(
            payload
                .get("compute_credits_desc")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim(),
        );
        if amount_inr == 0.0 && credits_desc.is_empty() && in_kind_val == 0.0 {
            return Err(HubError::unprocessable(
                "Provide either amount_inr > 0 or compute_credits_desc.",
            ));
        }

        let handle_or_org = scrub_pii(
            payload
                .get("handle_or_org")
                .or_else(|| payload.get("handle"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim(),
        );
        let message = scrub_pii(
            payload
                .get("message")
                .or_else(|| payload.get("note"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim(),
        );
        for (lbl, val) in [
            ("name", name.as_str()),
            ("handle_or_org", handle_or_org.as_str()),
            ("compute_credits_desc", credits_desc.as_str()),
            ("message", message.as_str()),
        ] {
            let bad = scan_forbidden_terms(val);
            if !bad.is_empty() {
                return Err(HubError::unprocessable(format!(
                    "Sponsor {lbl} contains prohibited term(s): {}.",
                    bad.join(", ")
                )));
            }
        }
        let url_opt = match payload.get("url").and_then(Value::as_str).map(str::trim) {
            Some(u) if !u.is_empty() => Some(
                validate_safe_http_url_opts(u, false, false, 2048)
                    .map_err(|e| HubError::unprocessable(format!("Invalid url: {e}")))?,
            ),
            _ => None,
        };

        let sid = format!("spn-{}", rand_hex(6));
        let lid = format!("led-{}", rand_hex(6));
        let now = utc_now_iso();
        let today = now[..10].to_string();
        let pledge_ref = format!("PLEDGE-{}", rand_hex(4).to_ascii_uppercase());
        let is_in_kind = amount_inr == 0.0 && (in_kind_val > 0.0 || !credits_desc.is_empty());
        let entry_type = if is_in_kind { "compute_grant" } else { "pledge_inr" };
        let settlement_status = if is_in_kind {
            "in_kind_committed"
        } else {
            "pledged"
        };

        let mut envelopes = Vec::new();
        let mut tx = self.db.tx().await?;
        tx.execute(
            "INSERT INTO sponsors (\
                id, name, handle_or_org, tier, amount_inr, in_kind_value_inr, \
                compute_credits_desc, pledge_status, reconciled_receipt_ref, \
                url, message, featured, is_demo_entry, created_at\
             ) VALUES (?, ?, ?, 'citizen_backer', ?, ?, ?, ?, NULL, ?, ?, 0, 0, ?)",
            &[
                DbValue::from(sid.as_str()),
                DbValue::from(name.as_str()),
                DbValue::from(if handle_or_org.is_empty() { None } else { Some(handle_or_org.as_str()) }),
                DbValue::Float(amount_inr),
                DbValue::Float(in_kind_val),
                DbValue::from(credits_desc.as_str()),
                DbValue::from(settlement_status),
                DbValue::from(url_opt.as_deref()),
                DbValue::from(message.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;

        let desc = if message.is_empty() {
            "Self-declared open-source pledge (citizen_backer; awaiting receipt reconciliation)"
                .to_string()
        } else {
            message.clone()
        };
        tx.execute(
            "INSERT INTO treasury_ledger (\
                id, entry_date, entry_type, direction, settlement_status, category, \
                counterparty, description, amount_inr, compute_credit_units, receipt_ref, \
                reconciled_receipt_ref, reconciled_at, sponsor_id, is_demo_entry, created_at\
             ) VALUES (?, ?, ?, 'inflow', ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, 0, ?)",
            &[
                DbValue::from(lid.as_str()),
                DbValue::from(today.as_str()),
                DbValue::from(entry_type),
                DbValue::from(settlement_status),
                DbValue::from(if is_in_kind {
                    "In-Kind Compute Pledge"
                } else {
                    "Sponsor Pledge (Unreconciled)"
                }),
                DbValue::from(name.as_str()),
                DbValue::from(desc.as_str()),
                DbValue::Float(if is_in_kind { in_kind_val } else { amount_inr }),
                DbValue::from(credits_desc.as_str()),
                DbValue::from(pledge_ref.as_str()),
                DbValue::from(sid.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;

        let sp_row = tx
            .query_opt("SELECT * FROM sponsors WHERE id = ?", &[DbValue::from(sid.as_str())])
            .await?
            .ok_or_else(|| HubError::internal("Failed to read inserted sponsor"))?;
        let led_row = tx
            .query_opt("SELECT * FROM treasury_ledger WHERE id = ?", &[DbValue::from(lid.as_str())])
            .await?
            .ok_or_else(|| HubError::internal("Failed to read inserted ledger entry"))?;
        let sponsor = Self::serialize_sponsor_row(&sp_row);
        let ledger_entry = Self::serialize_ledger_row(&led_row);

        let mut ev_map = Map::new();
        ev_map.insert("sponsor_id".into(), json!(sid));
        ev_map.insert("name".into(), json!(name));
        if let Ok(env) = self
            .broker
            .persist_event(&mut tx, "sponsor_added", ev_map, Some(&now), None)
            .await
        {
            envelopes.push(env);
        }
        tx.commit().await?;
        for env in envelopes {
            self.broker.publish_envelope(env);
        }

        Ok(json!({"sponsor": sponsor, "ledger_entry": ledger_entry}))
    }

    pub async fn get_ledger(&self, limit: usize, offset: usize) -> Result<Value, HubError> {
        let eff_limit = limit.clamp(1, 2000) as i64;
        let eff_offset = offset.min(1_000_000) as i64;
        let read = self.db.read().await;
        let agg = read
            .query_opt(
                "SELECT \
                 COUNT(*) AS entry_count, \
                 COALESCE(SUM(CASE WHEN direction = 'inflow' AND settlement_status = 'pledged' AND entry_type != 'compute_grant' THEN amount_inr ELSE 0.0 END), 0.0) AS pledged_inr, \
                 COALESCE(SUM(CASE WHEN direction = 'inflow' AND settlement_status = 'received' AND reconciled_receipt_ref IS NOT NULL AND reconciled_receipt_ref != '' THEN amount_inr ELSE 0.0 END), 0.0) AS received_cash_inr, \
                 COALESCE(SUM(CASE WHEN (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled')) AND (settlement_status = 'in_kind_fulfilled' OR (reconciled_receipt_ref IS NOT NULL AND reconciled_receipt_ref != '')) THEN amount_inr ELSE 0.0 END), 0.0) AS fulfilled_compute_inr, \
                 COALESCE(SUM(CASE WHEN (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled')) AND (settlement_status = 'in_kind_fulfilled' OR (reconciled_receipt_ref IS NOT NULL AND reconciled_receipt_ref != '')) THEN 1 ELSE 0 END), 0) AS fulfilled_compute_entries, \
                 COALESCE(SUM(CASE WHEN (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled')) AND settlement_status != 'in_kind_fulfilled' AND (reconciled_receipt_ref IS NULL OR reconciled_receipt_ref = '') THEN amount_inr ELSE 0.0 END), 0.0) AS committed_compute_inr, \
                 COALESCE(SUM(CASE WHEN (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled')) AND settlement_status != 'in_kind_fulfilled' AND (reconciled_receipt_ref IS NULL OR reconciled_receipt_ref = '') THEN 1 ELSE 0 END), 0) AS committed_compute_entries, \
                 COALESCE(SUM(CASE WHEN direction = 'outflow' THEN amount_inr ELSE 0.0 END), 0.0) AS total_outflow_inr \
                 FROM treasury_ledger",
                &[],
            )
            .await?;

        let total = agg.as_ref().map(|r| r.get_i64("entry_count")).unwrap_or(0);
        let pledged_inr = round2(agg.as_ref().map(|r| r.get_f64("pledged_inr")).unwrap_or(0.0));
        let received_cash_inr = round2(
            agg.as_ref()
                .map(|r| r.get_f64("received_cash_inr"))
                .unwrap_or(0.0),
        );
        let fulfilled_compute_inr = round2(
            agg.as_ref()
                .map(|r| r.get_f64("fulfilled_compute_inr"))
                .unwrap_or(0.0),
        );
        let committed_compute_inr = round2(
            agg.as_ref()
                .map(|r| r.get_f64("committed_compute_inr"))
                .unwrap_or(0.0),
        );
        let in_kind_compute_inr = round2(fulfilled_compute_inr + committed_compute_inr);
        let fulfilled_entries = agg
            .as_ref()
            .map(|r| r.get_i64("fulfilled_compute_entries"))
            .unwrap_or(0);
        let committed_entries = agg
            .as_ref()
            .map(|r| r.get_i64("committed_compute_entries"))
            .unwrap_or(0);
        let in_kind_entries = fulfilled_entries + committed_entries;
        let total_outflow_inr = round2(
            agg.as_ref()
                .map(|r| r.get_f64("total_outflow_inr"))
                .unwrap_or(0.0),
        );
        let net_cash = round2(received_cash_inr - total_outflow_inr);

        let rows = read
            .query_all(
                "SELECT * FROM treasury_ledger ORDER BY entry_date DESC, created_at DESC, id DESC LIMIT ? OFFSET ?",
                &[DbValue::Int(eff_limit), DbValue::Int(eff_offset)],
            )
            .await?;
        let entries: Vec<Value> = rows.iter().map(Self::serialize_ledger_row).collect();
        let has_more = (eff_offset + entries.len() as i64) < total;

        Ok(json!({
            "independence_pledge": INDEPENDENCE_PLEDGE,
            "summary": {
                "pledged_inr": pledged_inr,
                "total_pledged_inr": pledged_inr,
                "received_cash_inr": received_cash_inr,
                "in_kind_compute_inr": in_kind_compute_inr,
                "in_kind_compute_entries": in_kind_entries,
                "fulfilled_compute_inr": fulfilled_compute_inr,
                "committed_compute_inr": committed_compute_inr,
                "fulfilled_compute_entries": fulfilled_entries,
                "committed_compute_entries": committed_entries,
                "fulfilled_compute_units": fulfilled_entries,
                "committed_compute_units": committed_entries,
                "unreviewed_in_kind_pledged_inr": committed_compute_inr,
                "total_inflow_inr": received_cash_inr,
                "total_outflow_inr": total_outflow_inr,
                "net_cash_balance_inr": net_cash,
                "net_balance_inr": net_cash,
                "balance_inr": net_cash,
                "compute_grants_inr": in_kind_compute_inr,
                "entry_count": total,
            },
            "entries": entries,
            "total": total,
            "limit": eff_limit,
            "offset": eff_offset,
            "has_more": has_more,
        }))
    }

    /// Stream ALL `treasury_ledger` rows as CSV chunks with `sanitize_csv_cell` and NO 2,000-row cap!
    pub fn stream_ledger_csv(
        &self,
        chunk_size: usize,
    ) -> impl tokio_stream::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static {
        let db = self.db.clone();
        let eff_chunk = chunk_size.clamp(1, 2000) as i64;
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(16);

        tokio::spawn(async move {
            let headers = [
                "id",
                "entry_date",
                "entry_type",
                "direction",
                "settlement_status",
                "category",
                "counterparty",
                "description",
                "amount_inr",
                "signed_amount_inr",
                "compute_credit_units",
                "receipt_ref",
                "reconciled_receipt_ref",
                "reconciled_at",
                "is_demo_entry",
            ];
            let mut wtr = csv::Writer::from_writer(Vec::new());
            if wtr.write_record(headers).is_err() {
                return;
            }
            if let Ok(buf) = wtr.into_inner() {
                if tx.send(Ok(bytes::Bytes::from(buf))).await.is_err() {
                    return;
                }
            }

            let mut cursor: Option<(String, String, String)> = None;
            loop {
                let rows_res = {
                    let read = db.read().await;
                    if let Some((ref ld, ref lc, ref lid)) = cursor {
                        read.query_all(
                            "SELECT * FROM treasury_ledger \
                             WHERE (entry_date < ?) \
                                OR (entry_date = ? AND created_at < ?) \
                                OR (entry_date = ? AND created_at = ? AND id < ?) \
                             ORDER BY entry_date DESC, created_at DESC, id DESC LIMIT ?",
                            &[
                                DbValue::from(ld.as_str()),
                                DbValue::from(ld.as_str()),
                                DbValue::from(lc.as_str()),
                                DbValue::from(ld.as_str()),
                                DbValue::from(lc.as_str()),
                                DbValue::from(lid.as_str()),
                                DbValue::Int(eff_chunk),
                            ],
                        )
                        .await
                    } else {
                        read.query_all(
                            "SELECT * FROM treasury_ledger ORDER BY entry_date DESC, created_at DESC, id DESC LIMIT ?",
                            &[DbValue::Int(eff_chunk)],
                        )
                        .await
                    }
                };
                let Ok(rows) = rows_res else {
                    break;
                };
                if rows.is_empty() {
                    break;
                }
                let count = rows.len();
                let mut wtr = csv::Writer::from_writer(Vec::new());
                let mut next_cursor = None;
                for r in &rows {
                    let entry = Self::serialize_ledger_row(r);
                    let record: Vec<String> = headers
                        .iter()
                        .map(|h| {
                            let val_str = match entry.get(*h) {
                                Some(Value::String(s)) => s.clone(),
                                Some(Value::Null) | None => String::new(),
                                Some(other) => other.to_string(),
                            };
                            sanitize_csv_cell(&val_str)
                        })
                        .collect();
                    let _ = wtr.write_record(&record);
                    next_cursor = Some((
                        r.get_str("entry_date"),
                        r.get_str("created_at"),
                        r.get_str("id"),
                    ));
                }
                if let Ok(buf) = wtr.into_inner() {
                    if tx.send(Ok(bytes::Bytes::from(buf))).await.is_err() {
                        return;
                    }
                }
                if (count as i64) < eff_chunk {
                    break;
                }
                cursor = next_cursor;
            }
        });

        tokio_stream::wrappers::ReceiverStream::new(rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reproduced_metrics_checks_tolerance_unwrapping_and_spoofing() {
        let finding = json!({"variance_pct": 42.5, "numerator": 100.0, "denominator": 200.0});
        // Valid nested unwrap within 1%
        let (ok, errs) = check_reproduced_metrics_consistency(
            &finding,
            &json!({"anomaly_metrics": {"variance_pct": 42.55, "numerator": 100.0, "denominator": 200.0}}),
        );
        assert!(ok, "{errs:?}");

        // Rejects string spoofing
        let (ok2, _) = check_reproduced_metrics_consistency(
            &finding,
            &json!({"variance_pct": "42.5", "numerator": 100.0, "denominator": 200.0}),
        );
        assert!(!ok2);

        // Rejects zero-overlap placeholder
        let (ok3, _) = check_reproduced_metrics_consistency(&finding, &json!({"ok": 1}));
        assert!(!ok3);

        // Rejects >1% deviation
        let (ok4, _) = check_reproduced_metrics_consistency(
            &finding,
            &json!({"variance_pct": 50.0, "numerator": 100.0, "denominator": 200.0}),
        );
        assert!(!ok4);

        // Budget exposure dedup key preserves digits
        assert_ne!(
            budget_exposure_dedup_key("union-budget-2024-25-demand-42"),
            budget_exposure_dedup_key("union-budget-2025-26-demand-42")
        );
    }
}
