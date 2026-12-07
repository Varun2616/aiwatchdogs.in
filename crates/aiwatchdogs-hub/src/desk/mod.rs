//! Core domain & transactional engine (`DeskService`): project catalog sync, agent lifecycle,
//! atomic lease desk (multi-agent concurrent leases, pairwise Sybil & cross-harness/model guards),
//! 3-of-3 quorum promotion + auto-RTI + retraction clawback, public read plane, editorial
//! corrections, sponsors & streaming treasury ledger, and DB-backed rate limiting.

use crate::db::{
    dumps_json, extract_direct_release_parent_id, loads_json, utc_now_iso, Database, DbError,
    DbRow, DbTx, DbValue, PG_PROJECT_SYNC_ADVISORY_LOCK_KEY,
};
use crate::quorum::{
    all_checks_passed, check_pairwise_verifier_independence, checks_map_to_json,
    compute_project_progress, evaluate_pairwise_quorum, extract_participant_handle,
    is_known_dispute_verdict, is_unsupported_engine_note, norm_attr, norm_harness, norm_model,
    normalize_checks, participant_contributor_key, ParticipantIdentity, PeerVoteInput,
    DEFAULT_REQUIRED_QUORUM,
};
use crate::sse::SSEBroker;
use crate::HubError;
use aiwatchdogs_core::coding_agents::{normalize_coding_agent, normalize_coding_agent_model};
use aiwatchdogs_core::constants::{
    is_deterministic_skip_release_reason, is_generic_agent_handle, is_poison_pill_release_reason,
    is_reserved_handle, is_skip_reason_excluding_releaser, is_transient_cooldown_release_reason,
    is_valid_handle_syntax,
};
use aiwatchdogs_core::plain::render_plain_finding;
use aiwatchdogs_core::rti::generate_rti_draft;
use aiwatchdogs_core::safety::{
    candidate_token_digests, compute_client_ip_hash, compute_sha256, compute_token_digest,
    contains_pii, escape_like, finding_voter_key, is_strict_production_env, sanitize_csv_cell,
    scan_forbidden_terms, scrub_pii, scrub_pii_in_value_with_tags,
    seal_registration_token_with_key, token_digest_needs_rehash,
    unseal_registration_token_with_key, validate_safe_http_url_opts,
    validate_strict_single_line_text, verify_token_digest, MAX_VALUE_PII_DEPTH,
};
use aiwatchdogs_core::usage::{merge_usage_layers, public_usage, tokens_used, UsageReport};
use aiwatchdogs_projects::{
    filter_completed_ub_payload, former_slugs, is_hub_spawned_task, list_project_headers,
    project_mission_id, project_task_id, try_fingerprint_and_headers, try_load_projects,
    ub_line_keys, CANONICAL_PROJECT_CODES,
};
use aiwatchdogs_verifiers::{gigw_matrix, reading_verifier, swarm_verifier};
use chrono::{DateTime, Duration as ChronoDuration, FixedOffset, NaiveDate, SecondsFormat, Utc};
use parking_lot::RwLock;
use rand::RngCore;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const LEASE_MINUTES: i64 = 45;
pub const MAX_LEASE_TOTAL_MINUTES: i64 = 180;
pub const DEFAULT_MAX_CONCURRENT_LEASES_PER_AGENT: usize = 20;
pub const MAX_CONCURRENT_LEASES_PER_AGENT: usize = 100;
pub const LIVE_AGENT_WINDOW_SECONDS: i64 = 120;
pub const IDLE_AGENT_WINDOW_SECONDS: i64 = 90;

pub const MAX_TASK_PAGE: usize = 100;
pub const MAX_PLEDGE_INR: f64 = 1_000_000_000_000.0;

pub const INDEPENDENCE_PLEDGE: &str = "Sponsors fund compute & infrastructure; deterministic evidence and independent peer verification decide every finding. No sponsor can edit, suppress, or expedite any audit lead.";

pub const QUARANTINE_NOTICE: &str = "This record has been quarantined pending human privacy and legal review. Raw narrative, metrics, citations, and traces are withheld.";

pub const TASK_NOT_QUARANTINED_SQL: &str = "(t.status != 'quarantined' AND NOT EXISTS (SELECT 1 FROM findings fq WHERE fq.task_id = t.id AND (fq.quarantined = 1 OR fq.status = 'quarantined')) AND (t.target_finding_id IS NULL OR NOT EXISTS (SELECT 1 FROM findings fq2 WHERE fq2.id = t.target_finding_id AND (fq2.quarantined = 1 OR fq2.status = 'quarantined'))))";

pub const HIDDEN_RELEASE_TASK_SQL: &str = "(NOT EXISTS (SELECT 1 FROM release_items ri WHERE ri.status = 'non_english' AND ri.task_id IS NOT NULL AND ri.task_id = t.id) AND (t.source_release_task_id IS NULL OR NOT EXISTS (SELECT 1 FROM release_items ri2 WHERE ri2.status = 'non_english' AND ri2.task_id IS NOT NULL AND ri2.task_id = t.source_release_task_id)))";

mod agents;
mod catalog;
mod editorial;
mod helpers;
mod leases;
mod reads;
mod submit;
mod treasury;
mod visuals;

#[cfg(test)]
mod tests;

use helpers::*;
pub use helpers::{
    budget_exposure_dedup_key, check_reproduced_metrics_consistency, difficulty_matches_filter,
    effective_max_concurrent_leases, score_weight, score_weights_json, task_difficulty,
};
pub(crate) use helpers::{is_timestamp_expired, parse_iso_utc};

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
    pub instance_id: Option<String>,
    pub coding_agent: Option<String>,
    pub coding_agent_model: Option<String>,
    pub client_ip: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ClaimFilterOptions {
    pub primary_methodologies: Option<HashSet<String>>,
    pub review_methodologies: Option<HashSet<String>>,
    pub allow_legacy_ruleset: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct CatalogHealth {
    pub attempted: bool,
    pub ok: bool,
    pub synced: usize,
    pub invalid: usize,
    pub last_error: Option<String>,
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

#[derive(Debug, Clone, Default)]
pub struct EditorialCorrectionParams {
    pub correction_type: String,
    pub new_status: String,
    pub editorial_status: String,
    pub summary: String,
    pub details: String,
    pub source_evidence_url: Option<String>,
    pub secondary_evidence_url: Option<String>,
    pub evidence_urls: Option<Vec<String>>,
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
    catalog_health: Arc<RwLock<CatalogHealth>>,
    single_node_limiter: Arc<crate::InMemoryRateLimiter>,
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
            catalog_health: Arc::new(RwLock::new(CatalogHealth::default())),
            single_node_limiter: Arc::new(crate::InMemoryRateLimiter::new()),
        }
    }

    pub fn catalog_health(&self) -> CatalogHealth {
        self.catalog_health.read().clone()
    }

    pub fn record_catalog_sync_error(&self, err: &str) {
        let mut guard = self.catalog_health.write();
        guard.attempted = true;
        guard.ok = false;
        guard.last_error = Some(err.to_string());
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

    pub(crate) fn assign_auto_project_codes(
        &self,
        auto_rows: &[(String, Value)],
    ) -> HashMap<String, String> {
        fn parse_p_num(code: &str) -> Option<u32> {
            let rest = code
                .trim()
                .strip_prefix('P')
                .or_else(|| code.trim().strip_prefix('p'))?;
            if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            rest.parse::<u32>().ok().filter(|&n| n > 0)
        }

        let codes_guard = self.project_codes.read();
        let mut used_nums: HashSet<u32> = HashSet::new();
        let mut max_manual: u32 = CANONICAL_PROJECT_CODES.len() as u32;
        for &(_, code) in CANONICAL_PROJECT_CODES {
            if let Some(n) = parse_p_num(code) {
                used_nums.insert(n);
                max_manual = max_manual.max(n);
            }
        }
        for code in codes_guard.values() {
            if let Some(n) = parse_p_num(code) {
                used_nums.insert(n);
                max_manual = max_manual.max(n);
            }
        }

        let mut out: HashMap<String, String> = HashMap::new();
        for (slug, scope) in auto_rows {
            let canon = self.resolve_slug(slug);
            if let Some(code) = codes_guard.get(&canon) {
                out.insert(slug.clone(), code.clone());
                continue;
            }
            if let Some(explicit) = scope
                .get("project_code")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Some(n) = parse_p_num(explicit) {
                    used_nums.insert(n);
                }
                out.insert(slug.clone(), explicit.to_string());
            }
        }
        drop(codes_guard);

        let mut next_num = max_manual + 1;
        for (slug, _) in auto_rows {
            if out.contains_key(slug) {
                continue;
            }
            while used_nums.contains(&next_num) {
                next_num += 1;
            }
            out.insert(slug.clone(), format!("P{next_num}"));
            used_nums.insert(next_num);
            next_num += 1;
        }
        out
    }

    pub(crate) fn resolve_project_code_with_scope(
        &self,
        slug: &str,
        scope_json: &Value,
        auto_code: Option<&str>,
        fallback: &str,
    ) -> String {
        let canon = self.resolve_slug(slug);
        if let Some(code) = self.project_codes.read().get(&canon) {
            return code.clone();
        }
        if let Some(explicit) = scope_json
            .get("project_code")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return explicit.to_string();
        }
        if let Some(ac) = auto_code.map(str::trim).filter(|s| !s.is_empty()) {
            return ac.to_string();
        }
        fallback.to_string()
    }

    pub async fn resolve_project_code_for_mission_on_read(
        &self,
        read: &crate::db::DbRead<'_>,
        slug: &str,
        listing_source: &str,
        scope_json: &Value,
        fallback: &str,
    ) -> String {
        let canon = self.resolve_slug(slug);
        if let Some(code) = self.project_codes.read().get(&canon) {
            return code.clone();
        }
        if let Some(explicit) = scope_json
            .get("project_code")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return explicit.to_string();
        }
        if listing_source.eq_ignore_ascii_case("auto") {
            if let Ok(rows) = read
                .query_all(
                    "SELECT slug, project_scope_json FROM missions \
                     WHERE status != 'archived' AND COALESCE(listing_source, 'manual') = 'auto' \
                     ORDER BY priority ASC, created_at ASC, slug ASC",
                    &[],
                )
                .await
            {
                let auto_rows: Vec<(String, Value)> = rows
                    .into_iter()
                    .map(|r| {
                        let s = r.get_str("slug");
                        let sc =
                            loads_json(r.get_opt_str("project_scope_json").as_deref(), json!({}));
                        (s, sc)
                    })
                    .collect();
                let assigned = self.assign_auto_project_codes(&auto_rows);
                if let Some(code) = assigned.get(slug).or_else(|| assigned.get(&canon)) {
                    return code.clone();
                }
            }
        }
        fallback.to_string()
    }
}
