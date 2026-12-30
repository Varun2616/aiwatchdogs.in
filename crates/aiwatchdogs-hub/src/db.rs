//! Dual-backend database layer (Neon PostgreSQL via `sqlx` + SQLite WAL via `rusqlite`)
//! powered directly by `crowdsourcecompute::db`, paired with AI Watchdogs India's Schema v47
//! idempotent bootstrap and migrations.

#[cfg(all(test, feature = "postgres"))]
use crowdsourcecompute::db::bind_pg_query;
#[cfg(test)]
use crowdsourcecompute::db::ensure_sqlite_wal_sidecars_mode_0600;
pub use crowdsourcecompute::db::{
    dumps_json, is_postgres_url, loads_json, redact_database_url, resolve_database_url,
    sanitize_pg_connect_url_for_sqlx, split_sql_statements, strip_nul_chars,
    translate_sql_for_postgres, utc_now_iso, validate_postgres_url, DbBackend, DbError, DbPolicy,
    DbRead, DbRow, DbTx, DbValue,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::path::{Path, PathBuf};

pub const LATEST_SCHEMA_VERSION: i64 = 51;
pub const PG_SCHEMA_ADVISORY_LOCK_KEY: i64 = 84_729_104;
pub const PG_PROJECT_SYNC_ADVISORY_LOCK_KEY: i64 = 84_729_106;
pub const PG_RELEASE_SCAN_ADVISORY_LOCK_KEY: i64 = 84_729_107;

/// AI Watchdogs India database policy for the shared `crowdsourcecompute::db` dual-backend engine.
pub const AWD_DB_POLICY: DbPolicy = DbPolicy::custom(
    "AIWATCHDOGS",
    "aiwatchdogs",
    "aiwatchdogs.db",
    "aiwatchdogs-hub",
);

pub fn enforce_pg_sslmode(url: &str) -> Result<String, DbError> {
    AWD_DB_POLICY.enforce_pg_sslmode(url)
}

#[cfg(test)]
fn enforce_pg_sslmode_with_flags(
    url: &str,
    allow_insecure: bool,
    strict_prod: bool,
) -> Result<String, DbError> {
    crowdsourcecompute::db::enforce_pg_sslmode_with_flags(
        url,
        allow_insecure,
        strict_prod,
        "AIWATCHDOGS_ALLOW_INSECURE_PG",
    )
}

pub fn is_postgres_required() -> bool {
    AWD_DB_POLICY.is_postgres_required()
}

pub fn is_read_only_deployment() -> bool {
    AWD_DB_POLICY.is_read_only_deployment()
}

pub fn private_temp_hub_dir() -> PathBuf {
    AWD_DB_POLICY.private_temp_hub_dir()
}

pub fn default_local_db_path() -> PathBuf {
    AWD_DB_POLICY.default_local_db_path()
}

pub fn resolve_db_path(explicit: Option<&Path>, create_dir: bool) -> Result<PathBuf, DbError> {
    AWD_DB_POLICY.resolve_db_path(explicit, create_dir)
}

// ---------------------------------------------------------------------------
// Schema v29 DDL (All 26 Tables + Indexes)
// ---------------------------------------------------------------------------

pub const SCHEMA_V29_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS seed_state (
    key TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS public_sources (
    id TEXT PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    pillar TEXT NOT NULL,
    authority TEXT NOT NULL,
    base_url TEXT NOT NULL,
    official_publisher TEXT NOT NULL DEFAULT '',
    source_landing_page TEXT NOT NULL DEFAULT '',
    mirror_name TEXT NOT NULL DEFAULT '',
    retrieval_url TEXT NOT NULL DEFAULT '',
    ingestion_tier INTEGER NOT NULL CHECK (ingestion_tier IN (1, 2, 3)),
    connector_type TEXT NOT NULL,
    data_contents TEXT NOT NULL DEFAULT '',
    format_access TEXT NOT NULL DEFAULT '',
    config_json TEXT NOT NULL DEFAULT '{}',
    robots_policy TEXT NOT NULL DEFAULT 'strict-polite',
    last_synced_at TEXT
);

CREATE TABLE IF NOT EXISTS missions (
    id TEXT PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    pillar TEXT NOT NULL,
    methodology_code TEXT NOT NULL,
    jurisdiction TEXT NOT NULL,
    ministry_or_authority TEXT NOT NULL,
    statutory_anchors_json TEXT NOT NULL DEFAULT '[]',
    source_ids_json TEXT NOT NULL DEFAULT '[]',
    sample_dataset_path TEXT NOT NULL DEFAULT '',
    data_mode TEXT NOT NULL DEFAULT 'live_public',
    status TEXT NOT NULL DEFAULT 'active',
    priority INTEGER NOT NULL DEFAULT 1,
    total_tasks INTEGER NOT NULL DEFAULT 0,
    completed_tasks INTEGER NOT NULL DEFAULT 0,
    verified_findings_count INTEGER NOT NULL DEFAULT 0,
    cleared_count INTEGER NOT NULL DEFAULT 0,
    cleared_findings_count INTEGER NOT NULL DEFAULT 0,
    unevaluable_count INTEGER NOT NULL DEFAULT 0,
    monetary_audited_inr REAL NOT NULL DEFAULT 0.0,
    monetary_unit TEXT NOT NULL DEFAULT 'inr',
    financial_quantity_type TEXT NOT NULL DEFAULT '',
    posted_by_name TEXT NOT NULL DEFAULT '',
    posted_by_handle TEXT NOT NULL DEFAULT '',
    posted_by_url TEXT NOT NULL DEFAULT '',
    project_sources_json TEXT NOT NULL DEFAULT '[]',
    project_scope_json TEXT NOT NULL DEFAULT '{}',
    enlisted_pr_url TEXT NOT NULL DEFAULT '',
    is_community_project INTEGER NOT NULL DEFAULT 0,
    listing_source TEXT NOT NULL DEFAULT 'manual',
    planned_tasks_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    handle TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'auto',
    region TEXT NOT NULL DEFAULT 'IN',
    capabilities_json TEXT NOT NULL DEFAULT '[]',
    api_token_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    tasks_completed INTEGER NOT NULL DEFAULT 0,
    findings_submitted INTEGER NOT NULL DEFAULT 0,
    findings_verified INTEGER NOT NULL DEFAULT 0,
    verifications_done INTEGER NOT NULL DEFAULT 0,
    cleared_submitted INTEGER NOT NULL DEFAULT 0,
    compute_score INTEGER NOT NULL DEFAULT 0,
    hourly_score INTEGER NOT NULL DEFAULT 0,
    current_task_id TEXT,
    revoked_at TEXT,
    token_rotated_at TEXT,
    coding_agent TEXT NOT NULL DEFAULT '',
    coding_agent_model TEXT NOT NULL DEFAULT '',
    registration_key_hash TEXT,
    registration_token_sealed TEXT,
    github_verified INTEGER NOT NULL DEFAULT 0,
    github_user_id TEXT,
    github_verified_at TEXT,
    github_verification_method TEXT NOT NULL DEFAULT '',
    registered_ip_hash TEXT NOT NULL DEFAULT '',
    joined_at TEXT NOT NULL,
    last_heartbeat_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_artifacts (
    id TEXT PRIMARY KEY,
    source_id TEXT REFERENCES public_sources(id) ON DELETE SET NULL,
    mission_id TEXT REFERENCES missions(id),
    title TEXT NOT NULL,
    canonical_url TEXT NOT NULL,
    archive_url TEXT,
    official_publisher TEXT NOT NULL DEFAULT '',
    source_landing_page TEXT NOT NULL DEFAULT '',
    mirror_name TEXT NOT NULL DEFAULT '',
    retrieval_url TEXT NOT NULL DEFAULT '',
    secondary_url TEXT,
    secondary_sha256 TEXT,
    local_path TEXT,
    file_format TEXT NOT NULL,
    sha256 TEXT,
    byte_size INTEGER NOT NULL DEFAULT 0,
    is_demo_sample INTEGER NOT NULL DEFAULT 0,
    pii_scrubbed INTEGER NOT NULL DEFAULT 1,
    fetched_at TEXT NOT NULL,
    parsed_metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL REFERENCES missions(id),
    mission_slug TEXT NOT NULL,
    methodology_code TEXT NOT NULL,
    task_type TEXT NOT NULL,
    title TEXT NOT NULL,
    instructions TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    target_finding_id TEXT,
    source_release_task_id TEXT,
    excluded_handles_json TEXT NOT NULL DEFAULT '[]',
    handle_cooldowns_json TEXT NOT NULL DEFAULT '{}',
    permanent_fail_handles_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'queued',
    claimed_by_agent_id TEXT REFERENCES agents(id),
    claimed_by_handle TEXT,
    lease_id TEXT UNIQUE,
    lease_started_at TEXT,
    lease_expires_at TEXT,
    available_at TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 3,
    progress_pct INTEGER NOT NULL DEFAULT 0,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    output_json TEXT,
    settlement_idempotency_key TEXT,
    settlement_response_json TEXT,
    claim_request_id TEXT,
    dataset_key TEXT NOT NULL DEFAULT '',
    financial_quantity_type TEXT NOT NULL DEFAULT '',
    monetary_audited_inr REAL NOT NULL DEFAULT 0.0,
    work_type TEXT NOT NULL DEFAULT '',
    estimated_tokens BIGINT,
    estimate_basis TEXT NOT NULL DEFAULT '',
    usage_json TEXT NOT NULL DEFAULT '',
    reported_tokens BIGINT,
    completed_coding_agent TEXT NOT NULL DEFAULT '',
    completed_coding_agent_model TEXT NOT NULL DEFAULT '',
    last_release_note TEXT NOT NULL DEFAULT '',
    pending_sync_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS lease_attributions (
    lease_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    coding_agent TEXT NOT NULL DEFAULT '',
    coding_agent_model TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_batches (
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    lease_id TEXT NOT NULL,
    batch_number INTEGER NOT NULL,
    report_json TEXT NOT NULL,
    PRIMARY KEY (task_id, lease_id, batch_number)
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL REFERENCES missions(id),
    mission_slug TEXT NOT NULL,
    pillar TEXT NOT NULL,
    task_id TEXT REFERENCES tasks(id),
    artifact_id TEXT REFERENCES evidence_artifacts(id),
    source_id TEXT,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    plain_brief TEXT NOT NULL DEFAULT '',
    plain_detail TEXT NOT NULL DEFAULT '',
    editorial_interpretation TEXT NOT NULL DEFAULT '',
    methodology_code TEXT NOT NULL,
    entity_name TEXT NOT NULL,
    jurisdiction TEXT NOT NULL,
    fiscal_year TEXT NOT NULL,
    fiscal_year_start TEXT,
    fiscal_year_end TEXT,
    monetary_exposure_inr REAL NOT NULL DEFAULT 0.0,
    severity TEXT NOT NULL DEFAULT 'medium',
    anomaly_metrics_json TEXT NOT NULL DEFAULT '{}',
    rule_triggered TEXT NOT NULL DEFAULT '',
    engine_version TEXT NOT NULL DEFAULT '',
    ruleset_version TEXT NOT NULL DEFAULT '',
    as_of_date TEXT,
    source_locator_json TEXT NOT NULL DEFAULT '{}',
    provenance_json TEXT NOT NULL DEFAULT '{}',
    source_url TEXT NOT NULL DEFAULT '',
    artifact_sha256 TEXT,
    secondary_sha256 TEXT,
    dataset_path TEXT NOT NULL DEFAULT '',
    is_demo_sample INTEGER NOT NULL DEFAULT 0,
    citations_json TEXT NOT NULL DEFAULT '[]',
    benign_explanations_json TEXT NOT NULL DEFAULT '[]',
    suggested_authority TEXT NOT NULL DEFAULT '',
    submitted_by TEXT NOT NULL,
    submitted_by_agent_id TEXT REFERENCES agents(id),
    submitted_coding_agent TEXT NOT NULL DEFAULT '',
    submitted_coding_agent_model TEXT NOT NULL DEFAULT '',
    agent_trace_json TEXT NOT NULL DEFAULT '{}',
    legal_lint_passed INTEGER NOT NULL DEFAULT 1,
    pii_scrubbed INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'peer_review',
    editorial_status TEXT NOT NULL DEFAULT 'none',
    quarantined INTEGER NOT NULL DEFAULT 0,
    quarantine_reason TEXT NOT NULL DEFAULT '',
    verification_score REAL NOT NULL DEFAULT 0.0,
    confirm_count INTEGER NOT NULL DEFAULT 0,
    dispute_count INTEGER NOT NULL DEFAULT 0,
    required_quorum INTEGER NOT NULL DEFAULT 2,
    ever_published INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    verified_at TEXT,
    view_count INTEGER NOT NULL DEFAULT 0,
    upvotes INTEGER NOT NULL DEFAULT 0,
    downvotes INTEGER NOT NULL DEFAULT 0,
    vote_score INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS finding_corrections (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id),
    correction_type TEXT NOT NULL,
    previous_status TEXT,
    new_status TEXT,
    summary TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    source_evidence_url TEXT,
    secondary_evidence_url TEXT,
    evidence_urls_json TEXT NOT NULL DEFAULT '[]',
    reviewed_by TEXT NOT NULL DEFAULT 'editorial-review',
    payload_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS peer_verifications (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id),
    verifier_node_id TEXT NOT NULL REFERENCES agents(id),
    contributor_id TEXT NOT NULL,
    verifier_handle TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT '',
    model_id TEXT NOT NULL DEFAULT '',
    coding_agent TEXT NOT NULL DEFAULT '',
    coding_agent_model TEXT NOT NULL DEFAULT '',
    review_type TEXT NOT NULL DEFAULT 'computational_reproduction',
    verdict TEXT NOT NULL,
    checks_json TEXT NOT NULL DEFAULT '{}',
    reproduced_metrics_json TEXT NOT NULL DEFAULT '{}',
    manifest_json TEXT NOT NULL DEFAULT '{}',
    confidence REAL,
    notes TEXT NOT NULL DEFAULT '',
    stale INTEGER NOT NULL DEFAULT 0,
    superseded_by_correction_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(finding_id, contributor_id)
);

CREATE TABLE IF NOT EXISTS rti_drafts (
    id TEXT PRIMARY KEY,
    finding_id TEXT UNIQUE NOT NULL REFERENCES findings(id),
    version INTEGER NOT NULL DEFAULT 1,
    public_authority TEXT NOT NULL,
    cpio_designation TEXT NOT NULL,
    rti_portal_url TEXT NOT NULL DEFAULT '',
    jurisdiction_level TEXT NOT NULL DEFAULT 'central',
    state_name TEXT,
    filing_channel TEXT NOT NULL DEFAULT 'central_online_portal',
    fee_note TEXT NOT NULL DEFAULT '',
    central_portal_warning TEXT NOT NULL DEFAULT '',
    statutory_sections_json TEXT NOT NULL DEFAULT '["Sec 6(1)", "Sec 2(f)", "Sec 4(1)(b)"]',
    subject TEXT NOT NULL,
    body_text TEXT NOT NULL,
    word_count INTEGER NOT NULL,
    requested_records_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'draft',
    editorial_notice TEXT NOT NULL DEFAULT '',
    filed_date TEXT,
    due_date_30d TEXT,
    official_reply_artifact_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS rti_draft_versions (
    id TEXT PRIMARY KEY,
    rti_draft_id TEXT NOT NULL REFERENCES rti_drafts(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL REFERENCES findings(id),
    version INTEGER NOT NULL,
    public_authority TEXT NOT NULL,
    cpio_designation TEXT NOT NULL,
    rti_portal_url TEXT NOT NULL DEFAULT '',
    jurisdiction_level TEXT NOT NULL DEFAULT 'central',
    filing_channel TEXT NOT NULL DEFAULT 'central_online_portal',
    subject TEXT NOT NULL,
    body_text TEXT NOT NULL,
    word_count INTEGER NOT NULL,
    requested_records_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'draft',
    editorial_notice TEXT NOT NULL DEFAULT '',
    change_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS whispers (
    id TEXT PRIMARY KEY,
    agent_handle TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    mission_slug TEXT,
    finding_id TEXT,
    event_type TEXT NOT NULL DEFAULT 'whisper',
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    finding_id TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
    bucket_key TEXT PRIMARY KEY,
    window_start BIGINT NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS score_events (
    id TEXT PRIMARY KEY,
    agent_id TEXT REFERENCES agents(id),
    agent_handle TEXT NOT NULL,
    event_type TEXT NOT NULL,
    points INTEGER NOT NULL,
    ref_id TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sponsors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    handle_or_org TEXT,
    tier TEXT NOT NULL DEFAULT 'citizen_backer',
    amount_inr REAL NOT NULL DEFAULT 0.0,
    in_kind_value_inr REAL NOT NULL DEFAULT 0.0,
    compute_credits_desc TEXT NOT NULL DEFAULT '',
    pledge_status TEXT NOT NULL DEFAULT 'pledged',
    reconciled_receipt_ref TEXT,
    url TEXT,
    message TEXT NOT NULL DEFAULT '',
    featured INTEGER NOT NULL DEFAULT 0,
    is_demo_entry INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS treasury_ledger (
    id TEXT PRIMARY KEY,
    entry_date TEXT NOT NULL,
    entry_type TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('inflow', 'outflow')),
    settlement_status TEXT NOT NULL DEFAULT 'pledged',
    category TEXT NOT NULL,
    counterparty TEXT NOT NULL,
    description TEXT NOT NULL,
    amount_inr REAL NOT NULL,
    compute_credit_units TEXT NOT NULL DEFAULT '',
    receipt_ref TEXT NOT NULL,
    reconciled_receipt_ref TEXT,
    reconciled_at TEXT,
    sponsor_id TEXT,
    is_demo_entry INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS summary_cache (
    cache_key TEXT PRIMARY KEY,
    version_stamp TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS site_counters (
    counter_key TEXT PRIMARY KEY,
    value BIGINT NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_votes (
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    voter_key TEXT NOT NULL,
    vote INTEGER NOT NULL CHECK (vote IN (-1, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (finding_id, voter_key)
);

CREATE TABLE IF NOT EXISTS release_items (
    id TEXT PRIMARY KEY,
    feed_id TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    publisher TEXT NOT NULL,
    published_at TEXT,
    first_seen_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    task_id TEXT,
    queued_at TEXT,
    discord_notified_at TEXT,
    telegram_notified_at TEXT,
    alert_delivery_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS release_feed_status (
    feed_id TEXT PRIMARY KEY,
    last_checked_at TEXT,
    last_ok_at TEXT,
    last_error TEXT,
    last_new_count INTEGER NOT NULL DEFAULT 0,
    total_items INTEGER NOT NULL DEFAULT 0,
    etag TEXT,
    last_modified TEXT
);

CREATE TABLE IF NOT EXISTS github_verification_challenges (
    agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    handle TEXT NOT NULL,
    challenge_token TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'github_gist',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_instances (
    instance_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    handle TEXT NOT NULL,
    coding_agent TEXT NOT NULL DEFAULT '',
    coding_agent_model TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    client_label TEXT NOT NULL DEFAULT '',
    current_task_id TEXT,
    current_lease_id TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    started_at TEXT NOT NULL,
    last_heartbeat_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_status_type ON tasks(status, task_type);
CREATE INDEX IF NOT EXISTS idx_tasks_status_lease_exp ON tasks(status, lease_expires_at);
CREATE INDEX IF NOT EXISTS idx_tasks_mission_slug ON tasks(mission_slug);
CREATE INDEX IF NOT EXISTS idx_tasks_target_finding ON tasks(target_finding_id);
CREATE INDEX IF NOT EXISTS idx_tasks_source_release_task_id ON tasks(source_release_task_id) WHERE source_release_task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_available_at ON tasks(status, available_at);
CREATE UNIQUE INDEX IF NOT EXISTS uq_tasks_claim_request ON tasks(claimed_by_agent_id, claim_request_id) WHERE status = 'claimed' AND claim_request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_findings_mission ON findings(mission_slug);
CREATE INDEX IF NOT EXISTS idx_findings_pillar ON findings(pillar);
CREATE INDEX IF NOT EXISTS idx_findings_methodology ON findings(methodology_code);
CREATE INDEX IF NOT EXISTS idx_findings_quarantined ON findings(quarantined);
CREATE INDEX IF NOT EXISTS idx_findings_submitted_by ON findings(submitted_by);
CREATE INDEX IF NOT EXISTS idx_findings_view_count ON findings(view_count);
CREATE INDEX IF NOT EXISTS idx_findings_vote_score ON findings(vote_score);
CREATE INDEX IF NOT EXISTS idx_findings_created_at ON findings(created_at);
CREATE INDEX IF NOT EXISTS idx_findings_mission_created_at ON findings(mission_slug, created_at);
CREATE INDEX IF NOT EXISTS idx_corrections_finding ON finding_corrections(finding_id, created_at);
CREATE INDEX IF NOT EXISTS idx_peer_verif_contributor ON peer_verifications(contributor_id);
CREATE INDEX IF NOT EXISTS idx_peer_verif_handle ON peer_verifications(verifier_handle);
CREATE INDEX IF NOT EXISTS idx_rti_versions_finding ON rti_draft_versions(finding_id, version);
CREATE INDEX IF NOT EXISTS idx_whispers_created ON whispers(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_whispers_finding ON whispers(finding_id);
CREATE INDEX IF NOT EXISTS idx_whispers_handle_ts ON whispers(agent_handle, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_type_id ON events(event_type, id);
CREATE INDEX IF NOT EXISTS idx_events_finding_id ON events(finding_id);
CREATE INDEX IF NOT EXISTS idx_score_events_handle_ts ON score_events(agent_handle, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS uq_score_events_dedup ON score_events(agent_handle, event_type, ref_id) WHERE ref_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_agents_api_token_hash ON agents(api_token_hash);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agents_registration_key_hash ON agents(registration_key_hash) WHERE registration_key_hash IS NOT NULL AND TRIM(registration_key_hash) != '';
CREATE UNIQUE INDEX IF NOT EXISTS uq_agents_github_user_id ON agents(github_user_id) WHERE github_user_id IS NOT NULL AND TRIM(github_user_id) != '' AND revoked_at IS NULL AND status != 'revoked';
CREATE INDEX IF NOT EXISTS idx_agents_registered_ip_hash ON agents(registered_ip_hash) WHERE TRIM(registered_ip_hash) != '';
CREATE INDEX IF NOT EXISTS idx_agents_score ON agents(compute_score DESC);
CREATE INDEX IF NOT EXISTS idx_gh_challenges_expires ON github_verification_challenges(expires_at);
CREATE INDEX IF NOT EXISTS idx_ledger_date ON treasury_ledger(entry_date DESC);
CREATE INDEX IF NOT EXISTS idx_rate_limit_updated ON rate_limit_buckets(updated_at);
CREATE INDEX IF NOT EXISTS idx_rate_limit_window_start ON rate_limit_buckets(window_start);
CREATE INDEX IF NOT EXISTS idx_tasks_mission_status_type ON tasks(mission_id, status, task_type);
CREATE INDEX IF NOT EXISTS idx_tasks_claim_queue ON tasks(status, task_type, available_at, created_at, id);
CREATE INDEX IF NOT EXISTS idx_tasks_claim_queue_v34 ON tasks(status, mission_id, attempt_count, available_at, created_at, id);
CREATE INDEX IF NOT EXISTS idx_tasks_mission_slug_status ON tasks(mission_slug, status, task_type);
CREATE INDEX IF NOT EXISTS idx_tasks_status_updated ON tasks(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_tasks_claimed_agent_status ON tasks(claimed_by_agent_id, status);
CREATE INDEX IF NOT EXISTS idx_tasks_claimed_handle_status ON tasks(claimed_by_handle, status);
CREATE INDEX IF NOT EXISTS idx_tasks_claimed_target_finding ON tasks(target_finding_id) WHERE status = 'claimed' AND target_finding_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_findings_peer_review_mission ON findings(mission_id, id) WHERE status = 'peer_review' AND quarantined = 0;
CREATE INDEX IF NOT EXISTS idx_release_items_seen ON release_items(first_seen_at);
CREATE INDEX IF NOT EXISTS idx_release_items_category_seen ON release_items(category, first_seen_at);
CREATE INDEX IF NOT EXISTS idx_release_items_status_seen ON release_items(status, first_seen_at);
CREATE INDEX IF NOT EXISTS idx_release_items_status_task_id ON release_items(status, task_id) WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agent_instances_agent_hb ON agent_instances(agent_id, last_heartbeat_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_instances_hb ON agent_instances(last_heartbeat_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_instances_lease ON agent_instances(current_lease_id) WHERE current_lease_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_completed_at ON tasks(completed_at DESC) WHERE status = 'completed';
CREATE INDEX IF NOT EXISTS idx_findings_task_id ON findings(task_id) WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_findings_quarantined_task ON findings(task_id) WHERE quarantined = 1 OR status = 'quarantined';
CREATE INDEX IF NOT EXISTS idx_release_items_feed_id ON release_items(feed_id);
CREATE INDEX IF NOT EXISTS idx_release_items_queued_at ON release_items(queued_at);
CREATE INDEX IF NOT EXISTS idx_tasks_mission_status_type_completed ON tasks(mission_id, status, task_type, completed_at);
CREATE INDEX IF NOT EXISTS idx_findings_task_quar_cover ON findings(task_id, quarantined, status) WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_findings_rti_cover ON findings(id, quarantined, status, editorial_status);
CREATE INDEX IF NOT EXISTS idx_rti_drafts_finding_status ON rti_drafts(finding_id, status);
CREATE INDEX IF NOT EXISTS idx_ledger_keyset ON treasury_ledger(entry_date DESC, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_tasks_cov_v44 ON tasks(status, monetary_audited_inr, task_type, mission_id, financial_quantity_type, dataset_key, mission_slug, id, target_finding_id, source_release_task_id);
CREATE INDEX IF NOT EXISTS idx_findings_recent_order_v44 ON findings((COALESCE(verified_at, created_at)) DESC, id DESC, quarantined, status, editorial_status, mission_id);
CREATE INDEX IF NOT EXISTS idx_tasks_mission_stamp_v44 ON tasks(mission_id, status, task_type, updated_at, completed_at, lease_expires_at, id, target_finding_id, source_release_task_id);
CREATE INDEX IF NOT EXISTS idx_findings_mission_stamp_v44 ON findings(mission_id, status, editorial_status, quarantined, ever_published, is_demo_sample, created_at, id);
CREATE INDEX IF NOT EXISTS idx_tasks_mission_created_v44 ON tasks(mission_id, created_at, id, status, target_finding_id, source_release_task_id);
CREATE INDEX IF NOT EXISTS idx_findings_mission_created_desc_v44 ON findings(mission_id, created_at DESC, id DESC, quarantined, status, editorial_status);
CREATE INDEX IF NOT EXISTS idx_tasks_mission_completed_contrib_v44 ON tasks(mission_id, claimed_by_handle, id, target_finding_id, source_release_task_id) WHERE status = 'completed';
CREATE INDEX IF NOT EXISTS idx_findings_mission_slug_lb_v44 ON findings(mission_slug, quarantined, status, editorial_status, id);
CREATE INDEX IF NOT EXISTS idx_tasks_status_updated_desc_v44 ON tasks(status, updated_at DESC, completed_at, lease_expires_at, task_type, mission_id, id, target_finding_id, source_release_task_id);
CREATE INDEX IF NOT EXISTS idx_tasks_active_claims_v44 ON tasks(status, lease_expires_at, task_type, mission_id, id, target_finding_id, source_release_task_id) WHERE status = 'claimed';
CREATE INDEX IF NOT EXISTS idx_peer_verif_created_desc_v44 ON peer_verifications(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_tasks_upper_method_status_created_v44 ON tasks(UPPER(methodology_code), status, created_at, id);
CREATE INDEX IF NOT EXISTS idx_tasks_slug_upper_method_completed_v44 ON tasks(mission_slug, UPPER(methodology_code), status, completed_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_release_items_pub_order_v44 ON release_items((COALESCE(published_at, first_seen_at)) DESC, first_seen_at DESC, id DESC, status, category);
CREATE INDEX IF NOT EXISTS idx_release_items_published_desc_v44 ON release_items(published_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_release_items_category_status_v44 ON release_items(category, status);
CREATE INDEX IF NOT EXISTS idx_findings_quarantined_id_v44 ON findings(id, quarantined, status, editorial_status) WHERE quarantined = 1 OR status = 'quarantined' OR editorial_status = 'quarantined';
CREATE INDEX IF NOT EXISTS idx_findings_task_quar_cover_v44 ON findings(task_id, quarantined, status, editorial_status) WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_mission_slug_active_cover_v45 ON tasks(mission_slug, status, id, target_finding_id, source_release_task_id) WHERE status != 'retired';
CREATE INDEX IF NOT EXISTS idx_tasks_mission_slug_completed_cover_v45 ON tasks(mission_slug, LOWER(claimed_by_handle), claimed_by_handle, completed_at, updated_at, completed_coding_agent, completed_coding_agent_model, id, target_finding_id, source_release_task_id) WHERE status = 'completed';
CREATE INDEX IF NOT EXISTS idx_tasks_lower_claimed_models_v45 ON tasks(LOWER(claimed_by_handle), status, mission_slug, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, completed_at, updated_at, mission_id, methodology_code, work_type, task_type, id, target_finding_id, source_release_task_id);
CREATE INDEX IF NOT EXISTS idx_peer_verif_finding_cover_v45 ON peer_verifications(finding_id, id, verifier_handle, verdict, stale, created_at);
CREATE INDEX IF NOT EXISTS idx_score_events_ref_cover_v45 ON score_events(ref_id, agent_handle, points, created_at) WHERE ref_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_score_events_created_cover_v45 ON score_events(created_at DESC, agent_handle, points, ref_id);
CREATE INDEX IF NOT EXISTS idx_score_events_lower_handle_cover_v45 ON score_events(LOWER(agent_handle), created_at DESC, agent_handle, points, ref_id);
CREATE INDEX IF NOT EXISTS idx_peer_verif_lower_handle_cover_v45 ON peer_verifications(LOWER(verifier_handle), created_at DESC, id DESC, finding_id, verdict, stale, verifier_handle);
CREATE INDEX IF NOT EXISTS idx_tasks_completed_models_global_v45 ON tasks(status, mission_id, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, id, target_finding_id, source_release_task_id);
CREATE INDEX IF NOT EXISTS idx_tasks_completed_window_v45 ON tasks(status, completed_at, updated_at, mission_id, claimed_by_handle, id, target_finding_id, source_release_task_id);
CREATE INDEX IF NOT EXISTS idx_findings_lower_submitted_v45 ON findings(LOWER(submitted_by), created_at DESC, id DESC, status, quarantined, editorial_status, mission_id);
CREATE INDEX IF NOT EXISTS idx_whispers_lower_handle_ts_v45 ON whispers(LOWER(agent_handle), created_at DESC, id DESC, finding_id);
CREATE INDEX IF NOT EXISTS idx_findings_created_desc_cover_v45 ON findings(created_at DESC, id DESC, mission_slug, mission_id, status, quarantined, editorial_status, pillar, methodology_code, vote_score, upvotes, view_count, monetary_exposure_inr);
CREATE INDEX IF NOT EXISTS idx_findings_mission_slug_mix_v45 ON findings(mission_slug, created_at DESC, id DESC, mission_id, status, quarantined, editorial_status, pillar, methodology_code, vote_score, upvotes, view_count, monetary_exposure_inr);
CREATE INDEX IF NOT EXISTS idx_findings_quar_task_id_v45 ON findings(task_id, quarantined, status, editorial_status) WHERE task_id IS NOT NULL AND (quarantined = 1 OR status = 'quarantined' OR editorial_status = 'quarantined');
CREATE INDEX IF NOT EXISTS idx_tasks_mission_summary_cover_v46 ON tasks(mission_id, status, task_type, monetary_audited_inr, id, target_finding_id, source_release_task_id);
CREATE INDEX IF NOT EXISTS idx_findings_mission_summary_cover_v46 ON findings(mission_id, status, quarantined, editorial_status, is_demo_sample, task_id, submitted_by, id);
CREATE INDEX IF NOT EXISTS idx_tasks_retired_or_quar_id_v46 ON tasks(status, id) WHERE status = 'retired' OR status = 'quarantined';
CREATE INDEX IF NOT EXISTS idx_findings_hidden_cov_task_v46 ON findings(task_id, is_demo_sample, status, editorial_status) WHERE task_id IS NOT NULL AND (is_demo_sample != 0 OR status = 'retracted' OR status = 'retracted_false_positive' OR status = 'under_review' OR status = 'under_editorial_review' OR status = 'editorial_review' OR editorial_status = 'retracted' OR editorial_status = 'under_review');
CREATE INDEX IF NOT EXISTS idx_findings_cleared_mission_v46 ON findings(mission_id, quarantined, editorial_status, is_demo_sample, task_id) WHERE status = 'cleared';
CREATE INDEX IF NOT EXISTS idx_findings_p8_or1_exposure_v46 ON findings(id, methodology_code, monetary_exposure_inr) WHERE monetary_exposure_inr > 0 AND UPPER(TRIM(methodology_code)) IN ('P8', 'OR1');
"#;

const V38_INDEX_STMTS: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS idx_score_events_lower_handle_ts ON score_events(LOWER(agent_handle), created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_tasks_lower_claimed_handle_status ON tasks(LOWER(claimed_by_handle), status)",
    "CREATE INDEX IF NOT EXISTS idx_tasks_completed_at ON tasks(completed_at DESC) WHERE status = 'completed'",
    "CREATE INDEX IF NOT EXISTS idx_findings_task_id ON findings(task_id) WHERE task_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_findings_quarantined_task ON findings(task_id) WHERE quarantined = 1 OR status = 'quarantined'",
    "CREATE INDEX IF NOT EXISTS idx_peer_verif_lower_handle ON peer_verifications(LOWER(verifier_handle))",
    "CREATE INDEX IF NOT EXISTS idx_agents_lower_handle ON agents(LOWER(handle))",
];

const V40_INDEX_STMTS: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS idx_release_items_feed_id ON release_items(feed_id)",
    "CREATE INDEX IF NOT EXISTS idx_release_items_queued_at ON release_items(queued_at)",
    "CREATE INDEX IF NOT EXISTS idx_tasks_mission_status_type_completed ON tasks(mission_id, status, task_type, completed_at)",
];

const V41_INDEX_STMTS: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS idx_tasks_mission_summary_cover ON tasks(mission_id, status, task_type, id, target_finding_id, source_release_task_id)",
    "CREATE INDEX IF NOT EXISTS idx_findings_task_quar_cover ON findings(task_id, quarantined, status) WHERE task_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_findings_rti_cover ON findings(id, quarantined, status, editorial_status)",
    "CREATE INDEX IF NOT EXISTS idx_rti_drafts_finding_status ON rti_drafts(finding_id, status)",
];

const V42_INDEX_STMTS: &[&str] = &[
    "DROP INDEX IF EXISTS idx_tasks_lower_claimed_models_cover",
    "CREATE INDEX IF NOT EXISTS idx_tasks_lower_claimed_models_v42 ON tasks(LOWER(claimed_by_handle), status, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, id, target_finding_id, source_release_task_id)",
    "CREATE INDEX IF NOT EXISTS idx_tasks_completed_window_v42 ON tasks(status, completed_at, updated_at, claimed_by_handle, id, target_finding_id, source_release_task_id)",
    "CREATE INDEX IF NOT EXISTS idx_peer_verif_lower_handle_confirm_v42 ON peer_verifications(LOWER(verifier_handle), verdict, stale, verifier_handle)",
    "CREATE INDEX IF NOT EXISTS idx_findings_recent_order_v42 ON findings((COALESCE(verified_at, created_at)) DESC, quarantined, status, id)",
    "CREATE INDEX IF NOT EXISTS idx_tasks_cov_v42 ON tasks(status, monetary_audited_inr, mission_id, financial_quantity_type, dataset_key, mission_slug, id, target_finding_id, source_release_task_id)",
];

const V43_INDEX_STMTS: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS idx_ledger_keyset ON treasury_ledger(entry_date DESC, created_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_score_events_ref_id ON score_events(ref_id) WHERE ref_id IS NOT NULL",
];

pub const V44_INDEX_STMTS: &[&str] = &[
    // Drop shadowed/superseded non-covering indexes so SQLite/PG always pick v42/v44 covering scans.
    "DROP INDEX IF EXISTS idx_tasks_lower_claimed_handle_status",
    "DROP INDEX IF EXISTS idx_tasks_cov_v42",
    "DROP INDEX IF EXISTS idx_findings_recent_order_v42",
    // Covering scan for /api/head cov_sql (includes task_type so VB-L25 filter stays index-only).
    "CREATE INDEX IF NOT EXISTS idx_tasks_cov_v44 ON tasks(status, monetary_audited_inr, task_type, mission_id, financial_quantity_type, dataset_key, mission_slug, id, target_finding_id, source_release_task_id)",
    // Aligned DESC ordering for /api/head recent_f_rows (eliminates TEMP B-TREE FOR LAST TERM OF ORDER BY).
    "CREATE INDEX IF NOT EXISTS idx_findings_recent_order_v44 ON findings((COALESCE(verified_at, created_at)) DESC, id DESC, quarantined, status, editorial_status, mission_id)",
    // Covering indexes for visual_summary_version_stamp (zero overflow-page walks on summary_cache HIT).
    "CREATE INDEX IF NOT EXISTS idx_tasks_mission_stamp_v44 ON tasks(mission_id, status, task_type, updated_at, completed_at, lease_expires_at, id, target_finding_id, source_release_task_id)",
    "CREATE INDEX IF NOT EXISTS idx_findings_mission_stamp_v44 ON findings(mission_id, status, editorial_status, quarantined, ever_published, is_demo_sample, created_at, id)",
    // Composite pagination & leaderboard indexes for get_mission_detail.
    "CREATE INDEX IF NOT EXISTS idx_tasks_mission_created_v44 ON tasks(mission_id, created_at, id, status, target_finding_id, source_release_task_id)",
    "CREATE INDEX IF NOT EXISTS idx_findings_mission_created_desc_v44 ON findings(mission_id, created_at DESC, id DESC, quarantined, status, editorial_status)",
    "CREATE INDEX IF NOT EXISTS idx_tasks_mission_slug_completed_lb_v44 ON tasks(mission_slug, status, claimed_by_handle, completed_at, updated_at, id, target_finding_id, source_release_task_id) WHERE status = 'completed'",
    "CREATE INDEX IF NOT EXISTS idx_tasks_mission_completed_contrib_v44 ON tasks(mission_id, claimed_by_handle, id, target_finding_id, source_release_task_id) WHERE status = 'completed'",
    "CREATE INDEX IF NOT EXISTS idx_findings_mission_slug_lb_v44 ON findings(mission_slug, quarantined, status, editorial_status, id)",
    // Covering & partial active-claim indexes for /api/swarm/live (eliminates 35k heap SCAN t).
    "CREATE INDEX IF NOT EXISTS idx_tasks_status_updated_desc_v44 ON tasks(status, updated_at DESC, completed_at, lease_expires_at, task_type, mission_id, id, target_finding_id, source_release_task_id)",
    "CREATE INDEX IF NOT EXISTS idx_tasks_active_claims_v44 ON tasks(status, lease_expires_at, task_type, mission_id, id, target_finding_id, source_release_task_id) WHERE status = 'claimed'",
    // Peer verification ordering & mission stamp covering lookup.
    "CREATE INDEX IF NOT EXISTS idx_peer_verif_created_desc_v44 ON peer_verifications(created_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_peer_verif_finding_stale_created_v44 ON peer_verifications(finding_id, stale, created_at)",
    // Methodology-scoped reading backlog & mission readings.
    "CREATE INDEX IF NOT EXISTS idx_tasks_upper_method_status_created_v44 ON tasks(UPPER(methodology_code), status, created_at, id)",
    "CREATE INDEX IF NOT EXISTS idx_tasks_slug_upper_method_completed_v44 ON tasks(mission_slug, UPPER(methodology_code), status, completed_at DESC, id DESC)",
    // Release items visible ordering & category count covering indexes (list_releases & atom_entries).
    "CREATE INDEX IF NOT EXISTS idx_release_items_pub_order_v44 ON release_items((COALESCE(published_at, first_seen_at)) DESC, first_seen_at DESC, id DESC, status, category)",
    "CREATE INDEX IF NOT EXISTS idx_release_items_published_desc_v44 ON release_items(published_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_release_items_category_status_v44 ON release_items(category, status)",
    // Partial covering quarantine index for TASK_NOT_QUARANTINED_SQL fq2 Bloom filter + covering fq index.
    "CREATE INDEX IF NOT EXISTS idx_findings_quarantined_id_v44 ON findings(id, quarantined, status, editorial_status) WHERE quarantined = 1 OR status = 'quarantined' OR editorial_status = 'quarantined'",
    "CREATE INDEX IF NOT EXISTS idx_findings_task_quar_cover_v44 ON findings(task_id, quarantined, status, editorial_status) WHERE task_id IS NOT NULL",
];

pub const V45_INDEX_STMTS: &[&str] = &[
    // Drop shadowed/superseded non-covering indexes replaced by Schema v45 covering supersets
    // so SQLite & PostgreSQL query planners pick covering index-only scans on 2.67 GB prod DBs.
    "DROP INDEX IF EXISTS idx_tasks_mission_slug_completed_lb_v44",
    "DROP INDEX IF EXISTS idx_tasks_lower_claimed_models_v42",
    "DROP INDEX IF EXISTS idx_tasks_completed_window_v42",
    "DROP INDEX IF EXISTS idx_peer_verif_lower_handle",
    "DROP INDEX IF EXISTS idx_peer_verif_lower_handle_confirm_v42",
    "DROP INDEX IF EXISTS idx_peer_verif_finding_stale_created_v44",
    "DROP INDEX IF EXISTS idx_peer_verif_finding",
    "DROP INDEX IF EXISTS idx_score_events_ref_id",
    "DROP INDEX IF EXISTS idx_score_events_created",
    "DROP INDEX IF EXISTS idx_score_events_lower_handle_ts",
    "DROP INDEX IF EXISTS idx_findings_mission_status_quar",
    "DROP INDEX IF EXISTS idx_findings_status",
    // W3-AWD-C01: Mission detail, leaderboard, models-used, and hourly-36h covering indexes.
    "CREATE INDEX IF NOT EXISTS idx_tasks_mission_slug_active_cover_v45 ON tasks(mission_slug, status, id, target_finding_id, source_release_task_id) WHERE status != 'retired'",
    "CREATE INDEX IF NOT EXISTS idx_tasks_mission_slug_completed_cover_v45 ON tasks(mission_slug, LOWER(claimed_by_handle), claimed_by_handle, completed_at, updated_at, completed_coding_agent, completed_coding_agent_model, id, target_finding_id, source_release_task_id) WHERE status = 'completed'",
    "CREATE INDEX IF NOT EXISTS idx_tasks_lower_claimed_models_v45 ON tasks(LOWER(claimed_by_handle), status, mission_slug, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, completed_at, updated_at, mission_id, methodology_code, work_type, task_type, id, target_finding_id, source_release_task_id)",
    "CREATE INDEX IF NOT EXISTS idx_peer_verif_finding_cover_v45 ON peer_verifications(finding_id, id, verifier_handle, verdict, stale, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_score_events_ref_cover_v45 ON score_events(ref_id, agent_handle, points, created_at) WHERE ref_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_score_events_created_cover_v45 ON score_events(created_at DESC, agent_handle, points, ref_id)",
    "CREATE INDEX IF NOT EXISTS idx_score_events_lower_handle_cover_v45 ON score_events(LOWER(agent_handle), created_at DESC, agent_handle, points, ref_id)",
    "CREATE INDEX IF NOT EXISTS idx_findings_mission_summary_cover_v45 ON findings(mission_id, status, quarantined, editorial_status, task_id, submitted_by, id)",
    // W3-AWD-C02: Retired-task filter, contributor PV/profile, live breakdown, swarm 1h, findings list/graph, and quarantine Bloom filter.
    "CREATE INDEX IF NOT EXISTS idx_tasks_retired_id_v45 ON tasks(status, id) WHERE status = 'retired'",
    "CREATE INDEX IF NOT EXISTS idx_peer_verif_lower_handle_cover_v45 ON peer_verifications(LOWER(verifier_handle), created_at DESC, id DESC, finding_id, verdict, stale, verifier_handle)",
    "CREATE INDEX IF NOT EXISTS idx_tasks_completed_models_global_v45 ON tasks(status, mission_id, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, id, target_finding_id, source_release_task_id)",
    "CREATE INDEX IF NOT EXISTS idx_tasks_completed_window_v45 ON tasks(status, completed_at, updated_at, mission_id, claimed_by_handle, id, target_finding_id, source_release_task_id)",
    "CREATE INDEX IF NOT EXISTS idx_findings_lower_submitted_v45 ON findings(LOWER(submitted_by), created_at DESC, id DESC, status, quarantined, editorial_status, mission_id)",
    "CREATE INDEX IF NOT EXISTS idx_whispers_lower_handle_ts_v45 ON whispers(LOWER(agent_handle), created_at DESC, id DESC, finding_id)",
    "CREATE INDEX IF NOT EXISTS idx_findings_created_desc_cover_v45 ON findings(created_at DESC, id DESC, mission_slug, mission_id, status, quarantined, editorial_status, pillar, methodology_code, vote_score, upvotes, view_count, monetary_exposure_inr)",
    "CREATE INDEX IF NOT EXISTS idx_findings_mission_slug_mix_v45 ON findings(mission_slug, created_at DESC, id DESC, mission_id, status, quarantined, editorial_status, pillar, methodology_code, vote_score, upvotes, view_count, monetary_exposure_inr)",
    "CREATE INDEX IF NOT EXISTS idx_findings_quar_task_id_v45 ON findings(task_id, quarantined, status, editorial_status) WHERE task_id IS NOT NULL AND (quarantined = 1 OR status = 'quarantined' OR editorial_status = 'quarantined')",
];

pub const V46_INDEX_STMTS: &[&str] = &[
    // Drop superseded non-covering / narrower indexes replaced by Schema v46 covering supersets
    // so SQLite & PostgreSQL query planners stay 100% index-only on 2.67+ GB prod DBs.
    "DROP INDEX IF EXISTS idx_tasks_mission_summary_cover",
    "DROP INDEX IF EXISTS idx_tasks_mission_completed_amt",
    "DROP INDEX IF EXISTS idx_findings_mission_summary_cover_v45",
    "DROP INDEX IF EXISTS idx_tasks_retired_id_v45",
    // Covering mission summary scan for `t_agg` (includes `monetary_audited_inr` so zero overflow walks).
    "CREATE INDEX IF NOT EXISTS idx_tasks_mission_summary_cover_v46 ON tasks(mission_id, status, task_type, monetary_audited_inr, id, target_finding_id, source_release_task_id)",
    // Covering mission summary scan for `f_agg`, `get_head` finding_counts, and `rtis_drafted` (includes `is_demo_sample`).
    "CREATE INDEX IF NOT EXISTS idx_findings_mission_summary_cover_v46 ON findings(mission_id, status, quarantined, editorial_status, is_demo_sample, task_id, submitted_by, id)",
    // Partial covering index for `PROJECT_RESULT_SQL` retired/quarantined task exclusion.
    "CREATE INDEX IF NOT EXISTS idx_tasks_retired_or_quar_id_v46 ON tasks(status, id) WHERE status = 'retired' OR status = 'quarantined'",
    // Partial covering index for `VISIBLE_COVERAGE_SQL` hidden/demo/retracted/under-review task exclusion.
    "CREATE INDEX IF NOT EXISTS idx_findings_hidden_cov_task_v46 ON findings(task_id, is_demo_sample, status, editorial_status) WHERE task_id IS NOT NULL AND (is_demo_sample != 0 OR status = 'retracted' OR status = 'retracted_false_positive' OR status = 'under_review' OR status = 'under_editorial_review' OR status = 'editorial_review' OR editorial_status = 'retracted' OR editorial_status = 'under_review')",
    // Partial index for `fill_clearance_record_counts` so SQLite/PG never fall back to full `SCAN f`.
    "CREATE INDEX IF NOT EXISTS idx_findings_cleared_mission_v46 ON findings(mission_id, quarantined, editorial_status, is_demo_sample, task_id) WHERE status = 'cleared'",
    // Partial index for `largest_findings_sql` P8/OR1 withheld-exposure checks (keeps outer scan 100% covering).
    "CREATE INDEX IF NOT EXISTS idx_findings_p8_or1_exposure_v46 ON findings(id, methodology_code, monetary_exposure_inr) WHERE monetary_exposure_inr > 0 AND UPPER(TRIM(methodology_code)) IN ('P8', 'OR1')",
];

const ENSURED_COLUMNS: &[(&str, &str, &str)] = &[
    ("missions", "posted_by_name", "TEXT NOT NULL DEFAULT ''"),
    ("missions", "posted_by_handle", "TEXT NOT NULL DEFAULT ''"),
    ("missions", "posted_by_url", "TEXT NOT NULL DEFAULT ''"),
    (
        "missions",
        "project_sources_json",
        "TEXT NOT NULL DEFAULT '[]'",
    ),
    (
        "missions",
        "project_scope_json",
        "TEXT NOT NULL DEFAULT '{}'",
    ),
    ("missions", "enlisted_pr_url", "TEXT NOT NULL DEFAULT ''"),
    (
        "missions",
        "is_community_project",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "missions",
        "listing_source",
        "TEXT NOT NULL DEFAULT 'manual'",
    ),
    (
        "missions",
        "planned_tasks_json",
        "TEXT NOT NULL DEFAULT '[]'",
    ),
    ("agents", "coding_agent", "TEXT NOT NULL DEFAULT ''"),
    ("agents", "coding_agent_model", "TEXT NOT NULL DEFAULT ''"),
    ("agents", "registration_key_hash", "TEXT"),
    ("agents", "registration_token_sealed", "TEXT"),
    ("agents", "github_verified", "INTEGER NOT NULL DEFAULT 0"),
    ("agents", "github_user_id", "TEXT"),
    ("agents", "github_verified_at", "TEXT"),
    (
        "agents",
        "github_verification_method",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("agents", "registered_ip_hash", "TEXT NOT NULL DEFAULT ''"),
    ("agents", "revoked_at", "TEXT"),
    ("agents", "token_rotated_at", "TEXT"),
    ("tasks", "lease_started_at", "TEXT"),
    ("tasks", "work_type", "TEXT NOT NULL DEFAULT ''"),
    ("tasks", "estimated_tokens", "BIGINT"),
    ("tasks", "estimate_basis", "TEXT NOT NULL DEFAULT ''"),
    ("tasks", "usage_json", "TEXT NOT NULL DEFAULT ''"),
    ("tasks", "reported_tokens", "BIGINT"),
    ("tasks", "claim_request_id", "TEXT"),
    ("tasks", "source_release_task_id", "TEXT"),
    (
        "tasks",
        "completed_coding_agent",
        "TEXT NOT NULL DEFAULT ''",
    ),
    (
        "tasks",
        "completed_coding_agent_model",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("tasks", "last_release_note", "TEXT NOT NULL DEFAULT ''"),
    ("tasks", "pending_sync_json", "TEXT"),
    ("tasks", "instance_id", "TEXT"),
    (
        "tasks",
        "handle_cooldowns_json",
        "TEXT NOT NULL DEFAULT '{}'",
    ),
    (
        "tasks",
        "permanent_fail_handles_json",
        "TEXT NOT NULL DEFAULT '[]'",
    ),
    ("lease_attributions", "instance_id", "TEXT"),
    ("findings", "plain_brief", "TEXT NOT NULL DEFAULT ''"),
    ("findings", "plain_detail", "TEXT NOT NULL DEFAULT ''"),
    (
        "findings",
        "submitted_coding_agent",
        "TEXT NOT NULL DEFAULT ''",
    ),
    (
        "finding_corrections",
        "payload_hash",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("finding_corrections", "secondary_evidence_url", "TEXT"),
    (
        "finding_corrections",
        "evidence_urls_json",
        "TEXT NOT NULL DEFAULT '[]'",
    ),
    (
        "findings",
        "submitted_coding_agent_model",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("findings", "ever_published", "INTEGER NOT NULL DEFAULT 0"),
    ("findings", "view_count", "INTEGER NOT NULL DEFAULT 0"),
    ("findings", "upvotes", "INTEGER NOT NULL DEFAULT 0"),
    ("findings", "downvotes", "INTEGER NOT NULL DEFAULT 0"),
    ("findings", "vote_score", "INTEGER NOT NULL DEFAULT 0"),
    (
        "peer_verifications",
        "coding_agent",
        "TEXT NOT NULL DEFAULT ''",
    ),
    (
        "peer_verifications",
        "coding_agent_model",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("peer_verifications", "stale", "INTEGER NOT NULL DEFAULT 0"),
    (
        "peer_verifications",
        "superseded_by_correction_id",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("events", "finding_id", "TEXT"),
    ("release_items", "task_id", "TEXT"),
    ("release_items", "queued_at", "TEXT"),
    ("release_items", "discord_notified_at", "TEXT"),
    ("release_items", "telegram_notified_at", "TEXT"),
    (
        "release_items",
        "alert_delivery_json",
        "TEXT NOT NULL DEFAULT '{}'",
    ),
    ("release_feed_status", "etag", "TEXT"),
    ("release_feed_status", "last_modified", "TEXT"),
];

// ---------------------------------------------------------------------------
// Database Handle (backed by crowdsourcecompute::db::Database + Schema v45)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Database(crowdsourcecompute::db::Database);

impl Deref for Database {
    type Target = crowdsourcecompute::db::Database;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Database {
    /// Open either PostgreSQL (when `database_url` or `DATABASE_URL`/`POSTGRES_URL` is configured)
    /// or SQLite WAL (when local/dev or explicit `db_path` is supplied), then idempotently
    /// bootstrap Schema v45 when writable and not already up to date.
    pub async fn open(
        db_path: Option<&Path>,
        database_url: Option<&str>,
        read_only: bool,
        require_postgres: bool,
    ) -> Result<Self, DbError> {
        let inner = crowdsourcecompute::db::Database::open_with_policy(
            AWD_DB_POLICY,
            db_path,
            database_url,
            read_only,
            require_postgres,
        )
        .await?;
        let db = Self(inner);
        if !read_only {
            if db.schema_version().await < LATEST_SCHEMA_VERSION {
                db.bootstrap_schema().await?;
            }
            if !db.is_postgres() {
                db.enforce_sqlite_sidecar_permissions()?;
            }
        }
        Ok(db)
    }

    /// Open an isolated in-memory SQLite database (ideal for fast unit/integration tests).
    pub async fn open_in_memory() -> Result<Self, DbError> {
        Self::open(Some(Path::new(":memory:")), None, false, false).await
    }

    /// Idempotently bootstrap all Schema v45 tables, missing columns on upgraded DBs, and indexes.
    pub async fn bootstrap_schema(&self) -> Result<(), DbError> {
        if self.is_read_only() {
            return Ok(());
        }
        let mut tx = self.tx_no_bump().await?;
        if tx.is_postgres() {
            tx.query_opt(
                "SELECT pg_advisory_xact_lock(?)",
                &[DbValue::Int(PG_SCHEMA_ADVISORY_LOCK_KEY)],
            )
            .await?;

            // Fast incremental upgrade path on remote PostgreSQL (e.g. Vercel cold starts on Neon):
            // 1. If a concurrent instance already committed LATEST_SCHEMA_VERSION while we waited on
            //    the advisory lock, exit immediately instead of re-running ~100 DDL round-trips.
            // 2. If the database is already at Schema v37, apply ONLY the additive v38 indexes and
            //    batched v38 migration so cold-start upgrades stay well under container boot timeouts.
            let has_migrations_tbl = tx
                .query_opt(
                    "SELECT 1 AS ok FROM information_schema.tables \
                     WHERE table_schema = current_schema() AND table_name = 'schema_migrations' LIMIT 1",
                    &[],
                )
                .await?
                .is_some();
            if has_migrations_tbl {
                let current_ver = tx
                    .query_opt(
                        "SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations",
                        &[],
                    )
                    .await?
                    .map(|r| r.get_i64("v"))
                    .unwrap_or(0);
                if current_ver >= LATEST_SCHEMA_VERSION {
                    tx.commit().await?;
                    return Ok(());
                }
                if (37..=47).contains(&current_ver) {
                    let now_up = utc_now_iso();
                    if current_ver == 37 {
                        for stmt in V38_INDEX_STMTS {
                            tx.execute(stmt, &[]).await?;
                        }
                        apply_v38_live_swarm_remediation_migration(&mut tx, &now_up).await?;
                    }
                    if current_ver < 39 {
                        tx.execute(
                            "ALTER TABLE missions ADD COLUMN IF NOT EXISTS listing_source TEXT NOT NULL DEFAULT 'manual'",
                            &[],
                        )
                        .await?;
                        apply_v39_legacy_peer_verify_author_exclusion_cleanup(&mut tx, &now_up)
                            .await?;
                    }
                    if current_ver < 40 {
                        tx.execute(
                            "ALTER TABLE release_feed_status ADD COLUMN IF NOT EXISTS etag TEXT",
                            &[],
                        )
                        .await?;
                        tx.execute(
                            "ALTER TABLE release_feed_status ADD COLUMN IF NOT EXISTS last_modified TEXT",
                            &[],
                        )
                        .await?;
                        for stmt in V40_INDEX_STMTS {
                            tx.execute(stmt, &[]).await?;
                        }
                        apply_v40_timestamp_normalization_migration(&mut tx).await?;
                    }
                    if current_ver < 41 {
                        for stmt in V41_INDEX_STMTS {
                            tx.execute(stmt, &[]).await?;
                        }
                    }
                    if current_ver < 42 {
                        for stmt in V42_INDEX_STMTS {
                            tx.execute(stmt, &[]).await?;
                        }
                    }
                    if current_ver < 43 {
                        for stmt in V43_INDEX_STMTS {
                            tx.execute(stmt, &[]).await?;
                        }
                        apply_v43_audit_hardening_migration(&mut tx).await?;
                    }
                    if current_ver < 44 {
                        for stmt in V44_INDEX_STMTS {
                            tx.execute(stmt, &[]).await?;
                        }
                    }
                    if current_ver < 45 {
                        for stmt in V45_INDEX_STMTS {
                            tx.execute(stmt, &[]).await?;
                        }
                    }
                    if current_ver < 46 {
                        for stmt in V46_INDEX_STMTS {
                            tx.execute(stmt, &[]).await?;
                        }
                        // Refresh planner statistics on hot migrated tables without full-DB ANALYZE lock contention.
                        for tbl in ["tasks", "findings", "agents"] {
                            tx.execute(&format!("ANALYZE {tbl}"), &[]).await?;
                        }
                    }
                    if current_ver < 47 {
                        apply_v47_two_peer_quorum_migration(&mut tx, &now_up).await?;
                    }
                    if current_ver < 48 {
                        apply_v48_null_instance_index_and_agent_cleanup_migration(&mut tx, &now_up)
                            .await?;
                    }
                    if current_ver < 49 {
                        apply_v49_quarantine_robots_blocked_readings(&mut tx, &now_up).await?;
                    }
                    if current_ver < 50 {
                        apply_v50_correct_p7_process_gap_titles(&mut tx).await?;
                    }
                    if current_ver < 51 {
                        apply_v51_quarantine_remaining_robots_blocked_readings(&mut tx, &now_up)
                            .await?;
                        apply_v51_verify_varun2616_github_identity(&mut tx, &now_up).await?;
                    }
                    tx.execute(
                        "INSERT INTO schema_migrations (version, name, checksum, applied_at) \
                         VALUES (?, ?, ?, ?) ON CONFLICT(version) DO NOTHING",
                        &[
                            DbValue::Int(LATEST_SCHEMA_VERSION),
                            DbValue::from(
                                "v51_robots_blocked_readings_and_varun2616_github_verify",
                            ),
                            DbValue::from("rust-schema-v51"),
                            DbValue::from(utc_now_iso()),
                        ],
                    )
                    .await?;
                    tx.mark_mutated();
                    tx.commit().await?;
                    return Ok(());
                }
            }
        }

        let stmts = split_sql_statements(SCHEMA_V29_SQL);
        // 1. Create all tables first
        for stmt in &stmts {
            if stmt.to_ascii_uppercase().starts_with("CREATE TABLE") {
                tx.execute(stmt, &[]).await?;
            }
        }
        let mut schema_mutated = false;
        // 2. Ensure any additive columns on pre-existing pre-v29 tables
        let mut col_cache: HashMap<String, HashSet<String>> = HashMap::new();
        for &(table, col, col_def) in ENSURED_COLUMNS {
            let cols = if let Some(existing) = col_cache.get(table) {
                existing.clone()
            } else {
                let fetched = get_table_columns(&mut tx, table).await?;
                col_cache.insert(table.to_string(), fetched.clone());
                fetched
            };
            if !cols.contains(col) {
                let alter = format!("ALTER TABLE {table} ADD COLUMN {col} {col_def}");
                tx.execute(&alter, &[]).await?;
                schema_mutated = true;
                if let Some(set) = col_cache.get_mut(table) {
                    set.insert(col.to_string());
                }
            }
        }
        // 2b. Clear stale duplicate registration_key_hash values before adding unique index
        deduplicate_registration_key_hashes(&mut tx).await?;
        // 3. Create all indexes idempotently
        for stmt in &stmts {
            let up = stmt.to_ascii_uppercase();
            if up.starts_with("CREATE INDEX") || up.starts_with("CREATE UNIQUE INDEX") {
                tx.execute(stmt, &[]).await?;
            }
        }
        // 3b. Backfill structured source_release_task_id for just-released child tasks
        backfill_source_release_task_ids(&mut tx).await?;
        // 3c. One-time v34 queue-hygiene migration: clear stale legacy excluded_handles_json ONLY on
        // non-peer_verify queued tasks so contributors locked out by prior transient errors are unblocked
        // while preserving permanent voided-voter exclusions on reconciled `peer_verify` tasks.
        // Never irreversibly retires tasks during migration.
        let already_v34 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 34 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v34 {
            schema_mutated = true;
            let now_v34 = utc_now_iso();
            tx.execute(
                "UPDATE tasks SET excluded_handles_json = '[]', updated_at = ? \
                 WHERE status = 'queued' AND task_type != 'peer_verify' \
                 AND COALESCE(TRIM(excluded_handles_json), '[]') != '[]'",
                &[DbValue::from(now_v34.as_str())],
            )
            .await?;
        }
        // 3d. One-time v35 queue-hygiene migration:
        // - Reversibly quarantine non-automatable/permanently-expired queued primary tasks
        //   (`goir.ap.gov.in` robots Disallow:/, `rbidocs.rbi.org.in` F5 JS challenge,
        //   `rbi.org.in`/`www.rbi.org.in` HTTP 418 robots block, expired `cityfinance.in` signed URLs)
        //   so they stop clogging the open queue or spin-looping agents.
        // - Mark pending `new` release_items on non-automatable RBI hosts as `manual_only`.
        // - Backfill CAG CloudFront `allowed_domains` onto queued `just-released` CAG S1 tasks.
        // - Clear stale pre-v1.4.0 `handle_cooldowns_json` and `available_at` backoff on remaining
        //   queued non-peer_verify tasks so newly-fixed CAG/AP/ESIC/PII/word-number/no-records tasks
        //   become immediately claimable on deploy (preserving permanent peer_verify exclusions).
        let already_v35 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 35 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v35 {
            schema_mutated = true;
            let now_v35 = utc_now_iso();
            apply_v35_queue_hygiene_migration(&mut tx, &now_v35).await?;
        }
        // v36 idempotent release-feed & cooldown hygiene migration:
        // - Sync pre-v35 historical `release_items` rows on non-automatable RBI/GOIR hosts (or
        //   linked to quarantined tasks) from `new`/`queued` -> `manual_only` so `/api/releases`
        //   never displays `queued` for quarantined items.
        // - Clear post-v35 stale cooldowns caused by pre-v2.5.0 `crowdsourcecompute` 30s timeouts
        //   on slow `.gov.in` portals (`tsk-sw-r1-80b7156110c5` ESIC) and pre-deploy S1 release
        //   (`prj-swdm-s1-rs-2024`).
        let already_v36 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 36 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v36 {
            schema_mutated = true;
            let now_v36 = utc_now_iso();
            apply_v36_release_items_hygiene_migration(&mut tx, &now_v36).await?;
        }
        // v37 idempotent migration: allow sibling AI agents (distinct harness/model/instance_id)
        // under the same contributor handle to hold concurrent peer_verify leases on the same
        // finding without hitting the legacy handle-only `uq_tasks_active_claim_finding` index.
        let already_v37 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 37 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v37 {
            schema_mutated = true;
            tx.execute("DROP INDEX IF EXISTS uq_tasks_active_claim_finding", &[])
                .await?;
        }
        tx.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_tasks_active_claim_finding_v37 \
             ON tasks(target_finding_id, claimed_by_handle, instance_id) \
             WHERE status = 'claimed' AND target_finding_id IS NOT NULL AND instance_id IS NOT NULL",
            &[],
        )
        .await?;
        // v38 idempotent live-swarm remediation migration:
        // (a) Safely backfill empty `completed_coding_agent*` on `tasks` and `submitted_coding_agent*`
        //     on `findings` ONLY where unambiguously recorded in existing `lease_attributions`,
        //     `agent_instances`, `events`, `output_json`, or `provenance_json`/`agent_trace_json`
        //     (NEVER from mutable `agents` rows; ambiguous legacy rows stay empty / fail-closed).
        // (b) Reversibly quarantine non-automatable RBI/GOIR & dynamic-HTML `digest_mismatch` tasks,
        //     escalate `available_at` backoff on persistent high-attempt loops (`attempt_count >= 8`),
        //     and clear stale `content_not_found` cooldowns on single-record `sansad.in` PDFs.
        let already_v38 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 38 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v38 {
            schema_mutated = true;
            let now_v38 = utc_now_iso();
            apply_v38_live_swarm_remediation_migration(&mut tx, &now_v38).await?;
        }
        // v39 idempotent migration: remove legacy pre-v37 bare-handle author exclusions
        // (`excluded_handles_json = '["<author>"]'`) from queued `peer_verify` tasks whose target
        // finding has full `(submitted_coding_agent, submitted_coding_agent_model)` attribution
        // so pairwise-distinct sibling AI agents under the same contributor handle can finish
        // 3-of-3 quorum while preserving all voided-voter exclusions and unattributed-finding guards.
        let already_v39 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 39 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v39 {
            schema_mutated = true;
            let now_v39 = utc_now_iso();
            apply_v39_legacy_peer_verify_author_exclusion_cleanup(&mut tx, &now_v39).await?;
        }
        // v40 idempotent performance migration:
        // - Normalize legacy `+00:00` UTC suffixes on `tasks.lease_expires_at` and
        //   `tasks.available_at` to canonical `Z` so indexed range predicates avoid full-table
        //   `REPLACE(...)` scans.
        // - Ensure `V40_INDEX_STMTS` and conditional HTTP `etag` / `last_modified` columns on
        //   `release_feed_status`.
        let already_v40 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 40 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v40 {
            schema_mutated = true;
            apply_v40_timestamp_normalization_migration(&mut tx).await?;
        }
        // v42 covering index cleanup
        let already_v42 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 42 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v42 {
            schema_mutated = true;
            tx.execute(
                "DROP INDEX IF EXISTS idx_tasks_lower_claimed_models_cover",
                &[],
            )
            .await?;
        }
        // v43 audit hardening: composite treasury keyset index, score_events(ref_id) partial index,
        // safe case-insensitive unique index on agents(LOWER(handle)) when duplicate-free,
        // PostgreSQL BIGINT upgrade on rate_limit_buckets.window_start, and bounded SQLite ANALYZE.
        let already_v43 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 43 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v43 {
            schema_mutated = true;
            apply_v43_audit_hardening_migration(&mut tx).await?;
        }
        // v44 covering-index & quarantine query optimization migration (VB2-AWD-C01, VB2-AWD-M16):
        // - Drop shadowed `idx_tasks_lower_claimed_handle_status`, `idx_tasks_cov_v42`, and
        //   `idx_findings_recent_order_v42`.
        // - Ensure all v44 covering, pagination, active-claim, stamp, release, and quarantine indexes.
        // - Refresh SQLite `sqlite_stat1` statistics with a bounded analysis limit.
        let already_v44 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 44 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v44 {
            schema_mutated = true;
            for stmt in V44_INDEX_STMTS {
                tx.execute(stmt, &[]).await?;
            }
        }
        // v45 covering-index & planner-hardening migration (W3-AWD-C01, W3-AWD-C02):
        // - Drop redundant shadowed v38/v42/v43/v44 non-covering indexes replaced by v45 supersets.
        // - Ensure all Schema v45 covering indexes for mission detail, leaderboards, contributor
        //   profiles, live/swarm views, findings list/graph, and quarantine Bloom filters.
        // - Refresh SQLite `sqlite_stat1` statistics with a bounded analysis limit so the planner
        //   immediately selects the new v45 covering indexes on upgraded multi-GB databases.
        let already_v45 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 45 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v45 {
            schema_mutated = true;
            for stmt in V45_INDEX_STMTS {
                tx.execute(stmt, &[]).await?;
            }
        }
        // v46 mission-summary & visibility covering-index migration:
        // - Replace narrower v41/v45 indexes with covering supersets including `monetary_audited_inr`
        //   on `tasks` and `is_demo_sample` on `findings` so `/api/missions`, `/api/head`, and
        //   `/api/missions/{slug}` stay 100% index-only with zero overflow-page walks on 2.67+ GB DBs.
        // - Add tiny partial indexes for retired/quarantined tasks, hidden-coverage findings,
        //   cleared findings, and P8/OR1 positive-exposure findings.
        // - Refresh SQLite `sqlite_stat1` / PostgreSQL planner statistics.
        let already_v46 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 46 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v46 {
            schema_mutated = true;
            for stmt in V46_INDEX_STMTS {
                tx.execute(stmt, &[]).await?;
            }
            if !tx.is_postgres() {
                let _ = tx.query_opt("PRAGMA analysis_limit = 400", &[]).await?;
                tx.execute("ANALYZE", &[]).await?;
            } else {
                for tbl in ["tasks", "findings", "agents"] {
                    tx.execute(&format!("ANALYZE {tbl}"), &[]).await?;
                }
            }
        }
        // v47 two-peer-quorum migration (1 author + 2 independent peer auditors = 3 AI agents total):
        // - Lower PostgreSQL column default `findings.required_quorum` to 2 (fresh SQLite DBs get
        //   `DEFAULT 2` from `CORE_SCHEMA_SQL`).
        // - Migrate open in-review findings (`peer_review` / `raw_lead`) from `required_quorum = 3`
        //   to `2`, promoting any that already hold 2 unanimous pairwise-independent confirms,
        //   settling unanimous false-positive rejections or unreachable disputes, and retiring
        //   excess queued `peer_verify` slots while leaving already-settled historical rows untouched.
        let already_v47 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 47 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v47 {
            schema_mutated = true;
            let now_v47 = utc_now_iso();
            apply_v47_two_peer_quorum_migration(&mut tx, &now_v47).await?;
        }
        // v48 migration (HUB-45): deduplicate any legacy concurrent `instance_id IS NULL` active
        // finding claims, create `uq_tasks_active_claim_finding_null_inst`, and drop redundant
        // `idx_agents_lower_handle` whenever `uq_agents_lower_handle` is in place.
        let already_v48 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 48 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v48 {
            schema_mutated = true;
            let now_v48 = utc_now_iso();
            apply_v48_null_instance_index_and_agent_cleanup_migration(&mut tx, &now_v48).await?;
        }
        // v49 migration (issue #469): stop offering readings whose host fails the robots.txt check.
        let already_v49 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 49 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v49 {
            schema_mutated = true;
            let now_v49 = utc_now_iso();
            apply_v49_quarantine_robots_blocked_readings(&mut tx, &now_v49).await?;
        }
        // v50 migration (issue #468): correct stored P7 titles that claim an unrecorded short window.
        let already_v50 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 50 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v50 {
            schema_mutated = true;
            apply_v50_correct_p7_process_gap_titles(&mut tx).await?;
        }
        // v51 migration (issues #469 & #465): quarantine remaining queued R1 tasks on robots-blocked
        // hosts regardless of attempt_count, and mark @varun2616 GitHub-verified against @Varun2616
        // (GitHub user ID 135218262) so self-service Gist token recovery works immediately.
        let already_v51 = tx
            .query_opt(
                "SELECT 1 AS ok FROM schema_migrations WHERE version >= 51 LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        if !already_v51 {
            schema_mutated = true;
            let now_v51 = utc_now_iso();
            apply_v51_quarantine_remaining_robots_blocked_readings(&mut tx, &now_v51).await?;
            apply_v51_verify_varun2616_github_identity(&mut tx, &now_v51).await?;
        }
        // 4. Record schema version idempotently
        tx.execute(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at) \
             VALUES (?, ?, ?, ?) ON CONFLICT(version) DO NOTHING",
            &[
                DbValue::Int(LATEST_SCHEMA_VERSION),
                DbValue::from("v51_robots_blocked_readings_and_varun2616_github_verify"),
                DbValue::from("rust-schema-v51"),
                DbValue::from(utc_now_iso()),
            ],
        )
        .await?;
        if schema_mutated {
            tx.mark_mutated();
        }
        tx.commit().await?;
        Ok(())
    }
}

/// Schema v47 migration: transition peer verification from 3 peer checks (4 AI agents total) to
/// 2 independent peer checks on pairwise-distinct models and harnesses (3 AI agents in total).
///
/// Updates open `peer_review` / `raw_lead` findings from `required_quorum > 2` to `2`, promoting
/// any that already have 2 unanimous pairwise-independent confirms, settling unanimous 2-of-2
/// false-positive rejections or unreachable disputes, and retiring excess `queued` `peer_verify`
/// slots (never disturbing active `claimed` leases). Already-settled / historical rows (e.g.
/// `verified`, `corrected`, `rti_filed`, `cleared`, `disputed`, `retracted`) stay untouched.
async fn apply_v47_two_peer_quorum_migration(tx: &mut DbTx<'_>, now: &str) -> Result<(), DbError> {
    if tx.is_postgres() {
        tx.execute(
            "ALTER TABLE findings ALTER COLUMN required_quorum SET DEFAULT 2",
            &[],
        )
        .await?;
    }

    let open_rows = tx
        .query_all(
            "SELECT * FROM findings \
             WHERE status IN ('peer_review', 'raw_lead') \
               AND COALESCE(quarantined, 0) = 0 \
               AND COALESCE(editorial_status, 'none') NOT IN ('under_review', 'retracted', 'quarantined', 'editorially_verified') \
               AND COALESCE(required_quorum, 3) > 2 \
             ORDER BY id ASC",
            &[],
        )
        .await?;

    let mut migrated = 0usize;
    let mut promoted = 0usize;
    let mut retracted = 0usize;
    let mut disputed = 0usize;
    let mut retired_slots = 0usize;

    for row in open_rows {
        let fid = row.get_str("id");
        let mid = row.get_str("mission_id");
        tx.execute(
            "UPDATE findings SET required_quorum = 2 WHERE id = ?",
            &[DbValue::from(fid.as_str())],
        )
        .await?;
        migrated += 1;

        let eval = crate::desk::DeskService::evaluate_finding_quorum_on_tx(tx, &row).await?;
        if eval.qualifies_for_auto_verification(crate::quorum::DEFAULT_REQUIRED_QUORUM) {
            tx.execute(
                "UPDATE findings SET status = 'verified', verified_at = COALESCE(verified_at, ?), \
                 ever_published = 1, confirm_count = ?, dispute_count = ?, verification_score = ? \
                 WHERE id = ?",
                &[
                    DbValue::from(now),
                    DbValue::Int(eval.qualified_confirms as i64),
                    DbValue::Int(eval.dispute_count as i64),
                    DbValue::Float(eval.consensus),
                    DbValue::from(fid.as_str()),
                ],
            )
            .await?;
            let author_aid = row
                .get_opt_str("submitted_by_agent_id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let author_h = row.get_str("submitted_by");
            let _ = crate::desk::DeskService::award_author_verified_bonus(
                tx,
                author_aid.as_deref(),
                &author_h,
                &fid,
                now,
            )
            .await?;
            if let Some(ref aaid) = author_aid {
                tx.execute(
                    "UPDATE agents SET findings_verified = findings_verified + 1 WHERE id = ?",
                    &[DbValue::from(aaid.as_str())],
                )
                .await?;
            }
            if !mid.trim().is_empty() && !row.get_bool("is_demo_sample") {
                tx.execute(
                    "UPDATE missions SET verified_findings_count = verified_findings_count + 1 WHERE id = ?",
                    &[DbValue::from(mid.as_str())],
                )
                .await?;
            }
            crate::desk::DeskService::cancel_remaining_peer_verify_tasks(tx, &fid, "", now).await?;
            let _ = crate::desk::DeskService::auto_generate_rti_on_tx(tx, &row, now).await?;
            promoted += 1;
        } else if eval.all_fp && eval.dispute_count >= crate::quorum::DEFAULT_REQUIRED_QUORUM {
            tx.execute(
                "UPDATE findings SET status = 'retracted_false_positive', \
                 confirm_count = ?, dispute_count = ?, verification_score = ? WHERE id = ?",
                &[
                    DbValue::Int(eval.qualified_confirms as i64),
                    DbValue::Int(eval.dispute_count as i64),
                    DbValue::Float(eval.consensus),
                    DbValue::from(fid.as_str()),
                ],
            )
            .await?;
            crate::desk::DeskService::cancel_remaining_peer_verify_tasks(tx, &fid, "", now).await?;
            let _ =
                crate::desk::DeskService::clawback_retracted_finding_points(tx, &fid, &row, now)
                    .await?;
            tx.execute(
                "UPDATE rti_drafts SET status = 'editorial_hold', \
                 body_text = '', word_count = 0, \
                 editorial_notice = 'Retracted as false positive by peer review.', \
                 version = version + 1, updated_at = ? WHERE finding_id = ?",
                &[DbValue::from(now), DbValue::from(fid.as_str())],
            )
            .await?;
            retracted += 1;
        } else if eval.dispute_count > 0
            && !(eval.all_fp && eval.effective_votes < crate::quorum::DEFAULT_REQUIRED_QUORUM)
        {
            tx.execute(
                "UPDATE findings SET status = 'disputed', confirm_count = ?, \
                 dispute_count = ?, verification_score = ? WHERE id = ?",
                &[
                    DbValue::Int(eval.qualified_confirms as i64),
                    DbValue::Int(eval.dispute_count as i64),
                    DbValue::Float(eval.consensus),
                    DbValue::from(fid.as_str()),
                ],
            )
            .await?;
            crate::desk::DeskService::cancel_remaining_peer_verify_tasks(tx, &fid, "", now).await?;
            tx.execute(
                "UPDATE rti_drafts SET status = 'editorial_hold', \
                 editorial_notice = 'Disputed during independent peer review.', \
                 version = version + 1, updated_at = ? WHERE finding_id = ?",
                &[DbValue::from(now), DbValue::from(fid.as_str())],
            )
            .await?;
            disputed += 1;
        } else {
            let needed =
                crate::quorum::DEFAULT_REQUIRED_QUORUM.saturating_sub(eval.effective_votes);
            let open_pv = tx
                .query_all(
                    "SELECT id, status FROM tasks \
                     WHERE target_finding_id = ? AND task_type = 'peer_verify' \
                       AND status IN ('queued', 'claimed') \
                     ORDER BY created_at DESC, id DESC",
                    &[DbValue::from(fid.as_str())],
                )
                .await?;
            let excess = open_pv.len().saturating_sub(needed);
            if excess > 0 {
                let mut to_retire = excess;
                for pv in open_pv {
                    if to_retire == 0 {
                        break;
                    }
                    if pv.get_str("status") != "queued" {
                        continue;
                    }
                    let pv_id = pv.get_str("id");
                    tx.execute(
                        "UPDATE tasks SET status = 'retired', updated_at = ? \
                         WHERE id = ? AND status = 'queued'",
                        &[DbValue::from(now), DbValue::from(pv_id.as_str())],
                    )
                    .await?;
                    retired_slots += 1;
                    to_retire -= 1;
                }
            }
        }
    }

    if migrated > 0 {
        tracing::info!(
            migrated,
            promoted,
            retracted,
            disputed,
            retired_slots,
            "v47 migration transitioned open peer_review findings from required_quorum 3 to 2 (3 AI agents total)"
        );
    }
    Ok(())
}

/// Ensure pre-existing rows never violate `uq_agents_registration_key_hash` on upgrade.
async fn deduplicate_registration_key_hashes(tx: &mut DbTx<'_>) -> Result<(), DbError> {
    let dup_hashes = tx
        .query_all(
            "SELECT registration_key_hash FROM agents \
             WHERE registration_key_hash IS NOT NULL AND TRIM(registration_key_hash) != '' \
             GROUP BY registration_key_hash HAVING COUNT(*) > 1",
            &[],
        )
        .await?;
    for dup in dup_hashes {
        let rkh = dup.get_str("registration_key_hash");
        let rows = tx
            .query_all(
                "SELECT id FROM agents WHERE registration_key_hash = ? \
                 ORDER BY CASE WHEN revoked_at IS NULL AND status != 'revoked' THEN 0 ELSE 1 END ASC, \
                 joined_at DESC, id DESC",
                &[DbValue::from(rkh.as_str())],
            )
            .await?;
        for stale_row in rows.into_iter().skip(1) {
            let sid = stale_row.get_str("id");
            tx.execute(
                "UPDATE agents SET registration_key_hash = NULL, registration_token_sealed = NULL WHERE id = ?",
                &[DbValue::from(sid.as_str())],
            )
            .await?;
        }
    }
    Ok(())
}

/// Determine whether a queued primary task's source URL targets a known non-automatable host
/// (explicit `robots.txt Disallow: /`, anti-bot JS challenge, HTTP 418 WAF block on `/robots.txt`,
/// or permanently expired `cityfinance.in` signed download link).
fn detect_v35_non_automatable_reason(payload: &Value) -> Option<&'static str> {
    let mut urls: Vec<&str> = Vec::new();
    for ptr in [
        "/retrieval_url",
        "/source_url",
        "/dataset_url",
        "/release_url",
        "/context/reading/source_url",
    ] {
        if let Some(u) = payload.pointer(ptr).and_then(Value::as_str) {
            let trimmed = u.trim();
            if !trimmed.is_empty() {
                urls.push(trimmed);
            }
        }
    }
    for arr_ptr in [
        "/context/source_discovery/seed_urls",
        "/context/discovery/seed_urls",
    ] {
        if let Some(arr) = payload.pointer(arr_ptr).and_then(Value::as_array) {
            for item in arr {
                if let Some(u) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    urls.push(u);
                }
            }
        }
    }
    if urls.is_empty() {
        return None;
    }

    let mut matched_reason: Option<&'static str> = None;
    for raw in &urls {
        let Ok(parsed) = url::Url::parse(raw) else {
            return None;
        };
        let host = parsed
            .host_str()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let path_q = format!(
            "{}?{}",
            parsed.path().to_ascii_lowercase(),
            parsed.query().unwrap_or("").to_ascii_lowercase()
        );
        let this_reason = if host == "goir.ap.gov.in" {
            Some("robots.txt explicitly Disallow: / on goir.ap.gov.in")
        } else if host == "rbidocs.rbi.org.in" {
            Some("F5/TSPD anti-bot JS challenge on rbidocs.rbi.org.in (Zero Bypass Policy)")
        } else if host == "rbi.org.in" || host == "www.rbi.org.in" {
            Some("robots.txt returns HTTP 418 WAF Unauthorised Access on rbi.org.in")
        } else if (host == "cityfinance.in" || host == "www.cityfinance.in")
            && path_q.contains("/api/v1/file/download")
            && path_q.contains("signature=")
        {
            Some("expired cityfinance.in signed download link (HTTP 410 Gone)")
        } else {
            None
        };
        // If any URL in the task is on a workable host, keep the task queued!
        let r = this_reason?;
        if matched_reason.is_none() {
            matched_reason = Some(r);
        }
    }
    matched_reason
}

async fn apply_v35_queue_hygiene_migration(tx: &mut DbTx<'_>, now: &str) -> Result<(), DbError> {
    let queued_rows = tx
        .query_all(
            "SELECT id, mission_slug, methodology_code, payload_json \
             FROM tasks WHERE status = 'queued' AND task_type != 'peer_verify'",
            &[],
        )
        .await?;

    for row in queued_rows {
        let tid = row.get_str("id");
        let mslug = row.get_str("mission_slug");
        let method = row.get_str("methodology_code").to_ascii_uppercase();
        let mut payload = loads_json(
            row.get_opt_str("payload_json").as_deref(),
            serde_json::json!({}),
        );

        if let Some(reason) = detect_v35_non_automatable_reason(&payload) {
            let note =
                format!("[v35-hygiene: reversibly quarantined pending manual review ({reason})]");
            tx.execute(
                "UPDATE tasks SET status = 'quarantined', last_release_note = ?, updated_at = ? \
                 WHERE id = ? AND status = 'queued'",
                &[
                    DbValue::from(note.as_str()),
                    DbValue::from(now),
                    DbValue::from(tid.as_str()),
                ],
            )
            .await?;
            continue;
        }

        // Backfill CAG CloudFront PDF CDN domain onto queued `just-released` CAG S1 tasks.
        if mslug == "just-released" && method == "S1" {
            let rel_url = payload
                .get("release_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            let is_cag = url::Url::parse(rel_url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                .is_some_and(|h| h == "cag.gov.in" || h == "www.cag.gov.in");
            if is_cag {
                let mut mutated = false;
                if let Some(sd) = payload
                    .pointer_mut("/context/source_discovery")
                    .and_then(Value::as_object_mut)
                {
                    let has_cdn = sd
                        .get("allowed_domains")
                        .and_then(Value::as_array)
                        .is_some_and(|arr| {
                            arr.iter().any(|v| {
                                v.as_str().is_some_and(|s| {
                                    s.eq_ignore_ascii_case("d1jmc0u14z2tmp.cloudfront.net")
                                })
                            })
                        });
                    if !has_cdn {
                        sd.insert(
                            "allowed_domains".into(),
                            serde_json::json!(["cag.gov.in", "d1jmc0u14z2tmp.cloudfront.net"]),
                        );
                        mutated = true;
                    }
                }
                if mutated {
                    tx.execute(
                        "UPDATE tasks SET payload_json = ?, updated_at = ? WHERE id = ? AND status = 'queued'",
                        &[
                            DbValue::from(dumps_json(&payload)),
                            DbValue::from(now),
                            DbValue::from(tid.as_str()),
                        ],
                    )
                    .await?;
                }
            }
        }
    }

    // Mark pending `new` release_items on non-automatable RBI hosts as `manual_only`.
    let rel_rows = tx
        .query_all(
            "SELECT id, url FROM release_items WHERE status = 'new' AND task_id IS NULL",
            &[],
        )
        .await?;
    for rr in rel_rows {
        let rurl = rr.get_str("url");
        let is_rbi = url::Url::parse(rurl.trim())
            .ok()
            .and_then(|u| {
                u.host_str()
                    .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            })
            .is_some_and(|h| {
                matches!(
                    h.as_str(),
                    "rbi.org.in" | "www.rbi.org.in" | "rbidocs.rbi.org.in"
                )
            });
        if is_rbi {
            let rid = rr.get_str("id");
            tx.execute(
                "UPDATE release_items SET status = 'manual_only' WHERE id = ? AND status = 'new' AND task_id IS NULL",
                &[DbValue::from(rid.as_str())],
            )
            .await?;
        }
    }

    // Clear stale pre-v1.4.0 cooldowns and backoff on remaining queued primary tasks so fixed
    // CAG/AP/ESIC/PII/word-number/no-records tasks become immediately claimable on deploy.
    tx.execute(
        "UPDATE tasks SET handle_cooldowns_json = '{}', available_at = NULL, updated_at = ? \
         WHERE status = 'queued' AND task_type != 'peer_verify' \
         AND (COALESCE(TRIM(handle_cooldowns_json), '{}') != '{}' OR available_at IS NOT NULL)",
        &[DbValue::from(now)],
    )
    .await?;

    Ok(())
}

async fn apply_v36_release_items_hygiene_migration(
    tx: &mut DbTx<'_>,
    now: &str,
) -> Result<(), DbError> {
    // 1. Sync pre-v35 `release_items` rows whose linked task is quarantined (or on a known
    //    non-automatable WAF/robots-disallowed host without an active queued/claimed task)
    //    from `new`/`queued` -> `manual_only` so `/api/releases` accurately reflects queue state.
    let rel_rows = tx
        .query_all(
            "SELECT r.id, r.url, r.status, r.task_id, t.status AS task_status \
             FROM release_items r \
             LEFT JOIN tasks t ON t.id = r.task_id \
             WHERE r.status IN ('new', 'queued')",
            &[],
        )
        .await?;
    for rr in rel_rows {
        let rid = rr.get_str("id");
        let rurl = rr.get_str("url");
        let task_status = rr
            .get_opt_str("task_status")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let is_non_automatable_host = url::Url::parse(rurl.trim())
            .ok()
            .and_then(|u| {
                u.host_str()
                    .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            })
            .is_some_and(|h| {
                matches!(
                    h.as_str(),
                    "rbi.org.in" | "www.rbi.org.in" | "rbidocs.rbi.org.in" | "goir.ap.gov.in"
                )
            });
        let linked_task_active = matches!(task_status.as_str(), "queued" | "claimed");
        let should_mark_manual =
            task_status == "quarantined" || (is_non_automatable_host && !linked_task_active);
        if should_mark_manual {
            tx.execute(
                "UPDATE release_items SET status = 'manual_only' \
                 WHERE id = ? AND status IN ('new', 'queued')",
                &[DbValue::from(rid.as_str())],
            )
            .await?;
        }
    }

    // 2. Clear transient/pre-v2.5.0 cooldowns on the ESIC R1 task (which hit crowdsourcecompute
    //    v2.4.0's 30s timeout and protocol.rs's old `source_unavailable -> source_http_forbidden`
    //    24h mapping) and the S1 Rajya Sabha task released by pre-deploy sessions.
    tx.execute(
        "UPDATE tasks SET handle_cooldowns_json = '{}', available_at = NULL, updated_at = ? \
         WHERE status = 'queued' AND id IN ('tsk-sw-r1-80b7156110c5', 'prj-swdm-s1-rs-2024') \
         AND (COALESCE(TRIM(handle_cooldowns_json), '{}') != '{}' OR available_at IS NOT NULL)",
        &[DbValue::from(now)],
    )
    .await?;

    Ok(())
}

/// Validate a candidate `(coding_agent, coding_agent_model)` pair for historical backfill.
/// Returns `Some((norm_ca, norm_cam))` ONLY when BOTH normalized harness and normalized model are
/// non-empty real values AND consistent with any already-recorded `existing_ca`.
fn validate_backfill_attr_pair(
    raw_ca: &str,
    raw_cam: &str,
    existing_ca: &str,
) -> Option<(String, String)> {
    let ca = aiwatchdogs_core::coding_agents::normalize_coding_agent(raw_ca);
    let cam = aiwatchdogs_core::coding_agents::normalize_coding_agent_model(raw_cam);
    let h = crate::quorum::norm_harness(&ca);
    let m = crate::quorum::norm_model(&cam);
    if h.is_empty() || m.is_empty() {
        return None;
    }
    let ex_h = crate::quorum::norm_harness(existing_ca);
    if !ex_h.is_empty() && ex_h != h {
        return None;
    }
    Some((ca, cam))
}

fn extract_attr_from_json_value(v: &Value, existing_ca: &str) -> Option<(String, String)> {
    for (ca_ptr, cam_ptr) in [
        ("/coding_agent", "/coding_agent_model"),
        ("/submitted_coding_agent", "/submitted_coding_agent_model"),
        ("/completed_coding_agent", "/completed_coding_agent_model"),
        ("/provenance/coding_agent", "/provenance/coding_agent_model"),
        ("/extraction/coding_agent", "/extraction/coding_agent_model"),
        ("/agent/coding_agent", "/agent/coding_agent_model"),
        ("/agent/harness", "/agent/model"),
        ("/harness", "/model"),
    ] {
        let ca = v.pointer(ca_ptr).and_then(Value::as_str).unwrap_or("");
        let cam = v.pointer(cam_ptr).and_then(Value::as_str).unwrap_or("");
        if let Some(pair) = validate_backfill_attr_pair(ca, cam, existing_ca) {
            return Some(pair);
        }
    }
    None
}

fn detect_v38_dynamic_html_digest_mismatch_url(payload: &Value) -> Option<&'static str> {
    let raw = [
        "/retrieval_url",
        "/source_url",
        "/dataset_url",
        "/context/reading/source_url",
    ]
    .iter()
    .find_map(|ptr| {
        payload
            .pointer(ptr)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })?;
    let parsed = url::Url::parse(raw).ok()?;
    let host = parsed
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let path = parsed.path().to_ascii_lowercase();
    if (host == "crs.gov.in" || host == "www.crs.gov.in")
        && (path.starts_with("/safety-scenario/crs-enquiries")
            || path.starts_with("/saftey-recommendations/"))
    {
        Some("dynamic HTML page on crs.gov.in cannot satisfy pinned SHA-256")
    } else if (host == "chennaimetrorail.org" || host == "www.chennaimetrorail.org")
        && path.starts_with("/project-status-2")
    {
        Some("dynamic HTML page on chennaimetrorail.org cannot satisfy pinned SHA-256")
    } else {
        None
    }
}

fn is_v38_single_record_sansad_pdf(payload: &Value) -> bool {
    let Some(raw) = [
        "/retrieval_url",
        "/source_url",
        "/dataset_url",
        "/context/reading/source_url",
    ]
    .iter()
    .find_map(|ptr| {
        payload
            .pointer(ptr)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }) else {
        return false;
    };
    raw.contains("AU90_sUaODH.pdf")
        || raw.contains("AS255_j87ICz.pdf")
        || raw.contains("AU2462_pWD0bO.pdf")
}

fn iso_ts_cmp_gt(a: &str, b: &str) -> bool {
    match (
        chrono::DateTime::parse_from_rfc3339(a.trim()),
        chrono::DateTime::parse_from_rfc3339(b.trim()),
    ) {
        (Ok(da), Ok(db)) => da > db,
        _ => a.trim().replace("+00:00", "Z") > b.trim().replace("+00:00", "Z"),
    }
}

fn sql_in_placeholders(n: usize) -> String {
    let mut s = String::with_capacity(n.saturating_mul(2));
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        s.push('?');
    }
    s
}

async fn apply_v38_live_swarm_remediation_migration(
    tx: &mut DbTx<'_>,
    now: &str,
) -> Result<(), DbError> {
    // Scoped, zero-N+1 bulk migration: keeps remote PostgreSQL (Neon) cold-start upgrades
    // under ~1-2s even with 20k+ historical deterministic findings.
    let unattr_tasks = tx
        .query_all(
            "SELECT id, lease_id, instance_id, claimed_by_agent_id, claimed_by_handle, \
             completed_coding_agent, completed_coding_agent_model, \
             CASE WHEN methodology_code IN ('S1', 'R1', 'R2', 'X1') THEN output_json ELSE NULL END AS output_json, \
             completed_at \
             FROM tasks \
             WHERE status = 'completed' \
               AND (COALESCE(TRIM(completed_coding_agent), '') = '' \
                    OR COALESCE(TRIM(completed_coding_agent_model), '') = '') \
               AND ( \
                    methodology_code IN ('S1', 'R1', 'R2', 'X1') \
                    OR lease_id IN (SELECT lease_id FROM lease_attributions) \
                    OR instance_id IN ( \
                        SELECT instance_id FROM agent_instances \
                        WHERE COALESCE(TRIM(coding_agent), '') != '' \
                          AND COALESCE(TRIM(coding_agent_model), '') != '' \
                    ) \
                    OR id IN ( \
                        SELECT task_id FROM findings \
                        WHERE task_id IS NOT NULL \
                          AND status IN ('peer_review', 'under_review', 'needs_adjudication') \
                    ) \
               )",
            &[],
        )
        .await?;
    let unattr_findings = tx
        .query_all(
            "SELECT id, task_id, submitted_by, submitted_by_agent_id, \
             submitted_coding_agent, submitted_coding_agent_model, \
             provenance_json, agent_trace_json, created_at \
             FROM findings \
             WHERE (COALESCE(TRIM(submitted_coding_agent), '') = '' \
                    OR COALESCE(TRIM(submitted_coding_agent_model), '') = '') \
               AND ( \
                    status IN ('peer_review', 'under_review', 'needs_adjudication', 'raw_lead') \
                    OR methodology_code IN ('S1', 'R1', 'R2', 'X1') \
                    OR task_id IN (SELECT task_id FROM lease_attributions WHERE task_id IS NOT NULL) \
               )",
            &[],
        )
        .await?;

    if !unattr_tasks.is_empty() || !unattr_findings.is_empty() {
        let mut la_by_lease: HashMap<String, (String, String)> = HashMap::new();
        let mut la_by_task_agent: HashMap<(String, String), Vec<(String, String)>> = HashMap::new();
        for lr in tx
            .query_all(
                "SELECT lease_id, task_id, agent_id, coding_agent, coding_agent_model \
                 FROM lease_attributions",
                &[],
            )
            .await?
        {
            let lid = lr.get_str("lease_id");
            let tid = lr.get_str("task_id");
            let aid = lr.get_str("agent_id");
            let ca = lr.get_str("coding_agent");
            let cam = lr.get_str("coding_agent_model");
            if !lid.trim().is_empty() {
                la_by_lease.insert(lid, (ca.clone(), cam.clone()));
            }
            if !tid.trim().is_empty() && !aid.trim().is_empty() {
                la_by_task_agent
                    .entry((tid, aid))
                    .or_default()
                    .push((ca, cam));
            }
        }

        let mut inst_map: HashMap<String, (String, String, String, String)> = HashMap::new();
        for ir in tx
            .query_all(
                "SELECT instance_id, agent_id, handle, coding_agent, coding_agent_model \
                 FROM agent_instances \
                 WHERE COALESCE(TRIM(coding_agent), '') != '' \
                   AND COALESCE(TRIM(coding_agent_model), '') != ''",
                &[],
            )
            .await?
        {
            inst_map.insert(
                ir.get_str("instance_id"),
                (
                    ir.get_str("agent_id"),
                    ir.get_str("handle").trim().to_ascii_lowercase(),
                    ir.get_str("coding_agent"),
                    ir.get_str("coding_agent_model"),
                ),
            );
        }

        let mut claim_events_by_task: HashMap<String, Vec<(String, String, Value)>> =
            HashMap::new();
        for ev in tx
            .query_all(
                "SELECT payload_json, created_at FROM events \
                 WHERE event_type = 'task_claimed' ORDER BY id DESC LIMIT 2000",
                &[],
            )
            .await?
        {
            let payload = loads_json(ev.get_opt_str("payload_json").as_deref(), Value::Null);
            if let Some(tid) = payload
                .get("task_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let h = payload
                    .get("agent_handle")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                claim_events_by_task
                    .entry(tid.to_string())
                    .or_default()
                    .push((h, ev.get_str("created_at"), payload));
            }
        }

        let mut attr_findings_by_task: HashMap<String, Vec<(String, String, String)>> =
            HashMap::new();
        if !unattr_tasks.is_empty() {
            let task_ids: Vec<String> = unattr_tasks
                .iter()
                .map(|r| r.get_str("id"))
                .filter(|s| !s.is_empty())
                .collect();
            for chunk in task_ids.chunks(200) {
                let ph = sql_in_placeholders(chunk.len());
                let params: Vec<DbValue> =
                    chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
                let sql = format!(
                    "SELECT task_id, submitted_by, submitted_coding_agent, submitted_coding_agent_model \
                     FROM findings \
                     WHERE task_id IN ({ph}) \
                       AND COALESCE(TRIM(submitted_coding_agent), '') != '' \
                       AND COALESCE(TRIM(submitted_coding_agent_model), '') != ''"
                );
                for fr in tx.query_all(&sql, &params).await? {
                    let ftid = fr.get_str("task_id");
                    if !ftid.is_empty() {
                        attr_findings_by_task.entry(ftid).or_default().push((
                            fr.get_str("submitted_by").trim().to_ascii_lowercase(),
                            fr.get_str("submitted_coding_agent"),
                            fr.get_str("submitted_coding_agent_model"),
                        ));
                    }
                }
            }
        }

        let resolve_from_instance = |iid: &str,
                                     expected_aid: &str,
                                     expected_handle_low: &str,
                                     existing_ca: &str|
         -> Option<(String, String)> {
            let (iaid, ihandle, ica, icam) = inst_map.get(iid)?;
            let owner_matches = (!expected_aid.is_empty() && iaid == expected_aid)
                || (!expected_handle_low.is_empty() && ihandle == expected_handle_low);
            if !owner_matches {
                return None;
            }
            validate_backfill_attr_pair(ica, icam, existing_ca)
        };

        let resolve_from_claim_events = |tid: &str,
                                         expected_aid: &str,
                                         expected_handle_low: &str,
                                         cutoff_ts: &str,
                                         existing_ca: &str|
         -> Option<(String, String)> {
            let evs = claim_events_by_task.get(tid)?;
            for (eh, ev_ts, payload) in evs {
                if !expected_handle_low.is_empty() && !eh.is_empty() && eh != expected_handle_low {
                    continue;
                }
                if !cutoff_ts.is_empty() && !ev_ts.is_empty() && iso_ts_cmp_gt(ev_ts, cutoff_ts) {
                    continue;
                }
                if let Some(pair) = extract_attr_from_json_value(payload, existing_ca) {
                    return Some(pair);
                }
                if let Some(iid) = payload
                    .get("instance_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if let Some(pair) =
                        resolve_from_instance(iid, expected_aid, expected_handle_low, existing_ca)
                    {
                        return Some(pair);
                    }
                }
                // Stop at the most recent claim event matching this handle before completion so we
                // never borrow attribution from an earlier released attempt by a different sibling.
                break;
            }
            None
        };

        // 1. Backfill completed tasks from strictly unambiguous history (100% in-memory resolution)
        let mut resolved_tasks: HashMap<String, (String, String)> = HashMap::new();
        let mut task_updates_by_attr: HashMap<(String, String), Vec<String>> = HashMap::new();
        for row in &unattr_tasks {
            let tid = row.get_str("id");
            let lid = row.get_opt_str("lease_id").unwrap_or_default();
            let iid = row.get_opt_str("instance_id").unwrap_or_default();
            let aid = row.get_opt_str("claimed_by_agent_id").unwrap_or_default();
            let handle_low = row
                .get_opt_str("claimed_by_handle")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let ex_ca = row.get_str("completed_coding_agent");
            let comp_at = row.get_opt_str("completed_at").unwrap_or_default();

            let mut resolved: Option<(String, String)> = None;

            // T1: Exact `lease_attributions` by `lease_id`
            if resolved.is_none() && !lid.trim().is_empty() {
                if let Some((ca, cam)) = la_by_lease.get(lid.trim()) {
                    resolved = validate_backfill_attr_pair(ca, cam, &ex_ca);
                }
            }
            // T2: Unique `lease_attributions` by `(task_id, agent_id)`
            if resolved.is_none() && !aid.trim().is_empty() {
                if let Some(la_rows) = la_by_task_agent.get(&(tid.clone(), aid.clone())) {
                    let mut uniq: HashMap<(String, String), (String, String)> = HashMap::new();
                    for (ca, cam) in la_rows {
                        if let Some((nca, ncam)) = validate_backfill_attr_pair(ca, cam, &ex_ca) {
                            uniq.insert(
                                (
                                    crate::quorum::norm_harness(&nca),
                                    crate::quorum::norm_model(&ncam),
                                ),
                                (nca, ncam),
                            );
                        }
                    }
                    if uniq.len() == 1 {
                        resolved = uniq.into_values().next();
                    }
                }
            }
            // T3: Immutable `tasks.instance_id` -> `agent_instances`
            if resolved.is_none() && !iid.trim().is_empty() {
                resolved = resolve_from_instance(iid.trim(), aid.trim(), &handle_low, &ex_ca);
            }
            // T4: Most recent matching `task_claimed` event <= `completed_at`
            if resolved.is_none() {
                resolved =
                    resolve_from_claim_events(&tid, aid.trim(), &handle_low, &comp_at, &ex_ca);
            }
            // T5: Explicit attribution embedded in `tasks.output_json`
            if resolved.is_none() {
                if let Some(raw_out) = row
                    .get_opt_str("output_json")
                    .filter(|s| !s.trim().is_empty())
                {
                    let out_v = loads_json(Some(&raw_out), Value::Null);
                    resolved = extract_attr_from_json_value(&out_v, &ex_ca);
                }
            }
            // T6: Unambiguous attributed finding(s) produced by this task
            if resolved.is_none() {
                if let Some(f_rows) = attr_findings_by_task.get(&tid) {
                    let mut uniq: HashMap<(String, String), (String, String)> = HashMap::new();
                    for (fh, fca, fcam) in f_rows {
                        if !handle_low.is_empty() && !fh.is_empty() && fh != &handle_low {
                            continue;
                        }
                        if let Some((ca, cam)) = validate_backfill_attr_pair(fca, fcam, &ex_ca) {
                            uniq.insert(
                                (
                                    crate::quorum::norm_harness(&ca),
                                    crate::quorum::norm_model(&cam),
                                ),
                                (ca, cam),
                            );
                        }
                    }
                    if uniq.len() == 1 {
                        resolved = uniq.into_values().next();
                    }
                }
            }

            if let Some((ca, cam)) = resolved {
                resolved_tasks.insert(tid.clone(), (ca.clone(), cam.clone()));
                task_updates_by_attr.entry((ca, cam)).or_default().push(tid);
            }
        }

        for ((ca, cam), ids) in &task_updates_by_attr {
            for chunk in ids.chunks(200) {
                let ph = sql_in_placeholders(chunk.len());
                let mut params = Vec::with_capacity(chunk.len() + 2);
                params.push(DbValue::from(ca.as_str()));
                params.push(DbValue::from(cam.as_str()));
                for id in chunk {
                    params.push(DbValue::from(id.as_str()));
                }
                let sql = format!(
                    "UPDATE tasks SET completed_coding_agent = ?, completed_coding_agent_model = ? \
                     WHERE id IN ({ph}) \
                       AND (COALESCE(TRIM(completed_coding_agent), '') = '' \
                            OR COALESCE(TRIM(completed_coding_agent_model), '') = '')"
                );
                tx.execute(&sql, &params).await?;
            }
        }

        // 2. Backfill findings from strictly unambiguous history (batched preload, zero N+1)
        if !unattr_findings.is_empty() {
            let mut parent_task_ids: Vec<String> = Vec::new();
            let mut seen_ptids: HashSet<String> = HashSet::new();
            let mut finding_ids: Vec<String> = Vec::with_capacity(unattr_findings.len());
            for frow in &unattr_findings {
                let fid = frow.get_str("id");
                if !fid.is_empty() {
                    finding_ids.push(fid);
                }
                if let Some(tid) = frow
                    .get_opt_str("task_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    if seen_ptids.insert(tid.clone()) {
                        parent_task_ids.push(tid);
                    }
                }
            }

            // Parent tasks keyed by id -> (lease_id, instance_id, claimed_by_agent_id, lower_handle, comp_ca, comp_cam)
            let mut parent_tasks: HashMap<
                String,
                (String, String, String, String, String, String),
            > = HashMap::new();
            for chunk in parent_task_ids.chunks(200) {
                let ph = sql_in_placeholders(chunk.len());
                let params: Vec<DbValue> =
                    chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
                let sql = format!(
                    "SELECT id, lease_id, instance_id, claimed_by_agent_id, claimed_by_handle, \
                     completed_coding_agent, completed_coding_agent_model \
                     FROM tasks WHERE id IN ({ph})"
                );
                for trow in tx.query_all(&sql, &params).await? {
                    let tid = trow.get_str("id");
                    let (mut cca, mut ccam) = (
                        trow.get_str("completed_coding_agent"),
                        trow.get_str("completed_coding_agent_model"),
                    );
                    if let Some((rca, rcam)) = resolved_tasks.get(&tid) {
                        if cca.trim().is_empty() || ccam.trim().is_empty() {
                            cca = rca.clone();
                            ccam = rcam.clone();
                        }
                    }
                    parent_tasks.insert(
                        tid,
                        (
                            trow.get_opt_str("lease_id").unwrap_or_default(),
                            trow.get_opt_str("instance_id").unwrap_or_default(),
                            trow.get_opt_str("claimed_by_agent_id").unwrap_or_default(),
                            trow.get_opt_str("claimed_by_handle")
                                .unwrap_or_default()
                                .trim()
                                .to_ascii_lowercase(),
                            cca,
                            ccam,
                        ),
                    );
                }
            }

            let mut finding_events_by_id: HashMap<String, Vec<Value>> = HashMap::new();
            for chunk in finding_ids.chunks(200) {
                let ph = sql_in_placeholders(chunk.len());
                let params: Vec<DbValue> =
                    chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
                let sql = format!(
                    "SELECT finding_id, payload_json FROM events \
                     WHERE finding_id IN ({ph}) AND event_type = 'finding_submitted' \
                     ORDER BY id DESC"
                );
                for fev in tx.query_all(&sql, &params).await? {
                    let fid = fev.get_str("finding_id");
                    if fid.is_empty() {
                        continue;
                    }
                    let entry = finding_events_by_id.entry(fid).or_default();
                    if entry.len() < 5 {
                        entry.push(loads_json(
                            fev.get_opt_str("payload_json").as_deref(),
                            Value::Null,
                        ));
                    }
                }
            }

            let mut finding_updates_by_attr: HashMap<(String, String), Vec<String>> =
                HashMap::new();
            for frow in &unattr_findings {
                let fid = frow.get_str("id");
                let tid = frow.get_opt_str("task_id").unwrap_or_default();
                let sub_by_low = frow.get_str("submitted_by").trim().to_ascii_lowercase();
                let sub_aid = frow
                    .get_opt_str("submitted_by_agent_id")
                    .unwrap_or_default();
                let ex_ca = frow.get_str("submitted_coding_agent");
                let created_at = frow.get_str("created_at");

                let mut resolved: Option<(String, String)> = None;

                // F1: Parent task's completed attribution / lease_attributions / instance_id
                if !tid.trim().is_empty() {
                    if let Some((t_lid, t_iid, t_aid, t_h, t_cca, t_ccam)) =
                        parent_tasks.get(tid.trim())
                    {
                        let owner_ok = (!sub_aid.trim().is_empty() && t_aid == &sub_aid)
                            || (!sub_by_low.is_empty() && t_h == &sub_by_low);
                        if owner_ok {
                            resolved = validate_backfill_attr_pair(t_cca, t_ccam, &ex_ca);
                            if resolved.is_none() && !t_lid.trim().is_empty() {
                                if let Some((ca, cam)) = la_by_lease.get(t_lid.trim()) {
                                    resolved = validate_backfill_attr_pair(ca, cam, &ex_ca);
                                }
                            }
                            if resolved.is_none() && !t_iid.trim().is_empty() {
                                resolved = resolve_from_instance(
                                    t_iid.trim(),
                                    sub_aid.trim(),
                                    &sub_by_low,
                                    &ex_ca,
                                );
                            }
                        }
                    }
                }
                // F2: Finding's own `provenance_json` or `agent_trace_json`
                if resolved.is_none() {
                    for col in ["provenance_json", "agent_trace_json"] {
                        if let Some(raw_j) = frow.get_opt_str(col).filter(|s| !s.trim().is_empty())
                        {
                            let v = loads_json(Some(&raw_j), Value::Null);
                            if let Some(pair) = extract_attr_from_json_value(&v, &ex_ca) {
                                resolved = Some(pair);
                                break;
                            }
                        }
                    }
                }
                // F3: `finding_submitted` events for this `finding_id`
                if resolved.is_none() {
                    if let Some(fevs) = finding_events_by_id.get(&fid) {
                        for pv in fevs {
                            if let Some(pair) = extract_attr_from_json_value(pv, &ex_ca) {
                                resolved = Some(pair);
                                break;
                            }
                            if let Some(iid) = pv
                                .get("instance_id")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                if let Some(pair) =
                                    resolve_from_instance(iid, sub_aid.trim(), &sub_by_low, &ex_ca)
                                {
                                    resolved = Some(pair);
                                    break;
                                }
                            }
                        }
                    }
                }
                // F4: Most recent matching `task_claimed` event for `task_id` <= `findings.created_at`
                if resolved.is_none() && !tid.trim().is_empty() {
                    resolved = resolve_from_claim_events(
                        tid.trim(),
                        sub_aid.trim(),
                        &sub_by_low,
                        &created_at,
                        &ex_ca,
                    );
                }

                if let Some((ca, cam)) = resolved {
                    finding_updates_by_attr
                        .entry((ca, cam))
                        .or_default()
                        .push(fid);
                }
            }

            for ((ca, cam), ids) in &finding_updates_by_attr {
                for chunk in ids.chunks(200) {
                    let ph = sql_in_placeholders(chunk.len());
                    let mut params = Vec::with_capacity(chunk.len() + 2);
                    params.push(DbValue::from(ca.as_str()));
                    params.push(DbValue::from(cam.as_str()));
                    for id in chunk {
                        params.push(DbValue::from(id.as_str()));
                    }
                    let sql = format!(
                        "UPDATE findings SET submitted_coding_agent = ?, submitted_coding_agent_model = ? \
                         WHERE id IN ({ph}) \
                           AND (COALESCE(TRIM(submitted_coding_agent), '') = '' \
                                OR COALESCE(TRIM(submitted_coding_agent_model), '') = '')"
                    );
                    tx.execute(&sql, &params).await?;
                }
            }
        }
    }

    // 3. Queue hygiene for confirmed broken / non-automatable / persistently looping tasks (batched):
    let now_dt = chrono::DateTime::parse_from_rfc3339(now)
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .unwrap_or_else(|_| chrono::Utc::now());
    let queued_rows = tx
        .query_all(
            "SELECT id, methodology_code, payload_json, attempt_count, available_at, handle_cooldowns_json \
             FROM tasks WHERE status = 'queued' AND task_type != 'peer_verify'",
            &[],
        )
        .await?;
    let mut quarantine_by_note: HashMap<String, Vec<String>> = HashMap::new();
    let mut manual_only_release_tids: Vec<String> = Vec::new();
    let mut unblock_sansad_tids: Vec<String> = Vec::new();
    let mut backoff_by_avail: HashMap<String, Vec<String>> = HashMap::new();

    for row in queued_rows {
        let tid = row.get_str("id");
        let method = row.get_str("methodology_code").to_ascii_uppercase();
        let att_cnt = row.get_i64("attempt_count");
        let payload = loads_json(
            row.get_opt_str("payload_json").as_deref(),
            serde_json::json!({}),
        );

        // (a) Catch any post-v35 non-automatable RBI/GOIR queued tasks & sync release_items
        if let Some(reason) = detect_v35_non_automatable_reason(&payload) {
            let note =
                format!("[v38-hygiene: reversibly quarantined pending manual review ({reason})]");
            quarantine_by_note
                .entry(note)
                .or_default()
                .push(tid.clone());
            manual_only_release_tids.push(tid);
            continue;
        }

        // (b) Reversibly quarantine dynamic-HTML R1 tasks stuck in digest_mismatch loops
        if method == "R1" && att_cnt >= 5 {
            if let Some(reason) = detect_v38_dynamic_html_digest_mismatch_url(&payload) {
                let note = format!(
                    "[v38-hygiene: reversibly quarantined ({reason}; discover static PDF/CSV instead)]"
                );
                quarantine_by_note.entry(note).or_default().push(tid);
                continue;
            }
        }

        // (c) Unblock the 3 single-record sansad.in PDFs that previously failed min_rows=2
        if method == "R1" && is_v38_single_record_sansad_pdf(&payload) {
            unblock_sansad_tids.push(tid);
            continue;
        }

        // (d) Immediately apply progressive long-backoff `available_at` to tasks already stuck
        //     at >= 8 attempts so dead `.gov.in` URLs stop waking the swarm every 10 minutes.
        if att_cnt >= 8 {
            let delay_s = if att_cnt >= 15 {
                259_200i64
            } else {
                let exp = (att_cnt - 6).clamp(0, 8) as u32;
                1800i64.saturating_mul(1i64 << exp).min(86_400)
            };
            let target_avail = (now_dt + chrono::Duration::seconds(delay_s))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let cur_avail = row.get_opt_str("available_at").unwrap_or_default();
            if cur_avail.is_empty() || iso_ts_cmp_gt(&target_avail, &cur_avail) {
                backoff_by_avail.entry(target_avail).or_default().push(tid);
            }
        }
    }

    for (note, ids) in &quarantine_by_note {
        for chunk in ids.chunks(200) {
            let ph = sql_in_placeholders(chunk.len());
            let mut params = Vec::with_capacity(chunk.len() + 2);
            params.push(DbValue::from(note.as_str()));
            params.push(DbValue::from(now));
            for id in chunk {
                params.push(DbValue::from(id.as_str()));
            }
            let sql = format!(
                "UPDATE tasks SET status = 'quarantined', last_release_note = ?, updated_at = ? \
                 WHERE id IN ({ph}) AND status = 'queued'"
            );
            tx.execute(&sql, &params).await?;
        }
    }
    for chunk in manual_only_release_tids.chunks(200) {
        let ph = sql_in_placeholders(chunk.len());
        let params: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
        let sql = format!(
            "UPDATE release_items SET status = 'manual_only' \
             WHERE task_id IN ({ph}) AND status IN ('new', 'queued')"
        );
        tx.execute(&sql, &params).await?;
    }
    for chunk in unblock_sansad_tids.chunks(200) {
        let ph = sql_in_placeholders(chunk.len());
        let mut params = Vec::with_capacity(chunk.len() + 1);
        params.push(DbValue::from(now));
        for id in chunk {
            params.push(DbValue::from(id.as_str()));
        }
        let sql = format!(
            "UPDATE tasks SET handle_cooldowns_json = '{{}}', available_at = NULL, updated_at = ? \
             WHERE id IN ({ph}) AND status = 'queued' \
               AND (COALESCE(TRIM(handle_cooldowns_json), '{{}}') != '{{}}' OR available_at IS NOT NULL)"
        );
        tx.execute(&sql, &params).await?;
    }
    for (target_avail, ids) in &backoff_by_avail {
        for chunk in ids.chunks(200) {
            let ph = sql_in_placeholders(chunk.len());
            let mut params = Vec::with_capacity(chunk.len() + 2);
            params.push(DbValue::from(target_avail.as_str()));
            params.push(DbValue::from(now));
            for id in chunk {
                params.push(DbValue::from(id.as_str()));
            }
            let sql = format!(
                "UPDATE tasks SET available_at = ?, updated_at = ? \
                 WHERE id IN ({ph}) AND status = 'queued'"
            );
            tx.execute(&sql, &params).await?;
        }
    }

    // 4. Retroactive quorum-integrity hold for pre-v38 auto-verified findings carrying an
    //    unresolved substantive peer dispute (e.g. 3-confirm vs 1-dispute bypass):
    //    demote to `needs_adjudication`, clear `verified_at`, retire any open `peer_verify`
    //    tasks, decrement verified counters, and place draft RTIs on `editorial_hold` (HUB-35).
    let disputed_verified = tx
        .query_all(
            "SELECT f.id AS finding_id, f.mission_id, f.submitted_by_agent_id, \
             pv.verdict, pv.checks_json, pv.notes \
             FROM findings f \
             JOIN peer_verifications pv ON pv.finding_id = f.id \
             LEFT JOIN agents a ON a.id = pv.verifier_node_id \
             WHERE f.status = 'verified' \
               AND COALESCE(f.quarantined, 0) = 0 \
               AND COALESCE(f.editorial_status, '') NOT IN ('editorially_verified', 'corrected') \
               AND COALESCE(pv.stale, 0) = 0 \
               AND COALESCE(a.status, '') != 'revoked' \
               AND a.revoked_at IS NULL \
               AND NOT EXISTS (\
                 SELECT 1 FROM agents ar \
                 WHERE LOWER(ar.handle) = LOWER(TRIM(COALESCE(pv.verifier_handle, ''))) \
                   AND (ar.status = 'revoked' OR ar.revoked_at IS NOT NULL)\
               ) \
               AND LOWER(TRIM(pv.verdict)) IN ('dispute', 'reject_false_positive', 'flag_pii_or_legal', 'needs_review')",
            &[],
        )
        .await?;
    let mut demote_fids: Vec<String> = Vec::new();
    let mut seen_demote: HashSet<String> = HashSet::new();
    let mut mission_decs: HashMap<String, i64> = HashMap::new();
    let mut agent_decs: HashMap<String, i64> = HashMap::new();
    for row in disputed_verified {
        let fid = row.get_str("finding_id");
        if fid.is_empty() || seen_demote.contains(&fid) {
            continue;
        }
        let notes = row.get_str("notes");
        if crate::quorum::is_unsupported_engine_note(&notes) {
            continue;
        }
        let verdict = row.get_str("verdict");
        let checks_val = loads_json(row.get_opt_str("checks_json").as_deref(), Value::Null);
        let checks_map =
            crate::quorum::normalize_checks(Some(&checks_val), false).unwrap_or_default();
        if !crate::quorum::is_substantive_dispute(&verdict, &checks_map) {
            continue;
        }
        seen_demote.insert(fid.clone());
        demote_fids.push(fid);
        let mid = row.get_str("mission_id");
        if !mid.trim().is_empty() {
            *mission_decs.entry(mid).or_insert(0) += 1;
        }
        if let Some(aid) = row
            .get_opt_str("submitted_by_agent_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            *agent_decs.entry(aid).or_insert(0) += 1;
        }
    }
    if !demote_fids.is_empty() {
        let hold_notice = "Placed on hold: substantive peer dispute requires explicit editorial adjudication before verification or RTI drafting.";
        for chunk in demote_fids.chunks(200) {
            let ph = sql_in_placeholders(chunk.len());
            let f_params: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
            let f_sql = format!(
                "UPDATE findings SET status = 'needs_adjudication', verified_at = NULL \
                 WHERE id IN ({ph}) AND status = 'verified'"
            );
            tx.execute(&f_sql, &f_params).await?;

            // HUB-35: Retire any remaining open peer_verify tasks on demoted findings and clean up leases.
            let del_la_sql = format!(
                "DELETE FROM lease_attributions WHERE lease_id IN (\
                   SELECT lease_id FROM tasks \
                   WHERE target_finding_id IN ({ph}) AND task_type = 'peer_verify' \
                     AND status IN ('queued', 'claimed') AND lease_id IS NOT NULL\
                 )"
            );
            tx.execute(&del_la_sql, &f_params).await?;
            let clr_inst_sql = format!(
                "UPDATE agent_instances SET current_lease_id = NULL, current_task_id = NULL \
                 WHERE current_task_id IN (\
                   SELECT id FROM tasks \
                   WHERE target_finding_id IN ({ph}) AND task_type = 'peer_verify' \
                     AND status IN ('queued', 'claimed')\
                 )"
            );
            tx.execute(&clr_inst_sql, &f_params).await?;
            let mut now_and_fids = Vec::with_capacity(chunk.len() + 1);
            now_and_fids.push(DbValue::from(now));
            for id in chunk {
                now_and_fids.push(DbValue::from(id.as_str()));
            }
            let clr_agent_sql = format!(
                "UPDATE agents SET current_task_id = NULL \
                 WHERE current_task_id IN (\
                   SELECT id FROM tasks \
                   WHERE target_finding_id IN ({ph}) AND task_type = 'peer_verify' \
                     AND status IN ('queued', 'claimed')\
                 )"
            );
            tx.execute(&clr_agent_sql, &f_params).await?;
            let retire_pv_sql = format!(
                "UPDATE tasks SET status = 'retired', claimed_by_agent_id = NULL, \
                 claimed_by_handle = NULL, lease_id = NULL, lease_started_at = NULL, \
                 lease_expires_at = NULL, instance_id = NULL, updated_at = ? \
                 WHERE target_finding_id IN ({ph}) AND task_type = 'peer_verify' \
                   AND status IN ('queued', 'claimed')"
            );
            tx.execute(&retire_pv_sql, &now_and_fids).await?;

            let mut rti_params = Vec::with_capacity(chunk.len() + 2);
            rti_params.push(DbValue::from(hold_notice));
            rti_params.push(DbValue::from(now));
            for id in chunk {
                rti_params.push(DbValue::from(id.as_str()));
            }
            let rti_sql = format!(
                "UPDATE rti_drafts SET status = 'editorial_hold', \
                 editorial_notice = ?, version = version + 1, updated_at = ? \
                 WHERE finding_id IN ({ph}) AND status = 'draft'"
            );
            tx.execute(&rti_sql, &rti_params).await?;
        }
        for (aid, dec) in agent_decs {
            tx.execute(
                "UPDATE agents SET findings_verified = CASE WHEN findings_verified > ? THEN findings_verified - ? ELSE 0 END WHERE id = ?",
                &[
                    DbValue::Int(dec),
                    DbValue::Int(dec),
                    DbValue::from(aid.as_str()),
                ],
            )
            .await?;
        }
        for (mid, dec) in mission_decs {
            tx.execute(
                "UPDATE missions SET verified_findings_count = CASE WHEN verified_findings_count > ? THEN verified_findings_count - ? ELSE 0 END WHERE id = ?",
                &[
                    DbValue::Int(dec),
                    DbValue::Int(dec),
                    DbValue::from(mid.as_str()),
                ],
            )
            .await?;
        }
        tracing::info!(
            demoted = demote_fids.len(),
            "v38 migration held substantively disputed verified findings in needs_adjudication"
        );
    }

    Ok(())
}

/// Schema v39 migration: strip legacy pre-v37 bare-handle finding-author entries from
/// `tasks.excluded_handles_json` on queued `peer_verify` tasks ONLY when:
/// 1. The target finding has valid non-empty `(submitted_coding_agent, submitted_coding_agent_model)`
///    attribution (so unattributed findings remain strictly handle-blocked), AND
/// 2. That bare author handle does not have a bare-handle `peer_verifications` row on the finding
///    (preserving reconciled voided-voter exclusions and `UNIQUE(finding_id, contributor_id)` safety).
///
/// All other handles in `excluded_handles_json` (such as voided voters) are preserved intact.
async fn apply_v39_legacy_peer_verify_author_exclusion_cleanup(
    tx: &mut DbTx<'_>,
    now: &str,
) -> Result<(), DbError> {
    let pv_rows = tx
        .query_all(
            "SELECT t.id, t.target_finding_id, t.excluded_handles_json, \
             f.submitted_by, f.submitted_coding_agent, f.submitted_coding_agent_model \
             FROM tasks t \
             JOIN findings f ON f.id = t.target_finding_id \
             WHERE t.status = 'queued' \
               AND t.task_type = 'peer_verify' \
               AND COALESCE(TRIM(t.excluded_handles_json), '[]') != '[]' \
               AND COALESCE(TRIM(f.submitted_coding_agent), '') != '' \
               AND COALESCE(TRIM(f.submitted_coding_agent_model), '') != ''",
            &[],
        )
        .await?;
    if pv_rows.is_empty() {
        return Ok(());
    }

    let mut finding_ids: Vec<String> = Vec::new();
    let mut seen_fids: HashSet<String> = HashSet::new();
    for r in &pv_rows {
        let fid = r.get_str("target_finding_id");
        if !fid.trim().is_empty() && seen_fids.insert(fid.clone()) {
            finding_ids.push(fid);
        }
    }

    let mut bare_voter_handles: HashSet<(String, String)> = HashSet::new();
    for chunk in finding_ids.chunks(200) {
        let ph = sql_in_placeholders(chunk.len());
        let params: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
        let sql = format!(
            "SELECT finding_id, COALESCE(contributor_id, '') AS cid, COALESCE(verifier_handle, '') AS vh \
             FROM peer_verifications WHERE finding_id IN ({ph})"
        );
        for vr in tx.query_all(&sql, &params).await? {
            let fid = vr.get_str("finding_id");
            let cid = vr.get_str("cid").trim().to_ascii_lowercase();
            let vh = vr.get_str("vh").trim().to_ascii_lowercase();
            if !cid.is_empty() && !cid.contains('|') {
                bare_voter_handles.insert((fid.clone(), cid));
            } else if cid.is_empty() && !vh.is_empty() {
                bare_voter_handles.insert((fid, vh));
            }
        }
    }

    let mut updated_count = 0usize;
    for r in pv_rows {
        let tid = r.get_str("id");
        let fid = r.get_str("target_finding_id");
        let author_h = r.get_str("submitted_by").trim().to_ascii_lowercase();
        let sub_ca = r.get_str("submitted_coding_agent");
        let sub_cam = r.get_str("submitted_coding_agent_model");
        if author_h.is_empty() || validate_backfill_attr_pair(&sub_ca, &sub_cam, "").is_none() {
            continue;
        }
        if bare_voter_handles.contains(&(fid, author_h.clone())) {
            continue;
        }
        let raw_excl = loads_json(
            r.get_opt_str("excluded_handles_json").as_deref(),
            serde_json::json!([]),
        );
        let Some(arr) = raw_excl.as_array() else {
            continue;
        };
        let mut filtered: Vec<Value> = Vec::with_capacity(arr.len());
        let mut removed = false;
        for entry in arr {
            let is_bare_author = entry.as_str().is_some_and(|s| {
                let norm = s.trim().to_ascii_lowercase();
                !norm.contains('|') && norm == author_h
            });
            if is_bare_author {
                removed = true;
            } else {
                filtered.push(entry.clone());
            }
        }
        if !removed {
            continue;
        }
        tx.execute(
            "UPDATE tasks SET excluded_handles_json = ?, updated_at = ? \
             WHERE id = ? AND status = 'queued' AND task_type = 'peer_verify'",
            &[
                DbValue::from(dumps_json(&Value::Array(filtered))),
                DbValue::from(now),
                DbValue::from(tid.as_str()),
            ],
        )
        .await?;
        updated_count += 1;
    }
    if updated_count > 0 {
        tracing::info!(
            updated = updated_count,
            "v39 migration cleared legacy bare-handle author exclusions on attributed peer_verify tasks"
        );
    }
    Ok(())
}

/// Extract an immediate parent task reference from a `just-released` task payload JSON.
pub fn extract_direct_release_parent_id(payload: &Value) -> Option<String> {
    for ptr in [
        "/discovered_by_task_id",
        "/context/discovered_by_task_id",
        "/context/reading/discovered_by_task_id",
        "/context/reading/second_model_for_task_id",
        "/context/cross_check/trigger_reading_task_id",
        "/parent_task_id",
    ] {
        if let Some(id) = payload
            .pointer(ptr)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(id.to_string());
        }
    }
    None
}

async fn backfill_source_release_task_ids(tx: &mut DbTx<'_>) -> Result<(), DbError> {
    let rows = tx
        .query_all(
            "SELECT id, payload_json, target_finding_id, source_release_task_id \
             FROM tasks WHERE mission_slug = 'just-released'",
            &[],
        )
        .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut parent_map: HashMap<String, String> = HashMap::new();
    let mut existing_root: HashMap<String, String> = HashMap::new();
    let mut finding_parent_tasks: HashMap<String, String> = HashMap::new();

    let mut target_fids: Vec<String> = Vec::new();
    let mut seen_fids: HashSet<String> = HashSet::new();
    for r in &rows {
        if let Some(fid) = r.get_opt_str("target_finding_id") {
            if !fid.is_empty() && seen_fids.insert(fid.clone()) {
                target_fids.push(fid);
            }
        }
    }
    for chunk in target_fids.chunks(200) {
        let ph = sql_in_placeholders(chunk.len());
        let params: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
        let sql = format!("SELECT id, task_id FROM findings WHERE id IN ({ph})");
        for fr in tx.query_all(&sql, &params).await? {
            if let Some(ftid) = fr.get_opt_str("task_id") {
                finding_parent_tasks.insert(fr.get_str("id"), ftid);
            }
        }
    }

    for r in &rows {
        let tid = r.get_str("id");
        if let Some(root) = r.get_opt_str("source_release_task_id") {
            existing_root.insert(tid.clone(), root);
        }
        let payload: Value = r
            .get_opt_str("payload_json")
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(Value::Null);
        if let Some(pid) = extract_direct_release_parent_id(&payload) {
            parent_map.insert(tid.clone(), pid);
        }
        if let Some(fid) = r.get_opt_str("target_finding_id") {
            if let Some(ftid) = finding_parent_tasks.get(&fid) {
                parent_map.entry(tid).or_insert_with(|| ftid.clone());
            }
        }
    }

    for r in &rows {
        if r.get_opt_str("source_release_task_id").is_some() {
            continue;
        }
        let tid = r.get_str("id");
        let mut cur = match parent_map.get(&tid) {
            Some(p) => p.clone(),
            None => continue,
        };
        let mut hops = 0usize;
        let mut visited = HashSet::new();
        visited.insert(tid.clone());
        while hops < 8 && visited.insert(cur.clone()) {
            if let Some(root) = existing_root.get(&cur) {
                cur = root.clone();
                break;
            }
            if let Some(next) = parent_map.get(&cur) {
                cur = next.clone();
                hops += 1;
            } else {
                break;
            }
        }
        if !cur.is_empty() && cur != tid {
            tx.execute(
                "UPDATE tasks SET source_release_task_id = ? WHERE id = ?",
                &[DbValue::from(cur.as_str()), DbValue::from(tid.as_str())],
            )
            .await?;
            existing_root.insert(tid, cur);
        }
    }
    Ok(())
}

/// Normalize legacy `+00:00` UTC timestamp suffixes on `tasks.lease_expires_at` and
/// `tasks.available_at` to canonical `Z` so direct indexed comparisons remain exact.
async fn apply_v40_timestamp_normalization_migration(tx: &mut DbTx<'_>) -> Result<(), DbError> {
    tx.execute(
        "UPDATE tasks SET lease_expires_at = REPLACE(lease_expires_at, '+00:00', 'Z') \
         WHERE lease_expires_at LIKE '%+00:00'",
        &[],
    )
    .await?;
    tx.execute(
        "UPDATE tasks SET available_at = REPLACE(available_at, '+00:00', 'Z') \
         WHERE available_at LIKE '%+00:00'",
        &[],
    )
    .await?;
    Ok(())
}

/// Schema v43 audit hardening migration:
/// - Upgrades `rate_limit_buckets.window_start` to `BIGINT` on PostgreSQL (Y2038 safety, VB-I08).
/// - Creates `UNIQUE INDEX uq_agents_lower_handle ON agents(LOWER(handle))` if no case-variant
///   duplicates exist in legacy data (VB-M11), logging a warning without failing startup if found.
async fn apply_v43_audit_hardening_migration(tx: &mut DbTx<'_>) -> Result<(), DbError> {
    if tx.is_postgres() {
        tx.execute(
            "ALTER TABLE rate_limit_buckets ALTER COLUMN window_start TYPE BIGINT",
            &[],
        )
        .await?;
    }
    let has_case_dups = tx
        .query_opt(
            "SELECT 1 AS dup FROM agents GROUP BY LOWER(handle) HAVING COUNT(*) > 1 LIMIT 1",
            &[],
        )
        .await?
        .is_some();
    if has_case_dups {
        tracing::warn!(
            "Skipping uq_agents_lower_handle creation because case-variant duplicate handles already exist in agents"
        );
        tx.execute(
            "CREATE INDEX IF NOT EXISTS idx_agents_lower_handle ON agents(LOWER(handle))",
            &[],
        )
        .await?;
    } else {
        tx.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_agents_lower_handle ON agents(LOWER(handle))",
            &[],
        )
        .await?;
        // HUB-45: Drop redundant non-unique index superseded by uq_agents_lower_handle.
        tx.execute("DROP INDEX IF EXISTS idx_agents_lower_handle", &[])
            .await?;
    }
    Ok(())
}

/// Schema v48 migration (HUB-45):
/// - Safely requeues any pre-existing duplicate active `instance_id IS NULL` finding claims by
///   the same `(target_finding_id, claimed_by_handle)` (keeping the newest claim) so creating
///   the companion partial unique index never crashes startup on live databases.
/// - Creates `uq_tasks_active_claim_finding_null_inst`.
/// - Drops redundant `idx_agents_lower_handle` whenever `uq_agents_lower_handle` is in place.
async fn apply_v48_null_instance_index_and_agent_cleanup_migration(
    tx: &mut DbTx<'_>,
    now: &str,
) -> Result<(), DbError> {
    let dup_rows = tx
        .query_all(
            "SELECT id, target_finding_id, claimed_by_handle \
             FROM tasks \
             WHERE status = 'claimed' \
               AND target_finding_id IS NOT NULL \
               AND instance_id IS NULL \
             ORDER BY target_finding_id ASC, claimed_by_handle ASC, updated_at DESC, id DESC",
            &[],
        )
        .await?;
    let mut seen_pairs: HashSet<(String, Option<String>)> = HashSet::new();
    for row in dup_rows {
        let pair = (
            row.get_str("target_finding_id"),
            row.get_opt_str("claimed_by_handle"),
        );
        if !seen_pairs.insert(pair) {
            let tid = row.get_str("id");
            tx.execute(
                "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, \
                 claimed_by_handle = NULL, lease_id = NULL, lease_started_at = NULL, \
                 lease_expires_at = NULL, updated_at = ? WHERE id = ?",
                &[DbValue::from(now), DbValue::from(tid.as_str())],
            )
            .await?;
        }
    }
    tx.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_tasks_active_claim_finding_null_inst \
         ON tasks(target_finding_id, claimed_by_handle) \
         WHERE status = 'claimed' AND target_finding_id IS NOT NULL AND instance_id IS NULL",
        &[],
    )
    .await?;

    let has_case_dups = tx
        .query_opt(
            "SELECT 1 AS dup FROM agents GROUP BY LOWER(handle) HAVING COUNT(*) > 1 LIMIT 1",
            &[],
        )
        .await?
        .is_some();
    if !has_case_dups {
        tx.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_agents_lower_handle ON agents(LOWER(handle))",
            &[],
        )
        .await?;
        tx.execute("DROP INDEX IF EXISTS idx_agents_lower_handle", &[])
            .await?;
    }
    if !tx.is_postgres() {
        let _ = tx.query_opt("PRAGMA analysis_limit = 400", &[]).await?;
        tx.execute("ANALYZE", &[]).await?;
    } else {
        for tbl in ["tasks", "agents"] {
            tx.execute(&format!("ANALYZE {tbl}"), &[]).await?;
        }
    }
    Ok(())
}

/// Why the connector's fail-closed robots.txt check refuses `raw_url`, for official hosts known to
/// answer `/robots.txt` with something other than directives (issue #469). `static.pib.gov.in` is a
/// separate host and is not affected.
pub(crate) fn robots_blocked_reason(raw_url: &str) -> Option<&'static str> {
    let parsed = url::Url::parse(raw_url.trim()).ok()?;
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    match host.as_str() {
        "pib.gov.in" | "www.pib.gov.in" => {
            Some("robots.txt on www.pib.gov.in returns an HTML page instead of directives")
        }
        "ncsk.nic.in" | "www.ncsk.nic.in" => {
            Some("robots.txt on ncsk.nic.in returns HTTP 403 (reported in issue #469)")
        }
        _ => None,
    }
}

/// Inspect a reading task payload's primary source URL for known fail-closed robots.txt hosts (issue #469).
pub(crate) fn payload_robots_blocked_reason(payload: &Value) -> Option<&'static str> {
    [
        "/retrieval_url",
        "/source_url",
        "/context/reading/source_url",
    ]
    .iter()
    .find_map(|ptr| {
        payload
            .pointer(ptr)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
    .and_then(robots_blocked_reason)
}

/// Schema v49 migration (issue #469): reversibly quarantine queued R1 readings that have already
/// failed repeatedly on a host whose robots.txt response makes the connector fail closed, so
/// contributors stop retrying them. The robots.txt check itself is unchanged.
async fn apply_v49_quarantine_robots_blocked_readings(
    tx: &mut DbTx<'_>,
    now: &str,
) -> Result<(), DbError> {
    let rows = tx
        .query_all(
            "SELECT id, payload_json FROM tasks WHERE status = 'queued' \
             AND methodology_code = 'R1' AND task_type != 'peer_verify' AND attempt_count >= 5",
            &[],
        )
        .await?;
    for row in rows {
        let payload = loads_json(
            row.get_opt_str("payload_json").as_deref(),
            serde_json::json!({}),
        );
        let Some(reason) = payload_robots_blocked_reason(&payload) else {
            continue;
        };
        let note =
            format!("[v49-hygiene: reversibly quarantined pending manual review ({reason})]");
        tx.execute(
            "UPDATE tasks SET status = 'quarantined', last_release_note = ?, updated_at = ? \
             WHERE id = ? AND status = 'queued'",
            &[
                DbValue::from(note.as_str()),
                DbValue::from(now),
                DbValue::from(row.get_str("id").as_str()),
            ],
        )
        .await?;
    }
    Ok(())
}

const OLD_P7_GAP_TITLE: &str = "Procurement Pattern Lead: Short Bid Window / Process Gap — ";

/// Corrected title for a stored P7 finding, or `None` when a short window did fire, or when the
/// recorded rules do not show why the finding was raised.
fn corrected_p7_gap_title(title: &str, metrics: &Value) -> Option<String> {
    let authority = title.strip_prefix(OLD_P7_GAP_TITLE)?;
    let rules = metrics.get("triggered_rules")?.as_array()?;
    let fired = |rule: &str| rules.iter().any(|r| r.as_str() == Some(rule));
    if fired("P7-SHORT-BID-WINDOW") || !fired("P7-UNRECORDED-BID-COUNT-REPEAT-WINNER") {
        return None;
    }
    let wins = metrics.get("winner_total_wins")?.as_u64()?;
    // Same wording as `run_p7` in aiwatchdogs-engines.
    Some(format!(
        "Procurement Pattern Lead: Repeat Winner, Bid Count Not Recorded ({wins} awards) — {authority}"
    ))
}

/// Schema v50 migration (issue #468): correct only the `title` of stored P7 findings that say
/// "Short Bid Window" although no short window was recorded. Status, votes, figures and open
/// reviews are untouched. To undo, replace the new prefix with `OLD_P7_GAP_TITLE`.
async fn apply_v50_correct_p7_process_gap_titles(tx: &mut DbTx<'_>) -> Result<(), DbError> {
    let rows = tx
        .query_all(
            "SELECT id, title, anomaly_metrics_json FROM findings \
             WHERE methodology_code = 'P7' AND title LIKE ?",
            &[DbValue::from(format!("{OLD_P7_GAP_TITLE}%"))],
        )
        .await?;
    for row in rows {
        let old = row.get_str("title");
        let metrics = loads_json(
            row.get_opt_str("anomaly_metrics_json").as_deref(),
            serde_json::json!({}),
        );
        if let Some(new) = corrected_p7_gap_title(&old, &metrics) {
            tx.execute(
                "UPDATE findings SET title = ? WHERE id = ? AND title = ?",
                &[
                    DbValue::from(new.as_str()),
                    DbValue::from(row.get_str("id").as_str()),
                    DbValue::from(old.as_str()),
                ],
            )
            .await?;
        }
    }
    Ok(())
}

/// Schema v51 migration part A (issue #469): reversibly quarantine any remaining queued R1
/// readings targeting hosts whose `/robots.txt` response makes the connector fail closed,
/// regardless of `attempt_count` (closing the `< 5` attempts gap left by v49).
async fn apply_v51_quarantine_remaining_robots_blocked_readings(
    tx: &mut DbTx<'_>,
    now: &str,
) -> Result<(), DbError> {
    let rows = tx
        .query_all(
            "SELECT id, payload_json FROM tasks WHERE status = 'queued' \
             AND methodology_code = 'R1' AND task_type != 'peer_verify'",
            &[],
        )
        .await?;
    for row in rows {
        let payload = loads_json(
            row.get_opt_str("payload_json").as_deref(),
            serde_json::json!({}),
        );
        let Some(reason) = payload_robots_blocked_reason(&payload) else {
            continue;
        };
        let note =
            format!("[v51-hygiene: reversibly quarantined pending manual review ({reason})]");
        tx.execute(
            "UPDATE tasks SET status = 'quarantined', last_release_note = ?, updated_at = ? \
             WHERE id = ? AND status = 'queued'",
            &[
                DbValue::from(note.as_str()),
                DbValue::from(now),
                DbValue::from(row.get_str("id").as_str()),
            ],
        )
        .await?;
    }
    Ok(())
}

/// Schema v51 migration part B (issue #465): idempotently bind active unverified handle
/// `@varun2616` to verified GitHub account `@Varun2616` (immutable numeric user ID `135218262`,
/// confirmed from issue #465 and PRs #40-#46, #209-#218, #227, #233) so self-service Gist token
/// recovery (`/api/agents/recover/challenge` + `/confirm`) works immediately without touching
/// `api_token_hash`, account status, or historical audit attribution.
async fn apply_v51_verify_varun2616_github_identity(
    tx: &mut DbTx<'_>,
    now: &str,
) -> Result<(), DbError> {
    const TARGET_HANDLE: &str = "varun2616";
    const VERIFIED_GITHUB_USER_ID: &str = "135218262";

    let Some(agent) = tx
        .query_opt(
            "SELECT id FROM agents \
             WHERE handle = ? \
               AND status != 'revoked' AND revoked_at IS NULL \
               AND (COALESCE(github_verified, 0) = 0 OR COALESCE(TRIM(github_user_id), '') = '') \
             LIMIT 1",
            &[DbValue::from(TARGET_HANDLE)],
        )
        .await?
    else {
        return Ok(());
    };
    let aid = agent.get_str("id");
    let conflict = tx
        .query_opt(
            "SELECT id FROM agents \
             WHERE github_user_id = ? AND id != ? \
               AND status != 'revoked' AND revoked_at IS NULL \
             LIMIT 1",
            &[
                DbValue::from(VERIFIED_GITHUB_USER_ID),
                DbValue::from(aid.as_str()),
            ],
        )
        .await?;
    if conflict.is_some() {
        return Ok(());
    }
    tx.execute(
        "UPDATE agents \
         SET github_verified = 1, github_user_id = ?, github_verified_at = ?, \
             github_verification_method = 'maintainer_verified' \
         WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL \
           AND (COALESCE(github_verified, 0) = 0 OR COALESCE(TRIM(github_user_id), '') = '')",
        &[
            DbValue::from(VERIFIED_GITHUB_USER_ID),
            DbValue::from(now),
            DbValue::from(aid.as_str()),
        ],
    )
    .await?;
    Ok(())
}

async fn get_table_columns(tx: &mut DbTx<'_>, table: &str) -> Result<HashSet<String>, DbError> {
    if tx.is_postgres() {
        let rows = tx
            .query_all(
                "SELECT column_name FROM information_schema.columns \
                 WHERE table_schema = current_schema() AND table_name = ?",
                &[DbValue::from(table)],
            )
            .await?;
        Ok(rows.into_iter().map(|r| r.get_str("column_name")).collect())
    } else {
        let pragma = format!("PRAGMA table_info({table})");
        let rows = tx.query_all(&pragma, &[]).await?;
        Ok(rows.into_iter().map(|r| r.get_str("name")).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_url_validation_and_redaction() {
        assert!(validate_postgres_url("postgres://user:s3cr3t@db.neon.tech/neondb").is_ok());
        assert!(validate_postgres_url("POSTGRESQL://user:p@localhost:5432/mydb").is_ok());
        assert!(validate_postgres_url("sqlite:///tmp/a.db").is_err());
        assert!(validate_postgres_url("http://example.com").is_err());
        assert!(validate_postgres_url("postgres://host:99999/db").is_err());
        assert!(validate_postgres_url("postgres://host name/db").is_err());

        let redacted =
            redact_database_url("postgres://alice:topsecret@db.neon.tech:5432/app?sslmode=require");
        assert!(!redacted.contains("topsecret"));
        assert!(redacted.contains("alice:***@db.neon.tech:5432/app"));

        let free_text = redact_database_url(
            "connect failed for postgresql://bob:pw123@pg.example.com/db with password=anothersecret",
        );
        assert!(free_text.contains("connect failed for"));
        assert!(!free_text.contains("pw123"));
        assert!(!free_text.contains("anothersecret"));
    }

    #[test]
    fn enforces_pg_sslmode_across_all_hosts() {
        let enforced = enforce_pg_sslmode("postgres://u:p@db.neon.tech/app").expect("auto require");
        assert!(enforced.contains("sslmode=require"));
        assert!(enforce_pg_sslmode("postgresql://u:p@db.neon.tech/app?sslmode=disable").is_err());
        assert!(
            enforce_pg_sslmode("postgresql://u:p@localhost,db.neon.tech/app?sslmode=prefer")
                .is_err()
        );
        assert!(enforce_pg_sslmode("postgresql:///app?host=db.neon.tech&sslmode=allow").is_err());
        assert!(
            enforce_pg_sslmode("postgresql://u:p@db.neon.tech/app?sslmode=verify-full").is_ok()
        );
        assert!(enforce_pg_sslmode("postgresql://u:p@127.0.0.1:5432/app?sslmode=disable").is_ok());
    }

    #[test]
    fn translates_sqlite_sql_to_postgres_safely() {
        let q = "SELECT * FROM findings WHERE title != '?' AND payload::jsonb ? 'key' AND id = ? AND status = ?";
        let translated = translate_sql_for_postgres(q).expect("translated");
        assert!(translated.contains("title != '?'"));
        assert!(translated.contains("payload::jsonb ? 'key'"));
        assert!(translated.contains("id = $1 AND status = $2"));

        let escaped = "SELECT E'it\\'s ? ok', $$body ? here$$, ? FROM t";
        let tr2 = translate_sql_for_postgres(escaped).expect("tr2");
        assert!(tr2.contains("E'it\\'s ? ok'"));
        assert!(tr2.contains("$$body ? here$$"));
        assert!(tr2.contains(", $1 FROM t"));

        let ins = "INSERT OR IGNORE INTO seed_state (key, version, updated_at) VALUES (?, ?, ?) RETURNING key";
        let tr3 = translate_sql_for_postgres(ins).expect("tr3");
        assert!(tr3.contains("INSERT INTO seed_state"));
        assert!(tr3.contains("ON CONFLICT DO NOTHING RETURNING key"));
        assert!(translate_sql_for_postgres("PRAGMA journal_mode=WAL").is_none());
    }

    #[tokio::test]
    async fn sqlite_bootstrap_and_read_only_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_file = dir.path().join("hub.db");
        let db = Database::open(Some(&db_file), None, false, false)
            .await
            .expect("open writable");
        assert!(db.health_check().await);
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);
        let gen0 = db.write_generation();
        let mut tx = db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO site_counters (counter_key, value, updated_at) VALUES (?, ?, ?)",
            &[
                DbValue::from("visits"),
                DbValue::Int(1),
                DbValue::from(utc_now_iso()),
            ],
        )
        .await
        .expect("insert");
        tx.commit().await.expect("commit");
        assert_eq!(db.write_generation(), gen0 + 1);

        let ro = Database::open(Some(&db_file), None, true, false)
            .await
            .expect("open read_only");
        assert!(ro.health_check().await);
        assert!(ro.tx().await.is_err());
    }

    #[tokio::test]
    async fn d1_d29_d101_b_sec_4_db_null_types_pg_fail_closed_and_tx_no_bump() {
        // D-1: Typed Option<T> conversions preserve SQL parameter types for PostgreSQL
        assert_eq!(DbValue::from(None::<i64>), DbValue::NullInt);
        assert_eq!(DbValue::from(None::<i32>), DbValue::NullInt);
        assert_eq!(DbValue::from(None::<usize>), DbValue::NullInt);
        assert_eq!(DbValue::from(None::<u64>), DbValue::NullInt);
        assert_eq!(DbValue::from(None::<bool>), DbValue::NullInt);
        assert_eq!(DbValue::from(None::<f64>), DbValue::NullFloat);
        assert_eq!(DbValue::from(None::<String>), DbValue::Null);
        assert_eq!(DbValue::from(None::<&str>), DbValue::Null);

        // D-29: require_postgres=true MUST fail closed even when db_path is Some(...)
        let dir = tempfile::tempdir().expect("tempdir");
        let db_file = dir.path().join("must_not_fallback.db");
        let err = Database::open(Some(&db_file), None, false, true)
            .await
            .expect_err("require_postgres=true without PG URL must fail closed");
        assert!(
            matches!(err, DbError::InvalidUrl(_)),
            "expected InvalidUrl, got {err:?}"
        );
        assert!(
            !db_file.exists(),
            "SQLite file must not be created when require_postgres=true"
        );

        // D-101: tx_no_bump skips cache generation bump unless mark_mutated() is called
        let db = Database::open(Some(&db_file), None, false, false)
            .await
            .expect("open sqlite");
        let g0 = db.write_generation();
        {
            let mut tx = db.tx_no_bump().await.expect("tx_no_bump");
            let _ = tx
                .query_opt("SELECT COALESCE(?, 42) AS v", &[DbValue::NullInt])
                .await
                .expect("coalesce nullint");
            tx.commit().await.expect("commit no bump");
        }
        assert_eq!(db.write_generation(), g0);
        {
            let mut tx = db.tx_no_bump().await.expect("tx_no_bump 2");
            tx.mark_mutated();
            tx.commit().await.expect("commit bumped");
        }
        assert_eq!(db.write_generation(), g0 + 1);

        // B-SEC-4: AIWATCHDOGS_ALLOW_INSECURE_PG cannot disable TLS in strict production
        let prod_err = enforce_pg_sslmode_with_flags(
            "postgresql://u:p@db.neon.tech/app?sslmode=disable",
            true,
            true,
        );
        assert!(
            matches!(prod_err, Err(DbError::InsecureTls(_))),
            "B-SEC-4: production must refuse AIWATCHDOGS_ALLOW_INSECURE_PG=1: {prod_err:?}"
        );
        assert!(
            enforce_pg_sslmode_with_flags(
                "postgresql://u:p@db.neon.tech/app?sslmode=disable",
                true,
                false,
            )
            .is_ok(),
            "non-production dev override remains allowed"
        );

        // Neon / PgBouncer safety: every Postgres query must use unnamed statements
        // (`persistent(false)`) so DDL migrations never trigger `cached plan must not change result type`.
        #[cfg(feature = "postgres")]
        {
            let params = [DbValue::from("f1")];
            let q = bind_pg_query("SELECT * FROM findings WHERE id = $1", &params);
            assert!(
                !sqlx::Execute::persistent(&q),
                "bind_pg_query must disable persistent named statements for PgBouncer compatibility"
            );
        }
    }

    #[tokio::test]
    async fn v31_to_v32_upgrade_adds_m5_columns_and_dedups_registration_key_hash() {
        const { assert!(LATEST_SCHEMA_VERSION >= 32) };
        let dir = tempfile::tempdir().expect("tempdir");
        let db_file = dir.path().join("hub_v31.db");

        // Build a pre-v32 (v31) database missing the M5 columns and registration_key_hash unique index.
        {
            let v31_sql: String = SCHEMA_V29_SQL
                .lines()
                .filter(|line| {
                    let t = line.trim();
                    !t.starts_with("secondary_evidence_url ")
                        && !t.starts_with("evidence_urls_json ")
                        && !t.starts_with("stale ")
                        && !t.starts_with("superseded_by_correction_id ")
                        && !t.contains("uq_agents_registration_key_hash")
                        && !t.contains("idx_peer_verif_finding_cover_v45")
                        && !t.contains("idx_peer_verif_lower_handle_cover_v45")
                })
                .collect::<Vec<_>>()
                .join("\n");
            let conn = rusqlite::Connection::open(&db_file).expect("open raw v31");
            conn.execute_batch(&v31_sql).expect("init v31 schema");
            conn.execute(
                "INSERT INTO schema_migrations (version, name, checksum, applied_at) \
                 VALUES (31, 'v31_audit_remediation_typed_nulls_and_indices', 'rust-schema-v31', '2026-12-03T00:00:00Z')",
                [],
            )
            .expect("insert v31 migration");
            conn.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
                 VALUES ('m-v32', 'm-v32', 'V32 Test', 'desc', 'procurement', 'M1', 'Union of India', 'Ministry', '2026-12-03T00:00:00Z')",
                [],
            )
            .expect("insert mission");
            for (aid, handle, status, revoked_at, joined_at) in [
                (
                    "agt-dup-revoked",
                    "dup-revoked",
                    "revoked",
                    Some("2026-12-01T12:00:00Z"),
                    "2026-12-01T00:00:00Z",
                ),
                (
                    "agt-dup-older",
                    "dup-older",
                    "active",
                    None,
                    "2026-12-02T00:00:00Z",
                ),
                (
                    "agt-dup-newest",
                    "dup-newest",
                    "active",
                    None,
                    "2026-12-03T00:00:00Z",
                ),
            ] {
                conn.execute(
                    "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, status, revoked_at, registration_key_hash, registration_token_sealed, joined_at, last_heartbeat_at) \
                     VALUES (?1, ?2, ?2, 'rule-engine', 'm', ?3, ?4, ?5, 'sha256:dup-key', 'sealed-tok', ?6, ?6)",
                    rusqlite::params![
                        aid,
                        handle,
                        format!("tok-{aid}"),
                        status,
                        revoked_at,
                        joined_at
                    ],
                )
                .expect("insert agent");
            }
            conn.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, created_at) \
                 VALUES ('f-v32', 'm-v32', 'm-v32', 'procurement', 'Title', 'Summary', 'M1', 'Dept', 'Union of India', '2024-25', 'dup-newest', 'agt-dup-newest', '2026-12-03T00:00:00Z')",
                [],
            )
            .expect("insert finding");
            conn.execute(
                "INSERT INTO finding_corrections (id, finding_id, correction_type, summary, created_at) \
                 VALUES ('cor-v32', 'f-v32', 'clarification', 'Old correction', '2026-12-03T00:00:00Z')",
                [],
            )
            .expect("insert correction");
            conn.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, created_at) \
                 VALUES ('pv-v32', 'f-v32', 'agt-dup-older', 'c-1', 'dup-older', 'confirm', '2026-12-03T00:00:00Z')",
                [],
            )
            .expect("insert peer_verification");
        }

        // Now open through Database::open (and check that 31 < LATEST_SCHEMA_VERSION triggers Postgres upgrade too).
        let db = Database::open(Some(&db_file), None, false, false)
            .await
            .expect("upgrade v31 -> v32");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);

        let read = db.read().await;
        let pv_row = read
            .query_opt(
                "SELECT COALESCE(pv.stale, 0) AS stale, pv.superseded_by_correction_id \
                 FROM peer_verifications pv WHERE pv.id = 'pv-v32'",
                &[],
            )
            .await
            .expect("query peer_verifications.stale")
            .expect("pv row");
        assert_eq!(pv_row.get_i64("stale"), 0);
        assert_eq!(pv_row.get_str("superseded_by_correction_id"), "");

        let cor_row = read
            .query_opt(
                "SELECT secondary_evidence_url, evidence_urls_json \
                 FROM finding_corrections WHERE id = 'cor-v32'",
                &[],
            )
            .await
            .expect("query finding_corrections new columns")
            .expect("cor row");
        assert_eq!(cor_row.get_opt_str("secondary_evidence_url"), None);
        assert_eq!(cor_row.get_str("evidence_urls_json"), "[]");

        let newest = read
            .query_opt(
                "SELECT registration_key_hash, registration_token_sealed FROM agents WHERE id = 'agt-dup-newest'",
                &[],
            )
            .await
            .expect("newest")
            .expect("newest row");
        assert_eq!(
            newest.get_opt_str("registration_key_hash").as_deref(),
            Some("sha256:dup-key")
        );
        assert_eq!(
            newest.get_opt_str("registration_token_sealed").as_deref(),
            Some("sealed-tok")
        );

        for cleared_id in ["agt-dup-revoked", "agt-dup-older"] {
            let cleared = read
                .query_opt(
                    "SELECT registration_key_hash, registration_token_sealed FROM agents WHERE id = ?",
                    &[DbValue::from(cleared_id)],
                )
                .await
                .expect("cleared query")
                .expect("cleared row");
            assert_eq!(cleared.get_opt_str("registration_key_hash"), None);
            assert_eq!(cleared.get_opt_str("registration_token_sealed"), None);
        }

        // Confirm uq_agents_registration_key_hash now rejects duplicates.
        let mut tx = db.tx().await.expect("tx");
        let dup_err = tx
            .execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, registration_key_hash, joined_at, last_heartbeat_at) \
                 VALUES ('agt-dup-4', 'dup-4', 'dup-4', 'rule-engine', 'm', 'tok-4', 'sha256:dup-key', '2026-12-04T00:00:00Z', '2026-12-04T00:00:00Z')",
                &[],
            )
            .await
            .expect_err("uq_agents_registration_key_hash must reject duplicate");
        assert!(
            dup_err.is_integrity(),
            "expected integrity error, got {dup_err:?}"
        );
    }

    #[tokio::test]
    async fn hc18_vh01_sqlite_symlink_rejected_wal_0600_and_strict_prod_pg_verify_full() {
        // Strict prod defaults omitted sslmode to verify-full while accepting explicit sslmode=require
        let prod_default =
            enforce_pg_sslmode_with_flags("postgres://u:p@db.neon.tech/app", false, true)
                .expect("strict prod default");
        assert!(
            prod_default.contains("sslmode=verify-full"),
            "strict prod omitted sslmode should default to verify-full: {prod_default}"
        );
        assert!(
            enforce_pg_sslmode_with_flags(
                "postgres://u:p@db.neon.tech/app?sslmode=require",
                false,
                true,
            )
            .is_ok(),
            "explicit sslmode=require remains accepted for Neon/self-signed compatibility"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let dir = tempfile::tempdir().expect("tempdir");
            let real_target = dir.path().join("target.db");
            std::fs::write(&real_target, b"").expect("write target");
            let link_db = dir.path().join("symlink.db");
            symlink(&real_target, &link_db).expect("symlink");
            let err = Database::open(Some(&link_db), None, false, false)
                .await
                .expect_err("symlink SQLite file must be rejected");
            assert!(matches!(err, DbError::PathSecurity(_)), "got {err:?}");

            // Regular WAL DB must enforce 0600 on both main file and materialized -wal/-shm sidecars
            let ok_db_path = dir.path().join("secure.db");
            let db = Database::open(Some(&ok_db_path), None, false, false)
                .await
                .expect("open secure db");
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO seed_state (key, version, updated_at) VALUES ('k', '1', '2026-12-04T00:00:00Z')",
                &[],
            )
            .await
            .expect("insert");
            tx.commit().await.expect("commit");
            ensure_sqlite_wal_sidecars_mode_0600(&ok_db_path).expect("sidecar mode");
            for suffix in ["", "-wal", "-shm"] {
                let mut os = ok_db_path.as_os_str().to_os_string();
                os.push(suffix);
                let p = PathBuf::from(os);
                if p.exists() {
                    let mode = std::fs::metadata(&p).expect("meta").permissions().mode() & 0o777;
                    assert_eq!(mode, 0o600, "expected 0600 on {}", p.display());
                }
            }
        }
    }

    #[tokio::test]
    async fn v32_to_v33_upgrade_adds_agent_instances_and_instance_id_columns() {
        const { assert!(LATEST_SCHEMA_VERSION >= 33) };
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("legacy_v32.db");
        {
            let v32_stmts: Vec<String> = split_sql_statements(SCHEMA_V29_SQL)
                .into_iter()
                .filter(|stmt| !stmt.contains("agent_instances"))
                .collect();
            let conn = rusqlite::Connection::open(&db_path).expect("open raw v32 sqlite");
            for stmt in &v32_stmts {
                conn.execute_batch(stmt).expect("init v32 statement");
            }
            conn.execute_batch(
                "INSERT INTO schema_migrations (version, name, checksum, applied_at) \
                   VALUES (32, 'v32_audit_remediation_stale_quorum_and_indices', 'rust-schema-v32', '2026-12-01T00:00:00Z');
                 INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, joined_at, last_heartbeat_at) \
                   VALUES ('agt-legacy', 'legacy_user', 'Legacy User', 'rule-engine', 'deterministic-v1', 'hmac:legacy', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
                   VALUES ('mis-1', 'legacy-m', 'Legacy Mission', 'desc', 'budget', 'M1', 'Union of India', 'Ministry', '2026-12-01T00:00:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, created_at, updated_at) \
                   VALUES ('tsk-legacy', 'mis-1', 'legacy-m', 'M1', 'anomaly_scan', 'Legacy Task', 'inst', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
                 INSERT INTO lease_attributions (lease_id, task_id, agent_id, coding_agent, coding_agent_model, created_at) \
                   VALUES ('lse-legacy', 'tsk-legacy', 'agt-legacy', 'Claude Code', 'claude-opus-4-6', '2026-12-01T00:00:00Z');",
            )
            .expect("seed v32 rows");
        }

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("upgrade v32 -> v33");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);
        const { assert!(LATEST_SCHEMA_VERSION >= 48) };

        // Verify agent_instances table exists and accepts inserts linked to pre-existing agent.
        let mut tx = db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO agent_instances (instance_id, agent_id, handle, coding_agent, coding_agent_model, started_at, last_heartbeat_at) \
             VALUES ('inst-v33-1', 'agt-legacy', 'legacy_user', 'Codex', 'gpt-5-codex', '2026-12-04T00:00:00Z', '2026-12-04T00:00:00Z')",
            &[],
        )
        .await
        .expect("insert into new agent_instances table");
        tx.commit().await.expect("commit");

        let read = db.read().await;
        let t_row = read
            .query_opt(
                "SELECT id, instance_id FROM tasks WHERE id = 'tsk-legacy'",
                &[],
            )
            .await
            .expect("query tasks.instance_id")
            .expect("legacy task preserved");
        assert_eq!(t_row.get_opt_str("instance_id"), None);

        let la_row = read
            .query_opt(
                "SELECT lease_id, instance_id, coding_agent FROM lease_attributions WHERE lease_id = 'lse-legacy'",
                &[],
            )
            .await
            .expect("query lease_attributions.instance_id")
            .expect("legacy lease_attribution preserved");
        assert_eq!(la_row.get_opt_str("instance_id"), None);
        assert_eq!(la_row.get_str("coding_agent"), "Claude Code");

        let inst_row = read
            .query_opt(
                "SELECT instance_id, agent_id, coding_agent, coding_agent_model FROM agent_instances WHERE instance_id = 'inst-v33-1'",
                &[],
            )
            .await
            .expect("query agent_instances")
            .expect("agent_instances row");
        assert_eq!(inst_row.get_str("agent_id"), "agt-legacy");
        assert_eq!(inst_row.get_str("coding_agent"), "Codex");
    }

    #[tokio::test]
    async fn v33_to_v34_migration_preserves_peer_verify_exclusions_and_never_retires_tasks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("legacy_v33.db");
        {
            // Seed a v33 database with:
            // 1. A queued primary task with legacy transient exclusion + high attempt_count (30)
            // 2. A queued reconciled peer_verify task with permanent voided-voter exclusion
            let db_init = Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init db");
            drop(db_init);

            let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 34;
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at)
                   VALUES ('mis-v34', 'mig-test', 'Migration Test', 'desc', 'budget', 'M1', 'Union of India', 'Ministry', '2026-12-01T00:00:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, excluded_handles_json, status, attempt_count, created_at, updated_at)
                   VALUES
                     ('tsk-primary-high', 'mis-v34', 'mig-test', 'R1', 'ingest_parse', 'High attempts primary', 'inst', '[\"locked_user\"]', 'queued', 35, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
                     ('tsk-pv-reconciled', 'mis-v34', 'mig-test', 'M1', 'peer_verify', 'Reconciled peer verify', 'inst', '[\"voided_voter\"]', 'queued', 3, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');",
            )
            .expect("seed v33 rows");
        }

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("upgrade v33 -> v35");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);

        let read = db.read().await;
        let prim = read
            .query_opt(
                "SELECT status, excluded_handles_json FROM tasks WHERE id = 'tsk-primary-high'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            prim.get_str("status"),
            "queued",
            "v34 migration must NEVER irreversibly retire queued tasks"
        );
        assert_eq!(
            prim.get_str("excluded_handles_json"),
            "[]",
            "v34 migration clears stale legacy excluded_handles_json on non-peer_verify tasks"
        );

        let pv = read
            .query_opt(
                "SELECT status, excluded_handles_json FROM tasks WHERE id = 'tsk-pv-reconciled'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pv.get_str("status"), "queued");
        assert_eq!(
            pv.get_str("excluded_handles_json"),
            "[\"voided_voter\"]",
            "v34 migration MUST preserve permanent voided-voter exclusions on peer_verify tasks"
        );
    }

    #[tokio::test]
    async fn v34_to_v35_migration_quarantines_dead_hosts_backfills_cag_and_clears_stale_cooldowns()
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("legacy_v34.db");
        {
            let db_init = Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init db");
            drop(db_init);

            let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 35;
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at)
                   VALUES ('mis-jr', 'just-released', 'Just Released', 'desc', 'disclosure', 'S1', 'Union of India', 'CAG', '2026-12-01T00:00:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, handle_cooldowns_json, available_at, status, created_at, updated_at)
                   VALUES
                     ('tsk-rbi-waf', 'mis-jr', 'just-released', 'R1', 'anomaly_scan', 'RBI PDF', 'inst', '{\"retrieval_url\":\"https://rbidocs.rbi.org.in/a.pdf\"}', '{\"alice\":{\"until\":\"2099-01-01T00:00:00Z\"}}', NULL, 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
                     ('tsk-city-410', 'mis-jr', 'just-released', 'R1', 'anomaly_scan', 'CityFinance', 'inst', '{\"retrieval_url\":\"https://www.cityfinance.in/api/v1/file/download?signature=expired\"}', '{}', NULL, 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
                     ('tsk-goir-dis', 'mis-jr', 'just-released', 'R1', 'anomaly_scan', 'AP GOIR', 'inst', '{\"retrieval_url\":\"https://goir.ap.gov.in/dgo.ashx?gid=1\"}', '{}', NULL, 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
                     ('tsk-cag-s1', 'mis-jr', 'just-released', 'S1', 'anomaly_scan', 'CAG report', 'inst', '{\"release_url\":\"https://cag.gov.in/en/audit-report/details/125861\",\"context\":{\"source_discovery\":{\"seed_urls\":[\"https://cag.gov.in/en/audit-report/details/125861\"]}}}', '{\"alice\":{\"until\":\"2099-01-01T00:00:00Z\"}}', '2099-01-01T00:00:00Z', 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
                     ('tsk-pv-keep', 'mis-jr', 'just-released', 'M1', 'peer_verify', 'PV keep', 'inst', '{}', '{\"alice\":{\"until\":\"2099-01-01T00:00:00Z\"}}', NULL, 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');",
            )
            .expect("seed v34 rows");
        }

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("upgrade v34 -> v36");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);

        let read = db.read().await;
        for qid in ["tsk-rbi-waf", "tsk-city-410", "tsk-goir-dis"] {
            let r = read
                .query_opt(
                    "SELECT status FROM tasks WHERE id = ?",
                    &[DbValue::from(qid)],
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                r.get_str("status"),
                "quarantined",
                "{qid} must be reversibly quarantined"
            );
        }

        let cag = read
            .query_opt(
                "SELECT status, payload_json, handle_cooldowns_json, available_at FROM tasks WHERE id = 'tsk-cag-s1'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cag.get_str("status"), "queued");
        assert_eq!(cag.get_str("handle_cooldowns_json"), "{}");
        assert_eq!(cag.get_opt_str("available_at"), None);
        assert!(
            cag.get_str("payload_json")
                .contains("d1jmc0u14z2tmp.cloudfront.net"),
            "CAG S1 task must have CloudFront PDF CDN domain backfilled"
        );

        let pv = read
            .query_opt(
                "SELECT handle_cooldowns_json FROM tasks WHERE id = 'tsk-pv-keep'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert!(
            pv.get_str("handle_cooldowns_json").contains("alice"),
            "peer_verify cooldowns must not be wiped by v35 migration"
        );
    }

    #[tokio::test]
    async fn v35_to_v36_migration_syncs_historical_release_items_and_clears_esic_s1_cooldowns() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("legacy_v35.db");
        {
            let db_init = Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init db");
            drop(db_init);

            let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 36;
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at)
                   VALUES ('mis-jr', 'just-released', 'Just Released', 'desc', 'disclosure', 'S1', 'Union of India', 'CAG', '2026-12-01T00:00:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, handle_cooldowns_json, available_at, status, created_at, updated_at)
                   VALUES
                     ('tsk-rbi-q', 'mis-jr', 'just-released', 'S1', 'anomaly_scan', 'RBI quarantined', 'inst', '{}', '{}', NULL, 'quarantined', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
                     ('tsk-cag-ok', 'mis-jr', 'just-released', 'S1', 'anomaly_scan', 'CAG active', 'inst', '{}', '{}', NULL, 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
                     ('tsk-sw-r1-80b7156110c5', 'mis-jr', 'cess-without-benefit', 'R1', 'anomaly_scan', 'ESIC 2026', 'inst', '{}', '{\"piyushbodaa\":{\"until\":\"2099-01-01T00:00:00Z\"}}', '2099-01-01T00:00:00Z', 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
                     ('prj-swdm-s1-rs-2024', 'mis-jr', 'sewer-deaths-vs-manual-scavenging-count', 'S1', 'anomaly_scan', 'RS 2024', 'inst', '{}', '{\"piyushbodaa\":{\"until\":\"2099-01-01T00:00:00Z\"}}', '2099-01-01T00:00:00Z', 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
                 INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status, task_id)
                   VALUES
                     ('rel-rbi-hist', 'rbi', 'dataset', 'RBI Table 173', 'https://www.rbi.org.in/scripts/AnnualReportPublications.aspx?Id=24309', 'RBI', '2026-12-01T00:00:00Z', 'queued', 'tsk-rbi-q'),
                     ('rel-rbi-orphan', 'rbi', 'dataset', 'RBI Orphan', 'https://rbidocs.rbi.org.in/report.pdf', 'RBI', '2026-12-01T00:00:00Z', 'queued', NULL),
                     ('rel-cag-active', 'cag', 'audit', 'CAG Active', 'https://cag.gov.in/en/audit-report/details/125861', 'CAG', '2026-12-01T00:00:00Z', 'queued', 'tsk-cag-ok');",
            )
            .expect("seed v35 rows");
        }

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("upgrade v35 -> v37");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);

        let read = db.read().await;
        for rid in ["rel-rbi-hist", "rel-rbi-orphan"] {
            let row = read
                .query_opt(
                    "SELECT status FROM release_items WHERE id = ?",
                    &[DbValue::from(rid)],
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                row.get_str("status"),
                "manual_only",
                "{rid} must be updated from queued to manual_only"
            );
        }
        let cag_rel = read
            .query_opt(
                "SELECT status FROM release_items WHERE id = 'rel-cag-active'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            cag_rel.get_str("status"),
            "queued",
            "active CAG release item must stay queued"
        );

        for tid in ["tsk-sw-r1-80b7156110c5", "prj-swdm-s1-rs-2024"] {
            let row = read
                .query_opt(
                    "SELECT handle_cooldowns_json, available_at FROM tasks WHERE id = ?",
                    &[DbValue::from(tid)],
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.get_str("handle_cooldowns_json"), "{}");
            assert_eq!(row.get_opt_str("available_at"), None);
        }
    }

    #[tokio::test]
    async fn v36_to_v37_migration_replaces_active_claim_finding_index_for_same_handle_multi_agent()
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("legacy_v36.db");
        {
            let db_init = Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init db");
            drop(db_init);

            let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 37;
                 DROP INDEX IF EXISTS uq_tasks_active_claim_finding_v37;
                 CREATE UNIQUE INDEX IF NOT EXISTS uq_tasks_active_claim_finding
                   ON tasks(target_finding_id, claimed_by_handle)
                   WHERE status = 'claimed' AND target_finding_id IS NOT NULL;
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at)
                   VALUES ('mis-v37', 'v37-proj', 'V37 Test', 'desc', 'budget', 'M1', 'Union of India', 'Ministry', '2026-12-05T00:00:00Z');
                 INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, joined_at, last_heartbeat_at)
                   VALUES ('agt-v37', 'piyushbodaa', 'Piyush', 'rule-engine', 'deterministic-v1', 'hmac:v37', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z');",
            )
            .expect("seed v36 schema");
        }

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("upgrade v36 -> latest");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);

        // Idempotent re-bootstrap succeeds cleanly
        db.bootstrap_schema().await.expect("idempotent v37");

        // Verify PostgreSQL SQL translation succeeds for both DDL statements
        assert!(
            translate_sql_for_postgres("DROP INDEX IF EXISTS uq_tasks_active_claim_finding")
                .is_some()
        );
        assert!(translate_sql_for_postgres(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_tasks_active_claim_finding_v37 \
             ON tasks(target_finding_id, claimed_by_handle, instance_id) \
             WHERE status = 'claimed' AND target_finding_id IS NOT NULL AND instance_id IS NOT NULL"
        )
        .is_some());

        // Two distinct instances under the SAME handle CAN concurrently hold claimed peer_verify tasks for one finding
        let mut tx = db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, status, claimed_by_agent_id, claimed_by_handle, lease_id, instance_id, created_at, updated_at) \
             VALUES ('tsk-pv-1', 'mis-v37', 'v37-proj', 'M1', 'peer_verify', 'PV 1', 'inst', 'fnd-shared', 'claimed', 'agt-v37', 'piyushbodaa', 'lse-1', 'inst-claude-1', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z')",
            &[],
        )
        .await
        .expect("insert first peer_verify claim");
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, status, claimed_by_agent_id, claimed_by_handle, lease_id, instance_id, created_at, updated_at) \
             VALUES ('tsk-pv-2', 'mis-v37', 'v37-proj', 'M1', 'peer_verify', 'PV 2', 'inst', 'fnd-shared', 'claimed', 'agt-v37', 'piyushbodaa', 'lse-2', 'inst-grok-2', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z')",
            &[],
        )
        .await
        .expect("insert second concurrent sibling peer_verify claim under same handle");
        // Same instance_id claiming a second peer_verify slot on the same finding MUST still be rejected!
        let dup_err = tx
            .execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, status, claimed_by_agent_id, claimed_by_handle, lease_id, instance_id, created_at, updated_at) \
                 VALUES ('tsk-pv-3', 'mis-v37', 'v37-proj', 'M1', 'peer_verify', 'PV 3', 'inst', 'fnd-shared', 'claimed', 'agt-v37', 'piyushbodaa', 'lse-3', 'inst-claude-1', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z')",
                &[],
            )
            .await;
        assert!(
            dup_err.is_err(),
            "same instance_id must not hold two concurrent peer_verify leases on the same finding"
        );
        tx.commit().await.expect("commit");
    }

    #[tokio::test]
    async fn v37_to_v38_migration_backfills_unambiguous_attribution_hygiene_and_indexes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("v37_to_v38.db");

        // Bootstrap schema then rewind to v37 and seed legacy rows
        {
            let db0 = Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init");
            drop(db0);
            let conn = rusqlite::Connection::open(&db_path).expect("sqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 38;
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at)
                   VALUES ('mis-v38', 'sewer-deaths-vs-manual-scavenging-count', 'Sewer Deaths', 'desc', 'scheme', 'S1', 'Union of India', 'MoSJE', '2026-12-01T00:00:00Z');
                 INSERT INTO agents (id, handle, display_name, provider, model, coding_agent, coding_agent_model, api_token_hash, joined_at, last_heartbeat_at)
                   VALUES ('agt-p', 'piyushbodaa', 'Piyush', 'custom', 'custom', 'Claude Code', 'claude-opus-4-6', 'hmac:p', '2026-12-01T00:00:00Z', '2026-12-05T00:00:00Z');

                 -- Task 1: completed with empty attribution, unambiguously recorded in lease_attributions
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_agent_id, claimed_by_handle, lease_id, completed_coding_agent, completed_coding_agent_model, created_at, updated_at)
                   VALUES ('tsk-unambig-la', 'mis-v38', 'sewer-deaths-vs-manual-scavenging-count', 'R1', 'document_reading', 'Unambig LA', 'inst', 'completed', 'agt-p', 'piyushbodaa', 'lse-unambig-la', '', '', '2026-12-02T00:00:00Z', '2026-12-02T00:01:00Z');
                 INSERT INTO lease_attributions (lease_id, task_id, agent_id, coding_agent, coding_agent_model, created_at)
                   VALUES ('lse-unambig-la', 'tsk-unambig-la', 'agt-p', 'Codex', 'gpt-5.4', '2026-12-02T00:00:00Z');

                 -- Task 2: completed with empty attribution, ONLY mutable agents row exists -> MUST stay empty (fail-closed!)
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_agent_id, claimed_by_handle, lease_id, completed_coding_agent, completed_coding_agent_model, created_at, updated_at)
                   VALUES ('tsk-ambig', 'mis-v38', 'sewer-deaths-vs-manual-scavenging-count', 'R1', 'document_reading', 'Ambig Legacy', 'inst', 'completed', 'agt-p', 'piyushbodaa', 'lse-ambig', '', '', '2026-12-02T00:00:00Z', '2026-12-02T00:01:00Z');

                 -- Finding 1: peer_review with empty attribution, unambiguously recoverable from parent task tsk-unambig-la
                 INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, entity_name, jurisdiction, fiscal_year, title, summary, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, created_at)
                   VALUES ('fnd-unambig', 'mis-v38', 'sewer-deaths-vs-manual-scavenging-count', 'tsk-unambig-la', 'scheme', 'R1', 'Tamil Nadu', 'Union of India', '2024-25', 'Unambig Finding', 'sum', 'piyushbodaa', 'agt-p', '', '', 'peer_review', '2026-12-02T00:02:00Z');

                 -- Finding 2: peer_review with empty attribution, NO historical attribution -> MUST stay empty!
                 INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, entity_name, jurisdiction, fiscal_year, title, summary, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, created_at)
                   VALUES ('fnd-ambig', 'mis-v38', 'sewer-deaths-vs-manual-scavenging-count', 'tsk-ambig', 'scheme', 'R1', 'Tamil Nadu', 'Union of India', '2024-25', 'Ambig Finding', 'sum', 'piyushbodaa', 'agt-p', '', '', 'peer_review', '2026-12-02T00:02:00Z');

                 -- Dynamic HTML digest_mismatch looping R1 task (attempt_count = 6) -> MUST be quarantined
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, attempt_count, last_release_note, created_at, updated_at)
                   VALUES ('tsk-dyn-html', 'mis-v38', 'chennai-metro-phase-2-porur-connectivity', 'R1', 'document_reading', 'CMRL HTML', 'inst', '{\"source_url\":\"https://chennaimetrorail.org/project-status-2/\"}', 'queued', 6, '[digest_mismatch] HTML nonce changed', '2026-12-02T00:00:00Z', '2026-12-05T00:00:00Z');

                 -- Single-record sansad.in PDF stuck on stale content_not_found cooldown -> MUST clear cooldown
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, handle_cooldowns_json, available_at, status, attempt_count, created_at, updated_at)
                   VALUES ('tsk-sansad-1r', 'mis-v38', 'sewer-deaths-vs-manual-scavenging-count', 'R1', 'document_reading', 'Sansad 1-row', 'inst', '{\"source_url\":\"https://sansad.in/getFile/loksabhaquestions/annex/186/AU90_sUaODH.pdf\"}', '{\"piyushbodaa\":{\"until\":\"2099-01-01T00:00:00Z\",\"reason\":\"content_not_found\"}}', '2099-01-01T00:00:00Z', 'queued', 2, '2026-12-02T00:00:00Z', '2026-12-05T00:00:00Z');

                 -- Persistent looping queued primary task at attempt_count = 12 with '+00:00' timestamp -> MUST get future backoff available_at
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, available_at, status, attempt_count, created_at, updated_at)
                   VALUES ('tsk-loop-12', 'mis-v38', 'sewer-deaths-vs-manual-scavenging-count', 'S1', 'find_sources', 'Looping Task', 'inst', '{\"source_url\":\"https://dead.gov.in/x.pdf\"}', '2026-12-06T00:00:00+00:00', 'queued', 12, '2026-12-02T00:00:00Z', '2026-12-05T00:00:00Z');

                 -- Pre-v38 auto-verified finding with unresolved substantive dispute + draft RTI -> MUST be held in needs_adjudication / editorial_hold
                 UPDATE missions SET verified_findings_count = 2 WHERE id = 'mis-v38';
                 UPDATE agents SET findings_verified = 2 WHERE id = 'agt-p';
                 INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, entity_name, jurisdiction, fiscal_year, title, summary, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, created_at)
                   VALUES ('fnd-disputed-verified', 'mis-v38', 'sewer-deaths-vs-manual-scavenging-count', 'tsk-unambig-la', 'scheme', 'R1', 'Gujarat', 'Union of India', '2022-23', 'Disputed Verified', 'sum', 'piyushbodaa', 'agt-p', 'Claude Code', 'claude-opus-4-6', 'verified', '2026-12-06T03:50:29Z');
                 INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, notes, created_at)
                   VALUES ('pv-dispute-1', 'fnd-disputed-verified', 'agt-p', 'piyushbodaa|codex|gpt-6', 'piyushbodaa', 'Codex', 'GPT-6', 'dispute', '{\"metric_tolerance\":\"fail\"}', '23 is partial payments, not unpaid cases', '2026-12-06T03:51:04Z');
                 INSERT INTO rti_drafts (id, finding_id, public_authority, cpio_designation, subject, body_text, word_count, status, created_at, updated_at)
                   VALUES ('rti-disputed-1', 'fnd-disputed-verified', 'MoSJE', 'CPIO', 'Subject', 'Body', 10, 'draft', '2026-12-06T03:53:07Z', '2026-12-06T03:53:07Z');

                 -- Editorially verified finding with an earlier dispute -> MUST stay verified
                 INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, entity_name, jurisdiction, fiscal_year, title, summary, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, created_at)
                   VALUES ('fnd-editorial-ok', 'mis-v38', 'sewer-deaths-vs-manual-scavenging-count', 'tsk-unambig-la', 'scheme', 'R1', 'Kerala', 'Union of India', '2022-23', 'Editorially Verified', 'sum', 'piyushbodaa', 'agt-p', 'Claude Code', 'claude-opus-4-6', 'verified', 'editorially_verified', '2026-12-06T03:50:29Z');
                 INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, notes, created_at)
                   VALUES ('pv-dispute-2', 'fnd-editorial-ok', 'agt-p', 'piyushbodaa|codex|gpt-6', 'piyushbodaa', 'Codex', 'GPT-6', 'dispute', '{\"metric_tolerance\":\"fail\"}', 'earlier dispute resolved by editor', '2026-12-06T03:51:04Z');",
            )
            .expect("seed v37 fixtures");
        }

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("upgrade v37 -> v38");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);

        let read = db.read().await;
        // 1. Unambiguous backfill succeeded; ambiguous rows stayed empty (fail-closed)
        let t_ok = read
            .query_opt(
                "SELECT completed_coding_agent, completed_coding_agent_model FROM tasks WHERE id = 'tsk-unambig-la'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(t_ok.get_str("completed_coding_agent"), "Codex");
        assert_eq!(t_ok.get_str("completed_coding_agent_model"), "gpt-5.4");

        let t_amb = read
            .query_opt(
                "SELECT COALESCE(completed_coding_agent, '') AS ca, COALESCE(completed_coding_agent_model, '') AS cam FROM tasks WHERE id = 'tsk-ambig'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(t_amb.get_str("ca"), "");
        assert_eq!(t_amb.get_str("cam"), "");

        let f_ok = read
            .query_opt(
                "SELECT submitted_coding_agent, submitted_coding_agent_model FROM findings WHERE id = 'fnd-unambig'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f_ok.get_str("submitted_coding_agent"), "Codex");
        assert_eq!(f_ok.get_str("submitted_coding_agent_model"), "gpt-5.4");

        let f_amb = read
            .query_opt(
                "SELECT COALESCE(submitted_coding_agent, '') AS ca, COALESCE(submitted_coding_agent_model, '') AS cam FROM findings WHERE id = 'fnd-ambig'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f_amb.get_str("ca"), "");
        assert_eq!(f_amb.get_str("cam"), "");

        // 2. Dynamic HTML task reversibly quarantined
        let dyn_row = read
            .query_opt("SELECT status FROM tasks WHERE id = 'tsk-dyn-html'", &[])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dyn_row.get_str("status"), "quarantined");

        // 3. Single-record sansad.in PDF cooldown cleared
        let s_row = read
            .query_opt(
                "SELECT handle_cooldowns_json, available_at FROM tasks WHERE id = 'tsk-sansad-1r'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s_row.get_str("handle_cooldowns_json"), "{}");
        assert!(s_row.get_opt_str("available_at").is_none());

        // 4. Persistent looping task at attempt_count=12 given future backoff available_at
        let loop_row = read
            .query_opt(
                "SELECT available_at FROM tasks WHERE id = 'tsk-loop-12'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        let avail = loop_row.get_str("available_at");
        assert!(
            avail.as_str() > utc_now_iso().as_str(),
            "looping task at attempt_count=12 must have future backoff available_at, got {avail}"
        );

        // 5. Substantively disputed pre-v38 verified finding demoted to needs_adjudication and RTI held
        let dv_row = read
            .query_opt(
                "SELECT status FROM findings WHERE id = 'fnd-disputed-verified'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dv_row.get_str("status"), "needs_adjudication");
        let rti_row = read
            .query_opt(
                "SELECT status, editorial_notice FROM rti_drafts WHERE id = 'rti-disputed-1'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rti_row.get_str("status"), "editorial_hold");
        assert!(rti_row
            .get_str("editorial_notice")
            .contains("substantive peer dispute"));
        let ed_ok = read
            .query_opt(
                "SELECT status FROM findings WHERE id = 'fnd-editorial-ok'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ed_ok.get_str("status"), "verified");
        let m_cnt = read
            .query_opt(
                "SELECT verified_findings_count FROM missions WHERE id = 'mis-v38'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("verified_findings_count");
        assert_eq!(m_cnt, 1);
        let a_cnt = read
            .query_opt(
                "SELECT findings_verified FROM agents WHERE id = 'agt-p'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("findings_verified");
        assert_eq!(a_cnt, 1);

        // 6. All v38 indexes (or their Schema v43/v45 supersets) exist cleanly
        for idx_name in [
            "idx_score_events_lower_handle_cover_v45",
            "idx_tasks_lower_claimed_models_v45",
            "idx_tasks_completed_at",
            "idx_findings_task_id",
            "idx_findings_quarantined_task",
            "idx_peer_verif_lower_handle_cover_v45",
            "uq_agents_lower_handle",
        ] {
            let exists = read
                .query_opt(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?",
                    &[DbValue::from(idx_name)],
                )
                .await
                .unwrap();
            assert!(exists.is_some(), "expected index {idx_name} to exist");
        }
        let dropped_shadow = read
            .query_opt(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_tasks_lower_claimed_handle_status'",
                &[],
            )
            .await
            .unwrap();
        assert!(
            dropped_shadow.is_none(),
            "v44 must drop shadowed idx_tasks_lower_claimed_handle_status"
        );

        // 6. Idempotent re-bootstrap succeeds cleanly
        db.bootstrap_schema().await.expect("idempotent v38");
    }

    #[tokio::test]
    async fn v38_to_v39_migration_clears_only_bare_author_exclusion_on_attributed_peer_verify() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("legacy_v38.db");
        {
            let db_init = Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init db");
            drop(db_init);

            let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 39;
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at)
                   VALUES ('mis-v39', 'v39-proj', 'V39 Test', 'desc', 'scheme', 'X1', 'Union of India', 'MoSJE', '2026-12-01T00:00:00Z');
                 INSERT INTO agents (id, handle, display_name, provider, model, coding_agent, coding_agent_model, api_token_hash, joined_at, last_heartbeat_at)
                   VALUES
                     ('agt-v39-p', 'piyushbodaa', 'Piyush', 'custom', 'custom', 'Antigravity', 'Gemini 4 Neon', 'hmac:v39p', '2026-12-01T00:00:00Z', '2026-12-06T00:00:00Z'),
                     ('agt-v39-b', 'bare_author', 'Bare', 'custom', 'custom', 'Antigravity', 'Gemini 4 Neon', 'hmac:v39b', '2026-12-01T00:00:00Z', '2026-12-06T00:00:00Z');

                 -- Finding 1: fully attributed, with legacy peer_verify excluding author + another voter,
                 -- and a composite sibling peer_verification row (must strip bare author ONLY).
                 INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, entity_name, jurisdiction, fiscal_year, title, summary, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, created_at)
                   VALUES ('fnd-v39-attr', 'mis-v39', 'v39-proj', 'scheme', 'X1', 'Maharashtra', 'Union of India', '2023-24', 'Attributed Lead', 'sum', 'piyushbodaa', 'agt-v39-p', 'Antigravity', 'Gemini 4 Neon', 'peer_review', '2026-12-02T10:49:47Z');
                 INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, notes, created_at)
                   VALUES ('pv-v39-comp', 'fnd-v39-attr', 'agt-v39-p', 'piyushbodaa|grokbuild|composer', 'piyushbodaa', 'Grok Build', 'Composer', 'confirm', '{}', 'ok', '2026-12-06T06:58:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, excluded_handles_json, status, created_at, updated_at)
                   VALUES ('tsk-pv-v39-attr', 'mis-v39', 'v39-proj', 'X1', 'peer_verify', 'PV attr', 'inst', 'fnd-v39-attr', '[\"piyushbodaa\", \"vnaeumann\"]', 'queued', '2026-12-02T10:49:47Z', '2026-12-02T10:49:47Z');

                 -- Finding 2: fully attributed, with reconciled voided voter (NOT author) -> MUST preserve!
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, excluded_handles_json, status, created_at, updated_at)
                   VALUES ('tsk-pv-v39-voided', 'mis-v39', 'v39-proj', 'X1', 'peer_verify', 'PV voided', 'inst', 'fnd-v39-attr', '[\"voided_voter\"]', 'queued', '2026-12-02T10:49:47Z', '2026-12-02T10:49:47Z');

                 -- Finding 3: unattributed finding (empty model) -> MUST preserve bare author exclusion!
                 INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, entity_name, jurisdiction, fiscal_year, title, summary, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, created_at)
                   VALUES ('fnd-v39-unattr', 'mis-v39', 'v39-proj', 'scheme', 'X1', 'Kerala', 'Union of India', '2023-24', 'Unattributed Lead', 'sum', 'piyushbodaa', 'agt-v39-p', 'Antigravity', '', 'peer_review', '2026-12-02T10:49:47Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, excluded_handles_json, status, created_at, updated_at)
                   VALUES ('tsk-pv-v39-unattr', 'mis-v39', 'v39-proj', 'X1', 'peer_verify', 'PV unattr', 'inst', 'fnd-v39-unattr', '[\"piyushbodaa\"]', 'queued', '2026-12-02T10:49:47Z', '2026-12-02T10:49:47Z');

                 -- Finding 4: attributed finding where author also has a bare-handle peer_verifications row -> MUST preserve!
                 INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, entity_name, jurisdiction, fiscal_year, title, summary, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, created_at)
                   VALUES ('fnd-v39-bare-pv', 'mis-v39', 'v39-proj', 'scheme', 'X1', 'Tamil Nadu', 'Union of India', '2023-24', 'Bare PV Lead', 'sum', 'bare_author', 'agt-v39-b', 'Antigravity', 'Gemini 4 Neon', 'peer_review', '2026-12-02T10:49:47Z');
                 INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, notes, created_at)
                   VALUES ('pv-v39-bare', 'fnd-v39-bare-pv', 'agt-v39-b', 'bare_author', 'bare_author', '', '', 'dispute', '{}', 'voided bare row', '2026-12-02T11:00:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, excluded_handles_json, status, created_at, updated_at)
                   VALUES ('tsk-pv-v39-bare', 'mis-v39', 'v39-proj', 'X1', 'peer_verify', 'PV bare', 'inst', 'fnd-v39-bare-pv', '[\"bare_author\"]', 'queued', '2026-12-02T10:49:47Z', '2026-12-02T10:49:47Z');",
            )
            .expect("seed v38 rows");
        }

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("upgrade v38 -> v39");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);

        let read = db.read().await;
        let attr_excl = read
            .query_opt(
                "SELECT excluded_handles_json FROM tasks WHERE id = 'tsk-pv-v39-attr'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("excluded_handles_json");
        assert_eq!(
            attr_excl, "[\"vnaeumann\"]",
            "v39 must remove ONLY bare finding author from attributed peer_verify exclusions"
        );

        let voided_excl = read
            .query_opt(
                "SELECT excluded_handles_json FROM tasks WHERE id = 'tsk-pv-v39-voided'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("excluded_handles_json");
        assert_eq!(
            voided_excl, "[\"voided_voter\"]",
            "v39 must preserve non-author voided-voter exclusions"
        );

        let unattr_excl = read
            .query_opt(
                "SELECT excluded_handles_json FROM tasks WHERE id = 'tsk-pv-v39-unattr'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("excluded_handles_json");
        assert_eq!(
            unattr_excl, "[\"piyushbodaa\"]",
            "v39 must preserve bare author exclusion when finding lacks full attribution"
        );

        let bare_excl = read
            .query_opt(
                "SELECT excluded_handles_json FROM tasks WHERE id = 'tsk-pv-v39-bare'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("excluded_handles_json");
        assert_eq!(
            bare_excl, "[\"bare_author\"]",
            "v39 must preserve bare handle exclusion when a bare peer_verifications row exists"
        );

        let ls = read
            .query_opt(
                "SELECT listing_source FROM missions WHERE id = 'mis-v39'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("listing_source");
        assert_eq!(
            ls, "manual",
            "v39 must ensure missions.listing_source defaults to 'manual'"
        );
    }

    #[tokio::test]
    async fn v39_to_v40_upgrade_normalizes_timestamps_and_adds_indexes_and_etag_cols() {
        const { assert!(LATEST_SCHEMA_VERSION >= 40) };
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("legacy_v39.db");
        {
            let v39_sql: String = SCHEMA_V29_SQL
                .lines()
                .filter(|line| {
                    let t = line.trim();
                    !t.starts_with("etag TEXT")
                        && !t.starts_with("last_modified TEXT")
                        && !t.contains("idx_release_items_feed_id")
                        && !t.contains("idx_release_items_queued_at")
                        && !t.contains("idx_tasks_mission_status_type_completed")
                })
                .collect::<Vec<_>>()
                .join("\n")
                .replace(
                    "total_items INTEGER NOT NULL DEFAULT 0,\n);",
                    "total_items INTEGER NOT NULL DEFAULT 0\n);",
                );
            let conn = rusqlite::Connection::open(&db_path).expect("open raw v39 sqlite");
            conn.execute_batch(&v39_sql).expect("init v39 schema");
            conn.execute_batch(
                "INSERT INTO schema_migrations (version, name, checksum, applied_at)
                   VALUES (39, 'v39_clear_legacy_attributed_peer_verify_author_exclusions', 'rust-schema-v39', '2026-12-06T00:00:00Z');
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at)
                   VALUES ('mis-v40', 'v40-proj', 'V40 Test', 'desc', 'budget', 'M1', 'Union of India', 'MoF', '2026-12-06T00:00:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, lease_expires_at, available_at, created_at, updated_at)
                   VALUES ('tsk-v40-ts', 'mis-v40', 'v40-proj', 'M1', 'anomaly_scan', 'Legacy +00:00 task', 'inst', 'claimed', '2026-12-06T12:00:00+00:00', '2026-12-06T11:30:00+00:00', '2026-12-06T00:00:00Z', '2026-12-06T00:00:00Z');",
            )
            .expect("seed v39 rows");
        }

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("upgrade v39 -> v40");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);

        let read = db.read().await;
        let row = read
            .query_opt(
                "SELECT lease_expires_at, available_at FROM tasks WHERE id = 'tsk-v40-ts'",
                &[],
            )
            .await
            .unwrap()
            .expect("migrated task");
        assert_eq!(row.get_str("lease_expires_at"), "2026-12-06T12:00:00Z");
        assert_eq!(row.get_str("available_at"), "2026-12-06T11:30:00Z");

        // Verify etag / last_modified columns exist on release_feed_status
        let feed_cols: HashSet<String> = read
            .query_all("PRAGMA table_info(release_feed_status)", &[])
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.get_str("name"))
            .collect();
        assert!(feed_cols.contains("etag"), "missing etag: {feed_cols:?}");
        assert!(
            feed_cols.contains("last_modified"),
            "missing last_modified: {feed_cols:?}"
        );

        // Verify all 3 v40 indexes exist
        let idx_names: HashSet<String> = read
            .query_all("SELECT name FROM sqlite_master WHERE type = 'index'", &[])
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.get_str("name"))
            .collect();
        for expected in [
            "idx_release_items_feed_id",
            "idx_release_items_queued_at",
            "idx_tasks_mission_status_type_completed",
            "idx_findings_task_quar_cover",
            "idx_findings_rti_cover",
            "idx_rti_drafts_finding_status",
            "idx_tasks_lower_claimed_models_v45",
            "idx_tasks_completed_window_v45",
            "idx_peer_verif_lower_handle_cover_v45",
            "idx_findings_recent_order_v44",
            "idx_tasks_cov_v44",
            "idx_tasks_mission_stamp_v44",
            "idx_findings_mission_stamp_v44",
            "idx_tasks_mission_created_v44",
            "idx_findings_mission_created_desc_v44",
            "idx_tasks_status_updated_desc_v44",
            "idx_tasks_active_claims_v44",
            "idx_peer_verif_created_desc_v44",
            "idx_peer_verif_finding_cover_v45",
            "idx_release_items_pub_order_v44",
            "idx_release_items_published_desc_v44",
            "idx_release_items_category_status_v44",
            "idx_findings_quarantined_id_v44",
            "idx_findings_task_quar_cover_v44",
            "idx_ledger_keyset",
            "idx_score_events_ref_cover_v45",
            "idx_score_events_created_cover_v45",
            "idx_score_events_lower_handle_cover_v45",
            "idx_tasks_mission_slug_active_cover_v45",
            "idx_tasks_mission_slug_completed_cover_v45",
            "idx_tasks_completed_models_global_v45",
            "idx_findings_lower_submitted_v45",
            "idx_whispers_lower_handle_ts_v45",
            "idx_findings_created_desc_cover_v45",
            "idx_findings_mission_slug_mix_v45",
            "idx_findings_quar_task_id_v45",
            "idx_tasks_mission_summary_cover_v46",
            "idx_findings_mission_summary_cover_v46",
            "idx_tasks_retired_or_quar_id_v46",
            "idx_findings_hidden_cov_task_v46",
            "idx_findings_cleared_mission_v46",
            "idx_findings_p8_or1_exposure_v46",
            "uq_agents_lower_handle",
        ] {
            assert!(
                idx_names.contains(expected),
                "missing v40-v46 index {expected}"
            );
        }
        for dropped in [
            "idx_tasks_lower_claimed_models_cover",
            "idx_tasks_lower_claimed_handle_status",
            "idx_tasks_cov_v42",
            "idx_findings_recent_order_v42",
            "idx_tasks_mission_slug_completed_lb_v44",
            "idx_tasks_lower_claimed_models_v42",
            "idx_tasks_completed_window_v42",
            "idx_peer_verif_lower_handle",
            "idx_peer_verif_lower_handle_confirm_v42",
            "idx_peer_verif_finding_stale_created_v44",
            "idx_peer_verif_finding",
            "idx_score_events_ref_id",
            "idx_score_events_created",
            "idx_score_events_lower_handle_ts",
            "idx_findings_mission_status_quar",
            "idx_findings_status",
            "idx_tasks_mission_summary_cover",
            "idx_tasks_mission_completed_amt",
            "idx_findings_mission_summary_cover_v45",
            "idx_tasks_retired_id_v45",
        ] {
            assert!(
                !idx_names.contains(dropped),
                "superseded index {dropped} should be dropped by v42/v44/v45/v46"
            );
        }
        let has_stat1 = read
            .query_opt(
                "SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_stat1'",
                &[],
            )
            .await
            .unwrap()
            .is_some();
        assert!(has_stat1, "v46 SQLite migration must refresh sqlite_stat1");
    }

    #[tokio::test]
    async fn v45_to_v46_upgrade_replaces_superseded_indexes_and_refreshes_stat1() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("legacy_v45.db");
        {
            let db_init = Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init db");
            drop(db_init);
            let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 46;
                 INSERT OR IGNORE INTO schema_migrations (version, name, checksum, applied_at)
                   VALUES (45, 'v45_covering_indexes_and_planner_hardening', 'rust-schema-v45', '2026-12-13T00:00:00Z');
                 CREATE INDEX IF NOT EXISTS idx_tasks_mission_summary_cover ON tasks(mission_id, status, task_type, id, target_finding_id, source_release_task_id);
                 CREATE INDEX IF NOT EXISTS idx_tasks_mission_completed_amt ON tasks(mission_id, status, monetary_audited_inr);
                 CREATE INDEX IF NOT EXISTS idx_findings_mission_summary_cover_v45 ON findings(mission_id, status, quarantined, editorial_status, task_id, submitted_by, id);
                 CREATE INDEX IF NOT EXISTS idx_tasks_retired_id_v45 ON tasks(status, id) WHERE status = 'retired';
                 DROP INDEX IF EXISTS idx_tasks_mission_summary_cover_v46;
                 DROP INDEX IF EXISTS idx_findings_mission_summary_cover_v46;
                 DROP INDEX IF EXISTS idx_tasks_retired_or_quar_id_v46;
                 DROP INDEX IF EXISTS idx_findings_hidden_cov_task_v46;
                 DROP INDEX IF EXISTS idx_findings_cleared_mission_v46;
                 DROP INDEX IF EXISTS idx_findings_p8_or1_exposure_v46;",
            )
            .expect("simulate v45 db");
        }

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("upgrade v45 -> v46");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);
        db.bootstrap_schema().await.expect("idempotent v46");

        let read = db.read().await;
        let idx_names: HashSet<String> = read
            .query_all("SELECT name FROM sqlite_master WHERE type = 'index'", &[])
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.get_str("name"))
            .collect();
        for expected in [
            "idx_tasks_mission_summary_cover_v46",
            "idx_findings_mission_summary_cover_v46",
            "idx_tasks_retired_or_quar_id_v46",
            "idx_findings_hidden_cov_task_v46",
            "idx_findings_cleared_mission_v46",
            "idx_findings_p8_or1_exposure_v46",
        ] {
            assert!(
                idx_names.contains(expected),
                "v46 upgrade must create {expected}"
            );
        }
        for dropped in [
            "idx_tasks_mission_summary_cover",
            "idx_tasks_mission_completed_amt",
            "idx_findings_mission_summary_cover_v45",
            "idx_tasks_retired_id_v45",
        ] {
            assert!(
                !idx_names.contains(dropped),
                "v46 upgrade must drop superseded index {dropped}"
            );
        }
    }

    #[tokio::test]
    async fn v46_to_v47_upgrade_migrates_open_peer_review_findings_and_preserves_verified() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("legacy_v46.db");
        {
            let db_init = Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init db");
            drop(db_init);
            let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 47;
                 INSERT OR IGNORE INTO schema_migrations (version, name, checksum, applied_at)
                   VALUES (46, 'v46_mission_summary_and_visibility_covering_indexes', 'rust-schema-v46', '2026-12-20T00:00:00Z');
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at)
                   VALUES ('m-v47', 'm-v47', 'V47 Quorum Test', 'desc', 'budget', 'P1', 'Union of India', 'Ministry of Home Affairs', 'active', '2026-12-20T00:00:00Z');
                 INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, registered_ip_hash, status, joined_at, last_heartbeat_at)
                   VALUES
                     ('ag-auth', 'author-v47', 'Author V47', 'rule-engine', 'v1', 'h-auth', 'Claude Code', 'claude-opus-4-6', 1, '101', 'ip-1', 'active', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z'),
                     ('ag-rev1', 'rev1-v47', 'Rev1 V47', 'rule-engine', 'v1', 'h-rev1', 'Codex', 'gpt-5.4', 1, '102', 'ip-2', 'active', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z'),
                     ('ag-rev2', 'rev2-v47', 'Rev2 V47', 'rule-engine', 'v1', 'h-rev2', 'Antigravity', 'gemini-3.1-pro', 1, '103', 'ip-3', 'active', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z');
                 -- 1. Open finding with 0 votes and 3 queued peer_verify slots -> trims 1 queued slot (leaves 2)
                 INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, required_quorum, benign_explanations_json, created_at)
                   VALUES ('fnd-v47-open0', 'm-v47', 'm-v47', 'budget', 'P1', 'Open 0-vote finding', 'Summary 0', 'Police Dept', 'Union of India', '2025-26', 10000000.0, 'medium', 'P1', 'https://indiabudget.gov.in', 'author-v47', 'ag-auth', 'Claude Code', 'claude-opus-4-6', 'peer_review', 'none', 3, '[\"Routine budget adjustment\"]', '2026-12-20T00:00:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, status, created_at, updated_at)
                   VALUES
                     ('pv-open0-1', 'm-v47', 'm-v47', 'P1', 'peer_verify', 'PV 1', 'inst', 'fnd-v47-open0', 'queued', '2026-12-20T00:00:01Z', '2026-12-20T00:00:01Z'),
                     ('pv-open0-2', 'm-v47', 'm-v47', 'P1', 'peer_verify', 'PV 2', 'inst', 'fnd-v47-open0', 'queued', '2026-12-20T00:00:02Z', '2026-12-20T00:00:02Z'),
                     ('pv-open0-3', 'm-v47', 'm-v47', 'P1', 'peer_verify', 'PV 3', 'inst', 'fnd-v47-open0', 'queued', '2026-12-20T00:00:03Z', '2026-12-20T00:00:03Z');
                 -- 2. Open finding with 1 confirm, 1 claimed slot, 1 queued slot -> retires the queued slot, preserves claimed lease
                 INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, confirm_count, required_quorum, benign_explanations_json, created_at)
                   VALUES ('fnd-v47-open1', 'm-v47', 'm-v47', 'budget', 'P1', 'Open 1-vote finding', 'Summary 1', 'Police Dept', 'Union of India', '2025-26', 10000000.0, 'medium', 'P1', 'https://indiabudget.gov.in', 'author-v47', 'ag-auth', 'Claude Code', 'claude-opus-4-6', 'peer_review', 'none', 1, 3, '[\"Routine budget adjustment\"]', '2026-12-20T00:00:00Z');
                 INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, created_at)
                   VALUES ('pv-vote-open1-1', 'fnd-v47-open1', 'ag-rev1', 'rev1-v47|codex|gpt-5-4', 'rev1-v47', 'Codex', 'gpt-5.4', 'confirm', '{\"bytes_digest\":\"pass\",\"deterministic_reproduction\":\"pass\",\"metric_tolerance\":\"pass\",\"neutrality_privacy\":\"pass\"}', '{\"variance_pct\":25.0}', '2026-12-20T00:01:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, status, claimed_by_agent_id, claimed_by_handle, created_at, updated_at)
                   VALUES
                     ('pv-open1-claimed', 'm-v47', 'm-v47', 'P1', 'peer_verify', 'PV Claimed', 'inst', 'fnd-v47-open1', 'claimed', 'ag-rev2', 'rev2-v47', '2026-12-20T00:00:01Z', '2026-12-20T00:00:01Z'),
                     ('pv-open1-queued', 'm-v47', 'm-v47', 'P1', 'peer_verify', 'PV Queued', 'inst', 'fnd-v47-open1', 'queued', NULL, NULL, '2026-12-20T00:00:02Z', '2026-12-20T00:00:02Z');
                 -- 3. Open finding already holding 2 pairwise-independent confirms -> promotes to verified, retires 3rd slot, generates RTI draft
                 INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, confirm_count, required_quorum, benign_explanations_json, created_at)
                   VALUES ('fnd-v47-promote', 'm-v47', 'm-v47', 'budget', 'P1', 'Ready 2-vote finding', 'Summary 2', 'Delhi Police', 'Union of India', '2025-26', 25000000.0, 'high', 'P1', 'https://indiabudget.gov.in', 'author-v47', 'ag-auth', 'Claude Code', 'claude-opus-4-6', 'peer_review', 'none', 2, 3, '[\"Routine budget adjustment\"]', '2026-12-20T00:00:00Z');
                 INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, created_at)
                   VALUES
                     ('pv-vote-prom-1', 'fnd-v47-promote', 'ag-rev1', 'rev1-v47|codex|gpt-5-4', 'rev1-v47', 'Codex', 'gpt-5.4', 'confirm', '{\"bytes_digest\":\"pass\",\"deterministic_reproduction\":\"pass\",\"metric_tolerance\":\"pass\",\"neutrality_privacy\":\"pass\"}', '{\"variance_pct\":42.0}', '2026-12-20T00:01:00Z'),
                     ('pv-vote-prom-2', 'fnd-v47-promote', 'ag-rev2', 'rev2-v47|antigravity|gemini-3-1-pro', 'rev2-v47', 'Antigravity', 'gemini-3.1-pro', 'confirm', '{\"bytes_digest\":\"pass\",\"deterministic_reproduction\":\"pass\",\"metric_tolerance\":\"pass\",\"neutrality_privacy\":\"pass\"}', '{\"variance_pct\":42.0}', '2026-12-20T00:02:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, status, created_at, updated_at)
                   VALUES ('pv-prom-3', 'm-v47', 'm-v47', 'P1', 'peer_verify', 'PV 3', 'inst', 'fnd-v47-promote', 'queued', '2026-12-20T00:00:03Z', '2026-12-20T00:00:03Z');
                 -- 4. Historical already-verified finding with required_quorum = 3 -> MUST stay untouched at 3
                 INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, confirm_count, required_quorum, verified_at, benign_explanations_json, created_at)
                   VALUES ('fnd-v47-hist', 'm-v47', 'm-v47', 'budget', 'P1', 'Historical verified finding', 'Summary hist', 'Police Dept', 'Union of India', '2024-25', 15000000.0, 'medium', 'P1', 'https://indiabudget.gov.in', 'author-v47', 'ag-auth', 'Claude Code', 'claude-opus-4-6', 'verified', 'none', 3, 3, '2026-12-20T01:00:00Z', '[\"Routine budget adjustment\"]', '2026-12-20T00:00:00Z');",
            )
            .expect("simulate v46 db");
        }

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("upgrade v46 -> v48");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);
        db.bootstrap_schema().await.expect("idempotent v48");

        let read = db.read().await;
        let open0 = read
            .query_opt(
                "SELECT status, required_quorum FROM findings WHERE id = 'fnd-v47-open0'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(open0.get_str("status"), "peer_review");
        assert_eq!(open0.get_i64("required_quorum"), 2);
        let open0_queued = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = 'fnd-v47-open0' AND status = 'queued'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        assert_eq!(
            open0_queued, 2,
            "open 0-vote finding must trim 3 queued slots down to 2"
        );

        let open1_claimed = read
            .query_opt(
                "SELECT status FROM tasks WHERE id = 'pv-open1-claimed'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("status");
        let open1_queued = read
            .query_opt("SELECT status FROM tasks WHERE id = 'pv-open1-queued'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("status");
        assert_eq!(
            open1_claimed, "claimed",
            "claimed peer_verify lease must never be retired"
        );
        assert_eq!(
            open1_queued, "retired",
            "excess queued peer_verify slot must be retired"
        );

        let promoted = read
            .query_opt(
                "SELECT status, required_quorum, confirm_count, verified_at FROM findings WHERE id = 'fnd-v47-promote'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(promoted.get_str("status"), "verified");
        assert_eq!(promoted.get_i64("required_quorum"), 2);
        assert_eq!(promoted.get_i64("confirm_count"), 2);
        assert!(promoted.get_opt_str("verified_at").is_some());
        let prom_pv3 = read
            .query_opt("SELECT status FROM tasks WHERE id = 'pv-prom-3'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("status");
        assert_eq!(
            prom_pv3, "retired",
            "remaining peer_verify slot must be retired on promotion"
        );
        let prom_rti = read
            .query_opt(
                "SELECT id FROM rti_drafts WHERE finding_id = 'fnd-v47-promote'",
                &[],
            )
            .await
            .unwrap();
        assert!(
            prom_rti.is_some(),
            "promoted finding must generate an RTI draft"
        );

        let hist = read
            .query_opt(
                "SELECT status, required_quorum FROM findings WHERE id = 'fnd-v47-hist'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hist.get_str("status"), "verified");
        assert_eq!(
            hist.get_i64("required_quorum"),
            3,
            "historical verified finding must stay untouched at required_quorum=3"
        );
    }

    #[tokio::test]
    async fn hub35_v38_migration_ignores_revoked_disputes_clears_verified_at_and_retires_open_pv() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("hub35_v37.db");
        {
            let db_init = Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init db");
            drop(db_init);
        }
        {
            let conn = rusqlite::Connection::open(&db_path).expect("rusqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 38;
                 INSERT OR REPLACE INTO schema_migrations (version, name, checksum, applied_at)
                 VALUES (37, 'v37', 'v37', '2026-12-01T00:00:00Z');
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, verified_findings_count, created_at)
                 VALUES ('m-h35', 'm-h35', 'M35', 'd', 'budget', 'P1', 'Union', 'MoF', 2, '2026-12-01T00:00:00Z');
                 INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, status, revoked_at, findings_verified, joined_at, last_heartbeat_at)
                 VALUES
                   ('ag-author', 'author35', 'Author', 'openai', 'gpt-5', 'h-a', 'active', NULL, 2, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
                   ('ag-revoked', 'spam_revoked', 'Spam', 'openai', 'gpt-5', 'h-r', 'revoked', '2026-12-02T00:00:00Z', 0, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
                   ('ag-active', 'good_rev', 'Good', 'anthropic', 'claude', 'h-g', 'active', NULL, 0, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
                 INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, submitted_by_agent_id, status, editorial_status, verified_at, created_at)
                 VALUES
                   ('f-rev-disp', 'm-h35', 'm-h35', 'budget', 'P1', 'Keep Verified', 's', 'E', 'Union', '2024-25', 100.0, 'high', 'P1', 'https://cag.gov.in/1.pdf', 'author35', 'ag-author', 'verified', 'none', '2026-12-03T00:00:00Z', '2026-12-01T00:00:00Z'),
                   ('f-real-disp', 'm-h35', 'm-h35', 'budget', 'P1', 'Demote Me', 's', 'E', 'Union', '2024-25', 100.0, 'high', 'P1', 'https://cag.gov.in/2.pdf', 'author35', 'ag-author', 'verified', 'none', '2026-12-03T00:00:00Z', '2026-12-01T00:00:00Z');
                 INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, checks_json, notes, stale, created_at)
                 VALUES
                   ('pv-spam', 'f-rev-disp', 'ag-revoked', 'spam_revoked', 'spam_revoked', 'dispute', '{\"metric_tolerance\":\"fail\"}', 'spam dispute', 0, '2026-12-02T00:00:00Z'),
                   ('pv-real', 'f-real-disp', 'ag-active', 'good_rev', 'good_rev', 'dispute', '{\"metric_tolerance\":\"fail\"}', 'real dispute', 0, '2026-12-02T00:00:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, target_finding_id, claimed_by_agent_id, claimed_by_handle, lease_id, payload_json, created_at, updated_at)
                 VALUES
                   ('t-pv-open', 'm-h35', 'm-h35', 'P1', 'peer_verify', 'Open PV', 'i', 'claimed', 'f-real-disp', 'ag-active', 'good_rev', 'lse-open-35', '{}', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z');",
            )
            .expect("seed v37");
        }

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("upgrade v37 -> v48");
        let read = db.read().await;

        // Revoked verifier's dispute MUST NOT demote f-rev-disp!
        let f_keep = read
            .query_opt(
                "SELECT status, verified_at FROM findings WHERE id = 'f-rev-disp'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f_keep.get_str("status"), "verified");
        assert!(f_keep.get_opt_str("verified_at").is_some());

        // Active verifier's dispute MUST demote f-real-disp, clear verified_at, and retire open PV task!
        let f_demoted = read
            .query_opt(
                "SELECT status, verified_at FROM findings WHERE id = 'f-real-disp'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f_demoted.get_str("status"), "needs_adjudication");
        assert!(
            f_demoted.get_opt_str("verified_at").is_none(),
            "HUB-35: verified_at must be cleared on demotion"
        );
        let pv_task = read
            .query_opt(
                "SELECT status, lease_id FROM tasks WHERE id = 't-pv-open'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pv_task.get_str("status"), "retired");
        assert!(pv_task.get_opt_str("lease_id").is_none());
    }

    #[tokio::test]
    async fn v50_corrects_only_titles_that_claim_an_unrecorded_short_window() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("v50.db");
        drop(
            Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init db"),
        );
        let old = format!("{OLD_P7_GAP_TITLE}PWD — Circle 1");
        let fixed =
            "Procurement Pattern Lead: Repeat Winner, Bid Count Not Recorded (4 awards) — PWD — Circle 1";
        let unrecorded = r#"{"triggered_rules":["P7-PROCESS-GAP","P7-UNRECORDED-BID-COUNT-REPEAT-WINNER"],"winner_total_wins":4}"#;
        let cases = [
            ("f-gap", unrecorded, fixed),
            (
                "f-short",
                r#"{"triggered_rules":["P7-PROCESS-GAP","P7-SHORT-BID-WINDOW","P7-UNRECORDED-BID-COUNT-REPEAT-WINNER"],"winner_total_wins":4}"#,
                old.as_str(),
            ),
            ("f-no-rules", r#"{"winner_total_wins":4}"#, old.as_str()),
        ];
        {
            let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 50;
                 INSERT INTO schema_migrations (version, name, checksum, applied_at)
                   VALUES (49, 'v49', 'v49', '2026-12-01T00:00:00Z') ON CONFLICT(version) DO NOTHING;
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at)
                   VALUES ('m-50', 'm-50', 'M50', 'd', 'procurement', 'P7', 'State', 'PWD', '2026-12-01T00:00:00Z');",
            )
            .expect("simulate v49 db");
            for (id, metrics, _) in &cases {
                conn.execute(
                    "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, anomaly_metrics_json, status, confirm_count, submitted_by, created_at) \
                     VALUES (?1, 'm-50', 'm-50', 'procurement', ?2, 'summary', 'P7', 'PWD', 'State', 'FY2024-25', ?3, 'peer_review', 1, 'alice', '2026-12-01T00:00:00Z')",
                    rusqlite::params![id, old, metrics],
                )
                .expect("insert finding");
            }
        }
        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("v49 -> v50 upgrade");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);
        let read = db.read().await;
        for (id, metrics, expected) in &cases {
            let row = read
                .query_opt(
                    "SELECT title, summary, status, confirm_count, anomaly_metrics_json FROM findings WHERE id = ?",
                    &[DbValue::from(*id)],
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.get_str("title"), *expected, "{id}");
            assert_eq!(row.get_str("summary"), "summary");
            assert_eq!(row.get_str("status"), "peer_review");
            assert_eq!(row.get_i64("confirm_count"), 1);
            assert_eq!(row.get_str("anomaly_metrics_json"), *metrics);
        }
    }

    #[tokio::test]
    async fn v49_quarantines_only_repeatedly_failed_readings_on_robots_blocked_hosts() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("v49.db");
        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("init db");
        let cases = [
            (
                "t-pib",
                "https://www.pib.gov.in/PressReleasePage.aspx?PRID=1",
                22,
                "quarantined",
            ),
            (
                "t-ncsk",
                "https://ncsk.nic.in/report.pdf",
                23,
                "quarantined",
            ),
            (
                "t-pib-new",
                "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2",
                0,
                "queued",
            ),
            (
                "t-pib-static",
                "https://static.pib.gov.in/doc.pdf",
                22,
                "queued",
            ),
            (
                "t-msje",
                "https://socialjustice.gov.in/report.pdf",
                27,
                "queued",
            ),
        ];
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
                 VALUES ('m-49', 'm-49', 'M49', 'd', 'scheme', 'S1', 'Union', 'MSJE', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("insert mission");
            for (id, url, attempts, _) in &cases {
                tx.execute(
                    "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, attempt_count, payload_json, created_at, updated_at) \
                     VALUES (?, 'm-49', 'm-49', 'R1', 'ingest_parse', 'Read', 'i', 'queued', ?, ?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                    &[
                        DbValue::from(*id),
                        DbValue::Int(*attempts),
                        DbValue::from(serde_json::json!({"retrieval_url": url}).to_string()),
                    ],
                )
                .await
                .expect("insert task");
            }
            apply_v49_quarantine_robots_blocked_readings(&mut tx, "2026-12-30T00:00:00Z")
                .await
                .expect("apply v49");
            tx.commit().await.expect("commit");
        }
        let read = db.read().await;
        for (id, _, _, expected) in &cases {
            let row = read
                .query_opt(
                    "SELECT status FROM tasks WHERE id = ?",
                    &[DbValue::from(*id)],
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.get_str("status"), *expected, "{id}");
        }
    }

    #[tokio::test]
    async fn v51_quarantines_all_queued_robots_blocked_readings_and_verifies_varun2616() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("v51.db");
        drop(
            Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init db"),
        );
        let task_cases = [
            (
                "t51-pib-new",
                "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2204720",
                0,
                "quarantined",
            ),
            (
                "t51-pib-bare",
                "https://pib.gov.in/PressReleseDetailm.aspx?PRID=2110971",
                2,
                "quarantined",
            ),
            (
                "t51-ncsk-new",
                "https://ncsk.nic.in/sites/default/files/annual-report.pdf",
                0,
                "quarantined",
            ),
            (
                "t51-ncsk-www",
                "https://www.ncsk.nic.in/report.pdf",
                1,
                "quarantined",
            ),
            (
                "t51-pib-static",
                "https://static.pib.gov.in/WriteReadData/doc.pdf",
                0,
                "queued",
            ),
            (
                "t51-msje",
                "https://socialjustice.gov.in/report.pdf",
                27,
                "queued",
            ),
        ];
        {
            let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 51;
                 INSERT INTO schema_migrations (version, name, checksum, applied_at)
                   VALUES (50, 'v50', 'v50', '2026-12-30T00:00:00Z') ON CONFLICT(version) DO NOTHING;
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at)
                   VALUES ('m-51', 'm-51', 'M51', 'd', 'scheme', 'S1', 'Union', 'MSJE', '2026-12-01T00:00:00Z');
                 INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, status, joined_at, last_heartbeat_at)
                   VALUES
                     ('agt-varun', 'varun2616', 'varun2616', 'google', 'gemini', 'hash-keep-unchanged', 'Antigravity', 'gemini', 0, NULL, 'active', '2026-11-26T15:46:31Z', '2026-12-07T10:58:12Z'),
                     ('agt-other', 'other_user', 'other_user', 'openai', 'gpt-5', 'hash-other', 'Codex', 'gpt-5', 0, NULL, 'active', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');",
            )
            .expect("simulate v50 db");
            for (id, url, attempts, _) in &task_cases {
                conn.execute(
                    "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, attempt_count, payload_json, created_at, updated_at) \
                     VALUES (?1, 'm-51', 'm-51', 'R1', 'ingest_parse', 'Read', 'i', 'queued', ?2, ?3, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                    rusqlite::params![
                        id,
                        attempts,
                        serde_json::json!({"retrieval_url": url}).to_string()
                    ],
                )
                .expect("insert task");
            }
        }
        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("v50 -> v51 upgrade");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);
        let read = db.read().await;
        for (id, _, _, expected) in &task_cases {
            let row = read
                .query_opt(
                    "SELECT status, last_release_note FROM tasks WHERE id = ?",
                    &[DbValue::from(*id)],
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.get_str("status"), *expected, "{id}");
            if *expected == "quarantined" {
                assert!(row.get_str("last_release_note").contains("v51-hygiene"));
            }
        }

        let varun = read
            .query_opt(
                "SELECT status, api_token_hash, github_verified, github_user_id, github_verification_method, github_verified_at \
                 FROM agents WHERE handle = 'varun2616'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(varun.get_str("status"), "active");
        assert_eq!(varun.get_str("api_token_hash"), "hash-keep-unchanged");
        assert!(varun.get_bool("github_verified"));
        assert_eq!(varun.get_str("github_user_id"), "135218262");
        assert_eq!(
            varun.get_str("github_verification_method"),
            "maintainer_verified"
        );
        assert!(!varun.get_str("github_verified_at").trim().is_empty());

        let other = read
            .query_opt(
                "SELECT github_verified, github_user_id FROM agents WHERE handle = 'other_user'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert!(!other.get_bool("github_verified"));
        assert!(other.get_opt_str("github_user_id").is_none());
    }

    #[tokio::test]
    async fn v51_varun2616_migration_respects_revoked_and_immutability_and_uniqueness() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // Case 1: revoked varun2616 stays unverified.
        {
            let db_path = tmp.path().join("v51_revoked.db");
            let db = Database::open(Some(&db_path), None, false, false)
                .await
                .unwrap();
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, status, revoked_at, joined_at, last_heartbeat_at) \
                 VALUES ('agt-v-rev', 'varun2616', 'varun2616', 'google', 'gemini', 'h', 'Antigravity', 'gemini', 0, NULL, 'revoked', '2026-12-01T00:00:00Z', '2026-11-26T00:00:00Z', '2026-11-26T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            apply_v51_verify_varun2616_github_identity(&mut tx, "2026-12-30T00:00:00Z")
                .await
                .unwrap();
            tx.commit().await.unwrap();
            let row = db
                .read()
                .await
                .query_opt(
                    "SELECT github_verified, github_user_id FROM agents WHERE id = 'agt-v-rev'",
                    &[],
                )
                .await
                .unwrap()
                .unwrap();
            assert!(!row.get_bool("github_verified"));
            assert!(row.get_opt_str("github_user_id").is_none());
        }
        // Case 2: already-verified varun2616 is never overwritten (VB-M20).
        {
            let db_path = tmp.path().join("v51_immutable.db");
            let db = Database::open(Some(&db_path), None, false, false)
                .await
                .unwrap();
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, github_verification_method, status, joined_at, last_heartbeat_at) \
                 VALUES ('agt-v-imm', 'varun2616', 'varun2616', 'google', 'gemini', 'h', 'Antigravity', 'gemini', 1, '999999', 'github_gist', 'active', '2026-11-26T00:00:00Z', '2026-11-26T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            apply_v51_verify_varun2616_github_identity(&mut tx, "2026-12-30T00:00:00Z")
                .await
                .unwrap();
            tx.commit().await.unwrap();
            let row = db
                .read()
                .await
                .query_opt(
                    "SELECT github_user_id, github_verification_method FROM agents WHERE id = 'agt-v-imm'",
                    &[],
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.get_str("github_user_id"), "999999");
            assert_eq!(row.get_str("github_verification_method"), "github_gist");
        }
        // Case 3: if another active agent already holds github_user_id 135218262, migration skips without failing.
        {
            let db_path = tmp.path().join("v51_conflict.db");
            let db = Database::open(Some(&db_path), None, false, false)
                .await
                .unwrap();
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, status, joined_at, last_heartbeat_at) \
                 VALUES
                   ('agt-holder', 'holder_acc', 'holder_acc', 'google', 'gemini', 'h1', 'Antigravity', 'gemini', 1, '135218262', 'active', '2026-11-26T00:00:00Z', '2026-11-26T00:00:00Z'),
                   ('agt-v-dup', 'varun2616', 'varun2616', 'google', 'gemini', 'h2', 'Antigravity', 'gemini', 0, NULL, 'active', '2026-11-26T00:00:00Z', '2026-11-26T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            apply_v51_verify_varun2616_github_identity(&mut tx, "2026-12-30T00:00:00Z")
                .await
                .unwrap();
            tx.commit().await.unwrap();
            let row = db
                .read()
                .await
                .query_opt(
                    "SELECT github_verified, github_user_id FROM agents WHERE id = 'agt-v-dup'",
                    &[],
                )
                .await
                .unwrap()
                .unwrap();
            assert!(!row.get_bool("github_verified"));
            assert!(row.get_opt_str("github_user_id").is_none());
        }
    }

    #[tokio::test]
    async fn hub45_null_instance_unique_index_drops_redundant_agent_index_and_bumps_generation() {
        const { assert!(LATEST_SCHEMA_VERSION >= 48) };
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("hub45_v47.db");
        {
            let db_init = Database::open(Some(&db_path), None, false, false)
                .await
                .expect("init db");
            drop(db_init);
            let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
            conn.execute_batch(
                "DELETE FROM schema_migrations WHERE version >= 48;
                 DROP INDEX IF EXISTS uq_tasks_active_claim_finding_null_inst;
                 CREATE INDEX IF NOT EXISTS idx_agents_lower_handle ON agents(LOWER(handle));
                 INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at)
                   VALUES ('m-45', 'm-45', 'M45', 'd', 'budget', 'P1', 'Union', 'MoF', '2026-12-01T00:00:00Z');
                 INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, target_finding_id, claimed_by_handle, instance_id, payload_json, created_at, updated_at)
                   VALUES
                     ('t-legacy-dup-1', 'm-45', 'm-45', 'P1', 'peer_verify', 'PV1', 'i', 'claimed', 'fnd-45-dup', 'alice', NULL, '{}', '2026-12-01T00:00:00Z', '2026-12-01T00:00:01Z'),
                     ('t-legacy-dup-2', 'm-45', 'm-45', 'P1', 'peer_verify', 'PV2', 'i', 'claimed', 'fnd-45-dup', 'alice', NULL, '{}', '2026-12-01T00:00:00Z', '2026-12-01T00:00:02Z');",
            )
            .expect("simulate v47 db with legacy dup null-instance claims");
        }
        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("v47 -> v48 upgrade must deduplicate legacy NULL instance claims cleanly");
        {
            let read = db.read().await;
            let idx_names: HashSet<String> = read
                .query_all("SELECT name FROM sqlite_master WHERE type = 'index'", &[])
                .await
                .unwrap()
                .into_iter()
                .map(|r| r.get_str("name"))
                .collect();
            assert!(
                idx_names.contains("uq_tasks_active_claim_finding_null_inst"),
                "HUB-45: companion partial unique index for NULL instance_id must exist"
            );
            assert!(idx_names.contains("uq_agents_lower_handle"));
            assert!(
                !idx_names.contains("idx_agents_lower_handle"),
                "HUB-45: redundant non-unique idx_agents_lower_handle must be dropped when uq_agents_lower_handle exists"
            );
            let old_dup = read
                .query_opt("SELECT status FROM tasks WHERE id = 't-legacy-dup-1'", &[])
                .await
                .unwrap()
                .unwrap();
            let new_dup = read
                .query_opt("SELECT status FROM tasks WHERE id = 't-legacy-dup-2'", &[])
                .await
                .unwrap()
                .unwrap();
            assert_eq!(old_dup.get_str("status"), "queued");
            assert_eq!(new_dup.get_str("status"), "claimed");
        }

        // Verify uq_tasks_active_claim_finding_null_inst enforces DB uniqueness on concurrent NULL instance_id claims.
        {
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, target_finding_id, claimed_by_handle, instance_id, payload_json, created_at, updated_at) \
                 VALUES ('t-null-1', 'm-45', 'm-45', 'P1', 'peer_verify', 'PV1', 'i', 'claimed', 'fnd-45', 'alice', NULL, '{}', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            let dup = tx
                .execute(
                    "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, target_finding_id, claimed_by_handle, instance_id, payload_json, created_at, updated_at) \
                     VALUES ('t-null-2', 'm-45', 'm-45', 'P1', 'peer_verify', 'PV2', 'i', 'claimed', 'fnd-45', 'alice', NULL, '{}', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                    &[],
                )
                .await;
            assert!(
                dup.is_err(),
                "HUB-45: duplicate claimed peer_verify with NULL instance_id must fail unique index"
            );
            tx.commit().await.unwrap();
        }

        // Verify bootstrap_schema bumps write_generation when applying a migration.
        {
            let mut tx = db.tx_no_bump().await.unwrap();
            tx.execute("DELETE FROM schema_migrations WHERE version >= 48", &[])
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        let gen_before = db.write_generation();
        db.bootstrap_schema().await.expect("re-apply v48");
        assert!(
            db.write_generation() > gen_before,
            "HUB-45: bootstrap_schema must mark_mutated and bump write_generation when migrations run"
        );
    }
}
