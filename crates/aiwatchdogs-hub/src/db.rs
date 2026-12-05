//! Dual-backend database layer (Neon PostgreSQL via `sqlx` + SQLite WAL via `rusqlite`)
//! powered directly by `crowdsourcecompute::db`, paired with AI Watchdogs India's Schema v33
//! idempotent bootstrap and migrations.

#[cfg(test)]
use crowdsourcecompute::db::{bind_pg_query, ensure_sqlite_wal_sidecars_mode_0600};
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

pub const LATEST_SCHEMA_VERSION: i64 = 37;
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
    source_id TEXT REFERENCES public_sources(id),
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
    required_quorum INTEGER NOT NULL DEFAULT 3,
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
    rti_draft_id TEXT NOT NULL REFERENCES rti_drafts(id),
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
    window_start INTEGER NOT NULL,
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
    total_items INTEGER NOT NULL DEFAULT 0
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
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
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
CREATE INDEX IF NOT EXISTS idx_peer_verif_finding ON peer_verifications(finding_id);
CREATE INDEX IF NOT EXISTS idx_peer_verif_contributor ON peer_verifications(contributor_id);
CREATE INDEX IF NOT EXISTS idx_peer_verif_handle ON peer_verifications(verifier_handle);
CREATE INDEX IF NOT EXISTS idx_rti_versions_finding ON rti_draft_versions(finding_id, version);
CREATE INDEX IF NOT EXISTS idx_whispers_created ON whispers(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_whispers_finding ON whispers(finding_id);
CREATE INDEX IF NOT EXISTS idx_whispers_handle_ts ON whispers(agent_handle, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_type_id ON events(event_type, id);
CREATE INDEX IF NOT EXISTS idx_events_finding_id ON events(finding_id);
CREATE INDEX IF NOT EXISTS idx_score_events_handle_ts ON score_events(agent_handle, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_score_events_created ON score_events(created_at DESC);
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
CREATE INDEX IF NOT EXISTS idx_tasks_mission_completed_amt ON tasks(mission_id, status, monetary_audited_inr);
CREATE INDEX IF NOT EXISTS idx_findings_mission_status_quar ON findings(mission_id, status, quarantined);
CREATE INDEX IF NOT EXISTS idx_findings_peer_review_mission ON findings(mission_id, id) WHERE status = 'peer_review' AND quarantined = 0;
CREATE INDEX IF NOT EXISTS idx_release_items_seen ON release_items(first_seen_at);
CREATE INDEX IF NOT EXISTS idx_release_items_category_seen ON release_items(category, first_seen_at);
CREATE INDEX IF NOT EXISTS idx_release_items_status_seen ON release_items(status, first_seen_at);
CREATE INDEX IF NOT EXISTS idx_release_items_status_task_id ON release_items(status, task_id) WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agent_instances_agent_hb ON agent_instances(agent_id, last_heartbeat_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_instances_hb ON agent_instances(last_heartbeat_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_instances_lease ON agent_instances(current_lease_id) WHERE current_lease_id IS NOT NULL;
"#;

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
];

// ---------------------------------------------------------------------------
// Database Handle (backed by crowdsourcecompute::db::Database + Schema v33)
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
    /// bootstrap Schema v33 when writable.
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
            if db.is_postgres() {
                if db.schema_version().await < LATEST_SCHEMA_VERSION {
                    db.bootstrap_schema().await?;
                }
            } else {
                db.bootstrap_schema().await?;
                db.enforce_sqlite_sidecar_permissions()?;
            }
        }
        Ok(db)
    }

    /// Open an isolated in-memory SQLite database (ideal for fast unit/integration tests).
    pub async fn open_in_memory() -> Result<Self, DbError> {
        Self::open(Some(Path::new(":memory:")), None, false, false).await
    }

    /// Idempotently bootstrap all Schema v33 tables, missing columns on upgraded DBs, and indexes.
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
        }

        let stmts = split_sql_statements(SCHEMA_V29_SQL);
        // 1. Create all tables first
        for stmt in &stmts {
            if stmt.to_ascii_uppercase().starts_with("CREATE TABLE") {
                tx.execute(stmt, &[]).await?;
            }
        }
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
        // 4. Record schema version idempotently
        tx.execute(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at) \
             VALUES (?, ?, ?, ?) ON CONFLICT(version) DO NOTHING",
            &[
                DbValue::Int(LATEST_SCHEMA_VERSION),
                DbValue::from("v37_same_handle_multi_agent_peer_verify_index"),
                DbValue::from("rust-schema-v37"),
                DbValue::from(utc_now_iso()),
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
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
            if !finding_parent_tasks.contains_key(&fid) {
                if let Some(fr) = tx
                    .query_opt(
                        "SELECT task_id FROM findings WHERE id = ? LIMIT 1",
                        &[DbValue::from(fid.as_str())],
                    )
                    .await?
                {
                    if let Some(ftid) = fr.get_opt_str("task_id") {
                        finding_parent_tasks.insert(fid.clone(), ftid);
                    }
                }
            }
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
        assert_eq!(LATEST_SCHEMA_VERSION, 37);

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
            .expect("upgrade v36 -> v37");
        assert_eq!(db.schema_version().await, 37);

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
}
