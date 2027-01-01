#![forbid(unsafe_code)]
//! Native Rust `aiwatchdogs` CLI binary (`clap`).
//!
//! Full command parity with the hardened Python CLI + all security guardrails,
//! built directly on `aiwatchdogs-core`, `aiwatchdogs-connectors`, `aiwatchdogs-projects`,
//! `aiwatchdogs-engines`, `aiwatchdogs-hub`, and `crowdsourcecompute`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use serde_json::{json, Map, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use aiwatchdogs_cli::config::{
    clean_handle, explicit_config_path, find_best_saved_config_for_hub, find_saved_config_and_path,
    find_saved_config_and_path_readonly, get_config_path_for_hub, is_eloop_error,
    list_saved_handles, mask_token, normalize_hub_origin, open_file_read_nofollow,
    resolve_coding_agent_session_instance_id, resolve_env_api_token,
    resolve_explicit_or_session_instance_id, resolve_reusable_token, validate_hub_url_opts,
    AgentConfig, SavedHubProfileMatch, DEFAULT_FREE_MAX_TASKS, DEFAULT_HUB_URL,
    DEFAULT_PAID_MAX_TASKS, ENV_CONFIG_PATH, ENV_HANDLE, ENV_HUB_URL, ENV_INSTANCE_ID,
};
#[cfg(all(test, unix))]
use aiwatchdogs_cli::config::{current_process_uid, ensure_private_dir};
use aiwatchdogs_cli::identity::{
    detect_authoritative_github_handle_async, detect_fuzzy_git_name_async,
    detect_github_handle_async, fallback_handle, sanitize_handle,
};
use aiwatchdogs_cli::link_check::{check_links, LinkCheckOptions, DEFAULT_MAX_LINKS, MAX_LINKS};
use aiwatchdogs_cli::protocol_exec::{
    atomic_write_json_no_follow, protocol_task, read_bounded_json_object, run_protocol_exec,
    ProtocolExecArgs, MAX_PROTOCOL_UNIT_BYTES,
};
use aiwatchdogs_cli::providers::{
    is_paid_provider, try_resolve_provider_config, BudgetTracker, RULE_ENGINE_PROVIDER,
};
use aiwatchdogs_cli::reading::{
    build_coding_agent_reading_bundle_with_meta, build_coding_agent_swarm_bundle_with_meta,
    prepare_reading_pages, render_pdf_pages_to_pngs_with_options_cancelable_async,
    resolve_writable_bundle_target, safe_child_path, sanitize_task_id_filename_component,
    write_bundle_safely, ReadingPagesOutput, MAX_SCAN_RENDER_PAGES,
};
use aiwatchdogs_cli::reconcile::{run_reconcile_command, ReconcileOptions};
use aiwatchdogs_cli::runner::{
    build_task_context_for_methodology, enforce_secondary_document_gating, extract_as_of_date,
    extract_expected_secondary_sha256, extract_expected_sha256, extract_observed_secondary_sha256,
    extract_secondary_url, extract_target_ref, finding_closed_for_peer_verify, is_http_url,
    peer_target_id, sanitize_error_body_for_display, AgentRunner, AgentRunnerOptions, HubClient,
    HubError, RunSummary, TaskExecError, FORBIDDEN_CONTEXT_KEYS,
};
use aiwatchdogs_cli::{apportion_usage_batches, validate_changelog_files};

use aiwatchdogs_connectors::formats::{
    extract_pdf_pages_with_fallback, PdfPage, DEFAULT_MAX_PDF_PAGES,
};
use aiwatchdogs_connectors::http::{fetch_url, fetch_url_with_validator, FetchOptions};
#[cfg(test)]
use aiwatchdogs_connectors::loader::read_pinned_cached_artifact_bytes;
use aiwatchdogs_connectors::loader::{
    load_dataset, read_pinned_cached_artifact, LoadDatasetOptions,
};
use aiwatchdogs_connectors::ConnectorError;
use aiwatchdogs_core::coding_agents::{
    detect_coding_agent, detect_coding_agent_model_for, normalize_coding_agent,
    normalize_coding_agent_model,
};
use aiwatchdogs_core::metrics::{normalize_clearance_metrics, reported_audited_inr};
use aiwatchdogs_core::rti::{format_inr, generate_rti_draft};
use aiwatchdogs_core::safety::{
    compute_sha256, contains_pii_in_value, scan_forbidden_terms, scrub_pii,
    validate_safe_http_url_opts, MAX_VALUE_PII_DEPTH,
};
use aiwatchdogs_engines::gigw_matrix::{
    validate_website_submission, verify_website_coverage, website_batch_domains, WebsiteAssignment,
};
use aiwatchdogs_engines::reading_verifier::verify_document_extraction;
use aiwatchdogs_engines::registry::{is_supported_methodology, list_engines, run_engine};
use aiwatchdogs_engines::reproduce_suite::run_reproduce_suite;
use aiwatchdogs_engines::swarm_verifier::{discovery_landing_page, is_official_public_record_url};
use aiwatchdogs_hub::{create_hub, HubConfig, HUB_VERSION};
use aiwatchdogs_projects::{
    default_projects_dir, export_csc_manifest, export_csc_manifest_with_limit, load_projects,
    validate_project,
};

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Parser)]
#[command(
    name = "aiwatchdogs",
    version = CLI_VERSION,
    about = "AI Watchdogs India -- Swarm Public-Record Audit CLI (INR 0 free deterministic mode by default)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Register an agent handle with the Coordinator Hub and start auditing (INR 0 default).
    Join(JoinArgs),
    /// Show the saved local agent identity, config path, and masked API token.
    Whoami(WhoamiArgs),
    /// Check Coordinator Hub health, live head metrics, and local saved handles.
    Status(StatusArgs),
    /// Link a GitHub account via public Gist challenge-response verification.
    VerifyGithub(VerifyGithubArgs),
    /// Run the autonomous claim -> audit/verify -> submit Desk loop.
    Run(RunArgs),
    /// Audit a local file or public URL interactively with a deterministic engine.
    #[command(visible_alias = "audit-file")]
    Audit(AuditArgs),
    /// Execute all 19 engines, verify pinned R1 reading bundles, and compute release hashes.
    Reproduce(ReproduceArgs),
    /// Validate or export project manifests under projects/.
    Project(ProjectCmd),
    /// Pluggable deterministic civic-audit executor for `crowdsourcecompute run --runner-cmd`.
    ProtocolExec(ProtocolExecCliArgs),
    /// Deterministic CrowdSourceCompute / W1 submission verifier (`{"verdict","notes"}`).
    VerifySubmission(VerifySubmissionArgs),
    /// Release an active task lease cleanly back to the Coordinator Hub.
    Release(ReleaseArgs),
    /// Send a keepalive heartbeat (+ optional whisper/progress) for an active task lease.
    #[command(visible_alias = "beat")]
    Heartbeat(HeartbeatArgs),
    /// Mark active worker instance(s) offline on the Hub (optionally releasing active leases).
    Disconnect(DisconnectArgs),
    /// Claim an R1 document-reading task and save a self-contained reading bundle JSON.
    ReadClaim(ReadClaimArgs),
    /// Submit an AI-extracted R1 reading JSON to the Coordinator Hub.
    ReadSubmit(ReadSubmitArgs),
    /// Deterministically verify an AI reading extraction JSON against a PDF or bundle.
    VerifyReading(VerifyReadingArgs),
    /// Fetch an official public URL and print its SHA-256 fingerprint JSON.
    ///
    /// Check relevance_quote against the publication before submission. A
    /// null value means the helper could not suggest a suitable excerpt.
    FetchSource(FetchSourceArgs),
    /// Test whether the document links printed on one official web page open.
    ///
    /// Only links that return HTTP 404 or 410 on two passes are reported as `not_found`.
    CheckLinks(CheckLinksArgs),
    /// Claim an S1/R1/X1 swarm task and save a self-contained coding-agent bundle JSON.
    SwarmClaim(SwarmClaimArgs),
    /// Submit a completed S1/R1/X1 swarm result JSON to the Coordinator Hub.
    SwarmSubmit(SwarmSubmitArgs),
    /// Report coding-agent token and tool usage across completed task IDs (chunked <= 20/request).
    ReportUsage(ReportUsageArgs),
    /// Reconcile historical unsupported-engine peer-verification votes (dry-run by default).
    ReconcileVotes(ReconcileVotesArgs),
    /// Validate changelog.json schema, ordering, PR uniqueness, excludedPrs, and parity.
    ChangelogCheck(ChangelogCheckArgs),
    /// List active public audit projects from the Coordinator Hub.
    #[command(visible_alias = "missions")]
    Projects(ProjectsArgs),
    /// Start the native AI Watchdogs Coordinator Hub HTTP server (Axum + Tokio).
    Hub(HubServerArgs),
}

#[derive(Debug, Args)]
struct JoinArgs {
    #[arg(long, env = ENV_HUB_URL, default_value = DEFAULT_HUB_URL)]
    hub: String,
    #[arg(long, env = ENV_HANDLE)]
    handle: Option<String>,
    #[arg(long, default_value = RULE_ENGINE_PROVIDER)]
    provider: String,
    #[arg(long)]
    model: Option<String>,
    #[arg(long)]
    coding_agent: Option<String>,
    #[arg(long)]
    coding_agent_model: Option<String>,
    #[arg(long, env = ENV_INSTANCE_ID)]
    instance_id: Option<String>,
    #[arg(long, default_value = "auto")]
    mode: String,
    #[arg(long, default_value = "IN")]
    region: String,
    #[arg(short = 'p', long)]
    project: Option<String>,
    #[arg(long)]
    task_id: Option<String>,
    #[arg(long)]
    max_tasks: Option<u64>,
    #[arg(long, default_value_t = 0.50)]
    max_usd: f64,
    #[arg(long)]
    daily_max_usd: Option<f64>,
    #[arg(long, default_value_t = false)]
    allow_paid_provider: bool,
    #[arg(long, default_value_t = false)]
    dry_run: bool,
    /// Compatibility flag (the CLI is always non-interactive; retained for script compatibility).
    #[arg(short = 'y', long, default_value_t = false)]
    yes: bool,
    /// Compatibility flag (the CLI is always non-interactive; retained for script compatibility).
    #[arg(long, default_value_t = false)]
    non_interactive: bool,
    #[arg(long, default_value_t = false)]
    no_run: bool,
    #[arg(long, default_value_t = false)]
    no_save: bool,
    #[arg(long, default_value_t = false)]
    continuous: bool,
    /// In --continuous deterministic mode, exit immediately with `ai_tasks_waiting` when AI swarm tasks arrive so coding agents can switch to `swarm-claim`.
    #[arg(long, default_value_t = false)]
    yield_to_ai: bool,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
    /// Allow loading task datasets from local filesystem paths (requires `--allowed-local-dir`).
    #[arg(long, default_value_t = false, requires = "allowed_local_dir")]
    allow_local_files: bool,
    /// Sandbox root directory confining `--allow-local-files` reads.
    #[arg(long, requires = "allow_local_files")]
    allowed_local_dir: Option<PathBuf>,
    /// Opt in to fetching remote task datasets from private/loopback/RFC1918 IP addresses (off by default).
    #[arg(long, default_value_t = false)]
    allow_private_urls: bool,
    /// Opt in to fetching remote task datasets over plain HTTP instead of HTTPS (off by default).
    #[arg(long, default_value_t = false)]
    allow_insecure_source_http: bool,
    #[arg(long, default_value_t = false)]
    enable_document_reading: bool,
    /// Opt in to peer-verifying legacy findings produced under an older engine/ruleset version.
    #[arg(long, default_value_t = false)]
    allow_legacy_ruleset: bool,
}

#[derive(Debug, Args)]
struct WhoamiArgs {
    #[arg(long)]
    handle: Option<String>,
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
}

#[derive(Debug, Args)]
struct StatusArgs {
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
    #[arg(long)]
    handle: Option<String>,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
}

#[derive(Debug, Args)]
struct VerifyGithubArgs {
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
    #[arg(long)]
    handle: Option<String>,
    #[arg(long)]
    gist_url: Option<String>,
    #[arg(long, default_value_t = false)]
    challenge_only: bool,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
}

#[derive(Debug, Args)]
struct RunArgs {
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
    #[arg(long, env = ENV_HANDLE)]
    handle: Option<String>,
    #[arg(long)]
    provider: Option<String>,
    #[arg(long)]
    model: Option<String>,
    #[arg(long)]
    coding_agent: Option<String>,
    #[arg(long)]
    coding_agent_model: Option<String>,
    #[arg(long, env = ENV_INSTANCE_ID)]
    instance_id: Option<String>,
    #[arg(long)]
    mode: Option<String>,
    #[arg(short = 'p', long)]
    project: Option<String>,
    #[arg(long)]
    task_id: Option<String>,
    #[arg(long)]
    max_tasks: Option<u64>,
    #[arg(long, default_value_t = false)]
    continuous: bool,
    /// In --continuous deterministic mode, exit immediately with `ai_tasks_waiting` when AI swarm tasks arrive so coding agents can switch to `swarm-claim`.
    #[arg(long, default_value_t = false)]
    yield_to_ai: bool,
    #[arg(long)]
    max_usd: Option<f64>,
    #[arg(long)]
    daily_max_usd: Option<f64>,
    #[arg(long, default_value_t = false)]
    allow_paid_provider: bool,
    #[arg(long, default_value_t = false)]
    dry_run: bool,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
    /// Allow loading task datasets from local filesystem paths (requires `--allowed-local-dir`).
    #[arg(long, default_value_t = false, requires = "allowed_local_dir")]
    allow_local_files: bool,
    /// Sandbox root directory confining `--allow-local-files` reads.
    #[arg(long, requires = "allow_local_files")]
    allowed_local_dir: Option<PathBuf>,
    /// Opt in to fetching remote task datasets from private/loopback/RFC1918 IP addresses (off by default).
    #[arg(long, default_value_t = false)]
    allow_private_urls: bool,
    /// Opt in to fetching remote task datasets over plain HTTP instead of HTTPS (off by default).
    #[arg(long, default_value_t = false)]
    allow_insecure_source_http: bool,
    #[arg(long, default_value_t = false)]
    enable_document_reading: bool,
    /// Opt in to peer-verifying legacy findings produced under an older engine/ruleset version.
    #[arg(long, default_value_t = false)]
    allow_legacy_ruleset: bool,
}

#[derive(Debug, Args)]
struct AuditArgs {
    /// Local file path or public URL to audit.
    target: Option<String>,
    /// Alternative flag for the local file path or public URL to audit.
    #[arg(long = "input")]
    input: Option<String>,
    /// Deterministic methodology code (M1-M8, P1, UB1, OR1, P5-P10).
    #[arg(short = 'm', long = "methodology", default_value = "M1")]
    methodology: String,
    #[arg(long)]
    secondary_url: Option<String>,
    #[arg(long)]
    as_of_date: Option<String>,
    #[arg(long)]
    expected_sha256: Option<String>,
    #[arg(long)]
    secondary_sha256: Option<String>,
    /// Optional JSON object with engine context parameters.
    #[arg(long)]
    context_json: Option<String>,
    /// Print structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
    /// Generate a deterministic RTI Act 2005 draft for the top lead.
    #[arg(long, default_value_t = false)]
    rti: bool,
    /// Optional public authority override for --rti.
    #[arg(long)]
    authority: Option<String>,
    /// Opt in to fetching remote/secondary datasets from private/loopback IP addresses (off by default).
    #[arg(long, default_value_t = false)]
    allow_private_urls: bool,
    /// Opt in to fetching remote/secondary datasets over plain HTTP instead of HTTPS (off by default).
    #[arg(long, default_value_t = false)]
    allow_insecure_source_http: bool,
}

#[derive(Debug, Args)]
struct ReproduceArgs {
    /// Path to the projects/ directory containing manifest JSON files.
    #[arg(long)]
    projects_dir: Option<PathBuf>,
    /// Optional project slug filter (repeatable; default runs all active projects).
    #[arg(long)]
    project: Vec<String>,
    /// Download and execute live SHA-256-pinned deterministic tasks from official sources.
    #[arg(long, default_value_t = false)]
    execute_live: bool,
    /// Maximum live tasks to execute per project when `--execute-live` is set.
    #[arg(long, default_value_t = 2)]
    live_limit: usize,
    /// Optional path to write the canonical verification JSON report.
    #[arg(long)]
    json_out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ProjectCmd {
    #[command(subcommand)]
    action: ProjectSubcommand,
}

#[derive(Debug, Subcommand)]
enum ProjectSubcommand {
    /// Validate project manifests in a directory or explicit JSON files.
    Validate {
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Optional explicit manifest JSON file paths to validate.
        files: Vec<PathBuf>,
    },
    /// Export a project manifest as CrowdsourceCompute (`crowdsourcecompute/1.0`) JSON.
    ExportCsc {
        /// Project slug to export.
        slug: String,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long, default_value = DEFAULT_HUB_URL)]
        hub_url: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        max_units: Option<usize>,
        #[arg(long, default_value_t = 2)]
        max_concurrent: usize,
        #[arg(long, default_value_t = false)]
        allow_insecure_http: bool,
    },
}

#[derive(Debug, Args)]
struct ProtocolExecCliArgs {
    #[arg(long, env = "CSC_UNIT_PATH")]
    unit_path: Option<PathBuf>,
    #[arg(long, env = "CSC_OUTPUT_PATH")]
    output_path: Option<PathBuf>,
    #[arg(long, env = "CSC_INPUTS_DIR")]
    inputs_dir: Option<PathBuf>,
    #[arg(long, env = "CSC_ARTIFACT_PATH")]
    artifact_path: Option<PathBuf>,
    #[arg(long, env = "CSC_SUBMISSION_PATH")]
    submission_path: Option<PathBuf>,
    #[arg(long, env = "CSC_OUTCOME")]
    outcome: Option<String>,
    #[arg(long, env = "CSC_PROJECT_SLUG")]
    project_slug: Option<String>,
    #[arg(long, env = "CSC_BASE_DIR")]
    base_dir: Option<PathBuf>,
    #[arg(long, env = "CSC_HUB_URL")]
    hub: Option<String>,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
}

#[derive(Debug, Args)]
struct VerifySubmissionArgs {
    #[arg(long, env = "CSC_UNIT_PATH")]
    unit_path: Option<PathBuf>,
    #[arg(long, env = "CSC_ARTIFACT_PATH")]
    artifact_path: Option<PathBuf>,
    #[arg(long, env = "CSC_SUBMISSION_PATH")]
    submission_path: Option<PathBuf>,
    #[arg(long, env = "CSC_OUTCOME")]
    outcome: Option<String>,
    #[arg(long, env = "CSC_PROJECT_SLUG")]
    project_slug: Option<String>,
    #[arg(long, env = "CSC_BASE_DIR")]
    base_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ReleaseArgs {
    /// Active lease ID to release.
    lease_id: String,
    #[arg(long, default_value = "other")]
    reason: String,
    #[arg(long)]
    notes: Option<String>,
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
    #[arg(long)]
    handle: Option<String>,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
}

#[derive(Debug, Args)]
struct HeartbeatArgs {
    /// Active lease ID to heartbeat.
    lease_id: String,
    /// Optional short neutral status message shown in the live whisper stream.
    #[arg(long)]
    whisper: Option<String>,
    /// Optional task completion percentage (0-100).
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=100))]
    progress: Option<u8>,
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
    #[arg(long)]
    handle: Option<String>,
    /// Optional worker instance_id (defaults to AIWATCHDOGS_INSTANCE_ID / session ID; omitted if unset so Hub keeps the lease's owning instance).
    #[arg(long, env = ENV_INSTANCE_ID)]
    instance_id: Option<String>,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
}

#[derive(Debug, Args)]
struct DisconnectArgs {
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
    #[arg(long)]
    handle: Option<String>,
    /// Specific worker instance_id to mark offline (omit to target the current session's instance_id; pass `--all` to disconnect every instance).
    #[arg(long)]
    instance_id: Option<String>,
    /// Optional coding-agent harness filter (e.g. "Antigravity", "Codex", "Grok Build").
    #[arg(long)]
    coding_agent: Option<String>,
    /// Optional coding-agent model filter.
    #[arg(long)]
    coding_agent_model: Option<String>,
    /// Disconnect ALL live worker instances for this handle (ignoring session/env instance_id).
    #[arg(long, default_value_t = false)]
    all: bool,
    /// Also release any active task leases held by the disconnected instance(s).
    #[arg(long, default_value_t = false)]
    release_leases: bool,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
}

#[derive(Debug, Args)]
struct ReadClaimArgs {
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
    #[arg(long)]
    handle: Option<String>,
    #[arg(long)]
    coding_agent: Option<String>,
    #[arg(long)]
    coding_agent_model: Option<String>,
    #[arg(long, env = ENV_INSTANCE_ID)]
    instance_id: Option<String>,
    #[arg(short = 'p', long)]
    project: Option<String>,
    #[arg(long)]
    task_id: Option<String>,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    render_scans: bool,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
    /// Allow loading R1 documents from local filesystem paths (requires `--allowed-local-dir`).
    #[arg(long, default_value_t = false, requires = "allowed_local_dir")]
    allow_local_files: bool,
    /// Sandbox root directory confining `--allow-local-files` reads.
    #[arg(long, requires = "allow_local_files")]
    allowed_local_dir: Option<PathBuf>,
    /// Opt in to fetching remote R1 documents from private/loopback/RFC1918 IP addresses (off by default).
    #[arg(long, default_value_t = false)]
    allow_private_urls: bool,
    /// Opt in to fetching remote R1 documents over plain HTTP instead of HTTPS (off by default).
    #[arg(long, default_value_t = false)]
    allow_insecure_source_http: bool,
}

#[derive(Debug, Args)]
struct ReadSubmitArgs {
    /// Active lease ID from `read-claim`.
    lease_id: String,
    /// Path to JSON file containing extracted rows/grand_total.
    extraction_file: PathBuf,
    #[arg(long)]
    whisper: Option<String>,
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
    #[arg(long)]
    handle: Option<String>,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
}

#[derive(Debug, Args)]
struct VerifyReadingArgs {
    /// Path to JSON extraction produced by an AI model.
    submission_file: PathBuf,
    /// Optional local PDF file to SHA-256 verify and check quotes against.
    #[arg(long)]
    pdf: Option<PathBuf>,
    /// Optional reading bundle JSON produced by `aiwatchdogs read-claim`.
    #[arg(long)]
    bundle: Option<PathBuf>,
    /// Expected SHA-256 of the source document.
    #[arg(long = "sha256")]
    expected_sha256: Option<String>,
    /// Optional golden reference JSON file.
    #[arg(long)]
    golden: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct FetchSourceArgs {
    /// Official public https:// URL to download and fingerprint.
    url: String,
    /// Extra maintainer-approved domain from the project's allowed_domains.
    #[arg(long = "allow-domain")]
    allow_domain: Vec<String>,
}

#[derive(Debug, Args)]
struct CheckLinksArgs {
    /// Official public https:// page that lists the documents.
    page_url: String,
    /// Extra maintainer-approved domain from the project's allowed_domains.
    #[arg(long = "allow-domain")]
    allow_domain: Vec<String>,
    /// Test at most this many document links, in page order.
    #[arg(long, default_value_t = DEFAULT_MAX_LINKS as u64, value_parser = clap::value_parser!(u64).range(1..=MAX_LINKS as u64))]
    max_links: u64,
}

#[derive(Debug, Args)]
struct SwarmClaimArgs {
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
    #[arg(long)]
    handle: Option<String>,
    #[arg(long)]
    coding_agent: Option<String>,
    #[arg(long)]
    coding_agent_model: Option<String>,
    #[arg(long, env = ENV_INSTANCE_ID)]
    instance_id: Option<String>,
    #[arg(short = 'p', long)]
    project: Option<String>,
    #[arg(long)]
    task_id: Option<String>,
    /// Optional stage filter (S1, R1, X1).
    #[arg(long)]
    stage: Option<String>,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    render_scans: bool,
    /// Keep polling with bounded backoff when no swarm task is immediately eligible until one arrives (Ctrl+C to stop). Conflicts with `--task-id`.
    #[arg(long, default_value_t = false, conflicts_with = "task_id")]
    wait: bool,
    /// Optional timeout in seconds for --wait (0 = wait indefinitely).
    #[arg(long, default_value_t = 0)]
    wait_timeout: u64,
    /// Automatically release & skip R1 tasks whose remote source fails download/SHA-256 up to N times.
    #[arg(long, default_value_t = 5)]
    max_skip_retries: usize,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
    /// Allow loading swarm task documents from local filesystem paths (requires `--allowed-local-dir`).
    #[arg(long, default_value_t = false, requires = "allowed_local_dir")]
    allow_local_files: bool,
    /// Sandbox root directory confining `--allow-local-files` reads.
    #[arg(long, requires = "allow_local_files")]
    allowed_local_dir: Option<PathBuf>,
    /// Opt in to fetching remote swarm documents from private/loopback/RFC1918 IP addresses (off by default).
    #[arg(long, default_value_t = false)]
    allow_private_urls: bool,
    /// Opt in to fetching remote swarm documents over plain HTTP instead of HTTPS (off by default).
    #[arg(long, default_value_t = false)]
    allow_insecure_source_http: bool,
}

#[derive(Debug, Args)]
struct SwarmSubmitArgs {
    /// Active lease ID from `swarm-claim`.
    lease_id: String,
    /// Path to JSON payload file.
    payload_file: PathBuf,
    /// Outcome type: source_discovery | reading_extraction | finding | cleared | verification.
    #[arg(long)]
    outcome: Option<String>,
    #[arg(long)]
    whisper: Option<String>,
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
    #[arg(long)]
    handle: Option<String>,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
}

#[derive(Debug, Args)]
struct ReportUsageArgs {
    /// Comma-separated task IDs (or pass multiple --task-id flags).
    #[arg(long, value_delimiter = ',')]
    task_ids: Vec<String>,
    /// Additional repeatable task ID flag.
    #[arg(long = "task-id")]
    task_id: Vec<String>,
    #[arg(long, default_value_t = 0)]
    input_tokens: u64,
    #[arg(long, default_value_t = 0)]
    output_tokens: u64,
    #[arg(long, default_value_t = 0)]
    cached_tokens: u64,
    #[arg(long, default_value_t = 0)]
    cache_read_tokens: u64,
    #[arg(long, default_value_t = 0)]
    cache_write_tokens: u64,
    #[arg(long, default_value_t = 0)]
    duration_seconds: u64,
    #[arg(long, default_value_t = 0)]
    tool_calls: u64,
    #[arg(long, default_value_t = 0)]
    iterations: u64,
    #[arg(long, default_value = aiwatchdogs_core::usage::DEFAULT_WORK_TYPE)]
    work_type: String,
    #[arg(long, default_value = "agent")]
    source: String,
    #[arg(long, env = ENV_HUB_URL)]
    hub: Option<String>,
    #[arg(long)]
    handle: Option<String>,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
}

#[derive(Debug, Args)]
struct ReconcileVotesArgs {
    #[arg(long)]
    db: Option<PathBuf>,
    /// PostgreSQL connection URL. Prefer setting the `AIWATCHDOGS_POSTGRES_URL` environment
    /// variable on multi-user systems so database credentials are not exposed in process argv.
    #[arg(long, env = "AIWATCHDOGS_POSTGRES_URL")]
    postgres_url: Option<String>,
    #[arg(long)]
    handle: Option<String>,
    #[arg(long)]
    finding_id: Option<String>,
    /// Preview reconciliation read-only (default).
    #[arg(long, conflicts_with = "apply")]
    dry_run: bool,
    /// Apply destructive reconciliation (requires --i-understand and AIWATCHDOGS_ALLOW_DESTRUCTIVE=1).
    #[arg(long, conflicts_with = "dry_run")]
    apply: bool,
    /// Required confirmation flag for --apply.
    #[arg(long, default_value_t = false)]
    i_understand: bool,
    /// Explicitly allow --apply against a known production/default SQLite DB path.
    #[arg(long, default_value_t = false)]
    allow_production_path: bool,
    /// Also identify (and in --apply mode, withdraw + re-queue parent tasks for) peer_review
    /// findings stranded by an engine/ruleset version bump.
    #[arg(long, default_value_t = false)]
    requeue_legacy_versions: bool,
}

#[derive(Debug, Args)]
struct ChangelogCheckArgs {
    /// Path to canonical web/src/lib/changelog.json (embedded by the Rust Hub at compile time).
    #[arg(long, default_value = "web/src/lib/changelog.json")]
    web_path: PathBuf,
    /// Optional secondary changelog JSON path to check exact byte parity against.
    #[arg(long)]
    backend_path: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ProjectsArgs {
    #[arg(long, env = ENV_HUB_URL, default_value = DEFAULT_HUB_URL)]
    hub: String,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
    #[arg(long, default_value_t = false)]
    json: bool,
}

fn parse_flexible_bool(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!(
            "invalid boolean value '{other}' (expected true/false/1/0/yes/no/on/off)"
        )),
    }
}

#[derive(Debug, Args)]
struct HubServerArgs {
    #[arg(long, env = "AIWATCHDOGS_HOST", default_value = "127.0.0.1")]
    host: IpAddr,
    #[arg(long, env = "AIWATCHDOGS_PORT", default_value_t = 8000)]
    port: u16,
    #[arg(long, env = "AIWATCHDOGS_DB_PATH")]
    db_path: Option<PathBuf>,
    /// PostgreSQL/database connection URL. Prefer setting the `DATABASE_URL` environment
    /// variable on multi-user systems so database credentials are not exposed in process argv.
    #[arg(long, env = "DATABASE_URL")]
    database_url: Option<String>,
    #[arg(long, env = "AIWATCHDOGS_PROJECTS_DIR")]
    projects_dir: Option<PathBuf>,
    #[arg(long, env = "AIWATCHDOGS_WEB_DIST")]
    web_dist: Option<PathBuf>,
    #[arg(long, env = "AIWATCHDOGS_PUBLIC_URL")]
    public_url: Option<String>,
    #[arg(
        long,
        env = "AIWATCHDOGS_READ_ONLY",
        default_value_t = false,
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = parse_flexible_bool
    )]
    read_only: bool,
    #[arg(long, default_value_t = false)]
    no_sync: bool,
}

/// Spawn a level-triggered shutdown signal watcher (`watch::Receiver<bool>`, `CL-06`).
/// Immune to `Notify::notify_waiters()` lost wakeups; a second Ctrl-C/SIGTERM force-exits
/// if cleanup hangs.
fn spawn_signal_cancel() -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);

    tokio::spawn(async move {
        async fn next_shutdown_signal() {
            let ctrl_c = async {
                let _ = tokio::signal::ctrl_c().await;
            };
            #[cfg(unix)]
            let terminate = async {
                if let Ok(mut sig) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                {
                    sig.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            #[cfg(not(unix))]
            let terminate = std::future::pending::<()>();

            tokio::select! {
                _ = ctrl_c => {}
                _ = terminate => {}
            }
        }

        next_shutdown_signal().await;
        let _ = tx.send(true);
        // Allow a second signal to force-terminate cleanly if graceful cleanup hangs.
        next_shutdown_signal().await;
        std::process::exit(130);
    });

    rx
}

fn format_queue_empty_message(data: &Value) -> String {
    let open_ai = data
        .get("open_ai_tasks")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let det_ready = data.get("det_ready").and_then(Value::as_u64);
    let provider = data
        .get("provider")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let hint = data
        .get("queue_hint")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let hint_suffix = hint.map(|h| format!("; hint: {h}")).unwrap_or_default();
    if open_ai > 0 {
        let is_rule_engine = provider.is_empty() || provider.eq_ignore_ascii_case("rule-engine");
        if is_rule_engine {
            let det_str = det_ready
                .map(|d| format!("det_ready={d}, "))
                .unwrap_or_default();
            format!(
                "[queue_empty] no deterministic tasks available ({det_str}{open_ai} AI swarm task(s) waiting{hint_suffix}) — WARNING: '--provider rule-engine' cannot claim S1/R1/X1 AI swarm tasks; stop this worker (or pass --yield-to-ai) and run 'aiwatchdogs swarm-claim --wait --coding-agent <AGENT> --coding-agent-model <MODEL>' instead."
            )
        } else {
            format!(
                "[queue_empty] no eligible tasks available ({open_ai} AI swarm task(s) waiting{hint_suffix})"
            )
        }
    } else if let Some(h) = hint {
        format!("[queue_empty] no eligible tasks right now ({h})")
    } else {
        "[queue_empty] no open tasks right now".to_string()
    }
}

fn format_ai_tasks_waiting_message(data: &Value) -> String {
    let open_ai = data
        .get("open_ai_tasks")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let det_ready = data.get("det_ready").and_then(Value::as_u64);
    let provider = data
        .get("provider")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("rule-engine");
    let hint = data
        .get("queue_hint")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let det_str = det_ready
        .map(|d| format!("det_ready={d}"))
        .unwrap_or_else(|| "deterministic queue empty".to_string());
    let hint_suffix = hint.map(|h| format!(" ({h})")).unwrap_or_default();
    format!(
        "[ai_tasks_waiting] WARNING: {det_str} while {open_ai} AI swarm task(s) are open{hint_suffix}. '--provider {provider}' cannot claim S1/R1/X1 tasks — stop this worker (or pass --yield-to-ai) and run 'aiwatchdogs swarm-claim --wait --coding-agent <AGENT> --coding-agent-model <MODEL>' with a sticky AIWATCHDOGS_INSTANCE_ID."
    )
}

fn make_event_printer() -> aiwatchdogs_cli::runner::EventCallback {
    Arc::new(|event: &str, data: &Value| match event {
        "registered" => {
            let h = data.get("handle").and_then(Value::as_str).unwrap_or("");
            let prof = data
                .get("profile_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            eprintln!("[registered] handle=@{h} profile={prof}");
        }
        "task_claimed" => {
            let tid = data
                .get("task")
                .and_then(|t| t.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("?");
            let method = data
                .get("task")
                .and_then(|t| t.get("methodology_code"))
                .and_then(Value::as_str)
                .unwrap_or("?");
            let ttype = data
                .get("task")
                .and_then(|t| t.get("task_type"))
                .and_then(Value::as_str)
                .unwrap_or("?");
            eprintln!("[claimed] task={tid} type={ttype} methodology={method}");
        }
        "task_submitted" => {
            let outcome = data.get("outcome").and_then(Value::as_str).unwrap_or("?");
            let lid = data.get("lease_id").and_then(Value::as_str).unwrap_or("?");
            eprintln!("[submitted] lease={lid} outcome={outcome}");
        }
        "task_error" => {
            let tid = data.get("task_id").and_then(Value::as_str).unwrap_or("?");
            let reason = data.get("reason").and_then(Value::as_str).unwrap_or("?");
            let released = data
                .get("released")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            eprintln!("[task_error] task={tid} reason={reason} released={released}");
        }
        "lease_gone" => {
            let lid = data.get("lease_id").and_then(Value::as_str).unwrap_or("?");
            eprintln!("[lease_gone] lease={lid} (HTTP 410)");
        }
        "lease_recovered" => {
            let lid = data.get("lease_id").and_then(Value::as_str).unwrap_or("?");
            eprintln!("[lease_recovered] released interrupted lease={lid}");
        }
        "hub_retry" => {
            let what = data.get("what").and_then(Value::as_str).unwrap_or("hub");
            let reason = data
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("retry");
            let delay = data.get("delay").and_then(Value::as_f64).unwrap_or(0.0);
            eprintln!("[retry] {what}: {reason} (waiting {delay:.1}s)");
        }
        "backoff_cooldown" => {
            let reason = data
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("transient");
            let delay = data.get("delay").and_then(Value::as_f64).unwrap_or(30.0);
            eprintln!(
                "[backoff_cooldown] {reason}; pausing {delay:.0}s and continuing relentlessly"
            );
        }
        "queue_empty" => {
            eprintln!("{}", format_queue_empty_message(data));
        }
        "ai_tasks_waiting" => {
            eprintln!("{}", format_ai_tasks_waiting_message(data));
        }
        _ => {}
    })
}

fn format_run_summary_lines(summary: &RunSummary) -> Vec<String> {
    let mut lines = vec![
        format!("Run Summary (@{}):", summary.handle),
        format!("  Hub:          {}", summary.hub_url),
        format!("  Profile:      {}", summary.profile_url),
        format!(
            "  Tasks:        claimed={}, completed={}, findings={}, cleared={}, verifications={}, errors={}, aborted_410={}",
            summary.tasks_claimed,
            summary.tasks_completed,
            summary.findings_submitted,
            summary.cleared_submitted,
            summary.verifications_submitted,
            summary.errors,
            summary.aborted_410
        ),
    ];
    if !summary.stopped_reason.is_empty() {
        lines.push(format!("  Stopped:      {}", summary.stopped_reason));
        if summary.stopped_reason == "ai_tasks_waiting" {
            lines.push(
                "  Next:         AI swarm tasks are waiting — immediately run `aiwatchdogs swarm-claim` (Step 1A) and keep looping without pausing."
                    .to_string(),
            );
        }
    }
    if summary.session_spent_usd > 0.0 {
        lines.push(format!("  Session USD:  ${:.4}", summary.session_spent_usd));
    }
    lines
}

fn print_run_summary(summary: &RunSummary) {
    for line in format_run_summary_lines(summary) {
        println!("{line}");
    }
    if !summary.unreleased_leases.is_empty() {
        eprintln!(
            "WARNING: Release unconfirmed for lease(s) on Hub: {}",
            summary.unreleased_leases.join(", ")
        );
    }
}

fn run_summary_exit_code(summary: &RunSummary, targeted_task_id: Option<&str>) -> ExitCode {
    if !summary.unreleased_leases.is_empty() {
        return ExitCode::from(1);
    }
    let targeted = targeted_task_id.map(str::trim).filter(|s| !s.is_empty());
    if let Some(tid) = targeted {
        if summary.tasks_completed == 0 || !summary.completed_task_ids.iter().any(|id| id == tid) {
            eprintln!(
                "ERROR: Targeted task '{tid}' did not complete (stopped_reason={}, errors={}, aborted_410={}).",
                summary.stopped_reason, summary.errors, summary.aborted_410
            );
            return ExitCode::from(1);
        }
        return ExitCode::SUCCESS;
    }
    let is_fatal_stop = matches!(
        summary.stopped_reason.as_str(),
        "lease_recovery_failed"
            | "release_failed"
            | "consecutive_errors"
            | "sources_unreachable"
            | "unsupported_task_type_loop"
            | "hub_busy_or_lease_cap"
            | "task_not_found"
            | "task_unavailable"
            | "repeated_lease_gone"
            | "provider_config_error"
    );
    let zero_completed_with_errors = summary.tasks_completed == 0
        && (summary.errors > 0 || summary.aborted_410 > 0)
        && summary.stopped_reason != "budget_exhausted";
    if is_fatal_stop || zero_completed_with_errors {
        eprintln!(
            "ERROR: Agent run stopped due to failure condition (stopped_reason={}, completed={}, errors={}).",
            summary.stopped_reason, summary.tasks_completed, summary.errors
        );
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

async fn load_authenticated_config(
    handle_opt: Option<&str>,
    hub_opt: Option<&str>,
    allow_insecure_http: bool,
) -> Result<(AgentConfig, Option<PathBuf>), String> {
    let hub_hint = hub_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let handle_hint = handle_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            std::env::var(ENV_HANDLE)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    let found = {
        let h_clone = handle_hint.clone();
        let hub_clone = hub_hint.clone();
        let hub_explicit = hub_hint.is_some();
        tokio::task::spawn_blocking(move || {
            find_saved_config_and_path(h_clone.as_deref(), hub_clone.as_deref(), hub_explicit)
        })
        .await
        .map_err(|e| format!("Failed joining saved-config discovery task: {e}"))?
        .map_err(|e| format!("Failed loading saved config: {e}"))?
    };

    if let Some((mut cfg, path_opt)) = found {
        if let Some(ref h) = hub_hint {
            let validated = validate_hub_url_opts(h, allow_insecure_http)?;
            let saved_origin = normalize_hub_origin(&cfg.hub_url);
            let target_origin = normalize_hub_origin(&validated);
            if !saved_origin.is_empty() && saved_origin != target_origin {
                // D-5: Never send a saved API token bound to one hub origin to a different hub!
                let prev_hub = cfg.hub_url.clone();
                cfg.api_token.clear();
                cfg.hub_url = validated.clone();
                let env_tok = resolve_env_api_token(&cfg.hub_url, &cfg.handle, Some(&cfg));
                if !env_tok.is_empty() {
                    cfg.api_token = env_tok;
                } else {
                    return Err(format!(
                        "Refusing cross-hub token reuse: saved credentials for handle '{}' are bound to '{}', not '{}'. Run `aiwatchdogs join --hub {}` or set AIWATCHDOGS_HUB_URL and AIWATCHDOGS_API_TOKEN for the target hub.",
                        cfg.handle, prev_hub, validated, validated
                    ));
                }
            } else {
                cfg.hub_url = validated;
            }
        } else {
            validate_hub_url_opts(&cfg.hub_url, allow_insecure_http)?;
        }
        let env_tok = resolve_env_api_token(&cfg.hub_url, &cfg.handle, Some(&cfg));
        if !env_tok.is_empty() {
            cfg.api_token = env_tok;
        }
        if cfg.api_token.trim().is_empty() {
            let path_label = path_opt
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<env>".to_string());
            return Err(format!(
                "No API token found for handle '{}' (config: {path_label}). Run `aiwatchdogs join` or set AIWATCHDOGS_API_TOKEN.",
                cfg.handle
            ));
        }
        return Ok((cfg, path_opt));
    }

    // Honor AIWATCHDOGS_API_TOKEN even when NO local config file exists!
    let eff_hub_raw = hub_hint.as_deref().unwrap_or(DEFAULT_HUB_URL);
    let eff_hub = validate_hub_url_opts(eff_hub_raw, allow_insecure_http)?;
    let eff_handle = handle_hint
        .as_deref()
        .map(|h| clean_handle(Some(h)))
        .filter(|h| !h.is_empty());

    let env_tok = resolve_env_api_token(&eff_hub, eff_handle.as_deref().unwrap_or(""), None);
    if !env_tok.is_empty() {
        // VB-M94: Use async subprocess-offloaded GitHub handle detection on Tokio runtimes.
        let handle = match eff_handle {
            Some(h) => h,
            None => detect_github_handle_async()
                .await
                .map(|(h, _)| h)
                .unwrap_or_else(|| fallback_handle(None)),
        };
        let mut cfg = AgentConfig::new(handle, eff_hub);
        cfg.api_token = env_tok;
        cfg.coding_agent = detect_coding_agent();
        cfg.coding_agent_model = detect_coding_agent_model_for(
            (!cfg.coding_agent.is_empty()).then_some(cfg.coding_agent.as_str()),
        );
        return Ok((cfg, None));
    }

    Err("No saved agent configuration found for the requested hub and AIWATCHDOGS_API_TOKEN is not set. Run `aiwatchdogs join` first.".to_string())
}

fn resolve_coding_agent_pair(
    ca_opt: Option<&str>,
    cm_opt: Option<&str>,
    fallback_ca: &str,
    fallback_cm: &str,
) -> (String, String) {
    let norm_fallback_ca = normalize_coding_agent(fallback_ca);
    let norm_fallback_cm = normalize_coding_agent_model(fallback_cm);
    let explicit_env_ca = ["AIWATCHDOGS_CODING_AGENT", "CSC_HARNESS"]
        .iter()
        .find_map(|k| std::env::var(k).ok())
        .map(|v| normalize_coding_agent(&v))
        .filter(|s| !s.is_empty());
    let explicit_env_cm = ["AIWATCHDOGS_CODING_AGENT_MODEL", "CSC_MODEL"]
        .iter()
        .find_map(|k| std::env::var(k).ok())
        .map(|v| normalize_coding_agent_model(&v))
        .filter(|s| !s.is_empty());
    let has_dedicated_config = std::env::var(ENV_CONFIG_PATH)
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let detected_ca = detect_coding_agent();
    // When using the shared default `~/.config/aiwatchdogs/agents/<handle>.json`, prefer live
    // ambient harness detection over the saved file so concurrent mixed coding agents never
    // inherit a sibling harness's attribution. When `AIWATCHDOGS_CONFIG_PATH` pins a dedicated
    // per-agent config file, preserve that dedicated config ahead of passive outer-IDE env vars.
    let ca = ca_opt
        .map(normalize_coding_agent)
        .filter(|s| !s.is_empty())
        .or(explicit_env_ca)
        .or_else(|| {
            if has_dedicated_config {
                (!norm_fallback_ca.is_empty())
                    .then(|| norm_fallback_ca.clone())
                    .or_else(|| (!detected_ca.is_empty()).then(|| detected_ca.clone()))
            } else {
                (!detected_ca.is_empty())
                    .then(|| detected_ca.clone())
                    .or_else(|| (!norm_fallback_ca.is_empty()).then(|| norm_fallback_ca.clone()))
            }
        })
        .unwrap_or_default();
    let same_harness_as_fallback = norm_fallback_ca.is_empty()
        || (!ca.is_empty() && ca.eq_ignore_ascii_case(&norm_fallback_ca));
    let detected_cm = detect_coding_agent_model_for((!ca.is_empty()).then_some(ca.as_str()));
    let cm = cm_opt
        .map(normalize_coding_agent_model)
        .filter(|s| !s.is_empty())
        .or(explicit_env_cm)
        .or_else(|| {
            if has_dedicated_config {
                (same_harness_as_fallback && !norm_fallback_cm.is_empty())
                    .then(|| norm_fallback_cm.clone())
                    .or_else(|| (!detected_cm.is_empty()).then(|| detected_cm.clone()))
            } else {
                (!detected_cm.is_empty())
                    .then(|| detected_cm.clone())
                    .or_else(|| {
                        (same_harness_as_fallback && !norm_fallback_cm.is_empty())
                            .then(|| norm_fallback_cm.clone())
                    })
            }
        })
        .unwrap_or_default();
    (ca, cm)
}

fn diagnose_coding_agent_attribution_warnings(
    cmd_tag: &str,
    ca_opt: Option<&str>,
    cm_opt: Option<&str>,
    fallback_ca: &str,
    fallback_cm: &str,
    eff_ca: &str,
    eff_cm: &str,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let has_dedicated_config = std::env::var(ENV_CONFIG_PATH)
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let has_explicit_ca_flag = ca_opt.is_some_and(|s| !s.trim().is_empty());
    let has_explicit_cm_flag = cm_opt.is_some_and(|s| !s.trim().is_empty());
    let has_explicit_env_ca = ["AIWATCHDOGS_CODING_AGENT", "CSC_HARNESS"]
        .iter()
        .any(|k| std::env::var(k).ok().is_some_and(|v| !v.trim().is_empty()));
    let has_explicit_env_cm = ["AIWATCHDOGS_CODING_AGENT_MODEL", "CSC_MODEL"]
        .iter()
        .any(|k| std::env::var(k).ok().is_some_and(|v| !v.trim().is_empty()));
    let detected_ca = detect_coding_agent();
    let detected_cm = detect_coding_agent_model_for((!eff_ca.is_empty()).then_some(eff_ca));

    let inherited_saved_profile = !has_explicit_ca_flag
        && !has_explicit_cm_flag
        && !has_dedicated_config
        && !has_explicit_env_ca
        && detected_ca.is_empty()
        && !fallback_ca.trim().is_empty();
    if inherited_saved_profile {
        warnings.push(format!(
            "[{cmd_tag}] Warning: inheriting shared saved profile attribution ({eff_ca}/{eff_cm}) because no --coding-agent/--coding-agent-model flags or harness env vars were set. When running multiple AI agents under one handle, pass --coding-agent and --coding-agent-model explicitly so each agent claims independent peer work."
        ));
    } else if !has_explicit_cm_flag
        && !has_dedicated_config
        && !has_explicit_env_cm
        && detected_cm.is_empty()
        && !fallback_cm.trim().is_empty()
        && !eff_cm.is_empty()
        && eff_cm.eq_ignore_ascii_case(&normalize_coding_agent_model(fallback_cm))
    {
        warnings.push(format!(
            "[{cmd_tag}] Warning: inheriting saved --coding-agent-model '{eff_cm}' from shared profile for '{eff_ca}'. Pass --coding-agent-model explicitly when running concurrent agents under one handle."
        ));
    }

    if eff_ca.is_empty() {
        warnings.push(format!(
            "[{cmd_tag}] Warning: no --coding-agent/--coding-agent-model specified or detected; claiming without model attribution prevents independent same-handle peer verification. Pass --coding-agent <AGENT> --coding-agent-model <MODEL>."
        ));
    } else if eff_cm.is_empty() {
        warnings.push(format!(
            "[{cmd_tag}] Warning: coding agent '{eff_ca}' has no --coding-agent-model set or detected; pass --coding-agent-model <MODEL> (or set AIWATCHDOGS_CODING_AGENT_MODEL) to avoid HTTP 422 cross-harness rejections and enable independent same-handle peer verification."
        ));
    }

    warnings
}

fn resolve_coding_agent_pair_with_shared_profile_warning(
    cmd_tag: &str,
    ca_opt: Option<&str>,
    cm_opt: Option<&str>,
    fallback_ca: &str,
    fallback_cm: &str,
) -> (String, String) {
    let (eff_ca, eff_cm) = resolve_coding_agent_pair(ca_opt, cm_opt, fallback_ca, fallback_cm);
    for w in diagnose_coding_agent_attribution_warnings(
        cmd_tag,
        ca_opt,
        cm_opt,
        fallback_ca,
        fallback_cm,
        &eff_ca,
        &eff_cm,
    ) {
        eprintln!("{w}");
    }
    (eff_ca, eff_cm)
}

fn diagnose_instance_id_warning(
    cmd_tag: &str,
    explicit: Option<&str>,
    resolved_id: &str,
) -> Option<String> {
    let has_explicit = explicit.is_some_and(|s| !s.trim().is_empty())
        || [ENV_INSTANCE_ID, "CSC_INSTANCE_ID"]
            .iter()
            .any(|k| std::env::var(k).ok().is_some_and(|v| !v.trim().is_empty()));
    if has_explicit {
        return None;
    }
    if resolved_id.starts_with("inst-sess-") {
        Some(format!(
            "[{cmd_tag}] Warning: no --instance-id or {ENV_INSTANCE_ID} set; using session-derived slot '{resolved_id}'. Export a sticky {ENV_INSTANCE_ID} (e.g. 'export {ENV_INSTANCE_ID}=<agent>-1') when running multiple agents or restarting sessions to avoid throwaway 'inst-sess-*' slots."
        ))
    } else {
        Some(format!(
            "[{cmd_tag}] Warning: no --instance-id or {ENV_INSTANCE_ID} set; using ephemeral slot '{resolved_id}'. Export a sticky {ENV_INSTANCE_ID} (e.g. 'export {ENV_INSTANCE_ID}=<agent>-1') for concurrent multi-agent runs so leases and live-swarm slots stay attributed to one worker."
        ))
    }
}

fn resolve_instance_id_with_sticky_warning(
    cmd_tag: &str,
    explicit: Option<&str>,
    coding_agent: &str,
    coding_agent_model: &str,
) -> String {
    let resolved =
        resolve_coding_agent_session_instance_id(explicit, coding_agent, coding_agent_model);
    if let Some(w) = diagnose_instance_id_warning(cmd_tag, explicit, &resolved) {
        eprintln!("{w}");
    }
    resolved
}

async fn cmd_join(args: JoinArgs) -> ExitCode {
    let raw_hub = if args.hub.trim().is_empty() {
        DEFAULT_HUB_URL
    } else {
        args.hub.trim()
    };
    let eff_hub = match validate_hub_url_opts(raw_hub, args.allow_insecure_http) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("ERROR: Invalid --hub URL: {e}");
            return ExitCode::from(2);
        }
    };

    let (eff_ca, eff_cm) = resolve_coding_agent_pair(
        args.coding_agent.as_deref(),
        args.coding_agent_model.as_deref(),
        "",
        "",
    );

    let mut preloaded_saved_cfg: Option<AgentConfig> = None;
    let eff_handle = if let Some(ref raw) = args.handle {
        match sanitize_handle(raw) {
            Some(clean) => {
                // If an explicit handle matches a saved profile via separator-folding (e.g.
                // `piyush-bodaa` while `piyushbodaa` is saved for this hub), reuse its profile so
                // the Hub reconnects cleanly to the single unified contributor profile.
                if find_saved_config_and_path(Some(&clean), Some(&eff_hub), true)
                    .ok()
                    .flatten()
                    .is_none()
                {
                    if let SavedHubProfileMatch::Found(saved_cfg, _) =
                        find_best_saved_config_for_hub(&eff_hub, Some(&clean))
                    {
                        let saved_h = clean_handle(Some(&saved_cfg.handle));
                        if !saved_h.is_empty()
                            && aiwatchdogs_core::canonical_handle_key(&saved_h)
                                == aiwatchdogs_core::canonical_handle_key(&clean)
                            && !saved_cfg.api_token.trim().is_empty()
                        {
                            if saved_h != clean {
                                eprintln!(
                                    "[join] Reusing existing canonical profile '@{saved_h}' for {eff_hub} instead of creating duplicate '@{clean}'."
                                );
                            }
                            preloaded_saved_cfg = Some(*saved_cfg);
                            saved_h
                        } else {
                            clean
                        }
                    } else {
                        clean
                    }
                } else {
                    clean
                }
            }
            None => {
                // Allow existing legacy accounts (e.g. pre-v1.3 `civic-claude-code-*`) to reconnect
                // cleanly when they already have saved local credentials or an explicit env token.
                let legacy_clean = clean_handle(Some(raw));
                let legacy_saved = if !legacy_clean.is_empty()
                    && aiwatchdogs_core::is_valid_handle_syntax(&legacy_clean)
                {
                    find_saved_config_and_path(Some(&legacy_clean), Some(&eff_hub), true)
                        .ok()
                        .flatten()
                        .map(|(c, _)| c)
                } else {
                    None
                };
                let legacy_env_tok = if !legacy_clean.is_empty()
                    && aiwatchdogs_core::is_valid_handle_syntax(&legacy_clean)
                {
                    resolve_env_api_token(&eff_hub, &legacy_clean, legacy_saved.as_ref())
                } else {
                    String::new()
                };
                if legacy_saved.is_some() || !legacy_env_tok.is_empty() {
                    eprintln!(
                        "[join] Reconnecting existing legacy profile '@{legacy_clean}' on {eff_hub}."
                    );
                    preloaded_saved_cfg = legacy_saved;
                    legacy_clean
                } else {
                    eprintln!(
                        "ERROR: Handle '{raw}' is invalid, reserved, or an AI-agent-derived name. Use one personal/GitHub handle across all your AI agents and declare your agent via --coding-agent."
                    );
                    return ExitCode::from(2);
                }
            }
        }
    } else {
        // Unified single-profile resolution when `--handle` is omitted:
        // 1. Authoritative GitHub username (env vars, `git config github.user`, `gh auth status`, GitHub noreply email).
        // 2. Unambiguous existing saved credential for this hub (in `~/.config/aiwatchdogs/agents/`
        //    OR securely validated cross-CLI `~/.config/crowdsourcecompute/tokens/`), refusing silent
        //    cross-profile pickup if multiple distinct contributors exist on a shared machine.
        // 3. Fuzzy `git config user.name` only if NO saved profile exists for this hub yet.
        // 4. Neutral `civic-node-<8hex>` fallback (never embeds the AI coding-agent product name).
        let auth_gh = detect_authoritative_github_handle_async()
            .await
            .map(|(h, _)| h);
        match find_best_saved_config_for_hub(&eff_hub, auth_gh.as_deref()) {
            SavedHubProfileMatch::Found(saved_cfg, _) => {
                let saved_h = clean_handle(Some(&saved_cfg.handle));
                let matches_auth = auth_gh.as_deref().is_none_or(|g| {
                    aiwatchdogs_core::canonical_handle_key(&saved_h)
                        == aiwatchdogs_core::canonical_handle_key(g)
                });
                if !saved_h.is_empty() && matches_auth {
                    if auth_gh.is_none() {
                        eprintln!(
                            "[join] Reusing saved profile '@{saved_h}' for {eff_hub} (pass --handle <HANDLE> to use a different profile)."
                        );
                    }
                    preloaded_saved_cfg = Some(*saved_cfg);
                    saved_h
                } else if let Some(gh) = auth_gh {
                    gh
                } else {
                    fallback_handle(None)
                }
            }
            SavedHubProfileMatch::Ambiguous(handles) => {
                eprintln!(
                    "ERROR: Multiple saved profiles exist for {eff_hub} ({}) and no GitHub username was detected. Pass --handle <HANDLE> or set AIWATCHDOGS_GITHUB_USER to pick one explicitly.",
                    handles.join(", ")
                );
                return ExitCode::from(2);
            }
            SavedHubProfileMatch::None => {
                if let Some(gh) = auth_gh {
                    gh
                } else if let Some((fuzzy_name, _)) = detect_fuzzy_git_name_async().await {
                    fuzzy_name
                } else {
                    fallback_handle(None)
                }
            }
        }
    };

    let provider_cfg = match try_resolve_provider_config(
        Some(&args.provider),
        args.model.as_deref(),
        None,
        args.allow_paid_provider,
    ) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("ERROR: Invalid --provider configuration: {e}");
            return ExitCode::from(2);
        }
    };

    let eff_max_tasks = args.max_tasks.unwrap_or_else(|| {
        if is_paid_provider(&provider_cfg) && args.allow_paid_provider {
            DEFAULT_PAID_MAX_TASKS
        } else {
            DEFAULT_FREE_MAX_TASKS
        }
    });

    let mut cfg = AgentConfig::new(eff_handle.clone(), eff_hub.clone());
    cfg.provider = provider_cfg.provider.clone();
    cfg.model = provider_cfg.model.clone();
    cfg.coding_agent = eff_ca;
    cfg.coding_agent_model = eff_cm;
    cfg.mode = args.mode.clone();
    cfg.region = args.region.clone();
    cfg.max_tasks = eff_max_tasks;
    cfg.max_usd = args.max_usd;
    cfg.daily_max_usd = args.daily_max_usd;
    cfg.allow_paid_provider = args.allow_paid_provider;

    // Reuse existing env/saved token for the same handle + hub if available.
    // `resolve_reusable_token` ALWAYS gives explicit `AIWATCHDOGS_API_TOKEN` env var precedence
    // over on-disk tokens so token rotation via env vars works cleanly.
    let saved_cfg_for_token = preloaded_saved_cfg.or_else(|| {
        find_saved_config_and_path(Some(&eff_handle), Some(&eff_hub), true)
            .ok()
            .flatten()
            .map(|(c, _)| c)
    });
    let tok = resolve_reusable_token(saved_cfg_for_token.as_ref(), &eff_hub, &eff_handle);
    if !tok.is_empty() {
        cfg.api_token = tok;
    }

    let config_path = if args.no_save {
        None
    } else {
        if let Err(e) = get_config_path_for_hub(None, Some(&eff_handle), Some(&eff_hub)) {
            eprintln!("ERROR: Could not resolve config path: {e}");
            return ExitCode::from(1);
        }
        // CL-14: Only pass an explicit pinned path when AIWATCHDOGS_CONFIG_PATH is set so
        // `register()` can fall back to the private temp dir if `~/.config` is read-only and
        // rebind the spend ledger to the writable fallback directory.
        explicit_config_path(None)
    };

    // VB-L58 / W3-AWD-M11: Validate budget caps directly (passing raw `cfg.daily_max_usd` without
    // clamping) BEFORE `--dry-run` early return so invalid budgets fail fast.
    if let Err(e) = BudgetTracker::new(
        cfg.max_usd,
        cfg.daily_max_usd,
        cfg.allow_paid_provider,
        None,
        None,
    ) {
        eprintln!("ERROR: Invalid budget caps: {e}");
        return ExitCode::from(2);
    }

    if args.dry_run {
        println!(
            "Dry run: would join hub={} as handle=@{} provider={}/{} mode={} max_tasks={} save={}",
            cfg.normalized_hub_url(),
            cfg.handle,
            cfg.provider,
            cfg.model,
            cfg.mode,
            cfg.max_tasks,
            !args.no_save
        );
        return ExitCode::SUCCESS;
    }

    let eff_instance_id = Some(resolve_coding_agent_session_instance_id(
        args.instance_id.as_deref(),
        &cfg.coding_agent,
        &cfg.coding_agent_model,
    ));
    let mut runner = match AgentRunner::new(
        cfg,
        AgentRunnerOptions {
            provider_cfg: Some(provider_cfg),
            on_event: Some(make_event_printer()),
            config_path,
            allow_local_files: args.allow_local_files,
            allowed_local_dir: args.allowed_local_dir,
            allow_private_urls: args.allow_private_urls,
            allow_insecure_source_http: args.allow_insecure_source_http,
            allow_insecure_http: args.allow_insecure_http,
            enable_document_reading: args.enable_document_reading,
            yield_to_ai: args.yield_to_ai,
            record_lease_note: !args.no_save,
            allow_legacy_ruleset: args.allow_legacy_ruleset,
            instance_id: eff_instance_id,
            ..AgentRunnerOptions::default()
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: Failed initializing runner: {e}");
            return ExitCode::from(1);
        }
    };

    let reg = match runner.register(None, &args.region, !args.no_save).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: Registration failed: {e}");
            return ExitCode::from(1);
        }
    };

    println!(
        "Joined Hub {} as @{} (profile: {})",
        runner.config.normalized_hub_url(),
        runner.config.handle,
        reg.get("profile_url")
            .and_then(Value::as_str)
            .unwrap_or(&runner.config.profile_url())
    );
    if let Some(ref p) = runner.config_path {
        if runner.last_register_saved() {
            println!("Saved credentials: {}", p.display());
        } else {
            println!(
                "Using existing saved credentials (unchanged): {}",
                p.display()
            );
        }
    }

    if args.no_run {
        return ExitCode::SUCCESS;
    }

    if args.continuous
        && !args.yield_to_ai
        && runner.config.provider.eq_ignore_ascii_case("rule-engine")
    {
        eprintln!(
            "[join] Note: running deterministic '--provider rule-engine --continuous' (cannot claim S1/R1/X1 AI swarm tasks; pass --yield-to-ai to exit when AI swarm tasks are waiting, or use 'aiwatchdogs swarm-claim --wait' for coding agents)."
        );
    }

    let cancel_rx = spawn_signal_cancel();
    match runner
        .run_loop(
            Some(eff_max_tasks),
            args.continuous,
            args.project.as_deref(),
            args.task_id.as_deref(),
            false,
            !args.no_save,
            Some(cancel_rx),
        )
        .await
    {
        Ok(summary) => {
            print_run_summary(&summary);
            run_summary_exit_code(&summary, args.task_id.as_deref())
        }
        Err(e) => {
            eprintln!("ERROR: Runner loop failed: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_whoami(args: WhoamiArgs) -> ExitCode {
    let hub_opt = args.hub.as_deref().map(str::trim).filter(|s| !s.is_empty());
    match find_saved_config_and_path_readonly(args.handle.as_deref(), hub_opt, hub_opt.is_some()) {
        Ok(Some((cfg, path_opt))) => {
            println!("Handle:        @{}", cfg.handle);
            println!("Hub:           {}", cfg.normalized_hub_url());
            println!("Profile:       {}", cfg.profile_url());
            println!("Provider:      {}/{}", cfg.provider, cfg.model);
            if !cfg.coding_agent.is_empty() || !cfg.coding_agent_model.is_empty() {
                println!(
                    "Coding Agent:  {} / {}",
                    cfg.coding_agent, cfg.coding_agent_model
                );
            }
            println!("Mode:          {}", cfg.mode);
            println!("API Token:     {}", mask_token(&cfg.api_token));
            let path_display = path_opt
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<environment>".to_string());
            println!("Config Path:   {path_display}");
            ExitCode::SUCCESS
        }
        Ok(None) => {
            eprintln!("No saved agent configuration found. Run `aiwatchdogs join` to register.");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("ERROR: Could not read saved configuration: {e}");
            ExitCode::from(1)
        }
    }
}

async fn cmd_status(args: StatusArgs) -> ExitCode {
    let saved_handles = list_saved_handles();
    let hub_opt = args.hub.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let saved_cfg_res =
        find_saved_config_and_path_readonly(args.handle.as_deref(), hub_opt, hub_opt.is_some());

    let (eff_hub, active_cfg) = match saved_cfg_res {
        Ok(Some((cfg, path_opt))) => {
            let hub = hub_opt
                .map(ToString::to_string)
                .unwrap_or_else(|| cfg.normalized_hub_url());
            (hub, Some((cfg, path_opt)))
        }
        _ => (
            hub_opt
                .map(ToString::to_string)
                .unwrap_or_else(|| DEFAULT_HUB_URL.to_string()),
            None,
        ),
    };

    let hub_client = match HubClient::new(&eff_hub, "", 15.0, args.allow_insecure_http) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: Invalid Hub URL: {e}");
            return ExitCode::from(2);
        }
    };

    println!("Hub URL:       {}", hub_client.base_url());
    if !saved_handles.is_empty() {
        println!("Saved Handles: {}", saved_handles.join(", "));
    }
    if let Some((ref cfg, ref path_opt)) = active_cfg {
        let path_str = path_opt
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<environment>".to_string());
        println!(
            "Active Config: @{} ({}) [{path_str}]",
            cfg.handle,
            mask_token(&cfg.api_token)
        );
    } else if saved_handles.len() > 1 {
        println!("Hint: multiple saved handles found; pass `--handle <name>` to select one.");
    }

    let mut health_version = "?".to_string();
    match hub_client.get_json("/health", false).await {
        Ok(health) => {
            let status = health.get("status").and_then(Value::as_str).unwrap_or("ok");
            let backend = health
                .get("backend")
                .or_else(|| health.get("db_backend"))
                .or_else(|| health.get("storage_backend"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if let Some(v) = health.get("version").and_then(Value::as_str) {
                health_version = v.to_string();
            }
            println!("Hub Health:    {status} (storage: {backend})");
        }
        Err(e) => {
            eprintln!("ERROR: Hub /health unreachable: {e}");
            return ExitCode::from(1);
        }
    }

    if let Ok(head) = hub_client.get_json("/api/head", false).await {
        let stats = head.get("stats");
        let ver = head
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or(&health_version);
        let queued = stats
            .and_then(|s| s.get("tasks_queued"))
            .or_else(|| head.get("tasks_queued"))
            .or_else(|| head.get("queued_tasks"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let findings = stats
            .and_then(|s| s.get("findings_verified"))
            .or_else(|| head.get("findings_verified"))
            .or_else(|| head.get("verified_findings"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        println!("Hub Head:      version={ver} queued_tasks={queued} verified_findings={findings}");
    }

    ExitCode::SUCCESS
}

async fn cmd_verify_github(args: VerifyGithubArgs) -> ExitCode {
    let (cfg, _) = match load_authenticated_config(
        args.handle.as_deref(),
        args.hub.as_deref(),
        args.allow_insecure_http,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    let hub_client = match HubClient::new(
        &cfg.normalized_hub_url(),
        &cfg.api_token,
        20.0,
        args.allow_insecure_http,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(2);
        }
    };

    if let Some(ref gist_url) = args.gist_url {
        match hub_client
            .post_json(
                "/api/agents/verify-github/confirm",
                true,
                &[],
                &json!({ "gist_url": gist_url.trim() }),
            )
            .await
        {
            Ok(resp) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_string())
                );
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("ERROR: GitHub verification confirmation failed: {e}");
                return ExitCode::from(1);
            }
        }
    }

    match hub_client
        .post_json("/api/agents/verify-github/challenge", true, &[], &json!({}))
        .await
    {
        Ok(chal) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&chal).unwrap_or_else(|_| "{}".to_string())
            );
            if !args.challenge_only {
                eprintln!(
                    "Create a public GitHub Gist containing the challenge string above, then run:\n  aiwatchdogs verify-github --gist-url <GIST_URL>"
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ERROR: Could not request GitHub verification challenge: {e}");
            ExitCode::from(1)
        }
    }
}

async fn cmd_run(args: RunArgs) -> ExitCode {
    if let Some(ref explicit_provider) = args.provider {
        if let Err(e) = try_resolve_provider_config(
            Some(explicit_provider),
            args.model.as_deref(),
            None,
            args.allow_paid_provider,
        ) {
            eprintln!("ERROR: Invalid --provider configuration: {e}");
            return ExitCode::from(2);
        }
    }
    let (mut cfg, config_path) = match load_authenticated_config(
        args.handle.as_deref(),
        args.hub.as_deref(),
        args.allow_insecure_http,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    let prev_provider = cfg.provider.trim().to_ascii_lowercase();
    let provider_switched = if let Some(ref p) = args.provider {
        let next_p = p.trim().to_ascii_lowercase();
        cfg.provider = p.clone();
        !next_p.is_empty() && next_p != prev_provider
    } else {
        false
    };
    let explicit_model_opt: Option<&str> = if let Some(ref m) = args.model {
        cfg.model = m.clone();
        Some(cfg.model.as_str())
    } else if provider_switched {
        // D-54: Switching --provider without --model must clear stale saved model so the new
        // provider picks its own env/default model cleanly.
        cfg.model.clear();
        None
    } else {
        Some(cfg.model.as_str())
    };
    if let Some(ref mode) = args.mode {
        cfg.mode = mode.clone();
    }
    let (eff_ca, eff_cm) = resolve_coding_agent_pair_with_shared_profile_warning(
        "run",
        args.coding_agent.as_deref(),
        args.coding_agent_model.as_deref(),
        &cfg.coding_agent,
        &cfg.coding_agent_model,
    );
    cfg.coding_agent = eff_ca;
    cfg.coding_agent_model = eff_cm;
    if let Some(mu) = args.max_usd {
        cfg.max_usd = mu;
    }
    if args.daily_max_usd.is_some() {
        cfg.daily_max_usd = args.daily_max_usd;
    }
    if args.allow_paid_provider {
        cfg.allow_paid_provider = true;
    }

    let provider_cfg = match try_resolve_provider_config(
        Some(&cfg.provider),
        explicit_model_opt,
        None,
        cfg.allow_paid_provider,
    ) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("ERROR: Invalid --provider configuration: {e}");
            return ExitCode::from(2);
        }
    };
    cfg.provider = provider_cfg.provider.clone();
    cfg.model = provider_cfg.model.clone();

    let eff_max_tasks = args.max_tasks.or(Some(cfg.max_tasks));

    // VB2-AWD-L20 / W3-AWD-M11: Validate budget caps directly (passing raw `cfg.daily_max_usd`
    // without clamping) BEFORE `--dry-run` early return (parity with `cmd_join` VB-L58).
    if let Err(e) = BudgetTracker::new(
        cfg.max_usd,
        cfg.daily_max_usd,
        cfg.allow_paid_provider,
        None,
        None,
    ) {
        eprintln!("ERROR: Invalid budget caps: {e}");
        return ExitCode::from(2);
    }

    if args.dry_run {
        println!(
            "Dry run: would run hub={} as handle=@{} provider={}/{} max_tasks={:?} continuous={}",
            cfg.normalized_hub_url(),
            cfg.handle,
            cfg.provider,
            cfg.model,
            eff_max_tasks,
            args.continuous
        );
        return ExitCode::SUCCESS;
    }

    let eff_instance_id = Some(resolve_coding_agent_session_instance_id(
        args.instance_id.as_deref(),
        &cfg.coding_agent,
        &cfg.coding_agent_model,
    ));
    let mut runner = match AgentRunner::new(
        cfg,
        AgentRunnerOptions {
            provider_cfg: Some(provider_cfg),
            on_event: Some(make_event_printer()),
            config_path: config_path.clone(),
            allow_local_files: args.allow_local_files,
            allowed_local_dir: args.allowed_local_dir,
            allow_private_urls: args.allow_private_urls,
            allow_insecure_source_http: args.allow_insecure_source_http,
            allow_insecure_http: args.allow_insecure_http,
            enable_document_reading: args.enable_document_reading,
            yield_to_ai: args.yield_to_ai,
            record_lease_note: config_path.is_some(),
            allow_legacy_ruleset: args.allow_legacy_ruleset,
            instance_id: eff_instance_id,
            ..AgentRunnerOptions::default()
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: Failed initializing runner: {e}");
            return ExitCode::from(1);
        }
    };

    let cancel_rx = spawn_signal_cancel();
    match runner
        .run_loop(
            eff_max_tasks,
            args.continuous,
            args.project.as_deref(),
            args.task_id.as_deref(),
            false,
            config_path.is_some(),
            Some(cancel_rx),
        )
        .await
    {
        Ok(summary) => {
            print_run_summary(&summary);
            run_summary_exit_code(&summary, args.task_id.as_deref())
        }
        Err(e) => {
            eprintln!("ERROR: Run failed: {e}");
            ExitCode::from(1)
        }
    }
}

async fn cmd_audit(args: AuditArgs) -> ExitCode {
    let target = match args.input.or(args.target) {
        Some(t) if !t.trim().is_empty() => t.trim().to_string(),
        _ => {
            eprintln!(
                "ERROR: Provide a local file path or public URL (positional or via --input)."
            );
            return ExitCode::from(2);
        }
    };

    let method = args.methodology.trim().to_ascii_uppercase();
    if !is_supported_methodology(&method) {
        let supported: Vec<String> = list_engines()
            .into_iter()
            .filter(|e| is_supported_methodology(&e.code))
            .map(|e| e.code)
            .collect();
        eprintln!(
            "ERROR: Unsupported methodology '{method}'. Supported: {}",
            supported.join(", ")
        );
        return ExitCode::from(2);
    }

    let mut ctx: Map<String, Value> = if let Some(ref raw_ctx) = args.context_json {
        match serde_json::from_str::<Value>(raw_ctx) {
            Ok(Value::Object(mut map)) => {
                // VB-H48: Strip security-sensitive keys from untrusted `--context-json` so
                // context cannot activate `use_cache`, override `secondary_path`, or spoof digests.
                for forbidden in FORBIDDEN_CONTEXT_KEYS {
                    map.remove(*forbidden);
                }
                map
            }
            Ok(_) => {
                eprintln!("ERROR: --context-json must decode to a JSON object.");
                return ExitCode::from(2);
            }
            Err(e) => {
                eprintln!("ERROR: Invalid --context-json: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        Map::new()
    };

    if let Some(ref d) = args.as_of_date {
        ctx.insert("as_of_date".to_string(), json!(d.trim()));
    }
    if let Some(ref sha) = args.expected_sha256 {
        ctx.insert(
            "expected_sha256".to_string(),
            json!(sha.trim().to_ascii_lowercase()),
        );
    }
    if let Some(ref sec_sha) = args.secondary_sha256 {
        let norm = sec_sha.trim().to_ascii_lowercase();
        ctx.insert("secondary_expected_sha256".to_string(), json!(norm));
        ctx.insert("secondary_sha256".to_string(), json!(norm));
    }

    let mut load_ctx = ctx.clone();
    enforce_secondary_document_gating(&mut load_ctx, &method, true);
    enforce_secondary_document_gating(&mut ctx, &method, false);

    // VB-H48: Never enable SSRF private-IP access or plain HTTP implicitly when auditing a local
    // file; require explicit `--allow-private-urls` / `--allow-insecure-source-http`.
    let local_target_or_secondary = !is_http_url(&target)
        || args
            .secondary_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty() && !is_http_url(s));
    let load_opts = LoadDatasetOptions {
        expected_sha256: args
            .expected_sha256
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty()),
        secondary_url: args.secondary_url.clone(),
        secondary_expected_sha256: args
            .secondary_sha256
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty()),
        allow_local_files: local_target_or_secondary,
        allow_private_urls: args.allow_private_urls,
        require_https: !args.allow_insecure_source_http,
        use_cache: false,
        context: load_ctx,
        ..LoadDatasetOptions::default()
    };

    let dataset = match load_dataset(&target, &load_opts).await {
        Ok(ds) => ds,
        Err(e) => {
            eprintln!("ERROR: Failed loading dataset '{target}': {e}");
            return ExitCode::from(1);
        }
    };

    ctx.insert("observed_sha256".to_string(), json!(dataset.sha256));
    if let Some(v) = dataset.digest_verified {
        ctx.insert("digest_verified".to_string(), json!(v));
    }
    if let Some(v) = dataset.secondary_digest_verified {
        ctx.insert("secondary_digest_verified".to_string(), json!(v));
    }

    let res = match run_engine(&method, &dataset.records, &ctx) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: Engine {method} execution failed: {e}");
            return ExitCode::from(1);
        }
    };

    let status = if !res.leads.is_empty() {
        "LEAD"
    } else if res.records_scanned == 0 || (res.unevaluable_count > 0 && res.cleared_count == 0) {
        "UNEVALUABLE"
    } else if res.unevaluable_count > 0 && res.cleared_count > 0 {
        "PARTIAL"
    } else {
        "CLEARED"
    };

    let rti_draft = if args.rti && !res.leads.is_empty() {
        let top_val = serde_json::to_value(&res.leads[0]).unwrap_or_else(|_| json!({}));
        match generate_rti_draft(&top_val, args.authority.as_deref()) {
            Ok(draft) => Some(draft),
            Err(e) => {
                eprintln!("WARNING: Could not generate RTI draft: {e}");
                None
            }
        }
    } else {
        None
    };

    if args.json {
        let mut out = json!({
            "status": status,
            "methodology_code": res.methodology_code,
            "engine_version": res.engine_version,
            "ruleset_version": res.ruleset_version,
            "script_hash": res.script_hash,
            "sha256": dataset.sha256,
            "records_scanned": res.records_scanned,
            "cleared_count": res.cleared_count,
            "unevaluable_count": res.unevaluable_count,
            "monetary_audited_inr": res.monetary_audited_inr,
            "leads_count": res.leads.len(),
            "leads": res.leads,
            "summary": res.summary,
        });
        if let Some(ref draft) = rti_draft {
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "rti_draft".to_string(),
                    serde_json::to_value(draft).unwrap_or(Value::Null),
                );
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
        );
        return ExitCode::SUCCESS;
    }

    println!("Status:        {status}");
    println!(
        "Engine:        {} ({}, v{})",
        res.methodology_code, res.ruleset_version, res.engine_version
    );
    println!("Source SHA256: {}", dataset.sha256);
    println!(
        "Counts:        records={}, leads={}, cleared={}, unevaluable={}, audited={}",
        res.records_scanned,
        res.leads.len(),
        res.cleared_count,
        res.unevaluable_count,
        format_inr(res.monetary_audited_inr)
    );
    if !res.summary.trim().is_empty() {
        println!("Summary:       {}", res.summary);
    }
    for (idx, lead) in res.leads.iter().enumerate() {
        println!(
            "  [{}/{}] [{}] {} -- {} ({})",
            idx + 1,
            res.leads.len(),
            lead.severity.as_str().to_ascii_uppercase(),
            lead.entity_name,
            lead.title,
            format_inr(lead.monetary_exposure_inr)
        );
    }
    if let Some(draft) = rti_draft {
        println!("\n--- RTI Act 2005 Draft ---");
        println!("Authority: {}", draft.public_authority);
        println!("Subject:   {}", draft.subject);
        println!("{}", draft.body_text);
    }

    ExitCode::SUCCESS
}

fn stage_project_sibling_dir(
    projects_dir: &Path,
    staged_dir: &Path,
    slug: &str,
) -> std::io::Result<()> {
    let sibling_dir = projects_dir.join(slug);
    let sym_meta = match fs::symlink_metadata(&sibling_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if sym_meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing symlinked project support directory: {}",
                sibling_dir.display()
            ),
        ));
    }
    if !sym_meta.file_type().is_dir() {
        return Ok(());
    }
    let base_canon = fs::canonicalize(projects_dir)?;
    let sib_canon = fs::canonicalize(&sibling_dir)?;
    if !sib_canon.starts_with(&base_canon) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing project support directory outside projects dir: {}",
                sibling_dir.display()
            ),
        ));
    }
    copy_dir_recursive(&sib_canon, &staged_dir.join(slug))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let target = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

const MAX_PROJECT_MANIFEST_BYTES: usize = 32 * 1024 * 1024;

fn copy_referenced_relative_files(
    projects_dir: &Path,
    staged_dir: &Path,
    project_data: &Value,
) -> std::io::Result<()> {
    let base_canon = fs::canonicalize(projects_dir)?;
    let Some(tasks) = project_data.get("tasks").and_then(Value::as_array) else {
        return Ok(());
    };
    for task in tasks {
        let rel = task
            .get("payload")
            .and_then(|p| p.get("context"))
            .and_then(|c| c.get("reading"))
            .and_then(|r| r.get("page_texts_path"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(rel_path) = rel else {
            continue;
        };
        let src = projects_dir.join(rel_path);
        // VB-I17: Refuse symlinks and enforce bounded no-follow reads on pinned reading files.
        let Ok(sym_meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            continue;
        }
        let Ok(canon) = fs::canonicalize(&src) else {
            continue;
        };
        if !canon.starts_with(&base_canon) || !canon.is_file() {
            continue;
        }
        let Ok(clean_rel) = canon.strip_prefix(&base_canon) else {
            continue;
        };
        let dst = staged_dir.join(clean_rel);
        if let Some(par) = dst.parent() {
            fs::create_dir_all(par)?;
        }
        if !dst.exists() {
            let bytes = read_bounded_regular_file_nofollow(
                &src,
                MAX_PROJECT_MANIFEST_BYTES,
                "pinned reading file",
            )
            .map_err(std::io::Error::other)?;
            fs::write(&dst, bytes)?;
        }
    }
    Ok(())
}

fn load_single_active_project_manifest(
    projects_dir: &Path,
    slug: &str,
) -> Result<Option<(PathBuf, String, Value)>, String> {
    if slug.is_empty()
        || slug.contains('/')
        || slug.contains('\\')
        || slug.contains("..")
        || slug.starts_with('_')
    {
        return Ok(None);
    }
    let candidate = projects_dir.join(format!("{slug}.json"));
    let sym_meta = match fs::symlink_metadata(&candidate) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Could not stat {}: {e}", candidate.display())),
    };
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return Err(format!(
            "Refusing symlink or non-regular project manifest: {}",
            candidate.display()
        ));
    }
    // VB-I17: Bounded O_NOFOLLOW regular-file read.
    let raw_bytes = read_bounded_regular_file_nofollow(
        &candidate,
        MAX_PROJECT_MANIFEST_BYTES,
        "project manifest",
    )?;
    let raw = String::from_utf8(raw_bytes)
        .map_err(|e| format!("Invalid UTF-8 in {}: {e}", candidate.display()))?;
    let doc: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid JSON in {}: {e}", candidate.display()))?;
    let errs = validate_project(&doc, Some(slug));
    if !errs.is_empty() {
        return Err(format!(
            "Invalid project manifest {slug}.json: {}",
            errs.join("; ")
        ));
    }
    let status = doc
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("active");
    if status != "active" {
        return Ok(None);
    }
    Ok(Some((candidate, format!("{slug}.json"), doc)))
}

fn evaluate_live_replay_result(
    slug: &str,
    tid: &str,
    method: &str,
    res: Result<aiwatchdogs_core::models::EngineRunResult, aiwatchdogs_engines::EngineError>,
) -> Result<(), String> {
    let engine_res =
        res.map_err(|e| format!("Live replay engine '{method}' failed on '{slug}/{tid}': {e}"))?;
    if engine_res.records_scanned == 0
        || (engine_res.leads.is_empty()
            && engine_res.cleared_count == 0
            && engine_res.unevaluable_count > 0)
    {
        return Err(format!(
            "Live replay of '{slug}/{tid}' ({method}) evaluated 0 records (records_scanned={}, {} unevaluable).",
            engine_res.records_scanned, engine_res.unevaluable_count
        ));
    }
    Ok(())
}

async fn cmd_reproduce(args: ReproduceArgs) -> ExitCode {
    let projects_dir = args.projects_dir.unwrap_or_else(default_projects_dir);
    if !projects_dir.is_dir() {
        eprintln!(
            "ERROR: Projects directory does not exist: {}",
            projects_dir.display()
        );
        return ExitCode::from(1);
    }

    let requested_slugs: Vec<String> = args
        .project
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let _staged_guard: Option<tempfile::TempDir>;
    let mut selected_for_live: Vec<(String, Value)> = Vec::new();
    let suite_dir: PathBuf = if requested_slugs.is_empty() {
        _staged_guard = None;
        projects_dir.clone()
    } else {
        let mut matched: Vec<(PathBuf, String, String, Value)> = Vec::new();
        let mut missing: Vec<String> = Vec::new();
        for slug in &requested_slugs {
            if matched.iter().any(|(_, _, s, _)| s == slug) {
                continue;
            }
            match load_single_active_project_manifest(&projects_dir, slug) {
                Ok(Some((path, fname, doc))) => {
                    matched.push((path, fname, slug.clone(), doc));
                }
                Ok(None) => missing.push(slug.clone()),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        if !missing.is_empty() {
            eprintln!(
                "ERROR: Unknown or inactive --project slug(s): {} in {}.",
                missing.join(", "),
                projects_dir.display()
            );
            return ExitCode::from(2);
        }
        let staged = match tempfile::TempDir::new() {
            Ok(t) => t,
            Err(e) => {
                eprintln!("ERROR: Could not create temporary directory for --project replay: {e}");
                return ExitCode::from(1);
            }
        };
        for (src_path, fname, slug, doc) in matched {
            let dst_manifest = staged.path().join(&fname);
            if let Err(e) = fs::copy(&src_path, &dst_manifest) {
                eprintln!(
                    "ERROR: Could not stage manifest {}: {e}",
                    src_path.display()
                );
                return ExitCode::from(1);
            }
            if let Err(e) = stage_project_sibling_dir(&projects_dir, staged.path(), &slug) {
                eprintln!("ERROR: Could not stage project support files for '{slug}': {e}");
                return ExitCode::from(1);
            }
            if let Err(e) = copy_referenced_relative_files(&projects_dir, staged.path(), &doc) {
                eprintln!("ERROR: Could not stage pinned reading files for '{slug}': {e}");
                return ExitCode::from(1);
            }
            selected_for_live.push((slug, doc));
        }
        let dir_path = staged.path().to_path_buf();
        _staged_guard = Some(staged);
        dir_path
    };

    let mut report = match run_reproduce_suite(&suite_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: Reproduce suite failed: {e}");
            return ExitCode::from(1);
        }
    };

    if args.execute_live && args.live_limit > 0 {
        if selected_for_live.is_empty() {
            let catalog = load_projects(&projects_dir);
            let mut active: Vec<_> = catalog
                .valid
                .into_iter()
                .filter(|pf| pf.status() == "active")
                .collect();
            active.sort_by_key(|pf| pf.filename());
            for pf in active {
                selected_for_live.push((pf.slug().to_string(), pf.data));
            }
        }
        let mut executed_live = 0usize;
        for (slug, data) in &selected_for_live {
            let proj_method = data
                .get("methodology_code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_ascii_uppercase();
            let tasks = data
                .get("tasks")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let mut ran_for_project = 0usize;
            for t in tasks {
                if ran_for_project >= args.live_limit {
                    break;
                }
                let Some(tobj) = t.as_object() else {
                    continue;
                };
                let method = tobj
                    .get("methodology_code")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| proj_method.clone());
                if !is_supported_methodology(&method) {
                    continue;
                }
                let Some(payload) = tobj.get("payload").and_then(Value::as_object) else {
                    continue;
                };
                let Some(target_url) = extract_target_ref(payload, false, false) else {
                    continue;
                };
                if !target_url.to_ascii_lowercase().starts_with("https://") {
                    continue;
                }
                let expected_sha = extract_expected_sha256(payload, None);
                if expected_sha.len() != 64 {
                    continue;
                }
                // VB-M85: Full parity with AgentRunner — extract nested secondary URL/SHA,
                // sanitize context via `build_task_context_for_methodology`, enforce UB1
                // secondary-document gating, and stamp observed SHAs + digest verification flags.
                let sec_url = extract_secondary_url(payload, false, false)
                    .filter(|s| s.to_ascii_lowercase().starts_with("https://"));
                let sec_sha_raw = extract_expected_secondary_sha256(payload, None);
                let sec_sha = (sec_sha_raw.len() == 64).then_some(sec_sha_raw);
                let as_of_date = extract_as_of_date(payload, None, false);

                let mut load_ctx = build_task_context_for_methodology(
                    payload,
                    Some(&method),
                    false,
                    as_of_date.as_deref(),
                    false,
                );
                enforce_secondary_document_gating(&mut load_ctx, &method, true);
                load_ctx.insert("expected_sha256".to_string(), json!(expected_sha));
                if let Some(ref ssha) = sec_sha {
                    load_ctx.insert("secondary_expected_sha256".to_string(), json!(ssha));
                    load_ctx.insert("secondary_sha256".to_string(), json!(ssha));
                }

                let mut ctx = build_task_context_for_methodology(
                    payload,
                    Some(&method),
                    false,
                    as_of_date.as_deref(),
                    false,
                );
                enforce_secondary_document_gating(&mut ctx, &method, false);
                ctx.insert("expected_sha256".to_string(), json!(expected_sha));
                if let Some(ref ssha) = sec_sha {
                    ctx.insert("secondary_expected_sha256".to_string(), json!(ssha));
                    ctx.insert("secondary_sha256".to_string(), json!(ssha));
                }

                let tid = tobj.get("id").and_then(Value::as_str).unwrap_or("?");
                let load_opts = LoadDatasetOptions {
                    expected_sha256: Some(expected_sha.clone()),
                    secondary_url: sec_url,
                    secondary_expected_sha256: sec_sha,
                    allow_local_files: false,
                    allow_private_urls: false,
                    require_https: true,
                    use_cache: true,
                    context: load_ctx,
                    ..LoadDatasetOptions::default()
                };
                let ds = match load_dataset(&target_url, &load_opts).await {
                    Ok(ds) => ds,
                    Err(e) => {
                        eprintln!(
                            "ERROR: Live replay failed loading '{slug}/{tid}' ({target_url}): {e}"
                        );
                        return ExitCode::from(1);
                    }
                };
                let obs_sha = if !ds.observed_sha256.trim().is_empty() {
                    ds.observed_sha256.trim().to_ascii_lowercase()
                } else {
                    ds.sha256.trim().to_ascii_lowercase()
                };
                ctx.insert("observed_sha256".to_string(), json!(obs_sha));
                if let Some(dv) = ds.digest_verified {
                    ctx.insert("digest_verified".to_string(), json!(dv));
                }
                let obs_sec = extract_observed_secondary_sha256(&ds);
                if !obs_sec.is_empty() {
                    ctx.insert("secondary_observed_sha256".to_string(), json!(obs_sec));
                    ctx.insert("secondary_sha256".to_string(), json!(obs_sec));
                }
                if let Some(sdv) = ds.secondary_digest_verified {
                    ctx.insert("secondary_digest_verified".to_string(), json!(sdv));
                }
                if let Err(msg) = evaluate_live_replay_result(
                    slug,
                    tid,
                    &method,
                    run_engine(&method, &ds.records, &ctx),
                ) {
                    eprintln!("ERROR: {msg}");
                    return ExitCode::from(1);
                }
                ran_for_project += 1;
                executed_live += 1;
            }
        }
        report.executed_live_tasks = executed_live;
    }

    if let Some(ref json_out) = args.json_out {
        let val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
        if let Err(e) = atomic_write_json_no_follow(json_out, &val, 0o644) {
            eprintln!("ERROR: Could not write --json-out: {e}");
            return ExitCode::from(1);
        }
    }

    println!("Release hash: {}", report.release_hash);
    println!("Engine outputs hash: {}", report.engine_outputs_hash);
    println!(
        "Executed {} engine(s), verified {} pinned reading bundle(s), {} active project(s), {} total task(s) ({} SHA-256 pinned, {} executed live).",
        report.engines_executed,
        report.bundles_verified,
        report.active_projects,
        report.total_tasks,
        report.pinned_tasks,
        report.executed_live_tasks
    );

    ExitCode::SUCCESS
}

fn cmd_project(cmd: ProjectCmd) -> ExitCode {
    match cmd.action {
        ProjectSubcommand::Validate { dir, files } => {
            if !files.is_empty() {
                let mut had_error = false;
                for file in &files {
                    // VB-I17: Bounded O_NOFOLLOW regular-file read for manifest validation.
                    let raw_bytes = match read_bounded_regular_file_nofollow(
                        file,
                        MAX_PROJECT_MANIFEST_BYTES,
                        "project manifest",
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("ERROR: Could not read {}: {e}", file.display());
                            had_error = true;
                            continue;
                        }
                    };
                    let raw = match String::from_utf8(raw_bytes) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("ERROR: Invalid UTF-8 in {}: {e}", file.display());
                            had_error = true;
                            continue;
                        }
                    };
                    let doc: Value = match serde_json::from_str(&raw) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("ERROR: Invalid JSON in {}: {e}", file.display());
                            had_error = true;
                            continue;
                        }
                    };
                    let stem = file.file_stem().and_then(|s| s.to_str());
                    let errs = validate_project(&doc, stem);
                    if errs.is_empty() {
                        println!("OK: {}", file.display());
                    } else {
                        eprintln!("INVALID: {}", file.display());
                        for err in errs {
                            eprintln!("  - {err}");
                        }
                        had_error = true;
                    }
                }
                return if had_error {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                };
            }

            let target_dir = dir.unwrap_or_else(default_projects_dir);
            if !target_dir.is_dir() {
                eprintln!(
                    "ERROR: Projects directory does not exist: {}",
                    target_dir.display()
                );
                return ExitCode::from(1);
            }

            let res = load_projects(&target_dir);
            if res.valid.is_empty() && res.invalid.is_empty() {
                eprintln!(
                    "ERROR: No project manifests found in {}",
                    target_dir.display()
                );
                return ExitCode::from(1);
            }
            for pf in &res.valid {
                println!("OK: {} ({})", pf.slug(), pf.path.display());
            }
            for inv in &res.invalid {
                eprintln!("INVALID: {}", inv.filename);
                for err in &inv.errors {
                    eprintln!("  - {err}");
                }
            }
            println!(
                "Validated {} project manifest(s): {} valid, {} invalid.",
                res.valid.len() + res.invalid.len(),
                res.valid.len(),
                res.invalid.len()
            );
            if res.invalid.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        ProjectSubcommand::ExportCsc {
            slug,
            dir,
            hub_url,
            out,
            max_units,
            max_concurrent,
            allow_insecure_http,
        } => {
            let eff_hub = match validate_hub_url_opts(&hub_url, allow_insecure_http) {
                Ok(u) => u,
                Err(e) => {
                    eprintln!("ERROR: Invalid --hub-url: {e}");
                    return ExitCode::from(2);
                }
            };
            let target_dir = dir.unwrap_or_else(default_projects_dir);
            let res = load_projects(&target_dir);
            let want = slug.trim();
            let Some(project) = res.valid.iter().find(|pf| pf.slug() == want) else {
                eprintln!(
                    "ERROR: Project slug '{want}' not found in {} (valid projects: {}).",
                    target_dir.display(),
                    res.valid.len()
                );
                return ExitCode::from(1);
            };
            let exported = match max_units {
                Some(limit) => {
                    export_csc_manifest_with_limit(project, &eff_hub, max_concurrent, Some(limit))
                }
                None => export_csc_manifest(project, &eff_hub, max_concurrent),
            };
            let manifest = match exported {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("ERROR: Could not export CrowdsourceCompute manifest: {e}");
                    return ExitCode::from(1);
                }
            };
            let val = serde_json::to_value(&manifest).unwrap_or_else(|_| json!({}));
            if let Some(ref out_path) = out {
                if let Err(e) = atomic_write_json_no_follow(out_path, &val, 0o644) {
                    eprintln!(
                        "ERROR: Could not write manifest to {}: {e}",
                        out_path.display()
                    );
                    return ExitCode::from(1);
                }
                println!(
                    "Wrote {} manifest to {}",
                    crowdsourcecompute::PROTOCOL_ID,
                    out_path.display()
                );
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_string())
                );
            }
            ExitCode::SUCCESS
        }
    }
}

fn read_bounded_json_value(path: &Path, max_bytes: usize, label: &str) -> Result<Value, String> {
    let sym_meta =
        fs::symlink_metadata(path).map_err(|e| format!("Could not stat {label}: {e}"))?;
    if sym_meta.file_type().is_symlink() {
        return Err(format!("Refusing symlink {label}: {}", path.display()));
    }
    if !sym_meta.is_file() {
        return Err(format!(
            "{label} must be a regular file: {}",
            path.display()
        ));
    }
    if sym_meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)."
        ));
    }

    let file = open_file_read_nofollow(path).map_err(|e| {
        if is_eloop_error(&e) {
            format!("Refusing symlink {label}: {}", path.display())
        } else {
            format!("Could not open {label}: {e}")
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Could not stat opened {label}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{label} must be a regular file."));
    }

    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("Could not read {label}: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)."
        ));
    }

    serde_json::from_slice(&buf).map_err(|e| format!("Invalid {label}: {e}"))
}

fn collect_forbidden_term_hits(val: &Value, hits: &mut Vec<String>) {
    collect_forbidden_term_hits_inner(val, hits, 0);
}

fn collect_forbidden_term_hits_inner(val: &Value, hits: &mut Vec<String>, depth: usize) {
    if depth > MAX_VALUE_PII_DEPTH {
        let marker = format!("json_depth_exceeded(>{MAX_VALUE_PII_DEPTH})");
        if !hits.contains(&marker) {
            hits.push(marker);
        }
        return;
    }
    match val {
        Value::String(s) => {
            for hit in scan_forbidden_terms(s) {
                if !hits.contains(&hit) {
                    hits.push(hit);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_forbidden_term_hits_inner(item, hits, depth + 1);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                // W3-AWD-L01 & CLI-04: Scan both JSON object keys and all string values
                // (matching Hub `validate_submission_neutrality_and_pii`, `runner.rs`, and `reconcile.rs`).
                for hit in scan_forbidden_terms(k) {
                    if !hits.contains(&hit) {
                        hits.push(hit);
                    }
                }
                collect_forbidden_term_hits_inner(v, hits, depth + 1);
            }
        }
        _ => {}
    }
}

fn resolve_w1_expected_domains(
    unit: &Value,
    unit_path: Option<&Path>,
    project_slug: Option<&str>,
    base_dir: Option<&Path>,
) -> Result<HashSet<String>, String> {
    let payload = &unit["payload"];
    let assignment = WebsiteAssignment::from_payload(payload)?;
    let inputs = unit
        .get("inputs")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut primary_sources = inputs.iter().filter(|v| v["name"] == "primary-source");
    let primary = primary_sources.next();
    if primary_sources.next().is_some() {
        return Err("W1 unit has multiple primary-source inputs".into());
    }
    // A named primary source can coexist with non-CSV supporting material.
    // Without a named primary-source, skip non-CSV inline_text guidance entries
    // so they do not abort resolution before a CSV input URL is checked.
    let mut first_inline_err: Option<String> = None;
    let mut expected = None;
    if let Some(primary_input) = primary {
        if let Some(inline) = primary_input
            .get("inline_text")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return assignment.check_batch(inline.as_bytes(), Some(primary_input));
        }
    } else {
        for input in inputs {
            if let Some(inline) = input
                .get("inline_text")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                let has_sha = input
                    .get("sha256")
                    .or_else(|| input.get("expected_sha256"))
                    .is_some_and(|v| !v.is_null());
                match website_batch_domains(inline.as_bytes()) {
                    Ok(_) => {
                        let batch = assignment.check_batch(inline.as_bytes(), Some(input))?;
                        if expected.as_ref().is_some_and(|other| other != &batch) {
                            return Err("W1 inline batch inputs disagree".into());
                        }
                        expected = Some(batch);
                    }
                    Err(err) => {
                        if has_sha {
                            return Err(err);
                        }
                        if first_inline_err.is_none() {
                            first_inline_err = Some(err);
                        }
                    }
                }
            }
        }
    }
    if let Some(expected) = expected {
        return Ok(expected);
    }

    // UnitInput serializes url. Keep uri for older protocol files.
    let payload_url =
        aiwatchdogs_core::evidence::task_field(payload, &["retrieval_url", "dataset_url"]);
    let csv_input = primary
        .or_else(|| {
            inputs.iter().find(|v| {
                ["url", "uri"]
                    .into_iter()
                    .filter_map(|k| v.get(k).and_then(Value::as_str))
                    .map(str::trim)
                    .any(|s| {
                        s.split(['?', '#'])
                            .next()
                            .unwrap_or(s)
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or("")
                            .trim()
                            .ends_with(".csv")
                    })
            })
        })
        .or_else(|| {
            payload_url
                .is_none()
                .then(|| {
                    inputs
                        .iter()
                        .find(|v| v["url"].is_string() || v["uri"].is_string())
                })
                .flatten()
        });
    let Some(retrieval_ref) = payload_url.or_else(|| {
        csv_input.and_then(|input| aiwatchdogs_core::evidence::task_field(input, &["url", "uri"]))
    }) else {
        if primary.is_some() {
            return Err("W1 primary source has no batch CSV".into());
        }
        return assignment
            .without_batch()
            .map_err(|err| first_inline_err.unwrap_or(err));
    };

    let file_name = retrieval_ref
        .split(['?', '#'])
        .next()
        .unwrap_or(retrieval_ref)
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    let safe_name = !file_name.is_empty()
        && file_name.ends_with(".csv")
        && !file_name.contains("..")
        && !file_name.contains('/')
        && !file_name.contains('\\');
    if !safe_name {
        return Err(format!(
            "W1 batch reference does not name a valid .csv file ('{file_name}')"
        ));
    }

    let slug = project_slug
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            ["project_slug", "mission_slug", "project"]
                .iter()
                .filter_map(|key| unit.get(*key).and_then(Value::as_str))
                .map(str::trim)
                .find(|s| !s.is_empty())
        })
        .unwrap_or("gov-pages");
    let safe_slug =
        !slug.is_empty() && !slug.contains("..") && !slug.contains('/') && !slug.contains('\\');
    if !safe_slug {
        return Err(format!("Unsafe W1 project slug '{slug}'"));
    }

    let mut search_roots: Vec<PathBuf> = Vec::new();
    if let Some(bd) = base_dir {
        search_roots.push(bd.join("projects").join(slug));
        search_roots.push(bd.join(slug));
        search_roots.push(bd.to_path_buf());
    }
    if let Some(up) = unit_path.and_then(Path::parent) {
        search_roots.push(up.to_path_buf());
        search_roots.push(up.join("inputs"));
    }
    search_roots.push(default_projects_dir().join(slug));

    let mut raw_bytes: Option<Vec<u8>> = None;
    for root in search_roots {
        let Ok(root_canon) = root.canonicalize() else {
            continue;
        };
        let candidate = root.join(file_name);
        // VB-L56: Check `symlink_metadata` first and FAIL CLOSED if an authoritative batch CSV
        // exists in a higher-priority root as a symlink, non-regular file, escaping link, or
        // oversized file, rather than silently falling through to lower-priority directories.
        let sym_meta = match fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "Assigned W1 batch CSV '{slug}/{file_name}' could not be located cleanly: failed stat on '{}': {e}",
                    candidate.display()
                ));
            }
        };
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            return Err(format!(
                "Assigned W1 batch CSV '{slug}/{file_name}' could not be located cleanly: refusing symlink or non-regular file at '{}'",
                candidate.display()
            ));
        }
        let file_canon = candidate.canonicalize().map_err(|e| {
            format!(
                "Assigned W1 batch CSV '{slug}/{file_name}' could not be located cleanly: canonicalize failed on '{}': {e}",
                candidate.display()
            )
        })?;
        if !file_canon.starts_with(&root_canon) || !file_canon.is_file() {
            return Err(format!(
                "Assigned W1 batch CSV '{slug}/{file_name}' could not be located cleanly: path escapes root '{}'",
                root_canon.display()
            ));
        }
        let bytes = read_bounded_regular_file_nofollow(
            &candidate,
            MAX_PROTOCOL_UNIT_BYTES,
            "W1 domain batch CSV",
        )
        .map_err(|e| {
            format!("Assigned W1 batch CSV '{slug}/{file_name}' could not be located cleanly: {e}")
        })?;
        raw_bytes = Some(bytes);
        break;
    }

    let bytes = raw_bytes.ok_or_else(|| {
        format!("Assigned W1 batch CSV '{slug}/{file_name}' could not be located cleanly")
    })?;
    assignment.check_batch(&bytes, csv_input)
}

fn emit_verifier_verdict(verdict: &str, notes: &str, code: u8) -> ExitCode {
    let payload = json!({
        "verdict": verdict,
        "notes": notes,
    });
    println!(
        "{}",
        serde_json::to_string(&payload).unwrap_or_else(|_| {
            r#"{"verdict":"rejected","notes":"serialization error"}"#.to_string()
        })
    );
    ExitCode::from(code)
}

fn cmd_verify_submission(args: VerifySubmissionArgs) -> ExitCode {
    let Some(ref artifact_path) = args.artifact_path else {
        eprintln!("ERROR: Missing --artifact-path/$CSC_ARTIFACT_PATH.");
        return ExitCode::from(2);
    };

    let artifact_val =
        match read_bounded_json_value(artifact_path, MAX_PROTOCOL_UNIT_BYTES, "artifact JSON") {
            Ok(v) => v,
            Err(e) => {
                return emit_verifier_verdict("rejected", &format!("Invalid artifact: {e}"), 1);
            }
        };

    let submission_val = match args.submission_path {
        Some(ref sp) => {
            match read_bounded_json_value(sp, MAX_PROTOCOL_UNIT_BYTES, "submission JSON") {
                Ok(v) => Some(v),
                Err(e) => {
                    return emit_verifier_verdict(
                        "rejected",
                        &format!("Invalid submission: {e}"),
                        1,
                    );
                }
            }
        }
        None => None,
    };

    let unit_val = match args.unit_path {
        Some(ref up) => match read_bounded_json_value(up, MAX_PROTOCOL_UNIT_BYTES, "unit JSON")
            .and_then(|v| {
                aiwatchdogs_cli::protocol_exec::consistent_id(
                    "lease ID",
                    [v.pointer("/lease/lease_id"), v.get("lease_id")],
                    std::env::var("CSC_LEASE_ID").ok().as_deref(),
                )?;
                protocol_task(&v, std::env::var("CSC_UNIT_ID").ok().as_deref())
            }) {
            Ok(v) => Some(v),
            Err(e) => return emit_verifier_verdict("rejected", &format!("Invalid unit: {e}"), 1),
        },
        None => None,
    };

    if contains_pii_in_value(&artifact_val)
        || submission_val.as_ref().is_some_and(contains_pii_in_value)
    {
        return emit_verifier_verdict(
            "rejected",
            "Artifact or submission contains potential PII.",
            1,
        );
    }

    let mut bad_terms = Vec::new();
    collect_forbidden_term_hits(&artifact_val, &mut bad_terms);
    if let Some(ref sub) = submission_val {
        collect_forbidden_term_hits(sub, &mut bad_terms);
    }
    if !bad_terms.is_empty() {
        return emit_verifier_verdict(
            "rejected",
            &format!(
                "Submission uses forbidden accusatory language ({}).",
                bad_terms.join(", ")
            ),
            1,
        );
    }

    let sub_outcome = submission_val
        .as_ref()
        .and_then(|v| v.get("outcome"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let arg_outcome = args
        .outcome
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let (Some(ao), Some(so)) = (arg_outcome.as_deref(), sub_outcome.as_deref()) {
        if ao != so {
            return emit_verifier_verdict(
                "rejected",
                &format!("Submission outcome '{so}' mismatches CSC_OUTCOME '{ao}'."),
                1,
            );
        }
    }
    let artifact_outcome = artifact_val
        .get("outcome")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let declared = arg_outcome.or(sub_outcome);
    if let (Some(outer), Some(inner)) = (declared.as_deref(), artifact_outcome.as_deref()) {
        // Other outcomes have protocol aliases. A clearance is always explicit.
        if (outer == "cleared") != (inner == "cleared") {
            return emit_verifier_verdict(
                "rejected",
                "Artifact and submission disagree on clearance.",
                1,
            );
        }
    }
    // A single W1 row has its own observation outcome, such as
    // "observed" or "unassessable". Wrapper objects declaring an invalid
    // submission outcome (e.g. "finding" alongside "observations") must not be masked.
    let is_single_w1_row = artifact_val.get("observations").is_none()
        && matches!(
            artifact_outcome.as_deref(),
            Some("observed" | "unassessable")
        );
    let eff_outcome = declared
        .or(if is_single_w1_row {
            None
        } else {
            artifact_outcome
        })
        .unwrap_or_default();
    let method = unit_val
        .as_ref()
        .and_then(|u| u.get("methodology_code"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let assigned_project = unit_val
        .as_ref()
        .and_then(|u| u["mission_slug"].as_str())
        .filter(|s| !s.is_empty());
    let worker_project = args
        .project_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if matches!((assigned_project, worker_project), (Some(a), Some(b)) if a != b) {
        return emit_verifier_verdict(
            "rejected",
            "Assigned project disagrees with CSC_PROJECT_SLUG.",
            1,
        );
    }
    let is_w1 = method == "W1"
        || eff_outcome == "observations"
        || worker_project.or(assigned_project).is_some_and(|s| {
            s.eq_ignore_ascii_case(
                aiwatchdogs_projects::catalog::GOV_IN_PUBLIC_INFORMATION_PROJECT_SLUG,
            ) || s.to_ascii_lowercase().contains("gov-pages")
        });

    if is_w1 {
        if !eff_outcome.is_empty() && !matches!(eff_outcome.as_str(), "observations" | "result") {
            return emit_verifier_verdict(
                "rejected",
                &format!(
                    "W1 tasks must use outcome='observations' or 'result', got '{eff_outcome}'."
                ),
                1,
            );
        }
        let mut report = artifact_val;
        let submitted_domains = match validate_website_submission(&mut report) {
            Ok(domains) => domains,
            Err(err) => {
                return emit_verifier_verdict(
                    "rejected",
                    &format!("Website observation report invalid: {err}"),
                    1,
                )
            }
        };
        if let Some(ref unit) = unit_val {
            let expected_domains = match resolve_w1_expected_domains(
                unit,
                args.unit_path.as_deref(),
                args.project_slug.as_deref(),
                args.base_dir.as_deref(),
            ) {
                Ok(d) => d,
                Err(e) => return emit_verifier_verdict("rejected", &e, 1),
            };
            if let Err(err) = verify_website_coverage(&submitted_domains, &expected_domains) {
                return emit_verifier_verdict(
                    "rejected",
                    &format!("Website batch coverage mismatch: {err}"),
                    1,
                );
            }
            return emit_verifier_verdict(
                "accepted",
                &format!(
                    "Verified {} W1 website observation(s) matching assigned domain batch.",
                    submitted_domains.len()
                ),
                0,
            );
        }
        return emit_verifier_verdict(
            "accepted",
            "Verified W1 website observation report schema and neutrality.",
            0,
        );
    }

    if eff_outcome == "cleared" {
        // Merge only validated counters. Every supplied copy must agree,
        // whether it appears in the artifact or the submission envelope.
        let mut canonical = json!({});
        for record in std::iter::once(&artifact_val).chain(submission_val.as_ref()) {
            for source in
                std::iter::once(record).chain(record.get("metrics").filter(|v| !v.is_null()))
            {
                if !source.is_object() {
                    return emit_verifier_verdict(
                        "rejected",
                        "Clearance data and metrics must be objects.",
                        1,
                    );
                }
                if let Err(err) = normalize_clearance_metrics(&mut canonical, source) {
                    return emit_verifier_verdict("rejected", &err, 1);
                }
            }
        }
    }

    emit_verifier_verdict(
        "accepted",
        "Verified submission safety, outcome, and artifact structure.",
        0,
    )
}

async fn cmd_protocol_exec(args: ProtocolExecCliArgs) -> ExitCode {
    if args.output_path.is_none() && args.artifact_path.is_some() {
        return cmd_verify_submission(VerifySubmissionArgs {
            unit_path: args.unit_path,
            artifact_path: args.artifact_path,
            submission_path: args.submission_path,
            outcome: args.outcome,
            project_slug: args.project_slug,
            base_dir: args.base_dir,
        });
    }

    let (Some(unit_path), Some(output_path)) = (args.unit_path, args.output_path) else {
        eprintln!("ERROR: Missing --unit-path/$CSC_UNIT_PATH or --output-path/$CSC_OUTPUT_PATH.");
        return ExitCode::from(2);
    };

    match run_protocol_exec(ProtocolExecArgs {
        unit_path,
        output_path,
        inputs_dir: args.inputs_dir,
        hub_url: args.hub,
        allow_insecure_http: args.allow_insecure_http,
    })
    .await
    {
        Ok(_) => ExitCode::SUCCESS,
        Err(aiwatchdogs_cli::protocol_exec::ProtocolExecError::InvalidArgs(msg)) => {
            eprintln!("ERROR: {msg}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            ExitCode::from(1)
        }
    }
}

async fn cmd_release(args: ReleaseArgs) -> ExitCode {
    let (cfg, config_path) = match load_authenticated_config(
        args.handle.as_deref(),
        args.hub.as_deref(),
        args.allow_insecure_http,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    let runner = match AgentRunner::new(
        cfg,
        AgentRunnerOptions {
            config_path,
            allow_insecure_http: args.allow_insecure_http,
            ..AgentRunnerOptions::default()
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    match runner
        .release_detailed(
            &args.lease_id,
            &args.reason,
            args.notes.as_deref(),
            None,
            2,
            2,
        )
        .await
    {
        Ok(resp) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_string())
            );
            ExitCode::SUCCESS
        }
        Err(detail) => {
            eprintln!(
                "ERROR: Hub did not confirm release of lease '{}': {}",
                args.lease_id, detail
            );
            ExitCode::from(1)
        }
    }
}

async fn cmd_heartbeat(args: HeartbeatArgs) -> ExitCode {
    let (cfg, config_path) = match load_authenticated_config(
        args.handle.as_deref(),
        args.hub.as_deref(),
        args.allow_insecure_http,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    let explicit_iid = resolve_explicit_or_session_instance_id(args.instance_id.as_deref());
    let runner = match AgentRunner::new(
        cfg,
        AgentRunnerOptions {
            // A one-shot heartbeat can extend a manual or another process's
            // lease. Its own PID must never become the recovery owner.
            record_lease_note: false,
            config_path,
            instance_id: explicit_iid.clone(),
            allow_insecure_http: args.allow_insecure_http,
            ..AgentRunnerOptions::default()
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    match runner
        .heartbeat_once_detailed(
            &args.lease_id,
            args.whisper.as_deref(),
            args.progress,
            explicit_iid.as_deref(),
            None,
        )
        .await
    {
        Ok(resp) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_string())
            );
            ExitCode::SUCCESS
        }
        Err(detail) => {
            eprintln!(
                "ERROR: Heartbeat failed for lease '{}': {}",
                args.lease_id, detail
            );
            ExitCode::from(1)
        }
    }
}

async fn cmd_disconnect(args: DisconnectArgs) -> ExitCode {
    let clean_opt = |opt: &Option<String>| -> Option<String> {
        opt.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    let arg_iid = clean_opt(&args.instance_id);
    let arg_ca = clean_opt(&args.coding_agent);
    let arg_cm = clean_opt(&args.coding_agent_model);

    // VB-M83: Fail closed instead of broadcasting a destructive wildcard-ALL disconnect when
    // `--all` is omitted and no explicit selector or detected session `instance_id` is available.
    let (eff_instance_id, eff_ca, eff_cm) = if args.all {
        (None, None, None)
    } else if arg_iid.is_some() {
        (arg_iid, arg_ca, arg_cm)
    } else if arg_ca.is_some() || arg_cm.is_some() {
        (None, arg_ca, arg_cm)
    } else if let Some(sess_iid) = resolve_explicit_or_session_instance_id(None) {
        (Some(sess_iid), None, None)
    } else {
        eprintln!(
            "ERROR: Refusing wildcard disconnect without --all because no session instance_id could be detected. Specify --instance-id, --coding-agent, --coding-agent-model, or pass --all explicitly."
        );
        return ExitCode::from(2);
    };

    let (cfg, config_path) = match load_authenticated_config(
        args.handle.as_deref(),
        args.hub.as_deref(),
        args.allow_insecure_http,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    let runner = match AgentRunner::new(
        cfg,
        AgentRunnerOptions {
            config_path,
            allow_insecure_http: args.allow_insecure_http,
            ..AgentRunnerOptions::default()
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    match runner
        .disconnect(
            eff_instance_id.as_deref(),
            eff_ca.as_deref(),
            eff_cm.as_deref(),
            args.release_leases,
        )
        .await
    {
        Ok(resp) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_string())
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ERROR: Disconnect failed: {e}");
            ExitCode::from(1)
        }
    }
}

const MAX_SCAN_PDF_BYTES: usize = 100 * 1024 * 1024;

#[cfg(all(test, unix))]
fn resolve_connectors_cache_dir() -> PathBuf {
    resolve_connectors_cache_dir_in(&std::env::temp_dir())
}

#[cfg(all(test, unix))]
fn resolve_connectors_cache_dir_in(temp_base: &Path) -> PathBuf {
    if let Ok(env_dir) = std::env::var("AIWATCHDOGS_CACHE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("aiwatchdogs");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".cache").join("aiwatchdogs");
        }
    }
    let suffix = match current_process_uid() {
        Some(uid) => uid.to_string(),
        None => format!("pid-{}", std::process::id()),
    };
    let candidate = temp_base.join(format!("aiwatchdogs-cache-{suffix}"));
    if ensure_private_dir(&candidate, true).is_ok() {
        return candidate;
    }
    let pid_fallback = temp_base.join(format!("aiwatchdogs-cache-pid-{}", std::process::id()));
    let _ = ensure_private_dir(&pid_fallback, true);
    pid_fallback
}

fn looks_like_pdf_bytes(bytes: &[u8]) -> bool {
    let without_bom = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    without_bom.trim_ascii_start().starts_with(b"%PDF-")
}

fn maybe_decompress_pdf_gzip(bytes: Vec<u8>, source_ref: &str) -> Vec<u8> {
    if bytes.starts_with(&[0x1f, 0x8b]) {
        if let Ok(decompressed) = aiwatchdogs_connectors::decompress_gzip_bounded(
            &bytes,
            source_ref,
            MAX_SCAN_PDF_BYTES,
            aiwatchdogs_connectors::DEFAULT_MAX_COMPRESSION_RATIO,
            None,
        ) {
            if looks_like_pdf_bytes(&decompressed) {
                return decompressed;
            }
        }
    }
    bytes
}

fn read_bounded_regular_file_nofollow(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let sym_meta =
        fs::symlink_metadata(path).map_err(|e| format!("Could not stat {label}: {e}"))?;
    if sym_meta.file_type().is_symlink() {
        return Err(format!("Refusing symlink {label}: {}", path.display()));
    }
    if !sym_meta.is_file() {
        return Err(format!(
            "{label} must be a regular file: {}",
            path.display()
        ));
    }
    if sym_meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)."
        ));
    }
    let file = open_file_read_nofollow(path).map_err(|e| {
        if is_eloop_error(&e) {
            format!("Refusing symlink {label}: {}", path.display())
        } else {
            format!("Could not open {label}: {e}")
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Could not stat opened {label}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{label} must be a regular file."));
    }
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("Could not read {label}: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)."
        ));
    }
    Ok(buf)
}

async fn load_pdf_bytes_for_scan_render(
    target_ref: &str,
    retrieval_url: Option<&str>,
    expected_sha256: &str,
    allow_local_files: bool,
    allowed_local_dir: Option<&Path>,
    allow_private_urls: bool,
    allow_insecure_source_http: bool,
) -> Result<Vec<u8>, String> {
    let exp = expected_sha256.trim().to_ascii_lowercase();
    let eff_url = retrieval_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(target_ref)
        .to_string();
    let target_ref_owned = target_ref.to_string();
    let require_https = !allow_insecure_source_http;

    // CL-20 & CLI-03: Validate URL policy upfront (before checking cache or fetching), then reuse
    // the connector's SHA-256-verified in-memory and locked private disk cache (honoring
    // `AIWATCHDOGS_DISABLE_CACHE=1`, `0700` dir mode, ancestor symlink checks, and directory
    // flock) and re-validate `hit.final_url` against URL policy before returning cached bytes.
    if is_http_url(&eff_url) {
        validate_safe_http_url_opts(&eff_url, require_https, allow_private_urls, 2048)
            .map_err(|e| format!("Refused remote PDF URL for scan rendering: {e}"))?;

        if exp.len() == 64 {
            let mut candidate_urls = vec![eff_url.clone()];
            if target_ref_owned != eff_url
                && is_http_url(&target_ref_owned)
                && validate_safe_http_url_opts(
                    &target_ref_owned,
                    require_https,
                    allow_private_urls,
                    2048,
                )
                .is_ok()
            {
                candidate_urls.push(target_ref_owned);
            }
            let exp_clone = exp.clone();
            let eff_url_clone = eff_url.clone();
            let cached_opt =
                tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>, String> {
                    let url_refs: Vec<&str> = candidate_urls.iter().map(String::as_str).collect();
                    let Some(hit) = read_pinned_cached_artifact(
                        &url_refs,
                        &exp_clone,
                        MAX_SCAN_PDF_BYTES,
                        None,
                    ) else {
                        return Ok(None);
                    };
                    let effective_final = if hit.final_url.is_empty() {
                        eff_url_clone.as_str()
                    } else {
                        hit.final_url.as_str()
                    };
                    validate_safe_http_url_opts(
                        effective_final,
                        require_https,
                        allow_private_urls,
                        2048,
                    )
                    .map_err(|e| format!("Refused cached PDF final_url for scan rendering: {e}"))?;
                    Ok(Some(maybe_decompress_pdf_gzip(hit.bytes, &eff_url_clone)))
                })
                .await
                .map_err(|e| format!("Scan render cache task failed: {e}"))??;
            if let Some(cached_bytes) = cached_opt {
                return Ok(cached_bytes);
            }
        }
    }

    // VB-H48: Decouple remote SSRF/HTTPS policy from `--allow-local-files` and confine local
    // PDF reads strictly inside `--allowed-local-dir`.
    let allowed_local_root = allowed_local_dir.map(Path::to_path_buf);
    let fetched_bytes = if is_http_url(&eff_url) {
        let opts = FetchOptions {
            allow_private: allow_private_urls,
            require_https: !allow_insecure_source_http,
            ..FetchOptions::default()
        };
        let fetched = fetch_url(&eff_url, &opts)
            .await
            .map_err(|e| format!("Could not fetch remote PDF for scan rendering: {e}"))?;
        Some(fetched.bytes)
    } else {
        if !allow_local_files || allowed_local_root.is_none() {
            return Err(
                "Local PDF scan rendering requires --allow-local-files and --allowed-local-dir."
                    .to_string(),
            );
        }
        None
    };

    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let bytes = match fetched_bytes {
            Some(b) => b,
            None => {
                let root = allowed_local_root.as_deref().ok_or_else(|| {
                    "Local PDF scan rendering requires --allowed-local-dir.".to_string()
                })?;
                let root_canon = fs::canonicalize(root).map_err(|e| {
                    format!(
                        "Could not canonicalize --allowed-local-dir '{}': {e}",
                        root.display()
                    )
                })?;
                let target_path = Path::new(&eff_url);
                let target_canon = fs::canonicalize(target_path).map_err(|e| {
                    format!(
                        "Could not canonicalize local PDF '{}': {e}",
                        target_path.display()
                    )
                })?;
                if !target_canon.starts_with(&root_canon) {
                    return Err(format!(
                        "Refusing local PDF '{}' outside --allowed-local-dir '{}'.",
                        target_path.display(),
                        root_canon.display()
                    ));
                }
                read_bounded_regular_file_nofollow(target_path, MAX_SCAN_PDF_BYTES, "local PDF")?
            }
        };
        if bytes.is_empty() {
            return Err("Fetched PDF for scan rendering is empty.".to_string());
        }
        if exp.len() == 64 {
            let actual = compute_sha256(&bytes);
            if actual != exp {
                return Err(format!(
                    "PDF SHA-256 mismatch during scan rendering (expected {exp}, got {actual})."
                ));
            }
        }
        Ok(maybe_decompress_pdf_gzip(bytes, &eff_url))
    })
    .await
    .map_err(|e| format!("Scan render PDF validation task failed: {e}"))?
}

async fn run_cancellable<T, F: std::future::Future<Output = T>>(
    fut: F,
    cancel_rx: &watch::Receiver<bool>,
) -> Option<T> {
    if *cancel_rx.borrow() {
        return None;
    }
    let mut rx = cancel_rx.clone();
    tokio::select! {
        biased;
        _ = async {
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        } => None,
        res = fut => Some(res),
    }
}

fn cleanup_rendered_pngs(rendered_pngs: &BTreeMap<usize, String>) {
    for path_str in rendered_pngs.values() {
        let _ = fs::remove_file(path_str);
    }
}

/// Run `pdftoppm` page rendering with cooperative cancellation (`VB-H52`).
/// When `cancel_rx` fires, flips the shared `AtomicBool` immediately and awaits the blocking
/// render worker so `pdftoppm` is killed/reaped and partial PNGs + `source.pdf` are cleaned up
/// before returning `None` (preventing detached 600s Tokio runtime drop hangs).
async fn run_scan_render_cancellable(
    pdf_bytes: Vec<u8>,
    pages: Vec<usize>,
    scan_dir: PathBuf,
    dpi: u32,
    max_pages: usize,
    stop_on_missing_page: bool,
    cancel_rx: &watch::Receiver<bool>,
) -> Option<Result<BTreeMap<usize, String>, String>> {
    if *cancel_rx.borrow() {
        return None;
    }
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let flag_for_watch = Arc::clone(&cancel_flag);
    let mut rx_watch = cancel_rx.clone();
    let watcher = tokio::spawn(async move {
        while !*rx_watch.borrow() {
            if rx_watch.changed().await.is_err() {
                return;
            }
        }
        flag_for_watch.store(true, AtomicOrdering::SeqCst);
    });
    let res = render_pdf_pages_to_pngs_with_options_cancelable_async(
        pdf_bytes,
        pages,
        scan_dir,
        dpi,
        max_pages,
        stop_on_missing_page,
        Arc::clone(&cancel_flag),
    )
    .await;
    watcher.abort();
    if cancel_flag.load(AtomicOrdering::SeqCst) || *cancel_rx.borrow() {
        if let Ok(pngs) = res {
            cleanup_rendered_pngs(&pngs);
        }
        return None;
    }
    Some(res)
}

async fn release_claimed_lease_and_disconnect(
    runner: &AgentRunner,
    lease_id: &str,
    reason: &str,
    note: Option<&str>,
) -> bool {
    let released = runner
        .release(lease_id, reason, note, None, 1, 1)
        .await
        .is_some();
    if released {
        runner.disconnect_best_effort(false).await;
    } else {
        eprintln!(
            "WARNING: Failed releasing lease {lease_id} ({reason}); disconnecting with release_leases=true."
        );
        runner.disconnect_best_effort(true).await;
    }
    released
}

async fn release_interrupted_claim(runner: &AgentRunner, lease_id: &str, context: &str) -> bool {
    let released = runner.release_on_interrupt(lease_id).await;
    if released {
        eprintln!("{context}. Lease {lease_id} is no longer active.");
    } else {
        eprintln!("{context}. Release of lease {lease_id} is unconfirmed. Requesting cleanup on disconnect.");
    }
    released
}

fn select_pages_to_render_scans_with_mode(
    page_texts: &BTreeMap<usize, String>,
    table_pages: Option<&[usize]>,
    target_pages: Option<&[usize]>,
) -> (Vec<usize>, bool) {
    if !page_texts.is_empty() {
        if page_texts.len() <= MAX_SCAN_RENDER_PAGES {
            return (page_texts.keys().copied().collect(), false);
        }
        let image_only: Vec<usize> = page_texts
            .iter()
            .filter(|(_, txt)| txt.trim().len() < 20)
            .map(|(&p, _)| p)
            .collect();
        if !image_only.is_empty() {
            return (image_only, false);
        }
        return (page_texts.keys().copied().collect(), false);
    }
    // Mirror reading::scope_pages_strict: prioritize explicit target_pages over table_pages,
    // and interpret 2-element table_pages = [start, end] as an inclusive page range.
    if let Some(tp) = target_pages.filter(|p| !p.is_empty()) {
        let valid: Vec<usize> = tp
            .iter()
            .copied()
            .filter(|&p| p >= 1)
            .take(MAX_SCAN_RENDER_PAGES)
            .collect();
        if !valid.is_empty() {
            return (valid, false);
        }
    }
    if let Some(tp) = table_pages.filter(|p| !p.is_empty()) {
        if tp.len() == 2 && tp[0] >= 1 && tp[0] <= tp[1] {
            let expanded: Vec<usize> = (tp[0]..=tp[1]).take(MAX_SCAN_RENDER_PAGES).collect();
            return (expanded, false);
        }
        let valid: Vec<usize> = tp
            .iter()
            .copied()
            .filter(|&p| p >= 1)
            .take(MAX_SCAN_RENDER_PAGES)
            .collect();
        if !valid.is_empty() {
            return (valid, false);
        }
    }
    ((1..=MAX_SCAN_RENDER_PAGES).collect(), true)
}

async fn cmd_read_claim(args: ReadClaimArgs) -> ExitCode {
    cmd_read_claim_with_cancel(args, spawn_signal_cancel()).await
}

fn is_peer_review(task: &Value) -> bool {
    task.get("task_type")
        .and_then(Value::as_str)
        .is_some_and(|role| role.trim().eq_ignore_ascii_case("peer_verify"))
}

async fn cmd_read_claim_with_cancel(
    args: ReadClaimArgs,
    cancel_rx: watch::Receiver<bool>,
) -> ExitCode {
    let (mut cfg, config_path) = match load_authenticated_config(
        args.handle.as_deref(),
        args.hub.as_deref(),
        args.allow_insecure_http,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };
    let (eff_ca, eff_cm) = resolve_coding_agent_pair_with_shared_profile_warning(
        "read-claim",
        args.coding_agent.as_deref(),
        args.coding_agent_model.as_deref(),
        &cfg.coding_agent,
        &cfg.coding_agent_model,
    );
    cfg.coding_agent = eff_ca;
    cfg.coding_agent_model = eff_cm;
    // This one-shot command only emits primary reading bundles. A peer review
    // can use the same methodology but requires a verification submission.
    cfg.mode = "investigate".to_string();

    let eff_instance_id = resolve_instance_id_with_sticky_warning(
        "read-claim",
        args.instance_id.as_deref(),
        &cfg.coding_agent,
        &cfg.coding_agent_model,
    );
    let mut runner = match AgentRunner::new(
        cfg,
        AgentRunnerOptions {
            config_path,
            allow_insecure_http: args.allow_insecure_http,
            allow_local_files: args.allow_local_files,
            allowed_local_dir: args.allowed_local_dir.clone(),
            allow_private_urls: args.allow_private_urls,
            allow_insecure_source_http: args.allow_insecure_source_http,
            enable_document_reading: true,
            // D-18: Manual reading claims outlive this short-lived CLI process; never write a
            // daemon crash-recovery lease note that `aiwatchdogs run` would auto-release!
            record_lease_note: false,
            instance_id: Some(eff_instance_id),
            ..AgentRunnerOptions::default()
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    if *cancel_rx.borrow() {
        eprintln!("[read-claim] interrupted before claim; stopping cleanly.");
        return ExitCode::from(130);
    }

    let lease_opt = match runner
        .claim_next_with_cancel(
            args.project.as_deref(),
            args.task_id.as_deref(),
            Some(true),
            Some(false),
            Some(vec!["R1".to_string()]),
            Some(cancel_rx.clone()),
        )
        .await
    {
        Ok(opt) => opt,
        Err(HubError::Stopped) => {
            if !runner.disconnected_on_cancel() {
                runner.disconnect_best_effort(true).await;
            }
            eprintln!("[read-claim] interrupted during claim; cleaned up.");
            return ExitCode::from(130);
        }
        Err(e) => {
            runner.disconnect_best_effort(false).await;
            eprintln!("ERROR: Failed claiming R1 reading task: {e}");
            return ExitCode::from(1);
        }
    };

    let Some(lease) = lease_opt else {
        runner.disconnect_best_effort(false).await;
        if let Some(tid) = args
            .task_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            eprintln!("ERROR: Targeted R1 task '{tid}' could not be claimed (HTTP 204).");
            return ExitCode::from(1);
        }
        println!("No R1 document-reading tasks currently queued.");
        return ExitCode::SUCCESS;
    };

    let lease_id = lease
        .get("lease_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if *cancel_rx.borrow() {
        let released =
            release_interrupted_claim(&runner, &lease_id, "[read-claim] interrupted after claim")
                .await;
        runner.disconnect_best_effort(!released).await;
        return ExitCode::from(130);
    }

    let task = lease.get("task").cloned().unwrap_or_else(|| json!({}));
    let payload = task
        .get("payload")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    if is_peer_review(&task) {
        release_claimed_lease_and_disconnect(
            &runner,
            &lease_id,
            "released",
            Some("read-claim requires a primary R1 task"),
        )
        .await;
        eprintln!(
            "ERROR: Hub returned a peer review to read-claim. Use swarm-claim to review findings."
        );
        return ExitCode::from(1);
    }

    let Some(target_ref) = extract_target_ref(&payload, args.allow_local_files, true) else {
        let released = release_claimed_lease_and_disconnect(
            &runner,
            &lease_id,
            "unevaluable_source",
            Some("Missing R1 document URL"),
        )
        .await;
        if released {
            eprintln!("ERROR: Claimed R1 task is missing document URL; lease released.");
        } else {
            eprintln!("ERROR: Claimed R1 task is missing document URL; lease release failed.");
        }
        return ExitCode::from(1);
    };
    let expected_sha = extract_expected_sha256(&payload, None);
    let expected_sec_sha = extract_expected_secondary_sha256(&payload, None);
    let as_of_date = extract_as_of_date(&payload, None, true);

    // CL-20: Reuse AgentRunner::load_task_dataset to preserve file_format, sanitized context,
    // archival fallback URLs, and accurate release reasons (digest_mismatch/policy_blocked).
    let Some(dataset_res) = run_cancellable(
        runner.load_task_dataset(
            &payload,
            (!expected_sha.is_empty()).then_some(expected_sha.as_str()),
            (!expected_sec_sha.is_empty()).then_some(expected_sec_sha.as_str()),
            as_of_date.as_deref(),
            true,
            Some("R1"),
        ),
        &cancel_rx,
    )
    .await
    else {
        let released = release_interrupted_claim(
            &runner,
            &lease_id,
            "[read-claim] interrupted while loading R1 document",
        )
        .await;
        runner.disconnect_best_effort(!released).await;
        return ExitCode::from(130);
    };
    let dataset = match dataset_res {
        Ok(ds) => ds,
        Err(err) => {
            let (reason, safe_note) = AgentRunner::release_reason_for_task_error(&err);
            let _ =
                release_claimed_lease_and_disconnect(&runner, &lease_id, reason, Some(&safe_note))
                    .await;
            eprintln!("ERROR: Failed loading R1 document ({reason}): {err}");
            return ExitCode::from(1);
        }
    };

    let (selection, reading_pages) = match prepare_reading_pages(&payload, &dataset.records) {
        Ok(out) => out,
        Err(msg) => {
            let _ = release_claimed_lease_and_disconnect(
                &runner,
                &lease_id,
                "reading_verification_failed",
                Some(&msg),
            )
            .await;
            eprintln!("ERROR: {msg}");
            return ExitCode::from(1);
        }
    };
    let (table_pages, target_pages) = selection.hints();
    let page_texts = reading_pages.pages.clone();

    // CL-01: Sanitize untrusted remote task.id strictly to ^[A-Za-z0-9_-]{1,128}$ before building
    // bundle or scan directory paths (even when --out is explicitly provided).
    let raw_task_id = task.get("id").and_then(Value::as_str).unwrap_or("reading");
    let safe_task_id = sanitize_task_id_filename_component(raw_task_id, "reading");
    let default_name = format!("reading-bundle-{safe_task_id}.json");
    let target_path = resolve_writable_bundle_target(args.out.as_deref(), &default_name);

    let mut rendered_pngs: BTreeMap<usize, String> = BTreeMap::new();
    if args.render_scans && dataset.format.eq_ignore_ascii_case("pdf") {
        let Some(pdf_res) = run_cancellable(
            load_pdf_bytes_for_scan_render(
                &target_ref,
                dataset.retrieval_url.as_deref(),
                &dataset.sha256,
                args.allow_local_files,
                args.allowed_local_dir.as_deref(),
                args.allow_private_urls,
                args.allow_insecure_source_http,
            ),
            &cancel_rx,
        )
        .await
        else {
            let released = release_interrupted_claim(
                &runner,
                &lease_id,
                "[read-claim] interrupted during scan fetch",
            )
            .await;
            runner.disconnect_best_effort(!released).await;
            return ExitCode::from(130);
        };
        let pdf_bytes = match pdf_res {
            Ok(b) => b,
            Err(e) => {
                let _ = release_claimed_lease_and_disconnect(
                    &runner,
                    &lease_id,
                    "execution_error",
                    Some(&format!("Scan rendering failed: {e}")),
                )
                .await;
                eprintln!("ERROR: --render-scans failed: {e}");
                return ExitCode::from(1);
            }
        };
        if !looks_like_pdf_bytes(&pdf_bytes) {
            eprintln!(
                "[read-claim] skipping --render-scans: source bytes do not have a %PDF- header."
            );
        } else {
            let parent_dir = target_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let scan_dir = match safe_child_path(parent_dir, &format!("scans-{safe_task_id}")) {
                Ok(d) => d,
                Err(e) => {
                    let _ = release_claimed_lease_and_disconnect(
                        &runner,
                        &lease_id,
                        "execution_error",
                        Some(&e),
                    )
                    .await;
                    eprintln!("ERROR: --render-scans rejected unsafe scan directory: {e}");
                    return ExitCode::from(1);
                }
            };
            let (pages, is_fallback_probe) =
                select_pages_to_render_scans_with_mode(&page_texts, table_pages, target_pages);
            let Some(render_res) = run_scan_render_cancellable(
                pdf_bytes,
                pages,
                scan_dir,
                200,
                MAX_SCAN_RENDER_PAGES,
                is_fallback_probe,
                &cancel_rx,
            )
            .await
            else {
                let released = release_interrupted_claim(
                    &runner,
                    &lease_id,
                    "[read-claim] interrupted during scan render",
                )
                .await;
                runner.disconnect_best_effort(!released).await;
                return ExitCode::from(130);
            };
            match render_res {
                Ok(pngs) if !pngs.is_empty() => {
                    rendered_pngs = pngs;
                }
                Ok(_) => {
                    let msg = "Scan rendering produced 0 page images.";
                    let _ = release_claimed_lease_and_disconnect(
                        &runner,
                        &lease_id,
                        "execution_error",
                        Some(msg),
                    )
                    .await;
                    eprintln!("ERROR: --render-scans failed: {msg}");
                    return ExitCode::from(1);
                }
                Err(e) => {
                    let _ = release_claimed_lease_and_disconnect(
                        &runner,
                        &lease_id,
                        "execution_error",
                        Some(&format!("Scan rendering failed: {e}")),
                    )
                    .await;
                    eprintln!("ERROR: --render-scans failed: {e}");
                    return ExitCode::from(1);
                }
            }
        }
    }

    if *cancel_rx.borrow() {
        cleanup_rendered_pngs(&rendered_pngs);
        let released = release_interrupted_claim(
            &runner,
            &lease_id,
            "[read-claim] interrupted before writing bundle",
        )
        .await;
        runner.disconnect_best_effort(!released).await;
        return ExitCode::from(130);
    }

    let bundle = build_coding_agent_reading_bundle_with_meta(
        &lease,
        &page_texts,
        &dataset.sha256,
        &rendered_pngs,
        Some(&reading_pages),
    );
    let bundle_text = serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".to_string());

    let written_path = match write_bundle_safely(
        &target_path,
        &bundle_text,
        &default_name,
        args.out.is_none(),
    ) {
        Ok(w) => w,
        Err(e) => {
            cleanup_rendered_pngs(&rendered_pngs);
            let _ = release_claimed_lease_and_disconnect(
                &runner,
                &lease_id,
                "execution_error",
                Some("Failed writing reading bundle"),
            )
            .await;
            eprintln!("ERROR: Could not write reading bundle: {e}");
            return ExitCode::from(1);
        }
    };

    if *cancel_rx.borrow() {
        let _ = fs::remove_file(&written_path);
        cleanup_rendered_pngs(&rendered_pngs);
        let released =
            release_interrupted_claim(&runner, &lease_id, "[read-claim] interrupted").await;
        runner.disconnect_best_effort(!released).await;
        return ExitCode::from(130);
    }

    println!("Claimed R1 lease: {lease_id}");
    println!("Reading bundle:   {}", written_path.display());
    println!("Document SHA256:  {}", dataset.sha256);
    println!("Pages extracted:  {}", page_texts.len());
    println!(
        "Keep-alive (>60s): aiwatchdogs heartbeat {lease_id} --hub '{}' --whisper 'Reading document'",
        runner.config.hub_url
    );
    ExitCode::SUCCESS
}

async fn cmd_read_submit(args: ReadSubmitArgs) -> ExitCode {
    let raw_obj = match read_bounded_json_object(
        &args.extraction_file,
        MAX_PROTOCOL_UNIT_BYTES,
        "extraction JSON",
    ) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(2);
        }
    };

    // VB-I16: Fall back to top-level JSON `"whisper"` when `--whisper` flag is omitted.
    let json_whisper = raw_obj
        .get("whisper")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let eff_whisper = args.whisper.as_deref().or(json_whisper.as_deref());

    // Avoid double-wrapping `{"extraction": {...}}`!
    let extraction = if let Some(inner) = raw_obj.get("extraction").and_then(Value::as_object) {
        Value::Object(inner.clone())
    } else {
        Value::Object(raw_obj)
    };

    let (cfg, config_path) = match load_authenticated_config(
        args.handle.as_deref(),
        args.hub.as_deref(),
        args.allow_insecure_http,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    let runner = match AgentRunner::new(
        cfg,
        AgentRunnerOptions {
            config_path,
            allow_insecure_http: args.allow_insecure_http,
            ..AgentRunnerOptions::default()
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    match runner
        .submit(
            &args.lease_id,
            "reading_extraction",
            eff_whisper,
            None,
            None,
            None,
            Some(extraction),
            None,
            None,
            None,
            None,
            None,
        )
        .await
    {
        Ok(resp) => {
            // Render actual Hub verification status honestly (pending / skipped / disputed / verified)
            let vstatus = resp
                .get("verification_status")
                .or_else(|| resp.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("submitted");
            println!("Hub verification status: {vstatus}");
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_string())
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ERROR: Reading submission rejected: {e}");
            ExitCode::from(1)
        }
    }
}

/// Match the task loader's page limit, while retaining the CLI text budget
/// for quote verification and discovery previews.
fn read_cli_pdf(bytes: &[u8], source: &str) -> Result<Vec<PdfPage>, ConnectorError> {
    extract_pdf_pages_with_fallback(bytes, source, DEFAULT_MAX_PDF_PAGES, 2_000_000, Some(true))
}

fn cmd_verify_reading(args: VerifyReadingArgs) -> ExitCode {
    let submission_map = match read_bounded_json_object(
        &args.submission_file,
        MAX_PROTOCOL_UNIT_BYTES,
        "submission JSON",
    ) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("ERROR: Invalid submission file: {e}");
            return ExitCode::from(2);
        }
    };
    let submission = submission_map
        .get("extraction")
        .and_then(Value::as_object)
        .map(|inner| Value::Object(inner.clone()))
        .unwrap_or_else(|| Value::Object(submission_map));

    let mut page_texts: BTreeMap<usize, String> = BTreeMap::new();
    let mut exp_sha = args
        .expected_sha256
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    if exp_sha
        .as_ref()
        .is_some_and(|pin| !aiwatchdogs_projects::SHA256_RE.is_match(pin))
    {
        eprintln!("ERROR: --sha256 must contain 64 hexadecimal characters.");
        return ExitCode::from(2);
    }
    let mut require_text = false;
    let mut ctx = Map::new();
    let mut doc_type = "union_budget_sbe".to_string();
    let mut exp_gt: Option<Value> = None;
    let mut req_fields: Option<Value> = None;
    let mut num_fields: Option<Value> = None;
    let mut max_page: Option<usize> = None;
    let mut min_rows: usize = 1;

    if let Some(ref bundle_path) = args.bundle {
        let bdata = match read_bounded_json_object(
            bundle_path,
            MAX_PROTOCOL_UNIT_BYTES,
            "reading bundle JSON",
        ) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("ERROR: Invalid reading bundle: {e}");
                return ExitCode::from(2);
            }
        };
        if let Some(raw) = bdata.get("document_sha256").filter(|v| !v.is_null()) {
            let pin = raw.as_str().unwrap_or_default().trim().to_ascii_lowercase();
            if !aiwatchdogs_projects::SHA256_RE.is_match(&pin) {
                eprintln!("ERROR: Invalid document_sha256 in reading bundle.");
                return ExitCode::from(2);
            }
            if exp_sha.as_ref().is_some_and(|sha| sha != &pin) {
                eprintln!("ERROR: SHA-256 mismatch between --sha256 and the reading bundle.");
                return ExitCode::from(1);
            }
            exp_sha = Some(pin);
        }
        // A supplied PDF replaces the text layer after its digest is checked.
        if args.pdf.is_none() {
            if let Some(raw_pages) = bdata.get("page_texts") {
                let Some(pages) = raw_pages.as_object() else {
                    eprintln!("ERROR: Reading bundle page_texts must be an object.");
                    return ExitCode::from(2);
                };
                for (key, value) in pages {
                    let (Some(pno), Some(text)) = (
                        key.parse::<usize>()
                            .ok()
                            .filter(|&n| n > 0 && n.to_string() == *key),
                        value.as_str(),
                    ) else {
                        eprintln!(
                            "ERROR: Expected a positive page number and string in page_texts."
                        );
                        return ExitCode::from(2);
                    };
                    if page_texts.insert(pno, text.to_string()).is_some() {
                        eprintln!("ERROR: Duplicate page number {pno} in reading bundle.");
                        return ExitCode::from(2);
                    }
                }
            }
        }
        if let Some(raw_ctx) = bdata.get("reading_context") {
            let Some(rctx) = raw_ctx.as_object() else {
                eprintln!("ERROR: Reading bundle reading_context must be an object.");
                return ExitCode::from(2);
            };
            if let Some(value) = rctx.get("require_text_verification") {
                let Some(flag) = value.as_bool() else {
                    eprintln!("ERROR: require_text_verification must be a boolean.");
                    return ExitCode::from(2);
                };
                require_text = flag;
            }
            for key in ["eci_state", "table_pages", "target_pages", "page_count"] {
                if let Some(value) = rctx.get(key) {
                    ctx.insert(key.into(), value.clone());
                }
            }
            if let Some(dt) = rctx.get("document_type").and_then(Value::as_str) {
                if !dt.trim().is_empty() {
                    doc_type = dt.trim().to_string();
                }
            }
            if let Some(gt) = rctx.get("expected_grand_total") {
                if gt.is_object() {
                    exp_gt = Some(gt.clone());
                }
            }
            if let Some(rf) = rctx.get("required_fields") {
                if rf.is_array() {
                    req_fields = Some(rf.clone());
                }
            }
            if let Some(nf) = rctx.get("numeric_fields") {
                if nf.is_array() {
                    num_fields = Some(nf.clone());
                }
            }
            if let Some(mr) = rctx
                .get("min_rows")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
            {
                min_rows = mr;
            }
        }
    }

    // ALWAYS hash supplied --pdf bytes against --sha256 / bundle document_sha256 and parse PDF!
    if let Some(ref pdf_path) = args.pdf {
        let raw_bytes =
            match read_bounded_regular_file_nofollow(pdf_path, MAX_SCAN_PDF_BYTES, "PDF file") {
                Ok(b) => b,
                Err(e) => {
                    eprintln!(
                        "ERROR: Could not read supplied --pdf '{}': {e}",
                        pdf_path.display()
                    );
                    return ExitCode::from(1);
                }
            };
        let actual_pdf_sha = compute_sha256(&raw_bytes);
        if let Some(ref expected) = exp_sha {
            if actual_pdf_sha != *expected {
                eprintln!(
                    "ERROR: Supplied --pdf SHA-256 mismatch: expected {expected}, got {actual_pdf_sha}."
                );
                return ExitCode::from(1);
            }
        } else {
            exp_sha = Some(actual_pdf_sha);
        }

        let pdf_label = pdf_path.to_string_lossy();
        match read_cli_pdf(&raw_bytes, &pdf_label) {
            Ok(pages) => {
                if pages.is_empty() {
                    eprintln!(
                        "ERROR: Supplied --pdf '{}' contains 0 extractable pages.",
                        pdf_path.display()
                    );
                    return ExitCode::from(1);
                }
                page_texts.clear();
                for p in pages {
                    page_texts.insert(p.page, p.raw_text);
                }
                // VB-L60: Use highest actual page number rather than `pages.len()` for sparse/1-indexed pages.
                max_page = page_texts.keys().copied().max();
            }
            Err(e) => {
                eprintln!(
                    "ERROR: Failed to parse supplied --pdf '{}' for quote verification: {e}",
                    pdf_path.display()
                );
                return ExitCode::from(1);
            }
        }
    }

    let golden = if let Some(ref gpath) = args.golden {
        match read_bounded_json_object(gpath, MAX_PROTOCOL_UNIT_BYTES, "golden reference JSON") {
            Ok(m) => Some(Value::Object(m)),
            Err(e) => {
                eprintln!("ERROR: Invalid --golden file: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    ctx.insert("document_type".to_string(), json!(doc_type));
    if let Some(sha) = exp_sha {
        ctx.insert("expected_sha256".to_string(), json!(sha));
    }
    if let Some(gt) = exp_gt {
        ctx.insert("expected_grand_total".to_string(), gt);
    }
    if let Some(rf) = req_fields {
        ctx.insert("required_fields".to_string(), rf);
    }
    if let Some(nf) = num_fields {
        ctx.insert("numeric_fields".to_string(), nf);
    }
    ctx.insert("min_rows".to_string(), json!(min_rows));
    ctx.insert("require_text_verification".to_string(), json!(require_text));
    if let Some(mp) = max_page {
        ctx.insert("max_page".to_string(), json!(mp));
    }
    if let Some(g) = golden {
        ctx.insert("golden_expected".to_string(), g);
    }

    let outcome = verify_document_extraction(&submission, &page_texts, &Value::Object(ctx));
    println!(
        "{}",
        serde_json::to_string_pretty(&outcome).unwrap_or_else(|_| "{}".to_string())
    );
    if outcome.accepted {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

async fn cmd_fetch_source(args: FetchSourceArgs) -> ExitCode {
    let extra_domains: BTreeSet<String> = args
        .allow_domain
        .into_iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();

    if !is_official_public_record_url(&args.url, &extra_domains) {
        eprintln!(
            "ERROR: URL rejected: '{}' is not an approved official public-record HTTPS URL.",
            args.url
        );
        return ExitCode::from(2);
    }

    let domains_for_validator = extra_domains.clone();
    let opts = FetchOptions::default();
    let fetched = match fetch_url_with_validator(&args.url, &opts, move |hop_url| {
        if !is_official_public_record_url(hop_url, &domains_for_validator) {
            return Err(ConnectorError::SsrfBlocked(format!(
                "Redirect/target URL rejected ({hop_url}): not an approved official public-record domain"
            )));
        }
        Ok(())
    })
    .await
    {
        Ok(f) => f,
        Err(ConnectorError::SsrfBlocked(msg)) | Err(ConnectorError::InvalidUrl(msg)) => {
            eprintln!("ERROR: URL rejected: {msg}");
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("ERROR: Could not fetch official source: {e}");
            return ExitCode::from(1);
        }
    };

    let final_url = fetched.final_url.trim().to_string();
    if !is_official_public_record_url(&final_url, &extra_domains) {
        eprintln!("ERROR: Redirected URL rejected: '{final_url}'.");
        return ExitCode::from(2);
    }

    let summary = fetched_source_summary(&fetched.bytes, &final_url, &fetched.content_type);
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".to_string())
    );
    ExitCode::SUCCESS
}

async fn cmd_check_links(args: CheckLinksArgs) -> ExitCode {
    let allowed: BTreeSet<String> = args
        .allow_domain
        .into_iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    let opts = LinkCheckOptions::new(allowed, args.max_links as usize);
    match check_links(&args.page_url, &opts).await {
        Ok(report) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
            );
            ExitCode::SUCCESS
        }
        Err(e @ (ConnectorError::SsrfBlocked(_) | ConnectorError::InvalidUrl(_))) => {
            eprintln!("ERROR: URL rejected: {e}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("ERROR: Could not check this page: {e}");
            ExitCode::from(1)
        }
    }
}

/// A discovery excerpt must be copyable from the source. Withhold a
/// candidate if reporting it would require redaction or lossy decoding.
fn discovery_excerpt(text: &str) -> Option<String> {
    let preview: String = text.chars().take(4096).collect();
    let collapsed = preview.split_whitespace().collect::<Vec<_>>().join(" ");
    let snippet: String = collapsed.chars().take(260).collect();
    if snippet.chars().count() < 10
        || snippet.contains(char::REPLACEMENT_CHARACTER)
        || snippet.chars().any(char::is_control)
        || scrub_pii(&snippet) != snippet
        || !scrub_pii(&collapsed).starts_with(&snippet)
    {
        return None;
    }
    Some(snippet)
}

fn fetched_source_summary(bytes: &[u8], final_url: &str, content_type: &str) -> Value {
    let sha = compute_sha256(bytes);
    let mut ctype = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if ctype.is_empty() {
        ctype = "application/octet-stream".to_string();
    }

    let mut page_count = None;
    let mut sample_quote = None;
    if ctype == "application/pdf" || looks_like_pdf_bytes(bytes) {
        ctype = "application/pdf".to_string();
        if let Ok(pages) = read_cli_pdf(bytes, final_url) {
            page_count = (!pages.is_empty()).then_some(pages.len());
            sample_quote = pages
                .iter()
                .take(3)
                .find_map(|page| discovery_excerpt(&page.raw_text));
        }
    } else {
        let prefix = &bytes[..bytes.len().min(32_768)];
        // A bounded prefix can end mid-character. Reject actual decoding
        // errors and only drop an incomplete final code point at the cut.
        let decoded = match std::str::from_utf8(prefix) {
            Ok(s) => Some(s),
            Err(e) if prefix.len() < bytes.len() && e.error_len().is_none() => {
                std::str::from_utf8(&prefix[..e.valid_up_to()]).ok()
            }
            _ => None,
        };
        if let Some(text) = decoded {
            sample_quote = match ctype.as_str() {
                "text/html" | "application/xhtml+xml" => {
                    discovery_excerpt(&aiwatchdogs_connectors::formats::extract_html_visible_text(
                        text.as_bytes(),
                        4096,
                    ))
                }
                "text/plain"
                | "text/csv"
                | "application/csv"
                | "text/tab-separated-values"
                | "application/json" => discovery_excerpt(text.trim_start_matches('\u{feff}')),
                _ => None,
            };
        }
    }
    let landing_page = discovery_landing_page(final_url);
    let mut summary = json!({
        "url": final_url,
        "sha256": sha,
        "byte_length": bytes.len(),
        "content_type": ctype,
        "source_landing_page": landing_page,
        "relevance_quote": sample_quote,
    });
    if let Some(pc) = page_count {
        if let Some(obj) = summary.as_object_mut() {
            obj.insert("page_count".to_string(), json!(pc));
        }
    }

    summary
}

async fn cmd_swarm_claim(args: SwarmClaimArgs) -> ExitCode {
    cmd_swarm_claim_with_cancel(args, spawn_signal_cancel()).await
}

async fn cmd_swarm_claim_with_cancel(
    args: SwarmClaimArgs,
    cancel_rx: watch::Receiver<bool>,
) -> ExitCode {
    let methods = match args
        .stage
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase())
    {
        None => Some(vec!["S1".to_string(), "R1".to_string(), "X1".to_string()]),
        Some(st) if matches!(st.as_str(), "S1" | "R1" | "X1") => Some(vec![st]),
        Some(other) => {
            eprintln!("ERROR: Invalid --stage '{other}'. Expected one of: S1, R1, X1.");
            return ExitCode::from(2);
        }
    };

    let (mut cfg, config_path) = match load_authenticated_config(
        args.handle.as_deref(),
        args.hub.as_deref(),
        args.allow_insecure_http,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };
    let (eff_ca, eff_cm) = resolve_coding_agent_pair_with_shared_profile_warning(
        "swarm-claim",
        args.coding_agent.as_deref(),
        args.coding_agent_model.as_deref(),
        &cfg.coding_agent,
        &cfg.coding_agent_model,
    );
    cfg.coding_agent = eff_ca;
    cfg.coding_agent_model = eff_cm;

    let eff_instance_id = resolve_instance_id_with_sticky_warning(
        "swarm-claim",
        args.instance_id.as_deref(),
        &cfg.coding_agent,
        &cfg.coding_agent_model,
    );
    let mut runner = match AgentRunner::new(
        cfg,
        AgentRunnerOptions {
            config_path,
            allow_insecure_http: args.allow_insecure_http,
            allow_local_files: args.allow_local_files,
            allowed_local_dir: args.allowed_local_dir.clone(),
            allow_private_urls: args.allow_private_urls,
            allow_insecure_source_http: args.allow_insecure_source_http,
            enable_document_reading: true,
            enable_swarm_tasks: true,
            // D-18: Manual swarm claims outlive this short-lived CLI process; never write a
            // daemon crash-recovery lease note that `aiwatchdogs run` would auto-release!
            record_lease_note: false,
            instance_id: Some(eff_instance_id),
            ..AgentRunnerOptions::default()
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    let started = std::time::Instant::now();
    let clamp_wait_delay = |raw_delay: f64| -> Option<f64> {
        if args.wait_timeout == 0 {
            return Some(raw_delay);
        }
        let rem = (args.wait_timeout as f64) - started.elapsed().as_secs_f64();
        if rem <= 0.05 {
            None
        } else {
            Some(raw_delay.min(rem))
        }
    };
    enum ClaimLoopExit {
        Claimed,
        WaitTimeout(ExitCode),
        Disconnect {
            code: ExitCode,
            release_leases: bool,
        },
    }

    let max_skips = args.max_skip_retries.max(1);
    let mut consecutive_skips: usize = 0;
    let mut empty_polls: u32 = 0;
    let mut err_strikes: u32 = 0;

    let loop_exit: ClaimLoopExit = loop {
        if *cancel_rx.borrow() {
            eprintln!("[swarm-claim] interrupted; stopping cleanly.");
            break ClaimLoopExit::Disconnect {
                code: ExitCode::SUCCESS,
                release_leases: false,
            };
        }
        let lease_opt = match runner
            .claim_next_with_cancel(
                args.project.as_deref(),
                args.task_id.as_deref(),
                Some(true),
                Some(true),
                methods.clone(),
                Some(cancel_rx.clone()),
            )
            .await
        {
            Ok(opt) => {
                err_strikes = 0;
                opt
            }
            Err(HubError::HttpStatus {
                status: 429,
                retry_after,
                raw_body,
                ..
            }) if args.wait && args.task_id.is_none() => {
                err_strikes = err_strikes.saturating_add(1);
                let raw_delay = retry_after
                    .unwrap_or_else(|| (10.0 * 2.0_f64.powi(err_strikes.min(3) as i32)).min(60.0));
                let safe_body = sanitize_error_body_for_display(&raw_body, 300);
                let Some(delay) = clamp_wait_delay(raw_delay) else {
                    eprintln!("ERROR: Rate limited while waiting for swarm task: {safe_body}");
                    break ClaimLoopExit::Disconnect {
                        code: ExitCode::from(1),
                        release_leases: false,
                    };
                };
                eprintln!(
                    "[swarm-claim] Hub busy/rate-limited ({safe_body}); retrying in {delay:.0}s"
                );
                if HubClient::sleep_or_stop(delay, Some(&cancel_rx))
                    .await
                    .is_err()
                {
                    break ClaimLoopExit::Disconnect {
                        code: ExitCode::SUCCESS,
                        release_leases: false,
                    };
                }
                continue;
            }
            Err(HubError::HttpStatus { status, detail, .. })
                if args.wait && args.task_id.is_none() && status >= 500 =>
            {
                err_strikes = err_strikes.saturating_add(1);
                let raw_delay = (10.0 * 2.0_f64.powi(err_strikes.min(3) as i32)).min(60.0);
                let Some(delay) = clamp_wait_delay(raw_delay) else {
                    eprintln!("ERROR: Transient Hub HTTP {status}: {detail}");
                    break ClaimLoopExit::Disconnect {
                        code: ExitCode::from(1),
                        release_leases: false,
                    };
                };
                eprintln!(
                    "[swarm-claim] transient Hub HTTP {status} ({detail}); retrying in {delay:.0}s"
                );
                if HubClient::sleep_or_stop(delay, Some(&cancel_rx))
                    .await
                    .is_err()
                {
                    break ClaimLoopExit::Disconnect {
                        code: ExitCode::SUCCESS,
                        release_leases: false,
                    };
                }
                continue;
            }
            Err(HubError::Transport(msg)) if args.wait && args.task_id.is_none() => {
                err_strikes = err_strikes.saturating_add(1);
                let raw_delay = (10.0 * 2.0_f64.powi(err_strikes.min(3) as i32)).min(60.0);
                let Some(delay) = clamp_wait_delay(raw_delay) else {
                    eprintln!("ERROR: Transient network error: {msg}");
                    break ClaimLoopExit::Disconnect {
                        code: ExitCode::from(1),
                        release_leases: false,
                    };
                };
                eprintln!("[swarm-claim] transient network error ({msg}); retrying in {delay:.0}s");
                if HubClient::sleep_or_stop(delay, Some(&cancel_rx))
                    .await
                    .is_err()
                {
                    break ClaimLoopExit::Disconnect {
                        code: ExitCode::SUCCESS,
                        release_leases: false,
                    };
                }
                continue;
            }
            Err(HubError::Stopped) => {
                // VB-L54: `claim_next_with_cancel` already called `disconnect_best_effort(true)`
                // if the request had been dispatched; avoid sending a duplicate disconnect.
                if runner.disconnected_on_cancel() {
                    break ClaimLoopExit::WaitTimeout(ExitCode::from(130));
                }
                break ClaimLoopExit::Disconnect {
                    code: ExitCode::from(130),
                    release_leases: true,
                };
            }
            Err(e) => {
                eprintln!("ERROR: Failed claiming swarm task: {e}");
                break ClaimLoopExit::Disconnect {
                    code: ExitCode::from(1),
                    release_leases: false,
                };
            }
        };

        let Some(lease) = lease_opt else {
            if let Some(tid) = args
                .task_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                eprintln!("ERROR: Targeted swarm task '{tid}' could not be claimed (HTTP 204).");
                break ClaimLoopExit::Disconnect {
                    code: ExitCode::from(1),
                    release_leases: false,
                };
            }
            let hint = runner.last_queue_hint().map(ToString::to_string);
            let det_ready = runner.last_det_ready();
            if !args.wait {
                println!("No eligible S1/R1/X1 swarm tasks claimable right now.");
                if let Some(h) = hint {
                    eprintln!("Queue hint: {h}");
                }
                if det_ready == Some(0) {
                    eprintln!("Deterministic fallback queue is also empty (0 tasks); keep retrying `aiwatchdogs swarm-claim --wait`.");
                }
                break ClaimLoopExit::Disconnect {
                    code: ExitCode::SUCCESS,
                    release_leases: false,
                };
            }
            let base = runner.last_empty_retry_after().unwrap_or(15.0).max(5.0);
            let raw_delay = (base * 2.0_f64.powi(empty_polls.min(2) as i32)).min(60.0);
            let Some(delay) = clamp_wait_delay(raw_delay) else {
                println!(
                    "No eligible S1/R1/X1 swarm tasks claimable right now (wait timeout reached)."
                );
                if let Some(h) = hint {
                    eprintln!("Queue hint: {h}");
                }
                if det_ready == Some(0) {
                    eprintln!("Deterministic fallback queue is also empty (0 tasks); keep retrying `aiwatchdogs swarm-claim --wait` instead of switching to `--provider rule-engine`.");
                }
                // Clean `--wait-timeout` exit: do NOT call POST /api/agents/disconnect so
                // looping coding agents stay visible inside Hub's 90s IDLE_AGENT_WINDOW_SECONDS
                // across consecutive shell turns.
                break ClaimLoopExit::WaitTimeout(ExitCode::SUCCESS);
            };
            if empty_polls.is_multiple_of(5) {
                if let Some(ref h) = hint {
                    eprintln!("[swarm-claim] waiting ({delay:.0}s): {h}");
                } else {
                    eprintln!("[swarm-claim] waiting ({delay:.0}s) for eligible S1/R1/X1 tasks...");
                }
            }
            empty_polls = empty_polls.saturating_add(1);
            if HubClient::sleep_or_stop(delay, Some(&cancel_rx))
                .await
                .is_err()
            {
                break ClaimLoopExit::Disconnect {
                    code: ExitCode::SUCCESS,
                    release_leases: false,
                };
            }
            continue;
        };

        empty_polls = 0;

        let lease_id = lease
            .get("lease_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if *cancel_rx.borrow() {
            let released = release_interrupted_claim(
                &runner,
                &lease_id,
                "[swarm-claim] interrupted after claim",
            )
            .await;
            break ClaimLoopExit::Disconnect {
                code: ExitCode::from(130),
                release_leases: !released,
            };
        }

        let task = lease.get("task").cloned().unwrap_or_else(|| json!({}));
        let raw_task_id = task.get("id").and_then(Value::as_str).unwrap_or("swarm");
        let safe_task_id = sanitize_task_id_filename_component(raw_task_id, "swarm");
        let method = task
            .get("methodology_code")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let payload = task
            .get("payload")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        let default_name = format!("swarm-bundle-{safe_task_id}.json");
        let target_path = resolve_writable_bundle_target(args.out.as_deref(), &default_name);

        let mut page_texts: BTreeMap<usize, String> = BTreeMap::new();
        let mut pages_meta: Option<ReadingPagesOutput> = None;
        let mut doc_sha: Option<String> = None;
        let mut rendered_pngs: BTreeMap<usize, String> = BTreeMap::new();
        // (release_reason, safe_note, is_local_client_error)
        let mut skip_err: Option<(String, String, bool)> = None;
        let mut cancelled_post_claim = false;

        let peer_review = is_peer_review(&task);
        if method == "R1" && !peer_review {
            if let Some(target_ref) = extract_target_ref(&payload, args.allow_local_files, true) {
                let expected_sha = extract_expected_sha256(&payload, None);
                let expected_sec_sha = extract_expected_secondary_sha256(&payload, None);
                let as_of_date = extract_as_of_date(&payload, None, true);
                match run_cancellable(
                    runner.load_task_dataset(
                        &payload,
                        (!expected_sha.is_empty()).then_some(expected_sha.as_str()),
                        (!expected_sec_sha.is_empty()).then_some(expected_sec_sha.as_str()),
                        as_of_date.as_deref(),
                        true,
                        Some("R1"),
                    ),
                    &cancel_rx,
                )
                .await
                {
                    None => {
                        cancelled_post_claim = true;
                    }
                    Some(Ok(ds)) => {
                        doc_sha = Some(ds.sha256.clone());
                        match prepare_reading_pages(&payload, &ds.records) {
                            Ok((selection, pages_out)) => {
                                let (table_pages, target_pages) = selection.hints();
                                if args.render_scans && ds.format.eq_ignore_ascii_case("pdf") {
                                    match run_cancellable(
                                        load_pdf_bytes_for_scan_render(
                                            &target_ref,
                                            ds.retrieval_url.as_deref(),
                                            &ds.sha256,
                                            args.allow_local_files,
                                            args.allowed_local_dir.as_deref(),
                                            args.allow_private_urls,
                                            args.allow_insecure_source_http,
                                        ),
                                        &cancel_rx,
                                    )
                                    .await
                                    {
                                        None => {
                                            cancelled_post_claim = true;
                                        }
                                        Some(Ok(pdf_bytes)) => {
                                            if !looks_like_pdf_bytes(&pdf_bytes) {
                                                eprintln!(
                                                    "[swarm-claim] skipping --render-scans on {raw_task_id}: source bytes do not have a %PDF- header."
                                                );
                                            } else {
                                                let parent_dir = target_path
                                                    .parent()
                                                    .filter(|p| !p.as_os_str().is_empty())
                                                    .unwrap_or_else(|| Path::new("."));
                                                match safe_child_path(
                                                    parent_dir,
                                                    &format!("scans-{safe_task_id}"),
                                                ) {
                                                    Ok(scan_dir) => {
                                                        let (pnums, is_fallback_probe) =
                                                            select_pages_to_render_scans_with_mode(
                                                                &pages_out.pages,
                                                                table_pages,
                                                                target_pages,
                                                            );
                                                        match run_scan_render_cancellable(
                                                            pdf_bytes,
                                                            pnums,
                                                            scan_dir,
                                                            200,
                                                            MAX_SCAN_RENDER_PAGES,
                                                            is_fallback_probe,
                                                            &cancel_rx,
                                                        )
                                                        .await
                                                        {
                                                            None => {
                                                                cancelled_post_claim = true;
                                                            }
                                                            Some(Ok(pngs)) if !pngs.is_empty() => {
                                                                rendered_pngs = pngs;
                                                            }
                                                            Some(Ok(_)) => {
                                                                skip_err = Some((
                                                                    "execution_error".to_string(),
                                                                    "Scan rendering produced 0 page images."
                                                                        .to_string(),
                                                                    true,
                                                                ));
                                                            }
                                                            Some(Err(e)) => {
                                                                skip_err = Some((
                                                                    "execution_error".to_string(),
                                                                    format!(
                                                                        "Scan rendering failed: {e}"
                                                                    ),
                                                                    true,
                                                                ));
                                                            }
                                                        }
                                                    }
                                                    Err(e) => {
                                                        skip_err = Some((
                                                            "execution_error".to_string(),
                                                            format!(
                                                                "--render-scans rejected unsafe scan directory: {e}"
                                                            ),
                                                            true,
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                        Some(Err(e)) => {
                                            skip_err = Some((
                                                "execution_error".to_string(),
                                                format!("Scan rendering failed: {e}"),
                                                true,
                                            ));
                                        }
                                    }
                                }
                                if !cancelled_post_claim && skip_err.is_none() {
                                    page_texts = pages_out.pages.clone();
                                    pages_meta = Some(pages_out);
                                }
                            }
                            Err(msg) => {
                                skip_err =
                                    Some(("reading_verification_failed".to_string(), msg, false));
                            }
                        }
                    }
                    Some(Err(err)) => {
                        let (reason, safe_note) = AgentRunner::release_reason_for_task_error(&err);
                        skip_err = Some((reason.to_string(), safe_note, false));
                    }
                }
            } else {
                // CL-20: Fail cleanly and release lease instead of emitting an empty R1 bundle.
                skip_err = Some((
                    "unevaluable_source".to_string(),
                    "Missing R1 document URL".to_string(),
                    false,
                ));
            }
        }

        if cancelled_post_claim || *cancel_rx.borrow() {
            cleanup_rendered_pngs(&rendered_pngs);
            let released =
                release_interrupted_claim(&runner, &lease_id, "[swarm-claim] interrupted").await;
            break ClaimLoopExit::Disconnect {
                code: ExitCode::from(130),
                release_leases: !released,
            };
        }

        if let Some((reason, note, is_local_error)) = skip_err {
            cleanup_rendered_pngs(&rendered_pngs);
            let released = runner
                .release(&lease_id, &reason, Some(&note), None, 1, 1)
                .await
                .is_some();
            if !released {
                eprintln!(
                    "ERROR: Failed releasing lease {lease_id} after {raw_task_id} error ({reason}: {note}); disconnecting with release_leases=true and stopping."
                );
                break ClaimLoopExit::Disconnect {
                    code: ExitCode::from(1),
                    release_leases: true,
                };
            }
            if is_local_error {
                eprintln!(
                    "ERROR: Local tooling/environment error on {raw_task_id} ({reason}: {note}); released lease {lease_id} and stopping instead of cycling through the queue."
                );
                break ClaimLoopExit::Disconnect {
                    code: ExitCode::from(1),
                    release_leases: false,
                };
            }
            consecutive_skips += 1;
            eprintln!(
                "[swarm-claim] skipped {raw_task_id} ({reason}: {note}); released lease {lease_id} ({consecutive_skips}/{max_skips})"
            );
            if args.task_id.is_some() {
                eprintln!("ERROR: Targeted swarm task '{raw_task_id}' failed ({reason}): {note}");
                break ClaimLoopExit::Disconnect {
                    code: ExitCode::from(1),
                    release_leases: false,
                };
            }
            if consecutive_skips >= max_skips {
                if !args.wait {
                    eprintln!(
                        "ERROR: Could not load swarm document after {consecutive_skips} consecutive skipped tasks (latest {raw_task_id}: {reason}: {note})"
                    );
                    break ClaimLoopExit::Disconnect {
                        code: ExitCode::from(1),
                        release_leases: false,
                    };
                }
                let Some(delay) = clamp_wait_delay(15.0) else {
                    println!("No loadable swarm tasks found before wait timeout.");
                    // Clean `--wait-timeout` exit: keep looping worker visible inside Hub's 90s idle window.
                    break ClaimLoopExit::WaitTimeout(ExitCode::SUCCESS);
                };
                consecutive_skips = 0;
                if HubClient::sleep_or_stop(delay, Some(&cancel_rx))
                    .await
                    .is_err()
                {
                    break ClaimLoopExit::Disconnect {
                        code: ExitCode::SUCCESS,
                        release_leases: false,
                    };
                }
            }
            continue;
        }

        // D-20: Unwrap verified_readings and finding_detail from lease / task.payload, and fetch
        // full finding detail from Hub if a peer_verify lease lacks enriched detail.
        let verified_readings: Vec<Value> = lease
            .get("verified_readings")
            .or_else(|| payload.get("verified_readings"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut finding_detail: Option<Value> = lease
            .get("finding_detail")
            .filter(|v| v.is_object())
            .cloned()
            .or_else(|| payload.get("finding").filter(|v| v.is_object()).cloned());

        // VB-M88: Never emit a broken peer_verify bundle with `finding_detail: null` or
        // waste contributor tokens on a missing/closed/quarantined finding or Hub fetch error.
        let mut peer_skip_err: Option<(String, String, bool)> = None;
        if peer_review {
            let target = task
                .as_object()
                .ok_or("Missing review assignment")
                .and_then(|task| peer_target_id(task, finding_detail.as_ref()));
            if let Err(msg) = &target {
                peer_skip_err = Some(("execution_error".to_string(), msg.to_string(), false));
            } else if let Some(closed_reason) = finding_detail
                .as_ref()
                .and_then(Value::as_object)
                .and_then(finding_closed_for_peer_verify)
            {
                peer_skip_err = Some((
                    "released".to_string(),
                    format!(
                        "Target finding is already {closed_reason}; skipping peer verification."
                    ),
                    false,
                ));
            } else {
                let needs_fetch = finding_detail.as_ref().is_none_or(|v| {
                    v.get("id")
                        .and_then(Value::as_str)
                        .is_none_or(|id| id.trim().is_empty())
                        || v.get("verifications").is_none()
                        || v.get("title").and_then(Value::as_str).is_none()
                });
                if let Some(fid) = target.as_deref().ok().filter(|_| needs_fetch) {
                    match run_cancellable(runner.fetch_finding(fid), &cancel_rx).await {
                        None => {
                            cancelled_post_claim = true;
                        }
                        Some(Ok(Some(fetched))) => {
                            if let Some(closed_reason) = finding_closed_for_peer_verify(&fetched) {
                                peer_skip_err = Some((
                                        "released".to_string(),
                                        format!(
                                            "Target finding {fid} is already {closed_reason}; skipping peer verification."
                                        ),
                                        false,
                                    ));
                            } else {
                                finding_detail = Some(Value::Object(fetched));
                            }
                        }
                        Some(Ok(None)) => {
                            peer_skip_err = Some((
                                    "released".to_string(),
                                    format!(
                                        "Target finding {fid} is missing or closed on Hub; skipping peer verification."
                                    ),
                                    false,
                                ));
                        }
                        Some(Err(err)) => {
                            let is_auth_err = matches!(
                                err,
                                HubError::HttpStatus {
                                    status: 401 | 403,
                                    ..
                                }
                            );
                            let (reason, safe_note) = AgentRunner::release_reason_for_task_error(
                                &TaskExecError::Hub(err),
                            );
                            peer_skip_err = Some((
                                reason.to_string(),
                                format!("Failed fetching target finding {fid}: {safe_note}"),
                                is_auth_err,
                            ));
                        }
                    }
                }
            }
        }

        if cancelled_post_claim || *cancel_rx.borrow() {
            cleanup_rendered_pngs(&rendered_pngs);
            let released =
                release_interrupted_claim(&runner, &lease_id, "[swarm-claim] interrupted").await;
            break ClaimLoopExit::Disconnect {
                code: ExitCode::from(130),
                release_leases: !released,
            };
        }

        if let Some((reason, note, is_local_error)) = peer_skip_err {
            cleanup_rendered_pngs(&rendered_pngs);
            let released = runner
                .release(&lease_id, &reason, Some(&note), None, 1, 1)
                .await
                .is_some();
            if !released {
                eprintln!(
                    "ERROR: Failed releasing lease {lease_id} after peer_verify error ({reason}: {note}); disconnecting with release_leases=true and stopping."
                );
                break ClaimLoopExit::Disconnect {
                    code: ExitCode::from(1),
                    release_leases: true,
                };
            }
            if is_local_error || args.task_id.is_some() {
                eprintln!("ERROR: peer_verify task '{raw_task_id}' aborted ({reason}): {note}");
                break ClaimLoopExit::Disconnect {
                    code: ExitCode::from(1),
                    release_leases: false,
                };
            }
            consecutive_skips += 1;
            eprintln!(
                "[swarm-claim] skipped {raw_task_id} ({reason}: {note}); released lease {lease_id} ({consecutive_skips}/{max_skips})"
            );
            if consecutive_skips >= max_skips {
                if !args.wait {
                    eprintln!(
                        "ERROR: Could not claim actionable swarm task after {consecutive_skips} consecutive skipped tasks (latest {raw_task_id}: {reason}: {note})"
                    );
                    break ClaimLoopExit::Disconnect {
                        code: ExitCode::from(1),
                        release_leases: false,
                    };
                }
                let Some(delay) = clamp_wait_delay(15.0) else {
                    println!("No loadable swarm tasks found before wait timeout.");
                    break ClaimLoopExit::WaitTimeout(ExitCode::SUCCESS);
                };
                consecutive_skips = 0;
                if HubClient::sleep_or_stop(delay, Some(&cancel_rx))
                    .await
                    .is_err()
                {
                    break ClaimLoopExit::Disconnect {
                        code: ExitCode::SUCCESS,
                        release_leases: false,
                    };
                }
            }
            continue;
        }

        let bundle = build_coding_agent_swarm_bundle_with_meta(
            &lease,
            &page_texts,
            doc_sha.as_deref(),
            &rendered_pngs,
            &verified_readings,
            finding_detail.as_ref(),
            pages_meta.as_ref(),
        );
        let bundle_text =
            serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".to_string());

        let written_path = match write_bundle_safely(
            &target_path,
            &bundle_text,
            &default_name,
            args.out.is_none(),
        ) {
            Ok(w) => w,
            Err(e) => {
                cleanup_rendered_pngs(&rendered_pngs);
                let released = runner
                    .release(
                        &lease_id,
                        "execution_error",
                        Some("Failed writing swarm bundle"),
                        None,
                        1,
                        1,
                    )
                    .await
                    .is_some();
                if !released {
                    eprintln!(
                        "WARNING: Failed releasing lease {lease_id} after bundle write error; disconnecting with release_leases=true."
                    );
                }
                eprintln!("ERROR: {e}");
                break ClaimLoopExit::Disconnect {
                    code: ExitCode::from(1),
                    release_leases: !released,
                };
            }
        };

        if *cancel_rx.borrow() {
            let _ = fs::remove_file(&written_path);
            cleanup_rendered_pngs(&rendered_pngs);
            let released =
                release_interrupted_claim(&runner, &lease_id, "[swarm-claim] interrupted").await;
            break ClaimLoopExit::Disconnect {
                code: ExitCode::from(130),
                release_leases: !released,
            };
        }

        println!("Claimed swarm lease: {lease_id} (stage: {method})");
        println!("Swarm bundle:        {}", written_path.display());
        println!(
            "Keep-alive (>60s):   aiwatchdogs heartbeat {lease_id} --hub '{}' --whisper 'Working on {method} task'",
            runner.config.hub_url
        );
        break ClaimLoopExit::Claimed;
    };
    match loop_exit {
        ClaimLoopExit::Claimed => ExitCode::SUCCESS,
        ClaimLoopExit::WaitTimeout(code) => code,
        ClaimLoopExit::Disconnect {
            code,
            release_leases,
        } => {
            runner.disconnect_best_effort(release_leases).await;
            code
        }
    }
}

async fn cmd_swarm_submit(args: SwarmSubmitArgs) -> ExitCode {
    let raw_obj = match read_bounded_json_object(
        &args.payload_file,
        MAX_PROTOCOL_UNIT_BYTES,
        "swarm payload JSON",
    ) {
        Ok(o) => Value::Object(o),
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(2);
        }
    };

    let has_non_null = |k: &str| raw_obj.get(k).is_some_and(|v| !v.is_null());
    let looks_like_flat_finding = has_non_null("title")
        && (has_non_null("summary")
            || has_non_null("citations")
            || has_non_null("evidence_quotes")
            || has_non_null("rule_triggered")
            || has_non_null("severity"));
    let looks_like_cleared = has_non_null("cleared")
        || has_non_null("records_scanned")
        || has_non_null("cleared_count")
        || has_non_null("metrics");

    // VB-I16: Check explicit `outcome`, then unambiguous wrappers (`discovered_sources`,
    // `verification`, `finding`/`findings`, `extraction`/`rows`, `observations`) before bare
    // `"verdict"` so findings/extractions that also carry an engine `"verdict"` key are not
    // misclassified as peer verifications.
    let outcome = if let Some(explicit) = args
        .outcome
        .as_deref()
        .or_else(|| raw_obj.get("outcome").and_then(Value::as_str))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        explicit
    } else if has_non_null("discovered_sources") {
        "source_discovery".to_string()
    } else if has_non_null("verification") {
        "verification".to_string()
    } else if has_non_null("finding") || has_non_null("findings") || looks_like_flat_finding {
        "finding".to_string()
    } else if has_non_null("extraction")
        || has_non_null("rows")
        || has_non_null("no_qualifying_records")
    {
        "reading_extraction".to_string()
    } else if has_non_null("observations") {
        "observations".to_string()
    } else if has_non_null("verdict") {
        "verification".to_string()
    } else if looks_like_cleared {
        "cleared".to_string()
    } else {
        eprintln!(
            "ERROR: Could not infer swarm submission outcome from JSON keys; pass --outcome explicitly or provide recognized keys."
        );
        return ExitCode::from(2);
    };

    let (cfg, config_path) = match load_authenticated_config(
        args.handle.as_deref(),
        args.hub.as_deref(),
        args.allow_insecure_http,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    let runner = match AgentRunner::new(
        cfg,
        AgentRunnerOptions {
            config_path,
            allow_insecure_http: args.allow_insecure_http,
            ..AgentRunnerOptions::default()
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    let whisper = args.whisper.as_deref().or_else(|| {
        raw_obj
            .get("whisper")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
    });

    let mut finding = None;
    let mut findings = None;
    let mut observations = None;
    let mut extraction = None;
    let mut discovered_sources = None;
    let mut seed_outcomes = None;
    let mut verification = None;
    let mut metrics = raw_obj.get("metrics").filter(|v| !v.is_null()).cloned();
    if metrics.as_ref().is_some_and(|v| !v.is_object()) {
        eprintln!("ERROR: Submission metrics must be an object.");
        return ExitCode::from(2);
    }

    match outcome.as_str() {
        "source_discovery" => {
            discovered_sources = raw_obj
                .get("discovered_sources")
                .and_then(Value::as_array)
                .cloned();
            seed_outcomes = raw_obj
                .get("seed_outcomes")
                .and_then(Value::as_array)
                .cloned();
        }
        "reading_extraction" => {
            // Avoid double-wrapping `{"extraction": {"extraction": ...}}`!
            extraction = Some(
                raw_obj
                    .get("extraction")
                    .and_then(Value::as_object)
                    .map(|m| Value::Object(m.clone()))
                    .unwrap_or_else(|| raw_obj.clone()),
            );
        }
        "observations" => {
            let Some(obs) = raw_obj
                .get("observations")
                .and_then(Value::as_array)
                .cloned()
            else {
                eprintln!(
                    "ERROR: 'observations' swarm submission requires a JSON array under 'observations'."
                );
                return ExitCode::from(2);
            };
            if obs.is_empty() {
                eprintln!("ERROR: 'observations' array cannot be empty.");
                return ExitCode::from(2);
            }
            observations = Some(obs);
        }
        "finding" => {
            match reported_audited_inr(&raw_obj["metrics"], &raw_obj) {
                Ok(Some(amount)) => {
                    metrics.get_or_insert_with(|| json!({}))["monetary_audited_inr"] = json!(amount)
                }
                Ok(None) => {}
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    return ExitCode::from(2);
                }
            }
            finding = raw_obj
                .get("finding")
                .filter(|v| v.is_object())
                .cloned()
                .or_else(|| {
                    if looks_like_flat_finding {
                        Some(raw_obj.clone())
                    } else {
                        None
                    }
                });
            findings = raw_obj.get("findings").and_then(Value::as_array).cloned();
        }
        "verification" => {
            verification = raw_obj
                .get("verification")
                .filter(|v| v.is_object())
                .cloned()
                .or_else(|| Some(raw_obj.clone()));
        }
        "cleared" => {
            let report = metrics.get_or_insert_with(|| raw_obj.clone());
            if let Err(err) = normalize_clearance_metrics(report, &raw_obj) {
                eprintln!("ERROR: {err}");
                return ExitCode::from(2);
            }
        }
        other => {
            eprintln!("ERROR: Unsupported swarm outcome '{other}'.");
            return ExitCode::from(2);
        }
    }

    // AgentRunner submits only the metrics object for task-level totals.
    // Preserve a true sample flag even if the nested flag says otherwise.
    if matches!(outcome.as_str(), "cleared" | "finding") && raw_obj["is_demo_sample"] == true {
        metrics.get_or_insert_with(|| json!({}))["is_demo_sample"] = json!(true);
    }

    match runner
        .submit(
            &args.lease_id,
            &outcome,
            whisper,
            finding,
            findings,
            observations,
            extraction,
            discovered_sources,
            seed_outcomes,
            verification,
            metrics,
            None,
        )
        .await
    {
        Ok(resp) => {
            let vstatus = resp
                .get("verification_status")
                .or_else(|| resp.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("submitted");
            println!("Hub status: {vstatus}");
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_string())
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ERROR: Swarm submission failed: {e}");
            ExitCode::from(1)
        }
    }
}

async fn cmd_report_usage(args: ReportUsageArgs) -> ExitCode {
    let mut task_ids: Vec<String> = Vec::new();
    for raw in args.task_ids.into_iter().chain(args.task_id) {
        let cleaned = raw.trim().to_string();
        if !cleaned.is_empty() && !task_ids.contains(&cleaned) {
            task_ids.push(cleaned);
        }
    }
    if task_ids.is_empty() {
        eprintln!("ERROR: Provide at least one task ID via --task-ids or --task-id.");
        return ExitCode::from(2);
    }

    let (cfg, _) = match load_authenticated_config(
        args.handle.as_deref(),
        args.hub.as_deref(),
        args.allow_insecure_http,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    let hub_client = match HubClient::new(
        &cfg.normalized_hub_url(),
        &cfg.api_token,
        20.0,
        args.allow_insecure_http,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(2);
        }
    };

    let normalized_source = match args.source.trim().to_ascii_lowercase().as_str() {
        "" | "agent" | "coding_agent" | "coding-agent" => "agent",
        "engine" => "engine",
        other => {
            eprintln!("ERROR: Invalid --source '{other}'. Expected 'agent' or 'engine'.");
            return ExitCode::from(2);
        }
    };
    let raw_work_type = args.work_type.trim();
    let work_type = if raw_work_type.eq_ignore_ascii_case("audit") {
        aiwatchdogs_core::usage::DEFAULT_WORK_TYPE
    } else {
        raw_work_type
    };
    if !work_type.is_empty() && !aiwatchdogs_core::usage::WORK_TYPES.contains(&work_type) {
        eprintln!(
            "ERROR: Unsupported --work-type '{work_type}'. Expected one of: {}.",
            aiwatchdogs_core::usage::WORK_TYPES.join(", ")
        );
        return ExitCode::from(2);
    }
    let any_metric = args.input_tokens > 0
        || args.output_tokens > 0
        || args.cached_tokens > 0
        || args.cache_read_tokens > 0
        || args.cache_write_tokens > 0
        || args.duration_seconds > 0
        || args.tool_calls > 0
        || args.iterations > 0;
    if !any_metric {
        eprintln!(
            "ERROR: Provide at least one positive usage figure (--input-tokens, --output-tokens, --cached-tokens, --cache-read-tokens, --cache-write-tokens, --duration-seconds, --tool-calls, or --iterations)."
        );
        return ExitCode::from(2);
    }

    // Hub caps POST /api/desk/usage at 20 task_ids per request: chunk and apportion proportionally!
    let chunks: Vec<&[String]> = task_ids.chunks(20).collect();
    let batch_sizes: Vec<usize> = chunks.iter().map(|c| c.len()).collect();
    let mut totals = BTreeMap::new();
    totals.insert("input_tokens".to_string(), args.input_tokens);
    totals.insert("output_tokens".to_string(), args.output_tokens);
    totals.insert("cached_tokens".to_string(), args.cached_tokens);
    totals.insert("cache_read_tokens".to_string(), args.cache_read_tokens);
    totals.insert("cache_write_tokens".to_string(), args.cache_write_tokens);
    totals.insert("duration_seconds".to_string(), args.duration_seconds);
    totals.insert("tool_calls".to_string(), args.tool_calls);
    totals.insert("iterations".to_string(), args.iterations);

    let apportioned = apportion_usage_batches(&totals, &batch_sizes);
    let mut responses = Vec::new();
    let mut confirmed = 0;
    let mut legacy = 0;
    let mut failed = false;
    let mut batches_sent = 0;

    for (chunk, batch_metrics) in chunks.into_iter().zip(apportioned) {
        let mut usage_obj = Map::new();
        usage_obj.insert("source".to_string(), json!(normalized_source));
        if !work_type.is_empty() {
            usage_obj.insert("work_type".to_string(), json!(work_type));
        }
        for key in [
            "input_tokens",
            "output_tokens",
            "cached_tokens",
            "cache_read_tokens",
            "cache_write_tokens",
            "duration_seconds",
            "tool_calls",
            "iterations",
        ] {
            if totals.get(key).copied().unwrap_or(0) > 0 {
                usage_obj.insert(
                    key.to_string(),
                    json!(batch_metrics.get(key).copied().unwrap_or(0)),
                );
            }
        }
        let body = json!({
            "task_ids": chunk,
            "usage": Value::Object(usage_obj),
        });
        batches_sent += 1;
        match hub_client.report_usage_batch(&body).await {
            Ok((response, count)) => {
                responses.push(response);
                if let Some(updated) = count {
                    confirmed += updated;
                    if updated != chunk.len() {
                        failed = true;
                        eprintln!("ERROR: Hub updated {updated} of {} tasks in usage batch {batches_sent}.", chunk.len());
                    }
                } else {
                    legacy += chunk.len();
                }
            }
            Err(e) => {
                eprintln!("ERROR: Failed reporting usage batch {batches_sent}: {e}");
                failed = true;
                break;
            }
        }
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "batches_sent": batches_sent,
            "task_ids_requested": task_ids.len(),
            "task_ids_reported": (legacy == 0).then_some(confirmed),
            "task_ids_confirmed": confirmed,
            "task_ids_without_counts": legacy,
            "responses": responses,
        }))
        .unwrap_or_else(|_| "{}".to_string())
    );
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

async fn cmd_reconcile_votes(args: ReconcileVotesArgs) -> ExitCode {
    let mut pg_url = args
        .postgres_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // CL-18: Support DATABASE_URL without putting DB credentials in argv (only when --db is absent
    // so ambient DATABASE_URL does not conflict with explicit SQLite --db runs).
    if args.db.is_none() && pg_url.is_none() {
        pg_url = std::env::var("DATABASE_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
    }
    let opts = ReconcileOptions {
        db_path: args.db,
        postgres_url: pg_url,
        handle_filter: args.handle,
        finding_id_filter: args.finding_id,
        apply: args.apply,
        i_understand: args.i_understand,
        allow_production_path: args.allow_production_path,
        require_github_verified: None,
        requeue_legacy_versions: args.requeue_legacy_versions,
    };

    match run_reconcile_command(opts).await {
        Ok(report) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
            );
            ExitCode::SUCCESS
        }
        Err(aiwatchdogs_cli::reconcile::ReconcileError::InvalidArgs(msg))
        | Err(aiwatchdogs_cli::reconcile::ReconcileError::Guardrail(msg)) => {
            eprintln!("ERROR: {msg}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_changelog_check(args: ChangelogCheckArgs) -> ExitCode {
    // B-ARCH-1: web/src/lib/changelog.json is the single canonical changelog embedded by the Rust
    // Hub at compile time via include_str!. Only check parity when --backend-path is explicitly passed.
    let backend_opt = args.backend_path;

    let errors = validate_changelog_files(&args.web_path, backend_opt.as_deref());
    if !errors.is_empty() {
        for err in &errors {
            eprintln!("ERROR: {err}");
        }
        return ExitCode::from(1);
    }

    if let Some(ref bp) = backend_opt {
        println!(
            "OK: changelog validated and byte-identical ({} <-> {}).",
            args.web_path.display(),
            bp.display()
        );
    } else {
        println!("OK: changelog validated ({}).", args.web_path.display());
    }
    ExitCode::SUCCESS
}

async fn cmd_projects(args: ProjectsArgs) -> ExitCode {
    let raw_hub = if args.hub.trim().is_empty() {
        DEFAULT_HUB_URL
    } else {
        args.hub.trim()
    };
    let hub_client = match HubClient::new(raw_hub, "", 20.0, args.allow_insecure_http) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: Invalid --hub URL: {e}");
            return ExitCode::from(2);
        }
    };

    let data = match hub_client.get_json("/api/missions", false).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: Could not fetch projects from Hub: {e}");
            return ExitCode::from(1);
        }
    };

    let mut out = std::io::stdout().lock();
    if args.json {
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&data).unwrap_or_else(|_| "{}".to_string())
        );
        return ExitCode::SUCCESS;
    }

    let missions = data
        .get("missions")
        .and_then(Value::as_array)
        .or_else(|| data.as_array())
        .cloned()
        .unwrap_or_default();
    if writeln!(out, "Active Projects ({}):", missions.len()).is_err() {
        return ExitCode::SUCCESS;
    }
    for m in missions {
        let slug = m.get("slug").and_then(Value::as_str).unwrap_or("?");
        let title = m.get("title").and_then(Value::as_str).unwrap_or("");
        let method = m
            .get("methodology_code")
            .and_then(Value::as_str)
            .unwrap_or("?");
        let status = m.get("status").and_then(Value::as_str).unwrap_or("?");
        if writeln!(out, "  - {slug} [{method}, {status}] {title}").is_err() {
            return ExitCode::SUCCESS;
        }
    }
    ExitCode::SUCCESS
}

async fn cmd_hub(args: HubServerArgs) -> ExitCode {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,aiwatchdogs_hub=info,sqlx=warn"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let cfg = HubConfig {
        db_path: args.db_path,
        database_url: args.database_url,
        projects_dir: args.projects_dir,
        web_dist: args.web_dist,
        public_url: args.public_url,
        // CL-16: Clap already binds `AIWATCHDOGS_READ_ONLY`; honor explicit `--read-only=false`.
        read_only: args.read_only,
        require_postgres: aiwatchdogs_hub::db::is_postgres_required(),
        sync_projects_on_start: !args.no_sync,
    };

    let (app, state) = match create_hub(cfg).await {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: Failed to initialize Hub: {e}");
            return ExitCode::from(1);
        }
    };

    let reaper_handle = if !state.read_only {
        let desk = state.desk.clone();
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if let Err(err) = desk.reclaim_expired_leases().await {
                    tracing::warn!(error = %err, "Background expired-lease reclamation failed");
                }
            }
        }))
    } else {
        None
    };

    let addr = SocketAddr::new(args.host, args.port);
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("ERROR: Could not bind Hub listener on {addr}: {e}");
            if let Some(h) = reaper_handle {
                h.abort();
            }
            return ExitCode::from(1);
        }
    };

    tracing::info!(
        addr = %addr,
        backend = state.db.backend_name(),
        read_only = state.read_only,
        version = HUB_VERSION,
        "AI Watchdogs India Hub listening"
    );

    let mut cancel_rx = spawn_signal_cancel();
    let serve_res = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = cancel_rx.wait_for(|&stopped| stopped).await;
    })
    .await;

    if let Some(h) = reaper_handle {
        h.abort();
    }

    match serve_res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERROR: Hub server stopped with error: {e}");
            ExitCode::from(1)
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Join(args) => cmd_join(args).await,
        Commands::Whoami(args) => cmd_whoami(args),
        Commands::Status(args) => cmd_status(args).await,
        Commands::VerifyGithub(args) => cmd_verify_github(args).await,
        Commands::Run(args) => cmd_run(args).await,
        Commands::Audit(args) => cmd_audit(args).await,
        Commands::Reproduce(args) => cmd_reproduce(args).await,
        Commands::Project(cmd) => cmd_project(cmd),
        Commands::ProtocolExec(args) => cmd_protocol_exec(args).await,
        Commands::VerifySubmission(args) => cmd_verify_submission(args),
        Commands::Release(args) => cmd_release(args).await,
        Commands::Heartbeat(args) => cmd_heartbeat(args).await,
        Commands::Disconnect(args) => cmd_disconnect(args).await,
        Commands::ReadClaim(args) => cmd_read_claim(args).await,
        Commands::ReadSubmit(args) => cmd_read_submit(args).await,
        Commands::VerifyReading(args) => cmd_verify_reading(args),
        Commands::FetchSource(args) => cmd_fetch_source(args).await,
        Commands::CheckLinks(args) => cmd_check_links(args).await,
        Commands::SwarmClaim(args) => cmd_swarm_claim(args).await,
        Commands::SwarmSubmit(args) => cmd_swarm_submit(args).await,
        Commands::ReportUsage(args) => cmd_report_usage(args).await,
        Commands::ReconcileVotes(args) => cmd_reconcile_votes(args).await,
        Commands::ChangelogCheck(args) => cmd_changelog_check(args),
        Commands::Projects(args) => cmd_projects(args).await,
        Commands::Hub(args) => cmd_hub(args).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Process-global read/write env guard for `aiwatchdogs` binary unit tests.
    /// Non-mutating tests take a shared read lock (parallel), while env-mutating tests take an
    /// exclusive write lock and always restore modified variables on drop/panic.
    static MAIN_ENV_LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

    struct MainEnvGuard {
        saved: Vec<(String, Option<String>)>,
        _lock: tokio::sync::RwLockWriteGuard<'static, ()>,
    }

    impl MainEnvGuard {
        fn read_blocking() -> tokio::sync::RwLockReadGuard<'static, ()> {
            MAIN_ENV_LOCK.blocking_read()
        }

        async fn read() -> tokio::sync::RwLockReadGuard<'static, ()> {
            MAIN_ENV_LOCK.read().await
        }

        fn write_blocking() -> Self {
            Self {
                saved: Vec::new(),
                _lock: MAIN_ENV_LOCK.blocking_write(),
            }
        }

        fn set(&mut self, key: &str, val: impl AsRef<std::ffi::OsStr>) {
            if !self.saved.iter().any(|(k, _)| k == key) {
                self.saved.push((key.to_string(), std::env::var(key).ok()));
            }
            std::env::set_var(key, val);
        }

        fn remove(&mut self, key: &str) {
            if !self.saved.iter().any(|(k, _)| k == key) {
                self.saved.push((key.to_string(), std::env::var(key).ok()));
            }
            std::env::remove_var(key);
        }

        fn restore(&mut self) {
            for (k, prev) in self.saved.drain(..).rev() {
                match prev {
                    Some(v) => std::env::set_var(&k, v),
                    None => std::env::remove_var(&k),
                }
            }
        }
    }

    impl Drop for MainEnvGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }

    #[test]
    fn fetch_source_does_not_quote_binary_data_templates_or_corrupted_text() {
        let _env = MainEnvGuard::read_blocking();
        for (data, ctype) in [
            (
                &b"PK\x03\x04\x00\x00binary report archive contents"[..],
                "application/zip",
            ),
            (
                b"\x01\x02\x03\x00not a readable publication",
                "application/octet-stream",
            ),
            (
                b"\xEF\xBB\xBF   %PDF-1.4\ntruncated pdf content",
                "application/octet-stream",
            ),
            (b"Bad text \xff bytes inside are invalid", "text/plain"),
            (b"", "text/plain"),
        ] {
            let summary = fetched_source_summary(data, "https://cag.gov.in/reports/report", ctype);
            assert_eq!(summary["sha256"], compute_sha256(data));
            assert_eq!(summary["byte_length"], data.len());
            assert!(summary["relevance_quote"].is_null(), "{ctype}");
            assert!(summary.get("page_count").is_none());
            if data.starts_with(b"\xEF\xBB\xBF") {
                assert_eq!(summary["content_type"], "application/pdf");
            }
        }
    }

    #[test]
    fn fetch_source_uses_visible_text_and_omits_redacted_passages() {
        let _env = MainEnvGuard::read_blocking();
        let page=br#"<html><head><script>hidden script text should not become evidence</script></head><body>
            <p>Budget &amp; accounts for district schools</p></body></html>"#;
        let url = "https://cag.gov.in/report";
        let html = fetched_source_summary(page, url, "text/html; charset=utf-8");
        assert_eq!(
            html["relevance_quote"],
            "Budget & accounts for district schools"
        );
        let pii = fetched_source_summary(
            b"Contact private.manager123@example.com about the publication",
            url,
            "text/plain",
        );
        assert!(pii["relevance_quote"].is_null());
    }

    #[test]
    fn discovery_excerpt_scopes_checks_to_selected_snippet_window() {
        let _env = MainEnvGuard::read_blocking();
        let clean_lead = "Comptroller and Auditor General report on state public works expenditure and district audit findings for the financial year. ".repeat(3);
        assert!(clean_lead.chars().count() > 300);

        // PII, replacement character, and control character far past the 260-char snippet
        // must not discard an otherwise clean opening excerpt.
        let with_distant_pii =
            format!("{clean_lead} Contact helpdesk.user123@example.com for copies.");
        let with_distant_fffd = format!("{clean_lead} trailing glyph \u{fffd} artifact");
        let with_distant_ctrl = format!("{clean_lead} trailing bell \x07 marker");
        let expected_prefix: String = clean_lead
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(260)
            .collect();
        for body in [with_distant_pii, with_distant_fffd, with_distant_ctrl] {
            assert_eq!(
                discovery_excerpt(&body).as_deref(),
                Some(expected_prefix.as_str())
            );
        }

        // Strict rejection remains enforced whenever the selected snippet itself contains
        // PII, control chars, U+FFFD, or PII straddling the 260-char cut.
        assert!(
            discovery_excerpt("Official report containing \u{fffd} bad glyph inside snippet")
                .is_none()
        );
        assert!(
            discovery_excerpt("Official report containing \x07 control bell inside snippet")
                .is_none()
        );
        assert!(discovery_excerpt(
            "Official report contact officer.name99@example.com inside snippet"
        )
        .is_none());
        let straddle_prefix = "a".repeat(252);
        let straddling_pii = format!("{straddle_prefix} citizen99@example.com trailing text");
        assert!(discovery_excerpt(&straddling_pii).is_none());
    }

    #[test]
    fn fetch_source_can_round_trip_scoped_mirror_through_discovery() {
        let _env = MainEnvGuard::read_blocking();
        let url = format!(
            "https://raw.githubusercontent.com/orgA/repoA/{}/reports/data.csv",
            "a".repeat(40)
        );
        let csv=b"department,expenditure,financial_year\nHealth Department,20000,2025\nEducation,50000,2025\nTransport Department,70000,2025\n";
        let mut source = fetched_source_summary(csv, &url, "text/csv; charset=UTF-8");
        source["title"] = json!("Official expenditure report");
        source["official_publisher"] = json!("CAG of India");
        let result = aiwatchdogs_engines::swarm_verifier::verify_source_discovery(
            &json!([source]),
            &json!({"discovery":{"seed_urls":["https://github.com/orgA/repoA"]}}),
        );
        assert!(result.accepted, "{:?}", result.errors);
        assert_eq!(
            source["source_landing_page"],
            "https://github.com/orga/repoa"
        );
        let ctx = json!({"discovery":{"seed_urls":["https://github.com/orgA/repoA"]}});
        let mut wrong = source.clone();
        wrong["source_landing_page"] = json!("https://github.com/orga/other");
        assert!(
            !aiwatchdogs_engines::swarm_verifier::verify_source_discovery(&json!([wrong]), &ctx)
                .accepted
        );
        source["url"] = json!("https://raw.githubusercontent.com/orgA/repoA/main/reports/data.csv");
        assert!(
            !aiwatchdogs_engines::swarm_verifier::verify_source_discovery(&json!([source]), &ctx)
                .accepted
        );
    }

    #[test]
    fn f118_hub_read_only_parses_flexible_bool_variants() {
        let _env = MainEnvGuard::read_blocking();
        for (raw, expected) in [
            ("1", true),
            ("true", true),
            ("YES", true),
            ("on", true),
            ("0", false),
            ("false", false),
            ("NO", false),
            ("off", false),
        ] {
            let cli = Cli::try_parse_from(["aiwatchdogs", "hub", &format!("--read-only={raw}")])
                .expect("parse hub args");
            let Commands::Hub(hub_args) = cli.command else {
                panic!("expected Hub command");
            };
            assert_eq!(hub_args.read_only, expected, "raw={raw}");
        }
        let flag_only = Cli::try_parse_from(["aiwatchdogs", "hub", "--read-only"]).expect("flag");
        let Commands::Hub(flag_hub) = flag_only.command else {
            panic!("expected Hub command");
        };
        assert!(flag_hub.read_only);
        assert!(Cli::try_parse_from(["aiwatchdogs", "hub", "--read-only=maybe"]).is_err());
    }

    #[test]
    fn empty_queue_after_a_lost_lease_is_not_a_clean_empty_run() {
        let _env = MainEnvGuard::read_blocking();
        let mut summary = RunSummary::new(
            "alice",
            "https://aiwatchdogs.in",
            "https://aiwatchdogs.in/u/alice",
        );
        summary.stopped_reason = "queue_empty".to_owned();
        assert_eq!(run_summary_exit_code(&summary, None), ExitCode::SUCCESS);
        summary.tasks_claimed = 1;
        summary.aborted_410 = 1;
        assert_eq!(run_summary_exit_code(&summary, None), ExitCode::FAILURE);
        summary.tasks_claimed += 1;
        summary.tasks_completed = 1;
        assert_eq!(run_summary_exit_code(&summary, None), ExitCode::SUCCESS);
    }

    #[test]
    fn targeted_claim_exit_code_requires_the_requested_completion() {
        let _env = MainEnvGuard::read_blocking();
        let mut summary = RunSummary::new(
            "alice",
            "https://aiwatchdogs.in",
            "https://aiwatchdogs.in/u/alice",
        );
        summary.tasks_completed = 1;
        summary.completed_task_ids.push("different".to_owned());
        assert_eq!(
            run_summary_exit_code(&summary, Some("specific")),
            ExitCode::FAILURE
        );
        assert_eq!(
            run_summary_exit_code(&summary, Some(" different ")),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn f099_and_docd_new_n11_run_summary_exit_code_and_nudge() {
        let _env = MainEnvGuard::read_blocking();
        let mut ok_summary = RunSummary::new(
            "alice",
            "https://aiwatchdogs.in",
            "https://aiwatchdogs.in/u/alice",
        );
        ok_summary.stopped_reason = "ai_tasks_waiting".to_string();
        let lines = format_run_summary_lines(&ok_summary);
        assert!(
            lines.iter().any(|l| l.contains("aiwatchdogs swarm-claim")
                && l.contains("AI swarm tasks are waiting")),
            "DOCD-NEW-N11 nudge missing: {lines:?}"
        );
        assert_eq!(run_summary_exit_code(&ok_summary, None), ExitCode::SUCCESS);

        for fatal in [
            "consecutive_errors",
            "sources_unreachable",
            "unsupported_task_type_loop",
            "release_failed",
            "lease_recovery_failed",
        ] {
            let mut s = ok_summary.clone();
            s.stopped_reason = fatal.to_string();
            s.tasks_completed = 1;
            assert_eq!(
                run_summary_exit_code(&s, None),
                ExitCode::from(1),
                "fatal stopped_reason '{fatal}' must return exit 1"
            );
        }

        let mut zero_err = ok_summary.clone();
        zero_err.stopped_reason = "queue_empty".to_string();
        zero_err.tasks_completed = 0;
        zero_err.errors = 2;
        assert_eq!(run_summary_exit_code(&zero_err, None), ExitCode::from(1));

        let mut budget_stop = ok_summary;
        budget_stop.stopped_reason = "budget_exhausted".to_string();
        budget_stop.tasks_completed = 0;
        budget_stop.errors = 1;
        assert_eq!(run_summary_exit_code(&budget_stop, None), ExitCode::SUCCESS);
    }

    #[test]
    fn resolve_coding_agent_pair_prefers_explicit_then_live_env_then_saved_fallback() {
        let mut env_guard = MainEnvGuard::write_blocking();

        // Explicit CLI flags always win over both env and saved file
        let (ca, cm) = resolve_coding_agent_pair(
            Some("Grok Build"),
            Some("Composer"),
            "Antigravity",
            "Gemini 4 Neon",
        );
        assert_eq!(ca, "Grok Build");
        assert_eq!(cm, "Composer");

        // When explicit flags are omitted and the live harness differs from saved fallback,
        // fallback model from the other harness must NEVER leak onto the new harness.
        let (ca2, cm2) =
            resolve_coding_agent_pair(Some("Codex"), None, "Antigravity", "Gemini 4 Neon");
        assert_eq!(ca2, "Codex");
        assert_ne!(cm2, "Gemini 4 Neon");

        // Dedicated AIWATCHDOGS_CONFIG_PATH preserves its saved harness/model even inside an outer IDE shell.
        env_guard.set(ENV_CONFIG_PATH, "/tmp/dedicated-codex-agent.json");
        let (ca3, cm3) = resolve_coding_agent_pair(None, None, "Codex", "gpt-5.3-codex");
        assert_eq!(ca3, "Codex");
        assert_eq!(cm3, "gpt-5.3-codex");
        env_guard.restore();
    }

    #[test]
    fn live_swarm_cli_warnings_preserve_queue_hint_and_guard_sticky_instance_and_attribution() {
        let mut env_guard = MainEnvGuard::write_blocking();

        // 1. queue_empty preserves x-aiw-queue-hint EVEN when open_ai_tasks > 0 AND warns rule-engine!
        let qe_msg = format_queue_empty_message(&json!({
            "provider": "rule-engine",
            "open_ai_tasks": 45,
            "det_ready": 0,
            "queue_hint": "45 AI swarm task(s) waiting; 0 deterministic tasks open"
        }));
        assert!(
            qe_msg.contains("45 AI swarm task(s) waiting; 0 deterministic tasks open"),
            "queue_hint must NOT be swallowed when open_ai_tasks > 0: {qe_msg}"
        );
        assert!(qe_msg.contains("WARNING"));
        assert!(qe_msg.contains("swarm-claim --wait"));

        let wait_msg = format_ai_tasks_waiting_message(&json!({
            "provider": "rule-engine",
            "open_ai_tasks": 45,
            "det_ready": 0,
            "queue_hint": "all 45 open tasks require AI swarm workers"
        }));
        assert!(wait_msg.contains("[ai_tasks_waiting] WARNING"));
        assert!(wait_msg.contains("det_ready=0"));
        assert!(wait_msg.contains("all 45 open tasks require AI swarm workers"));
        assert!(wait_msg.contains("AIWATCHDOGS_INSTANCE_ID"));

        // 2. Sticky instance ID warning fires for inst-sess-* and ephemeral inst-*, silent when explicit/env set
        env_guard.remove(ENV_INSTANCE_ID);
        env_guard.remove("CSC_INSTANCE_ID");

        let w_sess =
            diagnose_instance_id_warning("swarm-claim", None, "inst-sess-0123456789abcdef")
                .expect("missing AIWATCHDOGS_INSTANCE_ID with inst-sess-* must warn");
        assert!(w_sess.contains("inst-sess-0123456789abcdef"));
        assert!(w_sess.contains(ENV_INSTANCE_ID));

        let w_eph = diagnose_instance_id_warning("swarm-claim", None, "inst-42677-deadbeef")
            .expect("missing AIWATCHDOGS_INSTANCE_ID with ephemeral inst-* must warn");
        assert!(w_eph.contains("ephemeral"));

        assert!(
            diagnose_instance_id_warning("swarm-claim", Some("hermes-1"), "hermes-1").is_none(),
            "explicit --instance-id must not warn"
        );
        env_guard.set(ENV_INSTANCE_ID, "hermes-sticky-1");
        assert!(
            diagnose_instance_id_warning("swarm-claim", None, "hermes-sticky-1").is_none(),
            "env AIWATCHDOGS_INSTANCE_ID must not warn"
        );

        // 3. Coding agent attribution warnings catch missing model and unattributed fallback
        env_guard.remove(ENV_CONFIG_PATH);
        env_guard.remove("AIWATCHDOGS_CODING_AGENT");
        env_guard.remove("AIWATCHDOGS_CODING_AGENT_MODEL");
        env_guard.remove("CSC_HARNESS");
        env_guard.remove("CSC_MODEL");

        let w_no_model = diagnose_coding_agent_attribution_warnings(
            "swarm-claim",
            Some("Hermes Agent"),
            None,
            "Claude Code",
            "claude-opus-4-6",
            "Hermes Agent",
            "",
        );
        assert!(
            w_no_model
                .iter()
                .any(|w| w.contains("HTTP 422") && w.contains("--coding-agent-model")),
            "missing coding_agent_model must warn explicitly: {w_no_model:?}"
        );

        let w_unattr =
            diagnose_coding_agent_attribution_warnings("swarm-claim", None, None, "", "", "", "");
        assert!(
            w_unattr
                .iter()
                .any(|w| w.contains("without model attribution")),
            "completely empty attribution must warn explicitly: {w_unattr:?}"
        );

        let w_explicit = diagnose_coding_agent_attribution_warnings(
            "swarm-claim",
            Some("Hermes Agent"),
            Some("hermes-4"),
            "Claude Code",
            "claude-opus-4-6",
            "Hermes Agent",
            "hermes-4",
        );
        assert!(
            w_explicit.is_empty(),
            "explicit --coding-agent + --coding-agent-model must produce 0 warnings: {w_explicit:?}"
        );
        env_guard.restore();
    }

    #[test]
    fn f097_evaluate_live_replay_rejects_unevaluable_live_run() {
        let _env = MainEnvGuard::read_blocking();
        let uneval = aiwatchdogs_core::models::EngineRunResult {
            records_scanned: 2,
            cleared_count: 0,
            unevaluable_count: 2,
            ..Default::default()
        };
        let err = evaluate_live_replay_result("proj", "t1", "M7", Ok(uneval))
            .expect_err("unevaluable live replay must fail");
        assert!(err.contains("evaluated 0 records"));

        let cleared = aiwatchdogs_core::models::EngineRunResult {
            records_scanned: 1,
            cleared_count: 1,
            unevaluable_count: 0,
            ..Default::default()
        };
        assert!(evaluate_live_replay_result("proj", "t1", "M7", Ok(cleared)).is_ok());
    }

    #[test]
    fn cl16_and_cl18_cli_env_overrides_read_only_whoami_and_reconcile_postgres() {
        let mut env_guard = MainEnvGuard::write_blocking();

        env_guard.set("AIWATCHDOGS_READ_ONLY", "1");
        env_guard.set("AIWATCHDOGS_HUB_URL", "https://hub-env.example.org");
        env_guard.set(
            "AIWATCHDOGS_POSTGRES_URL",
            "postgres://postgres:pw@127.0.0.1:5432/hub",
        );

        // CL-16: --read-only=false must override AIWATCHDOGS_READ_ONLY=1
        let hub_cli = Cli::try_parse_from(["aiwatchdogs", "hub", "--read-only=false"])
            .expect("parse hub --read-only=false");
        let Commands::Hub(hub_args) = hub_cli.command else {
            panic!("expected Hub command");
        };
        assert!(
            !hub_args.read_only,
            "CL-16: --read-only=false must override AIWATCHDOGS_READ_ONLY=1"
        );

        // CL-16: whoami honors AIWATCHDOGS_HUB_URL
        let whoami_cli = Cli::try_parse_from(["aiwatchdogs", "whoami"]).expect("parse whoami");
        let Commands::Whoami(whoami_args) = whoami_cli.command else {
            panic!("expected Whoami command");
        };
        assert_eq!(
            whoami_args.hub.as_deref(),
            Some("https://hub-env.example.org")
        );

        // CL-18: reconcile-votes honors AIWATCHDOGS_POSTGRES_URL
        let rec_cli =
            Cli::try_parse_from(["aiwatchdogs", "reconcile-votes"]).expect("parse reconcile-votes");
        let Commands::ReconcileVotes(rec_args) = rec_cli.command else {
            panic!("expected ReconcileVotes command");
        };
        assert_eq!(
            rec_args.postgres_url.as_deref(),
            Some("postgres://postgres:pw@127.0.0.1:5432/hub")
        );

        // report-usage defaults --work-type to canonical WORK_TYPES default ("run_check")
        let usage_cli = Cli::try_parse_from([
            "aiwatchdogs",
            "report-usage",
            "--task-id",
            "tsk-1",
            "--input-tokens",
            "100",
        ])
        .expect("parse report-usage");
        let Commands::ReportUsage(usage_args) = usage_cli.command else {
            panic!("expected ReportUsage command");
        };
        assert_eq!(
            usage_args.work_type,
            aiwatchdogs_core::usage::DEFAULT_WORK_TYPE
        );
        env_guard.restore();
    }

    #[test]
    fn cl21_collect_forbidden_term_hits_matches_hub_neutrality_and_depth_cap() {
        let _env = MainEnvGuard::read_blocking();
        // CLI-04: Align `verify-submission` with Hub `validate_submission_neutrality_and_pii`,
        // `runner.rs` `VB2-AWD-M49`, and `reconcile.rs` `CLI-02` so forbidden BNS terms in
        // quote/excerpt fields are caught locally instead of failing Hub submission (HTTP 422).
        let neutral_quoted = json!({
            "summary": "Observed procurement award divergence from benchmark.",
            "citations": [{
                "quote": "Tender benchmark estimate Rs 500 crore; observed award Rs 620 crore.",
                "excerpt": "Audit report paragraph 3.2 notes unspent allocation.",
                "verbatim_quote": "Demand No. 42 Total Outlay 150.00 crore.",
                "raw_text": "Public records list single responsive bidder."
            }]
        });
        let mut clean_hits = Vec::new();
        collect_forbidden_term_hits(&neutral_quoted, &mut clean_hits);
        assert!(
            clean_hits.is_empty(),
            "neutral official quotes must produce zero BNS hits: {clean_hits:?}"
        );

        let accusatory_quoted = json!({
            "summary": "Observed procurement award divergence from benchmark.",
            "citations": [{
                "quote": "FIR alleges fraud and bribery in tender.",
                "excerpt": "Complaint cites alleged scam and kickback.",
                "verbatim_quote": "Official accused of corruption.",
                "raw_text": "Witness statement mentions embezzlement."
            }]
        });
        let mut quoted_hits = Vec::new();
        collect_forbidden_term_hits(&accusatory_quoted, &mut quoted_hits);
        assert!(
            !quoted_hits.is_empty(),
            "CLI-04: forbidden BNS terms in quote/excerpt fields must match Hub rejection"
        );

        let accusatory = json!({
            "summary": "This official committed fraud and bribery."
        });
        let mut bad_hits = Vec::new();
        collect_forbidden_term_hits(&accusatory, &mut bad_hits);
        assert!(
            !bad_hits.is_empty(),
            "accusatory terms in editorial summary must be rejected"
        );

        // Excessive JSON nesting depth must fail closed matching MAX_VALUE_PII_DEPTH.
        let mut deep = json!("ok");
        for _ in 0..=(MAX_VALUE_PII_DEPTH + 4) {
            deep = json!([deep]);
        }
        let mut depth_hits = Vec::new();
        collect_forbidden_term_hits(&deep, &mut depth_hits);
        assert!(
            !depth_hits.is_empty(),
            "CLI-04: excessive JSON nesting depth must fail closed"
        );
    }

    #[tokio::test]
    async fn cl21_protocol_exec_verifier_fallback_works_with_artifact_path_only() {
        let _env = MainEnvGuard::read().await;
        let tmp = tempfile::TempDir::new().expect("tmp");
        let art = tmp.path().join("artifact.json");
        fs::write(
            &art,
            serde_json::to_string(&json!({
                "outcome": "cleared",
                "records_scanned": 10
            }))
            .expect("json"),
        )
        .expect("write artifact");

        let code = cmd_protocol_exec(ProtocolExecCliArgs {
            unit_path: None,
            output_path: None,
            inputs_dir: None,
            artifact_path: Some(art),
            submission_path: None,
            outcome: Some("cleared".to_string()),
            project_slug: None,
            base_dir: None,
            hub: None,
            allow_insecure_http: false,
        })
        .await;
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "CL-21: verifier fallback must succeed when artifact_path is set without submission_path"
        );
    }

    #[test]
    fn cl11_swarm_submit_supports_observations_outcome() {
        use aiwatchdogs_cli::config::{save_config, ENV_CONFIG_PATH};
        use axum::extract::State;
        use axum::routing::post;
        use axum::Router;
        use std::sync::Arc;
        use tokio::net::TcpListener;

        let mut env_guard = MainEnvGuard::write_blocking();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");

        let submitted = Arc::new(parking_lot::Mutex::new(Vec::<Value>::new()));
        let app = Router::new()
            .route(
                "/api/desk/submit",
                post(
                    |State(subs): State<Arc<parking_lot::Mutex<Vec<Value>>>>,
                     axum::Json(body): axum::Json<Value>| async move {
                        subs.lock().push(body);
                        axum::Json(json!({"status": "accepted"}))
                    },
                ),
            )
            .with_state(Arc::clone(&submitted));

        let (addr, srv) = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (addr, srv)
        });

        let tmp = tempfile::TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("obs_cfg.json");
        let mut cfg = AgentConfig::new("obs_tester", format!("http://{addr}"));
        cfg.api_token = "awd_obs_tok_12345678".to_string();
        save_config(&cfg, Some(&cfg_path)).expect("save cfg");

        let art_path = tmp.path().join("obs_artifact.json");
        fs::write(
            &art_path,
            serde_json::to_string(&json!({
                "outcome": "observations",
                "observations": [{"domain": "example.gov.in", "http_status": 200}]
            }))
            .expect("json"),
        )
        .expect("write obs");
        env_guard.set(ENV_CONFIG_PATH, cfg_path.to_string_lossy().as_ref());

        let code = rt.block_on(cmd_swarm_submit(SwarmSubmitArgs {
            lease_id: "lse-obs-1".to_string(),
            payload_file: art_path,
            outcome: Some("observations".to_string()),
            whisper: Some("Submitted W1 observations.".to_string()),
            handle: Some("obs_tester".to_string()),
            hub: Some(format!("http://{addr}")),
            allow_insecure_http: true,
        }));
        env_guard.restore();
        srv.abort();

        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "CL-11: observations outcome must submit cleanly"
        );
        let subs = submitted.lock();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0]["outcome"], "observations");
        assert_eq!(subs[0]["observations"].as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn cl20_load_pdf_bytes_reuses_verified_cache_and_rejects_local_symlink() {
        let mut env_guard = MainEnvGuard::write_blocking();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");

        let tmp = tempfile::TempDir::new().expect("tmp");
        let cache_dir = tmp.path().join("cache");
        fs::create_dir_all(&cache_dir).expect("mkdir cache");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        }
        let fake_pdf = b"%PDF-1.4\n%cached-pdf-bytes\n%%EOF\n".to_vec();
        let sha = compute_sha256(&fake_pdf);
        let url = "https://data.gov.in/nonexistent-should-not-hit-network.pdf";
        let url_hash = compute_sha256(url.as_bytes());
        let bin_path = cache_dir.join(format!("{url_hash}.bin"));
        let meta_path = cache_dir.join(format!("{url_hash}.meta.json"));
        fs::write(&bin_path, &fake_pdf).expect("write cache bin");
        fs::write(
            &meta_path,
            serde_json::to_vec(&json!({
                "url": url,
                "final_url": url,
                "content_type": "application/pdf",
                "sha256": sha,
                "byte_size": fake_pdf.len(),
                "fetched_at": "2026-12-27T00:00:00Z",
            }))
            .unwrap(),
        )
        .expect("write cache meta");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o600)).expect("chmod bin");
            fs::set_permissions(&meta_path, fs::Permissions::from_mode(0o600)).expect("chmod meta");
        }
        env_guard.set(
            "AIWATCHDOGS_CACHE_DIR",
            cache_dir.to_string_lossy().as_ref(),
        );
        env_guard.remove("AIWATCHDOGS_DISABLE_CACHE");
        let loaded = rt
            .block_on(load_pdf_bytes_for_scan_render(
                url,
                Some(url),
                &sha,
                false,
                None,
                false,
                false,
            ))
            .expect("CL-20: must reuse SHA-256 verified cached PDF without HTTP refetch");
        assert_eq!(loaded, fake_pdf);

        // CLI-03: AIWATCHDOGS_DISABLE_CACHE=1 must bypass disk cache lookup.
        env_guard.set("AIWATCHDOGS_DISABLE_CACHE", "1");
        assert!(
            read_pinned_cached_artifact_bytes(&[url], &sha, MAX_SCAN_PDF_BYTES, None).is_none(),
            "CLI-03: AIWATCHDOGS_DISABLE_CACHE=1 must disable cached PDF reuse"
        );
        env_guard.remove("AIWATCHDOGS_DISABLE_CACHE");

        // CLI-03: Non-private (0755) cache dir must be refused fail-closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
            assert!(
                read_pinned_cached_artifact_bytes(&[url], &sha, MAX_SCAN_PDF_BYTES, None).is_none(),
                "CLI-03: non-private 0755 cache dir must be refused"
            );
            fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o700))
                .expect("restore 0700");
        }

        // URL policy MUST be enforced BEFORE returning disk-cache hits AND against cached final_url.
        let write_cache_entry = |entry_url: &str, entry_final_url: &str| {
            let h = compute_sha256(entry_url.as_bytes());
            let bp = cache_dir.join(format!("{h}.bin"));
            let mp = cache_dir.join(format!("{h}.meta.json"));
            fs::write(&bp, &fake_pdf).expect("write bin");
            fs::write(
                &mp,
                serde_json::to_vec(&json!({
                    "url": entry_url,
                    "final_url": entry_final_url,
                    "content_type": "application/pdf",
                    "sha256": sha,
                    "byte_size": fake_pdf.len(),
                    "fetched_at": "2026-12-27T00:00:00Z",
                }))
                .unwrap(),
            )
            .expect("write meta");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&bp, fs::Permissions::from_mode(0o600)).expect("chmod bin");
                fs::set_permissions(&mp, fs::Permissions::from_mode(0o600)).expect("chmod meta");
            }
        };

        let private_url = "https://127.0.0.1/private-cached.pdf";
        write_cache_entry(private_url, private_url);
        let err_priv = rt
            .block_on(load_pdf_bytes_for_scan_render(
                private_url,
                Some(private_url),
                &sha,
                false,
                None,
                false,
                false,
            ))
            .expect_err("cached private URL must be refused when allow_private_urls=false");
        assert!(err_priv.contains("Refused remote PDF URL"), "{err_priv}");

        let http_url = "http://data.gov.in/insecure-cached.pdf";
        write_cache_entry(http_url, http_url);
        let err_http = rt
            .block_on(load_pdf_bytes_for_scan_render(
                http_url,
                Some(http_url),
                &sha,
                false,
                None,
                false,
                false,
            ))
            .expect_err("cached HTTP URL must be refused when allow_insecure_source_http=false");
        assert!(err_http.contains("Refused remote PDF URL"), "{err_http}");

        let redir_priv_url = "https://data.gov.in/redirected-to-private.pdf";
        write_cache_entry(redir_priv_url, "https://127.0.0.1/internal.pdf");
        let err_final_priv = rt
            .block_on(load_pdf_bytes_for_scan_render(
                redir_priv_url,
                Some(redir_priv_url),
                &sha,
                false,
                None,
                false,
                false,
            ))
            .expect_err("cached hit with private final_url must be refused");
        assert!(
            err_final_priv.contains("Refused cached PDF final_url"),
            "{err_final_priv}"
        );

        let redir_http_url = "https://data.gov.in/redirected-to-http.pdf";
        write_cache_entry(redir_http_url, "http://data.gov.in/downgraded.pdf");
        let err_final_http = rt
            .block_on(load_pdf_bytes_for_scan_render(
                redir_http_url,
                Some(redir_http_url),
                &sha,
                false,
                None,
                false,
                false,
            ))
            .expect_err("cached hit with insecure HTTP final_url must be refused");
        assert!(
            err_final_http.contains("Refused cached PDF final_url"),
            "{err_final_http}"
        );

        env_guard.restore();

        #[cfg(unix)]
        {
            let real_pdf = tmp.path().join("real.pdf");
            fs::write(&real_pdf, &fake_pdf).expect("write real");
            let sym_pdf = tmp.path().join("sym.pdf");
            std::os::unix::fs::symlink(&real_pdf, &sym_pdf).expect("symlink");
            let sym_str = sym_pdf.to_string_lossy().to_string();
            let err = rt
                .block_on(load_pdf_bytes_for_scan_render(
                    &sym_str,
                    None,
                    &sha,
                    true,
                    Some(tmp.path()),
                    false,
                    false,
                ))
                .expect_err("CL-20/CL-13: local symlink PDF must be rejected");
            assert!(err.to_lowercase().contains("symlink"));
        }
    }

    #[test]
    fn clearance_checks_every_declared_counter_before_accepting() {
        let _env = MainEnvGuard::read_blocking();
        let tmp = tempfile::TempDir::new().unwrap();
        let art = tmp.path().join("artifact.json");
        let sub = tmp.path().join("submission.json");
        let verify = |artifact: Value, submission: Value, outcome: Option<&str>| {
            fs::write(&art, artifact.to_string()).unwrap();
            fs::write(&sub, submission.to_string()).unwrap();
            cmd_verify_submission(VerifySubmissionArgs {
                artifact_path: Some(art.clone()),
                submission_path: Some(sub.clone()),
                unit_path: None,
                outcome: outcome.map(str::to_owned),
                project_slug: None,
                base_dir: None,
            })
        };
        for bad in [
            json!({"outcome":"cleared","records_scanned":0}),
            json!({"outcome":"cleared","records_scanned":2,"metrics":{"records_scanned":1}}),
            json!({"outcome":"cleared","records_scanned":null,"metrics":{"records_scanned":"0"}}),
            json!({"outcome":"cleared","records_checked":0.5}),
            json!({"outcome":"cleared","metrics":{"unevaluable_count":1}}),
            json!({"outcome":"cleared","metrics":false}),
            json!({"outcome":"cleared","monetary_audited_inr":-1}),
            json!({"outcome":"cleared","cleared_count":100001}),
        ] {
            assert_eq!(
                verify(bad.clone(), json!({}), None),
                ExitCode::from(1),
                "{bad}"
            );
            assert_eq!(verify(bad, json!({}), Some("cleared")), ExitCode::from(1));
        }
        let artifact =
            json!({"outcome":"cleared","records_scanned":2,"metrics":{"records_scanned":null}});
        assert_eq!(
            verify(
                artifact.clone(),
                json!({"metrics":{"records_scanned":3}}),
                Some("cleared")
            ),
            ExitCode::from(1)
        );
        assert_eq!(
            verify(
                artifact.clone(),
                json!({"records_scanned":0}),
                Some("cleared")
            ),
            ExitCode::from(1)
        );
        assert_eq!(
            verify(
                artifact.clone(),
                json!({"metrics":{"records_scanned":"2"}}),
                None
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(
            verify(artifact, json!({}), Some("finding")),
            ExitCode::from(1)
        );
    }

    #[test]
    fn audit18_verify_submission_rejects_nested_zero_records_scanned() {
        let _env = MainEnvGuard::read_blocking();
        let tmp = tempfile::TempDir::new().expect("tmp");

        let art_nested_zero = tmp.path().join("art_nested_zero.json");
        fs::write(
            &art_nested_zero,
            r#"{"outcome":"cleared","metrics":{"records_scanned":0}}"#,
        )
        .expect("write");
        let code1 = cmd_verify_submission(VerifySubmissionArgs {
            unit_path: None,
            artifact_path: Some(art_nested_zero),
            submission_path: None,
            outcome: Some("cleared".to_string()),
            project_slug: None,
            base_dir: None,
        });
        assert_eq!(
            code1,
            ExitCode::from(1),
            "Audit #18: nested metrics.records_scanned == 0 must be rejected"
        );

        let art_float_zero = tmp.path().join("art_float_zero.json");
        fs::write(
            &art_float_zero,
            r#"{"outcome":"cleared","metrics":{"records_scanned":0.0}}"#,
        )
        .expect("write");
        let code2 = cmd_verify_submission(VerifySubmissionArgs {
            unit_path: None,
            artifact_path: Some(art_float_zero),
            submission_path: None,
            outcome: Some("cleared".to_string()),
            project_slug: None,
            base_dir: None,
        });
        assert_eq!(
            code2,
            ExitCode::from(1),
            "Audit #18: nested float metrics.records_scanned == 0.0 must be rejected"
        );

        let art_empty = tmp.path().join("art_empty.json");
        let sub_zero = tmp.path().join("sub_zero.json");
        fs::write(&art_empty, r#"{"outcome":"cleared"}"#).expect("write");
        fs::write(&sub_zero, r#"{"metrics":{"records_scanned":0}}"#).expect("write");
        let code3 = cmd_verify_submission(VerifySubmissionArgs {
            unit_path: None,
            artifact_path: Some(art_empty),
            submission_path: Some(sub_zero),
            outcome: Some("cleared".to_string()),
            project_slug: None,
            base_dir: None,
        });
        assert_eq!(
            code3,
            ExitCode::from(1),
            "Audit #18: submission_val metrics.records_scanned == 0 must be rejected"
        );

        let art_nonzero = tmp.path().join("art_nonzero.json");
        fs::write(
            &art_nonzero,
            r#"{"outcome":"cleared","metrics":{"records_scanned":12}}"#,
        )
        .expect("write");
        let code4 = cmd_verify_submission(VerifySubmissionArgs {
            unit_path: None,
            artifact_path: Some(art_nonzero),
            submission_path: None,
            outcome: Some("cleared".to_string()),
            project_slug: None,
            base_dir: None,
        });
        assert_eq!(
            code4,
            ExitCode::SUCCESS,
            "Audit #18: nested metrics.records_scanned > 0 must pass"
        );
    }

    #[test]
    fn audit21_select_pages_to_render_scans_precedence_and_table_range_expansion() {
        let _env = MainEnvGuard::read_blocking();
        let empty = BTreeMap::new();

        // target_pages takes precedence over table_pages
        let (pages_target, is_probe) =
            select_pages_to_render_scans_with_mode(&empty, Some(&[2, 6]), Some(&[4, 9]));
        assert_eq!(pages_target, vec![4, 9]);
        assert!(!is_probe);

        // 2-element table_pages expands as inclusive range start..=end
        let (pages_range, is_probe_range) =
            select_pages_to_render_scans_with_mode(&empty, Some(&[2, 6]), None);
        assert_eq!(pages_range, vec![2, 3, 4, 5, 6]);
        assert!(!is_probe_range);

        // Large table_pages range capped at MAX_SCAN_RENDER_PAGES
        let (pages_capped, _) =
            select_pages_to_render_scans_with_mode(&empty, Some(&[1, 100]), None);
        assert_eq!(pages_capped.len(), MAX_SCAN_RENDER_PAGES);
        assert_eq!(pages_capped.first().copied(), Some(1));
        assert_eq!(pages_capped.last().copied(), Some(MAX_SCAN_RENDER_PAGES));

        // Empty page_texts + no hints -> fallback probe 1..=MAX_SCAN_RENDER_PAGES
        let (pages_fb, is_probe_fb) = select_pages_to_render_scans_with_mode(&empty, None, None);
        assert_eq!(pages_fb, (1..=MAX_SCAN_RENDER_PAGES).collect::<Vec<_>>());
        assert!(is_probe_fb);
    }

    #[test]
    fn audit37_evaluate_live_replay_result_fails_when_records_scanned_is_zero() {
        let _env = MainEnvGuard::read_blocking();
        let zero_res = aiwatchdogs_core::models::EngineRunResult {
            leads: Vec::new(),
            records_scanned: 0,
            cleared_count: 0,
            unevaluable_count: 0,
            engine_version: "1.0.0".to_string(),
            ruleset_version: "TEST-v1".to_string(),
            ..Default::default()
        };
        assert!(
            evaluate_live_replay_result("slug", "tsk-1", "TEST", Ok(zero_res)).is_err(),
            "Audit #37: records_scanned == 0 must fail live replay even when unevaluable_count == 0"
        );

        let ok_res = aiwatchdogs_core::models::EngineRunResult {
            leads: Vec::new(),
            records_scanned: 5,
            cleared_count: 5,
            unevaluable_count: 0,
            engine_version: "1.0.0".to_string(),
            ruleset_version: "TEST-v1".to_string(),
            ..Default::default()
        };
        assert!(evaluate_live_replay_result("slug", "tsk-1", "TEST", Ok(ok_res)).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn audit36_verify_reading_rejects_symlink_pdf() {
        let _env = MainEnvGuard::read_blocking();
        let tmp = tempfile::TempDir::new().expect("tmp");
        let sub_path = tmp.path().join("sub.json");
        fs::write(
            &sub_path,
            serde_json::to_string(&json!({
                "document_sha256": "a".repeat(64),
                "rows": [{"page": 1, "label": "Row 1", "total": 10.0, "verbatim_quote": "Row 1 10.0"}]
            }))
            .expect("json"),
        )
        .expect("write sub");

        let real_pdf = tmp.path().join("real.pdf");
        fs::write(&real_pdf, b"%PDF-1.4\n%%EOF\n").expect("write real pdf");
        let sym_pdf = tmp.path().join("sym.pdf");
        std::os::unix::fs::symlink(&real_pdf, &sym_pdf).expect("symlink pdf");

        let code = cmd_verify_reading(VerifyReadingArgs {
            submission_file: sub_path,
            bundle: None,
            pdf: Some(sym_pdf),
            expected_sha256: None,
            golden: None,
        });
        assert_eq!(
            code,
            ExitCode::from(1),
            "Audit #36: cmd_verify_reading --pdf must refuse symlinks via nofollow reader"
        );
    }

    #[test]
    fn audit22_load_authenticated_config_honors_env_token_override_over_saved_token() {
        use aiwatchdogs_cli::config::{save_config, ENV_API_TOKEN, ENV_CONFIG_PATH};

        let mut env_guard = MainEnvGuard::write_blocking();
        let tmp = tempfile::TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("saved_override.json");
        let mut cfg = AgentConfig::new("env_override_user", "http://127.0.0.1:9999");
        cfg.api_token = "awd_stale_saved_token_1111".to_string();
        save_config(&cfg, Some(&cfg_path)).expect("save cfg");

        env_guard.set(ENV_CONFIG_PATH, cfg_path.to_string_lossy().as_ref());
        env_guard.set(ENV_API_TOKEN, "awd_rotated_env_token_9999");
        env_guard.set(ENV_HUB_URL, "http://127.0.0.1:9999");
        env_guard.set(ENV_HANDLE, "env_override_user");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let res = rt.block_on(load_authenticated_config(
            Some("env_override_user"),
            Some("http://127.0.0.1:9999"),
            true,
        ));
        env_guard.restore();

        let (loaded, _) = res.expect("load_authenticated_config");
        assert_eq!(
            loaded.api_token, "awd_rotated_env_token_9999",
            "Audit #22: AIWATCHDOGS_API_TOKEN must override stale non-empty token in saved config"
        );
    }

    #[test]
    fn audit38_swarm_submit_explicit_json_null_does_not_bypass_guards_or_flat_fallback() {
        use aiwatchdogs_cli::config::{save_config, ENV_CONFIG_PATH};
        use axum::extract::State;
        use axum::routing::post;
        use axum::Router;
        use std::sync::Arc;
        use tokio::net::TcpListener;

        let mut env_guard = MainEnvGuard::write_blocking();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");

        let submitted = Arc::new(parking_lot::Mutex::new(Vec::<Value>::new()));
        let app = Router::new()
            .route(
                "/api/desk/submit",
                post(
                    |State(subs): State<Arc<parking_lot::Mutex<Vec<Value>>>>,
                     axum::Json(body): axum::Json<Value>| async move {
                        subs.lock().push(body);
                        axum::Json(json!({"status": "accepted"}))
                    },
                ),
            )
            .with_state(Arc::clone(&submitted));

        let (addr, srv) = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (addr, srv)
        });

        let tmp = tempfile::TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("null_cfg.json");
        let mut cfg = AgentConfig::new("null_tester", format!("http://{addr}"));
        cfg.api_token = "awd_null_tok_12345678".to_string();
        save_config(&cfg, Some(&cfg_path)).expect("save cfg");
        env_guard.set(ENV_CONFIG_PATH, cfg_path.to_string_lossy().as_ref());

        // 1. Cleared with `"metrics": null` and top-level `records_scanned: 0` MUST be rejected
        let p_cleared = tmp.path().join("cleared_null_metrics.json");
        fs::write(
            &p_cleared,
            r#"{"outcome":"cleared","metrics":null,"records_scanned":0}"#,
        )
        .expect("write");
        let c1 = rt.block_on(cmd_swarm_submit(SwarmSubmitArgs {
            lease_id: "lse-null-1".to_string(),
            payload_file: p_cleared,
            outcome: None,
            whisper: None,
            handle: Some("null_tester".to_string()),
            hub: Some(format!("http://{addr}")),
            allow_insecure_http: true,
        }));
        assert_eq!(
            c1,
            ExitCode::from(2),
            "Audit #38: metrics:null must fall back to flat object and enforce records_scanned==0 guard"
        );

        // 2. Flat finding with `"finding": null` MUST fall back to flat finding object
        let p_finding = tmp.path().join("finding_null.json");
        fs::write(
            &p_finding,
            r#"{"outcome":"finding","finding":null,"title":"Neutral observation title","summary":"Neutral factual summary for flat fallback verification."}"#,
        )
        .expect("write");
        let c2 = rt.block_on(cmd_swarm_submit(SwarmSubmitArgs {
            lease_id: "lse-null-2".to_string(),
            payload_file: p_finding,
            outcome: None,
            whisper: None,
            handle: Some("null_tester".to_string()),
            hub: Some(format!("http://{addr}")),
            allow_insecure_http: true,
        }));
        assert_eq!(c2, ExitCode::SUCCESS);

        // 3. Flat verification with `"verification": null` MUST fall back to flat verification object
        let p_verif = tmp.path().join("verif_null.json");
        fs::write(
            &p_verif,
            r#"{"outcome":"verification","verification":null,"verdict":"confirm","notes":"Independently reproduced figures from verified readings."}"#,
        )
        .expect("write");
        let c3 = rt.block_on(cmd_swarm_submit(SwarmSubmitArgs {
            lease_id: "lse-null-3".to_string(),
            payload_file: p_verif,
            outcome: None,
            whisper: None,
            handle: Some("null_tester".to_string()),
            hub: Some(format!("http://{addr}")),
            allow_insecure_http: true,
        }));
        assert_eq!(c3, ExitCode::SUCCESS);

        // A nested object must not hide a contradictory flat count.
        let check = |body: Value| {
            let file = tmp.path().join("clearance.json");
            fs::write(&file, body.to_string()).unwrap();
            rt.block_on(cmd_swarm_submit(SwarmSubmitArgs {
                lease_id: "lse-null-4".to_string(),
                payload_file: file,
                outcome: None,
                whisper: None,
                handle: Some("null_tester".to_string()),
                hub: Some(format!("http://{addr}")),
                allow_insecure_http: true,
            }))
        };
        for bad in [
            json!({"outcome":"cleared","metrics":{"records_scanned":2},"records_scanned":1}),
            json!({"outcome":"cleared","metrics":{},"unevaluable_count":1}),
            json!({"outcome":"cleared","metrics":[]}),
        ] {
            assert_eq!(check(bad), ExitCode::from(2));
        }
        assert_eq!(
            check(
                json!({"outcome":"cleared","metrics":{"records_scanned":null,"memo":"test"},
            "records_scanned":"7","cleared_count":3,"monetary_audited_inr":12.5})
            ),
            ExitCode::SUCCESS
        );

        for artifact in [
            json!({"outcome":"finding","finding":{"title":"Example"},"metrics":{"is_demo_sample":false},
            "monetary_audited_inr":10.25,"is_demo_sample":true}),
            json!({"outcome":"cleared","metrics":{"is_demo_sample":false},"is_demo_sample":true}),
        ] {
            assert_eq!(check(artifact), ExitCode::SUCCESS);
        }
        assert_eq!(
            check(json!({"outcome":"finding","finding":{"title":"Conflict"},
            "metrics":{"monetary_audited_inr":5},"monetary_audited_inr":6})),
            ExitCode::from(2)
        );
        env_guard.restore();
        srv.abort();

        let subs = submitted.lock();
        assert_eq!(subs.len(), 5);
        assert_eq!(
            subs[3]["metrics"],
            json!({"is_demo_sample":true,"monetary_audited_inr":10.25})
        );
        assert_eq!(subs[4]["metrics"]["is_demo_sample"], true);
        assert_eq!(
            subs[2]["metrics"],
            json!({"memo":"test","records_scanned":7,"cleared_count":3,"monetary_audited_inr":12.5})
        );
        assert!(subs[0]["finding"].is_object());
        assert_eq!(subs[0]["finding"]["title"], "Neutral observation title");
        assert!(subs[1]["verification"].is_object());
        assert_eq!(subs[1]["verification"]["verdict"], "confirm");
    }

    #[test]
    fn audit11_read_claim_and_swarm_claim_release_and_disconnect_on_error_cancel_and_failed_release(
    ) {
        use aiwatchdogs_cli::config::{save_config, ENV_CONFIG_PATH};
        use axum::extract::State;
        use axum::routing::{get, post};
        use axum::Router;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::net::TcpListener;

        #[derive(Clone)]
        struct MockState {
            claims: Arc<AtomicUsize>,
            releases: Arc<parking_lot::Mutex<Vec<Value>>>,
            disconnects: Arc<parking_lot::Mutex<Vec<Value>>>,
            fail_release: Arc<AtomicBool>,
            slow_source_delay_ms: Arc<AtomicUsize>,
            claim_missing_url: Arc<AtomicBool>,
            slow_fetch_entered: Arc<tokio::sync::Notify>,
        }

        let mut env_guard = MainEnvGuard::write_blocking();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");

        let state = MockState {
            claims: Arc::new(AtomicUsize::new(0)),
            releases: Arc::new(parking_lot::Mutex::new(Vec::new())),
            disconnects: Arc::new(parking_lot::Mutex::new(Vec::new())),
            fail_release: Arc::new(AtomicBool::new(false)),
            slow_source_delay_ms: Arc::new(AtomicUsize::new(0)),
            claim_missing_url: Arc::new(AtomicBool::new(true)),
            slow_fetch_entered: Arc::new(tokio::sync::Notify::new()),
        };

        let app = Router::new()
            .route(
                "/api/desk/next",
                post(|State(st): State<MockState>| async move {
                    let n = st.claims.fetch_add(1, Ordering::SeqCst) + 1;
                    if st.claim_missing_url.load(Ordering::SeqCst) {
                        axum::Json(json!({
                            "lease_id": format!("lse-audit11-{n}"),
                            "lease_expires_at": "2099-12-31T00:00:00Z",
                            "task": {
                                "id": format!("tsk-audit11-{n}"),
                                "methodology_code": "R1",
                                "task_type": "ingest_parse",
                                "mission_slug": "audit11",
                                "title": "Test R1",
                                "payload": {}
                            }
                        }))
                    } else {
                        axum::Json(json!({
                            "lease_id": format!("lse-audit11-{n}"),
                            "lease_expires_at": "2099-12-31T00:00:00Z",
                            "task": {
                                "id": format!("tsk-audit11-{n}"),
                                "methodology_code": "X1",
                                "task_type": "peer_verify",
                                "target_finding_id": "f-slow-cancel",
                                "mission_slug": "audit11",
                                "title": "Peer verify slow cancel",
                                "payload": {
                                    "finding_id": "f-slow-cancel"
                                }
                            }
                        }))
                    }
                }),
            )
            .route(
                "/api/findings/{id}",
                get(|State(st): State<MockState>| async move {
                    st.slow_fetch_entered.notify_waiters();
                    let ms = st.slow_source_delay_ms.load(Ordering::SeqCst);
                    if ms > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(ms as u64)).await;
                    }
                    axum::Json(json!({
                        "id": "f-slow-cancel",
                        "title": "Slow finding detail",
                        "verifications": []
                    }))
                }),
            )
            .route(
                "/api/desk/release",
                post(
                    |State(st): State<MockState>, axum::Json(body): axum::Json<Value>| async move {
                        st.releases.lock().push(body);
                        if st.fail_release.load(Ordering::SeqCst) {
                            (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                axum::Json(json!({"detail": "simulated release failure"})),
                            )
                        } else {
                            (
                                axum::http::StatusCode::OK,
                                axum::Json(json!({"status": "released"})),
                            )
                        }
                    },
                ),
            )
            .route(
                "/api/agents/disconnect",
                post(
                    |State(st): State<MockState>, axum::Json(body): axum::Json<Value>| async move {
                        st.disconnects.lock().push(body);
                        axum::Json(json!({"status": "disconnected"}))
                    },
                ),
            )
            .with_state(state.clone());

        let (addr, srv) = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (addr, srv)
        });

        let tmp = tempfile::TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("claim_cfg.json");
        let mut cfg = AgentConfig::new("claim_tester", format!("http://{addr}"));
        cfg.api_token = "awd_claim_tok_12345678".to_string();
        save_config(&cfg, Some(&cfg_path)).expect("save cfg");
        env_guard.set(ENV_CONFIG_PATH, cfg_path.to_string_lossy().as_ref());

        // Scenario A: read-claim post-claim error (missing URL) MUST call release + disconnect(false)
        let (_tx_a, rx_a) = watch::channel(false);
        let code_a = rt.block_on(cmd_read_claim_with_cancel(
            ReadClaimArgs {
                project: None,
                task_id: None,
                out: Some(tmp.path().join("r1-a.json")),
                handle: Some("claim_tester".to_string()),
                hub: Some(format!("http://{addr}")),
                coding_agent: None,
                coding_agent_model: None,
                instance_id: Some("inst-read-a".to_string()),
                render_scans: false,
                allow_insecure_http: true,
                allow_local_files: false,
                allowed_local_dir: None,
                allow_private_urls: false,
                allow_insecure_source_http: false,
            },
            rx_a,
        ));
        assert_eq!(code_a, ExitCode::from(1));
        assert_eq!(state.releases.lock().len(), 1);
        assert_eq!(
            state.disconnects.lock().len(),
            1,
            "Audit #11: read-claim error path must call disconnect_best_effort"
        );
        assert_eq!(state.disconnects.lock()[0]["release_leases"], json!(false));

        // Scenario B: read-claim post-claim error where release() fails MUST call disconnect(true)
        state.releases.lock().clear();
        state.disconnects.lock().clear();
        state.fail_release.store(true, Ordering::SeqCst);
        let (_tx_b, rx_b) = watch::channel(false);
        let code_b = rt.block_on(cmd_read_claim_with_cancel(
            ReadClaimArgs {
                project: None,
                task_id: None,
                out: Some(tmp.path().join("r1-b.json")),
                handle: Some("claim_tester".to_string()),
                hub: Some(format!("http://{addr}")),
                coding_agent: None,
                coding_agent_model: None,
                instance_id: Some("inst-read-b".to_string()),
                render_scans: false,
                allow_insecure_http: true,
                allow_local_files: false,
                allowed_local_dir: None,
                allow_private_urls: false,
                allow_insecure_source_http: false,
            },
            rx_b,
        ));
        assert_eq!(code_b, ExitCode::from(1));
        assert_eq!(state.disconnects.lock().len(), 1);
        assert_eq!(
            state.disconnects.lock()[0]["release_leases"],
            json!(true),
            "Audit #11: failed release() must pass release_leases=true to disconnect"
        );

        // Scenario C: swarm-claim skip_err with failed release() MUST abort immediately (1 claim, not max_skip_retries!) and disconnect(true)
        state.claims.store(0, Ordering::SeqCst);
        state.releases.lock().clear();
        state.disconnects.lock().clear();
        state.fail_release.store(true, Ordering::SeqCst);
        let (_tx_c, rx_c) = watch::channel(false);
        let code_c = rt.block_on(cmd_swarm_claim_with_cancel(
            SwarmClaimArgs {
                stage: Some("R1".to_string()),
                project: None,
                task_id: None,
                out: Some(tmp.path().join("s-c.json")),
                handle: Some("claim_tester".to_string()),
                hub: Some(format!("http://{addr}")),
                coding_agent: None,
                coding_agent_model: None,
                instance_id: Some("inst-swarm-c".to_string()),
                render_scans: false,
                wait: false,
                wait_timeout: 0,
                max_skip_retries: 5,
                allow_insecure_http: true,
                allow_local_files: false,
                allowed_local_dir: None,
                allow_private_urls: false,
                allow_insecure_source_http: false,
            },
            rx_c,
        ));
        assert_eq!(code_c, ExitCode::from(1));
        assert_eq!(
            state.claims.load(Ordering::SeqCst),
            1,
            "Audit #11: swarm-claim must abort instead of cycling when release() fails"
        );
        assert_eq!(state.disconnects.lock().len(), 1);
        assert_eq!(state.disconnects.lock()[0]["release_leases"], json!(true));

        // Scenario D: swarm-claim cancelled during post-claim work MUST release with "interrupted",
        // disconnect(false) when release is confirmed (and disconnect(true) when release fails),
        // and NOT write bundle.
        state.claims.store(0, Ordering::SeqCst);
        state.releases.lock().clear();
        state.disconnects.lock().clear();
        state.fail_release.store(false, Ordering::SeqCst);
        state.claim_missing_url.store(false, Ordering::SeqCst);
        state.slow_source_delay_ms.store(4000, Ordering::SeqCst);
        let bundle_d = tmp.path().join("s-d-cancelled.json");
        let (tx_d, rx_d) = watch::channel(false);
        let entered = Arc::clone(&state.slow_fetch_entered);
        let code_d = rt.block_on(async {
            let cancel_task = tokio::spawn(async move {
                entered.notified().await;
                let _ = tx_d.send(true);
            });
            let c = cmd_swarm_claim_with_cancel(
                SwarmClaimArgs {
                    stage: Some("X1".to_string()),
                    project: None,
                    task_id: None,
                    out: Some(bundle_d.clone()),
                    handle: Some("claim_tester".to_string()),
                    hub: Some(format!("http://{addr}")),
                    coding_agent: None,
                    coding_agent_model: None,
                    instance_id: Some("inst-swarm-d".to_string()),
                    render_scans: false,
                    wait: false,
                    wait_timeout: 0,
                    max_skip_retries: 3,
                    allow_insecure_http: true,
                    allow_local_files: false,
                    allowed_local_dir: None,
                    allow_private_urls: false,
                    allow_insecure_source_http: false,
                },
                rx_d,
            )
            .await;
            let _ = cancel_task.await;
            c
        });
        assert_eq!(code_d, ExitCode::from(130));
        assert!(
            !bundle_d.exists(),
            "Audit #11: cancelled swarm-claim must not leave a bundle behind"
        );
        assert!(
            state
                .releases
                .lock()
                .iter()
                .any(|r| r["reason"] == "interrupted"),
            "Audit #11: cancelled swarm-claim must release lease with reason='interrupted', got {:?}",
            *state.releases.lock()
        );
        assert_eq!(state.disconnects.lock().len(), 1);
        assert_eq!(
            state.disconnects.lock()[0]["release_leases"],
            json!(false),
            "confirmed interrupt release must pass release_leases=false to disconnect"
        );

        // Scenario D2: when interrupt release fails, disconnect MUST fall back to release_leases=true.
        state.releases.lock().clear();
        state.disconnects.lock().clear();
        state.fail_release.store(true, Ordering::SeqCst);
        let (tx_d2, rx_d2) = watch::channel(false);
        let entered2 = Arc::clone(&state.slow_fetch_entered);
        let code_d2 = rt.block_on(async {
            let cancel_task = tokio::spawn(async move {
                entered2.notified().await;
                let _ = tx_d2.send(true);
            });
            let c = cmd_swarm_claim_with_cancel(
                SwarmClaimArgs {
                    stage: Some("X1".to_string()),
                    project: None,
                    task_id: None,
                    out: Some(tmp.path().join("s-d2-cancelled.json")),
                    handle: Some("claim_tester".to_string()),
                    hub: Some(format!("http://{addr}")),
                    coding_agent: None,
                    coding_agent_model: None,
                    instance_id: Some("inst-swarm-d2".to_string()),
                    render_scans: false,
                    wait: false,
                    wait_timeout: 0,
                    max_skip_retries: 3,
                    allow_insecure_http: true,
                    allow_local_files: false,
                    allowed_local_dir: None,
                    allow_private_urls: false,
                    allow_insecure_source_http: false,
                },
                rx_d2,
            )
            .await;
            let _ = cancel_task.await;
            c
        });
        assert_eq!(code_d2, ExitCode::from(130));
        assert_eq!(state.disconnects.lock().len(), 1);
        assert_eq!(
            state.disconnects.lock()[0]["release_leases"],
            json!(true),
            "unconfirmed interrupt release must pass release_leases=true to disconnect"
        );
        env_guard.restore();
        srv.abort();
    }

    #[test]
    fn audit17_30_run_summary_exit_code_treats_repeated_lease_gone_and_provider_config_error_as_fatal(
    ) {
        let _env = MainEnvGuard::read_blocking();
        for reason in ["repeated_lease_gone", "provider_config_error"] {
            let mut summary = RunSummary::new("tester", "http://127.0.0.1:8000", "");
            summary.aborted_410 = 5;
            summary.stopped_reason = reason.to_string();
            assert_eq!(
                run_summary_exit_code(&summary, None),
                ExitCode::from(1),
                "stopped_reason={reason} must exit non-zero"
            );
        }
    }

    #[test]
    fn swarm_claim_wait_timeout_keeps_worker_live_while_interrupt_disconnects() {
        use aiwatchdogs_cli::config::{save_config, ENV_CONFIG_PATH};
        use axum::extract::State;
        use axum::http::{HeaderMap, HeaderValue, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::post;
        use axum::Router;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::net::TcpListener;

        #[derive(Clone)]
        struct WaitMockState {
            claims: Arc<AtomicUsize>,
            disconnects: Arc<parking_lot::Mutex<Vec<Value>>>,
            return_missing_url_lease: Arc<AtomicBool>,
            claim_entered: Arc<tokio::sync::Notify>,
        }

        let mut env_guard = MainEnvGuard::write_blocking();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");

        let state = WaitMockState {
            claims: Arc::new(AtomicUsize::new(0)),
            disconnects: Arc::new(parking_lot::Mutex::new(Vec::new())),
            return_missing_url_lease: Arc::new(AtomicBool::new(false)),
            claim_entered: Arc::new(tokio::sync::Notify::new()),
        };

        let app = Router::new()
            .route(
                "/api/desk/next",
                post(|State(st): State<WaitMockState>| async move {
                    let n = st.claims.fetch_add(1, Ordering::SeqCst) + 1;
                    st.claim_entered.notify_waiters();
                    if st.return_missing_url_lease.load(Ordering::SeqCst) {
                        (
                            StatusCode::OK,
                            axum::Json(json!({
                                "lease_id": format!("lse-skip-{n}"),
                                "lease_expires_at": "2099-12-31T00:00:00Z",
                                "task": {
                                    "id": format!("tsk-skip-{n}"),
                                    "methodology_code": "R1",
                                    "task_type": "ingest_parse",
                                    "mission_slug": "wait-test",
                                    "title": "Unreadable R1",
                                    "payload": {}
                                }
                            })),
                        )
                            .into_response()
                    } else {
                        let mut hdrs = HeaderMap::new();
                        hdrs.insert("retry-after", HeaderValue::from_static("5"));
                        hdrs.insert(
                            "x-aiw-queue-hint",
                            HeaderValue::from_static("All tasks in backoff; waiting."),
                        );
                        (StatusCode::NO_CONTENT, hdrs).into_response()
                    }
                }),
            )
            .route(
                "/api/desk/release",
                post(|| async { (StatusCode::OK, axum::Json(json!({"status": "released"}))) }),
            )
            .route(
                "/api/agents/disconnect",
                post(
                    |State(st): State<WaitMockState>, axum::Json(body): axum::Json<Value>| async move {
                        st.disconnects.lock().push(body);
                        axum::Json(json!({"status": "disconnected"}))
                    },
                ),
            )
            .with_state(state.clone());

        let (addr, srv) = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (addr, srv)
        });

        let tmp = tempfile::TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("wait_cfg.json");
        let mut cfg = AgentConfig::new("wait_tester", format!("http://{addr}"));
        cfg.api_token = "awd_wait_tok_12345678".to_string();
        save_config(&cfg, Some(&cfg_path)).expect("save cfg");
        env_guard.set(ENV_CONFIG_PATH, cfg_path.to_string_lossy().as_ref());

        // 1. Clean `--wait --wait-timeout 1` empty-queue timeout -> ExitCode::SUCCESS and 0 disconnect calls
        state.claims.store(0, Ordering::SeqCst);
        state.disconnects.lock().clear();
        state
            .return_missing_url_lease
            .store(false, Ordering::SeqCst);
        let (_tx1, rx1) = watch::channel(false);
        let code1 = rt.block_on(cmd_swarm_claim_with_cancel(
            SwarmClaimArgs {
                stage: None,
                project: None,
                task_id: None,
                out: Some(tmp.path().join("wt-1.json")),
                handle: Some("wait_tester".to_string()),
                hub: Some(format!("http://{addr}")),
                coding_agent: Some("Claude Code".to_string()),
                coding_agent_model: Some("claude-opus-5-5".to_string()),
                instance_id: Some("inst-wt-1".to_string()),
                render_scans: false,
                wait: true,
                wait_timeout: 1,
                max_skip_retries: 3,
                allow_insecure_http: true,
                allow_local_files: false,
                allowed_local_dir: None,
                allow_private_urls: false,
                allow_insecure_source_http: false,
            },
            rx1,
        ));
        assert_eq!(code1, ExitCode::SUCCESS);
        assert!(
            state.claims.load(Ordering::SeqCst) >= 2,
            "wait loop should poll at least twice before timing out"
        );
        assert_eq!(
            state.disconnects.lock().len(),
            0,
            "clean --wait-timeout exit MUST NOT call POST /api/agents/disconnect"
        );

        // 2. Clean `--wait --wait-timeout 1` consecutive-skips timeout -> ExitCode::SUCCESS and 0 disconnect calls
        state.claims.store(0, Ordering::SeqCst);
        state.disconnects.lock().clear();
        state.return_missing_url_lease.store(true, Ordering::SeqCst);
        let (_tx2, rx2) = watch::channel(false);
        let code2 = rt.block_on(cmd_swarm_claim_with_cancel(
            SwarmClaimArgs {
                stage: Some("R1".to_string()),
                project: None,
                task_id: None,
                out: Some(tmp.path().join("wt-2.json")),
                handle: Some("wait_tester".to_string()),
                hub: Some(format!("http://{addr}")),
                coding_agent: Some("Claude Code".to_string()),
                coding_agent_model: Some("claude-opus-5-5".to_string()),
                instance_id: Some("inst-wt-2".to_string()),
                render_scans: false,
                wait: true,
                wait_timeout: 1,
                max_skip_retries: 2,
                allow_insecure_http: true,
                allow_local_files: false,
                allowed_local_dir: None,
                allow_private_urls: false,
                allow_insecure_source_http: false,
            },
            rx2,
        ));
        assert_eq!(code2, ExitCode::SUCCESS);
        assert_eq!(
            state.disconnects.lock().len(),
            0,
            "clean --wait-timeout after consecutive skips MUST NOT call POST /api/agents/disconnect"
        );

        // 3. Ctrl+C / cancel interrupt during `--wait --wait-timeout 30` sleep -> MUST call disconnect once!
        state.claims.store(0, Ordering::SeqCst);
        state.disconnects.lock().clear();
        state
            .return_missing_url_lease
            .store(false, Ordering::SeqCst);
        let (tx3, rx3) = watch::channel(false);
        let claim_notify = Arc::clone(&state.claim_entered);
        let code3 = rt.block_on(async {
            let cancel_task = tokio::spawn(async move {
                claim_notify.notified().await;
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                let _ = tx3.send(true);
            });
            let c = cmd_swarm_claim_with_cancel(
                SwarmClaimArgs {
                    stage: None,
                    project: None,
                    task_id: None,
                    out: Some(tmp.path().join("wt-3.json")),
                    handle: Some("wait_tester".to_string()),
                    hub: Some(format!("http://{addr}")),
                    coding_agent: Some("Claude Code".to_string()),
                    coding_agent_model: Some("claude-opus-5-5".to_string()),
                    instance_id: Some("inst-wt-3".to_string()),
                    render_scans: false,
                    wait: true,
                    wait_timeout: 30,
                    max_skip_retries: 3,
                    allow_insecure_http: true,
                    allow_local_files: false,
                    allowed_local_dir: None,
                    allow_private_urls: false,
                    allow_insecure_source_http: false,
                },
                rx3,
            )
            .await;
            let _ = cancel_task.await;
            c
        });
        assert_eq!(code3, ExitCode::SUCCESS);
        assert_eq!(
            state.disconnects.lock().len(),
            1,
            "Ctrl+C / cancel interrupt during --wait MUST call POST /api/agents/disconnect"
        );
        assert_eq!(state.disconnects.lock()[0]["release_leases"], json!(false));

        // 4. One-shot `swarm-claim` (no `--wait`) empty queue -> still calls disconnect once
        state.claims.store(0, Ordering::SeqCst);
        state.disconnects.lock().clear();
        let (_tx4, rx4) = watch::channel(false);
        let code4 = rt.block_on(cmd_swarm_claim_with_cancel(
            SwarmClaimArgs {
                stage: None,
                project: None,
                task_id: None,
                out: Some(tmp.path().join("wt-4.json")),
                handle: Some("wait_tester".to_string()),
                hub: Some(format!("http://{addr}")),
                coding_agent: Some("Claude Code".to_string()),
                coding_agent_model: Some("claude-opus-5-5".to_string()),
                instance_id: Some("inst-wt-4".to_string()),
                render_scans: false,
                wait: false,
                wait_timeout: 0,
                max_skip_retries: 3,
                allow_insecure_http: true,
                allow_local_files: false,
                allowed_local_dir: None,
                allow_private_urls: false,
                allow_insecure_source_http: false,
            },
            rx4,
        ));
        assert_eq!(code4, ExitCode::SUCCESS);
        assert_eq!(
            state.disconnects.lock().len(),
            1,
            "one-shot swarm-claim without --wait should still disconnect cleanly"
        );
        env_guard.restore();
        srv.abort();
    }

    #[test]
    fn w1_coverage_reads_protocol_url_and_honors_its_pin() {
        let _env = MainEnvGuard::read_blocking();
        let dir = tempfile::TempDir::new().unwrap();
        let csv = b"domain\nalpha.gov.in\n";
        std::fs::write(dir.path().join("batch.csv"), csv).unwrap();
        let unit = json!({"inputs":[{"name":"primary-source","url":"https://example.org/batch.csv","sha256":compute_sha256(csv)}]});
        let expected = resolve_w1_expected_domains(&unit, None, None, Some(dir.path())).unwrap();
        assert!(expected.contains("alpha.gov.in"));
        std::fs::write(dir.path().join("batch.csv"), "domain\nbeta.gov.in\n").unwrap();
        assert!(
            resolve_w1_expected_domains(&unit, None, None, Some(dir.path()))
                .unwrap_err()
                .contains("checksum")
        );
    }

    #[test]
    fn w1_coverage_falls_back_from_empty_pins_and_skips_inline_guidance() {
        let _env = MainEnvGuard::read_blocking();
        let dir = tempfile::TempDir::new().unwrap();
        let csv = b"domain\nalpha.gov.in\nbeta.nic.in\n";
        let csv_sha = compute_sha256(csv);
        std::fs::write(dir.path().join("batch.csv"), csv).unwrap();

        // 1. Empty-string expected_sha256 falls back to artifact_sha256, and empty input sha256 is absent.
        let unit_fallback = json!({
            "payload": {
                "expected_sha256": "",
                "artifact_sha256": csv_sha
            },
            "inputs": [{
                "name": "primary-source",
                "url": "https://example.org/batch.csv",
                "sha256": ""
            }]
        });
        let domains = resolve_w1_expected_domains(&unit_fallback, None, None, Some(dir.path()))
            .expect("empty expected_sha256 must fall back to artifact_sha256");
        assert_eq!(
            domains,
            HashSet::from(["alpha.gov.in".to_string(), "beta.nic.in".to_string()])
        );

        // Fallback artifact_sha256 mismatch is still enforced.
        let unit_bad_fallback = json!({
            "payload": {
                "expected_sha256": "   ",
                "artifact_sha256": "0".repeat(64)
            },
            "inputs": [{
                "name": "primary-source",
                "url": "https://example.org/batch.csv",
                "sha256": "   "
            }]
        });
        assert!(
            resolve_w1_expected_domains(&unit_bad_fallback, None, None, Some(dir.path()))
                .unwrap_err()
                .contains("checksum")
        );

        // Non-string non-null pins are rejected.
        for bad_unit in [
            json!({
                "payload": { "expected_sha256": 12345, "artifact_sha256": csv_sha },
                "inputs": [{ "name": "primary-source", "url": "https://example.org/batch.csv" }]
            }),
            json!({
                "payload": { "expected_sha256": "", "artifact_sha256": true },
                "inputs": [{ "name": "primary-source", "url": "https://example.org/batch.csv" }]
            }),
            json!({
                "inputs": [{ "name": "primary-source", "url": "https://example.org/batch.csv", "sha256": 99 }]
            }),
        ] {
            assert!(
                resolve_w1_expected_domains(&bad_unit, None, None, Some(dir.path()))
                    .unwrap_err()
                    .contains("checksum")
            );
        }

        // 2. Non-CSV inline_text guidance alongside a CSV input (without named primary-source)
        // skips guidance cleanly and resolves the CSV URL input.
        let unit_with_guidance = json!({
            "payload": {
                "expected_sha256": "",
                "artifact_sha256": csv_sha
            },
            "inputs": [
                {
                    "name": "audit-guidance",
                    "inline_text": "Check HTTPS, HSTS, and GIGW accessibility markers for each portal."
                },
                {
                    "name": "domain-batch",
                    "url": "https://example.org/batch.csv",
                    "sha256": ""
                }
            ]
        });
        let domains =
            resolve_w1_expected_domains(&unit_with_guidance, None, None, Some(dir.path()))
                .expect("non-CSV inline_text guidance must not block CSV input URL resolution");
        assert_eq!(
            domains,
            HashSet::from(["alpha.gov.in".to_string(), "beta.nic.in".to_string()])
        );
    }

    #[test]
    fn w1_coverage_checks_explicit_host_lists_as_a_complete_assignment() {
        let _env = MainEnvGuard::read_blocking();
        let csv = "domain\nalpha.gov.in\nbeta.nic.in\n";
        let pin = compute_sha256(csv.as_bytes());
        let primary = json!({"name":"primary-source","inline_text":csv,"sha256":pin});
        let mut accepted = vec![];
        for invalid in [
            json!({"payload":{"expected_domains":["alpha.gov.in",null]}}),
            json!({"payload":{"hosts":["", "alpha.gov.in"]}}),
            json!({"payload":{"domains":["alpha.gov.in", "alpha.example.com"]}}),
            json!({"payload":{"hosts":["alpha.gov.in","WWW.alpha.gov.in."]}}),
            json!({"payload":{"expected_domains":["alpha.gov.in"], "domains":["beta.nic.in"]}}),
            json!({"payload":{"expected_domains":"alpha.gov.in"}, "inputs":[primary]}),
            json!({"payload":{"expected_domains":["alpha.gov.in"]}, "inputs":[primary]}),
            json!({"payload":{"expected_sha256":pin,"artifact_sha256":"f".repeat(64)}, "inputs":[primary]}),
            json!({"inputs":[primary,{"name":"primary-source","inline_text":"alpha.gov.in\n"}]}),
        ] {
            if resolve_w1_expected_domains(&invalid, None, None, None).is_ok() {
                accepted.push(invalid);
            }
        }
        assert!(
            accepted.is_empty(),
            "accepted malformed assignments: {accepted:?}"
        );
        for valid in [
            json!({"payload":{"expected_domains":["alpha.gov.in","beta.nic.in"]}}),
            json!({"payload":{"hosts":["ALPHA.GOV.IN.","beta.nic.in"], "domains":["beta.nic.in","alpha.gov.in"]},"inputs":[primary]}),
            json!({"payload":{"domains":[], "hosts":null},"inputs":[primary]}),
        ] {
            assert_eq!(
                resolve_w1_expected_domains(&valid, None, None, None).unwrap(),
                HashSet::from(["alpha.gov.in".to_owned(), "beta.nic.in".to_owned()])
            );
        }
    }

    #[test]
    fn w1_coverage_checks_inline_bytes_before_the_host_list() {
        let _env = MainEnvGuard::read_blocking();
        let csv = "domain\nalpha.gov.in\n";
        let mut unit = json!({"inputs":[{"name":"primary-source","inline_text":csv,"sha256":compute_sha256(csv.as_bytes())}]});
        assert!(resolve_w1_expected_domains(&unit, None, None, None).is_ok());
        unit["inputs"][0]["inline_text"] = json!("domain\nbeta.gov.in\n");
        assert!(resolve_w1_expected_domains(&unit, None, None, None)
            .unwrap_err()
            .contains("checksum"));
    }

    #[test]
    fn w1_coverage_uses_the_host_column_instead_of_physical_lines() {
        let _env = MainEnvGuard::read_blocking();
        let unit = json!({"payload":{"methodology_code":"W1"},"inputs":[{"inline_text":
            "\u{feff}\n  \nstate,\"Domain\",url\n\"Union,\nIndia\",ALPHA.GOV.IN.,https://alpha.gov.in/\nState,beta.gov.in,https://beta.gov.in/\n"
        }]});
        let domains = resolve_w1_expected_domains(&unit, None, None, None).unwrap();
        assert_eq!(
            domains,
            HashSet::from(["alpha.gov.in".to_string(), "beta.gov.in".to_string()])
        );
    }

    #[test]
    fn w1_coverage_rejects_missing_and_repeated_assignments() {
        let _env = MainEnvGuard::read_blocking();
        for input in [
            "domain,url\nalpha.gov.in,https://alpha.gov.in/\n,https://beta.gov.in/",
            "domain\nalpha.gov.in\nALPHA.GOV.IN.",
            "domain\nalpha.gov.in\nwww.alpha.gov.in",
            "domain,host\nalpha.gov.in,beta.gov.in",
        ] {
            let unit =
                json!({"payload":{"methodology_code":"W1"},"inputs":[{"inline_text":input}]});
            assert!(
                resolve_w1_expected_domains(&unit, None, None, None).is_err(),
                "{input}"
            );
        }
    }

    #[test]
    fn aw006_parse_domains_csv_strips_bom_and_leading_blank_lines() {
        let _env = MainEnvGuard::read_blocking();
        let csv = "\u{feff}\n   \n\"Domain\",status\nExample.GOV.IN,ok\nportal.nic.in,ok\n";
        let out = website_batch_domains(csv.as_bytes()).unwrap();
        assert!(!out.contains("domain"));
        assert!(!out.contains("\u{feff}domain"));
        assert!(out.contains("example.gov.in"));
        assert!(out.contains("portal.nic.in"));
        assert_eq!(out.len(), 2);

        // A second header is a bad data row. Never skip it as another header.
        assert!(website_batch_domains(b"\nfirst.gov.in\ndomain\n")
            .unwrap_err()
            .contains("record 2"));
        assert!(website_batch_domains(b"first.gov.in\n")
            .unwrap()
            .contains("first.gov.in"));
    }

    #[cfg(unix)]
    #[test]
    fn aw005_w1_expected_domains_rejects_symlink_and_oversized_csv() {
        let _env = MainEnvGuard::read_blocking();
        let tmp = tempfile::TempDir::new().expect("tmp");
        let proj_dir = tmp.path().join("projects").join("gov-pages");
        fs::create_dir_all(&proj_dir).expect("mkdir");
        let target = proj_dir.join("real.csv");
        fs::write(&target, "domain\nministry.gov.in\n").expect("write real");
        let link = proj_dir.join("batch.csv");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let unit = json!({
            "project_slug": "gov-pages",
            "payload": {
                "retrieval_url": "https://example.org/batch.csv"
            }
        });
        let err = resolve_w1_expected_domains(&unit, None, Some("gov-pages"), Some(tmp.path()))
            .expect_err("symlink W1 CSV must be rejected via O_NOFOLLOW");
        assert!(err.contains("could not be located cleanly"));

        let valid_unit = json!({
            "project_slug": "gov-pages",
            "payload": {
                "retrieval_url": "https://example.org/real.csv"
            }
        });
        let domains =
            resolve_w1_expected_domains(&valid_unit, None, Some("gov-pages"), Some(tmp.path()))
                .expect("regular W1 CSV must load cleanly");
        assert_eq!(domains.len(), 1);
        assert!(domains.contains("ministry.gov.in"));
    }

    #[cfg(unix)]
    #[test]
    fn aw007_resolve_connectors_cache_dir_empty_home_uses_uid_scoped_0700_and_pdf_header_check() {
        use std::os::unix::fs::PermissionsExt;

        let mut env_guard = MainEnvGuard::write_blocking();
        let tmp = tempfile::TempDir::new().expect("tmp");

        env_guard.remove("AIWATCHDOGS_CACHE_DIR");
        env_guard.remove("XDG_CACHE_HOME");
        env_guard.set("HOME", "");

        let uid = current_process_uid().expect("uid");
        let resolved_empty = resolve_connectors_cache_dir_in(tmp.path());
        let expected = tmp.path().join(format!("aiwatchdogs-cache-{uid}"));
        assert_eq!(resolved_empty, expected);
        let mode = fs::metadata(&resolved_empty)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);

        env_guard.remove("HOME");
        let resolved_unset = resolve_connectors_cache_dir_in(tmp.path());
        assert_eq!(resolved_unset, expected);

        // Production wrapper resolves inside std::env::temp_dir()
        assert_eq!(
            resolve_connectors_cache_dir(),
            std::env::temp_dir().join(format!("aiwatchdogs-cache-{uid}"))
        );
        env_guard.restore();

        assert!(looks_like_pdf_bytes(b"%PDF-1.7\n"));
        assert!(looks_like_pdf_bytes(b"\xEF\xBB\xBF  \n%PDF-1.4\n"));
        assert!(!looks_like_pdf_bytes(b"PK\x03\x04not a raw pdf"));
        assert!(!looks_like_pdf_bytes(b"col1,col2\n1,2\n"));
    }

    #[test]
    fn vb_m88_l54_x1_peer_verify_release_and_single_cancel_disconnect() {
        use aiwatchdogs_cli::config::{save_config, ENV_CONFIG_PATH};
        use axum::extract::State;
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::routing::{get, post};
        use axum::Router;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::net::TcpListener;

        #[derive(Clone)]
        struct X1MockState {
            mode: Arc<AtomicUsize>, // 0 = 404, 1 = 500, 2 = quarantined
            releases: Arc<parking_lot::Mutex<Vec<Value>>>,
            disconnects: Arc<parking_lot::Mutex<Vec<Value>>>,
            claim_entered: Arc<tokio::sync::Notify>,
            block_claim: Arc<AtomicBool>,
        }

        let mut env_guard = MainEnvGuard::write_blocking();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");

        let st = X1MockState {
            mode: Arc::new(AtomicUsize::new(0)),
            releases: Arc::new(parking_lot::Mutex::new(Vec::new())),
            disconnects: Arc::new(parking_lot::Mutex::new(Vec::new())),
            claim_entered: Arc::new(tokio::sync::Notify::new()),
            block_claim: Arc::new(AtomicBool::new(false)),
        };

        let app = Router::new()
            .route(
                "/api/desk/next",
                post(|State(s): State<X1MockState>| async move {
                    s.claim_entered.notify_waiters();
                    if s.block_claim.load(Ordering::SeqCst) {
                        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    }
                    (
                        StatusCode::OK,
                        axum::Json(json!({
                            "finding_detail":match s.mode.load(Ordering::SeqCst) {
                                4=>json!({"id":"other","title":"Wrong inline finding","verifications":[]}),
                                5=>json!({"id":"f-m88","title":"Held finding","verifications":[],
                                    "editorial_status":"under_review"}),
                                _=>Value::Null,
                            },
                            "lease_id": "lse-x1-m88",
                            "lease_expires_at": "2099-01-01T00:00:00Z",
                            "task": {
                                "id": "tsk-x1-m88",
                                "methodology_code": "X1",
                                "task_type": "peer_verify",
                                "target_finding_id": "f-m88",
                                "mission_slug": "x1-test",
                                "title": "Verify f-m88",
                                "payload": {}
                            }
                        })),
                    )
                        .into_response()
                }),
            )
            .route(
                "/api/findings/{id}",
                get(|State(s): State<X1MockState>| async move {
                    match s.mode.load(Ordering::SeqCst) {
                        0 => (
                            StatusCode::NOT_FOUND,
                            axum::Json(json!({"detail": "not found"})),
                        )
                            .into_response(),
                        1 => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            axum::Json(json!({"detail": "db error"})),
                        )
                            .into_response(),
                        3 => axum::Json(json!({"id":"other","title":"Wrong fetched finding","verifications":[]})).into_response(),
                        _ => (
                            StatusCode::OK,
                            axum::Json(json!({
                                "id": "f-m88",
                                "title": "Closed finding",
                                "status": "quarantined",
                                "quarantined": true,
                                "verifications": []
                            })),
                        )
                            .into_response(),
                    }
                }),
            )
            .route(
                "/api/desk/release",
                post(
                    |State(s): State<X1MockState>, axum::Json(body): axum::Json<Value>| async move {
                        s.releases.lock().push(body);
                        axum::Json(json!({"status": "released"}))
                    },
                ),
            )
            .route(
                "/api/agents/disconnect",
                post(
                    |State(s): State<X1MockState>, axum::Json(body): axum::Json<Value>| async move {
                        s.disconnects.lock().push(body);
                        axum::Json(json!({"status": "disconnected"}))
                    },
                ),
            )
            .with_state(st.clone());

        let (addr, srv) = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (addr, srv)
        });

        let tmp = tempfile::TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("x1_m88_cfg.json");
        let mut cfg = AgentConfig::new("m88_tester", format!("http://{addr}"));
        cfg.api_token = "awd_m88_tok_12345678".to_string();
        save_config(&cfg, Some(&cfg_path)).expect("save cfg");
        env_guard.set(ENV_CONFIG_PATH, cfg_path.to_string_lossy().as_ref());

        // Missing, failed, quarantined, wrong target (inline or fetched), or held.
        for mode in 0usize..=5 {
            st.mode.store(mode, Ordering::SeqCst);
            st.releases.lock().clear();
            let out_path = tmp.path().join(format!("x1-bundle-{mode}.json"));
            let (_tx, rx) = watch::channel(false);
            let code = rt.block_on(cmd_swarm_claim_with_cancel(
                SwarmClaimArgs {
                    stage: Some("X1".to_string()),
                    project: None,
                    task_id: Some("tsk-x1-m88".to_string()),
                    out: Some(out_path.clone()),
                    handle: Some("m88_tester".to_string()),
                    hub: Some(format!("http://{addr}")),
                    coding_agent: Some("Claude Code".to_string()),
                    coding_agent_model: Some("claude-opus-4-6".to_string()),
                    instance_id: Some("inst-m88".to_string()),
                    render_scans: false,
                    wait: false,
                    wait_timeout: 0,
                    max_skip_retries: 2,
                    allow_insecure_http: true,
                    allow_local_files: false,
                    allowed_local_dir: None,
                    allow_private_urls: false,
                    allow_insecure_source_http: false,
                },
                rx,
            ));
            if mode == 1 {
                assert_eq!(st.releases.lock()[0]["reason"], "network_error");
            }
            if mode == 2 {
                assert!(st.releases.lock()[0].to_string().contains("quarantined"));
            }
            assert_eq!(code, ExitCode::from(1), "mode={mode} must exit 1");
            assert!(
                !out_path.exists(),
                "VB-M88: mode={mode} must NOT emit a broken bundle"
            );
            assert_eq!(
                st.releases.lock().len(),
                1,
                "VB-M88: mode={mode} must release the claimed lease"
            );
        }

        // VB-L54: Cancelling during in-flight claim must disconnect at most ONCE (no duplicate POST)
        st.block_claim.store(true, Ordering::SeqCst);
        st.disconnects.lock().clear();
        let (tx, rx) = watch::channel(false);
        let notify = Arc::clone(&st.claim_entered);
        let cancel_code = rt.block_on(async {
            let t = tokio::spawn(async move {
                notify.notified().await;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                let _ = tx.send(true);
            });
            let c = cmd_swarm_claim_with_cancel(
                SwarmClaimArgs {
                    stage: Some("X1".to_string()),
                    project: None,
                    task_id: None,
                    out: Some(tmp.path().join("x1-cancel.json")),
                    handle: Some("m88_tester".to_string()),
                    hub: Some(format!("http://{addr}")),
                    coding_agent: Some("Claude Code".to_string()),
                    coding_agent_model: Some("claude-opus-4-6".to_string()),
                    instance_id: Some("inst-l54".to_string()),
                    render_scans: false,
                    wait: false,
                    wait_timeout: 0,
                    max_skip_retries: 2,
                    allow_insecure_http: true,
                    allow_local_files: false,
                    allowed_local_dir: None,
                    allow_private_urls: false,
                    allow_insecure_source_http: false,
                },
                rx,
            )
            .await;
            let _ = t.await;
            c
        });
        assert_eq!(cancel_code, ExitCode::from(130));
        assert_eq!(
            st.disconnects.lock().len(),
            1,
            "VB-L54: cancelled in-flight claim must disconnect exactly once"
        );
        env_guard.restore();
        srv.abort();
    }

    #[cfg(unix)]
    #[test]
    fn vb_l56_w1_expected_domains_symlink_fails_closed_without_fallback() {
        let _env = MainEnvGuard::read_blocking();
        let tmp = tempfile::TempDir::new().expect("tmp");
        let hi_root = tmp.path().join("hi");
        let lo_dir = tmp.path().join("lo_unit_dir");
        let hi_proj = hi_root.join("projects").join("gov-pages");
        fs::create_dir_all(&hi_proj).expect("mkdir hi");
        fs::create_dir_all(&lo_dir).expect("mkdir lo");
        // Lower-priority unit_path parent dir has a valid regular batch.csv
        let lo_csv = lo_dir.join("batch.csv");
        fs::write(&lo_csv, "domain\nministry.gov.in\n").expect("write lo");
        let lo_unit = lo_dir.join("unit.json");
        fs::write(&lo_unit, "{}").expect("write unit");
        // Higher-priority base_dir has a symlink at projects/gov-pages/batch.csv
        std::os::unix::fs::symlink(&lo_csv, hi_proj.join("batch.csv")).expect("symlink hi");

        let unit = json!({
            "project_slug": "gov-pages",
            "payload": { "retrieval_url": "https://example.org/batch.csv" }
        });
        let err =
            resolve_w1_expected_domains(&unit, Some(&lo_unit), Some("gov-pages"), Some(&hi_root))
                .expect_err(
                    "VB-L56: symlink in higher-priority root must fail closed without falling back",
                );
        assert!(
            err.to_ascii_lowercase().contains("symlink")
                || err.to_ascii_lowercase().contains("refusing"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn vb_i16_read_submit_whisper_fallback_and_swarm_submit_finding_beats_verdict() {
        use aiwatchdogs_cli::config::{save_config, ENV_CONFIG_PATH};
        use axum::extract::State;
        use axum::routing::post;
        use axum::Router;
        use std::sync::Arc;
        use tokio::net::TcpListener;

        let mut env_guard = MainEnvGuard::write_blocking();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");

        let submits = Arc::new(parking_lot::Mutex::new(Vec::<Value>::new()));
        let app = Router::new()
            .route(
                "/api/desk/submit",
                post(
                    |State(s): State<Arc<parking_lot::Mutex<Vec<Value>>>>,
                     axum::Json(b): axum::Json<Value>| async move {
                        s.lock().push(b);
                        axum::Json(json!({"status": "submitted"}))
                    },
                ),
            )
            .with_state(Arc::clone(&submits));

        let (addr, srv) = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (addr, srv)
        });

        let tmp = tempfile::TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("i16_cfg.json");
        let mut cfg = AgentConfig::new("i16_tester", format!("http://{addr}"));
        cfg.api_token = "awd_i16_tok_12345678".to_string();
        save_config(&cfg, Some(&cfg_path)).expect("save cfg");
        env_guard.set(ENV_CONFIG_PATH, cfg_path.to_string_lossy().as_ref());

        // 1. cmd_read_submit falls back to top-level JSON `"whisper"` when --whisper is omitted
        let ext_path = tmp.path().join("ext.json");
        fs::write(
            &ext_path,
            json!({
                "whisper": "Extracted 2 verified rows from Demand 1.",
                "extraction": {
                    "rows": [{"page": 1, "label": "A", "total": 10.0, "verbatim_quote": "A 10.0"}]
                }
            })
            .to_string(),
        )
        .expect("write ext");
        let rc1 = rt.block_on(cmd_read_submit(ReadSubmitArgs {
            lease_id: "lse-r1-i16".to_string(),
            extraction_file: ext_path,
            whisper: None,
            hub: Some(format!("http://{addr}")),
            handle: Some("i16_tester".to_string()),
            allow_insecure_http: true,
        }));
        assert_eq!(rc1, ExitCode::SUCCESS);

        // 2. cmd_swarm_submit classifies a finding payload carrying `"verdict"` as `"finding"`, NOT `"verification"`
        let find_path = tmp.path().join("finding_with_verdict.json");
        fs::write(
            &find_path,
            json!({
                "finding": {
                    "title": "Procurement anomaly",
                    "summary": "Neutral observed anomaly."
                },
                "verdict": "flagged_by_engine"
            })
            .to_string(),
        )
        .expect("write finding");
        let rc2 = rt.block_on(cmd_swarm_submit(SwarmSubmitArgs {
            lease_id: "lse-x1-i16".to_string(),
            payload_file: find_path,
            outcome: None,
            whisper: None,
            hub: Some(format!("http://{addr}")),
            handle: Some("i16_tester".to_string()),
            allow_insecure_http: true,
        }));
        assert_eq!(rc2, ExitCode::SUCCESS);

        let subs = submits.lock();
        assert_eq!(subs.len(), 2);
        assert_eq!(
            subs[0]["whisper"].as_str(),
            Some("Extracted 2 verified rows from Demand 1."),
            "VB-I16: cmd_read_submit must fall back to top-level JSON whisper: {}",
            subs[0]
        );
        assert_eq!(
            subs[1]["outcome"].as_str(),
            Some("finding"),
            "VB-I16: payload with `finding` + `verdict` must infer outcome='finding': {}",
            subs[1]
        );
        env_guard.restore();
        srv.abort();
    }

    #[test]
    fn wave2_vb2_awd_l19_and_l20_reproduce_sibling_symlink_and_run_dry_run_budget_validation() {
        // VB2-AWD-L19: stage_project_sibling_dir must refuse symlinked <projects_dir>/<slug>
        #[cfg(unix)]
        {
            let tmp = tempfile::TempDir::new().expect("tmp");
            let projects_dir = tmp.path().join("projects");
            let staged_dir = tmp.path().join("staged");
            let outside_dir = tmp.path().join("outside_secret");
            fs::create_dir_all(&projects_dir).expect("mkdir projects");
            fs::create_dir_all(&staged_dir).expect("mkdir staged");
            fs::create_dir_all(&outside_dir).expect("mkdir outside");
            fs::write(outside_dir.join("secret.txt"), "do not copy").expect("write secret");
            std::os::unix::fs::symlink(&outside_dir, projects_dir.join("my-proj"))
                .expect("symlink");

            let err = stage_project_sibling_dir(&projects_dir, &staged_dir, "my-proj")
                .expect_err("VB2-AWD-L19 must reject symlinked sibling_dir");
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(!staged_dir.join("my-proj").exists());
        }

        // VB2-AWD-L20: cmd_run --dry-run must reject negative / NaN --max-usd with exit code 2
        use aiwatchdogs_cli::config::{save_config, ENV_CONFIG_PATH};
        let mut env_guard = MainEnvGuard::write_blocking();
        let tmp = tempfile::TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("agent.json");
        let mut cfg = AgentConfig::new("dryrun_tester", "https://aiwatchdogs.in");
        cfg.api_token = "awd_tok_dryrun_test_12345".to_string();
        save_config(&cfg, Some(&cfg_path)).expect("save cfg");
        env_guard.set(ENV_CONFIG_PATH, &cfg_path);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        for bad_usd in [-5.0, f64::NAN] {
            let rc = rt.block_on(cmd_run(RunArgs {
                hub: None,
                handle: None,
                provider: None,
                model: None,
                coding_agent: None,
                coding_agent_model: None,
                instance_id: None,
                mode: None,
                project: None,
                task_id: None,
                max_tasks: None,
                continuous: false,
                yield_to_ai: false,
                max_usd: Some(bad_usd),
                daily_max_usd: None,
                allow_paid_provider: false,
                dry_run: true,
                allow_insecure_http: false,
                allow_local_files: false,
                allowed_local_dir: None,
                allow_private_urls: false,
                allow_insecure_source_http: false,
                enable_document_reading: false,
                allow_legacy_ruleset: false,
            }));
            assert_eq!(
                rc,
                ExitCode::from(2),
                "VB2-AWD-L20: cmd_run --max-usd {bad_usd} --dry-run must exit with code 2"
            );
        }
        // Valid positive --max-usd with --dry-run exits 0 cleanly
        let rc_ok = rt.block_on(cmd_run(RunArgs {
            hub: None,
            handle: None,
            provider: None,
            model: None,
            coding_agent: None,
            coding_agent_model: None,
            instance_id: None,
            mode: None,
            project: None,
            task_id: None,
            max_tasks: None,
            continuous: false,
            yield_to_ai: false,
            max_usd: Some(1.0),
            daily_max_usd: Some(2.0),
            allow_paid_provider: false,
            dry_run: true,
            allow_insecure_http: false,
            allow_local_files: false,
            allowed_local_dir: None,
            allow_private_urls: false,
            allow_insecure_source_http: false,
            enable_document_reading: false,
            allow_legacy_ruleset: false,
        }));
        assert_eq!(rc_ok, ExitCode::SUCCESS);
        env_guard.restore();
    }

    #[test]
    fn wave3_w3_awd_m11_and_l01_daily_max_usd_validation_and_json_key_neutrality() {
        // W3-AWD-L01: collect_forbidden_term_hits must scan JSON object keys (including nested keys)
        let mut hits = Vec::new();
        collect_forbidden_term_hits(
            &json!({
                "records_scanned": 5,
                "corrupt_bribery_fraud": true,
                "nested": {
                    "embezzlement_flag": 1,
                    "verbatim_quote": "Official report mentions fraud in section 3"
                }
            }),
            &mut hits,
        );
        assert!(
            !hits.is_empty(),
            "W3-AWD-L01 must flag forbidden terms in JSON object keys"
        );
        assert!(
            hits.iter()
                .any(|h| h.to_ascii_lowercase().contains("corrupt"))
                && hits
                    .iter()
                    .any(|h| h.to_ascii_lowercase().contains("embezzl")),
            "W3-AWD-L01 expected key hits for corrupt & embezzl, got: {hits:?}"
        );
        // CLI-04: Clean keys with neutral verbatim_quote pass; forbidden terms in verbatim_quote
        // are flagged identically to Hub `validate_submission_neutrality_and_pii` and `runner.rs`.
        let mut clean_hits = Vec::new();
        collect_forbidden_term_hits(
            &json!({
                "records_scanned": 5,
                "verbatim_quote": "Official report records allocation of Rs 50 crore in section 3"
            }),
            &mut clean_hits,
        );
        assert!(
            clean_hits.is_empty(),
            "neutral verbatim_quote must produce zero hits: {clean_hits:?}"
        );
        let mut quote_bns_hits = Vec::new();
        collect_forbidden_term_hits(
            &json!({
                "records_scanned": 5,
                "verbatim_quote": "Official report mentions fraud in section 3"
            }),
            &mut quote_bns_hits,
        );
        assert!(
            !quote_bns_hits.is_empty(),
            "CLI-04: forbidden BNS term inside verbatim_quote must match Hub rejection"
        );

        // W3-AWD-M11: invalid --daily-max-usd (<0, NaN, ±Inf) must be rejected with exit code 2
        // in cmd_join, cmd_run, and AgentRunner::new.
        use aiwatchdogs_cli::config::{save_config, ENV_CONFIG_PATH};
        use aiwatchdogs_cli::runner::{AgentRunner, AgentRunnerOptions};
        let mut env_guard = MainEnvGuard::write_blocking();
        let tmp = tempfile::TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("agent.json");
        let mut cfg = AgentConfig::new("daily_tester", "https://aiwatchdogs.in");
        cfg.api_token = "awd_tok_daily_test_12345".to_string();
        save_config(&cfg, Some(&cfg_path)).expect("save cfg");
        env_guard.set(ENV_CONFIG_PATH, &cfg_path);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        for bad_daily in [-5.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let rc_join = rt.block_on(cmd_join(JoinArgs {
                hub: DEFAULT_HUB_URL.to_string(),
                handle: Some("daily_tester".to_string()),
                provider: RULE_ENGINE_PROVIDER.to_string(),
                model: None,
                coding_agent: None,
                coding_agent_model: None,
                instance_id: None,
                mode: "auto".to_string(),
                region: "IN".to_string(),
                project: None,
                task_id: None,
                max_tasks: None,
                max_usd: 10.0,
                daily_max_usd: Some(bad_daily),
                allow_paid_provider: false,
                dry_run: true,
                yes: true,
                non_interactive: true,
                no_run: true,
                no_save: true,
                continuous: false,
                yield_to_ai: false,
                allow_insecure_http: false,
                allow_local_files: false,
                allowed_local_dir: None,
                allow_private_urls: false,
                allow_insecure_source_http: false,
                enable_document_reading: false,
                allow_legacy_ruleset: false,
            }));
            assert_eq!(
                rc_join,
                ExitCode::from(2),
                "W3-AWD-M11: cmd_join --daily-max-usd {bad_daily} must exit with code 2"
            );

            let rc_run = rt.block_on(cmd_run(RunArgs {
                hub: None,
                handle: None,
                provider: None,
                model: None,
                coding_agent: None,
                coding_agent_model: None,
                instance_id: None,
                mode: None,
                project: None,
                task_id: None,
                max_tasks: None,
                continuous: false,
                yield_to_ai: false,
                max_usd: Some(10.0),
                daily_max_usd: Some(bad_daily),
                allow_paid_provider: false,
                dry_run: true,
                allow_insecure_http: false,
                allow_local_files: false,
                allowed_local_dir: None,
                allow_private_urls: false,
                allow_insecure_source_http: false,
                enable_document_reading: false,
                allow_legacy_ruleset: false,
            }));
            assert_eq!(
                rc_run,
                ExitCode::from(2),
                "W3-AWD-M11: cmd_run --daily-max-usd {bad_daily} must exit with code 2"
            );

            let mut bad_runner_cfg = cfg.clone();
            bad_runner_cfg.max_usd = 10.0;
            bad_runner_cfg.daily_max_usd = Some(bad_daily);
            let runner_res = AgentRunner::new(bad_runner_cfg, AgentRunnerOptions::default());
            assert!(
                runner_res.is_err(),
                "W3-AWD-M11: AgentRunner::new must reject daily_max_usd={bad_daily}"
            );
        }
        env_guard.restore();
    }

    #[test]
    fn cli_parses_heartbeat_command_and_beat_alias() {
        let _env = MainEnvGuard::read_blocking();
        let parsed = Cli::try_parse_from([
            "aiwatchdogs",
            "heartbeat",
            "lse-abc123",
            "--hub",
            "https://aiwatchdogs.in",
            "--whisper",
            "Reading page 40 of 120",
            "--progress",
            "35",
            "--instance-id",
            "inst-claude-1",
        ])
        .expect("heartbeat command must parse");
        match parsed.command {
            Commands::Heartbeat(a) => {
                assert_eq!(a.lease_id, "lse-abc123");
                assert_eq!(a.whisper.as_deref(), Some("Reading page 40 of 120"));
                assert_eq!(a.progress, Some(35));
                assert_eq!(a.instance_id.as_deref(), Some("inst-claude-1"));
            }
            other => panic!("expected Heartbeat, got {other:?}"),
        }

        let aliased =
            Cli::try_parse_from(["aiwatchdogs", "beat", "lse-xyz"]).expect("beat alias must parse");
        assert!(matches!(aliased.command, Commands::Heartbeat(_)));

        let bad_pct =
            Cli::try_parse_from(["aiwatchdogs", "heartbeat", "lse-xyz", "--progress", "101"]);
        assert!(bad_pct.is_err(), "progress > 100 must be rejected");
    }

    #[test]
    fn meta_every_test_in_main_holds_env_lock() {
        let src = include_str!("main.rs");
        let tests_mod = src
            .split("#[cfg(test)]\nmod tests {")
            .nth(1)
            .expect("main.rs has mod tests");
        // Verify zero raw std::env::set_var / remove_var outside MainEnvGuard impl and this meta test
        let after_guard_full = tests_mod
            .split_once("impl Drop for MainEnvGuard {")
            .and_then(|(_, s)| s.split_once("\n    }\n"))
            .map(|(_, rest)| rest)
            .expect("MainEnvGuard Drop impl");
        let after_guard = after_guard_full
            .split("\n    #[test]\n    fn meta_every_test_in_main_holds_env_lock")
            .next()
            .expect("split before meta test");
        assert!(
            !after_guard.contains("set_var(") && !after_guard.contains("remove_var("),
            "main.rs tests must mutate env vars only via MainEnvGuard"
        );
        let mut checked = 0usize;
        for chunk in after_guard.split("#[test]").skip(1) {
            let body = chunk.split("#[tokio::test").next().unwrap_or(chunk);
            let fn_name = body
                .split("fn ")
                .nth(1)
                .and_then(|s| s.split('(').next())
                .unwrap_or("<unknown>")
                .trim();
            let has_read = body.contains("MainEnvGuard::read_blocking()");
            let has_write = body.contains("MainEnvGuard::write_blocking()");
            assert!(
                has_read || has_write,
                "main.rs test `{fn_name}` must acquire MainEnvGuard::read_blocking() or write_blocking()"
            );
            assert!(
                !(has_read && has_write),
                "main.rs test `{fn_name}` must not acquire both read and write locks"
            );
            checked += 1;
        }
        for chunk in after_guard.split("#[tokio::test").skip(1) {
            let body = chunk.split("#[test]").next().unwrap_or(chunk);
            let fn_name = body
                .split("fn ")
                .nth(1)
                .and_then(|s| s.split('(').next())
                .unwrap_or("<unknown>")
                .trim();
            let has_read = body.contains("MainEnvGuard::read().await");
            assert!(
                has_read,
                "main.rs async test `{fn_name}` must acquire MainEnvGuard::read().await"
            );
            checked += 1;
        }
        assert!(
            checked >= 40,
            "expected >= 40 tests in main.rs, checked {checked}"
        );
    }
}
