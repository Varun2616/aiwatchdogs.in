//! Native Rust `aiwatchdogs reconcile-votes` subcommand replacing `scripts/reconcile_unsupported_votes.py`.
//!
//! Identifies `peer_verifications` rows whose `notes` match `Unknown methodology_code` (or
//! equivalent missing-engine signatures), previews all affected votes, findings, and contributor
//! score adjustments strictly read-only in `--dry-run` mode (default, zero migrations / zero DB creation),
//! and — ONLY when invoked with `--apply --i-understand` AND `AIWATCHDOGS_ALLOW_DESTRUCTIVE=1` —
//! removes the invalid votes, deducts actual `score_events` point awards keyed by `agent_id`,
//! recomputes finding consensus using canonical `evaluate_pairwise_quorum` (applying server-confirmed
//! PII/legal gating and protecting quarantined/editorially-settled findings), and re-queues missing
//! `peer_verify` task slots where needed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use percent_encoding::percent_decode_str;
use rand::Rng;
use serde_json::{json, Value};
use thiserror::Error;

use aiwatchdogs_core::rti::generate_rti_draft;
use aiwatchdogs_core::safety::{
    contains_pii_in_value, is_production_env, lint_lead_neutrality, scan_forbidden_terms,
    MAX_VALUE_PII_DEPTH,
};
use aiwatchdogs_engines::registry::{is_supported_methodology, list_engines, ENGINE_VERSION};
use aiwatchdogs_hub::db::{
    dumps_json, is_postgres_required, loads_json, utc_now_iso, validate_postgres_url, Database,
    DbRow, DbValue,
};
use aiwatchdogs_hub::desk::{PeerReviewCapacity, REVIEW_LIMIT_NOTICE};
use aiwatchdogs_hub::quorum::{
    evaluate_pairwise_quorum, extract_participant_handle, is_unsupported_engine_note,
    meets_consensus_threshold, participant_contributor_key, ParticipantIdentity, PeerVoteInput,
    DEFAULT_REQUIRED_QUORUM,
};

pub const AUTHOR_VERIFIED_BONUS_POINTS: i64 = 20;

const VERIFIED_FINDING_STATUSES: &[&str] = &[
    "verified",
    "rti_filed",
    "corrected",
    "official_response_logged",
];
const SETTLED_FINDING_STATUSES: &[&str] = &[
    "retracted",
    "retracted_false_positive",
    "under_review",
    "quarantined",
    "cleared",
    "resolved_explained",
];
const SETTLED_EDITORIAL_STATUSES: &[&str] = &[
    "editorially_verified",
    "restored",
    "retracted",
    "quarantined",
];
const SQL_IN_CHUNK_SIZE: usize = 500;

#[derive(Debug, Error)]
pub enum ReconcileError {
    #[error("{0}")]
    InvalidArgs(String),
    #[error("{0}")]
    Guardrail(String),
    #[error("Database error: {0}")]
    Db(String),
}

#[derive(Debug, Clone)]
pub struct ReconcileOptions {
    pub db_path: Option<PathBuf>,
    pub postgres_url: Option<String>,
    pub handle_filter: Option<String>,
    pub finding_id_filter: Option<String>,
    pub apply: bool,
    pub i_understand: bool,
    pub allow_production_path: bool,
    pub require_github_verified: Option<bool>,
    /// Also detect (and in `--apply` mode, supersede + re-queue parent tasks for) stranded
    /// `peer_review` findings produced under an older engine/ruleset version (A-U3).
    pub requeue_legacy_versions: bool,
}

fn require_github_verified_quorum_with_flags(
    explicit: Option<&str>,
    is_prod_env: bool,
    require_pg_raw: &str,
    env_name: &str,
    non_loopback_pg: bool,
) -> bool {
    if let Some(raw) = explicit {
        let low = raw.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(low.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    if non_loopback_pg {
        return true;
    }
    if is_prod_env {
        return true;
    }
    let env_low = env_name.trim().to_ascii_lowercase();
    matches!(
        require_pg_raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    ) && !matches!(env_low.as_str(), "dev" | "development" | "test" | "local")
}

fn require_github_verified_quorum_for_target(pg_url: Option<&str>) -> bool {
    let explicit = std::env::var("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM").ok();
    let require_pg = std::env::var("AIWATCHDOGS_REQUIRE_POSTGRES").unwrap_or_default();
    let env_name = std::env::var("AIWATCHDOGS_ENV").unwrap_or_default();
    let non_loopback_pg = pg_url.is_some_and(is_non_loopback_postgres_url);
    require_github_verified_quorum_with_flags(
        explicit.as_deref(),
        is_production_env(),
        &require_pg,
        &env_name,
        non_loopback_pg,
    )
}

fn expand_tilde(path: &Path) -> PathBuf {
    if let Some(s) = path.to_str() {
        if s == "~" {
            if let Some(home) = dirs::home_dir() {
                return home;
            }
        } else if let Some(rest) = s.strip_prefix("~/") {
            if let Some(home) = dirs::home_dir() {
                return home.join(rest);
            }
        }
    }
    path.to_path_buf()
}

fn normalize_path_for_compare(path: &Path) -> PathBuf {
    let expanded = expand_tilde(path);
    if let Ok(canon) = std::fs::canonicalize(&expanded) {
        return canon;
    }
    if expanded.is_absolute() {
        expanded
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(expanded)
    } else {
        expanded
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return false;
    }
    let unbracketed = trimmed
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if unbracketed == "localhost" {
        return true;
    }
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn push_comma_hosts(raw: &str, out: &mut Vec<String>) -> bool {
    let mut saw_any = false;
    for piece in raw.split(',') {
        let cleaned = piece.trim();
        if cleaned.is_empty() {
            return false;
        }
        saw_any = true;
        out.push(cleaned.to_string());
    }
    saw_any
}

fn parse_libpq_conninfo(conninfo: &str) -> Option<Vec<(String, String)>> {
    let chars: Vec<char> = conninfo.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut pairs = Vec::new();
    while i < n {
        while i < n && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let key_start = i;
        while i < n && !chars[i].is_whitespace() && chars[i] != '=' {
            i += 1;
        }
        let key: String = chars[key_start..i].iter().collect();
        if key.is_empty() {
            return None;
        }
        while i < n && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= n || chars[i] != '=' {
            return None;
        }
        i += 1; // skip '='
        while i < n && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= n {
            return None;
        }
        let val = if chars[i] == '\'' {
            i += 1;
            let mut buf = String::new();
            let mut closed = false;
            while i < n {
                if chars[i] == '\\' {
                    i += 1;
                    if i >= n {
                        return None;
                    }
                    buf.push(chars[i]);
                    i += 1;
                } else if chars[i] == '\'' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    buf.push(chars[i]);
                    i += 1;
                }
            }
            if !closed {
                return None;
            }
            buf
        } else {
            let mut buf = String::new();
            while i < n && !chars[i].is_whitespace() {
                if chars[i] == '\\' {
                    i += 1;
                    if i >= n {
                        return None;
                    }
                    buf.push(chars[i]);
                    i += 1;
                } else if chars[i] == '\'' {
                    return None;
                } else {
                    buf.push(chars[i]);
                    i += 1;
                }
            }
            buf
        };
        pairs.push((key, val));
    }
    if pairs.is_empty() {
        None
    } else {
        Some(pairs)
    }
}

fn is_non_loopback_postgres_url_with_env(
    pg_url: &str,
    env_pghost: Option<&str>,
    env_pghostaddr: Option<&str>,
) -> bool {
    let trimmed = pg_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return true;
    }

    let mut explicit_hosts: Vec<String> = Vec::new();
    let mut explicit_hostaddrs: Vec<String> = Vec::new();

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
        if trimmed.chars().any(char::is_whitespace) {
            return true;
        }
        let after_scheme = if lower.starts_with("postgres://") {
            &trimmed["postgres://".len()..]
        } else {
            &trimmed["postgresql://".len()..]
        };
        let before_frag = after_scheme.split('#').next().unwrap_or("");
        let (auth_and_path, raw_query) = match before_frag.split_once('?') {
            Some((a, q)) => (a, q),
            None => (before_frag, ""),
        };
        let authority = match auth_and_path.split_once('/') {
            Some((a, _)) => a,
            None => auth_and_path,
        };
        let hostport_list = authority
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(authority);

        if !hostport_list.is_empty() {
            for entry in hostport_list.split(',') {
                let raw = entry.trim();
                if raw.is_empty() {
                    return true;
                }
                let host_raw = if raw.starts_with('[') {
                    let Some(end) = raw.find(']') else {
                        return true;
                    };
                    let rest = &raw[end + 1..];
                    if let Some(port_s) = rest.strip_prefix(':') {
                        if !port_s.is_empty() && port_s.parse::<u16>().is_err() {
                            return true;
                        }
                    } else if !rest.is_empty() {
                        return true;
                    }
                    &raw[1..end]
                } else if let Some((left, port_s)) = raw.rsplit_once(':') {
                    // Reject bare unbracketed IPv6 or malformed ports
                    if left.contains(':') {
                        return true;
                    }
                    if !port_s.is_empty() && port_s.parse::<u16>().is_err() {
                        return true;
                    }
                    left
                } else {
                    raw
                };
                let decoded = percent_decode_str(host_raw)
                    .decode_utf8_lossy()
                    .trim()
                    .to_string();
                if decoded.is_empty() {
                    return true;
                }
                explicit_hosts.push(decoded);
            }
        }

        if !raw_query.is_empty() {
            for (k, v) in url::form_urlencoded::parse(raw_query.as_bytes()) {
                let kl = k.to_ascii_lowercase();
                if kl == "service" {
                    // pg_service.conf can resolve to any arbitrary remote host
                    return true;
                } else if kl == "host" {
                    if !push_comma_hosts(&v, &mut explicit_hosts) {
                        return true;
                    }
                } else if kl == "hostaddr" && !push_comma_hosts(&v, &mut explicit_hostaddrs) {
                    return true;
                }
            }
        }
    } else if trimmed.contains("://") {
        // Non-PostgreSQL URI scheme: fail closed.
        return true;
    } else {
        // libpq key=value conninfo string
        let Some(pairs) = parse_libpq_conninfo(trimmed) else {
            return true;
        };
        for (k, v) in pairs {
            let kl = k.to_ascii_lowercase();
            if kl == "service" {
                return true;
            } else if kl == "host" {
                if !push_comma_hosts(&v, &mut explicit_hosts) {
                    return true;
                }
            } else if kl == "hostaddr" && !push_comma_hosts(&v, &mut explicit_hostaddrs) {
                return true;
            }
        }
    }

    let mut effective_hosts = Vec::new();
    effective_hosts.extend(explicit_hosts.iter().cloned());
    effective_hosts.extend(explicit_hostaddrs.iter().cloned());

    // Ambient PGHOST applies whenever authority/query/conninfo omitted host.
    if explicit_hosts.is_empty() {
        if let Some(raw_env) = env_pghost.map(str::trim).filter(|s| !s.is_empty()) {
            if !push_comma_hosts(raw_env, &mut effective_hosts) {
                return true;
            }
        }
    }
    // Ambient PGHOSTADDR can override `host` in libpq whenever `hostaddr` was not explicitly set.
    if explicit_hostaddrs.is_empty() {
        if let Some(raw_env) = env_pghostaddr.map(str::trim).filter(|s| !s.is_empty()) {
            if !push_comma_hosts(raw_env, &mut effective_hosts) {
                return true;
            }
        }
    }

    if effective_hosts.is_empty() {
        return true;
    }

    effective_hosts.iter().any(|h| !is_loopback_host(h))
}

/// Return `true` if `pg_url` targets a non-loopback PostgreSQL host (e.g. production Neon/RDS),
/// accounting for multi-host authorities, `?host=` / `?hostaddr=` query parameters, libpq
/// `key=value` conninfo strings, and ambient `PGHOST`/`PGHOSTADDR` environment variables.
/// Fails closed (`true`) when unparseable, missing any host, or referencing a libpq `service`.
pub fn is_non_loopback_postgres_url(pg_url: &str) -> bool {
    let env_pghost = std::env::var("PGHOST").ok();
    let env_pghostaddr = std::env::var("PGHOSTADDR").ok();
    is_non_loopback_postgres_url_with_env(pg_url, env_pghost.as_deref(), env_pghostaddr.as_deref())
}

/// Return `true` if `db_path` resolves to a known production or default live SQLite DB path.
pub fn is_known_production_db_path(db_path: &Path) -> bool {
    let resolved = normalize_path_for_compare(db_path);
    let prod_root = normalize_path_for_compare(Path::new("/app/data"));
    if resolved == prod_root || resolved.starts_with(&prod_root) {
        return true;
    }

    let mut known_files: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        known_files.push(normalize_path_for_compare(
            &cwd.join("data").join("aiwatchdogs.db"),
        ));
    }
    if let Some(home) = dirs::home_dir() {
        known_files.push(normalize_path_for_compare(
            &home
                .join(".local")
                .join("share")
                .join("aiwatchdogs")
                .join("aiwatchdogs.db"),
        ));
    }
    if let Ok(env_db) = std::env::var("AIWATCHDOGS_DB_PATH") {
        let trimmed = env_db.trim();
        if !trimmed.is_empty() {
            known_files.push(normalize_path_for_compare(Path::new(trimmed)));
        }
    }

    known_files.contains(&resolved)
}

fn is_editorially_settled(old_status: &str, old_editorial: &str) -> bool {
    if SETTLED_FINDING_STATUSES.contains(&old_status) {
        return true;
    }
    if SETTLED_EDITORIAL_STATUSES.contains(&old_editorial) {
        return true;
    }
    if old_editorial == "corrected"
        && (VERIFIED_FINDING_STATUSES.contains(&old_status)
            || SETTLED_FINDING_STATUSES.contains(&old_status))
    {
        return true;
    }
    false
}

fn scan_bns_value(
    val: &Value,
    prefix: &str,
    out: &mut Vec<String>,
    max_reasons: usize,
    depth: usize,
) {
    if out.len() >= max_reasons {
        return;
    }
    if depth > MAX_VALUE_PII_DEPTH {
        out.push(format!(
            "JSON nesting depth exceeds maximum allowed ({MAX_VALUE_PII_DEPTH}) in {prefix}"
        ));
        return;
    }
    match val {
        Value::String(s) => {
            for term in scan_forbidden_terms(s) {
                if out.len() >= max_reasons {
                    break;
                }
                out.push(format!("Forbidden term '{term}' in {prefix}"));
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                if out.len() >= max_reasons {
                    break;
                }
                scan_bns_value(item, &format!("{prefix}[{i}]"), out, max_reasons, depth + 1);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if out.len() >= max_reasons {
                    break;
                }
                for term in scan_forbidden_terms(k) {
                    if out.len() >= max_reasons {
                        break;
                    }
                    out.push(format!("Forbidden term '{term}' in {prefix}.{k} key"));
                }
                scan_bns_value(v, &format!("{prefix}.{k}"), out, max_reasons, depth + 1);
            }
        }
        _ => {}
    }
}

/// Server-confirmed PII/legal quarantine gate matching `DeskService._server_confirms_pii_or_legal_violation`
/// and Hub `finding_row_has_pii_or_forbidden_terms` (HD-10, CLI-02).
pub fn server_confirms_pii_or_legal_violation(frow: &DbRow) -> (bool, Vec<String>) {
    let mut reasons = Vec::new();
    let title = frow.get_str("title");
    let summary = frow.get_str("summary");
    let plain_brief = frow.get_str("plain_brief");
    let plain_detail = frow.get_str("plain_detail");
    let editorial_interp = frow.get_str("editorial_interpretation");
    let entity_name = frow.get_str("entity_name");
    let jurisdiction = frow.get_str("jurisdiction");
    let fiscal_year = frow.get_str("fiscal_year");
    let source_url = frow.get_str("source_url");
    let dataset_path = frow.get_str("dataset_path");
    let suggested_authority = frow.get_str("suggested_authority");
    let rule_triggered = frow.get_str("rule_triggered");
    let engine_version = frow.get_str("engine_version");
    let ruleset_version = frow.get_str("ruleset_version");
    let benign_val = loads_json(
        frow.get_opt_str("benign_explanations_json").as_deref(),
        json!([]),
    );
    let benign_list: Vec<String> = benign_val
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    let anomaly_metrics = loads_json(
        frow.get_opt_str("anomaly_metrics_json").as_deref(),
        json!({}),
    );
    let citations = loads_json(frow.get_opt_str("citations_json").as_deref(), json!([]));
    let source_locator = loads_json(
        frow.get_opt_str("source_locator_json").as_deref(),
        json!({}),
    );
    let provenance = loads_json(frow.get_opt_str("provenance_json").as_deref(), json!({}));
    let agent_trace = loads_json(frow.get_opt_str("agent_trace_json").as_deref(), json!({}));

    let pii_probe = json!({
        "title": title,
        "summary": summary,
        "plain_brief": plain_brief,
        "plain_detail": plain_detail,
        "editorial_interpretation": editorial_interp,
        "entity_name": entity_name,
        "jurisdiction": jurisdiction,
        "fiscal_year": fiscal_year,
        "source_url": source_url,
        "dataset_path": dataset_path,
        "suggested_authority": suggested_authority,
        "rule_triggered": rule_triggered,
        "engine_version": engine_version,
        "ruleset_version": ruleset_version,
        "benign_explanations": benign_val,
        "anomaly_metrics": anomaly_metrics,
        "citations": citations,
        "source_locator": source_locator,
        "provenance": provenance,
        "agent_trace": agent_trace,
    });
    if contains_pii_in_value(&pii_probe) {
        reasons.push("PII detected in finding payload".to_string());
    }

    let lint = lint_lead_neutrality(&title, &summary, &benign_list, None);
    if !lint.passed {
        for v in lint.violations.into_iter().take(4) {
            reasons.push(v);
        }
    } else {
        for (label, text) in [
            ("plain_brief", &plain_brief),
            ("plain_detail", &plain_detail),
            ("editorial_interpretation", &editorial_interp),
            ("entity_name", &entity_name),
            ("jurisdiction", &jurisdiction),
            ("fiscal_year", &fiscal_year),
            ("source_url", &source_url),
            ("dataset_path", &dataset_path),
            ("suggested_authority", &suggested_authority),
            ("rule_triggered", &rule_triggered),
            ("engine_version", &engine_version),
            ("ruleset_version", &ruleset_version),
        ] {
            for term in scan_forbidden_terms(text) {
                if reasons.len() < 4 {
                    reasons.push(format!("Forbidden term '{term}' in {label}"));
                }
            }
        }
        scan_bns_value(&benign_val, "benign_explanations", &mut reasons, 4, 0);
        scan_bns_value(&citations, "citations", &mut reasons, 4, 0);
        scan_bns_value(&anomaly_metrics, "anomaly_metrics", &mut reasons, 4, 0);
        scan_bns_value(&source_locator, "source_locator", &mut reasons, 4, 0);
        scan_bns_value(&provenance, "provenance", &mut reasons, 4, 0);
        scan_bns_value(&agent_trace, "agent_trace", &mut reasons, 4, 0);
    }

    (!reasons.is_empty(), reasons)
}

fn row_to_peer_vote_input(row: &DbRow) -> PeerVoteInput {
    PeerVoteInput {
        contributor_id: row.get_str("contributor_id"),
        verifier_handle: row.get_str("verifier_handle"),
        coding_agent: row.get_str("coding_agent"),
        coding_agent_model: row.get_str("coding_agent_model"),
        github_verified: row.get_bool("github_verified"),
        github_user_id: row.get_str("github_user_id"),
        registered_ip_hash: row.get_str("registered_ip_hash"),
        verdict: row.get_str("verdict"),
        checks: loads_json(row.get_opt_str("checks_json").as_deref(), json!({})),
        reproduced_metrics: loads_json(
            row.get_opt_str("reproduced_metrics_json").as_deref(),
            json!({}),
        ),
        notes: row.get_str("notes"),
    }
}

fn escape_sql_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn build_reconcile_votes_query(
    handle_filter: Option<&str>,
    finding_id_filter: Option<&str>,
) -> (String, Vec<DbValue>) {
    let clean_handle = handle_filter
        .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let clean_fid = finding_id_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut clauses = vec!["COALESCE(pv.stale, 0) = 0".to_string()];
    let mut params: Vec<DbValue> = Vec::new();
    if let Some(ref hdl) = clean_handle {
        // Match exact contributor_id, composite `handle|harness|model` contributor_id prefix,
        // or exact verifier_handle.
        let prefix_pattern = format!("{}|%", escape_sql_like(hdl));
        clauses.push(
            "(LOWER(TRIM(COALESCE(pv.contributor_id, ''))) = ? \
             OR LOWER(TRIM(COALESCE(pv.contributor_id, ''))) LIKE ? ESCAPE '\\' \
             OR LOWER(TRIM(COALESCE(pv.verifier_handle, ''))) = ?)"
                .to_string(),
        );
        params.push(DbValue::from(hdl.as_str()));
        params.push(DbValue::from(prefix_pattern));
        params.push(DbValue::from(hdl.as_str()));
    }
    if let Some(ref fid) = clean_fid {
        clauses.push("pv.finding_id = ?".to_string());
        params.push(DbValue::from(fid.as_str()));
    }

    let select_pv_sql = format!(
        "SELECT pv.id, pv.finding_id, pv.verifier_node_id, pv.contributor_id, pv.verifier_handle, \
         pv.verdict, pv.checks_json, pv.reproduced_metrics_json, pv.notes, pv.created_at \
         FROM peer_verifications pv \
         WHERE {} \
         ORDER BY pv.created_at ASC, pv.id ASC",
        clauses.join(" AND ")
    );
    (select_pv_sql, params)
}

/// Core reconciliation engine runnable directly against an open `Database` (read-only for preview, rw for apply).
pub async fn reconcile_unsupported_votes(
    db: &Database,
    apply: bool,
    handle_filter: Option<&str>,
    finding_id_filter: Option<&str>,
    require_github_verified: Option<bool>,
) -> Result<Value, ReconcileError> {
    let req_gh = require_github_verified
        .unwrap_or_else(|| require_github_verified_quorum_for_target(db.redacted_url()));
    let (select_pv_sql, params) = build_reconcile_votes_query(handle_filter, finding_id_filter);

    if apply {
        let mut tx = db
            .tx()
            .await
            .map_err(|e| ReconcileError::Db(e.to_string()))?;
        let report = run_reconcile_body(
            ReconcileConn::Tx(&mut tx),
            true,
            &select_pv_sql,
            &params,
            req_gh,
            None,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| ReconcileError::Db(e.to_string()))?;
        Ok(report)
    } else {
        let reader = db.read().await;
        run_reconcile_body(
            ReconcileConn::Read(&reader),
            false,
            &select_pv_sql,
            &params,
            req_gh,
            None,
        )
        .await
    }
}

enum ReconcileConn<'a, 'b> {
    Read(&'a aiwatchdogs_hub::db::DbRead<'b>),
    Tx(&'a mut aiwatchdogs_hub::db::DbTx<'b>),
}

impl<'a, 'b> ReconcileConn<'a, 'b> {
    async fn query_all(
        &mut self,
        sql: &str,
        params: &[DbValue],
    ) -> Result<Vec<DbRow>, ReconcileError> {
        match self {
            Self::Read(r) => r
                .query_all(sql, params)
                .await
                .map_err(|e| ReconcileError::Db(e.to_string())),
            Self::Tx(t) => t
                .query_all(sql, params)
                .await
                .map_err(|e| ReconcileError::Db(e.to_string())),
        }
    }

    async fn query_opt(
        &mut self,
        sql: &str,
        params: &[DbValue],
    ) -> Result<Option<DbRow>, ReconcileError> {
        match self {
            Self::Read(r) => r
                .query_opt(sql, params)
                .await
                .map_err(|e| ReconcileError::Db(e.to_string())),
            Self::Tx(t) => t
                .query_opt(sql, params)
                .await
                .map_err(|e| ReconcileError::Db(e.to_string())),
        }
    }

    async fn execute(&mut self, sql: &str, params: &[DbValue]) -> Result<u64, ReconcileError> {
        match self {
            Self::Read(_) => Err(ReconcileError::Db(
                "Attempted write on read-only connection".to_string(),
            )),
            Self::Tx(t) => t
                .execute(sql, params)
                .await
                .map_err(|e| ReconcileError::Db(e.to_string())),
        }
    }
}

fn is_legacy_version_finding(
    method: &str,
    found_rs: &str,
    found_ev: &str,
    current_rulesets: &HashMap<String, String>,
) -> bool {
    let method_upper = method.trim().to_ascii_uppercase();
    let Some(current_rs) = current_rulesets.get(&method_upper) else {
        return false;
    };
    let rs = found_rs.trim();
    let ev = found_ev.trim();
    let rs_mismatch = !rs.is_empty() && !rs.eq_ignore_ascii_case(current_rs);
    let ev_mismatch = !ev.is_empty() && !ev.eq_ignore_ascii_case(ENGINE_VERSION);
    rs_mismatch || ev_mismatch
}

/// Mirror Hub `DeskService::cancel_remaining_peer_verify_tasks`, `repoint_agent_instance_on_tx`,
/// and `repoint_agent_current_task`: retire open `peer_verify` tasks, clear all claim/lease/instance
/// fields, delete `lease_attributions`, and repoint `agent_instances` and `agents.current_task_id`.
async fn retire_open_peer_verify_tasks(
    conn: &mut ReconcileConn<'_, '_>,
    finding_id: &str,
    now: &str,
) -> Result<usize, ReconcileError> {
    let open_rows = conn
        .query_all(
            "SELECT id, lease_id, claimed_by_agent_id, instance_id FROM tasks \
             WHERE target_finding_id = ? AND task_type = 'peer_verify' \
               AND status IN ('queued', 'claimed')",
            &[DbValue::from(finding_id)],
        )
        .await?;
    let mut retired = 0usize;
    for r in open_rows {
        let tid = r.get_str("id");
        let lid = r
            .get_opt_str("lease_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let aid = r
            .get_opt_str("claimed_by_agent_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let iid = r
            .get_opt_str("instance_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let updated = conn
            .execute(
                "UPDATE tasks \
                 SET status = 'retired', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
                     lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, \
                     instance_id = NULL, updated_at = ? \
                 WHERE id = ?",
                &[DbValue::from(now), DbValue::from(tid.as_str())],
            )
            .await?;
        retired += updated as usize;

        if let Some(ref l) = lid {
            conn.execute(
                "DELETE FROM lease_attributions WHERE lease_id = ?",
                &[DbValue::from(l.as_str())],
            )
            .await?;
        }

        // Repoint matching `agent_instances` slots (mirroring Hub `repoint_agent_instance_on_tx`).
        let mut target_instances: Vec<(String, String)> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        if let Some(ref l) = lid {
            let inst_rows = if let Some(ref a) = aid {
                conn.query_all(
                    "SELECT instance_id, agent_id FROM agent_instances WHERE agent_id = ? AND current_lease_id = ?",
                    &[DbValue::from(a.as_str()), DbValue::from(l.as_str())],
                )
                .await?
            } else {
                conn.query_all(
                    "SELECT instance_id, agent_id FROM agent_instances WHERE current_lease_id = ?",
                    &[DbValue::from(l.as_str())],
                )
                .await?
            };
            for ir in inst_rows {
                let inst_id = ir.get_str("instance_id");
                let inst_aid = ir.get_str("agent_id");
                if !inst_id.is_empty() && seen.insert(inst_id.clone()) {
                    target_instances.push((inst_id, inst_aid));
                }
            }
        }
        if let (Some(ref inst_id), Some(ref a)) = (&iid, &aid) {
            if seen.insert(inst_id.clone()) {
                target_instances.push((inst_id.clone(), a.clone()));
            }
        }
        for (inst_id, inst_aid) in target_instances {
            let next_row = conn
                .query_opt(
                    "SELECT id, lease_id FROM tasks \
                     WHERE claimed_by_agent_id = ? AND instance_id = ? AND status = 'claimed' AND id != ? \
                       AND (lease_expires_at IS NULL OR REPLACE(lease_expires_at, '+00:00', 'Z') > ?) \
                     ORDER BY lease_started_at DESC, id DESC LIMIT 1",
                    &[
                        DbValue::from(inst_aid.as_str()),
                        DbValue::from(inst_id.as_str()),
                        DbValue::from(tid.as_str()),
                        DbValue::from(now),
                    ],
                )
                .await?;
            let next_tid = next_row.as_ref().map(|nr| nr.get_str("id"));
            let next_lid = next_row.as_ref().and_then(|nr| nr.get_opt_str("lease_id"));
            conn.execute(
                "UPDATE agent_instances \
                 SET current_task_id = ?, current_lease_id = ? \
                 WHERE instance_id = ? AND agent_id = ? AND (current_lease_id = ? OR current_task_id = ?)",
                &[
                    DbValue::from(next_tid.as_deref()),
                    DbValue::from(next_lid.as_deref()),
                    DbValue::from(inst_id.as_str()),
                    DbValue::from(inst_aid.as_str()),
                    DbValue::from(lid.as_deref().unwrap_or("")),
                    DbValue::from(tid.as_str()),
                ],
            )
            .await?;
        }

        // Repoint `agents.current_task_id` (mirroring Hub `repoint_agent_current_task`).
        if let Some(ref a) = aid {
            let next_row = conn
                .query_opt(
                    "SELECT id FROM tasks WHERE claimed_by_agent_id = ? AND status = 'claimed' AND id != ? \
                     ORDER BY lease_started_at DESC LIMIT 1",
                    &[DbValue::from(a.as_str()), DbValue::from(tid.as_str())],
                )
                .await?;
            let next_tid = next_row.map(|nr| nr.get_str("id"));
            conn.execute(
                "UPDATE agents SET current_task_id = ? WHERE id = ?",
                &[
                    DbValue::from(next_tid.as_deref()),
                    DbValue::from(a.as_str()),
                ],
            )
            .await?;
        }
    }
    Ok(retired)
}

/// Mirror Hub `DeskService::clawback_retracted_finding_points` (`submit.rs:112-249`):
/// idempotently claw back author bonus (+20 if still present), author submission credit (+10 when
/// no other live findings remain on `task_id`), and confirming `peer_verification` (+15) points
/// via compensating negative `score_events` (floored at 0).
async fn clawback_retracted_finding_points_on_conn(
    conn: &mut ReconcileConn<'_, '_>,
    finding_id: &str,
    frow: &DbRow,
    now: &str,
) -> Result<i64, ReconcileError> {
    let task_id = frow.get_str("task_id");
    let mut candidates: Vec<(Option<String>, String, &'static str, i64, String)> = Vec::new();

    // 1. Author verification bonus (+20) if still present in score_events
    for sr in conn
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

    // 2. Author submission credit (+10) only if zero other live findings remain on `task_id`
    let mut remaining_live = 0i64;
    if !task_id.trim().is_empty() {
        remaining_live = conn
            .query_opt(
                "SELECT COUNT(*) AS c FROM findings WHERE task_id = ? AND id != ? \
                 AND COALESCE(quarantined, 0) = 0 \
                 AND status NOT IN ('retracted', 'retracted_false_positive', 'quarantined', 'withdrawn')",
                &[DbValue::from(task_id.as_str()), DbValue::from(finding_id)],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
    }
    if remaining_live == 0 {
        let mut task_fids = vec![finding_id.to_string()];
        if !task_id.trim().is_empty() {
            if !task_fids.contains(&task_id) {
                task_fids.push(task_id.clone());
            }
            for fr in conn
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
            for sr in conn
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
    for sr in conn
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
        if pts <= 0 {
            continue;
        }
        let mut se_bytes = [0u8; 6];
        rand::thread_rng().fill(&mut se_bytes);
        let se_id = format!("se-{}", hex::encode(se_bytes));
        let affected = conn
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
                conn.execute(
                    "UPDATE agents SET compute_score = CASE WHEN compute_score > ? THEN compute_score - ? ELSE 0 END WHERE id = ?",
                    &[DbValue::Int(pts), DbValue::Int(pts), DbValue::from(a)],
                )
                .await?;
            } else if !ahandle.trim().is_empty() {
                conn.execute(
                    "UPDATE agents SET compute_score = CASE WHEN compute_score > ? THEN compute_score - ? ELSE 0 END WHERE LOWER(TRIM(handle)) = LOWER(TRIM(?))",
                    &[DbValue::Int(pts), DbValue::Int(pts), DbValue::from(ahandle.as_str())],
                )
                .await?;
            }
        }
    }
    Ok(total_clawed)
}

/// Mirror Hub `DeskService::auto_generate_rti_on_tx` (`submit.rs:361-460`) when reconciliation
/// newly promotes a finding to `verified`.
async fn auto_generate_rti_on_conn(
    conn: &mut ReconcileConn<'_, '_>,
    frow: &DbRow,
    new_editorial: &str,
    new_quarantined: bool,
    now: &str,
) -> Result<Option<String>, ReconcileError> {
    let fid = frow.get_str("id");
    let ed_low = new_editorial.to_ascii_lowercase();
    if matches!(
        ed_low.as_str(),
        "under_review" | "retracted" | "quarantined"
    ) || new_quarantined
    {
        return Ok(None);
    }
    if let Some(existing) = conn
        .query_opt(
            "SELECT id FROM rti_drafts WHERE finding_id = ? LIMIT 1",
            &[DbValue::from(fid.as_str())],
        )
        .await?
    {
        return Ok(Some(existing.get_str("id")));
    }

    let authority = frow.get_str("suggested_authority");
    let metrics = loads_json(
        frow.get_opt_str("anomaly_metrics_json").as_deref(),
        json!({}),
    );
    let citations = loads_json(frow.get_opt_str("citations_json").as_deref(), json!([]));
    let finding_val = json!({
        "id": fid,
        "title": frow.get_str("title"),
        "summary": frow.get_str("summary"),
        "entity_name": frow.get_str("entity_name"),
        "jurisdiction": frow.get_str("jurisdiction"),
        "fiscal_year": frow.get_str("fiscal_year"),
        "methodology_code": frow.get_str("methodology_code"),
        "monetary_exposure_inr": frow.get_f64("monetary_exposure_inr"),
        "suggested_authority": authority,
        "source_url": frow.get_str("source_url"),
        "rule_triggered": frow.get_str("rule_triggered"),
        "anomaly_metrics": metrics,
        "citations": citations,
    });

    let draft = match generate_rti_draft(
        &finding_val,
        if authority.trim().is_empty() {
            None
        } else {
            Some(authority.as_str())
        },
    ) {
        Ok(d) => d,
        Err(_) => return Ok(None),
    };

    let mut rti_bytes = [0u8; 6];
    rand::thread_rng().fill(&mut rti_bytes);
    let rti_id = format!("rti-{}", hex::encode(rti_bytes));
    conn.execute(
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

async fn run_reconcile_body(
    mut conn: ReconcileConn<'_, '_>,
    apply: bool,
    select_pv_sql: &str,
    select_pv_params: &[DbValue],
    req_gh: bool,
    skip_requeue_for_legacy: Option<&HashMap<String, String>>,
) -> Result<Value, ReconcileError> {
    let rows = conn.query_all(select_pv_sql, select_pv_params).await?;

    let mut bad_votes_count: usize = 0;
    let mut bad_ids: BTreeSet<String> = BTreeSet::new();
    let mut affected_findings: BTreeSet<String> = BTreeSet::new();
    let mut bad_votes_by_finding: HashMap<String, usize> = HashMap::new();
    let mut points_by_handle: BTreeMap<String, i64> = BTreeMap::new();
    let mut votes_by_handle: BTreeMap<String, i64> = BTreeMap::new();
    let mut points_by_agent_id: BTreeMap<String, i64> = BTreeMap::new();
    let mut votes_by_agent_id: BTreeMap<String, i64> = BTreeMap::new();
    let mut points_by_handle_fallback: BTreeMap<String, i64> = BTreeMap::new();
    let mut votes_by_handle_fallback: BTreeMap<String, i64> = BTreeMap::new();

    for r in &rows {
        let notes = r.get_str("notes");
        if !is_unsupported_engine_note(&notes) {
            continue;
        }
        let vid = r.get_str("id");
        let fid = r.get_str("finding_id");
        bad_ids.insert(vid);
        affected_findings.insert(fid.clone());
        *bad_votes_by_finding.entry(fid).or_insert(0) += 1;
        bad_votes_count += 1;
    }

    let mut finding_transitions: Vec<Value> = Vec::new();
    let mut affected_missions: BTreeSet<String> = BTreeSet::new();
    let mut affected_authors: BTreeSet<(Option<String>, String)> = BTreeSet::new();
    let mut requeued_tasks: usize = 0;
    let mut deleted_votes_count: usize = 0;
    let mut skipped_quarantined_votes_count: usize = 0;
    let now = utc_now_iso();

    for fid in &affected_findings {
        let frow_opt = conn
            .query_opt(
                "SELECT f.id, f.mission_id, f.mission_slug, f.task_id, f.methodology_code, f.title, \
                 f.summary, f.plain_brief, f.plain_detail, f.editorial_interpretation, \
                 f.entity_name, f.jurisdiction, f.fiscal_year, f.monetary_exposure_inr, f.source_url, \
                 f.dataset_path, f.suggested_authority, f.rule_triggered, f.engine_version, f.ruleset_version, \
                 f.benign_explanations_json, f.anomaly_metrics_json, f.citations_json, \
                 f.source_locator_json, f.provenance_json, f.agent_trace_json, \
                 f.status, f.editorial_status, f.quarantined, f.quarantine_reason, \
                 f.required_quorum, f.verified_at, \
                 f.submitted_by, f.submitted_by_agent_id, \
                 f.submitted_coding_agent, f.submitted_coding_agent_model, \
                 fa.github_verified AS author_gh_verified, \
                 fa.github_user_id AS author_gh_uid, \
                 fa.registered_ip_hash AS author_ip_hash \
                 FROM findings f \
                 LEFT JOIN agents fa \
                   ON fa.id = COALESCE( \
                     (SELECT a1.id FROM agents a1 \
                      WHERE TRIM(COALESCE(f.submitted_by_agent_id, '')) != '' \
                        AND a1.id = f.submitted_by_agent_id \
                      LIMIT 1), \
                     (SELECT a2.id FROM agents a2 \
                      WHERE TRIM(COALESCE(f.submitted_by, '')) != '' \
                        AND LOWER(TRIM(a2.handle)) = LOWER(TRIM(f.submitted_by)) \
                      ORDER BY a2.github_verified DESC, a2.id ASC \
                      LIMIT 1) \
                   ) \
                 WHERE f.id = ?",
                &[DbValue::from(fid.as_str())],
            )
            .await?;

        let Some(frow) = frow_opt else {
            continue;
        };

        let old_status = frow.get_str("status");
        let old_editorial = {
            let e = frow.get_str("editorial_status");
            if e.is_empty() {
                "none".to_string()
            } else {
                e
            }
        };
        let old_quarantined = frow.get_bool("quarantined");
        if old_quarantined || old_status == "quarantined" {
            skipped_quarantined_votes_count += bad_votes_by_finding.get(fid).copied().unwrap_or(0);
            finding_transitions.push(json!({
                "finding_id": fid,
                "old_status": old_status,
                "new_status": old_status,
                "skipped": "quarantined",
            }));
            continue;
        }

        let all_votes = conn
            .query_all(
                "SELECT pv.id, pv.verifier_node_id, pv.contributor_id, pv.verifier_handle, pv.verdict, pv.checks_json, \
                 pv.reproduced_metrics_json, pv.confidence, pv.coding_agent, pv.coding_agent_model, \
                 pv.notes, pv.created_at, \
                 pva.github_verified, pva.github_user_id, pva.registered_ip_hash \
                 FROM peer_verifications pv \
                 LEFT JOIN agents pva \
                   ON pva.id = COALESCE( \
                     (SELECT a1.id FROM agents a1 \
                      WHERE TRIM(COALESCE(pv.verifier_node_id, '')) != '' \
                        AND a1.id = pv.verifier_node_id \
                      LIMIT 1), \
                     (SELECT a2.id FROM agents a2 \
                      WHERE TRIM(COALESCE(pv.verifier_handle, '')) != '' \
                        AND LOWER(TRIM(a2.handle)) = LOWER(TRIM(pv.verifier_handle)) \
                      ORDER BY a2.github_verified DESC, a2.id ASC \
                      LIMIT 1) \
                   ) \
                 WHERE pv.finding_id = ? AND COALESCE(pv.stale, 0) = 0 \
                 ORDER BY pv.created_at ASC, pv.id ASC",
                &[DbValue::from(fid.as_str())],
            )
            .await?;

        let mut removed_votes: Vec<DbRow> = Vec::new();
        let mut surviving_votes: Vec<PeerVoteInput> = Vec::new();
        for v in all_votes {
            if bad_ids.contains(&v.get_str("id")) {
                removed_votes.push(v);
            } else {
                surviving_votes.push(row_to_peer_vote_input(&v));
            }
        }
        if removed_votes.is_empty() {
            continue;
        }

        let removed_ids: Vec<String> = removed_votes.iter().map(|v| v.get_str("id")).collect();

        // Compute exact score deductions from actual score_events rows keyed by agent_id,
        // chunking IN lists to stay safely below SQLite's bind-variable limit!
        let mut se_rows: Vec<DbRow> = Vec::new();
        for chunk in removed_ids.chunks(SQL_IN_CHUNK_SIZE) {
            let ph = vec!["?"; chunk.len()].join(",");
            let chunk_params: Vec<DbValue> =
                chunk.iter().map(|id| DbValue::from(id.as_str())).collect();
            let se_sql = format!(
                "SELECT se.id, se.agent_id, se.agent_handle, se.points, se.ref_id \
                 FROM score_events se \
                 WHERE se.event_type = 'peer_verification' AND se.ref_id IN ({ph})"
            );
            se_rows.extend(conn.query_all(&se_sql, &chunk_params).await?);
        }

        let vote_by_id: HashMap<String, &DbRow> =
            removed_votes.iter().map(|v| (v.get_str("id"), v)).collect();
        for se in &se_rows {
            let pts = se.get_i64("points");
            if pts <= 0 {
                continue;
            }
            let ref_id = se.get_str("ref_id");
            let ref_vote = vote_by_id.get(&ref_id).copied();
            let aid = {
                let s = se.get_str("agent_id").trim().to_string();
                if !s.is_empty() {
                    s
                } else {
                    ref_vote
                        .map(|rv| rv.get_str("verifier_node_id").trim().to_string())
                        .unwrap_or_default()
                }
            };
            let shdl = {
                let s = se.get_str("agent_handle").trim().to_ascii_lowercase();
                if !s.is_empty() {
                    s
                } else {
                    ref_vote
                        .map(|rv| {
                            extract_participant_handle(
                                &rv.get_str("verifier_handle"),
                                &rv.get_str("contributor_id"),
                            )
                            .to_ascii_lowercase()
                        })
                        .unwrap_or_default()
                }
            };
            if !aid.is_empty() {
                *points_by_agent_id.entry(aid).or_insert(0) += pts;
            } else if !shdl.is_empty() {
                *points_by_handle_fallback.entry(shdl.clone()).or_insert(0) += pts;
            }
            if !shdl.is_empty() {
                *points_by_handle.entry(shdl).or_insert(0) += pts;
            }
        }

        for v in &removed_votes {
            let vhdl = extract_participant_handle(
                &v.get_str("verifier_handle"),
                &v.get_str("contributor_id"),
            )
            .to_ascii_lowercase();
            let vaid = v.get_str("verifier_node_id").trim().to_string();
            if !vaid.is_empty() {
                *votes_by_agent_id.entry(vaid).or_insert(0) += 1;
            } else if !vhdl.is_empty() {
                *votes_by_handle_fallback.entry(vhdl.clone()).or_insert(0) += 1;
            }
            if !vhdl.is_empty() {
                *votes_by_handle.entry(vhdl).or_insert(0) += 1;
            }
        }
        deleted_votes_count += removed_votes.len();

        let required = frow
            .get_opt_i64("required_quorum")
            .map(|v| (v.max(0) as usize).max(DEFAULT_REQUIRED_QUORUM))
            .unwrap_or(DEFAULT_REQUIRED_QUORUM);

        let author_ident = ParticipantIdentity {
            source_label: "author".to_string(),
            handle: frow.get_str("submitted_by"),
            coding_agent: frow.get_str("submitted_coding_agent"),
            coding_agent_model: frow.get_str("submitted_coding_agent_model"),
            github_verified: frow.get_bool("author_gh_verified"),
            github_user_id: frow.get_str("author_gh_uid"),
            registered_ip_hash: frow.get_str("author_ip_hash"),
        };

        let qres = evaluate_pairwise_quorum(&author_ident, &surviving_votes, req_gh, None, None);

        let qc = qres.qualified_confirms;
        let dc = qres.dispute_count;
        let cons = qres.consensus;
        let settled = is_editorially_settled(&old_status, &old_editorial);
        let was_verified =
            VERIFIED_FINDING_STATUSES.contains(&old_status.as_str()) && !old_quarantined;

        let capacity = PeerReviewCapacity::from_row(
            conn.query_opt(
                PeerReviewCapacity::QUERY,
                &[DbValue::from(""), DbValue::from(fid.as_str())],
            )
            .await?,
        );
        let open_pv = capacity.open;

        let (
            new_status,
            new_editorial,
            new_quarantined,
            needed_slots,
            cancel_open_pv,
            hold_rti_notice,
        ) = if settled {
            (
                old_status.clone(),
                old_editorial.clone(),
                old_quarantined,
                0usize,
                false,
                None,
            )
        } else {
            let server_confirmed_pii_legal = if qres.has_pii_or_legal_flag {
                server_confirms_pii_or_legal_violation(&frow).0
            } else {
                false
            };

            if qres.has_pii_or_legal_flag && server_confirmed_pii_legal {
                (
                    "quarantined".to_string(),
                    "quarantined".to_string(),
                    true,
                    0usize,
                    true,
                    Some("Quarantined by peer review for PII or neutrality review."),
                )
            } else {
                let ne = if qres.has_pii_or_legal_flag && old_editorial == "none" {
                    "under_review".to_string()
                } else {
                    old_editorial.clone()
                };
                if qres.qualifies_for_auto_verification(required) {
                    let ns = if matches!(
                        old_status.as_str(),
                        "rti_filed" | "corrected" | "official_response_logged"
                    ) {
                        old_status.clone()
                    } else {
                        "verified".to_string()
                    };
                    (ns, ne, old_quarantined, 0usize, true, None)
                } else if qres.all_fp && dc >= required {
                    (
                        "retracted_false_positive".to_string(),
                        ne,
                        old_quarantined,
                        0usize,
                        true,
                        Some("Retracted as false positive by peer review."),
                    )
                } else {
                    // Align split/adjudication/dispute transitions with Hub `desk/submit.rs`.
                    let is_split = dc > 0 && qc > 0;
                    let can_reach_with_tiebreak =
                        required > 2 && dc > 0 && meets_consensus_threshold(required, dc);
                    let target_votes_for_split = required.saturating_add(dc);
                    let substantive_dispute_held =
                        qres.has_substantive_dispute && qc >= required && qres.meets_consensus;
                    let tiebreak_reachable = is_split
                        && can_reach_with_tiebreak
                        && qres.effective_votes < target_votes_for_split;
                    let keep_open_for_fp = qres.all_fp && qres.effective_votes < required;
                    let keep_open_initial_dispute =
                        qc == 0 && can_reach_with_tiebreak && qres.effective_votes < required;
                    let unreachable_dispute = dc > 0
                        && !substantive_dispute_held
                        && !tiebreak_reachable
                        && !keep_open_for_fp
                        && !keep_open_initial_dispute;

                    if substantive_dispute_held {
                        if matches!(
                            old_status.as_str(),
                            "rti_filed" | "corrected" | "official_response_logged"
                        ) {
                            (old_status.clone(), ne, old_quarantined, 0usize, true, None)
                        } else {
                            (
                                "needs_adjudication".to_string(),
                                ne,
                                old_quarantined,
                                0usize,
                                true,
                                Some(
                                    "Placed on hold: substantive peer dispute requires explicit editorial adjudication before verification or RTI drafting.",
                                ),
                            )
                        }
                    } else if tiebreak_reachable {
                        let needed_votes =
                            target_votes_for_split.saturating_sub(qres.effective_votes);
                        let deficit = needed_votes.saturating_sub(open_pv);
                        let hold = if was_verified {
                            Some("Demoted to adjudication after vote reconciliation.")
                        } else {
                            None
                        };
                        (
                            "needs_adjudication".to_string(),
                            ne,
                            old_quarantined,
                            deficit,
                            false,
                            hold,
                        )
                    } else if unreachable_dispute {
                        (
                            "disputed".to_string(),
                            ne,
                            old_quarantined,
                            0usize,
                            true,
                            Some("Disputed during independent peer review."),
                        )
                    } else {
                        let remaining_needed = required.saturating_sub(qres.effective_votes);
                        let deficit = remaining_needed.saturating_sub(open_pv);
                        let hold = if was_verified {
                            Some("Demoted to peer review after vote reconciliation.")
                        } else {
                            None
                        };
                        (
                            "peer_review".to_string(),
                            ne,
                            old_quarantined,
                            deficit,
                            false,
                            hold,
                        )
                    }
                }
            }
        };

        let mut needed_slots = needed_slots;
        if needed_slots > 0 && !settled && !new_quarantined {
            if let Some(rulesets) = skip_requeue_for_legacy {
                if matches!(new_status.as_str(), "peer_review" | "needs_adjudication")
                    && is_legacy_version_finding(
                        &frow.get_str("methodology_code"),
                        &frow.get_str("ruleset_version"),
                        &frow.get_str("engine_version"),
                        rulesets,
                    )
                {
                    // Finding #35: Skip inserting throwaway `tsk-reconcile-*` slots for findings
                    // that `requeue_legacy_versions` will immediately withdraw in this same run.
                    needed_slots = 0;
                }
            }
        }

        // Preserve settled and legacy-withdrawal decisions. Bound both
        // preview and apply by the same lifetime limit as the live desk.
        let review_limit_reached = needed_slots > 0 && capacity.exhausted();
        needed_slots = needed_slots.min(capacity.remaining);
        let (new_status, hold_rti_notice) = if review_limit_reached {
            ("needs_adjudication".to_string(), Some(REVIEW_LIMIT_NOTICE))
        } else {
            (new_status, hold_rti_notice)
        };
        let is_verified =
            VERIFIED_FINDING_STATUSES.contains(&new_status.as_str()) && !new_quarantined;
        let newly_quarantined = !settled && new_quarantined && !old_quarantined;

        finding_transitions.push(json!({
            "finding_id": fid,
            "old_status": old_status,
            "new_status": new_status,
            "editorial_status": new_editorial,
            "settled_protected": settled,
            "surviving_confirms": qc,
            "surviving_disputes": dc,
            "consensus": cons,
            "requeue_slots": needed_slots,
            "review_limit_reached": review_limit_reached,
        }));

        if apply {
            for chunk in removed_ids.chunks(SQL_IN_CHUNK_SIZE) {
                let ph = vec!["?"; chunk.len()].join(",");
                let chunk_params: Vec<DbValue> =
                    chunk.iter().map(|id| DbValue::from(id.as_str())).collect();
                conn.execute(
                    &format!("DELETE FROM peer_verifications WHERE id IN ({ph})"),
                    &chunk_params,
                )
                .await?;
                conn.execute(
                    &format!(
                        "DELETE FROM score_events WHERE event_type = 'peer_verification' AND ref_id IN ({ph})"
                    ),
                    &chunk_params,
                )
                .await?;
            }

            let existing_verified_at = frow
                .get_opt_str("verified_at")
                .filter(|s| !s.trim().is_empty());
            let new_verified_at: Option<String> = if settled {
                existing_verified_at
            } else if is_verified {
                existing_verified_at.or_else(|| Some(now.clone()))
            } else {
                None
            };
            let new_quarantine_reason = if newly_quarantined {
                "Peer flag confirmed privacy/neutrality issue".to_string()
            } else {
                frow.get_str("quarantine_reason")
            };

            conn.execute(
                "UPDATE findings \
                 SET confirm_count = ?, dispute_count = ?, verification_score = ?, \
                     status = ?, editorial_status = ?, quarantined = ?, quarantine_reason = ?, \
                     verified_at = ?, \
                     ever_published = CASE WHEN ? = 1 THEN 1 ELSE ever_published END \
                 WHERE id = ?",
                &[
                    DbValue::from(qc as i64),
                    DbValue::from(dc as i64),
                    DbValue::from(cons),
                    DbValue::from(new_status.as_str()),
                    DbValue::from(new_editorial.as_str()),
                    DbValue::from(new_quarantined),
                    DbValue::from(new_quarantine_reason.as_str()),
                    DbValue::from(new_verified_at),
                    DbValue::from(is_verified),
                    DbValue::from(fid.as_str()),
                ],
            )
            .await?;

            if cancel_open_pv {
                retire_open_peer_verify_tasks(&mut conn, fid, &now).await?;
            }

            if newly_quarantined {
                // Mirror Hub `submit.rs:2156-2179` quarantine cleanup: scrub peer_verify task titles,
                // delete whispers for the finding, and mark RTI drafts as `'quarantined'`.
                conn.execute(
                    "UPDATE tasks SET title = 'Verify lead: [Quarantined finding]' \
                     WHERE target_finding_id = ? AND task_type = 'peer_verify'",
                    &[DbValue::from(fid.as_str())],
                )
                .await?;
                conn.execute(
                    "DELETE FROM whispers WHERE finding_id = ?",
                    &[DbValue::from(fid.as_str())],
                )
                .await?;
                let q_notice = hold_rti_notice
                    .unwrap_or("Quarantined by peer review for PII or neutrality review.");
                conn.execute(
                    "UPDATE rti_drafts \
                     SET status = 'quarantined', editorial_notice = ?, \
                         version = version + 1, updated_at = ? \
                     WHERE finding_id = ? AND status != 'quarantined'",
                    &[
                        DbValue::from(q_notice),
                        DbValue::from(now.as_str()),
                        DbValue::from(fid.as_str()),
                    ],
                )
                .await?;
            } else if let Some(notice) = hold_rti_notice {
                conn.execute(
                    "UPDATE rti_drafts \
                     SET status = 'editorial_hold', editorial_notice = ?, \
                         version = version + 1, updated_at = ? \
                     WHERE finding_id = ? AND status != 'editorial_hold'",
                    &[
                        DbValue::from(notice),
                        DbValue::from(now.as_str()),
                        DbValue::from(fid.as_str()),
                    ],
                )
                .await?;
            }

            if was_verified != is_verified {
                let mid = frow.get_str("mission_id");
                if !mid.is_empty() {
                    affected_missions.insert(mid);
                }
                let author_id = frow
                    .get_opt_str("submitted_by_agent_id")
                    .filter(|s| !s.trim().is_empty());
                let author_handle = frow.get_str("submitted_by").trim().to_string();
                affected_authors.insert((author_id.clone(), author_handle.clone()));

                if was_verified && !is_verified {
                    let bonus_rows = conn
                        .query_all(
                            "SELECT agent_id, agent_handle, points FROM score_events \
                             WHERE event_type = 'finding_verified_author_bonus' AND ref_id = ?",
                            &[DbValue::from(fid.as_str())],
                        )
                        .await?;
                    if !bonus_rows.is_empty() {
                        conn.execute(
                            "DELETE FROM score_events WHERE event_type = 'finding_verified_author_bonus' AND ref_id = ?",
                            &[DbValue::from(fid.as_str())],
                        )
                        .await?;
                        for br in &bonus_rows {
                            let b_pts = br.get_i64("points");
                            if b_pts <= 0 {
                                continue;
                            }
                            let b_aid = br.get_str("agent_id");
                            let b_hdl = br.get_str("agent_handle");
                            if !b_aid.trim().is_empty() {
                                conn.execute(
                                    "UPDATE agents \
                                     SET compute_score = CASE WHEN compute_score >= ? THEN compute_score - ? ELSE 0 END \
                                     WHERE id = ?",
                                    &[DbValue::from(b_pts), DbValue::from(b_pts), DbValue::from(b_aid)],
                                )
                                .await?;
                            } else if !b_hdl.trim().is_empty() {
                                conn.execute(
                                    "UPDATE agents \
                                     SET compute_score = CASE WHEN compute_score >= ? THEN compute_score - ? ELSE 0 END \
                                     WHERE LOWER(TRIM(handle)) = LOWER(TRIM(?))",
                                    &[DbValue::from(b_pts), DbValue::from(b_pts), DbValue::from(b_hdl)],
                                )
                                .await?;
                            }
                        }
                    }
                } else if !was_verified && is_verified {
                    if !author_handle.is_empty() {
                        let mut se_bytes = [0u8; 6];
                        rand::thread_rng().fill(&mut se_bytes);
                        let se_id = format!("se-{}", hex::encode(se_bytes));
                        let inserted = conn
                            .execute(
                                "INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at) \
                                 VALUES (?, ?, ?, 'finding_verified_author_bonus', ?, ?, ?) \
                                 ON CONFLICT(agent_handle, event_type, ref_id) WHERE ref_id IS NOT NULL DO NOTHING",
                                &[
                                    DbValue::from(se_id),
                                    DbValue::from(author_id.clone()),
                                    DbValue::from(author_handle.as_str()),
                                    DbValue::from(AUTHOR_VERIFIED_BONUS_POINTS),
                                    DbValue::from(fid.as_str()),
                                    DbValue::from(now.as_str()),
                                ],
                            )
                            .await?;
                        if inserted == 1 {
                            if let Some(ref aid) = author_id {
                                conn.execute(
                                    "UPDATE agents SET compute_score = compute_score + ? WHERE id = ?",
                                    &[
                                        DbValue::from(AUTHOR_VERIFIED_BONUS_POINTS),
                                        DbValue::from(aid.as_str()),
                                    ],
                                )
                                .await?;
                            } else {
                                conn.execute(
                                    "UPDATE agents SET compute_score = compute_score + ? WHERE LOWER(TRIM(handle)) = LOWER(TRIM(?))",
                                    &[DbValue::from(AUTHOR_VERIFIED_BONUS_POINTS), DbValue::from(author_handle.as_str())],
                                )
                                .await?;
                            }
                        }
                    }
                    // Mirror Hub `submit.rs:2231-2232`: generate RTI draft on new verified promotion.
                    let _ = auto_generate_rti_on_conn(
                        &mut conn,
                        &frow,
                        &new_editorial,
                        new_quarantined,
                        &now,
                    )
                    .await?;
                }
            }

            if !settled
                && matches!(
                    new_status.as_str(),
                    "quarantined" | "retracted_false_positive"
                )
            {
                let _ =
                    clawback_retracted_finding_points_on_conn(&mut conn, fid, &frow, &now).await?;
            }

            if needed_slots > 0 {
                let sample_pv = conn
                    .query_opt(
                        "SELECT payload_json, dataset_key, financial_quantity_type, \
                                source_release_task_id, work_type, estimated_tokens, estimate_basis \
                         FROM tasks \
                         WHERE target_finding_id = ? AND task_type = 'peer_verify' \
                         ORDER BY created_at DESC LIMIT 1",
                        &[DbValue::from(fid.as_str())],
                    )
                    .await?;
                let method = frow.get_str("methodology_code");
                let target_review_type = if new_status == "needs_adjudication" {
                    "adjudication"
                } else {
                    "computational_reproduction"
                };
                let mut pv_payload_val = sample_pv
                    .as_ref()
                    .and_then(|r| r.get_opt_str("payload_json"))
                    .filter(|s| !s.trim().is_empty())
                    .map(|raw| loads_json(Some(&raw), json!({})))
                    .filter(Value::is_object)
                    .unwrap_or_else(|| json!({}));
                if let Some(obj) = pv_payload_val.as_object_mut() {
                    obj.entry("finding_id".to_string())
                        .or_insert_with(|| json!(fid));
                    obj.entry("methodology_code".to_string())
                        .or_insert_with(|| json!(method));
                    obj.insert("review_type".to_string(), json!(target_review_type));
                }
                let pv_payload_str = dumps_json(&pv_payload_val);
                let sample_dkey = sample_pv
                    .as_ref()
                    .map(|r| r.get_str("dataset_key"))
                    .unwrap_or_default();
                let sample_fqt = sample_pv
                    .as_ref()
                    .map(|r| r.get_str("financial_quantity_type"))
                    .unwrap_or_default();
                let mut sample_source_rel = sample_pv
                    .as_ref()
                    .and_then(|r| r.get_opt_str("source_release_task_id"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                if sample_source_rel.is_none() {
                    let ptid = frow.get_str("task_id");
                    if !ptid.trim().is_empty() {
                        sample_source_rel = conn
                            .query_opt(
                                "SELECT source_release_task_id FROM tasks WHERE id = ? LIMIT 1",
                                &[DbValue::from(ptid.as_str())],
                            )
                            .await?
                            .and_then(|r| r.get_opt_str("source_release_task_id"))
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                    }
                }
                let sample_work_type = sample_pv
                    .as_ref()
                    .map(|r| r.get_str("work_type"))
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "peer_verify".to_string());
                let sample_est_tokens = sample_pv
                    .as_ref()
                    .and_then(|r| r.get_opt_i64("estimated_tokens"))
                    .filter(|&v| v > 0)
                    .unwrap_or(40_000);
                let sample_est_basis = sample_pv
                    .as_ref()
                    .map(|r| r.get_str("estimate_basis"))
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| {
                        "Independent computational reproduction of finding".to_string()
                    });
                let mut excluded_set: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                let author_key = participant_contributor_key(
                    &author_ident.handle,
                    &author_ident.coding_agent,
                    &author_ident.coding_agent_model,
                );
                if !author_key.is_empty() {
                    excluded_set.insert(author_key);
                }
                for sv in &surviving_votes {
                    let h = extract_participant_handle(&sv.verifier_handle, &sv.contributor_id);
                    let k =
                        participant_contributor_key(&h, &sv.coding_agent, &sv.coding_agent_model);
                    if !k.is_empty() {
                        excluded_set.insert(k);
                    }
                }
                let mut excluded_handles: Vec<String> = excluded_set.into_iter().collect();
                excluded_handles.sort();
                let excluded_json = dumps_json(&json!(excluded_handles));
                let title_prefix: String = frow.get_str("title").chars().take(84).collect();
                let mission_id = frow.get_str("mission_id");
                let mission_slug = frow.get_str("mission_slug");

                for slot in 0..needed_slots {
                    let mut t_bytes = [0u8; 4];
                    rand::thread_rng().fill(&mut t_bytes);
                    let tid = format!("tsk-reconcile-{fid}-{}", hex::encode(t_bytes));
                    let t_title = format!(
                        "Peer Verify (reconciled {}/{needed_slots}): {title_prefix}",
                        slot + 1
                    );
                    conn.execute(
                        "INSERT INTO tasks ( \
                             id, mission_id, mission_slug, methodology_code, task_type, \
                             title, instructions, payload_json, target_finding_id, \
                             source_release_task_id, excluded_handles_json, status, \
                             dataset_key, financial_quantity_type, work_type, \
                             estimated_tokens, estimate_basis, created_at, updated_at \
                         ) VALUES (?, ?, ?, ?, 'peer_verify', ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?)",
                        &[
                            DbValue::from(tid),
                            DbValue::from(mission_id.as_str()),
                            DbValue::from(mission_slug.as_str()),
                            DbValue::from(method.as_str()),
                            DbValue::from(t_title),
                            DbValue::from("Re-queued after voiding unsupported-engine peer verification vote."),
                            DbValue::from(pv_payload_str.as_str()),
                            DbValue::from(fid.as_str()),
                            DbValue::from(sample_source_rel.as_deref()),
                            DbValue::from(excluded_json.as_str()),
                            DbValue::from(sample_dkey.as_str()),
                            DbValue::from(sample_fqt.as_str()),
                            DbValue::from(sample_work_type.as_str()),
                            DbValue::Int(sample_est_tokens),
                            DbValue::from(sample_est_basis.as_str()),
                            DbValue::from(now.as_str()),
                            DbValue::from(now.as_str()),
                        ],
                    )
                    .await?;
                    requeued_tasks += 1;
                }
            }
        } else {
            requeued_tasks += needed_slots;
        }
    }

    if apply {
        let mut all_agent_ids: BTreeSet<String> = BTreeSet::new();
        for k in votes_by_agent_id.keys() {
            all_agent_ids.insert(k.clone());
        }
        for k in points_by_agent_id.keys() {
            all_agent_ids.insert(k.clone());
        }
        for aid in all_agent_ids {
            let vcount = votes_by_agent_id.get(&aid).copied().unwrap_or(0);
            let pts = points_by_agent_id.get(&aid).copied().unwrap_or(0);
            conn.execute(
                "UPDATE agents \
                 SET compute_score = CASE WHEN compute_score >= ? THEN compute_score - ? ELSE 0 END, \
                     verifications_done = CASE WHEN verifications_done >= ? THEN verifications_done - ? ELSE 0 END, \
                     tasks_completed = CASE WHEN tasks_completed >= ? THEN tasks_completed - ? ELSE 0 END \
                 WHERE id = ?",
                &[
                    DbValue::from(pts),
                    DbValue::from(pts),
                    DbValue::from(vcount),
                    DbValue::from(vcount),
                    DbValue::from(vcount),
                    DbValue::from(vcount),
                    DbValue::from(aid),
                ],
            )
            .await?;
        }

        let mut all_fallback_handles: BTreeSet<String> = BTreeSet::new();
        for k in votes_by_handle_fallback.keys() {
            all_fallback_handles.insert(k.clone());
        }
        for k in points_by_handle_fallback.keys() {
            all_fallback_handles.insert(k.clone());
        }
        for hdl in all_fallback_handles {
            let vcount = votes_by_handle_fallback.get(&hdl).copied().unwrap_or(0);
            let pts = points_by_handle_fallback.get(&hdl).copied().unwrap_or(0);
            conn.execute(
                "UPDATE agents \
                 SET compute_score = CASE WHEN compute_score >= ? THEN compute_score - ? ELSE 0 END, \
                     verifications_done = CASE WHEN verifications_done >= ? THEN verifications_done - ? ELSE 0 END, \
                     tasks_completed = CASE WHEN tasks_completed >= ? THEN tasks_completed - ? ELSE 0 END \
                 WHERE LOWER(TRIM(handle)) = ?",
                &[
                    DbValue::from(pts),
                    DbValue::from(pts),
                    DbValue::from(vcount),
                    DbValue::from(vcount),
                    DbValue::from(vcount),
                    DbValue::from(vcount),
                    DbValue::from(hdl),
                ],
            )
            .await?;
        }

        for mid in &affected_missions {
            let cnt = conn
                .query_opt(
                    "SELECT COUNT(*) AS c FROM findings \
                     WHERE mission_id = ? AND status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged') AND COALESCE(quarantined, 0) = 0",
                    &[DbValue::from(mid.as_str())],
                )
                .await?
                .map(|r| r.get_i64("c"))
                .unwrap_or(0);
            conn.execute(
                "UPDATE missions SET verified_findings_count = ? WHERE id = ?",
                &[DbValue::from(cnt), DbValue::from(mid.as_str())],
            )
            .await?;
        }

        for (author_id, author_handle) in &affected_authors {
            if let Some(ref aid) = author_id {
                let cnt = conn
                    .query_opt(
                        "SELECT COUNT(*) AS c FROM findings \
                         WHERE (submitted_by_agent_id = ? OR (submitted_by_agent_id IS NULL AND LOWER(TRIM(submitted_by)) = LOWER(TRIM(?)))) \
                           AND status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged') AND COALESCE(quarantined, 0) = 0",
                        &[DbValue::from(aid.as_str()), DbValue::from(author_handle.as_str())],
                    )
                    .await?
                    .map(|r| r.get_i64("c"))
                    .unwrap_or(0);
                conn.execute(
                    "UPDATE agents SET findings_verified = ? WHERE id = ?",
                    &[DbValue::from(cnt), DbValue::from(aid.as_str())],
                )
                .await?;
            } else if !author_handle.is_empty() {
                let cnt = conn
                    .query_opt(
                        "SELECT COUNT(*) AS c FROM findings \
                         WHERE LOWER(TRIM(submitted_by)) = LOWER(TRIM(?)) \
                           AND status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged') AND COALESCE(quarantined, 0) = 0",
                        &[DbValue::from(author_handle.as_str())],
                    )
                    .await?
                    .map(|r| r.get_i64("c"))
                    .unwrap_or(0);
                conn.execute(
                    "UPDATE agents SET findings_verified = ? WHERE LOWER(TRIM(handle)) = LOWER(TRIM(?))",
                    &[DbValue::from(cnt), DbValue::from(author_handle.as_str())],
                )
                .await?;
            }
        }
    }

    Ok(json!({
        "mode": if apply { "apply" } else { "dry_run" },
        "bad_votes_count": bad_votes_count,
        "deleted_votes_count": deleted_votes_count,
        "skipped_quarantined_votes_count": skipped_quarantined_votes_count,
        "require_github_verified": req_gh,
        "affected_findings_count": affected_findings.len(),
        "requeued_peer_verify_tasks": requeued_tasks,
        "points_adjustment_by_handle": points_by_handle,
        "points_adjustment_by_agent_id": points_by_agent_id,
        "votes_removed_by_handle": votes_by_handle,
        "finding_transitions": finding_transitions,
    }))
}

async fn fetch_legacy_version_rows(
    conn: &mut ReconcileConn<'_, '_>,
    finding_id_filter: Option<&str>,
    extra_virtual_ids: &[String],
) -> Result<Vec<DbRow>, ReconcileError> {
    let clean_fid = finding_id_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if let Some(ref fid) = clean_fid {
        let sql = if extra_virtual_ids.iter().any(|x| x == fid) {
            "SELECT id, task_id, methodology_code, engine_version, ruleset_version, \
                    status, editorial_status, quarantined, created_at \
             FROM findings \
             WHERE id = ? \
             ORDER BY created_at ASC, id ASC"
        } else {
            "SELECT id, task_id, methodology_code, engine_version, ruleset_version, \
                    status, editorial_status, quarantined, created_at \
             FROM findings \
             WHERE status IN ('peer_review', 'needs_adjudication') AND COALESCE(quarantined, 0) = 0 AND id = ? \
             ORDER BY created_at ASC, id ASC"
        };
        return conn.query_all(sql, &[DbValue::from(fid.as_str())]).await;
    }

    let mut rows = conn
        .query_all(
            "SELECT id, task_id, methodology_code, engine_version, ruleset_version, \
                    status, editorial_status, quarantined, created_at \
             FROM findings \
             WHERE status IN ('peer_review', 'needs_adjudication') AND COALESCE(quarantined, 0) = 0 \
             ORDER BY created_at ASC, id ASC",
            &[],
        )
        .await?;

    if !extra_virtual_ids.is_empty() {
        let mut seen: BTreeSet<String> = rows.iter().map(|r| r.get_str("id")).collect();
        let missing: Vec<&str> = extra_virtual_ids
            .iter()
            .map(String::as_str)
            .filter(|id| !seen.contains(*id))
            .collect();
        for chunk in missing.chunks(SQL_IN_CHUNK_SIZE) {
            let ph = vec!["?"; chunk.len()].join(", ");
            let params: Vec<DbValue> = chunk.iter().map(|id| DbValue::from(*id)).collect();
            let extra_rows = conn
                .query_all(
                    &format!(
                        "SELECT id, task_id, methodology_code, engine_version, ruleset_version, \
                                status, editorial_status, quarantined, created_at \
                         FROM findings \
                         WHERE id IN ({ph}) \
                         ORDER BY created_at ASC, id ASC"
                    ),
                    &params,
                )
                .await?;
            for r in extra_rows {
                if seen.insert(r.get_str("id")) {
                    rows.push(r);
                }
            }
        }
        rows.sort_by(|a, b| {
            a.get_str("created_at")
                .cmp(&b.get_str("created_at"))
                .then_with(|| a.get_str("id").cmp(&b.get_str("id")))
        });
    }

    Ok(rows)
}

fn current_engine_rulesets_map() -> HashMap<String, String> {
    list_engines()
        .into_iter()
        .filter(|e| is_supported_methodology(&e.code))
        .map(|e| (e.code.to_ascii_uppercase(), e.ruleset_version))
        .collect()
}

fn extract_virtual_status_overrides(
    vote_report: &Value,
) -> HashMap<String, (String, String, bool)> {
    let mut map = HashMap::new();
    if let Some(arr) = vote_report
        .get("finding_transitions")
        .and_then(Value::as_array)
    {
        for item in arr {
            let Some(fid) = item.get("finding_id").and_then(Value::as_str) else {
                continue;
            };
            let ns = item
                .get("new_status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let ne = item
                .get("editorial_status")
                .and_then(Value::as_str)
                .unwrap_or("none")
                .to_string();
            let quar = ns == "quarantined" || ne == "quarantined";
            if !ns.is_empty() {
                map.insert(fid.to_string(), (ns, ne, quar));
            }
        }
    }
    map
}

/// Detect (and in `apply = true` mode, migrate) unverified `peer_review` findings stranded
/// by an engine or ruleset version bump (A-U3):
/// - Cancels their stranded `queued`/`claimed` `peer_verify` tasks.
/// - Marks the unverified pre-bump finding as `withdrawn` (protecting quarantined or settled rows).
/// - Re-queues the parent `anomaly_scan` task so current-version agents can re-audit freshly.
pub async fn reconcile_legacy_version_findings(
    db: &Database,
    apply: bool,
    finding_id_filter: Option<&str>,
) -> Result<Value, ReconcileError> {
    let current_rulesets = current_engine_rulesets_map();

    if apply {
        let mut tx = db
            .tx()
            .await
            .map_err(|e| ReconcileError::Db(e.to_string()))?;
        let report = run_legacy_version_reconcile_body(
            ReconcileConn::Tx(&mut tx),
            true,
            finding_id_filter,
            &[],
            &current_rulesets,
            None,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| ReconcileError::Db(e.to_string()))?;
        Ok(report)
    } else {
        let reader = db.read().await;
        run_legacy_version_reconcile_body(
            ReconcileConn::Read(&reader),
            false,
            finding_id_filter,
            &[],
            &current_rulesets,
            None,
        )
        .await
    }
}

async fn run_legacy_version_reconcile_body(
    mut conn: ReconcileConn<'_, '_>,
    apply: bool,
    finding_id_filter: Option<&str>,
    extra_virtual_ids: &[String],
    current_rulesets: &HashMap<String, String>,
    virtual_overrides: Option<&HashMap<String, (String, String, bool)>>,
) -> Result<Value, ReconcileError> {
    let rows = fetch_legacy_version_rows(&mut conn, finding_id_filter, extra_virtual_ids).await?;
    let now = utc_now_iso();

    struct LegacyCandidate {
        fid: String,
        method: String,
        found_rs: String,
        current_rs: String,
        found_ev: String,
        parent_tid: Option<String>,
    }

    let mut candidates: Vec<LegacyCandidate> = Vec::new();
    let mut to_withdraw_ids: BTreeSet<String> = BTreeSet::new();

    for row in &rows {
        let fid_peek = row.get_str("id");
        let (status, editorial, quarantined) =
            if let Some((vs, ve, vq)) = virtual_overrides.and_then(|m| m.get(&fid_peek)) {
                (vs.clone(), ve.clone(), *vq)
            } else {
                let s = row.get_str("status");
                let e = row.get_str("editorial_status");
                (
                    s,
                    if e.is_empty() { "none".to_string() } else { e },
                    row.get_bool("quarantined"),
                )
            };
        if !matches!(status.as_str(), "peer_review" | "needs_adjudication")
            || quarantined
            || is_editorially_settled(&status, &editorial)
        {
            continue;
        }
        let method = row.get_str("methodology_code").trim().to_ascii_uppercase();
        let Some(current_rs) = current_rulesets.get(&method) else {
            continue;
        };
        let found_rs = row.get_str("ruleset_version").trim().to_string();
        let found_ev = row.get_str("engine_version").trim().to_string();
        if !is_legacy_version_finding(&method, &found_rs, &found_ev, current_rulesets) {
            continue;
        }

        let parent_tid = row
            .get_opt_str("task_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        to_withdraw_ids.insert(fid_peek.clone());
        candidates.push(LegacyCandidate {
            fid: fid_peek,
            method,
            found_rs,
            current_rs: current_rs.clone(),
            found_ev,
            parent_tid,
        });
    }

    let mut stranded_findings: Vec<Value> = Vec::new();
    let mut cancelled_peer_verify_tasks: usize = 0;
    let mut requeued_parent_tasks: usize = 0;
    let mut mission_completed_decrements: usize = 0;
    let mut agent_tasks_decrements: usize = 0;
    let mut requeued_parent_ids: BTreeSet<String> = BTreeSet::new();
    let mut checked_parent_has_live_siblings: HashMap<String, bool> = HashMap::new();

    for cand in candidates {
        let LegacyCandidate {
            fid,
            method,
            found_rs,
            current_rs,
            found_ev,
            parent_tid,
        } = cand;

        let open_pv = conn
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks \
                 WHERE target_finding_id = ? AND task_type = 'peer_verify' \
                   AND status IN ('queued', 'claimed')",
                &[DbValue::from(fid.as_str())],
            )
            .await?
            .map(|r| r.get_i64("c").max(0) as usize)
            .unwrap_or(0);

        let parent_meta: Option<(String, Option<String>, Option<String>)> =
            if let Some(ref ptid) = parent_tid {
                if requeued_parent_ids.contains(ptid) {
                    None
                } else {
                    // Finding #16: Only re-queue `parent_tid` when zero non-withdrawn sibling
                    // findings remain for `task_id` (accounting for all findings withdrawn in this run).
                    let has_live_sibling =
                        if let Some(&cached) = checked_parent_has_live_siblings.get(ptid) {
                            cached
                        } else {
                            let sib_rows = conn
                                .query_all(
                                    "SELECT id, status FROM findings WHERE task_id = ?",
                                    &[DbValue::from(ptid.as_str())],
                                )
                                .await?;
                            let any_remaining = sib_rows.iter().any(|sr| {
                                let sid = sr.get_str("id");
                                if to_withdraw_ids.contains(&sid) {
                                    return false;
                                }
                                let eff_status = virtual_overrides
                                    .and_then(|m| m.get(&sid))
                                    .map(|(vs, _, _)| vs.as_str())
                                    .unwrap_or("");
                                let status_str = if !eff_status.is_empty() {
                                    eff_status.to_string()
                                } else {
                                    sr.get_str("status")
                                };
                                status_str.trim() != "withdrawn"
                            });
                            checked_parent_has_live_siblings.insert(ptid.clone(), any_remaining);
                            any_remaining
                        };

                    if has_live_sibling {
                        None
                    } else {
                        conn.query_opt(
                            "SELECT status, mission_id, claimed_by_agent_id, claimed_by_handle \
                             FROM tasks WHERE id = ? AND task_type = 'anomaly_scan'",
                            &[DbValue::from(ptid.as_str())],
                        )
                        .await?
                        .filter(|r| r.get_str("status") == "completed")
                        .map(|r| {
                            let mid = r.get_str("mission_id").trim().to_string();
                            let aid = r
                                .get_opt_str("claimed_by_agent_id")
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty());
                            let hdl = r
                                .get_opt_str("claimed_by_handle")
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty());
                            (mid, aid, hdl)
                        })
                    }
                }
            } else {
                None
            };
        let parent_requeueable = parent_meta.is_some();

        if apply {
            let retired = retire_open_peer_verify_tasks(&mut conn, &fid, &now).await?;
            cancelled_peer_verify_tasks += retired;

            conn.execute(
                "UPDATE findings SET status = 'withdrawn' WHERE id = ? AND status IN ('peer_review', 'needs_adjudication')",
                &[DbValue::from(fid.as_str())],
            )
            .await?;

            if let Some((parent_mid, prior_aid, prior_hdl)) = parent_meta {
                if let Some(ref ptid) = parent_tid {
                    let updated = conn
                        .execute(
                            "UPDATE tasks \
                             SET status = 'queued', \
                                 claimed_by_agent_id = NULL, \
                                 claimed_by_handle = NULL, \
                                 lease_id = NULL, \
                                 lease_started_at = NULL, \
                                 lease_expires_at = NULL, \
                                 instance_id = NULL, \
                                 available_at = NULL, \
                                 excluded_handles_json = '[]', \
                                 handle_cooldowns_json = '{}', \
                                 permanent_fail_handles_json = '[]', \
                                 retry_count = 0, \
                                 attempt_count = 0, \
                                 progress_pct = 0, \
                                 output_json = NULL, \
                                 settlement_idempotency_key = NULL, \
                                 settlement_response_json = NULL, \
                                 claim_request_id = NULL, \
                                 monetary_audited_inr = 0.0, \
                                 usage_json = '', \
                                 reported_tokens = NULL, \
                                 completed_coding_agent = '', \
                                 completed_coding_agent_model = '', \
                                 last_release_note = '', \
                                 pending_sync_json = NULL, \
                                 completed_at = NULL, \
                                 updated_at = ? \
                             WHERE id = ? AND task_type = 'anomaly_scan' AND status = 'completed'",
                            &[DbValue::from(now.as_str()), DbValue::from(ptid.as_str())],
                        )
                        .await?;
                    if updated > 0 {
                        requeued_parent_ids.insert(ptid.clone());
                        requeued_parent_tasks += 1;
                        if !parent_mid.is_empty() {
                            let m_upd = conn
                                .execute(
                                    "UPDATE missions \
                                     SET completed_tasks = CASE WHEN completed_tasks >= 1 THEN completed_tasks - 1 ELSE 0 END \
                                     WHERE id = ?",
                                    &[DbValue::from(parent_mid.as_str())],
                                )
                                .await?;
                            if m_upd > 0 {
                                mission_completed_decrements += 1;
                            }
                        }
                        if let Some(ref aid) = prior_aid {
                            let a_upd = conn
                                .execute(
                                    "UPDATE agents \
                                     SET tasks_completed = CASE WHEN tasks_completed >= 1 THEN tasks_completed - 1 ELSE 0 END \
                                     WHERE id = ?",
                                    &[DbValue::from(aid.as_str())],
                                )
                                .await?;
                            if a_upd > 0 {
                                agent_tasks_decrements += 1;
                            }
                        } else if let Some(ref hdl) = prior_hdl {
                            let a_upd = conn
                                .execute(
                                    "UPDATE agents \
                                     SET tasks_completed = CASE WHEN tasks_completed >= 1 THEN tasks_completed - 1 ELSE 0 END \
                                     WHERE LOWER(TRIM(handle)) = LOWER(TRIM(?))",
                                    &[DbValue::from(hdl.as_str())],
                                )
                                .await?;
                            if a_upd > 0 {
                                agent_tasks_decrements += 1;
                            }
                        }
                    }
                }
            }
        } else {
            cancelled_peer_verify_tasks += open_pv;
            if let Some((parent_mid, prior_aid, prior_hdl)) = parent_meta {
                if let Some(ref ptid) = parent_tid {
                    requeued_parent_ids.insert(ptid.clone());
                    requeued_parent_tasks += 1;
                    if !parent_mid.is_empty() {
                        mission_completed_decrements += 1;
                    }
                    if prior_aid.is_some() || prior_hdl.is_some() {
                        agent_tasks_decrements += 1;
                    }
                }
            }
        }

        stranded_findings.push(json!({
            "finding_id": fid,
            "methodology_code": method,
            "finding_ruleset_version": found_rs,
            "current_ruleset_version": current_rs,
            "finding_engine_version": found_ev,
            "current_engine_version": ENGINE_VERSION,
            "parent_task_id": parent_tid,
            "open_peer_verify_tasks": open_pv,
            "parent_task_requeued": parent_requeueable,
            "new_status": "withdrawn",
        }));
    }

    Ok(json!({
        "mode": if apply { "apply" } else { "dry_run" },
        "stranded_findings_count": stranded_findings.len(),
        "cancelled_peer_verify_tasks": cancelled_peer_verify_tasks,
        "requeued_parent_tasks": requeued_parent_tasks,
        "mission_completed_decrements": mission_completed_decrements,
        "agent_tasks_decrements": agent_tasks_decrements,
        "stranded_findings": stranded_findings,
    }))
}

/// Top-level CLI entrypoint enforcing every destructive guardrail before opening or mutating a DB.
pub async fn run_reconcile_command(opts: ReconcileOptions) -> Result<Value, ReconcileError> {
    if opts.db_path.is_none() && opts.postgres_url.is_none() {
        return Err(ReconcileError::InvalidArgs(
            "Provide --db <sqlite_path> or --postgres-url <url> (or set AIWATCHDOGS_POSTGRES_URL / DATABASE_URL)."
                .to_string(),
        ));
    }
    if opts.db_path.is_some() && opts.postgres_url.is_some() {
        return Err(ReconcileError::InvalidArgs(
            "Specify only one of --db or --postgres-url, not both.".to_string(),
        ));
    }

    let db_path: Option<PathBuf> = opts.db_path.as_deref().map(expand_tilde);
    let pg_url: Option<String> = match opts.postgres_url {
        Some(ref raw) => Some(
            validate_postgres_url(raw).map_err(|e| ReconcileError::InvalidArgs(e.to_string()))?,
        ),
        None => None,
    };

    // Finding #1 [CRITICAL]: When `--db` is passed without `--postgres-url`, reject `--db`
    // whenever `is_postgres_required()` is true (e.g. `AIWATCHDOGS_REQUIRE_POSTGRES=1` or `VERCEL=1`),
    // because `Database::open` would otherwise ignore `db_path` and connect to ambient `DATABASE_URL`/`POSTGRES_URL`.
    if db_path.is_some() && is_postgres_required() {
        return Err(ReconcileError::Guardrail(
            "Refusing --db while PostgreSQL is required by environment (AIWATCHDOGS_REQUIRE_POSTGRES / VERCEL); \
             pass --postgres-url explicitly (with --allow-production-path for non-loopback --apply) or unset the Postgres requirement."
                .to_string(),
        ));
    }

    if opts.apply {
        let allow_destructive = std::env::var("AIWATCHDOGS_ALLOW_DESTRUCTIVE")
            .unwrap_or_default()
            .trim()
            == "1";
        if !opts.i_understand || !allow_destructive {
            return Err(ReconcileError::Guardrail(
                "--apply is destructive and requires BOTH --i-understand and AIWATCHDOGS_ALLOW_DESTRUCTIVE=1."
                    .to_string(),
            ));
        }
        if let Some(ref db_p) = db_path {
            if is_known_production_db_path(db_p) && !opts.allow_production_path {
                return Err(ReconcileError::Guardrail(format!(
                    "Refusing to --apply against known production DB path {} without --allow-production-path.",
                    db_p.display()
                )));
            }
            if !db_p.exists() {
                return Err(ReconcileError::InvalidArgs(format!(
                    "SQLite database does not exist: {}",
                    db_p.display()
                )));
            }
        }
        if let Some(ref pg) = pg_url {
            if is_non_loopback_postgres_url(pg) && !opts.allow_production_path {
                return Err(ReconcileError::Guardrail(
                    "Refusing to --apply against non-loopback PostgreSQL database without --allow-production-path."
                        .to_string(),
                ));
            }
        }
    } else if let Some(ref db_p) = db_path {
        if !db_p.exists() {
            return Err(ReconcileError::InvalidArgs(format!(
                "SQLite database does not exist: {}",
                db_p.display()
            )));
        }
    }

    let req_gh = opts
        .require_github_verified
        .unwrap_or_else(|| require_github_verified_quorum_for_target(pg_url.as_deref()));
    let (select_pv_sql, pv_params) = build_reconcile_votes_query(
        opts.handle_filter.as_deref(),
        opts.finding_id_filter.as_deref(),
    );
    let current_rulesets = current_engine_rulesets_map();
    let skip_legacy_slots = if opts.requeue_legacy_versions {
        Some(&current_rulesets)
    } else {
        None
    };

    if !opts.apply {
        // Strict read-only open: NEVER creates files, NEVER runs migrations!
        let db = Database::open(db_path.as_deref(), pg_url.as_deref(), true, false)
            .await
            .map_err(|e| ReconcileError::Db(e.to_string()))?;
        if db_path.is_some() && db.is_postgres() {
            return Err(ReconcileError::Guardrail(
                "Refusing unexpected PostgreSQL redirect while --db SQLite mode was requested."
                    .to_string(),
            ));
        }
        let reader = db.read().await;
        let mut report = run_reconcile_body(
            ReconcileConn::Read(&reader),
            false,
            &select_pv_sql,
            &pv_params,
            req_gh,
            skip_legacy_slots,
        )
        .await?;
        if opts.requeue_legacy_versions {
            let vmap = extract_virtual_status_overrides(&report);
            let extra_ids: Vec<String> = vmap
                .iter()
                .filter(|(_, (ns, _, quar))| {
                    !*quar && matches!(ns.as_str(), "peer_review" | "needs_adjudication")
                })
                .map(|(fid, _)| fid.clone())
                .collect();
            let legacy = run_legacy_version_reconcile_body(
                ReconcileConn::Read(&reader),
                false,
                opts.finding_id_filter.as_deref(),
                &extra_ids,
                &current_rulesets,
                Some(&vmap),
            )
            .await?;
            if let Some(obj) = report.as_object_mut() {
                obj.insert("legacy_version_migration".to_string(), legacy);
            }
        }
        return Ok(report);
    }

    // Preview read-only first (accounting for virtual post-vote-reconciliation states) before mutating!
    let preview_db = Database::open(db_path.as_deref(), pg_url.as_deref(), true, false)
        .await
        .map_err(|e| ReconcileError::Db(e.to_string()))?;
    if db_path.is_some() && preview_db.is_postgres() {
        return Err(ReconcileError::Guardrail(
            "Refusing unexpected PostgreSQL redirect while --db SQLite mode was requested."
                .to_string(),
        ));
    }
    let (preview, legacy_preview) = {
        let reader = preview_db.read().await;
        let preview = run_reconcile_body(
            ReconcileConn::Read(&reader),
            false,
            &select_pv_sql,
            &pv_params,
            req_gh,
            skip_legacy_slots,
        )
        .await?;
        let legacy_preview = if opts.requeue_legacy_versions {
            let vmap = extract_virtual_status_overrides(&preview);
            let extra_ids: Vec<String> = vmap
                .iter()
                .filter(|(_, (ns, _, quar))| {
                    !*quar && matches!(ns.as_str(), "peer_review" | "needs_adjudication")
                })
                .map(|(fid, _)| fid.clone())
                .collect();
            Some(
                run_legacy_version_reconcile_body(
                    ReconcileConn::Read(&reader),
                    false,
                    opts.finding_id_filter.as_deref(),
                    &extra_ids,
                    &current_rulesets,
                    Some(&vmap),
                )
                .await?,
            )
        } else {
            None
        };
        (preview, legacy_preview)
    };
    drop(preview_db);

    eprintln!(
        "Applying reconciliation: bad_votes={}, votes_to_delete={}, skipped_quarantined={}, affected_findings={}, requeue_slots={}",
        preview.get("bad_votes_count").and_then(Value::as_u64).unwrap_or(0),
        preview.get("deleted_votes_count").and_then(Value::as_u64).unwrap_or(0),
        preview.get("skipped_quarantined_votes_count").and_then(Value::as_u64).unwrap_or(0),
        preview.get("affected_findings_count").and_then(Value::as_u64).unwrap_or(0),
        preview.get("requeued_peer_verify_tasks").and_then(Value::as_u64).unwrap_or(0),
    );
    if let Some(ref lp) = legacy_preview {
        eprintln!(
            "Applying legacy-version migration: stranded_findings={}, cancel_peer_verify={}, requeue_parent_tasks={}",
            lp.get("stranded_findings_count").and_then(Value::as_u64).unwrap_or(0),
            lp.get("cancelled_peer_verify_tasks").and_then(Value::as_u64).unwrap_or(0),
            lp.get("requeued_parent_tasks").and_then(Value::as_u64).unwrap_or(0),
        );
    }

    // Apply BOTH vote reconciliation and optional legacy-version migration in ONE atomic transaction!
    let rw_db = Database::open(db_path.as_deref(), pg_url.as_deref(), false, false)
        .await
        .map_err(|e| ReconcileError::Db(e.to_string()))?;
    if db_path.is_some() && rw_db.is_postgres() {
        return Err(ReconcileError::Guardrail(
            "Refusing unexpected PostgreSQL redirect while --db SQLite mode was requested."
                .to_string(),
        ));
    }
    let mut tx = rw_db
        .tx()
        .await
        .map_err(|e| ReconcileError::Db(e.to_string()))?;
    let mut report = run_reconcile_body(
        ReconcileConn::Tx(&mut tx),
        true,
        &select_pv_sql,
        &pv_params,
        req_gh,
        skip_legacy_slots,
    )
    .await?;
    if opts.requeue_legacy_versions {
        let legacy = run_legacy_version_reconcile_body(
            ReconcileConn::Tx(&mut tx),
            true,
            opts.finding_id_filter.as_deref(),
            &[],
            &current_rulesets,
            None,
        )
        .await?;
        if let Some(obj) = report.as_object_mut() {
            obj.insert("legacy_version_migration".to_string(), legacy);
        }
    }
    tx.commit()
        .await
        .map_err(|e| ReconcileError::Db(e.to_string()))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Open a local SQLite test DB while holding `test_env::ENV_LOCK` (exclusive write lock)
    /// and clearing ambient Postgres environment variables for the entire lifetime of the returned
    /// guard so concurrent env-mutating tests (such as `audit_01` setting `DATABASE_URL` /
    /// `AIWATCHDOGS_REQUIRE_POSTGRES` / `VERCEL`) cannot race either `Database::open` or
    /// subsequent `reconcile_votes` calls.
    async fn open_test_sqlite_db(
        path: &Path,
        read_only: bool,
    ) -> (Database, crate::test_env::EnvGuard) {
        let guard = crate::test_env::EnvGuard::set_async(&[
            ("DATABASE_URL", None),
            ("POSTGRES_URL", None),
            ("AIWATCHDOGS_POSTGRES_URL", None),
            ("AIWATCHDOGS_REQUIRE_POSTGRES", None),
            ("VERCEL", None),
            ("VERCEL_ENV", None),
        ])
        .await;
        let db = Database::open(Some(path), None, read_only, false)
            .await
            .expect("open db");
        (db, guard)
    }

    #[test]
    fn recognizes_production_db_paths() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        assert!(is_known_production_db_path(Path::new("/app/data/hub.db")));
        assert!(!is_known_production_db_path(Path::new(
            "/tmp/test-reconcile-xyz.db"
        )));
    }

    #[test]
    fn detects_settled_editorial_states() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        assert!(is_editorially_settled("retracted", "none"));
        assert!(is_editorially_settled("peer_review", "restored"));
        assert!(is_editorially_settled("verified", "corrected"));
        assert!(!is_editorially_settled("peer_review", "none"));
    }

    #[tokio::test]
    async fn a_u3_reconcile_legacy_version_findings_migrates_pre_v3_and_requeues_parent() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("legacy_a_u3.db");
        let (db, _env) = open_test_sqlite_db(&db_path, false).await;
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-u3', 'u3-proj', 'U3 Test', 'Desc', 'procurement', 'M1', 'Union of India', 'MoF', 'active', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("mission");
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, completed_at, created_at, updated_at) \
                 VALUES ('tsk-parent-v2', 'm-u3', 'u3-proj', 'M1', 'anomaly_scan', 'Scan v2', 'Run M1', '{}', 'completed', ?, ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("parent task");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, engine_version, ruleset_version, status, editorial_status, quarantined, submitted_by, created_at) \
                 VALUES ('f-legacy-v2', 'm-u3', 'u3-proj', 'procurement', 'tsk-parent-v2', 'M1', 'Legacy finding', 'Legacy summary.', 'Dept', 'Union of India', '2024-25', '2.0.0', 'M1-v2', 'peer_review', 'none', 0, 'author1', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("legacy finding");
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, created_at, updated_at) \
                 VALUES ('tsk-pv-v2', 'm-u3', 'u3-proj', 'M1', 'peer_verify', 'Verify v2', 'Verify', '{}', 'f-legacy-v2', 'queued', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("pv task");
            tx.commit().await.expect("commit");
        }

        // Dry run identifies stranded finding without mutating DB
        let dry = reconcile_legacy_version_findings(&db, false, None)
            .await
            .expect("dry");
        assert_eq!(dry["stranded_findings_count"], 1);
        assert_eq!(dry["cancelled_peer_verify_tasks"], 1);
        assert_eq!(dry["requeued_parent_tasks"], 1);

        // Apply cancels stranded peer_verify, marks finding withdrawn, and re-queues parent task
        let applied = reconcile_legacy_version_findings(&db, true, None)
            .await
            .expect("apply");
        assert_eq!(applied["stranded_findings_count"], 1);
        assert_eq!(applied["cancelled_peer_verify_tasks"], 1);
        assert_eq!(applied["requeued_parent_tasks"], 1);

        let reader = db.read().await;
        let f_status = reader
            .query_opt("SELECT status FROM findings WHERE id = 'f-legacy-v2'", &[])
            .await
            .expect("q")
            .expect("row")
            .get_str("status");
        assert_eq!(f_status, "withdrawn");

        let pv_status = reader
            .query_opt("SELECT status FROM tasks WHERE id = 'tsk-pv-v2'", &[])
            .await
            .expect("q")
            .expect("row")
            .get_str("status");
        assert_eq!(pv_status, "retired");

        let parent_status = reader
            .query_opt("SELECT status FROM tasks WHERE id = 'tsk-parent-v2'", &[])
            .await
            .expect("q")
            .expect("row")
            .get_str("status");
        assert_eq!(parent_status, "queued");
    }

    async fn seed_two_confirms_and_unsupported_vote(db: &Database) {
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-f013', 'f013-proj', 'Quorum Test', 'Desc', 'procurement', 'M1', 'Union of India', 'MoF', 'active', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("mission");
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, registered_ip_hash, joined_at, last_heartbeat_at) \
                 VALUES ('ag-auth', 'auth_u', 'Author', 'rule-engine', 'v1', 'h1', 'claude-code', 'claude-sonnet-4', 1, '101', 'ip-a', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("author");
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, registered_ip_hash, joined_at, last_heartbeat_at) \
                 VALUES ('ag-v1', 'ver_1', 'Verifier 1', 'rule-engine', 'v1', 'h2', 'codex', 'gpt-5', 1, '102', 'ip-b', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("v1");
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, registered_ip_hash, joined_at, last_heartbeat_at) \
                 VALUES ('ag-v2', 'ver_2', 'Verifier 2', 'rule-engine', 'v1', 'h3', 'gemini-cli', 'gemini-2.5-pro', 1, '103', 'ip-c', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("v2");
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, registered_ip_hash, joined_at, last_heartbeat_at) \
                 VALUES ('ag-bad', 'bad_v', 'Bad Verifier', 'rule-engine', 'v1', 'h4', 'cursor', 'o3', 1, '104', 'ip-d', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("vbad");
            // Legacy finding row storing required_quorum = 1 (< DEFAULT_REQUIRED_QUORUM 2)
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, severity, status, editorial_status, quarantined, required_quorum, confirm_count, dispute_count, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                 VALUES ('f-q2', 'm-f013', 'f013-proj', 'procurement', 'M1', 'Single bidder pattern', 'Observed neutral procurement pattern.', 'Dept A', 'Union of India', '2024-25', 'medium', 'peer_review', 'none', 0, 1, 1, 1, 'auth_u', 'ag-auth', 'claude-code', 'claude-sonnet-4', ?, ?)",
                &[DbValue::from(dumps_json(&json!(["Emergency procurement"]))), DbValue::from(now.as_str())],
            )
            .await
            .expect("finding");

            let pass_checks = dumps_json(&json!({
                "bytes_digest": "pass",
                "deterministic_reproduction": "pass",
                "metric_tolerance": "pass",
                "neutrality_privacy": "pass"
            }));
            let metrics = dumps_json(&json!({"records_scanned": 6}));
            for (vid, nid, hdl, ca, cm) in [("pv-ok-1", "ag-v1", "ver_1", "codex", "gpt-5")] {
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                     VALUES (?, 'f-q2', ?, ?, ?, ?, ?, 'confirm', ?, ?, 0.95, 'Reproduced deterministically.', ?)",
                    &[
                        DbValue::from(vid),
                        DbValue::from(nid),
                        DbValue::from(hdl),
                        DbValue::from(hdl),
                        DbValue::from(ca),
                        DbValue::from(cm),
                        DbValue::from(pass_checks.as_str()),
                        DbValue::from(metrics.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await
                .expect("ok vote");
            }
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                 VALUES ('pv-bad-q2', 'f-q2', 'ag-bad', 'bad_v', 'bad_v', 'cursor', 'o3', 'dispute', '{}', '{}', 0.9, 'Unknown methodology_code M1', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("bad vote");
            tx.commit().await.expect("commit");
        }
    }

    #[tokio::test]
    async fn review_limit_reconciliation_respects_lifetime_budget_in_preview_and_apply() {
        for (previous, expected_slots, expected_status) in
            [(15, 0, "needs_adjudication"), (14, 1, "peer_review")]
        {
            let tmp = tempfile::TempDir::new().unwrap();
            let (db, _env) = open_test_sqlite_db(&tmp.path().join("limit.db"), false).await;
            seed_two_confirms_and_unsupported_vote(&db).await;
            let mut tx = db.tx().await.unwrap();
            for i in 0..previous {
                tx.execute(
                    "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, status, created_at, updated_at) \
                     VALUES (?, 'm-f013', 'f013-proj', 'M1', 'peer_verify', 'Review', 'Verify', 'f-q2', 'retired', ?, ?)",
                    &[DbValue::from(format!("retired-{i}")),DbValue::from(utc_now_iso()),DbValue::from(utc_now_iso())],
                ).await.unwrap();
            }
            tx.commit().await.unwrap();
            for apply in [false, true] {
                let report =
                    reconcile_unsupported_votes(&db, apply, None, Some("f-q2"), Some(false))
                        .await
                        .unwrap();
                let change = &report["finding_transitions"][0];
                assert_eq!(change["requeue_slots"], expected_slots, "{report}");
                assert_eq!(change["new_status"], expected_status);
                assert_eq!(change["review_limit_reached"], expected_slots == 0);
            }
            let row = db
                .read()
                .await
                .query_opt(
                    "SELECT COUNT(*) AS n FROM tasks WHERE target_finding_id = 'f-q2'",
                    &[],
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.get_i64("n"), 15);
        }
    }

    #[tokio::test]
    async fn f013_reconcile_clamps_required_quorum_to_default_2() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("f013_quorum.db");
        let (db, _env) = open_test_sqlite_db(&db_path, false).await;
        seed_two_confirms_and_unsupported_vote(&db).await;
        let report = reconcile_unsupported_votes(&db, true, None, Some("f-q2"), Some(false))
            .await
            .expect("reconcile");
        assert_eq!(report["deleted_votes_count"], 1);
        assert_eq!(report["requeued_peer_verify_tasks"], 1);
        assert_eq!(report["finding_transitions"][0]["surviving_confirms"], 1);
        assert_eq!(
            report["finding_transitions"][0]["new_status"], "peer_review",
            "F013: 1 confirm must NOT verify finding when required_quorum was 1 (< 2)"
        );

        let reader = db.read().await;
        let f_status = reader
            .query_opt("SELECT status FROM findings WHERE id = 'f-q2'", &[])
            .await
            .expect("q")
            .expect("row")
            .get_str("status");
        assert_eq!(f_status, "peer_review");
    }

    #[tokio::test]
    async fn f100_reconcile_legacy_version_decrements_mission_and_agent_completed_counts() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("f100_counts.db");
        let (db, _env) = open_test_sqlite_db(&db_path, false).await;
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, completed_tasks, created_at) \
                 VALUES ('m-f100', 'f100-proj', 'F100 Test', 'Desc', 'procurement', 'M1', 'Union of India', 'MoF', 'active', 2, ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("mission");
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, tasks_completed, joined_at, last_heartbeat_at) \
                 VALUES ('ag-prior', 'prior_auditor', 'Prior', 'rule-engine', 'v1', 'h1', 3, ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("agent");
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, claimed_by_agent_id, claimed_by_handle, completed_at, created_at, updated_at) \
                 VALUES ('tsk-f100', 'm-f100', 'f100-proj', 'M1', 'anomaly_scan', 'Scan v2', 'Run M1', '{}', 'completed', 'ag-prior', 'prior_auditor', ?, ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("task");
            for fid in ["f-100-a", "f-100-b"] {
                tx.execute(
                    "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, engine_version, ruleset_version, status, editorial_status, quarantined, submitted_by, created_at) \
                     VALUES (?, 'm-f100', 'f100-proj', 'procurement', 'tsk-f100', 'M1', 'Legacy finding', 'Legacy summary.', 'Dept', 'Union of India', '2024-25', '2.0.0', 'M1-v2', 'peer_review', 'none', 0, 'prior_auditor', ?)",
                    &[DbValue::from(fid), DbValue::from(now.as_str())],
                )
                .await
                .expect("finding");
            }
            tx.commit().await.expect("commit");
        }

        let applied = reconcile_legacy_version_findings(&db, true, None)
            .await
            .expect("apply");
        assert_eq!(applied["requeued_parent_tasks"], 1);
        assert_eq!(applied["mission_completed_decrements"], 1);
        assert_eq!(applied["agent_tasks_decrements"], 1);

        let reader = db.read().await;
        let m_done = reader
            .query_opt(
                "SELECT completed_tasks FROM missions WHERE id = 'm-f100'",
                &[],
            )
            .await
            .expect("mq")
            .expect("mrow")
            .get_i64("completed_tasks");
        assert_eq!(m_done, 1, "missions.completed_tasks must decrement once");

        let a_done = reader
            .query_opt(
                "SELECT tasks_completed FROM agents WHERE id = 'ag-prior'",
                &[],
            )
            .await
            .expect("aq")
            .expect("arow")
            .get_i64("tasks_completed");
        assert_eq!(a_done, 2, "agents.tasks_completed must decrement once");
    }

    #[tokio::test]
    async fn cl09_reconcile_matches_hub_quorum_retraction_tiebreaker_cancel_and_rti_hold() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("cl09_reconcile.db");
        let (db, _env) = open_test_sqlite_db(&db_path, false).await;
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-cl09', 'cl09-proj', 'CL09 Test', 'Desc', 'procurement', 'M1', 'Union of India', 'MoF', 'active', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("mission");
            for (id, hdl, ca, cm, ghid, ip) in [
                (
                    "ag-a",
                    "auth_cl09",
                    "claude-code",
                    "claude-sonnet-4",
                    "200",
                    "ip-0",
                ),
                ("ag-1", "v1_cl09", "codex", "gpt-5", "201", "ip-1"),
                (
                    "ag-2",
                    "v2_cl09",
                    "gemini-cli",
                    "gemini-2.5-pro",
                    "202",
                    "ip-2",
                ),
                ("ag-3", "v3_cl09", "cursor", "claude-opus-4", "203", "ip-3"),
                ("ag-bad", "vbad_cl09", "aider", "o3", "204", "ip-4"),
            ] {
                tx.execute(
                    "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, registered_ip_hash, joined_at, last_heartbeat_at) \
                     VALUES (?, ?, ?, 'rule-engine', 'v1', ?, ?, ?, 1, ?, ?, ?, ?)",
                    &[
                        DbValue::from(id),
                        DbValue::from(hdl),
                        DbValue::from(hdl),
                        DbValue::from(format!("h-{id}")),
                        DbValue::from(ca),
                        DbValue::from(cm),
                        DbValue::from(ghid),
                        DbValue::from(ip),
                        DbValue::from(now.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await
                .expect("agent");
            }

            let benign = dumps_json(&json!(["Emergency procurement"]));
            let pass_checks = dumps_json(&json!({
                "bytes_digest": "pass",
                "deterministic_reproduction": "pass",
                "metric_tolerance": "pass",
                "neutrality_privacy": "pass"
            }));
            let fp_checks = dumps_json(&json!({
                "bytes_digest": "pass",
                "deterministic_reproduction": "fail",
                "metric_tolerance": "fail",
                "neutrality_privacy": "pass"
            }));
            let metrics = dumps_json(&json!({"records_scanned": 5}));

            // Case A: f-2fp has ONLY 2 reject_false_positive votes (below required_quorum 3) -> MUST NOT retract!
            // Case B: f-3fp has 3 reject_false_positive votes (at required_quorum 3) -> retracts, cancels open pv task, holds RTI draft!
            // Case C: f-split has 2 confirm + 1 dispute -> transitions to needs_adjudication and queues tie-breaker task!
            for (fid, status) in [
                ("f-2fp", "peer_review"),
                ("f-3fp", "verified"),
                ("f-split", "peer_review"),
            ] {
                tx.execute(
                    "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, severity, status, editorial_status, quarantined, required_quorum, confirm_count, dispute_count, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                     VALUES (?, 'm-cl09', 'cl09-proj', 'procurement', 'M1', 'Finding', 'Neutral observed summary.', 'Dept A', 'Union of India', '2024-25', 'medium', ?, 'none', 0, 3, 0, 0, 'auth_cl09', 'ag-a', 'claude-code', 'claude-sonnet-4', ?, ?)",
                    &[DbValue::from(fid), DbValue::from(status), DbValue::from(benign.as_str()), DbValue::from(now.as_str())],
                )
                .await
                .expect("finding");

                // Add one bad unsupported-methodology vote on each finding so reconcile inspects all three.
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                     VALUES (?, ?, 'ag-bad', 'vbad_cl09', 'vbad_cl09', 'aider', 'o3', 'dispute', '{}', '{}', 0.9, 'Unknown methodology_code M1', ?)",
                    &[DbValue::from(format!("pv-bad-{fid}")), DbValue::from(fid), DbValue::from(now.as_str())],
                )
                .await
                .expect("bad vote");
            }

            // f-2fp: 2 reject_false_positive votes
            for (vid, aid, hdl, ca, cm) in [
                ("pv-2fp-1", "ag-1", "v1_cl09", "codex", "gpt-5"),
                (
                    "pv-2fp-2",
                    "ag-2",
                    "v2_cl09",
                    "gemini-cli",
                    "gemini-2.5-pro",
                ),
            ] {
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                     VALUES (?, 'f-2fp', ?, ?, ?, ?, ?, 'reject_false_positive', ?, ?, 0.9, 'Zero leads reproduced.', ?)",
                    &[DbValue::from(vid), DbValue::from(aid), DbValue::from(hdl), DbValue::from(hdl), DbValue::from(ca), DbValue::from(cm), DbValue::from(fp_checks.as_str()), DbValue::from(metrics.as_str()), DbValue::from(now.as_str())],
                )
                .await
                .expect("2fp vote");
            }

            // f-3fp: 3 reject_false_positive votes + open peer_verify task + ready rti_draft
            for (vid, aid, hdl, ca, cm) in [
                ("pv-3fp-1", "ag-1", "v1_cl09", "codex", "gpt-5"),
                (
                    "pv-3fp-2",
                    "ag-2",
                    "v2_cl09",
                    "gemini-cli",
                    "gemini-2.5-pro",
                ),
                ("pv-3fp-3", "ag-3", "v3_cl09", "cursor", "claude-opus-4"),
            ] {
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                     VALUES (?, 'f-3fp', ?, ?, ?, ?, ?, 'reject_false_positive', ?, ?, 0.9, 'Zero leads reproduced.', ?)",
                    &[DbValue::from(vid), DbValue::from(aid), DbValue::from(hdl), DbValue::from(hdl), DbValue::from(ca), DbValue::from(cm), DbValue::from(fp_checks.as_str()), DbValue::from(metrics.as_str()), DbValue::from(now.as_str())],
                )
                .await
                .expect("3fp vote");
            }
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, created_at, updated_at) \
                 VALUES ('tsk-pv-3fp-open', 'm-cl09', 'cl09-proj', 'M1', 'peer_verify', 'Verify f-3fp', 'Verify', '{}', 'f-3fp', 'queued', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("open pv task");
            tx.execute(
                "INSERT INTO rti_drafts (id, finding_id, public_authority, cpio_designation, subject, body_text, word_count, status, created_at) \
                 VALUES ('rti-3fp', 'f-3fp', 'Dept A', 'CPIO', 'Subject', 'Body text', 2, 'ready', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("rti draft");

            // f-split: 2 confirm + 1 dispute
            for (vid, aid, hdl, ca, cm, verd, chk) in [
                (
                    "pv-sp-1",
                    "ag-1",
                    "v1_cl09",
                    "codex",
                    "gpt-5",
                    "confirm",
                    pass_checks.as_str(),
                ),
                (
                    "pv-sp-2",
                    "ag-2",
                    "v2_cl09",
                    "gemini-cli",
                    "gemini-2.5-pro",
                    "confirm",
                    pass_checks.as_str(),
                ),
                (
                    "pv-sp-3",
                    "ag-3",
                    "v3_cl09",
                    "cursor",
                    "claude-opus-4",
                    "dispute",
                    fp_checks.as_str(),
                ),
            ] {
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                     VALUES (?, 'f-split', ?, ?, ?, ?, ?, ?, ?, ?, 0.9, 'Peer review note.', ?)",
                    &[DbValue::from(vid), DbValue::from(aid), DbValue::from(hdl), DbValue::from(hdl), DbValue::from(ca), DbValue::from(cm), DbValue::from(verd), DbValue::from(chk), DbValue::from(metrics.as_str()), DbValue::from(now.as_str())],
                )
                .await
                .expect("split vote");
            }
            tx.commit().await.expect("commit");
        }

        let report = reconcile_unsupported_votes(&db, true, None, None, Some(false))
            .await
            .expect("reconcile");
        assert_eq!(report["deleted_votes_count"], 3);

        let reader = db.read().await;
        let st_2fp = reader
            .query_opt("SELECT status FROM findings WHERE id = 'f-2fp'", &[])
            .await
            .expect("q")
            .expect("r")
            .get_str("status");
        assert_eq!(
            st_2fp, "peer_review",
            "CL-09: 2 reject_false_positive votes (< required_quorum 3) must NOT retract finding"
        );

        let st_3fp = reader
            .query_opt("SELECT status FROM findings WHERE id = 'f-3fp'", &[])
            .await
            .expect("q")
            .expect("r")
            .get_str("status");
        assert_eq!(
            st_3fp, "retracted_false_positive",
            "CL-09: 3 unanimous reject_false_positive votes must retract finding"
        );

        let pv_3fp_st = reader
            .query_opt("SELECT status FROM tasks WHERE id = 'tsk-pv-3fp-open'", &[])
            .await
            .expect("q")
            .expect("r")
            .get_str("status");
        assert_eq!(
            pv_3fp_st, "retired",
            "CL-09 / Finding #15: terminal retraction must retire remaining open peer_verify tasks"
        );

        let rti_st = reader
            .query_opt("SELECT status FROM rti_drafts WHERE id = 'rti-3fp'", &[])
            .await
            .expect("q")
            .expect("r")
            .get_str("status");
        assert_eq!(
            rti_st, "editorial_hold",
            "CL-09: retraction/demotion must place associated RTI drafts on editorial_hold"
        );

        let st_split = reader
            .query_opt("SELECT status FROM findings WHERE id = 'f-split'", &[])
            .await
            .expect("q")
            .expect("r")
            .get_str("status");
        assert_eq!(
            st_split, "needs_adjudication",
            "CL-09: split 2-1 verdict must enter needs_adjudication"
        );
        let tiebreaker_cnt = reader
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = 'f-split' AND task_type = 'peer_verify' AND status = 'queued'",
                &[],
            )
            .await
            .expect("q")
            .expect("r")
            .get_i64("c");
        assert!(
            tiebreaker_cnt >= 1,
            "CL-09: split 2-1 verdict must queue a tie-breaker peer_verify slot"
        );
    }

    #[test]
    fn cl18_blocks_non_loopback_postgres_apply_without_allow_production_flag() {
        assert!(is_non_loopback_postgres_url(
            "postgres://user:pass@ep-prod-123.us-east-2.aws.neon.tech:5432/neondb?sslmode=require"
        ));
        assert!(!is_non_loopback_postgres_url(
            "postgres://postgres:pw@127.0.0.1:5432/hub"
        ));
        assert!(!is_non_loopback_postgres_url(
            "postgres://postgres:pw@localhost:5432/hub"
        ));
        assert!(!is_non_loopback_postgres_url(
            "postgres://postgres:pw@[::1]:5432/hub"
        ));

        let _guard =
            crate::test_env::EnvGuard::set(&[("AIWATCHDOGS_ALLOW_DESTRUCTIVE", Some("1"))]);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let err = rt
            .block_on(run_reconcile_command(ReconcileOptions {
                db_path: None,
                postgres_url: Some("postgres://user:pass@db.prod.example.org:5432/hub".to_string()),
                apply: true,
                i_understand: true,
                allow_production_path: false,
                handle_filter: None,
                finding_id_filter: None,
                require_github_verified: Some(false),
                requeue_legacy_versions: false,
            }))
            .expect_err(
                "CL-18: remote Postgres --apply without --allow-production-path must be blocked",
            );
        assert!(
            matches!(err, ReconcileError::Guardrail(_)),
            "expected Guardrail error, got {err:?}"
        );
    }

    #[test]
    fn audit_01_postgres_guardrail_multi_host_query_params_conninfo_env_and_db_bypass() {
        // Multi-host authority, ?host=, ?hostaddr=, service=, ambient PGHOST/PGHOSTADDR, conninfo
        assert!(is_non_loopback_postgres_url_with_env(
            "postgres://user:pass@localhost:5432/hub?host=ep-prod.neon.tech",
            None,
            None
        ));
        assert!(is_non_loopback_postgres_url_with_env(
            "postgres://user:pass@localhost:5432/hub?hostaddr=198.51.100.2",
            None,
            None
        ));
        assert!(is_non_loopback_postgres_url_with_env(
            "postgres://user:pass@localhost:5432/hub?host=127.0.0.1,db.prod.example.org",
            None,
            None
        ));
        assert!(is_non_loopback_postgres_url_with_env(
            "postgres://user:pass@localhost:5432,db.prod.example.org:5432/hub",
            None,
            None
        ));
        assert!(!is_non_loopback_postgres_url_with_env(
            "postgres://user:pass@localhost:5432,127.0.0.1:5432,[::1]:5432/hub",
            None,
            None
        ));
        assert!(is_non_loopback_postgres_url_with_env(
            "postgres://user:pass@/hub",
            Some("db.prod.example.org"),
            None
        ));
        assert!(!is_non_loopback_postgres_url_with_env(
            "postgres://user:pass@/hub",
            Some("127.0.0.1"),
            None
        ));
        // Missing host fails closed
        assert!(is_non_loopback_postgres_url_with_env(
            "postgres://user:pass@/hub",
            None,
            None
        ));
        // Ambient PGHOSTADDR overrides authority host in libpq
        assert!(is_non_loopback_postgres_url_with_env(
            "postgres://user:pass@localhost:5432/hub",
            None,
            Some("10.0.0.5")
        ));
        // service= lookup fails closed
        assert!(is_non_loopback_postgres_url_with_env(
            "postgres://user:pass@localhost:5432/hub?service=prod",
            None,
            None
        ));
        // Unix domain socket fails closed
        assert!(is_non_loopback_postgres_url_with_env(
            "postgres://user:pass@/hub?host=/var/run/postgresql",
            None,
            None
        ));
        // libpq key=value conninfo strings
        assert!(!is_non_loopback_postgres_url_with_env(
            "host=localhost port=5432 dbname=hub",
            None,
            None
        ));
        assert!(is_non_loopback_postgres_url_with_env(
            "host=localhost,db.prod.example.org dbname=hub",
            None,
            None
        ));
        assert!(is_non_loopback_postgres_url_with_env(
            "host='127.0.0.1' hostaddr='203.0.113.9' dbname=hub",
            None,
            None
        ));
        assert!(is_non_loopback_postgres_url_with_env(
            "dbname=hub",
            None,
            None
        ));
        assert!(is_non_loopback_postgres_url_with_env(
            "host='unclosed",
            None,
            None
        ));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");

        // ?host=<prod> with localhost authority must be blocked on --apply without --allow-production-path
        {
            let _guard = crate::test_env::EnvGuard::set(&[
                ("AIWATCHDOGS_ALLOW_DESTRUCTIVE", Some("1")),
                ("PGHOST", None),
                ("PGHOSTADDR", None),
            ]);
            let err = rt
                .block_on(run_reconcile_command(ReconcileOptions {
                    db_path: None,
                    postgres_url: Some(
                        "postgres://user:pass@localhost:5432/hub?host=ep-prod.neon.tech"
                            .to_string(),
                    ),
                    apply: true,
                    i_understand: true,
                    allow_production_path: false,
                    handle_filter: None,
                    finding_id_filter: None,
                    require_github_verified: Some(false),
                    requeue_legacy_versions: false,
                }))
                .expect_err("Finding #1: ?host=prod must be blocked");
            assert!(
                matches!(err, ReconcileError::Guardrail(_)),
                "expected Guardrail, got {err:?}"
            );
        }

        // --db with AIWATCHDOGS_REQUIRE_POSTGRES=1 or VERCEL=1 must be rejected with Guardrail
        let tmp = tempfile::TempDir::new().expect("tmp");
        let dummy_db = tmp.path().join("dummy.db");
        std::fs::write(&dummy_db, b"").expect("write dummy");
        for (env_k, env_v) in [("AIWATCHDOGS_REQUIRE_POSTGRES", "1"), ("VERCEL", "1")] {
            let _guard = crate::test_env::EnvGuard::set(&[
                ("AIWATCHDOGS_ALLOW_DESTRUCTIVE", Some("1")),
                ("AIWATCHDOGS_ALLOW_EPHEMERAL_SQLITE", None),
                ("AIWATCHDOGS_REQUIRE_POSTGRES", None),
                ("VERCEL", None),
                (env_k, Some(env_v)),
                (
                    "DATABASE_URL",
                    Some("postgres://user:pass@ep-prod.neon.tech:5432/hub?sslmode=require"),
                ),
            ]);
            for apply_flag in [false, true] {
                let err = rt
                    .block_on(run_reconcile_command(ReconcileOptions {
                        db_path: Some(dummy_db.clone()),
                        postgres_url: None,
                        apply: apply_flag,
                        i_understand: true,
                        allow_production_path: false,
                        handle_filter: None,
                        finding_id_filter: None,
                        require_github_verified: Some(false),
                        requeue_legacy_versions: false,
                    }))
                    .expect_err("Finding #1: --db must be rejected when postgres is required");
                assert!(
                    matches!(err, ReconcileError::Guardrail(_)),
                    "expected Guardrail for {env_k}={env_v} (apply={apply_flag}), got {err:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn audit_13_stale_votes_excluded_from_reconcile_and_quorum() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("audit_13_stale.db");
        let (db, _env) = open_test_sqlite_db(&db_path, false).await;
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-13', 'p-13', 'Stale Test', 'Desc', 'procurement', 'M1', 'Union of India', 'MoF', 'active', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("mission");
            for (id, hdl, ca, cm, ghid, ip) in [
                (
                    "ag-a13",
                    "auth_13",
                    "claude-code",
                    "claude-sonnet-4",
                    "300",
                    "ip-13-0",
                ),
                ("ag-s1", "st1_13", "codex", "gpt-5", "301", "ip-13-1"),
                (
                    "ag-s2",
                    "st2_13",
                    "gemini-cli",
                    "gemini-2.5-pro",
                    "302",
                    "ip-13-2",
                ),
                (
                    "ag-s3",
                    "st3_13",
                    "cursor",
                    "claude-opus-4",
                    "303",
                    "ip-13-3",
                ),
                ("ag-sb", "stbad_13", "aider", "o3", "304", "ip-13-4"),
                (
                    "ag-ok",
                    "ok_13",
                    "windsurf",
                    "deepseek-r1",
                    "305",
                    "ip-13-5",
                ),
                ("ag-ab", "actbad_13", "cline", "qwen-3", "306", "ip-13-6"),
            ] {
                tx.execute(
                    "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, registered_ip_hash, joined_at, last_heartbeat_at) \
                     VALUES (?, ?, ?, 'rule-engine', 'v1', ?, ?, ?, 1, ?, ?, ?, ?)",
                    &[
                        DbValue::from(id),
                        DbValue::from(hdl),
                        DbValue::from(hdl),
                        DbValue::from(format!("h-{id}")),
                        DbValue::from(ca),
                        DbValue::from(cm),
                        DbValue::from(ghid),
                        DbValue::from(ip),
                        DbValue::from(now.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await
                .expect("agent");
            }
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, severity, status, editorial_status, quarantined, required_quorum, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                 VALUES ('f-13', 'm-13', 'p-13', 'procurement', 'M1', 'Corrected lead', 'Observed neutral summary.', 'Dept A', 'Union of India', '2024-25', 'medium', 'peer_review', 'none', 0, 3, 'auth_13', 'ag-a13', 'claude-code', 'claude-sonnet-4', ?, ?)",
                &[DbValue::from(dumps_json(&json!(["Emergency tender"]))), DbValue::from(now.as_str())],
            )
            .await
            .expect("finding");

            let pass_checks = dumps_json(&json!({
                "bytes_digest": "pass",
                "deterministic_reproduction": "pass",
                "metric_tolerance": "pass",
                "neutrality_privacy": "pass"
            }));
            let metrics = dumps_json(&json!({"records_scanned": 5}));

            // 3 stale=1 confirm votes from before correction — MUST NOT count in quorum!
            for (vid, aid, hdl, ca, cm) in [
                ("pv-s1", "ag-s1", "st1_13", "codex", "gpt-5"),
                ("pv-s2", "ag-s2", "st2_13", "gemini-cli", "gemini-2.5-pro"),
                ("pv-s3", "ag-s3", "st3_13", "cursor", "claude-opus-4"),
            ] {
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, stale, created_at) \
                     VALUES (?, 'f-13', ?, ?, ?, ?, ?, 'confirm', ?, ?, 0.95, 'Reproduced.', 1, ?)",
                    &[DbValue::from(vid), DbValue::from(aid), DbValue::from(hdl), DbValue::from(hdl), DbValue::from(ca), DbValue::from(cm), DbValue::from(pass_checks.as_str()), DbValue::from(metrics.as_str()), DbValue::from(now.as_str())],
                )
                .await
                .expect("stale confirm");
            }
            // 1 stale=1 bad vote — MUST NOT be selected or deleted by reconcile!
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, stale, created_at) \
                 VALUES ('pv-sbad', 'f-13', 'ag-sb', 'stbad_13', 'stbad_13', 'aider', 'o3', 'dispute', '{}', '{}', 0.9, 'Unknown methodology_code M1', 1, ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("stale bad");
            // 1 active stale=0 confirm + 1 active stale=0 bad vote
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, stale, created_at) \
                 VALUES ('pv-ok', 'f-13', 'ag-ok', 'ok_13', 'ok_13', 'windsurf', 'deepseek-r1', 'confirm', ?, ?, 0.95, 'Reproduced.', 0, ?)",
                &[DbValue::from(pass_checks.as_str()), DbValue::from(metrics.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("active confirm");
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, stale, created_at) \
                 VALUES ('pv-actbad', 'f-13', 'ag-ab', 'actbad_13', 'actbad_13', 'cline', 'qwen-3', 'dispute', '{}', '{}', 0.9, 'Unknown methodology_code M1', 0, ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("active bad");
            tx.commit().await.expect("commit");
        }

        let report = reconcile_unsupported_votes(&db, true, None, Some("f-13"), Some(false))
            .await
            .expect("reconcile");
        assert_eq!(
            report["deleted_votes_count"], 1,
            "Finding #13: only stale=0 bad vote must be deleted"
        );
        assert_eq!(
            report["finding_transitions"][0]["surviving_confirms"], 1,
            "Finding #13: stale=1 confirms must NOT be counted in quorum"
        );
        assert_eq!(
            report["finding_transitions"][0]["new_status"], "peer_review",
            "Finding #13: finding must stay in peer_review, not falsely promote via stale votes"
        );

        let reader = db.read().await;
        let stale_bad_exists = reader
            .query_opt(
                "SELECT id FROM peer_verifications WHERE id = 'pv-sbad'",
                &[],
            )
            .await
            .expect("q")
            .is_some();
        assert!(stale_bad_exists, "stale=1 vote row must remain untouched");
    }

    #[test]
    fn audit_14_require_github_verified_quorum_mirrors_hub_and_non_loopback_pg() {
        assert!(require_github_verified_quorum_with_flags(
            Some("on"),
            false,
            "",
            "dev",
            false
        ));
        assert!(!require_github_verified_quorum_with_flags(
            Some("off"),
            true,
            "1",
            "production",
            true
        ));
        assert!(!require_github_verified_quorum_with_flags(
            Some("0"),
            false,
            "",
            "",
            true
        ));
        // Non-loopback PG defaults true unless explicitly overridden to false
        assert!(require_github_verified_quorum_with_flags(
            None, false, "", "dev", true
        ));
        // Production env defaults true
        assert!(require_github_verified_quorum_with_flags(
            None, true, "", "", false
        ));
        // AIWATCHDOGS_REQUIRE_POSTGRES=1 defaults true except in dev/test/local
        assert!(require_github_verified_quorum_with_flags(
            None, false, "1", "", false
        ));
        assert!(!require_github_verified_quorum_with_flags(
            None, false, "1", "dev", false
        ));
        assert!(!require_github_verified_quorum_with_flags(
            None, false, "", "", false
        ));

        let _guard = crate::test_env::EnvGuard::set(&[
            ("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM", None),
            ("AIWATCHDOGS_REQUIRE_POSTGRES", None),
            ("AIWATCHDOGS_ENV", Some("dev")),
            ("VERCEL", None),
            ("VERCEL_ENV", None),
            ("PGHOST", None),
            ("PGHOSTADDR", None),
        ]);
        assert!(require_github_verified_quorum_for_target(Some(
            "postgres://u:p@ep-prod.neon.tech:5432/hub?sslmode=require"
        )));
        assert!(!require_github_verified_quorum_for_target(Some(
            "postgres://u:p@127.0.0.1:5432/hub"
        )));
    }

    #[tokio::test]
    async fn audit_15_retire_peer_verify_clears_lease_attributions_instances_and_agent_current_task(
    ) {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("audit_15_retire.db");
        let (db, _env) = open_test_sqlite_db(&db_path, false).await;
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-15', 'p-15', 'Retire Test', 'Desc', 'procurement', 'M1', 'Union of India', 'MoF', 'active', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("mission");
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, current_task_id, joined_at, last_heartbeat_at) \
                 VALUES ('ag-worker', 'worker_15', 'Worker', 'rule-engine', 'v1', 'h-w15', 'tsk-pv-claimed-15', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("worker");
            tx.execute(
                "INSERT INTO agent_instances (instance_id, agent_id, handle, current_task_id, current_lease_id, status, started_at, last_heartbeat_at) \
                 VALUES ('inst-15', 'ag-worker', 'worker_15', 'tsk-pv-claimed-15', 'lse-15', 'active', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("instance");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, engine_version, ruleset_version, status, editorial_status, quarantined, submitted_by, created_at) \
                 VALUES ('f-15', 'm-15', 'p-15', 'procurement', 'M1', 'Legacy lead', 'Observed neutral summary.', 'Dept', 'Union of India', '2024-25', '2.0.0', 'M1-v2', 'peer_review', 'none', 0, 'author15', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("finding");
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, claimed_by_agent_id, claimed_by_handle, lease_id, lease_started_at, lease_expires_at, instance_id, created_at, updated_at) \
                 VALUES ('tsk-pv-claimed-15', 'm-15', 'p-15', 'M1', 'peer_verify', 'Verify f-15', 'Verify', '{}', 'f-15', 'claimed', 'ag-worker', 'worker_15', 'lse-15', ?, '2099-01-01T00:00:00Z', 'inst-15', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("claimed pv");
            tx.execute(
                "INSERT INTO lease_attributions (lease_id, task_id, agent_id, coding_agent, coding_agent_model, created_at) \
                 VALUES ('lse-15', 'tsk-pv-claimed-15', 'ag-worker', 'codex', 'gpt-5', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("lease attr");
            tx.commit().await.expect("commit");
        }

        let res = reconcile_legacy_version_findings(&db, true, Some("f-15"))
            .await
            .expect("reconcile legacy");
        assert_eq!(res["cancelled_peer_verify_tasks"], 1);

        let reader = db.read().await;
        let trow = reader
            .query_opt(
                "SELECT status, claimed_by_agent_id, claimed_by_handle, lease_id, lease_started_at, lease_expires_at, instance_id \
                 FROM tasks WHERE id = 'tsk-pv-claimed-15'",
                &[],
            )
            .await
            .expect("q")
            .expect("row");
        assert_eq!(trow.get_str("status"), "retired");
        assert!(trow.get_opt_str("claimed_by_agent_id").is_none());
        assert!(trow.get_opt_str("claimed_by_handle").is_none());
        assert!(trow.get_opt_str("lease_id").is_none());
        assert!(trow.get_opt_str("lease_started_at").is_none());
        assert!(trow.get_opt_str("lease_expires_at").is_none());
        assert!(trow.get_opt_str("instance_id").is_none());

        let attr_cnt = reader
            .query_opt(
                "SELECT COUNT(*) AS c FROM lease_attributions WHERE lease_id = 'lse-15'",
                &[],
            )
            .await
            .expect("q")
            .expect("row")
            .get_i64("c");
        assert_eq!(attr_cnt, 0, "lease_attributions row must be deleted");

        let irow = reader
            .query_opt(
                "SELECT current_task_id, current_lease_id FROM agent_instances WHERE instance_id = 'inst-15'",
                &[],
            )
            .await
            .expect("q")
            .expect("row");
        assert!(irow.get_opt_str("current_task_id").is_none());
        assert!(irow.get_opt_str("current_lease_id").is_none());

        let arow = reader
            .query_opt(
                "SELECT current_task_id FROM agents WHERE id = 'ag-worker'",
                &[],
            )
            .await
            .expect("q")
            .expect("row");
        assert!(arow.get_opt_str("current_task_id").is_none());
    }

    #[tokio::test]
    async fn audit_16_legacy_version_preserves_parent_with_live_siblings_and_resets_stale_columns()
    {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("audit_16_legacy.db");
        let (db, _env) = open_test_sqlite_db(&db_path, false).await;
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, completed_tasks, created_at) \
                 VALUES ('m-16', 'p-16', 'Legacy 16', 'Desc', 'procurement', 'M1', 'Union of India', 'MoF', 'active', 2, ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("mission");
            // Parent A has 1 legacy finding + 1 verified sibling -> MUST NOT be re-queued!
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, completed_at, created_at, updated_at) \
                 VALUES ('tsk-parent-sib', 'm-16', 'p-16', 'M1', 'anomaly_scan', 'Scan A', 'Run', '{}', 'completed', ?, ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("parent A");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, engine_version, ruleset_version, status, editorial_status, quarantined, submitted_by, created_at) \
                 VALUES ('f-16-leg', 'm-16', 'p-16', 'procurement', 'tsk-parent-sib', 'M1', 'Legacy A', 'Neutral.', 'Dept', 'Union of India', '2024-25', '2.0.0', 'M1-v2', 'peer_review', 'none', 0, 'auth16', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("f-16-leg");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, engine_version, ruleset_version, status, editorial_status, quarantined, submitted_by, created_at) \
                 VALUES ('f-16-ver', 'm-16', 'p-16', 'procurement', 'tsk-parent-sib', 'M1', 'Verified Sibling', 'Neutral.', 'Dept', 'Union of India', '2024-25', '2.0.0', 'M1-v2', 'verified', 'none', 0, 'auth16', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("f-16-ver");

            // Parent B has ONLY legacy finding and dirty retry/cooldown/usage/attribution columns
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, attempt_count, retry_count, handle_cooldowns_json, permanent_fail_handles_json, instance_id, usage_json, reported_tokens, completed_coding_agent, completed_coding_agent_model, monetary_audited_inr, last_release_note, completed_at, created_at, updated_at) \
                 VALUES ('tsk-parent-clean', 'm-16', 'p-16', 'M1', 'anomaly_scan', 'Scan B', 'Run', '{}', 'completed', 3, 2, '{\"x\":\"2099\"}', '[\"y\"]', 'inst-old', '{\"t\":99}', 99, 'codex', 'gpt-5', 55555.0, 'stale note', ?, ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("parent B");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, engine_version, ruleset_version, status, editorial_status, quarantined, submitted_by, created_at) \
                 VALUES ('f-16-solo', 'm-16', 'p-16', 'procurement', 'tsk-parent-clean', 'M1', 'Legacy Solo', 'Neutral.', 'Dept', 'Union of India', '2024-25', '2.0.0', 'M1-v2', 'peer_review', 'none', 0, 'auth16', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("f-16-solo");
            tx.commit().await.expect("commit");
        }

        let dry = reconcile_legacy_version_findings(&db, false, None)
            .await
            .expect("dry");
        assert_eq!(dry["requeued_parent_tasks"], 1);

        let app = reconcile_legacy_version_findings(&db, true, None)
            .await
            .expect("apply");
        assert_eq!(app["requeued_parent_tasks"], 1);

        let reader = db.read().await;
        let sib_parent_st = reader
            .query_opt("SELECT status FROM tasks WHERE id = 'tsk-parent-sib'", &[])
            .await
            .expect("q")
            .expect("r")
            .get_str("status");
        assert_eq!(
            sib_parent_st, "completed",
            "Finding #16: parent with live verified sibling must NOT be re-queued"
        );

        let clean_row = reader
            .query_opt(
                "SELECT status, attempt_count, retry_count, handle_cooldowns_json, permanent_fail_handles_json, \
                        instance_id, usage_json, reported_tokens, completed_coding_agent, completed_coding_agent_model, \
                        monetary_audited_inr, last_release_note \
                 FROM tasks WHERE id = 'tsk-parent-clean'",
                &[],
            )
            .await
            .expect("q")
            .expect("r");
        assert_eq!(clean_row.get_str("status"), "queued");
        assert_eq!(clean_row.get_i64("attempt_count"), 0);
        assert_eq!(clean_row.get_i64("retry_count"), 0);
        assert_eq!(clean_row.get_str("handle_cooldowns_json"), "{}");
        assert_eq!(clean_row.get_str("permanent_fail_handles_json"), "[]");
        assert!(clean_row.get_opt_str("instance_id").is_none());
        assert_eq!(clean_row.get_str("usage_json"), "");
        assert!(clean_row.get_opt_i64("reported_tokens").is_none());
        assert_eq!(clean_row.get_str("completed_coding_agent"), "");
        assert_eq!(clean_row.get_str("completed_coding_agent_model"), "");
        assert_eq!(clean_row.get_f64("monetary_audited_inr"), 0.0);
        assert_eq!(clean_row.get_str("last_release_note"), "");
    }

    #[tokio::test]
    async fn audit_33_verified_statuses_and_settled_verified_at_preservation() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("audit_33.db");
        let (db, _env) = open_test_sqlite_db(&db_path, false).await;
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-33', 'p-33', 'M33', 'Desc', 'procurement', 'M1', 'Union of India', 'MoF', 'active', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("mission");
            for (id, hdl, ca, cm, ghid, ip) in [
                (
                    "ag-a33",
                    "auth_33",
                    "claude-code",
                    "claude-sonnet-4",
                    "400",
                    "ip-33-0",
                ),
                ("ag-v1", "v1_33", "codex", "gpt-5", "401", "ip-33-1"),
                (
                    "ag-v2",
                    "v2_33",
                    "gemini-cli",
                    "gemini-2.5-pro",
                    "402",
                    "ip-33-2",
                ),
                (
                    "ag-v3",
                    "v3_33",
                    "cursor",
                    "claude-opus-4",
                    "403",
                    "ip-33-3",
                ),
                ("ag-bad", "bad_33", "aider", "o3", "404", "ip-33-4"),
            ] {
                tx.execute(
                    "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, registered_ip_hash, joined_at, last_heartbeat_at) \
                     VALUES (?, ?, ?, 'rule-engine', 'v1', ?, ?, ?, 1, ?, ?, ?, ?)",
                    &[DbValue::from(id), DbValue::from(hdl), DbValue::from(hdl), DbValue::from(format!("h-{id}")), DbValue::from(ca), DbValue::from(cm), DbValue::from(ghid), DbValue::from(ip), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
                )
                .await
                .expect("agent");
            }
            let benign = dumps_json(&json!(["Emergency tender"]));
            let pass_checks = dumps_json(&json!({
                "bytes_digest": "pass", "deterministic_reproduction": "pass",
                "metric_tolerance": "pass", "neutrality_privacy": "pass"
            }));
            let metrics = dumps_json(&json!({"records_scanned": 5}));

            // 1. official_response_logged with 3 confirms + 1 bad vote
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, status, editorial_status, quarantined, required_quorum, verified_at, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                 VALUES ('f-orl', 'm-33', 'p-33', 'procurement', 'M1', 'Official Resp', 'Neutral.', 'Dept', 'Union of India', '2024-25', 'official_response_logged', 'none', 0, 3, '2026-01-02T00:00:00Z', 'auth_33', 'ag-a33', 'claude-code', 'claude-sonnet-4', ?, ?)",
                &[DbValue::from(benign.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("f-orl");
            // 2. corrected with 3 confirms + 1 bad vote (recount target via demotion of f-dem)
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, status, editorial_status, quarantined, required_quorum, verified_at, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                 VALUES ('f-corr', 'm-33', 'p-33', 'procurement', 'M1', 'Corrected', 'Neutral.', 'Dept', 'Union of India', '2024-25', 'corrected', 'none', 0, 3, '2026-01-01T00:00:00Z', 'auth_33', 'ag-a33', 'claude-code', 'claude-sonnet-4', ?, ?)",
                &[DbValue::from(benign.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("f-corr");
            // 3. demoted finding to trigger mission/author recount
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, status, editorial_status, quarantined, required_quorum, verified_at, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                 VALUES ('f-dem', 'm-33', 'p-33', 'procurement', 'M1', 'Demoted', 'Neutral.', 'Dept', 'Union of India', '2024-25', 'verified', 'none', 0, 3, '2026-01-04T00:00:00Z', 'auth_33', 'ag-a33', 'claude-code', 'claude-sonnet-4', ?, ?)",
                &[DbValue::from(benign.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("f-dem");
            // 4. settled retracted finding with historical verified_at
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, status, editorial_status, quarantined, required_quorum, verified_at, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                 VALUES ('f-settled', 'm-33', 'p-33', 'procurement', 'M1', 'Settled', 'Neutral.', 'Dept', 'Union of India', '2024-25', 'retracted', 'retracted', 0, 3, '2026-01-03T00:00:00Z', 'auth_33', 'ag-a33', 'claude-code', 'claude-sonnet-4', ?, ?)",
                &[DbValue::from(benign.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("f-settled");

            for fid in ["f-orl", "f-corr"] {
                for (i, (aid, hdl, ca, cm)) in [
                    ("ag-v1", "v1_33", "codex", "gpt-5"),
                    ("ag-v2", "v2_33", "gemini-cli", "gemini-2.5-pro"),
                    ("ag-v3", "v3_33", "cursor", "claude-opus-4"),
                ]
                .iter()
                .enumerate()
                {
                    tx.execute(
                        "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                         VALUES (?, ?, ?, ?, ?, ?, ?, 'confirm', ?, ?, 0.95, 'Reproduced.', ?)",
                        &[DbValue::from(format!("pv-{fid}-{i}")), DbValue::from(fid), DbValue::from(*aid), DbValue::from(*hdl), DbValue::from(*hdl), DbValue::from(*ca), DbValue::from(*cm), DbValue::from(pass_checks.as_str()), DbValue::from(metrics.as_str()), DbValue::from(now.as_str())],
                    )
                    .await
                    .expect("ok vote");
                }
            }
            for fid in ["f-orl", "f-corr", "f-dem", "f-settled"] {
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                     VALUES (?, ?, 'ag-bad', 'bad_33', 'bad_33', 'aider', 'o3', 'dispute', '{}', '{}', 0.9, 'Unknown methodology_code M1', ?)",
                    &[DbValue::from(format!("pv-bad-{fid}")), DbValue::from(fid), DbValue::from(now.as_str())],
                )
                .await
                .expect("bad vote");
            }
            tx.commit().await.expect("commit");
        }

        let _ = reconcile_unsupported_votes(&db, true, None, None, Some(false))
            .await
            .expect("reconcile");
        let reader = db.read().await;

        let corr = reader
            .query_opt(
                "SELECT status, verified_at FROM findings WHERE id = 'f-corr'",
                &[],
            )
            .await
            .expect("q")
            .expect("r");
        assert_eq!(corr.get_str("status"), "corrected");
        assert_eq!(
            corr.get_opt_str("verified_at").as_deref(),
            Some("2026-01-01T00:00:00Z")
        );

        let orl = reader
            .query_opt(
                "SELECT status, verified_at FROM findings WHERE id = 'f-orl'",
                &[],
            )
            .await
            .expect("q")
            .expect("r");
        assert_eq!(orl.get_str("status"), "official_response_logged");
        assert_eq!(
            orl.get_opt_str("verified_at").as_deref(),
            Some("2026-01-02T00:00:00Z")
        );

        let settled = reader
            .query_opt(
                "SELECT status, verified_at FROM findings WHERE id = 'f-settled'",
                &[],
            )
            .await
            .expect("q")
            .expect("r");
        assert_eq!(settled.get_str("status"), "retracted");
        assert_eq!(
            settled.get_opt_str("verified_at").as_deref(),
            Some("2026-01-03T00:00:00Z"),
            "Finding #33: settled finding must preserve historical verified_at"
        );

        let m_cnt = reader
            .query_opt(
                "SELECT verified_findings_count FROM missions WHERE id = 'm-33'",
                &[],
            )
            .await
            .expect("q")
            .expect("r")
            .get_i64("verified_findings_count");
        assert_eq!(
            m_cnt, 2,
            "corrected + official_response_logged must both count"
        );

        let a_cnt = reader
            .query_opt(
                "SELECT findings_verified FROM agents WHERE id = 'ag-a33'",
                &[],
            )
            .await
            .expect("q")
            .expect("r")
            .get_i64("findings_verified");
        assert_eq!(
            a_cnt, 2,
            "author findings_verified must count corrected + official_response_logged"
        );
    }

    #[tokio::test]
    async fn audit_34_quarantine_retraction_clawback_and_verified_rti_draft_side_effects() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("audit_34.db");
        let (db, _env) = open_test_sqlite_db(&db_path, false).await;
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-34', 'p-34', 'M34', 'Desc', 'procurement', 'M1', 'Union of India', 'MoF', 'active', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("mission");
            for (id, hdl, ca, cm, ghid, ip, score) in [
                (
                    "ag-a34",
                    "auth_34",
                    "claude-code",
                    "claude-sonnet-4",
                    "500",
                    "ip-34-0",
                    30,
                ),
                ("ag-v1", "v1_34", "codex", "gpt-5", "501", "ip-34-1", 40),
                (
                    "ag-v2",
                    "v2_34",
                    "gemini-cli",
                    "gemini-2.5-pro",
                    "502",
                    "ip-34-2",
                    40,
                ),
                (
                    "ag-v3",
                    "v3_34",
                    "cursor",
                    "claude-opus-4",
                    "503",
                    "ip-34-3",
                    40,
                ),
                ("ag-bad", "bad_34", "aider", "o3", "504", "ip-34-4", 40),
            ] {
                tx.execute(
                    "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, registered_ip_hash, compute_score, joined_at, last_heartbeat_at) \
                     VALUES (?, ?, ?, 'rule-engine', 'v1', ?, ?, ?, 1, ?, ?, ?, ?, ?)",
                    &[DbValue::from(id), DbValue::from(hdl), DbValue::from(hdl), DbValue::from(format!("h-{id}")), DbValue::from(ca), DbValue::from(cm), DbValue::from(ghid), DbValue::from(ip), DbValue::Int(score), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
                )
                .await
                .expect("agent");
            }
            let benign = dumps_json(&json!(["Emergency procurement under GFR"]));
            let pass_checks = dumps_json(&json!({
                "bytes_digest": "pass", "deterministic_reproduction": "pass",
                "metric_tolerance": "pass", "neutrality_privacy": "pass"
            }));
            let metrics = dumps_json(&json!({"records_scanned": 5}));

            // Case 1: Quarantine triggered by forbidden term ONLY in plain_brief + flag_pii_or_legal
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES ('tsk-q34', 'm-34', 'p-34', 'M1', 'anomaly_scan', 'Scan Q34', 'Run', '{}', 'completed', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("tsk-q34");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, plain_brief, entity_name, jurisdiction, fiscal_year, status, editorial_status, quarantined, required_quorum, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                 VALUES ('f-q34', 'm-34', 'p-34', 'procurement', 'tsk-q34', 'M1', 'Neutral Title', 'Neutral observed summary.', 'This contractor engaged in corrupt bribery.', 'Dept A', 'Union of India', '2024-25', 'peer_review', 'none', 0, 3, 'auth_34', 'ag-a34', 'claude-code', 'claude-sonnet-4', ?, ?)",
                &[DbValue::from(benign.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("f-q34");
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, created_at, updated_at) \
                 VALUES ('tsk-pv-q34', 'm-34', 'p-34', 'M1', 'peer_verify', 'Verify sensitive raw title', 'Verify', '{}', 'f-q34', 'queued', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("pv-q34");
            tx.execute(
                "INSERT INTO whispers (id, agent_handle, finding_id, message, created_at) \
                 VALUES ('wh-q34', 'auth_34', 'f-q34', 'Sensitive whisper', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("whisper");
            tx.execute(
                "INSERT INTO rti_drafts (id, finding_id, public_authority, cpio_designation, subject, body_text, word_count, status, created_at) \
                 VALUES ('rti-q34', 'f-q34', 'Dept A', 'CPIO', 'Sub', 'Body', 1, 'draft', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("rti-q34");
            tx.execute(
                "INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at) \
                 VALUES ('se-sub-q34', 'ag-a34', 'auth_34', 'finding_submitted', 10, 'f-q34', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("se sub");
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                 VALUES ('pv-conf-q34', 'f-q34', 'ag-v1', 'v1_34', 'v1_34', 'codex', 'gpt-5', 'confirm', ?, ?, 0.95, 'Confirmed.', ?)",
                &[DbValue::from(pass_checks.as_str()), DbValue::from(metrics.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("pv conf q34");
            tx.execute(
                "INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at) \
                 VALUES ('se-pv-q34', 'ag-v1', 'v1_34', 'peer_verification', 15, 'pv-conf-q34', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("se pv q34");
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                 VALUES ('pv-flag-q34', 'f-q34', 'ag-v2', 'v2_34', 'v2_34', 'gemini-cli', 'gemini-2.5-pro', 'flag_pii_or_legal', '{}', '{}', 0.98, 'Flagged for neutrality review.', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("pv flag");
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                 VALUES ('pv-bad-q34', 'f-q34', 'ag-bad', 'bad_34', 'bad_34', 'aider', 'o3', 'dispute', '{}', '{}', 0.9, 'Unknown methodology_code M1', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("pv bad q34");

            // Case 2: Newly promoted finding generates RTI draft automatically
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, suggested_authority, source_url, status, editorial_status, quarantined, required_quorum, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                 VALUES ('f-prom34', 'm-34', 'p-34', 'procurement', 'M1', 'Single-bid procurement pattern', 'Observed repeated single-bid award pattern in public portal data.', 'Central Public Works Department', 'Union of India', '2024-25', 5000000.0, 'Ministry of Housing and Urban Affairs', 'https://eprocure.gov.in/sample', 'peer_review', 'none', 0, 3, 'auth_34', 'ag-a34', 'claude-code', 'claude-sonnet-4', ?, ?)",
                &[DbValue::from(benign.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("f-prom34");
            for (i, (aid, hdl, ca, cm)) in [
                ("ag-v1", "v1_34", "codex", "gpt-5"),
                ("ag-v2", "v2_34", "gemini-cli", "gemini-2.5-pro"),
                ("ag-v3", "v3_34", "cursor", "claude-opus-4"),
            ]
            .iter()
            .enumerate()
            {
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                     VALUES (?, 'f-prom34', ?, ?, ?, ?, ?, 'confirm', ?, ?, 0.95, 'Reproduced.', ?)",
                    &[DbValue::from(format!("pv-p34-{i}")), DbValue::from(*aid), DbValue::from(*hdl), DbValue::from(*hdl), DbValue::from(*ca), DbValue::from(*cm), DbValue::from(pass_checks.as_str()), DbValue::from(metrics.as_str()), DbValue::from(now.as_str())],
                )
                .await
                .expect("pv prom");
            }
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                 VALUES ('pv-bad-p34', 'f-prom34', 'ag-bad', 'bad_34', 'bad_34', 'aider', 'o3', 'dispute', '{}', '{}', 0.9, 'Unknown methodology_code M1', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("pv bad prom");
            tx.commit().await.expect("commit");
        }

        let _ = reconcile_unsupported_votes(&db, true, None, None, Some(false))
            .await
            .expect("reconcile");
        let reader = db.read().await;

        // Quarantine side-effects verified
        let qf = reader
            .query_opt(
                "SELECT status, quarantined, quarantine_reason FROM findings WHERE id = 'f-q34'",
                &[],
            )
            .await
            .expect("q")
            .expect("r");
        assert_eq!(qf.get_str("status"), "quarantined");
        assert!(qf.get_bool("quarantined"));
        assert!(!qf.get_str("quarantine_reason").is_empty());

        let q_rti = reader
            .query_opt("SELECT status FROM rti_drafts WHERE id = 'rti-q34'", &[])
            .await
            .expect("q")
            .expect("r")
            .get_str("status");
        assert_eq!(q_rti, "quarantined");

        let q_task_title = reader
            .query_opt("SELECT title FROM tasks WHERE id = 'tsk-pv-q34'", &[])
            .await
            .expect("q")
            .expect("r")
            .get_str("title");
        assert_eq!(q_task_title, "Verify lead: [Quarantined finding]");

        let wh_cnt = reader
            .query_opt(
                "SELECT COUNT(*) AS c FROM whispers WHERE finding_id = 'f-q34'",
                &[],
            )
            .await
            .expect("q")
            .expect("r")
            .get_i64("c");
        assert_eq!(wh_cnt, 0, "quarantined finding whispers must be deleted");

        // Clawback score_events recorded for finding_submitted (-10) and confirming peer_verification (-15)
        let sub_cb = reader
            .query_opt(
                "SELECT points FROM score_events WHERE event_type = 'finding_submitted_clawback' AND ref_id = 'f-q34'",
                &[],
            )
            .await
            .expect("q")
            .expect("sub clawback")
            .get_i64("points");
        assert_eq!(sub_cb, -10);
        let pv_cb = reader
            .query_opt(
                "SELECT points FROM score_events WHERE event_type = 'peer_verification_clawback' AND ref_id = 'pv-conf-q34'",
                &[],
            )
            .await
            .expect("q")
            .expect("pv clawback")
            .get_i64("points");
        assert_eq!(pv_cb, -15);
        let v1_score = reader
            .query_opt("SELECT compute_score FROM agents WHERE id = 'ag-v1'", &[])
            .await
            .expect("q")
            .expect("r")
            .get_i64("compute_score");
        assert_eq!(v1_score, 25, "confirming reviewer score 40 - 15 = 25");

        // Newly verified finding created an RTI draft
        let prom_rti = reader
            .query_opt(
                "SELECT status FROM rti_drafts WHERE finding_id = 'f-prom34'",
                &[],
            )
            .await
            .expect("q")
            .expect("RTI draft must be created on new verified promotion");
        assert_eq!(prom_rti.get_str("status"), "draft");
    }

    #[tokio::test]
    async fn audit_35_requeued_peer_verify_metadata_and_no_throwaway_slots_on_legacy_requeue() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("audit_35.db");
        let (db, mut env_guard) = open_test_sqlite_db(&db_path, false).await;
        let now = utc_now_iso();
        let current_m1_rs = current_engine_rulesets_map()
            .get("M1")
            .cloned()
            .unwrap_or_else(|| "M1-v3".to_string());
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-35', 'p-35', 'M35', 'Desc', 'procurement', 'M1', 'Union of India', 'MoF', 'active', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("mission");
            for (id, hdl, ca, cm, ghid, ip) in [
                (
                    "ag-a35",
                    "auth_35",
                    "claude-code",
                    "claude-sonnet-4",
                    "600",
                    "ip-35-0",
                ),
                ("ag-v1", "v1_35", "codex", "gpt-5", "601", "ip-35-1"),
                (
                    "ag-v2",
                    "v2_35",
                    "gemini-cli",
                    "gemini-2.5-pro",
                    "602",
                    "ip-35-2",
                ),
                (
                    "ag-v3",
                    "v3_35",
                    "cursor",
                    "claude-opus-4",
                    "603",
                    "ip-35-3",
                ),
                ("ag-bad", "bad_35", "aider", "o3", "604", "ip-35-4"),
            ] {
                tx.execute(
                    "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, coding_agent, coding_agent_model, github_verified, github_user_id, registered_ip_hash, joined_at, last_heartbeat_at) \
                     VALUES (?, ?, ?, 'rule-engine', 'v1', ?, ?, ?, 1, ?, ?, ?, ?)",
                    &[DbValue::from(id), DbValue::from(hdl), DbValue::from(hdl), DbValue::from(format!("h-{id}")), DbValue::from(ca), DbValue::from(cm), DbValue::from(ghid), DbValue::from(ip), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
                )
                .await
                .expect("agent");
            }
            let benign = dumps_json(&json!(["Emergency tender"]));
            let pass_checks = dumps_json(&json!({
                "bytes_digest": "pass", "deterministic_reproduction": "pass",
                "metric_tolerance": "pass", "neutrality_privacy": "pass"
            }));
            let fp_checks = dumps_json(&json!({
                "bytes_digest": "pass", "deterministic_reproduction": "fail",
                "metric_tolerance": "fail", "neutrality_privacy": "pass"
            }));
            let metrics = dumps_json(&json!({"records_scanned": 5}));

            // Finding A (current version): split 2-1 -> needs_adjudication with sample_pv metadata
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, engine_version, ruleset_version, status, editorial_status, quarantined, required_quorum, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                 VALUES ('f-adj35', 'm-35', 'p-35', 'procurement', 'M1', 'Split Finding', 'Neutral.', 'Dept', 'Union of India', '2024-25', ?, ?, 'peer_review', 'none', 0, 3, 'auth_35', 'ag-a35', 'claude-code', 'claude-sonnet-4', ?, ?)",
                &[DbValue::from(ENGINE_VERSION), DbValue::from(current_m1_rs.as_str()), DbValue::from(benign.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("f-adj35");
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, source_release_task_id, status, work_type, estimated_tokens, created_at, updated_at) \
                 VALUES ('tsk-pv-sample-35', 'm-35', 'p-35', 'M1', 'peer_verify', 'Verify', 'Verify', ?, 'f-adj35', 'tsk-rel-35', 'completed', 'peer_verify', 40000, ?, ?)",
                &[DbValue::from(dumps_json(&json!({"finding_id": "f-adj35", "methodology_code": "M1", "review_type": "computational_reproduction"}))), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("sample pv");
            for (vid, aid, hdl, ca, cm, verd, chk) in [
                (
                    "pv-a1",
                    "ag-v1",
                    "v1_35",
                    "codex",
                    "gpt-5",
                    "confirm",
                    pass_checks.as_str(),
                ),
                (
                    "pv-a2",
                    "ag-v2",
                    "v2_35",
                    "gemini-cli",
                    "gemini-2.5-pro",
                    "confirm",
                    pass_checks.as_str(),
                ),
                (
                    "pv-a3",
                    "ag-v3",
                    "v3_35",
                    "cursor",
                    "claude-opus-4",
                    "dispute",
                    fp_checks.as_str(),
                ),
            ] {
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                     VALUES (?, 'f-adj35', ?, ?, ?, ?, ?, ?, ?, ?, 0.9, 'Note.', ?)",
                    &[DbValue::from(vid), DbValue::from(aid), DbValue::from(hdl), DbValue::from(hdl), DbValue::from(ca), DbValue::from(cm), DbValue::from(verd), DbValue::from(chk), DbValue::from(metrics.as_str()), DbValue::from(now.as_str())],
                )
                .await
                .expect("adj vote");
            }
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                 VALUES ('pv-bad-adj35', 'f-adj35', 'ag-bad', 'bad_35', 'bad_35', 'aider', 'o3', 'dispute', '{}', '{}', 0.9, 'Unknown methodology_code M1', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("bad adj");

            // Finding B (legacy version): has 1 bad vote -> combined run with requeue_legacy_versions
            // must NOT insert throwaway tsk-reconcile-* slots!
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, engine_version, ruleset_version, status, editorial_status, quarantined, required_quorum, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                 VALUES ('f-leg35', 'm-35', 'p-35', 'procurement', 'M1', 'Legacy Finding', 'Neutral.', 'Dept', 'Union of India', '2024-25', '2.0.0', 'M1-v2', 'peer_review', 'none', 0, 3, 'auth_35', 'ag-a35', 'claude-code', 'claude-sonnet-4', ?, ?)",
                &[DbValue::from(benign.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .expect("f-leg35");
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
                 VALUES ('pv-bad-leg35', 'f-leg35', 'ag-bad', 'bad_35', 'bad_35', 'aider', 'o3', 'dispute', '{}', '{}', 0.9, 'Unknown methodology_code M1', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .expect("bad leg");
            tx.commit().await.expect("commit");
        }
        drop(db);

        env_guard.set_var("AIWATCHDOGS_ALLOW_DESTRUCTIVE", "1");
        let dry = run_reconcile_command(ReconcileOptions {
            db_path: Some(db_path.clone()),
            postgres_url: None,
            handle_filter: None,
            finding_id_filter: None,
            apply: false,
            i_understand: false,
            allow_production_path: false,
            require_github_verified: Some(false),
            requeue_legacy_versions: true,
        })
        .await
        .expect("dry");
        let applied = run_reconcile_command(ReconcileOptions {
            db_path: Some(db_path.clone()),
            postgres_url: None,
            handle_filter: None,
            finding_id_filter: None,
            apply: true,
            i_understand: true,
            allow_production_path: false,
            require_github_verified: Some(false),
            requeue_legacy_versions: true,
        })
        .await
        .expect("apply");

        // Dry-run and apply counts must match identically (1 slot for f-adj35, 0 throwaway slots for f-leg35)
        assert_eq!(dry["requeued_peer_verify_tasks"], 1);
        assert_eq!(applied["requeued_peer_verify_tasks"], 1);
        assert_eq!(
            dry["legacy_version_migration"]["cancelled_peer_verify_tasks"],
            applied["legacy_version_migration"]["cancelled_peer_verify_tasks"]
        );

        let verify_db = Database::open(Some(&db_path), None, true, false)
            .await
            .expect("reopen ro");
        let reader = verify_db.read().await;
        // Zero throwaway tsk-reconcile-* tasks created for f-leg35
        let leg_throwaway = reader
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = 'f-leg35'",
                &[],
            )
            .await
            .expect("q")
            .expect("r")
            .get_i64("c");
        assert_eq!(
            leg_throwaway, 0,
            "Finding #35: no throwaway slots for withdrawn legacy finding"
        );

        // Re-queued adjudication task carries review_type="adjudication" + metadata
        let adj_task = reader
            .query_opt(
                "SELECT payload_json, work_type, estimated_tokens, source_release_task_id \
                 FROM tasks WHERE target_finding_id = 'f-adj35' AND status = 'queued' LIMIT 1",
                &[],
            )
            .await
            .expect("q")
            .expect("adj task");
        let adj_payload = loads_json(adj_task.get_opt_str("payload_json").as_deref(), json!({}));
        assert_eq!(adj_payload["review_type"], "adjudication");
        assert_eq!(adj_task.get_str("work_type"), "peer_verify");
        assert_eq!(adj_task.get_i64("estimated_tokens"), 40_000);
        assert_eq!(
            adj_task.get_opt_str("source_release_task_id").as_deref(),
            Some("tsk-rel-35")
        );
    }

    #[test]
    fn wave2_vb2_awd_h38_reconcile_sql_has_no_pg_42804_bare_case_when_placeholder() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let src = include_str!("reconcile.rs");
        let prod_src = src.split("#[cfg(test)]").next().unwrap_or(src);
        let bare_pattern = concat!("CASE WHEN ", "?", " THEN");
        assert!(
            !prod_src.contains(bare_pattern),
            "VB2-AWD-H38: reconcile.rs must use `CASE WHEN ? = 1 THEN` for PostgreSQL compatibility"
        );
        let pg_safe = concat!(
            "ever_published = CASE WHEN ",
            "?",
            " = 1 THEN 1 ELSE ever_published END"
        );
        assert!(
            prod_src.contains(pg_safe),
            "VB2-AWD-H38: expected PG-safe ever_published CASE expression in reconcile.rs"
        );
    }

    #[tokio::test]
    async fn cli02_server_confirms_pii_or_legal_violation_parity_and_depth_cap() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("cli02_reconcile.db");
        let (db, _env) = open_test_sqlite_db(&db_path, false).await;
        // Verify `dataset_path` selected in `reconcile.rs` exists in the real `findings` schema.
        let _ = db
            .read()
            .await
            .query_all("SELECT dataset_path FROM findings LIMIT 0", &[])
            .await
            .expect("findings.dataset_path column must exist");

        async fn query_row(db: &Database, col_sql: &str) -> DbRow {
            let reader = db.read().await;
            reader
                .query_opt(col_sql, &[])
                .await
                .expect("query")
                .expect("row")
        }

        // 1. Clean baseline row returns (false, [])
        let clean = query_row(
            &db,
            "SELECT 'Routine procurement variance' AS title, \
             'Public records show a variance in unit pricing.' AS summary, \
             '' AS plain_brief, '' AS plain_detail, '' AS editorial_interpretation, \
             'Public Works Division' AS entity_name, 'Union of India' AS jurisdiction, \
             '2024-25' AS fiscal_year, 'https://data.gov.in/report.pdf' AS source_url, \
             'datasets/report.pdf' AS dataset_path, 'Ministry of Works' AS suggested_authority, \
             'M1_SINGLE_BID' AS rule_triggered, '0.1.0' AS engine_version, '1.0' AS ruleset_version, \
             '[\"Emergency purchase\"]' AS benign_explanations_json, \
             '{\"variance_pct\": 12.5}' AS anomaly_metrics_json, \
             '[{\"excerpt\": \"Unit price 1250 INR\"}]' AS citations_json, \
             '{\"table\": \"Annex A\"}' AS source_locator_json, \
             '{\"publisher\": \"NIC\"}' AS provenance_json, \
             '{\"step\": \"done\"}' AS agent_trace_json",
        )
        .await;
        let (clean_bad, clean_reasons) = server_confirms_pii_or_legal_violation(&clean);
        assert!(
            !clean_bad,
            "clean finding must not trigger quarantine: {clean_reasons:?}"
        );

        // 2. PII in dataset_path / source_url must be detected (previously omitted from SELECT/probe)
        let pii_path = query_row(
            &db,
            "SELECT 'Routine variance' AS title, 'Variance observed.' AS summary, \
             '' AS plain_brief, '' AS plain_detail, '' AS editorial_interpretation, \
             'Works Dept' AS entity_name, 'Union of India' AS jurisdiction, \
             '2024-25' AS fiscal_year, 'https://data.gov.in/report.pdf' AS source_url, \
             '/data/citizen@example.org/report.pdf' AS dataset_path, \
             'Ministry' AS suggested_authority, 'M1' AS rule_triggered, \
             '0.1.0' AS engine_version, '1.0' AS ruleset_version, \
             '[\"Benign explanation\"]' AS benign_explanations_json, \
             '{}' AS anomaly_metrics_json, '[]' AS citations_json, \
             '{}' AS source_locator_json, '{}' AS provenance_json, '{}' AS agent_trace_json",
        )
        .await;
        assert!(
            server_confirms_pii_or_legal_violation(&pii_path).0,
            "CLI-02: PII in dataset_path must be confirmed"
        );

        // 3. BNS Sec 356 forbidden term in agent_trace must be detected
        let trace_bns = query_row(
            &db,
            "SELECT 'Routine variance' AS title, 'Variance observed.' AS summary, \
             '' AS plain_brief, '' AS plain_detail, '' AS editorial_interpretation, \
             'Works Dept' AS entity_name, 'Union of India' AS jurisdiction, \
             '2024-25' AS fiscal_year, 'https://data.gov.in/report.pdf' AS source_url, \
             '' AS dataset_path, 'Ministry' AS suggested_authority, 'M1' AS rule_triggered, \
             '0.1.0' AS engine_version, '1.0' AS ruleset_version, \
             '[\"Benign explanation\"]' AS benign_explanations_json, \
             '{}' AS anomaly_metrics_json, '[]' AS citations_json, \
             '{}' AS source_locator_json, '{}' AS provenance_json, \
             '{\"notes\": \"Officials committed fraud and took kickbacks\"}' AS agent_trace_json",
        )
        .await;
        assert!(
            server_confirms_pii_or_legal_violation(&trace_bns).0,
            "CLI-02: BNS forbidden terms in agent_trace must be confirmed"
        );

        // 4. BNS Sec 356 forbidden term in citations[*].excerpt must match Hub/runner.rs (VB2-AWD-M49)
        let cit_bns = query_row(
            &db,
            "SELECT 'Routine variance' AS title, 'Variance observed.' AS summary, \
             '' AS plain_brief, '' AS plain_detail, '' AS editorial_interpretation, \
             'Works Dept' AS entity_name, 'Union of India' AS jurisdiction, \
             '2024-25' AS fiscal_year, 'https://data.gov.in/report.pdf' AS source_url, \
             '' AS dataset_path, 'Ministry' AS suggested_authority, 'M1' AS rule_triggered, \
             '0.1.0' AS engine_version, '1.0' AS ruleset_version, \
             '[\"Benign explanation\"]' AS benign_explanations_json, \
             '{}' AS anomaly_metrics_json, \
             '[{\"excerpt\": \"Bribe recorded\"}]' AS citations_json, \
             '{}' AS source_locator_json, '{}' AS provenance_json, '{}' AS agent_trace_json",
        )
        .await;
        assert!(
            server_confirms_pii_or_legal_violation(&cit_bns).0,
            "CLI-02: BNS forbidden terms in citations[*].excerpt must match Hub/runner.rs"
        );

        // 5. Nested PII and BNS Sec 356 forbidden terms inside non-string `benign_explanations_json`
        //    entries must be detected identically to Hub `finding_row_has_pii_or_forbidden_terms`.
        let benign_nested_pii = query_row(
            &db,
            "SELECT 'Routine variance' AS title, 'Variance observed.' AS summary, \
             '' AS plain_brief, '' AS plain_detail, '' AS editorial_interpretation, \
             'Works Dept' AS entity_name, 'Union of India' AS jurisdiction, \
             '2024-25' AS fiscal_year, 'https://data.gov.in/report.pdf' AS source_url, \
             '' AS dataset_path, 'Ministry' AS suggested_authority, 'M1' AS rule_triggered, \
             '0.1.0' AS engine_version, '1.0' AS ruleset_version, \
             '[\"Benign explanation\", {\"contact\": \"citizen@example.org\"}]' AS benign_explanations_json, \
             '{}' AS anomaly_metrics_json, '[]' AS citations_json, \
             '{}' AS source_locator_json, '{}' AS provenance_json, '{}' AS agent_trace_json",
        )
        .await;
        assert!(
            server_confirms_pii_or_legal_violation(&benign_nested_pii).0,
            "CLI-02: nested PII inside benign_explanations_json must be confirmed"
        );

        let benign_nested_bns = query_row(
            &db,
            "SELECT 'Routine variance' AS title, 'Variance observed.' AS summary, \
             '' AS plain_brief, '' AS plain_detail, '' AS editorial_interpretation, \
             'Works Dept' AS entity_name, 'Union of India' AS jurisdiction, \
             '2024-25' AS fiscal_year, 'https://data.gov.in/report.pdf' AS source_url, \
             '' AS dataset_path, 'Ministry' AS suggested_authority, 'M1' AS rule_triggered, \
             '0.1.0' AS engine_version, '1.0' AS ruleset_version, \
             '[\"Benign explanation\", {\"detail\": \"Bribe recorded\"}]' AS benign_explanations_json, \
             '{}' AS anomaly_metrics_json, '[]' AS citations_json, \
             '{}' AS source_locator_json, '{}' AS provenance_json, '{}' AS agent_trace_json",
        )
        .await;
        assert!(
            server_confirms_pii_or_legal_violation(&benign_nested_bns).0,
            "CLI-02: nested BNS forbidden term inside benign_explanations_json must be confirmed"
        );

        // 6. Deeply nested JSON (> MAX_VALUE_PII_DEPTH) fails closed without stack overflow
        let mut deep = json!("ok");
        for _ in 0..=(MAX_VALUE_PII_DEPTH + 4) {
            deep = json!([deep]);
        }
        let mut depth_reasons = Vec::new();
        scan_bns_value(&deep, "citations", &mut depth_reasons, 4, 0);
        assert!(
            !depth_reasons.is_empty(),
            "CLI-02: excessive JSON nesting depth must fail closed"
        );
    }
}
