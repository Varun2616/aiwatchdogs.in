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
use std::path::{Path, PathBuf};

use rand::Rng;
use serde_json::{json, Value};
use thiserror::Error;

use aiwatchdogs_core::safety::{contains_pii_in_value, lint_lead_neutrality, scan_forbidden_terms};
use aiwatchdogs_engines::registry::{is_supported_methodology, list_engines, ENGINE_VERSION};
use aiwatchdogs_hub::db::{
    dumps_json, loads_json, utc_now_iso, validate_postgres_url, Database, DbRow, DbValue,
};
use aiwatchdogs_hub::quorum::{
    evaluate_pairwise_quorum, is_unsupported_engine_note, ParticipantIdentity, PeerVoteInput,
    DEFAULT_REQUIRED_QUORUM,
};

pub const AUTHOR_VERIFIED_BONUS_POINTS: i64 = 20;

const VERIFIED_FINDING_STATUSES: &[&str] = &["verified", "rti_filed"];
const SETTLED_FINDING_STATUSES: &[&str] = &[
    "retracted",
    "retracted_false_positive",
    "under_review",
    "quarantined",
    "cleared",
    "resolved_explained",
];
const SETTLED_EDITORIAL_STATUSES: &[&str] = &["restored", "retracted", "quarantined"];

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

fn require_github_verified_quorum_env() -> bool {
    matches!(
        std::env::var("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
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

fn scan_non_quote_bns(val: &Value, prefix: &str, out: &mut Vec<String>, max_reasons: usize) {
    if out.len() >= max_reasons {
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
                scan_non_quote_bns(item, &format!("{prefix}[{i}]"), out, max_reasons);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                // Skip verbatim quoted source excerpts from BNS prose scan
                if matches!(
                    k.as_str(),
                    "quote" | "excerpt" | "verbatim_quote" | "raw_text"
                ) {
                    continue;
                }
                scan_non_quote_bns(v, &format!("{prefix}.{k}"), out, max_reasons);
            }
        }
        _ => {}
    }
}

/// Server-confirmed PII/legal quarantine gate matching `DeskService._server_confirms_pii_or_legal_violation`.
pub fn server_confirms_pii_or_legal_violation(frow: &DbRow) -> (bool, Vec<String>) {
    let mut reasons = Vec::new();
    let title = frow.get_str("title");
    let summary = frow.get_str("summary");
    let editorial_interp = frow.get_str("editorial_interpretation");
    let entity_name = frow.get_str("entity_name");
    let jurisdiction = frow.get_str("jurisdiction");
    let suggested_authority = frow.get_str("suggested_authority");
    let rule_triggered = frow.get_str("rule_triggered");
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
    let agent_trace = loads_json(frow.get_opt_str("agent_trace_json").as_deref(), json!({}));

    let pii_probe = json!({
        "title": title,
        "summary": summary,
        "editorial_interpretation": editorial_interp,
        "entity_name": entity_name,
        "jurisdiction": jurisdiction,
        "suggested_authority": suggested_authority,
        "rule_triggered": rule_triggered,
        "benign_explanations": benign_list,
        "anomaly_metrics": anomaly_metrics,
        "citations": citations,
        "source_locator": source_locator,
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
            ("editorial_interpretation", &editorial_interp),
            ("entity_name", &entity_name),
            ("jurisdiction", &jurisdiction),
            ("suggested_authority", &suggested_authority),
            ("rule_triggered", &rule_triggered),
        ] {
            for term in scan_forbidden_terms(text) {
                if reasons.len() < 4 {
                    reasons.push(format!("Forbidden term '{term}' in {label}"));
                }
            }
        }
        scan_non_quote_bns(&citations, "citations", &mut reasons, 4);
        scan_non_quote_bns(&anomaly_metrics, "anomaly_metrics", &mut reasons, 4);
        scan_non_quote_bns(&source_locator, "source_locator", &mut reasons, 4);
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

/// Core reconciliation engine runnable directly against an open `Database` (read-only for preview, rw for apply).
pub async fn reconcile_unsupported_votes(
    db: &Database,
    apply: bool,
    handle_filter: Option<&str>,
    finding_id_filter: Option<&str>,
    require_github_verified: Option<bool>,
) -> Result<Value, ReconcileError> {
    let clean_handle = handle_filter
        .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let clean_fid = finding_id_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let req_gh = require_github_verified.unwrap_or_else(require_github_verified_quorum_env);

    let mut clauses = vec!["1=1".to_string()];
    let mut params: Vec<DbValue> = Vec::new();
    if let Some(ref hdl) = clean_handle {
        clauses.push(
            "(LOWER(TRIM(COALESCE(pv.contributor_id, ''))) = ? OR LOWER(TRIM(COALESCE(pv.verifier_handle, ''))) = ?)"
                .to_string(),
        );
        params.push(DbValue::from(hdl.as_str()));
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

async fn run_reconcile_body(
    mut conn: ReconcileConn<'_, '_>,
    apply: bool,
    select_pv_sql: &str,
    select_pv_params: &[DbValue],
    req_gh: bool,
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
                "SELECT f.id, f.mission_id, f.mission_slug, f.methodology_code, f.title, \
                 f.summary, f.editorial_interpretation, f.entity_name, f.jurisdiction, \
                 f.suggested_authority, f.rule_triggered, f.benign_explanations_json, \
                 f.anomaly_metrics_json, f.citations_json, f.source_locator_json, f.agent_trace_json, \
                 f.status, f.editorial_status, f.quarantined, f.required_quorum, f.verified_at, \
                 f.submitted_by, f.submitted_by_agent_id, \
                 f.submitted_coding_agent, f.submitted_coding_agent_model, \
                 fa.github_verified AS author_gh_verified, \
                 fa.github_user_id AS author_gh_uid, \
                 fa.registered_ip_hash AS author_ip_hash \
                 FROM findings f \
                 LEFT JOIN agents fa \
                   ON fa.id = f.submitted_by_agent_id \
                   OR (f.submitted_by_agent_id IS NULL AND LOWER(TRIM(fa.handle)) = LOWER(TRIM(f.submitted_by))) \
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
                 LEFT JOIN agents pva ON pva.id = pv.verifier_node_id \
                 WHERE pv.finding_id = ? \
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
        let ph = vec!["?"; removed_ids.len()].join(",");
        let removed_params: Vec<DbValue> = removed_ids
            .iter()
            .map(|id| DbValue::from(id.as_str()))
            .collect();

        // Compute exact score deductions from actual score_events rows keyed by agent_id!
        let se_sql = format!(
            "SELECT se.id, se.agent_id, se.agent_handle, se.points, se.ref_id \
             FROM score_events se \
             WHERE se.event_type = 'peer_verification' AND se.ref_id IN ({ph})"
        );
        let se_rows = conn.query_all(&se_sql, &removed_params).await?;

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
                            let c = rv.get_str("contributor_id").trim().to_ascii_lowercase();
                            if !c.is_empty() {
                                c
                            } else {
                                rv.get_str("verifier_handle").trim().to_ascii_lowercase()
                            }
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
            let vhdl = {
                let c = v.get_str("contributor_id").trim().to_ascii_lowercase();
                if !c.is_empty() {
                    c
                } else {
                    v.get_str("verifier_handle").trim().to_ascii_lowercase()
                }
            };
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

        let (new_status, new_editorial, new_quarantined) = if settled {
            (old_status.clone(), old_editorial.clone(), old_quarantined)
        } else {
            let server_confirmed_pii_legal = if qres.has_pii_or_legal_flag {
                server_confirms_pii_or_legal_violation(&frow).0
            } else {
                false
            };

            if qres.has_pii_or_legal_flag && server_confirmed_pii_legal {
                ("quarantined".to_string(), "quarantined".to_string(), true)
            } else {
                let ne = if qres.has_pii_or_legal_flag && old_editorial == "none" {
                    "under_review".to_string()
                } else {
                    old_editorial.clone()
                };
                let ns = if qc >= required && cons >= 0.75 && (dc == 0 || qc >= required.max(3)) {
                    if old_status == "rti_filed" {
                        "rti_filed".to_string()
                    } else {
                        "verified".to_string()
                    }
                } else if dc >= 2 && cons < 0.5 {
                    if qres.all_fp {
                        "retracted_false_positive".to_string()
                    } else {
                        "disputed".to_string()
                    }
                } else {
                    "peer_review".to_string()
                };
                (ns, ne, old_quarantined)
            }
        };

        let was_verified =
            VERIFIED_FINDING_STATUSES.contains(&old_status.as_str()) && !old_quarantined;
        let is_verified =
            VERIFIED_FINDING_STATUSES.contains(&new_status.as_str()) && !new_quarantined;

        let open_pv_row = conn
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' AND status IN ('queued', 'claimed')",
                &[DbValue::from(fid.as_str())],
            )
            .await?;
        let open_pv = open_pv_row
            .map(|r| r.get_i64("c").max(0) as usize)
            .unwrap_or(0);
        let needed_slots = if !settled && new_status == "peer_review" {
            required.saturating_sub(qc).saturating_sub(open_pv)
        } else {
            0
        };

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
        }));

        if apply {
            if !removed_ids.is_empty() {
                conn.execute(
                    &format!("DELETE FROM peer_verifications WHERE id IN ({ph})"),
                    &removed_params,
                )
                .await?;
                conn.execute(
                    &format!(
                        "DELETE FROM score_events WHERE event_type = 'peer_verification' AND ref_id IN ({ph})"
                    ),
                    &removed_params,
                )
                .await?;
            }

            let existing_verified_at = frow
                .get_opt_str("verified_at")
                .filter(|s| !s.trim().is_empty());
            let new_verified_at: Option<String> = if is_verified {
                existing_verified_at.or_else(|| Some(now.clone()))
            } else {
                None
            };

            conn.execute(
                "UPDATE findings \
                 SET confirm_count = ?, dispute_count = ?, verification_score = ?, \
                     status = ?, editorial_status = ?, quarantined = ?, verified_at = ? \
                 WHERE id = ?",
                &[
                    DbValue::from(qc as i64),
                    DbValue::from(dc as i64),
                    DbValue::from(cons),
                    DbValue::from(new_status.as_str()),
                    DbValue::from(new_editorial.as_str()),
                    DbValue::from(new_quarantined),
                    DbValue::from(new_verified_at),
                    DbValue::from(fid.as_str()),
                ],
            )
            .await?;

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
                } else if !was_verified && is_verified && !author_handle.is_empty() {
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
            }

            if needed_slots > 0 {
                let sample_pv = conn
                    .query_opt(
                        "SELECT payload_json, dataset_key, financial_quantity_type FROM tasks \
                         WHERE target_finding_id = ? AND task_type = 'peer_verify' \
                         ORDER BY created_at DESC LIMIT 1",
                        &[DbValue::from(fid.as_str())],
                    )
                    .await?;
                let method = frow.get_str("methodology_code");
                let pv_payload_str = sample_pv
                    .as_ref()
                    .and_then(|r| r.get_opt_str("payload_json"))
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| {
                        dumps_json(&json!({"finding_id": fid, "methodology_code": method}))
                    });
                let sample_dkey = sample_pv
                    .as_ref()
                    .map(|r| r.get_str("dataset_key"))
                    .unwrap_or_default();
                let sample_fqt = sample_pv
                    .as_ref()
                    .map(|r| r.get_str("financial_quantity_type"))
                    .unwrap_or_default();
                let mut excluded_handles: Vec<String> = qres.voter_handles.into_iter().collect();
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
                             excluded_handles_json, status, dataset_key, financial_quantity_type, \
                             created_at, updated_at \
                         ) VALUES (?, ?, ?, ?, 'peer_verify', ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?)",
                        &[
                            DbValue::from(tid),
                            DbValue::from(mission_id.as_str()),
                            DbValue::from(mission_slug.as_str()),
                            DbValue::from(method.as_str()),
                            DbValue::from(t_title),
                            DbValue::from("Re-queued after voiding unsupported-engine peer verification vote."),
                            DbValue::from(pv_payload_str.as_str()),
                            DbValue::from(fid.as_str()),
                            DbValue::from(excluded_json.as_str()),
                            DbValue::from(sample_dkey.as_str()),
                            DbValue::from(sample_fqt.as_str()),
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
                     WHERE mission_id = ? AND status IN ('verified', 'rti_filed') AND COALESCE(quarantined, 0) = 0",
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
                           AND status IN ('verified', 'rti_filed') AND COALESCE(quarantined, 0) = 0",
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
                           AND status IN ('verified', 'rti_filed') AND COALESCE(quarantined, 0) = 0",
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
    let current_rulesets: HashMap<String, String> = list_engines()
        .into_iter()
        .filter(|e| is_supported_methodology(&e.code))
        .map(|e| (e.code.to_ascii_uppercase(), e.ruleset_version))
        .collect();
    let clean_fid = finding_id_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let (sql, params): (String, Vec<DbValue>) = if let Some(ref fid) = clean_fid {
        (
            "SELECT id, task_id, methodology_code, engine_version, ruleset_version, \
                    status, editorial_status, quarantined \
             FROM findings \
             WHERE status = 'peer_review' AND COALESCE(quarantined, 0) = 0 AND id = ? \
             ORDER BY created_at ASC, id ASC"
                .to_string(),
            vec![DbValue::from(fid.as_str())],
        )
    } else {
        (
            "SELECT id, task_id, methodology_code, engine_version, ruleset_version, \
                    status, editorial_status, quarantined \
             FROM findings \
             WHERE status = 'peer_review' AND COALESCE(quarantined, 0) = 0 \
             ORDER BY created_at ASC, id ASC"
                .to_string(),
            Vec::new(),
        )
    };

    if apply {
        let mut tx = db
            .tx()
            .await
            .map_err(|e| ReconcileError::Db(e.to_string()))?;
        let report = run_legacy_version_reconcile_body(
            ReconcileConn::Tx(&mut tx),
            true,
            &sql,
            &params,
            &current_rulesets,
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
            &sql,
            &params,
            &current_rulesets,
        )
        .await
    }
}

async fn run_legacy_version_reconcile_body(
    mut conn: ReconcileConn<'_, '_>,
    apply: bool,
    select_sql: &str,
    select_params: &[DbValue],
    current_rulesets: &HashMap<String, String>,
) -> Result<Value, ReconcileError> {
    let rows = conn.query_all(select_sql, select_params).await?;
    let now = utc_now_iso();

    let mut stranded_findings: Vec<Value> = Vec::new();
    let mut cancelled_peer_verify_tasks: usize = 0;
    let mut requeued_parent_tasks: usize = 0;
    let mut mission_completed_decrements: usize = 0;
    let mut agent_tasks_decrements: usize = 0;
    let mut requeued_parent_ids: BTreeSet<String> = BTreeSet::new();

    for row in &rows {
        let status = row.get_str("status");
        let editorial = {
            let e = row.get_str("editorial_status");
            if e.is_empty() {
                "none".to_string()
            } else {
                e
            }
        };
        if row.get_bool("quarantined") || is_editorially_settled(&status, &editorial) {
            continue;
        }
        let method = row.get_str("methodology_code").trim().to_ascii_uppercase();
        let Some(current_rs) = current_rulesets.get(&method) else {
            continue;
        };
        let found_rs = row.get_str("ruleset_version").trim().to_string();
        let found_ev = row.get_str("engine_version").trim().to_string();
        let rs_mismatch = !found_rs.is_empty() && !found_rs.eq_ignore_ascii_case(current_rs);
        let ev_mismatch = !found_ev.is_empty() && !found_ev.eq_ignore_ascii_case(ENGINE_VERSION);
        if !rs_mismatch && !ev_mismatch {
            continue;
        }

        let fid = row.get_str("id");
        let parent_tid = row
            .get_opt_str("task_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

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
            } else {
                None
            };
        let parent_requeueable = parent_meta.is_some();

        if apply {
            let cancelled = conn
                .execute(
                    "UPDATE tasks \
                     SET status = 'cancelled', lease_id = NULL, lease_expires_at = NULL, updated_at = ? \
                     WHERE target_finding_id = ? AND task_type = 'peer_verify' \
                       AND status IN ('queued', 'claimed')",
                    &[DbValue::from(now.as_str()), DbValue::from(fid.as_str())],
                )
                .await? as usize;
            cancelled_peer_verify_tasks += cancelled;

            conn.execute(
                "UPDATE findings SET status = 'withdrawn' WHERE id = ? AND status = 'peer_review'",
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
                                 available_at = NULL, \
                                 excluded_handles_json = '[]', \
                                 progress_pct = 0, \
                                 output_json = NULL, \
                                 settlement_idempotency_key = NULL, \
                                 settlement_response_json = NULL, \
                                 claim_request_id = NULL, \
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
            "Provide --db <sqlite_path> or --postgres-url <url>.".to_string(),
        ));
    }
    if opts.db_path.is_some() && opts.postgres_url.is_some() {
        return Err(ReconcileError::InvalidArgs(
            "Specify only one of --db or --postgres-url, not both.".to_string(),
        ));
    }

    let pg_url: Option<String> = match opts.postgres_url {
        Some(ref raw) => Some(
            validate_postgres_url(raw).map_err(|e| ReconcileError::InvalidArgs(e.to_string()))?,
        ),
        None => None,
    };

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
        if let Some(ref db_p) = opts.db_path {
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
    } else if let Some(ref db_p) = opts.db_path {
        if !db_p.exists() {
            return Err(ReconcileError::InvalidArgs(format!(
                "SQLite database does not exist: {}",
                db_p.display()
            )));
        }
    }

    if !opts.apply {
        // Strict read-only open: NEVER creates files, NEVER runs migrations!
        let db = Database::open(opts.db_path.as_deref(), pg_url.as_deref(), true, false)
            .await
            .map_err(|e| ReconcileError::Db(e.to_string()))?;
        let mut report = reconcile_unsupported_votes(
            &db,
            false,
            opts.handle_filter.as_deref(),
            opts.finding_id_filter.as_deref(),
            opts.require_github_verified,
        )
        .await?;
        if opts.requeue_legacy_versions {
            let legacy =
                reconcile_legacy_version_findings(&db, false, opts.finding_id_filter.as_deref())
                    .await?;
            if let Some(obj) = report.as_object_mut() {
                obj.insert("legacy_version_migration".to_string(), legacy);
            }
        }
        return Ok(report);
    }

    // Preview read-only first to print exact row counts to stderr before mutating!
    let preview_db = Database::open(opts.db_path.as_deref(), pg_url.as_deref(), true, false)
        .await
        .map_err(|e| ReconcileError::Db(e.to_string()))?;
    let preview = reconcile_unsupported_votes(
        &preview_db,
        false,
        opts.handle_filter.as_deref(),
        opts.finding_id_filter.as_deref(),
        opts.require_github_verified,
    )
    .await?;
    let legacy_preview = if opts.requeue_legacy_versions {
        Some(
            reconcile_legacy_version_findings(
                &preview_db,
                false,
                opts.finding_id_filter.as_deref(),
            )
            .await?,
        )
    } else {
        None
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

    let rw_db = Database::open(opts.db_path.as_deref(), pg_url.as_deref(), false, false)
        .await
        .map_err(|e| ReconcileError::Db(e.to_string()))?;
    let mut report = reconcile_unsupported_votes(
        &rw_db,
        true,
        opts.handle_filter.as_deref(),
        opts.finding_id_filter.as_deref(),
        opts.require_github_verified,
    )
    .await?;
    if opts.requeue_legacy_versions {
        let legacy =
            reconcile_legacy_version_findings(&rw_db, true, opts.finding_id_filter.as_deref())
                .await?;
        if let Some(obj) = report.as_object_mut() {
            obj.insert("legacy_version_migration".to_string(), legacy);
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_production_db_paths() {
        assert!(is_known_production_db_path(Path::new("/app/data/hub.db")));
        assert!(!is_known_production_db_path(Path::new(
            "/tmp/test-reconcile-xyz.db"
        )));
    }

    #[test]
    fn detects_settled_editorial_states() {
        assert!(is_editorially_settled("retracted", "none"));
        assert!(is_editorially_settled("peer_review", "restored"));
        assert!(is_editorially_settled("verified", "corrected"));
        assert!(!is_editorially_settled("peer_review", "none"));
    }

    #[tokio::test]
    async fn a_u3_reconcile_legacy_version_findings_migrates_pre_v3_and_requeues_parent() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("legacy_a_u3.db");
        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("open db");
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
        assert_eq!(pv_status, "cancelled");

        let parent_status = reader
            .query_opt("SELECT status FROM tasks WHERE id = 'tsk-parent-v2'", &[])
            .await
            .expect("q")
            .expect("row")
            .get_str("status");
        assert_eq!(parent_status, "queued");
    }

    #[tokio::test]
    async fn f013_reconcile_clamps_required_quorum_to_default_3() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db_path = tmp.path().join("f013_quorum.db");
        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("open db");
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
            // Legacy finding row storing required_quorum = 2 (< DEFAULT_REQUIRED_QUORUM 3)
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, severity, status, editorial_status, quarantined, required_quorum, confirm_count, dispute_count, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, benign_explanations_json, created_at) \
                 VALUES ('f-q2', 'm-f013', 'f013-proj', 'procurement', 'M1', 'Single bidder pattern', 'Observed neutral procurement pattern.', 'Dept A', 'Union of India', '2024-25', 'medium', 'peer_review', 'none', 0, 2, 2, 1, 'auth_u', 'ag-auth', 'claude-code', 'claude-sonnet-4', ?, ?)",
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
            for (vid, nid, hdl, ca, cm) in [
                ("pv-ok-1", "ag-v1", "ver_1", "codex", "gpt-5"),
                ("pv-ok-2", "ag-v2", "ver_2", "gemini-cli", "gemini-2.5-pro"),
            ] {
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

        let report = reconcile_unsupported_votes(&db, true, None, Some("f-q2"), Some(false))
            .await
            .expect("reconcile");
        assert_eq!(report["deleted_votes_count"], 1);
        assert_eq!(report["requeued_peer_verify_tasks"], 1);
        assert_eq!(report["finding_transitions"][0]["surviving_confirms"], 2);
        assert_eq!(
            report["finding_transitions"][0]["new_status"], "peer_review",
            "F013: 2 confirms must NOT verify finding when required_quorum was 2 (< 3)"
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
        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("open db");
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
}
