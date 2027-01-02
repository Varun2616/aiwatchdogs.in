use super::*;

const MAX_CONCURRENT_MISSION_TASK_SEARCHES: usize = 4;
static MISSION_TASK_SEARCH_SEMAPHORE: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(MAX_CONCURRENT_MISSION_TASK_SEARCHES));

pub(super) const PUBLIC_WHISPER_FILTER_SQL: &str = "\
    (w.finding_id IS NULL OR NOT EXISTS (\
        SELECT 1 FROM findings fw WHERE fw.id = w.finding_id \
        AND (COALESCE(fw.quarantined, 0) != 0 \
             OR fw.status IN ('quarantined', 'retracted', 'retracted_false_positive') \
             OR COALESCE(fw.editorial_status, 'none') IN ('quarantined', 'retracted'))\
    ))";

/// Which activity messages are public. Old ones name the offices in hidden findings.
fn public_whispers_sql() -> String {
    let mut sql = format!(
        "{PUBLIC_WHISPER_FILTER_SQL} AND LOWER(w.agent_handle) NOT IN \
         (SELECT LOWER(ax.handle) FROM agents ax WHERE ax.status = 'removed')"
    );
    if let Some(at) = hidden_before() {
        sql.push_str(&format!(" AND w.created_at >= '{at}'"));
    }
    sql
}

// The mission list and visual summaries must use the same public results.
// Held findings are still accessible to editors through the review flow.
// Uses a 1-shot `NOT IN` backed by partial covering `idx_tasks_retired_or_quar_id_v46`
// instead of a correlated `NOT EXISTS` PK lookup into `tasks` overflow pages.
pub(super) const PROJECT_RESULT_SQL: &str = "\
    COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
    AND COALESCE(f.editorial_status, 'none') NOT IN ('quarantined', 'retracted', 'under_review') \
    AND COALESCE(f.is_demo_sample, 0) = 0 \
    AND (f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN (\
        SELECT tq.id FROM tasks tq \
        WHERE (tq.status = 'retired' OR tq.status = 'quarantined') AND tq.id IS NOT NULL\
    ))";

// A task reports one indivisible scan amount. Withhold it while any
// component is on editorial hold, withdrawn, or identified as a sample.
// TASK_NOT_QUARANTINED_SQL and HIDDEN_RELEASE_TASK_SQL apply alongside this.
// Keep legacy completed tasks without a linked finding eligible.
// Uses a 1-shot `NOT IN` backed by partial covering `idx_findings_hidden_cov_task_v46`
// so `t_agg` and `cov_sql` stay 100% index-only on 2.67+ GB SQLite WAL / PostgreSQL DBs.
const VISIBLE_COVERAGE_SQL: &str = "\
    t.status = 'completed' AND t.task_type != 'peer_verify' AND t.monetary_audited_inr > 0 \
    AND t.id NOT IN (\
        SELECT fc.task_id FROM findings fc WHERE fc.task_id IS NOT NULL AND (\
            fc.is_demo_sample != 0 \
            OR fc.status = 'retracted' OR fc.status = 'retracted_false_positive' \
            OR fc.status = 'under_review' OR fc.status = 'under_editorial_review' \
            OR fc.status = 'editorial_review' \
            OR fc.editorial_status = 'retracted' OR fc.editorial_status = 'under_review'\
        )\
    )";

const FINDING_LIST_ENRICH_SQL: &str = "\
    EXISTS(SELECT 1 FROM peer_verifications pv WHERE pv.finding_id = f.id AND COALESCE(pv.stale, 0) = 1) AS has_stale_pv, \
    EXISTS(SELECT 1 FROM rti_drafts rd WHERE rd.finding_id = f.id AND rd.status NOT IN ('quarantined', 'editorial_hold')) AS has_rti_draft, \
    (SELECT COUNT(*) FROM finding_corrections fc WHERE fc.finding_id = f.id) AS corr_count, \
    (SELECT fc.reviewed_by FROM finding_corrections fc WHERE fc.finding_id = f.id LIMIT 1) AS notice_reviewer, \
    (SELECT fc.summary FROM finding_corrections fc WHERE fc.finding_id = f.id LIMIT 1) AS notice_headline, \
    (SELECT fc.details FROM finding_corrections fc WHERE fc.finding_id = f.id LIMIT 1) AS notice_text";

// Older PostgreSQL servers cannot validate a TEXT column before casting it to
// JSONB. Resolve disclosure in bounded batches there so a single bad legacy row
// cannot break the whole page. Only IDs, never the JSON, return to the database.
async fn legacy_withheld_ids(
    read: &crate::db::DbRead<'_>,
    where_sql: &str,
    filters: &[DbValue],
) -> Result<DbValue, HubError> {
    const BATCH: usize = 256;
    let mut ids = Vec::new();
    let mut params = filters.to_vec();
    loop {
        let next = if params.len() == filters.len() {
            ""
        } else {
            "AND f.id > ?"
        };
        let rows = read
            .query_all(
                &format!(
                    "SELECT f.id, f.methodology_code, f.anomaly_metrics_json FROM findings f \
                      WHERE {where_sql} AND UPPER(TRIM(f.methodology_code)) IN ('P8','OR1') \
                      AND f.monetary_exposure_inr > 0 {next} ORDER BY f.id LIMIT {BATCH}"
                ),
                &params,
            )
            .await?;
        for row in &rows {
            let metrics = loads_json(
                row.get_opt_str("anomaly_metrics_json").as_deref(),
                json!({}),
            );
            if exposure_withheld(&row.get_str("methodology_code"), &metrics) {
                ids.push(row.get_str("id"));
            }
        }
        if rows.len() < BATCH {
            break;
        }
        params.truncate(filters.len());
        params.push(DbValue::from(rows[BATCH - 1].get_str("id")));
    }
    Ok(DbValue::from(dumps_json(&json!(ids))))
}

// Keep these predicates in sync with public_exposure_inr. Only this sort needs
// metrics. Resolve withheld P8/OR1 IDs via partial `idx_findings_p8_or1_exposure_v46`
// so the outer scan over `findings` stays 100% index-only (no full-table JSON reads),
// rank the narrow keys before applying the page boundary, then enrich the selected IDs.
fn largest_findings_sql(
    pg_json_validation: Option<bool>,
    mix_projects: bool,
    where_sql: &str,
) -> String {
    let withheld_cte = if pg_json_validation == Some(false) {
        // The legacy path binds the withheld IDs before the list filters.
        "withheld AS (\
             SELECT json_array_elements_text(CAST(CAST(? AS TEXT) AS JSON)) AS id\
         )"
    } else if pg_json_validation == Some(true) {
        "p8_or1 AS (\
             SELECT fw.id, UPPER(TRIM(fw.methodology_code)) AS methodology_code, \
                    CASE WHEN pg_input_is_valid(fw.anomaly_metrics_json, 'jsonb') \
                         THEN fw.anomaly_metrics_json::jsonb ELSE '{}'::jsonb END AS m \
             FROM findings fw \
             WHERE fw.monetary_exposure_inr > 0 \
               AND UPPER(TRIM(fw.methodology_code)) IN ('P8', 'OR1')\
         ), withheld AS (\
             SELECT id FROM p8_or1 \
             WHERE (methodology_code = 'OR1' AND NOT (\
                     COALESCE(m->'amount_disclosed', 'true'::jsonb) = 'true'::jsonb)) \
                OR (methodology_code = 'P8' AND NOT (\
                     COALESCE(m->'estimated_exposure_inr_verified', 'true'::jsonb) = 'true'::jsonb \
                     AND COALESCE(m->'unverified_estimated_exposure_claimed', 'null'::jsonb) = 'null'::jsonb \
                     AND (m->'estimated_exposure_inr' IS NULL OR (\
                         jsonb_typeof(m->'estimated_exposure_inr') = 'number' \
                         AND m->'estimated_exposure_inr' > '0'::jsonb))))\
         )"
    } else {
        "p8_or1 AS (\
             SELECT fw.id, UPPER(TRIM(fw.methodology_code)) AS methodology_code, \
                    CASE WHEN json_valid(fw.anomaly_metrics_json) \
                         THEN fw.anomaly_metrics_json ELSE '{}' END AS m \
             FROM findings fw \
             WHERE fw.monetary_exposure_inr > 0 \
               AND UPPER(TRIM(fw.methodology_code)) IN ('P8', 'OR1')\
         ), withheld AS (\
             SELECT id FROM p8_or1 \
             WHERE (methodology_code = 'OR1' AND NOT (\
                     COALESCE(json_type(m, '$.amount_disclosed'), 'true') = 'true')) \
                OR (methodology_code = 'P8' AND NOT (\
                     COALESCE(json_type(m, '$.estimated_exposure_inr_verified'), 'true') = 'true' \
                     AND COALESCE(json_type(m, '$.unverified_estimated_exposure_claimed'), 'null') = 'null' \
                     AND (json_type(m, '$.estimated_exposure_inr') IS NULL OR (\
                         json_type(m, '$.estimated_exposure_inr') IN ('integer', 'real') \
                         AND json_extract(m, '$.estimated_exposure_inr') > 0))))\
         )"
    };
    let mix_rank = if mix_projects {
        "ROW_NUMBER() OVER (PARTITION BY mission_slug ORDER BY amount DESC, created_at DESC, id DESC)"
    } else {
        "0"
    };
    format!(
        "WITH {withheld_cte}, amounts AS (\
             SELECT f.id, f.created_at, f.mission_slug, \
                    CASE WHEN COALESCE(f.monetary_exposure_inr, 0) <= 0 THEN 0 \
                         WHEN UPPER(TRIM(f.methodology_code)) IN ('P8', 'OR1') \
                              AND f.id IN (SELECT id FROM withheld) THEN 0 \
                         ELSE COALESCE(f.monetary_exposure_inr, 0) END AS amount \
             FROM findings f WHERE {where_sql}\
         ), paged AS (\
             SELECT id, amount, created_at, {mix_rank} AS mix_rn FROM amounts \
             ORDER BY mix_rn ASC, amount DESC, created_at DESC, id DESC LIMIT ? OFFSET ?\
         ) SELECT f.*, {FINDING_LIST_ENRICH_SQL} FROM paged JOIN findings f ON f.id = paged.id \
         ORDER BY paged.mix_rn ASC, paged.amount DESC, paged.created_at DESC, paged.id DESC"
    )
}

async fn read_canonical_project_json(
    projects_dir: &std::path::Path,
    canon_slug: &str,
    filename: &str,
) -> Option<Value> {
    let slug = canon_slug.trim();
    if slug.is_empty()
        || slug.contains('/')
        || slug.contains('\\')
        || slug.contains("..")
        || slug.contains('\0')
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
    {
        return None;
    }
    let canon_dir = tokio::fs::canonicalize(projects_dir).await.ok()?;
    let candidate = canon_dir.join(slug).join(filename);
    let canon_path = tokio::fs::canonicalize(&candidate).await.ok()?;
    if !canon_path.starts_with(&canon_dir) {
        return None;
    }
    let raw = tokio::fs::read_to_string(canon_path).await.ok()?;
    serde_json::from_str(&raw).ok()
}

fn json_str_nonempty(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn json_val_str_nonempty(val: &Value, key: &str) -> Option<String> {
    val.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn json_val_f64_finite(val: &Value, key: &str) -> Option<f64> {
    val.get(key)
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
}

// A statement can supply estimates in one task and actuals in another.
// The source edition, unlike the comparison year, stays the same in both roles.
fn union_statement_key(doc: &Value, pin: &Value) -> Option<(String, String)> {
    let edition =
        json_val_str_nonempty(doc, "budget").or_else(|| json_val_str_nonempty(doc, "union_budget"));
    let demand = doc.get("demand_no").and_then(|v| {
        v.as_u64()
            .map(|n| n.to_string())
            .or_else(|| json_val_str_nonempty(doc, "demand_no"))
    });
    if let (Some(edition), Some(demand)) = (edition, demand) {
        let demand = demand
            .parse::<u64>()
            .map(|n| n.to_string())
            .unwrap_or(demand);
        return Some((edition.trim_start_matches("FY").trim().to_string(), demand));
    }
    pin.as_str()
        .map(str::trim)
        .filter(|pin| !pin.is_empty())
        .map(|pin| ("sha256".to_string(), pin.to_ascii_lowercase()))
}

fn budget_group_label(method: &str, task: &DbRow, payload: &Value) -> String {
    let jurisdiction = json_val_str_nonempty(payload, "jurisdiction");
    let context = &payload["context"];
    let category = || {
        json_val_str_nonempty(context, "category")
            .or_else(|| json_val_str_nonempty(payload, "category"))
    };
    if method.eq_ignore_ascii_case("M5") {
        return [
            "department",
            "department_name",
            "ministry",
            "ministry_name",
            "demand_name",
            "agency",
        ]
        .iter()
        .find_map(|key| {
            json_val_str_nonempty(context, key).or_else(|| json_val_str_nonempty(payload, key))
        })
        .or_else(category)
        .or(jurisdiction)
        .unwrap_or_else(|| "Public Budgets".to_owned());
    }
    if let Some(explicit) = json_val_str_nonempty(context, "force_category").or_else(category) {
        return explicit;
    }
    let id = task.get_str("id");
    let title = task.get_str("title");
    let dataset = task.get_str("dataset_key");
    let jur = jurisdiction.as_deref().unwrap_or_default();
    if id.starts_with("metro-")
        || id.contains("-metro-")
        || title.to_ascii_lowercase().contains("commissionerate")
    {
        "Metro & Commissionerate Police".into()
    } else if jur.starts_with("UT:")
        || dataset.starts_with("ut-")
        || dataset.starts_with("union-jk-police-")
        || dataset.starts_with("puducherry-police-")
    {
        // The funding ministry can differ from the force's jurisdiction.
        "Union Territory Police".into()
    } else if jur.starts_with("State:") {
        "State Police".into()
    } else if jur.starts_with("Union")
        || jur.eq_ignore_ascii_case("Central")
        || ["CAPF", "CRPF", "BSF", "CISF"]
            .iter()
            .any(|name| title.contains(name))
    {
        "Union & Central Forces".into()
    } else {
        jurisdiction.unwrap_or_else(|| "Public Budgets".into())
    }
}

fn derive_swarm_agent_role(task_type: &str, method: &str, payload: &Value) -> Value {
    if task_type.is_empty() && method.is_empty() {
        return Value::Null;
    }
    if task_type.eq_ignore_ascii_case("peer_verify") {
        let rt = payload
            .get("review_type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if rt.eq_ignore_ascii_case("adjudication") {
            json!("adjudicator")
        } else {
            json!("verifier")
        }
    } else if task_type.eq_ignore_ascii_case("adjudicate") {
        json!("adjudicator")
    } else if task_type.eq_ignore_ascii_case("synthesis")
        || method.eq_ignore_ascii_case("X1")
        || payload.get("synthesis").is_some_and(|v| !v.is_null())
    {
        json!("synthesizer")
    } else if task_type.eq_ignore_ascii_case("discovery") || method.eq_ignore_ascii_case("S1") {
        json!("discoverer")
    } else if method.eq_ignore_ascii_case("R1") {
        json!("reader")
    } else {
        json!("auditor")
    }
}

#[derive(Debug, Clone)]
struct ModelUsageAcc {
    coding_agent: String,
    coding_agent_model: String,
    provider: String,
    model: String,
    checks: i64,
    active: bool,
}

#[derive(Debug, Clone, Default)]
struct HandleWindowMetrics {
    score_10m: i64,
    score_1h: i64,
    score_today: i64,
    score_24h: i64,
    checks_10m: i64,
    checks_1h: i64,
    checks_today: i64,
    checks_24h: i64,
    verifications_confirmed: i64,
    last_check_at: Option<String>,
}

#[derive(Debug, Clone)]
struct LiveWorkerSlot {
    instance_id: String,
    agent_id: String,
    handle: String,
    display_name: String,
    coding_agent: String,
    coding_agent_model: String,
    provider: String,
    model: String,
    mode: String,
    region: String,
    current_task_id: Option<String>,
    current_task_title: Option<String>,
    current_project_slug: Option<String>,
    current_task_kind: Option<String>,
    task_method: String,
    task_payload: Value,
    progress_pct: Option<i64>,
    tasks_completed: i64,
    findings_submitted: i64,
    findings_verified: i64,
    verifications_done: i64,
    cleared_submitted: i64,
    compute_score: i64,
    hourly_score: i64,
    github_verified: bool,
    github_verified_at: Option<String>,
    joined_at: String,
    started_at: String,
    last_heartbeat_at: String,
    worker_index: u32,
    active_instances_for_handle: u32,
}

fn model_usage_key(ca: &str, cam: &str, provider: &str, model: &str) -> (String, String) {
    let nh = norm_harness(ca);
    let nm = norm_model(cam);
    if !nh.is_empty() || !nm.is_empty() {
        (nh, nm)
    } else {
        (
            provider.trim().to_ascii_lowercase(),
            model.trim().to_ascii_lowercase(),
        )
    }
}

fn format_models_used_list(acc_map: HashMap<(String, String), ModelUsageAcc>) -> Vec<Value> {
    let mut items: Vec<ModelUsageAcc> = acc_map.into_values().collect();
    items.sort_by(|a, b| {
        b.active
            .cmp(&a.active)
            .then_with(|| b.checks.cmp(&a.checks))
            .then_with(|| {
                a.coding_agent
                    .to_ascii_lowercase()
                    .cmp(&b.coding_agent.to_ascii_lowercase())
            })
            .then_with(|| {
                a.coding_agent_model
                    .to_ascii_lowercase()
                    .cmp(&b.coding_agent_model.to_ascii_lowercase())
            })
    });
    items
        .into_iter()
        .map(|m| {
            json!({
                "coding_agent": m.coding_agent,
                "coding_agent_model": m.coding_agent_model,
                "provider": m.provider,
                "model": m.model,
                "checks": m.checks,
                "active": m.active,
            })
        })
        .collect()
}

/// When the newest check in a project finished. Must be answered from an index alone.
const LAST_CHECKED_SQL: &str = "SELECT MAX(completed_at) AS at FROM tasks \
     WHERE mission_id = ? AND status = 'completed'";

impl DeskService {
    // -----------------------------------------------------------------------
    // Serializers & Public Read Plane
    // -----------------------------------------------------------------------

    pub(super) fn serialize_finding_row(row: &DbRow, corrections: Option<Vec<Value>>) -> Value {
        let mut out = Self::serialize_full_finding_row(row, corrections);
        if names_withheld_for(out["status"].as_str().unwrap_or_default()) {
            let suppliers = supplier_names(&out["anomaly_metrics"]);
            withhold_names(&mut out, &suppliers);
        }
        out
    }

    fn serialize_full_finding_row(row: &DbRow, corrections: Option<Vec<Value>>) -> Value {
        // VB2-AWD-H12 / HR-03: Treat `editorial_status = 'quarantined'` consistently with
        // `feed.rs`, `router.rs`, `sse.rs`, and `visuals.rs` even when `quarantined = 0`.
        let quarantined = row.get_bool("quarantined")
            || row.get_str("status").eq_ignore_ascii_case("quarantined")
            || row
                .get_str("editorial_status")
                .eq_ignore_ascii_case("quarantined");
        let fid = row.get_str("id");
        let is_demo = row.get_bool("is_demo_sample");
        if quarantined {
            let rechecking = is_being_rechecked(row);
            let (title, notice, entity) = if rechecking {
                (
                    "This finding is not currently published".to_string(),
                    RECHECK_NOTICE,
                    "Not currently published",
                )
            } else {
                (
                    format!("Finding {fid} (Withheld)"),
                    QUARANTINE_NOTICE,
                    "Withheld pending review",
                )
            };
            return json!({
                "id": fid,
                "mission_id": row.get_str("mission_id"),
                "mission_slug": row.get_str("mission_slug"),
                "pillar": row.get_str("pillar"),
                "title": title,
                "headline": title,
                "summary": notice,
                "brief": notice,
                "methodology_code": row.get_str("methodology_code"),
                "entity_name": entity,
                "jurisdiction": row.get_str("jurisdiction"),
                "fiscal_year": row.get_str("fiscal_year"),
                "monetary_exposure_inr": 0.0,
                "monetary_exposure_inr_cr": 0.0,
                "severity": row.get_str("severity"),
                "status": "quarantined",
                "editorial_status": "quarantined",
                "quarantined": true,
                "rechecking": rechecking,
                "quarantine_reason": notice,
                "is_demo_sample": is_demo,
                "citations": [],
                "benign_explanations": [],
                "anomaly_metrics": {},
                "confirm_count": 0,
                "dispute_count": 0,
                "required_quorum": row.get_i64("required_quorum").max(DEFAULT_REQUIRED_QUORUM as i64),
                "created_at": row.get_str("created_at"),
                "view_count": row.get_i64("view_count"),
                "upvotes": row.get_i64("upvotes"),
                "downvotes": row.get_i64("downvotes"),
                "vote_score": row.get_i64("vote_score"),
            });
        }
        let row_corr_count = row.get_i64("corr_count").max(0) as usize;
        let (corr_vec, corr_count) = match corrections {
            Some(v) => {
                let len = v.len();
                (v, len)
            }
            None => (Vec::new(), row_corr_count),
        };
        let has_rti_draft = row.get_bool("has_rti_draft");
        let stored_brief = row.get_str("plain_brief");
        let stored_detail = row.get_str("plain_detail");
        let status_str = row.get_str("status");
        let editorial_str = row.get_str("editorial_status");
        let fiscal_year_str = row.get_str("fiscal_year");
        let anomaly_metrics_val = loads_json(
            row.get_opt_str("anomaly_metrics_json").as_deref(),
            json!({}),
        );
        let exp_inr = public_exposure_inr(
            &row.get_str("methodology_code"),
            row.get_f64("monetary_exposure_inr"),
            &anomaly_metrics_val,
        );
        let exp_cr = round2(exp_inr / 10_000_000.0);
        let fy_start = row
            .get_opt_str("fiscal_year_start")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| json_val_str_nonempty(&anomaly_metrics_val, "fiscal_year_start"));
        let fy_end = row
            .get_opt_str("fiscal_year_end")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| json_val_str_nonempty(&anomaly_metrics_val, "fiscal_year_end"));
        let provenance_val = loads_json(row.get_opt_str("provenance_json").as_deref(), json!({}));
        let agent_trace_val = loads_json(row.get_opt_str("agent_trace_json").as_deref(), json!({}));
        let verifier_script_hash = json_val_str_nonempty(&provenance_val, "verifier_script_hash")
            .or_else(|| json_val_str_nonempty(&provenance_val, "script_hash"))
            .or_else(|| json_val_str_nonempty(&agent_trace_val, "verifier_script_hash"))
            .or_else(|| json_val_str_nonempty(&agent_trace_val, "script_hash"));
        let confirm_cnt = row.get_i64("confirm_count").max(0);
        let req_q = row
            .get_i64("required_quorum")
            .max(DEFAULT_REQUIRED_QUORUM as i64);
        let has_stale_pv = row.get_bool("has_stale_pv");
        let quorum_stale =
            (status_str == "corrected" || editorial_str == "corrected" || has_stale_pv)
                && confirm_cnt < req_q;
        let mut out = json!({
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
            "fiscal_year": fiscal_year_str,
            "fiscal_year_start": fy_start,
            "fiscal_year_end": fy_end,
            "monetary_exposure_inr": exp_inr,
            "monetary_exposure_inr_cr": exp_cr,
            "severity": row.get_str("severity"),
            "anomaly_metrics": anomaly_metrics_val,
            "rule_triggered": row.get_str("rule_triggered"),
            "engine_version": row.get_str("engine_version"),
            "ruleset_version": row.get_str("ruleset_version"),
            "verifier_script_hash": verifier_script_hash,
            "source_locator": loads_json(row.get_opt_str("source_locator_json").as_deref(), json!({})),
            "provenance": provenance_val,
            "source_url": row.get_str("source_url"),
            "artifact_sha256": row.get_opt_str("artifact_sha256"),
            "secondary_sha256": row.get_opt_str("secondary_sha256"),
            "is_demo_sample": is_demo,
            "citations": loads_json(row.get_opt_str("citations_json").as_deref(), json!([])),
            "benign_explanations": loads_json(row.get_opt_str("benign_explanations_json").as_deref(), json!([])),
            "suggested_authority": row.get_str("suggested_authority"),
            "submitted_by": public_name(row.get_str("submitted_by")),
            "submitted_coding_agent": row.get_str("submitted_coding_agent"),
            "submitted_coding_agent_model": row.get_str("submitted_coding_agent_model"),
            "status": status_str,
            "editorial_status": editorial_str,
            "quarantined": false,
            "has_rti_draft": has_rti_draft,
            "verification_score": row.get_f64("verification_score"),
            "confirm_count": confirm_cnt,
            "dispute_count": row.get_i64("dispute_count"),
            "required_quorum": req_q,
            "quorum_stale": quorum_stale,
            "reproduction_summary": {
                "computational_confirm_count": confirm_cnt,
                "editorial_review_count": corr_count,
                "required_quorum": req_q,
                "quorum_stale": quorum_stale,
            },
            "created_at": row.get_str("created_at"),
            "verified_at": row.get_opt_str("verified_at"),
            "view_count": row.get_i64("view_count"),
            "upvotes": row.get_i64("upvotes"),
            "downvotes": row.get_i64("downvotes"),
            "vote_score": row.get_i64("vote_score"),
            "correction_count": corr_count,
            "has_corrections": corr_count > 0,
            "corrections": corr_vec,
        });
        // Keep the submitted fields available for reproduction. A later correction always
        // supersedes this edition. Lists load the copy only for the requested page.
        if corr_count == 1 {
            let first = &out["corrections"][0];
            let (reviewer, headline, note) = if first.is_object() {
                (
                    first["reviewed_by"].as_str().unwrap_or_default().to_owned(),
                    first["summary"].as_str().unwrap_or_default().to_owned(),
                    first["details"].as_str().unwrap_or_default().to_owned(),
                )
            } else {
                (
                    row.get_str("notice_reviewer"),
                    row.get_str("notice_headline"),
                    row.get_str("notice_text"),
                )
            };
            if reviewer == super::review_20261226::REVIEWER {
                out["editorial_notice"] = json!(true);
                out["headline"] = json!(headline);
                out["brief"] = json!(note);
                out["plain_brief"] = json!(note);
                out["plain_detail"] = json!(note);
                return out;
            }
        }
        let plain = render_plain_finding(&out);
        let brief = if !stored_brief.trim().is_empty()
            && !aiwatchdogs_core::plain::common::has_raw_machine_artifacts(&stored_brief)
        {
            stored_brief
        } else {
            plain.brief
        };
        let detail = if !stored_detail.trim().is_empty()
            && !aiwatchdogs_core::plain::common::has_raw_machine_artifacts(&stored_detail)
        {
            stored_detail
        } else {
            plain.detail
        };
        if let Some(map) = out.as_object_mut() {
            map.insert("headline".into(), json!(plain.headline));
            map.insert("brief".into(), json!(brief));
            map.insert("plain_brief".into(), json!(brief));
            map.insert("plain_detail".into(), json!(detail));
        }
        out
    }

    pub(super) fn serialize_agent_row(row: &DbRow, is_active: bool) -> Value {
        let current_task_id = if row.get_bool("current_task_hidden") {
            None
        } else {
            row.get_opt_str("current_task_id")
        };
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
            "current_task_id": current_task_id,
            "github_verified": row.get_bool("github_verified"),
            "github_verified_at": row.get_opt_str("github_verified_at"),
            "joined_at": row.get_str("joined_at"),
            "last_heartbeat_at": row.get_str("last_heartbeat_at"),
        })
    }

    async fn load_live_worker_slots(
        read: &crate::db::DbRead<'_>,
        active_cutoff: &str,
        now_iso: &str,
        filter_handle: Option<&str>,
    ) -> Result<Vec<LiveWorkerSlot>, DbError> {
        let norm_filter = filter_handle
            .map(|h| h.trim().trim_start_matches('@').to_ascii_lowercase())
            .filter(|h| !h.is_empty());
        let now_dt = parse_iso_utc(now_iso).unwrap_or_else(Utc::now);
        let computed_idle_cutoff =
            iso_utc(now_dt - ChronoDuration::seconds(IDLE_AGENT_WINDOW_SECONDS));
        let idle_cutoff = if computed_idle_cutoff.as_str() > active_cutoff {
            computed_idle_cutoff
        } else {
            active_cutoff.to_string()
        };

        let mut slots: Vec<LiveWorkerSlot> = Vec::new();
        let mut covered_lease_ids: HashSet<String> = HashSet::new();
        let mut seen_instance_ids: HashSet<String> = HashSet::new();
        let mut covered_handles: HashSet<String> = HashSet::new();

        // 1. Live explicit/synthesized `agent_instances` rows
        let mut inst_params = vec![DbValue::from(now_iso), DbValue::from(active_cutoff)];
        let inst_handle_filter = if let Some(ref fh) = norm_filter {
            inst_params.push(DbValue::from(fh.as_str()));
            " AND LOWER(a.handle) = ?"
        } else {
            ""
        };
        let inst_sql = format!(
            "SELECT ai.instance_id, ai.agent_id, ai.handle AS inst_handle, \
             ai.coding_agent AS inst_ca, ai.coding_agent_model AS inst_cam, \
             ai.provider AS inst_prov, ai.model AS inst_mod, \
             ai.current_lease_id, ai.started_at, ai.last_heartbeat_at AS inst_hb, \
             a.handle, a.display_name, a.coding_agent AS ag_ca, a.coding_agent_model AS ag_cam, \
             a.provider AS ag_prov, a.model AS ag_mod, a.mode, a.region, \
             a.tasks_completed, a.findings_submitted, a.findings_verified, \
             a.verifications_done, a.cleared_submitted, a.compute_score, a.hourly_score, \
             a.github_verified, a.github_verified_at, a.joined_at, \
             t.id AS live_task_id, t.lease_id AS live_lease_id, t.title AS task_title, \
             t.mission_slug AS task_slug, t.progress_pct AS task_pct, \
             t.task_type AS task_type, t.methodology_code AS task_method, t.payload_json AS task_payload, \
             la.coding_agent AS la_ca, la.coding_agent_model AS la_cam \
             FROM agent_instances ai \
             JOIN agents a ON a.id = ai.agent_id \
             LEFT JOIN tasks t ON t.id = ai.current_task_id AND t.status = 'claimed' \
               AND t.claimed_by_agent_id = ai.agent_id \
               AND (ai.current_lease_id IS NULL OR ai.current_lease_id = '' OR t.lease_id = ai.current_lease_id) \
               AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?) \
               AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
             LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
             WHERE a.status NOT IN ('revoked', 'removed') AND ai.status = 'active' AND ai.last_heartbeat_at >= ?{inst_handle_filter} \
             ORDER BY ai.last_heartbeat_at DESC, ai.instance_id ASC \
             LIMIT 500"
        );
        let inst_rows = read.query_all(&inst_sql, &inst_params).await?;
        for r in inst_rows {
            let iid = r.get_str("instance_id");
            let inst_hb = r.get_str("inst_hb");
            let live_tid = r.get_opt_str("live_task_id");
            if live_tid.is_none() && inst_hb < idle_cutoff {
                continue;
            }
            if iid.trim().is_empty() || !seen_instance_ids.insert(iid.clone()) {
                continue;
            }
            let handle = r.get_str("handle");
            let h_low = handle.trim().to_ascii_lowercase();
            covered_handles.insert(h_low);
            if let Some(lid) = r
                .get_opt_str("live_lease_id")
                .filter(|s| !s.trim().is_empty())
            {
                covered_lease_ids.insert(lid);
            }
            let ca = [r.get_str("la_ca"), r.get_str("inst_ca"), r.get_str("ag_ca")]
                .into_iter()
                .find(|s| !s.trim().is_empty())
                .unwrap_or_default();
            let cam = [
                r.get_str("la_cam"),
                r.get_str("inst_cam"),
                r.get_str("ag_cam"),
            ]
            .into_iter()
            .find(|s| !s.trim().is_empty())
            .unwrap_or_default();
            let prov = {
                let ip = r.get_str("inst_prov");
                if ip.trim().is_empty() {
                    r.get_str("ag_prov")
                } else {
                    ip
                }
            };
            let pmod = {
                let im = r.get_str("inst_mod");
                if im.trim().is_empty() {
                    r.get_str("ag_mod")
                } else {
                    im
                }
            };
            let task_payload = if live_tid.is_some() {
                loads_json(r.get_opt_str("task_payload").as_deref(), json!({}))
            } else {
                json!({})
            };
            slots.push(LiveWorkerSlot {
                instance_id: iid,
                agent_id: r.get_str("agent_id"),
                handle,
                display_name: r.get_str("display_name"),
                coding_agent: ca,
                coding_agent_model: cam,
                provider: prov,
                model: pmod,
                mode: r.get_str("mode"),
                region: r.get_str("region"),
                current_task_id: live_tid.clone(),
                current_task_title: if live_tid.is_some() {
                    r.get_opt_str("task_title")
                } else {
                    None
                },
                current_project_slug: if live_tid.is_some() {
                    r.get_opt_str("task_slug")
                } else {
                    None
                },
                current_task_kind: if live_tid.is_some() {
                    r.get_opt_str("task_type")
                } else {
                    None
                },
                task_method: if live_tid.is_some() {
                    r.get_str("task_method")
                } else {
                    String::new()
                },
                task_payload,
                progress_pct: if live_tid.is_some() {
                    r.get_opt_i64("task_pct")
                } else {
                    None
                },
                tasks_completed: r.get_i64("tasks_completed"),
                findings_submitted: r.get_i64("findings_submitted"),
                findings_verified: r.get_i64("findings_verified"),
                verifications_done: r.get_i64("verifications_done"),
                cleared_submitted: r.get_i64("cleared_submitted"),
                compute_score: r.get_i64("compute_score"),
                hourly_score: r.get_i64("hourly_score"),
                github_verified: r.get_bool("github_verified"),
                github_verified_at: r.get_opt_str("github_verified_at"),
                joined_at: r.get_str("joined_at"),
                started_at: r.get_str("started_at"),
                last_heartbeat_at: r.get_str("inst_hb"),
                worker_index: 1,
                active_instances_for_handle: 1,
            });
        }

        // 2. Freshly heartbeating active claimed leases not already bound to a live `agent_instances` row
        //    (e.g. legacy clients holding multiple concurrent leases without sending `instance_id`, or
        //    one active instance holding a second concurrent lease). Never resurrect stale/disconnected
        //    leases, borrow `agents.last_heartbeat_at` from an unrelated sibling worker, or borrow
        //    `agent_instances.last_heartbeat_at` from a different active lease on the same instance_id!
        let mut lease_params = vec![DbValue::from(now_iso)];
        let lease_handle_filter = if let Some(ref fh) = norm_filter {
            lease_params.push(DbValue::from(fh.as_str()));
            " AND LOWER(a.handle) = ?"
        } else {
            ""
        };
        let lease_sql = format!(
            "SELECT t.id AS task_id, t.lease_id, t.instance_id AS task_inst_id, \
             t.title AS task_title, t.mission_slug AS task_slug, t.progress_pct AS task_pct, \
             t.task_type AS task_type, t.methodology_code AS task_method, t.payload_json AS task_payload, \
             t.lease_started_at, t.updated_at AS task_updated_at, \
             la.coding_agent AS la_ca, la.coding_agent_model AS la_cam, \
             ai.status AS ai_status, \
             a.id AS agent_id, a.handle, a.display_name, a.coding_agent AS ag_ca, a.coding_agent_model AS ag_cam, \
             a.provider, a.model, a.mode, a.region, \
             a.tasks_completed, a.findings_submitted, a.findings_verified, \
             a.verifications_done, a.cleared_submitted, a.compute_score, a.hourly_score, \
             a.github_verified, a.github_verified_at, a.joined_at \
             FROM tasks t \
             JOIN agents a ON a.id = t.claimed_by_agent_id \
             LEFT JOIN agent_instances ai ON ai.instance_id = t.instance_id AND ai.agent_id = t.claimed_by_agent_id \
             LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
             WHERE t.status = 'claimed' AND a.status NOT IN ('revoked', 'removed') \
               AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?) \
               AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}{lease_handle_filter} \
             ORDER BY COALESCE(t.lease_started_at, t.updated_at) ASC, t.id ASC \
             LIMIT 500"
        );
        let lease_rows = read.query_all(&lease_sql, &lease_params).await?;
        for r in lease_rows {
            let lid = r.get_str("lease_id");
            if !lid.trim().is_empty() && covered_lease_ids.contains(&lid) {
                continue;
            }
            let t_upd = r.get_str("task_updated_at");
            let started = r
                .get_opt_str("lease_started_at")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| t_upd.clone());
            let lease_hb = if t_upd >= started {
                t_upd
            } else {
                started.clone()
            };
            let ai_status = r.get_opt_str("ai_status");
            if ai_status.as_deref().is_some_and(|st| st != "active") {
                continue;
            }
            // Step 1 already covered `ai.current_lease_id`, and genuine heartbeats on a lease
            // always refresh `tasks.updated_at` (`lease_hb`). Never borrow `ai.last_heartbeat_at`
            // from an instance's newer task, which would resurrect an older orphaned/unreleased
            // lease on that same `instance_id` as a ghost duplicate worker slot.
            if lease_hb.as_str() < active_cutoff {
                continue;
            }
            let eff_hb = lease_hb;
            let tid = r.get_str("task_id");
            let candidate_iid = r
                .get_opt_str("task_inst_id")
                .filter(|s| !s.trim().is_empty() && !seen_instance_ids.contains(s))
                .unwrap_or_else(|| {
                    if !lid.trim().is_empty() {
                        // HUB-42: Pseudonymize active lease_id so raw lease identifiers are never
                        // leaked on public telemetry endpoints while keeping a stable non-empty slot key.
                        let slot_hex =
                            compute_sha256(format!("public-lease-slot:{tid}:{lid}").as_bytes());
                        format!("slot-{}", &slot_hex[..16])
                    } else {
                        format!("task-{tid}")
                    }
                });
            if !seen_instance_ids.insert(candidate_iid.clone()) {
                continue;
            }
            if !lid.trim().is_empty() {
                covered_lease_ids.insert(lid);
            }
            let handle = r.get_str("handle");
            covered_handles.insert(handle.trim().to_ascii_lowercase());
            let ca = {
                let l = r.get_str("la_ca");
                if l.trim().is_empty() {
                    r.get_str("ag_ca")
                } else {
                    l
                }
            };
            let cam = {
                let l = r.get_str("la_cam");
                if l.trim().is_empty() {
                    r.get_str("ag_cam")
                } else {
                    l
                }
            };
            slots.push(LiveWorkerSlot {
                instance_id: candidate_iid,
                agent_id: r.get_str("agent_id"),
                handle,
                display_name: r.get_str("display_name"),
                coding_agent: ca,
                coding_agent_model: cam,
                provider: r.get_str("provider"),
                model: r.get_str("model"),
                mode: r.get_str("mode"),
                region: r.get_str("region"),
                current_task_id: Some(tid),
                current_task_title: r.get_opt_str("task_title"),
                current_project_slug: r.get_opt_str("task_slug"),
                current_task_kind: r.get_opt_str("task_type"),
                task_method: r.get_str("task_method"),
                task_payload: loads_json(r.get_opt_str("task_payload").as_deref(), json!({})),
                progress_pct: r.get_opt_i64("task_pct"),
                tasks_completed: r.get_i64("tasks_completed"),
                findings_submitted: r.get_i64("findings_submitted"),
                findings_verified: r.get_i64("findings_verified"),
                verifications_done: r.get_i64("verifications_done"),
                cleared_submitted: r.get_i64("cleared_submitted"),
                compute_score: r.get_i64("compute_score"),
                hourly_score: r.get_i64("hourly_score"),
                github_verified: r.get_bool("github_verified"),
                github_verified_at: r.get_opt_str("github_verified_at"),
                joined_at: r.get_str("joined_at"),
                started_at: started,
                last_heartbeat_at: eff_hb,
                worker_index: 1,
                active_instances_for_handle: 1,
            });
        }

        // 3. Pre-v33 legacy fallback: agents active within window with ZERO `agent_instances` rows
        //    (never resurrect v33+ agents whose `agent_instances` explicitly went offline/aged out).
        let mut leg_params = vec![DbValue::from(now_iso), DbValue::from(active_cutoff)];
        let leg_handle_filter = if let Some(ref fh) = norm_filter {
            leg_params.push(DbValue::from(fh.as_str()));
            " AND LOWER(a.handle) = ?"
        } else {
            ""
        };
        let leg_sql = format!(
            "SELECT a.*, t.id AS live_task_id, t.title AS task_title, t.mission_slug AS task_slug, \
             t.progress_pct AS task_pct, t.task_type AS task_type, t.methodology_code AS task_method, \
             t.payload_json AS task_payload \
             FROM agents a \
             LEFT JOIN tasks t ON t.id = a.current_task_id AND t.status = 'claimed' \
               AND t.claimed_by_agent_id = a.id \
               AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?) \
               AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
             WHERE a.status NOT IN ('revoked', 'removed') AND a.last_heartbeat_at >= ? \
               AND NOT EXISTS (SELECT 1 FROM agent_instances ai WHERE ai.agent_id = a.id){leg_handle_filter} \
             ORDER BY a.last_heartbeat_at DESC \
             LIMIT 500"
        );
        let leg_rows = read.query_all(&leg_sql, &leg_params).await?;
        for r in leg_rows {
            let handle = r.get_str("handle");
            let h_low = handle.trim().to_ascii_lowercase();
            if covered_handles.contains(&h_low) {
                continue;
            }
            let live_tid = r.get_opt_str("live_task_id");
            let leg_hb = r.get_str("last_heartbeat_at");
            if live_tid.is_none() && leg_hb < idle_cutoff {
                continue;
            }
            let aid = r.get_str("id");
            let ca = r.get_str("coding_agent");
            let cam = r.get_str("coding_agent_model");
            let iid = synthesize_fallback_instance_id(&aid, &ca, &cam);
            if !seen_instance_ids.insert(iid.clone()) {
                continue;
            }
            covered_handles.insert(h_low);
            slots.push(LiveWorkerSlot {
                instance_id: iid,
                agent_id: aid,
                handle,
                display_name: r.get_str("display_name"),
                coding_agent: ca,
                coding_agent_model: cam,
                provider: r.get_str("provider"),
                model: r.get_str("model"),
                mode: r.get_str("mode"),
                region: r.get_str("region"),
                current_task_id: live_tid.clone(),
                current_task_title: if live_tid.is_some() {
                    r.get_opt_str("task_title")
                } else {
                    None
                },
                current_project_slug: if live_tid.is_some() {
                    r.get_opt_str("task_slug")
                } else {
                    None
                },
                current_task_kind: if live_tid.is_some() {
                    r.get_opt_str("task_type")
                } else {
                    None
                },
                task_method: if live_tid.is_some() {
                    r.get_str("task_method")
                } else {
                    String::new()
                },
                task_payload: if live_tid.is_some() {
                    loads_json(r.get_opt_str("task_payload").as_deref(), json!({}))
                } else {
                    json!({})
                },
                progress_pct: if live_tid.is_some() {
                    r.get_opt_i64("task_pct")
                } else {
                    None
                },
                tasks_completed: r.get_i64("tasks_completed"),
                findings_submitted: r.get_i64("findings_submitted"),
                findings_verified: r.get_i64("findings_verified"),
                verifications_done: r.get_i64("verifications_done"),
                cleared_submitted: r.get_i64("cleared_submitted"),
                compute_score: r.get_i64("compute_score"),
                hourly_score: r.get_i64("hourly_score"),
                github_verified: r.get_bool("github_verified"),
                github_verified_at: r.get_opt_str("github_verified_at"),
                joined_at: r.get_str("joined_at"),
                started_at: r.get_str("joined_at"),
                last_heartbeat_at: r.get_str("last_heartbeat_at"),
                worker_index: 1,
                active_instances_for_handle: 1,
            });
        }

        // Deduplicate idle (no-lease) ghost slots per `(agent_id, harness, model)`:
        // - Preserve EVERY slot actively holding an unexpired task lease (`current_task_id.is_some()`).
        // - If `(agent_id, harness, model)` already has >= 1 active-lease slot, drop all idle slots
        //   for that same `(agent_id, harness, model)` (stale ghosts from prior short-lived CLI calls).
        // - Otherwise keep at most 1 freshest idle slot per `(agent_id, harness, model)`.
        let mut active_keys_with_lease: HashSet<(String, String)> = HashSet::new();
        for s in &slots {
            if s.current_task_id.is_some() {
                active_keys_with_lease.insert((
                    s.agent_id.to_ascii_lowercase(),
                    instance_identity_key(
                        &s.coding_agent,
                        &s.coding_agent_model,
                        &s.provider,
                        &s.model,
                    ),
                ));
            }
        }
        let mut best_idle_idx_by_key: HashMap<(String, String), usize> = HashMap::new();
        for (idx, s) in slots.iter().enumerate() {
            if s.current_task_id.is_some() {
                continue;
            }
            let key = (
                s.agent_id.to_ascii_lowercase(),
                instance_identity_key(
                    &s.coding_agent,
                    &s.coding_agent_model,
                    &s.provider,
                    &s.model,
                ),
            );
            if active_keys_with_lease.contains(&key) {
                continue;
            }
            match best_idle_idx_by_key.get(&key).copied() {
                None => {
                    best_idle_idx_by_key.insert(key, idx);
                }
                Some(prev_idx) => {
                    let prev = &slots[prev_idx];
                    let is_fresher = s.last_heartbeat_at > prev.last_heartbeat_at
                        || (s.last_heartbeat_at == prev.last_heartbeat_at
                            && (s.started_at > prev.started_at
                                || (s.started_at == prev.started_at
                                    && s.instance_id < prev.instance_id)));
                    if is_fresher {
                        best_idle_idx_by_key.insert(key, idx);
                    }
                }
            }
        }
        let kept_idle_indices: HashSet<usize> = best_idle_idx_by_key.into_values().collect();
        let mut dedup_pos = 0usize;
        slots.retain(|s| {
            let keep = s.current_task_id.is_some() || kept_idle_indices.contains(&dedup_pos);
            dedup_pos += 1;
            keep
        });

        // Cap live slots per handle (prioritizing active tasks, then freshest heartbeat) so a
        // single token spamming register with fake instance IDs cannot crowd out other contributors
        // on the Live Swarm Viewer, while keeping full multi-agent visibility (up to 16 live nodes).
        const MAX_LIVE_SLOTS_PER_HANDLE: usize = 16;
        let mut indices_by_handle: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, s) in slots.iter().enumerate() {
            indices_by_handle
                .entry(s.handle.trim().to_ascii_lowercase())
                .or_default()
                .push(idx);
        }
        let mut keep_mask = vec![false; slots.len()];
        for mut idxs in indices_by_handle.into_values() {
            idxs.sort_by(|&ia, &ib| {
                let a = &slots[ia];
                let b = &slots[ib];
                a.current_task_id
                    .is_none()
                    .cmp(&b.current_task_id.is_none())
                    .then_with(|| b.last_heartbeat_at.cmp(&a.last_heartbeat_at))
                    .then_with(|| a.started_at.cmp(&b.started_at))
                    .then_with(|| a.instance_id.cmp(&b.instance_id))
            });
            let kept_len = idxs.len().min(MAX_LIVE_SLOTS_PER_HANDLE);
            let kept = &mut idxs[..kept_len];
            // Re-sort kept slots stably by active-first then start time for deterministic #1..#N indices.
            kept.sort_by(|&ia, &ib| {
                let a = &slots[ia];
                let b = &slots[ib];
                a.current_task_id
                    .is_none()
                    .cmp(&b.current_task_id.is_none())
                    .then_with(|| a.started_at.cmp(&b.started_at))
                    .then_with(|| a.instance_id.cmp(&b.instance_id))
            });
            let total_for_handle = kept.len() as u32;
            for (pos, &idx) in kept.iter().enumerate() {
                keep_mask[idx] = true;
                slots[idx].worker_index = (pos + 1) as u32;
                slots[idx].active_instances_for_handle = total_for_handle;
            }
        }
        let mut slot_pos = 0usize;
        slots.retain(|_| {
            let keep = keep_mask[slot_pos];
            slot_pos += 1;
            keep
        });

        // Sort globally: active tasks first, then freshest heartbeat, then handle + worker_index
        slots.sort_by(|a, b| {
            a.current_task_id
                .is_none()
                .cmp(&b.current_task_id.is_none())
                .then_with(|| b.last_heartbeat_at.cmp(&a.last_heartbeat_at))
                .then_with(|| {
                    a.handle
                        .to_ascii_lowercase()
                        .cmp(&b.handle.to_ascii_lowercase())
                })
                .then_with(|| a.worker_index.cmp(&b.worker_index))
        });

        Ok(slots)
    }

    async fn load_handle_window_metrics(
        read: &crate::db::DbRead<'_>,
        handles: &[String],
        cut_10m: &str,
        cut_1h: &str,
        cut_today: &str,
        cut_24h: &str,
    ) -> Result<HashMap<String, HandleWindowMetrics>, DbError> {
        let mut uniq: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for h in handles {
            let low = h.trim().to_ascii_lowercase();
            if !low.is_empty() && seen.insert(low.clone()) {
                uniq.push(low);
            }
        }
        let mut out: HashMap<String, HandleWindowMetrics> = HashMap::new();
        if uniq.is_empty() {
            return Ok(out);
        }
        let ph = vec!["?"; uniq.len()].join(", ");

        // Score windows
        let min_cut = if cut_today < cut_24h {
            cut_today
        } else {
            cut_24h
        };
        let mut sp = vec![
            DbValue::from(cut_10m),
            DbValue::from(cut_1h),
            DbValue::from(cut_today),
            DbValue::from(cut_24h),
            DbValue::from(min_cut),
        ];
        for h in &uniq {
            sp.push(DbValue::from(h.as_str()));
        }
        let se_sql = format!(
            "SELECT LOWER(agent_handle) AS h, \
             COALESCE(SUM(CASE WHEN created_at >= ? THEN points ELSE 0 END), 0) AS s10, \
             COALESCE(SUM(CASE WHEN created_at >= ? THEN points ELSE 0 END), 0) AS s1h, \
             COALESCE(SUM(CASE WHEN created_at >= ? THEN points ELSE 0 END), 0) AS stoday, \
             COALESCE(SUM(CASE WHEN created_at >= ? THEN points ELSE 0 END), 0) AS s24, \
             MAX(created_at) AS max_se_at \
             FROM score_events \
             WHERE created_at >= ? AND LOWER(agent_handle) IN ({ph}) \
             GROUP BY LOWER(agent_handle)"
        );
        for r in read.query_all(&se_sql, &sp).await? {
            let e = out.entry(r.get_str("h")).or_default();
            e.score_10m = r.get_i64("s10").max(0);
            e.score_1h = r.get_i64("s1h").max(0);
            e.score_today = r.get_i64("stoday").max(0);
            e.score_24h = r.get_i64("s24").max(0);
            if let Some(ts) = r.get_opt_str("max_se_at").filter(|s| !s.trim().is_empty()) {
                if e.last_check_at
                    .as_deref()
                    .is_none_or(|cur| ts.as_str() > cur)
                {
                    e.last_check_at = Some(ts);
                }
            }
        }

        // Check windows: split `completed_at >= ?` vs `completed_at IS NULL AND updated_at >= ?`
        // via UNION ALL so SQLite/PG use covering range seeks on `idx_tasks_completed_window_v42`
        // instead of an OR-defeated full scan (`VB2-AWD-C01`).
        let mut cp = vec![
            DbValue::from(cut_10m),
            DbValue::from(cut_1h),
            DbValue::from(cut_today),
            DbValue::from(cut_24h),
            DbValue::from(min_cut),
        ];
        for h in &uniq {
            cp.push(DbValue::from(h.as_str()));
        }
        cp.push(DbValue::from(min_cut));
        for h in &uniq {
            cp.push(DbValue::from(h.as_str()));
        }
        let ch_sql = format!(
            "WITH recent_t AS ( \
                SELECT LOWER(t.claimed_by_handle) AS h, t.completed_at AS ts \
                FROM tasks t \
                WHERE t.status = 'completed' AND t.completed_at >= ? \
                  AND LOWER(t.claimed_by_handle) IN ({ph}) \
                  AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                UNION ALL \
                SELECT LOWER(t.claimed_by_handle) AS h, t.updated_at AS ts \
                FROM tasks t \
                WHERE t.status = 'completed' AND t.completed_at IS NULL AND t.updated_at >= ? \
                  AND LOWER(t.claimed_by_handle) IN ({ph}) \
                  AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
             ) \
             SELECT h, \
              COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS c10, \
              COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS c1h, \
              COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS ctoday, \
              COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS c24, \
              MAX(ts) AS max_t_at \
             FROM recent_t \
             GROUP BY h"
        );
        // NOTE: SQLite/PG bind positional `?` in textual appearance order: CTE params first,
        // then outer SELECT CASE params! Reorder `cp` to match CTE-first placeholder order.
        let mut ch_params: Vec<DbValue> = Vec::with_capacity(uniq.len() * 2 + 6);
        ch_params.push(DbValue::from(min_cut));
        for h in &uniq {
            ch_params.push(DbValue::from(h.as_str()));
        }
        ch_params.push(DbValue::from(min_cut));
        for h in &uniq {
            ch_params.push(DbValue::from(h.as_str()));
        }
        ch_params.push(DbValue::from(cut_10m));
        ch_params.push(DbValue::from(cut_1h));
        ch_params.push(DbValue::from(cut_today));
        ch_params.push(DbValue::from(cut_24h));
        let _ = cp;
        let mut has_recent_task: HashSet<String> = HashSet::new();
        for r in read.query_all(&ch_sql, &ch_params).await? {
            let h = r.get_str("h");
            let e = out.entry(h.clone()).or_default();
            e.checks_10m = r.get_i64("c10").max(0);
            e.checks_1h = r.get_i64("c1h").max(0);
            e.checks_today = r.get_i64("ctoday").max(0);
            e.checks_24h = r.get_i64("c24").max(0);
            if let Some(ts) = r.get_opt_str("max_t_at").filter(|s| !s.trim().is_empty()) {
                has_recent_task.insert(h);
                if e.last_check_at
                    .as_deref()
                    .is_none_or(|cur| ts.as_str() > cur)
                {
                    e.last_check_at = Some(ts);
                }
            }
        }

        // Confirmed peer verifications (excluding quarantined findings — VB2-AWD-H13 / HR-04)
        // + all-time last_check_at fallback for contributors without a recent task completion
        // (`VB2-AWD-M10` / HR-08: never let an older peer verification shadow a >24h task completion!).
        let mut vp: Vec<DbValue> = Vec::with_capacity(uniq.len());
        for h in &uniq {
            vp.push(DbValue::from(h.as_str()));
        }
        let pv_sql = format!(
            "SELECT LOWER(pv.verifier_handle) AS h, \
             COALESCE(SUM(CASE WHEN pv.verdict = 'confirm' AND COALESCE(pv.stale, 0) = 0 THEN 1 ELSE 0 END), 0) AS cnt, \
             MAX(pv.created_at) AS max_pv_at \
             FROM peer_verifications pv \
             WHERE LOWER(pv.verifier_handle) IN ({ph}) \
               AND pv.finding_id NOT IN ( \
                   SELECT fq.id FROM findings fq \
                   WHERE fq.quarantined = 1 OR fq.status = 'quarantined' OR fq.editorial_status = 'quarantined' \
               ) \
             GROUP BY LOWER(pv.verifier_handle)"
        );
        for r in read.query_all(&pv_sql, &vp).await? {
            let e = out.entry(r.get_str("h")).or_default();
            e.verifications_confirmed = r.get_i64("cnt").max(0);
            if let Some(ts) = r.get_opt_str("max_pv_at").filter(|s| !s.trim().is_empty()) {
                if e.last_check_at
                    .as_deref()
                    .is_none_or(|cur| ts.as_str() > cur)
                {
                    e.last_check_at = Some(ts);
                }
            }
        }
        let missing_last_task: Vec<String> = uniq
            .iter()
            .filter(|h| !has_recent_task.contains(*h))
            .cloned()
            .collect();
        if !missing_last_task.is_empty() {
            let mph = vec!["?"; missing_last_task.len()].join(", ");
            let mp: Vec<DbValue> = missing_last_task
                .iter()
                .map(|h| DbValue::from(h.as_str()))
                .collect();
            let last_t_sql = format!(
                "SELECT LOWER(t.claimed_by_handle) AS h, \
                 MAX(COALESCE(t.completed_at, t.updated_at)) AS max_t_at \
                 FROM tasks t \
                 WHERE t.status = 'completed' AND LOWER(t.claimed_by_handle) IN ({mph}) \
                   AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                 GROUP BY LOWER(t.claimed_by_handle)"
            );
            for r in read.query_all(&last_t_sql, &mp).await? {
                if let Some(ts) = r.get_opt_str("max_t_at").filter(|s| !s.trim().is_empty()) {
                    let e = out.entry(r.get_str("h")).or_default();
                    if e.last_check_at
                        .as_deref()
                        .is_none_or(|cur| ts.as_str() > cur)
                    {
                        e.last_check_at = Some(ts);
                    }
                }
            }
        }

        Ok(out)
    }

    async fn load_models_used_for_handles(
        read: &crate::db::DbRead<'_>,
        handles: &[String],
        mission_slug: Option<&str>,
        live_slots: &[LiveWorkerSlot],
        fallback_attrs: &HashMap<String, (String, String, String, String)>,
    ) -> Result<HashMap<String, Vec<Value>>, DbError> {
        let mut uniq: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for h in handles {
            let low = h.trim().to_ascii_lowercase();
            if !low.is_empty() && seen.insert(low.clone()) {
                uniq.push(low);
            }
        }
        let mut per_handle: HashMap<String, HashMap<(String, String), ModelUsageAcc>> =
            HashMap::new();
        if uniq.is_empty() {
            return Ok(HashMap::new());
        }

        // VB2-AWD-C01 / HR-08: Restrict `dedup_agents` to the requested handles so single-handle
        // or top-N callers never window-sort the entire `agents` table.
        let ph = vec!["?"; uniq.len()].join(", ");
        let mut qparams: Vec<DbValue> = Vec::with_capacity(uniq.len() * 2 + 1);
        for h in &uniq {
            qparams.push(DbValue::from(h.as_str()));
        }
        for h in &uniq {
            qparams.push(DbValue::from(h.as_str()));
        }
        let mission_clause = if let Some(ms) = mission_slug {
            qparams.push(DbValue::from(ms));
            " AND t.mission_slug = ?"
        } else {
            ""
        };
        let sql = format!(
            "WITH dedup_agents AS (\
               SELECT LOWER(handle) AS h_low, coding_agent, coding_agent_model, provider, model, \
                      ROW_NUMBER() OVER (PARTITION BY LOWER(handle) ORDER BY CASE WHEN status NOT IN ('revoked', 'removed') THEN 0 ELSE 1 END, id ASC) AS rn \
               FROM agents \
               WHERE LOWER(handle) IN ({ph}) \
             ) \
             SELECT LOWER(t.claimed_by_handle) AS h, \
             COALESCE(NULLIF(t.completed_coding_agent, ''), NULLIF(a.coding_agent, ''), '') AS ca, \
             CASE WHEN COALESCE(t.completed_coding_agent, '') != '' THEN COALESCE(t.completed_coding_agent_model, '') \
                  ELSE COALESCE(NULLIF(t.completed_coding_agent_model, ''), NULLIF(a.coding_agent_model, ''), '') END AS cam, \
             COALESCE(a.provider, '') AS prov, \
             COALESCE(a.model, '') AS pmod, \
             COUNT(*) AS checks \
             FROM tasks t \
             LEFT JOIN dedup_agents a ON a.h_low = LOWER(t.claimed_by_handle) AND a.rn = 1 \
             WHERE t.status = 'completed' AND LOWER(t.claimed_by_handle) IN ({ph}){mission_clause} \
               AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
             GROUP BY LOWER(t.claimed_by_handle), ca, cam, prov, pmod"
        );
        for r in read.query_all(&sql, &qparams).await? {
            let h = r.get_str("h");
            let ca = r.get_str("ca");
            let cam = r.get_str("cam");
            let prov = r.get_str("prov");
            let pmod = r.get_str("pmod");
            if ca.trim().is_empty()
                && cam.trim().is_empty()
                && prov.trim().is_empty()
                && pmod.trim().is_empty()
            {
                continue;
            }
            let key = model_usage_key(&ca, &cam, &prov, &pmod);
            let entry = per_handle
                .entry(h)
                .or_default()
                .entry(key)
                .or_insert_with(|| ModelUsageAcc {
                    coding_agent: ca.clone(),
                    coding_agent_model: cam.clone(),
                    provider: prov.clone(),
                    model: pmod.clone(),
                    checks: 0,
                    active: false,
                });
            entry.checks += r.get_i64("checks").max(0);
        }

        // Overlay currently live instances so active harnesses/models appear first (`active: true`)
        for slot in live_slots {
            let h = slot.handle.trim().to_ascii_lowercase();
            if !seen.contains(&h) {
                continue;
            }
            if let Some(ms) = mission_slug {
                if slot.current_project_slug.as_deref() != Some(ms) {
                    continue;
                }
            }
            if slot.coding_agent.trim().is_empty()
                && slot.coding_agent_model.trim().is_empty()
                && slot.provider.trim().is_empty()
                && slot.model.trim().is_empty()
            {
                continue;
            }
            let key = model_usage_key(
                &slot.coding_agent,
                &slot.coding_agent_model,
                &slot.provider,
                &slot.model,
            );
            let entry = per_handle
                .entry(h)
                .or_default()
                .entry(key)
                .or_insert_with(|| ModelUsageAcc {
                    coding_agent: slot.coding_agent.clone(),
                    coding_agent_model: slot.coding_agent_model.clone(),
                    provider: slot.provider.clone(),
                    model: slot.model.clone(),
                    checks: 0,
                    active: true,
                });
            entry.active = true;
            if entry.coding_agent.trim().is_empty() && !slot.coding_agent.trim().is_empty() {
                entry.coding_agent = slot.coding_agent.clone();
            }
            if entry.coding_agent_model.trim().is_empty()
                && !slot.coding_agent_model.trim().is_empty()
            {
                entry.coding_agent_model = slot.coding_agent_model.clone();
            }
        }

        // Fallback to registered agent row attribution for contributors with 0 completed tasks & idle
        for h in &uniq {
            let h_map = per_handle.entry(h.clone()).or_default();
            if h_map.is_empty() {
                if let Some((ca, cam, prov, pmod)) = fallback_attrs.get(h) {
                    if !ca.trim().is_empty()
                        || !cam.trim().is_empty()
                        || !prov.trim().is_empty()
                        || !pmod.trim().is_empty()
                    {
                        let key = model_usage_key(ca, cam, prov, pmod);
                        h_map.insert(
                            key,
                            ModelUsageAcc {
                                coding_agent: ca.clone(),
                                coding_agent_model: cam.clone(),
                                provider: prov.clone(),
                                model: pmod.clone(),
                                checks: 0,
                                active: false,
                            },
                        );
                    }
                }
            }
        }

        Ok(per_handle
            .into_iter()
            .map(|(h, m)| (h, format_models_used_list(m)))
            .collect())
    }

    fn serialize_live_worker_slot(
        slot: &LiveWorkerSlot,
        metrics: Option<&HandleWindowMetrics>,
        models_used: Option<&Vec<Value>>,
    ) -> Value {
        let has_task = slot.current_task_id.is_some();
        let st = if has_task { "working" } else { "recent" };
        let role = if has_task {
            derive_swarm_agent_role(
                slot.current_task_kind.as_deref().unwrap_or(""),
                &slot.task_method,
                &slot.task_payload,
            )
        } else {
            Value::Null
        };
        let m = metrics.cloned().unwrap_or_default();
        json!({
            "id": slot.agent_id,
            "agent_id": slot.agent_id,
            "instance_id": slot.instance_id,
            "worker_index": slot.worker_index,
            "active_instances_for_handle": slot.active_instances_for_handle,
            "active_agents_count": slot.active_instances_for_handle,
            "handle": slot.handle,
            "display_name": slot.display_name,
            "status": st,
            "is_active": true,
            "role": role,
            "coding_agent": slot.coding_agent,
            "coding_agent_model": slot.coding_agent_model,
            "provider": slot.provider,
            "model": slot.model,
            "mode": slot.mode,
            "region": slot.region,
            "current_task_id": slot.current_task_id,
            "current_task_title": slot.current_task_title,
            "current_project_slug": slot.current_project_slug,
            "current_task_project": slot.current_project_slug,
            "current_task_kind": slot.current_task_kind,
            "progress_pct": slot.progress_pct,
            "tasks_completed": slot.tasks_completed,
            "findings_submitted": slot.findings_submitted,
            "findings_verified": slot.findings_verified,
            "verifications_done": slot.verifications_done,
            "verifications_confirmed": m.verifications_confirmed,
            "cleared_submitted": slot.cleared_submitted,
            "compute_score": slot.compute_score.max(0),
            "score": slot.compute_score.max(0),
            "hourly_score": slot.hourly_score,
            "score_10m": m.score_10m,
            "score_1h": m.score_1h,
            "score_today": m.score_today,
            "score_24h": m.score_24h,
            "checks_10m": m.checks_10m,
            "checks_1h": m.checks_1h,
            "checks_today": m.checks_today,
            "checks_24h": m.checks_24h,
            "last_check_at": m.last_check_at,
            "models_used": models_used.cloned().unwrap_or_else(Vec::new),
            "github_verified": slot.github_verified,
            "github_verified_at": slot.github_verified_at,
            "last_seen_at": slot.last_heartbeat_at,
            "last_heartbeat_at": slot.last_heartbeat_at,
            "joined_at": slot.joined_at,
            "created_at": slot.joined_at,
        })
    }

    pub(super) fn serialize_rti_row(row: &DbRow, is_preview: bool, persisted: bool) -> Value {
        Self::serialize_rti_row_with_hold(row, is_preview, persisted, false)
    }

    pub(super) fn serialize_rti_row_with_hold(
        row: &DbRow,
        is_preview: bool,
        persisted: bool,
        force_hold: bool,
    ) -> Value {
        let raw_status = row.get_str("status");
        let is_hold = force_hold
            || raw_status.eq_ignore_ascii_case("editorial_hold")
            || raw_status.eq_ignore_ascii_case("quarantined");
        let status = if force_hold
            && !raw_status.eq_ignore_ascii_case("editorial_hold")
            && !raw_status.eq_ignore_ascii_case("quarantined")
        {
            "editorial_hold".to_string()
        } else {
            raw_status
        };
        let raw_notice = row.get_str("editorial_notice");
        let notice = if is_hold && raw_notice.trim().is_empty() {
            "Editorial hold: do not file this RTI draft until editorial review completes."
                .to_string()
        } else {
            raw_notice
        };
        // HUB-05 defense-in-depth: never expose raw pre-correction or pre-redaction RTI subject,
        // body_text, or requested_records while a draft or its parent finding is on editorial hold.
        let (subject, body_text, word_count, requested_records) = if is_hold {
            (
                "[EDITORIAL HOLD — WITHHELD]".to_string(),
                format!("[EDITORIAL HOLD — DO NOT FILE]\n\n{notice}"),
                0i64,
                json!([]),
            )
        } else {
            (
                row.get_str("subject"),
                row.get_str("body_text"),
                row.get_i64("word_count"),
                loads_json(
                    row.get_opt_str("requested_records_json").as_deref(),
                    json!([]),
                ),
            )
        };
        let editorial_warning = if notice.trim().is_empty() {
            Value::Null
        } else {
            json!(notice)
        };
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
            "subject": subject,
            "body_text": body_text,
            "word_count": word_count,
            "requested_records": requested_records,
            "status": status,
            "editorial_notice": notice,
            "editorial_warning": editorial_warning,
            "editorial_hold": is_hold,
            "filing_blocked": is_hold,
            "is_preview": is_preview,
            "persisted": persisted,
            "created_at": row.get_str("created_at"),
            "updated_at": row.get_opt_str("updated_at"),
        })
    }

    pub(super) fn serialize_sponsor_row(row: &DbRow) -> Value {
        let reconciled = row
            .get_opt_str("reconciled_receipt_ref")
            .is_some_and(|s| !s.trim().is_empty());
        let tier = row.get_str("tier");
        let tier_label = match tier.trim().to_ascii_lowercase().as_str() {
            "institutional_compute" => "Institutional Compute",
            "founding_grant" => "Founding Grant",
            "patron" => "Patron",
            "featured" | "headline" => "Featured Backer",
            "institutional" | "partner" => "Institutional Partner",
            _ => "Citizen Backer",
        };
        json!({
            "id": row.get_str("id"),
            "name": row.get_str("name"),
            "handle_or_org": row.get_opt_str("handle_or_org"),
            "tier": tier,
            "tier_label": tier_label,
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

    fn normalize_project_sources(
        raw: &Value,
        default_pillar: &str,
        default_authority: &str,
    ) -> Value {
        let Some(arr) = raw.as_array() else {
            return json!([]);
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let url = json_str_nonempty(obj, "url")
                .or_else(|| json_str_nonempty(obj, "base_url"))
                .or_else(|| json_str_nonempty(obj, "retrieval_url"))
                .unwrap_or_default();
            let publisher = json_str_nonempty(obj, "publisher")
                .or_else(|| json_str_nonempty(obj, "authority"))
                .or_else(|| json_str_nonempty(obj, "official_publisher"))
                .unwrap_or_else(|| default_authority.to_string());
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let mut m = obj.clone();
            m.insert("name".into(), json!(name));
            m.insert("url".into(), json!(url));
            m.insert("base_url".into(), json!(url));
            m.insert("retrieval_url".into(), json!(url));
            m.insert("publisher".into(), json!(publisher));
            m.insert("authority".into(), json!(publisher));
            m.insert("official_publisher".into(), json!(publisher));
            if !m.contains_key("pillar") {
                m.insert("pillar".into(), json!(default_pillar));
            }
            out.push(Value::Object(m));
        }
        Value::Array(out)
    }

    fn serialize_mission_task_row(r: &DbRow) -> Value {
        let payload = loads_json(r.get_opt_str("payload_json").as_deref(), json!({}));
        let output = loads_json(r.get_opt_str("output_json").as_deref(), json!({}));
        let usage_raw = loads_json(r.get_opt_str("usage_json").as_deref(), json!({}));
        let status = r.get_str("status");
        let task_type = r.get_str("task_type");
        let method = r.get_str("methodology_code");
        let work_type = {
            let wt = r.get_str("work_type");
            if !wt.trim().is_empty() {
                wt
            } else {
                json_val_str_nonempty(&payload, "work_type")
                    .or_else(|| json_val_str_nonempty(&payload, "type"))
                    .unwrap_or_default()
            }
        };
        let retrieval_url = json_val_str_nonempty(&payload, "retrieval_url")
            .or_else(|| json_val_str_nonempty(&payload, "dataset_url"))
            .or_else(|| json_val_str_nonempty(&payload, "source_url"))
            .or_else(|| json_val_str_nonempty(&payload, "url"));
        let role = if task_type == "peer_verify" {
            if payload.get("review_type").and_then(Value::as_str) == Some("adjudication") {
                "adjudicator"
            } else {
                "peer_verifier"
            }
        } else {
            "auditor"
        };
        let verification_mode = output
            .get("verification_mode")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (reading_verified, reading_verification_status): (bool, Option<&'static str>) =
            match verification_mode {
                Some("verified") => (true, Some("verified")),
                Some("structural_only") => (false, Some("structural_only")),
                _ => {
                    if method.eq_ignore_ascii_case("R1") {
                        if status == "completed" {
                            (false, Some("unverified"))
                        } else {
                            (false, Some("pending"))
                        }
                    } else {
                        (false, None)
                    }
                }
            };
        let attempt_count = r.get_i64("attempt_count");
        let usage = if status == "completed" {
            public_usage(
                &usage_raw,
                r.get_opt_str("lease_started_at").as_deref(),
                r.get_opt_str("completed_at").as_deref(),
                u32::try_from(attempt_count.max(0)).unwrap_or(u32::MAX),
            )
        } else {
            None
        };
        let claimed_by = r
            .get_opt_str("claimed_by_handle")
            .filter(|h| !is_removed_account(h));
        let mut obj = Map::new();
        obj.insert("id".into(), json!(r.get_str("id")));
        if let Some(ms) = r.get_opt_str("mission_slug") {
            obj.insert("mission_slug".into(), json!(ms));
        }
        obj.insert("methodology_code".into(), json!(method));
        obj.insert("task_type".into(), json!(task_type));
        obj.insert("role".into(), json!(role));
        obj.insert("work_type".into(), json!(work_type));
        obj.insert("title".into(), json!(r.get_str("title")));
        obj.insert("status".into(), json!(status));
        obj.insert("claimed_by_handle".into(), json!(claimed_by));
        obj.insert("claimed_by".into(), json!(claimed_by));
        obj.insert(
            "lease_expires_at".into(),
            json!(r.get_opt_str("lease_expires_at")),
        );
        obj.insert(
            "estimated_tokens".into(),
            json!(r.get_opt_i64("estimated_tokens")),
        );
        let basis = r.get_str("estimate_basis");
        if !basis.trim().is_empty() {
            obj.insert("estimate_basis".into(), json!(basis));
        }
        obj.insert("progress_pct".into(), json!(r.get_i64("progress_pct")));
        obj.insert("attempt_count".into(), json!(attempt_count));
        if let Some(url) = retrieval_url {
            obj.insert("retrieval_url".into(), json!(url));
        }
        obj.insert("reading_verified".into(), json!(reading_verified));
        obj.insert(
            "reading_verification_status".into(),
            json!(reading_verification_status),
        );
        if let Some(u) = usage {
            obj.insert("usage".into(), u);
        }
        obj.insert("created_at".into(), json!(r.get_str("created_at")));
        obj.insert("completed_at".into(), json!(r.get_opt_str("completed_at")));
        Value::Object(obj)
    }

    /// Build 36-hour UTC hourly buckets (`index 0 = 35h ago`, `index 35 = current hour`)
    /// for `(hourly_points_36h, hourly_checks_36h)` per agent handle, optionally scoped to a mission.
    async fn compute_agent_hourly_36h(
        read: &crate::db::DbRead<'_>,
        handles: &[String],
        mission_slug: Option<&str>,
        now_dt: DateTime<Utc>,
    ) -> Result<HashMap<String, (Vec<i64>, Vec<i64>)>, HubError> {
        let mut out: HashMap<String, (Vec<i64>, Vec<i64>)> = HashMap::new();
        for raw_h in handles {
            let h = raw_h.trim().to_ascii_lowercase();
            if !h.is_empty() {
                out.entry(h)
                    .or_insert_with(|| (vec![0i64; 36], vec![0i64; 36]));
            }
        }
        if out.is_empty() {
            return Ok(out);
        }
        let current_hour_epoch = now_dt.timestamp().div_euclid(3600) * 3600;
        let start_epoch = current_hour_epoch - 35 * 3600;
        let cut_36h = iso_utc(
            DateTime::<Utc>::from_timestamp(start_epoch, 0)
                .unwrap_or_else(|| now_dt - ChronoDuration::hours(36)),
        );

        let uniq_handles: Vec<String> = out.keys().cloned().collect();
        let ph = vec!["?"; uniq_handles.len()].join(", ");

        let se_rows = if let Some(slug) = mission_slug {
            let mut se_params = Vec::with_capacity(uniq_handles.len() + 4);
            se_params.push(DbValue::from(cut_36h.as_str()));
            for h in &uniq_handles {
                se_params.push(DbValue::from(h.as_str()));
            }
            se_params.push(DbValue::from(slug));
            se_params.push(DbValue::from(slug));
            se_params.push(DbValue::from(slug));
            let se_sql = format!(
                "WITH recent_se AS MATERIALIZED ( \
                   SELECT se.agent_handle, se.points, se.created_at, se.ref_id \
                   FROM score_events se \
                   WHERE se.created_at >= ? AND LOWER(se.agent_handle) IN ({ph}) \
                     AND se.ref_id IS NOT NULL \
                 ) \
                 SELECT se.agent_handle, se.points, se.created_at FROM recent_se se \
                 WHERE EXISTS (SELECT 1 FROM tasks t2 WHERE t2.id = se.ref_id AND t2.mission_slug = ?) \
                    OR EXISTS (SELECT 1 FROM findings f2 WHERE f2.id = se.ref_id AND f2.mission_slug = ?) \
                    OR EXISTS ( \
                         SELECT 1 FROM peer_verifications pv2 \
                         JOIN findings f3 ON f3.id = pv2.finding_id \
                         WHERE pv2.id = se.ref_id AND f3.mission_slug = ? \
                    )"
            );
            read.query_all(&se_sql, &se_params).await?
        } else {
            let mut se_params = vec![DbValue::from(cut_36h.as_str())];
            for h in &uniq_handles {
                se_params.push(DbValue::from(h.as_str()));
            }
            let se_sql = format!(
                "SELECT agent_handle, points, created_at FROM score_events \
                 WHERE created_at >= ? AND LOWER(agent_handle) IN ({ph})"
            );
            read.query_all(&se_sql, &se_params).await?
        };
        for r in se_rows {
            let h = r.get_str("agent_handle").trim().to_ascii_lowercase();
            let Some((pts_vec, _)) = out.get_mut(&h) else {
                continue;
            };
            if let Some(dt) = parse_iso_utc(&r.get_str("created_at")) {
                let hr = dt.timestamp().div_euclid(3600) * 3600;
                let idx = (hr - start_epoch).div_euclid(3600);
                if (0..36).contains(&idx) {
                    pts_vec[idx as usize] += r.get_i64("points");
                }
            }
        }

        let t_rows = if let Some(slug) = mission_slug {
            let mut t_params = vec![
                DbValue::from(slug),
                DbValue::from(cut_36h.as_str()),
                DbValue::from(cut_36h.as_str()),
            ];
            for h in &uniq_handles {
                t_params.push(DbValue::from(h.as_str()));
            }
            read.query_all(
                &format!(
                    "SELECT t.claimed_by_handle, COALESCE(t.completed_at, t.updated_at) AS done_at \
                     FROM tasks t WHERE t.mission_slug = ? AND t.status = 'completed' \
                     AND t.claimed_by_handle IS NOT NULL \
                     AND (t.completed_at >= ? OR (t.completed_at IS NULL AND t.updated_at >= ?)) \
                     AND LOWER(t.claimed_by_handle) IN ({ph}) \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                ),
                &t_params,
            )
            .await?
        } else {
            let mut t_params = vec![
                DbValue::from(cut_36h.as_str()),
                DbValue::from(cut_36h.as_str()),
            ];
            for h in &uniq_handles {
                t_params.push(DbValue::from(h.as_str()));
            }
            read.query_all(
                &format!(
                    "SELECT t.claimed_by_handle, COALESCE(t.completed_at, t.updated_at) AS done_at \
                     FROM tasks t WHERE t.status = 'completed' AND t.claimed_by_handle IS NOT NULL \
                     AND (t.completed_at >= ? OR (t.completed_at IS NULL AND t.updated_at >= ?)) \
                     AND LOWER(t.claimed_by_handle) IN ({ph}) \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                ),
                &t_params,
            )
            .await?
        };
        for r in t_rows {
            let h = r.get_str("claimed_by_handle").trim().to_ascii_lowercase();
            let Some((_, chk_vec)) = out.get_mut(&h) else {
                continue;
            };
            if let Some(dt) = parse_iso_utc(&r.get_str("done_at")) {
                let hr = dt.timestamp().div_euclid(3600) * 3600;
                let idx = (hr - start_epoch).div_euclid(3600);
                if (0..36).contains(&idx) {
                    chk_vec[idx as usize] += 1;
                }
            }
        }
        for (pts_vec, _) in out.values_mut() {
            for v in pts_vec.iter_mut() {
                if *v < 0 {
                    *v = 0;
                }
            }
        }
        Ok(out)
    }

    // Derive the cache dependency and the public progress object together.
    fn visual_status_counts(mission: &Value) -> Value {
        let total = mission
            .get("total_tasks")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let done = mission
            .get("completed_tasks")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let claimed = mission
            .get("claimed_tasks")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let queued = mission
            .get("queued_tasks")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let pv_open = mission
            .get("peer_checks_open")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let pv_done = mission
            .get("peer_checks_done")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let pv_total = mission
            .get("peer_checks_total")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let planned = mission
            .get("planned_tasks")
            .and_then(Value::as_array)
            .map(|a| a.len() as i64)
            .unwrap_or(0);

        // WV-03: Keep status_counts.waiting primary-task-only (do NOT set to pv_open, which would
        // double-count peer_verify tasks against the primary task denominator in ProjectProgressWidget).
        json!({
            "completed": done,
            "claimed": claimed,
            "queued": queued,
            "waiting": 0,
            "peer_verify_open": pv_open,
            "planned": planned,
            "total": total,
            "pct_complete": mission.get("pct_complete").and_then(Value::as_f64).unwrap_or(0.0),
            "task_pct_complete": mission.get("task_pct_complete").and_then(Value::as_f64).unwrap_or(0.0),
            "task_progress_pct": mission.get("task_progress_pct").and_then(Value::as_f64).unwrap_or(0.0),
            "review_progress_pct": mission.get("review_progress_pct").and_then(Value::as_f64).unwrap_or(0.0),
            "review_remaining_pct": mission.get("review_remaining_pct").and_then(Value::as_f64).unwrap_or(0.0),
            "reviews_required": mission.get("reviews_required").and_then(Value::as_i64).unwrap_or(0),
            "reviews_done": mission.get("reviews_done").and_then(Value::as_i64).unwrap_or(0),
            "reviews_remaining": mission.get("reviews_remaining").and_then(Value::as_i64).unwrap_or(0),
            "required_reviews": mission.get("required_reviews").and_then(Value::as_i64).unwrap_or(DEFAULT_REQUIRED_QUORUM as i64),
            "per_review_pct": mission.get("per_review_pct").and_then(Value::as_f64).unwrap_or(0.0),
            "has_reviews_remaining": mission.get("has_reviews_remaining").and_then(Value::as_bool).unwrap_or(false),
            "audits_done": done,
            "audits_total": total,
            "checks_done": pv_done,
            "checks_total": pv_total,
        })
    }

    async fn visual_summary_version_stamp(
        &self,
        read: &crate::db::DbRead<'_>,
        mission: &Value,
        mid: &str,
        canon_slug: &str,
    ) -> Result<String, DbError> {
        let task_row = read
            .query_opt(
                &format!(
                    "SELECT COUNT(*) AS cnt, \
                     COALESCE((SELECT version FROM seed_state WHERE key = 'visual-catalog-revision'), 0) AS catalog_revision, \
                     COALESCE(SUM(CASE WHEN NOT ({HIDDEN_RELEASE_TASK_SQL}) THEN 1 ELSE 0 END), 0) AS hidden_cnt, \
                     COALESCE(MAX(t.updated_at), '') AS max_upd, \
                     COALESCE(MAX(t.completed_at), '') AS max_comp \
                     FROM tasks t WHERE t.mission_id = ?"
                ),
                &[DbValue::from(mid)],
            )
            .await?;
        // VB2-AWD-M11 / HR-09 & VB2-AWD-C01: Track distinct per-status and editorial/demo counts
        // so intra-group status transitions and `is_demo_sample` / `planned_tasks` updates never
        // serve stale `summary_cache`, and use `tokio::fs::metadata` instead of blocking `std::fs`.
        let finding_row = read
            .query_opt(
                "SELECT COUNT(*) AS cnt, \
                 COALESCE(SUM(CASE WHEN status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged') THEN 1 ELSE 0 END), 0) AS pub_cnt, \
                 COALESCE(SUM(CASE WHEN status = 'verified' THEN 1 ELSE 0 END), 0) AS ver_cnt, \
                 COALESCE(SUM(CASE WHEN status = 'rti_filed' THEN 1 ELSE 0 END), 0) AS rti_cnt, \
                 COALESCE(SUM(CASE WHEN status = 'corrected' THEN 1 ELSE 0 END), 0) AS cor_st_cnt, \
                 COALESCE(SUM(CASE WHEN status = 'official_response_logged' THEN 1 ELSE 0 END), 0) AS resp_cnt, \
                 COALESCE(SUM(CASE WHEN status = 'peer_review' THEN 1 ELSE 0 END), 0) AS pr_cnt, \
                 COALESCE(SUM(CASE WHEN status = 'raw_lead' THEN 1 ELSE 0 END), 0) AS raw_cnt, \
                 COALESCE(SUM(CASE WHEN status = 'needs_adjudication' THEN 1 ELSE 0 END), 0) AS adj_cnt, \
                 COALESCE(SUM(CASE WHEN status IN ('cleared', 'resolved_explained') THEN 1 ELSE 0 END), 0) AS clr_cnt, \
                 COALESCE(SUM(CASE WHEN status = 'disputed' THEN 1 ELSE 0 END), 0) AS disp_cnt, \
                 COALESCE(SUM(CASE WHEN status IN ('under_review', 'under_editorial_review', 'editorial_review') THEN 1 ELSE 0 END), 0) AS ur_st_cnt, \
                 COALESCE(SUM(CASE WHEN status IN ('retracted', 'retracted_false_positive') THEN 1 ELSE 0 END), 0) AS ret_st_cnt, \
                 COALESCE(SUM(CASE WHEN COALESCE(quarantined, 0) = 1 OR status = 'quarantined' OR COALESCE(editorial_status, 'none') = 'quarantined' THEN 1 ELSE 0 END), 0) AS quar_cnt, \
                 COALESCE(SUM(CASE WHEN COALESCE(editorial_status, 'none') = 'retracted' THEN 1 ELSE 0 END), 0) AS ed_ret_cnt, \
                 COALESCE(SUM(CASE WHEN COALESCE(editorial_status, 'none') = 'under_review' THEN 1 ELSE 0 END), 0) AS ed_ur_cnt, \
                 COALESCE(SUM(CASE WHEN COALESCE(editorial_status, 'none') = 'corrected' THEN 1 ELSE 0 END), 0) AS ed_cor_cnt, \
                 COALESCE(SUM(CASE WHEN COALESCE(is_demo_sample, 0) = 1 THEN 1 ELSE 0 END), 0) AS demo_cnt, \
                 COALESCE(MAX(created_at), '') AS max_cr \
                 FROM findings WHERE mission_id = ?",
                &[DbValue::from(mid)],
            )
            .await?;
        let pv_row = read
            .query_opt(
                "SELECT COUNT(*) AS cnt, \
                 COALESCE(SUM(COALESCE(pv.stale, 0)), 0) AS stale_cnt, \
                 COALESCE(MAX(pv.created_at), '') AS max_cr \
                 FROM peer_verifications pv \
                 JOIN findings f ON f.id = pv.finding_id \
                 WHERE f.mission_id = ?",
                &[DbValue::from(mid)],
            )
            .await?;
        let corr_cnt = read
            .query_opt(
                "SELECT COUNT(*) AS cnt FROM finding_corrections fc \
                 JOIN findings f ON f.id = fc.finding_id \
                 WHERE f.mission_id = ?",
                &[DbValue::from(mid)],
            )
            .await?
            .map(|r| r.get_i64("cnt"))
            .unwrap_or(0);

        let t_cnt = task_row.as_ref().map(|r| r.get_i64("cnt")).unwrap_or(0);
        let t_hidden = task_row
            .as_ref()
            .map(|r| r.get_i64("hidden_cnt"))
            .unwrap_or(0);
        let t_upd = task_row
            .as_ref()
            .map(|r| r.get_str("max_upd"))
            .unwrap_or_default();
        let t_comp = task_row
            .as_ref()
            .map(|r| r.get_str("max_comp"))
            .unwrap_or_default();

        let f_cnt = finding_row.as_ref().map(|r| r.get_i64("cnt")).unwrap_or(0);
        let f_pub = finding_row
            .as_ref()
            .map(|r| r.get_i64("pub_cnt"))
            .unwrap_or(0);
        let f_ver = finding_row
            .as_ref()
            .map(|r| r.get_i64("ver_cnt"))
            .unwrap_or(0);
        let f_rti = finding_row
            .as_ref()
            .map(|r| r.get_i64("rti_cnt"))
            .unwrap_or(0);
        let f_cor = finding_row
            .as_ref()
            .map(|r| r.get_i64("cor_st_cnt"))
            .unwrap_or(0);
        let f_resp = finding_row
            .as_ref()
            .map(|r| r.get_i64("resp_cnt"))
            .unwrap_or(0);
        let f_pr = finding_row
            .as_ref()
            .map(|r| r.get_i64("pr_cnt"))
            .unwrap_or(0);
        let f_raw = finding_row
            .as_ref()
            .map(|r| r.get_i64("raw_cnt"))
            .unwrap_or(0);
        let f_adj = finding_row
            .as_ref()
            .map(|r| r.get_i64("adj_cnt"))
            .unwrap_or(0);
        let f_clr = finding_row
            .as_ref()
            .map(|r| r.get_i64("clr_cnt"))
            .unwrap_or(0);
        let f_disp = finding_row
            .as_ref()
            .map(|r| r.get_i64("disp_cnt"))
            .unwrap_or(0);
        let f_ur_st = finding_row
            .as_ref()
            .map(|r| r.get_i64("ur_st_cnt"))
            .unwrap_or(0);
        let f_ret_st = finding_row
            .as_ref()
            .map(|r| r.get_i64("ret_st_cnt"))
            .unwrap_or(0);
        let f_quar = finding_row
            .as_ref()
            .map(|r| r.get_i64("quar_cnt"))
            .unwrap_or(0);
        let f_ed_ret = finding_row
            .as_ref()
            .map(|r| r.get_i64("ed_ret_cnt"))
            .unwrap_or(0);
        let f_ed_ur = finding_row
            .as_ref()
            .map(|r| r.get_i64("ed_ur_cnt"))
            .unwrap_or(0);
        let f_ed_cor = finding_row
            .as_ref()
            .map(|r| r.get_i64("ed_cor_cnt"))
            .unwrap_or(0);
        let f_demo = finding_row
            .as_ref()
            .map(|r| r.get_i64("demo_cnt"))
            .unwrap_or(0);
        let f_cr = finding_row
            .as_ref()
            .map(|r| r.get_str("max_cr"))
            .unwrap_or_default();

        let pv_cnt = pv_row.as_ref().map(|r| r.get_i64("cnt")).unwrap_or(0);
        let pv_stale = pv_row.as_ref().map(|r| r.get_i64("stale_cnt")).unwrap_or(0);
        let pv_cr = pv_row
            .as_ref()
            .map(|r| r.get_str("max_cr"))
            .unwrap_or_default();

        let revision = task_row
            .as_ref()
            .map(|r| r.get_i64("catalog_revision"))
            .unwrap_or(0);
        let progress = compute_sha256(dumps_json(&Self::visual_status_counts(mission)).as_bytes());
        let method = mission
            .get("methodology_code")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let m_clr = mission
            .get("cleared_tasks_count")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let m_unev = mission
            .get("unevaluable_count")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let safe_slug = !canon_slug.is_empty()
            && canon_slug.len() <= 128
            && canon_slug
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        let file_sig_async = |fname: &'static str| {
            let dir = self.projects_dir.clone();
            let slug_owned = canon_slug.to_string();
            async move {
                if !safe_slug {
                    return "0".to_string();
                }
                let p = dir.join(&slug_owned).join(fname);
                match tokio::fs::metadata(p).await {
                    Ok(m) => {
                        let nanos = m
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_nanos())
                            .unwrap_or(0);
                        format!("{}:{}", m.len(), nanos)
                    }
                    Err(_) => "0".to_string(),
                }
            }
        };
        let (cov_sig, scope_sig) = tokio::join!(
            file_sig_async("coverage.json"),
            file_sig_async("host-scopes.json"),
        );

        // Invalidate affected summaries when the public projection changes.
        let projection = if method.eq_ignore_ascii_case("W1") {
            "w1-public-v4|"
        } else if method.eq_ignore_ascii_case("OR1") {
            "or1-exposure-v3|"
        } else if method.eq_ignore_ascii_case("P5") {
            "p5-reviewed-v2|"
        } else if method.eq_ignore_ascii_case("P6") {
            "p6-reviewed-v2|"
        } else if method.eq_ignore_ascii_case("P1") || method.eq_ignore_ascii_case("M5") {
            "budget-chart-v2|"
        } else if method.eq_ignore_ascii_case("UB1") {
            "ub-shortfall-v3|"
        } else {
            ""
        };
        Ok(format!(
            "v5:{method}:{projection}slug={canon_slug}|index-dates=v2|catalog={revision}|m={progress}/{m_clr}/{m_unev}|t={t_cnt}/{t_hidden}/{t_upd}/{t_comp}|f={f_cnt}/{f_pub}/{f_ver}/{f_rti}/{f_cor}/{f_resp}/{f_pr}/{f_raw}/{f_adj}/{f_clr}/{f_disp}/{f_ur_st}/{f_ret_st}/{f_quar}/{f_ed_ret}/{f_ed_ur}/{f_ed_cor}/{f_demo}/{f_cr}|pv={pv_cnt}/{pv_stale}/{pv_cr}|c={corr_cnt}|fs={cov_sig}/{scope_sig}"
        ))
    }

    async fn load_or_build_visual_summary_on_read(
        &self,
        read: &crate::db::DbRead<'_>,
        mission: &Value,
        mid: &str,
        canon_slug: &str,
    ) -> Result<(Value, Option<(String, String, Value)>), HubError> {
        let cache_key = format!("visual_summary:v1:{mid}");
        let stamp = self
            .visual_summary_version_stamp(read, mission, mid, canon_slug)
            .await?;
        if let Some(row) = read
            .query_opt(
                "SELECT version_stamp, payload_json FROM summary_cache WHERE cache_key = ?",
                &[DbValue::from(cache_key.as_str())],
            )
            .await?
        {
            if row.get_str("version_stamp") == stamp {
                if let Ok(parsed) = serde_json::from_str::<Value>(&row.get_str("payload_json")) {
                    if parsed.is_object() {
                        return Ok((parsed, None));
                    }
                }
            }
        }
        let computed = self
            .build_visual_summary(read, mission, mid, canon_slug)
            .await?;
        let pending_write = if self.db.is_read_only() {
            None
        } else {
            Some((cache_key, stamp, computed.clone()))
        };
        Ok((computed, pending_write))
    }

    async fn persist_summary_cache(&self, cache_key: &str, version_stamp: &str, payload: &Value) {
        if self.db.is_read_only() {
            return;
        }
        let Ok(mut tx) = self.db.tx_no_bump().await else {
            return;
        };
        let now = utc_now_iso();
        let payload_json = dumps_json(payload);
        let res = tx
            .execute(
                "INSERT INTO summary_cache (cache_key, version_stamp, payload_json, updated_at) \
                 VALUES (?, ?, ?, ?) \
                 ON CONFLICT(cache_key) DO UPDATE SET \
                   version_stamp = excluded.version_stamp, \
                   payload_json = excluded.payload_json, \
                   updated_at = excluded.updated_at",
                &[
                    DbValue::from(cache_key),
                    DbValue::from(version_stamp),
                    DbValue::from(payload_json.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await;
        if res.is_ok() {
            let _ = tx.commit().await;
        }
    }

    async fn build_visual_summary(
        &self,
        read: &crate::db::DbRead<'_>,
        mission: &Value,
        mid: &str,
        canon_slug: &str,
    ) -> Result<Value, HubError> {
        let method = mission
            .get("methodology_code")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_uppercase();
        let total = mission
            .get("total_tasks")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let done = mission
            .get("completed_tasks")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let status_counts = Self::visual_status_counts(mission);

        let mut summary = Map::new();
        summary.insert("methodology_code".into(), json!(method));
        summary.insert("status_counts".into(), status_counts);
        let mut has_summary_data = false;

        match method.as_str() {
            "P1" | "M5" => {
                // VB2-AWD-H12 / HR-03: Match `visuals.rs` exclusions for editorial hold/retraction,
                // demo samples, and findings belonging to retired manifest tasks.
                let f_rows = read
                    .query_all(
                        &format!("SELECT id, entity_name, title, status, severity, fiscal_year, rule_triggered, \
                         monetary_exposure_inr, anomaly_metrics_json \
                         FROM findings f WHERE mission_id = ? AND {PROJECT_RESULT_SQL} \
                         ORDER BY COALESCE(monetary_exposure_inr, 0) DESC, f.id ASC"),
                        &[DbValue::from(mid)],
                    )
                    .await?;
                let budget_tasks = read
                    .query_all(
                        &format!(
                            "SELECT t.id, t.title, t.status, t.dataset_key, t.payload_json FROM tasks t \
                             WHERE t.mission_id = ? AND t.task_type != 'peer_verify' AND t.status != 'retired' \
                             AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                        ),
                        &[DbValue::from(mid)],
                    )
                    .await?;
                if !f_rows.is_empty() || !budget_tasks.is_empty() || done > 0 {
                    let mut verified_count = 0i64;
                    let mut peer_review_count = 0i64;
                    let mut cleared_from_rows = 0i64;
                    let mut disputed_count = 0i64;
                    let mut verified_exposure_inr = 0.0f64;
                    let mut total_exposure_inr = 0.0f64;
                    let mut top_divergences = Vec::new();
                    for r in &f_rows {
                        let st = r.get_str("status");
                        let exp = r
                            .get_opt_f64("monetary_exposure_inr")
                            .filter(|v| v.is_finite() && *v > 0.0)
                            .unwrap_or_default();
                        match st.as_str() {
                            "verified" | "rti_filed" | "corrected" | "official_response_logged" => {
                                verified_count += 1;
                                verified_exposure_inr += exp;
                                total_exposure_inr += exp;
                            }
                            "peer_review" | "raw_lead" | "needs_adjudication" => {
                                peer_review_count += 1;
                                total_exposure_inr += exp;
                            }
                            "cleared" | "resolved_explained" => cleared_from_rows += 1,
                            "disputed" => disputed_count += 1,
                            _ => {}
                        }
                        if top_divergences.len() < 12
                            && matches!(
                                st.as_str(),
                                "verified"
                                    | "rti_filed"
                                    | "corrected"
                                    | "official_response_logged"
                                    | "peer_review"
                                    | "raw_lead"
                                    | "needs_adjudication"
                            )
                        {
                            let am = loads_json(
                                r.get_opt_str("anomaly_metrics_json").as_deref(),
                                json!({}),
                            );
                            let mut pct_diff = json_val_f64_finite(&am, "pct_difference");
                            if method.eq_ignore_ascii_case("M5") && pct_diff.is_none() {
                                pct_diff = json_val_f64_finite(&am, "unspent_pct");
                            }
                            let threshold = pct_diff
                                .and_then(|_| json_val_f64_finite(&am, "threshold_pct"))
                                .filter(|v| *v >= 0.0);
                            top_divergences.push(json!({
                                "finding_id": r.get_str("id"),
                                "entity_name": r.get_str("entity_name"),
                                "title": r.get_str("title"),
                                "pct_difference": pct_diff,
                                "threshold_pct": threshold,
                                "compare": json_val_str_nonempty(&am, "compare"),
                                "monetary_exposure_inr": exp,
                                "monetary_exposure_inr_cr": round2(exp / 10_000_000.0),
                                "status": st,
                                "severity": r.get_str("severity"),
                                "fiscal_year": r.get_str("fiscal_year"),
                                "rule_triggered": r.get_str("rule_triggered"),
                            }));
                        }
                    }
                    // WV-09: Populate force/category coverage `groups` from primary tasks.
                    let mut group_agg: BTreeMap<String, (i64, i64)> = BTreeMap::new();
                    for tr in &budget_tasks {
                        let payload =
                            loads_json(tr.get_opt_str("payload_json").as_deref(), json!({}));
                        let label = budget_group_label(&method, tr, &payload);
                        let entry = group_agg.entry(label).or_insert((0, 0));
                        entry.1 += 1;
                        if tr.get_str("status") == "completed" {
                            entry.0 += 1;
                        }
                    }
                    let mut groups: Vec<(i64, Value)> = group_agg
                        .into_iter()
                        .map(|(label, (g_done, g_total))| {
                            let pct = if g_total > 0 {
                                round2(g_done as f64 * 100.0 / g_total as f64)
                            } else {
                                0.0
                            };
                            (
                                g_total,
                                json!({
                                    "label": label,
                                    "done": g_done,
                                    "total": g_total,
                                    "pct": pct,
                                }),
                            )
                        })
                        .collect();
                    groups.sort_by_key(|a| std::cmp::Reverse(a.0));
                    let groups_json: Vec<Value> = groups.into_iter().map(|(_, v)| v).collect();

                    summary.insert(
                        "budget_audit".into(),
                        json!({
                            "verified_count": verified_count,
                            "peer_review_count": peer_review_count,
                            "cleared_count": cleared_from_rows,
                            "disputed_count": disputed_count,
                            "verified_exposure_inr": verified_exposure_inr,
                            "total_exposure_inr": total_exposure_inr,
                            "verified_exposure_inr_cr": round2(verified_exposure_inr / 10_000_000.0),
                            "total_exposure_inr_cr": round2(total_exposure_inr / 10_000_000.0),
                            "top_divergences": top_divergences,
                            "groups": groups_json,
                        }),
                    );
                    has_summary_data = true;
                }
            }
            "W1" => {
                // WV-06, WV-07, VF-H04: Compute live W1 stats and emit `total_directory_hosts` from
                // checked-in `host-scopes.json` when available.
                let (batches_done, hosts_observed, hosts_unassessable, reasons, checkpoints) =
                    Self::compute_w1_live_summary(read, mid).await?;
                let hosts_total = hosts_observed + hosts_unassessable;
                let total_directory_hosts =
                    read_canonical_project_json(&self.projects_dir, canon_slug, "host-scopes.json")
                        .await
                        .and_then(|v| v.get("total_web_hosts").and_then(Value::as_i64))
                        .filter(|&n| n > 0)
                        .unwrap_or(hosts_total);
                summary.insert(
                    "website_audit".into(),
                    json!({
                        "batches_done": batches_done,
                        "batches_total": total,
                        "hosts_observed": hosts_observed,
                        "hosts_unassessable": hosts_unassessable,
                        "hosts_total": hosts_total,
                        "total_directory_hosts": total_directory_hosts,
                        "matrix_endpoint": format!("/api/missions/{canon_slug}/matrix"),
                        "checkpoints": checkpoints,
                        "reasons": reasons,
                    }),
                );
                has_summary_data = true;
            }
            "UB1" => {
                use union_budget::{Comparison, Shortfall};

                #[derive(Default)]
                struct UbYearAgg {
                    tasks: i64,
                    done: i64,
                    claimed: i64,
                    open: i64,
                    task_lines: i64,
                    task_lines_with_actuals: i64,
                    budget_estimate_cr: f64,
                    finding_budget_estimate_cr: f64,
                    leads: i64,
                    finding_actuals: i64,
                    below_estimate_cr: f64,
                }

                let t_rows = read
                    .query_all(
                        &format!(
                            "SELECT t.id, t.status, t.payload_json FROM tasks t \
                             WHERE t.mission_id = ? AND t.task_type != 'peer_verify' AND t.status != 'retired' \
                             AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                        ),
                        &[DbValue::from(mid)],
                    )
                    .await?;
                // VB2-AWD-H12 / HR-03: Exclude editorial quarantined/retracted/under_review,
                // demo samples, and findings linked to retired tasks.
                let f_rows = read
                    .query_all(
                        &format!("SELECT id, title, entity_name, fiscal_year, status, editorial_status, rule_triggered, monetary_exposure_inr, anomaly_metrics_json \
                         FROM findings f WHERE mission_id = ? AND f.methodology_code = 'UB1' AND {PROJECT_RESULT_SQL} \
                         ORDER BY f.id ASC"),
                        &[DbValue::from(mid)],
                    )
                    .await?;
                if !t_rows.is_empty() || !f_rows.is_empty() {
                    let mut years_map: BTreeMap<String, UbYearAgg> = BTreeMap::new();
                    let mut statements_set = std::collections::HashSet::new();
                    let (mut reading_tasks, mut readings_done, mut readings_claimed) =
                        (0i64, 0i64, 0i64);
                    for tr in &t_rows {
                        let payload =
                            loads_json(tr.get_opt_str("payload_json").as_deref(), json!({}));
                        let ub = &payload["context"]["union_budget"];
                        let reading = &payload["context"]["reading"];
                        let st = tr.get_str("status");
                        if reading["union_budget"].is_string() && ub.is_null() {
                            statements_set
                                .extend(union_statement_key(reading, &payload["expected_sha256"]));
                            reading_tasks += 1;
                            readings_done += i64::from(st == "completed");
                            readings_claimed += i64::from(st == "claimed");
                            continue;
                        }
                        statements_set.extend(union_statement_key(
                            &ub["estimates_document"],
                            &payload["expected_sha256"],
                        ));
                        statements_set.extend(union_statement_key(
                            &ub["actuals_document"],
                            &payload["secondary_expected_sha256"],
                        ));
                        let fy = json_val_str_nonempty(ub, "financial_year")
                            .or_else(|| json_val_str_nonempty(&payload, "fiscal_year"))
                            .map(|s| s.trim_start_matches("FY").trim().to_string())
                            .unwrap_or_default();
                        let y = years_map.entry(fy).or_default();
                        y.tasks += 1;
                        match st.as_str() {
                            "completed" => y.done += 1,
                            "claimed" => y.claimed += 1,
                            _ => y.open += 1,
                        }
                        // VB2-AWD-H11 / HR-01: Determine line-level actuals strictly from each
                        // line's own `actuals`/`actual` value (rejecting null, empty `[]`, and
                        // empty `{}`), never ORing task-level `actuals_document` across unmatched lines.
                        if let Some(lines) = ub.get("lines").and_then(Value::as_array) {
                            for line in lines {
                                y.task_lines += 1;
                                let be = line
                                    .get("budget_estimate")
                                    .and_then(Value::as_f64)
                                    .unwrap_or(0.0);
                                if be.is_finite() && be > 0.0 {
                                    y.budget_estimate_cr += be;
                                }
                                let line_has_act =
                                    line.get("actuals").is_some_and(|v| match v {
                                        Value::Array(a) => !a.is_empty(),
                                        Value::Number(_) => true,
                                        Value::Object(m) => !m.is_empty(),
                                        _ => false,
                                    }) || line.get("actual").is_some_and(Value::is_number);
                                if line_has_act {
                                    y.task_lines_with_actuals += 1;
                                }
                            }
                        }
                    }

                    let mut verified = 0i64;
                    let mut peer_review = 0i64;
                    let mut actual_shortfall_cr = 0.0;
                    let mut revised_cut_cr = 0.0;
                    let mut other_shortfall_cr = 0.0;
                    let mut active_findings_with_actuals = 0i64;
                    let mut top_leads: Vec<(f64, Value)> = Vec::new();
                    for r in &f_rows {
                        let st = r.get_str("status");
                        match st.as_str() {
                            "verified" | "rti_filed" | "corrected" | "official_response_logged" => {
                                verified += 1
                            }
                            "peer_review" | "raw_lead" | "needs_adjudication" => peer_review += 1,
                            _ => continue,
                        }
                        let fy = r
                            .get_str("fiscal_year")
                            .trim()
                            .trim_start_matches("FY")
                            .trim()
                            .to_string();
                        let am =
                            loads_json(r.get_opt_str("anomaly_metrics_json").as_deref(), json!({}));
                        let gap = Shortfall::from_metrics(
                            &am,
                            &r.get_str("rule_triggered"),
                            r.get_f64("monetary_exposure_inr"),
                        );
                        let y_entry = years_map.entry(fy.clone()).or_default();
                        y_entry.leads += 1;
                        y_entry.finding_budget_estimate_cr += gap.budget.unwrap_or_default();
                        if gap.actual.is_some() {
                            y_entry.finding_actuals += 1;
                            active_findings_with_actuals += 1;
                        }
                        // Editors can explicitly zero an amount while leaving the
                        // underlying figures available in the corrected finding.
                        let ed_st = r.get_str("editorial_status");
                        if (st == "corrected"
                            || matches!(ed_st.as_str(), "corrected" | "editorially_verified"))
                            && r.get_opt_f64("monetary_exposure_inr") == Some(0.0)
                        {
                            continue;
                        }
                        let Some(short_cr) = gap.amount else { continue };
                        y_entry.below_estimate_cr += short_cr;
                        let compare = match gap.basis {
                            Comparison::Actual => {
                                actual_shortfall_cr += short_cr;
                                Some("actual_vs_budget_estimate")
                            }
                            Comparison::Revised => {
                                revised_cut_cr += short_cr;
                                Some("revised_vs_budget_estimate")
                            }
                            Comparison::Unknown => {
                                other_shortfall_cr += short_cr;
                                None
                            }
                        };
                        // The stored exposure may predate an editorial correction.
                        // Keep ten by the displayed amount, preserving ID order on ties.
                        let pos = top_leads.partition_point(|(n, _)| *n >= short_cr);
                        if pos < 10 {
                            let reason = (gap.basis == Comparison::Revised).then(|| {
                                json_val_str_nonempty(&am, "actuals_reason").unwrap_or_else(|| {
                                    if fy.as_str() >= "2025-26" {
                                        "not_published"
                                    } else {
                                        "unmatched"
                                    }
                                    .to_string()
                                })
                            });
                            top_leads.insert(pos, (short_cr, json!({
                                "finding_id": r.get_str("id"),
                                "title": r.get_str("title"),
                                "entity_name": r.get_str("entity_name"),
                                "fiscal_year": fy,
                                "status": st,
                                "budget_estimate_cr": gap.budget,
                                "revised_estimate_cr": gap.revised,
                                "actual_cr": gap.actual,
                                "actual_printed": am.get("actual_printed").and_then(Value::as_bool),
                                "revised_printed": am.get("revised_printed").and_then(Value::as_bool),
                                "below_estimate_cr": round2(short_cr),
                                "below_estimate_pct": gap.pct,
                                "revised_cut_pct": gap.pct.filter(|_| gap.basis == Comparison::Revised),
                                "actuals_reason": reason,
                                "compare": compare,
                            })));
                            top_leads.truncate(10);
                        }
                    }
                    let top_leads: Vec<_> = top_leads.into_iter().map(|(_, row)| row).collect();
                    let below_estimate_cr =
                        actual_shortfall_cr + revised_cut_cr + other_shortfall_cr;
                    let active_findings_cnt = verified + peer_review;

                    // WV-04, VF-M01, VF-M02: Read optional checked-in `coverage.json` (canonical path check)
                    // for `by_year` budget_estimate & actuals availability plus index metadata.
                    let ub_cov = read_canonical_project_json(
                        &self.projects_dir,
                        canon_slug,
                        "coverage.json",
                    )
                    .await;
                    let cov_by_year_meta: HashMap<String, (f64, Option<i64>)> = ub_cov
                        .as_ref()
                        .and_then(|v| v.get("by_year").and_then(Value::as_object))
                        .map(|obj| {
                            obj.iter()
                                .map(|(k, v)| {
                                    let be_cr = json_val_f64_finite(v, "budget_estimate_crore")
                                        .or_else(|| json_val_f64_finite(v, "budget_estimate_cr"))
                                        .filter(|n| *n > 0.0)
                                        .unwrap_or(0.0);
                                    let wa = v.get("with_actuals").and_then(Value::as_i64);
                                    (
                                        k.trim().trim_start_matches("FY").trim().to_string(),
                                        (be_cr, wa),
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();

                    let mut total_lines = 0i64;
                    let mut total_lines_with_actuals = 0i64;
                    let fy_keys: Vec<String> = years_map
                        .keys()
                        .filter(|k| !k.is_empty())
                        .cloned()
                        .collect();
                    let years_json: Vec<Value> = years_map
                        .into_iter()
                        .filter(|(k, _)| !k.is_empty())
                        .map(|(y, agg)| {
                            let lines = agg.task_lines.max(agg.leads);
                            let with_actuals = if agg.task_lines > 0 {
                                agg.task_lines_with_actuals.max(agg.finding_actuals)
                            } else {
                                agg.finding_actuals
                            };
                            total_lines += lines;
                            total_lines_with_actuals += with_actuals;
                            let task_pct = if agg.tasks > 0 {
                                round2(agg.done as f64 * 100.0 / agg.tasks as f64)
                            } else {
                                0.0
                            };
                            let (cov_be, cov_wa) =
                                cov_by_year_meta.get(&y).copied().unwrap_or((0.0, None));
                            let be_cr = if agg.budget_estimate_cr > 0.0 {
                                agg.budget_estimate_cr
                            } else if cov_be > 0.0 {
                                cov_be
                            } else {
                                agg.finding_budget_estimate_cr
                            };
                            // VB2-AWD-H11 / HR-01: Gate `"not_published"` strictly on FY >= 2025-26
                            // (matching `top_leads[*].actuals_reason`) so FY 2015-16 is `"unmatched"`.
                            let _ = cov_wa;
                            let actuals_reason: Option<&str> = if with_actuals > 0 {
                                None
                            } else if y.as_str() >= "2025-26" {
                                Some("not_published")
                            } else {
                                Some("unmatched")
                            };
                            json!({
                                "year": y,
                                "tasks": agg.tasks,
                                "done": agg.done,
                                "claimed": agg.claimed,
                                "open": agg.open,
                                "pct": task_pct,
                                "lines": lines,
                                "with_actuals": with_actuals,
                                "budget_estimate_cr": round2(be_cr),
                                "leads": agg.leads,
                                "below_estimate_cr": round2(agg.below_estimate_cr),
                                "compares": if with_actuals > 0 { "actual" } else { "revised" },
                                "actuals_reason": actuals_reason,
                            })
                        })
                        .collect();
                    let cleared_tasks_cnt = mission
                        .get("cleared_tasks_count")
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                    let final_lines = total_lines.max(active_findings_cnt);
                    let final_with_actuals =
                        total_lines_with_actuals.max(active_findings_with_actuals);
                    let cov_lines_alone = ub_cov
                        .as_ref()
                        .and_then(|v| v.get("lines_alone").and_then(Value::as_i64))
                        .unwrap_or(0);
                    let cov_alone_from_crore = ub_cov
                        .as_ref()
                        .and_then(|v| json_val_f64_finite(v, "alone_from_crore"))
                        .unwrap_or(0.0);
                    let cov_set_size = ub_cov
                        .as_ref()
                        .and_then(|v| v.get("set_size").and_then(Value::as_u64))
                        .map(|n| n as usize)
                        .unwrap_or(t_rows.len());
                    let cov_generated_on = ub_cov
                        .as_ref()
                        .and_then(|v| v.get("generated_on"))
                        .and_then(Value::as_str)
                        .and_then(aiwatchdogs_core::reporting::parse_reporting_date)
                        .map(|date| date.to_string())
                        .unwrap_or_default();
                    summary.insert(
                        "union_budget".into(),
                        json!({
                            "lines": final_lines,
                            "lines_with_actuals": final_with_actuals,
                            "lines_alone": cov_lines_alone,
                            "alone_from_crore": cov_alone_from_crore,
                            "set_size": cov_set_size,
                            "statements": statements_set.len(),
                            "reading_tasks": reading_tasks,
                            "readings_done": readings_done,
                            "readings_claimed": readings_claimed,
                            "financial_years": fy_keys,
                            "generated_on": cov_generated_on,
                            "leads": verified + peer_review,
                            "verified": verified,
                            "peer_review": peer_review,
                            "cleared_tasks": cleared_tasks_cnt,
                            "below_estimate_cr": round2(below_estimate_cr),
                            "actual_shortfall_cr": round2(actual_shortfall_cr),
                            "revised_cut_cr": round2(revised_cut_cr),
                            "other_shortfall_cr": round2(other_shortfall_cr),
                            "years": years_json,
                            "top_leads": top_leads,
                            "documents_url": format!("/api/missions/{canon_slug}/documents.csv"),
                            "coverage_url": format!("/api/missions/{canon_slug}/coverage.json"),
                        }),
                    );
                    has_summary_data = true;
                }
            }
            _ => {
                if let Some((k, val)) = visuals::build_extended_visual_summary(
                    read,
                    &method,
                    mid,
                    canon_slug,
                    mission,
                    &self.projects_dir,
                )
                .await?
                {
                    let non_empty = val.get("total_tasks").and_then(Value::as_i64).unwrap_or(0) > 0
                        || val.get("leads").and_then(Value::as_i64).unwrap_or(0) > 0
                        || val
                            .get("published_leads")
                            .and_then(Value::as_i64)
                            .unwrap_or(0)
                            > 0
                        || done > 0;
                    summary.insert(k.into(), val);
                    if non_empty {
                        has_summary_data = true;
                    }
                }
            }
        }

        // D-90: Explicitly signal whether methodology summary data was populated so the UI
        // never fabricates zero counts when methodology-specific sub-objects are absent.
        summary.insert("has_summary_data".into(), json!(has_summary_data));
        Ok(Value::Object(summary))
    }

    /// Batches are tasks, while public coverage and matrix scores count
    /// each host once. Prefer its most recent eligible completed observation.
    async fn visit_website_observations(
        read: &crate::db::DbRead<'_>,
        mid: &str,
        mut visit: impl FnMut(&gigw_matrix::WebsiteObservation<'_>),
    ) -> Result<usize, DbError> {
        let w_rows = read
            .query_all(
                &format!(
                    "SELECT t.output_json FROM tasks t \
                     WHERE t.mission_id = ? AND UPPER(t.methodology_code) = 'W1' \
                     AND t.task_type != 'peer_verify' AND t.status = 'completed' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                     ORDER BY COALESCE(NULLIF(t.completed_at, ''), t.updated_at) DESC, t.id DESC"
                ),
                &[DbValue::from(mid)],
            )
            .await?;

        let mut seen = HashSet::new();
        for r in &w_rows {
            let out = loads_json(r.get_opt_str("output_json").as_deref(), json!({}));
            for obs in gigw_matrix::website_rows(&out["observations"]) {
                let key = obs.domain.strip_prefix("www.").unwrap_or(&obs.domain);
                if seen.insert(key.to_owned()) {
                    visit(&obs);
                }
            }
        }
        Ok(w_rows.len())
    }

    async fn compute_w1_live_summary(
        read: &crate::db::DbRead<'_>,
        mid: &str,
    ) -> Result<(usize, i64, i64, BTreeMap<String, i64>, Vec<Value>), DbError> {
        let mut hosts_observed = 0i64;
        let mut hosts_unassessable = 0i64;
        let mut reasons: BTreeMap<String, i64> = BTreeMap::new();
        let mut ck_stats: BTreeMap<String, (i64, i64, i64, i64)> = BTreeMap::new();

        let batches_done = Self::visit_website_observations(read, mid, |obs| {
            if obs.outcome == "unassessable" {
                hosts_unassessable += 1;
                *reasons
                    .entry(obs.reason.unwrap_or("unreachable").to_owned())
                    .or_default() += 1;
            } else {
                hosts_observed += 1;
                if let Some(reason) = obs.reason {
                    *reasons.entry(reason.to_owned()).or_default() += 1;
                }
            }
            for (key, state) in obs.indicators() {
                let entry = ck_stats.entry(key.to_owned()).or_default();
                match state {
                    "observed" => entry.0 += 1,
                    "not_observed" => entry.1 += 1,
                    "not_applicable" => entry.3 += 1,
                    _ => entry.2 += 1,
                }
            }
        })
        .await?;

        // Load static checkpoint metadata (`w1_checks`) from gigw_matrix for checkpoint_ids enrichment.
        let matrix = gigw_matrix::load_conformity_matrix();
        let mut matrix_meta: HashMap<String, (String, String, String, String, Vec<String>)> =
            HashMap::new();
        for &(key, label, section, framework, desc) in gigw_matrix::W1_CHECK_SPECS {
            matrix_meta.insert(
                key.to_string(),
                (
                    label.to_string(),
                    section.to_string(),
                    framework.to_string(),
                    desc.to_string(),
                    Vec::new(),
                ),
            );
        }
        if let Some(arr) = matrix.get("w1_checks").and_then(Value::as_array) {
            for item in arr {
                if let Some(key) = item.get("key").and_then(Value::as_str) {
                    let cp_ids: Vec<String> = item
                        .get("checkpoint_ids")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let entry = matrix_meta.entry(key.to_string()).or_insert_with(|| {
                        (
                            item.get("label")
                                .and_then(Value::as_str)
                                .unwrap_or(key)
                                .to_string(),
                            item.get("section")
                                .and_then(Value::as_str)
                                .unwrap_or("statutory")
                                .to_string(),
                            item.get("framework")
                                .and_then(Value::as_str)
                                .unwrap_or("GIGW 3.0")
                                .to_string(),
                            item.get("description")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            Vec::new(),
                        )
                    });
                    if !cp_ids.is_empty() {
                        entry.4 = cp_ids;
                    }
                }
            }
        }

        // Emit all canonical W1 checks (in canonical order) plus any additional observed keys.
        let mut ordered_keys: Vec<String> = gigw_matrix::W1_CHECK_SPECS
            .iter()
            .map(|(k, ..)| (*k).to_string())
            .collect();
        for k in ck_stats.keys() {
            if !ordered_keys.iter().any(|ok| ok == k) {
                ordered_keys.push(k.clone());
            }
        }

        let checkpoints: Vec<Value> = ordered_keys
            .into_iter()
            .map(|k| {
                let (o, no, u, na) = ck_stats.get(&k).copied().unwrap_or((0, 0, 0, 0));
                // Keep the legacy distribution over applicable hosts. The assessed
                // rate excludes unknown results as well as exemptions.
                let assessed = o + no;
                let assessed_pct = |count: i64| {
                    (assessed > 0).then(|| round2(count as f64 * 100.0 / assessed as f64))
                };
                let eval_total = assessed + u;
                let all_total = eval_total + na;
                let (obs_pct, not_obs_pct, unass_pct, na_pct) = if all_total == 0 {
                    // VF-H04: Never fabricate 0.0% compliance for unrun checks (`row_total == 0`).
                    (Value::Null, Value::Null, Value::Null, Value::Null)
                } else if eval_total > 0 {
                    let denom = eval_total as f64;
                    (
                        json!(round2(o as f64 * 100.0 / denom)),
                        json!(round2(no as f64 * 100.0 / denom)),
                        json!(round2(u as f64 * 100.0 / denom)),
                        json!(round2(na as f64 * 100.0 / all_total as f64)),
                    )
                } else {
                    // All evaluated hosts were `not_applicable` (`all_total > 0`, `eval_total == 0`).
                    (
                        json!(0.0),
                        json!(0.0),
                        json!(0.0),
                        json!(round2(na as f64 * 100.0 / all_total as f64)),
                    )
                };
                let (label, section, framework, description, checkpoint_ids) =
                    matrix_meta.get(&k).cloned().unwrap_or_else(|| {
                        (
                            k.replace('_', " "),
                            "statutory".to_string(),
                            "GIGW 3.0".to_string(),
                            String::new(),
                            Vec::new(),
                        )
                    });
                json!({
                    "key": k,
                    "label": label,
                    "section": section,
                    "framework": framework,
                    "description": description,
                    "checkpoint_ids": checkpoint_ids,
                    "observed": o,
                    "not_observed": no,
                    "unassessable": u,
                    "not_applicable": na,
                    "applicable_count": eval_total,
                    "assessed_count": assessed,
                    "assessed_observed_pct": assessed_pct(o),
                    "assessed_not_observed_pct": assessed_pct(no),
                    "measured": assessed > 0,
                    "observed_pct": obs_pct,
                    "not_observed_pct": not_obs_pct,
                    "unassessable_pct": unass_pct,
                    "not_applicable_pct": na_pct,
                })
            })
            .collect();

        Ok((
            batches_done,
            hosts_observed,
            hosts_unassessable,
            reasons,
            checkpoints,
        ))
    }

    pub(super) fn serialize_ledger_row(row: &DbRow) -> Value {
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

    /// How often a project's audit repeats. Auto-listed projects follow live release feeds the
    /// hub checks every day, so they are daily unless their scope says otherwise.
    fn audit_frequency_fields(scope: &Value, listing_source: &str) -> (Value, Value) {
        let text = |key: &str| {
            scope
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };
        match text("audit_frequency") {
            Some(f) => (json!(f), json!(text("frequency_basis"))),
            None if listing_source == "auto" => (
                json!("daily"),
                json!("The source is a live release feed, checked every day for new documents."),
            ),
            None => (Value::Null, Value::Null),
        }
    }

    fn serialize_mission_summary_row(&self, r: &DbRow, auto_project_code: Option<&str>) -> Value {
        let slug = r.get_str("slug");
        let method = r.get_str("methodology_code");
        let pillar = r.get_str("pillar");
        let authority = r.get_str("ministry_or_authority");
        let raw_scope = loads_json(r.get_opt_str("project_scope_json").as_deref(), json!({}));
        let listing_source = if r
            .get_opt_str("listing_source")
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("auto"))
        {
            "auto"
        } else {
            "manual"
        };
        let pcode =
            self.resolve_project_code_with_scope(&slug, &raw_scope, auto_project_code, &method);
        let (audit_frequency, frequency_basis) =
            Self::audit_frequency_fields(&raw_scope, listing_source);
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
        let audited_inr = r.get_f64("visible_audited_inr").max(0.0);
        let raw_sources = loads_json(r.get_opt_str("project_sources_json").as_deref(), json!([]));
        let norm_sources = Self::normalize_project_sources(&raw_sources, &pillar, &authority);
        let cleared_findings_count = r.get_i64("visible_cleared_findings");
        let cleared_tasks_count = r.get_i64("visible_cleared_tasks");
        let scans = r.get_i64("visible_cleared_scans");
        // Always compute visible clearance record totals via the batched
        // `fill_clearance_record_counts` query whenever visible clearances exist,
        // avoiding stale `missions.cleared_count` across editorial updates.
        let cleared_count = if scans == 0 { Some(0) } else { None };
        let unevaluable_count = r.get_i64("unevaluable_count");
        json!({
            "id": r.get_str("id"),
            "slug": slug,
            "project_code": pcode,
            "listing_source": listing_source,
            "audit_frequency": audit_frequency,
            "frequency_basis": frequency_basis,
            "title": r.get_str("title"),
            "description": r.get_str("description"),
            "pillar": pillar,
            "methodology_code": method,
            "jurisdiction": r.get_str("jurisdiction"),
            "ministry_or_authority": authority,
            "statutory_anchors": loads_json(r.get_opt_str("statutory_anchors_json").as_deref(), json!([])),
            "data_mode": r.get_str("data_mode"),
            "status": r.get_str("status"),
            "priority": r.get_i64("priority"),
            "is_community_project": r.get_bool("is_community_project"),
            "enlisted_pr_url": r.get_str("enlisted_pr_url"),
            "posted_by": {
                "name": r.get_str("posted_by_name"),
                "handle": r.get_str("posted_by_handle"),
                "url": r.get_str("posted_by_url"),
            },
            "sources": norm_sources,
            "project_sources": raw_sources,
            "scope_meta": raw_scope,
            "project_scope": raw_scope,
            "planned_tasks": loads_json(r.get_opt_str("planned_tasks_json").as_deref(), json!([])),
            "total_tasks": total,
            "completed_tasks": done,
            "queued_tasks": queued,
            "claimed_tasks": claimed,
            "verified_findings_count": r.get_i64("verified_cnt"),
            "peer_review_count": in_review,
            "cleared_count": cleared_count,
            "cleared_tasks_count": cleared_tasks_count,
            "cleared_findings_count": cleared_findings_count,
            "unevaluable_count": unevaluable_count,
            "unevaluable_groups_count": unevaluable_count,
            "monetary_audited_inr": audited_inr,
            "monetary_audited_inr_cr": round2(audited_inr / 10_000_000.0),
            "financial_quantity_type": r.get_str("financial_quantity_type"),
            "financial_quantity_label": financial_quantity_label(&r.get_str("financial_quantity_type")),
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
            "peer_checks_open": pv_open,
            "created_at": r.get_str("created_at"),
        })
    }

    fn mission_summary_select_sql(where_clause: &str) -> String {
        format!(
            "WITH target_missions AS ( \
                SELECT m.* FROM missions m WHERE {where_clause} \
             ), \
             t_agg AS ( \
                SELECT t.mission_id, \
                       COALESCE(SUM(CASE WHEN {VISIBLE_COVERAGE_SQL} THEN t.monetary_audited_inr ELSE 0.0 END), 0.0) AS visible_audited_inr, \
                       COALESCE(SUM(CASE WHEN t.task_type != 'peer_verify' AND t.status = 'queued' THEN 1 ELSE 0 END), 0) AS queued_tasks, \
                       COALESCE(SUM(CASE WHEN t.task_type != 'peer_verify' AND t.status = 'claimed' THEN 1 ELSE 0 END), 0) AS claimed_tasks, \
                       COALESCE(SUM(CASE WHEN t.task_type != 'peer_verify' AND t.status = 'completed' THEN 1 ELSE 0 END), 0) AS done_tasks, \
                       COALESCE(SUM(CASE WHEN t.task_type != 'peer_verify' THEN 1 ELSE 0 END), 0) AS active_total_tasks, \
                       COALESCE(SUM(CASE WHEN t.task_type = 'peer_verify' THEN 1 ELSE 0 END), 0) AS pv_total, \
                       COALESCE(SUM(CASE WHEN t.task_type = 'peer_verify' AND t.status = 'completed' THEN 1 ELSE 0 END), 0) AS pv_done, \
                       COALESCE(SUM(CASE WHEN t.task_type = 'peer_verify' AND t.status IN ('queued', 'claimed') THEN 1 ELSE 0 END), 0) AS pv_open \
                FROM tasks t \
                JOIN target_missions tm ON tm.id = t.mission_id \
                WHERE t.status != 'retired' AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                GROUP BY t.mission_id \
             ), \
             f_agg AS ( \
                SELECT f.mission_id, \
                       COALESCE(SUM(CASE WHEN f.status IN ('peer_review', 'raw_lead', 'needs_adjudication') THEN 1 ELSE 0 END), 0) AS in_review_cnt, \
                       COALESCE(SUM(CASE WHEN f.status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged') THEN 1 ELSE 0 END), 0) AS verified_cnt, \
                       SUM(CASE WHEN f.status = 'cleared' THEN 1 ELSE 0 END) AS visible_cleared_scans, \
                       SUM(CASE WHEN f.status IN ('cleared', 'resolved_explained') THEN 1 ELSE 0 END) AS visible_cleared_findings, \
                       COUNT(DISTINCT CASE WHEN f.status IN ('cleared', 'resolved_explained') THEN \
                           CASE WHEN COALESCE(f.task_id, '') = '' THEN 'finding:' || f.id ELSE 'task:' || f.task_id END END) AS visible_cleared_tasks \
                FROM findings f \
                JOIN target_missions tm ON tm.id = f.mission_id \
                WHERE {PROJECT_RESULT_SQL} \
                GROUP BY f.mission_id \
             ) \
             SELECT m.*, \
                    COALESCE(ta.visible_audited_inr, 0.0) AS visible_audited_inr, \
                    COALESCE(ta.queued_tasks, 0) AS queued_tasks, \
                    COALESCE(ta.claimed_tasks, 0) AS claimed_tasks, \
                    COALESCE(ta.done_tasks, 0) AS done_tasks, \
                    COALESCE(ta.active_total_tasks, 0) AS active_total_tasks, \
                    COALESCE(fa.in_review_cnt, 0) AS in_review_cnt, \
                    COALESCE(fa.verified_cnt, 0) AS verified_cnt, \
                    COALESCE(fa.visible_cleared_scans, 0) AS visible_cleared_scans, \
                    COALESCE(fa.visible_cleared_findings, 0) AS visible_cleared_findings, \
                    COALESCE(fa.visible_cleared_tasks, 0) AS visible_cleared_tasks, \
                    COALESCE(ta.pv_total, 0) AS pv_total, \
                    COALESCE(ta.pv_done, 0) AS pv_done, \
                    COALESCE(ta.pv_open, 0) AS pv_open \
             FROM target_missions m \
             LEFT JOIN t_agg ta ON ta.mission_id = m.id \
             LEFT JOIN f_agg fa ON fa.mission_id = m.id"
        )
    }

    /// Recompute only stale totals, without a per-project query or a
    /// database-specific JSON cast on potentially malformed legacy data.
    async fn fill_clearance_record_counts(
        read: &crate::db::DbRead<'_>,
        missions: &mut [Value],
    ) -> Result<(), DbError> {
        let stale: Vec<_> = missions
            .iter()
            .filter(|m| m["cleared_count"].is_null())
            .filter_map(|m| m["id"].as_str().map(DbValue::from))
            .collect();
        let mut records = HashMap::<String, i64>::new();
        for params in stale.chunks(400) {
            let ids = vec!["?"; params.len()].join(",");
            let rows = read
                .query_all(
                    &format!(
                        "SELECT f.mission_id, f.anomaly_metrics_json FROM findings f \
                 WHERE f.mission_id IN ({ids}) AND f.status = 'cleared' AND {PROJECT_RESULT_SQL}"
                    ),
                    params,
                )
                .await?;
            for row in rows {
                let n = cleared_record_count(&row);
                let total = records.entry(row.get_str("mission_id")).or_default();
                *total = total.saturating_add(n);
            }
        }
        for mission in missions.iter_mut().filter(|m| m["cleared_count"].is_null()) {
            let id = mission["id"].as_str().unwrap_or_default();
            mission["cleared_count"] = json!(records.get(id).copied().unwrap_or(0));
        }
        Ok(())
    }

    async fn list_missions_on_read(
        &self,
        read: &crate::db::DbRead<'_>,
    ) -> Result<Vec<Value>, HubError> {
        // HD-17: Apply TASK_NOT_QUARANTINED_SQL and HIDDEN_RELEASE_TASK_SQL consistently with detail/tasks views.
        let sql = format!(
            "{} ORDER BY m.priority ASC, m.created_at ASC, m.slug ASC",
            Self::mission_summary_select_sql("m.status != 'archived'")
        );
        let rows = read.query_all(&sql, &[]).await?;
        let auto_rows: Vec<(String, Value)> = rows
            .iter()
            .filter(|r| {
                r.get_opt_str("listing_source")
                    .as_deref()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("auto"))
            })
            .map(|r| {
                (
                    r.get_str("slug"),
                    loads_json(r.get_opt_str("project_scope_json").as_deref(), json!({})),
                )
            })
            .collect();
        let auto_codes = if auto_rows.is_empty() {
            HashMap::new()
        } else {
            self.assign_auto_project_codes(&auto_rows)
        };
        let mut missions: Vec<_> = rows
            .iter()
            .map(|r| {
                let slug = r.get_str("slug");
                let ac = auto_codes.get(&slug).map(String::as_str);
                self.serialize_mission_summary_row(r, ac)
            })
            .collect();
        Self::fill_clearance_record_counts(read, &mut missions).await?;
        Ok(missions)
    }

    pub async fn list_missions(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let missions = self.list_missions_on_read(&read).await?;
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
        let f_lim = findings_limit.unwrap_or(50).clamp(1, 100) as i64;
        let f_off = findings_offset.min(50_000) as i64;
        let explicit_tasks_limit = tasks_limit.map(|n| n.clamp(1, 1000) as i64);
        let t_off = tasks_offset.min(50_000) as i64;

        // VB-M25: Scope `read` strictly inside this block so the read connection/pool slot
        // is released BEFORE opening a write tx for `persist_summary_cache`.
        let (out, pending_summary_write) = {
            let read = self.db.read().await;
            // HD-15: Query ONLY the single requested mission row instead of calling list_missions() across all missions.
            let single_sql = format!(
                "{} LIMIT 1",
                Self::mission_summary_select_sql("m.slug = ? AND m.status != 'archived'")
            );
            let mission_row = read
                .query_opt(&single_sql, &[DbValue::from(canon.as_str())])
                .await?
                .ok_or_else(|| HubError::not_found(format!("Project '{slug}' not found.")))?;
            let row_ls = mission_row
                .get_opt_str("listing_source")
                .unwrap_or_else(|| "manual".to_string());
            let row_scope = loads_json(
                mission_row.get_opt_str("project_scope_json").as_deref(),
                json!({}),
            );
            let resolved_auto_code = if row_ls.trim().eq_ignore_ascii_case("auto") {
                Some(
                    self.resolve_project_code_for_mission_on_read(
                        &read,
                        &mission_row.get_str("slug"),
                        &row_ls,
                        &row_scope,
                        &mission_row.get_str("methodology_code"),
                    )
                    .await,
                )
            } else {
                None
            };
            let mut mission =
                self.serialize_mission_summary_row(&mission_row, resolved_auto_code.as_deref());
            Self::fill_clearance_record_counts(&read, std::slice::from_mut(&mut mission)).await?;
            let mid = mission.get("id").and_then(Value::as_str).unwrap_or("");
            // D-8 / VB2-AWD-H12: Filter out quarantined (including editorial_status='quarantined') findings.
            let f_total = read
                .query_opt(
                    "SELECT COUNT(*) AS c FROM findings \
                 WHERE mission_id = ? AND COALESCE(quarantined, 0) = 0 AND status != 'quarantined' \
                   AND COALESCE(editorial_status, 'none') != 'quarantined'",
                    &[DbValue::from(mid)],
                )
                .await?
                .map(|r| r.get_i64("c"))
                .unwrap_or(0);
            // Say on the project's own page how many of its findings were hidden, so that an empty
            // list is not mistaken for an audit that found nothing. The table is created by a
            // background job, so a missing one means nothing is hidden yet.
            let unpublished = if super::findings_hidden() {
                read.query_opt(
                    "SELECT COUNT(*) AS c FROM findings f \
                     JOIN finding_archive a ON a.finding_id = f.id AND a.released_at IS NULL \
                     WHERE f.mission_id = ? AND f.quarantined = 1",
                    &[DbValue::from(mid)],
                )
                .await
                .ok()
                .flatten()
                .map(|r| r.get_i64("c"))
                .unwrap_or(0)
            } else {
                0
            };
            // Kept out of the project list query: reading every completed task there made the
            // list take over a minute on the live database.
            let last_checked_at = read
                .query_opt(LAST_CHECKED_SQL, &[DbValue::from(mid)])
                .await?
                .map(|r| r.get_str("at"))
                .filter(|at| !at.is_empty())
                .map_or(Value::Null, Value::String);
            let f_rows = read
            .query_all(
                &format!(
                    "SELECT f.*, {FINDING_LIST_ENRICH_SQL} FROM (\
                       SELECT f.id FROM findings f \
                       WHERE f.mission_id = ? AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
                         AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                       ORDER BY f.created_at DESC, f.id DESC LIMIT ? OFFSET ?\
                     ) AS paged \
                     JOIN findings f ON f.id = paged.id \
                     ORDER BY f.created_at DESC, f.id DESC"
                ),
                &[DbValue::from(mid), DbValue::Int(f_lim), DbValue::Int(f_off)],
            )
            .await?;
            let findings: Vec<Value> = f_rows
                .iter()
                .map(|r| Self::serialize_finding_row(r, None))
                .collect();

            let t_total = read
                .query_opt(
                    &format!(
                        "SELECT COUNT(*) AS c FROM tasks t \
                     WHERE t.mission_id = ? AND t.status != 'retired' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                    ),
                    &[DbValue::from(mid)],
                )
                .await?
                .map(|r| r.get_i64("c"))
                .unwrap_or(0);
            // For large projects (>200 tasks) where the SPA switches to server-paged `/tasks`,
            // trim default inline task rows from 200 -> 25 (still seeding the initial picker fallback
            // and preserving `tasks_truncated = true` & `tasks_total`).
            let t_lim = match explicit_tasks_limit {
                Some(lim) => lim,
                None if t_total > 200 => 25,
                None => 200,
            };
            let t_rows = read
            .query_all(
                &format!(
                    "SELECT t.id, t.mission_slug, t.methodology_code, t.task_type, t.work_type, \
                     t.title, t.status, t.claimed_by_handle, t.lease_expires_at, t.lease_started_at, \
                     t.estimated_tokens, t.estimate_basis, t.progress_pct, t.attempt_count, \
                     t.payload_json, t.output_json, t.usage_json, t.created_at, t.completed_at \
                     FROM tasks t \
                     WHERE t.mission_id = ? AND t.status != 'retired' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                     ORDER BY t.created_at ASC, t.id ASC LIMIT ? OFFSET ?"
                ),
                &[DbValue::from(mid), DbValue::Int(t_lim), DbValue::Int(t_off)],
            )
            .await?;
            let tasks: Vec<Value> = t_rows
                .iter()
                .map(Self::serialize_mission_task_row)
                .collect();

            let (visual_summary, pending_summary_write) = self
                .load_or_build_visual_summary_on_read(&read, &mission, mid, &canon)
                .await?;

            let mut lbs = self
                .get_project_leaderboards_batched(
                    &read,
                    &canon,
                    &["all", "hour", "today", "10m"],
                    25,
                )
                .await?;
            let lb_all = lbs.remove("all").unwrap_or_else(|| json!({}));
            let lb_hour = lbs.remove("hour").unwrap_or_else(|| json!({}));
            let lb_today = lbs.remove("today").unwrap_or_else(|| json!({}));
            let lb_10m = lbs.remove("10m").unwrap_or_else(|| json!({}));

            let mut out = mission.as_object().cloned().unwrap_or_default();
            let findings_listed = findings.len() as i64;
            let tasks_listed = tasks.len() as i64;
            out.insert("findings".into(), Value::Array(findings));
            out.insert("findings_total".into(), json!(f_total));
            out.insert("findings_listed".into(), json!(findings_listed));
            out.insert("unpublished_findings_count".into(), json!(unpublished));
            out.insert("last_checked_at".into(), last_checked_at);
            out.insert("findings_offset".into(), json!(f_off));
            out.insert(
                "findings_truncated".into(),
                json!((f_off + findings_listed) < f_total),
            );
            out.insert("tasks".into(), Value::Array(tasks));
            out.insert("tasks_total".into(), json!(t_total));
            out.insert("tasks_listed".into(), json!(tasks_listed));
            out.insert("tasks_offset".into(), json!(t_off));
            out.insert(
                "tasks_truncated".into(),
                json!((t_off + tasks_listed) < t_total),
            );
            let total_contrib_row = read
            .query_opt(
                &format!(
                    "SELECT COUNT(*) AS cnt FROM ( \
                        SELECT LOWER(TRIM(t.claimed_by_handle)) AS handle FROM tasks t \
                        WHERE t.mission_id = ? AND t.status = 'completed' \
                          AND t.claimed_by_handle IS NOT NULL AND TRIM(t.claimed_by_handle) != '' \
                          AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                        UNION \
                        SELECT LOWER(TRIM(f.submitted_by)) AS handle FROM findings f \
                        WHERE f.mission_id = ? AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
                          AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                          AND f.submitted_by IS NOT NULL AND TRIM(f.submitted_by) != '' \
                        UNION \
                        SELECT LOWER(TRIM(pv.verifier_handle)) AS handle FROM peer_verifications pv \
                        JOIN findings f ON f.id = pv.finding_id \
                        WHERE f.mission_id = ? AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
                          AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                          AND pv.verifier_handle IS NOT NULL AND TRIM(pv.verifier_handle) != '' \
                     ) AS contrib_handles \
                     WHERE NOT EXISTS (\
                        SELECT 1 FROM agents ar WHERE LOWER(ar.handle) = contrib_handles.handle AND ar.status IN ('revoked', 'removed')\
                     ) OR EXISTS (\
                        SELECT 1 FROM agents aa WHERE LOWER(aa.handle) = contrib_handles.handle AND aa.status NOT IN ('revoked', 'removed')\
                     )"
                ),
                &[DbValue::from(mid), DbValue::from(mid), DbValue::from(mid)],
            )
            .await?;
            let contributors_total_count = total_contrib_row
                .as_ref()
                .map(|r| r.get_i64("cnt").max(0))
                .unwrap_or(0);

            out.insert(
                "contributors_total_count".into(),
                json!(contributors_total_count),
            );
            out.insert(
                "contributors_all".into(),
                lb_all
                    .get("contributors")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            );
            out.insert(
                "contributors_hour".into(),
                lb_hour
                    .get("contributors")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            );
            out.insert(
                "contributors_today".into(),
                lb_today
                    .get("contributors")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            );
            out.insert(
                "contributors_10m".into(),
                lb_10m
                    .get("contributors")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            );
            out.insert("visual_summary".into(), visual_summary);
            (out, pending_summary_write)
        };
        if let Some((cache_key, version_stamp, payload)) = pending_summary_write {
            self.persist_summary_cache(&cache_key, &version_stamp, &payload)
                .await;
        }
        Ok(Value::Object(out))
    }

    /// Lightweight single-project summary + bounded units slice for `/v1/projects/{slug}` (`VB-H26`).
    /// Skips findings serialization, heavy `visual_summary` computation, and 4-window leaderboards.
    pub async fn get_mission_summary_and_units(
        &self,
        slug: &str,
        units_limit: usize,
    ) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        let t_lim = units_limit.clamp(1, 200) as i64;
        let read = self.db.read().await;
        let single_sql = format!(
            "{} LIMIT 1",
            Self::mission_summary_select_sql("m.slug = ? AND m.status != 'archived'")
        );
        let mission_row = read
            .query_opt(&single_sql, &[DbValue::from(canon.as_str())])
            .await?
            .ok_or_else(|| HubError::not_found(format!("Project '{slug}' not found.")))?;
        let row_ls = mission_row
            .get_opt_str("listing_source")
            .unwrap_or_else(|| "manual".to_string());
        let row_scope = loads_json(
            mission_row.get_opt_str("project_scope_json").as_deref(),
            json!({}),
        );
        let resolved_auto_code = if row_ls.trim().eq_ignore_ascii_case("auto") {
            Some(
                self.resolve_project_code_for_mission_on_read(
                    &read,
                    &mission_row.get_str("slug"),
                    &row_ls,
                    &row_scope,
                    &mission_row.get_str("methodology_code"),
                )
                .await,
            )
        } else {
            None
        };
        let mut mission =
            self.serialize_mission_summary_row(&mission_row, resolved_auto_code.as_deref());
        Self::fill_clearance_record_counts(&read, std::slice::from_mut(&mut mission)).await?;
        let mid = mission.get("id").and_then(Value::as_str).unwrap_or("");
        let t_total = read
            .query_opt(
                &format!(
                    "SELECT COUNT(*) AS c FROM tasks t \
                     WHERE t.mission_id = ? AND t.status != 'retired' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                ),
                &[DbValue::from(mid)],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let t_rows = read
            .query_all(
                &format!(
                    "SELECT t.id, t.mission_slug, t.methodology_code, t.task_type, t.work_type, \
                     t.title, t.status, t.claimed_by_handle, t.lease_expires_at, t.lease_started_at, \
                     t.estimated_tokens, t.estimate_basis, t.progress_pct, t.attempt_count, \
                     t.payload_json, t.output_json, t.usage_json, t.created_at, t.completed_at \
                     FROM tasks t \
                     WHERE t.mission_id = ? AND t.status != 'retired' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                     ORDER BY t.created_at ASC, t.id ASC LIMIT ?"
                ),
                &[DbValue::from(mid), DbValue::Int(t_lim)],
            )
            .await?;
        let tasks: Vec<Value> = t_rows
            .iter()
            .map(Self::serialize_mission_task_row)
            .collect();
        let mut out = mission.as_object().cloned().unwrap_or_default();
        let tasks_listed = tasks.len() as i64;
        out.insert("tasks".into(), Value::Array(tasks));
        out.insert("tasks_total".into(), json!(t_total));
        out.insert("tasks_listed".into(), json!(tasks_listed));
        out.insert("tasks_truncated".into(), json!(tasks_listed < t_total));
        Ok(Value::Object(out))
    }

    // VB-H24 & VB2-AWD-H05 (HR-02): Restrict search strictly to public structured metadata fields
    // (never withheld keys such as `expected_sha256`, `secondary_sha256`, `page_texts_path`,
    // `golden_expected`, or `internal_*`) while parsing `payload_json` at most ONCE in Rust on
    // pre-filtered rows instead of 80 repeated SQL/JSONB casts per row (eliminating both the
    // ~800k-parse/req CPU/DB DoS and PostgreSQL HTTP 500s on malformed JSON payloads).
    const PUBLIC_TASK_JSON_PATHS: &'static [&'static [&'static str]] = &[
        &["jurisdiction"],
        &["authority"],
        &["fiscal_year"],
        &["ministry"],
        &["state_ut"],
        &["state_or_ut"],
        &["state_name"],
        &["portal"],
        &["scheme_name"],
        &["exam_name"],
        &["demand_name"],
        &["district"],
        &["context", "auditing_government_exams", "authority"],
        &["context", "auditing_government_exams", "exam_name"],
        &["context", "auditing_government_exams", "jurisdiction"],
        &["context", "auditing_government_exams", "state_or_ut"],
        &["context", "auditing_government_exams", "disruption_type"],
        &["context", "innocent_but_locked_up", "state_ut"],
        &["context", "innocent_but_locked_up", "jurisdiction"],
        &["context", "innocent_but_locked_up", "acquittal_court"],
        &["context", "innocent_but_locked_up", "contempt_court"],
        &["context", "innocent_but_locked_up", "prison_name"],
        &["context", "innocent_but_locked_up", "case_title"],
        &["context", "sovereign_lies", "scheme_name"],
        &["context", "sovereign_lies", "jurisdiction"],
        &["context", "sovereign_lies", "state_or_ut"],
        &["context", "sovereign_lies", "authority"],
        &["context", "only_one_bid", "authority"],
        &["context", "only_one_bid", "jurisdiction"],
        &["context", "only_one_bid", "portal"],
        &["context", "only_one_bid", "winner_name"],
        &["context", "only_one_bid", "tender_title"],
        &["context", "parliaments_to_do_list", "ministry"],
        &["context", "parliaments_to_do_list", "house"],
        &["context", "parliaments_to_do_list", "subject"],
        &["context", "one_teacher_five_grades", "state_name"],
        &["context", "one_teacher_five_grades", "academic_year"],
        &["context", "union_budget", "ministry"],
        &["context", "union_budget", "demand_name"],
        &["context", "one_road_two_bills", "jurisdiction"],
        &["context", "one_road_two_bills", "district"],
        &["context", "one_road_two_bills", "authority"],
    ];

    fn public_task_payload_matches(payload_raw: Option<&str>, needle_lower: &str) -> bool {
        let Some(raw) = payload_raw.map(str::trim).filter(|s| s.starts_with('{')) else {
            return false;
        };
        // Malformed JSON safely yields `false` instead of crashing PostgreSQL with HTTP 500.
        let Ok(root) = serde_json::from_str::<Value>(raw) else {
            return false;
        };
        for segs in Self::PUBLIC_TASK_JSON_PATHS {
            let mut cur = &root;
            let mut ok = true;
            for seg in *segs {
                if let Some(next) = cur.get(*seg) {
                    cur = next;
                } else {
                    ok = false;
                    break;
                }
            }
            if !ok {
                continue;
            }
            match cur {
                Value::String(s) if s.to_lowercase().contains(needle_lower) => return true,
                Value::Number(n) if n.to_string().to_lowercase().contains(needle_lower) => {
                    return true;
                }
                Value::Bool(b) if b.to_string().contains(needle_lower) => return true,
                _ => {}
            }
        }
        false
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
        let eff_offset = offset.min(50_000) as i64;
        let search = q.trim();
        if !search.is_empty() && search.chars().count() < 2 {
            return Err(HubError::unprocessable(
                "Search query 'q' must be at least 2 characters.",
            ));
        }

        // HUB-13: Gate heavy task-search scans behind a bounded concurrency semaphore BEFORE
        // borrowing any DB read connection so queued searches waiting up to 2s cannot pin
        // database pool connections and starve unrelated requests.
        let _search_permit = if !search.is_empty() {
            match tokio::time::timeout(
                std::time::Duration::from_secs(2),
                MISSION_TASK_SEARCH_SEMAPHORE.acquire(),
            )
            .await
            {
                Ok(Ok(permit)) => Some(permit),
                _ => {
                    return Err(HubError::too_many_requests(
                        "Task search is temporarily busy; please retry shortly.",
                        2,
                    ));
                }
            }
        } else {
            None
        };

        let mid = {
            let read = self.db.read().await;
            read.query_opt(
                "SELECT id FROM missions WHERE slug = ? AND status != 'archived'",
                &[DbValue::from(canon.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Project '{slug}' not found.")))?
            .get_str("id")
        };

        let mut clauses = vec![
            "t.mission_id = ?".to_string(),
            "t.status != 'retired'".to_string(),
            TASK_NOT_QUARANTINED_SQL.to_string(),
            HIDDEN_RELEASE_TASK_SQL.to_string(),
        ];
        let params = vec![DbValue::from(mid.as_str())];
        match kind.trim().to_ascii_lowercase().as_str() {
            "audit" => clauses.push("t.task_type != 'peer_verify'".to_string()),
            "verify" | "check" => clauses.push("t.task_type = 'peer_verify'".to_string()),
            _ => {}
        }

        let norm_status_filter = status_filter.trim().to_ascii_lowercase();
        let wanted_status: Option<&'static str> = match norm_status_filter.as_str() {
            "open" | "queued" => Some("queued"),
            "claimed" => Some("claimed"),
            "completed" | "done" => Some("completed"),
            _ => None,
        };

        if !search.is_empty() {
            // VB2-AWD-H05 (HR-02) + HUB-13: Dialect-safe SQL pre-filter (fixing PG `LIKE '%\u%'`
            // escape mismatch and extending sound pre-filtering to non-ASCII queries) + bounded
            // 250-row keyset cursor batching so peak memory stays O(batch) instead of full-mission.
            let bounded: String = search.chars().take(120).collect();
            let needle_lower = bounded.to_lowercase();
            let mut scan_clauses = clauses;
            let mut scan_params = params;
            let is_postgres = self.db.is_postgres();
            let literal_substr = |expr: &str| -> String {
                if is_postgres {
                    format!("STRPOS({expr}, ?) > 0")
                } else {
                    format!("INSTR({expr}, ?) > 0")
                }
            };
            let unicode_esc_pred = literal_substr("COALESCE(t.payload_json, '')");

            if bounded.is_ascii() {
                let pat = format!("%{}%", escape_like(&bounded));
                let has_json_escapable = bounded.bytes().any(|b| matches!(b, b'"' | b'/' | b'\\'));
                let extra_esc = if has_json_escapable {
                    format!(" OR {}", literal_substr("COALESCE(t.payload_json, '')"))
                } else {
                    String::new()
                };
                scan_clauses.push(format!(
                    "(LOWER(t.title) LIKE LOWER(?) ESCAPE '\\' \
                      OR LOWER(t.id) LIKE LOWER(?) ESCAPE '\\' \
                      OR LOWER(COALESCE(t.dataset_key, '')) LIKE LOWER(?) ESCAPE '\\' \
                      OR LOWER(COALESCE(t.payload_json, '')) LIKE LOWER(?) ESCAPE '\\' \
                      OR {unicode_esc_pred}{extra_esc})"
                ));
                scan_params.push(DbValue::from(pat.as_str()));
                scan_params.push(DbValue::from(pat.as_str()));
                scan_params.push(DbValue::from(pat.as_str()));
                scan_params.push(DbValue::from(pat.as_str()));
                scan_params.push(DbValue::from("\\u"));
                if has_json_escapable {
                    scan_params.push(DbValue::from("\\"));
                }
            } else {
                // Sound pre-filter for non-ASCII queries:
                // 1) Prefer any >=2-char ASCII substring (folds identically in SQLite & PG LOWER).
                // 2) Otherwise pick a non-ASCII character (caseless scripts/symbols like `₹`/`अ`
                //    or standard 1:1 lower/upper pairs) and match literal UTF-8 variants OR `\u`.
                let ascii_hint: Option<String> = bounded
                    .split(|c: char| !c.is_ascii() || matches!(c, '"' | '/' | '\\'))
                    .filter(|s| s.len() >= 2)
                    .max_by_key(|s| s.len())
                    .map(ToString::to_string);
                if let Some(hint) = ascii_hint {
                    let pat = format!("%{}%", escape_like(&hint));
                    scan_clauses.push(format!(
                        "(LOWER(t.title) LIKE LOWER(?) ESCAPE '\\' \
                          OR LOWER(t.id) LIKE LOWER(?) ESCAPE '\\' \
                          OR LOWER(COALESCE(t.dataset_key, '')) LIKE LOWER(?) ESCAPE '\\' \
                          OR LOWER(COALESCE(t.payload_json, '')) LIKE LOWER(?) ESCAPE '\\' \
                          OR {unicode_esc_pred})"
                    ));
                    scan_params.push(DbValue::from(pat.as_str()));
                    scan_params.push(DbValue::from(pat.as_str()));
                    scan_params.push(DbValue::from(pat.as_str()));
                    scan_params.push(DbValue::from(pat.as_str()));
                    scan_params.push(DbValue::from("\\u"));
                } else if let Some(anchor) = bounded
                    .chars()
                    .filter(|c| !c.is_ascii())
                    .find(|c| {
                        let lo: String = c.to_lowercase().collect();
                        let up: String = c.to_uppercase().collect();
                        lo == up
                    })
                    .or_else(|| {
                        bounded.chars().find(|c| {
                            !c.is_ascii()
                                && !matches!(c, 'ß' | 'ẞ' | 'İ' | 'ı' | 'ς')
                                && c.to_lowercase().count() == 1
                                && c.to_uppercase().count() == 1
                        })
                    })
                {
                    let lo: String = anchor.to_lowercase().collect();
                    let up: String = anchor.to_uppercase().collect();
                    let variants: Vec<&str> = if lo == up {
                        vec![lo.as_str()]
                    } else {
                        vec![lo.as_str(), up.as_str()]
                    };
                    let mut or_parts: Vec<String> = Vec::with_capacity(variants.len() * 3 + 1);
                    for v in &variants {
                        or_parts.push(literal_substr("t.title"));
                        scan_params.push(DbValue::from(*v));
                        or_parts.push(literal_substr("COALESCE(t.dataset_key, '')"));
                        scan_params.push(DbValue::from(*v));
                        or_parts.push(literal_substr("COALESCE(t.payload_json, '')"));
                        scan_params.push(DbValue::from(*v));
                    }
                    or_parts.push(unicode_esc_pred);
                    scan_params.push(DbValue::from("\\u"));
                    scan_clauses.push(format!("({})", or_parts.join(" OR ")));
                }
            }

            let scan_where = scan_clauses.join(" AND ");
            const SEARCH_SCAN_BATCH: i64 = 250;
            const MAX_SEARCH_SCAN_BATCHES: usize = 80;
            let off_usize = eff_offset as usize;
            let lim_usize = eff_limit as usize;
            let mut all_c = 0i64;
            let mut open_c = 0i64;
            let mut claimed_c = 0i64;
            let mut comp_c = 0i64;
            let mut matched_status_idx = 0usize;
            let mut page_ids: Vec<String> = Vec::with_capacity(lim_usize.min(64));
            let mut cursor: Option<(String, String)> = None;

            for _ in 0..MAX_SEARCH_SCAN_BATCHES {
                let mut batch_params = scan_params.clone();
                let batch_sql = if let Some((ref c_created, ref c_id)) = cursor {
                    batch_params.push(DbValue::from(c_created.as_str()));
                    batch_params.push(DbValue::from(c_created.as_str()));
                    batch_params.push(DbValue::from(c_id.as_str()));
                    batch_params.push(DbValue::Int(SEARCH_SCAN_BATCH));
                    format!(
                        "SELECT t.id, t.created_at, t.status, t.title, t.dataset_key, t.payload_json \
                         FROM tasks t WHERE {scan_where} \
                           AND (t.created_at > ? OR (t.created_at = ? AND t.id > ?)) \
                         ORDER BY t.created_at ASC, t.id ASC LIMIT ?"
                    )
                } else {
                    batch_params.push(DbValue::Int(SEARCH_SCAN_BATCH));
                    format!(
                        "SELECT t.id, t.created_at, t.status, t.title, t.dataset_key, t.payload_json \
                         FROM tasks t WHERE {scan_where} \
                         ORDER BY t.created_at ASC, t.id ASC LIMIT ?"
                    )
                };
                // HUB-13: Borrow `self.db.read()` only for the batch query and release it
                // before `spawn_blocking` / CPU filtering so blocking work never pins a DB connection.
                let cand_rows = {
                    let read = self.db.read().await;
                    read.query_all(&batch_sql, &batch_params).await?
                };
                let fetched = cand_rows.len() as i64;
                if cand_rows.is_empty() {
                    break;
                }
                let next_cursor = cand_rows
                    .last()
                    .map(|r| (r.get_str("created_at"), r.get_str("id")));

                type TaskSearchCandidate = (String, String, String, Option<String>, Option<String>);
                let raw_cands: Vec<TaskSearchCandidate> = cand_rows
                    .into_iter()
                    .map(|r| {
                        (
                            r.get_str("id"),
                            r.get_str("status"),
                            r.get_str("title"),
                            r.get_opt_str("dataset_key"),
                            r.get_opt_str("payload_json"),
                        )
                    })
                    .collect();

                let batch_len = raw_cands.len();
                let needle_batch = needle_lower.clone();
                let cur_matched_idx = matched_status_idx;
                let remaining_page = lim_usize.saturating_sub(page_ids.len());
                let filter_fn = move || {
                    let mut b_all = 0i64;
                    let mut b_open = 0i64;
                    let mut b_claimed = 0i64;
                    let mut b_comp = 0i64;
                    let mut b_idx = cur_matched_idx;
                    let mut b_ids: Vec<String> = Vec::with_capacity(remaining_page.min(64));
                    for (id, st, title, dkey, payload_raw) in raw_cands {
                        let direct_hit = title.to_lowercase().contains(&needle_batch)
                            || id.to_lowercase().contains(&needle_batch)
                            || dkey
                                .as_deref()
                                .is_some_and(|d| d.to_lowercase().contains(&needle_batch));
                        let matched = direct_hit
                            || Self::public_task_payload_matches(
                                payload_raw.as_deref(),
                                &needle_batch,
                            );
                        if !matched {
                            continue;
                        }
                        b_all += 1;
                        match st.as_str() {
                            "queued" => b_open += 1,
                            "claimed" => b_claimed += 1,
                            "completed" => b_comp += 1,
                            _ => {}
                        }
                        if wanted_status.is_none_or(|ws| ws == st.as_str()) {
                            if b_idx >= off_usize && b_ids.len() < remaining_page {
                                b_ids.push(id);
                            }
                            b_idx += 1;
                        }
                    }
                    (b_all, b_open, b_claimed, b_comp, b_idx, b_ids)
                };
                let (b_all, b_open, b_claimed, b_comp, next_idx, b_ids) = if batch_len > 32 {
                    tokio::task::spawn_blocking(filter_fn)
                        .await
                        .map_err(|_| HubError::internal("Task search worker failed."))?
                } else {
                    filter_fn()
                };
                all_c += b_all;
                open_c += b_open;
                claimed_c += b_claimed;
                comp_c += b_comp;
                matched_status_idx = next_idx;
                page_ids.extend(b_ids);

                if fetched < SEARCH_SCAN_BATCH || next_cursor.is_none() {
                    break;
                }
                cursor = next_cursor;
            }

            let total = match wanted_status {
                Some("queued") => open_c,
                Some("claimed") => claimed_c,
                Some("completed") => comp_c,
                _ => all_c,
            };
            let tasks: Vec<Value> = if page_ids.is_empty() {
                Vec::new()
            } else {
                let ph = vec!["?"; page_ids.len()].join(", ");
                let id_params: Vec<DbValue> = page_ids
                    .iter()
                    .map(|id| DbValue::from(id.as_str()))
                    .collect();
                let page_rows = {
                    let read = self.db.read().await;
                    read.query_all(
                        &format!(
                            "SELECT t.id, t.mission_slug, t.methodology_code, t.task_type, t.work_type, \
                             t.title, t.status, t.claimed_by_handle, t.lease_expires_at, t.lease_started_at, \
                             t.estimated_tokens, t.estimate_basis, t.progress_pct, t.attempt_count, \
                             t.payload_json, t.output_json, t.usage_json, t.created_at, t.completed_at \
                             FROM tasks t WHERE t.id IN ({ph}) ORDER BY t.created_at ASC, t.id ASC"
                        ),
                        &id_params,
                    )
                    .await?
                };
                page_rows
                    .iter()
                    .map(Self::serialize_mission_task_row)
                    .collect()
            };
            let has_more = (eff_offset + tasks.len() as i64) < total;
            return Ok(json!({
                "slug": canon,
                "total": total,
                "offset": eff_offset,
                "limit": eff_limit,
                "has_more": has_more,
                "counts": {
                    "all": all_c,
                    "open": open_c,
                    "claimed": claimed_c,
                    "completed": comp_c,
                },
                "tasks": tasks,
            }));
        }

        let base_where = clauses.join(" AND ");
        let read = self.db.read().await;
        let count_row = read
            .query_opt(
                &format!(
                    "SELECT COUNT(*) AS all_c, \
                     COALESCE(SUM(CASE WHEN t.status = 'queued' THEN 1 ELSE 0 END), 0) AS open_c, \
                     COALESCE(SUM(CASE WHEN t.status = 'claimed' THEN 1 ELSE 0 END), 0) AS claimed_c, \
                     COALESCE(SUM(CASE WHEN t.status = 'completed' THEN 1 ELSE 0 END), 0) AS comp_c \
                     FROM tasks t WHERE {base_where}"
                ),
                &params,
            )
            .await?;

        let all_c = count_row.as_ref().map(|r| r.get_i64("all_c")).unwrap_or(0);
        let open_c = count_row.as_ref().map(|r| r.get_i64("open_c")).unwrap_or(0);
        let claimed_c = count_row
            .as_ref()
            .map(|r| r.get_i64("claimed_c"))
            .unwrap_or(0);
        let comp_c = count_row.as_ref().map(|r| r.get_i64("comp_c")).unwrap_or(0);

        let mut filter_clauses = clauses;
        let total = match wanted_status {
            Some("queued") => {
                filter_clauses.push("t.status = 'queued'".to_string());
                open_c
            }
            Some("claimed") => {
                filter_clauses.push("t.status = 'claimed'".to_string());
                claimed_c
            }
            Some("completed") => {
                filter_clauses.push("t.status = 'completed'".to_string());
                comp_c
            }
            _ => all_c,
        };
        let full_where = filter_clauses.join(" AND ");

        let mut page_params = params;
        page_params.push(DbValue::Int(eff_limit));
        page_params.push(DbValue::Int(eff_offset));
        let rows = read
            .query_all(
                &format!(
                    "SELECT t.id, t.mission_slug, t.methodology_code, t.task_type, t.work_type, \
                     t.title, t.status, t.claimed_by_handle, t.lease_expires_at, t.lease_started_at, \
                     t.estimated_tokens, t.estimate_basis, t.progress_pct, t.attempt_count, \
                     t.payload_json, t.output_json, t.usage_json, t.created_at, t.completed_at \
                     FROM tasks t WHERE {full_where} ORDER BY t.created_at ASC, t.id ASC LIMIT ? OFFSET ?"
                ),
                &page_params,
            )
            .await?;

        let tasks: Vec<Value> = rows.iter().map(Self::serialize_mission_task_row).collect();
        let has_more = (eff_offset + tasks.len() as i64) < total;

        Ok(json!({
            "slug": canon,
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
            "has_more": has_more,
            "counts": {
                "all": all_c,
                "open": open_c,
                "claimed": claimed_c,
                "completed": comp_c,
            },
            "tasks": tasks,
        }))
    }

    pub async fn get_head(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let missions = self.list_missions_on_read(&read).await?;
        // Reuse the single-pass mission task aggregates (same non-archived, non-retired,
        // non-peer_verify, TASK_NOT_QUARANTINED_SQL & HIDDEN_RELEASE_TASK_SQL predicates)
        // instead of executing a redundant full tasks table scan.
        let tasks_completed_total: i64 = missions
            .iter()
            .filter_map(|m| m.get("completed_tasks").and_then(Value::as_i64))
            .sum();
        let tasks_queued_total: i64 = missions
            .iter()
            .filter_map(|m| m.get("queued_tasks").and_then(Value::as_i64))
            .sum();

        let now_dt = Utc::now();
        let now_iso = iso_utc(now_dt);
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let cut_10m = iso_utc(now_dt - ChronoDuration::minutes(10));
        let cut_1h = iso_utc(now_dt - ChronoDuration::hours(1));
        let cut_today = iso_utc(ist_midnight_utc(now_dt));
        let cut_24h = iso_utc(now_dt - ChronoDuration::hours(24));
        let total_contributors = read
            .query_opt(
                "SELECT COUNT(*) AS total FROM agents WHERE status NOT IN ('revoked', 'removed')",
                &[],
            )
            .await?
            .map(|r| r.get_i64("total").max(0))
            .unwrap_or(0);
        let live_slots =
            Self::load_live_worker_slots(&read, &active_cutoff, &now_iso, None).await?;
        let mut active_count_by_handle: HashMap<String, u32> = HashMap::new();
        for s in &live_slots {
            *active_count_by_handle
                .entry(s.handle.trim().to_ascii_lowercase())
                .or_insert(0) += 1;
        }
        let live_instances_count = live_slots.len() as i64;
        let contributors_online = active_count_by_handle.len() as i64;
        // VB2-AWD-H12 & VB2-AWD-M12: Exclude archived missions and `editorial_status = 'quarantined'`
        // consistently across `finding_counts`, `rtis_drafted`, and `recent_findings`.
        let finding_counts = read
            .query_opt(
                "SELECT \
                 SUM(CASE WHEN f.status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged') AND COALESCE(f.quarantined, 0) = 0 AND COALESCE(f.editorial_status, 'none') != 'quarantined' THEN 1 ELSE 0 END) AS verified, \
                 SUM(CASE WHEN f.status = 'corrected' AND COALESCE(f.quarantined, 0) = 0 AND COALESCE(f.editorial_status, 'none') != 'quarantined' THEN 1 ELSE 0 END) AS corrected, \
                 SUM(CASE WHEN f.status IN ('peer_review', 'raw_lead', 'needs_adjudication') AND COALESCE(f.quarantined, 0) = 0 AND COALESCE(f.editorial_status, 'none') != 'quarantined' THEN 1 ELSE 0 END) AS peer_review, \
                 SUM(CASE WHEN f.status IN ('cleared', 'resolved_explained') AND COALESCE(f.quarantined, 0) = 0 AND COALESCE(f.editorial_status, 'none') != 'quarantined' THEN 1 ELSE 0 END) AS cleared, \
                 SUM(CASE WHEN f.status = 'disputed' AND COALESCE(f.quarantined, 0) = 0 AND COALESCE(f.editorial_status, 'none') != 'quarantined' THEN 1 ELSE 0 END) AS disputed, \
                 SUM(CASE WHEN f.status IN ('under_review', 'under_editorial_review', 'editorial_review') AND COALESCE(f.quarantined, 0) = 0 AND COALESCE(f.editorial_status, 'none') != 'quarantined' THEN 1 ELSE 0 END) AS under_review, \
                 SUM(CASE WHEN f.status IN ('retracted', 'retracted_false_positive') AND COALESCE(f.quarantined, 0) = 0 AND COALESCE(f.editorial_status, 'none') != 'quarantined' THEN 1 ELSE 0 END) AS retracted, \
                 SUM(CASE WHEN COALESCE(f.quarantined, 0) = 1 OR f.status = 'quarantined' OR COALESCE(f.editorial_status, 'none') = 'quarantined' THEN 1 ELSE 0 END) AS quarantined \
                 FROM findings f \
                 JOIN missions m ON m.id = f.mission_id \
                 WHERE m.status != 'archived'",
                &[],
            )
            .await?;
        let rtis_drafted = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM rti_drafts d \
                 JOIN findings f ON f.id = d.finding_id \
                 JOIN missions m ON m.id = f.mission_id \
                 WHERE m.status != 'archived' \
                   AND d.status NOT IN ('quarantined', 'editorial_hold') \
                   AND COALESCE(f.quarantined, 0) = 0 \
                   AND f.status NOT IN ('quarantined', 'retracted', 'retracted_false_positive', 'under_review', 'under_editorial_review', 'editorial_review') \
                   AND COALESCE(f.editorial_status, 'none') NOT IN ('under_review', 'retracted', 'quarantined')",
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

        // VB2-AWD-C01 (HR-05): Align `f.id DESC` tie-breaker with Schema v44
        // `idx_findings_recent_order_v44` to eliminate temp B-tree sort, while excluding
        // archived missions and editorial quarantine.
        let recent_sql = if findings_hidden() {
            WITHDRAWN_HAS_OWN_PAGE_SQL
        } else {
            "1 = 1"
        };
        let recent_f_rows = read
            .query_all(
                &format!(
                    "SELECT f.*, {FINDING_LIST_ENRICH_SQL} FROM (\
                       SELECT f.id FROM findings f \
                       WHERE EXISTS (SELECT 1 FROM missions m WHERE m.id = f.mission_id AND m.status != 'archived') \
                         AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
                         AND COALESCE(f.editorial_status, 'none') != 'quarantined' AND {recent_sql} \
                       ORDER BY COALESCE(f.verified_at, f.created_at) DESC, f.id DESC LIMIT 12\
                     ) AS paged \
                     JOIN findings f ON f.id = paged.id \
                     ORDER BY COALESCE(f.verified_at, f.created_at) DESC, f.id DESC"
                ),
                &[],
            )
            .await?;
        let recent_findings: Vec<Value> = recent_f_rows
            .iter()
            .map(|r| Self::serialize_finding_row(r, None))
            .collect();

        let public_whispers = public_whispers_sql();
        let recent_w_rows = read
            .query_all(
                &format!("SELECT w.* FROM whispers w WHERE {public_whispers} ORDER BY w.created_at DESC LIMIT 20"),
                &[],
            )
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

        // Fetch top 12 contributors cleanly without per-row correlated subqueries, then load
        // windowed scores/checks in one grouped batch shared with `active_agents_list`.
        let top_rows = read
            .query_all(
                &format!(
                    "SELECT a.*, \
                     CASE WHEN a.current_task_id IS NOT NULL AND EXISTS(\
                       SELECT 1 FROM tasks t WHERE t.id = a.current_task_id \
                       AND NOT ({TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL})\
                     ) THEN 1 ELSE 0 END AS current_task_hidden \
                     FROM agents a WHERE a.status NOT IN ('revoked', 'removed') \
                     ORDER BY a.compute_score DESC, a.tasks_completed DESC, a.id ASC LIMIT 12"
                ),
                &[],
            )
            .await?;
        let top_handles: Vec<String> = top_rows.iter().map(|r| r.get_str("handle")).collect();
        let active_handles_for_head: Vec<String> = live_slots
            .iter()
            .take(100)
            .map(|s| s.handle.clone())
            .collect();
        let mut head_model_handles: Vec<String> = top_handles.clone();
        head_model_handles.extend(active_handles_for_head.iter().cloned());
        let mut head_defaults: HashMap<String, (String, String, String, String)> = HashMap::new();
        for s in live_slots.iter().take(100) {
            head_defaults.insert(
                s.handle.trim().to_ascii_lowercase(),
                (
                    s.coding_agent.clone(),
                    s.coding_agent_model.clone(),
                    s.provider.clone(),
                    s.model.clone(),
                ),
            );
        }
        for r in &top_rows {
            head_defaults.insert(
                r.get_str("handle").trim().to_ascii_lowercase(),
                (
                    r.get_str("coding_agent"),
                    r.get_str("coding_agent_model"),
                    r.get_str("provider"),
                    r.get_str("model"),
                ),
            );
        }
        let top_hourly = Self::compute_agent_hourly_36h(&read, &top_handles, None, now_dt).await?;
        let head_models = Self::load_models_used_for_handles(
            &read,
            &head_model_handles,
            None,
            &live_slots,
            &head_defaults,
        )
        .await?;
        let head_window_metrics = Self::load_handle_window_metrics(
            &read,
            &head_model_handles,
            &cut_10m,
            &cut_1h,
            &cut_today,
            &cut_24h,
        )
        .await?;
        let top_contributors: Vec<Value> = top_rows
            .iter()
            .map(|r| {
                let h_key = r.get_str("handle").trim().to_ascii_lowercase();
                let act_cnt = active_count_by_handle.get(&h_key).copied().unwrap_or(0);
                let is_act = act_cnt > 0;
                let mut obj = Self::serialize_agent_row(r, is_act);
                let (h_pts, h_chk) = top_hourly
                    .get(&h_key)
                    .cloned()
                    .unwrap_or_else(|| (vec![0i64; 36], vec![0i64; 36]));
                let models_used = head_models.get(&h_key).cloned().unwrap_or_default();
                let wm = head_window_metrics.get(&h_key);
                if let Some(map) = obj.as_object_mut() {
                    map.insert("active_agents_count".into(), json!(act_cnt));
                    map.insert("models_used".into(), json!(models_used));
                    map.insert(
                        "score_10m".into(),
                        json!(wm.map(|m| m.score_10m).unwrap_or(0)),
                    );
                    map.insert(
                        "score_1h".into(),
                        json!(wm.map(|m| m.score_1h).unwrap_or(0)),
                    );
                    map.insert(
                        "score_today".into(),
                        json!(wm.map(|m| m.score_today).unwrap_or(0)),
                    );
                    map.insert(
                        "checks_10m".into(),
                        json!(wm.map(|m| m.checks_10m).unwrap_or(0)),
                    );
                    map.insert(
                        "checks_1h".into(),
                        json!(wm.map(|m| m.checks_1h).unwrap_or(0)),
                    );
                    map.insert(
                        "checks_today".into(),
                        json!(wm.map(|m| m.checks_today).unwrap_or(0)),
                    );
                    map.insert(
                        "checks_24h".into(),
                        json!(wm.map(|m| m.checks_24h).unwrap_or(0)),
                    );
                    map.insert(
                        "last_check_at".into(),
                        json!(wm.and_then(|m| m.last_check_at.clone())),
                    );
                    map.insert("hourly_points_36h".into(), json!(h_pts));
                    map.insert("hourly_checks_36h".into(), json!(h_chk));
                }
                obj
            })
            .collect();

        // VW-07(1) + Multi-agent: Emit currently active worker instances directly (up to 100).
        let active_agents_list: Vec<Value> = live_slots
            .iter()
            .take(100)
            .map(|s| {
                let h_key = s.handle.trim().to_ascii_lowercase();
                Self::serialize_live_worker_slot(
                    s,
                    head_window_metrics.get(&h_key),
                    head_models.get(&h_key),
                )
            })
            .collect();

        let joined_rows = read
            .query_all(
                "SELECT handle, display_name, provider, model, coding_agent, coding_agent_model, \
                 github_verified, joined_at FROM agents WHERE status NOT IN ('revoked', 'removed') \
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

        // Compute deduplicated coverage by quantity type using SQL-grouped active/non-quarantined primary tasks (VB-L25)
        let cov_sql = format!(
            "SELECT COALESCE(NULLIF(TRIM(t.financial_quantity_type), ''), 'budget_and_treasury_expenditure') AS financial_quantity_type, \
             TRIM(COALESCE(t.dataset_key, '')) AS dataset_key, \
             CASE WHEN TRIM(COALESCE(t.dataset_key, '')) = '' THEN t.id END AS fallback_task_id, \
             t.mission_slug, \
             MAX(t.monetary_audited_inr) AS max_inr, \
             SUM(t.monetary_audited_inr) AS sum_inr \
             FROM tasks t \
             JOIN missions m ON m.id = t.mission_id \
             WHERE {VISIBLE_COVERAGE_SQL} \
               AND m.status != 'archived' \
               AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
             GROUP BY COALESCE(NULLIF(TRIM(t.financial_quantity_type), ''), 'budget_and_treasury_expenditure'), \
                      TRIM(COALESCE(t.dataset_key, '')), \
                      CASE WHEN TRIM(COALESCE(t.dataset_key, '')) = '' THEN t.id END, \
                      t.mission_slug"
        );
        let cov_rows = read.query_all(&cov_sql, &[]).await?;
        // A legacy task ID must never shadow an explicit dataset of the
        // same name. Task IDs are opaque and must not be case folded.
        #[derive(Eq, PartialEq, Ord, PartialOrd)]
        enum CoverageKey {
            Dataset(String),
            Task(String),
        }
        type QtyBucket = (BTreeMap<CoverageKey, f64>, f64, HashSet<String>);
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
            let dkey = match cr.get_opt_str("fallback_task_id") {
                Some(id) => CoverageKey::Task(id),
                None => CoverageKey::Dataset(budget_exposure_dedup_key(&cr.get_str("dataset_key"))),
            };
            let max_amt = cr.get_f64("max_inr").max(0.0);
            let sum_amt = cr.get_f64("sum_inr").max(0.0);
            let entry = by_qty.entry(qt).or_default();
            entry.1 += sum_amt;
            entry.2.insert(cr.get_str("mission_slug"));
            let prev = entry.0.entry(dkey).or_insert(0.0);
            if max_amt > *prev {
                *prev = max_amt;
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

        let verified_cnt = finding_counts
            .as_ref()
            .map(|r| r.get_i64("verified"))
            .unwrap_or(0);
        let corrected_cnt = finding_counts
            .as_ref()
            .map(|r| r.get_i64("corrected"))
            .unwrap_or(0);
        let peer_review_cnt = finding_counts
            .as_ref()
            .map(|r| r.get_i64("peer_review"))
            .unwrap_or(0);
        let cleared_cnt = finding_counts
            .as_ref()
            .map(|r| r.get_i64("cleared"))
            .unwrap_or(0);
        let disputed_cnt = finding_counts
            .as_ref()
            .map(|r| r.get_i64("disputed"))
            .unwrap_or(0);
        let under_review_cnt = finding_counts
            .as_ref()
            .map(|r| r.get_i64("under_review"))
            .unwrap_or(0);
        let retracted_cnt = finding_counts
            .as_ref()
            .map(|r| r.get_i64("retracted"))
            .unwrap_or(0);
        let quarantined_cnt = finding_counts
            .as_ref()
            .map(|r| r.get_i64("quarantined"))
            .unwrap_or(0);

        Ok(json!({
            "generated_at": utc_now_iso(),
            "latest_event_id": latest_event_id,
            "score_weights": score_weights_json(),
            "orchestrator_brief": "Distributed deterministic audit swarm checking published Indian government budgets and spending records under strict neutrality and 2-of-2 independent peer verification (3 AI agents in total).",
            "stats": {
                "public_spend_audited_inr_cr": unique_cr,
                "unique_coverage_inr_cr": unique_cr,
                "unique_coverage_withheld": unique_cr.is_none(),
                "scan_workload_inr_cr": round2(total_scan_inr / 10_000_000.0),
                "coverage_by_quantity_type": cov_buckets,
                "tasks_completed": tasks_completed_total,
                "tasks_queued": tasks_queued_total,
                "agents_active": live_instances_count,
                "agents_total": total_contributors,
                "contributors_online": contributors_online,
                "total_contributors": total_contributors,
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
            "active_agents": active_agents_list,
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
            "EXISTS (SELECT 1 FROM missions m WHERE m.id = f.mission_id AND m.status != 'archived')"
                .to_string(),
            "COALESCE(f.quarantined, 0) = 0".to_string(),
            "f.status != 'quarantined'".to_string(),
            "COALESCE(f.editorial_status, 'none') != 'quarantined'".to_string(),
        ];
        let mut qparams: Vec<DbValue> = Vec::new();

        // A search of withdrawn records would match names that they no longer show.
        let searching = params
            .search
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if findings_hidden()
            && (searching || params.status.as_deref().is_none_or(|s| s.trim().is_empty()))
        {
            clauses.push(WITHDRAWN_HAS_OWN_PAGE_SQL.to_string());
        }
        if let Some(st) = params
            .status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match st.to_ascii_lowercase().as_str() {
                "in_review" => clauses
                    .push("f.status IN ('peer_review', 'raw_lead', 'needs_adjudication')".into()),
                "cleared" => clauses.push("f.status IN ('cleared', 'resolved_explained')".into()),
                "disputed" => clauses.push(
                    "f.status IN ('disputed', 'under_review', 'under_editorial_review', 'editorial_review')".into(),
                ),
                "verified" => clauses.push(
                    "f.status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged')"
                        .into(),
                ),
                // VW-06: Include both 'retracted' and 'retracted_false_positive' when filtering status=retracted.
                "retracted" => clauses
                    .push("f.status IN ('retracted', 'retracted_false_positive')".into()),
                other => {
                    clauses.push("f.status = ?".into());
                    qparams.push(DbValue::from(other));
                }
            }
        }
        if let Some(p) = params
            .pillar
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            clauses.push("f.pillar = ?".into());
            qparams.push(DbValue::from(p));
        }
        if let Some(m) = params
            .methodology
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            clauses.push("UPPER(TRIM(f.methodology_code)) = UPPER(?)".into());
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
        if let Some(raw_q) = params
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if raw_q.chars().count() < 2 {
                return Err(HubError::unprocessable(
                    "Search query 'search' must be at least 2 characters when provided.",
                ));
            }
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
        if let Some(day_str) = params
            .day
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let nd = NaiveDate::parse_from_str(day_str, "%Y-%m-%d").map_err(|_| {
                HubError::unprocessable("date must be a valid calendar date matching YYYY-MM-DD.")
            })?;
            let next_nd = nd.succ_opt().ok_or_else(|| {
                HubError::unprocessable("date is out of supported calendar range.")
            })?;
            if let Some(ist) = FixedOffset::east_opt(5 * 3600 + 30 * 60) {
                if let (Some(start_ist), Some(end_ist)) =
                    (nd.and_hms_opt(0, 0, 0), next_nd.and_hms_opt(0, 0, 0))
                {
                    if let (Some(start_dt), Some(end_dt)) = (
                        start_ist.and_local_timezone(ist).single(),
                        end_ist.and_local_timezone(ist).single(),
                    ) {
                        let start_utc = iso_utc(start_dt.with_timezone(&Utc));
                        let end_utc = iso_utc(end_dt.with_timezone(&Utc));
                        clauses.push("f.created_at >= ? AND f.created_at < ?".into());
                        qparams.push(DbValue::from(start_utc.as_str()));
                        qparams.push(DbValue::from(end_utc.as_str()));
                    }
                }
            }
        }

        let norm_sort = params
            .sort
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "latest".to_string());
        let order_sql: &str = match norm_sort.as_str() {
            "oldest" => "f.created_at ASC, f.id ASC",
            "most_read" => "COALESCE(f.view_count, 0) DESC, f.created_at DESC, f.id DESC",
            "top" => {
                "COALESCE(f.vote_score, 0) DESC, COALESCE(f.upvotes, 0) DESC, f.created_at DESC, f.id DESC"
            }
            _ => "f.created_at DESC, f.id DESC",
        };
        let where_sql = clauses.join(" AND ");

        let read = self.db.read().await;
        // Detect PostgreSQL's optional input validator without an extra round trip.
        let pg_largest = read.is_postgres() && norm_sort == "largest";
        let capability = if pg_largest {
            ", to_regprocedure('pg_catalog.pg_input_is_valid(text,text)') IS NOT NULL AS can_validate"
        } else {
            ""
        };
        let (total, pg_json_validation) = read
            .query_opt(
                &format!("SELECT COUNT(*) AS c{capability} FROM findings f WHERE {where_sql}"),
                &qparams,
            )
            .await?
            .map(|r| {
                (
                    r.get_i64("c"),
                    pg_largest.then(|| r.get_bool("can_validate")),
                )
            })
            .unwrap_or((0, None));

        let mut page_params = qparams;
        if pg_json_validation == Some(false) {
            let withheld = if total > 0 {
                legacy_withheld_ids(&read, &where_sql, &page_params).await?
            } else {
                DbValue::from("[]")
            };
            page_params.insert(0, withheld);
        }
        page_params.push(DbValue::Int(eff_limit));
        page_params.push(DbValue::Int(eff_offset));
        let mix_projects = params
            .mix
            .as_deref()
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("projects"));
        let rows = if norm_sort == "largest" {
            read.query_all(
                &largest_findings_sql(pg_json_validation, mix_projects, &where_sql),
                &page_params,
            )
            .await?
        } else if mix_projects {
            let outer_order_sql = order_sql.replace("f.", "ranked.");
            // Select only minimal sort-key columns in the window subquery so `mix=projects`
            // never buffers 57 full `f.*` columns across 20k+ rows (and stays index-only for
            // default `latest`/`oldest` via `idx_findings_mission_slug_mix_v45`).
            let mix_key_cols: &str = match norm_sort.as_str() {
                "most_read" => "f.id, f.created_at, f.view_count",
                "top" => "f.id, f.created_at, f.vote_score, f.upvotes",
                _ => "f.id, f.created_at",
            };
            read.query_all(
                &format!(
                    "SELECT f.*, {FINDING_LIST_ENRICH_SQL} FROM (\
                       SELECT ranked.id, ranked.mix_rn FROM (\
                         SELECT {mix_key_cols}, \
                         ROW_NUMBER() OVER (PARTITION BY f.mission_slug ORDER BY {order_sql}) AS mix_rn \
                         FROM findings f WHERE {where_sql}\
                       ) AS ranked ORDER BY ranked.mix_rn ASC, {outer_order_sql} LIMIT ? OFFSET ?\
                     ) AS paged \
                     JOIN findings f ON f.id = paged.id \
                     ORDER BY paged.mix_rn ASC, {order_sql}"
                ),
                &page_params,
            )
            .await?
        } else {
            read.query_all(
                &format!(
                    "SELECT f.*, {FINDING_LIST_ENRICH_SQL} FROM (\
                       SELECT f.id FROM findings f \
                       WHERE {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?\
                     ) AS paged \
                     JOIN findings f ON f.id = paged.id \
                     ORDER BY {order_sql}"
                ),
                &page_params,
            )
            .await?
        };

        let items: Vec<Value> = rows
            .iter()
            .map(|r| Self::serialize_finding_row(r, None))
            .collect();
        let has_more = (eff_offset + items.len() as i64) < total;

        Ok(json!({
            "findings": items,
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
            "EXISTS (SELECT 1 FROM missions m WHERE m.id = f.mission_id AND m.status != 'archived')"
                .to_string(),
            "COALESCE(f.quarantined, 0) = 0".to_string(),
            "f.status != 'quarantined'".to_string(),
            "COALESCE(f.editorial_status, 'none') != 'quarantined'".to_string(),
        ];
        if findings_hidden() {
            clauses.push(WITHDRAWN_HAS_OWN_PAGE_SQL.to_string());
        }
        let mut base_params = Vec::new();
        if let Some(ms) = mission
            .map(|s| self.resolve_slug(s))
            .filter(|s| !s.is_empty())
        {
            clauses.push("f.mission_slug = ?".into());
            base_params.push(DbValue::from(ms.as_str()));
        }
        let where_sql = clauses.join(" AND ");
        let ist = FixedOffset::east_opt(5 * 3600 + 30 * 60).expect("IST +05:30");

        // D-102: Compute global min/max bounds via indexed aggregate instead of scanning all rows.
        let bounds = read
            .query_opt(
                &format!(
                    "SELECT MIN(f.created_at) AS min_at, MAX(f.created_at) AS max_at \
                     FROM findings f WHERE {where_sql}"
                ),
                &base_params,
            )
            .await?;
        let first_date = bounds
            .as_ref()
            .and_then(|r| r.get_opt_str("min_at"))
            .and_then(|s| parse_iso_utc(&s))
            .map(|dt| dt.with_timezone(&ist).format("%Y-%m-%d").to_string());
        let last_date = bounds
            .as_ref()
            .and_then(|r| r.get_opt_str("max_at"))
            .and_then(|s| parse_iso_utc(&s))
            .map(|dt| dt.with_timezone(&ist).format("%Y-%m-%d").to_string());

        // D-102 & VB-L27: Push IST month window and daily IST aggregation directly into SQL with checked arithmetic.
        let month_bounds = month.trim().split_once('-').and_then(|(y_str, m_str)| {
            let year: i32 = y_str.parse().ok()?;
            let mon: u32 = m_str.parse().ok()?;
            if !(1..=12).contains(&mon) {
                return None;
            }
            let start_date = NaiveDate::from_ymd_opt(year, mon, 1)?;
            let next_date = if mon == 12 {
                let next_year = year.checked_add(1)?;
                NaiveDate::from_ymd_opt(next_year, 1, 1)?
            } else {
                NaiveDate::from_ymd_opt(year, mon + 1, 1)?
            };
            let start_utc = start_date
                .and_hms_opt(0, 0, 0)?
                .and_local_timezone(ist)
                .single()?
                .with_timezone(&Utc);
            let end_utc = next_date
                .and_hms_opt(0, 0, 0)?
                .and_local_timezone(ist)
                .single()?
                .with_timezone(&Utc);
            let norm_month = format!("{year:04}-{mon:02}");
            Some((iso_utc(start_utc), iso_utc(end_utc), norm_month))
        });

        let mut counts: BTreeMap<String, i64> = BTreeMap::new();
        let mut resp_month = month.trim().to_string();
        if let Some((start_utc, end_utc, norm_month)) = month_bounds {
            resp_month = norm_month.clone();
            let mut month_params = base_params;
            month_params.push(DbValue::from(start_utc.as_str()));
            month_params.push(DbValue::from(end_utc.as_str()));
            let ist_day_expr = if read.is_postgres() {
                "to_char((f.created_at)::timestamptz AT TIME ZONE 'Asia/Kolkata', 'YYYY-MM-DD')"
            } else {
                "strftime('%Y-%m-%d', datetime(f.created_at, '+330 minutes'))"
            };
            let rows = read
                .query_all(
                    &format!(
                        "SELECT {ist_day_expr} AS ist_day, COUNT(*) AS c \
                         FROM findings f \
                         WHERE {where_sql} AND f.created_at >= ? AND f.created_at < ? \
                         GROUP BY {ist_day_expr} ORDER BY ist_day ASC"
                    ),
                    &month_params,
                )
                .await?;
            for r in rows {
                let d_str = r.get_str("ist_day");
                if d_str.starts_with(&norm_month) {
                    *counts.entry(d_str).or_insert(0) += r.get_i64("c").max(0);
                }
            }
        }

        let total: i64 = counts.values().sum();
        let days: Vec<Value> = counts
            .into_iter()
            .map(|(date, count)| json!({"date": date, "count": count}))
            .collect();
        Ok(json!({
            "month": resp_month,
            "days": days,
            "total": total,
            "first_date": first_date,
            "last_date": last_date,
        }))
    }

    pub async fn get_finding_detail(&self, finding_id: &str) -> Result<Value, HubError> {
        let read = self.db.read().await;
        // VB2-AWD-M12 & VB2-AWD-H12: Hide findings from archived missions (404, matching SPA OG
        // metadata) and redact `editorial_status = 'quarantined'` consistently.
        let row = read
            .query_opt(
                "SELECT f.* FROM findings f \
                 JOIN missions m ON m.id = f.mission_id \
                 WHERE f.id = ? AND m.status != 'archived'",
                &[DbValue::from(finding_id)],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let quarantined = row.get_bool("quarantined")
            || row.get_str("status").eq_ignore_ascii_case("quarantined")
            || row
                .get_str("editorial_status")
                .eq_ignore_ascii_case("quarantined");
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
                let mut evidence_urls: Vec<String> = Vec::new();
                if let Some(primary) = c
                    .get_opt_str("source_evidence_url")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    evidence_urls.push(primary);
                }
                if let Some(secondary) = c
                    .get_opt_str("secondary_evidence_url")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    if !evidence_urls.iter().any(|u| u == &secondary) {
                        evidence_urls.push(secondary);
                    }
                }
                if let Value::Array(arr) =
                    loads_json(c.get_opt_str("evidence_urls_json").as_deref(), json!([]))
                {
                    for item in arr {
                        if let Some(u) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            if !evidence_urls.iter().any(|x| x == u) {
                                evidence_urls.push(u.to_string());
                            }
                        }
                    }
                }
                json!({
                    "id": c.get_str("id"),
                    "correction_type": c.get_str("correction_type"),
                    "previous_status": c.get_opt_str("previous_status"),
                    "new_status": c.get_opt_str("new_status"),
                    "summary": c.get_str("summary"),
                    "details": c.get_str("details"),
                    "source_evidence_url": c.get_opt_str("source_evidence_url"),
                    "secondary_evidence_url": c.get_opt_str("secondary_evidence_url"),
                    "evidence_urls": evidence_urls,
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
        let has_stale_verification = pv_rows.iter().any(|v| v.get_i64("stale") != 0);
        let verifications: Vec<Value> = pv_rows
            .iter()
            .map(|v| {
                json!({
                    "id": v.get_str("id"),
                    "finding_id": v.get_str("finding_id"),
                    "verifier_handle": public_name(v.get_str("verifier_handle")),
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
                    "stale": v.get_i64("stale") != 0,
                    "superseded_by_correction_id": v.get_opt_str("superseded_by_correction_id"),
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

        let mut base = Self::serialize_finding_row(&row, Some(corrections.clone()));
        let finding_holds_rti = aiwatchdogs_core::rti::is_finding_under_editorial_hold(&base)
            || !is_verified_finding_status(&row.get_str("status"));
        let rti_draft = rti_row
            .as_ref()
            .map(|r| Self::serialize_rti_row_with_hold(r, false, true, finding_holds_rti));
        if let Some(obj) = base.as_object_mut() {
            let confirm_cnt = row.get_i64("confirm_count").max(0);
            let req_q = row
                .get_i64("required_quorum")
                .max(DEFAULT_REQUIRED_QUORUM as i64);
            let existing_stale = obj
                .get("quorum_stale")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let quorum_stale = existing_stale || (has_stale_verification && confirm_cnt < req_q);
            obj.insert("quorum_stale".into(), json!(quorum_stale));
            if let Some(Value::Object(rep)) = obj.get_mut("reproduction_summary") {
                rep.insert("quorum_stale".into(), json!(quorum_stale));
            }
            let has_rti_draft = !finding_holds_rti
                && rti_row.as_ref().is_some_and(|r| {
                    !matches!(
                        r.get_str("status").as_str(),
                        "quarantined" | "editorial_hold"
                    )
                });
            obj.insert("has_rti_draft".into(), json!(has_rti_draft));
            obj.insert("verifications".into(), Value::Array(verifications));
            obj.insert("rti_draft".into(), rti_draft.unwrap_or(Value::Null));
            obj.insert("corrections".into(), Value::Array(corrections));
        }
        if names_withheld_for(&row.get_str("status")) {
            let metrics = loads_json(
                row.get_opt_str("anomaly_metrics_json").as_deref(),
                json!({}),
            );
            withhold_names(&mut base, &supplier_names(&metrics));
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
        let mut base_clauses = vec![
            "COALESCE(f.quarantined, 0) = 0".to_string(),
            "COALESCE(f.editorial_status, 'none') != 'quarantined'".to_string(),
            "f.status IN ('retracted_false_positive', 'retracted', 'disputed', 'under_review', 'under_editorial_review', 'editorial_review')".to_string(),
            "(f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN (SELECT tq.id FROM tasks tq WHERE tq.status = 'retired' AND tq.id IS NOT NULL))".to_string(),
        ];
        let mut base_params = Vec::new();
        if let Some(p) = project
            .map(|s| self.resolve_slug(s))
            .filter(|s| !s.is_empty())
        {
            base_clauses.push("f.mission_slug = ?".into());
            base_params.push(DbValue::from(p.as_str()));
        }
        let base_where_sql = base_clauses.join(" AND ");

        // D-98, VB-M33, VF-M04: Accept BOTH canonical frontend GraveyardCause values AND status aliases.
        let mut filter_clauses = base_clauses;
        if let Some(c) = cause.map(str::trim).filter(|s| !s.is_empty()) {
            match c.to_ascii_lowercase().as_str() {
                "false_positive" | "retracted_false_positive" => {
                    filter_clauses.push("f.status = 'retracted_false_positive'".into());
                }
                "editorial_retraction" | "retracted" => {
                    filter_clauses.push("f.status = 'retracted'".into());
                }
                "peer_dispute" | "disputed" => {
                    filter_clauses.push("f.status = 'disputed'".into());
                }
                "withdrawn_review"
                | "withdrawn"
                | "under_review"
                | "under_editorial_review"
                | "editorial_review" => {
                    filter_clauses.push(
                        "f.status IN ('under_review', 'under_editorial_review', 'editorial_review')"
                            .into(),
                    );
                }
                _ => {}
            }
        }
        let where_sql = filter_clauses.join(" AND ");
        let cause_bucket_sql = "\
            CASE f.status \
              WHEN 'retracted_false_positive' THEN 'false_positive' \
              WHEN 'retracted' THEN 'editorial_retraction' \
              WHEN 'disputed' THEN 'peer_dispute' \
              ELSE 'withdrawn_review' \
            END";
        // The winner sits only in the metrics JSON. Read it as text so a malformed row can
        // never fail the query, and keep different winners and years apart.
        let winner_sql = if self.db.is_postgres() {
            "LOWER(TRIM(split_part(split_part(COALESCE(f.anomaly_metrics_json, ''), '\"normalized_winner_key\":\"', 2), '\"', 1)))"
        } else {
            "LOWER(TRIM(CASE WHEN instr(COALESCE(f.anomaly_metrics_json, ''), '\"normalized_winner_key\":\"') > 0 \
               THEN substr( \
                 substr(f.anomaly_metrics_json, instr(f.anomaly_metrics_json, '\"normalized_winner_key\":\"') + 25), \
                 1, \
                 instr(substr(f.anomaly_metrics_json, instr(f.anomaly_metrics_json, '\"normalized_winner_key\":\"') + 25), '\"') - 1) \
               ELSE '' END))"
        };
        let dedup_key_sql = format!(
            "CASE \
               WHEN UPPER(TRIM(COALESCE(f.methodology_code, ''))) = 'P7' \
                AND ( \
                  UPPER(TRIM(COALESCE(f.rule_triggered, ''))) IN ( \
                    'P7-REPEAT-WINNER', 'P7-COMBINED-SB-RW', 'P7-UNRECORDED-BID-COUNT-REPEAT-WINNER' \
                  ) \
                  OR LOWER(COALESCE(f.title, '')) LIKE '%repeat-winner%' \
                  OR LOWER(COALESCE(f.title, '')) LIKE '%repeat winner%' \
                ) \
               THEN 'p7rw:' || COALESCE(f.mission_slug, '') || '|' || ({cause_bucket_sql}) \
                    || '|' || LOWER(TRIM(COALESCE(f.title, ''))) \
                    || '|' || LOWER(TRIM(COALESCE(f.entity_name, ''))) \
                    || '|' || COALESCE(f.fiscal_year, '') \
                    || '|' || ({winner_sql}) \
               ELSE 'exact:' || COALESCE(f.mission_slug, '') || '|' || ({cause_bucket_sql}) \
                    || '|' || LOWER(TRIM(COALESCE(f.title, ''))) \
                    || '|' || LOWER(TRIM(COALESCE(f.entity_name, ''))) \
                    || '|' || LOWER(TRIM(COALESCE(f.summary, ''))) \
                    || '|' || COALESCE(f.source_url, '') \
                    || '|' || COALESCE(f.anomaly_metrics_json, '') \
             END"
        );
        let read = self.db.read().await;

        let total = read
            .query_opt(
                &format!(
                    "SELECT COUNT(DISTINCT ({dedup_key_sql})) AS c FROM findings f \
                     LEFT JOIN missions m ON m.id = f.mission_id \
                     WHERE (m.status IS NULL OR m.status != 'archived') AND {where_sql}"
                ),
                &base_params,
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);

        // Compute global deduplicated counts_by_cause across ALL matching graveyard rows
        // (matching the exact dedup_key partition used for total and paginated entries).
        let cause_rows = read
            .query_all(
                &format!(
                    "WITH base AS ( \
                       SELECT ({cause_bucket_sql}) AS cause_bucket, \
                              ({dedup_key_sql}) AS dedup_key \
                       FROM findings f \
                       LEFT JOIN missions m ON m.id = f.mission_id \
                       WHERE (m.status IS NULL OR m.status != 'archived') AND {base_where_sql} \
                     ) \
                     SELECT cause_bucket, COUNT(DISTINCT dedup_key) AS c \
                     FROM base \
                     GROUP BY cause_bucket"
                ),
                &base_params,
            )
            .await?;
        let mut counts_by_cause: BTreeMap<&'static str, i64> = BTreeMap::new();
        for cr in cause_rows {
            let c_key = match cr.get_str("cause_bucket").as_str() {
                "false_positive" => "false_positive",
                "editorial_retraction" => "editorial_retraction",
                "peer_dispute" => "peer_dispute",
                _ => "withdrawn_review",
            };
            *counts_by_cause.entry(c_key).or_insert(0) += cr.get_i64("c");
        }

        // Populate `projects` filter list across all non-archived missions that have graveyard entries.
        let proj_rows = read
            .query_all(
                "SELECT DISTINCT f.mission_slug AS slug, \
                 COALESCE(NULLIF(m.title, ''), f.mission_slug) AS title \
                 FROM findings f LEFT JOIN missions m ON m.slug = f.mission_slug \
                 WHERE (m.status IS NULL OR m.status != 'archived') \
                 AND COALESCE(f.quarantined, 0) = 0 \
                 AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                 AND f.status IN ('retracted_false_positive', 'retracted', 'disputed', 'under_review', 'under_editorial_review', 'editorial_review') \
                 AND (f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN ( \
                     SELECT tq.id FROM tasks tq WHERE tq.status = 'retired' AND tq.id IS NOT NULL \
                 )) \
                 ORDER BY title ASC, slug ASC",
                &[],
            )
            .await?;
        let projects: Vec<Value> = proj_rows
            .into_iter()
            .map(|r| {
                json!({
                    "slug": r.get_str("slug"),
                    "title": r.get_str("title"),
                })
            })
            .collect();

        // D-96, D-104, VB-M40: Deduplicate repeated cohort/exact rows before LIMIT/OFFSET and
        // join the SINGLE latest correction and dispute rows so timestamps and reasons never mix.
        let mut page_params = base_params;
        page_params.push(DbValue::Int(eff_limit));
        page_params.push(DbValue::Int(eff_offset));
        let rows = read
            .query_all(
                &format!(
                    "WITH base AS ( \
                       SELECT f.id, \
                              ({dedup_key_sql}) AS dedup_key, \
                              COALESCE( \
                                  (SELECT MAX(c.created_at) FROM finding_corrections c WHERE c.finding_id = f.id), \
                                  (SELECT MAX(pv.created_at) FROM peer_verifications pv WHERE pv.finding_id = f.id AND LOWER(TRIM(COALESCE(pv.verdict, ''))) != 'confirm'), \
                                  f.created_at \
                              ) AS sort_ts, \
                              f.created_at AS f_created_at \
                       FROM findings f LEFT JOIN missions m ON m.id = f.mission_id \
                       WHERE (m.status IS NULL OR m.status != 'archived') AND {where_sql} \
                     ), \
                     ranked AS ( \
                       SELECT id, \
                              sort_ts, \
                              f_created_at, \
                              ROW_NUMBER() OVER (PARTITION BY dedup_key ORDER BY sort_ts DESC, id DESC) AS rn, \
                              COUNT(*) OVER (PARTITION BY dedup_key) AS grouped_count \
                       FROM base \
                     ), \
                     paged AS ( \
                       SELECT r.id, \
                              r.grouped_count, \
                              r.sort_ts, \
                              r.f_created_at, \
                              (SELECT c.id FROM finding_corrections c WHERE c.finding_id = r.id ORDER BY c.created_at DESC, c.id DESC LIMIT 1) AS latest_corr_id, \
                              (SELECT MAX(c.created_at) FROM finding_corrections c WHERE c.finding_id = r.id) AS corr_at, \
                              (SELECT pv.id FROM peer_verifications pv WHERE pv.finding_id = r.id AND LOWER(TRIM(COALESCE(pv.verdict, ''))) != 'confirm' ORDER BY pv.created_at DESC, pv.id DESC LIMIT 1) AS latest_pv_id, \
                              (SELECT MAX(pv.created_at) FROM peer_verifications pv WHERE pv.finding_id = r.id AND LOWER(TRIM(COALESCE(pv.verdict, ''))) != 'confirm') AS pv_end_at \
                       FROM ranked r \
                       WHERE r.rn = 1 \
                       ORDER BY r.sort_ts DESC, r.id DESC \
                       LIMIT ? OFFSET ? \
                     ) \
                     SELECT f.*, \
                            paged.grouped_count AS grouped_count, \
                            COALESCE(NULLIF(m.title, ''), f.mission_slug) AS project_title, \
                            lc.summary AS corr_summary, \
                            lc.details AS corr_details, \
                            lc.source_evidence_url AS corr_evidence_url, \
                            COALESCE(lc.created_at, paged.corr_at) AS corr_at, \
                            lpv.notes AS pv_note, \
                            paged.pv_end_at AS pv_end_at, \
                            (SELECT COUNT(*) FROM finding_corrections c WHERE c.finding_id = f.id) AS corr_count, \
                            (SELECT r.status FROM rti_drafts r WHERE r.finding_id = f.id ORDER BY r.version DESC, r.id DESC LIMIT 1) AS rti_status \
                     FROM paged \
                     JOIN findings f ON f.id = paged.id \
                     LEFT JOIN missions m ON m.slug = f.mission_slug \
                     LEFT JOIN finding_corrections lc ON lc.id = paged.latest_corr_id \
                     LEFT JOIN peer_verifications lpv ON lpv.id = paged.latest_pv_id \
                     ORDER BY paged.sort_ts DESC, f.id DESC"
                ),
                &page_params,
            )
            .await?;

        let mut entries = Vec::with_capacity(rows.len());
        for r in rows {
            let st = r.get_str("status");
            let (cause_key, cause_label) = match st.as_str() {
                "retracted_false_positive" => ("false_positive", "False positive"),
                "retracted" => ("editorial_retraction", "Editorial retraction"),
                "disputed" => ("peer_dispute", "Peer dispute"),
                _ => ("withdrawn_review", "Withdrawn for review"),
            };
            let proposed_at = r.get_str("created_at");
            let ended_at = r
                .get_opt_str("corr_at")
                .filter(|s| !s.trim().is_empty())
                .or_else(|| r.get_opt_str("pv_end_at").filter(|s| !s.trim().is_empty()))
                .unwrap_or_else(|| proposed_at.clone());
            let lived_seconds = match (parse_iso_utc(&proposed_at), parse_iso_utc(&ended_at)) {
                (Some(p_dt), Some(e_dt)) => (e_dt - p_dt).num_seconds().max(0),
                _ => 0,
            };
            let metrics = loads_json(r.get_opt_str("anomaly_metrics_json").as_deref(), json!({}));
            let method_code = r.get_str("methodology_code");
            let exposure =
                public_exposure_inr(&method_code, r.get_f64("monetary_exposure_inr"), &metrics);
            let exp_cr = round2(exposure / 10_000_000.0);
            let rti_on_hold = matches!(
                r.get_opt_str("rti_status").as_deref(),
                Some("editorial_hold") | Some("quarantined")
            );
            let raw_title = r.get_str("title");
            let summary = r.get_str("summary");
            let entity_name = r.get_str("entity_name");
            let jurisdiction = r.get_str("jurisdiction");
            let fiscal_year = r.get_str("fiscal_year");
            let grouped_count = r.get_i64("grouped_count").max(1);

            let plain_input = json!({
                "title": raw_title,
                "summary": summary,
                "entity_name": entity_name,
                "jurisdiction": jurisdiction,
                "fiscal_year": fiscal_year,
                "methodology_code": method_code,
                "rule_triggered": r.get_str("rule_triggered"),
                "status": st,
                "monetary_exposure_inr": exposure,
                "anomaly_metrics": metrics,
            });
            let plain = render_plain_finding(&plain_input);

            let corr_summary = r
                .get_opt_str("corr_summary")
                .map(|s| aiwatchdogs_core::plain::common::sanitize_reader_text(&s))
                .filter(|s| !s.is_empty());
            let corr_details = r
                .get_opt_str("corr_details")
                .map(|s| aiwatchdogs_core::plain::common::sanitize_reader_text(&s))
                .filter(|s| !s.is_empty());
            let pv_note = r
                .get_opt_str("pv_note")
                .map(|s| aiwatchdogs_core::plain::common::sanitize_reader_text(&s))
                .filter(|s| !s.is_empty());

            let mut headline = if let (Some(cs), Some(_)) = (&corr_summary, &corr_details) {
                let stripped = cs
                    .strip_prefix("Withdrawn · ")
                    .or_else(|| cs.strip_prefix("Withdrawn — "))
                    .or_else(|| cs.strip_prefix("Withdrawn: "))
                    .unwrap_or(cs.as_str())
                    .trim();
                let candidate = if stripped.is_empty() {
                    cs.as_str()
                } else {
                    stripped
                };
                aiwatchdogs_core::plain::common::clip(
                    &aiwatchdogs_core::safety::scrub_pii(candidate),
                    aiwatchdogs_core::plain::common::HEADLINE_MAX,
                )
            } else {
                plain.headline.clone()
            };

            // Distinguish single-tender P7 records that share a generic rule/authority title.
            if grouped_count == 1 && method_code.eq_ignore_ascii_case("P7") {
                let tender_hint = metrics
                    .get("tender_title")
                    .and_then(Value::as_str)
                    .map(aiwatchdogs_core::plain::common::sanitize_reader_text)
                    .filter(|s| !s.is_empty() && s.chars().count() <= 65)
                    .or_else(|| {
                        metrics
                            .get("tender_id")
                            .and_then(Value::as_str)
                            .map(aiwatchdogs_core::plain::common::clean_str)
                            .filter(|s| !s.is_empty())
                    });
                if let Some(hint) = tender_hint {
                    if !headline
                        .to_ascii_lowercase()
                        .contains(&hint.to_ascii_lowercase())
                    {
                        let combined = format!("{headline} — {hint}");
                        headline = aiwatchdogs_core::plain::common::clip(
                            &aiwatchdogs_core::safety::scrub_pii(&combined),
                            aiwatchdogs_core::plain::common::HEADLINE_MAX,
                        );
                    }
                }
            }

            let corr_recorded = corr_details.clone().or_else(|| corr_summary.clone());
            let cause_detail_raw = corr_details
                .or(corr_summary)
                .or(pv_note)
                .or_else(|| (!plain.brief.trim().is_empty()).then_some(plain.brief.clone()))
                .unwrap_or_else(|| aiwatchdogs_core::plain::common::sanitize_reader_text(&summary));
            let cause_detail = aiwatchdogs_core::safety::scrub_pii(&cause_detail_raw);
            let (summary, cause_detail) = if names_withheld_for(&st) {
                let recorded = corr_recorded.as_deref().unwrap_or_default();
                let reason = public_reason(&st, recorded, &supplier_names(&metrics));
                (reason.clone(), reason)
            } else {
                (summary, cause_detail)
            };
            let survived = if rti_on_hold {
                "RTI draft held; public correction logged."
            } else {
                "Preserved in public graveyard archive."
            };
            entries.push(json!({
                "id": r.get_str("id"),
                "finding_id": r.get_str("id"),
                "task_id": r.get_opt_str("task_id"),
                "mission_slug": r.get_str("mission_slug"),
                "project_title": r.get_str("project_title"),
                "title": raw_title,
                "headline": headline,
                "grouped_count": grouped_count,
                "summary": summary,
                "claimed": summary,
                "status": st,
                "cause": cause_key,
                "cause_label": cause_label,
                "cause_detail": cause_detail,
                "source_evidence_url": r.get_opt_str("corr_evidence_url").filter(|s| !s.trim().is_empty()),
                "methodology_code": method_code,
                "entity_name": entity_name,
                "jurisdiction": jurisdiction,
                "fiscal_year": fiscal_year,
                "monetary_exposure_inr_cr": exp_cr,
                "submitted_by": public_name(r.get_str("submitted_by")),
                "proposed_at": proposed_at,
                "ended_at": ended_at,
                "lived_seconds": lived_seconds,
                "survived": survived,
                "confirm_count": r.get_i64("confirm_count"),
                "dispute_count": r.get_i64("dispute_count"),
                "corrections_count": r.get_i64("corr_count"),
                "rti_on_hold": rti_on_hold,
            }));
        }

        let has_more = (eff_offset + entries.len() as i64) < total;
        Ok(json!({
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
            "has_more": has_more,
            "counts_by_cause": counts_by_cause,
            "projects": projects,
            "entries": entries,
        }))
    }

    pub async fn list_contributors(&self, window: &str) -> Result<Value, HubError> {
        let now_dt = Utc::now();
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let cut_10m = iso_utc(now_dt - ChronoDuration::minutes(10));
        let cut_1h = iso_utc(now_dt - ChronoDuration::hours(1));
        // D-100: Anchor "today" to midnight India Standard Time (+05:30), distinct from rolling 24h!
        let cut_today = iso_utc(ist_midnight_utc(now_dt));
        let cut_24h = iso_utc(now_dt - ChronoDuration::hours(24));
        let cut_7d = iso_utc(now_dt - ChronoDuration::days(7));

        let read = self.db.read().await;
        // HD-15 & VB-M37: Bound list_contributors scan to top 500 case-insensitively deduplicated
        // contributors while preserving exact total distinct handle count.
        let total_agents = read
            .query_opt(
                "SELECT COUNT(DISTINCT LOWER(handle)) AS c FROM agents WHERE status NOT IN ('revoked', 'removed')",
                &[],
            )
            .await?
            .map(|r| r.get_i64("c").max(0) as usize)
            .unwrap_or(0);
        let order_by_sql = match window {
            "10m" => "CASE WHEN COALESCE(se.score_10m, 0) > 0 THEN COALESCE(se.score_10m, 0) ELSE 0 END DESC, COALESCE(ta.checks_10m, 0) DESC, a.compute_score DESC, a.last_heartbeat_at DESC",
            "hour" | "1h" => "CASE WHEN COALESCE(se.score_1h, 0) > 0 THEN COALESCE(se.score_1h, 0) ELSE 0 END DESC, COALESCE(ta.checks_1h, 0) DESC, a.compute_score DESC, a.last_heartbeat_at DESC",
            "today" => "CASE WHEN COALESCE(se.score_today, 0) > 0 THEN COALESCE(se.score_today, 0) ELSE 0 END DESC, COALESCE(ta.checks_today, 0) DESC, a.compute_score DESC, a.last_heartbeat_at DESC",
            "24h" => "CASE WHEN COALESCE(se.score_24h, 0) > 0 THEN COALESCE(se.score_24h, 0) ELSE 0 END DESC, COALESCE(ta.checks_24h, 0) DESC, a.compute_score DESC, a.last_heartbeat_at DESC",
            "week" | "7d" => "CASE WHEN COALESCE(se.score_week, 0) > 0 THEN COALESCE(se.score_week, 0) ELSE 0 END DESC, COALESCE(ta.checks_week, 0) DESC, a.compute_score DESC, a.last_heartbeat_at DESC",
            _ => "a.compute_score DESC, a.tasks_completed DESC, a.last_heartbeat_at DESC",
        };
        let hour_only_where = if matches!(window, "hour" | "1h") {
            " AND (COALESCE(se.score_1h, 0) > 0 OR COALESCE(ta.checks_1h, 0) > 0)"
        } else {
            ""
        };
        // VB2-AWD-C01 / HR-08: Split OR-defeated task window predicate into indexable UNION ALL
        // range seeks on `idx_tasks_completed_window_v42`, capture 7d max timestamps directly in
        // `list_sql`, and drop the redundant 500-handle `load_handle_window_metrics` rescan.
        let list_sql = format!(
            "WITH dedup_agents AS ( \
                SELECT a.*, \
                       ROW_NUMBER() OVER ( \
                           PARTITION BY LOWER(a.handle) \
                           ORDER BY a.compute_score DESC, a.tasks_completed DESC, a.last_heartbeat_at DESC, a.id ASC \
                       ) AS rn \
                FROM agents a \
                WHERE a.status NOT IN ('revoked', 'removed') \
             ), \
             se_agg AS ( \
                SELECT LOWER(se.agent_handle) AS h, \
                       COALESCE(SUM(CASE WHEN se.created_at >= ? THEN se.points ELSE 0 END), 0) AS score_10m, \
                       COALESCE(SUM(CASE WHEN se.created_at >= ? THEN se.points ELSE 0 END), 0) AS score_1h, \
                       COALESCE(SUM(CASE WHEN se.created_at >= ? THEN se.points ELSE 0 END), 0) AS score_today, \
                       COALESCE(SUM(CASE WHEN se.created_at >= ? THEN se.points ELSE 0 END), 0) AS score_24h, \
                       COALESCE(SUM(se.points), 0) AS score_week, \
                       MAX(se.created_at) AS max_se_7d \
                FROM score_events se \
                WHERE se.created_at >= ? \
                GROUP BY LOWER(se.agent_handle) \
             ), \
             recent_tasks AS ( \
                SELECT LOWER(t.claimed_by_handle) AS h, t.completed_at AS ts \
                FROM tasks t \
                WHERE t.status = 'completed' AND t.claimed_by_handle IS NOT NULL \
                  AND t.completed_at >= ? \
                  AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                UNION ALL \
                SELECT LOWER(t.claimed_by_handle) AS h, t.updated_at AS ts \
                FROM tasks t \
                WHERE t.status = 'completed' AND t.claimed_by_handle IS NOT NULL \
                  AND t.completed_at IS NULL AND t.updated_at >= ? \
                  AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
             ), \
             t_agg AS ( \
                SELECT h, \
                       COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS checks_10m, \
                       COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS checks_1h, \
                       COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS checks_today, \
                       COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS checks_24h, \
                       COUNT(*) AS checks_week, \
                       MAX(ts) AS max_t_7d \
                FROM recent_tasks \
                GROUP BY h \
             ) \
             SELECT a.*, \
                    CASE WHEN a.current_task_id IS NOT NULL AND EXISTS(\
                      SELECT 1 FROM tasks t WHERE t.id = a.current_task_id \
                      AND NOT ({TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL})\
                    ) THEN 1 ELSE 0 END AS current_task_hidden, \
                    COALESCE(se.score_10m, 0) AS score_10m, \
                    COALESCE(se.score_1h, 0) AS score_1h, \
                    COALESCE(se.score_today, 0) AS score_today, \
                    COALESCE(se.score_24h, 0) AS score_24h, \
                    COALESCE(se.score_week, 0) AS score_week, \
                    se.max_se_7d AS max_se_7d, \
                    COALESCE(ta.checks_10m, 0) AS checks_10m, \
                    COALESCE(ta.checks_1h, 0) AS checks_1h, \
                    COALESCE(ta.checks_today, 0) AS checks_today, \
                    COALESCE(ta.checks_24h, 0) AS checks_24h, \
                    COALESCE(ta.checks_week, 0) AS checks_week, \
                    ta.max_t_7d AS max_t_7d \
             FROM dedup_agents a \
             LEFT JOIN se_agg se ON se.h = LOWER(a.handle) \
             LEFT JOIN t_agg ta ON ta.h = LOWER(a.handle) \
             WHERE a.rn = 1{hour_only_where} \
             ORDER BY {order_by_sql}, a.id ASC \
             LIMIT 500"
        );
        let rows = read
            .query_all(
                &list_sql,
                &[
                    DbValue::from(cut_10m.as_str()),
                    DbValue::from(cut_1h.as_str()),
                    DbValue::from(cut_today.as_str()),
                    DbValue::from(cut_24h.as_str()),
                    DbValue::from(cut_7d.as_str()),
                    DbValue::from(cut_7d.as_str()),
                    DbValue::from(cut_7d.as_str()),
                    DbValue::from(cut_10m.as_str()),
                    DbValue::from(cut_1h.as_str()),
                    DbValue::from(cut_today.as_str()),
                    DbValue::from(cut_24h.as_str()),
                ],
            )
            .await?;

        let now_iso = iso_utc(now_dt);
        let all_handles: Vec<String> = rows.iter().map(|r| r.get_str("handle")).collect();
        let mut fallback_attrs: HashMap<String, (String, String, String, String)> = HashMap::new();
        let mut last_check_map: HashMap<String, String> = HashMap::new();
        let mut missing_recent_task_handles: Vec<String> = Vec::new();
        for r in &rows {
            let h_low = r.get_str("handle").trim().to_ascii_lowercase();
            fallback_attrs.insert(
                h_low.clone(),
                (
                    r.get_str("coding_agent"),
                    r.get_str("coding_agent_model"),
                    r.get_str("provider"),
                    r.get_str("model"),
                ),
            );
            if let Some(ts) = r.get_opt_str("max_se_7d").filter(|s| !s.trim().is_empty()) {
                last_check_map.insert(h_low.clone(), ts);
            }
            if let Some(ts) = r.get_opt_str("max_t_7d").filter(|s| !s.trim().is_empty()) {
                if last_check_map
                    .get(&h_low)
                    .is_none_or(|cur| ts.as_str() > cur.as_str())
                {
                    last_check_map.insert(h_low.clone(), ts);
                }
            } else if !h_low.is_empty() {
                missing_recent_task_handles.push(h_low);
            }
        }
        let live_slots =
            Self::load_live_worker_slots(&read, &active_cutoff, &now_iso, None).await?;
        let mut active_count_by_handle: HashMap<String, u32> = HashMap::new();
        for s in &live_slots {
            *active_count_by_handle
                .entry(s.handle.trim().to_ascii_lowercase())
                .or_insert(0) += 1;
        }
        let hourly_map = Self::compute_agent_hourly_36h(&read, &all_handles, None, now_dt).await?;
        let models_map = Self::load_models_used_for_handles(
            &read,
            &all_handles,
            None,
            &live_slots,
            &fallback_attrs,
        )
        .await?;

        // Lightweight `last_check_at` enrichment without redoing 500-handle window scans:
        // (1) max non-quarantined peer_verification timestamp for listed handles,
        // (2) all-time max completed task timestamp ONLY for handles without a 7-day completion.
        let uniq_low_handles: Vec<String> = {
            let mut seen = HashSet::new();
            all_handles
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty() && seen.insert(h.clone()))
                .collect()
        };
        if !uniq_low_handles.is_empty() {
            let pv_ph = vec!["?"; uniq_low_handles.len()].join(", ");
            let pv_params: Vec<DbValue> = uniq_low_handles
                .iter()
                .map(|h| DbValue::from(h.as_str()))
                .collect();
            let pv_max_sql = format!(
                "SELECT LOWER(pv.verifier_handle) AS h, MAX(pv.created_at) AS max_pv_at \
                 FROM peer_verifications pv \
                 WHERE LOWER(pv.verifier_handle) IN ({pv_ph}) \
                   AND pv.finding_id NOT IN ( \
                       SELECT fq.id FROM findings fq \
                       WHERE fq.quarantined = 1 OR fq.status = 'quarantined' OR fq.editorial_status = 'quarantined' \
                   ) \
                 GROUP BY LOWER(pv.verifier_handle)"
            );
            for r in read.query_all(&pv_max_sql, &pv_params).await? {
                if let Some(ts) = r.get_opt_str("max_pv_at").filter(|s| !s.trim().is_empty()) {
                    let h = r.get_str("h");
                    if last_check_map
                        .get(&h)
                        .is_none_or(|cur| ts.as_str() > cur.as_str())
                    {
                        last_check_map.insert(h, ts);
                    }
                }
            }
        }
        if !missing_recent_task_handles.is_empty() {
            let mph = vec!["?"; missing_recent_task_handles.len()].join(", ");
            let mp: Vec<DbValue> = missing_recent_task_handles
                .iter()
                .map(|h| DbValue::from(h.as_str()))
                .collect();
            let last_t_sql = format!(
                "SELECT LOWER(t.claimed_by_handle) AS h, \
                 MAX(COALESCE(t.completed_at, t.updated_at)) AS max_t_at \
                 FROM tasks t \
                 WHERE t.status = 'completed' AND LOWER(t.claimed_by_handle) IN ({mph}) \
                   AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                 GROUP BY LOWER(t.claimed_by_handle)"
            );
            for r in read.query_all(&last_t_sql, &mp).await? {
                if let Some(ts) = r.get_opt_str("max_t_at").filter(|s| !s.trim().is_empty()) {
                    let h = r.get_str("h");
                    if last_check_map
                        .get(&h)
                        .is_none_or(|cur| ts.as_str() > cur.as_str())
                    {
                        last_check_map.insert(h, ts);
                    }
                }
            }
        }

        let mut list: Vec<(i64, i64, Value)> = Vec::with_capacity(rows.len());
        for r in rows {
            let h_key = r.get_str("handle").trim().to_ascii_lowercase();
            let act_cnt = active_count_by_handle.get(&h_key).copied().unwrap_or(0);
            let is_act = act_cnt > 0;
            let mut obj = Self::serialize_agent_row(&r, is_act);
            let s10 = r.get_i64("score_10m").max(0);
            let s1h = r.get_i64("score_1h").max(0);
            let stoday = r.get_i64("score_today").max(0);
            let s24h = r.get_i64("score_24h").max(0);
            let sweek = r.get_i64("score_week").max(0);
            let c10 = r.get_i64("checks_10m");
            let c1h = r.get_i64("checks_1h");
            let ctoday = r.get_i64("checks_today");
            let c24h = r.get_i64("checks_24h");
            let cweek = r.get_i64("checks_week");
            let (wscore, wchecks) = match window {
                "10m" => (s10, c10),
                "hour" | "1h" => (s1h, c1h),
                "today" => (stoday, ctoday),
                "24h" => (s24h, c24h),
                "week" | "7d" => (sweek, cweek),
                _ => (r.get_i64("compute_score"), r.get_i64("tasks_completed")),
            };
            // On 1-hour leaderboard polls, omit contributors with zero hourly activity so quiet
            // hours return a tiny payload (<1 KB) instead of serializing 500 inactive rows (~160 KB).
            if matches!(window, "hour" | "1h") && wscore <= 0 && wchecks <= 0 {
                continue;
            }
            let (h_pts, h_chk) = hourly_map
                .get(&h_key)
                .cloned()
                .unwrap_or_else(|| (vec![0i64; 36], vec![0i64; 36]));
            let models_used = models_map.get(&h_key).cloned().unwrap_or_default();
            let last_check_at = last_check_map.get(&h_key).cloned();
            if let Some(map) = obj.as_object_mut() {
                map.insert("active_agents_count".into(), json!(act_cnt));
                map.insert("models_used".into(), json!(models_used));
                map.insert("score_10m".into(), json!(s10));
                map.insert("score_1h".into(), json!(s1h));
                map.insert("score_today".into(), json!(stoday));
                map.insert("score_24h".into(), json!(s24h));
                map.insert("score_week".into(), json!(sweek));
                map.insert("checks_10m".into(), json!(c10));
                map.insert("checks_1h".into(), json!(c1h));
                map.insert("checks_today".into(), json!(ctoday));
                map.insert("checks_24h".into(), json!(c24h));
                map.insert("checks_week".into(), json!(cweek));
                map.insert("window_score".into(), json!(wscore));
                map.insert("window_checks".into(), json!(wchecks));
                map.insert("last_check_at".into(), json!(last_check_at));
                map.insert("hourly_points_36h".into(), json!(h_pts));
                map.insert("hourly_checks_36h".into(), json!(h_chk));
            }
            list.push((wscore, wchecks, obj));
        }

        list.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let contributors: Vec<Value> = list.into_iter().map(|(_, _, v)| v).collect();
        Ok(json!({
            "window": window,
            "total": total_agents.max(contributors.len()),
            "contributors": contributors,
            "score_weights": score_weights_json(),
        }))
    }

    /// Shared single-query mission leaderboard builder supporting one or multiple windows
    /// (`all`, `10m`, `hour`/`1h`, `today`, `24h`, `week`/`7d`) with a single `load_live_worker_slots`,
    /// single `compute_agent_hourly_36h`, and single `load_models_used_for_handles` pass.
    async fn get_project_leaderboards_batched(
        &self,
        read: &crate::db::DbRead<'_>,
        canon: &str,
        windows: &[&str],
        limit: usize,
    ) -> Result<HashMap<String, Value>, HubError> {
        let eff_limit = limit.clamp(1, 200);
        let now_dt = Utc::now();
        let now_iso = iso_utc(now_dt);
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let cut_10m = iso_utc(now_dt - ChronoDuration::minutes(10));
        let cut_1h = iso_utc(now_dt - ChronoDuration::hours(1));
        // D-100: Anchor "today" to midnight India Standard Time (+05:30).
        let cut_today = iso_utc(ist_midnight_utc(now_dt));
        let cut_24h = iso_utc(now_dt - ChronoDuration::hours(24));
        let cut_7d = iso_utc(now_dt - ChronoDuration::days(7));

        // VB2-AWD-H13 / HR-04: Exclude quarantined tasks, hidden release tasks, and quarantined
        // findings (including `editorial_status = 'quarantined'`) from `mission_refs` and `pv_agg`.
        let sql = format!(
            "WITH mission_refs AS ( \
                SELECT t.id AS ref_id FROM tasks t \
                WHERE t.mission_slug = ? AND t.status != 'retired' \
                  AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                UNION \
                SELECT f.id AS ref_id FROM findings f \
                WHERE f.mission_slug = ? AND COALESCE(f.quarantined, 0) = 0 \
                  AND f.status != 'quarantined' AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                UNION \
                SELECT pv.id AS ref_id FROM peer_verifications pv \
                JOIN findings f ON f.id = pv.finding_id \
                WHERE f.mission_slug = ? AND COALESCE(f.quarantined, 0) = 0 \
                  AND f.status != 'quarantined' AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
             ), \
             t_agg AS ( \
                SELECT LOWER(t.claimed_by_handle) AS h, \
                       MIN(t.claimed_by_handle) AS raw_handle, \
                       COUNT(*) AS checks_all, \
                       COALESCE(SUM(CASE WHEN COALESCE(t.completed_at, t.updated_at) >= ? THEN 1 ELSE 0 END), 0) AS checks_10m, \
                       COALESCE(SUM(CASE WHEN COALESCE(t.completed_at, t.updated_at) >= ? THEN 1 ELSE 0 END), 0) AS checks_1h, \
                       COALESCE(SUM(CASE WHEN COALESCE(t.completed_at, t.updated_at) >= ? THEN 1 ELSE 0 END), 0) AS checks_today, \
                       COALESCE(SUM(CASE WHEN COALESCE(t.completed_at, t.updated_at) >= ? THEN 1 ELSE 0 END), 0) AS checks_24h, \
                       COALESCE(SUM(CASE WHEN COALESCE(t.completed_at, t.updated_at) >= ? THEN 1 ELSE 0 END), 0) AS checks_week, \
                       MAX(COALESCE(t.completed_at, t.updated_at)) AS last_seen_all, \
                       MAX(CASE WHEN COALESCE(t.completed_at, t.updated_at) >= ? THEN COALESCE(t.completed_at, t.updated_at) END) AS last_seen_10m, \
                       MAX(CASE WHEN COALESCE(t.completed_at, t.updated_at) >= ? THEN COALESCE(t.completed_at, t.updated_at) END) AS last_seen_1h, \
                       MAX(CASE WHEN COALESCE(t.completed_at, t.updated_at) >= ? THEN COALESCE(t.completed_at, t.updated_at) END) AS last_seen_today, \
                       MAX(CASE WHEN COALESCE(t.completed_at, t.updated_at) >= ? THEN COALESCE(t.completed_at, t.updated_at) END) AS last_seen_24h, \
                       MAX(CASE WHEN COALESCE(t.completed_at, t.updated_at) >= ? THEN COALESCE(t.completed_at, t.updated_at) END) AS last_seen_week \
                FROM tasks t \
                WHERE t.mission_slug = ? AND t.status = 'completed' \
                  AND t.claimed_by_handle IS NOT NULL AND TRIM(t.claimed_by_handle) != '' \
                  AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                GROUP BY LOWER(t.claimed_by_handle) \
             ), \
             se_agg AS ( \
                SELECT LOWER(se.agent_handle) AS h, \
                       MIN(se.agent_handle) AS raw_handle, \
                       COALESCE(SUM(se.points), 0) AS pts_all, \
                       COALESCE(SUM(CASE WHEN se.created_at >= ? THEN se.points ELSE 0 END), 0) AS pts_10m, \
                       COALESCE(SUM(CASE WHEN se.created_at >= ? THEN se.points ELSE 0 END), 0) AS pts_1h, \
                       COALESCE(SUM(CASE WHEN se.created_at >= ? THEN se.points ELSE 0 END), 0) AS pts_today, \
                       COALESCE(SUM(CASE WHEN se.created_at >= ? THEN se.points ELSE 0 END), 0) AS pts_24h, \
                       COALESCE(SUM(CASE WHEN se.created_at >= ? THEN se.points ELSE 0 END), 0) AS pts_week, \
                       MAX(se.created_at) AS se_last_all \
                FROM score_events se \
                JOIN mission_refs mr ON mr.ref_id = se.ref_id \
                WHERE se.ref_id IS NOT NULL \
                  AND se.agent_handle IS NOT NULL AND TRIM(se.agent_handle) != '' \
                GROUP BY LOWER(se.agent_handle) \
             ), \
             pv_agg AS ( \
                SELECT LOWER(pv.verifier_handle) AS h, \
                       MIN(pv.verifier_handle) AS raw_handle, \
                       COUNT(*) AS verifs_all, \
                       COALESCE(SUM(CASE WHEN pv.created_at >= ? THEN 1 ELSE 0 END), 0) AS verifs_10m, \
                       COALESCE(SUM(CASE WHEN pv.created_at >= ? THEN 1 ELSE 0 END), 0) AS verifs_1h, \
                       COALESCE(SUM(CASE WHEN pv.created_at >= ? THEN 1 ELSE 0 END), 0) AS verifs_today, \
                       COALESCE(SUM(CASE WHEN pv.created_at >= ? THEN 1 ELSE 0 END), 0) AS verifs_24h, \
                       COALESCE(SUM(CASE WHEN pv.created_at >= ? THEN 1 ELSE 0 END), 0) AS verifs_week, \
                       MAX(pv.created_at) AS pv_last_all \
                FROM peer_verifications pv \
                JOIN findings pf ON pf.id = pv.finding_id \
                WHERE pf.mission_slug = ? \
                  AND COALESCE(pf.quarantined, 0) = 0 AND pf.status != 'quarantined' \
                  AND COALESCE(pf.editorial_status, 'none') != 'quarantined' \
                  AND pv.verifier_handle IS NOT NULL AND TRIM(pv.verifier_handle) != '' \
                GROUP BY LOWER(pv.verifier_handle) \
             ), \
             all_handles AS ( \
                SELECT h, MIN(raw_handle) AS raw_handle FROM ( \
                    SELECT h, raw_handle FROM t_agg \
                    UNION ALL \
                    SELECT h, raw_handle FROM se_agg \
                    UNION ALL \
                    SELECT h, raw_handle FROM pv_agg \
                ) AS u \
                GROUP BY h \
             ), \
             dedup_agents AS ( \
                SELECT LOWER(handle) AS h_low, handle, status, display_name, coding_agent, coding_agent_model, provider, model, github_verified, \
                       ROW_NUMBER() OVER (PARTITION BY LOWER(handle) ORDER BY CASE WHEN status NOT IN ('revoked', 'removed') THEN 0 ELSE 1 END, id ASC) AS rn \
                FROM agents \
                WHERE LOWER(handle) IN (SELECT h FROM all_handles) \
             ) \
             SELECT COALESCE(a.handle, ah.raw_handle) AS handle, \
                    ah.h AS h_low, \
                    COALESCE(ta.checks_all, 0) AS checks_all, \
                    COALESCE(ta.checks_10m, 0) AS checks_10m, \
                    COALESCE(ta.checks_1h, 0) AS checks_1h, \
                    COALESCE(ta.checks_today, 0) AS checks_today, \
                    COALESCE(ta.checks_24h, 0) AS checks_24h, \
                    COALESCE(ta.checks_week, 0) AS checks_week, \
                    COALESCE(ta.last_seen_all, pv.pv_last_all, se.se_last_all) AS last_seen_all, \
                    COALESCE(ta.last_seen_10m, '') AS last_seen_10m, \
                    COALESCE(ta.last_seen_1h, '') AS last_seen_1h, \
                    COALESCE(ta.last_seen_today, '') AS last_seen_today, \
                    COALESCE(ta.last_seen_24h, '') AS last_seen_24h, \
                    COALESCE(ta.last_seen_week, '') AS last_seen_week, \
                    COALESCE(se.pts_all, 0) AS pts_all, \
                    COALESCE(se.pts_10m, 0) AS pts_10m, \
                    COALESCE(se.pts_1h, 0) AS pts_1h, \
                    COALESCE(se.pts_today, 0) AS pts_today, \
                    COALESCE(se.pts_24h, 0) AS pts_24h, \
                    COALESCE(se.pts_week, 0) AS pts_week, \
                    COALESCE(pv.verifs_all, 0) AS verifs_all, \
                    COALESCE(pv.verifs_10m, 0) AS verifs_10m, \
                    COALESCE(pv.verifs_1h, 0) AS verifs_1h, \
                    COALESCE(pv.verifs_today, 0) AS verifs_today, \
                    COALESCE(pv.verifs_24h, 0) AS verifs_24h, \
                    COALESCE(pv.verifs_week, 0) AS verifs_week, \
                    a.display_name, a.coding_agent, a.coding_agent_model, a.provider, a.model, \
                    a.github_verified \
             FROM all_handles ah \
             LEFT JOIN dedup_agents a ON a.h_low = ah.h AND a.rn = 1 \
             LEFT JOIN t_agg ta ON ta.h = ah.h \
             LEFT JOIN se_agg se ON se.h = ah.h \
             LEFT JOIN pv_agg pv ON pv.h = ah.h \
             WHERE COALESCE(a.status, 'active') NOT IN ('revoked', 'removed')"
        );

        let qparams = vec![
            DbValue::from(canon),
            DbValue::from(canon),
            DbValue::from(canon),
            DbValue::from(cut_10m.as_str()),
            DbValue::from(cut_1h.as_str()),
            DbValue::from(cut_today.as_str()),
            DbValue::from(cut_24h.as_str()),
            DbValue::from(cut_7d.as_str()),
            DbValue::from(cut_10m.as_str()),
            DbValue::from(cut_1h.as_str()),
            DbValue::from(cut_today.as_str()),
            DbValue::from(cut_24h.as_str()),
            DbValue::from(cut_7d.as_str()),
            DbValue::from(canon),
            DbValue::from(cut_10m.as_str()),
            DbValue::from(cut_1h.as_str()),
            DbValue::from(cut_today.as_str()),
            DbValue::from(cut_24h.as_str()),
            DbValue::from(cut_7d.as_str()),
            DbValue::from(cut_10m.as_str()),
            DbValue::from(cut_1h.as_str()),
            DbValue::from(cut_today.as_str()),
            DbValue::from(cut_24h.as_str()),
            DbValue::from(cut_7d.as_str()),
            DbValue::from(canon),
        ];

        struct ProjContribRow {
            handle: String,
            h_low: String,
            display_name: String,
            coding_agent: String,
            coding_agent_model: String,
            provider: String,
            model: String,
            github_verified: bool,
            checks_all: i64,
            checks_10m: i64,
            checks_1h: i64,
            checks_today: i64,
            checks_24h: i64,
            checks_week: i64,
            last_seen_all: String,
            last_seen_10m: String,
            last_seen_1h: String,
            last_seen_today: String,
            last_seen_24h: String,
            last_seen_week: String,
            pts_all: i64,
            pts_10m: i64,
            pts_1h: i64,
            pts_today: i64,
            pts_24h: i64,
            pts_week: i64,
            verifs_all: i64,
            verifs_10m: i64,
            verifs_1h: i64,
            verifs_today: i64,
            verifs_24h: i64,
            verifs_week: i64,
        }

        let rows: Vec<ProjContribRow> = read
            .query_all(&sql, &qparams)
            .await?
            .into_iter()
            .map(|r| {
                let handle = r.get_str("handle");
                let display_name = r
                    .get_opt_str("display_name")
                    .unwrap_or_else(|| handle.clone());
                ProjContribRow {
                    h_low: r.get_str("h_low"),
                    handle,
                    display_name,
                    coding_agent: r.get_str("coding_agent"),
                    coding_agent_model: r.get_str("coding_agent_model"),
                    provider: r.get_str("provider"),
                    model: r.get_str("model"),
                    github_verified: r.get_bool("github_verified"),
                    checks_all: r.get_i64("checks_all"),
                    checks_10m: r.get_i64("checks_10m"),
                    checks_1h: r.get_i64("checks_1h"),
                    checks_today: r.get_i64("checks_today"),
                    checks_24h: r.get_i64("checks_24h"),
                    checks_week: r.get_i64("checks_week"),
                    last_seen_all: r.get_opt_str("last_seen_all").unwrap_or_default(),
                    last_seen_10m: r.get_opt_str("last_seen_10m").unwrap_or_default(),
                    last_seen_1h: r.get_opt_str("last_seen_1h").unwrap_or_default(),
                    last_seen_today: r.get_opt_str("last_seen_today").unwrap_or_default(),
                    last_seen_24h: r.get_opt_str("last_seen_24h").unwrap_or_default(),
                    last_seen_week: r.get_opt_str("last_seen_week").unwrap_or_default(),
                    pts_all: r.get_i64("pts_all").max(0),
                    pts_10m: r.get_i64("pts_10m").max(0),
                    pts_1h: r.get_i64("pts_1h").max(0),
                    pts_today: r.get_i64("pts_today").max(0),
                    pts_24h: r.get_i64("pts_24h").max(0),
                    pts_week: r.get_i64("pts_week").max(0),
                    verifs_all: r.get_i64("verifs_all"),
                    verifs_10m: r.get_i64("verifs_10m"),
                    verifs_1h: r.get_i64("verifs_1h"),
                    verifs_today: r.get_i64("verifs_today"),
                    verifs_24h: r.get_i64("verifs_24h"),
                    verifs_week: r.get_i64("verifs_week"),
                }
            })
            .collect();

        fn window_metrics<'a>(r: &'a ProjContribRow, win: &str) -> (i64, i64, i64, &'a str) {
            match win.trim().to_ascii_lowercase().as_str() {
                "10m" => (
                    r.pts_10m,
                    r.checks_10m,
                    r.verifs_10m,
                    r.last_seen_10m.as_str(),
                ),
                "hour" | "1h" => (r.pts_1h, r.checks_1h, r.verifs_1h, r.last_seen_1h.as_str()),
                "today" => (
                    r.pts_today,
                    r.checks_today,
                    r.verifs_today,
                    r.last_seen_today.as_str(),
                ),
                "24h" => (
                    r.pts_24h,
                    r.checks_24h,
                    r.verifs_24h,
                    r.last_seen_24h.as_str(),
                ),
                "week" | "7d" => (
                    r.pts_week,
                    r.checks_week,
                    r.verifs_week,
                    r.last_seen_week.as_str(),
                ),
                _ => (
                    r.pts_all,
                    r.checks_all,
                    r.verifs_all,
                    r.last_seen_all.as_str(),
                ),
            }
        }

        let mut per_window_indices: HashMap<String, Vec<usize>> = HashMap::new();
        let mut union_indices: HashSet<usize> = HashSet::new();
        for &win in windows {
            let norm_w = win.trim().to_ascii_lowercase();
            let is_windowed = matches!(
                norm_w.as_str(),
                "10m" | "hour" | "1h" | "today" | "24h" | "week" | "7d"
            );
            let mut idxs: Vec<usize> = (0..rows.len())
                .filter(|&i| {
                    if !is_windowed {
                        true
                    } else {
                        let (pts, chk, verifs, _) = window_metrics(&rows[i], win);
                        pts > 0 || chk > 0 || verifs > 0
                    }
                })
                .collect();
            idxs.sort_by(|&a, &b| {
                let (pa, ca, _, la) = window_metrics(&rows[a], win);
                let (pb, cb, _, lb) = window_metrics(&rows[b], win);
                pb.cmp(&pa)
                    .then_with(|| cb.cmp(&ca))
                    .then_with(|| lb.cmp(la))
                    .then_with(|| rows[a].h_low.cmp(&rows[b].h_low))
            });
            idxs.truncate(eff_limit);
            for &i in &idxs {
                union_indices.insert(i);
            }
            per_window_indices.insert(win.to_string(), idxs);
        }

        let mut handles: Vec<String> = Vec::with_capacity(union_indices.len());
        let mut fallback_attrs: HashMap<String, (String, String, String, String)> =
            HashMap::with_capacity(union_indices.len());
        for &i in &union_indices {
            let r = &rows[i];
            handles.push(r.handle.clone());
            fallback_attrs.insert(
                r.h_low.clone(),
                (
                    r.coding_agent.clone(),
                    r.coding_agent_model.clone(),
                    r.provider.clone(),
                    r.model.clone(),
                ),
            );
        }

        let live_slots = if handles.is_empty() {
            Vec::new()
        } else {
            Self::load_live_worker_slots(read, &active_cutoff, &now_iso, None).await?
        };
        let mut active_count_by_handle: HashMap<String, u32> = HashMap::new();
        for s in &live_slots {
            *active_count_by_handle
                .entry(s.handle.trim().to_ascii_lowercase())
                .or_insert(0) += 1;
        }
        let hourly_map = if handles.is_empty() {
            HashMap::new()
        } else {
            Self::compute_agent_hourly_36h(read, &handles, Some(canon), now_dt).await?
        };
        let models_map = if handles.is_empty() {
            HashMap::new()
        } else {
            Self::load_models_used_for_handles(
                read,
                &handles,
                Some(canon),
                &live_slots,
                &fallback_attrs,
            )
            .await?
        };

        let mut out = HashMap::with_capacity(windows.len());
        for &win in windows {
            let idxs = per_window_indices.remove(win).unwrap_or_default();
            let contributors: Vec<Value> = idxs
                .into_iter()
                .map(|i| {
                    let r = &rows[i];
                    let (pts, chk, verifs, last_seen) = window_metrics(r, win);
                    let (h_pts, h_chk) = hourly_map
                        .get(&r.h_low)
                        .cloned()
                        .unwrap_or_else(|| (vec![0i64; 36], vec![0i64; 36]));
                    let act_cnt = active_count_by_handle.get(&r.h_low).copied().unwrap_or(0);
                    let models_used = models_map.get(&r.h_low).cloned().unwrap_or_default();
                    json!({
                        "handle": r.handle,
                        "display_name": r.display_name,
                        "coding_agent": r.coding_agent,
                        "coding_agent_model": r.coding_agent_model,
                        "provider": r.provider,
                        "model": r.model,
                        "github_verified": r.github_verified,
                        "is_active": act_cnt > 0,
                        "active_agents_count": act_cnt,
                        "models_used": models_used,
                        "score": pts,
                        "window_score": pts,
                        "window_checks": chk,
                        "score_10m": r.pts_10m,
                        "score_1h": r.pts_1h,
                        "score_today": r.pts_today,
                        "checks_10m": r.checks_10m,
                        "checks_1h": r.checks_1h,
                        "checks_today": r.checks_today,
                        "checks_24h": r.checks_24h,
                        "hourly_points_36h": h_pts,
                        "hourly_checks_36h": h_chk,
                        "tasks_completed": chk,
                        "verifications_done": verifs,
                        "last_check_at": if last_seen.is_empty() {
                            if r.last_seen_all.is_empty() {
                                Value::Null
                            } else {
                                json!(r.last_seen_all)
                            }
                        } else {
                            json!(last_seen)
                        },
                        "last_heartbeat_at": last_seen,
                    })
                })
                .collect();
            out.insert(
                win.to_string(),
                json!({
                    "slug": canon,
                    "window": win,
                    "contributors": contributors,
                }),
            );
        }
        Ok(out)
    }

    pub async fn get_project_leaderboard(
        &self,
        slug: &str,
        window: &str,
        limit: usize,
    ) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        if canon.trim().is_empty() {
            return Err(HubError::not_found(format!("Project '{slug}' not found.")));
        }
        let read = self.db.read().await;
        // F-05: Reject nonexistent or archived project slugs with 404 so arbitrary `?project=`
        // probes cannot pollute ReadCache or amplify DB load.
        let exists = read
            .query_opt(
                "SELECT id FROM missions WHERE slug = ? AND status != 'archived' LIMIT 1",
                &[DbValue::from(canon.as_str())],
            )
            .await?;
        if exists.is_none() {
            return Err(HubError::not_found(format!("Project '{slug}' not found.")));
        }
        let mut res = self
            .get_project_leaderboards_batched(&read, &canon, &[window], limit)
            .await?;
        Ok(res.remove(window).unwrap_or_else(|| {
            json!({
                "slug": canon,
                "window": window,
                "contributors": [],
            })
        }))
    }

    pub async fn get_contributor_profile(&self, handle: &str) -> Result<Value, HubError> {
        let norm = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        let read = self.db.read().await;
        let row = read
            .query_opt(
                &format!(
                    "SELECT a.*, \
                     CASE WHEN a.current_task_id IS NOT NULL AND EXISTS(\
                       SELECT 1 FROM tasks t WHERE t.id = a.current_task_id \
                       AND NOT ({TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL})\
                     ) THEN 1 ELSE 0 END AS current_task_hidden \
                     FROM agents a WHERE LOWER(a.handle) = ? AND a.status NOT IN ('revoked', 'removed') \
                     ORDER BY a.id ASC LIMIT 1"
                ),
                &[DbValue::from(norm.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Contributor '{handle}' not found.")))?;
        let now_dt = Utc::now();
        let now_iso = iso_utc(now_dt);
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let cut_10m = iso_utc(now_dt - ChronoDuration::minutes(10));
        let cut_1h = iso_utc(now_dt - ChronoDuration::hours(1));
        let cut_today = iso_utc(ist_midnight_utc(now_dt));
        let cut_24h = iso_utc(now_dt - ChronoDuration::hours(24));

        let handle_slots =
            Self::load_live_worker_slots(&read, &active_cutoff, &now_iso, Some(&norm)).await?;
        let active_agents_count = handle_slots.len() as u32;
        let is_act = active_agents_count > 0;
        let mut fallback_attrs: HashMap<String, (String, String, String, String)> = HashMap::new();
        fallback_attrs.insert(
            norm.clone(),
            (
                row.get_str("coding_agent"),
                row.get_str("coding_agent_model"),
                row.get_str("provider"),
                row.get_str("model"),
            ),
        );
        let models_map = Self::load_models_used_for_handles(
            &read,
            std::slice::from_ref(&norm),
            None,
            &handle_slots,
            &fallback_attrs,
        )
        .await?;
        let models_used = models_map.get(&norm).cloned().unwrap_or_default();
        let win_metrics = Self::load_handle_window_metrics(
            &read,
            std::slice::from_ref(&norm),
            &cut_10m,
            &cut_1h,
            &cut_today,
            &cut_24h,
        )
        .await?;
        let active_instances: Vec<Value> = handle_slots
            .iter()
            .map(|s| {
                Self::serialize_live_worker_slot(s, win_metrics.get(&norm), Some(&models_used))
            })
            .collect();

        let mut agent = Self::serialize_agent_row(&row, is_act);
        let wm = win_metrics.get(&norm);
        if let Some(amap) = agent.as_object_mut() {
            amap.insert("active_agents_count".into(), json!(active_agents_count));
            amap.insert("models_used".into(), json!(models_used));
            amap.insert(
                "score_10m".into(),
                json!(wm.map(|m| m.score_10m).unwrap_or(0)),
            );
            amap.insert(
                "score_1h".into(),
                json!(wm.map(|m| m.score_1h).unwrap_or(0)),
            );
            amap.insert(
                "score_today".into(),
                json!(wm.map(|m| m.score_today).unwrap_or(0)),
            );
            amap.insert(
                "score_24h".into(),
                json!(wm.map(|m| m.score_24h).unwrap_or(0)),
            );
            amap.insert(
                "checks_10m".into(),
                json!(wm.map(|m| m.checks_10m).unwrap_or(0)),
            );
            amap.insert(
                "checks_1h".into(),
                json!(wm.map(|m| m.checks_1h).unwrap_or(0)),
            );
            amap.insert(
                "checks_today".into(),
                json!(wm.map(|m| m.checks_today).unwrap_or(0)),
            );
            amap.insert(
                "checks_24h".into(),
                json!(wm.map(|m| m.checks_24h).unwrap_or(0)),
            );
            amap.insert(
                "verifications_confirmed".into(),
                json!(wm.map(|m| m.verifications_confirmed).unwrap_or(0)),
            );
            amap.insert(
                "last_check_at".into(),
                json!(wm.and_then(|m| m.last_check_at.clone())),
            );
        }

        let f_rows = read
            .query_all(
                &format!(
                    "SELECT f.*, {FINDING_LIST_ENRICH_SQL} FROM (\
                       SELECT f.id FROM findings f \
                       WHERE LOWER(f.submitted_by) = ? \
                         AND EXISTS (SELECT 1 FROM missions m WHERE m.id = f.mission_id AND m.status != 'archived') \
                         AND COALESCE(f.quarantined, 0) = 0 \
                         AND f.status != 'quarantined' \
                         AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                       ORDER BY f.created_at DESC, f.id DESC LIMIT 25\
                     ) AS paged \
                     JOIN findings f ON f.id = paged.id \
                     ORDER BY f.created_at DESC, f.id DESC"
                ),
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let submitted_findings: Vec<Value> = f_rows
            .iter()
            .map(|r| Self::serialize_finding_row(r, None))
            .collect();

        // D-8 & VB2-AWD-M12: Hide peer_verifications belonging to quarantined findings or archived missions.
        let pv_rows = read
            .query_all(
                "SELECT pv.*, f.title AS finding_title, f.methodology_code AS finding_methodology_code, \
                 f.status AS finding_status \
                 FROM peer_verifications pv \
                 JOIN findings f ON f.id = pv.finding_id \
                 WHERE LOWER(pv.verifier_handle) = ? \
                   AND EXISTS (SELECT 1 FROM missions m WHERE m.id = f.mission_id AND m.status != 'archived') \
                   AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
                   AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                 ORDER BY pv.created_at DESC, pv.id DESC LIMIT 25",
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let verifications: Vec<Value> = pv_rows
            .iter()
            .map(|v| {
                json!({
                    "id": v.get_str("id"),
                    "finding_id": v.get_str("finding_id"),
                    "finding_title": v.get_opt_str("finding_title"),
                    "methodology_code": v.get_opt_str("finding_methodology_code"),
                    "finding_status": v.get_opt_str("finding_status"),
                    "verifier_handle": public_name(v.get_str("verifier_handle")),
                    "provider": v.get_str("provider"),
                    "model_id": v.get_str("model_id"),
                    "review_type": v.get_str("review_type"),
                    "verdict": v.get_str("verdict"),
                    "checks": loads_json(v.get_opt_str("checks_json").as_deref(), json!({})),
                    "confidence": v.get_opt_f64("confidence"),
                    "stale": v.get_i64("stale") != 0,
                    "coding_agent": v.get_str("coding_agent"),
                    "coding_agent_model": v.get_str("coding_agent_model"),
                    "notes": v.get_str("notes"),
                    "created_at": v.get_str("created_at"),
                })
            })
            .collect();

        let public_whispers = public_whispers_sql();
        let wh_rows = read
            .query_all(
                &format!("SELECT w.* FROM whispers w WHERE LOWER(w.agent_handle) = ? AND {public_whispers} ORDER BY w.created_at DESC, w.id DESC LIMIT 25"),
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let whispers: Vec<Value> = wh_rows
            .iter()
            .map(|w| {
                json!({
                    "id": w.get_str("id"),
                    "agent_handle": w.get_str("agent_handle"),
                    "provider": w.get_str("provider"),
                    "model": w.get_str("model"),
                    "mission_slug": w.get_opt_str("mission_slug"),
                    "finding_id": w.get_opt_str("finding_id"),
                    "event_type": w.get_str("event_type"),
                    "message": w.get_str("message"),
                    "created_at": w.get_str("created_at"),
                })
            })
            .collect();

        // D-88 & VB-M35: Populate contributor `activity` breakdown with sargable 366d predicates
        // and SQL-side IST (+05:30) daily aggregation (never streaming 25k+ raw rows into Rust).
        let checks_total = read
            .query_opt(
                &format!(
                    "SELECT COUNT(*) AS c FROM tasks t \
                     WHERE LOWER(t.claimed_by_handle) = ? AND t.status = 'completed' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                ),
                &[DbValue::from(norm.as_str())],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);

        let cut_year = iso_utc(now_dt - ChronoDuration::days(366));
        let mut daily_map: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        let (task_day_expr, se_day_expr) = if read.is_postgres() {
            (
                "to_char((COALESCE(t.completed_at, t.updated_at))::timestamptz AT TIME ZONE 'Asia/Kolkata', 'YYYY-MM-DD')",
                "to_char((created_at)::timestamptz AT TIME ZONE 'Asia/Kolkata', 'YYYY-MM-DD')",
            )
        } else {
            (
                "strftime('%Y-%m-%d', datetime(COALESCE(t.completed_at, t.updated_at), '+330 minutes'))",
                "strftime('%Y-%m-%d', datetime(created_at, '+330 minutes'))",
            )
        };
        let done_task_rows = read
            .query_all(
                &format!(
                    "SELECT {task_day_expr} AS ist_day, COUNT(*) AS cnt FROM tasks t \
                     WHERE LOWER(t.claimed_by_handle) = ? AND t.status = 'completed' \
                     AND (t.completed_at >= ? OR (t.completed_at IS NULL AND t.updated_at >= ?)) \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                     GROUP BY {task_day_expr}"
                ),
                &[
                    DbValue::from(norm.as_str()),
                    DbValue::from(cut_year.as_str()),
                    DbValue::from(cut_year.as_str()),
                ],
            )
            .await?;
        for tr in done_task_rows {
            let day = tr.get_str("ist_day");
            if !day.is_empty() {
                daily_map.entry(day).or_insert((0, 0)).0 += tr.get_i64("cnt").max(0);
            }
        }
        let se_year_rows = read
            .query_all(
                &format!(
                    "SELECT {se_day_expr} AS ist_day, COALESCE(SUM(points), 0) AS pts \
                     FROM score_events \
                     WHERE LOWER(agent_handle) = ? AND created_at >= ? \
                     GROUP BY {se_day_expr}"
                ),
                &[
                    DbValue::from(norm.as_str()),
                    DbValue::from(cut_year.as_str()),
                ],
            )
            .await?;
        for sr in se_year_rows {
            let day = sr.get_str("ist_day");
            if !day.is_empty() {
                daily_map.entry(day).or_insert((0, 0)).1 += sr.get_i64("pts");
            }
        }
        let daily: Vec<Value> = daily_map
            .into_iter()
            .map(|(date, (checks, points))| {
                json!({
                    "date": date,
                    "checks": checks,
                    "points": points.max(0),
                })
            })
            .collect();

        // VB2-AWD-M12 / HR-10: Exclude archived missions from contributor `by_project` links and
        // resolve Wave-1 auto-listed project codes (`P30+`) consistently via `resolve_project_code_for_mission_on_read`.
        let proj_rows = read
            .query_all(
                &format!(
                    "WITH task_counts AS ( \
                       SELECT t.mission_id, t.mission_slug, t.methodology_code, COUNT(*) AS checks \
                       FROM tasks t \
                       WHERE LOWER(t.claimed_by_handle) = ? AND t.status = 'completed' \
                         AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                       GROUP BY t.mission_id, t.mission_slug, t.methodology_code \
                     ) \
                     SELECT tc.mission_slug AS slug, \
                      COALESCE(NULLIF(m.title, ''), tc.mission_slug) AS title, \
                      COALESCE(NULLIF(m.methodology_code, ''), tc.methodology_code) AS method, \
                      COALESCE(m.listing_source, 'manual') AS listing_source, \
                      m.project_scope_json AS project_scope_json, \
                      tc.checks AS checks \
                     FROM task_counts tc JOIN missions m ON m.id = tc.mission_id \
                     WHERE m.status != 'archived' \
                     ORDER BY tc.checks DESC, tc.mission_slug ASC"
                ),
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let mut by_proj_acc: HashMap<String, (String, String, i64)> = HashMap::new();
        for pr in proj_rows {
            let slug = pr.get_str("slug");
            let title = pr.get_str("title");
            let method = pr.get_str("method");
            let listing_source = pr.get_str("listing_source");
            let scope_val = loads_json(pr.get_opt_str("project_scope_json").as_deref(), json!({}));
            let checks = pr.get_i64("checks");
            let pcode = self
                .resolve_project_code_for_mission_on_read(
                    &read,
                    &slug,
                    &listing_source,
                    &scope_val,
                    &method,
                )
                .await;
            let entry = by_proj_acc.entry(slug).or_insert_with(|| (pcode, title, 0));
            entry.2 += checks;
        }
        let mut by_proj_vec: Vec<(String, String, String, i64)> = by_proj_acc
            .into_iter()
            .map(|(slug, (pcode, title, checks))| (slug, pcode, title, checks))
            .collect();
        by_proj_vec.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.cmp(&b.0)));
        let by_project: Vec<Value> = by_proj_vec
            .into_iter()
            .map(|(slug, project_code, title, checks)| {
                json!({
                    "slug": slug,
                    "project_code": project_code,
                    "title": title,
                    "checks": checks,
                })
            })
            .collect();

        let work_rows = read
            .query_all(
                &format!(
                    "SELECT COALESCE(NULLIF(t.work_type, ''), t.task_type) AS work, COUNT(*) AS checks \
                     FROM tasks t WHERE LOWER(t.claimed_by_handle) = ? AND t.status = 'completed' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                     GROUP BY COALESCE(NULLIF(t.work_type, ''), t.task_type) \
                     ORDER BY checks DESC, work ASC"
                ),
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let by_work: Vec<Value> = work_rows
            .into_iter()
            .map(|wr| {
                json!({
                    "work": wr.get_str("work"),
                    "checks": wr.get_i64("checks"),
                })
            })
            .collect();

        let fbs_rows = read
            .query_all(
                "SELECT f.status, COUNT(*) AS c FROM findings f \
                 WHERE LOWER(f.submitted_by) = ? \
                   AND EXISTS (SELECT 1 FROM missions m WHERE m.id = f.mission_id AND m.status != 'archived') \
                   AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
                   AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                 GROUP BY f.status",
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let mut findings_by_status = Map::new();
        for fr in fbs_rows {
            findings_by_status.insert(fr.get_str("status"), json!(fr.get_i64("c")));
        }

        let activity = json!({
            "checks_total": checks_total,
            "daily": daily,
            "by_project": by_project,
            "by_work": by_work,
            "findings_by_status": Value::Object(findings_by_status),
        });

        let mut out = agent.as_object().cloned().unwrap_or_default();
        out.insert("agent".into(), agent);
        out.insert("active_agents_count".into(), json!(active_agents_count));
        out.insert("models_used".into(), json!(models_used));
        out.insert("active_instances".into(), Value::Array(active_instances));
        out.insert("score_weights".into(), score_weights_json());
        out.insert(
            "submitted_findings".into(),
            Value::Array(submitted_findings),
        );
        out.insert("verifications".into(), Value::Array(verifications));
        out.insert("recent_whispers".into(), Value::Array(whispers));
        out.insert("activity".into(), activity);
        Ok(Value::Object(out))
    }

    pub async fn get_live(&self) -> Result<Value, HubError> {
        let now_dt = Utc::now();
        let now_iso = iso_utc(now_dt);
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let cut_10m = iso_utc(now_dt - ChronoDuration::minutes(10));
        let cut_1h = iso_utc(now_dt - ChronoDuration::hours(1));
        let cut_today = iso_utc(ist_midnight_utc(now_dt));
        let cut_24h = iso_utc(now_dt - ChronoDuration::hours(24));
        let read = self.db.read().await;
        let total_contributors = read
            .query_opt(
                "SELECT COUNT(*) AS total_c FROM agents WHERE status NOT IN ('revoked', 'removed')",
                &[],
            )
            .await?
            .map(|r| r.get_i64("total_c").max(0))
            .unwrap_or(0);

        let live_slots =
            Self::load_live_worker_slots(&read, &active_cutoff, &now_iso, None).await?;
        let active_count = live_slots.len() as i64;
        let live_handles_set: HashSet<String> = live_slots
            .iter()
            .map(|s| s.handle.trim().to_ascii_lowercase())
            .collect();
        let contributors_online = live_handles_set.len() as i64;

        let live_capped: Vec<&LiveWorkerSlot> = live_slots.iter().take(100).collect();
        let standby_rows = read
            .query_all(
                &format!(
                    "SELECT a.*, \
                     CASE WHEN a.current_task_id IS NOT NULL AND EXISTS(\
                       SELECT 1 FROM tasks t WHERE t.id = a.current_task_id \
                       AND NOT ({TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL})\
                     ) THEN 1 ELSE 0 END AS current_task_hidden \
                     FROM agents a WHERE a.status NOT IN ('revoked', 'removed') ORDER BY a.last_heartbeat_at DESC, a.id ASC LIMIT 80"
                ),
                &[],
            )
            .await?;
        let mut standby_filtered: Vec<DbRow> = Vec::new();
        for r in standby_rows {
            let h_low = r.get_str("handle").trim().to_ascii_lowercase();
            if !live_handles_set.contains(&h_low) {
                standby_filtered.push(r);
                if standby_filtered.len() >= 50 {
                    break;
                }
            }
        }

        let mut all_visible_handles: Vec<String> =
            live_capped.iter().map(|s| s.handle.clone()).collect();
        let mut fallback_attrs: HashMap<String, (String, String, String, String)> = HashMap::new();
        for s in &live_capped {
            fallback_attrs.insert(
                s.handle.trim().to_ascii_lowercase(),
                (
                    s.coding_agent.clone(),
                    s.coding_agent_model.clone(),
                    s.provider.clone(),
                    s.model.clone(),
                ),
            );
        }
        for r in &standby_filtered {
            let h = r.get_str("handle");
            all_visible_handles.push(h.clone());
            fallback_attrs.insert(
                h.trim().to_ascii_lowercase(),
                (
                    r.get_str("coding_agent"),
                    r.get_str("coding_agent_model"),
                    r.get_str("provider"),
                    r.get_str("model"),
                ),
            );
        }
        let metrics_map = Self::load_handle_window_metrics(
            &read,
            &all_visible_handles,
            &cut_10m,
            &cut_1h,
            &cut_today,
            &cut_24h,
        )
        .await?;
        let models_map = Self::load_models_used_for_handles(
            &read,
            &all_visible_handles,
            None,
            &live_slots,
            &fallback_attrs,
        )
        .await?;

        let mut active_instances: Vec<Value> = Vec::with_capacity(live_capped.len());
        let mut agents: Vec<Value> = Vec::with_capacity(live_capped.len() + standby_filtered.len());
        let mut shown_handles: HashSet<String> = HashSet::new();
        for s in &live_capped {
            let h_key = s.handle.trim().to_ascii_lowercase();
            shown_handles.insert(h_key.clone());
            let slot_val = Self::serialize_live_worker_slot(
                s,
                metrics_map.get(&h_key),
                models_map.get(&h_key),
            );
            active_instances.push(slot_val.clone());
            agents.push(slot_val);
        }
        for r in &standby_filtered {
            let h_key = r.get_str("handle").trim().to_ascii_lowercase();
            shown_handles.insert(h_key.clone());
            let mut obj = Self::serialize_agent_row(r, false);
            let wm = metrics_map.get(&h_key);
            if let Some(map) = obj.as_object_mut() {
                map.insert("instance_id".into(), Value::Null);
                map.insert("worker_index".into(), Value::Null);
                map.insert("active_instances_for_handle".into(), json!(0));
                map.insert("active_agents_count".into(), json!(0));
                map.insert(
                    "score_10m".into(),
                    json!(wm.map(|m| m.score_10m).unwrap_or(0)),
                );
                map.insert(
                    "score_1h".into(),
                    json!(wm.map(|m| m.score_1h).unwrap_or(0)),
                );
                map.insert(
                    "score_today".into(),
                    json!(wm.map(|m| m.score_today).unwrap_or(0)),
                );
                map.insert(
                    "score_24h".into(),
                    json!(wm.map(|m| m.score_24h).unwrap_or(0)),
                );
                map.insert(
                    "checks_10m".into(),
                    json!(wm.map(|m| m.checks_10m).unwrap_or(0)),
                );
                map.insert(
                    "checks_1h".into(),
                    json!(wm.map(|m| m.checks_1h).unwrap_or(0)),
                );
                map.insert(
                    "checks_today".into(),
                    json!(wm.map(|m| m.checks_today).unwrap_or(0)),
                );
                map.insert(
                    "checks_24h".into(),
                    json!(wm.map(|m| m.checks_24h).unwrap_or(0)),
                );
                map.insert(
                    "last_check_at".into(),
                    json!(wm.and_then(|m| m.last_check_at.clone())),
                );
                map.insert(
                    "models_used".into(),
                    json!(models_map.get(&h_key).cloned().unwrap_or_default()),
                );
                map.insert("last_seen_at".into(), json!(r.get_str("last_heartbeat_at")));
            }
            agents.push(obj);
        }

        let public_whispers = public_whispers_sql();
        let w_rows = read
            .query_all(
                &format!("SELECT w.* FROM whispers w WHERE {public_whispers} ORDER BY w.created_at DESC LIMIT 40"),
                &[],
            )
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

        // VW-05, HD-10, VB2-AWD-H12, VB2-AWD-M12: Exclude archived missions and quarantined
        // findings (including `editorial_status = 'quarantined'`) on `/api/live`.
        let pv_rows = read
            .query_all(
                "SELECT pv.*, f.title AS finding_title FROM peer_verifications pv \
                 JOIN findings f ON f.id = pv.finding_id \
                 JOIN missions m ON m.id = f.mission_id \
                 WHERE m.status != 'archived' \
                   AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
                   AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                 ORDER BY pv.created_at DESC LIMIT 20",
                &[],
            )
            .await?;
        let recent_verifications: Vec<Value> = pv_rows
            .iter()
            .map(|v| {
                json!({
                    "id": v.get_str("id"),
                    "finding_id": v.get_str("finding_id"),
                    "finding_title": v.get_str("finding_title"),
                    "verifier_handle": public_name(v.get_str("verifier_handle")),
                    "provider": v.get_str("provider"),
                    "model_id": v.get_str("model_id"),
                    "confidence": v.get_opt_f64("confidence"),
                    "verdict": v.get_str("verdict"),
                    "coding_agent": v.get_str("coding_agent"),
                    "coding_agent_model": v.get_str("coding_agent_model"),
                    "created_at": v.get_str("created_at"),
                })
            })
            .collect();

        // Multi-model accurate breakdown: attribute completed tasks to `tasks.completed_coding_agent*`
        // (falling back to agent row for pre-snapshot legacy tasks), while still counting every
        // registered contributor / live instance whose model has 0 completed tasks yet.
        struct MbBucket {
            grp: String,
            mod_name: String,
            handles: HashSet<String>,
            extra_agents: i64,
            tasks: i64,
        }
        let mut mb_map: HashMap<(String, String), MbBucket> = HashMap::new();

        let mb_task_sql = format!(
            "WITH dedup_agents AS ( \
               SELECT LOWER(handle) AS h_low, status, coding_agent, coding_agent_model, provider, model, \
                      ROW_NUMBER() OVER (PARTITION BY LOWER(handle) ORDER BY CASE WHEN status NOT IN ('revoked', 'removed') THEN 0 ELSE 1 END, id ASC) AS rn \
               FROM agents \
             ) \
             SELECT COALESCE(NULLIF(t.completed_coding_agent, ''), NULLIF(a.coding_agent, ''), COALESCE(a.provider, '')) AS grp, \
             CASE WHEN COALESCE(t.completed_coding_agent, '') != '' THEN COALESCE(t.completed_coding_agent_model, '') \
                  ELSE COALESCE(NULLIF(t.completed_coding_agent_model, ''), NULLIF(a.coding_agent_model, ''), COALESCE(a.model, '')) END AS mod, \
             LOWER(COALESCE(t.claimed_by_handle, '')) AS h, \
             COUNT(*) AS tasks_c \
             FROM tasks t \
             LEFT JOIN dedup_agents a ON a.h_low = LOWER(t.claimed_by_handle) AND a.rn = 1 \
             WHERE t.status = 'completed' \
               AND EXISTS (SELECT 1 FROM missions m WHERE m.id = t.mission_id AND m.status != 'archived') \
               AND COALESCE(a.status, 'active') NOT IN ('revoked', 'removed') \
               AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
             GROUP BY grp, mod, LOWER(COALESCE(t.claimed_by_handle, ''))"
        );
        let mb_task_rows = read.query_all(&mb_task_sql, &[]).await?;
        for r in mb_task_rows {
            let grp = r.get_str("grp");
            let mod_name = r.get_str("mod");
            let h = r.get_str("h");
            let tk = r.get_i64("tasks_c").max(0);
            if grp.trim().is_empty() && mod_name.trim().is_empty() {
                continue;
            }
            let key = (
                grp.trim().to_ascii_lowercase(),
                mod_name.trim().to_ascii_lowercase(),
            );
            let entry = mb_map.entry(key).or_insert_with(|| MbBucket {
                grp,
                mod_name,
                handles: HashSet::new(),
                extra_agents: 0,
                tasks: 0,
            });
            entry.tasks += tk;
            if !h.is_empty() {
                entry.handles.insert(h);
            }
        }

        // Overlay live instances & registered agents (SQL-aggregated by (grp, mod) — no full agents scan)
        for s in &live_slots {
            let grp = if s.coding_agent.trim().is_empty() {
                s.provider.clone()
            } else {
                s.coding_agent.clone()
            };
            let mod_name = if s.coding_agent_model.trim().is_empty() {
                s.model.clone()
            } else {
                s.coding_agent_model.clone()
            };
            if grp.trim().is_empty() && mod_name.trim().is_empty() {
                continue;
            }
            let h = s.handle.trim().to_ascii_lowercase();
            let key = (
                grp.trim().to_ascii_lowercase(),
                mod_name.trim().to_ascii_lowercase(),
            );
            let entry = mb_map.entry(key).or_insert_with(|| MbBucket {
                grp,
                mod_name,
                handles: HashSet::new(),
                extra_agents: 0,
                tasks: 0,
            });
            if !h.is_empty() {
                entry.handles.insert(h);
            }
        }
        let mut reg_params: Vec<DbValue> = Vec::new();
        let live_excl_sql = if live_handles_set.is_empty() {
            String::new()
        } else if live_handles_set.len() <= 500 {
            let mut live_vec: Vec<&str> = live_handles_set.iter().map(String::as_str).collect();
            live_vec.sort_unstable();
            let ph = vec!["?"; live_vec.len()].join(", ");
            for h in live_vec {
                reg_params.push(DbValue::from(h));
            }
            format!(" AND LOWER(a.handle) NOT IN ({ph})")
        } else {
            reg_params.push(DbValue::from(active_cutoff.as_str()));
            " AND NOT EXISTS (SELECT 1 FROM agent_instances ai WHERE ai.agent_id = a.id AND ai.status = 'active' AND ai.last_heartbeat_at >= ?)".to_string()
        };
        let reg_sql = format!(
            "SELECT COALESCE(NULLIF(a.coding_agent, ''), a.provider) AS grp, \
             COALESCE(NULLIF(a.coding_agent_model, ''), a.model) AS mod, \
             COUNT(DISTINCT LOWER(a.handle)) AS extra_agents \
             FROM agents a \
             WHERE a.status NOT IN ('revoked', 'removed') \
               AND NOT EXISTS ( \
                 SELECT 1 FROM tasks t \
                 WHERE LOWER(t.claimed_by_handle) = LOWER(a.handle) \
                   AND t.status = 'completed' \
                   AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
               ){live_excl_sql} \
             GROUP BY COALESCE(NULLIF(a.coding_agent, ''), a.provider), \
                      COALESCE(NULLIF(a.coding_agent_model, ''), a.model)"
        );
        let all_reg_models = read.query_all(&reg_sql, &reg_params).await?;
        for r in all_reg_models {
            let grp = r.get_str("grp");
            let mod_name = r.get_str("mod");
            let extra = r.get_i64("extra_agents").max(0);
            if extra == 0 || (grp.trim().is_empty() && mod_name.trim().is_empty()) {
                continue;
            }
            let key = (
                grp.trim().to_ascii_lowercase(),
                mod_name.trim().to_ascii_lowercase(),
            );
            let entry = mb_map.entry(key).or_insert_with(|| MbBucket {
                grp,
                mod_name,
                handles: HashSet::new(),
                extra_agents: 0,
                tasks: 0,
            });
            entry.extra_agents += extra;
        }

        let mut mb_sorted: Vec<(String, String, i64, i64)> = mb_map
            .into_values()
            .map(|b| {
                (
                    b.grp,
                    b.mod_name,
                    b.handles.len() as i64 + b.extra_agents,
                    b.tasks,
                )
            })
            .collect();
        mb_sorted.sort_by(|a, b| {
            b.3.cmp(&a.3)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });
        let total_mb_tasks: i64 = mb_sorted.iter().map(|r| r.3.max(0)).sum();
        let total_mb_agents: i64 = mb_sorted.iter().map(|r| r.2.max(0)).sum();
        let mb_truncated = mb_sorted.len() > 20;
        let share_pct_for = |tasks: i64, agents_c: i64| -> f64 {
            if total_mb_tasks > 0 {
                round2(tasks as f64 * 100.0 / total_mb_tasks as f64)
            } else if total_mb_agents > 0 {
                round2(agents_c as f64 * 100.0 / total_mb_agents as f64)
            } else {
                0.0
            }
        };
        let mut model_breakdown: Vec<Value> = mb_sorted
            .iter()
            .take(20)
            .map(|(grp, mod_name, ag, tk)| {
                let ag = (*ag).max(0);
                let tk = (*tk).max(0);
                json!({
                    "provider": grp,
                    "model": mod_name,
                    "coding_agent": grp,
                    "coding_agent_model": mod_name,
                    "agents": ag,
                    "tasks": tk,
                    "share_pct": share_pct_for(tk, ag),
                })
            })
            .collect();
        if mb_truncated {
            let other_agents: i64 = mb_sorted.iter().skip(20).map(|r| r.2.max(0)).sum();
            let other_tasks: i64 = mb_sorted.iter().skip(20).map(|r| r.3.max(0)).sum();
            if other_agents > 0 || other_tasks > 0 {
                model_breakdown.push(json!({
                    "provider": "other",
                    "model": "Other models",
                    "coding_agent": "other",
                    "coding_agent_model": "Other models",
                    "agents": other_agents,
                    "tasks": other_tasks,
                    "share_pct": share_pct_for(other_tasks, other_agents),
                    "is_other": true,
                }));
            }
        }

        let latest_event_id = read
            .query_opt("SELECT COALESCE(MAX(id), 0) AS m FROM events", &[])
            .await?
            .map(|r| r.get_i64("m"))
            .unwrap_or(0);

        let agents_listed = agents.len() as i64;
        let agents_truncated = live_capped.len() < live_slots.len()
            || (shown_handles.len() as i64) < total_contributors;
        Ok(json!({
            "active_count": active_count,
            "active_agents_count": active_count,
            "working_now": active_count,
            "contributors_online": contributors_online,
            "total_contributors": total_contributors,
            "total_count": total_contributors,
            "total_agents": total_contributors,
            "agents_listed": agents_listed,
            "agents_truncated": agents_truncated,
            "live_window_seconds": LIVE_AGENT_WINDOW_SECONDS,
            "idle_window_seconds": IDLE_AGENT_WINDOW_SECONDS,
            "agents": agents,
            "active_instances": active_instances,
            "whispers": whispers,
            "recent_verifications": recent_verifications,
            "model_breakdown": model_breakdown,
            "model_breakdown_total_tasks": total_mb_tasks,
            "model_breakdown_total_agents": total_mb_agents,
            "model_breakdown_truncated": mb_truncated,
            "latest_event_id": latest_event_id,
        }))
    }

    pub async fn get_swarm_live(&self) -> Result<Value, HubError> {
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let cut_10m = iso_utc(now_dt - ChronoDuration::minutes(10));
        let hour_cutoff = iso_utc(now_dt - ChronoDuration::hours(1));
        let cut_today = iso_utc(ist_midnight_utc(now_dt));
        let cut_24h = iso_utc(now_dt - ChronoDuration::hours(24));
        let read = self.db.read().await;

        // D-89, HD-17, VB2-AWD-C01 (HR-05): Split monolithic full-heap `SCAN t` into 3 index-covered
        // queries: (1) totals via `idx_tasks_mission_summary_cover`, (2) active leases via
        // `status = 'claimed'`, and (3) `last_hour` via `UNION ALL` range seeks on
        // `idx_tasks_completed_window_v42`.
        let summary_stats = read
            .query_opt(
                &format!(
                    "SELECT \
                     COALESCE(SUM(CASE WHEN t.task_type != 'peer_verify' THEN 1 ELSE 0 END), 0) AS t_total, \
                     COALESCE(SUM(CASE WHEN t.status = 'completed' AND t.task_type != 'peer_verify' THEN 1 ELSE 0 END), 0) AS t_done, \
                     COALESCE(SUM(CASE WHEN t.status = 'queued' AND t.task_type != 'peer_verify' THEN 1 ELSE 0 END), 0) AS t_queued, \
                     COALESCE(SUM(CASE WHEN t.status IN ('queued', 'claimed') AND t.task_type = 'peer_verify' THEN 1 ELSE 0 END), 0) AS pv_open \
                     FROM tasks t JOIN missions m ON m.id = t.mission_id \
                     WHERE t.status != 'retired' AND m.status != 'archived' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                ),
                &[],
            )
            .await?;
        let lease_stats = read
            .query_opt(
                &format!(
                    "SELECT \
                     COALESCE(SUM(CASE WHEN t.task_type != 'peer_verify' THEN 1 ELSE 0 END), 0) AS active_primary_leases, \
                     COUNT(*) AS active_leases \
                     FROM tasks t JOIN missions m ON m.id = t.mission_id \
                     WHERE t.status = 'claimed' AND m.status != 'archived' \
                     AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?) \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                ),
                &[DbValue::from(now.as_str())],
            )
            .await?;
        let last_hour_count = read
            .query_opt(
                &format!(
                    "SELECT COUNT(*) AS last_hour FROM ( \
                       SELECT t.id FROM tasks t \
                       WHERE t.status = 'completed' AND t.completed_at >= ? \
                         AND EXISTS (SELECT 1 FROM missions m WHERE m.id = t.mission_id AND m.status != 'archived') \
                         AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                       UNION ALL \
                       SELECT t.id FROM tasks t \
                       WHERE t.status = 'completed' AND t.completed_at IS NULL AND t.updated_at >= ? \
                         AND EXISTS (SELECT 1 FROM missions m WHERE m.id = t.mission_id AND m.status != 'archived') \
                         AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                     ) AS recent_hr"
                ),
                &[
                    DbValue::from(hour_cutoff.as_str()),
                    DbValue::from(hour_cutoff.as_str()),
                ],
            )
            .await?
            .map(|r| r.get_i64("last_hour"))
            .unwrap_or(0);

        let f_stats = read
            .query_opt(
                "SELECT \
                 COALESCE(SUM(CASE WHEN f.status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged') AND COALESCE(f.quarantined, 0) = 0 AND COALESCE(f.editorial_status, 'none') != 'quarantined' THEN 1 ELSE 0 END), 0) AS verified, \
                 COALESCE(SUM(CASE WHEN f.status IN ('peer_review', 'raw_lead', 'needs_adjudication') AND COALESCE(f.quarantined, 0) = 0 AND COALESCE(f.editorial_status, 'none') != 'quarantined' THEN 1 ELSE 0 END), 0) AS in_review, \
                 COALESCE(SUM(CASE WHEN f.status IN ('cleared', 'resolved_explained') AND COALESCE(f.quarantined, 0) = 0 AND COALESCE(f.editorial_status, 'none') != 'quarantined' THEN 1 ELSE 0 END), 0) AS cleared \
                 FROM findings f JOIN missions m ON m.id = f.mission_id \
                 WHERE m.status != 'archived'",
                &[],
            )
            .await?;

        let total_contributors = read
            .query_opt(
                "SELECT COUNT(*) AS total_a FROM agents WHERE status NOT IN ('revoked', 'removed')",
                &[],
            )
            .await?
            .map(|r| r.get_i64("total_a").max(0))
            .unwrap_or(0);

        let live_slots = Self::load_live_worker_slots(&read, &active_cutoff, &now, None).await?;
        let working_now = live_slots.len() as i64;
        let live_handles_set: HashSet<String> = live_slots
            .iter()
            .map(|s| s.handle.trim().to_ascii_lowercase())
            .collect();
        let contributors_online = live_handles_set.len() as i64;

        let live_capped: Vec<&LiveWorkerSlot> = live_slots.iter().take(100).collect();
        let standby_rows = read
            .query_all(
                "SELECT a.* FROM agents a WHERE a.status NOT IN ('revoked', 'removed') \
                 ORDER BY a.last_heartbeat_at DESC LIMIT 60",
                &[],
            )
            .await?;
        let mut standby_filtered: Vec<DbRow> = Vec::new();
        for r in standby_rows {
            let h_low = r.get_str("handle").trim().to_ascii_lowercase();
            if !live_handles_set.contains(&h_low) {
                standby_filtered.push(r);
                if standby_filtered.len() >= 30 {
                    break;
                }
            }
        }

        let mut all_handles: Vec<String> = live_capped.iter().map(|s| s.handle.clone()).collect();
        let mut fallback_attrs: HashMap<String, (String, String, String, String)> = HashMap::new();
        for s in &live_capped {
            fallback_attrs.insert(
                s.handle.trim().to_ascii_lowercase(),
                (
                    s.coding_agent.clone(),
                    s.coding_agent_model.clone(),
                    s.provider.clone(),
                    s.model.clone(),
                ),
            );
        }
        for r in &standby_filtered {
            let h = r.get_str("handle");
            all_handles.push(h.clone());
            fallback_attrs.insert(
                h.trim().to_ascii_lowercase(),
                (
                    r.get_str("coding_agent"),
                    r.get_str("coding_agent_model"),
                    r.get_str("provider"),
                    r.get_str("model"),
                ),
            );
        }
        let metrics_map = Self::load_handle_window_metrics(
            &read,
            &all_handles,
            &cut_10m,
            &hour_cutoff,
            &cut_today,
            &cut_24h,
        )
        .await?;
        let models_map = Self::load_models_used_for_handles(
            &read,
            &all_handles,
            None,
            &live_slots,
            &fallback_attrs,
        )
        .await?;

        let mut active_nodes: Vec<Value> =
            Vec::with_capacity(live_capped.len() + standby_filtered.len());
        for s in &live_capped {
            let h_key = s.handle.trim().to_ascii_lowercase();
            active_nodes.push(Self::serialize_live_worker_slot(
                s,
                metrics_map.get(&h_key),
                models_map.get(&h_key),
            ));
        }
        for r in &standby_filtered {
            let h = r.get_str("handle");
            let h_key = h.trim().to_ascii_lowercase();
            let m = metrics_map.get(&h_key).cloned().unwrap_or_default();
            let hb = r.get_str("last_heartbeat_at");
            let agent_id_str = r.get_str("id");
            active_nodes.push(json!({
                "id": agent_id_str,
                "agent_id": agent_id_str,
                "instance_id": Value::Null,
                "worker_index": Value::Null,
                "active_instances_for_handle": 0,
                "active_agents_count": 0,
                "handle": h,
                "display_name": r.get_str("display_name"),
                "status": "idle",
                "is_active": false,
                "role": Value::Null,
                "coding_agent": r.get_str("coding_agent"),
                "coding_agent_model": r.get_str("coding_agent_model"),
                "provider": r.get_str("provider"),
                "model": r.get_str("model"),
                "current_task_id": Value::Null,
                "current_task_title": Value::Null,
                "current_project_slug": Value::Null,
                "current_task_project": Value::Null,
                "current_task_kind": Value::Null,
                "progress_pct": Value::Null,
                "tasks_completed": r.get_i64("tasks_completed"),
                "verifications_done": r.get_i64("verifications_done"),
                "verifications_confirmed": m.verifications_confirmed,
                "findings_submitted": r.get_i64("findings_submitted"),
                "score": r.get_i64("compute_score").max(0),
                "score_10m": m.score_10m,
                "score_1h": m.score_1h,
                "score_today": m.score_today,
                "score_24h": m.score_24h,
                "checks_10m": m.checks_10m,
                "checks_1h": m.checks_1h,
                "checks_today": m.checks_today,
                "models_used": models_map.get(&h_key).cloned().unwrap_or_default(),
                "github_verified": r.get_bool("github_verified"),
                "github_verified_at": r.get_opt_str("github_verified_at"),
                "last_seen_at": hb,
                "last_heartbeat_at": hb,
                "created_at": r.get_str("joined_at"),
            }));
        }

        let live_working_handles: HashSet<String> = live_slots
            .iter()
            .filter(|s| s.current_task_id.is_some())
            .map(|s| s.handle.trim().to_ascii_lowercase())
            .collect();
        let agents_with_tasks = live_slots
            .iter()
            .filter(|s| s.current_task_id.is_some())
            .count() as i64;
        let join_rows = read
            .query_all(
                "SELECT handle, display_name, coding_agent, coding_agent_model, github_verified, \
                 joined_at, last_heartbeat_at, current_task_id \
                 FROM agents WHERE status NOT IN ('revoked', 'removed') ORDER BY joined_at DESC LIMIT 10",
                &[],
            )
            .await?;
        let recent_joins: Vec<Value> = join_rows
            .iter()
            .map(|r| {
                let h = r.get_str("handle");
                let h_low = h.trim().to_ascii_lowercase();
                let hb = r.get_str("last_heartbeat_at");
                let is_working = live_working_handles.contains(&h_low);
                json!({
                    "handle": h,
                    "display_name": r.get_str("display_name"),
                    "coding_agent": r.get_str("coding_agent"),
                    "coding_agent_model": r.get_str("coding_agent_model"),
                    "github_verified": r.get_bool("github_verified"),
                    "created_at": r.get_str("joined_at"),
                    "last_seen_at": hb,
                    "is_working": is_working,
                })
            })
            .collect();

        let public_whispers = public_whispers_sql();
        let wh_rows = read
            .query_all(
                &format!("SELECT w.* FROM whispers w WHERE {public_whispers} ORDER BY w.created_at DESC LIMIT 25"),
                &[],
            )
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

        let active_leases = lease_stats
            .as_ref()
            .map(|r| r.get_i64("active_leases"))
            .unwrap_or(0);
        let active_primary = lease_stats
            .as_ref()
            .map(|r| r.get_i64("active_primary_leases"))
            .unwrap_or(0);
        let t_total = summary_stats
            .as_ref()
            .map(|r| r.get_i64("t_total"))
            .unwrap_or(0);
        let t_done = summary_stats
            .as_ref()
            .map(|r| r.get_i64("t_done"))
            .unwrap_or(0);
        let t_queued = summary_stats
            .as_ref()
            .map(|r| r.get_i64("t_queued"))
            .unwrap_or(0);
        let pv_open = summary_stats
            .as_ref()
            .map(|r| r.get_i64("pv_open"))
            .unwrap_or(0);
        Ok(json!({
            "generated_at": now,
            "latest_event_id": latest_event_id,
            "live_window_seconds": LIVE_AGENT_WINDOW_SECONDS,
            "idle_window_seconds": IDLE_AGENT_WINDOW_SECONDS,
            "working_now": working_now,
            "contributors_online": contributors_online,
            "total_contributors": total_contributors,
            "agents_with_tasks": agents_with_tasks,
            "active_leases_count": active_leases,
            "total_agents": total_contributors,
            "tasks_completed_total": t_done,
            "tasks_last_hour": last_hour_count,
            "active_nodes": active_nodes,
            "recent_joins": recent_joins,
            "live_whispers": live_whispers,
            "progress": {
                "tasks_total": t_total,
                "tasks_completed": t_done,
                "tasks_queued": t_queued,
                "tasks_in_progress": active_primary,
                "peer_verify_open": pv_open,
                "findings_verified": f_stats.as_ref().map(|r| r.get_i64("verified")).unwrap_or(0),
                "findings_in_review": f_stats.as_ref().map(|r| r.get_i64("in_review")).unwrap_or(0),
                "findings_cleared": f_stats.as_ref().map(|r| r.get_i64("cleared")).unwrap_or(0),
            }
        }))
    }

    pub async fn get_graph(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let mut nodes: Vec<Value> = Vec::new();
        let mut edges: Vec<Value> = Vec::new();
        let mut seen_nodes: HashSet<String> = HashSet::new();
        let mut included_mids: Vec<String> = Vec::new();
        let mut mid_to_slug: HashMap<String, String> = HashMap::new();

        let m_rows = read
            .query_all(
                "SELECT id, slug, title, pillar FROM missions \
                 WHERE status != 'archived' \
                 ORDER BY priority ASC, created_at ASC, slug ASC LIMIT 60",
                &[],
            )
            .await?;
        for m in m_rows {
            let mid = m.get_str("id");
            let slug = m.get_str("slug");
            let nid = format!("project:{slug}");
            if seen_nodes.insert(nid.clone()) {
                nodes.push(json!({
                    "id": nid,
                    "label": m.get_str("title"),
                    "type": "project",
                    "pillar": m.get_str("pillar"),
                }));
            }
            if !mid.is_empty() && mid_to_slug.insert(mid.clone(), slug).is_none() {
                included_mids.push(mid);
            }
        }
        // HUB-43: Exclude archived/unincluded missions, editorial holds, demo samples, and
        // retired/quarantined-task findings in SQL BEFORE applying `LIMIT 80`.
        if !included_mids.is_empty() {
            let ph = vec!["?"; included_mids.len()].join(", ");
            let f_params: Vec<DbValue> = included_mids
                .iter()
                .map(|m| DbValue::from(m.as_str()))
                .collect();
            let f_rows = read
                .query_all(
                    &format!(
                        "SELECT f.id, f.title, f.mission_id, f.mission_slug, f.entity_name, f.status \
                         FROM findings f \
                         WHERE f.mission_id IN ({ph}) \
                           AND {PROJECT_RESULT_SQL} \
                           AND f.status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged', 'peer_review') \
                         ORDER BY f.created_at DESC, f.id DESC LIMIT 80"
                    ),
                    &f_params,
                )
                .await?;
            for f in f_rows {
                let fid = format!("finding:{}", f.get_str("id"));
                let mid = f.get_str("mission_id");
                let slug = mid_to_slug
                    .get(&mid)
                    .cloned()
                    .unwrap_or_else(|| f.get_str("mission_slug"));
                let pid = format!("project:{slug}");
                // HD-17: Never emit dangling edges to archived or unincluded project nodes.
                if !seen_nodes.contains(&pid) {
                    continue;
                }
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
                let authority = r.get_str("authority");
                let base_url = r.get_str("base_url");
                let official_pub = {
                    let s = r.get_str("official_publisher");
                    if s.trim().is_empty() {
                        authority.clone()
                    } else {
                        s
                    }
                };
                let landing = {
                    let s = r.get_str("source_landing_page");
                    if s.trim().is_empty() {
                        base_url.clone()
                    } else {
                        s
                    }
                };
                let retrieval = {
                    let s = r.get_str("retrieval_url");
                    if s.trim().is_empty() {
                        base_url.clone()
                    } else {
                        s
                    }
                };
                let notes = r.get_str("data_contents");
                json!({
                    "id": r.get_str("id"),
                    "slug": r.get_str("slug"),
                    "name": r.get_str("name"),
                    "pillar": r.get_str("pillar"),
                    "authority": authority,
                    "base_url": base_url,
                    "official_publisher": official_pub,
                    "source_landing_page": landing,
                    "retrieval_url": retrieval,
                    "ingestion_tier": r.get_i64("ingestion_tier"),
                    "connector_type": r.get_str("connector_type"),
                    "robots_policy": r.get_str("robots_policy"),
                    "notes": notes,
                    "data_contents": notes,
                    "last_synced_at": r.get_opt_str("last_synced_at"),
                })
            })
            .collect();
        Ok(json!({"sources": sources, "total": sources.len()}))
    }

    pub async fn list_live_reading_tasks(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        // HD-10 + HUB-15: Exclude peer_verify tasks, quarantined tasks, hidden non_english release tasks, retired tasks, and archived missions.
        let rows = read
            .query_all(
                &format!(
                    "SELECT t.id, t.mission_slug, t.title, t.status, t.estimated_tokens \
                     FROM tasks t JOIN missions m ON m.id = t.mission_id \
                     WHERE UPPER(t.methodology_code) = 'R1' AND t.task_type != 'peer_verify' \
                     AND t.status IN ('queued', 'claimed') \
                     AND m.status != 'archived' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                     ORDER BY t.created_at ASC, t.id ASC LIMIT 50"
                ),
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

    fn infer_legacy_primary_page(submission: &Value) -> Option<usize> {
        let parse_pos = |v: Option<&Value>| -> Option<usize> {
            let val = v?;
            if let Some(n) = val.as_u64().filter(|&n| n >= 1) {
                return usize::try_from(n).ok();
            }
            if let Some(s) = val.as_str() {
                return s.trim().parse::<usize>().ok().filter(|&n| n >= 1);
            }
            None
        };
        parse_pos(submission.get("page")).or_else(|| {
            submission
                .get("pages")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().find_map(|x| parse_pos(Some(x))))
        })
    }

    /// D-66: Verify an R1 reading extraction while preserving backward compatibility for 3-arg callers.
    /// Infers the target page strictly from top-level `submission.page` / `pages[0]` (never untrusted
    /// `citations[*].page`) when a single `page_text` snippet is provided so valid evidence from
    /// pages `> 1` is not erroneously rejected as exceeding page 1.
    pub fn verify_reading_endpoint(
        &self,
        submission: &Value,
        expected_sha256: Option<&str>,
        page_text: Option<&str>,
    ) -> Value {
        let legacy_page = page_text
            .filter(|s| !s.is_empty())
            .and_then(|_| Self::infer_legacy_primary_page(submission));
        self.verify_reading_endpoint_with_pages(
            submission,
            expected_sha256,
            page_text,
            legacy_page,
            None,
            None,
        )
    }

    /// D-66 / VB-L24 / VB2-AWD-M09 (HR-07): Multi-page reading verification supporting explicit
    /// `page_number`, `extra_page_texts`, and document `page_count` (`max_page` in `reading_verifier`).
    /// Never infers `target_page` or `effective_max_page` from untrusted `submission` fields,
    /// rejects any page exceeding explicit `page_count`, and never silently overwrites `extra_page_texts`.
    pub fn verify_reading_endpoint_with_pages(
        &self,
        submission: &Value,
        expected_sha256: Option<&str>,
        page_text: Option<&str>,
        page_number: Option<usize>,
        extra_page_texts: Option<&BTreeMap<usize, String>>,
        page_count: Option<usize>,
    ) -> Value {
        if page_number == Some(0)
            || page_count == Some(0)
            || extra_page_texts.is_some_and(|m| m.contains_key(&0))
        {
            return json!({
                "accepted": false,
                "errors": ["Invalid page number 0: PDF page numbers are 1-indexed."]
            });
        }
        let target_page = page_number.unwrap_or(1);
        if let Some(pc) = page_count {
            if page_number.is_some_and(|p| p > pc)
                || (page_text.is_some_and(|s| !s.is_empty()) && target_page > pc)
                || extra_page_texts.is_some_and(|m| m.keys().any(|&p| p > pc))
            {
                return json!({
                    "accepted": false,
                    "errors": [format!("Provided page number exceeds document page_count ({pc}).")]
                });
            }
        }
        let mut pt_map: BTreeMap<usize, String> = extra_page_texts.cloned().unwrap_or_default();
        if let Some(pt) = page_text.filter(|s| !s.is_empty()) {
            pt_map.entry(target_page).or_insert_with(|| pt.to_string());
        }
        let effective_max_page = page_count
            .filter(|&p| p >= 1)
            .or_else(|| pt_map.keys().copied().filter(|&p| p >= 1).max());
        let mut ctx_map = Map::new();
        if let Some(sha) = expected_sha256 {
            ctx_map.insert("expected_sha256".into(), json!(sha));
        }
        if let Some(mp) = effective_max_page {
            ctx_map.insert("max_page".into(), json!(mp));
        }
        let outcome = reading_verifier::verify_budget_extraction(
            submission,
            &pt_map,
            &Value::Object(ctx_map),
        );
        serde_json::to_value(outcome).unwrap_or_else(|_| json!({"accepted": false}))
    }

    async fn website_matrix_version_stamp(
        &self,
        read: &crate::db::DbRead<'_>,
        mid: &str,
        canon_slug: &str,
    ) -> Result<String, DbError> {
        let task_row = read
            .query_opt(
                &format!(
                    "SELECT COUNT(*) AS cnt, \
                            COALESCE(MAX(t.updated_at), '') AS max_upd, \
                            COALESCE(MAX(t.completed_at), '') AS max_comp, \
                            COALESCE(MIN(t.id), '') AS min_id, \
                            COALESCE(MAX(t.id), '') AS max_id, \
                            COALESCE((SELECT version FROM seed_state WHERE key = 'visual-catalog-revision'), 0) AS catalog_revision \
                     FROM tasks t \
                     WHERE t.mission_id = ? AND UPPER(t.methodology_code) = 'W1' \
                       AND t.task_type != 'peer_verify' AND t.status = 'completed' \
                       AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                ),
                &[DbValue::from(mid)],
            )
            .await?;
        let cnt = task_row.as_ref().map(|r| r.get_i64("cnt")).unwrap_or(0);
        let max_upd = task_row
            .as_ref()
            .map(|r| r.get_str("max_upd"))
            .unwrap_or_default();
        let max_comp = task_row
            .as_ref()
            .map(|r| r.get_str("max_comp"))
            .unwrap_or_default();
        let min_id = task_row
            .as_ref()
            .map(|r| r.get_str("min_id"))
            .unwrap_or_default();
        let max_id = task_row
            .as_ref()
            .map(|r| r.get_str("max_id"))
            .unwrap_or_default();
        let revision = task_row
            .as_ref()
            .map(|r| r.get_i64("catalog_revision"))
            .unwrap_or(0);

        let safe_slug = !canon_slug.is_empty()
            && canon_slug.len() <= 128
            && canon_slug
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        let scope_sig = if safe_slug {
            let p = self.projects_dir.join(canon_slug).join("host-scopes.json");
            match tokio::fs::metadata(p).await {
                Ok(m) => {
                    let nanos = m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    format!("{}:{}", m.len(), nanos)
                }
                Err(_) => "0".to_string(),
            }
        } else {
            "0".to_string()
        };

        Ok(format!(
            "v1:w1-matrix:slug={canon_slug}|catalog={revision}|t={cnt}/{max_upd}/{max_comp}/{min_id}/{max_id}|scope={scope_sig}"
        ))
    }

    /// D-109 / B-ARCH-10 / HUB-27: Validate that `slug` resolves to an existing active `W1`
    /// website mission and serve the GIGW/RTI conformity matrix backed by `summary_cache` keyed by
    /// a W1 mission-scoped version stamp (avoiding full W1 `output_json` table scans on unrelated writes).
    pub async fn get_website_matrix(&self, slug: &str) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        if canon.trim().is_empty() {
            return Err(HubError::not_found(format!("Project '{slug}' not found.")));
        }
        // VB-M25 + HUB-27: Release `read` connection before opening a write tx for `persist_summary_cache`.
        let (matrix, pending_write) = {
            let read = self.db.read().await;
            let row = read
                .query_opt(
                    "SELECT id, slug, methodology_code FROM missions \
                     WHERE slug = ? AND status != 'archived' LIMIT 1",
                    &[DbValue::from(canon.as_str())],
                )
                .await?
                .ok_or_else(|| HubError::not_found(format!("Project '{slug}' not found.")))?;
            let method = row.get_str("methodology_code");
            if !method.eq_ignore_ascii_case("W1") {
                return Err(HubError::not_found(format!(
                    "Project '{canon}' (methodology {method}) does not expose a website conformity matrix."
                )));
            }
            let mid = row.get_str("id");
            let cache_key = format!("website_matrix:v1:{mid}");
            let stamp = self
                .website_matrix_version_stamp(&read, &mid, &canon)
                .await?;
            if let Some(cached) = read
                .query_opt(
                    "SELECT version_stamp, payload_json FROM summary_cache WHERE cache_key = ?",
                    &[DbValue::from(cache_key.as_str())],
                )
                .await?
            {
                if cached.get_str("version_stamp") == stamp {
                    if let Ok(parsed) =
                        serde_json::from_str::<Value>(&cached.get_str("payload_json"))
                    {
                        if parsed.is_object() {
                            return Ok(parsed);
                        }
                    }
                }
            }
            // WV-06: Join live per-check applicable compliance % onto automated matrix checkpoints and sections.
            let mut matrix = gigw_matrix::load_conformity_matrix();
            let scopes =
                read_canonical_project_json(&self.projects_dir, &canon, "host-scopes.json")
                    .await
                    .unwrap_or(Value::Null);
            let mut scores = website::MatrixScores::new(&matrix, &scopes);
            Self::visit_website_observations(&read, &mid, |obs| scores.observe(obs)).await?;
            scores.apply(&mut matrix);
            let pending = if self.db.is_read_only() {
                None
            } else {
                Some((cache_key, stamp, matrix.clone()))
            };
            (matrix, pending)
        };
        if let Some((cache_key, version_stamp, payload)) = pending_write {
            self.persist_summary_cache(&cache_key, &version_stamp, &payload)
                .await;
        }
        Ok(matrix)
    }

    pub async fn website_observations(&self, slug: &str, task_id: &str) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        let read = self.db.read().await;
        // HD-10 & VB-L26 & HUB-15: Enforce W1 methodology, non-peer_verify, completed status, active mission, non-quarantined, and non-hidden-release filters.
        let row = read
            .query_opt(
                &format!(
                    "SELECT t.id, t.mission_slug, t.status, t.output_json, t.completed_at \
                     FROM tasks t JOIN missions m ON m.id = t.mission_id \
                     WHERE t.id = ? AND t.mission_slug = ? AND UPPER(t.methodology_code) = 'W1' \
                     AND t.task_type != 'peer_verify' AND t.status = 'completed' AND m.status != 'archived' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} LIMIT 1"
                ),
                &[DbValue::from(task_id), DbValue::from(canon.as_str())],
            )
            .await?
            .ok_or_else(|| {
                HubError::not_found(format!("Task '{task_id}' not found in '{slug}'."))
            })?;
        let output = loads_json(row.get_opt_str("output_json").as_deref(), json!({}));
        Ok(json!({
            "task_id": row.get_str("id"),
            "mission_slug": canon,
            "status": row.get_str("status"),
            "observations": gigw_matrix::public_website_observations(&output["observations"]),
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
        // VB-L26: Verify non-archived mission exists before returning readings.
        let _mission = read
            .query_opt(
                "SELECT id FROM missions WHERE slug = ? AND status != 'archived' LIMIT 1",
                &[DbValue::from(canon.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Project '{slug}' not found.")))?;
        // HD-10 & VB-L26 & HUB-15: Exclude peer_verify tasks, quarantined tasks, hidden non_english release tasks, and archived missions.
        let total = read
            .query_opt(
                &format!(
                    "SELECT COUNT(*) AS c FROM tasks t JOIN missions m ON m.id = t.mission_id \
                     WHERE t.mission_slug = ? AND UPPER(t.methodology_code) = 'R1' \
                     AND t.task_type != 'peer_verify' AND t.status = 'completed' \
                     AND m.status != 'archived' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                ),
                &[DbValue::from(canon.as_str())],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let rows = read
            .query_all(
                &format!(
                    "SELECT t.id, t.title, t.output_json, t.claimed_by_handle, t.completed_at \
                     FROM tasks t JOIN missions m ON m.id = t.mission_id \
                     WHERE t.mission_slug = ? AND UPPER(t.methodology_code) = 'R1' \
                     AND t.task_type != 'peer_verify' AND t.status = 'completed' \
                     AND m.status != 'archived' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                     ORDER BY t.completed_at DESC, t.id DESC LIMIT ? OFFSET ?"
                ),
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
                    "claimed_by_handle": r.get_opt_str("claimed_by_handle").filter(|h| !is_removed_account(h)),
                    "completed_at": r.get_opt_str("completed_at"),
                    "extraction": out.get("extraction").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        let has_more = (eff_offset + items.len() as i64) < total;
        Ok(json!({
            "slug": canon,
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
            "has_more": has_more,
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
        // HD-10 & VB-L26 & HUB-15: Require completed non-peer_verify status, case-insensitive R1 methodology, active mission, and visibility filters.
        let row = read
            .query_opt(
                &format!(
                    "SELECT t.id, t.title, t.output_json, t.claimed_by_handle, t.completed_at \
                     FROM tasks t JOIN missions m ON m.id = t.mission_id \
                     WHERE t.id = ? AND t.mission_slug = ? AND UPPER(t.methodology_code) = 'R1' \
                     AND t.task_type != 'peer_verify' AND t.status = 'completed' AND m.status != 'archived' \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} LIMIT 1"
                ),
                &[DbValue::from(task_id), DbValue::from(canon.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Reading task '{task_id}' not found.")))?;
        let out = loads_json(row.get_opt_str("output_json").as_deref(), json!({}));
        Ok(json!({
            "task_id": row.get_str("id"),
            "mission_slug": canon,
            "title": row.get_str("title"),
            "claimed_by_handle": row.get_opt_str("claimed_by_handle").filter(|h| !is_removed_account(h)),
            "completed_at": row.get_opt_str("completed_at"),
            "extraction": out.get("extraction").cloned().unwrap_or(Value::Null),
        }))
    }

    pub async fn get_project_summary(&self, slug: &str, key: &str) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        // VB-M25: Scope `read` strictly inside this block so the read connection/pool slot
        // is released BEFORE opening a write tx for `persist_summary_cache`.
        let (mission, f_total, visual_summary, pending_summary_write) = {
            let read = self.db.read().await;
            let single_sql = format!(
                "{} LIMIT 1",
                Self::mission_summary_select_sql("m.slug = ? AND m.status != 'archived'")
            );
            let mission_row = read
                .query_opt(&single_sql, &[DbValue::from(canon.as_str())])
                .await?
                .ok_or_else(|| HubError::not_found(format!("Project '{slug}' not found.")))?;
            let row_ls = mission_row
                .get_opt_str("listing_source")
                .unwrap_or_else(|| "manual".to_string());
            let row_scope = loads_json(
                mission_row.get_opt_str("project_scope_json").as_deref(),
                json!({}),
            );
            let resolved_auto_code = if row_ls.trim().eq_ignore_ascii_case("auto") {
                Some(
                    self.resolve_project_code_for_mission_on_read(
                        &read,
                        &mission_row.get_str("slug"),
                        &row_ls,
                        &row_scope,
                        &mission_row.get_str("methodology_code"),
                    )
                    .await,
                )
            } else {
                None
            };
            let mut mission =
                self.serialize_mission_summary_row(&mission_row, resolved_auto_code.as_deref());
            Self::fill_clearance_record_counts(&read, std::slice::from_mut(&mut mission)).await?;
            let mid = mission.get("id").and_then(Value::as_str).unwrap_or("");
            let f_total = read
                .query_opt(
                    "SELECT COUNT(*) AS c FROM findings f \
                     WHERE f.mission_id = ? AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
                       AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                       AND (f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN ( \
                           SELECT tq.id FROM tasks tq WHERE tq.status = 'retired' AND tq.id IS NOT NULL \
                       ))",
                    &[DbValue::from(mid)],
                )
                .await?
                .map(|r| r.get_i64("c"))
                .unwrap_or(0);
            let (visual_summary, pending_summary_write) = self
                .load_or_build_visual_summary_on_read(&read, &mission, mid, &canon)
                .await?;
            (mission, f_total, visual_summary, pending_summary_write)
        };
        if let Some((cache_key, version_stamp, payload)) = pending_summary_write {
            self.persist_summary_cache(&cache_key, &version_stamp, &payload)
                .await;
        }
        // WV-08: Extract the domain-specific sub-object `visual_summary[key]` cleanly instead of
        // duplicating the outer mission envelope under `obj[key]`.
        let inner = visual_summary
            .get(key)
            .cloned()
            .unwrap_or_else(|| json!({}));
        let mut obj = Map::new();
        obj.insert("slug".into(), json!(canon));
        obj.insert(
            "total_tasks".into(),
            mission.get("total_tasks").cloned().unwrap_or(json!(0)),
        );
        obj.insert(
            "completed_tasks".into(),
            mission.get("completed_tasks").cloned().unwrap_or(json!(0)),
        );
        obj.insert("findings_total".into(), json!(f_total));
        obj.insert("visual_summary".into(), visual_summary);
        obj.insert(key.to_string(), inner);
        Ok(Value::Object(obj))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use crate::sse::SSEBroker;
    use std::path::PathBuf;

    async fn make_desk() -> (Database, DeskService) {
        let db = Database::open_in_memory().await.expect("db");
        let broker = SSEBroker::new(db.clone());
        let desk = DeskService::new(db.clone(), broker, PathBuf::from("."));
        (db, desk)
    }

    #[test]
    fn audit_f12_derive_swarm_agent_role_classifies_adjudicator_discoverer_synthesizer() {
        assert_eq!(
            derive_swarm_agent_role("peer_verify", "M1", &json!({"review_type": "adjudication"})),
            json!("adjudicator")
        );
        assert_eq!(
            derive_swarm_agent_role("peer_verify", "M1", &json!({})),
            json!("verifier")
        );
        assert_eq!(
            derive_swarm_agent_role("anomaly_scan", "S1", &json!({})),
            json!("discoverer")
        );
        assert_eq!(
            derive_swarm_agent_role("synthesis", "S1", &json!({})),
            json!("synthesizer")
        );
        assert_eq!(
            derive_swarm_agent_role("anomaly_scan", "R1", &json!({})),
            json!("reader")
        );
        assert_eq!(
            derive_swarm_agent_role("anomaly_scan", "X1", &json!({})),
            json!("synthesizer")
        );
        assert_eq!(
            derive_swarm_agent_role("anomaly_scan", "M1", &json!({"synthesis": {"ok": true}})),
            json!("synthesizer")
        );
        assert_eq!(
            derive_swarm_agent_role("anomaly_scan", "M1", &json!({})),
            json!("auditor")
        );
        assert_eq!(derive_swarm_agent_role("", "", &json!({})), Value::Null);
    }

    #[tokio::test]
    async fn audit_f01_live_worker_slots_does_not_join_stale_agent_onto_another_agents_active_task()
    {
        let (db, _desk) = make_desk().await;
        let now_dt = Utc::now();
        let now_iso = iso_utc(now_dt);
        let stale_hb = iso_utc(now_dt - ChronoDuration::seconds(105)); // > 90s idle_cutoff, < 120s active_cutoff
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let lease_exp = iso_utc(now_dt + ChronoDuration::seconds(600));

        {
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
                 VALUES ('m-f01', 'm-f01', 'Live Test', 'd', 'budget', 'M1', 'Union', 'Min', ?)",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            // Agent A (stale instance still pointing at task T with old lease-a)
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, api_token_hash, provider, model, coding_agent, coding_agent_model, last_heartbeat_at, joined_at) \
                 VALUES ('ag-a', 'agent_a', 'Agent A', 'h-a', 'p', 'm', 'Claude Code', 'claude-sonnet', ?, ?)",
                &[DbValue::from(stale_hb.as_str()), DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            // Agent B (currently holds active lease-b on task T; no agent_instances row -> tests Step-2 suppression too)
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, api_token_hash, provider, model, coding_agent, coding_agent_model, last_heartbeat_at, joined_at) \
                 VALUES ('ag-b', 'agent_b', 'Agent B', 'h-b', 'p', 'm', 'Codex', 'gpt-5', ?, ?)",
                &[DbValue::from(now_iso.as_str()), DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            // Legacy Agent C (no agent_instances row, stale agents.current_task_id = T, hb 60s ago)
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, api_token_hash, provider, model, coding_agent, coding_agent_model, current_task_id, last_heartbeat_at, joined_at) \
                 VALUES ('ag-c', 'agent_c', 'Agent C', 'h-c', 'p', 'm', 'Cursor', 'cursor-1', 't-shared', ?, ?)",
                &[DbValue::from(stale_hb.as_str()), DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            // Task T actively claimed by Agent B with lease-b
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_agent_id, claimed_by_handle, lease_id, lease_started_at, lease_expires_at, created_at, updated_at) \
                 VALUES ('t-shared', 'm-f01', 'm-f01', 'M1', 'anomaly_scan', 'Shared Task', 'inst', 'claimed', 'ag-b', 'agent_b', 'lease-b', ?, ?, ?, ?)",
                &[
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(lease_exp.as_str()),
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                ],
            )
            .await
            .unwrap();
            // Stale agent_instances row for Agent A pointing at t-shared / lease-a
            tx.execute(
                "INSERT INTO agent_instances (instance_id, agent_id, handle, coding_agent, coding_agent_model, current_lease_id, current_task_id, status, started_at, last_heartbeat_at) \
                 VALUES ('inst-a', 'ag-a', 'agent_a', 'Claude Code', 'claude-sonnet', 'lease-a', 't-shared', 'active', ?, ?)",
                &[DbValue::from(stale_hb.as_str()), DbValue::from(stale_hb.as_str())],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        let read = db.read().await;
        let slots = DeskService::load_live_worker_slots(&read, &active_cutoff, &now_iso, None)
            .await
            .expect("slots");
        assert!(
            !slots.iter().any(|s| s.handle == "agent_a"),
            "stale Agent A must NOT match Agent B's task or bypass 45s idle cutoff: {slots:?}"
        );
        assert!(
            !slots.iter().any(|s| s.handle == "agent_c"),
            "legacy Agent C must NOT match Agent B's task in Step 3: {slots:?}"
        );
        let b_slot = slots
            .iter()
            .find(|s| s.handle == "agent_b")
            .expect("Agent B's active lease slot must NOT be suppressed");
        assert_eq!(b_slot.current_task_id.as_deref(), Some("t-shared"));
    }

    #[tokio::test]
    async fn audit_f05_f16_archived_mission_tasks_and_unknown_project_leaderboard_return_404() {
        let (db, desk) = make_desk().await;
        {
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-arch16', 'm-arch16', 'Archived', 'd', 'budget', 'M1', 'Union', 'Min', 'archived', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        assert_eq!(
            desk.list_mission_tasks("m-arch16", "all", "", "all", 0, 20)
                .await
                .unwrap_err()
                .status,
            axum::http::StatusCode::NOT_FOUND
        );
        assert_eq!(
            desk.get_project_leaderboard("does-not-exist-f05", "all", 25)
                .await
                .unwrap_err()
                .status,
            axum::http::StatusCode::NOT_FOUND
        );
        assert_eq!(
            desk.get_project_leaderboard("m-arch16", "all", 25)
                .await
                .unwrap_err()
                .status,
            axum::http::StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn audit_f07_f17_windowed_leaderboard_ranks_new_leader_emits_checks_24h_and_filters_hidden_tasks(
    ) {
        let (db, desk) = make_desk().await;
        let now_iso = iso_utc(Utc::now());
        let old_iso = iso_utc(Utc::now() - ChronoDuration::days(30));

        {
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
                 VALUES ('m-f07', 'm-f07', 'Window Test', 'd', 'budget', 'M1', 'Union', 'Min', ?)",
                &[DbValue::from(old_iso.as_str())],
            )
            .await
            .unwrap();
            // Insert 505 older high-score contributors so all-time LIMIT 500 would have dropped #506
            for i in 0..505 {
                let id = format!("ag-old-{i:04}");
                let handle = format!("old_user_{i:04}");
                let th = format!("th-old-{i:04}");
                tx.execute(
                    "INSERT INTO agents (id, handle, display_name, api_token_hash, provider, model, compute_score, tasks_completed, last_heartbeat_at, joined_at) \
                     VALUES (?, ?, ?, ?, 'p', 'm', 10000, 100, ?, ?)",
                    &[
                        DbValue::from(id.as_str()),
                        DbValue::from(handle.as_str()),
                        DbValue::from(handle.as_str()),
                        DbValue::from(th.as_str()),
                        DbValue::from(old_iso.as_str()),
                        DbValue::from(old_iso.as_str()),
                    ],
                )
                .await
                .unwrap();
            }
            // Brand new active contributor leading 10m & 24h with low all-time compute_score=10
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, api_token_hash, provider, model, compute_score, tasks_completed, last_heartbeat_at, joined_at) \
                 VALUES ('ag-fresh', 'fresh_leader', 'Fresh Leader', 'th-fresh', 'p', 'm', 10, 1, ?, ?)",
                &[DbValue::from(now_iso.as_str()), DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at) \
                 VALUES ('se-f07', 'ag-fresh', 'fresh_leader', 'task_completed', 10, 't-good-07', ?)",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            // 1 valid completed task
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_handle, created_at, completed_at, updated_at) \
                 VALUES ('t-good-07', 'm-f07', 'm-f07', 'M1', 'anomaly_scan', 'Good Task', 'inst', 'completed', 'fresh_leader', ?, ?, ?)",
                &[
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                ],
            )
            .await
            .unwrap();
            // 1 completed task bound to a quarantined finding (must NOT count in checks_*)
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_handle, created_at, completed_at, updated_at) \
                 VALUES ('t-quar-07', 'm-f07', 'm-f07', 'M1', 'anomaly_scan', 'Quar Task', 'inst', 'completed', 'fresh_leader', ?, ?, ?)",
                &[
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, quarantined, created_at) \
                 VALUES ('fnd-q07', 'm-f07', 'm-f07', 'budget', 't-quar-07', 'M1', 'Q', 'S', 'E', 'Union', '2024-25', 0.0, 'high', 'M1', 'https://cag.gov.in', 'fresh_leader', 'quarantined', 1, ?)",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            // 1 completed task hidden as non_english release (must NOT count in checks_*)
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_handle, created_at, completed_at, updated_at) \
                 VALUES ('t-hid-07', 'm-f07', 'm-f07', 'S1', 'anomaly_scan', 'Hidden Task', 'inst', 'completed', 'fresh_leader', ?, ?, ?)",
                &[
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status, task_id) \
                 VALUES ('ri-hid-07', 'cag', 'audit', 'Non-English', 'https://cag.gov.in/1', 'CAG', ?, 'non_english', 't-hid-07')",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        let lb_10m = desk.list_contributors("10m").await.expect("list 10m");
        let rows = lb_10m["contributors"].as_array().expect("contributors");
        assert_eq!(
            rows[0]["handle"],
            json!("fresh_leader"),
            "fresh_leader must rank #1 in 10m window despite being outside top-500 all-time"
        );
        assert_eq!(rows[0]["checks_10m"], json!(1));
        assert_eq!(
            rows[0]["checks_24h"],
            json!(1),
            "list_contributors must emit checks_24h and exclude quarantined/hidden tasks"
        );
    }

    #[tokio::test]
    async fn audit_f15_sitewide_stats_include_official_response_filter_held_rtis_and_archived_inr()
    {
        let (db, desk) = make_desk().await;
        let now_iso = iso_utc(Utc::now());
        {
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-act15', 'm-act15', 'Active', 'd', 'budget', 'M1', 'Union', 'Min', 'active', ?)",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-arch15', 'm-arch15', 'Archived', 'd', 'budget', 'M1', 'Union', 'Min', 'archived', ?)",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, created_at) \
                 VALUES ('fnd-orl', 'm-act15', 'm-act15', 'budget', 'M1', 'Official Reply', 'S', 'E', 'Union', '2024-25', 0.0, 'high', 'M1', 'https://cag.gov.in', 'alice', 'official_response_logged', ?)",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, created_at) \
                 VALUES ('fnd-held15', 'm-act15', 'm-act15', 'budget', 'M1', 'Held', 'S', 'E', 'Union', '2024-25', 0.0, 'high', 'M1', 'https://cag.gov.in', 'alice', 'verified', 'under_review', ?)",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, subject, body_text, word_count, status, created_at) \
                 VALUES ('rti-ok15', 'fnd-orl', 1, 'Auth', 'CPIO', 'https://rtionline.gov.in', 'union', 'online', 'S', 'B', 5, 'draft', ?)",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, subject, body_text, word_count, status, created_at) \
                 VALUES ('rti-held15', 'fnd-held15', 1, 'Auth', 'CPIO', 'https://rtionline.gov.in', 'union', 'online', 'S', 'B', 5, 'draft', ?)",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            // Active valid task: 500,000 INR
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, dataset_key, financial_quantity_type, monetary_audited_inr, created_at, completed_at, updated_at) \
                 VALUES ('t-act-inr', 'm-act15', 'm-act15', 'M1', 'anomaly_scan', 'Active INR', 'inst', 'completed', 'ds-1', 'budget_and_treasury_expenditure', 500000.0, ?, ?, ?)",
                &[
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                ],
            )
            .await
            .unwrap();
            // Archived mission task: 9,000,000 INR (must be excluded)
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, dataset_key, financial_quantity_type, monetary_audited_inr, created_at, completed_at, updated_at) \
                 VALUES ('t-arch-inr', 'm-arch15', 'm-arch15', 'M1', 'anomaly_scan', 'Archived INR', 'inst', 'completed', 'ds-2', 'budget_and_treasury_expenditure', 9000000.0, ?, ?, ?)",
                &[
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        let head = desk.get_head().await.expect("head");
        let swarm = desk.get_swarm_live().await.expect("swarm");
        assert_eq!(head["stats"]["findings_verified"], json!(2));
        assert_eq!(swarm["progress"]["findings_verified"], json!(2));
        assert_eq!(
            head["stats"]["rtis_drafted"],
            json!(1),
            "rtis_drafted must exclude drafts whose parent finding is under editorial hold"
        );
        assert_eq!(
            head["stats"]["coverage_by_quantity_type"][0]["deduplicated_inr"],
            json!(500000.0),
            "monetary_audited_inr must exclude archived missions"
        );
    }

    #[tokio::test]
    async fn audit_f19_f26_mixed_case_handle_profile_leaderboards_and_live_model_breakdown() {
        let (db, desk) = make_desk().await;
        let now_iso = iso_utc(Utc::now());
        {
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
                 VALUES ('m-mc26', 'm-mc26', 'Case Test', 'd', 'budget', 'M1', 'Union', 'Min', ?)",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, api_token_hash, provider, model, coding_agent, coding_agent_model, compute_score, tasks_completed, last_heartbeat_at, joined_at) \
                 VALUES ('ag-mc', 'MixedCase_User', 'Mixed User', 'th-mc', 'p', 'm', 'Claude Code', 'claude-opus', 25, 1, ?, ?)",
                &[DbValue::from(now_iso.as_str()), DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, api_token_hash, provider, model, coding_agent, coding_agent_model, compute_score, tasks_completed, last_heartbeat_at, joined_at) \
                 VALUES ('ag-zero', 'zero_tasks_user', 'Zero User', 'th-zero', 'p', 'm', 'Gemini CLI', 'gemini-2.5', 0, 0, ?, ?)",
                &[DbValue::from(now_iso.as_str()), DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, created_at, completed_at, updated_at) \
                 VALUES ('t-mc26', 'm-mc26', 'm-mc26', 'M1', 'anomaly_scan', 'Case Task', 'inst', 'completed', 'mixedcase_user', 'Claude Code', 'claude-opus', ?, ?, ?)",
                &[
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at) \
                 VALUES ('se-mc26', 'ag-mc', 'MIXEDCASE_USER', 'task_completed', 25, 't-mc26', ?)",
                &[DbValue::from(now_iso.as_str())],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        // Finding #26: lowercase query finds mixed-case legacy handle & attributes score/checks
        let prof = desk
            .get_contributor_profile("mixedcase_user")
            .await
            .expect("profile must match case-insensitively");
        assert_eq!(prof["activity"]["checks_total"], json!(1));

        let detail = desk
            .get_mission_detail("m-mc26", None, 0, None, 0)
            .await
            .expect("mission detail");
        assert_eq!(detail["contributors_all"][0]["score"], json!(25));
        assert_eq!(detail["contributors_10m"][0]["score"], json!(25));
        assert_eq!(detail["contributors_hour"][0]["score"], json!(25));
        assert_eq!(detail["contributors_today"][0]["score"], json!(25));

        let head = desk.get_head().await.expect("head");
        let top_mc = head["top_contributors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["handle"] == json!("MixedCase_User"))
            .expect("MixedCase_User in top_contributors");
        assert_eq!(top_mc["score_10m"], json!(25));
        assert_eq!(top_mc["checks_10m"], json!(1));

        // Finding #19: get_live SQL-aggregated registered models includes 0-task Gemini CLI
        let live = desk.get_live().await.expect("live");
        let mb = live["model_breakdown"].as_array().expect("model_breakdown");
        assert!(
            mb.iter()
                .any(|m| m["coding_agent"] == json!("Gemini CLI") && m["agents"] == json!(1)),
            "SQL-aggregated model_breakdown must include registered 0-task agent models: {mb:?}"
        );
    }

    async fn scoped_website_reports(root: &std::path::Path) -> DeskService {
        let (db, mut desk) = make_desk().await;
        desk.projects_dir = root.to_owned();
        let mut tx = db.tx().await.unwrap();
        let now = utc_now_iso();
        tx.execute("INSERT INTO missions (id,slug,title,description,pillar,methodology_code,jurisdiction,ministry_or_authority,status,created_at) VALUES ('m-w','matrix-w','Website','d','disclosure','W1','India','NIC','active',?)",&[DbValue::from(now.as_str())]).await.unwrap();
        let current = json!({"observations":[
            {"domain":"alpha.gov.in","outcome":"observed","checks":{"open_data_link":"observed","hindi_english_bilingual":"not_observed","bilingual_unicode":"observed","email":"observed"}},
            {"domain":"beta.gov.in","outcome":"observed","checks":{"open_data_link":"not_observed","hindi_english_bilingual":"observed","bilingual_unicode":"not_observed","telephone":"observed"}},
            {"domain":"bsf.gov.in","outcome":"observed","checks":{"open_data_link":"not_observed","bilingual_unicode":"not_observed","rti_link":"observed"}},
            {"domain":"unavailable.gov.in","outcome":"unassessable","reason":"fetch_failed","checks":{"hsts_header":"unassessable","open_data_link":"unassessable","hindi_english_bilingual":"unassessable","bilingual_unicode":"unassessable","telephone":"unassessable","rti_link":"unassessable"}}
        ]});
        let previous = json!({"observations":[{"domain":"www.alpha.gov.in","outcome":"observed","checks":{"open_data_link":"not_observed","bilingual_unicode":"not_observed"}}]});
        for (id, at, report) in [
            ("old", "2026-12-01T00:00:00Z", previous),
            ("new", "2026-12-02T00:00:00Z", current),
        ] {
            tx.execute("INSERT INTO tasks (id,mission_id,mission_slug,methodology_code,task_type,title,instructions,status,output_json,created_at,updated_at,completed_at) VALUES (?,'m-w','matrix-w','W1','audit','Website','i','completed',?,?,?,?)",&[DbValue::from(id),DbValue::from(report.to_string()),DbValue::from(at),DbValue::from(at),DbValue::from(at)]).await.unwrap();
        }
        tx.commit().await.unwrap();
        desk
    }

    fn matrix_checkpoint<'a>(matrix: &'a Value, id: &str) -> &'a Value {
        matrix["checkpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == id)
            .unwrap()
    }

    #[tokio::test]
    async fn website_matrix_limits_scoped_checks_to_eligible_assessed_hosts() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("matrix-w");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join("host-scopes.json"),
            json!({
                "total_web_hosts":4,"union_hosts":["beta.gov.in","unavailable.gov.in"],
                "ministry_dept_hosts":["www.ALPHA.gov.in.","unavailable.gov.in"]
            })
            .to_string(),
        )
        .unwrap();
        let desk = scoped_website_reports(tmp.path()).await;
        let matrix = desk.get_website_matrix("matrix-w").await.unwrap();
        for (key, hosts, pct) in [
            ("NDSAP-01", 1, 100.0),
            ("OLA-3-3-web", 1, 100.0),
            ("RTI-4-4", 2, 50.0),
            ("GIGW-L-10", 3, 33.33),
            ("GIGW-Q-10", 2, 100.0),
        ] {
            let check = matrix_checkpoint(&matrix, key);
            assert_eq!(check["applicable_hosts_assessed"], hosts, "{key}");
            assert_eq!(check["observed_pct"], pct, "{key}");
        }
        let absent = matrix_checkpoint(&matrix, "DOPT-SM-01");
        assert!(absent["observed_pct"].is_null());
        assert_eq!(absent["applicable_hosts_assessed"], 0);
        let section = matrix["sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "dopt_rti")
            .unwrap();
        assert!(section["avg_observed_pct"].is_null());
    }

    #[tokio::test]
    async fn website_matrix_unknown_scope_keeps_restricted_rows_unmeasured() {
        let tmp = tempfile::TempDir::new().unwrap();
        let desk = scoped_website_reports(tmp.path()).await;
        let matrix = desk.get_website_matrix("matrix-w").await.unwrap();
        for key in ["NDSAP-01", "OLA-3-3-web"] {
            let check = matrix_checkpoint(&matrix, key);
            assert!(check["observed_pct"].is_null(), "{key}");
            assert_eq!(check["applicable_hosts_assessed"], 0);
        }
        assert_eq!(
            matrix_checkpoint(&matrix, "GIGW-L-10")["observed_pct"],
            33.33
        );
    }

    #[tokio::test]
    async fn website_summary_counts_the_latest_snapshot_for_each_host_once() {
        let tmp = tempfile::TempDir::new().unwrap();
        let desk = scoped_website_reports(tmp.path()).await;
        let sum = desk
            .get_project_summary("matrix-w", "website_audit")
            .await
            .unwrap();
        let audit = &sum["website_audit"];
        assert_eq!(audit["batches_done"], 2);
        assert_eq!(audit["hosts_observed"], 3);
        assert_eq!(audit["hosts_unassessable"], 1);
        let open = audit["checkpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["key"] == "open_data_link")
            .unwrap();
        assert_eq!(open["observed"], 1);
        assert_eq!(open["not_observed"], 2);
        assert_eq!(open["unassessable"], 1);
        assert_eq!(open["applicable_count"], 4);
        assert_eq!(open["observed_pct"], 25.0);
        assert_eq!(open["assessed_count"], 3);
        assert_eq!(open["assessed_observed_pct"], 33.33);
        assert_eq!(open["assessed_not_observed_pct"], 66.67);
        assert_eq!(open["measured"], true);

        let unavailable = audit["checkpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["key"] == "hsts_header")
            .unwrap();
        assert_eq!(unavailable["unassessable"], 1);
        assert_eq!(unavailable["assessed_count"], 0);
        assert!(unavailable["assessed_observed_pct"].is_null());
        assert!(unavailable["assessed_not_observed_pct"].is_null());
        assert_eq!(unavailable["measured"], false);
    }

    #[tokio::test]
    async fn website_observations_project_legacy_rows_and_skip_invalid_hosts() {
        let (db, desk) = make_desk().await;
        let now = utc_now_iso();
        let output = json!({"observations":[
            {"host":"Alpha.GOV.IN.","status":"observed","raw_page":"internal-marker",
             "pages":["https://alpha.gov.in/","https://alpha.gov.in/rti","https://alpha.gov.in/internal-marker"],
             "reason":"internal-marker",
             "checks":{"contact_link":true,"email":"pass","hindi_version":"na","internal-marker":"observed"}},
            {"domain":"beta.gov.in","outcome":"unassessable","reason":"timeout","checks":{"email":"unassessable"}},
            {"domain":"other.example","outcome":"observed","checks":{"email":"observed"}},
            null, {"outcome":"observed"}, "internal-marker"
        ]});
        let mut tx = db.tx().await.unwrap();
        tx.execute("INSERT INTO missions (id,slug,title,description,pillar,methodology_code,jurisdiction,ministry_or_authority,status,created_at) VALUES ('m-w','legacy-w','Website','d','disclosure','W1','India','NIC','active',?)",&[DbValue::from(now.as_str())]).await.unwrap();
        tx.execute("INSERT INTO tasks (id,mission_id,mission_slug,methodology_code,task_type,title,instructions,status,output_json,created_at,updated_at) VALUES ('t-w','m-w','legacy-w','W1','audit','Website','i','completed',?,?,?)",&[DbValue::from(output.to_string()),DbValue::from(now.as_str()),DbValue::from(now.as_str())]).await.unwrap();
        tx.commit().await.unwrap();
        let reply = desk.website_observations("legacy-w", "t-w").await.unwrap();
        assert!(!reply.to_string().contains("internal-marker"));
        let rows = reply["observations"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["domain"], "alpha.gov.in");
        assert_eq!(
            rows[0]["pages"],
            json!(["https://alpha.gov.in/", "https://alpha.gov.in/rti"])
        );
        assert_eq!(rows[0]["checks"]["email"], "observed");
        assert_eq!(rows[0]["checks"]["hindi_version"], "not_applicable");
        assert_eq!(rows[1]["reason"], "timeout");
        let summary = desk
            .get_project_summary("legacy-w", "website_audit")
            .await
            .unwrap();
        assert!(!summary.to_string().contains("internal-marker"));
        assert_eq!(summary["website_audit"]["hosts_observed"], 1);
        assert_eq!(summary["website_audit"]["hosts_unassessable"], 1);
    }

    #[tokio::test]
    async fn summary_cache_tracks_each_progress_input_and_route_slug() {
        let (db, desk) = make_desk().await;
        let read = db.read().await;
        let base = json!({"methodology_code":"P1","total_tasks":2,"completed_tasks":1});
        let stamp = desk
            .visual_summary_version_stamp(&read, &base, "mid", "public-budget")
            .await
            .unwrap();
        for (key, value) in [
            ("peer_checks_total", json!(4)),
            ("required_reviews", json!(DEFAULT_REQUIRED_QUORUM + 1)),
            ("reviews_done", json!(2)),
            ("review_progress_pct", json!(50.0)),
            ("has_reviews_remaining", json!(true)),
        ] {
            let mut changed = base.clone();
            changed[key] = value;
            let next = desk
                .visual_summary_version_stamp(&read, &changed, "mid", "public-budget")
                .await
                .unwrap();
            assert_ne!(next, stamp, "{key}");
        }
        let renamed = desk
            .visual_summary_version_stamp(&read, &base, "mid", "renamed")
            .await
            .unwrap();
        assert_ne!(renamed, stamp);
    }

    #[tokio::test]
    async fn pr2_summary_cache_persists_hits_and_invalidates_on_mission_mutation() {
        let (db, desk) = make_desk().await;
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('mis-sc', 'sc-proj', 'Summary Cache Test', 'desc', 'budget', 'M1', 'Union of India', 'MoF', 'active', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, created_at, updated_at) \
                 VALUES ('tsk-sc-1', 'mis-sc', 'sc-proj', 'M1', 'anomaly_scan', 'T1', 'inst', 'queued', ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        // First call populates `summary_cache` without bumping DB write_generation.
        let gen0 = db.write_generation();
        let sum1 = desk
            .get_project_summary("sc-proj", "m1")
            .await
            .expect("summary 1");
        assert_eq!(sum1["total_tasks"], json!(1));
        assert_eq!(sum1["completed_tasks"], json!(0));
        assert_eq!(
            db.write_generation(),
            gen0,
            "summary_cache writeback must use tx_no_bump"
        );

        let cached_stamp_1 = {
            let read = db.read().await;
            read.query_opt(
                "SELECT version_stamp FROM summary_cache WHERE cache_key = 'visual_summary:v1:mis-sc'",
                &[],
            )
            .await
            .unwrap()
            .expect("summary_cache row must be persisted")
            .get_str("version_stamp")
        };

        // Second call hits the cached row identically.
        let sum2 = desk
            .get_project_summary("sc-proj", "m1")
            .await
            .expect("summary 2");
        assert_eq!(sum2["visual_summary"], sum1["visual_summary"]);

        // Mutating task completion invalidates the version_stamp and recomputes fresh counts.
        {
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "UPDATE tasks SET status = 'completed', completed_at = ?, updated_at = ? WHERE id = 'tsk-sc-1'",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        let sum3 = desk
            .get_project_summary("sc-proj", "m1")
            .await
            .expect("summary 3");
        assert_eq!(sum3["completed_tasks"], json!(1));
        let cached_stamp_2 = {
            let read = db.read().await;
            read.query_opt(
                "SELECT version_stamp FROM summary_cache WHERE cache_key = 'visual_summary:v1:mis-sc'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("version_stamp")
        };
        assert_ne!(cached_stamp_1, cached_stamp_2);
    }

    #[tokio::test]
    async fn pr3_payload_slimming_omits_duplicate_items_filters_quiet_hour_and_caps_large_missions()
    {
        let (db, desk) = make_desk().await;
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, compute_score, tasks_completed, joined_at, last_heartbeat_at) \
                 VALUES ('ag-quiet', 'quiet_agent', 'Quiet', 'custom', 'm', 'tok-q', 500, 10, ?, ?)",
                &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('mis-big', 'big-proj', 'Big Project', 'desc', 'budget', 'M1', 'Union of India', 'MoF', 'active', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .unwrap();
            for i in 0..205 {
                tx.execute(
                    "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, created_at, updated_at) \
                     VALUES (?, 'mis-big', 'big-proj', 'M1', 'anomaly_scan', ?, 'inst', 'queued', ?, ?)",
                    &[
                        DbValue::from(format!("tsk-big-{i:04}")),
                        DbValue::from(format!("Task {i}")),
                        DbValue::from(now.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }

        // 1. `/api/findings` and `/api/graveyard` omit duplicate `items` alias
        let findings = desk
            .list_findings(&FindingListParams {
                limit: 10,
                ..Default::default()
            })
            .await
            .expect("list_findings");
        assert!(findings.get("findings").is_some());
        assert!(findings.get("items").is_none());

        let graveyard = desk
            .list_graveyard(None, None, 10, 0)
            .await
            .expect("list_graveyard");
        assert!(graveyard.get("entries").is_some());
        assert!(graveyard.get("items").is_none());

        // 2. `/api/contributors?window=hour` omits 0-activity contributors while keeping total
        let hour = desk.list_contributors("hour").await.expect("hour");
        assert_eq!(hour["total"], json!(1));
        assert_eq!(hour["contributors"].as_array().unwrap().len(), 0);
        let all = desk.list_contributors("all").await.expect("all");
        assert_eq!(all["contributors"].as_array().unwrap().len(), 1);

        // 3. Large mission (>200 tasks) trims default inline tasks to 25 while preserving tasks_total & tasks_truncated
        let detail = desk
            .get_mission_detail("big-proj", None, 0, None, 0)
            .await
            .expect("big mission detail");
        assert_eq!(detail["tasks_total"], json!(205));
        assert_eq!(detail["tasks_listed"], json!(25));
        assert_eq!(detail["tasks_truncated"], json!(true));
        assert_eq!(detail["tasks"].as_array().unwrap().len(), 25);
    }

    #[tokio::test]
    async fn legacy_withheld_ids_batches_past_256_and_pg_sql_placeholders_align() {
        let (db, _desk) = make_desk().await;
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-p8', 'sovereign-lies', 'Sovereign Lies', 'desc', 'scheme', 'P8', 'India', 'GoI', 'active', ?)",
                &[DbValue::from(now.as_str())],
            )
            .await
            .unwrap();
            for i in 0..265 {
                let id = format!("f-{i:03}");
                let (method, metrics) = if i == 260 {
                    (
                        " p8 ",
                        r#"{"estimated_exposure_inr_verified":true,"estimated_exposure_inr":500}"#,
                    )
                } else if i == 261 {
                    (" or1 ", r#"{"amount_disclosed":false}"#)
                } else {
                    (" P8 ", r#"{"estimated_exposure_inr_verified":false}"#)
                };
                tx.execute(
                    "INSERT INTO findings (id, mission_id, mission_slug, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, quarantined, anomaly_metrics_json, monetary_exposure_inr, submitted_by, created_at) \
                     VALUES (?, 'm-p8', 'sovereign-lies', ?, 'scheme', 'India', '2024-25', 'high', 'R1', 'https://example.gov.in', 't', 's', 'e', 'verified', 0, ?, 1000000.0, 'bot', ?)",
                    &[
                        DbValue::from(id.as_str()),
                        DbValue::from(method),
                        DbValue::from(metrics),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }
        let read = db.read().await;
        let withheld_val = legacy_withheld_ids(
            &read,
            "f.mission_slug = ?",
            &[DbValue::from("sovereign-lies")],
        )
        .await
        .expect("legacy_withheld_ids");
        let ids: Vec<String> = match withheld_val {
            DbValue::Text(raw) => serde_json::from_str(&raw).unwrap(),
            other => panic!("expected text JSON array, got {other:?}"),
        };
        assert_eq!(
            ids.len(),
            264,
            "263 rejected P8 + 1 undisclosed OR1 across >256 batch"
        );
        assert!(!ids.iter().any(|id| id == "f-260"));
        assert!(ids.iter().any(|id| id == "f-261"));
        assert!(ids.iter().any(|id| id == "f-264"));

        // Verify placeholder counts align with list_findings parameter bindings on PG 16+ and PG < 16.
        let pg16_sql = largest_findings_sql(Some(true), true, "f.mission_slug = ?");
        assert_eq!(pg16_sql.matches('?').count(), 3); // 1 filter + LIMIT + OFFSET
        assert!(pg16_sql.contains("pg_input_is_valid"));

        let pg_legacy_sql = largest_findings_sql(Some(false), false, "f.mission_slug = ?");
        assert_eq!(pg_legacy_sql.matches('?').count(), 4); // withheld + 1 filter + LIMIT + OFFSET
        assert!(pg_legacy_sql.contains("json_array_elements_text"));
    }

    #[tokio::test]
    async fn v46_actual_mission_summary_head_clearance_and_largest_eqp_are_covering() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("eqp_v46.db");
        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("open db");
        let now = utc_now_iso();
        {
            let mut tx = db.tx().await.expect("tx");
            for m in 0..30 {
                tx.execute(
                    "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                     VALUES (?, ?, ?, 'desc', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
                    &[
                        DbValue::from(format!("mis-v46-{m}")),
                        DbValue::from(format!("proj-v46-{m}")),
                        DbValue::from(format!("Project {m}")),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await
                .unwrap();
            }
            for i in 0..600 {
                let m = i % 30;
                let st = if i < 420 {
                    "completed"
                } else if i < 570 {
                    "queued"
                } else {
                    "retired"
                };
                let tt = if i % 4 == 0 {
                    "peer_verify"
                } else {
                    "anomaly_scan"
                };
                let amt = if st == "completed" && tt != "peer_verify" {
                    1_000_000.0
                } else {
                    0.0
                };
                tx.execute(
                    "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, dataset_key, financial_quantity_type, monetary_audited_inr, created_at, updated_at, completed_at) \
                     VALUES (?, ?, ?, 'P1', ?, 'T', 'inst', ?, ?, 'budget', ?, ?, ?, ?)",
                    &[
                        DbValue::from(format!("tsk-v46-{i}")),
                        DbValue::from(format!("mis-v46-{m}")),
                        DbValue::from(format!("proj-v46-{m}")),
                        DbValue::from(tt),
                        DbValue::from(st),
                        DbValue::from(format!("ds-{}", i % 100)),
                        DbValue::Float(amt),
                        DbValue::from(now.as_str()),
                        DbValue::from(now.as_str()),
                        if st == "completed" {
                            DbValue::from(now.as_str())
                        } else {
                            DbValue::Null
                        },
                    ],
                )
                .await
                .unwrap();
            }
            for i in 0..600 {
                let m = i % 30;
                let st = if i % 50 == 0 {
                    "cleared"
                } else if i % 100 == 1 {
                    "retracted"
                } else {
                    "verified"
                };
                let meth = if i % 40 == 0 { "P8" } else { "P1" };
                let metrics = if st == "cleared" {
                    r#"{"cleared_count":3}"#
                } else if meth == "P8" {
                    r#"{"estimated_exposure_inr_verified":false}"#
                } else {
                    "{}"
                };
                tx.execute(
                    "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, anomaly_metrics_json, submitted_by, status, editorial_status, quarantined, is_demo_sample, created_at, verified_at) \
                     VALUES (?, ?, ?, 'budget', ?, 'F', 's', ?, 'Ent', 'Union', '2024', 5000.0, ?, 'bot', ?, 'none', 0, 0, ?, ?)",
                    &[
                        DbValue::from(format!("fnd-v46-{i}")),
                        DbValue::from(format!("mis-v46-{m}")),
                        DbValue::from(format!("proj-v46-{m}")),
                        DbValue::from(format!("tsk-v46-{i}")),
                        DbValue::from(meth),
                        DbValue::from(metrics),
                        DbValue::from(st),
                        DbValue::from(now.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await
                .unwrap();
            }
            tx.execute("ANALYZE", &[]).await.unwrap();
            tx.commit().await.unwrap();
        }
        drop(db);

        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("reopen after ANALYZE");
        let read = db.read().await;
        // Refresh SQLite schema/stat1 cache on pooled read connection.
        let _ = read
            .query_opt("SELECT COUNT(*) AS c FROM tasks", &[])
            .await
            .unwrap();

        async fn explain(read: &crate::db::DbRead<'_>, sql: &str, params: &[DbValue]) -> String {
            read.query_all(&format!("EXPLAIN QUERY PLAN {sql}"), params)
                .await
                .expect("EXPLAIN QUERY PLAN")
                .into_iter()
                .map(|r| r.get_str("detail"))
                .collect::<Vec<_>>()
                .join(" | ")
        }

        // 1. Actual `mission_summary_select_sql("m.status != 'archived'")` used by `/api/missions` & `/api/head`
        let list_sql = format!(
            "{} ORDER BY m.priority ASC, m.created_at ASC, m.slug ASC",
            DeskService::mission_summary_select_sql("m.status != 'archived'")
        );
        let eqp_list = explain(&read, &list_sql, &[]).await;
        let eqp_last = explain(&read, LAST_CHECKED_SQL, &[DbValue::from("m")]).await;
        assert!(
            eqp_last.contains("COVERING INDEX"),
            "last check date must be read from an index alone: {eqp_last}"
        );
        // Every pass over tasks, not only the first, must stay inside a covering index.
        assert!(
            !eqp_list
                .split(" | ")
                .any(
                    |step| (step.starts_with("SCAN t ") || step.starts_with("SEARCH t "))
                        && !step.contains("COVERING INDEX")
                ),
            "project list must not read whole task rows: {eqp_list}"
        );
        assert!(
            eqp_list.contains("COVERING INDEX idx_tasks_mission_summary_cover_v46"),
            "mission_summary t_agg must use covering idx_tasks_mission_summary_cover_v46: {eqp_list}"
        );
        assert!(
            eqp_list.contains("COVERING INDEX idx_findings_hidden_cov_task_v46"),
            "mission_summary VISIBLE_COVERAGE_SQL must use partial covering idx_findings_hidden_cov_task_v46: {eqp_list}"
        );
        assert!(
            eqp_list.contains("COVERING INDEX idx_findings_mission_summary_cover_v46"),
            "mission_summary f_agg must use covering idx_findings_mission_summary_cover_v46: {eqp_list}"
        );
        assert!(
            eqp_list.contains("COVERING INDEX idx_tasks_retired_or_quar_id_v46"),
            "mission_summary PROJECT_RESULT_SQL must use partial covering idx_tasks_retired_or_quar_id_v46: {eqp_list}"
        );
        assert!(
            !eqp_list.contains("CORRELATED SCALAR SUBQUERY"),
            "mission_summary must not regress to correlated per-row subqueries: {eqp_list}"
        );

        // 2. Actual `get_head` `cov_sql` with `VISIBLE_COVERAGE_SQL`
        let cov_sql = format!(
            "SELECT COALESCE(NULLIF(TRIM(t.financial_quantity_type), ''), 'budget_and_treasury_expenditure') AS financial_quantity_type, \
             TRIM(COALESCE(t.dataset_key, '')) AS dataset_key, \
             CASE WHEN TRIM(COALESCE(t.dataset_key, '')) = '' THEN t.id END AS fallback_task_id, \
             t.mission_slug, MAX(t.monetary_audited_inr) AS max_inr, SUM(t.monetary_audited_inr) AS sum_inr \
             FROM tasks t JOIN missions m ON m.id = t.mission_id \
             WHERE {VISIBLE_COVERAGE_SQL} AND m.status != 'archived' \
               AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
             GROUP BY 1, 2, 3, 4"
        );
        let eqp_cov = explain(&read, &cov_sql, &[]).await;
        assert!(
            eqp_cov.contains("COVERING INDEX idx_tasks_cov_v44")
                && eqp_cov.contains("COVERING INDEX idx_findings_hidden_cov_task_v46"),
            "get_head cov_sql must stay 100% covering: {eqp_cov}"
        );

        // 3. Actual `fill_clearance_record_counts` query must never full-scan `findings` (`SCAN f`)
        let m_ids: Vec<DbValue> = (0..30)
            .map(|m| DbValue::from(format!("mis-v46-{m}")))
            .collect();
        let ph = vec!["?"; m_ids.len()].join(",");
        let clr_sql = format!(
            "SELECT f.mission_id, f.anomaly_metrics_json FROM findings f \
             WHERE f.mission_id IN ({ph}) AND f.status = 'cleared' AND {PROJECT_RESULT_SQL}"
        );
        let eqp_clr = explain(&read, &clr_sql, &m_ids).await;
        assert!(
            !eqp_clr.split('|').any(|seg| seg.trim() == "SCAN f"),
            "fill_clearance_record_counts must use index lookup, never full SCAN f: {eqp_clr}"
        );
        assert!(
            eqp_clr.contains("COVERING INDEX idx_tasks_retired_or_quar_id_v46"),
            "fill_clearance_record_counts must use partial covering retired/quarantined task index: {eqp_clr}"
        );

        // 4. Actual `largest_findings_sql` (`sort=largest`) outer scan must be 100% covering
        let largest_sql = largest_findings_sql(
            None,
            false,
            "COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' AND COALESCE(f.editorial_status, 'none') != 'quarantined'",
        );
        let eqp_largest = explain(&read, &largest_sql, &[DbValue::Int(25), DbValue::Int(0)]).await;
        assert!(
            !eqp_largest.split('|').any(|seg| seg.trim() == "SCAN f"),
            "largest_findings_sql must not full-table-scan findings: {eqp_largest}"
        );
        assert!(
            eqp_largest.contains("idx_findings_p8_or1_exposure_v46"),
            "largest_findings_sql must scope JSON inspection via idx_findings_p8_or1_exposure_v46: {eqp_largest}"
        );
    }
}
