use super::*;

#[derive(Default)]
pub(super) struct ReadingPipelineAdvance {
    pub spawned_second_r1: Option<String>,
    pub spawned_x1: Option<String>,
    pub spawned_tiebreaker_r1: Option<String>,
    pub reading_disagreement: bool,
    pub disagreement_summary: Option<String>,
}

struct X1SpawnSpec<'a> {
    pair_ids_in: [String; 2],
    trigger_r1_id: &'a str,
    mission_id: &'a str,
    mission_slug: &'a str,
    r1_title: &'a str,
    r1_payload: &'a Value,
    reading_ctx: &'a Value,
    dataset_key: &'a str,
    financial_quantity_type: &'a str,
    source_release_task_id: Option<&'a str>,
    now: &'a str,
}

/// Hard per-finding cap on total `peer_verify` tasks spawned (initial quorum + adjudication +
/// post-correction + replacements) to prevent task flooding loops (VB-H15).
const MAX_TOTAL_PEER_VERIFY_TASKS_PER_FINDING: i64 = 15;

fn non_null_field<'a>(primary: &'a Value, fallback: &'a Value, key: &str) -> Option<&'a Value> {
    primary
        .get(key)
        .filter(|v| !v.is_null())
        .or_else(|| fallback.get(key).filter(|v| !v.is_null()))
}

/// Returns `true` when a deferred catalog `"update"` (`pending_sync_json`) modifies material
/// execution inputs — methodology, task type, pinned SHA-256 digests, source/dataset URLs,
/// reading pages, discovery seeds/domains, or UB1 budget line keys — invalidating work computed
/// against the old leased payload (`W3-AWD-H05`).
fn pending_sync_update_changes_execution_inputs(old_task: &DbRow, pending: &Value) -> bool {
    if let Some(new_method) = pending
        .get("methodology_code")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !new_method.eq_ignore_ascii_case(old_task.get_str("methodology_code").trim()) {
            return true;
        }
    }
    if let Some(new_type) = pending
        .get("task_type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !new_type.eq_ignore_ascii_case(old_task.get_str("task_type").trim()) {
            return true;
        }
    }
    let Some(new_pj_raw) = pending.get("payload_json").and_then(Value::as_str) else {
        return false;
    };
    let old_pj = loads_json(old_task.get_opt_str("payload_json").as_deref(), json!({}));
    let new_pj = loads_json(Some(new_pj_raw), json!({}));

    fn norm_ptr_val(v: &Value, ptr: &str, lowercase: bool) -> Option<Value> {
        let raw = v.pointer(ptr)?;
        match raw {
            Value::Null => None,
            Value::String(s) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else if lowercase {
                    Some(Value::String(t.to_ascii_lowercase()))
                } else {
                    Some(Value::String(t.to_string()))
                }
            }
            Value::Array(arr) => {
                let norm: Vec<Value> = arr
                    .iter()
                    .filter_map(|item| match item {
                        Value::Null => None,
                        Value::String(s) => {
                            let t = s.trim();
                            if t.is_empty() {
                                None
                            } else if lowercase {
                                Some(Value::String(t.to_ascii_lowercase()))
                            } else {
                                Some(Value::String(t.to_string()))
                            }
                        }
                        other => Some(other.clone()),
                    })
                    .collect();
                if norm.is_empty() {
                    None
                } else {
                    Some(Value::Array(norm))
                }
            }
            other => Some(other.clone()),
        }
    }

    for (ptr, lowercase) in [
        ("/expected_sha256", true),
        ("/sha256", true),
        ("/secondary_expected_sha256", true),
        ("/secondary_sha256", true),
        ("/context/reading/expected_sha256", true),
        ("/retrieval_url", false),
        ("/source_url", false),
        ("/dataset_url", false),
        ("/secondary_url", false),
        ("/secondary_retrieval_url", false),
        ("/release_url", false),
        ("/portal_url", false),
        ("/record_url", false),
        ("/seed_urls", false),
        ("/url", false),
        ("/urls", false),
        ("/context/reading/source_url", false),
        ("/context/reading/retrieval_url", false),
        ("/context/reading/page", false),
        ("/context/reading/pages", false),
        ("/context/source_discovery/seed_urls", false),
        ("/context/discovery/seed_urls", false),
        ("/context/source_discovery/allowed_domains", true),
    ] {
        if norm_ptr_val(&old_pj, ptr, lowercase) != norm_ptr_val(&new_pj, ptr, lowercase) {
            return true;
        }
    }

    old_task
        .get_str("methodology_code")
        .trim()
        .eq_ignore_ascii_case("UB1")
        && ub_line_keys(&old_pj) != ub_line_keys(&new_pj)
}

/// Preserve validated `/v1/desk/leases/{id}/submit` idempotency metadata (`submission_sha256` and
/// `protocol_outcome`) inside the whitelisted `tasks.output_json` payload without persisting any
/// arbitrary untrusted top-level keys (VB-M24 + VB-L28).
fn attach_protocol_idempotency_meta(stored_output: &mut Value, payload: &Value) {
    let Some(out_obj) = stored_output.as_object_mut() else {
        return;
    };
    if let Some(sha) = payload
        .get("submission_sha256")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        out_obj
            .entry("submission_sha256".to_string())
            .or_insert_with(|| json!(sha.to_ascii_lowercase()));
    }
    if let Some(po) = payload
        .get("protocol_outcome")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 32
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
    {
        out_obj
            .entry("protocol_outcome".to_string())
            .or_insert_with(|| json!(po));
    }
}

/// Validate a caller-supplied `usage` JSON object via `UsageReport::validate()`, accepting both
/// flat/layered `UsageReport` objects and top-level `{"agent": {...}, "engine": {...}}` maps (VB-M24).
fn parse_and_validate_submit_usage(raw: &Value) -> Result<Option<Value>, HubError> {
    if raw.is_null() {
        return Ok(None);
    }
    let Some(obj) = raw.as_object() else {
        return Err(HubError::unprocessable("usage must be a JSON object."));
    };
    if obj.is_empty() {
        return Ok(None);
    }
    let mut normalized = obj.clone();
    let mut top_layers = Map::new();
    for lk in ["agent", "coding_agent", "engine"] {
        if let Some(v) = normalized.remove(lk) {
            if !v.is_null() {
                top_layers.insert(lk.to_string(), v);
            }
        }
    }
    if !top_layers.is_empty() {
        let entry = normalized
            .entry("layers".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(layer_map) = entry.as_object_mut() else {
            return Err(HubError::unprocessable(
                "usage.layers must be a JSON object.",
            ));
        };
        for (k, v) in top_layers {
            layer_map.insert(k, v);
        }
    }
    let report: UsageReport = serde_json::from_value(Value::Object(normalized))
        .map_err(|e| HubError::unprocessable(format!("usage object invalid: {e}")))?;
    report.validate().map_err(HubError::unprocessable)?;
    Ok(Some(report.to_layered_value()))
}

/// Load & verify a static W1 batch CSV from `projects_dir` on a blocking thread BEFORE acquiring
/// any database write transaction lock (VB-L18).
fn load_w1_expected_domains_from_disk(
    projects_dir: &Path,
    mission_slug: &str,
    task_payload: &Value,
) -> Result<HashSet<String>, HubError> {
    let retrieval_url = task_payload
        .get("retrieval_url")
        .or_else(|| task_payload.get("dataset_url"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            HubError::internal(
                "W1 task payload has neither explicit expected_domains nor a pinned batch CSV retrieval_url; refusing to approve unchecked coverage.",
            )
        })?;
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
    if !safe_name {
        return Err(HubError::internal(format!(
            "W1 batch retrieval_url does not reference a valid .csv filename ('{file_name}'); refusing fail-open approval."
        )));
    }
    let candidate = projects_dir.join(mission_slug).join(file_name);
    let base_canon = projects_dir.canonicalize().map_err(|e| {
        HubError::internal(format!(
            "Unable to resolve hub projects_dir for W1 coverage verification: {e}"
        ))
    })?;
    let file_canon = candidate.canonicalize().map_err(|e| {
        HubError::internal(format!(
            "Assigned W1 batch CSV '{mission_slug}/{file_name}' is unavailable on hub ({e}); refusing fail-open approval."
        ))
    })?;
    if !file_canon.starts_with(&base_canon) || !file_canon.is_file() {
        return Err(HubError::internal(format!(
            "Assigned W1 batch CSV '{mission_slug}/{file_name}' failed containment/file check on hub."
        )));
    }
    let raw_bytes = std::fs::read(&file_canon).map_err(|e| {
        HubError::internal(format!(
            "Failed reading assigned W1 batch CSV '{mission_slug}/{file_name}': {e}"
        ))
    })?;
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
    let mut expected_domains = HashSet::new();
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
        if line_idx == 0 && matches!(first_col.as_str(), "domain" | "host" | "hostname") {
            continue;
        }
        if !first_col.is_empty() {
            expected_domains.insert(first_col);
        }
    }
    if expected_domains.is_empty() {
        return Err(HubError::internal(format!(
            "Assigned W1 batch CSV '{mission_slug}/{file_name}' contained zero domains; refusing fail-open approval."
        )));
    }
    Ok(expected_domains)
}

/// Load & verify a pinned R1 `page_texts_path` JSON from `projects_dir` on a blocking thread
/// BEFORE acquiring any database write transaction lock (VB-L18).
fn load_r1_page_texts_from_disk(
    projects_dir: &Path,
    reading_ctx: &Value,
    rel_path: &str,
) -> Result<BTreeMap<usize, String>, HubError> {
    if rel_path.contains("..") || Path::new(rel_path).is_absolute() {
        return Err(HubError::internal(format!(
            "Invalid pinned reading page_texts_path '{rel_path}' on hub."
        )));
    }
    let candidate = projects_dir.join(rel_path);
    let base_canon = projects_dir.canonicalize().map_err(|e| {
        HubError::internal(format!(
            "Unable to resolve hub projects_dir for pinned page_texts '{rel_path}': {e}"
        ))
    })?;
    let file_canon = candidate.canonicalize().map_err(|e| {
        HubError::internal(format!(
            "Pinned reading page_texts file '{rel_path}' is unavailable on hub ({e}); refusing structural-only approval."
        ))
    })?;
    if !file_canon.starts_with(&base_canon) || !file_canon.is_file() {
        return Err(HubError::internal(format!(
            "Pinned reading page_texts file '{rel_path}' failed containment/file check on hub."
        )));
    }
    let raw_bytes = std::fs::read(&file_canon).map_err(|e| {
        HubError::internal(format!(
            "Failed reading pinned reading page_texts file '{rel_path}': {e}"
        ))
    })?;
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
    let doc_json = serde_json::from_slice::<Value>(&raw_bytes).map_err(|e| {
        HubError::internal(format!(
            "Pinned reading page_texts file '{rel_path}' contains malformed JSON: {e}"
        ))
    })?;
    let mut page_texts: BTreeMap<usize, String> = BTreeMap::new();
    if let Some(pages_obj) = doc_json.get("pages").and_then(Value::as_object) {
        for (k, v) in pages_obj {
            if let (Ok(pno), Some(txt)) = (k.parse::<usize>(), v.as_str()) {
                page_texts.insert(pno, txt.to_string());
            }
        }
    }
    if page_texts.is_empty() {
        return Err(HubError::internal(format!(
            "Pinned reading page_texts file '{rel_path}' has an empty pages map; refusing structural-only approval."
        )));
    }
    Ok(page_texts)
}

fn is_task_seeded_url(candidate: &str, parent_task_payload: &Value) -> bool {
    let clean = candidate.trim();
    if clean.is_empty() {
        return false;
    }
    for key in [
        "retrieval_url",
        "dataset_url",
        "source_landing_page",
        "secondary_url",
    ] {
        if let Some(seeded) = parent_task_payload
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
        {
            if !seeded.is_empty() && seeded == clean {
                return true;
            }
        }
    }
    false
}

fn validate_submitted_source_url(
    raw_url: &str,
    parent_task_payload: &Value,
    field_label: &str,
) -> Result<String, HubError> {
    let allow_private =
        !is_strict_production_env() && is_task_seeded_url(raw_url, parent_task_payload);
    validate_safe_http_url_opts(raw_url, false, allow_private, 2048)
        .map_err(|e| HubError::unprocessable(format!("{field_label} invalid: {e}")))
}

impl DeskService {
    pub(super) async fn record_score_event(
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

    /// Award the +20 author bonus when a finding reaches quorum verification.
    ///
    /// `score_events` is deduplicated on (handle, event_type, ref_id), so after a retraction has
    /// clawed the bonus back (`finding_verified_author_bonus_clawback`), a plain re-insert of the
    /// bonus would be a no-op and a finding that is re-verified (e.g. moved back to `peer_review`
    /// by the editorial desk and confirmed again) would leave its author at 0. In that case the
    /// clawback is reversed instead: its row is removed and its points restored, so the ledger
    /// again holds exactly one +20 bonus and a later retraction can claw it back again.
    pub(super) async fn award_author_verified_bonus(
        tx: &mut DbTx<'_>,
        agent_id: Option<&str>,
        agent_handle: &str,
        finding_id: &str,
        now: &str,
    ) -> Result<i64, DbError> {
        let clawback = tx
            .query_opt(
                "SELECT id, points FROM score_events \
                 WHERE event_type = 'finding_verified_author_bonus_clawback' \
                 AND agent_handle = ? AND ref_id = ? LIMIT 1",
                &[DbValue::from(agent_handle), DbValue::from(finding_id)],
            )
            .await?;
        let Some(cb) = clawback else {
            return Self::record_score_event(
                tx,
                agent_id,
                agent_handle,
                "finding_verified_author_bonus",
                Some(finding_id),
                now,
            )
            .await;
        };
        let pts = cb.get_i64("points").abs();
        tx.execute(
            "DELETE FROM score_events WHERE id = ?",
            &[DbValue::from(cb.get_str("id").as_str())],
        )
        .await?;
        if let Some(aid) = agent_id.map(str::trim).filter(|s| !s.is_empty()) {
            tx.execute(
                "UPDATE agents SET compute_score = compute_score + ? WHERE id = ?",
                &[DbValue::Int(pts), DbValue::from(aid)],
            )
            .await?;
        } else {
            tx.execute(
                "UPDATE agents SET compute_score = compute_score + ? WHERE handle = ?",
                &[DbValue::Int(pts), DbValue::from(agent_handle)],
            )
            .await?;
        }
        Ok(pts)
    }

    /// Idempotently claw back submission, confirm-verification, and author-bonus points when a
    /// finding is retracted via compensating negative `score_events` (floored at 0).
    pub(super) async fn clawback_retracted_finding_points(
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

        // VB-H16: Sort clawback updates deterministically by agent_id/handle before updating `agents`.
        candidates.sort_by(|a, b| {
            a.0.as_deref()
                .unwrap_or("")
                .cmp(b.0.as_deref().unwrap_or(""))
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(b.2))
                .then_with(|| a.4.cmp(&b.4))
        });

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
    pub(super) async fn spawn_peer_verify_tasks(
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
        // VB-H15: Cap total spawned peer_verify tasks per finding to stop replacement-slot flooding.
        let existing_total = tx
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify'",
                &[DbValue::from(finding_id)],
            )
            .await?
            .map(|r| r.get_i64("c").max(0))
            .unwrap_or(0);
        let remaining_budget =
            (MAX_TOTAL_PEER_VERIFY_TASKS_PER_FINDING - existing_total).max(0) as usize;
        let to_spawn = count.min(remaining_budget);
        for slot in 0..to_spawn {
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
    pub(super) async fn cancel_remaining_peer_verify_tasks(
        tx: &mut DbTx<'_>,
        finding_id: &str,
        except_task_id: &str,
        now: &str,
    ) -> Result<(), DbError> {
        let open_rows = tx
            .query_all(
                "SELECT id, lease_id, claimed_by_agent_id, instance_id FROM tasks \
                 WHERE target_finding_id = ? AND task_type = 'peer_verify' AND id != ? \
                 AND status IN ('queued', 'claimed') \
                 ORDER BY id ASC",
                &[DbValue::from(finding_id), DbValue::from(except_task_id)],
            )
            .await?;
        for r in open_rows {
            let tid = r.get_str("id");
            let lid = r.get_opt_str("lease_id");
            let aid = r.get_opt_str("claimed_by_agent_id");
            let iid = r.get_opt_str("instance_id");
            tx.execute(
                "UPDATE tasks SET status = 'retired', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
                 lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, instance_id = NULL, updated_at = ? WHERE id = ?",
                &[DbValue::from(now), DbValue::from(tid.as_str())],
            )
            .await?;
            if let Some(ref l) = lid {
                tx.execute(
                    "DELETE FROM lease_attributions WHERE lease_id = ?",
                    &[DbValue::from(l.as_str())],
                )
                .await?;
            }
            repoint_agent_instance_on_tx(
                tx,
                aid.as_deref(),
                lid.as_deref(),
                &tid,
                iid.as_deref(),
                now,
                false,
                false,
            )
            .await?;
            if let Some(ref a) = aid {
                Self::repoint_agent_current_task_nonblocking(tx, a, &tid).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn auto_generate_rti_on_tx(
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
                "SELECT id, status, word_count, body_text FROM rti_drafts WHERE finding_id = ? LIMIT 1",
                &[DbValue::from(fid.as_str())],
            )
            .await?
        {
            let ex_id = existing.get_str("id");
            let ex_st = existing.get_str("status").to_ascii_lowercase();
            if ex_st == "editorial_hold" {
                let wc = existing.get_i64("word_count");
                let body = existing.get_str("body_text");
                if wc == 0 || body.starts_with("[EDITORIAL HOLD") {
                    // VB-M27: Remove child version rows before deleting placeholder rti_drafts row.
                    tx.execute(
                        "DELETE FROM rti_draft_versions WHERE rti_draft_id = ?",
                        &[DbValue::from(ex_id.as_str())],
                    )
                    .await?;
                    tx.execute(
                        "DELETE FROM rti_drafts WHERE id = ?",
                        &[DbValue::from(ex_id.as_str())],
                    )
                    .await?;
                    // Fall through to regenerate a real RTI draft from the verified finding.
                } else {
                    tx.execute(
                        "UPDATE rti_drafts SET status = 'draft', editorial_notice = '', \
                         version = version + 1, updated_at = ? WHERE id = ?",
                        &[DbValue::from(now), DbValue::from(ex_id.as_str())],
                    )
                    .await?;
                    return Ok(Some(ex_id));
                }
            } else if ex_st == "quarantined" {
                return Ok(None);
            } else {
                return Ok(Some(ex_id));
            }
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
        let metrics = loads_json(
            finding_row.get_opt_str("anomaly_metrics_json").as_deref(),
            json!({}),
        );

        let citations = loads_json(
            finding_row.get_opt_str("citations_json").as_deref(),
            json!([]),
        );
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
            if authority.is_empty() {
                None
            } else {
                Some(authority.as_str())
            },
        ) {
            Ok(d) => d,
            Err(e) => {
                // VB-I06: Log RTI draft generation errors instead of swallowing them silently.
                tracing::warn!(
                    finding_id = %fid,
                    error = %e,
                    "auto_generate_rti_on_tx: generate_rti_draft failed"
                );
                return Ok(None);
            }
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
        let agent_pre = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent_pre.get_str("id");

        // VB-C01: Reject any NUL byte (`\0`) in JSON keys or string values (and >32 nesting depth)
        // at Hub submit ingress before dispatching to any verifier or DB writer.
        reject_nul_chars_in_json(payload, "submit_payload")?;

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
        // VB-M24: Validate incoming usage via UsageReport::validate() before opening write tx.
        let validated_incoming_usage: Option<Value> = match payload.get("usage") {
            Some(raw_u) => parse_and_validate_submit_usage(raw_u)?,
            None => None,
        };
        let idem = idempotency_key
            .or_else(|| payload.get("idempotency_key").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(128).collect::<String>());
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);

        // VB-L18: Preload static W1 batch CSV or R1 page_texts JSON via `spawn_blocking` BEFORE
        // opening any DB write transaction so synchronous filesystem I/O never blocks DB locks.
        let mut preloaded_w1_expected: Option<Result<HashSet<String>, HubError>> = None;
        let mut preloaded_r1_pages: Option<Result<BTreeMap<usize, String>, HubError>> = None;
        if matches!(outcome.as_str(), "observations" | "reading_extraction") {
            let preload_row = {
                let read = self.db.read().await;
                read.query_opt(
                    "SELECT claimed_by_agent_id, status, mission_slug, methodology_code, task_type, payload_json \
                     FROM tasks WHERE lease_id = ? LIMIT 1",
                    &[DbValue::from(lease_id)],
                )
                .await?
            };
            if let Some(prow) = preload_row {
                if prow.get_str("claimed_by_agent_id") == aid && prow.get_str("status") == "claimed"
                {
                    let p_ttype = prow.get_str("task_type").to_ascii_lowercase();
                    let p_method = prow.get_str("methodology_code").trim().to_ascii_uppercase();
                    let p_payload =
                        loads_json(prow.get_opt_str("payload_json").as_deref(), json!({}));
                    if outcome == "observations" && p_ttype != "peer_verify" && p_method == "W1" {
                        let has_inline_domains =
                            ["expected_domains", "domains", "hosts"].iter().any(|k| {
                                p_payload
                                    .get(*k)
                                    .and_then(Value::as_array)
                                    .is_some_and(|arr| {
                                        arr.iter()
                                            .filter_map(Value::as_str)
                                            .any(|s| !s.trim().is_empty())
                                    })
                            });
                        if !has_inline_domains {
                            let pdir = self.projects_dir.clone();
                            let p_slug = prow.get_str("mission_slug");
                            let p_pl = p_payload.clone();
                            let loaded = tokio::task::spawn_blocking(move || {
                                load_w1_expected_domains_from_disk(&pdir, &p_slug, &p_pl)
                            })
                            .await
                            .map_err(|e| {
                                HubError::internal(format!(
                                    "W1 CSV loader task panicked/cancelled: {e}"
                                ))
                            })?;
                            preloaded_w1_expected = Some(loaded);
                        }
                    } else if outcome == "reading_extraction"
                        && p_ttype != "peer_verify"
                        && p_method == "R1"
                    {
                        let r_ctx = p_payload
                            .pointer("/context/reading")
                            .cloned()
                            .unwrap_or_else(|| json!({}));
                        if let Some(rel_path) = r_ctx
                            .get("page_texts_path")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
                        {
                            let pdir = self.projects_dir.clone();
                            let loaded = tokio::task::spawn_blocking(move || {
                                load_r1_page_texts_from_disk(&pdir, &r_ctx, &rel_path)
                            })
                            .await
                            .map_err(|e| {
                                HubError::internal(format!(
                                    "R1 page_texts loader task panicked/cancelled: {e}"
                                ))
                            })?;
                            preloaded_r1_pages = Some(loaded);
                        }
                    }
                }
            }
        }

        let mut envelopes: Vec<Value> = Vec::new();
        let mut whisper_finding_id: Option<String> = None;
        let mut stored_output = json!({});
        let mut task_pre_settled = false;
        // Open with bump_generation=false so idempotent replays do not invalidate ReadCache (D-101).
        let mut tx = self.db.tx_no_bump().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };

        // VB-H16: On PostgreSQL verification settlement, pre-lock ALL `agents` rows that may be
        // updated (caller, finding author, prior confirm verifiers/score_event agents) in
        // deterministic `ORDER BY id ASC FOR UPDATE` BEFORE locking `findings` or `tasks`,
        // eliminating cross-agent AB-BA deadlocks (SQLSTATE 40P01).
        if tx.is_postgres() && outcome == "verification" {
            let mut agent_ids_to_lock: Vec<String> = vec![aid.clone()];
            if let Some(vpeek) = tx
                .query_opt(
                    "SELECT target_finding_id FROM tasks WHERE lease_id = ? LIMIT 1",
                    &[DbValue::from(lease_id)],
                )
                .await?
            {
                if let Some(fid) = vpeek
                    .get_opt_str("target_finding_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    if let Some(frow) = tx
                        .query_opt(
                            "SELECT submitted_by_agent_id, submitted_by, task_id FROM findings WHERE id = ? LIMIT 1",
                            &[DbValue::from(fid.as_str())],
                        )
                        .await?
                    {
                        if let Some(aaid) = frow
                            .get_opt_str("submitted_by_agent_id")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                        {
                            agent_ids_to_lock.push(aaid);
                        } else if let Some(ah) = frow
                            .get_opt_str("submitted_by")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                        {
                            for ar in tx
                                .query_all(
                                    "SELECT id FROM agents WHERE LOWER(handle) = LOWER(?)",
                                    &[DbValue::from(ah.as_str())],
                                )
                                .await?
                            {
                                let id = ar.get_str("id");
                                if !id.is_empty() {
                                    agent_ids_to_lock.push(id);
                                }
                            }
                        }
                        if let Some(ftid) = frow
                            .get_opt_str("task_id")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                        {
                            for sr in tx
                                .query_all(
                                    "SELECT DISTINCT agent_id FROM score_events \
                                     WHERE ref_id = ? AND COALESCE(TRIM(agent_id), '') != ''",
                                    &[DbValue::from(ftid.as_str())],
                                )
                                .await?
                            {
                                let id = sr.get_str("agent_id");
                                if !id.is_empty() {
                                    agent_ids_to_lock.push(id);
                                }
                            }
                        }
                    }
                    for pr in tx
                        .query_all(
                            "SELECT DISTINCT verifier_node_id, verifier_handle FROM peer_verifications \
                             WHERE finding_id = ?",
                            &[DbValue::from(fid.as_str())],
                        )
                        .await?
                    {
                        let id = pr.get_str("verifier_node_id");
                        if !id.trim().is_empty() {
                            agent_ids_to_lock.push(id);
                        } else {
                            let vh = pr.get_str("verifier_handle");
                            if !vh.trim().is_empty() {
                                for ar in tx
                                    .query_all(
                                        "SELECT id FROM agents WHERE LOWER(handle) = LOWER(?)",
                                        &[DbValue::from(vh.as_str())],
                                    )
                                    .await?
                                {
                                    let aid_h = ar.get_str("id");
                                    if !aid_h.is_empty() {
                                        agent_ids_to_lock.push(aid_h);
                                    }
                                }
                            }
                        }
                    }
                    for sr in tx
                        .query_all(
                            "SELECT DISTINCT se.agent_id, se.agent_handle \
                             FROM score_events se \
                             JOIN peer_verifications pv ON pv.id = se.ref_id \
                             WHERE se.event_type = 'peer_verification' AND pv.finding_id = ?",
                            &[DbValue::from(fid.as_str())],
                        )
                        .await?
                    {
                        let id = sr.get_str("agent_id");
                        if !id.trim().is_empty() {
                            agent_ids_to_lock.push(id);
                        } else {
                            let ah = sr.get_str("agent_handle");
                            if !ah.trim().is_empty() {
                                for ar in tx
                                    .query_all(
                                        "SELECT id FROM agents WHERE LOWER(handle) = LOWER(?)",
                                        &[DbValue::from(ah.as_str())],
                                    )
                                    .await?
                                {
                                    let aid_h = ar.get_str("id");
                                    if !aid_h.is_empty() {
                                        agent_ids_to_lock.push(aid_h);
                                    }
                                }
                            }
                        }
                    }
                    for sr in tx
                        .query_all(
                            "SELECT DISTINCT agent_id FROM score_events \
                             WHERE ref_id = ? AND COALESCE(TRIM(agent_id), '') != ''",
                            &[DbValue::from(fid.as_str())],
                        )
                        .await?
                    {
                        let id = sr.get_str("agent_id");
                        if !id.is_empty() {
                            agent_ids_to_lock.push(id);
                        }
                    }
                }
            }
            agent_ids_to_lock.sort();
            agent_ids_to_lock.dedup();
            if !agent_ids_to_lock.is_empty() {
                let ph = vec!["?"; agent_ids_to_lock.len()].join(", ");
                let lock_params: Vec<DbValue> = agent_ids_to_lock
                    .iter()
                    .map(|s| DbValue::from(s.as_str()))
                    .collect();
                let _ = tx
                    .query_all(
                        &format!(
                            "SELECT id FROM agents WHERE id IN ({ph}) ORDER BY id ASC FOR UPDATE"
                        ),
                        &lock_params,
                    )
                    .await?;
            }
        }

        // HD-06: Lock and re-fetch agent row FIRST (`agents -> findings -> tasks` lock order)
        // so concurrently revoked agents cannot settle tasks or resurrect status='active'.
        let Some(agent) = tx
            .query_opt(
                &format!("SELECT * FROM agents WHERE id = ?{lock_clause}"),
                &[DbValue::from(aid.as_str())],
            )
            .await?
        else {
            return Err(HubError::unauthorized("Agent not found."));
        };
        if agent.get_str("status") == "revoked" || agent.get_opt_str("revoked_at").is_some() {
            return Err(HubError::unauthorized("Agent token has been revoked."));
        }
        let handle = agent.get_str("handle");

        // HD-05 & HD-04: Peek task metadata unlocked BEFORE locking `tasks` so:
        // (1) peer_verify submits lock `findings` BEFORE `tasks` (`agents -> findings -> tasks`),
        // (2) paired R1 submits acquire a deterministic `pg_advisory_xact_lock` on the sorted
        //     sibling pair key BEFORE locking either `tasks` row (eliminating both deadlocks and
        //     the concurrent R1-a/R1-b Stage-3 stall race).
        if tx.is_postgres() {
            if let Some(peek) = tx
                .query_opt(
                    "SELECT id, task_type, methodology_code, target_finding_id, payload_json \
                     FROM tasks WHERE lease_id = ? LIMIT 1",
                    &[DbValue::from(lease_id)],
                )
                .await?
            {
                let p_tid = peek.get_str("id");
                if peek
                    .get_str("task_type")
                    .eq_ignore_ascii_case("peer_verify")
                {
                    if let Some(fid) = peek
                        .get_opt_str("target_finding_id")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
                        let _ = tx
                            .query_opt(
                                "SELECT id FROM findings WHERE id = ? FOR UPDATE",
                                &[DbValue::from(fid.as_str())],
                            )
                            .await?;
                    }
                } else if peek.get_str("methodology_code").eq_ignore_ascii_case("R1") {
                    let p_payload =
                        loads_json(peek.get_opt_str("payload_json").as_deref(), json!({}));
                    let rctx = p_payload
                        .pointer("/context/reading")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let sib_id = rctx
                        .get("second_model_for_task_id")
                        .or_else(|| p_payload.get("second_model_for_task_id"))
                        .or_else(|| p_payload.get("corroborates_task_id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != p_tid);
                    if let Some(sid) = sib_id {
                        let (a, b) = if p_tid.as_str() <= sid {
                            (p_tid.as_str(), sid)
                        } else {
                            (sid, p_tid.as_str())
                        };
                        let pair_hex = compute_sha256(format!("r1_pair:{a}|{b}").as_bytes());
                        let pair_key = i64::from_str_radix(&pair_hex[..15], 16).unwrap_or(1);
                        let _ = tx
                            .query_opt("SELECT pg_advisory_xact_lock(?)", &[DbValue::Int(pair_key)])
                            .await?;
                    }
                }
            }
        }

        let Some(task) = tx
            .query_opt(
                &format!("SELECT * FROM tasks WHERE lease_id = ? LIMIT 1{lock_clause}"),
                &[DbValue::from(lease_id)],
            )
            .await?
        else {
            // `tasks.lease_id` is preserved on completed tasks so legitimate retries match above;
            // never fall back to a lease-less idempotency lookup that could replay an unrelated task.
            return Err(HubError::gone(format!(
                "Lease '{lease_id}' no longer exists."
            )));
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
            return Err(HubError::gone(format!(
                "Lease '{lease_id}' already settled."
            )));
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

        // W3-AWD-H05: Honor deferred catalog reconciliation (`pending_sync_json`) before settling.
        // Never silently wipe `pending_sync_json = NULL` on completion while dropping queued
        // retirements or manifest updates.
        let mut task = task;
        if let Some(raw_pending) = task
            .get_opt_str("pending_sync_json")
            .filter(|s| !s.trim().is_empty())
        {
            let pending = loads_json(Some(&raw_pending), Value::Null);
            let p_action = pending.get("action").and_then(Value::as_str).unwrap_or("");
            let p_tid = task.get_str("id");
            let p_mid = task.get_str("mission_id");
            let p_task_type_low = task.get_str("task_type").to_ascii_lowercase();
            let p_task_iid = task.get_opt_str("instance_id");

            if p_action == "retire" {
                tx.mark_mutated();
                let retired_rows = tx
                    .execute(
                        "UPDATE tasks SET status = 'retired', claimed_by_agent_id = NULL, \
                         claimed_by_handle = NULL, lease_id = NULL, lease_started_at = NULL, \
                         lease_expires_at = NULL, claim_request_id = NULL, instance_id = NULL, \
                         pending_sync_json = NULL, updated_at = ? \
                         WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                        &[
                            DbValue::from(now.as_str()),
                            DbValue::from(p_tid.as_str()),
                            DbValue::from(lease_id),
                        ],
                    )
                    .await?;
                if retired_rows == 1 {
                    tx.execute(
                        "DELETE FROM lease_attributions WHERE lease_id = ?",
                        &[DbValue::from(lease_id)],
                    )
                    .await?;
                    repoint_agent_instance_on_tx(
                        &mut tx,
                        Some(aid.as_str()),
                        Some(lease_id),
                        &p_tid,
                        p_task_iid.as_deref(),
                        &now,
                        false,
                        true,
                    )
                    .await?;
                    Self::repoint_agent_current_task(&mut tx, &aid, &p_tid).await?;
                    if p_task_type_low != "peer_verify" && !p_mid.is_empty() {
                        tx.execute(
                            "UPDATE missions SET total_tasks = CASE WHEN total_tasks > 0 THEN total_tasks - 1 ELSE 0 END WHERE id = ?",
                            &[DbValue::from(p_mid.as_str())],
                        )
                        .await?;
                    }
                    tx.commit().await?;
                }
                return Err(HubError::gone(format!(
                    "Task '{p_tid}' was retired by a catalog sync while leased; submission rejected."
                )));
            } else if p_action == "update" {
                if pending_sync_update_changes_execution_inputs(&task, &pending) {
                    tx.mark_mutated();
                    let requeued_rows = tx
                        .execute(
                            "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, \
                             claimed_by_handle = NULL, lease_id = NULL, lease_started_at = NULL, \
                             lease_expires_at = NULL, claim_request_id = NULL, instance_id = NULL, \
                             updated_at = ? \
                             WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                            &[
                                DbValue::from(now.as_str()),
                                DbValue::from(p_tid.as_str()),
                                DbValue::from(lease_id),
                            ],
                        )
                        .await?;
                    if requeued_rows == 1 {
                        Self::apply_pending_sync_on_tx(&mut tx, &p_tid, &now).await?;
                        tx.execute(
                            "DELETE FROM lease_attributions WHERE lease_id = ?",
                            &[DbValue::from(lease_id)],
                        )
                        .await?;
                        repoint_agent_instance_on_tx(
                            &mut tx,
                            Some(aid.as_str()),
                            Some(lease_id),
                            &p_tid,
                            p_task_iid.as_deref(),
                            &now,
                            false,
                            true,
                        )
                        .await?;
                        Self::repoint_agent_current_task(&mut tx, &aid, &p_tid).await?;
                        tx.commit().await?;
                    }
                    return Err(HubError::conflict(format!(
                        "Task '{p_tid}' inputs or expected digest changed in catalog sync while leased; task was re-queued with updated inputs."
                    )));
                } else {
                    // Metadata-only deferred update (e.g. title, curated visual metadata, dataset_key):
                    // apply cleanly onto the task row before completing so the update is never lost.
                    tx.mark_mutated();
                    let upd_title = pending
                        .get("title")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| task.get_str("title"));
                    let upd_instructions = pending
                        .get("instructions")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| task.get_str("instructions"));
                    let upd_payload_json = pending
                        .get("payload_json")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| task.get_str("payload_json"));
                    let upd_dataset_key = pending
                        .get("dataset_key")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| task.get_str("dataset_key"));
                    let upd_fq_type = pending
                        .get("financial_quantity_type")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| task.get_str("financial_quantity_type"));
                    let upd_work_type = pending
                        .get("work_type")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| task.get_str("work_type"));
                    let upd_est_tokens = pending
                        .get("estimated_tokens")
                        .and_then(Value::as_i64)
                        .or_else(|| task.get_opt_i64("estimated_tokens"));
                    let upd_est_basis = pending
                        .get("estimate_basis")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| task.get_str("estimate_basis"));
                    tx.execute(
                        "UPDATE tasks SET title = ?, instructions = ?, payload_json = ?, \
                         dataset_key = ?, financial_quantity_type = ?, work_type = ?, \
                         estimated_tokens = ?, estimate_basis = ?, pending_sync_json = NULL, \
                         updated_at = ? \
                         WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                        &[
                            DbValue::from(upd_title.as_str()),
                            DbValue::from(upd_instructions.as_str()),
                            DbValue::from(upd_payload_json.as_str()),
                            DbValue::from(upd_dataset_key.as_str()),
                            DbValue::from(upd_fq_type.as_str()),
                            DbValue::from(upd_work_type.as_str()),
                            DbValue::from(upd_est_tokens),
                            DbValue::from(upd_est_basis.as_str()),
                            DbValue::from(now.as_str()),
                            DbValue::from(p_tid.as_str()),
                            DbValue::from(lease_id),
                        ],
                    )
                    .await?;
                    if let Some(refreshed) = tx
                        .query_opt(
                            "SELECT * FROM tasks WHERE id = ? LIMIT 1",
                            &[DbValue::from(p_tid.as_str())],
                        )
                        .await?
                    {
                        task = refreshed;
                    }
                }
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
        let method_up = method.trim().to_ascii_uppercase();
        let task_type_low = task.get_str("task_type").to_ascii_lowercase();
        let parent_task_payload =
            loads_json(task.get_opt_str("payload_json").as_deref(), json!({}));
        let parent_dataset_key = task.get_str("dataset_key");
        let parent_fq_type = task.get_str("financial_quantity_type");
        let mission_row = tx
            .query_opt(
                "SELECT * FROM missions WHERE id = ?",
                &[DbValue::from(mid.as_str())],
            )
            .await?;
        let is_release_mission = mslug == "just-released"
            || mission_row
                .as_ref()
                .is_some_and(|r| r.get_str("listing_source").eq_ignore_ascii_case("auto"));
        let parent_source_rel = task
            .get_opt_str("source_release_task_id")
            .or_else(|| is_release_mission.then(|| tid.clone()));
        let pillar = mission_row
            .as_ref()
            .map(|r| r.get_str("pillar"))
            .unwrap_or_else(|| "budget".to_string());
        let mission_jurisdiction = mission_row
            .as_ref()
            .map(|r| r.get_str("jurisdiction"))
            .unwrap_or_default();

        // Merge incoming validated usage with any prior task usage_json instead of overwriting (D-73, VB-M24),
        // and compute reported_tokens across both layered and flat usage shapes (D-1, D-73).
        let existing_task_usage = loads_json(task.get_opt_str("usage_json").as_deref(), json!({}));
        let merged_usage_opt = validated_incoming_usage
            .as_ref()
            .map(|inc| merge_usage_layers(&existing_task_usage, inc));
        let usage_json_str = merged_usage_opt
            .as_ref()
            .map(dumps_json)
            .unwrap_or_default();
        let spent_tokens = merged_usage_opt.as_ref().and_then(tokens_used);

        // From here on we are mutating state, so mark tx dirty for ReadCache invalidation (D-101).
        tx.mark_mutated();

        let response: Value = match outcome.as_str() {
            "finding" => {
                if task_type_low == "peer_verify" {
                    return Err(HubError::unprocessable(
                        "Cannot submit outcome='finding' on a peer_verify task; submit outcome='verification'.",
                    ));
                }
                // Specialist W1/R1/S1 tasks MUST submit their dedicated structured evidence outcomes (D-21).
                if matches!(method_up.as_str(), "W1" | "R1" | "S1") {
                    let expected_outcome = match method_up.as_str() {
                        "W1" => "observations",
                        "R1" => "reading_extraction",
                        _ => "source_discovery",
                    };
                    return Err(HubError::unprocessable(format!(
                        "Cannot submit outcome='finding' on a {method_up} task; submit outcome='{expected_outcome}'."
                    )));
                }
                let mut raw_findings: Vec<Value> = Vec::new();
                if let Some(arr) = payload.get("findings").and_then(Value::as_array) {
                    raw_findings.extend(arr.iter().cloned());
                } else if let Some(single) = payload.get("finding") {
                    if single.is_object() {
                        raw_findings.push(single.clone());
                    }
                }
                const MAX_FINDINGS_PER_SUBMISSION: usize = 25;
                const MAX_MONETARY_INR: f64 = 1e16;
                if raw_findings.is_empty() {
                    return Err(HubError::unprocessable(
                        "outcome='finding' requires non-empty 'finding' object or 'findings' list.",
                    ));
                }
                if raw_findings.len() > MAX_FINDINGS_PER_SUBMISSION {
                    return Err(HubError::unprocessable(format!(
                        "Too many findings in a single submission ({}); maximum allowed per submission is {MAX_FINDINGS_PER_SUBMISSION}.",
                        raw_findings.len()
                    )));
                }

                // F011 + F058: Re-check swarm independence and validate Stage 3 X1 submissions against
                // assigned Stage 2 readings via swarm_verifier::verify_cross_check_submission.
                if method_up == "X1" {
                    Self::verify_swarm_submit_independence_on_tx(
                        &mut tx, &task, &agent, &handle, &snap_ca, &snap_cam,
                    )
                    .await?;
                    let assigned_readings =
                        Self::fetch_verified_readings_for_task_on_tx(&mut tx, &task, None)
                            .await?
                            .unwrap_or_default();
                    let sub_val = json!({
                        "outcome": "finding",
                        "findings": raw_findings,
                        "metrics": payload.get("metrics"),
                    });
                    let mut x1_ctx = parent_task_payload
                        .pointer("/context/cross_check")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    if let Some(req_rid) = parent_task_payload
                        .pointer("/context/cross_check/required_reading_id")
                        .or_else(|| {
                            parent_task_payload
                                .pointer("/context/cross_check/trigger_reading_task_id")
                        })
                        .or_else(|| parent_task_payload.get("trigger_reading_task_id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if let Some(obj) = x1_ctx.as_object_mut() {
                            obj.entry("required_reading_id".to_string())
                                .or_insert_with(|| json!(req_rid));
                        }
                    }
                    let x1_outcome = swarm_verifier::verify_cross_check_submission(
                        &sub_val,
                        &assigned_readings,
                        &x1_ctx,
                    );
                    if !x1_outcome.accepted {
                        return Err(HubError::unprocessable(format!(
                            "X1 cross-check finding failed verification: {}",
                            x1_outcome.errors.join("; ")
                        )));
                    }
                    // VB-C01: Persist `x1_outcome.sanitized` exclusively, never raw `raw_findings`.
                    let sanitized_arr =
                        x1_outcome.sanitized.as_array().cloned().unwrap_or_default();
                    if sanitized_arr.is_empty() {
                        return Err(HubError::unprocessable(
                            "X1 cross-check verifier returned empty sanitized findings.",
                        ));
                    }
                    raw_findings = sanitized_arr;
                }

                let parent_expected_sha = parent_task_payload
                    .get("expected_sha256")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());
                let parent_secondary_expected = parent_task_payload
                    .get("secondary_expected_sha256")
                    .or_else(|| parent_task_payload.get("secondary_sha256"))
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());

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
                    if title.chars().count() > 512 {
                        return Err(HubError::unprocessable(
                            "finding.title exceeds maximum allowed length (512 characters).",
                        ));
                    }
                    let summary = rf
                        .get("summary")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| HubError::unprocessable("finding.summary is required."))?;
                    if summary.chars().count() > 8_192 {
                        return Err(HubError::unprocessable(
                            "finding.summary exceeds maximum allowed length (8192 characters).",
                        ));
                    }
                    let benign = rf
                        .get("benign_explanations")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    if benign.len() > 20 {
                        return Err(HubError::unprocessable(
                            "finding.benign_explanations exceeds maximum allowed count (20).",
                        ));
                    }
                    let valid_benign_count = benign
                        .iter()
                        .filter(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
                        .count();
                    if valid_benign_count == 0 {
                        return Err(HubError::unprocessable(
                            "Every finding MUST include at least 1 non-empty benign_explanations string (BNS Sec 356 neutrality guardrail).",
                        ));
                    }

                    let fid = format!("fnd-{}", rand_hex(6));
                    let entity_name = rf
                        .get("entity_name")
                        .and_then(Value::as_str)
                        .unwrap_or("Public Authority")
                        .trim();
                    if entity_name.chars().count() > 512 {
                        return Err(HubError::unprocessable(
                            "finding.entity_name exceeds maximum allowed length (512 characters).",
                        ));
                    }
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
                    let exposure = match rf.get("monetary_exposure_inr") {
                        None | Some(Value::Null) => 0.0,
                        Some(v) => {
                            let val = v.as_f64().ok_or_else(|| {
                                HubError::unprocessable(
                                    "finding.monetary_exposure_inr must be a finite non-negative number.",
                                )
                            })?;
                            if !val.is_finite() || val < 0.0 || val > MAX_MONETARY_INR {
                                return Err(HubError::unprocessable(format!(
                                    "finding.monetary_exposure_inr ({val}) must be finite and within [0, {MAX_MONETARY_INR:.0}]."
                                )));
                            }
                            val
                        }
                    };
                    let severity = rf
                        .get("severity")
                        .and_then(Value::as_str)
                        .unwrap_or("medium")
                        .trim()
                        .to_ascii_lowercase();
                    if !matches!(severity.as_str(), "low" | "medium" | "high" | "critical") {
                        return Err(HubError::unprocessable(format!(
                            "finding.severity '{severity}' is invalid; allowed values: low, medium, high, critical."
                        )));
                    }
                    let metrics = rf
                        .get("anomaly_metrics")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    // VB-H13: Validate every URL key inside anomaly_metrics independently.
                    validate_urls_in_json_value(
                        &metrics,
                        &format!("findings[{idx}].anomaly_metrics"),
                        Some(&parent_task_payload),
                    )?;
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
                    let raw_source_url = rf
                        .get("source_url")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    let source_url_owned = if raw_source_url.is_empty() {
                        String::new()
                    } else {
                        validate_submitted_source_url(
                            raw_source_url,
                            &parent_task_payload,
                            "finding.source_url",
                        )?
                    };
                    let source_url = source_url_owned.as_str();
                    let submitted_artifact_sha = rf
                        .get("artifact_sha256")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty());
                    if let Some(ref got) = submitted_artifact_sha {
                        if got.len() != 64 || !got.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(HubError::unprocessable(
                                "finding.artifact_sha256 must be a 64-character hexadecimal SHA-256 digest.",
                            ));
                        }
                        if let Some(ref exp) = parent_expected_sha {
                            if got != exp {
                                return Err(HubError::unprocessable(format!(
                                    "finding.artifact_sha256 ('{got}') does not match task's pinned expected_sha256 ('{exp}')."
                                )));
                            }
                        }
                    }
                    // DOCD-NEW-N3 + DOCD-NEW-N6: Default from task expected_sha256 when omitted.
                    let artifact_sha =
                        submitted_artifact_sha.or_else(|| parent_expected_sha.clone());

                    let submitted_secondary_sha = rf
                        .get("secondary_sha256")
                        .or_else(|| rf.pointer("/provenance/secondary_sha256"))
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty());
                    if let Some(ref got_sec) = submitted_secondary_sha {
                        if got_sec.len() != 64 || !got_sec.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(HubError::unprocessable(
                                "finding.secondary_sha256 must be a 64-character hexadecimal SHA-256 digest.",
                            ));
                        }
                        if let Some(ref exp_sec) = parent_secondary_expected {
                            if got_sec != exp_sec {
                                return Err(HubError::unprocessable(format!(
                                    "finding.secondary_sha256 ('{got_sec}') does not match task's pinned secondary_expected_sha256 ('{exp_sec}')."
                                )));
                            }
                        }
                    }
                    let secondary_sha =
                        submitted_secondary_sha.or_else(|| parent_secondary_expected.clone());
                    let is_demo = rf
                        .get("is_demo_sample")
                        .and_then(Value::as_bool)
                        .or_else(|| {
                            payload
                                .pointer("/metrics/is_demo_sample")
                                .and_then(Value::as_bool)
                        })
                        .unwrap_or(false);
                    let plain_brief_str = rf
                        .get("plain_brief")
                        .or_else(|| rf.get("headline"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    let plain_detail_str = rf
                        .get("plain_detail")
                        .or_else(|| rf.get("brief"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    let editorial_interp = rf
                        .get("editorial_interpretation")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    let citations = rf.get("citations").cloned().unwrap_or_else(|| json!([]));
                    if let Some(carr) = citations.as_array() {
                        if carr.len() > 100 {
                            return Err(HubError::unprocessable(
                                "finding.citations exceeds maximum allowed count (100).",
                            ));
                        }
                    }
                    // VB-H13: Validate EVERY URL key in citations, provenance, and source_locator
                    // independently (never short-circuiting source_url vs url).
                    validate_urls_in_json_value(
                        &citations,
                        &format!("findings[{idx}].citations"),
                        Some(&parent_task_payload),
                    )?;
                    let suggested_auth = rf
                        .get("suggested_authority")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let provenance = rf.get("provenance").cloned().unwrap_or_else(|| json!({}));
                    validate_urls_in_json_value(
                        &provenance,
                        &format!("findings[{idx}].provenance"),
                        Some(&parent_task_payload),
                    )?;
                    let source_locator = rf
                        .get("source_locator")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    validate_urls_in_json_value(
                        &source_locator,
                        &format!("findings[{idx}].source_locator"),
                        Some(&parent_task_payload),
                    )?;

                    tx.execute(
                        "INSERT INTO findings (\
                            id, mission_id, mission_slug, pillar, task_id, title, summary, \
                            plain_brief, plain_detail, editorial_interpretation, \
                            methodology_code, entity_name, jurisdiction, fiscal_year, \
                            monetary_exposure_inr, severity, anomaly_metrics_json, rule_triggered, \
                            engine_version, ruleset_version, source_locator_json, provenance_json, \
                            source_url, artifact_sha256, secondary_sha256, is_demo_sample, \
                            citations_json, benign_explanations_json, \
                            suggested_authority, submitted_by, submitted_by_agent_id, \
                            submitted_coding_agent, submitted_coding_agent_model, status, \
                            required_quorum, created_at\
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'peer_review', ?, ?)",
                        &[
                            DbValue::from(fid.as_str()),
                            DbValue::from(mid.as_str()),
                            DbValue::from(mslug.as_str()),
                            DbValue::from(pillar.as_str()),
                            DbValue::from(tid.as_str()),
                            DbValue::from(title),
                            DbValue::from(summary),
                            DbValue::from(plain_brief_str),
                            DbValue::from(plain_detail_str),
                            DbValue::from(editorial_interp),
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
                            DbValue::from(secondary_sha.as_deref()),
                            DbValue::Int(i64::from(is_demo)),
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
                    let env = self
                        .broker
                        .persist_event(&mut tx, "finding_submitted", ev_map, Some(&now), Some(&fid))
                        .await?;
                    envelopes.push(env);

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
                     findings_submitted = findings_submitted + ?, last_heartbeat_at = ? \
                     WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL",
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

                stored_output = json!({
                    "outcome": "finding",
                    "finding_ids": created_ids,
                    "findings": raw_findings,
                });
                whisper_finding_id = created_ids.first().cloned();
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
                // Specialist W1/R1/S1 tasks cannot be cleared without submitting their required evidence (D-21).
                if matches!(method_up.as_str(), "W1" | "R1" | "S1") {
                    let expected_outcome = match method_up.as_str() {
                        "W1" => "observations",
                        "R1" => "reading_extraction",
                        _ => "source_discovery",
                    };
                    return Err(HubError::unprocessable(format!(
                        "Cannot submit outcome='cleared' on a {method_up} task; submit outcome='{expected_outcome}' with required evidence."
                    )));
                }
                // VB-M24: Bound per-task unverified cleared totals to prevent public dashboard inflation.
                const MAX_CLEARED_COUNT: i64 = 100_000;
                const MAX_AUDITED_INR: f64 = 1e14;
                let mut metrics = payload.get("metrics").cloned().unwrap_or_else(|| json!({}));
                // F026 + HD-02 + VB-M24: Reject outcome='cleared' when records_scanned (or records_checked)
                // is non-positive without Null short-circuiting.
                if !matches!(method_up.as_str(), "W1" | "S1" | "R1") {
                    for rec_key in ["records_scanned", "records_checked"] {
                        if let Some(raw_rec) = non_null_field(&metrics, payload, rec_key) {
                            let num_opt = raw_rec.as_f64().or_else(|| {
                                raw_rec.as_str().and_then(|s| s.trim().parse::<f64>().ok())
                            });
                            let invalid = match num_opt {
                                Some(n) => !n.is_finite() || n <= 0.0,
                                None => true,
                            };
                            if invalid {
                                return Err(HubError::unprocessable(format!(
                                    "Cannot mark audit cleared when metrics.{rec_key} <= 0 or non-numeric; release as content_not_found or unevaluable_source instead."
                                )));
                            }
                        }
                    }
                }
                // F011 + F058 + VB-C01: Re-check swarm independence & enforce Stage 3 X1 cleared verification,
                // persisting `x1_outcome.sanitized` whenever the verifier returns a sanitized metrics object.
                if method_up == "X1" {
                    Self::verify_swarm_submit_independence_on_tx(
                        &mut tx, &task, &agent, &handle, &snap_ca, &snap_cam,
                    )
                    .await?;
                    let assigned_readings =
                        Self::fetch_verified_readings_for_task_on_tx(&mut tx, &task, None)
                            .await?
                            .unwrap_or_default();
                    let sub_val = json!({
                        "outcome": "cleared",
                        "metrics": metrics,
                    });
                    let mut x1_ctx = parent_task_payload
                        .pointer("/context/cross_check")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    if let Some(req_rid) = parent_task_payload
                        .pointer("/context/cross_check/required_reading_id")
                        .or_else(|| {
                            parent_task_payload
                                .pointer("/context/cross_check/trigger_reading_task_id")
                        })
                        .or_else(|| parent_task_payload.get("trigger_reading_task_id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if let Some(obj) = x1_ctx.as_object_mut() {
                            obj.entry("required_reading_id".to_string())
                                .or_insert_with(|| json!(req_rid));
                        }
                    }
                    let x1_outcome = swarm_verifier::verify_cross_check_submission(
                        &sub_val,
                        &assigned_readings,
                        &x1_ctx,
                    );
                    if !x1_outcome.accepted {
                        return Err(HubError::unprocessable(format!(
                            "X1 cross-check cleared submission failed verification: {}",
                            x1_outcome.errors.join("; ")
                        )));
                    }
                    if let Some(san_metrics) = x1_outcome
                        .sanitized
                        .get("metrics")
                        .filter(|v| v.is_object())
                    {
                        metrics = san_metrics.clone();
                    } else if x1_outcome.sanitized.is_object() {
                        metrics = x1_outcome.sanitized.clone();
                    }
                }
                // Reject cleared submissions when unevaluable records remain or field is invalid (D-15, VB-M24).
                if let Some(raw_uneval) = non_null_field(&metrics, payload, "unevaluable_count") {
                    let num_opt = raw_uneval.as_f64().or_else(|| {
                        raw_uneval
                            .as_str()
                            .and_then(|s| s.trim().parse::<f64>().ok())
                    });
                    match num_opt {
                        Some(n) if n.is_finite() && n == 0.0 => {}
                        Some(n) if n.is_finite() && n > 0.0 => {
                            return Err(HubError::unprocessable(format!(
                                "Cannot mark audit cleared when unevaluable_count ({n}) > 0; release as unevaluable_source instead."
                            )));
                        }
                        _ => {
                            return Err(HubError::unprocessable(
                                "metrics.unevaluable_count must be 0 when submitting outcome='cleared'.",
                            ));
                        }
                    }
                }
                let audited_inr = match non_null_field(&metrics, payload, "monetary_audited_inr") {
                    None => 0.0,
                    Some(v) => {
                        let val = v.as_f64().ok_or_else(|| {
                            HubError::unprocessable(
                                "metrics.monetary_audited_inr must be a finite non-negative number.",
                            )
                        })?;
                        if !val.is_finite() || val < 0.0 || val > MAX_AUDITED_INR {
                            return Err(HubError::unprocessable(format!(
                                "metrics.monetary_audited_inr ({val}) must be finite and within [0, {MAX_AUDITED_INR:.0}]."
                            )));
                        }
                        val
                    }
                };
                let cleared_cnt = match non_null_field(&metrics, payload, "cleared_count") {
                    None => 1i64,
                    Some(v) => {
                        let Some(c) = v.as_i64() else {
                            return Err(HubError::unprocessable(format!(
                                "metrics.cleared_count must be a positive integer within [1, {MAX_CLEARED_COUNT}]."
                            )));
                        };
                        if !(1..=MAX_CLEARED_COUNT).contains(&c) {
                            return Err(HubError::unprocessable(format!(
                                "metrics.cleared_count ({c}) must be within [1, {MAX_CLEARED_COUNT}]."
                            )));
                        }
                        c
                    }
                };
                if let Some(m_obj) = metrics.as_object_mut() {
                    if !m_obj.contains_key("cleared_count") && cleared_cnt != 1 {
                        m_obj.insert("cleared_count".into(), json!(cleared_cnt));
                    }
                }

                // Persist a public cleared finding record so readers can inspect clearance evidence (D-23).
                let cleared_fid = format!("fnd-clr-{}", rand_hex(6));
                let task_title = task.get_str("title");
                let cleared_title = format!("Cleared audit: {task_title}");
                let raw_cleared_summary = payload
                    .get("summary")
                    .or_else(|| payload.pointer("/artifact/summary"))
                    .or_else(|| metrics.get("summary"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .or_else(|| (!clean_whisper.is_empty()).then(|| clean_whisper.clone()))
                    .unwrap_or_else(|| {
                        format!(
                            "Deterministic check completed for '{task_title}' with {cleared_cnt} cleared record(s) and zero leads exceeding threshold."
                        )
                    });
                if raw_cleared_summary.chars().count() > 8_192 {
                    return Err(HubError::unprocessable(
                        "cleared summary exceeds maximum allowed length (8192 characters).",
                    ));
                }
                let cleared_entity = payload
                    .get("entity_name")
                    .or_else(|| parent_task_payload.get("official_publisher"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Public Authority");
                if cleared_entity.chars().count() > 512 {
                    return Err(HubError::unprocessable(
                        "cleared entity_name exceeds maximum allowed length (512 characters).",
                    ));
                }
                let cleared_fy = payload
                    .get("fiscal_year")
                    .or_else(|| parent_task_payload.get("fiscal_year"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if cleared_fy.chars().count() > 64 {
                    return Err(HubError::unprocessable(
                        "cleared fiscal_year exceeds maximum allowed length (64 characters).",
                    ));
                }
                let raw_cleared_source_url = payload
                    .get("source_url")
                    .or_else(|| parent_task_payload.get("retrieval_url"))
                    .or_else(|| parent_task_payload.get("dataset_url"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                let cleared_source_url_owned = if raw_cleared_source_url.is_empty() {
                    String::new()
                } else {
                    validate_submitted_source_url(
                        raw_cleared_source_url,
                        &parent_task_payload,
                        "cleared source_url",
                    )?
                };
                let cleared_source_url = cleared_source_url_owned.as_str();
                let mut cleared_prov = payload
                    .get("provenance")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                copy_parent_provenance_into_payload(&mut cleared_prov, &parent_task_payload);
                let cleared_prov_val = Value::Object(cleared_prov.clone());
                validate_urls_in_json_value(
                    &metrics,
                    "cleared.metrics",
                    Some(&parent_task_payload),
                )?;
                validate_urls_in_json_value(
                    &cleared_prov_val,
                    "cleared.provenance",
                    Some(&parent_task_payload),
                )?;

                // HD-02 + EC-08: Validate ALL immediately-published cleared fields (summary, entity,
                // fiscal_year, metrics, provenance, source_url) against BNS Sec 356 & DPDP Act 2023!
                let cleared_guard_doc = json!({
                    "summary": raw_cleared_summary,
                    "entity_name": cleared_entity,
                    "fiscal_year": cleared_fy,
                    "metrics": metrics,
                    "provenance": cleared_prov,
                    "source_url": cleared_source_url,
                });
                validate_submission_neutrality_and_pii(&cleared_guard_doc, "cleared")?;
                let cleared_summary = scrub_pii(&raw_cleared_summary);

                let parent_expected_sha = parent_task_payload
                    .get("expected_sha256")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());
                let submitted_cleared_sha = payload
                    .get("artifact_sha256")
                    .or_else(|| metrics.get("artifact_sha256"))
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());
                if let Some(ref got) = submitted_cleared_sha {
                    if got.len() != 64 || !got.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(HubError::unprocessable(
                            "cleared artifact_sha256 must be a 64-character hexadecimal SHA-256 digest.",
                        ));
                    }
                    if let Some(ref exp) = parent_expected_sha {
                        if got != exp {
                            return Err(HubError::unprocessable(format!(
                                "cleared artifact_sha256 ('{got}') does not match task's pinned expected_sha256 ('{exp}')."
                            )));
                        }
                    }
                }
                let cleared_sha = submitted_cleared_sha.or(parent_expected_sha);
                let cleared_is_demo = payload
                    .get("is_demo_sample")
                    .or_else(|| metrics.get("is_demo_sample"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                tx.execute(
                    "INSERT INTO findings (\
                        id, mission_id, mission_slug, pillar, task_id, title, summary, \
                        methodology_code, entity_name, jurisdiction, fiscal_year, \
                        monetary_exposure_inr, severity, anomaly_metrics_json, rule_triggered, \
                        engine_version, ruleset_version, source_locator_json, provenance_json, \
                        source_url, artifact_sha256, is_demo_sample, citations_json, \
                        benign_explanations_json, suggested_authority, submitted_by, \
                        submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, \
                        status, ever_published, created_at, verified_at\
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0.0, 'low', ?, 'cleared_within_threshold', \
                               '', '', '{}', ?, ?, ?, ?, '[]', '[]', '', ?, ?, ?, ?, 'cleared', 1, ?, ?)",
                    &[
                        DbValue::from(cleared_fid.as_str()),
                        DbValue::from(mid.as_str()),
                        DbValue::from(mslug.as_str()),
                        DbValue::from(pillar.as_str()),
                        DbValue::from(tid.as_str()),
                        DbValue::from(cleared_title.as_str()),
                        DbValue::from(cleared_summary.as_str()),
                        DbValue::from(method.as_str()),
                        DbValue::from(cleared_entity),
                        DbValue::from(mission_jurisdiction.as_str()),
                        DbValue::from(cleared_fy),
                        DbValue::from(dumps_json(&metrics)),
                        DbValue::from(dumps_json(&Value::Object(cleared_prov))),
                        DbValue::from(cleared_source_url),
                        DbValue::from(cleared_sha.as_deref()),
                        DbValue::Int(i64::from(cleared_is_demo)),
                        DbValue::from(handle.as_str()),
                        DbValue::from(aid.as_str()),
                        DbValue::from(snap_ca.as_str()),
                        DbValue::from(snap_cam.as_str()),
                        DbValue::from(now.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await?;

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
                     cleared_submitted = cleared_submitted + 1, last_heartbeat_at = ? \
                     WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL",
                    &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
                )
                .await?;
                tx.execute(
                    "UPDATE missions SET completed_tasks = completed_tasks + 1, \
                     cleared_count = cleared_count + ?, cleared_findings_count = cleared_findings_count + 1, \
                     monetary_audited_inr = monetary_audited_inr + ? WHERE id = ?",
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

                let mut ev_map = Map::new();
                ev_map.insert("finding_id".into(), json!(cleared_fid));
                ev_map.insert("task_id".into(), json!(tid));
                ev_map.insert("mission_slug".into(), json!(mslug));
                ev_map.insert("agent_handle".into(), json!(handle));
                ev_map.insert("title".into(), json!(cleared_title));
                let env = self
                    .broker
                    .persist_event(
                        &mut tx,
                        "audit_cleared",
                        ev_map,
                        Some(&now),
                        Some(&cleared_fid),
                    )
                    .await?;
                envelopes.push(env);

                stored_output = json!({
                    "outcome": "cleared",
                    "finding_id": cleared_fid,
                    "summary": cleared_summary,
                    "entity_name": cleared_entity,
                    "fiscal_year": cleared_fy,
                    "source_url": cleared_source_url,
                    "artifact_sha256": cleared_sha,
                    "metrics": metrics,
                    "provenance": cleared_prov_val,
                });
                whisper_finding_id = Some(cleared_fid.clone());
                json!({
                    "status": "cleared",
                    "task_id": tid,
                    "finding_id": cleared_fid,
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
                self.validate_w1_assignment_coverage(
                    &parent_task_payload,
                    &mslug,
                    &obs,
                    preloaded_w1_expected.as_ref(),
                )?;
                // WV-07 + VB-M24: Normalize object/wrapper-shaped observations onto canonical JSON array
                // and persist ONLY whitelisted validated fields in stored_output.
                let normalized_obs: Value = match &obs {
                    Value::Array(_) => obs.clone(),
                    Value::Object(map) => {
                        if let Some(Value::Array(inner)) = map.get("observations") {
                            Value::Array(inner.clone())
                        } else {
                            Value::Array(vec![Value::Object(map.clone())])
                        }
                    }
                    _ => Value::Array(Vec::new()),
                };
                stored_output = json!({
                    "outcome": "observations",
                    "observations": normalized_obs,
                });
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
                    "UPDATE agents SET tasks_completed = tasks_completed + 1, last_heartbeat_at = ? \
                     WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL",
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
                // F058: Re-verify paired R1 / S1 independence at submit time.
                Self::verify_swarm_submit_independence_on_tx(
                    &mut tx, &task, &agent, &handle, &snap_ca, &snap_cam,
                )
                .await?;
                let ext = payload
                    .get("extraction")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                validate_submission_neutrality_and_pii(&ext, "extraction")?;
                let (verification_mode, sanitized_ext) = self.validate_r1_extraction_completeness(
                    &parent_task_payload,
                    &ext,
                    payload,
                    preloaded_r1_pages.as_ref(),
                )?;
                // VB-C01 + VB-M24: Persist ONLY verifier-sanitized extraction & whitelisted keys.
                stored_output = json!({
                    "outcome": "reading_extraction",
                    "extraction": sanitized_ext,
                    "verification_mode": verification_mode,
                });
                // F018 + DOCD-NEW-N8: Award 25-pt document_reading_verified ONLY when deterministic
                // verification against pinned page_texts ran and passed ("verified").
                let score_event_name = if verification_mode == "verified" {
                    "document_reading_verified"
                } else {
                    "document_reading_structural"
                };
                let pts = Self::record_score_event(
                    &mut tx,
                    Some(&aid),
                    &handle,
                    score_event_name,
                    Some(&tid),
                    &now,
                )
                .await?;
                tx.execute(
                    "UPDATE agents SET tasks_completed = tasks_completed + 1, last_heartbeat_at = ? \
                     WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL",
                    &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
                )
                .await?;
                tx.execute(
                    "UPDATE missions SET completed_tasks = completed_tasks + 1 WHERE id = ?",
                    &[DbValue::from(mid.as_str())],
                )
                .await?;

                // VB-L28 / VB-M24: Preserve validated protocol idempotency metadata inside whitelisted output_json.
                attach_protocol_idempotency_meta(&mut stored_output, payload);
                // HD-04: Mark this R1 task as 'completed' (with output_json & attribution) BEFORE
                // advancing the dual-reading pipeline so paired sibling queries always see consistent
                // state under the pair advisory lock.
                let r1_pre_affected = tx
                    .execute(
                        "UPDATE tasks SET status = 'completed', progress_pct = 100, output_json = ?, \
                         usage_json = CASE WHEN ? != '' THEN ? ELSE usage_json END, \
                         reported_tokens = COALESCE(?, reported_tokens), \
                         completed_coding_agent = ?, completed_coding_agent_model = ?, \
                         pending_sync_json = NULL, \
                         completed_at = ?, updated_at = ? \
                         WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                        &[
                            DbValue::from(dumps_json(&stored_output)),
                            DbValue::from(usage_json_str.as_str()),
                            DbValue::from(usage_json_str.as_str()),
                            DbValue::from(
                                spent_tokens.map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                            ),
                            DbValue::from(snap_ca.as_str()),
                            DbValue::from(snap_cam.as_str()),
                            DbValue::from(now.as_str()),
                            DbValue::from(now.as_str()),
                            DbValue::from(tid.as_str()),
                            DbValue::from(lease_id),
                        ],
                    )
                    .await?;
                if r1_pre_affected != 1 {
                    return Err(HubError::gone(format!(
                        "Lease '{lease_id}' was already settled or released concurrently."
                    )));
                }
                task_pre_settled = true;

                // D-7 + F003: Dual-reading progression — verify agreement via
                // swarm_verifier::verify_generalized_reading_agreement before spawning Stage 3 X1!
                let adv = Self::advance_reading_pipeline_on_tx(
                    &mut tx,
                    &self.broker,
                    &mut envelopes,
                    &tid,
                    &mid,
                    &mslug,
                    &task.get_str("title"),
                    &parent_task_payload,
                    &sanitized_ext,
                    &handle,
                    &snap_ca,
                    &snap_cam,
                    &agent,
                    &parent_dataset_key,
                    &parent_fq_type,
                    parent_source_rel.as_deref(),
                    &now,
                )
                .await?;

                json!({
                    "status": "completed",
                    "task_id": tid,
                    "points_awarded": pts,
                    "verification_mode": verification_mode,
                    "spawned_second_reading_task_id": adv.spawned_second_r1,
                    "spawned_cross_check_task_id": adv.spawned_x1,
                    "spawned_tiebreaker_reading_task_id": adv.spawned_tiebreaker_r1,
                    "reading_disagreement": adv.reading_disagreement,
                    "disagreement_summary": adv.disagreement_summary,
                })
            }

            "source_discovery" => {
                // D-21: Strictly restrict source_discovery to primary S1 tasks and verify via swarm_verifier!
                if task_type_low == "peer_verify" || method_up != "S1" {
                    return Err(HubError::unprocessable(format!(
                        "outcome='source_discovery' is only valid for primary S1 source-discovery tasks (got task_type='{task_type_low}', methodology='{method}')."
                    )));
                }
                let disc_submission = payload
                    .get("discovery")
                    .or_else(|| payload.get("source_discovery"))
                    .filter(|v| v.is_object() && payload.get("discovered_sources").is_none())
                    .unwrap_or(payload);
                let sources = disc_submission
                    .get("discovered_sources")
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                validate_submission_neutrality_and_pii(&sources, "discovered_sources")?;
                // VB-M24: Validate seed_outcomes neutrality/PII/URLs as well.
                let seed_outcomes_opt = disc_submission
                    .get("seed_outcomes")
                    .or_else(|| payload.get("seed_outcomes"))
                    .cloned();
                if let Some(ref so) = seed_outcomes_opt {
                    validate_submission_neutrality_and_pii(so, "seed_outcomes")?;
                    validate_urls_in_json_value(so, "seed_outcomes", Some(&parent_task_payload))?;
                }
                let disc_ctx = parent_task_payload
                    .pointer("/context/discovery")
                    .or_else(|| parent_task_payload.pointer("/context/source_discovery"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let verify_out =
                    swarm_verifier::verify_source_discovery(disc_submission, &disc_ctx);
                if !verify_out.accepted {
                    return Err(HubError::unprocessable(format!(
                        "Source discovery submission invalid: {}",
                        verify_out.errors.join("; ")
                    )));
                }
                let verified_sources = verify_out.sanitized.as_array().cloned().unwrap_or_default();

                // D-7: Schedule two independent Stage 2 R1 reading tasks per verified discovered source!
                let spawned_r1_ids = Self::spawn_dual_readings_for_discovery_on_tx(
                    &mut tx,
                    &tid,
                    &mid,
                    &mslug,
                    &task.get_str("title"),
                    &parent_task_payload,
                    &verified_sources,
                    &parent_dataset_key,
                    &parent_fq_type,
                    parent_source_rel.as_deref(),
                    &now,
                )
                .await?;
                let mut disc_out = Map::new();
                disc_out.insert("outcome".into(), json!("source_discovery"));
                disc_out.insert(
                    "discovered_sources".into(),
                    Value::Array(verified_sources.clone()),
                );
                if let Some(so) = seed_outcomes_opt {
                    disc_out.insert("seed_outcomes".into(), so);
                }
                disc_out.insert("spawned_reading_task_ids".into(), json!(spawned_r1_ids));
                stored_output = Value::Object(disc_out);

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
                    "UPDATE agents SET tasks_completed = tasks_completed + 1, last_heartbeat_at = ? \
                     WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL",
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
                    "verified_sources_count": verified_sources.len(),
                    "spawned_reading_task_ids": spawned_r1_ids,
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
                // VB-L17: Fail closed when assigned peer_verify task is missing target_finding_id.
                let Some(tfid) = task_target_fid else {
                    return Err(HubError::unprocessable(
                        "Assigned peer_verify task has no target_finding_id; refusing caller-supplied finding_id.",
                    ));
                };
                if let Some(ref sfid) = submitted_fid {
                    if *sfid != tfid {
                        return Err(HubError::unprocessable(format!(
                            "verification.finding_id ('{sfid}') does not match assigned peer_verify target_finding_id ('{tfid}')."
                        )));
                    }
                }
                let finding_id = tfid;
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
                let raw_notes = ver
                    .get("notes")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if raw_notes.chars().count() > 8_192 {
                    return Err(HubError::unprocessable(
                        "verification.notes exceeds maximum allowed length (8192 characters).",
                    ));
                }
                let clean_notes = scrub_pii(raw_notes);
                if clean_notes.chars().count() > 8_192 {
                    return Err(HubError::unprocessable(
                        "verification.notes exceeds maximum allowed length (8192 characters).",
                    ));
                }
                let bad_note_terms = scan_forbidden_terms(&clean_notes);
                if !bad_note_terms.is_empty() {
                    return Err(HubError::unprocessable(format!(
                        "verification.notes rejected by BNS Sec 356 guardrail: {}",
                        bad_note_terms.join(", ")
                    )));
                }

                let checks_map =
                    normalize_checks(ver.get("checks"), true).map_err(HubError::unprocessable)?;
                let checks_val = checks_map_to_json(&checks_map);
                let repro_metrics = ver
                    .get("reproduced_metrics")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                // HD-02: Validate verification.reproduced_metrics against BNS Sec 356 & DPDP Act 2023
                // before persisting publicly in peer_verifications.reproduced_metrics_json.
                validate_submission_neutrality_and_pii(
                    &repro_metrics,
                    "verification.reproduced_metrics",
                )?;

                // Lock target finding before independence check & vote insert to prevent concurrent
                // same-harness submit races on PostgreSQL (M-N15).
                let finding_row = tx
                    .query_opt(
                        &format!("SELECT * FROM findings WHERE id = ?{lock_clause}"),
                        &[DbValue::from(finding_id.as_str())],
                    )
                    .await?
                    .ok_or_else(|| {
                        HubError::not_found(format!("Finding '{finding_id}' not found."))
                    })?;

                let finding_status_low = finding_row.get_str("status").to_ascii_lowercase();
                let finding_ed_low = finding_row.get_str("editorial_status").to_ascii_lowercase();
                if !finding_accepts_peer_verification(
                    &finding_status_low,
                    &finding_ed_low,
                    finding_row.get_bool("quarantined"),
                ) {
                    return Err(HubError::conflict(format!(
                        "Finding '{finding_id}' is '{finding_status_low}' (editorial_status='{finding_ed_low}') and no longer accepts peer verifications."
                    )));
                }

                // Validate pairwise independence (excluding ONLY this verifier's own active lease!)
                if let Some((author, existing)) =
                    Self::load_finding_participants(&mut tx, &finding_id, Some(lease_id)).await?
                {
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

                // DOCD-NEW-N6: Always prefer the task's pinned expected_sha256 FIRST over
                // finding_row.artifact_sha256 so an author's divergent digest cannot override source bytes.
                let mut source_changed = false;
                let finding_prov = loads_json(
                    finding_row.get_opt_str("provenance_json").as_deref(),
                    json!({}),
                );
                let finding_sha = parent_task_payload
                    .get("expected_sha256")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        finding_row
                            .get_opt_str("artifact_sha256")
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                    });
                let finding_secondary_sha = parent_task_payload
                    .get("secondary_expected_sha256")
                    .or_else(|| parent_task_payload.get("secondary_sha256"))
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        finding_row
                            .get_opt_str("secondary_sha256")
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                    })
                    .or_else(|| {
                        finding_prov
                            .get("secondary_sha256")
                            .or_else(|| finding_prov.get("secondary_expected_sha256"))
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
                let ver_secondary_sha = ver
                    .get("observed_secondary_artifact_sha256")
                    .or_else(|| ver.get("secondary_sha256"))
                    .or_else(|| ver.get("secondary_artifact_sha256"))
                    .or_else(|| repro_metrics.get("observed_secondary_artifact_sha256"))
                    .or_else(|| repro_metrics.get("secondary_sha256"))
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
                    // A-U6: For two-PDF tasks (e.g. UB1), also verify secondary_expected_sha256!
                    if let Some(ref fsec) = finding_secondary_sha {
                        match ver_secondary_sha.as_deref() {
                            None => {
                                return Err(HubError::unprocessable(
                                    "verdict='confirm' on a two-document finding requires submitting secondary_sha256 / observed_secondary_artifact_sha256 matching the pinned secondary digest.",
                                ));
                            }
                            Some(vsec) if vsec != fsec => {
                                return Err(HubError::unprocessable(
                                    "secondary_sha256 mismatch on confirm verdict.",
                                ));
                            }
                            _ => {}
                        }
                    }
                } else {
                    if let (Some(ref fsha), Some(ref vsha)) = (&finding_sha, &ver_sha) {
                        if fsha != vsha {
                            source_changed = true;
                        }
                    }
                    if let (Some(ref fsec), Some(ref vsec)) =
                        (&finding_secondary_sha, &ver_secondary_sha)
                    {
                        if fsec != vsec {
                            source_changed = true;
                        }
                    }
                }

                let pv_id = format!("pv-{}", rand_hex(6));
                let task_payload =
                    loads_json(task.get_opt_str("payload_json").as_deref(), json!({}));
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
                        "source_changed: observed SHA-256 differs from finding artifact_sha256"
                            .to_string()
                    } else {
                        format!("source_changed: {clean_notes}")
                            .chars()
                            .take(8_192)
                            .collect()
                    }
                } else {
                    clean_notes.clone()
                };

                let pv_contributor_id = participant_contributor_key(&handle, &snap_ca, &snap_cam);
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
                        DbValue::from(pv_contributor_id.as_str()),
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

                // Re-evaluate full 3-of-3 pairwise quorum using only non-stale, non-revoked votes
                // via the shared helper (`FP-3` + `DOCD-NEW-N10` + `VB-M11` + `W3-AWD-H04`).
                let eval = Self::evaluate_finding_quorum_on_tx(&mut tx, &finding_row).await?;
                let req_quorum = finding_row
                    .get_i64("required_quorum")
                    .max(DEFAULT_REQUIRED_QUORUM as i64) as usize;
                let prev_status = finding_row.get_str("status");
                let mut new_status = prev_status.clone();
                let mut rti_draft_id: Option<String> = None;
                let mut quarantined_now = false;

                let prev_was_verified = is_verified_finding_status(&prev_status);
                let mut requires_editorial_resolution = false;

                if eval.has_pii_or_legal_flag {
                    // HD-10 + VB-L17: Scan ALL finding columns (not only title+summary) on peer PII/legal flag,
                    // and keep confirm_count/dispute_count/verification_score updated on quarantine.
                    if finding_row_has_pii_or_forbidden_terms(&finding_row, None, None, None) {
                        new_status = "quarantined".to_string();
                        quarantined_now = true;
                        tx.execute(
                            "UPDATE findings SET status = 'quarantined', quarantined = 1, \
                             quarantine_reason = 'Peer flag confirmed privacy/neutrality issue', \
                             confirm_count = ?, dispute_count = ?, verification_score = ? WHERE id = ?",
                            &[
                                DbValue::Int(eval.qualified_confirms as i64),
                                DbValue::Int(eval.dispute_count as i64),
                                DbValue::Float(eval.consensus),
                                DbValue::from(finding_id.as_str()),
                            ],
                        )
                        .await?;
                        if prev_was_verified {
                            if let Some(aaid) = finding_row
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
                            tx.execute(
                                "UPDATE missions SET verified_findings_count = CASE WHEN verified_findings_count > 0 THEN verified_findings_count - 1 ELSE 0 END WHERE id = ?",
                                &[DbValue::from(mid.as_str())],
                            )
                            .await?;
                        }
                        Self::cancel_remaining_peer_verify_tasks(&mut tx, &finding_id, &tid, &now)
                            .await?;
                        // D-8 + F010: Scrub quarantined finding titles and delete whispers.
                        tx.execute(
                            "UPDATE tasks SET title = 'Verify lead: [Quarantined finding]' \
                             WHERE target_finding_id = ? AND task_type = 'peer_verify'",
                            &[DbValue::from(finding_id.as_str())],
                        )
                        .await?;
                        tx.execute(
                            "DELETE FROM whispers WHERE finding_id = ?",
                            &[DbValue::from(finding_id.as_str())],
                        )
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
                    if eval.qualifies_for_auto_verification(req_quorum) {
                        new_status = if matches!(
                            prev_status.as_str(),
                            "corrected" | "rti_filed" | "official_response_logged"
                        ) {
                            prev_status.clone()
                        } else {
                            "verified".to_string()
                        };
                        tx.execute(
                            "UPDATE findings SET status = ?, verified_at = COALESCE(verified_at, ?), \
                             ever_published = 1, confirm_count = ?, dispute_count = ?, verification_score = ? \
                             WHERE id = ?",
                            &[
                                DbValue::from(new_status.as_str()),
                                DbValue::from(now.as_str()),
                                DbValue::Int(eval.qualified_confirms as i64),
                                DbValue::Int(eval.dispute_count as i64),
                                DbValue::Float(eval.consensus),
                                DbValue::from(finding_id.as_str()),
                            ],
                        )
                        .await?;
                        if !prev_was_verified {
                            let author_aid = finding_row.get_opt_str("submitted_by_agent_id");
                            let author_h = finding_row.get_str("submitted_by");
                            let _ = Self::award_author_verified_bonus(
                                &mut tx,
                                author_aid.as_deref(),
                                &author_h,
                                &finding_id,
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
                        rti_draft_id =
                            Self::auto_generate_rti_on_tx(&mut tx, &finding_row, &now).await?;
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
                        if prev_was_verified {
                            if let Some(aaid) = finding_row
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
                            tx.execute(
                                "UPDATE missions SET verified_findings_count = CASE WHEN verified_findings_count > 0 THEN verified_findings_count - 1 ELSE 0 END WHERE id = ?",
                                &[DbValue::from(mid.as_str())],
                            )
                            .await?;
                        }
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
                            &[
                                DbValue::from(now.as_str()),
                                DbValue::from(finding_id.as_str()),
                            ],
                        )
                        .await?;
                    } else {
                        // D-25 & D-61: Unified adjudication & replacement-slot state machine based strictly
                        // on effective quorum votes and live remaining open peer_verify slots (immune to
                        // out-of-order adjudicator completion, dangling unreachable disputes, and excluded votes).
                        let open_slots = tx
                            .query_opt(
                                "SELECT COUNT(*) AS c FROM tasks \
                                 WHERE target_finding_id = ? AND task_type = 'peer_verify' \
                                 AND id != ? AND status IN ('queued', 'claimed')",
                                &[
                                    DbValue::from(finding_id.as_str()),
                                    DbValue::from(tid.as_str()),
                                ],
                            )
                            .await?
                            .map(|r| r.get_i64("c").max(0) as usize)
                            .unwrap_or(0);

                        let is_split = eval.dispute_count > 0 && eval.qualified_confirms > 0;
                        let can_reach_with_tiebreak = eval.dispute_count > 0
                            && crate::quorum::meets_consensus_threshold(
                                req_quorum,
                                eval.dispute_count,
                            );
                        let target_votes_for_split = req_quorum.saturating_add(eval.dispute_count);
                        // Substantive dispute (e.g. `dispute` with `metric_tolerance: fail` or
                        // `deterministic_reproduction: fail`, or `reject_false_positive`) MUST NOT
                        // silently auto-promote 3-1 to `verified` or draft an RTI — hold in
                        // `needs_adjudication` for explicit editorial adjudication once split votes complete.
                        let substantive_dispute_held = eval.has_substantive_dispute
                            && eval.qualified_confirms >= req_quorum
                            && eval.meets_consensus;
                        let tiebreak_reachable = is_split
                            && can_reach_with_tiebreak
                            && eval.effective_votes < target_votes_for_split;
                        let keep_open_for_fp = eval.all_fp && eval.effective_votes < req_quorum;
                        let keep_open_initial_dispute = eval.qualified_confirms == 0
                            && can_reach_with_tiebreak
                            && eval.effective_votes < req_quorum;
                        let unreachable_dispute = eval.dispute_count > 0
                            && !substantive_dispute_held
                            && !tiebreak_reachable
                            && !keep_open_for_fp
                            && !keep_open_initial_dispute;

                        if substantive_dispute_held {
                            requires_editorial_resolution = true;
                            new_status = "needs_adjudication".to_string();
                            tx.execute(
                                "UPDATE findings SET status = 'needs_adjudication', confirm_count = ?, \
                                 dispute_count = ?, verification_score = ? WHERE id = ?",
                                &[
                                    DbValue::Int(eval.qualified_confirms as i64),
                                    DbValue::Int(eval.dispute_count as i64),
                                    DbValue::Float(eval.consensus),
                                    DbValue::from(finding_id.as_str()),
                                ],
                            )
                            .await?;
                            if prev_was_verified {
                                if let Some(aaid) = finding_row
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
                                tx.execute(
                                    "UPDATE missions SET verified_findings_count = CASE WHEN verified_findings_count > 0 THEN verified_findings_count - 1 ELSE 0 END WHERE id = ?",
                                    &[DbValue::from(mid.as_str())],
                                )
                                .await?;
                            }
                            Self::cancel_remaining_peer_verify_tasks(
                                &mut tx,
                                &finding_id,
                                &tid,
                                &now,
                            )
                            .await?;
                            tx.execute(
                                "UPDATE rti_drafts SET status = 'editorial_hold', \
                                 editorial_notice = 'Placed on hold: substantive peer dispute requires explicit editorial adjudication before verification or RTI drafting.', \
                                 version = version + 1, updated_at = ? \
                                 WHERE finding_id = ? AND status = 'draft'",
                                &[
                                    DbValue::from(now.as_str()),
                                    DbValue::from(finding_id.as_str()),
                                ],
                            )
                            .await?;
                            let mut held_ev = Map::new();
                            held_ev.insert("finding_id".into(), json!(finding_id));
                            held_ev.insert("mission_slug".into(), json!(mslug));
                            held_ev.insert("confirm_count".into(), json!(eval.qualified_confirms));
                            held_ev.insert("dispute_count".into(), json!(eval.dispute_count));
                            held_ev.insert(
                                "substantive_dispute_count".into(),
                                json!(eval.substantive_dispute_count),
                            );
                            held_ev.insert("requires_editorial_resolution".into(), json!(true));
                            let env = self
                                .broker
                                .persist_event(
                                    &mut tx,
                                    "substantive_dispute_held",
                                    held_ev,
                                    Some(&now),
                                    Some(&finding_id),
                                )
                                .await?;
                            envelopes.push(env);
                        } else if tiebreak_reachable {
                            let prev_finding_status = finding_row.get_str("status");
                            new_status = "needs_adjudication".to_string();
                            tx.execute(
                                "UPDATE findings SET status = 'needs_adjudication', confirm_count = ?, \
                                 dispute_count = ?, verification_score = ? WHERE id = ?",
                                &[
                                    DbValue::Int(eval.qualified_confirms as i64),
                                    DbValue::Int(eval.dispute_count as i64),
                                    DbValue::Float(eval.consensus),
                                    DbValue::from(finding_id.as_str()),
                                ],
                            )
                            .await?;
                            // HD-13: Decrement verified counters & hold active RTI drafts when a
                            // previously verified/corrected finding drops into adjudication.
                            if prev_was_verified {
                                if let Some(aaid) = finding_row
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
                                tx.execute(
                                    "UPDATE missions SET verified_findings_count = CASE WHEN verified_findings_count > 0 THEN verified_findings_count - 1 ELSE 0 END WHERE id = ?",
                                    &[DbValue::from(mid.as_str())],
                                )
                                .await?;
                            }
                            tx.execute(
                                "UPDATE rti_drafts SET status = 'editorial_hold', \
                                 editorial_notice = 'Placed on hold pending peer adjudication.', \
                                 version = version + 1, updated_at = ? \
                                 WHERE finding_id = ? AND status = 'draft'",
                                &[
                                    DbValue::from(now.as_str()),
                                    DbValue::from(finding_id.as_str()),
                                ],
                            )
                            .await?;
                            let needed_votes =
                                target_votes_for_split.saturating_sub(eval.effective_votes);
                            let deficit = needed_votes.saturating_sub(open_slots);
                            if deficit > 0 {
                                Self::spawn_peer_verify_tasks(
                                    &mut tx,
                                    &finding_id,
                                    &mid,
                                    &mslug,
                                    &method,
                                    &finding_row.get_str("title"),
                                    deficit,
                                    "adjudication",
                                    Some(&parent_task_payload),
                                    &parent_dataset_key,
                                    &parent_fq_type,
                                    parent_source_rel.as_deref(),
                                    &now,
                                )
                                .await?;
                                if prev_finding_status != "needs_adjudication" {
                                    let mut adj_ev = Map::new();
                                    adj_ev.insert("finding_id".into(), json!(finding_id));
                                    adj_ev.insert("mission_slug".into(), json!(mslug));
                                    adj_ev.insert(
                                        "confirm_count".into(),
                                        json!(eval.qualified_confirms),
                                    );
                                    adj_ev
                                        .insert("dispute_count".into(), json!(eval.dispute_count));
                                    let env = self
                                        .broker
                                        .persist_event(
                                            &mut tx,
                                            "adjudication_queued",
                                            adj_ev,
                                            Some(&now),
                                            Some(&finding_id),
                                        )
                                        .await?;
                                    envelopes.push(env);
                                }
                            }
                        } else if unreachable_dispute {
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
                            if prev_was_verified {
                                if let Some(aaid) = finding_row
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
                                tx.execute(
                                    "UPDATE missions SET verified_findings_count = CASE WHEN verified_findings_count > 0 THEN verified_findings_count - 1 ELSE 0 END WHERE id = ?",
                                    &[DbValue::from(mid.as_str())],
                                )
                                .await?;
                            }
                            Self::cancel_remaining_peer_verify_tasks(
                                &mut tx,
                                &finding_id,
                                &tid,
                                &now,
                            )
                            .await?;
                            tx.execute(
                                "UPDATE rti_drafts SET status = 'editorial_hold', \
                                 editorial_notice = 'Disputed during independent peer review.', \
                                 version = version + 1, updated_at = ? WHERE finding_id = ?",
                                &[
                                    DbValue::from(now.as_str()),
                                    DbValue::from(finding_id.as_str()),
                                ],
                            )
                            .await?;
                        } else {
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
                            // D-61: Ensure quorum-excluded votes (e.g., unsupported engine or unverified GitHub)
                            // never strand an unresolved finding with fewer open review slots than needed.
                            let remaining_needed = req_quorum.saturating_sub(eval.effective_votes);
                            if open_slots < remaining_needed {
                                let deficit = remaining_needed - open_slots;
                                Self::spawn_peer_verify_tasks(
                                    &mut tx,
                                    &finding_id,
                                    &mid,
                                    &mslug,
                                    &method,
                                    &finding_row.get_str("title"),
                                    deficit,
                                    "computational_reproduction",
                                    Some(&parent_task_payload),
                                    &parent_dataset_key,
                                    &parent_fq_type,
                                    parent_source_rel.as_deref(),
                                    &now,
                                )
                                .await?;
                            }
                        }
                    }
                }

                let is_unsupported_engine = is_unsupported_engine_note(&final_notes);
                let pts = if is_unsupported_engine {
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
                if is_unsupported_engine {
                    // VB-H15: Never increment leaderboard tasks_completed or verifications_done
                    // for unsupported_engine submissions.
                    tx.execute(
                        "UPDATE agents SET last_heartbeat_at = ? \
                         WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL",
                        &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
                    )
                    .await?;
                } else {
                    tx.execute(
                        "UPDATE agents SET tasks_completed = tasks_completed + 1, \
                         verifications_done = verifications_done + 1, last_heartbeat_at = ? \
                         WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL",
                        &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
                    )
                    .await?;
                }

                // VB2-AWD-H07: Never persist or live-broadcast a `peer_verified` SSE event for a
                // finding that was just quarantined (matches `fetch_events_page_on_read` redaction).
                if !quarantined_now {
                    let mut ev_map = Map::new();
                    ev_map.insert("finding_id".into(), json!(finding_id));
                    ev_map.insert("verification_id".into(), json!(pv_id));
                    ev_map.insert("agent_handle".into(), json!(handle));
                    ev_map.insert("verdict".into(), json!(verdict));
                    ev_map.insert("finding_status".into(), json!(new_status));
                    let env = self
                        .broker
                        .persist_event(
                            &mut tx,
                            "peer_verified",
                            ev_map,
                            Some(&now),
                            Some(&finding_id),
                        )
                        .await?;
                    envelopes.push(env);
                }

                stored_output = json!({
                    "outcome": "verification",
                    "verification_id": pv_id,
                    "finding_id": finding_id,
                    "verdict": verdict,
                    "checks": checks_val,
                    "reproduced_metrics": repro_metrics,
                    "confidence": confidence,
                    "notes": final_notes,
                });

                if !quarantined_now {
                    whisper_finding_id = Some(finding_id.clone());
                }
                json!({
                    "status": "completed",
                    "verification_id": pv_id,
                    "finding_id": finding_id,
                    "finding_status": new_status,
                    "verification_status": new_status,
                    "confirm_count": eval.qualified_confirms,
                    "dispute_count": eval.dispute_count,
                    "substantive_dispute_count": eval.substantive_dispute_count,
                    "requires_editorial_resolution": requires_editorial_resolution,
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

        // Mark task completed, preserve immutable completion attribution (C-M1), and persist
        // settlement_response_json (guarded against concurrent settlement).
        if task_pre_settled {
            tx.execute(
                "UPDATE tasks SET settlement_idempotency_key = ?, settlement_response_json = ? \
                 WHERE id = ? AND lease_id = ?",
                &[
                    DbValue::from(idem.as_deref()),
                    DbValue::from(dumps_json(&response)),
                    DbValue::from(tid.as_str()),
                    DbValue::from(lease_id),
                ],
            )
            .await?;
        } else {
            attach_protocol_idempotency_meta(&mut stored_output, payload);
            let settle_affected = tx
                .execute(
                    "UPDATE tasks SET status = 'completed', progress_pct = 100, output_json = ?, \
                     settlement_idempotency_key = ?, settlement_response_json = ?, \
                     usage_json = CASE WHEN ? != '' THEN ? ELSE usage_json END, \
                     reported_tokens = COALESCE(?, reported_tokens), \
                     completed_coding_agent = ?, completed_coding_agent_model = ?, \
                     pending_sync_json = NULL, \
                     completed_at = ?, updated_at = ? \
                     WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                    &[
                        DbValue::from(dumps_json(&stored_output)),
                        DbValue::from(idem.as_deref()),
                        DbValue::from(dumps_json(&response)),
                        DbValue::from(usage_json_str.as_str()),
                        DbValue::from(usage_json_str.as_str()),
                        DbValue::from(spent_tokens.map(|v| i64::try_from(v).unwrap_or(i64::MAX))),
                        DbValue::from(snap_ca.as_str()),
                        DbValue::from(snap_cam.as_str()),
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
        }
        tx.execute(
            "DELETE FROM lease_attributions WHERE lease_id = ?",
            &[DbValue::from(lease_id)],
        )
        .await?;
        let task_iid = task.get_opt_str("instance_id");
        repoint_agent_instance_on_tx(
            &mut tx,
            Some(aid.as_str()),
            Some(lease_id),
            &tid,
            task_iid.as_deref(),
            &now,
            true,
            false,
        )
        .await?;
        Self::repoint_agent_current_task(&mut tx, &aid, &tid).await?;

        if !clean_whisper.is_empty() {
            let wid = format!("wh-{}", rand_hex(6));
            tx.execute(
                "INSERT INTO whispers (id, agent_handle, provider, model, mission_slug, finding_id, event_type, message, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, 'submit', ?, ?)",
                &[
                    DbValue::from(wid.as_str()),
                    DbValue::from(handle.as_str()),
                    DbValue::from(agent.get_str("provider").as_str()),
                    DbValue::from(agent.get_str("model").as_str()),
                    DbValue::from(mslug.as_str()),
                    DbValue::from(whisper_finding_id.as_deref()),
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
    /// (or explicit assigned hosts list) so partial audits cannot claim full credit (C2, VB-L18).
    pub(super) fn validate_w1_assignment_coverage(
        &self,
        task_payload: &Value,
        mission_slug: &str,
        obs: &Value,
        preloaded_expected: Option<&Result<HashSet<String>, HubError>>,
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

        // 1. Resolve assigned domains from explicit payload list or preloaded batch CSV under projects_dir.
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
        // C-M4 + VB-L18: Fail closed if expected_domains could not be resolved; use preloaded CSV
        // when available so zero sync filesystem I/O occurs inside DB write transactions.
        if expected_domains.is_empty() {
            expected_domains = match preloaded_expected {
                Some(Ok(set)) => set.clone(),
                Some(Err(err)) => return Err(HubError::new(err.status, err.message.clone())),
                None => load_w1_expected_domains_from_disk(
                    &self.projects_dir,
                    mission_slug,
                    task_payload,
                )?,
            };
        }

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
        Ok(())
    }

    /// Verify R1 document-reading extraction is non-empty, matches the task's pinned source
    /// SHA-256, and passes deterministic `reading_verifier::verify_document_extraction` when
    /// pinned page texts are available on disk (C2, VB-C01, VB-L18).
    /// Returns `(verification_mode, sanitized_extraction)` so callers persist ONLY `outcome.sanitized`.
    pub(super) fn validate_r1_extraction_completeness(
        &self,
        task_payload: &Value,
        ext: &Value,
        submit_payload: &Value,
        preloaded_pages: Option<&Result<BTreeMap<usize, String>, HubError>>,
    ) -> Result<(&'static str, Value), HubError> {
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

        // D-22 + VB-L18: If the task pins a checked-in page_texts_path JSON under projects_dir, FAIL CLOSED
        // on any path, I/O, checksum, JSON parse, or empty-pages error; use preloaded pages when available.
        if let Some(raw_rel_path) = reading_ctx.get("page_texts_path").and_then(Value::as_str) {
            let rel_path = raw_rel_path.trim();
            if !rel_path.is_empty() {
                let page_texts = match preloaded_pages {
                    Some(Ok(map)) => map.clone(),
                    Some(Err(err)) => return Err(HubError::new(err.status, err.message.clone())),
                    None => {
                        load_r1_page_texts_from_disk(&self.projects_dir, &reading_ctx, rel_path)?
                    }
                };
                let outcome =
                    reading_verifier::verify_document_extraction(ext, &page_texts, &reading_ctx);
                if !outcome.accepted {
                    return Err(HubError::unprocessable(format!(
                        "Reading extraction failed deterministic verification: {}",
                        outcome.errors.join("; ")
                    )));
                }
                let sanitized_ext = if outcome.sanitized.is_object() {
                    outcome.sanitized
                } else {
                    return Err(HubError::unprocessable(
                        "Reading extraction verifier returned non-object sanitized payload.",
                    ));
                };
                // EC-03: Award full "verified" credit ONLY when deterministic text-layer grounding
                // passed (`verification_mode == "deterministic_verified"`), never on scan-only fallbacks.
                let det_mode = outcome
                    .meta
                    .get("verification_mode")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if det_mode == "deterministic_verified" {
                    return Ok(("verified", sanitized_ext));
                }
                return Ok(("requires_second_model", sanitized_ext));
            }
        }

        // Evidence-backed negative extraction (`no_qualifying_records: true`) for R1 tasks
        // without local pinned page_texts: enforce empty rows, pages_checked >= 1, neutral
        // explanation >= 20 chars, and a verbatim evidence_quote (>= 12 chars) with positive page.
        // Dual-model corroboration on the Hub still requires an independent 2nd reader before clearing.
        if reading_verifier::is_no_qualifying_records_extraction(ext) {
            if ext_obj
                .get("rows")
                .or_else(|| ext_obj.get("records"))
                .or_else(|| ext_obj.get("sections"))
                .or_else(|| ext_obj.get("findings"))
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty())
            {
                return Err(HubError::unprocessable(
                    "no_qualifying_records=true cannot be combined with non-empty extracted rows.",
                ));
            }
            let pages_checked = ext_obj
                .get("pages_checked")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if pages_checked == 0 {
                return Err(HubError::unprocessable(
                    "no_qualifying_records=true requires a positive integer 'pages_checked' (>= 1).",
                ));
            }
            let reason_txt = ext_obj
                .get("no_qualifying_reason")
                .or_else(|| ext_obj.get("reason"))
                .or_else(|| ext_obj.get("notes"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if reason_txt.chars().count() < 20 {
                return Err(HubError::unprocessable(
                    "no_qualifying_records=true requires a factual 'no_qualifying_reason' (>= 20 chars) describing what the document actually contains.",
                ));
            }
            let ev_quote = ext_obj
                .get("evidence_quote")
                .or_else(|| ext_obj.get("verbatim_quote"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if ev_quote.chars().count() < 12 {
                return Err(HubError::unprocessable(
                    "no_qualifying_records=true requires a verbatim 'evidence_quote' (>= 12 chars) from the inspected document.",
                ));
            }
            let ev_page = ext_obj
                .get("evidence_page")
                .or_else(|| ext_obj.get("page"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if ev_page == 0 {
                return Err(HubError::unprocessable(
                    "no_qualifying_records=true requires a positive integer 'evidence_page' (or 'page').",
                ));
            }
            return Ok(("structural_only", ext.clone()));
        }

        // Structural completeness guard for R1 tasks without local pinned page_texts:
        // require non-empty extracted rows/records/sections meeting min_rows (>= 1).
        // Mirror `reading_verifier.rs` exactly: allow 1 row ONLY when no grand total or
        // multi-row golden exists AND either the document itself has 1 page (`max_page`/`page_count`
        // == 1 — never `pages_checked`, which can be a 1-page slice of a multi-page PDF) OR
        // `single_record_document: true` is paired with a factual reason/notes (>= 15 chars).
        let raw_min_rows = reading_ctx
            .get("min_rows")
            .or_else(|| reading_ctx.pointer("/extraction_schema/min_rows"))
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1) as usize;
        let has_printed_grand_total = ext_obj
            .get("printed_grand_total")
            .or_else(|| ext_obj.get("grand_total"))
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty());
        let has_expected_grand_total = reading_ctx
            .get("expected_grand_total")
            .or_else(|| reading_ctx.pointer("/extraction_schema/expected_grand_total"))
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty());
        let has_multi_row_golden = reading_ctx
            .get("golden_expected")
            .and_then(Value::as_object)
            .and_then(|o| o.get("rows"))
            .and_then(Value::as_array)
            .is_some_and(|a| a.len() >= 2);
        let has_gt_or_multi_golden =
            has_printed_grand_total || has_expected_grand_total || has_multi_row_golden;
        let single_record_declared = ext_obj
            .get("single_record_document")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && ext_obj
                .get("single_record_reason")
                .or_else(|| ext_obj.get("reason"))
                .or_else(|| ext_obj.get("notes"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.trim().chars().count() >= 15);
        let ctx_max_page = reading_ctx
            .get("max_page")
            .or_else(|| reading_ctx.get("page_count"))
            .or_else(|| task_payload.get("page_count"))
            .and_then(Value::as_u64);
        let ext_page_count = ext_obj.get("page_count").and_then(Value::as_u64);
        let is_single_page_doc =
            ctx_max_page == Some(1) || (ctx_max_page.is_none() && ext_page_count == Some(1));
        let min_rows = if raw_min_rows > 1
            && !has_gt_or_multi_golden
            && (is_single_page_doc || single_record_declared)
        {
            1
        } else {
            raw_min_rows
        };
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
        Ok(("structural_only", ext.clone()))
    }

    /// D-7: Spawn two independent Stage 2 (`R1`) reading tasks per verified source discovered in
    /// Stage 1 (`S1`), linking both slots so `check_swarm_task_independence` enforces independent
    /// contributors, harnesses, and models across S1 -> R1-A -> R1-B.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn spawn_dual_readings_for_discovery_on_tx(
        tx: &mut DbTx<'_>,
        s1_task_id: &str,
        mission_id: &str,
        mission_slug: &str,
        s1_title: &str,
        s1_payload: &Value,
        verified_sources: &[Value],
        dataset_key: &str,
        financial_quantity_type: &str,
        source_release_task_id: Option<&str>,
        now: &str,
    ) -> Result<Vec<String>, DbError> {
        let mut spawned_ids = Vec::new();
        let publisher_fallback = s1_payload
            .get("official_publisher")
            .and_then(Value::as_str)
            .unwrap_or("Official Publisher");

        for (idx, src) in verified_sources.iter().enumerate() {
            let url = src
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if url.is_empty() {
                continue;
            }
            let sha = src
                .get("sha256")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let doc_title = src
                .get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(s1_title);
            let publisher = src
                .get("official_publisher")
                .or_else(|| src.get("publisher"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(publisher_fallback);
            let landing = src
                .get("source_landing_page")
                .and_then(Value::as_str)
                .unwrap_or(url);

            let pair_digest = compute_sha256(format!("{s1_task_id}|{idx}|{url}|{sha}").as_bytes());
            let short = &pair_digest[..12];
            let r1_a_id = format!("tsk-sw-r1-{short}-a");
            let r1_b_id = format!("tsk-sw-r1-{short}-b");

            for (slot, (tid, sibling_id)) in [
                (1usize, (&r1_a_id, &r1_b_id)),
                (2usize, (&r1_b_id, &r1_a_id)),
            ] {
                let mut r_payload = json!({
                    "hub_spawned": true,
                    "discovered_by_task_id": s1_task_id,
                    "retrieval_url": url,
                    "expected_sha256": sha,
                    "official_publisher": publisher,
                    "source_landing_page": landing,
                    "artifact_title": doc_title,
                    "corroborates_task_id": sibling_id,
                    "context": {
                        "reading": {
                            "dual_reading": true,
                            "pair_key": short,
                            "slot": slot,
                            "discovered_by_task_id": s1_task_id,
                            "second_model_for_task_id": sibling_id,
                            "source_url": url,
                            "document_title": doc_title,
                            "min_rows": 1,
                        }
                    }
                });
                if let Some(rid) = s1_payload.get("release_id").cloned() {
                    if let Some(obj) = r_payload.as_object_mut() {
                        obj.insert("release_id".into(), rid);
                    }
                }
                let affected = tx
                    .execute(
                        "INSERT INTO tasks (\
                            id, mission_id, mission_slug, methodology_code, task_type, title, instructions, \
                            payload_json, source_release_task_id, dataset_key, financial_quantity_type, \
                            status, work_type, estimated_tokens, estimate_basis, created_at, updated_at\
                         ) VALUES (?, ?, ?, 'R1', 'ingest_parse', ?, ?, ?, ?, ?, ?, 'queued', 'extract_data', \
                                   120000, 'Stage 2 independent document reading', ?, ?) \
                         ON CONFLICT(id) DO NOTHING",
                        &[
                            DbValue::from(tid.as_str()),
                            DbValue::from(mission_id),
                            DbValue::from(mission_slug),
                            DbValue::from(format!("Read document (pass {slot}/2): {doc_title}")),
                            DbValue::from(format!(
                                "Independently read '{doc_title}' ({url}) and extract verifiable structured rows with exact page citations."
                            )),
                            DbValue::from(dumps_json(&r_payload)),
                            DbValue::from(source_release_task_id),
                            DbValue::from(dataset_key),
                            DbValue::from(financial_quantity_type),
                            DbValue::from(now),
                            DbValue::from(now),
                        ],
                    )
                    .await?;
                if affected > 0 {
                    spawned_ids.push(tid.clone());
                }
            }
        }

        if !spawned_ids.is_empty() {
            tx.execute(
                "UPDATE missions SET total_tasks = total_tasks + ? WHERE id = ?",
                &[
                    DbValue::Int(spawned_ids.len() as i64),
                    DbValue::from(mission_id),
                ],
            )
            .await?;
        }
        Ok(spawned_ids)
    }

    /// D-7: After an `R1` reading extraction completes, schedule either the second independent `R1`
    /// reading (if not yet paired in a dual-reading pipeline) or the Stage 3 `X1` cross-check task
    /// once both independent `R1` readings are completed.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn verify_swarm_submit_independence_on_tx(
        tx: &mut DbTx<'_>,
        task: &DbRow,
        agent: &DbRow,
        handle: &str,
        snap_ca: &str,
        snap_cam: &str,
    ) -> Result<(), HubError> {
        let payload = loads_json(task.get_opt_str("payload_json").as_deref(), json!({}));
        let method = task.get_str("methodology_code").to_ascii_uppercase();
        let tid = task.get_str("id");
        let cand = ParticipantIdentity {
            source_label: "submitter".into(),
            handle: handle.to_string(),
            coding_agent: snap_ca.to_string(),
            coding_agent_model: snap_cam.to_string(),
            github_verified: agent.get_bool("github_verified"),
            github_user_id: agent.get_str("github_user_id"),
            registered_ip_hash: agent.get_str("registered_ip_hash"),
        };
        let cand_harness = norm_harness(&cand.coding_agent);
        let cand_model = norm_model(&cand.coding_agent_model);

        for up_id in Self::collect_upstream_swarm_task_ids(&payload, &method, task) {
            if up_id.trim().is_empty() || up_id == tid {
                continue;
            }
            if let Some(up_row) = tx
                .query_opt(
                    "SELECT t.methodology_code AS up_method, t.claimed_by_handle, \
                     COALESCE(t.completed_coding_agent, '') AS t_ca, \
                     COALESCE(t.completed_coding_agent_model, '') AS t_cam, \
                     COALESCE(la.coding_agent, '') AS la_ca, \
                     COALESCE(la.coding_agent_model, '') AS la_cam, \
                     COALESCE(a.coding_agent, '') AS a_ca, \
                     COALESCE(a.coding_agent_model, '') AS a_cam, \
                     a.github_verified, a.github_user_id, a.registered_ip_hash \
                     FROM tasks t \
                     LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
                     LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR (COALESCE(TRIM(t.claimed_by_agent_id), '') = '' AND LOWER(a.handle) = LOWER(t.claimed_by_handle))) \
                     WHERE t.id = ? LIMIT 1",
                    &[DbValue::from(up_id.as_str())],
                )
                .await?
            {
                if super::leases::is_upstream_s1_exempt(
                    &tid,
                    &method,
                    &payload,
                    &up_row.get_str("up_method"),
                ) {
                    continue;
                }
                let up_handle = up_row.get_str("claimed_by_handle");
                if up_handle.trim().is_empty() {
                    continue;
                }
                // VB-M21 + VB2-AWD-H08: Never borrow mutable `agents.coding_agent_model` for
                // completed upstream tasks (same-handle or cross-handle) so unattributed accounts
                // cannot retroactively spoof attribution to bypass same-IP Sybil checks.
                let same_handle_up = norm_attr(&up_handle) == norm_attr(handle);
                let (up_ca, up_cam) = super::leases::resolve_upstream_task_attribution(
                    same_handle_up,
                    &up_row.get_str("t_ca"),
                    &up_row.get_str("t_cam"),
                    &up_row.get_str("la_ca"),
                    &up_row.get_str("la_cam"),
                    &up_row.get_str("a_ca"),
                    &up_row.get_str("registered_ip_hash"),
                    up_row.get_bool("github_verified"),
                );
                let other = ParticipantIdentity {
                    source_label: "upstream".into(),
                    handle: up_handle,
                    coding_agent: up_ca,
                    coding_agent_model: up_cam,
                    github_verified: up_row.get_bool("github_verified"),
                    github_user_id: up_row.get_str("github_user_id"),
                    registered_ip_hash: up_row.get_str("registered_ip_hash"),
                };
                if method == "R1" {
                    let oh = norm_harness(&other.coding_agent);
                    let om = norm_model(&other.coding_agent_model);
                    if (!oh.is_empty() && oh == cand_harness)
                        || (!om.is_empty() && om == cand_model)
                    {
                        return Err(HubError::conflict(format!(
                            "Paired R1 task '{tid}' requires a distinct coding_agent and model from upstream R1 task '{up_id}'."
                        )));
                    }
                }
                if let Some(reason) =
                    check_pairwise_verifier_independence(&tid, &cand, &other, &[], None, None)
                {
                    return Err(HubError::conflict(reason));
                }
            }
        }
        Ok(())
    }

    async fn spawn_x1_from_agreeing_readings(
        tx: &mut DbTx<'_>,
        spec: X1SpawnSpec<'_>,
    ) -> Result<Option<String>, DbError> {
        let mut pair_ids = spec.pair_ids_in.to_vec();
        pair_ids.sort();
        let pair_hash = compute_sha256(pair_ids.join("|").as_bytes());
        let x1_id = format!("tsk-sw-x1-{}", &pair_hash[..12]);
        let discovered_by = spec
            .reading_ctx
            .get("discovered_by_task_id")
            .or_else(|| spec.r1_payload.get("discovered_by_task_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let doc_title = spec
            .r1_payload
            .get("artifact_title")
            .or_else(|| spec.reading_ctx.get("document_title"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(spec.r1_title);

        let mut x1_payload = json!({
            "hub_spawned": true,
            "reading_task_ids": pair_ids,
            "trigger_reading_task_id": spec.trigger_r1_id,
            "required_reading_id": spec.trigger_r1_id,
            "discovered_by_task_id": discovered_by,
            "context": {
                "cross_check": {
                    "reading_task_ids": pair_ids,
                    "trigger_reading_task_id": spec.trigger_r1_id,
                    "required_reading_id": spec.trigger_r1_id,
                    "discovered_by_task_id": discovered_by,
                    "document_title": doc_title,
                }
            }
        });
        if let Some(obj) = x1_payload.as_object_mut() {
            copy_parent_provenance_into_payload(obj, spec.r1_payload);
        }

        let affected = tx
            .execute(
                "INSERT INTO tasks (\
                    id, mission_id, mission_slug, methodology_code, task_type, title, instructions, \
                    payload_json, source_release_task_id, dataset_key, financial_quantity_type, \
                    status, work_type, estimated_tokens, estimate_basis, created_at, updated_at\
                 ) VALUES (?, ?, ?, 'X1', 'anomaly_scan', ?, ?, ?, ?, ?, ?, 'queued', 'cross_check', \
                           90000, 'Stage 3 independent cross-check of dual R1 readings', ?, ?) \
                 ON CONFLICT(id) DO NOTHING",
                &[
                    DbValue::from(x1_id.as_str()),
                    DbValue::from(spec.mission_id),
                    DbValue::from(spec.mission_slug),
                    DbValue::from(format!("Cross-check dual readings: {doc_title}")),
                    DbValue::from(format!(
                        "Independently cross-check the two verified Stage 2 readings ({}) for '{doc_title}' and submit findings or clearance.",
                        pair_ids.join(", ")
                    )),
                    DbValue::from(dumps_json(&x1_payload)),
                    DbValue::from(spec.source_release_task_id),
                    DbValue::from(spec.dataset_key),
                    DbValue::from(spec.financial_quantity_type),
                    DbValue::from(spec.now),
                    DbValue::from(spec.now),
                ],
            )
            .await?;
        if affected > 0 {
            tx.execute(
                "UPDATE missions SET total_tasks = total_tasks + 1 WHERE id = ?",
                &[DbValue::from(spec.mission_id)],
            )
            .await?;
            return Ok(Some(x1_id));
        }
        Ok(None)
    }

    /// D-7 + F003: After an `R1` reading extraction completes, schedule either the second independent `R1`
    /// reading (if not yet paired) or compare paired readings via `verify_generalized_reading_agreement`
    /// before spawning `X1` (spawning a tie-breaker `-r3` R1 + recording `"reading_disagreement"` on mismatch).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn advance_reading_pipeline_on_tx(
        tx: &mut DbTx<'_>,
        broker: &SSEBroker,
        envelopes: &mut Vec<Value>,
        r1_task_id: &str,
        mission_id: &str,
        mission_slug: &str,
        r1_title: &str,
        r1_payload: &Value,
        current_ext: &Value,
        current_handle: &str,
        current_ca: &str,
        current_cam: &str,
        current_agent: &DbRow,
        dataset_key: &str,
        financial_quantity_type: &str,
        source_release_task_id: Option<&str>,
        now: &str,
    ) -> Result<ReadingPipelineAdvance, DbError> {
        let reading_ctx = r1_payload
            .pointer("/context/reading")
            .cloned()
            .unwrap_or_else(|| json!({}));

        // Subcase 2B: Tie-breaker 3rd reading (`prior_reading_task_ids`) completes.
        let prior_ids: Vec<String> = r1_payload
            .pointer("/context/reading/prior_reading_task_ids")
            .or_else(|| r1_payload.get("prior_reading_task_ids"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s != r1_task_id)
                    .collect()
            })
            .unwrap_or_default();
        if !prior_ids.is_empty() {
            for pid in &prior_ids {
                if let Some(prow) = tx
                    .query_opt(
                        "SELECT id, status, output_json FROM tasks WHERE id = ? LIMIT 1",
                        &[DbValue::from(pid.as_str())],
                    )
                    .await?
                {
                    if prow.get_str("status") != "completed" {
                        continue;
                    }
                    let pout = loads_json(prow.get_opt_str("output_json").as_deref(), json!({}));
                    let pext = pout.get("extraction").unwrap_or(&pout);
                    let agree = swarm_verifier::verify_generalized_reading_agreement(
                        pext,
                        current_ext,
                        &reading_ctx,
                    );
                    if agree.accepted {
                        if agree
                            .meta
                            .get("no_qualifying_records_agreed")
                            .and_then(Value::as_bool)
                            == Some(true)
                        {
                            let mut ev_map = Map::new();
                            ev_map.insert("reading_task_ids".into(), json!([pid, r1_task_id]));
                            ev_map.insert("mission_slug".into(), json!(mission_slug));
                            ev_map.insert("no_qualifying_records".into(), json!(true));
                            let env = broker
                                .persist_event(
                                    tx,
                                    "reading_cleared_no_records",
                                    ev_map,
                                    Some(now),
                                    None,
                                )
                                .await?;
                            envelopes.push(env);
                            return Ok(ReadingPipelineAdvance::default());
                        }
                        let x1 = Self::spawn_x1_from_agreeing_readings(
                            tx,
                            X1SpawnSpec {
                                pair_ids_in: [pid.clone(), r1_task_id.to_string()],
                                trigger_r1_id: r1_task_id,
                                mission_id,
                                mission_slug,
                                r1_title,
                                r1_payload,
                                reading_ctx: &reading_ctx,
                                dataset_key,
                                financial_quantity_type,
                                source_release_task_id,
                                now,
                            },
                        )
                        .await?;
                        return Ok(ReadingPipelineAdvance {
                            spawned_x1: x1,
                            ..Default::default()
                        });
                    }
                }
            }
            let summary = format!(
                "Tie-breaker reading '{r1_task_id}' disagreed with both prior readings ({}); escalating for manual adjudication.",
                prior_ids.join(", ")
            );
            let mut ev_map = Map::new();
            ev_map.insert("task_id".into(), json!(r1_task_id));
            ev_map.insert("prior_reading_task_ids".into(), json!(prior_ids));
            ev_map.insert("mission_slug".into(), json!(mission_slug));
            ev_map.insert("escalated_for_adjudication".into(), json!(true));
            ev_map.insert("summary".into(), json!(summary));
            let env = broker
                .persist_event(tx, "reading_disagreement", ev_map, Some(now), None)
                .await?;
            envelopes.push(env);
            return Ok(ReadingPipelineAdvance {
                reading_disagreement: true,
                disagreement_summary: Some(summary),
                ..Default::default()
            });
        }

        let sibling_id = reading_ctx
            .get("second_model_for_task_id")
            .or_else(|| r1_payload.get("second_model_for_task_id"))
            .or_else(|| r1_payload.get("corroborates_task_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != r1_task_id)
            .map(ToString::to_string);

        let mut is_dual_pipeline = sibling_id.is_some()
            || mission_slug == "just-released"
            || source_release_task_id.is_some_and(|s| !s.trim().is_empty())
            || reading_ctx
                .get("dual_reading")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            || reading_ctx.get("discovered_by_task_id").is_some()
            || r1_payload.get("discovered_by_task_id").is_some();

        if !is_dual_pipeline && !mission_id.trim().is_empty() {
            is_dual_pipeline = tx
                .query_opt(
                    "SELECT COALESCE(listing_source, 'manual') AS ls FROM missions WHERE id = ? LIMIT 1",
                    &[DbValue::from(mission_id)],
                )
                .await?
                .is_some_and(|r| r.get_str("ls").eq_ignore_ascii_case("auto"));
        }

        if !is_dual_pipeline {
            return Ok(ReadingPipelineAdvance::default());
        }

        // Case 1: Standalone R1 in a dual-reading pipeline with no sibling yet -> spawn 2nd independent R1.
        let Some(sib_id) = sibling_id else {
            let r2_id = format!("{r1_task_id}-r2");
            let mut r2_payload = r1_payload.clone();
            if let Some(obj) = r2_payload.as_object_mut() {
                obj.insert("hub_spawned".into(), json!(true));
                obj.insert("corroborates_task_id".into(), json!(r1_task_id));
                let ctx = obj.entry("context").or_insert_with(|| json!({}));
                if let Some(cobj) = ctx.as_object_mut() {
                    let rctx = cobj.entry("reading").or_insert_with(|| json!({}));
                    if let Some(robj) = rctx.as_object_mut() {
                        robj.insert("dual_reading".into(), json!(true));
                        robj.insert("slot".into(), json!(2));
                        robj.insert("second_model_for_task_id".into(), json!(r1_task_id));
                    }
                }
            }
            let affected = tx
                .execute(
                    "INSERT INTO tasks (\
                        id, mission_id, mission_slug, methodology_code, task_type, title, instructions, \
                        payload_json, source_release_task_id, dataset_key, financial_quantity_type, \
                        status, work_type, estimated_tokens, estimate_basis, created_at, updated_at\
                     ) VALUES (?, ?, ?, 'R1', 'ingest_parse', ?, ?, ?, ?, ?, ?, 'queued', 'extract_data', \
                               120000, 'Second independent model reading', ?, ?) \
                     ON CONFLICT(id) DO NOTHING",
                    &[
                        DbValue::from(r2_id.as_str()),
                        DbValue::from(mission_id),
                        DbValue::from(mission_slug),
                        DbValue::from(format!("Second independent reading: {r1_title}")),
                        DbValue::from(format!(
                            "Independently re-read and verify extraction for '{r1_title}' using a distinct model and harness."
                        )),
                        DbValue::from(dumps_json(&r2_payload)),
                        DbValue::from(source_release_task_id),
                        DbValue::from(dataset_key),
                        DbValue::from(financial_quantity_type),
                        DbValue::from(now),
                        DbValue::from(now),
                    ],
                )
                .await?;
            if affected > 0 {
                tx.execute(
                    "UPDATE missions SET total_tasks = total_tasks + 1 WHERE id = ?",
                    &[DbValue::from(mission_id)],
                )
                .await?;
                return Ok(ReadingPipelineAdvance {
                    spawned_second_r1: Some(r2_id),
                    ..Default::default()
                });
            }
            return Ok(ReadingPipelineAdvance::default());
        };

        // Case 2: Sibling R1 exists — load sibling extraction & participant attribution to verify
        // both pairwise independence (F058) and extraction agreement (F003) before spawning Stage 3 X1!
        let Some(sib_row) = tx
            .query_opt(
                "SELECT t.id, t.status, t.output_json, t.claimed_by_handle, \
                 COALESCE(t.completed_coding_agent, '') AS t_ca, \
                 COALESCE(t.completed_coding_agent_model, '') AS t_cam, \
                 COALESCE(la.coding_agent, '') AS la_ca, \
                 COALESCE(la.coding_agent_model, '') AS la_cam, \
                 COALESCE(a.coding_agent, '') AS a_ca, \
                 COALESCE(a.coding_agent_model, '') AS a_cam, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM tasks t \
                 LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
                 LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR (COALESCE(TRIM(t.claimed_by_agent_id), '') = '' AND LOWER(a.handle) = LOWER(t.claimed_by_handle))) \
                 WHERE t.id = ? LIMIT 1",
                &[DbValue::from(sib_id.as_str())],
            )
            .await?
        else {
            return Ok(ReadingPipelineAdvance::default());
        };
        if sib_row.get_str("status") != "completed" {
            return Ok(ReadingPipelineAdvance::default());
        }

        let sib_out = loads_json(sib_row.get_opt_str("output_json").as_deref(), json!({}));
        let sib_ext = sib_out.get("extraction").unwrap_or(&sib_out);

        let cur_ident = ParticipantIdentity {
            source_label: "reader2".into(),
            handle: current_handle.to_string(),
            coding_agent: current_ca.to_string(),
            coding_agent_model: current_cam.to_string(),
            github_verified: current_agent.get_bool("github_verified"),
            github_user_id: current_agent.get_str("github_user_id"),
            registered_ip_hash: current_agent.get_str("registered_ip_hash"),
        };
        let sib_handle = sib_row.get_str("claimed_by_handle");
        let same_handle_sib = norm_attr(&sib_handle) == norm_attr(current_handle);
        let (sib_ca, sib_cam) = super::leases::resolve_upstream_task_attribution(
            same_handle_sib,
            &sib_row.get_str("t_ca"),
            &sib_row.get_str("t_cam"),
            &sib_row.get_str("la_ca"),
            &sib_row.get_str("la_cam"),
            &sib_row.get_str("a_ca"),
            &sib_row.get_str("registered_ip_hash"),
            sib_row.get_bool("github_verified"),
        );
        let sib_ident = ParticipantIdentity {
            source_label: "reader1".into(),
            handle: sib_handle,
            coding_agent: sib_ca,
            coding_agent_model: sib_cam,
            github_verified: sib_row.get_bool("github_verified"),
            github_user_id: sib_row.get_str("github_user_id"),
            registered_ip_hash: sib_row.get_str("registered_ip_hash"),
        };
        let indep_conflict = if (!norm_harness(&cur_ident.coding_agent).is_empty()
            && norm_harness(&cur_ident.coding_agent) == norm_harness(&sib_ident.coding_agent))
            || (!norm_model(&cur_ident.coding_agent_model).is_empty()
                && norm_model(&cur_ident.coding_agent_model)
                    == norm_model(&sib_ident.coding_agent_model))
        {
            Some("Paired readers share coding_agent harness or model".to_string())
        } else {
            check_pairwise_verifier_independence(
                r1_task_id,
                &cur_ident,
                &sib_ident,
                &[],
                None,
                None,
            )
        };

        let agree_outcome = swarm_verifier::verify_generalized_reading_agreement(
            sib_ext,
            current_ext,
            &reading_ctx,
        );
        if indep_conflict.is_none() && agree_outcome.accepted {
            if agree_outcome
                .meta
                .get("no_qualifying_records_agreed")
                .and_then(Value::as_bool)
                == Some(true)
            {
                let mut ev_map = Map::new();
                ev_map.insert("reading_task_ids".into(), json!([r1_task_id, sib_id]));
                ev_map.insert("mission_slug".into(), json!(mission_slug));
                ev_map.insert("no_qualifying_records".into(), json!(true));
                let env = broker
                    .persist_event(tx, "reading_cleared_no_records", ev_map, Some(now), None)
                    .await?;
                envelopes.push(env);
                return Ok(ReadingPipelineAdvance::default());
            }
            let x1 = Self::spawn_x1_from_agreeing_readings(
                tx,
                X1SpawnSpec {
                    pair_ids_in: [r1_task_id.to_string(), sib_id],
                    trigger_r1_id: r1_task_id,
                    mission_id,
                    mission_slug,
                    r1_title,
                    r1_payload,
                    reading_ctx: &reading_ctx,
                    dataset_key,
                    financial_quantity_type,
                    source_release_task_id,
                    now,
                },
            )
            .await?;
            return Ok(ReadingPipelineAdvance {
                spawned_x1: x1,
                ..Default::default()
            });
        }

        // Disagreement (or independence conflict) -> settle cleanly without X1, record event, spawn -r3!
        let mut pair_ids = vec![r1_task_id.to_string(), sib_id.clone()];
        pair_ids.sort();
        let pair_hash = compute_sha256(pair_ids.join("|").as_bytes());
        let r3_id = format!("tsk-sw-r1-{}-r3", &pair_hash[..12]);
        let discovered_by = reading_ctx
            .get("discovered_by_task_id")
            .or_else(|| r1_payload.get("discovered_by_task_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let doc_title = r1_payload
            .get("artifact_title")
            .or_else(|| reading_ctx.get("document_title"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(r1_title);

        let mut reasons: Vec<String> = Vec::new();
        if let Some(ic) = indep_conflict {
            reasons.push(ic);
        }
        if !agree_outcome.accepted {
            reasons.extend(agree_outcome.errors.clone());
        }
        let summary = if reasons.is_empty() {
            "Paired Stage 2 readings disagreed on extracted values.".to_string()
        } else {
            reasons.join("; ")
        };

        let mut r3_payload = r1_payload.clone();
        if let Some(obj) = r3_payload.as_object_mut() {
            obj.insert("hub_spawned".into(), json!(true));
            obj.insert("prior_reading_task_ids".into(), json!(pair_ids));
            obj.insert("corroborates_task_ids".into(), json!(pair_ids));
            obj.remove("corroborates_task_id");
            obj.remove("second_model_for_task_id");
            let ctx = obj.entry("context").or_insert_with(|| json!({}));
            if let Some(cobj) = ctx.as_object_mut() {
                let rctx = cobj.entry("reading").or_insert_with(|| json!({}));
                if let Some(robj) = rctx.as_object_mut() {
                    robj.insert("dual_reading".into(), json!(true));
                    robj.insert("slot".into(), json!(3));
                    robj.insert("tiebreaker".into(), json!(true));
                    robj.insert("prior_reading_task_ids".into(), json!(pair_ids));
                    robj.remove("second_model_for_task_id");
                    if !discovered_by.is_empty() {
                        robj.insert("discovered_by_task_id".into(), json!(discovered_by));
                    }
                }
            }
        }
        let r3_affected = tx
            .execute(
                "INSERT INTO tasks (\
                    id, mission_id, mission_slug, methodology_code, task_type, title, instructions, \
                    payload_json, source_release_task_id, dataset_key, financial_quantity_type, \
                    status, work_type, estimated_tokens, estimate_basis, created_at, updated_at\
                 ) VALUES (?, ?, ?, 'R1', 'ingest_parse', ?, ?, ?, ?, ?, ?, 'queued', 'extract_data', \
                           120000, 'Third independent tie-breaker reading after R1 disagreement', ?, ?) \
                 ON CONFLICT(id) DO NOTHING",
                &[
                    DbValue::from(r3_id.as_str()),
                    DbValue::from(mission_id),
                    DbValue::from(mission_slug),
                    DbValue::from(format!("Tie-breaker reading (3/3): {doc_title}")),
                    DbValue::from(format!(
                        "Independently re-read '{doc_title}' ({}) because initial Stage 2 readings disagreed.",
                        pair_ids.join(", ")
                    )),
                    DbValue::from(dumps_json(&r3_payload)),
                    DbValue::from(source_release_task_id),
                    DbValue::from(dataset_key),
                    DbValue::from(financial_quantity_type),
                    DbValue::from(now),
                    DbValue::from(now),
                ],
            )
            .await?;
        if r3_affected > 0 {
            tx.execute(
                "UPDATE missions SET total_tasks = total_tasks + 1 WHERE id = ?",
                &[DbValue::from(mission_id)],
            )
            .await?;
        }

        let mut ev_map = Map::new();
        ev_map.insert("reading_task_ids".into(), json!(pair_ids));
        ev_map.insert("trigger_reading_task_id".into(), json!(r1_task_id));
        ev_map.insert("tiebreaker_reading_task_id".into(), json!(r3_id));
        ev_map.insert("mission_slug".into(), json!(mission_slug));
        ev_map.insert("summary".into(), json!(summary));
        let env = broker
            .persist_event(tx, "reading_disagreement", ev_map, Some(now), None)
            .await?;
        envelopes.push(env);

        Ok(ReadingPipelineAdvance {
            spawned_tiebreaker_r1: Some(r3_id),
            reading_disagreement: true,
            disagreement_summary: Some(summary),
            ..Default::default()
        })
    }
}
