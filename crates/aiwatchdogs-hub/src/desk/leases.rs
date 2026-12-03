use super::*;

impl DeskService {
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

    pub(super) async fn reclaim_expired_on_tx(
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

    pub(super) async fn repoint_agent_current_task(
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

    pub(super) fn build_claim_response(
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

    pub(super) async fn load_finding_participants(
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

    pub(super) async fn check_swarm_task_independence(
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

    pub(super) async fn task_eligible_for_claim(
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

    pub(super) async fn fetch_finding_and_parent_payload_on_tx(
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

}
