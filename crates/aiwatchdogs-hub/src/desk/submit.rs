use super::*;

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
    pub(super) async fn cancel_remaining_peer_verify_tasks(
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
                tx.execute(
                    "DELETE FROM lease_attributions WHERE lease_id = ?",
                    &[DbValue::from(l.as_str())],
                )
                .await?;
            }
            if let Some(ref a) = aid {
                Self::repoint_agent_current_task(tx, a, &tid).await?;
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
        // Open with bump_generation=false so idempotent replays do not invalidate ReadCache (D-101).
        let mut tx = self.db.tx_no_bump().await?;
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
        let parent_source_rel = task
            .get_opt_str("source_release_task_id")
            .or_else(|| (mslug == "just-released").then(|| tid.clone()));
        let mission_row = tx
            .query_opt(
                "SELECT * FROM missions WHERE id = ?",
                &[DbValue::from(mid.as_str())],
            )
            .await?;
        let pillar = mission_row
            .as_ref()
            .map(|r| r.get_str("pillar"))
            .unwrap_or_else(|| "budget".to_string());
        let mission_jurisdiction = mission_row
            .as_ref()
            .map(|r| r.get_str("jurisdiction"))
            .unwrap_or_default();

        // Merge incoming usage with any prior task usage_json instead of overwriting (D-73),
        // and compute reported_tokens across both layered and flat usage shapes (D-1, D-73).
        let existing_task_usage = loads_json(task.get_opt_str("usage_json").as_deref(), json!({}));
        let merged_usage_opt = payload
            .get("usage")
            .filter(|v| v.is_object())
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
                    let source_url = rf.get("source_url").and_then(Value::as_str).unwrap_or("");
                    let artifact_sha = rf
                        .get("artifact_sha256")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty());
                    let secondary_sha = rf
                        .get("secondary_sha256")
                        .or_else(|| rf.pointer("/provenance/secondary_sha256"))
                        .or_else(|| parent_task_payload.get("secondary_expected_sha256"))
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty());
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
                    let suggested_auth = rf
                        .get("suggested_authority")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let provenance = rf.get("provenance").cloned().unwrap_or_else(|| json!({}));
                    let source_locator = rf
                        .get("source_locator")
                        .cloned()
                        .unwrap_or_else(|| json!({}));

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
                let metrics = payload.get("metrics").cloned().unwrap_or_else(|| json!({}));
                // Reject cleared submissions when unevaluable records remain (D-15 defense-in-depth).
                let uneval_cnt = metrics
                    .get("unevaluable_count")
                    .or_else(|| payload.get("unevaluable_count"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if uneval_cnt > 0 {
                    return Err(HubError::unprocessable(format!(
                        "Cannot mark audit cleared when unevaluable_count ({uneval_cnt}) > 0; release as unevaluable_source instead."
                    )));
                }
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
                let cleared_summary = scrub_pii(&raw_cleared_summary);
                let cleared_entity = payload
                    .get("entity_name")
                    .or_else(|| parent_task_payload.get("official_publisher"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Public Authority");
                let cleared_fy = payload
                    .get("fiscal_year")
                    .or_else(|| parent_task_payload.get("fiscal_year"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                let cleared_source_url = payload
                    .get("source_url")
                    .or_else(|| parent_task_payload.get("retrieval_url"))
                    .or_else(|| parent_task_payload.get("dataset_url"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                let cleared_sha = payload
                    .get("artifact_sha256")
                    .or_else(|| metrics.get("artifact_sha256"))
                    .or_else(|| parent_task_payload.get("expected_sha256"))
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());
                let cleared_is_demo = payload
                    .get("is_demo_sample")
                    .or_else(|| metrics.get("is_demo_sample"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let mut cleared_prov = payload
                    .get("provenance")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                copy_parent_provenance_into_payload(&mut cleared_prov, &parent_task_payload);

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
                     cleared_submitted = cleared_submitted + 1, last_heartbeat_at = ? WHERE id = ?",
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
                if let Ok(env) = self
                    .broker
                    .persist_event(
                        &mut tx,
                        "audit_cleared",
                        ev_map,
                        Some(&now),
                        Some(&cleared_fid),
                    )
                    .await
                {
                    envelopes.push(env);
                }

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
                let ext = payload
                    .get("extraction")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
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

                // D-7: Dual-reading progression — if this R1 reading belongs to a paired release/swarm
                // pipeline, spawn a 2nd independent R1 if missing, or spawn the Stage 3 X1 cross-check
                // task once both independent R1 readings are completed!
                let (spawned_second_r1, spawned_x1) = Self::advance_reading_pipeline_on_tx(
                    &mut tx,
                    &tid,
                    &mid,
                    &mslug,
                    &task.get_str("title"),
                    &parent_task_payload,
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
                    "spawned_second_reading_task_id": spawned_second_r1,
                    "spawned_cross_check_task_id": spawned_x1,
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
                let finding_id = match (task_target_fid, submitted_fid) {
                    (Some(tfid), Some(sfid)) if tfid != sfid => {
                        return Err(HubError::unprocessable(format!(
                            "verification.finding_id ('{sfid}') does not match assigned peer_verify target_finding_id ('{tfid}')."
                        )));
                    }
                    (Some(tfid), _) => tfid,
                    (None, Some(sfid)) => sfid,
                    (None, None) => {
                        return Err(HubError::unprocessable(
                            "verification.finding_id is required.",
                        ));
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

                let checks_map =
                    normalize_checks(ver.get("checks"), true).map_err(HubError::unprocessable)?;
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
                    .ok_or_else(|| {
                        HubError::not_found(format!("Finding '{finding_id}' not found."))
                    })?;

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

                // Confirm checks, reproduced_metrics consistency, and mandatory observed artifact digest(s)
                let mut source_changed = false;
                let finding_prov = loads_json(
                    finding_row.get_opt_str("provenance_json").as_deref(),
                    json!({}),
                );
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
                let finding_secondary_sha = finding_row
                    .get_opt_str("secondary_sha256")
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        parent_task_payload
                            .get("secondary_expected_sha256")
                            .or_else(|| parent_task_payload.get("secondary_sha256"))
                            .or_else(|| finding_prov.get("secondary_sha256"))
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
                        // D-8: Scrub quarantined finding titles from peer_verify task rows as defense-in-depth.
                        tx.execute(
                            "UPDATE tasks SET title = 'Verify lead: [Quarantined finding]' \
                             WHERE target_finding_id = ? AND task_type = 'peer_verify'",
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
                        let tiebreak_reachable = is_split
                            && can_reach_with_tiebreak
                            && eval.effective_votes < target_votes_for_split;
                        let keep_open_for_fp = eval.all_fp && eval.effective_votes < req_quorum;
                        let keep_open_initial_dispute = eval.qualified_confirms == 0
                            && can_reach_with_tiebreak
                            && eval.effective_votes < req_quorum;
                        let unreachable_dispute = eval.dispute_count > 0
                            && !tiebreak_reachable
                            && !keep_open_for_fp
                            && !keep_open_initial_dispute;

                        if tiebreak_reachable {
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
                                    if let Ok(env) = self
                                        .broker
                                        .persist_event(
                                            &mut tx,
                                            "adjudication_queued",
                                            adj_ev,
                                            Some(&now),
                                            Some(&finding_id),
                                        )
                                        .await
                                    {
                                        envelopes.push(env);
                                    }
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
                    .persist_event(
                        &mut tx,
                        "peer_verified",
                        ev_map,
                        Some(&now),
                        Some(&finding_id),
                    )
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

        // Mark task completed, preserve immutable completion attribution (C-M1), and persist
        // settlement_response_json (guarded against concurrent settlement).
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
                    DbValue::from(dumps_json(payload)),
                    DbValue::from(idem.as_deref()),
                    DbValue::from(dumps_json(&response)),
                    DbValue::from(usage_json_str.as_str()),
                    DbValue::from(usage_json_str.as_str()),
                    DbValue::from(spent_tokens.map(|v| v as i64)),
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
        tx.execute(
            "DELETE FROM lease_attributions WHERE lease_id = ?",
            &[DbValue::from(lease_id)],
        )
        .await?;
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
    pub(super) fn validate_w1_assignment_coverage(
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
        // C-M4: Fail closed if expected_domains could not be resolved from task payload or local CSV!
        if expected_domains.is_empty() {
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
            let candidate = self.projects_dir.join(mission_slug).join(file_name);
            let base_canon = self.projects_dir.canonicalize().map_err(|e| {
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
    /// pinned page texts are available on disk (C2).
    pub(super) fn validate_r1_extraction_completeness(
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

        // D-22: If the task pins a checked-in page_texts_path JSON under projects_dir, FAIL CLOSED
        // on any path, I/O, checksum, JSON parse, or empty-pages error instead of falling through!
        if let Some(raw_rel_path) = reading_ctx.get("page_texts_path").and_then(Value::as_str) {
            let rel_path = raw_rel_path.trim();
            if !rel_path.is_empty() {
                if rel_path.contains("..") || Path::new(rel_path).is_absolute() {
                    return Err(HubError::internal(format!(
                        "Invalid pinned reading page_texts_path '{rel_path}' on hub."
                    )));
                }
                let candidate = self.projects_dir.join(rel_path);
                let base_canon = self.projects_dir.canonicalize().map_err(|e| {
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
                let outcome =
                    reading_verifier::verify_document_extraction(ext, &page_texts, &reading_ctx);
                if !outcome.accepted {
                    return Err(HubError::unprocessable(format!(
                        "Reading extraction failed deterministic verification: {}",
                        outcome.errors.join("; ")
                    )));
                }
                return Ok(());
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
    pub(super) async fn advance_reading_pipeline_on_tx(
        tx: &mut DbTx<'_>,
        r1_task_id: &str,
        mission_id: &str,
        mission_slug: &str,
        r1_title: &str,
        r1_payload: &Value,
        dataset_key: &str,
        financial_quantity_type: &str,
        source_release_task_id: Option<&str>,
        now: &str,
    ) -> Result<(Option<String>, Option<String>), DbError> {
        let reading_ctx = r1_payload
            .pointer("/context/reading")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let sibling_id = reading_ctx
            .get("second_model_for_task_id")
            .or_else(|| r1_payload.get("second_model_for_task_id"))
            .or_else(|| r1_payload.get("corroborates_task_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != r1_task_id)
            .map(ToString::to_string);

        let is_dual_pipeline = sibling_id.is_some()
            || mission_slug == "just-released"
            || reading_ctx
                .get("dual_reading")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            || reading_ctx.get("discovered_by_task_id").is_some()
            || r1_payload.get("discovered_by_task_id").is_some();

        if !is_dual_pipeline {
            return Ok((None, None));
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
                return Ok((Some(r2_id), None));
            }
            return Ok((None, None));
        };

        // Case 2: Sibling R1 exists — check whether sibling is already completed; if so, spawn Stage 3 X1!
        let sib_done = tx
            .query_opt(
                "SELECT id, status FROM tasks WHERE id = ? LIMIT 1",
                &[DbValue::from(sib_id.as_str())],
            )
            .await?
            .is_some_and(|r| r.get_str("status") == "completed");
        if !sib_done {
            return Ok((None, None));
        }

        let mut pair_ids = vec![r1_task_id.to_string(), sib_id];
        pair_ids.sort();
        let pair_hash = compute_sha256(pair_ids.join("|").as_bytes());
        let x1_id = format!("tsk-sw-x1-{}", &pair_hash[..12]);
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

        let mut x1_payload = json!({
            "hub_spawned": true,
            "reading_task_ids": pair_ids,
            "trigger_reading_task_id": r1_task_id,
            "discovered_by_task_id": discovered_by,
            "context": {
                "cross_check": {
                    "reading_task_ids": pair_ids,
                    "trigger_reading_task_id": r1_task_id,
                    "discovered_by_task_id": discovered_by,
                    "document_title": doc_title,
                }
            }
        });
        if let Some(obj) = x1_payload.as_object_mut() {
            copy_parent_provenance_into_payload(obj, r1_payload);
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
                    DbValue::from(mission_id),
                    DbValue::from(mission_slug),
                    DbValue::from(format!("Cross-check dual readings: {doc_title}")),
                    DbValue::from(format!(
                        "Independently cross-check the two verified Stage 2 readings ({}) for '{doc_title}' and submit findings or clearance.",
                        pair_ids.join(", ")
                    )),
                    DbValue::from(dumps_json(&x1_payload)),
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
            return Ok((None, Some(x1_id)));
        }
        Ok((None, None))
    }
}
