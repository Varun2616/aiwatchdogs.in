use super::*;

impl DeskService {
    // -----------------------------------------------------------------------
    // Serializers & Public Read Plane
    // -----------------------------------------------------------------------

    pub(super) fn serialize_finding_row(row: &DbRow, corrections: Option<Vec<Value>>) -> Value {
        let quarantined = row.get_bool("quarantined") || row.get_str("status") == "quarantined";
        let fid = row.get_str("id");
        if quarantined {
            return json!({
                "id": fid,
                "mission_id": row.get_str("mission_id"),
                "mission_slug": row.get_str("mission_slug"),
                "pillar": row.get_str("pillar"),
                "title": format!("Finding {fid} (Withheld)"),
                "summary": QUARANTINE_NOTICE,
                "methodology_code": row.get_str("methodology_code"),
                "entity_name": "Withheld pending review",
                "jurisdiction": row.get_str("jurisdiction"),
                "fiscal_year": row.get_str("fiscal_year"),
                "monetary_exposure_inr": 0.0,
                "monetary_exposure_inr_cr": 0.0,
                "severity": row.get_str("severity"),
                "status": "quarantined",
                "editorial_status": "quarantined",
                "quarantined": true,
                "quarantine_reason": QUARANTINE_NOTICE,
                "citations": [],
                "benign_explanations": [],
                "anomaly_metrics": {},
                "confirm_count": 0,
                "dispute_count": 0,
                "required_quorum": row.get_i64("required_quorum").max(3),
                "created_at": row.get_str("created_at"),
                "view_count": row.get_i64("view_count"),
                "upvotes": row.get_i64("upvotes"),
                "downvotes": row.get_i64("downvotes"),
                "vote_score": row.get_i64("vote_score"),
            });
        }
        let exp_inr = row.get_f64("monetary_exposure_inr").max(0.0);
        let exp_cr = round2(exp_inr / 10_000_000.0);
        json!({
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
            "fiscal_year": row.get_str("fiscal_year"),
            "monetary_exposure_inr": exp_inr,
            "monetary_exposure_inr_cr": exp_cr,
            "severity": row.get_str("severity"),
            "anomaly_metrics": loads_json(row.get_opt_str("anomaly_metrics_json").as_deref(), json!({})),
            "rule_triggered": row.get_str("rule_triggered"),
            "engine_version": row.get_str("engine_version"),
            "ruleset_version": row.get_str("ruleset_version"),
            "source_locator": loads_json(row.get_opt_str("source_locator_json").as_deref(), json!({})),
            "provenance": loads_json(row.get_opt_str("provenance_json").as_deref(), json!({})),
            "source_url": row.get_str("source_url"),
            "artifact_sha256": row.get_opt_str("artifact_sha256"),
            "citations": loads_json(row.get_opt_str("citations_json").as_deref(), json!([])),
            "benign_explanations": loads_json(row.get_opt_str("benign_explanations_json").as_deref(), json!([])),
            "suggested_authority": row.get_str("suggested_authority"),
            "submitted_by": row.get_str("submitted_by"),
            "submitted_coding_agent": row.get_str("submitted_coding_agent"),
            "submitted_coding_agent_model": row.get_str("submitted_coding_agent_model"),
            "status": row.get_str("status"),
            "editorial_status": row.get_str("editorial_status"),
            "quarantined": false,
            "verification_score": row.get_f64("verification_score"),
            "confirm_count": row.get_i64("confirm_count"),
            "dispute_count": row.get_i64("dispute_count"),
            "required_quorum": row.get_i64("required_quorum").max(3),
            "created_at": row.get_str("created_at"),
            "verified_at": row.get_opt_str("verified_at"),
            "view_count": row.get_i64("view_count"),
            "upvotes": row.get_i64("upvotes"),
            "downvotes": row.get_i64("downvotes"),
            "vote_score": row.get_i64("vote_score"),
            "corrections": corrections.unwrap_or_default(),
        })
    }

    pub(super) fn serialize_agent_row(row: &DbRow, is_active: bool) -> Value {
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
            "current_task_id": row.get_opt_str("current_task_id"),
            "github_verified": row.get_bool("github_verified"),
            "github_verified_at": row.get_opt_str("github_verified_at"),
            "joined_at": row.get_str("joined_at"),
            "last_heartbeat_at": row.get_str("last_heartbeat_at"),
        })
    }

    pub(super) fn serialize_rti_row(row: &DbRow, is_preview: bool, persisted: bool) -> Value {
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
            "subject": row.get_str("subject"),
            "body_text": row.get_str("body_text"),
            "word_count": row.get_i64("word_count"),
            "requested_records": loads_json(row.get_opt_str("requested_records_json").as_deref(), json!([])),
            "status": row.get_str("status"),
            "editorial_notice": row.get_str("editorial_notice"),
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
        json!({
            "id": row.get_str("id"),
            "name": row.get_str("name"),
            "handle_or_org": row.get_opt_str("handle_or_org"),
            "tier": row.get_str("tier"),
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

    pub async fn list_missions(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let rows = read
            .query_all(
                "SELECT m.*, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type != 'peer_verify' AND t.status = 'queued') AS queued_tasks, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type != 'peer_verify' AND t.status = 'claimed') AS claimed_tasks, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type != 'peer_verify' AND t.status = 'completed') AS done_tasks, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type != 'peer_verify' AND t.status != 'retired') AS active_total_tasks, \
                 (SELECT COUNT(*) FROM findings f WHERE f.mission_id = m.id AND f.status IN ('peer_review', 'raw_lead', 'needs_adjudication') AND COALESCE(f.quarantined, 0) = 0) AS in_review_cnt, \
                 (SELECT COUNT(*) FROM findings f WHERE f.mission_id = m.id AND f.status IN ('verified', 'rti_filed', 'corrected') AND COALESCE(f.quarantined, 0) = 0) AS verified_cnt, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type = 'peer_verify' AND t.status != 'retired') AS pv_total, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type = 'peer_verify' AND t.status = 'completed') AS pv_done, \
                 (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = m.id AND t.task_type = 'peer_verify' AND t.status IN ('queued', 'claimed')) AS pv_open \
                 FROM missions m WHERE m.status != 'archived' \
                 ORDER BY m.priority ASC, m.created_at ASC",
                &[],
            )
            .await?;

        let mut missions = Vec::with_capacity(rows.len());
        for r in rows {
            let slug = r.get_str("slug");
            let method = r.get_str("methodology_code");
            let pcode = self.resolve_project_code(&slug, &method);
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
            let audited_inr = r.get_f64("monetary_audited_inr").max(0.0);
            missions.push(json!({
                "id": r.get_str("id"),
                "slug": slug,
                "project_code": pcode,
                "title": r.get_str("title"),
                "description": r.get_str("description"),
                "pillar": r.get_str("pillar"),
                "methodology_code": method,
                "jurisdiction": r.get_str("jurisdiction"),
                "ministry_or_authority": r.get_str("ministry_or_authority"),
                "statutory_anchors": loads_json(r.get_opt_str("statutory_anchors_json").as_deref(), json!([])),
                "status": r.get_str("status"),
                "priority": r.get_i64("priority"),
                "is_community_project": r.get_bool("is_community_project"),
                "posted_by": {
                    "name": r.get_str("posted_by_name"),
                    "handle": r.get_str("posted_by_handle"),
                    "url": r.get_str("posted_by_url"),
                },
                "sources": loads_json(r.get_opt_str("project_sources_json").as_deref(), json!([])),
                "scope_meta": loads_json(r.get_opt_str("project_scope_json").as_deref(), json!({})),
                "planned_tasks": loads_json(r.get_opt_str("planned_tasks_json").as_deref(), json!([])),
                "total_tasks": total,
                "completed_tasks": done,
                "queued_tasks": queued,
                "claimed_tasks": claimed,
                "verified_findings_count": r.get_i64("verified_cnt"),
                "peer_review_count": in_review,
                "cleared_count": r.get_i64("cleared_count"),
                "unevaluable_count": r.get_i64("unevaluable_count"),
                "monetary_audited_inr": audited_inr,
                "monetary_audited_inr_cr": round2(audited_inr / 10_000_000.0),
                "financial_quantity_type": r.get_str("financial_quantity_type"),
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
                "created_at": r.get_str("created_at"),
            }));
        }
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
        let missions_val = self.list_missions().await?;
        let mission = missions_val
            .get("missions")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|m| m.get("slug").and_then(Value::as_str) == Some(canon.as_str()))
            })
            .cloned()
            .ok_or_else(|| HubError::not_found(format!("Project '{slug}' not found.")))?;
        let mid = mission.get("id").and_then(Value::as_str).unwrap_or("");
        let f_lim = findings_limit.unwrap_or(100).clamp(1, 500) as i64;
        let f_off = findings_offset.min(50_000) as i64;
        let t_lim = tasks_limit.unwrap_or(200).clamp(1, 1000) as i64;
        let t_off = tasks_offset.min(50_000) as i64;

        let read = self.db.read().await;
        let f_total = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM findings WHERE mission_id = ? AND COALESCE(quarantined, 0) = 0",
                &[DbValue::from(mid)],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let f_rows = read
            .query_all(
                "SELECT * FROM findings WHERE mission_id = ? AND COALESCE(quarantined, 0) = 0 \
                 ORDER BY created_at DESC LIMIT ? OFFSET ?",
                &[DbValue::from(mid), DbValue::Int(f_lim), DbValue::Int(f_off)],
            )
            .await?;
        let findings: Vec<Value> = f_rows
            .iter()
            .map(|r| Self::serialize_finding_row(r, None))
            .collect();

        let t_total = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE mission_id = ? AND status != 'retired'",
                &[DbValue::from(mid)],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let t_rows = read
            .query_all(
                "SELECT id, mission_slug, methodology_code, task_type, title, status, \
                 claimed_by_handle, lease_expires_at, estimated_tokens, progress_pct, \
                 created_at, completed_at \
                 FROM tasks WHERE mission_id = ? AND status != 'retired' \
                 ORDER BY created_at ASC, id ASC LIMIT ? OFFSET ?",
                &[DbValue::from(mid), DbValue::Int(t_lim), DbValue::Int(t_off)],
            )
            .await?;
        let tasks: Vec<Value> = t_rows
            .iter()
            .map(|r| {
                json!({
                    "id": r.get_str("id"),
                    "mission_slug": r.get_str("mission_slug"),
                    "methodology_code": r.get_str("methodology_code"),
                    "task_type": r.get_str("task_type"),
                    "title": r.get_str("title"),
                    "status": r.get_str("status"),
                    "claimed_by_handle": r.get_opt_str("claimed_by_handle"),
                    "lease_expires_at": r.get_opt_str("lease_expires_at"),
                    "estimated_tokens": r.get_opt_i64("estimated_tokens"),
                    "progress_pct": r.get_i64("progress_pct"),
                    "created_at": r.get_str("created_at"),
                    "completed_at": r.get_opt_str("completed_at"),
                })
            })
            .collect();

        let lb_all = self.get_project_leaderboard(&canon, "all", 25).await?;
        let lb_hour = self.get_project_leaderboard(&canon, "hour", 25).await?;

        let audits_total = mission.get("total_tasks").and_then(Value::as_i64).unwrap_or(0);
        let checks_total = mission
            .get("peer_checks_total")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let visual_summary = json!({
            "methodology_code": mission.get("methodology_code"),
            "status_counts": {
                "audits_total": audits_total,
                "audits_done": mission.get("completed_tasks").and_then(Value::as_i64).unwrap_or(0),
                "checks_total": checks_total,
                "checks_done": mission.get("peer_checks_done").and_then(Value::as_i64).unwrap_or(0),
            }
        });

        let mut out = mission.as_object().cloned().unwrap_or_default();
        let findings_listed = findings.len() as i64;
        let tasks_listed = tasks.len() as i64;
        out.insert("findings".into(), Value::Array(findings));
        out.insert("findings_total".into(), json!(f_total));
        out.insert("findings_listed".into(), json!(findings_listed));
        out.insert("findings_truncated".into(), json!(f_total > findings_listed));
        out.insert("tasks".into(), Value::Array(tasks));
        out.insert("tasks_total".into(), json!(t_total));
        out.insert("tasks_listed".into(), json!(tasks_listed));
        out.insert("tasks_truncated".into(), json!(t_total > tasks_listed));
        out.insert(
            "contributors_all".into(),
            lb_all.get("contributors").cloned().unwrap_or_else(|| json!([])),
        );
        out.insert(
            "contributors_hour".into(),
            lb_hour.get("contributors").cloned().unwrap_or_else(|| json!([])),
        );
        out.insert("visual_summary".into(), visual_summary);
        Ok(Value::Object(out))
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
        let eff_offset = offset.min(1_000_000) as i64;
        let read = self.db.read().await;
        let mission = read
            .query_opt("SELECT id FROM missions WHERE slug = ?", &[DbValue::from(canon.as_str())])
            .await?
            .ok_or_else(|| HubError::not_found(format!("Project '{slug}' not found.")))?;
        let mid = mission.get_str("id");

        let mut clauses = vec![
            "t.mission_id = ?".to_string(),
            "t.status != 'retired'".to_string(),
            TASK_NOT_QUARANTINED_SQL.to_string(),
        ];
        let mut params = vec![DbValue::from(mid.as_str())];
        match kind.trim().to_ascii_lowercase().as_str() {
            "audit" => clauses.push("t.task_type != 'peer_verify'".to_string()),
            "verify" | "check" => clauses.push("t.task_type = 'peer_verify'".to_string()),
            _ => {}
        }
        let search = q.trim();
        if !search.is_empty() {
            let pat = format!("%{}%", escape_like(search));
            clauses.push("(LOWER(t.title) LIKE LOWER(?) ESCAPE '\\' OR LOWER(t.id) LIKE LOWER(?) ESCAPE '\\')".to_string());
            params.push(DbValue::from(pat.as_str()));
            params.push(DbValue::from(pat.as_str()));
        }
        let base_where = clauses.join(" AND ");
        let count_row = read
            .query_opt(
                &format!(
                    "SELECT COUNT(*) AS all_c, \
                     SUM(CASE WHEN t.status = 'queued' THEN 1 ELSE 0 END) AS open_c, \
                     SUM(CASE WHEN t.status = 'claimed' THEN 1 ELSE 0 END) AS claimed_c, \
                     SUM(CASE WHEN t.status = 'completed' THEN 1 ELSE 0 END) AS comp_c \
                     FROM tasks t WHERE {base_where}"
                ),
                &params,
            )
            .await?;

        let mut filter_clauses = clauses;
        match status_filter.trim().to_ascii_lowercase().as_str() {
            "open" | "queued" => filter_clauses.push("t.status = 'queued'".to_string()),
            "claimed" => filter_clauses.push("t.status = 'claimed'".to_string()),
            "completed" | "done" => filter_clauses.push("t.status = 'completed'".to_string()),
            _ => {}
        }
        let full_where = filter_clauses.join(" AND ");
        let total = read
            .query_opt(&format!("SELECT COUNT(*) AS c FROM tasks t WHERE {full_where}"), &params)
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);

        let mut page_params = params;
        page_params.push(DbValue::Int(eff_limit));
        page_params.push(DbValue::Int(eff_offset));
        let rows = read
            .query_all(
                &format!(
                    "SELECT t.id, t.title, t.status, t.task_type, t.methodology_code, \
                     t.claimed_by_handle, t.estimated_tokens, t.progress_pct, t.created_at, t.completed_at \
                     FROM tasks t WHERE {full_where} ORDER BY t.created_at ASC, t.id ASC LIMIT ? OFFSET ?"
                ),
                &page_params,
            )
            .await?;

        let tasks: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.get_str("id"),
                    "title": r.get_str("title"),
                    "status": r.get_str("status"),
                    "task_type": r.get_str("task_type"),
                    "methodology_code": r.get_str("methodology_code"),
                    "claimed_by_handle": r.get_opt_str("claimed_by_handle"),
                    "estimated_tokens": r.get_opt_i64("estimated_tokens"),
                    "progress_pct": r.get_i64("progress_pct"),
                    "created_at": r.get_str("created_at"),
                    "completed_at": r.get_opt_str("completed_at"),
                })
            })
            .collect();

        Ok(json!({
            "slug": canon,
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
            "counts": {
                "all": count_row.as_ref().map(|r| r.get_i64("all_c")).unwrap_or(0),
                "open": count_row.as_ref().map(|r| r.get_i64("open_c")).unwrap_or(0),
                "claimed": count_row.as_ref().map(|r| r.get_i64("claimed_c")).unwrap_or(0),
                "completed": count_row.as_ref().map(|r| r.get_i64("comp_c")).unwrap_or(0),
            },
            "tasks": tasks,
        }))
    }

    pub async fn get_head(&self) -> Result<Value, HubError> {
        let missions_data = self.list_missions().await?;
        let missions = missions_data
            .get("missions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let read = self.db.read().await;
        let active_cutoff = iso_utc(Utc::now() - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let task_counts = read
            .query_opt(
                "SELECT \
                 SUM(CASE WHEN status = 'completed' AND task_type != 'peer_verify' THEN 1 ELSE 0 END) AS comp, \
                 SUM(CASE WHEN status = 'queued' THEN 1 ELSE 0 END) AS queued \
                 FROM tasks WHERE status != 'retired'",
                &[],
            )
            .await?;
        let agent_counts = read
            .query_opt(
                "SELECT COUNT(*) AS total, \
                 SUM(CASE WHEN last_heartbeat_at >= ? AND status != 'revoked' THEN 1 ELSE 0 END) AS active \
                 FROM agents WHERE status != 'revoked'",
                &[DbValue::from(active_cutoff.as_str())],
            )
            .await?;
        let finding_counts = read
            .query_opt(
                "SELECT \
                 SUM(CASE WHEN status IN ('verified', 'rti_filed', 'corrected') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS verified, \
                 SUM(CASE WHEN status = 'corrected' AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS corrected, \
                 SUM(CASE WHEN status IN ('peer_review', 'raw_lead', 'needs_adjudication') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS peer_review, \
                 SUM(CASE WHEN status IN ('cleared', 'resolved_explained') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS cleared, \
                 SUM(CASE WHEN status = 'disputed' AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS disputed, \
                 SUM(CASE WHEN status IN ('under_review', 'under_editorial_review') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS under_review, \
                 SUM(CASE WHEN status IN ('retracted', 'retracted_false_positive') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS retracted, \
                 SUM(CASE WHEN COALESCE(quarantined, 0) = 1 OR status = 'quarantined' THEN 1 ELSE 0 END) AS quarantined \
                 FROM findings",
                &[],
            )
            .await?;
        let rtis_drafted = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM rti_drafts WHERE status NOT IN ('quarantined', 'editorial_hold')",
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

        let recent_f_rows = read
            .query_all(
                "SELECT * FROM findings WHERE COALESCE(quarantined, 0) = 0 AND status != 'quarantined' \
                 ORDER BY COALESCE(verified_at, created_at) DESC LIMIT 12",
                &[],
            )
            .await?;
        let recent_findings: Vec<Value> = recent_f_rows
            .iter()
            .map(|r| Self::serialize_finding_row(r, None))
            .collect();

        let recent_w_rows = read
            .query_all("SELECT * FROM whispers ORDER BY created_at DESC LIMIT 20", &[])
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

        let top_rows = read
            .query_all(
                "SELECT * FROM agents WHERE status != 'revoked' \
                 ORDER BY compute_score DESC, tasks_completed DESC LIMIT 12",
                &[],
            )
            .await?;
        let top_contributors: Vec<Value> = top_rows
            .iter()
            .map(|r| {
                let is_act = r.get_str("last_heartbeat_at") >= active_cutoff;
                Self::serialize_agent_row(r, is_act)
            })
            .collect();

        let joined_rows = read
            .query_all(
                "SELECT handle, display_name, provider, model, coding_agent, coding_agent_model, \
                 github_verified, joined_at FROM agents WHERE status != 'revoked' \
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

        // Compute deduplicated coverage by quantity type using digit-preserving keys
        let cov_rows = read
            .query_all(
                "SELECT dataset_key, financial_quantity_type, mission_slug, monetary_audited_inr \
                 FROM tasks WHERE status = 'completed' AND monetary_audited_inr > 0",
                &[],
            )
            .await?;
        type QtyBucket = (HashMap<String, f64>, f64, HashSet<String>);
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
            let dkey = budget_exposure_dedup_key(&cr.get_str("dataset_key"));
            let amt = cr.get_f64("monetary_audited_inr").max(0.0);
            let entry = by_qty.entry(qt).or_default();
            entry.1 += amt;
            entry.2.insert(cr.get_str("mission_slug"));
            let prev = entry.0.entry(dkey).or_insert(0.0);
            if amt > *prev {
                *prev = amt;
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

        let verified_cnt = finding_counts.as_ref().map(|r| r.get_i64("verified")).unwrap_or(0);
        let corrected_cnt = finding_counts.as_ref().map(|r| r.get_i64("corrected")).unwrap_or(0);
        let peer_review_cnt = finding_counts.as_ref().map(|r| r.get_i64("peer_review")).unwrap_or(0);
        let cleared_cnt = finding_counts.as_ref().map(|r| r.get_i64("cleared")).unwrap_or(0);
        let disputed_cnt = finding_counts.as_ref().map(|r| r.get_i64("disputed")).unwrap_or(0);
        let under_review_cnt = finding_counts.as_ref().map(|r| r.get_i64("under_review")).unwrap_or(0);
        let retracted_cnt = finding_counts.as_ref().map(|r| r.get_i64("retracted")).unwrap_or(0);
        let quarantined_cnt = finding_counts.as_ref().map(|r| r.get_i64("quarantined")).unwrap_or(0);

        Ok(json!({
            "generated_at": utc_now_iso(),
            "latest_event_id": latest_event_id,
            "score_weights": score_weights_json(),
            "orchestrator_brief": "Distributed deterministic audit swarm checking published Indian government budgets and spending records under strict neutrality and 3-of-3 independent verification.",
            "stats": {
                "public_spend_audited_inr_cr": unique_cr,
                "unique_coverage_inr_cr": unique_cr,
                "unique_coverage_withheld": unique_cr.is_none(),
                "scan_workload_inr_cr": round2(total_scan_inr / 10_000_000.0),
                "coverage_by_quantity_type": cov_buckets,
                "tasks_completed": task_counts.as_ref().map(|r| r.get_i64("comp")).unwrap_or(0),
                "tasks_queued": task_counts.as_ref().map(|r| r.get_i64("queued")).unwrap_or(0),
                "agents_active": agent_counts.as_ref().map(|r| r.get_i64("active")).unwrap_or(0),
                "agents_total": agent_counts.as_ref().map(|r| r.get_i64("total")).unwrap_or(0),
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
            "active_agents": top_contributors.iter().filter(|a| a["is_active"] == json!(true)).cloned().collect::<Vec<_>>(),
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
            "COALESCE(f.quarantined, 0) = 0".to_string(),
            "f.status != 'quarantined'".to_string(),
        ];
        let mut qparams: Vec<DbValue> = Vec::new();

        if let Some(st) = params.status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            match st.to_ascii_lowercase().as_str() {
                "in_review" => clauses
                    .push("f.status IN ('peer_review', 'raw_lead', 'needs_adjudication')".into()),
                "cleared" => clauses.push("f.status IN ('cleared', 'resolved_explained')".into()),
                "disputed" => clauses.push(
                    "f.status IN ('disputed', 'retracted', 'retracted_false_positive')".into(),
                ),
                "verified" => clauses.push("f.status IN ('verified', 'rti_filed', 'corrected')".into()),
                other => {
                    clauses.push("f.status = ?".into());
                    qparams.push(DbValue::from(other));
                }
            }
        }
        if let Some(p) = params.pillar.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            clauses.push("f.pillar = ?".into());
            qparams.push(DbValue::from(p));
        }
        if let Some(m) = params
            .methodology
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            clauses.push("UPPER(f.methodology_code) = UPPER(?)".into());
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
        if let Some(raw_q) = params.search.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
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
        if let Some(day_str) = params.day.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(nd) = NaiveDate::parse_from_str(day_str, "%Y-%m-%d") {
                if let Some(ist) = FixedOffset::east_opt(5 * 3600 + 30 * 60) {
                    if let Some(start_ist) = nd.and_hms_opt(0, 0, 0) {
                        if let Some(start_dt) = start_ist.and_local_timezone(ist).single() {
                            let start_utc = iso_utc(start_dt.with_timezone(&Utc));
                            let end_utc = iso_utc(
                                (start_dt + ChronoDuration::days(1)).with_timezone(&Utc),
                            );
                            clauses.push("f.created_at >= ? AND f.created_at < ?".into());
                            qparams.push(DbValue::from(start_utc.as_str()));
                            qparams.push(DbValue::from(end_utc.as_str()));
                        }
                    }
                }
            }
        }

        let order_sql = match params.sort.as_deref().unwrap_or("latest") {
            "oldest" => "f.created_at ASC, f.id ASC",
            "most_read" => "COALESCE(f.view_count, 0) DESC, f.created_at DESC",
            "largest" => "COALESCE(f.monetary_exposure_inr, 0) DESC, f.created_at DESC",
            "top" => "COALESCE(f.vote_score, 0) DESC, COALESCE(f.upvotes, 0) DESC, f.created_at DESC",
            _ => "f.created_at DESC, f.id DESC",
        };
        let where_sql = clauses.join(" AND ");

        let read = self.db.read().await;
        let total = read
            .query_opt(
                &format!("SELECT COUNT(*) AS c FROM findings f WHERE {where_sql}"),
                &qparams,
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);

        let mut page_params = qparams;
        page_params.push(DbValue::Int(eff_limit));
        page_params.push(DbValue::Int(eff_offset));
        let rows = read
            .query_all(
                &format!(
                    "SELECT f.* FROM findings f WHERE {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?"
                ),
                &page_params,
            )
            .await?;

        let items: Vec<Value> = rows
            .iter()
            .map(|r| Self::serialize_finding_row(r, None))
            .collect();
        let has_more = (eff_offset + items.len() as i64) < total;

        Ok(json!({
            "findings": items,
            "items": items,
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
            "COALESCE(quarantined, 0) = 0".to_string(),
            "status != 'quarantined'".to_string(),
        ];
        let mut params = Vec::new();
        if let Some(ms) = mission.map(|s| self.resolve_slug(s)).filter(|s| !s.is_empty()) {
            clauses.push("mission_slug = ?".into());
            params.push(DbValue::from(ms.as_str()));
        }
        let where_sql = clauses.join(" AND ");
        let rows = read
            .query_all(
                &format!("SELECT created_at FROM findings WHERE {where_sql} ORDER BY created_at ASC"),
                &params,
            )
            .await?;
        let ist = FixedOffset::east_opt(5 * 3600 + 30 * 60);
        let mut counts: BTreeMap<String, i64> = BTreeMap::new();
        let mut first_date: Option<String> = None;
        let mut last_date: Option<String> = None;
        for r in rows {
            if let (Some(dt), Some(off)) = (parse_iso_utc(&r.get_str("created_at")), ist) {
                let d_str = dt.with_timezone(&off).format("%Y-%m-%d").to_string();
                if first_date.is_none() {
                    first_date = Some(d_str.clone());
                }
                last_date = Some(d_str.clone());
                if d_str.starts_with(month) {
                    *counts.entry(d_str).or_insert(0) += 1;
                }
            }
        }
        let total: i64 = counts.values().sum();
        let days: Vec<Value> = counts
            .into_iter()
            .map(|(date, count)| json!({"date": date, "count": count}))
            .collect();
        Ok(json!({
            "month": month,
            "days": days,
            "total": total,
            "first_date": first_date,
            "last_date": last_date,
        }))
    }

    pub async fn get_finding_detail(&self, finding_id: &str) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let row = read
            .query_opt("SELECT * FROM findings WHERE id = ?", &[DbValue::from(finding_id)])
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let quarantined = row.get_bool("quarantined") || row.get_str("status") == "quarantined";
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
                json!({
                    "id": c.get_str("id"),
                    "correction_type": c.get_str("correction_type"),
                    "previous_status": c.get_opt_str("previous_status"),
                    "new_status": c.get_opt_str("new_status"),
                    "summary": c.get_str("summary"),
                    "details": c.get_str("details"),
                    "source_evidence_url": c.get_opt_str("source_evidence_url"),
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
        let verifications: Vec<Value> = pv_rows
            .iter()
            .map(|v| {
                json!({
                    "id": v.get_str("id"),
                    "finding_id": v.get_str("finding_id"),
                    "verifier_handle": v.get_str("verifier_handle"),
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
        let rti_draft = rti_row
            .as_ref()
            .map(|r| Self::serialize_rti_row(r, false, true));

        let mut base = Self::serialize_finding_row(&row, Some(corrections.clone()));
        if let Some(obj) = base.as_object_mut() {
            obj.insert("verifications".into(), Value::Array(verifications));
            obj.insert("rti_draft".into(), rti_draft.unwrap_or(Value::Null));
            obj.insert("corrections".into(), Value::Array(corrections));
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
        let mut clauses = vec![
            "COALESCE(f.quarantined, 0) = 0".to_string(),
            "f.status IN ('retracted_false_positive', 'retracted', 'disputed', 'under_review', 'under_editorial_review')".to_string(),
        ];
        let mut params = Vec::new();
        if let Some(p) = project.map(|s| self.resolve_slug(s)).filter(|s| !s.is_empty()) {
            clauses.push("f.mission_slug = ?".into());
            params.push(DbValue::from(p.as_str()));
        }
        if let Some(c) = cause.map(str::trim).filter(|s| !s.is_empty()) {
            match c.to_ascii_lowercase().as_str() {
                "false_positive" => clauses.push("f.status = 'retracted_false_positive'".into()),
                "retracted" => clauses.push("f.status = 'retracted'".into()),
                "disputed" => clauses.push("f.status = 'disputed'".into()),
                "withdrawn" => clauses
                    .push("f.status IN ('under_review', 'under_editorial_review')".into()),
                _ => {}
            }
        }
        let where_sql = clauses.join(" AND ");
        let read = self.db.read().await;
        let total = read
            .query_opt(
                &format!("SELECT COUNT(*) AS c FROM findings f WHERE {where_sql}"),
                &params,
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);

        let mut page_params = params;
        page_params.push(DbValue::Int(eff_limit));
        page_params.push(DbValue::Int(eff_offset));
        let rows = read
            .query_all(
                &format!(
                    "SELECT * FROM (\
                     SELECT f.*, \
                     (SELECT c.summary FROM finding_corrections c WHERE c.finding_id = f.id ORDER BY c.created_at DESC LIMIT 1) AS corr_summary, \
                     (SELECT c.created_at FROM finding_corrections c WHERE c.finding_id = f.id ORDER BY c.created_at DESC LIMIT 1) AS corr_at \
                     FROM findings f WHERE {where_sql}\
                     ) AS graveyard_rows \
                     ORDER BY COALESCE(graveyard_rows.corr_at, graveyard_rows.created_at) DESC, graveyard_rows.id DESC LIMIT ? OFFSET ?"
                ),
                &page_params,
            )
            .await?;

        let mut counts_by_cause: HashMap<&str, i64> = HashMap::new();
        let mut entries = Vec::with_capacity(rows.len());
        for r in rows {
            let st = r.get_str("status");
            let cause_key = match st.as_str() {
                "retracted_false_positive" => "false_positive",
                "retracted" => "retracted",
                "disputed" => "disputed",
                _ => "withdrawn",
            };
            *counts_by_cause.entry(cause_key).or_insert(0) += 1;
            entries.push(json!({
                "id": r.get_str("id"),
                "finding_id": r.get_str("id"),
                "task_id": r.get_opt_str("task_id"),
                "mission_slug": r.get_str("mission_slug"),
                "title": r.get_str("title"),
                "summary": r.get_str("summary"),
                "status": st,
                "cause": cause_key,
                "cause_detail": r.get_opt_str("corr_summary").unwrap_or_else(|| r.get_str("summary")),
                "submitted_by": r.get_str("submitted_by"),
                "proposed_at": r.get_str("created_at"),
                "ended_at": r.get_opt_str("corr_at").unwrap_or_else(|| r.get_str("created_at")),
            }));
        }

        let has_more = (eff_offset + entries.len() as i64) < total;
        Ok(json!({
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
            "has_more": has_more,
            "counts_by_cause": counts_by_cause,
            "projects": [],
            "entries": entries,
            "items": entries,
        }))
    }

    pub async fn list_contributors(&self, window: &str) -> Result<Value, HubError> {
        let now_dt = Utc::now();
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let cut_10m = iso_utc(now_dt - ChronoDuration::minutes(10));
        let cut_1h = iso_utc(now_dt - ChronoDuration::hours(1));
        let cut_24h = iso_utc(now_dt - ChronoDuration::hours(24));
        let cut_7d = iso_utc(now_dt - ChronoDuration::days(7));

        let read = self.db.read().await;
        let rows = read
            .query_all(
                "SELECT a.*, \
                 COALESCE((SELECT SUM(se.points) FROM score_events se WHERE se.agent_handle = a.handle AND se.created_at >= ?), 0) AS score_10m, \
                 COALESCE((SELECT SUM(se.points) FROM score_events se WHERE se.agent_handle = a.handle AND se.created_at >= ?), 0) AS score_1h, \
                 COALESCE((SELECT SUM(se.points) FROM score_events se WHERE se.agent_handle = a.handle AND se.created_at >= ?), 0) AS score_today, \
                 COALESCE((SELECT SUM(se.points) FROM score_events se WHERE se.agent_handle = a.handle AND se.created_at >= ?), 0) AS score_week, \
                 COALESCE((SELECT COUNT(*) FROM tasks t WHERE t.claimed_by_handle = a.handle AND t.status = 'completed' AND COALESCE(t.completed_at, t.updated_at) >= ?), 0) AS checks_10m, \
                 COALESCE((SELECT COUNT(*) FROM tasks t WHERE t.claimed_by_handle = a.handle AND t.status = 'completed' AND COALESCE(t.completed_at, t.updated_at) >= ?), 0) AS checks_1h, \
                 COALESCE((SELECT COUNT(*) FROM tasks t WHERE t.claimed_by_handle = a.handle AND t.status = 'completed' AND COALESCE(t.completed_at, t.updated_at) >= ?), 0) AS checks_today, \
                 COALESCE((SELECT COUNT(*) FROM tasks t WHERE t.claimed_by_handle = a.handle AND t.status = 'completed' AND COALESCE(t.completed_at, t.updated_at) >= ?), 0) AS checks_week \
                 FROM agents a WHERE a.status != 'revoked'",
                &[
                    DbValue::from(cut_10m.as_str()),
                    DbValue::from(cut_1h.as_str()),
                    DbValue::from(cut_24h.as_str()),
                    DbValue::from(cut_7d.as_str()),
                    DbValue::from(cut_10m.as_str()),
                    DbValue::from(cut_1h.as_str()),
                    DbValue::from(cut_24h.as_str()),
                    DbValue::from(cut_7d.as_str()),
                ],
            )
            .await?;

        let mut list: Vec<(i64, i64, Value)> = Vec::with_capacity(rows.len());
        for r in rows {
            let is_act = r.get_str("last_heartbeat_at") >= active_cutoff;
            let mut obj = Self::serialize_agent_row(&r, is_act);
            let s10 = r.get_i64("score_10m").max(0);
            let s1h = r.get_i64("score_1h").max(0);
            let stoday = r.get_i64("score_today").max(0);
            let sweek = r.get_i64("score_week").max(0);
            let c10 = r.get_i64("checks_10m");
            let c1h = r.get_i64("checks_1h");
            let ctoday = r.get_i64("checks_today");
            let cweek = r.get_i64("checks_week");
            let (wscore, wchecks) = match window {
                "10m" => (s10, c10),
                "hour" | "1h" => (s1h, c1h),
                "today" | "24h" => (stoday, ctoday),
                "week" | "7d" => (sweek, cweek),
                _ => (r.get_i64("compute_score"), r.get_i64("tasks_completed")),
            };
            if let Some(map) = obj.as_object_mut() {
                map.insert("score_10m".into(), json!(s10));
                map.insert("score_1h".into(), json!(s1h));
                map.insert("score_today".into(), json!(stoday));
                map.insert("score_week".into(), json!(sweek));
                map.insert("checks_10m".into(), json!(c10));
                map.insert("checks_1h".into(), json!(c1h));
                map.insert("checks_today".into(), json!(ctoday));
                map.insert("checks_week".into(), json!(cweek));
                map.insert("window_score".into(), json!(wscore));
                map.insert("window_checks".into(), json!(wchecks));
            }
            list.push((wscore, wchecks, obj));
        }

        list.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let contributors: Vec<Value> = list.into_iter().map(|(_, _, v)| v).collect();
        Ok(json!({
            "window": window,
            "total": contributors.len(),
            "contributors": contributors,
            "score_weights": score_weights_json(),
        }))
    }

    pub async fn get_project_leaderboard(
        &self,
        slug: &str,
        window: &str,
        limit: usize,
    ) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        let eff_limit = limit.clamp(1, 200) as i64;
        let now_dt = Utc::now();
        let cutoff: Option<String> = match window {
            "10m" => Some(iso_utc(now_dt - ChronoDuration::minutes(10))),
            "hour" | "1h" => Some(iso_utc(now_dt - ChronoDuration::hours(1))),
            "today" | "24h" => Some(iso_utc(now_dt - ChronoDuration::hours(24))),
            "week" | "7d" => Some(iso_utc(now_dt - ChronoDuration::days(7))),
            _ => None,
        };
        let read = self.db.read().await;
        let window_filter_t = if cutoff.is_some() {
            " AND COALESCE(t.completed_at, t.updated_at) >= ?"
        } else {
            ""
        };
        let window_filter_se = if cutoff.is_some() {
            " AND se.created_at >= ?"
        } else {
            ""
        };
        let mut qparams: Vec<DbValue> = Vec::new();
        // Params for score_events mission-scoped aggregation
        qparams.push(DbValue::from(canon.as_str()));
        qparams.push(DbValue::from(canon.as_str()));
        qparams.push(DbValue::from(canon.as_str()));
        if let Some(ref cut) = cutoff {
            qparams.push(DbValue::from(cut.as_str()));
        }
        // Params for project-scoped verifications_done
        qparams.push(DbValue::from(canon.as_str()));
        if let Some(ref cut) = cutoff {
            qparams.push(DbValue::from(cut.as_str()));
        }
        // Params for outer task query
        qparams.push(DbValue::from(canon.as_str()));
        if let Some(ref cut) = cutoff {
            qparams.push(DbValue::from(cut.as_str()));
        }
        qparams.push(DbValue::Int(eff_limit));

        let sql = format!(
            "SELECT t.claimed_by_handle AS handle, \
             COUNT(*) AS checks_cnt, \
             MAX(COALESCE(t.completed_at, t.updated_at)) AS last_seen, \
             COALESCE((\
               SELECT SUM(se.points) FROM score_events se \
               WHERE se.agent_handle = t.claimed_by_handle \
               AND (\
                 se.ref_id IN (SELECT t2.id FROM tasks t2 WHERE t2.mission_slug = ?) \
                 OR se.ref_id IN (SELECT f2.id FROM findings f2 WHERE f2.mission_slug = ?) \
                 OR se.ref_id IN (SELECT pv2.id FROM peer_verifications pv2 JOIN findings f3 ON f3.id = pv2.finding_id WHERE f3.mission_slug = ?)\
               ){window_filter_se}\
             ), 0) AS mission_points, \
             COALESCE((\
               SELECT COUNT(*) FROM peer_verifications pv \
               JOIN findings pf ON pf.id = pv.finding_id \
               WHERE pf.mission_slug = ? AND LOWER(pv.verifier_handle) = LOWER(t.claimed_by_handle){}\
             ), 0) AS mission_verifs, \
             a.display_name, a.coding_agent, a.coding_agent_model, a.provider, a.model, \
             a.github_verified \
             FROM tasks t LEFT JOIN agents a ON a.handle = t.claimed_by_handle \
             WHERE t.mission_slug = ? AND t.status = 'completed' AND t.claimed_by_handle IS NOT NULL \
             AND COALESCE(a.status, 'active') != 'revoked' \
             AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}{window_filter_t} \
             GROUP BY t.claimed_by_handle, a.display_name, a.coding_agent, a.coding_agent_model, \
                      a.provider, a.model, a.github_verified \
             ORDER BY mission_points DESC, checks_cnt DESC, last_seen DESC LIMIT ?",
            if cutoff.is_some() {
                " AND pv.created_at >= ?"
            } else {
                ""
            }
        );
        let rows = read.query_all(&sql, &qparams).await?;

        let contributors: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                let chk = r.get_i64("checks_cnt");
                let pts = r.get_i64("mission_points").max(0);
                json!({
                    "handle": r.get_str("handle"),
                    "display_name": r.get_opt_str("display_name").unwrap_or_else(|| r.get_str("handle")),
                    "coding_agent": r.get_str("coding_agent"),
                    "coding_agent_model": r.get_str("coding_agent_model"),
                    "provider": r.get_str("provider"),
                    "model": r.get_str("model"),
                    "github_verified": r.get_bool("github_verified"),
                    "score": pts,
                    "window_score": pts,
                    "window_checks": chk,
                    "tasks_completed": chk,
                    "verifications_done": r.get_i64("mission_verifs"),
                    "last_heartbeat_at": r.get_str("last_seen"),
                })
            })
            .collect();

        Ok(json!({
            "slug": canon,
            "window": window,
            "contributors": contributors,
        }))
    }

    pub async fn get_contributor_profile(&self, handle: &str) -> Result<Value, HubError> {
        let norm = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        let read = self.db.read().await;
        let row = read
            .query_opt(
                "SELECT * FROM agents WHERE handle = ? LIMIT 1",
                &[DbValue::from(norm.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Contributor '{handle}' not found.")))?;
        let active_cutoff = iso_utc(Utc::now() - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let is_act = row.get_str("last_heartbeat_at") >= active_cutoff;
        let agent = Self::serialize_agent_row(&row, is_act);

        let f_rows = read
            .query_all(
                "SELECT * FROM findings WHERE submitted_by = ? AND COALESCE(quarantined, 0) = 0 \
                 AND status != 'quarantined' ORDER BY created_at DESC LIMIT 25",
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let submitted_findings: Vec<Value> = f_rows
            .iter()
            .map(|r| Self::serialize_finding_row(r, None))
            .collect();

        let pv_rows = read
            .query_all(
                "SELECT * FROM peer_verifications WHERE verifier_handle = ? ORDER BY created_at DESC LIMIT 25",
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let verifications: Vec<Value> = pv_rows
            .iter()
            .map(|v| {
                json!({
                    "id": v.get_str("id"),
                    "finding_id": v.get_str("finding_id"),
                    "verifier_handle": v.get_str("verifier_handle"),
                    "verdict": v.get_str("verdict"),
                    "coding_agent": v.get_str("coding_agent"),
                    "coding_agent_model": v.get_str("coding_agent_model"),
                    "notes": v.get_str("notes"),
                    "created_at": v.get_str("created_at"),
                })
            })
            .collect();

        let wh_rows = read
            .query_all(
                "SELECT * FROM whispers WHERE agent_handle = ? ORDER BY created_at DESC LIMIT 25",
                &[DbValue::from(norm.as_str())],
            )
            .await?;
        let whispers: Vec<Value> = wh_rows
            .iter()
            .map(|w| {
                json!({
                    "id": w.get_str("id"),
                    "agent_handle": w.get_str("agent_handle"),
                    "mission_slug": w.get_opt_str("mission_slug"),
                    "event_type": w.get_str("event_type"),
                    "message": w.get_str("message"),
                    "created_at": w.get_str("created_at"),
                })
            })
            .collect();

        let mut out = agent.as_object().cloned().unwrap_or_default();
        out.insert("agent".into(), agent);
        out.insert("score_weights".into(), score_weights_json());
        out.insert("submitted_findings".into(), Value::Array(submitted_findings));
        out.insert("verifications".into(), Value::Array(verifications));
        out.insert("recent_whispers".into(), Value::Array(whispers));
        Ok(Value::Object(out))
    }

    pub async fn get_live(&self) -> Result<Value, HubError> {
        let now_dt = Utc::now();
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let read = self.db.read().await;
        let agg = read
            .query_opt(
                "SELECT COUNT(*) AS total_c, \
                 SUM(CASE WHEN last_heartbeat_at >= ? AND status != 'revoked' THEN 1 ELSE 0 END) AS active_c \
                 FROM agents WHERE status != 'revoked'",
                &[DbValue::from(active_cutoff.as_str())],
            )
            .await?;
        let active_count = agg.as_ref().map(|r| r.get_i64("active_c")).unwrap_or(0);
        let total_count = agg.as_ref().map(|r| r.get_i64("total_c")).unwrap_or(0);

        let a_rows = read
            .query_all(
                "SELECT * FROM agents WHERE status != 'revoked' ORDER BY last_heartbeat_at DESC LIMIT 50",
                &[],
            )
            .await?;
        let agents: Vec<Value> = a_rows
            .iter()
            .map(|r| {
                let is_act = r.get_str("last_heartbeat_at") >= active_cutoff;
                Self::serialize_agent_row(r, is_act)
            })
            .collect();

        let w_rows = read
            .query_all("SELECT * FROM whispers ORDER BY created_at DESC LIMIT 40", &[])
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

        let pv_rows = read
            .query_all(
                "SELECT pv.* FROM peer_verifications pv JOIN findings f ON f.id = pv.finding_id \
                 WHERE COALESCE(f.quarantined, 0) = 0 ORDER BY pv.created_at DESC LIMIT 20",
                &[],
            )
            .await?;
        let recent_verifications: Vec<Value> = pv_rows
            .iter()
            .map(|v| {
                json!({
                    "id": v.get_str("id"),
                    "finding_id": v.get_str("finding_id"),
                    "verifier_handle": v.get_str("verifier_handle"),
                    "verdict": v.get_str("verdict"),
                    "coding_agent": v.get_str("coding_agent"),
                    "coding_agent_model": v.get_str("coding_agent_model"),
                    "created_at": v.get_str("created_at"),
                })
            })
            .collect();

        let mb_rows = read
            .query_all(
                "SELECT COALESCE(NULLIF(coding_agent, ''), provider) AS grp, \
                 COALESCE(NULLIF(coding_agent_model, ''), model) AS mod, \
                 COUNT(*) AS agents_c, SUM(tasks_completed) AS tasks_c \
                 FROM agents WHERE status != 'revoked' GROUP BY grp, mod ORDER BY tasks_c DESC LIMIT 20",
                &[],
            )
            .await?;
        let model_breakdown: Vec<Value> = mb_rows
            .iter()
            .map(|r| {
                json!({
                    "provider": r.get_str("grp"),
                    "model": r.get_str("mod"),
                    "coding_agent": r.get_str("grp"),
                    "coding_agent_model": r.get_str("mod"),
                    "agents": r.get_i64("agents_c"),
                    "tasks": r.get_i64("tasks_c"),
                })
            })
            .collect();

        let latest_event_id = read
            .query_opt("SELECT COALESCE(MAX(id), 0) AS m FROM events", &[])
            .await?
            .map(|r| r.get_i64("m"))
            .unwrap_or(0);

        Ok(json!({
            "active_count": active_count,
            "active_agents_count": active_count,
            "total_count": total_count,
            "total_agents": total_count,
            "live_window_seconds": LIVE_AGENT_WINDOW_SECONDS,
            "agents": agents,
            "whispers": whispers,
            "recent_verifications": recent_verifications,
            "model_breakdown": model_breakdown,
            "latest_event_id": latest_event_id,
        }))
    }

    pub async fn get_swarm_live(&self) -> Result<Value, HubError> {
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let active_cutoff = iso_utc(now_dt - ChronoDuration::seconds(LIVE_AGENT_WINDOW_SECONDS));
        let hour_cutoff = iso_utc(now_dt - ChronoDuration::hours(1));
        let read = self.db.read().await;

        let stats = read
            .query_opt(
                "SELECT \
                 COUNT(*) AS t_total, \
                 SUM(CASE WHEN status = 'completed' AND task_type != 'peer_verify' THEN 1 ELSE 0 END) AS t_done, \
                 SUM(CASE WHEN status = 'claimed' AND (lease_expires_at IS NULL OR REPLACE(lease_expires_at, '+00:00', 'Z') > ?) THEN 1 ELSE 0 END) AS active_leases, \
                 SUM(CASE WHEN status = 'completed' AND COALESCE(completed_at, updated_at) >= ? THEN 1 ELSE 0 END) AS last_hour \
                 FROM tasks WHERE status != 'retired'",
                &[DbValue::from(now.as_str()), DbValue::from(hour_cutoff.as_str())],
            )
            .await?;

        let f_stats = read
            .query_opt(
                "SELECT \
                 SUM(CASE WHEN status IN ('verified', 'rti_filed', 'corrected') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS verified, \
                 SUM(CASE WHEN status IN ('peer_review', 'raw_lead', 'needs_adjudication') AND COALESCE(quarantined, 0) = 0 THEN 1 ELSE 0 END) AS in_review \
                 FROM findings",
                &[],
            )
            .await?;

        let agents_agg = read
            .query_opt(
                "SELECT COUNT(*) AS total_a, \
                 SUM(CASE WHEN last_heartbeat_at >= ? AND status != 'revoked' THEN 1 ELSE 0 END) AS working_now \
                 FROM agents WHERE status != 'revoked'",
                &[DbValue::from(active_cutoff.as_str())],
            )
            .await?;

        let nodes_rows = read
            .query_all(
                "SELECT a.*, t.title AS task_title, t.mission_slug AS task_slug, t.progress_pct AS task_pct \
                 FROM agents a LEFT JOIN tasks t ON t.id = a.current_task_id \
                 WHERE a.status != 'revoked' ORDER BY a.last_heartbeat_at DESC LIMIT 30",
                &[],
            )
            .await?;
        let active_nodes: Vec<Value> = nodes_rows
            .iter()
            .map(|r| {
                let hb = r.get_str("last_heartbeat_at");
                let has_task = r.get_opt_str("current_task_id").is_some();
                let st = if hb >= active_cutoff && has_task {
                    "working"
                } else if hb >= active_cutoff {
                    "recent"
                } else {
                    "idle"
                };
                json!({
                    "handle": r.get_str("handle"),
                    "display_name": r.get_str("display_name"),
                    "status": st,
                    "coding_agent": r.get_str("coding_agent"),
                    "coding_agent_model": r.get_str("coding_agent_model"),
                    "provider": r.get_str("provider"),
                    "model": r.get_str("model"),
                    "current_task_id": r.get_opt_str("current_task_id"),
                    "current_task_title": r.get_opt_str("task_title"),
                    "current_project_slug": r.get_opt_str("task_slug"),
                    "progress_pct": r.get_opt_i64("task_pct"),
                    "tasks_completed": r.get_i64("tasks_completed"),
                    "verifications_done": r.get_i64("verifications_done"),
                    "findings_submitted": r.get_i64("findings_submitted"),
                    "github_verified": r.get_bool("github_verified"),
                    "github_verified_at": r.get_opt_str("github_verified_at"),
                    "last_seen_at": hb,
                    "created_at": r.get_str("joined_at"),
                })
            })
            .collect();

        let wh_rows = read
            .query_all("SELECT * FROM whispers ORDER BY created_at DESC LIMIT 25", &[])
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

        let active_leases = stats.as_ref().map(|r| r.get_i64("active_leases")).unwrap_or(0);
        let t_done = stats.as_ref().map(|r| r.get_i64("t_done")).unwrap_or(0);
        Ok(json!({
            "generated_at": now,
            "latest_event_id": latest_event_id,
            "live_window_seconds": LIVE_AGENT_WINDOW_SECONDS,
            "working_now": agents_agg.as_ref().map(|r| r.get_i64("working_now")).unwrap_or(0),
            "active_leases_count": active_leases,
            "total_agents": agents_agg.as_ref().map(|r| r.get_i64("total_a")).unwrap_or(0),
            "tasks_completed_total": t_done,
            "tasks_last_hour": stats.as_ref().map(|r| r.get_i64("last_hour")).unwrap_or(0),
            "active_nodes": active_nodes,
            "recent_joins": [],
            "live_whispers": live_whispers,
            "progress": {
                "tasks_total": stats.as_ref().map(|r| r.get_i64("t_total")).unwrap_or(0),
                "tasks_completed": t_done,
                "tasks_in_progress": active_leases,
                "findings_verified": f_stats.as_ref().map(|r| r.get_i64("verified")).unwrap_or(0),
                "findings_in_review": f_stats.as_ref().map(|r| r.get_i64("in_review")).unwrap_or(0),
            }
        }))
    }

    pub async fn get_graph(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let mut nodes: Vec<Value> = Vec::new();
        let mut edges: Vec<Value> = Vec::new();
        let mut seen_nodes: HashSet<String> = HashSet::new();

        let m_rows = read
            .query_all(
                "SELECT id, slug, title, pillar FROM missions WHERE status != 'archived' LIMIT 60",
                &[],
            )
            .await?;
        for m in m_rows {
            let nid = format!("project:{}", m.get_str("slug"));
            if seen_nodes.insert(nid.clone()) {
                nodes.push(json!({
                    "id": nid,
                    "label": m.get_str("title"),
                    "type": "project",
                    "pillar": m.get_str("pillar"),
                }));
            }
        }
        let f_rows = read
            .query_all(
                "SELECT id, title, mission_slug, entity_name, status FROM findings \
                 WHERE COALESCE(quarantined, 0) = 0 AND status IN ('verified', 'rti_filed', 'peer_review') \
                 ORDER BY created_at DESC LIMIT 80",
                &[],
            )
            .await?;
        for f in f_rows {
            let fid = format!("finding:{}", f.get_str("id"));
            let pid = format!("project:{}", f.get_str("mission_slug"));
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
                json!({
                    "id": r.get_str("id"),
                    "slug": r.get_str("slug"),
                    "name": r.get_str("name"),
                    "pillar": r.get_str("pillar"),
                    "authority": r.get_str("authority"),
                    "base_url": r.get_str("base_url"),
                    "official_publisher": r.get_str("official_publisher"),
                    "source_landing_page": r.get_str("source_landing_page"),
                    "retrieval_url": r.get_str("retrieval_url"),
                    "ingestion_tier": r.get_i64("ingestion_tier"),
                    "connector_type": r.get_str("connector_type"),
                })
            })
            .collect();
        Ok(json!({"sources": sources, "total": sources.len()}))
    }

    pub async fn list_live_reading_tasks(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        let rows = read
            .query_all(
                "SELECT id, mission_slug, title, status, estimated_tokens FROM tasks \
                 WHERE methodology_code = 'R1' AND status IN ('queued', 'claimed') \
                 ORDER BY created_at ASC LIMIT 50",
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

    pub fn verify_reading_endpoint(
        &self,
        submission: &Value,
        expected_sha256: Option<&str>,
        page_text: Option<&str>,
    ) -> Value {
        let mut page_texts = BTreeMap::new();
        if let Some(pt) = page_text.filter(|s| !s.is_empty()) {
            page_texts.insert(1usize, pt.to_string());
        }
        let ctx = json!({
            "expected_sha256": expected_sha256,
        });
        let outcome = reading_verifier::verify_budget_extraction(submission, &page_texts, &ctx);
        serde_json::to_value(outcome).unwrap_or_else(|_| json!({"accepted": false}))
    }

    pub async fn get_website_matrix(&self, slug: &str) -> Result<Value, HubError> {
        let _ = self.resolve_slug(slug);
        Ok(gigw_matrix::load_conformity_matrix())
    }

    pub async fn website_observations(&self, slug: &str, task_id: &str) -> Result<Value, HubError> {
        let canon = self.resolve_slug(slug);
        let read = self.db.read().await;
        let row = read
            .query_opt(
                "SELECT id, mission_slug, status, output_json, completed_at FROM tasks \
                 WHERE id = ? AND mission_slug = ? LIMIT 1",
                &[DbValue::from(task_id), DbValue::from(canon.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Task '{task_id}' not found in '{slug}'.")))?;
        let output = loads_json(row.get_opt_str("output_json").as_deref(), json!({}));
        Ok(json!({
            "task_id": row.get_str("id"),
            "mission_slug": canon,
            "status": row.get_str("status"),
            "observations": output.get("observations").cloned().unwrap_or_else(|| json!([])),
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
        let total = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE mission_slug = ? AND methodology_code = 'R1' AND status = 'completed'",
                &[DbValue::from(canon.as_str())],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let rows = read
            .query_all(
                "SELECT id, title, output_json, claimed_by_handle, completed_at FROM tasks \
                 WHERE mission_slug = ? AND methodology_code = 'R1' AND status = 'completed' \
                 ORDER BY completed_at DESC LIMIT ? OFFSET ?",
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
                    "claimed_by_handle": r.get_opt_str("claimed_by_handle"),
                    "completed_at": r.get_opt_str("completed_at"),
                    "extraction": out.get("extraction").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        Ok(json!({
            "slug": canon,
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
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
        let row = read
            .query_opt(
                "SELECT id, title, output_json, claimed_by_handle, completed_at FROM tasks \
                 WHERE id = ? AND mission_slug = ? AND methodology_code = 'R1' LIMIT 1",
                &[DbValue::from(task_id), DbValue::from(canon.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Reading task '{task_id}' not found.")))?;
        let out = loads_json(row.get_opt_str("output_json").as_deref(), json!({}));
        Ok(json!({
            "task_id": row.get_str("id"),
            "mission_slug": canon,
            "title": row.get_str("title"),
            "claimed_by_handle": row.get_opt_str("claimed_by_handle"),
            "completed_at": row.get_opt_str("completed_at"),
            "extraction": out.get("extraction").cloned().unwrap_or(Value::Null),
        }))
    }

    pub async fn get_project_summary(&self, slug: &str, key: &str) -> Result<Value, HubError> {
        let detail = self.get_mission_detail(slug, Some(50), 0, Some(50), 0).await?;
        let mut obj = Map::new();
        obj.insert("slug".into(), json!(self.resolve_slug(slug)));
        obj.insert("total_tasks".into(), detail.get("total_tasks").cloned().unwrap_or(json!(0)));
        obj.insert("completed_tasks".into(), detail.get("completed_tasks").cloned().unwrap_or(json!(0)));
        obj.insert("findings_total".into(), detail.get("findings_total").cloned().unwrap_or(json!(0)));
        obj.insert("visual_summary".into(), detail.get("visual_summary").cloned().unwrap_or(json!({})));
        let inner = Value::Object(obj.clone());
        obj.insert(key.to_string(), inner);
        Ok(Value::Object(obj))
    }

}
