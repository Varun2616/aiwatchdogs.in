use super::*;

impl DeskService {
    // -----------------------------------------------------------------------
    // RTI Drafts & Editorial Corrections
    // -----------------------------------------------------------------------

    /// Create or retrieve an RTI Act 2005 draft, honoring editorial holds
    /// (`under_review`, `retracted`, `quarantined`, `disputed`, or stale `editorial_hold` drafts).
    /// Any citizen `public_authority_override` ALWAYS produces a private non-persisted preview
    /// so personal addressee edits never mutate the shared draft for other citizens.
    pub async fn create_or_get_rti_draft(
        &self,
        finding_id: &str,
        public_authority_override: Option<&str>,
        preview: Option<bool>,
    ) -> Result<Value, HubError> {
        let clean_override = match public_authority_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let single = validate_strict_single_line_text(raw, "public_authority", 200, true)
                    .map_err(HubError::unprocessable)?;
                if contains_pii(&single) {
                    return Err(HubError::unprocessable(
                        "public_authority override rejected by DPDP PII guardrail.",
                    ));
                }
                let bad_terms = scan_forbidden_terms(&single);
                if !bad_terms.is_empty() {
                    return Err(HubError::unprocessable(format!(
                        "public_authority override rejected by BNS Sec 356 guardrail: {}",
                        bad_terms.join(", ")
                    )));
                }
                Some(single)
            }
            None => None,
        };

        // VB-H21 + HUB-40: Scope `DbRead` strictly BEFORE any CPU work or write transaction,
        // hide demo samples and archived-mission findings (404), and block cleared/held statuses.
        let (row, status_low, existing_draft) = {
            let read = self.db.read().await;
            let row = read
                .query_opt(
                    "SELECT f.* FROM findings f \
                     WHERE f.id = ? \
                       AND COALESCE(f.is_demo_sample, 0) = 0 \
                       AND EXISTS (SELECT 1 FROM missions m WHERE m.id = f.mission_id AND m.status != 'archived')",
                    &[DbValue::from(finding_id)],
                )
                .await?
                .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
            let status_low = row.get_str("status").to_ascii_lowercase();
            let ed_low = row.get_str("editorial_status").to_ascii_lowercase();
            if row.get_bool("quarantined")
                || status_low == "quarantined"
                || EDITORIAL_HOLD_STATUSES.contains(&ed_low.as_str())
                || is_graveyard_finding_status(&status_low)
            {
                return Err(HubError::conflict(format!(
                    "RTI draft generation is on editorial hold for finding '{finding_id}' (status='{status_low}', editorial_status='{ed_low}')."
                )));
            }
            if matches!(status_low.as_str(), "cleared" | "resolved_explained") {
                return Err(HubError::conflict(format!(
                    "RTI draft generation is unavailable for cleared/resolved finding '{finding_id}' (status='{status_low}')."
                )));
            }

            // Check existing persisted draft for editorial_hold / quarantine (e.g., corrected findings awaiting regenerated figures).
            let existing_draft = read
                .query_opt(
                    "SELECT * FROM rti_drafts WHERE finding_id = ? LIMIT 1",
                    &[DbValue::from(finding_id)],
                )
                .await?;
            (row, status_low, existing_draft)
        };

        if let Some(ref existing) = existing_draft {
            let ex_st = existing.get_str("status").to_ascii_lowercase();
            if matches!(ex_st.as_str(), "editorial_hold" | "quarantined") {
                let notice = existing.get_str("editorial_notice");
                return Err(HubError::conflict(format!(
                    "RTI draft for finding '{finding_id}' is on editorial hold (status='{ex_st}'){}.",
                    if notice.trim().is_empty() {
                        String::new()
                    } else {
                        format!(": {}", notice.trim())
                    }
                )));
            }
        }

        let is_verified = is_verified_finding_status(&status_low);
        // Any custom addressee override MUST stay a private non-persisted preview!
        let has_override = clean_override.is_some();
        let want_preview = has_override
            || preview.unwrap_or(!is_verified)
            || !is_verified
            || self.db.is_read_only();

        // VB-H21: Return existing non-held persisted drafts directly from the read phase without
        // opening a write transaction or bumping `db.write_generation()` / flushing `ReadCache`.
        if !want_preview {
            if let Some(ex) = existing_draft {
                return Ok(json!({
                    "rti_draft": Self::serialize_rti_row(&ex, false, true),
                }));
            }
        }

        if want_preview {
            let title = row.get_str("title");
            let summary = row.get_str("summary");
            let entity = row.get_str("entity_name");
            let jurisdiction = row.get_str("jurisdiction");
            let fiscal_year = row.get_str("fiscal_year");
            let method = row.get_str("methodology_code");
            let metrics = loads_json(
                row.get_opt_str("anomaly_metrics_json").as_deref(),
                json!({}),
            );
            let exposure =
                public_exposure_inr(&method, row.get_f64("monetary_exposure_inr"), &metrics);
            let default_auth = row.get_str("suggested_authority");
            let eff_auth = clean_override.as_deref().or(if default_auth.is_empty() {
                None
            } else {
                Some(default_auth.as_str())
            });
            let source_url = row.get_str("source_url");
            let citations = loads_json(row.get_opt_str("citations_json").as_deref(), json!([]));
            let finding_val = json!({
                "id": finding_id,
                "title": title,
                "summary": summary,
                "entity_name": entity,
                "jurisdiction": jurisdiction,
                "fiscal_year": fiscal_year,
                "methodology_code": method,
                "monetary_exposure_inr": exposure,
                "suggested_authority": default_auth,
                "source_url": source_url,
                "rule_triggered": row.get_str("rule_triggered"),
                "anomaly_metrics": metrics,
                "citations": citations,
            });
            let draft =
                generate_rti_draft(&finding_val, eff_auth).map_err(HubError::unprocessable)?;
            let now = utc_now_iso();
            return Ok(json!({
                "rti_draft": {
                    "id": format!("rti-preview-{finding_id}"),
                    "finding_id": finding_id,
                    "version": 1,
                    "public_authority": draft.public_authority,
                    "cpio_designation": draft.cpio_designation,
                    "rti_portal_url": draft.rti_portal_url,
                    "jurisdiction_level": draft.jurisdiction_level,
                    "state_name": draft.state_name,
                    "filing_channel": draft.filing_channel,
                    "fee_note": draft.fee_rules,
                    "central_portal_warning": draft.central_portal_warning,
                    "statutory_sections": draft.statutory_sections,
                    "subject": draft.subject,
                    "body_text": draft.body_text,
                    "word_count": draft.word_count,
                    "requested_records": draft.requested_records,
                    "status": "preview",
                    "editorial_notice": "",
                    "is_preview": true,
                    "persisted": false,
                    "created_at": now,
                }
            }));
        }

        // F060 + VB-H21 + HUB-40: Lock finding + read/generate/insert RTI draft atomically inside
        // `tx_no_bump()` (using EXISTS so PG `FOR UPDATE` locks only `findings`) and bump
        // `ReadCache` via `tx.mark_mutated()` ONLY when a new draft row is actually inserted.
        let mut tx = self.db.tx_no_bump().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let fresh_row = tx
            .query_opt(
                &format!(
                    "SELECT * FROM findings f \
                     WHERE f.id = ? \
                       AND COALESCE(f.is_demo_sample, 0) = 0 \
                       AND EXISTS (SELECT 1 FROM missions m WHERE m.id = f.mission_id AND m.status != 'archived'){lock_clause}"
                ),
                &[DbValue::from(finding_id)],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let fresh_st = fresh_row.get_str("status").to_ascii_lowercase();
        let fresh_ed = fresh_row.get_str("editorial_status").to_ascii_lowercase();
        if fresh_row.get_bool("quarantined")
            || !is_verified_finding_status(&fresh_st)
            || EDITORIAL_HOLD_STATUSES.contains(&fresh_ed.as_str())
        {
            return Err(HubError::conflict(format!(
                "RTI draft persistence blocked for finding '{finding_id}' (status='{fresh_st}', editorial_status='{fresh_ed}')."
            )));
        }
        if let Some(ex) = tx
            .query_opt(
                &format!("SELECT * FROM rti_drafts WHERE finding_id = ?{lock_clause}"),
                &[DbValue::from(finding_id)],
            )
            .await?
        {
            let ex_st = ex.get_str("status").to_ascii_lowercase();
            if matches!(ex_st.as_str(), "editorial_hold" | "quarantined") {
                return Err(HubError::conflict(format!(
                    "RTI draft for finding '{finding_id}' is on editorial hold (status='{ex_st}')."
                )));
            }
            tx.commit().await?;
            return Ok(json!({
                "rti_draft": Self::serialize_rti_row(&ex, false, true),
            }));
        }

        let default_auth = fresh_row.get_str("suggested_authority");
        let eff_auth = if default_auth.is_empty() {
            None
        } else {
            Some(default_auth.as_str())
        };
        let fresh_method = fresh_row.get_str("methodology_code");
        let fresh_metrics = loads_json(
            fresh_row.get_opt_str("anomaly_metrics_json").as_deref(),
            json!({}),
        );
        let fresh_exposure = public_exposure_inr(
            &fresh_method,
            fresh_row.get_f64("monetary_exposure_inr"),
            &fresh_metrics,
        );
        let finding_val = json!({
            "id": finding_id,
            "title": fresh_row.get_str("title"),
            "summary": fresh_row.get_str("summary"),
            "entity_name": fresh_row.get_str("entity_name"),
            "jurisdiction": fresh_row.get_str("jurisdiction"),
            "fiscal_year": fresh_row.get_str("fiscal_year"),
            "methodology_code": fresh_method,
            "monetary_exposure_inr": fresh_exposure,
            "suggested_authority": default_auth,
            "source_url": fresh_row.get_str("source_url"),
            "rule_triggered": fresh_row.get_str("rule_triggered"),
            "anomaly_metrics": fresh_metrics,
            "citations": loads_json(fresh_row.get_opt_str("citations_json").as_deref(), json!([])),
        });
        let draft = generate_rti_draft(&finding_val, eff_auth).map_err(HubError::unprocessable)?;
        let now = utc_now_iso();

        let rti_id = format!("rti-{}", rand_hex(6));
        let inserted = tx
            .execute(
                "INSERT INTO rti_drafts (\
                    id, finding_id, version, public_authority, cpio_designation, rti_portal_url, \
                    jurisdiction_level, state_name, filing_channel, fee_note, central_portal_warning, \
                    statutory_sections_json, subject, body_text, word_count, requested_records_json, \
                    status, created_at, updated_at\
                 ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?) \
                 ON CONFLICT(finding_id) DO NOTHING",
                &[
                    DbValue::from(rti_id.as_str()),
                    DbValue::from(finding_id),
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
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
        if inserted > 0 {
            tx.mark_mutated();
        }
        let saved = tx
            .query_opt(
                "SELECT * FROM rti_drafts WHERE finding_id = ?",
                &[DbValue::from(finding_id)],
            )
            .await?
            .ok_or_else(|| HubError::internal("Failed to fetch persisted RTI draft."))?;
        tx.commit().await?;

        Ok(json!({
            "rti_draft": Self::serialize_rti_row(&saved, false, true),
        }))
    }

    /// Record an editorial correction: validates `correction_type`/`new_status`/`editorial_status`,
    /// deduplicates idempotent replays, optionally updates finding headline/summary/metrics,
    /// holds or regenerates RTI drafts for corrected/retracted/under_review/quarantined findings,
    /// rejects un-quorumed silent `verified` with HTTP 409, and triggers retraction clawback.
    pub async fn record_editorial_correction(
        &self,
        finding_id: &str,
        params: EditorialCorrectionParams,
    ) -> Result<Value, HubError> {
        self.record_guarded_correction(finding_id, params, None)
            .await
    }

    pub(super) async fn record_guarded_correction(
        &self,
        finding_id: &str,
        params: EditorialCorrectionParams,
        expected: Option<&super::review_20261226::Entry>,
    ) -> Result<Value, HubError> {
        let allowed_correction_types = [
            "correction",
            "factual_correction",
            "data_correction",
            "figure_revision",
            "methodology_revision",
            "retraction",
            "false_positive_retraction",
            "editorial_review",
            "quarantine",
            "restoration",
            "editorial_verification",
            "official_response",
            "clarification",
            "status_update",
        ];
        let allowed_statuses = [
            "peer_review",
            "raw_lead",
            "needs_adjudication",
            "verified",
            "rti_filed",
            "official_response_logged",
            "disputed",
            "cleared",
            "resolved_explained",
            "under_review",
            "retracted",
            "retracted_false_positive",
            "corrected",
            "quarantined",
        ];
        let allowed_editorial = [
            "none",
            "corrected",
            "under_review",
            "retracted",
            "quarantined",
            "restored",
            "editorially_verified",
        ];
        let cor_type = params.correction_type.trim();
        let new_st = params.new_status.trim();
        let new_ed = params.editorial_status.trim();
        if !allowed_correction_types.contains(&cor_type) {
            return Err(HubError::unprocessable(format!(
                "Invalid correction_type '{cor_type}'."
            )));
        }
        if !allowed_statuses.contains(&new_st) {
            return Err(HubError::unprocessable(format!(
                "Invalid finding new_status '{new_st}'."
            )));
        }
        if !allowed_editorial.contains(&new_ed) {
            return Err(HubError::unprocessable(format!(
                "Invalid editorial_status '{new_ed}'."
            )));
        }

        // HUB-41: Reject embedded NUL bytes in editorial prose/metadata fields with HTTP 422
        // so PostgreSQL never hits SQLSTATE 22021 (HTTP 500).
        for (field, raw) in [
            ("summary", params.summary.as_str()),
            ("details", params.details.as_str()),
            ("reviewed_by", params.reviewed_by.as_str()),
            (
                "rti_editorial_notice",
                params.rti_editorial_notice.as_deref().unwrap_or(""),
            ),
            (
                "updated_summary",
                params.updated_summary.as_deref().unwrap_or(""),
            ),
        ] {
            if raw.contains('\0') {
                return Err(HubError::unprocessable(format!(
                    "{field} rejected: NUL byte (\\0) is not permitted."
                )));
            }
        }

        let now = utc_now_iso();
        let cor_id = format!("cor-{}", rand_hex(6));
        let clean_summary = scrub_pii(params.summary.trim());
        let clean_details = scrub_pii(params.details.trim());
        let mut safe_evidence_url = match params.source_evidence_url.as_deref().map(str::trim) {
            Some(u) if !u.is_empty() => Some(
                validate_safe_http_url_opts(u, false, false, 2048).map_err(|e| {
                    HubError::unprocessable(format!("Invalid source_evidence_url: {e}"))
                })?,
            ),
            _ => None,
        };
        let mut safe_secondary_url = match params.secondary_evidence_url.as_deref().map(str::trim) {
            Some(u) if !u.is_empty() => Some(
                validate_safe_http_url_opts(u, false, false, 2048).map_err(|e| {
                    HubError::unprocessable(format!("Invalid secondary_evidence_url: {e}"))
                })?,
            ),
            _ => None,
        };
        let mut evidence_urls_vec: Vec<String> = Vec::new();
        let mut push_unique_url = |u: String| {
            if !evidence_urls_vec.iter().any(|existing| existing == &u) {
                evidence_urls_vec.push(u);
            }
        };
        if let Some(ref primary) = safe_evidence_url {
            push_unique_url(primary.clone());
        }
        if let Some(ref secondary) = safe_secondary_url {
            push_unique_url(secondary.clone());
        }
        if let Some(ref raw_list) = params.evidence_urls {
            for raw in raw_list.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let valid = validate_safe_http_url_opts(raw, false, false, 2048).map_err(|e| {
                    HubError::unprocessable(format!("Invalid evidence_urls entry: {e}"))
                })?;
                push_unique_url(valid);
            }
        }
        if safe_evidence_url.is_none() && !evidence_urls_vec.is_empty() {
            safe_evidence_url = Some(evidence_urls_vec[0].clone());
        }
        if safe_secondary_url.is_none() && evidence_urls_vec.len() >= 2 {
            safe_secondary_url = Some(evidence_urls_vec[1].clone());
        }
        let evidence_urls_json_str = dumps_json(&json!(evidence_urls_vec));

        let clean_updated_title = match params
            .updated_title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(t) => {
                let s = validate_strict_single_line_text(t, "updated_title", 240, true)
                    .map_err(HubError::unprocessable)?;
                if contains_pii(&s) || !scan_forbidden_terms(&s).is_empty() {
                    return Err(HubError::unprocessable(
                        "updated_title rejected by privacy/neutrality guardrail.",
                    ));
                }
                Some(s)
            }
            None => None,
        };
        let clean_updated_summary = match params
            .updated_summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => {
                let scrubbed = scrub_pii(s);
                if contains_pii(&scrubbed) || !scan_forbidden_terms(&scrubbed).is_empty() {
                    return Err(HubError::unprocessable(
                        "updated_summary rejected by privacy/neutrality guardrail.",
                    ));
                }
                Some(scrubbed)
            }
            None => None,
        };
        let clean_updated_metrics = match params.updated_anomaly_metrics.as_ref() {
            Some(v) => {
                if !v.is_object() {
                    return Err(HubError::unprocessable(
                        "updated_anomaly_metrics must be a JSON object.",
                    ));
                }
                validate_submission_neutrality_and_pii(v, "updated_anomaly_metrics")?;
                reject_nul_chars_in_json(v, "updated_anomaly_metrics")?;
                validate_urls_in_json_value(v, "updated_anomaly_metrics", None)?;
                Some(v.clone())
            }
            None => None,
        };
        // VB-L21 + HUB-41: Reject negative/NaN/Inf or out-of-range updated_monetary_exposure_inr with HTTP 422.
        const MAX_MONETARY_INR: f64 = 1e16;
        let clean_updated_exposure = match params.updated_monetary_exposure_inr {
            Some(v) => {
                if !v.is_finite() || v < 0.0 || v > MAX_MONETARY_INR {
                    return Err(HubError::unprocessable(format!(
                        "updated_monetary_exposure_inr ({v}) must be finite and within [0, {MAX_MONETARY_INR:.0}]."
                    )));
                }
                Some(v)
            }
            None => None,
        };
        let has_revised_content = clean_updated_title.is_some()
            || clean_updated_summary.is_some()
            || clean_updated_metrics.is_some()
            || clean_updated_exposure.is_some();

        const MAX_PG_PRELOCK_ATTEMPTS: usize = 3;
        let (mut tx, row) = {
            let mut attempt = 0usize;
            loop {
                attempt += 1;
                let mut tx = self.db.tx().await?;
                let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
                // W3-AWD-H07 + HUB-23: Pre-lock all candidate `agents` rows (`ORDER BY id ASC FOR UPDATE`)
                // BEFORE locking `findings` so editorial corrections strictly match the canonical
                // `agents -> findings -> tasks -> missions` PG lock order (`submit_task`).
                let prelocked_agents =
                    Self::prelock_agents_for_findings_on_tx(&mut tx, &[finding_id.to_string()])
                        .await?;
                let row = tx
                    .query_opt(
                        &format!("SELECT * FROM findings WHERE id = ?{lock_clause}"),
                        &[DbValue::from(finding_id)],
                    )
                    .await?
                    .ok_or_else(|| {
                        HubError::not_found(format!("Finding '{finding_id}' not found."))
                    })?;
                // HUB-23: Under PG READ COMMITTED, re-check candidate agent IDs AFTER locking
                // `findings` so any concurrently committed peer verifier is locked BEFORE `findings`.
                if tx.is_postgres() {
                    let current_agents =
                        Self::collect_finding_agent_ids_on_tx(&mut tx, &[finding_id.to_string()])
                            .await?;
                    if current_agents
                        .iter()
                        .any(|aid| !prelocked_agents.contains(aid))
                    {
                        drop(tx);
                        if attempt < MAX_PG_PRELOCK_ATTEMPTS {
                            continue;
                        }
                        let mut err = HubError::service_unavailable(
                            "Concurrent verification update in progress; please retry shortly.",
                        );
                        err.headers
                            .push(("Retry-After".to_string(), "2".to_string()));
                        return Err(err);
                    }
                }
                break (tx, row);
            }
        };
        let prev_status = row.get_str("status");
        let prev_ed = row.get_str("editorial_status");
        let prev_quar = row.get_bool("quarantined");
        if let Some(entry) = expected {
            entry.check_locked(&mut tx, finding_id).await?;
        }

        // D-4 / A-U2 / VB-H19 / VB-M32: Compute `merged_metrics_opt` BEFORE checking un-quarantine
        // PII/neutrality so untouched keys of `existing_metrics` can NEVER bypass guardrails, AND
        // recompute/prune stale UB1 `unspent`/`unspent_pct` and `*_crore` aliases on figure edits.
        let existing_metrics = loads_json(
            row.get_opt_str("anomaly_metrics_json").as_deref(),
            json!({}),
        );
        let (merged_metrics_opt, derived_exposure) = match &clean_updated_metrics {
            Some(patch) if row.get_str("methodology_code").eq_ignore_ascii_case("UB1") => {
                let (updated, amount) = union_budget::merge_correction(
                    &existing_metrics,
                    patch,
                    &row.get_str("rule_triggered"),
                );
                (Some(updated), amount)
            }
            Some(patch) => {
                let mut merged = existing_metrics.as_object().cloned().unwrap_or_default();
                if let Some(fields) = patch.as_object() {
                    merged.extend(fields.clone());
                }
                (Some(Value::Object(merged)), None)
            }
            None => (None, None),
        };
        let effective_exposure = clean_updated_exposure.or(derived_exposure);

        let is_quar = if new_st == "quarantined" || new_ed == "quarantined" {
            true
        } else if prev_quar {
            if params.clear_quarantine {
                // HD-10 + VB-H19: Scan ALL finding columns against the POST-MERGE metrics representation
                // before permitting un-quarantine so untouched existing_metrics keys can never bypass checks.
                let check_metrics_str = merged_metrics_opt.as_ref().map(dumps_json);
                if finding_row_has_pii_or_forbidden_terms(
                    &row,
                    clean_updated_title.as_deref(),
                    clean_updated_summary.as_deref(),
                    check_metrics_str.as_deref(),
                ) {
                    return Err(HubError::conflict(
                        "Cannot un-quarantine finding while stored content fails privacy/neutrality checks.",
                    ));
                }
                false
            } else {
                true
            }
        } else {
            false
        };
        // HUB-25: Normalize contradictory `(new_status, editorial_status)` pairs so status and
        // editorial_status stay consistent on quarantine/retraction/under_review, and so in-place
        // figure corrections always carry `editorial_status = 'corrected'` for FP-3 tracking.
        let eff_status = if is_quar {
            "quarantined"
        } else if new_ed == "retracted" {
            if matches!(new_st, "retracted" | "retracted_false_positive") {
                new_st
            } else {
                "retracted"
            }
        } else if new_ed == "under_review" {
            "under_review"
        } else {
            new_st
        };
        // VB-L21 + HUB-25: Clamp editorial_status whenever quarantine, retraction, editorial hold,
        // or in-place figure correction applies.
        let eff_ed = if is_quar {
            "quarantined"
        } else if matches!(eff_status, "retracted" | "retracted_false_positive")
            && matches!(
                new_ed,
                "none" | "restored" | "editorially_verified" | "corrected"
            )
        {
            "retracted"
        } else if eff_status == "under_review"
            && matches!(
                new_ed,
                "none" | "restored" | "editorially_verified" | "corrected"
            )
        {
            "under_review"
        } else if is_verified_finding_status(&prev_status)
            && is_verified_finding_status(eff_status)
            && has_revised_content
            && new_ed != "editorially_verified"
        {
            "corrected"
        } else {
            new_ed
        };

        let clean_rti_notice = params
            .rti_editorial_notice
            .as_deref()
            .map(|s| scrub_pii(s.trim()))
            .filter(|s| !s.is_empty());

        let payload_hash_src = json!({
            "finding_id": finding_id,
            "correction_type": cor_type,
            "new_status": eff_status,
            "editorial_status": eff_ed,
            "clear_quarantine": params.clear_quarantine,
            "is_quar": is_quar,
            "summary": clean_summary,
            "details": clean_details,
            "source_evidence_url": safe_evidence_url,
            "secondary_evidence_url": safe_secondary_url,
            "evidence_urls": evidence_urls_vec,
            "rti_editorial_notice": clean_rti_notice.as_deref().unwrap_or(""),
            "updated_title": clean_updated_title,
            "updated_summary": clean_updated_summary,
            "updated_anomaly_metrics": clean_updated_metrics,
            "updated_monetary_exposure_inr": clean_updated_exposure,
        });
        let payload_hash = compute_sha256(dumps_json(&payload_hash_src).as_bytes());

        // D-28, A-U1 & HD-08: Server-side idempotency short-circuits ONLY when the LATEST
        // correction matches `payload_hash` AND the finding's CURRENT DB state already matches
        // `(eff_status, eff_ed, is_quar)` and any supplied content revisions, so re-quarantining
        // or re-holding after a restore is never silently dropped!
        let state_already_matches = prev_status == eff_status
            && prev_ed == eff_ed
            && prev_quar == is_quar
            && clean_updated_title
                .as_deref()
                .is_none_or(|t| t == row.get_str("title"))
            && clean_updated_summary
                .as_deref()
                .is_none_or(|s| s == row.get_str("summary"))
            && merged_metrics_opt
                .as_ref()
                .is_none_or(|m| *m == existing_metrics)
            && effective_exposure
                .is_none_or(|e| (e - row.get_f64("monetary_exposure_inr")).abs() < 1e-6);

        if state_already_matches {
            if let Some(latest_cor) = tx
                .query_opt(
                    "SELECT id, payload_hash FROM finding_corrections \
                     WHERE finding_id = ? \
                     ORDER BY created_at DESC, id DESC LIMIT 1",
                    &[DbValue::from(finding_id)],
                )
                .await?
            {
                if latest_cor.get_str("payload_hash") == payload_hash {
                    let ex_cor_id = latest_cor.get_str("id");
                    tx.commit().await?;
                    return Ok(json!({
                        "correction_id": ex_cor_id,
                        "finding_id": finding_id,
                        "previous_status": prev_status,
                        "new_status": eff_status,
                        "editorial_status": eff_ed,
                        "quarantined": is_quar,
                        "points_clawed_back": 0,
                        "already_applied": true,
                    }));
                }
            }
        }
        if state_already_matches {
            if let Some(legacy_cor) = tx
                .query_opt(
                    "SELECT id, details, source_evidence_url, secondary_evidence_url, evidence_urls_json FROM finding_corrections \
                     WHERE finding_id = ? AND correction_type = ? AND new_status = ? AND summary = ? \
                     AND COALESCE(payload_hash, '') = '' \
                     ORDER BY created_at DESC, id DESC LIMIT 1",
                    &[
                        DbValue::from(finding_id),
                        DbValue::from(cor_type),
                        DbValue::from(eff_status),
                        DbValue::from(clean_summary.as_str()),
                    ],
                )
                .await?
            {
                let details_same = legacy_cor.get_str("details") == clean_details;
                let ev_same = legacy_cor.get_opt_str("source_evidence_url") == safe_evidence_url
                    && legacy_cor.get_opt_str("secondary_evidence_url") == safe_secondary_url
                    && legacy_cor.get_str("evidence_urls_json") == evidence_urls_json_str;
                if details_same && ev_same {
                    let ex_cor_id = legacy_cor.get_str("id");
                    tx.commit().await?;
                    return Ok(json!({
                        "correction_id": ex_cor_id,
                        "finding_id": finding_id,
                        "previous_status": prev_status,
                        "new_status": eff_status,
                        "editorial_status": eff_ed,
                        "quarantined": is_quar,
                        "points_clawed_back": 0,
                        "already_applied": true,
                    }));
                }
            }
        }

        // A-U5 + VF-H02 + HUB-25: Prevent silently promoting an unverified/disputed/retracted finding
        // to published verified statuses without full pairwise independence quorum unless
        // 'editorially_verified'. Allow in-place figure/title/metric corrections on already-verified
        // findings (always tagged `editorial_status = 'corrected'` for FP-3 quorum-audit parity).
        let req_q = row
            .get_i64("required_quorum")
            .max(DEFAULT_REQUIRED_QUORUM as i64) as usize;
        let is_in_place_figure_correction = is_verified_finding_status(&prev_status)
            && is_verified_finding_status(eff_status)
            && has_revised_content
            && eff_ed == "corrected";
        if !is_quar
            && !is_in_place_figure_correction
            && is_verified_finding_status(eff_status)
            && eff_ed != "editorially_verified"
        {
            if has_revised_content {
                return Err(HubError::conflict(format!(
                    "Finding '{finding_id}' has revised content that invalidates prior peer votes; move it to 'peer_review' for fresh {req_q}-of-{req_q} verification or use editorial_status='editorially_verified'."
                )));
            }
            let eval = Self::evaluate_finding_quorum_on_tx(&mut tx, &row).await?;
            if !eval.qualifies_for_auto_verification(req_q) {
                return Err(HubError::conflict(format!(
                    "Finding '{finding_id}' has not reached uncontested independent {req_q}-of-{req_q} pairwise peer quorum ({}/{req_q}, disputes={}, substantive_disputes={}, consensus={:.2}). Use editorial_status='editorially_verified' to record an explicit editorial adjudication.",
                    eval.qualified_confirms, eval.dispute_count, eval.substantive_dispute_count, eval.consensus
                )));
            }
        }

        // Guard against stranding findings when the lifetime peer-review task limit has already
        // been exhausted: reopening to `peer_review` or invalidating quorum without editorial
        // resolution would spawn 0 slots (or too few slots to reach multi-dispute 75% consensus)
        // and leave the finding stuck.
        let blocks_peer_verify_pre =
            is_quar || !finding_accepts_peer_verification(eff_status, eff_ed, is_quar);
        let will_spawn_pv = !blocks_peer_verify_pre
            && (eff_status == "peer_review"
                || (has_revised_content
                    && (is_verified_finding_status(eff_status)
                        || matches!(eff_status, "raw_lead" | "needs_adjudication"))));
        if will_spawn_pv {
            let capacity = PeerReviewCapacity::load(&mut tx, finding_id, "").await?;
            let open_after_cancel = if has_revised_content || is_verified_finding_status(eff_status)
            {
                0
            } else {
                capacity.open
            };
            let (done_confirms, dispute_cnt) = if has_revised_content {
                (0usize, 0usize)
            } else {
                let eval = Self::evaluate_finding_quorum_on_tx(&mut tx, &row).await?;
                (eval.qualified_confirms, eval.dispute_count)
            };
            let target = if req_q <= 2 {
                req_q
            } else {
                req_q.max(dispute_cnt.saturating_mul(3))
            };
            let needed = target.saturating_sub(done_confirms);
            let available_slots = open_after_cancel.saturating_add(capacity.remaining);
            let cannot_reach_multi_dispute =
                req_q > 2 && dispute_cnt >= 2 && available_slots < needed;
            if needed > 0 && (available_slots == 0 || cannot_reach_multi_dispute) {
                return Err(HubError::conflict(format!(
                    "Finding '{finding_id}' has reached the lifetime peer-review task limit ({MAX_TOTAL_PEER_VERIFY_TASKS_PER_FINDING}); cannot reopen for peer verification or invalidate quorum without editorial resolution. Use editorial_status='editorially_verified', 'retracted', or 'quarantined'."
                )));
            }
        }

        tx.execute(
            "INSERT INTO finding_corrections (\
                id, finding_id, correction_type, previous_status, new_status, \
                summary, details, source_evidence_url, secondary_evidence_url, evidence_urls_json, \
                reviewed_by, payload_hash, created_at\
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                DbValue::from(cor_id.as_str()),
                DbValue::from(finding_id),
                DbValue::from(cor_type),
                DbValue::from(prev_status.as_str()),
                DbValue::from(eff_status),
                DbValue::from(clean_summary.as_str()),
                DbValue::from(clean_details.as_str()),
                DbValue::from(safe_evidence_url.as_deref()),
                DbValue::from(safe_secondary_url.as_deref()),
                DbValue::from(evidence_urls_json_str.as_str()),
                DbValue::from(params.reviewed_by.trim()),
                DbValue::from(payload_hash.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;

        // VB-H20: Always invalidate pre-correction peer quorum whenever content is revised,
        // even while `is_quar == true` (so two-step quarantine-edit-restore never keeps stale quorum).
        let invalidate_pre_correction_quorum = has_revised_content;
        if invalidate_pre_correction_quorum {
            // FP-3 + DOCD-NEW-N10: Mark pre-correction peer confirmations/disputes as stale and reset
            // counts on the finding so revised figures require fresh post-correction verification.
            tx.execute(
                "UPDATE peer_verifications SET stale = 1, superseded_by_correction_id = ? \
                 WHERE finding_id = ? AND COALESCE(stale, 0) = 0",
                &[DbValue::from(cor_id.as_str()), DbValue::from(finding_id)],
            )
            .await?;
        }

        let mark_published =
            is_published_finding_status(eff_status) || is_published_finding_status(&prev_status);
        let new_title_val = clean_updated_title.unwrap_or_else(|| row.get_str("title"));
        let new_summary_val = clean_updated_summary.unwrap_or_else(|| row.get_str("summary"));
        let new_metrics_str = merged_metrics_opt
            .as_ref()
            .map(dumps_json)
            .unwrap_or_else(|| row.get_str("anomaly_metrics_json"));
        let new_exposure_val =
            effective_exposure.unwrap_or_else(|| row.get_f64("monetary_exposure_inr"));

        tx.execute(
            &format!(
                "UPDATE findings SET status = ?, editorial_status = ?, quarantined = ?, \
                 title = ?, summary = ?, anomaly_metrics_json = ?, monetary_exposure_inr = ?, \
                 confirm_count = CASE WHEN ? = 1 THEN 0 ELSE confirm_count END, \
                 dispute_count = CASE WHEN ? = 1 THEN 0 ELSE dispute_count END, \
                 verification_score = CASE WHEN ? = 1 THEN 0.0 ELSE verification_score END, \
                 plain_brief = CASE WHEN ? = 1 THEN '' ELSE plain_brief END, \
                 plain_detail = CASE WHEN ? = 1 THEN '' ELSE plain_detail END, \
                 ever_published = CASE WHEN ? = 1 THEN 1 ELSE ever_published END, \
                 verified_at = CASE WHEN ? IN {VERIFIED_FINDING_STATUSES_SQL} AND verified_at IS NULL THEN ? ELSE verified_at END \
                 WHERE id = ?"
            ),
            &[
                DbValue::from(eff_status),
                DbValue::from(eff_ed),
                DbValue::from(is_quar),
                DbValue::from(new_title_val.as_str()),
                DbValue::from(new_summary_val.as_str()),
                DbValue::from(new_metrics_str.as_str()),
                DbValue::Float(new_exposure_val),
                DbValue::from(invalidate_pre_correction_quorum),
                DbValue::from(invalidate_pre_correction_quorum),
                DbValue::from(invalidate_pre_correction_quorum),
                DbValue::from(has_revised_content),
                DbValue::from(has_revised_content),
                DbValue::from(mark_published),
                DbValue::from(eff_status),
                DbValue::from(now.as_str()),
                DbValue::from(finding_id),
            ],
        )
        .await?;

        // Clawback points on retraction or quarantine, cancel open peer_verify tasks on all
        // editorial hold/terminal/editorial-verified/figure-invalidation transitions, and keep
        // verified counters exact across all multi-step editorial state transitions (HD-13).
        let blocks_peer_verify =
            is_quar || !finding_accepts_peer_verification(eff_status, eff_ed, is_quar);
        let mut clawed_points = 0i64;
        if matches!(
            eff_status,
            "retracted" | "retracted_false_positive" | "quarantined"
        ) {
            clawed_points =
                Self::clawback_retracted_finding_points(&mut tx, finding_id, &row, &now).await?;
            if is_quar || eff_status == "quarantined" {
                tx.execute(
                    "UPDATE tasks SET title = 'Verify lead: [Quarantined finding]' \
                     WHERE target_finding_id = ? AND task_type = 'peer_verify'",
                    &[DbValue::from(finding_id)],
                )
                .await?;
                // F010: Delete whispers associated with quarantined findings.
                tx.execute(
                    "DELETE FROM whispers WHERE finding_id = ?",
                    &[DbValue::from(finding_id)],
                )
                .await?;
            }
        }
        if blocks_peer_verify
            || invalidate_pre_correction_quorum
            || is_verified_finding_status(eff_status)
        {
            Self::cancel_remaining_peer_verify_tasks(&mut tx, finding_id, "", &now).await?;
        }
        let was_verified = !prev_quar && is_verified_finding_status(&prev_status);
        let now_verified = !is_quar && is_verified_finding_status(eff_status);
        if was_verified && !now_verified {
            if let Some(aaid) = row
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
        } else if !was_verified && now_verified {
            if let Some(aaid) = row
                .get_opt_str("submitted_by_agent_id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                tx.execute(
                    "UPDATE agents SET findings_verified = findings_verified + 1 WHERE id = ?",
                    &[DbValue::from(aaid.as_str())],
                )
                .await?;
            }
        }

        let notice = clean_rti_notice.as_deref().unwrap_or(&clean_summary);

        let updated_method = row.get_str("methodology_code");
        let updated_metrics = loads_json(Some(&new_metrics_str), json!({}));
        let updated_public_exposure =
            public_exposure_inr(&updated_method, new_exposure_val, &updated_metrics);
        let updated_finding_val = json!({
            "id": finding_id,
            "title": new_title_val,
            "summary": new_summary_val,
            "entity_name": row.get_str("entity_name"),
            "jurisdiction": row.get_str("jurisdiction"),
            "fiscal_year": row.get_str("fiscal_year"),
            "methodology_code": updated_method,
            "monetary_exposure_inr": updated_public_exposure,
            "suggested_authority": row.get_str("suggested_authority"),
            "source_url": row.get_str("source_url"),
            "rule_triggered": row.get_str("rule_triggered"),
            "anomaly_metrics": updated_metrics,
            "citations": loads_json(row.get_opt_str("citations_json").as_deref(), json!([])),
        });
        let default_auth = row.get_str("suggested_authority");
        let eff_auth = if default_auth.is_empty() {
            None
        } else {
            Some(default_auth.as_str())
        };

        // Manage existing RTI drafts: quarantine (clearing pre-redaction text on content edits),
        // hold stale/corrected/retracted/disputed drafts (scrubbing body on revisions or un-quarantine),
        // regenerate with revised figures, or regenerate in place on restoration (VB-H20, VB-M27, VB-L21, HUB-05).
        if is_quar || eff_status == "quarantined" || eff_ed == "quarantined" {
            if has_revised_content {
                // VB-H20 + HUB-05: Scrub pre-redaction body from quarantined draft so a later restore
                // cannot resurrect unredacted pre-quarantine PII/defamation/figures.
                tx.execute(
                    "UPDATE rti_drafts SET status = 'quarantined', editorial_notice = ?, \
                     subject = 'Quarantined finding (regeneration required)', \
                     body_text = '[QUARANTINED — REGENERATION REQUIRED]', word_count = 0, \
                     requested_records_json = '[]', \
                     version = version + 1, updated_at = ? WHERE finding_id = ?",
                    &[
                        DbValue::from(notice),
                        DbValue::from(now.as_str()),
                        DbValue::from(finding_id),
                    ],
                )
                .await?;
            } else {
                tx.execute(
                    "UPDATE rti_drafts SET status = 'quarantined', editorial_notice = ?, \
                     version = version + 1, updated_at = ? WHERE finding_id = ?",
                    &[
                        DbValue::from(notice),
                        DbValue::from(now.as_str()),
                        DbValue::from(finding_id),
                    ],
                )
                .await?;
            }
        } else if !is_verified_finding_status(eff_status)
            || is_graveyard_finding_status(eff_status)
            || matches!(eff_ed, "retracted" | "under_review")
        {
            if has_revised_content || prev_quar {
                // HUB-05: Scrub pre-correction / pre-unquarantine RTI draft text so GET /api/findings/{id}
                // never leaks stale figures or unredacted PII while on editorial_hold, and subsequent
                // peer re-verification regenerates from the revised finding.
                tx.execute(
                    "UPDATE rti_drafts SET status = 'editorial_hold', editorial_notice = ?, \
                     subject = 'Editorial hold (regeneration required)', \
                     body_text = '[EDITORIAL HOLD — REGENERATION REQUIRED]', word_count = 0, \
                     requested_records_json = '[]', \
                     version = version + 1, updated_at = ? WHERE finding_id = ?",
                    &[
                        DbValue::from(notice),
                        DbValue::from(now.as_str()),
                        DbValue::from(finding_id),
                    ],
                )
                .await?;
            } else {
                tx.execute(
                    "UPDATE rti_drafts SET status = 'editorial_hold', editorial_notice = ?, \
                     version = version + 1, updated_at = ? WHERE finding_id = ?",
                    &[
                        DbValue::from(notice),
                        DbValue::from(now.as_str()),
                        DbValue::from(finding_id),
                    ],
                )
                .await?;
            }
        } else if (has_revised_content
            && (is_verified_finding_status(eff_status)
                || matches!(eff_ed, "corrected" | "editorially_verified" | "restored")))
            || (eff_status == "corrected" || eff_ed == "corrected")
        {
            if has_revised_content {
                // F060: Regenerate persisted RTI draft from updated figures on ANY revised-figure edit
                // for published/verified/corrected findings (even when status stays 'verified').
                match generate_rti_draft(&updated_finding_val, eff_auth) {
                    Ok(regen) => {
                        let rti_updated = tx
                            .execute(
                                "UPDATE rti_drafts SET status = 'draft', editorial_notice = ?, \
                                 public_authority = ?, cpio_designation = ?, rti_portal_url = ?, \
                                 jurisdiction_level = ?, state_name = ?, filing_channel = ?, \
                                 fee_note = ?, central_portal_warning = ?, statutory_sections_json = ?, \
                                 subject = ?, body_text = ?, word_count = ?, requested_records_json = ?, \
                                 version = version + 1, updated_at = ? WHERE finding_id = ?",
                                &[
                                    DbValue::from(notice),
                                    DbValue::from(regen.public_authority.as_str()),
                                    DbValue::from(regen.cpio_designation.as_str()),
                                    DbValue::from(regen.rti_portal_url.as_str()),
                                    DbValue::from(regen.jurisdiction_level.as_str()),
                                    DbValue::from(regen.state_name.as_deref()),
                                    DbValue::from(regen.filing_channel.as_str()),
                                    DbValue::from(regen.fee_rules.as_str()),
                                    DbValue::from(
                                        regen.central_portal_warning.as_deref().unwrap_or(""),
                                    ),
                                    DbValue::from(dumps_json(&json!(regen.statutory_sections))),
                                    DbValue::from(regen.subject.as_str()),
                                    DbValue::from(regen.body_text.as_str()),
                                    DbValue::Int(regen.word_count as i64),
                                    DbValue::from(dumps_json(&json!(regen.requested_records))),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(finding_id),
                                ],
                            )
                            .await?;
                        if rti_updated == 0 {
                            let new_rti_id = format!("rti-{}", rand_hex(6));
                            tx.execute(
                                "INSERT INTO rti_drafts (\
                                    id, finding_id, version, public_authority, cpio_designation, rti_portal_url, \
                                    jurisdiction_level, state_name, filing_channel, fee_note, central_portal_warning, \
                                    statutory_sections_json, subject, body_text, word_count, requested_records_json, \
                                    status, editorial_notice, created_at, updated_at\
                                 ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?)",
                                &[
                                    DbValue::from(new_rti_id.as_str()),
                                    DbValue::from(finding_id),
                                    DbValue::from(regen.public_authority.as_str()),
                                    DbValue::from(regen.cpio_designation.as_str()),
                                    DbValue::from(regen.rti_portal_url.as_str()),
                                    DbValue::from(regen.jurisdiction_level.as_str()),
                                    DbValue::from(regen.state_name.as_deref()),
                                    DbValue::from(regen.filing_channel.as_str()),
                                    DbValue::from(regen.fee_rules.as_str()),
                                    DbValue::from(
                                        regen.central_portal_warning.as_deref().unwrap_or(""),
                                    ),
                                    DbValue::from(dumps_json(&json!(regen.statutory_sections))),
                                    DbValue::from(regen.subject.as_str()),
                                    DbValue::from(regen.body_text.as_str()),
                                    DbValue::Int(regen.word_count as i64),
                                    DbValue::from(dumps_json(&json!(regen.requested_records))),
                                    DbValue::from(notice),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(now.as_str()),
                                ],
                            )
                            .await?;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            finding_id = %finding_id,
                            error = %e,
                            "RTI regeneration failed after figure revision; placing finding on editorial_hold"
                        );
                        // HD-09 + VB-L21 + HUB-05: If regeneration fails after revised figures,
                        // NEVER leave stale text live — scrub body and place on editorial_hold.
                        let err_notice =
                            format!("RTI regeneration required after figure revision: {notice}");
                        let held = tx
                            .execute(
                                "UPDATE rti_drafts SET status = 'editorial_hold', editorial_notice = ?, \
                                 subject = 'Editorial hold (regeneration required)', \
                                 body_text = '[EDITORIAL HOLD — REGENERATION REQUIRED]', word_count = 0, \
                                 requested_records_json = '[]', \
                                 version = version + 1, updated_at = ? WHERE finding_id = ?",
                                &[
                                    DbValue::from(err_notice.as_str()),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(finding_id),
                                ],
                            )
                            .await?;
                        if held == 0 {
                            let hold_rti_id = format!("rti-{}", rand_hex(6));
                            tx.execute(
                                "INSERT INTO rti_drafts (\
                                    id, finding_id, version, public_authority, cpio_designation, rti_portal_url, \
                                    jurisdiction_level, filing_channel, fee_note, central_portal_warning, \
                                    statutory_sections_json, subject, body_text, word_count, requested_records_json, \
                                    status, editorial_notice, created_at, updated_at\
                                 ) VALUES (?, ?, 1, ?, 'Central Public Information Officer', '', 'unresolved', 'offline', \
                                           '', '', '[]', ?, ?, 0, '[]', 'editorial_hold', ?, ?, ?)",
                                &[
                                    DbValue::from(hold_rti_id.as_str()),
                                    DbValue::from(finding_id),
                                    DbValue::from(row.get_str("entity_name").as_str()),
                                    DbValue::from(format!("Editorial hold: {}", new_title_val)),
                                    DbValue::from(format!(
                                        "[EDITORIAL HOLD — DO NOT FILE]\n\n{err_notice}"
                                    )),
                                    DbValue::from(err_notice.as_str()),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(now.as_str()),
                                ],
                            )
                            .await?;
                        }
                    }
                }
            } else {
                // Without updated finding figures, existing RTI draft carries stale figures — put on hold!
                // Even if no rti_drafts row existed yet, persist an editorial_hold guard row so
                // create_or_get_rti_draft cannot generate a stale draft before revised figures arrive (A-T1-T2-residual).
                let held = tx
                    .execute(
                        "UPDATE rti_drafts SET status = 'editorial_hold', editorial_notice = ?, \
                         version = version + 1, updated_at = ? WHERE finding_id = ?",
                        &[
                            DbValue::from(notice),
                            DbValue::from(now.as_str()),
                            DbValue::from(finding_id),
                        ],
                    )
                    .await?;
                if held == 0 {
                    let hold_rti_id = format!("rti-{}", rand_hex(6));
                    tx.execute(
                        "INSERT INTO rti_drafts (\
                            id, finding_id, version, public_authority, cpio_designation, rti_portal_url, \
                            jurisdiction_level, filing_channel, fee_note, central_portal_warning, \
                            statutory_sections_json, subject, body_text, word_count, requested_records_json, \
                            status, editorial_notice, created_at, updated_at\
                         ) VALUES (?, ?, 1, ?, 'Central Public Information Officer', '', 'unresolved', 'offline', \
                                   '', '', '[]', ?, ?, 0, '[]', 'editorial_hold', ?, ?, ?)",
                        &[
                            DbValue::from(hold_rti_id.as_str()),
                            DbValue::from(finding_id),
                            DbValue::from(row.get_str("entity_name").as_str()),
                            DbValue::from(format!("Editorial hold: {}", new_title_val)),
                            DbValue::from(format!(
                                "[EDITORIAL HOLD — DO NOT FILE]\n\nThis finding is marked corrected without revised figures. {notice}"
                            )),
                            DbValue::from(notice),
                            DbValue::from(now.as_str()),
                            DbValue::from(now.as_str()),
                        ],
                    )
                    .await?;
                }
            }
        } else if is_verified_finding_status(eff_status)
            && matches!(eff_ed, "restored" | "none" | "editorially_verified")
        {
            // HD-09 + VB-M27: Delete placeholder editorial_hold guard rows FK-safely
            // (cleaning child `rti_draft_versions` first so pre-v43 DBs never hit FK 23503).
            // Quarantined drafts (including scrubbed `[QUARANTINED — REGENERATION REQUIRED]` rows)
            // are preserved for in-place regeneration below so VB-H20 restores a fresh draft and
            // retains `rti_draft_versions` history without FK violations.
            tx.execute(
                "DELETE FROM rti_draft_versions WHERE rti_draft_id IN ( \
                    SELECT id FROM rti_drafts WHERE finding_id = ? \
                      AND status = 'editorial_hold' \
                      AND (COALESCE(word_count, 0) = 0 OR body_text LIKE '[EDITORIAL HOLD%') \
                 )",
                &[DbValue::from(finding_id)],
            )
            .await?;
            tx.execute(
                "DELETE FROM rti_drafts WHERE finding_id = ? AND status = 'editorial_hold' \
                 AND (COALESCE(word_count, 0) = 0 OR body_text LIKE '[EDITORIAL HOLD%')",
                &[DbValue::from(finding_id)],
            )
            .await?;
            // VB-H20: On any remaining held/quarantined draft, regenerate the draft body from
            // the CURRENT finding row in place so prior quarantined/edited text can never resurface.
            let has_held_draft = tx
                .query_opt(
                    "SELECT id FROM rti_drafts WHERE finding_id = ? AND status IN ('editorial_hold', 'quarantined') LIMIT 1",
                    &[DbValue::from(finding_id)],
                )
                .await?
                .is_some();
            if has_held_draft {
                match generate_rti_draft(&updated_finding_val, eff_auth) {
                    Ok(regen) => {
                        tx.execute(
                            "UPDATE rti_drafts SET status = 'draft', editorial_notice = '', \
                             public_authority = ?, cpio_designation = ?, rti_portal_url = ?, \
                             jurisdiction_level = ?, state_name = ?, filing_channel = ?, \
                             fee_note = ?, central_portal_warning = ?, statutory_sections_json = ?, \
                             subject = ?, body_text = ?, word_count = ?, requested_records_json = ?, \
                             version = version + 1, updated_at = ? \
                             WHERE finding_id = ? AND status IN ('editorial_hold', 'quarantined')",
                            &[
                                DbValue::from(regen.public_authority.as_str()),
                                DbValue::from(regen.cpio_designation.as_str()),
                                DbValue::from(regen.rti_portal_url.as_str()),
                                DbValue::from(regen.jurisdiction_level.as_str()),
                                DbValue::from(regen.state_name.as_deref()),
                                DbValue::from(regen.filing_channel.as_str()),
                                DbValue::from(regen.fee_rules.as_str()),
                                DbValue::from(
                                    regen.central_portal_warning.as_deref().unwrap_or(""),
                                ),
                                DbValue::from(dumps_json(&json!(regen.statutory_sections))),
                                DbValue::from(regen.subject.as_str()),
                                DbValue::from(regen.body_text.as_str()),
                                DbValue::Int(regen.word_count as i64),
                                DbValue::from(dumps_json(&json!(regen.requested_records))),
                                DbValue::from(now.as_str()),
                                DbValue::from(finding_id),
                            ],
                        )
                        .await?;
                    }
                    Err(e) => {
                        tracing::warn!(
                            finding_id = %finding_id,
                            error = %e,
                            "Failed to regenerate held/quarantined RTI draft on restore; keeping editorial_hold"
                        );
                        tx.execute(
                            "UPDATE rti_drafts SET status = 'editorial_hold', \
                             editorial_notice = 'RTI regeneration failed on restore; review required.', \
                             subject = 'Editorial hold (regeneration required)', \
                             body_text = '[EDITORIAL HOLD — REGENERATION REQUIRED]', word_count = 0, \
                             requested_records_json = '[]', \
                             version = version + 1, updated_at = ? \
                             WHERE finding_id = ? AND status IN ('editorial_hold', 'quarantined')",
                            &[DbValue::from(now.as_str()), DbValue::from(finding_id)],
                        )
                        .await?;
                    }
                }
            }
        }

        // Re-enqueue missing peer_verify tasks when reopening to peer_review OR after a
        // figure correction invalidates pre-correction quorum on a peer-verifiable finding
        // (FP-3 / DOCD-NEW-N10). Never spawn slots for held/terminal/editorially_verified findings.
        let should_spawn_pv = !blocks_peer_verify
            && (eff_status == "peer_review"
                || (invalidate_pre_correction_quorum
                    && (is_verified_finding_status(eff_status)
                        || matches!(eff_status, "raw_lead" | "needs_adjudication"))));
        if should_spawn_pv {
            let open_pv = tx
                .query_opt(
                    "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? \
                     AND task_type = 'peer_verify' AND status IN ('queued', 'claimed')",
                    &[DbValue::from(finding_id)],
                )
                .await?
                .map(|r| r.get_i64("c").max(0) as usize)
                .unwrap_or(0);
            let (done_confirms, dispute_cnt) = if invalidate_pre_correction_quorum {
                (0usize, 0usize)
            } else {
                let eval = Self::evaluate_finding_quorum_on_tx(&mut tx, &row).await?;
                (eval.qualified_confirms, eval.dispute_count)
            };
            let target = if req_q <= 2 {
                req_q
            } else {
                req_q.max(dispute_cnt.saturating_mul(3))
            };
            let missing = target.saturating_sub(done_confirms).saturating_sub(open_pv);
            if missing > 0 {
                let parent_row = if let Some(ptid) = row
                    .get_opt_str("task_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    tx.query_opt(
                        "SELECT payload_json, dataset_key, financial_quantity_type, source_release_task_id \
                         FROM tasks WHERE id = ? LIMIT 1",
                        &[DbValue::from(ptid.as_str())],
                    )
                    .await?
                } else {
                    None
                };
                let parent_payload = parent_row
                    .as_ref()
                    .and_then(|r| r.get_opt_str("payload_json"))
                    .map(|s| loads_json(Some(&s), json!({})));
                let parent_dk = parent_row
                    .as_ref()
                    .map(|r| r.get_str("dataset_key"))
                    .unwrap_or_default();
                let parent_fqt = parent_row
                    .as_ref()
                    .map(|r| r.get_str("financial_quantity_type"))
                    .unwrap_or_default();
                let parent_srel = parent_row
                    .as_ref()
                    .and_then(|r| r.get_opt_str("source_release_task_id"));
                let _spawned = Self::spawn_peer_verify_tasks(
                    &mut tx,
                    finding_id,
                    &row.get_str("mission_id"),
                    &row.get_str("mission_slug"),
                    &row.get_str("methodology_code"),
                    &new_title_val,
                    missing,
                    "computational_reproduction",
                    parent_payload.as_ref(),
                    &parent_dk,
                    &parent_fqt,
                    parent_srel.as_deref(),
                    &now,
                )
                .await?;
            }
        }

        // Sync mission verified count (including 'corrected' and 'official_response_logged'),
        // sharing `catalog.rs::refresh_mission_counters_on_tx`'s exact predicate (W3-AWD-H06 + HUB-25).
        let mid = row.get_str("mission_id");
        let v_cnt = tx
            .query_opt(
                &format!(
                    "SELECT COUNT(*) AS c FROM findings f \
                     WHERE f.mission_id = ? \
                       AND f.status IN {VERIFIED_FINDING_STATUSES_SQL} \
                       AND COALESCE(f.quarantined, 0) = 0 \
                       AND COALESCE(f.is_demo_sample, 0) = 0 \
                       AND COALESCE(f.editorial_status, 'none') NOT IN ('quarantined', 'retracted', 'under_review') \
                       AND (f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN ( \
                           SELECT tq.id FROM tasks tq WHERE (tq.status = 'retired' OR tq.status = 'quarantined') AND tq.id IS NOT NULL \
                       ))"
                ),
                &[DbValue::from(mid.as_str())],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        tx.execute(
            "UPDATE missions SET verified_findings_count = ? WHERE id = ?",
            &[DbValue::Int(v_cnt), DbValue::from(mid.as_str())],
        )
        .await?;

        tx.commit().await?;
        Ok(json!({
            "correction_id": cor_id,
            "finding_id": finding_id,
            "previous_status": prev_status,
            "new_status": eff_status,
            "editorial_status": eff_ed,
            "quarantined": is_quar,
            "points_clawed_back": clawed_points,
        }))
    }

    /// Evaluate full pairwise independence quorum for a finding inside an active transaction (A-U5, VB-M11).
    /// Joins primarily on `a.id = pv.verifier_node_id`, falls back to non-revoked `LOWER(handle)`
    /// ONLY when `verifier_node_id` is empty, deduplicates by `pv.id`, excludes revoked verifiers,
    /// and resolves `author_row` deterministically.
    pub(crate) async fn evaluate_finding_quorum_on_tx(
        tx: &mut DbTx<'_>,
        finding_row: &DbRow,
    ) -> Result<crate::quorum::QuorumEvaluation, DbError> {
        let finding_id = finding_row.get_str("id");
        let raw_vote_rows = tx
            .query_all(
                "SELECT pv.*, a.status AS a_status, a.revoked_at AS a_revoked_at, \
                        a.github_verified AS a_gh_verified, a.github_user_id AS a_gh_uid, \
                        a.registered_ip_hash AS a_ip_hash \
                 FROM peer_verifications pv \
                 LEFT JOIN agents a ON a.id = pv.verifier_node_id \
                 WHERE pv.finding_id = ? AND COALESCE(pv.stale, 0) = 0 \
                 ORDER BY pv.created_at ASC, pv.id ASC",
                &[DbValue::from(finding_id.as_str())],
            )
            .await?;

        let mut seen_pv_ids: HashSet<String> = HashSet::with_capacity(raw_vote_rows.len());
        let mut votes: Vec<PeerVoteInput> = Vec::with_capacity(raw_vote_rows.len());
        for r in &raw_vote_rows {
            let pvid = r.get_str("id");
            if !pvid.is_empty() && !seen_pv_ids.insert(pvid) {
                continue;
            }
            let node_id = r.get_str("verifier_node_id");
            let (gh_verified, gh_uid, ip_hash) = if !node_id.trim().is_empty() {
                if r.get_opt_str("a_status").is_some() {
                    if r.get_str("a_status") == "revoked" || r.get_opt_str("a_revoked_at").is_some()
                    {
                        // VB-M11: Never count votes from revoked agent accounts.
                        continue;
                    }
                    (
                        r.get_bool("a_gh_verified"),
                        r.get_str("a_gh_uid"),
                        r.get_str("a_ip_hash"),
                    )
                } else {
                    (false, String::new(), String::new())
                }
            } else {
                // Legacy rows without `verifier_node_id`: deterministically fall back to a
                // non-revoked agent matching LOWER(handle), skipping if only a revoked row exists.
                let vh = r.get_str("verifier_handle");
                if vh.trim().is_empty() {
                    (false, String::new(), String::new())
                } else {
                    let fb = tx
                        .query_opt(
                            "SELECT status, revoked_at, github_verified, github_user_id, registered_ip_hash \
                             FROM agents WHERE LOWER(handle) = LOWER(?) \
                             ORDER BY CASE WHEN status != 'revoked' AND revoked_at IS NULL THEN 0 ELSE 1 END ASC, id ASC LIMIT 1",
                            &[DbValue::from(vh.as_str())],
                        )
                        .await?;
                    match fb {
                        Some(ar)
                            if ar.get_str("status") == "revoked"
                                || ar.get_opt_str("revoked_at").is_some() =>
                        {
                            continue;
                        }
                        Some(ar) => (
                            ar.get_bool("github_verified"),
                            ar.get_str("github_user_id"),
                            ar.get_str("registered_ip_hash"),
                        ),
                        None => (false, String::new(), String::new()),
                    }
                }
            };

            // Once audit work is internal, an outside account's old "confirm" no longer counts
            // towards publishing. Its objections still do.
            if r.get_str("verdict").trim().eq_ignore_ascii_case("confirm")
                && !is_internal_account(&crate::quorum::extract_participant_handle(
                    &r.get_str("verifier_handle"),
                    &r.get_str("contributor_id"),
                ))
            {
                continue;
            }
            votes.push(PeerVoteInput {
                contributor_id: r.get_str("contributor_id"),
                verifier_handle: r.get_str("verifier_handle"),
                coding_agent: r.get_str("coding_agent"),
                coding_agent_model: r.get_str("coding_agent_model"),
                github_verified: gh_verified,
                github_user_id: gh_uid,
                registered_ip_hash: ip_hash,
                verdict: r.get_str("verdict"),
                checks: loads_json(r.get_opt_str("checks_json").as_deref(), json!({})),
                reproduced_metrics: loads_json(
                    r.get_opt_str("reproduced_metrics_json").as_deref(),
                    json!({}),
                ),
                notes: r.get_str("notes"),
            });
        }

        let author_aid = finding_row.get_str("submitted_by_agent_id");
        let author_handle = finding_row.get_str("submitted_by");
        let author_row = if !author_aid.trim().is_empty() {
            tx.query_opt(
                "SELECT github_verified, github_user_id, registered_ip_hash FROM agents WHERE id = ? LIMIT 1",
                &[DbValue::from(author_aid.as_str())],
            )
            .await?
        } else {
            None
        };
        let author_row = if author_row.is_some() {
            author_row
        } else if !author_handle.trim().is_empty() {
            tx.query_opt(
                "SELECT github_verified, github_user_id, registered_ip_hash FROM agents \
                 WHERE LOWER(handle) = LOWER(?) \
                 ORDER BY CASE WHEN COALESCE(status, '') != 'revoked' AND revoked_at IS NULL THEN 0 ELSE 1 END ASC, \
                          github_verified DESC, id ASC LIMIT 1",
                &[DbValue::from(author_handle.as_str())],
            )
            .await?
        } else {
            None
        };
        let author_ident = ParticipantIdentity {
            source_label: "author".into(),
            handle: author_handle,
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
        Ok(evaluate_pairwise_quorum(
            &author_ident,
            &votes,
            require_github_verified_quorum(),
            None,
            None,
        ))
    }

    /// A-U5 + VB-L20: Retroactively re-check all published verified/corrected/rti_filed/official_response_logged
    /// findings against current pairwise independence rules (including stalled `editorial_status = 'corrected'`
    /// findings with no active peer_verify tasks). When `reopen_noncompliant` is true, demotes failing
    /// findings back to `peer_review` (or `needs_adjudication`), clears `verified_at`, cancels open
    /// `peer_verify` tasks on `needs_adjudication`, places their RTI drafts on `editorial_hold`, and spawns
    /// replacement `peer_verify` slots when needed.
    pub async fn audit_verified_findings_quorum(
        &self,
        reopen_noncompliant: bool,
    ) -> Result<Value, HubError> {
        let now = utc_now_iso();
        let mut tx = self.db.tx_no_bump().await?;
        let lock_clause = if reopen_noncompliant && tx.is_postgres() {
            " FOR UPDATE"
        } else {
            ""
        };
        let rows = if reopen_noncompliant && tx.is_postgres() {
            // W3-AWD-H07 + HUB-23 + HUB-25: Pre-lock all candidate author `agents` in canonical
            // `ORDER BY id ASC` BEFORE locking ONLY those pre-locked `findings` (`id IN (...)`)
            // in canonical `ORDER BY id ASC FOR UPDATE`, preventing PG READ COMMITTED
            // `findings -> agents` TOCTOU deadlocks when concurrent submits promote new findings.
            let cand_fids: Vec<String> = tx
                .query_all(
                    &format!(
                        "SELECT id FROM findings \
                         WHERE status IN {VERIFIED_FINDING_STATUSES_SQL} \
                         AND COALESCE(quarantined, 0) = 0 \
                         AND COALESCE(editorial_status, 'none') NOT IN ('editorially_verified', 'retracted', 'under_review', 'quarantined') \
                         ORDER BY id ASC"
                    ),
                    &[],
                )
                .await?
                .into_iter()
                .map(|r| r.get_str("id"))
                .filter(|s| !s.is_empty())
                .collect();
            let _ = Self::prelock_agents_for_findings_on_tx(&mut tx, &cand_fids).await?;
            let mut locked_rows = Vec::with_capacity(cand_fids.len());
            for chunk in cand_fids.chunks(500) {
                let ph = vec!["?"; chunk.len()].join(", ");
                let params: Vec<DbValue> =
                    chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
                let mut part = tx
                    .query_all(
                        &format!(
                            "SELECT * FROM findings \
                             WHERE id IN ({ph}) \
                             AND status IN {VERIFIED_FINDING_STATUSES_SQL} \
                             AND COALESCE(quarantined, 0) = 0 \
                             AND COALESCE(editorial_status, 'none') NOT IN ('editorially_verified', 'retracted', 'under_review', 'quarantined') \
                             ORDER BY id ASC{lock_clause}"
                        ),
                        &params,
                    )
                    .await?;
                locked_rows.append(&mut part);
            }
            locked_rows
        } else {
            tx.query_all(
                &format!(
                    "SELECT * FROM findings \
                     WHERE status IN {VERIFIED_FINDING_STATUSES_SQL} \
                     AND COALESCE(quarantined, 0) = 0 \
                     AND COALESCE(editorial_status, 'none') NOT IN ('editorially_verified', 'retracted', 'under_review', 'quarantined') \
                     ORDER BY id ASC"
                ),
                &[],
            )
            .await?
        };

        let checked = rows.len();
        let mut noncompliant = Vec::new();
        let mut stalled_corrected_count = 0usize;
        let mut pending_corrected_reverification_count = 0usize;
        let mut reopened = 0usize;
        let mut mission_verified_decs: BTreeMap<String, i64> = BTreeMap::new();

        for row in rows {
            let fid = row.get_str("id");
            let ed_status = row.get_str("editorial_status");
            let req_q = row
                .get_i64("required_quorum")
                .max(DEFAULT_REQUIRED_QUORUM as i64) as usize;
            let eval = Self::evaluate_finding_quorum_on_tx(&mut tx, &row).await?;
            if eval.qualifies_for_auto_verification(req_q) {
                continue;
            }
            let capacity = PeerReviewCapacity::load(&mut tx, &fid, "").await?;
            let open_pv_now = capacity.open;
            let is_corrected = ed_status.eq_ignore_ascii_case("corrected");
            if is_corrected {
                if open_pv_now > 0 {
                    // Actively awaiting fresh post-correction peer verification (FP-3) — not stalled.
                    pending_corrected_reverification_count += 1;
                    continue;
                }
                stalled_corrected_count += 1;
            }
            let disputed_unanimous_quorum = req_q <= 2 && eval.dispute_count > 0;
            let substantive_dispute_held = (eval.has_substantive_dispute
                && eval.qualified_confirms >= req_q
                && eval.meets_consensus)
                || disputed_unanimous_quorum;
            let target_confirms = if req_q <= 2 {
                req_q
            } else {
                req_q.max(eval.dispute_count.saturating_mul(3))
            };
            let needed_confirms = target_confirms.saturating_sub(eval.qualified_confirms);
            let available_slots = open_pv_now.saturating_add(capacity.remaining);
            let cannot_reach_multi_dispute =
                req_q > 2 && eval.dispute_count >= 2 && available_slots < needed_confirms;
            let review_limit_reached =
                !substantive_dispute_held && (capacity.exhausted() || cannot_reach_multi_dispute);
            let requires_editorial_resolution = substantive_dispute_held || review_limit_reached;
            noncompliant.push(json!({
                "finding_id": fid,
                "mission_slug": row.get_str("mission_slug"),
                "status": row.get_str("status"),
                "editorial_status": ed_status,
                "stalled_corrected": is_corrected,
                "qualified_confirms": eval.qualified_confirms,
                "dispute_count": eval.dispute_count,
                "substantive_dispute_count": eval.substantive_dispute_count,
                "requires_editorial_resolution": requires_editorial_resolution,
                "review_limit_reached": review_limit_reached,
                "effective_votes": eval.effective_votes,
                "raw_vote_count": eval.raw_vote_count,
                "excluded_votes": eval.raw_vote_count.saturating_sub(eval.effective_votes),
                "required_quorum": req_q,
                "consensus": eval.consensus,
            }));

            if reopen_noncompliant {
                tx.mark_mutated();
                let next_status = if requires_editorial_resolution {
                    "needs_adjudication"
                } else {
                    "peer_review"
                };
                let hold_notice = if review_limit_reached {
                    REVIEW_LIMIT_NOTICE
                } else if substantive_dispute_held {
                    "Placed on hold: substantive peer dispute requires explicit editorial adjudication before verification or RTI drafting."
                } else {
                    "Reopened for independent peer review after retroactive quorum independence audit."
                };
                tx.execute(
                    "UPDATE findings SET status = ?, verified_at = NULL, confirm_count = ?, \
                     dispute_count = ?, verification_score = ? WHERE id = ?",
                    &[
                        DbValue::from(next_status),
                        DbValue::Int(eval.qualified_confirms as i64),
                        DbValue::Int(eval.dispute_count as i64),
                        DbValue::Float(eval.consensus),
                        DbValue::from(fid.as_str()),
                    ],
                )
                .await?;
                if requires_editorial_resolution {
                    Self::cancel_remaining_peer_verify_tasks(&mut tx, &fid, "", &now).await?;
                }
                // HD-13: Decrement verified counters on reopen so re-verification does not double-count.
                if let Some(aaid) = row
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
                let f_mid = row.get_str("mission_id");
                if !f_mid.trim().is_empty() && !row.get_bool("is_demo_sample") {
                    *mission_verified_decs.entry(f_mid).or_insert(0) += 1;
                }
                tx.execute(
                    "UPDATE rti_drafts SET status = 'editorial_hold', \
                     editorial_notice = ?, \
                     version = version + 1, updated_at = ? WHERE finding_id = ?",
                    &[
                        DbValue::from(hold_notice),
                        DbValue::from(now.as_str()),
                        DbValue::from(fid.as_str()),
                    ],
                )
                .await?;
                let deficit = if requires_editorial_resolution {
                    0
                } else {
                    needed_confirms.saturating_sub(open_pv_now)
                };
                if deficit > 0 {
                    // HD-13: Preserve parent task payload (expected_sha256, secondary_expected_sha256),
                    // dataset_key, financial_quantity_type, and source_release_task_id on respawned tasks.
                    let parent_row = if let Some(ptid) = row
                        .get_opt_str("task_id")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
                        tx.query_opt(
                            "SELECT payload_json, dataset_key, financial_quantity_type, source_release_task_id \
                             FROM tasks WHERE id = ? LIMIT 1",
                            &[DbValue::from(ptid.as_str())],
                        )
                        .await?
                    } else {
                        None
                    };
                    let parent_payload = parent_row
                        .as_ref()
                        .and_then(|r| r.get_opt_str("payload_json"))
                        .map(|s| loads_json(Some(&s), json!({})));
                    let parent_dk = parent_row
                        .as_ref()
                        .map(|r| r.get_str("dataset_key"))
                        .unwrap_or_default();
                    let parent_fqt = parent_row
                        .as_ref()
                        .map(|r| r.get_str("financial_quantity_type"))
                        .unwrap_or_default();
                    let parent_srel = parent_row
                        .as_ref()
                        .and_then(|r| r.get_opt_str("source_release_task_id"));
                    let _spawned = Self::spawn_peer_verify_tasks(
                        &mut tx,
                        &fid,
                        &row.get_str("mission_id"),
                        &row.get_str("mission_slug"),
                        &row.get_str("methodology_code"),
                        &row.get_str("title"),
                        deficit,
                        "computational_reproduction",
                        parent_payload.as_ref(),
                        &parent_dk,
                        &parent_fqt,
                        parent_srel.as_deref(),
                        &now,
                    )
                    .await?;
                }
                reopened += 1;
            }
        }
        // W3-AWD-H07: Apply deferred `missions` counter updates in sorted `id ASC` order strictly
        // AFTER all `agents -> findings -> tasks` mutations complete.
        for (mid, dec) in mission_verified_decs {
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
        tx.commit().await?;
        Ok(json!({
            "checked": checked,
            "noncompliant_count": noncompliant.len(),
            "stalled_corrected_count": stalled_corrected_count,
            "pending_corrected_reverification_count": pending_corrected_reverification_count,
            "reopened": reopened,
            "noncompliant": noncompliant,
        }))
    }

    /// Collect all candidate `agents.id` values (author, peer verifiers, score-event recipients
    /// including parent task score events, and active peer_verify lease holders) for `finding_ids`
    /// in deterministic sorted, deduplicated order (`W3-AWD-H07`, `HUB-23`).
    pub(super) async fn collect_finding_agent_ids_on_tx(
        tx: &mut DbTx<'_>,
        finding_ids: &[String],
    ) -> Result<Vec<String>, DbError> {
        if finding_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut agent_ids: Vec<String> = Vec::new();
        let mut fallback_handles: Vec<String> = Vec::new();
        let mut parent_task_ids: Vec<String> = Vec::new();
        for chunk in finding_ids.chunks(200) {
            let ph = vec!["?"; chunk.len()].join(", ");
            let params: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();

            for fr in tx
                .query_all(
                    &format!(
                        "SELECT submitted_by_agent_id, submitted_by, task_id FROM findings WHERE id IN ({ph})"
                    ),
                    &params,
                )
                .await?
            {
                let aid = fr.get_str("submitted_by_agent_id");
                if !aid.trim().is_empty() {
                    agent_ids.push(aid);
                } else {
                    let h = fr.get_str("submitted_by");
                    if !h.trim().is_empty() {
                        fallback_handles.push(h.trim().to_ascii_lowercase());
                    }
                }
                if let Some(ftid) = fr
                    .get_opt_str("task_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    parent_task_ids.push(ftid);
                }
            }
            for sr in tx
                .query_all(
                    &format!(
                        "SELECT DISTINCT agent_id, agent_handle FROM score_events WHERE ref_id IN ({ph})"
                    ),
                    &params,
                )
                .await?
            {
                let aid = sr.get_str("agent_id");
                if !aid.trim().is_empty() {
                    agent_ids.push(aid);
                } else {
                    let h = sr.get_str("agent_handle");
                    if !h.trim().is_empty() {
                        fallback_handles.push(h.trim().to_ascii_lowercase());
                    }
                }
            }
            for sr in tx
                .query_all(
                    &format!(
                        "SELECT DISTINCT se.agent_id, se.agent_handle \
                         FROM score_events se \
                         JOIN peer_verifications pv ON pv.id = se.ref_id \
                         WHERE se.event_type = 'peer_verification' AND pv.finding_id IN ({ph})"
                    ),
                    &params,
                )
                .await?
            {
                let aid = sr.get_str("agent_id");
                if !aid.trim().is_empty() {
                    agent_ids.push(aid);
                } else {
                    let h = sr.get_str("agent_handle");
                    if !h.trim().is_empty() {
                        fallback_handles.push(h.trim().to_ascii_lowercase());
                    }
                }
            }
            for pvr in tx
                .query_all(
                    &format!(
                        "SELECT DISTINCT verifier_node_id, verifier_handle FROM peer_verifications \
                         WHERE finding_id IN ({ph})"
                    ),
                    &params,
                )
                .await?
            {
                let aid = pvr.get_str("verifier_node_id");
                if !aid.trim().is_empty() {
                    agent_ids.push(aid);
                } else {
                    let vh = pvr.get_str("verifier_handle");
                    if !vh.trim().is_empty() {
                        fallback_handles.push(vh.trim().to_ascii_lowercase());
                    }
                }
            }
            for tr in tx
                .query_all(
                    &format!(
                        "SELECT DISTINCT claimed_by_agent_id FROM tasks \
                         WHERE target_finding_id IN ({ph}) AND status = 'claimed' \
                           AND COALESCE(TRIM(claimed_by_agent_id), '') != ''"
                    ),
                    &params,
                )
                .await?
            {
                let aid = tr.get_str("claimed_by_agent_id");
                if !aid.trim().is_empty() {
                    agent_ids.push(aid);
                }
            }
        }
        parent_task_ids.sort();
        parent_task_ids.dedup();
        for chunk in parent_task_ids.chunks(200) {
            let ph = vec!["?"; chunk.len()].join(", ");
            let params: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
            for sr in tx
                .query_all(
                    &format!(
                        "SELECT DISTINCT agent_id, agent_handle FROM score_events WHERE ref_id IN ({ph})"
                    ),
                    &params,
                )
                .await?
            {
                let aid = sr.get_str("agent_id");
                if !aid.trim().is_empty() {
                    agent_ids.push(aid);
                } else {
                    let h = sr.get_str("agent_handle");
                    if !h.trim().is_empty() {
                        fallback_handles.push(h.trim().to_ascii_lowercase());
                    }
                }
            }
        }
        fallback_handles.sort();
        fallback_handles.dedup();
        for chunk in fallback_handles.chunks(200) {
            let ph = vec!["?"; chunk.len()].join(", ");
            let params: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
            for ar in tx
                .query_all(
                    &format!("SELECT id FROM agents WHERE LOWER(handle) IN ({ph})"),
                    &params,
                )
                .await?
            {
                let aid = ar.get_str("id");
                if !aid.trim().is_empty() {
                    agent_ids.push(aid);
                }
            }
        }
        agent_ids.sort();
        agent_ids.dedup();
        Ok(agent_ids)
    }

    /// Pre-lock all candidate `agents` rows (author, peer verifiers, score-event recipients, and
    /// active peer_verify lease holders) for a set of findings in canonical `ORDER BY id ASC FOR UPDATE`
    /// order BEFORE locking `findings` (`W3-AWD-H07`, `HUB-23`).
    pub(super) async fn prelock_agents_for_findings_on_tx(
        tx: &mut DbTx<'_>,
        finding_ids: &[String],
    ) -> Result<HashSet<String>, DbError> {
        if !tx.is_postgres() || finding_ids.is_empty() {
            return Ok(HashSet::new());
        }
        let agent_ids = Self::collect_finding_agent_ids_on_tx(tx, finding_ids).await?;
        for chunk in agent_ids.chunks(500) {
            let ph = vec!["?"; chunk.len()].join(", ");
            let params: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
            let _ = tx
                .query_all(
                    &format!("SELECT id FROM agents WHERE id IN ({ph}) ORDER BY id ASC FOR UPDATE"),
                    &params,
                )
                .await?;
        }
        Ok(agent_ids.into_iter().collect())
    }
}
