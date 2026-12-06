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

        let read = self.db.read().await;
        let row = read
            .query_opt(
                "SELECT * FROM findings WHERE id = ?",
                &[DbValue::from(finding_id)],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let status_low = row.get_str("status").to_ascii_lowercase();
        let ed_low = row.get_str("editorial_status").to_ascii_lowercase();
        if row.get_bool("quarantined")
            || status_low == "quarantined"
            || matches!(
                ed_low.as_str(),
                "under_review" | "retracted" | "quarantined"
            )
            || matches!(
                status_low.as_str(),
                "under_review"
                    | "under_editorial_review"
                    | "retracted"
                    | "retracted_false_positive"
                    | "disputed"
            )
        {
            return Err(HubError::conflict(format!(
                "RTI draft generation is on editorial hold for finding '{finding_id}' (status='{status_low}', editorial_status='{ed_low}')."
            )));
        }

        // Check existing persisted draft for editorial_hold / quarantine (e.g., corrected findings awaiting regenerated figures).
        let existing_draft = read
            .query_opt(
                "SELECT * FROM rti_drafts WHERE finding_id = ? LIMIT 1",
                &[DbValue::from(finding_id)],
            )
            .await?;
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

        let is_verified = matches!(status_low.as_str(), "verified" | "rti_filed" | "corrected");
        // Any custom addressee override MUST stay a private non-persisted preview!
        let has_override = clean_override.is_some();
        let want_preview = has_override
            || preview.unwrap_or(!is_verified)
            || !is_verified
            || self.db.is_read_only();

        if want_preview {
            let title = row.get_str("title");
            let summary = row.get_str("summary");
            let entity = row.get_str("entity_name");
            let jurisdiction = row.get_str("jurisdiction");
            let fiscal_year = row.get_str("fiscal_year");
            let method = row.get_str("methodology_code");
            let exposure = row.get_f64("monetary_exposure_inr");
            let default_auth = row.get_str("suggested_authority");
            let eff_auth = clean_override.as_deref().or(if default_auth.is_empty() {
                None
            } else {
                Some(default_auth.as_str())
            });
            let source_url = row.get_str("source_url");
            let metrics = loads_json(
                row.get_opt_str("anomaly_metrics_json").as_deref(),
                json!({}),
            );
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

        // F060: Lock finding + read/generate/insert RTI draft atomically inside tx with FOR UPDATE
        // so concurrent figure corrections cannot overwrite or read superseded numbers.
        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let fresh_row = tx
            .query_opt(
                &format!("SELECT * FROM findings WHERE id = ?{lock_clause}"),
                &[DbValue::from(finding_id)],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let fresh_st = fresh_row.get_str("status").to_ascii_lowercase();
        let fresh_ed = fresh_row.get_str("editorial_status").to_ascii_lowercase();
        if fresh_row.get_bool("quarantined")
            || !matches!(fresh_st.as_str(), "verified" | "rti_filed" | "corrected")
            || matches!(
                fresh_ed.as_str(),
                "under_review" | "retracted" | "quarantined"
            )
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
        let finding_val = json!({
            "id": finding_id,
            "title": fresh_row.get_str("title"),
            "summary": fresh_row.get_str("summary"),
            "entity_name": fresh_row.get_str("entity_name"),
            "jurisdiction": fresh_row.get_str("jurisdiction"),
            "fiscal_year": fresh_row.get_str("fiscal_year"),
            "methodology_code": fresh_row.get_str("methodology_code"),
            "monetary_exposure_inr": fresh_row.get_f64("monetary_exposure_inr"),
            "suggested_authority": default_auth,
            "source_url": fresh_row.get_str("source_url"),
            "rule_triggered": fresh_row.get_str("rule_triggered"),
            "anomaly_metrics": loads_json(fresh_row.get_opt_str("anomaly_metrics_json").as_deref(), json!({})),
            "citations": loads_json(fresh_row.get_opt_str("citations_json").as_deref(), json!([])),
        });
        let draft = generate_rti_draft(&finding_val, eff_auth).map_err(HubError::unprocessable)?;
        let now = utc_now_iso();

        let rti_id = format!("rti-{}", rand_hex(6));
        tx.execute(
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
                Some(v.clone())
            }
            None => None,
        };
        let clean_updated_exposure = params
            .updated_monetary_exposure_inr
            .filter(|v| v.is_finite() && *v >= 0.0);
        let has_revised_content = clean_updated_title.is_some()
            || clean_updated_summary.is_some()
            || clean_updated_metrics.is_some()
            || clean_updated_exposure.is_some();

        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let row = tx
            .query_opt(
                &format!("SELECT * FROM findings WHERE id = ?{lock_clause}"),
                &[DbValue::from(finding_id)],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let prev_status = row.get_str("status");
        let prev_ed = row.get_str("editorial_status");
        let prev_quar = row.get_bool("quarantined");

        let is_quar = if new_st == "quarantined" || new_ed == "quarantined" {
            true
        } else if prev_quar {
            if params.clear_quarantine {
                // HD-10: Scan ALL finding columns (including updated title/summary/metrics if provided),
                // not just title+summary, before permitting un-quarantine.
                let check_metrics_str = clean_updated_metrics.as_ref().map(dumps_json);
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
        let eff_status = if is_quar { "quarantined" } else { new_st };

        // D-4 / A-U2: Merge updated_anomaly_metrics into existing anomaly_metrics_json instead of
        // overwriting wholesale, preserving UB1 metadata keys (line_key, link, unit, thresholds, etc.)
        // and normalizing legacy `*_crore` aliases onto canonical UB1 keys when applicable.
        let existing_metrics = loads_json(
            row.get_opt_str("anomaly_metrics_json").as_deref(),
            json!({}),
        );
        let merged_metrics_opt: Option<Value> = clean_updated_metrics.as_ref().map(|upd| {
            let mut merged = existing_metrics.as_object().cloned().unwrap_or_default();
            let is_ub1 = row.get_str("methodology_code").eq_ignore_ascii_case("UB1")
                || merged.contains_key("budget_estimate")
                || merged.contains_key("line_key");
            let mut updated_ub1_figures = false;
            let mut updated_ub1_cut_inputs = false;
            if let Some(upd_obj) = upd.as_object() {
                for (k, v) in upd_obj {
                    if is_ub1 {
                        let canonical_key = match k.as_str() {
                            "budget_estimate_crore" => Some("budget_estimate"),
                            "revised_estimate_crore" => Some("revised_estimate"),
                            "actual_crore" => Some("actual"),
                            "unspent_crore" => Some("unspent"),
                            _ => None,
                        };
                        let resolved_k = canonical_key.unwrap_or(k.as_str());
                        if matches!(
                            resolved_k,
                            "budget_estimate"
                                | "revised_estimate"
                                | "actual"
                                | "unspent"
                                | "unspent_pct"
                        ) {
                            updated_ub1_figures = true;
                        }
                        if matches!(resolved_k, "budget_estimate" | "revised_estimate") {
                            updated_ub1_cut_inputs = true;
                        }
                        merged.insert(resolved_k.to_string(), v.clone());
                        continue;
                    }
                    merged.insert(k.clone(), v.clone());
                }
                // F006 + IO-06: Recompute or prune stale UB1 derived keys (`revised_cut`,
                // `revised_cut_pct`, `rows_added`) when revised headline figures replace prior
                // ones, decoupling `revised_cut_pct` recomputation from `!upd_obj.contains_key("revised_cut")`.
                if is_ub1 && updated_ub1_figures {
                    if !upd_obj.contains_key("rows_added") {
                        merged.remove("rows_added");
                    }
                    if updated_ub1_cut_inputs {
                        let be = merged.get("budget_estimate").and_then(Value::as_f64);
                        let re = merged.get("revised_estimate").and_then(Value::as_f64);
                        match (be, re) {
                            (Some(b), Some(r)) if b.is_finite() && r.is_finite() => {
                                let cut = if upd_obj.contains_key("revised_cut") {
                                    merged
                                        .get("revised_cut")
                                        .and_then(Value::as_f64)
                                        .filter(|v| v.is_finite())
                                        .unwrap_or_else(|| ((b - r) * 100.0).round() / 100.0)
                                } else {
                                    let c = ((b - r) * 100.0).round() / 100.0;
                                    merged.insert("revised_cut".into(), json!(c));
                                    c
                                };
                                if !upd_obj.contains_key("revised_cut_pct") {
                                    if b > 0.0 {
                                        let cut_pct = (((cut / b) * 100.0) * 100.0).round() / 100.0;
                                        merged.insert("revised_cut_pct".into(), json!(cut_pct));
                                    } else {
                                        merged.remove("revised_cut_pct");
                                    }
                                }
                            }
                            _ => {
                                if !upd_obj.contains_key("revised_cut") {
                                    merged.remove("revised_cut");
                                }
                                if !upd_obj.contains_key("revised_cut_pct") {
                                    merged.remove("revised_cut_pct");
                                }
                            }
                        }
                    }
                }
            }
            Value::Object(merged)
        });

        let payload_hash_src = json!({
            "finding_id": finding_id,
            "correction_type": cor_type,
            "new_status": eff_status,
            "editorial_status": new_ed,
            "clear_quarantine": params.clear_quarantine,
            "is_quar": is_quar,
            "summary": clean_summary,
            "details": clean_details,
            "source_evidence_url": safe_evidence_url,
            "secondary_evidence_url": safe_secondary_url,
            "evidence_urls": evidence_urls_vec,
            "rti_editorial_notice": params.rti_editorial_notice.as_deref().map(str::trim).unwrap_or(""),
            "updated_title": clean_updated_title,
            "updated_summary": clean_updated_summary,
            "updated_anomaly_metrics": clean_updated_metrics,
            "updated_monetary_exposure_inr": clean_updated_exposure,
        });
        let payload_hash = compute_sha256(dumps_json(&payload_hash_src).as_bytes());

        // D-28, A-U1 & HD-08: Server-side idempotency short-circuits ONLY when the LATEST
        // correction matches `payload_hash` AND the finding's CURRENT DB state already matches
        // `(eff_status, new_ed, is_quar)` and any supplied content revisions, so re-quarantining
        // or re-holding after a restore is never silently dropped!
        let state_already_matches = prev_status == eff_status
            && prev_ed == new_ed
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
            && clean_updated_exposure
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
                        "editorial_status": new_ed,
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
                        "editorial_status": new_ed,
                        "quarantined": is_quar,
                        "points_clawed_back": 0,
                        "already_applied": true,
                    }));
                }
            }
        }

        // A-U5: Prevent silently promoting an unverified/disputed/retracted finding to
        // 'verified'/'rti_filed'/'corrected' without full pairwise independence quorum unless
        // 'editorially_verified'. Allow in-place figure/title/metric corrections on findings that
        // are already published ('verified'/'rti_filed'/'corrected') so stale figures (e.g. Issue
        // #47) can always be corrected cleanly.
        let req_q = row
            .get_i64("required_quorum")
            .max(DEFAULT_REQUIRED_QUORUM as i64) as usize;
        let is_in_place_figure_correction =
            matches!(prev_status.as_str(), "verified" | "rti_filed" | "corrected")
                && matches!(eff_status, "verified" | "rti_filed" | "corrected")
                && has_revised_content;
        if !is_quar
            && !is_in_place_figure_correction
            && matches!(eff_status, "verified" | "rti_filed" | "corrected")
            && new_ed != "editorially_verified"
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

        let invalidate_pre_correction_quorum = !is_quar && has_revised_content;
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

        let mark_published = matches!(
            eff_status,
            "verified" | "rti_filed" | "corrected" | "cleared" | "resolved_explained"
        ) || matches!(
            prev_status.as_str(),
            "verified" | "rti_filed" | "corrected" | "cleared" | "resolved_explained"
        );
        let new_title_val = clean_updated_title.unwrap_or_else(|| row.get_str("title"));
        let new_summary_val = clean_updated_summary.unwrap_or_else(|| row.get_str("summary"));
        let new_metrics_str = merged_metrics_opt
            .as_ref()
            .map(dumps_json)
            .unwrap_or_else(|| row.get_str("anomaly_metrics_json"));
        let new_exposure_val =
            clean_updated_exposure.unwrap_or_else(|| row.get_f64("monetary_exposure_inr"));

        tx.execute(
            "UPDATE findings SET status = ?, editorial_status = ?, quarantined = ?, \
             title = ?, summary = ?, anomaly_metrics_json = ?, monetary_exposure_inr = ?, \
             confirm_count = CASE WHEN ? = 1 THEN 0 ELSE confirm_count END, \
             dispute_count = CASE WHEN ? = 1 THEN 0 ELSE dispute_count END, \
             verification_score = CASE WHEN ? = 1 THEN 0.0 ELSE verification_score END, \
             plain_brief = CASE WHEN ? = 1 THEN '' ELSE plain_brief END, \
             plain_detail = CASE WHEN ? = 1 THEN '' ELSE plain_detail END, \
             ever_published = CASE WHEN ? = 1 THEN 1 ELSE ever_published END, \
             verified_at = CASE WHEN ? IN ('verified', 'rti_filed', 'corrected') AND verified_at IS NULL THEN ? ELSE verified_at END \
             WHERE id = ?",
            &[
                DbValue::from(eff_status),
                DbValue::from(new_ed),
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
            is_quar || !finding_accepts_peer_verification(eff_status, new_ed, is_quar);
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
            || matches!(eff_status, "verified" | "rti_filed" | "corrected")
        {
            Self::cancel_remaining_peer_verify_tasks(&mut tx, finding_id, "", &now).await?;
        }
        let was_verified =
            !prev_quar && matches!(prev_status.as_str(), "verified" | "rti_filed" | "corrected");
        let now_verified = !is_quar && matches!(eff_status, "verified" | "rti_filed" | "corrected");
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
            tx.execute(
                "UPDATE missions SET verified_findings_count = CASE WHEN verified_findings_count > 0 THEN verified_findings_count - 1 ELSE 0 END WHERE id = ?",
                &[DbValue::from(row.get_str("mission_id").as_str())],
            )
            .await?;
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
            tx.execute(
                "UPDATE missions SET verified_findings_count = verified_findings_count + 1 WHERE id = ?",
                &[DbValue::from(row.get_str("mission_id").as_str())],
            )
            .await?;
        }

        let notice = params
            .rti_editorial_notice
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&clean_summary);

        // Manage existing RTI drafts: quarantine, hold stale/corrected/retracted/disputed drafts,
        // or regenerate with revised figures when updated figures were supplied.
        if is_quar || eff_status == "quarantined" || new_ed == "quarantined" {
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
        } else if matches!(
            eff_status,
            "retracted"
                | "retracted_false_positive"
                | "under_review"
                | "under_editorial_review"
                | "disputed"
                | "peer_review"
        ) || matches!(new_ed, "retracted" | "under_review")
        {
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
        } else if (has_revised_content
            && (matches!(eff_status, "verified" | "rti_filed" | "corrected")
                || matches!(new_ed, "corrected" | "editorially_verified" | "restored")))
            || (eff_status == "corrected" || new_ed == "corrected")
        {
            if has_revised_content {
                // F060: Regenerate persisted RTI draft from updated figures on ANY revised-figure edit
                // for published/verified/corrected findings (even when status stays 'verified').
                let updated_finding_val = json!({
                    "id": finding_id,
                    "title": new_title_val,
                    "summary": new_summary_val,
                    "entity_name": row.get_str("entity_name"),
                    "jurisdiction": row.get_str("jurisdiction"),
                    "fiscal_year": row.get_str("fiscal_year"),
                    "methodology_code": row.get_str("methodology_code"),
                    "monetary_exposure_inr": new_exposure_val,
                    "suggested_authority": row.get_str("suggested_authority"),
                    "source_url": row.get_str("source_url"),
                    "rule_triggered": row.get_str("rule_triggered"),
                    "anomaly_metrics": loads_json(Some(&new_metrics_str), json!({})),
                    "citations": loads_json(row.get_opt_str("citations_json").as_deref(), json!([])),
                });
                let default_auth = row.get_str("suggested_authority");
                match generate_rti_draft(
                    &updated_finding_val,
                    if default_auth.is_empty() {
                        None
                    } else {
                        Some(default_auth.as_str())
                    },
                ) {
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
                    Err(_) => {
                        // HD-09: If regeneration fails after revised figures, NEVER leave a stale
                        // RTI draft live as 'draft' — place it on editorial_hold!
                        tx.execute(
                            "UPDATE rti_drafts SET status = 'editorial_hold', editorial_notice = ?, \
                             version = version + 1, updated_at = ? WHERE finding_id = ?",
                            &[
                                DbValue::from(format!(
                                    "RTI regeneration required after figure revision: {notice}"
                                )),
                                DbValue::from(now.as_str()),
                                DbValue::from(finding_id),
                            ],
                        )
                        .await?;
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
        } else if matches!(eff_status, "verified" | "rti_filed")
            && matches!(new_ed, "restored" | "none" | "editorially_verified")
        {
            // HD-09: Delete placeholder editorial_hold/quarantined guard rows (word_count = 0 or dummy hold body)
            // so create_or_get_rti_draft regenerates a real RTI instead of publishing the placeholder!
            tx.execute(
                "DELETE FROM rti_drafts WHERE finding_id = ? AND status IN ('editorial_hold', 'quarantined') \
                 AND (COALESCE(word_count, 0) = 0 OR body_text LIKE '[EDITORIAL HOLD%')",
                &[DbValue::from(finding_id)],
            )
            .await?;
            // Lift editorial_hold / quarantined on genuine pre-existing drafts when a finding is cleanly restored/verified.
            tx.execute(
                "UPDATE rti_drafts SET status = 'draft', editorial_notice = '', \
                 version = version + 1, updated_at = ? WHERE finding_id = ? AND status IN ('editorial_hold', 'quarantined')",
                &[DbValue::from(now.as_str()), DbValue::from(finding_id)],
            )
            .await?;
        }

        // Re-enqueue missing peer_verify tasks when reopening to peer_review OR after a
        // figure correction invalidates pre-correction quorum on a peer-verifiable finding
        // (FP-3 / DOCD-NEW-N10). Never spawn slots for held/terminal/editorially_verified findings.
        let should_spawn_pv = !blocks_peer_verify
            && (eff_status == "peer_review"
                || (invalidate_pre_correction_quorum
                    && matches!(
                        eff_status,
                        "verified" | "rti_filed" | "corrected" | "raw_lead" | "needs_adjudication"
                    )));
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
            let target = req_q.max(dispute_cnt.saturating_mul(3));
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
                Self::spawn_peer_verify_tasks(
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

        // Sync mission verified count (including 'corrected' verified shortfalls)
        let mid = row.get_str("mission_id");
        let v_cnt = tx
            .query_opt(
                "SELECT COUNT(*) AS c FROM findings WHERE mission_id = ? \
                 AND status IN ('verified', 'rti_filed', 'corrected') AND COALESCE(quarantined, 0) = 0",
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
            "editorial_status": new_ed,
            "quarantined": is_quar,
            "points_clawed_back": clawed_points,
        }))
    }

    /// Evaluate full pairwise independence quorum for a finding inside an active transaction (A-U5).
    pub(super) async fn evaluate_finding_quorum_on_tx(
        tx: &mut DbTx<'_>,
        finding_row: &DbRow,
    ) -> Result<crate::quorum::QuorumEvaluation, DbError> {
        let finding_id = finding_row.get_str("id");
        let all_votes_rows = tx
            .query_all(
                "SELECT pv.*, a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM peer_verifications pv \
                 LEFT JOIN agents a ON (a.id = pv.verifier_node_id OR LOWER(a.handle) = LOWER(pv.verifier_handle)) \
                 WHERE pv.finding_id = ? AND COALESCE(pv.stale, 0) = 0 \
                 ORDER BY pv.created_at ASC, pv.id ASC",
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
        Ok(evaluate_pairwise_quorum(
            &author_ident,
            &votes,
            require_github_verified_quorum(),
            None,
            None,
        ))
    }

    /// A-U5: Retroactively re-check all published verified/corrected/rti_filed findings against
    /// current pairwise independence rules. When `reopen_noncompliant` is true, demotes failing
    /// findings back to `peer_review`, places their RTI drafts on `editorial_hold`, and spawns
    /// replacement `peer_verify` slots.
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
        let rows = tx
            .query_all(
                &format!(
                    "SELECT * FROM findings \
                     WHERE status IN ('verified', 'rti_filed', 'corrected') \
                     AND COALESCE(quarantined, 0) = 0 \
                     AND COALESCE(editorial_status, '') NOT IN ('editorially_verified', 'corrected') \
                     ORDER BY created_at ASC{lock_clause}"
                ),
                &[],
            )
            .await?;

        let checked = rows.len();
        let mut noncompliant = Vec::new();
        let mut reopened = 0usize;

        for row in rows {
            let fid = row.get_str("id");
            let req_q = row
                .get_i64("required_quorum")
                .max(DEFAULT_REQUIRED_QUORUM as i64) as usize;
            let eval = Self::evaluate_finding_quorum_on_tx(&mut tx, &row).await?;
            if eval.qualifies_for_auto_verification(req_q) {
                continue;
            }
            let substantive_dispute_held = eval.has_substantive_dispute
                && eval.qualified_confirms >= req_q
                && eval.meets_consensus;
            noncompliant.push(json!({
                "finding_id": fid,
                "mission_slug": row.get_str("mission_slug"),
                "status": row.get_str("status"),
                "qualified_confirms": eval.qualified_confirms,
                "dispute_count": eval.dispute_count,
                "substantive_dispute_count": eval.substantive_dispute_count,
                "requires_editorial_resolution": substantive_dispute_held,
                "effective_votes": eval.effective_votes,
                "raw_vote_count": eval.raw_vote_count,
                "excluded_votes": eval.raw_vote_count.saturating_sub(eval.effective_votes),
                "required_quorum": req_q,
                "consensus": eval.consensus,
            }));

            if reopen_noncompliant {
                tx.mark_mutated();
                let next_status = if substantive_dispute_held {
                    "needs_adjudication"
                } else {
                    "peer_review"
                };
                let hold_notice = if substantive_dispute_held {
                    "Placed on hold: substantive peer dispute requires explicit editorial adjudication before verification or RTI drafting."
                } else {
                    "Reopened for independent peer review after retroactive quorum independence audit."
                };
                tx.execute(
                    "UPDATE findings SET status = ?, confirm_count = ?, \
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
                tx.execute(
                    "UPDATE missions SET verified_findings_count = CASE WHEN verified_findings_count > 0 THEN verified_findings_count - 1 ELSE 0 END WHERE id = ?",
                    &[DbValue::from(row.get_str("mission_id").as_str())],
                )
                .await?;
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
                let deficit = if substantive_dispute_held {
                    0
                } else {
                    let open_pv = tx
                        .query_opt(
                            "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? \
                             AND task_type = 'peer_verify' AND status IN ('queued', 'claimed')",
                            &[DbValue::from(fid.as_str())],
                        )
                        .await?
                        .map(|r| r.get_i64("c").max(0) as usize)
                        .unwrap_or(0);
                    let target = req_q.max(eval.dispute_count.saturating_mul(3));
                    target
                        .saturating_sub(eval.qualified_confirms)
                        .saturating_sub(open_pv)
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
                    Self::spawn_peer_verify_tasks(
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
        tx.commit().await?;
        Ok(json!({
            "checked": checked,
            "noncompliant_count": noncompliant.len(),
            "reopened": reopened,
            "noncompliant": noncompliant,
        }))
    }
}
