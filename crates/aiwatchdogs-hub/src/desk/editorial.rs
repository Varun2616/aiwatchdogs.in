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
        let clean_override = match public_authority_override.map(str::trim).filter(|s| !s.is_empty()) {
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
            .query_opt("SELECT * FROM findings WHERE id = ?", &[DbValue::from(finding_id)])
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let status_low = row.get_str("status").to_ascii_lowercase();
        let ed_low = row.get_str("editorial_status").to_ascii_lowercase();
        if row.get_bool("quarantined")
            || status_low == "quarantined"
            || matches!(ed_low.as_str(), "under_review" | "retracted" | "quarantined")
            || matches!(
                status_low.as_str(),
                "under_review" | "under_editorial_review" | "retracted" | "retracted_false_positive" | "disputed"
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
        let want_preview =
            has_override || preview.unwrap_or(!is_verified) || !is_verified || self.db.is_read_only();

        if !want_preview {
            if let Some(existing) = existing_draft {
                return Ok(json!({
                    "rti_draft": Self::serialize_rti_row(&existing, false, true),
                }));
            }
        }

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
        let metrics = loads_json(row.get_opt_str("anomaly_metrics_json").as_deref(), json!({}));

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

        let draft = generate_rti_draft(&finding_val, eff_auth)
            .map_err(HubError::unprocessable)?;
        let now = utc_now_iso();

        if want_preview {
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

        let mut tx = self.db.tx().await?;
        // Re-check finding & existing draft inside transaction to avoid TOCTOU races.
        let fresh_row = tx
            .query_opt("SELECT status, editorial_status, quarantined FROM findings WHERE id = ?", &[DbValue::from(finding_id)])
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        let fresh_st = fresh_row.get_str("status").to_ascii_lowercase();
        let fresh_ed = fresh_row.get_str("editorial_status").to_ascii_lowercase();
        if fresh_row.get_bool("quarantined")
            || !matches!(fresh_st.as_str(), "verified" | "rti_filed" | "corrected")
            || matches!(fresh_ed.as_str(), "under_review" | "retracted" | "quarantined")
        {
            return Err(HubError::conflict(format!(
                "RTI draft persistence blocked for finding '{finding_id}' (status='{fresh_st}', editorial_status='{fresh_ed}')."
            )));
        }
        if let Some(ex) = tx
            .query_opt("SELECT * FROM rti_drafts WHERE finding_id = ? LIMIT 1", &[DbValue::from(finding_id)])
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

        let rti_id = format!("rti-{}", rand_hex(6));
        tx.execute(
            "INSERT INTO rti_drafts (\
                id, finding_id, version, public_authority, cpio_designation, rti_portal_url, \
                jurisdiction_level, state_name, filing_channel, fee_note, central_portal_warning, \
                statutory_sections_json, subject, body_text, word_count, requested_records_json, \
                status, created_at, updated_at\
             ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?) \
             ON CONFLICT(finding_id) DO UPDATE SET \
                version = rti_drafts.version + 1, \
                public_authority = excluded.public_authority, \
                cpio_designation = excluded.cpio_designation, \
                rti_portal_url = excluded.rti_portal_url, \
                jurisdiction_level = excluded.jurisdiction_level, \
                state_name = excluded.state_name, \
                filing_channel = excluded.filing_channel, \
                fee_note = excluded.fee_note, \
                central_portal_warning = excluded.central_portal_warning, \
                statutory_sections_json = excluded.statutory_sections_json, \
                subject = excluded.subject, \
                body_text = excluded.body_text, \
                word_count = excluded.word_count, \
                requested_records_json = excluded.requested_records_json, \
                updated_at = excluded.updated_at",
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
        let safe_evidence_url = match params.source_evidence_url.as_deref().map(str::trim) {
            Some(u) if !u.is_empty() => Some(
                validate_safe_http_url_opts(u, false, false, 2048)
                    .map_err(|e| HubError::unprocessable(format!("Invalid source_evidence_url: {e}")))?,
            ),
            _ => None,
        };

        let clean_updated_title = match params.updated_title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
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
        let clean_updated_summary = match params.updated_summary.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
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
        let prev_quar = row.get_bool("quarantined");

        let is_quar = if new_st == "quarantined" || new_ed == "quarantined" {
            true
        } else if prev_quar {
            if params.clear_quarantine {
                let check_title = clean_updated_title
                    .clone()
                    .unwrap_or_else(|| row.get_str("title"));
                let check_summary = clean_updated_summary
                    .clone()
                    .unwrap_or_else(|| row.get_str("summary"));
                let text = format!("{check_title} {check_summary}");
                if contains_pii(&text) || !scan_forbidden_terms(&text).is_empty() {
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

        // Server-side idempotency: if the exact same correction was already recorded, return cleanly.
        if let Some(existing_cor) = tx
            .query_opt(
                "SELECT id FROM finding_corrections \
                 WHERE finding_id = ? AND correction_type = ? AND new_status = ? AND summary = ? \
                 ORDER BY created_at DESC LIMIT 1",
                &[
                    DbValue::from(finding_id),
                    DbValue::from(cor_type),
                    DbValue::from(eff_status),
                    DbValue::from(clean_summary.as_str()),
                ],
            )
            .await?
        {
            let ex_cor_id = existing_cor.get_str("id");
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

        // Prevent silently stamping 'verified'/'rti_filed'/'corrected' without quorum unless 'editorially_verified'
        let req_q = row.get_i64("required_quorum").max(DEFAULT_REQUIRED_QUORUM as i64);
        if !is_quar
            && matches!(eff_status, "verified" | "rti_filed" | "corrected")
            && new_ed != "editorially_verified"
        {
            let confirm_rows_cnt = tx
                .query_opt(
                    "SELECT COUNT(*) AS c FROM peer_verifications \
                     WHERE finding_id = ? AND LOWER(TRIM(COALESCE(verdict, ''))) = 'confirm'",
                    &[DbValue::from(finding_id)],
                )
                .await?
                .map(|r| r.get_i64("c"))
                .unwrap_or(0);
            if row.get_i64("confirm_count") < req_q || confirm_rows_cnt < req_q {
                return Err(HubError::conflict(format!(
                    "Finding '{finding_id}' has not reached independent {req_q}-of-{req_q} peer quorum ({confirm_rows_cnt}/{req_q}). Use editorial_status='editorially_verified' to record an editorial determination."
                )));
            }
        }

        tx.execute(
            "INSERT INTO finding_corrections (\
                id, finding_id, correction_type, previous_status, new_status, \
                summary, details, source_evidence_url, reviewed_by, created_at\
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                DbValue::from(cor_id.as_str()),
                DbValue::from(finding_id),
                DbValue::from(cor_type),
                DbValue::from(prev_status.as_str()),
                DbValue::from(eff_status),
                DbValue::from(clean_summary.as_str()),
                DbValue::from(clean_details.as_str()),
                DbValue::from(safe_evidence_url.as_deref()),
                DbValue::from(params.reviewed_by.trim()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;

        let mark_published = matches!(
            eff_status,
            "verified" | "rti_filed" | "corrected" | "cleared" | "resolved_explained"
        ) || matches!(
            prev_status.as_str(),
            "verified" | "rti_filed" | "corrected" | "cleared" | "resolved_explained"
        );
        let new_title_val = clean_updated_title.unwrap_or_else(|| row.get_str("title"));
        let new_summary_val = clean_updated_summary.unwrap_or_else(|| row.get_str("summary"));
        let new_metrics_str = clean_updated_metrics
            .as_ref()
            .map(dumps_json)
            .unwrap_or_else(|| row.get_str("anomaly_metrics_json"));
        let new_exposure_val = clean_updated_exposure.unwrap_or_else(|| row.get_f64("monetary_exposure_inr"));

        tx.execute(
            "UPDATE findings SET status = ?, editorial_status = ?, quarantined = ?, \
             title = ?, summary = ?, anomaly_metrics_json = ?, monetary_exposure_inr = ?, \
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
                DbValue::from(mark_published),
                DbValue::from(eff_status),
                DbValue::from(now.as_str()),
                DbValue::from(finding_id),
            ],
        )
        .await?;

        // Clawback points & decrement author findings_verified on retraction or quarantine
        let mut clawed_points = 0i64;
        if matches!(eff_status, "retracted" | "retracted_false_positive" | "quarantined") {
            clawed_points =
                Self::clawback_retracted_finding_points(&mut tx, finding_id, &row, &now).await?;
            Self::cancel_remaining_peer_verify_tasks(&mut tx, finding_id, "", &now).await?;
            if matches!(prev_status.as_str(), "verified" | "rti_filed" | "corrected") {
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
            }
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
            "retracted" | "retracted_false_positive" | "under_review" | "under_editorial_review" | "disputed" | "peer_review"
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
        } else if eff_status == "corrected" || new_ed == "corrected" {
            if has_revised_content {
                // Regenerate persisted RTI draft from updated figures so citizens get accurate numbers.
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
                if let Ok(regen) = generate_rti_draft(
                    &updated_finding_val,
                    if default_auth.is_empty() { None } else { Some(default_auth.as_str()) },
                ) {
                    tx.execute(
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
                            DbValue::from(regen.central_portal_warning.as_deref().unwrap_or("")),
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
            } else {
                // Without updated finding figures, existing RTI draft carries stale figures — put on hold!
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
        } else if matches!(eff_status, "verified" | "rti_filed")
            && matches!(new_ed, "restored" | "none" | "editorially_verified")
        {
            // Lift editorial_hold when a finding is cleanly restored/verified.
            tx.execute(
                "UPDATE rti_drafts SET status = 'draft', editorial_notice = '', \
                 version = version + 1, updated_at = ? WHERE finding_id = ? AND status = 'editorial_hold'",
                &[DbValue::from(now.as_str()), DbValue::from(finding_id)],
            )
            .await?;
        }

        // Re-enqueue missing peer_verify tasks when reopening to peer_review
        if eff_status == "peer_review" && !is_quar {
            let open_pv = tx
                .query_opt(
                    "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? \
                     AND task_type = 'peer_verify' AND status IN ('queued', 'claimed')",
                    &[DbValue::from(finding_id)],
                )
                .await?
                .map(|r| r.get_i64("c"))
                .unwrap_or(0);
            let done_confirms = row.get_i64("confirm_count").max(0);
            let missing = (req_q - done_confirms - open_pv).max(0) as usize;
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

}
