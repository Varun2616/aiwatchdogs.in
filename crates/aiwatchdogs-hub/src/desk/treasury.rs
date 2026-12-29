use super::*;

impl DeskService {
    // -----------------------------------------------------------------------
    // Visitors, Views & Votes
    // -----------------------------------------------------------------------

    pub async fn get_visitor_count(&self) -> Result<i64, HubError> {
        let read = self.db.read().await;
        Ok(read
            .query_opt(
                "SELECT value FROM site_counters WHERE counter_key = 'visitors'",
                &[],
            )
            .await?
            .map(|r| r.get_i64("value"))
            .unwrap_or(0))
    }

    pub async fn record_visit(&self) -> Result<i64, HubError> {
        let now = utc_now_iso();
        let mut tx = self.db.tx_no_bump().await?;
        let row = tx
            .query_opt(
                "INSERT INTO site_counters (counter_key, value, updated_at) VALUES ('visitors', 1, ?) \
                 ON CONFLICT(counter_key) DO UPDATE SET value = site_counters.value + 1, updated_at = excluded.updated_at \
                 RETURNING value",
                &[DbValue::from(now.as_str())],
            )
            .await?;
        tx.commit().await?;
        Ok(row.map(|r| r.get_i64("value")).unwrap_or(1))
    }

    pub async fn record_finding_view(&self, finding_id: &str) -> Result<i64, HubError> {
        let mut tx = self.db.tx_no_bump().await?;
        let row = tx
            .query_opt(
                "UPDATE findings SET view_count = COALESCE(view_count, 0) + 1 \
                 WHERE id = ? AND COALESCE(quarantined, 0) = 0 AND status != 'quarantined' \
                   AND COALESCE(editorial_status, 'none') != 'quarantined' \
                   AND COALESCE(is_demo_sample, 0) = 0 \
                   AND EXISTS (SELECT 1 FROM missions m WHERE m.id = findings.mission_id AND m.status != 'archived') \
                 RETURNING view_count",
                &[DbValue::from(finding_id)],
            )
            .await?
            .ok_or_else(|| HubError::not_found(format!("Finding '{finding_id}' not found.")))?;
        tx.commit().await?;
        Ok(row.get_i64("view_count"))
    }

    pub async fn record_finding_vote(
        &self,
        finding_id: &str,
        voter_id: &str,
        vote: i64,
    ) -> Result<Value, HubError> {
        self.record_finding_vote_with_ip(finding_id, voter_id, None, vote)
            .await
    }

    /// Record a public vote on a finding. When `client_ip` is supplied (HTTP handler path, HC-09),
    /// deduplicates votes by hashed client IP so one network client cannot stuff multiple votes
    /// on the same finding simply by rotating client-generated `voter_id` strings.
    pub async fn record_finding_vote_with_ip(
        &self,
        finding_id: &str,
        voter_id: &str,
        client_ip: Option<&str>,
        vote: i64,
    ) -> Result<Value, HubError> {
        if !matches!(vote, -1..=1) {
            return Err(HubError::unprocessable("vote must be -1, 0, or 1."));
        }
        let effective_voter = match client_ip.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ip) => {
                let ip_hash = compute_client_ip_hash(ip).map_err(|e| {
                    if is_strict_production_env() {
                        HubError::service_unavailable(format!("Vote IP salt misconfigured: {e}"))
                    } else {
                        HubError::internal(format!("Voter IP hash error: {e}"))
                    }
                })?;
                if !ip_hash.is_empty() {
                    format!("ip:{ip_hash}")
                } else {
                    voter_id.to_string()
                }
            }
            None => voter_id.to_string(),
        };
        let voter_key = finding_voter_key(finding_id, &effective_voter).map_err(|e| {
            if is_strict_production_env() {
                HubError::service_unavailable(format!("Vote salt misconfigured: {e}"))
            } else {
                HubError::internal(format!("Voter key error: {e}"))
            }
        })?;
        let now = utc_now_iso();

        let mut tx = self.db.tx().await?;
        // D-65: Lock finding row on PostgreSQL before upserting and recomputing vote_score so
        // concurrent voters cannot suffer a lost-update race under READ COMMITTED!
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let exists = tx
            .query_opt(
                &format!(
                    "SELECT id FROM findings WHERE id = ? AND COALESCE(quarantined, 0) = 0 \
                     AND status != 'quarantined' \
                     AND COALESCE(editorial_status, 'none') != 'quarantined' \
                     AND COALESCE(is_demo_sample, 0) = 0 \
                     AND EXISTS (SELECT 1 FROM missions m WHERE m.id = findings.mission_id AND m.status != 'archived'){lock_clause}"
                ),
                &[DbValue::from(finding_id)],
            )
            .await?;
        if exists.is_none() {
            return Err(HubError::not_found(format!(
                "Finding '{finding_id}' not found."
            )));
        }

        if vote == 0 {
            tx.execute(
                "DELETE FROM finding_votes WHERE finding_id = ? AND voter_key = ?",
                &[DbValue::from(finding_id), DbValue::from(voter_key.as_str())],
            )
            .await?;
        } else {
            tx.execute(
                "INSERT INTO finding_votes (finding_id, voter_key, vote, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?) \
                 ON CONFLICT(finding_id, voter_key) DO UPDATE SET vote = excluded.vote, updated_at = excluded.updated_at",
                &[
                    DbValue::from(finding_id),
                    DbValue::from(voter_key.as_str()),
                    DbValue::Int(vote),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
        }

        let agg = tx
            .query_opt(
                "SELECT \
                 COALESCE(SUM(CASE WHEN vote = 1 THEN 1 ELSE 0 END), 0) AS up_c, \
                 COALESCE(SUM(CASE WHEN vote = -1 THEN 1 ELSE 0 END), 0) AS dn_c \
                 FROM finding_votes WHERE finding_id = ?",
                &[DbValue::from(finding_id)],
            )
            .await?;
        let up = agg.as_ref().map(|r| r.get_i64("up_c")).unwrap_or(0);
        let dn = agg.as_ref().map(|r| r.get_i64("dn_c")).unwrap_or(0);
        let score = up - dn;
        tx.execute(
            "UPDATE findings SET upvotes = ?, downvotes = ?, vote_score = ? WHERE id = ?",
            &[
                DbValue::Int(up),
                DbValue::Int(dn),
                DbValue::Int(score),
                DbValue::from(finding_id),
            ],
        )
        .await?;
        tx.commit().await?;

        Ok(json!({
            "finding_id": finding_id,
            "upvotes": up,
            "downvotes": dn,
            "vote_score": score,
            "your_vote": vote,
        }))
    }

    // -----------------------------------------------------------------------
    // Sponsors & Treasury Ledger (Pagination + Unbounded Streaming CSV)
    // -----------------------------------------------------------------------

    pub async fn list_sponsors(&self) -> Result<Value, HubError> {
        let read = self.db.read().await;
        // HD-11 + VB-M34: Use TRIM(COALESCE(reconciled_receipt_ref, '')) != '' consistently,
        // exclude cancelled/void/rejected pledges from all in-kind compute aggregates, do NOT
        // overstate unfulfilled in_kind_value_inr as fulfilled on dual cash+compute pledges
        // when only the cash receipt was reconciled, and order verified/reconciled sponsors
        // ahead of unverified public pledges before LIMIT 200.
        let agg = read
            .query_opt(
                "SELECT \
                 COUNT(*) AS total_sponsors, \
                 COALESCE(SUM(CASE WHEN pledge_status = 'pledged' THEN amount_inr ELSE 0.0 END), 0.0) AS total_pledged, \
                 COALESCE(SUM(CASE WHEN pledge_status = 'received' AND TRIM(COALESCE(reconciled_receipt_ref, '')) != '' THEN amount_inr ELSE 0.0 END), 0.0) AS received_cash, \
                 COALESCE(SUM(CASE WHEN COALESCE(pledge_status, '') NOT IN ('cancelled', 'void', 'rejected') \
                                    AND (pledge_status = 'in_kind_fulfilled' \
                                         OR (COALESCE(amount_inr, 0.0) <= 0.0 AND TRIM(COALESCE(reconciled_receipt_ref, '')) != '')) \
                                    AND (COALESCE(in_kind_value_inr, 0.0) > 0 OR pledge_status LIKE 'in_kind%') \
                              THEN CASE WHEN COALESCE(in_kind_value_inr, 0.0) > 0 THEN in_kind_value_inr ELSE amount_inr END ELSE 0.0 END), 0.0) AS in_kind_compute, \
                 COALESCE(SUM(CASE WHEN COALESCE(pledge_status, '') NOT IN ('cancelled', 'void', 'rejected') \
                                    AND NOT (pledge_status = 'in_kind_fulfilled' \
                                             OR (COALESCE(amount_inr, 0.0) <= 0.0 AND TRIM(COALESCE(reconciled_receipt_ref, '')) != '')) \
                                    AND (COALESCE(in_kind_value_inr, 0.0) > 0 OR pledge_status LIKE 'in_kind%') \
                              THEN CASE WHEN COALESCE(in_kind_value_inr, 0.0) > 0 THEN in_kind_value_inr ELSE amount_inr END ELSE 0.0 END), 0.0) AS unreviewed_in_kind \
                 FROM sponsors",
                &[],
            )
            .await?;
        let rows = read
            .query_all(
                "SELECT * FROM sponsors \
                 ORDER BY featured DESC, \
                          CASE WHEN TRIM(COALESCE(reconciled_receipt_ref, '')) != '' \
                                 OR pledge_status IN ('received', 'in_kind_fulfilled') \
                               THEN 1 ELSE 0 END DESC, \
                          amount_inr DESC, created_at DESC \
                 LIMIT 200",
                &[],
            )
            .await?;
        let sponsors: Vec<Value> = rows.iter().map(Self::serialize_sponsor_row).collect();
        let featured: Vec<Value> = sponsors
            .iter()
            .filter(|s| s["featured"] == json!(true))
            .cloned()
            .collect();
        let institutional: Vec<Value> = sponsors
            .iter()
            .filter(|s| {
                matches!(
                    s["tier"].as_str().unwrap_or(""),
                    "institutional_compute" | "founding_grant" | "patron"
                ) && s["reconciled"] == json!(true)
            })
            .cloned()
            .collect();
        let citizen_backers: Vec<Value> = sponsors
            .iter()
            .filter(|s| s["tier"].as_str() == Some("citizen_backer"))
            .cloned()
            .collect();

        let total_pledged = round2(
            agg.as_ref()
                .map(|r| r.get_f64("total_pledged"))
                .unwrap_or(0.0),
        );
        let received_cash = round2(
            agg.as_ref()
                .map(|r| r.get_f64("received_cash"))
                .unwrap_or(0.0),
        );
        let fulfilled_compute = round2(
            agg.as_ref()
                .map(|r| r.get_f64("in_kind_compute"))
                .unwrap_or(0.0),
        );
        let committed_compute = round2(
            agg.as_ref()
                .map(|r| r.get_f64("unreviewed_in_kind"))
                .unwrap_or(0.0),
        );

        let total_sponsors = agg
            .as_ref()
            .map(|r| r.get_i64("total_sponsors"))
            .unwrap_or(sponsors.len() as i64);
        let truncated = total_sponsors > sponsors.len() as i64;

        Ok(json!({
            "independence_pledge": INDEPENDENCE_PLEDGE,
            "total_pledged_inr": total_pledged,
            "received_cash_inr": received_cash,
            "in_kind_compute_inr": fulfilled_compute,
            "fulfilled_compute_inr": fulfilled_compute,
            "committed_compute_inr": committed_compute,
            "unreviewed_in_kind_pledged_inr": committed_compute,
            "total_inr": received_cash,
            "total": total_sponsors,
            "truncated": truncated,
            "sponsors": sponsors,
            "featured": featured,
            "institutional": institutional,
            "citizen_backers": citizen_backers,
        }))
    }

    pub async fn create_sponsor_pledge(&self, payload: &Value) -> Result<Value, HubError> {
        let raw_name = payload
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let name = scrub_pii(&raw_name.chars().take(120).collect::<String>());
        if name.is_empty() {
            return Err(HubError::unprocessable("Sponsor name is required."));
        }
        // VB-M34: Reject invalid/negative/non-finite/oversized amounts with HTTP 422 and round to
        // exact paise via `round2` before insert so stored values match displayed totals.
        let parse_pledge_amount = |field: &str| -> Result<f64, HubError> {
            match payload.get(field) {
                None | Some(Value::Null) => Ok(0.0),
                Some(v) => {
                    let Some(f) = v.as_f64() else {
                        return Err(HubError::unprocessable(format!(
                            "{field} must be a finite non-negative number."
                        )));
                    };
                    if !f.is_finite() || f < 0.0 || f > MAX_PLEDGE_INR {
                        return Err(HubError::unprocessable(format!(
                            "{field} must be a finite number between 0 and {MAX_PLEDGE_INR}."
                        )));
                    }
                    Ok(round2(f))
                }
            }
        };
        let amount_inr = parse_pledge_amount("amount_inr")?;
        let in_kind_val = parse_pledge_amount("in_kind_value_inr")?;
        let credits_desc = scrub_pii(
            &payload
                .get("compute_credits_desc")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .chars()
                .take(240)
                .collect::<String>(),
        );
        if amount_inr == 0.0 && credits_desc.is_empty() && in_kind_val == 0.0 {
            return Err(HubError::unprocessable(
                "Provide either amount_inr > 0 or compute_credits_desc.",
            ));
        }

        let handle_or_org = scrub_pii(
            &payload
                .get("handle_or_org")
                .or_else(|| payload.get("handle"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .chars()
                .take(120)
                .collect::<String>(),
        );
        let message = scrub_pii(
            &payload
                .get("message")
                .or_else(|| payload.get("note"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .chars()
                .take(500)
                .collect::<String>(),
        );
        for (lbl, val) in [
            ("name", name.as_str()),
            ("handle_or_org", handle_or_org.as_str()),
            ("compute_credits_desc", credits_desc.as_str()),
            ("message", message.as_str()),
        ] {
            let bad = scan_forbidden_terms(val);
            if !bad.is_empty() {
                return Err(HubError::unprocessable(format!(
                    "Sponsor {lbl} contains prohibited term(s): {}.",
                    bad.join(", ")
                )));
            }
        }
        let url_opt = match payload.get("url").and_then(Value::as_str).map(str::trim) {
            Some(u) if !u.is_empty() => Some(
                validate_safe_http_url_opts(u, false, false, 2048)
                    .map_err(|e| HubError::unprocessable(format!("Invalid url: {e}")))?,
            ),
            _ => None,
        };

        let sid = format!("spn-{}", rand_hex(6));
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let today = ist_today_iso(now_dt);
        let pledge_ref = format!("PLEDGE-{}", rand_hex(4).to_ascii_uppercase());
        let has_cash = amount_inr > 0.0;
        let has_compute = in_kind_val > 0.0 || !credits_desc.is_empty();
        let sponsor_status = if !has_cash && has_compute {
            "in_kind_committed"
        } else {
            "pledged"
        };

        let mut envelopes = Vec::new();
        let mut tx = self.db.tx().await?;
        tx.execute(
            "INSERT INTO sponsors (\
                id, name, handle_or_org, tier, amount_inr, in_kind_value_inr, \
                compute_credits_desc, pledge_status, reconciled_receipt_ref, \
                url, message, featured, is_demo_entry, created_at\
             ) VALUES (?, ?, ?, 'citizen_backer', ?, ?, ?, ?, NULL, ?, ?, 0, 0, ?)",
            &[
                DbValue::from(sid.as_str()),
                DbValue::from(name.as_str()),
                DbValue::from(if handle_or_org.is_empty() {
                    None
                } else {
                    Some(handle_or_org.as_str())
                }),
                DbValue::Float(amount_inr),
                DbValue::Float(in_kind_val),
                DbValue::from(credits_desc.as_str()),
                DbValue::from(sponsor_status),
                DbValue::from(url_opt.as_deref()),
                DbValue::from(message.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;

        let desc = if message.is_empty() {
            "Self-declared open-source pledge (citizen_backer; awaiting receipt reconciliation)"
                .to_string()
        } else {
            message.clone()
        };

        // D-87: Record BOTH cash and compute rows in treasury_ledger when a sponsor pledges both!
        let mut inserted_lids: Vec<String> = Vec::new();
        if has_cash {
            let cash_lid = format!("led-{}", rand_hex(6));
            tx.execute(
                "INSERT INTO treasury_ledger (\
                    id, entry_date, entry_type, direction, settlement_status, category, \
                    counterparty, description, amount_inr, compute_credit_units, receipt_ref, \
                    reconciled_receipt_ref, reconciled_at, sponsor_id, is_demo_entry, created_at\
                 ) VALUES (?, ?, 'pledge_inr', 'inflow', 'pledged', 'Sponsor Pledge (Unreconciled)', \
                           ?, ?, ?, '', ?, NULL, NULL, ?, 0, ?)",
                &[
                    DbValue::from(cash_lid.as_str()),
                    DbValue::from(today.as_str()),
                    DbValue::from(name.as_str()),
                    DbValue::from(desc.as_str()),
                    DbValue::Float(amount_inr),
                    DbValue::from(pledge_ref.as_str()),
                    DbValue::from(sid.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
            inserted_lids.push(cash_lid);
        }
        if has_compute {
            let comp_lid = format!("led-{}", rand_hex(6));
            let comp_ref = if has_cash {
                format!("{pledge_ref}-COMPUTE")
            } else {
                pledge_ref.clone()
            };
            tx.execute(
                "INSERT INTO treasury_ledger (\
                    id, entry_date, entry_type, direction, settlement_status, category, \
                    counterparty, description, amount_inr, compute_credit_units, receipt_ref, \
                    reconciled_receipt_ref, reconciled_at, sponsor_id, is_demo_entry, created_at\
                 ) VALUES (?, ?, 'compute_grant', 'inflow', 'in_kind_committed', 'In-Kind Compute Pledge', \
                           ?, ?, ?, ?, ?, NULL, NULL, ?, 0, ?)",
                &[
                    DbValue::from(comp_lid.as_str()),
                    DbValue::from(today.as_str()),
                    DbValue::from(name.as_str()),
                    DbValue::from(desc.as_str()),
                    DbValue::Float(in_kind_val),
                    DbValue::from(credits_desc.as_str()),
                    DbValue::from(comp_ref.as_str()),
                    DbValue::from(sid.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
            inserted_lids.push(comp_lid);
        }

        let sp_row = tx
            .query_opt(
                "SELECT * FROM sponsors WHERE id = ?",
                &[DbValue::from(sid.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::internal("Failed to read inserted sponsor"))?;
        let mut ledger_entries = Vec::with_capacity(inserted_lids.len());
        for lid in &inserted_lids {
            let led_row = tx
                .query_opt(
                    "SELECT * FROM treasury_ledger WHERE id = ?",
                    &[DbValue::from(lid.as_str())],
                )
                .await?
                .ok_or_else(|| HubError::internal("Failed to read inserted ledger entry"))?;
            ledger_entries.push(Self::serialize_ledger_row(&led_row));
        }
        let sponsor = Self::serialize_sponsor_row(&sp_row);
        let ledger_entry = ledger_entries.first().cloned().unwrap_or(Value::Null);

        let mut ev_map = Map::new();
        ev_map.insert("sponsor_id".into(), json!(sid));
        ev_map.insert("name".into(), json!(name));
        // VB-H22: Propagate in-tx persist_event errors instead of swallowing them before PG commit.
        let env = self
            .broker
            .persist_event(&mut tx, "sponsor_added", ev_map, Some(&now), None)
            .await?;
        envelopes.push(env);
        tx.commit().await?;
        for env in envelopes {
            self.broker.publish_envelope(env);
        }

        Ok(json!({
            "sponsor": sponsor,
            "ledger_entry": ledger_entry,
            "ledger_entries": ledger_entries,
        }))
    }

    pub async fn get_ledger(&self, limit: usize, offset: usize) -> Result<Value, HubError> {
        let eff_limit = limit.clamp(1, 2000) as i64;
        let eff_offset = offset.min(1_000_000) as i64;
        let read = self.db.read().await;
        // HD-11 + VW-07(3) + VB-M34: Trim receipt refs consistently, require `direction = 'inflow'`
        // and exclude cancelled/void/rejected statuses on all inflow compute aggregates, exclude
        // unsettled/cancelled outflows from settled balance, and align headline `in_kind_compute_inr`.
        let agg = read
            .query_opt(
                "SELECT \
                 COUNT(*) AS entry_count, \
                 COALESCE(SUM(CASE WHEN direction = 'inflow' AND settlement_status = 'pledged' AND entry_type != 'compute_grant' THEN amount_inr ELSE 0.0 END), 0.0) AS pledged_inr, \
                 COALESCE(SUM(CASE WHEN direction = 'inflow' AND settlement_status = 'received' AND entry_type != 'compute_grant' AND TRIM(COALESCE(reconciled_receipt_ref, '')) != '' THEN amount_inr ELSE 0.0 END), 0.0) AS received_cash_inr, \
                 COALESCE(SUM(CASE WHEN direction = 'inflow' \
                                    AND COALESCE(settlement_status, '') NOT IN ('cancelled', 'void', 'rejected') \
                                    AND (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled')) \
                                    AND (settlement_status = 'in_kind_fulfilled' OR TRIM(COALESCE(reconciled_receipt_ref, '')) != '') \
                              THEN amount_inr ELSE 0.0 END), 0.0) AS fulfilled_compute_inr, \
                 COALESCE(SUM(CASE WHEN direction = 'inflow' \
                                    AND COALESCE(settlement_status, '') NOT IN ('cancelled', 'void', 'rejected') \
                                    AND (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled')) \
                                    AND (settlement_status = 'in_kind_fulfilled' OR TRIM(COALESCE(reconciled_receipt_ref, '')) != '') \
                              THEN 1 ELSE 0 END), 0) AS fulfilled_compute_entries, \
                 COALESCE(SUM(CASE WHEN direction = 'inflow' \
                                    AND COALESCE(settlement_status, '') NOT IN ('cancelled', 'void', 'rejected') \
                                    AND (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled')) \
                                    AND settlement_status != 'in_kind_fulfilled' \
                                    AND TRIM(COALESCE(reconciled_receipt_ref, '')) = '' \
                              THEN amount_inr ELSE 0.0 END), 0.0) AS committed_compute_inr, \
                 COALESCE(SUM(CASE WHEN direction = 'inflow' \
                                    AND COALESCE(settlement_status, '') NOT IN ('cancelled', 'void', 'rejected') \
                                    AND (entry_type = 'compute_grant' OR settlement_status IN ('in_kind_committed', 'in_kind_fulfilled')) \
                                    AND settlement_status != 'in_kind_fulfilled' \
                                    AND TRIM(COALESCE(reconciled_receipt_ref, '')) = '' \
                              THEN 1 ELSE 0 END), 0) AS committed_compute_entries, \
                 COALESCE(SUM(CASE WHEN direction = 'outflow' AND COALESCE(settlement_status, '') NOT IN ('pledged', 'pending', 'cancelled', 'void', 'rejected') THEN amount_inr ELSE 0.0 END), 0.0) AS total_outflow_inr \
                 FROM treasury_ledger",
                &[],
            )
            .await?;

        let total = agg.as_ref().map(|r| r.get_i64("entry_count")).unwrap_or(0);
        let pledged_inr = round2(
            agg.as_ref()
                .map(|r| r.get_f64("pledged_inr"))
                .unwrap_or(0.0),
        );
        let received_cash_inr = round2(
            agg.as_ref()
                .map(|r| r.get_f64("received_cash_inr"))
                .unwrap_or(0.0),
        );
        let fulfilled_compute_inr = round2(
            agg.as_ref()
                .map(|r| r.get_f64("fulfilled_compute_inr"))
                .unwrap_or(0.0),
        );
        let committed_compute_inr = round2(
            agg.as_ref()
                .map(|r| r.get_f64("committed_compute_inr"))
                .unwrap_or(0.0),
        );
        let total_in_kind_compute_inr = round2(fulfilled_compute_inr + committed_compute_inr);
        let in_kind_compute_inr = fulfilled_compute_inr;
        let fulfilled_entries = agg
            .as_ref()
            .map(|r| r.get_i64("fulfilled_compute_entries"))
            .unwrap_or(0);
        let committed_entries = agg
            .as_ref()
            .map(|r| r.get_i64("committed_compute_entries"))
            .unwrap_or(0);
        let in_kind_entries = fulfilled_entries + committed_entries;
        let total_outflow_inr = round2(
            agg.as_ref()
                .map(|r| r.get_f64("total_outflow_inr"))
                .unwrap_or(0.0),
        );
        let net_cash = round2(received_cash_inr - total_outflow_inr);

        let rows = read
            .query_all(
                "SELECT * FROM treasury_ledger ORDER BY entry_date DESC, created_at DESC, id DESC LIMIT ? OFFSET ?",
                &[DbValue::Int(eff_limit), DbValue::Int(eff_offset)],
            )
            .await?;
        let entries: Vec<Value> = rows.iter().map(Self::serialize_ledger_row).collect();
        let has_more = (eff_offset + entries.len() as i64) < total;

        Ok(json!({
            "independence_pledge": INDEPENDENCE_PLEDGE,
            "summary": {
                "pledged_inr": pledged_inr,
                "total_pledged_inr": pledged_inr,
                "received_cash_inr": received_cash_inr,
                "in_kind_compute_inr": in_kind_compute_inr,
                "total_in_kind_compute_inr": total_in_kind_compute_inr,
                "in_kind_compute_entries": in_kind_entries,
                "fulfilled_compute_inr": fulfilled_compute_inr,
                "committed_compute_inr": committed_compute_inr,
                "fulfilled_compute_entries": fulfilled_entries,
                "committed_compute_entries": committed_entries,
                "fulfilled_compute_units": fulfilled_entries,
                "committed_compute_units": committed_entries,
                "unreviewed_in_kind_pledged_inr": committed_compute_inr,
                "total_inflow_inr": received_cash_inr,
                "total_outflow_inr": total_outflow_inr,
                "net_cash_balance_inr": net_cash,
                "net_balance_inr": net_cash,
                "balance_inr": net_cash,
                "compute_grants_inr": in_kind_compute_inr,
                "entry_count": total,
            },
            "entries": entries,
            "total": total,
            "limit": eff_limit,
            "offset": eff_offset,
            "has_more": has_more,
        }))
    }

    /// Stream ALL `treasury_ledger` rows as CSV chunks with `sanitize_csv_cell`, composite tuple
    /// keyset pagination (`idx_ledger_keyset`), bounded concurrency semaphore, and per-chunk
    /// slow-consumer idle + total stream deadlines (VB-H23, HUB-09).
    pub fn stream_ledger_csv(
        &self,
        chunk_size: usize,
    ) -> impl tokio_stream::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static
    {
        const STREAM_IDLE_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
        const STREAM_MAX_DURATION: std::time::Duration = std::time::Duration::from_secs(120);
        const SEMAPHORE_ACQUIRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
        self.stream_ledger_csv_with_timeouts(
            chunk_size,
            STREAM_IDLE_SEND_TIMEOUT,
            STREAM_MAX_DURATION,
            SEMAPHORE_ACQUIRE_TIMEOUT,
        )
    }

    fn stream_ledger_csv_with_timeouts(
        &self,
        chunk_size: usize,
        idle_send_timeout: std::time::Duration,
        max_duration: std::time::Duration,
        semaphore_timeout: std::time::Duration,
    ) -> FallibleChunkStream {
        let db = self.db.clone();
        let sem = self.ledger_csv_semaphore.clone();
        let eff_chunk = chunk_size.clamp(1, 2000) as i64;
        let (tx, rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(16);
        let terminal_error: Arc<parking_lot::Mutex<Option<std::io::Error>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let producer_error = terminal_error.clone();

        tokio::spawn(async move {
            // Declare `tx` before `err_guard` so reverse-order drop guarantees `err_guard`
            // writes `terminal_error` BEFORE `tx` drops and signals EOF to the consumer (HUB-09).
            let tx = tx;
            let mut err_guard = StreamErrorGuard::new(producer_error);

            let _permit = match tokio::time::timeout(semaphore_timeout, sem.acquire_owned()).await {
                Ok(Ok(permit)) => permit,
                _ => {
                    err_guard.fail(std::io::Error::other(
                        "Too many concurrent treasury ledger CSV exports; please retry shortly.",
                    ));
                    return;
                }
            };
            let stream_deadline = tokio::time::Instant::now() + max_duration;

            enum SendChunkOutcome {
                Sent,
                ReceiverDropped,
                IdleTimedOut,
                DeadlineExceeded,
            }

            async fn send_chunk_bounded(
                tx: &tokio::sync::mpsc::Sender<bytes::Bytes>,
                chunk: bytes::Bytes,
                stream_deadline: tokio::time::Instant,
                idle_send_timeout: std::time::Duration,
            ) -> SendChunkOutcome {
                let now = tokio::time::Instant::now();
                let Some(remaining) = stream_deadline.checked_duration_since(now) else {
                    return SendChunkOutcome::DeadlineExceeded;
                };
                let hit_deadline = remaining <= idle_send_timeout;
                let wait = remaining.min(idle_send_timeout);
                match tokio::time::timeout(wait, tx.send(chunk)).await {
                    Ok(Ok(())) => SendChunkOutcome::Sent,
                    Ok(Err(_)) => SendChunkOutcome::ReceiverDropped,
                    Err(_) => {
                        if hit_deadline {
                            SendChunkOutcome::DeadlineExceeded
                        } else {
                            SendChunkOutcome::IdleTimedOut
                        }
                    }
                }
            }

            let headers = [
                "id",
                "entry_date",
                "entry_type",
                "direction",
                "settlement_status",
                "category",
                "counterparty",
                "description",
                "amount_inr",
                "signed_amount_inr",
                "compute_credit_units",
                "receipt_ref",
                "reconciled_receipt_ref",
                "reconciled_at",
                "is_demo_entry",
            ];
            let mut wtr = csv::Writer::from_writer(Vec::new());
            if let Err(e) = wtr.write_record(headers) {
                err_guard.fail(std::io::Error::other(format!(
                    "treasury ledger CSV header serialization failed: {e}"
                )));
                return;
            }
            let header_buf = match wtr.into_inner() {
                Ok(buf) => buf,
                Err(e) => {
                    err_guard.fail(std::io::Error::other(format!(
                        "treasury ledger CSV header flush failed: {e}"
                    )));
                    return;
                }
            };
            match send_chunk_bounded(
                &tx,
                bytes::Bytes::from(header_buf),
                stream_deadline,
                idle_send_timeout,
            )
            .await
            {
                SendChunkOutcome::Sent => {}
                SendChunkOutcome::ReceiverDropped => {
                    err_guard.finish();
                    return;
                }
                SendChunkOutcome::IdleTimedOut => {
                    err_guard.fail(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "treasury ledger CSV export timed out waiting for consumer",
                    ));
                    return;
                }
                SendChunkOutcome::DeadlineExceeded => {
                    err_guard.fail(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "treasury ledger CSV export exceeded maximum stream duration",
                    ));
                    return;
                }
            }

            let mut cursor: Option<(String, String, String)> = None;
            loop {
                if tokio::time::Instant::now() >= stream_deadline {
                    err_guard.fail(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "treasury ledger CSV export exceeded maximum stream duration",
                    ));
                    return;
                }
                let rows_res = {
                    let read = db.read().await;
                    if let Some((ref ld, ref lc, ref lid)) = cursor {
                        // VB-H23: Composite tuple keyset predicate uses `idx_ledger_keyset`
                        // `(entry_date DESC, created_at DESC, id DESC)` cleanly in O(N) on SQLite & PG.
                        read.query_all(
                            "SELECT * FROM treasury_ledger \
                             WHERE (entry_date, created_at, id) < (?, ?, ?) \
                             ORDER BY entry_date DESC, created_at DESC, id DESC LIMIT ?",
                            &[
                                DbValue::from(ld.as_str()),
                                DbValue::from(lc.as_str()),
                                DbValue::from(lid.as_str()),
                                DbValue::Int(eff_chunk),
                            ],
                        )
                        .await
                    } else {
                        read.query_all(
                            "SELECT * FROM treasury_ledger ORDER BY entry_date DESC, created_at DESC, id DESC LIMIT ?",
                            &[DbValue::Int(eff_chunk)],
                        )
                        .await
                    }
                };
                let rows = match rows_res {
                    Ok(r) => r,
                    Err(e) => {
                        err_guard.fail(std::io::Error::other(format!(
                            "treasury ledger CSV query failed: {e}"
                        )));
                        return;
                    }
                };
                if rows.is_empty() {
                    break;
                }
                let count = rows.len();
                let mut wtr = csv::Writer::from_writer(Vec::new());
                let mut next_cursor = None;
                for r in &rows {
                    let entry = Self::serialize_ledger_row(r);
                    let record: Vec<String> = headers
                        .iter()
                        .map(|h| {
                            let val_str = match entry.get(*h) {
                                Some(Value::String(s)) => s.clone(),
                                Some(Value::Null) | None => String::new(),
                                Some(other) => other.to_string(),
                            };
                            sanitize_csv_cell(&val_str)
                        })
                        .collect();
                    if let Err(e) = wtr.write_record(&record) {
                        err_guard.fail(std::io::Error::other(format!(
                            "treasury ledger CSV serialization failed: {e}"
                        )));
                        return;
                    }
                    next_cursor = Some((
                        r.get_str("entry_date"),
                        r.get_str("created_at"),
                        r.get_str("id"),
                    ));
                }
                match wtr.into_inner() {
                    Ok(buf) => {
                        match send_chunk_bounded(
                            &tx,
                            bytes::Bytes::from(buf),
                            stream_deadline,
                            idle_send_timeout,
                        )
                        .await
                        {
                            SendChunkOutcome::Sent => {}
                            SendChunkOutcome::ReceiverDropped => {
                                err_guard.finish();
                                return;
                            }
                            SendChunkOutcome::IdleTimedOut => {
                                err_guard.fail(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "treasury ledger CSV export timed out waiting for consumer",
                                ));
                                return;
                            }
                            SendChunkOutcome::DeadlineExceeded => {
                                err_guard.fail(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "treasury ledger CSV export exceeded maximum stream duration",
                                ));
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        err_guard.fail(std::io::Error::other(format!(
                            "treasury ledger CSV flush failed: {e}"
                        )));
                        return;
                    }
                }
                if (count as i64) < eff_chunk {
                    break;
                }
                cursor = next_cursor;
            }
            err_guard.finish();
        });

        FallibleChunkStream { rx, terminal_error }
    }
}

struct StreamErrorGuard {
    slot: Arc<parking_lot::Mutex<Option<std::io::Error>>>,
    completed: bool,
}

impl StreamErrorGuard {
    fn new(slot: Arc<parking_lot::Mutex<Option<std::io::Error>>>) -> Self {
        Self {
            slot,
            completed: false,
        }
    }

    fn fail(&mut self, err: std::io::Error) {
        let mut guard = self.slot.lock();
        if guard.is_none() {
            *guard = Some(err);
        }
        self.completed = true;
    }

    fn finish(&mut self) {
        self.completed = true;
    }
}

impl Drop for StreamErrorGuard {
    fn drop(&mut self) {
        if !self.completed {
            let mut guard = self.slot.lock();
            if guard.is_none() {
                *guard = Some(std::io::Error::other(
                    "treasury ledger CSV export terminated unexpectedly",
                ));
            }
        }
    }
}

struct FallibleChunkStream {
    rx: tokio::sync::mpsc::Receiver<bytes::Bytes>,
    terminal_error: Arc<parking_lot::Mutex<Option<std::io::Error>>>,
}

impl tokio_stream::Stream for FallibleChunkStream {
    type Item = Result<bytes::Bytes, std::io::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(chunk)) => std::task::Poll::Ready(Some(Ok(chunk))),
            std::task::Poll::Ready(None) => {
                if let Some(err) = self.terminal_error.lock().take() {
                    std::task::Poll::Ready(Some(Err(err)))
                } else {
                    std::task::Poll::Ready(None)
                }
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_stream::StreamExt;

    #[tokio::test]
    async fn hub09_stream_ledger_csv_surfaces_timeout_when_channel_is_full() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let db = Database::open(Some(&tmp.path().join("hub09.db")), None, false, false)
            .await
            .expect("db");
        let desk = DeskService::new(
            db.clone(),
            SSEBroker::new(db.clone()),
            tmp.path().to_path_buf(),
        );

        // Insert 25 rows with chunk_size = 1 so the 16-item mpsc buffer fills completely
        // while the slow consumer pauses before polling.
        let mut tx = db.tx().await.expect("tx");
        for i in 0..25 {
            tx.execute(
                "INSERT INTO treasury_ledger \
                 (id, entry_date, entry_type, direction, settlement_status, category, counterparty, \
                  description, amount_inr, compute_credit_units, receipt_ref, is_demo_entry, created_at) \
                 VALUES (?, '2026-12-01', 'pledge_inr', 'inflow', 'received', 'Grant', 'Donor', 'Desc', 100.0, '', '', 0, ?)",
                &[
                    DbValue::from(format!("led-hub09-{i:03}")),
                    DbValue::from(format!("2026-12-01T00:00:{i:02}Z")),
                ],
            )
            .await
            .expect("insert ledger");
        }
        tx.commit().await.expect("commit");

        let mut stream = desk.stream_ledger_csv_with_timeouts(
            1,
            std::time::Duration::from_millis(30),
            std::time::Duration::from_millis(200),
            std::time::Duration::from_secs(2),
        );

        // Stall longer than idle_send_timeout so the producer fills the 16-slot channel and times out.
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;

        let mut saw_chunks = 0usize;
        let mut terminal_err: Option<std::io::Error> = None;
        while let Some(item) = stream.next().await {
            match item {
                Ok(_) => saw_chunks += 1,
                Err(e) => {
                    terminal_err = Some(e);
                    break;
                }
            }
        }
        assert!(
            saw_chunks > 0,
            "expected buffered chunks before terminal error"
        );
        let err = terminal_err
            .expect("HUB-09: full-channel timeout MUST emit terminal Err instead of silent EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn hub09_stream_ledger_csv_surfaces_deadline_exceeded_even_when_channel_is_full() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let db = Database::open(Some(&tmp.path().join("hub09_dl.db")), None, false, false)
            .await
            .expect("db");
        let desk = DeskService::new(
            db.clone(),
            SSEBroker::new(db.clone()),
            tmp.path().to_path_buf(),
        );

        let mut tx = db.tx().await.expect("tx");
        for i in 0..25 {
            tx.execute(
                "INSERT INTO treasury_ledger \
                 (id, entry_date, entry_type, direction, settlement_status, category, counterparty, \
                  description, amount_inr, compute_credit_units, receipt_ref, is_demo_entry, created_at) \
                 VALUES (?, '2026-12-01', 'pledge_inr', 'inflow', 'received', 'Grant', 'Donor', 'Desc', 100.0, '', '', 0, ?)",
                &[
                    DbValue::from(format!("led-hub09-dl-{i:03}")),
                    DbValue::from(format!("2026-12-01T00:00:{i:02}Z")),
                ],
            )
            .await
            .expect("insert ledger");
        }
        tx.commit().await.expect("commit");

        let mut stream = desk.stream_ledger_csv_with_timeouts(
            1,
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(40),
            std::time::Duration::from_secs(2),
        );

        tokio::time::sleep(std::time::Duration::from_millis(120)).await;

        let mut terminal_err: Option<std::io::Error> = None;
        while let Some(item) = stream.next().await {
            if let Err(e) = item {
                terminal_err = Some(e);
                break;
            }
        }
        let err = terminal_err
            .expect("HUB-09: full-channel deadline MUST emit terminal Err instead of silent EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }
}
