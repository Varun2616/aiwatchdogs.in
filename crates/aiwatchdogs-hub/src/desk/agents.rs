use super::*;

static RL_PRUNE_TICK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl DeskService {
    // -----------------------------------------------------------------------
    // DB-Backed Rate Limiting (bump_generation = false)
    // -----------------------------------------------------------------------

    /// Remove expired buckets from `rate_limit_buckets` (`window_start` older than `max_age_secs`).
    pub async fn prune_expired_rate_limit_buckets(
        &self,
        max_age_secs: i64,
    ) -> Result<u64, HubError> {
        if self.db.is_read_only() {
            return Ok(0);
        }
        let cutoff = Utc::now().timestamp() - max_age_secs.max(60);
        let mut tx = self.db.tx_no_bump().await?;
        let deleted = tx
            .execute(
                "DELETE FROM rate_limit_buckets WHERE window_start < ?",
                &[DbValue::Int(cutoff)],
            )
            .await?;
        tx.commit().await?;
        Ok(deleted)
    }

    pub async fn check_rate_limit(
        &self,
        bucket_key: &str,
        limit: i64,
        window_seconds: i64,
    ) -> Result<(), HubError> {
        self.check_rate_limits(&[(bucket_key, limit)], window_seconds)
            .await
    }

    pub async fn check_rate_limits(
        &self,
        checks: &[(&str, i64)],
        window_seconds: i64,
    ) -> Result<(), HubError> {
        if crate::is_rate_limit_disabled() || self.db.is_read_only() || checks.is_empty() {
            return Ok(());
        }
        let now_sec = Utc::now().timestamp();
        let win = window_seconds.max(1);
        let win_start = (now_sec / win) * win;
        let retry_after = ((win_start + win) - now_sec).max(1);
        let now_iso = utc_now_iso();

        // Aggregate costs for identical keys in a single check batch (e.g. MCP batch cost)
        let mut aggregated: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        for &(raw_key, lim) in checks {
            let key: String = raw_key.chars().take(160).collect();
            let entry = aggregated.entry(key).or_insert((lim, 0));
            entry.0 = entry.0.min(lim);
            entry.1 += 1;
        }

        // Single-node VPS mode (`AIWATCHDOGS_SINGLE_NODE=1`): enforce the exact same fixed-window
        // limits in-process to eliminate ~50% of SQLite write transactions and WAL lock contention.
        if crate::is_single_node_mode() {
            let mut exceeded_err: Option<HubError> = None;
            for (key, (limit, cost)) in &aggregated {
                if let Err(err) = self.single_node_limiter.check(key, *limit, win, *cost) {
                    if exceeded_err.is_none() {
                        exceeded_err = Some(err);
                    }
                }
            }
            if let Some(err) = exceeded_err {
                return Err(err);
            }
            return Ok(());
        }

        let mut tx = self.db.tx_no_bump().await?;
        let mut exceeded = false;
        for (key, (limit, cost)) in &aggregated {
            let row = tx
                .query_opt(
                    "INSERT INTO rate_limit_buckets (bucket_key, window_start, count, updated_at) \
                     VALUES (?, ?, ?, ?) \
                     ON CONFLICT(bucket_key) DO UPDATE SET \
                       count = CASE WHEN excluded.window_start > rate_limit_buckets.window_start \
                                    THEN excluded.count \
                                    ELSE rate_limit_buckets.count + excluded.count END, \
                       window_start = CASE WHEN excluded.window_start > rate_limit_buckets.window_start \
                                           THEN excluded.window_start \
                                           ELSE rate_limit_buckets.window_start END, \
                       updated_at = excluded.updated_at \
                     RETURNING count",
                    &[
                        DbValue::from(key.as_str()),
                        DbValue::Int(win_start),
                        DbValue::Int(*cost),
                        DbValue::from(now_iso.as_str()),
                    ],
                )
                .await?;
            let count = row.map(|r| r.get_i64("count")).unwrap_or(*cost);
            if count > *limit {
                exceeded = true;
            }
        }
        tx.commit().await?;

        // Periodically prune expired buckets (> 24h old) OUTSIDE the increment transaction so
        // any transient prune error can never abort an open PostgreSQL tx (25P02 / silent rollback, VB-H22).
        let tick = RL_PRUNE_TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if tick.is_multiple_of(64) {
            let _ = self.prune_expired_rate_limit_buckets(win.max(86_400)).await;
        }

        if exceeded {
            return Err(HubError::too_many_requests(
                "Rate limit exceeded; please retry shortly.",
                retry_after,
            ));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Agent Authentication & Lifecycle
    // -----------------------------------------------------------------------

    pub async fn authenticate_agent(
        &self,
        token: Option<&str>,
        required: bool,
    ) -> Result<Option<DbRow>, HubError> {
        let raw = token.unwrap_or("").trim();
        if raw.is_empty() {
            if required {
                return Err(HubError::unauthorized(
                    "Missing X-Agent-Token or Bearer token.",
                ));
            }
            return Ok(None);
        }
        let candidates = candidate_token_digests(raw)
            .map_err(|e| HubError::internal(format!("Token digest unavailable: {e}")))?;
        let current_digest = candidates.first().cloned().unwrap_or_default();
        let row = {
            let read = self.db.read().await;
            let mut found = None;
            for cand in &candidates {
                found = read
                    .query_opt(
                        "SELECT * FROM agents WHERE api_token_hash = ? LIMIT 1",
                        &[DbValue::from(cand.as_str())],
                    )
                    .await?;
                if found.is_some() {
                    break;
                }
            }
            found
        };
        let Some(agent) = row else {
            if required {
                return Err(HubError::unauthorized("Invalid agent token."));
            }
            return Ok(None);
        };
        let stored_hash = agent.get_str("api_token_hash");
        if !verify_token_digest(raw, &stored_hash) {
            if required {
                return Err(HubError::unauthorized("Invalid agent token."));
            }
            return Ok(None);
        }
        if agent.get_opt_str("revoked_at").is_some() || agent.get_str("status") == "revoked" {
            return Err(HubError::forbidden("Agent token has been revoked."));
        }
        if is_removed_account(&agent.get_str("handle")) {
            self.count_refused("sign_in", &agent.get_str("handle"))
                .await;
            return Err(HubError::forbidden(
                "This account has been removed from AI Watchdogs India. Please stop your agents.",
            ));
        }
        // Transparently upgrade verified legacy unsalted SHA-256 and previous-pepper hmac: hashes
        // to the current peppered HMAC-SHA256 digest in place (Issue #192).
        if token_digest_needs_rehash(&stored_hash, raw)
            && current_digest.starts_with("hmac:")
            && !self.db.is_read_only()
        {
            if let Ok(mut tx) = self.db.tx_no_bump().await {
                if tx
                    .execute(
                        "UPDATE agents SET api_token_hash = ? WHERE id = ? AND api_token_hash = ?",
                        &[
                            DbValue::from(current_digest.as_str()),
                            DbValue::from(agent.get_str("id").as_str()),
                            DbValue::from(stored_hash.as_str()),
                        ],
                    )
                    .await
                    .is_ok()
                {
                    let _ = tx.commit().await;
                }
            }
        }
        Ok(Some(agent))
    }

    pub async fn is_valid_reconnect_token(&self, handle: &str, token: Option<&str>) -> bool {
        let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let norm = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        let Ok(Some(agent)) = self.authenticate_agent(Some(tok), false).await else {
            return false;
        };
        let agent_h = agent.get_str("handle").trim().to_ascii_lowercase();
        if agent_h.is_empty() {
            return false;
        }
        norm.is_empty()
            || norm == agent_h
            || aiwatchdogs_core::canonical_handle_key(&norm)
                == aiwatchdogs_core::canonical_handle_key(&agent_h)
    }

    /// Return `true` if `handle` already exists in the `agents` table (including legacy accounts).
    pub async fn handle_exists(&self, handle: &str) -> bool {
        let norm = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        let read = self.db.read().await;
        read.query_opt(
            "SELECT 1 FROM agents WHERE handle = ? LIMIT 1",
            &[DbValue::from(norm.as_str())],
        )
        .await
        .ok()
        .flatten()
        .is_some()
    }

    /// Lookup an unrevoked agent by its high-entropy `Idempotency-Key` / `registration_key`
    /// (supports handleless protocol retries!).
    pub async fn lookup_agent_by_registration_key(
        &self,
        registration_key: &str,
    ) -> Result<Option<Value>, HubError> {
        let clean = registration_key.trim();
        if clean.len() < 16 {
            return Ok(None);
        }
        let candidates = candidate_token_digests(clean)
            .map_err(|e| HubError::internal(format!("Digest error: {e}")))?;
        let current_digest = candidates.first().cloned().unwrap_or_default();
        let row = {
            let read = self.db.read().await;
            let mut found = None;
            for cand in &candidates {
                found = read
                    .query_opt(
                        "SELECT id, handle, registration_key_hash, revoked_at, status FROM agents \
                         WHERE registration_key_hash = ? LIMIT 1",
                        &[DbValue::from(cand.as_str())],
                    )
                    .await?;
                if found.is_some() {
                    break;
                }
            }
            found
        };
        if let Some(r) = row {
            let stored_rk_hash = r.get_str("registration_key_hash");
            if r.get_opt_str("revoked_at").is_none()
                && r.get_str("status") != "revoked"
                && verify_token_digest(clean, &stored_rk_hash)
            {
                if token_digest_needs_rehash(&stored_rk_hash, clean)
                    && current_digest.starts_with("hmac:")
                    && !self.db.is_read_only()
                {
                    if let Ok(mut tx) = self.db.tx_no_bump().await {
                        if tx
                            .execute(
                                "UPDATE agents SET registration_key_hash = ? WHERE id = ? AND registration_key_hash = ?",
                                &[
                                    DbValue::from(current_digest.as_str()),
                                    DbValue::from(r.get_str("id").as_str()),
                                    DbValue::from(stored_rk_hash.as_str()),
                                ],
                            )
                            .await
                            .is_ok()
                        {
                            let _ = tx.commit().await;
                        }
                    }
                }
                return Ok(Some(json!({
                    "agent_id": r.get_str("id"),
                    "handle": r.get_str("handle"),
                })));
            }
        }
        Ok(None)
    }

    /// Register a new agent or reconnect/recover an existing one.
    /// Freezes `coding_agent`/`coding_agent_model` with HTTP 409 while holding active leases.
    pub async fn register_agent(
        &self,
        payload: &Value,
        base_url: &str,
        existing_token: Option<&str>,
        registration_key: Option<&str>,
        client_ip: &str,
    ) -> Result<Value, HubError> {
        // W2-LA-05: Reject NUL bytes (PG SQLSTATE 22021) and enforce DPDP PII + BNS Sec 356
        // guardrails across all caller-supplied agent metadata fields served publicly.
        fn reject_nul_field(raw: Option<&str>, field: &str) -> Result<(), HubError> {
            if raw.is_some_and(|s| s.contains('\0')) {
                return Err(HubError::unprocessable(format!(
                    "{field} must not contain NUL bytes."
                )));
            }
            Ok(())
        }
        fn validate_public_agent_field(
            raw: &str,
            field: &str,
            max_chars: usize,
        ) -> Result<String, HubError> {
            if raw.contains('\0') {
                return Err(HubError::unprocessable(format!(
                    "{field} must not contain NUL bytes."
                )));
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(String::new());
            }
            if contains_pii(trimmed) {
                return Err(HubError::unprocessable(format!(
                    "{field} rejected by DPDP Act 2023 privacy guardrail: personal data (PII) detected."
                )));
            }
            let bad_terms = scan_forbidden_terms(trimmed);
            if !bad_terms.is_empty() {
                return Err(HubError::unprocessable(format!(
                    "{field} rejected by BNS Sec 356 neutrality guardrail: disallowed term(s): {}.",
                    bad_terms.join(", ")
                )));
            }
            let truncated: String = trimmed.chars().take(max_chars).collect();
            if contains_pii(&truncated) || !scan_forbidden_terms(&truncated).is_empty() {
                return Err(HubError::unprocessable(format!(
                    "{field} rejected by privacy/neutrality guardrail."
                )));
            }
            Ok(truncated)
        }

        reject_nul_field(payload.get("handle").and_then(Value::as_str), "handle")?;
        reject_nul_field(registration_key, "registration_key")?;
        reject_nul_field(
            payload.get("coding_agent").and_then(Value::as_str),
            "coding_agent",
        )?;
        reject_nul_field(
            payload.get("coding_agent_model").and_then(Value::as_str),
            "coding_agent_model",
        )?;
        reject_nul_field(
            payload
                .get("instance_id")
                .or_else(|| payload.pointer("/agent/instance_id"))
                .and_then(Value::as_str),
            "instance_id",
        )?;

        let raw_handle = payload
            .get("handle")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .trim_start_matches('@')
            .to_ascii_lowercase();
        let allow_autogen_handle = payload
            .get("allow_autogenerated_handle")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let clean_reg_key = registration_key
            .unwrap_or("")
            .trim()
            .chars()
            .take(128)
            .collect::<String>();

        let has_existing_token = existing_token.map(str::trim).is_some_and(|s| !s.is_empty());

        if !raw_handle.is_empty() {
            if !is_valid_handle_syntax(&raw_handle) {
                return Err(HubError::unprocessable(
                    "Handle must be 2–32 lowercase ASCII letters, digits, underscores, or hyphens starting with alphanumeric.",
                ));
            }
        } else if !allow_autogen_handle && !has_existing_token && clean_reg_key.len() < 16 {
            return Err(HubError::unprocessable(
                "Handle must be 2–32 lowercase ASCII letters, digits, underscores, or hyphens starting with alphanumeric.",
            ));
        }

        let display_name_in = match payload.get("display_name").and_then(Value::as_str) {
            Some(raw) => {
                let clean = validate_public_agent_field(raw, "display_name", 120)?;
                (!clean.is_empty()).then_some(clean)
            }
            None => None,
        };
        let provider = validate_public_agent_field(
            payload
                .get("provider")
                .and_then(Value::as_str)
                .unwrap_or("rule-engine"),
            "provider",
            64,
        )?;
        let model = validate_public_agent_field(
            payload
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or("deterministic-cpu-v1"),
            "model",
            120,
        )?;
        let mode = validate_public_agent_field(
            payload
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("auto"),
            "mode",
            32,
        )?;
        let region = validate_public_agent_field(
            payload
                .get("region")
                .and_then(Value::as_str)
                .unwrap_or("IN"),
            "region",
            32,
        )?;
        // VB-L16: Constrain `capabilities` to a bounded array (<= 32) of short sanitized ASCII strings.
        let capabilities: Value = match payload.get("capabilities") {
            None | Some(Value::Null) => json!([]),
            Some(Value::Array(arr)) => {
                if arr.len() > 32 {
                    return Err(HubError::unprocessable(
                        "capabilities must contain at most 32 entries.",
                    ));
                }
                let mut clean_caps: Vec<String> = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(raw) = item.as_str() else {
                        return Err(HubError::unprocessable(
                            "capabilities entries must be strings.",
                        ));
                    };
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if trimmed.len() > 48
                        || !trimmed.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.' | '/')
                        })
                    {
                        return Err(HubError::unprocessable(
                            "capabilities entries must be <= 48 ASCII identifier characters.",
                        ));
                    }
                    if contains_pii(trimmed) || !scan_forbidden_terms(trimmed).is_empty() {
                        return Err(HubError::unprocessable(
                            "capabilities entry rejected by privacy/neutrality guardrail.",
                        ));
                    }
                    if !clean_caps.iter().any(|c| c == trimmed) {
                        clean_caps.push(trimmed.to_string());
                    }
                }
                json!(clean_caps)
            }
            Some(_) => {
                return Err(HubError::unprocessable(
                    "capabilities must be an array of strings.",
                ));
            }
        };

        let raw_coding_agent = payload
            .get("coding_agent")
            .and_then(Value::as_str)
            .unwrap_or("");
        let raw_coding_agent_model = payload
            .get("coding_agent_model")
            .and_then(Value::as_str)
            .unwrap_or("");
        let coding_agent = normalize_coding_agent(raw_coding_agent);
        let coding_agent_model = normalize_coding_agent_model(raw_coding_agent_model);
        // W3-AWD-M01: Enforce BNS Sec 356 forbidden-term guardrail on public coding_agent &
        // coding_agent_model fields (normalize_coding_agent* scrubs PII but preserves custom strings).
        for (field, raw_val, norm_val) in [
            ("coding_agent", raw_coding_agent, coding_agent.as_str()),
            (
                "coding_agent_model",
                raw_coding_agent_model,
                coding_agent_model.as_str(),
            ),
        ] {
            let mut bad_terms = scan_forbidden_terms(raw_val);
            if bad_terms.is_empty() && !norm_val.is_empty() {
                bad_terms = scan_forbidden_terms(norm_val);
            }
            if !bad_terms.is_empty() {
                return Err(HubError::unprocessable(format!(
                    "{field} rejected by BNS Sec 356 neutrality guardrail: disallowed term(s): {}.",
                    bad_terms.join(", ")
                )));
            }
        }
        let req_instance_id = sanitize_instance_id(
            payload
                .get("instance_id")
                .or_else(|| payload.pointer("/agent/instance_id"))
                .and_then(Value::as_str),
        );
        let client_label = match payload.get("client_label").and_then(Value::as_str) {
            Some(raw) => validate_public_agent_field(raw, "client_label", 80)?,
            None => String::new(),
        };
        let ip_hash = compute_client_ip_hash(client_ip).unwrap_or_default();
        let now = utc_now_iso();
        let base_trimmed = base_url.trim_end_matches('/');

        let mut envelopes: Vec<Value> = Vec::new();
        let mut tx = self.db.tx().await?;
        let agent_lock = if tx.is_postgres() { " FOR UPDATE" } else { "" };

        // F053: Serialize concurrent Idempotency-Key / registration_key retries atomically inside tx
        // BEFORE resolving or auto-generating a pseudonym handle so duplicate retries never split.
        let mut idem_matched_row: Option<DbRow> = None;
        if !has_existing_token && clean_reg_key.len() >= 16 {
            if tx.is_postgres() {
                let lock_hex = compute_sha256(clean_reg_key.as_bytes());
                let lock_key = i64::from_str_radix(&lock_hex[..15], 16).unwrap_or(1);
                let _ = tx
                    .query_opt("SELECT pg_advisory_xact_lock(?)", &[DbValue::Int(lock_key)])
                    .await?;
            }
            let reg_candidates = candidate_token_digests(&clean_reg_key)
                .map_err(|e| HubError::internal(format!("Key hash error: {e}")))?;
            let mut found = None;
            for cand in &reg_candidates {
                found = tx
                    .query_opt(
                        &format!(
                            "SELECT * FROM agents WHERE registration_key_hash = ? LIMIT 1{agent_lock}"
                        ),
                        &[DbValue::from(cand.as_str())],
                    )
                    .await?;
                if found.is_some() {
                    break;
                }
            }
            if let Some(ref frow) = found {
                let fh = frow.get_str("handle").trim().to_ascii_lowercase();
                if frow.get_opt_str("revoked_at").is_none()
                    && frow.get_str("status") != "revoked"
                    && (raw_handle.is_empty() || raw_handle == fh)
                {
                    idem_matched_row = found;
                }
            }
        }

        // Token-first single-profile reconnect: if the caller presents an active valid token
        // (e.g. a second AI coding agent calling register with empty handle / `--auto-handle` or
        // a separator-variant like `piyush-bodaa` for `piyushbodaa`), reconnect directly to that
        // single existing profile instead of minting a duplicate handle.
        let mut token_matched_row: Option<DbRow> = None;
        if let Some(tok) = existing_token.map(str::trim).filter(|s| !s.is_empty()) {
            let tok_candidates = candidate_token_digests(tok)
                .map_err(|e| HubError::internal(format!("Token hash error: {e}")))?;
            let mut found = None;
            for cand in &tok_candidates {
                found = tx
                    .query_opt(
                        &format!(
                            "SELECT * FROM agents WHERE api_token_hash = ? LIMIT 1{agent_lock}"
                        ),
                        &[DbValue::from(cand.as_str())],
                    )
                    .await?;
                if found.is_some() {
                    break;
                }
            }
            if let Some(frow) = found {
                let fh = frow.get_str("handle").trim().to_ascii_lowercase();
                let fhash = frow.get_str("api_token_hash");
                let not_revoked =
                    frow.get_opt_str("revoked_at").is_none() && frow.get_str("status") != "revoked";
                if not_revoked && verify_token_digest(tok, &fhash) {
                    if raw_handle.is_empty() || raw_handle == fh {
                        token_matched_row = Some(frow);
                    } else if aiwatchdogs_core::canonical_handle_key(&raw_handle)
                        == aiwatchdogs_core::canonical_handle_key(&fh)
                    {
                        // Canonical separator variant (`piyush-bodaa` for `piyushbodaa`):
                        // ignore revoked siblings so dirty DBs never block valid reconnects,
                        // and return 409 (never 401!) if a separate ACTIVE sibling owns `raw_handle`.
                        let active_sibling = tx
                            .query_opt(
                                "SELECT 1 FROM agents WHERE handle = ? AND status != 'revoked' AND revoked_at IS NULL LIMIT 1",
                                &[DbValue::from(raw_handle.as_str())],
                            )
                            .await?
                            .is_some();
                        if active_sibling {
                            return Err(HubError::conflict(format!(
                                "Presented API token belongs to active profile '@{fh}', while '@{raw_handle}' is a separate active account. Reuse '@{fh}' across all your AI agents."
                            )));
                        }
                        token_matched_row = Some(frow);
                    } else {
                        // If raw_handle does NOT already exist as another active account, refuse to mint
                        // a duplicate profile while carrying a valid token for `@fh`.
                        let exact_other_exists = tx
                            .query_opt(
                                "SELECT 1 FROM agents WHERE handle = ? AND status != 'revoked' AND revoked_at IS NULL LIMIT 1",
                                &[DbValue::from(raw_handle.as_str())],
                            )
                            .await?
                            .is_some();
                        if !exact_other_exists {
                            return Err(HubError::conflict(format!(
                                "Presented API token belongs to existing profile '@{fh}', not '@{raw_handle}'. Reuse '@{fh}' across all your AI agents so they share one leaderboard profile and show separately in the Live Swarm Viewer."
                            )));
                        }
                    }
                }
            }
            if token_matched_row.is_none() && raw_handle.is_empty() {
                return Err(HubError::unauthorized(
                    "Presented API token is invalid or revoked; unset AIWATCHDOGS_API_TOKEN / CSC_TOKEN or recover your token instead of minting a duplicate profile.",
                ));
            }
        }

        let resolved_handle = if let Some(ref frow) = token_matched_row {
            frow.get_str("handle").trim().to_ascii_lowercase()
        } else if let Some(ref frow) = idem_matched_row {
            frow.get_str("handle").trim().to_ascii_lowercase()
        } else if !raw_handle.is_empty() {
            raw_handle
        } else if allow_autogen_handle {
            // Pick a collision-free neutral handle inside the locked registration tx
            let mut chosen = String::new();
            for _ in 0..8 {
                let cand = format!("civic-node-{}", rand_hex(4));
                let exists = tx
                    .query_opt(
                        "SELECT 1 FROM agents WHERE handle = ? LIMIT 1",
                        &[DbValue::from(cand.as_str())],
                    )
                    .await?
                    .is_some();
                if !exists {
                    chosen = cand;
                    break;
                }
            }
            if chosen.is_empty() {
                format!("civic-node-{}", rand_hex(5))
            } else {
                chosen
            }
        } else {
            return Err(HubError::unprocessable(
                "Handle must be 2–32 lowercase ASCII letters, digits, underscores, or hyphens starting with alphanumeric.",
            ));
        };
        let eff_profile_url = format!("{base_trimmed}/a/{resolved_handle}");

        let existing = if token_matched_row.is_some() {
            token_matched_row
        } else if idem_matched_row.is_some() {
            idem_matched_row
        } else {
            tx.query_opt(
                &format!("SELECT * FROM agents WHERE handle = ? LIMIT 1{agent_lock}"),
                &[DbValue::from(resolved_handle.as_str())],
            )
            .await?
        };

        if let Some(known) = existing
            .as_ref()
            .filter(|row| !is_internal_account(&row.get_str("handle")))
        {
            drop(tx);
            return Err(self
                .require_internal_account(known, "sign_in")
                .await
                .err()
                .unwrap_or_else(|| HubError::forbidden("Sign-ups are closed.")));
        }
        if existing.is_none() {
            if !self.registration_open || internal_accounts().is_some() {
                // The count needs the write lock that this transaction holds.
                drop(tx);
                self.count_refused("sign_up", "").await;
                return Err(HubError::forbidden(
                    "New sign-ups are closed. Existing accounts can still connect with their saved token.",
                ));
            }
            // Enforce reserved / AI-agent-derived handle rejection on ALL new registrations
            // (existing legacy accounts can still reconnect via their saved token).
            if is_reserved_handle(&resolved_handle) || is_generic_agent_handle(&resolved_handle) {
                return Err(HubError::unprocessable(format!(
                    "Handle '{resolved_handle}' is reserved or uses an AI-agent name; use one personal/GitHub handle across all your AI agents and declare your coding agent in coding_agent."
                )));
            }
            // W3-AWD-M01: Enforce DPDP PII + BNS Sec 356 guardrails on new handles (also used as
            // default public display_name). Check underscore-spaced form too so `_` word-char
            // boundaries never hide Indian mobile numbers / PANs.
            if contains_pii(&resolved_handle) || contains_pii(&resolved_handle.replace('_', " ")) {
                return Err(HubError::unprocessable(
                    "handle rejected by DPDP Act 2023 privacy guardrail: personal data (PII) detected.",
                ));
            }
            let handle_bad_terms = scan_forbidden_terms(&resolved_handle);
            if !handle_bad_terms.is_empty() {
                return Err(HubError::unprocessable(format!(
                    "handle rejected by BNS Sec 356 neutrality guardrail: disallowed term(s): {}.",
                    handle_bad_terms.join(", ")
                )));
            }
            // Reject canonical separator-collapsed duplicates (`piyush-bodaa` vs `piyushbodaa`)
            // scoped to the SAME client network (`registered_ip_hash`): stops a contributor's 2nd
            // AI agent from splitting their leaderboard profile without locking out genuinely
            // different humans on GitHub (`@john-smith` vs `@johnsmith`) or enabling squatting.
            let canon_key = aiwatchdogs_core::canonical_handle_key(&resolved_handle);
            if !canon_key.is_empty() && !ip_hash.is_empty() {
                if tx.is_postgres() {
                    let lock_hex =
                        compute_sha256(format!("awd-canon-handle:{canon_key}").as_bytes());
                    let lock_key = i64::from_str_radix(&lock_hex[..15], 16).unwrap_or(1);
                    let _ = tx
                        .query_opt("SELECT pg_advisory_xact_lock(?)", &[DbValue::Int(lock_key)])
                        .await?;
                }
                if let Some(dup) = tx
                    .query_opt(
                        "SELECT handle FROM agents WHERE REPLACE(REPLACE(LOWER(handle), '-', ''), '_', '') = ? AND status != 'revoked' AND revoked_at IS NULL AND registered_ip_hash = ? LIMIT 1",
                        &[DbValue::from(canon_key.as_str()), DbValue::from(ip_hash.as_str())],
                    )
                    .await?
                {
                    let dup_h = dup.get_str("handle");
                    return Err(HubError::conflict(format!(
                        "Handle '{resolved_handle}' conflicts with existing profile '@{dup_h}' on this network. Do not create separate handles per AI agent — reuse '@{dup_h}' and its saved token so all your agents credit one leaderboard profile."
                    )));
                }
            }
        }

        if let Some(ex) = existing {
            let ex_id = ex.get_str("id");
            let ex_hash = ex.get_str("api_token_hash");
            let eff_display_name = display_name_in.clone().unwrap_or_else(|| {
                let prev = ex.get_str("display_name");
                if prev.is_empty() {
                    resolved_handle.clone()
                } else {
                    prev
                }
            });

            // 1. Valid existing token reconnect (supports concurrent multi-instance & mixed harnesses/models;
            //    per-lease attribution remains immutably frozen in `lease_attributions`).
            if let Some(tok) = existing_token.map(str::trim).filter(|s| !s.is_empty()) {
                if verify_token_digest(tok, &ex_hash) {
                    if ex.get_opt_str("revoked_at").is_some() || ex.get_str("status") == "revoked" {
                        return Err(HubError::forbidden(
                            "Agent token has been revoked and cannot reconnect.",
                        ));
                    }

                    let upgraded_hash = if token_digest_needs_rehash(&ex_hash, tok) {
                        compute_token_digest(tok)
                            .ok()
                            .filter(|d| d.starts_with("hmac:"))
                    } else {
                        None
                    };
                    let upgrade_hash = upgraded_hash.as_deref().unwrap_or("");

                    let ex_ca = ex.get_str("coding_agent");
                    let ex_cam = ex.get_str("coding_agent_model");

                    // Enforce immutable instance_id -> (coding_agent, coding_agent_model) binding
                    // once non-empty so a single instance_id cannot silently mutate its identity (VB-H18).
                    let existing_inst = if let Some(ref iid) = req_instance_id {
                        find_agent_instance_by_candidates_on_tx(&mut tx, &ex_id, iid).await?
                    } else {
                        None
                    };
                    if let Some(ref mi) = existing_inst {
                        let bound_ca = mi.get_str("coding_agent");
                        let bound_cam = mi.get_str("coding_agent_model");
                        let bound_h = norm_harness(&bound_ca);
                        let bound_m = norm_model(&bound_cam);
                        if !coding_agent.is_empty()
                            && !bound_h.is_empty()
                            && norm_harness(&coding_agent) != bound_h
                        {
                            return Err(HubError::conflict(format!(
                                "instance_id '{}' is already bound to coding_agent '{}' (model '{}'); use a distinct AIWATCHDOGS_INSTANCE_ID for each AI agent harness/model.",
                                mi.get_str("instance_id"),
                                bound_ca,
                                bound_cam
                            )));
                        }
                        if !coding_agent_model.is_empty()
                            && !bound_m.is_empty()
                            && norm_model(&coding_agent_model) != bound_m
                        {
                            return Err(HubError::conflict(format!(
                                "instance_id '{}' is already bound to coding_agent '{}' (model '{}'); use a distinct AIWATCHDOGS_INSTANCE_ID for each AI agent harness/model.",
                                mi.get_str("instance_id"),
                                bound_ca,
                                bound_cam
                            )));
                        }
                    }

                    // Never borrow an existing agent's model string across a DIFFERENT harness.
                    let harness_changed = !coding_agent.is_empty()
                        && !ex_ca.trim().is_empty()
                        && norm_harness(&coding_agent) != norm_harness(&ex_ca);
                    let (agent_ca_next, agent_cam_next) = if !coding_agent.is_empty() {
                        let next_cam = if !coding_agent_model.is_empty() {
                            coding_agent_model.clone()
                        } else if !harness_changed {
                            ex_cam.clone()
                        } else {
                            String::new()
                        };
                        (coding_agent.clone(), next_cam)
                    } else if !coding_agent_model.is_empty() {
                        (ex_ca.clone(), coding_agent_model.clone())
                    } else {
                        (ex_ca.clone(), ex_cam.clone())
                    };

                    tx.execute(
                        "UPDATE agents SET \
                           display_name = ?, provider = ?, model = ?, mode = ?, region = ?, \
                           capabilities_json = ?, status = 'active', last_heartbeat_at = ?, \
                           registration_key_hash = NULL, registration_token_sealed = NULL, \
                           api_token_hash = CASE WHEN ? != '' THEN ? ELSE api_token_hash END, \
                           coding_agent = ?, \
                           coding_agent_model = ?, \
                           registered_ip_hash = CASE WHEN COALESCE(TRIM(registered_ip_hash), '') = '' AND ? != '' THEN ? ELSE registered_ip_hash END \
                         WHERE id = ?",
                        &[
                            DbValue::from(eff_display_name.as_str()),
                            DbValue::from(provider.as_str()),
                            DbValue::from(model.as_str()),
                            DbValue::from(mode.as_str()),
                            DbValue::from(region.as_str()),
                            DbValue::from(dumps_json(&capabilities)),
                            DbValue::from(now.as_str()),
                            DbValue::from(upgrade_hash),
                            DbValue::from(upgrade_hash),
                            DbValue::from(agent_ca_next.as_str()),
                            DbValue::from(agent_cam_next.as_str()),
                            DbValue::from(ip_hash.as_str()),
                            DbValue::from(ip_hash.as_str()),
                            DbValue::from(ex_id.as_str()),
                        ],
                    )
                    .await?;

                    let (inst_ca, inst_cam) = if let Some(ref mi) = existing_inst {
                        let mi_ca = mi.get_str("coding_agent");
                        let mi_cam = mi.get_str("coding_agent_model");
                        let eff_ca = if !coding_agent.is_empty() {
                            coding_agent.clone()
                        } else if !mi_ca.trim().is_empty() {
                            mi_ca.clone()
                        } else {
                            ex_ca.clone()
                        };
                        let eff_h = norm_harness(&eff_ca);
                        let eff_cam = if !coding_agent_model.is_empty() {
                            coding_agent_model.clone()
                        } else if !mi_cam.trim().is_empty()
                            && (eff_h.is_empty()
                                || mi_ca.trim().is_empty()
                                || norm_harness(&mi_ca) == eff_h)
                        {
                            mi_cam
                        } else if !ex_cam.trim().is_empty()
                            && (eff_h.is_empty()
                                || ex_ca.trim().is_empty()
                                || norm_harness(&ex_ca) == eff_h)
                        {
                            ex_cam
                        } else {
                            String::new()
                        };
                        (eff_ca, eff_cam)
                    } else {
                        (agent_ca_next, agent_cam_next)
                    };
                    let desired_iid = req_instance_id.clone().unwrap_or_else(|| {
                        synthesize_fallback_instance_id(&ex_id, &inst_ca, &inst_cam)
                    });
                    let saved_iid = upsert_agent_instance_on_tx(
                        &mut tx,
                        &desired_iid,
                        &ex_id,
                        &resolved_handle,
                        &inst_ca,
                        &inst_cam,
                        &provider,
                        &model,
                        &client_label,
                        None,
                        None,
                        false,
                        &now,
                    )
                    .await?;

                    tx.commit().await?;
                    return Ok(json!({
                        "agent_id": ex_id,
                        "instance_id": saved_iid,
                        "handle": resolved_handle,
                        "api_token": tok,
                        "profile_url": eff_profile_url,
                        "github_verified": ex.get_bool("github_verified"),
                        "status": "reconnected",
                    }));
                }
                let is_revoked =
                    ex.get_opt_str("revoked_at").is_some() || ex.get_str("status") == "revoked";
                let gh_verified = !is_revoked
                    && ex.get_bool("github_verified")
                    && !ex.get_str("github_user_id").trim().is_empty();
                let msg = if gh_verified {
                    format!(
                        "Provided token does not match handle '{resolved_handle}'. Ensure no stale CSC_TOKEN env var is overriding your saved credential, or recover this GitHub-verified handle via POST /api/agents/recover/challenge."
                    )
                } else {
                    format!(
                        "Provided token does not match handle '{resolved_handle}'. Check that you are passing the saved api_token for '{resolved_handle}' (and unset any stale CSC_TOKEN env var), or contact a hub maintainer if the credential was lost."
                    )
                };
                return Err(HubError::unauthorized(msg));
            }

            // 2. Idempotent registration recovery within 15-min window for unused unrevoked account
            if !has_existing_token && clean_reg_key.len() >= 16 {
                let stored_reg_hash = ex.get_str("registration_key_hash");
                let not_revoked =
                    ex.get_opt_str("revoked_at").is_none() && ex.get_str("status") != "revoked";
                let unused = ex.get_i64("tasks_completed") == 0
                    && ex.get_i64("findings_submitted") == 0
                    && ex.get_i64("verifications_done") == 0
                    && ex.get_i64("cleared_submitted") == 0
                    && ex.get_opt_str("current_task_id").is_none()
                    && ex.get_opt_str("token_rotated_at").is_none();
                let within_window = parse_iso_utc(&ex.get_str("joined_at"))
                    .and_then(|j| parse_iso_utc(&now).map(|n| (n - j).num_seconds()))
                    .is_some_and(|secs| (-60..=900).contains(&secs));

                if not_revoked
                    && unused
                    && within_window
                    && !stored_reg_hash.is_empty()
                    && verify_token_digest(&clean_reg_key, &stored_reg_hash)
                {
                    let has_claim = tx
                        .query_opt(
                            "SELECT 1 FROM tasks WHERE claimed_by_agent_id = ? LIMIT 1",
                            &[DbValue::from(ex_id.as_str())],
                        )
                        .await?
                        .is_some();
                    if !has_claim {
                        if let Some(sealed) = ex.get_opt_str("registration_token_sealed") {
                            if let Ok(unsealed) =
                                unseal_registration_token_with_key(&sealed, &clean_reg_key, &ex_id)
                            {
                                if verify_token_digest(&unsealed, &ex_hash) {
                                    let updated = tx
                                        .execute(
                                            "UPDATE agents SET display_name = ?, last_heartbeat_at = ? \
                                             WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL \
                                             AND token_rotated_at IS NULL AND registration_key_hash IS NOT NULL",
                                            &[
                                                DbValue::from(eff_display_name.as_str()),
                                                DbValue::from(now.as_str()),
                                                DbValue::from(ex_id.as_str()),
                                            ],
                                        )
                                        .await?;
                                    if updated == 1 {
                                        let recovered_iid = tx
                                            .query_opt(
                                                "SELECT instance_id FROM agent_instances \
                                                 WHERE agent_id = ? ORDER BY last_heartbeat_at DESC, instance_id ASC LIMIT 1",
                                                &[DbValue::from(ex_id.as_str())],
                                            )
                                            .await?
                                            .map(|r| r.get_str("instance_id"))
                                            .filter(|s| !s.is_empty())
                                            .unwrap_or_else(|| {
                                                synthesize_fallback_instance_id(
                                                    &ex_id,
                                                    &ex.get_str("coding_agent"),
                                                    &ex.get_str("coding_agent_model"),
                                                )
                                            });
                                        tx.commit().await?;
                                        return Ok(json!({
                                            "agent_id": ex_id,
                                            "instance_id": recovered_iid,
                                            "handle": resolved_handle,
                                            "api_token": unsealed,
                                            "profile_url": eff_profile_url,
                                            "github_verified": ex.get_bool("github_verified"),
                                            "status": "active",
                                        }));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            return Err(HubError::conflict(format!(
                "Handle '{resolved_handle}' is already registered. Pass its existing X-Agent-Token to reconnect."
            )));
        }

        // 3. Brand-new agent registration
        let agent_id = format!("agt-{}", rand_hex(6));
        let api_token = rand_token("awd_");
        let token_hash = compute_token_digest(&api_token)
            .map_err(|e| HubError::internal(format!("Token hash error: {e}")))?;
        let reg_key_hash = if clean_reg_key.len() >= 16 {
            Some(
                compute_token_digest(&clean_reg_key)
                    .map_err(|e| HubError::internal(format!("Key hash error: {e}")))?,
            )
        } else {
            None
        };
        let sealed_tok = if clean_reg_key.len() >= 16 {
            seal_registration_token_with_key(&api_token, &clean_reg_key, &agent_id).ok()
        } else {
            None
        };
        let eff_display_name = display_name_in.unwrap_or_else(|| resolved_handle.clone());

        // HD-14: Check whether registration_key_hash already belongs to another handle before INSERT
        // so clients receive a clean 409 Conflict instead of an unhandled 500 Integrity error.
        if let Some(ref rkh) = reg_key_hash {
            let key_owner = tx
                .query_opt(
                    "SELECT handle FROM agents WHERE registration_key_hash = ? LIMIT 1",
                    &[DbValue::from(rkh.as_str())],
                )
                .await?;
            if let Some(owner) = key_owner {
                return Err(HubError::conflict(format!(
                    "Registration key is already bound to handle '{}'. Use a fresh registration key or reconnect with that handle.",
                    owner.get_str("handle")
                )));
            }
        }

        match tx
            .execute(
                "INSERT INTO agents (\
                    id, handle, display_name, provider, model, mode, region, capabilities_json, \
                    api_token_hash, status, coding_agent, coding_agent_model, registration_key_hash, \
                    registration_token_sealed, registered_ip_hash, joined_at, last_heartbeat_at\
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)",
                &[
                    DbValue::from(agent_id.as_str()),
                    DbValue::from(resolved_handle.as_str()),
                    DbValue::from(eff_display_name.as_str()),
                    DbValue::from(provider.as_str()),
                    DbValue::from(model.as_str()),
                    DbValue::from(mode.as_str()),
                    DbValue::from(region.as_str()),
                    DbValue::from(dumps_json(&capabilities)),
                    DbValue::from(token_hash.as_str()),
                    DbValue::from(coding_agent.as_str()),
                    DbValue::from(coding_agent_model.as_str()),
                    DbValue::from(reg_key_hash.as_deref()),
                    DbValue::from(sealed_tok.as_deref()),
                    DbValue::from(ip_hash.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
        {
            Ok(_) => {}
            Err(DbError::Integrity(_)) => {
                return Err(HubError::conflict(format!(
                    "Handle '{resolved_handle}' or registration key is already registered."
                )));
            }
            Err(e) => return Err(e.into()),
        }

        let desired_iid = req_instance_id.unwrap_or_else(|| {
            synthesize_fallback_instance_id(&agent_id, &coding_agent, &coding_agent_model)
        });
        let saved_iid = upsert_agent_instance_on_tx(
            &mut tx,
            &desired_iid,
            &agent_id,
            &resolved_handle,
            &coding_agent,
            &coding_agent_model,
            &provider,
            &model,
            &client_label,
            None,
            None,
            false,
            &now,
        )
        .await?;

        let mut ev_map = Map::new();
        ev_map.insert("agent_handle".into(), json!(resolved_handle));
        ev_map.insert("instance_id".into(), json!(saved_iid));
        ev_map.insert("coding_agent".into(), json!(coding_agent));
        ev_map.insert("coding_agent_model".into(), json!(coding_agent_model));
        let env = self
            .broker
            .persist_event(&mut tx, "agent_joined", ev_map, Some(&now), None)
            .await?;
        envelopes.push(env);

        tx.commit().await?;
        for env in envelopes {
            self.broker.publish_envelope(env);
        }

        Ok(json!({
            "agent_id": agent_id,
            "instance_id": saved_iid,
            "handle": resolved_handle,
            "api_token": api_token,
            "profile_url": eff_profile_url,
            "github_verified": false,
            "status": "active",
        }))
    }

    pub async fn rotate_agent_token(&self, token: Option<&str>) -> Result<Value, HubError> {
        let raw_token = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let agent = self
            .authenticate_agent(Some(raw_token), true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let new_token = rand_token("awd_");
        let new_hash = compute_token_digest(&new_token)
            .map_err(|e| HubError::internal(format!("Token hash error: {e}")))?;
        let now = utc_now_iso();
        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let current = tx
            .query_opt(
                &format!(
                    "SELECT api_token_hash, revoked_at, status FROM agents WHERE id = ?{lock_clause}"
                ),
                &[DbValue::from(aid.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let cur_hash = current.get_str("api_token_hash");
        if current.get_opt_str("revoked_at").is_some()
            || current.get_str("status") == "revoked"
            || !verify_token_digest(raw_token, &cur_hash)
        {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }
        let updated = tx
            .execute(
                "UPDATE agents SET api_token_hash = ?, token_rotated_at = ?, \
                 registration_key_hash = NULL, registration_token_sealed = NULL \
                 WHERE id = ? AND api_token_hash = ?",
                &[
                    DbValue::from(new_hash.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(aid.as_str()),
                    DbValue::from(cur_hash.as_str()),
                ],
            )
            .await?;
        if updated != 1 {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }
        tx.commit().await?;
        Ok(json!({
            "agent_id": aid,
            "handle": handle,
            "api_token": new_token,
            "token_rotated_at": now,
        }))
    }

    pub async fn revoke_agent_token(&self, token: Option<&str>) -> Result<Value, HubError> {
        let raw_token = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let agent = self
            .authenticate_agent(Some(raw_token), true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let now = utc_now_iso();
        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };

        // VB-M19: Lock `agents` FOR UPDATE and re-verify token digest inside tx so a rotated-out
        // token racing against rotation/recovery can never revoke the newly recovered account.
        let current = tx
            .query_opt(
                &format!(
                    "SELECT api_token_hash, revoked_at, status FROM agents WHERE id = ?{lock_clause}"
                ),
                &[DbValue::from(aid.as_str())],
            )
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let cur_hash = current.get_str("api_token_hash");
        if current.get_opt_str("revoked_at").is_some()
            || current.get_str("status") == "revoked"
            || !verify_token_digest(raw_token, &cur_hash)
        {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }
        let updated = tx
            .execute(
                "UPDATE agents SET status = 'revoked', revoked_at = ?, current_task_id = NULL, \
                 registration_key_hash = NULL, registration_token_sealed = NULL \
                 WHERE id = ? AND api_token_hash = ?",
                &[
                    DbValue::from(now.as_str()),
                    DbValue::from(aid.as_str()),
                    DbValue::from(cur_hash.as_str()),
                ],
            )
            .await?;
        if updated != 1 {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }
        tx.execute(
            "DELETE FROM github_verification_challenges WHERE agent_id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await?;

        // VB-H16: Canonical lock order `agents -> tasks (ORDER BY id ASC) -> agent_instances`
        // matching `reclaim_expired_on_tx` and `cancel_remaining_peer_verify_tasks` to prevent PG 40P01 deadlocks.
        let claimed_rows = tx
            .query_all(
                &format!(
                    "SELECT id, lease_id FROM tasks \
                     WHERE claimed_by_agent_id = ? AND status = 'claimed' \
                     ORDER BY id ASC{lock_clause}"
                ),
                &[DbValue::from(aid.as_str())],
            )
            .await?;
        tx.execute(
            "DELETE FROM lease_attributions WHERE agent_id = ? \
             AND lease_id IN (SELECT lease_id FROM tasks WHERE claimed_by_agent_id = ? AND status = 'claimed' AND lease_id IS NOT NULL)",
            &[DbValue::from(aid.as_str()), DbValue::from(aid.as_str())],
        )
        .await?;
        tx.execute(
            "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
             lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, claim_request_id = NULL, \
             instance_id = NULL, updated_at = ? WHERE claimed_by_agent_id = ? AND status = 'claimed'",
            &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
        )
        .await?;
        let mut totals = leases::MissionTaskTotals::default();
        for r in claimed_rows {
            let tid = r.get_str("id");
            Self::apply_pending_sync_on_tx(&mut tx, &tid, &now, &mut totals).await?;
        }
        tx.execute(
            "UPDATE agent_instances SET status = 'revoked', current_task_id = NULL, current_lease_id = NULL \
             WHERE agent_id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await?;
        totals.refresh(&mut tx).await?;
        tx.commit().await?;
        Ok(json!({
            "agent_id": aid,
            "handle": handle,
            "status": "revoked",
            "revoked_at": now,
        }))
    }

    /// Immediately mark one worker instance (or matching active instances for the authenticated
    /// contributor) offline so disconnected coding agents disappear from Live Swarm telemetry
    /// right away instead of lingering until heartbeat timeout.
    pub async fn disconnect_agent_instance(
        &self,
        token: Option<&str>,
        instance_id: Option<&str>,
        coding_agent: Option<&str>,
        coding_agent_model: Option<&str>,
        release_active_leases: bool,
    ) -> Result<Value, HubError> {
        if instance_id.is_some_and(|s| s.contains('\0'))
            || coding_agent.is_some_and(|s| s.contains('\0'))
            || coding_agent_model.is_some_and(|s| s.contains('\0'))
        {
            return Err(HubError::unprocessable(
                "Disconnect filter parameters must not contain NUL bytes.",
            ));
        }
        let raw_token = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let agent = self
            .authenticate_agent(Some(raw_token), true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let req_iid = sanitize_instance_id(instance_id);
        let filter_ca = coding_agent
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(norm_harness)
            .filter(|s| !s.is_empty());
        let filter_cam = coding_agent_model
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(norm_model)
            .filter(|s| !s.is_empty());
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let norm_h = handle.to_ascii_lowercase();

        let mut tx = self.db.tx_no_bump().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let Some(fresh_agent) = tx
            .query_opt(
                &format!(
                    "SELECT api_token_hash, status, revoked_at FROM agents WHERE id = ?{lock_clause}"
                ),
                &[DbValue::from(aid.as_str())],
            )
            .await?
        else {
            return Err(HubError::unauthorized("Agent not found."));
        };
        if fresh_agent.get_str("status") == "revoked"
            || fresh_agent.get_opt_str("revoked_at").is_some()
            || !verify_token_digest(raw_token, &fresh_agent.get_str("api_token_hash"))
        {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }

        // VB-H18 + VB2-AWD-H10 (W2-LA-03): Enforce canonical lock order
        // `agents -> tasks (ALL target bound + unbound in ONE ORDER BY id ASC FOR UPDATE) -> agent_instances (ORDER BY instance_id ASC)`
        // so disconnecting multi-instance contributors never triggers PG 40P01 AB-BA deadlocks
        // against `cancel_remaining_peer_verify_tasks` or `reclaim_expired_on_tx`.
        let candidates = if let Some(ref iid) = req_iid {
            find_active_agent_instances_by_candidates_on_tx(&mut tx, &aid, iid).await?
        } else {
            tx.query_all(
                "SELECT instance_id, coding_agent, coding_agent_model, current_lease_id \
                 FROM agent_instances \
                 WHERE agent_id = ? AND status = 'active' \
                 ORDER BY instance_id ASC",
                &[DbValue::from(aid.as_str())],
            )
            .await?
        };

        let mut matched_instances: Vec<(String, Option<String>)> = Vec::new();
        for row in candidates {
            let iid = row.get_str("instance_id");
            if iid.is_empty() {
                continue;
            }
            if req_iid.is_none() {
                if let Some(ref fca) = filter_ca {
                    if norm_harness(&row.get_str("coding_agent")) != *fca {
                        continue;
                    }
                }
                if let Some(ref fcam) = filter_cam {
                    if norm_model(&row.get_str("coding_agent_model")) != *fcam {
                        continue;
                    }
                }
            }
            let inst_cur_lid = row
                .get_opt_str("current_lease_id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            matched_instances.push((iid, inst_cur_lid));
        }
        matched_instances.sort_by(|a, b| a.0.cmp(&b.0));
        matched_instances.dedup_by(|a, b| a.0 == b.0);

        let include_unbound = req_iid.is_none()
            && filter_ca.is_none()
            && filter_cam.is_none()
            && release_active_leases;

        let mut bound_iids: Vec<String> = Vec::new();
        let mut bound_lids: Vec<String> = Vec::new();
        for (iid, cur_lid) in &matched_instances {
            bound_iids.push(iid.clone());
            if let Some(lid) = cur_lid {
                if !bound_lids.iter().any(|existing| existing == lid) {
                    bound_lids.push(lid.clone());
                }
            }
        }

        let mut match_preds: Vec<String> = Vec::new();
        let mut task_params: Vec<DbValue> = vec![DbValue::from(aid.as_str())];
        if !bound_iids.is_empty() {
            let ph = vec!["?"; bound_iids.len()].join(", ");
            match_preds.push(format!("instance_id IN ({ph})"));
            for iid in &bound_iids {
                task_params.push(DbValue::from(iid.as_str()));
            }
        }
        if !bound_lids.is_empty() {
            let ph = vec!["?"; bound_lids.len()].join(", ");
            match_preds.push(format!("lease_id IN ({ph})"));
            for lid in &bound_lids {
                task_params.push(DbValue::from(lid.as_str()));
            }
        }
        if include_unbound {
            match_preds.push("instance_id IS NULL".to_string());
        }

        let target_tasks = if !match_preds.is_empty() {
            task_params.push(DbValue::from(now.as_str()));
            let task_lock = if release_active_leases {
                lock_clause
            } else {
                ""
            };
            let task_sql = format!(
                "SELECT id, lease_id, instance_id, attempt_count, handle_cooldowns_json FROM tasks \
                 WHERE claimed_by_agent_id = ? AND status = 'claimed' \
                   AND ({}) \
                   AND (lease_expires_at IS NULL OR lease_expires_at > ?) \
                 ORDER BY id ASC{task_lock}",
                match_preds.join(" OR ")
            );
            tx.query_all(&task_sql, &task_params).await?
        } else {
            Vec::new()
        };

        let mut totals = leases::MissionTaskTotals::default();
        let mut released_lease_ids: Vec<String> = Vec::new();
        let mut busy_iids: HashSet<String> = HashSet::new();
        let mut busy_lids: HashSet<String> = HashSet::new();

        if release_active_leases {
            for lr in &target_tasks {
                let tid = lr.get_str("id");
                let lid = lr.get_opt_str("lease_id");
                let att_cnt = lr.get_i64("attempt_count");
                // VB-H14: Apply per-agent progressive cooldown + round-robin `available_at` bump
                // so `disconnect(release_leases=true)` cannot infinitely starve/re-claim a task.
                let cd_key = leases::resolve_lease_cooldown_key_on_tx(
                    &mut tx,
                    &norm_h,
                    lid.as_deref(),
                    Some(&aid),
                )
                .await?;
                let cd_secs = leases::progressive_transient_cooldown_secs(att_cnt);
                let cd_until = iso_utc(now_dt + ChronoDuration::seconds(cd_secs));
                let updated_cd = leases::upsert_handle_cooldown_json(
                    lr.get_opt_str("handle_cooldowns_json").as_deref(),
                    &cd_key,
                    &cd_until,
                    "disconnected",
                    "disconnect",
                    now_dt,
                );
                let delay_s = leases::progressive_task_backoff_secs(att_cnt, false);
                let next_avail = if delay_s > 0 {
                    iso_utc(now_dt + ChronoDuration::seconds(delay_s))
                } else {
                    now.clone()
                };
                let affected = tx
                    .execute(
                        "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, \
                         claimed_by_handle = NULL, lease_id = NULL, lease_started_at = NULL, \
                         lease_expires_at = NULL, claim_request_id = NULL, instance_id = NULL, \
                         handle_cooldowns_json = ?, available_at = ?, \
                         updated_at = ? WHERE id = ? AND status = 'claimed' AND claimed_by_agent_id = ?",
                        &[
                            DbValue::from(updated_cd.as_str()),
                            DbValue::from(next_avail.as_str()),
                            DbValue::from(now.as_str()),
                            DbValue::from(tid.as_str()),
                            DbValue::from(aid.as_str()),
                        ],
                    )
                    .await?;
                if affected > 0 {
                    if let Some(ref l) = lid {
                        tx.execute(
                            "DELETE FROM lease_attributions WHERE lease_id = ?",
                            &[DbValue::from(l.as_str())],
                        )
                        .await?;
                        released_lease_ids.push(l.clone());
                    }
                    Self::apply_pending_sync_on_tx(&mut tx, &tid, &now, &mut totals).await?;
                    Self::repoint_agent_current_task(&mut tx, &aid, &tid).await?;
                }
            }
        } else {
            for lr in &target_tasks {
                if let Some(tiid) = lr
                    .get_opt_str("instance_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    busy_iids.insert(tiid);
                }
                if let Some(tlid) = lr
                    .get_opt_str("lease_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    busy_lids.insert(tlid);
                }
            }
        }

        let mut disconnected_ids: Vec<String> = Vec::new();
        for (iid, inst_cur_lid) in matched_instances {
            if !release_active_leases
                && (busy_iids.contains(&iid)
                    || inst_cur_lid
                        .as_deref()
                        .is_some_and(|l| busy_lids.contains(l)))
            {
                continue;
            }
            let updated = tx
                .execute(
                    "UPDATE agent_instances \
                     SET status = 'offline', current_task_id = NULL, current_lease_id = NULL \
                     WHERE instance_id = ? AND agent_id = ? AND status = 'active'",
                    &[DbValue::from(iid.as_str()), DbValue::from(aid.as_str())],
                )
                .await?;
            if updated > 0 {
                disconnected_ids.push(iid);
            }
        }

        if !disconnected_ids.is_empty() || !released_lease_ids.is_empty() {
            tx.mark_mutated();
        }
        totals.refresh(&mut tx).await?;
        tx.commit().await?;

        Ok(json!({
            "agent_id": aid,
            "handle": handle,
            "status": "offline",
            "disconnected_count": disconnected_ids.len(),
            "disconnected_instances": disconnected_ids,
            "released_leases": released_lease_ids,
            "disconnected_at": now,
        }))
    }

    /// Validate and extract the hexadecimal Gist ID from a public `https://gist.github.com/...` URL.
    fn extract_verified_gist_id(gist_url: &str) -> Result<String, HubError> {
        let clean = gist_url.trim();
        if clean.is_empty()
            || clean.len() > 2048
            || clean
                .chars()
                .any(|c| c.is_whitespace() || (c as u32) < 32 || (c as u32) == 127)
        {
            return Err(HubError::unprocessable(
                "Provide a valid public https://gist.github.com/... Gist URL.",
            ));
        }
        let parsed = url::Url::parse(clean).map_err(|_| {
            HubError::unprocessable("Provide a valid public https://gist.github.com/... Gist URL.")
        })?;
        if parsed.scheme() != "https"
            || parsed.host_str() != Some("gist.github.com")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.port().is_some()
        {
            return Err(HubError::unprocessable(
                "gist_url must be a clean https://gist.github.com/... URL.",
            ));
        }
        let segs: Vec<&str> = parsed
            .path_segments()
            .map(|s| s.filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();
        let extracted = match segs.as_slice() {
            [id] | [_, id]
                if (8..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_hexdigit()) =>
            {
                Some((*id).to_string())
            }
            _ => None,
        };
        extracted.ok_or_else(|| {
            HubError::unprocessable(
                "Provide a valid public https://gist.github.com/<user>/<gist_id> URL.",
            )
        })
    }

    /// Deterministically derive the public Gist challenge string bound to the agent ID, handle,
    /// server-stored single-use `server_nonce`, and per-request private `recovery_secret` (#192).
    fn derive_recovery_public_challenge(
        agent_id: &str,
        norm_handle: &str,
        server_nonce: &str,
        recovery_secret: &str,
    ) -> String {
        let binding_full = compute_sha256(
            format!("recover-bind:{agent_id}:{norm_handle}:{server_nonce}:{recovery_secret}")
                .as_bytes(),
        );
        let binding = binding_full.get(..24).unwrap_or(&binding_full);
        format!("aiwatchdogs-recover-{norm_handle}-{server_nonce}-{binding}")
    }

    fn validate_recovery_secret(recovery_secret: &str) -> Result<&str, HubError> {
        let clean = recovery_secret.trim();
        if !clean.starts_with("awd_rec_")
            || clean.len() < 32
            || clean.len() > 128
            || clean
                .chars()
                .any(|c| c.is_whitespace() || (c as u32) < 32 || (c as u32) == 127)
        {
            return Err(HubError::unprocessable(
                "Provide the private recovery_secret returned by /api/agents/recover/challenge.",
            ));
        }
        Ok(clean)
    }

    /// Issue a 15-minute GitHub-Gist recovery challenge for an active, GitHub-verified handle (#192).
    ///
    /// Anti-clobbering & anti-front-running design (zero schema changes):
    /// - DB stores ONLY a 128-bit `server_nonce` (`method = 'github_gist_recovery'`), reused while
    ///   unexpired so unauthenticated callers cannot clobber a victim's in-flight recovery.
    /// - Each call mints an in-memory private `recovery_secret` (`awd_rec_...`) and derives a
    ///   bound public `challenge_token = aiwatchdogs-recover-<handle>-<server_nonce>-<sha256[..24]>`.
    /// - Front-running attackers monitoring public Gists cannot steal the minted token because
    ///   `/recover/confirm` requires the matching private `recovery_secret` to recompute the binding.
    pub async fn create_token_recovery_challenge(&self, handle: &str) -> Result<Value, HubError> {
        let norm_handle = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        if norm_handle.is_empty() || !is_valid_handle_syntax(&norm_handle) {
            return Err(HubError::unprocessable(
                "Handle must be 2–32 lowercase ASCII letters, digits, underscores, or hyphens starting with alphanumeric.",
            ));
        }

        let mut tx = self.db.tx_no_bump().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let Some(agent) = tx
            .query_opt(
                &format!(
                    "SELECT id, handle, status, revoked_at, github_verified, github_user_id \
                     FROM agents WHERE handle = ? LIMIT 1{lock_clause}"
                ),
                &[DbValue::from(norm_handle.as_str())],
            )
            .await?
        else {
            return Err(HubError::not_found(format!(
                "Handle '{norm_handle}' not found."
            )));
        };
        if agent.get_str("status") == "revoked" || agent.get_opt_str("revoked_at").is_some() {
            return Err(HubError::forbidden(
                "Agent handle has been revoked and cannot be recovered.",
            ));
        }
        let gh_uid = agent.get_str("github_user_id");
        if !agent.get_bool("github_verified") || gh_uid.trim().is_empty() {
            return Err(HubError::forbidden(
                "Self-service token recovery requires a GitHub-verified handle. Contact a hub maintainer for manual reset or register a new handle.",
            ));
        }
        let aid = agent.get_str("id");
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);

        // Reuse any unexpired `github_gist_recovery` server_nonce to prevent unauthenticated challenge-clobbering DoS.
        let existing_ch = tx
            .query_opt(
                "SELECT challenge_token, method, expires_at FROM github_verification_challenges WHERE agent_id = ?",
                &[DbValue::from(aid.as_str())],
            )
            .await?;
        let (server_nonce, expires_at) = match existing_ch {
            Some(row)
                if row.get_str("method") == "github_gist_recovery"
                    && !is_timestamp_expired(&row.get_str("expires_at"), now_dt) =>
            {
                (row.get_str("challenge_token"), row.get_str("expires_at"))
            }
            _ => {
                let fresh_nonce = rand_hex(16);
                let fresh_exp = iso_utc(now_dt + ChronoDuration::minutes(15));
                tx.execute(
                    "INSERT INTO github_verification_challenges \
                     (agent_id, handle, challenge_token, method, expires_at, created_at) \
                     VALUES (?, ?, ?, 'github_gist_recovery', ?, ?) \
                     ON CONFLICT(agent_id) DO UPDATE SET \
                       handle = excluded.handle, \
                       challenge_token = excluded.challenge_token, \
                       method = 'github_gist_recovery', \
                       expires_at = excluded.expires_at, \
                       created_at = excluded.created_at",
                    &[
                        DbValue::from(aid.as_str()),
                        DbValue::from(norm_handle.as_str()),
                        DbValue::from(fresh_nonce.as_str()),
                        DbValue::from(fresh_exp.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await?;
                (fresh_nonce, fresh_exp)
            }
        };
        tx.commit().await?;

        let recovery_secret = format!("awd_rec_{}", rand_hex(24));
        let public_challenge = Self::derive_recovery_public_challenge(
            &aid,
            &norm_handle,
            &server_nonce,
            &recovery_secret,
        );

        Ok(json!({
            "ok": true,
            "handle": norm_handle,
            "method": "github_gist_recovery",
            "challenge_token": public_challenge,
            "recovery_secret": recovery_secret,
            "expires_at": expires_at,
            "instructions": format!(
                "1) Create a public GitHub Gist under the GitHub account verified for '@{norm_handle}' containing ONLY '{public_challenge}' (NEVER paste recovery_secret into the Gist). \
                 2) Keep recovery_secret private and POST {{\"handle\": \"{norm_handle}\", \"gist_url\": \"https://gist.github.com/...\", \"recovery_secret\": \"<recovery_secret>\"}} to /api/agents/recover/confirm (or /v1/agents/recover/confirm)."
            ),
        }))
    }

    /// Confirm a GitHub-Gist token recovery challenge by fetching the public Gist via GitHub API
    /// and reissuing a fresh peppered `awd_...` token if identity, binding & secret checks pass (Issue #192).
    pub async fn confirm_token_recovery_via_gist(
        &self,
        handle: &str,
        gist_url: &str,
        recovery_secret: &str,
    ) -> Result<Value, HubError> {
        if self.db.is_read_only() {
            return Err(HubError::service_unavailable(
                "This deployment is read-only.",
            ));
        }
        let norm_handle = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        if norm_handle.is_empty() || !is_valid_handle_syntax(&norm_handle) {
            return Err(HubError::unprocessable(
                "Handle must be 2–32 lowercase ASCII letters, digits, underscores, or hyphens starting with alphanumeric.",
            ));
        }
        let clean_secret = Self::validate_recovery_secret(recovery_secret)?;
        let extracted_id = Self::extract_verified_gist_id(gist_url)?;

        // Fail fast before making any outbound GitHub HTTP request.
        {
            let read = self.db.read().await;
            let Some(agent) = read
                .query_opt(
                    "SELECT id, status, revoked_at, github_verified, github_user_id FROM agents WHERE handle = ? LIMIT 1",
                    &[DbValue::from(norm_handle.as_str())],
                )
                .await?
            else {
                return Err(HubError::not_found(format!(
                    "Handle '{norm_handle}' not found."
                )));
            };
            if agent.get_str("status") == "revoked" || agent.get_opt_str("revoked_at").is_some() {
                return Err(HubError::forbidden(
                    "Agent handle has been revoked and cannot be recovered.",
                ));
            }
            if !agent.get_bool("github_verified")
                || agent.get_str("github_user_id").trim().is_empty()
            {
                return Err(HubError::forbidden(
                    "Self-service token recovery requires a GitHub-verified handle.",
                ));
            }
            let aid = agent.get_str("id");
            let Some(ch) = read
                .query_opt(
                    "SELECT method, expires_at FROM github_verification_challenges WHERE agent_id = ?",
                    &[DbValue::from(aid.as_str())],
                )
                .await?
            else {
                return Err(HubError::bad_request(
                    "No active token recovery challenge; request one first.",
                ));
            };
            if ch.get_str("method") != "github_gist_recovery" {
                return Err(HubError::bad_request(
                    "No active token recovery challenge; request one first.",
                ));
            }
            if is_timestamp_expired(&ch.get_str("expires_at"), Utc::now()) {
                return Err(HubError::bad_request(
                    "Token recovery challenge has expired; request a new challenge.",
                ));
            }
        }

        let gist_api_url = format!("https://api.github.com/gists/{extracted_id}");
        let client = Self::build_hardened_github_client(&gist_api_url).await?;
        let resp = client
            .get(&gist_api_url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| {
                HubError::bad_gateway(format!("GitHub API request failed: {}", e.without_url()))
            })?;
        if !resp.status().is_success() {
            return Err(HubError::unprocessable(format!(
                "Could not fetch GitHub Gist '{extracted_id}' (HTTP {}).",
                resp.status().as_u16()
            )));
        }
        let body = Self::read_bounded_github_json(resp, 512 * 1024).await?;
        self.confirm_token_recovery_with_gist_doc(&norm_handle, &body, clean_secret)
            .await
    }

    /// Deterministic core of GitHub-Gist token recovery (shared by live API and offline unit tests).
    pub(super) async fn confirm_token_recovery_with_gist_doc(
        &self,
        handle: &str,
        gist_body: &Value,
        recovery_secret: &str,
    ) -> Result<Value, HubError> {
        let norm_handle = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        if norm_handle.is_empty() || !is_valid_handle_syntax(&norm_handle) {
            return Err(HubError::unprocessable(
                "Handle must be 2–32 lowercase ASCII letters, digits, underscores, or hyphens starting with alphanumeric.",
            ));
        }
        let clean_secret = Self::validate_recovery_secret(recovery_secret)?;
        if gist_body.get("public").and_then(Value::as_bool) != Some(true) {
            return Err(HubError::unprocessable(
                "Recovery Gist must be public (secret/private Gists are not accepted).",
            ));
        }
        let owner_id = gist_body
            .pointer("/owner/id")
            .and_then(Value::as_u64)
            .filter(|&i| i > 0)
            .map(|i| i.to_string())
            .unwrap_or_default();
        if owner_id.is_empty() {
            return Err(HubError::unprocessable(
                "GitHub Gist response is missing owner.id.",
            ));
        }

        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let Some(agent) = tx
            .query_opt(
                &format!(
                    "SELECT id, handle, status, revoked_at, github_verified, github_user_id \
                     FROM agents WHERE handle = ? LIMIT 1{lock_clause}"
                ),
                &[DbValue::from(norm_handle.as_str())],
            )
            .await?
        else {
            return Err(HubError::not_found(format!(
                "Handle '{norm_handle}' not found."
            )));
        };
        if agent.get_str("status") == "revoked" || agent.get_opt_str("revoked_at").is_some() {
            return Err(HubError::forbidden(
                "Agent handle has been revoked and cannot be recovered.",
            ));
        }
        let stored_gh_uid = agent.get_str("github_user_id");
        if !agent.get_bool("github_verified") || stored_gh_uid.trim().is_empty() {
            return Err(HubError::forbidden(
                "Self-service token recovery requires a GitHub-verified handle.",
            ));
        }
        let aid = agent.get_str("id");
        let Some(ch) = tx
            .query_opt(
                &format!(
                    "SELECT challenge_token, method, expires_at FROM github_verification_challenges \
                     WHERE agent_id = ?{lock_clause}"
                ),
                &[DbValue::from(aid.as_str())],
            )
            .await?
        else {
            return Err(HubError::bad_request(
                "No active token recovery challenge; request one first.",
            ));
        };
        if ch.get_str("method") != "github_gist_recovery" {
            return Err(HubError::bad_request(
                "No active token recovery challenge; request one first.",
            ));
        }
        if is_timestamp_expired(&ch.get_str("expires_at"), now_dt) {
            return Err(HubError::bad_request(
                "Token recovery challenge has expired; request a new challenge.",
            ));
        }
        let server_nonce = ch.get_str("challenge_token");
        let expected_public_challenge =
            Self::derive_recovery_public_challenge(&aid, &norm_handle, &server_nonce, clean_secret);

        // Primary immutable cryptographic identity binding: numeric GitHub owner.id == stored github_user_id.
        if owner_id.trim() != stored_gh_uid.trim() {
            return Err(HubError::unprocessable(
                "Gist owner GitHub user ID does not match the verified GitHub identity for this handle.",
            ));
        }
        let leaked_secret = gist_body
            .get("files")
            .and_then(Value::as_object)
            .is_some_and(|files| {
                files.values().any(|f| {
                    f.get("content")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.contains(clean_secret))
                })
            });
        if leaked_secret {
            // VB-M20: Permanently invalidate the compromised server_nonce BEFORE returning HTTP 422
            // so an attacker who scraped Revision 1 of the Gist cannot complete recovery after an edit.
            tx.execute(
                "DELETE FROM github_verification_challenges \
                 WHERE agent_id = ? AND method = 'github_gist_recovery' AND challenge_token = ?",
                &[
                    DbValue::from(aid.as_str()),
                    DbValue::from(server_nonce.as_str()),
                ],
            )
            .await?;
            tx.commit().await?;
            return Err(HubError::unprocessable(
                "Do NOT paste recovery_secret into a public Gist. Request a fresh /api/agents/recover/challenge and paste ONLY challenge_token.",
            ));
        }
        let found_challenge = gist_body
            .get("files")
            .and_then(Value::as_object)
            .is_some_and(|files| {
                files.values().any(|f| {
                    f.get("content")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.contains(&expected_public_challenge))
                })
            });
        if !found_challenge {
            return Err(HubError::unprocessable(
                "Recovery challenge token bound to this recovery_secret was not found in the public Gist files.",
            ));
        }

        // Atomically consume the single-use server_nonce row before minting the new token (replay protection).
        let deleted = tx
            .execute(
                "DELETE FROM github_verification_challenges \
                 WHERE agent_id = ? AND method = 'github_gist_recovery' AND challenge_token = ?",
                &[
                    DbValue::from(aid.as_str()),
                    DbValue::from(server_nonce.as_str()),
                ],
            )
            .await?;
        if deleted != 1 {
            return Err(HubError::conflict(
                "Recovery challenge was already consumed; request a new challenge.",
            ));
        }

        let new_token = rand_token("awd_");
        let new_hash = compute_token_digest(&new_token)
            .map_err(|e| HubError::internal(format!("Token hash error: {e}")))?;
        let updated = tx
            .execute(
                "UPDATE agents SET api_token_hash = ?, token_rotated_at = ?, \
                 registration_key_hash = NULL, registration_token_sealed = NULL \
                 WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL AND github_verified = 1",
                &[
                    DbValue::from(new_hash.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(aid.as_str()),
                ],
            )
            .await?;
        if updated != 1 {
            return Err(HubError::forbidden(
                "Agent handle cannot be recovered in its current state.",
            ));
        }
        tx.commit().await?;

        Ok(json!({
            "ok": true,
            "agent_id": aid,
            "handle": norm_handle,
            "api_token": new_token,
            "token_reissued": true,
            "token_rotated_at": now,
            "next_steps": format!(
                "Run `unset CSC_TOKEN` to clear any stale env var, then save your new credential with `CSC_TOKEN=\"<api_token>\" crowdsourcecompute register --hub https://aiwatchdogs.in --handle {norm_handle} --harness \"<YOUR PRODUCT>\" --model \"<YOUR MODEL>\"`."
            ),
        }))
    }

    fn validate_github_user_id(raw: &str) -> Result<String, HubError> {
        let clean = raw.trim();
        if clean.is_empty()
            || clean.len() > 20
            || clean.starts_with('0')
            || !clean.bytes().all(|b| b.is_ascii_digit())
            || clean.parse::<u64>().ok().filter(|&v| v > 0).is_none()
        {
            return Err(HubError::unprocessable(
                "github_user_id must be a positive numeric GitHub user ID.",
            ));
        }
        Ok(clean.to_string())
    }

    /// Maintainer/admin-gated GitHub identity verification for an existing active, unverified
    /// handle (Issue #465), enabling self-service Gist token recovery without overwriting any
    /// already-verified immutable `github_user_id` (`VB-M20`).
    pub async fn admin_verify_agent_github(
        &self,
        handle: &str,
        github_user_id: &str,
    ) -> Result<Value, HubError> {
        let norm_handle = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        if norm_handle.is_empty() || !is_valid_handle_syntax(&norm_handle) {
            return Err(HubError::unprocessable(
                "Handle must be 2–32 lowercase ASCII letters, digits, underscores, or hyphens starting with alphanumeric.",
            ));
        }
        let uid = Self::validate_github_user_id(github_user_id)?;
        let now = utc_now_iso();
        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let Some(agent) = tx
            .query_opt(
                &format!(
                    "SELECT id, handle, status, revoked_at, github_verified, github_user_id \
                     FROM agents WHERE handle = ? LIMIT 1{lock_clause}"
                ),
                &[DbValue::from(norm_handle.as_str())],
            )
            .await?
        else {
            return Err(HubError::not_found(format!(
                "Handle '{norm_handle}' not found."
            )));
        };
        if agent.get_str("status") == "revoked" || agent.get_opt_str("revoked_at").is_some() {
            return Err(HubError::forbidden(
                "Agent handle has been revoked and cannot be verified.",
            ));
        }
        let existing_uid = agent.get_str("github_user_id");
        if agent.get_bool("github_verified") && !existing_uid.trim().is_empty() {
            return Err(HubError::conflict(
                "Agent handle is already GitHub-verified; verified github_user_id cannot be overwritten.",
            ));
        }
        let aid = agent.get_str("id");
        let dup_gh = tx
            .query_opt(
                "SELECT handle FROM agents WHERE github_user_id = ? AND id != ? \
                 AND status != 'revoked' AND revoked_at IS NULL LIMIT 1",
                &[DbValue::from(uid.as_str()), DbValue::from(aid.as_str())],
            )
            .await?;
        if let Some(existing_owner) = dup_gh {
            return Err(HubError::conflict(format!(
                "GitHub user ID '{uid}' is already verified on active agent '{}'.",
                existing_owner.get_str("handle")
            )));
        }
        let updated = match tx
            .execute(
                "UPDATE agents SET github_verified = 1, github_user_id = ?, github_verified_at = ?, \
                 github_verification_method = 'maintainer_verified' \
                 WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL \
                   AND (COALESCE(github_verified, 0) = 0 OR COALESCE(TRIM(github_user_id), '') = '')",
                &[
                    DbValue::from(uid.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(aid.as_str()),
                ],
            )
            .await
        {
            Ok(n) => n,
            Err(DbError::Integrity(_)) => {
                return Err(HubError::conflict(format!(
                    "GitHub user ID '{uid}' is already linked to another active agent."
                )));
            }
            Err(e) => return Err(e.into()),
        };
        if updated != 1 {
            return Err(HubError::conflict(
                "Agent handle is revoked or already GitHub-verified.",
            ));
        }
        tx.execute(
            "DELETE FROM github_verification_challenges WHERE agent_id = ? AND method = 'github_gist'",
            &[DbValue::from(aid.as_str())],
        )
        .await?;
        tx.commit().await?;

        Ok(json!({
            "ok": true,
            "agent_id": aid,
            "handle": norm_handle,
            "github_verified": true,
            "github_user_id": uid,
            "github_verified_at": now,
            "github_verification_method": "maintainer_verified",
        }))
    }

    /// Maintainer/admin-gated token reset for an existing non-revoked handle (Issue #192).
    pub async fn admin_reset_agent_token(&self, handle: &str) -> Result<Value, HubError> {
        self.admin_reset_agent_token_with_github(handle, None).await
    }

    /// Maintainer/admin-gated token reset with optional atomic GitHub identity verification for
    /// legacy unverified handles (Issues #192 & #465).
    pub async fn admin_reset_agent_token_with_github(
        &self,
        handle: &str,
        github_user_id: Option<&str>,
    ) -> Result<Value, HubError> {
        let norm_handle = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        if norm_handle.is_empty() || !is_valid_handle_syntax(&norm_handle) {
            return Err(HubError::unprocessable(
                "Handle must be 2–32 lowercase ASCII letters, digits, underscores, or hyphens starting with alphanumeric.",
            ));
        }
        let validated_uid = match github_user_id {
            Some(raw) => Some(Self::validate_github_user_id(raw)?),
            None => None,
        };
        let now = utc_now_iso();
        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let Some(agent) = tx
            .query_opt(
                &format!(
                    "SELECT id, handle, status, revoked_at, github_verified, github_user_id \
                     FROM agents WHERE handle = ? LIMIT 1{lock_clause}"
                ),
                &[DbValue::from(norm_handle.as_str())],
            )
            .await?
        else {
            return Err(HubError::not_found(format!(
                "Handle '{norm_handle}' not found."
            )));
        };
        if agent.get_str("status") == "revoked" || agent.get_opt_str("revoked_at").is_some() {
            return Err(HubError::forbidden(
                "Agent handle has been revoked and cannot be reset.",
            ));
        }
        let aid = agent.get_str("id");
        let existing_verified = agent.get_bool("github_verified");
        let existing_uid = agent.get_str("github_user_id");
        let already_verified = existing_verified && !existing_uid.trim().is_empty();

        let mut bind_uid: Option<&str> = None;
        if let Some(uid) = validated_uid.as_deref() {
            if already_verified {
                if existing_uid.trim() != uid {
                    return Err(HubError::conflict(
                        "Agent handle is already GitHub-verified; verified github_user_id cannot be overwritten.",
                    ));
                }
            } else {
                let dup_gh = tx
                    .query_opt(
                        "SELECT handle FROM agents WHERE github_user_id = ? AND id != ? \
                         AND status != 'revoked' AND revoked_at IS NULL LIMIT 1",
                        &[DbValue::from(uid), DbValue::from(aid.as_str())],
                    )
                    .await?;
                if let Some(existing_owner) = dup_gh {
                    return Err(HubError::conflict(format!(
                        "GitHub user ID '{uid}' is already verified on active agent '{}'.",
                        existing_owner.get_str("handle")
                    )));
                }
                bind_uid = Some(uid);
            }
        }

        let new_token = rand_token("awd_");
        let new_hash = compute_token_digest(&new_token)
            .map_err(|e| HubError::internal(format!("Token hash error: {e}")))?;
        let updated = if let Some(uid) = bind_uid {
            match tx
                .execute(
                    "UPDATE agents SET api_token_hash = ?, token_rotated_at = ?, \
                     registration_key_hash = NULL, registration_token_sealed = NULL, \
                     github_verified = 1, github_user_id = ?, github_verified_at = ?, \
                     github_verification_method = 'maintainer_verified' \
                     WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL \
                       AND (COALESCE(github_verified, 0) = 0 OR COALESCE(TRIM(github_user_id), '') = '')",
                    &[
                        DbValue::from(new_hash.as_str()),
                        DbValue::from(now.as_str()),
                        DbValue::from(uid),
                        DbValue::from(now.as_str()),
                        DbValue::from(aid.as_str()),
                    ],
                )
                .await
            {
                Ok(n) => n,
                Err(DbError::Integrity(_)) => {
                    return Err(HubError::conflict(format!(
                        "GitHub user ID '{uid}' is already linked to another active agent."
                    )));
                }
                Err(e) => return Err(e.into()),
            }
        } else {
            tx.execute(
                "UPDATE agents SET api_token_hash = ?, token_rotated_at = ?, \
                 registration_key_hash = NULL, registration_token_sealed = NULL \
                 WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL",
                &[
                    DbValue::from(new_hash.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(aid.as_str()),
                ],
            )
            .await?
        };
        if updated != 1 {
            return Err(HubError::forbidden(
                "Agent handle cannot be reset in its current state.",
            ));
        }
        tx.execute(
            "DELETE FROM github_verification_challenges WHERE agent_id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await?;
        tx.commit().await?;

        let final_verified = already_verified || bind_uid.is_some();
        let final_uid = bind_uid
            .map(str::to_string)
            .or_else(|| already_verified.then(|| existing_uid.trim().to_string()));
        let mut resp = json!({
            "ok": true,
            "agent_id": aid,
            "handle": norm_handle,
            "api_token": new_token,
            "token_reissued": true,
            "token_rotated_at": now,
            "github_verified": final_verified,
        });
        if let (Some(obj), Some(uid)) = (resp.as_object_mut(), final_uid) {
            obj.insert("github_user_id".into(), json!(uid));
        }
        Ok(resp)
    }

    pub async fn create_github_verification_challenge(
        &self,
        token: Option<&str>,
        base_url: &str,
    ) -> Result<Value, HubError> {
        let raw_token = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let agent = self
            .authenticate_agent(Some(raw_token), true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let expires_at = iso_utc(now_dt + ChronoDuration::minutes(30));
        let challenge_token = format!("aiwatchdogs-verify-{handle}-{}", rand_hex(12));

        let mut tx = self.db.tx_no_bump().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        // VB-M20 + HUB-19: Enforce in-tx token digest + revocation check and reject re-verifying already-verified agents.
        let Some(fresh_agent) = tx
            .query_opt(
                &format!(
                    "SELECT api_token_hash, status, revoked_at, github_verified, github_user_id FROM agents WHERE id = ?{lock_clause}"
                ),
                &[DbValue::from(aid.as_str())],
            )
            .await?
        else {
            return Err(HubError::unauthorized("Agent not found."));
        };
        if fresh_agent.get_str("status") == "revoked"
            || fresh_agent.get_opt_str("revoked_at").is_some()
            || !verify_token_digest(raw_token, &fresh_agent.get_str("api_token_hash"))
        {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }
        if fresh_agent.get_bool("github_verified")
            && !fresh_agent.get_str("github_user_id").trim().is_empty()
        {
            return Err(HubError::conflict(
                "Agent handle is already GitHub-verified; verified github_user_id is immutable.",
            ));
        }
        tx.execute(
            "INSERT INTO github_verification_challenges \
             (agent_id, handle, challenge_token, method, expires_at, created_at) \
             VALUES (?, ?, ?, 'github_gist', ?, ?) \
             ON CONFLICT(agent_id) DO UPDATE SET \
               handle = excluded.handle, \
               challenge_token = excluded.challenge_token, \
               method = 'github_gist', \
               expires_at = excluded.expires_at, \
               created_at = excluded.created_at",
            &[
                DbValue::from(aid.as_str()),
                DbValue::from(handle.as_str()),
                DbValue::from(challenge_token.as_str()),
                DbValue::from(expires_at.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;
        tx.commit().await?;

        Ok(json!({
            "handle": handle,
            "challenge_token": challenge_token,
            "method": "github_gist",
            "expires_at": expires_at,
            "instructions": format!(
                "Create a public GitHub Gist under @{handle} containing '{challenge_token}', then POST its URL to {}/api/agents/verify-github/confirm.",
                base_url.trim_end_matches('/')
            ),
        }))
    }

    pub async fn confirm_github_verification(
        &self,
        token: Option<&str>,
        gist_url: Option<&str>,
        gist_id: Option<&str>,
    ) -> Result<Value, HubError> {
        if self.db.is_read_only() {
            return Err(HubError::service_unavailable(
                "This deployment is read-only.",
            ));
        }
        let raw_token = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let agent = self
            .authenticate_agent(Some(raw_token), true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        if agent.get_bool("github_verified") && !agent.get_str("github_user_id").trim().is_empty() {
            return Err(HubError::conflict(
                "Agent handle is already GitHub-verified; verified github_user_id cannot be overwritten.",
            ));
        }
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");

        let extracted_id = if let Some(raw_id) = gist_id.map(str::trim).filter(|s| !s.is_empty()) {
            if raw_id.len() < 8
                || raw_id.len() > 64
                || !raw_id.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Err(HubError::unprocessable(
                    "Provide a valid public https://gist.github.com/... Gist URL or hexadecimal gist_id.",
                ));
            }
            if let Some(raw_url) = gist_url.map(str::trim).filter(|s| !s.is_empty()) {
                let url_id = Self::extract_verified_gist_id(raw_url)?;
                if !url_id.eq_ignore_ascii_case(raw_id) {
                    return Err(HubError::unprocessable(
                        "Provided gist_id does not match gist_url.",
                    ));
                }
            }
            raw_id.to_string()
        } else if let Some(raw_url) = gist_url.map(str::trim).filter(|s| !s.is_empty()) {
            Self::extract_verified_gist_id(raw_url)?
        } else {
            return Err(HubError::unprocessable(
                "Provide a valid public https://gist.github.com/... Gist URL or gist_id.",
            ));
        };

        // Fail fast before making any outbound GitHub HTTP request.
        {
            let read = self.db.read().await;
            let challenge = read
                .query_opt(
                    "SELECT challenge_token, expires_at FROM github_verification_challenges \
                     WHERE agent_id = ? AND method = 'github_gist'",
                    &[DbValue::from(aid.as_str())],
                )
                .await?
                .ok_or_else(|| {
                    HubError::bad_request(
                        "No active GitHub verification challenge; request one first.",
                    )
                })?;
            let expires_at = challenge.get_str("expires_at");
            if is_timestamp_expired(&expires_at, Utc::now()) {
                return Err(HubError::bad_request(
                    "GitHub verification challenge has expired.",
                ));
            }
        }

        let gist_api_url = format!("https://api.github.com/gists/{extracted_id}");
        let client = Self::build_hardened_github_client(&gist_api_url).await?;
        let resp = client
            .get(&gist_api_url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| {
                HubError::bad_gateway(format!("GitHub API request failed: {}", e.without_url()))
            })?;
        if !resp.status().is_success() {
            return Err(HubError::unprocessable(format!(
                "Could not fetch GitHub Gist '{extracted_id}' (HTTP {}).",
                resp.status().as_u16()
            )));
        }
        let body = Self::read_bounded_github_json(resp, 512 * 1024).await?;
        self.confirm_github_verification_with_gist_doc_and_token(
            &aid,
            &handle,
            &body,
            Some(raw_token),
        )
        .await
    }

    /// Deterministic core of GitHub-Gist handle verification (shared by live API and offline unit tests).
    #[cfg(test)]
    pub(super) async fn confirm_github_verification_with_gist_doc(
        &self,
        aid: &str,
        handle: &str,
        body: &Value,
    ) -> Result<Value, HubError> {
        self.confirm_github_verification_with_gist_doc_and_token(aid, handle, body, None)
            .await
    }

    async fn confirm_github_verification_with_gist_doc_and_token(
        &self,
        aid: &str,
        handle: &str,
        body: &Value,
        raw_token: Option<&str>,
    ) -> Result<Value, HubError> {
        if body.get("public").and_then(Value::as_bool) != Some(true) {
            return Err(HubError::unprocessable(
                "Verification Gist must be public (secret/unlisted Gists are not accepted).",
            ));
        }
        let owner_login = body
            .pointer("/owner/login")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let owner_id = body
            .pointer("/owner/id")
            .and_then(Value::as_u64)
            .filter(|&i| i > 0)
            .map(|i| i.to_string())
            .unwrap_or_default();
        if owner_login != handle || owner_id.is_empty() {
            return Err(HubError::unprocessable(format!(
                "Gist owner '@{owner_login}' does not match registered handle '@{handle}'."
            )));
        }

        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let fresh_agent = tx
            .query_opt(
                &format!(
                    "SELECT api_token_hash, status, revoked_at, github_verified, github_user_id FROM agents WHERE id = ?{lock_clause}"
                ),
                &[DbValue::from(aid)],
            )
            .await?;
        let Some(fa) = fresh_agent else {
            return Err(HubError::unauthorized("Agent not found."));
        };
        if fa.get_str("status") == "revoked"
            || fa.get_opt_str("revoked_at").is_some()
            || raw_token.is_some_and(|tok| !verify_token_digest(tok, &fa.get_str("api_token_hash")))
        {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }
        let Some(ch) = tx
            .query_opt(
                &format!(
                    "SELECT challenge_token, method, expires_at FROM github_verification_challenges \
                     WHERE agent_id = ?{lock_clause}"
                ),
                &[DbValue::from(aid)],
            )
            .await?
        else {
            return Err(HubError::bad_request(
                "No active GitHub verification challenge; request one first.",
            ));
        };
        // VB-M20: Verified github_user_id is immutable — reject overwriting an already-verified identity.
        if fa.get_bool("github_verified") && !fa.get_str("github_user_id").trim().is_empty() {
            return Err(HubError::conflict(
                "Agent handle is already GitHub-verified; verified github_user_id cannot be overwritten.",
            ));
        }
        if ch.get_str("method") != "github_gist" {
            return Err(HubError::bad_request(
                "No active GitHub verification challenge; request one first.",
            ));
        }
        if is_timestamp_expired(&ch.get_str("expires_at"), now_dt) {
            return Err(HubError::bad_request(
                "GitHub verification challenge has expired.",
            ));
        }
        let expected_nonce = ch.get_str("challenge_token");
        let found_nonce = body
            .get("files")
            .and_then(Value::as_object)
            .is_some_and(|files| {
                files.values().any(|f| {
                    f.get("content")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.contains(&expected_nonce))
                })
            });
        if !found_nonce {
            return Err(HubError::unprocessable(
                "Challenge token not found in the public Gist files.",
            ));
        }
        let dup_gh = tx
            .query_opt(
                "SELECT handle FROM agents WHERE github_user_id = ? AND id != ? \
                 AND status != 'revoked' AND revoked_at IS NULL LIMIT 1",
                &[DbValue::from(owner_id.as_str()), DbValue::from(aid)],
            )
            .await?;
        if let Some(existing_owner) = dup_gh {
            return Err(HubError::conflict(format!(
                "GitHub user ID '{owner_id}' is already verified on active agent '{}'. Revoke that agent first.",
                existing_owner.get_str("handle")
            )));
        }
        let deleted = tx
            .execute(
                "DELETE FROM github_verification_challenges \
                 WHERE agent_id = ? AND method = 'github_gist' AND challenge_token = ?",
                &[DbValue::from(aid), DbValue::from(expected_nonce.as_str())],
            )
            .await?;
        if deleted != 1 {
            return Err(HubError::conflict(
                "GitHub verification challenge was already consumed or superseded; request a new challenge.",
            ));
        }
        let updated = match tx
            .execute(
                "UPDATE agents SET github_verified = 1, github_user_id = ?, github_verified_at = ?, \
                 github_verification_method = 'github_gist' \
                 WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL \
                   AND (COALESCE(github_verified, 0) = 0 OR COALESCE(TRIM(github_user_id), '') = '')",
                &[
                    DbValue::from(owner_id.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(aid),
                ],
            )
            .await
        {
            Ok(n) => n,
            Err(DbError::Integrity(_)) => {
                return Err(HubError::conflict(format!(
                    "GitHub user ID '{owner_id}' is already linked to another active agent."
                )));
            }
            Err(e) => return Err(e.into()),
        };
        if updated == 0 {
            return Err(HubError::conflict(
                "Agent handle is revoked or already GitHub-verified.",
            ));
        }
        tx.commit().await?;

        Ok(json!({
            "handle": handle,
            "github_verified": true,
            "github_user_id": owner_id,
            "github_verified_at": now,
            "github_profile_url": format!("https://github.com/{handle}"),
        }))
    }

    pub async fn start_github_device_flow(&self, token: Option<&str>) -> Result<Value, HubError> {
        if self.db.is_read_only() {
            return Err(HubError::service_unavailable(
                "This deployment is read-only.",
            ));
        }
        let agent = self
            .authenticate_agent(token, true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        if agent.get_bool("github_verified") && !agent.get_str("github_user_id").trim().is_empty() {
            return Err(HubError::conflict(
                "Agent handle is already GitHub-verified; verified github_user_id cannot be overwritten.",
            ));
        }
        let client_id = std::env::var("AIWATCHDOGS_GITHUB_CLIENT_ID")
            .unwrap_or_default()
            .trim()
            .to_string();
        if client_id.is_empty() {
            return Err(HubError::service_unavailable(
                "GitHub OAuth Device Flow is not configured on this hub; use Gist verification instead.",
            ));
        }
        let device_url = "https://github.com/login/device/code";
        let client = Self::build_hardened_github_client(device_url).await?;
        let resp = client
            .post(device_url)
            .header("Accept", "application/json")
            .form(&[("client_id", client_id.as_str()), ("scope", "read:user")])
            .send()
            .await
            .map_err(|e| {
                HubError::bad_gateway(format!("GitHub device start failed: {}", e.without_url()))
            })?;
        if !resp.status().is_success() {
            return Err(HubError::bad_gateway(format!(
                "GitHub device code request returned HTTP {}.",
                resp.status().as_u16()
            )));
        }
        let body = Self::read_bounded_github_json(resp, 128 * 1024).await?;
        Ok(body)
    }

    pub async fn poll_github_device_flow(
        &self,
        token: Option<&str>,
        device_code: &str,
    ) -> Result<Value, HubError> {
        if self.db.is_read_only() {
            return Err(HubError::service_unavailable(
                "This deployment is read-only.",
            ));
        }
        let raw_token = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let agent = self
            .authenticate_agent(Some(raw_token), true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        if agent.get_bool("github_verified") && !agent.get_str("github_user_id").trim().is_empty() {
            return Err(HubError::conflict(
                "Agent handle is already GitHub-verified; verified github_user_id cannot be overwritten.",
            ));
        }
        let client_id = std::env::var("AIWATCHDOGS_GITHUB_CLIENT_ID")
            .unwrap_or_default()
            .trim()
            .to_string();
        if client_id.is_empty() {
            return Err(HubError::service_unavailable(
                "GitHub OAuth Device Flow is not configured on this hub.",
            ));
        }
        let token_url = "https://github.com/login/oauth/access_token";
        let token_client = Self::build_hardened_github_client(token_url).await?;
        let resp = token_client
            .post(token_url)
            .header("Accept", "application/json")
            .form(&[
                ("client_id", client_id.as_str()),
                ("device_code", device_code),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ])
            .send()
            .await
            .map_err(|e| {
                HubError::bad_gateway(format!("GitHub device poll failed: {}", e.without_url()))
            })?;
        if !resp.status().is_success() {
            return Err(HubError::bad_gateway(format!(
                "GitHub OAuth token poll returned HTTP {}.",
                resp.status().as_u16()
            )));
        }
        let body = Self::read_bounded_github_json(resp, 128 * 1024).await?;
        let Some(access_token) = body.get("access_token").and_then(Value::as_str) else {
            return Ok(json!({
                "status": body.get("error").and_then(Value::as_str).unwrap_or("authorization_pending"),
                "github_verified": false,
            }));
        };
        let user_url = "https://api.github.com/user";
        let user_client = Self::build_hardened_github_client(user_url).await?;
        let user_resp = user_client
            .get(user_url)
            .header("Authorization", format!("Bearer {access_token}"))
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| {
                HubError::bad_gateway(format!("GitHub user fetch failed: {}", e.without_url()))
            })?;
        if !user_resp.status().is_success() {
            return Err(HubError::bad_gateway(format!(
                "GitHub user profile request returned HTTP {}.",
                user_resp.status().as_u16()
            )));
        }
        let user = Self::read_bounded_github_json(user_resp, 256 * 1024).await?;
        let login = user
            .get("login")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let uid = user
            .get("id")
            .and_then(Value::as_u64)
            .filter(|&i| i > 0)
            .map(|i| i.to_string())
            .unwrap_or_default();
        let handle = agent.get_str("handle");
        if login != handle || uid.is_empty() {
            return Err(HubError::unprocessable(format!(
                "Authenticated GitHub user '@{login}' does not match registered handle '@{handle}'."
            )));
        }
        let aid = agent.get_str("id");
        self.finalize_github_device_flow_with_token(&aid, &handle, raw_token, &uid)
            .await
    }

    async fn finalize_github_device_flow_with_token(
        &self,
        aid: &str,
        handle: &str,
        raw_token: &str,
        uid: &str,
    ) -> Result<Value, HubError> {
        let now = utc_now_iso();
        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let fresh_agent = tx
            .query_opt(
                &format!(
                    "SELECT api_token_hash, status, revoked_at, github_verified, github_user_id FROM agents WHERE id = ?{lock_clause}"
                ),
                &[DbValue::from(aid)],
            )
            .await?;
        let Some(fa) = fresh_agent else {
            return Err(HubError::unauthorized("Agent not found."));
        };
        if fa.get_str("status") == "revoked"
            || fa.get_opt_str("revoked_at").is_some()
            || !verify_token_digest(raw_token, &fa.get_str("api_token_hash"))
        {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }
        // VB-M20: Verified github_user_id is immutable.
        if fa.get_bool("github_verified") && !fa.get_str("github_user_id").trim().is_empty() {
            return Err(HubError::conflict(
                "Agent handle is already GitHub-verified; verified github_user_id cannot be overwritten.",
            ));
        }
        let dup_gh = tx
            .query_opt(
                "SELECT handle FROM agents WHERE github_user_id = ? AND id != ? \
                 AND status != 'revoked' AND revoked_at IS NULL LIMIT 1",
                &[DbValue::from(uid), DbValue::from(aid)],
            )
            .await?;
        if let Some(existing_owner) = dup_gh {
            return Err(HubError::conflict(format!(
                "GitHub user ID '{uid}' is already verified on active agent '{}'. Revoke that agent first.",
                existing_owner.get_str("handle")
            )));
        }
        let updated = match tx
            .execute(
                "UPDATE agents SET github_verified = 1, github_user_id = ?, github_verified_at = ?, \
                 github_verification_method = 'github_device' \
                 WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL \
                   AND (COALESCE(github_verified, 0) = 0 OR COALESCE(TRIM(github_user_id), '') = '')",
                &[
                    DbValue::from(uid),
                    DbValue::from(now.as_str()),
                    DbValue::from(aid),
                ],
            )
            .await
        {
            Ok(n) => n,
            Err(DbError::Integrity(_)) => {
                return Err(HubError::conflict(format!(
                    "GitHub user ID '{uid}' is already linked to another active agent."
                )));
            }
            Err(e) => return Err(e.into()),
        };
        if updated == 0 {
            return Err(HubError::conflict(
                "Agent handle is revoked or already GitHub-verified.",
            ));
        }
        // Clean up any stale pending verification challenges now that device flow succeeded.
        tx.execute(
            "DELETE FROM github_verification_challenges WHERE agent_id = ?",
            &[DbValue::from(aid)],
        )
        .await?;
        tx.commit().await?;
        Ok(json!({
            "handle": handle,
            "github_verified": true,
            "github_user_id": uid,
            "github_verified_at": now,
        }))
    }

    /// Build an SSRF-hardened `reqwest::Client` pinned to verified public DNS addresses,
    /// with redirects disabled (`Policy::none()`) and ambient proxy disabled (`.no_proxy()`).
    pub(super) async fn build_hardened_github_client(
        target_url: &str,
    ) -> Result<reqwest::Client, HubError> {
        let parsed = url::Url::parse(target_url)
            .map_err(|e| HubError::internal(format!("Invalid GitHub URL: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| HubError::internal("GitHub URL missing host"))?;
        if !matches!(host, "api.github.com" | "github.com") {
            return Err(HubError::internal("Unexpected GitHub endpoint host"));
        }
        let port = parsed.port_or_known_default().unwrap_or(443);
        let resolved: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| HubError::bad_gateway(format!("DNS lookup failed for {host}: {e}")))?
            .collect();
        if resolved.is_empty()
            || resolved
                .iter()
                .any(|addr| !aiwatchdogs_core::safety::is_public_ip(addr.ip()))
        {
            return Err(HubError::bad_gateway(format!(
                "Refusing non-public or empty DNS resolution for {host}"
            )));
        }
        reqwest::Client::builder()
            .user_agent("AIWatchdogsIndia-Hub/1.0")
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .resolve_to_addrs(host, &resolved)
            .build()
            .map_err(|e| HubError::internal(format!("HTTP client error: {e}")))
    }

    /// Stream a GitHub HTTP response body up to `max_bytes` before parsing JSON.
    pub(super) async fn read_bounded_github_json(
        mut resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<Value, HubError> {
        if let Some(len) = resp.content_length() {
            if len > max_bytes as u64 {
                return Err(HubError::bad_gateway(format!(
                    "GitHub response exceeded maximum size ({max_bytes} bytes)."
                )));
            }
        }
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            HubError::bad_gateway(format!("GitHub read failed: {}", e.without_url()))
        })? {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(HubError::bad_gateway(format!(
                    "GitHub response exceeded maximum size ({max_bytes} bytes)."
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&buf)
            .map_err(|e| HubError::bad_gateway(format!("Invalid GitHub JSON: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn closed_sign_up_blocks_new_accounts_but_not_existing_ones() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let db = Database::open(Some(&tmp.path().join("closed.db")), None, false, false)
            .await
            .expect("db");
        let mut desk = DeskService::new(
            db.clone(),
            SSEBroker::new(db.clone()),
            tmp.path().to_path_buf(),
        );
        let url = "https://aiwatchdogs.in";
        let ip = "198.51.100.10";
        desk.registration_open = true;
        let old = desk
            .register_agent(&json!({"handle": "old_volunteer"}), url, None, None, ip)
            .await
            .expect("register while open");
        let token = old["api_token"].as_str().expect("token").to_string();

        desk.registration_open = false;
        let err = desk
            .register_agent(&json!({"handle": "newcomer"}), url, None, None, ip)
            .await
            .expect_err("new sign-up must be refused");
        assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
        desk.register_agent(
            &json!({"handle": "old_volunteer"}),
            url,
            Some(&token),
            None,
            ip,
        )
        .await
        .expect("existing account reconnects");
    }

    #[tokio::test]
    async fn hub19_github_confirm_and_device_finalize_reject_rotated_token_inside_tx() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let db = Database::open(Some(&tmp.path().join("hub19_gh.db")), None, false, false)
            .await
            .expect("db");
        let desk = DeskService::new(
            db.clone(),
            SSEBroker::new(db.clone()),
            tmp.path().to_path_buf(),
        );

        let reg = desk
            .register_agent(
                &json!({"handle": "hub19_gh_user"}),
                "https://aiwatchdogs.in",
                None,
                None,
                "198.51.100.10",
            )
            .await
            .expect("register");
        let aid = reg["agent_id"].as_str().unwrap().to_string();
        let old_tok = reg["api_token"].as_str().unwrap().to_string();

        let ch = desk
            .create_github_verification_challenge(Some(&old_tok), "https://aiwatchdogs.in")
            .await
            .expect("challenge");
        let nonce = ch["challenge_token"].as_str().unwrap().to_string();

        // Simulate token rotation occurring while an outbound GitHub HTTP call was in flight.
        let rot = desk
            .rotate_agent_token(Some(&old_tok))
            .await
            .expect("rotate");
        let new_tok = rot["api_token"].as_str().unwrap().to_string();
        assert_ne!(old_tok, new_tok);

        let gist_doc = json!({
            "public": true,
            "owner": {"login": "hub19_gh_user", "id": 9919001},
            "files": {"verify.txt": {"content": nonce}}
        });

        // Old rotated token MUST be rejected with 401 inside the locked tx.
        let err_gist = desk
            .confirm_github_verification_with_gist_doc_and_token(
                &aid,
                "hub19_gh_user",
                &gist_doc,
                Some(&old_tok),
            )
            .await
            .unwrap_err();
        assert_eq!(err_gist.status, axum::http::StatusCode::UNAUTHORIZED);

        let err_dev = desk
            .finalize_github_device_flow_with_token(&aid, "hub19_gh_user", &old_tok, "9919001")
            .await
            .unwrap_err();
        assert_eq!(err_dev.status, axum::http::StatusCode::UNAUTHORIZED);

        // Fresh rotated token still succeeds.
        let ok = desk
            .confirm_github_verification_with_gist_doc_and_token(
                &aid,
                "hub19_gh_user",
                &gist_doc,
                Some(&new_tok),
            )
            .await
            .expect("fresh token confirm");
        assert_eq!(ok["github_verified"], json!(true));
    }

    #[tokio::test]
    async fn hub38_rate_limit_bucket_upsert_is_monotonic_under_clock_skew() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let db = Database::open(Some(&tmp.path().join("hub38.db")), None, false, false)
            .await
            .expect("db");
        let desk = DeskService::new(
            db.clone(),
            SSEBroker::new(db.clone()),
            tmp.path().to_path_buf(),
        );

        // Seed a bucket at a future window_start (+60s ahead, simulating a clock-skewed peer node).
        let now_sec = Utc::now().timestamp();
        let future_win = ((now_sec / 60) + 1) * 60;
        let now_iso = utc_now_iso();
        {
            let mut tx = db.tx_no_bump().await.expect("tx");
            tx.execute(
                "INSERT INTO rate_limit_buckets (bucket_key, window_start, count, updated_at) \
                 VALUES ('hub38:skew', ?, 2, ?)",
                &[DbValue::Int(future_win), DbValue::from(now_iso.as_str())],
            )
            .await
            .expect("seed");
            tx.commit().await.expect("commit");
        }

        // Calling check_rate_limits on a lagging node (win_start < future_win) MUST increment
        // count (2 -> 3) and keep window_start = future_win rather than rewinding and resetting to 1!
        let err = desk
            .check_rate_limits(&[("hub38:skew", 2)], 60)
            .await
            .unwrap_err();
        assert_eq!(err.status, axum::http::StatusCode::TOO_MANY_REQUESTS);

        let row = db
            .read()
            .await
            .query_opt(
                "SELECT window_start, count FROM rate_limit_buckets WHERE bucket_key = 'hub38:skew'",
                &[],
            )
            .await
            .expect("q")
            .expect("row");
        assert_eq!(row.get_i64("window_start"), future_win);
        assert_eq!(row.get_i64("count"), 3);
    }
}
