use super::*;

/// Completed work may be relabelled, but the bytes, selection and project
/// behind an existing result must remain available for review. Slug renames
/// keep their mission ID. A new assignment needs a new ID.
fn changes_completed_assignment(
    current: &DbRow,
    mission_id: &str,
    method: &str,
    task_type: &str,
    payload: &str,
) -> bool {
    if current.get_str("mission_id") != mission_id
        || current.get_str("methodology_code") != method
        || current.get_str("task_type") != task_type
    {
        return true;
    }
    let original = current.get_str("payload_json");
    if original == payload {
        return false;
    }
    let (Ok(mut old), Ok(mut new)) = (
        serde_json::from_str::<Value>(&original),
        serde_json::from_str::<Value>(payload),
    ) else {
        return true;
    };
    // Allow withdrawing a P9 delay without replacing completed evidence.
    // A different non-null duration, a new date or a changed source is still
    // a revision and must pass the normal completed-assignment guard.
    let withdrawn_delay = method == "P9"
        && new
            .pointer("/context/auditing_government_exams/delay_days")
            .is_some_and(Value::is_null);
    // Preserve the explicit exam dashboard correction contract (including
    // a withdrawn count) on both legacy flat and nested P9 manifests.
    let clear_exam_metadata = |obj: &mut Map<String, Value>| {
        for key in [
            "affected_candidates_count",
            "affected_candidates_basis",
            "cohort_dedup_key",
        ] {
            obj.remove(key);
        }
    };
    for value in [&mut old, &mut new] {
        if let Some(obj) = value.as_object_mut() {
            for key in ["cohort", "description", "known_caveats"] {
                obj.remove(key);
            }
            clear_exam_metadata(obj);
        }
        if let Some(spec) = value
            .pointer_mut("/context/auditing_government_exams")
            .and_then(Value::as_object_mut)
        {
            clear_exam_metadata(spec);
            if withdrawn_delay {
                spec.remove("delay_days");
            }
        }
    }
    if method == "P10" {
        accept_withheld_names(&mut old, &new);
    }
    // Includes UB1 stage/line identity, primary and secondary pins, page
    // ranges, filters and selectors from all other methodologies.
    old != new
}

/// Let a manifest take private people's names out of a completed P10 task. Only withholding
/// counts: any other change to the same fields is still a revision of completed evidence.
fn accept_withheld_names(old: &mut Value, new: &Value) {
    const SPEC: &str = "/context/innocent_but_locked_up";
    let (Some(old), Some(new)) = (
        old.pointer_mut(SPEC).and_then(Value::as_object_mut),
        new.pointer(SPEC).and_then(Value::as_object),
    ) else {
        return;
    };
    for key in [
        "case_title",
        "acquittal_quote",
        "non_release_reason",
        "contempt_quote",
        "judicial_direction_summary",
    ] {
        let withheld = new.get(key).and_then(Value::as_str).is_some_and(|s| {
            s.contains("(names withheld)") || s.starts_with("Quoted text withheld because")
        });
        if withheld && old.contains_key(key) {
            old.insert(key.to_string(), new[key].clone());
        }
    }
    for key in [
        "custody_order_evidence_tokens",
        "contempt_or_outcome_evidence_tokens",
    ] {
        let (Some(Value::Array(before)), Some(Value::Array(after))) = (old.get(key), new.get(key))
        else {
            continue;
        };
        // A shortened token is still verbatim text from the same document.
        let kept = |token: &Value| {
            token.as_str().is_some_and(|t| {
                before
                    .iter()
                    .any(|b| b.as_str().is_some_and(|b| b.contains(t)))
            })
        };
        if after.iter().all(kept) {
            old.insert(key.to_string(), new[key].clone());
        }
    }
}

impl DeskService {
    // -----------------------------------------------------------------------
    // Project Catalog Sync
    // -----------------------------------------------------------------------

    /// Load and sync project manifests from `projects_dir` transactionally, preserving completed
    /// UB1 stage-aware lines, never archiving files that merely failed validation, handling
    /// cross-mission task transfer & `is_hub_spawned_task`, and safely updating active leases.
    /// Lightweight header-only hydration of `slug_aliases` and `project_codes` without loading tasks.
    pub fn hydrate_project_headers(&self, projects_dir: &Path) -> usize {
        if !projects_dir.is_dir() {
            return 0;
        }
        // VE-08(1): Load ALL non-archived project headers (`active`, `paused`, `needs_data`)
        // using `_catalog_index.json` when fresh (0 manifest reads) or single-pass scan fallback,
        // and preserve canonical project code defaults so fast-path hydration never drops aliases/codes.
        let headers = try_fingerprint_and_headers(projects_dir)
            .map(|(_, h)| h)
            .unwrap_or_else(|_| list_project_headers(projects_dir));
        let mut new_aliases = HashMap::new();
        let mut new_codes: HashMap<String, String> = CANONICAL_PROJECT_CODES
            .iter()
            .map(|(slug, code)| ((*slug).to_string(), (*code).to_string()))
            .collect();
        for h in &headers {
            if let Some(ref code) = h.project_code {
                new_codes.insert(h.slug.clone(), code.clone());
            }
            for old in &h.formerly {
                new_aliases.insert(old.clone(), h.slug.clone());
            }
        }
        *self.slug_aliases.write() = new_aliases;
        *self.project_codes.write() = new_codes;
        *self.auto_project_codes_cache.write() = None;
        headers.len()
    }

    /// Source slugs are `{project}-{source_id}`. Prefixes alone are ambiguous:
    /// archiving "portal" must not remove the sources of "portal-src-district".
    async fn prune_project_sources(
        tx: &mut DbTx<'_>,
        slug: &str,
        keep: &[String],
    ) -> Result<(), DbError> {
        let keep: HashSet<_> = keep.iter().map(String::as_str).collect();
        let stale: Vec<_> = tx
            .query_all(
                "SELECT id FROM public_sources WHERE slug = ? || '-' || id AND id LIKE 'src-%'",
                &[DbValue::from(slug)],
            )
            .await?
            .into_iter()
            .map(|r| r.get_str("id"))
            .filter(|id| !keep.contains(id.as_str()))
            .map(DbValue::from)
            .collect();
        for chunk in stale.chunks(200) {
            let ph = vec!["?"; chunk.len()].join(", ");
            tx.execute(
                &format!(
                    "UPDATE evidence_artifacts SET source_id = NULL WHERE source_id IN ({ph})"
                ),
                chunk,
            )
            .await?;
            tx.execute(
                &format!("DELETE FROM public_sources WHERE id IN ({ph})"),
                chunk,
            )
            .await?;
        }
        Ok(())
    }

    /// A failure is evidence about the inputs that were tried. Keep it on
    /// metadata changes and on tasks held for review. Never clear the separate
    /// exclusion list, which encodes participant independence.
    pub(super) async fn apply_idle_definition_on_tx(
        tx: &mut DbTx<'_>,
        tid: &str,
        revision: &Value,
        inputs_changed: bool,
        now: &str,
    ) -> Result<u64, DbError> {
        let reset = if inputs_changed {
            "permanent_fail_handles_json = CASE WHEN status = 'quarantined' THEN permanent_fail_handles_json ELSE '[]' END, \
             handle_cooldowns_json = CASE WHEN status = 'quarantined' THEN handle_cooldowns_json ELSE '{}' END, \
             attempt_count = CASE WHEN status = 'quarantined' THEN attempt_count ELSE 0 END, \
             retry_count = CASE WHEN status = 'quarantined' THEN retry_count ELSE 0 END, \
             progress_pct = CASE WHEN status = 'quarantined' THEN progress_pct ELSE 0 END, \
             last_release_note = CASE WHEN status = 'quarantined' THEN last_release_note ELSE '' END, \
             available_at = CASE WHEN status = 'quarantined' THEN available_at ELSE NULL END,"
        } else {
            ""
        };
        let text = |key: &str| DbValue::from(revision.get(key).and_then(Value::as_str));
        tx.execute(
            &format!(
                "UPDATE tasks SET {reset} \
                 mission_id = COALESCE(?, mission_id), mission_slug = COALESCE(?, mission_slug), \
                 title = COALESCE(?, title), instructions = COALESCE(?, instructions), \
                 payload_json = COALESCE(?, payload_json), methodology_code = COALESCE(?, methodology_code), \
                 task_type = COALESCE(?, task_type), dataset_key = COALESCE(?, dataset_key), \
                 financial_quantity_type = COALESCE(?, financial_quantity_type), work_type = COALESCE(?, work_type), \
                 estimated_tokens = ?, estimate_basis = COALESCE(?, estimate_basis), \
                 status = CASE WHEN status = 'retired' THEN 'queued' ELSE status END, \
                 pending_sync_json = NULL, updated_at = ? \
                 WHERE id = ? AND status IN ('queued', 'retired', 'quarantined')"
            ),
            &[
                text("mission_id"), text("mission_slug"), text("title"), text("instructions"),
                text("payload_json"), text("methodology_code"), text("task_type"), text("dataset_key"),
                text("financial_quantity_type"), text("work_type"),
                DbValue::from(revision.get("estimated_tokens").and_then(Value::as_i64)),
                text("estimate_basis"), DbValue::from(now), DbValue::from(tid),
            ],
        ).await
    }

    pub async fn sync_projects_from_dir(&self, projects_dir: &Path) -> Result<Value, HubError> {
        if !projects_dir.is_dir() {
            let msg = format!(
                "Projects directory missing or not a directory: {}",
                projects_dir.display()
            );
            self.record_catalog_sync_error(&msg);
            return Err(HubError::internal(msg));
        }

        // D-79 + HUB-26: Fail closed if projects_dir is unreadable instead of treating it as an empty
        // catalog, and run synchronous filesystem/JSON I/O inside `spawn_blocking` so Tokio async
        // worker threads serving live HTTP traffic are never stalled.
        let projects_dir_owned = projects_dir.to_path_buf();
        let (fp_hex, headers) = match tokio::task::spawn_blocking(move || {
            try_fingerprint_and_headers(&projects_dir_owned)
        })
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                self.record_catalog_sync_error(&err);
                return Err(HubError::internal(err));
            }
            Err(join_err) => {
                let msg = format!("Project header scan task failed: {join_err}");
                self.record_catalog_sync_error(&msg);
                return Err(HubError::internal(msg));
            }
        };
        let hydrate_headers_only = |headers: &[aiwatchdogs_projects::ProjectHeader],
                                    empty_err: Option<&str>| {
            let mut new_aliases = HashMap::new();
            let mut new_codes: HashMap<String, String> = CANONICAL_PROJECT_CODES
                .iter()
                .map(|(slug, code)| ((*slug).to_string(), (*code).to_string()))
                .collect();
            for h in headers {
                if let Some(ref code) = h.project_code {
                    new_codes.insert(h.slug.clone(), code.clone());
                }
                for old in &h.formerly {
                    new_aliases.insert(old.clone(), h.slug.clone());
                }
            }
            *self.slug_aliases.write() = new_aliases;
            *self.project_codes.write() = new_codes;
            *self.auto_project_codes_cache.write() = None;
            let mut ch = self.catalog_health.write();
            ch.attempted = true;
            ch.synced = headers.len();
            ch.invalid = 0;
            ch.ok = !headers.is_empty();
            ch.last_error = if headers.is_empty() {
                empty_err.map(ToString::to_string)
            } else {
                None
            };
        };
        // The version column is a 32-bit integer on PostgreSQL. Keep the
        // complete digest in the text key instead of truncating it to 28 bits.
        let sync_key = format!("rust-project-files-v3:{fp_hex}");

        // Fast-path: in read-only mode OR when Neon/SQLite already synced the exact same
        // on-disk manifest fingerprint, hydrate only lightweight headers (~18 MB RSS, ~50ms).
        let already_synced = if self.db.is_read_only() {
            true
        } else {
            let conn = self.db.read().await;
            let state_matches = conn
                .query_opt(
                    "SELECT version FROM seed_state WHERE key = ?",
                    &[DbValue::from(sync_key.as_str())],
                )
                .await?
                .is_some();
            if !state_matches || headers.is_empty() {
                false
            } else {
                let missions: HashMap<_, _> = conn
                    .query_all(
                        "SELECT slug, status FROM missions WHERE is_community_project = 1 \
                     AND COALESCE(listing_source, 'manual') != 'auto' AND status != 'archived'",
                        &[],
                    )
                    .await?
                    .into_iter()
                    .map(|row| (row.get_str("slug"), row.get_str("status")))
                    .collect();
                missions.len() == headers.len()
                    && headers
                        .iter()
                        .all(|h| missions.get(&h.slug) == Some(&h.status))
                    && conn
                        .query_opt("SELECT 1 AS present FROM public_sources LIMIT 1", &[])
                        .await?
                        .is_some()
            }
        };

        if already_synced {
            hydrate_headers_only(
                &headers,
                Some("No active projects found during fast-path hydration."),
            );
            return Ok(json!({
                "synced": headers.len(),
                "invalid": 0,
                "cached_fingerprint": true,
                "read_only": self.db.is_read_only(),
            }));
        }

        // VB-M30 + HUB-26: On PostgreSQL, do a brief non-blocking probe of the advisory lock
        // BEFORE reading 68+ MiB of manifests (releasing the probe tx immediately so no DB
        // connection stays idle-in-transaction during manifest parsing!).
        if self.db.is_postgres() {
            let mut probe_tx = self.db.tx_no_bump().await?;
            let probe_locked = probe_tx
                .query_opt(
                    "SELECT pg_try_advisory_xact_lock(?) AS locked",
                    &[DbValue::Int(PG_PROJECT_SYNC_ADVISORY_LOCK_KEY)],
                )
                .await?
                .map(|r| r.get_bool("locked"))
                .unwrap_or(true);
            drop(probe_tx);
            if !probe_locked {
                hydrate_headers_only(&headers, None);
                return Ok(json!({
                    "synced": headers.len(),
                    "invalid": 0,
                    "skipped_lock_busy": true,
                }));
            }
        }

        // HUB-26: Parse & validate 68+ MiB of project manifests in `spawn_blocking` strictly
        // OUTSIDE any open DB transaction so HTTP workers and PG pool connections are never stalled.
        let load_dir = projects_dir.to_path_buf();
        let loaded = match tokio::task::spawn_blocking(move || try_load_projects(&load_dir)).await {
            Ok(Ok(l)) => l,
            Ok(Err(err)) => {
                self.record_catalog_sync_error(&err);
                return Err(HubError::internal(err));
            }
            Err(join_err) => {
                let msg = format!("Project catalog loader task failed: {join_err}");
                self.record_catalog_sync_error(&msg);
                return Err(HubError::internal(msg));
            }
        };
        // D-77 / D-79 / F014: If manifest files fail validation OR an existing non-empty DB catalog
        // encounters an empty projects_dir (0 valid manifests), refuse to wipe/archive projects!
        if loaded.valid.is_empty() && !loaded.all_present_stems.is_empty() {
            let msg = format!(
                "Project catalog failed validation: 0 valid, {} invalid manifest(s) in '{}'.",
                loaded.invalid.len(),
                projects_dir.display()
            );
            {
                let mut ch = self.catalog_health.write();
                ch.attempted = true;
                ch.ok = false;
                ch.synced = 0;
                ch.invalid = loaded.invalid.len();
                ch.last_error = Some(msg.clone());
            }
            return Err(HubError::internal(msg));
        }
        if loaded.valid.is_empty() {
            let existing_active = self
                .db
                .read()
                .await
                .query_opt(
                    "SELECT COUNT(*) AS c FROM missions WHERE is_community_project = 1 AND COALESCE(listing_source, 'manual') != 'auto' AND status != 'archived'",
                    &[],
                )
                .await
                .ok()
                .flatten()
                .map(|r| r.get_i64("c"))
                .unwrap_or(0);
            if existing_active > 0 {
                let msg = format!(
                    "Refusing to archive {existing_active} active community project(s): '{}' yielded 0 valid manifests.",
                    projects_dir.display()
                );
                {
                    let mut ch = self.catalog_health.write();
                    ch.attempted = true;
                    ch.ok = false;
                    ch.synced = 0;
                    ch.invalid = loaded.invalid.len();
                    ch.last_error = Some(msg.clone());
                }
                return Err(HubError::internal(msg));
            }
        }
        let invalid_mission_ids: HashSet<String> =
            loaded.invalid_present_mission_ids().into_iter().collect();

        // F046 + VB-M30: Stage new slug aliases and project codes (seeded with CANONICAL_PROJECT_CODES)
        // in local maps and swap them into `self` ONLY AFTER `tx.commit().await?` succeeds.
        let mut all_manifest_task_ids: HashSet<String> = HashSet::new();
        let mut staged_aliases: HashMap<String, String> = HashMap::new();
        let mut staged_codes: HashMap<String, String> = CANONICAL_PROJECT_CODES
            .iter()
            .map(|(slug, code)| ((*slug).to_string(), (*code).to_string()))
            .collect();
        for pf in &loaded.valid {
            let slug = pf.slug().to_string();
            let status_low = pf
                .data
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("active")
                .trim()
                .to_ascii_lowercase();
            if status_low != "archived" {
                if let Some(code) = pf.project_code().or_else(|| {
                    aiwatchdogs_projects::canonical_project_code(&slug).map(ToString::to_string)
                }) {
                    staged_codes.insert(slug.clone(), code);
                }
                for old in former_slugs(&pf.data) {
                    staged_aliases.insert(old, slug.clone());
                }
            }
            if let Some(arr) = pf.data.get("tasks").and_then(Value::as_array) {
                for t in arr {
                    if let Some(raw_tid) = t.get("id").and_then(Value::as_str) {
                        all_manifest_task_ids.insert(project_task_id(raw_tid));
                    }
                }
            }
        }

        let now = utc_now_iso();
        let mut tx = self.db.tx().await?;
        if tx.is_postgres() {
            let locked = tx
                .query_opt(
                    "SELECT pg_try_advisory_xact_lock(?) AS locked",
                    &[DbValue::Int(PG_PROJECT_SYNC_ADVISORY_LOCK_KEY)],
                )
                .await?
                .map(|r| r.get_bool("locked"))
                .unwrap_or(true);
            if !locked {
                hydrate_headers_only(&headers, None);
                return Ok(json!({
                    "synced": headers.len(),
                    "invalid": 0,
                    "skipped_lock_busy": true,
                }));
            }
            // Re-check `seed_state` under the advisory lock so a peer that finished syncing
            // while we parsed manifests in `spawn_blocking` prevents redundant DB writes.
            let state_matches_under_lock = tx
                .query_opt(
                    "SELECT version FROM seed_state WHERE key = ?",
                    &[DbValue::from(sync_key.as_str())],
                )
                .await?
                .is_some();
            if state_matches_under_lock && !headers.is_empty() {
                let missions: HashMap<_, _> = tx
                    .query_all(
                        "SELECT slug, status FROM missions WHERE is_community_project = 1 \
                         AND COALESCE(listing_source, 'manual') != 'auto' AND status != 'archived'",
                        &[],
                    )
                    .await?
                    .into_iter()
                    .map(|row| (row.get_str("slug"), row.get_str("status")))
                    .collect();
                let still_synced = missions.len() == headers.len()
                    && headers
                        .iter()
                        .all(|h| missions.get(&h.slug) == Some(&h.status))
                    && tx
                        .query_opt("SELECT 1 AS present FROM public_sources LIMIT 1", &[])
                        .await?
                        .is_some();
                if still_synced {
                    drop(tx);
                    hydrate_headers_only(
                        &headers,
                        Some("No active projects found during fast-path hydration."),
                    );
                    return Ok(json!({
                        "synced": headers.len(),
                        "invalid": 0,
                        "cached_fingerprint": true,
                        "read_only": self.db.is_read_only(),
                    }));
                }
            }
        }

        struct DeferredMissionMeta {
            actual_mid: String,
            slug: String,
            title: String,
            summary: String,
            pillar: String,
            method: String,
            jurisdiction: String,
            authority: String,
            statutory_anchors_json: String,
            status_val: String,
            priority: i64,
            qty_type: String,
            pb_name: String,
            pb_handle: String,
            pb_url: String,
            project_sources_json: String,
            project_scope_json: String,
            enlisted_pr_url: String,
            planned_tasks_json: String,
            sources: Value,
            is_newly_inserted: bool,
            renamed_from: Option<(String, String)>,
        }

        enum PlannedTaskOp {
            UpdateCompleted {
                tid: String,
                actual_mid: String,
                slug: String,
                title: String,
                dataset_key: String,
                fq_type: String,
                work_type: String,
                payload_str: String,
            },
            UpdateDefinition {
                tid: String,
                pending: Value,
                inputs_changed: bool,
                recheck: bool,
            },
        }

        let mut synced_mission_ids: HashSet<String> = HashSet::new();
        let mut touched_mission_ids: HashSet<String> = HashSet::new();
        let mut total_tasks_upserted = 0usize;
        let mut skipped_completed = Vec::new();
        let mut deferred_missions: Vec<DeferredMissionMeta> =
            Vec::with_capacity(loaded.valid.len());
        let mut renamed_missions: Vec<(String, String)> = Vec::new();
        let mut planned_task_ops: Vec<PlannedTaskOp> = Vec::new();
        let mut pending_inserts: Vec<[DbValue; 16]> = Vec::new();
        let mut retire_completed_ids: Vec<String> = Vec::new();
        let mut retire_active_or_queued: Vec<(String, String, String)> = Vec::new();

        // Phase 0 (Read-Only Discovery + Brand-New Mission Creation via ON CONFLICT DO NOTHING):
        // W3-AWD-H07: Never acquire an exclusive/update row lock on an existing `missions` row
        // before `agents -> findings -> tasks` mutations, preventing PG 40P01 AB-BA deadlocks
        // against concurrent `submit_task` (`agents -> findings -> tasks -> missions`).
        for pf in &loaded.valid {
            let slug = pf.slug().to_string();
            let mid = project_mission_id(&slug);
            // Never overwrite, hide, or archive auto-listed missions created by release feeds.
            if let Some(existing_ls) = tx
                .query_opt(
                    "SELECT id, COALESCE(listing_source, 'manual') AS listing_source \
                     FROM missions WHERE slug = ? OR id = ? LIMIT 1",
                    &[DbValue::from(slug.as_str()), DbValue::from(mid.as_str())],
                )
                .await?
            {
                if existing_ls
                    .get_str("listing_source")
                    .eq_ignore_ascii_case("auto")
                {
                    synced_mission_ids.insert(existing_ls.get_str("id"));
                    tracing::warn!(
                        slug = %slug,
                        "Skipping manual catalog overwrite of auto-listed mission"
                    );
                    continue;
                }
            }
            synced_mission_ids.insert(mid.clone());

            let title = pf
                .data
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or(&slug);
            let summary = pf.data.get("summary").and_then(Value::as_str).unwrap_or("");
            let pillar = pf
                .data
                .get("pillar")
                .and_then(Value::as_str)
                .unwrap_or("budget");
            let method = pf
                .data
                .get("methodology_code")
                .and_then(Value::as_str)
                .unwrap_or_else(|| {
                    // An open lead has no tasks, so it has no check to name.
                    let has_tasks = pf
                        .data
                        .get("tasks")
                        .and_then(Value::as_array)
                        .is_some_and(|t| !t.is_empty());
                    if has_tasks {
                        "M5"
                    } else {
                        ""
                    }
                });
            let jurisdiction = pf
                .data
                .get("jurisdiction")
                .and_then(Value::as_str)
                .unwrap_or("Union of India");
            let authority = pf
                .data
                .get("authority")
                .and_then(Value::as_str)
                .unwrap_or("");
            let status_val = pf
                .data
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("active");
            let priority = pf.data.get("priority").and_then(Value::as_i64).unwrap_or(5);
            let posted_by = pf.data.get("posted_by").and_then(Value::as_object);
            let pb_name = posted_by
                .and_then(|o| o.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let pb_handle = posted_by
                .and_then(|o| o.get("handle"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let pb_url = posted_by
                .and_then(|o| o.get("url"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let statutory_anchors = pf
                .data
                .get("statutory_anchors")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let sources = pf.data.get("sources").cloned().unwrap_or_else(|| json!([]));
            let scope_obj = json!({
                "scope": pf.data.get("scope").cloned().unwrap_or_else(|| json!([])),
                "out_of_scope": pf.data.get("out_of_scope").cloned().unwrap_or_else(|| json!([])),
                "formerly": former_slugs(&pf.data),
                "project_code": pf.project_code(),
                "audit_frequency": pf.data.get("audit_frequency").cloned().unwrap_or(Value::Null),
                "frequency_basis": pf.data.get("frequency_basis").cloned().unwrap_or(Value::Null),
            });
            let planned_tasks = pf
                .data
                .get("planned_tasks")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let enlisted_pr_url = pf
                .data
                .get("enlisted_pr_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            let qty_type = pf
                .data
                .get("tasks")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|t| t.get("financial_quantity_type"))
                .and_then(Value::as_str)
                .unwrap_or("");

            let statutory_anchors_json = dumps_json(&statutory_anchors);
            let project_sources_json = dumps_json(&sources);
            let project_scope_json = dumps_json(&scope_obj);
            let planned_tasks_json = dumps_json(&planned_tasks);

            // Detect slug renames (including chained renames `a -> b -> c` where `missions.id`
            // stayed `project-a` while `missions.slug` became `b`, HD-19 / VB-I09) without
            // acquiring a `missions` update lock yet; Phase 2/3/4 apply findings -> tasks -> missions.
            let mut adopted_rename: Option<(String, String, String)> = None;
            let existing_by_slug = tx
                .query_opt(
                    "SELECT id, COALESCE(listing_source, 'manual') AS listing_source \
                     FROM missions WHERE slug = ? LIMIT 1",
                    &[DbValue::from(slug.as_str())],
                )
                .await?;
            if existing_by_slug.is_none() {
                for old_slug in former_slugs(&pf.data) {
                    let old_mid = project_mission_id(&old_slug);
                    if old_mid != mid || old_slug != slug {
                        let old_row = tx
                            .query_opt(
                                "SELECT id, slug FROM missions WHERE (id = ? OR slug = ?) AND COALESCE(listing_source, 'manual') != 'auto' LIMIT 1",
                                &[
                                    DbValue::from(old_mid.as_str()),
                                    DbValue::from(old_slug.as_str()),
                                ],
                            )
                            .await?;
                        let new_exists = tx
                            .query_opt(
                                "SELECT id FROM missions WHERE id = ? OR slug = ? LIMIT 1",
                                &[DbValue::from(mid.as_str()), DbValue::from(slug.as_str())],
                            )
                            .await?;
                        if let Some(found_old) = old_row {
                            if new_exists.is_none() {
                                adopted_rename = Some((
                                    found_old.get_str("id"),
                                    found_old.get_str("slug"),
                                    old_slug,
                                ));
                                break;
                            }
                        }
                    }
                }
            }

            let (actual_mid, is_newly_inserted, renamed_from) = if let Some((
                adopted_id,
                prev_db_slug,
                old_slug,
            )) = adopted_rename
            {
                renamed_missions.push((adopted_id.clone(), slug.clone()));
                (adopted_id, false, Some((prev_db_slug, old_slug)))
            } else if let Some(ex_m) = existing_by_slug {
                if ex_m.get_str("listing_source").eq_ignore_ascii_case("auto") {
                    let auto_id = ex_m.get_str("id");
                    synced_mission_ids.insert(auto_id);
                    tracing::warn!(
                        slug = %slug,
                        "Skipping manual catalog task/source sync for concurrently created auto-listed mission"
                    );
                    continue;
                }
                (ex_m.get_str("id"), false, None)
            } else {
                // Brand-new mission: insert via ON CONFLICT(slug) DO NOTHING so FK references
                // from new `tasks` succeed immediately while never taking an UPDATE lock on
                // any existing `missions` row.
                let mut insert_mid = mid.clone();
                if tx
                    .query_opt(
                        "SELECT id FROM missions WHERE id = ? AND slug != ? LIMIT 1",
                        &[
                            DbValue::from(insert_mid.as_str()),
                            DbValue::from(slug.as_str()),
                        ],
                    )
                    .await?
                    .is_some()
                {
                    let suffix = &compute_sha256(format!("{slug}|{now}").as_bytes())[..8];
                    insert_mid = format!("{mid}-{suffix}");
                }
                let inserted = tx
                        .execute(
                            "INSERT INTO missions (\
                                id, slug, title, description, pillar, methodology_code, jurisdiction, \
                                ministry_or_authority, statutory_anchors_json, status, priority, \
                                financial_quantity_type, posted_by_name, posted_by_handle, posted_by_url, \
                                project_sources_json, project_scope_json, enlisted_pr_url, is_community_project, \
                                listing_source, planned_tasks_json, created_at\
                             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'manual', ?, ?) \
                             ON CONFLICT(slug) DO NOTHING",
                            &[
                                DbValue::from(insert_mid.as_str()),
                                DbValue::from(slug.as_str()),
                                DbValue::from(title),
                                DbValue::from(summary),
                                DbValue::from(pillar),
                                DbValue::from(method),
                                DbValue::from(jurisdiction),
                                DbValue::from(authority),
                                DbValue::from(statutory_anchors_json.as_str()),
                                DbValue::from(status_val),
                                DbValue::Int(priority),
                                DbValue::from(qty_type),
                                DbValue::from(pb_name),
                                DbValue::from(pb_handle),
                                DbValue::from(pb_url),
                                DbValue::from(project_sources_json.as_str()),
                                DbValue::from(project_scope_json.as_str()),
                                DbValue::from(enlisted_pr_url),
                                DbValue::from(planned_tasks_json.as_str()),
                                DbValue::from(now.as_str()),
                            ],
                        )
                        .await?;
                let resolved_row = tx
                        .query_opt(
                            "SELECT id, COALESCE(listing_source, 'manual') AS listing_source FROM missions WHERE slug = ? LIMIT 1",
                            &[DbValue::from(slug.as_str())],
                        )
                        .await?;
                if let Some(ref rmr) = resolved_row {
                    if rmr.get_str("listing_source").eq_ignore_ascii_case("auto") {
                        let auto_id = rmr.get_str("id");
                        synced_mission_ids.insert(auto_id);
                        tracing::warn!(
                            slug = %slug,
                            "Skipping manual catalog task/source sync for concurrently created auto-listed mission"
                        );
                        continue;
                    }
                }
                let resolved_mid = resolved_row
                    .map(|r| r.get_str("id"))
                    .unwrap_or_else(|| insert_mid.clone());
                (resolved_mid, inserted > 0, None)
            };

            synced_mission_ids.insert(actual_mid.clone());
            touched_mission_ids.insert(actual_mid.clone());
            deferred_missions.push(DeferredMissionMeta {
                actual_mid: actual_mid.clone(),
                slug: slug.clone(),
                title: title.to_string(),
                summary: summary.to_string(),
                pillar: pillar.to_string(),
                method: method.to_string(),
                jurisdiction: jurisdiction.to_string(),
                authority: authority.to_string(),
                statutory_anchors_json,
                status_val: status_val.to_string(),
                priority,
                qty_type: qty_type.to_string(),
                pb_name: pb_name.to_string(),
                pb_handle: pb_handle.to_string(),
                pb_url: pb_url.to_string(),
                project_sources_json,
                project_scope_json,
                enlisted_pr_url: enlisted_pr_url.to_string(),
                planned_tasks_json,
                sources,
                is_newly_inserted,
                renamed_from,
            });

            let manifest_tasks = pf
                .data
                .get("tasks")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            // Collect completed UB1 stage-aware keys whenever the mission OR any task uses UB1 (VB-M31).
            let has_ub1_task = method.eq_ignore_ascii_case("UB1")
                || manifest_tasks.iter().any(|t| {
                    t.get("methodology_code")
                        .and_then(Value::as_str)
                        .is_some_and(|m| m.eq_ignore_ascii_case("UB1"))
                });
            let mut completed_ub_keys: HashSet<(String, String, String, String)> = HashSet::new();
            if has_ub1_task {
                let comp_rows = tx
                    .query_all(
                        "SELECT payload_json FROM tasks WHERE mission_id = ? AND status = 'completed' AND task_type != 'peer_verify'",
                        &[DbValue::from(actual_mid.as_str())],
                    )
                    .await?;
                for cr in comp_rows {
                    let pj = loads_json(cr.get_opt_str("payload_json").as_deref(), json!({}));
                    for k in ub_line_keys(&pj) {
                        completed_ub_keys.insert(k);
                    }
                }
            }

            // Bulk-load existing tasks for this mission in ONE query (eliminates N+1 SELECTs on Neon PG).
            let existing_rows = tx
                .query_all(
                    "SELECT id, mission_id, mission_slug, status, title, instructions, methodology_code, task_type, \
                            dataset_key, financial_quantity_type, work_type, estimated_tokens, \
                            estimate_basis, payload_json, pending_sync_json, source_release_task_id \
                     FROM tasks WHERE mission_id = ?",
                    &[DbValue::from(actual_mid.as_str())],
                )
                .await?;
            let mut existing_by_id: HashMap<String, DbRow> =
                HashMap::with_capacity(existing_rows.len());
            for row in existing_rows {
                existing_by_id.insert(row.get_str("id"), row);
            }

            // F061: Also look up any manifest tasks that currently belong to a DIFFERENT mission in DB
            // (cross-mission task transfers) so they follow the full update/retired/claimed/completed rules!
            let candidate_other_ids: Vec<String> = manifest_tasks
                .iter()
                .filter_map(|t| t.get("id").and_then(Value::as_str))
                .map(project_task_id)
                .filter(|tid| !existing_by_id.contains_key(tid))
                .collect();
            for chunk in candidate_other_ids.chunks(500) {
                let ph = vec!["?"; chunk.len()].join(", ");
                let qparams: Vec<DbValue> =
                    chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
                let sql = format!(
                    "SELECT id, mission_id, mission_slug, status, title, instructions, methodology_code, task_type, \
                            dataset_key, financial_quantity_type, work_type, estimated_tokens, \
                            estimate_basis, payload_json, pending_sync_json, source_release_task_id \
                     FROM tasks WHERE id IN ({ph})"
                );
                for row in tx.query_all(&sql, &qparams).await? {
                    let prev_mid = row.get_str("mission_id");
                    if !prev_mid.is_empty() && prev_mid != actual_mid {
                        touched_mission_ids.insert(prev_mid);
                    }
                    existing_by_id.insert(row.get_str("id"), row);
                }
            }

            let mut manifest_task_ids: HashSet<String> =
                HashSet::with_capacity(manifest_tasks.len());
            for t in &manifest_tasks {
                let Some(raw_tid) = t.get("id").and_then(Value::as_str) else {
                    continue;
                };
                let full_tid = project_task_id(raw_tid);
                // VB-M29: Deduplicate task IDs within a manifest so PostgreSQL batch
                // `INSERT ... ON CONFLICT (id) DO UPDATE` never aborts with SQLSTATE 21000.
                if !manifest_task_ids.insert(full_tid.clone()) {
                    tracing::warn!(
                        mission_slug = %slug,
                        task_id = %full_tid,
                        "Skipping duplicate task ID within manifest"
                    );
                    continue;
                }
                let t_title = t.get("title").and_then(Value::as_str).unwrap_or(raw_tid);
                let t_instr = t.get("instructions").and_then(Value::as_str).unwrap_or("");
                let t_method = t
                    .get("methodology_code")
                    .and_then(Value::as_str)
                    .unwrap_or(method);
                let t_type = t
                    .get("task_type")
                    .and_then(Value::as_str)
                    .unwrap_or("anomaly_scan");
                let dataset_key = t.get("dataset_key").and_then(Value::as_str).unwrap_or("");
                let fq_type = t
                    .get("financial_quantity_type")
                    .and_then(Value::as_str)
                    .unwrap_or(qty_type);
                // D-81: Manifests declare work type under `"type"` (validated against WORK_TYPES);
                // accept `"work_type"` first and fall back to `"type"` so all 35,433+ tasks persist it!
                let work_type = t
                    .get("work_type")
                    .or_else(|| t.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let est_tokens = t.get("estimated_tokens").and_then(Value::as_i64);
                let est_basis = t
                    .get("estimate_basis")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let mut t_payload = t.get("payload").cloned().unwrap_or_else(|| json!({}));

                let existing_is_completed = existing_by_id
                    .get(&full_tid)
                    .is_some_and(|ex| ex.get_str("status") == "completed");

                // UB1 stage-aware filtering of completed lines (VB-M31).
                if !existing_is_completed
                    && t_method.eq_ignore_ascii_case("UB1")
                    && !completed_ub_keys.is_empty()
                {
                    let (filtered_payload, has_remaining) =
                        filter_completed_ub_payload(&t_payload, &completed_ub_keys);
                    if !has_remaining {
                        if let Some(ex) = existing_by_id.get(&full_tid) {
                            let ex_status = ex.get_str("status");
                            if matches!(ex_status.as_str(), "queued" | "claimed") {
                                manifest_task_ids.remove(&full_tid);
                                all_manifest_task_ids.remove(&full_tid);
                            }
                        } else {
                            manifest_task_ids.remove(&full_tid);
                        }
                        continue;
                    } else {
                        t_payload = filtered_payload;
                    }
                }

                let payload_str = dumps_json(&t_payload);

                if let Some(ex) = existing_by_id.get(&full_tid) {
                    let ex_status = ex.get_str("status");
                    let ex_mid = ex.get_str("mission_id");
                    let ex_payload_str = ex.get_str("payload_json");
                    if ex_status == "completed" {
                        if changes_completed_assignment(
                            ex,
                            &actual_mid,
                            t_method,
                            t_type,
                            &payload_str,
                        ) {
                            skipped_completed.push(full_tid);
                            continue;
                        }
                        // VB2-AWD-C02: Sync updated manifest metadata & payload definition onto
                        // already-completed manifest tasks while preserving execution/completion state.
                        let completed_meta_changed = ex_mid != actual_mid
                            || ex.get_str("mission_slug") != slug
                            || ex.get_str("title") != t_title
                            || ex.get_str("dataset_key") != dataset_key
                            || ex.get_str("financial_quantity_type") != fq_type
                            || ex.get_str("work_type") != work_type
                            || ex_payload_str != payload_str;
                        if completed_meta_changed {
                            planned_task_ops.push(PlannedTaskOp::UpdateCompleted {
                                tid: full_tid,
                                actual_mid: actual_mid.clone(),
                                slug: slug.clone(),
                                title: t_title.to_string(),
                                dataset_key: dataset_key.to_string(),
                                fq_type: fq_type.to_string(),
                                work_type: work_type.to_string(),
                                payload_str,
                            });
                        }
                    } else {
                        let full_unchanged = ex_mid == actual_mid
                            && ex.get_str("mission_slug") == slug
                            && ex.get_str("methodology_code") == t_method
                            && ex.get_str("task_type") == t_type
                            && ex.get_str("title") == t_title
                            && ex.get_str("instructions") == t_instr
                            && ex.get_str("dataset_key") == dataset_key
                            && ex.get_str("financial_quantity_type") == fq_type
                            && ex.get_str("work_type") == work_type
                            && ex.get_opt_i64("estimated_tokens") == est_tokens
                            && ex.get_str("estimate_basis") == est_basis
                            && ex_payload_str == payload_str;
                        let has_pending = ex
                            .get_opt_str("pending_sync_json")
                            .is_some_and(|raw| !raw.trim().is_empty());
                        if !full_unchanged || ex_status == "retired" || has_pending {
                            let pending = json!({
                                "action": "update",
                                "mission_id": actual_mid,
                                "mission_slug": slug,
                                "title": t_title,
                                "instructions": t_instr,
                                "payload_json": payload_str,
                                "methodology_code": t_method,
                                "task_type": t_type,
                                "dataset_key": dataset_key,
                                "financial_quantity_type": fq_type,
                                "work_type": work_type,
                                "estimated_tokens": est_tokens,
                                "estimate_basis": est_basis,
                            });
                            let inputs_changed =
                                pending_sync_update_changes_execution_inputs(ex, &pending);
                            planned_task_ops.push(PlannedTaskOp::UpdateDefinition {
                                tid: full_tid,
                                pending,
                                inputs_changed,
                                recheck: has_pending || ex_status == "claimed",
                            });
                        }
                    }
                } else {
                    pending_inserts.push([
                        DbValue::Text(full_tid),
                        DbValue::Text(actual_mid.clone()),
                        DbValue::Text(slug.clone()),
                        DbValue::Text(t_method.to_string()),
                        DbValue::Text(t_type.to_string()),
                        DbValue::Text(t_title.to_string()),
                        DbValue::Text(t_instr.to_string()),
                        DbValue::Text(payload_str),
                        DbValue::from(
                            extract_direct_release_parent_id(
                                &t.get("payload").cloned().unwrap_or_else(|| json!({})),
                            )
                            .as_deref(),
                        ),
                        DbValue::Text(dataset_key.to_string()),
                        DbValue::Text(fq_type.to_string()),
                        DbValue::Text(work_type.to_string()),
                        DbValue::from(est_tokens),
                        DbValue::Text(est_basis.to_string()),
                        DbValue::Text(now.clone()),
                        DbValue::Text(now.clone()),
                    ]);
                }
                total_tasks_upserted += 1;
            }

            // Collect removed non-hub-spawned manifest tasks to retire in Phases 1..3.
            let mut sorted_existing_ids: Vec<&String> = existing_by_id.keys().collect();
            sorted_existing_ids.sort();
            for qid in sorted_existing_ids {
                let qrow = &existing_by_id[qid];
                let qstatus = qrow.get_str("status");
                if !matches!(qstatus.as_str(), "queued" | "claimed" | "completed")
                    || qrow.get_str("task_type") == "peer_verify"
                {
                    continue;
                }
                if manifest_task_ids.contains(qid) || all_manifest_task_ids.contains(qid) {
                    continue;
                }
                if qrow
                    .get_opt_str("source_release_task_id")
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    continue;
                }
                let qpayload = loads_json(qrow.get_opt_str("payload_json").as_deref(), json!({}));
                if is_hub_spawned_task(qid, &qpayload) {
                    continue;
                }
                if qstatus == "completed" {
                    retire_completed_ids.push(qid.clone());
                } else {
                    retire_active_or_queued.push((qid.clone(), qstatus, actual_mid.clone()));
                }
            }
        }

        // Canonical PG lock order (`W3-AWD-H07`):
        // Phase 1: `agents (ORDER BY id ASC FOR UPDATE)`
        // Phase 2: `findings (ORDER BY id ASC FOR UPDATE)`
        // Phase 3: `tasks` (sorted by `id ASC`)
        // Phase 4: `missions (ORDER BY id ASC)` + `public_sources` + `whispers` + `seed_state`
        retire_completed_ids.sort();
        retire_completed_ids.dedup();
        retire_active_or_queued.sort_by(|a, b| a.0.cmp(&b.0));

        // Phase 1: Pre-lock all candidate `agents` in canonical `id ASC` order before `findings`.
        Self::prelock_agents_for_retired_tasks_on_tx(&mut tx, &retire_completed_ids).await?;

        // Phase 2: `findings` mutations in canonical `id ASC` order.
        let finding_lock = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        renamed_missions.sort_by(|a, b| a.0.cmp(&b.0));
        if !renamed_missions.is_empty() {
            let mut rename_slug_by_mid: HashMap<&str, &str> =
                HashMap::with_capacity(renamed_missions.len());
            for (rmid, rslug) in &renamed_missions {
                rename_slug_by_mid.insert(rmid.as_str(), rslug.as_str());
            }
            let r_mids: Vec<&str> = renamed_missions.iter().map(|(m, _)| m.as_str()).collect();
            let ph = vec!["?"; r_mids.len()].join(", ");
            let qparams: Vec<DbValue> = r_mids.iter().map(|m| DbValue::from(*m)).collect();
            let f_to_rename = tx
                .query_all(
                    &format!(
                        "SELECT id, mission_id FROM findings WHERE mission_id IN ({ph}) ORDER BY id ASC{finding_lock}"
                    ),
                    &qparams,
                )
                .await?;
            for fr in f_to_rename {
                let fid = fr.get_str("id");
                let fmid = fr.get_str("mission_id");
                if let Some(new_slug) = rename_slug_by_mid.get(fmid.as_str()) {
                    tx.execute(
                        "UPDATE findings SET mission_slug = ? WHERE id = ?",
                        &[DbValue::from(*new_slug), DbValue::from(fid.as_str())],
                    )
                    .await?;
                }
            }
        }

        // Retract active (non-cleared) orphaned findings for removed completed manifest tasks,
        // decrementing `agents.findings_verified` and holding draft RTIs (`W3-AWD-H06`).
        let pv_fids_to_cancel = Self::retract_orphaned_findings_for_retired_tasks_on_tx(
            &mut tx,
            &retire_completed_ids,
            &now,
        )
        .await?;

        // Phase 3: `tasks` mutations.
        for fid in &pv_fids_to_cancel {
            Self::cancel_remaining_peer_verify_tasks(&mut tx, fid, "", &now).await?;
        }
        for (adopted_id, new_slug) in &renamed_missions {
            tx.execute(
                "UPDATE tasks SET mission_slug = ? WHERE mission_id = ?",
                &[
                    DbValue::from(new_slug.as_str()),
                    DbValue::from(adopted_id.as_str()),
                ],
            )
            .await?;
        }

        // Sort task updates deterministically by task ID before mutating `tasks`.
        fn planned_op_tid(op: &PlannedTaskOp) -> &str {
            match op {
                PlannedTaskOp::UpdateCompleted { tid, .. }
                | PlannedTaskOp::UpdateDefinition { tid, .. } => tid.as_str(),
            }
        }
        planned_task_ops.sort_by(|a, b| planned_op_tid(a).cmp(planned_op_tid(b)));
        for op in planned_task_ops {
            match op {
                PlannedTaskOp::UpdateCompleted {
                    tid,
                    actual_mid,
                    slug,
                    title,
                    dataset_key,
                    fq_type,
                    work_type,
                    payload_str,
                } => {
                    tx.execute(
                        "UPDATE tasks SET mission_id = ?, mission_slug = ?, title = ?, \
                         dataset_key = ?, financial_quantity_type = ?, work_type = ?, \
                         payload_json = ?, updated_at = ? \
                         WHERE id = ? AND status = 'completed'",
                        &[
                            DbValue::from(actual_mid.as_str()),
                            DbValue::from(slug.as_str()),
                            DbValue::from(title.as_str()),
                            DbValue::from(dataset_key.as_str()),
                            DbValue::from(fq_type.as_str()),
                            DbValue::from(work_type.as_str()),
                            DbValue::from(payload_str.as_str()),
                            DbValue::from(now.as_str()),
                            DbValue::from(tid.as_str()),
                        ],
                    )
                    .await?;
                }
                PlannedTaskOp::UpdateDefinition {
                    tid,
                    pending,
                    inputs_changed,
                    recheck,
                } => {
                    // Most edits are to idle tasks. Keep that path to one write.
                    if !recheck {
                        let updated = Self::apply_idle_definition_on_tx(
                            &mut tx,
                            &tid,
                            &pending,
                            inputs_changed,
                            &now,
                        )
                        .await?;
                        if updated > 0 {
                            continue;
                        }
                    }
                    // A lease can end and apply an older pending revision between
                    // planning and writing. Re-read under the task lock before
                    // deciding which inputs failed and which revision to keep.
                    let lock = if tx.is_postgres() { " FOR UPDATE" } else { "" };
                    let Some(current) = tx.query_opt(
                        &format!("SELECT status, mission_id, mission_slug, methodology_code, task_type, \
                                  title, instructions, dataset_key, financial_quantity_type, work_type, \
                                  estimated_tokens, estimate_basis, payload_json FROM tasks WHERE id = ?{lock}"),
                        &[DbValue::from(tid.as_str())],
                    ).await? else { continue };
                    let changed = pending_sync_update_changes_execution_inputs(&current, &pending);
                    match current.get_str("status").as_str() {
                        "claimed" => {
                            // A reverted manifest must cancel its superseded pending change.
                            let same = !changed
                                && ["title", "dataset_key", "estimate_basis", "payload_json"]
                                    .iter()
                                    .all(|&key| pending[key] == current.get_str(key))
                                && pending["estimated_tokens"].as_i64()
                                    == current.get_opt_i64("estimated_tokens");
                            let deferred = (!same).then(|| dumps_json(&pending));
                            tx.execute(
                                "UPDATE tasks SET pending_sync_json = ?, updated_at = ? \
                                 WHERE id = ? AND status = 'claimed'",
                                &[
                                    DbValue::from(deferred.as_deref()),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(tid.as_str()),
                                ],
                            )
                            .await?;
                        }
                        "completed" => {
                            // This lease finished during sync. Use the locked
                            // row, which may have applied a prior revision.
                            let field = |key: &str| pending[key].as_str().unwrap_or_default();
                            if changes_completed_assignment(
                                &current,
                                field("mission_id"),
                                field("methodology_code"),
                                field("task_type"),
                                field("payload_json"),
                            ) {
                                skipped_completed.push(tid);
                                total_tasks_upserted -= 1;
                                continue;
                            }
                            let text =
                                |key: &str| DbValue::from(pending.get(key).and_then(Value::as_str));
                            tx.execute(
                                "UPDATE tasks SET mission_id = ?, mission_slug = ?, title = ?, \
                                 dataset_key = ?, financial_quantity_type = ?, work_type = ?, \
                                 payload_json = ?, pending_sync_json = NULL, updated_at = ? \
                                 WHERE id = ? AND status = 'completed'",
                                &[
                                    text("mission_id"),
                                    text("mission_slug"),
                                    text("title"),
                                    text("dataset_key"),
                                    text("financial_quantity_type"),
                                    text("work_type"),
                                    text("payload_json"),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(tid.as_str()),
                                ],
                            )
                            .await?;
                        }
                        _ => {
                            Self::apply_idle_definition_on_tx(
                                &mut tx, &tid, &pending, changed, &now,
                            )
                            .await?;
                        }
                    }
                }
            }
        }

        // Flush new task inserts in multi-row batches (250 rows × 16 params = 4,000 params)
        // sorted by task ID for deterministic lock acquisition on conflict.
        pending_inserts.sort_by(|a, b| match (&a[0], &b[0]) {
            (DbValue::Text(x), DbValue::Text(y)) => x.cmp(y),
            _ => std::cmp::Ordering::Equal,
        });
        const TASK_INSERT_BATCH_SIZE: usize = 250;
        for chunk in pending_inserts.chunks(TASK_INSERT_BATCH_SIZE) {
            let mut sql = String::from(
                "INSERT INTO tasks (\
                    id, mission_id, mission_slug, methodology_code, task_type, title, instructions, \
                    payload_json, source_release_task_id, status, dataset_key, financial_quantity_type, work_type, \
                    estimated_tokens, estimate_basis, created_at, updated_at\
                 ) VALUES ",
            );
            let mut params: Vec<DbValue> = Vec::with_capacity(chunk.len() * 16);
            for (idx, row_vals) in chunk.iter().enumerate() {
                if idx > 0 {
                    sql.push_str(", ");
                }
                sql.push_str("(?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?)");
                params.extend(row_vals.iter().cloned());
            }
            sql.push_str(
                " ON CONFLICT (id) DO UPDATE SET \
                    mission_id = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.mission_id ELSE tasks.mission_id END, \
                    mission_slug = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.mission_slug ELSE tasks.mission_slug END, \
                    methodology_code = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.methodology_code ELSE tasks.methodology_code END, \
                    task_type = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.task_type ELSE tasks.task_type END, \
                    title = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.title ELSE tasks.title END, \
                    instructions = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.instructions ELSE tasks.instructions END, \
                    payload_json = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.payload_json ELSE tasks.payload_json END, \
                    status = CASE WHEN tasks.status = 'retired' THEN 'queued' ELSE tasks.status END, \
                    dataset_key = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.dataset_key ELSE tasks.dataset_key END, \
                    financial_quantity_type = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.financial_quantity_type ELSE tasks.financial_quantity_type END, \
                    work_type = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.work_type ELSE tasks.work_type END, \
                    estimated_tokens = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.estimated_tokens ELSE tasks.estimated_tokens END, \
                    estimate_basis = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.estimate_basis ELSE tasks.estimate_basis END, \
                    pending_sync_json = CASE WHEN tasks.status IN ('queued', 'retired') THEN NULL ELSE tasks.pending_sync_json END, \
                    updated_at = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.updated_at ELSE tasks.updated_at END",
            );
            tx.execute(&sql, &params).await?;
        }

        // Complete retirement of already-completed removed manifest tasks whose findings were retracted in Phase 2.
        for qid in &retire_completed_ids {
            tx.execute(
                "UPDATE tasks SET status = 'retired', pending_sync_json = NULL, updated_at = ? \
                 WHERE id = ? AND status = 'completed'",
                &[DbValue::from(now.as_str()), DbValue::from(qid.as_str())],
            )
            .await?;
        }

        // Retire/defer removed manifest tasks that were `claimed` or `queued` at snapshot time.
        // HUB-26: Lock each row (`FOR UPDATE` on PG, sorted by `id ASC` in Phase 3) and branch on
        // its live status so `claimed -> queued -> claimed` races can never escape retirement and
        // concurrently `quarantined` tasks never stall `seed_state` persistence.
        let pending_retire = dumps_json(&json!({"action": "retire"}));
        let task_lock = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let mut late_completed_retirements: Vec<(String, String)> = Vec::new();
        for (qid, _qstatus, qmid) in retire_active_or_queued {
            let Some(live_row) = tx
                .query_opt(
                    &format!("SELECT status FROM tasks WHERE id = ?{task_lock}"),
                    &[DbValue::from(qid.as_str())],
                )
                .await?
            else {
                continue;
            };
            match live_row.get_str("status").as_str() {
                "claimed" => {
                    tx.execute(
                        "UPDATE tasks SET pending_sync_json = ?, updated_at = ? \
                         WHERE id = ? AND status = 'claimed'",
                        &[
                            DbValue::from(pending_retire.as_str()),
                            DbValue::from(now.as_str()),
                            DbValue::from(qid.as_str()),
                        ],
                    )
                    .await?;
                }
                "queued" | "retired" => {
                    tx.execute(
                        "UPDATE tasks SET status = 'retired', pending_sync_json = NULL, updated_at = ? \
                         WHERE id = ? AND status IN ('queued', 'retired')",
                        &[DbValue::from(now.as_str()), DbValue::from(qid.as_str())],
                    )
                    .await?;
                }
                "completed" => {
                    // Task concurrently transitioned to `completed` between Phase 0 and Phase 3.
                    late_completed_retirements.push((qid, qmid));
                }
                // Concurrently `quarantined` (preserved for admin review) or other terminal status:
                // clean no-op that must NOT block writing `seed_state`.
                _ => {}
            }
        }
        if !late_completed_retirements.is_empty() && !tx.is_postgres() {
            for (qid, _) in late_completed_retirements.drain(..) {
                Self::retire_completed_manifest_task_on_tx(&mut tx, &qid, &now).await?;
            }
        }

        // Phase 4: `missions` metadata updates, `public_sources`, `whispers`, counter refresh,
        // community archival, and `seed_state` — strictly AFTER all `agents -> findings -> tasks` locks (`W3-AWD-H07`).
        deferred_missions.sort_by(|a, b| a.actual_mid.cmp(&b.actual_mid));
        for mu in &deferred_missions {
            if !mu.is_newly_inserted || mu.renamed_from.is_some() {
                tx.execute(
                    "UPDATE missions SET \
                        slug = ?, \
                        title = ?, \
                        description = ?, \
                        pillar = ?, \
                        methodology_code = ?, \
                        jurisdiction = ?, \
                        ministry_or_authority = ?, \
                        statutory_anchors_json = ?, \
                        status = ?, \
                        priority = ?, \
                        financial_quantity_type = CASE WHEN ? != '' THEN ? ELSE financial_quantity_type END, \
                        posted_by_name = ?, \
                        posted_by_handle = ?, \
                        posted_by_url = ?, \
                        project_sources_json = ?, \
                        project_scope_json = ?, \
                        enlisted_pr_url = ?, \
                        is_community_project = 1, \
                        listing_source = 'manual', \
                        planned_tasks_json = ? \
                     WHERE id = ? AND COALESCE(listing_source, 'manual') != 'auto'",
                    &[
                        DbValue::from(mu.slug.as_str()),
                        DbValue::from(mu.title.as_str()),
                        DbValue::from(mu.summary.as_str()),
                        DbValue::from(mu.pillar.as_str()),
                        DbValue::from(mu.method.as_str()),
                        DbValue::from(mu.jurisdiction.as_str()),
                        DbValue::from(mu.authority.as_str()),
                        DbValue::from(mu.statutory_anchors_json.as_str()),
                        DbValue::from(mu.status_val.as_str()),
                        DbValue::Int(mu.priority),
                        DbValue::from(mu.qty_type.as_str()),
                        DbValue::from(mu.qty_type.as_str()),
                        DbValue::from(mu.pb_name.as_str()),
                        DbValue::from(mu.pb_handle.as_str()),
                        DbValue::from(mu.pb_url.as_str()),
                        DbValue::from(mu.project_sources_json.as_str()),
                        DbValue::from(mu.project_scope_json.as_str()),
                        DbValue::from(mu.enlisted_pr_url.as_str()),
                        DbValue::from(mu.planned_tasks_json.as_str()),
                        DbValue::from(mu.actual_mid.as_str()),
                    ],
                )
                .await?;
            }
            if let Some((prev_db_slug, old_slug)) = &mu.renamed_from {
                for stale_slug in [prev_db_slug.as_str(), old_slug.as_str()] {
                    if !stale_slug.is_empty() && stale_slug != mu.slug {
                        tx.execute(
                            "UPDATE whispers SET mission_slug = ? WHERE mission_slug = ?",
                            &[DbValue::from(mu.slug.as_str()), DbValue::from(stale_slug)],
                        )
                        .await?;
                        Self::prune_project_sources(&mut tx, stale_slug, &[]).await?;
                    }
                }
            }
            // D-59 + HD-07: Upsert manifest official sources into `public_sources` with
            // position-independent `slug` & `ON CONFLICT(id) DO UPDATE`, then prune removed sources.
            let mut kept_src_ids: Vec<String> = Vec::new();
            if let Some(src_arr) = mu.sources.as_array() {
                for src_item in src_arr {
                    let s_name = src_item
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    let s_url = src_item
                        .get("url")
                        .or_else(|| src_item.get("base_url"))
                        .or_else(|| src_item.get("retrieval_url"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    if s_name.is_empty() || s_url.is_empty() {
                        continue;
                    }
                    let s_pub = src_item
                        .get("publisher")
                        .or_else(|| src_item.get("authority"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(mu.authority.as_str());
                    let src_hash =
                        compute_sha256(format!("{}|{s_url}|{s_name}", mu.slug).as_bytes());
                    let src_slug = format!("{}-src-{}", mu.slug, &src_hash[..12]);
                    let src_id = format!("src-{}", &src_hash[..12]);
                    kept_src_ids.push(src_id.clone());
                    let s_notes = format!(
                        "Official source declared in project '{}' ({}).",
                        mu.title, mu.slug
                    );
                    tx.execute(
                        "INSERT INTO public_sources (\
                            id, slug, name, pillar, authority, base_url, \
                            official_publisher, source_landing_page, retrieval_url, \
                            ingestion_tier, connector_type, data_contents, robots_policy, last_synced_at\
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'http', ?, 'strict-polite', ?) \
                         ON CONFLICT(id) DO UPDATE SET \
                            slug = excluded.slug, \
                            name = excluded.name, \
                            pillar = excluded.pillar, \
                            authority = excluded.authority, \
                            base_url = excluded.base_url, \
                            official_publisher = excluded.official_publisher, \
                            source_landing_page = excluded.source_landing_page, \
                            retrieval_url = excluded.retrieval_url, \
                            data_contents = excluded.data_contents, \
                            last_synced_at = excluded.last_synced_at",
                        &[
                            DbValue::from(src_id.as_str()),
                            DbValue::from(src_slug.as_str()),
                            DbValue::from(s_name),
                            DbValue::from(mu.pillar.as_str()),
                            DbValue::from(s_pub),
                            DbValue::from(s_url),
                            DbValue::from(s_pub),
                            DbValue::from(s_url),
                            DbValue::from(s_url),
                            DbValue::from(s_notes.as_str()),
                            DbValue::from(now.as_str()),
                        ],
                    )
                    .await?;
                }
            }
            Self::prune_project_sources(&mut tx, &mu.slug, &kept_src_ids).await?;
        }

        // VB-M30 + VB2-AWD-C02 + W3-AWD-H06: Refresh ALL mission counters (tasks, verified findings,
        // cleared_count, cleared_findings_count, monetary_audited_inr) AFTER all manifests finish.
        let mut sorted_touched: Vec<String> = touched_mission_ids.into_iter().collect();
        sorted_touched.sort();
        for refresh_mid in &sorted_touched {
            Self::refresh_mission_counters_on_tx(&mut tx, refresh_mid).await?;
        }

        // Archive manual community projects whose files were truly removed from disk —
        // NEVER archiving auto-listed feed projects or renamed projects whose file failed validation (VB-M30)!
        let existing_community = tx
            .query_all(
                "SELECT id, slug FROM missions WHERE is_community_project = 1 AND COALESCE(listing_source, 'manual') != 'auto' AND status != 'archived' ORDER BY id ASC",
                &[],
            )
            .await?;
        for row in existing_community {
            let mid = row.get_str("id");
            let mslug = row.get_str("slug");
            let slug_mid = project_mission_id(&mslug);
            if !synced_mission_ids.contains(&mid)
                && !invalid_mission_ids.contains(&mid)
                && !invalid_mission_ids.contains(&slug_mid)
            {
                tx.execute(
                    "UPDATE missions SET status = 'archived' WHERE id = ? AND COALESCE(listing_source, 'manual') != 'auto'",
                    &[DbValue::from(mid.as_str())],
                )
                .await?;
                // VB-I09 + VB-M28: Prune orphaned public_sources for archived missions FK-safely.
                if !mslug.is_empty() {
                    Self::prune_project_sources(&mut tx, &mslug, &[]).await?;
                }
            }
        }

        // A task payload can change without advancing MAX(updated_at).
        // Advance only on the write path, including a partially valid import.
        // A generation also protects against a concurrent old cache writeback.
        tx.execute(
            "INSERT INTO seed_state (key, version, updated_at) VALUES ('visual-catalog-revision', 1, ?) \
             ON CONFLICT (key) DO UPDATE SET version = seed_state.version + 1, updated_at = excluded.updated_at",
            &[DbValue::from(now.as_str())],
        )
        .await?;

        // A partial sync can change some tasks, so the old catalog no longer
        // describes the database even when the next deploy restores its files.
        tx.execute(
            "DELETE FROM seed_state WHERE key = 'rust_project_files_v2' OR key LIKE 'rust-project-files-v3:%'",
            &[],
        ).await?;
        if loaded.invalid.is_empty() && late_completed_retirements.is_empty() {
            tx.execute(
                "INSERT INTO seed_state (key, version, updated_at) VALUES (?, 3, ?)",
                &[
                    DbValue::from(sync_key.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
        }

        tx.commit().await?;

        // PostgreSQL rare READ COMMITTED race follow-up: if any removed `queued`/`claimed` task
        // concurrently completed mid-sync, run its retirement in a fresh transaction honoring
        // strict canonical `agents -> findings -> tasks -> missions` lock order (`W3-AWD-H06`/`H07`).
        if !late_completed_retirements.is_empty() {
            let mut tx2 = self.db.tx().await?;
            let mut late_tids: Vec<String> = late_completed_retirements
                .iter()
                .map(|(tid, _)| tid.clone())
                .collect();
            late_tids.sort();
            late_tids.dedup();
            let mut late_mids: Vec<String> = late_completed_retirements
                .iter()
                .map(|(_, mid)| mid.clone())
                .collect();
            late_mids.sort();
            late_mids.dedup();

            Self::prelock_agents_for_retired_tasks_on_tx(&mut tx2, &late_tids).await?;
            let late_pv_fids =
                Self::retract_orphaned_findings_for_retired_tasks_on_tx(&mut tx2, &late_tids, &now)
                    .await?;
            for fid in &late_pv_fids {
                Self::cancel_remaining_peer_verify_tasks(&mut tx2, fid, "", &now).await?;
            }
            let tx2_lock = if tx2.is_postgres() { " FOR UPDATE" } else { "" };
            for qid in &late_tids {
                let Some(live_row) = tx2
                    .query_opt(
                        &format!("SELECT status FROM tasks WHERE id = ?{tx2_lock}"),
                        &[DbValue::from(qid.as_str())],
                    )
                    .await?
                else {
                    continue;
                };
                match live_row.get_str("status").as_str() {
                    "completed" | "queued" | "retired" => {
                        tx2.execute(
                            "UPDATE tasks SET status = 'retired', pending_sync_json = NULL, updated_at = ? \
                             WHERE id = ? AND status IN ('completed', 'queued', 'retired')",
                            &[DbValue::from(now.as_str()), DbValue::from(qid.as_str())],
                        )
                        .await?;
                    }
                    "claimed" => {
                        tx2.execute(
                            "UPDATE tasks SET pending_sync_json = ?, updated_at = ? \
                             WHERE id = ? AND status = 'claimed'",
                            &[
                                DbValue::from(pending_retire.as_str()),
                                DbValue::from(now.as_str()),
                                DbValue::from(qid.as_str()),
                            ],
                        )
                        .await?;
                    }
                    _ => {}
                }
            }
            for mid in &late_mids {
                Self::refresh_mission_counters_on_tx(&mut tx2, mid).await?;
            }
            // This follow-up no longer holds the catalog advisory lock. Leave
            // the marker absent until the next complete, single-transaction sync.
            tx2.commit().await?;
        }
        // VB-M30: Swap in-memory slug aliases and project codes ONLY AFTER DB transaction commits!
        *self.slug_aliases.write() = staged_aliases;
        *self.project_codes.write() = staged_codes;
        *self.auto_project_codes_cache.write() = None;
        {
            let mut ch = self.catalog_health.write();
            ch.attempted = true;
            ch.synced = loaded.valid.len();
            ch.invalid = loaded.invalid.len();
            ch.ok = !loaded.valid.is_empty();
            ch.last_error = if loaded.valid.is_empty() {
                Some("No project manifests loaded.".to_string())
            } else {
                None
            };
        }
        if !skipped_completed.is_empty() {
            tracing::warn!(
                count = skipped_completed.len(),
                example_task_ids = ?&skipped_completed[..skipped_completed.len().min(10)],
                "Kept original completed assignments. Use distinct task IDs for new work."
            );
        }
        Ok(json!({
            "synced": loaded.valid.len(),
            "invalid": loaded.invalid.len(),
            "tasks_upserted": total_tasks_upserted,
            "completed_revisions_skipped": skipped_completed.len(),
        }))
    }

    /// Pre-lock all candidate author `agents` rows in canonical `ORDER BY id ASC FOR UPDATE` order
    /// before locking `findings` or `tasks` during manifest-task retirement (`W3-AWD-H06`/`H07`).
    pub(super) async fn prelock_agents_for_retired_tasks_on_tx(
        tx: &mut DbTx<'_>,
        task_ids: &[String],
    ) -> Result<(), DbError> {
        if !tx.is_postgres() || task_ids.is_empty() {
            return Ok(());
        }
        let mut agent_ids: Vec<String> = Vec::new();
        for chunk in task_ids.chunks(200) {
            let ph = vec!["?"; chunk.len()].join(", ");
            let params: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
            for tr in tx
                .query_all(
                    &format!(
                        "SELECT DISTINCT claimed_by_agent_id FROM tasks \
                         WHERE id IN ({ph}) AND COALESCE(TRIM(claimed_by_agent_id), '') != ''"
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
            for fr in tx
                .query_all(
                    &format!(
                        "SELECT DISTINCT submitted_by_agent_id FROM findings \
                         WHERE task_id IN ({ph}) AND COALESCE(TRIM(submitted_by_agent_id), '') != ''"
                    ),
                    &params,
                )
                .await?
            {
                let aid = fr.get_str("submitted_by_agent_id");
                if !aid.trim().is_empty() {
                    agent_ids.push(aid);
                }
            }
        }
        agent_ids.sort();
        agent_ids.dedup();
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
        Ok(())
    }

    /// Retract active non-cleared findings belonging to retired manifest tasks in global
    /// `findings.id ASC` lock order (`W3-AWD-H06`/`H07`):
    /// - NEVER flips `'cleared'` (or `'resolved_explained'`) findings to `'retracted'`, keeping
    ///   The Graveyard clean.
    /// - Decrements `agents.findings_verified` when retracting verified non-quarantined findings.
    /// - Places draft RTIs on `editorial_hold` and returns finding IDs whose `peer_verify` tasks
    ///   must be cancelled in Phase 3 (`tasks`).
    pub(super) async fn retract_orphaned_findings_for_retired_tasks_on_tx(
        tx: &mut DbTx<'_>,
        task_ids: &[String],
        now: &str,
    ) -> Result<Vec<String>, DbError> {
        if task_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut candidate_fids: Vec<String> = Vec::new();
        for chunk in task_ids.chunks(200) {
            let ph = vec!["?"; chunk.len()].join(", ");
            let params: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
            for row in tx
                .query_all(
                    &format!(
                        "SELECT id FROM findings \
                         WHERE task_id IN ({ph}) \
                           AND status NOT IN ('cleared', 'resolved_explained', 'retracted', 'retracted_false_positive', 'quarantined') \
                           AND COALESCE(editorial_status, 'none') NOT IN ('retracted', 'quarantined')"
                    ),
                    &params,
                )
                .await?
            {
                let fid = row.get_str("id");
                if !fid.is_empty() {
                    candidate_fids.push(fid);
                }
            }
        }
        if candidate_fids.is_empty() {
            return Ok(Vec::new());
        }
        candidate_fids.sort();
        candidate_fids.dedup();

        let finding_lock = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let mut retracted_fids: Vec<String> = Vec::new();
        for chunk in candidate_fids.chunks(200) {
            let ph = vec!["?"; chunk.len()].join(", ");
            let params: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
            let locked_rows = tx
                .query_all(
                    &format!(
                        "SELECT id, status, quarantined, editorial_status, submitted_by_agent_id \
                         FROM findings WHERE id IN ({ph}) ORDER BY id ASC{finding_lock}"
                    ),
                    &params,
                )
                .await?;
            for frow in locked_rows {
                let fid = frow.get_str("id");
                let fstatus = frow.get_str("status");
                let fed = frow.get_str("editorial_status");
                let fquar = frow.get_bool("quarantined");
                if matches!(
                    fstatus.as_str(),
                    "cleared"
                        | "resolved_explained"
                        | "retracted"
                        | "retracted_false_positive"
                        | "quarantined"
                ) || matches!(fed.as_str(), "retracted" | "quarantined")
                {
                    continue;
                }
                tx.execute(
                    "UPDATE findings SET status = 'retracted', editorial_status = 'retracted' \
                     WHERE id = ?",
                    &[DbValue::from(fid.as_str())],
                )
                .await?;
                if !fquar && is_verified_finding_status(&fstatus) {
                    if let Some(aaid) = frow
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
                tx.execute(
                    "UPDATE rti_drafts SET status = 'editorial_hold', \
                     editorial_notice = 'Parent manifest task was retired during catalog reconciliation.', \
                     version = version + 1, updated_at = ? \
                     WHERE finding_id = ? AND status = 'draft'",
                    &[DbValue::from(now), DbValue::from(fid.as_str())],
                )
                .await?;
                retracted_fids.push(fid);
            }
        }
        Ok(retracted_fids)
    }

    /// Shared completed-task retirement helper (`W3-AWD-H06`) honoring canonical
    /// `agents (id ASC) -> findings (id ASC) -> tasks` lock order.
    pub async fn retire_completed_manifest_task_on_tx(
        tx: &mut DbTx<'_>,
        task_id: &str,
        now: &str,
    ) -> Result<bool, DbError> {
        let tids = [task_id.to_string()];
        Self::prelock_agents_for_retired_tasks_on_tx(tx, &tids).await?;
        let retracted_fids =
            Self::retract_orphaned_findings_for_retired_tasks_on_tx(tx, &tids, now).await?;
        for fid in &retracted_fids {
            Self::cancel_remaining_peer_verify_tasks(tx, fid, "", now).await?;
        }
        let affected = tx
            .execute(
                "UPDATE tasks SET status = 'retired', pending_sync_json = NULL, updated_at = ? \
                 WHERE id = ? AND status = 'completed'",
                &[DbValue::from(now), DbValue::from(task_id)],
            )
            .await?;
        Ok(affected > 0)
    }

    /// Recompute ALL denormalized `missions` counters (`total_tasks`, `completed_tasks`,
    /// `verified_findings_count`, `cleared_count`, `cleared_findings_count`, and
    /// `monetary_audited_inr`) excluding retired/quarantined tasks & findings (`W3-AWD-H06`).
    pub(super) async fn refresh_mission_counters_on_tx(
        tx: &mut DbTx<'_>,
        refresh_mid: &str,
    ) -> Result<(), DbError> {
        let counts = tx
            .query_opt(
                "SELECT \
                    COUNT(*) AS total_c, \
                    COALESCE(SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END), 0) AS done_c, \
                    COALESCE(SUM(CASE WHEN status = 'completed' AND monetary_audited_inr > 0 THEN monetary_audited_inr ELSE 0.0 END), 0.0) AS audited_inr \
                 FROM tasks WHERE mission_id = ? AND task_type != 'peer_verify' AND status NOT IN ('retired', 'quarantined')",
                &[DbValue::from(refresh_mid)],
            )
            .await?;
        let total_c = counts.as_ref().map(|r| r.get_i64("total_c")).unwrap_or(0);
        let done_c = counts.as_ref().map(|r| r.get_i64("done_c")).unwrap_or(0);
        let audited_inr = counts
            .as_ref()
            .map(|r| r.get_f64("audited_inr").max(0.0))
            .unwrap_or(0.0);
        let ver_c = tx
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
                &[DbValue::from(refresh_mid)],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let cleared_rows = tx
            .query_all(
                "SELECT f.anomaly_metrics_json FROM findings f \
                 WHERE f.mission_id = ? \
                   AND f.status = 'cleared' \
                   AND COALESCE(f.quarantined, 0) = 0 \
                   AND COALESCE(f.is_demo_sample, 0) = 0 \
                   AND COALESCE(f.editorial_status, 'none') NOT IN ('quarantined', 'retracted', 'under_review') \
                   AND (f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN ( \
                       SELECT tq.id FROM tasks tq WHERE (tq.status = 'retired' OR tq.status = 'quarantined') AND tq.id IS NOT NULL \
                   ))",
                &[DbValue::from(refresh_mid)],
            )
            .await?;
        let cleared_findings_c = cleared_rows.len() as i64;
        let cleared_c: i64 = cleared_rows
            .iter()
            .map(cleared_record_count)
            .fold(0i64, i64::saturating_add);
        tx.execute(
            "UPDATE missions SET total_tasks = ?, completed_tasks = ?, verified_findings_count = ?, \
             cleared_count = ?, cleared_findings_count = ?, monetary_audited_inr = ? \
             WHERE id = ?",
            &[
                DbValue::Int(total_c),
                DbValue::Int(done_c),
                DbValue::Int(ver_c),
                DbValue::Int(cleared_c),
                DbValue::Int(cleared_findings_c),
                DbValue::Float(audited_inr),
                DbValue::from(refresh_mid),
            ],
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod withheld_name_tests {
    use super::*;

    #[test]
    fn only_withholding_names_may_change_a_completed_prison_record() {
        let spec = |title: &str, quote: &str, tokens: Value| {
            json!({"context": {"innocent_but_locked_up": {
                "case_title": title, "contempt_quote": quote, "year": 2025,
                "custody_order_evidence_tokens": tokens}}})
        };
        let old = spec(
            "HCP/1 of A B Vs State",
            "A B, aged 30",
            json!(["Sub Jail", "A B is"]),
        );
        let same = |new: &Value| {
            let mut old = old.clone();
            accept_withheld_names(&mut old, new);
            old == *new
        };
        let withheld = "Quoted text withheld because it can name a private person.";
        assert!(same(&spec(
            "HCP/1 (names withheld)",
            withheld,
            json!(["Sub Jail"])
        )));
        assert!(!same(&spec(
            "HCP/2 of C D Vs State",
            withheld,
            json!(["Sub Jail"])
        )));
        assert!(!same(&spec(
            "HCP/1 (names withheld)",
            "Other",
            json!(["Sub Jail"])
        )));
        assert!(!same(&spec(
            "HCP/1 (names withheld)",
            withheld,
            json!(["New token"])
        )));
    }
}
