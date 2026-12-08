use super::*;

impl DeskService {
    // -----------------------------------------------------------------------
    // Project Catalog Sync (All 29 Active Manifests)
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

    pub async fn sync_projects_from_dir(&self, projects_dir: &Path) -> Result<Value, HubError> {
        const PROJECTS_SYNC_STATE_KEY: &str = "rust_project_files_v2";

        if !projects_dir.is_dir() {
            let msg = format!(
                "Projects directory missing or not a directory: {}",
                projects_dir.display()
            );
            self.record_catalog_sync_error(&msg);
            return Err(HubError::internal(msg));
        }

        // D-79: Fail closed if projects_dir is unreadable instead of treating it as an empty catalog!
        // Compute BOTH fingerprint and lightweight headers in ONE pass (or via `_catalog_index.json`
        // with zero manifest reads) so fast-path hydration never rescans 68+ MiB of manifests.
        let (fp_hex, headers) = match try_fingerprint_and_headers(projects_dir) {
            Ok(pair) => pair,
            Err(err) => {
                self.record_catalog_sync_error(&err);
                return Err(HubError::internal(err));
            }
        };
        // VB-M59: Safe UTF-8 slice via `.get(..7)` so corrupted non-ASCII `_catalog_index.json` never panics.
        let fp_prefix = fp_hex
            .get(..7)
            .or_else(|| fp_hex.is_ascii().then_some(fp_hex.as_str()))
            .unwrap_or("");
        let fp_int = i64::from_str_radix(fp_prefix, 16).unwrap_or(0);

        // Fast-path: in read-only mode OR when Neon/SQLite already synced the exact same
        // on-disk manifest fingerprint, hydrate only lightweight headers (~18 MB RSS, ~50ms).
        let already_synced = if self.db.is_read_only() {
            true
        } else {
            let conn = self.db.read().await;
            let state_row = conn
                .query_opt(
                    "SELECT version FROM seed_state WHERE key = ?",
                    &[DbValue::from(PROJECTS_SYNC_STATE_KEY)],
                )
                .await
                .ok()
                .flatten();
            let state_matches = state_row.as_ref().map(|r| r.get_i64("version")) == Some(fp_int);
            if state_matches {
                let mission_cnt = conn
                    .query_opt(
                        "SELECT COUNT(*) AS c FROM missions WHERE is_community_project = 1 AND COALESCE(listing_source, 'manual') != 'auto' AND status != 'archived'",
                        &[],
                    )
                    .await
                    .ok()
                    .flatten()
                    .map(|r| r.get_i64("c"))
                    .unwrap_or(0);
                // Also ensure public_sources is populated (D-59) before skipping full sync!
                let source_cnt = conn
                    .query_opt("SELECT COUNT(*) AS c FROM public_sources", &[])
                    .await
                    .ok()
                    .flatten()
                    .map(|r| r.get_i64("c"))
                    .unwrap_or(0);
                mission_cnt > 0 && source_cnt > 0
            } else {
                false
            }
        };

        if already_synced {
            {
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
            }
            {
                let mut ch = self.catalog_health.write();
                ch.attempted = true;
                ch.synced = headers.len();
                ch.invalid = 0;
                ch.ok = !headers.is_empty();
                ch.last_error = if headers.is_empty() {
                    Some("No active projects found during fast-path hydration.".to_string())
                } else {
                    None
                };
            }
            return Ok(json!({
                "synced": headers.len(),
                "invalid": 0,
                "cached_fingerprint": true,
                "read_only": self.db.is_read_only(),
            }));
        }

        // VB-M30: On PostgreSQL, acquire the non-blocking advisory lock BEFORE calling
        // `try_load_projects` (68+ MiB) so lock-busy concurrent cold starts never waste RAM/CPU.
        let now = utc_now_iso();
        let mut pg_tx: Option<DbTx<'_>> = if self.db.is_postgres() {
            let mut tx = self.db.tx().await?;
            let locked = tx
                .query_opt(
                    "SELECT pg_try_advisory_xact_lock(?) AS locked",
                    &[DbValue::Int(PG_PROJECT_SYNC_ADVISORY_LOCK_KEY)],
                )
                .await?
                .map(|r| r.get_bool("locked"))
                .unwrap_or(true);
            if !locked {
                // Hydrate lightweight aliases/codes from headers without reading full manifests.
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
                let mut ch = self.catalog_health.write();
                ch.attempted = true;
                ch.synced = headers.len();
                ch.invalid = 0;
                ch.ok = !headers.is_empty();
                ch.last_error = None;
                return Ok(json!({
                    "synced": headers.len(),
                    "invalid": 0,
                    "skipped_lock_busy": true,
                }));
            }
            Some(tx)
        } else {
            None
        };

        let loaded = match try_load_projects(projects_dir) {
            Ok(l) => l,
            Err(err) => {
                self.record_catalog_sync_error(&err);
                return Err(HubError::internal(err));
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
            let existing_active = if let Some(ref mut tx) = pg_tx {
                tx.query_opt(
                    "SELECT COUNT(*) AS c FROM missions WHERE is_community_project = 1 AND COALESCE(listing_source, 'manual') != 'auto' AND status != 'archived'",
                    &[],
                )
                .await?
                .map(|r| r.get_i64("c"))
                .unwrap_or(0)
            } else {
                self.db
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
                    .unwrap_or(0)
            };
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

        let mut tx = match pg_tx {
            Some(tx) => tx,
            None => self.db.tx().await?,
        };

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
            UpdateClaimed {
                tid: String,
                actual_mid: String,
                slug: String,
                method: String,
                task_type: String,
                title: String,
                instructions: String,
                payload_str: String,
                completed_payload_str: String,
                dataset_key: String,
                fq_type: String,
                work_type: String,
                est_tokens: Option<i64>,
                est_basis: String,
            },
            ClearClaimedPendingSync {
                tid: String,
            },
            UpdateIdle {
                tid: String,
                actual_mid: String,
                slug: String,
                method: String,
                task_type: String,
                title: String,
                instructions: String,
                payload_str: String,
                completed_payload_str: String,
                dataset_key: String,
                fq_type: String,
                work_type: String,
                est_tokens: Option<i64>,
                est_basis: String,
            },
        }

        let mut synced_mission_ids: HashSet<String> = HashSet::new();
        let mut touched_mission_ids: HashSet<String> = HashSet::new();
        let mut total_tasks_upserted = 0usize;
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
                .unwrap_or("M5");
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
                    let sync_completed_payload = if t_method.eq_ignore_ascii_case("UB1") {
                        let ex_pj = loads_json(Some(&ex_payload_str), json!({}));
                        ub_line_keys(&ex_pj) == ub_line_keys(&t_payload)
                    } else {
                        true
                    };
                    let completed_payload_str = if sync_completed_payload {
                        payload_str.clone()
                    } else {
                        ex_payload_str.clone()
                    };
                    if ex_status == "completed" {
                        // VB2-AWD-C02: Sync updated manifest metadata & payload definition onto
                        // already-completed manifest tasks while preserving execution/completion state.
                        let completed_meta_changed = ex_mid != actual_mid
                            || ex.get_str("mission_slug") != slug
                            || ex.get_str("title") != t_title
                            || ex.get_str("dataset_key") != dataset_key
                            || ex.get_str("financial_quantity_type") != fq_type
                            || ex.get_str("work_type") != work_type
                            || ex_payload_str != completed_payload_str;
                        if completed_meta_changed {
                            planned_task_ops.push(PlannedTaskOp::UpdateCompleted {
                                tid: full_tid,
                                actual_mid: actual_mid.clone(),
                                slug: slug.clone(),
                                title: t_title.to_string(),
                                dataset_key: dataset_key.to_string(),
                                fq_type: fq_type.to_string(),
                                work_type: work_type.to_string(),
                                payload_str: completed_payload_str,
                            });
                        }
                    } else if ex_status == "claimed" {
                        let full_unchanged = ex_mid == actual_mid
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
                        if !full_unchanged {
                            planned_task_ops.push(PlannedTaskOp::UpdateClaimed {
                                tid: full_tid,
                                actual_mid: actual_mid.clone(),
                                slug: slug.clone(),
                                method: t_method.to_string(),
                                task_type: t_type.to_string(),
                                title: t_title.to_string(),
                                instructions: t_instr.to_string(),
                                payload_str,
                                completed_payload_str,
                                dataset_key: dataset_key.to_string(),
                                fq_type: fq_type.to_string(),
                                work_type: work_type.to_string(),
                                est_tokens,
                                est_basis: est_basis.to_string(),
                            });
                        } else if ex
                            .get_opt_str("pending_sync_json")
                            .as_deref()
                            .is_some_and(|s| !s.trim().is_empty())
                        {
                            planned_task_ops
                                .push(PlannedTaskOp::ClearClaimedPendingSync { tid: full_tid });
                        }
                    } else {
                        let next_status = if ex_status == "retired" {
                            "queued"
                        } else {
                            ex_status.as_str()
                        };
                        let has_pending_sync = ex
                            .get_opt_str("pending_sync_json")
                            .as_deref()
                            .is_some_and(|s| !s.trim().is_empty());
                        let unchanged = ex_mid == actual_mid
                            && ex_status == next_status
                            && !has_pending_sync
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
                        if !unchanged {
                            planned_task_ops.push(PlannedTaskOp::UpdateIdle {
                                tid: full_tid,
                                actual_mid: actual_mid.clone(),
                                slug: slug.clone(),
                                method: t_method.to_string(),
                                task_type: t_type.to_string(),
                                title: t_title.to_string(),
                                instructions: t_instr.to_string(),
                                payload_str,
                                completed_payload_str,
                                dataset_key: dataset_key.to_string(),
                                fq_type: fq_type.to_string(),
                                work_type: work_type.to_string(),
                                est_tokens,
                                est_basis: est_basis.to_string(),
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
                | PlannedTaskOp::UpdateClaimed { tid, .. }
                | PlannedTaskOp::ClearClaimedPendingSync { tid }
                | PlannedTaskOp::UpdateIdle { tid, .. } => tid.as_str(),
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
                PlannedTaskOp::UpdateClaimed {
                    tid,
                    actual_mid,
                    slug,
                    method,
                    task_type,
                    title,
                    instructions,
                    payload_str,
                    completed_payload_str,
                    dataset_key,
                    fq_type,
                    work_type,
                    est_tokens,
                    est_basis,
                } => {
                    // D-78 + W3-AWD-H05: Record the full revised definition in pending_sync_json
                    // so release/expiry/revoke/submit reconciles cleanly without dropping updates.
                    let pending_sync = json!({
                        "action": "update",
                        "title": title,
                        "instructions": instructions,
                        "payload_json": payload_str,
                        "methodology_code": method,
                        "task_type": task_type,
                        "dataset_key": dataset_key,
                        "financial_quantity_type": fq_type,
                        "work_type": work_type,
                        "estimated_tokens": est_tokens,
                        "estimate_basis": est_basis,
                    });
                    let updated_claimed = tx
                        .execute(
                            "UPDATE tasks SET mission_id = ?, mission_slug = ?, title = ?, instructions = ?, \
                             estimated_tokens = COALESCE(?, estimated_tokens), estimate_basis = ?, \
                             pending_sync_json = ?, updated_at = ? \
                             WHERE id = ? AND status = 'claimed'",
                            &[
                                DbValue::from(actual_mid.as_str()),
                                DbValue::from(slug.as_str()),
                                DbValue::from(title.as_str()),
                                DbValue::from(instructions.as_str()),
                                DbValue::from(est_tokens),
                                DbValue::from(est_basis.as_str()),
                                DbValue::from(dumps_json(&pending_sync)),
                                DbValue::from(now.as_str()),
                                DbValue::from(tid.as_str()),
                            ],
                        )
                        .await?;
                    if updated_claimed == 0 {
                        let updated_idle = tx
                            .execute(
                                "UPDATE tasks SET mission_id = ?, mission_slug = ?, methodology_code = ?, \
                                 task_type = ?, title = ?, instructions = ?, payload_json = ?, \
                                 status = CASE WHEN status = 'retired' THEN 'queued' ELSE status END, \
                                 dataset_key = ?, financial_quantity_type = ?, work_type = ?, \
                                 estimated_tokens = ?, estimate_basis = ?, pending_sync_json = NULL, updated_at = ? \
                                 WHERE id = ? AND status IN ('queued', 'retired', 'quarantined')",
                                &[
                                    DbValue::from(actual_mid.as_str()),
                                    DbValue::from(slug.as_str()),
                                    DbValue::from(method.as_str()),
                                    DbValue::from(task_type.as_str()),
                                    DbValue::from(title.as_str()),
                                    DbValue::from(instructions.as_str()),
                                    DbValue::from(payload_str.as_str()),
                                    DbValue::from(dataset_key.as_str()),
                                    DbValue::from(fq_type.as_str()),
                                    DbValue::from(work_type.as_str()),
                                    DbValue::from(est_tokens),
                                    DbValue::from(est_basis.as_str()),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(tid.as_str()),
                                ],
                            )
                            .await?;
                        if updated_idle == 0 {
                            // Task concurrently completed: sync safe completed-task metadata too!
                            tx.execute(
                                "UPDATE tasks SET mission_id = ?, mission_slug = ?, title = ?, \
                                 dataset_key = ?, financial_quantity_type = ?, work_type = ?, \
                                 payload_json = ?, pending_sync_json = NULL, updated_at = ? \
                                 WHERE id = ? AND status = 'completed'",
                                &[
                                    DbValue::from(actual_mid.as_str()),
                                    DbValue::from(slug.as_str()),
                                    DbValue::from(title.as_str()),
                                    DbValue::from(dataset_key.as_str()),
                                    DbValue::from(fq_type.as_str()),
                                    DbValue::from(work_type.as_str()),
                                    DbValue::from(completed_payload_str.as_str()),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(tid.as_str()),
                                ],
                            )
                            .await?;
                        }
                    }
                }
                PlannedTaskOp::ClearClaimedPendingSync { tid } => {
                    let cleared_claimed = tx
                        .execute(
                            "UPDATE tasks SET pending_sync_json = NULL, updated_at = ? \
                             WHERE id = ? AND status = 'claimed'",
                            &[DbValue::from(now.as_str()), DbValue::from(tid.as_str())],
                        )
                        .await?;
                    if cleared_claimed == 0 {
                        tx.execute(
                            "UPDATE tasks SET \
                             status = CASE WHEN status = 'retired' THEN 'queued' ELSE status END, \
                             pending_sync_json = NULL, updated_at = ? \
                             WHERE id = ? AND status IN ('queued', 'retired', 'quarantined')",
                            &[DbValue::from(now.as_str()), DbValue::from(tid.as_str())],
                        )
                        .await?;
                    }
                }
                PlannedTaskOp::UpdateIdle {
                    tid,
                    actual_mid,
                    slug,
                    method,
                    task_type,
                    title,
                    instructions,
                    payload_str,
                    completed_payload_str,
                    dataset_key,
                    fq_type,
                    work_type,
                    est_tokens,
                    est_basis,
                } => {
                    let updated_idle = tx
                        .execute(
                            "UPDATE tasks SET mission_id = ?, mission_slug = ?, methodology_code = ?, \
                             task_type = ?, title = ?, instructions = ?, payload_json = ?, \
                             status = CASE WHEN status = 'retired' THEN 'queued' ELSE status END, \
                             dataset_key = ?, financial_quantity_type = ?, work_type = ?, \
                             estimated_tokens = ?, estimate_basis = ?, pending_sync_json = NULL, updated_at = ? \
                             WHERE id = ? AND status IN ('queued', 'retired', 'quarantined')",
                            &[
                                DbValue::from(actual_mid.as_str()),
                                DbValue::from(slug.as_str()),
                                DbValue::from(method.as_str()),
                                DbValue::from(task_type.as_str()),
                                DbValue::from(title.as_str()),
                                DbValue::from(instructions.as_str()),
                                DbValue::from(payload_str.as_str()),
                                DbValue::from(dataset_key.as_str()),
                                DbValue::from(fq_type.as_str()),
                                DbValue::from(work_type.as_str()),
                                DbValue::from(est_tokens),
                                DbValue::from(est_basis.as_str()),
                                DbValue::from(now.as_str()),
                                DbValue::from(tid.as_str()),
                            ],
                        )
                        .await?;
                    if updated_idle == 0 {
                        let pending_sync = json!({
                            "action": "update",
                            "title": title,
                            "instructions": instructions,
                            "payload_json": payload_str,
                            "methodology_code": method,
                            "task_type": task_type,
                            "dataset_key": dataset_key,
                            "financial_quantity_type": fq_type,
                            "work_type": work_type,
                            "estimated_tokens": est_tokens,
                            "estimate_basis": est_basis,
                        });
                        let deferred = tx
                            .execute(
                                "UPDATE tasks SET mission_id = ?, mission_slug = ?, title = ?, instructions = ?, \
                                 estimated_tokens = COALESCE(?, estimated_tokens), estimate_basis = ?, \
                                 pending_sync_json = ?, updated_at = ? \
                                 WHERE id = ? AND status = 'claimed'",
                                &[
                                    DbValue::from(actual_mid.as_str()),
                                    DbValue::from(slug.as_str()),
                                    DbValue::from(title.as_str()),
                                    DbValue::from(instructions.as_str()),
                                    DbValue::from(est_tokens),
                                    DbValue::from(est_basis.as_str()),
                                    DbValue::from(dumps_json(&pending_sync)),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(tid.as_str()),
                                ],
                            )
                            .await?;
                        if deferred == 0 {
                            tx.execute(
                                "UPDATE tasks SET mission_id = ?, mission_slug = ?, title = ?, \
                                 dataset_key = ?, financial_quantity_type = ?, work_type = ?, \
                                 payload_json = ?, pending_sync_json = NULL, updated_at = ? \
                                 WHERE id = ? AND status = 'completed'",
                                &[
                                    DbValue::from(actual_mid.as_str()),
                                    DbValue::from(slug.as_str()),
                                    DbValue::from(title.as_str()),
                                    DbValue::from(dataset_key.as_str()),
                                    DbValue::from(fq_type.as_str()),
                                    DbValue::from(work_type.as_str()),
                                    DbValue::from(completed_payload_str.as_str()),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(tid.as_str()),
                                ],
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
                    mission_id = excluded.mission_id, \
                    mission_slug = excluded.mission_slug, \
                    methodology_code = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.methodology_code ELSE tasks.methodology_code END, \
                    task_type = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.task_type ELSE tasks.task_type END, \
                    title = CASE WHEN tasks.status != 'completed' THEN excluded.title ELSE tasks.title END, \
                    instructions = CASE WHEN tasks.status != 'completed' THEN excluded.instructions ELSE tasks.instructions END, \
                    payload_json = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.payload_json ELSE tasks.payload_json END, \
                    status = CASE WHEN tasks.status = 'retired' THEN 'queued' ELSE tasks.status END, \
                    dataset_key = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.dataset_key ELSE tasks.dataset_key END, \
                    financial_quantity_type = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.financial_quantity_type ELSE tasks.financial_quantity_type END, \
                    work_type = CASE WHEN tasks.status IN ('queued', 'retired') THEN excluded.work_type ELSE tasks.work_type END, \
                    estimated_tokens = CASE WHEN tasks.status != 'completed' THEN excluded.estimated_tokens ELSE tasks.estimated_tokens END, \
                    estimate_basis = CASE WHEN tasks.status != 'completed' THEN excluded.estimate_basis ELSE tasks.estimate_basis END, \
                    pending_sync_json = CASE WHEN tasks.status IN ('queued', 'retired') THEN NULL ELSE tasks.pending_sync_json END, \
                    updated_at = excluded.updated_at",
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

        // Retire/defer removed manifest tasks that were `claimed` or `queued` at snapshot time,
        // catching ALL concurrent `claimed -> completed` and `queued -> claimed -> completed` races (`W3-AWD-H06`).
        let pending_retire = dumps_json(&json!({"action": "retire"}));
        let mut late_completed_retirements: Vec<(String, String)> = Vec::new();
        for (qid, qstatus, qmid) in retire_active_or_queued {
            if qstatus == "claimed" {
                let deferred = tx
                    .execute(
                        "UPDATE tasks SET pending_sync_json = ?, updated_at = ? \
                         WHERE id = ? AND status = 'claimed'",
                        &[
                            DbValue::from(pending_retire.as_str()),
                            DbValue::from(now.as_str()),
                            DbValue::from(qid.as_str()),
                        ],
                    )
                    .await?;
                if deferred == 0 {
                    let retired_idle = tx
                        .execute(
                            "UPDATE tasks SET status = 'retired', pending_sync_json = NULL, updated_at = ? \
                             WHERE id = ? AND status IN ('queued', 'retired')",
                            &[DbValue::from(now.as_str()), DbValue::from(qid.as_str())],
                        )
                        .await?;
                    if retired_idle == 0 {
                        // Task concurrently transitioned `claimed -> completed`.
                        late_completed_retirements.push((qid, qmid));
                    }
                }
            } else {
                let retired_now = tx
                    .execute(
                        "UPDATE tasks SET status = 'retired', pending_sync_json = NULL, updated_at = ? \
                         WHERE id = ? AND status IN ('queued', 'retired')",
                        &[DbValue::from(now.as_str()), DbValue::from(qid.as_str())],
                    )
                    .await?;
                if retired_now == 0 {
                    let deferred_claimed = tx
                        .execute(
                            "UPDATE tasks SET pending_sync_json = ?, updated_at = ? \
                             WHERE id = ? AND status = 'claimed'",
                            &[
                                DbValue::from(pending_retire.as_str()),
                                DbValue::from(now.as_str()),
                                DbValue::from(qid.as_str()),
                            ],
                        )
                        .await?;
                    if deferred_claimed == 0 {
                        // Task concurrently transitioned `queued -> claimed -> completed`.
                        late_completed_retirements.push((qid, qmid));
                    }
                }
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
                        let old_src_prefix = format!("{}-src-%", escape_like(stale_slug));
                        tx.execute(
                            "UPDATE evidence_artifacts SET source_id = NULL \
                             WHERE source_id IN (SELECT id FROM public_sources WHERE slug LIKE ? ESCAPE '\\')",
                            &[DbValue::from(old_src_prefix.as_str())],
                        )
                        .await?;
                        tx.execute(
                            "DELETE FROM public_sources WHERE slug LIKE ? ESCAPE '\\'",
                            &[DbValue::from(old_src_prefix.as_str())],
                        )
                        .await?;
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
            let src_slug_prefix = format!("{}-src-%", escape_like(&mu.slug));
            if kept_src_ids.is_empty() {
                tx.execute(
                    "UPDATE evidence_artifacts SET source_id = NULL \
                     WHERE source_id IN (SELECT id FROM public_sources WHERE slug LIKE ? ESCAPE '\\')",
                    &[DbValue::from(src_slug_prefix.as_str())],
                )
                .await?;
                tx.execute(
                    "DELETE FROM public_sources WHERE slug LIKE ? ESCAPE '\\'",
                    &[DbValue::from(src_slug_prefix.as_str())],
                )
                .await?;
            } else {
                let ph = vec!["?"; kept_src_ids.len()].join(", ");
                let mut del_params = vec![DbValue::from(src_slug_prefix.as_str())];
                for kid in &kept_src_ids {
                    del_params.push(DbValue::from(kid.as_str()));
                }
                tx.execute(
                    &format!(
                        "UPDATE evidence_artifacts SET source_id = NULL \
                         WHERE source_id IN (SELECT id FROM public_sources WHERE slug LIKE ? ESCAPE '\\' AND id NOT IN ({ph}))"
                    ),
                    &del_params,
                )
                .await?;
                tx.execute(
                    &format!(
                        "DELETE FROM public_sources WHERE slug LIKE ? ESCAPE '\\' AND id NOT IN ({ph})"
                    ),
                    &del_params,
                )
                .await?;
            }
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
                    let arch_prefix = format!("{}-src-%", escape_like(&mslug));
                    tx.execute(
                        "UPDATE evidence_artifacts SET source_id = NULL \
                         WHERE source_id IN (SELECT id FROM public_sources WHERE slug LIKE ? ESCAPE '\\')",
                        &[DbValue::from(arch_prefix.as_str())],
                    )
                    .await?;
                    tx.execute(
                        "DELETE FROM public_sources WHERE slug LIKE ? ESCAPE '\\'",
                        &[DbValue::from(arch_prefix.as_str())],
                    )
                    .await?;
                }
            }
        }

        if loaded.invalid.is_empty() && late_completed_retirements.is_empty() {
            tx.execute(
                "INSERT INTO seed_state (key, version, updated_at) VALUES (?, ?, ?) \
                 ON CONFLICT (key) DO UPDATE SET version = excluded.version, updated_at = excluded.updated_at",
                &[
                    DbValue::from(PROJECTS_SYNC_STATE_KEY),
                    DbValue::Int(fp_int),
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
            for qid in &late_tids {
                tx2.execute(
                    "UPDATE tasks SET status = 'retired', pending_sync_json = NULL, updated_at = ? \
                     WHERE id = ? AND status = 'completed'",
                    &[DbValue::from(now.as_str()), DbValue::from(qid.as_str())],
                )
                .await?;
            }
            for mid in &late_mids {
                Self::refresh_mission_counters_on_tx(&mut tx2, mid).await?;
            }
            if loaded.invalid.is_empty() {
                tx2.execute(
                    "INSERT INTO seed_state (key, version, updated_at) VALUES (?, ?, ?) \
                     ON CONFLICT (key) DO UPDATE SET version = excluded.version, updated_at = excluded.updated_at",
                    &[
                        DbValue::from(PROJECTS_SYNC_STATE_KEY),
                        DbValue::Int(fp_int),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await?;
            }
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
        Ok(json!({
            "synced": loaded.valid.len(),
            "invalid": loaded.invalid.len(),
            "tasks_upserted": total_tasks_upserted,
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
                       AND COALESCE(f.editorial_status, 'none') NOT IN ('quarantined', 'retracted', 'under_review') \
                       AND (f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN ( \
                           SELECT tq.id FROM tasks tq WHERE tq.status IN ('retired', 'quarantined') \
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
                   AND COALESCE(f.editorial_status, 'none') NOT IN ('quarantined', 'retracted', 'under_review') \
                   AND (f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN ( \
                       SELECT tq.id FROM tasks tq WHERE tq.status IN ('retired', 'quarantined') \
                   ))",
                &[DbValue::from(refresh_mid)],
            )
            .await?;
        let cleared_findings_c = cleared_rows.len() as i64;
        let cleared_c: i64 = cleared_rows
            .iter()
            .map(|r| {
                let m = loads_json(r.get_opt_str("anomaly_metrics_json").as_deref(), json!({}));
                m.get("cleared_count")
                    .and_then(Value::as_i64)
                    .filter(|&c| c > 0)
                    .unwrap_or(1)
            })
            .sum();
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
