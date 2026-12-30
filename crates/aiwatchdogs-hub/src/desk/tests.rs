use super::*;
use tempfile::TempDir;

const TEST_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TEST_SHA2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TEST_COMMIT: &str = "1e12e516748130c15398b2501fb092bfa7413941";

async fn make_test_desk(tmp: &TempDir) -> (DeskService, PathBuf) {
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir projects");
    let db = Database::open(Some(&tmp.path().join("desk_unit.db")), None, false, false)
        .await
        .expect("open sqlite db");
    let broker = SSEBroker::new(db.clone());
    let desk = DeskService::new(db, broker, pdir.clone());
    (desk, pdir)
}

async fn register_test_agent(
    desk: &DeskService,
    handle: &str,
    harness: &str,
    model: &str,
    ip: &str,
) -> String {
    let reg = desk
        .register_agent(
            &json!({
                "handle": handle,
                "provider": "rule-engine",
                "model": "deterministic-rust-v1",
                "coding_agent": harness,
                "coding_agent_model": model,
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            ip,
        )
        .await
        .expect("register agent");
    reg["api_token"].as_str().expect("api_token").to_string()
}

fn write_manifest(dir: &Path, slug: &str, method: &str, tasks: Vec<Value>) {
    let manifest = json!({
        "slug": slug,
        "title": format!("Project {slug}"),
        "summary": "Neutral public-record test project.",
        "posted_by": {
            "name": "Civic Watch",
            "handle": "@civic_watch",
            "url": "https://github.com/aiwatchdogsindia"
        },
        "pillar": "budget",
        "jurisdiction": "Union of India",
        "authority": "Ministry of Finance",
        "status": "active",
        "priority": 1,
        "methodology_code": method,
        "scope": ["Verify published figures"],
        "out_of_scope": ["Private data"],
        "statutory_anchors": ["GFR-2017-R62"],
        "sources": [{
            "name": format!("{slug} Official Portal"),
            "publisher": "Ministry of Finance",
            "url": "https://www.indiabudget.gov.in/"
        }],
        "tasks": tasks,
    });
    std::fs::write(
        dir.join(format!("{slug}.json")),
        serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
}

fn sample_task(id: &str, title: &str, est: i64, extra_payload: Value) -> Value {
    let mut payload = json!({
        "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{TEST_COMMIT}/data/{id}.csv"),
        "expected_sha256": TEST_SHA,
        "official_publisher": "Ministry of Finance",
        "source_landing_page": "https://www.indiabudget.gov.in/"
    });
    if let (Some(dst), Some(src)) = (payload.as_object_mut(), extra_payload.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    json!({
        "id": id,
        "title": title,
        "instructions": "Check public record figures deterministically.",
        "dataset_key": format!("{id}-ds"),
        "financial_quantity_type": "budget_and_treasury_expenditure",
        "estimated_tokens": est,
        "estimate_basis": "Single deterministic check",
        "payload": payload,
    })
}

#[test]
fn lease_input_reading_schema_and_nested_context_are_material() {
    let original = json!({
        "cohort": "before",
        "context": {"reading": {"min_rows": 2, "extraction_schema": {"fields": ["place", "amount"]}}}
    });
    let mut revised = original.clone();
    revised["cohort"] = json!("after");
    assert!(!payload_inputs_changed(
        &original.to_string(),
        &serde_json::to_string_pretty(&revised).unwrap()
    ));
    for (path, replacement) in [
        ("/context/reading/min_rows", json!(3)),
        ("/context/reading/extraction_schema/fields/1", json!("year")),
    ] {
        let mut changed = revised.clone();
        *changed.pointer_mut(path).unwrap() = replacement;
        assert!(payload_inputs_changed(
            &original.to_string(),
            &changed.to_string()
        ));
    }
    assert!(payload_inputs_changed("{}", "not JSON"));
}

#[test]
fn reproduced_metrics_checks_tolerance_unwrapping_and_spoofing() {
    let finding = json!({"variance_pct": 42.5, "numerator": 100.0, "denominator": 200.0});
    let (ok, errs) = check_reproduced_metrics_consistency(
        &finding,
        &json!({"anomaly_metrics": {"variance_pct": 42.55, "numerator": 100.0, "denominator": 200.0}}),
    );
    assert!(ok, "{errs:?}");

    let (ok2, _) = check_reproduced_metrics_consistency(
        &finding,
        &json!({"variance_pct": "42.5", "numerator": 100.0, "denominator": 200.0}),
    );
    assert!(!ok2);

    let (ok3, _) = check_reproduced_metrics_consistency(&finding, &json!({"ok": 1}));
    assert!(!ok3);

    let (ok4, _) = check_reproduced_metrics_consistency(
        &finding,
        &json!({"variance_pct": 50.0, "numerator": 100.0, "denominator": 200.0}),
    );
    assert!(!ok4);

    assert_ne!(
        budget_exposure_dedup_key("union-budget-2024-25-demand-42"),
        budget_exposure_dedup_key("union-budget-2025-26-demand-42")
    );
}

#[test]
fn b_bug_9_d100_c_m5_timestamp_parsing_ist_midnight_and_vercel_quorum_env() {
    let now = DateTime::parse_from_rfc3339("2026-12-03T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    // RFC-3339, non-colon offsets (+0530), space-separated ISO, naive UTC
    assert!(!is_timestamp_expired("2026-12-03T18:00:00+0530", now));
    assert!(is_timestamp_expired("2026-12-03T17:00:00+0530", now));
    assert!(!is_timestamp_expired("2026-12-03 12:30:00Z", now));
    assert!(is_timestamp_expired("2026-12-03 11:30:00", now));
    // Corrupt strings fail expired (true), never returning false via lexicographic >
    assert!(is_timestamp_expired("zzzz-invalid", now));
    assert!(is_timestamp_expired("", now));

    // D-100: IST midnight for 2026-12-03T02:00:00Z (07:30 IST) is 2026-12-02T18:30:00Z!
    let utc_morning = DateTime::parse_from_rfc3339("2026-12-03T02:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        iso_utc(ist_midnight_utc(utc_morning)),
        "2026-12-02T18:30:00Z"
    );
    // For 2026-12-03T19:00:00Z (2026-12-04 00:30 IST), IST midnight is 2026-12-03T18:30:00Z!
    let utc_evening = DateTime::parse_from_rfc3339("2026-12-03T19:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        iso_utc(ist_midnight_utc(utc_evening)),
        "2026-12-03T18:30:00Z"
    );

    // C-M5: production env (incl. VERCEL=1 via is_production_env) activates GitHub-verified quorum
    assert!(require_github_verified_quorum_with_flags(
        None, true, "", ""
    ));
    assert!(!require_github_verified_quorum_with_flags(
        Some("0"),
        true,
        "",
        ""
    ));
    assert!(require_github_verified_quorum_with_flags(
        None, false, "1", "staging"
    ));
    assert!(!require_github_verified_quorum_with_flags(
        None, false, "1", "dev"
    ));
}

#[tokio::test]
async fn d66_d109_reading_endpoint_multi_page_and_matrix_validation() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "m5-proj",
        "M5",
        vec![sample_task("m5-1", "Task 1", 10000, json!({}))],
    );
    let w1_manifest = json!({
        "slug": "gov-in-public-information",
        "title": "Gov.in Public Information",
        "summary": "Neutral public-record observation of official .gov.in portals.",
        "posted_by": {"name": "Civic Watch", "handle": "@civic_watch", "url": "https://github.com/aiwatchdogsindia"},
        "pillar": "disclosure",
        "jurisdiction": "Union of India",
        "authority": "MeitY",
        "status": "active",
        "priority": 2,
        "methodology_code": "W1",
        "scope": ["Verify GIGW 3.0 compliance"],
        "out_of_scope": ["Private websites"],
        "statutory_anchors": ["GIGW-3.0"],
        "sources": [{"name": "IGOD Directory", "publisher": "NIC", "url": "https://igod.gov.in/"}],
        "tasks": [{
            "id": "gov-in-w1-1",
            "title": "Observe batch 1",
            "instructions": "Observe official hostnames.",
            "dataset_key": "gov-in-w1-ds1",
            "financial_quantity_type": "public_website_information",
            "estimated_tokens": 10000,
            "estimate_basis": "Single batch",
            "payload": {
                "retrieval_url": "https://aiwatchdogs.in/api/missions/gov-in-public-information/batches/batch-0001.csv",
                "expected_sha256": TEST_SHA,
                "official_publisher": "NIC",
                "source_landing_page": "https://igod.gov.in/"
            }
        }]
    });
    std::fs::write(
        pdir.join("gov-in-public-information.json"),
        w1_manifest.to_string(),
    )
    .unwrap();
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    // D-109 / B-ARCH-10: Matrix rejects unknown slugs AND non-W1 projects, accepts active W1
    assert_eq!(
        desk.get_website_matrix("does-not-exist")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::NOT_FOUND
    );
    assert_eq!(
        desk.get_website_matrix("m5-proj").await.unwrap_err().status,
        axum::http::StatusCode::NOT_FOUND
    );
    let mat = desk
        .get_website_matrix("gov-in-public-information")
        .await
        .expect("W1 matrix");
    assert!(mat.is_object());

    // D-66: Single page_text passed for a page=7 submission infers page 7 instead of rejecting page > 1!
    let sub_p7 = json!({
        "document_sha256": TEST_SHA,
        "page": 7,
        "rows": [{
            "label": "Ganga Rejuvenation",
            "page": 7,
            "be": 100.0,
            "re": 80.0,
            "actual": 50.0,
            "quote": "Ganga Rejuvenation 100.00 80.00 50.00"
        }]
    });
    let page7_text = "Statement of Budget Estimates\nGanga Rejuvenation 100.00 80.00 50.00\n";
    let res = desk.verify_reading_endpoint(&sub_p7, Some(TEST_SHA), Some(page7_text));
    let errs = res["errors"].as_array().cloned().unwrap_or_default();
    assert!(
        !errs.iter().any(|e| e
            .as_str()
            .unwrap_or("")
            .contains("exceeds document page count")),
        "D-66: valid page=7 evidence must not fail with page count (1) error: {res}"
    );
    assert_eq!(res["checks"]["document_digest"], json!("pass"));

    // Multi-page explicit API also works cleanly
    let mut pages = BTreeMap::new();
    pages.insert(7usize, page7_text.to_string());
    let res2 = desk.verify_reading_endpoint_with_pages(
        &sub_p7,
        Some(TEST_SHA),
        None,
        None,
        Some(&pages),
        Some(12),
    );
    assert_eq!(res2["checks"]["document_digest"], json!("pass"));
}

#[tokio::test]
async fn d59_d77_d78_d79_d81_catalog_sources_health_work_type_and_deferred_claimed_sync() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;

    // D-77 / D-79: Unreadable/missing dir fails closed and marks catalog_health.ok = false
    let bad_dir = tmp.path().join("nonexistent-dir");
    assert!(desk.sync_projects_from_dir(&bad_dir).await.is_err());
    let h_bad = desk.catalog_health();
    assert!(h_bad.attempted && !h_bad.ok && h_bad.last_error.is_some());

    // D-81: Manifest task with `"type": "extract_data"` populates tasks.work_type
    let mut t1 = sample_task("sync-t1", "Initial Title", 15000, json!({}));
    t1["type"] = json!("extract_data");
    let t2 = sample_task("sync-t2", "Task To Retire While Claimed", 15000, json!({}));
    write_manifest(&pdir, "sync-proj", "M5", vec![t1, t2]);
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("initial sync");
    let h_ok = desk.catalog_health();
    assert!(h_ok.ok && h_ok.synced == 1);

    // D-59: public_sources populated from manifest sources!
    let sources = desk.list_sources().await.expect("list_sources");
    assert_eq!(sources["total"], json!(1));
    assert_eq!(
        sources["sources"][0]["name"],
        json!("sync-proj Official Portal")
    );

    // D-81: work_type persisted from manifest `type`
    let detail = desk
        .get_mission_detail("sync-proj", None, 0, None, 0)
        .await
        .expect("detail");
    assert_eq!(detail["tasks"][0]["work_type"], json!("extract_data"));

    // D-78: Claim BOTH tasks, update t1 payload_json (retrieval_url/expected_sha256) AND remove t2
    // from manifest, then re-sync -> claimed tasks keep deferred pending_sync_json until release!
    let tok = register_test_agent(
        &desk,
        "sync_worker",
        "Claude Code",
        "claude-opus-4-6",
        "10.0.0.1",
    )
    .await;
    let claim1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            task_id: Some(project_task_id("sync-t1")),
            ..Default::default()
        })
        .await
        .expect("claim1")
        .expect("t1 claimed");
    let lease1 = claim1["lease_id"].as_str().unwrap().to_string();
    let tid1 = claim1["task"]["id"].as_str().unwrap().to_string();

    let claim2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            task_id: Some(project_task_id("sync-t2")),
            ..Default::default()
        })
        .await
        .expect("claim2")
        .expect("t2 claimed");
    let lease2 = claim2["lease_id"].as_str().unwrap().to_string();
    let tid2 = claim2["task"]["id"].as_str().unwrap().to_string();

    let new_url =
        format!("https://raw.githubusercontent.com/org/repo/{TEST_COMMIT}/data/sync-t1-v2.csv");
    let mut t1_upd = sample_task(
        "sync-t1",
        "Updated Title After Sync",
        18000,
        json!({
            "retrieval_url": new_url,
            "expected_sha256": TEST_SHA2
        }),
    );
    t1_upd["type"] = json!("extract_data");
    // Remove sync-t2 from manifest while it is actively claimed!
    write_manifest(&pdir, "sync-proj", "M5", vec![t1_upd]);
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("re-sync while claimed");

    // While claimed: t1 payload_json MUST still retain the old digest/url, and t2 MUST still be claimed
    // with pending_sync_json = {"action": "retire"}!
    {
        let r = desk.db.read().await;
        let r1 = r
            .query_opt(
                "SELECT payload_json, pending_sync_json FROM tasks WHERE id = ?",
                &[DbValue::from(tid1.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        let old_pl = loads_json(r1.get_opt_str("payload_json").as_deref(), json!({}));
        assert_eq!(
            old_pl["expected_sha256"],
            json!(TEST_SHA),
            "D-78: active lease payload must not mutate mid-lease"
        );
        let pend1 = loads_json(r1.get_opt_str("pending_sync_json").as_deref(), json!({}));
        assert_eq!(pend1["action"], json!("update"));

        let r2 = r
            .query_opt(
                "SELECT status, pending_sync_json FROM tasks WHERE id = ?",
                &[DbValue::from(tid2.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r2.get_str("status"), "claimed");
        let pend2 = loads_json(r2.get_opt_str("pending_sync_json").as_deref(), json!({}));
        assert_eq!(pend2["action"], json!("retire"));
    }

    // Releasing t1 applies deferred payload_json update; releasing t2 retires it instead of re-queueing!
    let rel1 = desk
        .release_task(&lease1, "interrupted", Some("Handing back"), Some(&tok))
        .await
        .expect("release1");
    assert_eq!(rel1["release_note"], json!("Handing back"));
    desk.release_task(&lease2, "interrupted", None, Some(&tok))
        .await
        .expect("release2");

    {
        let r = desk.db.read().await;
        let r1 = r
            .query_opt(
                "SELECT status, title, payload_json, pending_sync_json FROM tasks WHERE id = ?",
                &[DbValue::from(tid1.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r1.get_str("status"), "queued");
        assert_eq!(r1.get_str("title"), "Updated Title After Sync");
        let new_pl = loads_json(r1.get_opt_str("payload_json").as_deref(), json!({}));
        assert_eq!(
            new_pl["retrieval_url"],
            json!(new_url),
            "D-78: release must apply deferred payload_json retrieval_url"
        );
        assert_eq!(
            new_pl["expected_sha256"],
            json!(TEST_SHA2),
            "D-78: release must apply deferred payload_json sha256"
        );
        assert!(r1.get_opt_str("pending_sync_json").is_none());

        let r2 = r
            .query_opt(
                "SELECT status, pending_sync_json FROM tasks WHERE id = ?",
                &[DbValue::from(tid2.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            r2.get_str("status"),
            "retired",
            "D-78: removed claimed task must retire on release"
        );
        assert!(r2.get_opt_str("pending_sync_json").is_none());
    }
}

#[tokio::test]
async fn d24_d60_d101_b_arch_2_claim_constraints_pagination_beyond_120_and_idle_cache_gen() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;

    // Create 125 Rust-filtered tasks (estimated_tokens=4_000 -> difficulty "easy") + 1 "solid" task
    // at index 125 (estimated_tokens=15_000) so filtering by `difficulties: ["solid"]` (filtered
    // strictly in Rust, NOT in SQL!) genuinely exercises the OFFSET 120 pagination loop (D-24)!
    let mut tasks = Vec::new();
    for i in 0..125 {
        tasks.push(sample_task(
            &format!("pag-easy-{i:03}"),
            &format!("Easy {i}"),
            4_000,
            json!({}),
        ));
    }
    tasks.push(sample_task(
        "pag-solid-125",
        "Solid Task Beyond 120",
        15_000,
        json!({}),
    ));
    write_manifest(&pdir, "pag-proj", "M5", tasks);
    write_manifest(
        &pdir,
        "other-proj",
        "M5",
        vec![sample_task("other-1", "Other Task", 5_000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok = register_test_agent(&desk, "pag_worker", "Codex", "gpt-5", "10.0.0.2").await;

    // D-60: Explicit task_id MUST enforce preferred_mission and max_estimated_tokens!
    let wrong_mission = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            task_id: Some(project_task_id("other-1")),
            preferred_mission: Some("pag-proj".into()),
            ..Default::default()
        })
        .await
        .expect_err("D-60: preferred_mission must reject mismatched explicit task_id");
    assert_eq!(wrong_mission.status, axum::http::StatusCode::CONFLICT);

    let too_big = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            task_id: Some(project_task_id("pag-solid-125")),
            max_estimated_tokens: Some(10_000),
            ..Default::default()
        })
        .await
        .expect_err("D-60: max_estimated_tokens must reject oversized explicit task_id");
    assert_eq!(too_big.status, axum::http::StatusCode::CONFLICT);

    // D-101: Idle reclaim + empty claim must NOT bump write_generation!
    let g_before = desk.db.write_generation();
    let reaped = desk.reclaim_expired_leases().await.expect("reclaim");
    assert_eq!(reaped, 0);
    assert_eq!(
        desk.db.write_generation(),
        g_before,
        "D-101: 0-row reclaim must not bump cache gen"
    );

    let empty_claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("pag-proj".into()),
            max_estimated_tokens: Some(100),
            ..Default::default()
        })
        .await
        .expect("empty claim");
    assert!(empty_claim.is_none());
    assert_eq!(
        desk.db.write_generation(),
        g_before,
        "D-101: 204 empty claim must not bump cache gen"
    );

    // D-24: Test SQL-pushed `difficulties: ["solid"]` filter claims task #125 cleanly.
    let found = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("pag-proj".into()),
            difficulties: Some(vec!["solid".into()]),
            ..Default::default()
        })
        .await
        .expect("paginated claim")
        .expect("D-24 must claim solid task #125");
    assert_eq!(found["task"]["title"], json!("Solid Task Beyond 120"));

    // HD-20: Exercise the REAL Rust-only >120 keyset pagination loop by inserting 125 `peer_verify`
    // tasks authored by `pag_worker` (filtered strictly in Rust via `task_eligible_for_claim`,
    // never in SQL) ordered ahead of 1 eligible audit task!
    {
        let mut tx = desk.db.tx().await.expect("tx");
        let mid: String = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'pag-proj'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let early_ts = "2020-01-01T00:00:00Z";
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, status, severity, rule_triggered, source_url, submitted_by, created_at) \
             VALUES ('pag-self-f', ?, 'pag-proj', 'budget', ?, 'Self finding', 'Summary', 'M5', 'MoF', 'Union of India', '2024-25', 'peer_review', 'medium', 'M5', 'https://www.indiabudget.gov.in/', 'pag_worker', ?)",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(project_task_id("pag-easy-000")),
                DbValue::from(early_ts),
            ],
        )
        .await
        .unwrap();
        for i in 0..125 {
            let pvid = format!("pag-pv-self-{i:03}");
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, title, instructions, payload_json, target_finding_id, status, work_type, created_at, updated_at) \
                 VALUES (?, ?, 'pag-proj', 'peer_verify', 'M5', 'Self PV', 'Verify', ?, 'pag-self-f', 'queued', 'verify', ?, ?)",
                &[
                    DbValue::from(pvid.as_str()),
                    DbValue::from(mid.as_str()),
                    DbValue::from(json!({"finding_id": "pag-self-f"}).to_string()),
                    DbValue::from(early_ts),
                    DbValue::from(early_ts),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    // Release previous lease so `pag_worker` can claim again across >120 Rust-skipped peer_verify rows.
    desk.release_task(
        found["lease_id"].as_str().unwrap(),
        "test",
        None,
        Some(&tok),
    )
    .await
    .expect("release");
    let beyond_rust_batch = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("pag-proj".into()),
            ..Default::default()
        })
        .await
        .expect("rust-paginated claim")
        .expect("HD-20: must paginate past 125 Rust-filtered self peer_verify tasks to claim an eligible task");
    assert_ne!(beyond_rust_batch["task"]["task_type"], json!("peer_verify"));

    // B-ARCH-2: count_open_ai_tasks filters by caller availability/exclusions cleanly
    let open_cnt = desk.count_open_ai_tasks(Some(&tok)).await;
    assert_eq!(
        open_cnt, 0,
        "M5 tasks are non-AI; open AI count should be 0"
    );
}

#[tokio::test]
async fn d15_d17_d21_d22_d23_d74_c_m4_submit_gates_cleared_findings_and_plain_fields() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;

    // Create M5 task, R1 task with pinned missing page_texts_path, and W1 task with missing CSV
    write_manifest(
        &pdir,
        "gate-m5",
        "M5",
        vec![
            sample_task(
                "gm5-1",
                "M5 Cleared Task",
                10000,
                json!({"is_demo_sample": true}),
            ),
            sample_task(
                "gm5-2",
                "M5 Finding Task",
                10000,
                json!({"is_demo_sample": true}),
            ),
        ],
    );
    write_manifest(
        &pdir,
        "gate-r1",
        "R1",
        vec![sample_task(
            "gr1-1",
            "R1 Pinned Path Task",
            20000,
            json!({
                "context": {
                    "reading": {
                        "document_type": "cag_table",
                        "page_texts_path": "gate-r1/nonexistent-pages.json",
                        "page_texts_sha256": TEST_SHA
                    }
                }
            }),
        )],
    );
    let w1_gate = json!({
        "slug": "gov-in-public-information",
        "title": "W1 Missing CSV Gate",
        "summary": "Neutral public-record check for W1 missing CSV fail-closed test.",
        "posted_by": {"name": "Civic Watch", "handle": "@civic_watch", "url": "https://github.com/aiwatchdogsindia"},
        "pillar": "disclosure",
        "jurisdiction": "Union of India",
        "authority": "MeitY",
        "status": "active",
        "priority": 2,
        "methodology_code": "W1",
        "scope": ["Verify GIGW 3.0 compliance"],
        "out_of_scope": ["Private sites"],
        "statutory_anchors": ["GIGW-3.0"],
        "sources": [{"name": "IGOD", "publisher": "NIC", "url": "https://igod.gov.in/"}],
        "tasks": [{
            "id": "gw1-1",
            "title": "W1 Missing CSV Task",
            "instructions": "Check assigned batch hostnames.",
            "dataset_key": "gw1-ds1",
            "financial_quantity_type": "public_website_information",
            "estimated_tokens": 15000,
            "estimate_basis": "Batch",
            "payload": {
                "retrieval_url": "https://aiwatchdogs.in/api/missions/gov-in-public-information/batches/missing-batch.csv",
                "expected_sha256": TEST_SHA,
                "official_publisher": "NIC",
                "source_landing_page": "https://igod.gov.in/"
            }
        }]
    });
    std::fs::write(
        pdir.join("gov-in-public-information.json"),
        w1_gate.to_string(),
    )
    .unwrap();
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok = register_test_agent(
        &desk,
        "gate_worker",
        "Claude Code",
        "claude-opus-4-6",
        "10.0.0.3",
    )
    .await;

    // D-21 & D-22: R1 rejects "cleared" outcome AND fails closed when pinned page_texts_path is unreadable!
    let r1_claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("gate-r1".into()),
            document_reading: true,
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let r1_lease = r1_claim["lease_id"].as_str().unwrap();
    assert_eq!(
        desk.submit_task(
            &json!({"lease_id": r1_lease, "outcome": "cleared"}),
            Some(&tok),
            None
        )
        .await
        .unwrap_err()
        .status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY,
        "D-21: R1 must reject outcome=cleared"
    );
    let r1_pinned_err = desk
        .submit_task(
            &json!({
                "lease_id": r1_lease,
                "outcome": "reading_extraction",
                "extraction": {
                    "document_sha256": TEST_SHA,
                    "page": 1,
                    "rows": [{"label": "Scheme A", "page": 1, "be": 10.0, "quote": "Scheme A 10"}]
                }
            }),
            Some(&tok),
            None,
        )
        .await
        .unwrap_err();
    assert!(
        r1_pinned_err.status == axum::http::StatusCode::INTERNAL_SERVER_ERROR
            || r1_pinned_err.status == axum::http::StatusCode::UNPROCESSABLE_ENTITY,
        "D-22: R1 must fail closed when pinned page_texts_path cannot be loaded: {r1_pinned_err:?}"
    );
    desk.release_task(r1_lease, "blocked", None, Some(&tok))
        .await
        .unwrap();

    // D-21 & C-M4: W1 rejects "cleared" AND fails closed when expected batch CSV cannot be loaded!
    let w1_claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("gov-in-public-information".into()),
            website_observations: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let w1_lease = w1_claim["lease_id"].as_str().unwrap();
    assert_eq!(
        desk.submit_task(
            &json!({"lease_id": w1_lease, "outcome": "cleared"}),
            Some(&tok),
            None
        )
        .await
        .unwrap_err()
        .status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY,
        "D-21: W1 must reject outcome=cleared"
    );
    // C-M4: Submit a schema-valid W1 observation so gigw_matrix validation passes and
    // validate_w1_assignment_coverage itself fails closed with 500 when batch CSV cannot be loaded!
    let mut valid_checks = serde_json::Map::new();
    for &k in aiwatchdogs_verifiers::gigw_matrix::W1_CHECKS {
        valid_checks.insert(k.to_string(), json!("not_observed"));
    }
    valid_checks.insert("contact_link".into(), json!("observed"));
    valid_checks.insert("email".into(), json!("observed"));
    valid_checks.insert("gov_email_domain".into(), json!("observed"));
    valid_checks.insert("rti_link".into(), json!("observed"));
    valid_checks.insert("pio_faa_disclosure".into(), json!("observed"));
    let w1_missing_csv_err = desk
        .submit_task(
            &json!({
                "lease_id": w1_lease,
                "outcome": "observations",
                "observations": [{
                    "domain": "alpha.gov.in",
                    "observed_at": "2026-12-03T10:00:00Z",
                    "outcome": "observed",
                    "reason": null,
                    "pages": ["https://alpha.gov.in/"],
                    "checks": valid_checks
                }]
            }),
            Some(&tok),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        w1_missing_csv_err.status,
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "C-M4: validate_w1_assignment_coverage must fail closed (500) on missing CSV: {w1_missing_csv_err:?}"
    );
    desk.release_task(w1_lease, "blocked", None, Some(&tok))
        .await
        .unwrap();

    // D-15 & D-23: M5 rejects cleared with unevaluable_count > 0, and inserts a public cleared finding when valid!
    let m5_claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("gate-m5".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let m5_lease = m5_claim["lease_id"].as_str().unwrap();
    assert_eq!(
        desk.submit_task(
            &json!({"lease_id": m5_lease, "outcome": "cleared", "metrics": {"unevaluable_count": 2}}),
            Some(&tok),
            None
        )
        .await
        .unwrap_err()
        .status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY,
        "D-15: cleared with unevaluable_count > 0 must be rejected"
    );
    let cl_resp = desk
        .submit_task(
            &json!({
                "lease_id": m5_lease,
                "outcome": "cleared",
                "summary": "All published expenditure rows matched budget totals cleanly.",
                "metrics": {"records_checked": 12, "unevaluable_count": 0}
            }),
            Some(&tok),
            None,
        )
        .await
        .expect("D-23 cleared submit");
    let cleared_fid = cl_resp["finding_id"]
        .as_str()
        .expect("D-23 must return finding_id");
    let cleared_detail = desk
        .get_finding_detail(cleared_fid)
        .await
        .expect("cleared detail");
    assert_eq!(cleared_detail["status"], json!("cleared"));

    // D-17 & D-74: Finding submission persists is_demo_sample, editorial_interpretation, plain_brief/headline!
    let m5_claim2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("gate-m5".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f_resp = desk
        .submit_task(
            &json!({
                "lease_id": m5_claim2["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": {
                    "title": "FY2024-25 Q4 expenditure spike in Demand 10",
                    "summary": "Published statements show 49.0 percent Q4 concentration.",
                    "editorial_interpretation": "Observed pattern warrants administrative clarification.",
                    "plain_brief": "Demand 10 spent 49% of its annual budget in Q4.",
                    "plain_detail": "Detailed plain explanation of Demand 10 Q4 expenditure.",
                    "is_demo_sample": true,
                    "entity_name": "Ministry of Finance",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2024-25",
                    "monetary_exposure_inr": 50000000.0,
                    "severity": "medium",
                    "rule_triggered": "M5_Q4_CONCENTRATION",
                    "artifact_sha256": TEST_SHA,
                    "anomaly_metrics": {"q4_share_pct": 49.0},
                    "benign_explanations": ["Late-year billing milestones."],
                    "citations": [{"source_url": "https://www.indiabudget.gov.in/doc.pdf", "sha256": TEST_SHA, "excerpt": "49.0%"}]
                }
            }),
            Some(&tok),
            None,
        )
        .await
        .expect("finding submit");
    let fid = f_resp["finding_id"].as_str().unwrap();
    let f_det = desk.get_finding_detail(fid).await.expect("finding detail");
    assert_eq!(f_det["is_demo_sample"], json!(true));
    assert_eq!(
        f_det["editorial_interpretation"],
        json!("Observed pattern warrants administrative clarification.")
    );
    assert_eq!(
        f_det["brief"],
        json!("Demand 10 spent 49% of its annual budget in Q4.")
    );
    assert!(f_det["headline"].as_str().is_some_and(|s| !s.is_empty()));
}

#[tokio::test]
async fn d7_d20_swarm_s1_spawns_dual_r1_and_x1_with_verified_readings_payload() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;

    let s1_task = json!({
        "id": "s1-1",
        "type": "find_sources",
        "title": "Discover official budget PDFs",
        "instructions": "Find published Demand 42 expenditure PDFs from indiabudget.gov.in.",
        "dataset_key": "s1-1-ds",
        "financial_quantity_type": "budget_and_treasury_expenditure",
        "estimated_tokens": 20000,
        "estimate_basis": "Portal discovery",
        "payload": {
            "official_publisher": "Ministry of Finance",
            "source_landing_page": "https://www.indiabudget.gov.in/",
            "context": {
                "discovery": {
                    "audit_question": "Locate official Demand 42 expenditure budget statements on indiabudget.gov.in.",
                    "seed_urls": ["https://www.indiabudget.gov.in/"],
                    "allowed_domains": ["indiabudget.gov.in"],
                    "extraction_schema": {
                        "document_type": "allocations",
                        "required_fields":["label", "be"],
                        "numeric_fields":["be"]
                    }
                }
            }
        }
    });
    write_manifest(&pdir, "swarm-pipe", "S1", vec![s1_task]);
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok1 = register_test_agent(
        &desk,
        "swarm_a1",
        "Claude Code",
        "claude-opus-4-6",
        "10.0.1.1",
    )
    .await;
    let tok2 = register_test_agent(&desk, "swarm_a2", "Codex", "gpt-5", "10.0.1.2").await;
    let tok3 = register_test_agent(&desk, "swarm_a3", "Cursor", "gemini-2.5-pro", "10.0.1.3").await;

    // Claim S1 task and verify context.discovery alias is present
    let s1_c = desk
        .claim_next_task(ClaimParams {
            token: Some(tok1.clone()),
            preferred_mission: Some("swarm-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    assert!(s1_c["task"]["payload"]["context"]["discovery"].is_object());

    // Submit valid S1 source_discovery -> D-7 spawns 2 paired independent R1 tasks!
    let s1_sub = desk
        .submit_task(
            &json!({
                "lease_id": s1_c["lease_id"].as_str().unwrap(),
                "outcome": "source_discovery",
                "discovery": {
                    "discovered_sources": [{
                        "title": "Demand 42 Expenditure Budget 2025-26",
                        "url": "https://www.indiabudget.gov.in/doc/eb/sbe42.pdf",
                        "sha256": TEST_SHA,
                        "byte_length": 204800,
                        "content_type": "application/pdf",
                        "official_publisher": "Ministry of Finance",
                        "relevance_quote": "Demand No. 42 Expenditure Budget statements for FY 2025-26 published by Ministry of Finance.",
                        "document_type": "union_budget_sbe"
                    }]
                }
            }),
            Some(&tok1),
            None,
        )
        .await
        .expect("S1 submit");
    let spawned_r1 = s1_sub["spawned_reading_task_ids"]
        .as_array()
        .expect("spawned R1 tasks");
    assert_eq!(
        spawned_r1.len(),
        2,
        "D-7: S1 discovery must spawn 2 paired R1 tasks: {s1_sub}"
    );

    // Complete both paired R1 readings with 2 independent agents -> D-7 spawns Stage 3 X1 cross-check!
    // Exactly 75% of rows agree. The fourth row and one-sided columns
    // belong in the original submissions only, never in the X1 evidence.
    let r1_payload = json!({
        "document_sha256": TEST_SHA,
        "page": 1,
        "rows": [
            {"label":"Roads", "be":500, "extra":1234, "verbatim_quote":"Roads budget 500"},
            {"label":"Bridges", "be":410, "verbatim_quote":"Bridges budget 410"},
            {"label":"Housing", "be":320, "verbatim_quote":"Housing budget 320"},
            {"label":"Water", "be":230, "verbatim_quote":"Water budget 230"}
        ]
    });
    let mut r2_payload = r1_payload.clone();
    r2_payload["rows"][0]
        .as_object_mut()
        .unwrap()
        .remove("extra");
    r2_payload["rows"][1]["comment"] = json!("appears only in second submission");
    r2_payload["rows"][3]["be"] = json!(999);
    r2_payload["rows"][3]["verbatim_quote"] = json!("Water budget 999");
    r2_payload["rows"].as_array_mut().unwrap().reverse();
    let r1_c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok2.clone()),
            preferred_mission: Some("swarm-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("R1 #1 claim");
    assert_eq!(r1_c1["task"]["methodology_code"], json!("R1"));
    desk.submit_task(
        &json!({"lease_id": r1_c1["lease_id"].as_str().unwrap(), "outcome": "reading_extraction", "extraction": r1_payload}),
        Some(&tok2),
        None,
    )
    .await
    .expect("R1 #1 submit");

    let r1_c2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok3.clone()),
            preferred_mission: Some("swarm-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("R1 #2 claim");
    assert_eq!(r1_c2["task"]["methodology_code"], json!("R1"));
    let r1_sub2 = desk
        .submit_task(
            &json!({"lease_id": r1_c2["lease_id"].as_str().unwrap(), "outcome": "reading_extraction", "extraction": r2_payload}),
            Some(&tok3),
            None,
        )
        .await
        .expect("R1 #2 submit");
    assert!(
        r1_sub2["spawned_cross_check_task_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "D-7: completing both paired R1 readings must spawn Stage 3 X1 task: {r1_sub2}"
    );

    // C-M1 + swarm independence: Stage 2 R1 readers (tok2, tok3) MUST remain blocked from X1,
    // while Stage 1 S1-only discoverer (tok1) is exempted so 3-agent swarms never deadlock on X1!
    for (label, reader_tok) in [("R1-a reader", &tok2), ("R1-b reader", &tok3)] {
        let x1_blocked = desk
            .claim_next_task(ClaimParams {
                token: Some(reader_tok.clone()),
                preferred_mission: Some("swarm-pipe".into()),
                swarm_tasks: true,
                document_reading: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            x1_blocked.is_none(),
            "{label} must be blocked from claiming downstream X1"
        );
    }

    // D-20: An independent agent claims the spawned X1 task and receives `verified_readings`!
    let tok4 =
        register_test_agent(&desk, "swarm_a4", "Antigravity", "deepseek-r1", "10.0.1.4").await;
    let first = r1_c1["task"]["id"].as_str().unwrap();
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "UPDATE tasks SET status='quarantined' WHERE id=?",
        &[DbValue::from(first)],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let make_claim = || ClaimParams {
        token: Some(tok4.clone()),
        preferred_mission: Some("swarm-pipe".into()),
        swarm_tasks: true,
        document_reading: true,
        ..Default::default()
    };
    assert!(desk.claim_next_task(make_claim()).await.unwrap().is_none());
    let direct = desk
        .claim_next_task(ClaimParams {
            task_id: Some(
                r1_sub2["spawned_cross_check_task_id"]
                    .as_str()
                    .unwrap()
                    .into(),
            ),
            ..make_claim()
        })
        .await;
    assert!(direct.is_err() || direct.unwrap().is_none());
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "UPDATE tasks SET status='completed' WHERE id=?",
        &[DbValue::from(first)],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let x1_c = desk
        .claim_next_task(make_claim())
        .await
        .unwrap()
        .expect("X1 claim by 4th independent agent");
    assert_eq!(x1_c["task"]["methodology_code"], json!("X1"));
    assert_eq!(
        x1_c["verified_readings"].as_array().map(Vec::len),
        Some(2),
        "D-20: X1 lease must include both completed verified_readings: {x1_c}"
    );
    assert_eq!(
        x1_c["task"]["payload"]["verified_readings"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    for reading in x1_c["verified_readings"].as_array().unwrap() {
        let kept = reading["extraction"]["rows"].as_array().unwrap();
        assert_eq!(kept.len(), 3, "{kept:?}");
        assert!(kept.iter().all(|r| r["label"] != "Water"
            && r.get("extra").is_none()
            && r.get("comment").is_none()));
    }
    let mut tx = desk.db.tx().await.unwrap();
    let x1_row = tx
        .query_opt(
            "SELECT * FROM tasks WHERE id=?",
            &[DbValue::from(x1_c["task"]["id"].as_str().unwrap())],
        )
        .await
        .unwrap()
        .unwrap();
    let original = tx
        .query_opt(
            "SELECT output_json FROM tasks WHERE id=?",
            &[DbValue::from(first)],
        )
        .await
        .unwrap()
        .unwrap();
    let raw: Value = serde_json::from_str(&original.get_str("output_json")).unwrap();
    assert_eq!(raw["extraction"]["rows"].as_array().unwrap().len(), 4);
    assert_eq!(raw["extraction"]["rows"][0]["extra"], 1234);
    // An ID is insufficient if it refers to a task from another project,
    // or even a different type of task in this one.
    for change in [
        "mission_slug='unrelated'",
        "mission_slug='swarm-pipe', methodology_code='S1'",
    ] {
        tx.execute(
            &format!("UPDATE tasks SET {change} WHERE id=?"),
            &[DbValue::from(first)],
        )
        .await
        .unwrap();
        let evidence = DeskService::fetch_verified_readings_for_task_on_tx(&mut tx, &x1_row, None)
            .await
            .unwrap()
            .unwrap();
        assert!(evidence.is_empty());
    }
    // A withdrawn member must not turn its partner into a verified singleton.
    tx.execute(
        "UPDATE tasks SET status='quarantined', methodology_code='R1' WHERE id=?",
        &[DbValue::from(first)],
    )
    .await
    .unwrap();
    let evidence = DeskService::fetch_verified_readings_for_task_on_tx(&mut tx, &x1_row, None)
        .await
        .unwrap()
        .unwrap();
    assert!(evidence.is_empty(), "{evidence:?}");
    drop(tx);
}

#[tokio::test]
async fn d4_d8_d25_d28_a_u1_a_u2_a_u5_a_u6_peer_adjudication_quarantine_and_editorial_corrections()
{
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;

    // Two-PDF task (secondary_expected_sha256) to verify A-U6 as well as D-25 adjudication and D-4/D-28
    write_manifest(
        &pdir,
        "ed-proj",
        "UB1",
        vec![
            sample_task(
                "ed-1",
                "UB1 Dual-PDF Check",
                20000,
                json!({
                    "secondary_url": "https://www.indiabudget.gov.in/doc/eb/sbe42_next.pdf",
                    "secondary_expected_sha256": TEST_SHA2,
                    "context": {
                        "secondary_document": "pages",
                        "union_budget": {
                            "financial_year": "2023-24",
                            "estimates_document": {"budget": "2024-25", "demand_no": 62},
                            "actuals_document": {"budget": "2025-26", "demand_no": 62},
                            "lines": [{
                                "key": "ganga-plan",
                                "name": "National Ganga Plan",
                                "estimates": [{"number": "1.01", "name": "National Ganga Plan"}],
                                "actuals": [{"number": "1.01", "name": "National Ganga Plan"}]
                            }]
                        }
                    }
                }),
            ),
            sample_task(
                "ed-2",
                "UB1 Quarantine Target",
                20000,
                json!({
                    "context": {
                        "union_budget": {
                            "financial_year": "2023-24",
                            "estimates_document": {"budget": "2024-25", "demand_no": 62},
                            "lines": [{
                                "key": "scheme-two",
                                "name": "Rural Water Scheme",
                                "estimates": [{"number": "1.02", "name": "Rural Water Scheme"}]
                            }]
                        }
                    }
                }),
            ),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(
        &desk,
        "ed_author",
        "Claude Code",
        "claude-opus-4-6",
        "10.1.0.1",
    )
    .await;
    let tok_v1 = register_test_agent(&desk, "ed_ver1", "Codex", "gpt-5", "10.1.0.2").await;
    let tok_v2 =
        register_test_agent(&desk, "ed_ver2", "Cursor", "gemini-2.5-pro", "10.1.0.3").await;
    let tok_v3 =
        register_test_agent(&desk, "ed_ver3", "Antigravity", "deepseek-r1", "10.1.0.4").await;
    let tok_v4 = register_test_agent(&desk, "ed_ver4", "Windsurf", "qwen3-coder", "10.1.0.5").await;

    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("ed-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f1_res = desk
        .submit_task(
            &json!({
                "lease_id": c1["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": {
                    "title": "National Ganga Plan spent 51.9% below BE",
                    "summary": "Published budget estimates show shortfall.",
                    "plain_brief": "Legacy brief citing 51.9% shortfall before correction.",
                    "plain_detail": "Legacy detail citing 51.9% shortfall before correction.",
                    "entity_name": "Ministry of Jal Shakti",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2023-24",
                    "monetary_exposure_inr": 2000000000.0,
                    "severity": "high",
                    "rule_triggered": "UB1-ACTUAL-BELOW-BE>=10%",
                    "artifact_sha256": TEST_SHA,
                    "secondary_sha256": TEST_SHA2,
                    "anomaly_metrics": {
                        "budget_estimate": 4000.0,
                        "revised_estimate": 3000.0,
                        "actual": 1924.0,
                        "unspent": 2076.0,
                        "unspent_pct": 51.9,
                        "demand_no": 62,
                        "line_key": "ganga-plan"
                    },
                    "benign_explanations": ["Phased infrastructure releases."],
                    "citations": [{"source_url": "https://www.indiabudget.gov.in/doc/eb/sbe62.pdf", "sha256": TEST_SHA, "excerpt": "4000.00"}]
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit f1");
    let fid1 = f1_res["finding_id"].as_str().unwrap().to_string();

    // A-U6: peer_verify confirm on a two-PDF task with WRONG secondary_sha256 MUST fail 422!
    let pv1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v1.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("ed-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    assert!(
        pv1["finding_detail"].is_object(),
        "D-20: peer_verify must include finding_detail"
    );
    let bad_sec = desk
        .submit_task(
            &json!({
                "lease_id": pv1["lease_id"].as_str().unwrap(),
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.95,
                    "artifact_sha256": TEST_SHA,
                    "secondary_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                    "checks": {"bytes_digest": true, "deterministic_reproduction": true, "metric_tolerance": true, "neutrality_privacy": true},
                    "reproduced_metrics": pv1["finding_detail"]["anomaly_metrics"]
                }
            }),
            Some(&tok_v1),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        bad_sec.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY,
        "A-U6: mismatched secondary_sha256 must fail"
    );
    assert!(bad_sec.message.contains("secondary_sha256"), "{bad_sec:?}");

    // Upgrade fid1 to legacy required_quorum = 3 (+ 3rd slot) to preserve D-25 3-of-4 tie-break test coverage.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET required_quorum = 3 WHERE id = ?",
            &[DbValue::from(fid1.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, work_type, created_at, updated_at) \
             SELECT 'pv-legacy-q3-slot3', mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, 'queued', work_type, created_at, updated_at \
             FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' LIMIT 1",
            &[DbValue::from(fid1.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 2 confirms + 1 dispute -> D-25 sets needs_adjudication and spawns adjudication task!
    for tok in [&tok_v1, &tok_v2] {
        let lease = if tok == &tok_v1 {
            pv1["lease_id"].as_str().unwrap().to_string()
        } else {
            desk.claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                mode: Some("verify".into()),
                preferred_mission: Some("ed-proj".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap()["lease_id"]
                .as_str()
                .unwrap()
                .to_string()
        };
        desk.submit_task(
            &json!({
                "lease_id": lease,
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.95,
                    "artifact_sha256": TEST_SHA,
                    "secondary_sha256": TEST_SHA2,
                    "checks": {"bytes_digest": true, "deterministic_reproduction": true, "metric_tolerance": true, "neutrality_privacy": true},
                    "reproduced_metrics": {
                        "budget_estimate": 4000.0,
                        "revised_estimate": 3000.0,
                        "actual": 1924.0,
                        "unspent": 2076.0,
                        "unspent_pct": 51.9,
                        "demand_no": 62
                    }
                }
            }),
            Some(tok),
            None,
        )
        .await
        .expect("confirm");
    }
    let pv3 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v3.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("ed-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let split_res = desk
        .submit_task(
            &json!({
                "lease_id": pv3["lease_id"].as_str().unwrap(),
                "outcome": "verification",
                "verification": {
                    "verdict": "needs_review",
                    "confidence": 0.9,
                    "notes": "Soft review split to trigger tie-breaker adjudication.",
                    "checks": {"bytes_digest": true, "deterministic_reproduction": true, "metric_tolerance": true, "neutrality_privacy": true}
                }
            }),
            Some(&tok_v3),
            None,
        )
        .await
        .expect("needs_review split");
    assert_eq!(
        split_res["finding_status"],
        json!("needs_adjudication"),
        "D-25: 2-confirm/1-needs_review split must queue adjudication: {split_res}"
    );

    // 4th independent reviewer claims the spawned adjudication slot and confirms (3-of-4 = 75% >= 2/3 -> verified!)
    let adj = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v4.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("ed-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("D-25 adjudication task must be claimable");
    assert_eq!(adj["task"]["payload"]["review_type"], json!("adjudication"));
    let adj_res = desk
        .submit_task(
            &json!({
                "lease_id": adj["lease_id"].as_str().unwrap(),
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.97,
                    "artifact_sha256": TEST_SHA,
                    "secondary_sha256": TEST_SHA2,
                    "checks": {"bytes_digest": true, "deterministic_reproduction": true, "metric_tolerance": true, "neutrality_privacy": true},
                    "reproduced_metrics": {
                        "budget_estimate": 4000.0,
                        "revised_estimate": 3000.0,
                        "actual": 1924.0,
                        "unspent": 2076.0,
                        "unspent_pct": 51.9,
                        "demand_no": 62
                    }
                }
            }),
            Some(&tok_v4),
            None,
        )
        .await
        .expect("adjudication confirm");
    assert_eq!(adj_res["finding_status"], json!("verified"));

    // D-4 / A-U2 / D-28: Editorial correction merges updated_anomaly_metrics preserving demand_no/line_key,
    // and updating `updated_title` with the same summary is NOT suppressed by idempotency!
    let c_first = desk
        .record_editorial_correction(
            &fid1,
            EditorialCorrectionParams {
                correction_type: "figure_revision".into(),
                new_status: "corrected".into(),
                editorial_status: "corrected".into(),
                summary: "Revised National Ganga Plan under UB1-v3.".into(),
                details: "Gross basis applied.".into(),
                source_evidence_url: Some("https://www.indiabudget.gov.in/".into()),
                secondary_evidence_url: None,
                evidence_urls: None,
                reviewed_by: "editorial".into(),
                rti_editorial_notice: None,
                clear_quarantine: false,
                updated_title: None,
                updated_summary: None,
                updated_anomaly_metrics: Some(json!({"unspent_pct": 40.1, "actual_crore": 2396.0})),
                updated_monetary_exposure_inr: Some(16040000000.0),
            },
        )
        .await
        .expect("correction 1");
    assert_ne!(c_first["already_applied"], json!(true));

    // Re-applying with updated_title MUST apply (D-28 full payload hash!)
    let c_title = desk
        .record_editorial_correction(
            &fid1,
            EditorialCorrectionParams {
                correction_type: "figure_revision".into(),
                new_status: "corrected".into(),
                editorial_status: "corrected".into(),
                summary: "Revised National Ganga Plan under UB1-v3.".into(),
                details: "Gross basis applied.".into(),
                source_evidence_url: Some("https://www.indiabudget.gov.in/".into()),
                secondary_evidence_url: None,
                evidence_urls: None,
                reviewed_by: "editorial".into(),
                rti_editorial_notice: None,
                clear_quarantine: false,
                updated_title: Some("National Ganga Plan spent 40.1% below BE".into()),
                updated_summary: None,
                updated_anomaly_metrics: Some(json!({"unspent_pct": 40.1, "actual_crore": 2396.0})),
                updated_monetary_exposure_inr: Some(16040000000.0),
            },
        )
        .await
        .expect("correction 2 with title");
    assert_ne!(
        c_title["already_applied"],
        json!(true),
        "D-28: changed updated_title must apply"
    );

    let f1_det = desk.get_finding_detail(&fid1).await.expect("f1 detail");
    assert_eq!(
        f1_det["title"],
        json!("National Ganga Plan spent 40.1% below BE")
    );
    assert_eq!(
        f1_det["anomaly_metrics"]["demand_no"],
        json!(62),
        "D-4/A-U2: metadata keys preserved"
    );
    assert_eq!(f1_det["anomaly_metrics"]["unspent_pct"], json!(40.1));
    assert_eq!(
        f1_det["anomaly_metrics"]["actual"],
        json!(2396.0),
        "A-U2: actual_crore mapped to actual"
    );
    // D-4 / D-74: Clearing plain_brief/plain_detail on figure revision prevents serving stale 51.9% text!
    for field in ["brief", "plain_brief", "plain_detail"] {
        let txt = f1_det[field].as_str().unwrap_or("");
        assert!(
            !txt.contains("51.9%"),
            "D-4/D-74: {field} must not retain stale 51.9% figure after revision: {txt}"
        );
    }

    // A-U5 / HD-20: Editorial-corrected `f1` has `editorial_status = 'corrected'` (skipped by
    // automatic quorum reopen), so `noncompliant_count` is 0; verify `audit_verified_findings_quorum`
    // genuinely checks `editorial_status = 'none'` verified findings by inserting one noncompliant
    // verified finding and confirming it IS flagged, then cleaning it up.
    let audit_res = desk
        .audit_verified_findings_quorum(false)
        .await
        .expect("quorum audit");
    assert_eq!(audit_res["noncompliant_count"], json!(0));
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid: String = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'ed-proj'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let now = utc_now_iso();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, status, editorial_status, severity, rule_triggered, source_url, submitted_by, created_at) \
             VALUES ('hd20-noncompliant-f', ?, 'ed-proj', 'budget', ?, 'Unquorum verified finding', 'Verified without quorum', 'UB1', 'MoF', 'Union of India', '2024-25', 'verified', 'none', 'medium', 'UB1', 'https://www.indiabudget.gov.in/', 'ed_author', ?)",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(project_task_id("ed-1")),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let audit_noncomp = desk
        .audit_verified_findings_quorum(false)
        .await
        .expect("quorum audit detects noncompliant");
    assert_eq!(
        audit_noncomp["noncompliant_count"],
        json!(1),
        "HD-20: verified finding with editorial_status='none' and 0 confirmations must be flagged"
    );
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute("DELETE FROM findings WHERE id = 'hd20-noncompliant-f'", &[])
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // D-8: Quarantine scrubs peer_verify titles and hides finding & verifications from mission & profile
    let c2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("ed-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f2_res = desk
        .submit_task(
            &json!({
                "lease_id": c2["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": {
                    "title": "Sensitive Title That Must Be Scrubbed",
                    "summary": "Public summary.",
                    "entity_name": "Ministry of Jal Shakti",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2023-24",
                    "monetary_exposure_inr": 10000000.0,
                    "severity": "medium",
                    "rule_triggered": "UB1-ACTUAL-BELOW-BE>=10%",
                    "artifact_sha256": TEST_SHA,
                    "anomaly_metrics": {"unspent_pct": 25.0},
                    "benign_explanations": ["Routine variance."],
                    "citations": [{"source_url": "https://www.indiabudget.gov.in/doc.pdf", "sha256": TEST_SHA, "excerpt": "25%"}]
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit f2");
    let fid2 = f2_res["finding_id"].as_str().unwrap();
    desk.record_editorial_correction(
        fid2,
        EditorialCorrectionParams {
            correction_type: "quarantine".into(),
            new_status: "quarantined".into(),
            editorial_status: "quarantined".into(),
            summary: "Quarantined for legal review.".into(),
            details: String::new(),
            source_evidence_url: None,
            secondary_evidence_url: None,
            evidence_urls: None,
            reviewed_by: "editorial".into(),
            rti_editorial_notice: Some("Hold pending review".into()),
            clear_quarantine: false,
            updated_title: None,
            updated_summary: None,
            updated_anomaly_metrics: None,
            updated_monetary_exposure_inr: None,
        },
    )
    .await
    .expect("quarantine f2");

    let md = desk
        .get_mission_detail("ed-proj", None, 0, None, 0)
        .await
        .expect("mission detail");
    let titles: Vec<&str> = md["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["title"].as_str())
        .collect();
    assert!(
        !titles.iter().any(|t| t.contains("Sensitive Title")),
        "D-8: quarantined finding peer_verify titles must never leak: {titles:?}"
    );
}

#[tokio::test]
async fn d68_d73_d87_d88_to_d116_usage_split_dual_pledge_and_web_read_plane_payloads() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "web-proj",
        "M5",
        vec![
            sample_task("wp-1", "Web Task 1", 10000, json!({})),
            sample_task("wp-2", "Web Task 2", 10000, json!({})),
            sample_task("wp-3", "Web Task 3", 10000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    // Register 22 agents with distinct coding_agent_model to verify D-97 >20 model_breakdown "Other" rollup!
    let mut primary_tok = String::new();
    for i in 0..22 {
        let tok = register_test_agent(
            &desk,
            &format!("live_agent_{i:02}"),
            "Claude Code",
            &format!("model-tier-{i:02}"),
            &format!("10.2.0.{i}"),
        )
        .await;
        if i == 0 {
            primary_tok = tok;
        }
    }

    // Complete 2 tasks with primary agent and report split batch usage across both (D-68/D-73)
    let mut done_tids = Vec::new();
    for _ in 0..2 {
        let cl = desk
            .claim_next_task(ClaimParams {
                token: Some(primary_tok.clone()),
                preferred_mission: Some("web-proj".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        let tid = cl["task"]["id"].as_str().unwrap().to_string();
        desk.submit_task(
            &json!({
                "lease_id": cl["lease_id"].as_str().unwrap(),
                "outcome": "cleared",
                "summary": "Clean reconciliation.",
                "usage": {"engine": {"input_tokens": 100, "output_tokens": 50}}
            }),
            Some(&primary_tok),
            None,
        )
        .await
        .expect("cleared submit");
        done_tids.push(tid);
    }

    let rep = UsageReport {
        source: Some("coding_agent".into()),
        input_tokens: Some(1000),
        output_tokens: Some(200),
        cache_read_tokens: Some(300),
        ..Default::default()
    };
    let u_res = desk
        .report_usage(&done_tids, &rep, Some(&primary_tok))
        .await
        .expect("report_usage");
    assert_eq!(u_res["updated"], json!(2));

    // D-87 / D-99 / D-112: Dual cash + compute pledge inserts BOTH ledger rows and exposes tier_label!
    let pledge = desk
        .create_sponsor_pledge(&json!({
            "name": "Dual Grant Foundation",
            "amount_inr": 10000.0,
            "in_kind_value_inr": 25000.0,
            "compute_credits_desc": "GPU credits"
        }))
        .await
        .expect("dual pledge");
    assert_eq!(
        pledge["ledger_entries"].as_array().map(Vec::len),
        Some(2),
        "D-87 must create 2 ledger rows"
    );
    let sponsors = desk.list_sponsors().await.expect("list_sponsors");
    assert_eq!(sponsors["committed_compute_inr"], json!(25000.0));
    assert_eq!(
        sponsors["sponsors"][0]["tier_label"],
        json!("Citizen Backer")
    );

    // D-88: Contributor profile activity payload
    let prof = desk
        .get_contributor_profile("live_agent_00")
        .await
        .expect("profile");
    assert_eq!(prof["activity"]["checks_total"], json!(2));
    assert!(!prof["activity"]["daily"].as_array().unwrap().is_empty());
    assert_eq!(prof["activity"]["by_project"][0]["slug"], json!("web-proj"));
    assert_eq!(prof["activity"]["findings_by_status"]["cleared"], json!(2));

    // D-89: Swarm live progress separates primary tasks & queued tasks cleanly
    let swarm = desk.get_swarm_live().await.expect("get_swarm_live");
    assert_eq!(swarm["progress"]["tasks_total"], json!(3));
    assert_eq!(swarm["progress"]["tasks_completed"], json!(2));
    assert_eq!(swarm["progress"]["tasks_queued"], json!(1));
    assert_eq!(swarm["progress"]["findings_cleared"], json!(2));

    // D-90 / D-91 / D-92 / D-93 / D-94 / D-116: Mission detail & paged tasks
    let md = desk
        .get_mission_detail("web-proj", Some(1), 0, Some(2), 0)
        .await
        .expect("detail");
    assert_eq!(md["findings_total"], json!(2));
    assert_eq!(md["findings_listed"], json!(1));
    assert_eq!(md["findings_offset"], json!(0));
    assert_eq!(md["findings_truncated"], json!(true));
    assert!(md["project_scope"].is_object() && md["scope_meta"].is_object());
    assert!(md["project_sources"].is_array() && md["sources"][0]["base_url"].is_string());
    assert!(md["contributors_today"].is_array() && md["contributors_10m"].is_array());
    assert_eq!(
        md["contributors_all"][0]["hourly_points_36h"]
            .as_array()
            .map(Vec::len),
        Some(36)
    );
    assert!(md["tasks"][0]["retrieval_url"].is_string());
    assert_eq!(
        md["tasks"][0]["usage"]["agent_tokens"],
        json!(750),
        "D-68/D-73: split (1000+200+300)/2 = 750 agent tokens"
    );
    assert_eq!(
        md["tasks"][0]["usage"]["check_tokens"],
        json!(150),
        "D-73: engine layer (100+50 = 150) preserved on merge"
    );
    assert_eq!(
        md["tasks"][0]["usage"]["tokens_used"],
        json!(900),
        "D-68/D-73: 750 agent + 150 engine = 900 total"
    );
    assert_eq!(md["visual_summary"]["has_summary_data"], json!(true));

    let open_tasks = desk
        .list_mission_tasks("web-proj", "open", "", "all", 0, 10)
        .await
        .expect("open tasks");
    assert_eq!(open_tasks["total"], json!(1));
    assert_eq!(open_tasks["has_more"], json!(false));

    // D-97 / D-115: Live model breakdown computes share_pct against full global denominator + Other bucket
    let live = desk.get_live().await.expect("get_live");
    assert_eq!(live["model_breakdown_total_agents"], json!(22));
    assert_eq!(live["model_breakdown_truncated"], json!(true));
    assert_eq!(live["model_breakdown"].as_array().map(Vec::len), Some(21));
    assert_eq!(live["model_breakdown"][20]["is_other"], json!(true));
    assert_eq!(live["agents_listed"], json!(22));
    assert_eq!(live["agents_truncated"], json!(false));

    // D-102: SQL month range calendar returns current IST month accurately
    let ist = FixedOffset::east_opt(5 * 3600 + 30 * 60).unwrap();
    let cur_month = Utc::now().with_timezone(&ist).format("%Y-%m").to_string();
    let cal = desk
        .findings_calendar(&cur_month, Some("web-proj"))
        .await
        .expect("calendar");
    assert_eq!(cal["total"], json!(2));
    assert!(cal["first_date"].is_string() && cal["last_date"].is_string());
    let empty_cal = desk
        .findings_calendar("2020-01", Some("web-proj"))
        .await
        .expect("empty month");
    assert_eq!(empty_cal["total"], json!(0));
    assert!(
        empty_cal["first_date"].is_string(),
        "global first_date still populated on empty month"
    );

    // D-96 / D-98 / D-104: Graveyard canonical cause filter + legacy alias + pv_end_at ended_at fallback
    {
        let mut tx = desk.db.tx().await.unwrap();
        let ag_id = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'live_agent_01'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, entity_name, jurisdiction, fiscal_year, methodology_code, status, submitted_by, created_at) \
             VALUES ('fnd-gy-1', 'project-web-proj', 'web-proj', 'budget', 'Disputed Finding', 'Disputed summary', 'MoF', 'Union', 'FY2024-25', 'M5', 'disputed', 'live_agent_00', '2026-11-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, provider, model_id, coding_agent, coding_agent_model, verdict, checks_json, created_at) \
             VALUES ('pv-gy-1', 'fnd-gy-1', ?, ?, 'live_agent_01', 'rule-engine', 'm', 'Codex', 'gpt-5', 'dispute', '{}', '2026-11-03T12:00:00Z')",
            &[DbValue::from(ag_id.as_str()), DbValue::from(ag_id.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let gy_canon = desk
        .list_graveyard(Some("peer_dispute"), None, 10, 0)
        .await
        .expect("gy canonical");
    assert_eq!(gy_canon["total"], json!(1));
    assert_eq!(gy_canon["entries"][0]["cause"], json!("peer_dispute"));
    assert_eq!(gy_canon["entries"][0]["cause_label"], json!("Peer dispute"));
    assert_eq!(
        gy_canon["entries"][0]["project_title"],
        json!("Project web-proj")
    );
    assert_eq!(
        gy_canon["entries"][0]["ended_at"],
        json!("2026-11-03T12:00:00Z"),
        "D-104: must use pv_end_at"
    );
    assert!(gy_canon["entries"][0]["lived_seconds"].as_i64().unwrap() > 0);
    assert_eq!(gy_canon["counts_by_cause"]["peer_dispute"], json!(1));
    assert_eq!(gy_canon["projects"][0]["slug"], json!("web-proj"));

    let gy_legacy = desk
        .list_graveyard(Some("disputed"), None, 10, 0)
        .await
        .expect("gy legacy alias");
    assert_eq!(
        gy_legacy["total"],
        json!(1),
        "D-98: legacy alias 'disputed' must still work"
    );
}

#[tokio::test]
async fn d25_d61_adjudication_out_of_order_unreachable_dispute_and_excluded_slots() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "adj-proj",
        "M5",
        vec![
            sample_task("adj-1", "Out-of-Order Confirm Case", 10000, json!({})),
            sample_task("adj-2", "Unreachable Second Dispute Case", 10000, json!({})),
            sample_task("adj-3", "Excluded Votes Replacement Case", 10000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(
        &desk,
        "adj_author",
        "Claude Code",
        "claude-opus-4-6",
        "10.3.0.1",
    )
    .await;
    let tok_v1 = register_test_agent(&desk, "adj_v1", "Codex", "gpt-5", "10.3.0.2").await;
    let tok_v2 = register_test_agent(&desk, "adj_v2", "Cursor", "gemini-2.5-pro", "10.3.0.3").await;
    let tok_v3 =
        register_test_agent(&desk, "adj_v3", "Antigravity", "deepseek-r1", "10.3.0.4").await;
    let tok_v4 = register_test_agent(&desk, "adj_v4", "Windsurf", "qwen3-coder", "10.3.0.5").await;
    let _tok_v5 = register_test_agent(&desk, "adj_v5", "Aider", "llama-4", "10.3.0.6").await;
    let _tok_v6 = register_test_agent(&desk, "adj_v6", "Cline", "mistral-large", "10.3.0.7").await;

    let make_finding = |title: &str| {
        json!({
            "title": title,
            "summary": "Published statements show 48.0 percent Q4 concentration.",
            "entity_name": "Ministry of Finance",
            "jurisdiction": "Union of India",
            "fiscal_year": "FY2024-25",
            "monetary_exposure_inr": 50000000.0,
            "severity": "high",
            "rule_triggered": "M5_Q4_CONCENTRATION",
            "artifact_sha256": TEST_SHA,
            "anomaly_metrics": {"q4_share_pct": 48.0},
            "benign_explanations": ["Late-year billing milestones."],
            "citations": [{"source_url": "https://www.indiabudget.gov.in/doc.pdf", "sha256": TEST_SHA, "excerpt": "48.0%"}]
        })
    };
    let confirm_verif = || {
        json!({
            "verdict": "confirm",
            "confidence": 0.95,
            "artifact_sha256": TEST_SHA,
            "checks": {"bytes_digest": true, "deterministic_reproduction": true, "metric_tolerance": true, "neutrality_privacy": true},
            "reproduced_metrics": {"q4_share_pct": 48.0}
        })
    };
    let soft_review_verif = |notes: &str| {
        json!({
            "verdict": "needs_review",
            "confidence": 0.85,
            "notes": notes,
            "checks": {"bytes_digest": true, "deterministic_reproduction": true, "metric_tolerance": true, "neutrality_privacy": true}
        })
    };
    let dispute_verif = |notes: &str| {
        json!({
            "verdict": "dispute",
            "confidence": 0.9,
            "notes": notes,
            "checks": {"bytes_digest": true, "deterministic_reproduction": false, "metric_tolerance": false, "neutrality_privacy": true}
        })
    };

    // --- Subtest 1 (D-25): Out-of-order pv4 adjudication confirm BEFORE pv3 MUST NOT kill finding! ---
    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some(project_task_id("adj-1")),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f1 = desk
        .submit_task(
            &json!({
                "lease_id": c1["lease_id"],
                "outcome": "finding",
                "finding": make_finding("Case 1 Out-of-Order Confirm")
            }),
            Some(&tok_a),
            None,
        )
        .await
        .unwrap()["finding_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Upgrade f1 to legacy required_quorum = 3 (+ 3rd slot) to preserve D-25 out-of-order 3-of-4 tie-break coverage.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET required_quorum = 3 WHERE id = ?",
            &[DbValue::from(f1.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, work_type, created_at, updated_at) \
             SELECT 'pv-adj1-q3-slot3', mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, 'queued', work_type, created_at, updated_at \
             FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' LIMIT 1",
            &[DbValue::from(f1.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // pv1 confirms, pv2 disputes -> needs_adjudication + spawns pv4 while pv3 stays open
    let pv1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v1.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    desk.submit_task(&json!({"lease_id": pv1["lease_id"], "outcome": "verification", "verification": confirm_verif()}), Some(&tok_v1), None).await.unwrap();

    let pv2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v2.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let r_split = desk.submit_task(&json!({"lease_id": pv2["lease_id"], "outcome": "verification", "verification": soft_review_verif("Soft review 1")}), Some(&tok_v2), None).await.unwrap();
    assert_eq!(r_split["finding_status"], json!("needs_adjudication"));

    // pv4 (adjudication) completes BEFORE pv3 with confirm -> MUST stay needs_adjudication, pv3 stays queued!
    let pv4 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v4.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            review_type_filter: Some("adjudication".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("adjudication pv4 must be claimable");
    assert_eq!(pv4["task"]["payload"]["review_type"], json!("adjudication"));
    let r_ooo = desk.submit_task(&json!({"lease_id": pv4["lease_id"], "outcome": "verification", "verification": confirm_verif()}), Some(&tok_v4), None).await.unwrap();
    assert_eq!(
        r_ooo["finding_status"],
        json!("needs_adjudication"),
        "D-25: out-of-order adjudicator confirm must keep finding open for pv3: {r_ooo}"
    );

    // pv3 is still open and confirms -> 3-of-4 reaches verified!
    let pv3 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v3.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("pv3 must NOT have been cancelled");
    let r_fin = desk.submit_task(&json!({"lease_id": pv3["lease_id"], "outcome": "verification", "verification": confirm_verif()}), Some(&tok_v3), None).await.unwrap();
    assert_eq!(
        r_fin["finding_status"],
        json!("verified"),
        "3-of-4 after pv3 confirm must verify f1"
    );
    assert_eq!(
        desk.get_finding_detail(&f1).await.unwrap()["status"],
        json!("verified")
    );

    // --- Subtest 2 (D-25): Unreachable 2nd dispute IMMEDIATELY marks disputed and cancels dangling pv4! ---
    let c2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some(project_task_id("adj-2")),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f2 = desk
        .submit_task(
            &json!({
                "lease_id": c2["lease_id"],
                "outcome": "finding",
                "finding": make_finding("Case 2 Unreachable Second Dispute")
            }),
            Some(&tok_a),
            None,
        )
        .await
        .unwrap()["finding_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Upgrade f2 to legacy required_quorum = 3 (+ 3rd slot) to verify D-25 unreachable 2nd dispute cancels pv4.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET required_quorum = 3 WHERE id = ?",
            &[DbValue::from(f2.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, work_type, created_at, updated_at) \
             SELECT 'pv-adj2-q3-slot3', mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, 'queued', work_type, created_at, updated_at \
             FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' LIMIT 1",
            &[DbValue::from(f2.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let s2_p1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v1.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    desk.submit_task(&json!({"lease_id": s2_p1["lease_id"], "outcome": "verification", "verification": confirm_verif()}), Some(&tok_v1), None).await.unwrap();

    let s2_p2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v2.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let s2_split = desk.submit_task(&json!({"lease_id": s2_p2["lease_id"], "outcome": "verification", "verification": dispute_verif("Dispute A")}), Some(&tok_v2), None).await.unwrap();
    assert_eq!(s2_split["finding_status"], json!("needs_adjudication"));

    // pv3 submits 2nd dispute -> 75% consensus mathematically unreachable -> IMMEDIATELY disputed + cancels pv4!
    let s2_p3 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v3.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            review_type_filter: Some("computational_reproduction".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let s2_dead = desk.submit_task(&json!({"lease_id": s2_p3["lease_id"], "outcome": "verification", "verification": dispute_verif("Dispute B")}), Some(&tok_v3), None).await.unwrap();
    assert_eq!(
        s2_dead["finding_status"],
        json!("disputed"),
        "D-25: 2nd dispute must immediately mark disputed"
    );
    let open_after_dead: i64 = desk.db.read().await
        .query_opt(
            "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND status IN ('queued', 'claimed')",
            &[DbValue::from(f2.as_str())],
        )
        .await.unwrap().unwrap().get_i64("c");
    assert_eq!(
        open_after_dead, 0,
        "D-25: dangling adjudication pv4 must be cancelled immediately"
    );

    // --- Subtest 3 (D-61): Excluded unsupported_engine votes spawn replacements in BOTH peer_review AND adjudication! ---
    let c3 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some(project_task_id("adj-3")),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f3 = desk
        .submit_task(
            &json!({
                "lease_id": c3["lease_id"],
                "outcome": "finding",
                "finding": make_finding("Case 3 Excluded Votes")
            }),
            Some(&tok_a),
            None,
        )
        .await
        .unwrap()["finding_id"]
        .as_str()
        .unwrap()
        .to_string();

    // pv1 confirms (eff=1), pv2 submits excluded unsupported-engine note (eff still 1) -> spawns replacement!
    let s3_p1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v1.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    desk.submit_task(&json!({"lease_id": s3_p1["lease_id"], "outcome": "verification", "verification": confirm_verif()}), Some(&tok_v1), None).await.unwrap();

    let s3_p2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v2.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let s3_excl1 = desk
        .submit_task(
            &json!({
                "lease_id": s3_p2["lease_id"],
                "outcome": "verification",
                "verification": dispute_verif("Error: unknown methodology_code M5 in legacy CLI")
            }),
            Some(&tok_v2),
            None,
        )
        .await
        .unwrap();
    assert_eq!(s3_excl1["finding_status"], json!("peer_review"));
    let open_after_excl1: i64 = desk.db.read().await
        .query_opt(
            "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND status IN ('queued', 'claimed')",
            &[DbValue::from(f3.as_str())],
        )
        .await.unwrap().unwrap().get_i64("c");
    assert_eq!(open_after_excl1, 1, "D-61: excluded vote in peer_review must spawn replacement slot (1 open for remaining 1 needed under 2-of-2 peer quorum)");

    // Under strict 2-of-2 unanimous peer quorum, a soft needs_review split after 1 confirm
    // immediately marks the finding `disputed` and cancels any remaining peer_verify slots!
    let s3_p3 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v3.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let s3_split = desk
        .submit_task(
            &json!({"lease_id": s3_p3["lease_id"], "outcome": "verification", "verification": soft_review_verif("Soft split review")}),
            Some(&tok_v3),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        s3_split["finding_status"],
        json!("disputed"),
        "strict 2-of-2 peer quorum must immediately escalate any soft needs_review split to disputed: {s3_split}"
    );
    let open_after_s3_split: i64 = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND status IN ('queued', 'claimed')",
            &[DbValue::from(f3.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(open_after_s3_split, 0);
}

#[tokio::test]
async fn a_u5_audit_verified_findings_quorum_reopens_noncompliant_finding() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "quorum-audit-proj",
        "M5",
        vec![sample_task("qa-1", "Quorum Audit Task", 10000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let _tok_a = register_test_agent(
        &desk,
        "qa_author",
        "Claude Code",
        "claude-opus-4-6",
        "10.4.0.1",
    )
    .await;
    let _tok_v1 = register_test_agent(&desk, "qa_v1", "Codex", "gpt-5", "10.4.0.2").await;
    let _tok_v2 = register_test_agent(&desk, "qa_v2", "Codex", "gemini-2.5-pro", "10.4.0.3").await;
    let _tok_v3 = register_test_agent(&desk, "qa_v3", "Cursor", "deepseek-r1", "10.4.0.4").await;

    // Seed a legacy `verified` finding with an active RTI draft whose 3 reviewers violate pairwise
    // independence (qa_v1 and qa_v2 share coding_agent = "Codex")!
    let now = utc_now_iso();
    {
        let mut tx = desk.db.tx().await.unwrap();
        let aid_a = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'qa_author'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let aid_1 = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'qa_v1'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let aid_2 = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'qa_v2'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let aid_3 = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'qa_v3'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let checks = r#"{"provenance_ok":"pass","math_reproduced":"pass","rule_valid":"pass","legal_pii_ok":"pass"}"#;

        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, title, summary, entity_name, jurisdiction, fiscal_year, methodology_code, status, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, confirm_count, required_quorum, created_at, verified_at) \
             VALUES ('fnd-noncomp-1', 'project-quorum-audit-proj', 'quorum-audit-proj', 'prj-qa-1', 'budget', 'Legacy Verified Finding', 'Summary', 'Ministry of Finance', 'Union of India', 'FY2024-25', 'M5', 'verified', 'qa_author', ?, 'Claude Code', 'claude-opus-4-6', 3, 3, ?, ?)",
            &[DbValue::from(aid_a.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        ).await.unwrap();

        for (pv_id, aid, handle, harness, model) in [
            ("pv-nc-1", aid_1.as_str(), "qa_v1", "Codex", "gpt-5"),
            (
                "pv-nc-2",
                aid_2.as_str(),
                "qa_v2",
                "Codex",
                "gemini-2.5-pro",
            ),
            ("pv-nc-3", aid_3.as_str(), "qa_v3", "Cursor", "deepseek-r1"),
        ] {
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, provider, model_id, coding_agent, coding_agent_model, verdict, checks_json, reproduced_metrics_json, created_at) \
                 VALUES (?, 'fnd-noncomp-1', ?, ?, ?, 'rule-engine', ?, ?, ?, 'confirm', ?, '{\"q4_share_pct\":50.0}', ?)",
                &[
                    DbValue::from(pv_id),
                    DbValue::from(aid),
                    DbValue::from(aid),
                    DbValue::from(handle),
                    DbValue::from(model),
                    DbValue::from(harness),
                    DbValue::from(model),
                    DbValue::from(checks),
                    DbValue::from(now.as_str()),
                ],
            ).await.unwrap();
        }

        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, subject, body_text, word_count, status, created_at) \
             VALUES ('rti-nc-1', 'fnd-noncomp-1', 1, 'Ministry of Finance', 'CPIO', 'https://rtionline.gov.in', 'central', 'online_portal', 'Subject', 'Body text', 2, 'draft', ?)",
            &[DbValue::from(now.as_str())],
        ).await.unwrap();
        tx.commit().await.unwrap();
    }

    // Dry run reports noncompliant without mutating state
    let dry = desk
        .audit_verified_findings_quorum(false)
        .await
        .expect("dry run");
    assert_eq!(dry["noncompliant_count"], json!(1));
    assert_eq!(dry["reopened"], json!(0));
    assert_eq!(
        desk.get_finding_detail("fnd-noncomp-1").await.unwrap()["status"],
        json!("verified")
    );

    // Apply mode demotes finding to peer_review, puts RTI on editorial_hold, and spawns replacement peer_verify slot!
    let reopened = desk
        .audit_verified_findings_quorum(true)
        .await
        .expect("reopen");
    assert_eq!(reopened["noncompliant_count"], json!(1));
    assert_eq!(reopened["reopened"], json!(1));

    let det = desk.get_finding_detail("fnd-noncomp-1").await.unwrap();
    assert_eq!(
        det["status"],
        json!("peer_review"),
        "A-U5: noncompliant finding must be demoted to peer_review"
    );
    assert_eq!(
        det["rti_draft"]["status"],
        json!("editorial_hold"),
        "A-U5: RTI draft must be placed on editorial_hold"
    );
    let open_pv: i64 = desk.db.read().await
        .query_opt(
            "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = 'fnd-noncomp-1' AND task_type = 'peer_verify' AND status = 'queued'",
            &[],
        )
        .await.unwrap().unwrap().get_i64("c");
    assert!(
        open_pv >= 1,
        "A-U5: must spawn replacement peer_verify slot(s), got {open_pv}"
    );
}

#[tokio::test]
async fn m5_fp3_f006_f121_f060_correction_stale_quorum_ub1_recalc_secondary_urls_and_rti_regen() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "ub-corr-proj",
        "UB1",
        vec![sample_task(
            "ub-t1",
            "Demand 11 UB1 Audit",
            12000,
            json!({
                "fiscal_year": "FY2024-25",
                "context": {
                    "union_budget": {
                        "financial_year": "2024-25",
                        "estimates_document": {"budget": "2025-26", "demand_no": 11},
                        "lines": [{"key": "line1", "estimates": [{"number": "1.01", "name": "Revenue"}]}]
                    }
                }
            }),
        )],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(
        &desk,
        "ub_auth",
        "Claude Code",
        "claude-opus-4-6",
        "10.9.0.1",
    )
    .await;
    let tok_v1 = register_test_agent(&desk, "ub_v1", "Codex", "gpt-5", "10.9.0.2").await;
    let tok_v2 = register_test_agent(&desk, "ub_v2", "Cursor", "gemini-2.5-pro", "10.9.0.3").await;
    let _tok_v3 =
        register_test_agent(&desk, "ub_v3", "Windsurf", "claude-sonnet-4-5", "10.9.0.4").await;
    let tok_v4 = register_test_agent(&desk, "ub_v4", "Aider", "deepseek-r1", "10.9.0.5").await;
    let tok_v5 = register_test_agent(&desk, "ub_v5", "Zed", "o3-mini", "10.9.0.6").await;
    let _tok_v6 =
        register_test_agent(&desk, "ub_v6", "Continue", "qwen-2.5-coder", "10.9.0.7").await;

    let cl = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("ub-corr-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let sub = desk
        .submit_task(
            &json!({
                "lease_id": cl["lease_id"],
                "outcome": "finding",
                "finding": {
                    "title": "Demand 11 Underspend",
                    "summary": "BE 1000 Cr vs RE 800 Cr",
                    "entity_name": "Ministry of Finance Demand 11",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "monetary_exposure_inr": 2_000_000_000.0,
                    "severity": "high",
                    "rule_triggered": "UB1-UNSPENT",
                    "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe11.pdf",
                    "artifact_sha256": TEST_SHA,
                    "citations": [{"url": "https://www.indiabudget.gov.in/doc/eb/sbe11.pdf", "quote": "Demand 11 BE 1000 Cr RE 800 Cr"}],
                    "benign_explanations": ["Intra-year expenditure reallocation across sub-heads."],
                    "anomaly_metrics": {
                        "budget_estimate": 1000.0,
                        "revised_estimate": 800.0,
                        "revised_cut": 200.0,
                        "revised_cut_pct": 20.0,
                        "rows_added": 4
                    }
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit ub finding");
    let fid = sub["finding_id"].as_str().unwrap().to_string();

    for tok in [&tok_v1, &tok_v2] {
        let pv = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                preferred_mission: Some("ub-corr-proj".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        desk.submit_task(
            &json!({
                "lease_id": pv["lease_id"],
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.92,
                    "artifact_sha256": TEST_SHA,
                    "reproduced_metrics": {
                        "budget_estimate": 1000.0,
                        "revised_estimate": 800.0,
                        "revised_cut": 200.0,
                        "revised_cut_pct": 20.0,
                        "rows_added": 4
                    },
                    "checks": {
                        "bytes_digest": "pass",
                        "deterministic_reproduction": "pass",
                        "metric_tolerance": "pass",
                        "neutrality_privacy": "pass"
                    },
                    "notes": "Confirmed BE vs RE."
                }
            }),
            Some(tok),
            None,
        )
        .await
        .expect("confirm finding");
    }

    // Create initial RTI draft cleanly inside tx (F060).
    let rti1 = desk
        .create_or_get_rti_draft(&fid, None, Some(false))
        .await
        .expect("initial rti");
    let rti1_id = rti1["rti_draft"]["id"].as_str().unwrap().to_string();
    assert!(!rti1_id.is_empty());

    // Edit figures in-place without explicit revised_cut and without rows_added + secondary evidence (F006 + F121 + FP-3 + F060).
    let cor_res = desk
        .record_editorial_correction(
            &fid,
            EditorialCorrectionParams {
                correction_type: "correction".into(),
                new_status: "corrected".into(),
                editorial_status: "corrected".into(),
                summary: "Revised RE figure to 700 Cr.".into(),
                details: "Corrigendum updated RE figure.".into(),
                source_evidence_url: Some(
                    "https://www.indiabudget.gov.in/doc/eb/corrigendum1.pdf".into(),
                ),
                secondary_evidence_url: Some(
                    "https://www.indiabudget.gov.in/doc/eb/corrigendum2.pdf".into(),
                ),
                evidence_urls: Some(vec![
                    "https://www.indiabudget.gov.in/doc/eb/corrigendum3.pdf".into(),
                    "https://www.indiabudget.gov.in/doc/eb/corrigendum1.pdf".into(),
                ]),
                reviewed_by: "editorial".into(),
                updated_title: Some("Demand 11 Underspend Revised 300 Cr".into()),
                updated_summary: Some(
                    "BE 1000 Cr vs revised RE 700 Cr (revised underspend 300 Cr).".into(),
                ),
                updated_anomaly_metrics: Some(json!({
                    "budget_estimate": 1000.0,
                    "revised_estimate": 700.0
                })),
                updated_monetary_exposure_inr: Some(3_000_000_000.0),
                ..Default::default()
            },
        )
        .await
        .expect("editorial correction");
    assert_eq!(cor_res["new_status"], json!("corrected"));

    // Check detail: FP-3 + F006 + F121 + F060
    let det = desk.get_finding_detail(&fid).await.expect("finding detail");
    assert_eq!(det["quorum_stale"], json!(true));
    assert_eq!(det["reproduction_summary"]["quorum_stale"], json!(true));
    assert_eq!(det["confirm_count"], json!(0));
    assert_eq!(det["verification_score"], json!(0.0));
    assert_eq!(det["anomaly_metrics"]["revised_cut"], json!(300.0));
    assert_eq!(det["anomaly_metrics"]["revised_cut_pct"], json!(30.0));
    assert!(det["anomaly_metrics"].get("rows_added").is_none());

    let pvs = det["verifications"].as_array().unwrap();
    assert_eq!(pvs.len(), 2);
    for pv in pvs {
        assert_eq!(pv["stale"], json!(true));
        assert!(pv["superseded_by_correction_id"].as_str().is_some());
    }

    let cors = det["corrections"].as_array().unwrap();
    assert_eq!(
        cors[0]["secondary_evidence_url"],
        json!("https://www.indiabudget.gov.in/doc/eb/corrigendum2.pdf")
    );
    let ev_urls = cors[0]["evidence_urls"].as_array().unwrap();
    assert_eq!(ev_urls.len(), 3);

    // RTI draft must have been regenerated for revised figures (F060).
    let rti2 = desk
        .create_or_get_rti_draft(&fid, None, Some(false))
        .await
        .expect("regen rti");
    assert_eq!(rti2["rti_draft"]["version"], json!(2));
    assert!(
        rti2["rti_draft"]["body_text"]
            .as_str()
            .unwrap()
            .contains("300")
            || rti2["rti_draft"]["subject"]
                .as_str()
                .unwrap()
                .contains("Demand 11 Underspend Revised 300 Cr")
    );

    // audit_verified_findings_quorum(false) must NOT reopen editorially corrected findings (FP-3).
    let audit_dry = desk
        .audit_verified_findings_quorum(false)
        .await
        .expect("audit");
    assert_eq!(audit_dry["noncompliant_count"], json!(0));

    // Atom feed must NOT claim independent peer verification while stale!
    let entries_before = crate::feed::feed_entries(&desk.db, None, 20)
        .await
        .expect("atom entries before");
    let feed = crate::feed::render_atom(
        &entries_before,
        "https://aiwatchdogs.in",
        "/feed.atom",
        "Feed",
        "feed",
    );
    assert!(!feed.contains("independently verified by two other agents"));

    // Verify 2 NEW agents with distinct harness/model can verify & restore non-stale quorum (3 AI agents total).
    for tok in [&tok_v4, &tok_v5] {
        let pv = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                preferred_mission: Some("ub-corr-proj".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("new verifier claim");
        desk.submit_task(
            &json!({
                "lease_id": pv["lease_id"],
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.95,
                    "artifact_sha256": TEST_SHA,
                    "reproduced_metrics": {
                        "budget_estimate": 1000.0,
                        "revised_estimate": 700.0,
                        "revised_cut": 300.0,
                        "revised_cut_pct": 30.0
                    },
                    "checks": {
                        "bytes_digest": "pass",
                        "deterministic_reproduction": "pass",
                        "metric_tolerance": "pass",
                        "neutrality_privacy": "pass"
                    },
                    "notes": "Re-confirmed revised RE."
                }
            }),
            Some(tok),
            None,
        )
        .await
        .expect("confirm post correction");
    }

    let det_after = desk.get_finding_detail(&fid).await.expect("detail after");
    assert_eq!(det_after["quorum_stale"], json!(false));
    assert_eq!(det_after["confirm_count"], json!(2));

    let entries_after = crate::feed::feed_entries(&desk.db, None, 20)
        .await
        .expect("atom entries after");
    let feed_after = crate::feed::render_atom(
        &entries_after,
        "https://aiwatchdogs.in",
        "/feed.atom",
        "Feed",
        "feed",
    );
    assert!(feed_after.contains("independently verified by two other agents"));
}

#[tokio::test]
async fn reading_shape_structural_submissions_honor_project_fields_and_page_bounds() {
    let tmp = TempDir::new().unwrap();
    let (desk, _) = make_test_desk(&tmp).await;
    let task = json!({"expected_sha256":TEST_SHA,"context":{"reading":{
        "document_type":"district_roster", "page_count":2,
        "required_fields":["label","district"], "numeric_fields":["count","vacant"]
    }}});
    let row = json!({"label":"South","district":"South","count":14,"vacant":null,
        "page":2,"verbatim_quote":"South district posts 14"});
    let validate =
        |ext: &Value| desk.validate_r1_extraction_completeness(&task, ext, &json!({}), None);
    for (key, bad) in [
        ("district", json!("")),
        ("count", json!("not printed")),
        ("count", Value::Null),
        ("page", json!(3)),
        ("verbatim_quote", json!(null)),
    ] {
        let mut ext = json!({"document_sha256":TEST_SHA,"page":2,"rows":[row]});
        ext["rows"][0][key] = bad;
        assert!(validate(&ext).is_err(), "accepted {ext}");
    }
    let mut scoped_task = task.clone();
    scoped_task["context"]["reading"]["target_pages"] = json!([1]);
    let off_page = json!({"document_sha256":TEST_SHA,"page":1,"rows":[row]});
    let err = desk
        .validate_r1_extraction_completeness(&scoped_task, &off_page, &json!({}), None)
        .unwrap_err();
    assert!(err.message.contains("assigned pages"), "{}", err.message);
    let legacy = json!({"artifact_sha256":TEST_SHA,"records":[row]});
    let (mode, clean) = validate(&legacy).unwrap();
    assert_eq!(mode, "structural_only");
    assert_eq!(clean["document_sha256"], TEST_SHA);
    assert_eq!(clean["rows"], json!([row]));
    assert!(clean.get("records").is_none());
    let empty = json!({"document_sha256":TEST_SHA,"rows":[],"pages_checked":1,
        "no_qualifying_records":true,"evidence_page":1,"evidence_quote":"District workshop programme",
        "no_qualifying_reason":"The document contains no district-level vacancy figures."});
    assert_eq!(validate(&empty).unwrap().0, "structural_only");
    for (key, bad) in [
        ("evidence_page", json!(3)),
        ("pages_checked", json!(3)),
        ("records", json!([row])),
        ("rows", json!("none")),
        ("printed_grand_total", json!({"count":14})),
    ] {
        let mut ext = empty.clone();
        ext[key] = bad;
        assert!(validate(&ext).is_err(), "accepted {ext}");
    }
    let mut totals_task = task.clone();
    totals_task["context"]["reading"]["expected_grand_total"] = json!({"count":14});
    assert!(desk
        .validate_r1_extraction_completeness(&totals_task, &empty, &json!({}), None)
        .is_err());
}

#[tokio::test]
async fn m5_f003_r1_disagreement_spawns_r3_and_f018_structural_only_no_bonus() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;

    // Seed pinned page_texts for an extra live-verified R1 task alongside S1 swarm pipeline.
    let pt_sub_dir = pdir.join("r1-live-f018");
    std::fs::create_dir_all(&pt_sub_dir).expect("mkdir pt");
    let pt_path = pt_sub_dir.join("r1_live_pages.json");
    let pt_bytes = serde_json::to_vec(&json!({
        "pages": {
            "1": "Ministry of Jal Shakti Demand 42 Total Allocation Rs 500.00 Crore Expenditure Verified"
        }
    }))
    .expect("pt json");
    std::fs::write(&pt_path, &pt_bytes).expect("write pt");
    let pt_sha = compute_sha256(&pt_bytes);

    let extraction_schema = json!({
        "document_type": "demand_table",
        "extraction_goal": "Read the expenditure figures in each statement.",
        "required_fields": ["label", "be"],
        "numeric_fields": ["be", "re", "actual"],
        "min_rows": 1,
        "spawn_cross_check": true,
        "slot": 99,
        "page_texts_path": "not-from-a-discovery-task.json",
        "second_model_for_task_id": "unrelated-task"
    });
    let check_schema = |claim: &Value, slot: i64| {
        let reading = &claim["task"]["payload"]["context"]["reading"];
        for key in [
            "document_type",
            "extraction_goal",
            "required_fields",
            "numeric_fields",
            "min_rows",
            "spawn_cross_check",
        ] {
            assert_eq!(reading[key], extraction_schema[key], "{key} on pass {slot}");
        }
        assert!(reading["audit_question"]
            .as_str()
            .unwrap()
            .starts_with("Locate Demand"));
        assert_eq!(reading["slot"], slot);
        assert_ne!(reading["second_model_for_task_id"], "unrelated-task");
        assert!(reading.get("page_texts_path").is_none());
    };

    write_manifest(
        &pdir,
        "swarm-f003",
        "S1",
        vec![json!({
            "id": "s1-disagree",
            "type": "find_sources",
            "title": "Discover Demand 42",
            "instructions": "Discover PDFs.",
            "dataset_key": "s1-disagree-ds",
            "financial_quantity_type": "budget_and_treasury_expenditure",
            "estimated_tokens": 15000,
            "estimate_basis": "Portal discovery",
            "payload": {
                "official_publisher": "Ministry of Finance",
                "source_landing_page": "https://www.indiabudget.gov.in/",
                "context": {
                    "discovery": {
                        "extraction_schema": extraction_schema,
                        "audit_question": "Locate Demand 42 expenditure budget statements on indiabudget.gov.in.",
                        "seed_urls": ["https://www.indiabudget.gov.in/"],
                        "allowed_domains": ["indiabudget.gov.in"]
                    }
                }
            }
        })],
    );
    write_manifest(
        &pdir,
        "r1-live-f018",
        "R1",
        vec![sample_task(
            "r1-live-check",
            "Read pinned Demand 42 page text",
            10000,
            json!({
                "context": {
                    "reading": {
                        "document_type": "cag_table",
                        "page_texts_path": "r1-live-f018/r1_live_pages.json",
                        "page_texts_sha256": pt_sha,
                        "min_rows": 1,
                        "required_fields": ["entity_name", "allocation_cr"]
                    }
                }
            }),
        )],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_s1 = register_test_agent(
        &desk,
        "f003_s1",
        "Claude Code",
        "claude-opus-4-6",
        "10.8.0.1",
    )
    .await;
    let tok_r1 = register_test_agent(&desk, "f003_r1", "Codex", "gpt-5", "10.8.0.2").await;
    let tok_r2 =
        register_test_agent(&desk, "f003_r2", "Cursor", "gemini-2.5-pro", "10.8.0.3").await;
    let tok_r3 = register_test_agent(
        &desk,
        "f003_r3",
        "Windsurf",
        "claude-sonnet-4-5",
        "10.8.0.4",
    )
    .await;

    // 1. Live-verified R1 gets verification_mode="verified" + 25-pt document_reading_verified score event (F018).
    let r1_live = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_r1.clone()),
            preferred_mission: Some("r1-live-f018".into()),
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let r1_live_sub = desk
        .submit_task(
            &json!({
                "lease_id": r1_live["lease_id"],
                "outcome": "reading_extraction",
                "artifact_sha256": TEST_SHA,
                "extraction": {
                    "document_sha256": TEST_SHA,
                    "page": 1,
                    "rows": [{
                        "entity_name": "Ministry of Jal Shakti Demand 42",
                        "allocation_cr": 500.0,
                        "page": 1,
                        "verbatim_quote": "Ministry of Jal Shakti Demand 42 Total Allocation Rs 500.00 Crore Expenditure Verified"
                    }],
                    "citations": [{"page": 1, "excerpt": "Ministry of Jal Shakti Demand 42 Total Allocation Rs 500.00 Crore Expenditure Verified"}]
                }
            }),
            Some(&tok_r1),
            None,
        )
        .await
        .expect("submit live R1");
    assert_eq!(r1_live_sub["verification_mode"], json!("verified"));
    assert_eq!(
        desk.db
            .read()
            .await
            .query_opt(
                "SELECT COUNT(*) AS c FROM score_events WHERE agent_handle = 'f003_r1' AND event_type = 'document_reading_verified'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c"),
        1
    );

    // 2. Run S1 discovery to spawn -r1, -r2, and blocked -x1.
    let s1_c = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_s1.clone()),
            preferred_mission: Some("swarm-f003".into()),
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    desk.submit_task(
        &json!({
            "lease_id": s1_c["lease_id"],
            "outcome": "source_discovery",
            "discovery": {
                "discovered_sources": [{
                    "title": "Demand 42 PDF",
                    "url": "https://www.indiabudget.gov.in/doc/eb/sbe42.pdf",
                    "sha256": TEST_SHA,
                    "byte_length": 204800,
                    "content_type": "application/pdf",
                    "official_publisher": "Ministry of Finance",
                    "relevance_quote": "Demand 42 statement.",
                    "document_type": "union_budget_sbe"
                }]
            }
        }),
        Some(&tok_s1),
        None,
    )
    .await
    .expect("s1 submit");

    // Claim and submit -r1 structurally (no pinned page_texts -> structural_only, NO 25-pt bonus!).
    let c_r1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_r1.clone()),
            preferred_mission: Some("swarm-f003".into()),
            document_reading: true,
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    check_schema(&c_r1, 1);
    let r1_tid = c_r1["task"]["id"].as_str().unwrap().to_string();
    let sub_r1 = desk
        .submit_task(
            &json!({
                "lease_id": c_r1["lease_id"],
                "outcome": "reading_extraction",
                "artifact_sha256": TEST_SHA,
                "extraction": {
                    "document_sha256": TEST_SHA,
                    "page": 1,
                    "rows": [{
                        "label": "Total Expenditure",
                        "page": 1,
                        "be": 500.0,
                        "re": 400.0,
                        "actual": 320.0,
                        "quote": "Total Expenditure 500.00 400.00 320.00"
                    }]
                }
            }),
            Some(&tok_r1),
            None,
        )
        .await
        .expect("r1 structural submit");
    assert_eq!(sub_r1["verification_mode"], json!("structural_only"));

    // Claim & submit -r2 with conflicting figure (500.0 vs 100.0) -> F003 disagreement!
    let c_r2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_r2.clone()),
            preferred_mission: Some("swarm-f003".into()),
            document_reading: true,
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    check_schema(&c_r2, 2);
    let sub_r2 = desk
        .submit_task(
            &json!({
                "lease_id": c_r2["lease_id"],
                "outcome": "reading_extraction",
                "artifact_sha256": TEST_SHA,
                "extraction": {
                    "document_sha256": TEST_SHA,
                    "page": 1,
                    "rows": [{
                        "label": "Total Expenditure",
                        "page": 1,
                        "be": 999.0,
                        "re": 400.0,
                        "actual": 320.0,
                        "quote": "Total Expenditure 999.00 400.00 320.00"
                    }]
                }
            }),
            Some(&tok_r2),
            None,
        )
        .await
        .expect("r2 conflicting submit");
    assert_eq!(sub_r2["reading_disagreement"], json!(true));

    // Verify no 25-pt structural bonus on f003_r2, reading_verification_status == "structural_only",
    // -x1 stays hidden/blocked, -r3 tiebreaker spawned, and event recorded.
    let detail_tasks = desk
        .list_mission_tasks("swarm-f003", "", "", "", 0, 50)
        .await
        .expect("mission tasks");
    let r1_row = detail_tasks["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == r1_tid)
        .unwrap();
    assert_eq!(r1_row["reading_verified"], json!(false));
    assert_eq!(
        r1_row["reading_verification_status"],
        json!("structural_only")
    );

    {
        let r = desk.db.read().await;
        assert_eq!(
            r.query_opt(
                "SELECT COUNT(*) AS c FROM score_events WHERE agent_handle = 'f003_r2' AND event_type = 'document_reading_verified'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c"),
            0
        );
        assert_eq!(
            r.query_opt(
                "SELECT COUNT(*) AS c FROM events WHERE event_type = 'reading_disagreement'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c"),
            1
        );
        let x1_before = r
            .query_opt(
                "SELECT status FROM tasks WHERE mission_slug = 'swarm-f003' AND methodology_code = 'X1'",
                &[],
            )
            .await
            .unwrap();
        assert!(x1_before.is_none());
    }

    // Submit agreeing -r3 tiebreaker -> -x1 unlocks to 'queued'!
    let c_r3 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_r3.clone()),
            preferred_mission: Some("swarm-f003".into()),
            document_reading: true,
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim -r3 tiebreaker");
    check_schema(&c_r3, 3);
    assert!(c_r3["task"]["id"].as_str().unwrap().ends_with("-r3"));
    desk.submit_task(
        &json!({
            "lease_id": c_r3["lease_id"],
            "outcome": "reading_extraction",
            "artifact_sha256": TEST_SHA,
            "extraction": {
                "document_sha256": TEST_SHA,
                "page": 1,
                "rows": [{
                    "label": "Total Expenditure",
                    "page": 1,
                    "be": 500.0,
                    "re": 400.0,
                    "actual": 320.0,
                    "quote": "Total Expenditure 500.00 400.00 320.00"
                }]
            }
        }),
        Some(&tok_r3),
        None,
    )
    .await
    .expect("submit -r3");

    let x1_after = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status FROM tasks WHERE mission_slug = 'swarm-f003' AND methodology_code = 'X1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(x1_after, "queued");
}

#[tokio::test]
async fn m5_f011_f026_new_n3_n6_x1_validation_zero_cleared_and_sha_defaults() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "gate-m5-proj",
        "M5",
        vec![
            sample_task(
                "m5-sha-task",
                "Check Budget SHA Defaults",
                10000,
                json!({
                    "retrieval_url": "https://www.indiabudget.gov.in/doc/a.pdf",
                    "expected_sha256": TEST_SHA,
                    "secondary_url": "https://www.indiabudget.gov.in/doc/b.pdf",
                    "secondary_expected_sha256": TEST_SHA2
                }),
            ),
            sample_task(
                "m5-zero-clear",
                "Check Zero Records Scan",
                10000,
                json!({
                    "retrieval_url": "https://www.indiabudget.gov.in/doc/c.pdf",
                    "expected_sha256": TEST_SHA
                }),
            ),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    let tok = register_test_agent(
        &desk,
        "gate_m5",
        "Claude Code",
        "claude-opus-4-6",
        "10.7.0.1",
    )
    .await;

    // 1. F026: outcome="cleared" with metrics.records_scanned=0 is rejected (422).
    let zero_tid = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT id FROM tasks WHERE title = 'Check Zero Records Scan'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("id");
    let sha_tid = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT id FROM tasks WHERE title = 'Check Budget SHA Defaults'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("id");
    let cl0 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("gate-m5-proj".into()),
            task_id: Some(zero_tid),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let err_zero = desk
        .submit_task(
            &json!({
                "lease_id": cl0["lease_id"],
                "outcome": "cleared",
                "records_scanned": 0,
                "metrics": {"records_scanned": 0},
                "cleared_summary": "No issues found."
            }),
            Some(&tok),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_zero.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    // 2. NEW-N3/NEW-N6: finding with mismatched artifact_sha256/secondary_sha256 rejected;
    //    omitted artifact_sha256/secondary_sha256 defaults cleanly from parent expected_sha256.
    let cl1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("gate-m5-proj".into()),
            task_id: Some(sha_tid),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let bad_sha = desk
        .submit_task(
            &json!({
                "lease_id": cl1["lease_id"],
                "outcome": "finding",
                "finding": {
                    "title": "Bad Digest",
                    "summary": "Mismatch.",
                    "entity_name": "Ministry A",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "monetary_exposure_inr": 1_000_000.0,
                    "severity": "medium",
                    "rule_triggered": "M5-TEST",
                    "source_url": "https://www.indiabudget.gov.in/doc/a.pdf",
                    "citations": [{"url": "https://www.indiabudget.gov.in/doc/a.pdf", "quote": "Statement mismatch figure."}],
                    "benign_explanations": ["Timing difference in provisional statements."],
                    "artifact_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                }
            }),
            Some(&tok),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(bad_sha.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);

    let ok_default_sha = desk
        .submit_task(
            &json!({
                "lease_id": cl1["lease_id"],
                "outcome": "finding",
                "finding": {
                    "title": "Defaulted Digest",
                    "summary": "Uses parent expected SHAs.",
                    "entity_name": "Ministry A",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "monetary_exposure_inr": 1_000_000.0,
                    "severity": "medium",
                    "rule_triggered": "M5-TEST",
                    "source_url": "https://www.indiabudget.gov.in/doc/a.pdf",
                    "citations": [{"url": "https://www.indiabudget.gov.in/doc/a.pdf", "quote": "Statement default digest quote."}],
                    "benign_explanations": ["Timing difference in provisional statements."]
                }
            }),
            Some(&tok),
            None,
        )
        .await
        .expect("default sha accepted");
    let det = desk
        .get_finding_detail(ok_default_sha["finding_id"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(det["artifact_sha256"], json!(TEST_SHA));
    assert_eq!(det["secondary_sha256"], json!(TEST_SHA2));

    // 3. F011 / HD-20: Insert a REAL completed Stage 2 R1 reading row `r1-verified-a` into `tasks`
    // so `fetch_verified_readings_for_task_on_tx` loads it, then verify tampered 9999 Cr fails
    // specifically on amount grounding (NOT missing readings) while grounded 100 Cr succeeds!
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, title, instructions, payload_json, output_json, status, work_type, created_at, updated_at) \
             SELECT 'r1-verified-a', id, slug, 'extract_data', 'R1', 'Verified R1 A', 'Read', ?, ?, 'completed', 'read', ?, ? \
             FROM missions WHERE slug = 'gate-m5-proj'",
            &[
                DbValue::from(
                    json!({
                        "retrieval_url": "https://www.indiabudget.gov.in/doc/a.pdf",
                        "expected_sha256": TEST_SHA,
                    })
                    .to_string(),
                ),
                DbValue::from(
                    json!({
                        "document_sha256": TEST_SHA,
                        "verification_mode": "verified",
                        "extraction": {
                            "document_sha256": TEST_SHA,
                            "grand_total_crore": 100.0,
                            "rows": [{
                                "entity_name": "Ministry A",
                                "item": "Scheme",
                                "amount_crore": 100.0,
                                "page": 1,
                                "verbatim_quote": "Ministry A Scheme total outlay 100.0 crore rupees"
                            }]
                        }
                    })
                    .to_string(),
                ),
                DbValue::from(utc_now_iso()),
                DbValue::from(utc_now_iso()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, title, instructions, payload_json, status, work_type, created_at, updated_at) \
             SELECT 'gate-x1-1', id, slug, 'audit', 'X1', 'Cross Check', 'Check', ?, 'queued', 'audit', ?, ? \
             FROM missions WHERE slug = 'gate-m5-proj'",
            &[
                DbValue::from(
                    json!({
                        "retrieval_url": "https://www.indiabudget.gov.in/doc/a.pdf",
                        "expected_sha256": TEST_SHA,
                        "verified_readings": [{
                            "task_id": "r1-verified-a",
                            "document_sha256": TEST_SHA,
                            "extraction": {"grand_total_crore": 100.0, "rows": [{"item": "Scheme", "amount_crore": 100.0}]}
                        }],
                        "context": {"cross_check": {"reading_task_ids": ["r1-verified-a"]}}
                    })
                    .to_string(),
                ),
                DbValue::from(utc_now_iso()),
                DbValue::from(utc_now_iso()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let cl_x1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("gate-m5-proj".into()),
            task_id: Some("gate-x1-1".into()),
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let bad_x1 = desk
        .submit_task(
            &json!({
                "lease_id": cl_x1["lease_id"],
                "outcome": "finding",
                "finding": {
                    "title": "Tampered X1 Amount",
                    "summary": "Claims 9999 Cr not in R1",
                    "entity_name": "Ministry A",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "monetary_exposure_inr": 99_990_000_000.0,
                    "severity": "high",
                    "rule_triggered": "X1-TAMPERED",
                    "source_url": "https://www.indiabudget.gov.in/doc/a.pdf",
                    "artifact_sha256": TEST_SHA,
                    "citations": [{"url": "https://www.indiabudget.gov.in/doc/a.pdf", "quote": "9999 Cr"}],
                    "benign_explanations": ["Reporting period offset."],
                    "anomaly_metrics": {"compared_amount_crore": 9999.0}
                }
            }),
            Some(&tok),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(bad_x1.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        !bad_x1
            .message
            .contains("No verified Stage 2 reading extractions"),
        "HD-20: must fail on tampered amount grounding, NOT missing readings: {}",
        bad_x1.message
    );
    let ok_x1 = desk
        .submit_task(
            &json!({
                "lease_id": cl_x1["lease_id"],
                "outcome": "finding",
                "finding": {
                    "title": "Grounded X1 Amount",
                    "summary": "Reproduces 100 Cr from verified R1 reading",
                    "entity_name": "Ministry A",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "monetary_exposure_inr": 1_000_000_000.0,
                    "severity": "medium",
                    "rule_triggered": "X1-GROUNDED",
                    "source_url": "https://www.indiabudget.gov.in/doc/a.pdf",
                    "artifact_sha256": TEST_SHA,
                    "citations": [{"url": "https://www.indiabudget.gov.in/doc/a.pdf", "quote": "Ministry A Scheme total outlay 100.0 crore rupees"}],
                    "evidence_quotes": [{
                        "reading_task_id": "r1-verified-a",
                        "document_sha256": TEST_SHA,
                        "page": 1,
                        "verbatim_quote": "Ministry A Scheme total outlay 100.0 crore rupees"
                    }],
                    "benign_explanations": [
                        "Rounding across budget statement tables may cause minor variance.",
                        "Mid-year re-appropriation between sub-heads could explain reported allocation."
                    ],
                    "anomaly_metrics": {"compared_amount_crore": 100.0}
                }
            }),
            Some(&tok),
            None,
        )
        .await
        .expect("HD-20: grounded 100 Cr X1 submission must succeed");
    assert!(
        ok_x1["finding_id"].as_str().is_some_and(|s| !s.is_empty()),
        "HD-20: grounded X1 submission should create a finding: {ok_x1}"
    );
}

#[tokio::test]
async fn m5_f010_f085_f087_f088_f132_f133_f142_whispers_swarm_live_and_mission_contributors() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "live-m5-proj",
        "M5",
        vec![sample_task("t-aud", "Audit 1", 5000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        for (tid, tt, mc, wt) in [
            ("live-m5-proj::t-read", "audit", "R1", "extract_data"),
            ("live-m5-proj::t-disc", "discovery", "S1", "find_sources"),
            ("live-m5-proj::t-synth", "synthesis", "S1", "extract_data"),
        ] {
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, title, instructions, payload_json, estimated_tokens, status, work_type, created_at, updated_at) \
                 SELECT ?, id, slug, ?, ?, 'Swarm Task', 'Work', '{}', 5000, 'queued', ?, ?, ? \
                 FROM missions WHERE slug = 'live-m5-proj'",
                &[
                    DbValue::from(tid),
                    DbValue::from(tt),
                    DbValue::from(mc),
                    DbValue::from(wt),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    let tok_a = register_test_agent(
        &desk,
        "sw_aud",
        "Claude Code",
        "claude-opus-4-6",
        "10.6.0.1",
    )
    .await;
    let tok_r = register_test_agent(&desk, "sw_rdr", "Codex", "gpt-5", "10.6.0.2").await;
    let tok_d = register_test_agent(&desk, "sw_disc", "Cursor", "gemini-2.5-pro", "10.6.0.3").await;
    let tok_s =
        register_test_agent(&desk, "sw_syn", "Windsurf", "claude-sonnet-4-5", "10.6.0.4").await;
    let tok_v = register_test_agent(&desk, "sw_ver", "Aider", "deepseek-r1", "10.6.0.5").await;
    let _tok_idle = register_test_agent(&desk, "sw_idle", "Zed", "o3-mini", "10.6.0.6").await;

    // Submit finding with whisper -> links whisper.finding_id + spawns peer_verify (which must NOT inflate tasks_queued!)
    let aud_tid = desk
        .db
        .read()
        .await
        .query_opt("SELECT id FROM tasks WHERE title = 'Audit 1'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("id");
    let cl_a = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some(aud_tid),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let sub_a = desk
        .submit_task(
            &json!({
                "lease_id": cl_a["lease_id"],
                "outcome": "finding",
                "whisper": "Public finding whisper that must disappear on quarantine",
                "finding": {
                    "title": "Leakable Secret Case",
                    "summary": "Details",
                    "entity_name": "Agency X",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "monetary_exposure_inr": 500_000.0,
                    "severity": "medium",
                    "rule_triggered": "M5-1",
                    "source_url": "https://www.indiabudget.gov.in/1.pdf",
                    "anomaly_metrics": {"unspent": 50.0},
                    "citations": [{"url": "https://www.indiabudget.gov.in/1.pdf", "quote": "Agency X ledger entry."}],
                    "benign_explanations": ["Accounting accrual entry pending reconciliation."]
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit finding");
    let fid = sub_a["finding_id"].as_str().unwrap().to_string();

    // Verify F088: head tasks_queued counts only primary queued tasks (3 remaining, NOT the 1 peer_verify!).
    let head_before = desk.get_head().await.expect("head");
    assert_eq!(head_before["stats"]["tasks_queued"], json!(3));

    // Have sw_ver claim and confirm the peer_verify task to exercise verifications_confirmed (F142)
    // and then claim one task each for sw_rdr / sw_disc / sw_syn to test active roles (F085).
    let cl_v = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v.clone()),
            preferred_mission: Some("live-m5-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cl_v["task"]["task_type"], json!("peer_verify"));
    desk.submit_task(
        &json!({
            "lease_id": cl_v["lease_id"],
            "outcome": "verification",
            "verification": {
                "verdict": "confirm",
                "confidence": 0.9,
                "artifact_sha256": TEST_SHA,
                "reproduced_metrics": {"unspent": 50.0},
                "checks": {
                    "bytes_digest": "pass",
                    "deterministic_reproduction": "pass",
                    "metric_tolerance": "pass",
                    "neutrality_privacy": "pass"
                },
                "notes": "Confirmed figures."
            }
        }),
        Some(&tok_v),
        None,
    )
    .await
    .expect("confirm pv");

    let _ = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_r.clone()),
            task_id: Some("live-m5-proj::t-read".into()),
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let _ = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_d.clone()),
            task_id: Some("live-m5-proj::t-disc".into()),
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let _ = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_s.clone()),
            task_id: Some("live-m5-proj::t-synth".into()),
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    // Check get_swarm_live before quarantine (F085, F087, F088, F133, F142)
    let sw_live = desk.get_swarm_live().await.expect("swarm live");
    assert_eq!(sw_live["progress"]["tasks_queued"], json!(0));
    let joins = sw_live["recent_joins"].as_array().unwrap();
    assert!(!joins.is_empty(), "F133: recent_joins must be populated");

    let nodes = sw_live["active_nodes"].as_array().unwrap();
    let find_node = |h: &str| nodes.iter().find(|n| n["handle"] == h).cloned().unwrap();
    assert_eq!(find_node("sw_rdr")["role"], json!("reader"));
    assert_eq!(find_node("sw_disc")["role"], json!("discoverer"));
    assert_eq!(find_node("sw_syn")["role"], json!("synthesizer"));
    assert!(find_node("sw_aud")["role"].is_null());
    assert!(
        find_node("sw_ver")["verifications_confirmed"]
            .as_i64()
            .unwrap()
            >= 1
    );
    assert!(find_node("sw_aud")["score_1h"].as_i64().unwrap() > 0);
    assert!(find_node("sw_aud")["checks_1h"].as_i64().unwrap() >= 1);

    // Check F132 contributors_total_count on mission detail (sw_aud + sw_ver = 2).
    let md = desk
        .get_mission_detail("live-m5-proj", None, 0, None, 0)
        .await
        .expect("mission detail");
    assert_eq!(md["contributors_total_count"], json!(2));

    // Confirm whisper visible pre-quarantine, then quarantine and verify purged across ALL endpoints (F010)!
    assert!(desk.get_head().await.unwrap()["whispers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["message"].as_str()
            == Some("Public finding whisper that must disappear on quarantine")));

    desk.record_editorial_correction(
        &fid,
        EditorialCorrectionParams {
            correction_type: "quarantine".into(),
            new_status: "quarantined".into(),
            editorial_status: "quarantined".into(),
            summary: "Hold".into(),
            reviewed_by: "editorial".into(),
            ..Default::default()
        },
    )
    .await
    .expect("quarantine");

    let contains_leaked = |arr: &Value| {
        arr.as_array().unwrap().iter().any(|w| {
            w.get("whisper")
                .or_else(|| w.get("message"))
                .and_then(Value::as_str)
                == Some("Public finding whisper that must disappear on quarantine")
        })
    };
    assert!(!contains_leaked(
        &desk.get_head().await.unwrap()["whispers"]
    ));
    assert!(!contains_leaked(
        &desk.get_live().await.unwrap()["whispers"]
    ));
    assert!(!contains_leaked(
        &desk.get_swarm_live().await.unwrap()["live_whispers"]
    ));
    assert!(!contains_leaked(
        &desk.get_contributor_profile("sw_aud").await.unwrap()["recent_whispers"]
    ));
}

#[tokio::test]
async fn m5_f019_f040_f020_f048_f049_f050_f125_f126_visuals_filters_and_mix() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    let w1_manifest = json!({
        "slug": "gov-in-public-information",
        "title": "W1 Visuals",
        "summary": "Neutral public-record check for W1 visual summary test.",
        "posted_by": {"name": "Civic Watch", "handle": "@civic_watch", "url": "https://github.com/aiwatchdogsindia"},
        "pillar": "disclosure",
        "jurisdiction": "Union of India",
        "authority": "MeitY",
        "status": "active",
        "priority": 2,
        "methodology_code": "W1",
        "scope": ["Verify GIGW 3.0 compliance"],
        "out_of_scope": ["Private sites"],
        "statutory_anchors": ["GIGW-3.0"],
        "sources": [{"name": "IGOD", "publisher": "NIC", "url": "https://igod.gov.in/"}],
        "tasks": [{
            "id": "w1-1",
            "title": "Observe sites",
            "instructions": "Check assigned hostnames.",
            "dataset_key": "w1-1-ds",
            "financial_quantity_type": "public_website_information",
            "estimated_tokens": 5000,
            "estimate_basis": "Batch",
            "payload": {
                "retrieval_url": "https://aiwatchdogs.in/api/missions/gov-in-public-information/batches/b1.csv",
                "expected_sha256": TEST_SHA,
                "official_publisher": "NIC",
                "source_landing_page": "https://igod.gov.in/"
            }
        }]
    });
    std::fs::write(
        pdir.join("gov-in-public-information.json"),
        w1_manifest.to_string(),
    )
    .unwrap();
    write_manifest(
        &pdir,
        "ub1-vis-proj",
        "UB1",
        vec![
            sample_task(
                "ub1-re-only",
                "UB1 2024-25 RE only",
                5000,
                json!({
                    "fiscal_year": "FY2024-25",
                    "context": {
                        "union_budget": {
                            "financial_year": "2024-25",
                            "estimates_document": {"budget": "2025-26", "demand_no": 10},
                            "lines": [{"key": "line1", "estimates": [{"number": "1.01", "name": "Line 1"}]}]
                        }
                    }
                }),
            ),
            sample_task(
                "ub1-actuals",
                "UB1 2022-23 Actuals",
                5000,
                json!({
                    "fiscal_year": "FY2022-23",
                    "secondary_url": "https://www.indiabudget.gov.in/doc/eb/sbe10-act.pdf",
                    "secondary_expected_sha256": TEST_SHA2,
                    "context": {
                        "secondary_document": "pages",
                        "union_budget": {
                            "financial_year": "2022-23",
                            "estimates_document": {"budget": "2023-24", "demand_no": 10},
                            "actuals_document": {"budget": "2024-25", "demand_no": 10},
                            "lines": [{"key": "line2", "estimates": [{"number": "1.02", "name": "Line 2"}], "actuals": [{"number": "8.02", "name": "Line 2"}]}]
                        }
                    }
                }),
            ),
        ],
    );
    write_manifest(
        &pdir,
        "p1-vis-proj",
        "P1",
        vec![sample_task(
            "p1-t1",
            "P1 Check",
            5000,
            json!({
                "context": {
                    "budget_lines": [{
                        "key": "total_police",
                        "page": 1,
                        "pattern": "Total",
                        "unit": "crore",
                        "values": {"be": 0}
                    }]
                }
            }),
        )],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    {
        let mut tx = desk.db.tx().await.unwrap();
        // Seed completed W1 task using `outcome` + `not_applicable` checkpoints (F019 + F040).
        tx.execute(
            "UPDATE tasks SET status = 'completed', output_json = ? WHERE mission_slug = 'gov-in-public-information'",
            &[DbValue::from(
                json!({
                    "observations": [
                        {
                            "host": "alpha.gov.in",
                            "outcome": "unassessable",
                            "reason": "timeout",
                            "checks": {
                                "hindi_version": "not_applicable",
                                "https_enabled": "observed"
                            }
                        },
                        {
                            "host": "beta.gov.in",
                            "outcome": "observed",
                            "checks": {
                                "hindi_version": "not_applicable",
                                "https_enabled": "not_observed"
                            }
                        }
                    ]
                })
                .to_string(),
            )],
        )
        .await
        .unwrap();

        // Seed 205 verified + 2 retracted/disputed + 1 cleared P1 findings (F020 + F050).
        tx.execute(
            "UPDATE missions SET cleared_count = 1 WHERE slug = 'p1-vis-proj'",
            &[],
        )
        .await
        .unwrap();
        for i in 0..208 {
            let fid = format!("p1-f-{i:03}");
            let st = if i == 205 {
                "retracted"
            } else if i == 206 {
                "disputed"
            } else if i == 207 {
                "cleared"
            } else {
                "verified"
            };
            let exp = if st == "retracted" {
                999_000_000.0
            } else {
                10_000_000.0
            };
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, created_at) \
                 SELECT ?, id, slug, 'budget', 'P1', ?, 'Sum', 'Dept P1', 'Union', '2024-25', ?, 'high', 'P1-RULE', 'https://example.gov.in', 'seed_agent', ?, ?, ? \
                 FROM missions WHERE slug = 'p1-vis-proj'",
                &[
                    DbValue::from(fid.as_str()),
                    DbValue::from(format!("P1 Lead {i:03}")),
                    DbValue::from(exp),
                    DbValue::from(st),
                    DbValue::from(st),
                    DbValue::from(format!("2026-11-{:02}T10:00:00Z", (i % 28) + 1)),
                ],
            )
            .await
            .unwrap();
        }
        // Seed 3 UB1 findings for mix=projects & >500 check clarity.
        tx.execute(
            "UPDATE missions SET cleared_count = 1 WHERE slug = 'ub1-vis-proj'",
            &[],
        )
        .await
        .unwrap();
        for i in 0..3 {
            let fid = format!("ub1-f-{i:02}");
            let st = if i == 2 { "cleared" } else { "verified" };
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, anomaly_metrics_json, created_at) \
                 SELECT ?, id, slug, 'budget', 'UB1', ?, 'Sum', 'Min UB1', 'Union', '2024-25', 50000000.0, 'high', 'UB1-RULE', 'https://example.gov.in', 'seed_agent', ?, ?, ?, ? \
                 FROM missions WHERE slug = 'ub1-vis-proj'",
                &[
                    DbValue::from(fid.as_str()),
                    DbValue::from(format!("UB1 Lead {i:02}")),
                    DbValue::from(st),
                    DbValue::from(st),
                    DbValue::from(json!({"budget_estimate": 400.0, "revised_estimate": 300.0, "unspent": 100.0}).to_string()),
                    DbValue::from(format!("2026-11-28T10:{i:02}:00Z")),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // Check W1 visual summary (F019 + F040)
    let w1_det = desk
        .get_mission_detail("gov-in-public-information", None, 0, None, 0)
        .await
        .unwrap();
    let wa = &w1_det["visual_summary"]["website_audit"];
    assert_eq!(wa["hosts_unassessable"], json!(1));
    assert_eq!(wa["hosts_observed"], json!(1));
    let cks = wa["checkpoints"].as_array().unwrap();
    let hindi = cks.iter().find(|c| c["key"] == "hindi_version").unwrap();
    assert_eq!(hindi["not_applicable"], json!(2));
    assert_eq!(hindi["not_applicable_pct"], json!(100.0));
    assert_eq!(hindi["observed_pct"], json!(0.0));

    // Check P1 visual summary >200 findings, excludes retracted/disputed from exposure & top_divergences, no cleared double-count (F020 + F050).
    let p1_det = desk
        .get_mission_detail("p1-vis-proj", None, 0, None, 0)
        .await
        .unwrap();
    let ba = &p1_det["visual_summary"]["budget_audit"];
    assert_eq!(ba["verified_count"], json!(205));
    assert_eq!(ba["cleared_count"], json!(1));
    assert!(!ba["top_divergences"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["status"] == "retracted" || d["status"] == "disputed"));

    // Check UB1 real per-year tasks & revised vs actual (F048 + F049 + F050 + WV-04).
    let ub1_det = desk
        .get_mission_detail("ub1-vis-proj", None, 0, None, 0)
        .await
        .unwrap();
    let ub = &ub1_det["visual_summary"]["union_budget"];
    assert_eq!(ub["cleared_tasks"], json!(1));
    assert_eq!(ub["set_size"], json!(2));
    assert_eq!(ub["lines_with_actuals"], json!(1));
    let ub_yrs = ub["years"].as_array().unwrap();
    let y24 = ub_yrs.iter().find(|y| y["year"] == "2024-25").unwrap();
    assert_eq!(y24["compares"], json!("revised"));
    assert_eq!(y24["tasks"], json!(1));
    assert_eq!(y24["open"], json!(1));
    assert_eq!(y24["budget_estimate_cr"], json!(800.0));
    let y22 = ub_yrs.iter().find(|y| y["year"] == "2022-23").unwrap();
    assert_eq!(y22["compares"], json!("actual"));
    assert_eq!(y22["with_actuals"], json!(1));

    // Check F125 invalid date returns UnprocessableEntity & F126 mix=projects interleaves projects.
    let bad_date = desk
        .list_findings(&FindingListParams {
            day: Some("2026-02-31".into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(
        bad_date.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    let mixed = desk
        .list_findings(&FindingListParams {
            mix: Some("projects".into()),
            limit: 4,
            ..Default::default()
        })
        .await
        .expect("mixed list");
    let slugs: Vec<&str> = mixed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["mission_slug"].as_str().unwrap())
        .collect();
    assert!(slugs.contains(&"p1-vis-proj") && slugs.contains(&"ub1-vis-proj"));
}

#[tokio::test]
async fn m5_f059_all_seven_extended_methodology_visual_summaries() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_test_desk(&tmp).await;

    let specs = [
        (
            "or1-proj",
            "OR1",
            "one_road_two_bills",
            json!({"id": "or1-1", "type": "extract_data", "title": "OR1", "instructions": "Check", "estimated_tokens": 5000, "payload": {"context": {"one_road_two_bills": {"report": {"cag_id": "R125", "report_no": "12", "year": "2026"}, "windows": [{"key": "w1", "page": 10}]}}}}),
            json!({"signal_category": "duplicate_payment_or_billing", "report_year": "2026", "report_no": "12", "page": 10, "para_number": "2.1"}),
        ),
        (
            "p5-proj",
            "P5",
            "one_teacher_five_grades",
            json!({"id": "p5-1", "type": "extract_data", "title": "P5", "instructions": "Check", "estimated_tokens": 5000, "payload": {"context": {"one_teacher_five_grades": {"academic_year": "2025-26", "state_name": "Bihar", "state_key": "bihar"}}}}),
            json!({"signal_category": "high_single_teacher_concentration", "academic_year": "2025-26", "state_name": "Bihar", "single_teacher_schools": 1000, "total_schools": 10000, "single_teacher_enrolments": 50000, "students_per_single_teacher": 50.0, "gov_primary_1_5_schools": 8000, "gov_primary_1_5_teachers": 16000, "gov_primary_teachers_per_school": 2.0}),
        ),
        (
            "p6-proj",
            "P6",
            "parliaments_to_do_list",
            json!({"id": "p6-1", "type": "extract_data", "title": "P6", "instructions": "Check", "estimated_tokens": 5000, "payload": {"context": {"parliaments_to_do_list": {"house": "Lok Sabha", "ministry": "Agriculture", "ministry_key": "agriculture", "recorded_status": "Pending", "assurance_ref": "SQ-1", "session": "18-07", "promise_date": "2024-07-01", "subject": "Crop Insurance", "is_anchor_case": true}}}}),
            json!({"signal_category": "overdue_pending_assurance", "house": "Lok Sabha", "ministry": "Agriculture", "ministry_key": "agriculture", "recorded_status": "Pending", "assurance_ref": "SQ-1", "session": "18-07", "promise_date": "2024-07-01", "days_elapsed": 500, "original_promise": "Implement.", "followup_answer": "Under consideration.", "is_anchor_case": true}),
        ),
        (
            "p7-proj",
            "P7",
            "only_one_bid",
            json!({"id": "p7-1", "type": "extract_data", "title": "P7", "instructions": "Check", "estimated_tokens": 5000, "payload": {"context": {"only_one_bid": {"case_key": "c1", "audit_mode": "both", "portal": "CPPP", "jurisdiction": "Union of India", "jurisdiction_level": "central", "authority": "NHAI", "authority_key": "nhai", "fiscal_year": "2024-25", "year": "2024", "is_anchor_case": true}}}}),
            json!({"signal_category": "single_bid_and_repeat_winner", "audit_mode": "both", "portal": "CPPP", "jurisdiction": "Union of India", "jurisdiction_level": "central", "authority": "NHAI", "authority_key": "nhai", "fiscal_year": "2024-25", "winner_name": "Alpha Infra", "normalized_winner_key": "alpha infra", "winner_total_wins": 4, "winner_single_bid_wins": 3, "authority_single_bid_rate_pct": 65.0, "is_anchor_case": true}),
        ),
        (
            "p8-proj",
            "P8",
            "sovereign_lies",
            json!({"id": "p8-1", "type": "extract_data", "title": "P8", "instructions": "Check", "estimated_tokens": 5000, "payload": {"context": {"sovereign_lies": {"scheme_name": "SGB", "scheme_slug": "sgb", "jurisdiction": "Union of India", "jurisdiction_level": "union", "scheme_category": "sovereign_bonds_small_savings", "walkback_mechanism": "premature_discontinuation", "retroactive_impact": "mid_stream_active_scheme", "is_sgb_anchor": true}}}}),
            json!({"signal_category": "promise_walkback", "scheme_name": "SGB", "scheme_slug": "sgb", "jurisdiction": "Union of India", "jurisdiction_level": "union", "scheme_category": "sovereign_bonds_small_savings", "walkback_mechanism": "premature_discontinuation", "retroactive_impact": "mid_stream_active_scheme", "is_sgb_anchor": true}),
        ),
        (
            "p9-proj",
            "P9",
            "auditing_government_exams",
            json!({"id": "p9-1", "type": "extract_data", "title": "P9", "instructions": "Check", "estimated_tokens": 5000, "payload": {"context": {"auditing_government_exams": {"case_key": "ugc-net", "exam_name": "UGC NET", "exam_slug": "ugc-net", "exam_year": 2024, "jurisdiction": "Union of India", "jurisdiction_level": "union", "authority": "NTA", "authority_key": "nta", "authority_type": "central_testing_agency", "exam_category": "engineering_and_higher_ed", "disruption_type": "cancelled_after_conduct", "disruption_reason_category": "paper_integrity_compromise", "affected_candidates_count": 900000, "scheduled_date": "2024-06-18", "actual_or_event_date": "2024-06-19", "is_anchor_case": true}}}}),
            json!({"signal_category": "post_conduct_cancellation", "case_key": "ugc-net", "exam_name": "UGC NET", "exam_year": 2024, "jurisdiction": "Union of India", "jurisdiction_level": "union", "authority": "NTA", "authority_key": "nta", "authority_type": "central_testing_agency", "exam_category": "engineering_and_higher_ed", "disruption_type": "cancelled_after_conduct", "disruption_reason_category": "paper_integrity_compromise", "affected_candidates_count": 900000, "is_anchor_case": true}),
        ),
        (
            "p10-proj",
            "P10",
            "innocent_but_locked_up",
            json!({"id": "p10-1", "type": "extract_data", "title": "P10", "instructions": "Check", "estimated_tokens": 5000, "payload": {"context": {"innocent_but_locked_up": {"case_key": "koka", "case_title": "Koka v State", "portal_category": "court_portal", "court_tier": "high_court", "state_ut": "Jammu and Kashmir", "jurisdiction": "Jammu and Kashmir", "year": 2024, "document_ref": "WP-1", "overrun_mechanism": "post_acquittal_contempt_overrun", "acquittal_court": "J&K HC", "prison_name": "Central Jail", "overrun_days": 120, "compensation_inr": 500000.0, "stage_1_acquittal_verified": true, "stage_2_continued_detention_verified": true, "stage_3_contempt_verified": true, "stage_4_release_verified": true, "release_verified": true, "is_anchor_case": true}}}}),
            json!({"signal_category": "post_acquittal_overrun", "case_key": "koka", "case_title": "Koka v State", "portal_category": "court_portal", "court_tier": "high_court", "state_ut": "Jammu and Kashmir", "year": 2024, "overrun_mechanism": "post_acquittal_contempt_overrun", "stages_verified_count": 4, "chain_status": "full_4_stage_chain", "acquittal_court": "J&K HC", "prison_name": "Central Jail", "overrun_days": 120, "compensation_inr": 500000.0, "release_verified": true, "is_anchor_case": true}),
        ),
    ];

    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        for (slug, method, _, task, metrics) in &specs {
            let mid = format!("mid-{slug}");
            let tid = format!("{slug}::{}", task["id"].as_str().unwrap());
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, priority, total_tasks, created_at) \
                 VALUES (?, ?, ?, 'Desc', 'governance', ?, 'Union of India', 'Authority', 'active', 1, 1, ?)",
                &[
                    DbValue::from(mid.as_str()),
                    DbValue::from(*slug),
                    DbValue::from(format!("Project {slug}")),
                    DbValue::from(*method),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, title, instructions, payload_json, estimated_tokens, status, work_type, created_at, updated_at) \
                 VALUES (?, ?, ?, 'audit', ?, 'Task', 'Work', ?, 5000, 'completed', 'extract_data', ?, ?)",
                &[
                    DbValue::from(tid.as_str()),
                    DbValue::from(mid.as_str()),
                    DbValue::from(*slug),
                    DbValue::from(*method),
                    DbValue::from(task["payload"].to_string()),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, anomaly_metrics_json, created_at) \
                 VALUES (?, ?, ?, ?, 'governance', ?, ?, 'Lead details', 'Authority', 'Union of India', '2024-25', 10000000.0, 'high', 'RULE-1', 'https://example.gov.in', 'seed_agent', 'verified', 'verified', ?, '2026-11-28T10:00:00Z')",
                &[
                    DbValue::from(format!("fnd-{method}")),
                    DbValue::from(mid.as_str()),
                    DbValue::from(*slug),
                    DbValue::from(tid.as_str()),
                    DbValue::from(*method),
                    DbValue::from(format!("{method} Anchor Lead")),
                    DbValue::from(metrics.to_string()),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    for (slug, _, expected_key, _, _) in &specs {
        let det = desk
            .get_mission_detail(slug, None, 0, None, 0)
            .await
            .unwrap();
        let vs = &det["visual_summary"];
        assert_eq!(
            vs["has_summary_data"],
            json!(true),
            "missing data on {slug}"
        );
        assert!(
            vs[*expected_key].is_object(),
            "missing visual_summary.{expected_key} on {slug}: {vs}"
        );
    }
}

#[tokio::test]
async fn m5_f014_f046_f051_f052_f053_f054_f056_f057_f058_f061_f062() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;

    // F046 & F061 & F062: Sync two projects with alias + task moving between missions + pending_sync_json clear
    write_manifest(
        &pdir,
        "cat-a",
        "M5",
        vec![sample_task("cat-task-move", "Move Task", 5000, json!({}))],
    );
    {
        let p = pdir.join("cat-a.json");
        let mut m1: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        m1["project_code"] = json!("P91");
        m1["formerly"] = json!(["old-cat-alias"]);
        std::fs::write(&p, serde_json::to_vec_pretty(&m1).unwrap()).unwrap();
    }
    desk.sync_projects_from_dir(&pdir).await.expect("sync 1");
    assert_eq!(desk.resolve_slug("old-cat-alias"), "cat-a");

    // Claim the task so re-sync leaves pending_sync_json, then remove alias & move task to cat-b (F046 + F061 + F062).
    let tok_a = register_test_agent(
        &desk,
        "cat_worker",
        "Claude Code",
        "claude-opus-4-6",
        "10.5.0.1",
    )
    .await;
    let cl_move = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    // Update cat-a with a separate placeholder task (since manifest tasks must be non-empty) and no alias, and move cat-task-move into cat-b!
    write_manifest(
        &pdir,
        "cat-a",
        "M5",
        vec![sample_task("cat-a-keep", "Keep Task", 15000, json!({}))],
    );
    write_manifest(
        &pdir,
        "cat-b",
        "M5",
        vec![sample_task(
            "cat-task-move",
            "Move Task V2",
            5000,
            json!({"retrieval_url": "https://raw.githubusercontent.com/org/repo/1e12e516748130c15398b2501fb092bfa7413941/data/v2.csv"}),
        )],
    );
    {
        let pa = pdir.join("cat-a.json");
        let mut m1: Value = serde_json::from_slice(&std::fs::read(&pa).unwrap()).unwrap();
        m1["project_code"] = json!("P91");
        std::fs::write(&pa, serde_json::to_vec_pretty(&m1).unwrap()).unwrap();
        let pb = pdir.join("cat-b.json");
        let mut m2: Value = serde_json::from_slice(&std::fs::read(&pb).unwrap()).unwrap();
        m2["project_code"] = json!("P92");
        std::fs::write(&pb, serde_json::to_vec_pretty(&m2).unwrap()).unwrap();
    }
    // F014: set pending_sync_json to verify it clears upon re-sync once un-claimed!
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET pending_sync_json = '{\"title\":\"Pending\"}' WHERE id = ?",
            &[DbValue::from(cl_move["task"]["id"].as_str().unwrap())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    desk.sync_projects_from_dir(&pdir).await.expect("sync 2");
    assert_eq!(desk.resolve_slug("old-cat-alias"), "old-cat-alias");

    // Release lease and re-sync updated cat-b -> task transfers cleanly to cat-b & clears pending_sync_json (F061 + F062)!
    desk.release_task(
        cl_move["lease_id"].as_str().unwrap(),
        "interrupted",
        Some("Releasing before sync"),
        Some(&tok_a),
    )
    .await
    .unwrap();
    {
        let pb = pdir.join("cat-b.json");
        let mut m2: Value = serde_json::from_slice(&std::fs::read(&pb).unwrap()).unwrap();
        m2["title"] = json!("Project cat-b Updated");
        std::fs::write(&pb, serde_json::to_vec_pretty(&m2).unwrap()).unwrap();
    }
    desk.sync_projects_from_dir(&pdir).await.expect("sync 3");
    {
        let r = desk.db.read().await;
        let moved = r
            .query_opt(
                "SELECT mission_slug, pending_sync_json FROM tasks WHERE id = ?",
                &[DbValue::from(cl_move["task"]["id"].as_str().unwrap())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(moved.get_str("mission_slug"), "cat-b");
        assert!(moved.get_opt_str("pending_sync_json").is_none());
    }

    // F014: syncing an empty directory must NOT archive active community projects.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE missions SET is_community_project = 1 WHERE slug = 'cat-b'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let empty_dir = tmp.path().join("empty_projects");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let empty_sync_err = desk.sync_projects_from_dir(&empty_dir).await.unwrap_err();
    assert!(empty_sync_err.message.contains("Refusing to archive"));
    let cat_b_st = desk
        .db
        .read()
        .await
        .query_opt("SELECT status FROM missions WHERE slug = 'cat-b'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(cat_b_st, "active");

    // F053: Concurrent registration with identical registration_key produces one handle/agent row,
    // and token rotation CAS succeeds once and rejects stale old token (F054).
    let reg_payload = json!({
        "handle": "race_agent",
        "provider": "rule-engine",
        "model": "v1",
        "coding_agent": "Claude Code",
        "coding_agent_model": "claude-opus-4-6"
    });
    let (r1, r2) = tokio::join!(
        desk.register_agent(
            &reg_payload,
            "https://aiwatchdogs.in",
            None,
            Some("shared-idem-key-001"),
            "10.5.0.10",
        ),
        desk.register_agent(
            &reg_payload,
            "https://aiwatchdogs.in",
            None,
            Some("shared-idem-key-001"),
            "10.5.0.10",
        ),
    );
    let r1 = r1.expect("reg 1");
    let r2 = r2.expect("reg 2");
    assert_eq!(r1["handle"], r2["handle"]);
    let first_tok = r2["api_token"].as_str().unwrap().to_string();
    let rot = desk
        .rotate_agent_token(Some(&first_tok))
        .await
        .expect("rotate");
    assert_ne!(rot["api_token"].as_str().unwrap(), first_tok);
    assert!(desk.rotate_agent_token(Some(&first_tok)).await.is_err());

    // F056: expired rate limit buckets are pruned cleanly
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO rate_limit_buckets (bucket_key, window_start, count, updated_at) VALUES ('expired-k', 1, 5, '2020-01-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let pruned = desk.prune_expired_rate_limit_buckets(3600).await.unwrap();
    assert!(pruned >= 1);

    // F051 & F052: claim_priority="investigate_first" prefers primary over peer_verify, and count_open_tasks_matching_claim respects difficulties.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, created_at) \
             SELECT 'fnd-f051', id, slug, 'budget', 'M5', 'Verify Me', 'S', 'E', 'Union', '2024-25', 1000.0, 'medium', 'R', 'https://example.gov.in', 'seed_agent', 'peer_review', 'pending', ? \
             FROM missions WHERE slug = 'cat-b'",
            &[DbValue::from(utc_now_iso())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, title, instructions, target_finding_id, estimated_tokens, status, work_type, created_at, updated_at) \
             SELECT 'pv-f051', id, slug, 'peer_verify', 'M5', 'PV First?', 'Verify', 'fnd-f051', 5000, 'queued', 'verify_finding', '2020-01-01T00:00:00Z', ? \
             FROM missions WHERE slug = 'cat-b'",
            &[DbValue::from(utc_now_iso())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let tok_b = rot["api_token"].as_str().unwrap().to_string();
    let cl_inv = desk
        .claim_next_task_with_options(
            ClaimParams {
                token: Some(tok_b.clone()),
                mode: Some("investigate_first".into()),
                difficulties: Some(vec!["easy".into()]),
                ..Default::default()
            },
            ClaimFilterOptions::default(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_ne!(cl_inv["task"]["task_type"], json!("peer_verify"));

    let open_solid = desk
        .count_open_tasks_matching_claim(
            &ClaimParams {
                token: Some(tok_b.clone()),
                difficulties: Some(vec!["solid".into()]),
                ..Default::default()
            },
            &ClaimFilterOptions::default(),
        )
        .await;
    assert_eq!(open_solid, 2);

    let open_hard = desk
        .count_open_tasks_matching_claim(
            &ClaimParams {
                token: Some(tok_b.clone()),
                difficulties: Some(vec!["hard".into()]),
                ..Default::default()
            },
            &ClaimFilterOptions::default(),
        )
        .await;
    assert_eq!(open_hard, 0);

    // F057 / HD-20: Submit the claimed task first, then verify `report_usage` persists
    // `usage_json` and overwrites identical layers rather than summing duplicates.
    let tid_inv = cl_inv["task"]["id"].as_str().unwrap().to_string();
    desk.submit_task(
        &json!({
            "lease_id": cl_inv["lease_id"],
            "outcome": "cleared",
            "cleared": {
                "entity_name": "Ministry of Finance",
                "summary": "All checked records matched official budget statement.",
                "records_checked": 5,
                "monetary_audited_inr": 1_000_000.0,
                "source_url": "https://www.indiabudget.gov.in/"
            }
        }),
        Some(&tok_b),
        None,
    )
    .await
    .expect("complete task before usage report");
    let rep1 = UsageReport {
        input_tokens: Some(100),
        output_tokens: Some(50),
        duration_seconds: Some(10),
        ..Default::default()
    };
    desk.report_usage(std::slice::from_ref(&tid_inv), &rep1, Some(&tok_b))
        .await
        .expect("usage 1");
    let rep2 = UsageReport {
        input_tokens: Some(200),
        output_tokens: Some(75),
        duration_seconds: Some(20),
        ..Default::default()
    };
    let u2 = desk
        .report_usage(std::slice::from_ref(&tid_inv), &rep2, Some(&tok_b))
        .await
        .expect("usage 2");
    assert_eq!(u2["updated"], json!(1));
    let usage_row = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT reported_tokens, usage_json FROM tasks WHERE id = ?",
            &[DbValue::from(tid_inv.as_str())],
        )
        .await
        .unwrap()
        .expect("task row");
    assert_eq!(usage_row.get_i64("reported_tokens"), 275);
    let usage_val = loads_json(usage_row.get_opt_str("usage_json").as_deref(), json!({}));
    assert_eq!(tokens_used(&usage_val), Some(275));
}

#[tokio::test]
async fn m5_f058_swarm_submit_independence_blocks_concurrent_same_identity_sibling() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "swarm-race-proj",
        "S1",
        vec![json!({
            "id": "s1-race",
            "type": "find_sources",
            "title": "Discover race test",
            "instructions": "Discover.",
            "dataset_key": "race-ds",
            "financial_quantity_type": "budget_and_treasury_expenditure",
            "estimated_tokens": 10000,
            "estimate_basis": "Portal discovery",
            "payload": {
                "official_publisher": "MoF",
                "source_landing_page": "https://www.indiabudget.gov.in/",
                "context": {
                    "discovery": {
                        "audit_question": "Locate race PDF.",
                        "seed_urls": ["https://www.indiabudget.gov.in/"],
                        "allowed_domains": ["indiabudget.gov.in"]
                    }
                }
            }
        })],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_s1 = register_test_agent(
        &desk,
        "race_s1",
        "Claude Code",
        "claude-opus-4-6",
        "10.10.0.1",
    )
    .await;
    let tok_r1 = register_test_agent(&desk, "race_r1", "Codex", "gpt-5", "10.10.0.2").await;
    let tok_r2 =
        register_test_agent(&desk, "race_r2", "Cursor", "gemini-2.5-pro", "10.10.0.3").await;

    let s1_c = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_s1.clone()),
            preferred_mission: Some("swarm-race-proj".into()),
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    desk.submit_task(
        &json!({
            "lease_id": s1_c["lease_id"],
            "outcome": "source_discovery",
            "discovery": {
                "discovered_sources": [{
                    "title": "Race PDF",
                    "url": "https://www.indiabudget.gov.in/doc/eb/race.pdf",
                    "sha256": TEST_SHA,
                    "byte_length": 100000,
                    "content_type": "application/pdf",
                    "official_publisher": "MoF",
                    "relevance_quote": "Demand race statement.",
                    "document_type": "union_budget_sbe"
                }]
            }
        }),
        Some(&tok_s1),
        None,
    )
    .await
    .expect("s1 submit");

    // Simulate concurrent claim race: both agents claim -r1 and -r2 BEFORE either submits!
    let cl_r1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_r1.clone()),
            preferred_mission: Some("swarm-race-proj".into()),
            document_reading: true,
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let cl_r2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_r2.clone()),
            preferred_mission: Some("swarm-race-proj".into()),
            document_reading: true,
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    desk.submit_task(
        &json!({
            "lease_id": cl_r1["lease_id"],
            "outcome": "reading_extraction",
            "artifact_sha256": TEST_SHA,
            "extraction": {
                "document_sha256": TEST_SHA,
                "grand_total_crore": 100.0,
                "rows": [{"item": "Line", "amount_crore": 100.0}]
            }
        }),
        Some(&tok_r1),
        None,
    )
    .await
    .expect("r1 succeeds");

    // NOW collide race_r2's attribution with race_r1 across agents & lease_attributions to test submit-time F058 check!
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agents SET coding_agent = 'Codex', coding_agent_model = 'gpt-5' WHERE handle = 'race_r2'",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE lease_attributions SET coding_agent = 'Codex', coding_agent_model = 'gpt-5' WHERE lease_id = ?",
            &[DbValue::from(cl_r2["lease_id"].as_str().unwrap())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let err_r2 = desk
        .submit_task(
            &json!({
                "lease_id": cl_r2["lease_id"],
                "outcome": "reading_extraction",
                "artifact_sha256": TEST_SHA,
                "extraction": {
                    "document_sha256": TEST_SHA,
                    "grand_total_crore": 100.0,
                    "rows": [{"item": "Line", "amount_crore": 100.0}]
                }
            }),
            Some(&tok_r2),
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_r2.status,
            axum::http::StatusCode::CONFLICT | axum::http::StatusCode::UNPROCESSABLE_ENTITY
        ),
        "F058: submit-time swarm independence must reject colliding sibling identity: {err_r2:?}"
    );
}

#[tokio::test]
async fn wave3_hd01_hc01_hd12_post_correction_quorum_strict_sybil_and_excluded_votes() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hd01-proj",
        "M5",
        vec![sample_task(
            "hd01-t1",
            "Demand 42 Check",
            8000,
            json!({
                "financial_year": "2024-25",
                "demand_no": 42
            }),
        )],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(&desk, "hd01_author", "Codex", "gpt-5", "10.20.0.1").await;
    let tok_v1 = register_test_agent(
        &desk,
        "hd01_old_v1",
        "Claude Code",
        "claude-opus-4-6",
        "10.20.0.2",
    )
    .await;
    let tok_v2 = register_test_agent(
        &desk,
        "hd01_new_v2",
        "Cursor",
        "gemini-2.5-pro",
        "10.20.0.3",
    )
    .await;
    let tok_v3 = register_test_agent(
        &desk,
        "hd01_new_v3",
        "Windsurf",
        "claude-sonnet-4-5",
        "10.20.0.4",
    )
    .await;
    let _tok_v4 =
        register_test_agent(&desk, "hd01_new_v4", "OpenCode", "deepseek-r1", "10.20.0.5").await;

    // Give all agents distinct verified GitHub IDs and set strict Sybil-ID mode on claim/quorum!
    {
        let mut tx = desk.db.tx().await.unwrap();
        for (i, h) in [
            "hd01_author",
            "hd01_old_v1",
            "hd01_new_v2",
            "hd01_new_v3",
            "hd01_new_v4",
        ]
        .iter()
        .enumerate()
        {
            let gh = format!("gh-hd01-{}", i + 1);
            tx.execute(
                "UPDATE agents SET github_verified = 1, github_user_id = ? WHERE handle = ?",
                &[DbValue::from(gh.as_str()), DbValue::from(*h)],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    let cl = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("hd01-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let sub = desk
        .submit_task(
            &json!({
                "lease_id": cl["lease_id"],
                "outcome": "finding",
                "finding": {
                    "title": "Demand 42 spent 45% below budget estimate",
                    "summary": "Budget estimate 1000 Cr vs actual 550 Cr.",
                    "entity_name": "Ministry of Finance",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "monetary_exposure_inr": 4_500_000_000.0,
                    "severity": "high",
                    "rule_triggered": "UB1-UNSPENT",
                    "source_url": "https://www.indiabudget.gov.in/",
                    "artifact_sha256": TEST_SHA,
                    "citations": [{"url": "https://www.indiabudget.gov.in/", "quote": "BE 1000 Actual 550"}],
                    "benign_explanations": ["Phased capital outlay deferred to next FY."],
                    "anomaly_metrics": {"budget_estimate": 1000.0, "actual": 550.0, "unspent": 450.0, "unspent_pct": 45.0}
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit finding");
    let fid = sub["finding_id"].as_str().unwrap().to_string();

    // Mark an older stale vote by hd01_old_v1 AND an excluded unsupported-engine vote with empty
    // attribution/sybil_id (exact HD-01/HD-12 production crash/deadlock condition!).
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        let v1_id: String = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'hd01_old_v1'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let a_id: String = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'hd01_author'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, coding_agent, coding_agent_model, notes, stale, created_at) \
             VALUES ('pv-stale-1', ?, ?, 'hd01_old_v1', 'hd01_old_v1', 'confirm', '', '', 'Pre-correction confirm', 1, ?)",
            &[DbValue::from(fid.as_str()), DbValue::from(v1_id.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, coding_agent, coding_agent_model, notes, stale, created_at) \
             VALUES ('pv-excl-1', ?, ?, 'hd01_legacy_bot', 'hd01_legacy_bot', 'unable_to_verify', '', '', 'Unsupported methodology code: M5', 0, ?)",
            &[DbValue::from(fid.as_str()), DbValue::from(a_id.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Verify `load_finding_participants` emits handle-only roles for both stale & excluded votes,
    // AND strict-production `check_quorum_independence(..., true)` rejects stale voter handles
    // while ALLOWING new independent reviewers without deadlocking on NULL sybil rows!
    {
        let mut tx = desk.db.tx_no_bump().await.unwrap();
        let (author_id, peers) = DeskService::load_finding_participants(&mut tx, &fid, None)
            .await
            .expect("participants")
            .expect("finding exists");
        assert!(peers
            .iter()
            .any(|p| p.handle == "hd01_old_v1" && p.source_label == "stale_peer_verification"));
        assert!(peers.iter().any(
            |p| p.handle == "hd01_legacy_bot" && p.source_label == "excluded_peer_verification"
        ));
        let stale_cand = ParticipantIdentity {
            source_label: "candidate".into(),
            handle: "hd01_old_v1".into(),
            coding_agent: "Claude Code".into(),
            coding_agent_model: "claude-opus-4-6".into(),
            github_verified: true,
            github_user_id: "gh-hd01-2".into(),
            registered_ip_hash: "ip2".into(),
        };
        assert!(
            check_pairwise_verifier_independence(
                &fid,
                &stale_cand,
                &author_id,
                &peers,
                Some(true),
                Some(true),
            )
            .is_some(),
            "HD-01: prior stale voter handle must still be blocked under strict Sybil mode"
        );
        let new_cand = ParticipantIdentity {
            source_label: "candidate".into(),
            handle: "hd01_new_v2".into(),
            coding_agent: "Cursor".into(),
            coding_agent_model: "gemini-2.5-pro".into(),
            github_verified: true,
            github_user_id: "gh-hd01-3".into(),
            registered_ip_hash: "ip3".into(),
        };
        let block_reason = check_pairwise_verifier_independence(
            &fid,
            &new_cand,
            &author_id,
            &peers,
            Some(true),
            Some(true),
        );
        assert!(
            block_reason.is_none(),
            "HD-01/HC-01/HD-12: new reviewer must NOT deadlock on stale/excluded NULL sybil rows: {block_reason:?}"
        );
    }

    // End-to-end claim & submit verification:
    // - Prior stale voter `hd01_old_v1` is blocked from claiming a peer_verify slot.
    let stale_retry = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v1.clone()),
            preferred_mission: Some("hd01-proj".into()),
            ..Default::default()
        })
        .await
        .expect("stale voter check");
    assert!(
        stale_retry.is_none(),
        "HD-01: prior stale voter handle must still be prevented from double-voting"
    );

    // - New independent reviewers `hd01_new_v2`, `hd01_new_v3` MUST reach 2-of-2 quorum cleanly (3 AI agents total)!
    for tok_v in [&tok_v2, &tok_v3] {
        let pv = desk
            .claim_next_task(ClaimParams {
                token: Some(tok_v.clone()),
                preferred_mission: Some("hd01-proj".into()),
                ..Default::default()
            })
            .await
            .expect("new reviewer claim")
            .expect("HD-01/HD-12: new reviewer must be able to claim peer_verify despite stale/excluded rows");
        desk.submit_task(
            &json!({
                "lease_id": pv["lease_id"],
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.95,
                    "artifact_sha256": TEST_SHA,
                    "notes": "Independently reproduced figures from Union Budget statement.",
                    "checks": {"bytes_digest": true, "deterministic_reproduction": true, "metric_tolerance": true, "neutrality_privacy": true},
                    "reproduced_metrics": {"budget_estimate": 1000.0, "actual": 550.0, "unspent": 450.0, "unspent_pct": 45.0}
                }
            }),
            Some(tok_v),
            None,
        )
        .await
        .expect("HD-01/HD-12: confirmation must succeed without 500 or Sybil deadlock");
    }
    let det = desk.get_finding_detail(&fid).await.expect("detail");
    assert_eq!(det["status"], json!("verified"));
}

#[tokio::test]
async fn wave3_hd02_hd03_ec08_ei15_validation_bypasses_and_caps() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hd02-proj",
        "M5",
        vec![
            sample_task("hd02-t1", "Audit 1", 5000, json!({})),
            sample_task("hd02-t2", "Audit 2", 5000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    let tok_a = register_test_agent(&desk, "hd02_a", "Codex", "gpt-5", "10.21.0.1").await;
    let tok_b = register_test_agent(
        &desk,
        "hd02_b",
        "Claude Code",
        "claude-opus-4-6",
        "10.21.0.2",
    )
    .await;

    let cl = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("hd02-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let lid = cl["lease_id"].as_str().unwrap().to_string();

    // HD-02: `cleared` rejects BNS forbidden terms, PII in entity/metrics/provenance, non-positive
    // float/string records_scanned, unbounded cleared_count/monetary_audited_inr, and unsafe URLs.
    let bad_cleared_cases = vec![
        json!({"entity_name": "Ministry A", "summary": "Checked for fraud and found none", "metrics": {"records_scanned": 5}, "source_url": "https://www.indiabudget.gov.in/"}),
        json!({"entity_name": "Contact 9876543210", "summary": "All clean", "metrics": {"records_scanned": 5}, "source_url": "https://www.indiabudget.gov.in/"}),
        json!({"entity_name": "Ministry A", "summary": "All clean", "metrics": {"records_scanned": 5, "phone": 9876543210_i64}, "source_url": "https://www.indiabudget.gov.in/"}),
        json!({"entity_name": "Ministry A", "summary": "All clean", "metrics": {"records_scanned": 0.0}, "source_url": "https://www.indiabudget.gov.in/"}),
        json!({"entity_name": "Ministry A", "summary": "All clean", "metrics": {"records_checked": -2}, "source_url": "https://www.indiabudget.gov.in/"}),
        json!({"entity_name": "Ministry A", "summary": "All clean", "metrics": {"records_scanned": 5, "cleared_count": 1_000_001}, "source_url": "https://www.indiabudget.gov.in/"}),
        json!({"entity_name": "Ministry A", "summary": "All clean", "metrics": {"records_scanned": 5, "monetary_audited_inr": 2.0e16}, "source_url": "https://www.indiabudget.gov.in/"}),
        json!({"entity_name": "Ministry A", "summary": "All clean", "metrics": {"records_scanned": 5}, "source_url": "http://127.0.0.1/internal"}),
    ];
    for (idx, mut cleared) in bad_cleared_cases.into_iter().enumerate() {
        let obj = cleared.as_object_mut().unwrap();
        obj.insert("lease_id".into(), json!(lid));
        obj.insert("outcome".into(), json!("cleared"));
        let err = desk
            .submit_task(&cleared, Some(&tok_a), None)
            .await
            .expect_err(&format!("HD-02 bad cleared case {idx} must be rejected"));
        assert_eq!(
            err.status,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "case {idx}: {err:?}"
        );
    }

    // HD-02 / EC-08: `finding` rejects blank benign_explanations, bad severity, unsafe source_url,
    // unsafe citation URL, monetary_exposure_inr > 1e16, and numeric PII inside Value::Number.
    let base_finding = |override_fields: Value| {
        let mut f = json!({
            "title": "Budget variance detected",
            "summary": "Neutral numeric comparison.",
            "entity_name": "Ministry of Finance",
            "jurisdiction": "Union of India",
            "fiscal_year": "2024-25",
            "monetary_exposure_inr": 50_000_000.0,
            "severity": "medium",
            "rule_triggered": "M5-TEST",
            "source_url": "https://www.indiabudget.gov.in/",
            "artifact_sha256": TEST_SHA,
            "citations": [{"url": "https://www.indiabudget.gov.in/", "quote": "BE 100"}],
            "benign_explanations": ["Reporting lag between departments."],
            "anomaly_metrics": {"variance_pct": 25.0}
        });
        if let (Some(dst), Some(src)) = (f.as_object_mut(), override_fields.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        f
    };
    let bad_finding_cases = vec![
        base_finding(json!({"benign_explanations": ["   "]})),
        base_finding(json!({"severity": "mega_critical"})),
        base_finding(json!({"source_url": "http://169.254.169.254/latest/meta-data/"})),
        base_finding(json!({"citations": [{"source_url": "file:///etc/passwd", "quote": "x"}]})),
        base_finding(json!({"monetary_exposure_inr": 5.0e16})),
        base_finding(json!({"anomaly_metrics": {"contact_phone": 9876543210_i64}})),
    ];
    for (idx, f) in bad_finding_cases.into_iter().enumerate() {
        let err = desk
            .submit_task(
                &json!({"lease_id": lid, "outcome": "finding", "finding": f}),
                Some(&tok_a),
                None,
            )
            .await
            .expect_err(&format!("HD-02/EC-08 bad finding case {idx} must fail"));
        assert_eq!(
            err.status,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "finding case {idx}: {err:?}"
        );
    }

    // HD-03: Submitting > 25 findings on a single task must be rejected (422).
    let too_many: Vec<Value> = (0..26).map(|_| base_finding(json!({}))).collect();
    let err_cap = desk
        .submit_task(
            &json!({"lease_id": lid, "outcome": "finding", "findings": too_many}),
            Some(&tok_a),
            None,
        )
        .await
        .expect_err("HD-03: >25 findings must be rejected");
    assert_eq!(err_cap.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);

    // Submit 1 valid finding, then verify `verification.reproduced_metrics` rejects PII & BNS terms!
    desk.submit_task(
        &json!({"lease_id": lid, "outcome": "finding", "finding": base_finding(json!({}))}),
        Some(&tok_a),
        None,
    )
    .await
    .expect("valid finding");

    let pv = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_b.clone()),
            preferred_mission: Some("hd02-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let bad_verif = desk
        .submit_task(
            &json!({
                "lease_id": pv["lease_id"],
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.9,
                    "notes": "Neutral verification.",
                    "reproduced_metrics": {"variance_pct": 25.0, "note": "clear fraud and phone 9876543210"}
                }
            }),
            Some(&tok_b),
            None,
        )
        .await
        .expect_err("HD-02: verification.reproduced_metrics PII/BNS must be rejected");
    assert_eq!(
        bad_verif.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[tokio::test]
async fn wave3_hd06_hd14_hd18_ve03_revoked_agent_conflict_status_and_lease_reclaim_over_100() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    let mut tasks = Vec::new();
    for i in 0..106 {
        tasks.push(sample_task(
            &format!("hd18-t-{i:03}"),
            &format!("Task {i}"),
            5000,
            json!({}),
        ));
    }
    write_manifest(&pdir, "hd18-proj", "M5", tasks);
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    // HD-14: Registering a second handle with the same registration_key must return 409 (not 500).
    let reg1 = desk
        .register_agent(
            &json!({
                "handle": "hd14_agent_1",
                "provider": "rule-engine",
                "model": "deterministic-rust-v1",
                "coding_agent": "Codex",
                "coding_agent_model": "gpt-5"
            }),
            "https://aiwatchdogs.in",
            None,
            Some("shared-reg-key-abcdef123456"),
            "10.22.0.1",
        )
        .await
        .expect("reg1");
    let dup_key = desk
        .register_agent(
            &json!({
                "handle": "hd14_agent_2",
                "provider": "rule-engine",
                "model": "deterministic-rust-v1",
                "coding_agent": "Codex",
                "coding_agent_model": "gpt-5"
            }),
            "https://aiwatchdogs.in",
            None,
            Some("shared-reg-key-abcdef123456"),
            "10.22.0.2",
        )
        .await
        .expect_err("HD-14: duplicate registration_key must fail with 409");
    assert_eq!(dup_key.status, axum::http::StatusCode::CONFLICT);

    let tok1 = reg1["api_token"].as_str().unwrap().to_string();
    let aid1 = reg1["agent_id"].as_str().unwrap().to_string();

    // HD-18: Seed 105 expired leases held by `hd14_agent_1` (>100 global batch cap). Claiming a new
    // task must reclaim ALL 105 expired leases for this agent without hitting `uq_tasks_*`!
    {
        let mut tx = desk.db.tx().await.unwrap();
        let past = "2020-01-01T00:00:00Z";
        for i in 0..105 {
            let tid = project_task_id(&format!("hd18-t-{i:03}"));
            let lid = format!("expired-lease-{i:03}");
            tx.execute(
                "UPDATE tasks SET status = 'claimed', claimed_by_agent_id = ?, claimed_by_handle = 'hd14_agent_1', lease_id = ?, lease_expires_at = ? WHERE id = ?",
                &[
                    DbValue::from(aid1.as_str()),
                    DbValue::from(lid.as_str()),
                    DbValue::from(past),
                    DbValue::from(tid.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    // VE-03: Verify `supported_methodologies: ["*"]` and `["*", "M1"]` work consistently across
    // `count_open_tasks_matching_claim`, `count_open_ai_tasks_for_claim`, and `claim_next_task`!
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        let mid: String = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'hd18-proj'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, title, instructions, payload_json, estimated_tokens, status, work_type, created_at, updated_at) \
             VALUES ('ve03-r1-1', ?, 'hd18-proj', 'extract_data', 'R1', 'Wildcard R1', 'Read', '{}', 5000, 'queued', 'read', ?, ?)",
            &[DbValue::from(mid.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    for sup in [
        vec!["*".to_string()],
        vec!["*".to_string(), "M1".to_string()],
    ] {
        let p_wild = ClaimParams {
            token: Some(tok1.clone()),
            preferred_mission: Some("hd18-proj".into()),
            supported_methodologies: Some(sup.clone()),
            ..Default::default()
        };
        let open_m5 = desk
            .count_open_tasks_matching_claim(&p_wild, &ClaimFilterOptions::default())
            .await;
        assert!(
            open_m5 >= 1,
            "VE-03: wildcard supported_methodologies={sup:?} must count open M5 tasks"
        );
        let open_ai = desk
            .count_open_ai_tasks_for_claim(&p_wild, &ClaimFilterOptions::default())
            .await;
        assert_eq!(
            open_ai, 1,
            "VE-03: wildcard supported_methodologies={sup:?} must count open R1 AI task"
        );
        let c_wild = desk
            .claim_next_task(p_wild)
            .await
            .expect("VE-03 wildcard claim must not error")
            .expect("VE-03: wildcard supported_methodologies must claim an open M5 task");
        desk.release_task(
            c_wild["lease_id"].as_str().unwrap(),
            "interrupted",
            None,
            Some(&tok1),
        )
        .await
        .expect("release wildcard lease");
    }

    // VE-03: Pass wildcard "*" alongside lowercase methodology in ClaimFilterOptions to verify "*" is stripped cleanly!
    let claimed = desk
        .claim_next_task_with_options(
            ClaimParams {
                token: Some(tok1.clone()),
                preferred_mission: Some("hd18-proj".into()),
                ..Default::default()
            },
            ClaimFilterOptions {
                primary_methodologies: Some(HashSet::from(["*".into(), "m5".into()])),
                ..Default::default()
            },
        )
        .await
        .expect("HD-18/VE-03 claim must succeed")
        .expect("must claim task after reclaiming >100 expired leases");
    let lease_id = claimed["lease_id"].as_str().unwrap().to_string();

    // HD-06: Revoking the agent must immediately reject heartbeat, submit, and new claims (401)
    // and never resurrect `status = 'active'`.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agents SET status = 'revoked', revoked_at = ? WHERE id = ?",
            &[DbValue::from(utc_now_iso()), DbValue::from(aid1.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let hb_err = desk
        .heartbeat(&lease_id, Some(&tok1), None, None)
        .await
        .expect_err("HD-06: revoked agent heartbeat must fail");
    assert!(
        matches!(
            hb_err.status,
            axum::http::StatusCode::UNAUTHORIZED | axum::http::StatusCode::FORBIDDEN
        ),
        "HD-06 heartbeat status: {hb_err:?}"
    );
    let sub_err = desk
        .submit_task(
            &json!({
                "lease_id": lease_id,
                "outcome": "cleared",
                "entity_name": "MoF",
                "summary": "Clean",
                "metrics": {"records_scanned": 5},
                "source_url": "https://www.indiabudget.gov.in/"
            }),
            Some(&tok1),
            None,
        )
        .await
        .expect_err("HD-06: revoked agent submit must fail");
    assert!(
        matches!(
            sub_err.status,
            axum::http::StatusCode::UNAUTHORIZED | axum::http::StatusCode::FORBIDDEN
        ),
        "HD-06 submit status: {sub_err:?}"
    );
    let claim_err = desk
        .claim_next_task(ClaimParams {
            token: Some(tok1.clone()),
            preferred_mission: Some("hd18-proj".into()),
            ..Default::default()
        })
        .await
        .expect_err("HD-06: revoked agent claim must fail");
    assert!(
        matches!(
            claim_err.status,
            axum::http::StatusCode::UNAUTHORIZED | axum::http::StatusCode::FORBIDDEN
        ),
        "HD-06 claim status: {claim_err:?}"
    );
    let st = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status FROM agents WHERE id = ?",
            &[DbValue::from(aid1.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(
        st, "revoked",
        "HD-06: revoked agent must never be resurrected"
    );
}

#[tokio::test]
async fn wave3_hd07_hd19_ve08_catalog_sources_reorder_prune_chained_renames_and_paused_status() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;

    // HD-07: Write a manifest with 2 sources, sync, reorder them, sync (must not crash on UNIQUE),
    // then drop 1 source and sync (removed source must be pruned!).
    let write_custom_sources = |slug: &str,
                                status: &str,
                                task_id: &str,
                                sources: Value,
                                former_slugs: Value| {
        let m = json!({
            "slug": slug,
            "formerly": former_slugs,
            "title": format!("Project {slug}"),
            "summary": "Neutral public-record test project.",
            "posted_by": {"name": "Civic Watch", "handle": "@civic_watch", "url": "https://github.com/aiwatchdogsindia"},
            "pillar": "budget",
            "jurisdiction": "Union of India",
            "authority": "Ministry of Finance",
            "status": status,
            "priority": 1,
            "methodology_code": "M5",
            "scope": ["Verify figures"],
            "out_of_scope": ["Private data"],
            "statutory_anchors": ["GFR-2017-R62"],
            "sources": sources,
            "tasks": [sample_task(task_id, "Catalog Task 1", 5000, json!({}))]
        });
        std::fs::write(
            pdir.join(format!("{slug}.json")),
            serde_json::to_vec_pretty(&m).unwrap(),
        )
        .unwrap();
    };

    let src_a =
        json!({"name": "Portal A", "publisher": "MoF", "url": "https://www.indiabudget.gov.in/a"});
    let src_b =
        json!({"name": "Portal B", "publisher": "MoF", "url": "https://www.indiabudget.gov.in/b"});
    write_custom_sources(
        "slug-a",
        "active",
        "cat-t1",
        json!([src_a, src_b]),
        json!([]),
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync 1");

    // Reorder sources B before A -> must succeed without UNIQUE constraint violation on `public_sources.slug`!
    write_custom_sources(
        "slug-a",
        "active",
        "cat-t1",
        json!([src_b, src_a]),
        json!([]),
    );
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("HD-07: reordered sources must sync cleanly");

    // Remove Portal B -> must prune removed source!
    write_custom_sources("slug-a", "active", "cat-t1", json!([src_a]), json!([]));
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("HD-07: pruned sources must sync cleanly");
    let src_cnt = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM public_sources WHERE slug LIKE 'slug-a-src-%'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(src_cnt, 1, "HD-07: removed source must be pruned");

    // HD-19: Chained rename slug-a -> slug-b -> slug-c preserves mission id & tasks!
    let orig_mid = desk
        .db
        .read()
        .await
        .query_opt("SELECT id FROM missions WHERE slug = 'slug-a'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("id");
    std::fs::remove_file(pdir.join("slug-a.json")).unwrap();
    write_custom_sources(
        "slug-b",
        "active",
        "cat-t1",
        json!([src_a]),
        json!(["slug-a"]),
    );
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("rename a->b");

    std::fs::remove_file(pdir.join("slug-b.json")).unwrap();
    write_custom_sources(
        "slug-c",
        "active",
        "cat-t1",
        json!([src_a]),
        json!(["slug-b"]),
    );
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("rename b->c");
    let final_mid = desk
        .db
        .read()
        .await
        .query_opt("SELECT id FROM missions WHERE slug = 'slug-c'", &[])
        .await
        .unwrap()
        .expect("slug-c mission")
        .get_str("id");
    assert_eq!(
        final_mid, orig_mid,
        "HD-19: chained rename must preserve mission id"
    );

    // VE-08(1): `paused` and `needs_data` projects must remain visible (not dropped as hidden).
    write_custom_sources(
        "paused-proj",
        "paused",
        "paused-t1",
        json!([src_a]),
        json!([]),
    );
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("sync paused");
    let paused_status = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status FROM missions WHERE slug = 'paused-proj'",
            &[],
        )
        .await
        .unwrap()
        .expect("paused mission")
        .get_str("status");
    assert_eq!(
        paused_status, "paused",
        "VE-08(1): paused status must be preserved"
    );
}

#[tokio::test]
async fn wave3_hd08_hd09_hd10_hd13_io06_vw05_vw06_vw07_editorial_counters_and_reads() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "ed3-proj",
        "M5",
        vec![
            sample_task(
                "ed3-t1",
                "Demand 10",
                5000,
                json!({"financial_year": "2024-25", "demand_no": 10}),
            ),
            sample_task(
                "ed3-t2",
                "Demand 11",
                5000,
                json!({"financial_year": "2024-25", "demand_no": 11}),
            ),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    // Switch mission/tasks methodology_code to UB1 to exercise IO-06 UB1 editorial recalculation.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE missions SET methodology_code = 'UB1' WHERE slug = 'ed3-proj'",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE tasks SET methodology_code = 'UB1' WHERE mission_slug = 'ed3-proj'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let tok_a = register_test_agent(&desk, "ed3_a", "Codex", "gpt-5", "10.23.0.1").await;
    let tok_v1 = register_test_agent(
        &desk,
        "ed3_v1",
        "Claude Code",
        "claude-opus-4-6",
        "10.23.0.2",
    )
    .await;
    let tok_v2 =
        register_test_agent(&desk, "ed3_v2", "Cursor", "gemini-2.5-pro", "10.23.0.3").await;
    let _tok_v3 = register_test_agent(
        &desk,
        "ed3_v3",
        "Windsurf",
        "claude-sonnet-4-5",
        "10.23.0.4",
    )
    .await;

    let cl = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("ed3-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let sub = desk
        .submit_task(
            &json!({
                "lease_id": cl["lease_id"],
                "outcome": "finding",
                "finding": {
                    "title": "Demand 10 revised cut check",
                    "summary": "BE 1000 Cr vs RE 600 Cr.",
                    "entity_name": "Ministry of Finance",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "monetary_exposure_inr": 4_000_000_000.0,
                    "severity": "high",
                    "rule_triggered": "UB1-RE-CUT",
                    "source_url": "https://www.indiabudget.gov.in/",
                    "artifact_sha256": TEST_SHA,
                    "citations": [{"url": "https://www.indiabudget.gov.in/", "quote": "BE 1000 RE 600"}],
                    "benign_explanations": ["Mid-year re-appropriation."],
                    "anomaly_metrics": {"budget_estimate": 1000.0, "revised_estimate": 600.0, "revised_cut": 400.0, "revised_cut_pct": 40.0}
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit");
    let fid = sub["finding_id"].as_str().unwrap().to_string();

    // Verify finding with 2 peers so 2-of-2 quorum (3 AI agents total) transitions to verified & increments counters.
    for tok_v in [&tok_v1, &tok_v2] {
        let pv = desk
            .claim_next_task(ClaimParams {
                token: Some(tok_v.clone()),
                preferred_mission: Some("ed3-proj".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        desk.submit_task(
            &json!({
                "lease_id": pv["lease_id"],
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.92,
                    "artifact_sha256": TEST_SHA,
                    "notes": "Confirmed figures from budget PDF.",
                    "checks": {"bytes_digest": true, "deterministic_reproduction": true, "metric_tolerance": true, "neutrality_privacy": true},
                    "reproduced_metrics": {"budget_estimate": 1000.0, "revised_estimate": 600.0, "revised_cut": 400.0, "revised_cut_pct": 40.0}
                }
            }),
            Some(tok_v),
            None,
        )
        .await
        .expect("confirm");
    }

    // VW-07 / VW-05: Check `get_live` includes `finding_title`, `provider`, `model_id`, `confidence`,
    // and preserves SQL NULL `confidence` as JSON `null` (never coerced to 0.0).
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        let a_id: String = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'ed3_a'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, confidence, created_at) \
             VALUES ('pv-null-conf', ?, ?, 'ed3_null_conf', 'ed3_null_conf', 'unable_to_verify', NULL, ?)",
            &[DbValue::from(fid.as_str()), DbValue::from(a_id.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let live = desk.get_live().await.expect("get_live");
    let live_pvs = live["recent_verifications"].as_array().unwrap();
    let live_pv = live_pvs
        .iter()
        .find(|v| v["verifier_handle"] != "ed3_null_conf")
        .expect("live verification row");
    assert_eq!(
        live_pv["finding_title"],
        json!("Demand 10 revised cut check")
    );
    assert!(live_pv.get("provider").is_some());
    assert!(live_pv.get("model_id").is_some());
    assert_eq!(live_pv["confidence"], json!(0.92));
    let null_conf_pv = live_pvs
        .iter()
        .find(|v| v["id"] == "pv-null-conf")
        .expect("null confidence verification row");
    assert!(
        null_conf_pv["confidence"].is_null(),
        "VW-05: SQL NULL confidence must serialize as JSON null, not 0.0: {null_conf_pv}"
    );
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "DELETE FROM peer_verifications WHERE id = 'pv-null-conf'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // IO-06: Updating `revised_estimate` AND `revised_cut` MUST still recompute `revised_cut_pct`!
    desk.record_editorial_correction(
        &fid,
        EditorialCorrectionParams {
            correction_type: "correction".into(),
            new_status: "corrected".into(),
            editorial_status: "corrected".into(),
            summary: "Updated revised estimate from corrigendum.".into(),
            details: "Corrigendum updated RE to 750 Cr.".into(),
            source_evidence_url: Some("https://www.indiabudget.gov.in/corrigendum".into()),
            secondary_evidence_url: None,
            evidence_urls: None,
            reviewed_by: "editor@aiwatchdogs.in".into(),
            rti_editorial_notice: None,
            clear_quarantine: false,
            updated_title: None,
            updated_summary: None,
            updated_anomaly_metrics: Some(json!({"revised_estimate": 750.0, "revised_cut": 250.0})),
            updated_monetary_exposure_inr: None,
        },
    )
    .await
    .expect("IO-06 correct");
    let f_det = desk.get_finding_detail(&fid).await.unwrap();
    assert_eq!(
        f_det["anomaly_metrics"]["revised_cut_pct"],
        json!(25.0),
        "IO-06: revised_cut_pct must recompute even when revised_cut is supplied"
    );

    assert_eq!(
        f_det["monetary_exposure_inr"],
        json!(2_500_000_000.0),
        "the corrected 250 crore cut must replace the original 400 crore"
    );

    // HD-08 + HD-13: Quarantine -> Restore -> Re-Quarantine with the SAME reason MUST NOT be dropped
    // by idempotency, AND quarantining a verified finding MUST decrement `agents.findings_verified`
    // and `missions.verified_findings_count`!
    let mk_quarantine = || EditorialCorrectionParams {
        correction_type: "quarantine".into(),
        new_status: "quarantined".into(),
        editorial_status: "quarantined".into(),
        summary: "Same quarantine reason".into(),
        details: "Hold for review.".into(),
        source_evidence_url: None,
        secondary_evidence_url: None,
        evidence_urls: None,
        reviewed_by: "editor@aiwatchdogs.in".into(),
        rti_editorial_notice: None,
        clear_quarantine: false,
        updated_title: None,
        updated_summary: None,
        updated_anomaly_metrics: None,
        updated_monetary_exposure_inr: None,
    };
    desk.record_editorial_correction(&fid, mk_quarantine())
        .await
        .expect("quarantine 1");
    let (ag_ver1, mis_ver1) = {
        let r = desk.db.read().await;
        let a = r
            .query_opt(
                "SELECT findings_verified FROM agents WHERE handle = 'ed3_a'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("findings_verified");
        let m = r
            .query_opt(
                "SELECT verified_findings_count FROM missions WHERE slug = 'ed3-proj'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("verified_findings_count");
        (a, m)
    };
    assert_eq!(
        ag_ver1, 0,
        "HD-13: quarantine must decrement agents.findings_verified"
    );
    assert_eq!(
        mis_ver1, 0,
        "HD-13: quarantine must decrement missions.verified_findings_count"
    );

    // HD-09: Insert a placeholder `[EDITORIAL HOLD]` RTI draft, then restore -> placeholder must be DELETED!
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        tx.execute(
            "DELETE FROM rti_drafts WHERE finding_id = ?",
            &[DbValue::from(fid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, status, public_authority, cpio_designation, subject, body_text, word_count, created_at, updated_at) \
             VALUES ('rti-placeholder-1', ?, 'editorial_hold', 'MoF', 'CPIO', 'Hold', '[EDITORIAL HOLD — placeholder]', 0, ?, ?)",
            &[DbValue::from(fid.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let mk_restore = |summary: &str| EditorialCorrectionParams {
        correction_type: "restoration".into(),
        new_status: "verified".into(),
        editorial_status: "editorially_verified".into(),
        summary: summary.into(),
        details: "Verified clean.".into(),
        source_evidence_url: None,
        secondary_evidence_url: None,
        evidence_urls: None,
        reviewed_by: "editor@aiwatchdogs.in".into(),
        rti_editorial_notice: None,
        clear_quarantine: true,
        updated_title: None,
        updated_summary: None,
        updated_anomaly_metrics: None,
        updated_monetary_exposure_inr: None,
    };
    desk.record_editorial_correction(&fid, mk_restore("Verified safe"))
        .await
        .expect("clear quarantine");
    let placeholder_left = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM rti_drafts WHERE id = 'rti-placeholder-1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(
        placeholder_left, 0,
        "HD-09: placeholder editorial_hold RTI draft must be deleted on restore"
    );

    // Re-quarantine with the EXACT same reason -> HD-08 must ACTUALLY quarantine again!
    let re_q = desk
        .record_editorial_correction(&fid, mk_quarantine())
        .await
        .expect("HD-08 re-quarantine");
    assert_eq!(re_q["quarantined"], json!(true));
    assert_ne!(
        re_q.get("idempotent"),
        Some(&json!(true)),
        "HD-08: re-quarantine after restore must not falsely short-circuit as idempotent"
    );

    // HD-10: Inject PII into `entity_name` (previously unscanned column!) -> `clear_quarantine` MUST block!
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET entity_name = 'Officer Mobile 9876543210' WHERE id = ?",
            &[DbValue::from(fid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let blocked_clear = desk
        .record_editorial_correction(&fid, mk_restore("Try clearing"))
        .await
        .expect_err("HD-10: clear_quarantine must reject PII in entity_name");
    assert_eq!(
        blocked_clear.status,
        axum::http::StatusCode::CONFLICT,
        "HD-10: clear_quarantine must reject PII in entity_name: {blocked_clear:?}"
    );
    assert!(
        blocked_clear
            .message
            .to_ascii_lowercase()
            .contains("quarantine")
            || blocked_clear.message.to_ascii_lowercase().contains("pii"),
        "HD-10 message: {}",
        blocked_clear.message
    );

    // VW-06: `list_findings(status="retracted")` MUST include `retracted_false_positive` rows!
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid: String = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'ed3-proj'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let now = utc_now_iso();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, status, severity, rule_triggered, source_url, submitted_by, created_at) \
             VALUES ('vw06-rfp', ?, 'ed3-proj', 'budget', ?, 'False Positive Finding', 'Summary', 'UB1', 'MoF', 'Union of India', '2024-25', 'retracted_false_positive', 'low', 'UB1', 'https://www.indiabudget.gov.in/', 'ed3_a', ?)",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(project_task_id("ed3-t2")),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let retracted_list = desk
        .list_findings(&FindingListParams {
            status: Some("retracted".into()),
            limit: 20,
            ..Default::default()
        })
        .await
        .expect("list retracted");
    assert!(
        retracted_list["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["id"] == "vw06-rfp"),
        "VW-06: status=retracted must include retracted_false_positive"
    );
}

#[tokio::test]
async fn wave3_hd11_hc09_treasury_harmonized_totals_and_vote_ip_dedup() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "tr-proj",
        "M5",
        vec![sample_task("tr-t1", "Audit 1", 5000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    let tok = register_test_agent(&desk, "tr_a", "Codex", "gpt-5", "10.24.0.1").await;
    let cl = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("tr-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let sub = desk
        .submit_task(
            &json!({
                "lease_id": cl["lease_id"],
                "outcome": "finding",
                "finding": {
                    "title": "Treasury test finding",
                    "summary": "Neutral comparison.",
                    "entity_name": "MoF",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "monetary_exposure_inr": 10_000_000.0,
                    "severity": "medium",
                    "rule_triggered": "M5-TR",
                    "source_url": "https://www.indiabudget.gov.in/",
                    "artifact_sha256": TEST_SHA,
                    "citations": [{"url": "https://www.indiabudget.gov.in/", "quote": "10M"}],
                    "benign_explanations": ["Timing difference."],
                    "anomaly_metrics": {"variance_pct": 15.0}
                }
            }),
            Some(&tok),
            None,
        )
        .await
        .expect("finding");
    let fid = sub["finding_id"].as_str().unwrap().to_string();

    // HC-09: Same routable IP rotating client `voter_id`s MUST deduplicate to 1 vote!
    let v1 = desk
        .record_finding_vote_with_ip(&fid, "voter-alpha-0001", Some("198.51.100.42"), 1)
        .await
        .expect("vote 1");
    assert_eq!(v1["vote_score"], json!(1));
    let v2 = desk
        .record_finding_vote_with_ip(&fid, "voter-beta-9999", Some("198.51.100.42"), 1)
        .await
        .expect("vote 2 same IP");
    assert_eq!(
        v2["vote_score"],
        json!(1),
        "HC-09: same client IP rotating voter_id must deduplicate instead of stuffing votes"
    );
    let v3 = desk
        .record_finding_vote_with_ip(&fid, "voter-gamma-7777", Some("198.51.100.43"), 1)
        .await
        .expect("vote 3 different IP");
    assert_eq!(v3["vote_score"], json!(2));

    // HD-11: Dual cash+compute pledge with cash receipt must NOT overstate fulfilled compute,
    // `list_sponsors` and `get_ledger` must agree on `in_kind_compute_inr`, and unsettled outflows
    // must be excluded from `total_outflow_inr`.
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        // Dual pledge: 5000 cash + 10000 compute, ONLY cash reconciled via receipt (pledge_status='received',
        // but compute is NOT fulfilled because receipt settles cash on dual pledge unless ledger has compute receipt!).
        tx.execute(
            "INSERT INTO sponsors (id, name, tier, amount_inr, in_kind_value_inr, compute_credits_desc, pledge_status, reconciled_receipt_ref, created_at) \
             VALUES ('sp-dual', 'Dual Sponsor', 'citizen_backer', 5000.0, 10000.0, 'GPU credits', 'received', 'UTR-123', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        // Fulfilled compute-only sponsor: 2500 compute (pledge_status='received', amount_inr=0 -> fulfilled compute!)
        tx.execute(
            "INSERT INTO sponsors (id, name, tier, amount_inr, in_kind_value_inr, compute_credits_desc, pledge_status, reconciled_receipt_ref, created_at) \
             VALUES ('sp-comp', 'Compute Sponsor', 'citizen_backer', 0.0, 2500.0, 'Cloud credits', 'received', 'COMP-456', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        // Matching settled in_kind_compute inflow in treasury_ledger + one settled outflow (1000) and one cancelled/unsettled outflow (9000)
        tx.execute(
            "INSERT INTO treasury_ledger (id, entry_date, entry_type, direction, settlement_status, category, counterparty, description, amount_inr, receipt_ref, reconciled_receipt_ref, sponsor_id, created_at) \
             VALUES ('tl-in-comp', '2026-12-01', 'compute_grant', 'inflow', 'in_kind_fulfilled', 'compute', 'Compute Sponsor', 'Credits', 2500.0, 'COMP-456', 'COMP-456', 'sp-comp', ?), \
                    ('tl-out-ok', '2026-12-01', 'expense', 'outflow', 'settled', 'hosting', 'Cloud Host', 'Server', 1000.0, 'INV-1', 'INV-1', NULL, ?), \
                    ('tl-out-cancel', '2026-12-01', 'expense', 'outflow', 'cancelled', 'hosting', 'Cloud Host', 'Cancelled', 9000.0, 'INV-2', NULL, NULL, ?)",
            &[
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let sponsors = desk.list_sponsors().await.expect("list_sponsors");
    let ledger = desk.get_ledger(50, 0).await.expect("get_ledger");
    assert_eq!(
        sponsors["in_kind_compute_inr"],
        json!(2500.0),
        "HD-11: dual pledge with unsettled compute must not inflate fulfilled compute"
    );
    assert_eq!(
        ledger["summary"]["in_kind_compute_inr"], sponsors["in_kind_compute_inr"],
        "HD-11: get_ledger and list_sponsors must report harmonized fulfilled in_kind_compute_inr"
    );
    assert_eq!(
        ledger["summary"]["total_outflow_inr"],
        json!(1000.0),
        "HD-11: cancelled/unsettled outflows must be excluded from total_outflow_inr"
    );
}

#[tokio::test]
async fn wave3_wv01_to_wv22_hd16_visualizer_contracts() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;

    // Seed all 7 missions & tasks directly in DB (same pattern as m5_f059) + P5 coverage.json on disk.
    let p5_cov_dir = pdir.join("one-teacher-five-grades");
    std::fs::create_dir_all(&p5_cov_dir).unwrap();
    std::fs::write(
        p5_cov_dir.join("coverage.json"),
        serde_json::to_vec(&json!({
            "national_baseline_2025_26": {
                "total_schools": 1466682,
                "single_teacher_schools": 100843,
                "single_teacher_enrolments": 2912147,
                "single_teacher_share_pct": 6.88
            },
            "by_year": {
                "2025-26": {
                    "all_india": {
                        "total_schools": 1466682,
                        "single_teacher_schools": 100843,
                        "single_teacher_enrolments": 2912147
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        type TaskSeed<'a> = (&'a str, &'a str, Value);
        let mission_seeds: Vec<(&str, &str, Vec<TaskSeed<'_>>)> = vec![
            (
                "only-one-bid",
                "P7",
                vec![
                    (
                        "p7-t1",
                        "Tender 1",
                        json!({
                            "retrieval_url": "https://eprocure.gov.in/t1",
                            "secondary_url": "https://eprocure.gov.in/shard-1",
                            "expected_sha256": TEST_SHA,
                            "fiscal_year": "FY2020-21",
                            "context": {"only_one_bid": {"year": "2020", "fiscal_year": "FY2020-21", "audit_mode": "both", "portal": "CPPP", "jurisdiction": "Assam", "jurisdiction_level": "state", "authority": "Assam PWD", "authority_key": "assam-pwd", "is_anchor_case": true}}
                        }),
                    ),
                    (
                        "p7-t2",
                        "Tender 2",
                        json!({
                            "retrieval_url": "https://eprocure.gov.in/t2",
                            "expected_sha256": TEST_SHA,
                            "fiscal_year": "FY2020-21",
                            "context": {"only_one_bid": {"year": "2020", "fiscal_year": "FY2020-21", "audit_mode": "repeat_winner", "portal": "CPPP", "jurisdiction": "Assam", "jurisdiction_level": "state", "authority": "Assam PWD", "authority_key": "assam-pwd"}}
                        }),
                    ),
                ],
            ),
            (
                "parliaments-to-do-list",
                "P6",
                vec![
                    (
                        "p6-t1",
                        "Assurance 1",
                        json!({"context": {"parliaments_to_do_list": {"house": "Lok Sabha", "ministry": "Ministry Alpha", "ministry_key": "alpha", "recorded_status": "partially_implemented"}}}),
                    ),
                    (
                        "p6-t2",
                        "Assurance 2",
                        json!({"context": {"parliaments_to_do_list": {"house": "Lok Sabha", "ministry": "Ministry Beta", "ministry_key": "beta", "recorded_status": "not_fulfilled"}}}),
                    ),
                    (
                        "p6-t3",
                        "Assurance 3",
                        json!({"context": {"parliaments_to_do_list": {"house": "Lok Sabha", "ministry": "Ministry Alpha", "ministry_key": "alpha", "recorded_status": "partly_fulfilled"}}}),
                    ),
                ],
            ),
            (
                "sovereign-lies",
                "P8",
                vec![(
                    "p8-t1",
                    "SGB Tranche",
                    json!({
                        "retrieval_url": "https://rbi.org.in/sgb",
                        "secondary_url": "https://finmin.nic.in/walkback",
                        "expected_sha256": TEST_SHA,
                        "context": {"sovereign_lies": {"scheme_name": "Sovereign Gold Bond", "scheme_slug": "sgb", "jurisdiction": "Union of India", "jurisdiction_level": "union", "scheme_category": "savings_tax", "walkback_mechanism": "retroactive_tax_change", "retroactive_impact": "retroactive_closed_cohort", "promise_summary": "Capital gains exempt on redemption.", "walkback_summary": "Secondary buyers taxed from FY27.", "is_sgb_anchor": true}}
                    }),
                )],
            ),
            (
                "auditing-government-exams",
                "P9",
                vec![
                    (
                        "p9-t1",
                        "Exam 1",
                        json!({"context": {"auditing_government_exams": {"exam_name": "NEET UG", "authority": "National Testing Agency (NTA)", "authority_key": "nta-india", "jurisdiction": "Union of India", "jurisdiction_level": "union", "disruption_type": "flawless_conduct", "scheduled_date": "2024-05-05"}}}),
                    ),
                    (
                        "p9-t2",
                        "Exam 2",
                        json!({"context": {"auditing_government_exams": {"exam_name": "UGC NET", "authority": "National Testing Agency (NTA)", "authority_key": "national-testing-agency", "jurisdiction": "Union of India", "jurisdiction_level": "union", "disruption_type": "cancelled_after_conduct", "scheduled_date": "2024-06-18"}}}),
                    ),
                    (
                        "p9-t3",
                        "Exam 3",
                        json!({"context": {"auditing_government_exams": {"exam_name": "HCS", "authority": "Haryana PSC", "authority_key": "hpsc", "jurisdiction": "Haryana", "jurisdiction_level": "state", "disruption_type": "postponed"}}}),
                    ),
                ],
            ),
            (
                "innocent-but-locked-up",
                "P10",
                vec![
                    (
                        "p10-t1",
                        "Case 1",
                        json!({"context": {"innocent_but_locked_up": {"case_title": "Case A", "portal_category": "court_portal", "court_tier": "high_court", "state_ut": "Karnataka", "jurisdiction": "Karnataka", "year": 2024, "overrun_mechanism": "post_acquittal_contempt_overrun", "overrun_days": 79, "compensation_inr": 500_000.0, "stage_1_acquittal_verified": true, "stage_2_continued_detention_verified": true, "stage_3_contempt_verified": true, "stage_4_release_verified": true, "acquittal_court": "High Court of Karnataka", "prison_name": "Parappana Agrahara"}}}),
                    ),
                    (
                        "p10-t2",
                        "Case 2",
                        json!({"context": {"innocent_but_locked_up": {"case_title": "Case B", "portal_category": "court_portal", "court_tier": "high_court", "state_ut": "Karnataka", "jurisdiction": "Karnataka", "year": 2024, "overrun_mechanism": "timely_release_or_compliant", "overrun_days": 98, "compensation_inr": 9_500_000.0, "acquittal_court": "High Court of Karnataka"}}}),
                    ),
                ],
            ),
            ("gov-websites", "W1", vec![("w1-t1", "Batch 1", json!({}))]),
            (
                "one-teacher-five-grades",
                "P5",
                vec![(
                    "p5-t1",
                    "State Check",
                    json!({"context": {"one_teacher_five_grades": {"academic_year": "2025-26", "state_name": "Andhra Pradesh", "state_key": "andhra-pradesh"}}}),
                )],
            ),
        ];

        for (slug, method, tasks) in &mission_seeds {
            let mid = format!("mid-{slug}");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, priority, total_tasks, created_at) \
                 VALUES (?, ?, ?, 'Desc', 'governance', ?, 'Union of India', 'Authority', 'active', 1, ?, ?)",
                &[
                    DbValue::from(mid.as_str()),
                    DbValue::from(*slug),
                    DbValue::from(format!("Project {slug}")),
                    DbValue::from(*method),
                    DbValue::Int(tasks.len() as i64),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
            .unwrap();
            for (raw_tid, title, payload) in tasks {
                let tid = project_task_id(raw_tid);
                tx.execute(
                    "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, title, instructions, payload_json, estimated_tokens, status, work_type, created_at, updated_at) \
                     VALUES (?, ?, ?, 'audit', ?, ?, 'Work', ?, 5000, 'queued', 'audit', ?, ?)",
                    &[
                        DbValue::from(tid.as_str()),
                        DbValue::from(mid.as_str()),
                        DbValue::from(*slug),
                        DbValue::from(*method),
                        DbValue::from(*title),
                        DbValue::from(payload.to_string()),
                        DbValue::from(now.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await
                .unwrap();
            }
        }
        // Seed live findings for P7, P8, P10!
        let p7_mid = "mid-only-one-bid";
        let p8_mid = "mid-sovereign-lies";
        let p10_mid = "mid-innocent-but-locked-up";
        let t1_id = project_task_id("p7-t1");
        let t2_id = project_task_id("p7-t2");
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, status, severity, rule_triggered, source_url, submitted_by, monetary_exposure_inr, anomaly_metrics_json, created_at) VALUES \
             ('p7-f1', ?, 'only-one-bid', 'governance', ?, 'Lead 1', 'Sum 1', 'P7', 'Assam PWD', 'Assam', 'FY2020-21', 'official_response_logged', 'high', 'P7', 'https://eprocure.gov.in/t1', 'bot', 20000000.0, ?, ?), \
             ('p7-f2', ?, 'only-one-bid', 'governance', ?, 'Lead 2', 'Sum 2', 'P7', 'Assam PWD', 'Assam', 'FY2020-21', 'verified', 'medium', 'P7', 'https://eprocure.gov.in/t2', 'bot', 10000000.0, ?, ?), \
             ('p7-f3-ed', ?, 'only-one-bid', 'governance', ?, 'Editorial Hold', 'Sum 3', 'P7', 'Assam PWD', 'Assam', 'FY2020-21', 'editorial_review', 'low', 'P7', 'https://eprocure.gov.in/t3', 'bot', 5000000.0, '{}', ?)",
            &[
                DbValue::from(p7_mid),
                DbValue::from(t1_id.as_str()),
                DbValue::from(json!({"fiscal_year": "FY2020-21", "audit_mode": "both", "authority": "Assam PWD", "authority_key": "assam-pwd", "jurisdiction": "Assam", "winner_name": "Acme Infra", "normalized_winner_key": "acme-infra", "winner_total_wins": 4, "winner_single_bid_wins": 3, "single_bid_mechanism": "short_window", "bid_window_days": 4, "winner_share_by_count_pct": 60.0, "consecutive_win_streak": 3, "winner_cohort_total_inr": 50000000.0, "related_tender_ids": ["T-001"], "is_anchor_case": true}).to_string()),
                DbValue::from(now.as_str()),
                DbValue::from(p7_mid),
                DbValue::from(t2_id.as_str()),
                DbValue::from(json!({"fiscal_year": "FY2020-21", "audit_mode": "repeat_winner", "authority": "Assam PWD", "authority_key": "assam-pwd", "jurisdiction": "Assam", "winner_name": "Acme Infra", "normalized_winner_key": "acme-infra", "winner_total_wins": 5, "winner_single_bid_wins": 4, "related_tender_ids": ["T-002"]}).to_string()),
                DbValue::from(now.as_str()),
                DbValue::from(p7_mid),
                DbValue::from(t2_id.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        let p8_t1 = project_task_id("p8-t1");
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, status, severity, rule_triggered, source_url, submitted_by, monetary_exposure_inr, anomaly_metrics_json, created_at) VALUES \
             ('p8-f1', ?, 'sovereign-lies', 'governance', ?, 'SGB Lead', 'Sum', 'P8', 'MoF', 'Union of India', '2026-27', 'verified', 'high', 'P8', 'https://rbi.org.in/sgb', 'bot', 10000000.0, ?, ?)",
            &[
                DbValue::from(p8_mid),
                DbValue::from(p8_t1.as_str()),
                DbValue::from(json!({"scheme_name": "Sovereign Gold Bond", "scheme_slug": "sgb", "jurisdiction": "Union of India", "jurisdiction_level": "union", "scheme_category": "savings_tax", "walkback_mechanism": "retroactive_tax_change", "promise_summary": "Tax-free on redemption", "walkback_summary": "Taxed for secondary buyers", "is_sgb_anchor": true}).to_string()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        let p10_t1 = project_task_id("p10-t1");
        let p10_t2 = project_task_id("p10-t2");
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, status, severity, rule_triggered, source_url, submitted_by, monetary_exposure_inr, anomaly_metrics_json, created_at) VALUES \
             ('p10-f1', ?, 'innocent-but-locked-up', 'governance', ?, 'Case A Lead', 'Sum', 'P10', 'Prison Dept', 'Karnataka', '2024', 'verified', 'high', 'P10', 'https://hc.kar.nic.in/1', 'bot', 500000.0, ?, ?), \
             ('p10-c1', ?, 'innocent-but-locked-up', 'governance', ?, 'Case B Cleared', 'Compliant', 'P10', 'Prison Dept', 'Karnataka', '2024', 'cleared', 'low', 'P10', 'https://hc.kar.nic.in/2', 'bot', 0.0, '{}', ?)",
            &[
                DbValue::from(p10_mid),
                DbValue::from(p10_t1.as_str()),
                DbValue::from(json!({"compensation_inr": 500000.0, "judicial_direction_summary": "Release ordered forthwith", "contempt_case_number": "CCC 10/2024", "stage_1_acquittal_verified": true, "stage_2_continued_detention_verified": true, "stage_3_contempt_verified": true, "stage_4_release_verified": true}).to_string()),
                DbValue::from(now.as_str()),
                DbValue::from(p10_mid),
                DbValue::from(p10_t2.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Assert P7 contracts (WV-01, WV-02, WV-03, WV-10, WV-11, WV-14, WV-22)
    let p7_det = desk
        .get_mission_detail("only-one-bid", None, 0, None, 0)
        .await
        .unwrap();
    assert_eq!(
        p7_det["visual_summary"]["status_counts"]["waiting"],
        json!(0),
        "WV-03: waiting must not double-count pv_open"
    );
    let p7 = &p7_det["visual_summary"]["only_one_bid"];
    assert_eq!(
        p7["documents_url"],
        json!("/api/missions/only-one-bid/documents.csv")
    );
    assert_eq!(
        p7["coverage_url"],
        json!("/api/missions/only-one-bid/coverage.json")
    );
    assert_eq!(p7["leads"], json!(2), "WV-22: editorial_review excluded");
    assert_eq!(
        p7["verified"],
        json!(2),
        "WV-22: official_response_logged counted as verified"
    );
    let yr2020 = p7["years"]
        .as_array()
        .unwrap()
        .iter()
        .find(|y| y["year"] == "2020")
        .unwrap();
    assert_eq!(
        yr2020["leads"],
        json!(2),
        "WV-02: FY2020-21 must map into 2020"
    );
    assert_eq!(yr2020["fiscal_year"], json!("FY2020-21"));
    let rw = &p7["top_repeat_winners"][0];
    assert_eq!(
        rw["leads"],
        json!(2),
        "WV-14: repeat_winners must aggregate multiple findings"
    );
    assert_eq!(rw["winner_total_wins"], json!(5));
    assert_eq!(rw["related_tender_ids"].as_array().unwrap().len(), 2);
    assert_eq!(
        p7["anchor_case"]["secondary_url"],
        json!("https://eprocure.gov.in/shard-1"),
        "WV-11: anchor preserves secondary_url"
    );
    assert_eq!(
        p7["anchor_case"]["source_sha256"],
        json!(TEST_SHA),
        "WV-11: anchor preserves sha256"
    );
    assert_eq!(
        p7["top_leads"][0]["single_bid_mechanism"],
        json!("short_window"),
        "WV-10"
    );
    assert_eq!(p7["top_leads"][0]["bid_window_days"], json!(4), "WV-10");

    // Assert P6 contracts (WV-18)
    let p6_det = desk
        .get_mission_detail("parliaments-to-do-list", None, 0, None, 0)
        .await
        .unwrap();
    let p6 = &p6_det["visual_summary"]["parliaments_to_do_list"];
    assert_eq!(
        p6["ministries"][0]["ministry"],
        json!("Ministry Beta"),
        "WV-18: sorted by pending_count DESC"
    );
    assert_eq!(
        p6["ministries"][0]["pending_count"],
        json!(1),
        "WV-18: not_fulfilled -> pending"
    );
    assert_eq!(
        p6["ministries"][1]["partly_implemented_count"],
        json!(2),
        "WV-18: partially_implemented & partly_fulfilled -> partly"
    );

    // Assert P8 contracts (WV-08, WV-10, WV-11)
    let p8_sum = desk
        .get_project_summary("sovereign-lies", "sovereign_lies")
        .await
        .unwrap();
    assert_eq!(
        p8_sum["sovereign_lies"]["top_leads"][0]["promise_summary"],
        json!("Tax-free on redemption"),
        "WV-08 & WV-10: get_project_summary returns inner domain summary with promise_summary"
    );
    assert_eq!(
        p8_sum["sovereign_lies"]["sgb_anchor_case"]["secondary_url"],
        json!("https://finmin.nic.in/walkback"),
        "WV-11: P8 anchor preserves secondary_url"
    );

    // Assert P9 contracts (WV-12, WV-17, HD-16)
    let p9_det = desk
        .get_mission_detail("auditing-government-exams", None, 0, None, 0)
        .await
        .unwrap();
    let p9 = &p9_det["visual_summary"]["auditing_government_exams"];
    assert_eq!(
        p9["unique_authorities_covered"],
        json!(2),
        "WV-17: duplicate NTA keys merged"
    );
    assert_ne!(
        p9["audit_window"]["label"],
        json!("Audit Window"),
        "WV-17: real window label"
    );
    assert_eq!(
        p9["leads_source"],
        json!("corpus_fallback"),
        "WV-17: corpus_fallback at 0 live leads"
    );
    assert_eq!(
        p9["by_year"].as_array().unwrap().len(),
        1,
        "HD-16: task missing exam_year must not fabricate 2024"
    );
    let p9_search = desk
        .list_mission_tasks(
            "auditing-government-exams",
            "",
            "National Testing Agency",
            "",
            0,
            20,
        )
        .await
        .unwrap();
    assert_eq!(
        p9_search["total"],
        json!(2),
        "WV-12: task search matches payload authority"
    );

    // Assert P10 contracts (WV-10, WV-15, WV-16)
    let p10_det = desk
        .get_mission_detail("innocent-but-locked-up", None, 0, None, 0)
        .await
        .unwrap();
    let p10 = &p10_det["visual_summary"]["innocent_but_locked_up"];
    assert_eq!(
        p10["median_overrun_days"],
        json!(88.5),
        "WV-16: true even-length median (79+98)/2 = 88.5"
    );
    assert_eq!(
        p10["flagged_compensation_inr_cr"],
        json!(0.05),
        "WV-16: flagged compensation excludes unflagged tasks"
    );
    assert_eq!(
        p10["by_chain_status"]["full_4_stage_chain"],
        json!(1),
        "WV-15"
    );
    assert_eq!(
        p10["by_chain_status"]["compliant_control"],
        json!(1),
        "WV-15"
    );
    assert_eq!(
        p10["states"][0]["cleared"],
        json!(1),
        "WV-15: per-bucket cleared incremented"
    );
    assert_eq!(
        p10["top_leads"][0]["judicial_direction_summary"],
        json!("Release ordered forthwith"),
        "WV-10"
    );
    assert_eq!(
        p10["top_leads"][0]["stage_3_contempt_verified"],
        json!(true),
        "WV-10"
    );

    // WV-11: Verify cross-task `merge_anchor_case` never leaks T1's URLs/SHA onto a different T2 finding.
    // P6 has T1 seeded with `is_anchor_case` (no finding) and a finding on T2 with `is_anchor_case`!
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        let p6_mid = "mid-parliaments-to-do-list";
        let p6_t1 = project_task_id("p6-t1");
        let p6_t2 = project_task_id("p6-t2");
        tx.execute(
            "UPDATE tasks SET payload_json = ? WHERE id = ?",
            &[
                DbValue::from(
                    json!({
                        "retrieval_url": "https://sansad.in/t1-only",
                        "secondary_url": "https://sansad.in/t1-secondary-leak-check",
                        "source_landing_page": "https://sansad.in/t1-portal",
                        "expected_sha256": TEST_SHA,
                        "context": {"parliaments_to_do_list": {"house": "Lok Sabha", "ministry": "Ministry Alpha", "ministry_key": "alpha", "recorded_status": "partially_implemented", "is_anchor_case": true}}
                    })
                    .to_string(),
                ),
                DbValue::from(p6_t1.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE tasks SET payload_json = ? WHERE id = ?",
            &[
                DbValue::from(
                    json!({
                        "retrieval_url": "https://sansad.in/t2-own",
                        "expected_sha256": TEST_SHA2,
                        "context": {"parliaments_to_do_list": {"house": "Lok Sabha", "ministry": "Ministry Beta", "ministry_key": "beta", "recorded_status": "not_fulfilled"}}
                    })
                    .to_string(),
                ),
                DbValue::from(p6_t2.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, status, severity, rule_triggered, source_url, submitted_by, anomaly_metrics_json, created_at) \
             VALUES ('p6-t2-anchor-f', ?, 'parliaments-to-do-list', 'governance', ?, 'T2 Anchor Finding', 'Sum', 'P6', 'Ministry Beta', 'Union of India', '2024-25', 'verified', 'high', 'P6', 'https://sansad.in/t2-own', 'bot', ?, ?)",
            &[
                DbValue::from(p6_mid),
                DbValue::from(p6_t2.as_str()),
                DbValue::from(json!({"house": "Lok Sabha", "ministry": "Ministry Beta", "ministry_key": "beta", "is_anchor_case": true}).to_string()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let p6_cross = desk
        .get_mission_detail("parliaments-to-do-list", None, 0, None, 0)
        .await
        .unwrap();
    let p6_anc = &p6_cross["visual_summary"]["parliaments_to_do_list"]["anchor_case"];
    assert_eq!(p6_anc["finding_id"], json!("p6-t2-anchor-f"));
    assert_eq!(p6_anc["source_url"], json!("https://sansad.in/t2-own"));
    assert_eq!(p6_anc["source_sha256"], json!(TEST_SHA2));
    assert!(
        p6_anc["secondary_url"].is_null(),
        "WV-11: T1 secondary_url must not cross-contaminate T2 anchor: {p6_anc}"
    );
    assert!(
        p6_anc["portal_url"].is_null(),
        "WV-11: T1 portal_url must not cross-contaminate T2 anchor: {p6_anc}"
    );

    // Assert P5 (WV-05) & W1 0-batch (WV-06)
    let p5_det = desk
        .get_mission_detail("one-teacher-five-grades", None, 0, None, 0)
        .await
        .unwrap();
    let p5 = &p5_det["visual_summary"]["one_teacher_five_grades"];
    assert_eq!(
        p5["national_baseline"]["single_teacher_schools"],
        json!(100843),
        "WV-05: official baseline from coverage.json"
    );
    assert_eq!(
        p5["national_baseline"]["is_flagged_subset"],
        json!(false),
        "WV-05"
    );
    let w1_det = desk
        .get_mission_detail("gov-websites", None, 0, None, 0)
        .await
        .unwrap();
    assert_eq!(
        w1_det["visual_summary"]["has_summary_data"],
        json!(true),
        "WV-06: 0-batch W1 emits stub"
    );
    assert_eq!(
        w1_det["visual_summary"]["website_audit"]["matrix_endpoint"],
        json!("/api/missions/gov-websites/matrix")
    );
    assert!(
        w1_det["visual_summary"]["website_audit"]["checkpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|cp| cp["framework"].as_str().is_some_and(|s| s.contains("GIGW"))),
        "WV-06: W1 checkpoints enriched with GIGW framework metadata"
    );
}

#[tokio::test]
async fn issue192_github_gist_token_recovery_invariants() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_test_desk(&tmp).await;

    let tok_ver = register_test_agent(&desk, "gh_rec_user", "Codex", "gpt-5", "10.30.0.1").await;
    let _tok_unver =
        register_test_agent(&desk, "unver_rec_user", "Codex", "gpt-5", "10.30.0.2").await;
    let _tok_rev = register_test_agent(&desk, "rev_rec_user", "Codex", "gpt-5", "10.30.0.3").await;

    // Mark gh_rec_user as GitHub-verified with immutable numeric user ID 99001122, and rev_rec_user as revoked.
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = '99001122', github_verified_at = ? WHERE handle = 'gh_rec_user'",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = '99001199', status = 'revoked', revoked_at = ? WHERE handle = 'rev_rec_user'",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1. Unknown handle -> 404; unverified handle -> 403; revoked handle -> 403.
    assert_eq!(
        desk.create_token_recovery_challenge("no_such_user")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::NOT_FOUND
    );
    assert_eq!(
        desk.create_token_recovery_challenge("unver_rec_user")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::FORBIDDEN
    );
    assert_eq!(
        desk.create_token_recovery_challenge("rev_rec_user")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::FORBIDDEN
    );

    // 2. Two `/challenge` calls while unexpired share the DB `server_nonce` (no clobbering DoS!)
    //    while issuing distinct private `recovery_secret` + bound `challenge_token` pairs.
    let ch1 = desk
        .create_token_recovery_challenge("gh_rec_user")
        .await
        .expect("challenge 1");
    assert_eq!(ch1["ok"], json!(true));
    assert_eq!(ch1["method"], json!("github_gist_recovery"));
    let pub_ch1 = ch1["challenge_token"].as_str().unwrap().to_string();
    let sec1 = ch1["recovery_secret"].as_str().unwrap().to_string();
    assert!(pub_ch1.starts_with("aiwatchdogs-recover-gh_rec_user-"));
    assert!(sec1.starts_with("awd_rec_") && sec1.len() >= 32);

    let db_nonce_1 = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT challenge_token FROM github_verification_challenges WHERE handle = 'gh_rec_user'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("challenge_token");
    assert!(
        pub_ch1.contains(&db_nonce_1),
        "public challenge must embed server_nonce"
    );

    let ch2 = desk
        .create_token_recovery_challenge("gh_rec_user")
        .await
        .expect("challenge 2 (simulated attacker/second caller)");
    let pub_ch2 = ch2["challenge_token"].as_str().unwrap().to_string();
    let sec2 = ch2["recovery_secret"].as_str().unwrap().to_string();
    let db_nonce_2 = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT challenge_token FROM github_verification_challenges WHERE handle = 'gh_rec_user'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("challenge_token");
    assert_eq!(
        db_nonce_2, db_nonce_1,
        "unexpired server_nonce in DB must be reused without clobbering victim"
    );
    assert_ne!(sec2, sec1, "each call must mint a distinct recovery_secret");
    assert_ne!(
        pub_ch2, pub_ch1,
        "distinct recovery_secrets must produce distinct bound challenge_tokens"
    );

    // 3. Invalid gist_url formats (HTTP, SSRF host, non-hex ID, extra path segments) and bad/empty
    //    recovery_secret values rejected 422 BEFORE any outbound GitHub fetch.
    for bad_url in [
        "http://gist.github.com/gh_rec_user/abcdef1234567890",
        "https://evil.example.com/gh_rec_user/abcdef1234567890",
        "https://127.0.0.1/abcdef1234567890",
        "https://gist.github.com/gh_rec_user/not-hex!",
        "https://gist.github.com/gh_rec_user/abcdef1234567890/raw/0123456789abcdef",
    ] {
        let err = desk
            .confirm_token_recovery_via_gist("gh_rec_user", bad_url, &sec1)
            .await
            .expect_err("bad gist_url must be rejected");
        assert_eq!(err.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    }
    for bad_sec in ["", "short", "not_awd_rec_prefix_0123456789abcdef0123456789"] {
        let err = desk
            .confirm_token_recovery_via_gist(
                "gh_rec_user",
                "https://gist.github.com/gh_rec_user/abcdef1234567890",
                bad_sec,
            )
            .await
            .expect_err("bad recovery_secret must fail fast 422 before outbound fetch");
        assert_eq!(err.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    }

    // 4. Deterministic Gist verification guards: private gist, wrong owner.id, wrong nonce,
    //    accidentally leaked recovery_secret in Gist -> 422 (and NONE of these burn the challenge).
    let err_priv = desk
        .confirm_token_recovery_with_gist_doc(
            "gh_rec_user",
            &json!({
                "public": false,
                "owner": {"id": 99001122, "login": "gh_rec_user"},
                "files": {"proof.txt": {"content": pub_ch1}}
            }),
            &sec1,
        )
        .await
        .expect_err("private gist must fail");
    assert_eq!(
        err_priv.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    let err_owner = desk
        .confirm_token_recovery_with_gist_doc(
            "gh_rec_user",
            &json!({
                "public": true,
                "owner": {"id": 11111111, "login": "gh_rec_user"},
                "files": {"proof.txt": {"content": pub_ch1}}
            }),
            &sec1,
        )
        .await
        .expect_err("wrong numeric owner.id must fail even if login matches");
    assert_eq!(
        err_owner.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    let err_nonce = desk
        .confirm_token_recovery_with_gist_doc(
            "gh_rec_user",
            &json!({
                "public": true,
                "owner": {"id": 99001122, "login": "gh_rec_user"},
                "files": {"proof.txt": {"content": "wrong-nonce-value"}}
            }),
            &sec1,
        )
        .await
        .expect_err("wrong nonce must fail");
    assert_eq!(
        err_nonce.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    let err_leaked = desk
        .confirm_token_recovery_with_gist_doc(
            "gh_rec_user",
            &json!({
                "public": true,
                "owner": {"id": 99001122, "login": "gh_rec_user"},
                "files": {"proof.txt": {"content": format!("{pub_ch1} {sec1}")}}
            }),
            &sec1,
        )
        .await
        .expect_err("leaked recovery_secret in public gist must be rejected");
    assert_eq!(
        err_leaked.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    // 5. Expired challenge -> 400; requesting again generates a fresh server_nonce + challenge.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE github_verification_challenges SET expires_at = '2020-01-01T00:00:00Z' WHERE handle = 'gh_rec_user'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let err_exp = desk
        .confirm_token_recovery_with_gist_doc(
            "gh_rec_user",
            &json!({
                "public": true,
                "owner": {"id": 99001122, "login": "gh_rec_user"},
                "files": {"proof.txt": {"content": pub_ch1}}
            }),
            &sec1,
        )
        .await
        .expect_err("expired challenge must fail");
    assert_eq!(err_exp.status, axum::http::StatusCode::BAD_REQUEST);

    let ch3 = desk
        .create_token_recovery_challenge("gh_rec_user")
        .await
        .expect("fresh challenge after expiry");
    let pub_ch3 = ch3["challenge_token"].as_str().unwrap().to_string();
    let sec3 = ch3["recovery_secret"].as_str().unwrap().to_string();
    assert_ne!(pub_ch3, pub_ch1);
    let attacker_ch = desk
        .create_token_recovery_challenge("gh_rec_user")
        .await
        .expect("attacker calls challenge after victim");
    let attacker_sec = attacker_ch["recovery_secret"].as_str().unwrap().to_string();

    // 6. Anti-front-running invariant: victim publishes public Gist with `pub_ch3`.
    //    Attacker spots it and calls confirm FIRST with attacker's `recovery_secret` (or missing secret)
    //    -> MUST fail 422 AND MUST NOT burn the challenge!
    let valid_gist = json!({
        "public": true,
        "owner": {"id": 99001122, "login": "gh_rec_user"},
        "files": {"recovery.txt": {"content": format!("Proof: {pub_ch3}")}}
    });
    let front_run_err = desk
        .confirm_token_recovery_with_gist_doc("gh_rec_user", &valid_gist, &attacker_sec)
        .await
        .expect_err("front-running attacker with own recovery_secret must fail 422");
    assert_eq!(
        front_run_err.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );
    let empty_sec_err = desk
        .confirm_token_recovery_with_gist_doc("gh_rec_user", &valid_gist, "")
        .await
        .expect_err("front-running attacker with empty secret must fail 422");
    assert_eq!(
        empty_sec_err.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    // 7. Happy path: victim confirms with victim's own `sec3` -> succeeds, reissues awd_ token,
    //    invalidates old token, and atomically consumes single-use challenge!
    let rec = desk
        .confirm_token_recovery_with_gist_doc("gh_rec_user", &valid_gist, &sec3)
        .await
        .expect("victim recovery succeeds even after attacker front-run attempts");
    assert_eq!(rec["ok"], json!(true));
    assert_eq!(rec["token_reissued"], json!(true));
    let new_tok = rec["api_token"].as_str().unwrap().to_string();
    assert!(new_tok.starts_with("awd_"));
    assert_ne!(new_tok, tok_ver);

    // Old token must now fail 401; new token must authenticate!
    assert_eq!(
        desk.authenticate_agent(Some(&tok_ver), true)
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::UNAUTHORIZED
    );
    let authed = desk
        .authenticate_agent(Some(&new_tok), true)
        .await
        .expect("new recovered token authenticates")
        .expect("agent row");
    assert_eq!(authed.get_str("handle"), "gh_rec_user");

    // 8. Replay attack with the exact same gist + secret MUST fail (challenge already deleted)!
    let replay_err = desk
        .confirm_token_recovery_with_gist_doc("gh_rec_user", &valid_gist, &sec3)
        .await
        .expect_err("replay must be blocked");
    assert_eq!(replay_err.status, axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn issue192_admin_reset_and_reconnect_401_vs_409() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_test_desk(&tmp).await;

    let tok_ver = register_test_agent(&desk, "rst_agent_ver", "Codex", "gpt-5", "10.31.0.1").await;
    let tok_unver = register_test_agent(
        &desk,
        "rst_agent_unver",
        "Cursor",
        "gemini-2.5-pro",
        "10.31.0.2",
    )
    .await;
    let _tok_rev = register_test_agent(&desk, "rst_revoked", "Codex", "gpt-5", "10.31.0.3").await;
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = '77788899' WHERE handle = 'rst_agent_ver'",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE agents SET status = 'revoked', revoked_at = ? WHERE handle = 'rst_revoked'",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1. Wrong supplied token on reconnect -> 401 (pointing GitHub-verified handle to recovery);
    //    missing token on reconnect -> 409; valid token -> 200 reconnected!
    let wrong_tok_ver = desk
        .register_agent(
            &json!({"handle": "rst_agent_ver", "coding_agent": "Codex", "coding_agent_model": "gpt-5"}),
            "https://aiwatchdogs.in",
            Some("awd_wrong_token_value_123456"),
            None,
            "10.31.0.1",
        )
        .await
        .expect_err("wrong reconnect token must return 401");
    assert_eq!(wrong_tok_ver.status, axum::http::StatusCode::UNAUTHORIZED);
    assert!(
        wrong_tok_ver
            .message
            .contains("/api/agents/recover/challenge"),
        "GitHub-verified wrong-token 401 should point to recovery endpoint: {}",
        wrong_tok_ver.message
    );
    assert!(
        wrong_tok_ver.message.contains("CSC_TOKEN"),
        "wrong-token 401 should mention CSC_TOKEN: {}",
        wrong_tok_ver.message
    );

    let wrong_tok_unver = desk
        .register_agent(
            &json!({"handle": "rst_agent_unver", "coding_agent": "Cursor", "coding_agent_model": "gemini-2.5-pro"}),
            "https://aiwatchdogs.in",
            Some("awd_wrong_token_value_123456"),
            None,
            "10.31.0.2",
        )
        .await
        .expect_err("wrong reconnect token for unverified handle must return 401");
    assert_eq!(wrong_tok_unver.status, axum::http::StatusCode::UNAUTHORIZED);
    assert!(
        wrong_tok_unver.message.contains("CSC_TOKEN"),
        "unverified wrong-token 401 should mention CSC_TOKEN: {}",
        wrong_tok_unver.message
    );
    assert!(
        !wrong_tok_unver
            .message
            .contains("/api/agents/recover/challenge"),
        "unverified wrong-token 401 should not point to GitHub recovery: {}",
        wrong_tok_unver.message
    );

    let missing_tok_err = desk
        .register_agent(
            &json!({"handle": "rst_agent_ver", "coding_agent": "Codex", "coding_agent_model": "gpt-5"}),
            "https://aiwatchdogs.in",
            None,
            None,
            "10.31.0.1",
        )
        .await
        .expect_err("missing reconnect token must return 409");
    assert_eq!(missing_tok_err.status, axum::http::StatusCode::CONFLICT);

    let reconn_ok = desk
        .register_agent(
            &json!({"handle": "rst_agent_unver", "coding_agent": "Cursor", "coding_agent_model": "gemini-2.5-pro"}),
            "https://aiwatchdogs.in",
            Some(&tok_unver),
            None,
            "10.31.0.2",
        )
        .await
        .expect("valid token reconnect succeeds");
    assert_eq!(reconn_ok["status"], json!("reconnected"));

    // 2. `admin_reset_agent_token`: 422 bad handle, 404 unknown, 403 revoked, 200 active
    //    (invalidates old token, clears pending recovery challenge, issues working awd_ token).
    assert_eq!(
        desk.admin_reset_agent_token("bad handle!")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        desk.admin_reset_agent_token("ghost_user")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::NOT_FOUND
    );
    assert_eq!(
        desk.admin_reset_agent_token("rst_revoked")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::FORBIDDEN
    );

    // Seed a pending recovery challenge so we verify admin reset clears it too.
    desk.create_token_recovery_challenge("rst_agent_ver")
        .await
        .expect("challenge created before reset");

    let reset = desk
        .admin_reset_agent_token("rst_agent_ver")
        .await
        .expect("admin reset succeeds");
    assert_eq!(reset["ok"], json!(true));
    assert_eq!(reset["token_reissued"], json!(true));
    let reset_tok = reset["api_token"].as_str().unwrap().to_string();
    assert!(reset_tok.starts_with("awd_"));
    assert_ne!(reset_tok, tok_ver);
    assert_eq!(
        desk.authenticate_agent(Some(&tok_ver), true)
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::UNAUTHORIZED
    );
    assert!(desk
        .authenticate_agent(Some(&reset_tok), true)
        .await
        .is_ok());

    // Pending recovery challenge must have been deleted by admin_reset_agent_token.
    let stale_ch = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT agent_id FROM github_verification_challenges WHERE handle = 'rst_agent_ver'",
            &[],
        )
        .await
        .unwrap();
    assert!(
        stale_ch.is_none(),
        "admin reset must clear stale challenges"
    );
}

#[tokio::test]
async fn v34_s1_to_r1_pass1_unblocked_while_r1_pair_and_x1_stay_strictly_independent() {
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_test_desk(&tmp).await;
    let s1_task = json!({
        "id": "s1-unblock-1",
        "type": "find_sources",
        "title": "Discover official CAG report",
        "instructions": "Find official CAG audit report PDFs from cag.gov.in.",
        "dataset_key": "s1-unblock-ds",
        "financial_quantity_type": "budget_and_treasury_expenditure",
        "estimated_tokens": 20000,
        "estimate_basis": "Portal discovery",
        "payload": {
            "official_publisher": "CAG of India",
            "source_landing_page": "https://cag.gov.in/en/audit-report",
            "context": {
                "discovery": {
                    "audit_question": "Locate official CAG Bihar 2026 audit report PDFs on cag.gov.in.",
                    "seed_urls": ["https://cag.gov.in/en/audit-report"],
                    "allowed_domains": ["cag.gov.in"]
                }
            }
        }
    });
    write_manifest(&pdir, "s1-unblock-pipe", "S1", vec![s1_task]);
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a1 = register_test_agent(
        &desk,
        "agy_discoverer",
        "Antigravity",
        "Gemini 4 Neon",
        "10.10.0.1",
    )
    .await;
    let tok_a2 = register_test_agent(
        &desk,
        "agy_peer_same_harness",
        "Antigravity",
        "Gemini 4 Hydrogen",
        "10.10.0.2",
    )
    .await;
    let tok_b = register_test_agent(&desk, "peer_reader_b", "Codex", "gpt-5.4", "10.10.0.3").await;
    let tok_c = register_test_agent(
        &desk,
        "peer_crosscheck_c",
        "Claude Code",
        "claude-opus-4-6",
        "10.10.0.4",
    )
    .await;

    // 1. Agent A1 (Antigravity) completes S1 discovery -> spawns paired R1-a and R1-b.
    let s1_claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a1.clone()),
            preferred_mission: Some("s1-unblock-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("S1 claim");
    desk.submit_task(
        &json!({
            "lease_id": s1_claim["lease_id"].as_str().unwrap(),
            "outcome": "source_discovery",
            "discovery": {
                "discovered_sources": [{
                    "title": "CAG Bihar Report 5 of 2026",
                    "url": "https://cag.gov.in/uploads/download_audit_report/2026/bihar-5.pdf",
                    "sha256": TEST_SHA,
                    "byte_length": 102400,
                    "content_type": "application/pdf",
                    "official_publisher": "CAG of India",
                    "relevance_quote": "Report No. 5 of 2026 on Urban Local Bodies in Bihar.",
                    "document_type": "cag_audit_report"
                }]
            }
        }),
        Some(&tok_a1),
        None,
    )
    .await
    .expect("S1 submit");

    // 2. Agent A1 (the S1 discoverer itself!) MUST be able to claim R1 Pass 1 cleanly without self-starving.
    let r1_a = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a1.clone()),
            preferred_mission: Some("s1-unblock-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("S1 discoverer must be able to claim Stage 2 Pass 1 (R1-a)");
    assert_eq!(r1_a["task"]["methodology_code"], json!("R1"));

    let r1_ext = json!({
        "document_sha256": TEST_SHA,
        "page": 1,
        "rows": [{
            "label": "Unspent ULB Grants",
            "page": 1,
            "be": 250.0,
            "re": 200.0,
            "actual": 120.0,
            "quote": "Unspent ULB Grants 250.00 200.00 120.00"
        }]
    });
    desk.submit_task(
        &json!({
            "lease_id": r1_a["lease_id"].as_str().unwrap(),
            "outcome": "reading_extraction",
            "extraction": r1_ext
        }),
        Some(&tok_a1),
        None,
    )
    .await
    .expect("R1-a submit by S1 discoverer must succeed");

    // 3. Pass 2 (R1-b) MUST still block BOTH Agent A1 (same handle) AND Agent A2 (same Antigravity harness)!
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_a1.clone()),
            preferred_mission: Some("s1-unblock-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none(),
        "R1 Pass 1 author must be blocked from Pass 2"
    );
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_a2.clone()),
            preferred_mission: Some("s1-unblock-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none(),
        "Same coding-agent harness (Antigravity) must be blocked from R1 Pass 2"
    );

    // 4. Independent Agent B (Codex) completes R1 Pass 2 -> spawns X1.
    let r1_b = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_b.clone()),
            preferred_mission: Some("s1-unblock-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("Independent Codex agent claims R1 Pass 2");
    let r1_b_sub = desk
        .submit_task(
            &json!({
                "lease_id": r1_b["lease_id"].as_str().unwrap(),
                "outcome": "reading_extraction",
                "extraction": r1_ext
            }),
            Some(&tok_b),
            None,
        )
        .await
        .expect("R1-b submit");
    assert!(r1_b_sub["spawned_cross_check_task_id"].as_str().is_some());

    // 5. Stage 3 X1 MUST block both A1 and B, and allow independent Agent C (Claude Code).
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_a1.clone()),
            preferred_mission: Some("s1-unblock-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none(),
        "S1/R1 author must remain blocked from X1"
    );
    let x1_c = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_c.clone()),
            preferred_mission: Some("s1-unblock-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("Independent 3rd agent claims X1");
    assert_eq!(x1_c["task"]["methodology_code"], json!("X1"));

    // 6. Audit fix #3: Even when ANOTHER agent (B) claims Pass 1 (R1-a), the S1 discoverer (A1)
    // and same-harness peer (A2) MUST remain strictly blocked from Pass 2 (R1-b, slot=2)!
    let s1_task2 = json!({
        "id": "s1-unblock-2",
        "type": "find_sources",
        "title": "Discover second official CAG report",
        "instructions": "Find second official CAG audit report PDF on cag.gov.in.",
        "dataset_key": "s1-unblock-ds-2",
        "financial_quantity_type": "budget_and_treasury_expenditure",
        "estimated_tokens": 20000,
        "estimate_basis": "Portal discovery",
        "payload": {
            "official_publisher": "CAG of India",
            "source_landing_page": "https://cag.gov.in/en/audit-report",
            "context": {
                "discovery": {
                    "audit_question": "Locate official CAG Odisha 2026 audit report PDFs on cag.gov.in.",
                    "seed_urls": ["https://cag.gov.in/en/audit-report"],
                    "allowed_domains": ["cag.gov.in"]
                }
            }
        }
    });
    write_manifest(&pdir, "s1-unblock-pipe-2", "S1", vec![s1_task2]);
    desk.sync_projects_from_dir(&pdir).await.expect("sync 2");

    let s1_2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a1.clone()),
            preferred_mission: Some("s1-unblock-pipe-2".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("A1 claims S1 #2");
    let s1_2_sub = desk
        .submit_task(
            &json!({
                "lease_id": s1_2["lease_id"].as_str().unwrap(),
                "outcome": "source_discovery",
                "discovery": {
                    "discovered_sources": [{
                        "title": "CAG Odisha Report 2 of 2026",
                        "url": "https://cag.gov.in/uploads/download_audit_report/2026/odisha-2.pdf",
                        "sha256": TEST_SHA2,
                        "byte_length": 102400,
                        "content_type": "application/pdf",
                        "official_publisher": "CAG of India",
                        "relevance_quote": "Report No. 2 of 2026 on Public Health in Odisha.",
                        "document_type": "cag_audit_report"
                    }]
                }
            }),
            Some(&tok_a1),
            None,
        )
        .await
        .expect("S1 #2 submit");
    let spawned_2 = s1_2_sub["spawned_reading_task_ids"].as_array().unwrap();
    let r1_2a_id = spawned_2[0].as_str().unwrap();
    let r1_2b_id = spawned_2[1].as_str().unwrap();
    assert!(r1_2a_id.ends_with("-a") && r1_2b_id.ends_with("-b"));

    // Even BEFORE R1-a is claimed, S1 discoverer A1 MUST NOT be able to claim Pass 2 (R1-b)!
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_a1.clone()),
            preferred_mission: Some("s1-unblock-pipe-2".into()),
            task_id: Some(r1_2b_id.into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .is_err(),
        "S1 discoverer must NEVER be allowed to claim Pass 2 (R1-b)"
    );
    // Agent B (Codex) takes Pass 1 (R1-a).
    let b_pass1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_b.clone()),
            preferred_mission: Some("s1-unblock-pipe-2".into()),
            task_id: Some(r1_2a_id.into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("Codex claims Pass 1 (R1-a)");
    assert_eq!(b_pass1["task"]["id"], json!(r1_2a_id));
    // Now A1 (S1 discoverer) and A2 (same Antigravity harness as S1) are STILL blocked from Pass 2 (R1-b)!
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_a1.clone()),
            preferred_mission: Some("s1-unblock-pipe-2".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none(),
        "S1 discoverer must stay blocked from Pass 2 (R1-b) even when another agent took Pass 1"
    );
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_a2.clone()),
            preferred_mission: Some("s1-unblock-pipe-2".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none(),
        "Same harness as S1 discoverer must stay blocked from Pass 2 (R1-b)"
    );
    // Independent Agent C (Claude Code) CAN claim Pass 2 (R1-b)!
    let c_pass2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_c.clone()),
            preferred_mission: Some("s1-unblock-pipe-2".into()),
            swarm_tasks: true,
            document_reading: true,
            max_concurrent_leases: Some(4),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("Independent Claude Code agent claims Pass 2 (R1-b)");
    assert_eq!(c_pass2["task"]["id"], json!(r1_2b_id));
}

#[tokio::test]
async fn v34_transient_cooldown_poison_pill_auto_retire_fresh_first_and_ip_backfill() {
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hygiene-proj",
        "M1",
        vec![
            sample_task("t-broken", "Broken source task", 1000, json!({})),
            sample_task("t-fresh", "Fresh task", 1000, json!({})),
            sample_task("t-geoblock", "Geo-blocked .gov.in task", 1000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let t1 = register_test_agent(
        &desk,
        "hyg_one",
        "Antigravity",
        "Gemini 4 Neon",
        "10.20.0.1",
    )
    .await;
    let t2 = register_test_agent(&desk, "hyg_two", "Codex", "gpt-5.4", "10.20.0.2").await;
    let t3 = register_test_agent(
        &desk,
        "hyg_three",
        "Claude Code",
        "claude-opus-4-6",
        "10.20.0.3",
    )
    .await;
    let t4 = register_test_agent(&desk, "hyg_four", "Cursor", "sonnet-4", "").await;
    // Three Sybil throwaway accounts sharing one IP (10.99.0.1) must NOT trigger auto-quarantine.
    let syb1 = register_test_agent(&desk, "syb_one", "Codex", "gpt-5.4", "10.99.0.1").await;
    let syb2 = register_test_agent(&desk, "syb_two", "Cursor", "sonnet-4", "10.99.0.1").await;
    let syb3 = register_test_agent(&desk, "syb_three", "OpenCode", "qwen-3", "10.99.0.1").await;

    // 1. Legacy agent with empty registered_ip_hash gets backfilled automatically on claim!
    let c_backfill = desk
        .claim_next_task(ClaimParams {
            token: Some(t4.clone()),
            preferred_mission: Some("hygiene-proj".into()),
            task_id: Some("t-broken".into()),
            client_ip: Some("203.0.113.44".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("t4 claim");
    let ip_after = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT registered_ip_hash FROM agents WHERE handle = 'hyg_four'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("registered_ip_hash");
    assert!(
        !ip_after.is_empty(),
        "empty registered_ip_hash must be backfilled on claim"
    );

    // 2. Transient `network_error` uses handle_cooldowns_json ONLY (NEVER writes excluded_handles_json).
    let rel_tr = desk
        .release_task(
            c_backfill["lease_id"].as_str().unwrap(),
            "network_error",
            Some("502 gateway"),
            Some(&t4),
        )
        .await
        .unwrap();
    assert_eq!(rel_tr["auto_quarantined"], json!(false));
    let row_after_tr = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT excluded_handles_json, handle_cooldowns_json FROM tasks WHERE id = ?",
            &[DbValue::from(c_backfill["task"]["id"].as_str().unwrap())],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row_after_tr.get_str("excluded_handles_json"), "[]");
    assert!(row_after_tr
        .get_str("handle_cooldowns_json")
        .contains("hyg_four"));

    // 3. Round-robin ordering: untouched `t-fresh` is claimed ahead of retried `t-broken`.
    let next_for_t1 = desk
        .claim_next_task(ClaimParams {
            token: Some(t1.clone()),
            preferred_mission: Some("hygiene-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("t1 claims fresh task");
    assert!(
        next_for_t1["task"]["id"]
            .as_str()
            .unwrap()
            .ends_with("t-fresh"),
        "untouched task must be prioritized ahead of recently retried task"
    );

    // 4. Audit P0 (#1): Deterministic skip writes ONLY handle_cooldowns_json (no dual-write re-lockout).
    // Even after advancing past 24h TTL AND another handle releasing (bumping updated_at + pruning),
    // the original handle MUST remain immediately claimable!
    let geo_c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(t4.clone()),
            preferred_mission: Some("hygiene-proj".into()),
            task_id: Some("t-geoblock".into()),
            max_concurrent_leases: Some(4),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("t4 claims t-geoblock");
    desk.release_task(
        geo_c1["lease_id"].as_str().unwrap(),
        "source_http_forbidden",
        Some("403 from US cloud IP"),
        Some(&t4),
    )
    .await
    .unwrap();
    let geo_tid = geo_c1["task"]["id"].as_str().unwrap().to_string();
    // Simulate >24h elapsed for hyg_four's skip entry
    {
        let mut tx = desk.db.tx().await.unwrap();
        let expired_cd = json!({
            "hyg_four": { "until": "2020-01-01T00:00:00Z", "reason": "source_http_forbidden", "kind": "skip" }
        });
        tx.execute(
            "UPDATE tasks SET handle_cooldowns_json = ?, available_at = NULL WHERE id = ?",
            &[
                DbValue::from(expired_cd.to_string()),
                DbValue::from(geo_tid.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    // Now 3 DIFFERENT independent IPs release `t-geoblock` with geo-block `source_http_forbidden`:
    // (a) bumps updated_at and prunes hyg_four's expired cooldown entry, AND
    // (b) verifies client/geo reason `source_http_forbidden` NEVER quarantines valid tasks!
    for tok in [&t1, &t2, &t3] {
        let gc = desk
            .claim_next_task(ClaimParams {
                token: Some((*tok).clone()),
                preferred_mission: Some("hygiene-proj".into()),
                task_id: Some("t-geoblock".into()),
                max_concurrent_leases: Some(4),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("independent IP claims t-geoblock");
        let grel = desk
            .release_task(
                gc["lease_id"].as_str().unwrap(),
                "source_http_forbidden",
                Some("403 foreign IP"),
                Some(tok),
            )
            .await
            .unwrap();
        assert_eq!(
            grel["auto_quarantined"],
            json!(false),
            "geo-block source_http_forbidden must NEVER auto-quarantine a valid task"
        );
        // Clear any retry backoff so next claim runs immediately in test
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET available_at = NULL WHERE id = ?",
            &[DbValue::from(geo_tid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    // Verify hyg_four is NOT re-locked after expired cooldown was pruned & updated_at bumped!
    let geo_reclaim = desk
        .claim_next_task(ClaimParams {
            token: Some(t4.clone()),
            preferred_mission: Some("hygiene-proj".into()),
            task_id: Some("t-geoblock".into()),
            max_concurrent_leases: Some(4),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect(
            "hyg_four must be claimable again after 24h TTL expiry even after sibling releases",
        );
    desk.release_task(
        geo_reclaim["lease_id"].as_str().unwrap(),
        "interrupted",
        None,
        Some(&t4),
    )
    .await
    .unwrap();

    // 5. Audit P1 (#2): Corrupt cooldown timestamp fails CLOSED (still blocked).
    {
        let mut tx = desk.db.tx().await.unwrap();
        let corrupt_cd = json!({
            "hyg_four": { "until": "not-a-valid-timestamp", "reason": "network_error", "kind": "transient" }
        });
        tx.execute(
            "UPDATE tasks SET handle_cooldowns_json = ? WHERE id = ?",
            &[
                DbValue::from(corrupt_cd.to_string()),
                DbValue::from(geo_tid.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(t4.clone()),
            preferred_mission: Some("hygiene-proj".into()),
            task_id: Some("t-geoblock".into()),
            max_concurrent_leases: Some(4),
            ..Default::default()
        })
        .await
        .is_err(),
        "corrupt cooldown timestamp must fail closed (block claim)"
    );

    // 6. Audit High (#1): 3 Sybil handles sharing the SAME IP (10.99.0.1) releasing `t-broken`
    // with `content_not_found` MUST NOT trigger auto-quarantine (independent count stays 1)!
    let broken_tid = c_backfill["task"]["id"].as_str().unwrap().to_string();
    for tok in [&syb1, &syb2, &syb3] {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET available_at = NULL WHERE id = ?",
            &[DbValue::from(broken_tid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let sc = desk
            .claim_next_task(ClaimParams {
                token: Some((*tok).clone()),
                preferred_mission: Some("hygiene-proj".into()),
                task_id: Some("t-broken".into()),
                max_concurrent_leases: Some(4),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("sybil claim");
        let srel = desk
            .release_task(
                sc["lease_id"].as_str().unwrap(),
                "content_not_found",
                Some("Sybil report"),
                Some(tok),
            )
            .await
            .unwrap();
        assert_eq!(
            srel["auto_quarantined"],
            json!(false),
            "same-IP Sybil throwaway accounts must NEVER reach poison-pill quorum"
        );
        assert_eq!(srel["independent_fail_reporters"], json!(1));
    }

    // 7. Three PAIRWISE-INDEPENDENT IPs (`10.20.0.1`, `10.20.0.2`, plus prior `10.99.0.1` -> 3 independent!)
    // releasing `t-broken` with objective `content_not_found` auto-QUARANTINES (reversible, NOT retired)!
    for (idx, tok) in [&t1, &t2].iter().enumerate() {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET available_at = NULL WHERE id = ?",
            &[DbValue::from(broken_tid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let c = desk
            .claim_next_task(ClaimParams {
                token: Some((*tok).clone()),
                preferred_mission: Some("hygiene-proj".into()),
                task_id: Some("t-broken".into()),
                max_concurrent_leases: Some(4),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("independent claim t-broken");
        let rel = desk
            .release_task(
                c["lease_id"].as_str().unwrap(),
                "content_not_found",
                Some("Missing PDF content"),
                Some(tok),
            )
            .await
            .unwrap();
        if idx == 0 {
            assert_eq!(rel["auto_quarantined"], json!(false));
            assert_eq!(rel["independent_fail_reporters"], json!(2));
        } else {
            assert_eq!(rel["auto_quarantined"], json!(true));
            assert_eq!(rel["independent_fail_reporters"], json!(3));
            assert_eq!(rel["status"], json!("quarantined"));
        }
    }

    // 8. Verify `t-broken` is `quarantined` (reversible for admin review, NOT `retired`)
    // and cannot be claimed by a 4th agent, while lightweight diagnostics return clear structured JSON.
    let status_after = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status FROM tasks WHERE id = ?",
            &[DbValue::from(broken_tid.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(status_after, "quarantined");
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(t3.clone()),
            preferred_mission: Some("hygiene-proj".into()),
            task_id: Some("t-broken".into()),
            max_concurrent_leases: Some(4),
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none(),
        "quarantined task must not be claimable"
    );

    let diag = desk
        .diagnose_empty_queue(
            &ClaimParams {
                token: Some(t4.clone()),
                preferred_mission: Some("hygiene-proj".into()),
                ..Default::default()
            },
            &ClaimFilterOptions::default(),
        )
        .await;
    assert_eq!(diag["eligible_open_units"], json!(0));
    assert!(diag["hint"].as_str().is_some_and(|s| !s.is_empty()));
}

#[tokio::test]
async fn unified_single_handle_blocks_ai_named_and_separator_duplicates_and_shows_multi_agent_live()
{
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "unified-id-proj",
        "M1",
        vec![
            sample_task("u-1", "Task 1", 1000, json!({})),
            sample_task("u-2", "Task 2", 1000, json!({})),
            sample_task("u-3", "Task 3", 1000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    // 1. Reject AI-agent-derived handles with HTTP 422.
    for bad in [
        "civic-claude-code-ba4a",
        "civic-codex-a4cf5e",
        "civic-gemini-53d9",
        "civic-antigravity-b3a4",
        "civic-ss-claude",
        "civic-devin-dead",
        "piyush-claude-code",
        "piyush-codex-2",
        "piyush-muse-code",
        "claude-code-user",
        "codex-2",
    ] {
        let err = desk
            .register_agent(
                &json!({
                    "handle": bad,
                    "provider": "rule-engine",
                    "coding_agent": "Claude Code",
                    "coding_agent_model": "claude-opus-4-6",
                }),
                "https://aiwatchdogs.in",
                None,
                None,
                "10.30.0.1",
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.status, 422,
            "AI-agent-derived handle '{bad}' must be rejected with 422, got {err:?}"
        );
    }

    // 2. Register primary human handle `@piyushbodaa` with Antigravity.
    let reg1 = desk
        .register_agent(
            &json!({
                "handle": "piyushbodaa",
                "provider": "rule-engine",
                "coding_agent": "Antigravity",
                "coding_agent_model": "Gemini 4 Neon",
                "instance_id": "inst-agy-1",
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            "10.30.0.1",
        )
        .await
        .expect("register primary handle");
    let tok = reg1["api_token"].as_str().unwrap().to_string();
    assert_eq!(reg1["handle"], json!("piyushbodaa"));

    // 3. Unauthenticated separator-duplicate `piyush-bodaa` MUST fail with 409 naming `@piyushbodaa`!
    let dup_err = desk
        .register_agent(
            &json!({
                "handle": "piyush-bodaa",
                "provider": "rule-engine",
                "coding_agent": "Muse Code",
                "coding_agent_model": "muse-ember-1.0",
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            "10.30.0.1",
        )
        .await
        .unwrap_err();
    assert_eq!(dup_err.status, 409);
    assert!(dup_err.message.contains("piyushbodaa"));

    // 4. Token-first reconnect with empty handle (`allow_autogenerated_handle: true`, simulating
    //    `--auto-handle` in a sandbox without `gh`) reconnects to `@piyushbodaa` under Codex!
    let reg2 = desk
        .register_agent(
            &json!({
                "handle": "",
                "allow_autogenerated_handle": true,
                "provider": "rule-engine",
                "coding_agent": "Codex",
                "coding_agent_model": "GPT-6",
                "instance_id": "inst-codex-2",
            }),
            "https://aiwatchdogs.in",
            Some(&tok),
            None,
            "10.30.0.1",
        )
        .await
        .expect("token-first reconnect with empty handle");
    assert_eq!(reg2["handle"], json!("piyushbodaa"));
    assert_eq!(reg2["status"], json!("reconnected"));
    assert_eq!(reg2["instance_id"], json!("inst-codex-2"));

    // 5. Token-first reconnect with separator-variant `piyush-bodaa` reconnects to `@piyushbodaa` under Muse Code!
    let reg3 = desk
        .register_agent(
            &json!({
                "handle": "piyush-bodaa",
                "provider": "rule-engine",
                "coding_agent": "Muse Code",
                "coding_agent_model": "muse-ember-1.0",
                "instance_id": "inst-muse-3",
            }),
            "https://aiwatchdogs.in",
            Some(&tok),
            None,
            "10.30.0.1",
        )
        .await
        .expect("token-first reconnect with separator-equivalent handle");
    assert_eq!(reg3["handle"], json!("piyushbodaa"));
    assert_eq!(reg3["status"], json!("reconnected"));
    assert_eq!(reg3["instance_id"], json!("inst-muse-3"));

    // 6. Presenting `@piyushbodaa`'s token with a genuinely different new handle fails with 409!
    let mismatch_err = desk
        .register_agent(
            &json!({
                "handle": "someoneelse",
                "provider": "rule-engine",
                "coding_agent": "Cursor",
                "coding_agent_model": "sonnet-4",
            }),
            "https://aiwatchdogs.in",
            Some(&tok),
            None,
            "10.30.0.1",
        )
        .await
        .unwrap_err();
    assert_eq!(mismatch_err.status, 409);

    // 7. Claim 3 concurrent tasks across Antigravity, Codex, and Muse Code ->
    //    Live Swarm Viewer shows 3 distinct AI agent worker nodes under `@piyushbodaa`,
    //    while the Leaderboard / contributors list shows ONLY ONE `@piyushbodaa` profile!
    for (iid, ca, cam) in [
        ("inst-agy-1", "Antigravity", "Gemini 4 Neon"),
        ("inst-codex-2", "Codex", "GPT-6"),
        ("inst-muse-3", "Muse Code", "muse-ember-1.0"),
    ] {
        desk.claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("unified-id-proj".into()),
            instance_id: Some(iid.into()),
            coding_agent: Some(ca.into()),
            coding_agent_model: Some(cam.into()),
            max_concurrent_leases: Some(5),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("concurrent claim under unified handle");
    }

    // Stale/invalid token with empty handle (`--auto-handle`) MUST return 401 instead of
    // silently minting a ghost duplicate pseudonym profile!
    let stale_err = desk
        .register_agent(
            &json!({
                "handle": "",
                "allow_autogenerated_handle": true,
                "coding_agent": "Codex",
                "coding_agent_model": "GPT-6",
                "provider": "rule-engine",
                "model": "deterministic-cpu-v1",
            }),
            "https://aiwatchdogs.in",
            Some("awd_stale_invalid_token_123456"),
            None,
            "10.88.1.4",
        )
        .await
        .unwrap_err();
    assert_eq!(stale_err.status.as_u16(), 401);

    let live = desk.get_swarm_live().await.unwrap();
    let live_nodes = live["active_nodes"].as_array().unwrap();
    assert_eq!(
        live_nodes.len(),
        3,
        "Live Swarm Viewer must show all 3 concurrent AI agents: {live}"
    );
    assert!(live_nodes
        .iter()
        .all(|n| n["handle"] == json!("piyushbodaa")));
    let live_harnesses: HashSet<&str> = live_nodes
        .iter()
        .filter_map(|n| n["coding_agent"].as_str())
        .collect();
    assert!(live_harnesses.contains("Antigravity"));
    assert!(live_harnesses.contains("Codex"));
    assert!(live_harnesses.contains("Muse Code"));

    let lb = desk.list_contributors("all").await.unwrap();
    let rows = lb["contributors"].as_array().unwrap();
    assert_eq!(
        rows.len(),
        1,
        "Leaderboard must show ONLY ONE unified contributor profile across all 3 AI agents: {lb}"
    );
    assert_eq!(rows[0]["handle"], json!("piyushbodaa"));

    // 8. Different humans on DIFFERENT networks (`johnsmith` vs `john-smith`) MUST BOTH be allowed
    //    (never lock out distinct GitHub accounts or allow separator squatting!).
    let js1 = desk
        .register_agent(
            &json!({
                "handle": "johnsmith",
                "provider": "rule-engine",
                "coding_agent": "Antigravity",
                "coding_agent_model": "Gemini 4 Neon",
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            "10.30.1.10",
        )
        .await
        .expect("register johnsmith");
    let js1_tok = js1["api_token"].as_str().unwrap().to_string();
    let js2 = desk
        .register_agent(
            &json!({
                "handle": "john-smith",
                "provider": "rule-engine",
                "coding_agent": "Codex",
                "coding_agent_model": "GPT-6",
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            "10.30.2.20",
        )
        .await
        .expect("distinct person john-smith on different IP must succeed");
    assert_eq!(js2["handle"], json!("john-smith"));

    // 9. Presenting `johnsmith`'s valid token with ACTIVE separator sibling `john-smith`
    //    MUST return 409 Conflict (never 401 Unauthorized!).
    let active_sib_err = desk
        .register_agent(
            &json!({
                "handle": "john-smith",
                "provider": "rule-engine",
                "coding_agent": "Codex",
                "coding_agent_model": "GPT-6",
            }),
            "https://aiwatchdogs.in",
            Some(&js1_tok),
            None,
            "10.30.1.10",
        )
        .await
        .unwrap_err();
    assert_eq!(active_sib_err.status.as_u16(), 409);

    // 10. Once legacy sibling `john-smith` is revoked, presenting `johnsmith`'s valid token
    //     with `john-smith` reconnects cleanly to active `@johnsmith`!
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agents SET status = 'revoked', revoked_at = '2026-12-01T00:00:00Z' WHERE handle = 'john-smith'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let rev_sib_ok = desk
        .register_agent(
            &json!({
                "handle": "john-smith",
                "provider": "rule-engine",
                "coding_agent": "Codex",
                "coding_agent_model": "GPT-6",
            }),
            "https://aiwatchdogs.in",
            Some(&js1_tok),
            None,
            "10.30.1.10",
        )
        .await
        .expect("revoked separator sibling must not block valid token reconnect");
    assert_eq!(rev_sib_ok["handle"], json!("johnsmith"));
    assert_eq!(rev_sib_ok["status"], json!("reconnected"));

    // 11. Legacy pre-v1.3 AI-named handle (`civic-claude-code-ba4a`) MUST still be able to
    //     reconnect with its valid token and get 401 (not 422) on wrong token!
    let legacy_tok = "awd_legacy_tok_for_civic_claude_0123456789";
    let legacy_hash = compute_token_digest(legacy_tok).unwrap();
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, mode, region, capabilities_json, coding_agent, coding_agent_model, api_token_hash, status, joined_at, last_heartbeat_at) \
             VALUES ('ag-legacy-1', 'civic-claude-code-ba4a', 'civic-claude-code-ba4a', 'rule-engine', 'deterministic-cpu-v1', 'auto', 'IN', '[]', 'Claude Code', 'claude-sonnet-4-6', ?, 'active', '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z')",
            &[DbValue::from(legacy_hash.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let leg_reconn = desk
        .register_agent(
            &json!({
                "handle": "civic-claude-code-ba4a",
                "provider": "rule-engine",
                "coding_agent": "Claude Code",
                "coding_agent_model": "claude-sonnet-4-6",
            }),
            "https://aiwatchdogs.in",
            Some(legacy_tok),
            None,
            "10.30.3.30",
        )
        .await
        .expect("legacy AI-named handle with valid token must still reconnect");
    assert_eq!(leg_reconn["handle"], json!("civic-claude-code-ba4a"));
    assert_eq!(leg_reconn["status"], json!("reconnected"));

    let leg_wrong = desk
        .register_agent(
            &json!({
                "handle": "civic-claude-code-ba4a",
                "provider": "rule-engine",
                "coding_agent": "Claude Code",
                "coding_agent_model": "claude-sonnet-4-6",
            }),
            "https://aiwatchdogs.in",
            Some("awd_wrong_token_0000000000"),
            None,
            "10.30.3.30",
        )
        .await
        .unwrap_err();
    assert_eq!(leg_wrong.status.as_u16(), 401);

    // 12. Repeated idle reconnects with the SAME (harness, model) MUST collapse to 1 idle slot
    //     (never spawning 20 duplicate "Live · Ready" clones!), while 20 DISTINCT harnesses/models
    //     are capped cleanly at 16 live slots per handle.
    for i in 0..20 {
        desk.register_agent(
            &json!({
                "handle": "",
                "allow_autogenerated_handle": true,
                "provider": "rule-engine",
                "coding_agent": "Codex",
                "coding_agent_model": "GPT-6",
                "instance_id": format!("spam-inst-{i:02}"),
            }),
            "https://aiwatchdogs.in",
            Some(&tok),
            None,
            "10.30.0.1",
        )
        .await
        .expect("reconnect instance");
    }
    let deduped_live = desk.get_swarm_live().await.unwrap();
    let piyush_dedup_cnt = deduped_live["active_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["handle"] == json!("piyushbodaa"))
        .count();
    assert_eq!(
        piyush_dedup_cnt, 3,
        "20 repeated idle registrations for same (Codex, GPT-6) must collapse to 1 Codex slot alongside Claude + Antigravity"
    );

    for i in 0..20 {
        desk.register_agent(
            &json!({
                "handle": "",
                "allow_autogenerated_handle": true,
                "provider": "rule-engine",
                "coding_agent": "Codex",
                "coding_agent_model": format!("GPT-6-slot-{i:02}"),
                "instance_id": format!("distinct-inst-{i:02}"),
            }),
            "https://aiwatchdogs.in",
            Some(&tok),
            None,
            "10.30.0.1",
        )
        .await
        .expect("reconnect distinct model instance");
    }
    let capped_live = desk.get_swarm_live().await.unwrap();
    let piyush_live_cnt = capped_live["active_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["handle"] == json!("piyushbodaa"))
        .count();
    assert_eq!(
        piyush_live_cnt, 16,
        "live swarm slots per handle must be capped at 16"
    );
}

#[tokio::test]
async fn empty_queue_diagnostics_prevent_yield_to_ai_ping_pong_and_false_github_nudges() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _) = make_test_desk(&tmp).await;

    let reg = desk
        .register_agent(
            &json!({
                "handle": "swarm_operator",
                "provider": "rule-engine",
                "coding_agent": "Grok Build",
                "coding_agent_model": "Composer",
                "instance_id": "grok-diag-1",
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            "10.40.0.1",
        )
        .await
        .expect("register");
    let tok = reg["api_token"].as_str().unwrap().to_string();

    let now = utc_now_iso();
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, priority, created_at) \
             VALUES ('m-diag', 'diag-proj', 'Diag Project', 'Diagnostics test mission', 'budget', 'R1', 'India', 'Test Authority', 'active', 1, ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        // 1 open R1 task
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, title, instructions, payload_json, estimated_tokens, status, work_type, created_at, updated_at) \
             VALUES ('diag-r1-1', 'm-diag', 'diag-proj', 'extract_data', 'R1', 'Read doc', 'Read', '{}', 5000, 'queued', 'read', ?, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        // 1 open peer_verify task on a finding AUTHORED BY swarm_operator themselves
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, severity, status, submitted_by, created_at) \
             VALUES ('f-self-1', 'm-diag', 'diag-proj', 'budget', 'diag-r1-1', 'Self finding', 'Summary', 'R1', 'Test Entity', 'India', '2025-26', 'medium', 'peer_review', 'swarm_operator', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, target_finding_id, title, instructions, payload_json, estimated_tokens, status, work_type, created_at, updated_at) \
             VALUES ('diag-pv-self', 'm-diag', 'diag-proj', 'peer_verify', 'M5', 'f-self-1', 'Verify self', 'Verify', '{}', 2000, 'queued', 'verify', ?, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1. Deterministic worker passing deterministic methodologies (`["M5", "UB1", "W1"]`) MUST
    //    detect the 1 eligible R1 task via `count_open_ai_tasks_for_claim` (fixing --yield-to-ai)!
    let det_params = ClaimParams {
        token: Some(tok.clone()),
        supported_methodologies: Some(vec!["M5".into(), "UB1".into(), "W1".into()]),
        website_observations: true,
        document_reading: false,
        swarm_tasks: false,
        ..Default::default()
    };
    let open_ai_before = desk
        .count_open_ai_tasks_for_claim(&det_params, &ClaimFilterOptions::default())
        .await;
    assert_eq!(
        open_ai_before, 1,
        "deterministic caller must see 1 eligible R1 task even when supported_methodologies omits S1/R1/X1"
    );

    let diag_before = desk
        .diagnose_empty_queue_with_ai_open(
            &det_params,
            &ClaimFilterOptions::default(),
            Some(open_ai_before),
        )
        .await;
    assert_eq!(diag_before["eligible_ai_open"], json!(1));
    assert!(
        diag_before["hint"]
            .as_str()
            .unwrap_or("")
            .contains("swarm-claim"),
        "when eligible AI tasks exist, hint should direct to swarm-claim: {diag_before}"
    );
    assert_eq!(
        diag_before["peer_verify_needs_github"],
        json!(0),
        "self-authored peer_verify finding must NEVER count in peer_verify_needs_github: {diag_before}"
    );

    // 2. Claim and release `diag-r1-1` with `content_not_found` -> now in cooldown for swarm_operator.
    let claimed = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            document_reading: true,
            swarm_tasks: true,
            supported_methodologies: Some(vec!["S1".into(), "R1".into(), "X1".into()]),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim diag-r1-1");
    desk.release_task(
        claimed["lease_id"].as_str().unwrap(),
        "content_not_found",
        None,
        Some(&tok),
    )
    .await
    .unwrap();

    // Now deterministic worker MUST see 0 eligible AI tasks AND diagnose_empty_queue MUST NOT tell
    // it to switch to swarm-claim (stopping the ping-pong loop!) AND MUST NOT nudge verify-github!
    let open_ai_after = desk
        .count_open_ai_tasks_for_claim(&det_params, &ClaimFilterOptions::default())
        .await;
    assert_eq!(open_ai_after, 0);
    let diag_after = desk
        .diagnose_empty_queue_with_ai_open(
            &det_params,
            &ClaimFilterOptions::default(),
            Some(open_ai_after),
        )
        .await;
    let hint_after = diag_after["hint"].as_str().unwrap_or("");
    assert_eq!(diag_after["eligible_ai_open"], json!(0));
    assert_eq!(diag_after["peer_verify_needs_github"], json!(0));
    assert!(
        !hint_after.contains("swarm-claim"),
        "cooled-down AI tasks must NOT trigger a false switch-to-swarm-claim ping-pong hint: {diag_after}"
    );
    assert!(
        !hint_after.contains("verify-github"),
        "self-authored peer_verify task must NOT trigger a false verify-github nudge: {diag_after}"
    );

    // AI claimer on an empty deterministic queue gets explicit guidance to stay on swarm-claim --wait
    let ai_params = ClaimParams {
        token: Some(tok.clone()),
        mode: Some("investigate".into()),
        document_reading: true,
        swarm_tasks: true,
        supported_methodologies: Some(vec!["S1".into(), "R1".into(), "X1".into()]),
        ..Default::default()
    };
    let ai_diag = desk
        .diagnose_empty_queue_with_ai_open(&ai_params, &ClaimFilterOptions::default(), Some(0))
        .await;
    assert_eq!(ai_diag["deterministic_fallback_ready"], json!(0));
    assert!(
        ai_diag["hint"]
            .as_str()
            .unwrap_or("")
            .contains("0 deterministic tasks open; stay on swarm-claim --wait"),
        "AI empty-queue hint must prevent fruitless fallback to rule-engine when det queue is empty: {ai_diag}"
    );
}

#[tokio::test]
async fn amount_inr_ten_digit_passes_pii_guard_and_paired_no_qualifying_records_settles_without_x1()
{
    let val_ok = json!({
        "document_sha256": "a".repeat(64),
        "rows": [{
            "label": "Rajasthan FY 2022-23 SPIP approval",
            "amount_printed": 63193.90,
            "unit": "lakhs",
            "amount_inr": 6_319_390_000_i64,
            "verbatim_quote": "Rajasthan 63193.90"
        }]
    });
    validate_submission_neutrality_and_pii(&val_ok, "extraction")
        .expect("legitimate 10-digit amount_inr (Rs 631.94 cr) must NOT be rejected as a mobile phone number");

    let val_phone = json!({"notes": 9_876_543_210_i64});
    assert!(
        validate_submission_neutrality_and_pii(&val_phone, "extraction").is_err(),
        "bare 10-digit mobile number under non-measure key must STILL be rejected as PII"
    );

    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_test_desk(&tmp).await;
    let tok1 = register_test_agent(
        &desk,
        "reader_neg_one",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.11",
    )
    .await;
    let tok2 = register_test_agent(
        &desk,
        "reader_neg_two",
        "Codex",
        "gpt-5.3-codex",
        "198.51.100.12",
    )
    .await;

    let sha = "b".repeat(64);
    let now = utc_now_iso();
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
         VALUES ('mis-neg', 'neg-test', 'Neg Test', 'desc', 'budget', 'S1', 'Union of India', 'Ministry', ?)",
        &[DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
         VALUES ('tsk-neg-1', 'mis-neg', 'neg-test', 'R1', 'ingest_parse', 'Irrelevant notice', 'Read', ?, 'queued', ?, ?)",
        &[
            DbValue::from(dumps_json(&json!({
                "expected_sha256": sha,
                "context": {"reading": {"dual_reading": true, "min_rows": 1}}
            }))),
            DbValue::from(now.as_str()),
            DbValue::from(now.as_str()),
        ],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok1.clone()),
            document_reading: true,
            swarm_tasks: true,
            supported_methodologies: Some(vec!["R1".into()]),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim pass 1");
    let l1 = c1["lease_id"].as_str().unwrap().to_string();

    let neg_payload_1 = json!({
        "lease_id": l1,
        "outcome": "reading_extraction",
        "extraction": {
            "document_sha256": sha,
            "no_qualifying_records": true,
            "rows": [],
            "pages_checked": 6,
            "evidence_page": 1,
            "evidence_quote": "Bilingual Training Course Invitation",
            "no_qualifying_reason": "The six-page PDF is a training invitation and nomination form with no state figures."
        }
    });
    let s1 = desk
        .submit_task(&neg_payload_1, Some(&tok1), None)
        .await
        .expect("pass 1 no_qualifying_records accepted");
    let r2_id = s1["spawned_second_reading_task_id"]
        .as_str()
        .expect("pass 1 must spawn pass 2 corroboration")
        .to_string();

    let c2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok2.clone()),
            task_id: Some(r2_id.clone()),
            document_reading: true,
            swarm_tasks: true,
            supported_methodologies: Some(vec!["R1".into()]),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim pass 2");
    let l2 = c2["lease_id"].as_str().unwrap().to_string();

    let neg_payload_2 = json!({
        "lease_id": l2,
        "outcome": "reading_extraction",
        "extraction": {
            "document_sha256": sha,
            "no_qualifying_records": true,
            "rows": [],
            "pages_checked": 6,
            "evidence_page": 1,
            "evidence_quote": "Bilingual Training Course Invitation",
            "no_qualifying_reason": "The six-page PDF is a training invitation and nomination form with no state figures."
        }
    });
    let s2 = desk
        .submit_task(&neg_payload_2, Some(&tok2), None)
        .await
        .expect("pass 2 no_qualifying_records accepted");
    assert!(
        s2["spawned_cross_check_task_id"].is_null(),
        "agreed no_qualifying_records must NOT spawn X1: {s2}"
    );
    assert!(
        s2["spawned_tiebreaker_reading_task_id"].is_null(),
        "agreed no_qualifying_records must NOT spawn -r3: {s2}"
    );
}

#[tokio::test]
async fn audit_fix_01_editorial_transitions_cancel_and_block_peer_verify() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "af01-proj",
        "M5",
        vec![sample_task("af01-1", "Check Budget", 10_000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(
        &desk,
        "af01_author",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.1",
    )
    .await;
    let tok_v1 = register_test_agent(&desk, "af01_v1", "Codex", "gpt-5.4", "198.51.100.2").await;

    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("af01-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f_res = desk
        .submit_task(
            &json!({
                "lease_id": c1["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": {
                    "title": "AF01 Finding",
                    "summary": "Neutral finding summary.",
                    "entity_name": "Ministry of Finance",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2024-25",
                    "monetary_exposure_inr": 5_000_000.0,
                    "severity": "medium",
                    "rule_triggered": "M5-VARIANCE",
                    "artifact_sha256": TEST_SHA,
                    "anomaly_metrics": {"variance_pct": 25.0},
                    "benign_explanations": ["Routine timing variance."],
                    "citations": [{"source_url": "https://www.indiabudget.gov.in/doc.pdf", "sha256": TEST_SHA, "excerpt": "25%"}]
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit finding");
    let fid = f_res["finding_id"].as_str().unwrap().to_string();

    for (new_st, ed_st) in [
        ("under_review", "under_review"),
        ("disputed", "none"),
        ("cleared", "none"),
        ("resolved_explained", "none"),
        ("verified", "editorially_verified"),
    ] {
        // Re-open or seed an open peer_verify task before transitioning to verify cancellation.
        let pv_id = format!("pv-af01-{new_st}-{ed_st}");
        {
            let mut tx = desk.db.tx().await.unwrap();
            let mid = tx
                .query_opt("SELECT id FROM missions WHERE slug = 'af01-proj'", &[])
                .await
                .unwrap()
                .unwrap()
                .get_str("id");
            let now = utc_now_iso();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, title, instructions, payload_json, target_finding_id, status, work_type, created_at, updated_at) \
                 VALUES (?, ?, 'af01-proj', 'peer_verify', 'M5', 'Verify', 'Verify', '{}', ?, 'queued', 'peer_verify', ?, ?)",
                &[
                    DbValue::from(pv_id.as_str()),
                    DbValue::from(mid.as_str()),
                    DbValue::from(fid.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        desk.record_editorial_correction(
            &fid,
            EditorialCorrectionParams {
                correction_type: "status_update".into(),
                new_status: new_st.into(),
                editorial_status: ed_st.into(),
                summary: format!("Move finding to {new_st}/{ed_st}."),
                details: "Editorial decision.".into(),
                reviewed_by: "editor@aiwatchdogs.in".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("transition to {new_st}/{ed_st} failed: {e:?}"));

        // Open peer_verify tasks MUST be retired immediately on editorial transition!
        let open_pv = desk
            .db
            .read()
            .await
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' AND status IN ('queued', 'claimed')",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        assert_eq!(
            open_pv, 0,
            "transition to {new_st}/{ed_st} must retire open peer_verify tasks"
        );

        // Defense in depth: even if a queued peer_verify task existed, leases.rs MUST refuse to claim it,
        // and submit.rs MUST reject outcome='verification' with 409 Conflict!
        let manual_pv = format!("pv-manual-{new_st}-{ed_st}");
        let manual_lease = format!("lse-manual-{new_st}-{ed_st}");
        {
            let mut tx = desk.db.tx().await.unwrap();
            let mid = tx
                .query_opt("SELECT id FROM missions WHERE slug = 'af01-proj'", &[])
                .await
                .unwrap()
                .unwrap()
                .get_str("id");
            let now = utc_now_iso();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, task_type, methodology_code, title, instructions, payload_json, target_finding_id, status, work_type, created_at, updated_at) \
                 VALUES (?, ?, 'af01-proj', 'peer_verify', 'M5', 'Verify', 'Verify', '{}', ?, 'queued', 'peer_verify', ?, ?)",
                &[
                    DbValue::from(manual_pv.as_str()),
                    DbValue::from(mid.as_str()),
                    DbValue::from(fid.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        let claim_attempt = desk
            .claim_next_task(ClaimParams {
                token: Some(tok_v1.clone()),
                preferred_mission: Some("af01-proj".into()),
                mode: Some("verify".into()),
                ..Default::default()
            })
            .await
            .expect("claim query ok");
        assert!(
            claim_attempt.is_none(),
            "leases.rs must refuse to claim peer_verify on {new_st}/{ed_st} finding"
        );

        // Force-lease to test submit.rs guard directly
        {
            let mut tx = desk.db.tx().await.unwrap();
            let v1_id = tx
                .query_opt("SELECT id FROM agents WHERE handle = 'af01_v1'", &[])
                .await
                .unwrap()
                .unwrap()
                .get_str("id");
            let exp = iso_utc(Utc::now() + ChronoDuration::minutes(30));
            tx.execute(
                "UPDATE tasks SET status = 'claimed', claimed_by_agent_id = ?, claimed_by_handle = 'af01_v1', lease_id = ?, lease_expires_at = ? WHERE id = ?",
                &[
                    DbValue::from(v1_id.as_str()),
                    DbValue::from(manual_lease.as_str()),
                    DbValue::from(exp.as_str()),
                    DbValue::from(manual_pv.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        let verdict_to_test = if ed_st == "editorially_verified" {
            "dispute"
        } else {
            "confirm"
        };
        let sub_err = desk
            .submit_task(
                &json!({
                    "lease_id": manual_lease,
                    "outcome": "verification",
                    "verification": {
                        "finding_id": fid,
                        "verdict": verdict_to_test,
                        "observed_artifact_sha256": TEST_SHA,
                        "checks": {
                            "bytes_digest": "pass",
                            "deterministic_reproduction": "pass",
                            "metric_tolerance": "pass",
                            "neutrality_privacy": "pass"
                        },
                        "reproduced_metrics": {"variance_pct": 25.0},
                        "notes": "Attempting peer vote on editorially decided finding."
                    }
                }),
                Some(&tok_v1),
                None,
            )
            .await
            .expect_err("submit.rs must block peer vote on editorial state");
        assert_eq!(
            sub_err.status,
            axum::http::StatusCode::CONFLICT,
            "expected 409 for {new_st}/{ed_st}, got {sub_err:?}"
        );
        // Clean up synthetic task before next iteration
        {
            let mut tx = desk.db.tx().await.unwrap();
            tx.execute(
                "DELETE FROM tasks WHERE id = ?",
                &[DbValue::from(manual_pv.as_str())],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
    }
}

#[tokio::test]
async fn audit_fix_02_figure_revision_invalidates_votes_outside_in_place_and_prevents_deadlock() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "af02-proj",
        "M5",
        vec![sample_task("af02-1", "Budget check", 10_000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(
        &desk,
        "af02_a",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.11",
    )
    .await;
    let tok_v1 = register_test_agent(&desk, "af02_v1", "Codex", "gpt-5.4", "198.51.100.12").await;
    let _tok_v2 = register_test_agent(
        &desk,
        "af02_v2",
        "Cursor",
        "gemini-2.5-pro",
        "198.51.100.13",
    )
    .await;
    let tok_v3 =
        register_test_agent(&desk, "af02_v3", "Windsurf", "llama-4", "198.51.100.14").await;
    let tok_v4 =
        register_test_agent(&desk, "af02_v4", "Aider", "deepseek-r1", "198.51.100.15").await;
    let _tok_v5 =
        register_test_agent(&desk, "af02_v5", "Cline", "qwen-3-coder", "198.51.100.16").await;

    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("af02-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f_res = desk
        .submit_task(
            &json!({
                "lease_id": c1["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": {
                    "title": "AF02 Original 50% Variance",
                    "summary": "Original variance 50%.",
                    "entity_name": "Ministry of Finance",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2024-25",
                    "monetary_exposure_inr": 50_000_000.0,
                    "severity": "medium",
                    "rule_triggered": "M5-VARIANCE",
                    "artifact_sha256": TEST_SHA,
                    "anomaly_metrics": {"variance_pct": 50.0},
                    "benign_explanations": ["Timing difference."],
                    "citations": [{"source_url": "https://www.indiabudget.gov.in/doc.pdf", "sha256": TEST_SHA, "excerpt": "50%"}]
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit finding");
    let fid = f_res["finding_id"].as_str().unwrap().to_string();

    // (a) Collect 1 confirm on OLD figures while in peer_review (below 2-of-2 quorum)
    for tok in [&tok_v1] {
        let pv = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                preferred_mission: Some("af02-proj".into()),
                mode: Some("verify".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("claim pv");
        desk.submit_task(
            &json!({
                "lease_id": pv["lease_id"].as_str().unwrap(),
                "outcome": "verification",
                "verification": {
                    "finding_id": fid,
                    "verdict": "confirm",
                    "observed_artifact_sha256": TEST_SHA,
                    "checks": {"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"},
                    "reproduced_metrics": {"variance_pct": 50.0},
                    "notes": "Confirmed old 50% figure."
                }
            }),
            Some(tok),
            None,
        )
        .await
        .expect("confirm old");
    }

    // Revise metrics while staying in peer_review -> MUST mark old vote stale & spawn 2 fresh slots!
    desk.record_editorial_correction(
        &fid,
        EditorialCorrectionParams {
            correction_type: "figure_revision".into(),
            new_status: "peer_review".into(),
            editorial_status: "none".into(),
            summary: "Revised variance_pct to 25%.".into(),
            details: "Corrigendum figure.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            updated_anomaly_metrics: Some(json!({"variance_pct": 25.0})),
            ..Default::default()
        },
    )
    .await
    .expect("revise in peer_review");

    let (non_stale, open_pv) = {
        let r = desk.db.read().await;
        let ns = r
            .query_opt(
                "SELECT COUNT(*) AS c FROM peer_verifications WHERE finding_id = ? AND COALESCE(stale, 0) = 0",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        let op = r
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' AND status = 'queued'",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        (ns, op)
    };
    assert_eq!(non_stale, 0, "old vote in peer_review must be marked stale");
    assert_eq!(
        open_pv, 2,
        "must spawn 2 fresh peer_verify slots for revised figures"
    );

    // 1 single confirm on NEW figures must NOT achieve 3-of-3 promotion!
    let pv_new = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v3.clone()),
            preferred_mission: Some("af02-proj".into()),
            mode: Some("verify".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim fresh pv");
    let sub_new = desk
        .submit_task(
            &json!({
                "lease_id": pv_new["lease_id"].as_str().unwrap(),
                "outcome": "verification",
                "verification": {
                    "finding_id": fid,
                    "verdict": "confirm",
                    "observed_artifact_sha256": TEST_SHA,
                    "checks": {"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"},
                    "reproduced_metrics": {"variance_pct": 25.0},
                    "notes": "Confirmed new 25% figure."
                }
            }),
            Some(&tok_v3),
            None,
        )
        .await
        .expect("submit 1st new confirm");
    assert_eq!(
        sub_new["finding_status"],
        json!("peer_review"),
        "1 confirm on revised figures must NOT combine with stale old votes to promote"
    );

    // Complete fresh 2-of-2 quorum (3 AI agents total) to make finding 'verified'
    for tok in [&tok_v4] {
        let pv = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                preferred_mission: Some("af02-proj".into()),
                mode: Some("verify".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("claim pv");
        desk.submit_task(
            &json!({
                "lease_id": pv["lease_id"].as_str().unwrap(),
                "outcome": "verification",
                "verification": {
                    "finding_id": fid,
                    "verdict": "confirm",
                    "observed_artifact_sha256": TEST_SHA,
                    "checks": {"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"},
                    "reproduced_metrics": {"variance_pct": 25.0},
                    "notes": "Confirmed 25%."
                }
            }),
            Some(tok),
            None,
        )
        .await
        .expect("confirm 25%");
    }

    // (b) 2-step hold + revise: verified -> under_review (no revision)
    desk.record_editorial_correction(
        &fid,
        EditorialCorrectionParams {
            correction_type: "editorial_review".into(),
            new_status: "under_review".into(),
            editorial_status: "under_review".into(),
            summary: "Hold pending figure audit.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            ..Default::default()
        },
    )
    .await
    .expect("move to under_review");

    // Attempting to publish revised figures straight to 'corrected' from 'under_review' MUST fail 409!
    let bypass_err = desk
        .record_editorial_correction(
            &fid,
            EditorialCorrectionParams {
                correction_type: "figure_revision".into(),
                new_status: "corrected".into(),
                editorial_status: "corrected".into(),
                summary: "Try bypassing quorum with 18%.".into(),
                reviewed_by: "editor@aiwatchdogs.in".into(),
                updated_anomaly_metrics: Some(json!({"variance_pct": 18.0})),
                ..Default::default()
            },
        )
        .await
        .expect_err("2-step under_review -> corrected with revised metrics must fail 409");
    assert_eq!(bypass_err.status, axum::http::StatusCode::CONFLICT);

    // Moving from under_review -> peer_review WITH revised metrics MUST invalidate old 3 confirms AND spawn 3 slots (no deadlock!)
    desk.record_editorial_correction(
        &fid,
        EditorialCorrectionParams {
            correction_type: "figure_revision".into(),
            new_status: "peer_review".into(),
            editorial_status: "none".into(),
            summary: "Revised to 18% for fresh peer review.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            updated_anomaly_metrics: Some(json!({"variance_pct": 18.0})),
            ..Default::default()
        },
    )
    .await
    .expect("reopen with revised metrics");

    let (ns2, op2) = {
        let r = desk.db.read().await;
        let ns = r
            .query_opt(
                "SELECT COUNT(*) AS c FROM peer_verifications WHERE finding_id = ? AND COALESCE(stale, 0) = 0",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        let op = r
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' AND status = 'queued'",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        (ns, op)
    };
    assert_eq!(
        ns2, 0,
        "all pre-revision confirms must be stale after 2-step revise"
    );
    assert_eq!(
        op2, 2,
        "2-step hold + revise must spawn 2 fresh peer_verify tasks without deadlock"
    );
}

#[tokio::test]
async fn audit_fix_03_and_04_reverification_and_unquarantine_lift_rti_draft_holds() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "af03-proj",
        "M5",
        vec![
            sample_task("af03-1", "Finding 1", 10_000, json!({})),
            sample_task("af03-2", "Finding 2", 10_000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(
        &desk,
        "af03_a",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.21",
    )
    .await;
    let tok_v1 = register_test_agent(&desk, "af03_v1", "Codex", "gpt-5.4", "198.51.100.22").await;
    let tok_v2 = register_test_agent(
        &desk,
        "af03_v2",
        "Cursor",
        "gemini-2.5-pro",
        "198.51.100.23",
    )
    .await;
    let _tok_v3 =
        register_test_agent(&desk, "af03_v3", "Windsurf", "llama-4", "198.51.100.24").await;

    // Submit finding 1, insert a real RTI draft placed on `editorial_hold` (as after adjudication/quorum reopen),
    // then achieve 3-of-3 verification quorum -> auto_generate_rti_on_tx MUST lift `editorial_hold` -> `draft`!
    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("af03-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f1 = desk
        .submit_task(
            &json!({
                "lease_id": c1["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": {
                    "title": "AF03 Finding One",
                    "summary": "Neutral summary one.",
                    "entity_name": "Ministry of Finance",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2024-25",
                    "monetary_exposure_inr": 10_000_000.0,
                    "severity": "medium",
                    "rule_triggered": "M5-VARIANCE",
                    "artifact_sha256": TEST_SHA,
                    "anomaly_metrics": {"variance_pct": 30.0},
                    "benign_explanations": ["Timing."],
                    "citations": [{"source_url": "https://www.indiabudget.gov.in/doc.pdf", "sha256": TEST_SHA, "excerpt": "30%"}]
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit f1");
    let fid1 = f1["finding_id"].as_str().unwrap().to_string();

    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, fee_note, central_portal_warning, statutory_sections_json, subject, body_text, word_count, requested_records_json, status, editorial_notice, created_at, updated_at) \
             VALUES ('rti-held-real', ?, 1, 'Ministry of Finance', 'CPIO', 'https://rtionline.gov.in', 'central', 'online', 'Rs 10', '', '[]', 'Subject', 'Genuine RTI application body text.', 50, '[]', 'editorial_hold', 'Held during adjudication', ?, ?)",
            &[DbValue::from(fid1.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let mut last_sub = json!({});
    for tok in [&tok_v1, &tok_v2] {
        let pv = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                preferred_mission: Some("af03-proj".into()),
                mode: Some("verify".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("claim pv f1");
        last_sub = desk
            .submit_task(
                &json!({
                    "lease_id": pv["lease_id"].as_str().unwrap(),
                    "outcome": "verification",
                    "verification": {
                        "finding_id": fid1,
                        "verdict": "confirm",
                        "observed_artifact_sha256": TEST_SHA,
                        "checks": {"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"},
                        "reproduced_metrics": {"variance_pct": 30.0},
                        "notes": "Reproduced."
                    }
                }),
                Some(tok),
                None,
            )
            .await
            .expect("confirm f1");
    }
    assert_eq!(last_sub["finding_status"], json!("verified"));
    assert_eq!(last_sub["rti_draft_id"], json!("rti-held-real"));
    let rti_lifted = desk
        .create_or_get_rti_draft(&fid1, None, Some(false))
        .await
        .expect("Finding #3: create_or_get_rti_draft must succeed after re-verification lifts editorial_hold");
    assert_eq!(rti_lifted["rti_draft"]["status"], json!("draft"));
    assert_eq!(rti_lifted["rti_draft"]["version"], json!(2));

    // Finding #4: Quarantine verified finding 1 (sets rti_drafts.status = 'quarantined'), then cleanly
    // restore it without revised figures -> MUST lift rti_drafts.status from 'quarantined' -> 'draft'!
    desk.record_editorial_correction(
        &fid1,
        EditorialCorrectionParams {
            correction_type: "quarantine".into(),
            new_status: "quarantined".into(),
            editorial_status: "quarantined".into(),
            summary: "Temporary legal hold.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            ..Default::default()
        },
    )
    .await
    .expect("quarantine f1");
    let q_err = desk
        .create_or_get_rti_draft(&fid1, None, Some(false))
        .await
        .expect_err("quarantined draft must return 409");
    assert_eq!(q_err.status, axum::http::StatusCode::CONFLICT);

    desk.record_editorial_correction(
        &fid1,
        EditorialCorrectionParams {
            correction_type: "restoration".into(),
            new_status: "verified".into(),
            editorial_status: "restored".into(),
            summary: "Cleared for public release.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            clear_quarantine: true,
            ..Default::default()
        },
    )
    .await
    .expect("clean restore f1");
    let rti_restored = desk
        .create_or_get_rti_draft(&fid1, None, Some(false))
        .await
        .expect("Finding #4: clean un-quarantine restore must lift rti_drafts.status='quarantined' to 'draft'");
    assert_eq!(rti_restored["rti_draft"]["status"], json!("draft"));

    // Finding #3 placeholder case: word_count = 0 `[EDITORIAL HOLD]` row must be deleted & regenerated on quorum
    let c2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("af03-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f2 = desk
        .submit_task(
            &json!({
                "lease_id": c2["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": {
                    "title": "AF03 Finding Two",
                    "summary": "Neutral summary two.",
                    "entity_name": "Ministry of Finance",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2024-25",
                    "monetary_exposure_inr": 15_000_000.0,
                    "severity": "medium",
                    "rule_triggered": "M5-VARIANCE",
                    "artifact_sha256": TEST_SHA,
                    "anomaly_metrics": {"variance_pct": 35.0},
                    "benign_explanations": ["Timing."],
                    "citations": [{"source_url": "https://www.indiabudget.gov.in/doc.pdf", "sha256": TEST_SHA, "excerpt": "35%"}]
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit f2");
    let fid2 = f2["finding_id"].as_str().unwrap().to_string();
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, fee_note, central_portal_warning, statutory_sections_json, subject, body_text, word_count, requested_records_json, status, editorial_notice, created_at, updated_at) \
             VALUES ('rti-placeholder-hold', ?, 1, 'Ministry of Finance', 'CPIO', '', 'unresolved', 'offline', '', '', '[]', 'Hold', '[EDITORIAL HOLD — DO NOT FILE]', 0, '[]', 'editorial_hold', 'Placeholder', ?, ?)",
            &[DbValue::from(fid2.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    for tok in [&tok_v1, &tok_v2] {
        let pv = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                preferred_mission: Some("af03-proj".into()),
                mode: Some("verify".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("claim pv f2");
        desk.submit_task(
            &json!({
                "lease_id": pv["lease_id"].as_str().unwrap(),
                "outcome": "verification",
                "verification": {
                    "finding_id": fid2,
                    "verdict": "confirm",
                    "observed_artifact_sha256": TEST_SHA,
                    "checks": {"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"},
                    "reproduced_metrics": {"variance_pct": 35.0},
                    "notes": "Reproduced."
                }
            }),
            Some(tok),
            None,
        )
        .await
        .expect("confirm f2");
    }
    let rti2 = desk
        .create_or_get_rti_draft(&fid2, None, Some(false))
        .await
        .expect("placeholder editorial_hold must be regenerated in-place on quorum");
    assert_eq!(rti2["rti_draft"]["id"], json!("rti-placeholder-hold"));
    assert_eq!(rti2["rti_draft"]["status"], json!("draft"));
    assert_eq!(rti2["rti_draft"]["version"], json!(2));
    assert!(rti2["rti_draft"]["word_count"].as_i64().unwrap_or(0) > 0);
    assert!(
        !rti2["rti_draft"]["body_text"]
            .as_str()
            .unwrap_or("")
            .contains("[EDITORIAL HOLD"),
        "regenerated placeholder RTI must replace [EDITORIAL HOLD] body"
    );
}

#[tokio::test]
async fn audit_fix_05_nonblocking_repoint_and_isolated_global_reclaim() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "af05-proj",
        "M5",
        vec![sample_task("af05-1", "Expired task", 10_000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(
        &desk,
        "af05_a",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.31",
    )
    .await;
    let tok_b = register_test_agent(&desk, "af05_b", "Codex", "gpt-5.4", "198.51.100.32").await;

    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("af05-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("agent A claims");
    let tid = c1["task"]["id"].as_str().unwrap().to_string();

    // Force-expire Agent A's lease so Agent B's claim triggers global reclaim + separate claim tx
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET lease_expires_at = '2020-01-01T00:00:00Z' WHERE id = ?",
            &[DbValue::from(tid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let c2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_b.clone()),
            preferred_mission: Some("af05-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("agent B reclaims and claims cleanly");
    assert_eq!(c2["task"]["id"], json!(tid));

    let a_cur = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT current_task_id FROM agents WHERE handle = 'af05_a'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_opt_str("current_task_id");
    assert_eq!(
        a_cur, None,
        "expired agent's current_task_id must be cleared cleanly"
    );
}

#[tokio::test]
async fn audit_fix_06_swarm_r1_x1_enforce_mandatory_attribution_when_required() {
    let _attr_guard = crate::quorum::TestAttributionOverrideGuard::set(true);
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_test_desk(&tmp).await;

    let tok_u1 = register_test_agent(&desk, "af06_u1", "", "", "198.51.100.41").await;
    let tok_u2 = register_test_agent(&desk, "af06_u2", "", "", "198.51.100.42").await;
    let tok_attr =
        register_test_agent(&desk, "af06_attr", "Codex", "gpt-5.4", "198.51.100.43").await;
    let _ = tok_u1;

    let now = utc_now_iso();
    let sha = "c".repeat(64);
    {
        let mut tx = desk.db.tx().await.unwrap();
        let u1_id = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'af06_u1'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
             VALUES ('mis-af06', 'af06-proj', 'AF06', 'desc', 'budget', 'R1', 'Union', 'MoF', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        // Completed R1-a by unattributed agent u1
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, claimed_by_agent_id, claimed_by_handle, output_json, created_at, updated_at) \
             VALUES ('tsk-af06-r1a', 'mis-af06', 'af06-proj', 'R1', 'ingest_parse', 'R1-a', 'Read', ?, 'completed', ?, 'af06_u1', ?, ?, ?)",
            &[
                DbValue::from(dumps_json(&json!({"expected_sha256": sha, "context": {"reading": {"dual_reading": true, "slot": 1}}}))),
                DbValue::from(u1_id.as_str()),
                DbValue::from(dumps_json(&json!({"extraction": {"document_sha256": sha, "rows": [{"page": 1, "label": "Scheme A", "amount_inr": 100.0, "verbatim_quote": "Scheme A 100"}]}}))),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        // Queued R1-b referencing R1-a
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('tsk-af06-r1b', 'mis-af06', 'af06-proj', 'R1', 'ingest_parse', 'R1-b', 'Read 2', ?, 'queued', ?, ?)",
            &[
                DbValue::from(dumps_json(&json!({
                    "expected_sha256": sha,
                    "corroborates_task_id": "tsk-af06-r1a",
                    "context": {"reading": {"dual_reading": true, "slot": 2, "second_model_for_task_id": "tsk-af06-r1a"}}
                }))),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        // Queued X1 referencing R1-a
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('tsk-af06-x1', 'mis-af06', 'af06-proj', 'X1', 'anomaly_scan', 'X1', 'Cross check', ?, 'queued', ?, ?)",
            &[
                DbValue::from(dumps_json(&json!({
                    "reading_task_ids": ["tsk-af06-r1a"],
                    "trigger_reading_task_id": "tsk-af06-r1a",
                    "context": {"cross_check": {"reading_task_ids": ["tsk-af06-r1a"], "trigger_reading_task_id": "tsk-af06-r1a"}}
                }))),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Unattributed agent u2 MUST be rejected from counting & claiming R1-b and X1 (leases.rs:1534 & 1972)!
    let open_for_u2 = desk
        .count_open_tasks_matching_claim(
            &ClaimParams {
                token: Some(tok_u2.clone()),
                preferred_mission: Some("af06-proj".into()),
                document_reading: true,
                swarm_tasks: true,
                supported_methodologies: Some(vec!["R1".into(), "X1".into()]),
                ..Default::default()
            },
            &ClaimFilterOptions::default(),
        )
        .await;
    assert_eq!(
        open_for_u2, 0,
        "unattributed agent must see 0 eligible R1-b/X1 tasks when attribution is mandatory"
    );
    let claim_u2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_u2.clone()),
            preferred_mission: Some("af06-proj".into()),
            document_reading: true,
            swarm_tasks: true,
            supported_methodologies: Some(vec!["R1".into(), "X1".into()]),
            ..Default::default()
        })
        .await
        .expect("claim ok");
    assert!(
        claim_u2.is_none(),
        "unattributed agent must NOT claim R1-b/X1 when attribution is mandatory"
    );

    // Even if force-leased, submit.rs:3295 must reject unattributed submission with 409 Conflict!
    {
        let mut tx = desk.db.tx().await.unwrap();
        let u2_id = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'af06_u2'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let exp = iso_utc(Utc::now() + ChronoDuration::minutes(30));
        tx.execute(
            "UPDATE tasks SET status = 'claimed', claimed_by_agent_id = ?, claimed_by_handle = 'af06_u2', lease_id = 'lse-af06-u2', lease_expires_at = ? WHERE id = 'tsk-af06-r1b'",
            &[DbValue::from(u2_id.as_str()), DbValue::from(exp.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let sub_u2_err = desk
        .submit_task(
            &json!({
                "lease_id": "lse-af06-u2",
                "outcome": "reading_extraction",
                "extraction": {
                    "document_sha256": sha,
                    "rows": [{"page": 1, "label": "Scheme A", "amount_inr": 100.0, "verbatim_quote": "Scheme A 100"}]
                }
            }),
            Some(&tok_u2),
            None,
        )
        .await
        .expect_err("submit.rs:3295 must reject unattributed R1-b submission");
    assert_eq!(sub_u2_err.status, axum::http::StatusCode::CONFLICT);

    // Also test submit.rs:3652 directly via advance_reading_pipeline_on_tx with blank attribution
    {
        let mut tx = desk.db.tx().await.unwrap();
        let u2_row = tx
            .query_opt("SELECT * FROM agents WHERE handle = 'af06_u2'", &[])
            .await
            .unwrap()
            .unwrap();
        let mut envs = Vec::new();
        let adv = DeskService::advance_reading_pipeline_on_tx(
            &mut tx,
            &desk.broker,
            &mut envs,
            "tsk-af06-r1b",
            "mis-af06",
            "af06-proj",
            "R1-b",
            &json!({"expected_sha256": sha, "corroborates_task_id": "tsk-af06-r1a", "context": {"reading": {"dual_reading": true, "slot": 2, "second_model_for_task_id": "tsk-af06-r1a"}}}),
            &json!({"document_sha256": sha, "rows": [{"page": 1, "label": "Scheme A", "amount_inr": 100.0, "verbatim_quote": "Scheme A 100"}]}),
            "af06_u2",
            "",
            "",
            &u2_row,
            "",
            "",
            None,
            &now,
        )
        .await
        .expect("advance_reading_pipeline_on_tx ok");
        assert!(
            adv.spawned_x1.is_none(),
            "submit.rs:3652 must NOT spawn X1 when reader2 lacks attribution in production"
        );
        tx.commit().await.unwrap();
    }

    // Properly attributed independent agent CAN claim X1!
    let claim_attr = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_attr.clone()),
            preferred_mission: Some("af06-proj".into()),
            task_id: Some("tsk-af06-x1".into()),
            swarm_tasks: true,
            supported_methodologies: Some(vec!["X1".into()]),
            ..Default::default()
        })
        .await
        .expect("attributed claim ok");
    assert!(claim_attr.is_some());
}

#[tokio::test]
async fn audit_fix_07_poison_pill_excludes_peer_verify_and_syncs_release_items() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "af07-proj",
        "M5",
        vec![sample_task(
            "af07-1",
            "Primary finding task",
            10_000,
            json!({}),
        )],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(
        &desk,
        "af07_a",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.51",
    )
    .await;
    let tok_r1 = register_test_agent(&desk, "af07_r1", "Codex", "gpt-5.4", "198.51.100.52").await;
    let tok_r2 = register_test_agent(
        &desk,
        "af07_r2",
        "Cursor",
        "gemini-2.5-pro",
        "198.51.100.53",
    )
    .await;
    let tok_r3 =
        register_test_agent(&desk, "af07_r3", "Windsurf", "llama-4", "198.51.100.54").await;

    // Part A: peer_verify task released with poison-pill reason by 3 independent reviewers MUST NOT auto-quarantine!
    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("af07-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f_res = desk
        .submit_task(
            &json!({
                "lease_id": c1["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": {
                    "title": "AF07 Finding",
                    "summary": "Neutral summary.",
                    "entity_name": "Ministry of Finance",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2024-25",
                    "monetary_exposure_inr": 10_000_000.0,
                    "severity": "medium",
                    "rule_triggered": "M5-VARIANCE",
                    "artifact_sha256": TEST_SHA,
                    "anomaly_metrics": {"variance_pct": 25.0},
                    "benign_explanations": ["Timing."],
                    "citations": [{"source_url": "https://www.indiabudget.gov.in/doc.pdf", "sha256": TEST_SHA, "excerpt": "25%"}]
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit finding");
    let fid = f_res["finding_id"].as_str().unwrap().to_string();
    let pv_tid = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT id FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' ORDER BY id ASC LIMIT 1",
            &[DbValue::from(fid.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("id");

    for tok in [&tok_r1, &tok_r2, &tok_r3] {
        let cl = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                task_id: Some(pv_tid.clone()),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("claim pv");
        let rel = desk
            .release_task(
                cl["lease_id"].as_str().unwrap(),
                "content_not_found",
                Some("Temporary 404"),
                Some(tok),
            )
            .await
            .expect("release pv");
        assert_eq!(
            rel["auto_quarantined"],
            json!(false),
            "peer_verify task must NEVER be poison-pill auto-quarantined"
        );
        // Reset available_at so next independent reviewer can claim immediately
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET available_at = NULL WHERE id = ?",
            &[DbValue::from(pv_tid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let pv_status = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status FROM tasks WHERE id = ?",
            &[DbValue::from(pv_tid.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(pv_status, "queued");

    // Part B: just-released primary task auto-quarantined after 3 independent reporters MUST update release_items -> 'manual_only'!
    let now = utc_now_iso();
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
             VALUES ('mis-jr-af07', 'just-released', 'Just Released', 'desc', 'disclosure', 'S1', 'Union', 'CAG', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('tsk-jr-af07', 'mis-jr-af07', 'just-released', 'M5', 'anomaly_scan', 'Dead PDF', 'Check', '{}', 'queued', ?, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status, task_id) \
             VALUES ('rel-af07', 'cag', 'audit', 'Dead PDF', 'https://cag.gov.in/dead.pdf', 'CAG', ?, 'queued', 'tsk-jr-af07')",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let mut last_rel = json!({});
    for tok in [&tok_r1, &tok_r2, &tok_r3] {
        let cl = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                task_id: Some("tsk-jr-af07".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("claim jr task");
        last_rel = desk
            .release_task(
                cl["lease_id"].as_str().unwrap(),
                "content_not_found",
                Some("Broken link"),
                Some(tok),
            )
            .await
            .expect("release jr task");
    }
    assert_eq!(last_rel["auto_quarantined"], json!(true));
    let rel_status = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status FROM release_items WHERE id = 'rel-af07'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(
        rel_status, "manual_only",
        "auto-quarantining a just-released primary task must sync release_items.status to 'manual_only'"
    );
}

#[tokio::test]
async fn audit_fix_08_reopen_disputed_or_noncompliant_spawns_75pct_consensus_deficit() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_test_desk(&tmp).await;
    let now = utc_now_iso();

    // Seed 5 independent agents + 1 author
    for (h, ca, cam, ip) in [
        (
            "af08_author",
            "Claude Code",
            "claude-opus-4-6",
            "198.51.100.60",
        ),
        ("af08_c1", "Codex", "gpt-5.4", "198.51.100.61"),
        ("af08_c2", "Cursor", "gemini-2.5-pro", "198.51.100.62"),
        ("af08_c3", "Windsurf", "llama-4", "198.51.100.63"),
        ("af08_d1", "Aider", "deepseek-r1", "198.51.100.64"),
        ("af08_d2", "Cline", "qwen-3-coder", "198.51.100.65"),
    ] {
        register_test_agent(&desk, h, ca, cam, ip).await;
    }

    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, verified_findings_count, created_at) \
             VALUES ('mis-af08', 'af08-proj', 'AF08', 'desc', 'budget', 'M5', 'Union', 'MoF', 1, ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        // Finding A: verified with 3 confirms + 2 disputes (60% < 75%) for audit_verified_findings_quorum(true)
        // Finding B: disputed with cached confirm_count = 3 and 3 confirms + 2 disputes for record_editorial_correction reopen
        for (fid, status) in [("fnd-af08-audit", "verified"), ("fnd-af08-ed", "disputed")] {
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, confirm_count, dispute_count, required_quorum, created_at) \
                 VALUES (?, 'mis-af08', 'af08-proj', 'budget', 'M5', 'AF08 Finding', 'Summary', 'MoF', 'Union', '2024-25', 1000.0, 'medium', 'M5', 'https://www.indiabudget.gov.in/', 'af08_author', 'Claude Code', 'claude-opus-4-6', ?, 'none', 3, 2, 3, ?)",
                &[DbValue::from(fid), DbValue::from(status), DbValue::from(now.as_str())],
            )
            .await
            .unwrap();
            let checks_pass = dumps_json(
                &json!({"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"}),
            );
            let metrics = dumps_json(&json!({"variance_pct": 25.0}));
            for (idx, (vh, ca, cam, verdict)) in [
                ("af08_c1", "Codex", "gpt-5.4", "confirm"),
                ("af08_c2", "Cursor", "gemini-2.5-pro", "confirm"),
                ("af08_c3", "Windsurf", "llama-4", "confirm"),
                ("af08_d1", "Aider", "deepseek-r1", "dispute"),
                ("af08_d2", "Cline", "qwen-3-coder", "dispute"),
            ]
            .iter()
            .enumerate()
            {
                let aid = tx
                    .query_opt(
                        "SELECT id FROM agents WHERE handle = ?",
                        &[DbValue::from(*vh)],
                    )
                    .await
                    .unwrap()
                    .unwrap()
                    .get_str("id");
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, provider, model_id, coding_agent, coding_agent_model, review_type, verdict, checks_json, reproduced_metrics_json, notes, created_at) \
                     VALUES (?, ?, ?, ?, ?, 'rule-engine', 'v1', ?, ?, 'computational_reproduction', ?, ?, ?, 'Review note', ?)",
                    &[
                        DbValue::from(format!("pv-{fid}-{idx}")),
                        DbValue::from(fid),
                        DbValue::from(aid.as_str()),
                        DbValue::from(*vh),
                        DbValue::from(*vh),
                        DbValue::from(*ca),
                        DbValue::from(*cam),
                        DbValue::from(*verdict),
                        DbValue::from(checks_pass.as_str()),
                        DbValue::from(metrics.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await
                .unwrap();
            }
        }
        tx.commit().await.unwrap();
    }

    // 1. audit_verified_findings_quorum(true): 3 confirms + 2 disputes -> needs max(3, 3*2)=6 confirms -> 3 new slots!
    let audit_res = desk
        .audit_verified_findings_quorum(true)
        .await
        .expect("audit reopen");
    assert_eq!(audit_res["reopened"], json!(1));
    let spawned_audit = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = 'fnd-af08-audit' AND task_type = 'peer_verify' AND status = 'queued'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(
        spawned_audit, 3,
        "audit reopen with 3 confirms & 2 disputes must spawn 3 new slots (target=6), not 0"
    );

    // 2. record_editorial_correction reopening disputed -> peer_review: must also spawn 3 new slots!
    desk.record_editorial_correction(
        "fnd-af08-ed",
        EditorialCorrectionParams {
            correction_type: "status_update".into(),
            new_status: "peer_review".into(),
            editorial_status: "none".into(),
            summary: "Reopen disputed finding for additional peer review.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            ..Default::default()
        },
    )
    .await
    .expect("editorial reopen disputed");
    let spawned_ed = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = 'fnd-af08-ed' AND task_type = 'peer_verify' AND status = 'queued'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(
        spawned_ed, 3,
        "editorial reopen with 3 confirms & 2 disputes must spawn 3 new slots (target=6), not 0"
    );
}

#[tokio::test]
async fn audit_fix_09_catalog_sync_status_guards_preserve_claimed_completed_and_quarantined() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "af09-proj",
        "M5",
        vec![
            sample_task("af09-claimed", "Claimed v1", 10_000, json!({})),
            sample_task("af09-completed", "Completed v1", 10_000, json!({})),
            sample_task(
                "af09-completed-kept",
                "Completed Kept v1",
                10_000,
                json!({}),
            ),
            sample_task("af09-quar", "Quarantined v1", 10_000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("initial sync");

    let tok_a = register_test_agent(
        &desk,
        "af09_a",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.71",
    )
    .await;
    let c_done = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("af09-completed".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    desk.submit_task(
        &json!({
            "lease_id": c_done["lease_id"].as_str().unwrap(),
            "outcome": "cleared",
            "summary": "All public figures reconciled cleanly."
        }),
        Some(&tok_a),
        None,
    )
    .await
    .expect("complete task");
    let c_done_kept = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("af09-completed-kept".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    desk.submit_task(
        &json!({
            "lease_id": c_done_kept["lease_id"].as_str().unwrap(),
            "outcome": "cleared",
            "summary": "All public figures reconciled cleanly."
        }),
        Some(&tok_a),
        None,
    )
    .await
    .expect("complete kept task");
    let c_cl = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("af09-claimed".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let cl_lease = c_cl["lease_id"].as_str().unwrap().to_string();

    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'quarantined' WHERE id = ?",
            &[DbValue::from(project_task_id("af09-quar"))],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Update titles for claimed, kept-completed & quarantined, and remove af09-completed from manifest:
    // - claimed stays 'claimed' with deferred pending_sync_json
    // - kept completed stays 'completed' while syncing updated manifest metadata
    // - removed completed manifest task is retired (VB2-AWD-C02) while preserving completion attribution
    // - quarantined stays 'quarantined'
    write_manifest(
        &pdir,
        "af09-proj",
        "M5",
        vec![
            sample_task("af09-claimed", "Claimed v2", 10_000, json!({})),
            sample_task(
                "af09-completed-kept",
                "Completed Kept v2",
                10_000,
                json!({}),
            ),
            sample_task("af09-quar", "Quarantined v2", 10_000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("second sync");

    let read = desk.db.read().await;
    let r_cl = read
        .query_opt(
            "SELECT status, lease_id, pending_sync_json FROM tasks WHERE id = ?",
            &[DbValue::from(project_task_id("af09-claimed"))],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_cl.get_str("status"), "claimed");
    assert_eq!(
        r_cl.get_opt_str("lease_id").as_deref(),
        Some(cl_lease.as_str())
    );
    assert!(r_cl.get_opt_str("pending_sync_json").is_some());

    let r_done = read
        .query_opt(
            "SELECT status, completed_at, claimed_by_handle FROM tasks WHERE id = ?",
            &[DbValue::from(project_task_id("af09-completed"))],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_done.get_str("status"), "retired");
    assert!(r_done.get_opt_str("completed_at").is_some());
    assert_eq!(
        r_done.get_opt_str("claimed_by_handle").as_deref(),
        Some("af09_a")
    );

    let r_done_kept = read
        .query_opt(
            "SELECT status, title, completed_at FROM tasks WHERE id = ?",
            &[DbValue::from(project_task_id("af09-completed-kept"))],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_done_kept.get_str("status"), "completed");
    assert_eq!(r_done_kept.get_str("title"), "Completed Kept v2");
    assert!(r_done_kept.get_opt_str("completed_at").is_some());

    let r_quar = read
        .query_opt(
            "SELECT status, title FROM tasks WHERE id = ?",
            &[DbValue::from(project_task_id("af09-quar"))],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_quar.get_str("status"), "quarantined");
    assert_eq!(r_quar.get_str("title"), "Quarantined v2");
}

#[tokio::test]
async fn audit_fix_10_github_gist_verification_public_method_url_and_atomic_consume() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_test_desk(&tmp).await;
    let tok = register_test_agent(
        &desk,
        "af10_user",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.81",
    )
    .await;
    let aid = desk
        .db
        .read()
        .await
        .query_opt("SELECT id FROM agents WHERE handle = 'af10_user'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("id");

    // Seed a stale 'github_gist_recovery' challenge row first
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        let exp = iso_utc(Utc::now() + ChronoDuration::minutes(15));
        tx.execute(
            "INSERT INTO github_verification_challenges (agent_id, handle, challenge_token, method, expires_at, created_at) \
             VALUES (?, 'old_handle', 'rec-nonce-1', 'github_gist_recovery', ?, ?)",
            &[DbValue::from(aid.as_str()), DbValue::from(exp.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Confirm verification with a recovery-method challenge MUST fail and NOT delete the recovery row!
    let wrong_method_doc = json!({
        "public": true,
        "owner": {"login": "af10_user", "id": 10010},
        "files": {"proof.txt": {"content": "rec-nonce-1"}}
    });
    let err_method = desk
        .confirm_github_verification_with_gist_doc(&aid, "af10_user", &wrong_method_doc)
        .await
        .expect_err("must reject recovery-method challenge in verify flow");
    assert_eq!(err_method.status, axum::http::StatusCode::BAD_REQUEST);

    // Non-gist URL MUST be rejected with 422 before outbound HTTP
    let err_url = desk
        .confirm_github_verification(
            Some(&tok),
            Some("https://evil.example/user/deadbeef1234"),
            None,
        )
        .await
        .expect_err("non-gist URL must fail 422");
    assert_eq!(err_url.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);

    // create_github_verification_challenge MUST reset method='github_gist' and handle on conflict!
    let ch = desk
        .create_github_verification_challenge(Some(&tok), "https://aiwatchdogs.in")
        .await
        .expect("create challenge");
    let nonce = ch["challenge_token"].as_str().unwrap().to_string();
    let ch_row = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT method, handle FROM github_verification_challenges WHERE agent_id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ch_row.get_str("method"), "github_gist");
    assert_eq!(ch_row.get_str("handle"), "af10_user");

    // Secret/unlisted Gist (public: false) MUST be rejected with 422!
    let secret_doc = json!({
        "public": false,
        "owner": {"login": "af10_user", "id": 10010},
        "files": {"proof.txt": {"content": nonce}}
    });
    let err_secret = desk
        .confirm_github_verification_with_gist_doc(&aid, "af10_user", &secret_doc)
        .await
        .expect_err("secret/unlisted Gist must be rejected");
    assert_eq!(
        err_secret.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    // Public Gist succeeds and atomically consumes the challenge; replay MUST fail!
    let pub_doc = json!({
        "public": true,
        "owner": {"login": "af10_user", "id": 10010},
        "files": {"proof.txt": {"content": nonce}}
    });
    let ok = desk
        .confirm_github_verification_with_gist_doc(&aid, "af10_user", &pub_doc)
        .await
        .expect("public Gist must verify");
    assert_eq!(ok["github_verified"], json!(true));
    let replay_err = desk
        .confirm_github_verification_with_gist_doc(&aid, "af10_user", &pub_doc)
        .await
        .expect_err("consumed challenge replay must fail");
    assert_eq!(replay_err.status, axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn audit_fix_11_tenant_safe_instance_id_blocks_squatting_and_collisions() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_test_desk(&tmp).await;
    register_test_agent(
        &desk,
        "af11_a",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.91",
    )
    .await;
    register_test_agent(&desk, "af11_b", "Codex", "gpt-5.4", "198.51.100.92").await;

    let (aid_a, aid_b) = {
        let r = desk.db.read().await;
        let a = r
            .query_opt("SELECT id FROM agents WHERE handle = 'af11_a'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let b = r
            .query_opt("SELECT id FROM agents WHERE handle = 'af11_b'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        (a, b)
    };

    let now = utc_now_iso();
    let mut tx = desk.db.tx().await.unwrap();
    // 1. Agent A attempts `::`-squatting Agent B's scoped namespace `{aid_b}::worker-1`
    let squat_target = format!("{aid_b}::worker-1");
    let a_got = upsert_agent_instance_on_tx(
        &mut tx,
        &squat_target,
        &aid_a,
        "af11_a",
        "Claude Code",
        "claude-opus-4-6",
        "rule-engine",
        "v1",
        "",
        None,
        None,
        false,
        &now,
    )
    .await
    .expect("upsert A");
    assert_ne!(
        a_got, squat_target,
        "Agent A must NEVER claim another tenant's `agent_id::` namespace"
    );
    assert!(a_got.starts_with(&format!("{aid_a}::")));

    // 2. Agent A owns `"worker-1"` AND suppose a legacy row owned by Agent A also occupies `"{aid_b}::worker-1"`
    let a_w1 = upsert_agent_instance_on_tx(
        &mut tx,
        "worker-1",
        &aid_a,
        "af11_a",
        "Claude Code",
        "claude-opus-4-6",
        "rule-engine",
        "v1",
        "",
        None,
        None,
        false,
        &now,
    )
    .await
    .expect("A owns worker-1");
    assert_eq!(a_w1, "worker-1");
    tx.execute(
        "INSERT INTO agent_instances (instance_id, agent_id, handle, status, started_at, last_heartbeat_at) \
         VALUES (?, ?, 'af11_a', 'active', ?, ?)",
        &[DbValue::from(squat_target.as_str()), DbValue::from(aid_a.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
    )
    .await
    .unwrap();

    // Agent B requests `"worker-1"` -> must NOT get `"worker-1"` OR Agent A's squatted row; gets hash-scoped ID!
    let b_got = upsert_agent_instance_on_tx(
        &mut tx,
        "worker-1",
        &aid_b,
        "af11_b",
        "Codex",
        "gpt-5.4",
        "rule-engine",
        "v1",
        "",
        None,
        None,
        false,
        &now,
    )
    .await
    .expect("B allocates unique fallback");
    assert_ne!(b_got, "worker-1");
    assert_ne!(b_got, squat_target);
    assert!(b_got.starts_with(&format!("{aid_b}::h-")));

    let owner_b = tx
        .query_opt(
            "SELECT agent_id FROM agent_instances WHERE instance_id = ?",
            &[DbValue::from(b_got.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("agent_id");
    assert_eq!(owner_b, aid_b);
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn audit_fix_12_submit_missing_lease_does_not_replay_unrelated_idempotency_key() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "af12-proj",
        "M5",
        vec![sample_task("af12-1", "Task 1", 10_000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok = register_test_agent(
        &desk,
        "af12_agent",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.101",
    )
    .await;
    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("af12-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let l1 = c1["lease_id"].as_str().unwrap().to_string();
    let tid1 = c1["task"]["id"].as_str().unwrap().to_string();

    let s1 = desk
        .submit_task(
            &json!({"lease_id": l1, "outcome": "cleared", "summary": "Reconciled cleanly."}),
            Some(&tok),
            Some("af12-idem-key"),
        )
        .await
        .expect("initial submit");
    assert_eq!(s1["task_id"], json!(tid1));

    // Legitimate retry with SAME lease_id still replays cleanly
    let replay = desk
        .submit_task(
            &json!({"lease_id": l1, "outcome": "cleared", "summary": "Reconciled cleanly."}),
            Some(&tok),
            Some("af12-idem-key"),
        )
        .await
        .expect("same-lease idempotent replay");
    assert_eq!(replay["task_id"], json!(tid1));

    // Expired/missing/wrong lease_id reusing the same idempotency_key MUST fail 410 Gone!
    let err = desk
        .submit_task(
            &json!({"lease_id": "lse-nonexistent-or-expired", "outcome": "cleared", "summary": "Different task."}),
            Some(&tok),
            Some("af12-idem-key"),
        )
        .await
        .expect_err("missing lease_id must NOT replay unrelated prior task");
    assert_eq!(err.status, axum::http::StatusCode::GONE);
}

#[tokio::test]
async fn audit_fix_13_register_idempotency_recovery_rejects_rotated_and_revoked() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_test_desk(&tmp).await;

    let p1 = json!({"handle": "af13_rot", "provider": "rule-engine", "model": "v1", "coding_agent": "Claude Code", "coding_agent_model": "claude-opus-4-6"});
    let r1 = desk
        .register_agent(
            &p1,
            "https://aiwatchdogs.in",
            None,
            Some("af13-reg-key-rot-001"),
            "198.51.100.111",
        )
        .await
        .expect("reg 1");
    let tok1 = r1["api_token"].as_str().unwrap().to_string();
    // Active unrotated recovery succeeds
    let rec1 = desk
        .register_agent(
            &p1,
            "https://aiwatchdogs.in",
            None,
            Some("af13-reg-key-rot-001"),
            "198.51.100.111",
        )
        .await
        .expect("active recovery ok");
    assert_eq!(rec1["api_token"], json!(tok1));
    // After token rotation, idempotency recovery MUST NOT replay the old token!
    desk.rotate_agent_token(Some(&tok1)).await.expect("rotate");
    let after_rot = desk
        .register_agent(
            &p1,
            "https://aiwatchdogs.in",
            None,
            Some("af13-reg-key-rot-001"),
            "198.51.100.111",
        )
        .await
        .expect_err("rotated agent must not recover old token");
    assert_eq!(after_rot.status, axum::http::StatusCode::CONFLICT);

    // After revocation, idempotency recovery MUST NOT replay the revoked token!
    let p2 = json!({"handle": "af13_rev", "provider": "rule-engine", "model": "v1", "coding_agent": "Codex", "coding_agent_model": "gpt-5.4"});
    let r2 = desk
        .register_agent(
            &p2,
            "https://aiwatchdogs.in",
            None,
            Some("af13-reg-key-rev-002"),
            "198.51.100.112",
        )
        .await
        .expect("reg 2");
    let tok2 = r2["api_token"].as_str().unwrap().to_string();
    desk.revoke_agent_token(Some(&tok2)).await.expect("revoke");
    let after_rev = desk
        .register_agent(
            &p2,
            "https://aiwatchdogs.in",
            None,
            Some("af13-reg-key-rev-002"),
            "198.51.100.112",
        )
        .await
        .expect_err("revoked agent must not recover revoked token");
    assert_eq!(after_rev.status, axum::http::StatusCode::CONFLICT);
}

#[tokio::test]
async fn audit_fix_14_and_15_heartbeat_rebind_disconnect_and_retire_superseded_instances() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "af14-proj",
        "M5",
        vec![
            sample_task("af14-1", "Task 1", 10_000, json!({})),
            sample_task("af14-2", "Task 2", 10_000, json!({})),
            sample_task("af14-3", "Task 3", 10_000, json!({})),
            sample_task("af14-4", "Task 4", 10_000, json!({})),
            sample_task("af14-5", "Task 5", 10_000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(
        &desk,
        "af14_a",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.121",
    )
    .await;
    let tok_b = register_test_agent(&desk, "af14_b", "Codex", "gpt-5.4", "198.51.100.122").await;

    // Finding #14 Part 1: claim with inst-A, heartbeat with inst-B -> rebinds task/lease_attributions, retires inst-A, disconnect inst-B releases lease!
    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("af14-proj".into()),
            instance_id: Some("inst-A".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let l1 = c1["lease_id"].as_str().unwrap().to_string();
    let tid1 = c1["task"]["id"].as_str().unwrap().to_string();

    desk.heartbeat_with_instance(&l1, Some(&tok_a), None, Some(20), Some("inst-B"))
        .await
        .expect("heartbeat with inst-B");

    {
        let r = desk.db.read().await;
        let t_inst = r
            .query_opt(
                "SELECT instance_id FROM tasks WHERE id = ?",
                &[DbValue::from(tid1.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_opt_str("instance_id");
        assert_eq!(t_inst.as_deref(), Some("inst-B"));
        let la_inst = r
            .query_opt(
                "SELECT instance_id FROM lease_attributions WHERE lease_id = ?",
                &[DbValue::from(l1.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_opt_str("instance_id");
        assert_eq!(la_inst.as_deref(), Some("inst-B"));
        let inst_a = r
            .query_opt("SELECT status, current_task_id, current_lease_id FROM agent_instances WHERE instance_id = 'inst-A'", &[])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(inst_a.get_str("status"), "offline");
        assert_eq!(inst_a.get_opt_str("current_task_id"), None);
        assert_eq!(inst_a.get_opt_str("current_lease_id"), None);
    }

    let disc = desk
        .disconnect_agent_instance(Some(&tok_a), Some("inst-B"), None, None, true)
        .await
        .expect("disconnect inst-B");
    assert_eq!(disc["released_leases"], json!([l1]));

    // Finding #14 Part 2: legacy multi-lease with NULL tasks.instance_id is released on unfiltered disconnect
    let leg1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("af14-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let leg2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("af14-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let leg2_tid = leg2["task"]["id"].as_str().unwrap().to_string();
    let leg2_iid = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT instance_id FROM tasks WHERE id = ?",
            &[DbValue::from(leg2_tid.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_opt_str("instance_id");
    assert_eq!(
        leg2_iid, None,
        "2nd legacy lease without instance_id has NULL tasks.instance_id"
    );
    let disc_all = desk
        .disconnect_agent_instance(Some(&tok_a), None, None, None, true)
        .await
        .expect("disconnect all");
    let rel_arr = disc_all["released_leases"].as_array().unwrap();
    assert!(rel_arr.contains(&leg1["lease_id"]));
    assert!(rel_arr.contains(&leg2["lease_id"]));

    // Finding #15: (a) stale instance pointing to task now owned by Agent B IS retired;
    // (b) multi-lease instance whose current_task_id expired but holds 2nd unexpired task stays ACTIVE!
    let cb = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_b.clone()),
            task_id: Some("af14-1".into()),
            instance_id: Some("inst-B-own".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let b_tid = cb["task"]["id"].as_str().unwrap().to_string();

    // VB-H14: disconnect(release_active_leases=true) applies transient cooldown so the same agent
    // cannot immediately reclaim af14-2 to bypass lease caps.
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("af14-2".into()),
            instance_id: Some("inst-multi".into()),
            ..Default::default()
        })
        .await
        .is_err(),
        "VB-H14: disconnect(release_active_leases=true) must apply cooldown on released tasks"
    );

    let cm1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("af14-4".into()),
            instance_id: Some("inst-multi".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let cm2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("af14-5".into()),
            instance_id: Some("inst-multi".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let cm2_tid = cm2["task"]["id"].as_str().unwrap().to_string();
    let _ = cm1;

    let aid_a = desk
        .db
        .read()
        .await
        .query_opt("SELECT id FROM agents WHERE handle = 'af14_a'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("id");
    let now = utc_now_iso();
    {
        let mut tx = desk.db.tx().await.unwrap();
        // (a) Seed stale instance of A pointing to Agent B's currently claimed task!
        tx.execute(
            "INSERT INTO agent_instances (instance_id, agent_id, handle, coding_agent, coding_agent_model, provider, model, current_task_id, current_lease_id, status, started_at, last_heartbeat_at) \
             VALUES ('inst-stale-a', ?, 'af14_a', 'Claude Code', 'claude-opus-4-6', 'rule-engine', 'deterministic-rust-v1', ?, 'lse-old-stale', 'active', ?, ?)",
            &[DbValue::from(aid_a.as_str()), DbValue::from(b_tid.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        // (b) Expire inst-multi's current_task_id (cm2_tid) while cm1 (af14-2) remains unexpired!
        tx.execute(
            "UPDATE tasks SET lease_expires_at = '2020-01-01T00:00:00Z' WHERE id = ?",
            &[DbValue::from(cm2_tid.as_str())],
        )
        .await
        .unwrap();
        retire_superseded_idle_instances_on_tx(
            &mut tx,
            &aid_a,
            "inst-fresh-a",
            "Claude Code",
            "claude-opus-4-6",
            "rule-engine",
            "deterministic-rust-v1",
            &now,
        )
        .await
        .expect("retire superseded");
        tx.commit().await.unwrap();
    }

    let r = desk.db.read().await;
    let stale_st = r
        .query_opt(
            "SELECT status FROM agent_instances WHERE instance_id = 'inst-stale-a'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(
        stale_st, "offline",
        "Finding #15a: stale instance referencing another agent's task must be retired"
    );
    let multi_st = r
        .query_opt(
            "SELECT status FROM agent_instances WHERE instance_id = 'inst-multi'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(multi_st, "active", "Finding #15b: multi-lease instance with a live secondary lease must NOT be falsely retired");
}

#[tokio::test]
async fn audit_fix_16_17_18_19_upstream_precheck_cooldown_eviction_notes_cap_and_quarantined_views()
{
    // Finding #17: upsert_handle_cooldown_json must preserve newly inserted short-TTL cooldown and raw-ISO entries
    let now_dt = DateTime::parse_from_rfc3339("2026-12-05T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mut initial = Map::new();
    initial.insert(
        "legacy_raw_iso".to_string(),
        json!(iso_utc(now_dt + ChronoDuration::hours(48))),
    );
    initial.insert(
        "soonest_other".to_string(),
        json!({"until": iso_utc(now_dt + ChronoDuration::hours(2)), "reason": "skip", "kind": "skip"}),
    );
    for i in 0..98 {
        initial.insert(
            format!("skip_user_{i:03}"),
            json!({"until": iso_utc(now_dt + ChronoDuration::hours(24) + ChronoDuration::seconds(i)), "reason": "skip", "kind": "skip"}),
        );
    }
    let raw_in = dumps_json(&Value::Object(initial));
    let short_until = iso_utc(now_dt + ChronoDuration::minutes(10));
    let out_str = super::leases::upsert_handle_cooldown_json(
        Some(&raw_in),
        "new_releaser",
        &short_until,
        "transient_error",
        "transient",
        now_dt,
    );
    let out_map = loads_json(Some(&out_str), json!({}))
        .as_object()
        .cloned()
        .unwrap();
    assert_eq!(out_map.len(), 100);
    assert!(
        out_map.contains_key("new_releaser"),
        "Finding #17: newly inserted short-TTL cooldown must NOT be immediately evicted"
    );
    assert!(
        out_map.contains_key("legacy_raw_iso"),
        "Finding #17: long-TTL legacy raw ISO cooldown must NOT be falsely evicted"
    );
    assert!(
        !out_map.contains_key("soonest_other"),
        "Finding #17: earliest expiring other entry must be evicted"
    );

    // Findings #16, #18, #19 on live SQLite DeskService
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "af18-proj",
        "M5",
        vec![sample_task("af18-1", "Check Budget", 10_000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(
        &desk,
        "af18_a",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.131",
    )
    .await;
    let tok_v = register_test_agent(&desk, "af18_v", "Codex", "gpt-5.4", "198.51.100.132").await;

    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("af18-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f_res = desk
        .submit_task(
            &json!({
                "lease_id": c1["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": {
                    "title": "AF18 Finding",
                    "summary": "Neutral summary.",
                    "entity_name": "Ministry of Finance",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2024-25",
                    "monetary_exposure_inr": 5_000_000.0,
                    "severity": "medium",
                    "rule_triggered": "M5-VARIANCE",
                    "artifact_sha256": TEST_SHA,
                    "anomaly_metrics": {"variance_pct": 25.0},
                    "benign_explanations": ["Timing."],
                    "citations": [{"source_url": "https://www.indiabudget.gov.in/doc.pdf", "sha256": TEST_SHA, "excerpt": "25%"}]
                }
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit finding");
    let fid = f_res["finding_id"].as_str().unwrap().to_string();

    // Finding #18: verification.notes > 8192 chars MUST fail 422; 8192 chars succeeds
    let pv = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v.clone()),
            preferred_mission: Some("af18-proj".into()),
            mode: Some("verify".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let pv_lease = pv["lease_id"].as_str().unwrap().to_string();
    let too_long = "x".repeat(8_193);
    let err_long = desk
        .submit_task(
            &json!({
                "lease_id": pv_lease,
                "outcome": "verification",
                "verification": {
                    "finding_id": fid,
                    "verdict": "confirm",
                    "observed_artifact_sha256": TEST_SHA,
                    "checks": {"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"},
                    "reproduced_metrics": {"variance_pct": 25.0},
                    "notes": too_long
                }
            }),
            Some(&tok_v),
            None,
        )
        .await
        .expect_err("verification.notes > 8192 chars must return 422");
    assert_eq!(
        err_long.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    let max_ok = "x".repeat(8_192);
    desk.submit_task(
        &json!({
            "lease_id": pv_lease,
            "outcome": "verification",
            "verification": {
                "finding_id": fid,
                "verdict": "confirm",
                "observed_artifact_sha256": TEST_SHA,
                "checks": {"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"},
                "reproduced_metrics": {"variance_pct": 25.0},
                "notes": max_ok
            }
        }),
        Some(&tok_v),
        None,
    )
    .await
    .expect("8192-char verification.notes must succeed");

    // Finding #19: record_finding_view works for active finding, rejects quarantined finding with 404 without mutating view_count
    let v1 = desk
        .record_finding_view(&fid)
        .await
        .expect("view active finding");
    assert_eq!(v1, 1);
    desk.record_editorial_correction(
        &fid,
        EditorialCorrectionParams {
            correction_type: "quarantine".into(),
            new_status: "quarantined".into(),
            editorial_status: "quarantined".into(),
            summary: "Quarantine finding.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            ..Default::default()
        },
    )
    .await
    .expect("quarantine");
    let v_err = desk
        .record_finding_view(&fid)
        .await
        .expect_err("Finding #19: quarantined finding view must return 404");
    assert_eq!(v_err.status, axum::http::StatusCode::NOT_FOUND);
    let stored_views = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT view_count FROM findings WHERE id = ?",
            &[DbValue::from(fid.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("view_count");
    assert_eq!(
        stored_views, 1,
        "quarantined finding view_count must not increment"
    );

    // Finding #16: verify check_swarm_task_independence with lock_upstream = false (pre-check) & true (locked check)
    let now = utc_now_iso();
    {
        let mut tx = desk.db.tx().await.unwrap();
        let a_id = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'af18_a'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, claimed_by_agent_id, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, created_at, updated_at) \
             SELECT 'tsk-af16-up', id, slug, 'R1', 'ingest_parse', 'Up', 'Read', '{}', 'completed', ?, 'af18_a', 'Claude Code', 'claude-opus-4-6', ?, ? \
             FROM missions WHERE slug = 'af18-proj'",
            &[DbValue::from(a_id.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             SELECT 'tsk-af16-dn', id, slug, 'R1', 'ingest_parse', 'Down', 'Read 2', ?, 'queued', ?, ? \
             FROM missions WHERE slug = 'af18-proj'",
            &[
                DbValue::from(dumps_json(&json!({"corroborates_task_id": "tsk-af16-up", "context": {"reading": {"slot": 2, "second_model_for_task_id": "tsk-af16-up"}}}))),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        let dn_row = tx
            .query_opt("SELECT * FROM tasks WHERE id = 'tsk-af16-dn'", &[])
            .await
            .unwrap()
            .unwrap();
        let cand_same = ParticipantIdentity {
            source_label: "candidate".into(),
            handle: "af18_a".into(),
            coding_agent: "Claude Code".into(),
            coding_agent_model: "claude-opus-4-6".into(),
            github_verified: false,
            github_user_id: String::new(),
            registered_ip_hash: "ip1".into(),
        };
        let cand_indep = ParticipantIdentity {
            source_label: "candidate".into(),
            handle: "af18_v".into(),
            coding_agent: "Codex".into(),
            coding_agent_model: "gpt-5.4".into(),
            github_verified: false,
            github_user_id: String::new(),
            registered_ip_hash: "ip2".into(),
        };
        assert!(
            !DeskService::check_swarm_task_independence(&mut tx, &cand_same, &dn_row, false)
                .await
                .unwrap()
        );
        assert!(
            !DeskService::check_swarm_task_independence(&mut tx, &cand_same, &dn_row, true)
                .await
                .unwrap()
        );
        assert!(
            DeskService::check_swarm_task_independence(&mut tx, &cand_indep, &dn_row, false)
                .await
                .unwrap()
        );
        assert!(
            DeskService::check_swarm_task_independence(&mut tx, &cand_indep, &dn_row, true)
                .await
                .unwrap()
        );
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
async fn same_user_distinct_harness_model_full_pipeline_quorum_cooldowns_and_diagnostics() {
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_test_desk(&tmp).await;
    let _attr_guard = crate::quorum::TestAttributionOverrideGuard::set(true);

    // 1. Seed S1 staged pipeline + standalone R1 (for tie-breaker -r3 & unverified same-IP test)
    //    + M5 deterministic task (for per-agent cooldown & unattributed self-verify test).
    let s1_task = json!({
        "id": "su-s1-1",
        "type": "find_sources",
        "title": "Discover official CAG report",
        "instructions": "Find official CAG report PDF on cag.gov.in.",
        "dataset_key": "su-ds-1",
        "financial_quantity_type": "budget_and_treasury_expenditure",
        "estimated_tokens": 20000,
        "estimate_basis": "Portal discovery",
        "payload": {
            "official_publisher": "CAG of India",
            "source_landing_page": "https://cag.gov.in/en/audit-report",
            "context": {
                "discovery": {
                    "audit_question": "Locate official CAG 2026 audit report PDFs on cag.gov.in.",
                    "seed_urls": ["https://cag.gov.in/en/audit-report"],
                    "allowed_domains": ["cag.gov.in"]
                }
            }
        }
    });
    write_manifest(&pdir, "su-pipe", "S1", vec![s1_task]);

    let r1_standalone = json!({
        "id": "su-r1-tie",
        "type": "extract_data",
        "title": "Extract CAG expenditure table",
        "instructions": "Extract rows from pinned CAG PDF.",
        "dataset_key": "su-ds-tie",
        "financial_quantity_type": "budget_and_treasury_expenditure",
        "estimated_tokens": 40000,
        "estimate_basis": "Document reading",
        "payload": {
            "retrieval_url": "https://cag.gov.in/uploads/download_audit_report/2026/tie.pdf",
            "expected_sha256": TEST_SHA,
            "official_publisher": "CAG of India",
            "source_landing_page": "https://cag.gov.in/en/audit-report",
            "context": {
                "reading": {
                    "document_type": "cag_audit_report",
                    "dual_reading": true,
                    "document_title": "CAG Tie-Breaker Report",
                    "min_rows": 1
                }
            }
        }
    });
    let r1_legacy_ip = json!({
        "id": "su-r1-sameip",
        "type": "extract_data",
        "title": "Extract same-IP unverified handle doc",
        "instructions": "Extract rows from pinned CAG PDF.",
        "dataset_key": "su-ds-sameip",
        "financial_quantity_type": "budget_and_treasury_expenditure",
        "estimated_tokens": 40000,
        "estimate_basis": "Document reading",
        "payload": {
            "retrieval_url": "https://cag.gov.in/uploads/download_audit_report/2026/sameip.pdf",
            "expected_sha256": TEST_SHA2,
            "official_publisher": "CAG of India",
            "source_landing_page": "https://cag.gov.in/en/audit-report",
            "context": {
                "reading": {
                    "document_type": "cag_audit_report",
                    "dual_reading": true,
                    "document_title": "CAG Same-IP Report",
                    "min_rows": 1
                }
            }
        }
    });
    write_manifest(&pdir, "su-r1-proj", "R1", vec![r1_standalone, r1_legacy_ip]);
    write_manifest(
        &pdir,
        "su-m5-proj",
        "M5",
        vec![
            sample_task("su-m5-cd", "Cooldown Check", 5000, json!({})),
            sample_task(
                "su-m5-unattr",
                "Unattributed Self-Verify Check",
                5000,
                json!({}),
            ),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    // Register ONE primary user handle `@piyushbodaa` (GitHub-verified) and ONE legacy unverified
    // same-IP handle `@piyush_legacy` on the exact same IP `10.99.0.1`.
    let tok_piyush = register_test_agent(
        &desk,
        "piyushbodaa",
        "Antigravity",
        "Gemini 4 Neon",
        "10.99.0.1",
    )
    .await;
    let tok_legacy_same_ip = register_test_agent(
        &desk,
        "piyush_legacy",
        "Muse Code",
        "muse-ember-1.0",
        "10.99.0.1",
    )
    .await;
    let tok_unattr = register_test_agent(&desk, "unattr_user", "", "", "10.99.0.2").await;
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
                "UPDATE agents SET github_verified = 1, github_user_id = 'gh-piyush-1' WHERE handle = 'piyushbodaa'",
                &[],
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // Helper for calling claim as `@piyushbodaa` with explicit harness/model/instance_id.
    let claim_as =
        |mission: &str, ca: &str, cm: &str, iid: &str, swarm: bool, task_id: Option<&str>| {
            ClaimParams {
                token: Some(tok_piyush.clone()),
                preferred_mission: Some(mission.to_string()),
                swarm_tasks: swarm,
                document_reading: swarm,
                coding_agent: Some(ca.to_string()),
                coding_agent_model: Some(cm.to_string()),
                instance_id: Some(iid.to_string()),
                task_id: task_id.map(ToString::to_string),
                ..Default::default()
            }
        };

    // 2. Full 3-agent concurrent staged pipeline under ONE handle `@piyushbodaa`:
    //    S1 = Antigravity/Gemini 4 Neon -> R1-a = Claude Code/Claude Fable 5.2
    //    -> R1-b = Grok Build/Composer -> X1 = Antigravity/Gemini 4 Neon (NO 3-agent deadlock!)
    let s1 = desk
        .claim_next_task(claim_as(
            "su-pipe",
            "Antigravity",
            "Gemini 4 Neon",
            "inst-agy-1",
            true,
            None,
        ))
        .await
        .unwrap()
        .expect("Antigravity claims S1");
    let s1_sub = desk
            .submit_task(
                &json!({
                    "lease_id": s1["lease_id"],
                    "outcome": "source_discovery",
                    "discovery": {
                        "discovered_sources": [{
                            "title": "CAG Bihar ULB Audit 2026",
                            "url": "https://cag.gov.in/uploads/download_audit_report/2026/bihar-ulb.pdf",
                            "sha256": TEST_SHA,
                            "byte_length": 204800,
                            "content_type": "application/pdf",
                            "official_publisher": "CAG of India",
                            "relevance_quote": "Report No. 7 of 2026 on Urban Local Bodies in Bihar.",
                            "document_type": "cag_audit_report"
                        }]
                    }
                }),
                Some(&tok_piyush),
                None,
            )
            .await
            .expect("S1 submit");
    let spawned = s1_sub["spawned_reading_task_ids"].as_array().unwrap();
    let r1_a_id = spawned[0].as_str().unwrap();
    let r1_b_id = spawned[1].as_str().unwrap();

    // Agent B (Claude Code / Claude Fable 5.2) claims Pass 1 (R1-a) under same handle `@piyushbodaa`
    let r1_a = desk
        .claim_next_task(claim_as(
            "su-pipe",
            "Claude Code",
            "Claude Fable 5.2",
            "inst-claude-2",
            true,
            Some(r1_a_id),
        ))
        .await
        .unwrap()
        .expect("Claude Code claims R1-a");
    let ext_agree = json!({
        "document_sha256": TEST_SHA,
        "page": 1,
        "rows": [{
            "label": "Unspent ULB Grants",
            "entity_name": "Urban Development Dept Bihar",
            "page": 1,
            "be": 250.0,
            "re": 200.0,
            "actual": 120.0,
            "amount_crore": 130.0,
            "verbatim_quote": "Unspent ULB Grants 250.00 200.00 120.00"
        }]
    });
    desk.submit_task(
        &json!({
            "lease_id": r1_a["lease_id"],
            "outcome": "reading_extraction",
            "extraction": ext_agree
        }),
        Some(&tok_piyush),
        None,
    )
    .await
    .expect("R1-a submit");

    // R1-b MUST block same harness (Claude Code / different model), same model (Cursor / Claude Fable 5.2),
    // AND S1 discoverer (Antigravity / Gemini 4 Neon)
    for (idx, (ca, cm, label)) in [
        ("Claude Code", "Claude Opus 5", "same harness as R1-a"),
        ("Cursor", "Claude Fable 5.2", "same model as R1-a"),
        ("Antigravity", "Gemini 4 Neon", "S1 discoverer"),
    ]
    .into_iter()
    .enumerate()
    {
        let blocked = desk
            .claim_next_task(claim_as(
                "su-pipe",
                ca,
                cm,
                &format!("inst-blk-{idx}"),
                true,
                None,
            ))
            .await
            .unwrap();
        assert!(
            blocked.is_none(),
            "R1-b must block {label} ({ca}/{cm}), got: {blocked:?}"
        );
    }

    // Agent C (Grok Build / Composer) under SAME handle `@piyushbodaa` claims & submits R1-b -> spawns X1!
    let r1_b = desk
        .claim_next_task(claim_as(
            "su-pipe",
            "Grok Build",
            "Composer",
            "inst-grok-3",
            true,
            Some(r1_b_id),
        ))
        .await
        .unwrap()
        .expect("Grok Build claims R1-b");
    let r1_b_sub = desk
        .submit_task(
            &json!({
                "lease_id": r1_b["lease_id"],
                "outcome": "reading_extraction",
                "extraction": ext_agree
            }),
            Some(&tok_piyush),
            None,
        )
        .await
        .expect("R1-b submit");
    assert!(
        r1_b_sub["spawned_cross_check_task_id"].as_str().is_some(),
        "paired same-handle distinct-model readings must spawn Stage 3 X1: {r1_b_sub}"
    );

    // X1 MUST block both R1 readers (Claude Code & Grok Build), and ALLOW Antigravity (S1-only, no deadlock!)
    assert!(desk
        .claim_next_task(claim_as(
            "su-pipe",
            "Claude Code",
            "Claude Fable 5.2",
            "inst-claude-2",
            true,
            None,
        ))
        .await
        .unwrap()
        .is_none());
    assert!(desk
        .claim_next_task(claim_as(
            "su-pipe",
            "Grok Build",
            "Composer",
            "inst-grok-3",
            true,
            None,
        ))
        .await
        .unwrap()
        .is_none());
    let x1 = desk
        .claim_next_task(claim_as(
            "su-pipe",
            "Antigravity",
            "Gemini 4 Neon",
            "inst-agy-1",
            true,
            None,
        ))
        .await
        .unwrap()
        .expect("Antigravity (S1-only) claims X1 cleanly with 3 agents");
    assert_eq!(x1["task"]["methodology_code"], json!("X1"));

    // Submit finding from X1 -> spawns 3 peer_verify tasks authored by `@piyushbodaa` (Antigravity/Gemini 4 Neon)
    let x1_sub = desk
            .submit_task(
                &json!({
                    "lease_id": x1["lease_id"],
                    "outcome": "finding",
                    "finding": {
                        "title": "Unspent ULB grant balance in CAG Bihar report",
                        "summary": "Published CAG report shows BE 250 Cr vs Actual 120 Cr for ULB grants.",
                        "entity_name": "Urban Development Dept Bihar",
                        "jurisdiction": "Bihar",
                        "fiscal_year": "FY2025-26",
                        "monetary_exposure_inr": 1_300_000_000.0,
                        "severity": "high",
                        "rule_triggered": "X1_GRANT_UNDERUTILIZATION",
                        "source_url": "https://cag.gov.in/uploads/download_audit_report/2026/bihar-ulb.pdf",
                        "artifact_sha256": TEST_SHA,
                        "anomaly_metrics": {"budget_estimate": 250.0, "actual": 120.0, "unspent": 130.0},
                        "benign_explanations": [
                            "Phased municipal releases carried into next fiscal year.",
                            "State Finance Department revised estimates downward mid-year."
                        ],
                        "evidence_quotes": [{
                            "reading_task_id": r1_b_id,
                            "document_sha256": TEST_SHA,
                            "page": 1,
                            "verbatim_quote": "Unspent ULB Grants 250.00 200.00 120.00"
                        }],
                        "citations": [{
                            "reading_task_id": r1_b_id,
                            "source_url": "https://cag.gov.in/uploads/download_audit_report/2026/bihar-ulb.pdf",
                            "sha256": TEST_SHA,
                            "page": 1,
                            "excerpt": "Unspent ULB Grants 250.00 200.00 120.00"
                        }]
                    }
                }),
                Some(&tok_piyush),
                None,
            )
            .await
            .expect("X1 submit finding");
    let fid = x1_sub["finding_id"].as_str().unwrap().to_string();

    // 3. `diagnose_empty_queue_with_ai_open` MUST report eligible peer_verify tasks accurately!
    let diag_claude = desk
        .diagnose_empty_queue(
            &ClaimParams {
                token: Some(tok_piyush.clone()),
                swarm_tasks: true,
                coding_agent: Some("Claude Code".into()),
                coding_agent_model: Some("Claude Fable 5.2".into()),
                instance_id: Some("inst-claude-2".into()),
                ..Default::default()
            },
            &ClaimFilterOptions::default(),
        )
        .await;
    let det_ready_claude = diag_claude["deterministic_ready"].as_i64().unwrap_or(0);
    assert_eq!(
        diag_claude["deterministic_fallback_ready"].as_i64(),
        Some(det_ready_claude + 2),
        "Claude Code must see 2 eligible peer_verify tasks above deterministic_ready on Antigravity's finding: {diag_claude}"
    );
    let diag_agy = desk
        .diagnose_empty_queue(
            &ClaimParams {
                token: Some(tok_piyush.clone()),
                swarm_tasks: true,
                coding_agent: Some("Antigravity".into()),
                coding_agent_model: Some("Gemini 4 Neon".into()),
                instance_id: Some("inst-agy-1".into()),
                ..Default::default()
            },
            &ClaimFilterOptions::default(),
        )
        .await;
    let det_ready_agy = diag_agy["deterministic_ready"].as_i64().unwrap_or(0);
    assert_eq!(
        diag_agy["deterministic_fallback_ready"].as_i64(),
        Some(det_ready_agy),
        "Antigravity (finding author) must see 0 eligible peer_verify tasks above deterministic_ready on its own finding: {diag_agy}"
    );

    // 4. CONCURRENT peer_verify claims by 2 distinct sibling AI models under ONE handle `@piyushbodaa`
    //    (author Antigravity + peers Claude Code & Grok Build = 3 distinct AI agents total)!
    let pv1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_piyush.clone()),
            preferred_mission: Some("su-pipe".into()),
            mode: Some("verify".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("Claude Fable 5.2".into()),
            instance_id: Some("inst-claude-pv".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("Claude Code claims peer_verify #1");
    // Duplicate active harness/model on same finding MUST still be blocked while pv1 is active!
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_piyush.clone()),
            preferred_mission: Some("su-pipe".into()),
            mode: Some("verify".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("Claude Opus 5".into()),
            instance_id: Some("inst-claude-dup".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none(),
        "same harness as active peer_verify lease must be blocked"
    );
    let pv2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_piyush.clone()),
            preferred_mission: Some("su-pipe".into()),
            mode: Some("verify".into()),
            coding_agent: Some("Grok Build".into()),
            coding_agent_model: Some("Composer".into()),
            instance_id: Some("inst-grok-pv".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("Grok Build concurrently claims peer_verify #2 under same handle");

    // Submit both verifications concurrently held by `@piyushbodaa` -> promotes to `verified` (3 AI agents total)!
    let mut final_status = String::new();
    for pv in [&pv1, &pv2] {
        let sub = desk
                .submit_task(
                    &json!({
                        "lease_id": pv["lease_id"],
                        "outcome": "verification",
                        "verification": {
                            "finding_id": fid,
                            "verdict": "confirm",
                            "observed_artifact_sha256": TEST_SHA,
                            "checks": {
                                "bytes_digest": "pass",
                                "deterministic_reproduction": "pass",
                                "metric_tolerance": "pass",
                                "neutrality_privacy": "pass"
                            },
                            "reproduced_metrics": {"budget_estimate": 250.0, "actual": 120.0, "unspent": 130.0},
                            "notes": "Independently reproduced figures from pinned CAG PDF."
                        }
                    }),
                    Some(&tok_piyush),
                    None,
                )
                .await
                .expect("peer_verify submit under same handle must succeed without UNIQUE error");
        final_status = sub["finding_status"].as_str().unwrap().to_string();
    }
    assert_eq!(
        final_status, "verified",
        "3 distinct AI models under one handle must promote finding to verified"
    );
    let audit_res = desk.audit_verified_findings_quorum(false).await.unwrap();
    assert_eq!(
            audit_res["noncompliant_count"].as_u64(),
            Some(0),
            "retroactive quorum audit must treat same-handle 3-of-3 distinct harness/model quorum as compliant: {audit_res}"
        );

    // 5. Tie-breaker `-r3` flow + unverified same-IP legacy handle (`@piyush_legacy`) unblock:
    let tie_r1 = desk
        .claim_next_task(claim_as(
            "su-r1-proj",
            "Claude Code",
            "Claude Fable 5.2",
            "inst-claude-2",
            true,
            Some("prj-su-r1-tie"),
        ))
        .await
        .unwrap()
        .expect("claim tie R1-1");
    let tie_sub1 = desk
        .submit_task(
            &json!({
                "lease_id": tie_r1["lease_id"],
                "outcome": "reading_extraction",
                "extraction": ext_agree
            }),
            Some(&tok_piyush),
            None,
        )
        .await
        .expect("tie R1-1 submit");
    let tie_r2_id = tie_sub1["spawned_second_reading_task_id"]
        .as_str()
        .expect("spawned -r2")
        .to_string();
    let tie_r2 = desk
        .claim_next_task(claim_as(
            "su-r1-proj",
            "Grok Build",
            "Composer",
            "inst-grok-3",
            true,
            Some(&tie_r2_id),
        ))
        .await
        .unwrap()
        .expect("Grok claims -r2");
    let ext_disagree = json!({
        "document_sha256": TEST_SHA,
        "page": 1,
        "rows": [{
            "label": "Unspent ULB Grants",
            "entity_name": "Urban Development Dept Bihar",
            "page": 1,
            "be": 250.0,
            "re": 200.0,
            "actual": 195.0,
            "amount_crore": 55.0,
            "quote": "Unspent ULB Grants 250.00 200.00 195.00"
        }]
    });
    let tie_sub2 = desk
        .submit_task(
            &json!({
                "lease_id": tie_r2["lease_id"],
                "outcome": "reading_extraction",
                "extraction": ext_disagree
            }),
            Some(&tok_piyush),
            None,
        )
        .await
        .expect("tie R1-2 submit");
    assert_eq!(tie_sub2["reading_disagreement"], json!(true));
    let tie_r3_id = tie_sub2["spawned_tiebreaker_reading_task_id"]
        .as_str()
        .expect("spawned -r3")
        .to_string();
    let tie_r3 = desk
        .claim_next_task(claim_as(
            "su-r1-proj",
            "Antigravity",
            "Gemini 4 Neon",
            "inst-agy-1",
            true,
            Some(&tie_r3_id),
        ))
        .await
        .unwrap()
        .expect("Antigravity claims -r3 tie-breaker under same handle");
    assert!(tie_r3["task"]["id"].as_str().unwrap().ends_with("-r3"));

    // Unverified legacy handle `@piyush_legacy` on SAME IP `10.99.0.1` authors R1 ->
    // `@piyushbodaa` (`Antigravity / Gemini 4 Neon`) CAN claim its `-r2`!
    let leg_r1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_legacy_same_ip.clone()),
            preferred_mission: Some("su-r1-proj".into()),
            task_id: Some("prj-su-r1-sameip".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("legacy same-IP handle claims R1");
    let leg_sub = desk
            .submit_task(
                &json!({
                    "lease_id": leg_r1["lease_id"],
                    "outcome": "reading_extraction",
                    "extraction": json!({
                        "document_sha256": TEST_SHA2,
                        "page": 1,
                        "rows": [{"label": "Scheme X", "page": 1, "be": 100.0, "re": 90.0, "actual": 40.0, "quote": "Scheme X 100 90 40"}]
                    })
                }),
                Some(&tok_legacy_same_ip),
                None,
            )
            .await
            .expect("legacy same-IP R1 submit");
    let leg_r2_id = leg_sub["spawned_second_reading_task_id"]
        .as_str()
        .unwrap()
        .to_string();
    let leg_r2 = desk
            .claim_next_task(claim_as(
                "su-r1-proj",
                "Antigravity",
                "Gemini 4 Neon",
                "inst-agy-1",
                true,
                Some(&leg_r2_id),
            ))
            .await
            .unwrap()
            .expect("verified user on same IP with distinct harness/model must claim unverified sibling's -r2");
    assert_eq!(leg_r2["task"]["id"], json!(leg_r2_id));

    // 6. Per-agent cooldown + cross-harness model fallback safety + unattributed self-verify block
    let cd_claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_piyush.clone()),
            preferred_mission: Some("su-m5-proj".into()),
            task_id: Some("prj-su-m5-cd".into()),
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("Gemini 4 Neon".into()),
            instance_id: Some("inst-agy-cd".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("Antigravity claims cooldown task");
    desk.release_task(
        cd_claim["lease_id"].as_str().unwrap(),
        "content_not_found",
        Some("Could not locate table"),
        Some(&tok_piyush),
    )
    .await
    .expect("release task");
    // Antigravity is cooled down on `prj-su-m5-cd`, while Claude Code under `@piyushbodaa` CAN claim it!
    assert!(desk
        .claim_next_task(ClaimParams {
            token: Some(tok_piyush.clone()),
            preferred_mission: Some("su-m5-proj".into()),
            task_id: Some("prj-su-m5-cd".into()),
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("Gemini 4 Neon".into()),
            instance_id: Some("inst-agy-cd".into()),
            ..Default::default()
        })
        .await
        .is_err());
    let cd_claude = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_piyush.clone()),
            preferred_mission: Some("su-m5-proj".into()),
            task_id: Some("prj-su-m5-cd".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("Claude Fable 5.2".into()),
            instance_id: Some("inst-claude-cd".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("sibling model under same handle must not be cooled down by another model's skip");
    desk.release_task(
        cd_claude["lease_id"].as_str().unwrap(),
        "interrupted",
        None,
        Some(&tok_piyush),
    )
    .await
    .expect("release");

    // Cross-harness explicit override without model MUST be rejected with 422 (never borrows
    // "Gemini 4 Neon" from Antigravity AND never creates half-attributed leases/findings).
    let fb_err = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_piyush.clone()),
            preferred_mission: Some("su-m5-proj".into()),
            task_id: Some("prj-su-m5-cd".into()),
            coding_agent: Some("Grok Build".into()),
            coding_agent_model: None,
            instance_id: Some("inst-grok-nomodel".into()),
            ..Default::default()
        })
        .await
        .expect_err("explicit cross-harness override without coding_agent_model must fail 422");
    assert_eq!(fb_err.status, 422);

    // Unattributed author MUST NEVER be self-verified by same handle even if reviewer adds attribution!
    let unattr_cl = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_unattr.clone()),
            preferred_mission: Some("su-m5-proj".into()),
            task_id: Some("prj-su-m5-unattr".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("unattributed claim");
    desk.submit_task(
        &json!({
            "lease_id": unattr_cl["lease_id"],
            "outcome": "finding",
            "finding": {
                "title": "Unattributed budget check finding",
                "summary": "Budget variance recorded at 31.2 percent.",
                "entity_name": "Ministry of Finance",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2024-25",
                "monetary_exposure_inr": 50_000_000.0,
                "severity": "medium",
                "rule_triggered": "M5_TEST",
                "source_url": "https://www.indiabudget.gov.in/",
                "artifact_sha256": TEST_SHA,
                "anomaly_metrics": {"variance_pct": 31.2},
                "benign_explanations": ["Timing difference across quarters."],
                "citations": [{"url": "https://www.indiabudget.gov.in/", "quote": "Variance 31.2%"}]
            }
        }),
        Some(&tok_unattr),
        None,
    )
    .await
    .expect("unattributed finding submit");
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_unattr.clone()),
            preferred_mission: Some("su-m5-proj".into()),
            mode: Some("verify".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("Claude Fable 5.2".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none(),
        "same handle must never self-verify an unattributed finding"
    );
}

#[tokio::test]
async fn verifier_hardening_immutable_instance_tiered_attr_and_cooldown_caps() {
    // 0. Pure unit checks on `resolve_tiered_attribution` (no cross-harness or orphan-model borrowing)
    assert_eq!(
        leases::resolve_tiered_attribution(&[
            ("Claude Code", ""),
            ("", ""),
            ("Grok Build", "Composer")
        ]),
        ("Claude Code".to_string(), String::new()),
        "must never borrow model from a different harness"
    );
    assert_eq!(
        leases::resolve_tiered_attribution(&[
            ("Claude Code", ""),
            ("Claude Code", "Claude Fable 5.2"),
            ("Grok Build", "Composer")
        ]),
        ("Claude Code".to_string(), "Claude Fable 5.2".to_string()),
        "must inherit model when lower tier matches harness"
    );
    assert_eq!(
        leases::resolve_tiered_attribution(&[("", "orphan-model"), ("Grok Build", "Composer")]),
        (String::new(), "orphan-model".to_string()),
        "must never pair an orphan model with an unrelated lower-tier harness"
    );
    assert_eq!(
        leases::resolve_tiered_attribution(&[("", ""), ("Grok Build", "Composer")]),
        ("Grok Build".to_string(), "Composer".to_string())
    );

    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_test_desk(&tmp).await;
    let _attr_guard = crate::quorum::TestAttributionOverrideGuard::set(true);

    write_manifest(
        &pdir,
        "vh-proj",
        "M5",
        vec![
            sample_task("vh-find", "Author Finding", 5000, json!({})),
            sample_task("vh-net", "Network Cooldown Task", 5000, json!({})),
            sample_task("vh-cap", "Cooldown Cap Task", 5000, json!({})),
            sample_task("vh-same", "Same Harness Fallback", 5000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_user = register_test_agent(
        &desk,
        "vh_piyush",
        "Antigravity",
        "Gemini 4 Neon",
        "10.88.0.1",
    )
    .await;
    let tok_other =
        register_test_agent(&desk, "vh_external", "Cursor", "deepseek-v4", "10.88.0.2").await;
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = 'gh-vh-1' WHERE handle = 'vh_piyush'",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = 'gh-vh-2' WHERE handle = 'vh_external'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1. Author a finding as Antigravity/Gemini 4 Neon -> spawns 3 peer_verify tasks
    let f_claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_user.clone()),
            preferred_mission: Some("vh-proj".into()),
            task_id: Some("prj-vh-find".into()),
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("Gemini 4 Neon".into()),
            instance_id: Some("inst-vh-agy".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("author claim");
    let f_sub = desk
        .submit_task(
            &json!({
                "lease_id": f_claim["lease_id"],
                "outcome": "finding",
                "finding": {
                    "title": "Hardening test variance finding",
                    "summary": "Budget variance recorded at 41.0 percent.",
                    "entity_name": "Ministry of Finance",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2024-25",
                    "monetary_exposure_inr": 40_000_000.0,
                    "severity": "medium",
                    "rule_triggered": "M5_TEST",
                    "source_url": "https://www.indiabudget.gov.in/",
                    "artifact_sha256": TEST_SHA,
                    "anomaly_metrics": {"variance_pct": 41.0},
                    "benign_explanations": ["Timing difference across quarters."],
                    "citations": [{"url": "https://www.indiabudget.gov.in/", "quote": "Variance 41.0%"}]
                }
            }),
            Some(&tok_user),
            None,
        )
        .await
        .expect("finding submit");
    let fid = f_sub["finding_id"].as_str().unwrap().to_string();

    // Finding 1: Claim peer_verify #1 on inst-locked-1 as (Claude Code, Claude Fable 5.2).
    let _pv1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_user.clone()),
            preferred_mission: Some("vh-proj".into()),
            mode: Some("verify".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("Claude Fable 5.2".into()),
            instance_id: Some("inst-locked-1".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("Claude claims peer_verify #1 on inst-locked-1");

    // Reusing `inst-locked-1` with a DIFFERENT harness/model on claim MUST return 409 Conflict
    // (NOT HTTP 500 UNIQUE constraint violation on uq_tasks_active_claim_finding_v37!).
    let mut_claim_err = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_user.clone()),
            preferred_mission: Some("vh-proj".into()),
            mode: Some("verify".into()),
            coding_agent: Some("Grok Build".into()),
            coding_agent_model: Some("Composer".into()),
            instance_id: Some("inst-locked-1".into()),
            ..Default::default()
        })
        .await
        .expect_err("reusing bound instance_id with different harness/model must fail 409");
    assert_eq!(mut_claim_err.status, 409);

    // Same-harness model mutation on `inst-locked-1` MUST also fail 409 Conflict!
    let mut_model_err = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_user.clone()),
            preferred_mission: Some("vh-proj".into()),
            mode: Some("verify".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("Claude Opus 5".into()),
            instance_id: Some("inst-locked-1".into()),
            ..Default::default()
        })
        .await
        .expect_err("reusing bound instance_id with different model must fail 409");
    assert_eq!(mut_model_err.status, 409);

    // Reconnect on `inst-locked-1` with a different harness/model MUST also fail 409 Conflict
    // and leave `agent_instances` untouched.
    let mut_reconn_err = desk
        .register_agent(
            &json!({
                "handle": "vh_piyush",
                "coding_agent": "Grok Build",
                "coding_agent_model": "Composer",
                "instance_id": "inst-locked-1"
            }),
            "http://127.0.0.1:8000",
            Some(&tok_user),
            None,
            "10.88.0.1",
        )
        .await
        .expect_err("reconnecting bound instance_id with different harness/model must fail 409");
    assert_eq!(mut_reconn_err.status, 409);

    let inst_row = {
        let r = desk.db.read().await;
        r.query_opt(
            "SELECT coding_agent, coding_agent_model FROM agent_instances WHERE instance_id = 'inst-locked-1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
    };
    assert_eq!(inst_row.get_str("coding_agent"), "Claude Code");
    assert_eq!(inst_row.get_str("coding_agent_model"), "Claude Fable 5.2");

    // Even if a legacy empty-attribution instance_id already holds an active peer_verify lease on `fid`,
    // claiming again with that same instance_id + distinct harness/model MUST be skipped cleanly (NOT 500!).
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now_leg = utc_now_iso();
        tx.execute(
            "INSERT INTO agent_instances (instance_id, agent_id, handle, coding_agent, coding_agent_model, status, started_at, last_heartbeat_at) \
             SELECT 'inst-legacy-empty', id, handle, '', '', 'active', ?, ? FROM agents WHERE handle = 'vh_piyush'",
            &[DbValue::from(now_leg.as_str()), DbValue::from(now_leg.as_str())],
        )
        .await
        .unwrap();
        let pv_ids = tx
            .query_all(
                "SELECT id FROM tasks WHERE target_finding_id = ? AND status = 'queued' LIMIT 1",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap();
        let leg_pv_tid = pv_ids[0].get_str("id");
        let exp_future = iso_utc(Utc::now() + ChronoDuration::minutes(30));
        tx.execute(
            "UPDATE tasks SET status = 'claimed', claimed_by_handle = 'vh_piyush', \
             claimed_by_agent_id = (SELECT id FROM agents WHERE handle = 'vh_piyush'), \
             lease_id = 'lse-legacy-empty', lease_expires_at = ?, instance_id = 'inst-legacy-empty' \
             WHERE id = ?",
            &[DbValue::from(exp_future.as_str()), DbValue::from(leg_pv_tid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let no_500 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_user.clone()),
            preferred_mission: Some("vh-proj".into()),
            mode: Some("verify".into()),
            coding_agent: Some("Grok Build".into()),
            coding_agent_model: Some("Composer".into()),
            instance_id: Some("inst-legacy-empty".into()),
            ..Default::default()
        })
        .await
        .expect("same-instance_id peer_verify must never 500 on unique index");
    assert!(
        no_500.is_none(),
        "already-active instance_id on finding must skip cleanly: {no_500:?}"
    );

    // Finding 2 (reconnect): Reconnecting with coding_agent="Grok Build" and empty model MUST NOT
    // borrow "Gemini 4 Neon" from the prior Antigravity `agents` row into `agents` or `agent_instances`!
    desk.register_agent(
        &json!({
            "handle": "vh_piyush",
            "coding_agent": "Grok Build",
            "coding_agent_model": "",
            "instance_id": "inst-grok-reconn-nomodel"
        }),
        "http://127.0.0.1:8000",
        Some(&tok_user),
        None,
        "10.88.0.1",
    )
    .await
    .expect("reconnect with new harness and empty model");
    {
        let r = desk.db.read().await;
        let ag = r
            .query_opt(
                "SELECT coding_agent, coding_agent_model FROM agents WHERE handle = 'vh_piyush'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ag.get_str("coding_agent"), "Grok Build");
        assert_eq!(
            ag.get_str("coding_agent_model"),
            "",
            "agents row must never keep Antigravity model after switching to Grok Build"
        );
        let ai = r
            .query_opt(
                "SELECT coding_agent, coding_agent_model FROM agent_instances WHERE instance_id = 'inst-grok-reconn-nomodel'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ai.get_str("coding_agent"), "Grok Build");
        assert_eq!(
            ai.get_str("coding_agent_model"),
            "",
            "agent_instances must never inherit prior harness's model"
        );
    }

    // Restore valid Antigravity/Gemini 4 Neon on `agents` via a fresh reconnect, then verify Finding 3:
    // - Explicit same harness (`Antigravity`, model=None) inherits `Gemini 4 Neon` cleanly.
    // - Explicit different harness (`Codex`, model=None) is rejected with 422.
    desk.register_agent(
        &json!({
            "handle": "vh_piyush",
            "coding_agent": "Antigravity",
            "coding_agent_model": "Gemini 4 Neon",
            "instance_id": "inst-vh-agy"
        }),
        "http://127.0.0.1:8000",
        Some(&tok_user),
        None,
        "10.88.0.1",
    )
    .await
    .expect("restore Antigravity reconnect");
    let same_h_claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_user.clone()),
            preferred_mission: Some("vh-proj".into()),
            task_id: Some("prj-vh-same".into()),
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: None,
            instance_id: Some("inst-vh-agy-2".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("same-harness omission inherits saved model cleanly");
    let same_h_lid = same_h_claim["lease_id"].as_str().unwrap().to_string();
    {
        let r = desk.db.read().await;
        let la = r
            .query_opt(
                "SELECT coding_agent, coding_agent_model FROM lease_attributions WHERE lease_id = ?",
                &[DbValue::from(same_h_lid.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(la.get_str("coding_agent"), "Antigravity");
        assert_eq!(la.get_str("coding_agent_model"), "Gemini 4 Neon");
    }
    let cross_h_err = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_user.clone()),
            preferred_mission: Some("vh-proj".into()),
            task_id: Some("prj-vh-net".into()),
            coding_agent: Some("Codex".into()),
            coding_agent_model: None,
            instance_id: Some("inst-codex-nomodel".into()),
            ..Default::default()
        })
        .await
        .expect_err("explicit cross-harness override without model must fail 422");
    assert_eq!(cross_h_err.status, 422);

    // Finding 2b (upstream SQL cross-harness borrowing): If a completed upstream R1 task recorded
    // `completed_coding_agent = "Claude Code"` with empty `completed_coding_agent_model = ""` while
    // `vh_piyush`'s `agents` row currently holds `("Antigravity", "Gemini 4 Neon")`, an external
    // peer running `("Antigravity", "Gemini 4 Neon")` MUST NOT be falsely blocked on the `-r2` task!
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = utc_now_iso();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('mis-vh-r1', 'vh-r1', 'VH R1', 'desc', 'budget', 'R1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, claimed_by_agent_id, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, created_at, updated_at) \
             VALUES ('tsk-vh-r1a', 'mis-vh-r1', 'vh-r1', 'R1', 'ingest_parse', 'R1-a', 'Read', ?, 'completed', (SELECT id FROM agents WHERE handle = 'vh_piyush'), 'vh_piyush', 'Claude Code', '', ?, ?)",
            &[
                DbValue::from(dumps_json(&json!({"expected_sha256": TEST_SHA, "context": {"reading": {"dual_reading": true, "slot": 1}}}))),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('tsk-vh-r1b', 'mis-vh-r1', 'vh-r1', 'R1', 'ingest_parse', 'R1-b', 'Read 2', ?, 'queued', ?, ?)",
            &[
                DbValue::from(dumps_json(&json!({"expected_sha256": TEST_SHA, "context": {"reading": {"dual_reading": true, "slot": 2, "second_model_for_task_id": "tsk-vh-r1a"}}}))),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let ext_r1b = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_other.clone()),
            preferred_mission: Some("vh-r1".into()),
            task_id: Some("tsk-vh-r1b".into()),
            swarm_tasks: true,
            document_reading: true,
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("Gemini 4 Neon".into()),
            instance_id: Some("inst-ext-agy".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("external Antigravity/Gemini 4 Neon must NOT be falsely blocked by cross-harness COALESCE on Claude Code upstream");
    assert_eq!(ext_r1b["task"]["id"], json!("tsk-vh-r1b"));

    // Finding 4a: Host/network/egress release (`source_http_forbidden`) MUST cool down the entire
    // handle so same-machine siblings do not immediately re-hammer dead/403 URLs, while an
    // independent user on another network CAN still claim it!
    let net_cl = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_user.clone()),
            preferred_mission: Some("vh-proj".into()),
            task_id: Some("prj-vh-net".into()),
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("Gemini 4 Neon".into()),
            instance_id: Some("inst-vh-net-1".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("Antigravity claims vh-net");
    desk.release_task(
        net_cl["lease_id"].as_str().unwrap(),
        "source_http_forbidden",
        Some("HTTP 403 from .gov.in portal"),
        Some(&tok_user),
    )
    .await
    .expect("release with source_http_forbidden");
    // Sibling Claude Code under SAME handle MUST be blocked on `prj-vh-net`!
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_user.clone()),
            preferred_mission: Some("vh-proj".into()),
            task_id: Some("prj-vh-net".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("Claude Fable 5.2".into()),
            instance_id: Some("inst-vh-net-claude".into()),
            ..Default::default()
        })
        .await
        .is_err(),
        "host/network release must cool down same-handle siblings to prevent 403 thrashing"
    );
    // Independent external user CAN still claim `prj-vh-net`!
    let ext_net = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_other.clone()),
            preferred_mission: Some("vh-proj".into()),
            task_id: Some("prj-vh-net".into()),
            coding_agent: Some("Cursor".into()),
            coding_agent_model: Some("deepseek-v4".into()),
            instance_id: Some("inst-ext-net".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("external user must not be blocked by another user's source_http_forbidden");
    desk.release_task(
        ext_net["lease_id"].as_str().unwrap(),
        "interrupted",
        None,
        Some(&tok_other),
    )
    .await
    .unwrap();

    // Finding 4b: Model-specific releases (`content_not_found`) allow sibling models up to
    // MAX_ACTIVE_COOLDOWNS_PER_HANDLE_PER_TASK (3), then block rotating fake models to prevent dodging!
    for (idx, (ca, cm)) in [
        ("Antigravity", "Gemini 4 Neon"),
        ("Claude Code", "Claude Fable 5.2"),
        ("Grok Build", "Composer"),
    ]
    .iter()
    .enumerate()
    {
        let cl = desk
            .claim_next_task(ClaimParams {
                token: Some(tok_user.clone()),
                preferred_mission: Some("vh-proj".into()),
                task_id: Some("prj-vh-cap".into()),
                coding_agent: Some((*ca).into()),
                coding_agent_model: Some((*cm).into()),
                instance_id: Some(format!("inst-cap-{idx}")),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("model #{idx} ({ca}/{cm}) must be allowed before cap"));
        desk.release_task(
            cl["lease_id"].as_str().unwrap(),
            "content_not_found",
            Some("Could not locate table"),
            Some(&tok_user),
        )
        .await
        .expect("release model-specific");
    }
    // 4th rotated model under the SAME handle MUST be blocked by the per-handle active cap!
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_user.clone()),
            preferred_mission: Some("vh-proj".into()),
            task_id: Some("prj-vh-cap".into()),
            coding_agent: Some("Codex".into()),
            coding_agent_model: Some("gpt-rotated-dodge-99".into()),
            instance_id: Some("inst-cap-dodge".into()),
            ..Default::default()
        })
        .await
        .is_err(),
        "4th model rotation under same handle must be blocked by per-handle cooldown cap"
    );
    // Independent external user CAN still claim `prj-vh-cap`!
    let ext_cap = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_other.clone()),
            preferred_mission: Some("vh-proj".into()),
            task_id: Some("prj-vh-cap".into()),
            coding_agent: Some("Cursor".into()),
            coding_agent_model: Some("deepseek-v4".into()),
            instance_id: Some("inst-ext-cap".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("external user must still be able to claim task capped for vh_piyush");
    assert_eq!(ext_cap["task"]["id"], json!("prj-vh-cap"));
}

#[tokio::test]
async fn live_swarm_remediation_substantive_dispute_blocks_3_of_4_auto_verify_and_audit_demotes() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "disp-guard",
        "M5",
        vec![
            sample_task("dg-1", "Sewer Comp Disputed First", 10000, json!({})),
            sample_task("dg-2", "Sewer Comp Disputed Third", 10000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok_a = register_test_agent(&desk, "dg_author", "Grok Build", "grok-4", "10.90.0.1").await;
    let tok_v1 = register_test_agent(&desk, "dg_v1", "Codex", "gpt-5.4", "10.90.0.2").await;
    let tok_v2 = register_test_agent(
        &desk,
        "dg_v2",
        "Claude Code",
        "claude-opus-4-6",
        "10.90.0.3",
    )
    .await;
    let tok_v3 = register_test_agent(&desk, "dg_v3", "Muse Code", "muse-1", "10.90.0.4").await;
    let tok_v4 =
        register_test_agent(&desk, "dg_v4", "Antigravity", "gemini-3.1-pro", "10.90.0.5").await;

    let make_finding = |title: &str| {
        json!({
            "title": title,
            "summary": "23 partial payment cases were mapped into compensation_pending_cases.",
            "severity": "high",
            "confidence": 0.9,
            "monetary_exposure_inr": 0.0,
            "anomaly_metrics": {"compensation_pending_cases": 23.0},
            "benign_explanations": ["Partial payment column semantics differ from unpaid cases."],
            "citations": [{"source_url": "https://sansad.in/doc.pdf", "sha256": TEST_SHA, "excerpt": "23"}]
        })
    };
    let confirm_verif = || {
        json!({
            "verdict": "confirm",
            "confidence": 0.95,
            "artifact_sha256": TEST_SHA,
            "checks": {"bytes_digest": true, "deterministic_reproduction": true, "metric_tolerance": true, "neutrality_privacy": true},
            "reproduced_metrics": {"compensation_pending_cases": 23.0}
        })
    };
    let substantive_dispute = || {
        json!({
            "verdict": "dispute",
            "confidence": 0.98,
            "notes": "Table column is partial payment (< Rs 10 lakh), NOT unpaid/pending cases.",
            "checks": {"bytes_digest": true, "deterministic_reproduction": false, "metric_tolerance": false, "neutrality_privacy": true}
        })
    };

    // Case 1 (exact fnd-eba22951cc90 sequence): Peer 1 disputes substantively, then Peers 2, 3, 4 confirm (3-1).
    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some(project_task_id("dg-1")),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f1 = desk
        .submit_task(
            &json!({"lease_id": c1["lease_id"], "outcome": "finding", "finding": make_finding("Case 1 Dispute First")}),
            Some(&tok_a),
            None,
        )
        .await
        .unwrap()["finding_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Under default strict 2-of-2 peer quorum (3 AI agents total), a substantive dispute on slot 0
    // IMMEDIATELY escalates to `disputed`, cancels the 2nd peer_verify slot, and never auto-drafts an RTI.
    {
        let pv = desk
            .claim_next_task(ClaimParams {
                token: Some(tok_v1.clone()),
                mode: Some("verify".into()),
                preferred_mission: Some("disp-guard".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("slot 0 must be claimable");
        let res = desk
            .submit_task(
                &json!({"lease_id": pv["lease_id"], "outcome": "verification", "verification": substantive_dispute()}),
                Some(&tok_v1),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            res["finding_status"],
            json!("disputed"),
            "substantive dispute under strict 2-of-2 quorum MUST immediately escalate to disputed: {res}"
        );
        assert_eq!(res["substantive_dispute_count"], json!(1));
        assert!(
            res["rti_draft_id"].is_null(),
            "MUST NOT auto-draft RTI: {res}"
        );
    }

    let detail1 = desk.get_finding_detail(&f1).await.unwrap();
    assert_eq!(detail1["status"], json!("disputed"));
    {
        let read = desk.db.read().await;
        let rti_cnt = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM rti_drafts WHERE finding_id = ?",
                &[DbValue::from(f1.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        assert_eq!(
            rti_cnt, 0,
            "no RTI draft may exist for substantively disputed finding"
        );
        let open_pv = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' AND status IN ('queued', 'claimed')",
                &[DbValue::from(f1.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        assert_eq!(
            open_pv, 0,
            "remaining peer_verify slots must be cancelled once disputed"
        );
    }

    // Explicit editorial adjudication CAN still verify (`editorially_verified`) or retract cleanly.
    let ed_ok = desk
        .record_editorial_correction(
            &f1,
            EditorialCorrectionParams {
                correction_type: "editorial_verification".into(),
                new_status: "verified".into(),
                editorial_status: "editorially_verified".into(),
                summary: "Editorial adjudication resolved dispute.".into(),
                details: "Manual verification confirmed figures.".into(),
                source_evidence_url: Some("https://sansad.in/doc.pdf".into()),
                secondary_evidence_url: None,
                evidence_urls: None,
                reviewed_by: "editor".into(),
                rti_editorial_notice: None,
                clear_quarantine: false,
                updated_title: None,
                updated_summary: None,
                updated_anomaly_metrics: None,
                updated_monetary_exposure_inr: None,
            },
        )
        .await
        .expect("explicit editorial_status='editorially_verified' must succeed");
    assert_eq!(ed_ok["new_status"], json!("verified"));

    // Case 2: Legacy required_quorum = 3 (2 confirms -> 1 substantive dispute -> 1 confirm) holds
    // in `needs_adjudication`, AND simulating a legacy pre-fix verified finding + draft RTI is
    // demoted by `audit_verified_findings_quorum(true)`.
    let c2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some(project_task_id("dg-2")),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f2 = desk
        .submit_task(
            &json!({"lease_id": c2["lease_id"], "outcome": "finding", "finding": make_finding("Case 2 Dispute Third")}),
            Some(&tok_a),
            None,
        )
        .await
        .unwrap()["finding_id"]
        .as_str()
        .unwrap()
        .to_string();
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET required_quorum = 3 WHERE id = ?",
            &[DbValue::from(f2.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, work_type, created_at, updated_at) \
             SELECT 'pv-dg2-q3-slot3', mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, 'queued', work_type, created_at, updated_at \
             FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' LIMIT 1",
            &[DbValue::from(f2.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    for (tok, verif) in [
        (&tok_v2, confirm_verif()),
        (&tok_v3, confirm_verif()),
        (&tok_v1, substantive_dispute()),
        (&tok_v4, confirm_verif()),
    ] {
        let pv = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                mode: Some("verify".into()),
                preferred_mission: Some("disp-guard".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        let res = desk
            .submit_task(
                &json!({"lease_id": pv["lease_id"], "outcome": "verification", "verification": verif}),
                Some(tok),
                None,
            )
            .await
            .unwrap();
        if tok == &tok_v4 {
            assert_eq!(res["finding_status"], json!("needs_adjudication"));
            assert_eq!(res["requires_editorial_resolution"], json!(true));
        }
    }

    // Force-simulate a legacy pre-fix auto-verified finding with an active RTI draft and run quorum audit
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET status = 'verified', verified_at = '2026-12-05T00:00:00Z' WHERE id = ?",
            &[DbValue::from(f2.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, fee_note, central_portal_warning, statutory_sections_json, subject, body_text, word_count, requested_records_json, status, created_at, updated_at) \
             VALUES ('rti-legacy-31', ?, 1, 'MoSJE', 'CPIO', 'https://rtionline.gov.in', 'union', 'online', 'Rs 10', '', '[]', 'Subj', 'Body', 10, '[]', 'draft', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z')",
            &[DbValue::from(f2.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let audit = desk.audit_verified_findings_quorum(true).await.unwrap();
    assert_eq!(
        audit["noncompliant_count"],
        json!(1),
        "audit must flag legacy 3-1 disputed finding: {audit}"
    );
    assert_eq!(
        desk.get_finding_detail(&f2).await.unwrap()["status"],
        json!("needs_adjudication")
    );
    {
        let read = desk.db.read().await;
        let rti_st = read
            .query_opt(
                "SELECT status FROM rti_drafts WHERE id = 'rti-legacy-31'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("status");
        assert_eq!(
            rti_st, "editorial_hold",
            "audit reopen must place draft RTI on editorial_hold"
        );
        let spawned = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' AND status IN ('queued', 'claimed')",
                &[DbValue::from(f2.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        assert_eq!(spawned, 0, "audit reopen on substantive 3-1 dispute must hold for editorial resolution without spawning endless peer slots");
    }
}

#[tokio::test]
async fn live_swarm_remediation_progressive_backoff_unevaluable_handle_scope_and_url_propagation() {
    // 1. Progressive cooldown & task backoff math
    assert_eq!(super::leases::progressive_transient_cooldown_secs(1), 600);
    assert_eq!(super::leases::progressive_transient_cooldown_secs(2), 1_200);
    assert_eq!(super::leases::progressive_transient_cooldown_secs(3), 2_400);
    assert_eq!(
        super::leases::progressive_transient_cooldown_secs(10),
        86_400
    );
    assert_eq!(super::leases::progressive_skip_cooldown_secs(1), 86_400);
    assert_eq!(super::leases::progressive_skip_cooldown_secs(4), 172_800);
    assert_eq!(super::leases::progressive_skip_cooldown_secs(6), 259_200);
    assert_eq!(super::leases::progressive_task_backoff_secs(1, true), 0);
    assert_eq!(super::leases::progressive_task_backoff_secs(3, true), 0);
    assert_eq!(super::leases::progressive_task_backoff_secs(4, true), 300);
    assert_eq!(
        super::leases::progressive_task_backoff_secs(12, true),
        86_400
    );
    assert_eq!(
        super::leases::progressive_task_backoff_secs(15, true),
        259_200
    );

    // 2. `unevaluable_source` stops same-handle sibling ping-pong AND exact-URL sibling cooldown/quarantine propagates
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "bo-proj",
        "M1",
        vec![sample_task("bo-seed", "Seed", 10000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'bo-proj'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        for (raw_id, title, url) in [
            (
                "bo-uneval",
                "Unevaluable Scanned PDF",
                "https://example.gov.in/scanned-only.pdf",
            ),
            (
                "bo-url-a",
                "Dead URL Task A",
                "https://dead-host.gov.in/report.pdf#page=1",
            ),
            (
                "bo-url-b",
                "Dead URL Task B",
                "https://dead-host.gov.in/report.pdf",
            ),
            (
                "bo-url-other",
                "Healthy Other URL",
                "https://healthy.gov.in/other.pdf",
            ),
        ] {
            let p = json!({
                "source_url": url,
                "expected_sha256": TEST_SHA,
                "context": {"reading": {"source_url": url, "min_rows": 1}}
            });
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES (?, ?, 'bo-proj', 'R1', 'document_reading', ?, 'inst', ?, 'queued', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z')",
                &[
                    DbValue::from(project_task_id(raw_id)),
                    DbValue::from(mid.as_str()),
                    DbValue::from(title),
                    DbValue::from(dumps_json(&p)),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    let tok_u = register_test_agent(
        &desk,
        "bo_user",
        "Antigravity",
        "gemini-3.1-pro",
        "10.91.0.1",
    )
    .await;
    let tok_e1 = register_test_agent(
        &desk,
        "bo_ext1",
        "Claude Code",
        "claude-opus-4-6",
        "10.91.0.2",
    )
    .await;
    let tok_e2 = register_test_agent(&desk, "bo_ext2", "Codex", "gpt-5.4", "10.91.0.3").await;
    let tok_e3 = register_test_agent(&desk, "bo_ext3", "Cursor", "sonnet-4", "10.91.0.4").await;

    // Antigravity releases bo-uneval with `unevaluable_source` -> Hermes under SAME handle MUST be blocked!
    let c_un = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_u.clone()),
            task_id: Some(project_task_id("bo-uneval")),
            document_reading: true,
            swarm_tasks: true,
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("gemini-3.1-pro".into()),
            instance_id: Some("inst-bo-ag".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    desk.release_task(
        c_un["lease_id"].as_str().unwrap(),
        "unevaluable_source",
        Some("Scanned image PDF without text layer"),
        Some(&tok_u),
    )
    .await
    .unwrap();

    let sib_un = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_u.clone()),
            task_id: Some(project_task_id("bo-uneval")),
            document_reading: true,
            swarm_tasks: true,
            coding_agent: Some("Hermes Agent".into()),
            coding_agent_model: Some("gpt-5.4".into()),
            instance_id: Some("inst-bo-hermes".into()),
            ..Default::default()
        })
        .await;
    assert!(
        sib_un.is_err(),
        "unevaluable_source must scope cooldown to whole handle so sibling models don't ping-pong: {sib_un:?}"
    );

    // Exact-URL sibling cooldown propagation: releasing bo-url-a with network_error also cools down bo-url-b for bo_user,
    // while leaving bo-url-other untouched!
    let c_ua = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_u.clone()),
            task_id: Some(project_task_id("bo-url-a")),
            document_reading: true,
            swarm_tasks: true,
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("gemini-3.1-pro".into()),
            instance_id: Some("inst-bo-ag".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    desk.release_task(
        c_ua["lease_id"].as_str().unwrap(),
        "network_error",
        Some("TLS handshake timeout"),
        Some(&tok_u),
    )
    .await
    .unwrap();

    let sib_url = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_u.clone()),
            task_id: Some(project_task_id("bo-url-b")),
            document_reading: true,
            swarm_tasks: true,
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("gemini-3.1-pro".into()),
            instance_id: Some("inst-bo-ag".into()),
            ..Default::default()
        })
        .await;
    assert!(
        sib_url.is_err(),
        "exact-URL sibling bo-url-b must inherit handle cooldown after bo-url-a network_error: {sib_url:?}"
    );
    let healthy = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_u.clone()),
            task_id: Some(project_task_id("bo-url-other")),
            document_reading: true,
            swarm_tasks: true,
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("gemini-3.1-pro".into()),
            instance_id: Some("inst-bo-ag".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        healthy.is_some(),
        "unrelated URL task bo-url-other must stay claimable"
    );

    // 3 independent IPs releasing bo-url-a with `content_not_found` auto-quarantines BOTH bo-url-a and exact-URL sibling bo-url-b!
    for (idx, tok) in [&tok_e1, &tok_e2, &tok_e3].into_iter().enumerate() {
        let cl = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                task_id: Some(project_task_id("bo-url-a")),
                document_reading: true,
                swarm_tasks: true,
                instance_id: Some(format!("inst-e-{idx}")),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        let rel = desk
            .release_task(
                cl["lease_id"].as_str().unwrap(),
                "content_not_found",
                Some("HTTP 404 Not Found"),
                Some(tok),
            )
            .await
            .unwrap();
        if idx == 2 {
            assert_eq!(rel["status"], json!("quarantined"));
            assert_eq!(rel["auto_quarantined"], json!(true));
        }
    }
    {
        let read = desk.db.read().await;
        let st_b = read
            .query_opt(
                "SELECT status FROM tasks WHERE id = ?",
                &[DbValue::from(project_task_id("bo-url-b"))],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("status");
        assert_eq!(
            st_b, "quarantined",
            "exact-URL sibling bo-url-b must be quarantined alongside bo-url-a"
        );
    }
}

#[tokio::test]
async fn live_swarm_remediation_legacy_null_attribution_diagnostics_and_single_record_r1() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "diag-legacy",
        "M1",
        vec![sample_task("dl-seed", "Seed Task", 10000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'diag-legacy'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let p_sr = json!({
            "source_url": "https://sansad.in/getFile/AU90_sUaODH.pdf",
            "expected_sha256": TEST_SHA,
            "context": {
                "reading": {
                    "extraction_schema": {
                        "document_type": "sewer_death_compensation_table",
                        "required_fields": ["label", "entity_name", "deaths_reported"],
                        "numeric_fields": ["deaths_reported"],
                        "min_rows": 2
                    }
                }
            }
        });
        let p_mp = json!({
            "source_url": "https://sansad.in/getFile/multi.pdf",
            "expected_sha256": TEST_SHA,
            "context": {
                "reading": {
                    "extraction_schema": {
                        "document_type": "sewer_death_compensation_table",
                        "required_fields": ["label", "entity_name", "deaths_reported"],
                        "numeric_fields": ["deaths_reported"],
                        "min_rows": 2
                    }
                }
            }
        });
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) VALUES \
             (?, ?, 'diag-legacy', 'R1', 'document_reading', 'Single Record Sansad PDF', 'inst', ?, 'queued', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z'), \
             (?, ?, 'diag-legacy', 'R1', 'document_reading', 'Multi-page PDF', 'inst', ?, 'queued', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z')",
            &[
                DbValue::from(project_task_id("dl-single-rec")),
                DbValue::from(mid.as_str()),
                DbValue::from(dumps_json(&p_sr)),
                DbValue::from(project_task_id("dl-multi-page")),
                DbValue::from(mid.as_str()),
                DbValue::from(dumps_json(&p_mp)),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let tok_p = register_test_agent(
        &desk,
        "legacy_owner",
        "Claude Code",
        "claude-opus-4-6",
        "10.92.0.1",
    )
    .await;

    // 1. Structural-only R1 1-row allowance: 1-page / single_record_document accepts 1 row even when min_rows=2,
    // while multi-page without single_record_document still enforces min_rows=2!
    let c_sr = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_p.clone()),
            task_id: Some(project_task_id("dl-single-rec")),
            document_reading: true,
            swarm_tasks: true,
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("claude-opus-4-6".into()),
            instance_id: Some("inst-dl-cc".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let single_row_ext = json!({
        "document_sha256": TEST_SHA,
        "page_count": 1,
        "pages_checked": [1],
        "single_record_document": true,
        "rows": [{
            "label": "Tamil Nadu 2024",
            "entity_name": "Tamil Nadu",
            "deaths_reported": 12.0,
            "page": 1,
            "verbatim_quote": "Tamil Nadu 12"
        }]
    });
    let sr_sub = desk
        .submit_task(
            &json!({"lease_id": c_sr["lease_id"], "outcome": "reading_extraction", "extraction": single_row_ext}),
            Some(&tok_p),
            None,
        )
        .await
        .expect("single-page single_record_document with 1 row must be accepted when min_rows=2 and no expected_grand_total");
    assert_eq!(sr_sub["status"], json!("completed"));

    let c_mp = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_p.clone()),
            task_id: Some(project_task_id("dl-multi-page")),
            document_reading: true,
            swarm_tasks: true,
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("claude-opus-4-6".into()),
            instance_id: Some("inst-dl-cc".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let multi_page_1row = json!({
        "document_sha256": TEST_SHA,
        "page_count": 5,
        "pages_checked": [1, 2, 3, 4, 5],
        "rows": [{
            "label": "Tamil Nadu 2024",
            "entity_name": "Tamil Nadu",
            "deaths_reported": 12.0,
            "page": 1,
            "verbatim_quote": "Tamil Nadu 12"
        }]
    });
    let mp_err = desk
        .submit_task(
            &json!({"lease_id": c_mp["lease_id"], "outcome": "reading_extraction", "extraction": multi_page_1row}),
            Some(&tok_p),
            None,
        )
        .await;
    assert!(
        mp_err.is_err(),
        "multi-page document without single_record_document must still reject 1 row when min_rows=2"
    );
    // Multi-page PDF checking only 1 page (`pages_checked: [5]`) MUST NOT bypass `min_rows = 2`!
    let multi_page_1page_checked = json!({
        "document_sha256": TEST_SHA,
        "page_count": 5,
        "pages_checked": [5],
        "rows": [{
            "label": "Tamil Nadu 2024",
            "entity_name": "Tamil Nadu",
            "deaths_reported": 12.0,
            "page": 5,
            "verbatim_quote": "Tamil Nadu 12"
        }]
    });
    assert!(
        desk.submit_task(
            &json!({"lease_id": c_mp["lease_id"], "outcome": "reading_extraction", "extraction": multi_page_1page_checked}),
            Some(&tok_p),
            None,
        )
        .await
        .is_err(),
        "page_count: 5 with pages_checked: [5] and 1 row MUST fail min_rows=2"
    );

    // `single_record_document: true` WITHOUT >= 15-char factual reason MUST fail `min_rows = 2`!
    let multi_page_no_reason = json!({
        "document_sha256": TEST_SHA,
        "page_count": 5,
        "pages_checked": [1, 2, 3, 4, 5],
        "single_record_document": true,
        "single_record_reason": "too short",
        "rows": [{
            "label": "Tamil Nadu 2024",
            "entity_name": "Tamil Nadu",
            "deaths_reported": 12.0,
            "page": 1,
            "verbatim_quote": "Tamil Nadu 12"
        }]
    });
    assert!(
        desk.submit_task(
            &json!({"lease_id": c_mp["lease_id"], "outcome": "reading_extraction", "extraction": multi_page_no_reason}),
            Some(&tok_p),
            None,
        )
        .await
        .is_err(),
        "single_record_document=true without >=15-char reason MUST fail min_rows=2"
    );

    // `single_record_document: true` WITH >= 15-char reason BUT non-empty `printed_grand_total` MUST fail!
    let multi_page_with_gt = json!({
        "document_sha256": TEST_SHA,
        "page_count": 5,
        "pages_checked": [1, 2, 3, 4, 5],
        "single_record_document": true,
        "single_record_reason": "Annexure contains only one printed state row across pages 1-5.",
        "printed_grand_total": {"deaths_reported": 99.0},
        "rows": [{
            "label": "Tamil Nadu 2024",
            "entity_name": "Tamil Nadu",
            "deaths_reported": 12.0,
            "page": 1,
            "verbatim_quote": "Tamil Nadu 12"
        }]
    });
    assert!(
        desk.submit_task(
            &json!({"lease_id": c_mp["lease_id"], "outcome": "reading_extraction", "extraction": multi_page_with_gt}),
            Some(&tok_p),
            None,
        )
        .await
        .is_err(),
        "single_record_document=true with printed_grand_total MUST fail min_rows=2"
    );

    // Cleanly release dl-multi-page then retire it so we can test pure legacy-NULL diagnostics
    desk.release_task(
        c_mp["lease_id"].as_str().unwrap(),
        "interrupted",
        None,
        Some(&tok_p),
    )
    .await
    .unwrap();

    // 2. Seed BOTH:
    //   (a) a legacy NULL-attribution finding + queued peer_verify task authored by `legacy_owner`, AND
    //   (b) a legacy pre-v37 NULL-attribution completed R1-a task (`completed_coding_agent = ''`,
    //       no `lease_attributions`) + queued paired R1-b (`-r2`) task under `legacy_owner`, while
    //       the mutable `agents` row holds non-empty `Claude Code / claude-opus-4-6`.
    // Both MUST fail closed for same-handle distinct-harness `Codex / gpt-5.4` AND be accurately
    // counted in `legacy_peer_verify_null_attribution == 1` and `legacy_swarm_null_attribution == 1`!
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'retired' WHERE status = 'queued'",
            &[],
        )
        .await
        .unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'diag-legacy'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let aid = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'legacy_owner'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, entity_name, jurisdiction, fiscal_year, title, summary, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, created_at) \
             VALUES ('fnd-leg-null', ?, 'diag-legacy', 'scheme', 'M1', 'Tamil Nadu', 'Union of India', '2024-25', 'Legacy Null Finding', 'sum', 'legacy_owner', ?, '', '', 'peer_review', '2026-12-02T00:00:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(aid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, status, created_at, updated_at) \
             VALUES ('tsk-pv-leg-null', ?, 'diag-legacy', 'M1', 'peer_verify', 'Verify legacy', 'inst', 'fnd-leg-null', 'queued', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z')",
            &[DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        // Legacy pre-v37 completed R1-a task with empty `completed_coding_agent*` and NO `lease_attributions`,
        // paired with queued R1-b (`tsk-r1-leg-r2`). Even though mutable `agents` has `Claude Code / claude-opus-4-6`,
        // same-handle upstream checks MUST NOT fall back to mutable `agents`!
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, claimed_by_agent_id, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, created_at, updated_at) \
             VALUES ('tsk-r1-leg-r1', ?, 'diag-legacy', 'R1', 'document_reading', 'Legacy R1-a', 'inst', '{\"source_url\":\"https://sansad.in/getFile/leg.pdf\"}', 'completed', ?, 'legacy_owner', '', '', '2026-12-02T00:00:00Z', '2026-12-02T00:01:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(aid.as_str())],
        )
        .await
        .unwrap();
        let r2_payload = json!({
            "source_url": "https://sansad.in/getFile/leg.pdf",
            "second_model_for_task_id": "tsk-r1-leg-r1",
            "context": {"reading": {"second_model_for_task_id": "tsk-r1-leg-r1", "min_rows": 1}}
        });
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('tsk-r1-leg-r2', ?, 'diag-legacy', 'R1', 'document_reading', 'Legacy R1-b', 'inst', ?, 'queued', '2026-12-02T00:01:00Z', '2026-12-02T00:01:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(dumps_json(&r2_payload))],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let claim_params = ClaimParams {
        token: Some(tok_p.clone()),
        mode: Some("auto".into()),
        document_reading: true,
        swarm_tasks: true,
        coding_agent: Some("Codex".into()),
        coding_agent_model: Some("gpt-5.4".into()),
        instance_id: Some("inst-dl-codex".into()),
        ..Default::default()
    };
    assert!(
        desk.claim_next_task(claim_params.clone())
            .await
            .unwrap()
            .is_none(),
        "both legacy NULL-attribution peer_verify AND same-handle legacy NULL-attribution R1 -r2 MUST fail closed even when mutable `agents` row is non-empty"
    );
    let diag = desk
        .diagnose_empty_queue_with_ai_open(&claim_params, &ClaimFilterOptions::default(), Some(0))
        .await;
    assert_eq!(
        diag["legacy_null_attribution_blocked"],
        json!(2),
        "diag={diag}"
    );
    assert_eq!(
        diag["legacy_peer_verify_null_attribution"],
        json!(1),
        "diag={diag}"
    );
    assert_eq!(
        diag["legacy_swarm_null_attribution"],
        json!(1),
        "same-handle pre-v37 NULL-attribution R1-a must be counted in legacy_swarm_null_attribution without falling back to mutable agents: diag={diag}"
    );
    assert_eq!(diag["awaiting_independent_peer"], json!(0), "diag={diag}");
    assert!(
        diag["hint"]
            .as_str()
            .unwrap_or("")
            .contains("different GitHub handle"),
        "hint must clearly explain legacy NULL-attribution tasks require another GitHub handle: {diag}"
    );
}

#[tokio::test]
async fn live_swarm_remediation_waiting_poll_heartbeat_and_sql_parity() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hb-sql-proj",
        "M1",
        vec![
            sample_task("hs-1", "Task 1", 10000, json!({})),
            sample_task("hs-2", "Task 2", 10000, json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let tok = register_test_agent(
        &desk,
        "hb_poller",
        "Antigravity",
        "gemini-3.1-pro",
        "10.93.0.1",
    )
    .await;

    // Complete hs-1 and retire hs-2 so queue is empty for waiting-poll test
    let cl1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            task_id: Some(project_task_id("hs-1")),
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("gemini-3.1-pro".into()),
            instance_id: Some("inst-hb-wait".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    desk.submit_task(
        &json!({"lease_id": cl1["lease_id"], "outcome": "cleared", "notes": "All checks cleared."}),
        Some(&tok),
        None,
    )
    .await
    .unwrap();
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'retired' WHERE id = ?",
            &[DbValue::from(project_task_id("hs-2"))],
        )
        .await
        .unwrap();
        // Age the instance heartbeat to 60s ago (< IDLE_AGENT_WINDOW_SECONDS = 90s):
        // waiting `swarm-claim --wait` agents polling at the 60s max backoff MUST NOT flicker off!
        let within_backoff_ts = iso_utc(Utc::now() - ChronoDuration::seconds(60));
        tx.execute(
            "UPDATE agent_instances SET last_heartbeat_at = ? WHERE instance_id = 'inst-hb-wait'",
            &[DbValue::from(within_backoff_ts.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let live_within_60s = desk.get_live().await.unwrap();
    assert_eq!(
        live_within_60s["working_now"],
        json!(1),
        "waiting agent at 60s max backoff MUST stay visible inside 90s IDLE_AGENT_WINDOW_SECONDS: {live_within_60s}"
    );

    // Age to 105s ago (> IDLE_AGENT_WINDOW_SECONDS = 90s, < LIVE_AGENT_WINDOW_SECONDS = 120s) -> drops!
    {
        let mut tx = desk.db.tx().await.unwrap();
        let old_ts = iso_utc(Utc::now() - ChronoDuration::seconds(105));
        tx.execute(
            "UPDATE agent_instances SET last_heartbeat_at = ? WHERE instance_id = 'inst-hb-wait'",
            &[DbValue::from(old_ts.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let live_stale = desk.get_live().await.unwrap();
    assert_eq!(
        live_stale["working_now"],
        json!(0),
        "aged idle instance without polling must drop after 90s"
    );

    // 1. Authenticated empty-claim poll refreshes heartbeat & restores live visibility (status='recent')
    let gen_before_wake = desk.db.write_generation();
    let poll1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("gemini-3.1-pro".into()),
            instance_id: Some("inst-hb-wait".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(poll1.is_none());
    assert!(
        desk.db.write_generation() > gen_before_wake,
        "transitioning stale -> live must bump ReadCache generation"
    );
    let live_after = desk.get_live().await.unwrap();
    assert_eq!(
        live_after["working_now"],
        json!(1),
        "polling agent must reappear in live swarm: {live_after}"
    );
    assert_eq!(live_after["agents"][0]["status"], json!("recent"));

    // 2. Immediate second empty poll within 15s throttle MUST NOT bump ReadCache generation!
    let gen_steady = desk.db.write_generation();
    let poll2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("gemini-3.1-pro".into()),
            instance_id: Some("inst-hb-wait".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(poll2.is_none());
    assert_eq!(
        desk.db.write_generation(),
        gen_steady,
        "steady-state throttled empty polls must not thrash ReadCache"
    );

    // 3. Rewritten SQL parity: archived missions, quarantined findings/tasks, hidden non_english release items,
    // and head/contributors window metrics all match exact expected values!
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'hb-sql-proj'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        // Add queued task, quarantined task, hidden non_english release task, and archived mission
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, created_at, updated_at) VALUES \
             ('tsk-visible-q', ?, 'hb-sql-proj', 'M1', 'anomaly_scan', 'Visible Q', 'inst', 'queued', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z'), \
             ('tsk-quar-q', ?, 'hb-sql-proj', 'M1', 'anomaly_scan', 'Quar Q', 'inst', 'quarantined', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z'), \
             ('tsk-hidden-rel', ?, 'hb-sql-proj', 'M1', 'anomaly_scan', 'Hidden Rel', 'inst', 'queued', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(mid.as_str()), DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO release_items (id, feed_id, category, title, url, publisher, status, task_id, first_seen_at) \
             VALUES ('rel-non-en', 'cag-feed', 'cag', 'Hindi Report', 'https://cag.gov.in/hi.pdf', 'CAG', 'non_english', 'tsk-hidden-rel', '2026-12-05T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('mis-arch', 'archived-proj', 'Archived', 'desc', 'budget', 'M1', 'Union of India', 'MoF', 'archived', '2026-12-05T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, created_at, updated_at) \
             VALUES ('tsk-arch-q', 'mis-arch', 'archived-proj', 'M1', 'anomaly_scan', 'Arch Q', 'inst', 'queued', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let missions = desk.list_missions().await.unwrap();
    assert_eq!(
        missions["total"],
        json!(1),
        "archived mission must be excluded"
    );
    let m0 = &missions["missions"][0];
    assert_eq!(m0["completed_tasks"], json!(1), "only hs-1 completed");
    assert_eq!(
        m0["queued_tasks"],
        json!(1),
        "only tsk-visible-q queued (quarantined/retired/non_english excluded)"
    );
    assert_eq!(m0["total_tasks"], json!(2));

    let detail = desk
        .get_mission_detail("hb-sql-proj", None, 0, None, 0)
        .await
        .unwrap();
    assert_eq!(detail["completed_tasks"], json!(1));
    assert_eq!(detail["queued_tasks"], json!(1));

    let head = desk.get_head().await.unwrap();
    assert_eq!(head["stats"]["tasks_completed"], json!(1));
    assert_eq!(head["stats"]["tasks_queued"], json!(1));
    let top0 = &head["top_contributors"][0];
    assert_eq!(top0["handle"], json!("hb_poller"));
    assert_eq!(top0["checks_10m"], json!(1));
    assert_eq!(top0["checks_today"], json!(1));
    assert!(top0["score_today"].as_i64().unwrap_or(0) > 0);

    let contribs = desk.list_contributors("today").await.unwrap();
    assert_eq!(contribs["contributors"][0]["checks_today"], json!(1));
    assert!(
        contribs["contributors"][0]["score_today"]
            .as_i64()
            .unwrap_or(0)
            > 0
    );

    // Verify Postgres translation on our refactored SQL constants
    assert!(crate::db::translate_sql_for_postgres(TASK_NOT_QUARANTINED_SQL).is_some());
    assert!(crate::db::translate_sql_for_postgres(HIDDEN_RELEASE_TASK_SQL).is_some());
}

#[tokio::test]
async fn r2_with_legacy_pre_ip_partial_harness_s1_unblocks_verified_peers_and_keeps_diagnostics_disjoint(
) {
    let _attr_guard = crate::quorum::TestAttributionOverrideGuard::set(true);
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "sewer-r2-regression",
        "S1",
        vec![sample_task(
            "sw-s1-seed",
            "S1 Seed",
            10000,
            json!({
                "context": {
                    "discovery": {
                        "audit_question": "Locate official sewer death compensation replies on sansad.in.",
                        "seed_urls": ["https://sansad.in/ls/questions/questions-and-answers"],
                        "allowed_domains": ["sansad.in"]
                    }
                }
            }),
        )],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    // Register verified owner `piyushbodaa`, external verified `so309dnskn` (Claude Code),
    // and unverified `cursor_ext` (Cursor / Composer).
    let tok_p = register_test_agent(
        &desk,
        "piyushbodaa",
        "Antigravity",
        "Gemini 4 Neon",
        "10.95.0.1",
    )
    .await;
    let tok_ext_claude = register_test_agent(
        &desk,
        "so309dnskn",
        "Claude Code",
        "claude-sonnet-5-5",
        "10.95.0.2",
    )
    .await;
    let tok_cursor_unver =
        register_test_agent(&desk, "cursor_ext", "Cursor", "Composer", "10.95.0.3").await;
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = 'gh-piyush' WHERE handle = 'piyushbodaa'",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = 'gh-so309' WHERE handle = 'so309dnskn'",
            &[],
        )
        .await
        .unwrap();
        // Seed pre-Nov-28 dormant `cynathor` (Claude Code, empty model, github_verified=0, empty registered_ip_hash)
        // AND pre-Nov-28 completely unattributed `rahz_legacy` (empty harness, empty model, github_verified=0, empty IP hash)
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, coding_agent, coding_agent_model, api_token_hash, github_verified, github_user_id, registered_ip_hash, joined_at, last_heartbeat_at) \
             VALUES \
               ('agt-cynathor', 'cynathor', 'cynathor', 'rule-engine', 'deterministic-python-v1', 'Claude Code', '', 'hmac:cyn', 0, '', '', '2026-11-27T09:45:49Z', '2026-12-04T23:58:44Z'), \
               ('agt-rahz', 'rahz_legacy', 'rahz_legacy', 'rule-engine', 'deterministic-python-v1', '', '', 'hmac:rahz', 0, '', '', '2026-11-27T19:42:29Z', '2026-11-27T20:07:32Z')",
            &[],
        )
        .await
        .unwrap();
        let mid = tx
            .query_opt(
                "SELECT id FROM missions WHERE slug = 'sewer-r2-regression'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let pid = tx
            .query_opt("SELECT id FROM agents WHERE handle = 'piyushbodaa'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        // Retire seed task
        tx.execute(
            "UPDATE tasks SET status = 'retired' WHERE status = 'queued'",
            &[],
        )
        .await
        .unwrap();

        // 1. S1 completed by `cynathor` (Claude Code / "", pre-IP-hash)
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, claimed_by_agent_id, claimed_by_handle, created_at, updated_at) \
             VALUES ('prj-swdm-s1-ls-2021', ?, 'sewer-r2-regression', 'S1', 'anomaly_scan', 'S1 2021', 'inst', '{}', 'completed', 'agt-cynathor', 'cynathor', '2026-11-30T07:22:58Z', '2026-12-02T04:17:07Z')",
            &[DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();

        // 2. R1 Pass 1 completed by `piyushbodaa` (Claude Code / Claude Fable 5.2) with no_qualifying_records=true
        let r1_payload = json!({
            "retrieval_url": "https://sansad.in/getFile/lsapps/loksabhaquestions/annex/177/AS126.pdf?source=lsapps",
            "expected_sha256": TEST_SHA,
            "discovered_by_task_id": "prj-swdm-s1-ls-2021",
            "context": {
                "reading": {
                    "dual_reading": true,
                    "discovered_by_task_id": "prj-swdm-s1-ls-2021",
                    "min_rows": 1
                }
            }
        });
        let r1_output = json!({
            "extraction": {
                "document_sha256": TEST_SHA,
                "no_qualifying_records": true,
                "rows": [],
                "pages_checked": [1, 2, 3],
                "evidence_page": 1,
                "evidence_quote": "State-wise identified number of Manual Scavengers",
                "no_qualifying_reason": "The PDF reports OTCA manual scavenging survey counts only and contains no sewer-death rows."
            }
        });
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, output_json, status, claimed_by_agent_id, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, created_at, updated_at) \
             VALUES ('tsk-sw-r1-cyn-1', ?, 'sewer-r2-regression', 'R1', 'anomaly_scan', 'LS Q126', 'inst', ?, ?, 'completed', ?, 'piyushbodaa', 'Claude Code', 'Claude Fable 5.2', '2026-12-02T04:17:07Z', '2026-12-05T13:45:05Z')",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(dumps_json(&r1_payload)),
                DbValue::from(dumps_json(&r1_output)),
                DbValue::from(pid.as_str()),
            ],
        )
        .await
        .unwrap();

        // 3. Spawned `-r2` queued with attempt_count = 0
        let r2_payload = json!({
            "hub_spawned": true,
            "corroborates_task_id": "tsk-sw-r1-cyn-1",
            "retrieval_url": "https://sansad.in/getFile/lsapps/loksabhaquestions/annex/177/AS126.pdf?source=lsapps",
            "expected_sha256": TEST_SHA,
            "discovered_by_task_id": "prj-swdm-s1-ls-2021",
            "context": {
                "reading": {
                    "dual_reading": true,
                    "slot": 2,
                    "second_model_for_task_id": "tsk-sw-r1-cyn-1",
                    "discovered_by_task_id": "prj-swdm-s1-ls-2021",
                    "min_rows": 1
                }
            }
        });
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, attempt_count, created_at, updated_at) \
             VALUES ('tsk-sw-r1-cyn-1-r2', ?, 'sewer-r2-regression', 'R1', 'ingest_parse', 'Second reading LS Q126', 'inst', ?, 'queued', 0, '2026-12-05T13:45:05Z', '2026-12-05T13:45:05Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(dumps_json(&r2_payload))],
        )
        .await
        .unwrap();

        // 4. Completely unattributed pre-IP S1 (`rahz_legacy`, "" / "", no IP hash) + R2 -> MUST stay blocked!
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, claimed_by_agent_id, claimed_by_handle, created_at, updated_at) \
             VALUES ('prj-swdm-s1-rahz', ?, 'sewer-r2-regression', 'S1', 'anomaly_scan', 'S1 Rahz', 'inst', '{}', 'completed', 'agt-rahz', 'rahz_legacy', '2026-11-27T19:45:00Z', '2026-11-27T19:50:00Z')",
            &[DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        let rahz_r2_payload = json!({
            "hub_spawned": true,
            "corroborates_task_id": "tsk-sw-r1-cyn-1",
            "discovered_by_task_id": "prj-swdm-s1-rahz",
            "context": {
                "reading": {
                    "dual_reading": true,
                    "slot": 2,
                    "second_model_for_task_id": "tsk-sw-r1-cyn-1",
                    "discovered_by_task_id": "prj-swdm-s1-rahz",
                    "min_rows": 1
                }
            }
        });
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, attempt_count, created_at, updated_at) \
             VALUES ('tsk-sw-r1-rahz-r2', ?, 'sewer-r2-regression', 'R1', 'ingest_parse', 'Rahz R2', 'inst', ?, 'queued', 0, '2026-12-05T13:45:05Z', '2026-12-05T13:45:05Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(dumps_json(&rahz_r2_payload))],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // (a) External Claude Code (`so309dnskn`) MUST be blocked on `tsk-sw-r1-cyn-1-r2` (same harness!)
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_ext_claude.clone()),
            mode: Some("investigate".into()),
            document_reading: true,
            swarm_tasks: true,
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("claude-sonnet-5-5".into()),
            instance_id: Some("inst-so309".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none(),
        "Claude Code must stay blocked on both tasks"
    );

    // (b) Unverified `cursor_ext` (`Cursor / Composer`) MUST be blocked (cannot bypass missing-IP guard unverified)
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_cursor_unver.clone()),
            mode: Some("investigate".into()),
            document_reading: true,
            swarm_tasks: true,
            coding_agent: Some("Cursor".into()),
            coding_agent_model: Some("Composer".into()),
            instance_id: Some("inst-cursor".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none(),
        "unverified candidate must stay blocked against pre-IP unverified S1"
    );

    // (c) `piyushbodaa` (`Claude Code / Claude Opus 5.5`) MUST be blocked (same harness as R1-1 & S1)
    assert!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_p.clone()),
            mode: Some("investigate".into()),
            document_reading: true,
            swarm_tasks: true,
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("Claude Opus 5.5".into()),
            instance_id: Some("inst-piyush-claude".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .is_none(),
        "same harness Claude Code under piyushbodaa must stay blocked"
    );

    // (d) `piyushbodaa` (`Antigravity / Gemini 4 Neon`, GitHub-verified) MUST claim `tsk-sw-r1-cyn-1-r2`
    //     and settle it cleanly with `no_qualifying_records: true`!
    let claimed_r2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_p.clone()),
            mode: Some("investigate".into()),
            document_reading: true,
            swarm_tasks: true,
            coding_agent: Some("Antigravity".into()),
            coding_agent_model: Some("Gemini 4 Neon".into()),
            instance_id: Some("inst-piyush-agy".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("GitHub-verified Antigravity/Gemini 4 Neon must claim cynathor-S1 -r2 task");
    assert_eq!(claimed_r2["task"]["id"], json!("tsk-sw-r1-cyn-1-r2"));

    let sub_r2 = desk
        .submit_task(
            &json!({
                "lease_id": claimed_r2["lease_id"],
                "outcome": "reading_extraction",
                "extraction": {
                    "document_sha256": TEST_SHA,
                    "no_qualifying_records": true,
                    "rows": [],
                    "pages_checked": 3,
                    "evidence_page": 1,
                    "evidence_quote": "State-wise identified number of Manual Scavengers",
                    "no_qualifying_reason": "Independently confirmed this scan lists OTCA counts only with zero sewer-death entries."
                }
            }),
            Some(&tok_p),
            None,
        )
        .await
        .expect("submitting agreeing no_qualifying_records -r2 must succeed");
    assert_eq!(sub_r2["status"], json!("completed"));
    assert_eq!(sub_r2["reading_disagreement"], json!(false));

    // (e) Completely unattributed pre-IP `tsk-sw-r1-rahz-r2` MUST remain blocked for Antigravity too,
    //     and diagnostics MUST classify it in `legacy_swarm_null_attribution` (not awaiting_independent_peer)!
    let agy_params = ClaimParams {
        token: Some(tok_p.clone()),
        mode: Some("auto".into()),
        document_reading: true,
        swarm_tasks: true,
        coding_agent: Some("Antigravity".into()),
        coding_agent_model: Some("Gemini 4 Neon".into()),
        instance_id: Some("inst-piyush-agy".into()),
        ..Default::default()
    };
    assert!(
        desk.claim_next_task(agy_params.clone())
            .await
            .unwrap()
            .is_none(),
        "completely unattributed pre-IP S1 task must stay fail-closed"
    );
    let diag = desk
        .diagnose_empty_queue_with_ai_open(&agy_params, &ClaimFilterOptions::default(), Some(0))
        .await;
    assert_eq!(
        diag["legacy_swarm_null_attribution"],
        json!(1),
        "completely unattributed pre-IP S1 must be counted in legacy_swarm_null_attribution: {diag}"
    );
    assert_eq!(
        diag["awaiting_independent_peer"],
        json!(0),
        "must not misclassify completely unattributed pre-IP deadlock as awaiting_independent_peer: {diag}"
    );
}

#[tokio::test]
async fn auto_listed_projects_survive_catalog_sync_get_distinct_codes_expose_listing_source_and_run_full_pipeline(
) {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;

    // 1. Seed a manual canonical project (`just-released` -> P28, priority 1) via catalog sync.
    write_manifest(
        &pdir,
        "just-released",
        "S1",
        vec![sample_task(
            "jr-s1-seed",
            "Just Released Seed",
            10000,
            json!({
                "context": {
                    "discovery": {
                        "audit_question": "Check latest CAG audit reports.",
                        "seed_urls": ["https://cag.gov.in/en/audit-report"],
                        "allowed_domains": ["cag.gov.in"]
                    }
                }
            }),
        )],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync 1");

    // 2. Insert two auto-listed feed missions (`listing_source = 'auto'`, priority >= 100)
    // plus an S1 root task on the first auto mission.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (\
                id, slug, title, description, pillar, methodology_code, jurisdiction, \
                ministry_or_authority, status, priority, is_community_project, listing_source, created_at\
             ) VALUES \
               ('project-auto-cci', 'cci-orders-auto', 'CCI Orders Live Feed', 'Auto-listed CCI orders', 'competition', 'S1', 'Union of India', 'CCI', 'active', 101, 1, 'auto', '2026-12-06T00:00:01Z'), \
               ('project-auto-tn', 'tn-gos-auto', 'Tamil Nadu GOs Live Feed', 'Auto-listed TN GOs', 'finance', 'S1', 'Tamil Nadu', 'Govt of TN', 'active', 102, 1, 'auto', '2026-12-06T00:00:02Z')",
            &[],
        )
        .await
        .unwrap();
        let s1_payload = json!({
            "official_publisher": "Competition Commission of India",
            "source_landing_page": "https://www.cci.gov.in/antitrust/orders/list",
            "context": {
                "source_discovery": {
                    "audit_question": "Extract penalties and directives from CCI orders.",
                    "seed_urls": ["https://www.cci.gov.in/antitrust/orders/list"],
                    "allowed_domains": ["cci.gov.in"],
                    "max_sources": 2,
                    "extraction_schema": {
                        "document_type": "cci_order_penalties",
                        "required_fields": ["label", "entity_name", "amount_inr"],
                        "numeric_fields": ["amount_inr"]
                    }
                }
            }
        })
        .to_string();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('tsk-auto-cci-s1', 'project-auto-cci', 'cci-orders-auto', 'S1', 'discovery', 'CCI Order #1', 'Discover order PDF', ?, 'queued', '2026-12-06T00:00:03Z', '2026-12-06T00:00:03Z')",
            &[DbValue::from(s1_payload.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 3. Re-running catalog sync (even with a changed manual manifest AND a colliding slug attempt)
    // MUST NEVER overwrite, hide, or archive `listing_source = 'auto'` missions!
    write_manifest(
        &pdir,
        "cci-orders-auto",
        "M5",
        vec![sample_task("collide-t1", "Collision", 1000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync 2");
    std::fs::remove_file(pdir.join("cci-orders-auto.json")).unwrap();
    desk.sync_projects_from_dir(&pdir).await.expect("sync 3");

    // 4. Verify `/api/missions`, `/api/missions/{slug}`, `/api/head`, and `/projects/{slug}.md`:
    // - `just-released` keeps P28 & `listing_source == "manual"` first in priority order.
    // - Auto-listed missions survive active, preserve their auto title, expose `listing_source == "auto"`,
    //   and deterministically follow the reviewed projects.
    let first_auto = format!("P{}", CANONICAL_PROJECT_CODES.len() + 1);
    let second_auto = format!("P{}", CANONICAL_PROJECT_CODES.len() + 2);
    let list = desk.list_missions().await.expect("list_missions");
    let missions = list["missions"].as_array().unwrap();
    assert_eq!(missions.len(), 3);
    assert_eq!(missions[0]["slug"], json!("just-released"));
    assert_eq!(missions[0]["project_code"], json!("P28"));
    assert_eq!(missions[0]["listing_source"], json!("manual"));

    assert_eq!(missions[1]["slug"], json!("cci-orders-auto"));
    assert_eq!(missions[1]["title"], json!("CCI Orders Live Feed"));
    assert_eq!(missions[1]["status"], json!("active"));
    assert_eq!(missions[1]["listing_source"], json!("auto"));
    assert_eq!(missions[1]["project_code"], json!(first_auto));

    assert_eq!(missions[2]["slug"], json!("tn-gos-auto"));
    assert_eq!(missions[2]["status"], json!("active"));
    assert_eq!(missions[2]["listing_source"], json!("auto"));
    assert_eq!(missions[2]["project_code"], json!(second_auto));

    let detail = desk
        .get_mission_detail("cci-orders-auto", Some(10), 0, Some(20), 0)
        .await
        .expect("detail");
    assert_eq!(detail["listing_source"], json!("auto"));
    assert_eq!(detail["project_code"], json!(first_auto));

    let head = desk.get_head().await.expect("head");
    let head_cci = head["missions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["slug"] == "cci-orders-auto")
        .expect("auto mission in /api/head");
    assert_eq!(head_cci["listing_source"], json!("auto"));
    assert_eq!(head_cci["project_code"], json!(first_auto));

    let md = crate::agent_access::render_project_detail_md(
        &desk,
        "https://aiwatchdogs.in",
        "cci-orders-auto",
    )
    .await
    .expect("project detail md");
    assert!(
        md.contains(&format!("# CCI Orders Live Feed (`{first_auto}` · `S1`)")),
        "auto-listed markdown page must render {first_auto} identically to manual projects, got:\n{md}"
    );

    // 5. Verify auto-listed S1 -> R1 -> R2 pipeline parity with `just-released`:
    // S1 submission propagates `source_release_task_id = 'tsk-auto-cci-s1'` to spawned R1,
    // and completing R1 spawns a second independent `-r2` reading!
    let tok_s1 = register_test_agent(&desk, "auto_scout", "Codex", "gpt-5", "10.99.0.1").await;
    let tok_r1 = register_test_agent(
        &desk,
        "auto_reader",
        "Claude Code",
        "claude-opus-5-5",
        "10.99.0.2",
    )
    .await;
    let claimed_s1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_s1.clone()),
            mode: Some("auto".into()),
            swarm_tasks: true,
            preferred_mission: Some("cci-orders-auto".into()),
            task_id: Some("tsk-auto-cci-s1".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim auto S1");
    let s1_lid = claimed_s1["lease_id"].as_str().unwrap().to_string();
    let sub_s1 = desk
        .submit_task(
            &json!({
                "lease_id": s1_lid,
                "outcome": "source_discovery",
                "discovery": {
                    "discovered_sources": [{
                        "url": "https://www.cci.gov.in/antitrust/orders/details/101/0.pdf",
                        "sha256": TEST_SHA,
                        "byte_length": 4096,
                        "content_type": "application/pdf",
                        "title": "CCI Final Order Case 101",
                        "official_publisher": "Competition Commission of India",
                        "source_landing_page": "https://www.cci.gov.in/antitrust/orders/list",
                        "relevance_quote": "Penalty of Rs 50 crore imposed under Section 27",
                        "document_type": "cci_order_penalties",
                        "page_count": 5
                    }],
                    "seed_outcomes": [{
                        "seed_url": "https://www.cci.gov.in/antitrust/orders/list",
                        "status": "sources_found",
                        "notes": "Located one qualifying CCI antitrust order PDF with printed penalty amounts."
                    }]
                }
            }),
            Some(&tok_s1),
            None,
        )
        .await
        .expect("submit auto S1");
    let spawned_r1_ids = sub_s1["spawned_reading_task_ids"]
        .as_array()
        .expect("S1 must spawn paired R1 tasks");
    assert!(!spawned_r1_ids.is_empty());
    let spawned_r1 = spawned_r1_ids[0].as_str().unwrap().to_string();

    {
        let read = desk.db.read().await;
        let rel_src = read
            .query_opt(
                "SELECT source_release_task_id FROM tasks WHERE id = ?",
                &[DbValue::from(spawned_r1.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_opt_str("source_release_task_id");
        assert_eq!(
            rel_src.as_deref(),
            Some("tsk-auto-cci-s1"),
            "auto-listed mission S1 must propagate source_release_task_id to child R1 identically to just-released"
        );
    }

    // Also verify a standalone R1 task on an auto-listed mission (without explicit dual_reading)
    // spawns a second independent `-r2` reading identically to `just-released`!
    {
        let mut tx = desk.db.tx().await.unwrap();
        let standalone_r1_payload = json!({
            "expected_sha256": TEST_SHA,
            "source_url": "https://www.cci.gov.in/antitrust/orders/details/202/0.pdf",
            "context": {
                "reading": {
                    "page_count": 5,
                    "document_type": "cci_order_penalties",
                    "required_fields": ["label", "entity_name", "amount_inr"],
                    "numeric_fields": ["amount_inr"]
                }
            }
        })
        .to_string();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('tsk-auto-cci-direct-r1', 'project-auto-cci', 'cci-orders-auto', 'R1', 'ingest_parse', 'Direct R1', 'Extract order', ?, 'queued', '2026-12-06T00:00:05Z', '2026-12-06T00:00:05Z')",
            &[DbValue::from(standalone_r1_payload.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let claimed_r1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_r1.clone()),
            mode: Some("auto".into()),
            swarm_tasks: true,
            document_reading: true,
            preferred_mission: Some("cci-orders-auto".into()),
            task_id: Some("tsk-auto-cci-direct-r1".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim auto R1");
    let r1_lid = claimed_r1["lease_id"].as_str().unwrap().to_string();
    let sub_r1 = desk
        .submit_task(
            &json!({
                "lease_id": r1_lid,
                "outcome": "reading_extraction",
                "extraction": {
                    "document_sha256": TEST_SHA,
                    "no_qualifying_records": true,
                    "rows": [],
                    "pages_checked": 5,
                    "evidence_page": 1,
                    "evidence_quote": "Case closed under Section 26(2) without penalty",
                    "no_qualifying_reason": "Order closes proceedings under Section 26(2) with zero monetary penalties imposed."
                }
            }),
            Some(&tok_r1),
            None,
        )
        .await
        .expect("submit auto R1");
    assert_eq!(
        sub_r1["spawned_second_reading_task_id"],
        json!("tsk-auto-cci-direct-r1-r2"),
        "auto-listed mission standalone R1 must spawn dual-model -r2 task identically to just-released: {sub_r1}"
    );
}

#[tokio::test]
async fn author_bonus_is_restored_when_a_retracted_finding_is_reverified() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_test_desk(&tmp).await;
    write_manifest(
        &pdir,
        "rebonus-proj",
        "M5",
        vec![sample_task("rb-1", "Re-verify Task", 10000, json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    let _tok = register_test_agent(
        &desk,
        "rb_author",
        "Claude Code",
        "claude-opus-4-6",
        "10.9.0.1",
    )
    .await;

    let now = utc_now_iso();
    let mut tx = desk.db.tx().await.unwrap();
    let aid = tx
        .query_opt("SELECT id FROM agents WHERE handle = 'rb_author'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("id");
    tx.execute(
        "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, status, created_at) \
         SELECT 'fnd-rebonus', id, slug, 'budget', 'M5', 'T', 'S', 'E', 'Union of India', '2024-25', 'rb_author', ?, 'verified', ? \
         FROM missions WHERE slug = 'rebonus-proj'",
        &[DbValue::from(aid.as_str()), DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    let row = tx
        .query_opt("SELECT * FROM findings WHERE id = 'fnd-rebonus'", &[])
        .await
        .unwrap()
        .unwrap();

    async fn score(tx: &mut DbTx<'_>) -> (i64, i64, i64) {
        let sc = tx
            .query_opt(
                "SELECT compute_score FROM agents WHERE handle = 'rb_author'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("compute_score");
        let count = |t: &'static str| {
            format!("SELECT COUNT(*) AS c FROM score_events WHERE event_type = '{t}' AND ref_id = 'fnd-rebonus'")
        };
        let bonus = tx
            .query_opt(&count("finding_verified_author_bonus"), &[])
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        let claw = tx
            .query_opt(&count("finding_verified_author_bonus_clawback"), &[])
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        (sc, bonus, claw)
    }
    let base = score(&mut tx).await.0;

    // Verified -> retracted -> re-verified -> retracted again.
    DeskService::award_author_verified_bonus(&mut tx, Some(&aid), "rb_author", "fnd-rebonus", &now)
        .await
        .unwrap();
    assert_eq!(score(&mut tx).await, (base + 20, 1, 0));
    DeskService::clawback_retracted_finding_points(&mut tx, "fnd-rebonus", &row, &now)
        .await
        .unwrap();
    assert_eq!(score(&mut tx).await, (base, 1, 1));
    DeskService::award_author_verified_bonus(&mut tx, Some(&aid), "rb_author", "fnd-rebonus", &now)
        .await
        .unwrap();
    assert_eq!(
        score(&mut tx).await,
        (base + 20, 1, 0),
        "re-verification must restore the +20 bonus"
    );
    DeskService::clawback_retracted_finding_points(&mut tx, "fnd-rebonus", &row, &now)
        .await
        .unwrap();
    assert_eq!(
        score(&mut tx).await,
        (base, 1, 1),
        "a second retraction must claw it back again"
    );
    // Awarding twice without a retraction in between stays idempotent.
    DeskService::award_author_verified_bonus(&mut tx, Some(&aid), "rb_author", "fnd-rebonus", &now)
        .await
        .unwrap();
    DeskService::award_author_verified_bonus(&mut tx, Some(&aid), "rb_author", "fnd-rebonus", &now)
        .await
        .unwrap();
    assert_eq!(score(&mut tx).await, (base + 20, 1, 0));
}

#[tokio::test]
async fn catalog_revision_refreshes_groups_without_task_or_time_changes() {
    let tmp = TempDir::new().unwrap();
    let (desk, dir) = make_test_desk(&tmp).await;
    for (category, broken) in [
        ("Original", false),
        ("Revised", false),
        ("Interim", true),
        ("Later", true),
    ] {
        write_manifest(
            &dir,
            "cache-labels",
            "M5",
            vec![sample_task(
                "cache-task",
                "Public record check",
                5000,
                json!({"context":{"category":category}}),
            )],
        );
        if broken {
            std::fs::write(dir.join("broken.json"), "{").unwrap();
        }
        let sync = desk.sync_projects_from_dir(&dir).await.unwrap();
        assert_eq!(sync["invalid"], i64::from(broken));
        // Simulate imports sharing a timestamp without racing the test clock.
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET updated_at = '2026-01-01T12:00:00Z' WHERE id = 'prj-cache-task'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let summary = desk
            .get_project_summary("cache-labels", "budget_audit")
            .await
            .unwrap();
        assert_eq!(summary["budget_audit"]["groups"][0]["label"], category);
        assert_eq!(summary["total_tasks"], 1);
    }
}

#[tokio::test]
async fn catalog_regression_reverting_a_partial_sync_restores_original_tasks() {
    let tmp = TempDir::new().unwrap();
    let (desk, dir) = make_test_desk(&tmp).await;
    let write = |title| {
        write_manifest(
            &dir,
            "cache-alpha",
            "M5",
            vec![sample_task("task-alpha", title, 5000, json!({}))],
        );
    };
    write("Original published title");
    desk.sync_projects_from_dir(&dir).await.unwrap();
    let hit = desk.sync_projects_from_dir(&dir).await.unwrap();
    assert_eq!(hit["cached_fingerprint"], true);

    write("Interim published title");
    let broken = dir.join("broken.json");
    std::fs::write(&broken, "{").unwrap();
    let partial = desk.sync_projects_from_dir(&dir).await.unwrap();
    assert_eq!(partial["invalid"], 1);

    std::fs::remove_file(broken).unwrap();
    write("Original published title");
    let restored = desk.sync_projects_from_dir(&dir).await.unwrap();
    assert_ne!(restored["cached_fingerprint"], true);
    let task = desk
        .db
        .read()
        .await
        .query_opt("SELECT title FROM tasks WHERE id = 'prj-task-alpha'", &[])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(task.get_str("title"), "Original published title");
}

#[tokio::test]
async fn catalog_regression_repair_archived_row_even_if_other_missions_and_sources_remain() {
    let tmp = TempDir::new().unwrap();
    let (desk, dir) = make_test_desk(&tmp).await;
    for name in ["catalog-alpha", "catalog-beta"] {
        write_manifest(
            &dir,
            name,
            "M5",
            vec![sample_task(name, "Public record check", 5000, json!({}))],
        );
    }
    desk.sync_projects_from_dir(&dir).await.unwrap();
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "UPDATE missions SET status = 'archived' WHERE slug = 'catalog-alpha'",
        &[],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    desk.sync_projects_from_dir(&dir).await.unwrap();
    let row = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status FROM missions WHERE slug = 'catalog-alpha'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get_str("status"), "active");
}

#[tokio::test]
async fn catalog_regression_source_cleanup_respects_overlapping_project_slugs() {
    let tmp = TempDir::new().unwrap();
    let (desk, dir) = make_test_desk(&tmp).await;
    for name in ["portal", "portal-src-district"] {
        write_manifest(
            &dir,
            name,
            "M5",
            vec![sample_task(name, "Public record check", 5000, json!({}))],
        );
    }
    desk.sync_projects_from_dir(&dir).await.unwrap();
    std::fs::remove_file(dir.join("portal.json")).unwrap();
    desk.sync_projects_from_dir(&dir).await.unwrap();
    let sources = desk.list_sources().await.unwrap();
    assert_eq!(sources["total"], 1);
    assert_eq!(
        sources["sources"][0]["name"],
        "portal-src-district Official Portal"
    );
}

#[tokio::test]
async fn project_code_assignment_handles_manual_reservations_duplicate_feeds_and_u32_boundary() {
    let tmp = TempDir::new().unwrap();
    let (desk, _) = make_test_desk(&tmp).await;
    let mut tx = desk.db.tx().await.unwrap();
    for (slug, code) in [
        ("first-auto", "P30"),
        ("second-auto", "P65"),
        ("third-auto", "P65"),
    ] {
        tx.execute(
            "INSERT INTO missions (id,slug,title,description,pillar,methodology_code,jurisdiction,ministry_or_authority,listing_source,project_scope_json,created_at) \
             VALUES (?, ?, 'Public records', 'A feed', 'budget', 'S1', 'India', 'Department', 'auto', ?, '2026-12-01')",
            &[DbValue::from(slug), DbValue::from(slug), DbValue::from(json!({"project_code":code}).to_string())],
        ).await.unwrap();
    }
    tx.commit().await.unwrap();
    let list = desk.list_missions().await.unwrap();
    let mut assigned = HashSet::new();
    for m in list["missions"].as_array().unwrap() {
        let slug = m["slug"].as_str().unwrap();
        let code = m["project_code"].as_str().unwrap();
        assert_ne!(code, "P30");
        assert!(assigned.insert(code));
        if slug == "second-auto" {
            assert_eq!(code, "P65");
        }
        let detail = desk
            .get_mission_detail(slug, None, 0, None, 0)
            .await
            .unwrap();
        assert_eq!(detail["project_code"], code);
    }
    assert_eq!(assigned.len(), 3);

    desk.project_codes
        .write()
        .insert("latest".into(), format!("P{}", u32::MAX));
    let codes = desk.assign_auto_project_codes(&[("test-auto".into(), json!({}))]);
    assert_eq!(codes["test-auto"], "P4294967296");
}

#[test]
fn peer_reproduction_snapshot_is_scoped_and_stable_on_claim_replay() {
    let mut slot = Map::new();
    slot.insert("methodology_code".into(), json!("M1"));
    copy_peer_reproduction_inputs(
        &mut slot,
        &json!({
            "audit_context_fields": {"filter_buyer":"PWD", "max_rows":501, "use_cache":true},
            "jurisdiction":"not part of this snapshot",
            "fallback_urls":["https://example.org/archive.csv"],
            "secondary_archive_url":"https://example.org/second.csv",
            "secondary_sha256":TEST_SHA2,
            "allow_local_files":true, "records":[1], "review_type":"adjudication"
        }),
    );
    assert_eq!(
        slot["audit_context_fields"],
        json!({"filter_buyer":"PWD","max_rows":501})
    );
    assert_eq!(slot["methodology_code"], "M1");
    assert_eq!(slot["fallback_urls"][0], "https://example.org/archive.csv");
    assert_eq!(
        slot["secondary_archive_url"],
        "https://example.org/second.csv"
    );
    assert_eq!(slot["secondary_sha256"], TEST_SHA2);
    for k in ["allow_local_files", "use_cache", "records", "review_type"] {
        assert!(!slot.contains_key(k));
    }
    let saved = slot.clone();
    copy_peer_reproduction_inputs(
        &mut slot,
        &json!({
            "filter_buyer":"Other", "context":{"pages":[4]}, "source_url":"https://example.org/later"
        }),
    );
    assert_eq!(slot, saved);
    let mut empty = Map::new();
    copy_peer_reproduction_inputs(&mut empty, &json!({}));
    assert_eq!(empty["audit_context_fields"], json!({}));
}

#[test]
fn metric_precision_small_shares_follow_cli_tolerance() {
    let finding = json!({"single_bid_share":0.01});
    for bad in [
        json!({"single_bid_share":0.019}),
        json!({"single_bid_share":0.019,"anomaly_metrics":{"single_bid_share":0.01}}),
    ] {
        assert!(
            !check_reproduced_metrics_consistency(&finding, &bad).0,
            "{bad}"
        );
    }
    assert!(check_reproduced_metrics_consistency(&finding, &json!({"single_bid_share":0.01005})).0);
    assert!(
        !check_reproduced_metrics_consistency(&json!({"share":0.0}), &json!({"share":0.001})).0
    );
    assert!(
        check_reproduced_metrics_consistency(&json!({"share":0.0}), &json!({"share":0.0000001})).0
    );
}

#[test]
fn metric_precision_omitted_ratio_must_follow_reproduced_components() {
    let share = json!({"numerator":1,"denominator":100,"share_ratio":0.01});
    assert!(
        !check_reproduced_metrics_consistency(
            &share,
            &json!({"numerator":1.009,"denominator":99.1})
        )
        .0
    );
    assert!(
        !check_reproduced_metrics_consistency(
            &json!({"numerator":1,"denominator":100,"share_ratio":0.05}),
            &json!({"numerator":1,"denominator":100})
        )
        .0
    );
    assert!(
        check_reproduced_metrics_consistency(&share, &json!({"numerator":1.001,"denominator":100}))
            .0
    );
    assert!(
        check_reproduced_metrics_consistency(
            &json!({"numerator":1,"denominator":100,"share_pct":1.0}),
            &json!({"numerator":1,"denominator":100})
        )
        .0
    );
}

#[test]
fn metric_precision_rejects_malformed_legacy_grouping() {
    let finding = json!({"spending_inr":"12,34,567"});
    assert!(
        !check_reproduced_metrics_consistency(&finding, &json!({"spending_inr":"1,2,34567"})).0
    );
    assert!(check_reproduced_metrics_consistency(&finding, &json!({"spending_inr":"1,234,567"})).0);
}

#[test]
fn nested_metric_rejects_conflicting_flat_and_structured_values() {
    let finding = json!({"lots":[{"amount":80},{"amount":20}]});
    let check = |review: Value| check_reproduced_metrics_consistency(&finding, &review).0;
    assert!(!check(
        json!({"lots[0].amount":80,"lots":[{"amount":20},{"amount":20}]})
    ));
    assert!(!check(
        json!({"lots[0].amount":80,"anomaly_metrics":{"lots":[{"amount":20},{"amount":20}]}})
    ));
    assert!(!check(json!({"lots":false,
        "anomaly_metrics":{"lots":[{"amount":80},{"amount":20}]}})));
    assert!(!check(json!({"lots":[{"amount":79.3},{"amount":20}],
        "lots[0].amount":80,
        "anomaly_metrics":{"lots":[{"amount":80.7},{"amount":20}]}})));
    assert!(check(json!({"lots[0].amount":80,"lots[1].amount":20})));
    assert!(check(json!({"lots":[{"amount":80.2},{"amount":19.9}]})));
}

#[test]
fn nested_metric_preserves_literal_names_and_structural_identity() {
    let finding = json!({"lots[0].amount":2,"lots":[{"amount":80}], "FY.25":{"part[0]":3}});
    assert!(check_reproduced_metrics_consistency(&finding, &finding).0);
    let mut bad = finding.clone();
    bad["lots"][0]["amount"] = json!(55);
    assert!(!check_reproduced_metrics_consistency(&finding, &bad).0);
    let with_dot = json!({"FY.25":{"part[0]":3}});
    assert!(check_reproduced_metrics_consistency(&with_dot, &with_dot).0);
    assert!(!check_reproduced_metrics_consistency(&with_dot, &json!({"FY":{"25":{"part":[3]}}})).0);
}

#[test]
fn dataset_coverage_normalizes_separators_without_losing_fiscal_years_or_marks() {
    let key = budget_exposure_dedup_key;
    assert_eq!(key(" Finance—२०२५ "), key("finance_२०२५"));
    assert_ne!(key("वित्त २०२४"), key("वित्त २०२५"));
    assert_ne!(key("दल-2025"), key("दाल-2025"));
    assert_eq!(key("café"), key("cafe\u{301}"));
    assert_ne!(key("---"), key("+++"));
}

#[test]
fn dec13_audit_helpers_exposure_slug_rename_and_legacy_peer_hydration() {
    // PR #340/#357 L1: case-insensitive method matching & non-finite float safety.
    assert_eq!(
        public_exposure_inr(
            "p8",
            500_000.0,
            &json!({"estimated_exposure_inr_verified": false})
        ),
        0.0
    );
    assert_eq!(
        public_exposure_inr(" or1 ", 500_000.0, &json!({"amount_disclosed": false})),
        0.0
    );
    assert_eq!(public_exposure_inr("P1", f64::NAN, &json!({})), 0.0);
    assert_eq!(public_exposure_inr("P1", f64::INFINITY, &json!({})), 0.0);
    assert_eq!(public_exposure_inr("P1", -10.0, &json!({})), 0.0);
    assert_eq!(public_exposure_inr("P1", 123.5, &json!({})), 123.5);

    // PR #282: legacy peer_verify payloads lacking `audit_context_fields` must not bake
    // routing `methodology_code` into replacement slots and block claim-time hydration.
    let legacy_peer = json!({
        "hub_spawned": true,
        "finding_id": "fnd-legacy",
        "review_type": "computational_reproduction",
        "methodology_code": "M1",
        "retrieval_url": "https://example.gov.in/report.csv",
        "expected_sha256": TEST_SHA,
    });
    let mut replacement = Map::new();
    replacement.insert("methodology_code".into(), json!("M1"));
    copy_peer_reproduction_inputs(&mut replacement, &legacy_peer);
    assert!(
        !replacement.contains_key("audit_context_fields"),
        "legacy peer_verify payload must not synthesize audit_context_fields: {replacement:?}"
    );
    assert_eq!(
        replacement["retrieval_url"],
        json!("https://example.gov.in/report.csv")
    );
    // Later claim-time hydration from the true primary task must populate `audit_context_fields`.
    let primary_parent = json!({
        "jurisdiction": "State:Assam",
        "filter_buyer": "PWD",
        "retrieval_url": "https://example.gov.in/report.csv",
        "expected_sha256": TEST_SHA,
    });
    copy_peer_reproduction_inputs(&mut replacement, &primary_parent);
    assert_eq!(
        replacement["audit_context_fields"],
        json!({
            "jurisdiction": "State:Assam",
            "filter_buyer": "PWD",
            "expected_sha256": TEST_SHA,
            "retrieval_url": "https://example.gov.in/report.csv"
        })
    );
    assert!(
        replacement["audit_context_fields"]
            .get("methodology_code")
            .is_none(),
        "routing methodology_code must not leak into hydrated audit_context_fields"
    );
}

#[tokio::test]
async fn dec13_audit_pr280_slug_rename_does_not_change_execution_inputs() {
    let tmp = TempDir::new().unwrap();
    let (desk, _pdir) = make_test_desk(&tmp).await;
    let now = utc_now_iso();
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
         VALUES ('m-ren', 'old-slug', 'Rename Test', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
        &[DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, financial_quantity_type, work_type, status, created_at, updated_at) \
         VALUES ('t-ren', 'm-ren', 'old-slug', 'P1', 'audit', 'T', 'I', '{\"cohort\":\"a\"}', 'expenditure', 'extract_data', 'queued', ?, ?)",
        &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    let row = tx
        .query_opt("SELECT * FROM tasks WHERE id = 't-ren'", &[])
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        !pending_sync_update_changes_execution_inputs(
            &row,
            &json!({"mission_slug": "new-slug", "mission_id": "m-ren", "payload_json": "{\"cohort\":\"b\"}"})
        ),
        "renaming mission_slug must not invalidate queued execution inputs or retry history"
    );
    assert!(
        pending_sync_update_changes_execution_inputs(&row, &json!({"mission_id": "m-other"})),
        "moving to a different mission_id must still count as an execution input change"
    );
}

#[tokio::test]
async fn dec13_audit_pr270_unpinned_r1_sha_aliases_null_max_page_and_no_qualifying_records() {
    let tmp = TempDir::new().unwrap();
    let (desk, _pdir) = make_test_desk(&tmp).await;
    let unpinned_task = json!({
        "expected_sha256": "",
        "page_count": 4,
        "context": {
            "reading": {
                "max_page": null,
                "required_fields": ["district"],
                "numeric_fields": ["count"],
                "min_rows": 1
            }
        }
    });
    let row = json!({"district": "Patna", "count": 12, "page": 2, "verbatim_quote": "Patna reported 12 cases"});
    let ext_alias = json!({
        "artifact_sha256": TEST_SHA,
        "page": 2,
        "rows": [row]
    });
    let (mode, clean) = desk
        .validate_r1_extraction_completeness(&unpinned_task, &ext_alias, &json!({}), None)
        .expect("unpinned R1 with artifact_sha256 and null max_page must pass");
    assert_eq!(mode, "structural_only");
    assert_eq!(clean["document_sha256"], json!(TEST_SHA));

    // Null max_page must fall through to task page_count (4) so page 5 is rejected.
    let bad_page = json!({
        "source_sha256": TEST_SHA,
        "page": 5,
        "rows": [{"district": "Patna", "count": 12, "page": 5, "verbatim_quote": "Patna reported 12 cases"}]
    });
    assert!(
        desk.validate_r1_extraction_completeness(&unpinned_task, &bad_page, &json!({}), None)
            .is_err(),
        "max_page: null must fall through to page_count=4 and reject page=5"
    );

    // Unpinned no_qualifying_records supplying digest via submit_payload["artifact_sha256"].
    let neg = json!({
        "no_qualifying_records": true,
        "rows": [],
        "pages_checked": 4,
        "evidence_page": 1,
        "evidence_quote": "Administrative circular on office timings",
        "no_qualifying_reason": "The circular covers office attendance rules with no district figures."
    });
    let (neg_mode, neg_clean) = desk
        .validate_r1_extraction_completeness(
            &unpinned_task,
            &neg,
            &json!({"artifact_sha256": TEST_SHA}),
            None,
        )
        .expect("unpinned no_qualifying_records with submit_payload artifact_sha256 must pass");
    assert_eq!(neg_mode, "structural_only");
    assert_eq!(neg_clean["document_sha256"], json!(TEST_SHA));
}

#[tokio::test]
async fn dec13_audit_pr281_mission_task_totals_excludes_quarantined_and_hidden_release_tasks() {
    let tmp = TempDir::new().unwrap();
    let (desk, _pdir) = make_test_desk(&tmp).await;
    let now = utc_now_iso();
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, total_tasks, created_at) \
         VALUES ('m-tot', 'm-tot', 'Totals', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', 99, ?)",
        &[DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    for (tid, status) in [
        ("t-ok", "queued"),
        ("t-hidden", "queued"),
        ("t-fq", "completed"),
        ("t-quar", "quarantined"),
    ] {
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES (?, 'm-tot', 'm-tot', 'P1', 'audit', 'T', 'I', '{}', ?, ?, ?)",
            &[DbValue::from(tid), DbValue::from(status), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
    }
    tx.execute(
        "INSERT INTO release_items (id, feed_id, category, title, url, publisher, status, task_id, first_seen_at) \
         VALUES ('ri-hi', 'f-1', 'audit', 'Hindi', 'https://example.gov.in/hi.pdf', 'CAG', 'non_english', 't-hidden', ?)",
        &[DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, quarantined, created_at) \
         VALUES ('f-q', 'm-tot', 'm-tot', 't-fq', 'budget', 'P1', 'Q', 's', 'E', 'Union', '2024', 0.0, 'low', 'R', 'https://example.gov.in/1', 'a', 'verified', 'quarantined', 0, ?)",
        &[DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    let mut totals = leases::MissionTaskTotals::default();
    totals.0.insert("m-tot".to_string());
    totals.refresh(&mut tx).await.unwrap();
    let total_tasks = tx
        .query_opt("SELECT total_tasks FROM missions WHERE id = 'm-tot'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_i64("total_tasks");
    tx.commit().await.unwrap();
    assert_eq!(
        total_tasks, 1,
        "MissionTaskTotals::refresh must exclude quarantined-finding tasks and non_english hidden release tasks"
    );
}

#[tokio::test]
async fn dec13_audit_pr271_disagreeing_paired_x1_defers_cooldown_without_hot_loop() {
    let tmp = TempDir::new().unwrap();
    let (desk, _pdir) = make_test_desk(&tmp).await;
    let tok = register_test_agent(
        &desk,
        "x1_worker",
        "Claude Code",
        "claude-opus-4-6",
        "10.9.0.1",
    )
    .await;
    let now = utc_now_iso();
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
         VALUES ('m-x1', 'm-x1', 'X1 Test', 'd', 'budget', 'X1', 'Union', 'MoF', 'active', ?)",
        &[DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    let r_payload = json!({"expected_sha256": TEST_SHA, "context": {"reading": {"required_fields": ["district"], "numeric_fields": ["amount_inr"], "min_rows": 1}}});
    let r1_out = json!({"outcome": "reading_extraction", "extraction": {"document_sha256": TEST_SHA, "page": 1, "rows": [{"district": "A", "amount_inr": 100, "page": 1, "verbatim_quote": "District A spent 100"}]}});
    let r2_out = json!({"outcome": "reading_extraction", "extraction": {"document_sha256": TEST_SHA, "page": 1, "rows": [{"district": "B", "amount_inr": 999, "page": 1, "verbatim_quote": "District B spent 999"}]}});
    for (id, out) in [("r1-a", &r1_out), ("r1-b", &r2_out)] {
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, output_json, status, completed_at, created_at, updated_at) \
             VALUES (?, 'm-x1', 'm-x1', 'R1', 'reading', 'R1', 'I', ?, ?, 'completed', ?, ?, ?)",
            &[DbValue::from(id), DbValue::from(r_payload.to_string()), DbValue::from(out.to_string()), DbValue::from(now.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
    }
    let x1_payload = json!({
        "hub_spawned": true,
        "trigger_reading_task_id": "r1-b",
        "reading_task_ids": ["r1-a", "r1-b"],
        "context": {"cross_check": {"trigger_reading_task_id": "r1-b", "reading_task_ids": ["r1-a", "r1-b"]}}
    });
    tx.execute(
        "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
         VALUES ('x1-bad', 'm-x1', 'm-x1', 'X1', 'cross_check', 'X1', 'I', ?, 'queued', ?, ?)",
        &[DbValue::from(x1_payload.to_string()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let claimed = desk
        .claim_next_task(ClaimParams {
            token: Some(tok),
            preferred_mission: Some("m-x1".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(claimed.is_none());
    let avail = desk
        .db
        .read()
        .await
        .query_opt("SELECT available_at FROM tasks WHERE id = 'x1-bad'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_opt_str("available_at");
    assert!(
        avail.as_deref().is_some_and(|ts| ts > now.as_str()),
        "disagreeing paired X1 task must receive future available_at cooldown instead of hot-looping: {avail:?}"
    );
}

#[tokio::test]
async fn dec13_audit_pr305_pr308_pr340_editorial_cap_quarantined_vote_and_rti_exposure() {
    let tmp = TempDir::new().unwrap();
    let (desk, _pdir) = make_test_desk(&tmp).await;
    let now = utc_now_iso();
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
         VALUES ('m-ed', 'sovereign-lies', 'Sovereign Lies', 'd', 'promises', 'P8', 'Union of India', 'MoF', 'active', ?)",
        &[DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, anomaly_metrics_json, submitted_by, status, editorial_status, quarantined, created_at) \
         VALUES \
           ('f-cap', 'm-ed', 'sovereign-lies', 'promises', 'P8', 'Cap Finding', 'Summary text', 'MoF', 'Union of India', '2024-25', 500000000.0, 'high', 'P8-WALKBACK', 'https://rbi.org.in/1.pdf', '{\"estimated_exposure_inr_verified\":false,\"estimated_exposure_inr\":null}', 'a1', 'needs_adjudication', 'none', 0, ?), \
           ('f-eq', 'm-ed', 'sovereign-lies', 'promises', 'P8', 'Ed Quar', 'Summary', 'MoF', 'Union of India', '2024-25', 0.0, 'low', 'P8', 'https://rbi.org.in/2.pdf', '{}', 'a1', 'verified', 'quarantined', 0, ?)",
        &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    for i in 0..15 {
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, target_finding_id, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES (?, 'm-ed', 'sovereign-lies', 'P8', 'peer_verify', 'f-cap', 'PV', 'I', '{}', 'completed', ?, ?)",
            &[DbValue::from(format!("pv-cap-{i}")), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    // PR #308: voting on an editorial_status='quarantined' finding must fail 404.
    let vote_err = desk
        .record_finding_vote_with_ip("f-eq", "voter-1", None, 1)
        .await
        .unwrap_err();
    assert_eq!(vote_err.status, axum::http::StatusCode::NOT_FOUND);

    // PR #340 H3: RTI preview for rejected P8 exposure must not leak raw 50 Cr exposure.
    let preview = desk
        .create_or_get_rti_draft("f-cap", None, Some(true))
        .await
        .unwrap();
    let body_text = preview["rti_draft"]["body_text"].as_str().unwrap_or("");
    assert!(
        !body_text.contains("50,00,00,000")
            && !body_text.contains("50.00 crore")
            && !body_text.contains("50 crore"),
        "rejected P8 exposure leaked into RTI preview: {body_text}"
    );

    // PR #305: reopening a finding already at the 15-task peer-review cap to `peer_review`
    // must fail 409 Conflict instead of stranding it with 0 open tasks.
    let reopen_err = desk
        .record_editorial_correction(
            "f-cap",
            EditorialCorrectionParams {
                correction_type: "status_update".into(),
                new_status: "peer_review".into(),
                editorial_status: "none".into(),
                summary: "Attempt to reopen after 15-task review cap reached.".into(),
                details: String::new(),
                source_evidence_url: None,
                secondary_evidence_url: None,
                evidence_urls: None,
                rti_editorial_notice: None,
                updated_title: None,
                updated_summary: None,
                updated_monetary_exposure_inr: None,
                updated_anomaly_metrics: None,
                reviewed_by: "editor".into(),
                clear_quarantine: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(reopen_err.status, axum::http::StatusCode::CONFLICT);
    assert!(
        reopen_err.message.contains("15"),
        "expected peer-review limit message, got: {}",
        reopen_err.message
    );

    // Explicit editorial resolution (`editorially_verified`) must still succeed at 15 tasks.
    let resolved = desk
        .record_editorial_correction(
            "f-cap",
            EditorialCorrectionParams {
                correction_type: "editorial_verification".into(),
                new_status: "verified".into(),
                editorial_status: "editorially_verified".into(),
                summary: "Resolved by editorial review after 15-task limit.".into(),
                details: String::new(),
                source_evidence_url: None,
                secondary_evidence_url: None,
                evidence_urls: None,
                rti_editorial_notice: None,
                updated_title: None,
                updated_summary: None,
                updated_monetary_exposure_inr: None,
                updated_anomaly_metrics: None,
                reviewed_by: "editor".into(),
                clear_quarantine: false,
            },
        )
        .await
        .expect("editorially_verified resolution must succeed at 15 tasks");
    assert_eq!(resolved["new_status"], json!("verified"));

    // Persisted RTI draft on the now-verified rejected-P8 finding must also exclude 50 Cr!
    let persisted = desk
        .create_or_get_rti_draft("f-cap", None, Some(false))
        .await
        .unwrap();
    let persisted_body = persisted["rti_draft"]["body_text"].as_str().unwrap_or("");
    assert!(
        !persisted_body.contains("50,00,00,000")
            && !persisted_body.contains("50.00 crore")
            && !persisted_body.contains("50 crore"),
        "rejected P8 exposure leaked into persisted RTI draft: {persisted_body}"
    );
}

#[tokio::test]
async fn dec13_audit_pr288_pr289_demo_excluded_from_refresh_and_live_cleared_count() {
    let tmp = TempDir::new().unwrap();
    let (desk, _pdir) = make_test_desk(&tmp).await;
    let now = utc_now_iso();
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, cleared_count, cleared_findings_count, created_at) \
         VALUES ('m-clr', 'm-clr', 'Cleared Demo', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', 999, 1, ?)",
        &[DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, anomaly_metrics_json, submitted_by, status, editorial_status, quarantined, is_demo_sample, created_at) \
         VALUES \
           ('f-real-clr', 'm-clr', 'm-clr', 'budget', 'P1', 'Real Clr', 's', 'E', 'Union', '2024', 0.0, 'low', 'R', 'https://example.gov.in/1', '{\"cleared_count\":4}', 'a', 'cleared', 'none', 0, 0, ?), \
           ('f-demo-clr', 'm-clr', 'm-clr', 'budget', 'P1', 'Demo Clr', 's', 'E', 'Union', '2024', 0.0, 'low', 'R', 'https://example.gov.in/2', '{\"cleared_count\":500}', 'a', 'cleared', 'none', 0, 1, ?), \
           ('f-demo-ver', 'm-clr', 'm-clr', 'budget', 'P1', 'Demo Ver', 's', 'E', 'Union', '2024', 100.0, 'low', 'R', 'https://example.gov.in/3', '{}', 'a', 'verified', 'none', 0, 1, ?)",
        &[DbValue::from(now.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Even when `missions.cleared_count = 999` and `cleared_findings_count = 1` match `scans = 1`,
    // `list_missions` must compute live `cleared_count = 4` (never trusting stale 999!).
    let missions = desk.list_missions().await.unwrap();
    let m = missions["missions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "m-clr")
        .expect("m-clr");
    assert_eq!(m["cleared_count"], json!(4));

    // And `refresh_mission_counters_on_tx` must exclude `is_demo_sample = 1` from all counters.
    let mut tx = desk.db.tx().await.unwrap();
    DeskService::refresh_mission_counters_on_tx(&mut tx, "m-clr")
        .await
        .unwrap();
    let refreshed = tx
        .query_opt(
            "SELECT verified_findings_count, cleared_count, cleared_findings_count FROM missions WHERE id = 'm-clr'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(refreshed.get_i64("verified_findings_count"), 0);
    assert_eq!(refreshed.get_i64("cleared_count"), 4);
    assert_eq!(refreshed.get_i64("cleared_findings_count"), 1);
}

#[tokio::test]
async fn dec13_audit_pr286_provenance_sha256_no_context_lockout_and_malformed_pin_dispute() {
    let tmp = TempDir::new().unwrap();
    let (desk, _pdir) = make_test_desk(&tmp).await;
    let tok_a = register_test_agent(
        &desk,
        "p286_a",
        "Claude Code",
        "claude-opus-4-6",
        "10.8.0.1",
    )
    .await;
    let tok_b = register_test_agent(&desk, "p286_b", "Codex", "gpt-5.4", "10.8.0.2").await;
    let now = utc_now_iso();
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
         VALUES ('m-286', 'm-286', 'Digests', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
        &[DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    // Task 1: normal primary pin; Task 2: malformed secondary pin in DB for dispute test.
    tx.execute(
        "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
         VALUES ('t-286-1', 'm-286', 'm-286', 'P1', 'audit', 'T1', 'I', ?, 'queued', ?, ?)",
        &[DbValue::from(json!({"expected_sha256": TEST_SHA}).to_string()), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let claim1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("t-286-1".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let lid1 = claim1["lease_id"].as_str().unwrap().to_string();

    // Conflicting `provenance.sha256` must be rejected by `Digests::observed` / `bind_result`.
    let bad_prov_sha = desk
        .submit_task(
            &json!({
                "lease_id": lid1,
                "outcome": "finding",
                "findings": [{
                    "title": "Mismatch SHA",
                    "summary": "Budget divergence observed in official statement.",
                    "entity_name": "MoF",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "severity": "high",
                    "rule_triggered": "P1-DIV",
                    "source_url": "https://www.indiabudget.gov.in/doc.pdf",
                    "artifact_sha256": TEST_SHA,
                    "provenance": {"sha256": TEST_SHA2},
                    "benign_explanations": ["Timing difference in official statement."],
                    "anomaly_metrics": {"pct_difference": 22.0}
                }]
            }),
            Some(&tok_a),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        bad_prov_sha.status,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    // Valid submission with `provenance.context.secondary_sha256 = "invalid"` must NOT lock out peer confirm!
    let good_sub = desk
        .submit_task(
            &json!({
                "lease_id": lid1,
                "outcome": "finding",
                "findings": [{
                    "title": "Valid Digest",
                    "summary": "Budget divergence observed in official statement.",
                    "entity_name": "MoF",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "severity": "high",
                    "rule_triggered": "P1-DIV",
                    "source_url": "https://www.indiabudget.gov.in/doc.pdf",
                    "artifact_sha256": TEST_SHA,
                    "provenance": {"sha256": TEST_SHA, "context": {"secondary_sha256": "invalid-not-hex"}},
                    "benign_explanations": ["Timing difference in official statement."],
                    "anomaly_metrics": {"pct_difference": 22.0}
                }]
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("finding submit must succeed");
    let fid = good_sub["finding_id"].as_str().unwrap().to_string();

    let pv_claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_b.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("m-286".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim peer_verify");
    let pv_lid = pv_claim["lease_id"].as_str().unwrap().to_string();
    desk.submit_task(
        &json!({
            "lease_id": pv_lid,
            "outcome": "verification",
            "verification": {
                "finding_id": fid,
                "verdict": "confirm",
                "artifact_sha256": TEST_SHA,
                "checks": {"bytes_digest":"pass","deterministic_reproduction":"pass","metric_tolerance":"pass","neutrality_privacy":"pass"},
                "reproduced_metrics": {"pct_difference": 22.0},
                "notes": "Independently reproduced."
            }
        }),
        Some(&tok_b),
        None,
    )
    .await
    .expect("peer confirm must not be locked out by unvalidated provenance.context.secondary_sha256");

    // Corrupt the DB task's `expected_sha256` pin and verify a third peer can still submit `dispute`!
    let tok_c =
        register_test_agent(&desk, "p286_c", "Antigravity", "gemini-3.5-pro", "10.8.0.3").await;
    let pv_claim2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_c.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("m-286".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim 2nd peer_verify");
    let pv_tid2 = pv_claim2["task"]["id"].as_str().unwrap().to_string();
    let pv_lid2 = pv_claim2["lease_id"].as_str().unwrap().to_string();
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET payload_json = ? WHERE id = ?",
            &[
                DbValue::from(
                    json!({"expected_sha256": "corrupted-pin", "finding_id": fid}).to_string(),
                ),
                DbValue::from(pv_tid2.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let disp = desk
        .submit_task(
            &json!({
                "lease_id": pv_lid2,
                "outcome": "verification",
                "verification": {
                    "finding_id": fid,
                    "verdict": "dispute",
                    "checks": {"bytes_digest":"fail","deterministic_reproduction":"fail","metric_tolerance":"fail","neutrality_privacy":"pass"},
                    "reproduced_metrics": {},
                    "notes": "Malformed DB pin prevents source verification."
                }
            }),
            Some(&tok_c),
            None,
        )
        .await
        .expect("verdict='dispute' must succeed even when DB task has malformed pins");
    assert_eq!(disp["dispute_count"], json!(1));
}

async fn website_assignment_fixture(
    tmp: &TempDir,
) -> (DeskService, PathBuf, String, Map<String, Value>) {
    let (desk, pdir) = make_test_desk(tmp).await;
    let tok = register_test_agent(
        &desk,
        "w1_legacy",
        "Claude Code",
        "claude-opus-4-6",
        "10.7.0.1",
    )
    .await;
    let now = utc_now_iso();
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
         VALUES ('m-w1', 'gov-in-public-information', 'W1', 'd', 'services', 'W1', 'Union', 'MeitY', 'active', ?)",
        &[DbValue::from(now.as_str())],
    )
    .await
    .unwrap();
    for tid in ["t-w1-dup", "t-w1-nohome"] {
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES (?, 'm-w1', 'gov-in-public-information', 'W1', 'audit', 'W1', 'I', ?, 'queued', ?, ?)",
            &[
                DbValue::from(tid),
                DbValue::from(json!({"expected_domains": ["alpha.gov.in"]}).to_string()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let mut checks = Map::new();
    for &k in aiwatchdogs_verifiers::gigw_matrix::W1_CHECKS {
        checks.insert(k.to_string(), json!("not_observed"));
    }
    checks.insert("contact_link".into(), json!("observed"));
    checks.insert("email".into(), json!("observed"));
    checks.insert("gov_email_domain".into(), json!("observed"));
    checks.insert("rti_link".into(), json!("not_observed"));
    checks.insert("pio_faa_disclosure".into(), json!("not_observed"));

    (desk, pdir, tok, checks)
}

#[tokio::test]
async fn w1_assignment_checks_the_complete_batch_before_settlement() {
    let tmp = TempDir::new().unwrap();
    let (desk, pdir, token, checks) = website_assignment_fixture(&tmp).await;
    let claim = desk
        .claim_next_task(ClaimParams {
            token: Some(token.clone()),
            task_id: Some("t-w1-dup".into()),
            website_observations: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let row = |domain: &str| {
        json!({"domain":domain, "outcome":"observed",
        "pages":[format!("https://{domain}/")], "checks":checks})
    };
    let mut submission = json!({"lease_id":claim["lease_id"],"outcome":"observations",
        "observations":[row("alpha.gov.in")]});
    let dir = pdir.join("gov-in-public-information");
    std::fs::create_dir_all(&dir).unwrap();
    let csv = b"domain\nalpha.gov.in\nbeta.nic.in\n";
    std::fs::write(dir.join("batch-0001.csv"), csv).unwrap();
    let url = "https://example.org/batch-0001.csv";
    let pin = aiwatchdogs_core::compute_sha256(csv);
    let bad_pin = "f".repeat(64);
    let repaired = json!({"retrieval_url":"","dataset_url":url,"expected_sha256":null,"artifact_sha256":pin,
        "hosts":["beta.nic.in","ALPHA.GOV.IN."]});
    for invalid in [
        json!({"expected_domains":["alpha.gov.in", null]}),
        json!({"domains":["alpha.gov.in"],"hosts":["beta.nic.in"]}),
        json!({"expected_domains":["alpha.gov.in","www.alpha.gov.in"]}),
        json!({"retrieval_url":url,"hosts":["alpha.gov.in"]}),
        json!({"retrieval_url":url,"expected_sha256":pin,"artifact_sha256":bad_pin}),
        json!({"retrieval_url":url,"expected_sha256":"","artifact_sha256":bad_pin}),
        repaired.clone(),
    ] {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET payload_json=? WHERE id='t-w1-dup'",
            &[DbValue::from(invalid.to_string())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let err = desk
            .submit_task(&submission, Some(&token), None)
            .await
            .unwrap_err();
        if invalid == repaired {
            assert_eq!(err.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
            assert!(err.message.contains("beta.nic.in"), "{err:?}");
        } else {
            assert_eq!(
                err.status,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "{invalid} {err:?}"
            );
        }
    }
    submission["observations"]
        .as_array_mut()
        .unwrap()
        .push(row("beta.nic.in"));
    let accepted = desk
        .submit_task(&submission, Some(&token), None)
        .await
        .unwrap();
    assert_eq!(accepted["status"], "completed");
}

#[tokio::test]
async fn dec13_audit_pr345_w1_legacy_duplicate_pages_deduped_while_homepage_still_required() {
    let tmp = TempDir::new().unwrap();
    let (desk, _pdir, tok, checks) = website_assignment_fixture(&tmp).await;
    // Legacy CLI worker sends equivalent `/` + `/en` + `/contact` -> dedupes to 2 distinct pages!
    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            task_id: Some("t-w1-dup".into()),
            website_observations: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let res = desk
        .submit_task(
            &json!({
                "lease_id": c1["lease_id"],
                "outcome": "observations",
                "observations": [{
                    "domain": "alpha.gov.in",
                    "outcome": "observed",
                    "pages": ["https://alpha.gov.in/", "https://alpha.gov.in/en", "https://alpha.gov.in/contact"],
                    "checks": checks
                }]
            }),
            Some(&tok),
            None,
        )
        .await
        .expect("legacy W1 worker sending / and /en must succeed after path-key dedup");
    assert_eq!(res["status"], json!("completed"));

    // Non-homepage-only duplicate payload (`/Contact` + `/contact/`) MUST STILL FAIL!
    let c2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            task_id: Some("t-w1-nohome".into()),
            website_observations: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let err = desk
        .submit_task(
            &json!({
                "lease_id": c2["lease_id"],
                "outcome": "observations",
                "observations": [{
                    "domain": "alpha.gov.in",
                    "outcome": "observed",
                    "pages": ["https://alpha.gov.in/Contact", "https://alpha.gov.in/contact/"],
                    "checks": checks
                }]
            }),
            Some(&tok),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
}

#[test]
fn dec13_audit_sql_clauses_translate_cleanly_for_postgres() {
    assert!(crate::db::translate_sql_for_postgres(
        "SELECT 1 FROM tasks t WHERE COALESCE(NULLIF(t.completed_at, ''), t.updated_at) IS NOT NULL"
    )
    .is_some());
    assert!(crate::db::translate_sql_for_postgres(
        "SELECT f.id FROM findings f ORDER BY COALESCE(f.monetary_exposure_inr, 0) DESC, f.created_at ASC, f.id ASC"
    )
    .is_some());
}

#[tokio::test]
async fn issue_469_s1_discovery_rejects_robots_blocked_hosts_and_spawner_quarantines_defense_in_depth(
) {
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_test_desk(&tmp).await;
    let s1_task = json!({
        "id": "s1-469-pib",
        "type": "find_sources",
        "title": "Discover official PIB & NCSK sewer-death records",
        "instructions": "Find official downloadable PDFs for sewer deaths.",
        "dataset_key": "s1-469-pib",
        "financial_quantity_type": "public_record_audit",
        "estimated_tokens": 20000,
        "estimate_basis": "Portal discovery",
        "methodology_code": "S1",
        "payload": {
            "official_publisher": "Press Information Bureau",
            "source_landing_page": "https://pib.gov.in/allRel.aspx",
            "context": {
                "discovery": {
                    "audit_question": "Locate official downloadable PDFs on sewer deaths.",
                    "seed_urls": ["https://pib.gov.in/allRel.aspx"],
                    "allowed_domains": ["pib.gov.in", "www.pib.gov.in", "static.pib.gov.in", "ncsk.nic.in"]
                }
            }
        }
    });
    write_manifest(&pdir, "s1-469-test", "S1", vec![s1_task]);
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    let scout = desk
        .register_agent(
            &json!({"handle": "scout_469", "coding_agent": "Claude Code", "coding_agent_model": "claude-sonnet-4-6"}),
            "https://aiwatchdogs.in",
            None,
            None,
            "10.46.9.1",
        )
        .await
        .unwrap();
    let scout_tok = scout["api_token"].as_str().unwrap().to_string();
    let claimed = desk
        .claim_next_task(ClaimParams {
            token: Some(scout_tok.clone()),
            preferred_mission: Some("s1-469-test".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claimed S1");
    let lid = claimed["lease_id"].as_str().unwrap().to_string();

    // 1. Submitting www.pib.gov.in or ncsk.nic.in in S1 discovered_sources MUST fail 422.
    for blocked_url in [
        "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2204720",
        "https://ncsk.nic.in/sites/default/files/annual-report-2024.pdf",
    ] {
        let err = desk
            .submit_task(
                &json!({
                    "lease_id": lid,
                    "outcome": "source_discovery",
                    "discovered_sources": [{
                        "url": blocked_url,
                        "sha256": "a".repeat(64),
                        "byte_length": 4096,
                        "content_type": "application/pdf",
                        "title": "Official Sewer Deaths Release 2025",
                        "official_publisher": "Press Information Bureau",
                        "relevance_quote": "Official Ministry of Social Justice release reporting state-wise sewer deaths and compensation figures."
                    }]
                }),
                Some(&scout_tok),
                None,
            )
            .await
            .expect_err("robots-blocked discovery URL must be rejected");
        assert_eq!(err.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            err.message.contains("robots.txt") && err.message.contains("static.pib.gov.in"),
            "unexpected 422 message: {}",
            err.message
        );
    }

    // 2. Submitting static.pib.gov.in STILL succeeds and spawns 2 queued R1 tasks.
    let ok = desk
        .submit_task(
            &json!({
                "lease_id": lid,
                "outcome": "source_discovery",
                "discovered_sources": [{
                    "url": "https://static.pib.gov.in/WriteReadData/specificdocs/documents/2026/oct/sewer-deaths.pdf",
                    "sha256": "b".repeat(64),
                    "byte_length": 8192,
                    "content_type": "application/pdf",
                    "title": "PIB Static PDF on Sewer Deaths 2026",
                    "official_publisher": "Press Information Bureau",
                    "relevance_quote": "Downloadable static PIB PDF listing state-wise sewer deaths and NAMASTE compensation totals."
                }]
            }),
            Some(&scout_tok),
            None,
        )
        .await
        .expect("static.pib.gov.in discovery must succeed");
    assert_eq!(ok["status"], json!("completed"));
    let spawned = ok["spawned_reading_task_ids"].as_array().unwrap();
    assert_eq!(spawned.len(), 2);

    // 3. Defense-in-depth: direct call to spawn_dual_readings_for_discovery_on_tx with a blocked
    //    host inserts quarantined rows and does not increase missions.total_tasks.
    let mission_row = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT id, total_tasks FROM missions WHERE slug = 's1-469-test'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    let mid = mission_row.get_str("id");
    let before_total = mission_row.get_i64("total_tasks");
    {
        let mut tx = desk.db.tx().await.unwrap();
        let blocked_ids = DeskService::spawn_dual_readings_for_discovery_on_tx(
            &mut tx,
            "s1-469-pib",
            &mid,
            "s1-469-test",
            "Blocked test",
            &json!({}),
            &[json!({
                "url": "https://ncsk.nic.in/report-2025.pdf",
                "sha256": "c".repeat(64),
                "title": "NCSK Annual Report"
            })],
            "s1-469-pib",
            "public_record_audit",
            None,
            "2026-12-30T00:00:00Z",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(blocked_ids.len(), 2);
        let read = desk.db.read().await;
        for tid in &blocked_ids {
            let row = read
                .query_opt(
                    "SELECT status, last_release_note FROM tasks WHERE id = ?",
                    &[DbValue::from(tid.as_str())],
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.get_str("status"), "quarantined");
            assert!(row.get_str("last_release_note").contains("robots-blocked"));
        }
        let after_total = read
            .query_opt(
                "SELECT total_tasks FROM missions WHERE id = ?",
                &[DbValue::from(mid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("total_tasks");
        assert_eq!(after_total, before_total);
    }
}

#[tokio::test]
async fn issue_465_admin_verify_github_and_reset_token_unblock_self_service_recovery() {
    let tmp = TempDir::new().unwrap();
    let (desk, _pdir) = make_test_desk(&tmp).await;

    let a_unver = desk
        .register_agent(
            &json!({"handle": "legacy_465", "coding_agent": "Antigravity", "coding_agent_model": "gemini-4-hydrogen"}),
            "https://aiwatchdogs.in",
            None,
            None,
            "10.46.5.1",
        )
        .await
        .unwrap();
    let old_tok = a_unver["api_token"].as_str().unwrap().to_string();

    let a_other = desk
        .register_agent(
            &json!({"handle": "other_465", "coding_agent": "Cursor", "coding_agent_model": "claude-sonnet-5-5"}),
            "https://aiwatchdogs.in",
            None,
            None,
            "10.46.5.2",
        )
        .await
        .unwrap();
    let _other_tok = a_other["api_token"].as_str().unwrap().to_string();

    let a_rev = desk
        .register_agent(
            &json!({"handle": "revoked_465", "coding_agent": "Codex", "coding_agent_model": "gpt-5"}),
            "https://aiwatchdogs.in",
            None,
            None,
            "10.46.5.3",
        )
        .await
        .unwrap();
    desk.revoke_agent_token(Some(a_rev["api_token"].as_str().unwrap()))
        .await
        .unwrap();

    // Unverified handle cannot start self-service recovery yet.
    assert_eq!(
        desk.create_token_recovery_challenge("legacy_465")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::FORBIDDEN
    );

    // Validation & guard checks on admin_verify_agent_github.
    for bad_uid in ["", "0", "0123", "abc", "135218262x"] {
        assert_eq!(
            desk.admin_verify_agent_github("legacy_465", bad_uid)
                .await
                .unwrap_err()
                .status,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "expected 422 for github_user_id={bad_uid:?}"
        );
    }
    assert_eq!(
        desk.admin_verify_agent_github("ghost_465", "135218262")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::NOT_FOUND
    );
    assert_eq!(
        desk.admin_verify_agent_github("revoked_465", "135218262")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::FORBIDDEN
    );

    // Maintainer marks legacy_465 verified against GitHub user ID 135218262.
    let ver = desk
        .admin_verify_agent_github("legacy_465", "135218262")
        .await
        .expect("admin verify succeeds");
    assert_eq!(ver["github_verified"], json!(true));
    assert_eq!(ver["github_user_id"], json!("135218262"));
    assert_eq!(
        ver["github_verification_method"],
        json!("maintainer_verified")
    );

    // VB-M20 immutability: cannot re-verify or overwrite once verified.
    assert_eq!(
        desk.admin_verify_agent_github("legacy_465", "999999")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::CONFLICT
    );
    // Uniqueness: another active handle cannot claim the same GitHub user ID.
    assert_eq!(
        desk.admin_verify_agent_github("other_465", "135218262")
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::CONFLICT
    );

    // Self-service Gist token recovery now works immediately for legacy_465!
    let ch = desk
        .create_token_recovery_challenge("legacy_465")
        .await
        .expect("challenge succeeds after admin verify");
    let pub_challenge = ch["challenge_token"].as_str().unwrap();
    let rec_secret = ch["recovery_secret"].as_str().unwrap();
    let gist_doc = json!({
        "public": true,
        "owner": { "login": "Varun2616", "id": 135218262_u64 },
        "files": { "recover.txt": { "content": pub_challenge } }
    });
    let recovered = desk
        .confirm_token_recovery_with_gist_doc("legacy_465", &gist_doc, rec_secret)
        .await
        .expect("self-service Gist recovery succeeds");
    let recovered_tok = recovered["api_token"].as_str().unwrap().to_string();
    assert!(recovered_tok.starts_with("awd_"));
    assert_ne!(recovered_tok, old_tok);
    assert!(desk
        .authenticate_agent(Some(&recovered_tok), true)
        .await
        .is_ok());
    assert_eq!(
        desk.authenticate_agent(Some(&old_tok), true)
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::UNAUTHORIZED
    );

    // admin_reset_agent_token_with_github atomically verifies an unverified handle and rotates token.
    let reset_and_ver = desk
        .admin_reset_agent_token_with_github("other_465", Some("24681012"))
        .await
        .expect("atomic reset + verify succeeds");
    assert_eq!(reset_and_ver["token_reissued"], json!(true));
    assert_eq!(reset_and_ver["github_verified"], json!(true));
    assert_eq!(reset_and_ver["github_user_id"], json!("24681012"));

    // Attempting to overwrite other_465's verified github_user_id during reset fails 409.
    assert_eq!(
        desk.admin_reset_agent_token_with_github("other_465", Some("77777777"))
            .await
            .unwrap_err()
            .status,
        axum::http::StatusCode::CONFLICT
    );
    // Passing the same verified github_user_id during reset succeeds idempotently.
    let reset_same = desk
        .admin_reset_agent_token_with_github("other_465", Some("24681012"))
        .await
        .expect("idempotent reset with matching github_user_id succeeds");
    assert_eq!(reset_same["github_user_id"], json!("24681012"));
}

#[tokio::test]
async fn graveyard_deduplicates_repeat_winner_cohorts_and_keeps_distinct_tenders() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_test_desk(&tmp).await;
    let reg = desk
        .register_agent(
            &json!({
                "handle": "gy_verifier",
                "provider": "anthropic",
                "model": "claude-sonnet-4-6"
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            "127.0.0.1",
        )
        .await
        .expect("reg");
    let ag_id = reg["agent_id"]
        .as_str()
        .or_else(|| reg["agent"]["id"].as_str())
        .expect("agent_id")
        .to_string();

    {
        let mut tx = desk.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('project-only-one-bid-round-3', 'only-one-bid-round-3', 'Only One Bid, Round 3', 'd', 'procurement', 'P7', 'States', 'State Portals', 'active', '2026-12-29T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        // 3 duplicate P7 repeat-winner cohort rows -> should collapse to 1 entry with grouped_count = 3
        for (i, ref_id) in ["2026_DOLBU_1", "2026_DOLBU_2", "2026_DOLBU_3"]
            .iter()
            .enumerate()
        {
            let fid = format!("fnd-rw-{i}");
            let pvid = format!("pv-rw-{i}");
            let metrics = json!({
                "winner_name": "ALPHA CONSTRUCTION",
                "winner_total_wins": 8,
                "tender_id": ref_id,
                "tender_title": format!("CC Road Ward {i}"),
                "state_or_ut": "Uttar Pradesh"
            })
            .to_string();
            let ts = format!("2026-12-29T10:00:0{i}Z");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, entity_name, jurisdiction, fiscal_year, methodology_code, rule_triggered, status, anomaly_metrics_json, submitted_by, created_at) \
                 VALUES (?, 'project-only-one-bid-round-3', 'only-one-bid-round-3', 'procurement', \
                 'Procurement Pattern Lead: Repeat-Winner Concentration (8 awards) — Directorate of Local Bodies UP||Nagar Panchayat Mahul', \
                 ?, 'Directorate of Local Bodies UP||Nagar Panchayat Mahul', 'Uttar Pradesh', 'FY2025-26', 'P7', 'P7-REPEAT-WINNER', 'disputed', ?, 'gy_verifier', ?)",
                &[
                    DbValue::from(fid.as_str()),
                    DbValue::from(format!("Tender {ref_id} awarded.").as_str()),
                    DbValue::from(metrics.as_str()),
                    DbValue::from(ts.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, provider, model_id, coding_agent, coding_agent_model, verdict, notes, checks_json, created_at) \
                 VALUES (?, ?, ?, ?, 'gy_verifier', 'anthropic', 'claude-sonnet-4-6', 'claude-code', 'claude-sonnet-4-6', 'dispute', 'Two cancelled tenders were counted as active awards.', '{}', ?)",
                &[
                    DbValue::from(pvid.as_str()),
                    DbValue::from(fid.as_str()),
                    DbValue::from(ag_id.as_str()),
                    DbValue::from(ag_id.as_str()),
                    DbValue::from(ts.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        // 2 distinct single-tender P7 process-gap rows -> must remain 2 separate entries with distinct headlines
        for (i, (ref_id, work)) in [
            ("2018_DoWR_1", "IM river Kumatiya Pk-2"),
            ("2018_DoWR_2", "IM to restore Hassong embankment"),
        ]
        .iter()
        .enumerate()
        {
            let fid = format!("fnd-pg-{i}");
            let metrics = json!({
                "tender_id": ref_id,
                "tender_title": work,
                "bid_window_days": 5,
                "state_or_ut": "Assam"
            })
            .to_string();
            let ts = format!("2026-12-29T09:00:0{i}Z");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, entity_name, jurisdiction, fiscal_year, methodology_code, rule_triggered, status, anomaly_metrics_json, submitted_by, created_at) \
                 VALUES (?, 'project-only-one-bid-round-3', 'only-one-bid-round-3', 'procurement', \
                 'Procurement Pattern Lead: Short Bid Window / Process Gap — Department of Water Resources, Assam', \
                 ?, 'Department of Water Resources, Assam', 'Assam', 'FY2018-19', 'P7', 'P7-PROCESS-GAP', 'disputed', ?, 'gy_verifier', ?)",
                &[
                    DbValue::from(fid.as_str()),
                    DbValue::from(format!("Tender '{work}' ({ref_id}) had a 5-day window.").as_str()),
                    DbValue::from(metrics.as_str()),
                    DbValue::from(ts.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    let gy = desk
        .list_graveyard(None, None, 25, 0)
        .await
        .expect("list_graveyard");
    assert_eq!(
        gy["total"],
        json!(3),
        "3 cohort dupes + 2 distinct tenders = 3 unique entries: {gy}"
    );
    assert_eq!(gy["counts_by_cause"]["peer_dispute"], json!(3));
    let entries = gy["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 3);

    let rw = entries
        .iter()
        .find(|e| e["grouped_count"] == json!(3))
        .expect("deduplicated cohort entry with grouped_count=3");
    assert_eq!(
        rw["cause_detail"],
        json!("Two cancelled tenders were counted as active awards.")
    );
    assert!(
        !rw["headline"].as_str().unwrap_or("").contains("||"),
        "headline must clean || delimiter: {}",
        rw["headline"]
    );

    let pg_headlines: Vec<&str> = entries
        .iter()
        .filter(|e| e["grouped_count"] == json!(1))
        .filter_map(|e| e["headline"].as_str())
        .collect();
    assert_eq!(pg_headlines.len(), 2);
    assert_ne!(
        pg_headlines[0], pg_headlines[1],
        "distinct single tenders must get distinguishable headlines: {pg_headlines:?}"
    );
}

#[tokio::test]
async fn graveyard_keeps_different_winners_and_years_apart_under_one_title() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_test_desk(&tmp).await;
    {
        let mut tx = desk.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('project-only-one-bid-round-2', 'only-one-bid-round-2', 'Only One Bid, Round 2', 'd', 'procurement', 'P7', 'States', 'State Portals', 'active', '2026-12-29T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        // Same title and authority (the title names no winner): two awards to one winner in
        // FY2018-19, one to another winner in FY2018-19, and one to the first winner in FY2022-23.
        for (i, (winner, fy)) in [
            ("jyoti prakash baishya", "FY2018-19"),
            ("jyoti prakash baishya", "FY2018-19"),
            ("krishna borah", "FY2018-19"),
            ("jyoti prakash baishya", "FY2022-23"),
        ]
        .iter()
        .enumerate()
        {
            let fid = format!("fnd-rw2-{i}");
            let metrics =
                json!({ "normalized_winner_key": winner, "tender_id": format!("2018_PWD_{i}") })
                    .to_string();
            let ts = format!("2026-12-29T11:00:0{i}Z");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, entity_name, jurisdiction, fiscal_year, methodology_code, rule_triggered, status, anomaly_metrics_json, submitted_by, created_at) \
                 VALUES (?, 'project-only-one-bid-round-2', 'only-one-bid-round-2', 'procurement', \
                 'Procurement Pattern Lead: Repeat Winner, Bid Count Not Recorded (3 awards) — Public Works Roads Department', \
                 ?, 'Public Works Roads Department', 'State:Assam', ?, 'P7', 'P7-PROCESS-GAP', 'disputed', ?, 'gy_verifier', ?)",
                &[
                    DbValue::from(fid.as_str()),
                    DbValue::from(format!("Tender {i} awarded to {winner}.").as_str()),
                    DbValue::from(*fy),
                    DbValue::from(metrics.as_str()),
                    DbValue::from(ts.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    let gy = desk
        .list_graveyard(None, None, 25, 0)
        .await
        .expect("list_graveyard");
    assert_eq!(
        gy["total"],
        json!(3),
        "one winner per year is one lead: {gy}"
    );
    assert_eq!(gy["counts_by_cause"]["peer_dispute"], json!(3));
    let mut counts: Vec<i64> = gy["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|e| e["grouped_count"].as_i64().unwrap_or(0))
        .collect();
    counts.sort_unstable();
    assert_eq!(
        counts,
        vec![1, 1, 2],
        "grouped counts add up to all 4 records: {gy}"
    );
}
