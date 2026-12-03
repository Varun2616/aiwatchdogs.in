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

    // D-24: Rust-only `difficulties: ["solid"]` filter skips all 125 "easy" tasks via OFFSET 120
    // pagination and claims task #125!
    let found = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("pag-proj".into()),
            difficulties: Some(vec!["solid".into()]),
            ..Default::default()
        })
        .await
        .expect("paginated claim")
        .expect("D-24 must paginate past 125 Rust-filtered easy tasks to claim solid task #125");
    assert_eq!(found["task"]["title"], json!("Solid Task Beyond 120"));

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
    for &k in aiwatchdogs_engines::gigw_matrix::W1_CHECKS {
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
                    "allowed_domains": ["indiabudget.gov.in"]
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
    let r1_payload = json!({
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
    });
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
            &json!({"lease_id": r1_c2["lease_id"].as_str().unwrap(), "outcome": "reading_extraction", "extraction": r1_payload}),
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

    // C-M1 + swarm independence: S1 author (tok1) must NOT be able to cross-check its own pipeline!
    let x1_blocked = desk
        .claim_next_task(ClaimParams {
            token: Some(tok1.clone()),
            preferred_mission: Some("swarm-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        x1_blocked.is_none(),
        "S1 author must be blocked from claiming downstream X1"
    );

    // D-20: A 4th independent agent claims the spawned X1 task and receives `verified_readings`!
    let tok4 =
        register_test_agent(&desk, "swarm_a4", "Antigravity", "deepseek-r1", "10.0.1.4").await;
    let x1_c = desk
        .claim_next_task(ClaimParams {
            token: Some(tok4.clone()),
            preferred_mission: Some("swarm-pipe".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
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
                    "reproduced_metrics": {"unspent_pct": 51.9}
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
                    "verdict": "dispute",
                    "confidence": 0.9,
                    "notes": "Split vote to trigger adjudication.",
                    "checks": {"bytes_digest": true, "deterministic_reproduction": false, "metric_tolerance": false, "neutrality_privacy": true}
                }
            }),
            Some(&tok_v3),
            None,
        )
        .await
        .expect("dispute split");
    assert_eq!(
        split_res["finding_status"],
        json!("needs_adjudication"),
        "D-25: 2-confirm/1-dispute split must queue adjudication: {split_res}"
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

    // A-U5: Retroactive quorum audit confirms f1 is compliant!
    let audit_res = desk
        .audit_verified_findings_quorum(false)
        .await
        .expect("quorum audit");
    assert_eq!(audit_res["noncompliant_count"], json!(0));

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
    let tok_v5 = register_test_agent(&desk, "adj_v5", "Aider", "llama-4", "10.3.0.6").await;
    let tok_v6 = register_test_agent(&desk, "adj_v6", "Cline", "mistral-large", "10.3.0.7").await;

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
    let r_split = desk.submit_task(&json!({"lease_id": pv2["lease_id"], "outcome": "verification", "verification": dispute_verif("Dispute 1")}), Some(&tok_v2), None).await.unwrap();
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
    assert_eq!(open_after_excl1, 2, "D-61: excluded vote in peer_review must spawn replacement slot (2 open for remaining 2 needed)");

    // pv3 confirms (2 confirms), replacement pv4 disputes (2 confirms, 1 dispute -> needs_adjudication + spawns adjudication slot!)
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
    desk.submit_task(&json!({"lease_id": s3_p3["lease_id"], "outcome": "verification", "verification": confirm_verif()}), Some(&tok_v3), None).await.unwrap();

    let s3_p4 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v4.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let s3_adj = desk.submit_task(&json!({"lease_id": s3_p4["lease_id"], "outcome": "verification", "verification": dispute_verif("Real split dispute")}), Some(&tok_v4), None).await.unwrap();
    assert_eq!(s3_adj["finding_status"], json!("needs_adjudication"));

    // Adjudicator pv5 submits an excluded unsupported-engine note -> MUST stay needs_adjudication AND spawn replacement adjudication pv6!
    let s3_p5 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v5.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            review_type_filter: Some("adjudication".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("adjudication slot pv5");
    let s3_excl2 = desk
        .submit_task(
            &json!({
                "lease_id": s3_p5["lease_id"],
                "outcome": "verification",
                "verification": dispute_verif("Auto-dispute: no engine for methodology M5")
            }),
            Some(&tok_v5),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        s3_excl2["finding_status"],
        json!("needs_adjudication"),
        "D-61+D-25: excluded adjudication vote must NOT kill finding as disputed: {s3_excl2}"
    );
    let s3_p6 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v6.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("adj-proj".into()),
            review_type_filter: Some("adjudication".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("D-61+D-25: replacement adjudication slot pv6 must be spawned");
    let s3_verified = desk.submit_task(&json!({"lease_id": s3_p6["lease_id"], "outcome": "verification", "verification": confirm_verif()}), Some(&tok_v6), None).await.unwrap();
    assert_eq!(s3_verified["finding_status"], json!("verified"));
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
