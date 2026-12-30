#![forbid(unsafe_code)]

use aiwatchdogs_core::UsageReport;
use aiwatchdogs_hub::db::{
    translate_sql_for_postgres, Database, DbValue, LATEST_SCHEMA_VERSION, V44_INDEX_STMTS,
    V45_INDEX_STMTS,
};
use aiwatchdogs_hub::desk::{
    ClaimFilterOptions, ClaimParams, DeskService, EditorialCorrectionParams,
    HIDDEN_RELEASE_TASK_SQL, TASK_NOT_QUARANTINED_SQL,
};
use aiwatchdogs_hub::quorum::{
    check_pairwise_verifier_independence, compute_project_progress, is_attribution_required,
    normalize_checks, ParticipantIdentity, RESOLVED_REVIEW_FINDING_STATUSES,
};
use aiwatchdogs_hub::{create_hub, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::path::Path;
use tempfile::TempDir;
use tokio_stream::StreamExt;
use tower::ServiceExt;

const TEST_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

mod common;
use common::EnvGuard;

async fn make_desk(tmp: &TempDir) -> (DeskService, std::path::PathBuf) {
    let db_path = tmp.path().join("hub.db");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir projects");
    let db = Database::open(Some(&db_path), None, false, false)
        .await
        .expect("open db");
    let broker = aiwatchdogs_hub::sse::SSEBroker::new(db.clone());
    let desk = DeskService::new(db, broker, pdir.clone());
    (desk, pdir)
}

fn write_manifest(pdir: &Path, slug: &str, method: &str, tasks: Vec<Value>) {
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
        pdir.join(format!("{slug}.json")),
        serde_json::to_vec_pretty(&manifest).expect("json"),
    )
    .expect("write manifest");
}

fn sample_task(id: &str, title: &str, method: &str, extra_payload: Value) -> Value {
    let mut payload = json!({
        "retrieval_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
        "expected_sha256": TEST_SHA,
        "official_publisher": "Ministry of Finance",
        "source_landing_page": "https://www.indiabudget.gov.in/",
        "fiscal_year": "2024-25"
    });
    if let (Some(dst), Some(src)) = (payload.as_object_mut(), extra_payload.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    json!({
        "id": id,
        "methodology_code": method,
        "title": title,
        "instructions": "Run audit check deterministically.",
        "dataset_key": format!("{id}-ds"),
        "financial_quantity_type": "budget_and_treasury_expenditure",
        "estimated_tokens": 10000,
        "estimate_basis": "Single deterministic check",
        "payload": payload,
    })
}

async fn register_agent(
    desk: &DeskService,
    handle: &str,
    ca: &str,
    cam: &str,
    ip: &str,
    gh_uid: Option<&str>,
) -> (String, String) {
    let reg = desk
        .register_agent(
            &json!({
                "handle": handle,
                "provider": "anthropic",
                "model": cam,
                "coding_agent": ca,
                "coding_agent_model": cam,
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            ip,
        )
        .await
        .expect("register agent");
    let tok = reg["api_token"].as_str().expect("api_token").to_string();
    let aid = reg["agent_id"].as_str().expect("agent_id").to_string();
    if let Some(uid) = gh_uid {
        let mut tx = desk.db.tx().await.expect("tx");
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = ? WHERE id = ?",
            &[DbValue::from(uid), DbValue::from(aid.as_str())],
        )
        .await
        .expect("set gh verified");
        tx.commit().await.expect("commit");
    }
    (aid, tok)
}

fn valid_finding_obj() -> Value {
    json!({
        "title": "Unspent capital allocation variance",
        "summary": "Neutral comparison of budget estimate versus actual expenditure shows variance.",
        "entity_name": "Ministry of Finance",
        "jurisdiction": "Union of India",
        "fiscal_year": "2024-25",
        "monetary_exposure_inr": 50_000_000.0,
        "severity": "medium",
        "rule_triggered": "M5-VARIANCE",
        "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
        "artifact_sha256": TEST_SHA,
        "citations": [{"source_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf", "quote": "BE 100 Cr vs Actual 50 Cr"}],
        "benign_explanations": ["Procurement milestone deferred to next quarter."],
        "anomaly_metrics": {"budget_estimate": 100.0, "actual": 50.0, "unspent": 50.0, "unspent_pct": 50.0}
    })
}

async fn send_req(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes).to_string();
    let val = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
    (status, val)
}

// =========================================================================
// 1. VB-C01 + VB-H13 + VB-M24 + VB-L18: Submit ingress hardening
// =========================================================================

#[tokio::test]
async fn vb_c01_vb_h13_vb_m24_submit_nul_urls_cleared_usage_and_output_whitelist() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "sec-proj",
        "M5",
        vec![
            sample_task("sec-1", "Budget Check 1", "M5", json!({})),
            sample_task("sec-2", "Budget Check 2", "M5", json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    // Seed an S1 task in sec-proj to test VB-M24 seed_outcomes validation on submit_task
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'sec-proj'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, work_type, created_at, updated_at) \
             VALUES ('prj-sec-s1', ?, 'sec-proj', 'S1', 'source_discovery', 'Source Discovery', 'Discover sources', ?, 'queued', 'discover', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(
                    json!({
                        "context": {
                            "discovery": {
                                "seed_urls": ["https://www.indiabudget.gov.in/"]
                            }
                        }
                    })
                    .to_string(),
                ),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (_aid, tok) = register_agent(
        &desk,
        "sec_worker",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.10",
        Some("1001"),
    )
    .await;

    let cl1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            task_id: Some("sec-1".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let lease1 = cl1["lease_id"].as_str().unwrap().to_string();

    // VB-C01: NUL byte in JSON key -> HTTP 422
    let mut nul_key_finding = valid_finding_obj();
    nul_key_finding
        .as_object_mut()
        .unwrap()
        .insert("monetary_exposure_inr\0".into(), json!(1.0));
    let err = desk
        .submit_task(
            &json!({"lease_id": lease1, "outcome": "finding", "finding": nul_key_finding}),
            Some(&tok),
            None,
        )
        .await
        .expect_err("NUL byte in JSON key must be rejected");
    assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);

    // VB-C01: NUL byte in JSON string value -> HTTP 422
    let mut nul_val_finding = valid_finding_obj();
    nul_val_finding["summary"] = json!("Neutral\0injected summary");
    let err = desk
        .submit_task(
            &json!({"lease_id": lease1, "outcome": "finding", "finding": nul_val_finding}),
            Some(&tok),
            None,
        )
        .await
        .expect_err("NUL byte in string value must be rejected");
    assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);

    // VB-H13: Dual-key citation bypass (`source_url: ""` + `url: "javascript:..."`) -> HTTP 422
    let mut bad_cit = valid_finding_obj();
    bad_cit["citations"] = json!([
        {"source_url": "", "url": "javascript:alert(1)", "quote": "x"}
    ]);
    let err = desk
        .submit_task(
            &json!({"lease_id": lease1, "outcome": "finding", "finding": bad_cit}),
            Some(&tok),
            None,
        )
        .await
        .expect_err("dual-key javascript: citation URL must be rejected");
    assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);

    // VB-H13: Dual-key citation where source_url is valid https AND url is private SSRF -> HTTP 422
    let mut bad_cit2 = valid_finding_obj();
    bad_cit2["citations"] = json!([
        {"source_url": "https://www.indiabudget.gov.in/", "url": "http://127.0.0.1/admin", "quote": "x"}
    ]);
    let err = desk
        .submit_task(
            &json!({"lease_id": lease1, "outcome": "finding", "finding": bad_cit2}),
            Some(&tok),
            None,
        )
        .await
        .expect_err("dual-key private url alongside valid source_url must be rejected");
    assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);

    // VB-H13: Unsafe URL in anomaly_metrics, provenance, source_locator -> HTTP 422
    for (field, val) in [
        (
            "anomaly_metrics",
            json!({"variance": 10.0, "secondary_url": "file:///etc/passwd"}),
        ),
        (
            "provenance",
            json!({"archive_url": "http://169.254.169.254/latest/meta-data/"}),
        ),
        ("source_locator", json!({"url": "javascript:void(0)"})),
    ] {
        let mut bad_f = valid_finding_obj();
        bad_f[field] = val;
        let err = desk
            .submit_task(
                &json!({"lease_id": lease1, "outcome": "finding", "finding": bad_f}),
                Some(&tok),
                None,
            )
            .await
            .expect_err(&format!("unsafe URL in {field} must be rejected"));
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // VB-M24: Invalid usage object rejected with HTTP 422
    let err = desk
        .submit_task(
            &json!({
                "lease_id": lease1,
                "outcome": "finding",
                "finding": valid_finding_obj(),
                "usage": {"input_tokens": u64::MAX, "cost_usd": -5.0}
            }),
            Some(&tok),
            None,
        )
        .await
        .expect_err("oversized/negative usage must be rejected");
    assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);

    // A final submission can supply the missing half of a prior cache report.
    desk.report_usage(
        &[cl1["task"]["id"].as_str().unwrap().to_string()],
        &UsageReport {
            cache_read_tokens: Some(80),
            ..Default::default()
        },
        Some(&tok),
    )
    .await
    .unwrap();

    // VB-M24: Whitelisted tasks.output_json strips unvalidated top-level keys
    desk.submit_task(
        &json!({
            "lease_id": lease1,
            "outcome": "finding",
            "finding": valid_finding_obj(),
            "usage": {"cache_write_tokens":20},
            "arbitrary_unvalidated_blob": "should_not_be_persisted_9876543210"
        }),
        Some(&tok),
        None,
    )
    .await
    .expect("valid finding submit");
    {
        let read = desk.db.read().await;
        let task = read
            .query_opt(
                "SELECT output_json, reported_tokens, usage_json FROM tasks WHERE id = ?",
                &[DbValue::from(cl1["task"]["id"].as_str().unwrap())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(task.get_i64("reported_tokens"), 100);
        let usage: Value = serde_json::from_str(&task.get_str("usage_json")).unwrap();
        assert_eq!(usage["agent"]["cached_input_tokens"], 100);
        let out_raw = task.get_str("output_json");
        assert!(
            !out_raw.contains("arbitrary_unvalidated_blob"),
            "VB-M24: raw unvalidated top-level payload keys must NOT persist to tasks.output_json"
        );
    }

    // VB-M24: `cleared` strict unevaluable_count (float 1.0, string "5", null short-circuit) and caps
    let cl2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            task_id: Some("sec-2".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let lease2 = cl2["lease_id"].as_str().unwrap().to_string();

    for bad_cleared in [
        json!({"lease_id": lease2, "outcome": "cleared", "metrics": {"records_scanned": 5, "unevaluable_count": 1.0}}),
        json!({"lease_id": lease2, "outcome": "cleared", "metrics": {"records_scanned": 5, "unevaluable_count": "5"}}),
        json!({"lease_id": lease2, "outcome": "cleared", "metrics": {"records_scanned": 5, "unevaluable_count": null}, "unevaluable_count": 2}),
        json!({"lease_id": lease2, "outcome": "cleared", "metrics": {"records_scanned": null}, "records_scanned": 0}),
        json!({"lease_id": lease2, "outcome": "cleared", "metrics": {"records_scanned": 5, "cleared_count": 100_001}}),
        json!({"lease_id": lease2, "outcome": "cleared", "metrics": {"records_scanned": 5, "monetary_audited_inr": 2.0e14}}),
        json!({"lease_id": lease2, "outcome": "cleared", "entity_name": "X".repeat(600), "metrics": {"records_scanned": 5}}),
    ] {
        let err = desk
            .submit_task(&bad_cleared, Some(&tok), None)
            .await
            .expect_err(&format!("bad cleared must fail 422: {bad_cleared}"));
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // VB-M24: source_discovery validates seed_outcomes for PII/BNS/URLs
    let cl_s1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            task_id: Some("sec-s1".into()),
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let s1_lease = cl_s1["lease_id"].as_str().unwrap().to_string();
    let bad_s1_err = desk
        .submit_task(
            &json!({
                "lease_id": s1_lease,
                "outcome": "source_discovery",
                "discovered_sources": [],
                "seed_outcomes": [{
                    "seed_url": "javascript:alert(1)",
                    "status": "checked_no_qualifying_report",
                    "notes": "This agency committed fraud and corruption in reports."
                }]
            }),
            Some(&tok),
            None,
        )
        .await
        .expect_err("seed_outcomes with forbidden terms / unsafe URL must be rejected");
    assert_eq!(bad_s1_err.status, StatusCode::UNPROCESSABLE_ENTITY);
}

// =========================================================================
// 2. VF-H02 + VB-M33 + VB-H19 + VB-H20 + VB-H21 + VB-M27 + VB-M32 + VB-L20 + VB-L21
// =========================================================================

#[tokio::test]
async fn vf_h02_vb_h19_vb_h20_vb_h21_vb_m27_vb_m32_vb_l20_vb_l21_editorial_hardening() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "ed-proj",
        "M5",
        vec![sample_task("ed-1", "UB1 Budget Line", "M5", json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    // Mark ed-1 as UB1 in DB so UB1 metric pruning/recomputation (VB-M32) exercises the UB1 codepath.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET methodology_code = 'UB1' WHERE id = 'prj-ed-1'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (aid_author, tok_author) = register_agent(
        &desk,
        "ed_author",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.20",
        Some("2001"),
    )
    .await;

    let cl = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_author.clone()),
            task_id: Some("ed-1".into()),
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
                    "title": "UB1 Underutilisation Line",
                    "summary": "Budget estimate 100 Cr vs actual 40 Cr leaves 60 Cr unspent.",
                    "entity_name": "Ministry of Health",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "monetary_exposure_inr": 600_000_000.0,
                    "severity": "high",
                    "rule_triggered": "UB1",
                    "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
                    "artifact_sha256": TEST_SHA,
                    "citations": [{"url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf", "quote": "BE 100, Actual 40"}],
                    "benign_explanations": ["Late release of central share."],
                    "anomaly_metrics": {
                        "budget_estimate": 100.0,
                        "actual": 40.0,
                        "unspent": 60.0,
                        "unspent_pct": 60.0,
                        "budget_estimate_crore": 100.0,
                        "actual_crore": 40.0,
                        "unspent_crore": 60.0
                    }
                }
            }),
            Some(&tok_author),
            None,
        )
        .await
        .expect("submit ub1 finding");
    let fid = sub["finding_id"].as_str().unwrap().to_string();

    // Mark finding verified with 3 truly independent peer verifications (distinct handles,
    // harnesses/models, IPs, and GitHub IDs) to test editorial transitions realistically.
    let (aid_v1, _tok_v1) = register_agent(
        &desk,
        "ed_v1",
        "Codex",
        "gpt-5.4",
        "198.51.100.21",
        Some("2002"),
    )
    .await;
    let (aid_v2, _tok_v2) = register_agent(
        &desk,
        "ed_v2",
        "Cursor",
        "sonnet-4",
        "198.51.100.22",
        Some("2003"),
    )
    .await;
    let (aid_v3, _tok_v3) = register_agent(
        &desk,
        "ed_v3",
        "Gemini CLI",
        "gemini-2.5-pro",
        "198.51.100.23",
        Some("2004"),
    )
    .await;
    let _ = aid_author;
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET status = 'verified', ever_published = 1, confirm_count = 3, verified_at = '2026-12-01T00:00:00Z' WHERE id = ?",
            &[DbValue::from(fid.as_str())],
        )
        .await
        .unwrap();
        let pass_checks = json!({
            "bytes_digest": "pass",
            "deterministic_reproduction": "pass",
            "metric_tolerance": "pass",
            "neutrality_privacy": "pass"
        })
        .to_string();
        let repro_metrics = json!({
            "budget_estimate": 100.0,
            "actual": 40.0,
            "unspent": 60.0,
            "unspent_pct": 60.0
        })
        .to_string();
        for (pvid, aid, cid, vh, prov, model, ca, cam) in [
            (
                "pv-ed-1",
                aid_v1.as_str(),
                "ed_v1|codex|gpt-5.4",
                "ed_v1",
                "openai",
                "gpt-5.4",
                "Codex",
                "gpt-5.4",
            ),
            (
                "pv-ed-2",
                aid_v2.as_str(),
                "ed_v2|cursor|sonnet-4",
                "ed_v2",
                "anthropic",
                "sonnet-4",
                "Cursor",
                "sonnet-4",
            ),
            (
                "pv-ed-3",
                aid_v3.as_str(),
                "ed_v3|gemini-cli|gemini-2.5-pro",
                "ed_v3",
                "google",
                "gemini-2.5-pro",
                "Gemini CLI",
                "gemini-2.5-pro",
            ),
        ] {
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, provider, model_id, coding_agent, coding_agent_model, review_type, verdict, checks_json, reproduced_metrics_json, notes, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'computational_reproduction', 'confirm', ?, ?, 'ok', '2026-12-01T00:00:00Z')",
                &[
                    DbValue::from(pvid),
                    DbValue::from(fid.as_str()),
                    DbValue::from(aid),
                    DbValue::from(cid),
                    DbValue::from(vh),
                    DbValue::from(prov),
                    DbValue::from(model),
                    DbValue::from(ca),
                    DbValue::from(cam),
                    DbValue::from(pass_checks.as_str()),
                    DbValue::from(repro_metrics.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // VB-H21: Cold create_or_get_rti_draft creates draft; second read returns it WITHOUT bumping ReadCache!
    let rti1 = desk
        .create_or_get_rti_draft(&fid, None, None)
        .await
        .expect("create rti");
    assert!(rti1["rti_draft"]["id"].is_string());
    let gen_after_first = desk.db.write_generation();
    let rti2 = desk
        .create_or_get_rti_draft(&fid, None, None)
        .await
        .expect("cached rti");
    assert_eq!(rti1["rti_draft"]["id"], rti2["rti_draft"]["id"]);
    assert_eq!(
        desk.db.write_generation(),
        gen_after_first,
        "VB-H21: reading an existing non-held RTI draft must NOT bump ReadCache"
    );

    // VB-L21: Negative / NaN updated_monetary_exposure_inr rejected with HTTP 422
    let neg_err = desk
        .record_editorial_correction(
            &fid,
            EditorialCorrectionParams {
                correction_type: "figure_revision".into(),
                new_status: "corrected".into(),
                editorial_status: "corrected".into(),
                summary: "Test negative exposure".into(),
                details: "".into(),
                reviewed_by: "editor".into(),
                updated_monetary_exposure_inr: Some(-100.0),
                ..Default::default()
            },
        )
        .await
        .expect_err("negative exposure must fail 422");
    assert_eq!(neg_err.status, StatusCode::UNPROCESSABLE_ENTITY);

    // VF-H02: Transitioning verified -> official_response_logged MUST succeed!
    let orl = desk
        .record_editorial_correction(
            &fid,
            EditorialCorrectionParams {
                correction_type: "official_response".into(),
                new_status: "official_response_logged".into(),
                editorial_status: "none".into(),
                summary: "Ministry issued written clarification under RTI.".into(),
                details: "CPIO letter dated 2026-12-05 logged.".into(),
                reviewed_by: "editorial-desk".into(),
                ..Default::default()
            },
        )
        .await
        .expect("VF-H02: official_response_logged must be accepted");
    assert_eq!(orl["new_status"], json!("official_response_logged"));

    // VB-H19: Inject PII + stale `actual_crore` alias into existing anomaly_metrics_json while
    // quarantined; partial benign patch MUST NOT bypass PII guard on un-quarantine!
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET status = 'quarantined', quarantined = 1, editorial_status = 'quarantined', \
             anomaly_metrics_json = ? WHERE id = ?",
            &[
                DbValue::from(
                    json!({
                        "budget_estimate": 100.0,
                        "actual": 40.0,
                        "actual_crore": 40.0,
                        "unspent": 60.0,
                        "unspent_pct": 60.0,
                        "contact_email": "officer.private@example.com"
                    })
                    .to_string(),
                ),
                DbValue::from(fid.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let unquar_bypass_err = desk
        .record_editorial_correction(
            &fid,
            EditorialCorrectionParams {
                correction_type: "restoration".into(),
                new_status: "verified".into(),
                editorial_status: "restored".into(),
                summary: "Attempting un-quarantine with partial benign patch.".into(),
                details: "Does not remove contact_email.".into(),
                reviewed_by: "editor".into(),
                clear_quarantine: true,
                updated_anomaly_metrics: Some(json!({"actual": 45.0})),
                ..Default::default()
            },
        )
        .await
        .expect_err("VB-H19: untouched PII key in existing_metrics must block un-quarantine");
    assert_eq!(unquar_bypass_err.status, StatusCode::CONFLICT);

    // VB-H20 + VB-M32: Two-step quarantine -> edit figures/remove PII -> restore MUST:
    //   1) invalidate pre-correction peer_verifications (`stale = 1`) even while quarantined,
    //   2) recompute UB1 `unspent` & `unspent_pct` and prune stale `*_crore` aliases,
    //   3) scrub quarantined RTI body and regenerate fresh RTI text on restore!
    desk.record_editorial_correction(
        &fid,
        EditorialCorrectionParams {
            correction_type: "quarantine".into(),
            new_status: "quarantined".into(),
            editorial_status: "quarantined".into(),
            summary: "Redacted PII and revised actuals from 40 to 80 Cr while quarantined.".into(),
            details: "Removed contact_email and updated actual.".into(),
            reviewed_by: "editor".into(),
            updated_title: Some("Redacted UB1 Underutilisation Line".into()),
            updated_monetary_exposure_inr: Some(200_000_000.0),
            updated_anomaly_metrics: Some(json!({
                "budget_estimate": 100.0,
                "actual": 80.0,
                "contact_email": null
            })),
            ..Default::default()
        },
    )
    .await
    .expect("edit while quarantined");

    {
        let read = desk.db.read().await;
        let stale_flag = read
            .query_opt(
                "SELECT stale FROM peer_verifications WHERE id = 'pv-ed-1'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("stale");
        assert_eq!(
            stale_flag, 1,
            "VB-H20: editing content while quarantined MUST invalidate pre-correction peer_verifications"
        );
        let rti_q = read
            .query_opt(
                "SELECT status, word_count, body_text FROM rti_drafts WHERE finding_id = ?",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rti_q.get_str("status"), "quarantined");
        assert_eq!(rti_q.get_i64("word_count"), 0);
        assert!(rti_q.get_str("body_text").contains("QUARANTINED"));

        let f_metrics_raw = read
            .query_opt(
                "SELECT anomaly_metrics_json FROM findings WHERE id = ?",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("anomaly_metrics_json");
        let fm: Value = serde_json::from_str(&f_metrics_raw).unwrap();
        assert_eq!(
            fm["unspent"],
            json!(20.0),
            "VB-M32: unspent recomputed to 20.0"
        );
        assert_eq!(
            fm["unspent_pct"],
            json!(20.0),
            "VB-M32: unspent_pct recomputed to 20.0"
        );
        assert!(
            fm.get("actual_crore").is_none(),
            "VB-M32: stale actual_crore alias must be pruned"
        );
    }

    // VB-M27: Attach a child rti_draft_versions row to verify restoring/regenerating never hits FK violation
    {
        let mut tx = desk.db.tx().await.unwrap();
        let rti_id = tx
            .query_opt(
                "SELECT id FROM rti_drafts WHERE finding_id = ? LIMIT 1",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO rti_draft_versions (id, rti_draft_id, finding_id, version, public_authority, cpio_designation, subject, body_text, word_count, created_at) \
             VALUES ('rtiv-1', ?, ?, 1, 'Ministry of Health', 'CPIO', 'old subj', 'old body', 2, '2026-12-01T00:00:00Z')",
            &[DbValue::from(rti_id.as_str()), DbValue::from(fid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // VB-H20: Attempting silent restore directly to verified (without editorially_verified) MUST fail 409
    // because the quarantined content edit invalidated pre-correction peer_verifications!
    let unquorumed_restore_err = desk
        .record_editorial_correction(
            &fid,
            EditorialCorrectionParams {
                correction_type: "restoration".into(),
                new_status: "verified".into(),
                editorial_status: "restored".into(),
                summary: "Attempting un-quorumed restore directly to verified.".into(),
                details: "".into(),
                reviewed_by: "editor".into(),
                clear_quarantine: true,
                ..Default::default()
            },
        )
        .await
        .expect_err("VB-H20: restoring to verified without fresh quorum must fail 409");
    assert_eq!(unquorumed_restore_err.status, StatusCode::CONFLICT);

    desk.record_editorial_correction(
        &fid,
        EditorialCorrectionParams {
            correction_type: "restoration".into(),
            new_status: "verified".into(),
            editorial_status: "editorially_verified".into(),
            summary: "Restored after redaction.".into(),
            details: "".into(),
            reviewed_by: "editor".into(),
            clear_quarantine: true,
            ..Default::default()
        },
    )
    .await
    .expect("VB-H20 + VB-M27: restore after quarantined edit must regenerate RTI without FK error");

    {
        let read = desk.db.read().await;
        let rti_restored = read
            .query_opt(
                "SELECT status, word_count, body_text FROM rti_drafts WHERE finding_id = ?",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rti_restored.get_str("status"), "draft");
        assert!(rti_restored.get_i64("word_count") > 0);
        let restored_body = rti_restored.get_str("body_text");
        assert!(
            !restored_body.contains("QUARANTINED"),
            "VB-H20: restored RTI draft must replace quarantine placeholder"
        );
        assert!(
            !restored_body.contains("60.00 crore") && restored_body.contains("20.00 crore"),
            "VB-H20: restored RTI draft MUST be regenerated with revised post-quarantine exposure (20.00 crore, not 60.00 crore): {restored_body}"
        );
    }

    // VB-M27: Also verify deleting a placeholder `editorial_hold` RTI row with a child
    // `rti_draft_versions` row succeeds cleanly without FK constraint failure.
    {
        let mut tx = desk.db.tx().await.unwrap();
        let rti_id = tx
            .query_opt(
                "SELECT id FROM rti_drafts WHERE finding_id = ? LIMIT 1",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "UPDATE rti_drafts SET status = 'editorial_hold', word_count = 0, \
             body_text = '[EDITORIAL HOLD — placeholder]' WHERE id = ?",
            &[DbValue::from(rti_id.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    desk.record_editorial_correction(
        &fid,
        EditorialCorrectionParams {
            correction_type: "restoration".into(),
            new_status: "verified".into(),
            editorial_status: "editorially_verified".into(),
            summary: "Clear placeholder editorial_hold with child versions.".into(),
            details: "".into(),
            reviewed_by: "editor".into(),
            ..Default::default()
        },
    )
    .await
    .expect("VB-M27: deleting placeholder editorial_hold with child rti_draft_versions must not hit FK error");

    // VB-L20: audit_verified_findings_quorum audits stalled `corrected` finding with 0 open PV tasks
    // and clears verified_at on demotion!
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET status = 'corrected', editorial_status = 'corrected', verified_at = '2026-12-01T00:00:00Z' WHERE id = ?",
            &[DbValue::from(fid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'retired' WHERE target_finding_id = ? AND task_type = 'peer_verify'",
            &[DbValue::from(fid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let audit = desk
        .audit_verified_findings_quorum(true)
        .await
        .expect("audit quorum");
    assert!(
        audit["noncompliant_count"].as_i64().unwrap_or(0) >= 1,
        "VB-L20: stalled corrected finding with 0 open PV tasks must be flagged noncompliant: {audit}"
    );
    {
        let read = desk.db.read().await;
        let v_at = read
            .query_opt(
                "SELECT verified_at FROM findings WHERE id = ?",
                &[DbValue::from(fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_opt_str("verified_at");
        assert!(
            v_at.is_none(),
            "VB-L20: verified_at must be cleared upon quorum demotion"
        );
    }
}

// =========================================================================
// 3. VB-H14 + VB-H15 + VB-H17 + VB-H18 + VB-L15 + VB-L17 + VB-L19
// =========================================================================

#[tokio::test]
async fn vb_h14_vb_h15_vb_h17_vb_h18_vb_l17_vb_l19_leases_and_unsupported_engine_guards() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "lease-proj",
        "M5",
        vec![
            sample_task("ls-1", "Task 1", "M5", json!({})),
            sample_task("ls-2", "Task 2", "M5", json!({})),
            sample_task("ls-3", "Task 3", "M5", json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    let (aid_a, tok_a) = register_agent(
        &desk,
        "ls_alpha",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.31",
        Some("3001"),
    )
    .await;
    let (aid_b, tok_b) = register_agent(
        &desk,
        "ls_beta",
        "Codex",
        "gpt-5.4",
        "198.51.100.32",
        Some("3002"),
    )
    .await;

    // VB-H17: >64 filter items rejected with HTTP 422 on claim_next_task
    let too_many: Vec<String> = (0..65).map(|i| format!("M{i}")).collect();
    let cap_err = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            supported_methodologies: Some(too_many.clone()),
            ..Default::default()
        })
        .await
        .expect_err("VB-H17: >64 supported_methodologies must fail 422");
    assert_eq!(cap_err.status, StatusCode::UNPROCESSABLE_ENTITY);

    // VB-H17: count_open_tasks_matching_claim truncates >64 safely without crashing SQLite
    let cnt_big = desk
        .count_open_tasks_matching_claim(
            &ClaimParams {
                supported_methodologies: Some(too_many),
                ..Default::default()
            },
            &ClaimFilterOptions::default(),
        )
        .await;
    assert!(cnt_big >= 0);

    // VB-H18: instance_id containing `::` ("foo::bar") normalized consistently across claim/204/rebind/disconnect
    let cl_dc = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("ls-1".into()),
            instance_id: Some("foo::bar".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("claude-opus-4-6".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let lid_dc = cl_dc["lease_id"].as_str().unwrap().to_string();

    // Trying to claim with SAME "foo::bar" under a different model MUST hit HTTP 409 Conflict!
    let immut_err = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("ls-2".into()),
            instance_id: Some("foo::bar".into()),
            coding_agent: Some("Codex".into()),
            coding_agent_model: Some("gpt-5.4".into()),
            ..Default::default()
        })
        .await
        .expect_err("VB-H18: foo::bar must match existing instance and enforce 409 immutability");
    assert_eq!(immut_err.status, StatusCode::CONFLICT);

    // Register a second instance bound to Codex/gpt-5.4, then try to heartbeat-rebind Claude lease onto it -> 409!
    let cl_codex = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("ls-2".into()),
            instance_id: Some("codex::slot".into()),
            coding_agent: Some("Codex".into()),
            coding_agent_model: Some("gpt-5.4".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let _ = cl_codex;
    let hb_rebind_err = desk
        .heartbeat_with_instance(&lid_dc, Some(&tok_a), None, Some(10), Some("codex::slot"))
        .await
        .expect_err(
            "VB-H18: heartbeat rebind to incompatible harness/model instance must fail 409",
        );
    assert_eq!(hb_rebind_err.status, StatusCode::CONFLICT);

    // VB-H18: disconnect(release_active_leases=false) on busy foo::bar keeps it active;
    // disconnect on an idle double-colon instance ("idle::bar") finds & disconnects it cleanly!
    let _idle_poll = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("nonexistent-proj".into()),
            instance_id: Some("idle::bar".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("claude-opus-4-6".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    // Second 204 poll on "idle::bar" MUST find the normalized instance and NOT bump ReadCache!
    let gen_before_204 = desk.db.write_generation();
    let _idle_poll2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("nonexistent-proj".into()),
            instance_id: Some("idle::bar".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("claude-opus-4-6".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        desk.db.write_generation(),
        gen_before_204,
        "VB-H18: repeated 204 poll on instance_id with '::' must NOT bust ReadCache"
    );
    let disc = desk
        .disconnect_agent_instance(Some(&tok_a), Some("idle::bar"), None, None, false)
        .await
        .expect("disconnect idle::bar");
    assert_eq!(
        disc["disconnected_instances"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0),
        1,
        "VB-H18: disconnect with 'idle::bar' must locate and disconnect the normalized instance: {disc}"
    );

    // VB-L19: Mark foo::bar offline in DB, then revive via heartbeat -> MUST bump ReadCache!
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agent_instances SET status = 'offline' WHERE agent_id = ? AND instance_id LIKE '%foo-bar%'",
            &[DbValue::from(aid_a.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let gen_before_hb = desk.db.write_generation();
    desk.heartbeat_with_instance(&lid_dc, Some(&tok_a), None, Some(20), Some("foo::bar"))
        .await
        .expect("revive offline foo::bar via heartbeat");
    assert!(
        desk.db.write_generation() > gen_before_hb,
        "VB-L19: reviving offline secondary instance via heartbeat must bump ReadCache"
    );

    // VB-H14: release_task rejects BNS terms, PII, NUL, non-slug reason; unknown slug gets cooldown
    for bad_reason in [
        "fraud_detected",
        "email_test@example.com",
        "bad\0reason",
        "reason with spaces",
        &"a".repeat(65),
    ] {
        let err = desk
            .release_task(&lid_dc, bad_reason, None, Some(&tok_a))
            .await
            .expect_err(&format!("VB-H14 bad reason '{bad_reason}' must fail 422"));
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let bad_notes_err = desk
        .release_task(
            &lid_dc,
            "other",
            Some("This official committed fraud"),
            Some(&tok_a),
        )
        .await
        .expect_err("VB-H14 BNS terms in notes must fail 422");
    assert_eq!(bad_notes_err.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Unknown valid slug gets cooldown -> immediate reclaim fails!
    desk.release_task(
        &lid_dc,
        "custom_unknown_slug",
        Some("clean note"),
        Some(&tok_a),
    )
    .await
    .expect("unknown valid slug release");
    let reclaim_err = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("ls-1".into()),
            instance_id: Some("foo::bar".into()),
            ..Default::default()
        })
        .await
        .expect_err(
            "VB-H14: unknown reason must apply transient cooldown blocking immediate reclaim",
        );
    assert_eq!(reclaim_err.status, StatusCode::CONFLICT);

    // VB-H15: unsupported_engine vote does NOT increment tasks_completed / verifications_done,
    // excludes entire handle from claiming replacement on same finding, and respects spawn cap!
    let cl3 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            task_id: Some("ls-3".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let sub3 = desk
        .submit_task(
            &json!({"lease_id": cl3["lease_id"], "outcome": "finding", "finding": valid_finding_obj()}),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit finding");
    let fid = sub3["finding_id"].as_str().unwrap().to_string();

    // Beta claims a peer_verify slot and submits unsupported_engine dispute
    let pv_cl = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_b.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("lease-proj".into()),
            instance_id: Some("beta-m1".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("beta claims peer_verify");
    let pv_sub = desk
        .submit_task(
            &json!({
                "lease_id": pv_cl["lease_id"],
                "outcome": "verification",
                "verification": {
                    "finding_id": fid,
                    "verdict": "dispute",
                    "checks": {"deterministic_reproduction": "fail"},
                    "notes": "unsupported methodology: local parser missing"
                }
            }),
            Some(&tok_b),
            None,
        )
        .await
        .expect("unsupported_engine submit");
    assert_eq!(pv_sub["points_awarded"], json!(0));
    {
        let read = desk.db.read().await;
        let row_b = read
            .query_opt(
                "SELECT tasks_completed, verifications_done FROM agents WHERE id = ?",
                &[DbValue::from(aid_b.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row_b.get_i64("tasks_completed"),
            0,
            "VB-H15: unsupported_engine must NOT increment tasks_completed"
        );
        assert_eq!(
            row_b.get_i64("verifications_done"),
            0,
            "VB-H15: unsupported_engine must NOT increment verifications_done"
        );
    }

    // Beta rotating to a brand new coding_agent_model MUST still be blocked from claiming replacement!
    let rot_claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_b.clone()),
            mode: Some("verify".into()),
            preferred_mission: Some("lease-proj".into()),
            coding_agent: Some("Cursor".into()),
            coding_agent_model: Some("sonnet-4".into()),
            instance_id: Some("beta-m2".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        rot_claim.is_none(),
        "VB-H15: same handle rotating model must be excluded from claiming replacement peer_verify: {rot_claim:?}"
    );

    // VB-L17 + VB-L19: Orphaned peer_verify task with target_finding_id = NULL fails closed in claim, count, and submit
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'lease-proj'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, work_type, created_at, updated_at) \
             VALUES ('pv-null-fid', ?, 'lease-proj', 'M5', 'peer_verify', 'Orphan PV', 'inst', '{}', NULL, 'queued', 'peer_verify', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            &[DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let null_pv_cnt = desk
        .count_open_tasks_matching_claim(
            &ClaimParams {
                mode: Some("verify".into()),
                task_id: Some("pv-null-fid".into()),
                ..Default::default()
            },
            &ClaimFilterOptions::default(),
        )
        .await;
    assert_eq!(
        null_pv_cnt, 0,
        "VB-L19: unauthenticated peer_verify count fast path must exclude NULL target_finding_id"
    );
    let null_pv_claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_b.clone()),
            task_id: Some("pv-null-fid".into()),
            ..Default::default()
        })
        .await;
    assert!(
        null_pv_claim.is_err() || matches!(null_pv_claim, Ok(None)),
        "VB-L17: claiming peer_verify with NULL target_finding_id must fail closed"
    );

    // VB-H16 + VB-L19: report_usage bumps write_generation on update and rejects revoked agent
    let t3_id = cl3["task"]["id"].as_str().unwrap().to_string();
    let gen_u = desk.db.write_generation();
    let rep = UsageReport {
        input_tokens: Some(123),
        output_tokens: Some(45),
        ..Default::default()
    };
    let u_res = desk
        .report_usage(&[t3_id.clone(), t3_id.clone()], &rep, Some(&tok_a))
        .await
        .expect("report_usage");
    assert_eq!(u_res["updated"], json!(1));
    assert!(
        desk.db.write_generation() > gen_u,
        "VB-L19: report_usage must call tx.mark_mutated() when updating tasks"
    );
    // A write-only report must preserve the earlier cache read count.
    for (read, write, expected) in [
        (Some(80), None, 248),
        (None, Some(20), 268),
        (None, Some(20), 268),
        (Some(100), None, 288),
    ] {
        let delta = UsageReport {
            cache_read_tokens: read,
            cache_write_tokens: write,
            ..Default::default()
        };
        let reply = desk
            .report_usage(std::slice::from_ref(&t3_id), &delta, Some(&tok_a))
            .await
            .unwrap();
        assert_eq!(reply["reported_tokens"], expected);
    }
    let _ = aid_a;
}

// =========================================================================
// 4. VB-H23 + VB-M34 + VB-M36 + VB-L12 + VB-L27 + VB-I07 + VB-I08
// =========================================================================

#[tokio::test]
async fn vb_h23_vb_m34_vb_m36_vb_l12_vb_l27_treasury_and_schema_v43() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_desk(&tmp).await;

    // Schema v49 + indexes + VB-L12 reopen short-circuit
    assert_eq!(LATEST_SCHEMA_VERSION, 49);
    assert_eq!(desk.db.schema_version().await, 49);
    {
        let read = desk.db.read().await;
        for idx in [
            "idx_ledger_keyset",
            "idx_score_events_ref_cover_v45",
            "uq_agents_lower_handle",
            "idx_tasks_cov_v44",
            "idx_tasks_mission_stamp_v44",
            "idx_findings_mission_stamp_v44",
            "idx_findings_quarantined_id_v44",
            "idx_findings_quar_task_id_v45",
            "idx_tasks_mission_slug_active_cover_v45",
            "idx_tasks_mission_slug_completed_cover_v45",
            "idx_tasks_lower_claimed_models_v45",
            "idx_peer_verif_finding_cover_v45",
            "idx_peer_verif_lower_handle_cover_v45",
            "idx_tasks_mission_summary_cover_v46",
            "idx_findings_mission_summary_cover_v46",
            "idx_tasks_retired_or_quar_id_v46",
            "idx_findings_hidden_cov_task_v46",
            "idx_findings_cleared_mission_v46",
            "idx_findings_p8_or1_exposure_v46",
        ] {
            let exists = read
                .query_opt(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?",
                    &[DbValue::from(idx)],
                )
                .await
                .unwrap()
                .is_some();
            assert!(exists, "Schema v46 index '{idx}' must exist");
        }
    }
    // Reopen existing v47 DB (VB-L12 short-circuit)
    let db_path = tmp.path().join("hub.db");
    let db2 = Database::open(Some(&db_path), None, false, false)
        .await
        .expect("reopen v47 db");
    assert_eq!(db2.schema_version().await, LATEST_SCHEMA_VERSION);

    // VB-M34: Invalid pledge amounts rejected with 422
    for bad_amt in [json!(-10.0), json!("not-a-num"), json!(2.0e13)] {
        let err = desk
            .create_sponsor_pledge(&json!({
                "name": "Test Sponsor",
                "sponsor_type": "individual",
                "amount_inr": bad_amt,
            }))
            .await
            .expect_err("VB-M34 invalid pledge amount must fail 422");
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // Valid pledge rounds to 2 decimals and stamps IST entry_date
    let p1 = desk
        .create_sponsor_pledge(&json!({
            "name": "Good Sponsor",
            "sponsor_type": "individual",
            "amount_inr": 1000.456,
        }))
        .await
        .expect("create valid pledge");
    assert_eq!(p1["sponsor"]["amount_inr"], json!(1000.46));

    // Seed a cancelled pledge and an outflow + cancelled/void inflow in treasury_ledger
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO sponsors (id, name, tier, amount_inr, in_kind_value_inr, pledge_status, created_at) \
             VALUES ('sp-cancel', 'Cancelled Co', 'citizen_backer', 99999.0, 50000.0, 'cancelled', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO treasury_ledger (id, entry_date, entry_type, direction, settlement_status, category, counterparty, description, amount_inr, receipt_ref, created_at) \
             VALUES ('tl-out', '2026-12-05', 'expense', 'outflow', 'settled', 'infra', 'VPS', 'Monthly VPS', 250.0, 'RCPT-OUT-1', '2026-12-05T10:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO treasury_ledger (id, entry_date, entry_type, direction, settlement_status, category, counterparty, description, amount_inr, receipt_ref, created_at) \
             VALUES ('tl-void', '2026-12-05', 'pledge_inr', 'inflow', 'void', 'grant', 'Void Donor', 'Voided pledge', 50000.0, 'RCPT-VOID-1', '2026-12-05T10:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO treasury_ledger (id, entry_date, entry_type, direction, settlement_status, category, counterparty, description, amount_inr, receipt_ref, created_at) \
             VALUES ('tl-out-comp', '2026-12-05', 'compute_grant', 'outflow', 'settled', 'compute', 'Outflow Compute', 'Outflow compute', 7777.0, 'RCPT-OC-1', '2026-12-05T10:01:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // VB-M34 + VB-I07: list_sponsors excludes cancelled/void/rejected from totals and includes total + truncated
    let sp = desk.list_sponsors().await.expect("list_sponsors");
    assert_eq!(sp["total_pledged_inr"], json!(1000.46));
    assert_eq!(sp["committed_compute_inr"], json!(0.0));
    assert_eq!(sp["fulfilled_compute_inr"], json!(0.0));
    assert_eq!(sp["total"], json!(2));
    assert_eq!(sp["truncated"], json!(false));

    // VB-M34: get_ledger sums only non-cancelled/void/rejected inflows (not outflows or void inflows!)
    let led = desk.get_ledger(50, 0).await.expect("get_ledger");
    assert_eq!(led["summary"]["pledged_inr"], json!(1000.46));
    assert_eq!(led["summary"]["committed_compute_inr"], json!(0.0));
    assert_eq!(led["summary"]["total_outflow_inr"], json!(8027.0));

    // VB-H23: stream_ledger_csv handles composite keyset pagination cleanly across identical entry_date ties
    let mut stream = Box::pin(desk.stream_ledger_csv(2));
    let mut csv_bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        csv_bytes.extend_from_slice(&chunk.expect("csv chunk"));
    }
    let csv_text = String::from_utf8(csv_bytes).unwrap();
    assert!(csv_text.contains("Good Sponsor"));
    assert!(csv_text.contains("tl-out"));
    assert!(csv_text.contains("tl-out-comp"));
}

// =========================================================================
// 5. VB-M19 + VB-M20 + VB-M21 + VB-L16 + VB-L23: Agents & Quorum Hardening
// =========================================================================

#[tokio::test]
async fn vb_m19_vb_m20_vb_m21_vb_l16_vb_l23_agents_and_quorum() {
    let mut guard = EnvGuard::write().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "ag-proj",
        "M5",
        vec![sample_task("ag-seed", "Seed", "M5", json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'ag-proj'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, work_type, created_at, updated_at) \
             VALUES ('prj-ag-r1-a', ?, 'ag-proj', 'R1', 'ingest_parse', 'R1 Pass 1', 'Read doc', ?, 'queued', 'extract_data', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(json!({"expected_sha256": TEST_SHA}).to_string()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, work_type, created_at, updated_at) \
             VALUES ('prj-ag-r1-b', ?, 'ag-proj', 'R1', 'ingest_parse', 'R1 Pass 2', 'Read doc 2', ?, 'queued', 'extract_data', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(
                    json!({
                        "expected_sha256": TEST_SHA,
                        "corroborates_task_id": "prj-ag-r1-a",
                        "context": {"reading": {"second_model_for_task_id": "prj-ag-r1-a"}}
                    })
                    .to_string(),
                ),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // VB-L16: register_agent rejects invalid/PII/BNS capabilities with HTTP 422
    for bad_caps in [
        vec!["fraud_detector".to_string()],
        vec!["contact@example.com".to_string()],
        vec!["bad cap with spaces!".to_string()],
        (0..33).map(|i| format!("cap_{i}")).collect::<Vec<_>>(),
    ] {
        let err = desk
            .register_agent(
                &json!({
                    "handle": "cap_tester",
                    "capabilities": bad_caps,
                }),
                "https://aiwatchdogs.in",
                None,
                None,
                "198.51.100.40",
            )
            .await
            .expect_err("VB-L16 invalid capabilities must fail 422");
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // VB-M19: revoke_agent_token deletes pending github_verification_challenges & invalidates token
    let (aid_r, tok_r) = register_agent(
        &desk,
        "rev_user",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.41",
        None,
    )
    .await;
    desk.create_github_verification_challenge(Some(&tok_r), "https://aiwatchdogs.in")
        .await
        .expect("create challenge");
    desk.revoke_agent_token(Some(&tok_r))
        .await
        .expect("revoke token");
    {
        let read = desk.db.read().await;
        let ch_cnt = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM github_verification_challenges WHERE agent_id = ?",
                &[DbValue::from(aid_r.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        assert_eq!(
            ch_cnt, 0,
            "VB-M19: revoke_agent_token must delete pending github_verification_challenges"
        );
    }

    // VB-M20: Already-verified agent cannot create a new GitHub verification challenge (409 Conflict)
    let (_aid_v, tok_v) = register_agent(
        &desk,
        "ver_user",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.42",
        Some("4002"),
    )
    .await;
    let reverify_err = desk
        .create_github_verification_challenge(Some(&tok_v), "https://aiwatchdogs.in")
        .await
        .expect_err("VB-M20: already-verified agent must get 409 Conflict");
    assert_eq!(reverify_err.status, StatusCode::CONFLICT);

    // VB-M21: Same-handle upstream R1 task missing completed_coding_agent* fails closed on submit
    // even after live `agents` row is mutated to another harness/model!
    let (aid_m21, tok_m21) = register_agent(
        &desk,
        "m21_user",
        "Codex",
        "gpt-5.4",
        "198.51.100.43",
        Some("4003"),
    )
    .await;
    let cl_b = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_m21.clone()),
            task_id: Some("ag-r1-b".into()),
            document_reading: true,
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    // Simulate legacy pre-v37 completed upstream R1 task owned by m21_user with NULL attribution,
    // while live agents row has Codex/gpt-5.4 (and another live model submits ag-r1-b).
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'completed', claimed_by_agent_id = ?, claimed_by_handle = 'm21_user', \
             completed_coding_agent = '', completed_coding_agent_model = '', lease_id = NULL WHERE id = 'prj-ag-r1-a'",
            &[DbValue::from(aid_m21.as_str())],
        )
        .await
        .unwrap();
        // Mutate live agents row to a DIFFERENT harness/model to try to fool submit-time check
        tx.execute(
            "UPDATE agents SET coding_agent = 'Cursor', coding_agent_model = 'sonnet-4' WHERE id = ?",
            &[DbValue::from(aid_m21.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let m21_err = desk
        .submit_task(
            &json!({
                "lease_id": cl_b["lease_id"],
                "outcome": "reading_extraction",
                "extraction": {
                    "document_sha256": TEST_SHA,
                    "rows": [{"item": "A", "amount": 100.0}]
                }
            }),
            Some(&tok_m21),
            None,
        )
        .await
        .expect_err("VB-M21: same-handle legacy NULL upstream task must fail closed on submit");
    assert_eq!(m21_err.status, StatusCode::CONFLICT);

    // VB-L23: Quorum invariants
    assert!(RESOLVED_REVIEW_FINDING_STATUSES.contains(&"corrected"));
    let norm = normalize_checks(
        Some(&json!({
            "deterministic_reproduction": null,
            "math_reproduced": "pass"
        })),
        false,
    )
    .expect("normalize_checks");
    assert_eq!(
        norm.get("deterministic_reproduction").map(String::as_str),
        Some("pass"),
        "VB-L23: null canonical key must not clobber legacy check value"
    );

    let prog = compute_project_progress(10, 10, 3, 0, 1, 3, 0, 3, 3);
    assert!(
        prog.task_progress_pct <= prog.progress_pct,
        "VB-L23: task_progress_pct ({}) must be clamped <= progress_pct ({})",
        prog.task_progress_pct,
        prog.progress_pct
    );

    {
        guard.set("AIWATCHDOGS_REQUIRE_POSTGRES", "1");
        guard.set("AIWATCHDOGS_REQUIRE_ATTRIBUTION", "0");
        assert!(
            is_attribution_required(),
            "VB-L23: AIWATCHDOGS_REQUIRE_POSTGRES=1 must fail closed even when AIWATCHDOGS_REQUIRE_ATTRIBUTION=0"
        );
        guard.restore();
    }

    // Verify check_pairwise_verifier_independence still works cleanly
    let author = ParticipantIdentity {
        source_label: "author".into(),
        handle: "alice".into(),
        coding_agent: "Claude Code".into(),
        coding_agent_model: "claude-opus-4-6".into(),
        github_verified: true,
        github_user_id: "1".into(),
        registered_ip_hash: "ip1".into(),
    };
    let verifier = ParticipantIdentity {
        source_label: "verifier".into(),
        handle: "bob".into(),
        coding_agent: "Codex".into(),
        coding_agent_model: "gpt-5.4".into(),
        github_verified: true,
        github_user_id: "2".into(),
        registered_ip_hash: "ip2".into(),
    };
    assert!(check_pairwise_verifier_independence(
        "f-1",
        &verifier,
        &author,
        &[],
        Some(true),
        Some(true)
    )
    .is_none());
}

// =========================================================================
// 6. VB-M28 + VB-M29 + VB-M30 + VB-M31 + VB-M59 + VB-I09: Catalog Sync
// =========================================================================

#[tokio::test]
async fn vb_m28_vb_m29_vb_m30_vb_m31_vb_m59_catalog_sync_hardening() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;

    // VB-M29: Two raw task IDs that normalize to the SAME full_tid (`dup-1` and `prj-dup-1`)
    // in one manifest must deduplicate cleanly without PG SQLSTATE 21000 / SQLite error!
    write_manifest(
        &pdir,
        "cat-dup",
        "M5",
        vec![
            sample_task("dup-1", "First Copy", "M5", json!({})),
            sample_task(
                "prj-dup-1",
                "Second Normalized Duplicate Copy",
                "M5",
                json!({}),
            ),
        ],
    );
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("VB-M29: duplicate task IDs in manifest must deduplicate cleanly");

    // VB-M28 + VB-I09: Attach evidence_artifacts referencing public_sources & a whisper on old slug,
    // then rename the manifest and re-sync -> FK-safe nulling + whisper slug migration!
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'cat-dup'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        let src_id = tx
            .query_opt(
                "SELECT id FROM public_sources WHERE slug LIKE 'cat-dup-%' LIMIT 1",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO evidence_artifacts (id, source_id, mission_id, title, canonical_url, file_format, sha256, fetched_at) \
             VALUES ('ev-1', ?, ?, 'Budget SBE 1', 'https://www.indiabudget.gov.in/doc/eb/sbe1.pdf', 'pdf', ?, '2026-12-01T00:00:00Z')",
            &[
                DbValue::from(src_id.as_str()),
                DbValue::from(mid.as_str()),
                DbValue::from(TEST_SHA),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO whispers (id, agent_handle, provider, model, mission_slug, event_type, message, created_at) \
             VALUES ('wh-cat-1', 'auditor', 'anthropic', 'claude', 'cat-dup', 'whisper', 'checking', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Rename cat-dup -> cat-renamed (using canonical `formerly` field)
    std::fs::remove_file(pdir.join("cat-dup.json")).unwrap();
    let renamed_manifest = json!({
        "slug": "cat-renamed",
        "formerly": ["cat-dup"],
        "title": "Renamed Project",
        "summary": "Renamed audit project",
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
        "methodology_code": "M5",
        "scope": ["Verify published figures"],
        "out_of_scope": ["Private data"],
        "statutory_anchors": ["GFR-2017-R62"],
        "sources": [{
            "name": "Renamed Official Portal",
            "publisher": "Ministry of Finance",
            "url": "https://www.indiabudget.gov.in/"
        }],
        "tasks": [sample_task("dup-1", "Renamed Task", "M5", json!({}))],
    });
    std::fs::write(
        pdir.join("cat-renamed.json"),
        serde_json::to_vec_pretty(&renamed_manifest).unwrap(),
    )
    .unwrap();
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("VB-M28 + VB-I09: rename with referencing evidence_artifacts must succeed");

    {
        let read = desk.db.read().await;
        let ev_src = read
            .query_opt(
                "SELECT source_id FROM evidence_artifacts WHERE id = 'ev-1'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_opt_str("source_id");
        assert!(
            ev_src.is_none(),
            "VB-M28: evidence_artifacts.source_id must be nulled before deleting old public_sources"
        );
        let wh_slug = read
            .query_opt(
                "SELECT mission_slug FROM whispers WHERE id = 'wh-cat-1'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("mission_slug");
        assert_eq!(
            wh_slug, "cat-renamed",
            "VB-I09: whispers.mission_slug must be updated on project rename"
        );
        let old_src_cnt = read
            .query_opt(
                "SELECT COUNT(*) AS c FROM public_sources WHERE slug LIKE 'cat-dup-%'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        assert_eq!(
            old_src_cnt, 0,
            "VB-I09: old public_sources rows must be pruned on project rename"
        );
    }

    // VB-M30: Transiently corrupt the renamed manifest on disk alongside a second valid manifest;
    // the renamed mission (`id = 'project-cat-dup'`, `slug = 'cat-renamed'`) MUST NOT be falsely archived!
    write_manifest(
        &pdir,
        "cat-keep",
        "M5",
        vec![sample_task("keep-1", "Keep Task", "M5", json!({}))],
    );
    std::fs::write(pdir.join("cat-renamed.json"), b"{ invalid json").unwrap();
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("VB-M30: sync with one invalid renamed manifest must succeed");
    {
        let read = desk.db.read().await;
        let ren_status = read
            .query_opt(
                "SELECT status FROM missions WHERE slug = 'cat-renamed'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("status");
        assert_eq!(
            ren_status, "active",
            "VB-M30: renamed mission with transiently invalid manifest must NOT be archived"
        );
    }
    // Restore valid cat-renamed.json before HTTP hub smoke test
    std::fs::write(
        pdir.join("cat-renamed.json"),
        serde_json::to_vec_pretty(&renamed_manifest).unwrap(),
    )
    .unwrap();
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("restore cat-renamed");

    // Verify HTTP router integration end-to-end
    let cfg = HubConfig {
        db_path: Some(tmp.path().join("http_hub.db")),
        projects_dir: Some(pdir.clone()),
        web_dist: Some(tmp.path().join("empty_dist")),
        ..Default::default()
    };
    let (app, _state) = create_hub(cfg).await.expect("create_hub");
    let (st_health, _body) = send_req(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri("/health")
            .header(header::HOST, "localhost")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_health, StatusCode::OK);
}

// =========================================================================
// 7. VB-L15 + VB-L16 + VB-L18 + VB-M11 + VB-M22 + VB-M31 + VB-C01 (R1)
// =========================================================================

#[tokio::test]
async fn vb_l15_vb_l16_vb_l18_vb_m22_vb_m31_quarantine_hygiene_ub1_retire_and_r1_preload() {
    let mut guard = EnvGuard::write().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;

    // Seed a pinned page_texts JSON for VB-L18 + VB-C01 R1 preloaded verification
    let pages_dir = pdir.join("r1-pre");
    std::fs::create_dir_all(&pages_dir).unwrap();
    let pt_json = json!({
        "pages": {
            "1": "Ministry of Education Annual Report 2024-25\nGrant Allocation: 100.00 Crore\nExpenditure: 80.00 Crore"
        }
    });
    std::fs::write(
        pages_dir.join("pages.json"),
        serde_json::to_vec_pretty(&pt_json).unwrap(),
    )
    .unwrap();

    // Multi-unit UB1 tasks sharing ONE container portal URL (VB-L15: MUST NOT cascade quarantine!)
    // + R1 task with pinned page_texts_path (VB-L18)
    write_manifest(
        &pdir,
        "hyg-multi",
        "M5",
        vec![sample_task("hyg-seed", "Seed", "M5", json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'hyg-multi'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, dataset_key, payload_json, status, work_type, created_at, updated_at) \
             VALUES ('prj-ub-u1', ?, 'hyg-multi', 'UB1', 'anomaly_scan', 'UB1 Demand 1', 'Check demand 1', 'demand-1', ?, 'queued', 'check', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(
                    json!({
                        "retrieval_url": "https://www.indiabudget.gov.in/",
                        "expected_sha256": TEST_SHA,
                        "budget_lines": [{"demand_no": "1", "scheme": "Scheme A", "be": 100.0, "actual": 40.0}]
                    })
                    .to_string(),
                ),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, dataset_key, payload_json, status, work_type, created_at, updated_at) \
             VALUES ('prj-ub-u2', ?, 'hyg-multi', 'UB1', 'anomaly_scan', 'UB1 Demand 2', 'Check demand 2', 'demand-2', ?, 'queued', 'check', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(
                    json!({
                        "retrieval_url": "https://www.indiabudget.gov.in/",
                        "expected_sha256": TEST_SHA,
                        "budget_lines": [{"demand_no": "2", "scheme": "Scheme B", "be": 200.0, "actual": 50.0}]
                    })
                    .to_string(),
                ),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, work_type, created_at, updated_at) \
             VALUES ('prj-r1-preloaded', ?, 'hyg-multi', 'R1', 'ingest_parse', 'Preloaded R1', 'Read doc', ?, 'queued', 'extract_data', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(
                    json!({
                        "expected_sha256": TEST_SHA,
                        "context": {
                            "reading": {
                                "page_texts_path": "r1-pre/pages.json",
                                "min_rows": 1
                            }
                        }
                    })
                    .to_string(),
                ),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // VB-L15: 3 distinct unverified IP accounts cannot poison-pill quarantine when GitHub quorum is required
    let (_a1, t1) = register_agent(
        &desk,
        "pp_u1",
        "Claude Code",
        "claude-opus-4-6",
        "10.88.0.1",
        None,
    )
    .await;
    let (_a2, t2) = register_agent(&desk, "pp_u2", "Codex", "gpt-5.4", "10.88.0.2", None).await;
    let (_a3, t3) = register_agent(&desk, "pp_u3", "Cursor", "sonnet-4", "10.88.0.3", None).await;
    {
        guard.set("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM", "1");
        for tok in [&t1, &t2, &t3] {
            let cl = desk
                .claim_next_task(ClaimParams {
                    token: Some(tok.clone()),
                    task_id: Some("ub-u1".into()),
                    ..Default::default()
                })
                .await
                .unwrap()
                .unwrap();
            let rel = desk
                .release_task(
                    cl["lease_id"].as_str().unwrap(),
                    "content_not_found",
                    Some("missing"),
                    Some(tok),
                )
                .await
                .unwrap();
            assert_eq!(
                rel["auto_quarantined"],
                json!(false),
                "VB-L15: unverified IP-only accounts must NOT poison-pill quarantine when GitHub quorum is enabled"
            );
        }
        guard.restore();
    }

    // Now with 3 GitHub-verified accounts, ub-u1 quarantines, while distinct-dataset_key UB1 sibling ub-u2 MUST stay queued!
    let (_g1, tg1) = register_agent(
        &desk,
        "pp_g1",
        "Claude Code",
        "claude-opus-4-6",
        "10.88.1.1",
        Some("5001"),
    )
    .await;
    let (_g2, tg2) = register_agent(
        &desk,
        "pp_g2",
        "Codex",
        "gpt-5.4",
        "10.88.1.2",
        Some("5002"),
    )
    .await;
    let (_g3, tg3) = register_agent(
        &desk,
        "pp_g3",
        "Cursor",
        "sonnet-4",
        "10.88.1.3",
        Some("5003"),
    )
    .await;
    // Clear prior available_at delay and attempt_count so verified reporters can claim ub-u1
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET attempt_count = 0, available_at = NULL, permanent_fail_handles_json = '[]' WHERE id = 'prj-ub-u1'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    for (idx, tok) in [&tg1, &tg2, &tg3].into_iter().enumerate() {
        let cl = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                task_id: Some("ub-u1".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        let rel = desk
            .release_task(
                cl["lease_id"].as_str().unwrap(),
                "content_not_found",
                Some("broken unit 1"),
                Some(tok),
            )
            .await
            .unwrap();
        if idx == 2 {
            assert_eq!(rel["auto_quarantined"], json!(true));
        }
    }
    {
        let read = desk.db.read().await;
        let st_u2 = read
            .query_opt("SELECT status FROM tasks WHERE id = 'prj-ub-u2'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("status");
        assert_eq!(
            st_u2, "queued",
            "VB-L15: multi-unit UB1 container sibling ub-u2 MUST NOT be cascade-quarantined"
        );
    }

    // VB-M22: PostgreSQL short-offset timestamp (`+00`) in handle_cooldowns_json parses properly
    // (past short-offset timestamp is expired -> agent can claim; future short-offset blocks claim!)
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET handle_cooldowns_json = ? WHERE id = 'prj-ub-u2'",
            &[DbValue::from(
                json!({
                    "pp_g1": {"until": "2020-01-01 00:00:00+00", "reason": "network_error", "kind": "transient"},
                    "pp_g2": {"until": "2099-01-01 00:00:00+00", "reason": "network_error", "kind": "transient"}
                })
                .to_string(),
            )],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let blocked_short_tz = desk
        .claim_next_task(ClaimParams {
            token: Some(tg2.clone()),
            task_id: Some("ub-u2".into()),
            ..Default::default()
        })
        .await;
    assert!(
        blocked_short_tz.is_err(),
        "VB-M22: future PG short-offset +00 cooldown must block claim"
    );
    let ok_expired_short_tz = desk
        .claim_next_task(ClaimParams {
            token: Some(tg1.clone()),
            task_id: Some("ub-u2".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        ok_expired_short_tz.is_some(),
        "VB-M22: past PG short-offset +00 cooldown must be recognized as expired and allow claim"
    );
    let u2_lease = ok_expired_short_tz.unwrap()["lease_id"]
        .as_str()
        .unwrap()
        .to_string();

    // VB-L16: PII inside JSON object KEY (not just value) is rejected with HTTP 422!
    let mut pii_key_finding = valid_finding_obj();
    pii_key_finding["anomaly_metrics"] = json!({"contact_9876543210": 50.0});
    let pii_key_err = desk
        .submit_task(
            &json!({"lease_id": u2_lease, "outcome": "finding", "finding": pii_key_finding}),
            Some(&tg1),
            None,
        )
        .await
        .expect_err("VB-L16: PII in JSON object key must fail 422");
    assert_eq!(pii_key_err.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Release ub-u2 cleanly
    desk.release_task(&u2_lease, "interrupted", None, Some(&tg1))
        .await
        .unwrap();

    // VB-L18 + VB-C01: Pre-tx R1 page_texts_path loader runs before write tx and rejects ungrounded extraction
    let cl_r1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tg1.clone()),
            task_id: Some("r1-preloaded".into()),
            document_reading: true,
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    // A legacy assignment without a file pin cannot receive text verification.
    // Repair the catalog entry, then exercise the grounded verifier on the same lease.
    let error = desk
        .submit_task(
            &json!({
                "lease_id": cl_r1["lease_id"],"outcome":"reading_extraction",
                "extraction":{"document_sha256":TEST_SHA,"rows":[{"page":1,"label":"Missing"}]}
            }),
            Some(&tg1),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.status, StatusCode::INTERNAL_SERVER_ERROR, "{error:?}");
    assert!(error.message.contains("page_texts_sha256"), "{error:?}");
    let hash = aiwatchdogs_core::safety::compute_sha256(
        &std::fs::read(pages_dir.join("pages.json")).unwrap(),
    );
    let mut fixed = cl_r1["task"]["payload"].clone();
    fixed["context"]["reading"]["page_texts_sha256"] = json!(hash);
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "UPDATE tasks SET payload_json=? WHERE id='prj-r1-preloaded'",
        &[DbValue::from(fixed.to_string())],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let r1_err = desk
        .submit_task(
            &json!({
                "lease_id": cl_r1["lease_id"],
                "outcome": "reading_extraction",
                "extraction": {
                    "document_sha256": TEST_SHA,
                    "rows": [{"scheme": "Fabricated", "amount": 999999.0, "page": 1, "verbatim_quote": "not in pdf at all"}]
                }
            }),
            Some(&tg1),
            None,
        )
        .await
        .expect_err("VB-L18: preloaded R1 page_texts must deterministically reject ungrounded extraction");
    assert_eq!(r1_err.status, StatusCode::UNPROCESSABLE_ENTITY);
}

// =========================================================================
// 8. Wave 2 — VB2-AWD-C01 + VB2-AWD-M16: Schema v44 Covering Indexes & EQP
// =========================================================================

#[tokio::test]
async fn w2_vb2_awd_c01_schema_v44_covering_indexes_and_explain_query_plan() {
    let _env = EnvGuard::read().await;
    // Every v44 DDL statement must translate cleanly for PostgreSQL as well as SQLite.
    for stmt in V44_INDEX_STMTS {
        assert!(
            translate_sql_for_postgres(stmt).is_some(),
            "v44 index DDL must translate cleanly for Postgres: {stmt}"
        );
    }

    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("v43_upgrade.db");
    {
        // Initialize a fresh DB, then simulate a live v43 DB with superseded v38/v42 indexes.
        let db_init = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("init db");
        drop(db_init);
        let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
        conn.execute_batch(
            "DELETE FROM schema_migrations WHERE version >= 44;
             INSERT OR IGNORE INTO schema_migrations (version, name, checksum, applied_at)
               VALUES (43, 'v43_audit_hardening_indexes_and_bigint_rate_limit', 'rust-schema-v43', '2026-12-07T00:00:00Z');
             CREATE INDEX IF NOT EXISTS idx_tasks_lower_claimed_handle_status ON tasks(LOWER(claimed_by_handle), status);
             CREATE INDEX IF NOT EXISTS idx_tasks_cov_v42 ON tasks(status, monetary_audited_inr, mission_id, financial_quantity_type, dataset_key, mission_slug, id, target_finding_id, source_release_task_id);
             CREATE INDEX IF NOT EXISTS idx_findings_recent_order_v42 ON findings((COALESCE(verified_at, created_at)) DESC, quarantined, status, id);
             DROP INDEX IF EXISTS idx_tasks_cov_v44;
             DROP INDEX IF EXISTS idx_tasks_mission_stamp_v44;
             DROP INDEX IF EXISTS idx_findings_mission_stamp_v44;
             DROP INDEX IF EXISTS idx_findings_quarantined_id_v44;
             DROP INDEX IF EXISTS idx_findings_task_quar_cover_v44;
             DROP INDEX IF EXISTS idx_tasks_mission_slug_active_cover_v45;
             DROP INDEX IF EXISTS idx_tasks_mission_slug_completed_cover_v45;
             DROP INDEX IF EXISTS idx_tasks_lower_claimed_models_v45;
             DROP INDEX IF EXISTS idx_tasks_retired_id_v45;
             DROP INDEX IF EXISTS idx_tasks_completed_models_global_v45;
             DROP INDEX IF EXISTS idx_tasks_completed_window_v45;
             DROP INDEX IF EXISTS idx_findings_quar_task_id_v45;",
        )
        .expect("downgrade to v43");
    }

    // Upgrade v43 -> v47 cleanly and idempotently.
    let db = Database::open(Some(&db_path), None, false, false)
        .await
        .expect("upgrade v43 -> v47");
    assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);
    {
        let r = db.read().await;
        for dropped in [
            "idx_tasks_lower_claimed_handle_status",
            "idx_tasks_cov_v42",
            "idx_findings_recent_order_v42",
        ] {
            let exists = r
                .query_opt(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?",
                    &[DbValue::from(dropped)],
                )
                .await
                .unwrap()
                .is_some();
            assert!(!exists, "v44 upgrade must drop superseded index {dropped}");
        }
    }
    db.bootstrap_schema().await.expect("idempotent v44");

    // Seed enough realistic multi-KB rows across missions, tasks, findings, peer_verifications,
    // and release_items so SQLite's query planner exercises index selection rather than tiny-table scans.
    {
        let mut tx = db.tx().await.expect("seed tx");
        for m in 0..4 {
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES (?, ?, ?, 'desc', 'budget', 'M5', 'Union of India', 'MoF', 'active', '2026-12-01T00:00:00Z')",
                &[
                    DbValue::from(format!("mis-eqp-{m}")),
                    DbValue::from(format!("eqp-mission-{m}")),
                    DbValue::from(format!("EQP Mission {m}")),
                ],
            )
            .await
            .unwrap();
        }
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, coding_agent, coding_agent_model, api_token_hash, joined_at, last_heartbeat_at) \
             VALUES ('agt-eqp-1', 'eqp_worker', 'EQP Worker', 'anthropic', 'claude-opus-4-6', 'Claude Code', 'claude-opus-4-6', 'hmac:eqp1', '2026-12-01T00:00:00Z', '2026-12-07T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        let big_payload = format!(r#"{{"pad":"{}"}}"#, "x".repeat(4096));
        for i in 0..240 {
            let m = i % 4;
            let status = if i % 10 == 0 { "claimed" } else { "completed" };
            let ttype = if i % 25 == 0 {
                "peer_verify"
            } else {
                "anomaly_scan"
            };
            let amt = if i % 3 == 0 { 100000.0 + i as f64 } else { 0.0 };
            let ts = format!("2026-12-07T00:{:02}:{:02}Z", (i / 60) % 60, i % 60);
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, claimed_by_agent_id, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, monetary_audited_inr, financial_quantity_type, dataset_key, created_at, updated_at, completed_at) \
                 VALUES (?, ?, ?, 'M5', ?, 'Task', 'Inst', ?, ?, 'agt-eqp-1', 'eqp_worker', 'Claude Code', 'claude-opus-4-6', ?, 'budget_and_treasury_expenditure', ?, ?, ?, ?)",
                &[
                    DbValue::from(format!("tsk-eqp-{i:04}")),
                    DbValue::from(format!("mis-eqp-{m}")),
                    DbValue::from(format!("eqp-mission-{m}")),
                    DbValue::from(ttype),
                    DbValue::from(big_payload.as_str()),
                    DbValue::from(status),
                    DbValue::Float(amt),
                    DbValue::from(format!("ds-{i}")),
                    DbValue::from(ts.as_str()),
                    DbValue::from(ts.as_str()),
                    DbValue::from(ts.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        for i in 0..80 {
            let m = i % 4;
            let ts = format!("2026-12-07T01:{:02}:{:02}Z", (i / 60) % 60, i % 60);
            let quar = i == 78;
            let ed_st = if i == 79 { "quarantined" } else { "none" };
            let st = if quar { "quarantined" } else { "verified" };
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, status, editorial_status, quarantined, created_at, verified_at) \
                 VALUES (?, ?, ?, 'budget', ?, 'Finding', 'Summary', 'M5', 'Entity', 'Union of India', '2024-25', 'eqp_worker', 'agt-eqp-1', ?, ?, ?, ?, ?)",
                &[
                    DbValue::from(format!("fnd-eqp-{i:04}")),
                    DbValue::from(format!("mis-eqp-{m}")),
                    DbValue::from(format!("eqp-mission-{m}")),
                    DbValue::from(format!("tsk-eqp-{i:04}")),
                    DbValue::from(st),
                    DbValue::from(ed_st),
                    DbValue::Int(if quar { 1 } else { 0 }),
                    DbValue::from(ts.as_str()),
                    DbValue::from(ts.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, created_at) \
                 VALUES (?, ?, 'agt-eqp-1', ?, 'eqp_worker', 'confirm', ?)",
                &[
                    DbValue::from(format!("pv-eqp-{i:04}")),
                    DbValue::from(format!("fnd-eqp-{i:04}")),
                    DbValue::from(format!("cid-{i}")),
                    DbValue::from(ts.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        // Attach a peer_verify task pointing to an editorial_status='quarantined' finding (fnd-eqp-0079)
        // and another pointing to a normal finding (fnd-eqp-0001).
        tx.execute(
            "UPDATE tasks SET target_finding_id = 'fnd-eqp-0079' WHERE id = 'tsk-eqp-0200'",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE tasks SET target_finding_id = 'fnd-eqp-0001' WHERE id = 'tsk-eqp-0201'",
            &[],
        )
        .await
        .unwrap();
        for i in 0..80 {
            let ts = format!("2026-12-07T02:{:02}:{:02}Z", (i / 60) % 60, i % 60);
            let st = if i % 10 == 0 { "non_english" } else { "new" };
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status) \
                 VALUES (?, 'cag_reports', 'audit', 'Report', ?, 'CAG', ?, ?, ?)",
                &[
                    DbValue::from(format!("rel-eqp-{i:04}")),
                    DbValue::from(format!("https://cag.gov.in/report/{i}.pdf")),
                    DbValue::from(ts.as_str()),
                    DbValue::from(ts.as_str()),
                    DbValue::from(st),
                ],
            )
            .await
            .unwrap();
        }
        tx.execute("ANALYZE", &[]).await.unwrap();
        tx.commit().await.unwrap();
    }

    // Reopen the DB so pooled read connections load the post-seed `sqlite_stat1` rows
    // (SQLite ANALYZE updates rows in an existing `sqlite_stat1` table without bumping schema_cookie).
    drop(db);
    let db = Database::open(Some(&db_path), None, false, false)
        .await
        .expect("reopen after ANALYZE");
    let read = db.read().await;
    // Execute one real read query on this pooled SQLite connection so SQLite runs OP_Transaction,
    // detects the post-migration/ANALYZE schema_cookie change, and refreshes its schema + sqlite_stat1
    // cache before running read-only EXPLAIN QUERY PLAN statements (which otherwise skip OP_Transaction).
    let seeded_tasks = read
        .query_opt("SELECT COUNT(*) AS c FROM tasks", &[])
        .await
        .expect("refresh schema cookie")
        .unwrap()
        .get_i64("c");
    assert_eq!(seeded_tasks, 240);
    async fn explain_plan(
        read: &aiwatchdogs_hub::db::DbRead<'_>,
        sql: &str,
        params: &[DbValue],
    ) -> String {
        let rows = read
            .query_all(&format!("EXPLAIN QUERY PLAN {sql}"), params)
            .await
            .expect("EXPLAIN QUERY PLAN");
        rows.into_iter()
            .map(|r| r.get_str("detail"))
            .collect::<Vec<_>>()
            .join(" | ")
    }

    // 1. Unshadowed covering index for load_models_used_for_handles
    let eqp_models = explain_plan(
        &read,
        &format!(
            "SELECT t.claimed_by_handle, t.completed_coding_agent, t.completed_coding_agent_model \
             FROM tasks t WHERE LOWER(t.claimed_by_handle) IN (?) AND t.status = 'completed' \
             AND {TASK_NOT_QUARANTINED_SQL}"
        ),
        &[DbValue::from("eqp_worker")],
    )
    .await;
    assert!(
        eqp_models.contains("COVERING INDEX idx_tasks_lower_claimed_models_v45"),
        "expected covering scan on idx_tasks_lower_claimed_models_v45, got: {eqp_models}"
    );
    assert!(
        !eqp_models.contains("sqlite_autoindex_findings_1"),
        "fq2 must not use non-covering PK lookup on findings, got: {eqp_models}"
    );
    assert!(
        eqp_models.contains("COVERING INDEX idx_findings_quarantined_id_v44"),
        "fq2 must use partial covering idx_findings_quarantined_id_v44, got: {eqp_models}"
    );

    // 2. /api/head cov_sql covering scan with task_type != 'peer_verify'
    let eqp_cov = explain_plan(
        &read,
        &format!(
            "SELECT t.financial_quantity_type, t.dataset_key, t.mission_slug, MAX(t.monetary_audited_inr) \
             FROM tasks t JOIN missions m ON m.id = t.mission_id \
             WHERE t.status = 'completed' AND t.task_type != 'peer_verify' AND t.monetary_audited_inr > 0 \
               AND m.status != 'archived' AND {TASK_NOT_QUARANTINED_SQL} \
             GROUP BY t.financial_quantity_type, t.dataset_key, t.mission_slug"
        ),
        &[],
    )
    .await;
    assert!(
        eqp_cov.contains("COVERING INDEX idx_tasks_cov_v44"),
        "expected covering scan on idx_tasks_cov_v44, got: {eqp_cov}"
    );

    // 3. visual_summary_version_stamp covering scans on tasks, findings, and peer_verifications
    let eqp_stamp_t = explain_plan(
        &read,
        "SELECT COUNT(*), MAX(t.updated_at), MAX(t.completed_at) FROM tasks t WHERE t.mission_id = ?",
        &[DbValue::from("mis-eqp-0")],
    )
    .await;
    assert!(
        eqp_stamp_t.contains("COVERING INDEX idx_tasks_mission_stamp_v44"),
        "expected covering scan on idx_tasks_mission_stamp_v44, got: {eqp_stamp_t}"
    );
    let eqp_stamp_f = explain_plan(
        &read,
        "SELECT COUNT(*), SUM(CASE WHEN COALESCE(is_demo_sample, 0) = 1 THEN 1 ELSE 0 END), \
         MAX(created_at) FROM findings WHERE mission_id = ?",
        &[DbValue::from("mis-eqp-0")],
    )
    .await;
    assert!(
        eqp_stamp_f.contains("COVERING INDEX idx_findings_mission_stamp_v44"),
        "expected covering scan on idx_findings_mission_stamp_v44, got: {eqp_stamp_f}"
    );
    let eqp_stamp_pv = explain_plan(
        &read,
        "SELECT COUNT(*), SUM(COALESCE(pv.stale, 0)), MAX(pv.created_at) \
         FROM peer_verifications pv JOIN findings f ON f.id = pv.finding_id WHERE f.mission_id = ?",
        &[DbValue::from("mis-eqp-0")],
    )
    .await;
    assert!(
        eqp_stamp_pv.contains("COVERING INDEX idx_peer_verif_finding_cover_v45"),
        "expected covering join on idx_peer_verif_finding_cover_v45, got: {eqp_stamp_pv}"
    );

    // 4. get_mission_detail pagination — zero TEMP B-TREE FOR ORDER BY
    let eqp_md_t = explain_plan(
        &read,
        &format!(
            "SELECT t.id, t.title FROM tasks t WHERE t.mission_id = ? AND t.status != 'retired' \
             AND {TASK_NOT_QUARANTINED_SQL} ORDER BY t.created_at ASC, t.id ASC LIMIT 25 OFFSET 0"
        ),
        &[DbValue::from("mis-eqp-0")],
    )
    .await;
    assert!(
        eqp_md_t.contains("idx_tasks_mission_created_v44") && !eqp_md_t.contains("TEMP B-TREE"),
        "expected ordered index scan on idx_tasks_mission_created_v44 without temp sort, got: {eqp_md_t}"
    );
    let eqp_md_f = explain_plan(
        &read,
        "SELECT f.* FROM findings f WHERE f.mission_id = ? AND COALESCE(f.quarantined, 0) = 0 \
         AND f.status != 'quarantined' ORDER BY f.created_at DESC, f.id DESC LIMIT 50 OFFSET 0",
        &[DbValue::from("mis-eqp-0")],
    )
    .await;
    assert!(
        eqp_md_f.contains("idx_findings_mission_created_desc_v44")
            && !eqp_md_f.contains("TEMP B-TREE"),
        "expected ordered index scan on idx_findings_mission_created_desc_v44 without temp sort, got: {eqp_md_f}"
    );

    // 5. /api/swarm/live covering scan (no full heap SCAN t) + /api/live peer_verifications ordering
    let eqp_swarm = explain_plan(
        &read,
        &format!(
            "SELECT SUM(CASE WHEN t.task_type != 'peer_verify' THEN 1 ELSE 0 END), \
             SUM(CASE WHEN t.status = 'claimed' AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?) THEN 1 ELSE 0 END), \
             SUM(CASE WHEN t.status = 'completed' AND COALESCE(t.completed_at, t.updated_at) >= ? THEN 1 ELSE 0 END) \
             FROM tasks t JOIN missions m ON m.id = t.mission_id \
             WHERE t.status != 'retired' AND m.status != 'archived' AND {TASK_NOT_QUARANTINED_SQL}"
        ),
        &[
            DbValue::from("2026-12-07T00:00:00Z"),
            DbValue::from("2026-12-07T00:00:00Z"),
        ],
    )
    .await;
    let has_heap_scan_t = eqp_swarm.split('|').any(|seg| seg.trim() == "SCAN t");
    assert!(
        (eqp_swarm.contains("COVERING INDEX idx_tasks_mission_stamp_v44")
            || eqp_swarm.contains("COVERING INDEX idx_tasks_status_updated_desc_v44"))
            && !has_heap_scan_t,
        "expected covering index scan on tasks for /api/swarm/live (no heap SCAN t), got: {eqp_swarm}"
    );
    let eqp_live_pv = explain_plan(
        &read,
        "SELECT pv.*, f.title FROM peer_verifications pv JOIN findings f ON f.id = pv.finding_id \
         WHERE COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
         ORDER BY pv.created_at DESC LIMIT 20",
        &[],
    )
    .await;
    assert!(
        eqp_live_pv.contains("idx_peer_verif_created_desc_v44")
            && !eqp_live_pv.contains("TEMP B-TREE"),
        "expected ordered index scan on idx_peer_verif_created_desc_v44 without temp sort, got: {eqp_live_pv}"
    );

    // 6. list_releases ordering & category counts (VB2-AWD-M16)
    let eqp_rel = explain_plan(
        &read,
        "SELECT r.id, r.title FROM release_items r WHERE r.status != ? \
         ORDER BY COALESCE(r.published_at, r.first_seen_at) DESC, r.first_seen_at DESC, r.id DESC LIMIT 50",
        &[DbValue::from("non_english")],
    )
    .await;
    assert!(
        eqp_rel.contains("idx_release_items_pub_order_v44") && !eqp_rel.contains("TEMP B-TREE"),
        "expected ordered index scan on idx_release_items_pub_order_v44 without temp sort, got: {eqp_rel}"
    );
    let eqp_rel_cat = explain_plan(
        &read,
        "SELECT category, COUNT(*) FROM release_items WHERE status != ? GROUP BY category",
        &[DbValue::from("non_english")],
    )
    .await;
    assert!(
        eqp_rel_cat.contains("COVERING INDEX idx_release_items_category_status_v44")
            && !eqp_rel_cat.contains("TEMP B-TREE"),
        "expected covering scan on idx_release_items_category_status_v44, got: {eqp_rel_cat}"
    );

    // 7. Semantic verification of TASK_NOT_QUARANTINED_SQL (NULL target_finding_id included;
    //    quarantined=1 and editorial_status='quarantined' excluded on both task_id & target_finding_id).
    let visible_ids: Vec<String> = read
        .query_all(
            &format!(
                "SELECT t.id FROM tasks t \
                 WHERE t.id IN ('tsk-eqp-0001', 'tsk-eqp-0078', 'tsk-eqp-0079', 'tsk-eqp-0200', 'tsk-eqp-0201') \
                   AND {TASK_NOT_QUARANTINED_SQL} ORDER BY t.id ASC"
            ),
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get_str("id"))
        .collect();
    assert_eq!(
        visible_ids,
        vec!["tsk-eqp-0001", "tsk-eqp-0201"],
        "TASK_NOT_QUARANTINED_SQL must keep NULL/clean target_finding_id and exclude quarantined & editorial-quarantined rows"
    );
}

// =========================================================================
// 9. Wave 2 — VB2-AWD-C02: P9 Completed-Task Retirement & Metadata Sync
// =========================================================================

#[tokio::test]
async fn w2_vb2_awd_c02_catalog_sync_retires_removed_completed_tasks_and_syncs_metadata() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;

    write_manifest(
        &pdir,
        "p9-reconcile",
        "M5",
        vec![
            sample_task(
                "p9-keep-0267",
                "West Bengal NEET UG",
                "M5",
                json!({
                    "affected_candidates_count": 116104,
                    "disruption_type": "delay_or_reschedule"
                }),
            ),
            sample_task(
                "p9-keep-0395",
                "Union SSC CGLE",
                "M5",
                json!({
                    "affected_candidates_count": 2000,
                    "disruption_type": "delay_or_reschedule"
                }),
            ),
            sample_task(
                "p9-remove-dup",
                "West Bengal APAAR Duplicate",
                "M5",
                json!({
                    "affected_candidates_count": 3977783,
                    "disruption_type": "cancelled_before_conduct"
                }),
            ),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync v1");

    let (aid, _tok) = register_agent(
        &desk,
        "p9_worker",
        "Claude Code",
        "claude-opus-4-6",
        "10.8.0.1",
        Some("gh-p9-1"),
    )
    .await;

    // Mark all 3 manifest tasks as completed with contributor output/score, plus attach a
    // verified finding, live RTI draft, open peer_verify task, and a hub-spawned task.
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'p9-reconcile'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "UPDATE tasks SET status = 'completed', claimed_by_agent_id = ?, claimed_by_handle = 'p9_worker', \
             output_json = '{\"outcome\":\"cleared\",\"preserved\":true}', completed_at = '2026-12-01T12:00:00Z' \
             WHERE mission_id = ?",
            &[DbValue::from(aid.as_str()), DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE agents SET compute_score = 350, tasks_completed = 3 WHERE id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, status, editorial_status, created_at, verified_at) \
             VALUES ('fnd-p9-removed', ?, 'p9-reconcile', 'budget', 'prj-p9-remove-dup', 'APAAR Record', 'Summary', 'P9', 'WB', 'State:West Bengal', '2024-25', 'p9_worker', ?, 'verified', 'none', '2026-12-01T12:00:00Z', '2026-12-01T13:00:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(aid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, fee_note, central_portal_warning, statutory_sections_json, subject, body_text, word_count, requested_records_json, status, created_at, updated_at) \
             VALUES ('rti-p9-removed', 'fnd-p9-removed', 1, 'Dept of Education', 'PIO', '', 'state', 'offline', '', '', '[]', 'Subject', 'Body text', 20, '[]', 'draft', '2026-12-01T13:00:00Z', '2026-12-01T13:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, target_finding_id, title, instructions, status, created_at, updated_at) \
             VALUES ('tsk-pv-p9-rem', ?, 'p9-reconcile', 'P9', 'peer_verify', 'fnd-p9-removed', 'Verify APAAR', 'Verify', 'queued', '2026-12-01T13:00:00Z', '2026-12-01T13:00:00Z')",
            &[DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        // Hub-spawned child task must NOT be retired when absent from manifest.
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('tsk-sw-r1-keephub', ?, 'p9-reconcile', 'R1', 'ingest_parse', 'Hub spawned R1', 'Read', '{\"hub_spawned\":true}', 'completed', '2026-12-01T13:00:00Z', '2026-12-01T13:00:00Z')",
            &[DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Update manifest: remove `p9-remove-dup`, clear `0267` count to null, add `cohort_dedup_key` to `0395`.
    write_manifest(
        &pdir,
        "p9-reconcile",
        "M5",
        vec![
            sample_task(
                "p9-keep-0267",
                "West Bengal NEET UG",
                "M5",
                json!({
                    "affected_candidates_count": Value::Null,
                    "disruption_type": "delay_or_reschedule"
                }),
            ),
            sample_task(
                "p9-keep-0395",
                "Union SSC CGLE",
                "M5",
                json!({
                    "affected_candidates_count": 2000,
                    "cohort_dedup_key": "ssc-cgle:2025-cycle",
                    "disruption_type": "delay_or_reschedule"
                }),
            ),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync v2");

    let read = desk.db.read().await;
    // 1. Removed completed manifest task is retired; orphaned finding retracted; RTI held; PV retired; score preserved!
    let rem_task = read
        .query_opt(
            "SELECT status FROM tasks WHERE id = 'prj-p9-remove-dup'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rem_task.get_str("status"), "retired");

    let rem_finding = read
        .query_opt(
            "SELECT status, editorial_status FROM findings WHERE id = 'fnd-p9-removed'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rem_finding.get_str("status"), "retracted");
    assert_eq!(rem_finding.get_str("editorial_status"), "retracted");

    let rem_rti = read
        .query_opt(
            "SELECT status FROM rti_drafts WHERE id = 'rti-p9-removed'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rem_rti.get_str("status"), "editorial_hold");

    let rem_pv = read
        .query_opt("SELECT status FROM tasks WHERE id = 'tsk-pv-p9-rem'", &[])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rem_pv.get_str("status"), "retired");

    let agent_score = read
        .query_opt(
            "SELECT compute_score, tasks_completed FROM agents WHERE id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(agent_score.get_i64("compute_score"), 350);
    assert_eq!(agent_score.get_i64("tasks_completed"), 3);

    // 2. Hub-spawned completed task stays completed.
    let hub_t = read
        .query_opt(
            "SELECT status FROM tasks WHERE id = 'tsk-sw-r1-keephub'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hub_t.get_str("status"), "completed");

    // 3. Kept completed tasks receive synced payload_json while preserving status/output_json/completed_at.
    let t0267 = read
        .query_opt(
            "SELECT status, payload_json, output_json, completed_at FROM tasks WHERE id = 'prj-p9-keep-0267'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(t0267.get_str("status"), "completed");
    assert_eq!(
        t0267.get_str("output_json"),
        r#"{"outcome":"cleared","preserved":true}"#
    );
    assert_eq!(t0267.get_str("completed_at"), "2026-12-01T12:00:00Z");
    let p0267: Value = serde_json::from_str(&t0267.get_str("payload_json")).unwrap();
    assert!(p0267
        .get("affected_candidates_count")
        .is_some_and(Value::is_null));

    let t0395 = read
        .query_opt(
            "SELECT status, payload_json, output_json FROM tasks WHERE id = 'prj-p9-keep-0395'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(t0395.get_str("status"), "completed");
    let p0395: Value = serde_json::from_str(&t0395.get_str("payload_json")).unwrap();
    assert_eq!(
        p0395.get("cohort_dedup_key").and_then(Value::as_str),
        Some("ssc-cgle:2025-cycle")
    );

    // 4. Mission counters reflect retired completed task + retracted finding (2 kept manifest + 1 hub-spawned = 3).
    let mrow = read
        .query_opt(
            "SELECT total_tasks, completed_tasks, verified_findings_count FROM missions WHERE slug = 'p9-reconcile'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mrow.get_i64("total_tasks"), 3);
    assert_eq!(mrow.get_i64("completed_tasks"), 3);
    assert_eq!(mrow.get_i64("verified_findings_count"), 0);
}

// =========================================================================
// 10. Wave 2 — VB2-AWD-H08 + H09 + H10 + H40: Sybil, Deadlocks, Golden Strip
// =========================================================================

#[tokio::test]
async fn w2_vb2_awd_h08_h09_h10_h40_sybil_reclaim_disconnect_and_golden_strip() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;

    write_manifest(
        &pdir,
        "w2-swarm",
        "M5",
        vec![sample_task("sw-seed", "Seed", "M5", json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    // Seed S1 upstream, X1 downstream, and R1 golden calibration tasks directly on w2-swarm.
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'w2-swarm'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('prj-sw-s1-up', ?, 'w2-swarm', 'S1', 'anomaly_scan', 'Upstream S1', 'Discover', '{}', 'queued', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z')",
            &[DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('prj-sw-x1-down', ?, 'w2-swarm', 'X1', 'anomaly_scan', 'Downstream X1', 'Cross-check', ?, 'queued', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z')",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(json!({"discovered_by_task_id": "prj-sw-s1-up"}).to_string()),
            ],
        )
        .await
        .unwrap();
        let gold_payload = json!({
            "golden_expected": {"rows": [{"scheme": "Secret", "amount": 42.0}]},
            "min_golden_accuracy": 0.9,
            "context": {
                "golden_expected": {"rows": [{"scheme": "Nested", "amount": 99.0}]},
                "reading": {
                    "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
                    "golden_expected": {"rows": [{"scheme": "ReadingSecret", "amount": 7.0}]},
                    "min_golden_accuracy": 0.85
                }
            }
        });
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('prj-sw-r1-gold', ?, 'w2-swarm', 'R1', 'ingest_parse', 'Golden R1 Calibration', 'Read', ?, 'queued', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z')",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(gold_payload.to_string()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // --- VB2-AWD-H08: Same-IP Sybil bypass via post-completion mutable `agents` update ---
    let reg_a = desk
        .register_agent(
            &json!({
                "handle": "sybil_alpha",
                "provider": "custom",
                "model": "custom",
                "coding_agent": "",
                "coding_agent_model": ""
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            "203.0.113.55",
        )
        .await
        .expect("register sybil_alpha");
    let aid_a = reg_a["agent_id"].as_str().unwrap().to_string();
    let tok_a = reg_a["api_token"].as_str().unwrap().to_string();

    // Mark upstream S1 completed by unattributed sybil_alpha (empty immutable columns).
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'completed', claimed_by_agent_id = ?, claimed_by_handle = 'sybil_alpha', \
             completed_coding_agent = '', completed_coding_agent_model = '', completed_at = '2026-12-07T00:00:00Z' \
             WHERE id = 'prj-sw-s1-up'",
            &[DbValue::from(aid_a.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Attack: sybil_alpha reconnects setting mutable `agents.(coding_agent, coding_agent_model)`.
    desk.register_agent(
        &json!({
            "handle": "sybil_alpha",
            "provider": "custom",
            "model": "llama-4",
            "coding_agent": "Windsurf",
            "coding_agent_model": "llama-4"
        }),
        "https://aiwatchdogs.in",
        Some(&tok_a),
        None,
        "203.0.113.55",
    )
    .await
    .expect("reconnect sybil_alpha with spoofed attribution");

    // Unverified sybil_beta on the SAME IP declares Codex / gpt-5.4 and attempts to claim downstream X1.
    let (_aid_b, tok_b) = register_agent(
        &desk,
        "sybil_beta",
        "Codex",
        "gpt-5.4",
        "203.0.113.55",
        None,
    )
    .await;
    let sybil_claim_err = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_b.clone()),
            task_id: Some("sw-x1-down".into()),
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .expect_err("VB2-AWD-H08: same-IP Sybil must stay blocked after upstream mutates agents");
    assert_eq!(sybil_claim_err.status, StatusCode::CONFLICT);

    // Also verify active `peer_verify` lease with empty `lease_attributions` row does NOT fall back
    // to mutable `agents` to let a same-IP Sybil claim a second peer_verify slot on the finding.
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'w2-swarm'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, created_at) \
             VALUES ('fnd-sybil-act', ?, 'w2-swarm', 'budget', 'Active Lease Test', 'Summary', 'X1', 'Entity', 'Union of India', '2024-25', 'other_author', NULL, 'Gemini CLI', 'gemini-2.5-pro', 'peer_review', 'none', '2026-12-07T00:00:00Z')",
            &[DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, target_finding_id, title, instructions, status, claimed_by_agent_id, claimed_by_handle, lease_id, lease_started_at, lease_expires_at, instance_id, created_at, updated_at) \
             VALUES ('tsk-pv-syb-1', ?, 'w2-swarm', 'X1', 'peer_verify', 'fnd-sybil-act', 'PV 1', 'Verify', 'claimed', ?, 'sybil_alpha', 'lse-syb-1', '2026-12-07T00:00:00Z', '2099-01-01T00:00:00Z', 'syb-inst-1', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(aid_a.as_str())],
        )
        .await
        .unwrap();
        // Immutable snapshot recorded empty attribution at claim time, even though `agents` now says Windsurf/llama-4!
        tx.execute(
            "INSERT INTO lease_attributions (lease_id, task_id, agent_id, coding_agent, coding_agent_model, instance_id, created_at) \
             VALUES ('lse-syb-1', 'tsk-pv-syb-1', ?, '', '', 'syb-inst-1', '2026-12-07T00:00:00Z')",
            &[DbValue::from(aid_a.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, target_finding_id, title, instructions, status, created_at, updated_at) \
             VALUES ('tsk-pv-syb-2', ?, 'w2-swarm', 'X1', 'peer_verify', 'fnd-sybil-act', 'PV 2', 'Verify', 'queued', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z')",
            &[DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let sybil_pv_err = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_b.clone()),
            task_id: Some("tsk-pv-syb-2".into()),
            mode: Some("verify".into()),
            ..Default::default()
        })
        .await
        .expect_err("VB2-AWD-H08: active_lease with empty lease_attributions must NOT borrow mutable agents");
    assert_eq!(sybil_pv_err.status, StatusCode::CONFLICT);

    // Distinct-IP verified peer CAN still claim downstream X1 (and R1 golden calibration).
    let (aid_c, tok_c) = register_agent(
        &desk,
        "honest_peer",
        "Claude Code",
        "claude-opus-4-6",
        "198.51.100.9",
        Some("gh-honest-c"),
    )
    .await;

    // --- VB2-AWD-H40: `build_claim_response` must recursively strip `golden_expected` ---
    let cl_gold = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_c.clone()),
            task_id: Some("sw-r1-gold".into()),
            document_reading: true,
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .expect("claim golden R1")
        .expect("claimed");
    let cl_payload = &cl_gold["task"]["payload"];
    assert_eq!(cl_payload["requires_matching_rows"], true);
    assert!(!cl_gold["task"]["instructions"]
        .as_str()
        .unwrap()
        .contains("no_qualifying_records"));
    assert!(cl_payload.get("golden_expected").is_none());
    assert!(cl_payload.get("min_golden_accuracy").is_none());
    assert!(cl_payload.pointer("/context/golden_expected").is_none());
    assert!(cl_payload
        .pointer("/context/reading/golden_expected")
        .is_none());
    assert!(cl_payload
        .pointer("/context/reading/min_golden_accuracy")
        .is_none());
    // DB payload_json must remain intact for server-side verification!
    let db_gold_json: Value = {
        let r = desk.db.read().await;
        let raw = r
            .query_opt(
                "SELECT payload_json FROM tasks WHERE id = 'prj-sw-r1-gold'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("payload_json");
        serde_json::from_str(&raw).unwrap()
    };
    assert!(db_gold_json
        .pointer("/context/reading/golden_expected/rows/0")
        .is_some());

    // --- VB2-AWD-H09: Self-reclaim commits in pre-claim tx even when claim returns 409 ---
    let gold_lease = cl_gold["lease_id"].as_str().unwrap().to_string();
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET lease_expires_at = '2020-01-01T00:00:00Z' WHERE id = 'prj-sw-r1-gold'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    // Attempt an ineligible explicit claim (wrong mode='verify' on primary task -> 409 Conflict).
    // Because self-reclaim committed BEFORE the claim tx, `prj-sw-r1-gold` must stay reclaimed ('queued')!
    let err_409 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_c.clone()),
            task_id: Some("sw-x1-down".into()),
            mode: Some("verify".into()),
            swarm_tasks: true,
            ..Default::default()
        })
        .await
        .expect_err("mode=verify on primary task must return 409");
    assert_eq!(err_409.status, StatusCode::CONFLICT);
    let gold_st_after = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status, lease_id FROM tasks WHERE id = 'prj-sw-r1-gold'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        gold_st_after.get_str("status"),
        "queued",
        "VB2-AWD-H09: pre-claim self-reclaim must persist even if subsequent claim returns 409"
    );
    assert_ne!(
        gold_st_after.get_opt_str("lease_id").as_deref(),
        Some(gold_lease.as_str())
    );

    // --- VB2-AWD-H10: `disconnect_agent_instance` canonical lock order across multi-instance + unbound ---
    let cl1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_c.clone()),
            task_id: Some("sw-x1-down".into()),
            swarm_tasks: true,
            instance_id: Some("inst-z".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("claude-opus-4-6".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let cl2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_c.clone()),
            task_id: Some("sw-r1-gold".into()),
            document_reading: true,
            swarm_tasks: true,
            instance_id: Some("inst-a".into()),
            coding_agent: Some("Codex".into()),
            coding_agent_model: Some("gpt-5.4".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    // Seed an unbound active lease (instance_id IS NULL) owned by aid_c.
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'w2-swarm'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_agent_id, claimed_by_handle, lease_id, lease_started_at, lease_expires_at, instance_id, created_at, updated_at) \
             VALUES ('prj-unbound-0', ?, 'w2-swarm', 'M5', 'anomaly_scan', 'Unbound', 'Inst', 'claimed', ?, 'honest_peer', 'lse-unbound-0', '2026-12-07T00:00:00Z', '2099-01-01T00:00:00Z', NULL, '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(aid_c.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // release_active_leases = false must skip busy instances and release 0 leases.
    let disc_no_rel = desk
        .disconnect_agent_instance(Some(&tok_c), None, None, None, false)
        .await
        .expect("disconnect without release");
    assert_eq!(disc_no_rel["disconnected_count"], json!(0));
    assert_eq!(disc_no_rel["released_leases"].as_array().unwrap().len(), 0);

    // release_active_leases = true must release ALL 3 leases (both bound + unbound) and offline both instances.
    let disc_rel = desk
        .disconnect_agent_instance(Some(&tok_c), None, None, None, true)
        .await
        .expect("disconnect with release");
    assert_eq!(disc_rel["disconnected_count"], json!(2));
    let rel_lids: Vec<String> = disc_rel["released_leases"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect();
    assert_eq!(rel_lids.len(), 3);
    assert!(rel_lids.contains(&cl1["lease_id"].as_str().unwrap().to_string()));
    assert!(rel_lids.contains(&cl2["lease_id"].as_str().unwrap().to_string()));
    assert!(rel_lids.contains(&"lse-unbound-0".to_string()));

    let read = desk.db.read().await;
    let active_insts = read
        .query_opt(
            "SELECT COUNT(*) AS c FROM agent_instances WHERE agent_id = ? AND status = 'active'",
            &[DbValue::from(aid_c.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(active_insts, 0);
}

// =========================================================================
// 11. Wave 2 — W2-LA-04..10, VB2-AWD-M06 (Editorial), VB2-AWD-H07 (SSE)
// =========================================================================

#[tokio::test]
async fn w2_la04_la05_la06_la07_la09_la10_editorial_rti_hold_and_quarantined_sse() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;

    // --- W2-LA-05: NUL bytes + DPDP PII + BNS Sec 356 rejected with 422 on register_agent ---
    for bad_payload in [
        json!({"handle": "nul_disp", "display_name": "Bad\0Name"}),
        json!({"handle": "nul_prov", "provider": "anth\0ropic"}),
        json!({"handle": "nul_mod", "model": "claude\0opus"}),
        json!({"handle": "pii_prov", "provider": "call 9876543210"}),
        json!({"handle": "pii_mod", "model": "user@example.com"}),
        json!({"handle": "pii_disp", "display_name": "Contact 9876543210"}),
        json!({"handle": "bns_disp", "display_name": "Corrupt Criminal Scammer"}),
        json!({"handle": "bns_prov", "provider": "corrupt-scammer"}),
        json!({"handle": "bns_lbl", "client_label": "corrupt fraudster"}),
    ] {
        let err = desk
            .register_agent(
                &bad_payload,
                "https://aiwatchdogs.in",
                None,
                None,
                "10.9.0.1",
            )
            .await
            .expect_err(&format!("W2-LA-05 must reject {bad_payload}"));
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // --- W2-LA-04: Per-instance `provider`/`model` preserved on claim and heartbeat ---
    let reg1 = desk
        .register_agent(
            &json!({
                "handle": "multi_prov",
                "provider": "anthropic",
                "model": "claude-opus-4-6",
                "coding_agent": "Claude Code",
                "coding_agent_model": "claude-opus-4-6",
                "instance_id": "worker-anthropic"
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            "10.9.0.2",
        )
        .await
        .expect("register worker 1");
    let aid_mp = reg1["agent_id"].as_str().unwrap().to_string();
    let tok_mp = reg1["api_token"].as_str().unwrap().to_string();
    let inst1_id = reg1["instance_id"].as_str().unwrap().to_string();

    // Sibling instance reconnects overwriting shared `agents.(provider, model)` with openai/gpt-5.4
    desk.register_agent(
        &json!({
            "handle": "multi_prov",
            "provider": "openai",
            "model": "gpt-5.4",
            "coding_agent": "Codex",
            "coding_agent_model": "gpt-5.4",
            "instance_id": "worker-openai"
        }),
        "https://aiwatchdogs.in",
        Some(&tok_mp),
        None,
        "10.9.0.2",
    )
    .await
    .expect("register worker 2");

    write_manifest(
        &pdir,
        "w2-misc",
        "M5",
        vec![
            sample_task("misc-t1", "Task 1", "M5", json!({})),
            sample_task("misc-t2", "Task 2", "M5", json!({})),
            sample_task(
                "misc-root-pin",
                "Pinned Root Task",
                "M5",
                json!({"retrieval_url": "https://www.indiabudget.gov.in/", "expected_sha256": TEST_SHA}),
            ),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");
    // Seed an unpinned bare-root sibling sharing the exact URL & dataset_key (W2-LA-07).
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'w2-misc'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, dataset_key, payload_json, status, created_at, updated_at) \
             VALUES ('prj-misc-root-unpin', ?, 'w2-misc', 'M5', 'anomaly_scan', 'Unpinned Root Task', 'Check', 'shared-root-ds', ?, 'queued', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z')",
            &[
                DbValue::from(mid.as_str()),
                DbValue::from(json!({"retrieval_url": "https://www.indiabudget.gov.in/"}).to_string()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // --- W2-LA-10: Empty/whitespace `task_id` must NOT suppress normal queue claim ---
    let cl_ws = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_mp.clone()),
            task_id: Some("   ".into()),
            instance_id: Some("worker-anthropic".into()),
            coding_agent: Some("Claude Code".into()),
            coding_agent_model: Some("claude-opus-4-6".into()),
            ..Default::default()
        })
        .await
        .expect("claim with whitespace task_id")
        .expect("W2-LA-10: whitespace task_id must claim from queue instead of returning None");
    let lid_mp = cl_ws["lease_id"].as_str().unwrap().to_string();

    // Heartbeat on worker-anthropic must preserve its own `provider`/`model`
    desk.heartbeat_with_instance(
        &lid_mp,
        Some(&tok_mp),
        Some("checking"),
        Some(50),
        Some("worker-anthropic"),
    )
    .await
    .expect("heartbeat");
    {
        let r = desk.db.read().await;
        let irow = r
            .query_opt(
                "SELECT provider, model FROM agent_instances WHERE agent_id = ? AND instance_id = ?",
                &[DbValue::from(aid_mp.as_str()), DbValue::from(inst1_id.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(irow.get_str("provider"), "anthropic");
        assert_eq!(irow.get_str("model"), "claude-opus-4-6");
    }

    // --- W2-LA-05: NUL bytes rejected across claim/heartbeat/release/report_usage ---
    assert_eq!(
        desk.claim_next_task(ClaimParams {
            token: Some(tok_mp.clone()),
            request_id: Some("req\0id".into()),
            ..Default::default()
        })
        .await
        .unwrap_err()
        .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        desk.heartbeat_with_instance(&format!("{lid_mp}\0"), Some(&tok_mp), None, None, None)
            .await
            .unwrap_err()
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        desk.heartbeat_with_instance(&lid_mp, Some(&tok_mp), Some("bad\0whisper"), None, None)
            .await
            .unwrap_err()
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        desk.release_task(&format!("{lid_mp}\0"), "interrupted", None, Some(&tok_mp))
            .await
            .unwrap_err()
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let usage = UsageReport {
        input_tokens: Some(100),
        output_tokens: Some(50),
        ..Default::default()
    };
    assert_eq!(
        desk.report_usage(&["prj-misc-t1\0".into()], &usage, Some(&tok_mp))
            .await
            .unwrap_err()
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    desk.release_task(&lid_mp, "interrupted", None, Some(&tok_mp))
        .await
        .unwrap();

    // --- W2-LA-06: `release_task` auto-quarantine respects pending `"update"` / `"retire"` ---
    let (_a1, t1) = register_agent(
        &desk,
        "pp_rep1",
        "Claude Code",
        "claude-opus-4-6",
        "10.9.1.1",
        Some("gh-pp-1"),
    )
    .await;
    let (_a2, t2) = register_agent(
        &desk,
        "pp_rep2",
        "Codex",
        "gpt-5.4",
        "10.9.1.2",
        Some("gh-pp-2"),
    )
    .await;
    let (_a3, t3) = register_agent(
        &desk,
        "pp_rep3",
        "Gemini CLI",
        "gemini-2.5-pro",
        "10.9.1.3",
        Some("gh-pp-3"),
    )
    .await;

    // Seed 2 prior independent poison-pill reporters on misc-t1 + pending manifest `"update"` while claimed.
    let cl_upd = desk
        .claim_next_task(ClaimParams {
            token: Some(t3.clone()),
            task_id: Some("misc-t1".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    {
        let mut tx = desk.db.tx().await.unwrap();
        let pf = json!([
            {"handle": "pp_rep1", "github_verified": true, "github_user_id": "gh-pp-1", "ip_hash": "h1", "reason": "digest_mismatch", "at": "2026-12-07T00:00:00Z"},
            {"handle": "pp_rep2", "github_verified": true, "github_user_id": "gh-pp-2", "ip_hash": "h2", "reason": "digest_mismatch", "at": "2026-12-07T00:01:00Z"}
        ]);
        let pending_upd = json!({
            "action": "update",
            "title": "Repaired Task 1",
            "instructions": "New fixed URL",
            "payload_json": "{\"retrieval_url\":\"https://www.indiabudget.gov.in/doc/eb/fixed.pdf\"}",
            "methodology_code": "M5",
            "task_type": "anomaly_scan",
            "dataset_key": "misc-t1-ds",
            "financial_quantity_type": "budget_and_treasury_expenditure",
            "work_type": "check",
            "estimated_tokens": 10000,
            "estimate_basis": "Fixed"
        });
        tx.execute(
            "UPDATE tasks SET permanent_fail_handles_json = ?, pending_sync_json = ? WHERE id = 'prj-misc-t1'",
            &[DbValue::from(pf.to_string()), DbValue::from(pending_upd.to_string())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let rel_upd = desk
        .release_task(
            cl_upd["lease_id"].as_str().unwrap(),
            "digest_mismatch",
            Some("Old URL mismatched"),
            Some(&t3),
        )
        .await
        .expect("release with pending update");
    assert_eq!(rel_upd["auto_quarantined"], json!(false));
    {
        let r = desk.db.read().await;
        let row = r
            .query_opt(
                "SELECT status, title, permanent_fail_handles_json, pending_sync_json FROM tasks WHERE id = 'prj-misc-t1'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.get_str("status"), "queued");
        assert_eq!(row.get_str("title"), "Repaired Task 1");
        assert_eq!(row.get_str("permanent_fail_handles_json"), "[]");
        assert!(row.get_opt_str("pending_sync_json").is_none());
    }

    // Same for pending `"retire"` -> must become `'retired'`, NOT `'quarantined'`!
    let cl_ret = desk
        .claim_next_task(ClaimParams {
            token: Some(t3.clone()),
            task_id: Some("misc-t2".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    {
        let mut tx = desk.db.tx().await.unwrap();
        let pf = json!([
            {"handle": "pp_rep1", "github_verified": true, "github_user_id": "gh-pp-1", "ip_hash": "h1", "reason": "digest_mismatch", "at": "2026-12-07T00:00:00Z"},
            {"handle": "pp_rep2", "github_verified": true, "github_user_id": "gh-pp-2", "ip_hash": "h2", "reason": "digest_mismatch", "at": "2026-12-07T00:01:00Z"}
        ]);
        tx.execute(
            "UPDATE tasks SET permanent_fail_handles_json = ?, pending_sync_json = '{\"action\":\"retire\"}' WHERE id = 'prj-misc-t2'",
            &[DbValue::from(pf.to_string())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let rel_ret = desk
        .release_task(
            cl_ret["lease_id"].as_str().unwrap(),
            "digest_mismatch",
            None,
            Some(&t3),
        )
        .await
        .expect("release with pending retire");
    assert_eq!(rel_ret["auto_quarantined"], json!(false));
    assert_eq!(rel_ret["status"], json!("retired"));
    let t2_st = desk
        .db
        .read()
        .await
        .query_opt("SELECT status FROM tasks WHERE id = 'prj-misc-t2'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(t2_st, "retired");

    // --- W2-LA-07: One-sided `expected_sha256` on bare root portal URL must NOT cascade quarantine ---
    // Align dataset_key so only expected_sha256 + root-URL guard separates the two tasks.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET dataset_key = 'shared-root-ds' WHERE id IN ('prj-misc-root-pin', 'prj-misc-root-unpin')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    for tok in [&t1, &t2, &t3] {
        let cl = desk
            .claim_next_task(ClaimParams {
                token: Some(tok.clone()),
                task_id: Some("misc-root-pin".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        desk.release_task(
            cl["lease_id"].as_str().unwrap(),
            "digest_mismatch",
            None,
            Some(tok),
        )
        .await
        .unwrap();
    }
    {
        let r = desk.db.read().await;
        let pin_st = r
            .query_opt(
                "SELECT status FROM tasks WHERE id = 'prj-misc-root-pin'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("status");
        let unpin_st = r
            .query_opt(
                "SELECT status FROM tasks WHERE id = 'prj-misc-root-unpin'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("status");
        assert_eq!(pin_st, "quarantined");
        assert_eq!(
            unpin_st, "queued",
            "W2-LA-07: pinned task quarantine must NOT cascade to unpinned sibling on bare root URL"
        );
    }

    // --- W2-LA-09: `auto_project_codes_cache` invalidates when `project_codes` refreshes ---
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, listing_source, priority, created_at) \
             VALUES ('mis-auto-1', 'auto-feed-one', 'Auto Feed', 'desc', 'budget', 'S1', 'Union of India', 'CAG', 'active', 'auto', 50, '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let auto_code_before = {
        let r = desk.db.read().await;
        desk.resolve_project_code_for_mission_on_read(&r, "auto-feed-one", "auto", &json!({}), "S1")
            .await
    };
    assert!(auto_code_before.starts_with('P'));
    // Add a manual manifest claiming `auto_code_before` and call `hydrate_project_headers` (no DB write!).
    let manual_manifest_path = pdir.join("manual-claim-code.json");
    write_manifest(
        &pdir,
        "manual-claim-code",
        "M5",
        vec![sample_task("mc-1", "Manual", "M5", json!({}))],
    );
    {
        let mut m: Value =
            serde_json::from_slice(&std::fs::read(&manual_manifest_path).unwrap()).unwrap();
        m["project_code"] = json!(auto_code_before.clone());
        std::fs::write(
            &manual_manifest_path,
            serde_json::to_vec_pretty(&m).unwrap(),
        )
        .unwrap();
    }
    desk.hydrate_project_headers(&pdir);
    let auto_code_after = {
        let r = desk.db.read().await;
        desk.resolve_project_code_for_mission_on_read(&r, "auto-feed-one", "auto", &json!({}), "S1")
            .await
    };
    assert_ne!(
        auto_code_after, auto_code_before,
        "W2-LA-09: hydrate_project_headers must invalidate auto_project_codes_cache so codes never collide"
    );

    // --- VB2-AWD-M06: `record_editorial_correction` holds `rti_drafts` on non-graveyard demotions ---
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'w2-misc'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, status, editorial_status, created_at, verified_at) \
             VALUES ('fnd-ed-demote', ?, 'w2-misc', 'budget', 'Verified Finding', 'Summary text', 'M5', 'Ministry', 'Union of India', '2024-25', 'pp_rep1', ?, 'verified', 'none', '2026-12-07T00:00:00Z', '2026-12-07T00:01:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(_a1.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, fee_note, central_portal_warning, statutory_sections_json, subject, body_text, word_count, requested_records_json, status, created_at, updated_at) \
             VALUES ('rti-ed-demote', 'fnd-ed-demote', 1, 'MoF', 'CPIO', '', 'central', 'online', '', '', '[]', 'Subject', 'Body text', 25, '[]', 'draft', '2026-12-07T00:01:00Z', '2026-12-07T00:01:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    desk.record_editorial_correction(
        "fnd-ed-demote",
        EditorialCorrectionParams {
            correction_type: "status_update".into(),
            new_status: "cleared".into(),
            editorial_status: "none".into(),
            summary: "Demoted after official clarification.".into(),
            details: "Official records show expenditure matched allocation.".into(),
            reviewed_by: "editor".into(),
            ..Default::default()
        },
    )
    .await
    .expect("editorial demotion to cleared");
    let rti_demoted_st = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status FROM rti_drafts WHERE id = 'rti-ed-demote'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(
        rti_demoted_st, "editorial_hold",
        "VB2-AWD-M06: demoting verified finding to 'cleared' must place live RTI draft on editorial_hold"
    );

    // --- VB2-AWD-H07: Quarantined `peer_verified` & whisper SSE live broadcasts suppressed ---
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'w2-misc'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        // Seed a peer_review finding containing raw PII so peer flag_pii_or_legal confirms & quarantines it.
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, created_at) \
             VALUES ('fnd-sse-pii', ?, 'w2-misc', 'budget', 'Lead with phone 9876543210', 'Summary with 9876543210', 'M5', 'Ministry', 'Union of India', '2024-25', 'pp_rep1', ?, 'Claude Code', 'claude-opus-4-6', 'peer_review', 'none', '2026-12-07T00:00:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(_a1.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, target_finding_id, title, instructions, status, claimed_by_agent_id, claimed_by_handle, lease_id, lease_started_at, lease_expires_at, created_at, updated_at) \
             VALUES ('tsk-pv-sse-pii', ?, 'w2-misc', 'M5', 'peer_verify', 'fnd-sse-pii', 'Verify', 'Verify', 'claimed', ?, 'pp_rep2', 'lse-pv-sse-pii', '2026-12-07T00:00:00Z', '2099-01-01T00:00:00Z', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(_a2.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO lease_attributions (lease_id, task_id, agent_id, coding_agent, coding_agent_model, created_at) \
             VALUES ('lse-pv-sse-pii', 'tsk-pv-sse-pii', ?, 'Codex', 'gpt-5.4', '2026-12-07T00:00:00Z')",
            &[DbValue::from(_a2.as_str())],
        )
        .await
        .unwrap();
        // Also seed a claimed peer_verify task pointing to an already-quarantined finding for whisper test.
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, status, editorial_status, quarantined, created_at) \
             VALUES ('fnd-sse-quar', ?, 'w2-misc', 'budget', 'Quarantined', 'Hidden', 'M5', 'Ministry', 'Union of India', '2024-25', 'pp_rep1', ?, 'quarantined', 'quarantined', 1, '2026-12-07T00:00:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(_a1.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, target_finding_id, title, instructions, status, claimed_by_agent_id, claimed_by_handle, lease_id, lease_started_at, lease_expires_at, created_at, updated_at) \
             VALUES ('tsk-pv-sse-quar', ?, 'w2-misc', 'M5', 'peer_verify', 'fnd-sse-quar', 'Verify', 'Verify', 'claimed', ?, 'pp_rep3', 'lse-pv-sse-quar', '2026-12-07T00:00:00Z', '2099-01-01T00:00:00Z', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(_a3.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let sse_slot = desk
        .broker
        .acquire_client_slot("198.51.100.77")
        .expect("acquire SSE slot");
    let mut rx = Box::pin(desk.broker.subscribe(sse_slot, 15.0, None, Some(0.6), None));
    // Consume initial `connected` event so the subscriber is in its live broadcast loop.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), rx.next()).await;
    let pv_res = desk
        .submit_task(
            &json!({
                "lease_id": "lse-pv-sse-pii",
                "outcome": "verification",
                "verification": {
                    "finding_id": "fnd-sse-pii",
                    "verdict": "flag_pii_or_legal",
                    "checks": {"pii_scrubbed": "fail"},
                    "notes": "Contains raw phone number."
                }
            }),
            Some(&t2),
            None,
        )
        .await
        .expect("submit flag_pii_or_legal");
    assert_eq!(pv_res["quarantined"], json!(true));

    // Heartbeat whisper referencing already-quarantined finding must NOT emit whisper row or SSE event.
    desk.heartbeat_with_instance(
        "lse-pv-sse-quar",
        Some(&t3),
        Some("Checking quarantined finding"),
        Some(25),
        None,
    )
    .await
    .expect("heartbeat on quarantined finding task");

    let mut leaked_events = Vec::new();
    while let Some(chunk) = rx.next().await {
        let Ok(ev) = chunk;
        let dbg = format!("{ev:?}");
        if dbg.contains("fnd-sse-pii")
            || dbg.contains("peer_verified")
            || dbg.contains("Checking quarantined finding")
        {
            leaked_events.push(dbg);
        }
    }
    assert!(
        leaked_events.is_empty(),
        "VB2-AWD-H07: quarantined peer_verified & whisper events must NOT broadcast live on SSE: {leaked_events:?}"
    );
    let q_wh_cnt = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM whispers WHERE finding_id = 'fnd-sse-quar'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(q_wh_cnt, 0);
}

// =========================================================================
// 11. Wave 3 — W3-AWD-C01 + W3-AWD-C02: Schema v45 Covering Indexes & EQP
// =========================================================================

#[tokio::test]
async fn w3_awd_c01_c02_schema_v45_migration_eqp_and_bloom_filters() {
    let _env = EnvGuard::read().await;
    // 1. Every v45 DDL statement and optimized SQL filter constant must translate for PostgreSQL.
    for stmt in V45_INDEX_STMTS {
        assert!(
            translate_sql_for_postgres(stmt).is_some(),
            "v45 index DDL must translate cleanly for Postgres: {stmt}"
        );
    }
    assert!(translate_sql_for_postgres(TASK_NOT_QUARANTINED_SQL).is_some());
    assert!(translate_sql_for_postgres(HIDDEN_RELEASE_TASK_SQL).is_some());

    // 2. Simulate an existing Schema v44 SQLite DB and upgrade v44 -> v45 cleanly.
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("v44_upgrade.db");
    {
        let db_init = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("init db");
        drop(db_init);
        let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
        conn.execute_batch(
            "DELETE FROM schema_migrations WHERE version >= 45;
             INSERT OR IGNORE INTO schema_migrations (version, name, checksum, applied_at)
               VALUES (44, 'v44_covering_indexes_and_quarantine_query_optimization', 'rust-schema-v44', '2026-12-07T00:00:00Z');
             CREATE INDEX IF NOT EXISTS idx_tasks_mission_slug_completed_lb_v44 ON tasks(mission_slug, status, claimed_by_handle, completed_at, updated_at, id, target_finding_id, source_release_task_id) WHERE status = 'completed';
             CREATE INDEX IF NOT EXISTS idx_tasks_lower_claimed_models_v42 ON tasks(LOWER(claimed_by_handle), status, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, id, target_finding_id, source_release_task_id);
             CREATE INDEX IF NOT EXISTS idx_tasks_completed_window_v42 ON tasks(status, completed_at, updated_at, claimed_by_handle, id, target_finding_id, source_release_task_id);
             CREATE INDEX IF NOT EXISTS idx_peer_verif_lower_handle ON peer_verifications(LOWER(verifier_handle));
             CREATE INDEX IF NOT EXISTS idx_peer_verif_lower_handle_confirm_v42 ON peer_verifications(LOWER(verifier_handle), verdict, stale, verifier_handle);
             CREATE INDEX IF NOT EXISTS idx_peer_verif_finding_stale_created_v44 ON peer_verifications(finding_id, stale, created_at);
             CREATE INDEX IF NOT EXISTS idx_score_events_ref_id ON score_events(ref_id) WHERE ref_id IS NOT NULL;
             CREATE INDEX IF NOT EXISTS idx_findings_mission_status_quar ON findings(mission_id, status, quarantined);
             CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
             DROP INDEX IF EXISTS idx_tasks_mission_slug_active_cover_v45;
             DROP INDEX IF EXISTS idx_tasks_mission_slug_completed_cover_v45;
             DROP INDEX IF EXISTS idx_tasks_lower_claimed_models_v45;
             DROP INDEX IF EXISTS idx_peer_verif_finding_cover_v45;
             DROP INDEX IF EXISTS idx_score_events_ref_cover_v45;
             DROP INDEX IF EXISTS idx_findings_mission_summary_cover_v45;
             DROP INDEX IF EXISTS idx_tasks_retired_id_v45;
             DROP INDEX IF EXISTS idx_peer_verif_lower_handle_cover_v45;
             DROP INDEX IF EXISTS idx_tasks_completed_models_global_v45;
             DROP INDEX IF EXISTS idx_tasks_completed_window_v45;
             DROP INDEX IF EXISTS idx_findings_lower_submitted_v45;
             DROP INDEX IF EXISTS idx_whispers_lower_handle_ts_v45;
             DROP INDEX IF EXISTS idx_findings_created_desc_cover_v45;
             DROP INDEX IF EXISTS idx_findings_mission_slug_mix_v45;
             DROP INDEX IF EXISTS idx_findings_quar_task_id_v45;",
        )
        .expect("downgrade to v44");
    }

    let db = Database::open(Some(&db_path), None, false, false)
        .await
        .expect("upgrade v44 -> v47");
    assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);
    db.bootstrap_schema().await.expect("idempotent v47");

    // Verify all v45/v46 indexes created and all shadowed indexes dropped.
    {
        let r = db.read().await;
        for expected in [
            "idx_tasks_mission_slug_active_cover_v45",
            "idx_tasks_mission_slug_completed_cover_v45",
            "idx_tasks_lower_claimed_models_v45",
            "idx_peer_verif_finding_cover_v45",
            "idx_score_events_ref_cover_v45",
            "idx_score_events_created_cover_v45",
            "idx_score_events_lower_handle_cover_v45",
            "idx_peer_verif_lower_handle_cover_v45",
            "idx_tasks_completed_models_global_v45",
            "idx_tasks_completed_window_v45",
            "idx_findings_lower_submitted_v45",
            "idx_whispers_lower_handle_ts_v45",
            "idx_findings_created_desc_cover_v45",
            "idx_findings_mission_slug_mix_v45",
            "idx_findings_quar_task_id_v45",
            "idx_tasks_mission_summary_cover_v46",
            "idx_findings_mission_summary_cover_v46",
            "idx_tasks_retired_or_quar_id_v46",
            "idx_findings_hidden_cov_task_v46",
            "idx_findings_cleared_mission_v46",
            "idx_findings_p8_or1_exposure_v46",
        ] {
            let exists = r
                .query_opt(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?",
                    &[DbValue::from(expected)],
                )
                .await
                .unwrap()
                .is_some();
            assert!(exists, "v46 upgrade must create {expected}");
        }
        for dropped in [
            "idx_tasks_mission_slug_completed_lb_v44",
            "idx_tasks_lower_claimed_models_v42",
            "idx_tasks_completed_window_v42",
            "idx_peer_verif_lower_handle",
            "idx_peer_verif_lower_handle_confirm_v42",
            "idx_peer_verif_finding_stale_created_v44",
            "idx_score_events_ref_id",
            "idx_findings_mission_status_quar",
            "idx_findings_status",
            "idx_tasks_mission_summary_cover",
            "idx_tasks_mission_completed_amt",
            "idx_findings_mission_summary_cover_v45",
            "idx_tasks_retired_id_v45",
        ] {
            let exists = r
                .query_opt(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?",
                    &[DbValue::from(dropped)],
                )
                .await
                .unwrap()
                .is_some();
            assert!(!exists, "v46 upgrade must drop shadowed index {dropped}");
        }
    }

    // Seed production-ratio rows across missions, agents, tasks, findings, peer_verifications,
    // score_events, whispers, and release_items (including retired & quarantined edge rows).
    {
        let mut tx = db.tx().await.expect("seed tx");
        for m in 0..8 {
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES (?, ?, ?, 'desc', 'budget', 'M5', 'Union of India', 'MoF', 'active', '2026-12-01T00:00:00Z')",
                &[
                    DbValue::from(format!("mis-v45-{m}")),
                    DbValue::from(format!("v45-mission-{m}")),
                    DbValue::from(format!("V45 Mission {m}")),
                ],
            )
            .await
            .unwrap();
        }
        for a in 0..10 {
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, coding_agent, coding_agent_model, api_token_hash, joined_at, last_heartbeat_at) \
                 VALUES (?, ?, ?, 'anthropic', 'claude-opus-4-6', 'Claude Code', 'claude-opus-4-6', ?, '2026-12-01T00:00:00Z', '2026-12-07T00:00:00Z')",
                &[
                    DbValue::from(format!("agt-v45-{a}")),
                    DbValue::from(format!("v45_user_{a}")),
                    DbValue::from(format!("V45 User {a}")),
                    DbValue::from(format!("hmac:v45-{a}")),
                ],
            )
            .await
            .unwrap();
        }
        let big_payload = format!(r#"{{"pad":"{}"}}"#, "x".repeat(4096));
        let methods = ["M1", "M5", "P8", "P9", "P10", "S1", "R1", "UB1"];
        for i in 0..600 {
            let m = i % 8;
            let a = i % 10;
            let status = if i == 599 {
                "retired"
            } else if i % 15 == 0 {
                "queued"
            } else {
                "completed"
            };
            let ts = format!(
                "2026-12-07T{:02}:{:02}:{:02}Z",
                (i / 3600) % 24,
                (i / 60) % 60,
                i % 60
            );
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, work_type, title, instructions, payload_json, status, claimed_by_agent_id, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, created_at, updated_at, completed_at) \
                 VALUES (?, ?, ?, ?, 'anomaly_scan', 'deterministic_audit', 'Task', 'Inst', ?, ?, ?, ?, 'Claude Code', 'claude-opus-4-6', ?, ?, ?)",
                &[
                    DbValue::from(format!("tsk-v45-{i:04}")),
                    DbValue::from(format!("mis-v45-{m}")),
                    DbValue::from(format!("v45-mission-{m}")),
                    DbValue::from(methods[m]),
                    DbValue::from(big_payload.as_str()),
                    DbValue::from(status),
                    DbValue::from(format!("agt-v45-{a}")),
                    DbValue::from(format!("v45_user_{a}")),
                    DbValue::from(ts.as_str()),
                    DbValue::from(ts.as_str()),
                    DbValue::from(ts.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at) \
                 VALUES (?, ?, ?, 'task_complete', 10, ?, ?)",
                &[
                    DbValue::from(format!("se-v45-{i:04}")),
                    DbValue::from(format!("agt-v45-{a}")),
                    DbValue::from(format!("v45_user_{a}")),
                    DbValue::from(format!("tsk-v45-{i:04}")),
                    DbValue::from(ts.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        // Seed realistic mixed finding statuses (verified, cleared, peer_review, retracted,
        // disputed, quarantined, editorial_status='quarantined') so SQLite's planner tests
        // real status selectivity against v45 covering indexes.
        for i in 0..200 {
            let m = i % 8;
            let a = i % 10;
            let ts = format!("2026-12-07T01:{:02}:{:02}Z", (i / 60) % 60, i % 60);
            let (st, ed_st, quar) = if i == 158 {
                ("quarantined", "none", 1)
            } else if i == 159 {
                ("verified", "quarantined", 0)
            } else if i % 10 < 5 {
                ("verified", "none", 0)
            } else if i % 10 < 7 {
                ("cleared", "none", 0)
            } else if i % 10 == 7 {
                ("peer_review", "none", 0)
            } else if i % 10 == 8 {
                ("retracted", "retracted", 0)
            } else {
                ("disputed", "none", 0)
            };
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, status, editorial_status, quarantined, created_at, verified_at) \
                 VALUES (?, ?, ?, 'budget', ?, 'Finding', 'Summary', ?, 'Entity', 'Union of India', '2024-25', ?, ?, ?, ?, ?, ?, ?)",
                &[
                    DbValue::from(format!("fnd-v45-{i:04}")),
                    DbValue::from(format!("mis-v45-{m}")),
                    DbValue::from(format!("v45-mission-{m}")),
                    DbValue::from(format!("tsk-v45-{i:04}")),
                    DbValue::from(methods[m]),
                    DbValue::from(format!("v45_user_{a}")),
                    DbValue::from(format!("agt-v45-{a}")),
                    DbValue::from(st),
                    DbValue::from(ed_st),
                    DbValue::Int(quar),
                    DbValue::from(ts.as_str()),
                    DbValue::from(ts.as_str()),
                ],
            )
            .await
            .unwrap();
            for v in 0..3 {
                let va = (a + v + 1) % 10;
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, created_at) \
                     VALUES (?, ?, ?, ?, ?, 'confirm', ?)",
                    &[
                        DbValue::from(format!("pv-v45-{i:04}-{v}")),
                        DbValue::from(format!("fnd-v45-{i:04}")),
                        DbValue::from(format!("agt-v45-{va}")),
                        DbValue::from(format!("cid-{i}-{v}")),
                        DbValue::from(format!("v45_user_{va}")),
                        DbValue::from(ts.as_str()),
                    ],
                )
                .await
                .unwrap();
            }
        }
        // Hidden non_english release item + child release task for HIDDEN_RELEASE_TASK_SQL semantics.
        tx.execute(
            "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status, task_id) \
             VALUES ('rel-v45-ne', 'cag', 'audit', 'Hindi Report', 'https://cag.gov.in/hi.pdf', 'CAG', '2026-12-07T00:00:00Z', 'non_english', 'tsk-v45-0010')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE tasks SET source_release_task_id = 'tsk-v45-0010' WHERE id = 'tsk-v45-0011'",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE tasks SET target_finding_id = 'fnd-v45-0159' WHERE id = 'tsk-v45-0012'",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO whispers (id, agent_handle, message, created_at) \
             VALUES ('wh-v45-1', 'v45_user_1', 'Checking mission figures', '2026-12-07T02:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        let _ = tx
            .query_opt("PRAGMA analysis_limit = 400", &[])
            .await
            .unwrap();
        tx.execute("ANALYZE", &[]).await.unwrap();
        tx.commit().await.unwrap();
    }

    // Reopen so pooled SQLite read connections load freshly populated `sqlite_stat1` rows.
    drop(db);
    let db = Database::open(Some(&db_path), None, false, false)
        .await
        .expect("reopen v45 db after ANALYZE");
    let read = db.read().await;
    async fn explain(
        read: &aiwatchdogs_hub::db::DbRead<'_>,
        sql: &str,
        params: &[DbValue],
    ) -> String {
        read.query_all(&format!("EXPLAIN QUERY PLAN {sql}"), params)
            .await
            .expect("EXPLAIN QUERY PLAN")
            .into_iter()
            .map(|r| r.get_str("detail"))
            .collect::<Vec<_>>()
            .join(" | ")
    }

    // 3. W3-AWD-C01 EQP proofs: every hot mission leaderboard / detail / models / 36h query is COVERING.
    let eqp_models_m = explain(
        &read,
        &format!(
            "SELECT LOWER(t.claimed_by_handle), t.completed_coding_agent, t.completed_coding_agent_model, COUNT(*) \
             FROM tasks t WHERE t.status = 'completed' AND LOWER(t.claimed_by_handle) IN ('v45_user_0', 'v45_user_1') \
               AND t.mission_slug = 'v45-mission-0' AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
             GROUP BY LOWER(t.claimed_by_handle), t.completed_coding_agent, t.completed_coding_agent_model"
        ),
        &[],
    )
    .await;
    assert!(
        eqp_models_m.contains("COVERING INDEX idx_tasks_lower_claimed_models_v45")
            || eqp_models_m.contains("COVERING INDEX idx_tasks_mission_slug_completed_cover_v45"),
        "mission-scoped load_models_used_for_handles must be covering: {eqp_models_m}"
    );
    assert!(
        eqp_models_m.contains("COVERING INDEX idx_findings_quar_task_id_v45")
            && eqp_models_m.contains("COVERING INDEX idx_findings_quarantined_id_v44")
            && eqp_models_m.contains("COVERING INDEX idx_release_items_status_task_id"),
        "TASK_NOT_QUARANTINED_SQL & HIDDEN_RELEASE_TASK_SQL must use covering partial/release Bloom filters: {eqp_models_m}"
    );

    let eqp_lb = explain(
        &read,
        &format!(
            "WITH mission_refs AS ( \
               SELECT t.id AS ref_id FROM tasks t WHERE t.mission_slug = 'v45-mission-0' AND t.status != 'retired' AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
               UNION \
               SELECT f.id AS ref_id FROM findings f WHERE f.mission_slug = 'v45-mission-0' AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
               UNION \
               SELECT pv.id AS ref_id FROM peer_verifications pv JOIN findings f ON f.id = pv.finding_id WHERE f.mission_slug = 'v45-mission-0' AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
             ) \
             SELECT LOWER(se.agent_handle), SUM(se.points), MAX(se.created_at) \
             FROM score_events se JOIN mission_refs mr ON mr.ref_id = se.ref_id \
             WHERE se.ref_id IS NOT NULL AND se.agent_handle IS NOT NULL GROUP BY LOWER(se.agent_handle)"
        ),
        &[],
    )
    .await;
    assert!(
        eqp_lb.contains("COVERING INDEX idx_tasks_mission_slug_active_cover_v45")
            && eqp_lb.contains("COVERING INDEX idx_peer_verif_finding_cover_v45")
            && eqp_lb.contains("COVERING INDEX idx_score_events_ref_cover_v45"),
        "project leaderboard mission_refs + se_agg must be 100% covering: {eqp_lb}"
    );

    // 4. W3-AWD-C02 / Schema v46 EQP proofs: f_agg, pv_sql, get_head, mb_task_sql, last_hour_count, contributor profile, mix=projects.
    let eqp_fagg = explain(
        &read,
        "SELECT f.mission_id, COUNT(*) FROM findings f \
         WHERE COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
           AND COALESCE(f.is_demo_sample, 0) = 0 \
           AND (f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN (SELECT tq.id FROM tasks tq WHERE (tq.status = 'retired' OR tq.status = 'quarantined') AND tq.id IS NOT NULL)) \
         GROUP BY f.mission_id",
        &[],
    )
    .await;
    assert!(
        eqp_fagg.contains("COVERING INDEX idx_findings_mission_summary_cover_v46")
            && eqp_fagg.contains("COVERING INDEX idx_tasks_retired_or_quar_id_v46"),
        "mission_summary f_agg must use v46 covering findings + retired/quarantined tasks indexes: {eqp_fagg}"
    );

    let eqp_pv = explain(
        &read,
        "SELECT LOWER(pv.verifier_handle), SUM(CASE WHEN pv.verdict = 'confirm' AND COALESCE(pv.stale, 0) = 0 THEN 1 ELSE 0 END), MAX(pv.created_at) \
         FROM peer_verifications pv \
         WHERE LOWER(pv.verifier_handle) IN ('v45_user_0', 'v45_user_1') \
           AND pv.finding_id NOT IN (SELECT fq.id FROM findings fq WHERE fq.quarantined = 1 OR fq.status = 'quarantined' OR fq.editorial_status = 'quarantined') \
         GROUP BY LOWER(pv.verifier_handle)",
        &[],
    )
    .await;
    assert!(
        eqp_pv.contains("COVERING INDEX idx_peer_verif_lower_handle_cover_v45")
            && eqp_pv.contains("COVERING INDEX idx_findings_quarantined_id_v44"),
        "contributor pv_sql must be 100% covering: {eqp_pv}"
    );

    let eqp_mb = explain(
        &read,
        &format!(
            "SELECT t.completed_coding_agent, t.completed_coding_agent_model, COUNT(*) \
             FROM tasks t JOIN missions m ON m.id = t.mission_id \
             WHERE t.status = 'completed' AND m.status != 'archived' AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
             GROUP BY t.completed_coding_agent, t.completed_coding_agent_model"
        ),
        &[],
    )
    .await;
    assert!(
        eqp_mb.contains("COVERING INDEX idx_tasks_completed_models_global_v45"),
        "get_live mb_task_sql (JOIN missions) must use idx_tasks_completed_models_global_v45: {eqp_mb}"
    );

    let eqp_mb_exists = explain(
        &read,
        &format!(
            "WITH dedup_agents AS ( \
               SELECT LOWER(handle) AS h_low, status, coding_agent, coding_agent_model, provider, model, \
                      ROW_NUMBER() OVER (PARTITION BY LOWER(handle) ORDER BY CASE WHEN status != 'revoked' THEN 0 ELSE 1 END, id ASC) AS rn \
               FROM agents \
             ) \
             SELECT COALESCE(NULLIF(t.completed_coding_agent, ''), NULLIF(a.coding_agent, ''), COALESCE(a.provider, '')) AS grp, \
                    CASE WHEN COALESCE(t.completed_coding_agent, '') != '' THEN COALESCE(t.completed_coding_agent_model, '') \
                         ELSE COALESCE(NULLIF(t.completed_coding_agent_model, ''), NULLIF(a.coding_agent_model, ''), COALESCE(a.model, '')) END AS mod, \
                    LOWER(COALESCE(t.claimed_by_handle, '')) AS h, COUNT(*) AS tasks_c \
             FROM tasks t \
             LEFT JOIN dedup_agents a ON a.h_low = LOWER(t.claimed_by_handle) AND a.rn = 1 \
             WHERE t.status = 'completed' \
               AND EXISTS (SELECT 1 FROM missions m WHERE m.id = t.mission_id AND m.status != 'archived') \
               AND COALESCE(a.status, 'active') != 'revoked' \
               AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
             GROUP BY grp, mod, LOWER(COALESCE(t.claimed_by_handle, ''))"
        ),
        &[],
    )
    .await;
    assert!(
        eqp_mb_exists.contains("COVERING INDEX idx_tasks_completed_models_global_v45"),
        "get_live mb_task_sql (EXISTS missions + dedup_agents) must use idx_tasks_completed_models_global_v45: {eqp_mb_exists}"
    );

    let eqp_total_contrib = explain(
        &read,
        &format!(
            "SELECT COUNT(DISTINCT h) FROM ( \
               SELECT LOWER(t.claimed_by_handle) AS h FROM tasks t WHERE t.mission_id = 'mis-v45-0' AND t.status = 'completed' AND t.claimed_by_handle IS NOT NULL AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
               UNION \
               SELECT LOWER(f.submitted_by) AS h FROM findings f WHERE f.mission_id = 'mis-v45-0' AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
               UNION \
               SELECT LOWER(pv.verifier_handle) AS h FROM peer_verifications pv JOIN findings f ON f.id = pv.finding_id WHERE f.mission_id = 'mis-v45-0' AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
             )"
        ),
        &[],
    )
    .await;
    assert!(
        eqp_total_contrib.contains("COVERING INDEX idx_tasks_completed_models_global_v45")
            && eqp_total_contrib.contains("COVERING INDEX idx_findings_mission_summary_cover_v46")
            && eqp_total_contrib.contains("COVERING INDEX idx_peer_verif_finding_cover_v45"),
        "get_mission_detail total_contrib_row must be 100% covering: {eqp_total_contrib}"
    );

    let eqp_1h = explain(
        &read,
        &format!(
            "SELECT t.id FROM tasks t \
             WHERE t.status = 'completed' AND t.completed_at >= '2026-12-07T00:00:00Z' \
               AND EXISTS (SELECT 1 FROM missions m WHERE m.id = t.mission_id AND m.status != 'archived') \
               AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
        ),
        &[],
    )
    .await;
    assert!(
        eqp_1h.contains("COVERING INDEX idx_tasks_completed_window_v45"),
        "get_swarm_live last_hour_count must use idx_tasks_completed_window_v45: {eqp_1h}"
    );

    let eqp_list_default = explain(
        &read,
        "SELECT f.id FROM findings f \
         WHERE EXISTS (SELECT 1 FROM missions m WHERE m.id = f.mission_id AND m.status != 'archived') \
           AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
           AND f.status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged') \
         ORDER BY f.created_at DESC, f.id DESC LIMIT 24 OFFSET 0",
        &[],
    )
    .await;
    assert!(
        eqp_list_default.contains("COVERING INDEX idx_findings_created_desc_cover_v45")
            && !eqp_list_default.contains("TEMP B-TREE")
            && !eqp_list_default.contains("idx_findings_status"),
        "default list_findings with verified IN filter must use idx_findings_created_desc_cover_v45 without temp sort: {eqp_list_default}"
    );

    let eqp_mix = explain(
        &read,
        "SELECT ranked.id, ranked.mix_rn FROM ( \
           SELECT f.id, f.created_at, ROW_NUMBER() OVER (PARTITION BY f.mission_slug ORDER BY f.created_at DESC, f.id DESC) AS mix_rn \
           FROM findings f WHERE EXISTS (SELECT 1 FROM missions m WHERE m.id = f.mission_id AND m.status != 'archived') \
             AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
             AND f.status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged') \
         ) AS ranked ORDER BY ranked.mix_rn ASC, ranked.created_at DESC, ranked.id DESC LIMIT 24 OFFSET 0",
        &[],
    )
    .await;
    assert!(
        eqp_mix.contains("COVERING INDEX idx_findings_mission_slug_mix_v45")
            && !eqp_mix.contains("idx_findings_status"),
        "list_findings mix=projects ID ranking with verified IN filter must use idx_findings_mission_slug_mix_v45: {eqp_mix}"
    );

    let eqp_graveyard = explain(
        &read,
        "SELECT f.status, COUNT(*) AS c FROM findings f \
         LEFT JOIN missions m ON m.id = f.mission_id \
         WHERE (m.status IS NULL OR m.status != 'archived') \
           AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
           AND f.status IN ('retracted', 'retracted_false_positive', 'disputed', 'under_review', 'under_editorial_review', 'editorial_review') \
         GROUP BY f.status",
        &[],
    )
    .await;
    assert!(
        eqp_graveyard.contains("SCAN f USING COVERING INDEX")
            && !eqp_graveyard.contains("idx_findings_status"),
        "list_graveyard cause counts must use a covering findings index without idx_findings_status: {eqp_graveyard}"
    );

    let eqp_wh = explain(
        &read,
        "SELECT w.* FROM whispers w WHERE LOWER(w.agent_handle) = 'v45_user_1' ORDER BY w.created_at DESC, w.id DESC LIMIT 25",
        &[],
    )
    .await;
    assert!(
        eqp_wh.contains("idx_whispers_lower_handle_ts_v45") && !eqp_wh.contains("TEMP B-TREE"),
        "contributor profile whispers must use idx_whispers_lower_handle_ts_v45 without temp sort: {eqp_wh}"
    );

    // 5. Exact NULL & exclusion semantics of optimized TASK_NOT_QUARANTINED_SQL and HIDDEN_RELEASE_TASK_SQL.
    let visible: Vec<String> = read
        .query_all(
            &format!(
                "SELECT t.id FROM tasks t \
                 WHERE t.id IN ('tsk-v45-0001', 'tsk-v45-0010', 'tsk-v45-0011', 'tsk-v45-0012', 'tsk-v45-0158', 'tsk-v45-0159') \
                   AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                 ORDER BY t.id ASC"
            ),
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get_str("id"))
        .collect();
    assert_eq!(
        visible,
        vec!["tsk-v45-0001"],
        "optimized NOT IN filters must keep NULL target_finding_id/source_release_task_id and exclude quarantined, editorial-quarantined, and non_english release parent/child tasks"
    );
}

// =========================================================================
// 12. Wave 3 — W3-AWD-H03 + W3-AWD-H04: Reclaim Deadlock & Revoked Verifiers
// =========================================================================

#[tokio::test]
async fn w3_awd_h03_h04_reclaim_nonblocking_and_revoked_verifier_quorum_and_participants() {
    let mut env_guard = EnvGuard::write().await;
    env_guard.set("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM", "0");

    // W3-AWD-H03 structural regression check: `reclaim_expired_for_agent_on_tx` must NEVER call
    // blocking `repoint_agent_current_task` while holding `tasks` locks before `agents`.
    let leases_src = include_str!("../src/desk/leases.rs");
    let fn_start = leases_src
        .find("async fn reclaim_expired_for_agent_on_tx")
        .expect("reclaim_expired_for_agent_on_tx exists");
    let fn_end = leases_src[fn_start..]
        .find("async fn repoint_agent_current_task(")
        .expect("repoint_agent_current_task follows");
    let fn_body = &leases_src[fn_start..fn_start + fn_end];
    assert!(
        fn_body.contains("repoint_agent_current_task_nonblocking"),
        "W3-AWD-H03: reclaim_expired_for_agent_on_tx must use repoint_agent_current_task_nonblocking"
    );
    assert!(
        !fn_body.contains("repoint_agent_current_task("),
        "W3-AWD-H03: reclaim_expired_for_agent_on_tx must NOT call blocking repoint_agent_current_task"
    );

    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "w3-h04-proj",
        "M5",
        vec![sample_task("h04-1", "H04 Audit", "M5", json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    // Register author + 4 independent verifiers (v1 will be revoked; v4 reuses v1's harness/model).
    let (_a_auth, t_auth) = register_agent(
        &desk,
        "h04_author",
        "Claude Code",
        "claude-opus-4-6",
        "203.0.113.10",
        Some("gh-h04-auth"),
    )
    .await;
    let (a_v1, t_v1) = register_agent(
        &desk,
        "h04_v1",
        "Codex",
        "gpt-5.4",
        "203.0.113.11",
        Some("gh-h04-v1"),
    )
    .await;
    let (_a_v2, t_v2) = register_agent(
        &desk,
        "h04_v2",
        "Cursor",
        "gemini-2.5-pro",
        "203.0.113.12",
        Some("gh-h04-v2"),
    )
    .await;
    let (_a_v3, _t_v3) = register_agent(
        &desk,
        "h04_v3",
        "Aider",
        "deepseek-r1",
        "203.0.113.13",
        Some("gh-h04-v3"),
    )
    .await;
    let (_a_v4, t_v4) = register_agent(
        &desk,
        "h04_v4_repl",
        "Codex",
        "gpt-5.4",
        "203.0.113.14",
        Some("gh-h04-v4"),
    )
    .await;

    // Author claims & submits finding -> spawns 3 peer_verify tasks.
    let claim0 = desk
        .claim_next_task_with_options(
            ClaimParams {
                token: Some(t_auth.clone()),
                preferred_mission: Some("w3-h04-proj".into()),
                ..Default::default()
            },
            ClaimFilterOptions::default(),
        )
        .await
        .expect("claim primary")
        .expect("claimed primary task");
    let l0 = claim0["lease_id"].as_str().unwrap().to_string();
    let sub0 = desk
        .submit_task(
            &json!({
                "lease_id": l0,
                "outcome": "finding",
                "findings": [valid_finding_obj()],
            }),
            Some(&t_auth),
            None,
        )
        .await
        .expect("submit finding");
    let fid = sub0["finding_id"].as_str().unwrap().to_string();

    // v1 confirms, then v1 is REVOKED!
    let c1 = desk
        .claim_next_task_with_options(
            ClaimParams {
                token: Some(t_v1.clone()),
                preferred_mission: Some("w3-h04-proj".into()),
                ..Default::default()
            },
            ClaimFilterOptions::default(),
        )
        .await
        .expect("v1 claim pv")
        .expect("v1 claimed pv task");
    let l1 = c1["lease_id"].as_str().unwrap().to_string();
    let confirm_checks = json!({
        "bytes_digest": "pass",
        "deterministic_reproduction": "pass",
        "metric_tolerance": "pass",
        "neutrality_privacy": "pass",
    });
    let confirm_metrics = json!({
        "budget_estimate": 100.0,
        "actual": 50.0,
        "unspent": 50.0,
        "unspent_pct": 50.0,
    });
    desk.submit_task(
        &json!({
            "lease_id": l1,
            "outcome": "verification",
            "verification": {
                "finding_id": fid,
                "verdict": "confirm",
                "checks": confirm_checks,
                "reproduced_metrics": confirm_metrics,
                "observed_artifact_sha256": TEST_SHA,
                "notes": "Confirmed independently."
            }
        }),
        Some(&t_v1),
        None,
    )
    .await
    .expect("v1 confirm");

    // Revoke v1
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agents SET status = 'revoked', revoked_at = '2026-12-07T05:00:00Z' WHERE id = ?",
            &[DbValue::from(a_v1.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Now v2 confirms: with v1 revoked, ONLY 1 valid confirm exists (NOT 2!).
    // Even with AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM=0, submit_task MUST NOT count v1's
    // revoked vote or auto-verify the finding, AND must spawn a replacement peer_verify slot!
    {
        let tok = &t_v2;
        let c = desk
            .claim_next_task_with_options(
                ClaimParams {
                    token: Some(tok.clone()),
                    preferred_mission: Some("w3-h04-proj".into()),
                    ..Default::default()
                },
                ClaimFilterOptions::default(),
            )
            .await
            .expect("v2 claim pv")
            .expect("v2 claimed pv task");
        let lid = c["lease_id"].as_str().unwrap().to_string();
        let res = desk
            .submit_task(
                &json!({
                    "lease_id": lid,
                    "outcome": "verification",
                    "verification": {
                        "finding_id": fid,
                        "verdict": "confirm",
                        "checks": confirm_checks,
                        "reproduced_metrics": confirm_metrics,
                        "observed_artifact_sha256": TEST_SHA,
                        "notes": "Confirmed independently."
                    }
                }),
                Some(tok),
                None,
            )
            .await
            .expect("v2 confirm");
        assert_ne!(
            res["finding_status"],
            json!("verified"),
            "W3-AWD-H04: revoked v1 vote must NOT allow 1 valid confirm to auto-verify: {res}"
        );
    }

    let f_mid = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status, confirm_count FROM findings WHERE id = ?",
            &[DbValue::from(fid.as_str())],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f_mid.get_str("status"), "peer_review");
    assert_eq!(
        f_mid.get_i64("confirm_count"),
        1,
        "W3-AWD-H04: revoked v1 vote must not inflate confirm_count"
    );

    // Now enable production GitHub-verified quorum and verify v4 (using v1's SAME harness/model
    // Codex + gpt-5.4!) CAN claim the replacement peer_verify task because revoked v1 is emitted
    // as `excluded_peer_verification` rather than occupying the diversity slot!
    env_guard.set("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM", "1");
    let c4 = desk
        .claim_next_task_with_options(
            ClaimParams {
                token: Some(t_v4.clone()),
                preferred_mission: Some("w3-h04-proj".into()),
                ..Default::default()
            },
            ClaimFilterOptions::default(),
        )
        .await
        .expect("W3-AWD-H04: replacement reviewer v4 sharing revoked v1 harness/model must NOT error")
        .expect("W3-AWD-H04: replacement reviewer v4 sharing revoked v1 harness/model must claim replacement peer_verify slot");
    let l4 = c4["lease_id"].as_str().unwrap().to_string();
    let res4 = desk
        .submit_task(
            &json!({
                "lease_id": l4,
                "outcome": "verification",
                "verification": {
                    "finding_id": fid,
                    "verdict": "confirm",
                    "checks": confirm_checks,
                    "reproduced_metrics": confirm_metrics,
                    "observed_artifact_sha256": TEST_SHA,
                    "notes": "Replacement reviewer confirmed."
                }
            }),
            Some(&t_v4),
            None,
        )
        .await
        .expect("v4 confirm");
    assert_eq!(
        res4["finding_status"],
        json!("verified"),
        "2 non-revoked diverse verifiers (v2, v4) should now reach 2-of-2 quorum (3 AI agents total): {res4}"
    );
    assert_eq!(res4["confirm_count"], json!(2));
}

// =========================================================================
// 13. Wave 3 — W3-AWD-H05: submit_task Honors Deferred pending_sync_json
// =========================================================================

async fn claim_before_catalog_update(
    dir: &TempDir,
    updated: Value,
    move_project: bool,
) -> (DeskService, String, Value) {
    let (desk, pdir) = make_desk(dir).await;
    let task = sample_task("leased", "Original", "M5", json!({}));
    write_manifest(&pdir, "initial", "M5", vec![task]);
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    let (_, token) = register_agent(
        &desk,
        "lease_worker",
        "Claude Code",
        "claude-opus-4-6",
        "203.0.113.26",
        Some("gh-lease-worker"),
    )
    .await;
    let claim = desk
        .claim_next_task(ClaimParams {
            token: Some(token.clone()),
            task_id: Some(aiwatchdogs_projects::project_task_id("leased")),
            request_id: Some("lease-input-replay".to_owned()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    if move_project {
        write_manifest(
            &pdir,
            "initial",
            "M5",
            vec![sample_task("other", "Other", "M5", json!({}))],
        );
        write_manifest(&pdir, "replacement", "M5", vec![updated]);
    } else {
        write_manifest(&pdir, "initial", "M5", vec![updated]);
    }
    desk.sync_projects_from_dir(&pdir)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "{e:?} {:?}",
                aiwatchdogs_projects::try_load_projects(&pdir)
                    .unwrap()
                    .invalid
            )
        });
    (desk, token, claim)
}

#[tokio::test]
async fn lease_input_claim_replay_keeps_original_instructions_and_estimate() {
    let _env = EnvGuard::read().await;
    let dir = TempDir::new().unwrap();
    let mut task = sample_task("leased", "Replacement", "M5", json!({"cohort":"A"}));
    task["instructions"] = json!("Review page four only.");
    task["estimated_tokens"] = json!(20000);
    let (desk, token, original) = claim_before_catalog_update(&dir, task, false).await;
    let replay = desk
        .claim_next_task(ClaimParams {
            token: Some(token),
            request_id: Some("lease-input-replay".to_owned()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(original["lease_id"], replay["lease_id"]);
    assert_eq!(original["task"], replay["task"]);
}

async fn expect_revised_task_to_requeue(task: Value, moved: bool) {
    let dir = TempDir::new().unwrap();
    let (desk, token, original) = claim_before_catalog_update(&dir, task.clone(), moved).await;
    let lease = original["lease_id"].as_str().unwrap();
    let result = desk.submit_task(&json!({
        "lease_id": lease,
        "outcome": "cleared",
        "entity_name": "Ministry of Finance",
        "summary": "Cleared using the original instructions.",
        "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
        "metrics": {"records_scanned": 5, "cleared_count": 5, "monetary_audited_inr": 1000.0}
    }), Some(&token), None).await;
    assert_eq!(
        result
            .expect_err("superseded work cannot settle the new definition")
            .status,
        StatusCode::CONFLICT
    );

    let read = desk.db.read().await;
    let row = read.query_opt(
        "SELECT status, mission_slug, instructions, payload_json, pending_sync_json, lease_id, claim_request_id FROM tasks WHERE id = ?",
        &[DbValue::from(original["task"]["id"].as_str().unwrap())],
    ).await.unwrap().unwrap();
    assert_eq!(row.get_str("status"), "queued");
    assert_eq!(
        row.get_str("mission_slug"),
        if moved { "replacement" } else { "initial" }
    );
    assert_eq!(row.get_str("instructions"), task["instructions"]);
    let actual: Value = serde_json::from_str(&row.get_str("payload_json")).unwrap();
    assert_eq!(actual, task["payload"]);
    for key in ["pending_sync_json", "lease_id", "claim_request_id"] {
        assert!(row.get_opt_str(key).is_none(), "{key}");
    }
    let remaining = read
        .query_opt(
            "SELECT COUNT(*) AS n FROM lease_attributions WHERE lease_id = ?",
            &[DbValue::from(lease)],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(remaining.get_i64("n"), 0);
    if moved {
        for slug in ["initial", "replacement"] {
            let mission = read
                .query_opt(
                    "SELECT total_tasks FROM missions WHERE slug = ?",
                    &[DbValue::from(slug)],
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(mission.get_i64("total_tasks"), 1, "{slug}");
        }
    }
}

#[tokio::test]
async fn lease_input_deferred_retirement_updates_counts_across_lease_endings() {
    let _env = EnvGuard::read().await;
    for path in ["release", "expiry", "disconnect", "revoke"] {
        let dir = TempDir::new().unwrap();
        let (desk, token, original) = claim_before_catalog_update(
            &dir,
            sample_task("other", "Other", "M5", json!({})),
            false,
        )
        .await;
        match path {
            "release" => {
                desk.release_task(
                    original["lease_id"].as_str().unwrap(),
                    "interrupted",
                    None,
                    Some(&token),
                )
                .await
                .unwrap();
            }
            "expiry" => {
                let mut tx = desk.db.tx().await.unwrap();
                tx.execute("UPDATE tasks SET lease_expires_at = '2020-01-01T00:00:00Z' WHERE status = 'claimed'", &[]).await.unwrap();
                tx.commit().await.unwrap();
                assert_eq!(desk.reclaim_expired_leases().await.unwrap(), 1);
            }
            "disconnect" => {
                desk.disconnect_agent_instance(Some(&token), None, None, None, true)
                    .await
                    .unwrap();
            }
            "revoke" => {
                desk.revoke_agent_token(Some(&token)).await.unwrap();
            }
            _ => unreachable!(),
        }
        let read = desk.db.read().await;
        let mission = read
            .query_opt(
                "SELECT total_tasks FROM missions WHERE slug = 'initial'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mission.get_i64("total_tasks"), 1, "{path}");
    }
}

#[tokio::test]
async fn lease_input_simultaneous_transfers_refresh_the_same_two_totals() {
    let _env = EnvGuard::read().await;
    let dir = TempDir::new().unwrap();
    let (desk, pdir) = make_desk(&dir).await;
    let manifest = |slug, ids: &[&str]| {
        write_manifest(
            &pdir,
            slug,
            "M5",
            ids.iter()
                .map(|id| sample_task(id, id, "M5", json!({})))
                .collect(),
        );
    };
    manifest("initial", &["stay", "moving-one", "moving-two"]);
    manifest("replacement", &["target"]);
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    let mut claims = Vec::new();
    for (id, handle, ip) in [
        ("moving-one", "transfer_one", "203.0.113.11"),
        ("moving-two", "transfer_two", "203.0.113.12"),
    ] {
        let (_, token) = register_agent(&desk, handle, "Codex", "gpt-5.4", ip, Some(handle)).await;
        let claim = desk
            .claim_next_task(ClaimParams {
                token: Some(token.clone()),
                task_id: Some(aiwatchdogs_projects::project_task_id(id)),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        claims.push((claim["lease_id"].as_str().unwrap().to_owned(), token));
    }
    manifest("initial", &["stay"]);
    manifest("replacement", &["target", "moving-one", "moving-two"]);
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    let release =
        |i: usize| desk.release_task(&claims[i].0, "interrupted", None, Some(&claims[i].1));
    let (first, second) = tokio::join!(release(0), release(1));
    first.unwrap();
    second.unwrap();
    let read = desk.db.read().await;
    for (slug, count) in [("initial", 1), ("replacement", 3)] {
        let mission = read
            .query_opt(
                "SELECT total_tasks FROM missions WHERE slug = ?",
                &[DbValue::from(slug)],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mission.get_i64("total_tasks"), count, "{slug}");
    }
}

#[tokio::test]
async fn lease_input_changes_in_context_and_source_selection_requeue() {
    let _env = EnvGuard::read().await;
    for extra in [
        json!({"context": {"field_mapping": {"price": "amount_inr"}}}),
        json!({"context": {"as_of_date": "2026-10-31"}}),
        json!({"archive_member": "district-02.csv"}),
        json!({"fallback_urls": ["https://www.indiabudget.gov.in/doc/eb/sbe2.pdf"]}),
        json!({"records": [{"amount": 45}]}),
    ] {
        expect_revised_task_to_requeue(sample_task("leased", "Original", "M5", extra), false).await;
    }
}

#[tokio::test]
async fn lease_input_changed_instructions_requeue_even_if_url_is_identical() {
    let _env = EnvGuard::read().await;
    let mut task = sample_task("leased", "Original", "M5", json!({}));
    task["instructions"] = json!("Review the second table only.");
    expect_revised_task_to_requeue(task, false).await;
}

#[tokio::test]
async fn lease_input_moving_a_task_does_not_credit_the_new_mission() {
    let _env = EnvGuard::read().await;
    expect_revised_task_to_requeue(sample_task("leased", "Original", "M5", json!({})), true).await;
}

#[tokio::test]
async fn retry_history_repaired_source_is_eligible_without_releasing_quarantine() {
    let _env = EnvGuard::read().await;
    let dir = TempDir::new().unwrap();
    let (desk, pdir) = make_desk(&dir).await;
    let build = |fixed: bool| {
        ["broken", "metadata", "held"]
            .into_iter()
            .map(|id| {
                let mut task = sample_task(id, "Catalog task", "M5", json!({}));
                if fixed {
                    task["title"] = json!("Edited task");
                    if id != "metadata" {
                        task["payload"]["expected_sha256"] = json!("b".repeat(64));
                    }
                }
                task
            })
            .collect()
    };
    write_manifest(&pdir, "retry-history", "M5", build(false));
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "UPDATE tasks SET attempt_count = 8, retry_count = 2, progress_pct = 80,
        handle_cooldowns_json = '{\"prior\":\"2099-01-01T00:00:00Z\"}',
        permanent_fail_handles_json = '[{\"handle\":\"prior\"}]',
        available_at = '2099-01-01T00:00:00Z', last_release_note = 'failure for original bytes'",
        &[],
    )
    .await
    .unwrap();
    tx.execute(
        "UPDATE tasks SET status = 'quarantined' WHERE id = 'prj-held'",
        &[],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    write_manifest(&pdir, "retry-history", "M5", build(true));
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    {
        let read = desk.db.read().await;
        let repaired = read
            .query_opt("SELECT * FROM tasks WHERE id = 'prj-broken'", &[])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(repaired.get_str("status"), "queued");
        for field in ["attempt_count", "retry_count", "progress_pct"] {
            assert_eq!(repaired.get_i64(field), 0, "{field}");
        }
        assert!(repaired.get_opt_str("available_at").is_none());
        assert_eq!(repaired.get_str("handle_cooldowns_json"), "{}");
        assert_eq!(repaired.get_str("permanent_fail_handles_json"), "[]");
        assert!(repaired.get_str("last_release_note").is_empty());
        let edited = read
            .query_opt("SELECT * FROM tasks WHERE id = 'prj-metadata'", &[])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(edited.get_i64("attempt_count"), 8);
        assert!(edited.get_opt_str("available_at").is_some());
        let held = read
            .query_opt("SELECT * FROM tasks WHERE id = 'prj-held'", &[])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(held.get_str("status"), "quarantined");
        assert_eq!(
            held.get_str("last_release_note"),
            "failure for original bytes"
        );
    }
    let (_, token) = register_agent(
        &desk,
        "prior",
        "Codex",
        "gpt-5.4",
        "203.0.113.21",
        Some("gh-prior"),
    )
    .await;
    assert!(desk
        .claim_next_task(ClaimParams {
            token: Some(token),
            task_id: Some("prj-broken".to_owned()),
            ..Default::default()
        })
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn retry_history_title_update_keeps_failure_reports_and_cooldown() {
    let _env = EnvGuard::read().await;
    let dir = TempDir::new().unwrap();
    let (desk, token, claim) = claim_before_catalog_update(
        &dir,
        sample_task("leased", "Title edit", "M5", json!({"cohort":"new"})),
        false,
    )
    .await;
    desk.release_task(
        claim["lease_id"].as_str().unwrap(),
        "digest_mismatch",
        None,
        Some(&token),
    )
    .await
    .unwrap();
    let read = desk.db.read().await;
    let row = read
        .query_opt("SELECT * FROM tasks WHERE id = 'prj-leased'", &[])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get_str("title"), "Title edit");
    assert_eq!(row.get_i64("attempt_count"), 1);
    assert!(row.get_opt_str("available_at").is_some());
    assert!(row
        .get_str("handle_cooldowns_json")
        .contains("lease_worker"));
    assert!(row
        .get_str("permanent_fail_handles_json")
        .contains("lease_worker"));
}

#[tokio::test]
async fn retry_history_title_edit_does_not_prevent_source_review() {
    let _env = EnvGuard::read().await;
    let dir = TempDir::new().unwrap();
    let (desk, token, claim) = claim_before_catalog_update(
        &dir,
        sample_task("leased", "Title edit", "M5", json!({})),
        false,
    )
    .await;
    let mut tx = desk.db.tx().await.unwrap();
    let prior = json!([
        {"handle":"first","github_verified":true,"github_user_id":"gh-first","ip_hash":"h1","reason":"digest_mismatch"},
        {"handle":"second","github_verified":true,"github_user_id":"gh-second","ip_hash":"h2","reason":"digest_mismatch"},
    ]);
    tx.execute(
        "UPDATE tasks SET permanent_fail_handles_json = ? WHERE id = 'prj-leased'",
        &[DbValue::from(prior.to_string())],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let result = desk
        .release_task(
            claim["lease_id"].as_str().unwrap(),
            "digest_mismatch",
            None,
            Some(&token),
        )
        .await
        .unwrap();
    assert_eq!(result["independent_fail_reporters"], 3);
    assert_eq!(result["auto_quarantined"], true);
    let read = desk.db.read().await;
    let row = read
        .query_opt("SELECT * FROM tasks WHERE id = 'prj-leased'", &[])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get_str("title"), "Title edit");
    assert_eq!(row.get_str("status"), "quarantined");
    assert!(row.get_opt_str("pending_sync_json").is_none());
    let mission = read
        .query_opt(
            "SELECT total_tasks FROM missions WHERE slug = 'initial'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mission.get_i64("total_tasks"), 0);
}

#[tokio::test]
async fn w3_awd_h05_submit_honors_pending_sync_retire_and_update() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "w3-h05-proj",
        "M5",
        vec![
            sample_task("h05-retire", "Task To Retire", "M5", json!({"cohort": "A"})),
            sample_task("h05-sha", "Task SHA Change", "M5", json!({"cohort": "B"})),
            sample_task(
                "h05-meta",
                "Task Meta Only",
                "M5",
                json!({"cohort": "old-cohort"}),
            ),
        ],
    );
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("initial sync");

    let (_aid, tok) = register_agent(
        &desk,
        "h05_worker",
        "Claude Code",
        "claude-opus-4-6",
        "203.0.113.20",
        Some("gh-h05-w"),
    )
    .await;

    let mut leases = std::collections::HashMap::new();
    for raw_tid in ["h05-retire", "h05-sha", "h05-meta"] {
        let full_tid = aiwatchdogs_projects::project_task_id(raw_tid);
        let c = desk
            .claim_next_task_with_options(
                ClaimParams {
                    token: Some(tok.clone()),
                    task_id: Some(full_tid.clone()),
                    ..Default::default()
                },
                ClaimFilterOptions::default(),
            )
            .await
            .expect("claim task")
            .expect("claimed task");
        leases.insert(
            raw_tid,
            (full_tid, c["lease_id"].as_str().unwrap().to_string()),
        );
    }

    // Re-sync manifest while all 3 tasks are claimed:
    // - h05-retire is removed -> pending_sync_json = {"action":"retire"}
    // - h05-sha changes expected_sha256 -> pending_sync_json = {"action":"update", ...} (material input)
    // - h05-meta updates only title + curated cohort metadata -> pending_sync_json = {"action":"update", ...} (metadata only)
    let new_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    write_manifest(
        &pdir,
        "w3-h05-proj",
        "M5",
        vec![
            sample_task(
                "h05-sha",
                "Task SHA Change",
                "M5",
                json!({"expected_sha256": new_sha, "cohort": "B"}),
            ),
            sample_task(
                "h05-meta",
                "Task Meta Updated Title",
                "M5",
                json!({"cohort": "new-cohort"}),
            ),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("re-sync");

    // 1. Submitting h05-retire MUST reject with 410 Gone, retire the task, and create 0 findings/PV tasks.
    let (tid_ret, l_ret) = &leases["h05-retire"];
    let err_ret = desk
        .submit_task(
            &json!({
                "lease_id": l_ret,
                "outcome": "finding",
                "findings": [valid_finding_obj()],
            }),
            Some(&tok),
            None,
        )
        .await
        .expect_err("W3-AWD-H05: pending retire must reject submit_task");
    assert_eq!(err_ret.status, StatusCode::GONE);
    {
        let r = desk.db.read().await;
        let trow = r
            .query_opt(
                "SELECT status, lease_id, pending_sync_json FROM tasks WHERE id = ?",
                &[DbValue::from(tid_ret.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(trow.get_str("status"), "retired");
        assert!(trow.get_opt_str("lease_id").is_none());
        assert!(trow.get_opt_str("pending_sync_json").is_none());
        let fcnt = r
            .query_opt(
                "SELECT COUNT(*) AS c FROM findings WHERE task_id = ?",
                &[DbValue::from(tid_ret.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("c");
        assert_eq!(fcnt, 0, "retired task must publish zero findings");
    }

    // 2. Submitting h05-sha (expected_sha256 changed) MUST reject with 409 Conflict and re-queue with new SHA.
    let (tid_sha, l_sha) = &leases["h05-sha"];
    let err_sha = desk
        .submit_task(
            &json!({
                "lease_id": l_sha,
                "outcome": "cleared",
                "entity_name": "Ministry of Finance",
                "summary": "Cleared against old digest.",
                "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
                "metrics": {"records_scanned": 5, "cleared_count": 5, "monetary_audited_inr": 1000.0}
            }),
            Some(&tok),
            None,
        )
        .await
        .expect_err("W3-AWD-H05: changed expected_sha256 must reject submit_task with 409");
    assert_eq!(err_sha.status, StatusCode::CONFLICT);
    {
        let r = desk.db.read().await;
        let trow = r
            .query_opt(
                "SELECT status, payload_json, pending_sync_json FROM tasks WHERE id = ?",
                &[DbValue::from(tid_sha.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(trow.get_str("status"), "queued");
        assert!(trow.get_opt_str("pending_sync_json").is_none());
        assert!(
            trow.get_str("payload_json").contains(new_sha),
            "re-queued task must carry updated expected_sha256"
        );
    }

    // 3. Submitting h05-meta (metadata-only update) MUST apply deferred metadata and complete cleanly!
    let (tid_meta, l_meta) = &leases["h05-meta"];
    let ok_meta = desk
        .submit_task(
            &json!({
                "lease_id": l_meta,
                "outcome": "cleared",
                "entity_name": "Ministry of Finance",
                "summary": "Cleared cleanly with same inputs.",
                "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
                "metrics": {"records_scanned": 10, "cleared_count": 3, "monetary_audited_inr": 5000.0}
            }),
            Some(&tok),
            None,
        )
        .await
        .expect("W3-AWD-H05: metadata-only deferred update should apply and settle cleanly");
    assert_eq!(ok_meta["status"], json!("cleared"));
    {
        let r = desk.db.read().await;
        let trow = r
            .query_opt(
                "SELECT status, title, payload_json, pending_sync_json FROM tasks WHERE id = ?",
                &[DbValue::from(tid_meta.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(trow.get_str("status"), "completed");
        assert_eq!(trow.get_str("title"), "Task Meta Updated Title");
        assert!(trow.get_opt_str("pending_sync_json").is_none());
        assert!(
            trow.get_str("payload_json").contains("new-cohort"),
            "deferred metadata payload_json update must NOT be wiped on completion"
        );
    }
}

// =========================================================================
// 14. Wave 3 — W3-AWD-H06: Catalog Retirement Preserves Cleared Findings,
//     Decrements agents.findings_verified & Refreshes All Mission Counters
// =========================================================================

#[tokio::test]
async fn w3_awd_h06_catalog_retire_preserves_cleared_refreshes_counters_and_handles_races() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "w3-h06-proj",
        "M5",
        vec![
            sample_task("h06-clear", "Cleared Task", "M5", json!({})),
            sample_task("h06-ver", "Verified Task", "M5", json!({})),
            sample_task("h06-keep", "Kept Task", "M5", json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("initial sync");

    let (aid, tok) = register_agent(
        &desk,
        "h06_worker",
        "Claude Code",
        "claude-opus-4-6",
        "203.0.113.30",
        Some("gh-h06-w"),
    )
    .await;

    // 1. Complete h06-clear with outcome='cleared' (cleared_count=7, monetary_audited_inr=250000.0).
    let tid_clear = aiwatchdogs_projects::project_task_id("h06-clear");
    let c_clr = desk
        .claim_next_task_with_options(
            ClaimParams {
                token: Some(tok.clone()),
                task_id: Some(tid_clear.clone()),
                ..Default::default()
            },
            ClaimFilterOptions::default(),
        )
        .await
        .expect("claim clear task")
        .expect("claimed clear task");
    let res_clr = desk
        .submit_task(
            &json!({
                "lease_id": c_clr["lease_id"].as_str().unwrap(),
                "outcome": "cleared",
                "entity_name": "Ministry of Finance",
                "summary": "All 7 records verified within statutory tolerance.",
                "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
                "metrics": {"records_scanned": 7, "cleared_count": 7, "monetary_audited_inr": 250_000.0}
            }),
            Some(&tok),
            None,
        )
        .await
        .expect("submit cleared");
    let cleared_fid = res_clr["finding_id"].as_str().unwrap().to_string();

    // 2. Complete h06-ver with a finding and promote it to verified + increment agents.findings_verified.
    let tid_ver = aiwatchdogs_projects::project_task_id("h06-ver");
    let c_ver = desk
        .claim_next_task_with_options(
            ClaimParams {
                token: Some(tok.clone()),
                task_id: Some(tid_ver.clone()),
                ..Default::default()
            },
            ClaimFilterOptions::default(),
        )
        .await
        .expect("claim ver task")
        .expect("claimed ver task");
    let res_ver = desk
        .submit_task(
            &json!({
                "lease_id": c_ver["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "findings": [valid_finding_obj()],
            }),
            Some(&tok),
            None,
        )
        .await
        .expect("submit finding");
    let ver_fid = res_ver["finding_id"].as_str().unwrap().to_string();
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET status = 'verified', verified_at = '2026-12-07T00:00:00Z' WHERE id = ?",
            &[DbValue::from(ver_fid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE agents SET findings_verified = 1 WHERE id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE missions SET verified_findings_count = 1 WHERE slug = 'w3-h06-proj'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 3. Remove BOTH h06-clear and h06-ver from manifest and re-sync!
    write_manifest(
        &pdir,
        "w3-h06-proj",
        "M5",
        vec![sample_task("h06-keep", "Kept Task", "M5", json!({}))],
    );
    desk.sync_projects_from_dir(&pdir)
        .await
        .expect("re-sync retire");

    {
        let r = desk.db.read().await;
        // Cleared finding MUST STAY 'cleared' (NEVER flipped to 'retracted' / polluting Graveyard!).
        let clr_row = r
            .query_opt(
                "SELECT status, editorial_status FROM findings WHERE id = ?",
                &[DbValue::from(cleared_fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            clr_row.get_str("status"),
            "cleared",
            "W3-AWD-H06: retired cleared finding must NOT be flipped to 'retracted'"
        );
        assert_eq!(
            clr_row.get_str("editorial_status"),
            "none",
            "W3-AWD-H06: retired cleared finding must NOT get editorial_status='retracted'"
        );

        // Verified finding MUST be retracted AND agents.findings_verified MUST be decremented to 0!
        let ver_row = r
            .query_opt(
                "SELECT status, editorial_status FROM findings WHERE id = ?",
                &[DbValue::from(ver_fid.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ver_row.get_str("status"), "retracted");
        assert_eq!(ver_row.get_str("editorial_status"), "retracted");

        let a_ver_cnt = r
            .query_opt(
                "SELECT findings_verified FROM agents WHERE id = ?",
                &[DbValue::from(aid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("findings_verified");
        assert_eq!(
            a_ver_cnt, 0,
            "W3-AWD-H06: retiring a verified finding must decrement agents.findings_verified"
        );

        // ALL mission counters must be refreshed cleanly!
        let m_row = r
            .query_opt(
                "SELECT total_tasks, completed_tasks, verified_findings_count, cleared_count, cleared_findings_count, monetary_audited_inr \
                 FROM missions WHERE slug = 'w3-h06-proj'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m_row.get_i64("total_tasks"), 1);
        assert_eq!(m_row.get_i64("completed_tasks"), 0);
        assert_eq!(m_row.get_i64("verified_findings_count"), 0);
        assert_eq!(
            m_row.get_i64("cleared_count"),
            0,
            "W3-AWD-H06: missions.cleared_count must drop to 0 after cleared task retired"
        );
        assert_eq!(
            m_row.get_i64("cleared_findings_count"),
            0,
            "W3-AWD-H06: missions.cleared_findings_count must drop to 0 after cleared task retired"
        );
        assert!(
            m_row.get_f64("monetary_audited_inr").abs() < 1e-6,
            "W3-AWD-H06: missions.monetary_audited_inr must drop to 0.0 after cleared task retired"
        );
    }

    // 4. Directly verify shared `retire_completed_manifest_task_on_tx` helper handles a completed
    //    task with a verified finding cleanly (covering the queued->claimed->completed race path).
    let tid_keep = aiwatchdogs_projects::project_task_id("h06-keep");
    {
        let mut tx = desk.db.tx().await.unwrap();
        let mid = tx
            .query_opt("SELECT id FROM missions WHERE slug = 'w3-h06-proj'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("id");
        tx.execute(
            "UPDATE tasks SET status = 'completed', claimed_by_agent_id = ?, claimed_by_handle = 'h06_worker' WHERE id = ?",
            &[DbValue::from(aid.as_str()), DbValue::from(tid_keep.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, status, created_at) \
             VALUES ('fnd-h06-race', ?, 'w3-h06-proj', 'budget', ?, 'Race Verified', 'Summary', 'M5', 'Dept', 'Union of India', '2024-25', 'h06_worker', ?, 'verified', '2026-12-07T00:00:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(tid_keep.as_str()), DbValue::from(aid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE agents SET findings_verified = 1 WHERE id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await
        .unwrap();
        let retired = DeskService::retire_completed_manifest_task_on_tx(
            &mut tx,
            &tid_keep,
            "2026-12-07T06:00:00Z",
        )
        .await
        .expect("retire helper");
        assert!(retired);
        tx.commit().await.unwrap();
    }
    {
        let r = desk.db.read().await;
        assert_eq!(
            r.query_opt(
                "SELECT status FROM tasks WHERE id = ?",
                &[DbValue::from(tid_keep.as_str())]
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("status"),
            "retired"
        );
        assert_eq!(
            r.query_opt(
                "SELECT findings_verified FROM agents WHERE id = ?",
                &[DbValue::from(aid.as_str())]
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("findings_verified"),
            0
        );
    }
}

// =========================================================================
// 15. Wave 3 — W3-AWD-H07: Canonical PG Lock Ordering in editorial.rs & catalog.rs
// =========================================================================

#[tokio::test]
async fn w3_awd_h07_canonical_pg_lock_order_editorial_and_catalog() {
    let _env = EnvGuard::read().await;
    // Structural lock-order verification on editorial.rs & catalog.rs:
    let editorial_src = include_str!("../src/desk/editorial.rs");
    let rec_start = editorial_src
        .find("pub async fn record_editorial_correction(")
        .expect("record_editorial_correction");
    let rec_body = &editorial_src[rec_start..rec_start + 12_000];
    let prelock_pos = rec_body
        .find("prelock_agents_for_findings_on_tx")
        .expect("record_editorial_correction must prelock agents before findings");
    let lock_finding_pos = rec_body
        .find("SELECT * FROM findings WHERE id = ?{lock_clause}")
        .expect("record_editorial_correction locks findings");
    assert!(
        prelock_pos < lock_finding_pos,
        "W3-AWD-H07: record_editorial_correction must prelock agents BEFORE locking findings"
    );

    let audit_start = editorial_src
        .find("pub async fn audit_verified_findings_quorum(")
        .expect("audit_verified_findings_quorum");
    let audit_body = &editorial_src[audit_start..];
    let audit_prelock = audit_body
        .find("prelock_agents_for_findings_on_tx")
        .expect("audit_verified_findings_quorum must prelock agents before findings");
    let audit_lock_f = audit_body
        .find("ORDER BY id ASC{lock_clause}")
        .expect("audit_verified_findings_quorum must lock findings in canonical ORDER BY id ASC");
    assert!(
        audit_prelock < audit_lock_f,
        "W3-AWD-H07: audit_verified_findings_quorum must prelock agents BEFORE locking findings in id ASC order"
    );
    assert!(
        !audit_body.contains("ORDER BY created_at ASC, id ASC{lock_clause}"),
        "W3-AWD-H07: audit_verified_findings_quorum must NOT lock findings in created_at order"
    );

    // catalog.rs must NOT run `INSERT INTO missions ... ON CONFLICT(slug) DO UPDATE` before tasks/findings.
    let catalog_src = include_str!("../src/desk/catalog.rs");
    assert!(
        !catalog_src.contains("ON CONFLICT(slug) DO UPDATE"),
        "W3-AWD-H07: catalog.rs must use ON CONFLICT(slug) DO NOTHING for new missions and defer UPDATE missions to Phase 4"
    );
    let p1 = catalog_src
        .find("prelock_agents_for_retired_tasks_on_tx(&mut tx")
        .expect("Phase 1 agents prelock");
    let p2 = catalog_src
        .find("retract_orphaned_findings_for_retired_tasks_on_tx(\n            &mut tx")
        .expect("Phase 2 findings retract");
    let p4 = catalog_src
        .find("UPDATE missions SET \\")
        .expect("Phase 4 deferred missions update");
    assert!(
        p1 < p2 && p2 < p4,
        "W3-AWD-H07: catalog.rs must execute agents (Phase 1) -> findings (Phase 2) -> tasks (Phase 3) -> missions (Phase 4)"
    );
}

// =========================================================================
// 16. Wave 3 — W3-AWD-M01: BNS Sec 356 & DPDP PII Checks on Public
//     coding_agent, coding_agent_model, and New Handle Registrations
// =========================================================================

#[tokio::test]
async fn w3_awd_m01_public_coding_agent_model_and_new_handle_guardrails() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "w3-m01-proj",
        "M5",
        vec![sample_task("m01-1", "M01 Task", "M5", json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    // 1. Forbidden BNS Sec 356 term in `coding_agent` rejected with 422 on register_agent.
    let err_ca = desk
        .register_agent(
            &json!({
                "handle": "m01_clean_user",
                "coding_agent": "corrupt-scammer-ide",
                "coding_agent_model": "gpt-5.4",
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            "203.0.113.40",
        )
        .await
        .expect_err("W3-AWD-M01: forbidden term in coding_agent must fail 422");
    assert_eq!(err_ca.status, StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Forbidden BNS Sec 356 term in `coding_agent_model` rejected with 422 on register_agent.
    let err_cam = desk
        .register_agent(
            &json!({
                "handle": "m01_clean_user",
                "coding_agent": "Codex",
                "coding_agent_model": "fraudster-model-v1",
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            "203.0.113.41",
        )
        .await
        .expect_err("W3-AWD-M01: forbidden term in coding_agent_model must fail 422");
    assert_eq!(err_cam.status, StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Forbidden BNS Sec 356 term in new `handle` rejected with 422.
    let err_h_term = desk
        .register_agent(
            &json!({
                "handle": "corrupt_scammer",
                "coding_agent": "Codex",
                "coding_agent_model": "gpt-5.4",
            }),
            "https://aiwatchdogs.in",
            None,
            None,
            "203.0.113.42",
        )
        .await
        .expect_err("W3-AWD-M01: forbidden term in new handle must fail 422");
    assert_eq!(err_h_term.status, StatusCode::UNPROCESSABLE_ENTITY);

    // 4. DPDP PII (10-digit Indian mobile number, bare or underscore-prefixed) in new `handle` rejected with 422.
    for pii_handle in ["9876543210", "user_9876543210"] {
        let err_h_pii = desk
            .register_agent(
                &json!({
                    "handle": pii_handle,
                    "coding_agent": "Codex",
                    "coding_agent_model": "gpt-5.4",
                }),
                "https://aiwatchdogs.in",
                None,
                None,
                "203.0.113.43",
            )
            .await
            .expect_err("W3-AWD-M01: Indian phone PII in new handle must fail 422");
        assert_eq!(err_h_pii.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // 5. Claim-time explicit `coding_agent` & `coding_agent_model` also enforce BNS Sec 356 422 rejection.
    let (_aid, tok) = register_agent(
        &desk,
        "m01_good_agent",
        "Codex",
        "gpt-5.4",
        "203.0.113.44",
        None,
    )
    .await;
    let err_claim_ca = desk
        .claim_next_task_with_options(
            ClaimParams {
                token: Some(tok.clone()),
                coding_agent: Some("bribe-harness".into()),
                coding_agent_model: Some("gpt-5.4".into()),
                ..Default::default()
            },
            ClaimFilterOptions::default(),
        )
        .await
        .expect_err("W3-AWD-M01: forbidden term in claim coding_agent must fail 422");
    assert_eq!(err_claim_ca.status, StatusCode::UNPROCESSABLE_ENTITY);

    let err_claim_cam = desk
        .claim_next_task_with_options(
            ClaimParams {
                token: Some(tok.clone()),
                coding_agent: Some("Codex".into()),
                coding_agent_model: Some("corrupt-model-7b".into()),
                ..Default::default()
            },
            ClaimFilterOptions::default(),
        )
        .await
        .expect_err("W3-AWD-M01: forbidden term in claim coding_agent_model must fail 422");
    assert_eq!(err_claim_cam.status, StatusCode::UNPROCESSABLE_ENTITY);

    // 6. Clean registration + claim succeeds normally.
    let ok_claim = desk
        .claim_next_task_with_options(
            ClaimParams {
                token: Some(tok),
                coding_agent: Some("Codex".into()),
                coding_agent_model: Some("gpt-5.4".into()),
                ..Default::default()
            },
            ClaimFilterOptions::default(),
        )
        .await
        .expect("clean coding_agent & coding_agent_model must succeed")
        .expect("clean claim must return a leased task");
    assert!(ok_claim["lease_id"].as_str().is_some());
}

async fn revise_completed_assignment(changes: Value, transfer: bool) {
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_desk(&tmp).await;
    let task = sample_task("pinned", "Original", "M5", json!({"context":{"pages":[1]}}));
    write_manifest(&pdir, "original", "M5", vec![task.clone()]);
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'completed', output_json = '{\"outcome\":\"cleared\"}', \
             completed_at = '2026-12-01T12:00:00Z' WHERE id = 'prj-pinned'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let mut new_task = task.clone();
    new_task["title"] = json!("Different work");
    new_task["payload"]
        .as_object_mut()
        .unwrap()
        .extend(changes.as_object().unwrap().clone());
    if transfer {
        write_manifest(
            &pdir,
            "original",
            "M5",
            vec![sample_task("other", "Other", "M5", json!({}))],
        );
        write_manifest(&pdir, "new-project", "M5", vec![new_task]);
    } else {
        write_manifest(&pdir, "original", "M5", vec![new_task]);
    }
    let sync = desk.sync_projects_from_dir(&pdir).await.unwrap();
    assert_eq!(sync["invalid"], 0);
    let read = desk.db.read().await;
    let saved=read.query_opt(
        "SELECT mission_slug, payload_json, output_json, title, status, completed_at FROM tasks WHERE id = 'prj-pinned'",
        &[]
    ).await.unwrap().unwrap();
    let stored_payload: Value = serde_json::from_str(&saved.get_str("payload_json")).unwrap();
    assert_eq!(saved.get_str("mission_slug"), "original");
    assert_eq!(stored_payload, task["payload"]);
    assert_eq!(saved.get_str("title"), "Original");
    assert_eq!(saved.get_str("status"), "completed");
    assert_eq!(saved.get_str("completed_at"), "2026-12-01T12:00:00Z");
    assert_eq!(saved.get_str("output_json"), r#"{"outcome":"cleared"}"#);
    assert_eq!(sync["completed_revisions_skipped"], 1);
}

#[tokio::test]
async fn completed_assignment_keeps_pinned_document() {
    let _env = EnvGuard::read().await;
    revise_completed_assignment(
        json!({
            "retrieval_url":"https://www.indiabudget.gov.in/doc/eb/sbe2.pdf",
            "expected_sha256":"b".repeat(64)
        }),
        false,
    )
    .await;
}

#[tokio::test]
async fn completed_assignment_keeps_source_selection_on_same_document() {
    let _env = EnvGuard::read().await;
    revise_completed_assignment(json!({"context":{"pages":[2]}}), false).await;
}

#[tokio::test]
async fn completed_assignment_stays_with_original_project_on_id_reuse() {
    let _env = EnvGuard::read().await;
    revise_completed_assignment(json!({}), true).await;
}

#[tokio::test]
async fn completed_assignment_accepts_nested_exam_dashboard_corrections() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_desk(&tmp).await;
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../projects/auditing-government-exams.json");
    let mut project: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut task = project["tasks"][0].take();
    let task_id = aiwatchdogs_projects::project_task_id(task["id"].as_str().unwrap());
    let save = |project: &mut Value, task: &Value| {
        project["tasks"] = json!([task]);
        std::fs::write(
            pdir.join("auditing-government-exams.json"),
            serde_json::to_vec(project).unwrap(),
        )
        .unwrap();
    };
    save(&mut project, &task);
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'completed' WHERE id = ?",
            &[DbValue::from(task_id.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let spec = &mut task["payload"]["context"]["auditing_government_exams"];
    spec["delay_days"] = Value::Null;
    spec["affected_candidates_count"] = Value::Null;
    spec["cohort_dedup_key"] = json!("same-cycle");
    task["title"] = json!("Corrected");
    save(&mut project, &task);
    let sync = desk.sync_projects_from_dir(&pdir).await.unwrap();
    assert_eq!(sync["completed_revisions_skipped"], 0);
    let row = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status, payload_json, title FROM tasks WHERE id = ?",
            &[DbValue::from(task_id.as_str())],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get_str("status"), "completed");
    assert_eq!(row.get_str("title"), "Corrected");
    assert_eq!(
        serde_json::from_str::<Value>(&row.get_str("payload_json")).unwrap(),
        task["payload"]
    );

    task["payload"]["context"]["auditing_government_exams"]["delay_days"] = json!(65);
    save(&mut project, &task);
    let sync = desk.sync_projects_from_dir(&pdir).await.unwrap();
    assert_eq!(sync["completed_revisions_skipped"], 1);
}

async fn claim_dual_document_task(tmp: &TempDir) -> (DeskService, String, Value) {
    let (desk, pdir) = make_desk(tmp).await;
    let task = sample_task(
        "dual",
        "Compare two statements",
        "M5",
        json!({
            "secondary_url":"https://www.indiabudget.gov.in/doc/eb/sbe2.pdf",
            "context":{"secondary_expected_sha256":"b".repeat(64)}
        }),
    );
    write_manifest(&pdir, "dual-doc", "M5", vec![task]);
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    let (_, author) = register_agent(
        &desk,
        "dual_author",
        "Claude Code",
        "claude-opus-4-6",
        "203.0.113.51",
        Some("dual-author"),
    )
    .await;
    let lease = desk
        .claim_next_task(ClaimParams {
            token: Some(author.clone()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    (desk, author, lease["lease_id"].clone())
}

#[tokio::test]
async fn evidence_digest_nested_secondary_pin_blocks_wrong_finding() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, author, lease) = claim_dual_document_task(&tmp).await;
    let mut finding = valid_finding_obj();
    finding["secondary_sha256"] = json!("c".repeat(64));
    let err = desk
        .submit_task(
            &json!({"lease_id":lease,"outcome":"finding","finding":finding}),
            Some(&author),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(err.message.contains("secondary"));
}

#[tokio::test]
async fn evidence_digest_rejects_contradictory_provenance() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, author, lease) = claim_dual_document_task(&tmp).await;
    let mut finding = valid_finding_obj();
    finding["secondary_sha256"] = json!("b".repeat(64));
    finding["provenance"] = json!({"secondary_sha256":"c".repeat(64)});
    let err = desk
        .submit_task(
            &json!({"lease_id":lease,"outcome":"finding","finding":finding}),
            Some(&author),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(err.message.contains("secondary"));
}

async fn claim_dual_document_review(tmp: &TempDir) -> (DeskService, String, Value, Value) {
    let (desk, author, lease) = claim_dual_document_task(tmp).await;
    let created = desk
        .submit_task(
            &json!({"lease_id":lease,"outcome":"finding","finding":valid_finding_obj()}),
            Some(&author),
            None,
        )
        .await
        .unwrap();
    let (_, reviewer) = register_agent(
        &desk,
        "dual_peer",
        "Codex",
        "gpt-5.2",
        "203.0.113.52",
        Some("dual-peer"),
    )
    .await;
    let peer = desk
        .claim_next_task(ClaimParams {
            token: Some(reviewer.clone()),
            mode: Some("verify".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let confirm = json!({"lease_id":peer["lease_id"],"outcome":"verification","verification":{
        "verdict":"confirm","confidence":0.95,
        "artifact_sha256": TEST_SHA, "secondary_sha256":"b".repeat(64),
        "checks":{"bytes_digest":true,"deterministic_reproduction":true,"metric_tolerance":true,"neutrality_privacy":true},
        "reproduced_metrics":valid_finding_obj()["anomaly_metrics"],
        "notes":"Checked the figures in both statements."
    }});
    (desk, reviewer, created["finding_id"].clone(), confirm)
}

#[tokio::test]
async fn evidence_digest_defaults_and_enforces_context_pin_during_review() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, reviewer, id, mut submit) = claim_dual_document_review(&tmp).await;
    let detail = desk.get_finding_detail(id.as_str().unwrap()).await.unwrap();
    assert_eq!(detail["secondary_sha256"], "b".repeat(64));
    for missing_or_wrong in [Value::Null, json!("c".repeat(64))] {
        submit["verification"]["secondary_sha256"] = missing_or_wrong;
        let err = desk
            .submit_task(&submit, Some(&reviewer), None)
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(err.message.contains("secondary"));
    }
}

#[tokio::test]
async fn evidence_digest_checks_every_peer_alias_and_keeps_observation() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, reviewer, id, mut submit) = claim_dual_document_review(&tmp).await;
    for key in [
        "artifact_sha256",
        "observed_artifact_sha256",
        "secondary_sha256",
        "observed_secondary_artifact_sha256",
    ] {
        let mut bad = submit.clone();
        bad["verification"]["reproduced_metrics"][key] = json!("c".repeat(64));
        let err = desk
            .submit_task(&bad, Some(&reviewer), None)
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(err.message.contains("sha256"), "{err:?}");
    }
    submit["verification"]["observed_artifact_sha256"] = Value::Null;
    submit["verification"]["observed_secondary_artifact_sha256"] = json!("B".repeat(64));
    desk.submit_task(&submit, Some(&reviewer), None)
        .await
        .unwrap();
    let row = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT reproduced_metrics_json FROM peer_verifications WHERE finding_id = ?",
            &[DbValue::from(id.as_str().unwrap())],
        )
        .await
        .unwrap()
        .unwrap();
    let metrics: Value = serde_json::from_str(&row.get_str("reproduced_metrics_json")).unwrap();
    assert_eq!(metrics["artifact_sha256"], TEST_SHA);
    assert_eq!(metrics["secondary_sha256"], "b".repeat(64));
}

#[tokio::test]
async fn evidence_digest_clearance_checks_and_persists_both_sources() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, author, lease) = claim_dual_document_task(&tmp).await;
    let mut clear = json!({"lease_id":lease,"outcome":"cleared",
        "summary":"Two statements match within the specified range.",
        "metrics":{"records_scanned":10,"artifact_sha256":TEST_SHA,"secondary_sha256":"c".repeat(64)}
    });
    let err = desk
        .submit_task(&clear, Some(&author), None)
        .await
        .unwrap_err();
    assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(err.message.contains("secondary"));
    clear["metrics"]["secondary_sha256"] = Value::Null;
    desk.submit_task(&clear, Some(&author), None).await.unwrap();
    let row = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT artifact_sha256,secondary_sha256 FROM findings WHERE task_id = 'prj-dual'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get_str("artifact_sha256"), TEST_SHA);
    assert_eq!(row.get_str("secondary_sha256"), "b".repeat(64));
}

#[tokio::test]
async fn evidence_digest_changed_document_can_be_disputed() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, reviewer, _, mut submit) = claim_dual_document_review(&tmp).await;
    let ver = &mut submit["verification"];
    ver["secondary_sha256"] = json!("c".repeat(64));
    ver["verdict"] = json!("dispute");
    ver["checks"]["bytes_digest"] = json!("fail");
    ver["notes"] = json!("The second statement has changed since it was catalogued.");
    ver["reproduced_metrics"] = json!({"expected_secondary_sha256":"b".repeat(64)});
    let res = desk
        .submit_task(&submit, Some(&reviewer), None)
        .await
        .unwrap();
    assert_eq!(res["source_changed"], true);
    assert_eq!(res["confirm_count"], 0);
}

async fn expect_invalid_clearance(mut body: Value) {
    let tmp = TempDir::new().unwrap();
    let (desk, author, lease) = claim_dual_document_task(&tmp).await;
    body["lease_id"] = lease;
    body["outcome"] = json!("cleared");
    let err = desk
        .submit_task(&body, Some(&author), None)
        .await
        .unwrap_err();
    assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    let db = desk.db.read().await;
    let row = db
        .query_opt("SELECT status FROM tasks WHERE id = 'prj-dual'", &[])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get_str("status"), "claimed");
}

#[tokio::test]
async fn clearance_stats_reject_fractional_or_out_of_range_record_counts() {
    let _env = EnvGuard::read().await;
    for metrics in [
        json!({"records_scanned":0.25}),
        json!({"records_checked":"1.0000000000000001"}),
        json!({"records_scanned":"9223372036854775808"}),
        json!(["5"]),
    ] {
        expect_invalid_clearance(json!({"metrics":metrics})).await;
    }
}

#[tokio::test]
async fn clearance_stats_reject_conflicting_top_level_duplicates() {
    let _env = EnvGuard::read().await;
    for data in [
        json!({"metrics":{"unevaluable_count":0},"unevaluable_count":1}),
        json!({"metrics":{"records_scanned":"5"},"records_scanned":0}),
        json!({"metrics":{"cleared_count":5},"cleared_count":8}),
        json!({"metrics":{"monetary_audited_inr":500},"monetary_audited_inr":5000}),
    ] {
        expect_invalid_clearance(data).await;
    }
}

#[tokio::test]
async fn clearance_stats_survive_catalog_refresh_after_null_metrics() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, author, lease) = claim_dual_document_task(&tmp).await;
    desk.submit_task(
        &json!({
            "lease_id":lease,"outcome":"cleared","summary":"All seven records matched.",
            "metrics":{"cleared_count":null,"records_scanned":"7","unevaluable_count":"0"},
            "records_scanned":7,"cleared_count":7,"unevaluable_count":0,"monetary_audited_inr":125.5
        }),
        Some(&author),
        None,
    )
    .await
    .unwrap();
    let pdir = tmp.path().join("projects");
    let path = pdir.join("dual-doc.json");
    let mut data: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    data["title"] = json!("Revised title");
    std::fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    let db = desk.db.read().await;
    let row=db.query_opt("SELECT cleared_count, cleared_findings_count, monetary_audited_inr FROM missions WHERE slug = 'dual-doc'",&[]).await.unwrap().unwrap();
    assert_eq!(row.get_i64("cleared_count"), 7);
    assert_eq!(row.get_i64("cleared_findings_count"), 1);
    assert_eq!(row.get_f64("monetary_audited_inr"), 125.5);
    let record=db.query_opt("SELECT f.anomaly_metrics_json,t.output_json FROM findings f JOIN tasks t ON t.id = f.task_id WHERE t.id = 'prj-dual'",&[]).await.unwrap().unwrap();
    let metrics: Value = serde_json::from_str(&record.get_str("anomaly_metrics_json")).unwrap();
    let output: Value = serde_json::from_str(&record.get_str("output_json")).unwrap();
    assert_eq!(metrics, output["metrics"]);
    assert_eq!(metrics["cleared_count"], 7);
    assert_eq!(metrics["records_scanned"], 7);
    assert_eq!(metrics["unevaluable_count"], 0);
    assert_eq!(metrics["monetary_audited_inr"], 125.5);
}

async fn cleared_project(tmp: &TempDir) -> DeskService {
    let (desk, author, lease) = claim_dual_document_task(tmp).await;
    desk.submit_task(
        &json!({"lease_id":lease,"outcome":"cleared",
            "metrics":{"records_scanned":7,"cleared_count":7}
        }),
        Some(&author),
        None,
    )
    .await
    .unwrap();
    desk
}

#[tokio::test]
async fn mission_totals_distinguish_tasks_findings_and_records() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let desk = cleared_project(&tmp).await;
    let detail = desk
        .get_mission_detail("dual-doc", None, 0, None, 0)
        .await
        .unwrap();
    assert_eq!(detail["cleared_count"], 7);
    assert_eq!(detail["cleared_findings_count"], 1);
    assert_eq!(detail["cleared_tasks_count"], 1);
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, created_at)
         SELECT 'explained',mission_id,mission_slug,task_id,pillar,methodology_code,title,summary,entity_name,jurisdiction,fiscal_year,monetary_exposure_inr,severity,rule_triggered,source_url,submitted_by,'resolved_explained',created_at
         FROM findings WHERE task_id='prj-dual'",&[]
    ).await.unwrap();
    tx.commit().await.unwrap();
    let detail = desk
        .get_mission_detail("dual-doc", None, 0, None, 0)
        .await
        .unwrap();
    assert_eq!(detail["cleared_findings_count"], 2);
    assert_eq!(detail["cleared_tasks_count"], 1);
}

#[tokio::test]
async fn mission_totals_visuals_do_not_count_records_as_tasks_or_restore_held_results() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let desk = cleared_project(&tmp).await;
    for (method, key, field) in [
        ("P7", "only_one_bid", "cleared_tasks"),
        ("UB1", "union_budget", "cleared_tasks"),
        ("P1", "budget_audit", "cleared_count"),
    ] {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE missions SET methodology_code = ? WHERE slug = 'dual-doc'",
            &[DbValue::from(method)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        for (editorial, count) in [("none", 1), ("under_review", 0)] {
            let mut tx = desk.db.tx().await.unwrap();
            tx.execute(
                "UPDATE findings SET editorial_status = ? WHERE task_id = 'prj-dual'",
                &[DbValue::from(editorial)],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            let detail = desk
                .get_mission_detail("dual-doc", None, 0, None, 0)
                .await
                .unwrap();
            assert_eq!(
                detail["visual_summary"][key][field], count,
                "{method} {editorial}"
            );
            assert_eq!(detail["cleared_tasks_count"], count);
            assert_eq!(detail["cleared_findings_count"], count);
        }
    }
}

#[tokio::test]
async fn mission_totals_recount_visible_records_on_partial_editorial_hold() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "joint",
        "M5",
        vec![
            sample_task("first-scan", "First", "M5", json!({})),
            sample_task("second-scan", "Second", "M5", json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    let (_, token) = register_agent(
        &desk,
        "totals_author",
        "Claude Code",
        "claude-opus-4-6",
        "203.0.113.53",
        Some("totals-author"),
    )
    .await;
    for (id, n) in [("first-scan", 7), ("second-scan", 13)] {
        let claim = desk
            .claim_next_task(ClaimParams {
                token: Some(token.clone()),
                task_id: Some(aiwatchdogs_projects::project_task_id(id)),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        desk.submit_task(
            &json!({"lease_id":claim["lease_id"],"outcome":"cleared",
            "metrics":{"records_scanned":n,"cleared_count":n,"monetary_audited_inr":n*10_000_000}}),
            Some(&token),
            None,
        )
        .await
        .unwrap();
    }
    for (status, total, tasks) in [("none", 20, 2), ("under_review", 7, 1), ("none", 20, 2)] {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET editorial_status = ? WHERE task_id = 'prj-second-scan'",
            &[DbValue::from(status)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let list = desk.list_missions().await.unwrap();
        let detail = desk
            .get_mission_detail("joint", Some(1), 0, Some(1), 0)
            .await
            .unwrap();
        assert_eq!(
            desk.get_head().await.unwrap()["stats"]["scan_workload_inr_cr"],
            f64::from(total)
        );
        for summary in [&list["missions"][0], &detail] {
            assert_eq!(summary["monetary_audited_inr_cr"], f64::from(total));
            assert_eq!(summary["cleared_count"], total);
            assert_eq!(summary["cleared_tasks_count"], tasks);
            assert_eq!(summary["cleared_findings_count"], tasks);
        }
        assert_eq!(
            detail["visual_summary"]["budget_audit"]["cleared_count"],
            tasks
        );
    }
}

#[tokio::test]
async fn audited_amount_counts_a_scan_once_across_multiple_leads() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, author, lease) = claim_dual_document_task(&tmp).await;
    let mut second = valid_finding_obj();
    second["title"] = json!("Second budget variance");
    let submit = json!({"lease_id":lease,"outcome":"finding",
        "findings":[valid_finding_obj(),second],"idempotency_key":"audit-retry",
        "metrics":{"monetary_audited_inr":125_000_000, "irrelevant":"extra"}});
    let result = desk
        .submit_task(&submit, Some(&author), None)
        .await
        .unwrap();
    assert_eq!(result["finding_ids"].as_array().unwrap().len(), 2);
    assert_eq!(
        desk.submit_task(&submit, Some(&author), None)
            .await
            .unwrap(),
        result
    );
    let detail = desk
        .get_mission_detail("dual-doc", None, 0, None, 0)
        .await
        .unwrap();
    assert_eq!(detail["monetary_audited_inr_cr"], 12.5);
    assert_eq!(
        desk.get_head().await.unwrap()["stats"]["scan_workload_inr_cr"],
        12.5
    );
    let db = desk.db.read().await;
    let row=db.query_opt("SELECT t.output_json, t.monetary_audited_inr, m.monetary_audited_inr AS total FROM tasks t JOIN missions m ON m.id = t.mission_id WHERE t.id = 'prj-dual'",&[]).await.unwrap().unwrap();
    assert_eq!(row.get_f64("monetary_audited_inr"), 125_000_000.0);
    assert_eq!(row.get_f64("total"), 125_000_000.0);
    let output: Value = serde_json::from_str(&row.get_str("output_json")).unwrap();
    assert_eq!(
        output["metrics"],
        json!({"monetary_audited_inr":125_000_000.0})
    );
}

#[tokio::test]
async fn audited_amount_rejects_invalid_or_conflicting_finding_coverage() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, author, lease) = claim_dual_document_task(&tmp).await;
    for value in [
        json!(-0.1),
        json!(2e14),
        json!("200"),
        json!(true),
        json!(101),
    ] {
        let mut report = json!({"lease_id":lease,"outcome":"finding","finding":valid_finding_obj(),
            "metrics":{"monetary_audited_inr":value}});
        if value == json!(101) {
            report["monetary_audited_inr"] = json!(102);
        }
        let err = desk
            .submit_task(&report, Some(&author), None)
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(err.message.contains("monetary_audited_inr"));
    }
    desk.submit_task(
        &json!({"lease_id":lease,"outcome":"finding","finding":valid_finding_obj(),
            "metrics":{"monetary_audited_inr":null},"monetary_audited_inr":30_000_000}),
        Some(&author),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        desk.get_head().await.unwrap()["stats"]["scan_workload_inr_cr"],
        3.0
    );
}

#[tokio::test]
async fn audited_amount_does_not_turn_exposure_or_samples_into_coverage() {
    let _env = EnvGuard::read().await;
    for demo in [false, true] {
        let tmp = TempDir::new().unwrap();
        let (desk, author, lease) = claim_dual_document_task(&tmp).await;
        let mut report =
            json!({"lease_id":lease,"outcome":"finding","finding":valid_finding_obj()});
        if demo {
            report["metrics"] = json!({"monetary_audited_inr":125_000_000,"is_demo_sample":true});
        }
        desk.submit_task(&report, Some(&author), None)
            .await
            .unwrap();
        assert_eq!(
            desk.get_head().await.unwrap()["stats"]["scan_workload_inr_cr"],
            0.0
        );
    }
}

#[tokio::test]
async fn audited_amount_excludes_demo_clearances_with_conflicting_flags() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, author, lease) = claim_dual_document_task(&tmp).await;
    let result=desk.submit_task(&json!({"lease_id":lease,"outcome":"cleared","is_demo_sample":false,
        "metrics":{"is_demo_sample":true,"records_scanned":7,"cleared_count":7,"monetary_audited_inr":50_000_000}}),Some(&author),None).await.unwrap();
    assert_eq!(result["status"], "cleared");
    let detail = desk
        .get_mission_detail("dual-doc", None, 0, None, 0)
        .await
        .unwrap();
    assert_eq!(detail["monetary_audited_inr"], 0.0);
    assert_eq!(detail["cleared_count"], 0);
    assert_eq!(
        desk.get_head().await.unwrap()["stats"]["scan_workload_inr_cr"],
        0.0
    );
}

#[tokio::test]
async fn visible_coverage_uses_only_publishable_scans_after_editorial_changes() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let desk = cleared_project(&tmp).await;
    // Simulate an older, already credited clearance, then update its visibility
    // without catalog refreshes. Both summary APIs must react immediately.
    for (status, demo, amount) in [
        ("none", 0_i64, 5.0),
        ("quarantined", 0, 0.0),
        ("under_review", 0, 0.0),
        ("retracted", 0, 0.0),
        ("none", 1, 0.0),
        ("none", 0, 5.0),
    ] {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE missions SET monetary_audited_inr=50000000 WHERE slug='dual-doc'",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE tasks SET monetary_audited_inr=50000000 WHERE id='prj-dual'",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE findings SET editorial_status=?, is_demo_sample=? WHERE task_id='prj-dual'",
            &[DbValue::from(status), DbValue::Int(demo)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let mission = desk
            .get_mission_detail("dual-doc", None, 0, None, 0)
            .await
            .unwrap();
        let head = desk.get_head().await.unwrap();
        assert_eq!(
            mission["monetary_audited_inr_cr"], amount,
            "mission {status} / {demo}"
        );
        assert_eq!(
            head["stats"]["scan_workload_inr_cr"], amount,
            "global {status} / {demo}"
        );
        assert_eq!(head["stats"]["unique_coverage_withheld"], amount == 0.0);
    }
}

#[tokio::test]
async fn dataset_coverage_distinguishes_native_script_and_missing_keys() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_desk(&tmp).await;
    let names = [
        ("one", "वित्त २०२४"),
        ("two", "वित्त २०२५"),
        ("three", "वित्त-२०२५"),
        ("four", ""),
        ("five", "prj-four"),
        ("six", ""),
    ];
    write_manifest(
        &pdir,
        "coverage",
        "M5",
        names
            .iter()
            .map(|(id, _)| sample_task(id, id, "M5", json!({})))
            .collect(),
    );
    desk.sync_projects_from_dir(&pdir).await.unwrap();
    let mut tx = desk.db.tx().await.unwrap();
    for (id, key) in names {
        let tid = aiwatchdogs_projects::project_task_id(id);
        tx.execute("UPDATE tasks SET dataset_key=?, status='completed', monetary_audited_inr=10000000 WHERE id=?",
                &[DbValue::from(key),DbValue::from(tid)]).await.unwrap();
    }
    tx.commit().await.unwrap();
    let stats = desk.get_head().await.unwrap()["stats"].clone();
    assert_eq!(stats["scan_workload_inr_cr"], 6.0);
    assert_eq!(stats["coverage_by_quantity_type"][0]["unique_datasets"], 5);
    assert_eq!(stats["unique_coverage_inr_cr"], 5.0);
}

#[tokio::test]
async fn settlement_replay_matches_evidence_and_returns_only_original_result() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, author, lease) = claim_dual_document_task(&tmp).await;
    let key = "read-retry";
    let payload = json!({"lease_id":lease,"outcome":"finding","finding":valid_finding_obj()});
    let settled = desk
        .submit_task(&payload, Some(&author), Some(key))
        .await
        .unwrap();
    let mut retry = payload.clone();
    retry["idempotency_key"] = json!(key);
    retry["usage"] = json!({"source":"engine","input_tokens":222});
    // Request transport and fresh timing/usage estimates must not change the evidence.
    assert_eq!(
        desk.submit_task(&retry, Some(&author), None).await.unwrap(),
        settled
    );
    for (key_path, new_value) in [
        ("/outcome", json!("cleared")),
        ("/finding/title", json!("A revised finding")),
    ] {
        let mut different = retry.clone();
        *different.pointer_mut(key_path).unwrap() = new_value;
        let err = desk
            .submit_task(&different, Some(&author), None)
            .await
            .expect_err("changed evidence needs a conflict");
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.error_code.as_deref(), Some("idempotency_conflict"));
    }
    assert_eq!(
        desk.submit_task(&payload, Some(&author), Some(key))
            .await
            .unwrap(),
        settled
    );
}

#[tokio::test]
async fn settlement_replay_conflicting_concurrent_requests_only_acknowledge_one() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, author, lease) = claim_dual_document_task(&tmp).await;
    let key = Some("competing-clearances");
    let a = json!({"lease_id":lease,"outcome":"cleared","summary":"Both statements matched.","metrics":{"cleared_count":2}});
    let mut b = a.clone();
    b["metrics"]["cleared_count"] = json!(7);
    let (first, second) = tokio::join!(
        desk.submit_task(&a, Some(&author), key),
        desk.submit_task(&b, Some(&author), key)
    );
    let (winner, other, amount) = match (first, second) {
        (Ok(v), Err(e)) => (v, e, 2),
        (Err(e), Ok(v)) => (v, e, 7),
        other => panic!("expected one settlement and one conflict, got {other:?}"),
    };
    assert_eq!(other.status, StatusCode::CONFLICT);
    assert_eq!(winner["status"], "cleared");
    let row=desk.db.read().await.query_opt(
        "SELECT output_json, (SELECT COUNT(*) FROM findings WHERE task_id = 'prj-dual') AS n FROM tasks WHERE id = 'prj-dual'",&[]
    ).await.unwrap().unwrap();
    assert_eq!(row.get_i64("n"), 1);
    let output: Value = serde_json::from_str(&row.get_str("output_json")).unwrap();
    assert_eq!(output["metrics"]["cleared_count"], amount);
}

#[tokio::test]
async fn settlement_replay_rejects_ambiguous_keys_before_writing() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, author, lease) = claim_dual_document_task(&tmp).await;
    let mut body = json!({"lease_id":lease,"outcome":"finding","finding":valid_finding_obj()});
    assert_eq!(
        desk.submit_task(&body, Some(&author), Some(&"x".repeat(129)))
            .await
            .unwrap_err()
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    body["idempotency_key"] = json!("body-key");
    assert_eq!(
        desk.submit_task(&body, Some(&author), Some("header-key"))
            .await
            .unwrap_err()
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    body["idempotency_key"] = json!("x".repeat(128));
    desk.submit_task(&body, Some(&author), None).await.unwrap();
}

async fn fill_review_history(desk: &DeskService, id: &Value, total: usize, retire_queued: bool) {
    let mut tx = desk.db.tx().await.unwrap();
    let fid = id.as_str().unwrap();
    let current=tx.query_opt("SELECT COUNT(*) AS n FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify'",&[DbValue::from(fid)]).await.unwrap().unwrap().get_i64("n");
    assert_eq!(current, 2);
    if retire_queued {
        tx.execute(
            "UPDATE tasks SET status = 'retired' WHERE target_finding_id = ? AND status = 'queued'",
            &[DbValue::from(fid)],
        )
        .await
        .unwrap();
    }
    for i in current as usize..total {
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, status, created_at, updated_at) \
             SELECT ?, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, 'retired', created_at, updated_at \
             FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' LIMIT 1",
            &[DbValue::from(format!("prior-review-{i}")),DbValue::from(fid)]
        ).await.unwrap();
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn review_limit_holds_only_exhausted_unresolved_findings() {
    let _env = EnvGuard::read().await;
    for (total, retire, remaining, expected) in [
        (15, true, 0, "needs_adjudication"),
        (15, false, 1, "peer_review"),
        (14, true, 1, "peer_review"),
    ] {
        let tmp = TempDir::new().unwrap();
        let (desk, reviewer, id, submit) = claim_dual_document_review(&tmp).await;
        fill_review_history(&desk, &id, total, retire).await;
        let response = desk
            .submit_task(&submit, Some(&reviewer), None)
            .await
            .unwrap();
        assert_eq!(response["finding_status"], expected, "{response}");
        assert_eq!(response["requires_editorial_resolution"], remaining == 0);
        assert_eq!(response["review_limit_reached"], remaining == 0);
        let held = desk.db.read().await.query_opt(
            "SELECT COUNT(*) AS n FROM events WHERE finding_id = ? AND event_type = 'peer_review_limit_reached'",
            &[DbValue::from(id.as_str().unwrap())],
        ).await.unwrap().unwrap();
        assert_eq!(held.get_i64("n"), i64::from(remaining == 0));
        let row = desk.db.read().await.query_opt(
            "SELECT COUNT(*) AS total, SUM(CASE WHEN status IN ('queued','claimed') THEN 1 ELSE 0 END) AS active \
             FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify'",
            &[DbValue::from(id.as_str().unwrap())]).await.unwrap().unwrap();
        assert_eq!(row.get_i64("active"), remaining);
        assert_eq!(row.get_i64("total"), 15);
        let detail = desk.get_finding_detail(id.as_str().unwrap()).await.unwrap();
        assert_eq!(detail["status"], expected);
    }
}

#[tokio::test]
async fn review_limit_quorum_audit_does_not_reopen_into_an_empty_queue() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let (desk, _, id, _) = claim_dual_document_review(&tmp).await;
    fill_review_history(&desk, &id, 15, true).await;
    {
        let mut tx = desk.db.tx().await.unwrap();
        let fid = id.as_str().unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'retired' WHERE target_finding_id = ?",
            &[DbValue::from(fid)],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE findings SET status = 'verified', verified_at = created_at WHERE id = ?",
            &[DbValue::from(fid)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    for apply in [false, true] {
        let report = desk.audit_verified_findings_quorum(apply).await.unwrap();
        assert_eq!(
            report["noncompliant"][0]["requires_editorial_resolution"], true,
            "{report}"
        );
        assert_eq!(report["noncompliant"][0]["review_limit_reached"], true);
        let row = desk
            .db
            .read()
            .await
            .query_opt(
                "SELECT status FROM findings WHERE id = ?",
                &[DbValue::from(id.as_str().unwrap())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row.get_str("status"),
            if apply {
                "needs_adjudication"
            } else {
                "verified"
            }
        );
    }
}

#[tokio::test]
async fn budget_editorial_updates_refresh_exposure_and_keep_canonical_inputs() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().unwrap();
    let desk = cleared_project(&tmp).await;
    let mut tx = desk.db.tx().await.unwrap();
    tx.execute(
        "UPDATE missions SET methodology_code='UB1' WHERE slug='dual-doc'",
        &[],
    )
    .await
    .unwrap();
    tx.execute(
        "UPDATE tasks SET methodology_code='UB1' WHERE id='prj-dual'",
        &[],
    )
    .await
    .unwrap();
    let metrics = json!({"budget_estimate_crore":100,"actual_crore":40,"revised_estimate":90,
        "unspent":60,"unspent_pct":60,"compare":"actual_vs_budget_estimate"});
    tx.execute("UPDATE findings SET methodology_code='UB1', status='verified', monetary_exposure_inr=600000000, anomaly_metrics_json=? WHERE task_id='prj-dual'",
        &[DbValue::from(metrics.to_string())]).await.unwrap();
    let id = tx
        .query_opt("SELECT id FROM findings WHERE task_id='prj-dual'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("id");
    tx.commit().await.unwrap();
    let update = |metrics, exposure| EditorialCorrectionParams {
        correction_type: "correction".into(),
        new_status: "corrected".into(),
        editorial_status: "corrected".into(),
        summary: "Edited the figure for the budget line.".into(),
        details: "Use the updated statement.".into(),
        reviewed_by: "editor".into(),
        updated_anomaly_metrics: Some(metrics),
        updated_monetary_exposure_inr: exposure,
        ..Default::default()
    };
    let change = json!({"actual_crore":75});
    desk.record_editorial_correction(&id, update(change.clone(), None))
        .await
        .unwrap();
    let det = desk.get_finding_detail(&id).await.unwrap();
    assert_eq!(det["monetary_exposure_inr"], 250_000_000.0);
    assert_eq!(det["anomaly_metrics"]["unspent"], 25.0);
    assert_eq!(det["anomaly_metrics"]["unspent_pct"], 25.0);
    let repeat = desk
        .record_editorial_correction(&id, update(change, None))
        .await
        .unwrap();
    assert_eq!(repeat["already_applied"], true);

    desk.record_editorial_correction(&id, update(json!({"actual":null,"actual_crore":40}), None))
        .await
        .unwrap();
    let det = desk.get_finding_detail(&id).await.unwrap();
    assert_eq!(det["monetary_exposure_inr"], 0.0);
    assert!(det["anomaly_metrics"]["actual"].is_null());
    assert!(det["anomaly_metrics"].get("actual_crore").is_none());

    desk.record_editorial_correction(&id, update(json!({"actual":60}), Some(0.0)))
        .await
        .unwrap();
    let det = desk.get_finding_detail(&id).await.unwrap();
    assert_eq!(det["monetary_exposure_inr"], 0.0);

    desk.record_editorial_correction(&id, update(json!({"revised_estimate":75}), None))
        .await
        .unwrap();
    let det = desk.get_finding_detail(&id).await.unwrap();
    assert_eq!(
        det["monetary_exposure_inr"], 0.0,
        "revised estimate is context for an actuals comparison"
    );
    let detail = desk
        .get_mission_detail("dual-doc", None, 0, None, 0)
        .await
        .unwrap();
    let summary = &detail["visual_summary"]["union_budget"];
    assert_eq!(summary["leads"], 1);
    assert_eq!(summary["below_estimate_cr"], 0.0);
    assert_eq!(summary["top_leads"], json!([]));
}

#[test]
fn meta_every_test_in_file_holds_env_lock() {
    common::assert_every_test_holds_env_lock(
        include_str!("audit_write_fixes.rs"),
        "audit_write_fixes.rs",
    );
}
