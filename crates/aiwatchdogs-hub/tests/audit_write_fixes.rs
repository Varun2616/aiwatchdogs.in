#![forbid(unsafe_code)]

use aiwatchdogs_core::UsageReport;
use aiwatchdogs_hub::db::{Database, DbValue, LATEST_SCHEMA_VERSION};
use aiwatchdogs_hub::desk::{
    ClaimFilterOptions, ClaimParams, DeskService, EditorialCorrectionParams,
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
use std::sync::{Mutex, MutexGuard};
use tempfile::TempDir;
use tokio_stream::StreamExt;
use tower::ServiceExt;

const TEST_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    saved: Vec<(String, Option<String>)>,
}

impl EnvGuard {
    fn lock() -> Self {
        Self {
            _lock: ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner()),
            saved: Vec::new(),
        }
    }

    fn set(&mut self, key: &str, val: &str) {
        if !self.saved.iter().any(|(k, _)| k == key) {
            self.saved.push((key.to_string(), std::env::var(key).ok()));
        }
        std::env::set_var(key, val);
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..).rev() {
            match prev {
                Some(v) => std::env::set_var(&k, v),
                None => std::env::remove_var(&k),
            }
        }
    }
}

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

    // VB-M24: Whitelisted tasks.output_json strips unvalidated top-level keys
    desk.submit_task(
        &json!({
            "lease_id": lease1,
            "outcome": "finding",
            "finding": valid_finding_obj(),
            "arbitrary_unvalidated_blob": "should_not_be_persisted_9876543210"
        }),
        Some(&tok),
        None,
    )
    .await
    .expect("valid finding submit");
    {
        let read = desk.db.read().await;
        let out_raw = read
            .query_opt(
                "SELECT output_json FROM tasks WHERE id = ?",
                &[DbValue::from(cl1["task"]["id"].as_str().unwrap())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("output_json");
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
    let _ = aid_a;
}

// =========================================================================
// 4. VB-H23 + VB-M34 + VB-M36 + VB-L12 + VB-L27 + VB-I07 + VB-I08
// =========================================================================

#[tokio::test]
async fn vb_h23_vb_m34_vb_m36_vb_l12_vb_l27_treasury_and_schema_v43() {
    let tmp = TempDir::new().expect("tempdir");
    let (desk, _pdir) = make_desk(&tmp).await;

    // Schema v43 + indexes + VB-L12 reopen short-circuit
    assert_eq!(LATEST_SCHEMA_VERSION, 43);
    assert_eq!(desk.db.schema_version().await, 43);
    {
        let read = desk.db.read().await;
        for idx in [
            "idx_ledger_keyset",
            "idx_score_events_ref_id",
            "uq_agents_lower_handle",
        ] {
            let exists = read
                .query_opt(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?",
                    &[DbValue::from(idx)],
                )
                .await
                .unwrap()
                .is_some();
            assert!(exists, "Schema v43 index '{idx}' must exist");
        }
    }
    // Reopen existing v43 DB (VB-L12 short-circuit)
    let db_path = tmp.path().join("hub.db");
    let db2 = Database::open(Some(&db_path), None, false, false)
        .await
        .expect("reopen v43 db");
    assert_eq!(db2.schema_version().await, 43);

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
        let mut guard = EnvGuard::lock();
        guard.set("AIWATCHDOGS_REQUIRE_POSTGRES", "1");
        guard.set("AIWATCHDOGS_REQUIRE_ATTRIBUTION", "0");
        assert!(
            is_attribution_required(),
            "VB-L23: AIWATCHDOGS_REQUIRE_POSTGRES=1 must fail closed even when AIWATCHDOGS_REQUIRE_ATTRIBUTION=0"
        );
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
        let mut guard = EnvGuard::lock();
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
