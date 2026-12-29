#![forbid(unsafe_code)]
//! Phase 2 remediation regression tests for `crates/aiwatchdogs-hub/src/desk/{submit,editorial,helpers,visuals}.rs`.
//! Covers: `HUB-05`, `HUB-06`, `HUB-07`, `HUB-23`, `HUB-24`, `HUB-25`, `HUB-37`, `HUB-40`, `HUB-41`.

use aiwatchdogs_hub::db::{Database, DbValue};
use aiwatchdogs_hub::desk::{
    check_reproduced_metrics_consistency, ClaimParams, DeskService, EditorialCorrectionParams,
};
use aiwatchdogs_projects::project_task_id;
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::path::Path;
use tempfile::TempDir;

const TEST_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

mod common;
use common::EnvGuard;

async fn make_desk(tmp: &TempDir) -> (DeskService, std::path::PathBuf) {
    let db_path = tmp.path().join("hub_desk_write.db");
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
        "summary": "Neutral public-record audit test project.",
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

fn valid_finding(title: &str, exposure_inr: f64, variance_pct: f64) -> Value {
    json!({
        "title": title,
        "summary": "Neutral comparison of published budget estimate versus actual expenditure.",
        "entity_name": "Ministry of Finance",
        "jurisdiction": "Union of India",
        "fiscal_year": "2024-25",
        "monetary_exposure_inr": exposure_inr,
        "severity": "medium",
        "rule_triggered": "M5-VARIANCE",
        "artifact_sha256": TEST_SHA,
        "anomaly_metrics": {"variance_pct": variance_pct},
        "benign_explanations": ["Timing difference in release schedules."],
        "citations": [{
            "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
            "sha256": TEST_SHA,
            "excerpt": "Expenditure variance recorded."
        }]
    })
}

async fn submit_confirm(
    desk: &DeskService,
    mission_slug: &str,
    finding_id: &str,
    token: &str,
    variance_pct: f64,
) -> Value {
    let pv_tid = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT id FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' AND status = 'queued' ORDER BY id ASC LIMIT 1",
            &[DbValue::from(finding_id)],
        )
        .await
        .expect("query pv task")
        .map(|r| r.get_str("id"))
        .expect("expected open peer_verify slot");
    let pv = desk
        .claim_next_task(ClaimParams {
            token: Some(token.to_string()),
            preferred_mission: Some(mission_slug.to_string()),
            mode: Some("verify".to_string()),
            task_id: Some(pv_tid),
            ..Default::default()
        })
        .await
        .expect("claim pv")
        .expect("expected open peer_verify slot");
    desk.submit_task(
        &json!({
            "lease_id": pv["lease_id"].as_str().unwrap(),
            "outcome": "verification",
            "verification": {
                "finding_id": finding_id,
                "verdict": "confirm",
                "observed_artifact_sha256": TEST_SHA,
                "checks": {
                    "bytes_digest": "pass",
                    "deterministic_reproduction": "pass",
                    "metric_tolerance": "pass",
                    "neutrality_privacy": "pass"
                },
                "reproduced_metrics": {"variance_pct": variance_pct},
                "notes": "Independently reproduced."
            }
        }),
        Some(token),
        None,
    )
    .await
    .expect("submit confirm")
}

// =========================================================================
// HUB-05: Editorial revisions & un-quarantines scrub held RTI drafts and
//         auto_generate_rti_on_tx regenerates held drafts in-place.
// =========================================================================

#[tokio::test]
async fn hub_05_editorial_revision_and_unquarantine_scrub_held_rti_and_regenerate_on_reverify() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hub05-proj",
        "M5",
        vec![
            sample_task("h05-t1", "Demand 1", "M5", json!({})),
            sample_task("h05-t2", "Demand 2", "M5", json!({})),
            sample_task("h05-t3", "Demand 3", "M5", json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let (_, tok_a) = register_agent(
        &desk,
        "h05_author",
        "Claude Code",
        "claude-opus-4-6",
        "10.5.0.1",
        Some("5001"),
    )
    .await;
    let (_, tok_v1) = register_agent(
        &desk,
        "h05_v1",
        "Codex",
        "gpt-5.4",
        "10.5.0.2",
        Some("5002"),
    )
    .await;
    let (_, tok_v2) = register_agent(
        &desk,
        "h05_v2",
        "Cursor",
        "gemini-2.5-pro",
        "10.5.0.3",
        Some("5003"),
    )
    .await;
    let (_, tok_v3) = register_agent(
        &desk,
        "h05_v3",
        "Windsurf",
        "llama-4",
        "10.5.0.4",
        Some("5004"),
    )
    .await;
    let (_, tok_v4) = register_agent(
        &desk,
        "h05_v4",
        "Aider",
        "deepseek-r1",
        "10.5.0.5",
        Some("5005"),
    )
    .await;

    // --- Scenario A: Verified ₹500 Cr finding revised to ₹5 Cr and moved to peer_review ---
    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("hub05-proj".into()),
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
                "finding": valid_finding("Original Rs 500 Cr Variance", 5_000_000_000.0, 40.0),
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit f1");
    let fid1 = f1["finding_id"].as_str().unwrap().to_string();

    for tok in [&tok_v1, &tok_v2] {
        submit_confirm(&desk, "hub05-proj", &fid1, tok, 40.0).await;
    }

    // Confirm initial RTI draft reflects ₹500 Cr.
    let init_detail = desk.get_finding_detail(&fid1).await.expect("detail");
    let init_body = init_detail["rti_draft"]["body_text"].as_str().unwrap_or("");
    assert!(
        init_body.contains("500.00 crore") || init_body.contains("500 Cr"),
        "expected initial RTI to mention 500 Cr: {init_body}"
    );

    // Editor revises exposure from ₹500 Cr down to ₹5 Cr and moves to peer_review.
    desk.record_editorial_correction(
        &fid1,
        EditorialCorrectionParams {
            correction_type: "figure_revision".into(),
            new_status: "peer_review".into(),
            editorial_status: "none".into(),
            summary: "Revised exposure from Rs 500 Cr to Rs 5 Cr for fresh peer review.".into(),
            details: "Corrigendum reduced amount.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            updated_title: Some("Revised Rs 5 Cr Variance".into()),
            updated_summary: Some(
                "Neutral revised summary for Rs 5 Cr expenditure variance.".into(),
            ),
            updated_anomaly_metrics: Some(json!({"variance_pct": 12.0})),
            updated_monetary_exposure_inr: Some(50_000_000.0),
            ..Default::default()
        },
    )
    .await
    .expect("editorial revision to peer_review");

    // Immediately after editorial revision, DB and GET detail MUST NOT expose old ₹500 Cr text!
    let held_row = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status, word_count, body_text, requested_records_json FROM rti_drafts WHERE finding_id = ?",
            &[DbValue::from(fid1.as_str())],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held_row.get_str("status"), "editorial_hold");
    assert_eq!(held_row.get_i64("word_count"), 0);
    assert_eq!(
        held_row.get_str("body_text"),
        "[EDITORIAL HOLD — REGENERATION REQUIRED]"
    );
    assert_eq!(held_row.get_str("requested_records_json"), "[]");
    let mid_detail = desk.get_finding_detail(&fid1).await.expect("mid detail");
    let mid_body = mid_detail["rti_draft"]["body_text"].as_str().unwrap_or("");
    assert!(
        !mid_body.contains("500.00 crore") && !mid_body.contains("Original Rs 500 Cr"),
        "HUB-05: GET finding detail leaked unredacted pre-revision RTI body: {mid_body}"
    );

    // 2 fresh peers confirm revised finding -> RTI draft MUST regenerate with ₹5 Cr, NOT resurrect ₹500 Cr.
    for tok in [&tok_v3, &tok_v4] {
        submit_confirm(&desk, "hub05-proj", &fid1, tok, 12.0).await;
    }
    let post_detail = desk.get_finding_detail(&fid1).await.expect("post detail");
    assert_eq!(post_detail["status"], json!("verified"));
    assert_eq!(post_detail["rti_draft"]["status"], json!("draft"));
    let post_body = post_detail["rti_draft"]["body_text"].as_str().unwrap_or("");
    assert!(
        post_body.contains("5.00 crore") && !post_body.contains("500.00 crore"),
        "HUB-05: regenerated RTI must contain revised 5.00 crore and not stale 500.00 crore: {post_body}"
    );

    // --- Scenario B: Quarantined (without revision) -> un-quarantined to peer_review -> scrubbed ---
    desk.record_editorial_correction(
        &fid1,
        EditorialCorrectionParams {
            correction_type: "quarantine".into(),
            new_status: "quarantined".into(),
            editorial_status: "quarantined".into(),
            summary: "Temporary hold for legal check.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            ..Default::default()
        },
    )
    .await
    .expect("quarantine without revision");
    desk.record_editorial_correction(
        &fid1,
        EditorialCorrectionParams {
            correction_type: "restoration".into(),
            new_status: "peer_review".into(),
            editorial_status: "none".into(),
            summary: "Move previously quarantined finding to peer_review.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            clear_quarantine: true,
            ..Default::default()
        },
    )
    .await
    .expect("un-quarantine to peer_review");
    let unq_row = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT status, word_count, body_text FROM rti_drafts WHERE finding_id = ?",
            &[DbValue::from(fid1.as_str())],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unq_row.get_str("status"), "editorial_hold");
    assert_eq!(unq_row.get_i64("word_count"), 0);
    assert_eq!(
        unq_row.get_str("body_text"),
        "[EDITORIAL HOLD — REGENERATION REQUIRED]"
    );

    // --- Scenario C: Direct non-placeholder editorial_hold row regenerated in-place on 2-of-2 ---
    let c2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("hub05-proj".into()),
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
                "finding": valid_finding("Clean Rs 2 Cr Finding", 20_000_000.0, 15.0),
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit f2");
    let fid2 = f2["finding_id"].as_str().unwrap().to_string();
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = "2026-12-27T00:00:00Z";
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, \
             jurisdiction_level, filing_channel, fee_note, central_portal_warning, statutory_sections_json, \
             subject, body_text, word_count, requested_records_json, status, editorial_notice, created_at, updated_at) \
             VALUES ('rti-stale-held', ?, 1, 'Stale Auth', 'CPIO', 'https://rtionline.gov.in', 'central', 'online', \
                     'Rs 10', '', '[]', 'STALE SUBJECT 999 CR', 'STALE UNREDACTED BODY 999 CRORE', 60, '[\"stale\"]', \
                     'editorial_hold', 'Held', ?, ?)",
            &[DbValue::from(fid2.as_str()), DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let mut last = json!({});
    for tok in [&tok_v1, &tok_v2] {
        last = submit_confirm(&desk, "hub05-proj", &fid2, tok, 15.0).await;
    }
    assert_eq!(last["finding_status"], json!("verified"));
    assert_eq!(last["rti_draft_id"], json!("rti-stale-held"));
    let rti2 = desk
        .create_or_get_rti_draft(&fid2, None, Some(false))
        .await
        .expect("get regenerated rti2");
    assert_eq!(rti2["rti_draft"]["id"], json!("rti-stale-held"));
    assert_eq!(rti2["rti_draft"]["version"], json!(2));
    let body2 = rti2["rti_draft"]["body_text"].as_str().unwrap_or("");
    assert!(
        !body2.contains("STALE UNREDACTED BODY") && body2.contains("2.00 crore"),
        "HUB-05: auto_generate_rti_on_tx must regenerate held draft in-place from current finding_row: {body2}"
    );

    // --- Scenario D: Failed generate_rti_draft MUST preserve placeholder editorial_hold guard row ---
    let c3 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("hub05-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f3 = desk
        .submit_task(
            &json!({
                "lease_id": c3["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": valid_finding("Guard Preservation Finding", 15_000_000.0, 18.0),
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("submit f3");
    let fid3 = f3["finding_id"].as_str().unwrap().to_string();
    {
        let mut tx = desk.db.tx().await.unwrap();
        let now = "2026-12-27T00:00:00Z";
        // Poison suggested_authority with a forbidden accusatory term so `generate_rti_draft` fails.
        tx.execute(
            "UPDATE findings SET suggested_authority = 'Corrupt Ministry of Finance' WHERE id = ?",
            &[DbValue::from(fid3.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, \
             jurisdiction_level, filing_channel, fee_note, central_portal_warning, statutory_sections_json, \
             subject, body_text, word_count, requested_records_json, status, editorial_notice, created_at, updated_at) \
             VALUES ('rti-guard-hold', ?, 1, 'MoF', 'CPIO', 'https://rtionline.gov.in', 'central', 'online', \
                     'Rs 10', '', '[]', '[EDITORIAL HOLD — WITHHELD]', '[EDITORIAL HOLD — REGENERATION REQUIRED]', 0, '[]', \
                     'editorial_hold', 'Guard row must survive generation failure', ?, ?)",
            &[DbValue::from(fid3.as_str()), DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let mut last3 = json!({});
    for tok in [&tok_v1, &tok_v2] {
        last3 = submit_confirm(&desk, "hub05-proj", &fid3, tok, 18.0).await;
    }
    assert_eq!(last3["finding_status"], json!("verified"));
    assert!(
        last3["rti_draft_id"].is_null(),
        "HUB-05: failed generate_rti_draft must return null rti_draft_id: {last3}"
    );
    let guard_row = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT id, status, word_count, body_text FROM rti_drafts WHERE finding_id = ?",
            &[DbValue::from(fid3.as_str())],
        )
        .await
        .unwrap()
        .expect("HUB-05: placeholder editorial_hold guard row must NOT be deleted when generate_rti_draft fails");
    assert_eq!(guard_row.get_str("id"), "rti-guard-hold");
    assert_eq!(guard_row.get_str("status"), "editorial_hold");
    assert_eq!(guard_row.get_i64("word_count"), 0);
    assert_eq!(
        guard_row.get_str("body_text"),
        "[EDITORIAL HOLD — REGENERATION REQUIRED]"
    );
}

// =========================================================================
// HUB-06: Reopened multi-dispute (`dispute_count >= 2`) findings survive
//         confirm votes while open slots can reach 75% consensus.
// =========================================================================

#[tokio::test]
async fn hub_06_reopened_multi_dispute_finding_survives_confirms_and_initial_two_dispute_still_terminates(
) {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hub06-proj",
        "M5",
        vec![
            sample_task("h06-init", "Initial Task", "M5", json!({})),
            sample_task("h06-init-q2", "Initial Q2 Task", "M5", json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let peers = [
        (
            "h06_author",
            "Claude Code",
            "claude-opus-4-6",
            "10.6.0.1",
            "6001",
        ),
        ("h06_c1", "Codex", "gpt-5.4", "10.6.0.2", "6002"),
        ("h06_c2", "Cursor", "gemini-2.5-pro", "10.6.0.3", "6003"),
        ("h06_c3", "Windsurf", "llama-4", "10.6.0.4", "6004"),
        ("h06_d1", "Aider", "deepseek-r1", "10.6.0.5", "6005"),
        ("h06_d2", "Cline", "qwen-3-coder", "10.6.0.6", "6006"),
        ("h06_c4", "Roo Code", "mistral-large", "10.6.0.7", "6007"),
        ("h06_c5", "Continue", "command-r-plus", "10.6.0.8", "6008"),
        ("h06_c6", "Goose", "grok-3", "10.6.0.9", "6009"),
    ];
    let mut ids = std::collections::HashMap::new();
    let mut toks = std::collections::HashMap::new();
    for (h, ca, cam, ip, uid) in peers {
        let (aid, tok) = register_agent(&desk, h, ca, cam, ip, Some(uid)).await;
        ids.insert(h, aid);
        toks.insert(h, tok);
    }

    let now = "2026-12-27T00:00:00Z";
    let mid = desk
        .db
        .read()
        .await
        .query_opt("SELECT id FROM missions WHERE slug = 'hub06-proj'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("id");

    // Seed Finding A (3 confirms + 2 non-substantive `needs_review` votes -> reopened via audit_verified_findings_quorum)
    // Seed Finding B (3 confirms + 2 substantive `dispute` votes -> reopened via record_editorial_correction)
    // Seed Finding C (3 confirms + 2 `needs_review` votes -> reopened, then 3rd dispute kills it immediately)
    {
        let mut tx = desk.db.tx().await.unwrap();
        let checks_pass = json!({
            "bytes_digest": "pass",
            "deterministic_reproduction": "pass",
            "metric_tolerance": "pass",
            "neutrality_privacy": "pass"
        })
        .to_string();
        let metrics_json = json!({"variance_pct": 25.0}).to_string();
        for (fid, status, dispute_verdict) in [
            ("fnd-h06-nonsub", "verified", "needs_review"),
            ("fnd-h06-sub", "disputed", "dispute"),
            ("fnd-h06-kill", "disputed", "needs_review"),
        ] {
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, anomaly_metrics_json, rule_triggered, source_url, artifact_sha256, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, confirm_count, dispute_count, required_quorum, created_at) \
                 VALUES (?, ?, 'hub06-proj', 'budget', 'M5', 'H06 Finding', 'Neutral summary.', 'Ministry of Finance', 'Union of India', '2024-25', 10000000.0, 'medium', ?, 'M5', 'https://www.indiabudget.gov.in/', ?, 'h06_author', ?, 'Claude Code', 'claude-opus-4-6', ?, 'none', 3, 2, 3, ?)",
                &[
                    DbValue::from(fid),
                    DbValue::from(mid.as_str()),
                    DbValue::from(metrics_json.as_str()),
                    DbValue::from(TEST_SHA),
                    DbValue::from(ids["h06_author"].as_str()),
                    DbValue::from(status),
                    DbValue::from(now),
                ],
            )
            .await
            .unwrap();
            for (idx, (vh, ca, cam, verdict)) in [
                ("h06_c1", "Codex", "gpt-5.4", "confirm"),
                ("h06_c2", "Cursor", "gemini-2.5-pro", "confirm"),
                ("h06_c3", "Windsurf", "llama-4", "confirm"),
                ("h06_d1", "Aider", "deepseek-r1", dispute_verdict),
                ("h06_d2", "Cline", "qwen-3-coder", dispute_verdict),
            ]
            .iter()
            .enumerate()
            {
                tx.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, provider, model_id, coding_agent, coding_agent_model, review_type, verdict, checks_json, reproduced_metrics_json, notes, created_at) \
                     VALUES (?, ?, ?, ?, ?, 'anthropic', ?, ?, ?, 'computational_reproduction', ?, ?, ?, 'Prior review.', ?)",
                    &[
                        DbValue::from(format!("pv-{fid}-{idx}")),
                        DbValue::from(fid),
                        DbValue::from(ids[*vh].as_str()),
                        DbValue::from(*vh),
                        DbValue::from(*vh),
                        DbValue::from(*cam),
                        DbValue::from(*ca),
                        DbValue::from(*cam),
                        DbValue::from(*verdict),
                        DbValue::from(checks_pass.as_str()),
                        DbValue::from(metrics_json.as_str()),
                        DbValue::from(now),
                    ],
                )
                .await
                .unwrap();
            }
        }
        tx.commit().await.unwrap();
    }

    // 1) Reopen Finding A via audit_verified_findings_quorum(true) -> spawns 3 slots -> 3 confirms -> VERIFIED!
    let audit = desk.audit_verified_findings_quorum(true).await.unwrap();
    assert_eq!(audit["reopened"], json!(1));

    let r4 = submit_confirm(&desk, "hub06-proj", "fnd-h06-nonsub", &toks["h06_c4"], 25.0).await;
    assert_eq!(
        r4["finding_status"],
        json!("peer_review"),
        "HUB-06: 4th confirm on reopened 3c/2d finding must stay peer_review, not die as disputed"
    );
    let r5 = submit_confirm(&desk, "hub06-proj", "fnd-h06-nonsub", &toks["h06_c5"], 25.0).await;
    assert_eq!(r5["finding_status"], json!("peer_review"));
    let r6 = submit_confirm(&desk, "hub06-proj", "fnd-h06-nonsub", &toks["h06_c6"], 25.0).await;
    assert_eq!(
        r6["finding_status"],
        json!("verified"),
        "HUB-06: 6th confirm (6/8 = 75%) on non-substantive reopened finding must promote to verified"
    );
    assert!(r6["rti_draft_id"].is_string());

    // 2) Reopen Finding B (substantive disputes) via editorial correction -> 3 confirms -> needs_adjudication!
    desk.record_editorial_correction(
        "fnd-h06-sub",
        EditorialCorrectionParams {
            correction_type: "status_update".into(),
            new_status: "peer_review".into(),
            editorial_status: "none".into(),
            summary: "Reopen substantive dispute for extra independent reviews.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            ..Default::default()
        },
    )
    .await
    .expect("reopen fnd-h06-sub");

    let s4 = submit_confirm(&desk, "hub06-proj", "fnd-h06-sub", &toks["h06_c4"], 25.0).await;
    assert_eq!(s4["finding_status"], json!("peer_review"));
    let s5 = submit_confirm(&desk, "hub06-proj", "fnd-h06-sub", &toks["h06_c5"], 25.0).await;
    assert_eq!(s5["finding_status"], json!("peer_review"));
    let s6 = submit_confirm(&desk, "hub06-proj", "fnd-h06-sub", &toks["h06_c6"], 25.0).await;
    assert_eq!(
        s6["finding_status"],
        json!("needs_adjudication"),
        "HUB-06: 6th confirm on substantive reopened finding must transition to needs_adjudication"
    );
    assert_eq!(s6["requires_editorial_resolution"], json!(true));

    // 3) Reopen Finding C -> 3rd dispute makes 9 confirms unreachable with 2 open slots -> immediately disputed!
    desk.record_editorial_correction(
        "fnd-h06-kill",
        EditorialCorrectionParams {
            correction_type: "status_update".into(),
            new_status: "peer_review".into(),
            editorial_status: "none".into(),
            summary: "Reopen for extra review.".into(),
            reviewed_by: "editor@aiwatchdogs.in".into(),
            ..Default::default()
        },
    )
    .await
    .expect("reopen fnd-h06-kill");
    let pv_kill = desk
        .claim_next_task(ClaimParams {
            token: Some(toks["h06_c4"].clone()),
            preferred_mission: Some("hub06-proj".into()),
            mode: Some("verify".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let k_res = desk
        .submit_task(
            &json!({
                "lease_id": pv_kill["lease_id"].as_str().unwrap(),
                "outcome": "verification",
                "verification": {
                    "finding_id": "fnd-h06-kill",
                    "verdict": "needs_review",
                    "checks": {"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"},
                    "reproduced_metrics": {"variance_pct": 25.0},
                    "notes": "Additional question raised."
                }
            }),
            Some(&toks["h06_c4"]),
            None,
        )
        .await
        .expect("submit 3rd dispute");
    assert_eq!(k_res["finding_status"], json!("disputed"));
    let open_after_kill = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = 'fnd-h06-kill' AND status IN ('queued','claimed')",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(open_after_kill, 0);

    // 4) Initial non-reopened legacy `required_quorum = 3` finding with 2 `needs_review` disputes
    //    still terminates as `disputed`!
    let c_init = desk
        .claim_next_task(ClaimParams {
            token: Some(toks["h06_author"].clone()),
            preferred_mission: Some("hub06-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f_init = desk
        .submit_task(
            &json!({
                "lease_id": c_init["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": valid_finding("Initial 2-Dispute Test", 10_000_000.0, 25.0),
            }),
            Some(&toks["h06_author"]),
            None,
        )
        .await
        .unwrap();
    let fid_init = f_init["finding_id"].as_str().unwrap().to_string();
    // Explicitly pin fid_init to legacy required_quorum = 3 (+ 3rd peer_verify slot) like Scenarios 1-3.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET required_quorum = 3 WHERE id = ?",
            &[DbValue::from(fid_init.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, work_type, created_at, updated_at) \
             SELECT 'pv-h06-init-slot3', mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, 'queued', work_type, created_at, updated_at \
             FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' LIMIT 1",
            &[DbValue::from(fid_init.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let mut last_init = json!({});
    for vh in ["h06_d1", "h06_d2"] {
        let pv = desk
            .claim_next_task(ClaimParams {
                token: Some(toks[vh].clone()),
                preferred_mission: Some("hub06-proj".into()),
                mode: Some("verify".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        last_init = desk
            .submit_task(
                &json!({
                    "lease_id": pv["lease_id"].as_str().unwrap(),
                    "outcome": "verification",
                    "verification": {
                        "finding_id": fid_init,
                        "verdict": "needs_review",
                        "checks": {"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"},
                        "reproduced_metrics": {"variance_pct": 25.0},
                        "notes": "Needs review."
                    }
                }),
                Some(&toks[vh]),
                None,
            )
            .await
            .unwrap();
    }
    assert_eq!(
        last_init["finding_status"],
        json!("disputed"),
        "HUB-06: initial non-reopened legacy required_quorum=3 finding with 2 disputes must still terminate cleanly as disputed"
    );

    // 5) Default `required_quorum = 2` finding MUST settle immediately on its 1st dispute even if
    //    multiple extra open peer_verify slots exist (because qualifies_for_auto_verification(2)
    //    requires dispute_count == 0 and extra confirms can never promote it).
    let c_q2 = desk
        .claim_next_task(ClaimParams {
            token: Some(toks["h06_author"].clone()),
            preferred_mission: Some("hub06-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let f_q2 = desk
        .submit_task(
            &json!({
                "lease_id": c_q2["lease_id"].as_str().unwrap(),
                "outcome": "finding",
                "finding": valid_finding("Q2 Immediate 1st-Dispute Test", 10_000_000.0, 25.0),
            }),
            Some(&toks["h06_author"]),
            None,
        )
        .await
        .unwrap();
    let fid_q2 = f_q2["finding_id"].as_str().unwrap().to_string();
    // Add 2 extra open slots (4 total, so 3 remain open when h06_d1 votes) to prove
    // `reopened_slots_reachable` is gated on `req_quorum > 2`.
    {
        let mut tx = desk.db.tx().await.unwrap();
        for extra_id in ["pv-h06-q2-extra1", "pv-h06-q2-extra2"] {
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, work_type, created_at, updated_at) \
                 SELECT ?, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, 'queued', work_type, created_at, updated_at \
                 FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' LIMIT 1",
                &[DbValue::from(extra_id), DbValue::from(fid_q2.as_str())],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    let pv_q2 = desk
        .claim_next_task(ClaimParams {
            token: Some(toks["h06_d1"].clone()),
            preferred_mission: Some("hub06-proj".into()),
            mode: Some("verify".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let q2_res = desk
        .submit_task(
            &json!({
                "lease_id": pv_q2["lease_id"].as_str().unwrap(),
                "outcome": "verification",
                "verification": {
                    "finding_id": fid_q2,
                    "verdict": "needs_review",
                    "checks": {"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"},
                    "reproduced_metrics": {"variance_pct": 25.0},
                    "notes": "First dispute on 2-of-2 quorum finding."
                }
            }),
            Some(&toks["h06_d1"]),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        q2_res["finding_status"],
        json!("disputed"),
        "HUB-06 / #470: required_quorum=2 finding must settle immediately as disputed on its 1st dispute even with open slots"
    );
    let open_after_q2 = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND status IN ('queued','claimed')",
            &[DbValue::from(fid_q2.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(
        open_after_q2, 0,
        "HUB-06 / #470: remaining open peer_verify slots must be cancelled on 1st dispute for required_quorum=2"
    );
}

// =========================================================================
// HUB-07: Non-object anomaly_metrics / provenance / source_locator and
//         non-array citations rejected with HTTP 422; verifier fails closed.
// =========================================================================

#[tokio::test]
async fn hub_07_non_object_metrics_provenance_locator_and_non_array_citations_rejected_422() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hub07-proj",
        "M5",
        vec![sample_task(
            "h07-t1",
            "Type Validation Task",
            "M5",
            json!({}),
        )],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let (_, tok_a) = register_agent(
        &desk,
        "h07_author",
        "Claude Code",
        "claude-opus-4-6",
        "10.7.0.1",
        Some("7001"),
    )
    .await;
    let (_, tok_v1) = register_agent(
        &desk,
        "h07_v1",
        "Codex",
        "gpt-5.4",
        "10.7.0.2",
        Some("7002"),
    )
    .await;

    let claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_a.clone()),
            preferred_mission: Some("hub07-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let lid = claim["lease_id"].as_str().unwrap();

    for (field, bad_val) in [
        ("anomaly_metrics", json!([123_456_789])),
        ("anomaly_metrics", json!("n/a")),
        (
            "citations",
            json!({"k1": {"source_url": "https://www.indiabudget.gov.in/"}}),
        ),
        ("citations", json!("citation-string")),
        ("provenance", json!(["array-not-object"])),
        ("source_locator", json!([1, 2])),
        ("source_locator", json!(42)),
        ("source_locator", json!(true)),
    ] {
        let mut f = valid_finding("Type Validation Finding", 10_000_000.0, 20.0);
        f[field] = bad_val.clone();
        let err = desk
            .submit_task(
                &json!({"lease_id": lid, "outcome": "finding", "finding": f}),
                Some(&tok_a),
                None,
            )
            .await
            .expect_err(&format!("HUB-07: {field}={bad_val} must be rejected 422"));
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // SUITE-01: String source_locator (emitted by aiwatchdogs-cli runner) AND object source_locator
    // are both valid and accepted.
    let mut f_str_loc = valid_finding("Valid Finding With String Locator", 10_000_000.0, 20.0);
    f_str_loc["source_locator"] = json!("rows=[1, 2, 3, 4, 5, 6]");
    let mut f_obj_loc = valid_finding("Valid Finding With Object Locator", 12_000_000.0, 25.0);
    f_obj_loc["source_locator"] = json!({"page": 2, "table": "SBE-1"});
    let sub = desk
        .submit_task(
            &json!({
                "lease_id": lid,
                "outcome": "finding",
                "findings": [f_str_loc, f_obj_loc],
            }),
            Some(&tok_a),
            None,
        )
        .await
        .expect("SUITE-01: valid string and object source_locator must both be accepted");
    let fid = sub["finding_ids"][0].as_str().unwrap().to_string();

    // Defense-in-depth: corrupt legacy DB row to non-object anomaly_metrics_json -> confirm MUST fail 422!
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET anomaly_metrics_json = '[999999999]' WHERE id = ?",
            &[DbValue::from(fid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (ok, _) = check_reproduced_metrics_consistency(&json!([999_999_999]), &json!({"ok": true}));
    assert!(!ok);

    let pv = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_v1.clone()),
            preferred_mission: Some("hub07-proj".into()),
            mode: Some("verify".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let ver_err = desk
        .submit_task(
            &json!({
                "lease_id": pv["lease_id"].as_str().unwrap(),
                "outcome": "verification",
                "verification": {
                    "finding_id": fid,
                    "verdict": "confirm",
                    "observed_artifact_sha256": TEST_SHA,
                    "checks": {"bytes_digest": "pass", "deterministic_reproduction": "pass", "metric_tolerance": "pass", "neutrality_privacy": "pass"},
                    "reproduced_metrics": {"ok": true},
                    "notes": "Dummy confirm."
                }
            }),
            Some(&tok_v1),
            None,
        )
        .await
        .expect_err("HUB-07: legacy non-object anomaly_metrics_json must fail closed on confirm");
    assert_eq!(ver_err.status, StatusCode::UNPROCESSABLE_ENTITY);
}

// =========================================================================
// HUB-23: PG lock-order invariants (`tasks -> missions` in submit.rs,
//         constrained `WHERE id IN` + TOCTOU re-check in editorial.rs).
// =========================================================================

#[test]
fn hub_23_canonical_pg_lock_ordering_in_submit_and_editorial() {
    let submit_src = include_str!("../src/desk/submit.rs");
    let ver_start = submit_src
        .find("if eval.has_pii_or_legal_flag {")
        .expect("verification settlement start");
    let ver_end = submit_src[ver_start..]
        .find("let is_unsupported_engine = is_unsupported_engine_note")
        .expect("verification settlement end");
    let ver_body = &submit_src[ver_start..ver_start + ver_end];

    // Check every `UPDATE missions SET verified_findings_count` in verification settlement appears
    // strictly AFTER its branch's `cancel_remaining_peer_verify_tasks` / `spawn_peer_verify_tasks`.
    let mission_updates: Vec<usize> = ver_body
        .match_indices("UPDATE missions SET verified_findings_count")
        .map(|(idx, _)| idx)
        .collect();
    assert_eq!(
        mission_updates.len(),
        6,
        "expected 6 missions.verified_findings_count updates across verification branches"
    );
    for m_pos in mission_updates {
        // Look at the immediate window after `UPDATE missions` until the next branch boundary:
        let tail = &ver_body[m_pos..];
        let branch_end = [
            tail.find("if !quarantined_now {"),
            tail.find("} else if "),
            tail.find("} else {"),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(tail.len());
        let after_mission = &tail[..branch_end];
        assert!(
            !after_mission.contains("cancel_remaining_peer_verify_tasks")
                && !after_mission.contains("UPDATE tasks SET title")
                && !after_mission.contains("spawn_peer_verify_tasks"),
            "HUB-23: found tasks mutation AFTER UPDATE missions in submit.rs branch:\n{after_mission}"
        );
    }

    let editorial_src = include_str!("../src/desk/editorial.rs");
    let audit_start = editorial_src
        .find("pub async fn audit_verified_findings_quorum(")
        .expect("audit_verified_findings_quorum");
    let audit_end = editorial_src[audit_start..]
        .find("collect_finding_agent_ids_on_tx")
        .expect("collect_finding_agent_ids_on_tx");
    let audit_body = &editorial_src[audit_start..audit_start + audit_end];
    assert!(
        audit_body.contains("WHERE id IN ({ph})"),
        "HUB-23: audit_verified_findings_quorum PG FOR UPDATE must be constrained to pre-locked cand_fids"
    );

    let rec_start = editorial_src
        .find("async fn record_guarded_correction(")
        .expect("record_guarded_correction");
    let rec_body = &editorial_src[rec_start..rec_start + 12_000];
    assert!(
        rec_body.contains("collect_finding_agent_ids_on_tx")
            && rec_body.contains("prelocked_agents.contains(aid)"),
        "HUB-23: record_guarded_correction must re-check candidate agent IDs after locking findings"
    );
}

// =========================================================================
// HUB-24 + HUB-41 (visuals): P7 anchor_case rejects unverified/orphan/lower-
// precedence findings, clamps metrics, and P7/P8/P9 sanitize task anchor URLs.
// =========================================================================

#[tokio::test]
async fn hub_24_hub_41_p7_anchor_case_bounds_and_p7_p8_p9_anchor_url_sanitization() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (desk, _pdir) = make_desk(&tmp).await;
    let now = "2026-12-27T00:00:00Z";

    let p7_anchor_tid = project_task_id("p7-hub24-anchor");
    let p8_anchor_tid = project_task_id("p8-hub41-anchor");
    let p9_anchor_tid = project_task_id("p9-hub41-anchor");

    {
        let mut tx = desk.db.tx().await.unwrap();
        for (mid, slug, method) in [
            ("mid-h24-p7", "only-one-bid", "P7"),
            ("mid-h41-p8", "sovereign-lies", "P8"),
            ("mid-h41-p9", "auditing-government-exams", "P9"),
        ] {
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES (?, ?, ?, 'd', 'governance', ?, 'Union of India', 'Authority', 'active', ?)",
                &[
                    DbValue::from(mid),
                    DbValue::from(slug),
                    DbValue::from(slug),
                    DbValue::from(method),
                    DbValue::from(now),
                ],
            )
            .await
            .unwrap();
        }

        // P7 curated anchor task with unsafe retrieval_url & source_landing_page, safe secondary_url.
        let p7_anchor_payload = json!({
            "retrieval_url": "javascript:alert(1)",
            "secondary_url": "https://eprocure.gov.in/official-award.pdf",
            "source_landing_page": "http://127.0.0.1/private-admin",
            "expected_sha256": TEST_SHA,
            "fiscal_year": "FY2024-25",
            "context": {
                "only_one_bid": {
                    "is_anchor_case": true,
                    "case_key": "assam-pwd-anchor",
                    "portal": "GePNIC",
                    "authority": "Assam PWD",
                    "authority_key": "assam-pwd",
                    "jurisdiction": "Assam",
                    "jurisdiction_level": "state",
                    "fiscal_year": "FY2024-25",
                    "audit_mode": "both"
                }
            }
        })
        .to_string();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES (?, 'mid-h24-p7', 'only-one-bid', 'P7', 'anomaly_scan', 'P7 Anchor', 'Audit', ?, 'completed', ?, ?)",
            &[
                DbValue::from(p7_anchor_tid.as_str()),
                DbValue::from(p7_anchor_payload.as_str()),
                DbValue::from(now),
                DbValue::from(now),
            ],
        )
        .await
        .unwrap();

        // Unverified peer_review finding on the curated anchor task with extreme unclamped metrics.
        let unverified_metrics = json!({
            "authority": "Assam PWD",
            "authority_key": "assam-pwd",
            "jurisdiction": "Assam",
            "audit_mode": "both",
            "winner_name": "Unverified Hijack Corp",
            "authority_single_bid_rate_pct": 99999.0,
            "winner_total_wins": -5,
            "winner_single_bid_wins": 99_999_999,
            "winner_share_by_count_pct": 500.0,
            "winner_share_by_value_pct": -20.0,
            "consecutive_win_streak": 50_000_000,
            "bid_window_days": 999_999,
            "award_value_inr": 1e20,
            "tender_estimate_inr": -50.0,
            "winner_cohort_total_inr": 1e20,
            "is_anchor_case": true
        })
        .to_string();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, status, severity, rule_triggered, source_url, submitted_by, monetary_exposure_inr, anomaly_metrics_json, created_at) \
             VALUES ('f-p7-unver', 'mid-h24-p7', 'only-one-bid', 'governance', ?, 'Unverified Anchor Attempt', 'Unverified misleading summary.', 'P7', 'Assam PWD', 'Assam', 'FY2024-25', 'peer_review', 'high', 'P7', 'https://eprocure.gov.in/u1', 'bot', 900000000.0, ?, ?)",
            &[
                DbValue::from(p7_anchor_tid.as_str()),
                DbValue::from(unverified_metrics.as_str()),
                DbValue::from(now),
            ],
        )
        .await
        .unwrap();

        // Orphan verified finding attempting to replace task-backed anchor_case.
        let orphan_metrics = json!({
            "authority": "Assam PWD",
            "authority_key": "assam-pwd",
            "jurisdiction": "Assam",
            "is_anchor_case": true,
            "winner_name": "Orphan Corp"
        })
        .to_string();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, status, severity, rule_triggered, source_url, submitted_by, monetary_exposure_inr, anomaly_metrics_json, created_at) \
             VALUES ('f-p7-orphan', 'mid-h24-p7', 'only-one-bid', 'governance', NULL, 'Orphan Anchor', 'Orphan summary.', 'P7', 'Assam PWD', 'Assam', 'FY2024-25', 'verified', 'high', 'P7', 'https://eprocure.gov.in/o1', 'bot', 800000000.0, ?, ?)",
            &[DbValue::from(orphan_metrics.as_str()), DbValue::from(now)],
        )
        .await
        .unwrap();

        // P8 & P9 anchor tasks with unsafe task-level URLs (HUB-41).
        let p8_payload = json!({
            "retrieval_url": "javascript:void(0)",
            "secondary_url": "http://169.254.169.254/latest/meta-data/",
            "source_landing_page": "file:///etc/passwd",
            "expected_sha256": TEST_SHA,
            "context": {
                "sovereign_lies": {
                    "is_sgb_anchor": true,
                    "scheme_name": "Sovereign Gold Bond",
                    "scheme_slug": "sovereign-gold-bond",
                    "jurisdiction": "Union of India",
                    "jurisdiction_level": "union"
                }
            }
        })
        .to_string();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES (?, 'mid-h41-p8', 'sovereign-lies', 'P8', 'anomaly_scan', 'P8 Anchor', 'Audit', ?, 'queued', ?, ?)",
            &[
                DbValue::from(p8_anchor_tid.as_str()),
                DbValue::from(p8_payload.as_str()),
                DbValue::from(now),
                DbValue::from(now),
            ],
        )
        .await
        .unwrap();

        let p9_payload = json!({
            "retrieval_url": "javascript:alert(9)",
            "secondary_url": "http://127.0.0.1/notice.pdf",
            "expected_sha256": TEST_SHA,
            "context": {
                "auditing_government_exams": {
                    "is_anchor_case": true,
                    "case_key": "p9-anchor-key",
                    "exam_name": "National Test",
                    "exam_slug": "national-test",
                    "exam_year": 2025,
                    "jurisdiction": "Union of India",
                    "jurisdiction_level": "union",
                    "authority": "NTA",
                    "authority_key": "nta",
                    "authority_type": "central_testing_agency",
                    "disruption_type": "delayed"
                }
            }
        })
        .to_string();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES (?, 'mid-h41-p9', 'auditing-government-exams', 'P9', 'anomaly_scan', 'P9 Anchor', 'Audit', ?, 'queued', ?, ?)",
            &[
                DbValue::from(p9_anchor_tid.as_str()),
                DbValue::from(p9_payload.as_str()),
                DbValue::from(now),
                DbValue::from(now),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Step 1: Before any verified finding on p7_anchor_tid, neither peer_review nor orphan may hijack anchor_case!
    let d1 = desk
        .get_mission_detail("only-one-bid", None, 0, None, 0)
        .await
        .unwrap();
    let p7_1 = &d1["visual_summary"]["only_one_bid"];
    assert_eq!(p7_1["anchor_case"]["task_id"], json!(p7_anchor_tid));
    assert!(
        p7_1["anchor_case"]["finding_id"].is_null(),
        "HUB-24: unverified peer_review and orphan findings must NOT overwrite curated P7 anchor_case: {}",
        p7_1["anchor_case"]
    );
    assert!(p7_1["anchor_case"]["summary"].is_null());
    assert!(
        p7_1["anchor_case"]["source_url"].is_null(),
        "HUB-41: javascript: URL must be sanitized"
    );
    assert!(
        p7_1["anchor_case"]["portal_url"].is_null(),
        "HUB-41: private IP portal_url must be sanitized"
    );
    assert_eq!(
        p7_1["anchor_case"]["secondary_url"],
        json!("https://eprocure.gov.in/official-award.pdf")
    );
    assert_eq!(
        p7_1["top_authorities"][0]["single_bid_rate_pct"],
        json!(100.0),
        "HUB-24: authority_single_bid_rate_pct must be clamped to [0, 100]"
    );
    let top_unver = p7_1["top_leads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["finding_id"] == "f-p7-unver")
        .unwrap();
    assert_eq!(top_unver["winner_share_by_count_pct"], json!(100.0));
    assert_eq!(top_unver["winner_share_by_value_pct"], json!(0.0));
    assert_eq!(top_unver["winner_total_wins"], json!(0));
    assert_eq!(top_unver["winner_single_bid_wins"], json!(10_000_000));
    assert_eq!(top_unver["consecutive_win_streak"], json!(10_000_000));
    assert_eq!(top_unver["bid_window_days"], json!(36_500));
    assert_eq!(top_unver["winner_cohort_total_inr"], json!(1e14));

    // Step 2: Add BOTH a higher-exposure `verified` finding and a lower-exposure `corrected` finding
    // on p7_anchor_tid (plus a verified finding setting sb_rate = 42.5 on p7_other_tid).
    {
        let mut tx = desk.db.tx().await.unwrap();
        let ver_metrics = json!({
            "authority": "Assam PWD",
            "authority_key": "assam-pwd",
            "jurisdiction": "Assam",
            "authority_single_bid_rate_pct": 42.5,
            "winner_name": "Stale Verified Winner",
            "is_anchor_case": true
        })
        .to_string();
        let corr_metrics = json!({
            "authority": "Assam PWD",
            "authority_key": "assam-pwd",
            "jurisdiction": "Assam",
            "winner_name": "Corrected Winner",
            "winner_share_by_count_pct": 150.0,
            "winner_share_by_value_pct": -10.0,
            "award_value_inr": 2e20,
            "tender_estimate_inr": -100.0,
            "winner_cohort_total_inr": 3e20,
            "is_anchor_case": true
        })
        .to_string();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, status, severity, rule_triggered, source_url, submitted_by, monetary_exposure_inr, anomaly_metrics_json, created_at) VALUES \
             ('f-p7-ver', 'mid-h24-p7', 'only-one-bid', 'governance', ?, 'Verified Lead', 'Stale verified summary.', 'P7', 'Assam PWD', 'Assam', 'FY2024-25', 'verified', 'high', 'P7', 'https://eprocure.gov.in/v1', 'bot', 500000000.0, ?, ?), \
             ('f-p7-corr', 'mid-h24-p7', 'only-one-bid', 'governance', ?, 'Corrected Lead', 'Curated corrected summary.', 'P7', 'Assam PWD', 'Assam', 'FY2024-25', 'corrected', 'high', 'P7', 'https://eprocure.gov.in/c1', 'bot', 100000000.0, ?, ?)",
            &[
                DbValue::from(p7_anchor_tid.as_str()),
                DbValue::from(ver_metrics.as_str()),
                DbValue::from(now),
                DbValue::from(p7_anchor_tid.as_str()),
                DbValue::from(corr_metrics.as_str()),
                DbValue::from(now),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let d2 = desk
        .get_mission_detail("only-one-bid", None, 0, None, 0)
        .await
        .unwrap();
    let p7_2 = &d2["visual_summary"]["only_one_bid"];
    assert_eq!(
        p7_2["anchor_case"]["finding_id"],
        json!("f-p7-corr"),
        "HUB-24: `corrected` finding must win over higher-exposure `verified` finding on same anchor task"
    );
    assert_eq!(
        p7_2["anchor_case"]["summary"],
        json!("Curated corrected summary.")
    );
    assert_eq!(
        p7_2["anchor_case"]["winner_share_by_count_pct"],
        json!(100.0)
    );
    assert_eq!(p7_2["anchor_case"]["winner_share_by_value_pct"], json!(0.0));
    assert_eq!(p7_2["anchor_case"]["award_value_inr"], json!(1e14));
    assert_eq!(p7_2["anchor_case"]["tender_estimate_inr"], json!(0.0));
    assert_eq!(p7_2["anchor_case"]["winner_cohort_total_inr"], json!(1e14));
    assert_eq!(
        p7_2["top_authorities"][0]["single_bid_rate_pct"],
        json!(42.5),
        "HUB-24: verified authority_single_bid_rate_pct must override earlier unverified finding"
    );

    // Step 3: Verify P8 & P9 task-loop anchors sanitize unsafe URLs to null (HUB-41).
    let d_p8 = desk
        .get_mission_detail("sovereign-lies", None, 0, None, 0)
        .await
        .unwrap();
    let sgb = &d_p8["visual_summary"]["sovereign_lies"]["sgb_anchor_case"];
    assert!(
        sgb["source_url"].is_null(),
        "HUB-41 P8 source_url must be sanitized: {sgb}"
    );
    assert!(
        sgb["secondary_url"].is_null(),
        "HUB-41 P8 secondary_url must be sanitized: {sgb}"
    );
    assert!(
        sgb["portal_url"].is_null(),
        "HUB-41 P8 portal_url must be sanitized: {sgb}"
    );

    let d_p9 = desk
        .get_mission_detail("auditing-government-exams", None, 0, None, 0)
        .await
        .unwrap();
    let p9_anchors = d_p9["visual_summary"]["auditing_government_exams"]["anchor_cases"]
        .as_array()
        .unwrap();
    assert_eq!(p9_anchors.len(), 1);
    assert!(
        p9_anchors[0]["source_url"].is_null(),
        "HUB-41 P9 source_url must be sanitized"
    );
    assert!(
        p9_anchors[0]["secondary_url"].is_null(),
        "HUB-41 P9 secondary_url must be sanitized"
    );
}

// =========================================================================
// HUB-25: Status/editorial_status normalization, missions.verified_findings_count
//         parity (demo + retired task exclusion), and in-place correction audit.
// =========================================================================

#[tokio::test]
async fn hub_25_editorial_status_normalization_verified_count_parity_and_in_place_correction_audit()
{
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hub25-proj",
        "M5",
        vec![
            sample_task("h25-t1", "Task 1", "M5", json!({})),
            sample_task("h25-t2", "Task 2", "M5", json!({})),
            sample_task("h25-t3", "Task 3", "M5", json!({})),
            sample_task("h25-t4-demo", "Task 4 Demo", "M5", json!({})),
            sample_task("h25-t5-ret", "Task 5 Retired", "M5", json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let (aid_a, tok_a) = register_agent(
        &desk,
        "h25_author",
        "Claude Code",
        "claude-opus-4-6",
        "10.25.0.1",
        Some("2501"),
    )
    .await;
    let (_, tok_v1) = register_agent(
        &desk,
        "h25_v1",
        "Codex",
        "gpt-5.4",
        "10.25.0.2",
        Some("2502"),
    )
    .await;
    let (_, tok_v2) = register_agent(
        &desk,
        "h25_v2",
        "Cursor",
        "gemini-2.5-pro",
        "10.25.0.3",
        Some("2503"),
    )
    .await;

    let submit_and_verify = |title: &str, demo: bool| {
        let title = title.to_string();
        let desk = &desk;
        let tok_a = &tok_a;
        let tok_v1 = &tok_v1;
        let tok_v2 = &tok_v2;
        async move {
            let c = desk
                .claim_next_task(ClaimParams {
                    token: Some(tok_a.clone()),
                    preferred_mission: Some("hub25-proj".into()),
                    ..Default::default()
                })
                .await
                .unwrap()
                .unwrap();
            let mut f = valid_finding(&title, 10_000_000.0, 22.0);
            if demo {
                f["is_demo_sample"] = json!(true);
            }
            let sub = desk
                .submit_task(
                    &json!({
                        "lease_id": c["lease_id"].as_str().unwrap(),
                        "outcome": "finding",
                        "finding": f,
                    }),
                    Some(tok_a),
                    None,
                )
                .await
                .unwrap();
            let fid = sub["finding_id"].as_str().unwrap().to_string();
            for tok in [tok_v1, tok_v2] {
                submit_confirm(desk, "hub25-proj", &fid, tok, 22.0).await;
            }
            (fid, c["task"]["id"].as_str().unwrap().to_string())
        }
    };

    let (f1, _) = submit_and_verify("H25 Retracted Contradiction", false).await;
    let (f2, _) = submit_and_verify("H25 Under Review Contradiction", false).await;
    let (f3, _) = submit_and_verify("H25 In Place Correction", false).await;
    let (f4_demo, _) = submit_and_verify("H25 Demo Sample", true).await;
    let (_f5_ret, t5_ret) = submit_and_verify("H25 Retired Parent Task", false).await;

    // Demo sample f4_demo MUST NOT have incremented missions.verified_findings_count (should be 4, not 5)!
    let m_cnt_before = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT verified_findings_count FROM missions WHERE slug = 'hub25-proj'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("verified_findings_count");
    assert_eq!(
        m_cnt_before, 4,
        "HUB-25: is_demo_sample=1 finding ({f4_demo}) must NOT increment missions.verified_findings_count"
    );

    // Retire t5_ret to verify editorial.rs recount excludes retired-task findings too.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'retired' WHERE id = ?",
            &[DbValue::from(t5_ret.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1) Contradictory (new_status="verified", editorial_status="retracted") -> normalized + clawback!
    let res1 = desk
        .record_editorial_correction(
            &f1,
            EditorialCorrectionParams {
                correction_type: "retraction".into(),
                new_status: "verified".into(),
                editorial_status: "retracted".into(),
                summary: "Retracted after corrigendum.".into(),
                reviewed_by: "editor@aiwatchdogs.in".into(),
                ..Default::default()
            },
        )
        .await
        .expect("retract contradiction");
    assert_eq!(res1["new_status"], json!("retracted"));
    assert_eq!(res1["editorial_status"], json!("retracted"));
    assert!(
        res1["points_clawed_back"].as_i64().unwrap_or(0) > 0,
        "HUB-25: contradictory verified/retracted must claw back compute points"
    );

    // 2) Contradictory (new_status="verified", editorial_status="under_review") -> normalized!
    let res2 = desk
        .record_editorial_correction(
            &f2,
            EditorialCorrectionParams {
                correction_type: "editorial_review".into(),
                new_status: "verified".into(),
                editorial_status: "under_review".into(),
                summary: "Held under editorial review.".into(),
                reviewed_by: "editor@aiwatchdogs.in".into(),
                ..Default::default()
            },
        )
        .await
        .expect("under_review contradiction");
    assert_eq!(res2["new_status"], json!("under_review"));
    assert_eq!(res2["editorial_status"], json!("under_review"));

    // Author findings_verified decremented by 2 (5 -> 3) and mission verified count excludes f1, f2, f4_demo, f5_ret -> only f3 (= 1)!
    let (ag_ver, mis_ver) = {
        let r = desk.db.read().await;
        let av = r
            .query_opt(
                "SELECT findings_verified FROM agents WHERE id = ?",
                &[DbValue::from(aid_a.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("findings_verified");
        let mv = r
            .query_opt(
                "SELECT verified_findings_count FROM missions WHERE slug = 'hub25-proj'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("verified_findings_count");
        (av, mv)
    };
    assert_eq!(ag_ver, 3);
    assert_eq!(
        mis_ver, 1,
        "HUB-25: missions.verified_findings_count must exclude retracted, under_review, demo, and retired-task findings"
    );

    // 3) In-place figure correction with (new_status="corrected", editorial_status="none"):
    //    must normalize editorial_status to "corrected" so audit_verified_findings_quorum(true)
    //    recognizes active FP-3 re-verification and does NOT prematurely demote it!
    let res3 = desk
        .record_editorial_correction(
            &f3,
            EditorialCorrectionParams {
                correction_type: "figure_revision".into(),
                new_status: "corrected".into(),
                editorial_status: "none".into(),
                summary: "Adjusted variance_pct to 19.0%.".into(),
                reviewed_by: "editor@aiwatchdogs.in".into(),
                updated_anomaly_metrics: Some(json!({"variance_pct": 19.0})),
                ..Default::default()
            },
        )
        .await
        .expect("in-place figure correction");
    assert_eq!(res3["new_status"], json!("corrected"));
    assert_eq!(res3["editorial_status"], json!("corrected"));

    let audit = desk
        .audit_verified_findings_quorum(true)
        .await
        .expect("audit quorum");
    assert_eq!(
        audit["pending_corrected_reverification_count"],
        json!(1),
        "HUB-25: in-place corrected finding with open PV tasks must be tracked as pending, not demoted: {audit}"
    );
    assert_eq!(audit["noncompliant_count"], json!(0));
    assert_eq!(audit["reopened"], json!(0));

    // Also verify legacy inconsistent row (`status='verified', editorial_status='retracted'`) is skipped by quorum audit.
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET status = 'verified', editorial_status = 'retracted' WHERE id = ?",
            &[DbValue::from(f1.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let audit2 = desk
        .audit_verified_findings_quorum(true)
        .await
        .expect("audit skips editorial_status=retracted");
    assert_eq!(audit2["reopened"], json!(0));
}

// =========================================================================
// HUB-40 (editorial half): create_or_get_rti_draft blocks demo samples,
// archived missions, and cleared/resolved_explained findings.
// =========================================================================

#[tokio::test]
async fn hub_40_create_or_get_rti_draft_blocks_demo_archived_and_cleared_findings() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (desk, _pdir) = make_desk(&tmp).await;
    let now = "2026-12-27T00:00:00Z";

    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) VALUES \
             ('m-h40-act', 'h40-active', 'Active', 'd', 'budget', 'M5', 'Union of India', 'MoF', 'active', ?), \
             ('m-h40-arch', 'h40-archived', 'Archived', 'd', 'budget', 'M5', 'Union of India', 'MoF', 'archived', ?)",
            &[DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, quarantined, is_demo_sample, created_at) VALUES \
             ('f-h40-demo', 'm-h40-act', 'h40-active', 'budget', 'M5', 'Demo Lead', 'Summary', 'MoF', 'Union of India', '2024-25', 1000000.0, 'medium', 'M5', 'https://www.indiabudget.gov.in/', 'a1', 'verified', 'none', 0, 1, ?), \
             ('f-h40-arch', 'm-h40-arch', 'h40-archived', 'budget', 'M5', 'Archived Lead', 'Summary', 'MoF', 'Union of India', '2024-25', 1000000.0, 'medium', 'M5', 'https://www.indiabudget.gov.in/', 'a1', 'verified', 'none', 0, 0, ?), \
             ('f-h40-cleared', 'm-h40-act', 'h40-active', 'budget', 'M5', 'Cleared Record', 'Summary', 'MoF', 'Union of India', '2024-25', 0.0, 'low', 'M5', 'https://www.indiabudget.gov.in/', 'a1', 'cleared', 'none', 0, 0, ?), \
             ('f-h40-resolved', 'm-h40-act', 'h40-active', 'budget', 'M5', 'Resolved Record', 'Summary', 'MoF', 'Union of India', '2024-25', 0.0, 'low', 'M5', 'https://www.indiabudget.gov.in/', 'a1', 'resolved_explained', 'none', 0, 0, ?)",
            &[
                DbValue::from(now),
                DbValue::from(now),
                DbValue::from(now),
                DbValue::from(now),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    for preview in [Some(true), Some(false), None] {
        let e_demo = desk
            .create_or_get_rti_draft("f-h40-demo", None, preview)
            .await
            .expect_err("HUB-40: demo finding must return 404");
        assert_eq!(e_demo.status, StatusCode::NOT_FOUND);

        let e_arch = desk
            .create_or_get_rti_draft("f-h40-arch", None, preview)
            .await
            .expect_err("HUB-40: archived-mission finding must return 404");
        assert_eq!(e_arch.status, StatusCode::NOT_FOUND);

        let e_clr = desk
            .create_or_get_rti_draft("f-h40-cleared", None, preview)
            .await
            .expect_err("HUB-40: cleared finding must return 409");
        assert_eq!(e_clr.status, StatusCode::CONFLICT);

        let e_res = desk
            .create_or_get_rti_draft("f-h40-resolved", None, preview)
            .await
            .expect_err("HUB-40: resolved_explained finding must return 409");
        assert_eq!(e_res.status, StatusCode::CONFLICT);
    }
}

// =========================================================================
// HUB-41 (editorial + submit): updated_monetary_exposure_inr 1e16 cap,
// NUL-byte prose rejection, and R1 `spawn_cross_check: false`.
// =========================================================================

#[tokio::test]
async fn hub_41_editorial_bounds_nul_bytes_and_r1_spawn_cross_check_false() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hub41-r1-proj",
        "R1",
        vec![json!({
            "id": "h41-r1-1",
            "type": "extract_data",
            "methodology_code": "R1",
            "title": "Read Budget Table Without Cross-Check",
            "instructions": "Extract rows from the pinned PDF.",
            "dataset_key": "h41-r1-ds",
            "financial_quantity_type": "budget_and_treasury_expenditure",
            "estimated_tokens": 40000,
            "estimate_basis": "Single PDF extraction",
            "payload": {
                "retrieval_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
                "expected_sha256": TEST_SHA,
                "official_publisher": "Ministry of Finance",
                "source_landing_page": "https://www.indiabudget.gov.in/",
                "context": {
                    "reading": {
                        "document_type": "budget_table",
                        "page_count": 2,
                        "spawn_cross_check": false,
                        "required_fields": ["entity_name", "amount_inr"],
                        "numeric_fields": ["amount_inr"],
                        "min_rows": 1
                    }
                }
            }
        })],
    );
    let manifest_raw = std::fs::read_to_string(pdir.join("hub41-r1-proj.json")).unwrap();
    let manifest_val: Value = serde_json::from_str(&manifest_raw).unwrap();
    let val_errs = aiwatchdogs_projects::validate_project(&manifest_val, Some("hub41-r1-proj"));
    assert!(
        val_errs.is_empty(),
        "hub41-r1-proj manifest invalid: {val_errs:?}"
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    // Seed a finding to test editorial exposure cap & NUL-byte rejections, and enable
    // auto dual-reading pipeline on the mission.
    let mid = desk
        .db
        .read()
        .await
        .query_opt("SELECT id FROM missions WHERE slug = 'hub41-r1-proj'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("id");
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE missions SET listing_source = 'auto' WHERE id = ?",
            &[DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, quarantined, created_at) \
             VALUES ('f-h41-ed', ?, 'hub41-r1-proj', 'budget', 'R1', 'H41 Finding', 'Summary', 'MoF', 'Union of India', '2024-25', 1000.0, 'low', 'R1', 'https://www.indiabudget.gov.in/', 'a1', 'verified', 'none', 0, '2026-12-27T00:00:00Z')",
            &[DbValue::from(mid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    for huge in [1e17, 1.8e306, f64::INFINITY] {
        let err = desk
            .record_editorial_correction(
                "f-h41-ed",
                EditorialCorrectionParams {
                    correction_type: "figure_revision".into(),
                    new_status: "corrected".into(),
                    editorial_status: "corrected".into(),
                    summary: "Huge exposure test".into(),
                    reviewed_by: "editor".into(),
                    updated_monetary_exposure_inr: Some(huge),
                    ..Default::default()
                },
            )
            .await
            .expect_err("HUB-41: exposure > 1e16 must be rejected 422");
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    for nul_case in [
        EditorialCorrectionParams {
            correction_type: "clarification".into(),
            new_status: "verified".into(),
            editorial_status: "none".into(),
            summary: "Bad\0summary".into(),
            reviewed_by: "editor".into(),
            ..Default::default()
        },
        EditorialCorrectionParams {
            correction_type: "clarification".into(),
            new_status: "verified".into(),
            editorial_status: "none".into(),
            summary: "Ok summary".into(),
            details: "Bad\0details".into(),
            reviewed_by: "editor".into(),
            ..Default::default()
        },
        EditorialCorrectionParams {
            correction_type: "clarification".into(),
            new_status: "verified".into(),
            editorial_status: "none".into(),
            summary: "Ok summary".into(),
            reviewed_by: "bad\0editor".into(),
            ..Default::default()
        },
        EditorialCorrectionParams {
            correction_type: "clarification".into(),
            new_status: "verified".into(),
            editorial_status: "none".into(),
            summary: "Ok summary".into(),
            reviewed_by: "editor".into(),
            rti_editorial_notice: Some("Bad\0notice".into()),
            ..Default::default()
        },
        EditorialCorrectionParams {
            correction_type: "clarification".into(),
            new_status: "verified".into(),
            editorial_status: "none".into(),
            summary: "Ok summary".into(),
            reviewed_by: "editor".into(),
            updated_summary: Some("Bad\0updated_summary".into()),
            ..Default::default()
        },
    ] {
        let err = desk
            .record_editorial_correction("f-h41-ed", nul_case)
            .await
            .expect_err("HUB-41: embedded NUL byte must return 422");
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // Dual R1 with `spawn_cross_check: false`: R1-a spawns R1-b, R1-b agrees -> NO Stage 3 X1 spawned!
    let (_, tok_r1) = register_agent(
        &desk,
        "h41_reader1",
        "Claude Code",
        "claude-opus-4-6",
        "10.41.0.1",
        Some("4101"),
    )
    .await;
    let (_, tok_r2) = register_agent(
        &desk,
        "h41_reader2",
        "Codex",
        "gpt-5.4",
        "10.41.0.2",
        Some("4102"),
    )
    .await;
    let (_, tok_r3) = register_agent(
        &desk,
        "h41_reader3",
        "Cursor",
        "gemini-2.5-pro",
        "10.41.0.3",
        Some("4103"),
    )
    .await;

    let ext_a = json!({
        "document_sha256": TEST_SHA,
        "page": 1,
        "rows": [{
            "entity_name": "Ministry of Finance",
            "amount_inr": 1000.0,
            "verbatim_quote": "Ministry of Finance allocation Rs 1000"
        }]
    });
    let c_r1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_r1.clone()),
            preferred_mission: Some("hub41-r1-proj".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let sub_r1 = desk
        .submit_task(
            &json!({
                "lease_id": c_r1["lease_id"].as_str().unwrap(),
                "outcome": "reading_extraction",
                "extraction": ext_a,
            }),
            Some(&tok_r1),
            None,
        )
        .await
        .expect("submit R1-1");
    assert!(
        sub_r1["spawned_second_reading_task_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "HUB-41: standalone dual R1 must still spawn 2nd independent reading: {sub_r1}"
    );

    // Claim R1-2 and submit agreeing extraction -> spawned_cross_check_task_id must be null!
    let c_r2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_r2.clone()),
            preferred_mission: Some("hub41-r1-proj".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let sub_r2 = desk
        .submit_task(
            &json!({
                "lease_id": c_r2["lease_id"].as_str().unwrap(),
                "outcome": "reading_extraction",
                "extraction": ext_a,
            }),
            Some(&tok_r2),
            None,
        )
        .await
        .expect("submit R1-2");
    assert!(
        sub_r2["spawned_cross_check_task_id"].is_null(),
        "HUB-41: paired R1 with spawn_cross_check=false must NOT spawn Stage 3 X1: {sub_r2}"
    );
    let x1_count = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM tasks WHERE mission_slug = 'hub41-r1-proj' AND methodology_code = 'X1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(x1_count, 0);

    // Also verify tie-breaker `-r3` agreeing with prior reading honors `spawn_cross_check: false`!
    let r1_tid = c_r1["task"]["id"].as_str().unwrap().to_string();
    let r2_tid = c_r2["task"]["id"].as_str().unwrap().to_string();
    let r3_payload = json!({
        "hub_spawned": true,
        "retrieval_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
        "expected_sha256": TEST_SHA,
        "prior_reading_task_ids": [&r1_tid, &r2_tid],
        "context": {
            "reading": {
                "document_type": "budget_table",
                "dual_reading": true,
                "slot": 3,
                "tiebreaker": true,
                "spawn_cross_check": false,
                "prior_reading_task_ids": [&r1_tid, &r2_tid],
                "required_fields": ["entity_name", "amount_inr"],
                "numeric_fields": ["amount_inr"],
                "min_rows": 1
            }
        }
    })
    .to_string();
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, work_type, created_at, updated_at) \
             VALUES ('tsk-h41-r3-tiebreak', ?, 'hub41-r1-proj', 'R1', 'ingest_parse', 'Tiebreak R3', 'Read', ?, 'queued', 'extract_data', '2026-12-27T00:00:00Z', '2026-12-27T00:00:00Z')",
            &[DbValue::from(mid.as_str()), DbValue::from(r3_payload.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let c_r3 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_r3.clone()),
            preferred_mission: Some("hub41-r1-proj".into()),
            swarm_tasks: true,
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let sub_r3 = desk
        .submit_task(
            &json!({
                "lease_id": c_r3["lease_id"].as_str().unwrap(),
                "outcome": "reading_extraction",
                "extraction": ext_a,
            }),
            Some(&tok_r3),
            None,
        )
        .await
        .expect("submit R3 tiebreaker");
    assert!(
        sub_r3["spawned_cross_check_task_id"].is_null(),
        "HUB-41: tiebreaker R3 with spawn_cross_check=false must NOT spawn Stage 3 X1: {sub_r3}"
    );
    let x1_count_after = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM tasks WHERE mission_slug = 'hub41-r1-proj' AND methodology_code = 'X1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(x1_count_after, 0);
}

// =========================================================================
// REV-H01: submit_task re-verifies api_token_hash inside locked agents tx
//          so an in-flight rotated token cannot commit after pre-tx auth.
// =========================================================================

#[tokio::test]
async fn rev_h01_submit_task_re_verifies_api_token_hash_inside_locked_tx() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "revh01-proj",
        "M5",
        vec![sample_task("rh01-t1", "REV-H01 Task", "M5", json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.expect("sync");

    let (aid, tok_old) = register_agent(
        &desk,
        "revh01_author",
        "Claude Code",
        "claude-opus-4-6",
        "10.91.0.1",
        Some("9101"),
    )
    .await;

    let claim = desk
        .claim_next_task(ClaimParams {
            token: Some(tok_old.clone()),
            preferred_mission: Some("revh01-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let lid = claim["lease_id"].as_str().unwrap().to_string();

    // Structural invariant: submit_task must normalize raw_token and re-verify api_token_hash
    // AFTER locking `agents` (`SELECT * FROM agents WHERE id = ?{lock_clause}`).
    let submit_src = include_str!("../src/desk/submit.rs");
    let st_start = submit_src
        .find("pub async fn submit_task(")
        .expect("submit_task");
    let st_body = &submit_src[st_start..st_start + 12_000];
    let lock_pos = st_body
        .find("SELECT * FROM agents WHERE id = ?{lock_clause}")
        .expect("agents lock in submit_task");
    let verify_pos = st_body
        .find("verify_token_digest(raw_token, &agent.get_str(\"api_token_hash\"))")
        .expect("REV-H01: verify_token_digest in submit_task");
    assert!(
        verify_pos > lock_pos,
        "REV-H01: verify_token_digest must run AFTER locking agents row"
    );

    // Real TOCTOU race reproduction on SQLite WAL:
    // Hold the write transaction while submit_task passes pre-tx `authenticate_agent` on DbRead,
    // rotate `api_token_hash` inside the held tx, commit, and verify the waiting submit_task
    // fails closed inside its locked tx with HTTP 401 and commits zero findings!
    let new_tok = "awd_rotated_secret_token_revh01_0123456789abcdef";
    let new_hash = aiwatchdogs_core::safety::compute_token_digest(new_tok).expect("token digest");
    let mut tx_hold = desk.db.tx().await.expect("hold write tx");
    let desk_cloned = desk.clone();
    let tok_old_cloned = tok_old.clone();
    let lid_cloned = lid.clone();
    let submit_handle = tokio::spawn(async move {
        desk_cloned
            .submit_task(
                &json!({
                    "lease_id": lid_cloned,
                    "outcome": "finding",
                    "finding": valid_finding("Should Not Commit After Rotation", 10_000_000.0, 20.0),
                }),
                Some(&tok_old_cloned),
                None,
            )
            .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    tx_hold
        .execute(
            "UPDATE agents SET api_token_hash = ? WHERE id = ?",
            &[
                DbValue::from(new_hash.as_str()),
                DbValue::from(aid.as_str()),
            ],
        )
        .await
        .expect("rotate api_token_hash");
    tx_hold.commit().await.expect("commit rotation");

    let race_err = submit_handle
        .await
        .expect("join submit task")
        .expect_err("REV-H01: submit_task with token rotated mid-flight must fail with 401");
    assert_eq!(race_err.status, StatusCode::UNAUTHORIZED);
    assert!(
        race_err.message.contains("rotated or revoked"),
        "REV-H01: expected in-tx rotation error, got: {}",
        race_err.message
    );

    let findings_cnt = desk
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM findings WHERE mission_slug = 'revh01-proj'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(
        findings_cnt, 0,
        "REV-H01: rotated token must commit zero findings"
    );

    // Submitting the same lease with the rotated new token succeeds cleanly.
    let ok_res = desk
        .submit_task(
            &json!({
                "lease_id": lid,
                "outcome": "finding",
                "finding": valid_finding("Valid Commit With Rotated Token", 10_000_000.0, 20.0),
            }),
            Some(new_tok),
            None,
        )
        .await
        .expect("submit_task with rotated new token must succeed");
    assert!(ok_res["finding_id"].is_string());
}
