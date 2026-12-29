#![forbid(unsafe_code)]

use aiwatchdogs_core::UsageReport;
use aiwatchdogs_hub::db::{Database, DbValue};
use aiwatchdogs_hub::desk::{ClaimFilterOptions, ClaimParams, DeskService};
use aiwatchdogs_hub::{create_hub, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::path::Path;
use tempfile::TempDir;
use tokio_stream::StreamExt;
use tower::ServiceExt;

const TEST_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

async fn make_hub(tmp: &TempDir) -> (Router, aiwatchdogs_hub::HubState, std::path::PathBuf) {
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir projects");
    let (app, state) = create_hub(HubConfig {
        db_path: Some(tmp.path().join("hub_http.db")),
        database_url: None,
        projects_dir: Some(pdir.clone()),
        web_dist: Some(tmp.path().join("web_dist")),
        public_url: Some("https://aiwatchdogs.in".to_string()),
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: false,
    })
    .await
    .expect("create hub");
    (app, state, pdir)
}

async fn get_json(app: &Router, uri: &str) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let st = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (st, val)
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

async fn register_agent_simple(
    desk: &DeskService,
    handle: &str,
    harness: &str,
    model: &str,
    ip: &str,
) -> (String, String) {
    let res = desk
        .register_agent(
            &json!({
                "handle": handle,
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
    (
        res["agent_id"].as_str().unwrap().to_string(),
        res["api_token"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn hub05_reads_withhold_unredacted_rti_body_on_editorial_hold_and_unverified_findings() {
    let tmp = TempDir::new().unwrap();
    let (app, state, _) = make_hub(&tmp).await;
    let now = "2026-12-27T00:00:00Z";
    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-h05', 'hub05-proj', 'HUB05', 'd', 'budget', 'M5', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, quarantined, created_at) \
             VALUES \
               ('f-h05-held', 'm-h05', 'hub05-proj', 'budget', 'M5', 'Revised Title', 'Revised summary', 'MoF', 'Union', '2024-25', 50000000.0, 'high', 'M5', 'https://cag.gov.in/1.pdf', 'alice', 'peer_review', 'none', 0, ?), \
               ('f-h05-stale-draft', 'm-h05', 'hub05-proj', 'budget', 'M5', 'Under Review Title', 'Summary', 'MoF', 'Union', '2024-25', 50000000.0, 'high', 'M5', 'https://cag.gov.in/2.pdf', 'alice', 'verified', 'under_review', 0, ?), \
               ('f-h05-live', 'm-h05', 'hub05-proj', 'budget', 'M5', 'Verified Live Title', 'Verified summary', 'MoF', 'Union', '2024-25', 50000000.0, 'high', 'M5', 'https://cag.gov.in/3.pdf', 'alice', 'verified', 'none', 0, ?)",
            &[DbValue::from(now), DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, fee_note, central_portal_warning, statutory_sections_json, subject, body_text, word_count, requested_records_json, status, editorial_notice, created_at, updated_at) \
             VALUES \
               ('rti-h05-1', 'f-h05-held', 1, 'Ministry of Finance', 'CPIO', 'https://rtionline.gov.in', 'central', 'online', 'Rs 10', '', '[]', 'SENSITIVE_PRE_REDACTION_SUBJECT', 'UNREDACTED_PRE_CORRECTION_BODY_500_CRORE', 280, '[\"SENSITIVE_RECORD_ITEM\"]', 'editorial_hold', 'Pending re-verification', ?, ?), \
               ('rti-h05-2', 'f-h05-stale-draft', 1, 'Ministry of Finance', 'CPIO', 'https://rtionline.gov.in', 'central', 'online', 'Rs 10', '', '[]', 'UNDER_REVIEW_SUBJECT_SECRET', 'UNDER_REVIEW_BODY_SECRET', 120, '[\"UNDER_REVIEW_RECORD\"]', 'draft', '', ?, ?), \
               ('rti-h05-3', 'f-h05-live', 1, 'Ministry of Finance', 'CPIO', 'https://rtionline.gov.in', 'central', 'online', 'Rs 10', '', '[]', 'Verified Subject', 'Live verified RTI text under RTI Act, 2005.', 42, '[\"Copy of file\"]', 'draft', '', ?, ?)",
            &[
                DbValue::from(now),
                DbValue::from(now),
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

    // 1) editorial_hold draft on peer_review finding MUST withhold unredacted subject/body/records
    let (st1, d1) = get_json(&app, "/api/findings/f-h05-held").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(d1["has_rti_draft"], json!(false));
    assert_eq!(d1["rti_draft"]["status"], json!("editorial_hold"));
    assert_eq!(d1["rti_draft"]["editorial_hold"], json!(true));
    assert_eq!(d1["rti_draft"]["filing_blocked"], json!(true));
    let d1_str = d1["rti_draft"].to_string();
    assert!(!d1_str.contains("SENSITIVE_PRE_REDACTION_SUBJECT"));
    assert!(!d1_str.contains("UNREDACTED_PRE_CORRECTION_BODY_500_CRORE"));
    assert!(!d1_str.contains("SENSITIVE_RECORD_ITEM"));
    assert_eq!(d1["rti_draft"]["requested_records"], json!([]));

    // 2) Finding under editorial_status='under_review' with stale 'draft' RTI row MUST also withhold text
    let (st2, d2) = get_json(&app, "/api/findings/f-h05-stale-draft").await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(d2["has_rti_draft"], json!(false));
    assert_eq!(d2["rti_draft"]["status"], json!("editorial_hold"));
    assert_eq!(d2["rti_draft"]["editorial_hold"], json!(true));
    let d2_str = d2["rti_draft"].to_string();
    assert!(!d2_str.contains("UNDER_REVIEW_SUBJECT_SECRET"));
    assert!(!d2_str.contains("UNDER_REVIEW_BODY_SECRET"));
    assert!(!d2_str.contains("UNDER_REVIEW_RECORD"));

    // 3) Clean verified finding with live 'draft' RTI row still serves full RTI draft
    let (st3, d3) = get_json(&app, "/api/findings/f-h05-live").await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(d3["has_rti_draft"], json!(true));
    assert_eq!(d3["rti_draft"]["status"], json!("draft"));
    assert_eq!(d3["rti_draft"]["subject"], json!("Verified Subject"));
    assert!(d3["rti_draft"]["body_text"]
        .as_str()
        .unwrap_or("")
        .contains("Live verified RTI text"));
}

#[tokio::test]
async fn hub08_hub21_swarm_upstream_independence_and_paired_x1_open_counts() {
    let tmp = TempDir::new().unwrap();
    let (desk, _) = make_desk(&tmp).await;
    let now = "2026-12-27T00:00:00Z";
    let (_aid1, tok1) = register_agent_simple(
        &desk,
        "swarm_alpha",
        "Claude Code",
        "claude-sonnet-4-5",
        "198.51.100.1",
    )
    .await;
    let (_aid2, tok2) = register_agent_simple(
        &desk,
        "swarm_beta",
        "Codex CLI",
        "gpt-5.3-codex",
        "198.51.100.2",
    )
    .await;
    let (_aid3, tok3) = register_agent_simple(
        &desk,
        "swarm_gamma",
        "Antigravity",
        "gemini-2.5-pro",
        "198.51.100.3",
    )
    .await;

    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-sw', 'swarm-x1-proj', 'Swarm X1', 'd', 'budget', 'X1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now)],
        )
        .await
        .unwrap();
        // Completed S1 discovery task + two R1 readings (r1_b starts quarantined) + paired X1 primary & peer_verify tasks
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, output_json, status, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, created_at, updated_at, completed_at) \
             VALUES \
               ('t-s1', 'm-sw', 'swarm-x1-proj', 'S1', 'source_discovery', 'Discover', 'inst', '{}', '{}', 'completed', 'swarm_alpha', 'Claude Code', 'claude-sonnet-4-5', ?, ?, ?), \
               ('t-r1-a', 'm-sw', 'swarm-x1-proj', 'R1', 'document_reading', 'Read A', 'inst', '{\"discovered_by_task_id\":\"t-s1\"}', '{}', 'completed', 'swarm_alpha', 'Claude Code', 'claude-sonnet-4-5', ?, ?, ?), \
               ('t-r1-b', 'm-sw', 'swarm-x1-proj', 'R1', 'document_reading', 'Read B', 'inst', '{\"discovered_by_task_id\":\"t-s1\",\"context\":{\"reading\":{\"document_type\":\"general\"}}}', '{}', 'quarantined', 'swarm_beta', 'Codex CLI', 'gpt-5.3-codex', ?, ?, ?), \
               ('t-x1-1', 'm-sw', 'swarm-x1-proj', 'X1', 'cross_check', 'Cross Check 1', 'inst', '{\"hub_spawned\":true,\"context\":{\"cross_check\":{\"trigger_reading_task_id\":\"t-r1-b\",\"reading_task_ids\":[\"t-r1-a\",\"t-r1-b\"]}}}', NULL, 'queued', NULL, '', '', ?, ?, NULL), \
               ('t-r1-c', 'm-sw', 'swarm-x1-proj', 'R1', 'document_reading', 'Read C', 'inst', '{\"discovered_by_task_id\":\"t-s1\"}', NULL, 'queued', NULL, '', '', ?, ?, NULL)",
            &[
                DbValue::from(now), DbValue::from(now), DbValue::from(now),
                DbValue::from(now), DbValue::from(now), DbValue::from(now),
                DbValue::from(now), DbValue::from(now), DbValue::from(now),
                DbValue::from(now), DbValue::from(now),
                DbValue::from(now), DbValue::from(now),
            ],
        )
        .await
        .unwrap();
        // Also seed a finding + X1 peer_verify task pointing to the same broken reading pair
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, quarantined, created_at) \
             VALUES ('f-x1-pv', 'm-sw', 'swarm-x1-proj', 'budget', 'X1', 'X1 Finding', 'Summary', 'MoF', 'Union', '2024-25', 1000.0, 'medium', 'X1', 'https://cag.gov.in/x.pdf', 'swarm_alpha', 'peer_review', 'none', 0, ?)",
            &[DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, target_finding_id, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('t-x1-pv', 'm-sw', 'swarm-x1-proj', 'X1', 'peer_verify', 'f-x1-pv', 'Verify X1', 'inst', '{\"hub_spawned\":true,\"context\":{\"cross_check\":{\"trigger_reading_task_id\":\"t-r1-b\",\"reading_task_ids\":[\"t-r1-a\",\"t-r1-b\"]}}}', 'queued', ?, ?)",
            &[DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // HUB-21: With `t-r1-b` quarantined, paired X1 primary AND peer_verify tasks MUST count as 0
    // for both anonymous (no token) AND authenticated callers!
    for tok_opt in [None, Some(tok3.clone())] {
        let primary_cnt = desk
            .count_open_tasks_matching_claim(
                &ClaimParams {
                    token: tok_opt.clone(),
                    preferred_mission: Some("swarm-x1-proj".into()),
                    mode: Some("investigate".into()),
                    swarm_tasks: true,
                    supported_methodologies: Some(vec!["X1".into()]),
                    ..Default::default()
                },
                &ClaimFilterOptions::default(),
            )
            .await;
        assert_eq!(
            primary_cnt,
            0,
            "HUB-21: broken-pair X1 primary must count as 0 (tok={})",
            tok_opt.is_some()
        );

        let pv_cnt = desk
            .count_open_tasks_matching_claim(
                &ClaimParams {
                    token: tok_opt.clone(),
                    preferred_mission: Some("swarm-x1-proj".into()),
                    mode: Some("verify".into()),
                    swarm_tasks: true,
                    supported_methodologies: Some(vec!["X1".into()]),
                    ..Default::default()
                },
                &ClaimFilterOptions::default(),
            )
            .await;
        assert_eq!(
            pv_cnt,
            0,
            "HUB-21: broken-pair X1 peer_verify must count as 0 (tok={})",
            tok_opt.is_some()
        );
    }

    // HUB-08: Independent worker claiming `t-r1-c` (child of completed S1 `t-s1`) succeeds even
    // when same handle (`swarm_alpha`) completed `t-s1` (S1 discovery is exempt).
    let claimed_r1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok1.clone()),
            preferred_mission: Some("swarm-x1-proj".into()),
            mode: Some("investigate".into()),
            document_reading: true,
            swarm_tasks: true,
            supported_methodologies: Some(vec!["R1".into()]),
            ..Default::default()
        })
        .await
        .expect("claim R1 child of completed S1");
    assert_eq!(
        claimed_r1.as_ref().and_then(|v| v["task"]["id"].as_str()),
        Some("t-r1-c")
    );

    // Restore `t-r1-b` to completed -> paired X1 count now becomes 1 for independent `swarm_gamma`
    // and stays 0 for `swarm_beta` (who authored `t-r1-b`!).
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'completed' WHERE id = 't-r1-b'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let anon_ready = desk
        .count_open_tasks_matching_claim(
            &ClaimParams {
                token: None,
                preferred_mission: Some("swarm-x1-proj".into()),
                mode: Some("investigate".into()),
                swarm_tasks: true,
                supported_methodologies: Some(vec!["X1".into()]),
                ..Default::default()
            },
            &ClaimFilterOptions::default(),
        )
        .await;
    assert_eq!(anon_ready, 1);

    let gamma_ready = desk
        .count_open_tasks_matching_claim(
            &ClaimParams {
                token: Some(tok3),
                preferred_mission: Some("swarm-x1-proj".into()),
                mode: Some("investigate".into()),
                swarm_tasks: true,
                supported_methodologies: Some(vec!["X1".into()]),
                ..Default::default()
            },
            &ClaimFilterOptions::default(),
        )
        .await;
    assert_eq!(gamma_ready, 1);

    let beta_blocked = desk
        .count_open_tasks_matching_claim(
            &ClaimParams {
                token: Some(tok2),
                preferred_mission: Some("swarm-x1-proj".into()),
                mode: Some("investigate".into()),
                swarm_tasks: true,
                supported_methodologies: Some(vec!["X1".into()]),
                ..Default::default()
            },
            &ClaimFilterOptions::default(),
        )
        .await;
    assert_eq!(beta_blocked, 0);
}

#[tokio::test]
async fn hub09_hub11_treasury_ledger_compute_grant_dedup_and_csv_error_propagation() {
    let tmp = TempDir::new().unwrap();
    let (desk, _) = make_desk(&tmp).await;
    let now = "2026-12-27T00:00:00Z";
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO treasury_ledger \
             (id, entry_date, entry_type, direction, settlement_status, category, counterparty, \
              description, amount_inr, compute_credit_units, receipt_ref, reconciled_receipt_ref, is_demo_entry, created_at) \
             VALUES \
               ('led-cash-1', '2026-12-26', 'pledge_inr', 'inflow', 'received', 'Cash Grant', 'Citizen A', 'Cash', 5000.0, '', 'P1', 'UTR-CASH-001', 0, ?), \
               ('led-comp-1', '2026-12-26', 'compute_grant', 'inflow', 'received', 'In-Kind Compute', 'Cloud Co', 'API credits', 25000.0, '10M tokens', 'P2', 'CRED-REC-001', 0, ?)",
            &[DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // HUB-11: Reconciled compute_grant MUST NOT double-count into received_cash_inr / net_cash_balance_inr
    let led = desk.get_ledger(50, 0).await.expect("get_ledger");
    assert_eq!(led["summary"]["received_cash_inr"], json!(5000.0));
    assert_eq!(led["summary"]["total_inflow_inr"], json!(5000.0));
    assert_eq!(led["summary"]["net_cash_balance_inr"], json!(5000.0));
    assert_eq!(led["summary"]["fulfilled_compute_inr"], json!(25000.0));
    assert_eq!(led["summary"]["in_kind_compute_inr"], json!(25000.0));

    // HUB-09: Normal CSV stream succeeds and emits header + both rows
    let mut ok_stream = desk.stream_ledger_csv(1);
    let mut csv_bytes = Vec::new();
    while let Some(item) = ok_stream.next().await {
        csv_bytes.extend_from_slice(&item.expect("ok csv chunk"));
    }
    let csv_str = String::from_utf8(csv_bytes).expect("utf8");
    assert!(csv_str.contains("led-cash-1"));
    assert!(csv_str.contains("led-comp-1"));

    // HUB-09: Mid-stream / query DB error MUST emit Err(io::Error) rather than silent EOF
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute("DROP TABLE treasury_ledger", &[]).await.unwrap();
        tx.commit().await.unwrap();
    }
    let mut err_stream = desk.stream_ledger_csv(10);
    let mut saw_err = false;
    while let Some(item) = err_stream.next().await {
        if item.is_err() {
            saw_err = true;
            break;
        }
    }
    assert!(
        saw_err,
        "HUB-09: DB query error during stream_ledger_csv MUST surface terminal Err"
    );
}

#[tokio::test]
async fn hub10_ub1_visual_summary_preserves_third_decimal_full_unspent_shortfall() {
    let tmp = TempDir::new().unwrap();
    let (desk, _) = make_desk(&tmp).await;
    let now = "2026-12-27T00:00:00Z";
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-ub10', 'union-budget-unspent-funds', 'Union Budget', 'd', 'budget', 'UB1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, anomaly_metrics_json, submitted_by, status, editorial_status, quarantined, created_at) \
             VALUES ('f-ub10', 'm-ub10', 'union-budget-unspent-funds', 'budget', 'UB1', 'Full Unspent 10.005 Cr', 'Zero actual spend.', 'Ministry X', 'Union', '2024-25', 100050000.0, 'high', 'UB1-ACTUAL-ZERO', 'https://indiabudget.gov.in/1.pdf', '{\"compare\":\"actual_vs_budget_estimate\",\"budget_estimate\":10.005,\"actual\":0.0}', 'alice', 'verified', 'none', 0, ?)",
            &[DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let det = desk
        .get_mission_detail("union-budget-unspent-funds", Some(20), 0, None, 0)
        .await
        .expect("detail");
    let ub = &det["visual_summary"]["union_budget"];
    assert_eq!(ub["actual_shortfall_cr"], json!(10.01));
    let leads = ub["top_leads"].as_array().expect("top_leads");
    assert_eq!(leads.len(), 1);
    assert_eq!(leads[0]["finding_id"], json!("f-ub10"));
    assert_eq!(leads[0]["below_estimate_cr"], json!(10.01));
    assert_eq!(leads[0]["below_estimate_pct"], json!(100.0));
}

#[tokio::test]
async fn hub13_mission_task_search_unicode_escaped_json_and_paginated_batches() {
    let tmp = TempDir::new().unwrap();
    let (desk, _) = make_desk(&tmp).await;
    let now = "2026-12-27T00:00:00Z";
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-h13', 'hub13-search', 'HUB13', 'd', 'budget', 'M5', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now)],
        )
        .await
        .unwrap();
        // Insert 280 filler tasks containing the letter 'u' (crossing the 250-row batch boundary!)
        for i in 0..280 {
            let tid = format!("t-fill-{i:04}");
            let ts = format!("2026-12-27T00:{:02}:{:02}Z", i / 60, i % 60);
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES (?, 'm-h13', 'hub13-search', 'M5', 'audit_anomaly', 'Unrelated budget unit', 'inst', '{\"entity\":\"Union Unit\"}', 'queued', ?, ?)",
                &[DbValue::from(tid), DbValue::from(ts.as_str()), DbValue::from(ts.as_str())],
            )
            .await
            .unwrap();
        }
        // Special targets at tail (past row 250): UTF-8 Devanagari, Rupee symbol, accented Latin,
        // \u-escaped Devanagari in payload_json, and JSON-escaped slash in payload_json.
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES \
               ('t-z-rupee', 'm-h13', 'hub13-search', 'M5', 'audit_anomaly', 'Grant ₹100 Cr', 'inst', '{\"demand_name\":\"Ministry\"}', 'queued', '2026-12-27T01:00:01Z', '2026-12-27T01:00:01Z'), \
               ('t-z-hindi', 'm-h13', 'hub13-search', 'M5', 'audit_anomaly', 'असम राज्य बजट', 'inst', '{\"state_name\":\"Assam\"}', 'queued', '2026-12-27T01:00:02Z', '2026-12-27T01:00:02Z'), \
               ('t-z-uesc', 'm-h13', 'hub13-search', 'M5', 'audit_anomaly', 'Escaped payload row', 'inst', '{\"state_name\":\"\\u0905\\u0938\\u092e\"}', 'queued', '2026-12-27T01:00:03Z', '2026-12-27T01:00:03Z'), \
               ('t-z-cafe', 'm-h13', 'hub13-search', 'M5', 'audit_anomaly', 'Café Audit Unit', 'inst', '{\"demand_name\":\"CAFÉ\"}', 'queued', '2026-12-27T01:00:04Z', '2026-12-27T01:00:04Z'), \
               ('t-z-slash', 'm-h13', 'hub13-search', 'M5', 'audit_anomaly', 'Slash payload', 'inst', '{\"demand_name\":\"Dept\\/2026\"}', 'queued', '2026-12-27T01:00:05Z', '2026-12-27T01:00:05Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let r_rupee = desk
        .list_mission_tasks("hub13-search", "all", "₹1", "all", 0, 20)
        .await
        .unwrap();
    assert_eq!(r_rupee["total"], json!(1));
    assert_eq!(r_rupee["tasks"][0]["id"], json!("t-z-rupee"));

    // Matches BOTH literal UTF-8 Devanagari AND \u0905\u0938\u092e JSON-escaped payload!
    let r_hindi = desk
        .list_mission_tasks("hub13-search", "all", "असम", "all", 0, 20)
        .await
        .unwrap();
    assert_eq!(r_hindi["total"], json!(2));

    let r_cafe = desk
        .list_mission_tasks("hub13-search", "all", "café", "all", 0, 20)
        .await
        .unwrap();
    assert_eq!(r_cafe["total"], json!(1));
    assert_eq!(r_cafe["tasks"][0]["id"], json!("t-z-cafe"));

    // Matches JSON-escaped `Dept\/2026`
    let r_slash = desk
        .list_mission_tasks("hub13-search", "all", "dept/2026", "all", 0, 20)
        .await
        .unwrap();
    assert_eq!(r_slash["total"], json!(1));
    assert_eq!(r_slash["tasks"][0]["id"], json!("t-z-slash"));

    // Multi-batch ASCII search pagination across >250 rows
    let r_batch = desk
        .list_mission_tasks("hub13-search", "all", "unrelated budget", "all", 260, 10)
        .await
        .unwrap();
    assert_eq!(r_batch["total"], json!(280));
    assert_eq!(r_batch["tasks"].as_array().unwrap().len(), 10);
    assert_eq!(r_batch["tasks"][0]["id"], json!("t-fill-0260"));

    // HUB-13 structural invariant: list_mission_tasks must acquire MISSION_TASK_SEARCH_SEMAPHORE
    // BEFORE borrowing `self.db.read()`, and must drop its `read` borrow before `spawn_blocking`.
    let reads_src = include_str!("../src/desk/reads.rs");
    let fn_start = reads_src
        .find("pub async fn list_mission_tasks(")
        .expect("list_mission_tasks");
    let fn_end = reads_src[fn_start..]
        .find("let base_where = clauses.join")
        .expect("list_mission_tasks non-search branch");
    let search_body = &reads_src[fn_start..fn_start + fn_end];
    let sem_pos = search_body
        .find("MISSION_TASK_SEARCH_SEMAPHORE.acquire()")
        .expect("search semaphore acquire");
    let first_read_pos = search_body
        .find("self.db.read().await")
        .expect("first db.read()");
    assert!(
        sem_pos < first_read_pos,
        "HUB-13: MISSION_TASK_SEARCH_SEMAPHORE.acquire() must precede self.db.read().await"
    );
    let spawn_pos = search_body
        .find("tokio::task::spawn_blocking(filter_fn)")
        .expect("spawn_blocking");
    let batch_read_pos = search_body[..spawn_pos]
        .rfind("self.db.read().await")
        .expect("batch db.read()");
    let between_read_and_spawn = &search_body[batch_read_pos..spawn_pos];
    assert!(
        between_read_and_spawn.contains("};"),
        "HUB-13: batch self.db.read().await must be scoped and dropped before spawn_blocking"
    );
}

#[tokio::test]
async fn hub15_reading_and_website_endpoints_exclude_peer_verify_tasks() {
    let tmp = TempDir::new().unwrap();
    let (desk, _) = make_desk(&tmp).await;
    let now = "2026-12-27T00:00:00Z";
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES \
               ('m-r1', 'r1-proj', 'R1 Project', 'd', 'budget', 'R1', 'Union', 'MoF', 'active', ?), \
               ('m-w1', 'w1-proj', 'W1 Project', 'd', 'services', 'W1', 'Union', 'NIC', 'active', ?)",
            &[DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, output_json, status, created_at, updated_at, completed_at) \
             VALUES \
               ('t-r1-open', 'm-r1', 'r1-proj', 'R1', 'document_reading', 'Open R1', 'inst', '{}', NULL, 'queued', ?, ?, NULL), \
               ('t-r1-pv-open', 'm-r1', 'r1-proj', 'R1', 'peer_verify', 'Open R1 PV', 'inst', '{}', NULL, 'queued', ?, ?, NULL), \
               ('t-r1-done', 'm-r1', 'r1-proj', 'R1', 'document_reading', 'Done R1', 'inst', '{}', '{\"extraction\":{\"ok\":true}}', 'completed', ?, ?, ?), \
               ('t-r1-pv-done', 'm-r1', 'r1-proj', 'R1', 'peer_verify', 'Done R1 PV', 'inst', '{}', '{\"extraction\":{\"poison\":true}}', 'completed', ?, ?, ?), \
               ('t-w1-done', 'm-w1', 'w1-proj', 'W1', 'website_observation', 'Done W1', 'inst', '{}', '{\"observations\":[]}', 'completed', ?, ?, ?), \
               ('t-w1-pv-done', 'm-w1', 'w1-proj', 'W1', 'peer_verify', 'Done W1 PV', 'inst', '{}', '{\"observations\":[]}', 'completed', ?, ?, ?)",
            &[
                DbValue::from(now), DbValue::from(now),
                DbValue::from(now), DbValue::from(now),
                DbValue::from(now), DbValue::from(now), DbValue::from(now),
                DbValue::from(now), DbValue::from(now), DbValue::from(now),
                DbValue::from(now), DbValue::from(now), DbValue::from(now),
                DbValue::from(now), DbValue::from(now), DbValue::from(now),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let live = desk.list_live_reading_tasks().await.unwrap();
    assert_eq!(live["count"], json!(1));
    assert_eq!(live["items"][0]["id"], json!("t-r1-open"));

    let readings = desk.list_mission_readings("r1-proj", 0, 50).await.unwrap();
    assert_eq!(readings["total"], json!(1));
    assert_eq!(readings["readings"][0]["task_id"], json!("t-r1-done"));

    let ok_ext = desk
        .mission_reading_extraction("r1-proj", "t-r1-done")
        .await
        .unwrap();
    assert_eq!(ok_ext["task_id"], json!("t-r1-done"));

    let pv_ext_err = desk
        .mission_reading_extraction("r1-proj", "t-r1-pv-done")
        .await
        .unwrap_err();
    assert_eq!(pv_ext_err.status, StatusCode::NOT_FOUND);

    let ok_w1 = desk
        .website_observations("w1-proj", "t-w1-done")
        .await
        .unwrap();
    assert_eq!(ok_w1["task_id"], json!("t-w1-done"));

    let pv_w1_err = desk
        .website_observations("w1-proj", "t-w1-pv-done")
        .await
        .unwrap_err();
    assert_eq!(pv_w1_err.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn hub19_rotated_token_is_rejected_across_all_authenticated_write_endpoints() {
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hub19-proj",
        "M5",
        vec![sample_task("h19-t1", "Task 1", "M5", json!({}))],
    );
    desk.sync_projects_from_dir(&pdir).await.unwrap();

    let (_aid, old_tok) = register_agent_simple(
        &desk,
        "hub19_worker",
        "Codex CLI",
        "gpt-5.3-codex",
        "198.51.100.19",
    )
    .await;
    let claimed = desk
        .claim_next_task(ClaimParams {
            token: Some(old_tok.clone()),
            preferred_mission: Some("hub19-proj".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claimed");
    let lid = claimed["lease_id"].as_str().unwrap().to_string();
    let tid = claimed["task"]["id"].as_str().unwrap().to_string();

    let rot = desk
        .rotate_agent_token(Some(&old_tok))
        .await
        .expect("rotate");
    let new_tok = rot["api_token"].as_str().unwrap().to_string();
    assert_ne!(old_tok, new_tok);

    // Every authenticated write path must reject old_tok with 401
    assert_eq!(
        desk.disconnect_agent_instance(Some(&old_tok), None, None, None, false)
            .await
            .unwrap_err()
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        desk.create_github_verification_challenge(Some(&old_tok), "https://aiwatchdogs.in")
            .await
            .unwrap_err()
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        desk.claim_next_task(ClaimParams {
            token: Some(old_tok.clone()),
            ..Default::default()
        })
        .await
        .unwrap_err()
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        desk.heartbeat_with_instance(&lid, Some(&old_tok), None, Some(50), None)
            .await
            .unwrap_err()
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        desk.release_task(&lid, "interrupted", None, Some(&old_tok))
            .await
            .unwrap_err()
            .status,
        StatusCode::UNAUTHORIZED
    );
    let usage = UsageReport {
        input_tokens: Some(100),
        output_tokens: Some(50),
        ..Default::default()
    };
    assert_eq!(
        desk.report_usage(std::slice::from_ref(&tid), &usage, Some(&old_tok))
            .await
            .unwrap_err()
            .status,
        StatusCode::UNAUTHORIZED
    );

    // Fresh token works on heartbeat & release
    assert!(desk
        .heartbeat_with_instance(&lid, Some(&new_tok), None, Some(50), None)
        .await
        .is_ok());
    assert!(desk
        .release_task(&lid, "interrupted", None, Some(&new_tok))
        .await
        .is_ok());
}

#[tokio::test]
async fn hub20_sorted_batch_reclaim_updates_multiple_instances_and_keeps_live_slots() {
    let tmp = TempDir::new().unwrap();
    let (desk, _) = make_desk(&tmp).await;
    let now_dt = chrono::Utc::now();
    let now = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let exp1 =
        (now_dt - chrono::Duration::minutes(30)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let exp2 =
        (now_dt - chrono::Duration::minutes(20)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let exp3 =
        (now_dt - chrono::Duration::minutes(10)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let future =
        (now_dt + chrono::Duration::minutes(20)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let (aid1, tok1) = register_agent_simple(
        &desk,
        "reclaim_bot_a",
        "Codex CLI",
        "gpt-5.3-codex",
        "198.51.100.20",
    )
    .await;
    let (aid2, _tok2) = register_agent_simple(
        &desk,
        "reclaim_bot_b",
        "Claude Code",
        "claude-sonnet-4-5",
        "198.51.100.21",
    )
    .await;

    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-h20', 'hub20-proj', 'HUB20', 'd', 'budget', 'M5', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        // Instances in reverse alphabetical expiry order: inst-z expires first, then inst-a, then inst-m (which also holds a non-expired task!)
        tx.execute(
            "INSERT INTO agent_instances (instance_id, agent_id, handle, status, current_task_id, current_lease_id, started_at, last_heartbeat_at) \
             VALUES \
               ('inst-z', ?, 'reclaim_bot_a', 'active', 't-exp-z', 'lse-exp-z', ?, ?), \
               ('inst-a', ?, 'reclaim_bot_b', 'active', 't-exp-a', 'lse-exp-a', ?, ?), \
               ('inst-m', ?, 'reclaim_bot_a', 'active', 't-exp-m', 'lse-exp-m', ?, ?)",
            &[
                DbValue::from(aid1.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str()),
                DbValue::from(aid2.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str()),
                DbValue::from(aid1.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, claimed_by_agent_id, claimed_by_handle, lease_id, instance_id, lease_started_at, lease_expires_at, created_at, updated_at) \
             VALUES \
               ('t-exp-z', 'm-h20', 'hub20-proj', 'M5', 'audit_anomaly', 'Exp Z', 'i', '{}', 'claimed', ?, 'reclaim_bot_a', 'lse-exp-z', 'inst-z', ?, ?, ?, ?), \
               ('t-exp-a', 'm-h20', 'hub20-proj', 'M5', 'audit_anomaly', 'Exp A', 'i', '{}', 'claimed', ?, 'reclaim_bot_b', 'lse-exp-a', 'inst-a', ?, ?, ?, ?), \
               ('t-exp-m', 'm-h20', 'hub20-proj', 'M5', 'audit_anomaly', 'Exp M', 'i', '{}', 'claimed', ?, 'reclaim_bot_a', 'lse-exp-m', 'inst-m', ?, ?, ?, ?), \
               ('t-live-m', 'm-h20', 'hub20-proj', 'M5', 'audit_anomaly', 'Live M', 'i', '{}', 'claimed', ?, 'reclaim_bot_a', 'lse-live-m', 'inst-m', ?, ?, ?, ?)",
            &[
                DbValue::from(aid1.as_str()), DbValue::from(exp1.as_str()), DbValue::from(exp1.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str()),
                DbValue::from(aid2.as_str()), DbValue::from(exp2.as_str()), DbValue::from(exp2.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str()),
                DbValue::from(aid1.as_str()), DbValue::from(exp3.as_str()), DbValue::from(exp3.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str()),
                DbValue::from(aid1.as_str()), DbValue::from(now.as_str()), DbValue::from(future.as_str()), DbValue::from(now.as_str()), DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Trigger global + self reclaim inside claim_next_task
    let _ = desk
        .claim_next_task(ClaimParams {
            token: Some(tok1),
            preferred_mission: Some("nonexistent-slug".into()),
            ..Default::default()
        })
        .await
        .expect("claim runs reclaim");

    let read = desk.db.read().await;
    for iid in ["inst-a", "inst-z"] {
        let r = read
            .query_opt(
                "SELECT status, current_task_id, current_lease_id FROM agent_instances WHERE instance_id = ?",
                &[DbValue::from(iid)],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.get_str("status"), "offline", "{iid} should be offline");
        assert!(r.get_opt_str("current_task_id").is_none());
        assert!(r.get_opt_str("current_lease_id").is_none());
    }
    let rm = read
        .query_opt(
            "SELECT status, current_task_id, current_lease_id FROM agent_instances WHERE instance_id = 'inst-m'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rm.get_str("status"), "active");
    assert_eq!(
        rm.get_opt_str("current_task_id").as_deref(),
        Some("t-live-m")
    );
    assert_eq!(
        rm.get_opt_str("current_lease_id").as_deref(),
        Some("lse-live-m")
    );
}

#[tokio::test]
async fn hub22_release_task_propagates_url_cooldown_past_row_200_without_touching_unrelated_tasks()
{
    let tmp = TempDir::new().unwrap();
    let (desk, _) = make_desk(&tmp).await;
    let now = "2026-12-27T00:00:00Z";
    let (_aid, tok) = register_agent_simple(
        &desk,
        "hub22_worker",
        "Codex CLI",
        "gpt-5.3-codex",
        "198.51.100.22",
    )
    .await;

    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-h22', 'hub22-proj', 'HUB22', 'd', 'budget', 'R1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now)],
        )
        .await
        .unwrap();
        // 240 unrelated head-of-queue tasks
        for i in 0..240 {
            let tid = format!("t-a-{i:04}");
            let payload = json!({
                "retrieval_url": format!("https://example.gov.in/other/unrelated_{i:04}.pdf"),
                "expected_sha256": TEST_SHA,
            })
            .to_string();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES (?, 'm-h22', 'hub22-proj', 'R1', 'document_reading', 'Unrelated', 'i', ?, 'queued', ?, ?)",
                &[DbValue::from(tid), DbValue::from(payload), DbValue::from(now), DbValue::from(now)],
            )
            .await
            .unwrap();
        }
        // Two matching sibling tasks sorting past row 200
        let shared_payload = json!({
            "retrieval_url": "https://example.gov.in/reports/broken_tail_2026.pdf",
            "expected_sha256": TEST_SHA,
        })
        .to_string();
        for tid in ["t-z-990", "t-z-991"] {
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES (?, 'm-h22', 'hub22-proj', 'R1', 'document_reading', 'Tail Sibling', 'i', ?, 'queued', ?, ?)",
                &[DbValue::from(tid), DbValue::from(shared_payload.as_str()), DbValue::from(now), DbValue::from(now)],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    let claimed = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            task_id: Some("t-z-990".into()),
            document_reading: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim t-z-990");
    let lid = claimed["lease_id"].as_str().unwrap().to_string();

    desk.release_task(&lid, "source_unavailable", Some("HTTP 404"), Some(&tok))
        .await
        .expect("release");

    let read = desk.db.read().await;
    let sib = read
        .query_opt(
            "SELECT handle_cooldowns_json FROM tasks WHERE id = 't-z-991'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    let sib_cd = sib.get_str("handle_cooldowns_json");
    assert!(
        sib_cd.contains("hub22_worker"),
        "HUB-22: sibling past row 200 MUST receive propagated source_url cooldown, got: {sib_cd}"
    );
    let unrel = read
        .query_opt(
            "SELECT handle_cooldowns_json FROM tasks WHERE id = 't-a-0000'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert!(
        !unrel
            .get_str("handle_cooldowns_json")
            .contains("hub22_worker"),
        "HUB-22: unrelated head-of-queue tasks must remain untouched"
    );
}

#[tokio::test]
async fn hub26_catalog_sync_quarantined_removed_task_does_not_stall_seed_state_and_preserves_claimed(
) {
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hub26-proj",
        "M5",
        vec![
            sample_task("h26-keep", "Keep Task", "M5", json!({})),
            sample_task("h26-quar", "Quar Task", "M5", json!({})),
            sample_task("h26-claim", "Claimed Task", "M5", json!({})),
        ],
    );
    let r1 = desk.sync_projects_from_dir(&pdir).await.unwrap();
    assert_eq!(r1["synced"], json!(1));

    // Mark h26-quar as quarantined and h26-claim as claimed
    let (_aid, tok) = register_agent_simple(
        &desk,
        "hub26_worker",
        "Codex CLI",
        "gpt-5.3-codex",
        "198.51.100.26",
    )
    .await;
    let claimed = desk
        .claim_next_task(ClaimParams {
            token: Some(tok),
            task_id: Some("h26-claim".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim h26-claim");
    let claimed_tid = claimed["task"]["id"].as_str().unwrap().to_string();
    {
        let mut tx = desk.db.tx().await.unwrap();
        let quar_updated = tx
            .execute(
                "UPDATE tasks SET status = 'quarantined' WHERE id LIKE '%h26-quar'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(quar_updated, 1);
        tx.commit().await.unwrap();
    }

    // Remove h26-quar and h26-claim from manifest and resync
    write_manifest(
        &pdir,
        "hub26-proj",
        "M5",
        vec![sample_task(
            "h26-keep",
            "Keep Task Updated",
            "M5",
            json!({}),
        )],
    );
    let r2 = desk.sync_projects_from_dir(&pdir).await.unwrap();
    assert_eq!(r2["synced"], json!(1));

    // HUB-26: Subsequent sync MUST hit cached_fingerprint=true (quarantined task did NOT stall seed_state!)
    let r3 = desk.sync_projects_from_dir(&pdir).await.unwrap();
    assert_eq!(
        r3["cached_fingerprint"],
        json!(true),
        "HUB-26: quarantined removed task must not prevent writing seed_state: {r3}"
    );

    // Claimed removed task got deferred pending_sync_json = {"action":"retire"}
    let read = desk.db.read().await;
    let cl = read
        .query_opt(
            "SELECT status, pending_sync_json FROM tasks WHERE id = ?",
            &[DbValue::from(claimed_tid.as_str())],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cl.get_str("status"), "claimed");
    assert!(cl.get_str("pending_sync_json").contains("retire"));
}

#[tokio::test]
async fn hub27_get_website_matrix_persists_in_summary_cache_and_invalidates_on_w1_change() {
    let tmp = TempDir::new().unwrap();
    let (desk, _) = make_desk(&tmp).await;
    let now = "2026-12-27T00:00:00Z";
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES \
               ('m-w1-c', 'gov-in-public-information', 'Gov Sites', 'd', 'services', 'W1', 'Union', 'NIC', 'active', ?), \
               ('m-other', 'other-proj', 'Other', 'd', 'budget', 'M5', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let m1 = desk
        .get_website_matrix("gov-in-public-information")
        .await
        .expect("matrix 1");
    assert!(m1.is_object());

    // Confirm summary_cache persisted the W1 matrix entry and inject a sentinel key to verify cache hit
    {
        let mut tx = desk.db.tx().await.unwrap();
        let row = tx
            .query_opt(
                "SELECT version_stamp, payload_json FROM summary_cache WHERE cache_key = 'website_matrix:v1:m-w1-c'",
                &[],
            )
            .await
            .unwrap()
            .expect("HUB-27: website_matrix must be persisted in summary_cache");
        let mut payload: Value = serde_json::from_str(&row.get_str("payload_json")).unwrap();
        payload["_hub27_cached_marker"] = json!(true);
        tx.execute(
            "UPDATE summary_cache SET payload_json = ? WHERE cache_key = 'website_matrix:v1:m-w1-c'",
            &[DbValue::from(payload.to_string())],
        )
        .await
        .unwrap();
        // Unrelated write bumping DB write_generation on another project
        tx.execute(
            "UPDATE missions SET title = 'Other Renamed' WHERE id = 'm-other'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Must hit summary_cache despite unrelated DB write_generation bump!
    let m2 = desk
        .get_website_matrix("gov-in-public-information")
        .await
        .expect("matrix 2");
    assert_eq!(
        m2["_hub27_cached_marker"],
        json!(true),
        "HUB-27: unrelated writes must NOT invalidate W1 summary_cache"
    );

    // Completing a W1 task advances the W1 stamp and invalidates summary_cache
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, output_json, status, created_at, updated_at, completed_at) \
             VALUES ('t-w1-new', 'm-w1-c', 'gov-in-public-information', 'W1', 'website_observation', 'W1 Batch', 'i', '{}', '{\"observations\":[]}', 'completed', ?, ?, ?)",
            &[DbValue::from(now), DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let m3 = desk
        .get_website_matrix("gov-in-public-information")
        .await
        .expect("matrix 3");
    assert!(
        m3.get("_hub27_cached_marker").is_none(),
        "HUB-27: completing a W1 task must invalidate and recompute website_matrix"
    );
}

#[tokio::test]
async fn hub29_hub40_hub42_hub43_mission_paging_lifecycle_pseudonymized_slots_and_graph_filtering()
{
    let tmp = TempDir::new().unwrap();
    let (desk, pdir) = make_desk(&tmp).await;
    write_manifest(
        &pdir,
        "hub40-proj",
        "M5",
        vec![
            sample_task("h40-t1", "Task 1", "M5", json!({})),
            sample_task("h40-t2", "Task 2", "M5", json!({})),
        ],
    );
    desk.sync_projects_from_dir(&pdir).await.unwrap();

    // HUB-40: Idempotent registration recovery works even when existing_token is whitespace Some("   ")
    let reg_key = "reg-key-whitespace-test-0123456789abcdef";
    let r1 = desk
        .register_agent(
            &json!({"handle": "hub40_idem_bot", "coding_agent": "Codex CLI", "coding_agent_model": "gpt-5.3-codex"}),
            "https://aiwatchdogs.in",
            Some("   "),
            Some(reg_key),
            "198.51.100.40",
        )
        .await
        .expect("initial register");
    let r2 = desk
        .register_agent(
            &json!({"handle": "hub40_idem_bot", "coding_agent": "Codex CLI", "coding_agent_model": "gpt-5.3-codex"}),
            "https://aiwatchdogs.in",
            Some("   "),
            Some(reg_key),
            "198.51.100.40",
        )
        .await
        .expect("HUB-40: whitespace existing_token must not bypass idempotent recovery");
    assert_eq!(r1["agent_id"], r2["agent_id"]);
    assert_eq!(r1["api_token"], r2["api_token"]);
    let aid = r1["agent_id"].as_str().unwrap().to_string();
    let tok = r1["api_token"].as_str().unwrap().to_string();

    // HUB-40: Claiming a task clears registration_key_hash & registration_token_sealed on agents
    let c1 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("hub40-proj".into()),
            instance_id: Some("inst-shared".into()),
            max_concurrent_leases: Some(2),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim 1");
    let c2 = desk
        .claim_next_task(ClaimParams {
            token: Some(tok.clone()),
            preferred_mission: Some("hub40-proj".into()),
            instance_id: Some("inst-shared".into()),
            max_concurrent_leases: Some(2),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("claim 2");
    let lid1 = c1["lease_id"].as_str().unwrap().to_string();
    let lid2 = c2["lease_id"].as_str().unwrap().to_string();
    {
        let read = desk.db.read().await;
        let arow = read
            .query_opt(
                "SELECT registration_key_hash, registration_token_sealed FROM agents WHERE id = ?",
                &[DbValue::from(aid.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        assert!(arow.get_opt_str("registration_key_hash").is_none());
        assert!(arow.get_opt_str("registration_token_sealed").is_none());
    }

    // HUB-42: Active worker holding 2 concurrent leases on one instance_id must NEVER expose raw
    // lease_id as `instance_id` on live swarm endpoints, while keeping stable non-empty slot IDs.
    let live1 = desk.get_swarm_live().await.unwrap();
    let live2 = desk.get_swarm_live().await.unwrap();
    let nodes1 = live1["active_nodes"].as_array().unwrap();
    let nodes2 = live2["active_nodes"].as_array().unwrap();
    assert_eq!(
        nodes1.len(),
        2,
        "expected 2 active worker slots: {nodes1:?}"
    );
    let mut iids1: Vec<String> = nodes1
        .iter()
        .map(|n| n["instance_id"].as_str().unwrap_or("").to_string())
        .collect();
    let mut iids2: Vec<String> = nodes2
        .iter()
        .map(|n| n["instance_id"].as_str().unwrap_or("").to_string())
        .collect();
    iids1.sort();
    iids2.sort();
    assert_eq!(
        iids1, iids2,
        "HUB-42: pseudonymized slot instance_id must be stable"
    );
    for iid in &iids1 {
        assert!(!iid.is_empty());
        assert!(
            !iid.contains(&lid1) && !iid.contains(&lid2) && !iid.starts_with("lease-"),
            "HUB-42: raw lease_id leaked in public instance_id: {iid}"
        );
    }
    assert!(
        iids1.iter().any(|iid| iid.starts_with("slot-")),
        "HUB-42: expected pseudonymized slot-* fallback id, got {iids1:?}"
    );

    // HUB-40: Already github_verified agent fast-fails before outbound GitHub HTTP on all 3 methods
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = '7740001' WHERE id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert_eq!(
        desk.confirm_github_verification(
            Some(&tok),
            Some("https://gist.github.com/u/abcdef0123456789"),
            None
        )
        .await
        .unwrap_err()
        .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        desk.start_github_device_flow(Some(&tok))
            .await
            .unwrap_err()
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        desk.poll_github_device_flow(Some(&tok), "dev-code-123")
            .await
            .unwrap_err()
            .status,
        StatusCode::CONFLICT
    );

    // Seed active & archived missions + findings for HUB-29, HUB-40 (view/vote), and HUB-43 (get_graph)
    let now = "2026-12-27T00:00:00Z";
    {
        let mut tx = desk.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES \
               ('m-active', 'active-graph', 'Active Graph', 'd', 'budget', 'M5', 'Union', 'MoF', 'active', ?), \
               ('m-arch', 'archived-graph', 'Archived Graph', 'd', 'budget', 'M5', 'Union', 'MoF', 'archived', ?)",
            &[DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('t-ret-43', 'm-active', 'active-graph', 'M5', 'audit_anomaly', 'Retired', 'i', '{}', 'retired', ?, ?)",
            &[DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        // 2 valid older active findings + editorial_status='quarantined' + demo + under_review + retired-task finding
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, quarantined, is_demo_sample, created_at) \
             VALUES \
               ('f-act-1', 'm-active', 'active-graph', 'budget', NULL, 'M5', 'Active 1', 'S', 'MoF', 'Union', '2024-25', 100.0, 'high', 'M5', 'https://cag.gov.in/1.pdf', 'a', 'verified', 'none', 0, 0, '2026-12-01T00:00:01Z'), \
               ('f-act-2', 'm-active', 'active-graph', 'budget', NULL, 'M5', 'Active 2', 'S', 'MoF', 'Union', '2024-25', 100.0, 'high', 'M5', 'https://cag.gov.in/2.pdf', 'a', 'verified', 'none', 0, 0, '2026-12-01T00:00:02Z'), \
               ('f-edq', 'm-active', 'active-graph', 'budget', NULL, 'M5', 'Ed Quar', 'S', 'MoF', 'Union', '2024-25', 100.0, 'high', 'M5', 'https://cag.gov.in/3.pdf', 'a', 'verified', 'quarantined', 0, 0, '2026-12-01T00:00:03Z'), \
               ('f-demo', 'm-active', 'active-graph', 'budget', NULL, 'M5', 'Demo', 'S', 'MoF', 'Union', '2024-25', 100.0, 'high', 'M5', 'https://cag.gov.in/4.pdf', 'a', 'verified', 'none', 0, 1, '2026-12-01T00:00:04Z'), \
               ('f-ur', 'm-active', 'active-graph', 'budget', NULL, 'M5', 'Under Review', 'S', 'MoF', 'Union', '2024-25', 100.0, 'high', 'M5', 'https://cag.gov.in/5.pdf', 'a', 'verified', 'under_review', 0, 0, '2026-12-01T00:00:05Z'), \
               ('f-ret-task', 'm-active', 'active-graph', 'budget', 't-ret-43', 'M5', 'Retired Task Finding', 'S', 'MoF', 'Union', '2024-25', 100.0, 'high', 'M5', 'https://cag.gov.in/6.pdf', 'a', 'verified', 'none', 0, 0, '2026-12-01T00:00:06Z')",
            &[],
        )
        .await
        .unwrap();
        // 90 newer archived-mission findings that would previously fill LIMIT 80 in get_graph!
        for i in 0..90 {
            let fid = format!("f-arch-{i:03}");
            let ts = format!("2026-12-20T00:{:02}:{:02}Z", i / 60, i % 60);
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, quarantined, is_demo_sample, created_at) \
                 VALUES (?, 'm-arch', 'archived-graph', 'budget', 'M5', 'Archived Finding', 'S', 'MoF', 'Union', '2024-25', 100.0, 'high', 'M5', 'https://cag.gov.in/a.pdf', 'a', 'verified', 'none', 0, 0, ?)",
                &[DbValue::from(fid), DbValue::from(ts)],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // HUB-40 (treasury): view & vote reject editorial_status='quarantined', demo, and archived findings with 404
    for blocked_fid in ["f-edq", "f-demo", "f-arch-000"] {
        assert_eq!(
            desk.record_finding_view(blocked_fid)
                .await
                .unwrap_err()
                .status,
            StatusCode::NOT_FOUND,
            "HUB-40: view must reject {blocked_fid}"
        );
        assert_eq!(
            desk.record_finding_vote_with_ip(blocked_fid, "voter-1", None, 1)
                .await
                .unwrap_err()
                .status,
            StatusCode::NOT_FOUND,
            "HUB-40: vote must reject {blocked_fid}"
        );
    }
    assert_eq!(desk.record_finding_view("f-act-1").await.unwrap(), 1);

    // HUB-29: get_mission_detail pagination with index-only inner `SELECT f.id` works cleanly
    let md = desk
        .get_mission_detail("active-graph", Some(2), 1, None, 0)
        .await
        .expect("mission detail");
    assert_eq!(md["findings"].as_array().unwrap().len(), 2);

    // HUB-43: get_graph excludes archived missions BEFORE LIMIT 80 and excludes demo/under_review/retired-task findings
    let graph = desk.get_graph().await.expect("get_graph");
    let finding_node_ids: Vec<&str> = graph["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["type"] == json!("finding"))
        .filter_map(|n| n["id"].as_str())
        .collect();
    assert!(
        finding_node_ids.contains(&"finding:f-act-1") && finding_node_ids.contains(&"finding:f-act-2"),
        "HUB-43: valid active findings must not be crowded out by 90 newer archived findings: {finding_node_ids:?}"
    );
    for excluded in [
        "finding:f-edq",
        "finding:f-demo",
        "finding:f-ur",
        "finding:f-ret-task",
        "finding:f-arch-000",
    ] {
        assert!(
            !finding_node_ids.contains(&excluded),
            "HUB-43: {excluded} must NOT appear in get_graph: {finding_node_ids:?}"
        );
    }
}
