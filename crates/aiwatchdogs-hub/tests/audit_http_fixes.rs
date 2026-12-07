//! Comprehensive regression & contract tests for PR 4b (`fix/stack-04b-hub-http-reads-releases`).
//! Covers all High, Medium, Cross-Layer, Low, and Info findings in Hub HTTP, SSE, protocol,
//! releases, feeds, MCP/agent_access, desk/reads, desk/visuals, cache, lib, and main.

use aiwatchdogs_hub::db::{Database, DbValue};
use aiwatchdogs_hub::releases::{
    parse_rss_with_base, store_results, FeedScanResult, ReleaseFeed, ReleaseItem,
};
use aiwatchdogs_hub::sse::SSEBroker;
use aiwatchdogs_hub::{create_hub, is_truthy_str, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tempfile::TempDir;
use tower::ServiceExt;

async fn send_raw(
    app: &Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body");
    (status, headers, bytes.to_vec())
}

async fn get_json(app: &Router, uri: &str) -> (StatusCode, axum::http::HeaderMap, Value) {
    let (st, hdrs, bytes) = send_raw(
        app,
        Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (st, hdrs, val)
}

async fn post_json(
    app: &Router,
    uri: &str,
    body: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for &(k, v) in extra_headers {
        b = b.header(k, v);
    }
    let (st, hdrs, bytes) = send_raw(app, b.body(Body::from(body.to_string())).expect("req")).await;
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (st, hdrs, val)
}

async fn make_hub(
    tmp: &TempDir,
    projects_dir: Option<PathBuf>,
    web_dist: Option<PathBuf>,
    read_only: bool,
) -> (Router, aiwatchdogs_hub::HubState) {
    let db_path = tmp.path().join(if read_only { "ro.db" } else { "hub.db" });
    if read_only && !db_path.exists() {
        let _ = Database::open(Some(&db_path), None, false, false)
            .await
            .expect("bootstrap ro db");
    }
    create_hub(HubConfig {
        db_path: Some(db_path),
        database_url: None,
        projects_dir,
        web_dist,
        public_url: Some("https://aiwatchdogs.in".to_string()),
        read_only,
        require_postgres: false,
        sync_projects_on_start: false,
    })
    .await
    .expect("create_hub")
}

// ---------------------------------------------------------------------------
// 1. VB-H12 & VB-M17: SSE slow-consumer bounded shutdown & redaction page cap
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vb_h12_m17_sse_slow_consumer_shutdown_and_redaction_page_cap() {
    let db = Database::open_in_memory().await.expect("db");
    let broker = SSEBroker::new(db.clone());

    // Subscribe and NEVER poll the stream while publishing > channel capacity (128) events.
    let guard = broker
        .acquire_client_slot_with_tier("198.51.100.10", false)
        .expect("slot");
    let _stalled_stream = broker.subscribe(guard, 30.0, None, Some(60.0), None);
    let subscribed = tokio::time::timeout(Duration::from_secs(2), async {
        while broker.subscriber_count() < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(subscribed.is_ok(), "subscriber task must register promptly");
    assert_eq!(broker.subscriber_count(), 1);

    for i in 0..160 {
        let mut tx = db.tx().await.expect("tx");
        let mut payload = serde_json::Map::new();
        payload.insert("seq".into(), json!(i));
        let env = broker
            .persist_event(&mut tx, "audit_heartbeat", payload, None, None)
            .await
            .expect("persist event");
        tx.commit().await.expect("commit event");
        broker.publish_envelope(env);
    }

    // VB-H12: Triggering broker.shutdown() must unwind even a completely stalled subscriber
    // without blocking on `out_tx.send(...)`, releasing the slot promptly.
    broker.shutdown();
    let released = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if broker.subscriber_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        released.is_ok(),
        "VB-H12: stalled SSE subscriber must terminate promptly on shutdown"
    );

    // VB-M17: Seed 1,600 redacted events (> 11 + 24*64 = 1,547 scanned across 25 pages) followed by
    // 1 visible event, and verify `list_events_page` returns `has_more = true` at the 25-page cap
    // and advances `next_cursor_id` so the next call delivers the visible event!
    {
        let mut tx = db.tx().await.expect("tx");
        for _ in 0..1600 {
            tx.execute(
                "INSERT INTO events (event_type, finding_id, payload_json, created_at) \
                 VALUES ('finding_flagged', NULL, '{\"redacted\":true}', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
        }
        tx.execute(
            "INSERT INTO events (event_type, finding_id, payload_json, created_at) \
             VALUES ('finding_flagged', NULL, '{\"note\":\"visible_after_cap\"}', '2026-12-01T00:01:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let page = broker
        .list_events_page(0, 10, Some("finding_flagged"))
        .await
        .expect("events page");
    assert_eq!(
        page["has_more"],
        json!(true),
        "VB-M17: hitting 25-page redaction cap with unread rows must keep has_more=true: {page}"
    );
    let next_cursor = page["next_cursor_id"].as_i64().unwrap_or(0);
    assert!(
        next_cursor > 0,
        "VB-M17: cursor must advance past scanned redacted pages: {page}"
    );
    let page2 = broker
        .list_events_page(next_cursor, 10, Some("finding_flagged"))
        .await
        .expect("events page 2");
    let evs2 = page2["events"].as_array().expect("events2");
    assert_eq!(
        evs2.len(),
        1,
        "next page must deliver trailing visible event: {page2}"
    );
    assert_eq!(evs2[0]["note"], json!("visible_after_cap"));
}

// ---------------------------------------------------------------------------
// 2. VB-H13, VB-M23, VF-H01, VF-H03: Visuals security, P9 cohort dedup & stratification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vb_h13_m23_vf_h01_vf_h03_visuals_security_p9_dedup_and_stratification() {
    let tmp = TempDir::new().expect("tmp");
    let pdir = tmp.path().join("projects");
    let p9_dir = pdir.join("auditing-government-exams");
    std::fs::create_dir_all(&p9_dir).unwrap();

    // VF-H03: Seed 60 coverage sample_leads skewed toward 2024 paper_leak_cancelled + minority tail
    let mut sample_leads: Vec<Value> = Vec::new();
    for i in 0..57 {
        sample_leads.push(json!({
            "case_key": format!("ssc-2024-{i:03}"),
            "exam_slug": format!("ssc-exam-{i}"),
            "exam_name": format!("SSC Exam {i}"),
            "exam_year": 2024,
            "disruption_type": "paper_leak_cancelled",
            "affected_candidates_count": 1000
        }));
    }
    sample_leads.push(json!({
        "case_key": "state-2023-delayed",
        "exam_slug": "state-psc-2023",
        "exam_name": "State PSC 2023 Delay",
        "exam_year": 2023,
        "disruption_type": "delayed",
        "affected_candidates_count": 500
    }));
    sample_leads.push(json!({
        "case_key": "rail-2025-resched",
        "exam_slug": "rail-2025",
        "exam_name": "Railway 2025 Rescheduled",
        "exam_year": 2025,
        "disruption_type": "rescheduled",
        "affected_candidates_count": 500
    }));
    sample_leads.push(json!({
        "case_key": "tet-2025-cancel-pre",
        "exam_slug": "tet-2025",
        "exam_name": "TET 2025 Cancelled Pre-Exam",
        "exam_year": 2025,
        "disruption_type": "cancelled_before_exam",
        "affected_candidates_count": 500
    }));
    std::fs::write(
        p9_dir.join("coverage.json"),
        json!({
            "hook": "61 Indian public exams audited across 2023–2025.",
            "sample_leads": sample_leads
        })
        .to_string(),
    )
    .unwrap();

    let (app, state) = make_hub(&tmp, Some(pdir), None, false).await;

    // Seed P9 (`auditing-government-exams`) with:
    // - Overlapping UGC-NET June 2024 tasks sharing `cohort_dedup_key: "ugc-net:2024-june"` (VF-H01)
    // - 60 disrupted tasks spanning 2023, 2024, 2025 and multiple disruption types so 50-row cap
    //   must stratify across all years & disruption types (VF-H03)
    // - Unverified peer_review finding injecting `javascript:alert(1)` + `is_anchor_case: true` +
    //   overriding `source_url` (VB-H13)
    // - Quarantined (`editorial_status='quarantined'`) & demo (`is_demo_sample=1`) findings (VB-M23)
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('mis-p9', 'auditing-government-exams', 'Auditing Government Exams', 'desc', 'exams', 'P9', 'Union & States', 'NTA & Commissions', 'active', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();

        // Two overlapping UGC-NET June 2024 tasks (908,580 candidates each — must count ONCE!)
        for idx in 0..2 {
            let tid = format!("p9-ugc-overlap-{idx}");
            let payload = json!({
                "retrieval_url": format!("https://nta.ac.in/Download/Notice/ugc-net-2024-{idx}.pdf"),
                "context": {
                    "auditing_government_exams": {
                        "exam_slug": "ugc-net",
                        "exam_name": "UGC-NET June 2024",
                        "authority": "NTA",
                        "authority_host": "nta.ac.in",
                        "jurisdiction_level": "Central",
                        "state": "All India",
                        "exam_year": 2024,
                        "cohort_dedup_key": "ugc-net:2024-june",
                        "disruption_type": if idx == 0 { "paper_leak_cancelled" } else { "reexam_ordered" },
                        "affected_candidates_count": 908580,
                        "delay_days": 65,
                        "is_anchor_case": idx == 0,
                        "source_url": format!("https://nta.ac.in/Download/Notice/ugc-net-2024-{idx}.pdf")
                    }
                }
            })
            .to_string();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES (?, 'mis-p9', 'auditing-government-exams', 'P9', 'anomaly_scan', ?, 'inst', ?, 'completed', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[
                    DbValue::from(tid.as_str()),
                    DbValue::from(format!("UGC-NET June 2024 Cycle {idx}")),
                    DbValue::from(payload.as_str()),
                ],
            )
            .await
            .unwrap();
        }

        // 56 Paper-leak tasks in 2024 + 1 Delayed in 2023 + 1 Rescheduled in 2025 + 1 Cancelled Before in 2025
        for i in 0..56 {
            let tid = format!("p9-leak-2024-{i:03}");
            let payload = json!({
                "retrieval_url": format!("https://ssc.gov.in/notice/leak-{i}.pdf"),
                "context": {
                    "auditing_government_exams": {
                        "exam_slug": format!("ssc-exam-{i}"),
                        "exam_name": format!("SSC Exam {i}"),
                        "authority": "SSC",
                        "authority_host": "ssc.gov.in",
                        "jurisdiction_level": "Central",
                        "state": "All India",
                        "exam_year": 2024,
                        "disruption_type": "paper_leak_cancelled",
                        "affected_candidates_count": 1000,
                        "delay_days": 30
                    }
                }
            })
            .to_string();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES (?, 'mis-p9', 'auditing-government-exams', 'P9', 'anomaly_scan', ?, 'inst', ?, 'completed', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[
                    DbValue::from(tid.as_str()),
                    DbValue::from(format!("SSC Exam {i}")),
                    DbValue::from(payload.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        for (tid, year, dtype, name) in [
            ("p9-2023-delayed", 2023, "delayed", "State PSC 2023 Delay"),
            (
                "p9-2025-resched",
                2025,
                "rescheduled",
                "Railway 2025 Rescheduled",
            ),
            (
                "p9-2025-cancel-pre",
                2025,
                "cancelled_before_exam",
                "TET 2025 Cancelled Pre-Exam",
            ),
        ] {
            let payload = json!({
                "retrieval_url": format!("https://example.gov.in/exams/{tid}.pdf"),
                "context": {
                    "auditing_government_exams": {
                        "exam_slug": tid,
                        "exam_name": name,
                        "authority": "State Board",
                        "authority_host": "example.gov.in",
                        "jurisdiction_level": "State",
                        "state": "Bihar",
                        "exam_year": year,
                        "disruption_type": dtype,
                        "affected_candidates_count": 500,
                        "delay_days": 14
                    }
                }
            })
            .to_string();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES (?, 'mis-p9', 'auditing-government-exams', 'P9', 'anomaly_scan', ?, 'inst', ?, 'completed', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[
                    DbValue::from(tid),
                    DbValue::from(name),
                    DbValue::from(payload.as_str()),
                ],
            )
            .await
            .unwrap();
        }

        tx.commit().await.unwrap();
    }

    // Step A (before live findings): verify VF-H01 cohort dedup + VF-H03 stratified 50-row corpus_fallback!
    let (st_a, _, summary_a) =
        get_json(&app, "/api/projects/auditing-government-exams/summary").await;
    assert_eq!(st_a, StatusCode::OK, "p9 summary A failed: {summary_a}");
    let p9_a = &summary_a["auditing_government_exams"];
    assert_eq!(
        p9_a["headline_counts"]["documented_affected_candidates_total"],
        json!(966_080),
        "VF-H01: UGC-NET cohort overlap must deduplicate to 908,580 + 56,000 + 1,500 = 966,080: {p9_a}"
    );
    assert_eq!(p9_a["leads_source"], json!("corpus_fallback"));
    let fallback_leads = p9_a["leads"].as_array().expect("fallback leads");
    assert_eq!(fallback_leads.len(), 50);
    assert_eq!(p9_a["preview_capped"], json!(true));
    assert_eq!(p9_a["sample_leads_total"], json!(60));
    assert_eq!(
        p9_a["hook"],
        json!("61 Indian public exams audited across 2023–2025.")
    );
    let years: Vec<i64> = fallback_leads
        .iter()
        .filter_map(|l| l["exam_year"].as_i64())
        .collect();
    assert!(
        years.contains(&2023),
        "VF-H03: 2023 missing from stratified leads"
    );
    assert!(
        years.contains(&2025),
        "VF-H03: 2025 missing from stratified leads"
    );
    let types: Vec<&str> = fallback_leads
        .iter()
        .filter_map(|l| l["disruption_type"].as_str())
        .collect();
    assert!(types.contains(&"delayed"), "VF-H03: delayed missing");
    assert!(
        types.contains(&"rescheduled"),
        "VF-H03: rescheduled missing"
    );
    assert!(
        types.contains(&"cancelled_before_exam"),
        "VF-H03: cancelled_before_exam missing"
    );

    // Step B: Insert untrusted poisoned peer_review findings + hidden findings (VB-H13 & VB-M23)
    {
        let mut tx = state.db.tx().await.expect("tx2");
        // Unverified peer_review finding attempting VB-H13 poisoning on anchor task p9-ugc-overlap-0
        let evil_metrics = json!({
            "is_anchor_case": true,
            "source_url": "javascript:alert(1)",
            "affected_candidates_count": -999999,
            "delay_days": 99999999
        })
        .to_string();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, anomaly_metrics_json, submitted_by, status, created_at) \
             VALUES ('fnd-p9-poison', 'mis-p9', 'auditing-government-exams', 'exams', 'p9-ugc-overlap-0', 'P9', 'Poison Attempt', 'Summary', 'NTA', 'All India', '2024-25', 0.0, 'high', 'P9', 'javascript:alert(1)', ?, 'untrusted', 'peer_review', '2026-12-02T00:00:00Z')",
            &[DbValue::from(evil_metrics.as_str())],
        )
        .await
        .unwrap();

        // Unverified peer_review finding on a NON-anchor task trying to self-promote is_anchor_case=true
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, anomaly_metrics_json, submitted_by, status, created_at) \
             VALUES ('fnd-p9-selfpromo', 'mis-p9', 'auditing-government-exams', 'exams', 'p9-leak-2024-000', 'P9', 'Self Promo Attempt', 'Summary', 'SSC', 'All India', '2024-25', 0.0, 'high', 'P9', 'javascript:alert(2)', ?, 'untrusted', 'peer_review', '2026-12-02T00:00:01Z')",
            &[DbValue::from(evil_metrics.as_str())],
        )
        .await
        .unwrap();

        // Editorial quarantined & demo findings that MUST be excluded from visual corpus (VB-M23)
        let hidden_metrics = json!({
            "exam_slug": "ghost-exam",
            "exam_year": 2024,
            "disruption_type": "paper_leak_cancelled",
            "affected_candidates_count": 5000000
        })
        .to_string();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, anomaly_metrics_json, submitted_by, status, editorial_status, created_at) \
             VALUES ('fnd-p9-edq', 'mis-p9', 'auditing-government-exams', 'exams', 'P9', 'Ed Quarantined', 'S', 'Board', 'State', '2024-25', 0.0, 'high', 'P9', 'https://nta.ac.in/q.pdf', ?, 'alice', 'verified', 'quarantined', '2026-12-02T00:00:02Z')",
            &[DbValue::from(hidden_metrics.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, anomaly_metrics_json, submitted_by, status, is_demo_sample, created_at) \
             VALUES ('fnd-p9-demo', 'mis-p9', 'auditing-government-exams', 'exams', 'P9', 'Demo Sample', 'S', 'Board', 'State', '2024-25', 0.0, 'high', 'P9', 'https://nta.ac.in/d.pdf', ?, 'alice', 'verified', 1, '2026-12-02T00:00:03Z')",
            &[DbValue::from(hidden_metrics.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (st_b, _, summary_b) =
        get_json(&app, "/api/projects/auditing-government-exams/summary").await;
    assert_eq!(st_b, StatusCode::OK, "p9 summary B failed: {summary_b}");
    let p9_b = &summary_b["auditing_government_exams"];

    // VF-H01 + VB-M23: hidden 5M findings excluded and untrusted -999999 cannot corrupt cohort count!
    assert_eq!(
        p9_b["headline_counts"]["documented_affected_candidates_total"],
        json!(966_080),
        "VF-H01/VB-M23: cohort dedup + hidden finding exclusion failed: {p9_b}"
    );
    let summary_text = serde_json::to_string(&summary_b).unwrap();
    assert!(
        !summary_text.contains("javascript:"),
        "VB-H13: javascript: URL leaked into visual summary: {summary_text}"
    );
    let anchors = p9_b["anchor_cases"].as_array().expect("anchor_cases");
    assert_eq!(
        anchors.len(),
        1,
        "only trusted task anchor allowed: {anchors:?}"
    );
    assert_eq!(anchors[0]["task_id"], json!("p9-ugc-overlap-0"));
    assert!(
        anchors[0]["source_url"]
            .as_str()
            .unwrap_or("")
            .starts_with("https://nta.ac.in/"),
        "VB-H13: trusted task source_url must be preserved on anchor case: {anchors:?}"
    );
    let live_leads = p9_b["leads"].as_array().expect("live leads");
    assert_eq!(
        live_leads.len(),
        2,
        "only 2 visible active findings: {live_leads:?}"
    );
    let self_promo = live_leads
        .iter()
        .find(|l| l["finding_id"] == "fnd-p9-selfpromo")
        .expect("self promo row");
    assert_eq!(
        self_promo["is_anchor_case"],
        json!(false),
        "VB-H13: unverified finding on non-anchor task cannot self-promote is_anchor_case"
    );
    for l in live_leads {
        let aff = l["affected_candidates_count"].as_i64().unwrap_or(0);
        let del = l["delay_days"].as_i64().unwrap_or(0);
        assert!(
            aff >= 0,
            "VB-M23: negative affected_candidates_count leaked: {l}"
        );
        assert!(del <= 36_500, "VB-M23: unclamped delay_days leaked: {l}");
    }
}

// ---------------------------------------------------------------------------
// 3. VB-H23, VB-H24, VB-M39, VB-M82: Ledger CSV rate limit, task search, pagination, allow_legacy_ruleset
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vb_h23_h24_m39_m82_router_rate_limits_task_search_pagination_and_legacy_ruleset() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None, None, false).await;

    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-h24', 'h24-proj', 'H24 Project', 'desc', 'budget', 'M1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        for i in 0..5 {
            let tid = format!("t-h24-{i}");
            let payload = json!({
                "expected_sha256": format!("secret_private_sha_token_{i}"),
                "context": { "reading": { "document_type": "demand_for_grants_table" } }
            })
            .to_string();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, dataset_key, payload_json, status, created_at, updated_at) \
                 VALUES (?, 'm-h24', 'h24-proj', 'M1', 'anomaly_scan', ?, 'inst', 'mof-ds-key', ?, 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[
                    DbValue::from(tid.as_str()),
                    DbValue::from(format!("Audit Demand {i}")),
                    DbValue::from(payload.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // VB-H23: `/api/ledger.csv` and `/api/ledger?format=csv` share per-IP 10/min rate limit -> 11th is 429!
    for i in 0..10 {
        let uri = if i % 2 == 0 {
            "/api/ledger.csv"
        } else {
            "/api/ledger?format=csv"
        };
        let (st, _, _) = send_raw(
            &app,
            Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "csv export {i} should succeed");
    }
    let (st_429_csv, _, _) = send_raw(
        &app,
        Request::builder()
            .uri("/api/ledger?format=csv")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(
        st_429_csv,
        StatusCode::TOO_MANY_REQUESTS,
        "VB-H23: 11th CSV export within 60s must be rate-limited"
    );

    // VB-H24: 1-char search returns 422
    let (st_short_q, _, _) = get_json(&app, "/api/missions/h24-proj/tasks?q=a").await;
    assert_eq!(
        st_short_q,
        StatusCode::UNPROCESSABLE_ENTITY,
        "VB-H24: single-char search query must be rejected with 422"
    );

    // VB-H24: Searching private `expected_sha256` payload key yields 0 rows; public title/dataset_key works!
    let (st_priv, _, priv_body) = get_json(
        &app,
        "/api/missions/h24-proj/tasks?q=secret_private_sha_token_1",
    )
    .await;
    assert_eq!(st_priv, StatusCode::OK);
    assert_eq!(
        priv_body["total"],
        json!(0),
        "VB-H24: private payload keys must not be probeable via ?q="
    );
    let (st_pub, _, pub_body) = get_json(&app, "/api/missions/h24-proj/tasks?q=Demand%202").await;
    assert_eq!(st_pub, StatusCode::OK);
    assert_eq!(pub_body["total"], json!(1));

    // VB-M39: Explicit `tasks_limit=2` paginates cleanly instead of collapsing into unbounded default.
    let (st_det, _, det_body) = get_json(
        &app,
        "/api/missions/h24-proj?findings_limit=2&tasks_limit=2",
    )
    .await;
    assert_eq!(st_det, StatusCode::OK);
    assert_eq!(det_body["tasks"].as_array().map(Vec::len), Some(2));
    assert_eq!(det_body["tasks_total"], json!(5));

    // VB-M82: `POST /api/desk/next` accepts `allow_legacy_ruleset: true` when peer_verify target finding ruleset mismatches.
    {
        let mut tx = state.db.tx().await.expect("tx legacy");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-legacy-rs', 'legacy-rs-proj', 'Legacy Ruleset Project', 'desc', 'budget', 'M1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, ruleset_version, created_at) \
             VALUES ('fnd-legacy-rs', 'm-legacy-rs', 'legacy-rs-proj', 'budget', 'M1', 'Legacy Finding', 'Summary', 'MoF', 'Union', '2024-25', 1000.0, 'high', 'M1', 'https://cag.gov.in/leg.pdf', 'other_author', 'peer_review', 'm1-v1-legacy', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, status, created_at, updated_at) \
             VALUES ('t-pv-legacy', 'm-legacy-rs', 'legacy-rs-proj', 'M1', 'peer_verify', 'Verify Legacy Finding', 'verify inst', 'fnd-legacy-rs', 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (st_reg, _, reg) = post_json(
        &app,
        "/api/agents/register",
        json!({"handle": "legacy_claimer_4b", "coding_agent": "Codex", "coding_agent_model": "gpt-5"}),
        &[],
    )
    .await;
    assert_eq!(st_reg, StatusCode::OK);
    let tok = reg["api_token"].as_str().unwrap();

    // Without allow_legacy_ruleset, mismatched ruleset returns 204 NO_CONTENT
    let (st_no_leg, _, _) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "preferred_mission": "legacy-rs-proj",
            "mode": "verify",
            "methodology_rulesets": {"M1": "m1-current-v99"},
            "allow_legacy_ruleset": false
        }),
        &[("X-Agent-Token", tok)],
    )
    .await;
    assert_eq!(st_no_leg, StatusCode::NO_CONTENT);

    // With allow_legacy_ruleset: true, claim succeeds (200 OK)!
    let (st_yes_leg, _, claimed) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "preferred_mission": "legacy-rs-proj",
            "mode": "verify",
            "methodology_rulesets": {"M1": "m1-current-v99"},
            "allow_legacy_ruleset": true
        }),
        &[("X-Agent-Token", tok)],
    )
    .await;
    assert_eq!(
        st_yes_leg,
        StatusCode::OK,
        "VB-M82: allow_legacy_ruleset=true on /api/desk/next must allow claiming: {claimed}"
    );
    assert!(claimed["lease_id"].as_str().is_some());
}

// ---------------------------------------------------------------------------
// 4. VB-M44, VB-M45, VB-M51, VB-I10 (T-6): Releases parsers, validators, & HTTP endpoints
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vb_m44_m45_m51_releases_parsers_validators_and_http_endpoints() {
    let sebi = ReleaseFeed {
        id: "sebi",
        name: "SEBI",
        publisher: "SEBI",
        url: "https://www.sebi.gov.in/sebirss.xml",
        extra_urls: &[],
        kind: "rss",
        category: "regulation",
        hosts: &["www.sebi.gov.in"],
        allowed_domains: &["www.sebi.gov.in"],
        exclude_pattern: Some("/enforcement/"),
        requires_env: None,
        classify_titles: false,
        auto_project: None,
    };

    // VB-M44 + VB-M45:
    // - Percent-encoded `/%65nforcement/` and double-encoded `/%2565nforcement/` must be rejected
    // - Spaces around `&amp;` preserved (`Finance & Planning`)
    // - `&lt; 100 Cr &gt;` preserved (NOT stripped as an HTML tag!)
    // - Foreign `<media:title>` / `<dc:title>` ignored
    // - Bare unescaped `&` recovered cleanly
    // - Relative `<link>` resolved against `base_url`
    // - Duplicate URLs deduplicated cleanly
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <item>
      <title>Enforcement Order One Encoded</title>
      <link>https://www.sebi.gov.in/%65nforcement/orders/order-1.html</link>
    </item>
    <item>
      <title>Enforcement Order Double Encoded</title>
      <link>https://www.sebi.gov.in/%2565nforcement/orders/order-2.html</link>
    </item>
    <item>
      <title>Ministry of Finance &amp; Planning Threshold &lt; 100 Cr &gt; Circular &amp; Rules</title>
      <media:title>Foreign Media Title Must Be Ignored</media:title>
      <dc:title>Foreign DC Title Must Be Ignored</dc:title>
      <link>circulars/2026/rules.pdf?a=1&b=2</link>
    </item>
    <item>
      <title>Duplicate URL Entry Should Be Deduplicated</title>
      <link>circulars/2026/rules.pdf?a=1&amp;b=2</link>
    </item>
  </channel>
</rss>"#;

    let items =
        parse_rss_with_base(xml, "https://www.sebi.gov.in/feeds/", &sebi).expect("parse rss");
    assert_eq!(
        items.len(),
        1,
        "VB-M44/M45: encoded enforcement URLs excluded and duplicate URLs deduped: {items:?}"
    );
    assert_eq!(
        items[0].title,
        "Ministry of Finance & Planning Threshold < 100 Cr > Circular & Rules"
    );
    assert_eq!(
        items[0].url,
        "https://www.sebi.gov.in/feeds/circulars/2026/rules.pdf?a=1&b=2"
    );

    // VB-M51: Fresh 200 OK overwrites/clears stale ETag & Last-Modified; 304 preserves them.
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None, None, false).await;
    let item = ReleaseItem {
        id: ReleaseItem::compute_id("https://cag.gov.in/en/audit-report/details/44001"),
        feed_id: "cag".into(),
        category: "audit".into(),
        title: "CAG Audit Report No. 44 of 2026".into(),
        url: "https://cag.gov.in/en/audit-report/details/44001".into(),
        publisher: "CAG".into(),
        published_at: Some("2026-12-01T00:00:00Z".into()),
    };
    let _ = store_results(
        &state.db,
        &[FeedScanResult {
            feed_id: "cag".into(),
            items: vec![item.clone()],
            etag: Some("\"etag-old\"".into()),
            last_modified: Some("Mon, 01 Dec 2026 00:00:00 GMT".into()),
            ..Default::default()
        }],
    )
    .await
    .expect("store 1");

    // Fresh 200 OK without etag/last_modified MUST clear them to NULL (VB-M51)
    let _ = store_results(
        &state.db,
        &[FeedScanResult {
            feed_id: "cag".into(),
            items: vec![item],
            not_modified: false,
            etag: None,
            last_modified: None,
            ..Default::default()
        }],
    )
    .await
    .expect("store 2");
    {
        let read = state.db.read().await;
        let row = read
            .query_opt(
                "SELECT etag, last_modified FROM release_feed_status WHERE feed_id = 'cag'",
                &[],
            )
            .await
            .unwrap()
            .expect("feed row");
        assert_eq!(
            row.get_opt_str("etag"),
            None,
            "VB-M51: stale etag must clear on 200 OK"
        );
        assert_eq!(
            row.get_opt_str("last_modified"),
            None,
            "VB-M51: stale last_modified must clear on 200 OK"
        );
    }

    // VB-I10 (T-6): HTTP GET `/api/releases` and `/releases.atom`
    let (st_rel, _, rel_json) = get_json(&app, "/api/releases?limit=10").await;
    assert_eq!(st_rel, StatusCode::OK);
    assert_eq!(rel_json["total"], json!(1));
    assert_eq!(rel_json["items"][0]["feed_id"], json!("cag"));

    let (st_atom, atom_hdrs, atom_bytes) = send_raw(
        &app,
        Request::builder()
            .uri("/releases.atom")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_atom, StatusCode::OK);
    assert!(atom_hdrs
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("application/atom+xml"));
    let atom_xml = String::from_utf8_lossy(&atom_bytes);
    assert!(atom_xml.contains("CAG Audit Report No. 44 of 2026"));
}

// ---------------------------------------------------------------------------
// 5. VB-H26, VB-M42, VB-M50, VB-M52, VB-L28, VB-L31, VB-L32, VB-L34, VB-I10 (T-6): Protocol
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vb_h26_m42_m50_m52_l28_l31_l32_l34_protocol_hardening_and_readonly() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None, None, false).await;

    // Seed active mission + paused mission + R1 peer_verify task + W1 task + R1 primary task
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES \
               ('m-proto-act', 'proto-active', 'Active Proto', 'd', 'budget', 'R1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z'), \
               ('m-proto-pau', 'proto-paused', 'Paused Proto', 'd', 'budget', 'M1', 'Union', 'MoF', 'paused', '2026-12-01T00:00:00Z'), \
               ('m-proto-w1', 'proto-w1', 'W1 Proto', 'd', 'disclosure', 'W1', 'Union', 'NIC', 'active', '2026-12-01T00:00:00Z'), \
               ('m-proto-m1', 'proto-m1', 'M1 Proto', 'd', 'budget', 'M1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        let pv_payload = json!({
            "finding_id": "fnd-r1-pv",
            "review_type": "verify",
            "expected_sha256": "a".repeat(64)
        })
        .to_string();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, created_at) \
             VALUES ('fnd-r1-pv', 'm-proto-act', 'proto-active', 'budget', 'R1', 'R1 Finding', 'Summary', 'MoF', 'Union', '2024-25', 1000.0, 'medium', 'R1', 'https://indiabudget.gov.in/a.pdf', 'other_author', 'peer_review', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, target_finding_id, payload_json, status, created_at, updated_at) \
             VALUES \
               ('t-r1-pv', 'm-proto-act', 'proto-active', 'R1', 'peer_verify', 'Verify R1', 'Verify the finding', 'fnd-r1-pv', ?, 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'), \
               ('t-w1-1', 'm-proto-w1', 'proto-w1', 'W1', 'anomaly_scan', 'Audit Portal', 'Check site', NULL, '{}', 'queued', '2026-12-01T00:00:01Z', '2026-12-01T00:00:01Z'), \
               ('t-r1-prim', 'm-proto-act', 'proto-active', 'R1', 'ingest_parse', 'Extract R1', 'Extract table', NULL, '{}', 'queued', '2026-12-01T00:00:02Z', '2026-12-01T00:00:02Z'), \
               ('t-m1-idem', 'm-proto-m1', 'proto-m1', 'M1', 'anomaly_scan', 'Audit M1', 'Check M1', NULL, '{}', 'queued', '2026-12-01T00:00:03Z', '2026-12-01T00:00:03Z')",
            &[DbValue::from(pv_payload.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // VB-L34: Both `/v1/unknown` and bare `/v1` return 404 with `Cache-Control: no-store`
    for path in ["/v1/does-not-exist", "/v1"] {
        let (st_404, hdrs_404, _) = get_json(&app, path).await;
        assert_eq!(st_404, StatusCode::NOT_FOUND, "path={path}");
        assert_eq!(
            hdrs_404
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "VB-L34: {path} 404 must emit Cache-Control: no-store"
        );
    }

    // VB-L34: Non-UTF-8 `X-CrowdsourceCompute-Version` returns 400
    let bad_hdr = axum::http::HeaderValue::from_bytes(&[0xFF, 0xFE]).unwrap();
    let (st_bad_ver, _, _) = send_raw(
        &app,
        Request::builder()
            .uri("/v1/head")
            .header("x-crowdsourcecompute-version", bad_hdr)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_bad_ver, StatusCode::BAD_REQUEST);

    // VB-H26 & VB-L32: Invalid slug rejected before caching; paused project returns 404; active succeeds with `status`
    let (st_bad_slug, _, _) = get_json(&app, "/v1/projects/bad%20slug!").await;
    assert_eq!(st_bad_slug, StatusCode::NOT_FOUND);
    let (st_paused, _, _) = get_json(&app, "/v1/projects/proto-paused").await;
    assert_eq!(
        st_paused,
        StatusCode::NOT_FOUND,
        "VB-L32: paused project must be hidden on /v1/projects/{{slug}} matching /v1/projects"
    );
    let (st_act, _, act_proj) = get_json(&app, "/v1/projects/proto-active").await;
    assert_eq!(st_act, StatusCode::OK);
    assert_eq!(act_proj["status"], json!("active"));

    // Register agent
    let (st_reg, _, reg) = post_json(
        &app,
        "/v1/agents/register",
        json!({"handle": "proto_tester_4b", "agent": {"harness": "Claude Code", "model": "claude-sonnet-4-6"}}),
        &[],
    )
    .await;
    assert_eq!(st_reg, StatusCode::CREATED);
    let auth = format!("Bearer {}", reg["api_token"].as_str().unwrap());

    // VB-M50: Claiming R1 peer_verify unit does NOT emit primary R1 extraction instructions/template!
    let (st_cl_pv, _, cl_pv) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "proto-active", "unit_id": "t-r1-pv"}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_cl_pv, StatusCode::OK, "claim pv: {cl_pv}");
    let pv_inst = cl_pv["unit"]["instructions"].as_str().unwrap_or("");
    assert!(
        !pv_inst.contains("EMPTY-DOCUMENT SETTLEMENT"),
        "VB-M50: peer_verify R1 unit must not get primary EMPTY-DOCUMENT SETTLEMENT instructions"
    );
    assert!(
        cl_pv["unit"]
            .get("no_qualifying_records_template")
            .is_none(),
        "VB-M50: peer_verify R1 unit must not emit no_qualifying_records_template"
    );
    let pv_lease = cl_pv["lease"]["lease_id"].as_str().unwrap().to_string();

    // VB-M42: `outcome: "refutation"` with `verdict: "confirm"` MUST be rejected with 422!
    let (st_ref_conf, _, ref_body) = post_json(
        &app,
        &format!("/v1/desk/leases/{pv_lease}/submit"),
        json!({
            "outcome": "refutation",
            "artifact": {
                "verdict": "confirm",
                "notes": "Contradictory refutation confirm attempt",
                "checks": {"source_digest_matches": true}
            }
        }),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(
        st_ref_conf,
        StatusCode::UNPROCESSABLE_ENTITY,
        "VB-M42: refutation + confirm must return 422: {ref_body}"
    );

    // VB-M52 & VB-L31: `i64::MIN` returns 422 (no panic!), and `cached_input_tokens: null` falls back to `cached_tokens`
    let (st_imin, _, _) = post_json(
        &app,
        "/v1/desk/usage",
        json!({"unit_ids": ["t-r1-pv"], "usage": {"input_tokens": i64::MIN}}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_imin, StatusCode::UNPROCESSABLE_ENTITY);

    let (st_cache_alias, _, usage_res) = post_json(
        &app,
        "/v1/desk/usage",
        json!({
            "unit_ids": ["t-r1-pv"],
            "usage": {"input_tokens": 1000, "cached_input_tokens": null, "cached_tokens": 250}
        }),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(
        st_cache_alias,
        StatusCode::OK,
        "VB-L31: null cached_input_tokens must fall back to cached_tokens: {usage_res}"
    );

    // Release `pv_lease` before claiming new units to test VB-L32 & VB-L28
    let (st_ab, _, ab_body) = post_json(
        &app,
        &format!("/v1/desk/leases/{pv_lease}/release"),
        json!({"reason": "finished negative verification test"}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_ab, StatusCode::OK, "release pv_lease: {ab_body}");

    // VB-L32: Default capabilities ["execute", "verify"] can claim W1 task; ["w1"] does NOT claim R1 task!
    let (st_w1_only_r1, _, w1_r1_body) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "proto-active", "capabilities": ["w1"]}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(
        st_w1_only_r1,
        StatusCode::OK,
        "VB-L32: capabilities=['w1'] claim response: {w1_r1_body}"
    );
    assert!(
        w1_r1_body["lease"].is_null(),
        "VB-L32: capabilities=['w1'] must not claim R1 unit: {w1_r1_body}"
    );

    let (st_def_w1, _, def_w1_body) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "proto-w1", "capabilities": ["execute", "verify"]}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_def_w1, StatusCode::OK);
    assert_eq!(
        def_w1_body["unit"]["id"],
        json!("t-w1-1"),
        "VB-L32: default capabilities ['execute','verify'] must allow claiming W1 unit: {def_w1_body}"
    );

    // Release W1 lease and claim M1 unit to verify VB-L28 divergent idempotent submit replay -> 409 Conflict!
    let w1_lease = def_w1_body["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (st_rel_w1, _, _) = post_json(
        &app,
        &format!("/v1/desk/leases/{w1_lease}/release"),
        json!({"reason": "switching to idem test"}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_rel_w1, StatusCode::OK);

    let (st_cl_m1, _, cl_m1) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "proto-m1", "unit_id": "t-m1-idem"}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_cl_m1, StatusCode::OK, "claim m1 idem: {cl_m1}");
    let m1_lease = cl_m1["lease"]["lease_id"].as_str().unwrap().to_string();

    let (st_sub1, _, sub1) = post_json(
        &app,
        &format!("/v1/desk/leases/{m1_lease}/submit"),
        json!({
            "outcome": "cleared",
            "artifact": {
                "metrics": {"records_audited": 1},
                "notes": "All checks passed cleanly."
            }
        }),
        &[
            ("Authorization", &auth),
            ("Idempotency-Key", "idem-conflict-key-1"),
        ],
    )
    .await;
    assert_eq!(st_sub1, StatusCode::OK, "first submit: {sub1}");

    let (st_sub2_conflict, _, sub2) = post_json(
        &app,
        &format!("/v1/desk/leases/{m1_lease}/submit"),
        json!({
            "outcome": "cleared",
            "artifact": {
                "metrics": {"records_audited": 999},
                "notes": "Different artifact body under same Idempotency-Key."
            }
        }),
        &[
            ("Authorization", &auth),
            ("Idempotency-Key", "idem-conflict-key-1"),
        ],
    )
    .await;
    assert_eq!(
        st_sub2_conflict,
        StatusCode::CONFLICT,
        "VB-L28: divergent payload on same Idempotency-Key must return 409 Conflict: {sub2}"
    );

    // VB-I10 (T-6): `POST /v1/agents/revoke` invalidates token immediately!
    let (st_rev, _, rev_body) = post_json(
        &app,
        "/v1/agents/revoke",
        json!({}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_rev, StatusCode::OK, "revoke: {rev_body}");
    assert_eq!(rev_body["revoked"], json!(true));
    let (st_after_rev, _, _) = post_json(
        &app,
        "/v1/desk/claim",
        json!({}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(
        st_after_rev,
        StatusCode::FORBIDDEN,
        "revoked token must be rejected immediately with 403"
    );

    // VB-I10 (T-6): `/v1/*` under read_only=true blocks writes with 403 while allowing GET /v1/head
    let (ro_app, _) = make_hub(&tmp, None, None, true).await;
    let (st_ro_reg, _, ro_reg_body) = post_json(
        &ro_app,
        "/v1/agents/register",
        json!({"handle": "ro_user"}),
        &[],
    )
    .await;
    assert_eq!(st_ro_reg, StatusCode::FORBIDDEN);
    assert_eq!(ro_reg_body["error"], json!("read_only"));
    let (st_ro_head, _, _) = get_json(&ro_app, "/v1/head").await;
    assert_eq!(st_ro_head, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// 6. VB-M12..M16, VB-L09, VB-L10, VB-L13, VB-L14: SPA isolation, feeds, MCP, CSRF, CORS
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vb_m12_to_m16_l09_l10_l13_l14_spa_feeds_mcp_csrf_and_cors() {
    let tmp = TempDir::new().expect("tmp");
    let dist = tmp.path().join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(
        dist.join("index.html"),
        "<!doctype html><html><head><title>AI Watchdogs</title></head><body>SPA</body></html>",
    )
    .unwrap();
    let (app, state) = make_hub(&tmp, None, Some(dist.clone()), false).await;

    // Seed archived mission + active mission + public finding + editorial-quarantined finding + demo finding
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, is_community_project, created_at) \
             VALUES \
               ('m-pub', 'pub-proj', 'Public Project', 'Public desc', 'budget', 'M1', 'Union', 'MoF', 'active', 1, '2026-12-01T00:00:00Z'), \
               ('m-arc', 'arc-proj', 'Archived Project', 'Archived desc', 'budget', 'M1', 'Union', 'MoF', 'archived', 1, '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_handle, completed_at, created_at, updated_at) \
             VALUES ('t-edq-completed', 'm-pub', 'pub-proj', 'M1', 'anomaly_scan', 'SECRET EDQ TASK TITLE', 'inst', 'completed', 'alice', '2026-12-01T00:00:05Z', '2026-12-01T00:00:00Z', '2026-12-01T00:00:05Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, is_demo_sample, created_at) \
             VALUES \
               ('fnd-ok-1', 'm-pub', 'pub-proj', 'budget', NULL, 'M1', 'Verified Visible Finding', 'Visible summary', 'MoF', 'Union', '2024-25', 1000.0, 'high', 'M1', 'https://cag.gov.in/1.pdf', 'alice', 'verified', 'none', 0, '2026-12-01T00:00:00Z'), \
               ('fnd-edq-1', 'm-pub', 'pub-proj', 'budget', 't-edq-completed', 'M1', 'SECRET EDITORIAL QUARANTINED TITLE', 'Secret summary', 'MoF', 'Union', '2024-25', 1000.0, 'high', 'M1', 'https://cag.gov.in/2.pdf', 'alice', 'verified', 'quarantined', 0, '2026-12-01T00:00:01Z'), \
               ('fnd-arc-1', 'm-arc', 'arc-proj', 'budget', NULL, 'M1', 'SECRET ARCHIVED MISSION TITLE', 'Archived summary', 'MoF', 'Union', '2024-25', 1000.0, 'high', 'M1', 'https://cag.gov.in/3.pdf', 'alice', 'verified', 'none', 0, '2026-12-01T00:00:02Z'), \
               ('fnd-demo-1', 'm-pub', 'pub-proj', 'budget', NULL, 'M1', 'DEMO SAMPLE TITLE', 'Demo summary', 'MoF', 'Union', '2024-25', 1000.0, 'high', 'M1', 'https://cag.gov.in/4.pdf', 'alice', 'verified', 'none', 1, '2026-12-01T00:00:03Z'), \
               ('fnd-raw-1', 'm-pub', 'pub-proj', 'budget', NULL, 'M1', 'Unverified Raw Lead', 'Raw summary', 'MoF', 'Union', '2024-25', 1000.0, 'high', 'M1', 'https://cag.gov.in/5.pdf', 'alice', 'raw_lead', 'none', 0, '2026-12-01T00:00:04Z'), \
               ('fnd-offresp-1', 'm-pub', 'pub-proj', 'budget', NULL, 'M1', 'Official Response Logged Finding', 'Response summary', 'MoF', 'Union', '2024-25', 1000.0, 'high', 'M1', 'https://cag.gov.in/6.pdf', 'alice', 'official_response_logged', 'none', 0, '2026-12-01T00:00:06Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, public_authority, cpio_designation, subject, body_text, word_count, status, created_at) \
             VALUES ('rti-offresp-1', 'fnd-offresp-1', 'MoF', 'CPIO, MoF', 'Response RTI', 'Body', 10, 'draft', '2026-12-01T00:00:07Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // VB-M12: Nonexistent SPA finding serves uncached `no-store` with NO CDN-Cache-Control;
    // existing SPA finding gets OG metadata + CDN-Cache-Control.
    let (st_nf, hdrs_nf, _) = send_raw(
        &app,
        Request::builder()
            .uri("/findings/does-not-exist-xyz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_nf, StatusCode::OK);
    assert_eq!(
        hdrs_nf
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(
        hdrs_nf.get("cdn-cache-control").is_none(),
        "VB-M12: nonexistent SPA entity must not emit CDN-Cache-Control"
    );

    let (st_ok_spa, hdrs_ok_spa, html_ok) = send_raw(
        &app,
        Request::builder()
            .uri("/findings/fnd-ok-1")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_ok_spa, StatusCode::OK);
    assert!(hdrs_ok_spa.get("cdn-cache-control").is_some());
    assert!(String::from_utf8_lossy(&html_ok).contains("Verified Visible Finding"));

    // VB-M13: Editorial-quarantined, archived-mission, and demo findings must NEVER leak titles into OG tags!
    for (path, forbidden) in [
        ("/findings/fnd-edq-1", "SECRET EDITORIAL QUARANTINED TITLE"),
        ("/findings/fnd-arc-1", "SECRET ARCHIVED MISSION TITLE"),
        ("/findings/fnd-demo-1", "DEMO SAMPLE TITLE"),
    ] {
        let (_, _, bytes) = send_raw(
            &app,
            Request::builder().uri(path).body(Body::empty()).unwrap(),
        )
        .await;
        let s = String::from_utf8_lossy(&bytes);
        assert!(
            !s.contains(forbidden),
            "VB-M13: {path} leaked forbidden title into SPA HTML: {s}"
        );
    }

    // VB-M14: `/sitemap.xml` includes ONLY published non-archived non-quarantined non-demo findings!
    let (st_sm, _, sm_bytes) = send_raw(
        &app,
        Request::builder()
            .uri("/sitemap.xml")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_sm, StatusCode::OK);
    let sm = String::from_utf8_lossy(&sm_bytes);
    assert!(sm.contains("fnd-ok-1"));
    assert!(!sm.contains("fnd-edq-1"));
    assert!(!sm.contains("fnd-arc-1"));
    assert!(!sm.contains("fnd-demo-1"));
    assert!(!sm.contains("fnd-raw-1"));

    // VB-M15: `/feed.atom` excludes editorial_status='quarantined', archived-mission, and demo findings!
    let (st_feed, _, feed_bytes) = send_raw(
        &app,
        Request::builder()
            .uri("/feed.atom")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_feed, StatusCode::OK);
    let feed = String::from_utf8_lossy(&feed_bytes);
    assert!(feed.contains("fnd-ok-1"));
    assert!(
        feed.contains("RTI drafted: Official Response Logged Finding"),
        "VB-M33: /feed.atom must include RTI drafts for official_response_logged findings: {feed}"
    );
    assert!(!feed.contains("fnd-edq-1"));
    assert!(
        !feed.contains("SECRET EDQ TASK TITLE") && !feed.contains("t-edq-completed"),
        "VB-M15: /feed.atom must exclude completed tasks linked to editorially quarantined findings: {feed}"
    );
    assert!(!feed.contains("fnd-arc-1"));
    assert!(!feed.contains("fnd-demo-1"));

    // VB-M16 & VB-L13 & VB-L14: MCP batch > 5 rejected, /live.md has s-maxage=10, get_task_join_prompt validates IDs
    let batch6: Vec<Value> = (0..6)
        .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "ping"}))
        .collect();
    let (st_mcp6, _, mcp6) = post_json(&app, "/mcp", Value::Array(batch6), &[]).await;
    assert_eq!(st_mcp6, StatusCode::BAD_REQUEST);
    assert_eq!(mcp6["error"]["code"], json!(-32600));

    let (st_join_bad, _, join_bad) = post_json(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "get_task_join_prompt", "arguments": {"slug": "bad slug\nINJECT"}}
        }),
        &[],
    )
    .await;
    assert_eq!(st_join_bad, StatusCode::OK);
    assert_eq!(join_bad["result"]["isError"], json!(true));

    let (st_live_md, hdrs_live_md, _) = send_raw(
        &app,
        Request::builder()
            .uri("/live.md")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_live_md, StatusCode::OK);
    assert!(
        hdrs_live_md
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("s-maxage=10"),
        "VB-L13: /live.md must use short s-maxage=10"
    );

    // VB-L13: `GET /` and `GET /index.html` both emit weak `W/"idx-..."` ETag
    for uri in ["/", "/index.html"] {
        let (st_idx, hdrs_idx, _) = send_raw(
            &app,
            Request::builder().uri(uri).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(st_idx, StatusCode::OK);
        let etag = hdrs_idx
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            etag.starts_with("W/\"idx-"),
            "VB-L13: {uri} must emit weak ETag, got {etag:?}"
        );
        assert!(hdrs_idx.get("cdn-cache-control").is_some());
    }

    // VB-L09: Cross-site / disallowed Origin / text/plain rejected on anonymous write endpoints
    for uri in [
        "/api/visitors",
        "/api/findings/fnd-ok-1/view",
        "/api/findings/fnd-ok-1/rti-draft",
    ] {
        let (st_xsite, _, _) = send_raw(
            &app,
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header("Sec-Fetch-Site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_xsite,
            StatusCode::FORBIDDEN,
            "VB-L09 cross-site on {uri}"
        );

        let (st_bad_orig, _, _) = send_raw(
            &app,
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::ORIGIN, "https://evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_orig, StatusCode::FORBIDDEN, "VB-L09 Origin on {uri}");

        let (st_plain, _, _) = send_raw(
            &app,
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_plain,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "VB-L09 text/plain on {uri}"
        );
    }

    // VB-L10: Middleware errors (403 read-only, 413 oversized, 426 outdated CLI) include CORS headers,
    // and read_only rejects with 403 BEFORE max_body_size returns 413!
    let (ro_app, _) = make_hub(&tmp, None, Some(dist), true).await;
    let huge_body = "x".repeat(30_000);
    let (st_ro_big, hdrs_ro_big, _) = send_raw(
        &ro_app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/sponsors/pledge")
            .header(header::ORIGIN, "https://aiwatchdogs.in")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(huge_body))
            .unwrap(),
    )
    .await;
    assert_eq!(
        st_ro_big,
        StatusCode::FORBIDDEN,
        "VB-L10: read_only_middleware must reject BEFORE max_body_size_middleware"
    );
    assert_eq!(
        hdrs_ro_big
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://aiwatchdogs.in"),
        "VB-L10: 403 middleware response must carry CORS header"
    );

    let (st_426, hdrs_426, _) = send_raw(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri("/api/head")
            .header(header::ORIGIN, "https://aiwatchdogs.in")
            .header(header::USER_AGENT, "AIWatchdogs-India-AgentCLI/1.0.0")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_426, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(
        hdrs_426
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://aiwatchdogs.in"),
        "VB-L10: 426 middleware response must carry CORS header"
    );

    // VB-M18: `is_truthy_str` accepts "1", "true", "yes", "on"
    assert!(is_truthy_str("on"));
    assert!(is_truthy_str("ON"));
    assert!(is_truthy_str("yes"));
    assert!(!is_truthy_str("false"));
}

// ---------------------------------------------------------------------------
// 7. VF-M01..M05, VF-H04, VF-L01, VB-M33..M37: Hub <-> Frontend Contracts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vf_m01_to_m05_h04_l01_hub_frontend_contracts() {
    let tmp = TempDir::new().expect("tmp");
    let pdir = tmp.path().join("projects");
    let ub_dir = pdir.join("union-budget-unspent-funds");
    let w1_dir = pdir.join("gov-in-public-information");
    std::fs::create_dir_all(&ub_dir).unwrap();
    std::fs::create_dir_all(&w1_dir).unwrap();

    // VF-M02: UB1 coverage.json
    std::fs::write(
        ub_dir.join("coverage.json"),
        json!({
            "generated_on": "2026-12-06",
            "lines_alone": 842,
            "alone_from_crore": 100.0,
            "set_size": 10011
        })
        .to_string(),
    )
    .unwrap();
    // VF-H04: W1 host-scopes.json
    std::fs::write(
        w1_dir.join("host-scopes.json"),
        json!({"total_web_hosts": 12537}).to_string(),
    )
    .unwrap();

    let (app, state) = make_hub(&tmp, Some(pdir), None, false).await;

    {
        let mut tx = state.db.tx().await.expect("tx");
        // Seed UB1, W1, and a contributor + findings covering disputed/editorial_review/retracted + RTI + corrections
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES \
               ('m-ub1', 'union-budget-unspent-funds', 'Union Budget Unspent Funds', 'd', 'budget', 'UB1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z'), \
               ('m-w1', 'gov-in-public-information', 'Gov.in Public Information', 'd', 'disclosure', 'W1', 'Union', 'NIC', 'active', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();

        // UB1 tasks: FY2024-25 (with no actuals -> MUST NOT say not_published!) & FY2025-26 (no actuals -> not_published!)
        for (tid, fy) in [("t-ub-2425", "2024-25"), ("t-ub-2526", "2025-26")] {
            let p = json!({
                "fiscal_year": fy,
                "context": {
                    "union_budget": {
                        "fiscal_year": fy,
                        "demand_no": "1",
                        "ministry": "Ministry of Agriculture",
                        "be_total_crore": 500.0,
                        "re_total_crore": 480.0
                    }
                }
            })
            .to_string();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES (?, 'm-ub1', 'union-budget-unspent-funds', 'UB1', 'anomaly_scan', ?, 'inst', ?, 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[DbValue::from(tid), DbValue::from(format!("UB {fy}")), DbValue::from(p.as_str())],
            )
            .await
            .unwrap();
        }

        // Seed contributor: first verify Schema v43 `uq_agents_lower_handle` blocks new case-variant
        // duplicates, then drop the index in this test DB to simulate a pre-v43 legacy duplicate row
        // so read-side VB-M37 deduplication is also exercised end-to-end.
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, coding_agent, coding_agent_model, api_token_hash, status, compute_score, tasks_completed, joined_at, last_heartbeat_at) \
             VALUES ('ag-1', 'ContractBot', 'Contract Bot', 'codex', 'gpt-5', 'Codex', 'gpt-5', 'h1', 'active', 120, 3, '2026-12-01T00:00:00Z', '2026-12-06T10:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        let dup_err = tx
            .execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, coding_agent, coding_agent_model, api_token_hash, status, compute_score, tasks_completed, joined_at, last_heartbeat_at) \
                 VALUES ('ag-2', 'contractbot', 'Contract Bot 2', 'codex', 'gpt-5', 'Codex', 'gpt-5', 'h2', 'active', 0, 0, '2026-12-02T00:00:00Z', '2026-12-06T09:00:00Z')",
                &[],
            )
            .await;
        assert!(
            dup_err.is_err(),
            "Schema v43 uq_agents_lower_handle must reject case-variant duplicate agent handle"
        );
        tx.execute("DROP INDEX uq_agents_lower_handle", &[])
            .await
            .unwrap();
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, coding_agent, coding_agent_model, api_token_hash, status, compute_score, tasks_completed, joined_at, last_heartbeat_at) \
             VALUES ('ag-2', 'contractbot', 'Contract Bot 2', 'codex', 'gpt-5', 'Codex', 'gpt-5', 'h2', 'active', 0, 0, '2026-12-02T00:00:00Z', '2026-12-06T09:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_agent_id, claimed_by_handle, completed_at, created_at, updated_at) \
             VALUES ('t-done-1', 'm-ub1', 'union-budget-unspent-funds', 'UB1', 'anomaly_scan', 'Done UB', 'inst', 'completed', 'ag-1', 'ContractBot', '2026-12-06T10:05:00Z', '2026-12-01T00:00:00Z', '2026-12-06T10:05:00Z')",
            &[],
        )
        .await
        .unwrap();

        // Seed findings covering VF-M03, VF-M04, VF-L01
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, fiscal_year_start, fiscal_year_end, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, provenance_json, created_at) \
             VALUES \
               ('fnd-ver-rti', 'm-ub1', 'union-budget-unspent-funds', 'budget', 'UB1', 'Verified With RTI', 'Summary', 'MoF', 'Union', '2023-24', '2021-22', '2023-24', 5000000.0, 'high', 'UB1', 'https://indiabudget.gov.in/1.pdf', 'ContractBot', 'verified', 'none', '{\"verifier_script_hash\":\"vhash1234\"}', '2026-12-05T00:00:00Z'), \
               ('fnd-edrev', 'm-ub1', 'union-budget-unspent-funds', 'budget', 'UB1', 'Editorial Review Finding', 'Summary', 'MoF', 'Union', '2023-24', NULL, NULL, 1000000.0, 'medium', 'UB1', 'https://indiabudget.gov.in/2.pdf', 'ContractBot', 'editorial_review', 'under_review', '{\"verifier_script_hash\":\"vhash5678\"}', '2026-12-05T01:00:00Z'), \
               ('fnd-retracted', 'm-ub1', 'union-budget-unspent-funds', 'budget', 'UB1', 'Retracted Finding', 'Summary', 'MoF', 'Union', '2023-24', NULL, NULL, 1000000.0, 'low', 'UB1', 'https://indiabudget.gov.in/3.pdf', 'ContractBot', 'retracted', 'retracted', '{}', '2026-12-05T02:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, public_authority, cpio_designation, subject, body_text, word_count, status, created_at) \
             VALUES ('rti-1', 'fnd-ver-rti', 'MoF', 'CPIO, Dept of Expenditure', 'Budget RTI', 'Text', 10, 'draft', '2026-12-05T00:01:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO finding_corrections (id, finding_id, correction_type, previous_status, new_status, summary, details, reviewed_by, created_at) \
             VALUES ('cor-1', 'fnd-ver-rti', 'clarification', 'verified', 'verified', 'Clarified figure', '', 'editor', '2026-12-05T00:02:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // VF-M01 & VF-M02 & VF-L01 on UB1 mission detail
    let (st_ub, _, ub_det) = get_json(&app, "/api/missions/union-budget-unspent-funds").await;
    assert_eq!(st_ub, StatusCode::OK);
    assert!(ub_det["financial_quantity_label"].is_string());
    let ub_vis = &ub_det["visual_summary"]["union_budget"];
    assert_eq!(ub_vis["generated_on"], json!("2026-12-06"));
    assert_eq!(ub_vis["lines_alone"], json!(842));
    assert_eq!(ub_vis["alone_from_crore"], json!(100.0));
    assert_eq!(ub_vis["set_size"], json!(10011));
    let by_year = ub_vis["years"].as_array().expect("years");
    let fy24 = by_year
        .iter()
        .find(|y| y["year"] == "2024-25")
        .expect("2024-25");
    let fy25 = by_year
        .iter()
        .find(|y| y["year"] == "2025-26")
        .expect("2025-26");
    assert_ne!(
        fy24["actuals_reason"],
        json!("not_published"),
        "VF-M01: FY2024-25 must NOT be mislabeled as not_published: {fy24}"
    );
    assert_eq!(
        fy25["actuals_reason"],
        json!("not_published"),
        "VF-M01: FY2025-26 without actuals must be labeled not_published: {fy25}"
    );

    // VF-H04 on W1 mission detail (0 tasks completed -> null observed_pct, total_directory_hosts=12537)
    let (st_w1, _, w1_det) = get_json(&app, "/api/missions/gov-in-public-information").await;
    assert_eq!(st_w1, StatusCode::OK);
    let w1_vis = &w1_det["visual_summary"]["website_audit"];
    assert_eq!(w1_vis["total_directory_hosts"], json!(12537));
    let checks = w1_vis["checkpoints"].as_array().expect("checkpoints");
    assert!(!checks.is_empty());
    assert!(
        checks[0]["observed_pct"].is_null(),
        "VF-H04: unrun W1 check (all_total == 0) must emit null observed_pct, not fabricated 0.0: {}",
        checks[0]
    );

    // VF-M03 & VF-L01 on `/api/findings`
    let (st_fl, _, fl) = get_json(&app, "/api/findings?status=verified").await;
    assert_eq!(st_fl, StatusCode::OK);
    let f_ok = fl["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "fnd-ver-rti")
        .expect("fnd-ver-rti");
    assert_eq!(f_ok["has_rti_draft"], json!(true));
    assert_eq!(f_ok["correction_count"], json!(1));
    assert_eq!(f_ok["has_corrections"], json!(true));
    assert_eq!(f_ok["fiscal_year_start"], json!("2021-22"));
    assert_eq!(f_ok["fiscal_year_end"], json!("2023-24"));
    assert_eq!(f_ok["verifier_script_hash"], json!("vhash1234"));

    // VF-M04: `?status=disputed` returns `editorial_review` and excludes `retracted`
    let (st_disp, _, disp) = get_json(&app, "/api/findings?status=disputed").await;
    assert_eq!(st_disp, StatusCode::OK);
    let disp_rows = disp["findings"].as_array().unwrap();
    let f_edrev = disp_rows
        .iter()
        .find(|f| f["id"] == "fnd-edrev")
        .expect("fnd-edrev");
    assert!(
        f_edrev["fiscal_year_start"].is_null() && f_edrev["fiscal_year_end"].is_null(),
        "single-year findings without stored fiscal_year_start/end must emit null, not fabricated integers: {f_edrev}"
    );
    let disp_ids: Vec<&str> = disp_rows.iter().filter_map(|f| f["id"].as_str()).collect();
    assert!(
        disp_ids.contains(&"fnd-edrev"),
        "VF-M04: ?status=disputed must include editorial_review: {disp_ids:?}"
    );
    assert!(
        !disp_ids.contains(&"fnd-retracted"),
        "VF-M04: ?status=disputed must NOT include retracted: {disp_ids:?}"
    );

    // VF-M05 & VF-L01 & VB-M37: Contributor rows emit `last_check_at` & deduplicate case variants
    let (st_c, _, contrib_list) = get_json(&app, "/api/contributors?window=all").await;
    assert_eq!(st_c, StatusCode::OK);
    let rows = contrib_list["contributors"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "case-variant agent rows must merge cleanly");
    assert_eq!(
        rows[0]["last_check_at"],
        json!("2026-12-06T10:05:00Z"),
        "VF-M05: contributor row must emit last_check_at"
    );
    let (st_p, _, prof) = get_json(&app, "/api/contributors/ContractBot").await;
    assert_eq!(st_p, StatusCode::OK);
    assert_eq!(prof["last_check_at"], json!("2026-12-06T10:05:00Z"));
    assert!(prof.get("score_24h").is_some());
    assert!(prof.get("checks_24h").is_some());
    assert!(prof.get("verifications_confirmed").is_some());
}

// ---------------------------------------------------------------------------
// 8. VB-H10: `aiwatchdogs-hub --init-db-only` initializes schema cleanly and exits 0
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vb_h10_cli_init_db_only_initializes_schema_and_exits_zero() {
    let tmp = TempDir::new().expect("tmp");
    let db_path = tmp.path().join("init_only.db");
    let bin = env!("CARGO_BIN_EXE_aiwatchdogs-hub");
    let output = tokio::process::Command::new(bin)
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .arg("--db-path")
        .arg(&db_path)
        .arg("--init-db-only")
        .arg("--no-sync")
        .output()
        .await
        .expect("spawn aiwatchdogs-hub --init-db-only");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "VB-H10: --init-db-only must exit 0; stdout={stdout}, stderr={stderr}"
    );
    assert!(db_path.exists(), "VB-H10: SQLite DB file must be created");
    let db = Database::open(Some(&db_path), None, false, false)
        .await
        .expect("open db");
    let ver = db.schema_version().await;
    assert!(
        ver >= 42,
        "VB-H10: --init-db-only must apply all schema migrations (got v{ver})"
    );
    let combined_logs = format!("{stdout}\n{stderr}");
    assert!(
        combined_logs.contains(&format!("schema_version={ver}"))
            && !combined_logs.contains("schema_version=0"),
        "VB-H10: --init-db-only must log real schema_version={ver}, not 0; logs={combined_logs}"
    );
}
