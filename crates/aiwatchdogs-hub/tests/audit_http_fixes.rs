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

    state
        .read_cache
        .invalidate("/api/projects/auditing-government-exams/summary", "");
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

    let exact_retry = json!({
        "artifact": {"notes":"All checks passed cleanly.", "metrics":{"records_audited":1}},
        "outcome":"cleared"
    });
    let replay_headers = [
        ("Authorization", auth.as_str()),
        ("Idempotency-Key", "idem-conflict-key-1"),
    ];
    let submit_path = format!("/v1/desk/leases/{m1_lease}/submit");
    let (status, _, replay) =
        post_json(&app, &submit_path, exact_retry.clone(), &replay_headers).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sub1, replay);
    assert!(replay.get("_settlement_request_sha256").is_none());

    // The unversioned endpoint must not accept changed evidence under a /v1 key.
    let (status, _, _) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id":m1_lease, "outcome":"cleared", "metrics":{"records_audited":999},
            "submission_sha256":sub1["submission_sha256"], "protocol_outcome":"cleared"
        }),
        &replay_headers,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A cached response predating the private request digest still has
    // the original /v1 artifact digest and outcome in output_json.
    {
        let mut tx = state.db.tx().await.unwrap();
        let updated=tx.execute(
            r#"UPDATE tasks SET settlement_response_json = '{"status":"cleared"}' WHERE id = 't-m1-idem'"#,
            &[],
        ).await.unwrap();
        assert_eq!(updated, 1);
        tx.commit().await.unwrap();
    }
    let (status, _, legacy) = post_json(&app, &submit_path, exact_retry, &replay_headers).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(legacy["submission_sha256"], sub1["submission_sha256"]);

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

    assert_eq!(sub2["error"], "idempotency_conflict");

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
    assert_eq!(st_nf, StatusCode::NOT_FOUND);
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

// ===========================================================================
// WAVE 2 REGRESSION TESTS (VB2-AWD-C01..C03, H04..H07, H11..H14, M02..M19, L03..L06)
// ===========================================================================

// ---------------------------------------------------------------------------
// 9. VB2-AWD-C01, M10, M11: Cache TTL, CDN headers, /api/swarm/live 3-query split,
//    /api/contributors OR-free window + last_check_at (>24h task beats older PV),
//    and visual_summary_version_stamp invalidation (planned/is_demo_sample/editorial)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn w2_c01_m10_m11_cache_cdn_swarm_live_contributors_last_check_and_stamp() {
    assert!(
        (aiwatchdogs_hub::cache::DEFAULT_TTL_SECONDS - 20.0).abs() < 1e-6,
        "VB2-AWD-C01: default ReadCache TTL must be raised from 5s to 20s"
    );

    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None, None, false).await;

    let now = chrono::Utc::now();
    let iso_minus =
        |dur: chrono::Duration| (now - dur).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let future_iso =
        (now + chrono::Duration::minutes(15)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let ts_20m = iso_minus(chrono::Duration::minutes(20));
    let ts_30m = iso_minus(chrono::Duration::minutes(30));
    let ts_2d = iso_minus(chrono::Duration::days(2));
    let ts_30d = iso_minus(chrono::Duration::days(30));

    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, project_scope_json, created_at) \
             VALUES ('m-c01', 'c01-p1-mission', 'C01 P1 Mission', 'desc', 'budget', 'P1', 'Union', 'MoF', 'active', '{\"planned_tasks\": []}', '2026-01-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, status, compute_score, tasks_completed, joined_at, last_heartbeat_at) \
             VALUES \
               ('ag-c01-a', 'alice_c01', 'Alice', 'codex', 'gpt-5', 'h-a', 'active', 200, 2, '2026-01-01T00:00:00Z', ?), \
               ('ag-c01-b', 'bob_c01', 'Bob', 'codex', 'gpt-5', 'h-b', 'active', 150, 1, '2026-01-01T00:00:00Z', ?)",
            &[DbValue::from(ts_20m.as_str()), DbValue::from(ts_2d.as_str())],
        )
        .await
        .unwrap();
        // Tasks:
        // - t-c01-1: completed 20m ago with completed_at set (alice)
        // - t-c01-2: completed 30m ago with completed_at NULL and updated_at 30m ago (alice)
        // - t-c01-3: completed 2d ago (bob) -> MUST beat bob's 30d-old peer_verification in last_check_at (VB2-AWD-M10)
        // - t-c01-4: queued primary task
        // - t-c01-5: claimed primary task with active lease
        // - t-c01-6: queued peer_verify task
        // - t-c01-ret: retired task (must be excluded from totals)
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_handle, lease_expires_at, payload_json, created_at, updated_at, completed_at) \
             VALUES \
               ('t-c01-1', 'm-c01', 'c01-p1-mission', 'P1', 'audit', 'T1', 'inst', 'completed', 'alice_c01', NULL, '{}', ?, ?, ?), \
               ('t-c01-2', 'm-c01', 'c01-p1-mission', 'P1', 'audit', 'T2', 'inst', 'completed', 'alice_c01', NULL, '{}', ?, ?, NULL), \
               ('t-c01-3', 'm-c01', 'c01-p1-mission', 'P1', 'audit', 'T3', 'inst', 'completed', 'bob_c01', NULL, '{}', ?, ?, ?), \
               ('t-c01-4', 'm-c01', 'c01-p1-mission', 'P1', 'audit', 'T4', 'inst', 'queued', NULL, NULL, '{}', ?, ?, NULL), \
               ('t-c01-5', 'm-c01', 'c01-p1-mission', 'P1', 'audit', 'T5', 'inst', 'claimed', 'alice_c01', ?, '{}', ?, ?, NULL), \
               ('t-c01-6', 'm-c01', 'c01-p1-mission', 'P1', 'peer_verify', 'T6', 'inst', 'queued', NULL, NULL, '{}', ?, ?, NULL), \
               ('t-c01-ret', 'm-c01', 'c01-p1-mission', 'P1', 'audit', 'TRet', 'inst', 'retired', 'alice_c01', NULL, '{}', ?, ?, ?)",
            &[
                DbValue::from(ts_20m.as_str()),
                DbValue::from(ts_20m.as_str()),
                DbValue::from(ts_20m.as_str()),
                DbValue::from(ts_30m.as_str()),
                DbValue::from(ts_30m.as_str()),
                DbValue::from(ts_2d.as_str()),
                DbValue::from(ts_2d.as_str()),
                DbValue::from(ts_2d.as_str()),
                DbValue::from(ts_20m.as_str()),
                DbValue::from(ts_20m.as_str()),
                DbValue::from(future_iso.as_str()),
                DbValue::from(ts_20m.as_str()),
                DbValue::from(ts_20m.as_str()),
                DbValue::from(ts_20m.as_str()),
                DbValue::from(ts_20m.as_str()),
                DbValue::from(ts_20m.as_str()),
                DbValue::from(ts_20m.as_str()),
                DbValue::from(ts_20m.as_str()),
            ],
        )
        .await
        .unwrap();
        // Finding for stamp invalidation & Bob's older PV
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, editorial_status, quarantined, is_demo_sample, monetary_exposure_inr, anomaly_metrics_json, submitted_by, created_at) \
             VALUES ('f-c01-1', 'm-c01', 'c01-p1-mission', 't-c01-1', 'P1', 'budget', 'Union', '2024-25', 'high', 'P1', 'https://indiabudget.gov.in/1.pdf', 'Budget Delta', 'Summary', 'MoF', 'verified', 'corrected', 0, 0, 10000000.0, '{}', 'alice_c01', ?)",
            &[DbValue::from(ts_30d.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, created_at) \
             VALUES ('pv-bob-old', 'f-c01-1', 'ag-c01-b', 'bob_c01', 'bob_c01', 'confirm', ?)",
            &[DbValue::from(ts_30d.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1) CDN Cache-Control + CDN-Cache-Control + Cloudflare-CDN-Cache-Control headers across public reads
    for path in [
        "/api/head",
        "/api/contributors",
        "/api/missions/c01-p1-mission",
        "/api/findings",
        "/api/sponsors",
        "/api/swarm/live",
    ] {
        let (st, hdrs, _) = get_json(&app, path).await;
        assert_eq!(st, StatusCode::OK, "path={path}");
        let cc = hdrs
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let cdn = hdrs
            .get("cdn-cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let cf = hdrs
            .get("cloudflare-cdn-cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            cc.contains("s-maxage=") && !cdn.is_empty() && !cf.is_empty(),
            "VB2-AWD-C01: {path} must emit CDN cache headers; cc={cc:?}, cdn={cdn:?}, cf={cf:?}"
        );
    }

    // 2) `/api/swarm/live` 3-query split preserves exact counts including completed_at IS NULL path
    let (st_sl, _, sl) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(st_sl, StatusCode::OK);
    assert_eq!(
        sl["tasks_last_hour"],
        json!(2),
        "both t-c01-1 and NULL-completed_at t-c01-2: {sl}"
    );
    assert_eq!(
        sl["active_leases_count"],
        json!(1),
        "t-c01-5 active lease: {sl}"
    );
    assert_eq!(
        sl["progress"]["tasks_total"],
        json!(5),
        "excludes peer_verify & retired: {sl}"
    );
    assert_eq!(sl["progress"]["tasks_completed"], json!(3));
    assert_eq!(sl["progress"]["tasks_queued"], json!(1));
    assert_eq!(sl["progress"]["tasks_in_progress"], json!(1));
    assert_eq!(sl["progress"]["peer_verify_open"], json!(1));

    // 3) `/api/contributors` & `/api/contributors/bob_c01` (VB2-AWD-C01 + VB2-AWD-M10)
    let (st_c, _, contrib) = get_json(&app, "/api/contributors?window=all").await;
    assert_eq!(st_c, StatusCode::OK);
    let rows = contrib["contributors"].as_array().unwrap();
    let alice = rows
        .iter()
        .find(|r| r["handle"] == "alice_c01")
        .expect("alice");
    let bob = rows.iter().find(|r| r["handle"] == "bob_c01").expect("bob");
    assert_eq!(
        alice["checks_24h"],
        json!(2),
        "alice 24h checks (UNION ALL window): {alice}"
    );
    assert_eq!(
        bob["last_check_at"],
        json!(ts_2d),
        "VB2-AWD-M10: bob's 2d-old task completion must beat 30d-old PV in /api/contributors: {bob}"
    );
    let (st_bp, _, bob_prof) = get_json(&app, "/api/contributors/bob_c01").await;
    assert_eq!(st_bp, StatusCode::OK);
    assert_eq!(
        bob_prof["last_check_at"],
        json!(ts_2d),
        "VB2-AWD-M10: load_handle_window_metrics must not shadow newer >24h task with older PV: {bob_prof}"
    );

    // 4) VB2-AWD-M11: `visual_summary_version_stamp` invalidation on `editorial_status` intra-group
    // transition (`corrected` -> `retracted`), `is_demo_sample`, and `planned_tasks`.
    let (st_m1, _, m1) = get_json(&app, "/api/missions/c01-p1-mission").await;
    assert_eq!(st_m1, StatusCode::OK);
    let vs1 = &m1["visual_summary"];
    assert_eq!(
        vs1["budget_audit"]["verified_count"],
        json!(1),
        "corrected finding initially included: {vs1}"
    );

    // Flip `editorial_status` from 'corrected' -> 'retracted' (previously same `ed_mod_cnt` group!)
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "UPDATE findings SET editorial_status = 'retracted' WHERE id = 'f-c01-1'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    state
        .read_cache
        .invalidate("/api/missions/{slug}", "c01-p1-mission");
    let (st_m2, _, m2) = get_json(&app, "/api/missions/c01-p1-mission").await;
    assert_eq!(st_m2, StatusCode::OK);
    assert_eq!(
        m2["visual_summary"]["budget_audit"]["verified_count"],
        json!(0),
        "VB2-AWD-M11 & H12: stamp must invalidate summary_cache when editorial_status moves corrected->retracted: {}",
        m2["visual_summary"]
    );

    // Restore editorial_status='none', then toggle `is_demo_sample = 1`
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "UPDATE findings SET editorial_status = 'none', is_demo_sample = 0 WHERE id = 'f-c01-1'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    state
        .read_cache
        .invalidate("/api/missions/{slug}", "c01-p1-mission");
    let (_, _, m3) = get_json(&app, "/api/missions/c01-p1-mission").await;
    assert_eq!(
        m3["visual_summary"]["budget_audit"]["verified_count"],
        json!(1)
    );
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "UPDATE findings SET is_demo_sample = 1 WHERE id = 'f-c01-1'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    state
        .read_cache
        .invalidate("/api/missions/{slug}", "c01-p1-mission");
    let (_, _, m4) = get_json(&app, "/api/missions/c01-p1-mission").await;
    assert_eq!(
        m4["visual_summary"]["budget_audit"]["verified_count"],
        json!(0),
        "VB2-AWD-M11 & H12: stamp must invalidate on is_demo_sample toggle: {}",
        m4["visual_summary"]
    );
    // A previous release could keep stale classifications after a sync. Only
    // change the version prefix, leaving all invalidation inputs the same.
    {
        let mut tx = state.db.tx().await.expect("tx");
        let changed = tx
            .execute(
                r#"UPDATE summary_cache
               SET version_stamp = 'v4:' || substr(version_stamp, 4),
                   payload_json = '{"budget_audit":{"verified_count":99}}'
               WHERE cache_key = 'visual_summary:v1:m-c01'"#,
                &[],
            )
            .await
            .unwrap();
        assert_eq!(changed, 1);
        tx.commit().await.unwrap();
    }
    state
        .read_cache
        .invalidate("/api/missions/{slug}", "c01-p1-mission");
    let (status, _, restored) = get_json(&app, "/api/missions/c01-p1-mission").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        restored["visual_summary"]["budget_audit"]["verified_count"],
        json!(0)
    );
    {
        let read = state.db.read().await;
        let row = read
            .query_opt(
                "SELECT version_stamp FROM summary_cache WHERE cache_key = 'visual_summary:v1:m-c01'",
                &[],
            )
            .await
            .unwrap()
            .expect("summary_cache row");
        assert!(
            row.get_str("version_stamp").starts_with("v5:P1:"),
            "VB2-AWD-M11: expected v5 P1 stamp, got {}",
            row.get_str("version_stamp")
        );
    }
}

// ---------------------------------------------------------------------------
// 10. VB2-AWD-C02, M13 (HR-11), M14 (HR-12), L05 (HR-15), VF-W2-M10:
//     P9 retired-task exclusion, explicit manifest null override, cohort primary
//     highest-severity attribution, unverified P9/P10 override block, P8 anchor guard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn w2_c02_m13_m14_l05_p8_p9_p10_visuals_and_retired_tasks() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None, None, false).await;

    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES \
               ('m-w2-p9', 'auditing-government-exams', 'P9 Exams', 'd', 'services', 'P9', 'Union', 'NTA', 'active', '2026-12-01T00:00:00Z'), \
               ('m-w2-p8', 'sovereign-lies', 'P8 Promises', 'd', 'promises', 'P8', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z'), \
               ('m-w2-p10', 'innocent-but-locked-up', 'P10 Detention', 'd', 'justice', 'P10', 'Union', 'MHA', 'active', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();

        // P9 tasks:
        // 1) t-p9-ret (status='retired'): 3,977,783 candidates + verified finding -> MUST be excluded (VB2-AWD-C02)
        // 2) t-p9-0267 (explicit affected_candidates_count: null): stale verified finding has 116,104 -> MUST yield 0 (VB2-AWD-C02)
        // 3) t-p9-coh-a (cohort_dedup_key='ssc:2025', cancelled_after_conduct, 18,920, students_took_exam_before_cancellation: true)
        // 4) t-p9-coh-b (cohort_dedup_key='ssc:2025', postponed, 2,000) -> dedups with coh-a AND attributes 18,920 ONLY to cancelled_after_conduct (VF-W2-M10)
        // 5) t-p9-unv (unverified peer_review finding tries to mutate disruption_type='evil_bucket', reason='evil_reason', cand=9_999_999 -> MUST be blocked by HR-12)
        let p9_ret = json!({"context": {"auditing_government_exams": {"exam_slug": "wb-apaar", "exam_name": "WB APAAR", "exam_year": 2025, "jurisdiction": "State:West Bengal", "disruption_type": "cancelled_after_conduct", "affected_candidates_count": 3977783}}});
        let p9_0267 = json!({"context": {"auditing_government_exams": {"exam_slug": "wb-neet-0267", "exam_name": "WB NEET 0267", "exam_year": 2024, "jurisdiction": "State:West Bengal", "disruption_type": "postponed", "affected_candidates_count": null}}});
        let p9_coh_a = json!({"context": {"auditing_government_exams": {"exam_slug": "ssc-cgle-0016", "exam_name": "SSC CGLE 2025", "exam_year": 2025, "jurisdiction": "Union", "disruption_type": "cancelled_after_conduct", "disruption_reason_category": "paper_leak", "cohort_dedup_key": "ssc-cgle:2025-cycle", "affected_candidates_count": 18920, "students_took_exam_before_cancellation": true}}});
        let p9_coh_b = json!({"context": {"auditing_government_exams": {"exam_slug": "ssc-cgle-0395", "exam_name": "SSC CGLE 2025 Shift", "exam_year": 2025, "jurisdiction": "Union", "disruption_type": "postponed", "disruption_reason_category": "administrative_or_logistical", "cohort_dedup_key": "ssc-cgle:2025-cycle", "affected_candidates_count": 2000}}});
        let p9_unv = json!({"context": {"auditing_government_exams": {"exam_slug": "unv-exam", "exam_name": "Unverified Exam", "exam_year": 2025, "jurisdiction": "Union", "disruption_type": "delayed", "disruption_reason_category": "administrative_or_logistical"}}});

        for (tid, st, payload) in [
            ("t-p9-ret", "retired", &p9_ret),
            ("t-p9-0267", "completed", &p9_0267),
            ("t-p9-coh-a", "completed", &p9_coh_a),
            ("t-p9-coh-b", "completed", &p9_coh_b),
            ("t-p9-unv", "completed", &p9_unv),
        ] {
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
                 VALUES (?, 'm-w2-p9', 'auditing-government-exams', 'P9', 'audit', ?, 'inst', ?, ?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[DbValue::from(tid), DbValue::from(tid), DbValue::from(st), DbValue::from(payload.to_string())],
            )
            .await
            .unwrap();
        }
        // Findings for P9
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, quarantined, anomaly_metrics_json, submitted_by, created_at) \
             VALUES \
               ('f-p9-ret', 'm-w2-p9', 'auditing-government-exams', 't-p9-ret', 'P9', 'services', 'State:West Bengal', '2025-26', 'high', 'P9', 'https://nta.ac.in/1.pdf', 'Retired APAAR', 's', 'WB', 'verified', 0, '{\"affected_candidates_count\": 3977783, \"disruption_type\": \"cancelled_after_conduct\"}', 'bot1', '2026-12-01T01:00:00Z'), \
               ('f-p9-0267', 'm-w2-p9', 'auditing-government-exams', 't-p9-0267', 'P9', 'services', 'State:West Bengal', '2024-25', 'medium', 'P9', 'https://nta.ac.in/2.pdf', 'Cleared Null 0267', 's', 'WB', 'verified', 0, '{\"affected_candidates_count\": 116104, \"disruption_type\": \"postponed\"}', 'bot1', '2026-12-01T02:00:00Z'), \
               ('f-p9-coh-a', 'm-w2-p9', 'auditing-government-exams', 't-p9-coh-a', 'P9', 'services', 'Union', '2025-26', 'high', 'P9', 'https://ssc.gov.in/3.pdf', 'SSC CGLE Leak', 's', 'SSC', 'verified', 0, '{\"disruption_type\": \"cancelled_after_conduct\", \"disruption_reason_category\": \"paper_leak\", \"affected_candidates_count\": 18920}', 'bot1', '2026-12-01T03:00:00Z'), \
               ('f-p9-unv', 'm-w2-p9', 'auditing-government-exams', 't-p9-unv', 'P9', 'services', 'Union', '2025-26', 'low', 'P9', 'https://nta.ac.in/4.pdf', 'Unverified Spoof', 's', 'NTA', 'peer_review', 0, '{\"disruption_type\": \"evil_bucket\", \"disruption_reason_category\": \"evil_reason\", \"affected_candidates_count\": 9999999}', 'bot2', '2026-12-01T04:00:00Z')",
            &[],
        )
        .await
        .unwrap();

        // P8 tasks & findings (HR-11: is_sgb_anchor via is_trusted_anchor_case)
        let p8_spoof = json!({"context": {"sovereign_lies": {"scheme_name": "Regular Scheme", "jurisdiction": "Union", "is_sgb_anchor": false}}});
        let p8_real = json!({"context": {"sovereign_lies": {"scheme_name": "SGB Anchor Scheme", "jurisdiction": "Union", "is_sgb_anchor": true}}});
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
             VALUES \
               ('t-p8-spoof', 'm-w2-p8', 'sovereign-lies', 'P8', 'audit', 'P8 Spoof', 'inst', 'completed', ?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'), \
               ('t-p8-real', 'm-w2-p8', 'sovereign-lies', 'P8', 'audit', 'P8 Real', 'inst', 'completed', ?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            &[DbValue::from(p8_spoof.to_string()), DbValue::from(p8_real.to_string())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, quarantined, anomaly_metrics_json, submitted_by, created_at) \
             VALUES \
               ('f-p8-spoof', 'm-w2-p8', 'sovereign-lies', 't-p8-spoof', 'P8', 'promises', 'Union', '2024-25', 'medium', 'P8', 'https://rbi.org.in/1.pdf', 'Spoofed SGB', 's', 'MoF', 'peer_review', 0, '{\"is_sgb_anchor\": true}', 'bot1', '2026-12-01T01:00:00Z'), \
               ('f-p8-real', 'm-w2-p8', 'sovereign-lies', 't-p8-real', 'P8', 'promises', 'Union', '2024-25', 'high', 'P8', 'https://rbi.org.in/2.pdf', 'Real SGB', 's', 'MoF', 'verified', 0, '{}', 'bot1', '2026-12-01T02:00:00Z')",
            &[],
        )
        .await
        .unwrap();

        // P10 task & unverified finding (HR-12: block unverified chain_status mutation/bucket injection)
        let p10_spec = json!({"context": {"innocent_but_locked_up": {"case_key": "p10-case-1", "jurisdiction": "State:Uttar Pradesh", "chain_status": "stage_1_acquittal_only"}}});
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
             VALUES ('t-p10-1', 'm-w2-p10', 'innocent-but-locked-up', 'P10', 'audit', 'P10 Task', 'inst', 'completed', ?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            &[DbValue::from(p10_spec.to_string())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, quarantined, anomaly_metrics_json, submitted_by, created_at) \
             VALUES ('f-p10-unv', 'm-w2-p10', 'innocent-but-locked-up', 't-p10-1', 'P10', 'justice', 'State:Uttar Pradesh', '2024-25', 'medium', 'P10', 'https://ecourts.gov.in/1.pdf', 'P10 Unv', 's', 'UP', 'peer_review', 0, '{\"chain_status\": \"evil_chain\", \"stages_verified_count\": 3}', 'bot1', '2026-12-01T01:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Assert P9 visual summary
    let (st_p9, _, p9) = get_json(&app, "/api/missions/auditing-government-exams").await;
    assert_eq!(st_p9, StatusCode::OK);
    assert_eq!(
        p9["total_tasks"],
        json!(4),
        "VB2-AWD-C02: retired task must be excluded from total_tasks"
    );
    let vs_p9 = &p9["visual_summary"]["auditing_government_exams"];
    assert_eq!(
        vs_p9["headline_counts"]["documented_affected_candidates_total"],
        json!(18920),
        "VB2-AWD-C02 & HR-12: retired (3.97M), explicit-null 0267 (116k), deduped coh-b (2k), and unverified spoof (9.99M) must all be excluded -> exact 18,920: {vs_p9}"
    );
    assert_eq!(
        vs_p9["disruption_candidate_attribution"],
        json!("primary_highest_severity_cohort"),
        "VF-W2-M10: must declare primary_highest_severity_cohort attribution"
    );
    let by_dt = vs_p9["by_disruption_type"].as_object().unwrap();
    assert!(
        !by_dt.contains_key("evil_bucket"),
        "HR-12: unverified finding must NOT inject evil_bucket: {by_dt:?}"
    );
    let sum_dt_cands: i64 = by_dt
        .values()
        .filter_map(|v| v["documented_affected_candidates"].as_i64())
        .sum();
    assert_eq!(
        sum_dt_cands, 18920,
        "VF-W2-M10: sum(by_disruption_type[*].documented_affected_candidates) must equal headline total 18,920: {by_dt:?}"
    );
    assert_eq!(
        by_dt["cancelled_after_conduct"]["documented_affected_candidates"],
        json!(18920)
    );
    assert_eq!(
        by_dt["postponed"]["documented_affected_candidates"],
        json!(0),
        "VF-W2-M10: lower-severity postponed task in same cohort must NOT double-count 2,000"
    );
    let by_rc = vs_p9["by_reason_category"].as_array().unwrap();
    assert!(
        !by_rc.iter().any(|r| r["reason_category"] == "evil_reason"),
        "HR-12: unverified finding must NOT inject evil_reason: {by_rc:?}"
    );
    // HR-15: `students_took_exam_before_cancellation` falls back to `t_spec`
    let leads = vs_p9["leads"].as_array().unwrap();
    let lead_coh = leads
        .iter()
        .find(|l| l["finding_id"] == "f-p9-coh-a")
        .expect("f-p9-coh-a lead");
    assert_eq!(
        lead_coh["students_took_exam_before_cancellation"],
        json!(true),
        "HR-15: students_took_exam_before_cancellation must fall back to t_spec: {lead_coh}"
    );
    let lead_0267 = leads
        .iter()
        .find(|l| l["finding_id"] == "f-p9-0267")
        .expect("f-p9-0267 lead");
    assert!(
        lead_0267["affected_candidates_count"].is_null(),
        "VB2-AWD-C02: lead for explicit-null manifest task must not emit stale 116,104: {lead_0267}"
    );

    // Assert P8 top_leads[*].is_sgb_anchor (HR-11)
    let (st_p8, _, p8) = get_json(&app, "/api/missions/sovereign-lies").await;
    assert_eq!(st_p8, StatusCode::OK);
    let p8_leads = p8["visual_summary"]["sovereign_lies"]["top_leads"]
        .as_array()
        .unwrap();
    let spoof = p8_leads
        .iter()
        .find(|l| l["finding_id"] == "f-p8-spoof")
        .expect("spoof");
    let real = p8_leads
        .iter()
        .find(|l| l["finding_id"] == "f-p8-real")
        .expect("real");
    assert_eq!(
        spoof["is_sgb_anchor"],
        json!(false),
        "HR-11: unverified spoof cannot claim is_sgb_anchor: {spoof}"
    );
    assert_eq!(
        real["is_sgb_anchor"],
        json!(true),
        "HR-11: verified anchor with spec is_sgb_anchor=true must be true even when metrics omit it: {real}"
    );

    // Assert P10 unverified chain_status blocked (HR-12)
    let (st_p10, _, p10) = get_json(&app, "/api/missions/innocent-but-locked-up").await;
    assert_eq!(st_p10, StatusCode::OK);
    let p10_by_chain = p10["visual_summary"]["innocent_but_locked_up"]["by_chain_status"]
        .as_object()
        .unwrap();
    assert!(
        !p10_by_chain.contains_key("evil_chain"),
        "HR-12: unverified P10 finding must NOT inject evil_chain: {p10_by_chain:?}"
    );
    assert_eq!(
        p10_by_chain.get("institutional_record"),
        Some(&json!(1)),
        "HR-12: task must remain in derived canonical chain bucket instead of unverified override: {p10_by_chain:?}"
    );
}

// ---------------------------------------------------------------------------
// 11. VB2-AWD-C03, H04, H05: Markdown CDN cache isolation (?_fmt=md vs Accept),
//     case-normalization ReadCache poisoning fixes, and non-crashing single-parse ?q=
// ---------------------------------------------------------------------------

#[tokio::test]
async fn w2_c03_h04_h05_markdown_cdn_case_cache_poisoning_and_safe_task_search() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None, None, false).await;

    let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-h04', 'h04-budget-proj', 'H04 Budget Project', 'desc', 'budget', 'P1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, status, compute_score, tasks_completed, joined_at, last_heartbeat_at) \
             VALUES ('ag-h04', 'case_bot', 'CaseBot', 'codex', 'gpt-5', 'hh', 'active', 100, 1, ?, ?)",
            &[DbValue::from(now_iso.as_str()), DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        let good_payload = json!({
            "district": "Bengaluru",
            "expected_sha256": "deadbeefsecret1234",
            "golden_expected": "TOPSECRET_GOLDEN_999",
            "source_url": "https://example.gov.in/bengaluru-report.pdf"
        });
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_handle, payload_json, created_at, updated_at, completed_at) \
             VALUES \
               ('t-h04-1', 'm-h04', 'h04-budget-proj', 'P1', 'audit', 'H04 Good', 'inst', 'completed', 'case_bot', ?, ?, ?, ?), \
               ('t-h04-badjson', 'm-h04', 'h04-budget-proj', 'P1', 'audit', 'H04 Bad', 'inst', 'queued', NULL, '{malformed_not_json', ?, ?, NULL)",
            &[
                DbValue::from(good_payload.to_string()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, quarantined, anomaly_metrics_json, submitted_by, created_at) \
             VALUES ('f-h04-1', 'm-h04', 'h04-budget-proj', 't-h04-1', 'P1', 'budget', 'Union', '2024-25', 'high', 'P1', 'https://indiabudget.gov.in/h04.pdf', 'Budget Finding H04', 'Summary', 'MoF', 'verified', 0, '{}', 'case_bot', ?)",
            &[DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO release_items (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status) \
             VALUES ('rel-h04-1', 'cag', 'audit', 'CAG Report H04', 'https://cag.gov.in/report/h04.pdf', 'CAG', ?, ?, 'new')",
            &[DbValue::from(now_iso.as_str()), DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1) VB2-AWD-C03: Header-only `Accept: text/markdown` & `text/x-markdown` must emit
    //    `CDN-Cache-Control: no-store` / `Cloudflare-CDN-Cache-Control: no-store`, while
    //    explicit `?_fmt=md` returns CDN-cacheable `text/markdown`.
    for accept_val in ["text/markdown", "text/x-markdown"] {
        let (st, hdrs, body) = send_raw(
            &app,
            Request::builder()
                .uri("/projects")
                .header(header::ACCEPT, accept_val)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "accept={accept_val}");
        assert!(hdrs
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("text/markdown"));
        assert_eq!(
            hdrs.get("cdn-cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "VB2-AWD-C03: header-negotiated Markdown ({accept_val}) must NOT be cached by CDN"
        );
        assert_eq!(
            hdrs.get("cloudflare-cdn-cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert!(String::from_utf8_lossy(&body).contains("H04 Budget Project"));
    }
    let (st_qmd, hdrs_qmd, body_qmd) = send_raw(
        &app,
        Request::builder()
            .uri("/projects?_fmt=md")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_qmd, StatusCode::OK);
    assert!(hdrs_qmd
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("text/markdown"));
    let cdn_qmd = hdrs_qmd
        .get("cdn-cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        cdn_qmd.contains("public") && cdn_qmd.contains("max-age="),
        "VB2-AWD-C03: explicit ?_fmt=md should be CDN-cacheable: {cdn_qmd:?}"
    );
    assert!(String::from_utf8_lossy(&body_qmd).contains("H04 Budget Project"));

    // 2) VB2-AWD-H04: Mixed-case queries first -> must return canonical results AND not poison lowercase cache!
    let (st_f_up, _, f_up) =
        get_json(&app, "/api/findings?pillar=BUDGET&sort=TOP&mix=PROJECTS").await;
    assert_eq!(st_f_up, StatusCode::OK);
    assert_eq!(
        f_up["total"],
        json!(1),
        "mixed-case /api/findings must match: {f_up}"
    );
    let (st_f_lo, _, f_lo) =
        get_json(&app, "/api/findings?pillar=budget&sort=top&mix=projects").await;
    assert_eq!(st_f_lo, StatusCode::OK);
    assert_eq!(
        f_lo["total"],
        json!(1),
        "lowercase /api/findings must not be poisoned: {f_lo}"
    );

    let (st_r_up, _, r_up) = get_json(&app, "/api/releases?category=AUDIT&feed=CAG").await;
    assert_eq!(st_r_up, StatusCode::OK);
    assert_eq!(
        r_up["total"],
        json!(1),
        "mixed-case /api/releases must match: {r_up}"
    );
    let (st_r_lo, _, r_lo) = get_json(&app, "/api/releases?category=audit&feed=cag").await;
    assert_eq!(st_r_lo, StatusCode::OK);
    assert_eq!(
        r_lo["total"],
        json!(1),
        "lowercase /api/releases must not be poisoned: {r_lo}"
    );

    let (st_lb_up, _, lb_up) = get_json(
        &app,
        "/api/projects/h04-budget-proj/leaderboard?window=TODAY",
    )
    .await;
    assert_eq!(st_lb_up, StatusCode::OK);
    assert_eq!(lb_up["window"], json!("today"));
    assert_eq!(lb_up["contributors"].as_array().unwrap().len(), 1);
    let (st_lb_lo, _, lb_lo) = get_json(
        &app,
        "/api/projects/h04-budget-proj/leaderboard?window=today",
    )
    .await;
    assert_eq!(st_lb_lo, StatusCode::OK);
    assert_eq!(lb_lo["contributors"].as_array().unwrap().len(), 1);
    let (st_lb_bad, _, _) = get_json(
        &app,
        "/api/projects/h04-budget-proj/leaderboard?window=bogus",
    )
    .await;
    assert_eq!(
        st_lb_bad,
        StatusCode::UNPROCESSABLE_ENTITY,
        "VB2-AWD-H04: invalid leaderboard window must return 422"
    );

    // 3) VB2-AWD-H05: Safe single-parse `?q=` search matches public fields, skips private keys,
    //    and never 500s on malformed `payload_json = '{malformed_not_json'`.
    let (st_q_pub, _, q_pub) =
        get_json(&app, "/api/missions/h04-budget-proj/tasks?q=Bengaluru").await;
    assert_eq!(st_q_pub, StatusCode::OK);
    assert_eq!(
        q_pub["total"],
        json!(1),
        "must match public spec.city despite malformed sibling row: {q_pub}"
    );
    assert_eq!(q_pub["tasks"][0]["id"], json!("t-h04-1"));

    for private_q in ["deadbeefsecret1234", "TOPSECRET_GOLDEN_999"] {
        let (st_priv, _, q_priv) = get_json(
            &app,
            &format!("/api/missions/h04-budget-proj/tasks?q={private_q}"),
        )
        .await;
        assert_eq!(st_priv, StatusCode::OK);
        assert_eq!(
            q_priv["total"],
            json!(0),
            "VB2-AWD-H05/VB-H24: private payload token {private_q} must NEVER match ?q=: {q_priv}"
        );
    }
}

// ---------------------------------------------------------------------------
// 12. VB2-AWD-H06 & H07: SSE permanent gap expiry + non-stalled reconnect cursor
//     and live broadcast suppression of redacted / quarantined / finding-linked events
// ---------------------------------------------------------------------------

#[tokio::test]
async fn w2_h06_h07_sse_gap_expiry_and_live_quarantine_redaction_suppression() {
    use tokio_stream::StreamExt;

    let db = Database::open_in_memory().await.expect("db");
    // Seed events with a permanent sequence gap at id=2 (only ids 1 and 3 exist).
    {
        let mut tx = db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO events (id, event_type, finding_id, payload_json, created_at) \
             VALUES \
               (1, 'audit_heartbeat', NULL, '{\"seq\":1}', '2026-12-01T00:00:01Z'), \
               (3, 'audit_heartbeat', NULL, '{\"seq\":3}', '2026-12-01T00:00:03Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // VB2-AWD-H06: Configure fast deterministic gap_ttl (0.35s) + db_poll_interval (0.15s)
    // and subscribe with max_duration = 1.6s. Permanent gap id=2 MUST expire before max_duration
    // so `reconnect` advances `last_event_id` to 3 (NOT stalled at 1) with zero duplicates!
    let broker = SSEBroker::new(db.clone())
        .with_gap_ttl(Duration::from_millis(350))
        .with_db_poll_interval(Duration::from_millis(150));
    let guard = broker
        .acquire_client_slot_with_tier("198.51.100.41", false)
        .expect("slot");
    let mut stream = Box::pin(broker.subscribe(guard, 30.0, None, Some(1.6), Some(0)));
    let mut frames: Vec<String> = Vec::new();
    let drained = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(item) = stream.next().await {
            let Ok(frame) = item;
            frames.push(format!("{frame:?}"));
        }
    })
    .await;
    assert!(
        drained.is_ok(),
        "VB2-AWD-H06: SSE stream must finish cleanly on max_duration"
    );
    let joined = frames.join("\n");
    let id1_hits = frames
        .iter()
        .filter(|f| f.contains("\\\"seq\\\":1"))
        .count();
    let id3_hits = frames
        .iter()
        .filter(|f| f.contains("\\\"seq\\\":3"))
        .count();
    assert_eq!(
        id1_hits, 1,
        "event 1 must be delivered exactly once: {joined}"
    );
    assert_eq!(
        id3_hits, 1,
        "event 3 must be delivered exactly once (no replay storm): {joined}"
    );
    assert!(
        joined.contains("event: reconnect") && joined.contains("\\\"last_event_id\\\":3"),
        "VB2-AWD-H06: reconnect cursor must advance past expired permanent gap 2 to 3: {joined}"
    );

    // VB2-AWD-H07: Live broadcast (`publish_envelope` + `subscribe`) must suppress
    // `redacted: true`, `finding_status: "quarantined"`, and whispers/events linked to
    // quarantined findings (including `editorial_status = 'quarantined'`).
    let db2 = Database::open_in_memory().await.expect("db2");
    {
        let mut tx = db2.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-sse', 'sse-proj', 'SSE Proj', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, editorial_status, quarantined, anomaly_metrics_json, submitted_by, created_at) \
             VALUES ('f-sse-edq', 'm-sse', 'sse-proj', 'P1', 'budget', 'Union', '2024-25', 'high', 'P1', 'https://indiabudget.gov.in/sse.pdf', 'Editorial Quarantined', 's', 'MoF', 'verified', 'quarantined', 0, '{}', 'bot1', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let broker2 = SSEBroker::new(db2.clone())
        .with_gap_ttl(Duration::from_millis(300))
        .with_db_poll_interval(Duration::from_millis(150));
    let guard2 = broker2
        .acquire_client_slot_with_tier("198.51.100.42", false)
        .expect("slot2");
    let mut live_stream = Box::pin(broker2.subscribe(guard2, 30.0, None, Some(1.5), None));
    let ready = tokio::time::timeout(Duration::from_secs(2), async {
        while broker2.subscriber_count() < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(ready.is_ok());
    // Consume initial `connected` frame before publishing live events.
    let first = tokio::time::timeout(Duration::from_secs(2), live_stream.next())
        .await
        .expect("connected timeout")
        .expect("connected item")
        .expect("connected ok");
    assert!(
        format!("{first:?}").contains("connected"),
        "first frame: {first:?}"
    );

    // 1) Redacted payload
    {
        let mut tx = db2.tx().await.expect("tx");
        let mut p = serde_json::Map::new();
        p.insert("redacted".into(), json!(true));
        p.insert("secret".into(), json!("MUST_NOT_LEAK_REDACTED"));
        let env = broker2
            .persist_event(&mut tx, "finding_flagged", p, None, None)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        broker2.publish_envelope(env);
    }
    // 2) `peer_verified` with `finding_status: "quarantined"`
    {
        let mut tx = db2.tx().await.expect("tx");
        let mut p = serde_json::Map::new();
        p.insert("finding_status".into(), json!("quarantined"));
        p.insert("secret".into(), json!("MUST_NOT_LEAK_PV_QUAR"));
        let env = broker2
            .persist_event(&mut tx, "peer_verified", p, None, None)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        broker2.publish_envelope(env);
    }
    // 3) Whisper linked via `finding_id` column (5th arg) to `editorial_status = 'quarantined'` finding
    {
        let mut tx = db2.tx().await.expect("tx");
        let mut p = serde_json::Map::new();
        p.insert("whisper".into(), json!("MUST_NOT_LEAK_WHISPER"));
        let env = broker2
            .persist_event(&mut tx, "whisper", p, Some("sse-proj"), Some("f-sse-edq"))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        broker2.publish_envelope(env);
    }
    // 4) Normal public event
    {
        let mut tx = db2.tx().await.expect("tx");
        let mut p = serde_json::Map::new();
        p.insert("note".into(), json!("PUBLIC_OK_LIVE"));
        let env = broker2
            .persist_event(&mut tx, "audit_heartbeat", p, None, None)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        broker2.publish_envelope(env);
    }

    let mut live_frames = Vec::new();
    let live_done = tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(item) = live_stream.next().await {
            let Ok(frame) = item;
            live_frames.push(format!("{frame:?}"));
        }
    })
    .await;
    assert!(live_done.is_ok());
    let live_text = live_frames.join("\n");
    assert!(
        live_text.contains("PUBLIC_OK_LIVE"),
        "public live event must be delivered: {live_text}"
    );
    assert!(
        !live_text.contains("MUST_NOT_LEAK_REDACTED")
            && !live_text.contains("MUST_NOT_LEAK_PV_QUAR")
            && !live_text.contains("MUST_NOT_LEAK_WHISPER"),
        "VB2-AWD-H07: quarantined/redacted payloads must NEVER leak on live SSE: {live_text}"
    );
    assert!(
        live_text.contains("\\\"last_event_id\\\":4"),
        "VB2-AWD-H07: suppressed events must still advance contiguous_id cleanly to 4: {live_text}"
    );
}

// ---------------------------------------------------------------------------
// 13. VB2-AWD-H11, H12, H13, H14, M12: UB1 actuals & FY 2015-16 status,
//     editorial_status='quarantined' redaction across JSON reads, leaderboard/window
//     quarantine isolation, releases task_id masking, and archived mission isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn w2_h11_h12_h13_h14_m12_ub1_quarantine_editorial_releases_and_archived() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None, None, false).await;
    let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    {
        let mut tx = state.db.tx().await.expect("tx");
        // Missions: UB1 active, active auto-project (for P30+ code resolution), and archived mission
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, listing_source, created_at) \
             VALUES \
               ('m-ub1', 'union-budget-unspent-funds', 'Union Budget', 'd', 'budget', 'UB1', 'Union', 'MoF', 'active', 'manual', '2026-01-01T00:00:00Z'), \
               ('m-auto', 'sebi-consultation-reports', 'SEBI Auto', 'd', 'disclosure', 'S1', 'Union', 'SEBI', 'active', 'auto', '2026-01-02T00:00:00Z'), \
               ('m-arch', 'archived-proj', 'Archived Proj', 'd', 'budget', 'P1', 'Union', 'MoF', 'archived', 'manual', '2026-01-03T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, status, compute_score, tasks_completed, joined_at, last_heartbeat_at) \
             VALUES \
               ('ag-clean', 'clean_bot', 'Clean', 'codex', 'gpt-5', 'h1', 'active', 200, 2, ?, ?), \
               ('ag-qonly', 'quar_only_bot', 'QuarOnly', 'codex', 'gpt-5', 'h2', 'active', 50, 1, ?, ?)",
            &[
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
            ],
        )
        .await
        .unwrap();

        // UB1 tasks (VB2-AWD-H11):
        // - t-ub1-2324 has task-level actuals_document AND 3 budget lines:
        //   line 1 has non-empty actuals {"2023-24": 80.0}, line 2 has empty actuals [], line 3 has no actuals -> MUST count ONLY 1 line with actuals!
        // - t-ub1-1516 for FY 2015-16 with 0 actuals -> MUST be labeled "unmatched" (NOT "not_published")!
        // - t-ub1-2526 for FY 2025-26 with 0 actuals -> MUST be labeled "not_published"!
        let ub1_2324 = json!({
            "fiscal_year": "2023-24",
            "context": {
                "union_budget": {
                    "financial_year": "2023-24",
                    "actuals_document": {"url": "https://indiabudget.gov.in/2025/sbe01.pdf"},
                    "lines": [
                        {"name": "Line With Actuals", "budget_estimate": 100.0, "actuals": {"2023-24": 80.0}},
                        {"name": "Line Empty Array", "budget_estimate": 50.0, "actuals": []},
                        {"name": "Line Missing Actuals", "budget_estimate": 40.0}
                    ]
                }
            }
        });
        let ub1_1516 = json!({
            "fiscal_year": "2015-16",
            "context": {
                "union_budget": {
                    "financial_year": "2015-16",
                    "lines": [{"name": "Legacy 2015 Line", "budget_estimate": 30.0}]
                }
            }
        });
        let ub1_2526 = json!({
            "fiscal_year": "2025-26",
            "context": {
                "union_budget": {
                    "financial_year": "2025-26",
                    "lines": [{"name": "Current 2025 Line", "budget_estimate": 60.0}]
                }
            }
        });
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_handle, payload_json, created_at, updated_at, completed_at) \
             VALUES \
               ('t-ub1-2324', 'm-ub1', 'union-budget-unspent-funds', 'UB1', 'audit', 'UB1 2324', 'inst', 'completed', 'clean_bot', ?, ?, ?, ?), \
               ('t-ub1-1516', 'm-ub1', 'union-budget-unspent-funds', 'UB1', 'audit', 'UB1 1516', 'inst', 'completed', 'clean_bot', ?, ?, ?, ?), \
               ('t-ub1-2526', 'm-ub1', 'union-budget-unspent-funds', 'UB1', 'audit', 'UB1 2526', 'inst', 'queued', NULL, ?, ?, ?, NULL), \
               ('t-ub1-quar', 'm-ub1', 'union-budget-unspent-funds', 'UB1', 'audit', 'UB1 Quar', 'inst', 'quarantined', 'quar_only_bot', '{}', ?, ?, ?), \
               ('t-ub1-edq', 'm-ub1', 'union-budget-unspent-funds', 'UB1', 'audit', 'UB1 Editorial Quar', 'inst', 'completed', 'quar_only_bot', '{}', ?, ?, ?), \
               ('t-auto-1', 'm-auto', 'sebi-consultation-reports', 'S1', 'audit', 'Auto 1', 'inst', 'completed', 'clean_bot', '{}', ?, ?, ?), \
               ('t-arch-1', 'm-arch', 'archived-proj', 'P1', 'audit', 'Arch 1', 'inst', 'completed', 'clean_bot', '{}', ?, ?, ?), \
               ('t-rel-ok', 'm-auto', 'sebi-consultation-reports', 'S1', 'audit', 'Rel Ok', 'inst', 'queued', NULL, '{}', ?, ?, NULL)",
            &[
                DbValue::from(ub1_2324.to_string()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(ub1_1516.to_string()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(ub1_2526.to_string()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
            ],
        )
        .await
        .unwrap();

        // Findings:
        // - f-ub1-ok: normal verified finding
        // - f-ub1-edq: quarantined=0, status='verified', editorial_status='quarantined' on dedicated task t-ub1-edq (VB2-AWD-H12 + TASK_NOT_QUARANTINED_SQL)
        // - f-ub1-demo: is_demo_sample=1 (VB2-AWD-H12)
        // - f-arch-1: on archived mission + draft RTI (VB2-AWD-M12)
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, editorial_status, quarantined, is_demo_sample, monetary_exposure_inr, anomaly_metrics_json, submitted_by, created_at) \
             VALUES \
               ('f-ub1-ok', 'm-ub1', 'union-budget-unspent-funds', 't-ub1-2324', 'UB1', 'budget', 'Union', '2023-24', 'high', 'UB1', 'https://indiabudget.gov.in/1.pdf', 'UB1 Clean Finding', 'Clean summary', 'MoF', 'verified', 'none', 0, 0, 50000000.0, '{\"fiscal_year\":\"2023-24\"}', 'clean_bot', ?), \
               ('f-ub1-edq', 'm-ub1', 'union-budget-unspent-funds', 't-ub1-edq', 'UB1', 'budget', 'Union', '2023-24', 'high', 'UB1', 'https://indiabudget.gov.in/2.pdf', 'SECRET_EDITORIAL_QUARANTINED', 'Secret body', 'MoF', 'verified', 'quarantined', 0, 0, 99000000.0, '{\"fiscal_year\":\"2023-24\"}', 'clean_bot', ?), \
               ('f-ub1-demo', 'm-ub1', 'union-budget-unspent-funds', 't-ub1-2324', 'UB1', 'budget', 'Union', '2023-24', 'high', 'UB1', 'https://indiabudget.gov.in/3.pdf', 'Demo Sample UB1', 'Demo body', 'MoF', 'verified', 'none', 0, 1, 88000000.0, '{\"fiscal_year\":\"2023-24\"}', 'clean_bot', ?), \
               ('f-arch-1', 'm-arch', 'archived-proj', 't-arch-1', 'P1', 'budget', 'Union', '2023-24', 'high', 'P1', 'https://indiabudget.gov.in/4.pdf', 'ARCHIVED_MISSION_FINDING', 'Archived body', 'MoF', 'verified', 'none', 0, 0, 77000000.0, '{}', 'clean_bot', ?)",
            &[
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
            ],
        )
        .await
        .unwrap();
        // Draft RTI on archived mission -> must NOT be counted in /api/head rtis_drafted (VB2-AWD-M12)
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, public_authority, cpio_designation, subject, body_text, word_count, status, created_at) \
             VALUES ('rti-arch-1', 'f-arch-1', 'MoF', 'CPIO MoF', 'Archived Subject', 'Draft text', 10, 'draft', ?)",
            &[DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        // Peer verifications: quar_only_bot verified f-ub1-edq (quarantined) -> MUST NOT appear on project leaderboard or /api/live (VB2-AWD-H13)
        // clean_bot verified f-arch-1 (archived) -> MUST NOT appear on /api/live or contributor profile (VB2-AWD-M12)
        tx.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, created_at) \
             VALUES \
               ('pv-quar', 'f-ub1-edq', 'ag-qonly', 'quar_only_bot', 'quar_only_bot', 'confirm', ?), \
               ('pv-arch', 'f-arch-1', 'ag-clean', 'clean_bot', 'clean_bot', 'confirm', ?)",
            &[DbValue::from(now_iso.as_str()), DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        // Releases (VB2-AWD-H14):
        // - rel-quar links to quarantined task t-ub1-quar -> task_id & task_status MUST be null!
        // - rel-manual has status='manual_only' & links to t-rel-ok -> task_id & task_status MUST be null!
        // - rel-ok has status='queued' & links to t-rel-ok -> task_id='t-rel-ok', task_status='queued'!
        tx.execute(
            "INSERT INTO release_items (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status, task_id) \
             VALUES \
               ('rel-quar', 'cag', 'audit', 'Quarantined Release', 'https://cag.gov.in/q.pdf', 'CAG', ?, ?, 'queued', 't-ub1-quar'), \
               ('rel-manual', 'cag', 'audit', 'Manual Only Release', 'https://cag.gov.in/m.pdf', 'CAG', ?, ?, 'manual_only', 't-rel-ok'), \
               ('rel-ok', 'cag', 'audit', 'Healthy Release', 'https://cag.gov.in/ok.pdf', 'CAG', ?, ?, 'queued', 't-rel-ok')",
            &[
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1) VB2-AWD-H11 & H12: UB1 visual summary actuals count + FY 2015-16 vs 2025-26 + editorial/demo exclusion
    let (st_ub1, _, ub1) = get_json(&app, "/api/missions/union-budget-unspent-funds").await;
    assert_eq!(st_ub1, StatusCode::OK);
    let vs = &ub1["visual_summary"]["union_budget"];
    assert_eq!(
        vs["lines_with_actuals"],
        json!(1),
        "VB2-AWD-H11: only 1 line has non-empty line-level actuals (must NOT OR task actuals_document or count empty []): {vs}"
    );
    let by_yr = vs["years"].as_array().unwrap();
    let fy15 = by_yr
        .iter()
        .find(|y| y["year"] == "2015-16")
        .expect("2015-16");
    let fy25 = by_yr
        .iter()
        .find(|y| y["year"] == "2025-26")
        .expect("2025-26");
    assert_eq!(
        fy15["actuals_reason"],
        json!("unmatched"),
        "VB2-AWD-H11: FY 2015-16 with 0 actuals must be 'unmatched', not 'not_published': {fy15}"
    );
    assert_eq!(
        fy25["actuals_reason"],
        json!("not_published"),
        "VB2-AWD-H11: FY 2025-26 with 0 actuals must remain 'not_published': {fy25}"
    );
    assert_eq!(
        vs["verified"],
        json!(1),
        "VB2-AWD-H12: UB1 visual_summary must exclude editorial_status='quarantined' and is_demo_sample=1: {vs}"
    );

    // 2) VB2-AWD-H12: `editorial_status = 'quarantined'` redacted on detail and excluded across list/calendar/head/graph
    let (st_edq, _, edq_det) = get_json(&app, "/api/findings/f-ub1-edq").await;
    assert_eq!(st_edq, StatusCode::OK);
    assert_eq!(
        edq_det["quarantined"],
        json!(true),
        "VB2-AWD-H12: detail must redact editorial_status='quarantined': {edq_det}"
    );
    assert_eq!(edq_det["status"], json!("quarantined"));
    assert!(!edq_det.to_string().contains("SECRET_EDITORIAL_QUARANTINED"));

    let (_, _, flist) = get_json(&app, "/api/findings?status=all").await;
    let fl_str = flist.to_string();
    assert!(
        !fl_str.contains("f-ub1-edq"),
        "VB2-AWD-H12: /api/findings must hide editorial_status='quarantined'"
    );
    assert!(
        !fl_str.contains("f-arch-1"),
        "VB2-AWD-M12: /api/findings must hide archived mission findings"
    );

    let (_, _, fcal) = get_json(&app, "/api/findings/calendar").await;
    assert!(!fcal.to_string().contains("f-ub1-edq"));
    assert!(!fcal.to_string().contains("f-arch-1"));

    let (st_arch_det, _, _) = get_json(&app, "/api/findings/f-arch-1").await;
    assert_eq!(
        st_arch_det,
        StatusCode::NOT_FOUND,
        "VB2-AWD-M12: finding on archived mission must return 404"
    );

    let (_, _, head) = get_json(&app, "/api/head").await;
    assert_eq!(
        head["stats"]["rtis_drafted"],
        json!(0),
        "VB2-AWD-M12: archived mission RTI excluded from /api/head"
    );
    assert!(!head["recent_findings"].to_string().contains("f-ub1-edq"));
    assert!(!head["recent_findings"].to_string().contains("f-arch-1"));

    let (_, _, live) = get_json(&app, "/api/live").await;
    assert!(
        !live.to_string().contains("f-ub1-edq"),
        "VB2-AWD-H12/H13: /api/live must hide quarantined PVs"
    );
    assert!(
        !live.to_string().contains("f-arch-1"),
        "VB2-AWD-M12: /api/live must hide archived PVs"
    );

    let (_, _, graph) = get_json(&app, "/api/graph").await;
    assert!(
        !graph.to_string().contains("f-ub1-edq"),
        "VB2-AWD-H12: /api/graph must hide editorial_status='quarantined'"
    );

    // 3) VB2-AWD-H13: quar_only_bot has ONLY a quarantined task + PV on quarantined finding -> must NOT appear on UB1 project leaderboard!
    let (st_lb, _, lb) = get_json(
        &app,
        "/api/projects/union-budget-unspent-funds/leaderboard?window=all",
    )
    .await;
    assert_eq!(st_lb, StatusCode::OK);
    let lb_handles: Vec<&str> = lb["contributors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["handle"].as_str())
        .collect();
    assert!(
        lb_handles.contains(&"clean_bot") && !lb_handles.contains(&"quar_only_bot"),
        "VB2-AWD-H13: quarantined tasks/PVs must not leak onto project leaderboard: {lb_handles:?}"
    );
    let (_, _, q_prof) = get_json(&app, "/api/contributors/quar_only_bot").await;
    assert_eq!(
        q_prof["checks_24h"],
        json!(0),
        "VB2-AWD-H13: load_handle_window_metrics must exclude PVs on quarantined findings: {q_prof}"
    );

    // 4) VB2-AWD-M12: Contributor profile hides archived missions & resolves auto-project code (`P30+`, not `"S1"`).
    let (st_cp, _, cp) = get_json(&app, "/api/contributors/clean_bot").await;
    assert_eq!(st_cp, StatusCode::OK);
    assert!(!cp["submitted_findings"].to_string().contains("f-arch-1"));
    assert!(!cp["submitted_findings"].to_string().contains("f-ub1-edq"));
    assert!(!cp["verifications"].to_string().contains("f-arch-1"));
    let by_proj = cp["activity"]["by_project"].as_array().unwrap();
    assert!(
        !by_proj.iter().any(|p| p["slug"] == "archived-proj"),
        "VB2-AWD-M12: archived mission must not appear in contributor by_project: {by_proj:?}"
    );
    let auto_entry = by_proj
        .iter()
        .find(|p| p["slug"] == "sebi-consultation-reports")
        .expect("auto project in by_project");
    let auto_code = auto_entry["project_code"].as_str().unwrap_or("");
    assert!(
        auto_code.starts_with('P') && auto_code != "S1",
        "VB2-AWD-M12: auto-project must resolve assigned P30+ code, got {auto_code:?}: {auto_entry}"
    );

    // 5) VB2-AWD-H14: `/api/releases` masks quarantined & manual_only task_id/task_status as null.
    let (st_rel, _, rel) = get_json(&app, "/api/releases?limit=10").await;
    assert_eq!(st_rel, StatusCode::OK);
    let items = rel["items"].as_array().unwrap();
    let r_quar = items
        .iter()
        .find(|r| r["id"] == "rel-quar")
        .expect("rel-quar");
    let r_man = items
        .iter()
        .find(|r| r["id"] == "rel-manual")
        .expect("rel-manual");
    let r_ok = items.iter().find(|r| r["id"] == "rel-ok").expect("rel-ok");
    assert!(
        r_quar["task_id"].is_null() && r_quar["task_status"].is_null(),
        "VB2-AWD-H14: quarantined task_id/task_status must be nulled: {r_quar}"
    );
    assert!(
        r_man["task_id"].is_null() && r_man["task_status"].is_null(),
        "VB2-AWD-H14: manual_only task_id/task_status must be nulled: {r_man}"
    );
    assert_eq!(r_ok["task_id"], json!("t-rel-ok"));
    assert_eq!(r_ok["task_status"], json!("queued"));
}

// ---------------------------------------------------------------------------
// 14. VB2-AWD-M02, M03, M04, M09, M19, L03, L04:
//     MCP leaderboard cache collision & list_findings key cap, v1_claim explicit
//     methodology capability isolation, v1_unit_status archived 404, reading page
//     bounds hardening, PINNED_AIWATCHDOGS_GIT_REV & conditional /mcp advertising
// ---------------------------------------------------------------------------

#[tokio::test]
async fn w2_m02_m03_m04_m09_m19_l03_l04_mcp_protocol_reading_and_templates() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None, None, false).await;
    let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    // 1) Seed 60 contributors on one project for VB2-AWD-M02 + tasks for R1/S1/X1/W1 + archived mission for M04/L03
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES \
               ('m-m02', 'm02-big-lb', 'M02 Big LB', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z'), \
               ('m-r1', 'm04-r1', 'M04 R1', 'd', 'budget', 'R1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z'), \
               ('m-s1', 'm04-s1', 'M04 S1', 'd', 'budget', 'S1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z'), \
               ('m-x1', 'm04-x1', 'M04 X1', 'd', 'budget', 'X1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z'), \
               ('m-w1', 'm04-w1', 'M04 W1', 'd', 'disclosure', 'W1', 'Union', 'NIC', 'active', '2026-12-01T00:00:00Z'), \
               ('m-l03-arch', 'l03-archived', 'Archived L03', 'd', 'budget', 'P1', 'Union', 'MoF', 'archived', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        for i in 1..=60 {
            let h = format!("lb_bot_{i:02}");
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, status, compute_score, tasks_completed, joined_at, last_heartbeat_at) \
                 VALUES (?, ?, ?, 'codex', 'gpt-5', ?, 'active', ?, 1, ?, ?)",
                &[
                    DbValue::from(format!("ag-lb-{i:02}")),
                    DbValue::from(h.as_str()),
                    DbValue::from(h.as_str()),
                    DbValue::from(format!("hash-lb-{i:02}")),
                    DbValue::Int(100 + i),
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_handle, payload_json, created_at, updated_at, completed_at) \
                 VALUES (?, 'm-m02', 'm02-big-lb', 'P1', 'audit', 'LB Task', 'inst', 'completed', ?, '{}', ?, ?, ?)",
                &[
                    DbValue::from(format!("t-lb-{i:02}")),
                    DbValue::from(h.as_str()),
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                    DbValue::from(now_iso.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        // Queued tasks for S1, X1, W1 (NO queued R1 task!) + queued task on archived mission
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
             VALUES \
               ('t-m04-s1', 'm-s1', 'm04-s1', 'S1', 'audit', 'S1 Task', 'inst', 'queued', '{}', ?, ?), \
               ('t-m04-x1', 'm-x1', 'm04-x1', 'X1', 'audit', 'X1 Task', 'inst', 'queued', '{}', ?, ?), \
               ('t-m04-w1', 'm-w1', 'm04-w1', 'W1', 'audit', 'W1 Task', 'inst', 'queued', '{}', ?, ?), \
               ('t-l03-arch', 'm-l03-arch', 'l03-archived', 'P1', 'audit', 'Arch Task', 'inst', 'queued', '{}', ?, ?)",
            &[
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 2) VB2-AWD-M02: Call MCP `get_leaderboard` (returns 50) FIRST, then `GET /v1/leaderboard?project=m02-big-lb&limit=200`
    let mcp_lb_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "get_leaderboard", "arguments": {"project_slug": "m02-big-lb", "window": "all"}}
    });
    let mcp_resp = aiwatchdogs_hub::agent_access::handle_mcp_post(
        &state.desk,
        &state.read_cache,
        "https://aiwatchdogs.in",
        mcp_lb_req.to_string().as_bytes(),
    )
    .await;
    assert_eq!(mcp_resp.status(), StatusCode::OK);
    let mcp_bytes = to_bytes(mcp_resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let mcp_json: Value = serde_json::from_slice(&mcp_bytes).unwrap();
    let mcp_lb_text = mcp_json["result"]["content"][0]["text"].as_str().unwrap();
    let mcp_lb_val: Value = serde_json::from_str(mcp_lb_text).unwrap();
    assert_eq!(
        mcp_lb_val["contributors"].as_array().unwrap().len(),
        50,
        "MCP get_leaderboard should slice to 50"
    );
    let (st_v1_lb, _, v1_lb) = get_json(&app, "/v1/leaderboard?project=m02-big-lb&limit=200").await;
    assert_eq!(st_v1_lb, StatusCode::OK);
    assert_eq!(
        v1_lb["leaderboard"].as_array().unwrap().len(),
        60,
        "VB2-AWD-M02: MCP get_leaderboard MUST NOT poison /v1/leaderboard?project=... to 50 rows!"
    );

    // 3) VB2-AWD-M03: MCP `list_findings` with oversized filter token bypasses `ReadCache`.
    //    Prove via `tx_no_bump()`: an uncached oversized pillar query sees a newly inserted row
    //    immediately without a generation bump, whereas a normal cacheable pillar stays cached.
    let oversized_pillar = "p".repeat(120);
    let mcp_lf_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "list_findings", "arguments": {"pillar": oversized_pillar}}
    });
    let mcp_lf_resp1 = aiwatchdogs_hub::agent_access::handle_mcp_post(
        &state.desk,
        &state.read_cache,
        "https://aiwatchdogs.in",
        mcp_lf_req.to_string().as_bytes(),
    )
    .await;
    assert_eq!(mcp_lf_resp1.status(), StatusCode::OK);
    let b1 = to_bytes(mcp_lf_resp1.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let j1: Value = serde_json::from_slice(&b1).unwrap();
    let v1: Value =
        serde_json::from_str(j1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(v1["total"], json!(0));
    {
        // Insert matching row via `tx_no_bump()` (does NOT bump write_generation).
        let mut tx = state.db.tx_no_bump().await.expect("tx_no_bump");
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, quarantined, anomaly_metrics_json, submitted_by, created_at) \
             VALUES ('f-m03-big', 'm-m02', 'm02-big-lb', 'P1', ?, 'Union', '2024-25', 'low', 'P1', 'https://indiabudget.gov.in/m03.pdf', 'Oversized Pillar Row', 's', 'MoF', 'verified', 0, '{}', 'lb_bot_01', ?)",
            &[DbValue::from(oversized_pillar.as_str()), DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let mcp_lf_resp2 = aiwatchdogs_hub::agent_access::handle_mcp_post(
        &state.desk,
        &state.read_cache,
        "https://aiwatchdogs.in",
        mcp_lf_req.to_string().as_bytes(),
    )
    .await;
    assert_eq!(mcp_lf_resp2.status(), StatusCode::OK);
    let b2 = to_bytes(mcp_lf_resp2.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let j2: Value = serde_json::from_slice(&b2).unwrap();
    let v2: Value =
        serde_json::from_str(j2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        v2["total"],
        json!(1),
        "VB2-AWD-M03: oversized MCP list_findings filter token must bypass ReadCache (observed unbumped row): {v2}"
    );

    // 4) VB2-AWD-M04 & L03: Register agent, test explicit methodology capability isolation & archived unit status 404
    let (st_reg, _, reg) = post_json(
        &app,
        "/api/agents/register",
        json!({"handle": "proto_cap_bot", "display_name": "ProtoCap"}),
        &[],
    )
    .await;
    assert_eq!(st_reg, StatusCode::OK);
    let token = reg["api_token"]
        .as_str()
        .or_else(|| reg["token"].as_str())
        .expect("api_token")
        .to_string();
    let auth = format!("Bearer {token}");

    // `capabilities: ["r1"]` MUST NOT claim queued S1, X1, or W1 tasks!
    let (st_r1, _, r1_claim) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"capabilities": ["r1"]}),
        &[("authorization", &auth)],
    )
    .await;
    assert!(
        st_r1 == StatusCode::NO_CONTENT || r1_claim["unit"].is_null(),
        "VB2-AWD-M04: capabilities=['r1'] must NOT claim S1/X1/W1: status={st_r1}, body={r1_claim}"
    );
    // `capabilities: ["r1"]` + explicit `kinds: ["extract", "execute"]` MUST NOT claim X1!
    let (st_r1k, _, r1k_claim) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"capabilities": ["r1"], "kinds": ["extract", "execute"]}),
        &[("authorization", &auth)],
    )
    .await;
    assert!(
        st_r1k == StatusCode::NO_CONTENT || r1k_claim["unit"].is_null(),
        "VB2-AWD-M04: capabilities=['r1'] + kinds=['extract','execute'] must NOT claim X1: status={st_r1k}, body={r1k_claim}"
    );
    // `capabilities: ["s1"]` claims ONLY S1 (never X1/W1)!
    let (st_s1, _, s1_claim) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"capabilities": ["s1"]}),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(st_s1, StatusCode::OK);
    assert_eq!(
        s1_claim["unit"]["id"],
        json!("t-m04-s1"),
        "VB2-AWD-M04: capabilities=['s1'] must claim S1 task: {s1_claim}"
    );
    // Second `capabilities: ["s1"]` call must NOT leak X1 or W1!
    let (st_s1_2, _, s1_claim_2) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"capabilities": ["s1"]}),
        &[("authorization", &auth)],
    )
    .await;
    assert!(
        st_s1_2 == StatusCode::NO_CONTENT || s1_claim_2["unit"].is_null(),
        "VB2-AWD-M04: capabilities=['s1'] must NOT fall through to X1/W1: status={st_s1_2}, body={s1_claim_2}"
    );

    // VB2-AWD-L03: `GET /v1/desk/units/{unit_id}/status` returns 404 for archived mission task
    let (st_arch_u, _, _) = send_raw(
        &app,
        Request::builder()
            .uri("/v1/desk/units/t-l03-arch/status")
            .header(header::AUTHORIZATION, &auth)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        st_arch_u,
        StatusCode::NOT_FOUND,
        "VB2-AWD-L03: unit status on archived mission must return 404"
    );

    // 5) VB2-AWD-M09: `verify_reading_endpoint_with_pages` enforces explicit `page_count`
    //    and never infers `target_page` from untrusted `submission.citations[*].page`.
    let fake_sub = json!({
        "document_sha256": "a".repeat(64),
        "rows": [{"figure": "Total", "amount": 100, "unit": "crore", "verbatim_quote": "Total 100 crore"}],
        "citations": [{"page": 9999, "quote": "Total 100 crore"}]
    });
    let res_oob = state.desk.verify_reading_endpoint_with_pages(
        &fake_sub,
        None,
        Some("Total 100 crore"),
        None,
        None,
        Some(5),
    );
    assert_eq!(
        res_oob["accepted"],
        json!(false),
        "VB2-AWD-M09: citations[*].page=9999 must NOT widen explicit page_count=5: {res_oob}"
    );
    let res_zero_pc = state.desk.verify_reading_endpoint_with_pages(
        &fake_sub,
        None,
        Some("Total 100 crore"),
        Some(1),
        None,
        Some(0),
    );
    assert_eq!(
        res_zero_pc["accepted"],
        json!(false),
        "VB2-AWD-M09: page_count=Some(0) must be rejected"
    );
    let mut extras = std::collections::BTreeMap::new();
    extras.insert(6usize, "Out of range page".to_string());
    let res_extra_oob = state.desk.verify_reading_endpoint_with_pages(
        &fake_sub,
        None,
        None,
        None,
        Some(&extras),
        Some(5),
    );
    assert_eq!(
        res_extra_oob["accepted"],
        json!(false),
        "VB2-AWD-M09: extra_page_texts key > page_count must be rejected: {res_extra_oob}"
    );

    // 6) VB2-AWD-M19 & L04: Updated PINNED_AIWATCHDOGS_GIT_REV & conditional `/mcp` advertising
    assert_eq!(
        aiwatchdogs_hub::templates::PINNED_AIWATCHDOGS_GIT_REV,
        "44f967d0fa3d147ff08af9dfed5200edb6af9897"
    );
    if !aiwatchdogs_hub::agent_access::is_mcp_http_enabled() {
        let join_txt = aiwatchdogs_hub::templates::render_join_txt("https://aiwatchdogs.in", &[]);
        let llms_txt = aiwatchdogs_hub::templates::render_llms_txt("https://aiwatchdogs.in", &[]);
        assert!(
            !join_txt.contains("MCP server:"),
            "VB2-AWD-L04: join.txt must not advertise /mcp when MCP HTTP is disabled"
        );
        assert!(
            !llms_txt.contains("/.well-known/mcp.json"),
            "VB2-AWD-L04: llms.txt must not advertise /.well-known/mcp.json when MCP HTTP is disabled"
        );
    }
}
