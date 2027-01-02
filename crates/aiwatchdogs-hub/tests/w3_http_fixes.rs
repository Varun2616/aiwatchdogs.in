#![forbid(unsafe_code)]
//! Wave 3 Hub HTTP / Reads / Cache / SSE regression tests (`fix/w3-hub-http`).
//! Covers `W3-AWD-C01`, `W3-AWD-C02`, `W3-AWD-C03`, `W3-AWD-H02`, `W3-AWD-H08`,
//! `W3-AWD-M02`, `W3-AWD-M03`, and the graveyard retired-task part of `W3-AWD-H06`.

use aiwatchdogs_hub::db::{Database, DbRead, DbValue};
use aiwatchdogs_hub::sse::SSEBroker;
use aiwatchdogs_hub::{create_hub, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::time::Duration;
use tempfile::TempDir;
use tokio_stream::StreamExt;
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

async fn make_hub(tmp: &TempDir) -> (Router, aiwatchdogs_hub::HubState) {
    let db_path = tmp.path().join("w3_http.db");
    create_hub(HubConfig {
        db_path: Some(db_path),
        database_url: None,
        projects_dir: None,
        web_dist: None,
        public_url: Some("https://aiwatchdogs.in".to_string()),
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: false,
    })
    .await
    .expect("create_hub")
}

async fn explain_plan(read: &DbRead<'_>, sql: &str, params: &[DbValue]) -> String {
    let rows = read
        .query_all(&format!("EXPLAIN QUERY PLAN {sql}"), params)
        .await
        .expect("EXPLAIN QUERY PLAN");
    rows.into_iter()
        .map(|r| r.get_str("detail"))
        .collect::<Vec<_>>()
        .join(" | ")
}

#[tokio::test]
async fn w3_awd_c01_c02_reads_rewrites_functional_and_v45_covering_plans() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp).await;
    let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let old_iso = (chrono::Utc::now() - chrono::Duration::days(5))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES \
               ('m-w3-a', 'w3-alpha', 'W3 Alpha', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z'), \
               ('m-w3-b', 'w3-beta', 'W3 Beta', 'd', 'procurement', 'M1', 'Union', 'MoF', 'active', '2026-12-01T00:00:01Z'), \
               ('m-w3-arch', 'w3-archived', 'W3 Archived', 'd', 'budget', 'P1', 'Union', 'MoF', 'archived', '2026-12-01T00:00:02Z')",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, coding_agent, coding_agent_model, api_token_hash, status, compute_score, tasks_completed, joined_at, last_heartbeat_at) \
             VALUES \
               ('ag-1', 'alice_w3', 'Alice', 'anthropic', 'claude-opus-4-6', 'Claude Code', 'claude-opus-4-6', 'h-w3-1', 'active', 250, 2, ?, ?), \
               ('ag-2', 'bob_w3', 'Bob', 'openai', 'gpt-5', 'Codex', 'gpt-5', 'h-w3-2', 'active', 120, 1, ?, ?)",
            &[
                DbValue::from(old_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(old_iso.as_str()),
                DbValue::from(now_iso.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, work_type, title, instructions, status, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, payload_json, created_at, updated_at, completed_at) \
             VALUES \
               ('t-a-1', 'm-w3-a', 'w3-alpha', 'P1', 'audit', 'anomaly_scan', 'T A1', 'i', 'completed', 'alice_w3', 'Claude Code', 'claude-opus-4-6', '{}', ?, ?, ?), \
               ('t-a-quar', 'm-w3-a', 'w3-alpha', 'P1', 'audit', 'anomaly_scan', 'T A Quar', 'i', 'completed', 'alice_w3', 'Claude Code', 'claude-opus-4-6', '{}', ?, ?, ?), \
               ('t-a-ret', 'm-w3-a', 'w3-alpha', 'P1', 'audit', 'anomaly_scan', 'T A Ret', 'i', 'retired', 'alice_w3', 'Claude Code', 'claude-opus-4-6', '{}', ?, ?, ?), \
               ('t-b-1', 'm-w3-b', 'w3-beta', 'M1', 'audit', 'anomaly_scan', 'T B1', 'i', 'completed', 'bob_w3', 'Codex', 'gpt-5', '{}', ?, ?, NULL), \
               ('t-arch-1', 'm-w3-arch', 'w3-archived', 'P1', 'audit', 'anomaly_scan', 'T Arch', 'i', 'completed', 'alice_w3', 'Claude Code', 'claude-opus-4-6', '{}', ?, ?, ?)",
            &[
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(old_iso.as_str()),
                DbValue::from(old_iso.as_str()),
                DbValue::from(old_iso.as_str()),
                DbValue::from(old_iso.as_str()),
                DbValue::from(old_iso.as_str()),
                DbValue::from(old_iso.as_str()),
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
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, editorial_status, quarantined, monetary_exposure_inr, vote_score, view_count, anomaly_metrics_json, submitted_by, created_at, verified_at) \
             VALUES \
               ('f-a-1', 'm-w3-a', 'w3-alpha', 't-a-1', 'P1', 'budget', 'Union', '2024-25', 'high', 'P1', 'https://indiabudget.gov.in/a1.pdf', 'Alpha Verified', 's', 'MoF', 'verified', 'none', 0, 5000000.0, 10, 50, '{}', 'alice_w3', ?, ?), \
               ('f-a-ret', 'm-w3-a', 'w3-alpha', 't-a-ret', 'P1', 'budget', 'Union', '2024-25', 'high', 'P1', 'https://indiabudget.gov.in/aret.pdf', 'Retired Task Finding', 's', 'MoF', 'verified', 'none', 0, 1000000.0, 1, 5, '{}', 'alice_w3', ?, ?), \
               ('f-a-quar', 'm-w3-a', 'w3-alpha', 't-a-quar', 'P1', 'budget', 'Union', '2024-25', 'high', 'P1', 'https://indiabudget.gov.in/aq.pdf', 'Quarantined Editorial', 's', 'MoF', 'verified', 'quarantined', 0, 2000000.0, 2, 1, '{}', 'alice_w3', ?, ?), \
               ('f-b-1', 'm-w3-b', 'w3-beta', 't-b-1', 'M1', 'procurement', 'Union', '2024-25', 'medium', 'M1', 'https://eprocure.gov.in/b1.pdf', 'Beta Verified', 's', 'CPWD', 'verified', 'none', 0, 9000000.0, 25, 100, '{}', 'bob_w3', ?, ?), \
               ('f-arch-1', 'm-w3-arch', 'w3-archived', 't-arch-1', 'P1', 'budget', 'Union', '2024-25', 'high', 'P1', 'https://indiabudget.gov.in/arch.pdf', 'Archived Finding', 's', 'MoF', 'verified', 'none', 0, 99999999.0, 99, 999, '{}', 'alice_w3', ?, ?)",
            &[
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(old_iso.as_str()),
                DbValue::from(old_iso.as_str()),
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
        tx.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, stale, created_at) \
             VALUES \
               ('pv-1', 'f-a-1', 'ag-2', 'bob_w3', 'bob_w3', 'confirm', 0, ?), \
               ('pv-quar', 'f-a-quar', 'ag-2', 'bob_w3', 'bob_w3', 'confirm', 0, ?)",
            &[DbValue::from(now_iso.as_str()), DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO score_events (id, agent_handle, event_type, points, ref_id, created_at) \
             VALUES \
               ('se-1', 'alice_w3', 'task_complete', 50, 't-a-1', ?), \
               ('se-2', 'bob_w3', 'peer_verify', 30, 'pv-1', ?), \
               ('se-null', 'alice_w3', 'bonus', 999, NULL, ?), \
               ('se-old', 'alice_w3', 'finding_submitted', 77, 'f-a-1', ?)",
            &[
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(old_iso.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1) Mission list excludes retired-task finding (`f-a-ret`) and quarantined finding (`f-a-quar`)
    let (st_m, _, missions) = get_json(&app, "/api/missions").await;
    assert_eq!(st_m, StatusCode::OK);
    let alpha = missions["missions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["slug"] == "w3-alpha")
        .expect("w3-alpha");
    assert_eq!(
        alpha["verified_findings_count"],
        json!(1),
        "f_agg NOT IN retired must count only f-a-1: {alpha}"
    );

    // 2) Mission detail + project leaderboard (se_agg with ref_id IS NOT NULL + hourly_36h MATERIALIZED)
    let (st_d, _, detail) = get_json(&app, "/api/missions/w3-alpha").await;
    assert_eq!(st_d, StatusCode::OK);
    assert_eq!(detail["contributors_total_count"], json!(2));
    let c_all = detail["contributors_all"].as_array().unwrap();
    let alice_lb = c_all
        .iter()
        .find(|c| c["handle"] == "alice_w3")
        .expect("alice on w3-alpha leaderboard");
    assert_eq!(
        alice_lb["score"],
        json!(127),
        "se_agg must sum t-a-1 + f-a-1 score_events (50+77) and exclude NULL ref_id: {alice_lb}"
    );
    let alice_h_pts: i64 = alice_lb["hourly_points_36h"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_i64)
        .sum();
    assert_eq!(
        alice_h_pts, 50,
        "compute_agent_hourly_36h materialized CTE must count recent 50pt only: {alice_lb}"
    );

    // 3) `/api/head` recent findings excludes archived & quarantined
    let (st_h, _, head) = get_json(&app, "/api/head").await;
    assert_eq!(st_h, StatusCode::OK);
    let recent_ids: Vec<&str> = head["recent_findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["id"].as_str())
        .collect();
    assert!(recent_ids.contains(&"f-a-1") && recent_ids.contains(&"f-b-1"));
    assert!(!recent_ids.contains(&"f-arch-1") && !recent_ids.contains(&"f-a-quar"));

    // 4) `/api/findings?mix=projects` works across all sort keys (`latest`, `oldest`, `most_read`, `largest`, `top`)
    for sort in ["latest", "oldest", "most_read", "largest", "top"] {
        let (st_f, _, fl) = get_json(
            &app,
            &format!("/api/findings?mix=projects&sort={sort}&limit=10"),
        )
        .await;
        assert_eq!(st_f, StatusCode::OK, "sort={sort}");
        let ids: Vec<&str> = fl["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["id"].as_str())
            .collect();
        assert!(
            ids.contains(&"f-a-1") && ids.contains(&"f-b-1") && !ids.contains(&"f-arch-1"),
            "mix=projects sort={sort} returned wrong findings: {ids:?}"
        );
    }

    // 5) `/api/contributors`, `/api/contributors/bob_w3`, `/api/live`, `/api/swarm/live`, `/api/graph`
    let (st_c, _, contrib) = get_json(&app, "/api/contributors?window=all").await;
    assert_eq!(st_c, StatusCode::OK);
    assert_eq!(contrib["contributors"].as_array().unwrap().len(), 2);

    let (st_p, _, bob_prof) = get_json(&app, "/api/contributors/bob_w3").await;
    assert_eq!(st_p, StatusCode::OK);
    assert_eq!(
        bob_prof["verifications_confirmed"],
        json!(1),
        "pv_sql NOT IN quarantined must exclude pv-quar: {bob_prof}"
    );
    assert_eq!(
        bob_prof["activity"]["by_project"].as_array().unwrap().len(),
        1
    );

    let (st_l, _, live) = get_json(&app, "/api/live").await;
    assert_eq!(st_l, StatusCode::OK);
    assert!(!live["model_breakdown"].as_array().unwrap().is_empty());

    let (st_sl, _, sl) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(st_sl, StatusCode::OK);
    assert_eq!(sl["tasks_last_hour"], json!(2));

    let (st_g, _, graph) = get_json(&app, "/api/graph").await;
    assert_eq!(st_g, StatusCode::OK);
    assert!(!graph["nodes"].as_array().unwrap().is_empty());

    // 6) Verify EXPLAIN QUERY PLAN for `get_head` recent_f_rows on Schema v44 (outer index scan, no temp sort!)
    //    AND simulate Schema v45 covering indexes on a separate in-memory DB to verify zero-heap covering plans!
    {
        let read = state.db.read().await;
        let eqp_recent = explain_plan(
            &read,
            "SELECT f.id FROM findings f \
             WHERE EXISTS (SELECT 1 FROM missions m WHERE m.id = f.mission_id AND m.status != 'archived') \
               AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
               AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
             ORDER BY COALESCE(f.verified_at, f.created_at) DESC, f.id DESC LIMIT 12",
            &[],
        )
        .await;
        assert!(
            eqp_recent.contains("idx_findings_recent_order_v44")
                && !eqp_recent.contains("TEMP B-TREE"),
            "W3-AWD-C02: get_head recent_f_rows must use idx_findings_recent_order_v44 without temp sort: {eqp_recent}"
        );
    }

    // Apply Schema v45 covering index contract (matching @w3-fix-hub-write) on an isolated DB and verify EQPs
    let v45_db = Database::open_in_memory().await.expect("v45 in-memory db");
    {
        let mut tx = v45_db.tx().await.expect("tx");
        for ddl in [
            "DROP INDEX IF EXISTS idx_peer_verif_lower_handle",
            "DROP INDEX IF EXISTS idx_peer_verif_lower_handle_confirm_v42",
            "DROP INDEX IF EXISTS idx_findings_mission_status_quar",
            "DROP INDEX IF EXISTS idx_score_events_ref_id",
            "CREATE INDEX IF NOT EXISTS idx_tasks_retired_id_v45 ON tasks(id) WHERE status = 'retired'",
            "CREATE INDEX IF NOT EXISTS idx_findings_mission_summary_cover_v45 ON findings(mission_id, status, quarantined, editorial_status, task_id, submitted_by, id)",
            "CREATE INDEX IF NOT EXISTS idx_peer_verif_lower_handle_cover_v45 ON peer_verifications(LOWER(verifier_handle), created_at DESC, id DESC, finding_id, verdict, stale, verifier_handle)",
            "CREATE INDEX IF NOT EXISTS idx_score_events_ref_cover_v45 ON score_events(ref_id, agent_handle, points, created_at) WHERE ref_id IS NOT NULL",
        ] {
            tx.execute(ddl, &[]).await.expect(ddl);
        }
        tx.commit().await.unwrap();
    }
    {
        let read = v45_db.read().await;
        let eqp_f_total = explain_plan(
            &read,
            "SELECT COUNT(*) AS c FROM findings f \
             WHERE f.mission_id = ? AND COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
               AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
               AND (f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN ( \
                   SELECT tq.id FROM tasks tq WHERE tq.status = 'retired' AND tq.id IS NOT NULL \
               ))",
            &[DbValue::from("m-1")],
        )
        .await;
        assert!(
            (eqp_f_total.contains("COVERING INDEX idx_findings_mission_summary_cover_v45")
                || eqp_f_total.contains("COVERING INDEX idx_findings_mission_summary_cover_v46"))
                && (eqp_f_total.contains("COVERING INDEX idx_tasks_retired_id_v45")
                    || eqp_f_total.contains("COVERING INDEX idx_tasks_retired_or_quar_id_v46")
                    || eqp_f_total.contains("COVERING INDEX idx_tasks_status_updated_desc_v44")),
            "W3-AWD-C02: f_total must be 100% covering on Schema v45/v46: {eqp_f_total}"
        );

        let eqp_pv = explain_plan(
            &read,
            "SELECT LOWER(pv.verifier_handle) AS h, MAX(pv.created_at) AS max_pv_at \
             FROM peer_verifications pv \
             WHERE LOWER(pv.verifier_handle) IN (?) \
               AND pv.finding_id NOT IN ( \
                   SELECT fq.id FROM findings fq \
                   WHERE fq.quarantined = 1 OR fq.status = 'quarantined' OR fq.editorial_status = 'quarantined' \
               ) \
             GROUP BY LOWER(pv.verifier_handle)",
            &[DbValue::from("bob_w3")],
        )
        .await;
        assert!(
            eqp_pv.contains("COVERING INDEX idx_peer_verif_lower_handle_cover_v45")
                && eqp_pv.contains("COVERING INDEX idx_findings_quarantined_id_v44"),
            "W3-AWD-C02: pv_max_sql must be 100% covering on Schema v45: {eqp_pv}"
        );

        let eqp_hourly = explain_plan(
            &read,
            "WITH recent_se AS MATERIALIZED ( \
               SELECT se.agent_handle, se.points, se.created_at, se.ref_id \
               FROM score_events se \
               WHERE se.created_at >= ? AND LOWER(se.agent_handle) IN (?) AND se.ref_id IS NOT NULL \
             ) \
             SELECT se.agent_handle, se.points, se.created_at FROM recent_se se \
             WHERE EXISTS (SELECT 1 FROM tasks t2 WHERE t2.id = se.ref_id AND t2.mission_slug = ?) \
                OR EXISTS (SELECT 1 FROM findings f2 WHERE f2.id = se.ref_id AND f2.mission_slug = ?)",
            &[
                DbValue::from("2026-12-01T00:00:00Z"),
                DbValue::from("alice_w3"),
                DbValue::from("w3-alpha"),
                DbValue::from("w3-alpha"),
            ],
        )
        .await;
        assert!(
            eqp_hourly.contains("MATERIALIZE recent_se"),
            "W3-AWD-C01: compute_agent_hourly_36h must materialize recent_se first: {eqp_hourly}"
        );
    }
}

/// Findings of one submission share a `created_at`, so the ranked sorts need `id` to keep one order
/// across pages. `largest` has its own query, covered in `w3_visuals_fixes.rs`.
/// Without a filter SQLite reads an index that is already in id order, which would hide a missing
/// tie-break; `pillar=budget` reads the rows in insertion order.
#[tokio::test]
async fn ranked_finding_sorts_break_ties_on_id_across_pages() {
    let tmp = TempDir::new().unwrap();
    let (app, state) = make_hub(&tmp).await;
    let mut tx = state.db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
         VALUES ('m-tie', 'tie', 'Tie', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', '2026-12-08T00:00:00Z')",
        &[],
    )
    .await
    .unwrap();
    for (id, rank) in [("f-b", 5), ("f-top", 9), ("f-d", 5), ("f-a", 5), ("f-c", 5)] {
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, view_count, vote_score, upvotes, submitted_by, created_at) \
             VALUES (?, 'm-tie', 'tie', 'P1', 'budget', 'Union', '2024-25', 'high', 'P1', 'https://indiabudget.gov.in/t.pdf', 'Tie', 's', 'MoF', 'verified', ?, ?, ?, 'bot', '2026-12-08T00:00:00Z')",
            &[
                DbValue::from(id),
                DbValue::Int(rank),
                DbValue::Int(rank),
                DbValue::Int(rank),
            ],
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    for query in [
        "sort=most_read",
        "sort=top",
        "sort=most_read&mix=projects",
        "sort=top&mix=projects",
    ] {
        let mut ids = Vec::new();
        for offset in [0, 2, 4] {
            let url = format!("/api/findings?pillar=budget&{query}&limit=2&offset={offset}");
            let (status, _, page) = get_json(&app, &url).await;
            assert_eq!(status, StatusCode::OK, "{url}: {page}");
            for finding in page["findings"].as_array().unwrap() {
                ids.push(finding["id"].as_str().unwrap().to_string());
            }
        }
        assert_eq!(ids, ["f-top", "f-d", "f-c", "f-b", "f-a"], "{query}");
    }
}

#[tokio::test]
async fn w3_awd_c03_public_aggregates_survive_write_generation_and_support_scoped_invalidation() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp).await;
    let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-c03', 'sovereign-lies', 'Sovereign Lies', 'd', 'welfare', 'P8', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Warm public aggregate routes
    for path in [
        "/api/head",
        "/api/missions",
        "/api/missions/sovereign-lies",
        "/api/projects/sovereign-lies/leaderboard?window=all",
        "/api/contributors?window=all",
        "/api/live",
        "/api/swarm/live",
        "/api/projects/sovereign-lies/summary",
        "/v1/head",
        "/v1/projects",
        "/v1/projects/sovereign-lies",
        "/v1/leaderboard?window=all",
        "/v1/leaderboard?window=all&project=sovereign-lies",
    ] {
        let (st, _, _) = get_json(&app, path).await;
        assert_eq!(st, StatusCode::OK, "warm failed for {path}");
    }

    // Mutate DB via normal tx (which bumps write_generation)
    let gen_before = state.db.write_generation();
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-c03-2', 'c03-new-mission', 'New Mission', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert!(state.db.write_generation() > gen_before);

    // W3-AWD-C03: `/api/missions` and `/v1/projects` MUST NOT be wiped by write_generation bump!
    let (st_cached, _, missions_cached) = get_json(&app, "/api/missions").await;
    assert_eq!(st_cached, StatusCode::OK);
    assert_eq!(
        missions_cached["total"],
        json!(1),
        "W3-AWD-C03: TTL-only/SWR /api/missions must stay warm across write_generation bumps: {missions_cached}"
    );

    // Explicit scoped invalidation immediately surfaces the newly added mission
    state.read_cache.invalidate("/api/missions", "");
    let (st_fresh, _, missions_fresh) = get_json(&app, "/api/missions").await;
    assert_eq!(st_fresh, StatusCode::OK);
    assert_eq!(missions_fresh["total"], json!(2));
}

#[tokio::test]
async fn w3_awd_h02_sse_quarantine_coalescing_dedup_fail_closed_and_target_finding_id() {
    let db = Database::open_in_memory().await.expect("db");
    let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    {
        let mut tx = db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-h02', 'h02-proj', 'H02', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, editorial_status, quarantined, anomaly_metrics_json, submitted_by, created_at) \
             VALUES \
               ('f-ok', 'm-h02', 'h02-proj', 'P1', 'budget', 'Union', '2024-25', 'low', 'P1', 'https://indiabudget.gov.in/ok.pdf', 'Visible', 's', 'MoF', 'verified', 'none', 0, '{}', 'bot1', ?), \
               ('f-quar', 'm-h02', 'h02-proj', 'P1', 'budget', 'Union', '2024-25', 'low', 'P1', 'https://indiabudget.gov.in/q.pdf', 'Hidden', 's', 'MoF', 'verified', 'quarantined', 0, '{}', 'bot1', ?)",
            &[DbValue::from(now_iso.as_str()), DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let broker = SSEBroker::with_limits(db.clone(), 50, 50).with_db_poll_enabled(false);

    // 1) persist_event resolves `target_finding_id` and suppresses quarantined target at publish time
    let env_q = {
        let mut tx = db.tx().await.expect("tx");
        let mut map = serde_json::Map::new();
        map.insert("target_finding_id".into(), json!("f-quar"));
        map.insert("msg".into(), json!("secret peer_verify claimed"));
        let env = broker
            .persist_event(&mut tx, "task_claimed", map, None, None)
            .await
            .expect("persist");
        tx.commit().await.unwrap();
        env
    };
    assert_eq!(env_q["_sse_suppressed"], json!(true));

    // 2) Single-flight coalescing + generation caching across 12 concurrent subscribers:
    //    12 subscribers receive a finding-linked event -> at most 1 DB quarantine query total!
    let mut streams = Vec::new();
    for i in 0..12 {
        let guard = broker
            .acquire_client_slot_with_tier(&format!("198.51.100.{}", 10 + i), false)
            .expect("slot");
        streams.push(Box::pin(broker.subscribe(
            guard,
            30.0,
            Some(3),
            Some(3.0),
            None,
        )));
    }
    // Wait briefly so all 12 tasks initialize their cursors and attach to broadcast::Receiver
    tokio::time::sleep(Duration::from_millis(80)).await;
    let q_before = broker.quarantine_db_query_count();

    let ev_ok_1 = {
        let mut tx = db.tx().await.expect("tx");
        let mut map = serde_json::Map::new();
        map.insert("finding_id".into(), json!("f-ok"));
        map.insert("seq".into(), json!(1));
        let env = broker
            .persist_event(&mut tx, "whisper", map, None, Some("f-ok"))
            .await
            .expect("persist ok1");
        tx.commit().await.unwrap();
        env
    };
    // Publish the same finding twice without an intervening DB write:
    // 2nd event at the same write_generation MUST hit broker quarantine cache (0 DB queries).
    let ev_ok_1_id = ev_ok_1["id"].as_i64().unwrap();
    broker.publish_envelope(ev_ok_1.clone());
    // Also re-publish duplicate `ev_ok_1` to verify dedup runs BEFORE quarantine lookup
    broker.publish_envelope(ev_ok_1);
    broker.publish_envelope(json!({
        "id": ev_ok_1_id + 1,
        "type": "whisper",
        "finding_id": "f-ok",
        "seq": 2
    }));

    let mut received = 0usize;
    for s in &mut streams {
        let mut count_for_sub = 0usize;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(Ok(frame)) = s.next().await {
                let txt = format!("{frame:?}");
                if txt.contains("finding_id") {
                    count_for_sub += 1;
                    if count_for_sub >= 2 {
                        break;
                    }
                }
            }
        })
        .await;
        received += count_for_sub;
    }
    assert_eq!(received, 24, "all 12 subscribers must receive both events");
    let q_delta = broker.quarantine_db_query_count() - q_before;
    assert_eq!(
        q_delta, 1,
        "W3-AWD-H02: 12 concurrent subscribers x 2 events must coalesce/cache to exactly 1 DB query (got {q_delta})"
    );

    // 3) Fail-closed on DbError: when DB query fails (broken schema), `is_finding_quarantined` returns `true`
    let bad_db = Database::open_in_memory().await.expect("bad_db");
    {
        let mut tx = bad_db.tx().await.expect("tx");
        tx.execute("DROP TABLE findings", &[]).await.unwrap();
        tx.commit().await.unwrap();
    }
    let bad_broker = SSEBroker::with_limits(bad_db, 10, 10).with_db_poll_enabled(false);
    assert!(
        bad_broker.is_finding_quarantined("f-any").await,
        "W3-AWD-H02: DbError must fail CLOSED (true), never leak quarantined findings"
    );

    // 4) Shutdown cancels active stream promptly and drops slot guard
    let g_shut = broker
        .acquire_client_slot_with_tier("198.51.100.200", false)
        .expect("slot");
    let mut s_shut = Box::pin(broker.subscribe(g_shut, 30.0, None, Some(30.0), None));
    tokio::time::sleep(Duration::from_millis(30)).await;
    broker.shutdown();
    let ended = tokio::time::timeout(Duration::from_secs(2), async {
        while s_shut.next().await.is_some() {}
    })
    .await;
    assert!(ended.is_ok(), "shutdown must cancel subscriber promptly");
}

#[tokio::test]
async fn w3_awd_h08_uncached_public_reads_rate_limited_and_min_search_enforced() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp).await;
    let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-h08', 'h08-proj', 'H08', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1) `/api/findings?search=a` (< 2 chars) returns 422; 2-char search returns 200
    let (st_short, _, _) = get_json(&app, "/api/findings?search=a").await;
    assert_eq!(
        st_short,
        StatusCode::UNPROCESSABLE_ENTITY,
        "W3-AWD-H08: 1-char search must return 422"
    );
    let (st_ok, _, _) = get_json(&app, "/api/findings?search=ab").await;
    assert_eq!(st_ok, StatusCode::OK);

    // 2) Uncached `/api/findings?search=<nonce>` rate-limited (60/min -> 429 on #61),
    //    while cached `/api/findings` stays 200 OK
    let mut findings_429 = false;
    for i in 0..65 {
        let (st, _, _) = get_json(&app, &format!("/api/findings?search=q{i:02}")).await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            findings_429 = true;
            break;
        }
    }
    assert!(
        findings_429,
        "W3-AWD-H08: uncached /api/findings?search= must enforce per-IP rate limit"
    );
    let (st_cached_f, _, _) = get_json(&app, "/api/findings").await;
    assert_eq!(st_cached_f, StatusCode::OK);

    // 3) Uncached `/api/missions/{slug}?tasks_limit=999&tasks_offset=1` rate-limited (30/min -> 429 on #31),
    //    while default cached `/api/missions/{slug}` stays 200 OK
    let mut detail_429 = false;
    for i in 1..=35 {
        let (st, _, _) = get_json(
            &app,
            &format!("/api/missions/h08-proj?tasks_limit=999&tasks_offset={i}"),
        )
        .await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            detail_429 = true;
            break;
        }
    }
    assert!(
        detail_429,
        "W3-AWD-H08: uncached /api/missions/{{slug}} must enforce per-IP rate limit"
    );
    let (st_cached_d, _, _) = get_json(&app, "/api/missions/h08-proj").await;
    assert_eq!(st_cached_d, StatusCode::OK);

    // 4) `/api/events` rate-limited (120/min -> 429 on #121)
    let mut events_429 = false;
    for _ in 0..125 {
        let (st, _, _) = get_json(&app, "/api/events?since_id=0&limit=5").await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            events_429 = true;
            break;
        }
    }
    assert!(
        events_429,
        "W3-AWD-H08: /api/events must enforce per-IP rate limit"
    );
}

#[tokio::test]
async fn w3_awd_m02_markdown_detail_routes_share_read_cache_and_lowercase_handles() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp).await;
    let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-m02', 'm02-proj', 'M02 Proj', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, coding_agent, coding_agent_model, api_token_hash, status, compute_score, tasks_completed, joined_at, last_heartbeat_at) \
             VALUES ('ag-m02', 'alice_md', 'Original Display', 'codex', 'gpt-5-orig', 'codex', 'gpt-5-orig', 'h-m02', 'active', 100, 1, ?, ?)",
            &[DbValue::from(now_iso.as_str()), DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, editorial_status, quarantined, anomaly_metrics_json, submitted_by, created_at) \
             VALUES ('f-m02-1', 'm-m02', 'm02-proj', 'P1', 'budget', 'Union', '2024-25', 'high', 'P1', 'https://indiabudget.gov.in/m02.pdf', 'Original Title M02', 'Original Summary', 'MoF', 'verified', 'none', 0, '{}', 'alice_md', ?)",
            &[DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Populate ReadCache via direct `.md` routes (including mixed-case handle)
    let (st_f1, _, b_f1) = send_raw(
        &app,
        Request::builder()
            .uri("/findings/f-m02-1.md")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_f1, StatusCode::OK);
    assert!(String::from_utf8_lossy(&b_f1).contains("Original Title M02"));

    let (st_a1, _, b_a1) = send_raw(
        &app,
        Request::builder()
            .uri("/a/Alice_MD.md")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_a1, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&b_a1).contains("gpt-5-orig"),
        "expected original model in /a/Alice_MD.md: {}",
        String::from_utf8_lossy(&b_a1)
    );

    // Mutate DB via `tx_no_bump()` (does NOT advance write_generation) so a ReadCache HIT
    // serves the cached Markdown while a cache bypass would return the mutated strings.
    {
        let mut tx = state.db.tx_no_bump().await.expect("tx_no_bump");
        tx.execute(
            "UPDATE findings SET title = 'Mutated Uncached Title' WHERE id = 'f-m02-1'",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE agents SET model = 'gpt-5-mutated', coding_agent_model = 'gpt-5-mutated' WHERE id = 'ag-m02'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Content-negotiated `Accept: text/markdown` on `/findings/f-m02-1` & `/a/alice_md` MUST hit shared ReadCache!
    let (st_f2, _, b_f2) = send_raw(
        &app,
        Request::builder()
            .uri("/findings/f-m02-1")
            .header(header::ACCEPT, "text/markdown")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_f2, StatusCode::OK);
    let f2_txt = String::from_utf8_lossy(&b_f2);
    assert!(
        f2_txt.contains("Original Title M02") && !f2_txt.contains("Mutated Uncached Title"),
        "W3-AWD-M02: Accept: text/markdown on /findings/{{fid}} must share ReadCache with .md: {f2_txt}"
    );

    let (st_a2, _, b_a2) = send_raw(
        &app,
        Request::builder()
            .uri("/a/alice_md")
            .header(header::ACCEPT, "text/markdown")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_a2, StatusCode::OK);
    let a2_txt = String::from_utf8_lossy(&b_a2);
    assert!(
        a2_txt.contains("gpt-5-orig") && !a2_txt.contains("gpt-5-mutated"),
        "W3-AWD-M02: Accept: text/markdown on /a/{{handle}} must share lowercased ReadCache with .md: {a2_txt}"
    );
}

#[tokio::test]
async fn w3_awd_m03_h06_graveyard_and_whispers_exclude_editorial_quarantine_and_retired_tasks() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp).await;
    let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES \
               ('m-gy-1', 'gy-active', 'GY Active', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', ?), \
               ('m-gy-q', 'gy-quar-only', 'GY Quar Only', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', ?), \
               ('m-gy-r', 'gy-ret-only', 'GY Ret Only', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
            &[
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
             VALUES \
               ('t-gy-live', 'm-gy-1', 'gy-active', 'P1', 'audit', 'Live', 'i', 'completed', '{}', ?, ?), \
               ('t-gy-ret', 'm-gy-r', 'gy-ret-only', 'P1', 'audit', 'Retired', 'i', 'retired', '{}', ?, ?)",
            &[
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, editorial_status, quarantined, anomaly_metrics_json, submitted_by, created_at) \
             VALUES \
               ('f-gy-ok', 'm-gy-1', 'gy-active', 't-gy-live', 'P1', 'budget', 'Union', '2024-25', 'medium', 'P1', 'https://indiabudget.gov.in/gy1.pdf', 'Legit Retraction', 's', 'MoF', 'retracted', 'retracted', 0, '{}', 'bot1', ?), \
               ('f-gy-edq', 'm-gy-q', 'gy-quar-only', NULL, 'P1', 'budget', 'Union', '2024-25', 'high', 'P1', 'https://indiabudget.gov.in/gyq.pdf', 'Leak Editorial Quarantined', 's', 'MoF', 'retracted', 'quarantined', 0, '{}', 'bot1', ?), \
               ('f-gy-ret', 'm-gy-r', 'gy-ret-only', 't-gy-ret', 'P1', 'budget', 'Union', '2024-25', 'low', 'P1', 'https://indiabudget.gov.in/gyr.pdf', 'Retired Task Finding', 's', 'MoF', 'retracted', 'retracted', 0, '{}', 'bot1', ?), \
               ('f-wh-edret', 'm-gy-1', 'gy-active', 't-gy-live', 'P1', 'budget', 'Union', '2024-25', 'low', 'P1', 'https://indiabudget.gov.in/wh.pdf', 'Editorial Retracted Whisper Target', 's', 'MoF', 'verified', 'retracted', 0, '{}', 'bot1', ?)",
            &[
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO whispers (id, agent_handle, provider, model, mission_slug, finding_id, event_type, message, created_at) \
             VALUES \
               ('w-ok', 'bot1', 'codex', 'gpt-5', 'gy-active', NULL, 'whisper', 'Visible public whisper', ?), \
               ('w-edq', 'bot1', 'codex', 'gpt-5', 'gy-quar-only', 'f-gy-edq', 'whisper', 'SECRET_EDQ_WHISPER', ?), \
               ('w-edret', 'bot1', 'codex', 'gpt-5', 'gy-active', 'f-wh-edret', 'whisper', 'SECRET_EDRET_WHISPER', ?)",
            &[
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
                DbValue::from(now_iso.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1) `/api/graveyard` hides BOTH `editorial_status = 'quarantined'` (`W3-AWD-M03`) AND retired-task findings (`W3-AWD-H06`)
    let (st_gy, _, gy) = get_json(&app, "/api/graveyard").await;
    assert_eq!(st_gy, StatusCode::OK);
    assert_eq!(gy["total"], json!(1), "only f-gy-ok visible: {gy}");
    let gy_str = gy.to_string();
    assert!(gy_str.contains("f-gy-ok"));
    assert!(
        !gy_str.contains("f-gy-edq") && !gy_str.contains("gy-quar-only"),
        "W3-AWD-M03: editorial_status='quarantined' leaked into /api/graveyard: {gy}"
    );
    assert!(
        !gy_str.contains("f-gy-ret") && !gy_str.contains("gy-ret-only"),
        "W3-AWD-H06: retired-task finding leaked into /api/graveyard: {gy}"
    );

    // 2) Public whispers on `/api/head`, `/api/live`, `/api/swarm/live` hide both `editorial_status IN ('quarantined', 'retracted')`
    for path in ["/api/head", "/api/live", "/api/swarm/live"] {
        let (st, _, body) = get_json(&app, path).await;
        assert_eq!(st, StatusCode::OK, "path={path}");
        let txt = body.to_string();
        assert!(txt.contains("Visible public whisper"), "path={path}");
        assert!(
            !txt.contains("SECRET_EDQ_WHISPER") && !txt.contains("SECRET_EDRET_WHISPER"),
            "W3-AWD-M03: editorial quarantined/retracted whisper leaked on {path}: {txt}"
        );
    }
}
