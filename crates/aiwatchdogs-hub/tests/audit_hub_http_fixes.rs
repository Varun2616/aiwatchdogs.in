#![forbid(unsafe_code)]
//! Regression tests for Audit Group 1 (`fix-hub-http`):
//! `HUB-02`, `HUB-03`, `HUB-04`, `HUB-05`, `HUB-16`, `HUB-17`, `HUB-18`,
//! `HUB-27`, `HUB-31`, `HUB-34`, `HUB-36`, `HUB-39`, and `HUB-46`.
//! (`HUB-01`, `HUB-12`, `HUB-14`, `HUB-28`, `HUB-30`, `HUB-32`, `HUB-33`,
//! `HUB-35`, `HUB-44`, and `HUB-45` are additionally covered by module unit tests.)

use aiwatchdogs_hub::db::DbValue;
use aiwatchdogs_hub::{create_hub, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use crowdsourcecompute::MIN_CLIENT_VERSION;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

mod common;
use common::EnvGuard;

const TEST_ADMIN_TOKEN: &str = "test-hub-http-admin-secret-0123456789abcdef";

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

async fn get_text(app: &Router, uri: &str) -> (StatusCode, axum::http::HeaderMap, String) {
    let (st, hdrs, bytes) = send_raw(
        app,
        Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    (st, hdrs, String::from_utf8_lossy(&bytes).into_owned())
}

async fn post_json(
    app: &Router,
    uri: &str,
    payload: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-crowdsourcecompute-version", MIN_CLIENT_VERSION);
    for &(k, v) in extra_headers {
        b = b.header(k, v);
    }
    let (st, hdrs, bytes) = send_raw(app, b.body(Body::from(payload.to_string())).unwrap()).await;
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (st, hdrs, val)
}

async fn make_hub(
    tmp: &TempDir,
    web_dist: Option<std::path::PathBuf>,
) -> (Router, aiwatchdogs_hub::HubState) {
    let db_path = tmp.path().join("hub_http_fixes.db");
    create_hub(HubConfig {
        db_path: Some(db_path),
        database_url: None,
        projects_dir: None,
        web_dist,
        public_url: Some("https://aiwatchdogs.in".to_string()),
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: false,
    })
    .await
    .expect("create_hub")
}

#[tokio::test]
async fn hub02_editorial_quarantine_and_agent_revoke_disconnect_invalidate_swr_caches_immediately()
{
    let mut env = EnvGuard::write().await;
    env.set("AIWATCHDOGS_ADMIN_SECRET", TEST_ADMIN_TOKEN);
    let tmp = TempDir::new().expect("tmp");
    let dist_dir = tmp.path().join("dist");
    std::fs::create_dir_all(&dist_dir).unwrap();
    std::fs::write(
        dist_dir.join("index.html"),
        "<!doctype html><html><head><title>AI Watchdogs</title></head><body>SPA</body></html>",
    )
    .unwrap();
    let (app, state) = make_hub(&tmp, Some(dist_dir)).await;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    // Register a real agent so we have a valid API token for revoke/disconnect.
    let (st_reg, _, reg) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "alice_h02",
            "display_name": "Alice H02",
            "agent": {"harness": "Codex", "model": "gpt-5.4"}
        }),
        &[],
    )
    .await;
    assert_eq!(st_reg, StatusCode::CREATED, "register: {reg}");
    let api_token = reg["api_token"].as_str().expect("token").to_string();
    let auth_hdr = format!("Bearer {api_token}");

    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-h02', 'h02-proj', 'H02 Project', 'Desc', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
             VALUES ('t-h02', 'm-h02', 'h02-proj', 'P1', 'audit', 'T02', 'I', 'completed', '{}', ?, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, ever_published, created_at, verified_at) \
             VALUES ('fnd-h02', 'm-h02', 'h02-proj', 't-h02', 'budget', 'P1', 'Sensitive Pre-Quarantine Title', 'Unredacted sensitive detail', 'MoF', 'Union', '2024-25', 500000.0, 'high', 'P1', 'https://cag.gov.in/h02.pdf', 'alice_h02', 'verified', 'none', 1, ?, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Warm TTL-only SWR caches (/api/head, /api/missions, /api/contributors, /api/live) AND spa_meta_cache!
    let (st_h1, _, head1) = get_json(&app, "/api/head").await;
    assert_eq!(st_h1, StatusCode::OK);
    assert_eq!(head1["stats"]["findings_verified"], json!(1));
    let (st_html1, _, html1) = get_text(&app, "/findings/fnd-h02").await;
    assert_eq!(st_html1, StatusCode::OK);
    assert!(html1.contains("Sensitive Pre-Quarantine Title"));
    let (st_c1, _, c1) = get_json(&app, "/api/contributors").await;
    assert_eq!(st_c1, StatusCode::OK);
    assert!(c1["contributors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["handle"] == "alice_h02"));

    // Quarantine finding via admin endpoint -> MUST immediately evict ALL SWR & spa_meta_cache entries!
    let admin_auth = format!("Bearer {TEST_ADMIN_TOKEN}");
    let (st_q, _, q_body) = post_json(
        &app,
        "/api/admin/findings/fnd-h02/correction",
        json!({
            "correction_type": "quarantine",
            "new_status": "quarantined",
            "editorial_status": "quarantined",
            "summary": "Emergency privacy quarantine.",
            "reviewed_by": "editorial-review"
        }),
        &[("Authorization", &admin_auth)],
    )
    .await;
    assert_eq!(st_q, StatusCode::OK, "admin quarantine: {q_body}");

    let (_, _, head2) = get_json(&app, "/api/head").await;
    assert_eq!(
        head2["stats"]["findings_verified"],
        json!(0),
        "HUB-02: /api/head TTL-only SWR cache must reflect emergency quarantine immediately: {head2}"
    );
    let (_, _, html2) = get_text(&app, "/findings/fnd-h02").await;
    assert!(
        !html2.contains("Sensitive Pre-Quarantine Title") && html2.contains("Withheld"),
        "HUB-02: spa_meta_cache must reflect quarantine immediately: {html2}"
    );

    // Warm `/api/missions/{slug}` SWR cache before agent revocation so we can verify
    // `invalidate_agent_status_caches` evicts project detail leaderboards too.
    let stale_mission = state
        .read_cache
        .get_or_compute("/api/missions/{slug}", "h02-proj", || async {
            Ok::<Value, aiwatchdogs_hub::HubError>(json!({"version": "stale"}))
        })
        .await
        .unwrap();
    assert_eq!(stale_mission["version"], json!("stale"));

    // Revoke agent -> MUST immediately evict /api/contributors, /api/missions/{slug}, & /v1/leaderboard SWR caches!
    let (st_rev, _, rev_body) = post_json(
        &app,
        "/v1/agents/revoke",
        json!({}),
        &[("Authorization", &auth_hdr)],
    )
    .await;
    assert_eq!(st_rev, StatusCode::OK, "revoke: {rev_body}");

    let fresh_mission = state
        .read_cache
        .get_or_compute("/api/missions/{slug}", "h02-proj", || async {
            Ok::<Value, aiwatchdogs_hub::HubError>(json!({"version": "fresh"}))
        })
        .await
        .unwrap();
    assert_eq!(
        fresh_mission["version"],
        json!("fresh"),
        "HUB-02: /api/missions/{{slug}} SWR cache must be evicted on agent revocation"
    );

    let (_, _, c2) = get_json(&app, "/api/contributors").await;
    assert!(
        !c2["contributors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["handle"] == "alice_h02"),
        "HUB-02: /api/contributors TTL-only SWR cache must reflect agent revocation immediately: {c2}"
    );
    let (st_prof, _, _) = get_json(&app, "/api/contributors/alice_h02").await;
    assert_eq!(st_prof, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn hub03_hub27_leaderboard_limit_dedup_and_matrix_ttl_only_swr() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None).await;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES \
               ('m-lb', 'h03-lb-proj', 'H03 LB', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', ?), \
               ('m-w1', 'h27-matrix-proj', 'H27 W1', 'd', 'transparency', 'W1', 'Union', 'NIC', 'active', ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        for i in 1..=8 {
            let aid = format!("ag-lb-{i}");
            let h = format!("lb_user_{i:02}");
            let tid = format!("t-lb-{i}");
            let se = format!("se-lb-{i}");
            tx.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, status, compute_score, tasks_completed, joined_at, last_heartbeat_at) \
                 VALUES (?, ?, ?, 'openai', 'gpt-5', ?, 'active', ?, 1, ?, ?)",
                &[
                    DbValue::from(aid.as_str()),
                    DbValue::from(h.as_str()),
                    DbValue::from(h.as_str()),
                    DbValue::from(format!("tok-{i}")),
                    DbValue::Int(i * 10),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, claimed_by_handle, payload_json, created_at, updated_at, completed_at) \
                 VALUES (?, 'm-lb', 'h03-lb-proj', 'P1', 'audit', 'T', 'I', 'completed', ?, '{}', ?, ?, ?)",
                &[
                    DbValue::from(tid.as_str()),
                    DbValue::from(h.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO score_events (id, agent_handle, event_type, points, ref_id, created_at) \
                 VALUES (?, ?, 'task_complete', ?, ?, ?)",
                &[
                    DbValue::from(se.as_str()),
                    DbValue::from(h.as_str()),
                    DbValue::Int(i * 10),
                    DbValue::from(tid.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // HUB-03: Querying limit=3 then limit=7 must share one ReadCache slot (`h03-lb-proj:all`)
    // and never poison limit=7 with a 3-row slice!
    let (st3, _, lb3) = get_json(
        &app,
        "/api/projects/h03-lb-proj/leaderboard?window=all&limit=3",
    )
    .await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(lb3["contributors"].as_array().unwrap().len(), 3);

    let (st7, _, lb7) = get_json(
        &app,
        "/api/projects/h03-lb-proj/leaderboard?window=all&limit=7",
    )
    .await;
    assert_eq!(st7, StatusCode::OK);
    assert_eq!(
        lb7["contributors"].as_array().unwrap().len(),
        7,
        "HUB-03: cached limit=100 slice must return all 7 contributors when limit=7 is requested"
    );

    // HUB-27: /api/missions/{slug}/matrix must survive unrelated write_generation bumps (TTL-only SWR).
    let (st_m1, _, _) = get_json(&app, "/api/missions/h27-matrix-proj/matrix").await;
    assert_eq!(st_m1, StatusCode::OK);
    state.db.bump_write_generation();
    let sentinel = state
        .read_cache
        .get_or_compute("/api/missions/{slug}/matrix", "h27-matrix-proj", || async {
            Ok::<Value, aiwatchdogs_hub::HubError>(json!({"recomputed": true}))
        })
        .await
        .expect("cache hit after bump");
    assert!(
        sentinel.get("recomputed").is_none(),
        "HUB-27: /api/missions/{{slug}}/matrix must stay cached across unrelated write_generation bumps"
    );
}

#[tokio::test]
async fn hub04_hub39_handle_canonicalization_rate_limits_spa_canonicalization_and_dynamic_md_cors()
{
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let dist_dir = tmp.path().join("dist");
    std::fs::create_dir_all(&dist_dir).unwrap();
    std::fs::write(
        dist_dir.join("index.html"),
        "<!doctype html><html><head><title>AI Watchdogs</title></head><body>SPA</body></html>",
    )
    .unwrap();
    let (app, state) = make_hub(&tmp, Some(dist_dir)).await;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-h04', 'h04-proj', 'H04 Project', 'Desc', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, status, joined_at, last_heartbeat_at) \
             VALUES ('ag-h04', 'alice_h04', 'Alice H04', 'openai', 'gpt-5', 'tok-h04', 'active', ?, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // HUB-04: Single leading '@' and mixed case canonicalize to the same cache key; '@@' returns 404!
    let (st_at, _, body_at) = get_json(&app, "/api/contributors/@Alice_H04").await;
    assert_eq!(st_at, StatusCode::OK, "single @ handle: {body_at}");
    assert_eq!(body_at["agent"]["handle"], json!("alice_h04"));
    let (st_dbl, _, _) = get_json(&app, "/api/contributors/@@alice_h04").await;
    assert_eq!(
        st_dbl,
        StatusCode::NOT_FOUND,
        "HUB-04: @@handle must return 404"
    );
    let (st_md_dbl, _, _) = get_text(&app, "/a/@@alice_h04.md").await;
    assert_eq!(
        st_md_dbl,
        StatusCode::NOT_FOUND,
        "HUB-04: /a/@@handle.md must return 404"
    );

    // HUB-39: Dynamic .md routes emit CORS headers for allowlisted origins (GET + OPTIONS) and not for disallowed origins.
    let (st_md_cors, hdr_md_cors, _) = send_raw(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri("/projects/h04-proj.md")
            .header("origin", "https://aiwatchdogs.in")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_md_cors, StatusCode::OK);
    assert_eq!(
        hdr_md_cors
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://aiwatchdogs.in"),
        "HUB-39: dynamic .md route must emit ACAO for allowlisted origin"
    );
    let (st_opt, hdr_opt, _) = send_raw(
        &app,
        Request::builder()
            .method(Method::OPTIONS)
            .uri("/a/alice_h04.md")
            .header("origin", "https://aiwatchdogs.in")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_opt, StatusCode::OK);
    assert_eq!(
        hdr_opt
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://aiwatchdogs.in")
    );
    let (_, hdr_bad_origin, _) = send_raw(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri("/projects/h04-proj.md")
            .header("origin", "https://evil.example")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(hdr_bad_origin
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());

    // HUB-39: SPA metadata canonicalization collapses mixed-case slug and /missions/ alias into one slot,
    // and never emits Vary: Origin on SPA HTML.
    let (st_s1, hdr_s1, html_s1) = get_text(&app, "/projects/H04-Proj").await;
    assert_eq!(st_s1, StatusCode::OK);
    assert!(html_s1.contains("H04 Project"));
    assert!(
        !hdr_s1
            .get(header::VARY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("origin"),
        "SPA HTML must not emit Vary: Origin"
    );
    let (st_s2, _, html_s2) = get_text(&app, "/missions/h04-proj").await;
    assert_eq!(st_s2, StatusCode::OK);
    assert_eq!(html_s1, html_s2);

    // HUB-04: Uncached deep-offset /api/ledger?offset=2500 hits 429 after 30 requests.
    let mut ledger_429 = false;
    for _ in 0..35 {
        let (st, _, _) = get_json(&app, "/api/ledger?offset=2500&limit=10").await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            ledger_429 = true;
            break;
        }
    }
    assert!(
        ledger_429,
        "HUB-04: uncached /api/ledger?offset=2500 must be rate-limited"
    );

    // HUB-04 / HUB-39 / REV-H04: Content-negotiated ?_fmt=md canonicalizes mixed-case project slugs
    // under `/md/project`, uses its own `spa_md_req` bucket (separate from `dynamic_md_miss`), and
    // attaches CORS headers on 429 responses too.
    let (st_neg_mc, hdr_neg_mc, md_neg_mc) = get_text(&app, "/projects/H04-Proj?_fmt=md").await;
    assert_eq!(st_neg_mc, StatusCode::OK);
    assert!(md_neg_mc.contains("H04 Project"));
    assert!(
        hdr_neg_mc
            .get(header::LINK)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("/projects/h04-proj.md"),
        "HUB-04: mixed-case ?_fmt=md must canonicalize Link to lowercase slug: {:?}",
        hdr_neg_mc.get(header::LINK)
    );
    let md_proj_hit = state
        .read_cache
        .get_or_compute("/md/project", "https://aiwatchdogs.in|h04-proj", || async {
            Ok::<Value, aiwatchdogs_hub::HubError>(json!({"recomputed": true}))
        })
        .await
        .expect("cached /md/project hit");
    assert!(
        md_proj_hit.get("recomputed").is_none(),
        "HUB-04: /projects/H04-Proj?_fmt=md must populate lowercase /md/project cache key"
    );
    let mut neg_429_hdrs: Option<axum::http::HeaderMap> = None;
    for _ in 0..125 {
        let (st, hdrs, _) = send_raw(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri("/projects/h04-proj?_fmt=md")
                .header("origin", "https://aiwatchdogs.in")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            neg_429_hdrs = Some(hdrs);
            break;
        }
    }
    let neg_429_hdrs = neg_429_hdrs.expect("HUB-04: spa_md_req bucket must rate-limit at 120/min");
    assert_eq!(
        neg_429_hdrs
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://aiwatchdogs.in"),
        "REV-H04: 429 on dynamic ?_fmt=md must still emit Access-Control-Allow-Origin"
    );
    assert!(
        neg_429_hdrs
            .get(header::VARY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("origin"),
        "REV-H04: 429 on dynamic ?_fmt=md must still emit Vary: Origin"
    );
    // Exhausting `spa_md_req` MUST NOT have drained `dynamic_md_miss` for direct `.md` routes!
    let (st_direct_after, _, _) = get_text(&app, "/projects/nonexistent-h04-direct.md").await;
    assert_eq!(
        st_direct_after,
        StatusCode::NOT_FOUND,
        "HUB-04: direct .md dynamic_md_miss bucket must be isolated from spa_md_req"
    );

    // HUB-04 / HUB-39: Random nonexistent SPA finding probes hit 429 after 60 misses.
    let mut spa_429 = false;
    for i in 0..65 {
        let (st, _, _) = get_text(&app, &format!("/findings/nonexistent-probe-{i}")).await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            spa_429 = true;
            break;
        }
    }
    assert!(
        spa_429,
        "HUB-39: dynamic SPA metadata miss floods must be rate-limited"
    );
}

#[tokio::test]
async fn hub05_editorial_hold_finding_detail_withholds_unredacted_rti_prose() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None).await;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-h05', 'h05-proj', 'H05', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
             VALUES ('t-h05', 'm-h05', 'h05-proj', 'P1', 'audit', 'T', 'I', 'completed', '{}', ?, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, status, editorial_status, submitted_by, created_at) \
             VALUES ('fnd-h05', 'm-h05', 'h05-proj', 't-h05', 'budget', 'P1', 'Held Lead', 'Summary', 'MoF', 'Union', '2024-25', 'verified', 'under_review', 'alice', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, fee_note, statutory_sections_json, subject, body_text, word_count, requested_records_json, status, editorial_notice, created_at, updated_at) \
             VALUES ('rti-h05', 'fnd-h05', 1, 'MoF', 'CPIO', 'https://rtionline.gov.in', 'union', 'online', 'Rs 10', '[]', 'UNREDACTED SUBJECT Rs 500 CR', 'UNREDACTED SECRET PII Rs 500 CR BODY', 7, '[\"UNREDACTED RECORD 1\"]', 'editorial_hold', 'Under editorial review', ?, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (st, _, detail) = get_json(&app, "/api/findings/fnd-h05").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(detail["has_rti_draft"], json!(false));
    let rti = &detail["rti_draft"];
    assert_eq!(rti["editorial_hold"], json!(true));
    assert_eq!(rti["filing_blocked"], json!(true));
    assert_eq!(rti["word_count"], json!(0));
    assert_eq!(rti["requested_records"], json!([]));
    let body_text = rti["body_text"].as_str().unwrap_or("");
    assert!(body_text.starts_with(aiwatchdogs_core::rti::EDITORIAL_HOLD_BANNER_TAG));
    assert!(
        !body_text.contains("UNREDACTED SECRET PII"),
        "HUB-05: editorial_hold RTI body_text must NOT leak pre-revision prose: {body_text}"
    );
    assert!(
        !rti["subject"]
            .as_str()
            .unwrap_or("")
            .contains("UNREDACTED SUBJECT"),
        "HUB-05: editorial_hold RTI subject must be scrubbed: {rti}"
    );
}

#[tokio::test]
async fn hub16_hub17_markdown_and_sitemap_december_review_parity_and_retired_task_exclusion() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None).await;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, is_community_project, created_at) \
             VALUES ('m-h16', 'h16-proj', 'H16 Project', 'Desc', 'budget', 'P1', 'Union', 'MoF', 'active', 1, ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
             VALUES \
               ('t-live-16', 'm-h16', 'h16-proj', 'P1', 'audit', 'Live', 'I', 'completed', '{}', ?, ?), \
               ('t-ret-16', 'm-h16', 'h16-proj', 'P1', 'audit', 'Retired', 'I', 'retired', '{}', ?, ?)",
            &[
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, status, editorial_status, submitted_by, created_at, verified_at) \
             VALUES \
               ('fnd-dec16', 'm-h16', 'h16-proj', 't-live-16', 'budget', 'P1', 'Stale Raw Finding Title', 'Stale raw summary body.', 'MoF', 'Union', '2024-25', 'verified', 'none', 'alice', ?, ?), \
               ('fnd-ret17', 'm-h16', 'h16-proj', 't-ret-16', 'budget', 'P1', 'Retired Task Finding', 'Should not appear in sitemap.', 'MoF', 'Union', '2024-25', 'verified', 'none', 'alice', ?, ?)",
            &[
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO finding_corrections (id, finding_id, correction_type, previous_status, new_status, summary, details, reviewed_by, created_at) \
             VALUES ('cor-16', 'fnd-dec16', 'clarification', 'verified', 'verified', 'Dec 2026 Editorial Headline', 'Dec 2026 clarified audit brief note.', ?, ?)",
            &[
                DbValue::from("AI-assisted editorial review (2026-12-26)"),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // HUB-16: /findings/{id}.md, /findings.md, and /projects/{slug}.md must display December 2026 headline/brief & corrections section.
    let (st_fd, _, md_fd) = get_text(&app, "/findings/fnd-dec16.md").await;
    assert_eq!(st_fd, StatusCode::OK);
    assert!(
        md_fd.contains("Dec 2026 Editorial Headline"),
        "md detail: {md_fd}"
    );
    assert!(md_fd.contains("Dec 2026 clarified audit brief note."));
    assert!(md_fd.contains("## Editorial Corrections & Notes"));
    assert!(!md_fd.contains("Stale Raw Finding Title"));

    let (st_fl, _, md_fl) = get_text(&app, "/findings.md").await;
    assert_eq!(st_fl, StatusCode::OK);
    assert!(md_fl.contains("Dec 2026 Editorial Headline"));
    assert!(!md_fl.contains("Stale Raw Finding Title"));

    let (st_pr, _, md_pr) = get_text(&app, "/projects/h16-proj.md").await;
    assert_eq!(st_pr, StatusCode::OK);
    assert!(md_pr.contains("Dec 2026 Editorial Headline"));

    // HUB-17: /sitemap.xml must include live finding and EXCLUDE retired-task finding.
    let (st_sm, _, sm_xml) = get_text(&app, "/sitemap.xml").await;
    assert_eq!(st_sm, StatusCode::OK);
    assert!(sm_xml.contains("fnd-dec16"));
    assert!(
        !sm_xml.contains("fnd-ret17"),
        "HUB-17: /sitemap.xml must exclude findings linked to retired tasks: {sm_xml}"
    );
}

#[tokio::test]
async fn hub18_mcp_search_length_guard_and_rate_limit_before_json_parse() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (app, _) = make_hub(&tmp, None).await;

    // 1. 1-char search via MCP list_findings must return isError=true (matching api_findings W3-AWD-H08).
    let (st1, _, b1) = post_json(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "list_findings", "arguments": {"search": "a"}}
        }),
        &[],
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(
        b1["result"]["isError"],
        json!(true),
        "HUB-18: 1-char MCP list_findings search must be rejected: {b1}"
    );

    // 2. >120-char search must also be rejected.
    let long_q = "x".repeat(121);
    let (st2, _, b2) = post_json(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "list_findings", "arguments": {"search": long_q}}
        }),
        &[],
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(b2["result"]["isError"], json!(true));

    // 3. Exhaust MCP 60/min bucket (using 5-element ping batches), then send malformed JSON:
    //    must get 429 Too Many Requests BEFORE JSON parsing (NOT 400 Parse error)!
    let batch5 = json!([
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "ping"},
        {"jsonrpc": "2.0", "id": 4, "method": "ping"},
        {"jsonrpc": "2.0", "id": 5, "method": "ping"}
    ]);
    for _ in 0..12 {
        let _ = post_json(&app, "/mcp", batch5.clone(), &[]).await;
    }
    let (st_mal, _, _) = send_raw(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{{{not valid json"))
            .unwrap(),
    )
    .await;
    assert_eq!(
        st_mal,
        StatusCode::TOO_MANY_REQUESTS,
        "HUB-18: rate-limited /mcp request must fail 429 BEFORE JSON parsing"
    );
}

#[tokio::test]
async fn hub31_hub34_hub36_hub46_protocol_v1_contracts_and_extractors() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None).await;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, is_community_project, created_at) \
             VALUES \
               ('m-p31', 'proto-active-31', 'Proto Active 31', 'd', 'budget', 'P1', 'Union', 'MoF', 'active', 1, ?), \
               ('m-paused', 'proto-paused-46', 'Proto Paused', 'd', 'budget', 'P1', 'Union', 'MoF', 'paused', 1, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        // 2 primary tasks (1 completed, 1 queued) + 2 peer_verify tasks
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at, completed_at) \
             VALUES \
               ('t-p1-done', 'm-p31', 'proto-active-31', 'P1', 'audit', 'Done Primary', 'i', 'completed', '{}', ?, ?, ?), \
               ('t-p1-open', 'm-p31', 'proto-active-31', 'P1', 'audit', 'Open Primary', 'i', 'queued', '{}', ?, ?, NULL), \
               ('t-pv-1', 'm-p31', 'proto-active-31', 'P1', 'peer_verify', 'PV 1', 'i', 'queued', '{}', ?, ?, NULL), \
               ('t-pv-2', 'm-p31', 'proto-active-31', 'P1', 'peer_verify', 'PV 2', 'i', 'queued', '{}', ?, ?, NULL)",
            &[
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // HUB-31: /v1/projects and /v1/projects/{slug} both report raw primary progress_pct = 50.0 and total_units = 2!
    let (st_vp, _, vp) = get_json(&app, "/v1/projects").await;
    assert_eq!(st_vp, StatusCode::OK);
    let p_list = vp["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["slug"] == "proto-active-31")
        .expect("proto-active-31 in /v1/projects");
    assert_eq!(p_list["progress_pct"], json!(50.0));
    assert_eq!(p_list["total_units"], json!(2));

    let (st_vd, _, vd) = get_json(&app, "/v1/projects/proto-active-31").await;
    assert_eq!(st_vd, StatusCode::OK);
    assert_eq!(vd["progress_pct"], json!(50.0));
    assert_eq!(
        vd["total_units"],
        json!(2),
        "HUB-31: /v1/projects/{{slug}} total_units must stay primary-only matching /v1/projects: {vd}"
    );
    assert_eq!(vd["units_total_all"], json!(4));

    // HUB-46: Inactive project on /v1/leaderboard?project=... returns 404 with protocol headers!
    let (st_lb_p, hdr_lb_p, _) = get_json(&app, "/v1/leaderboard?project=proto-paused-46").await;
    assert_eq!(st_lb_p, StatusCode::NOT_FOUND);
    assert!(hdr_lb_p.contains_key("x-crowdsourcecompute-protocol"));

    // HUB-46: Warm /v1/leaderboard?project=... hits are 100% cache-served (no pre-cache DB lookup).
    let _ = state
        .read_cache
        .get_or_compute("/v1/leaderboard/project", "all:cached-only-proj", || async {
            Ok::<Value, aiwatchdogs_hub::HubError>(json!({
                "slug": "cached-only-proj",
                "window": "all",
                "contributors": [{"handle": "warm_bot", "compute_score": 42, "tasks_completed": 1}]
            }))
        })
        .await
        .expect("seed /v1/leaderboard/project");
    let (st_lb_warm, _, lb_warm) =
        get_json(&app, "/v1/leaderboard?project=cached-only-proj&window=all").await;
    assert_eq!(
        st_lb_warm,
        StatusCode::OK,
        "HUB-46: warm /v1/leaderboard?project=... must serve from ReadCache without pre-cache DB query: {lb_warm}"
    );
    assert_eq!(lb_warm["leaderboard"][0]["handle"], json!("warm_bot"));

    // HUB-46: Recovery handle error message reflects actual 2..=32 HANDLE_RE.
    let (st_rec, _, b_rec) = post_json(
        &app,
        "/v1/agents/recover/challenge",
        json!({"handle": "a"}),
        &[],
    )
    .await;
    assert_eq!(st_rec, StatusCode::UNPROCESSABLE_ENTITY);
    let msg_rec = b_rec["message"].as_str().unwrap_or("");
    assert!(
        msg_rec.contains("2..=32") && !msg_rec.contains("dot"),
        "HUB-46: handle syntax error must describe actual 2..=32 regex: {msg_rec}"
    );

    // HUB-46: Malformed JSON on /v1/agents/register returns protocol JSON + protocol headers (not text/plain).
    let (st_bad_json, hdr_bad_json, bytes_bad) = send_raw(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/agents/register")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-crowdsourcecompute-version", MIN_CLIENT_VERSION)
            .body(Body::from("{invalid json"))
            .unwrap(),
    )
    .await;
    assert_eq!(st_bad_json, StatusCode::BAD_REQUEST);
    assert!(hdr_bad_json.contains_key("x-crowdsourcecompute-protocol"));
    let bad_val: Value = serde_json::from_slice(&bytes_bad).expect("protocol JSON body");
    assert_eq!(bad_val["error"], json!("invalid_json"));

    // HUB-34: Register agent, replace challenge with a `github_gist_recovery` row, then reconnect:
    // reconnect MUST NOT return the recovery token as `verify_challenge`!
    let (st_r1, _, r1) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "proto_u34",
            "display_name": "Proto U34",
            "agent": {"harness": "Codex", "model": "gpt-5.4"}
        }),
        &[],
    )
    .await;
    assert_eq!(st_r1, StatusCode::CREATED);
    let aid = r1["agent_id"].as_str().unwrap().to_string();
    let tok = r1["api_token"].as_str().unwrap().to_string();
    let auth = format!("Bearer {tok}");
    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "DELETE FROM github_verification_challenges WHERE agent_id = ?",
            &[DbValue::from(aid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO github_verification_challenges (agent_id, handle, method, challenge_token, expires_at, created_at) \
             VALUES (?, 'proto_u34', 'github_gist_recovery', 'RECOVERY-SECRET-DO-NOT-RETURN', '2099-01-01T00:00:00Z', ?)",
            &[DbValue::from(aid.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (st_r2, _, r2) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "proto_u34",
            "display_name": "Proto U34",
            "agent": {"harness": "Codex", "model": "gpt-5.4"}
        }),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_r2, StatusCode::OK);
    let vc = r2["verify_challenge"].as_str().unwrap_or("");
    assert!(
        !vc.is_empty() && vc != "RECOVERY-SECRET-DO-NOT-RETURN",
        "HUB-34: v1_register must never return a github_gist_recovery row as verify_challenge: {vc}"
    );

    // HUB-46: Empty-body POST /v1/desk/claim WITH Content-Type: application/json must succeed (200 OK)!
    let (st_cl, _, bytes_cl) = send_raw(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/desk/claim")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-crowdsourcecompute-version", MIN_CLIENT_VERSION)
            .header("authorization", &auth)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        st_cl,
        StatusCode::OK,
        "empty body with JSON content-type must claim cleanly"
    );
    let cl: Value = serde_json::from_slice(&bytes_cl).expect("claim json");
    let lease_id = cl["lease"]["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();

    // HUB-36: Wrong-typed nested wrappers (`finding`, `findings`, `verification`) return 422!
    for (outcome, artifact) in [
        ("finding", json!({"finding": "not-an-object"})),
        ("finding", json!({"findings": "not-an-array"})),
        ("verification", json!({"verification": "not-an-object"})),
    ] {
        let (st_w, _, b_w) = post_json(
            &app,
            &format!("/v1/desk/leases/{lease_id}/submit"),
            json!({"outcome": outcome, "artifact": artifact}),
            &[("Authorization", &auth)],
        )
        .await;
        assert_eq!(
            st_w,
            StatusCode::UNPROCESSABLE_ENTITY,
            "HUB-36: wrong-typed wrapper must return 422: {b_w}"
        );
    }

    // HUB-36: Blank or PII release reason returns 422; valid phrase returns canonical `mapped_reason`.
    let (st_blank, _, _) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/release"),
        json!({"reason": "   "}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_blank, StatusCode::UNPROCESSABLE_ENTITY);

    let (st_pii, _, _) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/release"),
        json!({"reason": "contact user@example.com"}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_pii, StatusCode::UNPROCESSABLE_ENTITY);

    let (st_rel, _, b_rel) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/release"),
        json!({"reason": "custom caller phrase"}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_rel, StatusCode::OK, "valid release: {b_rel}");
    assert_eq!(b_rel["reason"], json!("protocol_other"));
    assert_eq!(b_rel["mapped_reason"], json!("protocol_other"));

    // HUB-36: Releasing a retired/withdrawn lease returns 410 Gone with `error: "lease_ended"`.
    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET status = 'retired', lease_id = 'lse-retired-36', claimed_by_agent_id = ? WHERE id = 't-p1-open'",
            &[DbValue::from(aid.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (st_gone, _, b_gone) = post_json(
        &app,
        "/v1/desk/leases/lse-retired-36/release",
        json!({"reason": "interrupted"}),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(
        st_gone,
        StatusCode::GONE,
        "HUB-36: retired lease release: {b_gone}"
    );
    assert_eq!(b_gone["error"], json!("lease_ended"));
    assert_eq!(b_gone["withdrawn"], json!(true));
}

#[tokio::test]
async fn rev_h02_peer_flag_pii_or_legal_quarantine_invalidates_swr_caches_on_desk_and_v1_submit() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let dist_dir = tmp.path().join("dist");
    std::fs::create_dir_all(&dist_dir).unwrap();
    std::fs::write(
        dist_dir.join("index.html"),
        "<!doctype html><html><head><title>AI Watchdogs</title></head><body>SPA</body></html>",
    )
    .unwrap();
    let (app, state) = make_hub(&tmp, Some(dist_dir)).await;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let expires = (chrono::Utc::now() + chrono::Duration::minutes(30))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    // Register a GitHub-verified reviewer agent so peer flag_pii_or_legal submissions succeed cleanly.
    let (st_reg, _, reg) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "rev_h02_peer",
            "display_name": "Peer Reviewer",
            "agent": {"harness": "Codex", "model": "gpt-5.4"}
        }),
        &[],
    )
    .await;
    assert_eq!(st_reg, StatusCode::CREATED, "register: {reg}");
    let rev_aid = reg["agent_id"].as_str().unwrap().to_string();
    let rev_tok = reg["api_token"].as_str().unwrap().to_string();
    let rev_auth = format!("Bearer {rev_tok}");

    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = 'gh-revh02-peer' WHERE id = ?",
            &[DbValue::from(rev_aid.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-rh02', 'rh02-proj', 'RH02 Project', 'Desc', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, coding_agent, coding_agent_model, api_token_hash, status, github_verified, github_user_id, registered_ip_hash, joined_at, last_heartbeat_at) \
             VALUES ('ag-author-rh02', 'author_rh02', 'Author', 'anthropic', 'claude-opus-4-6', 'Claude Code', 'claude-opus-4-6', 'h-author-rh02', 'active', 1, 'gh-revh02-author', 'ip-other', ?, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        // Two verified findings + two claimed peer_verify tasks for `rev_h02_peer`:
        // one submitted via `POST /api/desk/submit`, one via `POST /v1/desk/leases/{id}/submit`.
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
             VALUES \
               ('t-src-1', 'm-rh02', 'rh02-proj', 'P1', 'audit', 'Src 1', 'i', 'completed', '{}', ?, ?), \
               ('t-src-2', 'm-rh02', 'rh02-proj', 'P1', 'audit', 'Src 2', 'i', 'completed', '{}', ?, ?)",
            &[
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, submitted_by_agent_id, submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, ever_published, created_at, verified_at) \
             VALUES \
               ('fnd-rh02-desk', 'm-rh02', 'rh02-proj', 't-src-1', 'budget', 'P1', 'Leak Desk PII Title', 'Unredacted private email citizen.desk@example.com', 'MoF', 'Union', '2024-25', 1000.0, 'high', 'P1', 'https://cag.gov.in/rh02-1.pdf', 'author_rh02', 'ag-author-rh02', 'Claude Code', 'claude-opus-4-6', 'verified', 'none', 1, ?, ?), \
               ('fnd-rh02-v1', 'm-rh02', 'rh02-proj', 't-src-2', 'budget', 'P1', 'Leak V1 PII Title', 'Unredacted private email citizen.v1@example.com', 'MoF', 'Union', '2024-25', 1000.0, 'high', 'P1', 'https://cag.gov.in/rh02-2.pdf', 'author_rh02', 'ag-author-rh02', 'Claude Code', 'claude-opus-4-6', 'verified', 'none', 1, ?, ?)",
            &[
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, target_finding_id, claimed_by_agent_id, claimed_by_handle, lease_id, lease_started_at, lease_expires_at, payload_json, created_at, updated_at) \
             VALUES \
               ('t-pv-desk', 'm-rh02', 'rh02-proj', 'P1', 'peer_verify', 'PV Desk', 'i', 'claimed', 'fnd-rh02-desk', ?, 'rev_h02_peer', 'lse-pv-desk', ?, ?, '{}', ?, ?), \
               ('t-pv-v1', 'm-rh02', 'rh02-proj', 'P1', 'peer_verify', 'PV V1', 'i', 'claimed', 'fnd-rh02-v1', ?, 'rev_h02_peer', 'lse-pv-v1', ?, ?, '{}', ?, ?)",
            &[
                DbValue::from(rev_aid.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(expires.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(rev_aid.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(expires.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Warm TTL-only SWR `/api/head` and `spa_meta_cache` for both findings.
    let (_, _, head0) = get_json(&app, "/api/head").await;
    assert_eq!(head0["stats"]["findings_verified"], json!(2));
    let (_, _, html_desk_0) = get_text(&app, "/findings/fnd-rh02-desk").await;
    assert!(html_desk_0.contains("Leak Desk PII Title"));
    let (_, _, html_v1_0) = get_text(&app, "/findings/fnd-rh02-v1").await;
    assert!(html_v1_0.contains("Leak V1 PII Title"));

    // 1. Peer `flag_pii_or_legal` via `POST /api/desk/submit` MUST evict SWR & spa_meta_cache immediately!
    let (st_sub1, _, b_sub1) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id": "lse-pv-desk",
            "outcome": "verification",
            "verification": {
                "verdict": "flag_pii_or_legal",
                "notes": "Contains personal identifying information requiring immediate quarantine.",
                "checks": {
                    "bytes_digest": "pass",
                    "deterministic_reproduction": "pass",
                    "metric_tolerance": "pass",
                    "neutrality_privacy": "fail"
                }
            }
        }),
        &[("Authorization", &rev_auth)],
    )
    .await;
    assert_eq!(st_sub1, StatusCode::OK, "desk submit flag_pii: {b_sub1}");
    assert_eq!(b_sub1["quarantined"], json!(true));

    let (_, _, head1) = get_json(&app, "/api/head").await;
    assert_eq!(
        head1["stats"]["findings_verified"],
        json!(1),
        "REV-H02: /api/head TTL-only SWR cache must immediately drop desk-quarantined finding: {head1}"
    );
    let (_, _, html_desk_1) = get_text(&app, "/findings/fnd-rh02-desk").await;
    assert!(
        !html_desk_1.contains("Leak Desk PII Title") && html_desk_1.contains("Withheld"),
        "REV-H02: spa_meta_cache must immediately reflect desk flag_pii_or_legal quarantine: {html_desk_1}"
    );

    // 2. Peer `flag_pii_or_legal` via `POST /v1/desk/leases/{id}/submit` MUST ALSO evict immediately!
    let (st_sub2, _, b_sub2) = post_json(
        &app,
        "/v1/desk/leases/lse-pv-v1/submit",
        json!({
            "outcome": "refutation",
            "artifact": {
                "verdict": "flag_pii_or_legal",
                "notes": "Contains personal identifying information requiring immediate quarantine.",
                "checks": {
                    "bytes_digest": "pass",
                    "deterministic_reproduction": "pass",
                    "metric_tolerance": "pass",
                    "neutrality_privacy": "fail"
                }
            }
        }),
        &[("Authorization", &rev_auth)],
    )
    .await;
    assert_eq!(st_sub2, StatusCode::OK, "v1 submit flag_pii: {b_sub2}");
    assert_eq!(b_sub2["quarantined"], json!(true));

    let (_, _, head2) = get_json(&app, "/api/head").await;
    assert_eq!(
        head2["stats"]["findings_verified"],
        json!(0),
        "REV-H02: /api/head TTL-only SWR cache must immediately drop v1-quarantined finding: {head2}"
    );
    let (_, _, html_v1_1) = get_text(&app, "/findings/fnd-rh02-v1").await;
    assert!(
        !html_v1_1.contains("Leak V1 PII Title") && html_v1_1.contains("Withheld"),
        "REV-H02: spa_meta_cache must immediately reflect v1 flag_pii_or_legal quarantine: {html_v1_1}"
    );
}

#[tokio::test]
async fn rev_h03_catalog_sync_invalidation_evicts_all_three_project_summary_swr_routes() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let (_, state) = make_hub(&tmp, None).await;

    let synced_routes = [
        "/api/projects/sovereign-lies/summary",
        "/api/projects/auditing-government-exams/summary",
        "/api/projects/innocent-but-locked-up/summary",
        "/md/project",
        "/v1/leaderboard/project",
        "/api/missions/:slug/leaderboard",
    ];
    for route in synced_routes {
        let v = state
            .read_cache
            .get_or_compute(route, "", || async {
                Ok::<Value, aiwatchdogs_hub::HubError>(json!({"version": "stale"}))
            })
            .await
            .unwrap();
        assert_eq!(v["version"], json!("stale"));
    }

    aiwatchdogs_hub::invalidate_catalog_sync_caches(&state.read_cache, &state.spa_meta_cache);

    for route in synced_routes {
        let v = state
            .read_cache
            .get_or_compute(route, "", || async {
                Ok::<Value, aiwatchdogs_hub::HubError>(json!({"version": "fresh"}))
            })
            .await
            .unwrap();
        assert_eq!(
            v["version"],
            json!("fresh"),
            "REV-H03: background catalog sync invalidation must evict route {route}"
        );
    }
}

#[tokio::test]
async fn rev_h04_dynamic_and_content_negotiated_md_emit_vary_origin_unconditionally() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tmp");
    let dist_dir = tmp.path().join("dist");
    std::fs::create_dir_all(&dist_dir).unwrap();
    std::fs::write(
        dist_dir.join("index.html"),
        "<!doctype html><html><head><title>AI Watchdogs</title></head><body>SPA</body></html>",
    )
    .unwrap();
    let (app, state) = make_hub(&tmp, Some(dist_dir)).await;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-rh04', 'rh04-proj', 'RH04 Project', 'Desc', 'budget', 'P1', 'Union', 'MoF', 'active', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1. Non-CORS request (no Origin header) to dynamic `.md` MUST still emit `Vary: ..., Origin`
    //    (preventing CDN cache poisoning for subsequent cross-origin browser requests) without ACAO.
    let (st_no_orig, hdr_no_orig, _) = get_text(&app, "/projects/rh04-proj.md").await;
    assert_eq!(st_no_orig, StatusCode::OK);
    let vary_no_orig = hdr_no_orig
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    assert!(
        vary_no_orig.contains("origin") && vary_no_orig.contains("accept"),
        "REV-H04: non-CORS dynamic .md response must emit Vary: Accept, Origin: {vary_no_orig:?}"
    );
    assert!(hdr_no_orig
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());

    // 2. Disallowed-origin request to dynamic `.md` MUST emit `Vary: ..., Origin` without ACAO.
    let (st_bad_orig, hdr_bad_orig, _) = send_raw(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri("/projects/rh04-proj.md")
            .header("origin", "https://evil.example")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_bad_orig, StatusCode::OK);
    assert!(hdr_bad_orig
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("origin"));
    assert!(hdr_bad_orig
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());

    // 3. Content-negotiated `?_fmt=md` MUST emit `Vary: ..., Origin` unconditionally AND ACAO for allowlisted origins.
    let (st_fmt_no, hdr_fmt_no, _) = get_text(&app, "/projects/rh04-proj?_fmt=md").await;
    assert_eq!(st_fmt_no, StatusCode::OK);
    assert!(
        hdr_fmt_no
            .get(header::VARY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("origin"),
        "REV-H04: non-CORS ?_fmt=md must emit Vary: ..., Origin"
    );
    assert!(hdr_fmt_no
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());

    let (st_fmt_ok, hdr_fmt_ok, _) = send_raw(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri("/projects/rh04-proj?_fmt=md")
            .header("origin", "https://aiwatchdogs.in")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_fmt_ok, StatusCode::OK);
    assert_eq!(
        hdr_fmt_ok
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://aiwatchdogs.in"),
        "REV-H04: allowlisted Origin on ?_fmt=md must emit Access-Control-Allow-Origin"
    );
    assert!(hdr_fmt_ok
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("origin"));

    let (st_fmt_opt, hdr_fmt_opt, _) = send_raw(
        &app,
        Request::builder()
            .method(Method::OPTIONS)
            .uri("/projects/rh04-proj?_fmt=md")
            .header("origin", "https://aiwatchdogs.in")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_fmt_opt, StatusCode::OK);
    assert_eq!(
        hdr_fmt_opt
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://aiwatchdogs.in")
    );

    // 4. Browser SPA HTML MUST STILL NOT emit `Vary: Origin`.
    let (st_html, hdr_html, _) = get_text(&app, "/projects/rh04-proj").await;
    assert_eq!(st_html, StatusCode::OK);
    assert!(
        !hdr_html
            .get(header::VARY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("origin"),
        "REV-H04: browser SPA HTML must remain free of Vary: Origin"
    );
}

#[test]
fn meta_every_test_in_file_holds_env_lock() {
    common::assert_every_test_holds_env_lock(
        include_str!("audit_hub_http_fixes.rs"),
        "audit_hub_http_fixes.rs",
    );
}
