#![forbid(unsafe_code)]

mod common;
use common::EnvGuard;

use aiwatchdogs_hub::db::Database;
use aiwatchdogs_hub::sse::SSEBroker;
use aiwatchdogs_hub::templates::normalize_base_url;
use aiwatchdogs_hub::{create_hub, create_hub_for_serving, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use crowdsourcecompute::models::LiveSnapshot;
use serde_json::{json, Value};
use std::time::Duration;
use tempfile::TempDir;
use tokio_stream::StreamExt;
use tower::ServiceExt;

async fn send_req(app: &Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body");
    (status, headers, String::from_utf8_lossy(&bytes).to_string())
}

async fn get_json(app: &Router, uri: &str) -> (StatusCode, axum::http::HeaderMap, Value) {
    let (st, headers, text) = send_req(
        app,
        Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    let val = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
    (st, headers, val)
}

async fn post_json(
    app: &Router,
    uri: &str,
    body: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for &(k, v) in extra_headers {
        builder = builder.header(k, v);
    }
    let req = builder
        .body(Body::from(body.to_string()))
        .expect("build POST");
    let (st, _, text) = send_req(app, req).await;
    let val = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
    (st, val)
}

fn write_test_project(dir: &std::path::Path, slug: &str, retrieval_url: &str) {
    let sha = "1111111111111111111111111111111111111111111111111111111111111111";
    let manifest = json!({
        "slug": slug,
        "title": "Round 2 Live Contract Project",
        "summary": "Neutral public-record verification fixture.",
        "posted_by": {
            "name": "Civic Watch",
            "handle": "@civic",
            "url": "https://github.com/aiwatchdogsindia"
        },
        "pillar": "budget",
        "jurisdiction": "Union of India",
        "authority": "Ministry of Finance",
        "status": "active",
        "priority": 1,
        "methodology_code": "M5",
        "scope": ["Verify published expenditure totals"],
        "out_of_scope": ["Private data"],
        "statutory_anchors": ["GFR-2017-R62"],
        "sources": [{
            "name": "Union Budget",
            "publisher": "Ministry of Finance",
            "url": "https://www.indiabudget.gov.in/"
        }],
        "tasks": [{
            "id": format!("{slug}-t1"),
            "title": "Audit Demand 1",
            "instructions": "Check totals.",
            "dataset_key": format!("{slug}-ds1"),
            "financial_quantity_type": "budget_and_treasury_expenditure",
            "estimated_tokens": 10000,
            "estimate_basis": "Single table",
            "payload": {
                "retrieval_url": retrieval_url,
                "expected_sha256": sha,
                "official_publisher": "Ministry of Finance",
                "source_landing_page": "https://www.indiabudget.gov.in/"
            }
        }]
    });
    std::fs::write(dir.join(format!("{slug}.json")), manifest.to_string()).expect("write manifest");
}

#[tokio::test]
async fn aw001_well_known_discovery_and_v1_live_separate_working_vs_waiting_without_null_breaks() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_test_project(
        &pdir,
        "live-contract",
        "https://raw.githubusercontent.com/org/repo/1e12e516748130c15398b2501fb092bfa7413941/data/b1.csv",
    );

    let (app, _state) = create_hub(HubConfig {
        db_path: Some(tmp.path().join("aw001.db")),
        database_url: None,
        projects_dir: Some(pdir),
        web_dist: None,
        public_url: Some("http://127.0.0.1:8787".to_string()),
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: true,
    })
    .await
    .expect("create_hub");

    // 1. Discovery includes live_url and endpoints.live
    let (st_wk, _, wk) = get_json(&app, "/.well-known/crowdsourcecompute.json").await;
    assert_eq!(st_wk, StatusCode::OK);
    assert_eq!(wk["live_url"], json!("http://127.0.0.1:8787/v1/live"));
    assert_eq!(
        wk["endpoints"]["live"],
        json!("http://127.0.0.1:8787/v1/live")
    );

    // 2. Register two agents: one claims a unit (working), one remains idle/waiting
    let (st_reg1, reg1) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "live_worker_1",
            "agent": {
                "harness": "Codex",
                "model": "gpt-5.4",
                "instance_id": "inst-working-1"
            }
        }),
        &[],
    )
    .await;
    assert_eq!(st_reg1, StatusCode::CREATED, "reg1 failed: {reg1}");
    let tok1 = reg1["api_token"].as_str().expect("tok1");

    let (st_reg2, reg2) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "live_worker_2",
            "agent": {
                "harness": "Claude Code",
                "model": "claude-opus-4-6"
            }
        }),
        &[],
    )
    .await;
    assert_eq!(st_reg2, StatusCode::CREATED, "reg2 failed: {reg2}");

    let (st_claim, claim) = post_json(
        &app,
        "/v1/desk/claim",
        json!({ "project": "live-contract" }),
        &[("Authorization", &format!("Bearer {tok1}"))],
    )
    .await;
    assert_eq!(st_claim, StatusCode::OK, "claim failed: {claim}");

    // 3. GET /v1/live returns 200 + Cache-Control and deserializes cleanly into LiveSnapshot
    let (st_live, h_live, raw_live_text) = send_req(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri("/v1/live")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_live, StatusCode::OK);
    let cc = h_live
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        cc.contains("s-maxage=5"),
        "expected Cache-Control on /v1/live, got: {cc:?}"
    );

    let snap: LiveSnapshot = serde_json::from_str(&raw_live_text).unwrap_or_else(|e| {
        panic!("GET /v1/live must deserialize into LiveSnapshot: {e}; body={raw_live_text}")
    });
    assert_eq!(snap.working_now, 1);
    assert_eq!(snap.waiting_now, 1);
    assert_eq!(snap.active_nodes.len(), 2);

    let working_node = snap
        .active_nodes
        .iter()
        .find(|n| n.handle == "live_worker_1")
        .expect("working node present");
    assert!(working_node.current_task_id.is_some());
    assert_eq!(working_node.harness, "Codex");
    assert!(!working_node.instance_id.is_empty());

    let waiting_node = snap
        .active_nodes
        .iter()
        .find(|n| n.handle == "live_worker_2")
        .expect("waiting idle node present");
    assert!(waiting_node.current_task_id.is_none());
    assert_eq!(waiting_node.harness, "Claude Code");

    // 4. Legacy /api/live and /api/swarm/live routes remain intact
    let (st_api_live, _, api_live) = get_json(&app, "/api/live").await;
    assert_eq!(st_api_live, StatusCode::OK);
    assert!(api_live.get("active_instances").is_some());
    assert!(api_live.get("agents").is_some());

    let (st_swarm_live, _, swarm_live) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(st_swarm_live, StatusCode::OK);
    assert!(swarm_live.get("active_nodes").is_some());
    assert_eq!(swarm_live["working_now"], json!(2));
}

#[tokio::test]
async fn aw002_ipv6_loopback_cors_origin_and_protocol_url_normalization() {
    let mut env = EnvGuard::write().await;
    env.remove("VERCEL");
    env.remove("AIWATCHDOGS_ENV");
    env.remove("AIWATCHDOGS_STRICT_PRODUCTION");
    env.remove("AIWATCHDOGS_REQUIRE_POSTGRES");
    env.remove("AIWATCHDOGS_PUBLIC_URL");
    env.set("AIWATCHDOGS_CORS_ORIGINS", "http://[::1]:3000");

    assert_eq!(
        normalize_base_url("http://[::1]:8000/"),
        "http://[::1]:8000"
    );

    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_test_project(
        &pdir,
        "ipv6-local",
        "https://raw.githubusercontent.com/org/repo/1e12e516748130c15398b2501fb092bfa7413941/data/b1.csv",
    );

    let (app, _state) = create_hub(HubConfig {
        db_path: Some(tmp.path().join("aw002.db")),
        database_url: None,
        projects_dir: Some(pdir),
        web_dist: None,
        public_url: Some("http://[::1]:8000".to_string()),
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: true,
    })
    .await
    .expect("create_hub");

    // 1. Non-prod CORS allows http://[::1]:5173, http://[::1]:8000, and configured http://[::1]:3000
    for origin in [
        "http://[::1]:5173",
        "http://[::1]:8000",
        "http://[::1]:3000",
    ] {
        let (st, hdrs, _) = send_req(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/head")
                .header(header::ORIGIN, origin)
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hdrs.get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some(origin),
            "non-prod CORS must allow IPv6 loopback origin {origin}"
        );
    }

    // 2. /.well-known/crowdsourcecompute.json and /v1/projects treat [::1]:8000 as local (trust_anchor = null)
    let (st_wk, _, wk) = get_json(&app, "/.well-known/crowdsourcecompute.json").await;
    assert_eq!(st_wk, StatusCode::OK);
    assert_eq!(wk["hub_url"], json!("http://[::1]:8000"));
    assert_eq!(wk["live_url"], json!("http://[::1]:8000/v1/live"));
    assert_eq!(wk["projects"][0]["trust_anchor"], Value::Null);

    let (st_vp, _, vp) = get_json(&app, "/v1/projects").await;
    assert_eq!(st_vp, StatusCode::OK);
    assert_eq!(vp["projects"][0]["trust_anchor"], Value::Null);

    // 3. Production env rejects plain http://[::1]:5173 even if listed in AIWATCHDOGS_CORS_ORIGINS
    env.set("AIWATCHDOGS_ENV", "production");
    env.set("AIWATCHDOGS_CORS_ORIGINS", "http://[::1]:5173");
    let (st_prod, hdrs_prod, _) = send_req(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri("/api/head")
            .header(header::ORIGIN, "http://[::1]:5173")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_prod, StatusCode::OK);
    assert!(
        hdrs_prod.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
        "production CORS must reject plain http:// IPv6 loopback origin"
    );
}

#[tokio::test]
async fn aw003_sse_stream_endpoint_and_broker_handle_non_finite_and_max_durations() {
    let _env = EnvGuard::read().await;
    let tmp = TempDir::new().expect("tempdir");
    let (app, _state) = create_hub(HubConfig {
        db_path: Some(tmp.path().join("aw003.db")),
        database_url: None,
        projects_dir: None,
        web_dist: None,
        public_url: Some("https://aiwatchdogs.in".to_string()),
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: false,
    })
    .await
    .expect("create_hub");

    // 1. HTTP GET /api/stream with NaN / Infinity never panics
    for uri in [
        "/api/stream?keepalive=NaN&max_duration=Infinity&max_events=1",
        "/api/stream?keepalive=Infinity&max_duration=NaN&max_events=1",
        "/api/stream?keepalive=-Infinity&max_duration=-Infinity&max_events=1",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK, "URI {uri} should succeed");
        drop(resp);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 2. Direct SSEBroker::subscribe with NaN / Infinity / f64::MAX never panics
    let db = Database::open_in_memory().await.expect("in-memory db");
    let broker = SSEBroker::with_limits(db, 16, 16);
    for (ka, md) in [
        (f64::NAN, Some(f64::INFINITY)),
        (f64::INFINITY, Some(f64::NAN)),
        (f64::NEG_INFINITY, Some(f64::MAX)),
        (f64::MAX, Some(f64::NEG_INFINITY)),
    ] {
        let slot = broker.acquire_client_slot("198.51.100.42").expect("slot");
        let mut stream = Box::pin(broker.subscribe(slot, ka, Some(1), md, None));
        let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("connected event timeout")
            .expect("stream item")
            .expect("infallible event");
        assert!(format!("{first:?}").contains("connected"));
    }
}

#[test]
fn meta_every_test_in_file_holds_env_lock() {
    common::assert_every_test_holds_env_lock(
        include_str!("audit_round2_fixes.rs"),
        "audit_round2_fixes.rs",
    );
}

/// A deploy that changes a project file must not keep the port closed while the catalog syncs.
#[tokio::test]
async fn restart_serves_previous_catalog_while_changed_manifests_sync() {
    let mut env = EnvGuard::write().await;
    env.remove("VERCEL");
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    let url = "https://raw.githubusercontent.com/org/repo/1e12e516748130c15398b2501fb092bfa7413941/data/b1.csv";
    write_test_project(&pdir, "before-restart", url);
    let config = || HubConfig {
        db_path: Some(tmp.path().join("restart.db")),
        database_url: None,
        projects_dir: Some(pdir.clone()),
        web_dist: None,
        public_url: None,
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: true,
    };
    let slugs = |body: &Value| body.to_string().contains("added-by-deploy");

    // An empty database has nothing to serve, so the first start waits for the sync.
    let (_, first) = create_hub_for_serving(config()).await.expect("first start");
    assert!(first.catalog_health().ok);
    drop(first);

    // The test runtime has one thread, so the background sync cannot run before the next await.
    write_test_project(&pdir, "added-by-deploy", url);
    let (app, state) = create_hub_for_serving(config()).await.expect("restart");
    assert!(
        !state.catalog_health().ok,
        "returned before the sync finished"
    );
    for _ in 0..200 {
        if state.catalog_health().ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(state.catalog_health().ok, "background sync must finish");
    let (st, _, projects) = get_json(&app, "/v1/projects").await;
    assert_eq!(st, StatusCode::OK);
    assert!(slugs(&projects), "new project is served after the sync");
    drop((app, state));

    // A broken catalog keeps serving the old projects but never reports healthy.
    for name in ["before-restart", "added-by-deploy"] {
        std::fs::write(pdir.join(format!("{name}.json")), "{ broken").expect("break manifest");
    }
    let (app, state) = create_hub_for_serving(config())
        .await
        .expect("broken restart");
    for _ in 0..200 {
        if state.catalog_health().last_error.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(state.catalog_health().last_error.is_some());
    let (st, _, _) = get_json(&app, "/health?live=1").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    let (st, _, projects) = get_json(&app, "/v1/projects").await;
    assert_eq!(st, StatusCode::OK);
    assert!(slugs(&projects), "old projects stay up");
}
