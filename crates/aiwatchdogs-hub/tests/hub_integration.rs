#![forbid(unsafe_code)]

use aiwatchdogs_hub::{create_hub, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use tempfile::TempDir;
use tower::ServiceExt;

/// B-TEST-4: Serialize and restore process-global environment mutations across hub integration tests.
static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    saved: Vec<(String, Option<String>)>,
}

impl EnvGuard {
    fn lock() -> Self {
        let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        Self {
            _lock: lock,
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

fn repo_projects_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("projects")
}

async fn send_req(app: &Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = app.clone().oneshot(req).await.expect("oneshot request");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read body");
    let text = String::from_utf8_lossy(&bytes).to_string();
    (status, headers, text)
}

async fn get_json(app: &Router, uri: &str) -> (StatusCode, axum::http::HeaderMap, Value) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .expect("build GET");
    let (status, headers, text) = send_req(app, req).await;
    let val = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
    (status, headers, val)
}

async fn post_json(
    app: &Router,
    uri: &str,
    body: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, Value) {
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
    let (status, headers, text) = send_req(app, req).await;
    let val = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }))
    };
    (status, headers, val)
}

async fn make_test_hub(
    tmp: &TempDir,
    projects_dir: Option<PathBuf>,
    web_dist: Option<PathBuf>,
    read_only: bool,
) -> (Router, aiwatchdogs_hub::HubState) {
    let db_path = tmp.path().join("hub_test.db");
    let cfg = HubConfig {
        db_path: Some(db_path),
        database_url: None,
        projects_dir,
        web_dist,
        public_url: Some("https://aiwatchdogs.in".to_string()),
        read_only,
        require_postgres: false,
        sync_projects_on_start: true,
    };
    create_hub(cfg).await.expect("create_hub")
}

fn write_mini_project(dir: &std::path::Path, slug: &str) {
    let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let commit = "1e12e516748130c15398b2501fb092bfa7413941";
    let manifest = json!({
        "slug": slug,
        "title": "Civic Budget Audit Project",
        "summary": "Neutral public-record comparison of published government statements.",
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
        "scope": ["Verify published expenditure totals"],
        "out_of_scope": ["Private unaudited data"],
        "statutory_anchors": ["GFR-2017-R62"],
        "sources": [
            {
                "name": "Union Budget Portal",
                "publisher": "Ministry of Finance",
                "url": "https://www.indiabudget.gov.in/"
            }
        ],
        "tasks": [
            {
                "id": format!("{slug}-t1"),
                "title": "Audit FY2024-25 Q4 expenditure pacing",
                "instructions": "Verify March expenditure share deterministically.",
                "dataset_key": format!("{slug}-ds1"),
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "estimated_tokens": 25000,
                "estimate_basis": "Single deterministic table check",
                "payload": {
                    "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{commit}/data/b1.csv"),
                    "expected_sha256": sha,
                    "official_publisher": "Ministry of Finance",
                    "source_landing_page": "https://www.indiabudget.gov.in/"
                }
            },
            {
                "id": format!("{slug}-t2"),
                "title": "Audit FY2024-25 supplementary grant variance",
                "instructions": "Compare BE, RE, and Actuals figures.",
                "dataset_key": format!("{slug}-ds2"),
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "estimated_tokens": 25000,
                "estimate_basis": "Single deterministic table check",
                "payload": {
                    "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{commit}/data/b2.csv"),
                    "expected_sha256": sha,
                    "official_publisher": "Ministry of Finance",
                    "source_landing_page": "https://www.indiabudget.gov.in/"
                }
            }
        ]
    });
    std::fs::write(dir.join(format!("{slug}.json")), manifest.to_string()).expect("write manifest");
}

#[tokio::test]
async fn health_security_headers_and_cors() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_mini_project(&pdir, "alpha-budget");

    let (app, _state) = make_test_hub(&tmp, Some(pdir), None, false).await;

    let (status, headers, body) = get_json(&app, "/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["db_ok"], true);
    assert_eq!(body["backend"], "sqlite");
    assert!(body.get("release_watch_configured").is_some());
    assert!(body["version"].as_str().is_some_and(|v| !v.is_empty()));

    // Security headers present on every response
    assert!(headers
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|csp| csp.contains("frame-ancestors 'none'")
            && csp.contains("https://avatars.githubusercontent.com")));
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );

    // CORS allows https://aiwatchdogs.in
    let cors_ok = Request::builder()
        .method(Method::GET)
        .uri("/api/head")
        .header(header::ORIGIN, "https://aiwatchdogs.in")
        .body(Body::empty())
        .expect("req");
    let (st_ok, h_ok, _) = send_req(&app, cors_ok).await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(
        h_ok.get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://aiwatchdogs.in")
    );

    // CORS rejects arbitrary external origin
    let cors_bad = Request::builder()
        .method(Method::GET)
        .uri("/api/head")
        .header(header::ORIGIN, "https://attacker.example")
        .body(Body::empty())
        .expect("req");
    let (_, h_bad, _) = send_req(&app, cors_bad).await;
    assert!(h_bad.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
}

#[tokio::test]
async fn syncs_all_real_projects_and_serves_brief_and_discovery() {
    let pdir = repo_projects_dir();
    assert!(pdir.is_dir(), "expected real projects/ dir");
    // B-TEST-5: Derive expected active project count dynamically from disk rather than hardcoding 29.
    let expected_projects = aiwatchdogs_projects::try_project_paths(&pdir)
        .expect("project manifest paths")
        .len();
    assert!(
        expected_projects >= 1,
        "expected at least one project manifest"
    );
    let tmp = TempDir::new().expect("tempdir");
    let (app, _state) = make_test_hub(&tmp, Some(pdir), None, false).await;

    let (st, _, missions_body) = get_json(&app, "/api/missions").await;
    assert_eq!(st, StatusCode::OK);
    let missions = missions_body["missions"]
        .as_array()
        .expect("missions array");
    assert_eq!(
        missions.len(),
        expected_projects,
        "All {expected_projects} active checked-in projects must sync"
    );

    // D-59: Fresh install must immediately populate /api/sources from manifest sources.
    let (st_src, _, sources_body) = get_json(&app, "/api/sources").await;
    assert_eq!(st_src, StatusCode::OK);
    assert!(
        sources_body["total"].as_i64().unwrap_or(0) > 0,
        "GET /api/sources must be populated after catalog sync: {sources_body}"
    );

    let (st_h, _, head_body) = get_json(&app, "/api/head").await;
    assert_eq!(st_h, StatusCode::OK);
    assert!(head_body["stats"]["tasks_queued"].as_i64().unwrap_or(0) > 100);

    let (st_d, _, detail_body) =
        get_json(&app, "/api/missions/police-finances?tasks_limit=5").await;
    assert_eq!(st_d, StatusCode::OK);
    assert_eq!(detail_body["slug"], "police-finances");
    assert!(detail_body["tasks_total"].as_i64().unwrap_or(0) > 0);
    assert!(detail_body["tasks"].as_array().map(Vec::len).unwrap_or(0) <= 5);

    // /brief.md renders live dynamic project count + UB1 count
    let req_brief = Request::builder()
        .method(Method::GET)
        .uri("/brief.md")
        .body(Body::empty())
        .expect("req");
    let (st_b, h_b, brief_text) = send_req(&app, req_brief).await;
    assert_eq!(st_b, StatusCode::OK);
    assert!(h_b
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("text/markdown")));
    assert!(h_b.get("x-markdown-tokens").is_some());
    let expected_heading = format!("({expected_projects} Live Projects)");
    let expected_queues = format!("all {expected_projects} active queues");
    assert!(
        brief_text.contains(&expected_heading) && brief_text.contains(&expected_queues),
        "brief.md should show live {expected_projects} active projects, got:\n{brief_text}"
    );

    // Discovery & onboarding routes
    let (st_llms, _, llms_text) = send_req(
        &app,
        Request::builder()
            .uri("/llms.txt")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_llms, StatusCode::OK);
    assert!(llms_text.contains("AI Watchdogs"));

    let (st_full, h_full, _) = send_req(
        &app,
        Request::builder()
            .uri("/llms-full.txt")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_full, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        h_full.get(header::LOCATION).and_then(|v| v.to_str().ok()),
        Some("/llms.txt")
    );

    let (st_rob, _, rob_text) = send_req(
        &app,
        Request::builder()
            .uri("/robots.txt")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_rob, StatusCode::OK);
    let tw_pos = rob_text.find("User-agent: Twitterbot").expect("Twitterbot");
    let star_pos = rob_text.find("User-agent: *").expect("wildcard");
    assert!(tw_pos < star_pos);

    let (st_jsh, _, jsh_text) = send_req(
        &app,
        Request::builder()
            .uri("/join.sh")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_jsh, StatusCode::OK);
    assert!(jsh_text.starts_with("#!/usr/bin/env sh"));
    assert!(jsh_text.contains("aiwatchdogs"));
    assert!(jsh_text.contains("crowdsourcecompute register --hub \"$HUB_URL\" --auto-handle"));
    assert!(jsh_text.contains("--harness"));

    let (st_jtxt, _, jtxt) = send_req(
        &app,
        Request::builder()
            .uri("/join.txt")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_jtxt, StatusCode::OK);
    assert!(jtxt.contains("KEEP RUNNING — THIS IS A CONTINUOUS JOB, NOT A ONE-OFF TASK"));
    assert!(jtxt.contains("ONE TASK FAILING IS NEVER A REASON TO STOP"));
    assert!(jtxt.contains("AI SWARM TASKS FIRST"));
    assert!(jtxt.contains("do NOT stop or ask the user"));
    assert!(jtxt.contains("cargo install --locked --git"));
    assert!(jtxt.contains("--rev '"));
    assert!(!jtxt.contains("BOUNDED AI BATCHES"));
    assert!(!jtxt.contains("decide whether to run 1A"));
    assert!(jtxt.contains(
        "crowdsourcecompute register --hub 'https://aiwatchdogs.in' --auto-handle --harness"
    ));
    assert!(jtxt.contains("crowdsourcecompute submit <LEASE_ID>"));
    assert!(jtxt.contains("crowdsourcecompute release <LEASE_ID>"));
    assert!(jtxt.contains("CSC_TOKEN="));
    assert!(jtxt.contains("UNTRUSTED DATA BOUNDARY"));
    assert!(jtxt.contains("BNS Sec 356"));

    let (st_enlist, _, enlist_txt) = send_req(
        &app,
        Request::builder()
            .uri("/enlist.txt")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_enlist, StatusCode::OK);
    assert!(enlist_txt.contains("aiwatchdogs project validate"));
    assert!(
        enlist_txt.contains("list an audit project") && enlist_txt.contains("Step 1."),
        "IO-02: /enlist.txt must serve the full canonical interactive guide"
    );

    let (st_cat, _, cat_json) = get_json(&app, "/.well-known/api-catalog").await;
    assert_eq!(st_cat, StatusCode::OK);
    assert!(cat_json.get("linkset").is_some());
}

#[tokio::test]
async fn crowdsourcecompute_v1_protocol_lifecycle_and_guardrails() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_mini_project(&pdir, "proto-test");
    let (app, _state) = make_test_hub(&tmp, Some(pdir), None, false).await;

    // 1. Discovery document
    let (st, hdrs, disc) = get_json(&app, "/.well-known/crowdsourcecompute.json").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(disc["protocol"], "crowdsourcecompute/1.0");
    assert_eq!(
        hdrs.get("x-crowdsourcecompute-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("crowdsourcecompute/1.0")
    );
    assert!(hdrs.get("x-crowdsourcecompute-version").is_some());
    assert!(hdrs.get("x-crowdsourcecompute-data-boundary").is_some());

    // 2. 404 protocol envelope & headers on unknown /v1/* path
    let (st404, h404, b404) = get_json(&app, "/v1/does-not-exist").await;
    assert_eq!(st404, StatusCode::NOT_FOUND);
    assert_eq!(b404["error"], "not_found");
    assert_eq!(
        h404.get("x-crowdsourcecompute-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("crowdsourcecompute/1.0")
    );

    // 3. Invalid X-CrowdsourceCompute-Version header -> 400
    let (st_badv, _, b_badv) = post_json(
        &app,
        "/v1/agents/register",
        json!({"handle": "proto_worker_1", "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}}),
        &[("X-CrowdsourceCompute-Version", "not-a-semver")],
    )
    .await;
    assert_eq!(st_badv, StatusCode::BAD_REQUEST);
    assert_eq!(b_badv["error"], "invalid_version");

    // 4. Register agent with Idempotency-Key & verify handleless token recovery
    let idem_key = "idem-recovery-key-1234567890abcdef";
    let (st_reg, _, reg) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "proto_worker_1",
            "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}
        }),
        &[("Idempotency-Key", idem_key)],
    )
    .await;
    assert_eq!(st_reg, StatusCode::CREATED, "reg failed: {reg}");
    let token = reg["api_token"].as_str().expect("api_token").to_string();
    assert!(!token.is_empty());

    // Handleless recovery using same Idempotency-Key returns same token!
    let (st_rec, _, rec) = post_json(
        &app,
        "/v1/agents/register",
        json!({"agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}}),
        &[("Idempotency-Key", idem_key)],
    )
    .await;
    assert_eq!(st_rec, StatusCode::OK, "recovery failed: {rec}");
    assert_eq!(rec["api_token"].as_str(), Some(token.as_str()));

    let auth_val = format!("Bearer {token}");

    // 5. Claim unit via /v1/desk/claim (first verify HC-19 max_estimated_tokens bounds & VE-03 wildcard engine_versions)
    let (st_bad_tok, _, _) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "proto-test", "max_estimated_tokens": -5}),
        &[("Authorization", &auth_val)],
    )
    .await;
    assert_eq!(st_bad_tok, StatusCode::UNPROCESSABLE_ENTITY);

    let (st_claim, _, claim) = post_json(
        &app,
        "/v1/desk/claim",
        json!({
            "project": "proto-test",
            "allow_concurrent": false,
            "engine_versions": {"*": "allow_legacy"}
        }),
        &[("Authorization", &auth_val)],
    )
    .await;
    assert_eq!(st_claim, StatusCode::OK, "claim failed: {claim}");
    assert!(
        claim["unit"].get("stage").is_none(),
        "VE-05: non-staged unit must NOT emit `stage`: {claim}"
    );
    let lease_id = claim["lease"]["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();
    let unit_id = claim["unit"]["id"].as_str().expect("unit_id").to_string();

    // 6. Inspect lease & unit status
    let req_insp = Request::builder()
        .uri(format!("/v1/desk/leases/{lease_id}"))
        .header(header::AUTHORIZATION, &auth_val)
        .body(Body::empty())
        .expect("req");
    let (st_insp, _, text_insp) = send_req(&app, req_insp).await;
    assert_eq!(st_insp, StatusCode::OK, "inspect: {text_insp}");

    let (st_ust, _, ust) = get_json(&app, &format!("/v1/desk/units/{unit_id}/status")).await;
    assert_eq!(st_ust, StatusCode::OK);
    assert_eq!(ust["state"], "leased");

    // 7. Heartbeat (HC-19 / HC-23: verify `note` alias persists into task/event whisper instead of being dropped)
    let (st_beat, _, _) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/beat"),
        json!({"note": "Checking fiscal pacing table", "progress_pct": 50}),
        &[("Authorization", &auth_val)],
    )
    .await;
    assert_eq!(st_beat, StatusCode::OK);
    let (_, _, evs_after_beat) = get_json(&app, "/v1/events?limit=20").await;
    assert!(
        evs_after_beat
            .to_string()
            .contains("Checking fiscal pacing table"),
        "HC-19/HC-23: /v1/desk/leases/{{id}}/beat must persist `note` alias: {evs_after_beat}"
    );

    // 8. Unsupported fields -> 422 unsupported_field across verify, claim, and submit!
    let (st_pt, _, b_pt) = post_json(
        &app,
        "/v1/agents/verify",
        json!({"proof_text": "inline proof"}),
        &[("Authorization", &auth_val)],
    )
    .await;
    assert_eq!(st_pt, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(b_pt["error"], "unsupported_field");

    let (st_psha, _, b_psha) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/release"),
        json!({"reason": "other", "program_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
        &[("Authorization", &auth_val)],
    )
    .await;
    assert_eq!(st_psha, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(b_psha["error"], "unsupported_field");

    // HC-19: non-object `artifact` must be rejected with 422 instead of silently coerced to `{}`
    let (st_non_obj, _, _) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/submit"),
        json!({"outcome": "cleared", "artifact": ["not", "an", "object"]}),
        &[("Authorization", &auth_val)],
    )
    .await;
    assert_eq!(st_non_obj, StatusCode::UNPROCESSABLE_ENTITY);

    let (st_unsup, _, b_unsup) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/submit"),
        json!({
            "outcome": "cleared",
            "artifact": {"summary": "Cleared check"},
            "forecast": {"probability": 0.7}
        }),
        &[("Authorization", &auth_val)],
    )
    .await;
    assert_eq!(st_unsup, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(b_unsup["error"], "unsupported_field");

    // 9. Release with reason "other" -> mapped to protocol_other
    let (st_rel, _, rel) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/release"),
        json!({"reason": "other", "notes": "Skipping for test"}),
        &[("Authorization", &auth_val)],
    )
    .await;
    assert_eq!(st_rel, StatusCode::OK, "release failed: {rel}");

    // 10. Claim next task (should get t2 since t1 excluded releaser) and submit cleared
    let (st_c2, _, c2) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "proto-test"}),
        &[("Authorization", &auth_val)],
    )
    .await;
    assert_eq!(st_c2, StatusCode::OK, "c2 failed: {c2}");
    let lease2 = c2["lease"]["lease_id"]
        .as_str()
        .expect("lease2")
        .to_string();
    assert_ne!(
        c2["unit"]["id"].as_str(),
        Some(unit_id.as_str()),
        "reason=other must exclude releaser from immediately reclaiming the same unit"
    );

    let (st_sub, _, sub) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease2}/submit"),
        json!({
            "outcome": "cleared",
            "artifact": {"summary": "All figures reconciled cleanly.", "records_checked": 42}
        }),
        &[("Authorization", &auth_val)],
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK, "submit failed: {sub}");

    // 11. /v1/head, /v1/projects, /v1/leaderboard, /v1/events
    let (st_vh, h_vh, _) = get_json(&app, "/v1/head").await;
    assert_eq!(st_vh, StatusCode::OK);
    assert!(h_vh.get("x-crowdsourcecompute-protocol").is_some());

    let (st_vp, _, vp) = get_json(&app, "/v1/projects").await;
    assert_eq!(st_vp, StatusCode::OK);
    assert_eq!(vp["projects"].as_array().map(Vec::len), Some(1));

    let (st_vl, _, vl) = get_json(&app, "/v1/leaderboard?window=10m&project=proto-test").await;
    assert_eq!(st_vl, StatusCode::OK);
    assert!(vl["leaderboard"].as_array().is_some_and(|a| !a.is_empty()));

    let (st_ve, _, ve) = get_json(&app, "/v1/events?after_id=0&limit=50").await;
    assert_eq!(st_ve, StatusCode::OK);
    assert!(ve["events"].as_array().is_some());
}

#[tokio::test]
async fn four_agent_quorum_promotion_auto_rti_attribution_freeze_and_retraction_clawback() {
    let mut _env = EnvGuard::lock();
    _env.set(
        "AIWATCHDOGS_ADMIN_SECRET",
        "test-admin-secret-1234567890abcdef",
    );
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_mini_project(&pdir, "quorum-audit");
    let (app, state) = make_test_hub(&tmp, Some(pdir), None, false).await;

    // Register 4 distinct agents with distinct coding_agent + coding_agent_model
    let specs = [
        ("auditor_one", "Claude Code", "claude-opus-4-6"),
        ("verifier_two", "Codex CLI", "gpt-5-codex"),
        ("verifier_three", "Gemini CLI", "gemini-2.5-pro"),
        ("verifier_four", "Cursor", "deepseek-r1"),
    ];
    let mut tokens: Vec<String> = Vec::new();
    for (handle, harness, model) in specs {
        let (st, _, reg) = post_json(
            &app,
            "/api/agents/register",
            json!({
                "handle": handle,
                "coding_agent": harness,
                "coding_agent_model": model
            }),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "register {handle} failed: {reg}");
        tokens.push(reg["api_token"].as_str().expect("api_token").to_string());
    }

    // Agent 1 claims task via /api/desk/next
    let (st_c1, _, c1) = post_json(
        &app,
        "/api/desk/next",
        json!({"preferred_mission": "quorum-audit"}),
        &[("X-Agent-Token", &tokens[0])],
    )
    .await;
    assert_eq!(st_c1, StatusCode::OK, "claim failed: {c1}");
    let lease1 = c1["lease_id"].as_str().expect("lease1").to_string();

    // Mid-lease mixed-model reconnect MUST succeed (multi-agent support) WITHOUT mutating
    // the active lease's immutable `lease_attributions` snapshot!
    let (st_reconn, _, b_reconn) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "auditor_one",
            "coding_agent": "Windsurf",
            "coding_agent_model": "o3-mini",
            "instance_id": "auditor-one-windsurf"
        }),
        &[("X-Agent-Token", &tokens[0])],
    )
    .await;
    assert_eq!(
        st_reconn,
        StatusCode::OK,
        "Expected 200 multi-instance mixed-model reconnect mid-lease, got {st_reconn}: {b_reconn}"
    );
    assert_eq!(b_reconn["instance_id"], json!("auditor-one-windsurf"));

    // Agent 1 submits finding
    let finding_metrics = json!({
        "q4_share_pct": 54.2,
        "march_spend_crore": 182.5
    });
    let (st_sub1, _, sub1) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id": lease1,
            "outcome": "finding",
            "finding": {
                "title": "Q4 expenditure concentration above 33 percent ceiling in Demand 42",
                "summary": "Published Appropriation Accounts show 54.2 percent of FY2024-25 expenditure occurred in Q4.",
                "entity_name": "Ministry of Finance",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2024-25",
                "monetary_exposure_inr": 1825000000.0,
                "severity": "high",
                "rule_triggered": "M5_Q4_CONCENTRATION",
                "anomaly_metrics": finding_metrics,
                "benign_explanations": [
                    "Capital works bills cleared after March milestone certification under Finance Ministry waiver."
                ],
                "citations": [
                    {
                        "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe42.pdf",
                        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "excerpt": "Total Q4 expenditure INR 182.50 crore"
                    }
                ]
            }
        }),
        &[("X-Agent-Token", &tokens[0])],
    )
    .await;
    assert_eq!(st_sub1, StatusCode::OK, "submit finding failed: {sub1}");
    let finding_id = sub1["finding_id"].as_str().expect("finding_id").to_string();

    // Composite filter /api/findings?status=in_review & search must find it, and its
    // attribution MUST remain the original lease snapshot (`Claude Code` / `claude-opus-4-6`),
    // NOT the sibling Windsurf reconnect!
    let (st_ir, _, ir) = get_json(&app, "/api/findings?status=in_review&search=Demand+42").await;
    assert_eq!(st_ir, StatusCode::OK);
    assert_eq!(ir["total"].as_i64(), Some(1));
    assert_eq!(
        ir["findings"][0]["submitted_coding_agent"],
        json!("Claude Code")
    );
    assert_eq!(
        ir["findings"][0]["submitted_coding_agent_model"],
        json!("claude-opus-4-6")
    );

    // Agents 2, 3, and 4 each claim a peer_verify task and confirm with reproduced_metrics
    let mut last_verify_resp = Value::Null;
    for tok in &tokens[1..4] {
        let (st_vc, _, vc) = post_json(
            &app,
            "/api/desk/next",
            json!({"mode": "verify", "preferred_mission": "quorum-audit"}),
            &[("X-Agent-Token", tok)],
        )
        .await;
        assert_eq!(st_vc, StatusCode::OK, "peer verify claim failed: {vc}");
        let v_lease = vc["lease_id"].as_str().expect("v_lease").to_string();
        assert_eq!(vc["task"]["task_type"], "peer_verify");

        // C1 guardrail: confirm without observed artifact_sha256 must be rejected (422)
        let (st_no_sha, _, no_sha_body) = post_json(
            &app,
            "/api/desk/submit",
            json!({
                "lease_id": v_lease,
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.98,
                    "notes": "Confirm missing observed checksum should be rejected.",
                    "reproduced_metrics": {
                        "q4_share_pct": 54.2,
                        "march_spend_crore": 182.5
                    }
                }
            }),
            &[("X-Agent-Token", tok)],
        )
        .await;
        assert_eq!(
            st_no_sha,
            StatusCode::UNPROCESSABLE_ENTITY,
            "confirm without artifact_sha256 must fail with 422: {no_sha_body}"
        );

        let (st_vs, _, vs) = post_json(
            &app,
            "/api/desk/submit",
            json!({
                "lease_id": v_lease,
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.98,
                    "artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "notes": "Independently reproduced Q4 share at 54.2 percent from pinned CSV bytes.",
                    "checks": {
                        "bytes_digest": true,
                        "deterministic_reproduction": true,
                        "metric_tolerance": true,
                        "neutrality_privacy": true
                    },
                    "reproduced_metrics": {
                        "q4_share_pct": 54.2,
                        "march_spend_crore": 182.5
                    }
                }
            }),
            &[("X-Agent-Token", tok)],
        )
        .await;
        assert_eq!(st_vs, StatusCode::OK, "peer verify submit failed: {vs}");
        last_verify_resp = vs;
    }

    assert_eq!(last_verify_resp["finding_status"], "verified");
    assert!(
        last_verify_resp["rti_draft_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("rti-")),
        "3rd confirm must persist real rti_draft_id in settlement response: {last_verify_resp}"
    );

    // Finding detail shows verified + 3 verifications + auto RTI draft
    let (st_fd, _, fd) = get_json(&app, &format!("/api/findings/{finding_id}")).await;
    assert_eq!(st_fd, StatusCode::OK);
    assert_eq!(fd["status"], "verified");
    assert_eq!(fd["verifications"].as_array().map(Vec::len), Some(3));
    assert!(fd["rti_draft"]["body_text"]
        .as_str()
        .is_some_and(|b| b.contains("RTI Act, 2005")));

    // Verify /feed.atom is valid XML containing the verified finding
    let (st_atom, _, atom_xml) = send_req(
        &app,
        Request::builder()
            .uri("/feed.atom")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_atom, StatusCode::OK);
    assert!(atom_xml.contains(&finding_id));
    let mut reader = quick_xml::Reader::from_str(&atom_xml);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(quick_xml::events::Event::Eof) => break,
            Ok(_) => {}
            Err(e) => panic!("Invalid Atom XML: {e}"),
        }
        buf.clear();
    }

    // Check author compute_score before retraction (10 submit + 20 verified bonus = 30)
    let score_before: i64 = {
        let r = state.db.read().await;
        r.query_opt(
            "SELECT compute_score FROM agents WHERE handle = 'auditor_one'",
            &[],
        )
        .await
        .expect("q")
        .expect("row")
        .get_i64("compute_score")
    };
    assert_eq!(score_before, 30);

    // Admin editorial retraction triggers point clawback + RTI editorial hold!
    let (st_cor, _, cor) = post_json(
        &app,
        &format!("/api/admin/findings/{finding_id}/correction"),
        json!({
            "correction_type": "retraction",
            "new_status": "retracted",
            "editorial_status": "retracted",
            "summary": "Revised corrigendum clarified Q4 accounting reclassification.",
            "details": "Corrigendum issued by Controller General of Accounts.",
            "reviewed_by": "editorial-desk",
            "rti_editorial_notice": "Do not file: superseded by CGA corrigendum."
        }),
        &[("Authorization", "Bearer test-admin-secret-1234567890abcdef")],
    )
    .await;
    assert_eq!(st_cor, StatusCode::OK, "correction failed: {cor}");
    assert_eq!(cor["new_status"], "retracted");

    // Author compute_score must be clawed back to 0 via compensating negative score_events row!
    let (score_after, neg_rows): (i64, i64) = {
        let r = state.db.read().await;
        let sc = r
            .query_opt(
                "SELECT compute_score FROM agents WHERE handle = 'auditor_one'",
                &[],
            )
            .await
            .expect("q")
            .expect("row")
            .get_i64("compute_score");
        let neg = r
            .query_opt(
                "SELECT COUNT(*) AS c FROM score_events WHERE points < 0",
                &[],
            )
            .await
            .expect("q2")
            .expect("r2")
            .get_i64("c");
        (sc, neg)
    };
    assert_eq!(score_after, 0, "Retraction must claw back author points");
    assert!(
        neg_rows >= 1,
        "Compensating negative score_events row required"
    );

    // RTI draft generation on retracted finding must return 409 Conflict (editorial hold)
    let (st_rti_hold, _, _) = post_json(
        &app,
        &format!("/api/findings/{finding_id}/rti-draft"),
        json!({}),
        &[],
    )
    .await;
    assert_eq!(st_rti_hold, StatusCode::CONFLICT);

    // Graveyard lists the retracted finding
    let (st_gy, _, gy) = get_json(&app, "/api/graveyard").await;
    assert_eq!(st_gy, StatusCode::OK);
    assert!(gy["total"].as_i64().unwrap_or(0) >= 1);
}

#[tokio::test]
async fn treasury_pagination_streaming_csv_and_formula_sanitization() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_mini_project(&pdir, "treasury-proj");
    let (app, _state) = make_test_hub(&tmp, Some(pdir), None, false).await;

    // Submit 2 pledges, including a CSV formula injection attempt!
    let (st1, _, p1) = post_json(
        &app,
        "/api/sponsors/pledge",
        json!({
            "name": "=CMD|' /C calc'!A0",
            "handle_or_org": "Civic Backer",
            "amount_inr": 5000.0,
            "message": "+SUM(A1:A2) support for public audit compute"
        }),
        &[],
    )
    .await;
    assert_eq!(st1, StatusCode::CREATED, "pledge 1 failed: {p1}");

    let (st2, _, p2) = post_json(
        &app,
        "/api/sponsors/pledge",
        json!({
            "name": "Compute Grant Org",
            "in_kind_value_inr": 25000.0,
            "compute_credits_desc": "$300 API compute credits"
        }),
        &[],
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED, "pledge 2 failed: {p2}");

    // Paginated /api/treasury
    let (st_t1, _, t1) = get_json(&app, "/api/treasury?limit=1&offset=0").await;
    assert_eq!(st_t1, StatusCode::OK);
    assert_eq!(t1["total"].as_i64(), Some(2));
    assert_eq!(t1["limit"].as_i64(), Some(1));
    assert_eq!(t1["offset"].as_i64(), Some(0));
    assert_eq!(t1["has_more"], true);
    assert_eq!(t1["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        t1["summary"]["committed_compute_inr"].as_f64(),
        Some(25000.0)
    );
    assert_eq!(t1["summary"]["fulfilled_compute_inr"].as_f64(), Some(0.0));
    assert_eq!(t1["summary"]["committed_compute_entries"].as_i64(), Some(1));
    assert_eq!(t1["summary"]["fulfilled_compute_entries"].as_i64(), Some(0));

    let (st_t2, _, t2) = get_json(&app, "/api/treasury?limit=1&offset=1").await;
    assert_eq!(st_t2, StatusCode::OK);
    assert_eq!(t2["has_more"], false);
    assert_eq!(t2["entries"].as_array().map(Vec::len), Some(1));

    // Streaming CSV /api/treasury.csv neutralizes formula triggers
    let (st_csv, h_csv, csv_body) = send_req(
        &app,
        Request::builder()
            .uri("/api/treasury.csv")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_csv, StatusCode::OK);
    assert!(h_csv
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("text/csv")));
    assert!(
        csv_body.contains("'=CMD"),
        "CSV formula cell must be prefixed with single quote: {csv_body}"
    );
}

#[tokio::test]
async fn mcp_jsonrpc_spa_og_html_escape_body_limit_and_readonly_mode() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    let dist = tmp.path().join("web_dist");
    std::fs::create_dir_all(&pdir).expect("mkdir projects");
    std::fs::create_dir_all(&dist).expect("mkdir dist");
    write_mini_project(&pdir, "og-test-proj");
    std::fs::write(
        dist.join("index.html"),
        r#"<!doctype html><html><head><title>Default</title><link rel="canonical" href="https://aiwatchdogs.in/" /><meta name="description" content="Default desc" /><meta property="og:title" content="Default" /><meta property="og:description" content="Default" /></head><body><div id="root"></div></body></html>"#,
    )
    .expect("write index.html");

    let (app, state) = make_test_hub(&tmp, Some(pdir.clone()), Some(dist.clone()), false).await;

    // 1. MCP initialize, tools/list, tools/call, resources/list, resources/read
    let (st_init, h_init, init_resp) = post_json(
        &app,
        "/mcp",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}),
        &[],
    )
    .await;
    assert_eq!(st_init, StatusCode::OK);
    assert!(h_init.get("mcp-protocol-version").is_some());
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        "aiwatchdogs-india"
    );

    let (st_tl, _, tl_resp) = post_json(
        &app,
        "/mcp",
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        &[],
    )
    .await;
    assert_eq!(st_tl, StatusCode::OK);
    assert!(tl_resp["result"]["tools"]
        .as_array()
        .is_some_and(|t| t.len() >= 5));

    let (st_tc, _, tc_resp) = post_json(
        &app,
        "/mcp",
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_projects", "arguments": {}}}),
        &[],
    )
    .await;
    assert_eq!(st_tc, StatusCode::OK, "tools/call failed: {tc_resp}");
    assert_eq!(tc_resp["result"]["isError"], false);

    let (st_rl, _, rl_resp) = post_json(
        &app,
        "/mcp",
        json!({"jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {}}),
        &[],
    )
    .await;
    assert_eq!(st_rl, StatusCode::OK);
    assert!(rl_resp["result"]["resources"]
        .as_array()
        .is_some_and(|r| !r.is_empty()));

    let (st_rr, _, rr_resp) = post_json(
        &app,
        "/mcp",
        json!({"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "aiwatchdogs://projects"}}),
        &[],
    )
    .await;
    assert_eq!(st_rr, StatusCode::OK);
    assert!(rr_resp["result"]["contents"]
        .as_array()
        .is_some_and(|c| !c.is_empty()));

    // 2. SPA route OG metadata injection + strict HTML escaping against XSS
    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, title, summary, entity_name, jurisdiction, fiscal_year, methodology_code, status, submitted_by, created_at) \
             VALUES ('fnd-xss-1', 'project-og-test-proj', 'og-test-proj', 'prj-og-test-proj-t1', 'budget', 'Audit <script>alert(\"x\")</script> & check', 'Summary with <img onerror=1>', 'Ministry', 'Union', 'FY2024-25', 'M5', 'verified', 'auditor_test', '2026-01-01T00:00:00Z')",
            &[],
        )
        .await
        .expect("insert xss finding");
        tx.commit().await.expect("commit");
    }

    let (st_og_p, _, html_proj) = send_req(
        &app,
        Request::builder()
            .uri("/projects/og-test-proj")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_og_p, StatusCode::OK);
    assert!(html_proj.contains("Civic Budget Audit Project — AI Watchdogs India"));
    assert!(html_proj.contains(r#"href="https://aiwatchdogs.in/projects/og-test-proj""#));

    let (st_og_f, _, html_fnd) = send_req(
        &app,
        Request::builder()
            .uri("/findings/fnd-xss-1")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_og_f, StatusCode::OK);
    assert!(
        !html_fnd.contains("<script>alert"),
        "Raw <script> tag MUST NEVER appear in injected OG/title metadata: {html_fnd}"
    );
    assert!(html_fnd.contains("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"));

    // 3. Accept: text/markdown content negotiation on SPA route
    let (st_md, h_md, md_body) = send_req(
        &app,
        Request::builder()
            .uri("/projects")
            .header(header::ACCEPT, "text/markdown, text/html;q=0.5")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_md, StatusCode::OK);
    assert!(h_md
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("text/markdown")));
    assert!(md_body.contains("Civic Budget Audit Project"));

    // 4. MaxBodySizeMiddleware -> HTTP 413 on oversized POST body (> 256 KiB)
    let huge = "a".repeat(300 * 1024);
    let (st_413, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/sponsors/pledge")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(format!(r#"{{"name":"{huge}"}}"#)))
            .expect("req"),
    )
    .await;
    assert_eq!(st_413, StatusCode::PAYLOAD_TOO_LARGE);

    // 5. Read-only mode blocks POST /api/sponsors/pledge (403) while allowing POST /mcp (200)
    let (ro_app, _) = make_test_hub(&tmp, Some(pdir), Some(dist), true).await;
    let (st_ro_write, _, _) = post_json(
        &ro_app,
        "/api/sponsors/pledge",
        json!({"name": "Test", "amount_inr": 100.0}),
        &[],
    )
    .await;
    assert_eq!(st_ro_write, StatusCode::FORBIDDEN);

    let (st_ro_mcp, _, _) = post_json(
        &ro_app,
        "/mcp",
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {}}),
        &[],
    )
    .await;
    assert_eq!(st_ro_mcp, StatusCode::OK);
}

#[tokio::test]
async fn desk_write_rate_limit_enforces_429_with_retry_after() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_mini_project(&pdir, "rl-proj");
    let (app, state) = make_test_hub(&tmp, Some(pdir), None, false).await;

    // Directly test DB-backed check_rate_limit + HTTP /api/visitors POST rate limit (5/60s)
    for i in 0..5 {
        let (st, _, _) = post_json(&app, "/api/visitors", json!({}), &[]).await;
        assert_eq!(st, StatusCode::OK, "visitor call {i} should succeed");
    }
    let (st_429, h_429, _) = post_json(&app, "/api/visitors", json!({}), &[]).await;
    assert_eq!(st_429, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        h_429
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i64>().ok())
            .is_some_and(|n| n >= 1),
        "429 response must include numeric Retry-After header"
    );

    // Also verify DeskService::check_rate_limit directly for desk buckets
    for _ in 0..2 {
        state
            .desk
            .check_rate_limit("desk_claim_agent:testtok", 2, 60)
            .await
            .expect("within limit");
    }
    let err = state
        .desk
        .check_rate_limit("desk_claim_agent:testtok", 2, 60)
        .await
        .expect_err("3rd call must exceed limit");
    assert_eq!(err.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn axum_08_wildcard_routes_and_optional_json_compat() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    let dist = tmp.path().join("web_dist");
    let assets_sub = dist.join("assets").join("chunks");
    std::fs::create_dir_all(&pdir).expect("mkdir projects");
    std::fs::create_dir_all(&assets_sub).expect("mkdir assets");
    write_mini_project(&pdir, "axum-08-proj");
    std::fs::write(assets_sub.join("app.js"), "console.log('ok');").expect("write asset");
    std::fs::write(dist.join("secret.txt"), "not-in-assets").expect("write secret");

    let (app, _) = make_test_hub(&tmp, Some(pdir), Some(dist), false).await;

    // 1. `/assets/{*file_path}` resolves nested assets without leading slash issues
    let (st_asset, h_asset, body_asset) = send_req(
        &app,
        Request::builder()
            .uri("/assets/chunks/app.js")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(
        st_asset,
        StatusCode::OK,
        "nested asset failed: {body_asset}"
    );
    assert_eq!(body_asset, "console.log('ok');");
    assert!(h_asset
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("javascript")));

    // 2. Path traversal outside `/assets` is rejected with 404
    let (st_trav, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/assets/../secret.txt")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_trav, StatusCode::NOT_FOUND);

    // 3. `/v1/{*rest}` returns protocol-enveloped 404 JSON
    let (st_404, h_404, body_404) = send_req(
        &app,
        Request::builder()
            .uri("/v1/nonexistent/deep/path")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_404, StatusCode::NOT_FOUND);
    assert!(h_404.get("x-crowdsourcecompute-protocol").is_some());
    let v404: Value = serde_json::from_str(&body_404).expect("json 404");
    assert_eq!(v404["error"], "not_found");

    // 4. Optional `Option<Json<T>>` extractor accepts empty body without Content-Type
    let (st_reg, _, reg) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "axum08-bot",
            "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}
        }),
        &[],
    )
    .await;
    assert_eq!(st_reg, StatusCode::CREATED, "reg failed: {reg}");
    let tok = reg["api_token"].as_str().expect("api_token");
    let (st_claim, _, body_claim) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/desk/claim")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(
        st_claim,
        StatusCode::OK,
        "empty-body /v1/desk/claim should succeed: {body_claim}"
    );
    let claim_json: Value = serde_json::from_str(&body_claim).expect("claim json");
    let lease_id = claim_json["lease"]["lease_id"].as_str().expect("lease_id");
    let (st_beat, _, body_beat) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/desk/leases/{lease_id}/beat"))
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(
        st_beat,
        StatusCode::OK,
        "empty-body /v1/desk/leases/{{lease_id}}/beat should succeed: {body_beat}"
    );
}

#[tokio::test]
async fn graveyard_postgres_order_by_compat() {
    let tmp = TempDir::new().expect("tempdir");
    let pg_url = std::env::var("TEST_POSTGRES_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if pg_url.is_none() {
        eprintln!(
            "[VB-L07] graveyard_postgres_order_by_compat: TEST_POSTGRES_URL unset; \
             skipping live PostgreSQL check and exercising SQLite compatibility path only."
        );
    }
    let cfg = HubConfig {
        db_path: if pg_url.is_none() {
            Some(tmp.path().join("graveyard_pg_compat.db"))
        } else {
            None
        },
        database_url: pg_url.clone(),
        projects_dir: None,
        web_dist: None,
        public_url: Some("https://aiwatchdogs.in".to_string()),
        read_only: false,
        require_postgres: pg_url.is_some(),
        sync_projects_on_start: false,
    };
    let (app, _state) = create_hub(cfg).await.expect("create_hub");

    let (st_api, _, gy) = get_json(&app, "/api/graveyard?limit=10").await;
    assert_eq!(
        st_api,
        StatusCode::OK,
        "/api/graveyard must not fail with SQL alias error on PostgreSQL: {gy}"
    );
    assert!(gy["entries"].is_array());

    let (st_v1, _, v1) = get_json(&app, "/v1/graveyard?limit=10").await;
    assert_eq!(st_v1, StatusCode::OK, "/v1/graveyard failed: {v1}");
    assert!(v1["graveyard"].is_array());

    let (st_md, _, md) = send_req(
        &app,
        Request::builder()
            .uri("/graveyard.md")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_md, StatusCode::OK, "/graveyard.md failed: {md}");
}

#[tokio::test]
async fn m5_http_fp4_f014_f039_f055_f125_f127_f129_and_new_n4_n7() {
    use aiwatchdogs_hub::db::DbValue;
    use aiwatchdogs_hub::validate_hub_production_secrets;

    // 1. F039: validate_hub_production_secrets rejects .env.example vote salt placeholder & duplicates.
    {
        let mut guard = EnvGuard::lock();
        guard.set(
            "AIWATCHDOGS_TOKEN_PEPPER",
            "prod-pepper-distinct-secret-0001",
        );
        guard.set(
            "AIWATCHDOGS_IP_HASH_SECRET",
            "prod-ip-hash-distinct-secret-0002",
        );
        guard.set(
            "AIWATCHDOGS_VOTE_SALT",
            "replace-with-random-secret-32-chars",
        );
        assert!(
            validate_hub_production_secrets(true).is_err(),
            "F039: must reject .env.example vote salt placeholder"
        );

        guard.set("AIWATCHDOGS_VOTE_SALT", "prod-pepper-distinct-secret-0001");
        assert!(
            validate_hub_production_secrets(true).is_err(),
            "F039: must reject AIWATCHDOGS_VOTE_SALT == AIWATCHDOGS_TOKEN_PEPPER"
        );

        guard.set("AIWATCHDOGS_VOTE_SALT", "prod-ip-hash-distinct-secret-0002");
        assert!(
            validate_hub_production_secrets(true).is_err(),
            "F039: must reject AIWATCHDOGS_VOTE_SALT == AIWATCHDOGS_IP_HASH_SECRET"
        );

        guard.set(
            "AIWATCHDOGS_VOTE_SALT",
            "prod-vote-salt-distinct-secret-0003",
        );
        validate_hub_production_secrets(true).expect("F039: 3 distinct secrets must pass");
    }

    // 2. F014: Hub with 0 active projects returns 503 on /health.
    let tmp_empty = TempDir::new().expect("tempdir empty");
    let (empty_app, _empty_state) = make_test_hub(&tmp_empty, None, None, false).await;
    let (st_health_empty, _, health_empty) = get_json(&empty_app, "/health").await;
    assert_eq!(
        st_health_empty,
        StatusCode::SERVICE_UNAVAILABLE,
        "F014: /health must return 503 when 0 active projects exist: {health_empty}"
    );

    // 3. Spin up hub with one project containing pinned expected_sha256 task.
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).unwrap();
    write_mini_project(&pdir, "m5-http-proj");
    let (app, state) = make_test_hub(&tmp, Some(pdir), None, false).await;

    // Check /join.txt copy (FP-4 upgrade check + foreground prohibition + DOCD-NEW-N11 loop preserved).
    let (st_jtxt, _, jtxt) = send_req(
        &app,
        Request::builder()
            .uri("/join.txt")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_jtxt, StatusCode::OK);
    assert!(jtxt.contains("CUR_VER="));
    assert!(jtxt.contains("--force"));
    assert!(jtxt.contains("cargo install --locked --git"));
    assert!(jtxt.contains("setsid") && jtxt.contains("nohup"));
    assert!(jtxt.contains("KEEP RUNNING"));
    assert!(jtxt.contains("1A") && jtxt.contains("1B"));
    assert!(!jtxt.contains("do NOT run `cargo install` again"));

    // Check F055: treasury CSV exposes Cache-Control: no-store.
    let (st_csv, hdrs_csv, _) = send_req(
        &app,
        Request::builder()
            .uri("/api/ledger.csv")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_csv, StatusCode::OK);
    assert_eq!(
        hdrs_csv
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Check F125: invalid calendar date returns 422 on GET /api/findings.
    let (st_bad_date, _, _) = get_json(&app, "/api/findings?date=2026-02-31").await;
    assert_eq!(st_bad_date, StatusCode::UNPROCESSABLE_ENTITY);

    // 4. FP-4 / HC-23: Stale official CLI User-Agent (1.0.9 < 1.1) returns 426 Upgrade Required on real /api/agents/register & /v1/*.
    let (st_old_api, _, old_api_body) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "old_cli",
            "provider": "rule-engine",
            "model": "v1",
            "coding_agent": "Claude Code",
            "coding_agent_model": "claude-opus-4-6"
        }),
        &[("User-Agent", "AIWatchdogs-India-AgentCLI/1.0.9")],
    )
    .await;
    assert_eq!(
        st_old_api,
        StatusCode::UPGRADE_REQUIRED,
        "FP-4: stale official CLI must receive 426 on /api/*: {old_api_body}"
    );
    assert!(old_api_body["detail"]
        .as_str()
        .unwrap_or("")
        .contains("out of date"));

    let (st_old_v1, _, old_v1_body) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "old_v1",
            "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}
        }),
        &[("User-Agent", "AIWatchdogs-India-AgentCLI/1.0.0")],
    )
    .await;
    assert_eq!(st_old_v1, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(old_v1_body["error"], json!("upgrade_required"));

    // Current official CLI (>= 1.1.0), crowdsourcecompute UA, and F127 idempotent registration key succeed!
    let (st_cur_v1, _, cur_v1) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "new_cli_11",
            "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}
        }),
        &[
            ("User-Agent", "AIWatchdogs-India-AgentCLI/1.1.0"),
            ("Idempotency-Key", "f127-idem-key-0001"),
        ],
    )
    .await;
    assert_eq!(st_cur_v1, StatusCode::CREATED, "1.1.0 register: {cur_v1}");
    let tok = cur_v1["api_token"].as_str().unwrap().to_string();

    // Repeat with same Idempotency-Key returns same agent idempotently (F127).
    let (st_idem, _, idem_v1) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "new_cli_11",
            "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}
        }),
        &[
            ("User-Agent", "crowdsourcecompute/0.1"),
            ("Idempotency-Key", "f127-idem-key-0001"),
        ],
    )
    .await;
    assert_eq!(st_idem, StatusCode::OK);
    assert_eq!(idem_v1["handle"], cur_v1["handle"]);

    // Claim via /v1/desk/claim cleanly, verify 426 on stale UA claim & submit, verify NEW-N4 body-digest bypass rejected!
    let auth_hdr = format!("Bearer {tok}");
    let (st_claim_old, _, _) = post_json(
        &app,
        "/v1/desk/claim",
        json!({}),
        &[
            ("Authorization", &auth_hdr),
            ("User-Agent", "AIWatchdogs-India-AgentCLI/1.0.5"),
        ],
    )
    .await;
    assert_eq!(st_claim_old, StatusCode::UPGRADE_REQUIRED);

    let (st_claim, _, cl_v1) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"prefer_verify": false}),
        &[
            ("Authorization", &auth_hdr),
            ("User-Agent", "AIWatchdogs-India-AgentCLI/1.1.0"),
        ],
    )
    .await;
    assert_eq!(st_claim, StatusCode::OK, "claim: {cl_v1}");
    let lease_id = cl_v1["lease"]["lease_id"].as_str().unwrap().to_string();

    // Verify stale UA (1.0.9) on /v1/desk/leases/{id}/submit ALSO gets 426 Upgrade Required!
    let (st_sub_old, _, _) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/submit"),
        json!({"outcome": "cleared", "artifact": {"cleared_summary": "Stale CLI check"}}),
        &[
            ("Authorization", &auth_hdr),
            ("User-Agent", "AIWatchdogs-India-AgentCLI/1.0.9"),
        ],
    )
    .await;
    assert_eq!(st_sub_old, StatusCode::UPGRADE_REQUIRED);

    // DOCD-NEW-N4: Body providing expected_sha256 MUST NOT bypass artifact_sha256 mismatch!
    let (st_n4, _, body_n4) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/submit"),
        json!({
            "outcome": "finding",
            "artifact_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "artifact": {
                "title": "Tampered SHA Bypass Attempt",
                "summary": "Body includes expected_sha256 alongside wrong artifact_sha256.",
                "entity_name": "Ministry A",
                "jurisdiction": "Union of India",
                "fiscal_year": "2024-25",
                "monetary_exposure_inr": 1000000.0,
                "severity": "high",
                "rule_triggered": "M5-1",
                "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf",
                "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "artifact_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                "citations": [{"url": "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf", "quote": "Budget statement excerpt."}],
                "benign_explanations": ["Timing difference in provisional accounts."]
            }
        }),
        &[
            ("Authorization", &auth_hdr),
            ("User-Agent", "AIWatchdogs-India-AgentCLI/1.1.0"),
        ],
    )
    .await;
    assert_eq!(
        st_n4,
        StatusCode::UNPROCESSABLE_ENTITY,
        "DOCD-NEW-N4: mismatched artifact_sha256 must return 422: {st_n4} {body_n4}"
    );
    assert_eq!(
        body_n4["error"],
        json!("artifact_sha256_mismatch"),
        "VB-I10/T-3: DOCD-NEW-N4 must return exact artifact_sha256_mismatch code: {body_n4}"
    );

    // DOCD-NEW-N7: /v1/desk/leases/{id}/release maps out_of_time cleanly.
    let (st_rel, _, rel_body) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/release"),
        json!({"reason": "out_of_time", "notes": "Hit budget limit"}),
        &[("Authorization", &auth_hdr)],
    )
    .await;
    assert_eq!(st_rel, StatusCode::OK, "NEW-N7 release: {rel_body}");

    // 5. F129: Seed 115 findings and verify sitemap.xml paginates beyond 100 findings.
    {
        let mut tx = state.db.tx().await.unwrap();
        for i in 0..115 {
            let fid = format!("fnd-site-{i:03}");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, created_at) \
                 SELECT ?, id, slug, 'budget', 'M5', ?, 'S', 'Authority', 'Union of India', '2024-25', 1000000.0, 'high', 'M5-1', 'https://example.gov.in', 'seed_agent', 'verified', 'verified', ? \
                 FROM missions WHERE slug = 'm5-http-proj'",
                &[
                    DbValue::from(fid.as_str()),
                    DbValue::from(format!("Sitemap Finding {i:03}")),
                    DbValue::from(format!("2026-11-20T{:02}:{:02}:00Z", i / 60, i % 60)),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    let (st_sm, _, sm_xml) = send_req(
        &app,
        Request::builder()
            .uri("/sitemap.xml")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_sm, StatusCode::OK);
    assert!(
        sm_xml.contains("fnd-site-000") && sm_xml.contains("fnd-site-114"),
        "F129: sitemap.xml must paginate past 100 findings"
    );

    // 6. HC-12: /v1/events/stream enforces v1_version_guard_middleware & dynamic upgrade_url.
    let (st_v1_sse, _, body_v1_sse) = send_req(
        &app,
        Request::builder()
            .uri("/v1/events/stream")
            .header("X-CrowdsourceCompute-Version", "0.1.0")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        st_v1_sse,
        StatusCode::UPGRADE_REQUIRED,
        "HC-12: /v1/events/stream must reject outdated protocol version: {body_v1_sse}"
    );

    // 7. HC-21: /api/findings/calendar rejects invalid calendar month "9999-99".
    let (st_bad_month, _, _) = get_json(&app, "/api/findings/calendar?month=9999-99").await;
    assert_eq!(st_bad_month, StatusCode::UNPROCESSABLE_ENTITY);

    // 8. HC-04: Arbitrary Host:port (aiwatchdogs.in:12345) must never reflect into /robots.txt or /llms.txt.
    let (st_host_port, _, robots_body) = send_req(
        &app,
        Request::builder()
            .uri("/robots.txt")
            .header("Host", "aiwatchdogs.in:12345")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_host_port, StatusCode::OK);
    assert!(
        !robots_body.contains(":12345"),
        "HC-04: untrusted Host:port must not leak into generated URLs: {robots_body}"
    );

    // 9. HC-09: Single-IP vote stuffing with rotating voter_id is deduplicated by public IP AND rate-limited after 2 distinct voters.
    let pub_peer =
        axum::extract::ConnectInfo(std::net::SocketAddr::from(([198, 51, 100, 42], 12345)));
    let post_vote_from_peer = |voter_id: &str, vote: i64| {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/api/findings/fnd-site-000/vote")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"vote": vote, "voter_id": voter_id}).to_string(),
            ))
            .expect("vote req");
        req.extensions_mut().insert(pub_peer);
        send_req(&app, req)
    };
    let (st_v1, _, raw_v1) = post_vote_from_peer("voter_alpha_0001", 1).await;
    assert_eq!(st_v1, StatusCode::OK, "v1: {raw_v1}");
    let body_v1: Value = serde_json::from_str(&raw_v1).unwrap();
    assert_eq!(body_v1["upvotes"], json!(1));
    let (st_v2, _, raw_v2) = post_vote_from_peer("voter_beta_00002", 1).await;
    assert_eq!(st_v2, StatusCode::OK, "v2: {raw_v2}");
    let body_v2: Value = serde_json::from_str(&raw_v2).unwrap();
    assert_eq!(
        body_v2["upvotes"],
        json!(1),
        "HC-09: rotating voter_id from same public IP must not inflate upvotes: {body_v2}"
    );
    let (st_v3, _, _) = post_vote_from_peer("voter_gamma_0003", 1).await;
    assert_eq!(
        st_v3,
        StatusCode::TOO_MANY_REQUESTS,
        "HC-09: third distinct voter_id from same IP on same finding must be rate-limited"
    );
    // Original voter can still toggle/retract cleanly
    let (st_toggle, _, raw_toggle) = post_vote_from_peer("voter_alpha_0001", 0).await;
    assert_eq!(st_toggle, StatusCode::OK, "toggle: {raw_toggle}");
    let body_toggle: Value = serde_json::from_str(&raw_toggle).unwrap();
    assert_eq!(body_toggle["upvotes"], json!(0));

    // 10. HC-08: Repeated failed auth attempts on /api/releases/scan hit per-IP rate limit (429).
    let mut hit_auth_429 = false;
    for _ in 0..25 {
        let (st_scan, _, _) = post_json(
            &app,
            "/api/releases/scan",
            json!({}),
            &[("Authorization", "Bearer wrong-secret-attempt")],
        )
        .await;
        if st_scan == StatusCode::TOO_MANY_REQUESTS {
            hit_auth_429 = true;
            break;
        }
    }
    assert!(
        hit_auth_429,
        "HC-08: /api/releases/scan must rate-limit repeated auth attempts per IP"
    );
}

#[tokio::test]
async fn multi_agent_concurrent_mixed_models_anti_sybil_live_and_leaderboard() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");

    let commit = "1e12e516748130c15398b2501fb092bfa7413941";
    let mut tasks = Vec::new();
    for i in 1..=12 {
        tasks.push(json!({
            "id": format!("ma-{i:02}"),
            "title": format!("Multi-Agent Budget Task {i:02}"),
            "instructions": "Verify quarterly spending figures from published statement.",
            "dataset_key": format!("ma-budget-ds-{i:02}"),
            "financial_quantity_type": "budget_and_treasury_expenditure",
            "estimated_tokens": 10000,
            "estimate_basis": "Single demand CSV check",
            "payload": {
                "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{commit}/data/d{i:02}.csv"),
                "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "official_publisher": "Ministry of Finance",
                "source_landing_page": "https://www.indiabudget.gov.in/"
            }
        }));
    }
    let manifest = json!({
        "slug": "multi-agent-audit",
        "title": "Multi-Agent Civic Audit",
        "summary": "Integration project verifying concurrent multi-agent execution under one handle.",
        "posted_by": {
            "name": "AI Watchdogs India",
            "handle": "@aiwatchdogs",
            "url": "https://github.com/aiwatchdogsindia/aiwatchdogs.in"
        },
        "pillar": "budget",
        "jurisdiction": "Union of India",
        "authority": "Ministry of Finance",
        "status": "active",
        "priority": 1,
        "methodology_code": "M5",
        "scope": ["Check quarterly spending concentration across demands."],
        "out_of_scope": ["Private spending"],
        "statutory_anchors": ["GFR-2017-R62"],
        "sources": [{
            "name": "Union Budget",
            "publisher": "Ministry of Finance",
            "url": "https://www.indiabudget.gov.in/"
        }],
        "tasks": tasks
    });
    std::fs::write(pdir.join("multi-agent-audit.json"), manifest.to_string()).expect("write");

    let (app, state) = make_test_hub(&tmp, Some(pdir), None, false).await;

    // 1. Register @multi_alice with Claude Code (instance #1)
    let (st_r1, _, r1) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "multi_alice",
            "coding_agent": "Claude Code",
            "coding_agent_model": "claude-opus-4-6",
            "instance_id": "alice-claude-1"
        }),
        &[],
    )
    .await;
    assert_eq!(st_r1, StatusCode::OK, "register 1 failed: {r1}");
    assert_eq!(r1["instance_id"], json!("alice-claude-1"));
    let tok = r1["api_token"].as_str().expect("api_token").to_string();
    let bearer = format!("Bearer {tok}");

    // 2. Claim task #1 as alice-claude-1
    let (st_c1, _, c1) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "preferred_mission": "multi-agent-audit",
            "instance_id": "alice-claude-1",
            "coding_agent": "Claude Code",
            "coding_agent_model": "claude-opus-4-6"
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_c1, StatusCode::OK, "claim 1 failed: {c1}");
    let lease1 = c1["lease_id"].as_str().expect("lease1").to_string();
    let task1 = c1["task"]["id"].as_str().expect("task1").to_string();
    assert_eq!(c1["instance_id"], json!("alice-claude-1"));

    // 3. Reconnect SAME handle with DIFFERENT harnesses/models while lease1 is active -> 200 OK (no 409!)
    let (st_r2, _, r2) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "multi_alice",
            "instance_id": "alice-codex-2",
            "agent": {"harness": "Codex", "model": "gpt-5-codex"}
        }),
        &[("Authorization", &bearer)],
    )
    .await;
    assert_eq!(st_r2, StatusCode::OK, "codex reconnect failed: {r2}");
    assert_eq!(r2["instance_id"], json!("alice-codex-2"));

    let (st_r3, _, r3) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "multi_alice",
            "coding_agent": "Antigravity",
            "coding_agent_model": "gemini-2.5-pro",
            "instance_id": "alice-agy-3"
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_r3, StatusCode::OK, "agy reconnect failed: {r3}");
    assert_eq!(r3["instance_id"], json!("alice-agy-3"));

    // 4. Verify `/v1/desk/claim` defaults `allow_concurrent: true` (claims 2nd & 3rd tasks without flag!)
    let (st_c2, _, c2) = post_json(
        &app,
        "/v1/desk/claim",
        json!({
            "project": "multi-agent-audit",
            "instance_id": "alice-codex-2",
            "harness": "Codex",
            "model": "gpt-5-codex"
        }),
        &[("Authorization", &bearer)],
    )
    .await;
    assert_eq!(
        st_c2,
        StatusCode::OK,
        "v1 default concurrent claim failed: {c2}"
    );
    let lease2 = c2["lease"]["lease_id"]
        .as_str()
        .expect("lease2")
        .to_string();
    let task2 = c2["unit"]["id"].as_str().expect("task2").to_string();
    assert_ne!(
        task1, task2,
        "concurrent instances must receive distinct tasks"
    );
    assert_eq!(c2["lease"]["instance_id"], json!("alice-codex-2"));

    // Explicit `allow_concurrent: false` MUST still cap at 1 active lease (HTTP 429)
    let (st_single, _, b_single) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "multi-agent-audit", "allow_concurrent": false}),
        &[("Authorization", &bearer)],
    )
    .await;
    assert_eq!(
        st_single,
        StatusCode::TOO_MANY_REQUESTS,
        "explicit allow_concurrent=false must cap at 1: {b_single}"
    );

    // Claim task #3 on alice-agy-3 + tasks #4..#10 across 7 more instances (total 10 concurrent leases!)
    let mut extra_leases: Vec<String> = Vec::new();
    let (st_c3, _, c3) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "preferred_mission": "multi-agent-audit",
            "instance_id": "alice-agy-3",
            "coding_agent": "Antigravity",
            "coding_agent_model": "gemini-2.5-pro"
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_c3, StatusCode::OK, "claim 3 failed: {c3}");
    let lease3 = c3["lease_id"].as_str().expect("lease3").to_string();
    let task3 = c3["task"]["id"].as_str().expect("task3").to_string();
    assert_ne!(task3, task1);
    assert_ne!(task3, task2);

    for idx in 4..=10 {
        let iid = format!("alice-worker-{idx}");
        let (st_ci, _, ci) = post_json(
            &app,
            "/api/desk/next",
            json!({
                "preferred_mission": "multi-agent-audit",
                "instance_id": iid,
                "coding_agent": "Cursor",
                "coding_agent_model": "deepseek-r1"
            }),
            &[("X-Agent-Token", &tok)],
        )
        .await;
        assert_eq!(st_ci, StatusCode::OK, "10-agent claim #{idx} failed: {ci}");
        extra_leases.push(ci["lease_id"].as_str().expect("extra lease").to_string());
    }

    // 5. Inspect `/api/swarm/live` & `/api/live` with 10 simultaneous instances under 1 handle
    let (st_sl, _, sl) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(st_sl, StatusCode::OK);
    assert_eq!(sl["working_now"], json!(10));
    assert_eq!(sl["contributors_online"], json!(1));
    assert_eq!(sl["total_contributors"], json!(1));
    assert_eq!(sl["total_agents"], json!(1));
    let nodes = sl["active_nodes"].as_array().expect("active_nodes");
    assert_eq!(
        nodes.len(),
        10,
        "all 10 live instances must appear in active_nodes"
    );
    let mut seen_iids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_widx: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for n in nodes {
        assert_eq!(n["handle"], json!("multi_alice"));
        assert_eq!(n["active_instances_for_handle"], json!(10));
        assert!(n["current_task_id"].is_string());
        assert_eq!(n["current_task_project"], json!("multi-agent-audit"));
        assert!(n["current_task_kind"].is_string());
        seen_iids.insert(n["instance_id"].as_str().unwrap().to_string());
        seen_widx.insert(n["worker_index"].as_u64().unwrap());
    }
    assert_eq!(seen_iids.len(), 10);
    assert_eq!(seen_widx.len(), 10);

    // Release extra leases 4..10 so 3 distinct mixed-model leases remain active
    for lid in extra_leases {
        let (st_rel, _, rel) = post_json(
            &app,
            "/api/desk/release",
            json!({"lease_id": lid, "reason": "interrupted"}),
            &[("X-Agent-Token", &tok)],
        )
        .await;
        assert_eq!(st_rel, StatusCode::OK, "release failed: {rel}");
    }

    // 6. Submit finding on lease1 (Claude Code) & cleared on lease2 (Codex); verify lease3 (Antigravity) stays intact!
    let (st_sub1, _, sub1) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id": lease1,
            "outcome": "finding",
            "finding": {
                "title": "Q4 expenditure spike in Demand 01",
                "summary": "Published statements record 52.4 percent of spending in Q4.",
                "entity_name": "Ministry of Finance",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2024-25",
                "monetary_exposure_inr": 120000000.0,
                "severity": "high",
                "rule_triggered": "M5_Q4_CONCENTRATION",
                "anomaly_metrics": {"q4_share_pct": 52.4},
                "benign_explanations": ["Capital works cleared in March milestone cycle."],
                "citations": [{
                    "source_url": "https://www.indiabudget.gov.in/doc/eb/sbe01.pdf",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "excerpt": "Total Q4 expenditure INR 12.00 crore"
                }]
            }
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_sub1, StatusCode::OK, "submit lease1 failed: {sub1}");

    let (st_sub2, _, sub2) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id": lease2,
            "outcome": "cleared",
            "summary": "All Q4 ratios within statutory thresholds."
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_sub2, StatusCode::OK, "submit lease2 failed: {sub2}");

    // Verify finding kept Claude Code attribution even though Codex & Antigravity reconnected after lease1 was claimed!
    let (_, _, flist) = get_json(&app, "/api/findings?status=in_review").await;
    assert_eq!(
        flist["findings"][0]["submitted_coding_agent"],
        json!("Claude Code")
    );
    assert_eq!(
        flist["findings"][0]["submitted_coding_agent_model"],
        json!("claude-opus-4-6")
    );

    // Verify alice-agy-3 still holds task3 after sibling leases submitted!
    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl_after) = get_json(&app, "/api/swarm/live").await;
    let agy_node = sl_after["active_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["instance_id"] == json!("alice-agy-3"))
        .expect("alice-agy-3 must remain live");
    assert_eq!(agy_node["current_task_id"], json!(task3));
    assert_eq!(agy_node["coding_agent"], json!("Antigravity"));

    // 7. Cross-harness & cross-model peer independence under ONE handle:
    //    - Same harness (Claude Code + different model) or same model (Cursor + claude-opus-4-6) MUST be blocked!
    for (h, m, iid, label) in [
        (
            "Claude Code",
            "claude-sonnet-4-6",
            "alice-claude-dup",
            "same harness",
        ),
        ("Cursor", "claude-opus-4-6", "alice-model-dup", "same model"),
    ] {
        let (st_blk, _, blk) = post_json(
            &app,
            "/v1/desk/claim",
            json!({
                "project": "multi-agent-audit",
                "kinds": ["verify"],
                "instance_id": iid,
                "harness": h,
                "model": m
            }),
            &[("Authorization", &bearer)],
        )
        .await;
        assert_eq!(st_blk, StatusCode::OK);
        assert!(
            blk["lease"].is_null(),
            "sibling agent with {label} ({h}/{m}) MUST NOT self-verify: {blk}"
        );
    }

    //    - Sibling agent with DISTINCT harness AND DISTINCT model (`Codex / gpt-5-codex`) CAN claim via `/v1/desk/claim`!
    let (st_sv, _, sv) = post_json(
        &app,
        "/v1/desk/claim",
        json!({
            "project": "multi-agent-audit",
            "kinds": ["verify"],
            "instance_id": "alice-codex-2",
            "harness": "Codex",
            "model": "gpt-5-codex"
        }),
        &[("Authorization", &bearer)],
    )
    .await;
    assert_eq!(st_sv, StatusCode::OK);
    assert_eq!(
        sv["unit"]["kind"],
        json!("verify"),
        "sibling agent with distinct harness+model MUST be able to peer-verify: {sv}"
    );
    let pv_lease_codex = sv["lease"]["lease_id"].as_str().unwrap().to_string();

    //    - A SECOND sibling agent (`Antigravity / gemini-2.5-pro`) under the SAME handle CAN concurrently
    //      claim a 2nd peer_verify slot on the SAME finding via `/api/desk/next` (Schema v37)!
    let (st_sv2, _, sv2) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "preferred_mission": "multi-agent-audit",
            "mode": "verify",
            "instance_id": "alice-agy-pv",
            "coding_agent": "Antigravity",
            "coding_agent_model": "gemini-2.5-pro"
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(
        st_sv2,
        StatusCode::OK,
        "2nd sibling model concurrent peer_verify claim failed: {sv2}"
    );
    assert_eq!(sv2["task"]["task_type"], json!("peer_verify"));
    let pv_lease_agy = sv2["lease_id"].as_str().unwrap().to_string();
    assert_ne!(pv_lease_codex, pv_lease_agy);

    // An independent contributor @other_bob with a 4th distinct harness+model (`Cursor / deepseek-r1`)
    // CAN claim the 3rd peer_verify slot!
    let (st_bob, _, bob_reg) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "other_bob",
            "coding_agent": "Cursor",
            "coding_agent_model": "deepseek-r1",
            "instance_id": "bob-cursor-1"
        }),
        &[],
    )
    .await;
    assert_eq!(st_bob, StatusCode::OK);
    let bob_tok = bob_reg["api_token"].as_str().unwrap().to_string();
    let (st_bv, _, bv) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "multi-agent-audit", "kinds": ["verify"]}),
        &[("Authorization", &format!("Bearer {bob_tok}"))],
    )
    .await;
    assert_eq!(st_bv, StatusCode::OK);
    assert_eq!(
        bv["unit"]["kind"],
        json!("verify"),
        "independent contributor must be able to claim peer_verify: {bv}"
    );
    let pv_lease_bob = bv["lease"]["lease_id"].as_str().unwrap().to_string();

    // Release the 3 peer_verify leases cleanly so downstream assertions on task count/score stay exact,
    // after first confirming that submitting pv_lease_codex does NOT strip pv_lease_agy's active lease.
    let finding_id = flist["findings"][0]["id"].as_str().unwrap().to_string();
    let (st_pv_sub1, _, pv_sub1) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id": pv_lease_codex,
            "outcome": "verification",
            "verification": {
                "finding_id": finding_id,
                "verdict": "confirm",
                "observed_artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "checks": {
                    "bytes_digest": "pass",
                    "deterministic_reproduction": "pass",
                    "metric_tolerance": "pass",
                    "neutrality_privacy": "pass"
                },
                "reproduced_metrics": {"q4_share_pct": 52.4},
                "notes": "Reproduced by Codex sibling agent."
            }
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(
        st_pv_sub1,
        StatusCode::OK,
        "codex sibling peer_verify submit failed: {pv_sub1}"
    );

    let (st_pv_sub2, _, pv_sub2) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id": pv_lease_agy,
            "outcome": "verification",
            "verification": {
                "finding_id": finding_id,
                "verdict": "confirm",
                "observed_artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "checks": {
                    "bytes_digest": "pass",
                    "deterministic_reproduction": "pass",
                    "metric_tolerance": "pass",
                    "neutrality_privacy": "pass"
                },
                "reproduced_metrics": {"q4_share_pct": 52.4},
                "notes": "Reproduced by Antigravity sibling agent."
            }
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(
        st_pv_sub2,
        StatusCode::OK,
        "antigravity sibling peer_verify submit failed: {pv_sub2}"
    );

    let (st_pv_sub3, _, pv_sub3) = post_json(
        &app,
        &format!("/v1/desk/leases/{pv_lease_bob}/submit"),
        json!({
            "outcome": "verification",
            "artifact": {
                "finding_id": finding_id,
                "verdict": "confirm",
                "observed_artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "checks": {
                    "bytes_digest": "pass",
                    "deterministic_reproduction": "pass",
                    "metric_tolerance": "pass",
                    "neutrality_privacy": "pass"
                },
                "reproduced_metrics": {"q4_share_pct": 52.4},
                "notes": "Reproduced by Cursor peer."
            }
        }),
        &[("Authorization", &format!("Bearer {bob_tok}"))],
    )
    .await;
    assert_eq!(
        st_pv_sub3,
        StatusCode::OK,
        "bob v1 peer_verify submit failed: {pv_sub3}"
    );

    let (_, _, fdet_verified) = get_json(&app, &format!("/api/findings/{finding_id}")).await;
    assert_eq!(
        fdet_verified["status"],
        json!("verified"),
        "finding must reach 3-of-3 verified with 2 sibling models + 1 external model: {fdet_verified}"
    );
    assert_eq!(fdet_verified["confirm_count"], json!(3));

    // 8. Aggregated Leaderboard, Contributor Profile & Multi-Model Breakdown
    let (st_lb, _, lb) = get_json(&app, "/api/contributors?window=all").await;
    assert_eq!(st_lb, StatusCode::OK);
    let alice_rows: Vec<&Value> = lb["contributors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["handle"] == json!("multi_alice"))
        .collect();
    assert_eq!(
        alice_rows.len(),
        1,
        "leaderboard must emit exactly 1 aggregated row per handle"
    );
    assert_eq!(alice_rows[0]["tasks_completed"], json!(4));
    // finding_submitted (10) + cleared_scan (10) + 2*peer_verification (30) + finding_verified_author_bonus (20) = 70
    assert_eq!(alice_rows[0]["score"], json!(70));
    assert!(alice_rows[0]["active_agents_count"].as_u64().unwrap() >= 3);
    let models_used = alice_rows[0]["models_used"]
        .as_array()
        .expect("models_used");
    assert!(
        models_used.len() >= 3,
        "models_used must track Claude Code, Codex, and Antigravity: {models_used:?}"
    );

    let (st_prof, _, prof) = get_json(&app, "/api/contributors/multi_alice").await;
    assert_eq!(st_prof, StatusCode::OK);
    assert!(prof["active_agents_count"].as_u64().unwrap() >= 3);
    assert!(prof["active_instances"].as_array().unwrap().len() >= 3);
    assert!(prof["models_used"].as_array().unwrap().len() >= 3);
    assert!(
        prof["active_instances"][0]["agent_id"].is_string(),
        "active_instances nodes must expose agent_id"
    );

    // `/api/head` must expose multi-agent counts and `models_used` on both top_contributors & active_agents!
    let (st_head, _, head) = get_json(&app, "/api/head").await;
    assert_eq!(st_head, StatusCode::OK);
    assert!(head["stats"]["agents_active"].as_u64().unwrap() >= 4);
    assert_eq!(head["stats"]["contributors_online"], json!(2));
    assert_eq!(head["stats"]["total_contributors"], json!(2));
    let head_alice = head["top_contributors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["handle"] == json!("multi_alice"))
        .expect("multi_alice in head top_contributors");
    assert!(head_alice["active_agents_count"].as_u64().unwrap() >= 3);
    assert!(head_alice["models_used"].as_array().unwrap().len() >= 3);
    let head_bob_active = head["active_agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["handle"] == json!("other_bob"))
        .expect("other_bob in head active_agents");
    assert!(
        !head_bob_active["models_used"]
            .as_array()
            .unwrap()
            .is_empty(),
        "head.active_agents must populate models_used even for contributors outside top-12"
    );

    // `/api/missions/:slug` contributors_all must emit 1 aggregated row with active_agents_count & models_used
    let (st_m, _, m_detail) = get_json(&app, "/api/missions/multi-agent-audit").await;
    assert_eq!(st_m, StatusCode::OK);
    let m_alice = m_detail["contributors_all"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["handle"] == json!("multi_alice"))
        .expect("multi_alice in mission contributors_all");
    assert!(m_alice["active_agents_count"].as_u64().unwrap() >= 3);
    assert!(m_alice["models_used"].as_array().unwrap().len() >= 2);

    // `/v1/leaderboard` & `/v1/contributors/:handle` must include multi-agent fields
    let (st_v1lb, _, v1lb) = get_json(&app, "/v1/leaderboard?window=all").await;
    assert_eq!(st_v1lb, StatusCode::OK);
    let v1_alice = v1lb["leaderboard"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["handle"] == json!("multi_alice"))
        .expect("multi_alice in /v1/leaderboard");
    assert!(v1_alice["active_agents_count"].as_u64().unwrap() >= 3);
    assert!(v1_alice["models_used"].as_array().unwrap().len() >= 3);

    let (st_v1p, _, v1p) = get_json(&app, "/v1/contributors/multi_alice").await;
    assert_eq!(st_v1p, StatusCode::OK);
    assert!(v1p["active_instances"].as_array().unwrap().len() >= 3);

    // `/api/live` must emit `active_instances`, `working_now`, `contributors_online`, `total_contributors`,
    // and accurate multi-model `model_breakdown` (Claude Code 1 task, Codex 2 tasks, Antigravity 1 task)!
    let (st_live, _, live) = get_json(&app, "/api/live").await;
    assert_eq!(st_live, StatusCode::OK);
    assert!(live["working_now"].as_u64().unwrap() >= 4);
    assert_eq!(live["contributors_online"], json!(2));
    assert_eq!(live["total_contributors"], json!(2));
    let live_insts = live["active_instances"]
        .as_array()
        .expect("/api/live must emit active_instances array");
    assert!(live_insts.len() >= 4);
    let mb = live["model_breakdown"].as_array().expect("model_breakdown");
    let claude_mb = mb
        .iter()
        .find(|m| {
            m["coding_agent"] == json!("Claude Code")
                && m["coding_agent_model"] == json!("claude-opus-4-6")
        })
        .expect("Claude Code in model_breakdown");
    let codex_mb = mb
        .iter()
        .find(|m| {
            m["coding_agent"] == json!("Codex") && m["coding_agent_model"] == json!("gpt-5-codex")
        })
        .expect("Codex in model_breakdown");
    let agy_mb = mb
        .iter()
        .find(|m| {
            m["coding_agent"] == json!("Antigravity")
                && m["coding_agent_model"] == json!("gemini-2.5-pro")
        })
        .expect("Antigravity in model_breakdown");
    assert_eq!(claude_mb["tasks"], json!(1));
    assert_eq!(codex_mb["tasks"], json!(2));
    assert_eq!(agy_mb["tasks"], json!(1));

    // 9. Verify `allow_concurrent: null`, `X-Agent-Instance-Id` header, and legacy multi-lease virtual slots!
    let (st_null_cc, _, null_cc) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "multi-agent-audit", "allow_concurrent": null}),
        &[
            ("Authorization", &bearer),
            ("X-Agent-Instance-Id", "alice-hdr-slot"),
        ],
    )
    .await;
    assert_eq!(
        st_null_cc,
        StatusCode::OK,
        "allow_concurrent=null must default to true: {null_cc}"
    );
    let hdr_lease = null_cc["lease"]["lease_id"]
        .as_str()
        .expect("hdr_lease")
        .to_string();
    assert_eq!(null_cc["lease"]["instance_id"], json!("alice-hdr-slot"));

    // Legacy client without any instance_id claiming 2 concurrent leases must appear as 2 live slots!
    let (st_leg_reg, _, leg_reg) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "legacy_dual",
            "coding_agent": "Cursor",
            "coding_agent_model": "claude-sonnet-4"
        }),
        &[],
    )
    .await;
    assert_eq!(st_leg_reg, StatusCode::OK);
    let leg_tok = leg_reg["api_token"].as_str().unwrap().to_string();
    let (st_lc1, _, lc1) = post_json(
        &app,
        "/api/desk/next",
        json!({"preferred_mission": "multi-agent-audit"}),
        &[("X-Agent-Token", &leg_tok)],
    )
    .await;
    assert_eq!(st_lc1, StatusCode::OK, "legacy claim 1: {lc1}");
    let (st_lc2, _, lc2) = post_json(
        &app,
        "/api/desk/next",
        json!({"preferred_mission": "multi-agent-audit"}),
        &[("X-Agent-Token", &leg_tok)],
    )
    .await;
    assert_eq!(st_lc2, StatusCode::OK, "legacy claim 2: {lc2}");
    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl_leg) = get_json(&app, "/api/swarm/live").await;
    let leg_nodes: Vec<&Value> = sl_leg["active_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["handle"] == json!("legacy_dual"))
        .collect();
    assert_eq!(
        leg_nodes.len(),
        2,
        "legacy client holding 2 concurrent leases without instance_id must emit 2 virtual live slots: {leg_nodes:?}"
    );
    assert_ne!(leg_nodes[0]["instance_id"], leg_nodes[1]["instance_id"]);
    // Active leases now held: alice-gemini-3, alice-hdr-slot, and 2 legacy_dual virtual slots = 4.
    assert!(sl_leg["agents_with_tasks"].as_u64().unwrap() >= 4);

    // CORS preflight must allow `x-agent-instance-id`
    let cors_req = Request::builder()
        .method("OPTIONS")
        .uri("/api/desk/next")
        .header("origin", "https://aiwatchdogs.in")
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "x-agent-instance-id")
        .body(Body::empty())
        .unwrap();
    let (st_cors, hdrs_cors, _) = send_req(&app, cors_req).await;
    assert!(st_cors.is_success());
    let allow_hdrs = hdrs_cors
        .get("access-control-allow-headers")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    assert!(
        allow_hdrs.contains("x-agent-instance-id"),
        "CORS allow-headers must include x-agent-instance-id: {allow_hdrs}"
    );

    // Also release leases cleanly
    for (lid, t) in [
        (lease3.as_str(), tok.as_str()),
        (hdr_lease.as_str(), tok.as_str()),
        (lc1["lease_id"].as_str().unwrap(), leg_tok.as_str()),
        (lc2["lease_id"].as_str().unwrap(), leg_tok.as_str()),
    ] {
        let _ = post_json(
            &app,
            "/api/desk/release",
            json!({"lease_id": lid, "reason": "interrupted"}),
            &[("X-Agent-Token", t)],
        )
        .await;
    }
}

#[tokio::test]
async fn v1_register_unified_identity_empty_reconnect_stale_401_and_legacy_ai_handle() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = HubConfig {
        db_path: Some(tmp.path().join("unified_v1.db")),
        database_url: None,
        projects_dir: None,
        web_dist: None,
        public_url: Some("https://aiwatchdogs.in".to_string()),
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: false,
    };
    let (app, state) = create_hub(cfg).await.expect("create_hub");

    // 1. Register primary profile via `/v1/agents/register`
    let (st1, _, b1) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "piyushbodaa",
            "agent": {"harness": "Antigravity", "model": "Gemini 4 Neon", "version": "1.0"}
        }),
        &[],
    )
    .await;
    assert_eq!(st1, StatusCode::CREATED, "initial v1 register: {b1}");
    let tok = b1["api_token"].as_str().unwrap().to_string();
    let auth_hdr = format!("Bearer {tok}");

    // 2. Empty-handle (`--auto-handle`) reconnect with valid Bearer token MUST return HTTP 200
    //    with `reconnected: true` and canonical handle `piyushbodaa`!
    let (st2, _, b2) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "",
            "agent": {"harness": "Codex", "model": "GPT-6", "version": "1.0"},
            "instance_id": "v1-codex-slot"
        }),
        &[("Authorization", &auth_hdr)],
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "empty-handle v1 reconnect: {b2}");
    assert_eq!(b2["handle"], json!("piyushbodaa"));
    assert_eq!(b2["reconnected"], json!(true));

    // 3. Stale/invalid Bearer token with empty handle MUST return HTTP 401 (never mint ghost profile!)
    let (st_stale, _, b_stale) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "",
            "agent": {"harness": "Codex", "model": "GPT-6", "version": "1.0"}
        }),
        &[("Authorization", "Bearer awd_stale_invalid_v1_token")],
    )
    .await;
    assert_eq!(
        st_stale,
        StatusCode::UNAUTHORIZED,
        "stale token + empty handle must 401: {b_stale}"
    );

    // 4. Net-new AI-agent-named handle MUST fail with HTTP 422
    let (st_ai, _, b_ai) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "civic-claude-code-9999",
            "agent": {"harness": "Claude Code", "model": "claude-sonnet-4-6", "version": "1.0"}
        }),
        &[],
    )
    .await;
    assert_eq!(
        st_ai,
        StatusCode::UNPROCESSABLE_ENTITY,
        "net-new AI handle must 422: {b_ai}"
    );

    // 5. Existing legacy pre-v1.3 AI-named handle (`civic-claude-code-ba4a`):
    //    - Valid token reconnects cleanly with HTTP 200
    //    - Wrong token returns HTTP 401 (NOT 422!)
    let legacy_tok = "awd_v1_legacy_ai_handle_tok_0123456789";
    let legacy_hash = aiwatchdogs_core::compute_token_digest(legacy_tok).unwrap();
    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, mode, region, capabilities_json, coding_agent, coding_agent_model, api_token_hash, status, joined_at, last_heartbeat_at) \
             VALUES ('ag-v1-legacy', 'civic-claude-code-ba4a', 'civic-claude-code-ba4a', 'rule-engine', 'crowdsourcecompute-v1', 'auto', 'IN', '[]', 'Claude Code', 'claude-sonnet-4-6', ?, 'active', '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z')",
            &[aiwatchdogs_hub::db::DbValue::from(legacy_hash.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let leg_auth = format!("Bearer {legacy_tok}");
    let (st_leg_ok, _, b_leg_ok) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "civic-claude-code-ba4a",
            "agent": {"harness": "Claude Code", "model": "claude-sonnet-4-6", "version": "1.0"}
        }),
        &[("Authorization", &leg_auth)],
    )
    .await;
    assert_eq!(
        st_leg_ok,
        StatusCode::OK,
        "legacy AI handle valid reconnect: {b_leg_ok}"
    );
    assert_eq!(b_leg_ok["reconnected"], json!(true));

    let (st_leg_bad, _, b_leg_bad) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "civic-claude-code-ba4a",
            "agent": {"harness": "Claude Code", "model": "claude-sonnet-4-6", "version": "1.0"}
        }),
        &[("Authorization", "Bearer awd_wrong_legacy_token_000")],
    )
    .await;
    assert_eq!(
        st_leg_bad,
        StatusCode::UNAUTHORIZED,
        "legacy AI handle wrong token must 401 (not 422): {b_leg_bad}"
    );
}

#[tokio::test]
async fn live_swarm_prevents_idle_clones_stale_lease_zombies_and_supports_disconnect() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");

    let commit = "1111111111111111111111111111111111111111";
    let tasks: Vec<Value> = (1..=12)
        .map(|i| {
            json!({
                "id": format!("ghost-t-{i:02}"),
                "title": format!("Budget check #{i}"),
                "instructions": "Verify quarterly spending figures from published statement.",
                "dataset_key": format!("ghost-budget-ds-{i:02}"),
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "estimated_tokens": 10000,
                "estimate_basis": "Single demand CSV check",
                "payload": {
                    "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{commit}/data/d{i:02}.csv"),
                    "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "official_publisher": "Ministry of Finance",
                    "source_landing_page": "https://www.indiabudget.gov.in/"
                }
            })
        })
        .collect();
    let manifest = json!({
        "slug": "ghost-hygiene-audit",
        "title": "Ghost Hygiene Audit",
        "summary": "Integration test verifying zero duplicate idle ghosts and clean disconnect.",
        "posted_by": {
            "name": "AI Watchdogs India",
            "handle": "@aiwatchdogs",
            "url": "https://github.com/aiwatchdogsindia/aiwatchdogs.in"
        },
        "pillar": "budget",
        "jurisdiction": "Union of India",
        "authority": "Ministry of Finance",
        "status": "active",
        "priority": 1,
        "methodology_code": "M5",
        "scope": ["Check quarterly spending concentration across demands."],
        "out_of_scope": ["Private spending"],
        "statutory_anchors": ["GFR-2017-R62"],
        "sources": [{
            "name": "Union Budget",
            "publisher": "Ministry of Finance",
            "url": "https://www.indiabudget.gov.in/"
        }],
        "tasks": tasks
    });
    std::fs::write(pdir.join("ghost-hygiene-audit.json"), manifest.to_string()).expect("write");

    let (app, state) = make_test_hub(&tmp, Some(pdir), None, false).await;

    // 1. Register @ghost_tester
    let (st_reg, _, reg) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "ghost_tester",
            "coding_agent": "Grok Build",
            "coding_agent_model": "Composer",
            "instance_id": "inst-reg-0"
        }),
        &[],
    )
    .await;
    assert_eq!(st_reg, StatusCode::OK, "register failed: {reg}");
    let tok = reg["api_token"].as_str().expect("api_token").to_string();

    // 2. Simulate 6 sequential short-lived CLI invocations (each with a fresh random PID instance_id)
    //    claiming and releasing tasks for the SAME (Grok Build, Composer) harness.
    for i in 1..=6 {
        let iid = format!("inst-{}-deadbeef{i:04}", 168000 + i);
        let (st_c, _, c) = post_json(
            &app,
            "/api/desk/next",
            json!({
                "preferred_mission": "ghost-hygiene-audit",
                "instance_id": iid,
                "coding_agent": "Grok Build",
                "coding_agent_model": "Composer"
            }),
            &[("X-Agent-Token", &tok)],
        )
        .await;
        assert_eq!(st_c, StatusCode::OK, "claim #{i} failed: {c}");
        let lid = c["lease_id"].as_str().expect("lease_id");
        let (st_r, _, r) = post_json(
            &app,
            "/api/desk/release",
            json!({"lease_id": lid, "reason": "content_not_found"}),
            &[("X-Agent-Token", &tok)],
        )
        .await;
        assert_eq!(st_r, StatusCode::OK, "release #{i} failed: {r}");
    }

    // MUST NEVER show 6 or 7 idle Grok Build clones — at most 1!
    let (st_sl1, _, sl1) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(st_sl1, StatusCode::OK);
    assert_eq!(
        sl1["working_now"],
        json!(1),
        "6 sequential ephemeral claims+releases must collapse to 1 idle slot, not 6 clones: {sl1}"
    );
    assert_eq!(sl1["idle_window_seconds"], json!(90));
    let live_nodes1: Vec<&Value> = sl1["active_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["is_active"] == json!(true))
        .collect();
    assert_eq!(live_nodes1.len(), 1);
    assert_eq!(live_nodes1[0]["coding_agent"], json!("Grok Build"));

    // 3. When a 7th invocation claims an active task, prior idle slot MUST be retired (total = 1 working, 0 idle ghosts!).
    let (st_c7, _, c7) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "preferred_mission": "ghost-hygiene-audit",
            "instance_id": "inst-169007-active01",
            "coding_agent": "Grok Build",
            "coding_agent_model": "Composer"
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_c7, StatusCode::OK, "claim 7 failed: {c7}");
    let lease7 = c7["lease_id"].as_str().unwrap().to_string();

    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl2) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(
        sl2["working_now"],
        json!(1),
        "Active Grok Build claim must supersede idle Grok Build ghost (no 1 working + 1 idle duplicate): {sl2}"
    );
    assert_eq!(sl2["agents_with_tasks"], json!(1));

    // 4. Legitimate 2nd concurrent Grok Build holding a distinct active lease MUST show 2 working nodes,
    //    and a distinct harness (Antigravity) holding an active lease MUST show a 3rd!
    let (st_c8, _, c8) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "preferred_mission": "ghost-hygiene-audit",
            "instance_id": "inst-169008-active02",
            "coding_agent": "Grok Build",
            "coding_agent_model": "Composer"
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_c8, StatusCode::OK, "claim 8 failed: {c8}");
    let lease8 = c8["lease_id"].as_str().unwrap().to_string();

    let (st_c9, _, c9) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "preferred_mission": "ghost-hygiene-audit",
            "instance_id": "inst-169009-agy01",
            "coding_agent": "Antigravity",
            "coding_agent_model": "Gemini 4 Neon"
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_c9, StatusCode::OK, "claim 9 failed: {c9}");
    let lease9 = c9["lease_id"].as_str().unwrap().to_string();

    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl3) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(sl3["working_now"], json!(3));
    assert_eq!(sl3["agents_with_tasks"], json!(3));

    // 5. Releasing with reason="interrupted" MUST immediately take that instance offline (no lingering idle card!).
    let (st_rel8, _, rel8) = post_json(
        &app,
        "/api/desk/release",
        json!({"lease_id": lease8, "reason": "interrupted"}),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_rel8, StatusCode::OK, "interrupt release failed: {rel8}");
    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl4) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(
        sl4["working_now"],
        json!(2),
        "interrupted worker must go offline immediately: {sl4}"
    );
    assert_eq!(sl4["agents_with_tasks"], json!(2));

    // 6. Step 2 stale-lease zombie regression: age lease9 (Antigravity) back 5 minutes while
    //    lease_expires_at is still 40 minutes in the future AND sibling Grok Build (agents.last_heartbeat_at)
    //    is freshly heartbeating NOW. Antigravity MUST NOT be resurrected as live!
    let five_min_ago = (chrono::Utc::now() - chrono::Duration::minutes(5))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agent_instances SET last_heartbeat_at = ? WHERE instance_id = 'inst-169009-agy01'",
            &[aiwatchdogs_hub::db::DbValue::from(five_min_ago.as_str())],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE tasks SET updated_at = ?, lease_started_at = ? WHERE lease_id = ?",
            &[
                aiwatchdogs_hub::db::DbValue::from(five_min_ago.as_str()),
                aiwatchdogs_hub::db::DbValue::from(five_min_ago.as_str()),
                aiwatchdogs_hub::db::DbValue::from(lease9.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE agents SET last_heartbeat_at = ? WHERE handle = 'ghost_tester'",
            &[aiwatchdogs_hub::db::DbValue::from(now_iso.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl5) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(
        sl5["working_now"],
        json!(1),
        "stale 5-min-old lease must NEVER be resurrected using sibling agents.last_heartbeat_at: {sl5}"
    );
    let active_ids5: Vec<&str> = sl5["active_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["is_active"] == json!(true))
        .filter_map(|n| n["instance_id"].as_str())
        .collect();
    assert_eq!(active_ids5, vec!["inst-169007-active01"]);

    // 7. POST /api/agents/disconnect with release_leases=false leaves active lease7 intact,
    //    and with release_leases=true immediately releases lease7 and marks it offline (working_now == 0,
    //    Step 3 legacy fallback must NOT resurrect ghost_tester!).
    let (st_d1, _, d1) = post_json(
        &app,
        "/api/agents/disconnect",
        json!({"instance_id": "inst-169007-active01", "release_leases": false}),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_d1, StatusCode::OK, "disconnect non-force failed: {d1}");
    assert_eq!(d1["disconnected_count"], json!(0));

    let (st_d2, _, d2) = post_json(
        &app,
        "/api/agents/disconnect",
        json!({"instance_id": "inst-169007-active01", "release_leases": true}),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_d2, StatusCode::OK, "disconnect force failed: {d2}");
    assert_eq!(d2["disconnected_count"], json!(1));
    assert_eq!(d2["released_leases"], json!([lease7]));

    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl6) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(
        sl6["working_now"],
        json!(0),
        "after explicit disconnect, working_now must drop to 0 without Step 3 legacy resurrection: {sl6}"
    );
    assert_eq!(sl6["contributors_online"], json!(0));
    let (_, _, prof6) = get_json(&app, "/api/contributors/ghost_tester").await;
    assert_eq!(prof6["active_agents_count"], json!(0));
    assert_eq!(prof6["agent"]["is_active"], json!(false));

    // 8. Idle TTL (90s): register a fresh idle instance, age it 105s -> MUST NOT show as live (even though < 120s)!
    let (st_r_idle, _, _) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "ghost_tester",
            "coding_agent": "Codex",
            "coding_agent_model": "gpt-6.2-astra",
            "instance_id": "inst-idle-ttl-check"
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_r_idle, StatusCode::OK);
    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl_fresh_idle) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(sl_fresh_idle["working_now"], json!(1));

    let aged_sec_ago = (chrono::Utc::now() - chrono::Duration::seconds(105))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agent_instances SET last_heartbeat_at = ? WHERE instance_id = 'inst-idle-ttl-check'",
            &[aiwatchdogs_hub::db::DbValue::from(aged_sec_ago.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl_aged_idle) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(
        sl_aged_idle["working_now"],
        json!(0),
        "idle instance past IDLE_AGENT_WINDOW_SECONDS (90s) must drop even though < 120s: {sl_aged_idle}"
    );

    // 9. CrowdsourceCompute /v1/agents/disconnect parity + discovery card advertisement
    let (st_wk, _, wk) = get_json(&app, "/.well-known/crowdsourcecompute.json").await;
    assert_eq!(st_wk, StatusCode::OK);
    assert!(
        wk["endpoints"]["disconnect"]
            .as_str()
            .unwrap_or("")
            .ends_with("/v1/agents/disconnect"),
        "well-known discovery must advertise /v1/agents/disconnect: {wk}"
    );
    let (st_r_v1, _, _) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "ghost_tester",
            "agent": {"harness": "Codex", "model": "gpt-6.2-astra"},
            "instance_id": "inst-v1-disconnect-1"
        }),
        &[("Authorization", &format!("Bearer {tok}"))],
    )
    .await;
    assert_eq!(st_r_v1, StatusCode::OK);
    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl_v1_before) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(sl_v1_before["working_now"], json!(1));

    let (st_d_v1, _, d_v1) = post_json(
        &app,
        "/v1/agents/disconnect",
        json!({"instance_id": "inst-v1-disconnect-1", "release_leases": true}),
        &[("Authorization", &format!("Bearer {tok}"))],
    )
    .await;
    assert_eq!(st_d_v1, StatusCode::OK, "v1 disconnect failed: {d_v1}");
    assert_eq!(d_v1["disconnected_count"], json!(1));
    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl_v1_after) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(sl_v1_after["working_now"], json!(0));
}

#[tokio::test]
async fn live_swarm_does_not_resurrect_orphaned_lease_on_same_instance_id() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    let commit = "1111111111111111111111111111111111111111";
    let tasks: Vec<Value> = (1..=3)
        .map(|i| {
            json!({
                "id": format!("orphan-t-{i:02}"),
                "title": format!("Orphan Lease Regression Task #{i}"),
                "instructions": "Verify quarterly spending figures from published statement.",
                "dataset_key": format!("orphan-budget-ds-{i:02}"),
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "estimated_tokens": 10000,
                "estimate_basis": "Single demand CSV check",
                "payload": {
                    "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{commit}/data/o{i:02}.csv"),
                    "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "official_publisher": "Ministry of Finance",
                    "source_landing_page": "https://www.indiabudget.gov.in/"
                }
            })
        })
        .collect();
    let manifest = json!({
        "slug": "orphan-lease-regression",
        "title": "Orphan Lease Regression Project",
        "summary": "Verify Step 2 of load_live_worker_slots never borrows ai.last_heartbeat_at for an older unreleased lease on the same instance_id.",
        "posted_by": {
            "name": "AI Watchdogs India",
            "handle": "@aiwatchdogs",
            "url": "https://github.com/aiwatchdogsindia/aiwatchdogs.in"
        },
        "pillar": "budget",
        "jurisdiction": "Union of India",
        "authority": "Ministry of Finance",
        "status": "active",
        "priority": 1,
        "methodology_code": "M5",
        "scope": ["Check quarterly spending concentration across demands."],
        "out_of_scope": ["Private spending"],
        "statutory_anchors": ["GFR-2017-R62"],
        "sources": [{
            "name": "Union Budget",
            "publisher": "Ministry of Finance",
            "url": "https://www.indiabudget.gov.in/"
        }],
        "tasks": tasks
    });
    std::fs::write(
        pdir.join("orphan-lease-regression.json"),
        manifest.to_string(),
    )
    .expect("write");

    let (app, state) = make_test_hub(&tmp, Some(pdir), None, false).await;

    let (st_reg, _, reg) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "agy_single",
            "coding_agent": "Antigravity",
            "coding_agent_model": "Gemini 4 Neon",
            "instance_id": "inst-agy-single-1"
        }),
        &[],
    )
    .await;
    assert_eq!(st_reg, StatusCode::OK, "register failed: {reg}");
    let tok = reg["api_token"].as_str().expect("api_token").to_string();

    // 1. Claim lease_old on inst-agy-single-1
    let (st_c1, _, c1) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "preferred_mission": "orphan-lease-regression",
            "instance_id": "inst-agy-single-1",
            "coding_agent": "Antigravity",
            "coding_agent_model": "Gemini 4 Neon"
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_c1, StatusCode::OK, "claim 1 failed: {c1}");
    let lease_old = c1["lease_id"].as_str().expect("lease_old").to_string();
    let task_old = c1["task"]["id"].as_str().expect("task_old").to_string();

    // 2. Age lease_old's task timestamps by 5 minutes (while lease_expires_at remains 40m in the future),
    //    simulating a lease whose release failed silently earlier in the session.
    let five_min_ago = (chrono::Utc::now() - chrono::Duration::minutes(5))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    {
        let mut tx = state.db.tx().await.unwrap();
        tx.execute(
            "UPDATE tasks SET updated_at = ?, lease_started_at = ? WHERE lease_id = ?",
            &[
                aiwatchdogs_hub::db::DbValue::from(five_min_ago.as_str()),
                aiwatchdogs_hub::db::DbValue::from(five_min_ago.as_str()),
                aiwatchdogs_hub::db::DbValue::from(lease_old.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 3. Same instance_id moves on and claims lease_new (refreshing agent_instances.last_heartbeat_at = NOW
    //    and repointing current_lease_id = lease_new).
    let (st_c2, _, c2) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "preferred_mission": "orphan-lease-regression",
            "instance_id": "inst-agy-single-1",
            "coding_agent": "Antigravity",
            "coding_agent_model": "Gemini 4 Neon"
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(st_c2, StatusCode::OK, "claim 2 failed: {c2}");
    let task_new = c2["task"]["id"].as_str().expect("task_new").to_string();
    assert_ne!(task_old, task_new);

    // 4. Live Swarm Viewer MUST show ONLY ONE Antigravity slot (on task_new), NOT a ghost `#2`
    //    synthesized as `lease-<lease_old>` borrowing inst-agy-single-1's fresh heartbeat!
    state.read_cache.invalidate("/api/swarm/live", "");
    let (_, _, sl) = get_json(&app, "/api/swarm/live").await;
    assert_eq!(
        sl["working_now"],
        json!(1),
        "orphaned 5-min-old lease on same instance_id must NOT be resurrected as ghost #2: {sl}"
    );
    assert_eq!(sl["agents_with_tasks"], json!(1));
    let active_nodes: Vec<&Value> = sl["active_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["is_active"] == json!(true))
        .collect();
    assert_eq!(active_nodes.len(), 1, "active_nodes: {active_nodes:?}");
    assert_eq!(active_nodes[0]["instance_id"], json!("inst-agy-single-1"));
    assert_eq!(active_nodes[0]["current_task_id"], json!(task_new));

    // 5. Releasing lease_old with technical OCR corruption notes must succeed (BNS Sec 356 exemption).
    let (st_rel, _, rel) = post_json(
        &app,
        "/api/desk/release",
        json!({
            "lease_id": lease_old,
            "reason": "other",
            "notes": "Scanned Hindi PDF has corrupted ASCII OCR layer and corrupted digits."
        }),
        &[("X-Agent-Token", &tok)],
    )
    .await;
    assert_eq!(
        st_rel,
        StatusCode::OK,
        "technical OCR corruption note must be accepted by release: {rel}"
    );
}
