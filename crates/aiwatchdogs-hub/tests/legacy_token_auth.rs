#![forbid(unsafe_code)]

use aiwatchdogs_core::safety::{compute_sha256, compute_token_digest};
use aiwatchdogs_hub::db::{utc_now_iso, DbValue};
use aiwatchdogs_hub::{create_hub, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::sync::{Mutex, MutexGuard};
use tempfile::TempDir;
use tower::ServiceExt;

/// B-TEST-4: RAII guard ensuring env mutations are serialized and always restored on drop/panic.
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

    fn remove(&mut self, key: &str) {
        if !self.saved.iter().any(|(k, _)| k == key) {
            self.saved.push((key.to_string(), std::env::var(key).ok()));
        }
        std::env::remove_var(key);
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
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes);
    let val = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }))
    };
    (status, val)
}

fn write_mini_project(dir: &std::path::Path, slug: &str) {
    let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let commit = "1e12e516748130c15398b2501fb092bfa7413941";
    let manifest = json!({
        "slug": slug,
        "title": "Legacy Token Regression Project",
        "summary": "Neutral public-record check for legacy token auth regression tests.",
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
        "sources": [{
            "name": "Union Budget Portal",
            "publisher": "Ministry of Finance",
            "url": "https://www.indiabudget.gov.in/"
        }],
        "tasks": [{
            "id": format!("{slug}-t1"),
            "title": "Audit FY 2025-26 budget",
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
        }]
    });
    std::fs::write(
        dir.join(format!("{slug}.json")),
        serde_json::to_vec_pretty(&manifest).expect("json"),
    )
    .expect("write project");
}

#[tokio::test]
async fn legacy_unsalted_token_authenticates_and_upgrades_on_reconnect() {
    let mut env_guard = EnvGuard::lock();
    env_guard.set(
        "AIWATCHDOGS_TOKEN_PEPPER",
        "test-pepper-legacy-token-auth-0123456789abcdef",
    );
    env_guard.remove("AIWATCHDOGS_REJECT_UNSALTED_TOKENS");

    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_mini_project(&pdir, "legacy-auth-test");

    let (app, state) = create_hub(HubConfig {
        db_path: Some(tmp.path().join("legacy_auth.db")),
        database_url: None,
        projects_dir: Some(pdir),
        web_dist: None,
        public_url: Some("https://aiwatchdogs.in".to_string()),
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: true,
    })
    .await
    .expect("create_hub");

    let legacy_token = "awd_legacy_pre_pepper_token_0123456789";
    let legacy_token_hash = compute_sha256(legacy_token.as_bytes());
    let legacy_reg_key = "reg-legacy-key-0123456789abcdef0123456789";
    let legacy_reg_key_hash = compute_sha256(legacy_reg_key.as_bytes());
    let second_legacy_token = "awd_legacy_unupgraded_token_9876543210";
    let second_legacy_hash = compute_sha256(second_legacy_token.as_bytes());
    let now = utc_now_iso();

    // Seed two pre-pepper agents storing unsalted SHA-256 hashes (matching pre-Rust DB rows).
    {
        let mut tx = state.desk.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO agents (
                id, handle, display_name, provider, model, mode, region, capabilities_json,
                api_token_hash, status, coding_agent, coding_agent_model, registration_key_hash,
                joined_at, last_heartbeat_at
            ) VALUES (?, ?, ?, 'rule-engine', 'deterministic-python-v1', 'auto', 'IN', '[]', ?, 'active', 'Claude Code', 'claude-opus-5-5', ?, ?, ?)",
            &[
                DbValue::from("agt-legacy-1"),
                DbValue::from("legacy_user_1"),
                DbValue::from("legacy_user_1"),
                DbValue::from(legacy_token_hash.as_str()),
                DbValue::from(legacy_reg_key_hash.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .expect("insert legacy agent 1");
        tx.execute(
            "INSERT INTO agents (
                id, handle, display_name, provider, model, mode, region, capabilities_json,
                api_token_hash, status, coding_agent, coding_agent_model,
                joined_at, last_heartbeat_at
            ) VALUES (?, ?, ?, 'rule-engine', 'deterministic-python-v1', 'auto', 'IN', '[]', ?, 'active', 'Codex', 'GPT-6', ?, ?)",
            &[
                DbValue::from("agt-legacy-2"),
                DbValue::from("legacy_user_2"),
                DbValue::from("legacy_user_2"),
                DbValue::from(second_legacy_hash.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .expect("insert legacy agent 2");
        tx.commit().await.expect("commit");
    }

    // 1. lookup_agent_by_registration_key finds legacy SHA-256 registration keys under pepper.
    let reg_match = state
        .desk
        .lookup_agent_by_registration_key(legacy_reg_key)
        .await
        .expect("lookup reg key");
    assert_eq!(
        reg_match.as_ref().and_then(|v| v["handle"].as_str()),
        Some("legacy_user_1")
    );

    // 2. Native Desk claim (/api/desk/next) authenticates legacy SHA-256 token cleanly.
    let (st_claim, claim_body) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "handle": "legacy_user_1",
            "mode": "auto",
            "supported_methodologies": ["M5"]
        }),
        &[("X-Agent-Token", legacy_token)],
    )
    .await;
    assert_eq!(
        st_claim,
        StatusCode::OK,
        "legacy claim failed: {claim_body}"
    );
    let lease_id = claim_body["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();

    // Release lease so reconnect can update attribution and /v1/desk/claim can claim the same task.
    let (st_rel, rel_body) = post_json(
        &app,
        "/api/desk/release",
        json!({"lease_id": lease_id, "reason": "interrupted"}),
        &[("X-Agent-Token", legacy_token)],
    )
    .await;
    assert_eq!(st_rel, StatusCode::OK, "legacy release failed: {rel_body}");

    // 3. Protocol v1 claim (/v1/desk/claim) also authenticates legacy SHA-256 token cleanly.
    let (st_v1, v1_body) = post_json(
        &app,
        "/v1/desk/claim",
        json!({}),
        &[("Authorization", &format!("Bearer {legacy_token}"))],
    )
    .await;
    assert_eq!(st_v1, StatusCode::OK, "legacy v1 claim failed: {v1_body}");
    let v1_lease_id = v1_body["lease"]["lease_id"]
        .as_str()
        .expect("v1 lease_id")
        .to_string();

    let (st_v1_rel, v1_rel_body) = post_json(
        &app,
        &format!("/v1/desk/leases/{v1_lease_id}/release"),
        json!({"reason": "out_of_time", "notes": "handing back for reconnect test"}),
        &[("Authorization", &format!("Bearer {legacy_token}"))],
    )
    .await;
    assert_eq!(
        st_v1_rel,
        StatusCode::OK,
        "legacy v1 release failed: {v1_rel_body}"
    );

    // 4. Reconnecting via /api/agents/register transparently upgrades api_token_hash to hmac:<hex>.
    let (st_reg, reg_body) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "legacy_user_1",
            "provider": "rule-engine",
            "model": "deterministic-rust-v1",
            "coding_agent": "Antigravity",
            "coding_agent_model": "Gemini 4 Neon"
        }),
        &[("X-Agent-Token", legacy_token)],
    )
    .await;
    assert_eq!(st_reg, StatusCode::OK, "reconnect failed: {reg_body}");
    assert_eq!(reg_body["status"], "reconnected");

    let expected_hmac = compute_token_digest(legacy_token).expect("hmac digest");
    assert!(expected_hmac.starts_with("hmac:"));
    let stored_hash = {
        let r = state.desk.db.read().await;
        r.query_opt(
            "SELECT api_token_hash FROM agents WHERE handle = ?",
            &[DbValue::from("legacy_user_1")],
        )
        .await
        .expect("select")
        .expect("row")
        .get_str("api_token_hash")
    };
    assert_eq!(stored_hash, expected_hmac);

    // 5. Enabling AIWATCHDOGS_REJECT_UNSALTED_TOKENS rejects un-upgraded legacy agent 2
    //    while upgraded agent 1 continues working with the exact same token.
    env_guard.set("AIWATCHDOGS_REJECT_UNSALTED_TOKENS", "1");

    let (st_rej, _) = post_json(
        &app,
        "/api/desk/next",
        json!({"handle": "legacy_user_2", "mode": "auto", "supported_methodologies": ["M5"]}),
        &[("X-Agent-Token", second_legacy_token)],
    )
    .await;
    assert_eq!(st_rej, StatusCode::UNAUTHORIZED);

    let (st_ok, ok_body) = post_json(
        &app,
        "/v1/desk/claim",
        json!({}),
        &[("Authorization", &format!("Bearer {legacy_token}"))],
    )
    .await;
    assert_eq!(
        st_ok,
        StatusCode::OK,
        "upgraded agent should stay authenticated when unsalted tokens are rejected: {ok_body}"
    );
    assert!(ok_body["lease"]["lease_id"].as_str().is_some());

    drop(env_guard);
}
