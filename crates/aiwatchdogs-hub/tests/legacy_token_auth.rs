#![forbid(unsafe_code)]

mod common;
use common::EnvGuard;

use aiwatchdogs_core::safety::{compute_sha256, compute_token_digest};
use aiwatchdogs_hub::db::{utc_now_iso, DbValue};
use aiwatchdogs_hub::{create_hub, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

async fn post_json_with_headers(
    app: &Router,
    uri: &str,
    body: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Value) {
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
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes);
    let val = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }))
    };
    (status, headers, val)
}

async fn post_json(
    app: &Router,
    uri: &str,
    body: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let (status, _, val) = post_json_with_headers(app, uri, body, extra_headers).await;
    (status, val)
}

/// Issue #192: Bodyless POST with NO `Content-Type` header (exact `crowdsourcecompute rotate-token` wire format).
async fn post_empty_with_headers(
    app: &Router,
    uri: &str,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(Method::POST).uri(uri);
    for &(k, v) in extra_headers {
        builder = builder.header(k, v);
    }
    let req = builder.body(Body::empty()).expect("build bodyless POST");
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes);
    let val = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }))
    };
    (status, headers, val)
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
    let mut env_guard = EnvGuard::write().await;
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
        json!({"reason": "interrupted", "notes": "handing back for reconnect test"}),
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

fn write_mini_r1_project(dir: &std::path::Path, slug: &str, expected_sha: &str) {
    let manifest = json!({
        "slug": slug,
        "title": "R1 Extraction Regression Project",
        "summary": "Neutral public-record check for R1 extraction submit and strict-production legacy token migration.",
        "posted_by": {
            "name": "Civic Watch",
            "handle": "@civic_watch",
            "url": "https://github.com/aiwatchdogsindia"
        },
        "pillar": "procurement",
        "jurisdiction": "Jharkhand",
        "authority": "District Administration",
        "status": "active",
        "priority": 1,
        "methodology_code": "R1",
        "scope": ["Extract published tender tables verbatim"],
        "out_of_scope": ["Private unaudited data"],
        "statutory_anchors": ["GFR-2017-R149"],
        "sources": [{
            "name": "District Tenders Portal",
            "publisher": "District Administration",
            "url": "https://jamshedpur.nic.in/notice_category/tenders/"
        }],
        "tasks": [{
            "id": format!("{slug}-r1-t1"),
            "type": "extract_data",
            "title": "Read district tender notice",
            "instructions": "Extract tender rows with amounts verbatim.",
            "dataset_key": format!("{slug}-ds1"),
            "financial_quantity_type": "budget_and_treasury_expenditure",
            "estimated_tokens": 250000,
            "estimate_basis": "Stage 2 AI reading task",
            "payload": {
                "retrieval_url": "https://cdn.s3waas.gov.in/example/tender.pdf",
                "expected_sha256": expected_sha,
                "official_publisher": "District Administration",
                "source_landing_page": "https://jamshedpur.nic.in/notice_category/tenders/",
                "context": {
                    "reading": {
                        "document_type": "district_tender_value_table",
                        "page_count": 3,
                        "min_rows": 2
                    }
                }
            }
        }]
    });
    std::fs::write(
        dir.join(format!("{slug}.json")),
        serde_json::to_vec_pretty(&manifest).expect("json"),
    )
    .expect("write r1 project");
}

#[tokio::test]
async fn strict_production_migration_mode_unblocks_legacy_uuid_tokens_and_r1_submit_without_usage()
{
    let mut env_guard = EnvGuard::write().await;
    env_guard.set("VERCEL", "1");
    env_guard.set("VERCEL_ENV", "production");
    env_guard.set("AIWATCHDOGS_ALLOW_EPHEMERAL_SQLITE", "1");
    env_guard.set(
        "AIWATCHDOGS_TOKEN_PEPPER",
        "prod-pepper-strict-migration-0123456789abcdef",
    );
    env_guard.set(
        "AIWATCHDOGS_IP_HASH_SECRET",
        "prod-ip-hash-strict-migration-0123456789abcdef",
    );
    env_guard.set(
        "AIWATCHDOGS_VOTE_SALT",
        "prod-vote-salt-strict-migration-0123456789abcdef",
    );
    env_guard.remove("AIWATCHDOGS_REJECT_UNSALTED_TOKENS");
    env_guard.remove("AIWATCHDOGS_ALLOW_UNSALTED_TOKENS");

    let doc_sha = "d0bd7d9d4188e1c1d541c7f50d4014c2dc01180d22d847b788aed0d35daf8631";
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_mini_r1_project(&pdir, "r1-migration-test", doc_sha);

    let (app, state) = create_hub(HubConfig {
        db_path: Some(tmp.path().join("strict_prod_migration.db")),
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

    // Pre-migration UUID tokens (like legacy Python hub credentials) stored as unsalted SHA-256.
    let legacy_uuid_a = "11111111-2222-4333-8444-555555555555";
    let legacy_uuid_b = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let now = utc_now_iso();
    {
        let mut tx = state.desk.db.tx().await.expect("tx");
        for (id, handle, tok, harness, model) in [
            (
                "agt-legacy-prod-a",
                "legacy_prod_a",
                legacy_uuid_a,
                "Antigravity",
                "Gemini 4 Hydrogen",
            ),
            (
                "agt-legacy-prod-b",
                "legacy_prod_b",
                legacy_uuid_b,
                "Claude Code",
                "claude-opus-5-5",
            ),
        ] {
            let legacy_hash = compute_sha256(tok.as_bytes());
            tx.execute(
                "INSERT INTO agents (
                    id, handle, display_name, provider, model, mode, region, capabilities_json,
                    api_token_hash, status, coding_agent, coding_agent_model,
                    joined_at, last_heartbeat_at
                ) VALUES (?, ?, ?, 'rule-engine', 'deterministic-python-v1', 'auto', 'IN', '[]', ?, 'active', ?, ?, ?, ?)",
                &[
                    DbValue::from(id),
                    DbValue::from(handle),
                    DbValue::from(handle),
                    DbValue::from(legacy_hash.as_str()),
                    DbValue::from(harness),
                    DbValue::from(model),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
            .expect("insert pre-migration agent");
        }
        tx.commit().await.expect("commit");
    }

    // 1. Strict production without AIWATCHDOGS_ALLOW_UNSALTED_TOKENS=1 rejects legacy UUID tokens.
    let (st_locked_claim, _) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "r1-migration-test"}),
        &[("Authorization", &format!("Bearer {legacy_uuid_a}"))],
    )
    .await;
    assert_eq!(st_locked_claim, StatusCode::UNAUTHORIZED);

    // Supplying a rejected token returns 401 Unauthorized, while omitting a token returns 409 Conflict.
    let (st_locked_reg, _) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "legacy_prod_a",
            "agent": {"harness": "Antigravity", "model": "Gemini 4 Hydrogen"}
        }),
        &[("Authorization", &format!("Bearer {legacy_uuid_a}"))],
    )
    .await;
    assert_eq!(st_locked_reg, StatusCode::UNAUTHORIZED);

    let (st_missing_tok_reg, _) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "legacy_prod_a",
            "agent": {"harness": "Antigravity", "model": "Gemini 4 Hydrogen"}
        }),
        &[],
    )
    .await;
    assert_eq!(st_missing_tok_reg, StatusCode::CONFLICT);

    // 2. Enabling AIWATCHDOGS_ALLOW_UNSALTED_TOKENS=1 lets legacy UUID tokens reconnect on /v1/agents/register
    //    and transparently upgrades api_token_hash to hmac:<hex> in place (Issue #192).
    env_guard.set("AIWATCHDOGS_ALLOW_UNSALTED_TOKENS", "1");

    let (st_reconn, reconn_body) = post_json(
        &app,
        "/v1/agents/register",
        json!({
            "handle": "legacy_prod_a",
            "agent": {"harness": "Antigravity", "model": "Gemini 4 Hydrogen"}
        }),
        &[("Authorization", &format!("Bearer {legacy_uuid_a}"))],
    )
    .await;
    assert_eq!(
        st_reconn,
        StatusCode::OK,
        "legacy reconnect under migration opt-in failed: {reconn_body}"
    );
    assert_eq!(reconn_body["reconnected"], json!(true));
    assert_eq!(reconn_body["api_token"], json!(legacy_uuid_a));

    let expected_hmac_a = compute_token_digest(legacy_uuid_a).expect("hmac digest");
    assert!(expected_hmac_a.starts_with("hmac:"));
    let stored_hash_a = {
        let r = state.desk.db.read().await;
        r.query_opt(
            "SELECT api_token_hash FROM agents WHERE handle = ?",
            &[DbValue::from("legacy_prod_a")],
        )
        .await
        .expect("select")
        .expect("row")
        .get_str("api_token_hash")
    };
    assert_eq!(stored_hash_a, expected_hmac_a);

    // 3. Agent B can directly rotate its legacy UUID token to a fresh awd_... token via bodyless
    //    POST /v1/agents/rotate-token (exact `crowdsourcecompute rotate-token` wire format).
    let (st_rot, rot_hdrs, rot_body) = post_empty_with_headers(
        &app,
        "/v1/agents/rotate-token",
        &[
            ("Authorization", &format!("Bearer {legacy_uuid_b}")),
            ("X-CrowdsourceCompute-Version", "1.2.1"),
        ],
    )
    .await;
    assert_eq!(st_rot, StatusCode::OK, "legacy rotate failed: {rot_body}");
    assert_eq!(
        rot_hdrs
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let rotated_token_b = rot_body["api_token"]
        .as_str()
        .expect("rotated api_token")
        .to_string();
    assert!(
        rotated_token_b.starts_with("awd_"),
        "expected awd_ prefix after rotate-token, got {rotated_token_b}"
    );

    // 4. Returning to strict production (removing AIWATCHDOGS_ALLOW_UNSALTED_TOKENS) keeps BOTH
    //    upgraded agent A and rotated agent B authenticated!
    env_guard.remove("AIWATCHDOGS_ALLOW_UNSALTED_TOKENS");

    let (st_claim_a, claim_a) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "r1-migration-test"}),
        &[("Authorization", &format!("Bearer {legacy_uuid_a}"))],
    )
    .await;
    assert_eq!(
        st_claim_a,
        StatusCode::OK,
        "upgraded agent A should stay authenticated in strict prod: {claim_a}"
    );
    let lease_id = claim_a["lease"]["lease_id"]
        .as_str()
        .unwrap_or_else(|| panic!("missing lease_id in claim_a: {claim_a}"))
        .to_string();

    // 5. Issue #193 regression: POST /v1/desk/leases/{id}/submit for R1 extraction WITHOUT `usage`
    //    (`spent_tokens = None` -> DbValue::NullInt in `COALESCE(?, reported_tokens)`) settles cleanly!
    let (st_sub, sub_body) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/submit"),
        json!({
            "outcome": "extraction",
            "artifact": {
                "document_sha256": doc_sha,
                "source_url": "https://cdn.s3waas.gov.in/example/tender.pdf",
                "summary": "Extracted two tender rows verbatim from the published PDF notice.",
                "benign_explanations": [
                    "Standard district work tender estimates published prior to bid evaluation."
                ],
                "rows": [
                    {
                        "label": "PCC Road Construction Ward 1",
                        "entity_name": "BDO Chakulia",
                        "amount_printed": "4,50,000",
                        "unit": "rupees",
                        "amount_inr": 450000
                    },
                    {
                        "label": "Culvert Repair Ward 2",
                        "entity_name": "BDO Chakulia",
                        "amount_printed": "3,25,000",
                        "unit": "rupees",
                        "amount_inr": 325000
                    }
                ]
            }
        }),
        &[("Authorization", &format!("Bearer {legacy_uuid_a}"))],
    )
    .await;
    assert_eq!(
        st_sub,
        StatusCode::OK,
        "v1 R1 extraction submit without usage failed: {sub_body}"
    );
    assert_eq!(sub_body["status"], json!("completed"));

    // Verify rotated agent B can claim the spawned second independent R1 reading in strict prod.
    let (st_claim_b, claim_b) = post_json(
        &app,
        "/v1/desk/claim",
        json!({"project": "r1-migration-test"}),
        &[("Authorization", &format!("Bearer {rotated_token_b}"))],
    )
    .await;
    assert_eq!(
        st_claim_b,
        StatusCode::OK,
        "rotated agent B should claim spawned R1-r2 in strict prod: {claim_b}"
    );

    drop(env_guard);
}

#[tokio::test]
async fn issue_192_bearer_routes_bodyless_rotate_recovery_and_admin_reset() {
    let mut env_guard = EnvGuard::write().await;
    let admin_secret = "test-admin-secret-issue-192-0123456789abcdef";
    env_guard.set(
        "AIWATCHDOGS_TOKEN_PEPPER",
        "test-pepper-issue-192-0123456789abcdef",
    );
    env_guard.set("AIWATCHDOGS_ADMIN_SECRET", admin_secret);
    env_guard.remove("AIWATCHDOGS_REJECT_UNSALTED_TOKENS");
    env_guard.remove("AIWATCHDOGS_ALLOW_UNSALTED_TOKENS");

    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_mini_project(&pdir, "issue-192-test");

    let (app, state) = create_hub(HubConfig {
        db_path: Some(tmp.path().join("issue_192.db")),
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

    // Seed one unverified agent and one GitHub-verified agent.
    let unverified_tok = "awd_issue192_unverified_tok_0123456789";
    let verified_tok = "awd_issue192_verified_tok_9876543210";
    let unverified_hash = compute_token_digest(unverified_tok).expect("digest");
    let verified_hash = compute_token_digest(verified_tok).expect("digest");
    let now = utc_now_iso();
    {
        let mut tx = state.desk.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO agents (
                id, handle, display_name, provider, model, mode, region, capabilities_json,
                api_token_hash, status, coding_agent, coding_agent_model, github_verified,
                joined_at, last_heartbeat_at
            ) VALUES (?, ?, ?, 'rule-engine', 'deterministic-rust-v1', 'auto', 'IN', '[]', ?, 'active', 'Claude Code', 'claude-opus-4-6', 0, ?, ?)",
            &[
                DbValue::from("agt-192-unver"),
                DbValue::from("unverified_192"),
                DbValue::from("unverified_192"),
                DbValue::from(unverified_hash.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .expect("insert unverified agent");
        tx.execute(
            "INSERT INTO agents (
                id, handle, display_name, provider, model, mode, region, capabilities_json,
                api_token_hash, status, coding_agent, coding_agent_model,
                github_verified, github_user_id, github_verified_at,
                joined_at, last_heartbeat_at
            ) VALUES (?, ?, ?, 'rule-engine', 'deterministic-rust-v1', 'auto', 'IN', '[]', ?, 'active', 'Antigravity', 'Gemini 4 Hydrogen', 1, '987654321', ?, ?, ?)",
            &[
                DbValue::from("agt-192-ver"),
                DbValue::from("verified_192"),
                DbValue::from("verified_192"),
                DbValue::from(verified_hash.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .expect("insert verified agent");
        tx.commit().await.expect("commit");
    }

    // 1. Wrong token reconnect returns 401, while missing token returns 409 (both /api and /v1).
    let (st_api_wrong, _) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "verified_192",
            "provider": "rule-engine",
            "model": "deterministic-rust-v1",
            "coding_agent": "Antigravity",
            "coding_agent_model": "Gemini 4 Hydrogen"
        }),
        &[("Authorization", "Bearer awd_wrong_token_value")],
    )
    .await;
    assert_eq!(st_api_wrong, StatusCode::UNAUTHORIZED);

    let (st_api_missing, _) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "verified_192",
            "provider": "rule-engine",
            "model": "deterministic-rust-v1",
            "coding_agent": "Antigravity",
            "coding_agent_model": "Gemini 4 Hydrogen"
        }),
        &[],
    )
    .await;
    assert_eq!(st_api_missing, StatusCode::CONFLICT);

    // 2. Authorization: Bearer works on /api/desk/next, /api/desk/release, and /api/agents/rotate-token.
    let (st_next, next_body) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "handle": "verified_192",
            "mode": "auto",
            "supported_methodologies": ["M5"]
        }),
        &[("Authorization", &format!("Bearer {verified_tok}"))],
    )
    .await;
    assert_eq!(
        st_next,
        StatusCode::OK,
        "Bearer /api/desk/next failed: {next_body}"
    );
    let lease_id = next_body["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();

    let (st_rel, rel_body) = post_json(
        &app,
        "/api/desk/release",
        json!({"lease_id": lease_id, "reason": "interrupted"}),
        &[("Authorization", &format!("Bearer {verified_tok}"))],
    )
    .await;
    assert_eq!(
        st_rel,
        StatusCode::OK,
        "Bearer /api/desk/release failed: {rel_body}"
    );

    let (st_api_rot, api_rot_hdrs, api_rot_body) = post_empty_with_headers(
        &app,
        "/api/agents/rotate-token",
        &[("Authorization", &format!("Bearer {verified_tok}"))],
    )
    .await;
    assert_eq!(
        st_api_rot,
        StatusCode::OK,
        "Bearer /api/agents/rotate-token failed: {api_rot_body}"
    );
    assert_eq!(
        api_rot_hdrs
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let rotated_v1_in = api_rot_body["api_token"]
        .as_str()
        .expect("api_token")
        .to_string();
    assert!(rotated_v1_in.starts_with("awd_"));

    // 3. Bodyless POST /v1/agents/rotate-token (no body, no Content-Type) works end-to-end.
    let (st_v1_rot, v1_rot_hdrs, v1_rot_body) = post_empty_with_headers(
        &app,
        "/v1/agents/rotate-token",
        &[
            ("Authorization", &format!("Bearer {rotated_v1_in}")),
            ("X-CrowdsourceCompute-Version", "1.2.1"),
        ],
    )
    .await;
    assert_eq!(
        st_v1_rot,
        StatusCode::OK,
        "bodyless /v1/agents/rotate-token failed: {v1_rot_body}"
    );
    assert_eq!(
        v1_rot_hdrs
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let pre_admin_tok = v1_rot_body["api_token"]
        .as_str()
        .expect("rotated api_token")
        .to_string();
    assert!(pre_admin_tok.starts_with("awd_"));

    // 4. Self-service recovery challenge: 403 for unverified, 200 + no-store + reuse across /api and /v1 for verified.
    let (st_unver_rec, _, _) = post_json_with_headers(
        &app,
        "/api/agents/recover/challenge",
        json!({"handle": "unverified_192"}),
        &[],
    )
    .await;
    assert_eq!(st_unver_rec, StatusCode::FORBIDDEN);

    let (st_rec_api, rec_api_hdrs, rec_api_body) = post_json_with_headers(
        &app,
        "/api/agents/recover/challenge",
        json!({"handle": "verified_192"}),
        &[],
    )
    .await;
    assert_eq!(
        st_rec_api,
        StatusCode::OK,
        "recover challenge /api failed: {rec_api_body}"
    );
    assert_eq!(
        rec_api_hdrs
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(rec_api_body["method"], json!("github_gist_recovery"));
    let chal_1 = rec_api_body["challenge_token"]
        .as_str()
        .expect("challenge_token")
        .to_string();
    let sec_1 = rec_api_body["recovery_secret"]
        .as_str()
        .expect("recovery_secret")
        .to_string();
    assert!(
        chal_1.starts_with("aiwatchdogs-recover-verified_192-"),
        "unexpected challenge_token format: {chal_1}"
    );
    assert!(
        sec_1.starts_with("awd_rec_") && sec_1.len() >= 32,
        "unexpected recovery_secret format: {sec_1}"
    );

    let (st_rec_v1, rec_v1_hdrs, rec_v1_body) = post_json_with_headers(
        &app,
        "/v1/agents/recover/challenge",
        json!({"handle": "verified_192"}),
        &[("X-CrowdsourceCompute-Version", "1.2.1")],
    )
    .await;
    assert_eq!(
        st_rec_v1,
        StatusCode::OK,
        "recover challenge /v1 failed: {rec_v1_body}"
    );
    assert_eq!(
        rec_v1_hdrs
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(rec_v1_hdrs.contains_key("x-crowdsourcecompute-protocol"));
    let chal_2 = rec_v1_body["challenge_token"]
        .as_str()
        .expect("challenge_token 2")
        .to_string();
    let sec_2 = rec_v1_body["recovery_secret"]
        .as_str()
        .expect("recovery_secret 2")
        .to_string();
    assert!(sec_2.starts_with("awd_rec_") && sec_2.len() >= 32);
    assert_ne!(
        sec_1, sec_2,
        "each /recover/challenge call must issue a distinct private recovery_secret"
    );
    assert_ne!(
        chal_1, chal_2,
        "challenge_token must bind uniquely to each recovery_secret"
    );
    // Both challenge tokens must share the same persisted server_nonce prefix (anti-clobbering DoS).
    let nonce_prefix_1 = chal_1
        .rsplit_once('-')
        .map(|(p, _)| p)
        .expect("nonce prefix 1");
    let nonce_prefix_2 = chal_2
        .rsplit_once('-')
        .map(|(p, _)| p)
        .expect("nonce prefix 2");
    assert_eq!(
        nonce_prefix_1, nonce_prefix_2,
        "unexpired server_nonce must be reused across /challenge calls without clobbering"
    );

    // /recover/confirm must fail fast (422) when recovery_secret is missing or malformed BEFORE network I/O.
    let (st_confirm_missing_sec, _, _) = post_json_with_headers(
        &app,
        "/api/agents/recover/confirm",
        json!({
            "handle": "verified_192",
            "gist_url": "https://gist.github.com/verified_192/abcdef0123456789"
        }),
        &[],
    )
    .await;
    assert_eq!(st_confirm_missing_sec, StatusCode::UNPROCESSABLE_ENTITY);

    let (st_confirm_bad_sec_v1, _, _) = post_json_with_headers(
        &app,
        "/v1/agents/recover/confirm",
        json!({
            "handle": "verified_192",
            "gist_url": "https://gist.github.com/verified_192/abcdef0123456789",
            "recovery_secret": "short"
        }),
        &[("X-CrowdsourceCompute-Version", "1.2.1")],
    )
    .await;
    assert_eq!(st_confirm_bad_sec_v1, StatusCode::UNPROCESSABLE_ENTITY);

    // 5. Admin token reset: 401 when unauthorized, 200 + no-store when authorized, invalidates old token & issues working awd_ token.
    let (st_adm_unauth, _, _) = post_empty_with_headers(
        &app,
        "/api/admin/agents/verified_192/reset-token",
        &[("Authorization", "Bearer wrong-admin-secret")],
    )
    .await;
    assert_eq!(st_adm_unauth, StatusCode::UNAUTHORIZED);

    let (st_adm_ok, adm_hdrs, adm_body) = post_empty_with_headers(
        &app,
        "/api/admin/agents/verified_192/reset-token",
        &[("Authorization", &format!("Bearer {admin_secret}"))],
    )
    .await;
    assert_eq!(
        st_adm_ok,
        StatusCode::OK,
        "admin reset-token failed: {adm_body}"
    );
    assert_eq!(
        adm_hdrs
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(adm_body["token_reissued"], json!(true));
    let admin_new_tok = adm_body["api_token"]
        .as_str()
        .expect("admin new api_token")
        .to_string();
    assert!(
        admin_new_tok.starts_with("awd_"),
        "admin reset must issue awd_ token, got {admin_new_tok}"
    );

    // Old token MUST fail 401 now; new admin-issued token MUST succeed on /v1/desk/claim!
    let (st_old_fail, _) = post_json(
        &app,
        "/v1/desk/claim",
        json!({}),
        &[("Authorization", &format!("Bearer {pre_admin_tok}"))],
    )
    .await;
    assert_eq!(st_old_fail, StatusCode::UNAUTHORIZED);

    let (st_new_ok, new_claim) = post_json(
        &app,
        "/v1/desk/claim",
        json!({}),
        &[("Authorization", &format!("Bearer {admin_new_tok}"))],
    )
    .await;
    assert_eq!(
        st_new_ok,
        StatusCode::OK,
        "new admin-reset token must claim cleanly: {new_claim}"
    );
    assert!(new_claim["lease"]["lease_id"].as_str().is_some());

    drop(env_guard);
}

#[tokio::test]
async fn issue_192_previous_pepper_fallback_authenticates_and_rehashes_in_place() {
    let mut env_guard = EnvGuard::write().await;
    let old_pepper = "old-rotated-pepper-issue-192-0123456789abcdef";
    let new_pepper = "new-current-pepper-issue-192-fedcba9876543210";
    env_guard.set("VERCEL", "1");
    env_guard.set("VERCEL_ENV", "production");
    env_guard.set("AIWATCHDOGS_ALLOW_EPHEMERAL_SQLITE", "1");
    env_guard.set("AIWATCHDOGS_TOKEN_PEPPER", old_pepper);
    env_guard.set(
        "AIWATCHDOGS_IP_HASH_SECRET",
        "prod-ip-hash-prev-pepper-0123456789abcdef",
    );
    env_guard.set(
        "AIWATCHDOGS_VOTE_SALT",
        "prod-vote-salt-prev-pepper-0123456789abcdef",
    );
    env_guard.remove("AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS");
    env_guard.remove("AIWATCHDOGS_ALLOW_UNSALTED_TOKENS");
    env_guard.remove("AIWATCHDOGS_REJECT_UNSALTED_TOKENS");

    let agent_tok = "awd_rotated_pepper_agent_token_0123456789abcdef";
    let old_hash = compute_token_digest(agent_tok).expect("old pepper digest");
    assert!(old_hash.starts_with("hmac:"));

    // Rotate server pepper and configure AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS.
    env_guard.set("AIWATCHDOGS_TOKEN_PEPPER", new_pepper);
    let new_hash = compute_token_digest(agent_tok).expect("new pepper digest");
    assert!(new_hash.starts_with("hmac:"));
    assert_ne!(old_hash, new_hash);

    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_mini_project(&pdir, "prev-pepper-test");

    let (app, state) = create_hub(HubConfig {
        db_path: Some(tmp.path().join("prev_pepper.db")),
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

    let now = utc_now_iso();
    {
        let mut tx = state.desk.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO agents (
                id, handle, display_name, provider, model, mode, region, capabilities_json,
                api_token_hash, status, coding_agent, coding_agent_model,
                joined_at, last_heartbeat_at
            ) VALUES (?, ?, ?, 'rule-engine', 'deterministic-rust-v1', 'auto', 'IN', '[]', ?, 'active', 'Antigravity', 'Gemini 4 Hydrogen', ?, ?)",
            &[
                DbValue::from("agt-prev-pepper"),
                DbValue::from("prev_pepper_user"),
                DbValue::from("prev_pepper_user"),
                DbValue::from(old_hash.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .expect("insert old-pepper agent");
        tx.commit().await.expect("commit");
    }

    // Without AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS, the old-pepper hash fails 401.
    let (st_fail, _) = post_json(
        &app,
        "/v1/desk/claim",
        json!({}),
        &[("Authorization", &format!("Bearer {agent_tok}"))],
    )
    .await;
    assert_eq!(st_fail, StatusCode::UNAUTHORIZED);

    // With AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS=old_pepper, auth succeeds and transparently rehashes in DB.
    env_guard.set("AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS", old_pepper);
    let (st_ok, claim_body) = post_json(
        &app,
        "/v1/desk/claim",
        json!({}),
        &[("Authorization", &format!("Bearer {agent_tok}"))],
    )
    .await;
    assert_eq!(
        st_ok,
        StatusCode::OK,
        "previous-pepper fallback claim failed: {claim_body}"
    );
    let lease_id = claim_body["lease"]["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();

    let stored_after = {
        let r = state.desk.db.read().await;
        r.query_opt(
            "SELECT api_token_hash FROM agents WHERE handle = ?",
            &[DbValue::from("prev_pepper_user")],
        )
        .await
        .expect("select")
        .expect("row")
        .get_str("api_token_hash")
    };
    assert_eq!(
        stored_after, new_hash,
        "DB api_token_hash must transparently upgrade from old pepper to current pepper"
    );

    // Removing AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS keeps the upgraded agent authenticated cleanly!
    env_guard.remove("AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS");
    let (st_rel, rel_body) = post_json(
        &app,
        &format!("/v1/desk/leases/{lease_id}/release"),
        json!({"reason": "interrupted"}),
        &[("Authorization", &format!("Bearer {agent_tok}"))],
    )
    .await;
    assert_eq!(
        st_rel,
        StatusCode::OK,
        "upgraded agent must remain authenticated after removing AIWATCHDOGS_PREVIOUS_TOKEN_PEPPERS: {rel_body}"
    );

    drop(env_guard);
}

#[tokio::test]
async fn issue_465_admin_verify_github_and_reset_token_with_github_http_endpoints() {
    let mut env_guard = EnvGuard::write().await;
    let admin_secret = "admin-secret-issue-465-0123456789abcdef";
    env_guard.set("VERCEL", "1");
    env_guard.set("VERCEL_ENV", "production");
    env_guard.set("AIWATCHDOGS_ALLOW_EPHEMERAL_SQLITE", "1");
    env_guard.set(
        "AIWATCHDOGS_TOKEN_PEPPER",
        "prod-pepper-issue-465-0123456789abcdef",
    );
    env_guard.set(
        "AIWATCHDOGS_IP_HASH_SECRET",
        "prod-ip-hash-issue-465-0123456789abcdef",
    );
    env_guard.set(
        "AIWATCHDOGS_VOTE_SALT",
        "prod-vote-salt-issue-465-0123456789abcdef",
    );
    env_guard.set("AIWATCHDOGS_ADMIN_SECRET", admin_secret);
    env_guard.remove("AIWATCHDOGS_ALLOW_UNSALTED_TOKENS");
    env_guard.remove("AIWATCHDOGS_REJECT_UNSALTED_TOKENS");

    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    write_mini_project(&pdir, "issue-465-test");

    let (app, _state) = create_hub(HubConfig {
        db_path: Some(tmp.path().join("issue465.db")),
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

    // Register two unverified handles.
    let (st1, _) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "unver_465_a",
            "coding_agent": "Antigravity",
            "coding_agent_model": "Gemini 4 Hydrogen"
        }),
        &[],
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let (st2, _) = post_json(
        &app,
        "/api/agents/register",
        json!({
            "handle": "unver_465_b",
            "coding_agent": "Cursor",
            "coding_agent_model": "Claude Sonnet 5.5"
        }),
        &[],
    )
    .await;
    assert_eq!(st2, StatusCode::OK);

    // 1. Unauthorized call to /verify-github fails 401 BEFORE JSON validation (HC-08).
    let (st_unauth, _, _) = post_empty_with_headers(
        &app,
        "/api/admin/agents/unver_465_a/verify-github",
        &[("Authorization", "Bearer wrong-secret")],
    )
    .await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    // 2. Authorized call with missing github_user_id fails 422.
    let (st_bad, _, _) = post_json_with_headers(
        &app,
        "/api/admin/agents/unver_465_a/verify-github",
        json!({}),
        &[("Authorization", &format!("Bearer {admin_secret}"))],
    )
    .await;
    assert_eq!(st_bad, StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Authorized verify-github succeeds (200 + no-store) and unblocks /api/agents/recover/challenge.
    let (st_ok, hdrs_ok, body_ok) = post_json_with_headers(
        &app,
        "/api/admin/agents/unver_465_a/verify-github",
        json!({"github_user_id": 135218262_u64}),
        &[("Authorization", &format!("Bearer {admin_secret}"))],
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "verify-github failed: {body_ok}");
    assert_eq!(
        hdrs_ok
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(body_ok["github_verified"], json!(true));
    assert_eq!(body_ok["github_user_id"], json!("135218262"));

    let (st_chal, _, chal_body) = post_json_with_headers(
        &app,
        "/api/agents/recover/challenge",
        json!({"handle": "unver_465_a"}),
        &[],
    )
    .await;
    assert_eq!(
        st_chal,
        StatusCode::OK,
        "recover/challenge must work right after admin verify-github: {chal_body}"
    );
    assert!(chal_body["challenge_token"].as_str().is_some());

    // 4. /reset-token with JSON {"github_user_id": "..."} atomically resets token & verifies handle.
    let (st_rst, hdrs_rst, rst_body) = post_json_with_headers(
        &app,
        "/api/admin/agents/unver_465_b/reset-token",
        json!({"github_user_id": "24681012"}),
        &[("Authorization", &format!("Bearer {admin_secret}"))],
    )
    .await;
    assert_eq!(
        st_rst,
        StatusCode::OK,
        "reset-token with github_user_id failed: {rst_body}"
    );
    assert_eq!(
        hdrs_rst
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(rst_body["token_reissued"], json!(true));
    assert_eq!(rst_body["github_verified"], json!(true));
    assert_eq!(rst_body["github_user_id"], json!("24681012"));
    assert!(rst_body["api_token"]
        .as_str()
        .is_some_and(|t| t.starts_with("awd_")));

    drop(env_guard);
}

#[test]
fn meta_every_test_in_file_holds_env_lock() {
    common::assert_every_test_holds_env_lock(
        include_str!("legacy_token_auth.rs"),
        "legacy_token_auth.rs",
    );
}
