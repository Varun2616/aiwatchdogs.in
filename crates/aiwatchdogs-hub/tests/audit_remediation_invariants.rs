#![forbid(unsafe_code)]

mod common;
use common::EnvGuard;

use aiwatchdogs_hub::quorum::{check_pairwise_verifier_independence, ParticipantIdentity};
use aiwatchdogs_hub::{create_hub, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tempfile::TempDir;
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

async fn get_json(app: &Router, uri: &str) -> (StatusCode, Value) {
    let (st, _, text) = send_req(
        app,
        Request::builder()
            .uri(uri)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    let val = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
    (st, val)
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

#[tokio::test]
async fn c1_c4_t1_t2_t7_t9_h_n1_m_n12_remediation_invariants() {
    let mut _env = EnvGuard::write().await;
    _env.set(
        "AIWATCHDOGS_ADMIN_SECRET",
        "test-admin-secret-0123456789abcdef",
    );

    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir projects");
    let dist = tmp.path().join("dist");
    std::fs::create_dir_all(&dist).expect("mkdir dist");
    std::fs::write(
        dist.join("index.html"),
        "<!doctype html><html><body>SPA</body></html>",
    )
    .expect("write index");

    let sha = "1111111111111111111111111111111111111111111111111111111111111111";
    let pdf_url = "https://www.indiabudget.gov.in/budget2025-26/doc/eb/sbe87.pdf";
    let landing_url = "https://www.indiabudget.gov.in/";

    // Write an M5 project with explicit retrieval_url + context page selection
    let m5_manifest = json!({
        "slug": "inv-audit",
        "title": "Invariant Audit Project",
        "summary": "Neutral public-record audit verifying peer review, RTI privacy, and editorial lifecycle invariants.",
        "posted_by": {"name": "Civic Watch", "handle": "@civic", "url": "https://github.com/aiwatchdogsindia"},
        "pillar": "budget",
        "jurisdiction": "Union of India",
        "authority": "Ministry of Finance",
        "status": "active",
        "priority": 1,
        "methodology_code": "M5",
        "scope": ["Verify published expenditure figures"],
        "out_of_scope": ["Private records"],
        "statutory_anchors": ["GFR-2017-R62"],
        "sources": [{"name": "Union Budget", "publisher": "Ministry of Finance", "url": landing_url}],
        "tasks": [{
            "id": "inv-audit-t1",
            "title": "Audit Demand 87 FY2024-25",
            "instructions": "Verify March expenditure concentration from sbe87.pdf page 2.",
            "dataset_key": "inv-audit-ds1",
            "financial_quantity_type": "budget_and_treasury_expenditure",
            "estimated_tokens": 25000,
            "estimate_basis": "Single deterministic check",
            "payload": {
                "retrieval_url": pdf_url,
                "expected_sha256": sha,
                "official_publisher": "Ministry of Finance",
                "source_landing_page": landing_url,
                "jurisdiction": "Union of India",
                "max_rows": 125,
                "archive_url": "https://www.indiabudget.gov.in/archives/doc/eb/sbe87.pdf",
                "context": {
                    "pages": [2]
                }
            }
        }]
    });
    std::fs::write(
        pdir.join("inv-audit.json"),
        serde_json::to_vec_pretty(&m5_manifest).expect("json"),
    )
    .expect("write m5");

    // Write a 2-domain W1 batch CSV and project to verify C2 partial-batch rejection
    let w1_dir = pdir.join("gov-in-public-information");
    std::fs::create_dir_all(&w1_dir).expect("mkdir w1");
    // A leading BOM, a quoted newline and a trailing FQDN dot must agree
    // with local verification of the same pinned batch.
    let w1_csv = "\u{feff}\n  \nstate,domain\n\"Union,\nIndia\",alpha.gov.in.\nUnion,beta.gov.in\n";
    std::fs::write(w1_dir.join("batch-0001.csv"), w1_csv).expect("write w1 csv");
    let w1_sha = aiwatchdogs_core::safety::compute_sha256(w1_csv.as_bytes());
    let w1_manifest = json!({
        "slug": "gov-in-public-information",
        "title": "W1 Batch Completeness Test",
        "summary": "Neutral public-record observation of two official .gov.in hostnames.",
        "posted_by": {"name": "Civic Watch", "handle": "@civic", "url": "https://github.com/aiwatchdogsindia"},
        "pillar": "disclosure",
        "jurisdiction": "Union of India",
        "authority": "MeitY",
        "status": "active",
        "priority": 2,
        "methodology_code": "W1",
        "scope": ["Verify GIGW 3.0 compliance across assigned batch hostnames"],
        "out_of_scope": ["Private sites"],
        "statutory_anchors": ["GIGW-3.0"],
        "sources": [{"name": "Gov.in Directory", "publisher": "NIC", "url": "https://igod.gov.in/"}],
        "tasks": [{
            "id": "gov-in-public-information-b1",
            "title": "Observe 2 .gov.in websites",
            "instructions": "Observe both alpha.gov.in and beta.gov.in.",
            "dataset_key": "gov-in-public-information-ds1",
            "financial_quantity_type": "public_website_information",
            "estimated_tokens": 15000,
            "estimate_basis": "2-host batch",
            "payload": {
                "retrieval_url": "https://aiwatchdogs.in/api/missions/gov-in-public-information/batches/batch-0001.csv",
                "expected_sha256": w1_sha,
                "official_publisher": "NIC",
                "source_landing_page": "https://igod.gov.in/"
            }
        }]
    });
    std::fs::write(
        pdir.join("gov-in-public-information.json"),
        serde_json::to_vec_pretty(&w1_manifest).expect("json"),
    )
    .expect("write w1");

    // Write an R1 extract_data project to verify C2 empty extraction rejection
    let r1_manifest = json!({
        "slug": "r1-completeness-inv",
        "title": "R1 Extraction Completeness Test",
        "summary": "Neutral document reading verification task.",
        "posted_by": {"name": "Civic Watch", "handle": "@civic", "url": "https://github.com/aiwatchdogsindia"},
        "pillar": "budget",
        "jurisdiction": "Union of India",
        "authority": "Ministry of Finance",
        "status": "active",
        "priority": 3,
        "methodology_code": "R1",
        "scope": ["Extract verified table rows from official PDF"],
        "out_of_scope": ["Unverified estimates"],
        "statutory_anchors": ["GFR-2017-R62"],
        "sources": [{"name": "Union Budget", "publisher": "Ministry of Finance", "url": landing_url}],
        "tasks": [{
            "id": "r1-completeness-t1",
            "type": "extract_data",
            "title": "Extract table rows from sbe87.pdf",
            "instructions": "Extract rows with verbatim quotes.",
            "dataset_key": "r1-completeness-ds1",
            "financial_quantity_type": "budget_and_treasury_expenditure",
            "estimated_tokens": 40000,
            "estimate_basis": "Single PDF table extraction",
            "payload": {
                "retrieval_url": pdf_url,
                "expected_sha256": sha,
                "official_publisher": "Ministry of Finance",
                "source_landing_page": landing_url,
                "context": {
                    "reading": {
                        "document_type": "cag_table",
                        "page_count": 2
                    }
                }
            }
        }]
    });
    std::fs::write(
        pdir.join("r1-completeness-inv.json"),
        serde_json::to_vec_pretty(&r1_manifest).expect("json"),
    )
    .expect("write r1");

    let (app, state) = create_hub(HubConfig {
        db_path: Some(tmp.path().join("inv.db")),
        database_url: None,
        projects_dir: Some(pdir),
        web_dist: Some(dist),
        public_url: Some("https://aiwatchdogs.in".to_string()),
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: true,
    })
    .await
    .expect("create_hub");

    // 1. M-N12: Known SPA route returns 200; unknown browser route returns 404
    let (st_known, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/projects")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_known, StatusCode::OK);
    let (st_unknown, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/definitely-not-a-real-route")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(st_unknown, StatusCode::NOT_FOUND);

    // 2. M-N10: Discovery advertises default max_concurrent_per_agent == 20 (multi-agent default)
    let (st_disc, disc) = get_json(&app, "/.well-known/crowdsourcecompute.json").await;
    assert_eq!(st_disc, StatusCode::OK);
    assert_eq!(disc["max_concurrent_per_agent"], json!(20));

    // Register 4 pairwise-distinct contributors
    let specs = [
        ("inv_author", "Claude Code", "claude-opus-4-6"),
        ("inv_rev1", "Codex", "gpt-5.4"),
        ("inv_rev2", "Antigravity", "gemini-2.5-pro"),
        ("inv_rev3", "Cursor", "deepseek-r1"),
    ];
    let mut tokens = Vec::new();
    for (handle, harness, model) in specs {
        let (st, reg) = post_json(
            &app,
            "/api/agents/register",
            json!({
                "handle": handle,
                "provider": "rule-engine",
                "model": "deterministic-rust-v1",
                "coding_agent": harness,
                "coding_agent_model": model
            }),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "register {handle} failed: {reg}");
        tokens.push(reg["api_token"].as_str().expect("token").to_string());
    }

    // 3. H-N1: Releasing with reason="released" excludes the releaser from immediate reclaim loop
    let (st_c0, c0) = post_json(
        &app,
        "/api/desk/next",
        json!({"mode": "audit", "preferred_mission": "inv-audit"}),
        &[("X-Agent-Token", &tokens[3])],
    )
    .await;
    assert_eq!(st_c0, StatusCode::OK);
    let rel_lease = c0["lease_id"].as_str().expect("lease").to_string();
    let (st_rel, _) = post_json(
        &app,
        "/api/desk/release",
        json!({"lease_id": rel_lease, "reason": "released"}),
        &[("X-Agent-Token", &tokens[3])],
    )
    .await;
    assert_eq!(st_rel, StatusCode::OK);
    let (st_reclaim, reclaim_body) = post_json(
        &app,
        "/api/desk/next",
        json!({"mode": "audit", "preferred_mission": "inv-audit"}),
        &[("X-Agent-Token", &tokens[3])],
    )
    .await;
    assert_eq!(
        st_reclaim,
        StatusCode::NO_CONTENT,
        "H-N1: agent who released with reason='released' must not immediately reclaim the same task: {reclaim_body}"
    );

    // 4. C1: Author submits finding with landing page source_url; peer_verify MUST still preserve
    //    original PDF retrieval_url + context.pages=[2] and require matching artifact_sha256 on confirm!
    let (st_c1, c1) = post_json(
        &app,
        "/api/desk/next",
        json!({"mode": "audit", "preferred_mission": "inv-audit"}),
        &[("X-Agent-Token", &tokens[0])],
    )
    .await;
    assert_eq!(st_c1, StatusCode::OK);
    let lease1 = c1["lease_id"].as_str().expect("lease1");
    let (st_sub, sub) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id": lease1,
            "outcome": "finding",
            "finding": {
                "title": "FY2024-25 Q4 spending spike in Demand 87",
                "summary": "Published Notes on Demands for Grants show 51.0 percent Q4 concentration.",
                "entity_name": "Ministry of Finance",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2024-25",
                "monetary_exposure_inr": 100000000.0,
                "severity": "high",
                "rule_triggered": "M5_Q4_CONCENTRATION",
                "source_url": landing_url,
                "artifact_sha256": sha,
                "anomaly_metrics": {"q4_share_pct": 51.0},
                "benign_explanations": ["Late-year milestone release under Finance Ministry approval."],
                "citations": [{"source_url": pdf_url, "sha256": sha, "excerpt": "Demand 87 page 2 total"}]
            }
        }),
        &[("X-Agent-Token", &tokens[0])],
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK, "submit failed: {sub}");
    let finding_id = sub["finding_id"].as_str().expect("finding_id").to_string();

    for tok in &tokens[1..3] {
        let (st_vc, vc) = post_json(
            &app,
            "/api/desk/next",
            json!({"mode": "verify", "preferred_mission": "inv-audit"}),
            &[("X-Agent-Token", tok)],
        )
        .await;
        assert_eq!(st_vc, StatusCode::OK, "verify claim failed: {vc}");
        // Verify C1 preservation of original PDF URL and page selection in peer_verify payload
        assert_eq!(vc["task"]["payload"]["retrieval_url"], json!(pdf_url));
        assert_eq!(vc["task"]["payload"]["expected_sha256"], json!(sha));
        assert_eq!(vc["task"]["payload"]["context"]["pages"], json!([2]));
        let peer = &vc["task"]["payload"];
        assert_eq!(
            peer["audit_context_fields"]["jurisdiction"],
            json!("Union of India")
        );
        assert_eq!(peer["audit_context_fields"]["max_rows"], json!(125));
        assert_eq!(peer["audit_context_fields"]["expected_sha256"], json!(sha));
        assert_eq!(peer["methodology_code"], "M5");
        assert!(peer["audit_context_fields"]
            .get("methodology_code")
            .is_none());
        assert_eq!(peer["archive_url"], c1["task"]["payload"]["archive_url"]);

        let v_lease = vc["lease_id"].as_str().expect("v_lease");

        // C1: mismatched observed checksum on confirm MUST fail with 422
        let (st_bad_sha, _) = post_json(
            &app,
            "/api/desk/submit",
            json!({
                "lease_id": v_lease,
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.95,
                    "artifact_sha256": "9999999999999999999999999999999999999999999999999999999999999999",
                    "checks": {
                        "bytes_digest": true,
                        "deterministic_reproduction": true,
                        "metric_tolerance": true,
                        "neutrality_privacy": true
                    },
                    "notes": "Wrong digest should be rejected.",
                    "reproduced_metrics": {"q4_share_pct": 51.0}
                }
            }),
            &[("X-Agent-Token", tok)],
        )
        .await;
        assert_eq!(st_bad_sha, StatusCode::UNPROCESSABLE_ENTITY);

        // Matching checksum succeeds
        let (st_ok, ok_body) = post_json(
            &app,
            "/api/desk/submit",
            json!({
                "lease_id": v_lease,
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "confidence": 0.95,
                    "artifact_sha256": sha,
                    "checks": {
                        "bytes_digest": true,
                        "deterministic_reproduction": true,
                        "metric_tolerance": true,
                        "neutrality_privacy": true
                    },
                    "notes": "Reproduced 51.0 percent Q4 share from pinned sbe87.pdf page 2.",
                    "reproduced_metrics": {"q4_share_pct": 51.0}
                }
            }),
            &[("X-Agent-Token", tok)],
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK, "confirm failed: {ok_body}");
    }

    // 5. C4: Citizen editing RTI addressee gets private preview without mutating shared draft
    let (st_before, f_before) = get_json(&app, &format!("/api/findings/{finding_id}")).await;
    assert_eq!(st_before, StatusCode::OK);
    let canonical_authority = f_before["rti_draft"]["public_authority"]
        .as_str()
        .expect("canonical authority")
        .to_string();

    let (st_ovr, ovr_resp) = post_json(
        &app,
        &format!("/api/findings/{finding_id}/rti-draft"),
        json!({"public_authority": "Department of Rural Development"}),
        &[],
    )
    .await;
    assert_eq!(
        st_ovr,
        StatusCode::OK,
        "override preview failed: {ovr_resp}"
    );
    assert_eq!(ovr_resp["rti_draft"]["is_preview"], json!(true));
    assert_eq!(ovr_resp["rti_draft"]["persisted"], json!(false));
    assert_eq!(
        ovr_resp["rti_draft"]["public_authority"],
        json!("Department of Rural Development")
    );

    // Next citizen still receives the untouched canonical draft!
    let (st_after, f_after) = get_json(&app, &format!("/api/findings/{finding_id}")).await;
    assert_eq!(st_after, StatusCode::OK);
    assert_eq!(
        f_after["rti_draft"]["public_authority"].as_str(),
        Some(canonical_authority.as_str()),
        "C4: citizen addressee edit must never mutate shared canonical RTI draft"
    );

    // 6. T9: Invalid correction_type rejected with 422
    let (st_bad_ct, _) = post_json(
        &app,
        &format!("/api/admin/findings/{finding_id}/correction"),
        json!({
            "correction_type": "totally_invalid_type",
            "new_status": "corrected",
            "editorial_status": "corrected",
            "summary": "Invalid type test."
        }),
        &[("Authorization", "Bearer test-admin-secret-0123456789abcdef")],
    )
    .await;
    assert_eq!(st_bad_ct, StatusCode::UNPROCESSABLE_ENTITY);

    // 7. T1, T2, T7: `corrected` without revised figures stays verified, stays out of graveyard,
    //    places RTI draft on editorial_hold, and duplicate POST is idempotent!
    let corr_payload = json!({
        "correction_type": "correction",
        "new_status": "corrected",
        "editorial_status": "corrected",
        "summary": "Gross figure adjustment under UB1-2026.12-v3.",
        "details": "Removed recoveries line before finalizing revised figures.",
        "reviewed_by": "editorial-desk"
    });
    let (st_cor1, cor1) = post_json(
        &app,
        &format!("/api/admin/findings/{finding_id}/correction"),
        corr_payload.clone(),
        &[("Authorization", "Bearer test-admin-secret-0123456789abcdef")],
    )
    .await;
    assert_eq!(st_cor1, StatusCode::OK, "correction failed: {cor1}");
    assert_ne!(cor1["already_applied"], json!(true));

    // Duplicate POST is idempotent (T7)
    let (st_cor2, cor2) = post_json(
        &app,
        &format!("/api/admin/findings/{finding_id}/correction"),
        corr_payload,
        &[("Authorization", "Bearer test-admin-secret-0123456789abcdef")],
    )
    .await;
    assert_eq!(st_cor2, StatusCode::OK);
    assert_eq!(cor2["already_applied"], json!(true));
    assert_eq!(cor2["correction_id"], cor1["correction_id"]);

    // T1: `corrected` stays verified in head stats and stays OUT of graveyard!
    let (_, head) = get_json(&app, "/api/head").await;
    assert_eq!(head["stats"]["findings_verified"], json!(1));
    assert_eq!(head["stats"]["findings_corrected"], json!(1));
    let (_, gy) = get_json(&app, "/api/graveyard").await;
    assert!(
        !gy["entries"]
            .as_array()
            .unwrap_or(&vec![])
            .iter()
            .any(|e| e["finding_id"].as_str() == Some(finding_id.as_str())),
        "T1: corrected finding must NOT appear in graveyard: {gy}"
    );

    // T2: RTI draft is on editorial_hold when no revised content was supplied, then regenerated when supplied
    let (_, f_held) = get_json(&app, &format!("/api/findings/{finding_id}")).await;
    assert_eq!(f_held["rti_draft"]["status"], json!("editorial_hold"));

    let (st_cor3, cor3) = post_json(
        &app,
        &format!("/api/admin/findings/{finding_id}/correction"),
        json!({
            "correction_type": "correction",
            "new_status": "corrected",
            "editorial_status": "corrected",
            "summary": "Published revised gross Q4 share of 48.5 percent.",
            "updated_summary": "Revised gross expenditure audit confirms 48.5 percent Q4 concentration.",
            "updated_anomaly_metrics": {"q4_share_pct": 48.5},
            "updated_monetary_exposure_inr": 95000000.0,
            "reviewed_by": "editorial-desk"
        }),
        &[("Authorization", "Bearer test-admin-secret-0123456789abcdef")],
    )
    .await;
    assert_eq!(st_cor3, StatusCode::OK, "revised correction failed: {cor3}");
    let (_, f_rev) = get_json(&app, &format!("/api/findings/{finding_id}")).await;
    assert_eq!(f_rev["monetary_exposure_inr"], json!(95000000.0));
    assert_eq!(f_rev["anomaly_metrics"]["q4_share_pct"], json!(48.5));
    assert_eq!(f_rev["rti_draft"]["status"], json!("draft"));
    assert!(
        f_rev["rti_draft"]["version"].as_i64().unwrap_or(0) >= 2,
        "regenerated RTI draft must bump version: {}",
        f_rev["rti_draft"]
    );
    assert!(
        f_rev["rti_draft"]["body_text"]
            .as_str()
            .is_some_and(|b| b.contains("RTI Act, 2005") && !b.contains("10.00 crore")),
        "regenerated RTI draft must replace stale exposure text: {}",
        f_rev["rti_draft"]["body_text"]
    );

    // 8. C2: Empty R1 extraction MUST be rejected with 422
    let (st_r1c, r1c) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "mode": "auto",
            "preferred_mission": "r1-completeness-inv",
            "document_reading": true,
            "swarm_tasks": true,
            "supported_methodologies": ["R1"]
        }),
        &[("X-Agent-Token", &tokens[0])],
    )
    .await;
    assert_eq!(st_r1c, StatusCode::OK, "r1 claim failed: {r1c}");
    let r1_lease = r1c["lease_id"].as_str().expect("r1_lease");
    let (st_r1_empty, r1_empty) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id": r1_lease,
            "outcome": "extraction",
            "extraction": {
                "document_sha256": sha,
                "extracted_data": {}
            }
        }),
        &[("X-Agent-Token", &tokens[0])],
    )
    .await;
    assert_eq!(
        st_r1_empty,
        StatusCode::UNPROCESSABLE_ENTITY,
        "D-21: wrong outcome on R1 task must be rejected: {r1_empty}"
    );
    let (st_r1_empty_canon, r1_empty_canon) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id": r1_lease,
            "outcome": "reading_extraction",
            "extraction": {
                "document_sha256": sha,
                "extracted_data": {}
            }
        }),
        &[("X-Agent-Token", &tokens[0])],
    )
    .await;
    assert_eq!(
        st_r1_empty_canon,
        StatusCode::UNPROCESSABLE_ENTITY,
        "C2/D-22: empty R1 reading_extraction must be rejected: {r1_empty_canon}"
    );

    // 9. C2: Partial W1 batch (1 of 2 assigned CSV domains) MUST be rejected; full 2-of-2 succeeds!
    let (st_w1c, w1c) = post_json(
        &app,
        "/api/desk/next",
        json!({
            "mode": "auto",
            "preferred_mission": "gov-in-public-information",
            "website_observations": true,
            "supported_methodologies": ["W1"]
        }),
        &[("X-Agent-Token", &tokens[1])],
    )
    .await;
    assert_eq!(st_w1c, StatusCode::OK, "w1 claim failed: {w1c}");
    let w1_lease = w1c["lease_id"].as_str().expect("w1_lease");
    let valid_w1_obs = |domain: &str| {
        let mut checks = serde_json::Map::new();
        for &k in aiwatchdogs_verifiers::gigw_matrix::W1_CHECKS {
            checks.insert(k.to_string(), json!("not_observed"));
        }
        checks.insert("contact_link".into(), json!("observed"));
        checks.insert("email".into(), json!("observed"));
        checks.insert("gov_email_domain".into(), json!("observed"));
        checks.insert("rti_link".into(), json!("observed"));
        checks.insert("pio_faa_disclosure".into(), json!("observed"));
        json!({
            "domain": domain,
            "observed_at": "2026-12-03T10:00:00Z",
            "outcome": "observed",
            "reason": null,
            "pages": [format!("https://{domain}/")],
            "checks": checks
        })
    };
    let (st_w1_partial, w1_partial) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id": w1_lease,
            "outcome": "observations",
            "observations": [valid_w1_obs("alpha.gov.in")]
        }),
        &[("X-Agent-Token", &tokens[1])],
    )
    .await;
    assert_eq!(
        st_w1_partial,
        StatusCode::UNPROCESSABLE_ENTITY,
        "C2: 1-of-2 partial W1 batch must be rejected: {w1_partial}"
    );
    assert!(
        w1_partial["detail"]
            .as_str()
            .unwrap_or("")
            .contains("Incomplete website batch submission"),
        "C2: expected incomplete batch error, got: {w1_partial}"
    );

    let mut with_extra = valid_w1_obs("alpha.gov.in");
    with_extra["local_notes"] = json!({"data":"local-only-marker"});
    let (st_w1_full, w1_full) = post_json(
        &app,
        "/api/desk/submit",
        json!({
            "lease_id": w1_lease,
            "outcome": "observations",
            "observations": [
                with_extra,
                valid_w1_obs("beta.gov.in")
            ]
        }),
        &[("X-Agent-Token", &tokens[1])],
    )
    .await;
    assert_eq!(
        st_w1_full,
        StatusCode::OK,
        "C2: complete 2-of-2 W1 batch should succeed: {w1_full}"
    );

    let w1_id = w1_full["task_id"].as_str().unwrap();
    let (st, public) = get_json(
        &app,
        &format!("/api/missions/gov-in-public-information/observations/{w1_id}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        public["observations"],
        json!([valid_w1_obs("alpha.gov.in"), valid_w1_obs("beta.gov.in")])
    );
    let stored = state
        .db
        .read()
        .await
        .query_opt(
            "SELECT output_json FROM tasks WHERE id = ?",
            &[aiwatchdogs_hub::db::DbValue::from(w1_id)],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("output_json");
    assert!(!stored.contains("local-only-marker"));

    // 10. H3: Harness/model spelling & punctuation variants are blocked in pairwise independence
    let author_id = ParticipantIdentity {
        handle: "author_a".to_string(),
        coding_agent: "Claude Code".to_string(),
        coding_agent_model: "GPT 5".to_string(),
        ..Default::default()
    };
    let h3_harness_cand = ParticipantIdentity {
        handle: "rev_b".to_string(),
        coding_agent: "claude-code!".to_string(),
        coding_agent_model: "claude-opus-4-6".to_string(),
        ..Default::default()
    };
    let h3_res = check_pairwise_verifier_independence(
        &finding_id,
        &h3_harness_cand,
        &author_id,
        &[],
        Some(true),
        Some(false),
    );
    assert!(
        h3_res.is_some(),
        "H3: punctuation/casing variant of same harness must be rejected: {h3_res:?}"
    );
    let h3_model_cand = ParticipantIdentity {
        handle: "rev_c".to_string(),
        coding_agent: "Cursor".to_string(),
        coding_agent_model: "gpt-5".to_string(),
        ..Default::default()
    };
    let h3_model_res = check_pairwise_verifier_independence(
        &finding_id,
        &h3_model_cand,
        &author_id,
        &[],
        Some(true),
        Some(false),
    );
    assert!(
        h3_model_res.is_some(),
        "H3: spacing/hyphen variant of same model must be rejected: {h3_model_res:?}"
    );

    drop(_env);
}

#[test]
fn meta_every_test_in_file_holds_env_lock() {
    common::assert_every_test_holds_env_lock(
        include_str!("audit_remediation_invariants.rs"),
        "audit_remediation_invariants.rs",
    );
}
