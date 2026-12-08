#![forbid(unsafe_code)]
//! Wave 3 Visual Summary regression tests (`fix/w3-hub-http`).
//! Covers ALL 6 visual findings in `crates/aiwatchdogs-hub/src/desk/visuals.rs`:
//! `W3-AWD-H01`, `W3-AWD-H20`, `W3-AWD-H21`, `W3-AWD-H22`, `W3-AWD-M13`, `W3-AWD-M15`.

use aiwatchdogs_hub::db::DbValue;
use aiwatchdogs_hub::{create_hub, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::path::PathBuf;
use tempfile::TempDir;
use tower::ServiceExt;

async fn get_json(app: &Router, uri: &str) -> (StatusCode, Value) {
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
    let st = resp.status();
    let bytes = to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .expect("body");
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (st, val)
}

async fn make_hub(
    tmp: &TempDir,
    projects_dir: Option<PathBuf>,
) -> (Router, aiwatchdogs_hub::HubState) {
    let sync = projects_dir.is_some();
    create_hub(HubConfig {
        db_path: Some(tmp.path().join("w3_visuals.db")),
        database_url: None,
        projects_dir,
        web_dist: None,
        public_url: Some("https://aiwatchdogs.in".to_string()),
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: sync,
    })
    .await
    .expect("create_hub")
}

#[tokio::test]
async fn w3_awd_h01_h20_h22_m15_p9_disruption_authorities_anchors_and_secondary_docs() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None).await;
    let now = "2026-12-08T00:00:00Z";

    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('mis-p9', 'auditing-government-exams', 'Auditing Government Exams', 'd', 'services', 'P9', 'Union of India', 'NTA', 'active', ?)",
            &[DbValue::from(now)],
        )
        .await
        .unwrap();

        let mut tasks: Vec<(String, Value)> = Vec::new();

        // 1) W3-AWD-H01 exact repro: task 0294 (manifest `delayed`, stale verified finding `partial_reexam_or_glitch`, 179 cands)
        //    and task 0720 (manifest `cancelled_before_conduct`, stale verified finding `delayed`) + secondary SHA-256 (W3-AWD-M15).
        tasks.push((
            "prj-p9-ut-delhi-delhi-motor-vehicle-inspector-0294".to_string(),
            json!({
                "expected_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
                "secondary_expected_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
                "context": {
                    "auditing_government_exams": {
                        "exam_name": "Delhi Motor Vehicle Inspector",
                        "exam_slug": "delhi-mvi-0294",
                        "exam_year": 2026,
                        "jurisdiction": "UT:Delhi",
                        "jurisdiction_level": "ut",
                        "state_or_ut": "Delhi",
                        "authority": "Delhi Subordinate Services Selection Board (DSSSB)",
                        "authority_key": "dsssb-delhi",
                        "authority_type": "ut_recruitment_or_board",
                        "disruption_type": "delayed",
                        "disruption_reason_category": "administrative_or_logistical",
                        "affected_candidates_count": 179
                    }
                }
            }),
        ));
        tasks.push((
            "prj-p9-state-haryana-hpsc-technical-screening-test-0720".to_string(),
            json!({
                "expected_sha256": "3333333333333333333333333333333333333333333333333333333333333333",
                "context": {
                    "auditing_government_exams": {
                        "exam_name": "HPSC Technical Screening Test",
                        "exam_slug": "hpsc-0720",
                        "exam_year": 2025,
                        "jurisdiction": "State:Haryana",
                        "jurisdiction_level": "state",
                        "state_or_ut": "Haryana",
                        "authority": "Haryana Public Service Commission (HPSC)",
                        "authority_key": "hpsc-haryana",
                        "authority_type": "state_psc",
                        "disruption_type": "cancelled_before_conduct",
                        "disruption_reason_category": "judicial_or_policy_review",
                        "affected_candidates_count": 0
                    }
                }
            }),
        ));

        // 2) W3-AWD-H20: state tasks sort BEFORE union tasks alphabetically!
        //    SSC (state + union), IMU (state + ut only, central authority_type), MARB-NMC (3 states + 1 union).
        tasks.push((
            "prj-p9-state-maharashtra-ssc-regional-0010".to_string(),
            json!({
                "expected_sha256": "4444444444444444444444444444444444444444444444444444444444444444",
                "context": {
                    "auditing_government_exams": {
                        "exam_name": "SSC Western Region",
                        "exam_slug": "ssc-wr",
                        "exam_year": 2025,
                        "jurisdiction": "State:Maharashtra",
                        "jurisdiction_level": "state",
                        "state_or_ut": "Maharashtra",
                        "authority": "Staff Selection Commission (SSC)",
                        "authority_key": "staff-selection-commission",
                        "authority_type": "union_psc_or_recruitment",
                        "disruption_type": "delayed"
                    }
                }
            }),
        ));
        tasks.push((
            "prj-p9-union-ssc-cgle-0015".to_string(),
            json!({
                "expected_sha256": "5555555555555555555555555555555555555555555555555555555555555555",
                "context": {
                    "auditing_government_exams": {
                        "exam_name": "Combined Graduate Level Examination (CGLE)",
                        "exam_slug": "ssc-cgle",
                        "exam_year": 2025,
                        "jurisdiction": "Union of India",
                        "jurisdiction_level": "union",
                        "authority": "Staff Selection Commission (SSC)",
                        "authority_key": "staff-selection-commission",
                        "authority_type": "union_psc_or_recruitment",
                        "disruption_type": "cancelled_after_conduct",
                        "is_anchor_case": true
                    }
                }
            }),
        ));
        tasks.push((
            "prj-p9-state-arunachal-imu-0001".to_string(),
            json!({
                "expected_sha256": "6666666666666666666666666666666666666666666666666666666666666666",
                "context": {
                    "auditing_government_exams": {
                        "exam_name": "IMU CET Notice 1",
                        "exam_slug": "imu-1",
                        "exam_year": 2025,
                        "jurisdiction": "State:Arunachal Pradesh",
                        "jurisdiction_level": "state",
                        "state_or_ut": "Arunachal Pradesh",
                        "authority": "Indian Maritime University (IMU)",
                        "authority_key": "imu-mopsw",
                        "authority_type": "defence_medical_technical",
                        "disruption_type": "delayed"
                    }
                }
            }),
        ));
        tasks.push((
            "prj-p9-ut-delhi-imu-0002".to_string(),
            json!({
                "expected_sha256": "7777777777777777777777777777777777777777777777777777777777777777",
                "context": {
                    "auditing_government_exams": {
                        "exam_name": "IMU CET Notice 2",
                        "exam_slug": "imu-2",
                        "exam_year": 2025,
                        "jurisdiction": "UT:Delhi",
                        "jurisdiction_level": "ut",
                        "state_or_ut": "Delhi",
                        "authority": "Indian Maritime University (IMU)",
                        "authority_key": "imu-mopsw",
                        "authority_type": "ut_recruitment_or_board",
                        "disruption_type": "delayed"
                    }
                }
            }),
        ));
        for (idx, st_name) in ["Andhra Pradesh", "Bihar", "Kerala"].iter().enumerate() {
            tasks.push((
                format!("prj-p9-state-marb-{idx:02}"),
                json!({
                    "expected_sha256": format!("{:064x}", 100 + idx),
                    "context": {
                        "auditing_government_exams": {
                            "exam_name": format!("NEET PG Matrix {st_name}"),
                            "exam_slug": format!("neet-pg-{idx}"),
                            "exam_year": 2025,
                            "jurisdiction": format!("State:{st_name}"),
                            "jurisdiction_level": "state",
                            "state_or_ut": st_name,
                            "authority": format!("National Medical Commission (MARB) & {st_name} Counselling Authority"),
                            "authority_key": "marb-nmc",
                            "authority_type": "defence_medical_technical",
                            "disruption_type": "delayed"
                        }
                    }
                }),
            ));
        }
        tasks.push((
            "prj-p9-union-neet-pg-seat-matrix-0805".to_string(),
            json!({
                "expected_sha256": format!("{:064x}", 199),
                "context": {
                    "auditing_government_exams": {
                        "exam_name": "NEET PG All-India Seat Matrix",
                        "exam_slug": "neet-pg-union",
                        "exam_year": 2025,
                        "jurisdiction": "Union of India",
                        "jurisdiction_level": "union",
                        "authority": "Medical Assessment and Rating Board (MARB), NMC",
                        "authority_key": "marb-nmc",
                        "authority_type": "defence_medical_technical",
                        "disruption_type": "delayed"
                    }
                }
            }),
        ));

        // 3) W3-AWD-H22: 12 alphabetically earlier Haryana low-severity `is_anchor_case` tasks
        //    + flagship Union UGC-NET June 2024 (908,580) + UT Delhi CUET-UG anchor
        for i in 0..12 {
            tasks.push((
                format!("prj-p9-state-haryana-hssc-{i:04}"),
                json!({
                    "expected_sha256": format!("{:064x}", 300 + i),
                    "context": {
                        "auditing_government_exams": {
                            "exam_name": format!("Haryana HSSC Notice {i}"),
                            "exam_slug": format!("hssc-{i}"),
                            "exam_year": 2024,
                            "jurisdiction": "State:Haryana",
                            "jurisdiction_level": "state",
                            "state_or_ut": "Haryana",
                            "authority": "Haryana Staff Selection Commission (HSSC)",
                            "authority_key": "hssc-haryana",
                            "authority_type": "state_recruitment_board",
                            "disruption_type": "partial_reexam_or_glitch",
                            "is_anchor_case": true
                        }
                    }
                }),
            ));
        }
        tasks.push((
            "prj-p9-union-ugc-net-june-2024-0001".to_string(),
            json!({
                "expected_sha256": format!("{:064x}", 401),
                "context": {
                    "auditing_government_exams": {
                        "exam_name": "UGC-NET June 2024",
                        "exam_slug": "ugc-net-june-2024",
                        "exam_year": 2024,
                        "jurisdiction": "Union of India",
                        "jurisdiction_level": "union",
                        "authority": "National Testing Agency (NTA)",
                        "authority_key": "national-testing-agency",
                        "authority_type": "central_testing_agency",
                        "disruption_type": "cancelled_after_conduct",
                        "affected_candidates_count": 908580,
                        "is_anchor_case": true
                    }
                }
            }),
        ));
        tasks.push((
            "prj-p9-ut-delhi-cuet-ug-0008".to_string(),
            json!({
                "expected_sha256": format!("{:064x}", 402),
                "context": {
                    "auditing_government_exams": {
                        "exam_name": "CUET (UG) Delhi",
                        "exam_slug": "cuet-ug-delhi",
                        "exam_year": 2024,
                        "jurisdiction": "UT:Delhi",
                        "jurisdiction_level": "ut",
                        "state_or_ut": "Delhi",
                        "authority": "National Testing Agency (NTA)",
                        "authority_key": "national-testing-agency",
                        "authority_type": "central_testing_agency",
                        "disruption_type": "rescheduled",
                        "is_anchor_case": true
                    }
                }
            }),
        ));

        for (tid, payload) in &tasks {
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
                 VALUES (?, 'mis-p9', 'auditing-government-exams', 'P9', 'audit', ?, 'inst', 'completed', ?, ?, ?)",
                &[
                    DbValue::from(tid.as_str()),
                    DbValue::from(tid.as_str()),
                    DbValue::from(payload.to_string()),
                    DbValue::from(now),
                    DbValue::from(now),
                ],
            )
            .await
            .unwrap();
        }

        // Insert stale pre-correction verified findings for 0294 & 0720 (`W3-AWD-H01`)
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, quarantined, anomaly_metrics_json, submitted_by, created_at) \
             VALUES \
               ('fnd-0294', 'mis-p9', 'auditing-government-exams', 'prj-p9-ut-delhi-delhi-motor-vehicle-inspector-0294', 'P9', 'services', 'UT:Delhi', '2026', 'medium', 'P9-PARTIAL-REEXAM-OR-GLITCH', 'https://dsssb.delhi.gov.in/392.pdf', 'DSSSB 0294', 's', 'DSSSB', 'verified', 0, '{\"disruption_type\":\"partial_reexam_or_glitch\",\"disruption_reason_category\":\"technical_or_cbt_glitch\",\"affected_candidates_count\":179}', 'bot1', ?), \
               ('fnd-0720', 'mis-p9', 'auditing-government-exams', 'prj-p9-state-haryana-hpsc-technical-screening-test-0720', 'P9', 'services', 'State:Haryana', '2025', 'medium', 'P9-DELAYED', 'https://hpsc.gov.in/720.pdf', 'HPSC 0720', 's', 'HPSC', 'verified', 0, '{\"disruption_type\":\"delayed\",\"disruption_reason_category\":\"administrative_or_logistical\",\"affected_candidates_count\":0}', 'bot1', ?)",
            &[DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (st, body) = get_json(&app, "/api/projects/auditing-government-exams/summary").await;
    assert_eq!(st, StatusCode::OK);
    let p9 = &body["auditing_government_exams"];

    // W3-AWD-H01: Curated manifest disruption_type & reason_category take precedence over stale findings
    assert_eq!(
        p9["by_disruption_type"]["delayed"]["documented_affected_candidates"],
        json!(179),
        "0294's 179 candidates must stay in `delayed`, not `partial_reexam_or_glitch`: {p9}"
    );
    assert_eq!(
        p9["by_disruption_type"]["partial_reexam_or_glitch"]["documented_affected_candidates"],
        json!(0)
    );
    assert_eq!(
        p9["headline_counts"]["cancelled_before_conduct"],
        json!(1),
        "0720 must remain `cancelled_before_conduct`, not stale `delayed`"
    );
    let lead_0294 = p9["leads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["finding_id"] == "fnd-0294")
        .expect("fnd-0294 lead");
    assert_eq!(lead_0294["disruption_type"], json!("delayed"));
    assert_eq!(
        lead_0294["disruption_reason_category"],
        json!("administrative_or_logistical")
    );

    // W3-AWD-M15: secondary_expected_sha256 counted (24 primary + 1 secondary = 25)
    assert_eq!(p9["unique_documents_count"], json!(25));

    // W3-AWD-H20: SSC, NTA, IMU promoted to Union of India / union; marb-nmc labeled multi_state
    let auths = p9["top_authorities"].as_array().unwrap();
    for key in [
        "staff-selection-commission",
        "national-testing-agency",
        "imu-mopsw",
    ] {
        let a = auths
            .iter()
            .find(|x| x["authority_key"] == key)
            .unwrap_or_else(|| panic!("missing authority {key}"));
        assert_eq!(
            a["jurisdiction"],
            json!("Union of India"),
            "W3-AWD-H20: {key} must be Union of India: {a}"
        );
        assert_eq!(a["jurisdiction_level"], json!("union"));
    }
    let marb = auths
        .iter()
        .find(|x| x["authority_key"] == "marb-nmc")
        .expect("marb-nmc");
    assert_eq!(marb["jurisdiction_level"], json!("multi_state"));
    assert_eq!(marb["jurisdiction"], json!("Multi-State (3 States & UTs)"));
    assert!(
        !marb["authority"]
            .as_str()
            .unwrap_or("")
            .contains("Andhra Pradesh"),
        "marb-nmc authority name must not latch single state: {marb}"
    );

    // W3-AWD-H22: UGC-NET June 2024 is #1 anchor; Union + UT anchors guaranteed; Haryana does not crowd out
    let anchors = p9["anchor_cases"].as_array().unwrap();
    assert_eq!(anchors.len(), 12);
    assert_eq!(
        anchors[0]["task_id"],
        json!("prj-p9-union-ugc-net-june-2024-0001")
    );
    assert!(anchors
        .iter()
        .any(|a| a["task_id"] == "prj-p9-union-ssc-cgle-0015"));
    assert!(anchors
        .iter()
        .any(|a| a["task_id"] == "prj-p9-ut-delhi-cuet-ug-0008"));
}

#[tokio::test]
async fn w3_awd_h21_p8_sgb_count_and_multistate_schemes() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None).await;
    let now = "2026-12-08T00:00:00Z";

    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('mis-p8', 'sovereign-lies', 'Sovereign Lies', 'd', 'welfare', 'P8', 'Union of India', 'MoF', 'active', ?)",
            &[DbValue::from(now)],
        )
        .await
        .unwrap();

        let p8_tasks = vec![
            (
                "p8-sgb-1",
                json!({"context":{"sovereign_lies":{"scheme_name":"Sovereign Gold Bond (SGB)","scheme_slug":"sovereign-gold-bond","jurisdiction":"Union of India","jurisdiction_level":"union","is_sgb_anchor":true}}}),
            ),
            (
                "p8-sgb-2",
                json!({"context":{"sovereign_lies":{"scheme_name":"Sovereign Gold Bond (SGB)","scheme_slug":"sovereign-gold-bond","jurisdiction":"Union of India","jurisdiction_level":"union","is_sgb_anchor":false}}}),
            ),
            (
                "p8-sgb-3",
                json!({"context":{"sovereign_lies":{"scheme_name":"Sovereign Gold Bond (SGB)","scheme_slug":"sovereign-gold-bond","jurisdiction":"Union of India","jurisdiction_level":"union"}}}),
            ),
            (
                "p8-nsap-ap",
                json!({"context":{"sovereign_lies":{"scheme_name":"Andhra Pradesh — National Social Assistance Programme (NSAP)","scheme_slug":"nsap-pension","jurisdiction":"State:Andhra Pradesh","jurisdiction_level":"state","state_or_ut":"Andhra Pradesh"}}}),
            ),
            (
                "p8-nsap-dl",
                json!({"context":{"sovereign_lies":{"scheme_name":"Delhi — National Social Assistance Programme (NSAP)","scheme_slug":"nsap-pension","jurisdiction":"UT:Delhi","jurisdiction_level":"ut","state_or_ut":"Delhi"}}}),
            ),
            (
                "p8-ops-rj",
                json!({"context":{"sovereign_lies":{"scheme_name":"Rajasthan Old Pension Scheme (OPS) Reversion","scheme_slug":"ops-reversion","jurisdiction":"State:Rajasthan","jurisdiction_level":"state","state_or_ut":"Rajasthan"}}}),
            ),
            (
                "p8-ops-pb",
                json!({"context":{"sovereign_lies":{"scheme_name":"Punjab Old Pension Scheme (OPS) Reversion","scheme_slug":"ops-reversion","jurisdiction":"State:Punjab","jurisdiction_level":"state","state_or_ut":"Punjab"}}}),
            ),
            (
                "p8-kusum-mh",
                json!({"context":{"sovereign_lies":{"scheme_name":"Maharashtra — PM-KUSUM Component-B Target Honored (97.3%)","scheme_slug":"pm-kusum-honored","jurisdiction":"State:Maharashtra","jurisdiction_level":"state","state_or_ut":"Maharashtra"}}}),
            ),
            (
                "p8-kusum-tn",
                json!({"context":{"sovereign_lies":{"scheme_name":"Tamil Nadu — PM-KUSUM Component-B Target Honored (100.0%)","scheme_slug":"pm-kusum-honored","jurisdiction":"State:Tamil Nadu","jurisdiction_level":"state","state_or_ut":"Tamil Nadu"}}}),
            ),
        ];
        for (tid, payload) in p8_tasks {
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
                 VALUES (?, 'mis-p8', 'sovereign-lies', 'P8', 'audit', ?, 'inst', 'completed', ?, ?, ?)",
                &[
                    DbValue::from(tid),
                    DbValue::from(tid),
                    DbValue::from(payload.to_string()),
                    DbValue::from(now),
                    DbValue::from(now),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    let (st, body) = get_json(&app, "/api/projects/sovereign-lies/summary").await;
    assert_eq!(st, StatusCode::OK);
    let p8 = &body["sovereign_lies"];

    assert_eq!(
        p8["sgb_tasks_count"],
        json!(3),
        "W3-AWD-H21: sgb_tasks_count must count all sovereign-gold-bond tasks: {p8}"
    );
    let schemes = p8["top_schemes"].as_array().unwrap();
    let nsap = schemes
        .iter()
        .find(|s| s["scheme_slug"] == "nsap-pension")
        .expect("nsap");
    assert_eq!(nsap["jurisdiction_level"], json!("multi_state"));
    assert_eq!(nsap["jurisdiction"], json!("Multi-State (2 States & UTs)"));
    assert!(nsap["state_or_ut"].is_null());
    assert_eq!(
        nsap["scheme_name"],
        json!("National Social Assistance Programme (NSAP)")
    );

    let ops = schemes
        .iter()
        .find(|s| s["scheme_slug"] == "ops-reversion")
        .expect("ops");
    assert_eq!(ops["jurisdiction_level"], json!("multi_state"));
    assert_eq!(
        ops["scheme_name"],
        json!("Old Pension Scheme (OPS) Reversion")
    );

    let kusum = schemes
        .iter()
        .find(|s| s["scheme_slug"] == "pm-kusum-honored")
        .expect("kusum");
    assert_eq!(kusum["jurisdiction_level"], json!("multi_state"));
    assert_eq!(
        kusum["scheme_name"],
        json!("PM-KUSUM Component-B Target Honored")
    );
}

#[tokio::test]
async fn w3_awd_m13_m15_p10_chain_consistency_prison_cleaning_and_secondary_docs() {
    let tmp = TempDir::new().expect("tmp");
    let (app, state) = make_hub(&tmp, None).await;
    let now = "2026-12-08T00:00:00Z";

    {
        let mut tx = state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('mis-p10', 'innocent-but-locked-up', 'Innocent But Locked Up', 'd', 'justice', 'P10', 'Union of India', 'Courts', 'active', ?)",
            &[DbValue::from(now)],
        )
        .await
        .unwrap();

        let p10_tasks = vec![
            (
                "p10-full4",
                json!({
                    "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "secondary_expected_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "context": {
                        "innocent_but_locked_up": {
                            "document_ref": "doc-1",
                            "state_ut": "Nagaland",
                            "prison_name": "CENTRAL JAIL DIMAPUR DIMAPUR NAGALAND Advocate fo",
                            "stage_1_acquittal_verified": true,
                            "stage_2_continued_detention_verified": true,
                            "stage_3_contempt_verified": true,
                            "stage_4_release_verified": true
                        }
                    }
                }),
            ),
            (
                "p10-part3",
                json!({
                    "expected_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                    "context": {
                        "innocent_but_locked_up": {
                            "document_ref": "doc-2",
                            "state_ut": "Sikkim",
                            "prison_name": "Central Prison, Rongyek and to the Jail Authority fo",
                            "stage_1_acquittal_verified": true,
                            "stage_2_continued_detention_verified": true,
                            "stage_3_contempt_verified": true,
                            "stage_4_release_verified": false
                        }
                    }
                }),
            ),
            (
                "p10-garbage-prison",
                json!({
                    "expected_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                    "context": {
                        "innocent_but_locked_up": {
                            "document_ref": "doc-3",
                            "state_ut": "Delhi",
                            "prison_name": "Central Jail on dated",
                            "stage_1_acquittal_verified": true,
                            "stage_2_continued_detention_verified": false,
                            "stage_3_contempt_verified": false,
                            "stage_4_release_verified": false
                        }
                    }
                }),
            ),
            (
                "p10-generic-prison",
                json!({
                    "expected_sha256": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                    "context": {
                        "innocent_but_locked_up": {
                            "document_ref": "doc-4",
                            "state_ut": "Delhi",
                            "prison_name": "Prison / Custody Facility (Delhi)",
                            "stage_1_acquittal_verified": false,
                            "stage_2_continued_detention_verified": false,
                            "stage_3_contempt_verified": false,
                            "stage_4_release_verified": false
                        }
                    }
                }),
            ),
            (
                "p10-clean-edge",
                json!({
                    "expected_sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    "context": {
                        "innocent_but_locked_up": {
                            "document_ref": "doc-5",
                            "state_ut": "Tamil Nadu",
                            "prison_name": "Special Prison for Women, Puzhal",
                            "overrun_mechanism": "timely_release_or_compliant"
                        }
                    }
                }),
            ),
        ];
        for (tid, payload) in p10_tasks {
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
                 VALUES (?, 'mis-p10', 'innocent-but-locked-up', 'P10', 'audit', ?, 'inst', 'completed', ?, ?, ?)",
                &[
                    DbValue::from(tid),
                    DbValue::from(tid),
                    DbValue::from(payload.to_string()),
                    DbValue::from(now),
                    DbValue::from(now),
                ],
            )
            .await
            .unwrap();
        }
        // Stale verified finding claiming `full_4_stage_chain` on the 3-stage task (`W3-AWD-M13`)
        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, task_id, methodology_code, pillar, jurisdiction, fiscal_year, severity, rule_triggered, source_url, title, summary, entity_name, status, quarantined, anomaly_metrics_json, submitted_by, created_at) \
             VALUES ('f-p10-drift', 'mis-p10', 'innocent-but-locked-up', 'p10-part3', 'P10', 'justice', 'State:Sikkim', '2025', 'high', 'P10', 'https://hc.sikkim.gov.in/1.pdf', 'Drift Test', 's', 'HC', 'verified', 0, '{\"chain_status\":\"full_4_stage_chain\"}', 'bot1', ?)",
            &[DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (st, body) = get_json(&app, "/api/projects/innocent-but-locked-up/summary").await;
    assert_eq!(st, StatusCode::OK);
    let p10 = &body["innocent_but_locked_up"];

    // W3-AWD-M13: Zero self-contradiction between `full_4_stage_tasks` and `by_chain_status`
    assert_eq!(p10["full_4_stage_tasks"], json!(1));
    assert_eq!(p10["by_chain_status"]["full_4_stage_chain"], json!(1));
    assert_eq!(p10["by_chain_status"]["partial_3_stage"], json!(1));
    assert_eq!(p10["by_chain_status"]["institutional_record"], json!(2));
    assert_eq!(p10["by_chain_status"]["compliant_control"], json!(1));

    // W3-AWD-M13: Cleaned prisons exclude OCR bleed & generic labels while preserving clean names
    assert_eq!(p10["prisons_named"], json!(3));
    let prison_names: Vec<&str> = p10["top_prisons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["prison_name"].as_str())
        .collect();
    assert!(prison_names.contains(&"CENTRAL JAIL DIMAPUR NAGALAND"));
    assert!(prison_names.contains(&"Central Prison, Rongyek"));
    assert!(prison_names.contains(&"Special Prison for Women, Puzhal"));
    let serialized_prisons = p10["top_prisons"].to_string();
    assert!(!serialized_prisons.contains("Advocate fo"));
    assert!(!serialized_prisons.contains("and to the Jail"));
    assert!(!serialized_prisons.contains("on dated"));
    assert!(!serialized_prisons.contains("Custody Facility"));

    // W3-AWD-M15: 5 primary SHA-256 + 1 secondary SHA-256 = 6 unique documents
    assert_eq!(p10["unique_documents_covered"], json!(6));
}

#[tokio::test]
async fn w3_visuals_real_p8_p9_p10_manifests_match_expected_invariants() {
    let repo_projects = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("projects");
    let tmp = TempDir::new().expect("tmp");
    let pdir = tmp.path().join("projects");
    std::fs::create_dir_all(&pdir).expect("mkdir");
    for slug in [
        "sovereign-lies",
        "auditing-government-exams",
        "innocent-but-locked-up",
    ] {
        std::fs::copy(
            repo_projects.join(format!("{slug}.json")),
            pdir.join(format!("{slug}.json")),
        )
        .expect("copy manifest");
    }

    let (app, _state) = make_hub(&tmp, Some(pdir)).await;

    // P8 real manifest
    let (st8, b8) = get_json(&app, "/api/projects/sovereign-lies/summary").await;
    assert_eq!(st8, StatusCode::OK);
    let p8 = &b8["sovereign_lies"];
    assert_eq!(p8["sgb_tasks_count"], json!(73));
    let p8_multi: Vec<&Value> = p8["top_schemes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["jurisdiction_level"] == "multi_state")
        .collect();
    assert_eq!(p8_multi.len(), 17, "expected 17 multi-state P8 schemes");
    for s in p8_multi {
        assert!(s["state_or_ut"].is_null());
        assert!(s["jurisdiction"]
            .as_str()
            .unwrap_or("")
            .starts_with("Multi-State ("));
    }

    // P9 real manifest
    let (st9, b9) = get_json(&app, "/api/projects/auditing-government-exams/summary").await;
    assert_eq!(st9, StatusCode::OK);
    let p9 = &b9["auditing_government_exams"];
    assert_eq!(p9["unique_documents_count"], json!(852));
    let p9_anchors = p9["anchor_cases"].as_array().unwrap();
    assert_eq!(p9_anchors.len(), 12);
    assert!(
        p9_anchors[0]["task_id"]
            .as_str()
            .unwrap_or("")
            .contains("ugc-net-june-2024-0001"),
        "UGC-NET June 2024 must lead P9 anchor_cases: {:?}",
        p9_anchors[0]
    );
    let p9_auths = p9["top_authorities"].as_array().unwrap();
    for key in [
        "staff-selection-commission",
        "national-testing-agency",
        "central-board-of-secondary-education",
        "union-public-service-commission",
        "rrb-railways",
        "imu-mopsw",
    ] {
        let a = p9_auths
            .iter()
            .find(|x| x["authority_key"] == key)
            .unwrap_or_else(|| panic!("missing {key}"));
        assert_eq!(a["jurisdiction_level"], json!("union"), "{key}: {a}");
        assert_eq!(a["jurisdiction"], json!("Union of India"), "{key}: {a}");
    }
    let marb = p9_auths
        .iter()
        .find(|x| x["authority_key"] == "marb-nmc")
        .expect("marb-nmc");
    assert_eq!(marb["jurisdiction_level"], json!("multi_state"));

    // P10 real manifest
    let (st10, b10) = get_json(&app, "/api/projects/innocent-but-locked-up/summary").await;
    assert_eq!(st10, StatusCode::OK);
    let p10 = &b10["innocent_but_locked_up"];
    assert_eq!(p10["unique_documents_covered"], json!(1002));
    assert_eq!(p10["full_4_stage_tasks"], json!(13));
    assert_eq!(p10["by_chain_status"]["full_4_stage_chain"], json!(13));
    assert_eq!(p10["by_chain_status"]["partial_3_stage"], json!(109));
    assert_eq!(p10["by_chain_status"]["institutional_record"], json!(744));
    assert_eq!(p10["by_chain_status"]["compliant_control"], json!(134));
    let p10_prisons_txt = p10["top_prisons"].to_string();
    for bad in [
        "Advocate fo",
        "Counsel for",
        "on dated",
        "and to the Jail",
        "Custody Facility",
    ] {
        assert!(
            !p10_prisons_txt.contains(bad),
            "W3-AWD-M13: leaked OCR/generic fragment {bad:?} in P10 top_prisons"
        );
    }
}
