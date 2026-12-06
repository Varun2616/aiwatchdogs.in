#![forbid(unsafe_code)]

use aiwatchdogs_engines::gov_pages::{observe_html_pages, observe_site};
use aiwatchdogs_engines::registry::run_engine;
use aiwatchdogs_engines::{Context, Record};
use serde_json::{json, Value};

fn make_record(v: Value) -> Record {
    serde_json::from_value(v).expect("valid record object")
}

fn make_m1_records() -> Vec<Record> {
    (0..4)
        .map(|i| {
            make_record(json!({
                "tender_id": format!("T-AW012-{i}"),
                "buyer_name": "Public Works Department Division I",
                "vendor_name": "Apex Builders Pvt Ltd",
                "procurement_method": "open",
                "bid_count": 1,
                "award_value_inr": 5_000_000.0,
                "fiscal_year": "FY2024-25"
            }))
        })
        .collect()
}

fn make_p1_record_and_ctx(extra: Value) -> (Vec<Record>, Context) {
    let rec = make_record(json!({
        "page": 1,
        "raw_text": "DEMAND NO. 51 POLICE\n5. Delhi Police 10000.00 500.00 10500.00 11000.00 600.00 11600.00 13000.00 700.00 13700.00 12000.00 800.00 12800.00\n"
    }));
    let mut ctx: Context = serde_json::from_value(json!({
        "jurisdiction": "NCT of Delhi",
        "max_pdf_chars": 500000,
        "budget_lines": [{
            "key": "delhi-police-total",
            "entity": "Delhi Police",
            "label": "Demand No. 51 line 5 'Delhi Police'",
            "unit": "crore",
            "parts": [{
                "page": 1,
                "pattern": r"^\s*5\.\s*Delhi Police\b",
                "values": {"actual": 2, "be": 5, "re": 8, "be_next": 11}
            }],
            "years": {"actual": "FY2023-24", "be": "FY2024-25", "re": "FY2024-25", "be_next": "FY2025-26"}
        }],
        "comparisons": [{"a": "re", "b": "be", "label": "RE vs BE", "threshold_pct": 10}]
    }))
    .expect("base p1 ctx");
    if let Value::Object(map) = extra {
        for (k, v) in map {
            ctx.insert(k, v);
        }
    }
    (vec![rec], ctx)
}

fn make_ub1_records_and_ctx(extra: Value) -> (Vec<Record>, Context) {
    let r1 = make_record(json!({
        "page": 1,
        "document": "primary",
        "raw_text": "DEMAND NO. 42\n1. Secretariat 100.00 100.00 100.00 100.00 100.00 100.00 100.00 100.00 100.00\n"
    }));
    let r2 = make_record(json!({
        "page": 1,
        "document": "secondary",
        "raw_text": "DEMAND NO. 44\n1. Secretariat 50.00 50.00 50.00 50.00 50.00 50.00 50.00 50.00 50.00\n"
    }));
    let mut ctx: Context = serde_json::from_value(json!({
        "retrieval_url": "https://www.indiabudget.gov.in/budget2020-21/doc/eb/sbe42.pdf",
        "expected_sha256": "a".repeat(64),
        "secondary_url": "https://www.indiabudget.gov.in/budget2021-22/doc/eb/sbe44.pdf",
        "secondary_expected_sha256": "b".repeat(64),
        "union_budget": {
            "financial_year": "2019-20",
            "estimates_document": {"budget": "2020-21", "demand_no": "42"},
            "actuals_document": {"budget": "2021-22", "demand_no": 44},
            "lines": [{
                "key": "1",
                "estimates": [{"number": "1", "name": "Secretariat"}],
                "actuals": [{"number": "1", "name": "Secretariat"}]
            }]
        }
    }))
    .expect("base ub1 ctx");
    if let Value::Object(map) = extra {
        for (k, v) in map {
            ctx.insert(k, v);
        }
    }
    (vec![r1, r2], ctx)
}

#[test]
fn aw012_p6_never_emits_loksabha_zero_on_non_numeric_values() {
    for bad_val in [
        json!("N/A"),
        json!(false),
        json!(true),
        json!(0),
        json!("0"),
        json!(""),
    ] {
        let records = vec![make_record(json!({
            "assuNo": "LS-42",
            "loksabha": bad_val,
            "status": "PENDING",
            "date": "2024-01-15"
        }))];

        // 1. Falls back to spec.loksabha when row loksabha is non-numeric/zero
        let ctx_fallback: Context = serde_json::from_value(json!({
            "as_of_date": "2025-01-01",
            "parliaments_to_do_list": {
                "assurance_ref": "LS-42",
                "house_code": "LS",
                "loksabha": 17,
                "ministry": "Ministry of Health"
            }
        }))
        .expect("ctx fallback");
        let res_fb = run_engine("P6", &records, &ctx_fallback).expect("run P6 fallback");
        assert_eq!(res_fb.leads.len(), 1);
        assert_eq!(
            res_fb.leads[0].anomaly_metrics.get("loksabha"),
            Some(&json!(17))
        );

        // 2. Emits null (never 0) when both row and spec loksabha are non-numeric/zero
        let ctx_null: Context = serde_json::from_value(json!({
            "as_of_date": "2025-01-01",
            "parliaments_to_do_list": {
                "assurance_ref": "LS-42",
                "house_code": "LS",
                "loksabha": "TBD",
                "ministry": "Ministry of Health"
            }
        }))
        .expect("ctx null");
        let res_null = run_engine("P6", &records, &ctx_null).expect("run P6 null");
        assert_eq!(res_null.leads.len(), 1);
        assert_ne!(
            res_null.leads[0].anomaly_metrics.get("loksabha"),
            Some(&json!(0)),
            "AW-012: P6 must never emit loksabha: 0 for {bad_val:?}"
        );
        assert_eq!(
            res_null.leads[0].anomaly_metrics.get("loksabha"),
            Some(&Value::Null)
        );
    }
}

#[test]
fn aw012_legacy_engines_fail_closed_on_digest_failure_while_preserving_single_pdf_p1() {
    let m1_records = make_m1_records();

    // 1. M1, P1, UB1 fail closed on digest_verified: false
    let mut ctx_false = Context::new();
    ctx_false.insert("digest_verified".into(), json!(false));
    for (code, recs, ctx) in [
        ("M1", m1_records.clone(), ctx_false.clone()),
        {
            let (r, c) = make_p1_record_and_ctx(json!({"digest_verified": false}));
            ("P1", r, c)
        },
        {
            let (r, c) = make_ub1_records_and_ctx(json!({"digest_verified": false}));
            ("UB1", r, c)
        },
    ] {
        let res = run_engine(code, &recs, &ctx).expect("run_engine");
        assert!(
            res.leads.is_empty(),
            "{code} must emit 0 leads on digest_verified=false"
        );
        assert_eq!(res.unevaluable_count, recs.len().max(1));
        assert_eq!(res.engine_meta["verdict"], json!("unevaluable"));
    }

    // 2. M1, P1, UB1 fail closed on primary SHA mismatch
    let mut ctx_sha_mismatch = Context::new();
    ctx_sha_mismatch.insert("expected_sha256".into(), json!("a".repeat(64)));
    ctx_sha_mismatch.insert("observed_sha256".into(), json!("f".repeat(64)));
    for (code, recs, ctx) in [
        ("M1", m1_records.clone(), ctx_sha_mismatch),
        {
            let (r, c) = make_p1_record_and_ctx(json!({
                "expected_sha256": "a".repeat(64),
                "observed_sha256": "f".repeat(64)
            }));
            ("P1", r, c)
        },
        {
            let (r, c) = make_ub1_records_and_ctx(json!({
                "observed_sha256": "f".repeat(64)
            }));
            ("UB1", r, c)
        },
    ] {
        let res = run_engine(code, &recs, &ctx).expect("run_engine");
        assert!(
            res.leads.is_empty(),
            "{code} must emit 0 leads on primary SHA mismatch"
        );
        assert_eq!(res.unevaluable_count, recs.len().max(1));
        assert_eq!(res.engine_meta["verdict"], json!("unevaluable"));
    }

    // 3. Single-PDF P1 run with digest_verified: true, secondary_digest_verified: false
    //    (and NO secondary dataset context configured) MUST evaluate normally!
    let (p1_recs, p1_single_ctx) = make_p1_record_and_ctx(json!({
        "digest_verified": true,
        "observed_sha256": "a".repeat(64),
        "secondary_digest_verified": false
    }));
    let p1_ok = run_engine("P1", &p1_recs, &p1_single_ctx).expect("single-PDF P1");
    assert_eq!(p1_ok.unevaluable_count, 0);
    assert_eq!(p1_ok.leads.len(), 1);
    assert_ne!(
        p1_ok.engine_meta.get("verdict"),
        Some(&json!("unevaluable"))
    );

    // 4. P1 run WITH secondary dataset context + secondary_digest_verified: false MUST fail closed!
    let (p1_recs2, p1_sec_ctx) = make_p1_record_and_ctx(json!({
        "digest_verified": true,
        "secondary_digest_verified": false,
        "secondary_url": "https://www.indiabudget.gov.in/secondary.pdf"
    }));
    let p1_sec_fail = run_engine("P1", &p1_recs2, &p1_sec_ctx).expect("P1 secondary fail");
    assert!(p1_sec_fail.leads.is_empty());
    assert_eq!(p1_sec_fail.unevaluable_count, 1);
    assert_eq!(p1_sec_fail.engine_meta["verdict"], json!("unevaluable"));
}

#[tokio::test]
async fn aw014_gov_pages_observe_site_and_html_smoke() {
    let invalid = observe_site(&json!({"domain": "not..valid"})).await;
    assert_eq!(invalid["outcome"], json!("unassessable"));
    assert_eq!(invalid["reason"], json!("invalid_domain"));

    let insecure = observe_site(&json!({
        "domain": "example.gov.in",
        "url": "http://example.gov.in/"
    }))
    .await;
    assert_eq!(insecure["outcome"], json!("unassessable"));

    let html_res = observe_html_pages(
        "example.gov.in",
        &[(
            "https://example.gov.in/".to_string(),
            "<!doctype html><html lang=\"en\"><head><title>Ministry Portal</title></head><body><a href=\"/contact\">Contact Us</a><a href=\"/rti\">RTI</a><p>pio@example.gov.in</p></body></html>".to_string(),
            Vec::new(),
        )],
    );
    assert_eq!(html_res["domain"], json!("example.gov.in"));
    assert_eq!(html_res["outcome"], json!("observed"));
}
