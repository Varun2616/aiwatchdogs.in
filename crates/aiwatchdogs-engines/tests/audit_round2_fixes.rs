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
    let est_text = [
        "Notes on Demands for Grants, 2020-2021  57",
        "No. 42/Department of Health and Family Welfare",
        "MINISTRY OF HEALTH AND FAMILY WELFARE",
        "DEMAND NO. 42",
        "Department of Health and Family Welfare",
        "(In ` crores)",
        "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
        "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
        "A. The Budget allocations, net of recoveries, are given below:",
        "1. Secretariat 50.00 ... 50.00 100.00 ... 100.00 60.00 ... 60.00 120.00 ... 120.00",
        "Grand Total 50.00 ... 50.00 100.00 ... 100.00 60.00 ... 60.00 120.00 ... 120.00",
    ]
    .join("\n");
    let act_text = [
        "Notes on Demands for Grants, 2021-2022  61",
        "No. 44/Department of Health and Family Welfare",
        "MINISTRY OF HEALTH AND FAMILY WELFARE",
        "DEMAND NO. 44",
        "Department of Health and Family Welfare",
        "(In ` crores)",
        "Actual 2019-2020 Budget 2020-2021 Revised 2020-2021 Budget 2021-2022",
        "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
        "A. The Budget allocations, net of recoveries, are given below:",
        "1. Secretariat 55.00 ... 55.00 120.00 ... 120.00 110.00 ... 110.00 130.00 ... 130.00",
        "Grand Total 55.00 ... 55.00 120.00 ... 120.00 110.00 ... 110.00 130.00 ... 130.00",
    ]
    .join("\n");
    let r1 = make_record(json!({
        "page": 1,
        "document": "primary",
        "raw_text": est_text
    }));
    let r2 = make_record(json!({
        "page": 1,
        "document": "secondary",
        "raw_text": act_text
    }));
    let mut ctx: Context = serde_json::from_value(json!({
        "retrieval_url": "https://www.indiabudget.gov.in/budget2020-21/doc/eb/sbe42.pdf",
        "expected_sha256": "a".repeat(64),
        "secondary_url": "https://www.indiabudget.gov.in/budget2021-22/doc/eb/sbe44.pdf",
        "secondary_expected_sha256": "b".repeat(64),
        "union_budget": {
            "financial_year": "2019-20",
            "estimates_document": {"budget": "2020-21", "demand_no": 42},
            "actuals_document": {"budget": "2021-22", "demand_no": 44},
            "lines": [{
                "key": "1",
                "estimates": [{"number": "1", "name": "Secretariat"}],
                "actuals": [{"number": "1", "name": "Secretariat"}],
                "link": "name+figure"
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

    // 5. VB-L75: UB1 fixture with 12-column SBE rows emits a positive lead when digests verify!
    let (ub1_recs_ok, ub1_ctx_ok) = make_ub1_records_and_ctx(json!({
        "digest_verified": true,
        "secondary_digest_verified": true,
        "observed_sha256": "a".repeat(64),
        "secondary_observed_sha256": "b".repeat(64)
    }));
    let ub1_ok = run_engine("UB1", &ub1_recs_ok, &ub1_ctx_ok).expect("valid UB1");
    assert_eq!(
        ub1_ok.leads.len(),
        1,
        "UB1 12-column fixture must positively emit an unspent-funds lead"
    );
    assert_eq!(ub1_ok.unevaluable_count, 0);
}

#[test]
fn aw012_vb_h59_single_doc_secondary_digest_false_succeeds_across_p5_to_p10_and_or1() {
    let sha_a = "a".repeat(64);
    let add_single_doc_flags = |mut ctx: Context| -> Context {
        ctx.insert("digest_verified".into(), json!(true));
        ctx.insert("observed_sha256".into(), json!(sha_a.clone()));
        ctx.insert("secondary_digest_verified".into(), json!(false));
        ctx
    };

    // OR1
    let or1_recs = vec![make_record(json!({
        "page": 42,
        "raw_text": "6.3.1.2 Duplicate claim for rural electrification connections\nDespite getting the required grant under DDUGJY, grant of Rs. 7.53 crore from REC was also claimed under SAUBHAGYA, resulting in double payment to DISCOMs for the same work."
    }))];
    let or1_ctx = add_single_doc_flags(
        serde_json::from_value(json!({
            "retrieval_url": "https://d1jmc0u14z2tmp.cloudfront.net/uploads/download_audit_report/2025/test.pdf",
            "expected_sha256": sha_a,
            "source_landing_page": "https://cag.gov.in/en/audit-report/details/999999",
            "jurisdiction": "Union of India",
            "one_road_two_bills": {
                "report": {"cag_id": "999999", "report_no": "Report No. 17 of 2025", "year": "2025", "title": "Performance Audit Report on Rural Works", "sector": "Social Infrastructure"},
                "windows": [{"key": "r999999-p042-b00", "page": 42, "block_index": 0, "line_start": 0, "line_end": 2}],
                "thresholds": {"min_amount_inr": 0}
            }
        }))
        .unwrap(),
    );
    let or1_res = run_engine("OR1", &or1_recs, &or1_ctx).expect("OR1 single doc");
    assert_eq!(
        or1_res.leads.len(),
        1,
        "OR1 must succeed on single-doc secondary_digest_verified=false"
    );

    // P5
    let p5_recs = vec![
        make_record(
            json!({"page": 32, "raw_text": "32\nTable 2.2: State wise highlights of the UDISE+ 2025-26 data: Schools, Enrolments and Teachers\nIndia/State/UT\nSchools with Single Teachers Enrolments in Single Teacher Schools\nIndia 1466682 247219766 10273020 24 7 169 5663 20667 100843 2912147\nJharkhand 44378 7505425 209586 36 5 169 125 43 9827 440346\n"}),
        ),
        make_record(
            json!({"page": 42, "raw_text": "42\nTable 3.3: Number of schools by management and school category, 2025-26: Government\nIndia 1005245 612066 204617 63260 16040 24942 12082 27683 26426 15465 2664\nJharkhand 35788 21261 11426 17 1484 74 223 407 479 350 67\n"}),
        ),
        make_record(
            json!({"page": 54, "raw_text": "54\nTable 4.3: Number of teachers by management and school category, 2025-26: Government\nIndia 5134623 1754291 1300692 231309 197668 268252 72904 497095 569629 210581 32202\nJharkhand 116372 35945 45088 100 14379 516 1427 7530 5216 5630 541\n"}),
        ),
        make_record(
            json!({"page": 86, "raw_text": "86\nTable 5.2: Enrolment of students by school management and level of school education, 2025-26: Government\nIndia 118903585 3537362 53724337 33347829 87072166 16991487 11302570\nJharkhand 4811600 41435 2220821 1349141 3569962 731469 468734\n"}),
        ),
    ];
    let p5_ctx = add_single_doc_flags(
        serde_json::from_value(json!({
            "retrieval_url": "https://dashboard.udiseplus.gov.in/report2026/static/media/test.pdf",
            "expected_sha256": sha_a,
            "source_landing_page": "https://dashboard.udiseplus.gov.in/",
            "official_publisher": "Ministry of Education",
            "one_teacher_five_grades": {
                "academic_year": "2025-26",
                "state_name": "Jharkhand",
                "state_key": "jharkhand",
                "is_ut": false,
                "source_document_title": "UDISE+ 2025-26 Booklet",
                "table_pages": {"table_2_2": 32, "table_3_3": 42, "table_4_3": 54, "table_5_2": 86}
            }
        }))
        .unwrap(),
    );
    let p5_res = run_engine("P5", &p5_recs, &p5_ctx).expect("P5 single doc");
    assert_eq!(
        p5_res.leads.len(),
        1,
        "P5 must succeed on single-doc secondary_digest_verified=false"
    );

    // P6
    let p6_recs = vec![make_record(json!({
        "assuNo": "LS-SINGLE-1",
        "loksabha": 18,
        "status": "PENDING",
        "date": "2024-01-15"
    }))];
    let p6_ctx = add_single_doc_flags(
        serde_json::from_value(json!({
            "expected_sha256": sha_a,
            "as_of_date": "2025-01-01",
            "parliaments_to_do_list": {
                "assurance_ref": "LS-SINGLE-1",
                "house_code": "LS",
                "loksabha": 18,
                "ministry": "Ministry of Health"
            }
        }))
        .unwrap(),
    );
    let p6_res = run_engine("P6", &p6_recs, &p6_ctx).expect("P6 single doc");
    assert_eq!(
        p6_res.leads.len(),
        1,
        "P6 must succeed on single-doc secondary_digest_verified=false"
    );

    // P7
    let p7_recs: Vec<Record> = (1..=4)
        .map(|i| {
            make_record(json!({
                "tender_id": format!("T-S{i}"),
                "ocid": format!("ocds-9t57fa-T-S{i}"),
                "tender_title": format!("Rural road {i}"),
                "buyer_name": "Public Works Roads Department, Assam",
                "vendor_name": "M/s Brahmaputra Infra Pvt. Ltd.",
                "bid_count": 1,
                "procurement_method": "open",
                "award_value_inr": 15_000_000.0,
                "award_date": "2021-07-05",
                "fiscal_year": "FY2021-22",
                "jurisdiction": "State:Assam",
                "source_row_index": i
            }))
        })
        .collect();
    let p7_ctx = add_single_doc_flags(
        serde_json::from_value(json!({
            "retrieval_url": "https://raw.githubusercontent.com/CivicDataLab/assam-tenders-data/1e12e516748130c15398b2501fb092bfa7413941/data/tenders.csv",
            "expected_sha256": sha_a,
            "only_one_bid": {
                "case_key": "p7-single-doc",
                "audit_mode": "both",
                "portal": "assamtenders.gov.in",
                "jurisdiction": "State:Assam",
                "authority": "Public Works Roads Department, Assam",
                "fiscal_year": "FY2021-22",
                "record_selector": {"match_field": "tender_id", "match_value": "T-S1", "tender_id": "T-S1"},
                "cohort_filter": {"buyer_field": "buyer_name", "buyer_value": "Public Works Roads Department, Assam", "winner_field": "vendor_name"}
            }
        }))
        .unwrap(),
    );
    let p7_res = run_engine("P7", &p7_recs, &p7_ctx).expect("P7 single doc");
    assert_eq!(
        p7_res.leads.len(),
        1,
        "P7 must succeed on single-doc secondary_digest_verified=false"
    );

    // P8 (single-document promise + walkback in same PDF)
    let p8_recs = vec![make_record(json!({
        "document": "primary",
        "page": 1,
        "raw_text": "Finance Act 2016 Section 47(viic) Sovereign Gold Bond Scheme: capital gains exemption on redemption. Finance Bill 2026 Clause 35 restricts exemption to original subscriber holding continuously until maturity."
    }))];
    let p8_ctx = add_single_doc_flags(
        serde_json::from_value(json!({
            "retrieval_url": "https://www.indiabudget.gov.in/doc/memo.pdf",
            "expected_sha256": sha_a,
            "sovereign_lies": {
                "case_key": "p8-single-doc",
                "scheme_name": "Sovereign Gold Bond Scheme",
                "scheme_slug": "sovereign-gold-bond",
                "jurisdiction": "Union of India",
                "jurisdiction_level": "union",
                "authority": "Ministry of Finance",
                "scheme_category": "sovereign_bonds_small_savings",
                "promise_date": "2015-10-30",
                "promise_summary": "Capital gains exemption on redemption.",
                "promise_document_ref": "Finance Act 2016",
                "promise_evidence_tokens": ["Sovereign Gold Bond", "47(viic)", "capital gains"],
                "walkback_date": "2026-02-01",
                "walkback_summary": "Restricted to original subscriber holding continuously until maturity.",
                "walkback_document_ref": "Finance Bill 2026",
                "walkback_evidence_tokens": ["original subscriber", "continuously until maturity"],
                "walkback_mechanism": "retroactive_tax_reversal",
                "retroactive_impact": "retroactive_existing_holders",
                "promised_metric": "Full exemption",
                "revised_metric": "Original subscribers only",
                "affected_group": "Secondary-market holders",
                "source_format": "pdf"
            }
        }))
        .unwrap(),
    );
    let p8_res = run_engine("P8", &p8_recs, &p8_ctx).expect("P8 single doc");
    assert_eq!(
        p8_res.leads.len(),
        1,
        "P8 must succeed on single-doc secondary_digest_verified=false"
    );

    // P9 (single-document schedule + cancellation in same PDF)
    let p9_recs = vec![make_record(json!({
        "document": "primary",
        "page": 1,
        "raw_text": "National Testing Agency Public Notice: UGC-NET June 2024 conducted on 18 June 2024. Ministry of Education Press Release 19 June 2024: UGC-NET June 2024 examination cancelled."
    }))];
    let p9_ctx = add_single_doc_flags(
        serde_json::from_value(json!({
            "retrieval_url": "https://www.nta.ac.in/Download/Notice/Notice_20240618_UGCNET.pdf",
            "expected_sha256": sha_a,
            "auditing_government_exams": {
                "case_key": "p9-single-doc",
                "exam_name": "UGC-NET June 2024",
                "exam_slug": "ugc-net-june-2024",
                "exam_year": 2024,
                "jurisdiction": "Union of India",
                "jurisdiction_level": "union",
                "authority": "National Testing Agency (NTA)",
                "exam_category": "teaching_and_faculty",
                "scheduled_date": "2024-06-18",
                "actual_or_event_date": "2024-06-19",
                "disruption_type": "cancelled_after_conduct",
                "students_took_exam_before_cancellation": true,
                "schedule_summary": "Conducted on 18 June 2024.",
                "schedule_document_ref": "NTA Public Notice",
                "schedule_evidence_tokens": ["UGC-NET", "18 June 2024", "National Testing Agency"],
                "outcome_summary": "Cancelled on 19 June 2024.",
                "outcome_document_ref": "MoE Press Release",
                "outcome_evidence_tokens": ["UGC-NET", "cancelled", "19 June 2024"],
                "disruption_reason_category": "paper_integrity_compromise",
                "source_format": "pdf"
            }
        }))
        .unwrap(),
    );
    let p9_res = run_engine("P9", &p9_recs, &p9_ctx).expect("P9 single doc");
    assert_eq!(
        p9_res.leads.len(),
        1,
        "P9 must succeed on single-doc secondary_digest_verified=false"
    );

    // P10 (single-document court order containing both custody & contempt tokens)
    let p10_recs = vec![make_record(json!({
        "document": "primary",
        "page": 1,
        "raw_text": "Supreme Court Crl.A. No. 2295 of 2025 release order for District Jail, Ghaziabad. M.A. No. 1086 of 2025: judicial inquiry ordered and INR 5,00,000 provisional compensation directed."
    }))];
    let p10_ctx = add_single_doc_flags(
        serde_json::from_value(json!({
            "retrieval_url": "https://api.sci.gov.in/supremecourt/2025/2295/order.pdf",
            "expected_sha256": sha_a,
            "innocent_but_locked_up": {
                "case_key": "p10-single-doc",
                "case_title": "District Jail Ghaziabad Overrun",
                "portal_category": "court_portal",
                "court_tier": "supreme_court",
                "state_ut": "Uttar Pradesh",
                "jurisdiction": "State:Uttar Pradesh",
                "year": 2025,
                "document_date": "2025-06-25",
                "document_ref": "M.A. No. 1086 of 2025",
                "overrun_mechanism": "post_acquittal_contempt_overrun",
                "stage_1_acquittal_verified": true,
                "acquittal_order_date": "2025-04-29",
                "acquittal_court": "Supreme Court of India",
                "acquittal_case_number": "Crl.A. No. 2295 of 2025",
                "acquittal_order_type": "bail_release_order",
                "stage_2_continued_detention_verified": true,
                "prison_name": "District Jail, Ghaziabad",
                "custody_authority": "Superintendent, District Jail, Ghaziabad",
                "overrun_days": 28,
                "stage_3_contempt_verified": true,
                "contempt_case_number": "M.A. No. 1086 of 2025",
                "contempt_court": "Supreme Court of India",
                "contempt_order_date": "2025-06-25",
                "stage_4_release_verified": true,
                "release_date": "2025-06-24",
                "release_verified": true,
                "compensation_inr": 500000.0,
                "custody_order_evidence_tokens": ["Crl.A. No. 2295", "District Jail, Ghaziabad", "release order"],
                "contempt_or_outcome_evidence_tokens": ["M.A. No. 1086", "5,00,000", "judicial inquiry"],
                "source_format": "pdf"
            }
        }))
        .unwrap(),
    );
    let p10_res = run_engine("P10", &p10_recs, &p10_ctx).expect("P10 single doc");
    assert_eq!(
        p10_res.leads.len(),
        1,
        "P10 must succeed on single-doc secondary_digest_verified=false"
    );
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
