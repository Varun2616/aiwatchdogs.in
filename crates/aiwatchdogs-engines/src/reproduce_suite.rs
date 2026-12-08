//! Deterministic engine execution suite for `aiwatchdogs reproduce` and CI verification.
//!
//! Executes every registered deterministic audit engine (`M1`–`M8`, `P1`, `UB1`, `OR1`,
//! `P5`–`P10`), the `W1` website check engine, and the `R1` reading verifier against pinned
//! canonical inputs, validates all project manifests in `projects_dir` via
//! `aiwatchdogs_projects::load_projects`, verifies every pinned `R1` reading page-text bundle
//! SHA-256 and anti-spoofing gate via `verify_document_extraction`, and hashes all normalized
//! outputs into deterministic `engine_outputs_hash` and `release_hash`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::sync::LazyLock;

use aiwatchdogs_core::models::EngineRunResult;
use aiwatchdogs_core::safety::compute_sha256;
use aiwatchdogs_projects::{load_projects, ProjectFile};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::gov_pages::observe_html_pages;
use crate::reading_verifier::{verify_budget_extraction, verify_document_extraction};
use crate::registry::{
    build_canonical_fingerprint_context, get_engine_fingerprint, get_engine_script_hash,
    is_cataloged_methodology, run_engine, DISPATCHABLE_METHODOLOGIES,
};
use crate::{Context, EngineError, Record};

pub const REPRODUCE_AS_OF_DATE: &str = "2026-11-28";
const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MAX_READING_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PROJECT_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;

#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        0
    }
};

#[cfg(unix)]
const UNIX_O_NONBLOCK: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        0x0004
    }
    #[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
    {
        0x0080
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0o4000
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        0
    }
};

fn read_regular_file_bounded_nofollow(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refused non-regular file '{}'", path.display()),
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' size ({} bytes) exceeds limit ({max_bytes} bytes)",
                path.display(),
                meta.len()
            ),
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' exceeds maximum permitted size ({max_bytes} bytes)",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

static SHA256_HEX64_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{64}$").expect("valid SHA256_HEX64_RE"));

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproduceReport {
    pub release_hash: String,
    pub engine_outputs_hash: String,
    pub task_script_hashes_hash: String,
    pub engines_executed: usize,
    pub bundles_verified: usize,
    pub active_projects: usize,
    pub total_tasks: usize,
    pub pinned_tasks: usize,
    pub executed_live_tasks: usize,
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

fn round4(val: f64) -> f64 {
    (val * 10_000.0).round() / 10_000.0
}

fn normalize_value(val: &Value) -> Value {
    match val {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!(i)
            } else if let Some(u) = n.as_u64() {
                json!(u)
            } else if let Some(f) = n.as_f64() {
                json!(round4(f))
            } else {
                val.clone()
            }
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), normalize_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(normalize_value).collect()),
        other => other.clone(),
    }
}

fn canonical_sha256(val: &Value) -> String {
    let norm = normalize_value(val);
    let raw = serde_json::to_string(&norm).unwrap_or_default();
    compute_sha256(raw.as_bytes())
}

pub fn normalize_engine_result(res: &EngineRunResult) -> Value {
    let leads_norm: Vec<Value> = res
        .leads
        .iter()
        .map(|lead| {
            json!({
                "entity_name": lead.entity_name,
                "rule_triggered": lead.rule_triggered,
                "severity": lead.severity.as_str(),
                "fiscal_year": lead.fiscal_year,
                "jurisdiction": lead.jurisdiction,
                "monetary_exposure_inr": round2(lead.monetary_exposure_inr),
                "anomaly_metrics": normalize_value(&Value::Object(lead.anomaly_metrics.clone())),
            })
        })
        .collect();
    json!({
        "methodology_code": res.methodology_code,
        "ruleset_version": res.ruleset_version,
        "script_hash": res.script_hash,
        "records_scanned": res.records_scanned,
        "cleared_count": res.cleared_count,
        "unevaluable_count": res.unevaluable_count,
        "monetary_audited_inr": round2(res.monetary_audited_inr),
        "leads_count": leads_norm.len(),
        "leads": leads_norm,
    })
}

fn to_records(val: Value) -> Vec<Record> {
    match val {
        Value::Array(arr) => arr
            .into_iter()
            .filter_map(|v| match v {
                Value::Object(m) => Some(m),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn to_ctx(val: Value) -> Context {
    match val {
        Value::Object(m) => m,
        _ => Context::new(),
    }
}

fn canonical_cases() -> BTreeMap<&'static str, (Vec<Record>, Context)> {
    let mut cases: BTreeMap<&'static str, (Vec<Record>, Context)> = BTreeMap::new();

    let m1_m2_records = to_records(Value::Array(
        (1..=5)
            .map(|i| {
                json!({
                    "ocid": format!("ocds-rep-{i}"),
                    "tender_id": format!("REP_T_{i}"),
                    "tender_title": format!("Medical Supply {i}"),
                    "procurement_method": "Open",
                    "item_category": "Medical Equipment",
                    "tender_value_inr": 2_400_000.0,
                    "award_value_inr": 2_400_000.0,
                    "award_date": format!("2024-02-{:02}", 10 + i),
                    "bid_window_days": if i <= 3 { 8 } else { 25 },
                    "bid_count": if i <= 3 { 1 } else { 3 },
                    "buyer_name": "Health and Family Welfare Assam",
                    "vendor_name": if i <= 3 { "ALPHA MED PVT LTD".to_string() } else { format!("VENDOR {i}") },
                    "jurisdiction": "State:Assam",
                    "fiscal_year": "FY 2023-24",
                })
            })
            .collect(),
    ));

    let m3_m4_records = to_records(Value::Array(
        (1..=5)
            .map(|i| {
                json!({
                    "ocid": format!("ocds-m34-{i}"),
                    "tender_id": format!("M34-{i}"),
                    "buyer_name": "Regional Public Works Division",
                    "vendor_name": if i <= 4 { "ALPHA INFRA" } else { "BETA BUILDERS" },
                    "item_category": "Civil Works",
                    "tender_value_inr": 10_000_000.0,
                    "award_amount_inr": if i == 1 { 14_500_000.0 } else { 10_200_000.0 },
                    "award_value_inr": if i == 1 { 14_500_000.0 } else { 10_200_000.0 },
                    "bid_count": 2,
                    "jurisdiction": "State:Assam",
                    "fiscal_year": "FY 2022-23",
                })
            })
            .collect(),
    ));

    let mut m5_vec: Vec<Value> = ["APRIL", "MAY", "JUNE", "JULY", "AUG", "OCT", "DEC"]
        .iter()
        .map(|m| {
            json!({
                "District": "KRISHNA",
                "Year": "2016",
                "Month": m,
                "Major Head": "2202",
                "Major Head Description": "General Education",
                "Amount": 5_000_000
            })
        })
        .collect();
    m5_vec.push(json!({"District": "KRISHNA", "Year": "2017", "Month": "JAN", "Major Head": "2202", "Major Head Description": "General Education", "Amount": 10_000_000}));
    m5_vec.push(json!({"District": "KRISHNA", "Year": "2017", "Month": "FEB", "Major Head": "2202", "Major Head Description": "General Education", "Amount": 15_000_000}));
    m5_vec.push(json!({"District": "KRISHNA", "Year": "2017", "Month": "MAR", "Major Head": "2202", "Major Head Description": "General Education", "Amount": 40_000_000}));
    let m5_records = to_records(Value::Array(m5_vec));

    let m6_records = to_records(json!([{
        "page": 1,
        "raw_text": "Comptroller and Auditor General of India - Report No. 12 of 2025\n\
                     Para 4.3 Unfruitful expenditure on regional cold storage project\n\
                     An expenditure of Rs. 42.75 crore remained unfruitful and ATN is unresolved \
                     despite repeat audit observations from the earlier audit cycle.\n\
                     Para 4.4 Minor procedural note on inventory register\n\
                     An amount of Rs. 1.20 crore was reconciled and settled by the department.\n"
    }]));

    let m7_records = to_records(json!([
        {
            "STATE_NAME": "Bihar",
            "DISTRICT_NAME": "Araria",
            "PMGSY_SCHEME": "PMGSY-III",
            "LENGTH_OF_ROAD_WORK_SANCTIONED": "120.0",
            "COST_OF_WORKS_SANCTIONED": "100.0",
            "LENGTH_OF_ROAD_WORK_COMPLETED": "55.0",
            "EXPENDITURE_OCCURED": "94.0"
        },
        {
            "STATE_NAME": "Kerala",
            "DISTRICT_NAME": "Idukki",
            "PMGSY_SCHEME": "PMGSY-I",
            "LENGTH_OF_ROAD_WORK_SANCTIONED": "80.0",
            "COST_OF_WORKS_SANCTIONED": "50.0",
            "LENGTH_OF_ROAD_WORK_COMPLETED": "78.0",
            "EXPENDITURE_OCCURED": "48.0"
        }
    ]));

    let m8_records = to_records(json!([
        {
            "tender_id": "PROC-REP-99",
            "buyer_name": "Municipal Corp",
            "vendor_name": "Alpha Works Pvt Ltd",
            "cin": "U45200MH2018PTC111111",
            "incorporation_date": "2024-11-01",
            "award_date": "2025-01-15",
            "award_value_inr": 15_000_000,
            "director_dins": "08812345,08812346"
        },
        {
            "tender_id": "PROC-REP-99",
            "buyer_name": "Municipal Corp",
            "vendor_name": "Beta Works Pvt Ltd",
            "cin": "U45200MH2019PTC222222",
            "incorporation_date": "2019-01-01",
            "award_date": "2025-01-15",
            "award_value_inr": 0,
            "director_dins": "08812345,08899999"
        }
    ]));

    let p1_records = to_records(json!([{
        "page": 1,
        "raw_text": "DEMAND NO. 51 POLICE\n5. Delhi Police 10000.00 500.00 10500.00 11000.00 600.00 11600.00 13000.00 700.00 13700.00 12000.00 800.00 12800.00\n"
    }]));
    let p1_ctx = to_ctx(json!({
        "jurisdiction": "NCT of Delhi",
        "retrieval_url": "https://www.indiabudget.gov.in/budget2025-26/doc/eb/sbe51.pdf",
        "expected_sha256": SHA_A,
        "budget_lines": [{
            "key": "delhi-police-total",
            "entity": "Delhi Police",
            "label": "Demand No. 51 line 5 'Delhi Police' (revenue + capital)",
            "unit": "crore",
            "parts": [{
                "page": 1,
                "pattern": r"^\s*5\.\s*Delhi Police\b",
                "values": {"actual": 2, "be": 5, "re": 8, "be_next": 11}
            }],
            "years": {"actual": "FY2023-24", "be": "FY2024-25", "re": "FY2024-25", "be_next": "FY2025-26"}
        }],
        "comparisons": [{"a": "re", "b": "be", "label": "Revised vs budget estimate (same year)", "threshold_pct": 10}]
    }));

    let ub1_est = [
        "Notes on Demands for Grants, 2020-2021  57",
        "No. 42/Department of Health and Family Welfare",
        "MINISTRY OF HEALTH AND FAMILY WELFARE",
        "DEMAND NO. 42",
        "Department of Health and Family Welfare",
        "(In ` crores)",
        "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
        "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
        "A. The Budget allocations, net of recoveries, are given below:",
        "1. Secretariat 10.00 ... 10.00 12.00 ... 12.00 11.00 ... 11.00 13.00 ... 13.00",
        "2. National AIDS Control Programme 50.00 ... 50.00 100.00 ... 100.00 60.00 ... 60.00 120.00 ... 120.00",
        "Grand Total 60.00 ... 60.00 112.00 ... 112.00 71.00 ... 71.00 133.00 ... 133.00",
    ]
    .join("\n");
    let ub1_act = [
        "Notes on Demands for Grants, 2021-2022  61",
        "No. 44/Department of Health and Family Welfare",
        "MINISTRY OF HEALTH AND FAMILY WELFARE",
        "DEMAND NO. 44",
        "Department of Health and Family Welfare",
        "(In ` crores)",
        "Actual 2019-2020 Budget 2020-2021 Revised 2020-2021 Budget 2021-2022",
        "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
        "A. The Budget allocations, net of recoveries, are given below:",
        "1. Secretariat 11.50 ... 11.50 13.00 ... 13.00 12.00 ... 12.00 14.00 ... 14.00",
        "2. National AIDS Control Programme 55.00 ... 55.00 120.00 ... 120.00 110.00 ... 110.00 130.00 ... 130.00",
        "Grand Total 66.50 ... 66.50 133.00 ... 133.00 122.00 ... 122.00 144.00 ... 144.00",
    ]
    .join("\n");
    let ub1_records = to_records(json!([
        {"page": 1, "raw_text": ub1_est, "document": "primary"},
        {"page": 1, "raw_text": ub1_act, "document": "secondary"}
    ]));
    let ub1_ctx = to_ctx(json!({
        "retrieval_url": "https://www.indiabudget.gov.in/budget2020-21/doc/eb/sbe42.pdf",
        "expected_sha256": SHA_A,
        "secondary_url": "https://www.indiabudget.gov.in/budget2021-22/doc/eb/sbe44.pdf",
        "secondary_expected_sha256": SHA_B,
        "union_budget": {
            "financial_year": "2019-20",
            "estimates_document": {"budget": "2020-21", "demand_no": 42},
            "actuals_document": {"budget": "2021-22", "demand_no": 44},
            "lines": [
                {
                    "key": "1",
                    "estimates": [{"number": "1", "name": "Secretariat"}],
                    "actuals": [{"number": "1", "name": "Secretariat"}],
                    "link": "name+figure"
                },
                {
                    "key": "2",
                    "estimates": [{"number": "2", "name": "National AIDS Control Programme"}],
                    "actuals": [{"number": "2", "name": "National AIDS Control Programme"}],
                    "link": "name+figure"
                }
            ]
        }
    }));

    let or1_records = to_records(json!([{
        "page": 42,
        "raw_text": "6.3.1.2 Duplicate claim for rural electrification connections\n\
                     Despite getting the required grant under DDUGJY, grant of Rs. 7.53 crore from REC \
                     was also claimed under SAUBHAGYA, resulting in double payment to DISCOMs for the same work."
    }]));
    let or1_ctx = to_ctx(json!({
        "retrieval_url": "https://d1jmc0u14z2tmp.cloudfront.net/uploads/download_audit_report/2025/test.pdf",
        "expected_sha256": SHA_A,
        "source_landing_page": "https://cag.gov.in/en/audit-report/details/999999",
        "jurisdiction": "Union of India",
        "one_road_two_bills": {
            "report": {
                "cag_id": "999999",
                "report_no": "Report No. 17 of 2025",
                "year": "2025",
                "title": "Performance Audit Report on Rural Works, Union Government",
                "sector": "Social Infrastructure"
            },
            "windows": [
                {"key": "r999999-p042-b00", "page": 42, "block_index": 0, "line_start": 0, "line_end": 2}
            ],
            "thresholds": {"min_amount_inr": 0}
        }
    }));

    // Fixed P5 fixture carrying "Single Teacher" heading on Table 2.2 -> yields leads >= 1, unevaluable == 0!
    let p5_records = to_records(json!([
        {
            "page": 32,
            "raw_text": "32\nTable 2.2: State wise highlights of the UDISE+ 2025-26 data: Schools, Enrolments and Teachers\n\
                         India/State/UT\n\
                         Schools with Single Teachers Enrolments in Single Teacher Schools\n\
                         India 1466682 247219766 10273020 24 7 169 5663 20667 100843 2912147\n\
                         Jharkhand 44378 7505425 209586 36 5 169 125 43 9827 440346\n"
        },
        {
            "page": 42,
            "raw_text": "42\nTable 3.3: Number of schools by management and school category, 2025-26: Government\n\
                         India 1005245 612066 204617 63260 16040 24942 12082 27683 26426 15465 2664\n\
                         Jharkhand 35788 21261 11426 17 1484 74 223 407 479 350 67\n"
        },
        {
            "page": 54,
            "raw_text": "54\nTable 4.3: Number of teachers by management and school category, 2025-26: Government\n\
                         India 5134623 1754291 1300692 231309 197668 268252 72904 497095 569629 210581 32202\n\
                         Jharkhand 116372 35945 45088 100 14379 516 1427 7530 5216 5630 541\n"
        },
        {
            "page": 86,
            "raw_text": "86\nTable 5.2: Enrolment of students by school management and level of school education, 2025-26: Government\n\
                         India 118903585 3537362 53724337 33347829 87072166 16991487 11302570\n\
                         Jharkhand 4811600 41435 2220821 1349141 3569962 731469 468734\n"
        }
    ]));
    let p5_ctx = to_ctx(json!({
        "retrieval_url": "https://dashboard.udiseplus.gov.in/report2026/static/media/test.pdf",
        "expected_sha256": SHA_B,
        "source_landing_page": "https://dashboard.udiseplus.gov.in/",
        "official_publisher": "Department of School Education & Literacy, Ministry of Education",
        "one_teacher_five_grades": {
            "academic_year": "2025-26",
            "state_name": "Jharkhand",
            "state_key": "jharkhand",
            "is_ut": false,
            "source_document_title": "UDISE+ 2025-26 Booklet (Existing Structure)",
            "table_pages": {"table_2_2": 32, "table_3_3": 42, "table_4_3": 54, "table_5_2": 86}
        }
    }));

    let p6_records = to_records(json!([
        {
            "document": "primary",
            "assuNo": "SQ-18/07/544",
            "loksabha": 18,
            "session": 7,
            "date": "02/04/2026",
            "ministry": "ROAD TRANSPORT AND HIGHWAYS",
            "member": "Shri Brijendra Singh Ola",
            "subject": "Widening of Nh-11 Road from Jhunjhunu to Fatehpur",
            "status": "PENDING",
            "impRecordNo": "",
            "remarks": null,
            "textOfAssurance": "The process for preparation of Detailed Project Report (DPR) for development of NH-11 from Jhunjhunu to Fatehpur to four-lanes has been initiated.",
            "qtype": "SQ",
            "qno": 544
        },
        {
            "document": "secondary",
            "page": 1,
            "secondary_sha256": SHA_B,
            "raw_text": "LOK SABHA STARRED QUESTION NO. 544\nWIDENING OF NH-11 ROAD FROM JHUNJHUNU TO FATEHPUR\nDetailed Project Report (DPR) for NH-11 initiated in January 2026."
        }
    ]));
    let p6_ctx = to_ctx(json!({
        "official_publisher": "Parliament of India — Digital Sansad",
        "source_landing_page": "https://sansad.in/ls/business/government-assurances",
        "retrieval_url": "https://sansad.in/api_ls/govtAssurance/assurances?loksabha=18&session=7&qNo=544&qType=SQ&page=1&size=20&locale=en",
        "expected_sha256": SHA_A,
        "secondary_url": "https://sansad.in/getFile/lsapps/loksabhaquestions/annex/187/AS544_VvtUfG.pdf?source=lsapps",
        "secondary_expected_sha256": SHA_B,
        "parliaments_to_do_list": {
            "assurance_key": "ls-18-07-sq-544",
            "house": "Lok Sabha",
            "house_code": "LS",
            "loksabha": 18,
            "session": "7",
            "assurance_ref": "SQ-18/07/544",
            "question_type": "SQ",
            "question_no": "544",
            "promise_date": "2026-04-02",
            "ministry": "Road Transport and Highways",
            "ministry_key": "road-transport-and-highways",
            "raw_ministry": "ROAD TRANSPORT AND HIGHWAYS",
            "member": "Shri Brijendra Singh Ola",
            "subject": "Widening of Nh-11 Road from Jhunjhunu to Fatehpur",
            "recorded_status": "pending",
            "raw_status": "PENDING",
            "secondary_role": "question_pdf",
            "portal_url": "https://sansad.in/ls/business/government-assurances",
            "is_anchor_case": true
        }
    }));

    let p7_records = to_records(Value::Array(
        (1..=4)
            .map(|i| {
                json!({
                    "tender_id": format!("T-00{i}"),
                    "ocid": format!("ocds-9t57fa-T-00{i}"),
                    "tender_title": format!("Widening rural road section {i}"),
                    "buyer_name": "Public Works Roads Department, Assam",
                    "vendor_name": "M/s Brahmaputra Infra Pvt. Ltd.",
                    "bid_count": 1,
                    "procurement_method": "open",
                    "procurement_method_details": "",
                    "exemption_reason": "",
                    "award_value_inr": 15_000_000.0,
                    "tender_published_date": "2021-06-01",
                    "tender_end_date": "2021-06-18",
                    "award_date": "2021-07-05",
                    "item_category": "Civil Works - Roads",
                    "fiscal_year": "FY2021-22",
                    "jurisdiction": "State:Assam",
                    "source_row_index": i
                })
            })
            .collect(),
    ));
    let p7_ctx = to_ctx(json!({
        "retrieval_url": "https://raw.githubusercontent.com/CivicDataLab/assam-tenders-data/1e12e516748130c15398b2501fb092bfa7413941/data/tenders.csv",
        "expected_sha256": SHA_A,
        "official_publisher": "Public Works Roads Department, Assam",
        "source_landing_page": "https://assamtenders.gov.in",
        "only_one_bid": {
            "case_key": "p7-bo-2021-00001",
            "audit_mode": "both",
            "portal": "assamtenders.gov.in",
            "portal_key": "assam-ocds",
            "jurisdiction": "State:Assam",
            "jurisdiction_level": "state",
            "authority": "Public Works Roads Department, Assam",
            "authority_key": "assam-pwrd",
            "fiscal_year": "FY2021-22",
            "year": 2021,
            "record_selector": {
                "match_field": "tender_id",
                "match_value": "T-001",
                "tender_id": "T-001",
                "record_url": "https://assamtenders.gov.in/nicgep/app?tender=T-001"
            },
            "cohort_filter": {
                "buyer_field": "buyer_name",
                "buyer_value": "Public Works Roads Department, Assam",
                "winner_field": "vendor_name"
            },
            "is_anchor_case": false
        }
    }));

    let p8_records = to_records(json!([
        {
            "document": "primary",
            "page": 1,
            "raw_text": "Finance Act 2016 Section 47(viic) Sovereign Gold Bond Scheme: full capital gains exemption on redemption for individual holders."
        },
        {
            "document": "secondary",
            "page": 2,
            "secondary_sha256": SHA_B,
            "raw_text": "Finance Bill 2026 Clause 35 restricts Sovereign Gold Bond maturity exemption strictly to original subscriber holding continuously until maturity."
        }
    ]));
    let p8_spec: Value = serde_json::from_str(
        r#"{
            "case_key": "p8-union-sgb-anchor-0001",
            "scheme_name": "Sovereign Gold Bond (SGB) Scheme",
            "scheme_slug": "sovereign-gold-bond",
            "tranche_or_phase": "All 67 Tranches — Capital Gains Tax Exemption",
            "jurisdiction": "Union of India",
            "jurisdiction_level": "union",
            "state_or_ut": null,
            "authority": "Department of Economic Affairs, Ministry of Finance & Reserve Bank of India",
            "authority_key": "dea-mof-rbi",
            "scheme_category": "sovereign_bonds_small_savings",
            "government_era_or_launch_year": "2015 (Union)",
            "promise_date": "2015-10-30",
            "promise_summary": "Finance Act 2016 Section 47(viic) provided capital gains exemption on redemption.",
            "promise_document_ref": "Finance Act 2016 Sec. 47(viic)",
            "promise_evidence_tokens": ["Sovereign Gold Bond", "47(viic)", "capital gains", "redemption"],
            "walkback_date": "2026-02-01",
            "walkback_summary": "Finance Bill 2026 Clause 35 restricted exemption to original subscribers holding continuously until maturity.",
            "walkback_document_ref": "Finance Bill 2026 Clause 35",
            "walkback_evidence_tokens": ["original subscriber", "Sovereign Gold Bond", "continuously until maturity"],
            "walkback_mechanism": "retroactive_tax_reversal",
            "retroactive_impact": "retroactive_existing_holders",
            "promised_metric": "100% capital gains exemption on redemption for all individual holders",
            "revised_metric": "Exemption restricted to original subscribers holding to maturity",
            "metric_unit": "tax_exemption_scope",
            "affected_group": "Secondary-market retail Sovereign Gold Bond holders",
            "estimated_exposure_inr": null,
            "exposure_basis": null,
            "statutory_anchor": "Income-tax Act 1961 Sec. 47(viic) & Finance Bill 2026 Clause 35",
            "benign_explanation_context": "Parliament exercises plenary statutory taxing authority.",
            "is_sgb_anchor": true,
            "is_anchor_case": true,
            "source_format": "pdf",
            "secondary_source_format": "pdf",
            "secondary_role": "walkback_document",
            "record_selector": {"promise_page": 1, "walkback_page": 2, "section_hint": "Sec. 47(viic)"}
        }"#,
    )
    .unwrap_or(Value::Null);
    let p8_ctx = to_ctx(json!({
        "retrieval_url": "https://www.indiabudget.gov.in/budget2016-17/ub2016-17/memo/mem1.pdf",
        "expected_sha256": SHA_A,
        "secondary_url": "https://www.indiabudget.gov.in/doc/memo.pdf",
        "secondary_expected_sha256": SHA_B,
        "official_publisher": "Ministry of Finance, Government of India",
        "source_landing_page": "https://www.indiabudget.gov.in/",
        "sovereign_lies": p8_spec
    }));

    let p9_records = to_records(json!([
        {
            "document": "primary",
            "page": 1,
            "raw_text": "National Testing Agency Public Notice: UGC-NET June 2024 conducted on 18 June 2024."
        },
        {
            "document": "secondary",
            "page": 2,
            "secondary_sha256": SHA_B,
            "raw_text": "Ministry of Education Press Release 19 June 2024: UGC-NET June 2024 examination cancelled."
        }
    ]));
    let p9_spec: Value = serde_json::from_str(
        r#"{
            "case_key": "p9-union-ugc-net-0001",
            "exam_name": "UGC-NET June 2024",
            "exam_slug": "ugc-net-june-2024",
            "cycle_or_stage": "June 2024 Cycle",
            "exam_year": 2024,
            "jurisdiction": "Union of India",
            "jurisdiction_level": "union",
            "state_or_ut": null,
            "authority": "National Testing Agency (NTA), Ministry of Education",
            "authority_key": "national-testing-agency-nta",
            "authority_type": "central_testing_agency",
            "exam_category": "teaching_and_faculty",
            "scheduled_date": "2024-06-18",
            "actual_or_event_date": "2024-06-19",
            "delay_days": 64,
            "disruption_type": "cancelled_after_conduct",
            "students_took_exam_before_cancellation": true,
            "schedule_summary": "NTA conducted UGC-NET June 2024 on 18 June 2024.",
            "schedule_document_ref": "NTA Public Notice (18 June 2024)",
            "schedule_evidence_tokens": ["UGC-NET", "18 June 2024", "National Testing Agency"],
            "outcome_summary": "Ministry of Education cancelled UGC-NET June 2024 on 19 June 2024.",
            "outcome_document_ref": "Ministry of Education Press Release (19 June 2024)",
            "outcome_evidence_tokens": ["UGC-NET", "cancelled", "19 June 2024"],
            "disruption_reason_category": "paper_integrity_compromise",
            "affected_candidates_count": 908580,
            "affected_candidates_basis": "NTA attendance figure of 9,08,580 candidates.",
            "statutory_anchor": "Public Examinations (Prevention of Unfair Means) Act, 2024",
            "benign_explanation_context": "Cancellation was ordered as a preventive integrity safeguard.",
            "source_format": "pdf",
            "secondary_source_format": "pdf",
            "secondary_role": "outcome_document",
            "is_anchor_case": true,
            "record_selector": {"schedule_page": 1, "outcome_page": 2, "section_hint": "UGC-NET Notice"}
        }"#,
    )
    .unwrap_or(Value::Null);
    let p9_ctx = to_ctx(json!({
        "retrieval_url": "https://www.nta.ac.in/Download/Notice/Notice_20240618_UGCNET.pdf",
        "expected_sha256": SHA_A,
        "secondary_url": "https://static.pib.gov.in/WriteReadData/specificdocs/documents/2024/jun/ugcnet_cancel.pdf",
        "secondary_expected_sha256": SHA_B,
        "official_publisher": "National Testing Agency (NTA)",
        "source_landing_page": "https://www.nta.ac.in/",
        "auditing_government_exams": p9_spec
    }));

    let p10_records = to_records(json!([
        {
            "document": "primary",
            "page": 1,
            "raw_text": "Supreme Court Crl.A. No. 2295 of 2025: release order directed for District Jail, Ghaziabad."
        },
        {
            "document": "secondary",
            "page": 2,
            "secondary_sha256": SHA_B,
            "raw_text": "M.A. No. 1086 of 2025: judicial inquiry ordered and INR 5,00,000 provisional compensation directed."
        }
    ]));
    let p10_spec: Value = serde_json::from_str(
        r#"{
            "case_key": "p10-court-2025-ghaziabad-anchor-0001",
            "case_title": "District Jail Ghaziabad — 28-Day Custody Overrun",
            "portal_category": "court_portal",
            "court_tier": "supreme_court",
            "state_ut": "Uttar Pradesh",
            "jurisdiction": "State:Uttar Pradesh",
            "year": 2025,
            "document_date": "2025-06-25",
            "document_ref": "Supreme Court Order in M.A. No. 1086 of 2025",
            "overrun_mechanism": "post_acquittal_contempt_overrun",
            "is_anchor_case": true,
            "stage_1_acquittal_verified": true,
            "acquittal_order_date": "2025-04-29",
            "acquittal_court": "Supreme Court of India",
            "acquittal_case_number": "Crl.A. No. 2295 of 2025",
            "acquittal_order_type": "bail_release_order",
            "acquittal_quote": "Supreme Court directed release on bail.",
            "stage_2_continued_detention_verified": true,
            "prison_name": "District Jail, Ghaziabad",
            "custody_authority": "Superintendent, District Jail, Ghaziabad",
            "non_release_reason": "Prison awaited clarification on sub-section number.",
            "overrun_days": 28,
            "overrun_window": "2025-05-27 to 2025-06-24 (28 days)",
            "stage_3_contempt_verified": true,
            "contempt_case_number": "M.A. No. 1086 of 2025",
            "contempt_court": "Supreme Court of India",
            "contempt_filing_date": "2025-06-10",
            "contempt_order_date": "2025-06-25",
            "contempt_quote": "Court ordered a judicial inquiry into continued detention.",
            "stage_4_release_verified": true,
            "release_date": "2025-06-24",
            "release_verified": true,
            "compensation_inr": 500000.0,
            "judicial_direction_summary": "State directed to pay INR 5,00,000 provisional compensation.",
            "custody_order_evidence_tokens": ["Crl.A. No. 2295", "District Jail, Ghaziabad", "release order"],
            "contempt_or_outcome_evidence_tokens": ["M.A. No. 1086", "5,00,000", "judicial inquiry"],
            "statutory_anchor": "Constitution of India Art. 21; Contempt of Courts Act 1971",
            "benign_explanation_context": "Prison authorities cited clarification on the parwana.",
            "source_format": "pdf",
            "secondary_source_format": "pdf",
            "secondary_role": "contempt_order_document",
            "record_selector": {"order_page": 1, "contempt_page": 2, "section_hint": "Order Para 3-9"}
        }"#,
    )
    .unwrap_or(Value::Null);
    let p10_ctx = to_ctx(json!({
        "retrieval_url": "https://api.sci.gov.in/supremecourt/2025/2295/order_20250429.pdf",
        "expected_sha256": SHA_A,
        "secondary_url": "https://api.sci.gov.in/supremecourt/2025/1086/order_20250625.pdf",
        "secondary_expected_sha256": SHA_B,
        "official_publisher": "Supreme Court of India",
        "source_landing_page": "https://www.sci.gov.in/",
        "innocent_but_locked_up": p10_spec
    }));

    cases.insert("M1", (m1_m2_records.clone(), Context::new()));
    cases.insert("M2", (m1_m2_records, Context::new()));
    cases.insert("M3", (m3_m4_records.clone(), Context::new()));
    cases.insert("M4", (m3_m4_records, Context::new()));
    cases.insert("M5", (m5_records, Context::new()));
    cases.insert("M6", (m6_records, Context::new()));
    cases.insert("M7", (m7_records, Context::new()));
    cases.insert("M8", (m8_records, Context::new()));
    cases.insert("P1", (p1_records, p1_ctx));
    cases.insert("UB1", (ub1_records, ub1_ctx));
    cases.insert("OR1", (or1_records, or1_ctx));
    cases.insert("P5", (p5_records, p5_ctx));
    cases.insert("P6", (p6_records, p6_ctx));
    cases.insert("P7", (p7_records, p7_ctx));
    cases.insert("P8", (p8_records, p8_ctx));
    cases.insert("P9", (p9_records, p9_ctx));
    cases.insert("P10", (p10_records, p10_ctx));
    cases
}

fn run_w1_canonical() -> Value {
    let host = "reproduce.gov.in";
    let home = format!("https://{host}/");
    let hdr = vec![(
        "content-type".to_string(),
        "text/html; charset=utf-8".to_string(),
    )];
    let pages = vec![
        (
            home.clone(),
            "<title>Department of Public Works</title>\
             <main>Citizen information and public works disclosure portal.</main>\
             <a href='/contact/'>Contact us</a><a href='/about/'>About us</a>\
             <a href='/help/'>Help</a><footer>Last updated on 28 November 2026</footer>"
                .to_string(),
            hdr.clone(),
        ),
        (
            format!("{home}contact/"),
            "<h1>Contact Department of Public Works</h1>\
             Postal address: Nirman Bhawan, New Delhi 110 011 \
             office[at]reproduce[dot]gov[dot]in Telephone: +91 11 23061234"
                .to_string(),
            hdr,
        ),
    ];
    let res = observe_html_pages(host, &pages);
    let checks_count = res
        .get("checks")
        .and_then(Value::as_object)
        .map(Map::len)
        .unwrap_or(0);
    json!({
        "methodology_code": "W1",
        "domain": res.get("domain").cloned().unwrap_or_else(|| json!(host)),
        "outcome": res.get("outcome").cloned().unwrap_or(Value::Null),
        "reason": res.get("reason").cloned().unwrap_or(Value::Null),
        "pages": res.get("pages").cloned().unwrap_or_else(|| json!([])),
        "checks_count": checks_count,
        "checks": res.get("checks").cloned().unwrap_or_else(|| json!({})),
    })
}

fn run_r1_canonical() -> Result<Value, EngineError> {
    let page_text = "DEMAND NO. 24 PUBLIC WORKS DEPARTMENT\n\
                     Budget 2024-25 Revised 2024-25 Actual 2023-24\n\
                     1. Capital Outlay on Roads 420.00 380.00 350.00\n\
                     2. Annual Maintenance 310.00 310.00 290.00\n\
                     Grand Total 730.00 690.00 640.00\n";
    let mut pages = BTreeMap::new();
    pages.insert(1usize, page_text.to_string());
    let gt = json!({"be": 730.0, "re": 690.0, "actual": 640.0});
    let valid_sub = json!({
        "document_sha256": SHA_A,
        "page": 1,
        "column_headers": ["Budget 2024-25", "Revised 2024-25", "Actual 2023-24"],
        "printed_grand_total": gt,
        "rows": [
            {"page": 1, "label": "Capital Outlay on Roads", "be": 420.0, "re": 380.0, "actual": 350.0, "verbatim_quote": "1. Capital Outlay on Roads 420.00 380.00 350.00"},
            {"page": 1, "label": "Annual Maintenance", "be": 310.0, "re": 310.0, "actual": 290.0, "verbatim_quote": "2. Annual Maintenance 310.00 310.00 290.00"}
        ]
    });
    let invented_one_row = json!({
        "document_sha256": SHA_A,
        "page": 1,
        "column_headers": ["Budget 2024-25", "Revised 2024-25", "Actual 2023-24"],
        "printed_grand_total": gt,
        "rows": [
            {"page": 1, "label": "Invented row", "be": 730.0, "re": 690.0, "actual": 640.0, "verbatim_quote": "Grand Total 730.00 690.00 640.00"}
        ]
    });

    let ctx_valid = json!({
        "expected_sha256": SHA_A,
        "expected_grand_total": gt,
        "min_rows": 2,
        "require_text_verification": true,
        "golden_expected": valid_sub,
        "min_golden_accuracy": 0.95
    });
    let ctx_fake = json!({
        "expected_sha256": SHA_A,
        "expected_grand_total": gt,
        "min_rows": 2,
        "require_text_verification": true
    });
    let ctx_scan = json!({
        "expected_sha256": SHA_A,
        "expected_grand_total": gt,
        "min_rows": 2
    });

    let r_valid = verify_budget_extraction(&valid_sub, &pages, &ctx_valid);
    let r_fake = verify_budget_extraction(&invented_one_row, &pages, &ctx_fake);
    let r_scan = verify_budget_extraction(&valid_sub, &BTreeMap::new(), &ctx_scan);

    let valid_mode = r_valid
        .meta
        .get("verification_mode")
        .and_then(Value::as_str)
        .unwrap_or("");
    let scan_mode = r_scan
        .meta
        .get("verification_mode")
        .and_then(Value::as_str)
        .unwrap_or("");

    if !(r_valid.accepted && valid_mode == "deterministic_verified") {
        return Err(EngineError::ReproduceFailed(format!(
            "R1 canonical valid case failed: {:?}",
            r_valid.errors
        )));
    }
    if r_fake.accepted {
        return Err(EngineError::ReproduceFailed(
            "R1 adversarial 1-row invented table was unexpectedly accepted!".into(),
        ));
    }
    if !(r_scan.accepted && scan_mode == "requires_second_model") {
        return Err(EngineError::ReproduceFailed(format!(
            "R1 scan routing case failed: {scan_mode} / {:?}",
            r_scan.errors
        )));
    }

    Ok(json!({
        "methodology_code": "R1",
        "valid_mode": valid_mode,
        "valid_checks": r_valid.checks,
        "valid_golden_accuracy": r_valid.meta.get("golden_accuracy").cloned().unwrap_or(Value::Null),
        "adversarial_one_row_rejected": !r_fake.accepted,
        "adversarial_checks": r_fake.checks,
        "scan_mode": scan_mode,
    }))
}

fn verify_pinned_reading_bundles(
    projects_dir: &Path,
    active_projects: &[&ProjectFile],
) -> Result<(usize, String), EngineError> {
    let base_dir = fs::canonicalize(projects_dir)?;
    let mut bundles: Vec<Value> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for pf in active_projects {
        let slug = pf.slug();
        let proj_method = pf
            .methodology_code()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let Some(tasks) = pf.data.get("tasks").and_then(Value::as_array) else {
            continue;
        };
        for task in tasks {
            let Some(tobj) = task.as_object() else {
                continue;
            };
            let method = tobj
                .get("methodology_code")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| proj_method.clone());
            if method != "R1" {
                continue;
            }
            let tid = tobj.get("id").and_then(Value::as_str).unwrap_or("");
            let payload = tobj.get("payload").and_then(Value::as_object);
            let ctx = payload
                .and_then(|p| p.get("context"))
                .and_then(Value::as_object);
            let rc = ctx
                .and_then(|c| c.get("reading"))
                .and_then(Value::as_object);
            let rel_path = rc
                .and_then(|r| r.get("page_texts_path"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if rel_path.is_empty() {
                continue;
            }
            let expected_sha = rc
                .and_then(|r| r.get("page_texts_sha256"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let expected_pdf_sha = payload
                .and_then(|p| p.get("expected_sha256"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let expected_gt = rc
                .and_then(|r| r.get("expected_grand_total"))
                .and_then(Value::as_object);
            let min_rows = rc
                .and_then(|r| r.get("min_rows"))
                .and_then(Value::as_u64)
                .map(|v| usize::try_from(v).unwrap_or(usize::MAX).clamp(1, 10_000))
                .unwrap_or(2);

            let joined = base_dir.join(rel_path);
            let target = match fs::canonicalize(&joined) {
                Ok(p) => p,
                Err(_) => {
                    errors.push(format!(
                        "{slug}/{tid}: missing pinned page_texts_path ({rel_path:?})"
                    ));
                    continue;
                }
            };
            if !target.starts_with(&base_dir) {
                errors.push(format!(
                    "{slug}/{tid}: page_texts_path escapes projects directory ({rel_path:?})"
                ));
                continue;
            }
            let raw_bytes =
                match read_regular_file_bounded_nofollow(&target, MAX_READING_BUNDLE_BYTES) {
                    Ok(b) => b,
                    Err(e) => {
                        errors.push(format!("{slug}/{tid}: unreadable page_texts file ({e})"));
                        continue;
                    }
                };
            let actual_sha = compute_sha256(&raw_bytes);
            if expected_sha.is_empty() {
                errors.push(format!(
                    "{slug}/{tid}: pinned page_texts_path ({rel_path:?}) is missing required page_texts_sha256"
                ));
                continue;
            }
            if actual_sha != expected_sha {
                let ep: String = expected_sha.chars().take(12).collect();
                let ap: String = actual_sha.chars().take(12).collect();
                errors.push(format!(
                    "{slug}/{tid}: page_texts SHA-256 mismatch (expected {ep}, got {ap})"
                ));
                continue;
            }

            let bundle_doc: Value = match serde_json::from_slice(&raw_bytes) {
                Ok(v) => v,
                Err(e) => {
                    errors.push(format!("{slug}/{tid}: unreadable page_texts JSON ({e})"));
                    continue;
                }
            };
            let raw_pages = bundle_doc
                .get("pages")
                .or_else(|| bundle_doc.get("page_texts"))
                .and_then(Value::as_object);
            let mut page_texts: BTreeMap<usize, String> = BTreeMap::new();
            if let Some(pmap) = raw_pages {
                for (k, v) in pmap {
                    if let Ok(pnum) = k.trim().parse::<usize>() {
                        if let Some(txt) = v.as_str() {
                            page_texts.insert(pnum, txt.to_string());
                        }
                    }
                }
            }
            if page_texts.is_empty() || !page_texts.values().any(|v| v.trim().len() >= 20) {
                errors.push(format!(
                    "{slug}/{tid}: pinned page_texts contains no extractable text"
                ));
                continue;
            }

            // Live anti-spoofing check against real pinned page_texts
            let doc_type = rc
                .and_then(|r| r.get("document_type"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "union_budget_sbe".to_string());
            let req_fields = rc.and_then(|r| r.get("required_fields")).cloned();
            let num_fields = rc.and_then(|r| r.get("numeric_fields")).cloned();

            let mut adversarial_rejected = false;
            if expected_pdf_sha.is_empty()
                || (expected_gt.is_none() && doc_type == "union_budget_sbe")
            {
                errors.push(format!(
                    "{slug}/{tid}: pinned reading bundle lacks expected_sha256 or SBE expected_grand_total needed for adversarial verification"
                ));
            } else {
                let first_page = page_texts.keys().next().copied().unwrap_or(1);
                let mut fake_row = Map::new();
                fake_row.insert("page".into(), json!(first_page));
                if let Some(gt_map) = expected_gt {
                    fake_row.insert(
                        "label".into(),
                        Value::String("Invented single-row summary".into()),
                    );
                    let gt_vals: Vec<String> =
                        gt_map.values().take(3).map(|v| v.to_string()).collect();
                    fake_row.insert(
                        "verbatim_quote".into(),
                        Value::String(format!("Grand Total {}", gt_vals.join(" "))),
                    );
                    for (k, v) in gt_map {
                        fake_row.insert(k.clone(), v.clone());
                    }
                } else {
                    fake_row.insert(
                        "label".into(),
                        Value::String("Invented fabricated entry".into()),
                    );
                    fake_row.insert("amount_printed".into(), json!(999999.99));
                    fake_row.insert(
                        "verbatim_quote".into(),
                        Value::String("Invented fabricated entry 999999.99".into()),
                    );
                    if let Some(nfs) = num_fields.as_ref().and_then(Value::as_array) {
                        for nf in nfs {
                            if let Some(s) = nf.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                fake_row
                                    .entry(s.to_string())
                                    .or_insert_with(|| json!(999999.99));
                            }
                        }
                    }
                    if let Some(rfs) = req_fields.as_ref().and_then(Value::as_array) {
                        for rf in rfs {
                            if let Some(s) = rf.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                fake_row.entry(s.to_string()).or_insert_with(|| {
                                    Value::String("Invented fabricated value".into())
                                });
                            }
                        }
                    }
                }

                let pages_list: Vec<usize> = page_texts.keys().copied().collect();
                let mut fake_sub = Map::new();
                fake_sub.insert(
                    "document_sha256".into(),
                    Value::String(expected_pdf_sha.clone()),
                );
                fake_sub.insert("page".into(), json!(first_page));
                fake_sub.insert("pages".into(), json!(pages_list));
                fake_sub.insert("rows".into(), Value::Array(vec![Value::Object(fake_row)]));
                if doc_type == "union_budget_sbe" || expected_gt.is_some() {
                    fake_sub.insert("column_headers".into(), json!(["Budget", "Total"]));
                }
                if let Some(gt_map) = expected_gt {
                    fake_sub.insert("printed_grand_total".into(), Value::Object(gt_map.clone()));
                }

                let mut verify_ctx = Map::new();
                verify_ctx.insert("document_type".into(), Value::String(doc_type));
                verify_ctx.insert("expected_sha256".into(), Value::String(expected_pdf_sha));
                if let Some(gt_map) = expected_gt {
                    verify_ctx.insert("expected_grand_total".into(), Value::Object(gt_map.clone()));
                }
                if let Some(rf) = req_fields {
                    verify_ctx.insert("required_fields".into(), rf);
                }
                if let Some(nf) = num_fields {
                    verify_ctx.insert("numeric_fields".into(), nf);
                }
                verify_ctx.insert("min_rows".into(), json!(min_rows));
                verify_ctx.insert("require_text_verification".into(), json!(true));

                let v_fake = verify_document_extraction(
                    &Value::Object(fake_sub),
                    &page_texts,
                    &Value::Object(verify_ctx),
                );
                adversarial_rejected = !v_fake.accepted;
                if !adversarial_rejected {
                    errors.push(format!(
                        "{slug}/{tid}: fabricated 1-row submission was NOT rejected!"
                    ));
                }
            }

            bundles.push(json!({
                "slug": slug,
                "task_id": tid,
                "page_texts_path": rel_path,
                "page_texts_sha256": actual_sha,
                "pages": page_texts.len(),
                "adversarial_one_row_rejected": adversarial_rejected,
            }));
        }
    }

    if !errors.is_empty() {
        return Err(EngineError::ReproduceFailed(format!(
            "Reading bundle verification failed: {}",
            errors.join("; ")
        )));
    }
    let bundles_hash = canonical_sha256(&Value::Array(bundles.clone()));
    Ok((bundles.len(), bundles_hash))
}

fn build_task_fingerprint_context(payload: &Map<String, Value>) -> Context {
    build_canonical_fingerprint_context(&Value::Object(payload.clone()))
}

/// Run the full deterministic reproduce verification suite across all 19 engines,
/// project manifests in `projects_dir`, and all pinned R1 reading bundles.
pub fn run_reproduce_suite(projects_dir: &Path) -> Result<ReproduceReport, EngineError> {
    let (report, _) = run_reproduce_suite_with_details(projects_dir)?;
    Ok(report)
}

pub(crate) fn run_reproduce_suite_with_details(
    projects_dir: &Path,
) -> Result<(ReproduceReport, Vec<Value>), EngineError> {
    if !projects_dir.is_dir() {
        return Err(EngineError::ReproduceFailed(format!(
            "Projects directory does not exist: {}",
            projects_dir.display()
        )));
    }

    let loaded = load_projects(projects_dir);
    if loaded.valid.is_empty() && loaded.invalid.is_empty() {
        return Err(EngineError::ReproduceFailed(format!(
            "No project manifests found in {}.",
            projects_dir.display()
        )));
    }
    if !loaded.invalid.is_empty() {
        let details: Vec<String> = loaded
            .invalid
            .iter()
            .take(5)
            .map(|inv| {
                let first_err = inv
                    .errors
                    .first()
                    .map(String::as_str)
                    .unwrap_or("invalid manifest");
                format!("{}: {first_err}", inv.filename)
            })
            .collect();
        return Err(EngineError::ReproduceFailed(format!(
            "Invalid project manifest(s) in {}: {}",
            projects_dir.display(),
            details.join("; ")
        )));
    }

    let mut active_files: Vec<&ProjectFile> = loaded
        .valid
        .iter()
        .filter(|pf| pf.status() == "active")
        .collect();
    active_files.sort_by_key(|pf| pf.filename());
    if active_files.is_empty() {
        return Err(EngineError::ReproduceFailed(format!(
            "No valid active projects found in {}.",
            projects_dir.display()
        )));
    }

    let mut projects_summary: Vec<Value> = Vec::with_capacity(active_files.len());
    let mut project_task_hash_summaries: Vec<Value> = Vec::with_capacity(active_files.len());
    let mut engine_fingerprints: Map<String, Value> = Map::new();
    let mut total_tasks = 0usize;
    let mut pinned_tasks = 0usize;

    for pf in &active_files {
        let tasks = pf
            .data
            .get("tasks")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let proj_method = pf
            .methodology_code()
            .or_else(|| {
                tasks
                    .first()
                    .and_then(|t| t.get("methodology_code"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            })
            .unwrap_or_default()
            .trim()
            .to_ascii_uppercase();

        let mut proj_methods: BTreeSet<String> = BTreeSet::new();
        if !proj_method.is_empty() {
            proj_methods.insert(proj_method.clone());
        }
        let mut digest_set: BTreeSet<String> = BTreeSet::new();
        let mut proj_pinned = 0usize;
        let mut task_script_entries: Vec<Value> = Vec::new();
        let mut distinct_task_hashes: BTreeSet<String> = BTreeSet::new();

        for t in tasks {
            let Some(tobj) = t.as_object() else {
                continue;
            };
            let tid = tobj.get("id").and_then(Value::as_str).unwrap_or("");
            let tm = tobj
                .get("methodology_code")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| proj_method.clone());
            if !tm.is_empty() {
                proj_methods.insert(tm.clone());
            }
            if let Some(payload) = tobj.get("payload").and_then(Value::as_object) {
                let primary_pin = payload
                    .get("expected_sha256")
                    .or_else(|| payload.get("artifact_sha256"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if SHA256_HEX64_RE.is_match(primary_pin) {
                    proj_pinned += 1;
                }
                for key in [
                    "expected_sha256",
                    "secondary_sha256",
                    "secondary_expected_sha256",
                ] {
                    if let Some(h) = payload.get(key).and_then(Value::as_str) {
                        let clean = h.trim().to_ascii_lowercase();
                        if !clean.is_empty() {
                            digest_set.insert(clean);
                        }
                    }
                }
                if is_cataloged_methodology(&tm) {
                    let task_ctx = build_task_fingerprint_context(payload);
                    let task_hash = get_engine_script_hash(&tm, &task_ctx)?;
                    distinct_task_hashes.insert(task_hash.clone());
                    task_script_entries.push(json!({
                        "task_id": tid,
                        "methodology_code": tm,
                        "engine_script_hash": task_hash,
                    }));
                }
            } else if is_cataloged_methodology(&tm) {
                let task_hash = get_engine_script_hash(&tm, &Context::new())?;
                distinct_task_hashes.insert(task_hash.clone());
                task_script_entries.push(json!({
                    "task_id": tid,
                    "methodology_code": tm,
                    "engine_script_hash": task_hash,
                }));
            }
        }

        for m in &proj_methods {
            if is_cataloged_methodology(m) && !engine_fingerprints.contains_key(m) {
                let fp = get_engine_fingerprint(m, &Context::new(), Some(REPRODUCE_AS_OF_DATE))?;
                engine_fingerprints.insert(m.clone(), fp);
            }
        }

        let manifest_bytes =
            read_regular_file_bounded_nofollow(&pf.path, MAX_PROJECT_MANIFEST_BYTES)?;
        let manifest_sha = compute_sha256(&manifest_bytes);
        let method_fp = engine_fingerprints.get(&proj_method);
        let task_script_hashes_sha256 = if task_script_entries.is_empty() {
            Value::Null
        } else {
            Value::String(canonical_sha256(&Value::Array(task_script_entries)))
        };
        let effective_engine_script_hash = if distinct_task_hashes.len() == 1 {
            Value::String(
                distinct_task_hashes
                    .iter()
                    .next()
                    .cloned()
                    .unwrap_or_default(),
            )
        } else if !distinct_task_hashes.is_empty() {
            task_script_hashes_sha256.clone()
        } else {
            method_fp
                .and_then(|f| f.get("combined_hash"))
                .cloned()
                .unwrap_or(Value::Null)
        };

        total_tasks += tasks.len();
        pinned_tasks += proj_pinned;

        let slug = pf.slug().to_string();
        project_task_hash_summaries.push(json!({
            "slug": slug,
            "task_script_hashes_sha256": task_script_hashes_sha256,
            "distinct_task_script_hashes": distinct_task_hashes.len(),
        }));

        projects_summary.push(json!({
            "slug": pf.slug(),
            "project_code": pf.project_code(),
            "methodology_code": proj_method,
            "methodologies": proj_methods.into_iter().collect::<Vec<_>>(),
            "task_count": tasks.len(),
            "pinned_task_count": proj_pinned,
            "distinct_source_digests": digest_set.len(),
            "manifest_sha256": manifest_sha,
            "engine_script_hash": effective_engine_script_hash,
            "task_script_hashes_sha256": task_script_hashes_sha256,
            "distinct_task_script_hashes": distinct_task_hashes.len(),
            "ruleset_version": method_fp.and_then(|f| f.get("ruleset_version")).cloned().unwrap_or(Value::Null),
        }));
    }

    // Execute all 19 canonical engines (17 dispatchable + W1 + R1)
    let cases = canonical_cases();
    let mut executed_outputs: Map<String, Value> = Map::new();
    for &code in DISPATCHABLE_METHODOLOGIES {
        let Some((records, base_ctx)) = cases.get(code) else {
            return Err(EngineError::ReproduceFailed(format!(
                "reproduce_suite is missing canonical fixture for engine '{code}'"
            )));
        };
        let mut ctx = base_ctx.clone();
        ctx.insert(
            "as_of_date".into(),
            Value::String(REPRODUCE_AS_OF_DATE.to_string()),
        );
        let res = run_engine(code, records, &ctx)?;
        if code == "P5" && (res.leads.is_empty() || res.unevaluable_count != 0) {
            return Err(EngineError::ReproduceFailed(format!(
                "P5 canonical fixture expected leads >= 1 and unevaluable == 0, got leads={}, unevaluable={}",
                res.leads.len(),
                res.unevaluable_count
            )));
        }
        executed_outputs.insert(code.to_string(), normalize_engine_result(&res));
    }

    executed_outputs.insert("W1".into(), run_w1_canonical());
    executed_outputs.insert("R1".into(), run_r1_canonical()?);

    let engines_executed = executed_outputs.len();
    let engine_outputs_hash = canonical_sha256(&Value::Object(executed_outputs));

    // Verify all pinned R1 reading bundles
    let (bundles_verified, reading_bundles_hash) =
        verify_pinned_reading_bundles(projects_dir, &active_files)?;

    let task_script_hashes_hash = canonical_sha256(&Value::Array(project_task_hash_summaries));
    let canonical_core = json!({
        "projects": projects_summary.clone(),
        "engines": Value::Object(engine_fingerprints),
        "engine_outputs_hash": engine_outputs_hash,
        "reading_bundles_hash": reading_bundles_hash,
    });
    let release_hash = canonical_sha256(&canonical_core);

    Ok((
        ReproduceReport {
            release_hash,
            engine_outputs_hash,
            task_script_hashes_hash,
            engines_executed,
            bundles_verified,
            active_projects: active_files.len(),
            total_tasks,
            pinned_tasks,
            executed_live_tasks: 0,
        },
        projects_summary,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn repo_projects_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("projects")
    }

    #[test]
    fn fails_cleanly_on_missing_empty_or_invalid_projects_dir() {
        let missing = PathBuf::from("/nonexistent/aiwatchdogs-projects-dir");
        assert!(matches!(
            run_reproduce_suite(&missing),
            Err(EngineError::ReproduceFailed(_))
        ));

        let empty = TempDir::new().expect("tempdir");
        assert!(matches!(
            run_reproduce_suite(empty.path()),
            Err(EngineError::ReproduceFailed(_))
        ));

        let invalid = TempDir::new().expect("tempdir");
        fs::write(invalid.path().join("broken.json"), "{invalid").expect("write");
        assert!(matches!(
            run_reproduce_suite(invalid.path()),
            Err(EngineError::ReproduceFailed(_))
        ));
    }

    #[test]
    fn reproduces_real_projects_catalog_deterministically_across_19_engines() {
        let pdir = repo_projects_dir();
        assert!(pdir.is_dir(), "expected projects dir at {}", pdir.display());
        let r1 = run_reproduce_suite(&pdir).expect("reproduce suite must pass on real projects/");
        let r2 = run_reproduce_suite(&pdir).expect("reproduce suite deterministic repeat");

        assert_eq!(r1.engines_executed, 19);
        assert_eq!(r1.active_projects, 31);
        assert!(
            r1.bundles_verified >= 1,
            "expected pinned R1 reading bundles to be verified"
        );
        assert!(r1.total_tasks > 0);
        assert!(r1.pinned_tasks <= r1.total_tasks);
        assert_eq!(r1.release_hash.len(), 64);
        assert_eq!(r1.engine_outputs_hash.len(), 64);
        assert_eq!(
            r1.release_hash, r2.release_hash,
            "release_hash must be deterministic"
        );
        assert_eq!(
            r1.engine_outputs_hash, r2.engine_outputs_hash,
            "engine_outputs_hash must be deterministic"
        );
        assert_eq!(r1.task_script_hashes_hash.len(), 64);
        assert_eq!(
            r1.task_script_hashes_hash, r2.task_script_hashes_hash,
            "task_script_hashes_hash must be deterministic"
        );
    }

    #[test]
    fn f076_reproduce_computes_per_task_script_hash_from_payload_context() {
        let dir = TempDir::new().expect("tempdir");
        let real_manifest_bytes =
            fs::read(repo_projects_dir().join("police-finances.json")).expect("read real manifest");
        let base_manifest: Value =
            serde_json::from_slice(&real_manifest_bytes).expect("parse real manifest");
        let base_task = base_manifest["tasks"][0].clone();
        let make_manifest = |threshold_pct: i64| {
            let mut m = base_manifest.clone();
            let mut t = base_task.clone();
            t["payload"]["context"] = json!({
                "jurisdiction": "Test State",
                "budget_lines": [{
                    "key": "test-line",
                    "entity": "State Police",
                    "label": "Test Police",
                    "unit": "crore",
                    "parts": [{"page": 1, "pattern": r"^\s*1\.", "values": {"be": 1, "re": 2}}],
                    "years": {"be": "FY2024-25", "re": "FY2024-25"}
                }],
                "comparisons": [{"a": "re", "b": "be", "label": "RE vs BE", "threshold_pct": threshold_pct}]
            });
            m["tasks"] = json!([t]);
            m
        };

        let m1 = make_manifest(10);
        fs::write(
            dir.path().join("police-finances.json"),
            serde_json::to_vec_pretty(&m1).unwrap(),
        )
        .unwrap();
        let (rep1, sum1) = run_reproduce_suite_with_details(dir.path()).expect("suite 1");

        // Verify per-task hash matches run_engine for that task's canonical payload context
        // (including promoted top-level AUDIT_CONTEXT_FIELDS like fiscal_year/jurisdiction).
        let task_ctx: Context = build_canonical_fingerprint_context(&m1["tasks"][0]["payload"]);
        assert_eq!(
            task_ctx.get("fiscal_year"),
            m1["tasks"][0]["payload"].get("fiscal_year"),
            "canonical fingerprint context must promote top-level AUDIT_CONTEXT_FIELDS"
        );
        let empty_rec: Record = serde_json::from_value(json!({"page": 1, "raw_text": ""})).unwrap();
        let engine_res = run_engine("P1", &[empty_rec], &task_ctx).unwrap();
        assert_eq!(
            sum1[0]["engine_script_hash"].as_str(),
            Some(engine_res.script_hash.as_str()),
            "projects_summary engine_script_hash must match run_engine script_hash for canonical task context"
        );
        let base_empty_hash = get_engine_script_hash("P1", &Context::new()).unwrap();
        assert_ne!(
            sum1[0]["engine_script_hash"].as_str(),
            Some(base_empty_hash.as_str()),
            "projects_summary engine_script_hash must not use empty context"
        );

        let m2 = make_manifest(25);
        fs::write(
            dir.path().join("police-finances.json"),
            serde_json::to_vec_pretty(&m2).unwrap(),
        )
        .unwrap();
        let (rep2, sum2) = run_reproduce_suite_with_details(dir.path()).expect("suite 2");

        assert_ne!(
            sum1[0]["engine_script_hash"], sum2[0]["engine_script_hash"],
            "changing payload.context must change project engine_script_hash"
        );
        assert_ne!(
            sum1[0]["task_script_hashes_sha256"], sum2[0]["task_script_hashes_sha256"],
            "changing payload.context must change task_script_hashes_sha256"
        );
        assert_ne!(rep1.task_script_hashes_hash, rep2.task_script_hashes_hash);
        assert_ne!(rep1.release_hash, rep2.release_hash);
    }

    #[test]
    fn ec10_reading_bundle_verifier_fails_closed_on_missing_page_hash_or_sha_or_sbe_gt() {
        let valid_sha = "a".repeat(64);
        let pt_bytes = serde_json::to_vec(&json!({
            "pages": {"1": "Budget 2024-25 Total\n1. Road Works 100.00\nGrand Total 100.00\n"}
        }))
        .expect("pt json");
        let pt_sha = compute_sha256(&pt_bytes);

        // Missing page_texts_sha256 -> fail closed
        let dir1 = tempfile::tempdir().expect("tempdir 1");
        fs::write(dir1.path().join("pages.json"), &pt_bytes).unwrap();
        let pf1 = ProjectFile {
            path: dir1.path().join("test-r1.json"),
            errors: Vec::new(),
            data: json!({
                "slug": "test-r1-missing-pt",
                "title": "Test R1",
                "tasks": [{
                    "id": "r1-1",
                    "methodology_code": "R1",
                    "payload": {
                        "expected_sha256": valid_sha,
                        "context": {
                            "reading": {
                                "document_type": "union_budget_sbe",
                                "expected_grand_total": {"be": 100.0},
                                "page_texts_path": "pages.json"
                            }
                        }
                    }
                }]
            }),
        };
        let err1 = verify_pinned_reading_bundles(dir1.path(), &[&pf1])
            .unwrap_err()
            .to_string();
        assert!(
            err1.contains("missing required page_texts_sha256"),
            "expected missing required page_texts_sha256 error, got: {err1}"
        );

        // SBE reading task missing expected_grand_total -> fail closed (adversarial probe cannot run)
        let dir2 = tempfile::tempdir().expect("tempdir 2");
        fs::write(dir2.path().join("pages.json"), &pt_bytes).unwrap();
        let pf2 = ProjectFile {
            path: dir2.path().join("test-r1-gt.json"),
            errors: Vec::new(),
            data: json!({
                "slug": "test-r1-missing-gt",
                "title": "Test R1",
                "tasks": [{
                    "id": "r1-2",
                    "methodology_code": "R1",
                    "payload": {
                        "expected_sha256": valid_sha,
                        "context": {
                            "reading": {
                                "document_type": "union_budget_sbe",
                                "page_texts_sha256": pt_sha,
                                "page_texts_path": "pages.json"
                            }
                        }
                    }
                }]
            }),
        };
        let err2 = verify_pinned_reading_bundles(dir2.path(), &[&pf2])
            .unwrap_err()
            .to_string();
        assert!(
            err2.contains("adversarial verification"),
            "expected fail-closed adversarial verification error, got: {err2}"
        );
    }

    #[test]
    fn audit_f08_reproduce_suite_preserves_payload_context_as_of_date_script_hash_parity() {
        let dir = TempDir::new().expect("tempdir");
        let real_manifest_bytes =
            fs::read(repo_projects_dir().join("police-finances.json")).expect("read real manifest");
        let mut manifest: Value =
            serde_json::from_slice(&real_manifest_bytes).expect("parse real manifest");
        let mut task = manifest["tasks"][0].clone();
        task["payload"]["context"] = json!({
            "jurisdiction": "Test State",
            "as_of_date": "2026-11-27",
            "budget_lines": [{
                "key": "test-line",
                "entity": "State Police",
                "label": "Test Police",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": r"^\s*1\.", "values": {"be": 1, "re": 2}}],
                "years": {"be": "FY2024-25", "re": "FY2024-25"}
            }],
            "comparisons": [{"a": "re", "b": "be", "label": "RE vs BE", "threshold_pct": 10}]
        });
        manifest["tasks"] = json!([task]);
        fs::write(
            dir.path().join("police-finances.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let (_rep, summary) = run_reproduce_suite_with_details(dir.path()).expect("suite");

        // Live CLI execution passes payload.context.as_of_date into run_engine
        let mut live_ctx = build_canonical_fingerprint_context(&manifest["tasks"][0]["payload"]);
        live_ctx.insert("as_of_date".into(), json!("2026-11-27"));
        let empty_rec: Record = serde_json::from_value(json!({"page": 1, "raw_text": ""})).unwrap();
        let live_res = run_engine("P1", &[empty_rec], &live_ctx).expect("run_engine");
        assert_eq!(live_res.as_of_date.as_deref(), Some("2026-11-27"));
        assert_eq!(
            summary[0]["engine_script_hash"].as_str(),
            Some(live_res.script_hash.as_str()),
            "reproduce_suite engine_script_hash must match live run_engine when payload.context.as_of_date is set"
        );
    }

    #[test]
    fn vb_m105_read_regular_file_bounded_nofollow_enforces_size_and_symlink_guards() {
        let dir = TempDir::new().expect("tempdir");
        let small = dir.path().join("ok.json");
        fs::write(&small, b"{\"ok\":true}").unwrap();
        let bytes = read_regular_file_bounded_nofollow(&small, 1024).expect("small file ok");
        assert_eq!(bytes, b"{\"ok\":true}");

        // Reject oversized file
        assert!(
            read_regular_file_bounded_nofollow(&small, 4).is_err(),
            "file exceeding max_bytes must fail closed"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.path().join("link.json");
            symlink(&small, &link).unwrap();
            assert!(
                read_regular_file_bounded_nofollow(&link, 1024).is_err(),
                "O_NOFOLLOW must reject symlink"
            );
        }
    }

    #[test]
    fn vb2_m27_reproduce_suite_includes_w1_and_r1_fingerprints() {
        let pdir = repo_projects_dir();
        let tmp = tempfile::tempdir().expect("tempdir");
        let w1_bytes =
            fs::read(pdir.join("gov-in-public-information.json")).expect("read W1 manifest");

        // W1 manifest (truncated to 1 task for fast test execution)
        let mut w1_manifest: Value = serde_json::from_slice(&w1_bytes).expect("parse W1 manifest");
        if let Some(tasks) = w1_manifest.get_mut("tasks").and_then(Value::as_array_mut) {
            tasks.truncate(1);
        }
        fs::write(
            tmp.path().join("gov-in-public-information.json"),
            serde_json::to_vec_pretty(&w1_manifest).unwrap(),
        )
        .unwrap();

        // Synthetic R1 manifest using a real schema-valid R1 task from union-budget-unspent-funds.json
        let ub_bytes =
            fs::read(pdir.join("union-budget-unspent-funds.json")).expect("read UB1 manifest");
        let ub_manifest: Value = serde_json::from_slice(&ub_bytes).expect("parse UB1 manifest");
        let mut real_r1_task = ub_manifest["tasks"]
            .as_array()
            .and_then(|arr| {
                arr.iter()
                    .find(|t| t["methodology_code"].as_str() == Some("R1"))
            })
            .expect("expected at least one R1 task in union-budget-unspent-funds.json")
            .clone();
        if let Some(reading) = real_r1_task
            .pointer_mut("/payload/context/reading")
            .and_then(Value::as_object_mut)
        {
            reading.remove("page_texts_path");
            reading.remove("expected_extraction_path");
            reading.remove("golden_expected");
        }
        let mut r1_manifest = w1_manifest;
        r1_manifest["slug"] = json!("synthetic-r1-audit");
        r1_manifest["methodology_code"] = json!("R1");
        if let Some(obj) = r1_manifest.as_object_mut() {
            obj.remove("project_code");
        }
        r1_manifest["tasks"] = json!([real_r1_task]);
        fs::write(
            tmp.path().join("synthetic-r1-audit.json"),
            serde_json::to_vec_pretty(&r1_manifest).unwrap(),
        )
        .unwrap();

        let (rep, summary) =
            run_reproduce_suite_with_details(tmp.path()).expect("reproduce suite on W1+R1 tempdir");
        assert_eq!(summary.len(), 2);
        let mut saw_w1 = false;
        let mut saw_r1 = false;
        for proj in &summary {
            let code = proj["methodology_code"].as_str().unwrap_or("");
            if code == "W1" {
                saw_w1 = true;
            } else if code == "R1" {
                saw_r1 = true;
            }
            assert!(
                proj["engine_script_hash"]
                    .as_str()
                    .is_some_and(|s| s.len() == 64),
                "{code} project summary must have 64-char engine_script_hash, got: {:?}",
                proj["engine_script_hash"]
            );
            assert!(
                proj["ruleset_version"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty()),
                "{code} project summary must have non-empty ruleset_version, got: {:?}",
                proj["ruleset_version"]
            );
        }
        assert!(saw_w1 && saw_r1, "expected both W1 and R1 summaries");
        assert_eq!(rep.release_hash.len(), 64);
        assert!(
            rep.engines_executed >= 2,
            "both W1 and R1 must be included in release_hash engines map"
        );
    }
}
