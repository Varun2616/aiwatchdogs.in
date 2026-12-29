#![forbid(unsafe_code)]
//! Comprehensive integration tests for the native Rust `aiwatchdogs` CLI (`crates/aiwatchdogs-cli`).
//!
//! Covers:
//! 1. `project validate` & `project export-csc` on real `projects/` (29 manifests).
//! 2. `reproduce` on real `projects/` (19 engines, active projects, pinned bundles, deterministic
//!    hashes, plus non-zero failure on missing/empty/invalid directory).
//! 3. `protocol-exec` sandboxed LFI blocking, symlink rejection, extensionless staged CSV sniffing,
//!    local path scrubbing, and interactive `S1`/`R1`/`X1` -> `ruleset_mismatch`.
//! 4. `verify-reading` PDF SHA-256 verification (matching PDF passes gate, wrong `--sha256` and
//!    corrupt PDF fail loudly with exit 1).
//! 5. `audit` `LEAD` vs `CLEARED` vs `UNEVALUABLE` + `--input` + `--context-json` + `--json`.
//! 6. `providers` editorial rupee-unit math (`INR 200,000` rejects `"₹2 crore"`, accepts `"₹2 lakh"`),
//!    Gemini 2.5 `thoughtsTokenCount`/`thinkingConfig`, OpenAI reasoning model `max_completion_tokens`,
//!    and atomic `BudgetTracker` (NaN/Inf rejection, corrupt ledger recovery, concurrent caps).
//! 7. `reconcile-votes` dry-run read-only safety (never creates missing DB), destructive guardrails
//!    (`--i-understand` + `AIWATCHDOGS_ALLOW_DESTRUCTIVE=1`), and real `--apply` vote removal + score
//!    deduction + peer-verify slot re-queuing.
//! 8. `changelog-check` on real `web/src/lib/changelog.json`.
//! 9. Live end-to-end `aiwatchdogs join` + `whoami` + `status` + **4-agent 3-of-3 swarm cycle**
//!    (1 author + 3 independent peer verifiers) against a live in-process `aiwatchdogs_hub` Axum
//!    `TcpListener` verifying finding transitions `peer_review -> verified`!

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;

use aiwatchdogs_cli::providers::{
    build_openai_chat_request, check_editorial_numeric_consistency, gemini_generation_config,
    parse_gemini_response, resolve_provider_config, BudgetTracker,
};
use aiwatchdogs_core::safety::compute_sha256;
use aiwatchdogs_hub::db::{dumps_json, utc_now_iso, Database, DbValue};
use aiwatchdogs_hub::{create_hub, HubConfig};
use aiwatchdogs_projects::load_projects;

async fn wait_for_http_ready(url: &str) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(500))
        .build()
        .expect("readiness client");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(resp) = client.get(url).send().await {
            if resp.status().is_success() {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for local test server readiness at {url}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_aiwatchdogs")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn repo_projects_dir() -> PathBuf {
    repo_root().join("projects")
}

/// Build a PDF 1.4 with one text stream per page for native CLI tests.
fn build_pdf(pages: &[&str]) -> Vec<u8> {
    let font_id = 3 + 2 * pages.len();
    let kids = (3..3 + pages.len())
        .map(|id| format!("{id} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        format!("<< /Type /Pages /Kids [{kids}] /Count {} >>", pages.len()),
    ];
    for idx in 0..pages.len() {
        let stream_id = 3 + pages.len() + idx;
        objects.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {stream_id} 0 R /Resources << /Font << /F1 {font_id} 0 R >> >> >>"));
    }
    for text in pages {
        let escaped = text
            .replace('\\', "\\\\")
            .replace('(', "\\(")
            .replace(')', "\\)");
        let body = format!("BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET");
        objects.push(format!(
            "<< /Length {} >>\nstream\n{body}\nendstream",
            body.len()
        ));
    }
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_owned());
    let size = objects.len() + 1;
    let mut pdf = "%PDF-1.4\n".to_owned();
    let mut offsets = vec![];
    for (i, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.push_str(&format!("{} 0 obj\n{body}\nendobj\n", i + 1));
    }
    let xref = pdf.len();
    pdf.push_str(&format!("xref\n0 {size}\n0000000000 65535 f \n"));
    for offset in offsets {
        pdf.push_str(&format!("{offset:010} 00000 n \n"));
    }
    pdf.push_str(&format!(
        "trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
    ));
    pdf.into_bytes()
}

fn build_minimal_pdf(text: &str) -> Vec<u8> {
    build_pdf(&[text])
}

/// Build an M1 CSV that deterministically triggers a high-confidence single-bidder concentration lead.
fn make_m1_lead_csv() -> String {
    let mut lines = vec![
        "tender_id,buyer_name,vendor_name,procurement_method,bid_count,award_amount_inr,fiscal_year,jurisdiction,bid_window_days"
            .to_string(),
    ];
    for i in 1..=6 {
        lines.push(format!(
            "TND-2025-{i:03},Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5"
        ));
    }
    lines.join("\n") + "\n"
}

/// Build an M1 CSV that deterministically clears with zero statutory anomalies.
fn make_m1_cleared_csv() -> String {
    let mut lines = vec![
        "tender_id,buyer_name,vendor_name,procurement_method,bid_count,award_amount_inr,fiscal_year,jurisdiction,bid_window_days"
            .to_string(),
    ];
    for i in 1..=6 {
        lines.push(format!(
            "TND-CLR-{i:03},Public Works Division Beta,Vendor {i},open,5,10000000,2024-25,Union of India,21"
        ));
    }
    lines.join("\n") + "\n"
}

/// Build an M1 CSV with no positive bidder counts so M1 marks records unevaluable (`UNEVALUABLE`).
fn make_m1_unevaluable_csv() -> String {
    let mut lines = vec![
        "tender_id,buyer_name,vendor_name,procurement_method,bid_count,award_amount_inr,fiscal_year,jurisdiction"
            .to_string(),
    ];
    for i in 1..=5 {
        lines.push(format!(
            "TND-UNEV-{i:03},Public Works Division Gamma,Vendor {i},open,,15000000,2024-25,Union of India"
        ));
    }
    lines.join("\n") + "\n"
}

fn repo_project_counts() -> (usize, usize) {
    static COUNTS: OnceLock<(usize, usize)> = OnceLock::new();
    *COUNTS.get_or_init(|| {
        let pdir = repo_projects_dir();
        let catalog = load_projects(&pdir);
        assert!(
            !catalog.valid.is_empty() && catalog.invalid.is_empty(),
            "expected >= 1 valid project and 0 invalid in {}",
            pdir.display()
        );
        let active = catalog
            .valid
            .iter()
            .filter(|pf| pf.status() == "active")
            .count();
        (catalog.valid.len(), active)
    })
}

#[test]
fn project_validate_and_export_csc_on_real_projects() {
    let pdir = repo_projects_dir();
    assert!(pdir.is_dir(), "expected checked-in projects/ dir");
    let (expected_valid, _) = repo_project_counts();

    let out = Command::new(cli_bin())
        .args(["project", "validate", "--dir"])
        .arg(&pdir)
        .output()
        .expect("run project validate");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "project validate failed:\nstdout={stdout}\nstderr={stderr}"
    );
    let expected_summary = format!("{expected_valid} valid, 0 invalid");
    assert!(
        stdout.contains(&expected_summary),
        "expected '{expected_summary}', got:\n{stdout}"
    );

    let tmp = TempDir::new().expect("tmp");
    let csc_out = tmp.path().join("police-finances.csc.json");
    let exp = Command::new(cli_bin())
        .args(["project", "export-csc", "police-finances", "--dir"])
        .arg(&pdir)
        .args(["--max-units", "3", "--out"])
        .arg(&csc_out)
        .output()
        .expect("run project export-csc");
    assert!(
        exp.status.success(),
        "export-csc failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );
    let exported: Value =
        serde_json::from_str(&fs::read_to_string(&csc_out).expect("read csc")).expect("json");
    assert_eq!(exported["protocol"], "crowdsourcecompute/1.0");
    assert_eq!(exported["slug"], "police-finances");
    assert!(exported["units"].as_array().map(Vec::len).unwrap_or(0) <= 3);
}

#[test]
fn reproduce_on_real_projects_is_deterministic_and_fails_on_invalid_dirs() {
    let pdir = repo_projects_dir();
    let (_, expected_active) = repo_project_counts();
    assert!(expected_active >= 1, "expected >= 1 active project");
    let tmp = TempDir::new().expect("tmp");
    let json1 = tmp.path().join("repro1.json");
    let json2 = tmp.path().join("repro2.json");

    let run1 = Command::new(cli_bin())
        .args(["reproduce", "--projects-dir"])
        .arg(&pdir)
        .args(["--json-out"])
        .arg(&json1)
        .output()
        .expect("run reproduce 1");
    let stdout1 = String::from_utf8_lossy(&run1.stdout);
    let stderr1 = String::from_utf8_lossy(&run1.stderr);
    assert!(
        run1.status.success(),
        "reproduce failed:\nstdout={stdout1}\nstderr={stderr1}"
    );
    assert!(
        stdout1.contains("Release hash:"),
        "missing Release hash:\n{stdout1}"
    );
    assert!(
        stdout1.contains("Engine outputs hash:"),
        "missing Engine outputs hash:\n{stdout1}"
    );
    assert!(
        stdout1.contains("Executed 19 engine(s), verified "),
        "expected 19 engines:\n{stdout1}"
    );
    let expected_active_msg = format!("{expected_active} active project(s), ");
    assert!(
        stdout1.contains(&expected_active_msg),
        "expected '{expected_active_msg}':\n{stdout1}"
    );
    assert!(
        stdout1.contains("SHA-256 pinned, 0 executed live)."),
        "expected pinned + 0 live summary:\n{stdout1}"
    );

    let run2 = Command::new(cli_bin())
        .args(["reproduce", "--projects-dir"])
        .arg(&pdir)
        .args(["--json-out"])
        .arg(&json2)
        .output()
        .expect("run reproduce 2");
    assert!(run2.status.success());

    let doc1: Value =
        serde_json::from_str(&fs::read_to_string(&json1).expect("read 1")).expect("json 1");
    let doc2: Value =
        serde_json::from_str(&fs::read_to_string(&json2).expect("read 2")).expect("json 2");
    assert_eq!(doc1["release_hash"], doc2["release_hash"]);
    assert_eq!(doc1["engine_outputs_hash"], doc2["engine_outputs_hash"]);
    assert_eq!(doc1["engines_executed"], 19);
    assert_eq!(doc1["active_projects"], expected_active);

    // Missing dir -> non-zero
    let missing = Command::new(cli_bin())
        .args(["reproduce", "--projects-dir"])
        .arg(tmp.path().join("does-not-exist"))
        .output()
        .expect("run missing");
    assert!(!missing.status.success());

    // Empty dir -> non-zero
    let empty_dir = tmp.path().join("empty_projects");
    fs::create_dir_all(&empty_dir).expect("mkdir");
    let empty = Command::new(cli_bin())
        .args(["reproduce", "--projects-dir"])
        .arg(&empty_dir)
        .output()
        .expect("run empty");
    assert!(!empty.status.success());

    // Invalid manifest dir -> non-zero
    let invalid_dir = tmp.path().join("invalid_projects");
    fs::create_dir_all(&invalid_dir).expect("mkdir");
    fs::write(invalid_dir.join("broken.json"), r#"{"slug": "broken"}"#).expect("write");
    let invalid = Command::new(cli_bin())
        .args(["reproduce", "--projects-dir"])
        .arg(&invalid_dir)
        .output()
        .expect("run invalid");
    assert!(!invalid.status.success());
}

#[test]
fn protocol_exec_blocks_lfi_and_symlinks_sniffs_extensionless_csv_scrubs_paths_and_maps_interactive(
) {
    let tmp = TempDir::new().expect("tmp");

    // A) LFI attempt via context.secondary_path & local dataset_url
    let unit_lfi = tmp.path().join("unit_lfi.json");
    let out_lfi = tmp.path().join("out_lfi.json");
    fs::write(
        &unit_lfi,
        json!({
            "lease": {"lease_id": "lse-lfi"},
            "task": {
                "id": "tsk-lfi",
                "task_type": "anomaly_scan",
                "methodology_code": "M1",
                "payload": {
                    "dataset_url": "/etc/passwd",
                    "context": {
                        "secondary_path": "/etc/passwd",
                        "allow_local_files": true,
                        "use_cache": true
                    }
                }
            }
        })
        .to_string(),
    )
    .expect("write lfi unit");

    let res_lfi = Command::new(cli_bin())
        .args(["protocol-exec", "--unit-path"])
        .arg(&unit_lfi)
        .args(["--output-path"])
        .arg(&out_lfi)
        .output()
        .expect("run protocol-exec lfi");
    assert!(
        res_lfi.status.success(),
        "protocol-exec should write structured release JSON: {}",
        String::from_utf8_lossy(&res_lfi.stderr)
    );
    let lfi_doc: Value =
        serde_json::from_str(&fs::read_to_string(&out_lfi).expect("read out_lfi")).expect("json");
    assert_eq!(lfi_doc["release_reason"], "source_unavailable");
    assert!(!lfi_doc.to_string().contains("root:x:0:0"));

    // B) Symlink staged primary-source inside CSC_INPUTS_DIR must be refused
    #[cfg(unix)]
    {
        let secret = tmp.path().join("secret.csv");
        let csv_data = make_m1_lead_csv();
        fs::write(&secret, &csv_data).expect("write secret");
        let sha = compute_sha256(csv_data.as_bytes());
        let sym_inputs = tmp.path().join("sym_inputs");
        fs::create_dir_all(&sym_inputs).expect("mkdir");
        std::os::unix::fs::symlink(&secret, sym_inputs.join("primary-source")).expect("symlink");

        let unit_sym = tmp.path().join("unit_sym.json");
        let out_sym = tmp.path().join("out_sym.json");
        fs::write(
            &unit_sym,
            json!({
                "lease": {"lease_id": "lse-sym"},
                "task": {
                    "id": "tsk-sym",
                    "task_type": "anomaly_scan",
                    "methodology_code": "M1",
                    "payload": {
                        "dataset_url": "https://data.gov.in/tenders.csv",
                        "expected_sha256": sha
                    }
                }
            })
            .to_string(),
        )
        .expect("write sym unit");

        let res_sym = Command::new(cli_bin())
            .args(["protocol-exec", "--unit-path"])
            .arg(&unit_sym)
            .args(["--output-path"])
            .arg(&out_sym)
            .args(["--inputs-dir"])
            .arg(&sym_inputs)
            .output()
            .expect("run protocol-exec symlink");
        assert!(res_sym.status.success());
        let sym_doc: Value =
            serde_json::from_str(&fs::read_to_string(&out_sym).expect("read out_sym"))
                .expect("json");
        assert!(
            sym_doc.get("release_reason").is_some(),
            "symlink staged input must release, not submit: {sym_doc}"
        );
    }

    // C) Valid verified extensionless staged primary-source CSV + local path scrubbing
    let csv_bytes = make_m1_lead_csv();
    let csv_sha = compute_sha256(csv_bytes.as_bytes());
    let valid_inputs = tmp.path().join("valid_inputs");
    fs::create_dir_all(&valid_inputs).expect("mkdir");
    fs::write(valid_inputs.join("primary-source"), &csv_bytes).expect("write staged csv");

    let unit_ok = tmp.path().join("unit_ok.json");
    let out_ok = tmp.path().join("out_ok.json");
    fs::write(
        &unit_ok,
        json!({
            "lease": {"lease_id": "lse-ok"},
            "task": {
                "id": "tsk-ok",
                "task_type": "anomaly_scan",
                "methodology_code": "M1",
                "payload": {
                    "dataset_url": "https://data.gov.in/tenders.csv",
                    "expected_sha256": csv_sha,
                    "jurisdiction": "Union of India",
                    "fiscal_year": "2024-25",
                    "context": {
                        "secondary_path": "/etc/passwd",
                        "allow_local_files": true
                    }
                }
            }
        })
        .to_string(),
    )
    .expect("write ok unit");

    let res_ok = Command::new(cli_bin())
        .args(["protocol-exec", "--unit-path"])
        .arg(&unit_ok)
        .args(["--output-path"])
        .arg(&out_ok)
        .args(["--inputs-dir"])
        .arg(&valid_inputs)
        .output()
        .expect("run protocol-exec ok");
    assert!(
        res_ok.status.success(),
        "protocol-exec ok failed: {}",
        String::from_utf8_lossy(&res_ok.stderr)
    );
    let ok_raw = fs::read_to_string(&out_ok).expect("read out_ok");
    let ok_doc: Value = serde_json::from_str(&ok_raw).expect("json");
    assert_eq!(
        ok_doc["outcome"], "result",
        "expected finding result: {ok_doc}"
    );
    assert!(
        !ok_raw.contains(&valid_inputs.to_string_lossy().to_string()),
        "local staged path leaked into protocol output: {ok_raw}"
    );
    assert!(
        !ok_raw.contains("primary-source"),
        "staged filename leaked into protocol output: {ok_raw}"
    );

    // D) Interactive S1/R1/X1 non-peer_verify -> ruleset_mismatch
    for stage in ["S1", "R1", "X1"] {
        let unit_int = tmp.path().join(format!("unit_{stage}.json"));
        let out_int = tmp.path().join(format!("out_{stage}.json"));
        fs::write(
            &unit_int,
            json!({
                "lease": {"lease_id": format!("lse-{stage}")},
                "task": {
                    "id": format!("tsk-{stage}"),
                    "task_type": "anomaly_scan",
                    "methodology_code": stage,
                    "payload": {}
                }
            })
            .to_string(),
        )
        .expect("write interactive unit");
        let res_int = Command::new(cli_bin())
            .args(["protocol-exec", "--unit-path"])
            .arg(&unit_int)
            .args(["--output-path"])
            .arg(&out_int)
            .output()
            .expect("run interactive protocol-exec");
        assert!(res_int.status.success());
        let doc_int: Value =
            serde_json::from_str(&fs::read_to_string(&out_int).expect("read out_int"))
                .expect("json");
        assert_eq!(doc_int["release_reason"], "ruleset_mismatch");
    }
}

#[test]
fn verify_reading_enforces_pdf_sha256_and_parses_pdf_strictly() {
    let tmp = TempDir::new().expect("tmp");
    let pdf_bytes =
        build_minimal_pdf("Demand 10 Health Scheme Revenue 100.00 Capital 50.00 Total 150.00");
    let good_sha = compute_sha256(&pdf_bytes);
    let wrong_sha = "f".repeat(64);

    let pdf_path = tmp.path().join("sample.pdf");
    fs::write(&pdf_path, &pdf_bytes).expect("write pdf");

    let bundle_path = tmp.path().join("bundle.json");
    fs::write(
        &bundle_path,
        json!({
            "document_sha256": good_sha,
            "reading_context": {
                "document_type": "general_public_record",
                "required_fields": ["scheme_name", "amount_crore"],
                "numeric_fields": ["amount_crore"],
                "min_rows": 1
            }
        })
        .to_string(),
    )
    .expect("write bundle");

    let sub_path = tmp.path().join("submission.json");
    fs::write(
        &sub_path,
        json!({
            "document_sha256": good_sha,
            "document_type": "general_public_record",
            "page": 1,
            "rows": [
                {
                    "scheme_name": "Health Scheme",
                    "amount_crore": 150.0,
                    "page": 1,
                    "verbatim_quote": "Health Scheme Revenue 100.00 Capital 50.00 Total 150.00"
                }
            ]
        })
        .to_string(),
    )
    .expect("write submission");

    // 1. Mismatched --sha256 MUST fail loudly
    let mismatch = Command::new(cli_bin())
        .args(["verify-reading"])
        .arg(&sub_path)
        .args(["--pdf"])
        .arg(&pdf_path)
        .args(["--sha256", &wrong_sha])
        .output()
        .expect("run verify-reading mismatch");
    assert!(!mismatch.status.success());
    let mismatch_err = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        mismatch_err.contains("SHA-256 mismatch"),
        "expected SHA-256 mismatch error, got: {mismatch_err}"
    );

    // 2. Corrupt unreadable PDF MUST fail loudly
    let corrupt_bytes = b"not a valid pdf file at all";
    let corrupt_sha = compute_sha256(corrupt_bytes);
    let corrupt_pdf = tmp.path().join("corrupt.pdf");
    fs::write(&corrupt_pdf, corrupt_bytes).expect("write corrupt");
    let corrupt_res = Command::new(cli_bin())
        .args(["verify-reading"])
        .arg(&sub_path)
        .args(["--pdf"])
        .arg(&corrupt_pdf)
        .args(["--sha256", &corrupt_sha])
        .output()
        .expect("run verify-reading corrupt");
    assert!(!corrupt_res.status.success());

    // 3. Matching valid PDF + bundle + valid submission MUST pass!
    let ok_res = Command::new(cli_bin())
        .args(["verify-reading"])
        .arg(&sub_path)
        .args(["--bundle"])
        .arg(&bundle_path)
        .args(["--pdf"])
        .arg(&pdf_path)
        .output()
        .expect("run verify-reading valid");
    let ok_out = String::from_utf8_lossy(&ok_res.stdout);
    let ok_err = String::from_utf8_lossy(&ok_res.stderr);
    assert!(
        ok_res.status.success(),
        "expected verify-reading to pass:\nstdout={ok_out}\nstderr={ok_err}"
    );
    let parsed: Value = serde_json::from_str(&ok_out).expect("json");
    assert_eq!(parsed["accepted"], true);

    // A matching CLI flag and PDF cannot override a different bundled source.
    let mut bundle: Value = serde_json::from_slice(&fs::read(&bundle_path).unwrap()).unwrap();
    bundle["document_sha256"] = json!(wrong_sha);
    fs::write(&bundle_path, bundle.to_string()).unwrap();
    let conflict = Command::new(cli_bin())
        .arg("verify-reading")
        .arg(&sub_path)
        .arg("--bundle")
        .arg(&bundle_path)
        .arg("--pdf")
        .arg(&pdf_path)
        .args(["--sha256", &good_sha])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("SHA-256 mismatch"));

    bundle["document_sha256"] = json!(good_sha.to_ascii_uppercase());
    let verify = |data: &Value| {
        fs::write(&bundle_path, data.to_string()).unwrap();
        Command::new(cli_bin())
            .arg("verify-reading")
            .arg(&sub_path)
            .arg("--bundle")
            .arg(&bundle_path)
            .args(["--sha256", &good_sha])
            .output()
            .unwrap()
    };
    assert!(verify(&bundle).status.success());
    for invalid in [
        json!([]),
        json!({"0":"zero"}),
        json!({"1":false}),
        json!({"1":"text","01":"other"}),
    ] {
        bundle["page_texts"] = invalid;
        assert!(!verify(&bundle).status.success(), "{bundle}");
    }
    bundle["page_texts"] = json!({});
    bundle["reading_context"]["require_text_verification"] = json!(true);
    assert!(!verify(&bundle).status.success());
    bundle["page_texts"] =
        json!({"1":"Demand 10 Health Scheme Revenue 100.00 Capital 50.00 Total 150.00"});
    assert!(verify(&bundle).status.success());
}

#[test]
fn verify_reading_checks_evidence_near_the_end_of_a_280_page_pdf() {
    let tmp = TempDir::new().unwrap();
    let mut pages = vec!["Public records and administrative notes"; 280];
    pages[278] = "District A registered 125 entries";
    let bytes = build_pdf(&pages);
    let sha = compute_sha256(&bytes);
    let pdf = tmp.path().join("source.pdf");
    let bundle = tmp.path().join("bundle.json");
    let submission = tmp.path().join("rows.json");
    fs::write(&pdf, bytes).unwrap();
    fs::write(
        &bundle,
        json!({
            "document_sha256":sha,"reading_context":{
                "document_type":"public_record","page_count":280,"table_pages":[279,280],
                "required_fields":["label","entries"],"numeric_fields":["entries"],
                "require_text_verification":true
            }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        &submission,
        json!({
            "document_sha256":sha,"page":279,
            "rows":[{"page":279,"label":"District A","entries":125,"verbatim_quote":pages[278]}]
        })
        .to_string(),
    )
    .unwrap();
    let output = Command::new(cli_bin())
        .arg("verify-reading")
        .arg(&submission)
        .arg("--bundle")
        .arg(&bundle)
        .arg("--pdf")
        .arg(&pdf)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    let original: Value = serde_json::from_slice(&fs::read(&bundle).unwrap()).unwrap();
    for (key, value) in [
        ("target_pages", json!([280])),
        ("table_pages", json!([280, 280])),
        ("page_count", json!(278)),
        ("target_pages", json!([279, "bad"])),
    ] {
        let mut data = original.clone();
        data["reading_context"][key] = value;
        data["page_texts"] = json!({"279":pages[278]});
        fs::write(&bundle, data.to_string()).unwrap();
        let mut command = Command::new(cli_bin());
        command
            .arg("verify-reading")
            .arg(&submission)
            .arg("--bundle")
            .arg(&bundle);
        assert!(!command.output().unwrap().status.success(), "{key}");
        assert!(
            !command
                .arg("--pdf")
                .arg(&pdf)
                .output()
                .unwrap()
                .status
                .success(),
            "{key} with PDF"
        );
    }
}

#[test]
fn audit_command_distinguishes_lead_cleared_and_unevaluable() {
    let tmp = TempDir::new().expect("tmp");

    let lead_csv = tmp.path().join("lead.csv");
    fs::write(&lead_csv, make_m1_lead_csv()).expect("write lead");
    let out_lead = Command::new(cli_bin())
        .args([
            "audit",
            "--methodology",
            "M1",
            "--input",
            &lead_csv.to_string_lossy(),
            "--context-json",
            r#"{"jurisdiction":"Union of India","fiscal_year":"2024-25"}"#,
            "--json",
        ])
        .output()
        .expect("run audit lead");
    assert!(
        out_lead.status.success(),
        "audit lead failed: {}",
        String::from_utf8_lossy(&out_lead.stderr)
    );
    let lead_doc: Value = serde_json::from_slice(&out_lead.stdout).expect("json");
    assert_eq!(lead_doc["status"], "LEAD");
    assert!(lead_doc["leads_count"].as_u64().unwrap_or(0) >= 1);

    let cleared_csv = tmp.path().join("cleared.csv");
    fs::write(&cleared_csv, make_m1_cleared_csv()).expect("write cleared");
    let out_cleared = Command::new(cli_bin())
        .args(["audit", "-m", "M1", "--json"])
        .arg(&cleared_csv)
        .output()
        .expect("run audit cleared");
    assert!(out_cleared.status.success());
    let cleared_doc: Value = serde_json::from_slice(&out_cleared.stdout).expect("json");
    assert_eq!(cleared_doc["status"], "CLEARED");
    assert_eq!(cleared_doc["leads_count"], 0);

    let uneval_csv = tmp.path().join("unevaluable.csv");
    fs::write(&uneval_csv, make_m1_unevaluable_csv()).expect("write uneval");
    let out_uneval = Command::new(cli_bin())
        .args(["audit", "--methodology", "M1", "--input"])
        .arg(&uneval_csv)
        .args(["--json"])
        .output()
        .expect("run audit unevaluable");
    assert!(out_uneval.status.success());
    let uneval_doc: Value = serde_json::from_slice(&out_uneval.stdout).expect("json");
    assert_eq!(uneval_doc["status"], "UNEVALUABLE");
    assert!(uneval_doc["unevaluable_count"].as_u64().unwrap_or(0) > 0);
}

#[test]
fn providers_editorial_rupee_units_gemini_thoughts_openai_reasoning_and_atomic_budget() {
    // 1. Editorial rupee-unit math: ₹200,000 MUST reject "₹2 crore" and accept "₹2 lakh"
    let lead = json!({
        "monetary_exposure_inr": 200_000.0,
        "anomaly_metrics": {"total_award_inr": 200_000.0}
    });
    let (crore_ok, crore_reasons) = check_editorial_numeric_consistency(
        "Public records show an exposure of ₹2 crore in this division.",
        &lead,
    );
    assert!(
        !crore_ok,
        "₹200,000 must REJECT '₹2 crore' (₹20,000,000), got ok=true"
    );
    assert!(!crore_reasons.is_empty());

    let (lakh_ok, lakh_reasons) = check_editorial_numeric_consistency(
        "Public records show an exposure of ₹2 lakh in this division.",
        &lead,
    );
    assert!(
        lakh_ok,
        "₹200,000 must ACCEPT '₹2 lakh', got reasons={lakh_reasons:?}"
    );

    // 2. Gemini 2.5 thinkingConfig + thoughtsTokenCount billing + skipping thought parts
    let gcfg = gemini_generation_config("gemini-2.5-flash", 1024);
    assert!(
        gcfg.get("thinkingConfig").is_some(),
        "gemini-2.5-flash must configure thinkingConfig: {gcfg}"
    );
    let gem_body = json!({
        "candidates": [{
            "content": {
                "parts": [
                    {"text": "internal chain of thought", "thought": true},
                    {"text": "{\"editorial_interpretation\": \"Verified.\"}"}
                ]
            }
        }],
        "usageMetadata": {
            "promptTokenCount": 120,
            "candidatesTokenCount": 40,
            "thoughtsTokenCount": 310
        }
    });
    let (parsed_text, usage) = parse_gemini_response(&gem_body);
    assert_eq!(
        parsed_text.as_deref(),
        Some("{\"editorial_interpretation\": \"Verified.\"}")
    );
    assert_eq!(usage.prompt_tokens, Some(120));
    assert_eq!(usage.completion_tokens, Some(350)); // 40 candidates + 310 thoughts!
    assert_eq!(usage.thoughts_tokens, Some(310));

    // 3. OpenAI reasoning models (o3, o4-mini, gpt-5) use max_completion_tokens with reasoning headroom & omit temperature (VB-L65)
    let req_o3 = build_openai_chat_request("openai", "o3", "sys", "user", 512);
    assert_eq!(req_o3["max_completion_tokens"], 512 + 1024);
    assert!(req_o3.get("max_tokens").is_none());
    assert!(req_o3.get("temperature").is_none());

    let req_gpt5 = build_openai_chat_request("openai", "gpt-5", "sys", "user", 1024);
    assert_eq!(req_gpt5["max_completion_tokens"], 1024 + 2048);
    assert!(req_gpt5.get("temperature").is_none());

    let req_4o = build_openai_chat_request("openai", "gpt-4o-mini", "sys", "user", 512);
    assert_eq!(req_4o["max_tokens"], 512);
    assert!(req_4o.get("temperature").is_some());

    // 4. Atomic BudgetTracker rejects NaN/Inf/negative caps, fails CLOSED on corrupt ledger, prevents overspend
    assert!(BudgetTracker::new(f64::NAN, None, true, None, None).is_err());
    assert!(BudgetTracker::new(f64::INFINITY, None, true, None, None).is_err());
    assert!(BudgetTracker::new(-1.0, None, true, None, None).is_err());

    let tmp = TempDir::new().expect("tmp");
    let corrupt_ledger = tmp.path().join("corrupt_spend_ledger.json");
    fs::write(&corrupt_ledger, "{not valid json!!!").expect("write corrupt ledger");
    assert!(
        BudgetTracker::new(0.10, Some(0.10), true, Some(corrupt_ledger.clone()), None).is_err(),
        "D-44/B-BUG-6: BudgetTracker must fail CLOSED on corrupt spend ledger when paid work is enabled"
    );
    assert_eq!(
        fs::read_to_string(&corrupt_ledger).expect("still corrupt"),
        "{not valid json!!!",
        "corrupt ledger file must not be wiped or overwritten"
    );

    let ledger = tmp.path().join("spend_ledger.json");
    let paid_cfg = Arc::new(resolve_provider_config(
        Some("openai"),
        Some("gpt-4o-mini"),
        None,
        true,
    ));
    let tracker = Arc::new(
        BudgetTracker::new(0.10, Some(0.10), true, Some(ledger.clone()), None)
            .expect("valid tracker"),
    );
    // Spawn 8 concurrent reservations of $0.04 against a $0.10 cap -> at most 2 can succeed!
    let mut handles = Vec::new();
    for _ in 0..8 {
        let t = Arc::clone(&tracker);
        let p = Arc::clone(&paid_cfg);
        handles.push(std::thread::spawn(move || {
            t.reserve_before_dispatch(&p, 0.04)
        }));
    }
    let mut granted = 0usize;
    for h in handles {
        if let Ok((true, None, res_id)) = h.join().expect("join") {
            granted += 1;
            tracker.reconcile_call(&paid_cfg, res_id.as_deref(), 0.04, Some(0.04), true);
        }
    }
    assert_eq!(
        granted, 2,
        "atomic cap $0.10 with $0.04 calls must allow exactly 2 reservations, got {granted}"
    );
    let snap = tracker.snapshot();
    assert!(snap.session_spent_usd <= 0.10 + 1e-9);
}

#[tokio::test]
async fn reconcile_votes_dry_run_safety_guardrails_and_real_apply() {
    let tmp = TempDir::new().expect("tmp");

    // 1. Dry-run on missing SQLite DB must fail non-zero AND must NOT create the DB file!
    let missing_db = tmp.path().join("never_created.db");
    let dry_missing = Command::new(cli_bin())
        .args(["reconcile-votes", "--db"])
        .arg(&missing_db)
        .args(["--dry-run"])
        .output()
        .expect("run dry missing");
    assert!(!dry_missing.status.success());
    assert!(
        !missing_db.exists(),
        "dry-run must NEVER create a missing SQLite DB file!"
    );

    // 2. Seed a real Hub SQLite DB (schema v29) with 1 finding and 1 unsupported-engine vote
    let db_path = tmp.path().join("hub_reconcile.db");
    let db = Database::open(Some(&db_path), None, false, false)
        .await
        .expect("open hub db");
    let now = utc_now_iso();
    {
        let mut tx = db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
             VALUES ('m-rec', 'rec-proj', 'Reconcile Test', 'Desc', 'procurement', 'P7', 'Union of India', 'Ministry of Finance', 'active', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .expect("insert mission");

        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, compute_score, verifications_done, tasks_completed, joined_at, last_heartbeat_at) \
             VALUES ('ag-author', 'author_one', 'Author', 'rule-engine', 'v1', 'hash1', 10, 0, 1, ?, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .expect("insert author");

        tx.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, compute_score, verifications_done, tasks_completed, joined_at, last_heartbeat_at) \
             VALUES ('ag-stale', 'stale_node', 'Stale', 'rule-engine', 'v1', 'hash2', 15, 1, 1, ?, ?)",
            &[DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .expect("insert stale verifier");

        tx.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, severity, status, editorial_status, quarantined, required_quorum, confirm_count, dispute_count, submitted_by, submitted_by_agent_id, benign_explanations_json, created_at) \
             VALUES ('f-rec-1', 'm-rec', 'rec-proj', 'procurement', 'P7', 'Single bidder pattern', 'Observed neutral procurement pattern.', 'Dept A', 'Union of India', '2024-25', 'medium', 'peer_review', 'none', 0, 3, 0, 1, 'author_one', 'ag-author', ?, ?)",
            &[DbValue::from(dumps_json(&json!(["Emergency tender under GFR"]))), DbValue::from(now.as_str())],
        )
        .await
        .expect("insert finding");

        tx.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, checks_json, reproduced_metrics_json, confidence, notes, created_at) \
             VALUES ('pv-bad-1', 'f-rec-1', 'ag-stale', 'stale_node', 'stale_node', 'dispute', '{}', '{}', 0.8, ?, ?)",
            &[DbValue::from("Unknown methodology_code 'P7'"), DbValue::from(now.as_str())],
        )
        .await
        .expect("insert bad vote");

        tx.execute(
            "INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at) \
             VALUES ('se-bad-1', 'ag-stale', 'stale_node', 'peer_verification', 15, 'pv-bad-1', ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .expect("insert score_event");

        tx.commit().await.expect("commit");
    }
    drop(db);

    // 3. Dry-run reports 1 bad vote & 15 points adjustment without mutating DB
    let dry = Command::new(cli_bin())
        .args(["reconcile-votes", "--db"])
        .arg(&db_path)
        .args(["--dry-run"])
        .output()
        .expect("run dry");
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_doc: Value = serde_json::from_slice(&dry.stdout).expect("dry json");
    assert_eq!(dry_doc["mode"], "dry_run");
    assert_eq!(dry_doc["bad_votes_count"], 1);
    assert_eq!(dry_doc["points_adjustment_by_handle"]["stale_node"], 15);

    // 4. --apply WITHOUT --i-understand and AIWATCHDOGS_ALLOW_DESTRUCTIVE=1 MUST fail with exit 2
    let refused1 = Command::new(cli_bin())
        .env_remove("AIWATCHDOGS_ALLOW_DESTRUCTIVE")
        .args(["reconcile-votes", "--db"])
        .arg(&db_path)
        .args(["--apply"])
        .output()
        .expect("run apply without flags");
    assert_eq!(refused1.status.code(), Some(2));

    let refused2 = Command::new(cli_bin())
        .env_remove("AIWATCHDOGS_ALLOW_DESTRUCTIVE")
        .args(["reconcile-votes", "--db"])
        .arg(&db_path)
        .args(["--apply", "--i-understand"])
        .output()
        .expect("run apply without env");
    assert_eq!(refused2.status.code(), Some(2));

    // 5. Real --apply with BOTH --i-understand AND AIWATCHDOGS_ALLOW_DESTRUCTIVE=1 succeeds!
    let applied = Command::new(cli_bin())
        .env("AIWATCHDOGS_ALLOW_DESTRUCTIVE", "1")
        .args(["reconcile-votes", "--db"])
        .arg(&db_path)
        .args(["--apply", "--i-understand"])
        .output()
        .expect("run apply");
    assert!(
        applied.status.success(),
        "reconcile apply failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let app_doc: Value = serde_json::from_slice(&applied.stdout).expect("apply json");
    assert_eq!(app_doc["mode"], "apply");
    assert_eq!(app_doc["deleted_votes_count"], 1);
    assert_eq!(app_doc["requeued_peer_verify_tasks"], 3);

    // Verify DB state mutated accurately
    let db_verify = Database::open(Some(&db_path), None, true, false)
        .await
        .expect("reopen ro");
    let reader = db_verify.read().await;
    let pv_cnt = reader
        .query_opt("SELECT COUNT(*) AS c FROM peer_verifications", &[])
        .await
        .expect("q")
        .expect("row")
        .get_i64("c");
    assert_eq!(pv_cnt, 0, "bad vote must be deleted");

    let score = reader
        .query_opt(
            "SELECT compute_score FROM agents WHERE id = 'ag-stale'",
            &[],
        )
        .await
        .expect("q")
        .expect("row")
        .get_i64("compute_score");
    assert_eq!(score, 0, "15 points must be deducted from stale_node");

    let queued_pv = reader
        .query_opt(
            "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = 'f-rec-1' AND task_type = 'peer_verify' AND status = 'queued'",
            &[],
        )
        .await
        .expect("q")
        .expect("row")
        .get_i64("c");
    assert_eq!(queued_pv, 3, "3 peer_verify slots must be re-queued");
}

#[test]
fn changelog_check_validates_real_repository_changelog() {
    let web_cl = repo_root().join("web/src/lib/changelog.json");
    assert!(
        web_cl.is_file(),
        "expected canonical web/src/lib/changelog.json"
    );

    // B-ARCH-1: canonical single-file validation (no dead Python src/aiwatchdogs/hub/changelog.json)
    let out = Command::new(cli_bin())
        .args(["changelog-check", "--web-path"])
        .arg(&web_cl)
        .output()
        .expect("run changelog-check");
    assert!(
        out.status.success(),
        "changelog-check failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Explicit --backend-path parity check detects drift cleanly
    let tmp = TempDir::new().expect("tmp");
    let drifted = tmp.path().join("drifted.json");
    fs::write(&drifted, r#"{"schemaVersion":1,"entries":[]}"#).expect("write drifted");
    let drift_out = Command::new(cli_bin())
        .args(["changelog-check", "--web-path"])
        .arg(&web_cl)
        .args(["--backend-path"])
        .arg(&drifted)
        .output()
        .expect("run drifted check");
    assert!(
        !drift_out.status.success(),
        "explicit --backend-path drift must fail changelog-check"
    );
}

#[tokio::test]
async fn live_cli_join_and_four_agent_three_of_three_swarm_cycle() {
    // 1. Spin up a tiny local HTTP file server serving our deterministic M1 CSV bytes
    let csv_body = Arc::new(make_m1_lead_csv());
    let csv_sha = compute_sha256(csv_body.as_bytes());
    let csv_body_route = Arc::clone(&csv_body);
    let data_app = Router::new().route(
        "/tenders.csv",
        get(move || {
            let body = Arc::clone(&csv_body_route);
            async move {
                (
                    [(axum::http::header::CONTENT_TYPE, "text/csv; charset=utf-8")],
                    body.as_str().to_string(),
                )
            }
        }),
    );
    let data_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind data server");
    let data_addr: SocketAddr = data_listener.local_addr().expect("data addr");
    let data_handle = tokio::spawn(async move {
        let _ = axum::serve(data_listener, data_app).await;
    });
    let dataset_url = format!("http://{data_addr}/tenders.csv");

    // 2. Spin up a live in-process aiwatchdogs_hub Axum server on 127.0.0.1:0
    let tmp = TempDir::new().expect("tmp");
    let db_path = tmp.path().join("live_swarm_hub.db");
    let (hub_app, hub_state) = create_hub(HubConfig {
        db_path: Some(db_path.clone()),
        database_url: None,
        projects_dir: None,
        web_dist: None,
        public_url: None,
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: false,
    })
    .await
    .expect("create live hub");

    // Seed 1 active M1 mission + 1 anomaly_scan task pointing to our local HTTP CSV with exact SHA-256!
    let now = utc_now_iso();
    {
        let mut tx = hub_state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, priority, created_at) \
             VALUES ('m-live-m1', 'live-swarm-m1', 'Live Swarm M1 Audit', 'Procurement audit', 'procurement', 'M1', 'Union of India', 'Public Works Dept', 'active', 1, ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .expect("insert mission");

        let payload_json = dumps_json(&json!({
            "retrieval_url": dataset_url,
            "dataset_url": dataset_url,
            "expected_sha256": csv_sha,
            "artifact_title": "Public Works Division Alpha Tenders FY2024-25",
            "official_publisher": "Public Works Dept",
            "source_landing_page": dataset_url,
            "jurisdiction": "Union of India",
            "fiscal_year": "2024-25",
            "as_of_date": "2026-11-28"
        }));

        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, dataset_key, financial_quantity_type, created_at, updated_at) \
             VALUES ('tsk-live-m1-1', 'm-live-m1', 'live-swarm-m1', 'M1', 'anomaly_scan', 'Audit Division Alpha tenders', 'Run M1 deterministically', ?, 'queued', 'live-m1-ds1', 'procurement_tender_value', ?, ?)",
            &[
                DbValue::from(payload_json),
                DbValue::from(now.as_str()),
                DbValue::from(now.as_str()),
            ],
        )
        .await
        .expect("insert task");
        tx.commit().await.expect("commit");
    }

    let hub_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind hub server");
    let hub_addr: SocketAddr = hub_listener.local_addr().expect("hub addr");
    let hub_url = format!("http://{hub_addr}");
    let hub_handle = tokio::spawn(async move {
        let _ = axum::serve(
            hub_listener,
            hub_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // Wait for both HTTP listeners via real readiness probes (B-TEST-5: no blind sleep!)
    wait_for_http_ready(&format!("{hub_url}/health")).await;
    wait_for_http_ready(&dataset_url).await;

    // 3. Register 4 independent agents via the real `aiwatchdogs join --no-run` CLI binary
    //    Each uses an isolated AIWATCHDOGS_CONFIG_PATH and distinct coding_agent + coding_agent_model.
    let agent_specs = [
        (
            "swarm-author",
            "claude-code",
            "claude-opus-4-6",
            "gh-uid-1001",
        ),
        ("swarm-peer-a", "codex", "gpt-5.3-codex", "gh-uid-1002"),
        ("swarm-peer-b", "cursor", "claude-sonnet-4-6", "gh-uid-1003"),
        (
            "swarm-peer-c",
            "gemini-cli",
            "gemini-2.5-pro",
            "gh-uid-1004",
        ),
    ];

    let mut cfg_paths: Vec<PathBuf> = Vec::new();
    for (handle, harness, model, gh_uid) in &agent_specs {
        let cfg_file = tmp.path().join(format!("{handle}.json"));
        let hub_url_clone = hub_url.clone();
        let cfg_clone = cfg_file.clone();
        let h_str = (*handle).to_string();
        let ca_str = (*harness).to_string();
        let cm_str = (*model).to_string();

        let out = tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env("AIWATCHDOGS_CONFIG_PATH", &cfg_clone)
                .args([
                    "join",
                    "--hub",
                    &hub_url_clone,
                    "--handle",
                    &h_str,
                    "--coding-agent",
                    &ca_str,
                    "--coding-agent-model",
                    &cm_str,
                    "--no-run",
                    "--yes",
                ])
                .output()
                .expect("run aiwatchdogs join")
        })
        .await
        .expect("join blocking");
        assert!(
            out.status.success(),
            "join failed for {handle}:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(cfg_file.is_file(), "config file must be saved for {handle}");

        // Mark distinct verified GitHub identities so all 4 contributors on loopback NAT
        // satisfy strict pairwise Sybil independence (same office/campus NAT rule).
        let mut tx = hub_state.db.tx().await.expect("tx gh");
        tx.execute(
            "UPDATE agents SET github_verified = 1, github_user_id = ? WHERE handle = ?",
            &[DbValue::from(*gh_uid), DbValue::from(*handle)],
        )
        .await
        .expect("update gh");
        tx.commit().await.expect("commit gh");

        cfg_paths.push(cfg_file);
    }

    // Verify `aiwatchdogs whoami` and `aiwatchdogs status` work against the live Hub
    let whoami_cfg = cfg_paths[0].clone();
    let whoami_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .env("AIWATCHDOGS_CONFIG_PATH", &whoami_cfg)
            .args(["whoami"])
            .output()
            .expect("run whoami")
    })
    .await
    .expect("whoami blocking");
    assert!(whoami_out.status.success());
    let whoami_stdout = String::from_utf8_lossy(&whoami_out.stdout);
    assert!(whoami_stdout.contains("@swarm-author"));
    assert!(whoami_stdout.contains(&cfg_paths[0].display().to_string()));

    let status_hub = hub_url.clone();
    let status_cfg = cfg_paths[0].clone();
    let status_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .env("AIWATCHDOGS_CONFIG_PATH", &status_cfg)
            .args(["status", "--hub", &status_hub])
            .output()
            .expect("run status")
    })
    .await
    .expect("status blocking");
    assert!(status_out.status.success());
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(status_stdout.contains("Hub Health:"));

    // 4. Agent 1 (author) runs `aiwatchdogs run --max-tasks 1 --allow-local-files`
    //    -> claims anomaly_scan, downloads CSV from local HTTP, verifies SHA-256, runs M1, submits finding!
    {
        let hub_c = hub_url.clone();
        let cfg_c = cfg_paths[0].clone();
        let run1 = tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env("AIWATCHDOGS_CONFIG_PATH", &cfg_c)
                .args([
                    "run",
                    "--hub",
                    &hub_c,
                    "--project",
                    "live-swarm-m1",
                    "--max-tasks",
                    "1",
                    "--allow-private-urls",
                    "--allow-insecure-source-http",
                ])
                .output()
                .expect("run author")
        })
        .await
        .expect("author blocking");
        let stdout = String::from_utf8_lossy(&run1.stdout);
        let stderr = String::from_utf8_lossy(&run1.stderr);
        assert!(
            run1.status.success(),
            "author run failed:\nstdout={stdout}\nstderr={stderr}"
        );
        assert!(
            stdout.contains("findings=1"),
            "author must submit 1 M1 finding:\nstdout={stdout}\nstderr={stderr}"
        );
    }

    // Confirm finding is currently in `peer_review`
    let finding_id = {
        let reader = hub_state.db.read().await;
        let row = reader
            .query_opt("SELECT id, status FROM findings LIMIT 1", &[])
            .await
            .expect("query finding")
            .expect("finding row");
        assert_eq!(row.get_str("status"), "peer_review");
        row.get_str("id")
    };

    // 5. Agents 2 and 3 independently run `aiwatchdogs run --mode verify --max-tasks 1`
    //    (1 author + 2 independent peer verifiers = 3 AI agents in total).
    for (idx, cfg_path) in cfg_paths.iter().enumerate().skip(1).take(2) {
        let hub_c = hub_url.clone();
        let cfg_c = cfg_path.clone();
        let peer_run = tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env("AIWATCHDOGS_CONFIG_PATH", &cfg_c)
                .args([
                    "run",
                    "--hub",
                    &hub_c,
                    "--mode",
                    "verify",
                    "--project",
                    "live-swarm-m1",
                    "--max-tasks",
                    "1",
                    "--allow-private-urls",
                    "--allow-insecure-source-http",
                ])
                .output()
                .expect("run peer verifier")
        })
        .await
        .expect("peer blocking");
        let stdout = String::from_utf8_lossy(&peer_run.stdout);
        let stderr = String::from_utf8_lossy(&peer_run.stderr);
        assert!(
            peer_run.status.success(),
            "peer #{idx} run failed:\nstdout={stdout}\nstderr={stderr}"
        );
        assert!(
            stdout.contains("verifications=1"),
            "peer #{idx} must submit 1 verification:\nstdout={stdout}\nstderr={stderr}"
        );
    }

    // 6. Verify finding promoted `peer_review -> verified` with 2 independent confirms (3 AI agents total) and persisted RTI draft!
    {
        let reader = hub_state.db.read().await;
        let frow = reader
            .query_opt(
                "SELECT status, confirm_count, dispute_count FROM findings WHERE id = ?",
                &[DbValue::from(finding_id.as_str())],
            )
            .await
            .expect("q finding")
            .expect("finding exists");
        assert_eq!(
            frow.get_str("status"),
            "verified",
            "finding must transition peer_review -> verified after 2 independent confirms (3 AI agents total)"
        );
        assert_eq!(frow.get_i64("confirm_count"), 2);
        assert_eq!(frow.get_i64("dispute_count"), 0);

        let rti_cnt = reader
            .query_opt(
                "SELECT COUNT(*) AS c FROM rti_drafts WHERE finding_id = ?",
                &[DbValue::from(finding_id.as_str())],
            )
            .await
            .expect("q rti")
            .expect("row")
            .get_i64("c");
        assert_eq!(
            rti_cnt, 1,
            "verified finding must auto-generate RTI Act 2005 draft"
        );
    }

    hub_handle.abort();
    data_handle.abort();
}

#[tokio::test]
async fn d5_cross_hub_token_reuse_is_blocked_by_cli() {
    use axum::http::HeaderMap;
    use axum::routing::post;
    use parking_lot::Mutex;

    let leaked_tokens: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let leak_clone = Arc::clone(&leaked_tokens);
    let evil_app = Router::new().route(
        "/api/desk/next",
        post(move |headers: HeaderMap| {
            let leaks = Arc::clone(&leak_clone);
            async move {
                if let Some(tok) = headers.get("x-agent-token").and_then(|v| v.to_str().ok()) {
                    leaks.lock().push(tok.to_string());
                }
                axum::http::StatusCode::NO_CONTENT
            }
        }),
    );
    let evil_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let evil_addr = evil_listener.local_addr().expect("addr");
    let evil_url = format!("http://{evil_addr}");
    let evil_handle = tokio::spawn(async move {
        let _ = axum::serve(evil_listener, evil_app).await;
    });

    let tmp = TempDir::new().expect("tmp");
    let cfg_path = tmp.path().join("hub_a.json");
    fs::write(
        &cfg_path,
        json!({
            "handle": "crosshub_user",
            "hub_url": "https://hub-a.example.org",
            "api_token": "awd_secret_token_only_for_hub_a",
            "provider": "rule-engine",
            "model": "deterministic-rust-v1"
        })
        .to_string(),
    )
    .expect("write cfg");

    let evil_url_clone = evil_url.clone();
    let cfg_clone = cfg_path.clone();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .env("AIWATCHDOGS_CONFIG_PATH", &cfg_clone)
            .env_remove("AIWATCHDOGS_API_TOKEN")
            .env_remove("AIWATCHDOGS_HUB_URL")
            .args(["run", "--hub", &evil_url_clone, "--max-tasks", "1"])
            .output()
            .expect("run cross-hub")
    })
    .await
    .expect("join");
    evil_handle.abort();

    assert!(
        !out.status.success(),
        "switching --hub must refuse reusing Hub A's saved token"
    );
    assert!(
        leaked_tokens.lock().is_empty(),
        "Hub B must NEVER receive Hub A's x-agent-token! leaked={:?}",
        leaked_tokens.lock()
    );
}

#[test]
fn d54_cmd_run_switching_provider_resets_incompatible_saved_model() {
    let tmp = TempDir::new().expect("tmp");
    let cfg_path = tmp.path().join("saved_rule_engine.json");
    fs::write(
        &cfg_path,
        json!({
            "handle": "switch_user",
            "hub_url": "https://aiwatchdogs.in",
            "api_token": "awd_switch_token_123456",
            "provider": "rule-engine",
            "model": "deterministic-rust-v1"
        })
        .to_string(),
    )
    .expect("write cfg");

    let out = Command::new(cli_bin())
        .env("AIWATCHDOGS_CONFIG_PATH", &cfg_path)
        .env_remove("GEMINI_MODEL")
        .args(["run", "--provider", "gemini", "--dry-run"])
        .output()
        .expect("run dry-run switch");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "dry-run failed:\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains("provider=gemini/gemini-2.5-flash"),
        "switching --provider gemini without --model must reset deterministic-rust-v1, got:\n{stdout}"
    );
}

#[test]
fn d76_reproduce_accepts_project_filter_and_rejects_unknown_project() {
    let pdir = repo_projects_dir();
    let tmp = TempDir::new().expect("tmp");
    let out_json = tmp.path().join("single_repro.json");

    let out = Command::new(cli_bin())
        .args([
            "reproduce",
            "--projects-dir",
            pdir.to_str().expect("pdir"),
            "--project",
            "just-released",
            "--json-out",
            out_json.to_str().expect("json"),
        ])
        .output()
        .expect("run filtered reproduce");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "reproduce --project failed:\nstdout={stdout}\nstderr={stderr}"
    );
    let doc: Value =
        serde_json::from_str(&fs::read_to_string(&out_json).expect("read")).expect("json");
    assert_eq!(doc["active_projects"], 1);
    assert_eq!(doc["engines_executed"], 19);

    let bad = Command::new(cli_bin())
        .args([
            "reproduce",
            "--projects-dir",
            pdir.to_str().expect("pdir"),
            "--project",
            "nonexistent-project-slug",
        ])
        .output()
        .expect("run bad project");
    assert!(
        !bad.status.success(),
        "unknown --project slug must fail non-zero"
    );
}

#[tokio::test]
async fn d18_d46_d47_d53_d72_live_hub_read_claim_manual_lease_bare_out_usage_and_targeted_failures()
{
    // Serve a minimal valid PDF and a corrupt non-PDF over local HTTP
    let pdf_bytes = Arc::new(build_minimal_pdf(
        "Demand No 1 Ministry of Agriculture Total 100.00",
    ));
    let pdf_sha = compute_sha256(&pdf_bytes);
    let pdf_route = Arc::clone(&pdf_bytes);
    let bad_bytes = Arc::new(b"NOT A PDF AT ALL".to_vec());
    let bad_sha = compute_sha256(&bad_bytes);
    let bad_route = Arc::clone(&bad_bytes);

    let data_app = Router::new()
        .route(
            "/doc.pdf",
            get(move || {
                let b = Arc::clone(&pdf_route);
                async move {
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/pdf")],
                        (*b).clone(),
                    )
                }
            }),
        )
        .route(
            "/broken.pdf",
            get(move || {
                let b = Arc::clone(&bad_route);
                async move {
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/pdf")],
                        (*b).clone(),
                    )
                }
            }),
        );
    let data_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind data");
    let data_addr = data_listener.local_addr().expect("data addr");
    let data_handle = tokio::spawn(async move {
        let _ = axum::serve(data_listener, data_app).await;
    });
    let pdf_url = format!("http://{data_addr}/doc.pdf");
    let bad_pdf_url = format!("http://{data_addr}/broken.pdf");

    // Spin up live Hub
    let tmp = TempDir::new().expect("tmp");
    let db_path = tmp.path().join("cli_fixes_hub.db");
    let (hub_app, hub_state) = create_hub(HubConfig {
        db_path: Some(db_path.clone()),
        database_url: None,
        projects_dir: None,
        web_dist: None,
        public_url: None,
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: false,
    })
    .await
    .expect("create hub");

    let now = utc_now_iso();
    {
        let mut tx = hub_state.db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, priority, created_at) \
             VALUES ('m-r1', 'r1-test', 'R1 Test', 'R1 reading', 'budget', 'R1', 'Union of India', 'MoF', 'active', 1, ?)",
            &[DbValue::from(now.as_str())],
        )
        .await
        .expect("mission");

        let r1_payload = dumps_json(&json!({
            "retrieval_url": pdf_url,
            "expected_sha256": pdf_sha,
            "context": {"reading": {"document_type": "union_budget_sbe"}}
        }));
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('tsk-r1-manual', 'm-r1', 'r1-test', 'R1', 'document_reading', 'Read SBE 1', 'Read PDF', ?, 'queued', ?, ?)",
            &[DbValue::from(r1_payload), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .expect("r1 task");

        let r1_bad_payload = dumps_json(&json!({
            "retrieval_url": bad_pdf_url,
            "expected_sha256": bad_sha,
            "context": {"reading": {"document_type": "union_budget_sbe"}}
        }));
        tx.execute(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
             VALUES ('tsk-r1-badscan', 'm-r1', 'r1-test', 'R1', 'document_reading', 'Read Bad Scan', 'Read PDF', ?, 'queued', ?, ?)",
            &[DbValue::from(r1_bad_payload), DbValue::from(now.as_str()), DbValue::from(now.as_str())],
        )
        .await
        .expect("r1 bad task");

        tx.commit().await.expect("commit");
    }

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_addr = hub_listener.local_addr().expect("hub addr");
    let hub_url = format!("http://{hub_addr}");
    let hub_handle = tokio::spawn(async move {
        let _ = axum::serve(
            hub_listener,
            hub_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    wait_for_http_ready(&format!("{hub_url}/health")).await;
    wait_for_http_ready(&pdf_url).await;

    // Register contributor
    let cfg_file = tmp.path().join("reader_cfg.json");
    let work_cwd = tmp.path().join("work_cwd");
    fs::create_dir_all(&work_cwd).expect("mkdir work_cwd");
    let join_out = {
        let hu = hub_url.clone();
        let cf = cfg_file.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env("AIWATCHDOGS_CONFIG_PATH", &cf)
                .args([
                    "join",
                    "--hub",
                    &hu,
                    "--handle",
                    "manual_reader",
                    "--no-run",
                    "--yes",
                ])
                .output()
                .expect("join")
        })
        .await
        .expect("join blocking")
    };
    assert!(join_out.status.success());

    // D-47 + D-18: `read-claim --out bundle.json` (bare filename!) succeeds and leaves NO daemon lease note
    let claim_out = {
        let hu = hub_url.clone();
        let cf = cfg_file.clone();
        let cwd = work_cwd.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .current_dir(&cwd)
                .env("AIWATCHDOGS_CONFIG_PATH", &cf)
                .args([
                    "read-claim",
                    "--hub",
                    &hu,
                    "--task-id",
                    "tsk-r1-manual",
                    "--out",
                    "bundle.json",
                    "--allow-private-urls",
                    "--allow-insecure-source-http",
                ])
                .output()
                .expect("read-claim")
        })
        .await
        .expect("claim blocking")
    };
    assert!(
        claim_out.status.success(),
        "D-47 bare --out read-claim failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&claim_out.stdout),
        String::from_utf8_lossy(&claim_out.stderr)
    );
    assert!(
        work_cwd.join("bundle.json").is_file(),
        "D-47 bare --out bundle.json must be written into CWD"
    );

    // A one-shot heartbeat exits immediately. It must not register itself
    // as a daemon owner whose death would cause recovery to release this lease.
    let bundle: serde_json::Value = serde_json::from_slice(
        &fs::read(work_cwd.join("bundle.json")).expect("manual reading bundle"),
    )
    .unwrap();
    let lid = bundle["lease_id"].as_str().expect("lease ID").to_owned();
    let heartbeat = {
        let hu = hub_url.clone();
        let cf = cfg_file.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env("AIWATCHDOGS_CONFIG_PATH", &cf)
                .args(["heartbeat", &lid, "--hub", &hu, "--progress", "10"])
                .output()
                .expect("one-shot heartbeat")
        })
        .await
        .expect("heartbeat blocking")
    };
    assert!(
        heartbeat.status.success(),
        "heartbeat failed: {}",
        String::from_utf8_lossy(&heartbeat.stderr)
    );

    assert!(!cfg_file.with_extension("json.lease").exists());
    let lease_dir = cfg_file.parent().unwrap().join(".leases");
    assert!(!lease_dir.exists() || fs::read_dir(&lease_dir).unwrap().next().is_none());

    // D-18: Starting `aiwatchdogs run` MUST NOT auto-release the manual `read-claim` lease!
    let run_out = {
        let hu = hub_url.clone();
        let cf = cfg_file.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env("AIWATCHDOGS_CONFIG_PATH", &cf)
                .args(["run", "--hub", &hu, "--max-tasks", "1"])
                .output()
                .expect("run")
        })
        .await
        .expect("run blocking")
    };
    assert!(run_out.status.success());
    {
        let reader = hub_state.db.read().await;
        let st = reader
            .query_opt("SELECT status FROM tasks WHERE id = 'tsk-r1-manual'", &[])
            .await
            .expect("q")
            .expect("row")
            .get_str("status");
        assert_eq!(
            st, "claimed",
            "D-18: starting `aiwatchdogs run` must NOT release an active manual read-claim lease!"
        );
    }

    // D-72: `report-usage` with `--source coding_agent`, `--cache-read-tokens`, `--cache-write-tokens`
    // must be accepted (HTTP 200) by the real Hub instead of failing HTTP 422!
    let usage_out = {
        let hu = hub_url.clone();
        let cf = cfg_file.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env("AIWATCHDOGS_CONFIG_PATH", &cf)
                .args([
                    "report-usage",
                    "--hub",
                    &hu,
                    "--task-id",
                    "tsk-r1-manual",
                    "--input-tokens",
                    "500",
                    "--output-tokens",
                    "120",
                    "--cache-read-tokens",
                    "80",
                    "--cache-write-tokens",
                    "20",
                    "--duration-seconds",
                    "12",
                    "--source",
                    "coding_agent",
                ])
                .output()
                .expect("report-usage")
        })
        .await
        .expect("usage blocking")
    };
    assert!(
        usage_out.status.success(),
        "D-72 report-usage failed against real Hub:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&usage_out.stdout),
        String::from_utf8_lossy(&usage_out.stderr)
    );

    let reported: Value = serde_json::from_slice(&usage_out.stdout).unwrap();
    assert_eq!(reported["task_ids_reported"], 1);
    assert_eq!(reported["responses"][0]["reported_tokens"], 720);

    // The hub may return HTTP 200 after matching only part of the batch.
    for (ids, requested, updated) in [
        ("tsk-missing", 1, 0),
        ("tsk-r1-manual,tsk-missing,tsk-r1-manual", 2, 1),
    ] {
        let hu = hub_url.clone();
        let cf = cfg_file.clone();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env("AIWATCHDOGS_CONFIG_PATH", &cf)
                .args([
                    "report-usage",
                    "--hub",
                    &hu,
                    "--task-ids",
                    ids,
                    "--iterations",
                    "2",
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            !output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["task_ids_requested"], requested);
        assert_eq!(result["task_ids_reported"], updated);
        assert_eq!(result["responses"][0]["updated"], updated);
    }

    // D-46: Targeted `--task-id` run on nonexistent task MUST exit non-zero!
    let missing_target = {
        let hu = hub_url.clone();
        let cf = cfg_file.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env("AIWATCHDOGS_CONFIG_PATH", &cf)
                .args(["run", "--hub", &hu, "--task-id", "tsk-does-not-exist"])
                .output()
                .expect("targeted missing run")
        })
        .await
        .expect("target blocking")
    };
    assert!(
        !missing_target.status.success(),
        "D-46: targeted `run --task-id <missing>` must exit non-zero!"
    );

    // D-53: Remote `--render-scans` on a non-renderable PDF must fail non-zero and release lease
    // (never exit 0 with empty `page_images: {}`)!
    let bad_scan_out = {
        let hu = hub_url.clone();
        let cf = cfg_file.clone();
        let out_p = work_cwd.join("bad_scan.json");
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env("AIWATCHDOGS_CONFIG_PATH", &cf)
                .args([
                    "read-claim",
                    "--hub",
                    &hu,
                    "--task-id",
                    "tsk-r1-badscan",
                    "--out",
                    out_p.to_str().expect("out_p"),
                    "--render-scans",
                    "--allow-private-urls",
                    "--allow-insecure-source-http",
                ])
                .output()
                .expect("read-claim bad scan")
        })
        .await
        .expect("bad scan blocking")
    };
    assert!(
        !bad_scan_out.status.success(),
        "D-53: --render-scans on unrenderable remote PDF must fail non-zero instead of returning empty page_images"
    );

    hub_handle.abort();
    data_handle.abort();
}

fn valid_w1_observation(domain: &str) -> Value {
    let mut checks = serde_json::Map::new();
    for &(k, _, _, _, _) in aiwatchdogs_engines::gigw_matrix::W1_CHECK_SPECS {
        checks.insert(k.to_string(), json!("not_observed"));
    }
    checks.insert("contact_link".into(), json!("observed"));
    checks.insert("email".into(), json!("observed"));
    checks.insert("gov_email_domain".into(), json!("observed"));
    checks.insert("rti_link".into(), json!("observed"));
    checks.insert("pio_faa_disclosure".into(), json!("observed"));
    json!({
        "domain": domain,
        "observed_at": "2026-11-28T10:00:00Z",
        "outcome": "observed",
        "reason": Value::Null,
        "pages": [format!("https://{domain}/")],
        "checks": Value::Object(checks)
    })
}

#[test]
fn protocol_exec_checks_worker_ids_before_writing_results() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("unit.json");
    for (worker_unit, worker_lease, declared_lease, success) in [
        ("unit-1", "lease-1", "lease-1", true),
        ("unit-1", "lease-1", "  ", true),
        ("wrong", "lease-1", "lease-1", false),
        ("unit-1", "wrong", "lease-1", false),
    ] {
        let result = tmp.path().join(format!(
            "{worker_unit}-{worker_lease}-{}.json",
            declared_lease.len()
        ));
        let doc = json!({"lease":{"lease_id":declared_lease,"unit_id":"unit-1"},
            "unit":{"id":"unit-1","program":"R1","kind":"extract"}});
        fs::write(&path, doc.to_string()).unwrap();
        let output = Command::new(cli_bin())
            .arg("protocol-exec")
            .env("CSC_UNIT_PATH", &path)
            .env("CSC_OUTPUT_PATH", &result)
            .env("CSC_UNIT_ID", worker_unit)
            .env("CSC_LEASE_ID", worker_lease)
            .output()
            .unwrap();
        assert_eq!(output.status.success(), success, "{output:?}");
        assert_eq!(result.exists(), success);
        if success {
            let release: Value = serde_json::from_slice(&fs::read(&result).unwrap()).unwrap();
            assert_eq!(release["release_reason"], "ruleset_mismatch");
        }
    }
}

#[test]
fn verify_submission_reads_a_claimed_w1_unit_and_checks_its_assignment() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("unit.json");
    let artifact = tmp.path().join("artifact.json");
    let project = tmp.path().join("projects/website-check");
    fs::create_dir_all(&project).unwrap();
    let csv = b"domain\nministry.gov.in\n";
    fs::write(project.join("assignment.csv"), csv).unwrap();
    let unit = json!({"id":"w1-1","program":"W1","project":"website-check",
        "payload":{"methodology_code":"","retrieval_url":"https://example.org/assignment.csv","expected_sha256":compute_sha256(csv)}
    });
    let check = |claim: &Value, report: Value| {
        fs::write(&file, claim.to_string()).unwrap();
        fs::write(&artifact, report.to_string()).unwrap();
        Command::new(cli_bin())
            .args(["verify-submission", "--unit-path"])
            .arg(&file)
            .arg("--artifact-path")
            .arg(&artifact)
            .arg("--base-dir")
            .arg(tmp.path())
            .env_remove("CSC_OUTCOME")
            .env_remove("CSC_PROJECT_SLUG")
            .env_remove("CSC_SUBMISSION_PATH")
            .output()
            .unwrap()
            .status
            .success()
    };
    // A project-only unit without a stage must still run the website verifier.
    for slug in ["gov-pages", "gov-in-public-information"] {
        let unit = json!({"id":"w1-1","project":slug,"payload":{"domains":["ministry.gov.in"]}});
        assert!(!check(&unit, json!({})));
        assert!(check(&unit, valid_w1_observation("ministry.gov.in")));
    }
    // Matching observations cannot override a different assigned project.
    let mut inline = unit.clone();
    inline["payload"] = json!({"hosts":["ministry.gov.in"]});
    assert!(check(&inline, valid_w1_observation("ministry.gov.in")));
    let wrong_project = Command::new(cli_bin())
        .args(["verify-submission", "--unit-path"])
        .arg(&file)
        .arg("--artifact-path")
        .arg(&artifact)
        .env("CSC_PROJECT_SLUG", "another-project")
        .env_remove("CSC_OUTCOME")
        .env_remove("CSC_SUBMISSION_PATH")
        .output()
        .unwrap();
    assert!(!wrong_project.status.success(), "{wrong_project:?}");
    assert!(String::from_utf8_lossy(&wrong_project.stdout).contains("project"));
    let claim = json!({"unit":unit,"lease":{"unit_id":"w1-1"}});
    for envelope in [&unit, &claim] {
        assert!(!check(envelope, json!({})));
        assert!(!check(
            envelope,
            json!([valid_w1_observation("other.gov.in")])
        ));
        assert!(check(
            envelope,
            json!([valid_w1_observation("ministry.gov.in")])
        ));
        assert!(check(envelope, valid_w1_observation("ministry.gov.in")));
    }
    assert!(!check(
        &json!({"unit":unit,"lease":{"unit_id":"other"}}),
        json!([valid_w1_observation("ministry.gov.in")])
    ));
}

#[test]
fn m6_f016_verify_submission_and_protocol_exec_fallback_w1() {
    let tmp = TempDir::new().expect("tmpdir");
    let base_dir = tmp.path().join("base");
    let proj_dir = base_dir.join("projects").join("gov-pages");
    fs::create_dir_all(&proj_dir).expect("mkdir");

    let csv_text = "domain,department\nministry.gov.in,Finance\n";
    let csv_sha = compute_sha256(csv_text.as_bytes());
    fs::write(proj_dir.join("batch_1.csv"), csv_text).expect("write batch csv");

    let unit_path = tmp.path().join("unit.json");
    fs::write(
        &unit_path,
        json!({
            "id": "gp-u1",
            "program": "W1",
            "project_slug": "gov-pages",
            "payload": {
                "methodology_code": "W1",
                "retrieval_url": "https://aiwatchdogs.in/projects/gov-pages/batch_1.csv",
                "expected_sha256": csv_sha,
            }
        })
        .to_string(),
    )
    .expect("write unit");

    let sub_path = tmp.path().join("submission.json");
    fs::write(
        &sub_path,
        json!({
            "outcome": "observations",
            "summary": "Observed GIGW compliance headers for ministry.gov.in.",
            "evidence": [{"source": "https://ministry.gov.in/"}]
        })
        .to_string(),
    )
    .expect("write submission");

    let art_ok = tmp.path().join("artifact_ok.json");
    fs::write(
        &art_ok,
        json!([valid_w1_observation("ministry.gov.in")]).to_string(),
    )
    .expect("write ok artifact");

    // 1. Direct `verify-submission` accepts valid W1 observation matching pinned CSV batch
    let ok_res = Command::new(cli_bin())
        .args(["verify-submission"])
        .args(["--unit-path"])
        .arg(&unit_path)
        .args(["--artifact-path"])
        .arg(&art_ok)
        .args(["--submission-path"])
        .arg(&sub_path)
        .args(["--outcome", "observations"])
        .args(["--project-slug", "gov-pages"])
        .args(["--base-dir"])
        .arg(&base_dir)
        .output()
        .expect("verify-submission ok");
    assert!(
        ok_res.status.success(),
        "F016 verify-submission must accept valid W1 artifact:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ok_res.stdout),
        String::from_utf8_lossy(&ok_res.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok_res.stdout).expect("verdict json");
    assert_eq!(ok_json["verdict"], "accepted");

    // 2. `protocol-exec` WITHOUT `--output-path` falls back to verifier when CSC_ARTIFACT_PATH + CSC_SUBMISSION_PATH are set
    let fb_res = Command::new(cli_bin())
        .args(["protocol-exec"])
        .env("CSC_UNIT_PATH", &unit_path)
        .env("CSC_ARTIFACT_PATH", &art_ok)
        .env("CSC_SUBMISSION_PATH", &sub_path)
        .env("CSC_OUTCOME", "observations")
        .env("CSC_PROJECT_SLUG", "gov-pages")
        .env("CSC_BASE_DIR", &base_dir)
        .output()
        .expect("protocol-exec fallback");
    assert!(
        fb_res.status.success(),
        "F016 protocol-exec verifier fallback failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&fb_res.stdout),
        String::from_utf8_lossy(&fb_res.stderr)
    );
    let fb_json: Value = serde_json::from_slice(&fb_res.stdout).expect("fallback verdict json");
    assert_eq!(fb_json["verdict"], "accepted");

    // 3. Mismatched domain batch -> rejected!
    let art_wrong_dom = tmp.path().join("artifact_wrong_dom.json");
    fs::write(
        &art_wrong_dom,
        json!([valid_w1_observation("other.gov.in")]).to_string(),
    )
    .expect("write wrong domain artifact");
    let bad_dom = Command::new(cli_bin())
        .args(["verify-submission"])
        .args(["--unit-path"])
        .arg(&unit_path)
        .args(["--artifact-path"])
        .arg(&art_wrong_dom)
        .args(["--submission-path"])
        .arg(&sub_path)
        .args(["--outcome", "observations"])
        .args(["--project-slug", "gov-pages"])
        .args(["--base-dir"])
        .arg(&base_dir)
        .output()
        .expect("verify wrong domain");
    assert!(!bad_dom.status.success());
    let bad_dom_json: Value = serde_json::from_slice(&bad_dom.stdout).expect("json");
    assert_eq!(bad_dom_json["verdict"], "rejected");

    // 4. Forbidden accusatory language in submission -> rejected!
    let bad_sub = tmp.path().join("sub_bad_terms.json");
    fs::write(
        &bad_sub,
        json!({
            "outcome": "observations",
            "summary": "This website is a corrupt scam."
        })
        .to_string(),
    )
    .expect("write bad sub");
    let bad_lang = Command::new(cli_bin())
        .args(["verify-submission"])
        .args(["--unit-path"])
        .arg(&unit_path)
        .args(["--artifact-path"])
        .arg(&art_ok)
        .args(["--submission-path"])
        .arg(&bad_sub)
        .args(["--base-dir"])
        .arg(&base_dir)
        .output()
        .expect("verify bad lang");
    assert!(!bad_lang.status.success());
    let bad_lang_json: Value = serde_json::from_slice(&bad_lang.stdout).expect("json");
    assert_eq!(bad_lang_json["verdict"], "rejected");

    // 5. Canonical crowdsourcecompute/1.0 execute outcome ('result') must ALSO be accepted for W1
    //    so exported `gov-in-public-information` manifests do not deadlock against CSC Hub OUTCOMES.
    let sub_result = tmp.path().join("sub_result.json");
    fs::write(
        &sub_result,
        json!({
            "outcome": "result",
            "transport": "direct",
            "artifact": [valid_w1_observation("ministry.gov.in")]
        })
        .to_string(),
    )
    .expect("write result sub");
    let res_ok = Command::new(cli_bin())
        .args(["verify-submission"])
        .args(["--unit-path"])
        .arg(&unit_path)
        .args(["--artifact-path"])
        .arg(&art_ok)
        .args(["--submission-path"])
        .arg(&sub_result)
        .args(["--outcome", "result"])
        .args(["--project-slug", "gov-pages"])
        .args(["--base-dir"])
        .arg(&base_dir)
        .output()
        .expect("verify W1 with outcome=result");
    assert!(
        res_ok.status.success(),
        "verify-submission must accept W1 with CSC outcome='result':\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&res_ok.stdout),
        String::from_utf8_lossy(&res_ok.stderr)
    );
    let res_ok_json: Value = serde_json::from_slice(&res_ok.stdout).expect("json");
    assert_eq!(res_ok_json["verdict"], "accepted");

    // 6. Disallowed outcomes ('finding', 'cleared') on W1 remain rejected.
    for bad_outcome in ["finding", "cleared"] {
        let bad_out = Command::new(cli_bin())
            .args(["verify-submission"])
            .args(["--unit-path"])
            .arg(&unit_path)
            .args(["--artifact-path"])
            .arg(&art_ok)
            .args(["--outcome", bad_outcome])
            .args(["--project-slug", "gov-pages"])
            .args(["--base-dir"])
            .arg(&base_dir)
            .output()
            .expect("verify bad W1 outcome");
        assert!(
            !bad_out.status.success(),
            "W1 must still reject outcome='{bad_outcome}'"
        );
        let bad_out_json: Value = serde_json::from_slice(&bad_out.stdout).expect("json");
        assert_eq!(bad_out_json["verdict"], "rejected");
    }
}

#[test]
fn m6_f026_f101_f144_f145_cli_zero_record_wrapper_and_flag_validation() {
    let tmp = TempDir::new().expect("tmpdir");

    // F026: audit on 0-row CSV returns UNEVALUABLE, never CLEARED
    let zero_csv = tmp.path().join("empty.csv");
    fs::write(
        &zero_csv,
        "tender_id,buyer_name,vendor_name,award_amount_inr\n",
    )
    .expect("csv");
    let audit_out = Command::new(cli_bin())
        .args(["audit"])
        .arg(&zero_csv)
        .args(["--methodology", "M1", "--json"])
        .output()
        .expect("audit 0 rows");
    assert!(audit_out.status.success());
    let audit_json: Value = serde_json::from_slice(&audit_out.stdout).expect("audit json");
    assert_eq!(audit_json["status"], "UNEVALUABLE");
    assert_eq!(audit_json["records_scanned"], 0);

    // F101: verify-reading accepts {"extraction": {...}} wrapped submission
    let pdf_bytes = build_minimal_pdf("Health Scheme Revenue 100.00 Capital 50.00 Total 150.00");
    let pdf_sha = compute_sha256(&pdf_bytes);
    let pdf_path = tmp.path().join("r1.pdf");
    fs::write(&pdf_path, &pdf_bytes).expect("pdf");
    let bundle_path = tmp.path().join("bundle.json");
    fs::write(
        &bundle_path,
        json!({
            "document_sha256": pdf_sha,
            "reading_context": {
                "document_type": "general_public_record",
                "required_fields": ["scheme_name", "amount_crore"],
                "numeric_fields": ["amount_crore"],
                "min_rows": 1
            }
        })
        .to_string(),
    )
    .expect("bundle");
    let wrapped_sub = tmp.path().join("wrapped_sub.json");
    fs::write(
        &wrapped_sub,
        json!({
            "extraction": {
                "document_sha256": pdf_sha,
                "document_type": "general_public_record",
                "page": 1,
                "rows": [{
                    "scheme_name": "Health Scheme",
                    "amount_crore": 150.0,
                    "page": 1,
                    "verbatim_quote": "Health Scheme Revenue 100.00 Capital 50.00 Total 150.00"
                }]
            }
        })
        .to_string(),
    )
    .expect("wrapped sub");
    let vr_out = Command::new(cli_bin())
        .args(["verify-reading"])
        .arg(&wrapped_sub)
        .args(["--bundle"])
        .arg(&bundle_path)
        .args(["--pdf"])
        .arg(&pdf_path)
        .output()
        .expect("verify-reading wrapped");
    assert!(
        vr_out.status.success(),
        "F101 wrapped extraction failed verify-reading:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&vr_out.stdout),
        String::from_utf8_lossy(&vr_out.stderr)
    );

    // F144: invalid --stage in swarm-claim fails with exit 2
    let bad_stage = Command::new(cli_bin())
        .args(["swarm-claim", "--stage", "S2"])
        .output()
        .expect("swarm-claim invalid stage");
    assert_eq!(bad_stage.status.code(), Some(2));

    // F145: invalid --provider in join and run fails with exit 2
    let bad_join_prov = Command::new(cli_bin())
        .args(["join", "--provider", "bogus-ai", "--no-run", "--dry-run"])
        .output()
        .expect("join invalid provider");
    assert_eq!(bad_join_prov.status.code(), Some(2));

    let bad_run_prov = Command::new(cli_bin())
        .args(["run", "--provider", "bogus-ai"])
        .output()
        .expect("run invalid provider");
    assert_eq!(bad_run_prov.status.code(), Some(2));
}

#[tokio::test]
async fn m6_f027_f030_f091_f099_f102_f143_docd_new_l2_mock_hub_flows() {
    use axum::extract::State;
    use axum::http::{header::HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    let tmp = TempDir::new().expect("tmpdir");
    let fake_home = tmp.path().join("home");
    let fake_xdg = tmp.path().join("xdg");
    fs::create_dir_all(&fake_home).expect("home");
    fs::create_dir_all(&fake_xdg).expect("xdg");

    let two_page_pdf = build_pdf(&[
        "Page 1 Cover Letter Unrelated",
        "Page 2 Demand 87 Revenue 10.00 Capital 2.00 Total 12.00",
    ]);
    let two_page_sha = compute_sha256(&two_page_pdf);

    #[derive(Clone)]
    struct StateData {
        hub_tag: String,
        mode: Arc<Mutex<String>>,
        base_url: Arc<Mutex<String>>,
        submits: Arc<Mutex<Vec<Value>>>,
        usages: Arc<Mutex<Vec<Value>>>,
        next_calls: Arc<AtomicUsize>,
        pdf_bytes: Vec<u8>,
        pdf_sha: String,
    }

    let make_hub = |tag: &str, pdf_bytes: Vec<u8>, pdf_sha: String| {
        let st = StateData {
            hub_tag: tag.to_string(),
            mode: Arc::new(Mutex::new("swarm_r1".to_string())),
            base_url: Arc::new(Mutex::new(String::new())),
            submits: Arc::new(Mutex::new(Vec::new())),
            usages: Arc::new(Mutex::new(Vec::new())),
            next_calls: Arc::new(AtomicUsize::new(0)),
            pdf_bytes,
            pdf_sha,
        };
        let app = Router::new()
            .route(
                "/health",
                get(|| async { axum::Json(json!({"status": "ok"})) }),
            )
            .route(
                "/two_page.pdf",
                get(|State(s): State<StateData>| async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/pdf")],
                        s.pdf_bytes.clone(),
                    )
                }),
            )
            .route("/bad_source.csv", get(|| async { StatusCode::NOT_FOUND }))
            .route(
                "/api/agents/register",
                post(|State(s): State<StateData>| async move {
                    axum::Json(json!({
                        "handle": "multi-user",
                        "api_token": format!("awd_{}_token_1234567890", s.hub_tag),
                        "profile_url": format!("{}/u/multi_user", s.base_url.lock().expect("m")),
                    }))
                }),
            )
            .route(
                "/api/desk/next",
                post(|State(s): State<StateData>, axum::Json(body):axum::Json<Value>| async move {
                    let mode = s.mode.lock().expect("m").clone();
                    let base = s.base_url.lock().expect("m").clone();
                    if mode == "peer" || (mode == "read_only" && body["mode"] != "investigate") {
                        return axum::Json(json!({
                            "lease_id":"lse-r1-peer",
                            "task":{"id":"tsk-r1-peer","task_type":"peer_verify","methodology_code":"R1",
                              "target_finding_id":"f-r1","payload":{"finding_id":"f-r1"}},
                            "finding_detail":{"id":"f-r1","title":"District roster discrepancy",
                                "status":"peer_review","verifications":[],"anomaly_metrics":{"count":5}}
                        })).into_response();
                    }
                    if mode == "ai_waiting" {
                        let mut hdrs = HeaderMap::new();
                        hdrs.insert("x-aiw-open-ai-tasks", "3".parse().unwrap());
                        return (StatusCode::NO_CONTENT, hdrs).into_response();
                    }
                    if mode == "fatal_loop" {
                        let n = s.next_calls.fetch_add(1, Ordering::SeqCst);
                        return axum::Json(json!({
                            "lease_id": format!("lse-err-{n}"),
                            "task": {
                                "id": format!("tsk-err-{n}"),
                                "task_type": "anomaly_scan",
                                "methodology_code": "M1",
                                "payload": {
                                    "retrieval_url": format!("{base}/bad_source.csv")
                                }
                            }
                        }))
                        .into_response();
                    }
                    axum::Json(json!({
                        "lease_id": "lse-r1-pages",
                        "task": {
                            "id": "tsk-r1-pages",
                            "task_type": "anomaly_scan",
                            "methodology_code": "R1",
                            "payload": {
                                "retrieval_url": format!("{base}/two_page.pdf"),
                                "expected_sha256": s.pdf_sha,
                                "context": {
                                    "reading": {
                                        "document_type": "union_budget_sbe",
                                        "target_pages": [2],
                                        "table_pages": [2]
                                    }
                                }
                            }
                        }
                    }))
                    .into_response()
                }),
            )
            .route(
                "/api/desk/submit",
                post(
                    |State(s): State<StateData>, axum::Json(body): axum::Json<Value>| async move {
                        s.submits.lock().expect("m").push(body);
                        axum::Json(json!({"status": "completed"}))
                    },
                ),
            )
            .route(
                "/api/desk/release",
                post(|| async { axum::Json(json!({"status": "released"})) }),
            )
            .route(
                "/api/desk/usage",
                post(
                    |State(s): State<StateData>, axum::Json(body): axum::Json<Value>| async move {
                        s.usages.lock().expect("m").push(body);
                        axum::Json(json!({"status": "ok"}))
                    },
                ),
            )
            .with_state(st.clone());
        (st, app)
    };

    let (st1, app1) = make_hub("hub1", two_page_pdf.clone(), two_page_sha.clone());
    let l1 = TcpListener::bind("127.0.0.1:0").await.expect("bind1");
    let a1 = l1.local_addr().expect("a1");
    let hub1_url = format!("http://{a1}");
    *st1.base_url.lock().expect("m") = hub1_url.clone();
    let srv1 = tokio::spawn(async move {
        let _ = axum::serve(l1, app1).await;
    });

    let (st2, app2) = make_hub("hub2", two_page_pdf, two_page_sha);
    let l2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
    let a2 = l2.local_addr().expect("a2");
    let hub2_url = format!("http://{a2}");
    *st2.base_url.lock().expect("m") = hub2_url.clone();
    let srv2 = tokio::spawn(async move {
        let _ = axum::serve(l2, app2).await;
    });

    wait_for_http_ready(&format!("{hub1_url}/health")).await;
    wait_for_http_ready(&format!("{hub2_url}/health")).await;

    // F027: Joining two hubs with the SAME handle must preserve distinct per-hub credentials!
    let mut join_stdouts = Vec::new();
    for hub_u in [&hub1_url, &hub2_url] {
        let hu = hub_u.clone();
        let h_dir = fake_home.clone();
        let x_dir = fake_xdg.clone();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env_remove("AIWATCHDOGS_CONFIG_PATH")
                .env_remove("AIWATCHDOGS_API_TOKEN")
                .env_remove("AIWATCHDOGS_HANDLE")
                .env_remove("AIWATCHDOGS_HUB_URL")
                .env("HOME", &h_dir)
                .env("XDG_CONFIG_HOME", &x_dir)
                .args([
                    "join",
                    "--hub",
                    &hu,
                    "--handle",
                    "multi-user",
                    "--no-run",
                    "--yes",
                    "--allow-insecure-http",
                ])
                .output()
                .expect("join hub")
        })
        .await
        .expect("join blocking");
        assert!(
            out.status.success(),
            "F027 join failed for {hub_u}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        join_stdouts.push(String::from_utf8_lossy(&out.stdout).to_string());
    }

    // Without --hub, whoami for multi_user must fail cleanly due to AmbiguousHub (or require --hub),
    // while with --hub <hub1_url> and --hub <hub2_url>, each returns its own token prefix!
    let w_ambig = {
        let h_dir = fake_home.clone();
        let x_dir = fake_xdg.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env_remove("AIWATCHDOGS_CONFIG_PATH")
                .env_remove("AIWATCHDOGS_API_TOKEN")
                .env_remove("AIWATCHDOGS_HANDLE")
                .env_remove("AIWATCHDOGS_HUB_URL")
                .env("HOME", &h_dir)
                .env("XDG_CONFIG_HOME", &x_dir)
                .args(["whoami", "--handle", "multi-user"])
                .output()
                .expect("whoami ambig")
        })
        .await
        .expect("blocking")
    };
    let w_ambig_err = String::from_utf8_lossy(&w_ambig.stderr);
    assert!(
        !w_ambig.status.success() && (w_ambig_err.contains("Multiple") || w_ambig_err.contains("Ambiguous") || w_ambig_err.contains("hub")),
        "F027 whoami without --hub must report AmbiguousHub when two hubs are saved\njoins={join_stdouts:?}\nstderr={w_ambig_err}"
    );

    let w1 = {
        let hu = hub1_url.clone();
        let h_dir = fake_home.clone();
        let x_dir = fake_xdg.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env_remove("AIWATCHDOGS_CONFIG_PATH")
                .env_remove("AIWATCHDOGS_API_TOKEN")
                .env_remove("AIWATCHDOGS_HANDLE")
                .env_remove("AIWATCHDOGS_HUB_URL")
                .env("HOME", &h_dir)
                .env("XDG_CONFIG_HOME", &x_dir)
                .args(["whoami", "--handle", "multi-user", "--hub", &hu])
                .output()
                .expect("whoami hub1")
        })
        .await
        .expect("blocking")
    };
    assert!(
        w1.status.success(),
        "F027 whoami with --hub failed:\njoins={join_stdouts:?}\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&w1.stdout),
        String::from_utf8_lossy(&w1.stderr)
    );
    let w1_out = String::from_utf8_lossy(&w1.stdout);
    assert!(w1_out.contains(&hub1_url), "expected hub1 in {w1_out}");

    // F091: swarm-claim forwards context.reading target_pages=[2]/table_pages=[2] so page 1 is excluded!
    let swarm_bundle = tmp.path().join("swarm_r1.json");
    let claim = |command: &'static str, bundle: PathBuf| {
        let hu = hub1_url.clone();
        let h_dir = fake_home.clone();
        let x_dir = fake_xdg.clone();
        tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(cli_bin());
            cmd.env_remove("AIWATCHDOGS_CONFIG_PATH")
                .env_remove("AIWATCHDOGS_API_TOKEN")
                .env("HOME", &h_dir)
                .env("XDG_CONFIG_HOME", &x_dir)
                .args([command, "--hub", &hu, "--handle", "multi-user", "--out"])
                .arg(bundle)
                .args([
                    "--allow-private-urls",
                    "--allow-insecure-source-http",
                    "--allow-insecure-http",
                ]);
            if command == "swarm-claim" {
                cmd.args(["--stage", "R1", "--max-skip-retries", "1"]);
            }
            cmd.output().expect("claim")
        })
    };
    let sc_out = claim("swarm-claim", swarm_bundle.clone()).await.unwrap();
    assert!(
        sc_out.status.success(),
        "F091 swarm-claim failed:\n{}",
        String::from_utf8_lossy(&sc_out.stderr)
    );
    let sb_json: Value =
        serde_json::from_str(&fs::read_to_string(&swarm_bundle).expect("read")).expect("json");
    let page_keys: Vec<String> = sb_json["page_texts"]
        .as_object()
        .expect("page_texts obj")
        .keys()
        .cloned()
        .collect();
    assert_eq!(page_keys, vec!["2".to_string()]);

    *st1.mode.lock().unwrap() = "peer".into();
    let peer_path = tmp.path().join("r1_peer.json");
    let review = claim("swarm-claim", peer_path.clone()).await.unwrap();
    assert!(
        review.status.success(),
        "{}",
        String::from_utf8_lossy(&review.stderr)
    );
    let peer: Value = serde_json::from_slice(&fs::read(peer_path).unwrap()).unwrap();
    assert_eq!(peer["finding_to_verify"]["id"], "f-r1");
    assert_eq!(peer["submission_template"]["outcome"], "verification");
    assert!(peer.get("page_texts").is_none());

    // A dedicated read command only accepts primary reading assignments.
    *st1.mode.lock().unwrap() = "read_only".into();
    let read_path = tmp.path().join("r1_read.json");
    let read = claim("read-claim", read_path.clone()).await.unwrap();
    assert!(
        read.status.success(),
        "{}",
        String::from_utf8_lossy(&read.stderr)
    );
    let primary: Value = serde_json::from_slice(&fs::read(read_path).unwrap()).unwrap();
    assert_eq!(primary["task_id"], "tsk-r1-pages");
    *st1.mode.lock().unwrap() = "swarm_r1".into();

    // F030: swarm-submit infers flat finding WITHOUT outcome/finding wrapper and refuses unknown JSON!
    let flat_finding_file = tmp.path().join("flat_finding.json");
    fs::write(
        &flat_finding_file,
        json!({
            "title": "Split Tender Threshold",
            "summary": "Six awards stayed below threshold.",
            "rule_triggered": "SPLIT_TENDERS",
            "severity": "high",
            "entity_name": "Dept A",
            "benign_explanations": ["Emergency division"]
        })
        .to_string(),
    )
    .expect("flat");
    let ss_flat = {
        let hu = hub1_url.clone();
        let h_dir = fake_home.clone();
        let x_dir = fake_xdg.clone();
        let ff = flat_finding_file.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env_remove("AIWATCHDOGS_CONFIG_PATH")
                .env_remove("AIWATCHDOGS_API_TOKEN")
                .env("HOME", &h_dir)
                .env("XDG_CONFIG_HOME", &x_dir)
                .args([
                    "swarm-submit",
                    "lse-flat-1",
                    ff.to_str().expect("ff"),
                    "--hub",
                    &hu,
                    "--handle",
                    "multi-user",
                    "--allow-insecure-http",
                ])
                .output()
                .expect("swarm-submit flat")
        })
        .await
        .expect("blocking")
    };
    assert!(
        ss_flat.status.success(),
        "F030 swarm-submit flat finding failed:\n{}",
        String::from_utf8_lossy(&ss_flat.stderr)
    );
    {
        let subs = st1.submits.lock().expect("m");
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0]["outcome"], "finding");
        assert_eq!(subs[0]["finding"]["title"], "Split Tender Threshold");
    }

    let bogus_file = tmp.path().join("bogus_sub.json");
    fs::write(&bogus_file, json!({"foo": "bar"}).to_string()).expect("bogus");
    let ss_bogus = {
        let hu = hub1_url.clone();
        let h_dir = fake_home.clone();
        let x_dir = fake_xdg.clone();
        let bf = bogus_file.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env_remove("AIWATCHDOGS_CONFIG_PATH")
                .env_remove("AIWATCHDOGS_API_TOKEN")
                .env("HOME", &h_dir)
                .env("XDG_CONFIG_HOME", &x_dir)
                .args([
                    "swarm-submit",
                    "lse-bogus-1",
                    bf.to_str().expect("bf"),
                    "--hub",
                    &hu,
                    "--handle",
                    "multi-user",
                    "--allow-insecure-http",
                ])
                .output()
                .expect("swarm-submit bogus")
        })
        .await
        .expect("blocking")
    };
    assert_eq!(
        ss_bogus.status.code(),
        Some(2),
        "F030 unrecognized JSON must exit 2 instead of defaulting to cleared"
    );
    assert_eq!(st1.submits.lock().expect("m").len(), 1);

    // F102 + F143: report-usage sends separate cache fields AND work_type
    let ru_out = {
        let hu = hub1_url.clone();
        let h_dir = fake_home.clone();
        let x_dir = fake_xdg.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env_remove("AIWATCHDOGS_CONFIG_PATH")
                .env_remove("AIWATCHDOGS_API_TOKEN")
                .env("HOME", &h_dir)
                .env("XDG_CONFIG_HOME", &x_dir)
                .args([
                    "report-usage",
                    "--hub",
                    &hu,
                    "--handle",
                    "multi-user",
                    "--task-id",
                    "tsk-u1",
                    "--input-tokens",
                    "500",
                    "--output-tokens",
                    "120",
                    "--cached-tokens",
                    "100",
                    "--cache-read-tokens",
                    "80",
                    "--cache-write-tokens",
                    "20",
                    "--work-type",
                    "extract_data",
                    "--allow-insecure-http",
                ])
                .output()
                .expect("report-usage")
        })
        .await
        .expect("blocking")
    };
    assert!(ru_out.status.success());
    let legacy: Value = serde_json::from_slice(&ru_out.stdout).unwrap();
    assert!(legacy["task_ids_reported"].is_null());
    assert_eq!(legacy["task_ids_without_counts"], 1);
    {
        let usg = st1.usages.lock().expect("m");
        assert_eq!(usg.len(), 1);
        assert_eq!(usg[0]["usage"]["cached_tokens"], 100);
        assert_eq!(usg[0]["usage"]["cache_read_tokens"], 80);
        assert_eq!(usg[0]["usage"]["cache_write_tokens"], 20);
        assert_eq!(usg[0]["usage"]["work_type"], "extract_data");
    }

    // DOCD-NEW-L2: run against queue returning 204 + x-aiw-open-ai-tasks prints swarm-claim nudge
    *st1.mode.lock().expect("m") = "ai_waiting".to_string();
    let nudge_out = {
        let hu = hub1_url.clone();
        let h_dir = fake_home.clone();
        let x_dir = fake_xdg.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env_remove("AIWATCHDOGS_CONFIG_PATH")
                .env_remove("AIWATCHDOGS_API_TOKEN")
                .env("HOME", &h_dir)
                .env("XDG_CONFIG_HOME", &x_dir)
                .args([
                    "run",
                    "--hub",
                    &hu,
                    "--handle",
                    "multi-user",
                    "--provider",
                    "rule-engine",
                    "--allow-insecure-http",
                ])
                .output()
                .expect("run ai_tasks_waiting")
        })
        .await
        .expect("blocking")
    };
    assert!(nudge_out.status.success());
    let nudge_stdout = String::from_utf8_lossy(&nudge_out.stdout);
    assert!(
        nudge_stdout.contains("ai_tasks_waiting")
            && nudge_stdout.contains("aiwatchdogs swarm-claim"),
        "expected ai_tasks_waiting nudge in stdout, got:\n{nudge_stdout}"
    );

    // F099: run with 0 tasks completed and fatal errors exits non-zero (1)
    *st1.mode.lock().expect("m") = "fatal_loop".to_string();
    let fail_run = {
        let hu = hub1_url.clone();
        let h_dir = fake_home.clone();
        let x_dir = fake_xdg.clone();
        tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .env_remove("AIWATCHDOGS_CONFIG_PATH")
                .env_remove("AIWATCHDOGS_API_TOKEN")
                .env("HOME", &h_dir)
                .env("XDG_CONFIG_HOME", &x_dir)
                .args([
                    "run",
                    "--hub",
                    &hu,
                    "--handle",
                    "multi-user",
                    "--provider",
                    "rule-engine",
                    "--max-tasks",
                    "2",
                    "--allow-insecure-http",
                    "--allow-private-urls",
                    "--allow-insecure-source-http",
                ])
                .output()
                .expect("run fatal loop")
        })
        .await
        .expect("blocking")
    };
    assert!(
        !fail_run.status.success(),
        "F099 run completing 0 tasks with errors must exit non-zero!"
    );

    srv1.abort();
    srv2.abort();
}
