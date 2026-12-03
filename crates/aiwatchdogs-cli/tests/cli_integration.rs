#![forbid(unsafe_code)]
//! Comprehensive integration tests for the native Rust `aiwatchdogs` CLI (`crates/aiwatchdogs-cli`).
//!
//! Covers:
//! 1. `project validate` & `project export-csc` on real `projects/` (29 manifests).
//! 2. `reproduce` on real `projects/` (19 engines, 29 active projects, pinned bundles, deterministic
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

/// Build a tiny, valid, pure-ASCII PDF 1.4 containing `text` on page 1 so PDF parsers extract it cleanly.
fn build_minimal_pdf(text: &str) -> Vec<u8> {
    let escaped = text
        .replace('\\', "\\\\")
        .replace('(', "\\(")
        .replace(')', "\\)");
    let stream_body = format!("BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET");
    let obj1 = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n";
    let obj2 = "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n";
    let obj3 = "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n";
    let obj4 = format!(
        "4 0 obj\n<< /Length {} >>\nstream\n{stream_body}\nendstream\nendobj\n",
        stream_body.len()
    );
    let obj5 = "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n";

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = Vec::new();
    for obj in [obj1, obj2, obj3, obj4.as_str(), obj5] {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj.as_bytes());
    }
    let xref_offset = pdf.len();
    pdf.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
    for off in offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes(),
    );
    pdf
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

    // 3. OpenAI reasoning models (o3, o4-mini, gpt-5) use max_completion_tokens & omit temperature
    let req_o3 = build_openai_chat_request("openai", "o3", "sys", "user", 512);
    assert_eq!(req_o3["max_completion_tokens"], 512);
    assert!(req_o3.get("max_tokens").is_none());
    assert!(req_o3.get("temperature").is_none());

    let req_gpt5 = build_openai_chat_request("openai", "gpt-5", "sys", "user", 1024);
    assert_eq!(req_gpt5["max_completion_tokens"], 1024);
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
                    "--allow-local-files",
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

    // 5. Agents 2, 3, and 4 independently run `aiwatchdogs run --mode verify --max-tasks 1 --allow-local-files`
    for (idx, cfg_path) in cfg_paths.iter().enumerate().skip(1) {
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
                    "--allow-local-files",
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

    // 6. Verify finding promoted `peer_review -> verified` with 3 confirms and persisted RTI draft!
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
            "finding must transition peer_review -> verified after 3 independent confirms"
        );
        assert_eq!(frow.get_i64("confirm_count"), 3);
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
                    "--allow-local-files",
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
                    "--allow-local-files",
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
