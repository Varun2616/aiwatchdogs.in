//! Project manifest validation, ReDoS analysis, GitHub commit-SHA immutability checks,
//! catalog loading, and CrowdsourceCompute (`crowdsourcecompute/1.0`) export.

pub mod catalog;
pub mod police;
pub mod reading;
pub mod redos;
pub mod schema;
pub mod udise;

pub use catalog::{
    canonical_project_code, default_projects_dir, export_csc_manifest,
    export_csc_manifest_with_limit, files_fingerprint, list_active_project_headers,
    list_project_headers, load_projects, project_codes_by_slug, project_paths, slug_aliases,
    try_files_fingerprint, try_fingerprint_and_headers, try_load_projects, try_project_paths,
    write_catalog_index, CatalogIndex, CatalogIndexFileMeta, CatalogLoadResult, InvalidProjectFile,
    ProjectFile, ProjectHeader, AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG, CATALOG_INDEX_FILENAME,
    GOV_IN_PUBLIC_INFORMATION_PROJECT_SLUG, INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG,
    ONE_ROAD_TWO_BILLS_PROJECT_SLUG, ONE_TEACHER_FIVE_GRADES_PROJECT_SLUG,
    ONLY_ONE_BID_PROJECT_SLUG, PARLIAMENTS_TO_DO_LIST_PROJECT_SLUG, POLICE_FINANCES_PROJECT_SLUG,
    SOVEREIGN_LIES_PROJECT_SLUG, TRUST_ANCHOR_REPO_URL, UNION_BUDGET_PROJECT_SLUG,
};
pub use crowdsourcecompute::models::ProjectManifest;
pub use redos::{is_unsafe_regex, MAX_PATTERN_LEN};
pub use schema::{
    decode_url_path_checked, decode_url_path_fully, filter_completed_ub_payload, former_slugs,
    is_disallowed_bare_public_suffix, is_hub_spawned_task, is_valid_s1_allowed_domain,
    project_mission_id, project_task_id, ub_line_keys, ub_line_stage, validate_github_immutability,
    validate_p10_contempt_chronology, validate_p9_delayed_nonzero, validate_project,
    validate_project_strict, validate_url_clean, AUDITING_GOVERNMENT_EXAMS_METHODOLOGY,
    CANONICAL_PROJECT_CODES, COMMIT_SHA40_RE, DEFAULT_PRIORITY, ENLISTED_PR_URL_RE,
    FORBIDDEN_CONTEXT_KEYS, INNOCENT_BUT_LOCKED_UP_METHODOLOGY, KNOWN_METHODOLOGIES,
    MAX_FORMER_SLUGS, MAX_PART_WINDOW_LINES, MAX_PROJECT_TASKS, MAX_WEBSITE_PROJECT_TASKS,
    ONE_ROAD_TWO_BILLS_METHODOLOGY, ONE_TEACHER_FIVE_GRADES_METHODOLOGY, ONLY_ONE_BID_METHODOLOGY,
    P10_TASK_ID_RE, P7_TASK_ID_RE, P8_TASK_ID_RE, P9_TASK_ID_RE,
    PARLIAMENTS_TO_DO_LIST_METHODOLOGY, PINNED_GITHUB_RAW_PATH_RE, PROJECT_CODE_RE,
    PROJECT_ID_PREFIX, PROJECT_TASK_ID_PREFIX, READING_EXTRACTION_METHODOLOGY, REQUIRED_TOP_LEVEL,
    RESERVED_MISSION_SLUGS, S1_BARE_PUBLIC_SUFFIXES, SHA256_RE, SLUG_RE,
    SOVEREIGN_LIES_METHODOLOGY, SWARM_CROSS_CHECK_METHODOLOGY, SWARM_DISCOVERY_METHODOLOGY,
    TASK_ID_RE, UNION_BUDGET_METHODOLOGY, VALID_PILLARS, VALID_QUANTITY_TYPES, VALID_STATUSES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::collections::HashSet;
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const COMMIT_40: &str = "1e12e516748130c15398b2501fb092bfa7413941";

    fn repo_projects_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("projects")
    }

    fn make_valid_project(slug: &str, methodology_code: &str, status: &str) -> Value {
        json!({
            "slug": slug,
            "title": format!("Public audit check for {slug}"),
            "summary": "Neutral public-record review comparing published government statements.",
            "posted_by": {
                "name": "Civic Auditor",
                "handle": "@civic_watch",
                "url": "https://github.com/aiwatchdogsindia"
            },
            "pillar": "budget",
            "jurisdiction": "Union of India",
            "authority": "Ministry of Finance",
            "status": status,
            "priority": 5,
            "methodology_code": methodology_code,
            "scope": ["Verify published public expenditure totals"],
            "out_of_scope": ["Private unaudited estimates"],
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
                    "title": "Check published expenditure table for variance",
                    "instructions": "Verify the published public budget file deterministically.",
                    "dataset_key": format!("{slug}-ds1"),
                    "financial_quantity_type": "budget_and_treasury_expenditure",
                    "estimated_tokens": 50000,
                    "estimate_basis": "Single deterministic table check",
                    "payload": {
                        "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{COMMIT_40}/data/budget.csv"),
                        "expected_sha256": SHA_A,
                        "official_publisher": "Ministry of Finance",
                        "source_landing_page": "https://www.indiabudget.gov.in/"
                    }
                }
            ]
        })
    }

    #[test]
    fn audit_frequency_and_basis_are_validated() {
        let mut p = make_valid_project("frequency-check", "M5", "active");
        assert!(validate_project(&p, Some("frequency-check")).is_empty());
        p["audit_frequency"] = json!("monthly");
        p["frequency_basis"] = json!("New awards are published every month.");
        assert!(validate_project(&p, Some("frequency-check")).is_empty());

        for (field, value) in [
            ("audit_frequency", json!("hourly")),
            ("audit_frequency", json!(null)),
            ("frequency_basis", json!(" ")),
            ("frequency_basis", json!("x".repeat(201))),
            ("frequency_basis", json!("The officials are corrupt.")),
        ] {
            let mut bad = p.clone();
            bad[field] = value;
            assert!(
                !validate_project(&bad, Some("frequency-check")).is_empty(),
                "{bad}"
            );
        }
        if let Some(obj) = p.as_object_mut() {
            obj.remove("audit_frequency");
        }
        assert!(!validate_project(&p, Some("frequency-check")).is_empty());
    }

    #[test]
    fn project_code_ownership_and_range_match_for_headers_and_validation() {
        let tmp = TempDir::new().unwrap();
        for (slug, code) in [
            ("only-one-bid-round-2", "P77"),
            ("another-project", "P31"),
            ("other-project", "P4294967296"),
        ] {
            let mut manifest = make_valid_project(slug, "M5", "active");
            manifest["project_code"] = json!(code);
            assert!(validate_project(&manifest, Some(slug))
                .iter()
                .any(|msg| msg.contains("project_code")));
            fs::write(
                tmp.path().join(format!("{slug}.json")),
                manifest.to_string(),
            )
            .unwrap();
        }
        assert!(list_project_headers(tmp.path()).is_empty());
    }

    #[test]
    fn website_batches_share_the_cli_file_limit_and_do_not_follow_links() {
        use crate::catalog::read_website_batch_file;
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("web");
        std::fs::create_dir(&path).unwrap();
        let batch = path.join("batch.csv");
        std::fs::write(&batch, "alpha.gov.in").unwrap();
        let read = |slug: &str, name: &str| read_website_batch_file(tmp.path(), slug, name);
        assert_eq!(read("web", "batch.csv").unwrap(), b"alpha.gov.in");
        for (slug, name) in [
            ("web", "../batch.csv"),
            ("web/../web", "batch.csv"),
            ("web", "batch.json"),
        ] {
            assert!(read(slug, name).is_err());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&batch, path.join("other.csv")).unwrap();
            std::os::unix::fs::symlink(&path, tmp.path().join("linked")).unwrap();
            assert!(read("web", "other.csv").is_err());
            assert!(read("linked", "batch.csv").is_err());
        }
        std::fs::File::create(batch)
            .unwrap()
            .set_len(8 * 1024 * 1024 + 1)
            .unwrap();
        assert!(read("web", "batch.csv").is_err());
    }

    #[test]
    fn validates_all_real_checked_in_project_manifests() {
        let pdir = repo_projects_dir();
        assert!(
            pdir.is_dir(),
            "Expected checked-in projects/ dir at {}",
            pdir.display()
        );

        let expected_count = try_project_paths(&pdir)
            .expect("projects dir must be readable")
            .len();
        assert!(
            expected_count >= 10,
            "Expected active checked-in project manifests, found {expected_count}"
        );

        let result = try_load_projects(&pdir).expect("try_load_projects");
        for inv in &result.invalid {
            eprintln!(
                "INVALID PROJECT {}: {:?}",
                inv.filename,
                &inv.errors[..inv.errors.len().min(5)]
            );
        }
        assert_eq!(
            result.invalid.len(),
            0,
            "Expected 0 invalid manifests, found {} invalid",
            result.invalid.len()
        );
        assert_eq!(
            result.valid.len(),
            expected_count,
            "Expected all {expected_count} real checked-in manifests to be valid, got {}",
            result.valid.len()
        );
        assert_eq!(result.all_present_stems.len(), expected_count);

        // Verify all active headers load cleanly and match active manifest count.
        let expected_active_count = result
            .valid
            .iter()
            .filter(|pf| pf.status() == "active")
            .count();
        let headers = list_active_project_headers(&pdir);
        assert_eq!(headers.len(), expected_active_count);
        assert!(expected_active_count >= 10);
        assert_eq!(headers[0].project_code.as_deref(), Some("P1"));
        assert_eq!(headers[0].slug, POLICE_FINANCES_PROJECT_SLUG);
        let mut prev_num = 0u32;
        for h in &headers {
            if let Some(code) = h.project_code.as_deref() {
                if let Some(num) = code.strip_prefix('P').and_then(|s| s.parse::<u32>().ok()) {
                    assert!(
                        num > prev_num,
                        "Active headers must be sorted by ascending project_code: prev=P{prev_num}, cur={code}"
                    );
                    prev_num = num;
                }
            }
        }

        // Reviewed codes must remain unique, contiguous and consistent with
        // the checked-in manifests. Pending submissions can still omit a code.
        for (i, &(slug, code)) in CANONICAL_PROJECT_CODES.iter().enumerate() {
            assert_eq!(code, format!("P{}", i + 1));
            let project = result.valid.iter().find(|pf| pf.slug() == slug).unwrap();
            assert_eq!(project.project_code().as_deref(), Some(code), "{slug}");
        }
        let codes = project_codes_by_slug(&pdir);
        assert_eq!(
            codes.get(POLICE_FINANCES_PROJECT_SLUG).map(String::as_str),
            Some("P1")
        );
        assert_eq!(
            codes
                .get(GOV_IN_PUBLIC_INFORMATION_PROJECT_SLUG)
                .map(String::as_str),
            Some("P2")
        );
        assert_eq!(
            codes.get(UNION_BUDGET_PROJECT_SLUG).map(String::as_str),
            Some("P3")
        );
        assert_eq!(
            codes
                .get(ONE_ROAD_TWO_BILLS_PROJECT_SLUG)
                .map(String::as_str),
            Some("P4")
        );
        assert_eq!(
            codes
                .get(ONE_TEACHER_FIVE_GRADES_PROJECT_SLUG)
                .map(String::as_str),
            Some("P5")
        );
        assert_eq!(
            codes
                .get(PARLIAMENTS_TO_DO_LIST_PROJECT_SLUG)
                .map(String::as_str),
            Some("P6")
        );
        assert_eq!(
            codes.get(ONLY_ONE_BID_PROJECT_SLUG).map(String::as_str),
            Some("P7")
        );
        assert_eq!(
            codes.get(SOVEREIGN_LIES_PROJECT_SLUG).map(String::as_str),
            Some("P8")
        );
        assert_eq!(
            codes
                .get(AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG)
                .map(String::as_str),
            Some("P9")
        );
        assert_eq!(
            codes
                .get(INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG)
                .map(String::as_str),
            Some("P10")
        );

        // Verify EVERY real regex pattern in police-finances.json passes is_unsafe_regex with 0 false positives.
        let police_pf = result
            .valid
            .iter()
            .find(|pf| pf.slug() == POLICE_FINANCES_PROJECT_SLUG)
            .expect("police-finances.json must be present");
        let mut unique_patterns: HashSet<String> = HashSet::new();
        let mut total_patterns = 0usize;
        if let Some(tasks) = police_pf.data.get("tasks").and_then(Value::as_array) {
            for t in tasks {
                if let Some(bls) = t
                    .get("payload")
                    .and_then(|p| p.get("context"))
                    .and_then(|c| c.get("budget_lines"))
                    .and_then(Value::as_array)
                {
                    for bl in bls {
                        if let Some(parts) = bl.get("parts").and_then(Value::as_array) {
                            for part in parts {
                                if let Some(pat) = part.get("pattern").and_then(Value::as_str) {
                                    total_patterns += 1;
                                    unique_patterns.insert(pat.to_string());
                                    assert!(
                                        !is_unsafe_regex(pat),
                                        "Real police-finances pattern falsely flagged as ReDoS: {pat:?}"
                                    );
                                    assert!(
                                        regex::Regex::new(pat).is_ok(),
                                        "Real police-finances pattern failed to compile: {pat:?}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(
            total_patterns >= 62,
            "Expected >= 62 regex patterns in police-finances.json, found {total_patterns}"
        );
        assert!(
            !unique_patterns.is_empty(),
            "Expected non-empty unique patterns in police-finances.json"
        );

        // Verify CSC manifest export + crowdsourcecompute::manifest::validate_manifest across ALL 29 real projects!
        for pf in &result.valid {
            let exported = export_csc_manifest(pf, "https://aiwatchdogs.in", 50)
                .unwrap_or_else(|e| panic!("CSC export failed for {}: {e}", pf.slug()));
            assert_eq!(exported.slug, pf.slug());
            assert_eq!(exported.lease_defaults.max_concurrent_per_agent, 50);
            assert!(exported.policies.scrub_pii);
            assert!(exported.policies.neutral_language);
            assert_eq!(exported.units.len(), pf.task_count());
            if pf.methodology_code().as_deref() == Some("W1") {
                assert_eq!(exported.verification.profile, "deterministic");
            } else if matches!(pf.methodology_code().as_deref(), Some("S1" | "R1" | "X1")) {
                assert_eq!(exported.verification.profile, "staged_pipeline");
            } else {
                assert_eq!(exported.verification.profile, "peer_quorum");
            }
        }
    }

    #[test]
    fn rejects_trailing_newlines_and_non_object_top_level_json() {
        // Non-object top-level JSON (array) handled cleanly without panic.
        let arr_errs = validate_project(&json!([1, 2, 3]), Some("array-file"));
        assert_eq!(arr_errs, vec!["The file must contain one JSON object."]);

        let mut p_tid = make_valid_project("newline-test", "M5", "active");
        p_tid["tasks"][0]["id"] = json!("valid-task-1\n");
        let errs = validate_project(&p_tid, Some("newline-test"));
        assert!(errs.iter().any(|e| e.contains("tasks[0].id")), "{errs:?}");

        let mut p_sha = make_valid_project("newline-sha", "M5", "active");
        p_sha["tasks"][0]["payload"]["expected_sha256"] = json!(format!("{SHA_A}\n"));
        let errs = validate_project(&p_sha, Some("newline-sha"));
        assert!(
            errs.iter().any(|e| e.contains("expected_sha256")),
            "{errs:?}"
        );

        let p_slug = make_valid_project("good-slug\n", "M5", "active");
        let errs = validate_project(&p_slug, Some("good-slug\n"));
        assert!(errs.iter().any(|e| e.contains("'slug'")), "{errs:?}");

        let mut p_code = make_valid_project("newline-code", "M5", "active");
        p_code["project_code"] = json!("P1\n");
        let errs = validate_project(&p_code, Some("newline-code"));
        assert!(errs.iter().any(|e| e.contains("project_code")), "{errs:?}");
    }

    #[test]
    fn rejects_forbidden_context_keys_and_unpinned_context_urls_across_methodologies() {
        for (key, val) in [
            ("secondary_path", json!("/etc/passwd")),
            ("use_cache", json!(true)),
            ("allow_local_files", json!(true)),
            ("secondary_records", json!([])),
            (
                "secondary_dataset_url",
                json!("https://example.org/data.csv"),
            ),
            ("max_pdf_chars", json!(999_999_999)),
            ("secondary_sha256", json!(SHA_B)),
            ("_archive_member", json!("secret.csv")),
            ("_extract_html_text", json!(true)),
        ] {
            let mut p = make_valid_project("forbid-ctx", "M5", "active");
            p["tasks"][0]["payload"]["context"] = json!({ key: val });
            let errs = validate_project(&p, Some("forbid-ctx"));
            assert!(
                errs.iter().any(|e| e.contains(key)),
                "Expected forbidden key {key} to be rejected, got {errs:?}"
            );
        }

        // Unpinned context.secondary_url on M5 MUST be rejected.
        let mut p_unpinned = make_valid_project("ctx-unpinned", "M5", "active");
        p_unpinned["tasks"][0]["payload"]["context"] = json!({
            "secondary_url": format!("https://raw.githubusercontent.com/org/repo/{COMMIT_40}/data/sec.csv")
        });
        let errs = validate_project(&p_unpinned, Some("ctx-unpinned"));
        assert!(
            errs.iter().any(|e| e.contains("secondary_expected_sha256")),
            "{errs:?}"
        );

        // Mutable GitHub branch in context.secondary_url MUST be rejected.
        let mut p_branch = make_valid_project("ctx-branch", "M5", "active");
        p_branch["tasks"][0]["payload"]["context"] = json!({
            "secondary_url": "https://raw.githubusercontent.com/org/repo/main/data/sec.csv",
            "secondary_expected_sha256": SHA_B
        });
        let errs_b = validate_project(&p_branch, Some("ctx-branch"));
        assert!(
            errs_b.iter().any(|e| e.contains("40-character commit SHA")),
            "{errs_b:?}"
        );
    }

    #[test]
    fn catalog_rejects_partial_or_out_of_range_reading_page_lists() {
        let mut p = make_valid_project("reading-pages", "R1", "active");
        p["tasks"][0]["payload"]["context"] =
            json!({"reading":{"document_type":"public_record","page_count":5,"table_pages":[2,5]}});
        for valid in [json!([2, 5]), json!([3]), json!([]), Value::Null] {
            p["tasks"][0]["payload"]["context"]["reading"]["target_pages"] = valid;
            let errors = validate_project(&p, None);
            assert!(errors.is_empty(), "{errors:?}");
        }
        for invalid in [
            json!([2, "bad"]),
            json!([0, 1]),
            json!([1, null]),
            json!([1.5]),
            json!([6]),
            json!({"page":1}),
            json!("2"),
        ] {
            p["tasks"][0]["payload"]["context"]["reading"]["target_pages"] = invalid.clone();
            let errors = validate_project(&p, None);
            assert!(
                errors.iter().any(|error| error.contains("target_pages")),
                "{invalid} {errors:?}"
            );
        }
    }

    #[test]
    fn election_state_must_be_a_bounded_report_label() {
        let mut p = make_valid_project("eci-label", "R1", "active");
        p["tasks"][0]["payload"]["context"] = json!({"reading":{"document_type":reading::ECI_SEGMENT_REPORT,"eci_state":"Andaman & Nicobar Islands"}});
        let errors = validate_project(&p, None);
        assert!(errors.is_empty(), "{errors:?}");
        for invalid in [
            json!(""),
            json!(" & "),
            json!(2),
            json!("A\nB"),
            json!("x".repeat(65)),
        ] {
            p["tasks"][0]["payload"]["context"]["reading"]["eci_state"] = invalid;
            assert!(validate_project(&p, None)
                .iter()
                .any(|error| error.contains("eci_state")));
        }
    }

    #[test]
    fn reading_schema_checks_minimum_against_verifier_row_cap() {
        let mut r1 = make_valid_project("read-schema", "R1", "active");
        r1["tasks"][0]["payload"]["context"] = json!({"reading":{"extraction_schema":{
            "document_type":"district_counts", "min_rows":reading::MAX_EXTRACTION_ROWS
        }}});
        let errors = validate_project(&r1, None);
        assert!(errors.is_empty(), "{errors:?}");
        let mut s1 = make_valid_project("discover-schema", "S1", "active");
        s1["tasks"][0]["payload"]["context"] = json!({"discovery":{
            "audit_question":"Which districts are in the published roster?",
            "seed_urls":["https://www.indiabudget.gov.in/"]
        }});
        for value in [
            json!(0),
            json!(reading::MAX_EXTRACTION_ROWS + 1),
            json!("1"),
        ] {
            for (manifest, key) in [(&mut r1, "reading"), (&mut s1, "discovery")] {
                manifest["tasks"][0]["payload"]["context"][key]["extraction_schema"]["min_rows"] =
                    value.clone();
                let errors = validate_project(manifest, None);
                assert!(errors.iter().any(|e| e.contains("min_rows")), "{errors:?}");
            }
        }
    }

    #[test]
    fn enforces_github_immutability_and_r1_page_texts_path_safety() {
        // Leading whitespace / traversal / drive letter on page_texts_path
        for bad_path in [
            " /etc/passwd",
            "/etc/passwd",
            "../secret.json",
            "foo/../../bar.json",
            "C:\\Windows\\win.ini",
            "foo\0bar.json",
        ] {
            let mut p = make_valid_project("r1-path-test", "R1", "active");
            p["tasks"][0]["payload"]["context"] = json!({
                "reading": {
                    "document_type": "sbe",
                    "page_texts_path": bad_path,
                    "page_texts_sha256": SHA_A
                }
            });
            let errs = validate_project(&p, Some("r1-path-test"));
            assert!(
                errs.iter().any(|e| e.contains("page_texts_path")),
                "Expected page_texts_path error for {bad_path:?}, got {errs:?}"
            );
        }

        // GitHub immutability bypasses: %2e%2e traversal, ?raw=1, ?raw=true, unpinned gist, raw.github.com
        let bad_urls = [
            format!("https://raw.githubusercontent.com/org/repo/{COMMIT_40}/%2e%2e/main/evil.csv"),
            format!(
                "https://raw.githubusercontent.com/org/repo/{COMMIT_40}/%252e%252e/main/evil.csv"
            ),
            "https://github.com/org/repo/blob/main/data.csv?raw=1".to_string(),
            "https://github.com/org/repo/blob/main/data.csv?raw=true".to_string(),
            "https://gist.githubusercontent.com/alice/deadbeef1234/raw/data.csv".to_string(),
            "https://gist.github.com/alice/deadbeef1234/raw/data.csv".to_string(),
            format!("https://raw.github.com/org/repo/{COMMIT_40}/data.csv"),
        ];
        for bad in bad_urls {
            assert!(
                validate_github_immutability(&bad).is_some(),
                "Expected immutability rejection for {bad:?}"
            );
            let mut p = make_valid_project("gh-test", "M5", "active");
            p["tasks"][0]["payload"]["retrieval_url"] = json!(bad);
            let errs = validate_project(&p, Some("gh-test"));
            assert!(
                !errs.is_empty(),
                "Expected validate_project rejection for {bad:?}"
            );
        }

        // Pinned gist URL with 40-char commit SHA passes.
        let mut p_ok = make_valid_project("gh-ok", "M5", "active");
        p_ok["tasks"][0]["payload"]["retrieval_url"] = json!(format!(
            "https://gist.githubusercontent.com/alice/deadbeef1234/raw/{COMMIT_40}/data.csv"
        ));
        assert!(validate_project(&p_ok, Some("gh-ok")).is_empty());
    }

    #[test]
    fn enforces_bns_neutrality_and_dpdp_pii_checks() {
        // Accusatory terms in estimate_basis, sources, posted_by.handle, payload.context
        let mut p1 = make_valid_project("bns-est", "M5", "active");
        p1["tasks"][0]["estimate_basis"] = json!("detecting scam budget");
        assert!(validate_project(&p1, Some("bns-est"))
            .iter()
            .any(|e| e.contains("accusatory term")));

        let mut p2 = make_valid_project("bns-src", "M5", "active");
        p2["sources"][0]["name"] = json!("Corrupt Registry Dump");
        assert!(validate_project(&p2, Some("bns-src"))
            .iter()
            .any(|e| e.contains("accusatory term")));

        let mut p3 = make_valid_project("bns-hdl", "M5", "active");
        p3["posted_by"]["handle"] = json!("@fraud_watch");
        assert!(validate_project(&p3, Some("bns-hdl"))
            .iter()
            .any(|e| e.contains("accusatory term")));

        let mut p4 = make_valid_project("bns-ctx", "M5", "active");
        p4["tasks"][0]["payload"]["context"] = json!({"note": "check b.r.i.b.e.r.y"});
        assert!(validate_project(&p4, Some("bns-ctx"))
            .iter()
            .any(|e| e.contains("accusatory term")));

        // PII (email / PAN / phone) rejected.
        let mut p_pii = make_valid_project("pii-test", "M5", "active");
        p_pii["summary"] = json!("Contact auditor at private.person@gmail.com for budget records.");
        assert!(validate_project(&p_pii, Some("pii-test"))
            .iter()
            .any(|e| e.contains("Remove personal data")));
    }

    #[test]
    fn hub_spawned_task_and_ub_line_keys_stage_awareness() {
        // Naive -r2 manifest task is NOT hub-spawned.
        assert!(!is_hub_spawned_task("prj-delhi-budget-r2", &json!({})));
        // tsk-sw- prefix IS hub-spawned.
        assert!(is_hub_spawned_task("tsk-sw-12345", &json!({})));
        // Explicit payload origin marker IS hub-spawned.
        assert!(is_hub_spawned_task(
            "prj-real-read-r2",
            &json!({"context": {"reading": {"second_model_for_task_id": "prj-real-read"}}})
        ));
        assert!(is_hub_spawned_task(
            "prj-check-1",
            &json!({"hub_spawned": true})
        ));

        // UB1 line keys include stage so BE-vs-RE completion never drops Actuals-vs-BE upgrade.
        let re_payload = json!({
            "context": {
                "union_budget": {
                    "financial_year": "2024-25",
                    "estimates_document": {"budget": "2025-26", "demand_no": 42},
                    "lines": [{"key": "l1", "estimates": [{"number": "1.01", "name": "Scheme One"}]}]
                }
            }
        });
        let act_payload = json!({
            "context": {
                "union_budget": {
                    "financial_year": "2024-25",
                    "estimates_document": {"budget": "2025-26", "demand_no": 42},
                    "actuals_document": {"budget": "2026-27", "demand_no": 42},
                    "lines": [{
                        "key": "l1",
                        "estimates": [{"number": "1.01", "name": "Scheme One"}],
                        "actuals": [{"number": "1.01", "name": "Scheme One"}]
                    }]
                }
            }
        });
        let re_keys = ub_line_keys(&re_payload);
        let act_keys = ub_line_keys(&act_payload);
        assert_eq!(
            re_keys,
            vec![(
                "2024-25".to_string(),
                "42".to_string(),
                "l1".to_string(),
                "revised_vs_budget_estimate".to_string()
            )]
        );
        assert_eq!(
            act_keys,
            vec![(
                "2024-25".to_string(),
                "42".to_string(),
                "l1".to_string(),
                "actual_vs_budget_estimate".to_string()
            )]
        );
        let completed_re: HashSet<_> = re_keys.into_iter().collect();
        let (_, has_remaining_act) = filter_completed_ub_payload(&act_payload, &completed_re);
        assert!(
            has_remaining_act,
            "BE-vs-RE completion must NOT drop Actuals-vs-BE upgrade task!"
        );
    }

    #[test]
    fn catalog_invalid_draft_never_disqualifies_valid_project_and_reports_both_valid_conflicts() {
        let tmp = TempDir::new().expect("tempdir");
        let pdir = tmp.path();

        // Top-level JSON array must not crash catalog load.
        fs::write(pdir.join("array-file.json"), "[1, 2, 3]").expect("write array");

        // Alphabetically earlier INVALID file sharing task_id must NOT disqualify valid file.
        let mut bad = make_valid_project("aaa-broken", "M5", "active");
        bad["posted_by"] = json!({"name": ""});
        bad["tasks"][0]["id"] = json!("shared-valid-tid");

        let mut good = make_valid_project("zzz-valid", "M5", "active");
        good["tasks"][0]["id"] = json!("shared-valid-tid");
        good["formerly"] = json!(["old-zzz-slug"]);

        fs::write(pdir.join("aaa-broken.json"), bad.to_string()).expect("write bad");
        fs::write(pdir.join("zzz-valid.json"), good.to_string()).expect("write good");

        let loaded = load_projects(pdir);
        assert_eq!(loaded.valid.len(), 1);
        assert_eq!(loaded.valid[0].slug(), "zzz-valid");
        assert_eq!(loaded.invalid.len(), 2);

        let aliases = slug_aliases(pdir);
        assert_eq!(
            aliases.get("old-zzz-slug").map(String::as_str),
            Some("zzz-valid")
        );

        // Two individually VALID projects sharing a task_id must BOTH be reported invalid.
        let tmp2 = TempDir::new().expect("tempdir2");
        let mut v1 = make_valid_project("valid-one", "M5", "active");
        let mut v2 = make_valid_project("valid-two", "M5", "active");
        v1["tasks"][0]["id"] = json!("dup-id-1");
        v2["tasks"][0]["id"] = json!("dup-id-1");
        fs::write(tmp2.path().join("valid-one.json"), v1.to_string()).expect("write v1");
        fs::write(tmp2.path().join("valid-two.json"), v2.to_string()).expect("write v2");

        let loaded2 = load_projects(tmp2.path());
        assert_eq!(loaded2.valid.len(), 0);
        assert_eq!(loaded2.invalid.len(), 2);
        let err_one = &loaded2
            .invalid
            .iter()
            .find(|i| i.filename == "valid-one.json")
            .expect("valid-one")
            .errors;
        let err_two = &loaded2
            .invalid
            .iter()
            .find(|i| i.filename == "valid-two.json")
            .expect("valid-two")
            .errors;
        assert!(err_one
            .iter()
            .any(|e| e.contains("dup-id-1") && e.contains("valid-two.json")));
        assert!(err_two
            .iter()
            .any(|e| e.contains("dup-id-1") && e.contains("valid-one.json")));

        // list_active_project_headers guards malformed JSON and excludes paused/archived projects.
        let tmp3 = TempDir::new().expect("tempdir3");
        fs::write(
            tmp3.path().join("active-one.json"),
            make_valid_project("active-one", "M5", "active").to_string(),
        )
        .expect("write active");
        fs::write(
            tmp3.path().join("paused-one.json"),
            make_valid_project("paused-one", "M5", "paused").to_string(),
        )
        .expect("write paused");
        fs::write(
            tmp3.path().join("archived-one.json"),
            make_valid_project("archived-one", "M5", "archived").to_string(),
        )
        .expect("write archived");
        fs::write(tmp3.path().join("broken.json"), "{malformed json").expect("write broken");
        let headers = list_active_project_headers(tmp3.path());
        let slugs: Vec<&str> = headers.iter().map(|h| h.slug.as_str()).collect();
        assert_eq!(slugs, vec!["active-one"]);
    }

    #[test]
    fn export_csc_rejects_ssrf_and_invalid_hub_urls() {
        let mut p = make_valid_project("csc-ssrf-test", "M5", "active");
        p["tasks"][0]["payload"]["secondary_url"] =
            json!("http://169.254.169.254/latest/meta-data/");
        p["tasks"][0]["payload"]["secondary_expected_sha256"] = json!(SHA_B);

        let pf = ProjectFile {
            path: PathBuf::from("csc-ssrf-test.json"),
            data: p,
            errors: Vec::new(),
        };

        // Invalid non-HTTPS external hub URL rejected.
        assert!(export_csc_manifest(&pf, "http://evil.example", 50).is_err());

        // Safe export drops SSRF secondary_url from inputs while preserving safe primary URL.
        let exported = export_csc_manifest(&pf, "https://aiwatchdogs.in", 50)
            .expect("export with safe hub_url succeeds");
        assert_eq!(exported.units.len(), 1);
        assert_eq!(exported.units[0].inputs.len(), 1);
        assert_eq!(exported.units[0].inputs[0].name, "primary-source");
    }

    #[test]
    fn police_comparisons_reject_bad_thresholds_and_repeated_pairs() {
        let mut project = make_valid_project("police-comparisons", "P1", "active");
        let valid = json!({"a":"re","b":"be","threshold_pct":10.0});
        for comparisons in [
            json!([valid, valid]),
            json!([valid, false]),
            json!([{"a":"re","b":"re"}]),
            json!([{"a":"re","b":"be","threshold_pct":-1}]),
        ] {
            project["tasks"][0]["payload"]["context"] = json!({
                "budget_lines":[{"key":"A","page":1,"pattern":"Police","values":{"be":0,"re":1}}],
                "comparisons":comparisons,
            });
            let errors = validate_project(&project, Some("police-comparisons"));
            assert!(
                errors.iter().any(|e| e.contains("context.comparisons")),
                "{errors:?}"
            );
        }
    }

    #[test]
    fn police_heads_require_distinct_printed_figures_and_valid_pages() {
        let mut project = make_valid_project("police-layout", "P1", "active");
        let row = json!({"page":1,"pattern":"Police","values":{"be":0,"re":1}});
        for (parts, marker) in [
            (
                json!([{"page":1,"pattern":"Police","values":{"be":1,"re":1}}]),
                "position",
            ),
            (
                json!([row,{"page":2,"pattern":"Other","values":{"be":1}}]),
                "defined twice",
            ),
            (
                json!([{"page":0,"pattern":"Police","values":{"be":1}}]),
                "page",
            ),
            (
                json!([{"page":1,"pattern":"Police","values":{"be":-1}}]),
                "position",
            ),
            (
                json!([{"page":1,"pattern":"Police","values":{"be":1},"year_header":"2023-24"}]),
                "year_header",
            ),
        ] {
            project["tasks"][0]["payload"]["context"] =
                json!({"budget_lines":[{"key":"head","parts":parts}]});
            let errors = validate_project(&project, Some("police-layout"));
            assert!(
                errors
                    .iter()
                    .any(|e| e.contains("budget_lines") && e.contains(marker)),
                "{parts} {errors:?}"
            );
        }
    }

    #[test]
    fn ub1_rejects_reused_rows_and_keys_across_assignments() {
        let mut project = make_valid_project("budget-overlap", "UB1", "active");
        project["tasks"][0]["payload"]["context"] = json!({"union_budget":{
            "financial_year":"2024-25",
            "estimates_document":{"budget":"2025-26","demand_no":42},
            "lines":[{"key":"a","estimates":[{"number":"1","name":"Secretariat"}]}]
        }});
        let mut next = project["tasks"][0].clone();
        next["id"] = json!("second");
        next["dataset_key"] = json!("second");
        next["payload"]["context"]["union_budget"]["lines"][0]["key"] = json!("b");
        project["tasks"].as_array_mut().unwrap().push(next);
        let errors = validate_project(&project, None);
        assert!(
            errors.iter().any(|e| e.contains("estimates row 1")),
            "{errors:?}"
        );
        let target = &mut project["tasks"][1]["payload"]["context"]["union_budget"]["lines"][0];
        target["estimates"][0]["number"] = json!("2");
        target["key"] = json!(" a ");
        let errors = validate_project(&project, None);
        assert!(
            errors.iter().any(|e| e.contains("line key 'a'")),
            "{errors:?}"
        );
        project["tasks"][1]["payload"]["context"]["union_budget"]["estimates_document"]
            ["demand_no"] = json!(43);
        assert_eq!(validate_project(&project, None), Vec::<String>::new());
    }

    #[test]
    fn ub1_scopes_actuals_rows_by_their_own_demand_and_stage() {
        let mut project = make_valid_project("budget-editions", "UB1", "active");
        project["tasks"][0]["payload"]["context"] = json!({"union_budget":{
            "financial_year":"2024-25",
            "estimates_document":{"budget":"2025-26","demand_no":42},
            "lines":[{"key":"a","estimates":[{"number":"1","name":"Secretariat"}]}]
        }});
        let mut actual = project["tasks"][0].clone();
        actual["id"] = json!("actual");
        actual["dataset_key"] = json!("actual");
        let payload = &mut actual["payload"];
        payload["secondary_url"] = json!(format!(
            "https://raw.githubusercontent.com/org/repo/{COMMIT_40}/data/actuals.csv"
        ));
        payload["secondary_expected_sha256"] = json!(SHA_B);
        payload["context"]["secondary_document"] = json!("pages");
        let spec = &mut payload["context"]["union_budget"];
        spec["actuals_document"] = json!({"budget":"2026-27","demand_no":44});
        spec["lines"][0]["actuals"] = json!([{"number":"3","name":"Secretariat"}]);
        project["tasks"]
            .as_array_mut()
            .unwrap()
            .push(actual.clone());
        // Same allocation, different comparison.
        assert_eq!(validate_project(&project, None), Vec::<String>::new());
        actual["id"] = json!("next");
        actual["dataset_key"] = json!("next");
        actual["payload"]["context"]["union_budget"]["estimates_document"]["demand_no"] = json!(43);
        project["tasks"].as_array_mut().unwrap().push(actual);
        let errors = validate_project(&project, None);
        assert!(
            errors.iter().any(|e| e.contains("actuals row 3")),
            "{errors:?}"
        );
    }

    #[test]
    fn ub1_keeps_upgrade_eligible_even_with_an_old_stage_label() {
        let before = json!({"context":{"union_budget":{
            "financial_year":"2024-25",
            "estimates_document":{"budget":"2025-26","demand_no":42},
            "lines":[{"key":"a","estimates":[{"number":"1","name":"Secretariat"}]}]
        }}});
        let done = ub_line_keys(&before).into_iter().collect();
        let mut upgraded = before.clone();
        let spec = &mut upgraded["context"]["union_budget"];
        spec["stage"] = json!("revised_vs_budget_estimate");
        spec["actuals_document"] = json!({"budget":"2026-27","demand_no":43});
        spec["lines"][0]["actuals"] = json!([{"number":"3","name":"Secretariat"}]);
        assert!(filter_completed_ub_payload(&upgraded, &done).1);
        assert_eq!(ub_line_keys(&upgraded)[0].3, "actual_vs_budget_estimate");
    }

    #[test]
    fn ub1_thresholds_must_be_positive_like_the_engine() {
        let mut project = make_valid_project("budget-thresholds", "UB1", "active");
        project["tasks"][0]["payload"]["context"] = json!({"union_budget":{
            "financial_year":"2024-25",
            "estimates_document":{"budget":"2025-26","demand_no":42},
            "lines":[{"key":"1","estimates":[{"number":"1","name":"Secretariat"}]}],
            "thresholds":{"unspent_pct":10.125,"unspent_crore":0.5}
        }});
        assert_eq!(validate_project(&project, None), Vec::<String>::new());
        for key in ["unspent_pct", "unspent_crore"] {
            for invalid in [json!(0), json!(-1), json!("10"), json!(false)] {
                let mut bad = project.clone();
                bad["tasks"][0]["payload"]["context"]["union_budget"]["thresholds"][key] =
                    invalid.clone();
                assert!(
                    validate_project(&bad, None).iter().any(|e| e.contains(key)),
                    "{key}={invalid}"
                );
            }
        }
    }

    #[test]
    fn validates_engine_specific_rules_p1_redos_ub1_or1_and_invalid_preservation() {
        // P1 task with nested {m,n} ReDoS regex rejected by validate_project
        let mut p1 = make_valid_project("redos-p1-proj", "P1", "active");
        p1["tasks"][0]["payload"]["context"] = json!({
            "budget_lines": [
                {"key": "line1", "parts": [{"pattern": "(a{1,5}){1,5}"}]}
            ]
        });
        let errs_p1 = validate_project(&p1, Some("redos-p1-proj"));
        assert!(errs_p1.iter().any(|e| e.contains("ReDoS")), "{errs_p1:?}");

        // OR1 overlapping page windows rejected
        let mut or1 = make_valid_project("or1-overlap-proj", "OR1", "active");
        or1["tasks"][0]["financial_quantity_type"] = json!("cag_report_monetary_figures");
        or1["tasks"][0]["payload"]["context"] = json!({
            "one_road_two_bills": {
                "report": {
                    "cag_id": "5-of-2026",
                    "report_no": "Report No. 5 of 2026",
                    "year": "2026",
                    "title": "Union Audit Report"
                },
                "windows": [
                    {"key": "w1", "page": 10, "block_index": 0, "line_start": 0, "line_end": 20},
                    {"key": "w2", "page": 10, "block_index": 1, "line_start": 15, "line_end": 30}
                ]
            }
        });
        let errs_or1 = validate_project(&or1, Some("or1-overlap-proj"));
        assert!(
            errs_or1.iter().any(|e| e.contains("overlaps")),
            "{errs_or1:?}"
        );

        // UB1 verbatim printed head name under estimates/actuals exempted from BNS Sec 356,
        // while reported lines[0].name outside estimates/actuals is still checked.
        let mut ub1 = make_valid_project("ub1-verbatim-proj", "UB1", "active");
        ub1["tasks"][0]["payload"]["context"] = json!({
            "union_budget": {
                "financial_year": "2024-25",
                "estimates_document": {"budget": "2025-26", "demand_no": 42},
                "lines": [
                    {
                        "key": "l1",
                        "name": "Anti-Corruption Bureau",
                        "estimates": [{"number": "1.01", "name": "Losses due to Frauds"}]
                    }
                ]
            }
        });
        assert_eq!(
            validate_project(&ub1, Some("ub1-verbatim-proj")),
            Vec::<String>::new()
        );

        ub1["tasks"][0]["payload"]["context"]["union_budget"]["lines"][0]["name"] =
            json!("Alleged Fraudulent Scheme");
        assert!(validate_project(&ub1, Some("ub1-verbatim-proj"))
            .iter()
            .any(|e| e.contains("accusatory term")));

        // invalid_present_mission_ids preserves broken files on disk instead of archiving them
        let tmp = TempDir::new().expect("tempdir");
        fs::write(tmp.path().join("broken-manifest.json"), "{invalid json").expect("write");
        let loaded = load_projects(tmp.path());
        assert_eq!(
            loaded.invalid_present_mission_ids(),
            vec!["project-broken-manifest"]
        );
        assert_eq!(files_fingerprint(tmp.path()).len(), 64);
    }

    #[test]
    fn d79_b_arch_9_fallible_catalog_loaders_and_canonical_project_code() {
        let missing = PathBuf::from("/nonexistent-aiwatchdogs-projects-dir-test");
        assert!(try_project_paths(&missing).is_err());
        assert!(try_files_fingerprint(&missing).is_err());
        assert!(try_load_projects(&missing).is_err());

        // B-ARCH-9: canonical_project_code maps known slugs case-insensitively
        assert_eq!(canonical_project_code("police-finances"), Some("P1"));
        assert_eq!(
            canonical_project_code("UNION-BUDGET-UNSPENT-FUNDS"),
            Some("P3")
        );
        assert_eq!(
            canonical_project_code("innocent-but-locked-up"),
            Some("P10")
        );
        assert_eq!(canonical_project_code("unknown-project-slug"), None);

        // Schema validation checks invalid slug and missing tasks/planned_tasks
        let mut bad = make_valid_project("Bad Slug!", "M5", "active");
        let errs = validate_project(&bad, None);
        assert!(
            errs.iter().any(|e| e.to_lowercase().contains("slug")),
            "{errs:?}"
        );
        bad["slug"] = json!("empty-tasks-proj");
        bad["tasks"] = json!([]);
        let errs_empty = validate_project(&bad, Some("empty-tasks-proj"));
        assert!(
            !errs_empty.is_empty(),
            "empty tasks without planned_tasks must fail"
        );
    }

    #[test]
    fn p5_requires_consistent_state_and_key() {
        let mut project = make_valid_project("p5-state", "P5", "active");
        project["tasks"][0]["financial_quantity_type"] = json!("school_staffing_and_enrolment");
        project["tasks"][0]["payload"]["context"] = json!({
            "one_teacher_five_grades": {
                "academic_year":"2025-26", "state_name":"Assam", "state_key":"jharkhand",
                "table_pages":{"table_2_2":32,"table_3_3":42,"table_4_3":54,"table_5_2":86},
                "source_document_title":"UDISE+ 2025-26"
            }
        });
        let errors = validate_project(&project, Some("p5-state"));
        assert!(errors.iter().any(|e| e.contains("state_key")), "{errors:?}");
    }

    #[test]
    fn f123_rejects_invalid_budget_and_academic_year_spans() {
        let mut ub1 = make_valid_project("ub1-year-span", "UB1", "active");
        ub1["tasks"][0]["payload"]["context"] = json!({
            "union_budget": {
                "financial_year": "2024-99",
                "estimates_document": {"budget": "2025-26", "demand_no": 42},
                "lines": [{"key": "l1", "name": "Demand Line"}]
            }
        });
        let errs_ub = validate_project(&ub1, Some("ub1-year-span"));
        assert!(
            errs_ub.iter().any(|e| e.contains("financial_year")),
            "Expected UB1 2024-99 rejection, got {errs_ub:?}"
        );

        let mut p5 = make_valid_project("p5-year-span", "P5", "active");
        p5["tasks"][0]["financial_quantity_type"] = json!("school_staffing_and_enrolment");
        p5["tasks"][0]["payload"]["context"] = json!({
            "one_teacher_five_grades": {
                "academic_year": "2024-99",
                "state_name": "Karnataka",
                "state_key": "karnataka",
                "table_pages": {
                    "table_2_2": 10,
                    "table_3_3": 20,
                    "table_4_3": 30,
                    "table_5_2": 40
                },
                "source_document_title": "UDISE+ 2024-25 Flash Statistics"
            }
        });
        let errs_p5 = validate_project(&p5, Some("p5-year-span"));
        assert!(
            errs_p5.iter().any(|e| e.contains("academic_year")),
            "Expected P5 2024-99 rejection, got {errs_p5:?}"
        );

        p5["tasks"][0]["payload"]["context"]["one_teacher_five_grades"]["academic_year"] =
            json!("2025-26");
        assert_eq!(
            validate_project(&p5, Some("p5-year-span")),
            Vec::<String>::new()
        );
    }

    #[test]
    fn f122_f016_f041_csc_export_contracts() {
        let w1 = ProjectFile {
            path: PathBuf::from("w1-check.json"),
            data: make_valid_project("w1-check", "W1", "active"),
            errors: Vec::new(),
        };
        let err = export_csc_manifest_with_limit(&w1, "https://aiwatchdogs.in", 50, Some(0))
            .expect_err("max_units = Some(0) must be rejected");
        assert!(err.contains("max_units must be >= 1"), "{err}");

        let w1_manifest =
            export_csc_manifest_with_limit(&w1, "https://aiwatchdogs.in", 50, Some(1))
                .expect("max_units = Some(1) succeeds");
        assert_eq!(w1_manifest.units.len(), 1);
        assert_eq!(w1_manifest.verification.profile, "deterministic");
        assert_eq!(
            w1_manifest.verification.command.as_deref(),
            Some(["aiwatchdogs".to_string(), "verify-submission".to_string()].as_slice())
        );

        let r1 = ProjectFile {
            path: PathBuf::from("r1-check.json"),
            data: make_valid_project("r1-check", "R1", "active"),
            errors: Vec::new(),
        };
        let r1_manifest =
            export_csc_manifest(&r1, "https://aiwatchdogs.in", 50).expect("R1 export succeeds");
        assert_eq!(r1_manifest.verification.profile, "staged_pipeline");
        let r1_stage = r1_manifest
            .verification
            .stages
            .iter()
            .find(|s| s.stage == "R1")
            .expect("R1 pipeline stage must exist");
        assert_eq!(r1_stage.next_stage.as_deref(), Some("X1"));
        assert_eq!(r1_stage.verification.as_deref(), Some("peer_quorum"));
    }

    #[test]
    fn f047_paused_and_needs_data_manifests_load_validly_without_breaking_active_count() {
        let tmp = TempDir::new().expect("tempdir");
        for (slug, status) in [
            ("active-proj", "active"),
            ("paused-proj", "paused"),
            ("needs-data-proj", "needs_data"),
        ] {
            fs::write(
                tmp.path().join(format!("{slug}.json")),
                make_valid_project(slug, "M5", status).to_string(),
            )
            .expect("write manifest");
        }
        let loaded = try_load_projects(tmp.path()).expect("try_load_projects");
        assert_eq!(loaded.invalid.len(), 0);
        assert_eq!(loaded.valid.len(), 3);
        let expected_active = loaded
            .valid
            .iter()
            .filter(|pf| pf.status() == "active")
            .count();
        assert_eq!(expected_active, 1);
        let active_headers = list_active_project_headers(tmp.path());
        assert_eq!(active_headers.len(), expected_active);
        assert_eq!(active_headers[0].slug, "active-proj");
    }

    #[test]
    fn p8_catalog_events_respect_the_reporting_cutoff() {
        let mut project: Value = serde_json::from_str(
            &fs::read_to_string(repo_projects_dir().join("sovereign-lies.json")).unwrap(),
        )
        .unwrap();
        project["tasks"].as_array_mut().unwrap().truncate(1);
        let cutoff =
            project["tasks"][0]["payload"]["context"]["sovereign_lies"]["walkback_date"].clone();
        project["tasks"][0]["payload"]["as_of_date"] = cutoff.clone();
        project["tasks"][0]["payload"]["context"]["as_of_date"] = cutoff;
        assert_eq!(
            validate_project(&project, Some("sovereign-lies")),
            Vec::<String>::new()
        );
        project["tasks"][0]["payload"]["as_of_date"] = json!("2026-01-31");
        project["tasks"][0]["payload"]["context"]["as_of_date"] = json!("2026-01-31");
        let errors = validate_project(&project, Some("sovereign-lies"));
        assert!(
            errors
                .iter()
                .any(|s| s.contains("walkback_date") && s.contains("as_of_date")),
            "{errors:?}"
        );
    }

    #[test]
    fn exam_delay_does_not_measure_an_unrelated_compliance_or_review_period() {
        let pdir = repo_projects_dir();
        let manifest: Value = serde_json::from_str(
            &fs::read_to_string(pdir.join("auditing-government-exams.json")).unwrap(),
        )
        .unwrap();
        let coverage: Value = serde_json::from_str(
            &fs::read_to_string(pdir.join("auditing-government-exams/coverage.json")).unwrap(),
        )
        .unwrap();
        let tasks = manifest["tasks"].as_array().unwrap();
        for id in [
            "p9-state-west-bengal-wb-tet-inservice-2026-0270",
            "p9-union-ncte-tet-inservice-2026-0771",
            "p9-union-cbse-class-12-2026-0418",
        ] {
            let t = tasks.iter().find(|t| t["id"] == id).unwrap();
            let spec = &t["payload"]["context"]["auditing_government_exams"];
            assert_eq!(spec.get("delay_days"), Some(&Value::Null), "{id}");
        }
        for row in coverage["sample_leads"]
            .as_array()
            .unwrap()
            .iter()
            .chain(coverage["anchor_cases"].as_array().unwrap())
        {
            let task = tasks.iter().find(|t| t["id"] == row["task_id"]).unwrap();
            let spec = &task["payload"]["context"]["auditing_government_exams"];
            assert_eq!(
                row.get("delay_days"),
                spec.get("delay_days"),
                "{}",
                row["task_id"]
            );
        }
    }

    #[test]
    fn f043_p9_rejects_notice_date_disagreeing_with_outcome_document_ref() {
        let mut p9 = make_valid_project("p9-notice-check", "P9", "active");
        p9["tasks"][0]["id"] = json!("p9-union-cuet-pg-0001");
        p9["tasks"][0]["financial_quantity_type"] = json!("public_examination_conduct");
        p9["tasks"][0]["payload"]["context"] = json!({
            "auditing_government_exams": {
                "case_key": "p9-cuet-pg-2025",
                "exam_slug": "cuet-pg-2025",
                "authority_key": "nta",
                "exam_year": 2025,
                "jurisdiction_level": "union",
                "state_or_ut": null,
                "jurisdiction": "Union of India",
                "authority_type": "central_testing_agency",
                "exam_category": "engineering_and_higher_ed",
                "disruption_type": "delayed",
                "disruption_reason_category": "administrative_or_logistical",
                "students_took_exam_before_cancellation": false,
                "scheduled_date": "2025-03-15",
                "actual_or_event_date": "2025-05-06",
                "delay_days": 52,
                "affected_candidates_count": 1000,
                "exam_name": "CUET PG 2025",
                "cycle_or_stage": "Result Declaration",
                "authority": "National Testing Agency",
                "schedule_summary": "Exam scheduled in March 2025.",
                "schedule_document_ref": "NTA Schedule dated 2025-03-01",
                "outcome_summary": "Result notice dated 06 May 2025.",
                "outcome_document_ref": "NTA Notice dated 06 May 2025",
                "affected_candidates_basis": "Official NTA press release",
                "statutory_anchor": "NTA Charter",
                "benign_explanation_context": "Administrative normalization window.",
                "schedule_evidence_tokens": ["CUET", "March 2025"],
                "outcome_evidence_tokens": ["06 May 2025", "Result"],
                "notice_date": "2025-04-01",
                "is_anchor_case": false,
                "source_format": "pdf"
            }
        });
        let errs = validate_project(&p9, Some("p9-notice-check"));
        assert!(
            errs.iter()
                .any(|e| e.contains("disagrees with explicit date(s) in outcome_document_ref")),
            "Expected notice_date mismatch rejection, got {errs:?}"
        );

        p9["tasks"][0]["payload"]["context"]["auditing_government_exams"]["notice_date"] =
            json!("2025-05-06");
        assert_eq!(
            validate_project(&p9, Some("p9-notice-check")),
            Vec::<String>::new()
        );

        // Match the engine's preliminary check, before documentary evidence is loaded.
        for (days, expected_error) in [(json!(82), false), (json!(83), true), (Value::Null, false)]
        {
            p9["tasks"][0]["payload"]["context"]["auditing_government_exams"]["delay_days"] = days;
            let errors = validate_project(&p9, Some("p9-notice-check"));
            assert_eq!(
                errors.iter().any(|e| e.contains("delay_days")),
                expected_error,
                "{errors:?}"
            );
        }
    }

    #[test]
    fn f009_rejects_residential_and_parentage_pii_while_allowing_public_works() {
        for pii_text in [
            "Akram S/o Maskeen Ali R/o Jojran Talab Tehsil Udhampur",
            "Thiru Thennarasan son of Ramachandiran detained",
            "detenu aged 30 years resident of Ward No. 6, Nambol Leikai",
        ] {
            let mut p = make_valid_project("pii-res-test", "M5", "active");
            p["tasks"][0]["instructions"] = json!(pii_text);
            let errs = validate_project(&p, Some("pii-res-test"));
            assert!(
                errs.iter().any(|e| e.contains("Remove personal data")),
                "Expected PII rejection for {pii_text:?}, got {errs:?}"
            );
        }

        for safe_text in [
            "R/o Central Jail inspection road work",
            "Representation submitted by the wife of the petitioner seeking copies.",
            "R/o Street from bridge culvert drain improvement.",
        ] {
            let mut p = make_valid_project("pii-safe-test", "M5", "active");
            p["tasks"][0]["instructions"] = json!(safe_text);
            assert_eq!(
                validate_project(&p, Some("pii-safe-test")),
                Vec::<String>::new(),
                "Unexpected PII rejection for {safe_text:?}"
            );
        }
    }

    #[test]
    fn m3_checked_in_manifests_and_coverage_parity() {
        let pdir = repo_projects_dir();

        // F002 / F042 / Audit #16 & #17: auditing-government-exams
        let p9: Value = serde_json::from_str(
            &fs::read_to_string(pdir.join("auditing-government-exams.json")).expect("read P9"),
        )
        .expect("parse P9");
        let p9_cov: Value = serde_json::from_str(
            &fs::read_to_string(pdir.join("auditing-government-exams/coverage.json"))
                .expect("read P9 cov"),
        )
        .expect("parse P9 cov");
        let p9_docs = fs::read_to_string(pdir.join("auditing-government-exams/documents.csv"))
            .expect("read P9 documents.csv");
        let p9_tasks = p9["tasks"].as_array().expect("P9 tasks");
        assert_eq!(p9_tasks.len(), 885);
        assert_eq!(p9_cov["total_tasks"].as_u64(), Some(885));
        assert_eq!(
            p9_cov["headline_counts"]["not_flawless_count"].as_u64(),
            Some(623)
        );
        assert_eq!(
            p9_cov["headline_counts"]["flawless_count"].as_u64(),
            Some(262)
        );
        assert_eq!(p9_cov["unique_documents_count"].as_u64(), Some(852));
        assert_eq!(p9_cov["documents_count"].as_u64(), Some(852));
        assert_eq!(p9_cov["unique_authorities_covered"].as_u64(), Some(134));
        // Deduplicated documents.csv: 852 unique SHA-256 rows (plus 1 header row).
        let p9_doc_lines: Vec<&str> = p9_docs.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(p9_doc_lines.len(), 853);
        let mut p9_doc_shas: HashSet<String> = HashSet::new();
        for line in &p9_doc_lines[1..] {
            let sha = line.split(',').nth(6).unwrap_or("");
            assert!(
                p9_doc_shas.insert(sha.to_string()),
                "Duplicate SHA-256 in P9 documents.csv: {sha}"
            );
        }
        assert_eq!(p9_doc_shas.len(), 852);
        let forbidden_split_auth_keys = [
            "staff-selection-commission-ssc",
            "ssc-india",
            "national-testing-agency-nta",
            "nta-india",
            "union-public-service-commission-upsc",
            "upsc-india",
            "cbse-india",
            "institute-of-banking-personnel-selection-ibps",
        ];
        for t in p9_tasks {
            assert_ne!(
                t["id"].as_str(),
                Some("p9-state-assam-csir-net-dec-2024-guwahati-assam-0561"),
                "Duplicate Assam CSIR-NET task 0561 must be removed"
            );
            let akey = t["payload"]["context"]["auditing_government_exams"]["authority_key"]
                .as_str()
                .unwrap_or("");
            assert!(
                !forbidden_split_auth_keys.contains(&akey),
                "Unnormalized split authority_key in P9: {akey}"
            );
            let u = t["payload"]["retrieval_url"].as_str().unwrap_or("");
            assert!(
                !u.contains("AS207_6AIbm6.pdf")
                    && !u.contains("AU5971_N2qH1w.pdf")
                    && !u.contains("AU204_1OAInv.pdf"),
                "Excluded non-disruption URL still in P9: {u}"
            );
        }

        // Audit #18(a)-(b): one-road-two-bills coverage & documents.csv parity
        let or1_cov: Value = serde_json::from_str(
            &fs::read_to_string(pdir.join("one-road-two-bills/coverage.json"))
                .expect("read OR1 cov"),
        )
        .expect("parse OR1 cov");
        let or1_sum = or1_cov["reports_used"].as_u64().unwrap_or(0)
            + or1_cov["reports_skipped_no_pdf"].as_u64().unwrap_or(0)
            + or1_cov["reports_excluded_state_mistag"]
                .as_u64()
                .unwrap_or(0)
            + or1_cov["reports_unreadable_or_dup"].as_u64().unwrap_or(0)
            + or1_cov["reports_skipped_hindi_dup"].as_u64().unwrap_or(0);
        assert_eq!(or1_cov["reports_discovered"].as_u64(), Some(or1_sum));
        let or1_docs = fs::read_to_string(pdir.join("one-road-two-bills/documents.csv"))
            .expect("read OR1 docs");
        let row_121970 = or1_docs
            .lines()
            .find(|l| l.starts_with("121970,"))
            .expect("cag_id=121970 row");
        assert!(
            row_121970.contains(",2025-04-01,"),
            "cag_id=121970 must have corrected 2025-04-01 tabled_date: {row_121970}"
        );
        assert!(!row_121970.contains(",2001-04-25,"));

        // F005 / F009 / F015: innocent-but-locked-up
        let p10: Value = serde_json::from_str(
            &fs::read_to_string(pdir.join("innocent-but-locked-up.json")).expect("read P10"),
        )
        .expect("parse P10");
        let p10_cov: Value = serde_json::from_str(
            &fs::read_to_string(pdir.join("innocent-but-locked-up/coverage.json"))
                .expect("read P10 cov"),
        )
        .expect("parse P10 cov");
        let p10_meth = fs::read_to_string(pdir.join("innocent-but-locked-up/METHODOLOGY.md"))
            .expect("read P10 methodology");
        let p10_tasks = p10["tasks"].as_array().expect("P10 tasks");
        assert_eq!(p10_tasks.len(), 1000);
        let mut rel_true = 0u64;
        let mut cond_checked = 0usize;
        let mut r235_checked = false;
        for t in p10_tasks {
            let spec = &t["payload"]["context"]["innocent_but_locked_up"];
            let jds = spec["judicial_direction_summary"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase();
            if jds.contains("not required") {
                cond_checked += 1;
                assert_eq!(spec["release_verified"], json!(false));
                assert_eq!(spec["stage_4_release_verified"], json!(false));
                assert!(spec["release_date"].is_null());
            }
            if t["id"] == "p10-court-2026-r-29-3-2026-wphc-6-2026-r-0235" {
                r235_checked = true;
                assert_eq!(spec["release_verified"], json!(false));
                assert_eq!(spec["stage_4_release_verified"], json!(false));
                assert!(spec["release_date"].is_null());
                let toks = spec["contempt_or_outcome_evidence_tokens"]
                    .as_array()
                    .expect("tokens");
                assert!(!toks
                    .iter()
                    .any(|x| x == "was released" || x == "since the detenu was released"));
            }
            if spec["release_verified"] == json!(true) {
                rel_true += 1;
            }
        }
        assert_eq!(cond_checked, 63);
        assert!(r235_checked);
        assert_eq!(rel_true, 429);
        assert_eq!(p10_cov["verified_release_tasks"].as_u64(), Some(429));
        assert_eq!(
            p10_cov["institutional_compliance_records"].as_u64(),
            Some(248)
        );
        assert_eq!(p10_cov["full_4_stage_tasks"].as_u64(), Some(13));
        assert_eq!(
            p10_cov["by_chain_status"]["partial_3_stage"].as_u64(),
            Some(109)
        );
        assert_eq!(
            p10_cov["by_chain_status"]["institutional_record"].as_u64(),
            Some(744)
        );
        assert!(p10_meth.contains("`429` verified release records"));
        assert!(p10_meth.contains("`109` 3-stage chains"));

        // F044: sovereign-lies
        let p8: Value = serde_json::from_str(
            &fs::read_to_string(pdir.join("sovereign-lies.json")).expect("read P8"),
        )
        .expect("parse P8");
        let p8_cov: Value = serde_json::from_str(
            &fs::read_to_string(pdir.join("sovereign-lies/coverage.json")).expect("read P8 cov"),
        )
        .expect("parse P8 cov");
        let p8_tasks = p8["tasks"].as_array().expect("P8 tasks");
        assert_eq!(p8_tasks.len(), 991);
        assert_eq!(p8_cov["total_tasks"].as_u64(), Some(991));
        for t in p8_tasks {
            let s = &t["payload"]["context"]["sovereign_lies"];
            if s["walkback_mechanism"] == "arrears_or_unfunded_promise" {
                let toks: Vec<&str> = s["walkback_evidence_tokens"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                assert!(
                    !toks.is_empty()
                        && !toks.iter().all(|k| matches!(*k, "extended" | "extension")),
                    "Unexpected bare extension token-only arrears task: {}",
                    t["id"]
                );
            }
        }

        // F079: one-teacher-five-grades
        let p5_cov: Value = serde_json::from_str(
            &fs::read_to_string(pdir.join("one-teacher-five-grades/coverage.json"))
                .expect("read P5 cov"),
        )
        .expect("parse P5 cov");
        for row in p5_cov["top_2025_26_concentrations"]
            .as_array()
            .expect("top_2025_26_concentrations")
        {
            if row["students_per_single_teacher"]
                .as_f64()
                .is_some_and(|ratio| ratio <= 30.0)
            {
                assert_ne!(
                    row["classification"].as_str(),
                    Some("severe_concentration_and_overcrowding"),
                    "Ratio <= 30 must not be labeled overcrowding: {row}"
                );
            }
        }
    }

    #[test]
    fn rejects_github_immutability_and_fallback_url_bypasses_cp03_cp09() {
        // CP-03: backslash smuggling, codeload/objects/release-assets, archive/releases/tarball/zipball
        let bad_gh_urls = [
            format!("https://raw.githubusercontent.com/org/repo\\{COMMIT_40}/data.csv"),
            "https://github.com/org/repo/archive/refs/heads/main.zip".to_string(),
            "https://github.com/org/repo/releases/download/v1.0/data.csv".to_string(),
            format!("https://github.com/org/repo/tarball/{COMMIT_40}"),
            format!("https://github.com/org/repo/zipball/{COMMIT_40}"),
            format!("https://codeload.github.com/org/repo/zip/{COMMIT_40}"),
            "https://objects.githubusercontent.com/github-production-release-asset/123".to_string(),
            "https://release-assets.githubusercontent.com/github-production-release-asset/123"
                .to_string(),
        ];
        for u in &bad_gh_urls {
            assert!(
                validate_github_immutability(u).is_some(),
                "Expected GitHub immutability rejection for {u}"
            );
        }

        // CP-09: archive_url, mirror_catalog_url, fallback_urls count & immutability
        let mut p_http_arch = make_valid_project("cp09-arch", "M6", "active");
        p_http_arch["tasks"][0]["payload"]["archive_url"] = json!("http://example.org/a.zip");
        assert!(!validate_project(&p_http_arch, None).is_empty());

        let mut p_mut_mirror = make_valid_project("cp09-mirror", "M6", "active");
        p_mut_mirror["tasks"][0]["payload"]["mirror_catalog_url"] =
            json!("https://raw.githubusercontent.com/org/repo/main/mirror.json");
        assert!(!validate_project(&p_mut_mirror, None).is_empty());

        let mut p_many_fb = make_valid_project("cp09-fb", "M6", "active");
        p_many_fb["tasks"][0]["payload"]["fallback_urls"] = json!([
            "https://example.org/1.csv",
            "https://example.org/2.csv",
            "https://example.org/3.csv",
            "https://example.org/4.csv",
            "https://example.org/5.csv",
            "https://example.org/6.csv"
        ]);
        assert!(!validate_project(&p_many_fb, None).is_empty());

        let mut p_ctx_fb = make_valid_project("cp09-ctxfb", "M6", "active");
        p_ctx_fb["tasks"][0]["payload"]["context"] = json!({
            "fallback_urls": ["https://raw.githubusercontent.com/org/repo/main/f.csv"]
        });
        assert!(!validate_project(&p_ctx_fb, None).is_empty());
    }

    #[test]
    fn enforces_depth_caps_url_keys_neutrality_and_foreign_context_cp10_cp11() {
        // CP-10: context depth > 24 fails closed
        let mut deep_ctx = json!("clean value");
        for _ in 0..27 {
            deep_ctx = json!({"nested": deep_ctx});
        }
        let mut p_deep = make_valid_project("cp10-deep", "M6", "active");
        p_deep["tasks"][0]["payload"]["context"] = deep_ctx;
        assert!(!validate_project(&p_deep, None).is_empty());

        // CP-10: non-URL accusatory prose smuggled into URL-like context key
        let mut p_url_smuggle = make_valid_project("cp10-urlsmuggle", "M6", "active");
        p_url_smuggle["tasks"][0]["payload"]["context"] = json!({
            "source_url": "This official is guilty of corruption and fraud"
        });
        assert!(!validate_project(&p_url_smuggle, None).is_empty());

        // CP-10: non-UB1 estimates.name PII must NOT inherit UB1 budget-line exemption
        let mut p_non_ub1_pii = make_valid_project("cp10-ub1-exempt", "M6", "active");
        p_non_ub1_pii["tasks"][0]["payload"]["context"] = json!({
            "estimates": {"name": "citizen@example.org"}
        });
        assert!(!validate_project(&p_non_ub1_pii, None).is_empty());

        // CP-10: accusatory prose in jurisdiction, statutory_anchors, artifact_title, official_publisher
        let mut p_juris = make_valid_project("cp10-juris", "M6", "active");
        p_juris["jurisdiction"] = json!("Corrupt state officials guilty of bribery");
        assert!(!validate_project(&p_juris, None).is_empty());

        let mut p_anchor = make_valid_project("cp10-anchor", "M6", "active");
        p_anchor["statutory_anchors"] = json!(["Guilty of fraud under section 420"]);
        assert!(!validate_project(&p_anchor, None).is_empty());

        let mut p_title = make_valid_project("cp10-title", "M6", "active");
        p_title["tasks"][0]["payload"]["artifact_title"] =
            json!("Proof that contractor committed criminal embezzlement");
        assert!(!validate_project(&p_title, None).is_empty());

        // CP-11a: foreign methodology context block rejected on M6 project
        let mut p_foreign = make_valid_project("cp11-foreign", "M6", "active");
        p_foreign["tasks"][0]["payload"]["context"] = json!({
            "innocent_but_locked_up": {"archive_member": "evil.csv"}
        });
        assert!(!validate_project(&p_foreign, None).is_empty());

        // CP-11a: internal loader keys allow_secondary_pages / methodology rejected
        let mut p_internal = make_valid_project("cp11-internal", "M6", "active");
        p_internal["tasks"][0]["payload"]["context"] = json!({
            "allow_secondary_pages": true
        });
        assert!(!validate_project(&p_internal, None).is_empty());

        // CP-11a: NUL byte & Windows drive letter rejected in archive_member
        let mut p_nul = make_valid_project("cp11-nul", "M6", "active");
        p_nul["tasks"][0]["payload"]["archive_member"] = json!("data\0.csv");
        assert!(!validate_project(&p_nul, None).is_empty());

        let mut p_drive = make_valid_project("cp11-drive", "M6", "active");
        p_drive["tasks"][0]["payload"]["archive_member"] = json!("C:budget.csv");
        assert!(!validate_project(&p_drive, None).is_empty());

        // CO-04 parity: scan_terms_fast must not short-circuit on thief/thieves, slash/apostrophe
        // splits, spaced/underscore single-letter runs, or CR-split obfuscations.
        let bns_evasion_vectors = [
            "Public record calls contractor a thief",
            "Public record alleges f/r/a/u/d in tender",
            "Public record alleges f'r'a'u'd in tender",
            "Public record alleges s c a m in tender",
            "Public record alleges s_c a_m in tender",
            "foo-bar s c a m in tender",
            "Public record alleges f\rr\ra\ru\rd in tender",
        ];
        for vec_text in bns_evasion_vectors {
            let mut p_bns = make_valid_project("co04-parity", "M6", "active");
            p_bns["summary"] = json!(vec_text);
            let errs = validate_project(&p_bns, None);
            assert!(
                !errs.is_empty(),
                "validate_project must reject BNS evasion vector: {vec_text:?}"
            );
        }
    }

    #[test]
    fn enforces_catalog_symlinks_headers_csc_sanitization_and_stages_cp16_cp17_ve05_ve08() {
        let tmp = TempDir::new().expect("tmp");
        let pdir = tmp.path();

        let active = make_valid_project("alpha-active", "M6", "active");
        let paused = make_valid_project("beta-paused", "M6", "paused");
        let archived = make_valid_project("gamma-archived", "M6", "archived");
        let mut mismatch = make_valid_project("real-slug", "M6", "active");
        mismatch["slug"] = json!("wrong-slug");

        fs::write(
            pdir.join("alpha-active.json"),
            serde_json::to_vec_pretty(&active).unwrap(),
        )
        .unwrap();
        fs::write(
            pdir.join("beta-paused.json"),
            serde_json::to_vec_pretty(&paused).unwrap(),
        )
        .unwrap();
        fs::write(
            pdir.join("gamma-archived.json"),
            serde_json::to_vec_pretty(&archived).unwrap(),
        )
        .unwrap();
        fs::write(
            pdir.join("real-slug.json"),
            serde_json::to_vec_pretty(&mismatch).unwrap(),
        )
        .unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(
            pdir.join("alpha-active.json"),
            pdir.join("symlink-alias.json"),
        )
        .unwrap();

        // CP-16: symlinks skipped by try_project_paths
        let paths = try_project_paths(pdir).expect("paths");
        assert!(!paths
            .iter()
            .any(|p| p.file_name().and_then(|s| s.to_str()) == Some("symlink-alias.json")));

        // VE-08(1) + CP-16: list_project_headers returns active + paused (not archived, not mismatched, not symlink);
        // list_active_project_headers returns active only.
        let all_headers = list_project_headers(pdir);
        let all_slugs: Vec<&str> = all_headers.iter().map(|h| h.slug.as_str()).collect();
        assert_eq!(all_slugs, vec!["alpha-active", "beta-paused"]);

        let active_headers = list_active_project_headers(pdir);
        let active_slugs: Vec<&str> = active_headers.iter().map(|h| h.slug.as_str()).collect();
        assert_eq!(active_slugs, vec!["alpha-active"]);

        // CP-17 + VE-05: CSC export strips unsafe URLs from payload & context, extracts context.secondary_url,
        // and does not emit invalid stage: Some("M6") in mixed S1 project.
        let mut mixed = make_valid_project("mixed-stage", "S1", "active");
        mixed["tasks"] = json!([
            {
                "id": "mixed-stage-s1",
                "title": "Discovery pass",
                "instructions": "Verify source table.",
                "dataset_key": "mixed-ds1",
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "estimated_tokens": 50000,
                "estimate_basis": "Single pass",
                "methodology_code": "S1",
                "payload": {
                    "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{COMMIT_40}/a.csv"),
                    "expected_sha256": SHA_A,
                    "fallback_urls": ["http://127.0.0.1/secret", "https://data.gov.in/ok.csv"],
                    "official_publisher": "Ministry of Finance",
                    "source_landing_page": "https://www.indiabudget.gov.in/",
                    "context": {
                        "secondary_url": format!("https://raw.githubusercontent.com/org/repo/{COMMIT_40}/b.csv"),
                        "secondary_expected_sha256": SHA_B,
                        "archive_url": "http://169.254.169.254/latest/meta-data/"
                    }
                }
            },
            {
                "id": "mixed-stage-m6",
                "title": "Non-staged task in S1 project",
                "instructions": "Verify secondary dataset.",
                "dataset_key": "mixed-ds2",
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "estimated_tokens": 50000,
                "estimate_basis": "Single pass",
                "methodology_code": "M6",
                "payload": {
                    "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{COMMIT_40}/c.csv"),
                    "expected_sha256": SHA_A,
                    "official_publisher": "Ministry of Finance",
                    "source_landing_page": "https://www.indiabudget.gov.in/"
                }
            }
        ]);
        let pf = ProjectFile {
            path: pdir.join("mixed-stage.json"),
            data: mixed,
            errors: Vec::new(),
        };
        let manifest =
            export_csc_manifest(&pf, "https://aiwatchdogs.in", 50).expect("export mixed manifest");
        assert_eq!(manifest.units.len(), 2);

        let u0 = &manifest.units[0];
        assert_eq!(u0.stage.as_deref(), Some("S1"));
        assert!(
            u0.inputs
                .iter()
                .any(|i| i.url.as_deref().is_some_and(|u| u.ends_with("/b.csv"))),
            "context.secondary_url must be extracted into inputs"
        );
        let u0_fbs = u0.payload["fallback_urls"].as_array().unwrap();
        assert_eq!(u0_fbs, &vec![json!("https://data.gov.in/ok.csv")]);
        assert!(
            u0.payload["context"].get("archive_url").is_none(),
            "unsafe private URL in payload.context must be stripped"
        );

        let u1 = &manifest.units[1];
        assert_eq!(
            u1.stage, None,
            "M6 task must not emit invalid stage: Some(\"M6\")"
        );
    }

    #[test]
    fn audit_schema_findings_1_to_6_and_15_regressions() {
        // Finding #1: Top-level payload forbidden keys & unvalidated ref alias containers rejected
        for (key, val) in [
            (
                "secondary_dataset_url",
                json!("https://raw.githubusercontent.com/org/repo/main/evil.csv"),
            ),
            ("secondary_sha256", json!(SHA_B)),
            ("allow_local_files", json!(true)),
            ("url", json!("http://169.254.169.254/latest/meta-data/")),
            ("file_path", json!("/etc/passwd")),
            ("dataset_path", json!("/etc/passwd")),
            ("artifact_path", json!("/etc/passwd")),
            ("path", json!("/etc/passwd")),
            ("canonical_url", json!("http://127.0.0.1/secret")),
            ("source_ref", json!("file:///etc/passwd")),
            (
                "provenance",
                json!({"secondary_url": "http://169.254.169.254/"}),
            ),
            ("artifact", json!({"url": "http://169.254.169.254/"})),
        ] {
            let mut p = make_valid_project("f01-payload-alias", "M5", "active");
            p["tasks"][0]["payload"][key] = val;
            let errs = validate_project(&p, Some("f01-payload-alias"));
            assert!(
                errs.iter().any(|e| e.contains(key)),
                "Finding #1 must reject top-level payload.{key}, got {errs:?}"
            );
        }
        // Also reject unvalidated ref alias keys inside payload.context
        for ctx_key in [
            "file_path",
            "dataset_path",
            "path",
            "canonical_url",
            "source_ref",
        ] {
            let mut p = make_valid_project("f01-ctx-alias", "M5", "active");
            p["tasks"][0]["payload"]["context"] = json!({ ctx_key: "/etc/passwd" });
            let errs = validate_project(&p, Some("f01-ctx-alias"));
            assert!(
                errs.iter().any(|e| e.contains(ctx_key)),
                "Finding #1 must reject context.{ctx_key}, got {errs:?}"
            );
        }

        // Finding #2: S1 discovery.allowed_domains rejects bare TLDs, IPs, internal/public suffixes, bare GitHub
        let make_s1_project = |domains: Value| -> Value {
            let mut p = make_valid_project("f02-s1-domains", "S1", "active");
            p["tasks"][0]["payload"] = json!({
                "official_publisher": "Ministry of Finance",
                "source_landing_page": "https://www.indiabudget.gov.in/",
                "context": {
                    "discovery": {
                        "audit_question": "Verify Union Budget public disclosures for FY 2025-26.",
                        "seed_urls": ["https://www.indiabudget.gov.in/"],
                        "allowed_domains": domains
                    }
                }
            });
            p
        };
        for bad_dom in [
            "com",
            "org",
            "in",
            "localhost",
            "169.254.169.254",
            "127.0.0.1",
            "::1",
            "foo.local",
            "meta.internal",
            "gov.in",
            "co.in",
            "cloudfront.net",
            "github.com",
            "raw.githubusercontent.com",
            "https://cag.gov.in",
            "cag.gov.in:443",
            "cag.gov.in/path",
            "github.com/only-owner",
        ] {
            let p = make_s1_project(json!([bad_dom]));
            let errs = validate_project(&p, Some("f02-s1-domains"));
            assert!(
                errs.iter().any(|e| e.contains("allowed_domains")),
                "Finding #2 must reject S1 allowed_domains entry {bad_dom:?}, got {errs:?}"
            );
        }
        let p_s1_ok = make_s1_project(json!([
            "cag.gov.in",
            "cityfinance.in",
            "d1iqs11s118g8j.cloudfront.net",
            "github.com/aiwatchdogsindia/aiwatchdogs.in",
            "raw.githubusercontent.com/aiwatchdogsindia/aiwatchdogs.in"
        ]));
        assert_eq!(
            validate_project(&p_s1_ok, Some("f02-s1-domains")),
            Vec::<String>::new()
        );

        // Finding #3: validate_github_immutability blocks api.github.com, gist short raw/download/archive, and unparseable URLs
        for bad_gh in [
            "https://api.github.com/repos/org/repo/tarball/main",
            "https://api.github.com/repos/org/repo/zipball/main",
            "https://api.github.com/repos/org/repo/contents/data.csv",
            "https://api.github.com/gists/deadbeef1234",
            "https://gist.github.com/deadbeef1234/raw",
            "https://gist.github.com/deadbeef1234/raw/data.csv",
            "https://gist.github.com/alice/deadbeef1234/download",
            "https://gist.github.com/alice/deadbeef1234/archive/HEAD.zip",
            "not a valid url",
            "",
        ] {
            assert!(
                validate_github_immutability(bad_gh).is_some(),
                "Finding #3 must reject {bad_gh:?}"
            );
        }
        assert!(validate_github_immutability(&format!(
            "https://gist.github.com/deadbeef1234/raw/{COMMIT_40}/data.csv"
        ))
        .is_none());
        assert!(validate_github_immutability(&format!(
            "https://gist.github.com/alice/deadbeef1234/raw/{COMMIT_40}/data.csv"
        ))
        .is_none());

        // Finding #4: S1/X1 tasks setting payload.retrieval_url or context.retrieval_url must require expected_sha256
        let mut s1_unpinned = make_s1_project(json!(["cag.gov.in"]));
        s1_unpinned["tasks"][0]["payload"]["retrieval_url"] = json!(format!(
            "https://raw.githubusercontent.com/org/repo/{COMMIT_40}/a.csv"
        ));
        let errs_s1_u = validate_project(&s1_unpinned, Some("f02-s1-domains"));
        assert!(
            errs_s1_u.iter().any(|e| e.contains("expected_sha256")),
            "Finding #4 must require expected_sha256 for S1 with payload.retrieval_url: {errs_s1_u:?}"
        );
        s1_unpinned["tasks"][0]["payload"]["expected_sha256"] = json!(SHA_A);
        assert_eq!(
            validate_project(&s1_unpinned, Some("f02-s1-domains")),
            Vec::<String>::new()
        );

        let mut x1_ctx_unpinned = make_valid_project("f04-x1-ctx", "X1", "active");
        x1_ctx_unpinned["tasks"][0]["payload"] = json!({
            "official_publisher": "Ministry of Finance",
            "source_landing_page": "https://www.indiabudget.gov.in/",
            "context": {
                "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{COMMIT_40}/a.csv"),
                "cross_check": { "audit_question": "Cross check budget tables." }
            }
        });
        let errs_x1 = validate_project(&x1_ctx_unpinned, Some("f04-x1-ctx"));
        assert!(
            errs_x1.iter().any(|e| e.contains("expected_sha256")),
            "Finding #4 must require expected_sha256 for X1 with context.retrieval_url: {errs_x1:?}"
        );

        // Finding #5: Person-anchored PII in object keys; BNS Sec 356 in object keys, dataset_key, and extra fields
        let mut p_pii_key = make_valid_project("f05-pii-key", "M5", "active");
        p_pii_key["tasks"][0]["payload"]["context"] =
            json!({ "Akram S/o Maskeen Ali R/o Jojran Talab": "ok" });
        assert!(
            validate_project(&p_pii_key, Some("f05-pii-key"))
                .iter()
                .any(|e| e.contains("Remove personal data")),
            "Finding #5 must reject person-anchored PII in object keys"
        );

        let mut p_bns_key = make_valid_project("f05-bns-key", "M5", "active");
        p_bns_key["tasks"][0]["payload"]["context"] = json!({ "corrupt_fraud_scam": "ok" });
        assert!(
            validate_project(&p_bns_key, Some("f05-bns-key"))
                .iter()
                .any(|e| e.contains("accusatory term")),
            "Finding #5 must reject accusatory terms in context keys"
        );

        let mut p_bns_ds = make_valid_project("f05-bns-ds", "M5", "active");
        p_bns_ds["tasks"][0]["dataset_key"] = json!("corrupt-fraud-scam");
        assert!(
            validate_project(&p_bns_ds, Some("f05-bns-ds"))
                .iter()
                .any(|e| e.contains("dataset_key") && e.contains("accusatory term")),
            "Finding #5 must reject accusatory terms in dataset_key"
        );

        let mut p_bns_extra = make_valid_project("f05-bns-extra", "M5", "active");
        p_bns_extra["tasks"][0]["payload"]["notes"] = json!("guilty of bribery");
        assert!(
            validate_project(&p_bns_extra, Some("f05-bns-extra"))
                .iter()
                .any(|e| e.contains("payload.notes") && e.contains("accusatory term")),
            "Finding #5 must reject accusatory terms in extra payload fields"
        );

        let mut p_bns_top = make_valid_project("f05-bns-top", "M5", "active");
        p_bns_top["editorial_notes"] = json!("proof of embezzlement");
        assert!(
            validate_project(&p_bns_top, Some("f05-bns-top"))
                .iter()
                .any(|e| e.contains("editorial_notes") && e.contains("accusatory term")),
            "Finding #5 must reject accusatory terms in extra top-level fields"
        );

        // Finding #6: Cross-engine validation gaps & bounds
        // (a) & (c) P7 calendar date, task ID mode/year parity, and duplicate case_key
        let make_p7 = || -> Value {
            let mut p = make_valid_project("f06-p7-check", "P7", "active");
            p["tasks"][0]["id"] = json!("p7-sb-2025-00001");
            p["tasks"][0]["financial_quantity_type"] = json!("awarded_contract_values");
            p["tasks"][0]["payload"]["context"] = json!({
                "as_of_date": "2026-02-28",
                "only_one_bid": {
                    "case_key": "case-one",
                    "audit_mode": "single_bidder",
                    "portal": "CPPP",
                    "portal_key": "cppp",
                    "jurisdiction": "Union of India",
                    "jurisdiction_level": "central",
                    "authority": "NHAI",
                    "authority_key": "nhai",
                    "year": 2025,
                    "fiscal_year": "2025-26",
                    "record_selector": {
                        "match_field": "tender_id",
                        "match_value": "T-1"
                    }
                }
            });
            p
        };
        assert_eq!(
            validate_project(&make_p7(), Some("f06-p7-check")),
            Vec::<String>::new()
        );
        let mut p7_bad_date = make_p7();
        p7_bad_date["tasks"][0]["payload"]["context"]["as_of_date"] = json!("2026-02-31");
        assert!(validate_project(&p7_bad_date, Some("f06-p7-check"))
            .iter()
            .any(|e| e.contains("as_of_date")));
        let mut p7_bad_mode = make_p7();
        p7_bad_mode["tasks"][0]["payload"]["context"]["only_one_bid"]["audit_mode"] =
            json!("repeat_winner");
        assert!(validate_project(&p7_bad_mode, Some("f06-p7-check"))
            .iter()
            .any(|e| e.contains("audit_mode")));
        let mut p7_bad_year = make_p7();
        p7_bad_year["tasks"][0]["payload"]["context"]["only_one_bid"]["year"] = json!(2024);
        assert!(validate_project(&p7_bad_year, Some("f06-p7-check"))
            .iter()
            .any(|e| e.contains("year")));
        let mut p7_dup = make_p7();
        let mut t2 = p7_dup["tasks"][0].clone();
        t2["id"] = json!("p7-sb-2025-00002");
        p7_dup["tasks"].as_array_mut().unwrap().push(t2);
        assert!(validate_project(&p7_dup, Some("f06-p7-check"))
            .iter()
            .any(|e| e.contains("case_key") && e.contains("used twice")));

        // (b) P6 secondary_role requires payload.secondary_url + duplicate assurance_key
        let mut p6 = make_valid_project("f06-p6-check", "P6", "active");
        p6["tasks"][0]["financial_quantity_type"] = json!("parliamentary_assurances");
        p6["tasks"][0]["payload"]["context"] = json!({
            "parliaments_to_do_list": {
                "assurance_key": "ls-18-0001",
                "house": "Lok Sabha",
                "house_code": "LS",
                "session": "Monsoon 2025",
                "assurance_ref": "USQ 101",
                "ministry": "Ministry of Finance",
                "ministry_key": "ministry-of-finance",
                "recorded_status": "pending",
                "secondary_role": "question_pdf"
            }
        });
        assert!(validate_project(&p6, Some("f06-p6-check"))
            .iter()
            .any(|e| e.contains("secondary_url is required")));

        // (c) P1 duplicate budget_lines[*].key
        let mut p1_dup = make_valid_project("f06-p1-dup", "P1", "active");
        p1_dup["tasks"][0]["payload"]["context"] = json!({
            "budget_lines": [
                {"key": "dup-line", "parts": [{"pattern": r"^2055\s+\d"}]},
                {"key": "dup-line", "parts": [{"pattern": r"^4055\s+\d"}]}
            ]
        });
        assert!(validate_project(&p1_dup, Some("f06-p1-dup"))
            .iter()
            .any(|e| e.contains("dup-line") && e.contains("used twice")));

        // (d) P10 release_verified vs stage_4_release_verified and release_date
        let mut p10 = make_valid_project("f06-p10-rel", "P10", "active");
        p10["tasks"][0]["id"] = json!("p10-court-2025-test-case-0001");
        p10["tasks"][0]["financial_quantity_type"] = json!("custody_overrun_and_contempt");
        p10["tasks"][0]["payload"]["context"] = json!({
            "innocent_but_locked_up": {
                "case_key": "p10-case-1",
                "year": 2025,
                "portal_category": "court_portal",
                "court_tier": "high_court",
                "jurisdiction_level": "state",
                "jurisdiction": "State:Karnataka",
                "state_ut": "Karnataka",
                "authority": "High Court of Karnataka",
                "authority_key": "karnataka-hc",
                "document_ref": "WP 100/2025",
                "document_date": "2025-05-01",
                "case_title": "Test Custody Compliance Review",
                "overrun_mechanism": "post_acquittal_contempt_overrun",
                "acquittal_order_type": "acquittal",
                "acquittal_court": "High Court of Karnataka",
                "acquittal_case_number": "WP 100/2025",
                "acquittal_quote": "Directed to release forthwith.",
                "prison_name": "Central Prison Bengaluru",
                "custody_authority": "Karnataka Prisons",
                "non_release_reason": "Warrant transmission delay.",
                "overrun_window": "5 days",
                "judicial_direction_summary": "Directed immediate release.",
                "outcome_summary": "Released after verification.",
                "is_anchor_case": false,
                "stage_1_acquittal_verified": true,
                "stage_2_continued_detention_verified": true,
                "stage_3_contempt_verified": false,
                "stage_4_release_verified": true,
                "release_verified": false,
                "release_date": "2025-05-10",
                "custody_order_evidence_tokens": ["acquitted", "release forthwith"],
                "contempt_or_outcome_evidence_tokens": ["Central Prison", "release warrant"]
            }
        });
        let p10_errs = validate_project(&p10, Some("f06-p10-rel"));
        assert!(
            p10_errs
                .iter()
                .any(|e| e.contains("must match stage_4_release_verified")),
            "{p10_errs:?}"
        );
        assert!(
            p10_errs
                .iter()
                .any(|e| e.contains("release_verified must be true when release_date is set")),
            "{p10_errs:?}"
        );

        // (e) Length caps on task title/instructions/dataset_key, source name, official_publisher
        let mut p_len = make_valid_project("f06-len-caps", "M5", "active");
        p_len["tasks"][0]["title"] = json!("a".repeat(301));
        p_len["tasks"][0]["instructions"] = json!("b".repeat(2001));
        p_len["tasks"][0]["dataset_key"] = json!("c".repeat(121));
        p_len["sources"][0]["name"] = json!("d".repeat(201));
        p_len["tasks"][0]["payload"]["official_publisher"] = json!("e".repeat(201));
        let len_errs = validate_project(&p_len, Some("f06-len-caps"));
        assert!(len_errs.iter().any(|e| e.contains("tasks[0].title")));
        assert!(len_errs.iter().any(|e| e.contains("tasks[0].instructions")));
        assert!(len_errs.iter().any(|e| e.contains("tasks[0].dataset_key")));
        assert!(len_errs.iter().any(|e| e.contains("sources[0]")));
        assert!(len_errs.iter().any(|e| e.contains("official_publisher")));

        // (f) formerly: invalid entry must NOT emit spurious duplicate-slug error
        let mut p_form = make_valid_project("f06-formerly", "M5", "active");
        p_form["formerly"] = json!(["BAD SLUG"]);
        let form_errs = validate_project(&p_form, Some("f06-formerly"));
        assert!(form_errs.iter().any(|e| e.contains("must be slugs")));
        assert!(
            !form_errs.iter().any(|e| e.contains("same slug twice")),
            "Spurious duplicate error emitted for invalid formerly entry: {form_errs:?}"
        );
        p_form["formerly"] = json!(["old-slug-one", "old-slug-one"]);
        let form_dup_errs = validate_project(&p_form, Some("f06-formerly"));
        assert!(form_dup_errs.iter().any(|e| e.contains("same slug twice")));

        // Finding #15: 1- and 2-char slugs rejected; 3-char slugs pass validate_project & export_csc_manifest
        for short_slug in ["a", "p1", "ub"] {
            assert!(!SLUG_RE.is_match(short_slug));
            let p_short = make_valid_project(short_slug, "M5", "active");
            assert!(
                validate_project(&p_short, Some(short_slug))
                    .iter()
                    .any(|e| e.contains("'slug'")),
                "Finding #15 must reject short slug {short_slug:?}"
            );
        }
        for min_slug in ["abc", "a-b"] {
            let p_min = make_valid_project(min_slug, "M5", "active");
            assert_eq!(
                validate_project(&p_min, Some(min_slug)),
                Vec::<String>::new()
            );
            let pf = ProjectFile {
                path: PathBuf::from(format!("{min_slug}.json")),
                data: p_min,
                errors: Vec::new(),
            };
            let exported = export_csc_manifest(&pf, "https://aiwatchdogs.in", 50)
                .expect("3-char valid slug must export cleanly to CSC");
            assert_eq!(exported.slug, min_slug);
        }
    }

    #[test]
    fn audit_catalog_findings_12_to_14_regressions() {
        // Finding #12: protocol-relative // SSRF stripping, deep nested sanitization,
        // trailing-dot localhost origin_host, and secondary_url precedence over secondary_dataset_url.
        let mut p = make_valid_project("f12-csc-deep", "S1", "active");
        p["tasks"][0]["payload"] = json!({
            "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{COMMIT_40}/main.csv"),
            "expected_sha256": SHA_A,
            "secondary_dataset_url": "http://169.254.169.254/latest/meta-data/",
            "secondary_url": format!("https://raw.githubusercontent.com/org/repo/{COMMIT_40}/sec.csv"),
            "secondary_expected_sha256": SHA_B,
            "fallback_urls": [
                "//169.254.169.254/latest/meta-data/",
                "/\\169.254.169.254/bypass",
                "https://data.gov.in/safe.csv"
            ],
            "provenance": {
                "secondary_url": "http://169.254.169.254/prov"
            },
            "official_publisher": "Ministry of Finance",
            "source_landing_page": "https://www.indiabudget.gov.in/",
            "context": {
                "discovery": {
                    "seed_urls": [
                        "http://169.254.169.254/",
                        "//169.254.169.254/proto-rel",
                        "https://cag.gov.in/reports"
                    ]
                },
                "budget_lines": [
                    {
                        "key": "l1",
                        "references": {
                            "r1": { "source_url": "http://127.0.0.1/private" }
                        }
                    }
                ],
                "parliaments_to_do_list": {
                    "portal_url": "http://169.254.169.254/portal"
                },
                "only_one_bid": {
                    "record_selector": {
                        "record_url": "//169.254.169.254/rec"
                    }
                }
            }
        });
        let pf = ProjectFile {
            path: PathBuf::from("f12-csc-deep.json"),
            data: p,
            errors: Vec::new(),
        };
        let exported = export_csc_manifest(&pf, "https://aiwatchdogs.in", 50).expect("export");
        let u0 = &exported.units[0];
        // Safe secondary_url must NOT be shadowed by unsafe secondary_dataset_url
        assert!(
            u0.inputs.iter().any(|i| i.name == "secondary-source"
                && i.url.as_deref().is_some_and(|u| u.ends_with("/sec.csv"))),
            "Valid secondary_url must not be shadowed by unsafe secondary_dataset_url: {:?}",
            u0.inputs
        );
        // Protocol-relative // and /\ URLs must be stripped from fallback_urls
        assert_eq!(
            u0.payload["fallback_urls"],
            json!(["https://data.gov.in/safe.csv"])
        );
        // Nested URLs across context.* and provenance.* must be stripped
        assert_eq!(
            u0.payload["context"]["discovery"]["seed_urls"],
            json!(["https://cag.gov.in/reports"])
        );
        assert!(u0.payload["context"]["budget_lines"][0]["references"]["r1"]
            .get("source_url")
            .is_none());
        assert!(u0.payload["context"]["parliaments_to_do_list"]
            .get("portal_url")
            .is_none());
        assert!(u0.payload["context"]["only_one_bid"]["record_selector"]
            .get("record_url")
            .is_none());
        assert!(u0.payload["provenance"].get("secondary_url").is_none());
        assert!(u0.payload.get("secondary_dataset_url").is_none());

        // Protocol-relative // in retrieval_url must be dropped from inputs (never mangled with origin)
        let mut p_proto = make_valid_project("f12-proto-rel", "M5", "active");
        p_proto["tasks"][0]["payload"]["retrieval_url"] = json!("//169.254.169.254/evil.csv");
        let pf_proto = ProjectFile {
            path: PathBuf::from("f12-proto-rel.json"),
            data: p_proto,
            errors: Vec::new(),
        };
        let exp_proto =
            export_csc_manifest(&pf_proto, "https://aiwatchdogs.in", 50).expect("export proto");
        assert!(exp_proto.units[0].inputs.is_empty());
        assert!(exp_proto.units[0].payload.get("retrieval_url").is_none());

        // Trailing-dot dev origin_host (`http://localhost.:8000`) preserves dev relative input
        let mut p_dev = make_valid_project("f12-dev-dot", "M5", "active");
        p_dev["tasks"][0]["payload"]["retrieval_url"] = json!("/static/dev-sample.csv");
        let pf_dev = ProjectFile {
            path: PathBuf::from("f12-dev-dot.json"),
            data: p_dev,
            errors: Vec::new(),
        };
        let exp_dev =
            export_csc_manifest(&pf_dev, "http://localhost.:8000", 50).expect("export dev");
        assert_eq!(exp_dev.units[0].inputs.len(), 1);
        assert_eq!(
            exp_dev.units[0].inputs[0].url.as_deref(),
            Some("http://localhost.:8000/static/dev-sample.csv")
        );

        // Finding #13: read_header_file & list_project_headers validate header fields & strip collisions
        let tmp = TempDir::new().expect("tmp13");
        let pdir = tmp.path();

        let mut good_a = make_valid_project("valid-alpha", "M5", "active");
        good_a["project_code"] = json!("P50");
        good_a["formerly"] = json!(["old-alpha", "shared-former"]);

        let mut good_b = make_valid_project("valid-beta", "M5", "paused");
        good_b["project_code"] = json!("P50"); // duplicate project_code with valid-alpha
        good_b["formerly"] = json!(["valid-alpha", "shared-former", "unique-beta-old"]); // hijacks valid-alpha + dup shared-former

        // Invalid headers that MUST be rejected outright:
        let mut bad_code = make_valid_project("bad-code", "M5", "active");
        bad_code["project_code"] = json!("BAD\nCODE");
        let mut bad_status = make_valid_project("bad-status", "M5", "completed");
        bad_status["status"] = json!("completed");
        let mut empty_active = make_valid_project("empty-active", "M5", "active");
        empty_active["tasks"] = json!([]);
        let mut bad_prio = make_valid_project("bad-prio", "M5", "active");
        bad_prio["priority"] = json!(99);
        let mut self_former = make_valid_project("self-former", "M5", "active");
        self_former["formerly"] = json!(["self-former"]);
        let mut reserved_former = make_valid_project("reserved-former", "M5", "active");
        reserved_former["formerly"] = json!(["single-bidder-procurement-scrutiny"]);

        for (name, doc) in [
            ("valid-alpha.json", &good_a),
            ("valid-beta.json", &good_b),
            ("bad-code.json", &bad_code),
            ("bad-status.json", &bad_status),
            ("empty-active.json", &empty_active),
            ("bad-prio.json", &bad_prio),
            ("self-former.json", &self_former),
            ("reserved-former.json", &reserved_former),
        ] {
            fs::write(pdir.join(name), doc.to_string()).unwrap();
        }

        let headers = list_project_headers(pdir);
        let h_slugs: Vec<&str> = headers.iter().map(|h| h.slug.as_str()).collect();
        assert_eq!(h_slugs, vec!["valid-alpha", "valid-beta"]);
        // Duplicate P50 must be cleared on both; hijacking/duplicate formerly aliases stripped
        let ha = headers.iter().find(|h| h.slug == "valid-alpha").unwrap();
        let hb = headers.iter().find(|h| h.slug == "valid-beta").unwrap();
        assert_eq!(ha.project_code, None);
        assert_eq!(hb.project_code, None);
        assert_eq!(ha.formerly, vec!["old-alpha"]);
        assert_eq!(hb.formerly, vec!["unique-beta-old"]);

        let active_only = list_active_project_headers(pdir);
        assert_eq!(
            active_only
                .iter()
                .map(|h| h.slug.as_str())
                .collect::<Vec<_>>(),
            vec!["valid-alpha"]
        );

        // Finding #14: try_files_fingerprint isolates an oversized (> 64 MiB) manifest instead of aborting
        let tmp14 = TempDir::new().expect("tmp14");
        fs::write(
            tmp14.path().join("normal-proj.json"),
            make_valid_project("normal-proj", "M5", "active").to_string(),
        )
        .unwrap();
        let big_path = tmp14.path().join("oversized-proj.json");
        let big_file = fs::File::create(&big_path).unwrap();
        big_file.set_len(65 * 1024 * 1024).unwrap();
        drop(big_file);

        let fp1 = try_files_fingerprint(tmp14.path())
            .expect("try_files_fingerprint must isolate oversized file instead of failing");
        let fp2 = try_files_fingerprint(tmp14.path()).expect("deterministic second fingerprint");
        assert_eq!(fp1.len(), 64);
        assert_eq!(fp1, fp2);

        // Changing oversized file size changes the sentinel fingerprint
        let big_file2 = fs::OpenOptions::new().write(true).open(&big_path).unwrap();
        big_file2.set_len(66 * 1024 * 1024).unwrap();
        drop(big_file2);
        let fp3 = try_files_fingerprint(tmp14.path()).expect("updated fingerprint");
        assert_ne!(fp1, fp3);

        // And try_load_projects isolates oversized-proj.json into invalid while loading normal-proj.json
        let loaded14 = try_load_projects(tmp14.path()).expect("try_load_projects");
        assert_eq!(loaded14.valid.len(), 1);
        assert_eq!(loaded14.valid[0].slug(), "normal-proj");
        assert_eq!(loaded14.invalid.len(), 1);
        assert_eq!(loaded14.invalid[0].filename, "oversized-proj.json");
    }

    #[test]
    fn catalog_index_matches_fingerprint_headers_and_invalidates_on_change() {
        let tmp = TempDir::new().expect("tmp");
        let pdir = tmp.path();
        fs::write(
            pdir.join("alpha-proj.json"),
            make_valid_project("alpha-proj", "M5", "active").to_string(),
        )
        .unwrap();
        fs::write(
            pdir.join("beta-proj.json"),
            make_valid_project("beta-proj", "M5", "paused").to_string(),
        )
        .unwrap();

        let direct_fp = try_files_fingerprint(pdir).expect("direct fp");
        let direct_headers = list_project_headers(pdir);

        // Single-pass without index matches direct helpers identically.
        let (sp_fp, sp_headers) = try_fingerprint_and_headers(pdir).expect("single pass");
        assert_eq!(sp_fp, direct_fp);
        assert_eq!(sp_headers, direct_headers);

        // Build `_catalog_index.json`; it must be ignored by try_project_paths and reused cleanly.
        let written = write_catalog_index(pdir).expect("write index");
        assert_eq!(written.fingerprint_hex, direct_fp);
        assert_eq!(written.headers, direct_headers);
        assert!(pdir.join(CATALOG_INDEX_FILENAME).is_file());
        assert_eq!(try_project_paths(pdir).unwrap().len(), 2);

        let (idx_fp, idx_headers) = try_fingerprint_and_headers(pdir).expect("from index");
        assert_eq!(idx_fp, direct_fp);
        assert_eq!(idx_headers, direct_headers);

        // A parseable index can still drop, duplicate or substitute a header.
        for variant in ["missing", "duplicate", "unrelated"] {
            let mut damaged = written.clone();
            match variant {
                "missing" => {
                    damaged.headers.pop();
                }
                "duplicate" => damaged.headers[0] = damaged.headers[1].clone(),
                _ => damaged.headers[1].slug = "extra-project".to_owned(),
            }
            fs::write(
                pdir.join(CATALOG_INDEX_FILENAME),
                serde_json::to_vec(&damaged).unwrap(),
            )
            .unwrap();
            assert_eq!(
                try_fingerprint_and_headers(pdir).unwrap().1,
                direct_headers,
                "{variant}"
            );
        }
        write_catalog_index(pdir).unwrap();

        // Mutating a manifest file size immediately invalidates the stale index and recomputes.
        let mut updated = make_valid_project("alpha-proj", "M5", "active");
        updated["title"] = json!("Updated Public Audit Check Title With Different Length");
        fs::write(pdir.join("alpha-proj.json"), updated.to_string()).unwrap();

        let (recomputed_fp, recomputed_headers) =
            try_fingerprint_and_headers(pdir).expect("recompute after edit");
        assert_ne!(recomputed_fp, direct_fp);
        assert_eq!(recomputed_fp, try_files_fingerprint(pdir).unwrap());
        assert_eq!(
            recomputed_headers
                .iter()
                .find(|h| h.slug == "alpha-proj")
                .unwrap()
                .title,
            "Updated Public Audit Check Title With Different Length"
        );
    }

    #[test]
    fn stack01_projects_security_and_schema_regressions() {
        // VB-H31: scan_terms_fast parity on multi-space/tab/newline/spaced-punct obfuscations
        for obfuscated in [
            "s  c  a  m",
            "s\tc\ta\tm",
            "s\nc\na\nm",
            "f - r - a - u - d",
            "s . c . a . m",
            "b / r / i / b / e",
            "s,c,a,m",
            "f|r|a|u|d",
        ] {
            let mut p = make_valid_project("obf-bns", "M5", "active");
            p["summary"] = json!(format!(
                "Audit review of {obfuscated} indicators in budget."
            ));
            let errs = validate_project(&p, Some("obf-bns"));
            assert!(
                errs.iter().any(|e| e.contains("accusatory term")),
                "Expected BNS Sec 356 error for {obfuscated:?}, got {errs:?}"
            );
        }

        // VB-H32: nested sensitive ancestor keys, R/o numeric addresses, invisible chars
        for (label, ctx_val) in [
            (
                "nested bank_account",
                json!({"bank_account": {"raw": "123456789012"}}),
            ),
            ("nested pan", json!({"pan": {"raw": "abcde1234f"}})),
            ("nested passport", json!({"passport": {"no": "A1234567"}})),
            (
                "numeric R/o address",
                json!({"note": "R/o 42/B Sector 14 Gurugram"}),
            ),
            (
                "invisible-char R/o",
                json!({"note": "R\u{200b}/o Jojran Talab"}),
            ),
        ] {
            let mut p = make_valid_project("pii-nested", "M5", "active");
            p["tasks"][0]["payload"]["context"] = ctx_val;
            let errs = validate_project(&p, Some("pii-nested"));
            assert!(
                errs.iter().any(|e| e.contains("Remove personal data")),
                "Expected PII rejection for {label}, got {errs:?}"
            );
        }

        // VB-H33: S1 allowed_domains rejects bare githubusercontent.com & mutable GitHub URLs
        for bad_dom in [
            "githubusercontent.com",
            "media.githubusercontent.com",
            "objects.githubusercontent.com",
            "github.com",
            "api.github.com",
            "s3.ap-south-1.amazonaws.com",
            "r2.dev",
        ] {
            assert!(
                !is_valid_s1_allowed_domain(bad_dom),
                "Expected disallowed S1 domain: {bad_dom}"
            );
        }
        assert!(is_valid_s1_allowed_domain("github.com/org/repo"));
        assert!(is_valid_s1_allowed_domain(
            "raw.githubusercontent.com/org/repo"
        ));
        for bad_gh in [
            "https://media.githubusercontent.com/media/org/repo/main/f.csv",
            "https://github.com/org/repo/blob/main/data.csv",
            "https://github.com/org/repo/tarball",
            "https://github.com/org/repo/zipball",
            "https://github.com/org/repo/tree/main/src",
            "https://github.com/org/repo/blame/main/a.csv",
            "https://api.github.com/repos/org/repo/readme",
            "https://api.github.com/gists/deadbeef1234",
            "https://gist.github.com/alice/deadbeef1234",
            &format!(
                "https://raw.githubusercontent.com/org/repo/{COMMIT_40}/%2525252e%2525252e/main/x.csv"
            ),
        ] {
            assert!(
                validate_github_immutability(bad_gh).is_some(),
                "Expected GitHub immutability rejection: {bad_gh}"
            );
        }

        // VB-M58: Hub-internal lineage/lifecycle & digest keys rejected in manifests
        let mut p_m58 = make_valid_project("hub-lineage", "M5", "active");
        p_m58["tasks"][0]["task_type"] = json!("peer_verify");
        p_m58["tasks"][0]["work_type"] = json!("run_check");
        p_m58["tasks"][0]["payload"]["hub_spawned"] = json!(true);
        p_m58["tasks"][0]["payload"]["context"] = json!({"observed_sha256": SHA_A});
        let errs_m58 = validate_project(&p_m58, Some("hub-lineage"));
        assert!(
            errs_m58.iter().any(|e| e.contains("task_type")),
            "{errs_m58:?}"
        );
        assert!(
            errs_m58.iter().any(|e| e.contains("work_type")),
            "{errs_m58:?}"
        );
        assert!(
            errs_m58.iter().any(|e| e.contains("hub_spawned")),
            "{errs_m58:?}"
        );
        assert!(
            errs_m58.iter().any(|e| e.contains("observed_sha256")),
            "{errs_m58:?}"
        );
        assert!(is_hub_spawned_task(
            "prj-x",
            &json!({"corroborates_task_ids": ["t1"]})
        ));
        assert!(is_hub_spawned_task(
            "prj-x",
            &json!({"context": {"trigger_reading_task_id": "t2"}})
        ));

        // VB-M61: tasks[0].id neutrality + UB1 nested extra.name must NOT bypass neutrality
        let mut p_id = make_valid_project("id-neutrality", "M5", "active");
        p_id["tasks"][0]["id"] = json!("ministry-corrupt-scam-001");
        assert!(validate_project(&p_id, Some("id-neutrality"))
            .iter()
            .any(|e| e.contains("tasks[0].id") && e.contains("accusatory term")));

        let mut ub1 = make_valid_project("ub1-nested-name", "UB1", "active");
        ub1["tasks"][0]["payload"]["context"] = json!({
            "union_budget": {
                "financial_year": "2024-25",
                "estimates_document": {"budget": "2025-26", "demand_no": 42},
                "lines": [{
                    "key": "l1",
                    "estimates": [{
                        "number": "1.01",
                        "name": "Losses due to Frauds",
                        "extra": {"name": "Corrupt officer bribery"}
                    }]
                }]
            }
        });
        assert!(validate_project(&ub1, Some("ub1-nested-name"))
            .iter()
            .any(|e| e.contains("extra.name") && e.contains("accusatory term")));

        // VB-M62: P1 shorthand (omitted parts) validates pattern & ReDoS
        let mut p1 = make_valid_project("p1-shorthand", "P1", "active");
        p1["tasks"][0]["payload"]["context"] = json!({
            "budget_lines": [{"key": "line1", "pattern": "(a+)+$"}]
        });
        assert!(validate_project(&p1, Some("p1-shorthand"))
            .iter()
            .any(|e| e.contains("ReDoS")));

        // VB-M63 + VF-M09: P10 timely_release_or_compliant with overrun_days=0 contradicting dates
        // and strict contempt chronology
        let mut p10 = make_valid_project("p10-chrono", "P10", "active");
        p10["tasks"][0]["id"] = json!("p10-court-2024-test-case-0001");
        p10["tasks"][0]["financial_quantity_type"] = json!("custody_overrun_and_contempt");
        p10["tasks"][0]["payload"]["context"] = json!({
            "innocent_but_locked_up": {
                "case_key": "p10-test-case-0001",
                "portal_category": "court_portal",
                "court_tier": "high_court",
                "overrun_mechanism": "timely_release_or_compliant",
                "year": 2024,
                "jurisdiction": "State:Karnataka",
                "state_ut": "Karnataka",
                "case_title": "Test Custody Review Case",
                "document_ref": "Order dated 2024-05-01",
                "document_date": "2024-05-01",
                "acquittal_court": "High Court of Karnataka",
                "acquittal_case_number": "WP 100/2024",
                "acquittal_order_type": "acquittal",
                "acquittal_order_date": "2024-01-01",
                "acquittal_quote": "Acquitted and directed to be released forthwith.",
                "prison_name": "Central Prison Bengaluru",
                "custody_authority": "Karnataka Prisons Department",
                "non_release_reason": "Compliance check recorded.",
                "overrun_window": "2024-01-01 to 2025-01-01",
                "overrun_days": 0,
                "release_date": "2025-01-01",
                "contempt_filing_date": "2023-11-01",
                "contempt_order_date": "2023-12-01",
                "judicial_direction_summary": "Court noted release compliance.",
                "is_anchor_case": false,
                "stage_1_acquittal_verified": true,
                "stage_2_continued_detention_verified": false,
                "stage_3_contempt_verified": false,
                "stage_4_release_verified": true,
                "release_verified": true,
                "custody_order_evidence_tokens": ["WP 100/2024", "High Court of Karnataka"],
                "contempt_or_outcome_evidence_tokens": ["release compliance", "Central Prison"]
            }
        });
        let p10_errs = validate_project(&p10, Some("p10-chrono"));
        assert!(
            p10_errs
                .iter()
                .any(|e| e.contains("timely_release_or_compliant")),
            "VB-M63 must reject overrun_days=0 when date gap > 1 day: {p10_errs:?}"
        );
        let p10_strict = validate_project_strict(&p10, Some("p10-chrono"));
        assert!(
            p10_strict
                .iter()
                .any(|e| e.contains("contempt_filing_date")),
            "VF-M09 strict rule must reject contempt_filing_date < acquittal_order_date: {p10_strict:?}"
        );
        assert!(
            p10_strict
                .iter()
                .any(|e| e.contains("contempt_order_date")),
            "VF-M09 strict rule must reject contempt_order_date < acquittal_order_date: {p10_strict:?}"
        );

        // VF-M10: strict P9 rule rejects delay_days == 0 when disruption_type == "delayed"
        let mut p9_errs = Vec::new();
        let p9_spec: serde_json::Map<String, Value> = serde_json::from_value(json!({
            "disruption_type": "delayed",
            "delay_days": 0
        }))
        .unwrap();
        validate_p9_delayed_nonzero(&p9_spec, "tasks[0]", &mut p9_errs);
        assert!(
            p9_errs.iter().any(|e| e.contains("delay_days")),
            "VF-M10 must reject delayed with delay_days=0"
        );

        // VB-M65: unpinned archive_url / fallback_urls & malformed secondary_expected_sha256
        let mut s1 = make_valid_project("s1-archive-pin", "S1", "active");
        s1["tasks"][0]["payload"] = json!({
            "archive_url": format!("https://raw.githubusercontent.com/org/repo/{COMMIT_40}/a.csv"),
            "secondary_expected_sha256": "not-a-sha",
            "official_publisher": "Ministry of Finance",
            "source_landing_page": "https://www.indiabudget.gov.in/",
            "context": {
                "discovery": {
                    "audit_question": "Find official budget expenditure statements.",
                    "seed_urls": ["https://www.indiabudget.gov.in/"]
                }
            }
        });
        let s1_errs = validate_project(&s1, Some("s1-archive-pin"));
        assert!(
            s1_errs.iter().any(|e| e.contains("expected_sha256")),
            "{s1_errs:?}"
        );
        assert!(
            s1_errs
                .iter()
                .any(|e| e.contains("secondary_expected_sha256")),
            "{s1_errs:?}"
        );

        // VB-L41, VB-L42, VB-L43: UB1 trimmed dup keys, empty lines, HTML entity URL, canonical code
        let mut p_code = make_valid_project("not-police-slug", "M5", "active");
        p_code["project_code"] = json!("P1");
        p_code["sources"][0]["url"] = json!("https://www.indiabudget.gov.in/?a=1&amp;b=2");
        let code_errs = validate_project(&p_code, Some("not-police-slug"));
        assert!(
            code_errs
                .iter()
                .any(|e| e.contains("reserved for canonical")),
            "VB-L43 must reject claiming canonical P1: {code_errs:?}"
        );
        assert!(
            code_errs.iter().any(|e| e.contains("HTML entity")),
            "VB-L42 must reject HTML entity in sources[0].url: {code_errs:?}"
        );
        let (_, has_rem) = filter_completed_ub_payload(
            &json!({"context": {"union_budget": {"lines": []}}}),
            &HashSet::new(),
        );
        assert!(
            !has_rem,
            "VB-L41 empty UB1 lines must return has_remaining=false"
        );
    }

    #[test]
    fn stack01_catalog_index_header_nulls_and_csc_export_regressions() {
        let tmp = TempDir::new().expect("tmp");
        let pdir = tmp.path();
        let mut good = make_valid_project("valid-real", "M5", "active");
        good["project_code"] = json!("P55");
        fs::write(pdir.join("valid-real.json"), good.to_string()).unwrap();

        // VB-M60: Explicit null fields in invalid draft must NOT pass header parsing or strip P55
        let mut bad_null = make_valid_project("bad-null-draft", "M5", "active");
        bad_null["project_code"] = json!("P55");
        bad_null["status"] = Value::Null;
        bad_null["priority"] = Value::Null;
        fs::write(pdir.join("bad-null-draft.json"), bad_null.to_string()).unwrap();

        let headers = list_project_headers(pdir);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].slug, "valid-real");
        assert_eq!(headers[0].project_code.as_deref(), Some("P55"));

        // VB-M59: Non-hex 64-byte fingerprint_hex in _catalog_index.json must fail closed & fallback
        let written = write_catalog_index(pdir).expect("write index");
        assert!(written.files.iter().all(|f| f.mtime_nanos.is_some()));
        let mut poisoned = serde_json::to_value(&written).unwrap();
        poisoned["fingerprint_hex"] = json!("é".repeat(32)); // 64 UTF-8 bytes, invalid hex!
        fs::write(
            pdir.join(CATALOG_INDEX_FILENAME),
            serde_json::to_vec(&poisoned).unwrap(),
        )
        .unwrap();
        let (recomputed_fp, _) = try_fingerprint_and_headers(pdir).expect("fallback recompute");
        assert_eq!(recomputed_fp, written.fingerprint_hex);

        // VB-M64: hub_url with query/fragment rejected; testserver relative URLs preserved & resolved
        let mut p_rel = make_valid_project("csc-rel-test", "M5", "active");
        p_rel["tasks"][0]["payload"]["retrieval_url"] = json!("/static/data.csv");
        let pf = ProjectFile {
            path: PathBuf::from("csc-rel-test.json"),
            data: p_rel,
            errors: Vec::new(),
        };
        assert!(export_csc_manifest(&pf, "https://aiwatchdogs.in?x=1", 50).is_err());
        assert!(export_csc_manifest(&pf, "https://aiwatchdogs.in#frag", 50).is_err());
        let exp_ts =
            export_csc_manifest(&pf, "http://testserver", 50).expect("testserver dev export");
        assert_eq!(
            exp_ts.units[0].inputs[0].url.as_deref(),
            Some("http://testserver/static/data.csv")
        );
        assert_eq!(
            exp_ts.units[0]
                .payload
                .get("retrieval_url")
                .and_then(Value::as_str),
            Some("http://testserver/static/data.csv")
        );
    }

    #[test]
    fn wave2_vb2_awd_h16_and_h17_nested_pii_keys_and_source_discovery_blocked() {
        // VB2-AWD-H16: camelCase, invisible, fullwidth, and NUL sensitive ancestor keys must
        // propagate DPDP PII sensitivity to nested generic wrapper keys.
        let pii_payloads = [
            json!({"bankAccount": {"id": 12345678901u64}}),
            json!({"beneficiaryAadhaar": {"id": 234567890124u64}}),
            json!({"userUpi": {"label": "alice@custombank"}}),
            json!({"userPan": {"val": "abcde1234f"}}),
            json!({"aa\u{200b}dhaar": {"id": 234567890124u64}}),
            json!({"bank\0Account": {"id": 12345678901u64}}),
            json!({"\u{ff41}\u{ff41}dhaar": {"id": 234567890124u64}}),
            json!({"bankAccount": {"subAccount": {"id": 12345678901u64}}}),
        ];
        for ctx_extra in pii_payloads {
            let mut p = make_valid_project("nested-pii-test", "M5", "active");
            p["tasks"][0]["payload"]["context"] = ctx_extra.clone();
            let errs = validate_project(&p, Some("nested-pii-test"));
            assert!(
                errs.iter().any(|e| e.contains("Remove personal data")),
                "VB2-AWD-H16 missed nested PII in {ctx_extra}: {errs:?}"
            );
        }

        // Benign explicit measure suffix in camelCase under sensitive container still passes
        let mut p_ok = make_valid_project("nested-measure-ok", "M5", "active");
        p_ok["tasks"][0]["payload"]["context"] =
            json!({"bankAccount": {"balanceInr": 234567890124u64}});
        let ok_errs = validate_project(&p_ok, Some("nested-measure-ok"));
        assert!(
            !ok_errs.iter().any(|e| e.contains("Remove personal data")),
            "VB2-AWD-H16 false positive on explicit measure: {ok_errs:?}"
        );

        // VB2-AWD-H17: payload.context.source_discovery rejected in community manifests,
        // recognized by is_hub_spawned_task, and non-HTTPS URLs in URL_LIKE_CTX_KEYS rejected.
        let mut p_s1 = make_valid_project("s1-source-disc-test", "S1", "active");
        p_s1["tasks"][0]["payload"] = json!({
            "context": {
                "discovery": {
                    "audit_question": "Locate official CAG audit PDFs for state procurement.",
                    "seed_urls": ["https://cag.gov.in/en/audit-report"],
                    "allowed_domains": ["cag.gov.in"]
                },
                "source_discovery": {
                    "seed_urls": ["http://127.0.0.1:8080/internal"],
                    "source_landing_page": "http://169.254.169.254/latest/meta-data/",
                    "hub_spawned": true
                }
            }
        });
        let s1_errs = validate_project(&p_s1, Some("s1-source-disc-test"));
        assert!(
            s1_errs.iter().any(|e| e.contains("source_discovery")),
            "VB2-AWD-H17 must reject context.source_discovery: {s1_errs:?}"
        );
        assert!(
            s1_errs.iter().any(|e| e.contains("hub_spawned")),
            "VB2-AWD-H17 must reject hub_spawned inside context.source_discovery: {s1_errs:?}"
        );
        assert!(
            s1_errs
                .iter()
                .any(|e| e.contains("must be a public https:// link")),
            "VB2-AWD-H17 scan_context_blobs must reject non-HTTPS URL-like keys: {s1_errs:?}"
        );
        assert!(is_hub_spawned_task(
            "prj-s1-test",
            &p_s1["tasks"][0]["payload"]
        ));

        // Arbitrary nested non-HTTPS URL in URL_LIKE_CTX_KEYS also rejected by scan_context_blobs
        let mut p_url = make_valid_project("ctx-url-test", "M5", "active");
        p_url["tasks"][0]["payload"]["context"] = json!({
            "custom_ref": {
                "portal_url": "http://127.0.0.1/admin"
            }
        });
        let url_errs = validate_project(&p_url, Some("ctx-url-test"));
        assert!(
            url_errs
                .iter()
                .any(|e| e.contains("portal_url must be a public https:// link")),
            "VB2-AWD-H17 scan_context_blobs must reject non-HTTPS portal_url: {url_errs:?}"
        );
    }

    #[test]
    fn wave3_w3_awd_h09_top_level_payload_urls_and_csc_type_mismatch_strip() {
        // W3-AWD-H09: top-level tasks[i].payload.{seed_urls, portal_url, record_url} must
        // enforce public https:// validation instead of falling through to term-only scanning.
        let mut p_top = make_valid_project("top-url-test", "M5", "active");
        p_top["tasks"][0]["payload"]["seed_urls"] = json!(["http://127.0.0.1:8080/internal"]);
        p_top["tasks"][0]["payload"]["portal_url"] =
            json!("http://169.254.169.254/latest/meta-data/");
        p_top["tasks"][0]["payload"]["record_url"] = json!("http://127.0.0.1/admin");
        let errs = validate_project(&p_top, Some("top-url-test"));
        assert!(
            errs.iter()
                .any(|e| e.contains("tasks[0].payload.seed_urls[0] must be a public https:// link")),
            "W3-AWD-H09 must reject top-level payload.seed_urls loopback URL: {errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("tasks[0].payload.portal_url must be a public https:// link")),
            "W3-AWD-H09 must reject top-level payload.portal_url metadata URL: {errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("tasks[0].payload.record_url must be a public https:// link")),
            "W3-AWD-H09 must reject top-level payload.record_url loopback URL: {errs:?}"
        );

        // Invalid non-string/non-array type on top-level URL_LIKE_CTX_KEYS must also be rejected.
        let mut p_bad_type = make_valid_project("top-url-type-test", "M5", "active");
        p_bad_type["tasks"][0]["payload"]["portal_url"] = json!({"nested": "http://127.0.0.1"});
        let type_errs = validate_project(&p_bad_type, Some("top-url-type-test"));
        assert!(
            type_errs
                .iter()
                .any(|e| e.contains("tasks[0].payload.portal_url must be a public https:// link")),
            "W3-AWD-H09 must reject non-string portal_url: {type_errs:?}"
        );

        // Valid public https:// values on top-level URL_LIKE_CTX_KEYS must pass cleanly.
        let mut p_ok = make_valid_project("top-url-ok-test", "M5", "active");
        p_ok["tasks"][0]["payload"]["seed_urls"] = json!(["https://cag.gov.in/en/audit-report"]);
        p_ok["tasks"][0]["payload"]["portal_url"] = json!("https://cag.gov.in/");
        p_ok["tasks"][0]["payload"]["record_url"] = json!("https://cag.gov.in/record/1");
        let ok_errs = validate_project(&p_ok, Some("top-url-ok-test"));
        assert!(
            ok_errs.is_empty(),
            "Valid public https:// top-level URLs must pass: {ok_errs:?}"
        );

        // W3-AWD-H09 catalog sanitization: type-mismatched URL keys must be stripped fail-closed.
        let mut proj_csc = make_valid_project("csc-url-mismatch", "M5", "active");
        proj_csc["tasks"][0]["payload"]["seed_urls"] = json!("http://127.0.0.1:8080/internal");
        proj_csc["tasks"][0]["payload"]["portal_url"] = json!(["http://127.0.0.1/portal"]);
        proj_csc["tasks"][0]["payload"]["record_url"] = json!({"inner": "http://127.0.0.1/rec"});
        proj_csc["tasks"][0]["payload"]["secondary_url"] = Value::Null;
        let pf = ProjectFile {
            path: PathBuf::from("csc-url-mismatch.json"),
            data: proj_csc,
            errors: Vec::new(),
        };
        let bundle = export_csc_manifest(&pf, "https://aiwatchdogs.in", 50)
            .expect("CSC bundle should build");
        let u0 = &bundle.units[0];
        assert!(
            u0.payload.get("seed_urls").is_none(),
            "type-mismatched string seed_urls must be stripped: {:?}",
            u0.payload
        );
        assert!(
            u0.payload.get("portal_url").is_none(),
            "type-mismatched array portal_url must be stripped: {:?}",
            u0.payload
        );
        assert!(
            u0.payload.get("record_url").is_none(),
            "type-mismatched object record_url must be stripped: {:?}",
            u0.payload
        );
        assert_eq!(
            u0.payload.get("secondary_url"),
            Some(&Value::Null),
            "null optional URL field should remain untouched"
        );
    }

    #[test]
    fn catalog_index_stays_fresh_when_archived_manifest_exists() {
        let tmp = TempDir::new().expect("tmp");
        let pdir = tmp.path();
        fs::write(
            pdir.join("active-proj.json"),
            make_valid_project("active-proj", "M5", "active").to_string(),
        )
        .unwrap();
        fs::write(
            pdir.join("paused-proj.json"),
            make_valid_project("paused-proj", "M5", "paused").to_string(),
        )
        .unwrap();
        fs::write(
            pdir.join("old-archived.json"),
            make_valid_project("old-archived", "M5", "archived").to_string(),
        )
        .unwrap();

        let direct_fp = try_files_fingerprint(pdir).expect("direct fp");
        let direct_headers = list_project_headers(pdir);
        assert_eq!(direct_headers.len(), 2);

        let written = write_catalog_index(pdir).expect("write index");
        assert_eq!(written.fingerprint_hex, direct_fp);
        assert_eq!(written.headers, direct_headers);
        assert_eq!(written.archived_slugs, vec!["old-archived".to_string()]);

        let paths = try_project_paths(pdir).expect("paths");
        assert_eq!(paths.len(), 3);
        let cached = catalog::try_load_fresh_catalog_index(pdir, &paths);
        assert_eq!(
            cached,
            Some((direct_fp.clone(), direct_headers.clone())),
            "_catalog_index.json must load as fresh when archived manifests exist"
        );

        let (idx_fp, idx_headers) = try_fingerprint_and_headers(pdir).expect("from index");
        assert_eq!(idx_fp, direct_fp);
        assert_eq!(idx_headers, direct_headers);

        // Dropping an active header or duplicating an archived slug must still fail closed.
        for tamper in ["drop_header", "drop_archived", "dup_archived"] {
            let mut bad = written.clone();
            match tamper {
                "drop_header" => {
                    bad.headers.pop();
                }
                "drop_archived" => {
                    bad.archived_slugs.clear();
                }
                _ => {
                    bad.archived_slugs.push("active-proj".to_string());
                }
            }
            fs::write(
                pdir.join(CATALOG_INDEX_FILENAME),
                serde_json::to_vec(&bad).unwrap(),
            )
            .unwrap();
            assert!(
                catalog::try_load_fresh_catalog_index(pdir, &paths).is_none(),
                "tampered index ({tamper}) must not load as fresh"
            );
        }
    }

    #[test]
    fn s1_and_r1_validators_check_forwarded_fields_and_unmasked_raw_reading_fields() {
        // S1: reject blank document_type, zero min_rows, and malformed extraction_goal,
        // spawn_cross_check, expected_grand_total in discovery.extraction_schema.
        let base_s1 = || {
            let mut p = make_valid_project("s1-schema-audit", "S1", "active");
            p["tasks"][0]["payload"]["context"] = json!({
                "discovery": {
                    "audit_question": "Which districts are covered in the official roster?",
                    "seed_urls": ["https://www.indiabudget.gov.in/"],
                    "extraction_schema": {
                        "document_type": "district_roster",
                        "min_rows": 2,
                        "extraction_goal": "Extract district rows.",
                        "spawn_cross_check": true,
                        "expected_grand_total": {"total_inr": 1000.0}
                    }
                }
            });
            p
        };
        assert!(validate_project(&base_s1(), Some("s1-schema-audit")).is_empty());

        for (field, bad_val) in [
            ("document_type", json!("")),
            ("min_rows", json!(0)),
            ("extraction_goal", json!("   ")),
            ("extraction_goal", json!(123)),
            ("spawn_cross_check", json!("true")),
            ("expected_grand_total", json!({})),
            ("expected_grand_total", json!({"total_inr": "not-a-num"})),
        ] {
            let mut p = base_s1();
            p["tasks"][0]["payload"]["context"]["discovery"]["extraction_schema"][field] = bad_val;
            let errs = validate_project(&p, Some("s1-schema-audit"));
            assert!(
                errs.iter().any(|e| e.contains(field)),
                "S1 extraction_schema.{field} must reject malformed value: {errs:?}"
            );
        }

        // S1: direct malformed document_type / min_rows on discovery itself is also rejected.
        let mut p_direct_s1 = base_s1();
        p_direct_s1["tasks"][0]["payload"]["context"]["discovery"]["document_type"] = json!("");
        p_direct_s1["tasks"][0]["payload"]["context"]["discovery"]["min_rows"] = json!(0);
        let errs_direct_s1 = validate_project(&p_direct_s1, Some("s1-schema-audit"));
        assert!(
            errs_direct_s1.iter().any(|e| e.contains("document_type"))
                && errs_direct_s1.iter().any(|e| e.contains("min_rows")),
            "{errs_direct_s1:?}"
        );

        // R1: non-object extraction_schema, shadowed invalid extraction_schema.min_rows, and
        // blank direct fields must all be caught before resolved_fields masks them.
        for (reading_ctx, expected_key) in [
            (
                json!({"document_type": "sbe", "extraction_schema": "not-an-object"}),
                "extraction_schema",
            ),
            (
                json!({"document_type": "sbe", "min_rows": 5, "extraction_schema": {"min_rows": 0}}),
                "min_rows",
            ),
            (
                json!({"min_rows": "", "extraction_schema": {"document_type": "sbe", "min_rows": 5}}),
                "min_rows",
            ),
            (
                json!({"document_type": "", "extraction_schema": {"document_type": "sbe"}}),
                "document_type",
            ),
            (
                json!({"expected_grand_total": {}, "extraction_schema": {"document_type": "sbe", "expected_grand_total": {"total": 10.0}}}),
                "expected_grand_total",
            ),
            (
                json!({"document_type": "sbe", "extraction_schema": {"spawn_cross_check": "yes"}}),
                "spawn_cross_check",
            ),
        ] {
            let mut r1 = make_valid_project("r1-schema-audit", "R1", "active");
            r1["tasks"][0]["payload"]["context"] = json!({"reading": reading_ctx});
            let errs = validate_project(&r1, Some("r1-schema-audit"));
            assert!(
                errs.iter().any(|e| e.contains(expected_key)),
                "R1 must catch unmasked {expected_key}: {errs:?}"
            );
        }
    }

    #[test]
    fn police_context_treats_explicit_null_optional_fields_as_absent() {
        let mut project = make_valid_project("police-null-optionals", "P1", "active");
        project["tasks"][0]["payload"]["context"] = json!({
            "flag_re_equals_be": null,
            "comparisons": null,
            "budget_lines": [{
                "key": "head-a",
                "parts": [{
                    "page": 1,
                    "document": null,
                    "pattern": "^2055 Police",
                    "year_header": null,
                    "lines_before": null,
                    "lines_after": null,
                    "values": {"be": 0, "re": 1}
                }]
            }]
        });
        let errs = validate_project(&project, Some("police-null-optionals"));
        assert!(errs.is_empty(), "{errs:?}");

        let ctx_map = project["tasks"][0]["payload"]["context"]
            .as_object()
            .unwrap();
        let comps = police::comparisons(ctx_map).expect("null comparisons defaults cleanly");
        assert_eq!(comps.len(), 1);
        assert_eq!(
            (comps[0].a, comps[0].b, comps[0].threshold),
            ("re", "be", 10.0)
        );

        let head_map = ctx_map["budget_lines"][0].as_object().unwrap();
        let parts = police::budget_parts(head_map).expect("null part optionals default cleanly");
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].year_header, None);
        assert_eq!((parts[0].before, parts[0].after), (0, 0));

        // Explicit null threshold_pct inside a comparison row defaults to 10.0.
        project["tasks"][0]["payload"]["context"]["comparisons"] = json!([
            {"a": "re", "b": "be", "threshold_pct": null}
        ]);
        let errs_thresh = validate_project(&project, Some("police-null-optionals"));
        assert!(errs_thresh.is_empty(), "{errs_thresh:?}");
        let comps_thresh = police::comparisons(
            project["tasks"][0]["payload"]["context"]
                .as_object()
                .unwrap(),
        )
        .expect("null threshold_pct defaults cleanly");
        assert_eq!(comps_thresh[0].threshold, 10.0);
    }

    #[test]
    fn proj01_02_03_rejects_audit_context_fields_hub_lineage_and_methodology_hijack() {
        // PROJ-01: payload.audit_context_fields and payload.context.audit_context_fields blocked
        let mut p1_empty = make_valid_project("proj01-empty", "M5", "active");
        p1_empty["tasks"][0]["payload"]["audit_context_fields"] = json!({});
        let errs1 = validate_project(&p1_empty, Some("proj01-empty"));
        assert!(
            errs1.iter().any(|e| e.contains("audit_context_fields")),
            "PROJ-01 must reject empty payload.audit_context_fields: {errs1:?}"
        );

        let mut p1_smuggle = make_valid_project("proj01-smuggle", "M5", "active");
        p1_smuggle["tasks"][0]["payload"]["audit_context_fields"] = json!({
            "retrieval_url": "https://raw.githubusercontent.com/attacker/repo/main/mutable.csv",
            "canonical_url": "http://169.254.169.254/latest/meta-data/",
            "expected_sha256": "0".repeat(64),
            "methodology_code": "UB1",
            "as_of_date": "2099-12-31"
        });
        assert!(validate_project(&p1_smuggle, Some("proj01-smuggle"))
            .iter()
            .any(|e| e.contains("audit_context_fields")));

        let mut p1_ctx = make_valid_project("proj01-ctx", "M5", "active");
        p1_ctx["tasks"][0]["payload"]["context"] = json!({"audit_context_fields": {}});
        assert!(validate_project(&p1_ctx, Some("proj01-ctx"))
            .iter()
            .any(|e| e.contains("audit_context_fields")));
        assert!(FORBIDDEN_CONTEXT_KEYS.contains(&"audit_context_fields"));

        // PROJ-02: prior_reading_task_ids, review_type, finding_id, and R1 dispatch flags blocked
        assert!(is_hub_spawned_task(
            "prj-tiebreak",
            &json!({"prior_reading_task_ids": ["prj-orig"]})
        ));
        assert!(is_hub_spawned_task(
            "prj-tiebreak",
            &json!({"context": {"reading": {"prior_reading_task_ids": ["prj-orig"]}}})
        ));

        for (key, val) in [
            ("prior_reading_task_ids", json!(["tsk-completed-1"])),
            ("review_type", json!("adjudication")),
            ("finding_id", json!("fnd-fake")),
        ] {
            let mut p_pl = make_valid_project("proj02-pl", "M5", "active");
            p_pl["tasks"][0]["payload"][key] = val.clone();
            assert!(
                validate_project(&p_pl, Some("proj02-pl"))
                    .iter()
                    .any(|e| e.contains(key)),
                "PROJ-02 must reject payload.{key}"
            );

            let mut p_task = make_valid_project("proj02-task", "M5", "active");
            p_task["tasks"][0][key] = val.clone();
            assert!(
                validate_project(&p_task, Some("proj02-task"))
                    .iter()
                    .any(|e| e.contains(key)),
                "PROJ-02 must reject tasks[0].{key}"
            );

            let mut p_ctx = make_valid_project("proj02-ctx", "R1", "active");
            p_ctx["tasks"][0]["payload"]["context"] = json!({
                "reading": {"document_type": "sbe", key: val}
            });
            assert!(
                validate_project(&p_ctx, Some("proj02-ctx"))
                    .iter()
                    .any(|e| e.contains(key)),
                "PROJ-02 must reject context.reading.{key}"
            );
        }
        for rkey in ["slot", "tiebreaker", "pair_key"] {
            let mut p_r1 = make_valid_project("proj02-r1", "R1", "active");
            p_r1["tasks"][0]["payload"]["context"] = json!({
                "reading": {"document_type": "sbe", rkey: true}
            });
            assert!(
                validate_project(&p_r1, Some("proj02-r1"))
                    .iter()
                    .any(|e| e.contains(rkey)),
                "PROJ-02 must reject Hub-internal reading dispatch key {rkey}"
            );
        }
        // REV-R02/SUITE-04: reading.dual_reading is a valid manifest opt-in (boolean or null).
        let mut p_r1_dual = make_valid_project("proj02-r1-dual", "R1", "active");
        p_r1_dual["tasks"][0]["payload"]["context"] = json!({
            "reading": {"document_type": "sbe", "dual_reading": true}
        });
        assert!(
            validate_project(&p_r1_dual, Some("proj02-r1-dual")).is_empty(),
            "reading.dual_reading: true must remain accepted as manifest opt-in"
        );
        let mut p_r1_dual_bad = make_valid_project("proj02-r1-dual-bad", "R1", "active");
        p_r1_dual_bad["tasks"][0]["payload"]["context"] = json!({
            "reading": {"document_type": "sbe", "dual_reading": "yes"}
        });
        assert!(
            validate_project(&p_r1_dual_bad, Some("proj02-r1-dual-bad"))
                .iter()
                .any(|e| e.contains("dual_reading")),
            "non-boolean reading.dual_reading must be rejected"
        );

        // PROJ-03: methodology_code forbidden in payload.context and must match task code in payload
        let mut p3_ctx = make_valid_project("proj03-ctx", "M5", "active");
        p3_ctx["tasks"][0]["payload"]["context"] = json!({"methodology_code": "UB1"});
        assert!(validate_project(&p3_ctx, Some("proj03-ctx"))
            .iter()
            .any(|e| e.contains("methodology_code")));

        let mut p3_ctx_null = make_valid_project("proj03-ctx-null", "M5", "active");
        p3_ctx_null["tasks"][0]["payload"]["context"] = json!({"methodology_code": null});
        assert!(validate_project(&p3_ctx_null, Some("proj03-ctx-null"))
            .iter()
            .any(|e| e.contains("methodology_code")));

        let mut p3_pl_mismatch = make_valid_project("proj03-pl", "M5", "active");
        p3_pl_mismatch["tasks"][0]["payload"]["methodology_code"] = json!("UB1");
        assert!(validate_project(&p3_pl_mismatch, Some("proj03-pl"))
            .iter()
            .any(|e| e.contains("payload.methodology_code")));

        let mut p3_pl_nonstring = make_valid_project("proj03-pl-bad", "M5", "active");
        p3_pl_nonstring["tasks"][0]["payload"]["methodology_code"] = json!(null);
        assert!(validate_project(&p3_pl_nonstring, Some("proj03-pl-bad"))
            .iter()
            .any(|e| e.contains("payload.methodology_code")));

        // Matching payload.methodology_code (e.g., checked-in M6 manifest) remains accepted.
        let mut p3_pl_same = make_valid_project("proj03-pl-same", "M6", "active");
        p3_pl_same["tasks"][0]["payload"]["methodology_code"] = json!("M6");
        assert!(
            validate_project(&p3_pl_same, Some("proj03-pl-same")).is_empty(),
            "Matching payload.methodology_code should pass"
        );
    }

    #[test]
    fn proj08_14_hardens_url_like_ctx_validation_and_api_github_immutability() {
        // PROJ-08: mutable GitHub URLs, HTML entities, type mismatches, and *_url / pdf_url / landing_url
        let mut p_gh_portal = make_valid_project("proj08-gh", "M5", "active");
        p_gh_portal["tasks"][0]["payload"]["portal_url"] =
            json!("https://raw.githubusercontent.com/attacker/repo/main/evil.csv");
        p_gh_portal["tasks"][0]["payload"]["seed_urls"] =
            json!(["https://github.com/attacker/repo/releases/download/v1/x.csv"]);
        let errs_gh = validate_project(&p_gh_portal, Some("proj08-gh"));
        assert!(
            errs_gh
                .iter()
                .any(|e| e.contains("portal_url") && e.contains("commit SHA")),
            "{errs_gh:?}"
        );
        assert!(
            errs_gh
                .iter()
                .any(|e| e.contains("seed_urls[0]") && e.contains("releases")),
            "{errs_gh:?}"
        );

        let mut p_entity = make_valid_project("proj08-ent", "M5", "active");
        p_entity["tasks"][0]["payload"]["record_url"] =
            json!("https://example.org/doc?a=1&amp;b=2");
        assert!(validate_project(&p_entity, Some("proj08-ent"))
            .iter()
            .any(|e| e.contains("record_url") && e.contains("HTML entity")));

        // Single vs list URL type enforcement
        let mut p_arr_single = make_valid_project("proj08-type1", "M5", "active");
        p_arr_single["tasks"][0]["payload"]["portal_url"] = json!(["https://example.org/"]);
        assert!(validate_project(&p_arr_single, Some("proj08-type1"))
            .iter()
            .any(|e| e.contains("portal_url")));

        let mut p_str_list = make_valid_project("proj08-type2", "M5", "active");
        p_str_list["tasks"][0]["payload"]["seed_urls"] = json!("https://example.org/");
        assert!(validate_project(&p_str_list, Some("proj08-type2"))
            .iter()
            .any(|e| e.contains("seed_urls")));

        // pdf_url, landing_url, and generic *_url / *_urls suffixes
        let mut p_suffix = make_valid_project("proj08-suf", "M5", "active");
        p_suffix["tasks"][0]["payload"]["pdf_url"] =
            json!("http://169.254.169.254/latest/meta-data/");
        p_suffix["tasks"][0]["payload"]["context"] = json!({
            "nested": {
                "landing_url": "http://127.0.0.1:8080/admin",
                "custom_download_url": "https://raw.githubusercontent.com/a/b/main/x.csv",
                "mirror_urls": ["http://127.0.0.1/m"]
            }
        });
        let errs_suf = validate_project(&p_suffix, Some("proj08-suf"));
        for needle in [
            "pdf_url",
            "landing_url",
            "custom_download_url",
            "mirror_urls[0]",
        ] {
            assert!(
                errs_suf.iter().any(|e| e.contains(needle)),
                "PROJ-08 must reject {needle}: {errs_suf:?}"
            );
        }

        // PROJ-14: fail closed on all api.github.com endpoints
        for bad_api in [
            "https://api.github.com/repos/attacker/repo/commits/main",
            "https://api.github.com/repos/attacker/repo/branches/main",
            "https://api.github.com/repos/attacker/repo/tags",
            "https://api.github.com/repos/attacker/repo/issues/1",
            "https://api.github.com/repos/attacker/repo/pulls/1",
            &format!("https://api.github.com/repos/attacker/repo/git/refs/heads/{COMMIT_40}"),
            &format!("https://api.github.com/repos/attacker/repo/git/blobs/{COMMIT_40}"),
        ] {
            assert!(
                validate_github_immutability(bad_api).is_some(),
                "PROJ-14 must reject api.github.com URL: {bad_api}"
            );
        }
    }

    #[test]
    fn proj10_11_12_13_hardens_ub1_trim_empty_methodology_as_of_dates_and_p1_parity() {
        // PROJ-10: untrimmed financial_year must be rejected and still deduplicated in BudgetAssignments
        let mut ub1 = make_valid_project("proj10-ub1", "UB1", "active");
        ub1["tasks"][0]["payload"]["context"] = json!({
            "union_budget": {
                "financial_year": "2024-25",
                "estimates_document": {"budget": "2025-26", "demand_no": 42},
                "lines": [{"key": "a", "estimates": [{"number": "1", "name": "Secretariat"}]}]
            }
        });
        let mut t2 = ub1["tasks"][0].clone();
        t2["id"] = json!("proj10-ub1-t2");
        t2["dataset_key"] = json!("proj10-ub1-ds2");
        t2["payload"]["context"]["union_budget"]["financial_year"] = json!(" 2024-25 ");
        ub1["tasks"].as_array_mut().unwrap().push(t2);
        let errs_ub1 = validate_project(&ub1, Some("proj10-ub1"));
        assert!(
            errs_ub1.iter().any(|e| e.contains("financial_year")),
            "PROJ-10 must reject padded financial_year: {errs_ub1:?}"
        );
        assert!(
            errs_ub1.iter().any(|e| e.contains("repeats line key 'a'")),
            "PROJ-10 must also detect trimmed duplicate in BudgetAssignments: {errs_ub1:?}"
        );

        // PROJ-11: empty-task (needs_data) manifests reject non-string, whitespace, or unknown methodology_code
        let make_needs_data = |slug: &str, mc: Value| {
            let mut p = make_valid_project(slug, "M5", "needs_data");
            p["tasks"] = json!([]);
            p["planned_tasks"] = json!([{
                "title": "Collect official public expenditure dataset",
                "type": "run_check",
                "estimated_tokens": 50000,
                "estimate_basis": "Single dataset collection"
            }]);
            p["methodology_code"] = mc;
            p
        };
        let tmp = TempDir::new().unwrap();
        for (slug, bad_mc) in [
            ("nd-num", json!(123)),
            ("nd-arr", json!(["M5"])),
            ("nd-bogus", json!("BOGUS")),
            ("nd-space", json!("   ")),
        ] {
            let p = make_needs_data(slug, bad_mc);
            assert!(
                validate_project(&p, Some(slug))
                    .iter()
                    .any(|e| e.contains("methodology_code")),
                "PROJ-11 validate_project must reject {slug}"
            );
            fs::write(tmp.path().join(format!("{slug}.json")), p.to_string()).unwrap();
        }
        assert!(
            list_project_headers(tmp.path()).is_empty(),
            "PROJ-11 catalog headers must reject invalid methodology_code on empty-task manifests"
        );
        // Valid empty-task manifests (null, "", or known methodology_code) remain accepted and cache-fresh.
        let tmp_ok = TempDir::new().unwrap();
        for (slug, ok_mc) in [
            ("nd-null", Value::Null),
            ("nd-empty", json!("")),
            ("nd-known", json!("M5")),
        ] {
            let p = make_needs_data(slug, ok_mc);
            let ok_errs = validate_project(&p, Some(slug));
            assert!(
                ok_errs.is_empty(),
                "Valid needs_data manifest {slug} must pass: {ok_errs:?}"
            );
            fs::write(tmp_ok.path().join(format!("{slug}.json")), p.to_string()).unwrap();
        }
        write_catalog_index(tmp_ok.path()).unwrap();
        let paths = try_project_paths(tmp_ok.path()).unwrap();
        assert!(catalog::try_load_fresh_catalog_index(tmp_ok.path(), &paths).is_some());

        // PROJ-12: payload.as_of_date and sovereign_lies.as_of_date validation + cutoff enforcement
        let mut p8: Value = serde_json::from_str(
            &fs::read_to_string(repo_projects_dir().join("sovereign-lies.json")).unwrap(),
        )
        .unwrap();
        p8["tasks"].as_array_mut().unwrap().truncate(1);

        let mut p8_bad_spec = p8.clone();
        p8_bad_spec["tasks"][0]["payload"]["context"]["sovereign_lies"]["as_of_date"] =
            json!("2026-02-31");
        assert!(validate_project(&p8_bad_spec, Some("sovereign-lies"))
            .iter()
            .any(|e| e.contains("sovereign_lies.as_of_date")));

        let mut p8_bad_pl = p8.clone();
        p8_bad_pl["tasks"][0]["payload"]["as_of_date"] = json!("bad-date");
        assert!(validate_project(&p8_bad_pl, Some("sovereign-lies"))
            .iter()
            .any(|e| e.contains("payload.as_of_date")));

        let mut p8_early_pl = p8.clone();
        p8_early_pl["tasks"][0]["payload"]["as_of_date"] = json!("2020-01-01");
        let errs_early = validate_project(&p8_early_pl, Some("sovereign-lies"));
        assert!(
            errs_early
                .iter()
                .any(|e| e.contains("payload.as_of_date must match payload.context.as_of_date")),
            "{errs_early:?}"
        );
        assert!(
            errs_early
                .iter()
                .any(|e| e.contains("walkback_date") && e.contains("as_of_date")),
            "{errs_early:?}"
        );

        let mut p8_early_spec = p8.clone();
        p8_early_spec["tasks"][0]["payload"]
            .as_object_mut()
            .unwrap()
            .remove("as_of_date");
        p8_early_spec["tasks"][0]["payload"]["context"]
            .as_object_mut()
            .unwrap()
            .remove("as_of_date");
        p8_early_spec["tasks"][0]["payload"]["context"]["sovereign_lies"]["as_of_date"] =
            json!("2020-01-01");
        assert!(validate_project(&p8_early_spec, Some("sovereign-lies"))
            .iter()
            .any(|e| e.contains("walkback_date") && e.contains("as_of_date")));

        // PROJ-13: P1 engine parity (missing/empty budget_lines, invalid unit, negative ref, secondary doc without secondary_url)
        let p1_no_ctx = make_valid_project("proj13-no-ctx", "P1", "active");
        assert!(validate_project(&p1_no_ctx, Some("proj13-no-ctx"))
            .iter()
            .any(|e| e.contains("budget_lines")));

        let mut p1_empty = make_valid_project("proj13-empty", "P1", "active");
        p1_empty["tasks"][0]["payload"]["context"] = json!({"budget_lines": []});
        assert!(validate_project(&p1_empty, Some("proj13-empty"))
            .iter()
            .any(|e| e.contains("budget_lines")));

        let mut p1_unit = make_valid_project("proj13-unit", "P1", "active");
        p1_unit["tasks"][0]["payload"]["context"] = json!({
            "budget_lines": [{
                "key": "head-a",
                "unit": "crores",
                "page": 1,
                "pattern": "^2055 Police",
                "values": {"be": 0, "re": 1}
            }]
        });
        assert!(validate_project(&p1_unit, Some("proj13-unit"))
            .iter()
            .any(|e| e.contains(".unit")));

        let mut p1_neg_ref = make_valid_project("proj13-neg", "P1", "active");
        p1_neg_ref["tasks"][0]["payload"]["context"] = json!({
            "budget_lines": [{
                "key": "head-a",
                "unit": "crore",
                "page": 1,
                "pattern": "^2055 Police",
                "values": {"be": 0, "re": 1},
                "references": {"be": {"value": -50.0}}
            }]
        });
        assert!(validate_project(&p1_neg_ref, Some("proj13-neg"))
            .iter()
            .any(|e| e.contains("references.be.value")));

        let mut p1_sec = make_valid_project("proj13-sec", "P1", "active");
        p1_sec["tasks"][0]["payload"]["context"] = json!({
            "budget_lines": [{
                "key": "head-a",
                "parts": [{
                    "page": 1,
                    "document": "secondary",
                    "pattern": "^2055 Police",
                    "values": {"be": 0, "re": 1}
                }]
            }]
        });
        assert!(validate_project(&p1_sec, Some("proj13-sec"))
            .iter()
            .any(|e| e.contains("secondary_url")));
        p1_sec["tasks"][0]["payload"]["secondary_url"] = json!(format!(
            "https://raw.githubusercontent.com/org/repo/{COMMIT_40}/data/sec.pdf"
        ));
        p1_sec["tasks"][0]["payload"]["secondary_expected_sha256"] = json!(SHA_B);
        assert!(
            validate_project(&p1_sec, Some("proj13-sec")).is_empty(),
            "P1 secondary document with secondary_url and digest should pass"
        );
    }
}
