#![forbid(unsafe_code)]
//! Native Rust `aiwatchdogs` CLI library and modules.
//!
//! Exports configuration & atomic spend ledger (`config`), handle sanitization (`identity`),
//! streaming-capped LLM providers & rupee-unit validation (`providers`), reading & swarm
//! prompt/bundle builders (`reading`), Desk coordination runner (`runner`), sandboxed
//! CrowdsourceCompute executor (`protocol_exec`), destructive-guarded vote reconciliation
//! (`reconcile`), and changelog/usage helpers.

pub mod config;
pub mod identity;
pub mod link_check;
pub mod protocol_exec;
pub mod providers;
pub mod reading;
pub mod reconcile;
pub mod runner;

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

pub const CHANGELOG_SCHEMA_VERSION: u64 = 1;
pub const SUPPRESSED_PR_NUMBERS: &[u64] = &[65, 66, 67, 68];

static ISO_UTC_RE: OnceLock<Regex> = OnceLock::new();
static COMMIT_SHA_RE: OnceLock<Regex> = OnceLock::new();

fn iso_utc_re() -> &'static Regex {
    ISO_UTC_RE.get_or_init(|| {
        Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$").expect("valid ISO UTC regex")
    })
}

fn commit_sha_re() -> &'static Regex {
    COMMIT_SHA_RE.get_or_init(|| Regex::new(r"^[0-9a-f]{7,40}$").expect("valid commit SHA regex"))
}

fn is_valid_iso_utc(ts: &str) -> bool {
    iso_utc_re().is_match(ts) && chrono::DateTime::parse_from_rfc3339(ts).is_ok()
}

/// Validate canonical `web/src/lib/changelog.json` (schemaVersion, PR/commit uniqueness,
/// excludedPrs, newest-first UTC timestamps, non-empty titles/items) and optional exact byte
/// parity with an explicitly supplied secondary file (`--backend-path`).
///
/// The Rust Hub embeds `web/src/lib/changelog.json` directly at compile time via `include_str!`,
/// so no legacy Python backend copy is probed automatically.
pub fn validate_changelog_files(web_path: &Path, backend_path: Option<&Path>) -> Vec<String> {
    let mut errors = Vec::new();

    if !web_path.is_file() {
        errors.push(format!(
            "Missing frontend changelog file: {}",
            web_path.display()
        ));
    }
    if let Some(bp) = backend_path {
        if !bp.is_file() {
            errors.push(format!(
                "Missing canonical backend changelog: {}",
                bp.display()
            ));
        }
    }
    if !errors.is_empty() {
        return errors;
    }

    let web_raw = match fs::read_to_string(web_path) {
        Ok(s) => s,
        Err(e) => return vec![format!("Could not read {}: {e}", web_path.display())],
    };
    let web_doc: Value = match serde_json::from_str(&web_raw) {
        Ok(v) => v,
        Err(e) => return vec![format!("Invalid JSON in {}: {e}", web_path.display())],
    };

    let primary_doc = if let Some(bp) = backend_path {
        let backend_raw = match fs::read_to_string(bp) {
            Ok(s) => s,
            Err(e) => return vec![format!("Could not read {}: {e}", bp.display())],
        };
        let backend_doc: Value = match serde_json::from_str(&backend_raw) {
            Ok(v) => v,
            Err(e) => return vec![format!("Invalid JSON in {}: {e}", bp.display())],
        };
        if backend_raw != web_raw || backend_doc != web_doc {
            errors.push(format!(
                "{} and {} are out of sync.",
                bp.display(),
                web_path.display()
            ));
        }
        backend_doc
    } else {
        web_doc
    };

    let Some(doc_obj) = primary_doc.as_object() else {
        errors.push("changelog.json root must be a JSON object".to_string());
        return errors;
    };

    let schema_ver = doc_obj.get("schemaVersion").and_then(Value::as_u64);
    if schema_ver != Some(CHANGELOG_SCHEMA_VERSION) {
        errors.push(format!(
            "Expected schemaVersion={CHANGELOG_SCHEMA_VERSION}, got {:?}",
            doc_obj.get("schemaVersion")
        ));
    }

    let mut excluded: HashSet<u64> = SUPPRESSED_PR_NUMBERS.iter().copied().collect();
    if let Some(raw_excl) = doc_obj.get("excludedPrs") {
        match raw_excl.as_array() {
            Some(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    match item.as_u64() {
                        Some(n) if n > 0 => {
                            excluded.insert(n);
                        }
                        _ => errors.push(format!(
                            "excludedPrs[{i}] must be a positive integer, got {item}"
                        )),
                    }
                }
            }
            None => errors.push("excludedPrs must be an array of positive integers".to_string()),
        }
    }

    let Some(entries) = doc_obj.get("entries").and_then(Value::as_array) else {
        errors.push("changelog.json must contain a non-empty 'entries' array".to_string());
        return errors;
    };
    if entries.is_empty() {
        errors.push("changelog.json must contain a non-empty 'entries' array".to_string());
        return errors;
    }

    let mut seen_prs: HashSet<u64> = HashSet::new();
    let mut seen_commits: HashSet<String> = HashSet::new();
    let mut prev_ts: Option<String> = None;

    for (idx, entry) in entries.iter().enumerate() {
        let where_str = format!("entries[{idx}]");
        let Some(obj) = entry.as_object() else {
            errors.push(format!("{where_str} must be a JSON object"));
            continue;
        };

        let has_pr = obj.contains_key("pr");
        let has_commit = obj.contains_key("commit");
        if has_pr && has_commit {
            errors.push(format!(
                "{where_str} must specify either 'pr' or 'commit', not both"
            ));
        } else if has_pr {
            match obj.get("pr").and_then(Value::as_u64) {
                Some(pr) if pr > 0 => {
                    if !seen_prs.insert(pr) {
                        errors.push(format!("Duplicate PR number #{pr} at {where_str}"));
                    } else if excluded.contains(&pr) {
                        errors.push(format!(
                            "{where_str} lists #{pr}, which is excluded/suppressed (see 'excludedPrs')"
                        ));
                    }
                }
                _ => errors.push(format!(
                    "{where_str}.pr must be a positive integer pull request number"
                )),
            }
        } else if has_commit {
            match obj.get("commit").and_then(Value::as_str) {
                Some(sha) if commit_sha_re().is_match(sha) => {
                    if !seen_commits.insert(sha.to_string()) {
                        errors.push(format!("Duplicate commit SHA {sha} at {where_str}"));
                    }
                }
                other => errors.push(format!(
                    "{where_str}.commit must be a 7–40 character lowercase hex SHA, got {other:?}"
                )),
            }
        } else {
            errors.push(format!(
                "{where_str} must identify a release with a positive integer 'pr' or hex 'commit'"
            ));
        }

        match obj.get("mergedAt").and_then(Value::as_str) {
            Some(ts) if is_valid_iso_utc(ts) => {
                if let Some(ref prev) = prev_ts {
                    if ts > prev.as_str() {
                        errors.push(format!(
                            "Entries are not sorted newest-first at {where_str} ({ts} > {prev})"
                        ));
                    }
                }
                prev_ts = Some(ts.to_string());
            }
            other => errors.push(format!(
                "{where_str}.mergedAt must be UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ), got {other:?}"
            )),
        }

        let title_ok = obj
            .get("title")
            .and_then(Value::as_str)
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !title_ok {
            errors.push(format!("{where_str}.title must be a non-empty string"));
        }

        let items_ok = obj
            .get("items")
            .and_then(Value::as_array)
            .map(|arr| {
                !arr.is_empty()
                    && arr
                        .iter()
                        .all(|x| x.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false))
            })
            .unwrap_or(false);
        if !items_ok {
            errors.push(format!(
                "{where_str}.items must be a non-empty list of non-empty strings"
            ));
        }
    }

    errors
}

/// Apportion integer usage totals across task batches proportionally via largest-remainder
/// so the sum across batches equals the exact reported total with zero rounding loss.
pub fn apportion_usage_batches(
    totals: &BTreeMap<String, u64>,
    batch_sizes: &[usize],
) -> Vec<BTreeMap<String, u64>> {
    if batch_sizes.is_empty() {
        return Vec::new();
    }
    let denom: u128 = batch_sizes
        .iter()
        .fold(0u128, |acc, &s| acc.saturating_add(s as u128));
    if denom == 0 {
        return batch_sizes.iter().map(|_| BTreeMap::new()).collect();
    }

    let mut out: Vec<BTreeMap<String, u64>> = vec![BTreeMap::new(); batch_sizes.len()];
    for (metric, &total_val) in totals {
        let mut floors: Vec<u64> = Vec::with_capacity(batch_sizes.len());
        let mut remainders: Vec<(usize, u128)> = Vec::with_capacity(batch_sizes.len());

        for (idx, &size) in batch_sizes.iter().enumerate() {
            let numer = (total_val as u128) * (size as u128);
            floors.push((numer / denom) as u64);
            remainders.push((idx, numer % denom));
        }

        let floor_sum: u64 = floors.iter().fold(0u64, |acc, &v| acc.saturating_add(v));
        let leftover = usize::try_from(total_val.saturating_sub(floor_sum)).unwrap_or(usize::MAX);
        remainders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for &(idx, _) in remainders.iter().take(leftover) {
            floors[idx] += 1;
        }
        for (idx, val) in floors.into_iter().enumerate() {
            out[idx].insert(metric.clone(), val);
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod test_env {
    use tokio::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

    /// Process-global read/write lock protecting environment variable mutations across all
    /// `aiwatchdogs-cli` library unit tests.
    ///
    /// Non-mutating tests take a shared read lock (`read_blocking()` / `read_async().await`) so
    /// they continue running in parallel, while env-mutating tests take an exclusive write lock
    /// (`set(...)` / `set_async(...).await`) and always restore modified variables on drop/panic.
    pub(crate) static ENV_LOCK: RwLock<()> = RwLock::const_new(());

    pub(crate) struct EnvGuard {
        saved: Vec<(String, Option<String>)>,
        // Declared last so `Drop::drop` restores env vars before releasing the write lock.
        _lock: RwLockWriteGuard<'static, ()>,
    }

    impl EnvGuard {
        fn apply_pairs(
            lock: RwLockWriteGuard<'static, ()>,
            pairs: &[(&str, Option<&str>)],
        ) -> Self {
            let mut guard = Self {
                saved: Vec::with_capacity(pairs.len()),
                _lock: lock,
            };
            for &(k, v) in pairs {
                match v {
                    Some(val) => guard.set_var(k, val),
                    None => guard.remove_var(k),
                }
            }
            guard
        }

        pub(crate) fn set(pairs: &[(&str, Option<&str>)]) -> Self {
            Self::apply_pairs(ENV_LOCK.blocking_write(), pairs)
        }

        pub(crate) async fn set_async(pairs: &[(&str, Option<&str>)]) -> Self {
            Self::apply_pairs(ENV_LOCK.write().await, pairs)
        }

        pub(crate) fn read_blocking() -> RwLockReadGuard<'static, ()> {
            ENV_LOCK.blocking_read()
        }

        pub(crate) async fn read_async() -> RwLockReadGuard<'static, ()> {
            ENV_LOCK.read().await
        }

        fn save_once(&mut self, key: &str) {
            if !self.saved.iter().any(|(k, _)| k == key) {
                self.saved.push((key.to_string(), std::env::var(key).ok()));
            }
        }

        pub(crate) fn set_var(&mut self, key: &str, val: &str) {
            self.save_once(key);
            std::env::set_var(key, val);
        }

        pub(crate) fn remove_var(&mut self, key: &str) {
            self.save_once(key);
            std::env::remove_var(key);
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, orig) in self.saved.drain(..).rev() {
                match orig {
                    Some(v) => std::env::set_var(&k, v),
                    None => std::env::remove_var(&k),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apportion_usage_preserves_exact_totals() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut totals = BTreeMap::new();
        totals.insert("input_tokens".to_string(), 1001);
        totals.insert("output_tokens".to_string(), 503);
        totals.insert("duration_seconds".to_string(), 17);

        let batches = apportion_usage_batches(&totals, &[20, 20, 7]);
        assert_eq!(batches.len(), 3);
        let sum_in: u64 = batches.iter().map(|b| b["input_tokens"]).sum();
        let sum_out: u64 = batches.iter().map(|b| b["output_tokens"]).sum();
        let sum_dur: u64 = batches.iter().map(|b| b["duration_seconds"]).sum();
        assert_eq!(sum_in, 1001);
        assert_eq!(sum_out, 503);
        assert_eq!(sum_dur, 17);
    }

    #[test]
    fn validate_changelog_accepts_pr_and_commit_entries_and_rejects_bad_refs() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("changelog.json");

        let valid = r#"{
            "schemaVersion": 1,
            "repository": "aiwatchdogsindia/aiwatchdogs.in",
            "excludedPrs": [65],
            "entries": [
                {
                    "commit": "a9ba94f",
                    "commitUrl": "https://github.com/aiwatchdogsindia/aiwatchdogs.in/commit/a9ba94f",
                    "mergedAt": "2026-12-04T20:24:39Z",
                    "title": "Unlimited simultaneous agents",
                    "items": ["Contributors can run multiple concurrent agents under one handle."]
                },
                {
                    "pr": 188,
                    "prUrl": "https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/188",
                    "mergedAt": "2026-12-03T12:54:26Z",
                    "title": "Docs synced with Rust stack",
                    "items": ["Synced documentation with the native Rust workspace."]
                }
            ]
        }"#;
        fs::write(&path, valid).expect("write valid");
        assert_eq!(validate_changelog_files(&path, None), Vec::<String>::new());

        let duplicate_commit = r#"{
            "schemaVersion": 1,
            "entries": [
                {"commit": "a9ba94f", "mergedAt": "2026-12-05T00:00:00Z", "title": "A", "items": ["x"]},
                {"commit": "a9ba94f", "mergedAt": "2026-12-04T00:00:00Z", "title": "B", "items": ["y"]}
            ]
        }"#;
        fs::write(&path, duplicate_commit).expect("write dup commit");
        let errs = validate_changelog_files(&path, None);
        assert!(
            errs.iter().any(|e| e.contains("Duplicate commit SHA")),
            "expected duplicate commit error, got {errs:?}"
        );

        let missing_ref = r#"{
            "schemaVersion": 1,
            "entries": [
                {"mergedAt": "2026-12-05T00:00:00Z", "title": "No ref", "items": ["x"]}
            ]
        }"#;
        fs::write(&path, missing_ref).expect("write missing ref");
        let errs = validate_changelog_files(&path, None);
        assert!(
            errs.iter().any(|e| e.contains("must identify a release")),
            "expected missing ref error, got {errs:?}"
        );

        let bad_sha = r#"{
            "schemaVersion": 1,
            "entries": [
                {"commit": "NOT_A_SHA", "mergedAt": "2026-12-05T00:00:00Z", "title": "Bad", "items": ["x"]}
            ]
        }"#;
        fs::write(&path, bad_sha).expect("write bad sha");
        let errs = validate_changelog_files(&path, None);
        assert!(
            errs.iter().any(|e| e.contains("lowercase hex SHA")),
            "expected bad sha error, got {errs:?}"
        );

        let both_refs = r#"{
            "schemaVersion": 1,
            "entries": [
                {"pr": 10, "commit": "a9ba94f", "mergedAt": "2026-12-05T00:00:00Z", "title": "Both", "items": ["x"]}
            ]
        }"#;
        fs::write(&path, both_refs).expect("write both refs");
        let errs = validate_changelog_files(&path, None);
        assert!(
            errs.iter().any(|e| e.contains("not both")),
            "expected both-refs error, got {errs:?}"
        );
    }

    #[test]
    fn meta_every_cli_lib_test_holds_env_lock() {
        let sources: [(&str, &str); 9] = [
            ("config.rs", include_str!("config.rs")),
            ("identity.rs", include_str!("identity.rs")),
            ("lib.rs", include_str!("lib.rs")),
            ("link_check.rs", include_str!("link_check.rs")),
            ("protocol_exec.rs", include_str!("protocol_exec.rs")),
            ("providers.rs", include_str!("providers.rs")),
            ("reading.rs", include_str!("reading.rs")),
            ("reconcile.rs", include_str!("reconcile.rs")),
            ("runner.rs", include_str!("runner.rs")),
        ];

        let mut total_checked = 0usize;
        for (label, raw_src) in sources {
            let src = if label == "lib.rs" {
                raw_src
                    .split("\n    #[test]\n    fn meta_every_cli_lib_test_holds_env_lock")
                    .next()
                    .unwrap_or(raw_src)
            } else {
                raw_src
            };
            // Check raw env mutations outside `mod test_env` in `lib.rs`
            let scan_for_raw = if label == "lib.rs" {
                src.split("#[cfg(test)]\nmod tests {").nth(1).unwrap_or("")
            } else {
                src
            };
            assert!(
                !scan_for_raw.contains("env::set_var(")
                    && !scan_for_raw.contains("env::remove_var(")
                    && !scan_for_raw.contains("env::set_current_dir("),
                "{label}: raw env::set_var/remove_var/set_current_dir found; use crate::test_env::EnvGuard"
            );

            // Parse every #[test] / #[tokio::test] in the file
            let bytes = src.as_bytes();
            let len = bytes.len();
            let mut pos = 0usize;
            while pos < len {
                let rest = &src[pos..];
                let next_sync = rest.find("#[test]");
                let next_async = rest.find("#[tokio::test");
                let rel = match (next_sync, next_async) {
                    (Some(a), Some(b)) => a.min(b),
                    (Some(a), None) => a,
                    (None, Some(b)) => b,
                    (None, None) => break,
                };
                let attr_start = pos + rel;
                let is_async = src[attr_start..].starts_with("#[tokio::test");
                let Some(fn_rel) = src[attr_start..].find("fn ") else {
                    break;
                };
                let name_start = attr_start + fn_rel + 3;
                let name_end = src[name_start..]
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .map(|o| name_start + o)
                    .unwrap_or(len);
                let fn_name = &src[name_start..name_end];
                let Some(brace_rel) = src[name_end..].find('{') else {
                    break;
                };
                let body_start = name_end + brace_rel;
                // Find the next test attribute (or end of file) as an upper bound for this test body
                let next_sync2 = src[body_start..].find("#[test]");
                let next_async2 = src[body_start..].find("#[tokio::test");
                let body_end = match (next_sync2, next_async2) {
                    (Some(a), Some(b)) => body_start + a.min(b),
                    (Some(a), None) => body_start + a,
                    (None, Some(b)) => body_start + b,
                    (None, None) => len,
                };
                let body = &src[body_start..body_end];
                pos = body_end;

                if fn_name == "meta_every_cli_lib_test_holds_env_lock" {
                    continue;
                }
                total_checked += 1;

                let has_read = body.contains("test_env::EnvGuard::read_blocking()")
                    || body.contains("test_env::EnvGuard::read_async()");
                let has_write = body.contains("test_env::EnvGuard::set(")
                    || body.contains("test_env::EnvGuard::set_async(")
                    || body.contains("open_test_sqlite_db(");
                assert!(
                    has_read || has_write,
                    "{label}: test `{fn_name}` does not acquire crate::test_env::EnvGuard"
                );
                assert!(
                    !(has_read && has_write),
                    "{label}: test `{fn_name}` acquires BOTH read and write EnvGuard locks"
                );
                if is_async {
                    assert!(
                        !body.contains("test_env::EnvGuard::read_blocking()")
                            && !body.contains("test_env::EnvGuard::set("),
                        "{label}: async test `{fn_name}` must use read_async().await / set_async().await"
                    );
                }
            }
        }
        assert!(
            total_checked >= 180,
            "expected >= 180 cli lib tests checked, got {total_checked}"
        );
    }
}
