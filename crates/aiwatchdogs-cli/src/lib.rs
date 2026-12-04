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

fn iso_utc_re() -> &'static Regex {
    ISO_UTC_RE.get_or_init(|| {
        Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$").expect("valid ISO UTC regex")
    })
}

/// Validate canonical `web/src/lib/changelog.json` (schemaVersion, PR uniqueness, excludedPrs,
/// newest-first UTC timestamps, non-empty titles/items) and optional exact byte parity with an
/// explicitly supplied secondary file (`--backend-path`).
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
    let mut prev_ts: Option<String> = None;

    for (idx, entry) in entries.iter().enumerate() {
        let where_str = format!("entries[{idx}]");
        let Some(obj) = entry.as_object() else {
            errors.push(format!("{where_str} must be a JSON object"));
            continue;
        };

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
                "{where_str} must be a merged pull request with a positive integer 'pr'"
            )),
        }

        match obj.get("mergedAt").and_then(Value::as_str) {
            Some(ts) if iso_utc_re().is_match(ts) => {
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
    let total_tasks: usize = batch_sizes.iter().sum();
    if total_tasks == 0 {
        return batch_sizes.iter().map(|_| BTreeMap::new()).collect();
    }

    let mut out: Vec<BTreeMap<String, u64>> = vec![BTreeMap::new(); batch_sizes.len()];
    for (metric, &total_val) in totals {
        let mut floors: Vec<u64> = Vec::with_capacity(batch_sizes.len());
        let mut remainders: Vec<(usize, u128)> = Vec::with_capacity(batch_sizes.len());
        let denom = total_tasks as u128;

        for (idx, &size) in batch_sizes.iter().enumerate() {
            let numer = (total_val as u128) * (size as u128);
            floors.push((numer / denom) as u64);
            remainders.push((idx, numer % denom));
        }

        let floor_sum: u64 = floors.iter().sum();
        let leftover = total_val.saturating_sub(floor_sum) as usize;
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
    use std::sync::{Mutex, MutexGuard};

    pub(crate) static ENV_LOCK: Mutex<()> = Mutex::new(());

    pub(crate) struct EnvGuard {
        saved: Vec<(String, Option<String>)>,
        _lock: MutexGuard<'static, ()>,
    }

    impl EnvGuard {
        pub(crate) fn set(pairs: &[(&str, Option<&str>)]) -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut saved = Vec::with_capacity(pairs.len());
            for &(k, v) in pairs {
                saved.push((k.to_string(), std::env::var(k).ok()));
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
            Self { saved, _lock: lock }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, orig) in self.saved.iter().rev() {
                match orig {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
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
}
