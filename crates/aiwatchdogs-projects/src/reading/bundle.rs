//! Load the same checked-in page evidence for release checks and settlement.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use aiwatchdogs_core::safety::compute_sha256;
use serde::de::{Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use super::{reading_page_count, MAX_READING_PAGES};
use crate::catalog::read_regular_project_bytes_bounded;

#[derive(Deserialize)]
struct Bundle {
    task_id: Option<String>,
    document_sha256: Option<String>,
    source_url: Option<String>,
    #[serde(alias = "page_texts", deserialize_with = "read_pages")]
    pages: BTreeMap<usize, String>,
}

// Deserialize directly so repeated JSON keys cannot silently replace evidence.
fn read_pages<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<usize, String>, D::Error> {
    struct Pages;
    impl<'de> Visitor<'de> for Pages {
        type Value = BTreeMap<usize, String>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map of positive page numbers to text")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
            let mut pages = BTreeMap::new();
            while let Some((key, text)) = input.next_entry::<String, String>()? {
                let page = key
                    .parse::<usize>()
                    .ok()
                    .filter(|p| (1..=MAX_READING_PAGES).contains(p) && p.to_string() == key)
                    .ok_or_else(|| A::Error::custom("invalid page number"))?;
                if pages.insert(page, text).is_some() {
                    return Err(A::Error::custom("duplicate page number"));
                }
            }
            Ok(pages)
        }
    }
    deserializer.deserialize_map(Pages)
}

pub(crate) fn safe_page_texts_path(path: &str) -> bool {
    !path.is_empty()
        && path.trim() == path
        && !path.contains('\0')
        && !path.contains('\\')
        && !path.starts_with('/')
        && path.ends_with(".json")
        && path
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && !seg.contains(':'))
}

/// Distinguish an unpinned assignment from incomplete catalog data.
pub fn pinned_page_texts_path(reading: &Value) -> Result<Option<&str>, String> {
    let path = reading.get("page_texts_path").filter(|v| !v.is_null());
    let hash = reading.get("page_texts_sha256").filter(|v| !v.is_null());
    if path.is_none() && hash.is_none() {
        return Ok(None);
    }
    let path = path
        .and_then(Value::as_str)
        .filter(|s| safe_page_texts_path(s))
        .ok_or("invalid or missing page_texts_path")?;
    if !hash
        .and_then(Value::as_str)
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("invalid or missing required page_texts_sha256".into());
    }
    Ok(Some(path))
}

fn same_assignment(id: &str, task_id: &str, payload: &Value) -> bool {
    let matches = |candidate: &str| {
        candidate == id || candidate.strip_prefix(crate::PROJECT_TASK_ID_PREFIX) == Some(id)
    };
    if matches(task_id) {
        return true;
    }
    // A second reader or tie-breaker gets a new task ID but inherits the
    // original catalog assignment's pinned page file.
    if payload.get("hub_spawned") != Some(&Value::Bool(true)) {
        return false;
    }
    payload
        .get("corroborates_task_id")
        .and_then(Value::as_str)
        .is_some_and(matches)
        || payload
            .get("prior_reading_task_ids")
            .and_then(Value::as_array)
            .is_some_and(|prior| prior.iter().filter_map(Value::as_str).any(matches))
}

/// Verify the file before using any page. Older page-only bundles remain
/// supported, but identity fields in newer files must match the assignment.
pub fn load_pinned_reading_bundle(
    projects_dir: &Path,
    task_id: &str,
    payload: &Value,
) -> Result<BTreeMap<usize, String>, String> {
    let reading = payload.pointer("/context/reading").unwrap_or(&Value::Null);
    let rel = pinned_page_texts_path(reading)?.ok_or("missing page_texts_path")?;
    let base = projects_dir
        .canonicalize()
        .map_err(|e| format!("cannot resolve project root ({e})"))?;
    let candidate = base.join(rel);
    // Reject any symlink on any intermediate directory or the final file component under `base`.
    let mut cur = base.clone();
    for seg in rel.split('/') {
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur)
            .map_err(|e| format!("missing pinned page_texts_path ({rel:?}): {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "page_texts_path must not traverse symlinks ({rel:?})"
            ));
        }
    }
    let target = candidate
        .canonicalize()
        .map_err(|e| format!("missing pinned page_texts_path ({rel:?}): {e}"))?;
    if target != candidate || !target.starts_with(&base) {
        return Err(format!(
            "page_texts_path escapes projects directory or traverses a symlink ({rel:?})"
        ));
    }
    let bytes = read_regular_project_bytes_bounded(&target)
        .map_err(|e| format!("unreadable page_texts file ({e})"))?;
    if candidate.canonicalize().ok().as_ref() != Some(&target) {
        return Err(format!("page_texts_path changed during read ({rel:?})"));
    }
    let expected = reading["page_texts_sha256"].as_str().unwrap_or_default();
    if !compute_sha256(&bytes).eq_ignore_ascii_case(expected) {
        return Err(format!("page_texts SHA-256 mismatch for {rel}"));
    }
    let bundle: Bundle = serde_json::from_slice(&bytes)
        .map_err(|e| format!("unreadable page_texts JSON for {rel} ({e})"))?;
    if bundle
        .task_id
        .as_deref()
        .is_some_and(|id| id.is_empty() || !same_assignment(id, task_id, payload))
    {
        return Err("pinned page_texts task_id does not match the assignment".into());
    }
    if let Some(document) = bundle.document_sha256 {
        if document.len() != 64
            || !document.bytes().all(|b| b.is_ascii_hexdigit())
            || !payload
                .get("expected_sha256")
                .and_then(Value::as_str)
                .is_some_and(|expected| expected.eq_ignore_ascii_case(&document))
        {
            return Err("pinned page_texts document_sha256 does not match the document".into());
        }
    }
    if let Some(url) = bundle.source_url {
        if !payload
            .get("retrieval_url")
            .and_then(Value::as_str)
            .is_some_and(|expected| !expected.trim().is_empty() && url == expected)
        {
            return Err("pinned page_texts source_url does not match the document".into());
        }
    }
    if let Some(limit) = reading_page_count(reading.get("page_count"))? {
        if bundle
            .pages
            .last_key_value()
            .is_some_and(|(&page, _)| page > limit)
        {
            return Err("pinned page_texts contains a page beyond page_count".into());
        }
    }
    if !bundle.pages.values().any(|text| text.trim().len() >= 20) {
        return Err("pinned page_texts contains no extractable text".into());
    }
    Ok(bundle.pages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_files_and_spawned_reviews_keep_their_source_assignment() {
        let root = tempfile::tempdir().unwrap();
        let bytes =
            br#"{"task_id":"annual","page_texts":{"7":"Text for the annual district report"}} "#;
        std::fs::write(root.path().join("sample.json"), bytes).unwrap();
        let mut payload = json!({"context":{"reading":{"page_texts_path":"sample.json",
            "page_texts_sha256":compute_sha256(bytes)}}});
        let load = |id: &str, task: &Value| load_pinned_reading_bundle(root.path(), id, task);
        assert_eq!(
            load("prj-annual", &payload).unwrap()[&7],
            "Text for the annual district report"
        );
        assert!(load("prj-other", &payload).is_err());
        payload["corroborates_task_id"] = json!("prj-annual");
        assert!(load("prj-annual-r2", &payload).is_err());
        payload["hub_spawned"] = json!(true);
        assert!(load("prj-annual-r2", &payload).is_ok());
        payload["corroborates_task_id"] = Value::Null;
        payload["prior_reading_task_ids"] = json!(["prj-annual-r2", "prj-annual"]);
        assert!(load("prj-tiebreak", &payload).is_ok());
        payload["context"]["reading"]["page_texts_sha256"] = json!("0".repeat(64));
        assert!(load("prj-tiebreak", &payload)
            .unwrap_err()
            .contains("SHA-256 mismatch"));
    }

    #[test]
    fn pinned_pages_reject_duplicate_keys_incomplete_pins_and_oversized_files() {
        let duplicate =
            br#"{"pages":{"1":"First version of page content","1":"Replacement of page content"}}"#;
        assert!(serde_json::from_slice::<Bundle>(duplicate).is_err());
        assert!(pinned_page_texts_path(&json!({})).unwrap().is_none());
        for bad in [
            json!({"page_texts_sha256":"0".repeat(64)}),
            json!({"page_texts_path":"pages.json"}),
            json!({"page_texts_path":"../pages.json","page_texts_sha256":"0".repeat(64)}),
            json!({"page_texts_path":32,"page_texts_sha256":"0".repeat(64)}),
        ] {
            assert!(pinned_page_texts_path(&bad).is_err());
        }
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("big.json");
        std::fs::File::create(path)
            .unwrap()
            .set_len(64 * 1024 * 1024 + 1)
            .unwrap();
        let payload = json!({"context":{"reading":{"page_texts_path":"big.json","page_texts_sha256":"0".repeat(64)}}});
        assert!(load_pinned_reading_bundle(root.path(), "x", &payload)
            .unwrap_err()
            .contains("exceeds maximum"));

        let with_url = br#"{"source_url":"https://example.gov.in/report.pdf","page_texts":{"1":"Sufficient report text for pinned verification"}}"#;
        std::fs::write(root.path().join("with_url.json"), with_url).unwrap();
        let sha = compute_sha256(with_url);
        let missing_url_payload = json!({"context":{"reading":{"page_texts_path":"with_url.json","page_texts_sha256":sha}}});
        assert!(
            load_pinned_reading_bundle(root.path(), "x", &missing_url_payload)
                .unwrap_err()
                .contains("source_url")
        );
        let ok_url_payload = json!({
            "retrieval_url": "https://example.gov.in/report.pdf",
            "context":{"reading":{"page_texts_path":"with_url.json","page_texts_sha256":sha}}
        });
        assert!(load_pinned_reading_bundle(root.path(), "x", &ok_url_payload).is_ok());
    }

    #[test]
    fn proj09_rejects_backslashes_dots_colons_non_json_and_intermediate_dir_symlinks() {
        let sha = "a".repeat(64);
        for bad in [
            ".",
            "./sample.json",
            "sub/./sample.json",
            "sub//sample.json",
            "sub/sample.json/",
            "sub\\sample.json",
            "union-budget-unspent-funds\\reading_pages\\r1.json",
            "sub/file.json:ads",
            "sub/a:b/file.json",
            "sub/file.txt",
        ] {
            assert!(
                !safe_page_texts_path(bad),
                "safe_page_texts_path must reject {bad:?}"
            );
            assert!(
                pinned_page_texts_path(&json!({"page_texts_path": bad, "page_texts_sha256": sha}))
                    .is_err(),
                "pinned_page_texts_path must reject {bad:?}"
            );
        }
        assert!(safe_page_texts_path("sub/r1.json"));
        assert!(safe_page_texts_path("sample.json"));

        #[cfg(unix)]
        {
            let root = tempfile::tempdir().unwrap();
            let real_dir = root.path().join("real_dir");
            std::fs::create_dir(&real_dir).unwrap();
            let bytes =
                br#"{"page_texts":{"1":"Sufficient official report text for symlink testing"}}"#;
            let real_file = real_dir.join("bundle.json");
            std::fs::write(&real_file, bytes).unwrap();
            let digest = compute_sha256(bytes);

            // Real non-symlink path loads cleanly.
            let ok_payload = json!({
                "context": {
                    "reading": {
                        "page_texts_path": "real_dir/bundle.json",
                        "page_texts_sha256": digest
                    }
                }
            });
            assert!(load_pinned_reading_bundle(root.path(), "x", &ok_payload).is_ok());

            // Intermediate directory symlink inside projects_dir must be rejected.
            std::os::unix::fs::symlink(&real_dir, root.path().join("alias_dir")).unwrap();
            let dir_link_payload = json!({
                "context": {
                    "reading": {
                        "page_texts_path": "alias_dir/bundle.json",
                        "page_texts_sha256": digest
                    }
                }
            });
            let dir_err = load_pinned_reading_bundle(root.path(), "x", &dir_link_payload)
                .expect_err("intermediate dir symlink must be rejected");
            assert!(dir_err.contains("symlink"), "unexpected error: {dir_err}");

            // Direct file symlink inside projects_dir must also be rejected.
            std::os::unix::fs::symlink(&real_file, real_dir.join("link.json")).unwrap();
            let file_link_payload = json!({
                "context": {
                    "reading": {
                        "page_texts_path": "real_dir/link.json",
                        "page_texts_sha256": digest
                    }
                }
            });
            let file_err = load_pinned_reading_bundle(root.path(), "x", &file_link_payload)
                .expect_err("file symlink must be rejected");
            assert!(file_err.contains("symlink"), "unexpected error: {file_err}");
        }
    }
}
