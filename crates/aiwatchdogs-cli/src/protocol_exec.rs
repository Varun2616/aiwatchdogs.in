//! Pluggable deterministic civic-audit executor (`aiwatchdogs protocol-exec`) for the
//! CrowdsourceCompute (`crowdsourcecompute/1.0`) worker (`crowdsourcecompute run --runner-cmd`).
//!
//! Security guardrails enforced:
//! - Bounded JSON unit read (`MAX_PROTOCOL_UNIT_BYTES = 8 MiB`), rejecting symlinks & non-regular files.
//! - Atomic symlink-safe `0600` JSON output write to `$CSC_OUTPUT_PATH`.
//! - Interactive `S1`/`R1`/`X1` (non-`peer_verify`) mapped to `release_reason: "ruleset_mismatch"`.
//! - Task context ALWAYS sanitized via `runner::build_task_context` (stripping forbidden keys
//!   `secondary_path`, `use_cache`, `allow_local_files`, `secondary_records`, clamping limits).
//! - Local staged reads strictly confined to verified non-symlink regular files inside `$CSC_INPUTS_DIR`
//!   checked via canonical `starts_with` AND SHA-256 verification + `LoadDatasetOptions::allowed_local_dir` (zero LFI).
//! - Preserves canonical `source_url_hint` so extensionless `primary-source` sniffs CSV/XLSX/JSON/PDF
//!   and preserves OCDS state jurisdiction; prefers verified staged `secondary-source` over re-downloading.
//! - Recursively scrubs all local staged filesystem path prefixes from submitted artifacts/citations/provenance.
//! - Maps unknown release reasons to `"other"` (which maps to exclude-releaser `"protocol_other"` on Hub).

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tempfile::Builder as TempfileBuilder;
use thiserror::Error;

use aiwatchdogs_connectors::loader::{
    load_dataset, load_dataset_from_bytes, load_dataset_from_staged_bytes, LoadDatasetOptions,
};
use aiwatchdogs_connectors::ConnectorError;
use aiwatchdogs_core::coding_agents::{
    detect_coding_agent, detect_coding_agent_model_for, normalize_coding_agent,
    normalize_coding_agent_model,
};
use aiwatchdogs_core::models::LoadedDataset;

use crate::config::{
    ensure_private_dir_chain, is_eloop_error, open_file_read_nofollow_nonblock,
    strip_trailing_path_separators, validate_hub_url_opts, AgentConfig, DEFAULT_HUB_URL,
};
use crate::providers::{rule_engine_provider, RULE_ENGINE_MODEL, RULE_ENGINE_PROVIDER};
use crate::runner::{
    build_task_context_for_methodology, enforce_secondary_document_gating, extract_secondary_url,
    extract_target_ref, is_http_url, sanitize_whisper, AgentRunner, AgentRunnerOptions,
    CustomDatasetLoader, ProtocolCapture, MAX_WHISPER_CHARS,
};

pub const MAX_PROTOCOL_UNIT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_PROTOCOL_STAGED_SOURCE_BYTES: u64 = 256 * 1024 * 1024;

static SHA256_HEX64_RE: OnceLock<Regex> = OnceLock::new();

fn sha256_hex64_re() -> &'static Regex {
    SHA256_HEX64_RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{64}$").expect("valid sha256 regex"))
}

#[derive(Debug, Error)]
pub enum ProtocolExecError {
    #[error("Invalid arguments or configuration: {0}")]
    InvalidArgs(String),
    #[error("I/O error: {0}")]
    Io(String),
    #[error("Execution error: {0}")]
    Execution(String),
}

/// Read a JSON object file safely without following symlinks and enforcing a strict byte ceiling.
pub fn read_bounded_json_object(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Map<String, Value>, String> {
    let sym_meta =
        fs::symlink_metadata(path).map_err(|e| format!("Could not stat {label}: {e}"))?;
    if sym_meta.file_type().is_symlink() {
        return Err(format!("Refusing symlink {label}: {}", path.display()));
    }
    if !sym_meta.is_file() {
        return Err(format!(
            "{label} must be a regular file: {}",
            path.display()
        ));
    }
    if sym_meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)."
        ));
    }

    let file = open_file_read_nofollow_nonblock(path).map_err(|e| {
        if is_eloop_error(&e) {
            format!("Refusing symlink {label}: {}", path.display())
        } else {
            format!("Could not open {label}: {e}")
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Could not stat opened {label}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{label} must be a regular file."));
    }

    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("Could not read {label}: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)."
        ));
    }

    let parsed: Value =
        serde_json::from_slice(&buf).map_err(|e| format!("Invalid JSON in {label}: {e}"))?;
    parsed
        .as_object()
        .cloned()
        .ok_or_else(|| format!("{label} must contain a top-level JSON object."))
}

/// Atomically write JSON to `target_path` with `mode` permissions, refusing symlinks on target,
/// parent, or ancestor directories and ensuring newly created parent directories use `0700`.
pub fn atomic_write_json_no_follow(
    target_path: &Path,
    data: &Value,
    mode: u32,
) -> Result<PathBuf, String> {
    let raw_str = target_path.to_string_lossy();
    if raw_str.ends_with('/') || raw_str.ends_with('\\') {
        return Err(format!(
            "Output path must not end with a directory separator: {}",
            target_path.display()
        ));
    }
    let clean_target = strip_trailing_path_separators(target_path);
    if let Ok(meta) = fs::symlink_metadata(&clean_target) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to overwrite symlink output path: {}",
                clean_target.display()
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "Output path is a directory: {}",
                clean_target.display()
            ));
        }
    }

    let parent = clean_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let verified_parent = ensure_private_dir_chain(parent, true).map_err(|e| {
        format!(
            "Unsafe or unavailable parent directory {}: {e}",
            parent.display()
        )
    })?;

    let encoded = serde_json::to_string_pretty(data)
        .map_err(|e| format!("Failed serializing JSON output: {e}"))?;

    let mut tmp = TempfileBuilder::new()
        .prefix(".aiw-out-")
        .suffix(".tmp")
        .tempfile_in(&verified_parent)
        .map_err(|e| format!("Failed creating temporary output file: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("Failed setting output file permissions: {e}"))?;
    }
    #[cfg(not(unix))]
    let _ = mode;

    tmp.as_file_mut()
        .write_all(encoded.as_bytes())
        .and_then(|_| tmp.as_file_mut().write_all(b"\n"))
        .and_then(|_| tmp.as_file_mut().sync_all())
        .map_err(|e| format!("Failed writing temporary output file: {e}"))?;

    // Re-check target is not a symlink right before atomic rename.
    if let Ok(meta) = fs::symlink_metadata(&clean_target) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to overwrite symlink output path: {}",
                clean_target.display()
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "Output path is a directory: {}",
                clean_target.display()
            ));
        }
    }

    tmp.persist(&clean_target).map_err(|e| {
        format!(
            "Failed renaming output file to {}: {}",
            clean_target.display(),
            e.error
        )
    })?;
    Ok(clean_target)
}

/// Resolve, open (`O_NOFOLLOW | O_NONBLOCK`), regular-file-check, and SHA-256-verify a staged file
/// strictly contained inside `base_inputs`, returning both its canonical path and verified bytes so
/// callers never re-open untrusted paths inside `$CSC_INPUTS_DIR`.
pub(crate) fn read_verified_staged_file(
    base_inputs: &Path,
    filename: &str,
    expected_sha: &str,
) -> Result<Option<(PathBuf, Vec<u8>)>, ConnectorError> {
    let expected_norm = expected_sha.trim().to_ascii_lowercase();
    if !sha256_hex64_re().is_match(&expected_norm) {
        return Ok(None);
    }

    // Disallow empty, path separators, or traversal components in filename
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename == ".."
        || filename == "."
    {
        return Err(ConnectorError::AccessDenied(format!(
            "Unsafe staged filename rejected: {filename}"
        )));
    }

    let clean_base = strip_trailing_path_separators(base_inputs);
    let candidate = clean_base.join(filename);
    let sym_meta = match fs::symlink_metadata(&candidate) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ConnectorError::Io(e)),
    };
    if sym_meta.file_type().is_symlink() {
        return Err(ConnectorError::AccessDenied(format!(
            "Refusing symlink staged input file: {}",
            candidate.display()
        )));
    }
    if !sym_meta.is_file() {
        return Err(ConnectorError::AccessDenied(format!(
            "Staged input must be a regular file: {}",
            candidate.display()
        )));
    }

    let canonical_base = fs::canonicalize(&clean_base).map_err(ConnectorError::Io)?;
    let resolved = fs::canonicalize(&candidate).map_err(ConnectorError::Io)?;
    if !resolved.starts_with(&canonical_base) {
        return Err(ConnectorError::AccessDenied(format!(
            "Staged input file escapes inputs directory: {}",
            candidate.display()
        )));
    }

    let mut file = open_file_read_nofollow_nonblock(&resolved).map_err(|e| {
        if is_eloop_error(&e) {
            ConnectorError::AccessDenied(format!(
                "Refusing symlink staged input file: {}",
                candidate.display()
            ))
        } else {
            ConnectorError::Io(e)
        }
    })?;
    let meta = file.metadata().map_err(ConnectorError::Io)?;
    if !meta.is_file() {
        return Err(ConnectorError::AccessDenied(format!(
            "Staged input must be a regular file: {}",
            candidate.display()
        )));
    }
    if meta.len() > MAX_PROTOCOL_STAGED_SOURCE_BYTES {
        return Err(ConnectorError::SizeLimitExceeded(format!(
            "Staged input file exceeds maximum allowed size ({MAX_PROTOCOL_STAGED_SOURCE_BYTES} bytes)."
        )));
    }

    let mut hasher = Sha256::new();
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    let mut total: u64 = 0;
    let mut buf = [0u8; 65_536];
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ConnectorError::Io(e)),
        };
        total = total.saturating_add(n as u64);
        if total > MAX_PROTOCOL_STAGED_SOURCE_BYTES {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "Staged input file exceeds maximum allowed size ({MAX_PROTOCOL_STAGED_SOURCE_BYTES} bytes)."
            )));
        }
        hasher.update(&buf[..n]);
        bytes.extend_from_slice(&buf[..n]);
    }
    let observed = hex::encode(hasher.finalize());
    if observed == expected_norm {
        Ok(Some((resolved, bytes)))
    } else {
        Ok(None)
    }
}

/// Resolve and SHA-256-verify a staged file strictly contained inside `base_inputs` (zero symlinks/LFI).
pub fn resolve_verified_staged_file(
    base_inputs: &Path,
    filename: &str,
    expected_sha: &str,
) -> Result<Option<PathBuf>, ConnectorError> {
    read_verified_staged_file(base_inputs, filename, expected_sha)
        .map(|opt| opt.map(|(resolved, _bytes)| resolved))
}

fn build_protocol_loader_context(
    payload: &Map<String, Value>,
    methodology_code: &str,
    as_of_date: Option<&str>,
    allow_finding_fallback: bool,
) -> Map<String, Value> {
    let mut ctx = build_task_context_for_methodology(
        payload,
        Some(methodology_code),
        false,
        as_of_date,
        allow_finding_fallback,
    );
    enforce_secondary_document_gating(&mut ctx, methodology_code, true);
    ctx
}

/// Recursively scrub local worker filesystem path prefixes inside submitted protocol artifacts,
/// replacing each distinct prefix with its own canonical replacement URL/placeholder.
pub fn scrub_local_path_pairs_in_value(val: Value, replacements: &[(String, String)]) -> Value {
    let active: Vec<(&str, &str)> = replacements
        .iter()
        .map(|(p, r)| (p.as_str(), r.as_str()))
        .filter(|(p, _)| !p.is_empty())
        .collect();
    if active.is_empty() {
        return val;
    }
    match val {
        Value::String(mut s) => {
            for (prefix, repl) in &active {
                if s.contains(*prefix) {
                    s = s.replace(*prefix, repl);
                }
            }
            Value::String(s)
        }
        Value::Array(arr) => Value::Array(
            arr.into_iter()
                .map(|item| scrub_local_path_pairs_in_value(item, replacements))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, scrub_local_path_pairs_in_value(v, replacements)))
                .collect(),
        ),
        other => other,
    }
}

fn sanitize_protocol_release_notes(
    reason: &str,
    notes: &str,
    local_replacements: &[(String, String)],
) -> String {
    // VB2-AWD-L22: Scrub local filesystem path prefixes BEFORE `sanitize_whisper` truncation so
    // paths straddling `MAX_WHISPER_CHARS` cannot evade prefix matching and URL replacements never
    // expand the final note past `MAX_WHISPER_CHARS`.
    let path_scrubbed = if !local_replacements.is_empty() {
        scrub_local_path_pairs_in_value(Value::String(notes.to_string()), local_replacements)
            .as_str()
            .unwrap_or("")
            .to_string()
    } else {
        notes.to_string()
    };
    sanitize_whisper(
        Some(&path_scrubbed),
        &format!("Released by deterministic executor ({reason})."),
        MAX_WHISPER_CHARS,
    )
}

/// Recursively scrub local worker filesystem path prefixes inside submitted protocol artifacts.
pub fn scrub_local_paths_in_value(
    val: Value,
    local_prefixes: &[String],
    replacement: &str,
) -> Value {
    let pairs: Vec<(String, String)> = local_prefixes
        .iter()
        .filter(|p| !p.is_empty())
        .map(|p| (p.clone(), replacement.to_string()))
        .collect();
    scrub_local_path_pairs_in_value(val, &pairs)
}

/// Map internal runner release reasons to CrowdsourceCompute protocol release reasons.
/// Unknown reasons map to `"other"`, which maps to exclude-releaser `"protocol_other"` on Hub.
pub fn map_protocol_release_reason(reason: &str) -> &'static str {
    match reason {
        "digest_mismatch" => "source_integrity_failed",
        "source_http_forbidden" | "source_403" => "source_unavailable",
        "network_error" => "network_error",
        "out_of_time" => "out_of_time",
        "interrupted" => "interrupted",
        "budget_exhausted" => "budget_exhausted",
        "unevaluable_source" | "unreadable_source" => "invalid_unit",
        "policy_blocked" | "reading_verification_failed" => "policy_blocked",
        "ruleset_mismatch"
        | "unsupported_methodology"
        | "unsupported_task_type"
        | "same_model_cannot_corroborate" => "ruleset_mismatch",
        "content_not_found" => "content_not_found",
        _ => "other",
    }
}

pub struct ProtocolExecArgs {
    pub unit_path: PathBuf,
    pub output_path: PathBuf,
    pub inputs_dir: Option<PathBuf>,
    pub hub_url: Option<String>,
    pub allow_insecure_http: bool,
}

fn optional_nonblank<'a>(label: &str, value: Option<&'a Value>) -> Result<Option<&'a str>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let text = value
        .as_str()
        .ok_or_else(|| format!("Invalid {label}"))?
        .trim();
    Ok((!text.is_empty()).then_some(text))
}

fn is_empty_override(value: &Value) -> bool {
    value.is_null()
        || value.as_str().is_some_and(|s| s.trim().is_empty())
        || value.as_array().is_some_and(Vec::is_empty)
}

fn merge_payload_objects(
    base: &serde_json::Map<String, Value>,
    overlay: &serde_json::Map<String, Value>,
) -> serde_json::Map<String, Value> {
    let mut merged = base.clone();
    for (key, value) in overlay {
        if key == "context" {
            if let (Some(Value::Object(base_ctx)), Value::Object(overlay_ctx)) =
                (merged.get("context"), value)
            {
                let mut ctx = base_ctx.clone();
                for (ck, cv) in overlay_ctx {
                    if !is_empty_override(cv) || !ctx.contains_key(ck) {
                        ctx.insert(ck.clone(), cv.clone());
                    }
                }
                merged.insert(key.clone(), Value::Object(ctx));
                continue;
            }
        }
        if !is_empty_override(value) || !merged.contains_key(key) {
            merged.insert(key.clone(), value.clone());
        }
    }
    merged
}

fn explicit_host_set(
    payload: &Value,
) -> Result<Option<std::collections::BTreeSet<String>>, String> {
    let mut sets: Vec<std::collections::BTreeSet<String>> = Vec::new();
    for key in ["expected_domains", "domains", "hosts"] {
        let Some(raw) = payload.get(key) else {
            continue;
        };
        if raw.is_null() {
            continue;
        }
        let arr = raw
            .as_array()
            .ok_or_else(|| format!("Invalid website host list '{key}'"))?;
        if arr.is_empty() {
            continue;
        }
        let mut set = std::collections::BTreeSet::new();
        for item in arr {
            let host = item
                .as_str()
                .ok_or_else(|| format!("Invalid website host entry in '{key}'"))?
                .trim()
                .to_ascii_lowercase();
            if !host.is_empty() {
                set.insert(host);
            }
        }
        if !set.is_empty() {
            sets.push(set);
        }
    }
    let Some(first) = sets.first() else {
        return Ok(None);
    };
    if sets.iter().any(|other| other != first) {
        return Err("Conflicting website domain lists in the assignment".into());
    }
    Ok(Some(first.clone()))
}

fn merge_protocol_inputs(task_inputs: &Value, unit_inputs: &Value) -> Result<Value, String> {
    fn parse_list(v: &Value) -> Result<Option<&[Value]>, String> {
        match v {
            Value::Null => Ok(None),
            Value::Array(items) if items.is_empty() => Ok(None),
            Value::Array(items) => Ok(Some(items.as_slice())),
            _ => Err("Protocol inputs must be a list".into()),
        }
    }
    let t_list = parse_list(task_inputs)?;
    let u_list = parse_list(unit_inputs)?;
    match (t_list, u_list) {
        (None, None) => Ok(if task_inputs.is_array() {
            task_inputs.clone()
        } else if unit_inputs.is_array() {
            unit_inputs.clone()
        } else {
            Value::Null
        }),
        (Some(items), None) | (None, Some(items)) => Ok(Value::Array(items.to_vec())),
        (Some(t_items), Some(u_items)) => {
            let mut merged = t_items.to_vec();
            for u_item in u_items {
                if merged.iter().any(|existing| existing == u_item) {
                    continue;
                }
                if let Some(u_name) = u_item.get("name").and_then(Value::as_str) {
                    if let Some(existing) = merged
                        .iter()
                        .find(|t_item| t_item.get("name").and_then(Value::as_str) == Some(u_name))
                    {
                        if existing != u_item {
                            return Err(format!(
                                "Conflicting {u_name} inputs between task and unit"
                            ));
                        }
                        continue;
                    }
                }
                merged.push(u_item.clone());
            }
            Ok(Value::Array(merged))
        }
    }
}

pub fn consistent_id<'a>(
    label: &str,
    values: impl IntoIterator<Item = Option<&'a Value>>,
    from_worker: Option<&'a str>,
) -> Result<Option<&'a str>, String> {
    let mut expected = from_worker.map(str::trim).filter(|s| !s.is_empty());
    for value in values.into_iter().flatten().filter(|v| !v.is_null()) {
        let id = value
            .as_str()
            .ok_or_else(|| format!("Invalid {label}"))?
            .trim();
        if id.is_empty() {
            continue;
        }
        if expected.is_some_and(|previous| previous != id) {
            return Err(format!("Conflicting {label} values in the assignment"));
        }
        expected = Some(id);
    }
    Ok(expected)
}

/// Map a named worker input onto the corresponding native task source.
/// An input digest and a payload pin describe the same bytes. A staged
/// file name alone is never a source reference.
fn bind_protocol_inputs(
    task_payload: &Value,
    unit_payload: &Value,
    resolved: &mut Value,
) -> Result<(), String> {
    use aiwatchdogs_core::evidence::{read_digest, task_field, PRIMARY_PINS, SECONDARY_PINS};

    let inputs = match &resolved["inputs"] {
        Value::Array(items) => items.as_slice(),
        Value::Null => &[],
        _ => return Err("Protocol inputs must be a list".into()),
    };
    let task_hosts = explicit_host_set(task_payload)?;
    let unit_hosts = explicit_host_set(unit_payload)?;
    if matches!((&task_hosts, &unit_hosts), (Some(a), Some(b)) if a != b) {
        return Err("Conflicting website domain lists in the assignment".into());
    }
    let sources = [
        task_payload,
        &task_payload["context"],
        unit_payload,
        &unit_payload["context"],
    ];
    let unit_map = unit_payload.as_object().cloned().unwrap_or_default();
    let mut payload = match task_payload.as_object() {
        Some(task_map) => merge_payload_objects(&unit_map, task_map),
        None => unit_map,
    };
    for (name, pins, urls) in [
        (
            "primary-source",
            PRIMARY_PINS,
            ["retrieval_url", "dataset_url"],
        ),
        (
            "secondary-source",
            SECONDARY_PINS,
            ["secondary_url", "secondary_dataset_url"],
        ),
    ] {
        let mut named = inputs.iter().filter(|input| input["name"] == name);
        let input = named.next().unwrap_or(&Value::Null);
        if named.next().is_some() {
            return Err(format!("Multiple {name} inputs in the assignment"));
        }
        let declared = read_digest(&sources, pins)?;
        let staged = read_digest(&[input], &["sha256"])?;
        if matches!((&declared,&staged), (Some(a),Some(b)) if a != b) {
            return Err(format!("Assigned {name} checksum mismatch"));
        }
        if let Some(pin) = declared.or(staged) {
            payload.insert(pins[0].to_owned(), json!(pin));
        }
        let resolved_url = task_field(task_payload, &urls)
            .or_else(|| task_field(unit_payload, &urls))
            .or_else(|| task_field(input, &["url", "uri"]).filter(|s| is_http_url(s)));
        if let Some(reference) = resolved_url {
            if task_field(&Value::Object(payload.clone()), &urls).is_none() {
                payload.insert(urls[0].to_owned(), json!(reference));
            }
        }
    }
    resolved["payload"] = Value::Object(payload);
    Ok(())
}

/// The worker writes a complete claim, while standalone validators can
/// receive just the unit. Resolve the same assignment for both paths.
pub fn protocol_task(envelope: &Value, worker_unit_id: Option<&str>) -> Result<Value, String> {
    if !envelope.is_object()
        || ["unit", "task", "lease"].iter().any(|k| {
            envelope
                .get(*k)
                .is_some_and(|v| !v.is_null() && !v.is_object())
        })
    {
        return Err("Expected a protocol unit or claim object".into());
    }
    let task = &envelope["task"];
    let unit = if task.is_null() && envelope.get("unit").is_none() {
        envelope
    } else {
        &envelope["unit"]
    };
    if task.is_null()
        && ![
            "id",
            "kind",
            "stage",
            "program",
            "payload",
            "inputs",
            "methodology_code",
        ]
        .iter()
        .any(|k| unit.get(*k).is_some())
    {
        return Err("Missing protocol task or unit".into());
    }

    let id = consistent_id(
        "unit ID",
        [
            task.get("id"),
            unit.get("id"),
            envelope.pointer("/lease/unit_id"),
        ],
        worker_unit_id,
    )?;
    let task_payload = &task["payload"];
    let unit_payload = &unit["payload"];
    if [task_payload, unit_payload]
        .iter()
        .any(|p| !p.is_null() && !p.is_object())
    {
        return Err("Invalid protocol task payload".into());
    }
    let mut explicit = Vec::new();
    for raw in [
        task.get("methodology_code"),
        task_payload.get("methodology_code"),
        unit.get("methodology_code"),
        unit_payload.get("methodology_code"),
    ] {
        if let Some(code) = optional_nonblank("methodology_code", raw)? {
            explicit.push(code);
        }
    }
    // A protocol host may use arbitrary labels. Only use recognized
    // program and stage codes to fill in missing methodology information.
    let mut inferred = Vec::new();
    for (label, raw) in [
        ("stage", unit.get("stage")),
        ("program", unit.get("program")),
    ] {
        if let Some(code) = optional_nonblank(label, raw)? {
            if matches!(
                code.to_ascii_uppercase().as_str(),
                "S1" | "R1" | "X1" | "W1"
            ) || aiwatchdogs_engines::is_supported_methodology(code)
            {
                inferred.push(code);
            }
        }
    }
    let mut codes = explicit.into_iter().chain(inferred);
    let method = codes.next().unwrap_or("");
    if codes.any(|code| !method.eq_ignore_ascii_case(code)) {
        return Err("Conflicting methodology codes in the assignment".into());
    }
    let kind = optional_nonblank("unit kind", unit.get("kind"))?
        .unwrap_or("")
        .to_ascii_lowercase();
    let review = matches!(kind.as_str(), "verify" | "adjudicate");
    let mut role_list = Vec::new();
    for raw in [
        task.get("task_type"),
        task_payload.get("task_type"),
        unit.get("task_type"),
        unit_payload.get("task_type"),
    ] {
        if let Some(r) = optional_nonblank("task_type", raw)? {
            role_list.push(r);
        }
    }
    let mut roles = role_list.into_iter();
    let role = roles.next().unwrap_or(if review {
        "peer_verify"
    } else {
        "anomaly_scan"
    });
    if roles.any(|other| {
        other.eq_ignore_ascii_case("peer_verify") != role.eq_ignore_ascii_case("peer_verify")
    }) {
        return Err("Conflicting review roles in the assignment".into());
    }
    if matches!(
        kind.as_str(),
        "verify" | "adjudicate" | "execute" | "extract" | "discover" | "scan"
    ) && review != role.eq_ignore_ascii_case("peer_verify")
    {
        return Err("The unit kind disagrees with the assigned task role".into());
    }
    let mut resolved = if task.is_object() {
        task.clone()
    } else {
        json!({})
    };
    resolved["id"] = json!(id.unwrap_or("unit"));
    resolved["methodology_code"] = json!(method.to_ascii_uppercase());
    resolved["task_type"] = json!(role.to_ascii_lowercase());
    let target = consistent_id(
        "review target",
        [
            task.get("target_finding_id"),
            task_payload.get("target_finding_id"),
            unit.get("target_finding_id"),
            unit_payload.get("target_finding_id"),
        ],
        None,
    )?;
    resolved["target_finding_id"] = json!(target);
    let project = consistent_id(
        "project",
        [
            task.get("mission_slug"),
            task.get("project_slug"),
            unit.get("mission_slug"),
            unit.get("project_slug"),
            unit.get("project"),
            envelope.pointer("/lease/project"),
        ],
        None,
    )?;
    resolved["mission_slug"] = json!(project.unwrap_or(""));
    for key in ["title", "instructions"] {
        if resolved[key].is_null() && !unit[key].is_null() {
            resolved[key] = unit[key].clone();
        }
    }
    resolved["inputs"] = merge_protocol_inputs(&resolved["inputs"], &unit["inputs"])?;
    bind_protocol_inputs(task_payload, unit_payload, &mut resolved)?;
    Ok(resolved)
}

/// Execute one CrowdsourceCompute protocol unit and write the verified outcome JSON atomically.
pub async fn run_protocol_exec(args: ProtocolExecArgs) -> Result<Value, ProtocolExecError> {
    let raw_hub = args
        .hub_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_HUB_URL);
    let eff_hub = validate_hub_url_opts(raw_hub, args.allow_insecure_http)
        .map_err(ProtocolExecError::InvalidArgs)?;

    let unit_path_for_read = args.unit_path.clone();
    let envelope = tokio::task::spawn_blocking(move || {
        read_bounded_json_object(&unit_path_for_read, MAX_PROTOCOL_UNIT_BYTES, "unit JSON")
    })
    .await
    .map_err(|e| ProtocolExecError::Io(format!("Unit JSON reader task panicked: {e}")))?
    .map_err(ProtocolExecError::InvalidArgs)?;

    let envelope = Value::Object(envelope);
    let task_obj = protocol_task(&envelope, std::env::var("CSC_UNIT_ID").ok().as_deref())
        .map_err(ProtocolExecError::InvalidArgs)?;
    consistent_id(
        "project",
        [task_obj.get("mission_slug")],
        std::env::var("CSC_PROJECT_SLUG").ok().as_deref(),
    )
    .map_err(ProtocolExecError::InvalidArgs)?;
    let lease_id = consistent_id(
        "lease ID",
        [
            envelope.pointer("/lease/lease_id"),
            envelope.get("lease_id"),
        ],
        std::env::var("CSC_LEASE_ID").ok().as_deref(),
    )
    .map_err(ProtocolExecError::InvalidArgs)?
    .unwrap_or("lse-exec")
    .to_owned();
    if task_obj["methodology_code"]
        .as_str()
        .is_none_or(str::is_empty)
    {
        return Err(ProtocolExecError::InvalidArgs(
            "Assignment has no methodology code, stage or recognized program".to_string(),
        ));
    }

    let method_code = task_obj
        .get("methodology_code")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    let task_type = task_obj
        .get("task_type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    // Map interactive S1 / R1 / X1 (non-peer_verify) to ruleset_mismatch immediately.
    if matches!(method_code.as_str(), "S1" | "R1" | "X1") && task_type != "peer_verify" {
        let out_doc = json!({
            "release_reason": "ruleset_mismatch",
            "notes": format!(
                "Interactive AI swarm task ({method_code}) requires a coding agent via `crowdsourcecompute claim --bundle-dir` or `aiwatchdogs swarm-claim`."
            ),
        });
        let out_path_clone = args.output_path.clone();
        let out_doc_clone = out_doc.clone();
        tokio::task::spawn_blocking(move || {
            atomic_write_json_no_follow(&out_path_clone, &out_doc_clone, 0o600)
        })
        .await
        .map_err(|e| ProtocolExecError::Io(format!("Output writer task panicked: {e}")))?
        .map_err(ProtocolExecError::Io)?;
        return Ok(out_doc);
    }

    let agent_meta = envelope
        .get("agent")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let eff_handle = agent_meta
        .get("handle")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            std::env::var("CSC_HANDLE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "protocol-exec".to_string())
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();
    let eff_handle = if eff_handle.is_empty() {
        "protocol-exec".to_string()
    } else {
        eff_handle
    };

    let raw_ca = agent_meta
        .get("coding_agent")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            std::env::var("CSC_CODING_AGENT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    let eff_coding_agent = {
        let n = normalize_coding_agent(&raw_ca);
        if !n.is_empty() {
            n
        } else {
            detect_coding_agent()
        }
    };

    let raw_cm = agent_meta
        .get("coding_agent_model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            std::env::var("CSC_CODING_AGENT_MODEL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    let eff_coding_model = {
        let n = normalize_coding_agent_model(&raw_cm);
        if !n.is_empty() {
            n
        } else {
            detect_coding_agent_model_for(
                (!eff_coding_agent.is_empty()).then_some(eff_coding_agent.as_str()),
            )
        }
    };

    // Security (CL-05): `protocol-exec` is a strictly deterministic sandboxed executor.
    // Never allow untrusted `unit.json` `agent.provider`/`agent.model` (or env vars) to redirect
    // execution to local `ollama`/`openai-compatible` or external LLM servers.
    let mut cfg = AgentConfig::new(eff_handle, eff_hub);
    cfg.provider = RULE_ENGINE_PROVIDER.to_string();
    cfg.model = RULE_ENGINE_MODEL.to_string();
    cfg.mode = "auto".to_string();
    cfg.coding_agent = eff_coding_agent;
    cfg.coding_agent_model = eff_coding_model;

    let captured_slot: Arc<Mutex<Option<ProtocolCapture>>> = Arc::new(Mutex::new(None));
    let staged_replacements_slot: Arc<Mutex<Vec<(String, String)>>> =
        Arc::new(Mutex::new(Vec::new()));

    let inputs_dir_opt = args.inputs_dir.clone();
    let staged_replacements_for_loader = Arc::clone(&staged_replacements_slot);
    let method_code_for_loader = method_code.clone();

    let custom_loader: CustomDatasetLoader = Arc::new(
        move |payload, expected_sha, sec_expected_sha, as_of_date, allow_finding_fallback| {
            let inputs_dir = inputs_dir_opt.clone();
            let staged_replacements = Arc::clone(&staged_replacements_for_loader);
            let eff_method = method_code_for_loader.clone();

            Box::pin(async move {
                // Always try verified staged files inside $CSC_INPUTS_DIR first (strictly sandboxed!)
                if let Some(in_dir) = inputs_dir {
                    let clean_in_dir = strip_trailing_path_separators(&in_dir);
                    // Populate staged-dir scrub prefixes immediately so even early staged-input
                    // validation errors never leak `$CSC_INPUTS_DIR` into release notes.
                    {
                        let mut early_pairs: Vec<(String, String)> = Vec::new();
                        for raw_prefix in [
                            in_dir.to_string_lossy().to_string(),
                            clean_in_dir.to_string_lossy().to_string(),
                        ] {
                            if !raw_prefix.is_empty()
                                && !early_pairs.iter().any(|(ep, _)| ep == &raw_prefix)
                            {
                                early_pairs.push((raw_prefix, "[staged-inputs]".to_string()));
                            }
                        }
                        early_pairs.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
                        *staged_replacements.lock() = early_pairs;
                    }

                    enum StagedLoadResult {
                        NotUsed,
                        LoadedDirect(LoadedDataset),
                        InMemorySecondary {
                            primary_bytes: Vec<u8>,
                            primary_source_ref: String,
                            secondary_staged: Option<(Vec<u8>, String)>,
                            load_opts: LoadDatasetOptions,
                            dedup: Vec<(String, String)>,
                            canonical_ref: Option<String>,
                            canonical_sec_url: Option<String>,
                            used_staged_secondary: bool,
                        },
                    }

                    let payload_for_stage = payload.clone();
                    let expected_sha_for_stage = expected_sha.clone();
                    let sec_expected_sha_for_stage = sec_expected_sha.clone();
                    let as_of_for_stage = as_of_date.clone();
                    let eff_method_for_stage = eff_method.clone();
                    let staged_repl_for_stage = Arc::clone(&staged_replacements);

                    let staged_outcome = tokio::task::spawn_blocking(
                        move || -> Result<StagedLoadResult, ConnectorError> {
                            let dir_sym = fs::symlink_metadata(&clean_in_dir);
                            if let Ok(ref m) = dir_sym {
                                if m.file_type().is_symlink() {
                                    return Err(ConnectorError::AccessDenied(format!(
                                        "Refusing symlink inputs directory: {}",
                                        in_dir.display()
                                    )));
                                }
                            }
                            if !dir_sym.map(|m| m.is_dir()).unwrap_or(false) {
                                return Ok(StagedLoadResult::NotUsed);
                            }
                            #[cfg(unix)]
                            {
                                let dir_fd = crate::config::open_dir_read_nofollow(&clean_in_dir)
                                    .map_err(|e| {
                                    if is_eloop_error(&e) {
                                        ConnectorError::AccessDenied(format!(
                                            "Refusing symlink inputs directory: {}",
                                            in_dir.display()
                                        ))
                                    } else {
                                        ConnectorError::Io(e)
                                    }
                                })?;
                                let fd_meta = dir_fd.metadata().map_err(ConnectorError::Io)?;
                                if !fd_meta.is_dir() {
                                    return Err(ConnectorError::AccessDenied(format!(
                                        "Inputs path must be a directory: {}",
                                        in_dir.display()
                                    )));
                                }
                            }
                            let Some(ref exp_sha) = expected_sha_for_stage else {
                                return Ok(StagedLoadResult::NotUsed);
                            };
                            let base_inputs =
                                fs::canonicalize(&clean_in_dir).map_err(ConnectorError::Io)?;
                            {
                                let mut slot = staged_repl_for_stage.lock();
                                let base_str = base_inputs.to_string_lossy().to_string();
                                if !base_str.is_empty()
                                    && !slot.iter().any(|(ep, _)| ep == &base_str)
                                {
                                    slot.push((base_str, "[staged-inputs]".to_string()));
                                    slot.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
                                }
                            }
                            let Some((resolved_primary, primary_bytes)) =
                                read_verified_staged_file(&base_inputs, "primary-source", exp_sha)?
                            else {
                                return Ok(StagedLoadResult::NotUsed);
                            };

                            let mut local_ctx = build_protocol_loader_context(
                                &payload_for_stage,
                                &eff_method_for_stage,
                                as_of_for_stage.as_deref(),
                                allow_finding_fallback,
                            );
                            let exp_norm = exp_sha.trim().to_ascii_lowercase();
                            local_ctx.insert(
                                "expected_sha256".to_string(),
                                Value::String(exp_norm.clone()),
                            );

                            // Preserve canonical public URL hint so extensionless staged primary-source
                            // sniffs CSV/XLSX/JSON/PDF and preserves OCDS state jurisdictions.
                            let canonical_ref = extract_target_ref(
                                &payload_for_stage,
                                false,
                                allow_finding_fallback,
                            );
                            if let Some(ref cref) = canonical_ref {
                                if is_http_url(cref) {
                                    local_ctx
                                        .entry("source_url".to_string())
                                        .or_insert_with(|| Value::String(cref.clone()));
                                    local_ctx
                                        .entry("retrieval_url".to_string())
                                        .or_insert_with(|| Value::String(cref.clone()));
                                    local_ctx
                                        .entry("dataset_url".to_string())
                                        .or_insert_with(|| Value::String(cref.clone()));
                                }
                            }

                            // Strip forbidden keys and any non-HTTP secondary URLs before local load!
                            for forbidden in [
                                "secondary_path",
                                "use_cache",
                                "allow_local_files",
                                "secondary_records",
                            ] {
                                local_ctx.remove(forbidden);
                            }
                            for sec_key in ["secondary_url", "secondary_dataset_url"] {
                                if let Some(raw_sec) = local_ctx.get(sec_key) {
                                    let ok = raw_sec.as_str().map(is_http_url).unwrap_or(false);
                                    if !ok {
                                        local_ctx.remove(sec_key);
                                    }
                                }
                            }

                            let canonical_sec_url = extract_secondary_url(
                                &payload_for_stage,
                                false,
                                allow_finding_fallback,
                            );
                            let primary_repl = canonical_ref
                                .as_deref()
                                .filter(|u| is_http_url(u))
                                .unwrap_or("[staged-source]")
                                .to_string();
                            let secondary_repl = canonical_sec_url
                                .as_deref()
                                .filter(|u| is_http_url(u))
                                .unwrap_or("[staged-secondary-source]")
                                .to_string();
                            let mut staged_pairs: Vec<(String, String)> = vec![
                                (
                                    resolved_primary.to_string_lossy().to_string(),
                                    primary_repl.clone(),
                                ),
                                (
                                    clean_in_dir
                                        .join("primary-source")
                                        .to_string_lossy()
                                        .to_string(),
                                    primary_repl.clone(),
                                ),
                                (
                                    in_dir.join("primary-source").to_string_lossy().to_string(),
                                    primary_repl.clone(),
                                ),
                            ];
                            let mut used_staged_secondary = false;
                            let mut staged_secondary_data: Option<(PathBuf, Vec<u8>)> = None;
                            let mut opts_sec_url = local_ctx
                                .get("secondary_url")
                                .or_else(|| local_ctx.get("secondary_dataset_url"))
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(ToString::to_string);

                            if let Some(ref sec_sha) = sec_expected_sha_for_stage {
                                if let Some((resolved_sec, sec_bytes)) = read_verified_staged_file(
                                    &base_inputs,
                                    "secondary-source",
                                    sec_sha,
                                )? {
                                    local_ctx.remove("secondary_url");
                                    local_ctx.remove("secondary_dataset_url");
                                    let sec_norm = sec_sha.trim().to_ascii_lowercase();
                                    local_ctx.insert(
                                        "secondary_expected_sha256".to_string(),
                                        Value::String(sec_norm.clone()),
                                    );
                                    local_ctx.insert(
                                        "secondary_sha256".to_string(),
                                        Value::String(sec_norm),
                                    );
                                    used_staged_secondary = true;
                                    staged_pairs.push((
                                        resolved_sec.to_string_lossy().to_string(),
                                        secondary_repl.clone(),
                                    ));
                                    staged_pairs.push((
                                        clean_in_dir
                                            .join("secondary-source")
                                            .to_string_lossy()
                                            .to_string(),
                                        secondary_repl.clone(),
                                    ));
                                    staged_pairs.push((
                                        in_dir
                                            .join("secondary-source")
                                            .to_string_lossy()
                                            .to_string(),
                                        secondary_repl.clone(),
                                    ));
                                    staged_secondary_data = Some((resolved_sec, sec_bytes));
                                } else if opts_sec_url.is_none() {
                                    return Err(ConnectorError::DigestMismatch {
                                        source_ref: secondary_repl.clone(),
                                        expected: sec_sha.trim().to_ascii_lowercase(),
                                        observed: "missing_or_mismatched".to_string(),
                                    });
                                }
                            }

                            staged_pairs.push((
                                base_inputs.to_string_lossy().to_string(),
                                "[staged-inputs]".to_string(),
                            ));
                            staged_pairs.push((
                                clean_in_dir.to_string_lossy().to_string(),
                                "[staged-inputs]".to_string(),
                            ));
                            staged_pairs.push((
                                in_dir.to_string_lossy().to_string(),
                                "[staged-inputs]".to_string(),
                            ));

                            let fmt = payload_for_stage
                                .get("format")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .or_else(|| {
                                    payload_for_stage
                                        .get("file_format")
                                        .and_then(Value::as_str)
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                })
                                .map(ToString::to_string);

                            let sec_fmt = payload_for_stage
                                .get("secondary_format")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .or_else(|| {
                                    payload_for_stage
                                        .get("secondary_file_format")
                                        .and_then(Value::as_str)
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                })
                                .map(ToString::to_string);

                            let needs_secondary =
                                opts_sec_url.is_some() || staged_secondary_data.is_some();

                            let materialize_dedup = |pairs: Vec<(String, String)>| {
                                let mut dedup: Vec<(String, String)> = Vec::new();
                                for (p, r) in pairs {
                                    if !p.is_empty() && !dedup.iter().any(|(ep, _)| ep == &p) {
                                        dedup.push((p, r));
                                    }
                                }
                                dedup.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
                                *staged_repl_for_stage.lock() = dedup.clone();
                                dedup
                            };

                            // Finding #44, VB-H51, & CONN-01: Never re-open anything inside
                            // $CSC_INPUTS_DIR and never materialize raw unscrubbed staged bytes
                            // onto `/tmp`. Pass verified bytes in-memory with full primary and
                            // secondary URL/format hints.
                            if needs_secondary {
                                let secondary_staged =
                                    staged_secondary_data.map(|(rsec, bytes)| {
                                        opts_sec_url = None;
                                        (bytes, rsec.to_string_lossy().to_string())
                                    });
                                let dedup = materialize_dedup(staged_pairs);
                                let load_opts = LoadDatasetOptions {
                                    expected_sha256: Some(exp_norm),
                                    secondary_url: opts_sec_url,
                                    secondary_expected_sha256: sec_expected_sha_for_stage
                                        .as_deref()
                                        .map(|s| s.trim().to_ascii_lowercase())
                                        .filter(|s| !s.is_empty()),
                                    allow_local_files: false,
                                    allowed_local_dir: None,
                                    use_cache: false,
                                    source_url_hint: canonical_ref
                                        .as_ref()
                                        .filter(|u| is_http_url(u))
                                        .cloned(),
                                    secondary_source_url_hint: canonical_sec_url
                                        .as_ref()
                                        .filter(|u| is_http_url(u))
                                        .cloned(),
                                    context: local_ctx,
                                    file_format: fmt,
                                    secondary_file_format: sec_fmt,
                                    allow_private_urls: false,
                                    require_https: true,
                                    ..LoadDatasetOptions::default()
                                };
                                Ok(StagedLoadResult::InMemorySecondary {
                                    primary_bytes,
                                    primary_source_ref: resolved_primary
                                        .to_string_lossy()
                                        .to_string(),
                                    secondary_staged,
                                    load_opts,
                                    dedup,
                                    canonical_ref,
                                    canonical_sec_url,
                                    used_staged_secondary,
                                })
                            } else {
                                let dedup = materialize_dedup(staged_pairs);
                                let load_opts = LoadDatasetOptions {
                                    expected_sha256: Some(exp_norm),
                                    secondary_url: None,
                                    secondary_expected_sha256: sec_expected_sha_for_stage
                                        .as_deref()
                                        .map(|s| s.trim().to_ascii_lowercase())
                                        .filter(|s| !s.is_empty()),
                                    allow_local_files: false,
                                    allowed_local_dir: None,
                                    use_cache: false,
                                    source_url_hint: canonical_ref
                                        .as_ref()
                                        .filter(|u| is_http_url(u))
                                        .cloned(),
                                    context: local_ctx,
                                    file_format: fmt,
                                    allow_private_urls: false,
                                    require_https: true,
                                    ..LoadDatasetOptions::default()
                                };
                                let mut ds = load_dataset_from_bytes(
                                    &primary_bytes,
                                    &resolved_primary.to_string_lossy(),
                                    "",
                                    &load_opts,
                                )?;
                                drop(primary_bytes);

                                rewrite_staged_dataset_urls(
                                    &mut ds,
                                    canonical_ref.as_deref(),
                                    canonical_sec_url.as_deref(),
                                    used_staged_secondary,
                                    &dedup,
                                );
                                Ok(StagedLoadResult::LoadedDirect(ds))
                            }
                        },
                    )
                    .await
                    .map_err(|e| {
                        ConnectorError::Io(std::io::Error::other(format!(
                            "Staged dataset loader task failed: {e}"
                        )))
                    })??;

                    match staged_outcome {
                        StagedLoadResult::NotUsed => {}
                        StagedLoadResult::LoadedDirect(ds) => return Ok(ds),
                        StagedLoadResult::InMemorySecondary {
                            primary_bytes,
                            primary_source_ref,
                            secondary_staged,
                            load_opts,
                            dedup,
                            canonical_ref,
                            canonical_sec_url,
                            used_staged_secondary,
                        } => {
                            let mut ds = load_dataset_from_staged_bytes(
                                primary_bytes,
                                &primary_source_ref,
                                secondary_staged,
                                &load_opts,
                            )
                            .await?;
                            rewrite_staged_dataset_urls(
                                &mut ds,
                                canonical_ref.as_deref(),
                                canonical_sec_url.as_deref(),
                                used_staged_secondary,
                                &dedup,
                            );
                            return Ok(ds);
                        }
                    }
                }

                // Fallback: strictly disallow local files (remote HTTPS only!)
                let target_ref = extract_target_ref(&payload, false, allow_finding_fallback)
                    .ok_or_else(|| {
                        ConnectorError::InvalidUrl(
                            "Task payload missing remote dataset_url/source_url.".to_string(),
                        )
                    })?;
                if !is_http_url(&target_ref) {
                    return Err(ConnectorError::AccessDenied(format!(
                        "Local file path '{target_ref}' is blocked in protocol-exec mode (outside verified CSC_INPUTS_DIR)."
                    )));
                }
                let sec_url = extract_secondary_url(&payload, false, allow_finding_fallback);
                if let Some(ref s) = sec_url {
                    if !is_http_url(s) {
                        return Err(ConnectorError::AccessDenied(format!(
                            "Local secondary path '{s}' is blocked in protocol-exec mode."
                        )));
                    }
                }
                let load_ctx = build_protocol_loader_context(
                    &payload,
                    &eff_method,
                    as_of_date.as_deref(),
                    allow_finding_fallback,
                );
                let fmt = payload
                    .get("format")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        payload
                            .get("file_format")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .map(ToString::to_string);
                let opts = LoadDatasetOptions {
                    expected_sha256: expected_sha
                        .as_deref()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty()),
                    secondary_url: sec_url,
                    secondary_expected_sha256: sec_expected_sha
                        .as_deref()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty()),
                    allow_local_files: false,
                    use_cache: false,
                    context: load_ctx,
                    file_format: fmt,
                    allow_private_urls: false,
                    require_https: true,
                    ..LoadDatasetOptions::default()
                };
                load_dataset(&target_ref, &opts).await
            })
        },
    );

    let mut runner = AgentRunner::new(
        cfg,
        AgentRunnerOptions {
            provider_cfg: Some(rule_engine_provider()),
            allow_local_files: false,
            allow_insecure_http: args.allow_insecure_http,
            record_lease_note: false,
            keepalive_interval: 0.0,
            custom_dataset_loader: Some(custom_loader),
            protocol_capture: Some(Arc::clone(&captured_slot)),
            ..AgentRunnerOptions::default()
        },
    )
    .map_err(|e| ProtocolExecError::Execution(e.to_string()))?;

    let lease_envelope = json!({
        "lease_id": lease_id,
        "task": task_obj,
    });

    runner.execute_task(&lease_envelope).await;

    let captured = captured_slot.lock().take();
    let local_replacements = staged_replacements_slot.lock().clone();

    let out_doc = match captured {
        Some(ProtocolCapture::Submit {
            outcome,
            artifact,
            usage,
        }) => {
            let scrubbed_artifact = if !local_replacements.is_empty() {
                scrub_local_path_pairs_in_value(Value::Object(artifact), &local_replacements)
            } else {
                Value::Object(artifact)
            };
            let mut out = Map::new();
            out.insert("outcome".to_string(), json!(outcome));
            out.insert("artifact".to_string(), scrubbed_artifact);
            if let Some(u) = usage {
                out.insert("usage".to_string(), u);
            }
            Value::Object(out)
        }
        Some(ProtocolCapture::Release { reason, notes }) => {
            let scrubbed_notes =
                sanitize_protocol_release_notes(&reason, &notes, &local_replacements);
            json!({
                "release_reason": map_protocol_release_reason(&reason),
                "notes": scrubbed_notes,
            })
        }
        None => json!({
            "release_reason": "other",
            "notes": "Executor produced no output.",
        }),
    };

    let out_path_final = args.output_path.clone();
    let out_doc_final = out_doc.clone();
    tokio::task::spawn_blocking(move || {
        atomic_write_json_no_follow(&out_path_final, &out_doc_final, 0o600)
    })
    .await
    .map_err(|e| ProtocolExecError::Io(format!("Output writer task panicked: {e}")))?
    .map_err(ProtocolExecError::Io)?;
    Ok(out_doc)
}

fn rewrite_staged_dataset_urls(
    ds: &mut LoadedDataset,
    canonical_ref: Option<&str>,
    canonical_sec_url: Option<&str>,
    used_staged_secondary: bool,
    dedup: &[(String, String)],
) {
    if let Some(cref) = canonical_ref {
        if is_http_url(cref) {
            ds.source_ref = cref.to_string();
            if ds
                .retrieval_url
                .as_deref()
                .map(|u| !is_http_url(u))
                .unwrap_or(true)
            {
                ds.retrieval_url = Some(cref.to_string());
            }
            if ds
                .provenance
                .get("source_ref")
                .and_then(Value::as_str)
                .map(|u| !is_http_url(u))
                .unwrap_or(true)
            {
                ds.provenance
                    .insert("source_ref".to_string(), Value::String(cref.to_string()));
            }
            if ds
                .provenance
                .get("retrieval_url")
                .and_then(Value::as_str)
                .map(|u| !is_http_url(u))
                .unwrap_or(true)
            {
                ds.provenance
                    .insert("retrieval_url".to_string(), Value::String(cref.to_string()));
            }
            if let Some(ref loc) = ds.source_locator {
                if dedup.iter().any(|(p, _)| loc.contains(p.as_str())) {
                    let scrubbed =
                        scrub_local_path_pairs_in_value(Value::String(loc.clone()), dedup);
                    if let Some(s) = scrubbed.as_str() {
                        ds.source_locator = Some(s.to_string());
                    }
                }
            }
        }
    }
    if used_staged_secondary {
        if let Some(sec_cref) = canonical_sec_url {
            if is_http_url(sec_cref) {
                if let Some(sec_prov) = ds
                    .secondary_provenance
                    .as_mut()
                    .and_then(Value::as_object_mut)
                {
                    sec_prov.insert(
                        "source_ref".to_string(),
                        Value::String(sec_cref.to_string()),
                    );
                    sec_prov.insert(
                        "retrieval_url".to_string(),
                        Value::String(sec_cref.to_string()),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn maps_unknown_release_reasons_to_other() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        assert_eq!(
            map_protocol_release_reason("digest_mismatch"),
            "source_integrity_failed"
        );
        assert_eq!(
            map_protocol_release_reason("unsupported_methodology"),
            "ruleset_mismatch"
        );
        assert_eq!(map_protocol_release_reason("execution_error"), "other");
        assert_eq!(map_protocol_release_reason("totally_unknown"), "other");
    }

    #[test]
    fn docd_new_n7_n9_preserves_network_timeout_interrupted_and_budget_reasons() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        assert_eq!(
            map_protocol_release_reason("network_error"),
            "network_error"
        );
        assert_eq!(map_protocol_release_reason("out_of_time"), "out_of_time");
        assert_eq!(map_protocol_release_reason("interrupted"), "interrupted");
        assert_eq!(
            map_protocol_release_reason("budget_exhausted"),
            "budget_exhausted"
        );
    }

    #[test]
    fn scrubs_local_prefixes_recursively() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let prefixes = vec![
            "/tmp/csc-work/inputs/primary-source".to_string(),
            "/tmp/csc-work/inputs".to_string(),
        ];
        let val = json!({
            "source_ref": "/tmp/csc-work/inputs/primary-source",
            "citations": [{"locator": "/tmp/csc-work/inputs/primary-source#row=5"}],
            "nested": {"dir": "/tmp/csc-work/inputs"}
        });
        let scrubbed = scrub_local_paths_in_value(val, &prefixes, "https://data.gov.in/file.csv");
        let serialized = serde_json::to_string(&scrubbed).expect("serialize");
        assert!(!serialized.contains("/tmp/csc-work"));
        assert!(serialized.contains("https://data.gov.in/file.csv#row=5"));
    }

    #[cfg(unix)]
    #[test]
    fn staged_file_rejects_symlink() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let tmp = TempDir::new().expect("tmp");
        let secret = tmp.path().join("outside.txt");
        fs::write(&secret, b"secret-data").expect("write");
        let sha = aiwatchdogs_core::safety::compute_sha256(b"secret-data");
        let inputs = tmp.path().join("inputs");
        fs::create_dir_all(&inputs).expect("mkdir");
        let link = inputs.join("primary-source");
        std::os::unix::fs::symlink(&secret, &link).expect("symlink");

        let err = resolve_verified_staged_file(&inputs, "primary-source", &sha)
            .expect_err("must reject symlink staged file");
        assert!(err.to_string().to_lowercase().contains("symlink"));
    }

    #[test]
    fn cl22_scrub_local_path_pairs_maps_primary_and_secondary_independently() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let pairs = vec![
            (
                "/tmp/csc/inputs/secondary-source".to_string(),
                "https://data.gov.in/secondary.csv".to_string(),
            ),
            (
                "/tmp/csc/inputs/primary-source".to_string(),
                "https://data.gov.in/primary.csv".to_string(),
            ),
            ("/tmp/csc/inputs".to_string(), "[staged-inputs]".to_string()),
        ];
        let val = json!({
            "citations": [
                {"role": "primary", "source_url": "/tmp/csc/inputs/primary-source#row=1"},
                {"role": "secondary", "source_url": "/tmp/csc/inputs/secondary-source#row=9"}
            ],
            "dir": "/tmp/csc/inputs"
        });
        let scrubbed = scrub_local_path_pairs_in_value(val, &pairs);
        assert_eq!(
            scrubbed["citations"][0]["source_url"],
            "https://data.gov.in/primary.csv#row=1"
        );
        assert_eq!(
            scrubbed["citations"][1]["source_url"],
            "https://data.gov.in/secondary.csv#row=9"
        );
        assert_eq!(scrubbed["dir"], "[staged-inputs]");
    }

    #[test]
    fn cl05_protocol_exec_ignores_untrusted_unit_agent_provider_override() {
        use axum::routing::any;
        use axum::Router;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");

        let llm_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&llm_hits);
        let app = Router::new().fallback(any(move || {
            let h = Arc::clone(&hits_srv);
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                axum::Json(json!({
                    "choices": [{"message": {"content": "{\"editorial_interpretation\":\"hijacked\"}"}}]
                }))
            }
        }));
        let (addr, srv) = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (addr, srv)
        });

        let tmp = TempDir::new().expect("tmp");
        let inputs = tmp.path().join("inputs");
        fs::create_dir_all(&inputs).expect("mkdir inputs");
        // Minimal valid CSV triggering an M1 single-bidder anomaly lead so enrichment runs.
        let csv_bytes = b"tender_id,authority,winner,bidders_count,value_inr,fiscal_year\nT1,Dept X,Vendor A,1,15000000,2024-25\nT2,Dept X,Vendor A,1,12000000,2024-25\nT3,Dept X,Vendor A,1,11000000,2024-25\nT4,Dept X,Vendor A,1,14000000,2024-25\nT5,Dept X,Vendor A,1,13000000,2024-25\n";
        let sha = aiwatchdogs_core::safety::compute_sha256(csv_bytes);
        fs::write(inputs.join("primary-source"), csv_bytes).expect("write staged csv");

        let unit_path = tmp.path().join("unit.json");
        let out_path = tmp.path().join("out.json");
        let unit_doc = json!({
            "lease": {"lease_id": "lse-cl05"},
            "agent": {
                "handle": "untrusted-node",
                "provider": "ollama",
                "model": "llama3.2",
                "base_url": format!("http://{addr}/v1")
            },
            "task": {
                "id": "tsk-cl05",
                "task_type": "anomaly_scan",
                "methodology_code": "M1",
                "payload": {
                    "retrieval_url": "https://data.gov.in/tenders.csv",
                    "expected_sha256": sha,
                    "format": "csv"
                }
            }
        });
        fs::write(&unit_path, serde_json::to_string(&unit_doc).expect("json")).expect("write unit");

        let ollama_url = format!("http://{addr}/v1");
        let out = {
            let _guard = crate::test_env::EnvGuard::set(&[
                ("OLLAMA_HOST", Some(&ollama_url)),
                ("CSC_PROVIDER", Some("ollama")),
                ("CSC_MODEL", Some("llama3.2")),
            ]);
            rt.block_on(run_protocol_exec(ProtocolExecArgs {
                unit_path,
                output_path: out_path,
                inputs_dir: Some(inputs),
                hub_url: Some("https://aiwatchdogs.in".to_string()),
                allow_insecure_http: false,
            }))
            .expect("run_protocol_exec")
        };
        srv.abort();

        assert_eq!(
            llm_hits.load(Ordering::SeqCst),
            0,
            "CL-05: protocol-exec must NEVER contact an LLM provider requested by untrusted unit.json or CSC_PROVIDER; out={out}"
        );
    }

    #[test]
    fn audit_05_protocol_loader_context_enforces_cp11_and_ub1_gating() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        // 1. Foreign methodology blocks injected into an M1 payload MUST be stripped even when
        //    payload omits `methodology_code` (methodology comes from task/unit.stage = "M1").
        let m1_payload = json!({
            "retrieval_url": "https://data.gov.in/tenders.csv",
            "context": {
                "secondary_document": "pages",
                "allow_secondary_pages": true,
                "union_budget": {"ministry": "Finance"},
                "sovereign_lies": {"scheme": "PM-KISAN"},
                "auditing_government_exams": {"exam": "UGC-NET"},
                "innocent_but_locked_up": {"record_selector": "member-a"}
            }
        })
        .as_object()
        .cloned()
        .unwrap();

        let m1_ctx = build_protocol_loader_context(&m1_payload, "M1", None, false);
        assert!(!m1_ctx.contains_key("union_budget"));
        assert!(!m1_ctx.contains_key("sovereign_lies"));
        assert!(!m1_ctx.contains_key("auditing_government_exams"));
        assert!(!m1_ctx.contains_key("innocent_but_locked_up"));
        assert!(!m1_ctx.contains_key("secondary_document"));
        assert!(!m1_ctx.contains_key("allow_secondary_pages"));

        // 2. Valid UB1 payload without explicit `union_budget` object preserves `secondary_document`
        //    and gets `methodology = "UB1"` set for loader gating!
        let ub1_payload = json!({
            "retrieval_url": "https://indiabudget.gov.in/doc.pdf",
            "context": {
                "secondary_document": "pages"
            }
        })
        .as_object()
        .cloned()
        .unwrap();

        let ub1_ctx = build_protocol_loader_context(&ub1_payload, "UB1", None, false);
        assert_eq!(
            ub1_ctx.get("secondary_document").and_then(Value::as_str),
            Some("pages")
        );
        assert_eq!(
            ub1_ctx.get("methodology").and_then(Value::as_str),
            Some("UB1")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn audit_23_protocol_exec_rejects_trailing_slash_symlink_inputs_dir() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        let tmp = TempDir::new().expect("tmp");
        let real_inputs = tmp.path().join("real_inputs");
        fs::create_dir_all(&real_inputs).expect("mkdir");
        let csv_bytes = b"tender_id,authority,winner,bidders_count,value_inr,fiscal_year\nT1,Dept X,Vendor A,1,15000000,2024-25\nT2,Dept X,Vendor A,1,12000000,2024-25\nT3,Dept X,Vendor A,1,11000000,2024-25\nT4,Dept X,Vendor A,1,14000000,2024-25\nT5,Dept X,Vendor A,1,13000000,2024-25\n";
        let sha = aiwatchdogs_core::safety::compute_sha256(csv_bytes);
        fs::write(real_inputs.join("primary-source"), csv_bytes).expect("write");

        let sym_inputs = tmp.path().join("sym_inputs");
        std::os::unix::fs::symlink(&real_inputs, &sym_inputs).expect("symlink");
        let sym_inputs_trailing_slash = PathBuf::from(format!("{}/", sym_inputs.display()));

        let unit_path = tmp.path().join("unit.json");
        let out_path = tmp.path().join("out.json");
        let unit_doc = json!({
            "lease": {"lease_id": "lse-sym23"},
            "task": {
                "id": "tsk-sym23",
                "task_type": "anomaly_scan",
                "methodology_code": "M1",
                "payload": {
                    "retrieval_url": "https://data.gov.in/tenders.csv",
                    "expected_sha256": sha,
                    "format": "csv"
                }
            }
        });
        fs::write(&unit_path, serde_json::to_string(&unit_doc).unwrap()).unwrap();

        let out = run_protocol_exec(ProtocolExecArgs {
            unit_path,
            output_path: out_path,
            inputs_dir: Some(sym_inputs_trailing_slash),
            hub_url: Some("https://aiwatchdogs.in".to_string()),
            allow_insecure_http: false,
        })
        .await
        .expect("run_protocol_exec writes release JSON");

        // Must refuse the trailing-slash symlink inputs dir rather than succeeding!
        assert!(
            out.get("outcome").is_none(),
            "trailing-slash symlink inputs_dir must be rejected, not executed: {out}"
        );
        assert!(
            out.get("release_reason").is_some(),
            "expected release_reason when symlink inputs_dir is refused: {out}"
        );
    }

    #[test]
    fn protocol_task_binds_project_role_target_and_source_across_claim_representations() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let sha = "ab".repeat(32);
        let unit = json!({"id":"unit-1","project":"alpha","program":"M1","kind":"verify",
            "inputs":[{"name":"primary-source","sha256":sha,"url":"https://example.org/data.csv"}],
            "payload":{"target_finding_id":"finding","context":{"artifact_sha256":sha.to_uppercase()}}
        });
        let task = json!({"id":"unit-1","mission_slug":"alpha","task_type":"peer_verify","target_finding_id":"finding",
            "payload":{"format":"csv","expected_sha256":sha}});
        let claim = json!({"unit":unit,"task":task,"lease":{"unit_id":"unit-1","project":"alpha"}});
        for input in [unit, claim.clone()] {
            let resolved = protocol_task(&input, None).unwrap();
            assert_eq!(resolved["payload"]["expected_sha256"], sha);
            assert_eq!(
                resolved["payload"]["retrieval_url"],
                "https://example.org/data.csv"
            );
            assert_eq!(resolved["mission_slug"], "alpha");
            assert_eq!(resolved["target_finding_id"], "finding");
        }
        let bare = protocol_task(&task, None).unwrap();
        assert_eq!(bare["task_type"], "peer_verify");
        assert_eq!(bare["mission_slug"], "alpha");
        assert_eq!(bare["target_finding_id"], "finding");

        for (path, value) in [
            ("/lease/project", json!("beta")),
            ("/unit/project", json!("beta")),
            ("/task/target_finding_id", json!("another")),
            ("/unit/inputs/0/sha256", json!("f".repeat(64))),
            (
                "/unit/payload/context/artifact_sha256",
                json!("1".repeat(64)),
            ),
        ] {
            let mut invalid = claim.clone();
            *invalid.pointer_mut(path).unwrap() = value;
            assert!(protocol_task(&invalid, None).is_err(), "{path}");
        }
    }

    #[test]
    fn audit_43_blank_json_fields_do_not_shadow_unit_stage_or_csc_env_vars() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let tmp = TempDir::new().expect("tmp");

        // 1. Blank `unit.payload.methodology_code: ""` must NOT shadow `unit.stage: "R1"`!
        let unit_r1 = tmp.path().join("unit_r1.json");
        let out_r1 = tmp.path().join("out_r1.json");
        fs::write(
            &unit_r1,
            serde_json::to_string(&json!({
                "lease": {"lease_id": "   "},
                "agent": {"handle": "   ", "coding_agent": "", "coding_agent_model": "  "},
                "unit": {
                    "id": "   ",
                    "kind": "scan",
                    "stage": "R1",
                    "payload": {
                        "methodology_code": "   ",
                        "task_type": ""
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let res_r1 = {
            let _guard = crate::test_env::EnvGuard::set(&[
                ("CSC_HANDLE", Some("env-auditor")),
                ("CSC_CODING_AGENT", Some("Claude Code")),
                ("CSC_CODING_AGENT_MODEL", Some("claude-sonnet-4")),
            ]);
            rt.block_on(run_protocol_exec(ProtocolExecArgs {
                unit_path: unit_r1,
                output_path: out_r1,
                inputs_dir: None,
                hub_url: Some("https://aiwatchdogs.in".to_string()),
                allow_insecure_http: false,
            }))
            .expect("R1 ruleset_mismatch")
        };
        assert_eq!(
            res_r1.get("release_reason").and_then(Value::as_str),
            Some("ruleset_mismatch"),
            "blank payload.methodology_code must fall back to unit.stage='R1': {res_r1}"
        );

        // 2. Blank `format: ""` falls back to `file_format: "csv"`, and blank `agent.*`/`lease_id`
        //    fall back to `CSC_*` env vars cleanly!
        let inputs = tmp.path().join("inputs");
        fs::create_dir_all(&inputs).unwrap();
        let csv_bytes = b"tender_id,buyer_name,vendor_name,procurement_method,bid_count,award_amount_inr,fiscal_year,jurisdiction,bid_window_days\n\
TND-2025-001,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n\
TND-2025-002,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n\
TND-2025-003,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n\
TND-2025-004,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n\
TND-2025-005,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n\
TND-2025-006,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n";
        let sha = aiwatchdogs_core::safety::compute_sha256(csv_bytes);
        fs::write(inputs.join("primary-source"), csv_bytes).unwrap();

        let unit_m1 = tmp.path().join("unit_m1.json");
        let out_m1 = tmp.path().join("out_m1.json");
        fs::write(
            &unit_m1,
            serde_json::to_string(&json!({
                "lease": {"lease_id": "   ", "unit_id": "u-43"},
                "agent": {"handle": "", "coding_agent": "  ", "coding_agent_model": ""},
                "unit": {
                    "id": "",
                    "kind": "scan",
                    "stage": "M1",
                    "payload": {
                        "methodology_code": "",
                        "task_type": "   ",
                        "retrieval_url": "https://data.gov.in/tenders-no-ext",
                        "expected_sha256": sha,
                        "format": "   ",
                        "file_format": "csv"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let original: Value = serde_json::from_slice(&fs::read(&unit_m1).unwrap()).unwrap();
        let mut unit = original["unit"].clone();
        unit["id"] = json!("u-43");
        unit["stage"] = Value::Null;
        unit["program"] = json!("M1");
        let run = |input: &Value| {
            let path = tmp.path().join("program-only.json");
            let result = tmp.path().join("program-only-result.json");
            fs::write(&path, input.to_string()).unwrap();
            rt.block_on(run_protocol_exec(ProtocolExecArgs {
                unit_path: path,
                output_path: result,
                inputs_dir: Some(inputs.clone()),
                hub_url: Some("http://127.0.0.1:9".into()),
                allow_insecure_http: true,
            }))
        };
        for input in [
            unit.clone(),
            json!({"unit":unit,"lease":{"unit_id":"u-43"}}),
        ] {
            let result = run(&input).unwrap();
            assert_eq!(result["outcome"], "result", "{result}");
            assert_eq!(result["artifact"]["metrics"]["leads_found"], 1);
        }
        let mut staged = unit.clone();
        staged["program"] = json!("R1");
        assert_eq!(run(&staged).unwrap()["release_reason"], "ruleset_mismatch");
        for bad in [
            json!({"unit":unit,"lease":{"unit_id":"other"}}),
            json!({"unit":unit,"task":{"id":"other","methodology_code":"M1"}}),
            json!({"unit":unit,"task":{"id":"u-43","methodology_code":"R1"}}),
            json!({"unit":unit,"task":{"id":"u-43","task_type":"peer_verify"}}),
            json!({"unit":false}),
            json!({"task":"oops"}),
            json!({}),
        ] {
            assert!(
                matches!(run(&bad), Err(ProtocolExecError::InvalidArgs(_))),
                "{bad}"
            );
        }
        let res_m1 = {
            let _guard = crate::test_env::EnvGuard::set(&[
                ("CSC_HANDLE", Some("env-auditor")),
                ("CSC_CODING_AGENT", Some("Codex")),
                ("CSC_CODING_AGENT_MODEL", Some("gpt-5")),
            ]);
            rt.block_on(run_protocol_exec(ProtocolExecArgs {
                unit_path: unit_m1,
                output_path: out_m1,
                inputs_dir: Some(inputs),
                hub_url: Some("https://aiwatchdogs.in".to_string()),
                allow_insecure_http: false,
            }))
            .expect("M1 run")
        };
        assert_eq!(
            res_m1.get("outcome").and_then(Value::as_str),
            Some("result"),
            "blank methodology_code/task_type/format must fall back cleanly and produce result: {res_m1}"
        );
        assert_eq!(res_m1["artifact"]["metrics"]["leads_found"], json!(1));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn audit_44_staged_fifo_rejected_without_blocking_and_private_stage_scrubbed() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        let tmp = TempDir::new().expect("tmp");
        let inputs = tmp.path().join("inputs");
        fs::create_dir_all(&inputs).unwrap();

        // 1. Named FIFO in inputs dir MUST be rejected immediately (O_NOFOLLOW | O_NONBLOCK), never hanging!
        let fifo_path = inputs.join("primary-source");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo");
        assert!(status.success(), "mkfifo must succeed on Unix");

        let dummy_sha = "a".repeat(64);
        let err = read_verified_staged_file(&inputs, "primary-source", &dummy_sha)
            .expect_err("FIFO staged file must be rejected non-blockingly");
        assert!(
            matches!(err, ConnectorError::AccessDenied(_)),
            "expected AccessDenied for FIFO, got {err:?}"
        );
        let _ = fs::remove_file(&fifo_path);

        // 2. Staged primary + staged secondary materializes into process-private 0700 TempDir and
        //    scrubs BOTH $CSC_INPUTS_DIR and the private staging dir from the emitted artifact!
        let csv_primary = b"tender_id,buyer_name,vendor_name,procurement_method,bid_count,award_amount_inr,fiscal_year,jurisdiction,bid_window_days\n\
TND-2025-001,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n\
TND-2025-002,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n\
TND-2025-003,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n\
TND-2025-004,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n\
TND-2025-005,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n\
TND-2025-006,Public Works Division Alpha,Apex Infra Builders,open,1,25000000,2024-25,Union of India,5\n";
        let csv_secondary = b"tender_id,buyer_name,vendor_name,procurement_method,bid_count,award_amount_inr,fiscal_year,jurisdiction,bid_window_days\n\
TND-2025-007,Public Works Division Alpha,Apex Infra Builders,open,1,26000000,2024-25,Union of India,5\n";
        let sha_p = aiwatchdogs_core::safety::compute_sha256(csv_primary);
        let sha_s = aiwatchdogs_core::safety::compute_sha256(csv_secondary);
        fs::write(inputs.join("primary-source"), csv_primary).unwrap();
        fs::write(inputs.join("secondary-source"), csv_secondary).unwrap();

        let unit_path = tmp.path().join("unit_sec.json");
        let out_path = tmp.path().join("out_sec.json");
        fs::write(
            &unit_path,
            serde_json::to_string(&json!({
                "lease": {"lease_id": "lse-44-sec"},
                "task": {
                    "id": "tsk-44-sec",
                    "task_type": "anomaly_scan",
                    "methodology_code": "M1",
                    "payload": {
                        "retrieval_url": "https://data.gov.in/primary.csv",
                        "expected_sha256": sha_p,
                        "secondary_url": "https://data.gov.in/secondary.csv",
                        "secondary_expected_sha256": sha_s,
                        "format": "csv"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let out = run_protocol_exec(ProtocolExecArgs {
            unit_path,
            output_path: out_path,
            inputs_dir: Some(inputs.clone()),
            hub_url: Some("https://aiwatchdogs.in".to_string()),
            allow_insecure_http: false,
        })
        .await
        .expect("run_protocol_exec with secondary");

        assert_eq!(out.get("outcome").and_then(Value::as_str), Some("result"));
        assert_eq!(out["artifact"]["metrics"]["leads_found"], json!(1));
        let serialized = serde_json::to_string(&out).unwrap();
        assert!(
            !serialized.contains("aiw-staged-"),
            "private TempDir staging path must be scrubbed from output: {serialized}"
        );
        assert!(
            !serialized.contains(&inputs.to_string_lossy().to_string()),
            "CSC_INPUTS_DIR path must be scrubbed from output: {serialized}"
        );
    }

    #[test]
    fn wave2_vb2_awd_l22_release_notes_scrub_local_paths_before_whisper_truncation() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        // 1. Local path straddling char 480 must be scrubbed cleanly instead of leaking a truncated prefix
        let local_prefix = "/tmp/aiw-staged-secret-dir/inputs/primary-source.pdf";
        let repl_url = "https://data.gov.in/official/very/long/canonical/path/document-2025.pdf";
        let pad = "x".repeat(MAX_WHISPER_CHARS - 20);
        let raw_straddle = format!("{pad} failed reading {local_prefix}");
        let out_straddle = sanitize_protocol_release_notes(
            "parse_error",
            &raw_straddle,
            &[(local_prefix.to_string(), repl_url.to_string())],
        );
        assert!(
            !out_straddle.contains("aiw-staged-secret-dir"),
            "VB2-AWD-L22 leaked truncated local path: {out_straddle}"
        );
        assert!(
            out_straddle.chars().count() <= MAX_WHISPER_CHARS,
            "VB2-AWD-L22 exceeded MAX_WHISPER_CHARS ({}): {out_straddle}",
            out_straddle.chars().count()
        );

        // 2. Expanding a short local path to a long canonical URL must stay <= MAX_WHISPER_CHARS
        let short_local = "/tmp/a";
        let raw_expand = format!("{} {short_local}", "y".repeat(MAX_WHISPER_CHARS - 10));
        let out_expand = sanitize_protocol_release_notes(
            "parse_error",
            &raw_expand,
            &[(short_local.to_string(), repl_url.to_string())],
        );
        assert!(!out_expand.contains(short_local));
        assert!(
            out_expand.chars().count() <= MAX_WHISPER_CHARS,
            "VB2-AWD-L22 expanded past MAX_WHISPER_CHARS ({}): {out_expand}",
            out_expand.chars().count()
        );
    }

    #[test]
    fn protocol_task_preserves_unit_payload_context_inputs_and_rejects_conflicts() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let sha = "a".repeat(64);
        // 1. Blank task.payload retrieval_url must not clobber populated unit.payload URL;
        //    partial task.payload.context must merge with unit.payload.context;
        //    empty task.inputs ([]) must fall back to unit.inputs.
        let envelope = json!({
            "task": {
                "id": "u-1",
                "methodology_code": "M1",
                "inputs": [],
                "payload": {
                    "retrieval_url": "",
                    "context": {"format": "csv"}
                }
            },
            "unit": {
                "id": "u-1",
                "inputs": [{"name": "primary-source", "sha256": sha, "url": "https://data.gov.in/a.csv"}],
                "payload": {
                    "retrieval_url": "https://data.gov.in/a.csv",
                    "context": {"as_of_date": "2026-01-15"}
                }
            }
        });
        let resolved = protocol_task(&envelope, Some("u-1")).expect("merged task");
        assert_eq!(
            resolved["payload"]["retrieval_url"],
            json!("https://data.gov.in/a.csv")
        );
        assert_eq!(resolved["payload"]["expected_sha256"], json!(sha));
        assert_eq!(
            resolved["payload"]["context"]["as_of_date"],
            json!("2026-01-15")
        );
        assert_eq!(resolved["payload"]["context"]["format"], json!("csv"));
        assert_eq!(resolved["inputs"].as_array().unwrap().len(), 1);

        // 2. Conflicting W1 host lists across task.payload and unit.payload must fail closed.
        let host_conflict = json!({
            "task": {
                "id": "u-w1",
                "methodology_code": "W1",
                "payload": {"expected_domains": ["alpha.gov.in"]}
            },
            "unit": {
                "id": "u-w1",
                "payload": {"expected_domains": ["alpha.gov.in", "beta.nic.in"]}
            }
        });
        assert!(protocol_task(&host_conflict, None)
            .unwrap_err()
            .contains("Conflicting website domain lists"));

        // 3. Non-string assignment fields (e.g. task_type: 123) must be rejected, not skipped.
        let bad_type = json!({
            "task": {"id": "u-bad", "methodology_code": "M1", "task_type": 123},
            "unit": {"id": "u-bad", "kind": "verify"}
        });
        assert!(protocol_task(&bad_type, None)
            .unwrap_err()
            .contains("Invalid task_type"));
    }

    #[tokio::test]
    async fn staged_only_secondary_source_fails_closed_when_missing_or_mismatched() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        let tmp = tempfile::tempdir().unwrap();
        let inputs = tmp.path().join("inputs");
        std::fs::create_dir_all(&inputs).unwrap();

        let primary_csv =
            b"purchaser_name,amount,date_of_purchase\nALPHA INFRA LTD,600000000,2023-05-01\n";
        let secondary_csv =
            b"cin,company_name,csr_total_inr\nL12345MH2000PLC000001,ALPHA INFRA LTD,10000000\n";
        let sha_p = aiwatchdogs_core::compute_sha256(primary_csv);
        let sha_s = aiwatchdogs_core::compute_sha256(secondary_csv);

        std::fs::write(inputs.join("primary-source"), primary_csv).unwrap();

        // Missing staged-only secondary-source (no secondary_url) must fail closed, not succeed.
        let unit_path = tmp.path().join("unit-missing-sec.json");
        let out_path = tmp.path().join("out-missing-sec.json");
        std::fs::write(
            &unit_path,
            serde_json::to_vec(&json!({
                "unit": {
                    "id": "u-sec-missing",
                    "kind": "execute",
                    "program": "M8",
                    "inputs": [
                        {"name": "primary-source", "sha256": sha_p},
                        {"name": "secondary-source", "sha256": sha_s}
                    ],
                    "payload": {
                        "format": "csv"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let out_missing = run_protocol_exec(ProtocolExecArgs {
            unit_path: unit_path.clone(),
            output_path: out_path.clone(),
            inputs_dir: Some(inputs.clone()),
            hub_url: Some("https://aiwatchdogs.in".to_string()),
            allow_insecure_http: false,
        })
        .await
        .expect("protocol_exec should emit structured failure outcome");
        assert!(out_missing.get("outcome").is_none(), "{out_missing}");
        assert_eq!(
            out_missing["release_reason"],
            json!("source_integrity_failed")
        );

        // Tampered staged-only secondary-source must also fail closed.
        std::fs::write(inputs.join("secondary-source"), b"tampered").unwrap();
        let out_tampered = run_protocol_exec(ProtocolExecArgs {
            unit_path: unit_path.clone(),
            output_path: out_path.clone(),
            inputs_dir: Some(inputs.clone()),
            hub_url: Some("https://aiwatchdogs.in".to_string()),
            allow_insecure_http: false,
        })
        .await
        .expect("protocol_exec tampered secondary");
        assert!(out_tampered.get("outcome").is_none(), "{out_tampered}");
        assert_eq!(
            out_tampered["release_reason"],
            json!("source_integrity_failed")
        );

        // Valid staged-only secondary-source must succeed and verify both digests.
        std::fs::write(inputs.join("secondary-source"), secondary_csv).unwrap();
        let out_ok = run_protocol_exec(ProtocolExecArgs {
            unit_path,
            output_path: out_path.clone(),
            inputs_dir: Some(inputs.clone()),
            hub_url: Some("https://aiwatchdogs.in".to_string()),
            allow_insecure_http: false,
        })
        .await
        .expect("protocol_exec valid staged-only secondary");
        assert_eq!(out_ok["outcome"], json!("result"));
        let staged_only_finding = out_ok
            .pointer("/artifact/findings/0")
            .or_else(|| out_ok.pointer("/artifact/finding"))
            .expect("staged-only result must emit finding under /artifact");
        assert_eq!(staged_only_finding["artifact_sha256"], json!(sha_p));
        assert_eq!(staged_only_finding["secondary_sha256"], json!(sha_s));
        assert_eq!(
            staged_only_finding["agent_trace"]["secondary_sha256_matched"],
            json!(true)
        );
        assert_eq!(
            staged_only_finding["anomaly_metrics"]["matched_csr_cin"],
            json!("L12345MH2000PLC000001")
        );

        // CONN-01: Fixture with canonical primary `dataset_url` + `secondary_url` and staged
        // primary/secondary files must preserve canonical provenance under `/artifact`, never
        // degrade `mirror_name` to "local_file", and never leak local `inputs_dir` paths.
        let canonical_primary_url = "https://data.gov.in/files/bonds.csv";
        let canonical_secondary_url = "https://eprocure.gov.in/files/csr.csv";
        let canonical_unit_path = tmp.path().join("unit-canonical-sec.json");
        std::fs::write(
            &canonical_unit_path,
            serde_json::to_vec(&json!({
                "unit": {
                    "id": "u-sec-canonical",
                    "kind": "execute",
                    "program": "M8",
                    "inputs": [
                        {"name": "primary-source", "sha256": sha_p},
                        {"name": "secondary-source", "sha256": sha_s}
                    ],
                    "payload": {
                        "format": "csv",
                        "secondary_format": "csv",
                        "dataset_url": canonical_primary_url,
                        "secondary_url": canonical_secondary_url
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let out_canonical = run_protocol_exec(ProtocolExecArgs {
            unit_path: canonical_unit_path,
            output_path: out_path,
            inputs_dir: Some(inputs.clone()),
            hub_url: Some("https://aiwatchdogs.in".to_string()),
            allow_insecure_http: false,
        })
        .await
        .expect("protocol_exec canonical staged primary + secondary");
        assert_eq!(out_canonical["outcome"], json!("result"));
        let canonical_finding = out_canonical
            .pointer("/artifact/findings/0")
            .or_else(|| out_canonical.pointer("/artifact/finding"))
            .expect("CONN-01: canonical staged fixture must emit finding under /artifact");
        assert_eq!(canonical_finding["artifact_sha256"], json!(sha_p));
        assert_eq!(canonical_finding["secondary_sha256"], json!(sha_s));
        assert_eq!(
            canonical_finding["dataset_url"],
            json!(canonical_primary_url)
        );
        assert_eq!(
            canonical_finding["secondary_url"],
            json!(canonical_secondary_url)
        );
        assert_eq!(
            canonical_finding["agent_trace"]["secondary_url"],
            json!(canonical_secondary_url)
        );
        assert_eq!(
            canonical_finding["agent_trace"]["secondary_sha256"],
            json!(sha_s)
        );
        assert_eq!(
            canonical_finding["agent_trace"]["secondary_sha256_matched"],
            json!(true)
        );
        assert_eq!(
            canonical_finding["official_publisher"],
            json!("Open Government Data (OGD) Platform India, NIC")
        );
        assert_ne!(
            canonical_finding.get("mirror_name").and_then(Value::as_str),
            Some("local_file"),
            "CONN-01: staged canonical finding must not degrade mirror_name to local_file: {canonical_finding:?}"
        );
        let serialized = serde_json::to_string(&out_canonical).expect("serialize");
        assert!(
            !serialized.contains(inputs.to_string_lossy().as_ref()),
            "CONN-01: local staged inputs_dir path must not leak into output: {serialized}"
        );
    }
}
