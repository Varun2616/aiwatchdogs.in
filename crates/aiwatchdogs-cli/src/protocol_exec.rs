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

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tempfile::Builder as TempfileBuilder;
use thiserror::Error;

use aiwatchdogs_connectors::loader::{load_dataset, LoadDatasetOptions};
use aiwatchdogs_connectors::ConnectorError;
use aiwatchdogs_core::coding_agents::{
    detect_coding_agent, detect_coding_agent_model_for, normalize_coding_agent,
    normalize_coding_agent_model,
};

use crate::config::{validate_hub_url_opts, AgentConfig, DEFAULT_HUB_URL};
use crate::providers::{RULE_ENGINE_MODEL, RULE_ENGINE_PROVIDER};
use crate::runner::{
    build_task_context, extract_secondary_url, extract_target_ref, is_http_url, sanitize_whisper,
    AgentRunner, AgentRunnerOptions, CustomDatasetLoader, ProtocolCapture, MAX_WHISPER_CHARS,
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

    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|e| format!("Could not open {label}: {e}"))?;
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

/// Atomically write JSON to `target_path` with `mode` permissions, refusing symlinks on target or parent.
pub fn atomic_write_json_no_follow(
    target_path: &Path,
    data: &Value,
    mode: u32,
) -> Result<PathBuf, String> {
    if let Ok(meta) = fs::symlink_metadata(target_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to overwrite symlink output path: {}",
                target_path.display()
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "Output path is a directory: {}",
                target_path.display()
            ));
        }
    }

    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if let Ok(pmeta) = fs::symlink_metadata(parent) {
        if pmeta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to write into symlink parent directory: {}",
                parent.display()
            ));
        }
    } else {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Could not create parent directory {}: {e}",
                parent.display()
            )
        })?;
    }

    let encoded = serde_json::to_string_pretty(data)
        .map_err(|e| format!("Failed serializing JSON output: {e}"))?;

    let mut tmp = TempfileBuilder::new()
        .prefix(".aiw-out-")
        .suffix(".tmp")
        .tempfile_in(parent)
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
    if let Ok(meta) = fs::symlink_metadata(target_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to overwrite symlink output path: {}",
                target_path.display()
            ));
        }
    }

    tmp.persist(target_path).map_err(|e| {
        format!(
            "Failed renaming output file to {}: {}",
            target_path.display(),
            e.error
        )
    })?;
    Ok(target_path.to_path_buf())
}

/// Resolve and SHA-256-verify a staged file strictly contained inside `base_inputs` (zero symlinks/LFI).
pub fn resolve_verified_staged_file(
    base_inputs: &Path,
    filename: &str,
    expected_sha: &str,
) -> Result<Option<PathBuf>, ConnectorError> {
    let expected_norm = expected_sha.trim().to_ascii_lowercase();
    if !sha256_hex64_re().is_match(&expected_norm) {
        return Ok(None);
    }

    // Disallow path separators or traversal components in filename
    if filename.contains('/') || filename.contains('\\') || filename == ".." || filename == "." {
        return Err(ConnectorError::AccessDenied(format!(
            "Unsafe staged filename rejected: {filename}"
        )));
    }

    let candidate = base_inputs.join(filename);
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

    let canonical_base = fs::canonicalize(base_inputs).map_err(ConnectorError::Io)?;
    let resolved = fs::canonicalize(&candidate).map_err(ConnectorError::Io)?;
    if !resolved.starts_with(&canonical_base) {
        return Err(ConnectorError::AccessDenied(format!(
            "Staged input file escapes inputs directory: {}",
            candidate.display()
        )));
    }

    let mut file = File::open(&resolved).map_err(ConnectorError::Io)?;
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
    let mut total: u64 = 0;
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf).map_err(ConnectorError::Io)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_PROTOCOL_STAGED_SOURCE_BYTES {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "Staged input file exceeds maximum allowed size ({MAX_PROTOCOL_STAGED_SOURCE_BYTES} bytes)."
            )));
        }
        hasher.update(&buf[..n]);
    }
    let observed = hex::encode(hasher.finalize());
    if observed == expected_norm {
        Ok(Some(resolved))
    } else {
        Ok(None)
    }
}

/// Recursively scrub local worker filesystem path prefixes inside submitted protocol artifacts.
pub fn scrub_local_paths_in_value(
    val: Value,
    local_prefixes: &[String],
    replacement: &str,
) -> Value {
    let active: Vec<&str> = local_prefixes
        .iter()
        .map(String::as_str)
        .filter(|p| !p.is_empty())
        .collect();
    if active.is_empty() {
        return val;
    }
    match val {
        Value::String(mut s) => {
            for prefix in &active {
                if s.contains(prefix) {
                    s = s.replace(prefix, replacement);
                }
            }
            Value::String(s)
        }
        Value::Array(arr) => Value::Array(
            arr.into_iter()
                .map(|item| scrub_local_paths_in_value(item, local_prefixes, replacement))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        scrub_local_paths_in_value(v, local_prefixes, replacement),
                    )
                })
                .collect(),
        ),
        other => other,
    }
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

    let envelope = read_bounded_json_object(&args.unit_path, MAX_PROTOCOL_UNIT_BYTES, "unit JSON")
        .map_err(ProtocolExecError::InvalidArgs)?;

    let lease_obj = envelope
        .get("lease")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let unit_obj = envelope
        .get("unit")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let task_obj: Map<String, Value> =
        if let Some(t) = envelope.get("task").and_then(Value::as_object) {
            t.clone()
        } else {
            let u_payload = unit_obj
                .get("payload")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let unit_kind = unit_obj.get("kind").and_then(Value::as_str).unwrap_or("");
            let task_type = u_payload
                .get("task_type")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    if matches!(unit_kind, "verify" | "adjudicate") {
                        "peer_verify".to_string()
                    } else {
                        "anomaly_scan".to_string()
                    }
                });
            let method = u_payload
                .get("methodology_code")
                .and_then(Value::as_str)
                .or_else(|| unit_obj.get("stage").and_then(Value::as_str))
                .unwrap_or("")
                .to_string();
            let id = unit_obj
                .get("id")
                .and_then(Value::as_str)
                .or_else(|| lease_obj.get("unit_id").and_then(Value::as_str))
                .unwrap_or("unit")
                .to_string();
            let mut t = Map::new();
            t.insert("id".to_string(), json!(id));
            t.insert("task_type".to_string(), json!(task_type));
            t.insert(
                "mission_slug".to_string(),
                unit_obj
                    .get("project")
                    .cloned()
                    .unwrap_or_else(|| json!("")),
            );
            t.insert("methodology_code".to_string(), json!(method));
            t.insert(
                "title".to_string(),
                unit_obj.get("title").cloned().unwrap_or_else(|| json!("")),
            );
            t.insert(
                "instructions".to_string(),
                unit_obj
                    .get("instructions")
                    .cloned()
                    .unwrap_or_else(|| json!("")),
            );
            t.insert(
                "target_finding_id".to_string(),
                u_payload
                    .get("target_finding_id")
                    .cloned()
                    .unwrap_or(Value::Null),
            );
            t.insert("payload".to_string(), Value::Object(u_payload));
            t
        };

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
        atomic_write_json_no_follow(&args.output_path, &out_doc, 0o600)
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
        .map(ToString::to_string)
        .or_else(|| std::env::var("CSC_HANDLE").ok())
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
        .map(ToString::to_string)
        .or_else(|| std::env::var("CSC_CODING_AGENT").ok())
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
        .map(ToString::to_string)
        .or_else(|| std::env::var("CSC_CODING_AGENT_MODEL").ok())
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

    let eff_model = std::env::var("CSC_AGENT_MODEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("CSC_MODEL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            agent_meta
                .get("model")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
        .or_else(|| (!eff_coding_model.trim().is_empty()).then(|| eff_coding_model.clone()))
        .unwrap_or_else(|| RULE_ENGINE_MODEL.to_string());

    let eff_provider = std::env::var("CSC_PROVIDER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            agent_meta
                .get("provider")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| RULE_ENGINE_PROVIDER.to_string());

    let mut cfg = AgentConfig::new(eff_handle, eff_hub);
    cfg.provider = eff_provider;
    cfg.model = eff_model;
    cfg.mode = "auto".to_string();
    cfg.coding_agent = eff_coding_agent;
    cfg.coding_agent_model = eff_coding_model;

    let captured_slot: Arc<Mutex<Option<ProtocolCapture>>> = Arc::new(Mutex::new(None));
    let staged_prefixes_slot: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let canonical_ref_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let inputs_dir_opt = args.inputs_dir.clone();
    let staged_prefixes_for_loader = Arc::clone(&staged_prefixes_slot);
    let canonical_ref_for_loader = Arc::clone(&canonical_ref_slot);

    let custom_loader: CustomDatasetLoader = Arc::new(
        move |payload, expected_sha, sec_expected_sha, as_of_date, allow_finding_fallback| {
            let inputs_dir = inputs_dir_opt.clone();
            let staged_prefixes = Arc::clone(&staged_prefixes_for_loader);
            let canonical_slot = Arc::clone(&canonical_ref_for_loader);

            Box::pin(async move {
                // Always try verified staged files inside $CSC_INPUTS_DIR first (strictly sandboxed!)
                if let Some(ref in_dir) = inputs_dir {
                    let dir_sym = fs::symlink_metadata(in_dir);
                    if let Ok(ref m) = dir_sym {
                        if m.file_type().is_symlink() {
                            return Err(ConnectorError::AccessDenied(format!(
                                "Refusing symlink inputs directory: {}",
                                in_dir.display()
                            )));
                        }
                    }
                    if dir_sym.map(|m| m.is_dir()).unwrap_or(false) {
                        if let Some(ref exp_sha) = expected_sha {
                            let base_inputs =
                                fs::canonicalize(in_dir).map_err(ConnectorError::Io)?;
                            if let Some(resolved_primary) = resolve_verified_staged_file(
                                &base_inputs,
                                "primary-source",
                                exp_sha,
                            )? {
                                let mut local_ctx = build_task_context(
                                    &payload,
                                    false,
                                    as_of_date.as_deref(),
                                    allow_finding_fallback,
                                );
                                let exp_norm = exp_sha.trim().to_ascii_lowercase();
                                local_ctx.insert(
                                    "expected_sha256".to_string(),
                                    Value::String(exp_norm.clone()),
                                );

                                // Preserve canonical public URL hint so extensionless staged primary-source
                                // sniffs CSV/XLSX/JSON/PDF and preserves OCDS state jurisdictions.
                                let canonical_ref =
                                    extract_target_ref(&payload, false, allow_finding_fallback);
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
                                        *canonical_slot.lock() = Some(cref.clone());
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

                                let canonical_sec_url =
                                    extract_secondary_url(&payload, false, allow_finding_fallback);
                                let mut staged_paths = vec![
                                    resolved_primary.to_string_lossy().to_string(),
                                    in_dir.join("primary-source").to_string_lossy().to_string(),
                                ];
                                let mut used_staged_secondary = false;
                                let mut opts_sec_url = local_ctx
                                    .get("secondary_url")
                                    .and_then(Value::as_str)
                                    .map(ToString::to_string);

                                if let Some(ref sec_sha) = sec_expected_sha {
                                    if let Some(resolved_sec) = resolve_verified_staged_file(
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
                                        opts_sec_url =
                                            Some(resolved_sec.to_string_lossy().to_string());
                                        used_staged_secondary = true;
                                        staged_paths
                                            .push(resolved_sec.to_string_lossy().to_string());
                                        staged_paths.push(
                                            in_dir
                                                .join("secondary-source")
                                                .to_string_lossy()
                                                .to_string(),
                                        );
                                    }
                                }

                                staged_paths.push(base_inputs.to_string_lossy().to_string());
                                staged_paths.push(in_dir.to_string_lossy().to_string());
                                // Sort longest prefixes first so full paths are replaced before directory prefixes.
                                let mut dedup: Vec<String> = Vec::new();
                                for p in staged_paths {
                                    if !p.is_empty() && !dedup.contains(&p) {
                                        dedup.push(p);
                                    }
                                }
                                dedup.sort_by_key(|a| std::cmp::Reverse(a.len()));
                                *staged_prefixes.lock() = dedup.clone();

                                let fmt = payload
                                    .get("format")
                                    .or_else(|| payload.get("file_format"))
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(ToString::to_string);

                                let load_opts = LoadDatasetOptions {
                                    expected_sha256: Some(exp_norm),
                                    secondary_url: opts_sec_url,
                                    secondary_expected_sha256: sec_expected_sha
                                        .as_deref()
                                        .map(|s| s.trim().to_ascii_lowercase())
                                        .filter(|s| !s.is_empty()),
                                    allow_local_files: true,
                                    allowed_local_dir: Some(base_inputs.clone()),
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

                                let mut ds =
                                    load_dataset(&resolved_primary.to_string_lossy(), &load_opts)
                                        .await?;

                                // Rewrite local staged paths back to canonical public URLs immediately.
                                if let Some(ref cref) = canonical_ref {
                                    if is_http_url(cref) {
                                        ds.source_ref = cref.clone();
                                        if ds
                                            .retrieval_url
                                            .as_deref()
                                            .map(|u| !is_http_url(u))
                                            .unwrap_or(true)
                                        {
                                            ds.retrieval_url = Some(cref.clone());
                                        }
                                        if ds
                                            .provenance
                                            .get("source_ref")
                                            .and_then(Value::as_str)
                                            .map(|u| !is_http_url(u))
                                            .unwrap_or(true)
                                        {
                                            ds.provenance.insert(
                                                "source_ref".to_string(),
                                                Value::String(cref.clone()),
                                            );
                                        }
                                        if ds
                                            .provenance
                                            .get("retrieval_url")
                                            .and_then(Value::as_str)
                                            .map(|u| !is_http_url(u))
                                            .unwrap_or(true)
                                        {
                                            ds.provenance.insert(
                                                "retrieval_url".to_string(),
                                                Value::String(cref.clone()),
                                            );
                                        }
                                        if let Some(ref loc) = ds.source_locator {
                                            if dedup.iter().any(|p| loc.contains(p.as_str())) {
                                                let scrubbed = scrub_local_paths_in_value(
                                                    Value::String(loc.clone()),
                                                    &dedup,
                                                    cref,
                                                );
                                                if let Some(s) = scrubbed.as_str() {
                                                    ds.source_locator = Some(s.to_string());
                                                }
                                            }
                                        }
                                    }
                                }
                                if used_staged_secondary {
                                    if let Some(ref sec_cref) = canonical_sec_url {
                                        if is_http_url(sec_cref) {
                                            if let Some(sec_prov) = ds
                                                .secondary_provenance
                                                .as_mut()
                                                .and_then(Value::as_object_mut)
                                            {
                                                sec_prov.insert(
                                                    "source_ref".to_string(),
                                                    Value::String(sec_cref.clone()),
                                                );
                                                sec_prov.insert(
                                                    "retrieval_url".to_string(),
                                                    Value::String(sec_cref.clone()),
                                                );
                                            }
                                        }
                                    }
                                }
                                return Ok(ds);
                            }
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
                let load_ctx = build_task_context(
                    &payload,
                    false,
                    as_of_date.as_deref(),
                    allow_finding_fallback,
                );
                let fmt = payload
                    .get("format")
                    .or_else(|| payload.get("file_format"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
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

    let lease_id = lease_obj
        .get("lease_id")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .or_else(|| std::env::var("CSC_LEASE_ID").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "lse-exec".to_string());

    let lease_envelope = json!({
        "lease_id": lease_id,
        "task": Value::Object(task_obj),
    });

    runner.execute_task(&lease_envelope).await;

    let captured = captured_slot.lock().take();
    let local_prefixes = staged_prefixes_slot.lock().clone();
    let replacement = canonical_ref_slot
        .lock()
        .clone()
        .unwrap_or_else(|| "[staged-source]".to_string());

    let out_doc = match captured {
        Some(ProtocolCapture::Submit {
            outcome,
            artifact,
            usage,
        }) => {
            let scrubbed_artifact = if !local_prefixes.is_empty() {
                scrub_local_paths_in_value(Value::Object(artifact), &local_prefixes, &replacement)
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
            let safe_notes = sanitize_whisper(
                Some(&notes),
                &format!("Released by deterministic executor ({reason})."),
                MAX_WHISPER_CHARS,
            );
            let scrubbed_notes = if !local_prefixes.is_empty() {
                scrub_local_paths_in_value(Value::String(safe_notes), &local_prefixes, &replacement)
                    .as_str()
                    .unwrap_or("Released by deterministic executor.")
                    .to_string()
            } else {
                safe_notes
            };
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

    atomic_write_json_no_follow(&args.output_path, &out_doc, 0o600)
        .map_err(ProtocolExecError::Io)?;
    Ok(out_doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn maps_unknown_release_reasons_to_other() {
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
}
