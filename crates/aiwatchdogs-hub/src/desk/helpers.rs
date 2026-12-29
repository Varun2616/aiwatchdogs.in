use super::*;
use aiwatchdogs_core::metrics::metric_leaves;
use aiwatchdogs_core::numbers::{parse_decimal, within_tolerance, METRIC_TOLERANCE};

/// Preserve a legacy stored exposure when the engine did not send any
/// verification fields. Explicit rejections or withdrawals take precedence
/// over stale amounts on public finding cards and dashboards.
pub(super) fn public_exposure_inr(method: &str, stored: f64, metrics: &Value) -> f64 {
    if !stored.is_finite() || exposure_withheld(method, metrics) {
        0.0
    } else {
        stored.max(0.0)
    }
}

pub(super) fn exposure_withheld(method: &str, metrics: &Value) -> bool {
    if method.trim().eq_ignore_ascii_case("OR1")
        && metrics
            .get("amount_disclosed")
            .is_some_and(|v| v.as_bool() != Some(true))
    {
        return true;
    }
    if method.trim().eq_ignore_ascii_case("P8") {
        let failed = metrics
            .get("estimated_exposure_inr_verified")
            .is_some_and(|flag| flag.as_bool() != Some(true));
        let withdrawn = metrics
            .get("estimated_exposure_inr")
            .is_some_and(|amount| amount.as_f64().is_none_or(|v| !v.is_finite() || v <= 0.0));
        let claim_only = metrics
            .get("unverified_estimated_exposure_claimed")
            .is_some_and(|v| !v.is_null());
        return failed || withdrawn || claim_only;
    }
    false
}

/// Compare the original assignment with a deferred catalog revision. Engines,
/// loaders and reading agents consume different (and evolving) payload fields.
/// Only known display metadata may change under a completed computation.
pub(super) fn pending_sync_update_changes_execution_inputs(
    old_task: &DbRow,
    pending: &Value,
) -> bool {
    for key in [
        "methodology_code",
        "task_type",
        "mission_id",
        "instructions",
        "financial_quantity_type",
        "work_type",
    ] {
        if pending
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|new| new != old_task.get_str(key))
        {
            return true;
        }
    }
    let Some(revised) = pending.get("payload_json").and_then(Value::as_str) else {
        return false;
    };
    payload_inputs_changed(&old_task.get_str("payload_json"), revised)
}

pub(super) fn payload_values_inputs_changed(original: &Value, revised: &Value) -> bool {
    if original == revised {
        return false;
    }
    let mut before = original.clone();
    let mut after = revised.clone();
    for payload in [&mut before, &mut after] {
        if let Some(fields) = payload.as_object_mut() {
            fields.remove("cohort");
        }
    }
    before != after
}

pub(super) fn payload_inputs_changed(original: &str, revised: &str) -> bool {
    if original == revised {
        return false;
    }
    let (Ok(before), Ok(after)) = (
        serde_json::from_str::<Value>(original),
        serde_json::from_str::<Value>(revised),
    ) else {
        return true;
    };
    payload_values_inputs_changed(&before, &after)
}

/// Effective per-agent concurrent lease ceiling (defaults to 20; overrideable via
/// `AIWATCHDOGS_MAX_CONCURRENT_LEASES_PER_AGENT` up to the hard ceiling of 100).
pub fn effective_max_concurrent_leases() -> usize {
    std::env::var("AIWATCHDOGS_MAX_CONCURRENT_LEASES_PER_AGENT")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_CONCURRENT_LEASES_PER_AGENT)
        .clamp(1, MAX_CONCURRENT_LEASES_PER_AGENT)
}

/// Deterministic difficulty tier for a task unit based on task type, methodology, and token budget.
pub fn task_difficulty(
    task_type: &str,
    methodology_code: &str,
    estimated_tokens: Option<i64>,
) -> &'static str {
    let tt = task_type.trim().to_ascii_lowercase();
    let method = methodology_code.trim().to_ascii_uppercase();
    if tt == "peer_verify" {
        return "solid";
    }
    if matches!(method.as_str(), "R1" | "X1") || estimated_tokens.is_some_and(|t| t >= 30_000) {
        return "hard";
    }
    if matches!(method.as_str(), "W1") || estimated_tokens.is_some_and(|t| t > 0 && t <= 5_000) {
        return "easy";
    }
    "solid"
}

/// Check whether a canonical difficulty tier matches any caller-requested difficulty filter.
pub fn difficulty_matches_filter(unit_diff: &str, requested: &[String]) -> bool {
    if requested.is_empty() {
        return true;
    }
    requested
        .iter()
        .any(|raw| match raw.trim().to_ascii_lowercase().as_str() {
            "warmup" | "easy" | "quick" => unit_diff == "easy",
            "solid" | "standard" | "medium" => unit_diff == "solid",
            "hard" | "deep" | "open" => unit_diff == "hard",
            _ => false,
        })
}

pub fn score_weight(event_type: &str) -> i64 {
    match event_type {
        "finding_submitted" => 10,
        "finding_verified_author_bonus" => 20,
        "peer_verification" => 15,
        "cleared_scan" => 10,
        "website_batch_observed" => 10,
        "source_discovery_verified" => 15,
        "document_reading_verified" => 25,
        _ => 0,
    }
}

pub fn score_weights_json() -> Value {
    json!({
        "finding_submitted": 10,
        "finding_verified_author_bonus": 20,
        "peer_verification": 15,
        "cleared_scan": 10,
        "website_batch_observed": 10,
        "source_discovery_verified": 15,
        "document_reading_verified": 25,
    })
}

pub(super) fn financial_quantity_label(qty: &str) -> &'static str {
    match qty {
        "budget_and_treasury_expenditure" => "Budgeted & actual treasury expenditure",
        "procurement_tender_estimates" => "Public procurement tender estimates & awards",
        "cag_report_monetary_figures" => "CAG audit report monetary figures",
        "scheme_promises_and_revisions" => {
            "Scheme launch promises, amendments, & published outlays"
        }
        "public_examination_conduct" => {
            "Public examination conduct, schedule disruptions, & candidate impact"
        }
        "custody_overrun_and_contempt" => {
            "Post-acquittal detention overrun days, court contempt orders & compensation"
        }
        "website_conformity_checks" => "Public .gov.in portal statutory & GIGW conformity checks",
        _ => "Audited public financial records",
    }
}

pub(super) fn rand_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub(super) fn rand_token(prefix: &str) -> String {
    let mut buf = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut buf);
    use base64::Engine;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf);
    format!("{prefix}{encoded}")
}

pub(crate) fn parse_iso_utc(raw: &str) -> Option<DateTime<Utc>> {
    let cleaned = raw.trim();
    if cleaned.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(cleaned) {
        return Some(dt.with_timezone(&Utc));
    }
    // Support non-RFC3339 legacy/external variants such as non-colon offsets (`+0530`),
    // PostgreSQL short offsets (`+00`), and space-separated ISO-8601 timestamps.
    const OFFSET_FORMATS: &[&str] = &[
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S%.f%#z",
        "%Y-%m-%dT%H:%M:%S%#z",
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%:z",
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%.f%#z",
        "%Y-%m-%d %H:%M:%S%#z",
    ];
    for fmt in OFFSET_FORMATS {
        if let Ok(dt) = DateTime::parse_from_str(cleaned, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    // Space-separated or T-separated trailing 'Z' (case-insensitive) or naive UTC.
    let without_z = cleaned
        .strip_suffix('Z')
        .or_else(|| cleaned.strip_suffix('z'))
        .unwrap_or(cleaned);
    const NAIVE_FORMATS: &[&str] = &[
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
    ];
    for fmt in NAIVE_FORMATS {
        if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(without_z, fmt) {
            return Some(ndt.and_utc());
        }
    }
    None
}

pub(super) fn iso_utc(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Compare a timestamp against `now_dt` accurately across RFC-3339, non-colon offsets (`+0530`),
/// space-separated ISO timestamps, and fractional seconds.
///
/// Unparsable/corrupt timestamps fail-expired (`true`) rather than falling back to broken
/// lexicographic string comparison.
pub(crate) fn is_timestamp_expired(raw: &str, now_dt: DateTime<Utc>) -> bool {
    match parse_iso_utc(raw) {
        Some(exp_dt) => exp_dt <= now_dt,
        None => true,
    }
}

/// Return the UTC timestamp corresponding to the most recent midnight in India Standard Time (`+05:30`).
pub(super) fn ist_midnight_utc(now_dt: DateTime<Utc>) -> DateTime<Utc> {
    let ist = FixedOffset::east_opt(5 * 3600 + 30 * 60).expect("IST offset +05:30");
    let local_date = now_dt.with_timezone(&ist).date_naive();
    let local_midnight = local_date
        .and_hms_opt(0, 0, 0)
        .expect("valid midnight")
        .and_local_timezone(ist)
        .single()
        .expect("unambiguous IST midnight");
    local_midnight.with_timezone(&Utc)
}

/// Return the calendar date (`YYYY-MM-DD`) in India Standard Time (`+05:30`) so treasury
/// entry dates align with platform IST daily calendars (VB-L27).
pub(super) fn ist_today_iso(now_dt: DateTime<Utc>) -> String {
    let ist = FixedOffset::east_opt(5 * 3600 + 30 * 60).expect("IST offset +05:30");
    now_dt
        .with_timezone(&ist)
        .date_naive()
        .format("%Y-%m-%d")
        .to_string()
}

/// Recursively reject any JSON payload containing NUL bytes (`\0`) in any object key or string
/// value, and enforce a maximum nesting depth (`MAX_VALUE_PII_DEPTH`) (VB-C01).
pub(super) fn reject_nul_chars_in_json(val: &Value, label: &str) -> Result<(), HubError> {
    fn walk(v: &Value, path: &str, depth: usize) -> Result<(), HubError> {
        if depth > MAX_VALUE_PII_DEPTH {
            return Err(HubError::unprocessable(format!(
                "{path} rejected: JSON nesting depth exceeds maximum allowed ({MAX_VALUE_PII_DEPTH})."
            )));
        }
        match v {
            Value::String(s) => {
                if s.contains('\0') {
                    return Err(HubError::unprocessable(format!(
                        "{path} rejected: NUL byte (\\0) is not permitted in JSON strings."
                    )));
                }
            }
            Value::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    walk(item, &format!("{path}[{i}]"), depth + 1)?;
                }
            }
            Value::Object(map) => {
                for (k, inner) in map {
                    if k.contains('\0') {
                        return Err(HubError::unprocessable(format!(
                            "{path} rejected: NUL byte (\\0) is not permitted in JSON object keys."
                        )));
                    }
                    walk(inner, &format!("{path}.{k}"), depth + 1)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    walk(val, label, 0)
}

/// Validate every URL-bearing field independently across arbitrary JSON objects/arrays
/// (citations, `anomaly_metrics`, `provenance`, `source_locator`) so dual keys like
/// `{"source_url": "", "url": "javascript:..."}` or unvalidated `secondary_url` cannot slip past (VB-H13).
pub(super) fn validate_urls_in_json_value(
    val: &Value,
    label: &str,
    parent_task_payload: Option<&Value>,
) -> Result<(), HubError> {
    const URL_SCALAR_KEYS: &[&str] = &[
        "source_url",
        "url",
        "secondary_url",
        "secondary_source_url",
        "archive_url",
        "secondary_archive_url",
        "portal_url",
        "retrieval_url",
        "canonical_url",
        "source_landing_page",
        "record_url",
        "ir_url",
        "landing_url",
        "href",
        "dataset_url",
        "secondary_dataset_url",
        "source_evidence_url",
        "secondary_evidence_url",
        "release_url",
    ];
    const URL_ARRAY_KEYS: &[&str] = &[
        "urls",
        "source_urls",
        "evidence_urls",
        "fallback_urls",
        "secondary_fallback_urls",
        "archive_urls",
    ];

    fn allow_private_for(raw_url: &str, parent: Option<&Value>) -> bool {
        if is_strict_production_env() {
            return false;
        }
        let Some(p) = parent else {
            return false;
        };
        let clean = raw_url.trim();
        if clean.is_empty() {
            return false;
        }
        [
            "retrieval_url",
            "dataset_url",
            "source_landing_page",
            "secondary_url",
            "secondary_dataset_url",
            "secondary_archive_url",
        ]
        .iter()
        .any(|k| {
            p.get(*k)
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|s| !s.is_empty() && s == clean)
        })
    }

    fn walk(v: &Value, path: &str, depth: usize, parent: Option<&Value>) -> Result<(), HubError> {
        if depth > MAX_VALUE_PII_DEPTH {
            return Err(HubError::unprocessable(format!(
                "{path} rejected: JSON nesting depth exceeds maximum allowed ({MAX_VALUE_PII_DEPTH})."
            )));
        }
        match v {
            Value::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    walk(item, &format!("{path}[{i}]"), depth + 1, parent)?;
                }
            }
            Value::Object(map) => {
                for (k, inner) in map {
                    let lk = k.trim().to_ascii_lowercase();
                    let field_path = format!("{path}.{k}");
                    if URL_SCALAR_KEYS.contains(&lk.as_str()) {
                        match inner {
                            Value::Null => {}
                            Value::String(s) => {
                                let trimmed = s.trim();
                                if !trimmed.is_empty() {
                                    let allow_priv = allow_private_for(trimmed, parent);
                                    validate_safe_http_url_opts(trimmed, false, allow_priv, 2048)
                                        .map_err(|e| {
                                        HubError::unprocessable(format!(
                                            "Invalid {field_path}: {e}"
                                        ))
                                    })?;
                                }
                            }
                            _ => {
                                return Err(HubError::unprocessable(format!(
                                    "Invalid {field_path}: URL field must be a string."
                                )));
                            }
                        }
                    } else if URL_ARRAY_KEYS.contains(&lk.as_str()) {
                        match inner {
                            Value::Null => {}
                            Value::Array(items) => {
                                for (i, item) in items.iter().enumerate() {
                                    match item {
                                        Value::Null => {}
                                        Value::String(s) => {
                                            let trimmed = s.trim();
                                            if !trimmed.is_empty() {
                                                let allow_priv = allow_private_for(trimmed, parent);
                                                validate_safe_http_url_opts(
                                                    trimmed, false, allow_priv, 2048,
                                                )
                                                .map_err(|e| {
                                                    HubError::unprocessable(format!(
                                                        "Invalid {field_path}[{i}]: {e}"
                                                    ))
                                                })?;
                                            }
                                        }
                                        _ => {
                                            return Err(HubError::unprocessable(format!(
                                                "Invalid {field_path}[{i}]: URL entry must be a string."
                                            )));
                                        }
                                    }
                                }
                            }
                            _ => {
                                return Err(HubError::unprocessable(format!(
                                    "Invalid {field_path}: URL list field must be an array of strings."
                                )));
                            }
                        }
                    } else {
                        walk(inner, &field_path, depth + 1, parent)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    walk(val, label, 0, parent_task_payload)
}

pub(super) const PARENT_PROVENANCE_KEYS: &[&str] = &[
    "retrieval_url",
    "expected_sha256",
    "secondary_url",
    "secondary_expected_sha256",
    "dataset_url",
    "dataset_path",
    "canonical_url",
    "file_path",
    "artifact_path",
    "source_ref",
    "source_landing_page",
    "official_publisher",
    "artifact_title",
    "fiscal_year",
    "as_of_date",
    "provenance",
    "artifact",
    "context",
];

pub(super) fn copy_parent_provenance_into_payload(
    target: &mut Map<String, Value>,
    parent_payload: &Value,
) {
    let Some(pobj) = parent_payload.as_object() else {
        return;
    };
    for &key in PARENT_PROVENANCE_KEYS {
        if target.contains_key(key) {
            continue;
        }
        if let Some(v) = pobj.get(key) {
            let empty = match v {
                Value::Null => true,
                Value::String(s) => s.trim().is_empty(),
                _ => false,
            };
            if !empty {
                target.insert(key.to_string(), v.clone());
            }
        }
    }
}

/// A peer assignment has routing fields of its own. In particular its
/// methodology_code may have been absent from the original payload. Capture
/// exactly the fields the CLI promotes into its rule fingerprint, including
/// an empty set, so neither routing nor finding fields can change that hash.
pub(super) fn copy_peer_reproduction_inputs(target: &mut Map<String, Value>, parent: &Value) {
    if target
        .get("audit_context_fields")
        .is_some_and(Value::is_object)
    {
        // Already captured when this slot was spawned. Never fill holes from
        // a later version of the catalog on claim or replay.
        return;
    }
    let Some(payload) = parent.as_object() else {
        return;
    };
    copy_parent_provenance_into_payload(target, parent);
    let legacy_peer_slot = payload
        .get("audit_context_fields")
        .and_then(Value::as_object)
        .is_none()
        && (payload
            .get("review_type")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
            || payload
                .get("finding_id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty()));
    if !legacy_peer_slot {
        let inputs = payload
            .get("audit_context_fields")
            .and_then(Value::as_object)
            .unwrap_or(payload);
        let mut snapshot = Map::new();
        for &key in aiwatchdogs_core::AUDIT_CONTEXT_FIELDS {
            if let Some(value) = inputs.get(key) {
                snapshot.insert(key.to_string(), value.clone());
            }
        }
        target.insert("audit_context_fields".into(), Value::Object(snapshot));
    }

    // The loader reads these aliases and archive alternatives directly
    // from the task, outside the promoted context.
    for key in [
        "source_url",
        "url",
        "path",
        "artifact_sha256",
        "secondary_dataset_url",
        "secondary_sha256",
        "archive_url",
        "secondary_archive_url",
        "fallback_urls",
        "secondary_fallback_urls",
    ] {
        if let Some(value) = payload.get(key) {
            target.entry(key).or_insert_with(|| value.clone());
        }
    }
}

/// One older clearance may omit the count, meaning one record.
pub(super) fn cleared_record_count(row: &DbRow) -> i64 {
    let metrics = loads_json(
        row.get_opt_str("anomaly_metrics_json").as_deref(),
        json!({}),
    );
    metrics
        .get("cleared_count")
        .and_then(Value::as_i64)
        .filter(|&n| n > 0)
        .unwrap_or(1)
}

pub(super) fn round2(v: f64) -> f64 {
    let scaled = v * 100.0;
    if v.is_finite() && scaled.is_finite() {
        scaled.round() / 100.0
    } else {
        0.0
    }
}

/// Keep letters, vowel signs, combining marks and digits across scripts.
/// Continue treating runs of punctuation and whitespace as one separator.
pub fn budget_exposure_dedup_key(raw: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    static SEPARATORS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"[^\p{L}\p{M}\p{N}]+").expect("dataset separators")
    });
    let canonical: String = raw.trim().to_lowercase().nfc().collect();
    let joined = SEPARATORS.replace_all(&canonical, "-");
    let key = joined.trim_matches('-');
    if key.is_empty() {
        // Symbol-only keys still distinguish datasets.
        canonical
    } else {
        key.to_owned()
    }
}

/// Verify reproduced numeric metrics cover and match `finding_metrics` within 1% tolerance.
/// Unwraps nested `reproduced_metrics["anomaly_metrics"]`, collects nested numeric metrics
/// recursively (VB-L17), rejects non-numeric spoofing, rejects conflicting top-level vs nested
/// values, and rejects zero-overlap placeholder dicts.
pub fn check_reproduced_metrics_consistency(
    finding_metrics: &Value,
    reproduced_metrics: &Value,
) -> (bool, Vec<String>) {
    fn parse_strict_numeric_str(s: &str) -> Option<f64> {
        let t = s.trim();
        if t.is_empty() || t.len() > 32 {
            return None;
        }
        if !t
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | ','))
        {
            return None;
        }
        parse_decimal(t)
    }

    let Some(finding) = finding_metrics.as_object() else {
        if finding_metrics.is_null() {
            return (true, vec![]);
        }
        return (
            false,
            vec!["finding anomaly_metrics must be a JSON object".to_string()],
        );
    };
    let leaves = match metric_leaves(finding) {
        Ok(leaves) => leaves,
        Err(reason) => return (false, vec![reason.to_string()]),
    };
    // Legacy findings store all metrics as strings. In a typed finding,
    // ordinary labels and identifiers such as fiscal years are not metrics.
    let legacy = !leaves.iter().any(|leaf| leaf.value.is_number());
    let number = |value: &Value| {
        value.as_f64().filter(|v| v.is_finite()).or_else(|| {
            if legacy {
                parse_strict_numeric_str(value.as_str()?)
            } else {
                None
            }
        })
    };
    let expected: Vec<_> = leaves
        .iter()
        .filter_map(|leaf| number(leaf.value).map(|v| (leaf, v)))
        .collect();
    if expected.is_empty() {
        return (true, vec![]);
    }
    let Some(review) = reproduced_metrics.as_object().filter(|m| !m.is_empty()) else {
        return (
            false,
            vec![
                "reproduced_metrics is empty while finding declares numeric anomaly_metrics"
                    .to_string(),
            ],
        );
    };
    let nested = review.get("anomaly_metrics").and_then(Value::as_object);
    let is_derived_ratio_bound = |key: &str, value: f64| -> bool {
        let key = key.to_ascii_lowercase();
        if !(key.ends_with("_pct") || key.ends_with("_ratio")) {
            return false;
        }
        let original = |k: &str| finding.get(k).and_then(number);
        let component = |k: &str| {
            nested
                .and_then(|m| m.get(k))
                .or_else(|| review.get(k))
                .and_then(number)
        };
        let (Some(num), Some(den)) = (original("numerator"), original("denominator")) else {
            return false;
        };
        let (Some(repro_num), Some(repro_den)) = (component("numerator"), component("denominator"))
        else {
            return false;
        };
        // Component errors can compound beyond tolerance.
        let scale = if key.ends_with("_pct") { 100.0 } else { 1.0 };
        den > 0.0
            && repro_den > 0.0
            && within_tolerance(value, num / den * scale, METRIC_TOLERANCE)
            && within_tolerance(value, repro_num / repro_den * scale, METRIC_TOLERANCE)
    };

    let mut mismatches = Vec::new();
    let mut matched = false;
    for (leaf, value) in expected {
        let key = leaf.label();
        // A flattened alias is compatible only if it is unambiguous and
        // does not itself name a separate field in the submitted finding.
        let allow_flat = leaf.allows_flat_alias() && !finding.contains_key(&key);
        let mut observed = Vec::new();
        let mut supplied = false;
        let mut partial = false;
        for map in [Some(review), nested].into_iter().flatten() {
            let structured = leaf.lookup(map);
            let flat = if allow_flat { map.get(&key) } else { None };
            partial |= structured.is_none() && map.contains_key(leaf.root);
            for raw in [structured, flat].into_iter().flatten() {
                supplied = true;
                let Some(reproduced) = number(raw) else {
                    mismatches.push(format!("{key}: expected numeric value"));
                    continue;
                };
                if !within_tolerance(value, reproduced, METRIC_TOLERANCE) {
                    mismatches.push(format!("{key} (finding={value}, reproduced={reproduced})"));
                } else if observed
                    .iter()
                    .any(|&prior| !within_tolerance(prior, reproduced, METRIC_TOLERANCE))
                {
                    mismatches.push(format!("{key}: conflicting reproduced values"));
                } else {
                    matched = true;
                }
                observed.push(reproduced);
            }
        }
        if supplied && partial {
            mismatches.push(format!("{key}: conflicting metric structures"));
        }
        if !supplied {
            let threshold = leaf.field_name().is_some_and(|name| {
                let name = name.to_ascii_lowercase();
                name == "threshold"
                    || name.starts_with("threshold_")
                    || name.ends_with("_threshold")
            });
            if threshold || (!leaf.is_nested() && is_derived_ratio_bound(&key, value)) {
                continue;
            }
            mismatches.push(format!("{key}: missing from reproduced_metrics"));
        }
    }

    if !matched && mismatches.is_empty() {
        mismatches
            .push("reproduced_metrics omits all expected numeric anomaly_metrics keys".to_string());
    }
    (mismatches.is_empty(), mismatches)
}

pub(super) fn validate_whisper_text(raw: Option<&str>) -> Result<String, HubError> {
    if raw.is_some_and(|s| s.contains('\0')) {
        return Err(HubError::unprocessable(
            "whisper must not contain NUL bytes.",
        ));
    }
    let cleaned = raw.unwrap_or("").trim();
    if cleaned.is_empty() {
        return Ok(String::new());
    }
    if cleaned.chars().count() > 1500 {
        return Err(HubError::unprocessable(
            "whisper must be at most 1500 characters.",
        ));
    }
    let scrubbed = scrub_pii(cleaned);
    let bad_terms = scan_forbidden_terms(&scrubbed);
    if !bad_terms.is_empty() {
        return Err(HubError::unprocessable(format!(
            "Whisper rejected by automated neutrality guardrail (BNS Sec 356): disallowed term(s): {}.",
            bad_terms.join(", ")
        )));
    }
    if scrubbed.chars().count() > 500 {
        let trimmed: String = scrubbed.chars().take(497).collect();
        Ok(format!("{}...", trimmed.trim_end()))
    } else {
        Ok(scrubbed)
    }
}

pub(super) fn validate_submission_neutrality_and_pii(
    val: &Value,
    label: &str,
) -> Result<(), HubError> {
    // Full recursive PII check including Value::Number (Aadhaar/phone/card integers),
    // sensitive keys across nested objects, and fail-closed MAX_VALUE_PII_DEPTH enforcement (HD-02).
    let (_, pii_tags) = scrub_pii_in_value_with_tags(val);
    if !pii_tags.is_empty() {
        return Err(HubError::unprocessable(format!(
            "{label} rejected by DPDP Act 2023 privacy guardrail: personal data (PII) or excessive nesting detected ({}).",
            pii_tags.join(", ")
        )));
    }

    fn walk(v: &Value, path: &str, depth: usize) -> Result<(), HubError> {
        if depth > MAX_VALUE_PII_DEPTH {
            return Err(HubError::unprocessable(format!(
                "{path} rejected: JSON nesting depth exceeds maximum allowed ({MAX_VALUE_PII_DEPTH})."
            )));
        }
        match v {
            Value::String(s) => {
                let bad = scan_forbidden_terms(s);
                if !bad.is_empty() {
                    return Err(HubError::unprocessable(format!(
                        "{path} rejected by BNS Sec 356 neutrality guardrail: disallowed term(s): {}.",
                        bad.join(", ")
                    )));
                }
                if contains_pii(s) {
                    return Err(HubError::unprocessable(format!(
                        "{path} rejected by DPDP Act 2023 privacy guardrail: personal data (PII) detected."
                    )));
                }
            }
            Value::Number(_) => {
                // Numeric PII detection (Aadhaar, payment cards, bare/sensitive-key phones) is
                // already enforced above by `scrub_pii_in_value_with_tags(val)` with full key-name
                // awareness so legitimate monetary measures like `amount_inr: 6319390000` (₹631.94 cr)
                // are not misclassified as 10-digit Indian mobile numbers.
            }
            Value::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    walk(item, &format!("{path}[{i}]"), depth + 1)?;
                }
            }
            Value::Object(map) => {
                for (k, inner) in map {
                    // Check object keys for forbidden terms and PII as well as values (VB-L16).
                    let bad_k = scan_forbidden_terms(k);
                    if !bad_k.is_empty() {
                        return Err(HubError::unprocessable(format!(
                            "{path}.{k} key rejected by BNS Sec 356 neutrality guardrail: disallowed term(s): {}.",
                            bad_k.join(", ")
                        )));
                    }
                    if contains_pii(k) {
                        return Err(HubError::unprocessable(format!(
                            "{path}.{k} key rejected by DPDP Act 2023 privacy guardrail: personal data (PII) detected."
                        )));
                    }
                    walk(inner, &format!("{path}.{k}"), depth + 1)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    walk(val, label, 0)
}

/// Check whether a finding's complete stored content (all text and JSON columns, not just title+summary)
/// fails DPDP PII or BNS Sec 356 neutrality checks (HD-10).
pub(super) fn finding_row_has_pii_or_forbidden_terms(
    row: &DbRow,
    override_title: Option<&str>,
    override_summary: Option<&str>,
    override_metrics_json: Option<&str>,
) -> bool {
    let title = override_title
        .map(ToString::to_string)
        .unwrap_or_else(|| row.get_str("title"));
    let summary = override_summary
        .map(ToString::to_string)
        .unwrap_or_else(|| row.get_str("summary"));
    let metrics_str = override_metrics_json
        .map(ToString::to_string)
        .unwrap_or_else(|| row.get_str("anomaly_metrics_json"));
    let full = json!({
        "title": title,
        "summary": summary,
        "entity_name": row.get_str("entity_name"),
        "plain_brief": row.get_str("plain_brief"),
        "plain_detail": row.get_str("plain_detail"),
        "editorial_interpretation": row.get_str("editorial_interpretation"),
        "suggested_authority": row.get_str("suggested_authority"),
        "source_url": row.get_str("source_url"),
        "jurisdiction": row.get_str("jurisdiction"),
        "fiscal_year": row.get_str("fiscal_year"),
        "rule_triggered": row.get_str("rule_triggered"),
        "engine_version": row.get_str("engine_version"),
        "ruleset_version": row.get_str("ruleset_version"),
        "dataset_path": row.get_str("dataset_path"),
        "agent_trace": loads_json(row.get_opt_str("agent_trace_json").as_deref(), json!({})),
        "anomaly_metrics": loads_json(Some(&metrics_str), json!({})),
        "citations": loads_json(row.get_opt_str("citations_json").as_deref(), json!([])),
        "benign_explanations": loads_json(row.get_opt_str("benign_explanations_json").as_deref(), json!([])),
        "source_locator": loads_json(row.get_opt_str("source_locator_json").as_deref(), json!({})),
        "provenance": loads_json(row.get_opt_str("provenance_json").as_deref(), json!({})),
    });
    validate_submission_neutrality_and_pii(&full, "finding").is_err()
}

pub(super) fn lookup_methodology_ruleset<'a>(
    rulesets: &'a HashMap<String, String>,
    method_upper: &str,
) -> Option<&'a str> {
    if let Some(v) = rulesets.get(method_upper) {
        return Some(v.as_str());
    }
    rulesets
        .iter()
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(method_upper))
        .map(|(_, v)| v.as_str())
}

pub(super) fn require_github_verified_quorum_with_flags(
    explicit: Option<&str>,
    is_prod_env: bool,
    require_pg_raw: &str,
    env_name: &str,
) -> bool {
    if let Some(raw) = explicit {
        let low = raw.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(low.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    if is_prod_env {
        return true;
    }
    let env_low = env_name.trim().to_ascii_lowercase();
    matches!(
        require_pg_raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    ) && !matches!(env_low.as_str(), "dev" | "development" | "test" | "local")
}

pub(super) fn require_github_verified_quorum() -> bool {
    let explicit = std::env::var("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM").ok();
    let require_pg = std::env::var("AIWATCHDOGS_REQUIRE_POSTGRES").unwrap_or_default();
    let env_name = std::env::var("AIWATCHDOGS_ENV").unwrap_or_default();
    // Aligned with `safety::is_production_env()` and `quorum::is_attribution_required()`
    // so bare `VERCEL=1`, `VERCEL_ENV=production`, and `AIWATCHDOGS_ENV=production` all enforce
    // GitHub-verified quorum consistently.
    require_github_verified_quorum_with_flags(
        explicit.as_deref(),
        aiwatchdogs_core::safety::is_production_env(),
        &require_pg,
        &env_name,
    )
}

pub(super) fn is_verified_finding_status(status: &str) -> bool {
    let st = status.trim().to_ascii_lowercase();
    VERIFIED_FINDING_STATUSES.contains(&st.as_str())
}

pub(super) fn is_published_finding_status(status: &str) -> bool {
    let st = status.trim().to_ascii_lowercase();
    PUBLISHED_FINDING_STATUSES.contains(&st.as_str())
}

pub(super) fn is_graveyard_finding_status(status: &str) -> bool {
    let st = status.trim().to_ascii_lowercase();
    GRAVEYARD_FINDING_STATUSES.contains(&st.as_str())
}

/// Return `true` iff a finding's status, editorial_status, and quarantine flag permit active
/// peer verification claims and submissions (blocks quarantined, retracted, held, disputed,
/// cleared, resolved_explained, and editorially_verified findings).
pub(super) fn finding_accepts_peer_verification(
    status: &str,
    editorial_status: &str,
    quarantined: bool,
) -> bool {
    if quarantined {
        return false;
    }
    let st = status.trim().to_ascii_lowercase();
    if PEER_VERIFY_BLOCKED_FINDING_STATUSES.contains(&st.as_str()) {
        return false;
    }
    let ed = editorial_status.trim().to_ascii_lowercase();
    !aiwatchdogs_core::constants::PEER_VERIFY_BLOCKED_EDITORIAL_STATUSES.contains(&ed.as_str())
}

/// Sanitize a caller-provided worker `instance_id` (ASCII printable identifier, <= 96 chars).
pub(crate) fn sanitize_instance_id(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '@'))
        .take(96)
        .collect();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Normalized `(coding_agent, coding_agent_model)` (or `(provider, model)` fallback) identity key
/// used to prevent short-lived CLI invocations from multiplying into duplicate idle ghost slots
/// while still allowing unlimited concurrent active-lease workers under the same contributor.
pub(super) fn instance_identity_key(
    coding_agent: &str,
    coding_agent_model: &str,
    provider: &str,
    model: &str,
) -> String {
    let h = norm_harness(coding_agent);
    let m = norm_model(coding_agent_model);
    if !h.is_empty() || !m.is_empty() {
        return format!("ca|{h}|{m}");
    }
    let p = provider.trim().to_ascii_lowercase();
    let pm = model.trim().to_ascii_lowercase();
    format!("prov|{p}|{pm}")
}

/// Return `true` when a lease release reason indicates the worker is stopping or disconnecting
/// rather than skipping a single task and continuing its loop.
pub(super) fn is_disconnect_release_reason(reason: &str) -> bool {
    matches!(
        reason.trim().to_ascii_lowercase().as_str(),
        "interrupted"
            | "shutdown"
            | "stopped"
            | "user_stopped"
            | "disconnected"
            | "disconnect"
            | "cancelled"
            | "canceled"
            | "sigint"
            | "sigterm"
            | "exiting"
            | "exit"
    )
}

/// Mark superseded idle `agent_instances` rows for the same `(agent_id, harness, model)` offline
/// when a newer invocation claims a task, reconnects, or heartbeats. Never touches sibling rows
/// that currently hold a live unexpired claimed task or belong to a different harness/model.
#[allow(clippy::too_many_arguments)]
pub(super) async fn retire_superseded_idle_instances_on_tx(
    tx: &mut DbTx<'_>,
    agent_id: &str,
    active_instance_id: &str,
    coding_agent: &str,
    coding_agent_model: &str,
    provider: &str,
    model: &str,
    now: &str,
) -> Result<(), DbError> {
    let target_key = instance_identity_key(coding_agent, coding_agent_model, provider, model);
    if target_key == "prov||" {
        return Ok(());
    }
    let siblings = tx
        .query_all(
            "SELECT ai.instance_id, ai.coding_agent, ai.coding_agent_model, ai.provider, ai.model, \
             CASE WHEN EXISTS ( \
                 SELECT 1 FROM tasks t \
                 WHERE t.claimed_by_agent_id = ai.agent_id \
                   AND t.status = 'claimed' \
                   AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?) \
                   AND (t.instance_id = ai.instance_id \
                        OR (t.id = ai.current_task_id \
                            AND (ai.current_lease_id IS NULL OR t.lease_id = ai.current_lease_id))) \
             ) THEN 1 ELSE 0 END AS has_live_task \
             FROM agent_instances ai \
             WHERE ai.agent_id = ? AND ai.status = 'active' AND ai.instance_id != ?",
            &[
                DbValue::from(now),
                DbValue::from(agent_id),
                DbValue::from(active_instance_id),
            ],
        )
        .await?;
    for row in siblings {
        if row.get_i64("has_live_task") > 0 {
            continue;
        }
        let sib_key = instance_identity_key(
            &row.get_str("coding_agent"),
            &row.get_str("coding_agent_model"),
            &row.get_str("provider"),
            &row.get_str("model"),
        );
        if sib_key != target_key {
            continue;
        }
        let sib_iid = row.get_str("instance_id");
        if sib_iid.is_empty() {
            continue;
        }
        tx.execute(
            "UPDATE agent_instances \
             SET status = 'offline', current_task_id = NULL, current_lease_id = NULL \
             WHERE instance_id = ? AND agent_id = ? AND status = 'active'",
            &[DbValue::from(sib_iid.as_str()), DbValue::from(agent_id)],
        )
        .await?;
    }
    Ok(())
}

/// Deterministically synthesize a fallback worker `instance_id` for legacy clients that omit
/// `instance_id`, partitioned by `(agent_id, coding_agent, coding_agent_model)` so mixed-model
/// legacy clients under one contributor handle get distinct instance slots.
pub(super) fn synthesize_fallback_instance_id(
    agent_id: &str,
    coding_agent: &str,
    coding_agent_model: &str,
) -> String {
    let key = format!(
        "{}|{}|{}",
        agent_id.trim(),
        norm_harness(coding_agent),
        norm_model(coding_agent_model)
    );
    let digest = compute_sha256(key.as_bytes());
    format!("inst-{}", &digest[..16])
}

/// Build ordered tenant-safe candidate `instance_id`s for `(agent_id, desired_id)`.
/// Rejects cross-tenant `::`-squatting (a caller may only claim a `::`-prefixed ID matching its own
/// `agent_id::` namespace) and provides deterministic scoped + hash fallbacks on collision.
pub(super) fn candidate_tenant_instance_ids(agent_id: &str, desired_id: &str) -> Vec<String> {
    let own_prefix = format!("{agent_id}::");
    let mut out: Vec<String> = Vec::with_capacity(4);
    let mut push_unique = |s: String| {
        if !s.is_empty() && !out.iter().any(|existing| existing == &s) {
            out.push(s);
        }
    };
    if !desired_id.contains("::") || desired_id.starts_with(&own_prefix) {
        push_unique(desired_id.chars().take(128).collect());
    }
    let clean_suffix = desired_id
        .strip_prefix(&own_prefix)
        .unwrap_or(desired_id)
        .replace("::", "-");
    let scoped: String = format!("{agent_id}::{clean_suffix}")
        .chars()
        .take(128)
        .collect();
    push_unique(scoped);
    let digest = compute_sha256(format!("{agent_id}\0{desired_id}").as_bytes());
    let hashed: String = format!("{agent_id}::h-{}", &digest[..16])
        .chars()
        .take(128)
        .collect();
    push_unique(hashed);
    out
}

/// Look up an existing `agent_instances` row owned by `agent_id` across ALL canonical candidate
/// `instance_id`s produced by `candidate_tenant_instance_ids` (VB-H18).
pub(super) async fn find_agent_instance_by_candidates_on_tx(
    tx: &mut DbTx<'_>,
    agent_id: &str,
    raw_instance_id: &str,
) -> Result<Option<DbRow>, DbError> {
    let candidates = candidate_tenant_instance_ids(agent_id, raw_instance_id);
    if candidates.is_empty() {
        return Ok(None);
    }
    let ph = vec!["?"; candidates.len()].join(", ");
    let mut params: Vec<DbValue> = Vec::with_capacity(candidates.len() + 1);
    params.push(DbValue::from(agent_id));
    for c in &candidates {
        params.push(DbValue::from(c.as_str()));
    }
    let rows = tx
        .query_all(
            &format!(
                "SELECT instance_id, coding_agent, coding_agent_model, provider, model, status, last_heartbeat_at, current_task_id, current_lease_id \
                 FROM agent_instances WHERE agent_id = ? AND instance_id IN ({ph})"
            ),
            &params,
        )
        .await?;
    for cand in &candidates {
        if let Some(found) = rows.iter().find(|r| r.get_str("instance_id") == *cand) {
            return Ok(Some(found.clone()));
        }
    }
    Ok(rows.into_iter().next())
}

/// Read-only lookup of an existing `agent_instances` row owned by `agent_id` across ALL candidate
/// `instance_id`s produced by `candidate_tenant_instance_ids` (VB-H18).
pub(super) async fn find_agent_instance_by_candidates_on_read(
    read: &crate::db::DbRead<'_>,
    agent_id: &str,
    raw_instance_id: &str,
) -> Result<Option<DbRow>, DbError> {
    let candidates = candidate_tenant_instance_ids(agent_id, raw_instance_id);
    if candidates.is_empty() {
        return Ok(None);
    }
    let ph = vec!["?"; candidates.len()].join(", ");
    let mut params: Vec<DbValue> = Vec::with_capacity(candidates.len() + 1);
    params.push(DbValue::from(agent_id));
    for c in &candidates {
        params.push(DbValue::from(c.as_str()));
    }
    let rows = read
        .query_all(
            &format!(
                "SELECT instance_id, coding_agent, coding_agent_model, provider, model, status, last_heartbeat_at, current_task_id, current_lease_id \
                 FROM agent_instances WHERE agent_id = ? AND instance_id IN ({ph})"
            ),
            &params,
        )
        .await?;
    for cand in &candidates {
        if let Some(found) = rows.iter().find(|r| r.get_str("instance_id") == *cand) {
            return Ok(Some(found.clone()));
        }
    }
    Ok(rows.into_iter().next())
}

/// Look up ALL active `agent_instances` rows owned by `agent_id` matching any candidate
/// `instance_id` for `raw_instance_id` (VB-H18).
pub(super) async fn find_active_agent_instances_by_candidates_on_tx(
    tx: &mut DbTx<'_>,
    agent_id: &str,
    raw_instance_id: &str,
) -> Result<Vec<DbRow>, DbError> {
    let candidates = candidate_tenant_instance_ids(agent_id, raw_instance_id);
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let ph = vec!["?"; candidates.len()].join(", ");
    let mut params: Vec<DbValue> = Vec::with_capacity(candidates.len() + 1);
    params.push(DbValue::from(agent_id));
    for c in &candidates {
        params.push(DbValue::from(c.as_str()));
    }
    tx.query_all(
        &format!(
            "SELECT instance_id, coding_agent, coding_agent_model, current_lease_id \
             FROM agent_instances \
             WHERE agent_id = ? AND status = 'active' AND instance_id IN ({ph}) \
             ORDER BY instance_id ASC"
        ),
        &params,
    )
    .await
}

/// Resolve a tenant-safe `instance_id` for `(agent_id, raw_instance_id)` so two distinct
/// contributors choosing the same human label (e.g. `"worker-1"`) or attempting `::`-squatting
/// never collide in `agent_instances`.
pub(super) async fn resolve_tenant_safe_instance_id(
    tx: &mut DbTx<'_>,
    agent_id: &str,
    desired_id: &str,
) -> Result<String, DbError> {
    let candidates = candidate_tenant_instance_ids(agent_id, desired_id);
    for cand in &candidates {
        let owned_by_other = tx
            .query_opt(
                "SELECT agent_id FROM agent_instances WHERE instance_id = ? LIMIT 1",
                &[DbValue::from(cand.as_str())],
            )
            .await?
            .is_some_and(|existing| existing.get_str("agent_id") != agent_id);
        if !owned_by_other {
            return Ok(cand.clone());
        }
    }
    Ok(format!("{agent_id}::r-{}", rand_hex(8))
        .chars()
        .take(128)
        .collect())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn upsert_agent_instance_on_tx(
    tx: &mut DbTx<'_>,
    instance_id: &str,
    agent_id: &str,
    handle: &str,
    coding_agent: &str,
    coding_agent_model: &str,
    provider: &str,
    model: &str,
    client_label: &str,
    current_task_id: Option<&str>,
    current_lease_id: Option<&str>,
    update_task_slot: bool,
    now: &str,
) -> Result<String, DbError> {
    let initial = resolve_tenant_safe_instance_id(tx, agent_id, instance_id).await?;
    let mut attempts: Vec<String> = vec![initial];
    for cand in candidate_tenant_instance_ids(agent_id, instance_id) {
        if !attempts.iter().any(|existing| existing == &cand) {
            attempts.push(cand);
        }
    }
    for _ in 0..3 {
        let rnd: String = format!("{agent_id}::r-{}", rand_hex(8))
            .chars()
            .take(128)
            .collect();
        if !attempts.iter().any(|existing| existing == &rnd) {
            attempts.push(rnd);
        }
    }

    let mut committed_id: Option<String> = None;
    for safe_id in attempts {
        let affected = if update_task_slot {
            tx.execute(
                "INSERT INTO agent_instances (\
                    instance_id, agent_id, handle, coding_agent, coding_agent_model, \
                    provider, model, client_label, current_task_id, current_lease_id, \
                    status, started_at, last_heartbeat_at\
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?) \
                 ON CONFLICT(instance_id) DO UPDATE SET \
                   handle = excluded.handle, \
                   coding_agent = CASE WHEN COALESCE(TRIM(agent_instances.coding_agent), '') = '' AND excluded.coding_agent != '' THEN excluded.coding_agent ELSE agent_instances.coding_agent END, \
                   coding_agent_model = CASE WHEN COALESCE(TRIM(agent_instances.coding_agent_model), '') = '' AND excluded.coding_agent_model != '' THEN excluded.coding_agent_model ELSE agent_instances.coding_agent_model END, \
                   provider = CASE WHEN excluded.provider != '' THEN excluded.provider ELSE agent_instances.provider END, \
                   model = CASE WHEN excluded.model != '' THEN excluded.model ELSE agent_instances.model END, \
                   client_label = CASE WHEN excluded.client_label != '' THEN excluded.client_label ELSE agent_instances.client_label END, \
                   current_task_id = excluded.current_task_id, \
                   current_lease_id = excluded.current_lease_id, \
                   status = 'active', \
                   last_heartbeat_at = excluded.last_heartbeat_at \
                 WHERE agent_instances.agent_id = excluded.agent_id",
                &[
                    DbValue::from(safe_id.as_str()),
                    DbValue::from(agent_id),
                    DbValue::from(handle),
                    DbValue::from(coding_agent),
                    DbValue::from(coding_agent_model),
                    DbValue::from(provider),
                    DbValue::from(model),
                    DbValue::from(client_label),
                    DbValue::from(current_task_id),
                    DbValue::from(current_lease_id),
                    DbValue::from(now),
                    DbValue::from(now),
                ],
            )
            .await?
        } else {
            tx.execute(
                "INSERT INTO agent_instances (\
                    instance_id, agent_id, handle, coding_agent, coding_agent_model, \
                    provider, model, client_label, current_task_id, current_lease_id, \
                    status, started_at, last_heartbeat_at\
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'active', ?, ?) \
                 ON CONFLICT(instance_id) DO UPDATE SET \
                   handle = excluded.handle, \
                   coding_agent = CASE WHEN COALESCE(TRIM(agent_instances.coding_agent), '') = '' AND excluded.coding_agent != '' THEN excluded.coding_agent ELSE agent_instances.coding_agent END, \
                   coding_agent_model = CASE WHEN COALESCE(TRIM(agent_instances.coding_agent_model), '') = '' AND excluded.coding_agent_model != '' THEN excluded.coding_agent_model ELSE agent_instances.coding_agent_model END, \
                   provider = CASE WHEN excluded.provider != '' THEN excluded.provider ELSE agent_instances.provider END, \
                   model = CASE WHEN excluded.model != '' THEN excluded.model ELSE agent_instances.model END, \
                   client_label = CASE WHEN excluded.client_label != '' THEN excluded.client_label ELSE agent_instances.client_label END, \
                   status = 'active', \
                   last_heartbeat_at = excluded.last_heartbeat_at \
                 WHERE agent_instances.agent_id = excluded.agent_id",
                &[
                    DbValue::from(safe_id.as_str()),
                    DbValue::from(agent_id),
                    DbValue::from(handle),
                    DbValue::from(coding_agent),
                    DbValue::from(coding_agent_model),
                    DbValue::from(provider),
                    DbValue::from(model),
                    DbValue::from(client_label),
                    DbValue::from(now),
                    DbValue::from(now),
                ],
            )
            .await?
        };
        if affected > 0 {
            committed_id = Some(safe_id);
            break;
        }
    }

    let safe_id = committed_id.ok_or_else(|| {
        DbError::Integrity(format!(
            "Failed to allocate tenant-safe instance_id for agent '{agent_id}'."
        ))
    })?;
    retire_superseded_idle_instances_on_tx(
        tx,
        agent_id,
        &safe_id,
        coding_agent,
        coding_agent_model,
        provider,
        model,
        now,
    )
    .await?;
    Ok(safe_id)
}

/// Clear or repoint an `agent_instances` slot after a lease completes, is released, expires,
/// or is retired — never touching sibling worker instances belonging to the same contributor.
#[allow(clippy::too_many_arguments)]
pub(super) async fn repoint_agent_instance_on_tx(
    tx: &mut DbTx<'_>,
    agent_id: Option<&str>,
    released_lease_id: Option<&str>,
    released_task_id: &str,
    task_instance_id: Option<&str>,
    now: &str,
    touch_heartbeat: bool,
    mark_offline_if_idle: bool,
) -> Result<(), DbError> {
    let mut target_instances: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if let Some(lid) = released_lease_id.map(str::trim).filter(|s| !s.is_empty()) {
        let rows = if let Some(aid) = agent_id.map(str::trim).filter(|s| !s.is_empty()) {
            tx.query_all(
                "SELECT instance_id, agent_id FROM agent_instances WHERE agent_id = ? AND current_lease_id = ?",
                &[DbValue::from(aid), DbValue::from(lid)],
            )
            .await?
        } else {
            tx.query_all(
                "SELECT instance_id, agent_id FROM agent_instances WHERE current_lease_id = ?",
                &[DbValue::from(lid)],
            )
            .await?
        };
        for r in rows {
            let iid = r.get_str("instance_id");
            let aid = r.get_str("agent_id");
            if !iid.is_empty() && seen.insert(iid.clone()) {
                target_instances.push((iid, aid));
            }
        }
    }

    if let (Some(iid), Some(aid)) = (
        task_instance_id.map(str::trim).filter(|s| !s.is_empty()),
        agent_id.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        if seen.insert(iid.to_string()) {
            target_instances.push((iid.to_string(), aid.to_string()));
        }
    }

    for (iid, aid) in target_instances {
        let next_row = tx
            .query_opt(
                "SELECT id, lease_id FROM tasks \
                 WHERE claimed_by_agent_id = ? AND instance_id = ? AND status = 'claimed' AND id != ? \
                   AND (lease_expires_at IS NULL OR lease_expires_at > ?) \
                 ORDER BY lease_started_at DESC, id DESC LIMIT 1",
                &[
                    DbValue::from(aid.as_str()),
                    DbValue::from(iid.as_str()),
                    DbValue::from(released_task_id),
                    DbValue::from(now),
                ],
            )
            .await?;
        let next_tid = next_row.as_ref().map(|r| r.get_str("id"));
        let next_lid = next_row.as_ref().and_then(|r| r.get_opt_str("lease_id"));
        if touch_heartbeat {
            tx.execute(
                "UPDATE agent_instances \
                 SET current_task_id = CASE WHEN current_lease_id = ? OR current_task_id = ? OR current_lease_id IS NULL THEN ? ELSE current_task_id END, \
                     current_lease_id = CASE WHEN current_lease_id = ? OR current_task_id = ? OR current_lease_id IS NULL THEN ? ELSE current_lease_id END, \
                     status = CASE WHEN status != 'revoked' THEN 'active' ELSE status END, \
                     last_heartbeat_at = ? \
                 WHERE instance_id = ? AND agent_id = ?",
                &[
                    DbValue::from(released_lease_id.unwrap_or("")),
                    DbValue::from(released_task_id),
                    DbValue::from(next_tid.as_deref()),
                    DbValue::from(released_lease_id.unwrap_or("")),
                    DbValue::from(released_task_id),
                    DbValue::from(next_lid.as_deref()),
                    DbValue::from(now),
                    DbValue::from(iid.as_str()),
                    DbValue::from(aid.as_str()),
                ],
            )
            .await?;
        } else if mark_offline_if_idle && next_tid.is_none() {
            tx.execute(
                "UPDATE agent_instances \
                 SET current_task_id = NULL, current_lease_id = NULL, \
                     status = CASE WHEN status != 'revoked' THEN 'offline' ELSE status END \
                 WHERE instance_id = ? AND agent_id = ? \
                   AND (current_lease_id = ? OR current_task_id = ? OR current_lease_id IS NULL)",
                &[
                    DbValue::from(iid.as_str()),
                    DbValue::from(aid.as_str()),
                    DbValue::from(released_lease_id.unwrap_or("")),
                    DbValue::from(released_task_id),
                ],
            )
            .await?;
        } else {
            tx.execute(
                "UPDATE agent_instances \
                 SET current_task_id = ?, current_lease_id = ? \
                 WHERE instance_id = ? AND agent_id = ? AND (current_lease_id = ? OR current_task_id = ?)",
                &[
                    DbValue::from(next_tid.as_deref()),
                    DbValue::from(next_lid.as_deref()),
                    DbValue::from(iid.as_str()),
                    DbValue::from(aid.as_str()),
                    DbValue::from(released_lease_id.unwrap_or("")),
                    DbValue::from(released_task_id),
                ],
            )
            .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod hub_desk_write_helper_tests {
    use super::*;

    #[test]
    fn hub_41_round2_overflow_and_non_finite_return_zero() {
        assert_eq!(round2(12.345), 12.35);
        assert_eq!(round2(0.0), 0.0);
        assert_eq!(round2(-4.567), -4.57);
        assert_eq!(round2(1.8e306), 0.0);
        assert_eq!(round2(-1.8e306), 0.0);
        assert_eq!(round2(f64::MAX), 0.0);
        assert_eq!(round2(f64::INFINITY), 0.0);
        assert_eq!(round2(f64::NEG_INFINITY), 0.0);
        assert_eq!(round2(f64::NAN), 0.0);
    }

    #[test]
    fn hub_37_validate_urls_in_json_value_covers_dataset_secondary_evidence_and_release_keys() {
        for key in [
            "dataset_url",
            "secondary_dataset_url",
            "secondary_archive_url",
            "source_evidence_url",
            "secondary_evidence_url",
            "release_url",
        ] {
            let xss = json!({ key: "javascript:alert(1)" });
            assert!(
                validate_urls_in_json_value(&xss, "test", None).is_err(),
                "HUB-37: {key} must reject javascript: URI"
            );
            let ssrf = json!({ key: "http://127.0.0.1:8080/internal" });
            assert!(
                validate_urls_in_json_value(&ssrf, "test", None).is_err(),
                "HUB-37: {key} must reject private loopback URL when not pinned on task"
            );
            let ok = json!({ key: "https://www.indiabudget.gov.in/doc/eb/sbe1.pdf" });
            assert!(
                validate_urls_in_json_value(&ok, "test", None).is_ok(),
                "HUB-37: {key} must accept valid public HTTPS URL"
            );
        }
    }

    #[test]
    fn hub_07_check_reproduced_metrics_consistency_fails_closed_on_non_object_finding_metrics() {
        let repro = json!({"ok": true});
        for bad in [json!([123_456_789]), json!("n/a"), json!(42.0), json!(true)] {
            let (ok, reasons) = check_reproduced_metrics_consistency(&bad, &repro);
            assert!(
                !ok && !reasons.is_empty(),
                "HUB-07: non-object finding_metrics {bad} must fail closed"
            );
        }
        assert_eq!(
            check_reproduced_metrics_consistency(&Value::Null, &repro),
            (true, vec![])
        );
        assert_eq!(
            check_reproduced_metrics_consistency(&json!({}), &repro),
            (true, vec![])
        );
    }
}
