use super::*;
use std::collections::BTreeSet;

pub(super) const TRANSIENT_COOLDOWN_SECONDS: i64 = 600;
pub(super) const MAX_TRANSIENT_COOLDOWN_SECONDS: i64 = 86_400;
pub(super) const DETERMINISTIC_SKIP_TTL_SECONDS: i64 = 86_400;
pub(super) const MAX_SKIP_COOLDOWN_SECONDS: i64 = 259_200;
pub(super) const MAX_TASK_BACKOFF_SECONDS: i64 = 86_400;
pub(super) const PERSISTENT_FAIL_BACKOFF_SECONDS: i64 = 259_200;
pub(super) const POISON_PILL_INDEPENDENT_REPORTERS: usize = 3;
/// Maximum active unexpired per-agent (`handle|*`) cooldown entries allowed for a single handle
/// on one task before blocking the entire handle (prevents infinite model-rotation cooldown dodging).
pub(super) const MAX_ACTIVE_COOLDOWNS_PER_HANDLE_PER_TASK: usize = 3;
/// Maximum items accepted in claim filter arrays (`supported_methodologies`, `allowed_task_types`,
/// `difficulties`, `methodology_rulesets`) to keep SQL `IN (...)` clauses bounded (VB-H17).
pub(super) const MAX_CLAIM_FILTER_ITEMS: usize = 64;
/// Maximum ASCII length for a `release_task` reason slug (VB-H14).
pub(super) const MAX_RELEASE_REASON_CHARS: usize = 64;
/// Minimum interval (seconds) between lightweight idle-poll heartbeat DB refreshes on 204 claims.
pub(super) const IDLE_POLL_HEARTBEAT_THROTTLE_SECONDS: i64 = 45;

/// Validate and normalize a caller-supplied `release_task` reason slug:
/// rejects NUL bytes, PII, BNS Sec 356 forbidden terms, oversized text, or non-slug characters (VB-H14).
pub(super) fn validate_release_reason(raw: &str) -> Result<String, HubError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HubError::unprocessable(
            "release reason must be a non-empty ASCII identifier slug.",
        ));
    }
    if trimmed.contains('\0') {
        return Err(HubError::unprocessable(
            "release reason must not contain NUL bytes.",
        ));
    }
    let forbidden = scan_forbidden_terms(trimmed);
    if !forbidden.is_empty() {
        return Err(HubError::unprocessable(format!(
            "release reason contains disallowed accusatory terminology: {}",
            forbidden.join(", ")
        )));
    }
    if contains_pii(trimmed) {
        return Err(HubError::unprocessable(
            "release reason must not contain personal data or PII.",
        ));
    }
    let clean = trimmed.to_ascii_lowercase();
    if clean.chars().count() > MAX_RELEASE_REASON_CHARS {
        return Err(HubError::unprocessable(format!(
            "release reason exceeds maximum length of {MAX_RELEASE_REASON_CHARS} characters."
        )));
    }
    let mut chars = clean.chars();
    let valid_slug = chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if !valid_slug {
        return Err(HubError::unprocessable(
            "release reason must be a short lowercase ASCII slug (letters, digits, '_', '-').",
        ));
    }
    Ok(clean)
}

/// Return `true` iff two tasks represent exact 1:1 siblings of the SAME source unit/document
/// (e.g., `R1-a`/`R1-b`/`-r2` pairs) rather than distinct slices sharing a multi-unit portal
/// or container URL (VB-L15).
fn is_exact_unit_quarantine_sibling(
    src_url: &str,
    src_dataset_key: &str,
    src_method: &str,
    src_payload: &Value,
    sib_dataset_key: &str,
    sib_method: &str,
    sib_payload: &Value,
) -> bool {
    let m1 = src_method.trim().to_ascii_uppercase();
    let m2 = sib_method.trim().to_ascii_uppercase();
    // Never cascade quarantine across multi-unit container/portal methodologies or different methodologies.
    if m1 != m2 || matches!(m1.as_str(), "UB1" | "W1" | "X1" | "S1") {
        return false;
    }
    let dk1 = src_dataset_key.trim();
    let dk2 = sib_dataset_key.trim();
    if (!dk1.is_empty() || !dk2.is_empty()) && dk1 != dk2 {
        return false;
    }
    let sha1 = src_payload
        .get("expected_sha256")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let sha2 = sib_payload
        .get("expected_sha256")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if (!sha1.is_empty() || !sha2.is_empty()) && !sha1.eq_ignore_ascii_case(sha2) {
        return false;
    }
    // Reject bare portal/root container URLs (e.g. `https://indiabudget.gov.in/`) unless both tasks
    // carry an identical non-empty expected_sha256 pinning the exact binary artifact.
    if let Ok(parsed) = url::Url::parse(src_url) {
        let p = parsed.path().trim_matches('/');
        if p.is_empty() && parsed.query().is_none() && (sha1.is_empty() || sha2.is_empty()) {
            return false;
        }
    }
    // Reject siblings that differ on any slice/unit differentiator key.
    for ptr in [
        "/unit_id",
        "/batch_id",
        "/batch_index",
        "/slice_id",
        "/page_range",
        "/start_page",
        "/end_page",
        "/demand_no",
        "/ministry",
        "/department",
        "/district",
        "/state",
        "/table_id",
        "/fiscal_year",
        "/context/reading/page_range",
        "/context/reading/start_page",
        "/context/reading/end_page",
        "/context/reading/table_id",
        "/context/unit_id",
        "/context/batch_id",
        "/context/slice_id",
    ] {
        let v1 = src_payload.pointer(ptr);
        let v2 = sib_payload.pointer(ptr);
        if v1 != v2 {
            return false;
        }
    }
    true
}

/// Progressive exponential cooldown (seconds) for transient releases and lease expiries:
/// 10m -> 20m -> 40m -> 80m -> 160m -> 320m -> 640m -> 24h cap.
pub(super) fn progressive_transient_cooldown_secs(attempt_count: i64) -> i64 {
    let exp = attempt_count.saturating_sub(1).clamp(0, 8) as u32;
    TRANSIENT_COOLDOWN_SECONDS
        .saturating_mul(1i64 << exp)
        .min(MAX_TRANSIENT_COOLDOWN_SECONDS)
}

/// Progressive cooldown (seconds) for deterministic/capability/poison-pill skips:
/// 24h for attempts 1-3, 48h for attempts 4-5, 72h cap for attempts 6+.
pub(super) fn progressive_skip_cooldown_secs(attempt_count: i64) -> i64 {
    if attempt_count >= 6 {
        MAX_SKIP_COOLDOWN_SECONDS
    } else if attempt_count >= 4 {
        (DETERMINISTIC_SKIP_TTL_SECONDS * 2).min(MAX_SKIP_COOLDOWN_SECONDS)
    } else {
        DETERMINISTIC_SKIP_TTL_SECONDS
    }
}

/// Progressive task-level `available_at` backoff (seconds) after repeated failed releases/expiries.
/// Attempts 1-3 return 0s (`available_at = now`, round-robin behind untouched tasks) so 3
/// independent contributors can evaluate and reach poison-pill consensus without artificial delay.
/// Attempts 4+ escalate exponentially: 5m -> 15m -> 30m -> 1h -> 2h -> 4h -> 8h -> 16h -> 24h,
/// escalating to 72h long-backoff parking at attempt 15+ on persistent host/source failures.
pub(super) fn progressive_task_backoff_secs(attempt_count: i64, is_host_or_poison: bool) -> i64 {
    if attempt_count < 4 {
        return 0;
    }
    if is_host_or_poison && attempt_count >= 15 {
        return PERSISTENT_FAIL_BACKOFF_SECONDS;
    }
    match attempt_count {
        4 => 300,
        5 => 900,
        _ => {
            let exp = (attempt_count - 6).clamp(0, 8) as u32;
            1800i64
                .saturating_mul(1i64 << exp)
                .min(MAX_TASK_BACKOFF_SECONDS)
        }
    }
}

/// Return `true` for host-, IP-, upstream-egress, or source-intrinsic broken-document release
/// failures where sibling AI agents on the same handle/machine should inherit the cooldown rather
/// than immediately re-hammering the same unreachable/403/corrupt/mismatched URL.
/// Model-specific failures (`content_not_found`, `unreadable_source`, `reading_verification_failed`,
/// `lease_expired`, `out_of_time`, `execution_error`, etc.) stay scoped to `handle|harness|model`
/// so a stronger/vision sibling model can still retry.
pub(super) fn is_host_or_network_release_reason(reason: &str) -> bool {
    matches!(
        reason.trim().to_ascii_lowercase().as_str(),
        "network_error"
            | "network_timeout"
            | "source_unavailable"
            | "source_unreachable"
            | "source_http_forbidden"
            | "source_403"
            | "policy_blocked"
            | "unevaluable_source"
            | "digest_mismatch"
            | "source_integrity_failed"
            | "invalid_unit"
    )
}

/// Extract a canonical normalized primary source URL from a task payload for exact-URL
/// sibling cooldown/quarantine propagation (never matches unrelated URLs on the same host).
pub(super) fn extract_normalized_task_source_url(payload: &Value) -> Option<String> {
    let raw = [
        "/retrieval_url",
        "/source_url",
        "/dataset_url",
        "/release_url",
        "/context/reading/source_url",
    ]
    .iter()
    .find_map(|ptr| {
        payload
            .pointer(ptr)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
    .or_else(|| {
        for arr_ptr in [
            "/context/source_discovery/seed_urls",
            "/context/discovery/seed_urls",
        ] {
            if let Some(arr) = payload.pointer(arr_ptr).and_then(Value::as_array) {
                if arr.len() == 1 {
                    if let Some(u) = arr[0].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        return Some(u);
                    }
                }
            }
        }
        None
    })?;
    let mut parsed = url::Url::parse(raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    parsed.set_fragment(None);
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port_part = match parsed.port() {
        Some(p)
            if !((parsed.scheme() == "https" && p == 443)
                || (parsed.scheme() == "http" && p == 80)) =>
        {
            format!(":{p}")
        }
        _ => String::new(),
    };
    let path = parsed.path();
    let query = parsed.query().map(|q| format!("?{q}")).unwrap_or_default();
    Some(format!(
        "{}://{host}{port_part}{path}{query}",
        parsed.scheme().to_ascii_lowercase()
    ))
}

/// Resolve `(coding_agent, coding_agent_model)` across priority-ordered attribution tiers
/// (e.g., `[completed, lease_attributions, agents]`) WITHOUT ever pairing a harness from one
/// tier with a model string from a DIFFERENT harness (or pairing an orphan model with an
/// unrelated lower-tier harness).
pub(super) fn resolve_tiered_attribution(tiers: &[(&str, &str)]) -> (String, String) {
    let mut locked_ca: Option<String> = None;
    let mut locked_h = String::new();
    for (raw_ca, raw_cam) in tiers {
        let ca = raw_ca.trim();
        let cam = raw_cam.trim();
        if let Some(ref eff_ca) = locked_ca {
            if !cam.is_empty() && !ca.is_empty() && norm_harness(ca) == locked_h {
                return (eff_ca.clone(), cam.to_string());
            }
            continue;
        }
        match (!ca.is_empty(), !cam.is_empty()) {
            (true, true) => return (ca.to_string(), cam.to_string()),
            (true, false) => {
                locked_h = norm_harness(ca);
                locked_ca = Some(ca.to_string());
            }
            // Orphan model with no harness at this tier: do not pair it with a lower-tier harness.
            (false, true) => return (String::new(), cam.to_string()),
            (false, false) => {}
        }
    }
    (locked_ca.unwrap_or_default(), String::new())
}

/// Resolve immutable attribution for a completed/in-flight upstream or sibling swarm task
/// (VB2-AWD-H08 / W2-LA-01).
///
/// NEVER borrows `coding_agent_model` from the mutable `agents` row, so unverified or
/// unattributed accounts cannot retroactively rewrite attribution via `register_agent` to bypass
/// `same_ip_sybil_conflict`. Only falls back to `agents.coding_agent` (harness only, `model = ""`)
/// for genuine cross-handle historical pre-IP-hashing accounts (`a_ip.is_empty() && !github_verified`),
/// preserving `quorum.rs`'s `legacy_pre_ip_partial_harness_exempt` for verified peers while
/// keeping `other_has_full_attr == false`.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_upstream_task_attribution(
    same_handle: bool,
    t_ca: &str,
    t_cam: &str,
    la_ca: &str,
    la_cam: &str,
    a_ca: &str,
    a_ip: &str,
    a_github_verified: bool,
) -> (String, String) {
    let (imm_ca, imm_cam) = resolve_tiered_attribution(&[(t_ca, t_cam), (la_ca, la_cam)]);
    if !norm_harness(&imm_ca).is_empty() || !norm_model(&imm_cam).is_empty() {
        return (imm_ca, imm_cam);
    }
    if !same_handle && a_ip.trim().is_empty() && !a_github_verified {
        let fallback_ca = a_ca.trim();
        if !norm_harness(fallback_ca).is_empty() {
            return (fallback_ca.to_string(), String::new());
        }
    }
    (String::new(), String::new())
}

/// Resolve immutable attribution for an active `peer_verify` lease (VB2-AWD-H08 / W2-LA-01).
/// When a `lease_attributions` snapshot row exists for `t.lease_id`, it is authoritative (even
/// when empty/partial) and NEVER falls back to mutable `agents`. When no snapshot row exists,
/// NEVER borrows mutable `agents.coding_agent_model` so Sybil/identity guards always run.
fn resolve_active_lease_attribution(
    has_la: bool,
    la_ca: &str,
    la_cam: &str,
    a_ca: &str,
    a_ip: &str,
    a_github_verified: bool,
) -> (String, String) {
    if has_la {
        return (la_ca.trim().to_string(), la_cam.trim().to_string());
    }
    if a_ip.trim().is_empty() && !a_github_verified {
        let fallback_ca = a_ca.trim();
        if !norm_harness(fallback_ca).is_empty() {
            return (fallback_ca.to_string(), String::new());
        }
    }
    (String::new(), String::new())
}

/// Recursively remove server-only R1 golden calibration ground truth keys from claimed task
/// payloads before returning them to claiming agents (VB2-AWD-H40 / W2-LA-08).
fn strip_server_only_calibration_keys(val: &mut Value) {
    match val {
        Value::Object(map) => {
            map.remove("golden_expected");
            map.remove("min_golden_accuracy");
            for v in map.values_mut() {
                strip_server_only_calibration_keys(v);
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                strip_server_only_calibration_keys(v);
            }
        }
        _ => {}
    }
}

/// Return `true` iff `(cand_handle_norm, cand_key_norm)` is currently blocked from claiming `row`.
///
/// Precedence:
/// 1. `excluded_handles_json` is exclusively reserved for permanent exclusions (such as
///    reconciled voided-voter exclusions on `peer_verify` tasks) and never expires.
/// 2. `handle_cooldowns_json` stores all release/expiry TTL cooldowns and deterministic skips
///    (`{"until": ISO, ...}` or raw ISO string), keyed per `(handle|harness|model)` for
///    model-specific releases or bare `handle` for host/network/egress failures and legacy
///    entries. At most `MAX_ACTIVE_COOLDOWNS_PER_HANDLE_PER_TASK` active unexpired `handle|*`
///    entries are allowed on a single task before blocking the entire handle (anti-dodging cap).
///    Unparsable/corrupt timestamps fail CLOSED (treated as active).
pub(super) fn is_handle_blocked_on_task_row(
    row: &DbRow,
    cand_handle_norm: &str,
    cand_key_norm: &str,
    now_dt: DateTime<Utc>,
) -> bool {
    if cand_handle_norm.is_empty() && cand_key_norm.is_empty() {
        return false;
    }

    let key_matches = |raw_key: &str| -> bool {
        let kn = norm_attr(raw_key);
        if kn.is_empty() {
            return false;
        }
        if kn.contains('|') {
            !cand_key_norm.is_empty() && kn == cand_key_norm
        } else {
            (!cand_key_norm.is_empty() && kn == cand_key_norm)
                || (!cand_handle_norm.is_empty() && kn == cand_handle_norm)
        }
    };

    let excl = loads_json(
        row.get_opt_str("excluded_handles_json").as_deref(),
        json!([]),
    );
    if excl
        .as_array()
        .is_some_and(|arr| arr.iter().filter_map(Value::as_str).any(key_matches))
    {
        return true;
    }

    let cd_val = loads_json(
        row.get_opt_str("handle_cooldowns_json").as_deref(),
        json!({}),
    );
    if let Some(map) = cd_val.as_object() {
        let handle_prefix = if cand_handle_norm.is_empty() {
            String::new()
        } else {
            format!("{cand_handle_norm}|")
        };
        let mut active_handle_scoped = 0usize;
        for (k, v) in map {
            let kn = norm_attr(k);
            let direct_match = key_matches(k);
            let same_handle_scoped = !handle_prefix.is_empty() && kn.starts_with(&handle_prefix);
            if !direct_match && !same_handle_scoped {
                continue;
            }
            let until_opt = v
                .as_str()
                .or_else(|| v.get("until").and_then(Value::as_str));
            let active = match until_opt.and_then(parse_iso_utc) {
                Some(until_dt) => until_dt > now_dt,
                // Fail-closed on missing or unparsable cooldown timestamp.
                None => true,
            };
            if active {
                if direct_match {
                    return true;
                }
                active_handle_scoped += 1;
                if active_handle_scoped >= MAX_ACTIVE_COOLDOWNS_PER_HANDLE_PER_TASK {
                    return true;
                }
            }
        }
    }

    false
}

/// Resolve effective `(coding_agent, coding_agent_model)` for a claim/diagnostics request
/// without ever borrowing a model string from a DIFFERENT harness on `matched_instance` or `agents`.
pub(super) fn resolve_effective_claim_attribution(
    explicit_ca: Option<String>,
    explicit_cam: Option<String>,
    matched_instance: Option<&DbRow>,
    agent: &DbRow,
) -> (String, String) {
    let inst_ca = matched_instance
        .map(|r| r.get_str("coding_agent"))
        .filter(|s| !s.trim().is_empty());
    let inst_cam = matched_instance
        .map(|r| r.get_str("coding_agent_model"))
        .filter(|s| !s.trim().is_empty());
    let agent_ca = agent.get_str("coding_agent");
    let agent_cam = agent.get_str("coding_agent_model");

    let eff_ca = explicit_ca
        .or_else(|| inst_ca.clone())
        .unwrap_or_else(|| agent_ca.clone());
    let eff_ca_norm = norm_harness(&eff_ca);

    let inst_matches_harness = inst_ca
        .as_deref()
        .is_some_and(|ica| !eff_ca_norm.is_empty() && norm_harness(ica) == eff_ca_norm);
    let agent_matches_harness = !eff_ca_norm.is_empty() && norm_harness(&agent_ca) == eff_ca_norm;

    let eff_cam = explicit_cam
        .or_else(|| {
            if eff_ca_norm.is_empty() || inst_ca.is_none() || inst_matches_harness {
                inst_cam
            } else {
                None
            }
        })
        .or_else(|| {
            if eff_ca_norm.is_empty() || agent_ca.trim().is_empty() || agent_matches_harness {
                (!agent_cam.trim().is_empty()).then_some(agent_cam)
            } else {
                None
            }
        })
        .unwrap_or_default();

    (eff_ca, eff_cam)
}

/// Resolve the per-agent cooldown key (`handle|norm_harness|norm_model` when attributed,
/// or bare `handle` when unattributed) for an active/expiring lease BEFORE its
/// `lease_attributions` row is deleted. Propagates DB errors instead of swallowing them (VB-H22).
pub(super) async fn resolve_lease_cooldown_key_on_tx(
    tx: &mut DbTx<'_>,
    handle: &str,
    lease_id: Option<&str>,
    agent_id: Option<&str>,
) -> Result<String, DbError> {
    let mut la_ca = String::new();
    let mut la_cam = String::new();
    if let Some(lid) = lease_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(la) = tx
            .query_opt(
                "SELECT coding_agent, coding_agent_model FROM lease_attributions WHERE lease_id = ? LIMIT 1",
                &[DbValue::from(lid)],
            )
            .await?
        {
            la_ca = la.get_str("coding_agent");
            la_cam = la.get_str("coding_agent_model");
        }
    }
    let mut ag_ca = String::new();
    let mut ag_cam = String::new();
    if (la_ca.trim().is_empty() || la_cam.trim().is_empty()) && agent_id.is_some() {
        if let Some(aid) = agent_id.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(ag) = tx
                .query_opt(
                    "SELECT coding_agent, coding_agent_model FROM agents WHERE id = ? LIMIT 1",
                    &[DbValue::from(aid)],
                )
                .await?
            {
                ag_ca = ag.get_str("coding_agent");
                ag_cam = ag.get_str("coding_agent_model");
            }
        }
    }
    let (ca, cam) = resolve_tiered_attribution(&[(&la_ca, &la_cam), (&ag_ca, &ag_cam)]);
    Ok(participant_contributor_key(handle, &ca, &cam))
}

/// Insert or refresh a bounded TTL entry for `handle_norm` in `handle_cooldowns_json`,
/// pruning only demonstrably expired entries (preserving corrupt entries fail-closed)
/// and capping at 100 entries.
pub(super) fn upsert_handle_cooldown_json(
    raw_json: Option<&str>,
    handle_norm: &str,
    until_iso: &str,
    reason: &str,
    kind: &str,
    now_dt: DateTime<Utc>,
) -> String {
    let mut map = loads_json(raw_json, json!({}))
        .as_object()
        .cloned()
        .unwrap_or_default();
    // Prune only demonstrably expired entries so JSON stays compact without failing open on corrupt entries.
    map.retain(|k, v| {
        if norm_attr(k) == handle_norm {
            return false;
        }
        match v
            .as_str()
            .or_else(|| v.get("until").and_then(Value::as_str))
            .and_then(parse_iso_utc)
        {
            Some(until_dt) => until_dt > now_dt,
            None => true,
        }
    });
    map.insert(
        handle_norm.to_string(),
        json!({
            "until": until_iso,
            "reason": reason,
            "kind": kind,
        }),
    );
    while map.len() > 100 {
        let oldest_key = map
            .iter()
            .filter(|(k, _)| k.as_str() != handle_norm && norm_attr(k) != handle_norm)
            .min_by(|(ka, va), (kb, vb)| {
                let da = va
                    .as_str()
                    .or_else(|| va.get("until").and_then(Value::as_str))
                    .and_then(parse_iso_utc);
                let db = vb
                    .as_str()
                    .or_else(|| vb.get("until").and_then(Value::as_str))
                    .and_then(parse_iso_utc);
                // Evict entries with the earliest valid expiry first; preserve corrupt/unparsable
                // entries fail-closed (`None` sorts after any `Some(dt)`), with key tie-break.
                match (da, db) {
                    (Some(ta), Some(tb)) => ta.cmp(&tb).then_with(|| ka.cmp(kb)),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => ka.cmp(kb),
                }
            })
            .map(|(k, _)| k.clone());
        match oldest_key {
            Some(k) => {
                map.remove(&k);
            }
            None => break,
        }
    }
    dumps_json(&Value::Object(map))
}

#[derive(Debug, Clone)]
pub(super) struct PoisonPillReporter {
    pub handle: String,
    pub github_verified: bool,
    pub github_user_id: String,
    pub ip_hash: String,
    pub reason: String,
    pub at: String,
}

impl PoisonPillReporter {
    fn is_identifiable(&self) -> bool {
        if require_github_verified_quorum() {
            self.github_verified && !self.github_user_id.trim().is_empty()
        } else {
            (self.github_verified && !self.github_user_id.trim().is_empty())
                || !self.ip_hash.trim().is_empty()
        }
    }

    fn is_independent_of(&self, other: &Self) -> bool {
        if norm_attr(&self.handle) == norm_attr(&other.handle) {
            return false;
        }
        let gh_a = self.github_user_id.trim();
        let gh_b = other.github_user_id.trim();
        if !gh_a.is_empty() && !gh_b.is_empty() && gh_a == gh_b {
            return false;
        }
        let ip_a = self.ip_hash.trim();
        let ip_b = other.ip_hash.trim();
        if !ip_a.is_empty() && !ip_b.is_empty() && ip_a == ip_b {
            // Allow shared NAT/campus IP only when both reporters are distinct GitHub-verified users.
            let both_distinct_gh = self.github_verified
                && other.github_verified
                && !gh_a.is_empty()
                && !gh_b.is_empty()
                && gh_a != gh_b;
            if !both_distinct_gh {
                return false;
            }
        }
        true
    }

    fn to_json(&self) -> Value {
        json!({
            "handle": self.handle,
            "github_verified": self.github_verified,
            "github_user_id": self.github_user_id,
            "ip_hash": self.ip_hash,
            "reason": self.reason,
            "at": self.at,
        })
    }

    fn from_json(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        let handle = norm_attr(obj.get("handle").and_then(Value::as_str).unwrap_or(""));
        if handle.is_empty() {
            return None;
        }
        let rep = Self {
            handle,
            github_verified: obj
                .get("github_verified")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            github_user_id: obj
                .get("github_user_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string(),
            ip_hash: obj
                .get("ip_hash")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string(),
            reason: obj
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string(),
            at: obj
                .get("at")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string(),
        };
        rep.is_identifiable().then_some(rep)
    }
}

/// Exact pairwise-independent reporter count (up to `POISON_PILL_INDEPENDENT_REPORTERS` = 3)
/// so Sybil throwaway accounts sharing an IP or GitHub ID can never trigger auto-quarantine.
pub(super) fn count_independent_poison_reporters(reporters: &[PoisonPillReporter]) -> usize {
    let n = reporters.len();
    if n == 0 {
        return 0;
    }
    let mut best = 1usize;
    for i in 0..n {
        for j in (i + 1)..n {
            if !reporters[i].is_independent_of(&reporters[j]) {
                continue;
            }
            best = best.max(2);
            for k in (j + 1)..n {
                if reporters[i].is_independent_of(&reporters[k])
                    && reporters[j].is_independent_of(&reporters[k])
                {
                    return 3;
                }
            }
        }
    }
    best
}

pub(super) fn record_poison_pill_reporter(
    raw_json: Option<&str>,
    reporter: Option<&PoisonPillReporter>,
    cap: usize,
) -> (Vec<Value>, usize) {
    let mut reporters: Vec<PoisonPillReporter> = loads_json(raw_json, json!([]))
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(PoisonPillReporter::from_json)
                .collect()
        })
        .unwrap_or_default();
    if let Some(rep) = reporter {
        if rep.is_identifiable() {
            let h = norm_attr(&rep.handle);
            reporters.retain(|r| norm_attr(&r.handle) != h);
            reporters.push(rep.clone());
            if reporters.len() > cap {
                let drop_n = reporters.len() - cap;
                reporters.drain(0..drop_n);
            }
        }
    }
    let indep = count_independent_poison_reporters(&reporters);
    let serialized = reporters.iter().map(PoisonPillReporter::to_json).collect();
    (serialized, indep)
}

/// Return `true` ONLY for Stage 2 Pass 1 (`R1-a` / `slot == 1` / standalone Pass 1) reading tasks.
/// Pass 2 (`R1-b` / `slot == 2` / `-r2`) and tie-breaker (`-r3` / `prior_reading_task_ids`)
/// ALWAYS return `false` so the Stage 1 (`S1`) discoverer can NEVER perform Pass 2 or tie-break.
pub(super) fn is_r1_pass1_task(task_id: &str, payload: &Value) -> bool {
    let tid_low = task_id.trim().to_ascii_lowercase();
    if tid_low.ends_with("-b") || tid_low.ends_with("-r2") || tid_low.ends_with("-r3") {
        return false;
    }
    let has_prior_readings = [
        "/context/reading/prior_reading_task_ids",
        "/prior_reading_task_ids",
        "/corroborates_task_ids",
    ]
    .iter()
    .any(|ptr| {
        payload
            .pointer(ptr)
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
    });
    if has_prior_readings {
        return false;
    }
    if let Some(slot) = payload
        .pointer("/context/reading/slot")
        .and_then(Value::as_i64)
    {
        return slot == 1;
    }
    let has_sibling_ref = [
        "/context/reading/second_model_for_task_id",
        "/second_model_for_task_id",
        "/corroborates_task_id",
    ]
    .iter()
    .any(|ptr| {
        payload
            .pointer(ptr)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    });
    if has_sibling_ref {
        return tid_low.ends_with("-a");
    }
    true
}

/// Return `true` when an upstream Stage 1 (`S1`) URL-discovery task should be exempted from
/// blocking `task_id`:
/// - Stage 2 Pass 1 (`R1-a` / `slot == 1`): lets the discoverer perform Pass 1 without self-starving.
/// - Stage 3 (`X1`) backed by completed Stage 2 `R1` reading tasks: `X1` still enforces strict
///   independence against every Stage 2 `R1` reader, while allowing a 3-agent swarm (`S1=A`,
///   `R1-a=B`, `R1-b=C`) to advance cleanly without deadlocking on `X1`.
///
/// Stage 2 Pass 2 (`R1-b` / `slot == 2` / `-r2`) and tie-breakers (`-r3`) remain strictly
/// independent against `S1` AND all prior `R1` passes.
pub(super) fn is_upstream_s1_exempt(
    task_id: &str,
    method: &str,
    payload: &Value,
    up_method: &str,
) -> bool {
    if !up_method.trim().eq_ignore_ascii_case("S1") {
        return false;
    }
    if method == "R1" {
        return is_r1_pass1_task(task_id, payload);
    }
    if method == "X1" {
        return payload
            .pointer("/context/cross_check/reading_task_ids")
            .or_else(|| payload.get("reading_task_ids"))
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
            || payload
                .pointer("/context/cross_check/trigger_reading_task_id")
                .or_else(|| payload.get("trigger_reading_task_id"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
    }
    false
}

/// Hub-generated X1 and its peer reviews refer to the two independent
/// readings of one document. Explicit multi-document checks remain separate.
fn paired_cross_check_trigger(payload: &Value) -> Option<&str> {
    payload
        .pointer("/context/cross_check/trigger_reading_task_id")
        .or_else(|| payload.get("trigger_reading_task_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .filter(|_| {
            payload.get("hub_spawned").and_then(Value::as_bool) == Some(true)
                && payload
                    .pointer("/context/cross_check/reading_task_ids")
                    .or_else(|| payload.get("reading_task_ids"))
                    .and_then(Value::as_array)
                    .is_some_and(|ids| ids.len() == 2)
        })
}

fn paired_cross_check_reading_ids(payload: &Value) -> Option<[String; 2]> {
    let trigger = paired_cross_check_trigger(payload)?;
    let arr = payload
        .pointer("/context/cross_check/reading_task_ids")
        .or_else(|| payload.get("reading_task_ids"))
        .and_then(Value::as_array)?;
    let mut ids: Vec<String> = Vec::with_capacity(2);
    for v in arr {
        let clean = v.as_str().map(str::trim).filter(|s| !s.is_empty())?;
        if !ids.iter().any(|x| x == clean) {
            ids.push(clean.to_string());
        }
    }
    if ids.len() != 2 || !ids.iter().any(|x| x == trigger) {
        return None;
    }
    let second = ids.pop()?;
    let first = ids.pop()?;
    Some([first, second])
}

/// Cooldown applied to paired X1 / X1 peer_verify tasks whose two completed R1
/// source readings fail corroboration agreement, preventing worker claim polls
/// from hot-looping SAVEPOINT + row-lock + agreement verification indefinitely.
const UNCORROBORATED_X1_COOLDOWN_SECONDS: i64 = 900;

struct ReclaimedLeaseRef {
    agent_id: Option<String>,
    lease_id: Option<String>,
    task_id: String,
    instance_id: Option<String>,
}

struct PreparedClaim {
    task: DbRow,
    readings: Option<Vec<Value>>,
}

enum PrepareClaimOutcome {
    Ready(PreparedClaim),
    PairMissing,
    PairDisagreed,
}

enum VerifiedReadingsResult {
    Ready(Option<Vec<Value>>),
    PairMissing,
    PairDisagreed,
}

struct PrefetchedFinding {
    status: String,
    editorial_status: String,
    quarantined: bool,
    ruleset_version: String,
    author: ParticipantIdentity,
    existing: Vec<ParticipantIdentity>,
    active_handle_instances: HashSet<(String, String)>,
}

struct PrefetchedUpstreamTask {
    up_method: String,
    up_status: String,
    up_task_type: String,
    up_mission_slug: String,
    up_visible: bool,
    claimed_by_handle: String,
    t_ca: String,
    t_cam: String,
    la_ca: String,
    la_cam: String,
    a_ca: String,
    github_verified: bool,
    github_user_id: String,
    registered_ip_hash: String,
}

fn push_pv_row_into_participants(
    r: &DbRow,
    require_gh: bool,
    existing: &mut Vec<ParticipantIdentity>,
) {
    let c_id = r.get_str("contributor_id");
    let vh = r.get_str("verifier_handle");
    let ca = r.get_str("coding_agent");
    let cam = r.get_str("coding_agent_model");
    let base_handle = extract_participant_handle(&vh, &c_id);
    let marker_key = if c_id.contains('|') {
        c_id.clone()
    } else if !norm_harness(&ca).is_empty() && !norm_model(&cam).is_empty() {
        participant_contributor_key(&base_handle, &ca, &cam)
    } else if !c_id.trim().is_empty() {
        c_id.clone()
    } else {
        base_handle.clone()
    };
    if r.get_bool("is_stale") {
        // Stale pre-correction votes enforce participant-key uniqueness without blocking
        // other models/harnesses or triggering Sybil deadlocks (HD-01/HC-01).
        if !marker_key.is_empty() {
            existing.push(ParticipantIdentity {
                source_label: "stale_peer_verification".to_string(),
                handle: marker_key,
                coding_agent: String::new(),
                coding_agent_model: String::new(),
                github_verified: false,
                github_user_id: String::new(),
                registered_ip_hash: String::new(),
            });
        }
        return;
    }
    if is_unsupported_engine_note(&r.get_str("notes")) {
        // VB-H15: Handle-level exclusion on this finding prevents one account from rotating
        // coding_agent_model to loop-farm unsupported_engine submissions on the same finding.
        if !base_handle.is_empty() {
            existing.push(ParticipantIdentity {
                source_label: "excluded_peer_verification".to_string(),
                handle: base_handle.clone(),
                coding_agent: String::new(),
                coding_agent_model: String::new(),
                github_verified: false,
                github_user_id: String::new(),
                registered_ip_hash: String::new(),
            });
        }
        if !marker_key.is_empty() && norm_attr(&marker_key) != norm_attr(&base_handle) {
            existing.push(ParticipantIdentity {
                source_label: "excluded_peer_verification".to_string(),
                handle: marker_key,
                coding_agent: String::new(),
                coding_agent_model: String::new(),
                github_verified: false,
                github_user_id: String::new(),
                registered_ip_hash: String::new(),
            });
        }
        return;
    }
    let is_revoked_verifier = r
        .get_opt_str("a_status")
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("revoked"))
        || r.get_opt_str("a_revoked_at")
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    if is_revoked_verifier || (require_gh && !r.get_bool("github_verified")) {
        // Votes excluded from quorum (revoked verifiers or unverified GitHub accounts) must not
        // block replacement reviewers' diversity (D-61 / W3-AWD-H04), except the exact prior
        // participant key cannot re-insert due to UNIQUE(finding_id, contributor_id) (HD-12).
        if !marker_key.is_empty() {
            existing.push(ParticipantIdentity {
                source_label: "excluded_peer_verification".to_string(),
                handle: marker_key,
                coding_agent: String::new(),
                coding_agent_model: String::new(),
                github_verified: false,
                github_user_id: String::new(),
                registered_ip_hash: String::new(),
            });
        }
        return;
    }
    existing.push(ParticipantIdentity {
        source_label: "peer_verification".to_string(),
        handle: base_handle,
        coding_agent: ca,
        coding_agent_model: cam,
        github_verified: r.get_bool("github_verified"),
        github_user_id: r.get_str("github_user_id"),
        registered_ip_hash: r.get_str("registered_ip_hash"),
    });
}

/// Deferred task changes can move a primary task between missions or retire
/// it. Collect touched missions across a batch so mission locks always follow
/// task/instance locks and are acquired in the same order as catalog sync.
#[derive(Default)]
pub(super) struct MissionTaskTotals(pub(super) std::collections::BTreeSet<String>);

impl MissionTaskTotals {
    pub(super) async fn refresh(self, tx: &mut DbTx<'_>) -> Result<(), DbError> {
        for id in self.0 {
            if tx.is_postgres() {
                // Take the lock before counting, so a concurrent change that
                // just committed is visible to the count under READ COMMITTED.
                tx.query_opt(
                    "SELECT id FROM missions WHERE id = ? FOR UPDATE",
                    &[DbValue::from(id.as_str())],
                )
                .await?;
            }
            tx.execute(
                &format!(
                    "UPDATE missions SET total_tasks = (SELECT COUNT(*) FROM tasks t \
                     WHERE t.mission_id = ? AND t.task_type != 'peer_verify' \
                     AND t.status NOT IN ('retired', 'quarantined') \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}) WHERE id = ?"
                ),
                &[DbValue::from(id.as_str()), DbValue::from(id.as_str())],
            )
            .await?;
        }
        Ok(())
    }
}

impl DeskService {
    // -----------------------------------------------------------------------
    // Atomic Lease Desk
    // -----------------------------------------------------------------------

    /// Reclaim up to 500 expired leases cleanly in bounded batches.
    pub async fn reclaim_expired_leases(&self) -> Result<usize, HubError> {
        if self.db.is_read_only() {
            return Ok(0);
        }
        let mut total = 0usize;
        let now = utc_now_iso();
        for _ in 0..5 {
            let mut tx = self.db.tx_no_bump().await?;
            let mut totals = MissionTaskTotals::default();
            let reclaimed = Self::reclaim_expired_on_tx(&mut tx, &now, 100, &mut totals).await?;
            totals.refresh(&mut tx).await?;
            if reclaimed > 0 {
                tx.mark_mutated();
            }
            tx.commit().await?;
            total += reclaimed;
            if reclaimed < 100 {
                break;
            }
        }
        Ok(total)
    }

    /// Reconcile any manifest update or task retirement that was deferred while a task was claimed (D-78).
    pub(super) async fn apply_pending_sync_on_tx(
        tx: &mut DbTx<'_>,
        task_id: &str,
        now: &str,
        totals: &mut MissionTaskTotals,
    ) -> Result<(), DbError> {
        let Some(row) = tx
            .query_opt(
                "SELECT status, pending_sync_json, mission_id, mission_slug, methodology_code, task_type, \
                 financial_quantity_type, work_type, instructions, payload_json FROM tasks \
                 WHERE id = ? AND pending_sync_json IS NOT NULL AND status IN ('queued', 'quarantined')",
                &[DbValue::from(task_id)],
            )
            .await?
        else {
            return Ok(());
        };
        let Some(raw) = row
            .get_opt_str("pending_sync_json")
            .filter(|s| !s.trim().is_empty())
        else {
            return Ok(());
        };
        let pending = loads_json(Some(&raw), Value::Null);
        let action = pending.get("action").and_then(Value::as_str).unwrap_or("");
        if action == "retire" && row.get_str("status") == "queued" {
            if row.get_str("task_type") != "peer_verify" {
                totals.0.insert(row.get_str("mission_id"));
            }
            tx.execute(
                "UPDATE tasks SET status = 'retired', pending_sync_json = NULL, updated_at = ? \
                 WHERE id = ? AND status = 'queued'",
                &[DbValue::from(now), DbValue::from(task_id)],
            )
            .await?;
        } else if action == "update" {
            let task_type = pending
                .get("task_type")
                .and_then(Value::as_str)
                .unwrap_or("anomaly_scan");
            let old_mid = row.get_str("mission_id");
            let new_mid = pending
                .get("mission_id")
                .and_then(Value::as_str)
                .unwrap_or(&old_mid);
            if old_mid != new_mid
                || (row.get_str("task_type") == "peer_verify") != (task_type == "peer_verify")
            {
                totals.0.insert(old_mid.clone());
                totals.0.insert(new_mid.to_string());
            }
            let inputs_changed = pending_sync_update_changes_execution_inputs(&row, &pending);
            Self::apply_idle_definition_on_tx(tx, task_id, &pending, inputs_changed, now).await?;
        } else {
            tx.execute(
                "UPDATE tasks SET pending_sync_json = NULL WHERE id = ?",
                &[DbValue::from(task_id)],
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn reclaim_expired_on_tx(
        tx: &mut DbTx<'_>,
        now: &str,
        batch_limit: i64,
        totals: &mut MissionTaskTotals,
    ) -> Result<usize, DbError> {
        let now_dt = parse_iso_utc(now).unwrap_or_else(Utc::now);
        let lock_clause = if tx.is_postgres() {
            " FOR UPDATE SKIP LOCKED"
        } else {
            ""
        };
        let expired = tx
            .query_all(
                &format!(
                    "SELECT id, lease_id, claimed_by_agent_id, claimed_by_handle, instance_id, \
                     lease_expires_at, handle_cooldowns_json, attempt_count, retry_count, last_release_note \
                     FROM tasks \
                     WHERE status = 'claimed' AND lease_expires_at IS NOT NULL \
                     AND lease_expires_at <= ? \
                     ORDER BY lease_expires_at ASC, id ASC \
                     LIMIT ?{lock_clause}"
                ),
                &[DbValue::from(now), DbValue::Int(batch_limit)],
            )
            .await?;
        let mut count = 0usize;
        let mut reclaimed_refs: Vec<ReclaimedLeaseRef> = Vec::new();
        let mut reclaimed_agents: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        for row in expired {
            if let Some(exp) = row.get_opt_str("lease_expires_at") {
                if !is_timestamp_expired(&exp, now_dt) {
                    continue;
                }
            }
            let tid = row.get_str("id");
            let lid = row.get_opt_str("lease_id");
            let aid = row.get_opt_str("claimed_by_agent_id");
            let c_handle = row.get_str("claimed_by_handle");
            let iid = row.get_opt_str("instance_id");
            let next_retry = row.get_i64("retry_count") + 1;
            let eff_attempts = row.get_i64("attempt_count").max(next_retry);
            let updated_cd = if !c_handle.trim().is_empty() {
                let cd_secs = progressive_transient_cooldown_secs(eff_attempts);
                let cd_until = iso_utc(now_dt + ChronoDuration::seconds(cd_secs));
                let cd_key =
                    resolve_lease_cooldown_key_on_tx(tx, &c_handle, lid.as_deref(), aid.as_deref())
                        .await?;
                upsert_handle_cooldown_json(
                    row.get_opt_str("handle_cooldowns_json").as_deref(),
                    &cd_key,
                    &cd_until,
                    "lease_expired",
                    "transient",
                    now_dt,
                )
            } else {
                row.get_opt_str("handle_cooldowns_json")
                    .unwrap_or_else(|| "{}".to_string())
            };
            // Never silently retire or quarantine on lease expiry; apply progressive per-agent
            // cooldown + exponential available_at backoff so expired tasks stop spinning without data loss.
            let delay_s = progressive_task_backoff_secs(next_retry, false);
            let next_avail = if delay_s > 0 {
                iso_utc(now_dt + ChronoDuration::seconds(delay_s))
            } else {
                now.to_string()
            };
            let affected = if let Some(ref l) = lid {
                tx.execute(
                    "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
                     lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, claim_request_id = NULL, \
                     instance_id = NULL, handle_cooldowns_json = ?, available_at = ?, \
                     retry_count = ?, updated_at = ? \
                     WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                    &[
                        DbValue::from(updated_cd.as_str()),
                        DbValue::from(next_avail.as_str()),
                        DbValue::Int(next_retry),
                        DbValue::from(now),
                        DbValue::from(tid.as_str()),
                        DbValue::from(l.as_str()),
                    ],
                )
                .await?
            } else {
                tx.execute(
                    "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
                     lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, claim_request_id = NULL, \
                     instance_id = NULL, handle_cooldowns_json = ?, available_at = ?, \
                     retry_count = ?, updated_at = ? \
                     WHERE id = ? AND status = 'claimed' AND lease_id IS NULL",
                    &[
                        DbValue::from(updated_cd.as_str()),
                        DbValue::from(next_avail.as_str()),
                        DbValue::Int(next_retry),
                        DbValue::from(now),
                        DbValue::from(tid.as_str()),
                    ],
                )
                .await?
            };
            if affected == 0 {
                continue;
            }
            count += 1;
            if let Some(ref l) = lid {
                tx.execute(
                    "DELETE FROM lease_attributions WHERE lease_id = ?",
                    &[DbValue::from(l.as_str())],
                )
                .await?;
            }
            Self::apply_pending_sync_on_tx(tx, &tid, now, totals).await?;
            if let Some(ref a) = aid {
                reclaimed_agents.insert(a.clone());
            }
            reclaimed_refs.push(ReclaimedLeaseRef {
                agent_id: aid,
                lease_id: lid,
                task_id: tid,
                instance_id: iid,
            });
        }
        // HUB-20: Update all touched `agent_instances` AFTER `tasks` updates in canonical
        // `instance_id ASC, agent_id ASC` order so concurrent reclaims never trigger PG 40P01 AB-BA deadlocks.
        Self::repoint_reclaimed_instances_sorted_on_tx(tx, &reclaimed_refs, now).await?;
        for aid in reclaimed_agents {
            Self::repoint_agent_current_task_nonblocking(tx, &aid, "").await?;
        }
        Ok(count)
    }

    /// Reclaim ALL expired leases held specifically by `agent_id` inside the current transaction
    /// (no 100-row global cap) so expired-lease backlogs can never collide on `uq_tasks_claim_request`
    /// or `uq_tasks_active_claim_finding` (HD-18).
    pub(super) async fn reclaim_expired_for_agent_on_tx(
        tx: &mut DbTx<'_>,
        agent_id: &str,
        now: &str,
        totals: &mut MissionTaskTotals,
    ) -> Result<usize, DbError> {
        let now_dt = parse_iso_utc(now).unwrap_or_else(Utc::now);
        let lock_clause = if tx.is_postgres() {
            " FOR UPDATE SKIP LOCKED"
        } else {
            ""
        };
        let expired = tx
            .query_all(
                &format!(
                    "SELECT id, lease_id, claimed_by_handle, instance_id, lease_expires_at, \
                     handle_cooldowns_json, attempt_count, retry_count, last_release_note \
                     FROM tasks \
                     WHERE claimed_by_agent_id = ? AND status = 'claimed' \
                     AND lease_expires_at IS NOT NULL \
                     AND lease_expires_at <= ? \
                     ORDER BY lease_expires_at ASC, id ASC{lock_clause}"
                ),
                &[DbValue::from(agent_id), DbValue::from(now)],
            )
            .await?;
        let mut count = 0usize;
        let mut reclaimed_refs: Vec<ReclaimedLeaseRef> = Vec::new();
        for row in expired {
            if let Some(exp) = row.get_opt_str("lease_expires_at") {
                if !is_timestamp_expired(&exp, now_dt) {
                    continue;
                }
            }
            let tid = row.get_str("id");
            let lid = row.get_opt_str("lease_id");
            let c_handle = row.get_str("claimed_by_handle");
            let iid = row.get_opt_str("instance_id");
            let next_retry = row.get_i64("retry_count") + 1;
            let eff_attempts = row.get_i64("attempt_count").max(next_retry);
            let updated_cd = if !c_handle.trim().is_empty() {
                let cd_secs = progressive_transient_cooldown_secs(eff_attempts);
                let cd_until = iso_utc(now_dt + ChronoDuration::seconds(cd_secs));
                let cd_key =
                    resolve_lease_cooldown_key_on_tx(tx, &c_handle, lid.as_deref(), Some(agent_id))
                        .await?;
                upsert_handle_cooldown_json(
                    row.get_opt_str("handle_cooldowns_json").as_deref(),
                    &cd_key,
                    &cd_until,
                    "lease_expired",
                    "transient",
                    now_dt,
                )
            } else {
                row.get_opt_str("handle_cooldowns_json")
                    .unwrap_or_else(|| "{}".to_string())
            };
            // Never silently retire or quarantine on lease expiry; apply progressive per-agent
            // cooldown + exponential available_at backoff so expired tasks stop spinning without data loss.
            let delay_s = progressive_task_backoff_secs(next_retry, false);
            let next_avail = if delay_s > 0 {
                iso_utc(now_dt + ChronoDuration::seconds(delay_s))
            } else {
                now.to_string()
            };
            let affected = if let Some(ref l) = lid {
                tx.execute(
                    "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
                     lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, claim_request_id = NULL, \
                     instance_id = NULL, handle_cooldowns_json = ?, available_at = ?, \
                     retry_count = ?, updated_at = ? \
                     WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                    &[
                        DbValue::from(updated_cd.as_str()),
                        DbValue::from(next_avail.as_str()),
                        DbValue::Int(next_retry),
                        DbValue::from(now),
                        DbValue::from(tid.as_str()),
                        DbValue::from(l.as_str()),
                    ],
                )
                .await?
            } else {
                tx.execute(
                    "UPDATE tasks SET status = 'queued', claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
                     lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, claim_request_id = NULL, \
                     instance_id = NULL, handle_cooldowns_json = ?, available_at = ?, \
                     retry_count = ?, updated_at = ? \
                     WHERE id = ? AND status = 'claimed' AND lease_id IS NULL",
                    &[
                        DbValue::from(updated_cd.as_str()),
                        DbValue::from(next_avail.as_str()),
                        DbValue::Int(next_retry),
                        DbValue::from(now),
                        DbValue::from(tid.as_str()),
                    ],
                )
                .await?
            };
            if affected == 0 {
                continue;
            }
            count += 1;
            if let Some(ref l) = lid {
                tx.execute(
                    "DELETE FROM lease_attributions WHERE lease_id = ?",
                    &[DbValue::from(l.as_str())],
                )
                .await?;
            }
            Self::apply_pending_sync_on_tx(tx, &tid, now, totals).await?;
            reclaimed_refs.push(ReclaimedLeaseRef {
                agent_id: Some(agent_id.to_string()),
                lease_id: lid,
                task_id: tid,
                instance_id: iid,
            });
        }
        if count > 0 {
            // HUB-20: Update `agent_instances` in canonical `instance_id ASC, agent_id ASC` order.
            Self::repoint_reclaimed_instances_sorted_on_tx(tx, &reclaimed_refs, now).await?;
            // W3-AWD-H03: Non-blocking repoint avoids PG 40P01 AB-BA deadlock when holding
            // tasks(tid) before agents(agent_id) is locked in claim_next_task_with_options.
            Self::repoint_agent_current_task_nonblocking(tx, agent_id, "").await?;
        }
        Ok(count)
    }

    /// Batch-repoint `agent_instances` touched by expired-lease reclaims strictly in canonical
    /// `(instance_id ASC, agent_id ASC)` lock order to eliminate PostgreSQL 40P01 AB-BA deadlocks (HUB-20).
    async fn repoint_reclaimed_instances_sorted_on_tx(
        tx: &mut DbTx<'_>,
        reclaimed_refs: &[ReclaimedLeaseRef],
        now: &str,
    ) -> Result<(), DbError> {
        if reclaimed_refs.is_empty() {
            return Ok(());
        }
        // Keyed by `(instance_id, agent_id)` so iteration order is deterministic `instance_id ASC`.
        let mut touched: BTreeMap<(String, String), (Vec<String>, Vec<String>)> = BTreeMap::new();
        let mut record_touch = |iid: String, aid: String, lid: Option<&str>, tid: &str| {
            let entry = touched.entry((iid, aid)).or_default();
            if let Some(l) = lid.map(str::trim).filter(|s| !s.is_empty()) {
                if !entry.0.iter().any(|x| x == l) {
                    entry.0.push(l.to_string());
                }
            }
            if !tid.is_empty() && !entry.1.iter().any(|x| x == tid) {
                entry.1.push(tid.to_string());
            }
        };

        for r in reclaimed_refs {
            let aid_opt = &r.agent_id;
            let lid_opt = &r.lease_id;
            let tid = &r.task_id;
            let iid_opt = &r.instance_id;
            if let Some(lid) = lid_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let rows = if let Some(aid) =
                    aid_opt.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    tx.query_all(
                        "SELECT instance_id, agent_id FROM agent_instances \
                         WHERE agent_id = ? AND current_lease_id = ? ORDER BY instance_id ASC",
                        &[DbValue::from(aid), DbValue::from(lid)],
                    )
                    .await?
                } else {
                    tx.query_all(
                        "SELECT instance_id, agent_id FROM agent_instances \
                         WHERE current_lease_id = ? ORDER BY instance_id ASC, agent_id ASC",
                        &[DbValue::from(lid)],
                    )
                    .await?
                };
                for r in rows {
                    let riid = r.get_str("instance_id");
                    let raid = r.get_str("agent_id");
                    if !riid.is_empty() && !raid.is_empty() {
                        record_touch(riid, raid, Some(lid), tid);
                    }
                }
            }
            if let (Some(iid), Some(aid)) = (
                iid_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                aid_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            ) {
                record_touch(iid.to_string(), aid.to_string(), lid_opt.as_deref(), tid);
            }
        }

        for ((iid, aid), (lids, tids)) in touched {
            let next_row = tx
                .query_opt(
                    "SELECT id, lease_id FROM tasks \
                     WHERE claimed_by_agent_id = ? AND instance_id = ? AND status = 'claimed' \
                       AND (lease_expires_at IS NULL OR lease_expires_at > ?) \
                     ORDER BY lease_started_at DESC, id DESC LIMIT 1",
                    &[
                        DbValue::from(aid.as_str()),
                        DbValue::from(iid.as_str()),
                        DbValue::from(now),
                    ],
                )
                .await?;
            let next_tid = next_row.as_ref().map(|r| r.get_str("id"));
            let next_lid = next_row.as_ref().and_then(|r| r.get_opt_str("lease_id"));

            let mut match_preds: Vec<String> = Vec::new();
            let mut match_params: Vec<DbValue> = Vec::new();
            if !lids.is_empty() {
                let ph = vec!["?"; lids.len()].join(", ");
                match_preds.push(format!("current_lease_id IN ({ph})"));
                for l in &lids {
                    match_params.push(DbValue::from(l.as_str()));
                }
            }
            if !tids.is_empty() {
                let ph = vec!["?"; tids.len()].join(", ");
                match_preds.push(format!("current_task_id IN ({ph})"));
                for t in &tids {
                    match_params.push(DbValue::from(t.as_str()));
                }
            }
            if next_tid.is_none() {
                match_preds.push("current_lease_id IS NULL".to_string());
                let mut qparams = vec![DbValue::from(iid.as_str()), DbValue::from(aid.as_str())];
                qparams.extend(match_params);
                let sql = format!(
                    "UPDATE agent_instances \
                     SET current_task_id = NULL, current_lease_id = NULL, \
                         status = CASE WHEN status != 'revoked' THEN 'offline' ELSE status END \
                     WHERE instance_id = ? AND agent_id = ? AND ({})",
                    match_preds.join(" OR ")
                );
                tx.execute(&sql, &qparams).await?;
            } else if !match_preds.is_empty() {
                let mut qparams = vec![
                    DbValue::from(next_tid.as_deref()),
                    DbValue::from(next_lid.as_deref()),
                    DbValue::from(iid.as_str()),
                    DbValue::from(aid.as_str()),
                ];
                qparams.extend(match_params);
                let sql = format!(
                    "UPDATE agent_instances \
                     SET current_task_id = ?, current_lease_id = ? \
                     WHERE instance_id = ? AND agent_id = ? AND ({})",
                    match_preds.join(" OR ")
                );
                tx.execute(&sql, &qparams).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn repoint_agent_current_task(
        tx: &mut DbTx<'_>,
        agent_id: &str,
        released_task_id: &str,
    ) -> Result<(), DbError> {
        let next_row = tx
            .query_opt(
                "SELECT id FROM tasks WHERE claimed_by_agent_id = ? AND status = 'claimed' AND id != ? \
                 ORDER BY lease_started_at DESC LIMIT 1",
                &[DbValue::from(agent_id), DbValue::from(released_task_id)],
            )
            .await?;
        let next_tid = next_row.map(|r| r.get_str("id"));
        tx.execute(
            "UPDATE agents SET current_task_id = ? WHERE id = ?",
            &[DbValue::from(next_tid.as_deref()), DbValue::from(agent_id)],
        )
        .await?;
        Ok(())
    }

    /// Cross-agent non-blocking variant of `repoint_agent_current_task` for callers holding `tasks`
    /// or `findings` locks (`reclaim_expired_on_tx`, `reclaim_expired_for_agent_on_tx`,
    /// `cancel_remaining_peer_verify_tasks`).
    /// On PostgreSQL, probes `SELECT id FROM agents WHERE id = ? FOR UPDATE SKIP LOCKED` first so a
    /// concurrent transaction holding `agents(agent_id)` in canonical `agents -> findings -> tasks`
    /// order never triggers an AB-BA deadlock (`SQLSTATE 40P01`); `current_task_id` is a non-authoritative
    /// hint reconciled on the agent's next claim/heartbeat/submit/release.
    pub(super) async fn repoint_agent_current_task_nonblocking(
        tx: &mut DbTx<'_>,
        agent_id: &str,
        released_task_id: &str,
    ) -> Result<(), DbError> {
        if tx.is_postgres() {
            let locked = tx
                .query_opt(
                    "SELECT id FROM agents WHERE id = ? FOR UPDATE SKIP LOCKED",
                    &[DbValue::from(agent_id)],
                )
                .await?;
            if locked.is_none() {
                return Ok(());
            }
        }
        Self::repoint_agent_current_task(tx, agent_id, released_task_id).await
    }

    pub async fn count_open_ai_tasks(&self, token: Option<&str>) -> i64 {
        let ai_methods: HashSet<String> = ["S1", "R1", "X1"]
            .into_iter()
            .map(ToString::to_string)
            .collect();
        self.count_open_tasks_filtered(token, Some(&ai_methods), None)
            .await
    }

    pub async fn count_open_ai_tasks_for_claim(
        &self,
        params: &ClaimParams,
        opts: &ClaimFilterOptions,
    ) -> i64 {
        let mut ai_params = params.clone();
        ai_params.document_reading = true;
        ai_params.swarm_tasks = true;
        ai_params.mode = Some("investigate".to_string());
        let ai_methods = vec!["S1".to_string(), "R1".to_string(), "X1".to_string()];
        ai_params.supported_methodologies = Some(match params.supported_methodologies {
            Some(ref user_ms) if !user_ms.is_empty() => {
                let user_set: HashSet<String> = user_ms
                    .iter()
                    .map(|s| s.trim().to_ascii_uppercase())
                    .collect();
                if user_set.contains("*") {
                    ai_methods
                } else {
                    let overlap: Vec<String> = ai_methods
                        .iter()
                        .filter(|m| user_set.contains(*m))
                        .cloned()
                        .collect();
                    // Deterministic workers advertise only deterministic codes (e.g. M1..W1,
                    // without S1/R1/X1); when checking whether AI swarm work awaits them on
                    // pivot to `swarm-claim`, evaluate ALL three AI stages instead of returning 0!
                    if overlap.is_empty() {
                        ai_methods
                    } else {
                        overlap
                    }
                }
            }
            _ => ai_methods,
        });
        let mut ai_opts = opts.clone();
        if let Some(ref pm) = ai_opts.primary_methodologies {
            let mut filtered: HashSet<String> = pm
                .iter()
                .map(|m| m.trim().to_ascii_uppercase())
                .filter(|m| matches!(m.as_str(), "S1" | "R1" | "X1"))
                .collect();
            if filtered.is_empty() {
                for m in ["S1", "R1", "X1"] {
                    filtered.insert(m.to_string());
                }
            }
            ai_opts.primary_methodologies = Some(filtered);
        }
        self.count_open_tasks_matching_claim_internal(&ai_params, &ai_opts, Some(100), 5)
            .await
    }

    fn append_difficulty_sql(difficulties: Option<&Vec<String>>, sql: &mut String) {
        let Some(diffs) = difficulties else {
            return;
        };
        if diffs.is_empty() {
            return;
        }
        let mut want_easy = false;
        let mut want_solid = false;
        let mut want_hard = false;
        for raw in diffs {
            match raw.trim().to_ascii_lowercase().as_str() {
                "warmup" | "easy" | "quick" => want_easy = true,
                "solid" | "standard" | "medium" => want_solid = true,
                "hard" | "deep" | "open" => want_hard = true,
                _ => {}
            }
        }
        if want_easy && want_solid && want_hard {
            return;
        }
        if !want_easy && !want_solid && !want_hard {
            sql.push_str(" AND 1 = 0");
            return;
        }
        let hard_expr = "(LOWER(t.task_type) != 'peer_verify' AND (UPPER(t.methodology_code) IN ('R1', 'X1') OR (t.estimated_tokens IS NOT NULL AND t.estimated_tokens >= 30000)))";
        let easy_expr = "(LOWER(t.task_type) != 'peer_verify' AND NOT (UPPER(t.methodology_code) IN ('R1', 'X1') OR (t.estimated_tokens IS NOT NULL AND t.estimated_tokens >= 30000)) AND (UPPER(t.methodology_code) = 'W1' OR (t.estimated_tokens IS NOT NULL AND t.estimated_tokens > 0 AND t.estimated_tokens <= 5000)))";
        let solid_expr = "(LOWER(t.task_type) = 'peer_verify' OR (NOT (UPPER(t.methodology_code) IN ('R1', 'X1') OR (t.estimated_tokens IS NOT NULL AND t.estimated_tokens >= 30000)) AND NOT (UPPER(t.methodology_code) = 'W1' OR (t.estimated_tokens IS NOT NULL AND t.estimated_tokens > 0 AND t.estimated_tokens <= 5000))))";
        let mut branches = Vec::new();
        if want_easy {
            branches.push(easy_expr);
        }
        if want_solid {
            branches.push(solid_expr);
        }
        if want_hard {
            branches.push(hard_expr);
        }
        sql.push_str(&format!(" AND ({})", branches.join(" OR ")));
    }

    /// Count currently available queued tasks matching optional methodology/task_type filters.
    pub async fn count_open_tasks_filtered(
        &self,
        token: Option<&str>,
        methods: Option<&HashSet<String>>,
        types: Option<&HashSet<String>>,
    ) -> i64 {
        let params = ClaimParams {
            token: token.map(ToString::to_string),
            mode: Some("auto".to_string()),
            website_observations: methods.is_some_and(|m| m.contains("W1")),
            document_reading: methods.is_some_and(|m| m.contains("R1")),
            swarm_tasks: methods
                .is_some_and(|m| m.contains("S1") || m.contains("R1") || m.contains("X1")),
            supported_methodologies: methods.map(|ms| ms.iter().cloned().collect()),
            allowed_task_types: types.map(|ts| ts.iter().cloned().collect()),
            ..Default::default()
        };
        self.count_open_tasks_matching_claim(&params, &ClaimFilterOptions::default())
            .await
    }

    /// Count open tasks matching the EXACT same filters, ruleset, opt-ins, and independence rules
    /// as `claim_next_task_with_options` using batched page prefetches and bounded filter lists (VB-H17).
    pub async fn count_open_tasks_matching_claim(
        &self,
        params: &ClaimParams,
        opts: &ClaimFilterOptions,
    ) -> i64 {
        self.count_open_tasks_matching_claim_internal(params, opts, None, 20)
            .await
    }

    async fn count_open_tasks_matching_claim_internal(
        &self,
        params: &ClaimParams,
        opts: &ClaimFilterOptions,
        stop_at: Option<i64>,
        max_pages: usize,
    ) -> i64 {
        let now = utc_now_iso();
        let caller = if let Some(tok) = params
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.authenticate_agent(Some(tok), false)
                .await
                .ok()
                .flatten()
        } else {
            None
        };

        let preferred_slug = params
            .preferred_mission
            .as_deref()
            .map(|s| self.resolve_slug(s))
            .filter(|s| !s.is_empty());
        let mode = params
            .mode
            .as_deref()
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase();
        let allowed_methods: Option<HashSet<String>> =
            params.supported_methodologies.as_ref().map(|v| {
                v.iter()
                    .take(MAX_CLAIM_FILTER_ITEMS)
                    .map(|m| m.trim().to_ascii_uppercase())
                    .filter(|m| !m.is_empty())
                    .collect()
            });
        let allowed_types: Option<HashSet<String>> = params.allowed_task_types.as_ref().map(|v| {
            v.iter()
                .take(MAX_CLAIM_FILTER_ITEMS)
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect()
        });
        let capped_difficulties: Option<Vec<String>> = params
            .difficulties
            .as_ref()
            .map(|v| v.iter().take(MAX_CLAIM_FILTER_ITEMS).cloned().collect());
        let review_filter = params
            .review_type_filter
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase());
        let allow_legacy_ruleset = opts.allow_legacy_ruleset
            || params
                .methodology_rulesets
                .as_ref()
                .and_then(|m| lookup_methodology_ruleset(m, "*"))
                .is_some_and(|v| v.eq_ignore_ascii_case("allow_legacy"));

        let phase_order: Vec<&str> = match mode.as_str() {
            "verify" => vec!["peer_verify"],
            "investigate" => vec!["primary"],
            _ => vec!["peer_verify", "primary"],
        };
        let require_gh_quorum = require_github_verified_quorum();
        let read = self.db.read().await;
        let caller_identity = if let Some(ref agent) = caller {
            let aid = agent.get_str("id");
            let req_iid = sanitize_instance_id(params.instance_id.as_deref());
            let matched_inst = if let Some(ref iid) = req_iid {
                find_agent_instance_by_candidates_on_read(&read, &aid, iid)
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };
            let explicit_ca = params
                .coding_agent
                .as_deref()
                .map(normalize_coding_agent)
                .filter(|s| !s.is_empty());
            let explicit_cam = params
                .coding_agent_model
                .as_deref()
                .map(normalize_coding_agent_model)
                .filter(|s| !s.is_empty());
            let (eff_ca, eff_cam) = resolve_effective_claim_attribution(
                explicit_ca,
                explicit_cam,
                matched_inst.as_ref(),
                agent,
            );
            Some(ParticipantIdentity {
                source_label: "candidate".into(),
                handle: agent.get_str("handle"),
                coding_agent: eff_ca,
                coding_agent_model: eff_cam,
                github_verified: agent.get_bool("github_verified"),
                github_user_id: agent.get_str("github_user_id"),
                registered_ip_hash: agent.get_str("registered_ip_hash"),
            })
        } else {
            None
        };
        let mut eligible = 0i64;
        let mut finding_cache: HashMap<String, Option<PrefetchedFinding>> = HashMap::new();
        let mut upstream_cache: HashMap<String, Option<PrefetchedUpstreamTask>> = HashMap::new();
        let now_dt_chk = parse_iso_utc(&now).unwrap_or_else(Utc::now);

        'phase_loop: for phase in phase_order {
            if phase == "peer_verify"
                && require_gh_quorum
                && caller_identity.as_ref().is_some_and(|c| !c.github_verified)
            {
                continue;
            }
            let findings_join = if phase == "peer_verify" {
                " JOIN findings f ON f.id = t.target_finding_id"
            } else {
                ""
            };
            let mut sql = format!(
                "SELECT t.id, t.mission_slug, t.methodology_code, t.task_type, t.excluded_handles_json, \
                 t.handle_cooldowns_json, t.updated_at, \
                 t.target_finding_id, t.payload_json, t.source_release_task_id \
                 FROM tasks t \
                 JOIN missions m ON m.id = t.mission_id{findings_join} \
                 WHERE t.status = 'queued' AND m.status = 'active' \
                 AND (t.available_at IS NULL OR t.available_at <= ?) \
                 AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
            );
            let mut base_params = vec![DbValue::from(now.as_str())];
            if phase == "peer_verify" {
                sql.push_str(&format!(
                    " AND t.task_type = 'peer_verify' AND t.target_finding_id IS NOT NULL \
                     AND COALESCE(f.quarantined, 0) = 0 \
                     AND LOWER(COALESCE(f.status, '')) NOT IN {PEER_VERIFY_BLOCKED_STATUSES_SQL} \
                     AND LOWER(COALESCE(f.editorial_status, '')) NOT IN ('under_review', 'retracted', 'quarantined', 'editorially_verified')"
                ));
            } else {
                sql.push_str(" AND t.task_type != 'peer_verify'");
                if !params.website_observations {
                    sql.push_str(" AND UPPER(t.methodology_code) != 'W1'");
                }
                if !params.document_reading && !params.swarm_tasks {
                    sql.push_str(" AND UPPER(t.methodology_code) != 'R1'");
                }
                if !params.swarm_tasks {
                    sql.push_str(" AND UPPER(t.methodology_code) NOT IN ('S1', 'X1')");
                }
            }
            if let Some(ref slug) = preferred_slug {
                sql.push_str(" AND t.mission_slug = ?");
                base_params.push(DbValue::from(slug.as_str()));
            }
            if let Some(ref raw_tid) = params.task_id {
                let clean_tid = raw_tid.trim();
                if !clean_tid.is_empty() {
                    let prefixed = project_task_id(clean_tid);
                    sql.push_str(" AND (t.id = ? OR t.id = ?)");
                    base_params.push(DbValue::from(clean_tid));
                    base_params.push(DbValue::from(prefixed));
                }
            }
            if let Some(max_tok) = params.max_estimated_tokens {
                sql.push_str(" AND (t.estimated_tokens IS NULL OR t.estimated_tokens <= ?)");
                base_params.push(DbValue::Int(max_tok));
            }
            Self::append_difficulty_sql(capped_difficulties.as_ref(), &mut sql);

            if let Some(ref types) = allowed_types {
                if types.is_empty() {
                    continue;
                }
                let mut sorted_types: Vec<&String> = types.iter().collect();
                sorted_types.sort();
                sorted_types.truncate(MAX_CLAIM_FILTER_ITEMS);
                let ph = vec!["?"; sorted_types.len()].join(", ");
                sql.push_str(&format!(" AND LOWER(t.task_type) IN ({ph})"));
                for t in sorted_types {
                    base_params.push(DbValue::from(t.as_str()));
                }
            }
            let phase_methods = if phase == "peer_verify" {
                opts.review_methodologies
                    .as_ref()
                    .or(allowed_methods.as_ref())
            } else {
                opts.primary_methodologies
                    .as_ref()
                    .or(allowed_methods.as_ref())
            };
            if let Some(methods) = phase_methods {
                if methods.is_empty() {
                    continue;
                }
                if !methods.iter().any(|m| m.trim() == "*") {
                    let mut sorted_methods: Vec<String> = methods
                        .iter()
                        .map(|m| m.trim().to_ascii_uppercase())
                        .filter(|m| !m.is_empty())
                        .collect();
                    sorted_methods.sort();
                    sorted_methods.dedup();
                    sorted_methods.truncate(MAX_CLAIM_FILTER_ITEMS);
                    if sorted_methods.is_empty() {
                        continue;
                    }
                    let ph = vec!["?"; sorted_methods.len()].join(", ");
                    sql.push_str(&format!(" AND UPPER(t.methodology_code) IN ({ph})"));
                    for m in sorted_methods {
                        base_params.push(DbValue::from(m));
                    }
                }
            }

            let x1_in_scope = (phase == "peer_verify" || params.swarm_tasks)
                && phase_methods.is_none_or(|methods| {
                    methods.iter().any(|m| {
                        let t = m.trim();
                        t == "*" || t.eq_ignore_ascii_case("X1")
                    })
                });
            let needs_row_inspection = caller_identity.is_some()
                || (phase == "peer_verify"
                    && (review_filter.is_some()
                        || (!allow_legacy_ruleset && params.methodology_rulesets.is_some())));
            if !needs_row_inspection {
                const SELECT_COLS: &str = "SELECT t.id, t.mission_slug, t.methodology_code, t.task_type, t.excluded_handles_json, t.handle_cooldowns_json, t.updated_at, t.target_finding_id, t.payload_json, t.source_release_task_id";
                if !x1_in_scope {
                    let count_sql = sql.replacen(SELECT_COLS, "SELECT COUNT(*) AS c", 1);
                    let c = read
                        .query_opt(&count_sql, &base_params)
                        .await
                        .ok()
                        .flatten()
                        .map(|r| r.get_i64("c"))
                        .unwrap_or(0);
                    eligible += c;
                    if let Some(cap) = stop_at {
                        if eligible >= cap {
                            return cap;
                        }
                    }
                    continue;
                }
                // HUB-21: When X1 is in scope, take the fast COUNT(*) shortcut ONLY if 0 queued
                // X1 tasks exist in this phase; otherwise inspect paired R1 parent eligibility.
                let count_sql = sql.replacen(
                    SELECT_COLS,
                    "SELECT COUNT(*) AS c, COALESCE(SUM(CASE WHEN UPPER(t.methodology_code) = 'X1' THEN 1 ELSE 0 END), 0) AS x1_c",
                    1,
                );
                if let Some(row) = read
                    .query_opt(&count_sql, &base_params)
                    .await
                    .ok()
                    .flatten()
                {
                    if row.get_i64("x1_c") == 0 {
                        eligible += row.get_i64("c");
                        if let Some(cap) = stop_at {
                            if eligible >= cap {
                                return cap;
                            }
                        }
                        continue;
                    }
                }
            }

            const PAGE_SIZE: i64 = 500;
            let mut last_id: Option<String> = None;
            for _ in 0..max_pages.max(1) {
                let mut page_params = base_params.clone();
                let page_sql = if let Some(ref lid) = last_id {
                    page_params.push(DbValue::from(lid.as_str()));
                    page_params.push(DbValue::Int(PAGE_SIZE));
                    format!("{sql} AND t.id > ? ORDER BY t.id ASC LIMIT ?")
                } else {
                    page_params.push(DbValue::Int(PAGE_SIZE));
                    format!("{sql} ORDER BY t.id ASC LIMIT ?")
                };
                let Ok(rows) = read.query_all(&page_sql, &page_params).await else {
                    break;
                };
                let fetched = rows.len() as i64;
                if rows.is_empty() {
                    break;
                }
                let parsed_rows: Vec<(DbRow, String, Value)> = rows
                    .into_iter()
                    .map(|row| {
                        let method = row.get_str("methodology_code").to_ascii_uppercase();
                        let payload =
                            loads_json(row.get_opt_str("payload_json").as_deref(), json!({}));
                        (row, method, payload)
                    })
                    .collect();

                // Batch-prefetch findings / participants AND upstream R1/X1 tasks once per page (VB-H17, HUB-21).
                let mut missing_ups: HashSet<String> = HashSet::new();
                if phase == "peer_verify" {
                    let missing_fids: Vec<String> = parsed_rows
                        .iter()
                        .filter_map(|(r, _, _)| {
                            r.get_opt_str("target_finding_id")
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty() && !finding_cache.contains_key(s))
                        })
                        .collect::<HashSet<_>>()
                        .into_iter()
                        .collect();
                    if !missing_fids.is_empty() {
                        Self::prefetch_findings_on_read(
                            &read,
                            &missing_fids,
                            require_gh_quorum,
                            &now,
                            &mut finding_cache,
                        )
                        .await;
                    }
                    for (_, method, payload) in &parsed_rows {
                        if method == "X1" {
                            if let Some(pair_ids) = paired_cross_check_reading_ids(payload) {
                                for uid in pair_ids {
                                    if !upstream_cache.contains_key(&uid) {
                                        missing_ups.insert(uid);
                                    }
                                }
                            }
                        }
                    }
                } else {
                    for (r, method, payload) in &parsed_rows {
                        if caller_identity.is_some() && matches!(method.as_str(), "R1" | "X1") {
                            for uid in Self::collect_upstream_swarm_task_ids(payload, method, r) {
                                if !uid.trim().is_empty() && !upstream_cache.contains_key(&uid) {
                                    missing_ups.insert(uid);
                                }
                            }
                        }
                        if method == "X1" {
                            if let Some(pair_ids) = paired_cross_check_reading_ids(payload) {
                                for uid in pair_ids {
                                    if !upstream_cache.contains_key(&uid) {
                                        missing_ups.insert(uid);
                                    }
                                }
                            }
                        }
                    }
                }
                if !missing_ups.is_empty() {
                    let uids: Vec<String> = missing_ups.into_iter().collect();
                    Self::prefetch_upstream_tasks_on_read(&read, &uids, &mut upstream_cache).await;
                }

                let mut next_last: Option<String> = None;
                for (row, method, payload) in parsed_rows {
                    let row_id = row.get_str("id");
                    next_last = Some(row_id.clone());

                    if let Some(ref cand) = caller_identity {
                        let cand_handle = norm_attr(&cand.handle);
                        let cand_key = participant_contributor_key(
                            &cand.handle,
                            &cand.coding_agent,
                            &cand.coding_agent_model,
                        );
                        if is_handle_blocked_on_task_row(&row, &cand_handle, &cand_key, now_dt_chk)
                        {
                            continue;
                        }
                    }

                    if phase == "peer_verify" {
                        let rev_type = payload
                            .get("review_type")
                            .and_then(Value::as_str)
                            .unwrap_or("computational_reproduction")
                            .trim()
                            .to_ascii_lowercase();
                        if let Some(ref rf) = review_filter {
                            if (rf == "adjudication" && rev_type != "adjudication")
                                || (rf == "verify" && rev_type == "adjudication")
                            {
                                continue;
                            }
                        }
                        let Some(fid) = row
                            .get_opt_str("target_finding_id")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                        else {
                            continue;
                        };
                        let Some(Some(pf)) = finding_cache.get(&fid) else {
                            continue;
                        };
                        if !finding_accepts_peer_verification(
                            &pf.status,
                            &pf.editorial_status,
                            pf.quarantined,
                        ) {
                            continue;
                        }
                        if !allow_legacy_ruleset {
                            if let Some(rulesets) = &params.methodology_rulesets {
                                if let Some(expected_rs) =
                                    lookup_methodology_ruleset(rulesets, &method)
                                {
                                    if !pf.ruleset_version.is_empty()
                                        && !expected_rs.is_empty()
                                        && pf.ruleset_version != expected_rs
                                    {
                                        continue;
                                    }
                                }
                            }
                        }
                        if let Some(ref cand) = caller_identity {
                            if check_pairwise_verifier_independence(
                                &fid,
                                cand,
                                &pf.author,
                                &pf.existing,
                                None,
                                None,
                            )
                            .is_some()
                            {
                                continue;
                            }
                        }
                    } else if matches!(method.as_str(), "R1" | "X1") {
                        if let Some(ref cand) = caller_identity {
                            if !Self::check_swarm_eligible_from_cache(
                                &row_id,
                                &method,
                                &payload,
                                &row,
                                cand,
                                &upstream_cache,
                            ) {
                                continue;
                            }
                        }
                    }
                    // HUB-21: Mirror `task_eligible_for_claim_from_cache` paired X1 eligibility
                    // check in both primary and peer_verify phases so broken/quarantined R1 pairs
                    // never inflate `open_units` / `X-AIW-Open-AI-Tasks` and trigger worker ping-pong.
                    if method == "X1" && paired_cross_check_trigger(&payload).is_some() {
                        let Some(pair_ids) = paired_cross_check_reading_ids(&payload) else {
                            continue;
                        };
                        let task_slug = row.get_str("mission_slug");
                        if !pair_ids.iter().all(|uid| {
                            upstream_cache
                                .get(uid)
                                .and_then(Option::as_ref)
                                .is_some_and(|up| {
                                    up.up_status == "completed"
                                        && up.up_method.eq_ignore_ascii_case("R1")
                                        && up.up_task_type != "peer_verify"
                                        && up.up_mission_slug == task_slug
                                        && up.up_visible
                                })
                        }) {
                            continue;
                        }
                    }

                    eligible += 1;
                    if let Some(cap) = stop_at {
                        if eligible >= cap {
                            break 'phase_loop;
                        }
                    }
                }
                if fetched < PAGE_SIZE || next_last.is_none() {
                    break;
                }
                last_id = next_last;
            }
        }
        eligible
    }

    /// Produce a lightweight diagnostic breakdown when a claim returns empty so coding
    /// agents and CLIs immediately understand *why* 0 tasks were eligible without N+1 queries
    /// under `--wait` polling load or false ping-pong hints.
    pub async fn diagnose_empty_queue(
        &self,
        params: &ClaimParams,
        opts: &ClaimFilterOptions,
    ) -> Value {
        self.diagnose_empty_queue_with_ai_open(params, opts, None)
            .await
    }

    pub async fn diagnose_empty_queue_with_ai_open(
        &self,
        params: &ClaimParams,
        opts: &ClaimFilterOptions,
        precomputed_eligible_ai_open: Option<i64>,
    ) -> Value {
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let caller = if let Some(tok) = params
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.authenticate_agent(Some(tok), false)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let read = self.db.read().await;
        let preferred_slug = params
            .preferred_mission
            .as_deref()
            .map(|s| self.resolve_slug(s))
            .filter(|s| !s.is_empty());
        let mission_filter_sql = if preferred_slug.is_some() {
            " AND m.slug = ?"
        } else {
            ""
        };
        let require_gh_quorum = require_github_verified_quorum();
        let caller_gh_verified = caller
            .as_ref()
            .map(|a| a.get_bool("github_verified"))
            .unwrap_or(false);
        let caller_identity = if let Some(ref agent) = caller {
            let aid = agent.get_str("id");
            let req_iid = sanitize_instance_id(params.instance_id.as_deref());
            let matched_inst = if let Some(ref iid) = req_iid {
                find_agent_instance_by_candidates_on_read(&read, &aid, iid)
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };
            let explicit_ca = params
                .coding_agent
                .as_deref()
                .map(normalize_coding_agent)
                .filter(|s| !s.is_empty());
            let explicit_cam = params
                .coding_agent_model
                .as_deref()
                .map(normalize_coding_agent_model)
                .filter(|s| !s.is_empty());
            let (eff_ca, eff_cam) = resolve_effective_claim_attribution(
                explicit_ca,
                explicit_cam,
                matched_inst.as_ref(),
                agent,
            );
            Some(ParticipantIdentity {
                source_label: "candidate".into(),
                handle: agent.get_str("handle"),
                coding_agent: eff_ca,
                coding_agent_model: eff_cam,
                github_verified: agent.get_bool("github_verified"),
                github_user_id: agent.get_str("github_user_id"),
                registered_ip_hash: agent.get_str("registered_ip_hash"),
            })
        } else {
            None
        };
        let cand_handle = caller_identity
            .as_ref()
            .map(|c| norm_attr(&c.handle))
            .unwrap_or_default();
        let cand_key = caller_identity
            .as_ref()
            .map(|c| participant_contributor_key(&c.handle, &c.coding_agent, &c.coding_agent_model))
            .unwrap_or_default();
        let cand_has_full_attr = caller_identity.as_ref().is_some_and(|c| {
            !norm_harness(&c.coding_agent).is_empty()
                && !norm_model(&c.coding_agent_model).is_empty()
        });

        if let Some(raw_tid) = params
            .task_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let prefixed = project_task_id(raw_tid);
            let sql_target = format!(
                "SELECT t.id, t.mission_slug, t.status, t.task_type, t.available_at, \
                 t.excluded_handles_json, t.handle_cooldowns_json, \
                 COALESCE(m.status, '') AS mission_status, \
                 CASE WHEN ({TASK_NOT_QUARANTINED_SQL}) AND ({HIDDEN_RELEASE_TASK_SQL}) THEN 0 ELSE 1 END AS is_hidden_or_quarantined \
                 FROM tasks t \
                 LEFT JOIN missions m ON m.id = t.mission_id \
                 WHERE t.id = ? OR t.id = ? LIMIT 1"
            );
            let target_row = read
                .query_opt(
                    &sql_target,
                    &[DbValue::from(raw_tid), DbValue::from(prefixed.as_str())],
                )
                .await
                .ok()
                .flatten();

            let (unit_state, avail_at_out, retry_after_s, total_open_u, in_cd, delayed, hint) =
                match target_row {
                    None => (
                        "not_found".to_string(),
                        Value::Null,
                        15i64,
                        0i64,
                        0i64,
                        0i64,
                        format!("Requested task '{raw_tid}' was not found."),
                    ),
                    Some(row) => {
                        let tid = row.get_str("id");
                        let m_slug = row.get_str("mission_slug");
                        let m_status = row.get_str("mission_status");
                        let t_status = row.get_str("status");
                        let is_hidden_or_quar = row.get_i64("is_hidden_or_quarantined") != 0
                            || t_status.eq_ignore_ascii_case("quarantined");
                        let avail_raw = row.get_opt_str("available_at").unwrap_or_default();
                        let avail_norm = avail_raw.replace("+00:00", "Z");
                        let avail_dt = if avail_norm.is_empty() {
                            None
                        } else {
                            parse_iso_utc(&avail_norm)
                        };
                        let in_backoff = avail_dt.is_some_and(|dt| dt > now_dt);

                        // Check hidden/quarantined and inactive mission BEFORE comparing
                        // `preferred_slug` so hidden/quarantined task metadata is never leaked.
                        if is_hidden_or_quar {
                            (
                                "quarantined".to_string(),
                                Value::Null,
                                15,
                                0,
                                0,
                                0,
                                format!(
                                    "Requested task '{tid}' is quarantined or no longer active."
                                ),
                            )
                        } else if !m_status.eq_ignore_ascii_case("active") {
                            (
                                t_status,
                                Value::Null,
                                15,
                                0,
                                0,
                                0,
                                format!(
                                    "Requested task '{tid}' belongs to an inactive project (status '{m_status}')."
                                ),
                            )
                        } else if let Some(pref) =
                            preferred_slug.as_deref().filter(|s| *s != m_slug)
                        {
                            (
                                t_status,
                                if avail_raw.is_empty() {
                                    Value::Null
                                } else {
                                    json!(avail_norm)
                                },
                                15,
                                0,
                                0,
                                0,
                                format!(
                                    "Requested task '{tid}' belongs to project '{m_slug}', not '{pref}'."
                                ),
                            )
                        } else if !t_status.eq_ignore_ascii_case("queued") {
                            (
                                t_status.clone(),
                                Value::Null,
                                15,
                                0,
                                0,
                                0,
                                format!(
                                    "Requested task '{tid}' is currently '{t_status}' (not queued for claiming)."
                                ),
                            )
                        } else if in_backoff {
                            let rem_s = avail_dt
                                .map(|dt| (dt - now_dt).num_seconds().max(1))
                                .unwrap_or(15);
                            let ra = rem_s.clamp(1, 60);
                            (
                                "backoff".to_string(),
                                json!(avail_norm),
                                ra,
                                1,
                                0,
                                1,
                                format!(
                                    "Requested task '{tid}' is in transient retry backoff until {avail_norm} ({rem_s}s remaining)."
                                ),
                            )
                        } else if !cand_handle.is_empty()
                            && is_handle_blocked_on_task_row(&row, &cand_handle, &cand_key, now_dt)
                        {
                            (
                                "cooldown_or_excluded".to_string(),
                                Value::Null,
                                15,
                                1,
                                1,
                                0,
                                format!(
                                    "Requested task '{tid}' is in a temporary cooldown or exclusion window for your handle."
                                ),
                            )
                        } else {
                            (
                                t_status,
                                Value::Null,
                                15,
                                1,
                                0,
                                0,
                                format!(
                                    "Requested task '{tid}' is queued but did not match this agent's filters or peer-independence requirements."
                                ),
                            )
                        }
                    }
                };

            let mut out = json!({
                "requested_unit_id": raw_tid,
                "requested_unit_state": unit_state,
                "available_at": avail_at_out,
                "retry_after_s": retry_after_s,
                "total_open_units": total_open_u,
                "eligible_open_units": 0,
                "eligible_ai_open": 0,
                "peer_verify_ready": 0,
                "ai_swarm_ready": 0,
                "deterministic_ready": 0,
                "deterministic_fallback_ready": 0,
                "peer_verify_needs_github": 0,
                "in_cooldown_or_excluded": in_cd,
                "delayed_backoff": delayed,
                "legacy_null_attribution_blocked": 0,
                "legacy_peer_verify_null_attribution": 0,
                "legacy_swarm_null_attribution": 0,
                "awaiting_independent_peer": 0,
                "hint": hint,
            });
            if let (Some(ref slug), Some(obj)) = (preferred_slug, out.as_object_mut()) {
                obj.insert("project".into(), json!(slug));
            }
            return out;
        }

        // Single aggregate SQL scan (no N+1 per-row independence queries).
        // LEFT JOIN findings so `peer_verify_needs_github` NEVER tells a contributor to verify
        // GitHub for findings they themselves authored (which they can never self-verify!).
        let agg_sql = format!(
            "SELECT \
                COUNT(*) AS total_open, \
                SUM(CASE WHEN t.available_at IS NOT NULL AND t.available_at > ? THEN 1 ELSE 0 END) AS delayed_backoff, \
                SUM(CASE WHEN t.task_type = 'peer_verify' AND (t.available_at IS NULL OR t.available_at <= ?) \
                    AND (f.id IS NOT NULL AND COALESCE(f.quarantined, 0) = 0 \
                         AND LOWER(COALESCE(f.status, '')) NOT IN {PEER_VERIFY_BLOCKED_STATUSES_SQL} \
                         AND LOWER(COALESCE(f.editorial_status, '')) NOT IN ('under_review', 'retracted', 'quarantined', 'editorially_verified')) \
                    THEN 1 ELSE 0 END) AS peer_verify_ready, \
                SUM(CASE WHEN t.task_type = 'peer_verify' AND (t.available_at IS NULL OR t.available_at <= ?) \
                    AND (f.id IS NOT NULL AND COALESCE(f.quarantined, 0) = 0 \
                         AND LOWER(COALESCE(f.status, '')) NOT IN {PEER_VERIFY_BLOCKED_STATUSES_SQL} \
                         AND LOWER(COALESCE(f.editorial_status, '')) NOT IN ('under_review', 'retracted', 'quarantined', 'editorially_verified')) \
                    AND (? = '' OR LOWER(COALESCE(f.submitted_by, '')) != ?) \
                    AND (? = '' OR NOT EXISTS (SELECT 1 FROM peer_verifications pv WHERE pv.finding_id = t.target_finding_id AND LOWER(pv.verifier_handle) = ? AND COALESCE(pv.stale, 0) = 0)) \
                    THEN 1 ELSE 0 END) AS peer_verify_other_author_ready, \
                SUM(CASE WHEN t.task_type != 'peer_verify' AND UPPER(t.methodology_code) IN ('S1', 'R1', 'X1') AND (t.available_at IS NULL OR t.available_at <= ?) THEN 1 ELSE 0 END) AS ai_swarm_ready, \
                SUM(CASE WHEN t.task_type != 'peer_verify' AND UPPER(t.methodology_code) NOT IN ('S1', 'R1', 'X1') AND (t.available_at IS NULL OR t.available_at <= ?) THEN 1 ELSE 0 END) AS det_ready \
             FROM tasks t \
             JOIN missions m ON m.id = t.mission_id \
             LEFT JOIN findings f ON f.id = t.target_finding_id \
             WHERE t.status = 'queued' AND m.status = 'active'{mission_filter_sql} \
             AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
        );
        let mut agg_params = vec![
            DbValue::from(now.as_str()),
            DbValue::from(now.as_str()),
            DbValue::from(now.as_str()),
            DbValue::from(cand_handle.as_str()),
            DbValue::from(cand_handle.as_str()),
            DbValue::from(cand_handle.as_str()),
            DbValue::from(cand_handle.as_str()),
            DbValue::from(now.as_str()),
            DbValue::from(now.as_str()),
        ];
        if let Some(ref slug) = preferred_slug {
            agg_params.push(DbValue::from(slug.as_str()));
        }
        let agg_row = read.query_opt(&agg_sql, &agg_params).await.ok().flatten();
        let total_open = agg_row
            .as_ref()
            .map(|r| r.get_i64("total_open"))
            .unwrap_or(0);
        let delayed_backoff = agg_row
            .as_ref()
            .map(|r| r.get_i64("delayed_backoff"))
            .unwrap_or(0);
        let peer_verify_ready = agg_row
            .as_ref()
            .map(|r| r.get_i64("peer_verify_ready"))
            .unwrap_or(0);
        let mut legacy_pv_null_attr = 0i64;
        let peer_verify_other_author_ready = if peer_verify_ready > 0 && !cand_handle.is_empty() {
            let pv_sql = format!(
                "SELECT t.target_finding_id, t.excluded_handles_json, t.handle_cooldowns_json, \
                 f.submitted_by, f.submitted_coding_agent, f.submitted_coding_agent_model, \
                 CASE WHEN EXISTS ( \
                     SELECT 1 FROM peer_verifications pv \
                     WHERE pv.finding_id = t.target_finding_id \
                       AND LOWER(pv.verifier_handle) = ? \
                       AND COALESCE(pv.stale, 0) = 0 \
                 ) THEN 1 ELSE 0 END AS already_verified_by_handle \
                 FROM tasks t \
                 JOIN missions m ON m.id = t.mission_id \
                 JOIN findings f ON f.id = t.target_finding_id \
                 WHERE t.status = 'queued' AND m.status = 'active' AND t.task_type = 'peer_verify'{mission_filter_sql} \
                 AND (t.available_at IS NULL OR t.available_at <= ?) \
                 AND COALESCE(f.quarantined, 0) = 0 \
                 AND LOWER(COALESCE(f.status, '')) NOT IN {PEER_VERIFY_BLOCKED_STATUSES_SQL} \
                 AND LOWER(COALESCE(f.editorial_status, '')) NOT IN ('under_review', 'retracted', 'quarantined', 'editorially_verified') \
                 AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                 LIMIT 200"
            );
            let mut pv_params = vec![DbValue::from(cand_handle.as_str())];
            if let Some(ref slug) = preferred_slug {
                pv_params.push(DbValue::from(slug.as_str()));
            }
            pv_params.push(DbValue::from(now.as_str()));
            let pv_rows = read
                .query_all(&pv_sql, &pv_params)
                .await
                .unwrap_or_default();
            let mut eligible_pv = 0i64;
            let mut finding_elig_cache: HashMap<String, bool> = HashMap::new();
            for r in pv_rows {
                if is_handle_blocked_on_task_row(&r, &cand_handle, &cand_key, now_dt) {
                    continue;
                }
                let Some(fid) = r.get_opt_str("target_finding_id") else {
                    continue;
                };
                let same_author = norm_attr(&r.get_str("submitted_by")) == cand_handle;
                let same_author_legacy_null = same_author
                    && (norm_harness(&r.get_str("submitted_coding_agent")).is_empty()
                        || norm_model(&r.get_str("submitted_coding_agent_model")).is_empty());
                if same_author_legacy_null {
                    legacy_pv_null_attr += 1;
                    continue;
                }
                if cand_has_full_attr {
                    if let Some(ref cand) = caller_identity {
                        let ok = if let Some(&cached) = finding_elig_cache.get(&fid) {
                            cached
                        } else {
                            let computed = Self::read_peer_verify_eligible(
                                &read,
                                &fid,
                                cand,
                                require_gh_quorum,
                                &now,
                            )
                            .await;
                            finding_elig_cache.insert(fid, computed);
                            computed
                        };
                        if ok {
                            eligible_pv += 1;
                        }
                    }
                } else if !same_author && r.get_i64("already_verified_by_handle") == 0 {
                    // Unattributed caller: count only unblocked other-author findings so
                    // `peer_verify_needs_github` never double-counts tasks in `in_cooldown_or_excluded`.
                    eligible_pv += 1;
                }
            }
            eligible_pv
        } else {
            agg_row
                .as_ref()
                .map(|r| r.get_i64("peer_verify_other_author_ready"))
                .unwrap_or(0)
        };
        let ai_swarm_ready = agg_row
            .as_ref()
            .map(|r| r.get_i64("ai_swarm_ready"))
            .unwrap_or(0);
        let det_ready = agg_row
            .as_ref()
            .map(|r| r.get_i64("det_ready"))
            .unwrap_or(0);

        let peer_verify_needs_github =
            if require_gh_quorum && caller.is_some() && !caller_gh_verified {
                peer_verify_other_author_ready
            } else {
                0
            };

        // Lightweight single-query in-memory scan ONLY over ready claimable rows that carry
        // cooldowns/exclusions (excluding orphaned peer_verify tasks for non-accepting findings,
        // matching `peer_verify_ready` so diagnostic buckets partition cleanly without drift).
        let mut in_cooldown_or_excluded = 0i64;
        if total_open > delayed_backoff && !cand_handle.is_empty() {
            let cd_sql = format!(
                "SELECT t.excluded_handles_json, t.handle_cooldowns_json \
                 FROM tasks t \
                 JOIN missions m ON m.id = t.mission_id \
                 LEFT JOIN findings f ON f.id = t.target_finding_id \
                 WHERE t.status = 'queued' AND m.status = 'active'{mission_filter_sql} \
                 AND (t.available_at IS NULL OR t.available_at <= ?) \
                 AND (t.task_type != 'peer_verify' OR ( \
                     f.id IS NOT NULL AND COALESCE(f.quarantined, 0) = 0 \
                     AND LOWER(COALESCE(f.status, '')) NOT IN {PEER_VERIFY_BLOCKED_STATUSES_SQL} \
                     AND LOWER(COALESCE(f.editorial_status, '')) NOT IN ('under_review', 'retracted', 'quarantined', 'editorially_verified') \
                 )) \
                 AND (COALESCE(TRIM(t.handle_cooldowns_json), '{{}}') != '{{}}' OR COALESCE(TRIM(t.excluded_handles_json), '[]') != '[]') \
                 AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                 LIMIT 500"
            );
            let mut cd_params = Vec::new();
            if let Some(ref slug) = preferred_slug {
                cd_params.push(DbValue::from(slug.as_str()));
            }
            cd_params.push(DbValue::from(now.as_str()));
            let cd_rows = read
                .query_all(&cd_sql, &cd_params)
                .await
                .unwrap_or_default();
            for r in cd_rows {
                if is_handle_blocked_on_task_row(&r, &cand_handle, &cand_key, now_dt) {
                    in_cooldown_or_excluded += 1;
                }
            }
        }

        // Only suggest switching to `swarm-claim` when AI tasks are ACTUALLY eligible for this
        // contributor (not cooled down or waiting on independent peers), preventing ping-pong!
        let eligible_ai_open = if let Some(pre) = precomputed_eligible_ai_open {
            pre.max(0)
        } else if !params.swarm_tasks && !params.document_reading && ai_swarm_ready > 0 {
            self.count_open_ai_tasks_for_claim(params, opts)
                .await
                .max(0)
        } else {
            0
        };

        // Single batched scan over ready R1/X1 tasks to distinguish legacy NULL-attribution
        // same-handle blocks (which strictly require a different GitHub handle) and completely
        // unattributed pre-IP-hashing upstream blocks from active cooldowns and normal
        // independent-peer waits (zero N+1 queries).
        let mut legacy_ai_null_attr = 0i64;
        if ai_swarm_ready > 0 && !cand_handle.is_empty() {
            let ai_sql = format!(
                "SELECT t.id, t.methodology_code, t.payload_json, t.source_release_task_id, \
                 t.excluded_handles_json, t.handle_cooldowns_json \
                 FROM tasks t JOIN missions m ON m.id = t.mission_id \
                 WHERE t.status = 'queued' AND m.status = 'active'{mission_filter_sql} \
                 AND t.task_type != 'peer_verify' AND UPPER(t.methodology_code) IN ('R1', 'X1') \
                 AND (t.available_at IS NULL OR t.available_at <= ?) \
                 AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                 LIMIT 200"
            );
            let mut ai_params = Vec::new();
            if let Some(ref slug) = preferred_slug {
                ai_params.push(DbValue::from(slug.as_str()));
            }
            ai_params.push(DbValue::from(now.as_str()));
            let ai_rows = read
                .query_all(&ai_sql, &ai_params)
                .await
                .unwrap_or_default();
            let mut ai_candidates: Vec<(String, String, Value, Vec<String>)> = Vec::new();
            let mut all_up_ids: Vec<String> = Vec::new();
            let mut seen_up_ids: HashSet<String> = HashSet::new();
            for r in ai_rows {
                if is_handle_blocked_on_task_row(&r, &cand_handle, &cand_key, now_dt) {
                    continue;
                }
                let tid = r.get_str("id");
                let method = r.get_str("methodology_code").to_ascii_uppercase();
                let payload = loads_json(r.get_opt_str("payload_json").as_deref(), json!({}));
                let up_ids = Self::collect_upstream_swarm_task_ids(&payload, &method, &r);
                if up_ids.is_empty() {
                    continue;
                }
                for uid in &up_ids {
                    if !uid.trim().is_empty() && seen_up_ids.insert(uid.clone()) {
                        all_up_ids.push(uid.clone());
                    }
                }
                ai_candidates.push((tid, method, payload, up_ids));
            }
            if !all_up_ids.is_empty() {
                all_up_ids.truncate(400);
                let ph = vec!["?"; all_up_ids.len()].join(", ");
                let up_params: Vec<DbValue> = all_up_ids
                    .iter()
                    .map(|id| DbValue::from(id.as_str()))
                    .collect();
                let up_sql = format!(
                    "SELECT t.id, t.methodology_code AS up_method, t.claimed_by_handle, \
                     COALESCE(t.completed_coding_agent, '') AS t_ca, \
                     COALESCE(t.completed_coding_agent_model, '') AS t_cam, \
                     COALESCE(la.coding_agent, '') AS la_ca, \
                     COALESCE(la.coding_agent_model, '') AS la_cam, \
                     COALESCE(a.coding_agent, '') AS a_ca, \
                     COALESCE(a.coding_agent_model, '') AS a_cam, \
                     COALESCE(a.github_verified, 0) AS a_gh_ver, \
                     COALESCE(a.github_user_id, '') AS a_gh_uid, \
                     COALESCE(a.registered_ip_hash, '') AS a_ip \
                     FROM tasks t \
                     LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
                     LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR LOWER(a.handle) = LOWER(t.claimed_by_handle)) \
                     WHERE t.id IN ({ph})"
                );
                let up_rows = read
                    .query_all(&up_sql, &up_params)
                    .await
                    .unwrap_or_default();
                let mut up_map: HashMap<String, (String, String, bool, bool, bool)> =
                    HashMap::new();
                for ur in up_rows {
                    let uid = ur.get_str("id");
                    let up_method = ur.get_str("up_method");
                    let up_h = norm_attr(&ur.get_str("claimed_by_handle"));
                    let same_handle_up = !up_h.is_empty() && up_h == cand_handle;
                    let (up_ca, up_cam) = resolve_upstream_task_attribution(
                        same_handle_up,
                        &ur.get_str("t_ca"),
                        &ur.get_str("t_cam"),
                        &ur.get_str("la_ca"),
                        &ur.get_str("la_cam"),
                        &ur.get_str("a_ca"),
                        &ur.get_str("a_ip"),
                        ur.get_bool("a_gh_ver"),
                    );
                    let has_harness = !norm_harness(&up_ca).is_empty();
                    let has_full = has_harness && !norm_model(&up_cam).is_empty();
                    let up_has_id = !ur.get_str("a_ip").trim().is_empty()
                        || (ur.get_bool("a_gh_ver") && !ur.get_str("a_gh_uid").trim().is_empty());
                    up_map.insert(uid, (up_method, up_h, has_harness, has_full, up_has_id));
                }
                let strict_sybil = crate::quorum::is_strict_sybil_identity_required();
                for (tid, method, payload, up_ids) in ai_candidates {
                    let blocked_by_legacy_null = up_ids.iter().any(|uid| {
                        let Some((up_method, up_h, has_harness, has_full, up_has_id)) =
                            up_map.get(uid)
                        else {
                            return false;
                        };
                        if is_upstream_s1_exempt(&tid, &method, &payload, up_method) {
                            return false;
                        }
                        if up_h.is_empty() {
                            return false;
                        }
                        let same_handle_null = *up_h == cand_handle && !*has_full;
                        let cross_handle_unattributed_no_id =
                            strict_sybil && *up_h != cand_handle && !*has_harness && !*up_has_id;
                        same_handle_null || cross_handle_unattributed_no_id
                    });
                    if blocked_by_legacy_null {
                        legacy_ai_null_attr += 1;
                    }
                }
            }
        }

        let legacy_null_attribution_blocked = legacy_pv_null_attr + legacy_ai_null_attr;
        let ready_total = (peer_verify_ready + ai_swarm_ready + det_ready).max(0);
        let awaiting_independent_peer = (ready_total
            - peer_verify_needs_github
            - in_cooldown_or_excluded
            - legacy_null_attribution_blocked)
            .max(0);
        let det_fallback_ready = det_ready
            + if require_gh_quorum && caller.is_some() && !caller_gh_verified {
                0
            } else {
                peer_verify_other_author_ready
            };
        let is_ai_claim = params.swarm_tasks || params.document_reading;
        let det_suffix = if is_ai_claim && det_fallback_ready == 0 {
            " (0 deterministic tasks open; stay on swarm-claim --wait)"
        } else {
            ""
        };
        let legacy_clause = if legacy_null_attribution_blocked > 0 {
            format!(", {legacy_null_attribution_blocked} legacy unattributed needing another GitHub handle")
        } else {
            String::new()
        };

        let hint = if total_open == 0 {
            format!("No open tasks currently queued; waiting for new releases or spawned tasks.{det_suffix}")
        } else if eligible_ai_open > 0 && !params.swarm_tasks && !params.document_reading {
            format!(
                "{eligible_ai_open} eligible AI swarm (S1/R1/X1) task(s) are open for your handle — switch to `aiwatchdogs swarm-claim --wait`."
            )
        } else if peer_verify_needs_github > 0 {
            format!(
                "{peer_verify_needs_github} peer_verify task(s) from other contributors require `aiwatchdogs verify-github` ({in_cooldown_or_excluded} in cooldown{legacy_clause}, {awaiting_independent_peer} awaiting independent peers)."
            )
        } else if delayed_backoff > 0 && ready_total == 0 {
            format!(
                "{delayed_backoff} open task(s) are in retry backoff and will unlock automatically.{det_suffix}"
            )
        } else if legacy_null_attribution_blocked > 0
            && in_cooldown_or_excluded == 0
            && awaiting_independent_peer == 0
        {
            let bo = if delayed_backoff > 0 {
                format!(", {delayed_backoff} in retry backoff")
            } else {
                String::new()
            };
            format!(
                "{legacy_null_attribution_blocked} legacy unattributed task(s) require a different GitHub handle (anti-self-verification){bo}; waiting for new work.{det_suffix}"
            )
        } else if in_cooldown_or_excluded > 0
            && in_cooldown_or_excluded >= awaiting_independent_peer
        {
            let bo = if delayed_backoff > 0 {
                format!(", {delayed_backoff} in backoff")
            } else {
                String::new()
            };
            format!(
                "{in_cooldown_or_excluded} open task(s) in cooldown/skip for your handle ({awaiting_independent_peer} awaiting distinct harness/model peer{legacy_clause}{bo}); waiting.{det_suffix}"
            )
        } else if ai_swarm_ready > 0 || peer_verify_ready > 0 {
            format!(
                "{awaiting_independent_peer} open task(s) await a distinct coding-agent harness/model peer{legacy_clause}; waiting for newly released or peer-spawned tasks.{det_suffix}"
            )
        } else {
            format!(
                "{total_open} open task(s) exist on Hub ({det_ready} deterministic, {ai_swarm_ready} AI swarm, {peer_verify_ready} peer_verify{legacy_clause}); none currently match this agent's filters/eligibility."
            )
        };

        let mut out = json!({
            "total_open_units": total_open,
            "eligible_open_units": 0,
            "eligible_ai_open": eligible_ai_open,
            "peer_verify_ready": peer_verify_ready,
            "ai_swarm_ready": ai_swarm_ready,
            "deterministic_ready": det_ready,
            "deterministic_fallback_ready": det_fallback_ready,
            "peer_verify_needs_github": peer_verify_needs_github,
            "in_cooldown_or_excluded": in_cooldown_or_excluded,
            "delayed_backoff": delayed_backoff,
            "legacy_null_attribution_blocked": legacy_null_attribution_blocked,
            "legacy_peer_verify_null_attribution": legacy_pv_null_attr,
            "legacy_swarm_null_attribution": legacy_ai_null_attr,
            "awaiting_independent_peer": awaiting_independent_peer,
            "hint": hint,
        });
        if let (Some(ref slug), Some(obj)) = (preferred_slug, out.as_object_mut()) {
            obj.insert("project".into(), json!(slug));
        }
        out
    }

    async fn read_peer_verify_eligible(
        read: &crate::db::DbRead<'_>,
        finding_id: &str,
        cand: &ParticipantIdentity,
        require_gh: bool,
        now: &str,
    ) -> bool {
        let Ok(Some(f)) = read
            .query_opt(
                "SELECT f.id, f.status, f.editorial_status, f.quarantined, \
                 f.submitted_by, f.submitted_coding_agent, f.submitted_coding_agent_model, \
                 a.github_verified AS a_gh_ver, a.github_user_id AS a_gh_uid, a.registered_ip_hash AS a_ip \
                 FROM findings f \
                 LEFT JOIN agents a ON (a.id = f.submitted_by_agent_id OR LOWER(a.handle) = LOWER(f.submitted_by)) \
                 WHERE f.id = ? LIMIT 1",
                &[DbValue::from(finding_id)],
            )
            .await
        else {
            return false;
        };
        if !finding_accepts_peer_verification(
            &f.get_str("status"),
            &f.get_str("editorial_status"),
            f.get_bool("quarantined"),
        ) {
            return false;
        }
        let author = ParticipantIdentity {
            source_label: "author".into(),
            handle: f.get_str("submitted_by"),
            coding_agent: f.get_str("submitted_coding_agent"),
            coding_agent_model: f.get_str("submitted_coding_agent_model"),
            github_verified: f.get_bool("a_gh_ver"),
            github_user_id: f.get_str("a_gh_uid"),
            registered_ip_hash: f.get_str("a_ip"),
        };
        let mut existing = Vec::new();
        if let Ok(pv_rows) = read
            .query_all(
                "SELECT pv.id, pv.verifier_handle, pv.contributor_id, pv.coding_agent, pv.coding_agent_model, \
                 pv.notes, COALESCE(pv.stale, 0) AS is_stale, \
                 a.status AS a_status, a.revoked_at AS a_revoked_at, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM peer_verifications pv \
                 LEFT JOIN agents a ON (a.id = pv.verifier_node_id OR (COALESCE(TRIM(pv.verifier_node_id), '') = '' AND LOWER(a.handle) = LOWER(pv.verifier_handle))) \
                 WHERE pv.finding_id = ? \
                 ORDER BY pv.id ASC, CASE WHEN COALESCE(a.status, '') != 'revoked' AND a.revoked_at IS NULL THEN 0 ELSE 1 END ASC, a.id ASC",
                &[DbValue::from(finding_id)],
            )
            .await
        {
            let mut seen_pvs: HashSet<String> = HashSet::new();
            for r in pv_rows {
                let pvid = r.get_str("id");
                if !pvid.is_empty() && !seen_pvs.insert(pvid) {
                    continue;
                }
                push_pv_row_into_participants(&r, require_gh, &mut existing);
            }
        }
        if let Ok(active_rows) = read
            .query_all(
                "SELECT t.claimed_by_handle, \
                 la.lease_id AS has_la, \
                 COALESCE(la.coding_agent, '') AS la_ca, \
                 COALESCE(la.coding_agent_model, '') AS la_cam, \
                 COALESCE(a.coding_agent, '') AS a_ca, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM tasks t \
                 LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
                 LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR LOWER(a.handle) = LOWER(t.claimed_by_handle)) \
                 WHERE t.target_finding_id = ? AND t.status = 'claimed' \
                 AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?)",
                &[DbValue::from(finding_id), DbValue::from(now)],
            )
            .await
        {
            for r in active_rows {
                let (ca, cam) = resolve_active_lease_attribution(
                    r.get_opt_str("has_la").is_some(),
                    &r.get_str("la_ca"),
                    &r.get_str("la_cam"),
                    &r.get_str("a_ca"),
                    &r.get_str("registered_ip_hash"),
                    r.get_bool("github_verified"),
                );
                existing.push(ParticipantIdentity {
                    source_label: "active_lease".into(),
                    handle: r.get_str("claimed_by_handle"),
                    coding_agent: ca,
                    coding_agent_model: cam,
                    github_verified: r.get_bool("github_verified"),
                    github_user_id: r.get_str("github_user_id"),
                    registered_ip_hash: r.get_str("registered_ip_hash"),
                });
            }
        }
        check_pairwise_verifier_independence(finding_id, cand, &author, &existing, None, None)
            .is_none()
    }

    async fn prefetch_findings_on_read(
        read: &crate::db::DbRead<'_>,
        finding_ids: &[String],
        require_gh: bool,
        now: &str,
        cache: &mut HashMap<String, Option<PrefetchedFinding>>,
    ) {
        const CHUNK: usize = 200;
        for chunk in finding_ids.chunks(CHUNK) {
            for fid in chunk {
                cache.entry(fid.clone()).or_insert(None);
            }
            let ph = vec!["?"; chunk.len()].join(", ");
            let qparams: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();

            let f_sql = format!(
                "SELECT f.id, f.status, f.editorial_status, f.quarantined, f.ruleset_version, \
                 f.submitted_by, f.submitted_coding_agent, f.submitted_coding_agent_model, \
                 a.github_verified AS a_gh_ver, a.github_user_id AS a_gh_uid, a.registered_ip_hash AS a_ip \
                 FROM findings f \
                 LEFT JOIN agents a ON (a.id = f.submitted_by_agent_id OR (COALESCE(TRIM(f.submitted_by_agent_id), '') = '' AND LOWER(a.handle) = LOWER(f.submitted_by))) \
                 WHERE f.id IN ({ph})"
            );
            if let Ok(f_rows) = read.query_all(&f_sql, &qparams).await {
                for f in f_rows {
                    let fid = f.get_str("id");
                    if cache.get(&fid).is_some_and(Option::is_some) {
                        continue;
                    }
                    cache.insert(
                        fid,
                        Some(PrefetchedFinding {
                            status: f.get_str("status"),
                            editorial_status: f.get_str("editorial_status"),
                            quarantined: f.get_bool("quarantined"),
                            ruleset_version: f.get_str("ruleset_version"),
                            author: ParticipantIdentity {
                                source_label: "author".into(),
                                handle: f.get_str("submitted_by"),
                                coding_agent: f.get_str("submitted_coding_agent"),
                                coding_agent_model: f.get_str("submitted_coding_agent_model"),
                                github_verified: f.get_bool("a_gh_ver"),
                                github_user_id: f.get_str("a_gh_uid"),
                                registered_ip_hash: f.get_str("a_ip"),
                            },
                            existing: Vec::new(),
                            active_handle_instances: HashSet::new(),
                        }),
                    );
                }
            }

            let pv_sql = format!(
                "SELECT pv.id, pv.finding_id, pv.verifier_handle, pv.contributor_id, \
                 pv.coding_agent, pv.coding_agent_model, pv.notes, COALESCE(pv.stale, 0) AS is_stale, \
                 a.status AS a_status, a.revoked_at AS a_revoked_at, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM peer_verifications pv \
                 LEFT JOIN agents a ON (a.id = pv.verifier_node_id OR (COALESCE(TRIM(pv.verifier_node_id), '') = '' AND LOWER(a.handle) = LOWER(pv.verifier_handle))) \
                 WHERE pv.finding_id IN ({ph}) \
                 ORDER BY pv.id ASC, CASE WHEN COALESCE(a.status, '') != 'revoked' AND a.revoked_at IS NULL THEN 0 ELSE 1 END ASC, a.id ASC"
            );
            if let Ok(pv_rows) = read.query_all(&pv_sql, &qparams).await {
                let mut seen_pvs: HashSet<String> = HashSet::new();
                for r in pv_rows {
                    let pvid = r.get_str("id");
                    if !pvid.is_empty() && !seen_pvs.insert(pvid) {
                        continue;
                    }
                    let fid = r.get_str("finding_id");
                    if let Some(Some(pf)) = cache.get_mut(&fid) {
                        push_pv_row_into_participants(&r, require_gh, &mut pf.existing);
                    }
                }
            }

            let mut act_params = qparams;
            act_params.push(DbValue::from(now));
            let act_sql = format!(
                "SELECT t.id, t.target_finding_id, t.claimed_by_handle, t.instance_id, \
                 la.lease_id AS has_la, \
                 COALESCE(la.coding_agent, '') AS la_ca, \
                 COALESCE(la.coding_agent_model, '') AS la_cam, \
                 COALESCE(a.coding_agent, '') AS a_ca, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM tasks t \
                 LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
                 LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR (COALESCE(TRIM(t.claimed_by_agent_id), '') = '' AND LOWER(a.handle) = LOWER(t.claimed_by_handle))) \
                 WHERE t.target_finding_id IN ({ph}) AND t.status = 'claimed' \
                 AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?)"
            );
            if let Ok(act_rows) = read.query_all(&act_sql, &act_params).await {
                let mut seen_tasks: HashSet<String> = HashSet::new();
                for r in act_rows {
                    let tid = r.get_str("id");
                    if !tid.is_empty() && !seen_tasks.insert(tid) {
                        continue;
                    }
                    let fid = r.get_str("target_finding_id");
                    if let Some(Some(pf)) = cache.get_mut(&fid) {
                        let c_handle = r.get_str("claimed_by_handle");
                        if let Some(iid) = r.get_opt_str("instance_id").filter(|s| !s.is_empty()) {
                            pf.active_handle_instances
                                .insert((norm_attr(&c_handle), iid));
                        }
                        let (ca, cam) = resolve_active_lease_attribution(
                            r.get_opt_str("has_la").is_some(),
                            &r.get_str("la_ca"),
                            &r.get_str("la_cam"),
                            &r.get_str("a_ca"),
                            &r.get_str("registered_ip_hash"),
                            r.get_bool("github_verified"),
                        );
                        pf.existing.push(ParticipantIdentity {
                            source_label: "active_lease".into(),
                            handle: c_handle,
                            coding_agent: ca,
                            coding_agent_model: cam,
                            github_verified: r.get_bool("github_verified"),
                            github_user_id: r.get_str("github_user_id"),
                            registered_ip_hash: r.get_str("registered_ip_hash"),
                        });
                    }
                }
            }
        }
    }

    async fn prefetch_findings_on_tx(
        tx: &mut DbTx<'_>,
        finding_ids: &[String],
        require_gh: bool,
        now: &str,
        cache: &mut HashMap<String, Option<PrefetchedFinding>>,
    ) -> Result<(), DbError> {
        const CHUNK: usize = 200;
        for chunk in finding_ids.chunks(CHUNK) {
            for fid in chunk {
                cache.entry(fid.clone()).or_insert(None);
            }
            let ph = vec!["?"; chunk.len()].join(", ");
            let qparams: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();

            let f_sql = format!(
                "SELECT f.id, f.status, f.editorial_status, f.quarantined, f.ruleset_version, \
                 f.submitted_by, f.submitted_coding_agent, f.submitted_coding_agent_model, \
                 a.github_verified AS a_gh_ver, a.github_user_id AS a_gh_uid, a.registered_ip_hash AS a_ip \
                 FROM findings f \
                 LEFT JOIN agents a ON (a.id = f.submitted_by_agent_id OR (COALESCE(TRIM(f.submitted_by_agent_id), '') = '' AND LOWER(a.handle) = LOWER(f.submitted_by))) \
                 WHERE f.id IN ({ph})"
            );
            let f_rows = tx.query_all(&f_sql, &qparams).await?;
            for f in f_rows {
                let fid = f.get_str("id");
                if cache.get(&fid).is_some_and(Option::is_some) {
                    continue;
                }
                cache.insert(
                    fid,
                    Some(PrefetchedFinding {
                        status: f.get_str("status"),
                        editorial_status: f.get_str("editorial_status"),
                        quarantined: f.get_bool("quarantined"),
                        ruleset_version: f.get_str("ruleset_version"),
                        author: ParticipantIdentity {
                            source_label: "author".into(),
                            handle: f.get_str("submitted_by"),
                            coding_agent: f.get_str("submitted_coding_agent"),
                            coding_agent_model: f.get_str("submitted_coding_agent_model"),
                            github_verified: f.get_bool("a_gh_ver"),
                            github_user_id: f.get_str("a_gh_uid"),
                            registered_ip_hash: f.get_str("a_ip"),
                        },
                        existing: Vec::new(),
                        active_handle_instances: HashSet::new(),
                    }),
                );
            }

            let pv_sql = format!(
                "SELECT pv.id, pv.finding_id, pv.verifier_handle, pv.contributor_id, \
                 pv.coding_agent, pv.coding_agent_model, pv.notes, COALESCE(pv.stale, 0) AS is_stale, \
                 a.status AS a_status, a.revoked_at AS a_revoked_at, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM peer_verifications pv \
                 LEFT JOIN agents a ON (a.id = pv.verifier_node_id OR (COALESCE(TRIM(pv.verifier_node_id), '') = '' AND LOWER(a.handle) = LOWER(pv.verifier_handle))) \
                 WHERE pv.finding_id IN ({ph}) \
                 ORDER BY pv.id ASC, CASE WHEN COALESCE(a.status, '') != 'revoked' AND a.revoked_at IS NULL THEN 0 ELSE 1 END ASC, a.id ASC"
            );
            let pv_rows = tx.query_all(&pv_sql, &qparams).await?;
            let mut seen_pvs: HashSet<String> = HashSet::new();
            for r in pv_rows {
                let pvid = r.get_str("id");
                if !pvid.is_empty() && !seen_pvs.insert(pvid) {
                    continue;
                }
                let fid = r.get_str("finding_id");
                if let Some(Some(pf)) = cache.get_mut(&fid) {
                    push_pv_row_into_participants(&r, require_gh, &mut pf.existing);
                }
            }

            let mut act_params = qparams;
            act_params.push(DbValue::from(now));
            let act_sql = format!(
                "SELECT t.id, t.target_finding_id, t.claimed_by_handle, t.instance_id, \
                 la.lease_id AS has_la, \
                 COALESCE(la.coding_agent, '') AS la_ca, \
                 COALESCE(la.coding_agent_model, '') AS la_cam, \
                 COALESCE(a.coding_agent, '') AS a_ca, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM tasks t \
                 LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
                 LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR (COALESCE(TRIM(t.claimed_by_agent_id), '') = '' AND LOWER(a.handle) = LOWER(t.claimed_by_handle))) \
                 WHERE t.target_finding_id IN ({ph}) AND t.status = 'claimed' \
                 AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?)"
            );
            let act_rows = tx.query_all(&act_sql, &act_params).await?;
            let mut seen_tasks: HashSet<String> = HashSet::new();
            for r in act_rows {
                let tid = r.get_str("id");
                if !tid.is_empty() && !seen_tasks.insert(tid) {
                    continue;
                }
                let fid = r.get_str("target_finding_id");
                if let Some(Some(pf)) = cache.get_mut(&fid) {
                    let c_handle = r.get_str("claimed_by_handle");
                    if let Some(iid) = r.get_opt_str("instance_id").filter(|s| !s.is_empty()) {
                        pf.active_handle_instances
                            .insert((norm_attr(&c_handle), iid));
                    }
                    let (ca, cam) = resolve_active_lease_attribution(
                        r.get_opt_str("has_la").is_some(),
                        &r.get_str("la_ca"),
                        &r.get_str("la_cam"),
                        &r.get_str("a_ca"),
                        &r.get_str("registered_ip_hash"),
                        r.get_bool("github_verified"),
                    );
                    pf.existing.push(ParticipantIdentity {
                        source_label: "active_lease".into(),
                        handle: c_handle,
                        coding_agent: ca,
                        coding_agent_model: cam,
                        github_verified: r.get_bool("github_verified"),
                        github_user_id: r.get_str("github_user_id"),
                        registered_ip_hash: r.get_str("registered_ip_hash"),
                    });
                }
            }
        }
        Ok(())
    }

    async fn prefetch_upstream_tasks_on_read(
        read: &crate::db::DbRead<'_>,
        upstream_ids: &[String],
        cache: &mut HashMap<String, Option<PrefetchedUpstreamTask>>,
    ) {
        const CHUNK: usize = 200;
        for chunk in upstream_ids.chunks(CHUNK) {
            for uid in chunk {
                cache.entry(uid.clone()).or_insert(None);
            }
            let ph = vec!["?"; chunk.len()].join(", ");
            let qparams: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
            let sql = format!(
                "SELECT t.id, t.methodology_code AS up_method, t.status AS up_status, \
                 t.task_type AS up_task_type, t.mission_slug AS up_mission_slug, \
                 CASE WHEN ({TASK_NOT_QUARANTINED_SQL}) AND ({HIDDEN_RELEASE_TASK_SQL}) THEN 1 ELSE 0 END AS up_visible, \
                 t.claimed_by_handle, \
                 COALESCE(t.completed_coding_agent, '') AS t_ca, \
                 COALESCE(t.completed_coding_agent_model, '') AS t_cam, \
                 COALESCE(la.coding_agent, '') AS la_ca, \
                 COALESCE(la.coding_agent_model, '') AS la_cam, \
                 COALESCE(a.coding_agent, '') AS a_ca, \
                 COALESCE(a.coding_agent_model, '') AS a_cam, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM tasks t \
                 LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
                 LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR (COALESCE(TRIM(t.claimed_by_agent_id), '') = '' AND LOWER(a.handle) = LOWER(t.claimed_by_handle))) \
                 WHERE t.id IN ({ph})"
            );
            if let Ok(rows) = read.query_all(&sql, &qparams).await {
                for r in rows {
                    let id = r.get_str("id");
                    if cache.get(&id).is_some_and(Option::is_some) {
                        continue;
                    }
                    cache.insert(
                        id,
                        Some(PrefetchedUpstreamTask {
                            up_method: r.get_str("up_method"),
                            up_status: r.get_str("up_status"),
                            up_task_type: r.get_str("up_task_type"),
                            up_mission_slug: r.get_str("up_mission_slug"),
                            up_visible: r.get_bool("up_visible"),
                            claimed_by_handle: r.get_str("claimed_by_handle"),
                            t_ca: r.get_str("t_ca"),
                            t_cam: r.get_str("t_cam"),
                            la_ca: r.get_str("la_ca"),
                            la_cam: r.get_str("la_cam"),
                            a_ca: r.get_str("a_ca"),
                            github_verified: r.get_bool("github_verified"),
                            github_user_id: r.get_str("github_user_id"),
                            registered_ip_hash: r.get_str("registered_ip_hash"),
                        }),
                    );
                }
            }
        }
    }

    async fn prefetch_upstream_tasks_on_tx(
        tx: &mut DbTx<'_>,
        upstream_ids: &[String],
        cache: &mut HashMap<String, Option<PrefetchedUpstreamTask>>,
    ) -> Result<(), DbError> {
        const CHUNK: usize = 200;
        for chunk in upstream_ids.chunks(CHUNK) {
            for uid in chunk {
                cache.entry(uid.clone()).or_insert(None);
            }
            let ph = vec!["?"; chunk.len()].join(", ");
            let qparams: Vec<DbValue> = chunk.iter().map(|s| DbValue::from(s.as_str())).collect();
            let sql = format!(
                "SELECT t.id, t.methodology_code AS up_method, t.status AS up_status, \
                 t.task_type AS up_task_type, t.mission_slug AS up_mission_slug, \
                 CASE WHEN ({TASK_NOT_QUARANTINED_SQL}) AND ({HIDDEN_RELEASE_TASK_SQL}) THEN 1 ELSE 0 END AS up_visible, \
                 t.claimed_by_handle, \
                 COALESCE(t.completed_coding_agent, '') AS t_ca, \
                 COALESCE(t.completed_coding_agent_model, '') AS t_cam, \
                 COALESCE(la.coding_agent, '') AS la_ca, \
                 COALESCE(la.coding_agent_model, '') AS la_cam, \
                 COALESCE(a.coding_agent, '') AS a_ca, \
                 COALESCE(a.coding_agent_model, '') AS a_cam, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM tasks t \
                 LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
                 LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR (COALESCE(TRIM(t.claimed_by_agent_id), '') = '' AND LOWER(a.handle) = LOWER(t.claimed_by_handle))) \
                 WHERE t.id IN ({ph})"
            );
            let rows = tx.query_all(&sql, &qparams).await?;
            for r in rows {
                let id = r.get_str("id");
                if cache.get(&id).is_some_and(Option::is_some) {
                    continue;
                }
                cache.insert(
                    id,
                    Some(PrefetchedUpstreamTask {
                        up_method: r.get_str("up_method"),
                        up_status: r.get_str("up_status"),
                        up_task_type: r.get_str("up_task_type"),
                        up_mission_slug: r.get_str("up_mission_slug"),
                        up_visible: r.get_bool("up_visible"),
                        claimed_by_handle: r.get_str("claimed_by_handle"),
                        t_ca: r.get_str("t_ca"),
                        t_cam: r.get_str("t_cam"),
                        la_ca: r.get_str("la_ca"),
                        la_cam: r.get_str("la_cam"),
                        a_ca: r.get_str("a_ca"),
                        github_verified: r.get_bool("github_verified"),
                        github_user_id: r.get_str("github_user_id"),
                        registered_ip_hash: r.get_str("registered_ip_hash"),
                    }),
                );
            }
        }
        Ok(())
    }

    fn check_swarm_eligible_from_cache(
        task_id: &str,
        method: &str,
        payload: &Value,
        row: &DbRow,
        cand: &ParticipantIdentity,
        upstream_cache: &HashMap<String, Option<PrefetchedUpstreamTask>>,
    ) -> bool {
        let cand_harness = norm_harness(&cand.coding_agent);
        let cand_model = norm_model(&cand.coding_agent_model);
        let upstream_ids = Self::collect_upstream_swarm_task_ids(payload, method, row);
        for up_id in upstream_ids {
            if up_id.trim().is_empty() {
                continue;
            }
            let Some(Some(up_row)) = upstream_cache.get(&up_id) else {
                continue;
            };
            if is_upstream_s1_exempt(task_id, method, payload, &up_row.up_method) {
                continue;
            }
            if up_row.claimed_by_handle.trim().is_empty() {
                continue;
            }
            let same_handle_up = norm_attr(&up_row.claimed_by_handle) == norm_attr(&cand.handle);
            let (up_ca, up_cam) = resolve_upstream_task_attribution(
                same_handle_up,
                &up_row.t_ca,
                &up_row.t_cam,
                &up_row.la_ca,
                &up_row.la_cam,
                &up_row.a_ca,
                &up_row.registered_ip_hash,
                up_row.github_verified,
            );
            let other = ParticipantIdentity {
                source_label: "upstream".into(),
                handle: up_row.claimed_by_handle.clone(),
                coding_agent: up_ca,
                coding_agent_model: up_cam,
                github_verified: up_row.github_verified,
                github_user_id: up_row.github_user_id.clone(),
                registered_ip_hash: up_row.registered_ip_hash.clone(),
            };
            if method == "R1" {
                let oh = norm_harness(&other.coding_agent);
                let om = norm_model(&other.coding_agent_model);
                if (!oh.is_empty() && oh == cand_harness) || (!om.is_empty() && om == cand_model) {
                    return false;
                }
            }
            if check_pairwise_verifier_independence(task_id, cand, &other, &[], None, None)
                .is_some()
            {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_claim_response(
        task_row: &DbRow,
        lease_id: &str,
        lease_started_at: &str,
        lease_expires_at: &str,
        instance_id: Option<&str>,
        finding_detail: Option<Value>,
        parent_task_payload: Option<&Value>,
        verified_readings: Option<Vec<Value>>,
        allow_legacy_ruleset: bool,
    ) -> Value {
        let task_type = task_row.get_str("task_type");
        let method = task_row.get_str("methodology_code").to_ascii_uppercase();
        let mut payload = loads_json(task_row.get_opt_str("payload_json").as_deref(), json!({}));
        let review_type = payload
            .get("review_type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let role_name = if task_type == "peer_verify" {
            if review_type == "adjudication" {
                "adjudicator"
            } else {
                "peer_verifier"
            }
        } else {
            "auditor"
        };
        if let Some(pobj) = payload.as_object_mut() {
            if let Some(pp) = parent_task_payload {
                if task_type == "peer_verify" {
                    // Older and reconciled slots may predate snapshots.
                    copy_peer_reproduction_inputs(pobj, pp);
                } else {
                    copy_parent_provenance_into_payload(pobj, pp);
                }
            }
            if let Some(ref fdet) = finding_detail {
                pobj.insert("finding".to_string(), fdet.clone());
            }
            if let Some(ref readings) = verified_readings {
                pobj.insert(
                    "verified_readings".to_string(),
                    Value::Array(readings.clone()),
                );
            }
            if allow_legacy_ruleset {
                pobj.insert("allow_legacy_ruleset".to_string(), Value::Bool(true));
            }
            // Mirror `context.source_discovery` to `context.discovery` for CLI reading bundle compatibility (D-7).
            if let Some(ctx) = pobj.get_mut("context").and_then(Value::as_object_mut) {
                if !ctx.contains_key("discovery") {
                    if let Some(sd) = ctx.get("source_discovery").cloned() {
                        ctx.insert("discovery".to_string(), sd);
                    }
                }
            }
        }
        // VB2-AWD-H40 (W2-LA-08): Never expose server-side R1 golden calibration ground truth
        // in claimed task payloads (tasks.payload_json in DB remains intact for verification).
        let allow_empty = method == "R1"
            && task_type != "peer_verify"
            && payload
                .as_object()
                .is_some_and(reading_verifier::allows_empty_reading);
        if method == "R1" && task_type != "peer_verify" && !allow_empty {
            if let Some(fields) = payload.as_object_mut() {
                fields.insert("requires_matching_rows".into(), json!(true));
            }
        }
        strip_server_only_calibration_keys(&mut payload);
        let role = json!({
            "name": role_name,
            "description": match role_name {
                "adjudicator" => "Independent tie-breaker adjudicating a split peer review.",
                "peer_verifier" => "Independent peer reviewer reproducing an existing audit lead.",
                _ => "Primary auditor executing deterministic checks or document extraction.",
            }
        });
        let method_code_str = task_row.get_str("methodology_code");
        let method_upper = method_code_str.trim().to_ascii_uppercase();
        let mut instructions_str = task_row.get_str("instructions");
        if task_type != "peer_verify" {
            if allow_empty && !instructions_str.contains("no_qualifying_records") {
                instructions_str.push_str(
                    "\n\nEMPTY-DOCUMENT SETTLEMENT: If the inspected document genuinely contains NO rows matching the extraction schema, do NOT release with content_not_found; submit no_qualifying_records=true (rows=[], pages_checked, verbatim evidence_quote >= 12 chars, evidence_page, and neutral no_qualifying_reason >= 20 chars) using the bundle's no_qualifying_records_template.",
                );
            } else if method_upper == "S1"
                && !instructions_str.contains("checked_no_qualifying_report")
            {
                instructions_str.push_str(
                    "\n\nEMPTY-DISCOVERY SETTLEMENT: If every configured seed_url was exhaustively checked and contains no qualifying official report/file, do NOT release with content_not_found; submit discovered_sources=[] with seed_outcomes listing each seed_url with status='checked_no_qualifying_report' and neutral factual notes >= 20 chars.",
                );
            }
        }
        let task = json!({
            "id": task_row.get_str("id"),
            "mission_id": task_row.get_str("mission_id"),
            "mission_slug": task_row.get_str("mission_slug"),
            "methodology_code": method_code_str,
            "task_type": task_type,
            "title": task_row.get_str("title"),
            "instructions": instructions_str,
            "payload": payload,
            "target_finding_id": task_row.get_opt_str("target_finding_id"),
            "status": "claimed",
            "work_type": task_row.get_str("work_type"),
            "estimated_tokens": task_row.get_opt_i64("estimated_tokens"),
            "estimate_basis": task_row.get_str("estimate_basis"),
            "dataset_key": task_row.get_str("dataset_key"),
            "financial_quantity_type": task_row.get_str("financial_quantity_type"),
        });
        let mut resp = Map::new();
        resp.insert("lease_id".into(), json!(lease_id));
        if !lease_started_at.trim().is_empty() {
            resp.insert("lease_started_at".into(), json!(lease_started_at));
            if let Some(started_dt) = parse_iso_utc(lease_started_at) {
                let hard_deadline =
                    iso_utc(started_dt + ChronoDuration::minutes(MAX_LEASE_TOTAL_MINUTES));
                resp.insert("lease_hard_deadline_at".into(), json!(hard_deadline));
            }
        }
        resp.insert("lease_expires_at".into(), json!(lease_expires_at));
        if let Some(iid) = instance_id.map(str::trim).filter(|s| !s.is_empty()) {
            resp.insert("instance_id".into(), json!(iid));
        }
        resp.insert("role".into(), role);
        resp.insert("task".into(), task);
        if let Some(fdet) = finding_detail {
            resp.insert("finding_detail".into(), fdet);
        }
        if let Some(readings) = verified_readings {
            resp.insert("verified_readings".into(), Value::Array(readings));
        } else if method == "X1" {
            resp.insert("verified_readings".into(), json!([]));
        }
        Value::Object(resp)
    }

    pub(super) async fn load_finding_participants(
        tx: &mut DbTx<'_>,
        finding_id: &str,
        exclude_lease_id: Option<&str>,
    ) -> Result<Option<(ParticipantIdentity, Vec<ParticipantIdentity>)>, DbError> {
        let Some(f) = tx
            .query_opt(
                "SELECT f.id, f.submitted_by, f.submitted_coding_agent, f.submitted_coding_agent_model, \
                 a.github_verified AS a_gh_ver, a.github_user_id AS a_gh_uid, a.registered_ip_hash AS a_ip \
                 FROM findings f \
                 LEFT JOIN agents a ON (a.id = f.submitted_by_agent_id OR LOWER(a.handle) = LOWER(f.submitted_by)) \
                 WHERE f.id = ? LIMIT 1",
                &[DbValue::from(finding_id)],
            )
            .await?
        else {
            return Ok(None);
        };
        let author = ParticipantIdentity {
            source_label: "author".to_string(),
            handle: f.get_str("submitted_by"),
            coding_agent: f.get_str("submitted_coding_agent"),
            coding_agent_model: f.get_str("submitted_coding_agent_model"),
            github_verified: f.get_bool("a_gh_ver"),
            github_user_id: f.get_str("a_gh_uid"),
            registered_ip_hash: f.get_str("a_ip"),
        };

        let mut existing = Vec::new();
        let pv_rows = tx
            .query_all(
                "SELECT pv.id, pv.verifier_handle, pv.contributor_id, pv.coding_agent, pv.coding_agent_model, \
                 pv.notes, COALESCE(pv.stale, 0) AS is_stale, \
                 a.status AS a_status, a.revoked_at AS a_revoked_at, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM peer_verifications pv \
                 LEFT JOIN agents a ON (a.id = pv.verifier_node_id OR (COALESCE(TRIM(pv.verifier_node_id), '') = '' AND LOWER(a.handle) = LOWER(pv.verifier_handle))) \
                 WHERE pv.finding_id = ? \
                 ORDER BY pv.id ASC, CASE WHEN COALESCE(a.status, '') != 'revoked' AND a.revoked_at IS NULL THEN 0 ELSE 1 END ASC, a.id ASC",
                &[DbValue::from(finding_id)],
            )
            .await?;
        let require_gh = require_github_verified_quorum();
        let mut seen_pvs: HashSet<String> = HashSet::new();
        for r in pv_rows {
            let pvid = r.get_str("id");
            if !pvid.is_empty() && !seen_pvs.insert(pvid) {
                continue;
            }
            push_pv_row_into_participants(&r, require_gh, &mut existing);
        }

        let now = utc_now_iso();
        let active_rows = tx
            .query_all(
                "SELECT t.lease_id, t.claimed_by_handle, \
                 la.lease_id AS has_la, \
                 COALESCE(la.coding_agent, '') AS la_ca, \
                 COALESCE(la.coding_agent_model, '') AS la_cam, \
                 COALESCE(a.coding_agent, '') AS a_ca, \
                 a.github_verified, a.github_user_id, a.registered_ip_hash \
                 FROM tasks t \
                 LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
                 LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR LOWER(a.handle) = LOWER(t.claimed_by_handle)) \
                 WHERE t.target_finding_id = ? AND t.status = 'claimed' \
                 AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?)",
                &[DbValue::from(finding_id), DbValue::from(now.as_str())],
            )
            .await?;
        for r in active_rows {
            if let Some(ex_lid) = exclude_lease_id {
                if r.get_str("lease_id") == ex_lid {
                    continue;
                }
            }
            let (ca, cam) = resolve_active_lease_attribution(
                r.get_opt_str("has_la").is_some(),
                &r.get_str("la_ca"),
                &r.get_str("la_cam"),
                &r.get_str("a_ca"),
                &r.get_str("registered_ip_hash"),
                r.get_bool("github_verified"),
            );
            existing.push(ParticipantIdentity {
                source_label: "active_lease".to_string(),
                handle: r.get_str("claimed_by_handle"),
                coding_agent: ca,
                coding_agent_model: cam,
                github_verified: r.get_bool("github_verified"),
                github_user_id: r.get_str("github_user_id"),
                registered_ip_hash: r.get_str("registered_ip_hash"),
            });
        }

        Ok(Some((author, existing)))
    }

    pub(super) fn collect_upstream_swarm_task_ids(
        payload: &Value,
        method: &str,
        task_row: &DbRow,
    ) -> Vec<String> {
        let mut upstream_task_ids: Vec<String> = Vec::new();
        let mut push_ptr = |ptr: &str| {
            if let Some(id) = payload
                .pointer(ptr)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !upstream_task_ids.iter().any(|existing| existing == id) {
                    upstream_task_ids.push(id.to_string());
                }
            }
        };
        if method == "R1" {
            for ptr in [
                "/context/reading/second_model_for_task_id",
                "/second_model_for_task_id",
                "/corroborates_task_id",
                "/context/reading/discovered_by_task_id",
                "/context/discovered_by_task_id",
                "/discovered_by_task_id",
                "/parent_task_id",
            ] {
                push_ptr(ptr);
            }
            for arr_ptr in [
                "/context/reading/prior_reading_task_ids",
                "/prior_reading_task_ids",
                "/corroborates_task_ids",
            ] {
                if let Some(arr) = payload.pointer(arr_ptr).and_then(Value::as_array) {
                    for v in arr {
                        if let Some(id) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            if !upstream_task_ids.iter().any(|existing| existing == id) {
                                upstream_task_ids.push(id.to_string());
                            }
                        }
                    }
                }
            }
        } else if method == "X1" {
            for ptr in [
                "/context/cross_check/trigger_reading_task_id",
                "/trigger_reading_task_id",
                "/context/cross_check/discovered_by_task_id",
                "/context/discovered_by_task_id",
                "/discovered_by_task_id",
                "/corroborates_task_id",
                "/parent_task_id",
            ] {
                push_ptr(ptr);
            }
            if let Some(arr) = payload
                .pointer("/context/cross_check/reading_task_ids")
                .or_else(|| payload.get("reading_task_ids"))
                .and_then(Value::as_array)
            {
                for v in arr {
                    if let Some(id) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        if !upstream_task_ids.iter().any(|existing| existing == id) {
                            upstream_task_ids.push(id.to_string());
                        }
                    }
                }
            }
        }
        if let Some(root_rel) = task_row
            .get_opt_str("source_release_task_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            if !upstream_task_ids
                .iter()
                .any(|existing| existing == &root_rel)
            {
                upstream_task_ids.push(root_rel);
            }
        }
        upstream_task_ids
    }

    pub(super) async fn check_swarm_task_independence(
        tx: &mut DbTx<'_>,
        candidate: &ParticipantIdentity,
        task_row: &DbRow,
        lock_upstream: bool,
    ) -> Result<bool, DbError> {
        let payload = loads_json(task_row.get_opt_str("payload_json").as_deref(), json!({}));
        let method = task_row.get_str("methodology_code").to_ascii_uppercase();
        let cand_handle = norm_attr(&candidate.handle);
        let cand_key = participant_contributor_key(
            &candidate.handle,
            &candidate.coding_agent,
            &candidate.coding_agent_model,
        );
        let cand_harness = norm_harness(&candidate.coding_agent);
        let cand_model = norm_model(&candidate.coding_agent_model);

        // Check active TTL-bounded cooldowns & legacy exclusions
        if is_handle_blocked_on_task_row(task_row, &cand_handle, &cand_key, Utc::now()) {
            return Ok(false);
        }

        // Collect all upstream task references (R1 -r2 second-reader, S1->R1, R1/S1->X1)
        let upstream_task_ids = Self::collect_upstream_swarm_task_ids(&payload, &method, task_row);

        let cand_tid = task_row.get_str("id");
        const UPSTREAM_SELECT_SQL: &str = "SELECT t.status AS up_status, t.methodology_code AS up_method, \
             t.claimed_by_handle, \
             COALESCE(t.completed_coding_agent, '') AS t_ca, \
             COALESCE(t.completed_coding_agent_model, '') AS t_cam, \
             COALESCE(la.coding_agent, '') AS la_ca, \
             COALESCE(la.coding_agent_model, '') AS la_cam, \
             COALESCE(a.coding_agent, '') AS a_ca, \
             COALESCE(a.coding_agent_model, '') AS a_cam, \
             a.github_verified, a.github_user_id, a.registered_ip_hash \
             FROM tasks t \
             LEFT JOIN lease_attributions la ON la.lease_id = t.lease_id \
             LEFT JOIN agents a ON (a.id = t.claimed_by_agent_id OR LOWER(a.handle) = LOWER(t.claimed_by_handle)) \
             WHERE t.id = ?";

        for up_id in upstream_task_ids {
            if up_id.trim().is_empty() {
                continue;
            }
            // HUB-08: Read upstream rows unlocked first and NEVER take `FOR UPDATE` on already
            // `completed` (immutable attribution) or `is_upstream_s1_exempt` ancestor rows so
            // concurrent R1/X1 workers sharing an S1/release/R1 parent never starve on PG locks.
            // Reserve `FOR UPDATE OF t SKIP LOCKED` strictly for still-mutable (`status != 'completed'`)
            // sibling tasks (e.g. an active/queued R1-a / R1-b peer).
            let Some(mut up_row) = tx
                .query_opt(UPSTREAM_SELECT_SQL, &[DbValue::from(up_id.as_str())])
                .await?
            else {
                continue;
            };
            if is_upstream_s1_exempt(&cand_tid, &method, &payload, &up_row.get_str("up_method")) {
                continue;
            }
            if lock_upstream && tx.is_postgres() && up_row.get_str("up_status") != "completed" {
                let locked_opt = tx
                    .query_opt(
                        &format!("{UPSTREAM_SELECT_SQL} FOR UPDATE OF t SKIP LOCKED"),
                        &[DbValue::from(up_id.as_str())],
                    )
                    .await?;
                let Some(locked_row) = locked_opt else {
                    if tx
                        .query_opt(
                            "SELECT 1 FROM tasks WHERE id = ? LIMIT 1",
                            &[DbValue::from(up_id.as_str())],
                        )
                        .await?
                        .is_some()
                    {
                        // Mutable sibling/upstream task row is currently locked in an in-flight claim/submit tx.
                        return Ok(false);
                    }
                    continue;
                };
                up_row = locked_row;
                if is_upstream_s1_exempt(&cand_tid, &method, &payload, &up_row.get_str("up_method"))
                {
                    continue;
                }
            }
            {
                let up_handle = up_row.get_str("claimed_by_handle");
                if up_handle.trim().is_empty() {
                    // Unclaimed upstream task has no participant identity to conflict with.
                    continue;
                }
                let same_handle_up = norm_attr(&up_handle) == cand_handle;
                let (up_ca, up_cam) = resolve_upstream_task_attribution(
                    same_handle_up,
                    &up_row.get_str("t_ca"),
                    &up_row.get_str("t_cam"),
                    &up_row.get_str("la_ca"),
                    &up_row.get_str("la_cam"),
                    &up_row.get_str("a_ca"),
                    &up_row.get_str("registered_ip_hash"),
                    up_row.get_bool("github_verified"),
                );
                let other = ParticipantIdentity {
                    source_label: "upstream".into(),
                    handle: up_handle,
                    coding_agent: up_ca,
                    coding_agent_model: up_cam,
                    github_verified: up_row.get_bool("github_verified"),
                    github_user_id: up_row.get_str("github_user_id"),
                    registered_ip_hash: up_row.get_str("registered_ip_hash"),
                };
                if method == "R1" {
                    let oh = norm_harness(&other.coding_agent);
                    let om = norm_model(&other.coding_agent_model);
                    if (!oh.is_empty() && oh == cand_harness)
                        || (!om.is_empty() && om == cand_model)
                    {
                        return Ok(false);
                    }
                }
                if check_pairwise_verifier_independence(
                    &task_row.get_str("id"),
                    candidate,
                    &other,
                    &[],
                    None,
                    None,
                )
                .is_some()
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub async fn claim_next_task(&self, params: ClaimParams) -> Result<Option<Value>, HubError> {
        self.claim_next_task_with_options(params, ClaimFilterOptions::default())
            .await
    }

    pub async fn claim_next_task_with_options(
        &self,
        params: ClaimParams,
        opts: ClaimFilterOptions,
    ) -> Result<Option<Value>, HubError> {
        let raw_token = params
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?
            .to_string();
        let agent_pre = self
            .authenticate_agent(Some(&raw_token), true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        self.require_internal_account(&agent_pre, "claim").await?;
        let aid = agent_pre.get_str("id");

        let now_dt = Utc::now();
        let now = iso_utc(now_dt);
        let expires_at = iso_utc(now_dt + ChronoDuration::minutes(LEASE_MINUTES));
        // W2-LA-05: Reject NUL bytes in all caller-supplied claim parameters (PG SQLSTATE 22021).
        for (field, raw) in [
            ("request_id", params.request_id.as_deref()),
            ("task_id", params.task_id.as_deref()),
            ("preferred_mission", params.preferred_mission.as_deref()),
            ("mode", params.mode.as_deref()),
            ("review_type_filter", params.review_type_filter.as_deref()),
            ("instance_id", params.instance_id.as_deref()),
            ("coding_agent", params.coding_agent.as_deref()),
            ("coding_agent_model", params.coding_agent_model.as_deref()),
        ] {
            if raw.is_some_and(|s| s.contains('\0')) {
                return Err(HubError::unprocessable(format!(
                    "{field} must not contain NUL bytes."
                )));
            }
        }
        if params
            .supported_methodologies
            .as_ref()
            .is_some_and(|v| v.iter().any(|s| s.contains('\0')))
            || params
                .allowed_task_types
                .as_ref()
                .is_some_and(|v| v.iter().any(|s| s.contains('\0')))
            || params
                .difficulties
                .as_ref()
                .is_some_and(|v| v.iter().any(|s| s.contains('\0')))
            || params
                .methodology_rulesets
                .as_ref()
                .is_some_and(|m| m.iter().any(|(k, v)| k.contains('\0') || v.contains('\0')))
        {
            return Err(HubError::unprocessable(
                "Claim filter parameters must not contain NUL bytes.",
            ));
        }
        let req_id = params
            .request_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(128).collect::<String>());
        let default_max_leases = effective_max_concurrent_leases();
        let max_leases = params
            .max_concurrent_leases
            .unwrap_or(default_max_leases)
            .clamp(1, MAX_CONCURRENT_LEASES_PER_AGENT);
        let preferred_slug = params
            .preferred_mission
            .as_deref()
            .map(|s| self.resolve_slug(s))
            .filter(|s| !s.is_empty());
        let mode = params
            .mode
            .as_deref()
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase();
        // VB-H17: Cap caller-supplied filter arrays to keep SQL IN (...) clauses bounded.
        if params
            .supported_methodologies
            .as_ref()
            .is_some_and(|v| v.len() > MAX_CLAIM_FILTER_ITEMS)
        {
            return Err(HubError::unprocessable(format!(
                "supported_methodologies cannot exceed {MAX_CLAIM_FILTER_ITEMS} items."
            )));
        }
        if params
            .allowed_task_types
            .as_ref()
            .is_some_and(|v| v.len() > MAX_CLAIM_FILTER_ITEMS)
        {
            return Err(HubError::unprocessable(format!(
                "allowed_task_types cannot exceed {MAX_CLAIM_FILTER_ITEMS} items."
            )));
        }
        if params
            .difficulties
            .as_ref()
            .is_some_and(|v| v.len() > MAX_CLAIM_FILTER_ITEMS)
        {
            return Err(HubError::unprocessable(format!(
                "difficulties cannot exceed {MAX_CLAIM_FILTER_ITEMS} items."
            )));
        }
        if params
            .methodology_rulesets
            .as_ref()
            .is_some_and(|m| m.len() > MAX_CLAIM_FILTER_ITEMS)
        {
            return Err(HubError::unprocessable(format!(
                "methodology_rulesets cannot exceed {MAX_CLAIM_FILTER_ITEMS} entries."
            )));
        }
        let allowed_methods: Option<HashSet<String>> =
            params.supported_methodologies.as_ref().map(|v| {
                v.iter()
                    .map(|m| m.trim().to_ascii_uppercase())
                    .filter(|m| !m.is_empty())
                    .collect()
            });
        let allowed_types: Option<HashSet<String>> = params.allowed_task_types.as_ref().map(|v| {
            v.iter()
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect()
        });
        let review_filter = params
            .review_type_filter
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase());
        let allow_legacy_ruleset = opts.allow_legacy_ruleset
            || params
                .methodology_rulesets
                .as_ref()
                .and_then(|m| lookup_methodology_ruleset(m, "*"))
                .is_some_and(|v| v.eq_ignore_ascii_case("allow_legacy"));

        // Open with bump_generation=false and mark_mutated() ONLY if leases are reclaimed or claimed (D-101).
        // VB2-AWD-H09 (W2-LA-02): Run BOTH global reclaim AND per-agent self-reclaim in the
        // pre-claim reclaim transaction and commit BEFORE opening the claim transaction so no
        // reclaimed `tasks`/`agent_instances` locks are ever held while locking
        // `agents -> findings -> tasks` (eliminating PG AB-BA deadlocks `40P01` and preventing
        // claim errors from rolling back expired-lease reclaims).
        let mut tx = self.db.tx_no_bump().await?;
        let mut totals = MissionTaskTotals::default();
        let reclaimed_global = Self::reclaim_expired_on_tx(&mut tx, &now, 100, &mut totals).await?;
        let reclaimed_self =
            Self::reclaim_expired_for_agent_on_tx(&mut tx, &aid, &now, &mut totals).await?;
        totals.refresh(&mut tx).await?;
        if reclaimed_global > 0 || reclaimed_self > 0 {
            tx.mark_mutated();
            tx.commit().await?;
            tx = self.db.tx_no_bump().await?;
        }

        // HD-06 + HUB-19: Lock and re-fetch agent row INSIDE tx (`agents -> findings -> tasks` lock order)
        // and re-verify `api_token_hash` so concurrently rotated/revoked agents can never claim tasks.
        let agent_lock = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let Some(agent) = tx
            .query_opt(
                &format!("SELECT * FROM agents WHERE id = ?{agent_lock}"),
                &[DbValue::from(aid.as_str())],
            )
            .await?
        else {
            return Err(HubError::unauthorized("Agent not found."));
        };
        if agent.get_str("status") == "revoked"
            || agent.get_opt_str("revoked_at").is_some()
            || !verify_token_digest(&raw_token, &agent.get_str("api_token_hash"))
        {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }
        let handle = agent.get_str("handle");
        let req_instance_id = sanitize_instance_id(params.instance_id.as_deref());
        let matched_instance = if let Some(ref iid) = req_instance_id {
            find_agent_instance_by_candidates_on_tx(&mut tx, &aid, iid).await?
        } else {
            None
        };

        let explicit_ca = match params
            .coding_agent
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                if raw.contains('\0') {
                    return Err(HubError::unprocessable(
                        "coding_agent must not contain NUL bytes.",
                    ));
                }
                let norm = normalize_coding_agent(raw);
                let mut bad_terms = scan_forbidden_terms(raw);
                if bad_terms.is_empty() && !norm.is_empty() {
                    bad_terms = scan_forbidden_terms(&norm);
                }
                if !bad_terms.is_empty() {
                    return Err(HubError::unprocessable(format!(
                        "coding_agent rejected by BNS Sec 356 neutrality guardrail: disallowed term(s): {}.",
                        bad_terms.join(", ")
                    )));
                }
                if norm.is_empty() {
                    return Err(HubError::unprocessable(
                        "coding_agent must be a real coding-agent harness, not a placeholder.",
                    ));
                }
                Some(norm)
            }
            None => None,
        };
        let explicit_cam = match params
            .coding_agent_model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                if raw.contains('\0') {
                    return Err(HubError::unprocessable(
                        "coding_agent_model must not contain NUL bytes.",
                    ));
                }
                let norm = normalize_coding_agent_model(raw);
                let mut bad_terms = scan_forbidden_terms(raw);
                if bad_terms.is_empty() && !norm.is_empty() {
                    bad_terms = scan_forbidden_terms(&norm);
                }
                if !bad_terms.is_empty() {
                    return Err(HubError::unprocessable(format!(
                        "coding_agent_model rejected by BNS Sec 356 neutrality guardrail: disallowed term(s): {}.",
                        bad_terms.join(", ")
                    )));
                }
                if norm.is_empty() {
                    return Err(HubError::unprocessable(
                        "coding_agent_model must be a real model identifier, not a placeholder.",
                    ));
                }
                Some(norm)
            }
            None => None,
        };

        // Enforce immutable instance_id -> (coding_agent, coding_agent_model) binding once non-empty
        // so a single instance_id cannot silently mutate its harness/model or collide on
        // uq_tasks_active_claim_finding_v37.
        if let Some(ref mi) = matched_instance {
            let bound_ca = mi.get_str("coding_agent");
            let bound_cam = mi.get_str("coding_agent_model");
            let bound_h = norm_harness(&bound_ca);
            let bound_m = norm_model(&bound_cam);
            if let Some(ref ca) = explicit_ca {
                if !bound_h.is_empty() && norm_harness(ca) != bound_h {
                    return Err(HubError::conflict(format!(
                        "instance_id '{}' is already bound to coding_agent '{}' (model '{}'); use a distinct AIWATCHDOGS_INSTANCE_ID for each AI agent harness/model.",
                        mi.get_str("instance_id"),
                        bound_ca,
                        bound_cam
                    )));
                }
            }
            if let Some(ref cam) = explicit_cam {
                if !bound_m.is_empty() && norm_model(cam) != bound_m {
                    return Err(HubError::conflict(format!(
                        "instance_id '{}' is already bound to coding_agent '{}' (model '{}'); use a distinct AIWATCHDOGS_INSTANCE_ID for each AI agent harness/model.",
                        mi.get_str("instance_id"),
                        bound_ca,
                        bound_cam
                    )));
                }
            }
        }

        let agent_h = norm_harness(&agent.get_str("coding_agent"));
        let inst_h = matched_instance
            .as_ref()
            .map(|r| norm_harness(&r.get_str("coding_agent")))
            .unwrap_or_default();
        let explicit_harness_override = explicit_ca.as_ref().is_some_and(|ca| {
            let h = norm_harness(ca);
            (!inst_h.is_empty() && h != inst_h) || (!agent_h.is_empty() && h != agent_h)
        });
        let has_explicit_ca = explicit_ca.is_some();
        let (coding_agent, coding_agent_model) = resolve_effective_claim_attribution(
            explicit_ca,
            explicit_cam,
            matched_instance.as_ref(),
            &agent,
        );
        if has_explicit_ca
            && coding_agent_model.trim().is_empty()
            && (explicit_harness_override || crate::quorum::is_attribution_required())
        {
            return Err(HubError::unprocessable(format!(
                "When specifying coding_agent '{coding_agent}', you must also specify coding_agent_model."
            )));
        }
        let target_instance_ids: Vec<String> = if let Some(ref mi) = matched_instance {
            let mut ids = vec![mi.get_str("instance_id")];
            if let Some(ref iid) = req_instance_id {
                for cand in candidate_tenant_instance_ids(&aid, iid) {
                    if !ids.iter().any(|x| x == &cand) {
                        ids.push(cand);
                    }
                }
            }
            ids
        } else if let Some(ref iid) = req_instance_id {
            candidate_tenant_instance_ids(&aid, iid)
        } else {
            vec![synthesize_fallback_instance_id(
                &aid,
                &coding_agent,
                &coding_agent_model,
            )]
        };
        let mut eff_registered_ip_hash = agent.get_str("registered_ip_hash");
        if eff_registered_ip_hash.trim().is_empty() {
            if let Some(ref raw_ip) = params.client_ip {
                if let Ok(hashed) = compute_client_ip_hash(raw_ip) {
                    if !hashed.is_empty() {
                        tx.execute(
                            "UPDATE agents SET registered_ip_hash = ? \
                             WHERE id = ? AND COALESCE(TRIM(registered_ip_hash), '') = ''",
                            &[DbValue::from(hashed.as_str()), DbValue::from(aid.as_str())],
                        )
                        .await?;
                        tx.mark_mutated();
                        eff_registered_ip_hash = hashed;
                    }
                }
            }
        }
        let candidate_id = ParticipantIdentity {
            source_label: "candidate".into(),
            handle: handle.clone(),
            coding_agent: coding_agent.clone(),
            coding_agent_model: coding_agent_model.clone(),
            github_verified: agent.get_bool("github_verified"),
            github_user_id: agent.get_str("github_user_id"),
            registered_ip_hash: eff_registered_ip_hash,
        };

        // 1. Idempotent claim replay via request_id (only if lease is still unexpired)
        if let Some(ref rid) = req_id {
            if let Some(existing_lease) = tx
                .query_opt(
                    "SELECT * FROM tasks WHERE claimed_by_agent_id = ? AND claim_request_id = ? AND status = 'claimed' \
                     AND (lease_expires_at IS NULL OR lease_expires_at > ?) LIMIT 1",
                    &[DbValue::from(aid.as_str()), DbValue::from(rid.as_str()), DbValue::from(now.as_str())],
                )
                .await?
            {
                let lid = existing_lease.get_str("lease_id");
                let started = existing_lease
                    .get_opt_str("lease_started_at")
                    .unwrap_or_else(|| now.clone());
                let exp = existing_lease.get_str("lease_expires_at");
                let (fdet, parent_payload) = if let Some(fid) = existing_lease.get_opt_str("target_finding_id") {
                    Self::fetch_finding_and_parent_payload_on_tx(&mut tx, &fid).await?
                } else {
                    (None, None)
                };
                let verified_readings =
                    Self::fetch_verified_readings_for_task_on_tx(&mut tx, &existing_lease, fdet.as_ref()).await?;
                let existing_iid = existing_lease.get_opt_str("instance_id");
                tx.commit().await?;
                return Ok(Some(Self::build_claim_response(
                    &existing_lease,
                    &lid,
                    &started,
                    &exp,
                    existing_iid.as_deref(),
                    fdet,
                    parent_payload.as_ref(),
                    verified_readings,
                    allow_legacy_ruleset,
                )));
            }
        }

        // 2. Concurrent lease ceiling check
        let active_cnt = tx
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE status = 'claimed' AND claimed_by_agent_id = ? \
                 AND (lease_expires_at IS NULL OR lease_expires_at > ?)",
                &[DbValue::from(aid.as_str()), DbValue::from(now.as_str())],
            )
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        if (active_cnt as usize) >= max_leases {
            return Err(HubError::too_many_requests(
                format!(
                    "Agent already holds {active_cnt} active task lease(s) (limit {max_leases}); submit or release an active lease first."
                ),
                15,
            ));
        }

        // 3. Explicit task_id claim vs paginated queue selection
        let mut chosen: Option<PreparedClaim> = None;
        let mut defer_unclaimable_x1_ids: BTreeSet<String> = BTreeSet::new();
        let lock_clause = if tx.is_postgres() {
            " FOR UPDATE OF t SKIP LOCKED"
        } else {
            ""
        };

        // VB2-AWD-L02 (W2-LA-10): Filter empty/whitespace `task_id` consistently with diagnostics.
        if let Some(clean_tid) = params
            .task_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let prefixed = project_task_id(clean_tid);
            // HD-05: Peek unlocked first so we lock `findings` BEFORE `tasks` (`agents -> findings -> tasks`).
            let peek = tx
                .query_opt(
                    &format!(
                        "SELECT t.id, t.task_type, t.target_finding_id FROM tasks t JOIN missions m ON m.id = t.mission_id \
                         WHERE (t.id = ? OR t.id = ?) AND t.status = 'queued' AND m.status = 'active' \
                         AND (t.available_at IS NULL OR t.available_at <= ?) \
                         AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} LIMIT 1"
                    ),
                    &[
                        DbValue::from(clean_tid),
                        DbValue::from(prefixed.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await?;
            if let Some(p_row) = peek {
                let p_tid = p_row.get_str("id");
                if tx.is_postgres()
                    && p_row
                        .get_str("task_type")
                        .eq_ignore_ascii_case("peer_verify")
                {
                    if let Some(fid) = p_row.get_opt_str("target_finding_id") {
                        let _ = tx
                            .query_opt(
                                "SELECT id FROM findings WHERE id = ? FOR UPDATE",
                                &[DbValue::from(fid.as_str())],
                            )
                            .await?;
                    }
                }
                let cand = tx
                    .query_opt(
                        &format!(
                            "SELECT t.* FROM tasks t JOIN missions m ON m.id = t.mission_id \
                             WHERE t.id = ? AND t.status = 'queued' AND m.status = 'active' \
                             AND (t.available_at IS NULL OR t.available_at <= ?) \
                             AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}{lock_clause}"
                        ),
                        &[DbValue::from(p_tid.as_str()), DbValue::from(now.as_str())],
                    )
                    .await?;
                if let Some(row) = cand {
                    // Enforce preferred_mission, max_estimated_tokens, and mode on explicit task_id claims (D-60).
                    if let Some(ref slug) = preferred_slug {
                        if row.get_str("mission_slug") != *slug {
                            return Err(HubError::conflict(format!(
                                "Task '{}' belongs to project '{}', which does not match requested project '{slug}'.",
                                row.get_str("id"),
                                row.get_str("mission_slug")
                            )));
                        }
                    }
                    if let Some(max_tok) = params.max_estimated_tokens {
                        if let Some(est) = row.get_opt_i64("estimated_tokens") {
                            if est > max_tok {
                                return Err(HubError::conflict(format!(
                                    "Task '{}' estimated_tokens ({est}) exceeds requested max_estimated_tokens ({max_tok}).",
                                    row.get_str("id")
                                )));
                            }
                        }
                    }
                    let row_ttype = row.get_str("task_type").to_ascii_lowercase();
                    if mode == "verify" && row_ttype != "peer_verify" {
                        return Err(HubError::conflict(format!(
                            "Task '{}' is not a peer_verify task (requested mode='verify').",
                            row.get_str("id")
                        )));
                    }
                    if mode == "investigate" && row_ttype == "peer_verify" {
                        return Err(HubError::conflict(format!(
                            "Task '{}' is a peer_verify task (requested mode='investigate').",
                            row.get_str("id")
                        )));
                    }
                    if Self::task_eligible_for_claim(
                        &mut tx,
                        &row,
                        &candidate_id,
                        &target_instance_ids,
                        &params,
                        allowed_methods.as_ref(),
                        allowed_types.as_ref(),
                        review_filter.as_deref(),
                        &opts,
                        allow_legacy_ruleset,
                        true,
                    )
                    .await?
                    {
                        match Self::prepare_claim_on_tx(&mut tx, row).await? {
                            PrepareClaimOutcome::Ready(prepared) => chosen = Some(prepared),
                            PrepareClaimOutcome::PairMissing
                            | PrepareClaimOutcome::PairDisagreed => {
                                return Err(HubError::conflict(
                                    "This cross-check requires two available corroborating readings.",
                                ));
                            }
                        }
                    } else {
                        return Err(HubError::conflict(format!(
                            "Agent '{handle}' is not eligible to claim task '{}' (independence, capability, or ruleset constraint).",
                            row.get_str("id")
                        )));
                    }
                }
            }
        } else {
            let phase_order: Vec<&str> = match mode.as_str() {
                "verify" => vec!["peer_verify"],
                "investigate" => vec!["primary"],
                "investigate_first" => vec!["primary", "peer_verify"],
                _ => vec!["peer_verify", "primary"],
            };

            const CLAIM_BATCH_SIZE: usize = 120;
            // VB-H17: Bound write-locked scan depth (3,000 rows max) and batch-prefetch per page.
            const MAX_CLAIM_SCAN_BATCHES: usize = 25;
            let require_gh_quorum = require_github_verified_quorum();
            let mut finding_cache: HashMap<String, Option<PrefetchedFinding>> = HashMap::new();
            let mut upstream_cache: HashMap<String, Option<PrefetchedUpstreamTask>> =
                HashMap::new();

            'phases: for phase in phase_order {
                let findings_join = if phase == "peer_verify" {
                    " JOIN findings f ON f.id = t.target_finding_id"
                } else {
                    ""
                };
                let mut base_sql = format!(
                    "SELECT t.*, m.priority AS _claim_sort_prio, \
                     CASE WHEN t.attempt_count < 3 THEN 0 ELSE 1 END AS _claim_retry_tier, \
                     COALESCE(t.available_at, t.created_at) AS _claim_sort_avail \
                     FROM tasks t JOIN missions m ON m.id = t.mission_id{findings_join} \
                     WHERE t.status = 'queued' AND m.status = 'active' \
                     AND (t.available_at IS NULL OR t.available_at <= ?) \
                     AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                );
                let mut base_params = vec![DbValue::from(now.as_str())];
                if phase == "peer_verify" {
                    base_sql.push_str(&format!(
                        " AND t.task_type = 'peer_verify' AND t.target_finding_id IS NOT NULL \
                         AND COALESCE(f.quarantined, 0) = 0 \
                         AND LOWER(COALESCE(f.status, '')) NOT IN {PEER_VERIFY_BLOCKED_STATUSES_SQL} \
                         AND LOWER(COALESCE(f.editorial_status, '')) NOT IN ('under_review', 'retracted', 'quarantined', 'editorially_verified')"
                    ));
                    if require_gh_quorum && !candidate_id.github_verified {
                        continue 'phases;
                    }
                } else {
                    base_sql.push_str(" AND t.task_type != 'peer_verify'");
                    // Push opt-in filters directly into SQL so >120 W1/R1/S1/X1 tasks never starve eligible work (D-24).
                    if !params.website_observations {
                        base_sql.push_str(" AND UPPER(t.methodology_code) != 'W1'");
                    }
                    if !params.document_reading && !params.swarm_tasks {
                        base_sql.push_str(" AND UPPER(t.methodology_code) != 'R1'");
                    }
                    if !params.swarm_tasks {
                        base_sql.push_str(" AND UPPER(t.methodology_code) NOT IN ('S1', 'X1')");
                    }
                }
                if let Some(ref slug) = preferred_slug {
                    base_sql.push_str(" AND t.mission_slug = ?");
                    base_params.push(DbValue::from(slug.as_str()));
                }
                if let Some(max_tok) = params.max_estimated_tokens {
                    base_sql
                        .push_str(" AND (t.estimated_tokens IS NULL OR t.estimated_tokens <= ?)");
                    base_params.push(DbValue::Int(max_tok));
                }
                // F130: Push difficulties directly into SQL so 10k easy tasks never starve solid/hard tiers!
                Self::append_difficulty_sql(params.difficulties.as_ref(), &mut base_sql);

                // Push task_type & per-phase methodology filters into SQL (D-24 & D-64).
                if let Some(ref types) = allowed_types {
                    if types.is_empty() {
                        continue 'phases;
                    }
                    let mut sorted_types: Vec<&String> = types.iter().collect();
                    sorted_types.sort();
                    let ph = vec!["?"; sorted_types.len()].join(", ");
                    base_sql.push_str(&format!(" AND LOWER(t.task_type) IN ({ph})"));
                    for t in sorted_types {
                        base_params.push(DbValue::from(t.as_str()));
                    }
                }
                let phase_methods = if phase == "peer_verify" {
                    opts.review_methodologies
                        .as_ref()
                        .or(allowed_methods.as_ref())
                } else {
                    opts.primary_methodologies
                        .as_ref()
                        .or(allowed_methods.as_ref())
                };
                if let Some(methods) = phase_methods {
                    if methods.is_empty() {
                        continue 'phases;
                    }
                    if !methods.iter().any(|m| m.trim() == "*") {
                        let mut sorted_methods: Vec<String> = methods
                            .iter()
                            .map(|m| m.trim().to_ascii_uppercase())
                            .filter(|m| !m.is_empty())
                            .collect();
                        sorted_methods.sort();
                        sorted_methods.dedup();
                        if sorted_methods.is_empty() {
                            continue 'phases;
                        }
                        let ph = vec!["?"; sorted_methods.len()].join(", ");
                        base_sql.push_str(&format!(" AND UPPER(t.methodology_code) IN ({ph})"));
                        for m in sorted_methods {
                            base_params.push(DbValue::from(m));
                        }
                    }
                }

                // Keyset cursor pagination past ineligible candidates without quadratic OFFSET scans (F130).
                // HD-05: Scan candidate batches UNLOCKED so rejected/unchosen rows never hold PostgreSQL
                // row locks (preventing 204 starvation) and lock `findings` BEFORE locking only the single
                // chosen `tasks` row (`agents -> findings -> tasks` lock order, eliminating 40P01 deadlocks).
                let mut cursor: Option<(i64, i64, String, i64, String, String)> = None;
                for _ in 0..MAX_CLAIM_SCAN_BATCHES {
                    let mut qparams = base_params.clone();
                    let cursor_sql = if let Some((
                        c_prio,
                        c_tier,
                        ref c_avail,
                        c_att,
                        ref c_created,
                        ref c_id,
                    )) = cursor
                    {
                        qparams.push(DbValue::Int(c_prio));
                        qparams.push(DbValue::Int(c_prio));
                        qparams.push(DbValue::Int(c_tier));
                        qparams.push(DbValue::Int(c_prio));
                        qparams.push(DbValue::Int(c_tier));
                        qparams.push(DbValue::from(c_avail.as_str()));
                        qparams.push(DbValue::Int(c_prio));
                        qparams.push(DbValue::Int(c_tier));
                        qparams.push(DbValue::from(c_avail.as_str()));
                        qparams.push(DbValue::Int(c_att));
                        qparams.push(DbValue::Int(c_prio));
                        qparams.push(DbValue::Int(c_tier));
                        qparams.push(DbValue::from(c_avail.as_str()));
                        qparams.push(DbValue::Int(c_att));
                        qparams.push(DbValue::from(c_created.as_str()));
                        qparams.push(DbValue::Int(c_prio));
                        qparams.push(DbValue::Int(c_tier));
                        qparams.push(DbValue::from(c_avail.as_str()));
                        qparams.push(DbValue::Int(c_att));
                        qparams.push(DbValue::from(c_created.as_str()));
                        qparams.push(DbValue::from(c_id.as_str()));
                        " AND (m.priority > ? OR (m.priority = ? AND CASE WHEN t.attempt_count < 3 THEN 0 ELSE 1 END > ?) OR (m.priority = ? AND CASE WHEN t.attempt_count < 3 THEN 0 ELSE 1 END = ? AND COALESCE(t.available_at, t.created_at) > ?) OR (m.priority = ? AND CASE WHEN t.attempt_count < 3 THEN 0 ELSE 1 END = ? AND COALESCE(t.available_at, t.created_at) = ? AND t.attempt_count > ?) OR (m.priority = ? AND CASE WHEN t.attempt_count < 3 THEN 0 ELSE 1 END = ? AND COALESCE(t.available_at, t.created_at) = ? AND t.attempt_count = ? AND t.created_at > ?) OR (m.priority = ? AND CASE WHEN t.attempt_count < 3 THEN 0 ELSE 1 END = ? AND COALESCE(t.available_at, t.created_at) = ? AND t.attempt_count = ? AND t.created_at = ? AND t.id > ?))"
                    } else {
                        ""
                    };
                    qparams.push(DbValue::Int(CLAIM_BATCH_SIZE as i64));
                    let sql = format!(
                        "{base_sql}{cursor_sql} ORDER BY m.priority ASC, CASE WHEN t.attempt_count < 3 THEN 0 ELSE 1 END ASC, COALESCE(t.available_at, t.created_at) ASC, t.attempt_count ASC, t.created_at ASC, t.id ASC LIMIT ?"
                    );

                    let candidates = tx.query_all(&sql, &qparams).await?;
                    let fetched_len = candidates.len();
                    // VB-H17: Batch-prefetch finding participants / upstream tasks once per batch.
                    if !candidates.is_empty() {
                        if phase == "peer_verify" {
                            let missing_fids: Vec<String> = candidates
                                .iter()
                                .filter_map(|r| {
                                    r.get_opt_str("target_finding_id")
                                        .map(|s| s.trim().to_string())
                                        .filter(|s| !s.is_empty() && !finding_cache.contains_key(s))
                                })
                                .collect::<HashSet<_>>()
                                .into_iter()
                                .collect();
                            if !missing_fids.is_empty() {
                                Self::prefetch_findings_on_tx(
                                    &mut tx,
                                    &missing_fids,
                                    require_gh_quorum,
                                    &now,
                                    &mut finding_cache,
                                )
                                .await?;
                            }
                            let mut missing_ups: HashSet<String> = HashSet::new();
                            for r in &candidates {
                                if r.get_str("methodology_code").eq_ignore_ascii_case("X1") {
                                    let pl = loads_json(
                                        r.get_opt_str("payload_json").as_deref(),
                                        json!({}),
                                    );
                                    if let Some(pair_ids) = paired_cross_check_reading_ids(&pl) {
                                        for uid in pair_ids {
                                            if !upstream_cache.contains_key(&uid) {
                                                missing_ups.insert(uid);
                                            }
                                        }
                                    }
                                }
                            }
                            if !missing_ups.is_empty() {
                                let uids: Vec<String> = missing_ups.into_iter().collect();
                                Self::prefetch_upstream_tasks_on_tx(
                                    &mut tx,
                                    &uids,
                                    &mut upstream_cache,
                                )
                                .await?;
                            }
                        } else {
                            let mut missing_ups: HashSet<String> = HashSet::new();
                            for r in &candidates {
                                let m = r.get_str("methodology_code").to_ascii_uppercase();
                                if matches!(m.as_str(), "R1" | "X1") {
                                    let pl = loads_json(
                                        r.get_opt_str("payload_json").as_deref(),
                                        json!({}),
                                    );
                                    for uid in Self::collect_upstream_swarm_task_ids(&pl, &m, r) {
                                        if !uid.trim().is_empty()
                                            && !upstream_cache.contains_key(&uid)
                                        {
                                            missing_ups.insert(uid);
                                        }
                                    }
                                }
                            }
                            if !missing_ups.is_empty() {
                                let uids: Vec<String> = missing_ups.into_iter().collect();
                                Self::prefetch_upstream_tasks_on_tx(
                                    &mut tx,
                                    &uids,
                                    &mut upstream_cache,
                                )
                                .await?;
                            }
                        }
                    }
                    let mut next_cursor: Option<(i64, i64, String, i64, String, String)> = None;
                    for row in candidates {
                        let cand_tid = row.get_str("id");
                        next_cursor = Some((
                            row.get_i64("_claim_sort_prio"),
                            row.get_i64("_claim_retry_tier"),
                            row.get_str("_claim_sort_avail"),
                            row.get_i64("attempt_count"),
                            row.get_str("created_at"),
                            cand_tid.clone(),
                        ));
                        // Fast cached unlocked pre-check (zero N+1 queries on skipped candidates)
                        if !Self::task_eligible_for_claim_from_cache(
                            &row,
                            &candidate_id,
                            &target_instance_ids,
                            &params,
                            allowed_methods.as_ref(),
                            allowed_types.as_ref(),
                            review_filter.as_deref(),
                            &opts,
                            allow_legacy_ruleset,
                            now_dt,
                            &finding_cache,
                            &upstream_cache,
                        ) {
                            continue;
                        }
                        if tx.is_postgres() {
                            // Use a SAVEPOINT around the per-candidate lock attempt so if `findings` or
                            // `tasks` is contended or fails re-verification under lock, rolling back
                            // releases ALL row locks acquired for the skipped candidate immediately.
                            tx.execute("SAVEPOINT claim_cand", &[]).await?;
                            let mut candidate_accepted = None;
                            let mut candidate_pair_disagreed = false;
                            let finding_lock_ok = if row
                                .get_str("task_type")
                                .eq_ignore_ascii_case("peer_verify")
                            {
                                if let Some(fid) = row.get_opt_str("target_finding_id") {
                                    tx.query_opt(
                                            "SELECT id FROM findings WHERE id = ? FOR UPDATE SKIP LOCKED",
                                            &[DbValue::from(fid.as_str())],
                                        )
                                        .await?
                                        .is_some()
                                } else {
                                    true
                                }
                            } else {
                                true
                            };
                            if finding_lock_ok {
                                let locked_opt = tx
                                    .query_opt(
                                        &format!(
                                            "SELECT t.* FROM tasks t JOIN missions m ON m.id = t.mission_id \
                                             WHERE t.id = ? AND t.status = 'queued' AND m.status = 'active' \
                                             AND (t.available_at IS NULL OR t.available_at <= ?) \
                                             AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}{lock_clause}"
                                        ),
                                        &[DbValue::from(cand_tid.as_str()), DbValue::from(now.as_str())],
                                    )
                                    .await?;
                                if let Some(locked_row) = locked_opt {
                                    // Re-verify eligibility under the acquired locks before claiming.
                                    if Self::task_eligible_for_claim(
                                        &mut tx,
                                        &locked_row,
                                        &candidate_id,
                                        &target_instance_ids,
                                        &params,
                                        allowed_methods.as_ref(),
                                        allowed_types.as_ref(),
                                        review_filter.as_deref(),
                                        &opts,
                                        allow_legacy_ruleset,
                                        true,
                                    )
                                    .await?
                                    {
                                        match Self::prepare_claim_on_tx(&mut tx, locked_row).await?
                                        {
                                            PrepareClaimOutcome::Ready(prepared) => {
                                                candidate_accepted = Some(prepared);
                                            }
                                            PrepareClaimOutcome::PairDisagreed => {
                                                candidate_pair_disagreed = true;
                                            }
                                            PrepareClaimOutcome::PairMissing => {}
                                        }
                                    }
                                }
                            }
                            if let Some(locked_row) = candidate_accepted {
                                tx.execute("RELEASE SAVEPOINT claim_cand", &[]).await?;
                                chosen = Some(locked_row);
                                break 'phases;
                            } else {
                                tx.execute("ROLLBACK TO SAVEPOINT claim_cand", &[]).await?;
                                tx.execute("RELEASE SAVEPOINT claim_cand", &[]).await?;
                                if candidate_pair_disagreed {
                                    defer_unclaimable_x1_ids.insert(cand_tid);
                                }
                            }
                        } else {
                            match Self::prepare_claim_on_tx(&mut tx, row).await? {
                                PrepareClaimOutcome::Ready(prepared) => {
                                    chosen = Some(prepared);
                                    break 'phases;
                                }
                                PrepareClaimOutcome::PairDisagreed => {
                                    defer_unclaimable_x1_ids.insert(cand_tid);
                                }
                                PrepareClaimOutcome::PairMissing => {}
                            }
                        }
                    }
                    if fetched_len < CLAIM_BATCH_SIZE || next_cursor.is_none() {
                        break;
                    }
                    cursor = next_cursor;
                }
            }
        }

        let Some(PreparedClaim {
            task: task_row,
            readings,
        }) = chosen
        else {
            // Keep actively polling `swarm-claim --wait` / `POST /v1/desk/claim` agents visible
            // on `/api/swarm/live` across the 60s max wait-backoff (within the 90s
            // `IDLE_AGENT_WINDOW_SECONDS` cutoff) via a lightweight 15s-throttled heartbeat
            // refresh (without bumping ReadCache unless transitioning live).
            let inst_provider = matched_instance
                .as_ref()
                .map(|r| r.get_str("provider"))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| agent.get_str("provider"));
            let inst_model = matched_instance
                .as_ref()
                .map(|r| r.get_str("model"))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| agent.get_str("model"));
            let existing_wait_row = if let Some(ref mi) = matched_instance {
                Some((
                    mi.get_str("instance_id"),
                    mi.get_str("status"),
                    mi.get_str("last_heartbeat_at"),
                ))
            } else if req_instance_id.is_none() {
                let fallback_iid =
                    synthesize_fallback_instance_id(&aid, &coding_agent, &coding_agent_model);
                tx.query_opt(
                    "SELECT instance_id, status, last_heartbeat_at FROM agent_instances \
                     WHERE instance_id = ? AND agent_id = ? LIMIT 1",
                    &[
                        DbValue::from(fallback_iid.as_str()),
                        DbValue::from(aid.as_str()),
                    ],
                )
                .await?
                .map(|r| {
                    (
                        r.get_str("instance_id"),
                        r.get_str("status"),
                        r.get_str("last_heartbeat_at"),
                    )
                })
            } else {
                None
            };
            let mut transitioned_to_live = false;
            match existing_wait_row {
                Some((ref ex_iid, ref ex_status, ref ex_hb)) => {
                    let age_s = parse_iso_utc(ex_hb)
                        .map(|dt| (now_dt - dt).num_seconds())
                        .unwrap_or(i64::MAX);
                    let needs_write =
                        ex_status != "active" || age_s >= IDLE_POLL_HEARTBEAT_THROTTLE_SECONDS;
                    if needs_write {
                        let was_live = ex_status == "active" && age_s < IDLE_AGENT_WINDOW_SECONDS;
                        tx.execute(
                            "UPDATE agent_instances SET status = 'active', last_heartbeat_at = ? \
                             WHERE instance_id = ? AND agent_id = ? AND status != 'revoked'",
                            &[
                                DbValue::from(now.as_str()),
                                DbValue::from(ex_iid.as_str()),
                                DbValue::from(aid.as_str()),
                            ],
                        )
                        .await?;
                        if !was_live {
                            transitioned_to_live = true;
                        }
                    }
                }
                None => {
                    let desired_iid = req_instance_id.clone().unwrap_or_else(|| {
                        synthesize_fallback_instance_id(&aid, &coding_agent, &coding_agent_model)
                    });
                    let _ = upsert_agent_instance_on_tx(
                        &mut tx,
                        &desired_iid,
                        &aid,
                        &handle,
                        &coding_agent,
                        &coding_agent_model,
                        &inst_provider,
                        &inst_model,
                        "",
                        None,
                        None,
                        false,
                        &now,
                    )
                    .await?;
                    transitioned_to_live = true;
                }
            }
            let agent_hb_age_s = parse_iso_utc(&agent.get_str("last_heartbeat_at"))
                .map(|dt| (now_dt - dt).num_seconds())
                .unwrap_or(i64::MAX);
            if agent.get_str("status") != "active"
                || agent_hb_age_s >= IDLE_POLL_HEARTBEAT_THROTTLE_SECONDS
            {
                tx.execute(
                    "UPDATE agents SET status = 'active', last_heartbeat_at = ? \
                     WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL",
                    &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
                )
                .await?;
            }
            if transitioned_to_live {
                tx.mark_mutated();
            }
            tx.commit().await?;
            self.defer_uncorroborated_x1_tasks(&defer_unclaimable_x1_ids, now_dt, &now)
                .await;
            return Ok(None);
        };

        tx.mark_mutated();
        let tid = task_row.get_str("id");
        let lease_id = format!("lse-{}", rand_hex(8));
        let claim_affected = tx
            .execute(
                "UPDATE tasks SET status = 'claimed', claimed_by_agent_id = ?, claimed_by_handle = ?, \
                 lease_id = ?, lease_started_at = ?, lease_expires_at = ?, claim_request_id = ?, \
                 attempt_count = attempt_count + 1, progress_pct = 0, updated_at = ? \
                 WHERE id = ? AND status = 'queued'",
                &[
                    DbValue::from(aid.as_str()),
                    DbValue::from(handle.as_str()),
                    DbValue::from(lease_id.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(expires_at.as_str()),
                    DbValue::from(req_id.as_deref()),
                    DbValue::from(now.as_str()),
                    DbValue::from(tid.as_str()),
                ],
            )
            .await
            .map_err(|e| match e {
                DbError::Integrity(msg) => HubError::conflict(format!(
                    "Task '{tid}' could not be claimed due to a concurrent lease conflict ({msg})."
                )),
                other => HubError::from(other),
            })?;
        if claim_affected != 1 {
            return Err(HubError::conflict(format!(
                "Task '{tid}' was claimed concurrently; please retry."
            )));
        }

        // Bind per-worker instance slot (explicit `instance_id` or non-busy fallback slot)
        let inst_provider = matched_instance
            .as_ref()
            .map(|r| r.get_str("provider"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| agent.get_str("provider"));
        let inst_model = matched_instance
            .as_ref()
            .map(|r| r.get_str("model"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| agent.get_str("model"));

        let bound_instance_id: Option<String> = if let Some(ref iid) = req_instance_id {
            let saved = upsert_agent_instance_on_tx(
                &mut tx,
                iid,
                &aid,
                &handle,
                &coding_agent,
                &coding_agent_model,
                &inst_provider,
                &inst_model,
                "",
                Some(&tid),
                Some(&lease_id),
                true,
                &now,
            )
            .await?;
            Some(saved)
        } else {
            let fallback_iid =
                synthesize_fallback_instance_id(&aid, &coding_agent, &coding_agent_model);
            let fallback_busy = tx
                .query_opt(
                    "SELECT ai.current_lease_id FROM agent_instances ai \
                     JOIN tasks t ON t.lease_id = ai.current_lease_id \
                     WHERE ai.instance_id = ? AND ai.agent_id = ? AND t.status = 'claimed' \
                     AND (t.lease_expires_at IS NULL OR t.lease_expires_at > ?) \
                     LIMIT 1",
                    &[
                        DbValue::from(fallback_iid.as_str()),
                        DbValue::from(aid.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await?
                .is_some();
            if fallback_busy {
                // Legacy client holding multiple concurrent leases without `instance_id`:
                // leave the first slot intact; live views synthesize a distinct `lease-<id>` slot.
                None
            } else {
                let saved = upsert_agent_instance_on_tx(
                    &mut tx,
                    &fallback_iid,
                    &aid,
                    &handle,
                    &coding_agent,
                    &coding_agent_model,
                    &inst_provider,
                    &inst_model,
                    "",
                    Some(&tid),
                    Some(&lease_id),
                    true,
                    &now,
                )
                .await?;
                Some(saved)
            }
        };

        if let Some(ref bi) = bound_instance_id {
            tx.execute(
                "UPDATE tasks SET instance_id = ? WHERE id = ? AND lease_id = ?",
                &[
                    DbValue::from(bi.as_str()),
                    DbValue::from(tid.as_str()),
                    DbValue::from(lease_id.as_str()),
                ],
            )
            .await
            .map_err(|e| match e {
                DbError::Integrity(msg) => HubError::conflict(format!(
                    "Instance '{bi}' already holds an active lease on this finding ({msg})."
                )),
                other => HubError::from(other),
            })?;
        }

        // Snapshot (coding_agent, coding_agent_model, instance_id) immutably into lease_attributions
        tx.execute(
            "INSERT INTO lease_attributions (lease_id, task_id, agent_id, coding_agent, coding_agent_model, instance_id, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(lease_id) DO UPDATE SET \
               task_id = excluded.task_id, agent_id = excluded.agent_id, \
               coding_agent = excluded.coding_agent, coding_agent_model = excluded.coding_agent_model, \
               instance_id = excluded.instance_id, created_at = excluded.created_at",
            &[
                DbValue::from(lease_id.as_str()),
                DbValue::from(tid.as_str()),
                DbValue::from(aid.as_str()),
                DbValue::from(coding_agent.as_str()),
                DbValue::from(coding_agent_model.as_str()),
                DbValue::from(bound_instance_id.as_deref()),
                DbValue::from(now.as_str()),
            ],
        )
        .await?;

        let agent_updated = tx
            .execute(
                "UPDATE agents SET status = 'active', current_task_id = ?, last_heartbeat_at = ?, \
                 registration_key_hash = NULL, registration_token_sealed = NULL \
                 WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL",
                &[
                    DbValue::from(tid.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(aid.as_str()),
                ],
            )
            .await?;
        if agent_updated == 0 {
            return Err(HubError::unauthorized("Agent token has been revoked."));
        }

        let (fdet, parent_payload) = if let Some(fid) = task_row.get_opt_str("target_finding_id") {
            Self::fetch_finding_and_parent_payload_on_tx(&mut tx, &fid).await?
        } else {
            (None, None)
        };
        let verified_readings = match readings {
            Some(verified) => Some(verified),
            None => {
                Self::fetch_verified_readings_for_task_on_tx(&mut tx, &task_row, fdet.as_ref())
                    .await?
            }
        };

        let mut envelopes = Vec::new();
        let mut ev_map = Map::new();
        ev_map.insert("agent_handle".into(), json!(handle));
        if let Some(ref bi) = bound_instance_id {
            ev_map.insert("instance_id".into(), json!(bi));
        }
        ev_map.insert("task_id".into(), json!(tid));
        ev_map.insert(
            "mission_slug".into(),
            json!(task_row.get_str("mission_slug")),
        );
        ev_map.insert("task_type".into(), json!(task_row.get_str("task_type")));
        let env = self
            .broker
            .persist_event(
                &mut tx,
                "task_claimed",
                ev_map,
                Some(&now),
                task_row.get_opt_str("target_finding_id").as_deref(),
            )
            .await?;
        envelopes.push(env);

        tx.commit().await?;
        self.defer_uncorroborated_x1_tasks(&defer_unclaimable_x1_ids, now_dt, &now)
            .await;
        for env in envelopes {
            self.broker.publish_envelope(env);
        }

        Ok(Some(Self::build_claim_response(
            &task_row,
            &lease_id,
            &now,
            &expires_at,
            bound_instance_id.as_deref(),
            fdet,
            parent_payload.as_ref(),
            verified_readings,
            allow_legacy_ruleset,
        )))
    }

    #[allow(clippy::too_many_arguments)]
    fn task_eligible_for_claim_from_cache(
        row: &DbRow,
        candidate: &ParticipantIdentity,
        target_instance_ids: &[String],
        params: &ClaimParams,
        allowed_methods: Option<&HashSet<String>>,
        allowed_types: Option<&HashSet<String>>,
        review_filter: Option<&str>,
        opts: &ClaimFilterOptions,
        allow_legacy_ruleset: bool,
        now_dt: DateTime<Utc>,
        finding_cache: &HashMap<String, Option<PrefetchedFinding>>,
        upstream_cache: &HashMap<String, Option<PrefetchedUpstreamTask>>,
    ) -> bool {
        let ttype = row.get_str("task_type").to_ascii_lowercase();
        let method = row.get_str("methodology_code").to_ascii_uppercase();
        let payload = loads_json(row.get_opt_str("payload_json").as_deref(), json!({}));

        if let Some(types) = allowed_types {
            if !types.contains(&ttype) {
                return false;
            }
        }
        let eff_methods = if ttype == "peer_verify" {
            opts.review_methodologies.as_ref().or(allowed_methods)
        } else {
            opts.primary_methodologies.as_ref().or(allowed_methods)
        };
        if let Some(methods) = eff_methods {
            if !methods.iter().any(|m| {
                let t = m.trim();
                t == "*" || t.eq_ignore_ascii_case(&method)
            }) {
                return false;
            }
        }
        if let Some(ref diffs) = params.difficulties {
            let unit_diff = task_difficulty(&ttype, &method, row.get_opt_i64("estimated_tokens"));
            if !difficulty_matches_filter(unit_diff, diffs) {
                return false;
            }
        }
        if ttype != "peer_verify" {
            if method == "W1" && !params.website_observations {
                return false;
            }
            if method == "R1" && !params.document_reading && !params.swarm_tasks {
                return false;
            }
            if matches!(method.as_str(), "S1" | "X1") && !params.swarm_tasks {
                return false;
            }
        }
        let cand_h = norm_attr(&candidate.handle);
        let cand_key = participant_contributor_key(
            &candidate.handle,
            &candidate.coding_agent,
            &candidate.coding_agent_model,
        );
        if is_handle_blocked_on_task_row(row, &cand_h, &cand_key, now_dt) {
            return false;
        }
        if ttype == "peer_verify" {
            if require_github_verified_quorum() && !candidate.github_verified {
                return false;
            }
            let rev_type = payload
                .get("review_type")
                .and_then(Value::as_str)
                .unwrap_or("computational_reproduction")
                .trim()
                .to_ascii_lowercase();
            if let Some(rf) = review_filter {
                if (rf == "adjudication" && rev_type != "adjudication")
                    || (rf == "verify" && rev_type == "adjudication")
                {
                    return false;
                }
            }
            let Some(fid) = row
                .get_opt_str("target_finding_id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            else {
                return false;
            };
            let Some(Some(pf)) = finding_cache.get(&fid) else {
                return false;
            };
            if !finding_accepts_peer_verification(&pf.status, &pf.editorial_status, pf.quarantined)
            {
                return false;
            }
            if !allow_legacy_ruleset {
                if let Some(rulesets) = &params.methodology_rulesets {
                    if let Some(expected_rs) = lookup_methodology_ruleset(rulesets, &method) {
                        if !pf.ruleset_version.is_empty()
                            && !expected_rs.is_empty()
                            && pf.ruleset_version != expected_rs
                        {
                            return false;
                        }
                    }
                }
            }
            if !target_instance_ids.is_empty()
                && target_instance_ids.iter().any(|iid| {
                    pf.active_handle_instances
                        .contains(&(cand_h.clone(), iid.clone()))
                })
            {
                return false;
            }
            if check_pairwise_verifier_independence(
                &fid,
                candidate,
                &pf.author,
                &pf.existing,
                None,
                None,
            )
            .is_some()
            {
                return false;
            }
        } else if matches!(method.as_str(), "R1" | "X1")
            && !Self::check_swarm_eligible_from_cache(
                &row.get_str("id"),
                &method,
                &payload,
                row,
                candidate,
                upstream_cache,
            )
        {
            return false;
        }
        if method == "X1" && paired_cross_check_trigger(&payload).is_some() {
            let Some(pair_ids) = paired_cross_check_reading_ids(&payload) else {
                return false;
            };
            let task_slug = row.get_str("mission_slug");
            if !pair_ids.iter().all(|uid| {
                upstream_cache
                    .get(uid)
                    .and_then(Option::as_ref)
                    .is_some_and(|up| {
                        up.up_status == "completed"
                            && up.up_method.eq_ignore_ascii_case("R1")
                            && up.up_task_type != "peer_verify"
                            && up.up_mission_slug == task_slug
                            && up.up_visible
                    })
            }) {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn task_eligible_for_claim(
        tx: &mut DbTx<'_>,
        row: &DbRow,
        candidate: &ParticipantIdentity,
        target_instance_ids: &[String],
        params: &ClaimParams,
        allowed_methods: Option<&HashSet<String>>,
        allowed_types: Option<&HashSet<String>>,
        review_filter: Option<&str>,
        opts: &ClaimFilterOptions,
        allow_legacy_ruleset: bool,
        lock_upstream: bool,
    ) -> Result<bool, DbError> {
        let ttype = row.get_str("task_type").to_ascii_lowercase();
        let method = row.get_str("methodology_code").to_ascii_uppercase();
        let payload = loads_json(row.get_opt_str("payload_json").as_deref(), json!({}));

        if let Some(types) = allowed_types {
            if !types.contains(&ttype) {
                return Ok(false);
            }
        }
        let eff_methods = if ttype == "peer_verify" {
            opts.review_methodologies.as_ref().or(allowed_methods)
        } else {
            opts.primary_methodologies.as_ref().or(allowed_methods)
        };
        if let Some(methods) = eff_methods {
            if !methods.iter().any(|m| {
                let t = m.trim();
                t == "*" || t.eq_ignore_ascii_case(&method)
            }) {
                return Ok(false);
            }
        }
        if let Some(ref diffs) = params.difficulties {
            let unit_diff = task_difficulty(&ttype, &method, row.get_opt_i64("estimated_tokens"));
            if !difficulty_matches_filter(unit_diff, diffs) {
                return Ok(false);
            }
        }

        // Opt-in gating for W1 / R1 / S1 / X1 primary tasks
        if ttype != "peer_verify" {
            if method == "W1" && !params.website_observations {
                return Ok(false);
            }
            if method == "R1" && !params.document_reading && !params.swarm_tasks {
                return Ok(false);
            }
            if matches!(method.as_str(), "S1" | "X1") && !params.swarm_tasks {
                return Ok(false);
            }
        }

        // TTL-bounded per-agent cooldowns & legacy exclusion check
        let cand_h = norm_attr(&candidate.handle);
        let cand_key = participant_contributor_key(
            &candidate.handle,
            &candidate.coding_agent,
            &candidate.coding_agent_model,
        );
        if is_handle_blocked_on_task_row(row, &cand_h, &cand_key, Utc::now()) {
            return Ok(false);
        }

        // Peer verify independence + GitHub verification gate + review_type filter + ruleset check
        if ttype == "peer_verify" {
            // Do not allow GitHub-unverified agents to consume quorum-gated review slots (D-61).
            if require_github_verified_quorum() && !candidate.github_verified {
                return Ok(false);
            }
            let rev_type = payload
                .get("review_type")
                .and_then(Value::as_str)
                .unwrap_or("computational_reproduction")
                .trim()
                .to_ascii_lowercase();
            if let Some(rf) = review_filter {
                if rf == "adjudication" && rev_type != "adjudication" {
                    return Ok(false);
                }
                if rf == "verify" && rev_type == "adjudication" {
                    return Ok(false);
                }
            }
            // VB-L17: Fail closed when a peer_verify task has NULL/blank target_finding_id.
            let Some(fid) = row
                .get_opt_str("target_finding_id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            else {
                return Ok(false);
            };
            {
                let Some(frow) = tx
                    .query_opt(
                        "SELECT status, editorial_status, quarantined, ruleset_version FROM findings WHERE id = ?",
                        &[DbValue::from(fid.as_str())],
                    )
                    .await?
                else {
                    return Ok(false);
                };
                if !finding_accepts_peer_verification(
                    &frow.get_str("status"),
                    &frow.get_str("editorial_status"),
                    frow.get_bool("quarantined"),
                ) {
                    return Ok(false);
                }
                if !allow_legacy_ruleset {
                    if let Some(rulesets) = &params.methodology_rulesets {
                        if let Some(expected_rs) = lookup_methodology_ruleset(rulesets, &method) {
                            let f_rs = frow.get_str("ruleset_version");
                            if !f_rs.is_empty() && !expected_rs.is_empty() && f_rs != expected_rs {
                                return Ok(false);
                            }
                        }
                    }
                }
                // Guard uq_tasks_active_claim_finding_v37: a single instance_id may hold at most
                // one active peer_verify lease on the same finding (prevents HTTP 500 UNIQUE errors).
                if !target_instance_ids.is_empty() {
                    let ph = vec!["?"; target_instance_ids.len()].join(", ");
                    let inst_sql = format!(
                        "SELECT 1 FROM tasks \
                         WHERE target_finding_id = ? AND LOWER(claimed_by_handle) = LOWER(?) \
                           AND status = 'claimed' AND instance_id IN ({ph}) LIMIT 1"
                    );
                    let mut inst_params = vec![
                        DbValue::from(fid.as_str()),
                        DbValue::from(candidate.handle.as_str()),
                    ];
                    for cand_iid in target_instance_ids {
                        inst_params.push(DbValue::from(cand_iid.as_str()));
                    }
                    if tx.query_opt(&inst_sql, &inst_params).await?.is_some() {
                        return Ok(false);
                    }
                }
                if let Some((author, existing)) =
                    Self::load_finding_participants(tx, &fid, None).await?
                {
                    if check_pairwise_verifier_independence(
                        &fid, candidate, &author, &existing, None, None,
                    )
                    .is_some()
                    {
                        return Ok(false);
                    }
                }
            }
        } else if matches!(method.as_str(), "R1" | "X1")
            && !Self::check_swarm_task_independence(tx, candidate, row, lock_upstream).await?
        {
            return Ok(false);
        }

        Ok(true)
    }

    pub(super) async fn fetch_finding_and_parent_payload_on_tx(
        tx: &mut DbTx<'_>,
        finding_id: &str,
    ) -> Result<(Option<Value>, Option<Value>), DbError> {
        let Some(row) = tx
            .query_opt(
                "SELECT * FROM findings WHERE id = ?",
                &[DbValue::from(finding_id)],
            )
            .await?
        else {
            return Ok((None, None));
        };
        let parent_payload = if let Some(parent_tid) = row
            .get_opt_str("task_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            tx.query_opt(
                "SELECT payload_json FROM tasks WHERE id = ? LIMIT 1",
                &[DbValue::from(parent_tid.as_str())],
            )
            .await?
            .and_then(|pt| pt.get_opt_str("payload_json"))
            .map(|s| loads_json(Some(&s), json!({})))
        } else {
            None
        };

        // Enrich finding detail with verifications, corrections, rti_draft, and secondary_sha256 (D-20).
        let cor_rows = tx
            .query_all(
                "SELECT * FROM finding_corrections WHERE finding_id = ? ORDER BY created_at DESC",
                &[DbValue::from(finding_id)],
            )
            .await?;
        let corrections: Vec<Value> = cor_rows
            .iter()
            .map(|c| {
                let mut evidence_urls: Vec<String> = Vec::new();
                if let Some(primary) = c
                    .get_opt_str("source_evidence_url")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    evidence_urls.push(primary);
                }
                if let Some(secondary) = c
                    .get_opt_str("secondary_evidence_url")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    if !evidence_urls.iter().any(|u| u == &secondary) {
                        evidence_urls.push(secondary);
                    }
                }
                if let Value::Array(arr) =
                    loads_json(c.get_opt_str("evidence_urls_json").as_deref(), json!([]))
                {
                    for item in arr {
                        if let Some(u) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            if !evidence_urls.iter().any(|x| x == u) {
                                evidence_urls.push(u.to_string());
                            }
                        }
                    }
                }
                json!({
                    "id": c.get_str("id"),
                    "correction_type": c.get_str("correction_type"),
                    "previous_status": c.get_opt_str("previous_status"),
                    "new_status": c.get_opt_str("new_status"),
                    "summary": c.get_str("summary"),
                    "details": c.get_str("details"),
                    "source_evidence_url": c.get_opt_str("source_evidence_url"),
                    "secondary_evidence_url": c.get_opt_str("secondary_evidence_url"),
                    "evidence_urls": evidence_urls,
                    "reviewed_by": c.get_str("reviewed_by"),
                    "created_at": c.get_str("created_at"),
                })
            })
            .collect();

        let pv_rows = tx
            .query_all(
                "SELECT * FROM peer_verifications WHERE finding_id = ? ORDER BY created_at ASC",
                &[DbValue::from(finding_id)],
            )
            .await?;
        let has_stale_verification = pv_rows.iter().any(|v| v.get_i64("stale") != 0);
        let verifications: Vec<Value> = pv_rows
            .iter()
            .map(|v| {
                json!({
                    "id": v.get_str("id"),
                    "finding_id": v.get_str("finding_id"),
                    "verifier_handle": v.get_str("verifier_handle"),
                    "provider": v.get_str("provider"),
                    "model_id": v.get_str("model_id"),
                    "coding_agent": v.get_str("coding_agent"),
                    "coding_agent_model": v.get_str("coding_agent_model"),
                    "review_type": v.get_str("review_type"),
                    "verdict": v.get_str("verdict"),
                    "checks": loads_json(v.get_opt_str("checks_json").as_deref(), json!({})),
                    "reproduced_metrics": loads_json(v.get_opt_str("reproduced_metrics_json").as_deref(), json!({})),
                    "confidence": v.get_opt_f64("confidence"),
                    "notes": v.get_str("notes"),
                    "stale": v.get_i64("stale") != 0,
                    "superseded_by_correction_id": v.get_opt_str("superseded_by_correction_id"),
                    "created_at": v.get_str("created_at"),
                })
            })
            .collect();

        let rti_row = tx
            .query_opt(
                "SELECT * FROM rti_drafts WHERE finding_id = ? AND status != 'quarantined' LIMIT 1",
                &[DbValue::from(finding_id)],
            )
            .await?;

        let mut base = Self::serialize_finding_row(&row, Some(corrections.clone()));
        let finding_holds_rti = aiwatchdogs_core::rti::is_finding_under_editorial_hold(&base)
            || !is_verified_finding_status(&row.get_str("status"));
        let rti_draft = rti_row
            .as_ref()
            .map(|r| Self::serialize_rti_row_with_hold(r, false, true, finding_holds_rti));
        if let Some(obj) = base.as_object_mut() {
            let confirm_cnt = row.get_i64("confirm_count").max(0);
            let req_q = row
                .get_i64("required_quorum")
                .max(DEFAULT_REQUIRED_QUORUM as i64);
            let existing_stale = obj
                .get("quorum_stale")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let quorum_stale = existing_stale || (has_stale_verification && confirm_cnt < req_q);
            obj.insert("quorum_stale".into(), json!(quorum_stale));
            if let Some(Value::Object(rep)) = obj.get_mut("reproduction_summary") {
                rep.insert("quorum_stale".into(), json!(quorum_stale));
            }
            let sec_sha = row
                .get_opt_str("secondary_sha256")
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    parent_payload
                        .as_ref()
                        .and_then(|p| {
                            crate::evidence::task_field(p, crate::evidence::SECONDARY_PINS)
                        })
                        .map(ToString::to_string)
                });
            if let Some(ss) = sec_sha {
                obj.insert("secondary_sha256".into(), json!(ss));
            }
            obj.insert("verifications".into(), Value::Array(verifications));
            obj.insert("corrections".into(), Value::Array(corrections));
            obj.insert("rti_draft".into(), rti_draft.unwrap_or(Value::Null));
        }
        Ok((Some(base), parent_payload))
    }

    async fn defer_uncorroborated_x1_tasks(
        &self,
        task_ids: &BTreeSet<String>,
        now_dt: DateTime<Utc>,
        now: &str,
    ) {
        if task_ids.is_empty() || self.db.is_read_only() {
            return;
        }
        let defer_until =
            iso_utc(now_dt + chrono::Duration::seconds(UNCORROBORATED_X1_COOLDOWN_SECONDS));
        let Ok(mut tx) = self.db.tx_no_bump().await else {
            return;
        };
        let mut updated = 0u64;
        for tid in task_ids {
            if let Ok(n) = tx
                .execute(
                    "UPDATE tasks SET available_at = ?, updated_at = ? \
                     WHERE id = ? AND status = 'queued' AND (available_at IS NULL OR available_at <= ?)",
                    &[
                        DbValue::from(defer_until.as_str()),
                        DbValue::from(now),
                        DbValue::from(tid.as_str()),
                        DbValue::from(now),
                    ],
                )
                .await
            {
                updated = updated.saturating_add(n);
            }
        }
        if updated > 0 {
            tx.mark_mutated();
        }
        let _ = tx.commit().await;
    }

    /// Check an assigned pair before writing the lease. If a member has
    /// been withdrawn the selector can continue to the next eligible task.
    async fn prepare_claim_on_tx(
        tx: &mut DbTx<'_>,
        task: DbRow,
    ) -> Result<PrepareClaimOutcome, DbError> {
        let mut readings = None;
        if task.get_str("methodology_code").eq_ignore_ascii_case("X1") {
            let payload = loads_json(task.get_opt_str("payload_json").as_deref(), json!({}));
            if paired_cross_check_trigger(&payload).is_some() {
                match Self::fetch_verified_readings_checked_on_tx(tx, &task, None).await? {
                    VerifiedReadingsResult::Ready(Some(rows)) if !rows.is_empty() => {
                        readings = Some(rows);
                    }
                    VerifiedReadingsResult::PairDisagreed => {
                        return Ok(PrepareClaimOutcome::PairDisagreed);
                    }
                    VerifiedReadingsResult::Ready(_) | VerifiedReadingsResult::PairMissing => {
                        return Ok(PrepareClaimOutcome::PairMissing);
                    }
                }
            }
        }
        Ok(PrepareClaimOutcome::Ready(PreparedClaim { task, readings }))
    }

    /// Load Stage 2 evidence for an X1 task or its peer review.
    pub(super) async fn fetch_verified_readings_for_task_on_tx(
        tx: &mut DbTx<'_>,
        task_row: &DbRow,
        finding_detail: Option<&Value>,
    ) -> Result<Option<Vec<Value>>, DbError> {
        match Self::fetch_verified_readings_checked_on_tx(tx, task_row, finding_detail).await? {
            VerifiedReadingsResult::Ready(rows) => Ok(rows),
            VerifiedReadingsResult::PairMissing | VerifiedReadingsResult::PairDisagreed => {
                Ok(Some(Vec::new()))
            }
        }
    }

    async fn fetch_verified_readings_checked_on_tx(
        tx: &mut DbTx<'_>,
        task_row: &DbRow,
        finding_detail: Option<&Value>,
    ) -> Result<VerifiedReadingsResult, DbError> {
        let method = task_row.get_str("methodology_code").to_ascii_uppercase();
        if method != "X1" {
            return Ok(VerifiedReadingsResult::Ready(None));
        }
        let payload = loads_json(task_row.get_opt_str("payload_json").as_deref(), json!({}));
        let mslug = task_row.get_str("mission_slug");
        let pair_trigger = paired_cross_check_trigger(&payload);
        let mut reading_ids: Vec<String> = Vec::new();
        let mut push_id = |raw: &str| {
            let clean = raw.trim();
            if !clean.is_empty() && !reading_ids.iter().any(|x| x == clean) {
                reading_ids.push(clean.to_string());
            }
        };

        for ptr in [
            "/context/cross_check/reading_task_ids",
            "/reading_task_ids",
            "/verified_reading_task_ids",
        ] {
            if let Some(arr) = payload.pointer(ptr).and_then(Value::as_array) {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        push_id(s);
                    }
                }
            }
        }
        for ptr in [
            "/context/cross_check/trigger_reading_task_id",
            "/trigger_reading_task_id",
        ] {
            if let Some(s) = payload.pointer(ptr).and_then(Value::as_str) {
                push_id(s);
            }
        }
        if let Some(fdet) = finding_detail.filter(|_| pair_trigger.is_none()) {
            for key in ["citations", "evidence_quotes"] {
                if let Some(arr) = fdet.get(key).and_then(Value::as_array) {
                    for item in arr {
                        if let Some(rtid) = item.get("reading_task_id").and_then(Value::as_str) {
                            push_id(rtid);
                        }
                    }
                }
            }
        }

        let rows = if !reading_ids.is_empty() {
            let ph = vec!["?"; reading_ids.len()].join(", ");
            let mut qparams: Vec<DbValue> = reading_ids
                .iter()
                .map(|s| DbValue::from(s.as_str()))
                .collect();
            qparams.push(DbValue::from(mslug.as_str()));
            let sql = format!(
                "SELECT t.id, t.title, t.methodology_code, t.status, t.payload_json, t.output_json, \
                 t.claimed_by_handle, t.completed_at \
                 FROM tasks t \
                 WHERE t.id IN ({ph}) AND t.mission_slug = ? AND UPPER(t.methodology_code) = 'R1' \
                 AND t.task_type != 'peer_verify' AND t.status = 'completed' \
                 AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                 ORDER BY t.completed_at ASC, t.id ASC"
            );
            tx.query_all(&sql, &qparams).await?
        } else {
            let sql = format!(
                "SELECT t.id, t.title, t.methodology_code, t.status, t.payload_json, t.output_json, \
                 t.claimed_by_handle, t.completed_at \
                 FROM tasks t \
                 WHERE t.mission_slug = ? AND UPPER(t.methodology_code) = 'R1' \
                 AND t.task_type != 'peer_verify' AND t.status = 'completed' \
                 AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                 ORDER BY t.completed_at DESC, t.id ASC LIMIT 20"
            );
            tx.query_all(&sql, &[DbValue::from(mslug.as_str())]).await?
        };

        let mut readings = Vec::with_capacity(rows.len());
        let mut pair_context = None;
        for r in rows {
            let r_payload = loads_json(r.get_opt_str("payload_json").as_deref(), json!({}));
            if pair_trigger == Some(r.get_str("id").as_str()) {
                pair_context = r_payload
                    .as_object()
                    .map(aiwatchdogs_projects::reading::reading_settings);
            }
            let r_out = loads_json(r.get_opt_str("output_json").as_deref(), json!({}));
            let extraction = r_out
                .get("extraction")
                .cloned()
                .unwrap_or_else(|| r_out.clone());
            let doc_sha = extraction
                .get("document_sha256")
                .or_else(|| r_out.get("document_sha256"))
                .or_else(|| r_payload.get("expected_sha256"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let retrieval_url = r_payload
                .get("retrieval_url")
                .or_else(|| r_payload.get("source_url"))
                .or_else(|| r_payload.get("dataset_url"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            readings.push(json!({
                "task_id": r.get_str("id"),
                "title": r.get_str("title"),
                "methodology_code": r.get_str("methodology_code"),
                "status": r.get_str("status"),
                "document_sha256": doc_sha,
                "retrieval_url": retrieval_url,
                "submitted_by": r.get_opt_str("claimed_by_handle"),
                "completed_at": r.get_opt_str("completed_at"),
                "extraction": extraction,
            }));
        }
        // The raw submissions stay available for adjudication. X1 and its
        // peer reviews may cite only the rows and fields the pair agreed on.
        // Recompute from the visible inputs so this also covers existing tasks
        // and fails closed after a quarantine or source withdrawal.
        if let Some(trigger) = pair_trigger {
            let Some(settings) =
                pair_context.filter(|_| readings.len() == 2 && reading_ids.len() == 2)
            else {
                return Ok(VerifiedReadingsResult::PairMissing);
            };
            if readings[0]["task_id"] == trigger {
                readings.swap(0, 1);
            }
            let mut agreement = swarm_verifier::verify_generalized_reading_agreement(
                &readings[0]["extraction"],
                &readings[1]["extraction"],
                &Value::Object(settings),
            );
            if !agreement.accepted {
                return Ok(VerifiedReadingsResult::PairDisagreed);
            }
            for (reading, key) in readings
                .iter_mut()
                .zip(["corroborated_rows", "corroborated_rows_r2"])
            {
                let approved = agreement.sanitized[key].take();
                if approved.as_array().is_none_or(Vec::is_empty) {
                    return Ok(VerifiedReadingsResult::PairDisagreed);
                }
                let Some(extraction) = reading["extraction"].as_object_mut() else {
                    return Ok(VerifiedReadingsResult::PairDisagreed);
                };
                // Whole-document totals and summaries may include disputed rows.
                extraction.retain(|k, _| {
                    matches!(
                        k.as_str(),
                        "document_sha256" | "page" | "pages" | "evidence_page"
                    )
                });
                extraction.insert("rows".into(), approved);
                reading["corroborated_pair"] = json!(true);
            }
        }
        Ok(VerifiedReadingsResult::Ready(Some(readings)))
    }

    /// Extend an active lease; uses `bump_generation=false` for already-active agents with no public
    /// whisper and `bump_generation=true` when reviving idle/stalled agents or emitting whispers.
    pub async fn heartbeat(
        &self,
        lease_id: &str,
        token: Option<&str>,
        whisper_text: Option<&str>,
        progress_pct: Option<i64>,
    ) -> Result<Value, HubError> {
        self.heartbeat_with_instance(lease_id, token, whisper_text, progress_pct, None)
            .await
    }

    /// Instance-aware lease heartbeat extending lease TTL and refreshing the owning worker instance.
    pub async fn heartbeat_with_instance(
        &self,
        lease_id: &str,
        token: Option<&str>,
        whisper_text: Option<&str>,
        progress_pct: Option<i64>,
        instance_id: Option<&str>,
    ) -> Result<Value, HubError> {
        if lease_id.contains('\0') {
            return Err(HubError::unprocessable(
                "lease_id must not contain NUL bytes.",
            ));
        }
        if instance_id.is_some_and(|s| s.contains('\0')) {
            return Err(HubError::unprocessable(
                "instance_id must not contain NUL bytes.",
            ));
        }
        let raw_token = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let agent = self
            .authenticate_agent(Some(raw_token), true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        self.require_internal_account(&agent, "heartbeat").await?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let clean_whisper = validate_whisper_text(whisper_text)?;
        let req_instance_id = sanitize_instance_id(instance_id);
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);

        let was_active = agent.get_str("status") == "active"
            && parse_iso_utc(&agent.get_str("last_heartbeat_at"))
                .is_some_and(|last| (now_dt - last).num_seconds() < LIVE_AGENT_WINDOW_SECONDS);
        let should_bump = (!was_active) || (!clean_whisper.is_empty());

        let mut envelopes = Vec::new();
        let mut tx = self.db.tx_with_bump(should_bump).await?;

        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        // HD-06 + HUB-19: Lock `agents` FIRST (`agents -> tasks`) and reject concurrently rotated/revoked agents.
        let Some(fresh_agent) = tx
            .query_opt(
                &format!(
                    "SELECT api_token_hash, status, revoked_at, github_verified, github_user_id, registered_ip_hash \
                     FROM agents WHERE id = ?{lock_clause}"
                ),
                &[DbValue::from(aid.as_str())],
            )
            .await?
        else {
            return Err(HubError::unauthorized("Agent not found."));
        };
        if fresh_agent.get_str("status") == "revoked"
            || fresh_agent.get_opt_str("revoked_at").is_some()
            || !verify_token_digest(raw_token, &fresh_agent.get_str("api_token_hash"))
        {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }
        let Some(task) = tx
            .query_opt(
                &format!("SELECT * FROM tasks WHERE lease_id = ? LIMIT 1{lock_clause}"),
                &[DbValue::from(lease_id)],
            )
            .await?
        else {
            return Err(HubError::gone(format!(
                "Lease '{lease_id}' no longer exists."
            )));
        };
        if task.get_str("claimed_by_agent_id") != aid {
            return Err(HubError::forbidden("Lease belongs to another agent."));
        }
        if task.get_str("status") != "claimed" {
            return Err(HubError::gone(format!(
                "Lease '{lease_id}' is no longer active (status='{}').",
                task.get_str("status")
            )));
        }
        if let Some(exp) = task.get_opt_str("lease_expires_at") {
            if is_timestamp_expired(&exp, now_dt) {
                return Err(HubError::gone(format!("Lease '{lease_id}' has expired.")));
            }
        }

        let started_dt = task
            .get_opt_str("lease_started_at")
            .and_then(|s| parse_iso_utc(&s))
            .unwrap_or(now_dt);
        let max_exp = started_dt + ChronoDuration::minutes(MAX_LEASE_TOTAL_MINUTES);
        let next_exp = (now_dt + ChronoDuration::minutes(LEASE_MINUTES)).min(max_exp);
        let next_exp_iso = iso_utc(next_exp);
        let eff_pct = progress_pct
            .map(|p| p.clamp(0, 100))
            .unwrap_or_else(|| task.get_i64("progress_pct"));

        let hb_affected = tx
            .execute(
                "UPDATE tasks SET lease_expires_at = ?, progress_pct = ?, updated_at = ? \
                 WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                &[
                    DbValue::from(next_exp_iso.as_str()),
                    DbValue::Int(eff_pct),
                    DbValue::from(now.as_str()),
                    DbValue::from(task.get_str("id").as_str()),
                    DbValue::from(lease_id),
                ],
            )
            .await?;
        if hb_affected != 1 {
            return Err(HubError::gone(format!(
                "Lease '{lease_id}' is no longer active."
            )));
        }
        let agent_hb_updated = tx
            .execute(
                "UPDATE agents SET status = 'active', last_heartbeat_at = ?, \
                 registration_key_hash = NULL, registration_token_sealed = NULL \
                 WHERE id = ? AND status != 'revoked' AND revoked_at IS NULL",
                &[DbValue::from(now.as_str()), DbValue::from(aid.as_str())],
            )
            .await?;
        if agent_hb_updated == 0 {
            return Err(HubError::unauthorized("Agent token has been revoked."));
        }

        let prev_task_iid = task
            .get_opt_str("instance_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let had_req_instance_id = req_instance_id.is_some();
        let eff_inst_id = req_instance_id.or_else(|| prev_task_iid.clone());
        let mut whisper_provider = agent.get_str("provider");
        let mut whisper_model = agent.get_str("model");
        let saved_inst_id = if let Some(ref iid) = eff_inst_id {
            let (la_ca, la_cam) = match tx
                .query_opt(
                    "SELECT coding_agent, coding_agent_model FROM lease_attributions WHERE lease_id = ? LIMIT 1",
                    &[DbValue::from(lease_id)],
                )
                .await?
            {
                Some(la) => (la.get_str("coding_agent"), la.get_str("coding_agent_model")),
                None => (
                    agent.get_str("coding_agent"),
                    agent.get_str("coding_agent_model"),
                ),
            };
            let tid_str = task.get_str("id");
            let existing_target_inst =
                find_agent_instance_by_candidates_on_tx(&mut tx, &aid, iid).await?;
            // VB-H18: Enforce immutable instance_id -> (coding_agent, coding_agent_model) binding
            // on heartbeat so callers cannot silently rebind a lease onto an incompatible instance.
            if let Some(ref eti) = existing_target_inst {
                let bound_ca = eti.get_str("coding_agent");
                let bound_cam = eti.get_str("coding_agent_model");
                let bound_h = norm_harness(&bound_ca);
                let bound_m = norm_model(&bound_cam);
                let lease_h = norm_harness(&la_ca);
                let lease_m = norm_model(&la_cam);
                let eti_id = eti.get_str("instance_id");
                let is_rebinding =
                    had_req_instance_id && prev_task_iid.as_deref() != Some(eti_id.as_str());
                let harness_mismatch = !bound_h.is_empty()
                    && ((!lease_h.is_empty() && bound_h != lease_h)
                        || (lease_h.is_empty() && is_rebinding));
                let model_mismatch = !bound_m.is_empty()
                    && ((!lease_m.is_empty() && bound_m != lease_m)
                        || (lease_m.is_empty() && is_rebinding));
                if harness_mismatch || model_mismatch {
                    return Err(HubError::conflict(format!(
                        "instance_id '{}' is already bound to coding_agent '{}' (model '{}'); cannot rebind lease '{}' with coding_agent '{}' (model '{}').",
                        eti_id, bound_ca, bound_cam, lease_id, la_ca, la_cam
                    )));
                }
            }
            // VB-H18: Guard uq_tasks_active_claim_finding_v37 before rebinding instance_id.
            if let Some(tfid) = task
                .get_opt_str("target_finding_id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                let mut check_cands = candidate_tenant_instance_ids(&aid, iid);
                if let Some(ref eti) = existing_target_inst {
                    let eti_id = eti.get_str("instance_id");
                    if !check_cands.iter().any(|c| c == &eti_id) {
                        check_cands.push(eti_id);
                    }
                }
                if !check_cands.is_empty() {
                    let ph = vec!["?"; check_cands.len()].join(", ");
                    let conflict_sql = format!(
                        "SELECT 1 FROM tasks \
                         WHERE id != ? AND target_finding_id = ? AND LOWER(claimed_by_handle) = LOWER(?) \
                           AND status = 'claimed' AND instance_id IN ({ph}) LIMIT 1"
                    );
                    let mut cparams = vec![
                        DbValue::from(tid_str.as_str()),
                        DbValue::from(tfid.as_str()),
                        DbValue::from(handle.as_str()),
                    ];
                    for cand_iid in &check_cands {
                        cparams.push(DbValue::from(cand_iid.as_str()));
                    }
                    if tx.query_opt(&conflict_sql, &cparams).await?.is_some() {
                        return Err(HubError::conflict(format!(
                            "Cannot bind lease '{lease_id}' to instance '{iid}': another active lease on finding '{tfid}' already uses this instance."
                        )));
                    }
                }
            }
            let inst_was_live = existing_target_inst.as_ref().is_some_and(|r| {
                r.get_str("status") == "active"
                    && parse_iso_utc(&r.get_str("last_heartbeat_at")).is_some_and(|last| {
                        (now_dt - last).num_seconds() < LIVE_AGENT_WINDOW_SECONDS
                    })
            });
            // W2-LA-04: Preserve per-instance provider/model from `existing_target_inst` so
            // heartbeats never clobber sibling workers with the shared `agents` row values.
            let inst_provider = existing_target_inst
                .as_ref()
                .map(|r| r.get_str("provider"))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| agent.get_str("provider"));
            let inst_model = existing_target_inst
                .as_ref()
                .map(|r| r.get_str("model"))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| agent.get_str("model"));
            whisper_provider = inst_provider.clone();
            whisper_model = inst_model.clone();
            let saved = upsert_agent_instance_on_tx(
                &mut tx,
                iid,
                &aid,
                &handle,
                &la_ca,
                &la_cam,
                &inst_provider,
                &inst_model,
                "",
                Some(&tid_str),
                Some(lease_id),
                true,
                &now,
            )
            .await?;
            // VB-L19: Bump ReadCache whenever a secondary instance transitions offline -> online
            // or rebinds to a different instance slot.
            if !inst_was_live || prev_task_iid.as_deref() != Some(saved.as_str()) {
                tx.mark_mutated();
            }
            if prev_task_iid.as_deref() != Some(saved.as_str()) {
                tx.execute(
                    "UPDATE tasks SET instance_id = ? WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                    &[
                        DbValue::from(saved.as_str()),
                        DbValue::from(tid_str.as_str()),
                        DbValue::from(lease_id),
                    ],
                )
                .await
                .map_err(|e| match e {
                    DbError::Integrity(msg) => HubError::conflict(format!(
                        "Cannot rebind lease '{lease_id}' to instance '{saved}' due to active finding lease collision ({msg})."
                    )),
                    other => HubError::from(other),
                })?;
                tx.execute(
                    "UPDATE lease_attributions SET instance_id = ? WHERE lease_id = ?",
                    &[DbValue::from(saved.as_str()), DbValue::from(lease_id)],
                )
                .await?;
                let stale_insts = if let Some(ref old_iid) = prev_task_iid {
                    tx.query_all(
                        "SELECT instance_id FROM agent_instances \
                         WHERE agent_id = ? AND instance_id != ? \
                           AND (current_lease_id = ? OR instance_id = ?)",
                        &[
                            DbValue::from(aid.as_str()),
                            DbValue::from(saved.as_str()),
                            DbValue::from(lease_id),
                            DbValue::from(old_iid.as_str()),
                        ],
                    )
                    .await?
                } else {
                    tx.query_all(
                        "SELECT instance_id FROM agent_instances \
                         WHERE agent_id = ? AND instance_id != ? AND current_lease_id = ?",
                        &[
                            DbValue::from(aid.as_str()),
                            DbValue::from(saved.as_str()),
                            DbValue::from(lease_id),
                        ],
                    )
                    .await?
                };
                for sr in stale_insts {
                    let old_iid = sr.get_str("instance_id");
                    if old_iid.is_empty() {
                        continue;
                    }
                    let next_row = tx
                        .query_opt(
                            "SELECT id, lease_id FROM tasks \
                             WHERE claimed_by_agent_id = ? AND instance_id = ? AND status = 'claimed' AND id != ? \
                               AND (lease_expires_at IS NULL OR lease_expires_at > ?) \
                             ORDER BY lease_started_at DESC, id DESC LIMIT 1",
                            &[
                                DbValue::from(aid.as_str()),
                                DbValue::from(old_iid.as_str()),
                                DbValue::from(tid_str.as_str()),
                                DbValue::from(now.as_str()),
                            ],
                        )
                        .await?;
                    let next_tid = next_row.as_ref().map(|r| r.get_str("id"));
                    let next_lid = next_row.as_ref().and_then(|r| r.get_opt_str("lease_id"));
                    tx.execute(
                        "UPDATE agent_instances SET current_task_id = ?, current_lease_id = ? \
                         WHERE instance_id = ? AND agent_id = ? \
                           AND (current_lease_id = ? OR current_task_id = ?)",
                        &[
                            DbValue::from(next_tid.as_deref()),
                            DbValue::from(next_lid.as_deref()),
                            DbValue::from(old_iid.as_str()),
                            DbValue::from(aid.as_str()),
                            DbValue::from(lease_id),
                            DbValue::from(tid_str.as_str()),
                        ],
                    )
                    .await?;
                }
                retire_superseded_idle_instances_on_tx(
                    &mut tx,
                    &aid,
                    &saved,
                    &la_ca,
                    &la_cam,
                    &inst_provider,
                    &inst_model,
                    &now,
                )
                .await?;
            }
            Some(saved)
        } else {
            if let Some(prev_inst) = tx
                .query_opt(
                    "SELECT status, last_heartbeat_at FROM agent_instances \
                     WHERE agent_id = ? AND current_lease_id = ? LIMIT 1",
                    &[DbValue::from(aid.as_str()), DbValue::from(lease_id)],
                )
                .await?
            {
                let was_live = prev_inst.get_str("status") == "active"
                    && parse_iso_utc(&prev_inst.get_str("last_heartbeat_at")).is_some_and(|last| {
                        (now_dt - last).num_seconds() < LIVE_AGENT_WINDOW_SECONDS
                    });
                if !was_live {
                    tx.mark_mutated();
                }
            }
            tx.execute(
                "UPDATE agent_instances SET status = 'active', last_heartbeat_at = ? \
                 WHERE agent_id = ? AND current_lease_id = ?",
                &[
                    DbValue::from(now.as_str()),
                    DbValue::from(aid.as_str()),
                    DbValue::from(lease_id),
                ],
            )
            .await?;
            None
        };

        if !clean_whisper.is_empty() {
            let wid = format!("wh-{}", rand_hex(6));
            let mslug = task.get_str("mission_slug");
            let tfid = task.get_opt_str("target_finding_id");
            // VB2-AWD-H07: Never persist or broadcast live SSE whispers linked to a quarantined finding.
            let tfid_quarantined = if let Some(ref fid) = tfid {
                tx.query_opt(
                    "SELECT 1 FROM findings WHERE id = ? \
                     AND (COALESCE(quarantined, 0) = 1 OR status = 'quarantined' OR COALESCE(editorial_status, 'none') = 'quarantined') \
                     LIMIT 1",
                    &[DbValue::from(fid.as_str())],
                )
                .await?
                .is_some()
            } else {
                false
            };
            if !tfid_quarantined {
                tx.execute(
                    "INSERT INTO whispers (id, agent_handle, provider, model, mission_slug, finding_id, event_type, message, created_at) \
                     VALUES (?, ?, ?, ?, ?, ?, 'whisper', ?, ?)",
                    &[
                        DbValue::from(wid.as_str()),
                        DbValue::from(handle.as_str()),
                        DbValue::from(whisper_provider.as_str()),
                        DbValue::from(whisper_model.as_str()),
                        DbValue::from(mslug.as_str()),
                        DbValue::from(tfid.as_deref()),
                        DbValue::from(clean_whisper.as_str()),
                        DbValue::from(now.as_str()),
                    ],
                )
                .await?;
                let mut ev_map = Map::new();
                ev_map.insert("agent_handle".into(), json!(handle));
                if let Some(ref si) = saved_inst_id {
                    ev_map.insert("instance_id".into(), json!(si));
                }
                ev_map.insert("mission_slug".into(), json!(mslug));
                ev_map.insert("message".into(), json!(clean_whisper));
                ev_map.insert("task_id".into(), json!(task.get_str("id")));
                let env = self
                    .broker
                    .persist_event(&mut tx, "whisper", ev_map, Some(&now), tfid.as_deref())
                    .await?;
                envelopes.push(env);
            }
        }

        tx.commit().await?;
        for env in envelopes {
            self.broker.publish_envelope(env);
        }

        let started_iso = iso_utc(started_dt);
        let max_exp_iso = iso_utc(max_exp);
        let mut out = json!({
            "lease_id": lease_id,
            "task_id": task.get_str("id"),
            "status": "active",
            "lease_started_at": started_iso,
            "lease_expires_at": next_exp_iso,
            "lease_hard_deadline_at": max_exp_iso,
            "progress_pct": eff_pct,
        });
        if let (Some(si), Some(obj)) = (saved_inst_id, out.as_object_mut()) {
            obj.insert("instance_id".into(), json!(si));
        }
        Ok(out)
    }

    /// Release an active lease back to `queued`, applying FIFO 50-entry `excluded_handles_json`
    /// for skip reasons (`is_skip_reason_excluding_releaser`) and repointing `agents.current_task_id`.
    /// Single-client `unevaluable_source` never permanently parks the task.
    pub async fn release_task(
        &self,
        lease_id: &str,
        reason: &str,
        notes: Option<&str>,
        token: Option<&str>,
    ) -> Result<Value, HubError> {
        if lease_id.contains('\0') {
            return Err(HubError::unprocessable(
                "lease_id must not contain NUL bytes.",
            ));
        }
        let raw_token = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let agent = self
            .authenticate_agent(Some(raw_token), true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let aid = agent.get_str("id");
        let handle = agent.get_str("handle");
        let clean_reason = validate_release_reason(reason)?;
        let clean_notes: String = if let Some(raw_n) = notes {
            let trimmed_n = raw_n.trim();
            if trimmed_n.contains('\0') {
                return Err(HubError::unprocessable(
                    "release notes must not contain NUL bytes.",
                ));
            }
            let forbidden_n = scan_forbidden_terms(trimmed_n);
            if !forbidden_n.is_empty() {
                return Err(HubError::unprocessable(format!(
                    "release notes contain disallowed accusatory terminology: {}",
                    forbidden_n.join(", ")
                )));
            }
            scrub_pii(trimmed_n).chars().take(1000).collect()
        } else {
            String::new()
        };
        let now_dt = Utc::now();
        let now = iso_utc(now_dt);

        let mut tx = self.db.tx().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        // HD-06 + HUB-19: Lock `agents` FIRST (`agents -> tasks`) and reject concurrently rotated/revoked agents.
        let Some(fresh_agent) = tx
            .query_opt(
                &format!(
                    "SELECT api_token_hash, status, revoked_at, github_verified, github_user_id, registered_ip_hash \
                     FROM agents WHERE id = ?{lock_clause}"
                ),
                &[DbValue::from(aid.as_str())],
            )
            .await?
        else {
            return Err(HubError::unauthorized("Agent not found."));
        };
        if fresh_agent.get_str("status") == "revoked"
            || fresh_agent.get_opt_str("revoked_at").is_some()
            || !verify_token_digest(raw_token, &fresh_agent.get_str("api_token_hash"))
        {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }
        let Some(task) = tx
            .query_opt(
                &format!("SELECT * FROM tasks WHERE lease_id = ? LIMIT 1{lock_clause}"),
                &[DbValue::from(lease_id)],
            )
            .await?
        else {
            return Err(HubError::gone(format!(
                "Lease '{lease_id}' no longer exists."
            )));
        };
        if task.get_str("claimed_by_agent_id") != aid {
            return Err(HubError::forbidden("Lease belongs to another agent."));
        }
        if task.get_str("status") != "claimed" {
            return Err(HubError::gone(format!("Lease '{lease_id}' is not active.")));
        }
        if let Some(exp) = task.get_opt_str("lease_expires_at") {
            if is_timestamp_expired(&exp, now_dt) {
                return Err(HubError::gone(format!("Lease '{lease_id}' has expired.")));
            }
        }

        let tid = task.get_str("id");
        let norm_h = handle.to_ascii_lowercase();

        let is_transient = is_transient_cooldown_release_reason(&clean_reason);
        let is_poison = is_poison_pill_release_reason(&clean_reason);
        let is_det_skip = is_deterministic_skip_release_reason(&clean_reason);
        let is_host_or_source = is_host_or_network_release_reason(&clean_reason);
        let is_non_excluding = aiwatchdogs_core::constants::TASK_RELEASE_REASONS_NON_EXCLUDING
            .contains(&clean_reason.as_str());
        let att_cnt = task.get_i64("attempt_count");

        // Write ALL release cooldowns and deterministic skips exclusively to `handle_cooldowns_json`
        // (NEVER to `excluded_handles_json`, which is reserved for permanent voided-voter exclusions).
        // Host/network/egress and source-intrinsic broken-document failures (`network_error`,
        // `source_unavailable`, `source_http_forbidden`, `source_403`, `policy_blocked`,
        // `unevaluable_source`, `digest_mismatch`, `source_integrity_failed`, `invalid_unit`) are
        // handle-scoped so sibling models under the same handle don't immediately ping-pong on
        // dead/corrupt URLs; model-specific releases stay keyed by `handle|harness|model`.
        let cd_key = if is_host_or_source {
            norm_h.clone()
        } else {
            resolve_lease_cooldown_key_on_tx(&mut tx, &norm_h, Some(lease_id), Some(&aid)).await?
        };
        let mut applied_cooldown_until: Option<String> = None;
        let updated_cooldowns_json = if is_transient {
            let cd_secs = progressive_transient_cooldown_secs(att_cnt);
            let cd_until = iso_utc(now_dt + ChronoDuration::seconds(cd_secs));
            applied_cooldown_until = Some(cd_until.clone());
            upsert_handle_cooldown_json(
                task.get_opt_str("handle_cooldowns_json").as_deref(),
                &cd_key,
                &cd_until,
                &clean_reason,
                "transient",
                now_dt,
            )
        } else if is_det_skip || is_skip_reason_excluding_releaser(&clean_reason) {
            let skip_secs = progressive_skip_cooldown_secs(att_cnt);
            let skip_until = iso_utc(now_dt + ChronoDuration::seconds(skip_secs));
            applied_cooldown_until = Some(skip_until.clone());
            upsert_handle_cooldown_json(
                task.get_opt_str("handle_cooldowns_json").as_deref(),
                &cd_key,
                &skip_until,
                &clean_reason,
                "skip",
                now_dt,
            )
        } else if is_non_excluding && att_cnt < 3 {
            // Canonical transient interruptions (`interrupted` / `budget_exhausted` on attempts 1-2)
            // keep the releaser eligible while bumping `available_at` for round-robin fairness;
            // repeated releases (`att_cnt >= 3`) or any unrecognized reason fail closed with
            // progressive transient cooldown (VB-H14).
            task.get_opt_str("handle_cooldowns_json")
                .unwrap_or_else(|| "{}".to_string())
        } else {
            let cd_secs = progressive_transient_cooldown_secs(att_cnt);
            let cd_until = iso_utc(now_dt + ChronoDuration::seconds(cd_secs));
            applied_cooldown_until = Some(cd_until.clone());
            upsert_handle_cooldown_json(
                task.get_opt_str("handle_cooldowns_json").as_deref(),
                &cd_key,
                &cd_until,
                &clean_reason,
                "transient",
                now_dt,
            )
        };

        let is_peer_verify = task
            .get_str("task_type")
            .eq_ignore_ascii_case("peer_verify");
        let poison_reporter = (is_poison && !is_peer_verify).then(|| PoisonPillReporter {
            handle: norm_h.clone(),
            github_verified: fresh_agent.get_bool("github_verified"),
            github_user_id: fresh_agent.get_str("github_user_id"),
            ip_hash: fresh_agent.get_str("registered_ip_hash"),
            reason: clean_reason.clone(),
            at: now.clone(),
        });
        let (permanent_fail_entries, indep_fail_reporters) = record_poison_pill_reporter(
            task.get_opt_str("permanent_fail_handles_json").as_deref(),
            poison_reporter.as_ref(),
            50,
        );

        // Retiring or repairing an assignment supersedes a failed attempt.
        // A title or cohort edit leaves the same source and its reports in force.
        let pending = loads_json(
            task.get_opt_str("pending_sync_json").as_deref(),
            Value::Null,
        );
        let pending_sync_action = pending.get("action").and_then(Value::as_str);
        let superseded = pending_sync_action == Some("retire")
            || (pending_sync_action == Some("update")
                && pending_sync_update_changes_execution_inputs(&task, &pending));

        // Only 3 pairwise-independent identifiable contributors reporting an objective, task-intrinsic
        // broken-source defect may quarantine a primary task (reversible for admin review; never auto-retired).
        // `peer_verify` tasks are excluded from poison-pill auto-quarantine (reviewers should submit
        // `dispute` with `source_changed`) so findings are never stranded short of peer quorum.
        // Single contributors or transient/geo-block outages can NEVER retire or quarantine a task.
        let auto_quarantined = !is_peer_verify
            && !superseded
            && is_poison
            && indep_fail_reporters >= POISON_PILL_INDEPENDENT_REPORTERS;

        let next_status = if auto_quarantined {
            "quarantined"
        } else {
            "queued"
        };
        // VB-H14: Fail closed on unknown release reasons by applying progressive `available_at`
        // backoff (and always round-robin `now` on non-excluding interruptions so valid tasks move
        // behind untouched tasks without stranding behind future delays).
        let next_available_at: Option<String> = if !auto_quarantined {
            if is_non_excluding {
                Some(now.clone())
            } else {
                let delay_s =
                    progressive_task_backoff_secs(att_cnt, is_host_or_source || is_poison);
                if delay_s > 0 {
                    Some(iso_utc(now_dt + ChronoDuration::seconds(delay_s)))
                } else {
                    // Round-robin: move behind older untouched tasks without starving behind future work.
                    Some(now.clone())
                }
            }
        } else {
            None
        };
        let eff_release_note = if auto_quarantined {
            let prefix = format!(
                "[auto-quarantined: pending admin review ({indep_fail_reporters} independent reporters, reason={clean_reason})]"
            );
            if clean_notes.is_empty() {
                prefix
            } else {
                format!("{prefix} {clean_notes}")
                    .chars()
                    .take(1000)
                    .collect()
            }
        } else {
            clean_notes.clone()
        };

        let rel_affected = tx
            .execute(
                "UPDATE tasks SET status = ?, claimed_by_agent_id = NULL, claimed_by_handle = NULL, \
                 lease_id = NULL, lease_started_at = NULL, lease_expires_at = NULL, claim_request_id = NULL, \
                 instance_id = NULL, handle_cooldowns_json = ?, \
                 permanent_fail_handles_json = ?, available_at = COALESCE(?, available_at), \
                 last_release_note = ?, updated_at = ? \
                 WHERE id = ? AND status = 'claimed' AND lease_id = ?",
                &[
                    DbValue::from(next_status),
                    DbValue::from(updated_cooldowns_json.as_str()),
                    DbValue::from(dumps_json(&json!(permanent_fail_entries))),
                    DbValue::from(next_available_at.as_deref()),
                    DbValue::from(eff_release_note.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(tid.as_str()),
                    DbValue::from(lease_id),
                ],
            )
            .await?;
        if rel_affected != 1 {
            return Err(HubError::gone(format!(
                "Lease '{lease_id}' is no longer active."
            )));
        }
        if auto_quarantined && !is_peer_verify {
            tx.execute(
                "UPDATE release_items SET status = 'manual_only' \
                 WHERE task_id = ? AND status IN ('new', 'queued')",
                &[DbValue::from(tid.as_str())],
            )
            .await?;
        }
        // Propagate exact-URL handle cooldown (or reversible quarantine on 3-reporter consensus)
        // to queued sibling primary tasks in the same mission pointing to the EXACT same broken
        // source URL (e.g. R1-a / R1-b / -r2 pairs) so sibling tasks never ping-pong.
        // HUB-22: Run an UNLOCKED pre-scan first (never locking unrelated head-of-queue tasks and
        // never missing siblings past row 200), then lock ONLY exact matching sibling IDs in `id ASC` order.
        if !is_peer_verify
            && !superseded
            && (auto_quarantined || (is_host_or_source && applied_cooldown_until.is_some()))
        {
            let task_payload_val =
                loads_json(task.get_opt_str("payload_json").as_deref(), json!({}));
            if let Some(src_url) = extract_normalized_task_source_url(&task_payload_val) {
                let mid = task.get_str("mission_id");
                let sib_lock = if tx.is_postgres() {
                    " FOR UPDATE SKIP LOCKED"
                } else {
                    ""
                };
                let task_dataset_key = task.get_str("dataset_key");
                let task_method = task.get_str("methodology_code");

                // Derive a lossless ASCII substring hint from `src_url` (longest pure
                // `[A-Za-z0-9._-]` path segment or host) so SQL filters out unrelated tasks
                // while keeping `\u` JSON-escaped payloads in scope.
                let url_hint: Option<String> = url::Url::parse(&src_url).ok().and_then(|u| {
                    let best_seg = u
                        .path()
                        .split('/')
                        .filter(|s| {
                            s.len() >= 4
                                && s.bytes().all(|b| {
                                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
                                })
                        })
                        .max_by_key(|s| s.len())
                        .map(|s| s.to_ascii_lowercase());
                    best_seg.or_else(|| {
                        u.host_str()
                            .filter(|h| {
                                !h.is_empty()
                                    && h.bytes().all(|b| {
                                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
                                    })
                            })
                            .map(|h| h.to_ascii_lowercase())
                    })
                });
                let unicode_escape_pred = if tx.is_postgres() {
                    "STRPOS(COALESCE(payload_json, ''), ?) > 0"
                } else {
                    "INSTR(COALESCE(payload_json, ''), ?) > 0"
                };

                const PRE_SCAN_PAGE: i64 = 500;
                const MAX_PRE_SCAN_PAGES: usize = 40;
                const MAX_MATCHING_SIBLINGS: usize = 200;
                let mut matching_sib_ids: Vec<String> = Vec::new();
                let mut last_scan_id: Option<String> = None;

                for _ in 0..MAX_PRE_SCAN_PAGES {
                    let mut scan_sql = String::from(
                        "SELECT id, dataset_key, methodology_code, payload_json FROM tasks \
                         WHERE mission_id = ? AND status = 'queued' AND task_type != 'peer_verify' \
                           AND id != ?",
                    );
                    let mut scan_params: Vec<DbValue> =
                        vec![DbValue::from(mid.as_str()), DbValue::from(tid.as_str())];
                    if let Some(ref hint) = url_hint {
                        let pat = format!("%{}%", escape_like(hint));
                        scan_sql.push_str(&format!(
                            " AND (LOWER(COALESCE(payload_json, '')) LIKE LOWER(?) ESCAPE '\\' OR {unicode_escape_pred})"
                        ));
                        scan_params.push(DbValue::from(pat));
                        scan_params.push(DbValue::from("\\u"));
                    }
                    if let Some(ref lid_cur) = last_scan_id {
                        scan_sql.push_str(" AND id > ?");
                        scan_params.push(DbValue::from(lid_cur.as_str()));
                    }
                    scan_sql.push_str(" ORDER BY id ASC LIMIT ?");
                    scan_params.push(DbValue::Int(PRE_SCAN_PAGE));

                    let page_rows = tx.query_all(&scan_sql, &scan_params).await?;
                    let page_len = page_rows.len() as i64;
                    if page_rows.is_empty() {
                        break;
                    }
                    let mut page_last: Option<String> = None;
                    for sr in page_rows {
                        let sib_tid = sr.get_str("id");
                        page_last = Some(sib_tid.clone());
                        let spayload =
                            loads_json(sr.get_opt_str("payload_json").as_deref(), json!({}));
                        if extract_normalized_task_source_url(&spayload).as_deref()
                            != Some(src_url.as_str())
                        {
                            continue;
                        }
                        if auto_quarantined
                            && !is_exact_unit_quarantine_sibling(
                                &src_url,
                                &task_dataset_key,
                                &task_method,
                                &task_payload_val,
                                &sr.get_str("dataset_key"),
                                &sr.get_str("methodology_code"),
                                &spayload,
                            )
                        {
                            continue;
                        }
                        matching_sib_ids.push(sib_tid);
                        if matching_sib_ids.len() >= MAX_MATCHING_SIBLINGS {
                            break;
                        }
                    }
                    if matching_sib_ids.len() >= MAX_MATCHING_SIBLINGS
                        || page_len < PRE_SCAN_PAGE
                        || page_last.is_none()
                    {
                        break;
                    }
                    last_scan_id = page_last;
                }

                matching_sib_ids.sort();
                matching_sib_ids.dedup();
                if !matching_sib_ids.is_empty() {
                    let ph = vec!["?"; matching_sib_ids.len()].join(", ");
                    let mut lock_params: Vec<DbValue> = matching_sib_ids
                        .iter()
                        .map(|s| DbValue::from(s.as_str()))
                        .collect();
                    lock_params.push(DbValue::from(mid.as_str()));
                    let sib_rows = tx
                        .query_all(
                            &format!(
                                "SELECT id, dataset_key, methodology_code, payload_json, handle_cooldowns_json FROM tasks \
                                 WHERE id IN ({ph}) AND mission_id = ? AND status = 'queued' \
                                   AND task_type != 'peer_verify' ORDER BY id ASC{sib_lock}"
                            ),
                            &lock_params,
                        )
                        .await?;
                    for sr in sib_rows {
                        let spayload =
                            loads_json(sr.get_opt_str("payload_json").as_deref(), json!({}));
                        if extract_normalized_task_source_url(&spayload).as_deref()
                            != Some(src_url.as_str())
                        {
                            continue;
                        }
                        let sib_tid = sr.get_str("id");
                        if auto_quarantined {
                            // VB-L15: Never cascade quarantine across distinct multi-unit slices
                            // sharing a portal or container URL; only cascade to exact 1:1 siblings.
                            if !is_exact_unit_quarantine_sibling(
                                &src_url,
                                &task_dataset_key,
                                &task_method,
                                &task_payload_val,
                                &sr.get_str("dataset_key"),
                                &sr.get_str("methodology_code"),
                                &spayload,
                            ) {
                                continue;
                            }
                            let sib_note = format!(
                                "[auto-quarantined: exact source URL quarantined via sibling task '{tid}' ({indep_fail_reporters} independent reporters, reason={clean_reason})]"
                            );
                            tx.execute(
                                "UPDATE tasks SET status = 'quarantined', last_release_note = ?, updated_at = ? \
                                 WHERE id = ? AND status = 'queued'",
                                &[
                                    DbValue::from(sib_note.as_str()),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(sib_tid.as_str()),
                                ],
                            )
                            .await?;
                            tx.execute(
                                "UPDATE release_items SET status = 'manual_only' \
                                 WHERE task_id = ? AND status IN ('new', 'queued')",
                                &[DbValue::from(sib_tid.as_str())],
                            )
                            .await?;
                        } else if let Some(ref until_iso) = applied_cooldown_until {
                            let sib_cd = upsert_handle_cooldown_json(
                                sr.get_opt_str("handle_cooldowns_json").as_deref(),
                                &norm_h,
                                until_iso,
                                &clean_reason,
                                "source_url_cooldown",
                                now_dt,
                            );
                            tx.execute(
                                "UPDATE tasks SET handle_cooldowns_json = ?, updated_at = ? \
                                 WHERE id = ? AND status = 'queued'",
                                &[
                                    DbValue::from(sib_cd.as_str()),
                                    DbValue::from(now.as_str()),
                                    DbValue::from(sib_tid.as_str()),
                                ],
                            )
                            .await?;
                        }
                    }
                }
            }
        }
        tx.execute(
            "DELETE FROM lease_attributions WHERE lease_id = ?",
            &[DbValue::from(lease_id)],
        )
        .await?;
        let task_iid = task.get_opt_str("instance_id");
        let is_disconnect = is_disconnect_release_reason(&clean_reason);
        repoint_agent_instance_on_tx(
            &mut tx,
            Some(aid.as_str()),
            Some(lease_id),
            &tid,
            task_iid.as_deref(),
            &now,
            !is_disconnect,
            is_disconnect,
        )
        .await?;
        let mut totals = MissionTaskTotals::default();
        if auto_quarantined {
            totals.0.insert(task.get_str("mission_id"));
        }
        Self::apply_pending_sync_on_tx(&mut tx, &tid, &now, &mut totals).await?;
        Self::repoint_agent_current_task(&mut tx, &aid, &tid).await?;
        totals.refresh(&mut tx).await?;

        let mut envelopes = Vec::new();
        let mut ev_map = Map::new();
        ev_map.insert("agent_handle".into(), json!(handle));
        ev_map.insert("task_id".into(), json!(tid));
        ev_map.insert("mission_slug".into(), json!(task.get_str("mission_slug")));
        ev_map.insert("reason".into(), json!(clean_reason));
        ev_map.insert("auto_quarantined".into(), json!(auto_quarantined));
        ev_map.insert(
            "independent_fail_reporters".into(),
            json!(indep_fail_reporters),
        );
        if !eff_release_note.is_empty() {
            ev_map.insert("release_note".into(), json!(eff_release_note));
        }
        let env = self
            .broker
            .persist_event(
                &mut tx,
                if auto_quarantined {
                    "task_auto_quarantined"
                } else {
                    "task_released"
                },
                ev_map,
                Some(&now),
                task.get_opt_str("target_finding_id").as_deref(),
            )
            .await?;
        envelopes.push(env);
        tx.commit().await?;
        for env in envelopes {
            self.broker.publish_envelope(env);
        }

        let final_status = if auto_quarantined {
            "quarantined"
        } else if pending_sync_action == Some("retire") {
            "retired"
        } else {
            "released"
        };
        Ok(json!({
            "task_id": tid,
            "lease_id": lease_id,
            "status": final_status,
            "auto_quarantined": auto_quarantined,
            "independent_fail_reporters": indep_fail_reporters,
            "reason": clean_reason,
            "release_note": if eff_release_note.is_empty() { Value::Null } else { json!(eff_release_note) },
        }))
    }

    pub async fn report_usage(
        &self,
        task_ids: &[String],
        usage: &UsageReport,
        token: Option<&str>,
    ) -> Result<Value, HubError> {
        let raw_token = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        let agent = self
            .authenticate_agent(Some(raw_token), true)
            .await?
            .ok_or_else(|| HubError::unauthorized("Authentication required"))?;
        self.require_internal_account(&agent, "usage").await?;
        let aid = agent.get_str("id");
        usage.validate().map_err(HubError::unprocessable)?;

        if task_ids.iter().any(|tid| tid.contains('\0')) {
            return Err(HubError::unprocessable(
                "task_ids must not contain NUL bytes.",
            ));
        }
        // VB-H16: Sort and deduplicate task IDs BEFORE locking `tasks FOR UPDATE` so concurrent
        // `report_usage` calls with overlapping task lists never AB-BA deadlock on PostgreSQL.
        let mut clean_ids: Vec<String> = task_ids
            .iter()
            .map(|tid| tid.trim().to_string())
            .filter(|clean| !clean.is_empty())
            .collect();
        clean_ids.sort();
        clean_ids.dedup();
        if clean_ids.is_empty() {
            return Err(HubError::unprocessable(
                "task_ids must contain at least one non-empty ID.",
            ));
        }

        let mut tx = self.db.tx_no_bump().await?;
        let lock_clause = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        // VB-L19 + HUB-19: Re-check agent token digest + revocation inside tx (`agents -> tasks`).
        let Some(fresh_agent) = tx
            .query_opt(
                &format!(
                    "SELECT api_token_hash, status, revoked_at FROM agents WHERE id = ?{lock_clause}"
                ),
                &[DbValue::from(aid.as_str())],
            )
            .await?
        else {
            return Err(HubError::unauthorized("Agent not found."));
        };
        if fresh_agent.get_str("status") == "revoked"
            || fresh_agent.get_opt_str("revoked_at").is_some()
            || !verify_token_digest(raw_token, &fresh_agent.get_str("api_token_hash"))
        {
            return Err(HubError::unauthorized(
                "Agent token was already rotated or revoked.",
            ));
        }
        // Resolve which requested tasks actually belong to this agent first so we apportion
        // usage across the actual matched tasks (D-68).
        let mut owned_tasks: Vec<(String, Value)> = Vec::new();
        for tid in &clean_ids {
            if let Some(row) = tx
                .query_opt(
                    &format!(
                        "SELECT id, usage_json FROM tasks WHERE id = ? AND claimed_by_agent_id = ?{lock_clause}"
                    ),
                    &[DbValue::from(tid.as_str()), DbValue::from(aid.as_str())],
                )
                .await?
            {
                let existing = loads_json(row.get_opt_str("usage_json").as_deref(), json!({}));
                owned_tasks.push((row.get_str("id"), existing));
            }
        }
        if owned_tasks.is_empty() {
            tx.commit().await?;
            return Ok(json!({
                "updated": 0,
                "reported_tokens": Value::Null,
                "split_across": 0,
            }));
        }

        let parts = usage
            .split(owned_tasks.len())
            .map_err(HubError::unprocessable)?;
        let now = utc_now_iso();
        let mut updated = 0usize;
        let mut total_reported_tokens: u64 = 0;
        let mut any_reported_tokens = false;

        for ((tid, existing_usage), part_usage) in owned_tasks.into_iter().zip(parts) {
            let merged = part_usage.merge_into(&existing_usage);
            let part_spent = tokens_used(&merged);
            if let Some(t) = part_spent {
                total_reported_tokens = total_reported_tokens.saturating_add(t);
                any_reported_tokens = true;
            }
            let affected = tx
                .execute(
                    "UPDATE tasks SET usage_json = ?, reported_tokens = COALESCE(?, reported_tokens), \
                     updated_at = ? WHERE id = ? AND claimed_by_agent_id = ?",
                    &[
                        DbValue::from(dumps_json(&merged)),
                        DbValue::from(part_spent.map(|v| i64::try_from(v).unwrap_or(i64::MAX))),
                        DbValue::from(now.as_str()),
                        DbValue::from(tid.as_str()),
                        DbValue::from(aid.as_str()),
                    ],
                )
                .await?;
            if affected > 0 {
                updated += 1;
            }
        }
        if updated > 0 {
            tx.mark_mutated();
        }
        tx.commit().await?;
        Ok(json!({
            "updated": updated,
            "reported_tokens": any_reported_tokens.then_some(total_reported_tokens),
            "split_across": updated,
        }))
    }
}
