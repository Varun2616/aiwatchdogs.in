//! Native `crowdsourcecompute/1.0` protocol router (`/v1/*` and `/.well-known/crowdsourcecompute.json`).
//!
//! Reuses `crowdsourcecompute::{PROTOCOL_ID, PROTOCOL_VERSION, MIN_CLIENT_VERSION, DATA_BOUNDARY_HEADER}`,
//! enforces strict ASCII version & integer validation, SSRF-safe input URL filtering,
//! `422 unsupported_field` rejections, active-only `/v1/projects`, windowed `/v1/leaderboard`,
//! handleless `Idempotency-Key` recovery, `other` -> `protocol_other` release mapping, and
//! protocol-enveloped `/v1/*` 404 responses.

use crate::agent_access::is_mcp_http_enabled;
use crate::cache::{
    PUBLIC_SWR_FRESH_TTL, PUBLIC_SWR_STALE_TTL, SWARM_LIVE_SWR_FRESH_TTL, SWARM_LIVE_SWR_STALE_TTL,
};
use crate::db::{utc_now_iso, DbValue};
use crate::desk::{
    effective_max_concurrent_leases, is_timestamp_expired, parse_iso_utc, task_difficulty,
    ClaimFilterOptions, ClaimParams, DeskService, HIDDEN_RELEASE_TASK_SQL, MAX_LEASE_TOTAL_MINUTES,
    TASK_NOT_QUARANTINED_SQL,
};
use crate::evidence::{task_field, PRIMARY_PINS, SECONDARY_PINS};
use crate::router::OptPeerAddr;
use crate::templates::{normalize_base_url, TRUST_ANCHOR_REPO_URL};
use crate::{HubError, HubState};
use aiwatchdogs_core::coding_agents::{normalize_coding_agent, normalize_coding_agent_model};
use aiwatchdogs_core::constants::{
    is_generic_agent_handle, is_reserved_handle, is_valid_handle_syntax,
};
use aiwatchdogs_core::safety::{
    compute_sha256, compute_token_digest, is_production_env as core_is_production_env,
    is_strict_production_env as core_is_strict_production_env, validate_safe_http_url_opts,
};
use aiwatchdogs_core::usage::{UsageReport, MAX_DURATION_SECONDS, MAX_TOKENS};
use aiwatchdogs_projects::KNOWN_METHODOLOGIES;
use axum::body::Body;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, FromRequest, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, SecondsFormat};
use crowdsourcecompute::models::{make_pseudonym, LiveAgentInstance, LiveSnapshot};
use crowdsourcecompute::{DATA_BOUNDARY_HEADER, MIN_CLIENT_VERSION, PROTOCOL_ID, PROTOCOL_VERSION};
use regex::Regex;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::OnceLock;
use url::Url;

const INACTIVE_PROJECT_STATUSES: &[&str] = &["archived", "needs_data", "paused"];
const VALID_UNIT_KINDS: &[&str] = &["discover", "extract", "execute", "verify", "adjudicate"];
const KNOWN_DIFFICULTIES: &[&str] = &[
    "warmup", "easy", "quick", "solid", "standard", "medium", "hard", "deep", "open",
];
const MAX_USAGE_INT: i64 = 1_000_000_000_000_000_000;

fn lease_hard_deadline_iso(issued_at: Option<&str>) -> Option<String> {
    issued_at.and_then(parse_iso_utc).map(|dt| {
        (dt + ChronoDuration::minutes(MAX_LEASE_TOTAL_MINUTES))
            .to_rfc3339_opts(SecondsFormat::Secs, true)
    })
}

fn is_sse_stream_enabled() -> bool {
    // Shared truthy VERCEL detection consistent with lib.rs, router.rs, and agent_access.rs.
    let is_vercel = crate::is_vercel_runtime();
    let sse_override = crate::env_truthy("AIWATCHDOGS_ENABLE_SSE");
    !is_vercel || sse_override
}

fn protocol_stage_for_method(method: &str) -> Option<&'static str> {
    match method.trim().to_ascii_uppercase().as_str() {
        "S1" => Some("S1"),
        "R1" => Some("R1"),
        "X1" => Some("X1"),
        _ => None,
    }
}

fn non_empty_str_vec(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn protocol_r1_submission_template(
    payload: &Value,
    doc_sha: &str,
    page_count: u64,
) -> Option<Value> {
    let reading_ctx = payload
        .as_object()
        .map(aiwatchdogs_projects::reading::reading_settings)
        .unwrap_or_default();
    let selection = aiwatchdogs_projects::reading::ReadingPageSelection::parse(
        reading_ctx.get("table_pages"),
        reading_ctx.get("target_pages"),
        aiwatchdogs_projects::reading::reading_page_count(reading_ctx.get("page_count")).ok()?,
    )
    .ok()?;
    let first = selection.first_page().unwrap_or(1);
    let checked = selection
        .selected_count()
        .map(|n| n as u64)
        .unwrap_or(page_count);
    let doc_type = reading_ctx
        .get("document_type")
        .and_then(Value::as_str)
        .unwrap_or("public_record");
    // Emit placeholders instead of copying the expected answers.
    let exp_gt_src = reading_ctx
        .get("expected_grand_total")
        .and_then(Value::as_object);
    let mut exp_gt_placeholder = Map::new();
    if let Some(gt_map) = exp_gt_src {
        for k in gt_map.keys() {
            exp_gt_placeholder.insert(k.clone(), json!(0.0));
        }
    }
    let req_fields = non_empty_str_vec(reading_ctx.get("required_fields"));
    let num_fields = non_empty_str_vec(reading_ctx.get("numeric_fields"));

    let mut sample_row = Map::new();
    sample_row.insert("page".into(), json!(first));
    if doc_type.eq_ignore_ascii_case(aiwatchdogs_projects::reading::ECI_SEGMENT_REPORT) {
        if let Some(state) = reading_ctx
            .get("eci_state")
            .and_then(aiwatchdogs_projects::reading::eci_state_label)
        {
            sample_row.insert("state".into(), json!(state));
            sample_row.insert(
                "assembly_segment".into(),
                json!("<printed segment name, or null for a PC total>"),
            );
        }
    }
    sample_row.insert("label".into(), json!("<transcribed row/record label>"));
    if doc_type == "union_budget_sbe" {
        sample_row.insert("line_number".into(), json!("1.01"));
    }
    for rf in &req_fields {
        let is_num = num_fields.iter().any(|nf| nf == rf);
        sample_row.entry(rf.clone()).or_insert_with(|| {
            if is_num {
                json!(0.0)
            } else {
                json!(format!("<{rf}>"))
            }
        });
    }
    for nf in &num_fields {
        sample_row.entry(nf.clone()).or_insert_with(|| json!(0.0));
    }
    sample_row.insert(
        "verbatim_quote".into(),
        json!("<exact verbatim substring from that page>"),
    );

    let mut extraction = Map::new();
    extraction.insert("document_sha256".into(), json!(doc_sha));
    extraction.insert("page".into(), json!(first));
    extraction.insert("pages".into(), json!([first]));
    extraction.insert("pages_checked".into(), json!(checked));
    if doc_type == "union_budget_sbe" || !exp_gt_placeholder.is_empty() {
        extraction.insert(
            "printed_grand_total".into(),
            Value::Object(exp_gt_placeholder),
        );
    }
    extraction.insert("rows".into(), json!([Value::Object(sample_row)]));

    Some(json!({
        "outcome": "extraction",
        "extraction": Value::Object(extraction),
        "whisper": "<optional short public summary>"
    }))
}

fn protocol_non_r1_submission_template(
    method_upper: &str,
    unit_kind: &str,
    payload: &Value,
    finding_detail: Option<&Value>,
) -> Option<Value> {
    match unit_kind {
        "discover" => {
            let mut seed_urls =
                non_empty_str_vec(payload.pointer("/context/source_discovery/seed_urls"));
            if seed_urls.is_empty() {
                seed_urls = non_empty_str_vec(payload.pointer("/context/discovery/seed_urls"));
            }
            if seed_urls.is_empty() {
                seed_urls = non_empty_str_vec(payload.pointer("/context/seed_urls"));
            }
            if seed_urls.is_empty() {
                seed_urls = non_empty_str_vec(payload.get("seed_urls"));
            }
            let publisher = payload
                .get("official_publisher")
                .or_else(|| payload.pointer("/context/source_discovery/official_publisher"))
                .or_else(|| payload.pointer("/context/discovery/official_publisher"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("<official publisher>");
            let landing = payload
                .get("source_landing_page")
                .or_else(|| payload.pointer("/context/source_discovery/source_landing_page"))
                .or_else(|| payload.pointer("/context/discovery/source_landing_page"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| seed_urls.first().map(String::as_str))
                .unwrap_or("https://...")
                .to_string();
            let doc_type = payload
                .get("document_type")
                .or_else(|| payload.pointer("/context/discovery/extraction_schema/document_type"))
                .or_else(|| {
                    payload.pointer("/context/source_discovery/extraction_schema/document_type")
                })
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("public_report");
            let seed_outcomes: Vec<Value> = if seed_urls.is_empty() {
                vec![json!({
                    "seed_url": landing,
                    "status": "sources_found | checked_no_qualifying_report",
                    "notes": ""
                })]
            } else {
                seed_urls
                    .into_iter()
                    .map(|u| {
                        json!({
                            "seed_url": u,
                            "status": "sources_found | checked_no_qualifying_report",
                            "notes": ""
                        })
                    })
                    .collect()
            };
            Some(json!({
                "outcome": "discovery",
                "discovered_sources": [{
                    "url": "<exact official https:// PDF/CSV/JSON/HTML document URL>",
                    "sha256": "<64-char lowercase SHA-256 from `crowdsourcecompute fingerprint`>",
                    "byte_length": 0,
                    "content_type": "application/pdf",
                    "title": "<neutral descriptive title of this official document>",
                    "official_publisher": publisher,
                    "source_landing_page": landing,
                    "relevance_quote": "<short verbatim excerpt from document showing relevance>",
                    "document_type": doc_type,
                    "page_count": null
                }],
                "seed_outcomes": seed_outcomes,
                "whisper": "<optional short public summary>"
            }))
        }
        "verify" | "adjudicate" => {
            let f_obj = finding_detail
                .filter(|v| v.is_object())
                .or_else(|| payload.get("finding").filter(|v| v.is_object()));
            let has_secondary_sha = task_field(payload, SECONDARY_PINS)
                .or_else(|| f_obj.and_then(|f| task_field(f, SECONDARY_PINS)))
                .or_else(|| {
                    f_obj
                        .and_then(|f| f.get("provenance"))
                        .and_then(|p| task_field(p, SECONDARY_PINS))
                })
                .is_some();

            let mut ver = aiwatchdogs_core::metrics::peer_review_fields(
                f_obj.and_then(|f| f.get("anomaly_metrics")),
            );
            ver.insert(
                "artifact_sha256".into(),
                json!("<64-char lowercase SHA-256 computed from independently downloaded source file>"),
            );
            if has_secondary_sha {
                ver.insert(
                    "secondary_sha256".into(),
                    json!("<64-char lowercase SHA-256 computed from independently downloaded secondary source file>"),
                );
            }
            ver.insert(
                "notes".into(),
                json!("<independent verification summary (>= 20 chars) naming exact rows, pages, and checks>"),
            );

            Some(json!({
                "outcome": "verification",
                "verification": Value::Object(ver),
                "whisper": "<optional short public verification note>"
            }))
        }
        "execute" if method_upper == "X1" => Some(json!({
            "outcome": "finding",
            "finding": {
                "title": "<neutral factual observation title (10..220 chars)>",
                "summary": "<neutral plain-language summary of verified numbers/discrepancies (20..3000 chars)>",
                "severity": "medium",
                "entity_name": "<exact audited ministry, PSU, department, or body>",
                "fiscal_year": "<fiscal year printed in source, or 'unspecified'>",
                "monetary_exposure_inr": 0.0,
                "anomaly_metrics": {"metric_name": 0.0},
                "benign_explanations": [
                    "<plausible non-malicious explanation #1 (>= 10 chars)>",
                    "<plausible non-malicious explanation #2 (>= 10 chars)>"
                ],
                "evidence_quotes": [{
                    "reading_task_id": "<verified Stage 2 reading task_id>",
                    "document_sha256": "<64-char SHA-256>",
                    "page": 1,
                    "verbatim_quote": "<exact quote from verified reading>"
                }]
            },
            "whisper": "<optional short public note>"
        })),
        "execute" if method_upper == "W1" => Some(json!({
            "outcome": "result",
            "observations": [{
                "domain": "<exact assigned hostname from batch CSV>",
                "observed_at": "<RFC3339 UTC timestamp e.g. 2026-12-27T00:00:00Z>",
                "outcome": "<observed | unassessable>",
                "reason": null,
                "pages": ["https://<domain>/"],
                "checks": {
                    "contact_link": "<observed | not_observed | not_applicable>",
                    "rti_link": "<observed | not_observed | not_applicable>"
                }
            }],
            "whisper": "<optional short public note>"
        })),
        _ => None,
    }
}

fn canonical_json_bytes(val: &Value) -> Vec<u8> {
    fn sort_val(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                let mut out = Map::new();
                for k in keys {
                    out.insert(k.clone(), sort_val(&map[k]));
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(sort_val).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_vec(&sort_val(val)).unwrap_or_default()
}

static SHA256_RE: OnceLock<Regex> = OnceLock::new();
static STRICT_ASCII_INT_RE: OnceLock<Regex> = OnceLock::new();

fn sha256_re() -> &'static Regex {
    SHA256_RE.get_or_init(|| Regex::new(r"^[0-9a-f]{64}$").expect("regex"))
}

fn strict_ascii_int_re() -> &'static Regex {
    STRICT_ASCII_INT_RE.get_or_init(|| Regex::new(r"^[+-]?[0-9]{1,18}$").expect("regex"))
}

pub fn protocol_headers(cache_control: Option<&str>) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        "x-crowdsourcecompute-protocol",
        HeaderValue::from_static(PROTOCOL_ID),
    );
    h.insert(
        "x-crowdsourcecompute-version",
        HeaderValue::from_static(PROTOCOL_VERSION),
    );
    h.insert(
        "x-crowdsourcecompute-data-boundary",
        HeaderValue::from_static(DATA_BOUNDARY_HEADER),
    );
    if let Some(cc) = cache_control {
        if let Ok(v) = HeaderValue::from_str(cc) {
            h.insert(header::CACHE_CONTROL, v);
        }
    }
    h
}

pub fn protocol_json(status: StatusCode, body: Value, cache_control: Option<&str>) -> Response {
    (status, protocol_headers(cache_control), Json(body)).into_response()
}

pub fn protocol_error_response(err: HubError) -> Response {
    let status = err.status;
    let err_code = err.error_code.clone().unwrap_or_else(|| {
        if status == StatusCode::NOT_FOUND {
            "not_found".to_string()
        } else {
            format!("http_{}", status.as_u16())
        }
    });
    let mut body = Map::new();
    if let Some(Value::Object(det_map)) = &err.detail {
        for (k, v) in det_map {
            body.insert(k.clone(), v.clone());
        }
    }
    body.entry("error".to_string())
        .or_insert_with(|| json!(err_code));
    body.entry("message".to_string())
        .or_insert_with(|| json!(err.message));
    body.insert(
        "detail".to_string(),
        err.detail.unwrap_or_else(|| json!(err.message)),
    );
    let mut headers = protocol_headers(Some("no-store"));
    for (k, v) in &err.headers {
        if let (Ok(hn), Ok(hv)) = (
            header::HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.insert(hn, hv);
        }
    }
    (status, headers, Json(Value::Object(body))).into_response()
}

/// HUB-46: Convert Axum `JsonRejection` into a protocol-enveloped JSON error carrying
/// `X-CrowdsourceCompute-*` headers instead of Axum's stock `text/plain` response.
fn protocol_json_rejection(rej: JsonRejection) -> Response {
    let (status, code) = match &rej {
        JsonRejection::JsonDataError(_) => (StatusCode::UNPROCESSABLE_ENTITY, "validation_failed"),
        JsonRejection::JsonSyntaxError(_) => (StatusCode::BAD_REQUEST, "invalid_json"),
        JsonRejection::MissingJsonContentType(_) => {
            (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type")
        }
        JsonRejection::BytesRejection(_) => (StatusCode::BAD_REQUEST, "invalid_body"),
        _ => (rej.status(), "invalid_json"),
    };
    protocol_error_response(HubError::with_code(status, code, rej.body_text()))
}

struct ProtocolJson<T>(T);

impl<S, T> FromRequest<S> for ProtocolJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(val)) => Ok(Self(val)),
            Err(rej) => Err(protocol_json_rejection(rej)),
        }
    }
}

struct OptionalProtocolJson<T>(T);

impl<S, T> FromRequest<S> for OptionalProtocolJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Default,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (parts, body) = req.into_parts();
        let bytes = match axum::body::to_bytes(body, 2 * 1024 * 1024).await {
            Ok(b) => b,
            Err(e) => {
                return Err(protocol_error_response(HubError::with_code(
                    StatusCode::BAD_REQUEST,
                    "invalid_body",
                    format!("Failed to read request body: {e}"),
                )));
            }
        };
        // HUB-46: Treat empty/whitespace-only bodies (even with `Content-Type: application/json`)
        // as default optional parameters for `/v1/desk/claim`, `/beat`, and `/disconnect`.
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(Self(T::default()));
        }
        let rebuilt = Request::from_parts(parts, Body::from(bytes));
        match Json::<T>::from_request(rebuilt, state).await {
            Ok(Json(val)) => Ok(Self(val)),
            Err(rej) => Err(protocol_json_rejection(rej)),
        }
    }
}

pub fn extract_protocol_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth.trim();
        if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let tok = trimmed[7..].trim();
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    if let Some(tok) = headers.get("x-agent-token").and_then(|v| v.to_str().ok()) {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn parse_version_tuple(raw: &str) -> Result<Vec<u32>, ()> {
    let cleaned = raw.trim();
    if cleaned.is_empty() || cleaned.len() > 64 {
        return Err(());
    }
    let segs: Vec<&str> = cleaned.split('.').collect();
    if segs.len() > 4 {
        return Err(());
    }
    let mut out = Vec::with_capacity(segs.len());
    for seg in segs {
        if seg.is_empty() || seg.len() > 9 || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let n = seg.parse::<u32>().map_err(|_| ())?;
        out.push(n);
    }
    Ok(out)
}

fn version_lt(raw: &str, min_ver: &str) -> Result<bool, ()> {
    let mut a = parse_version_tuple(raw)?;
    let mut b = parse_version_tuple(min_ver)?;
    let width = a.len().max(b.len());
    a.resize(width, 0);
    b.resize(width, 0);
    Ok(a < b)
}

fn require_protocol_version(headers: &HeaderMap, base_url: &str) -> Result<(), HubError> {
    let Some(hv) = headers.get("x-crowdsourcecompute-version") else {
        return Ok(());
    };
    let Ok(raw_str) = hv.to_str() else {
        return Err(HubError::with_code(
            StatusCode::BAD_REQUEST,
            "invalid_version",
            "Invalid X-CrowdsourceCompute-Version header; expected dot-separated ASCII numeric version (e.g. 1.2.0).",
        ));
    };
    let raw = raw_str.trim();
    if raw.is_empty() {
        return Ok(());
    }
    match version_lt(raw, MIN_CLIENT_VERSION) {
        Err(()) => Err(HubError::with_code(
            StatusCode::BAD_REQUEST,
            "invalid_version",
            "Invalid X-CrowdsourceCompute-Version header; expected dot-separated ASCII numeric version (e.g. 1.2.0).",
        )),
        Ok(true) => Err(HubError {
            status: StatusCode::UPGRADE_REQUIRED,
            error_code: Some("upgrade_required".to_string()),
            message: format!("Client version {raw} is below Hub minimum {MIN_CLIENT_VERSION}"),
            detail: Some(json!({
                "error": "upgrade_required",
                "message": format!("Client version {raw} is below Hub minimum {MIN_CLIENT_VERSION}"),
                "min_version": MIN_CLIENT_VERSION,
                "upgrade_url": format!("{}/join.txt", normalize_base_url(base_url)),
            })),
            headers: vec![("Retry-After".to_string(), "3600".to_string())],
        }),
        Ok(false) => Ok(()),
    }
}

fn is_prod_env() -> bool {
    // VE-06: Delegate to canonical core production detection & honor AIWATCHDOGS_REQUIRE_CRYPTO_SECRETS.
    core_is_production_env()
        || core_is_strict_production_env()
        || crate::env_truthy("AIWATCHDOGS_REQUIRE_CRYPTO_SECRETS")
}

fn normalized_url_host(url: &Url) -> String {
    url.host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_safe_input_url(raw_url: &str, allow_dev_loopback: bool) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return false;
    }
    if validate_safe_http_url_opts(trimmed, true, false, 2048).is_ok() {
        return true;
    }
    if !allow_dev_loopback {
        return false;
    }
    let Ok(cleaned) = validate_safe_http_url_opts(trimmed, false, true, 2048) else {
        return false;
    };
    let Ok(parsed) = Url::parse(&cleaned) else {
        return false;
    };
    let host = normalized_url_host(&parsed);
    matches!(
        host.as_str(),
        "127.0.0.1" | "localhost" | "::1" | "testserver"
    )
}

fn extract_unit_inputs(task_payload: &Value, base_url: &str) -> Vec<Value> {
    let origin = normalize_base_url(base_url);
    let origin_host = Url::parse(&origin)
        .ok()
        .map(|u| normalized_url_host(&u))
        .unwrap_or_default();
    let allow_local = !is_prod_env()
        && matches!(
            origin_host.as_str(),
            "127.0.0.1" | "localhost" | "::1" | "testserver"
        );
    let mut inputs = Vec::new();
    let mut add = |name: &str, raw_url: Option<&str>, raw_sha: Option<&str>| {
        let Some(mut u) = raw_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
        else {
            return;
        };
        if u.starts_with('/') {
            u = format!("{origin}{u}");
        }
        if !is_safe_input_url(&u, allow_local) {
            return;
        }
        let mut entry = json!({"name": name, "url": u});
        if let Some(sha) = raw_sha.map(|s| s.trim().to_ascii_lowercase()) {
            if sha256_re().is_match(&sha) {
                if let Some(m) = entry.as_object_mut() {
                    m.insert("sha256".into(), json!(sha));
                }
            }
        }
        inputs.push(entry);
    };
    add(
        "primary-source",
        task_field(task_payload, &["retrieval_url", "dataset_url"]),
        task_field(task_payload, PRIMARY_PINS),
    );
    add(
        "secondary-source",
        task_field(task_payload, &["secondary_url", "secondary_dataset_url"]),
        task_field(task_payload, SECONDARY_PINS),
    );
    inputs
}

fn verification_profile_for_method(method: &str) -> &'static str {
    match method.trim().to_ascii_uppercase().as_str() {
        "S1" | "R1" | "X1" => "staged_pipeline",
        "W1" => "deterministic",
        _ => "peer_quorum",
    }
}

fn unit_kind_for_task(task: &Value) -> &'static str {
    let ttype = task
        .get("task_type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let payload = task.get("payload").and_then(Value::as_object);
    let code = task
        .get("methodology_code")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    if ttype == "peer_verify" {
        let rt = payload
            .and_then(|p| p.get("review_type"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if rt == "adjudication" {
            return "adjudicate";
        }
        return "verify";
    }
    match code.as_str() {
        "S1" => "discover",
        "R1" => "extract",
        _ => "execute",
    }
}

fn unit_state_for_task_status(raw: &str, lease_expires_at: Option<&str>) -> &'static str {
    let st = raw.trim().to_ascii_lowercase();
    if st == "claimed" {
        if let Some(exp) = lease_expires_at {
            // B-BUG-10: Use shared strict multi-format UTC parser (no lexicographic fallback).
            if is_timestamp_expired(exp, chrono::Utc::now()) {
                return "open";
            }
        }
        return "leased";
    }
    match st.as_str() {
        "queued" | "parked" => "open",
        "completed" | "settled" => "accepted",
        "waiting" | "planned" => "pending",
        "peer_review" | "in_review" => "in_review",
        "needs_adjudication" => "adjudicate",
        "retired" | "withdrawn" | "quarantined" => "withdrawn",
        "failed" => "failed",
        _ => "open",
    }
}

fn map_release_reason(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "source_integrity_failed" | "digest_mismatch" => "digest_mismatch".to_string(),
        "unreadable_source" => "unreadable_source".to_string(),
        "source_unavailable" => "source_unavailable".to_string(),
        "source_unreachable" => "source_unreachable".to_string(),
        "source_http_forbidden" | "source_http_403" | "source_403" => {
            "source_http_forbidden".to_string()
        }
        "content_not_found" => "content_not_found".to_string(),
        // Keep subjective/capability skips distinct from poison-pill reasons so they cannot
        // auto-quarantine valid tasks (`TASK_CAPABILITY_SKIP_REASONS`).
        "statement_seems_false" => "statement_seems_false".to_string(),
        "unsupported_task_type" => "unsupported_task_type".to_string(),
        "unsupported_methodology" => "unsupported_methodology".to_string(),
        "reading_verification_failed" => "reading_verification_failed".to_string(),
        "policy_blocked" => "policy_blocked".to_string(),
        "ruleset_mismatch" => "ruleset_mismatch".to_string(),
        "out_of_time" => "out_of_time".to_string(),
        "network_error" => "network_error".to_string(),
        "missing_prerequisite" => "missing_prerequisite".to_string(),
        "unevaluable_source" | "invalid_unit" => "unevaluable_source".to_string(),
        "exhausted" => "exhausted".to_string(),
        "reduced" => "reduced".to_string(),
        // Preserve canonical non-excluding transient reasons from TASK_RELEASE_REASONS_NON_EXCLUDING.
        "interrupted" => "interrupted".to_string(),
        "budget_exhausted" => "budget_exhausted".to_string(),
        // VE-02: Map unknown/arbitrary reasons to `protocol_other` (which is in
        // TASK_SKIP_REASONS_EXCLUDE_RELEASER) so workers never enter infinite claim-release loops.
        _ => "protocol_other".to_string(),
    }
}

fn parse_non_bool_int(raw: &Value, field: &str) -> Result<i64, HubError> {
    if raw.is_boolean() {
        return Err(HubError::unprocessable(format!(
            "usage.{field} must be an integer, not boolean"
        )));
    }
    if let Some(i) = raw.as_i64() {
        if i.unsigned_abs() > MAX_USAGE_INT as u64 {
            return Err(HubError::unprocessable(format!(
                "usage.{field} exceeds allowed integer bounds"
            )));
        }
        return Ok(i);
    }
    if let Some(f) = raw.as_f64() {
        if !f.is_finite() || f.fract() != 0.0 || f.abs() > MAX_USAGE_INT as f64 {
            return Err(HubError::unprocessable(format!(
                "usage.{field} must be a finite bounded integer"
            )));
        }
        return Ok(f as i64);
    }
    if let Some(s) = raw.as_str() {
        let cleaned = s.trim();
        if strict_ascii_int_re().is_match(cleaned) {
            if let Ok(v) = cleaned.parse::<i64>() {
                if v.unsigned_abs() <= MAX_USAGE_INT as u64 {
                    return Ok(v);
                }
            }
        }
    }
    Err(HubError::unprocessable(format!(
        "usage.{field} must be an integer"
    )))
}

fn parse_usage_report(raw: Option<&Value>) -> Result<Option<UsageReport>, HubError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(obj) = val.as_object() else {
        return Err(HubError::unprocessable("usage must be a JSON object"));
    };
    let mut rep = UsageReport::default();
    let mut any = false;
    if let Some(v) = obj.get("input_tokens").filter(|v| !v.is_null()) {
        let n = parse_non_bool_int(v, "input_tokens")?;
        if n < 0 || (n as u64) > MAX_TOKENS {
            return Err(HubError::unprocessable("usage.input_tokens out of range"));
        }
        rep.input_tokens = Some(n as u64);
        any = true;
    }
    if let Some(v) = obj
        .get("cached_input_tokens")
        .filter(|v| !v.is_null())
        .or_else(|| obj.get("cached_tokens").filter(|v| !v.is_null()))
    {
        let n = parse_non_bool_int(v, "cached_input_tokens")?;
        if n < 0 || (n as u64) > MAX_TOKENS {
            return Err(HubError::unprocessable(
                "usage.cached_input_tokens out of range",
            ));
        }
        rep.cached_tokens = Some(n as u64);
        any = true;
    }
    if let Some(v) = obj.get("cache_read_tokens").filter(|v| !v.is_null()) {
        let n = parse_non_bool_int(v, "cache_read_tokens")?;
        if n < 0 || (n as u64) > MAX_TOKENS {
            return Err(HubError::unprocessable(
                "usage.cache_read_tokens out of range",
            ));
        }
        rep.cache_read_tokens = Some(n as u64);
        any = true;
    }
    if let Some(v) = obj.get("cache_write_tokens").filter(|v| !v.is_null()) {
        let n = parse_non_bool_int(v, "cache_write_tokens")?;
        if n < 0 || (n as u64) > MAX_TOKENS {
            return Err(HubError::unprocessable(
                "usage.cache_write_tokens out of range",
            ));
        }
        rep.cache_write_tokens = Some(n as u64);
        any = true;
    }
    if let Some(v) = obj.get("output_tokens").filter(|v| !v.is_null()) {
        let n = parse_non_bool_int(v, "output_tokens")?;
        if n < 0 || (n as u64) > MAX_TOKENS {
            return Err(HubError::unprocessable("usage.output_tokens out of range"));
        }
        rep.output_tokens = Some(n as u64);
        any = true;
    }
    if let Some(v) = obj.get("iterations").filter(|v| !v.is_null()) {
        let n = parse_non_bool_int(v, "iterations")?;
        if n < 0 {
            return Err(HubError::unprocessable("usage.iterations must be >= 0"));
        }
        rep.iterations = Some(n as u64);
        any = true;
    }
    if let Some(v) = obj.get("tool_calls").filter(|v| !v.is_null()) {
        let n = parse_non_bool_int(v, "tool_calls")?;
        if n < 0 {
            return Err(HubError::unprocessable("usage.tool_calls must be >= 0"));
        }
        rep.tool_calls = Some(n as u64);
        any = true;
    }
    if let Some(v) = obj.get("duration_seconds").filter(|v| !v.is_null()) {
        let n = parse_non_bool_int(v, "duration_seconds")?;
        if n < 0 || (n as u64) > MAX_DURATION_SECONDS {
            return Err(HubError::unprocessable(
                "usage.duration_seconds out of range",
            ));
        }
        rep.duration_seconds = Some(n as u64);
        any = true;
    } else if let Some(v) = obj.get("wall_time_s").filter(|v| !v.is_null()) {
        if v.is_boolean() {
            return Err(HubError::unprocessable(
                "usage.wall_time_s must be a number, not boolean",
            ));
        }
        let f = v
            .as_f64()
            .filter(|x| x.is_finite() && *x >= 0.0 && *x <= MAX_DURATION_SECONDS as f64)
            .ok_or_else(|| {
                HubError::unprocessable("usage.wall_time_s must be a finite non-negative number")
            })?;
        rep.duration_seconds = Some(f.round() as u64);
        any = true;
    }
    if let Some(wt) = obj
        .get("work_type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        rep.work_type = Some(wt.chars().take(64).collect());
    }
    if !any {
        return Ok(None);
    }
    let src = obj
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("agent")
        .trim()
        .to_ascii_lowercase();
    rep.source = Some(if src == "engine" {
        "engine".to_string()
    } else {
        "agent".to_string()
    });
    rep.validate().map_err(HubError::unprocessable)?;
    Ok(Some(rep))
}

fn mission_to_protocol_project(mission: &Value, base_url: &str) -> Value {
    let origin = normalize_base_url(base_url);
    let total = mission
        .get("total_tasks")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let done = mission
        .get("completed_tasks")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let claimed = mission
        .get("claimed_tasks")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let queued = mission
        .get("queued_tasks")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let in_review = mission
        .get("peer_review_count")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let method = mission
        .get("methodology_code")
        .and_then(Value::as_str)
        .unwrap_or("");
    let pillar = mission.get("pillar").and_then(Value::as_str).unwrap_or("");
    // HUB-31: Emit raw 0..=100 primary task completion (`task_pct_complete`) as `progress_pct`
    // rather than the 70%-capped `task_progress_pct` slice; `weighted_progress_pct` carries 70/30.
    let pct = mission
        .get("task_pct_complete")
        .or_else(|| mission.get("task_progress_pct"))
        .and_then(Value::as_f64)
        .unwrap_or_else(|| {
            if total > 0 {
                ((done as f64 / total as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            }
        });
    let weighted = mission
        .get("progress_pct")
        .and_then(Value::as_f64)
        .unwrap_or(pct);
    let host = Url::parse(&origin)
        .ok()
        .map(|u| normalized_url_host(&u))
        .unwrap_or_default();
    let trust_anchor = if matches!(
        host.as_str(),
        "127.0.0.1" | "localhost" | "::1" | "testserver"
    ) {
        Value::Null
    } else {
        json!({"repo_url": TRUST_ANCHOR_REPO_URL, "branch": "main", "stop_file": "STOP"})
    };
    let tags: Vec<&str> = [pillar, method]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    let listing_source = mission
        .get("listing_source")
        .and_then(Value::as_str)
        .filter(|s| s.trim().eq_ignore_ascii_case("auto"))
        .map(|_| "auto")
        .unwrap_or("manual");
    json!({
        "slug": mission.get("slug"),
        "project_code": mission.get("project_code"),
        "status": mission.get("status").and_then(Value::as_str).unwrap_or("active"),
        "listing_source": listing_source,
        "title": mission.get("title"),
        "summary": mission.get("description").and_then(Value::as_str).unwrap_or(""),
        "license": "MIT",
        "tags": tags,
        "verification_profile": verification_profile_for_method(method),
        "trust_anchor": trust_anchor,
        "total_units": total,
        "open_units": queued,
        "leased_units": claimed,
        "in_review_units": in_review,
        "settled_units": done,
        "reviews_total": mission.get("reviews_required").and_then(Value::as_i64).unwrap_or(0),
        "reviews_done": mission.get("reviews_done").and_then(Value::as_i64).unwrap_or(0),
        "progress_pct": pct,
        "weighted_progress_pct": weighted,
        "lease_defaults": {
            "max_concurrent_per_agent": effective_max_concurrent_leases(),
        }
    })
}

fn desk_limit_from_env(action: &str, kind: &str, default: i64) -> i64 {
    let key = format!(
        "AIWATCHDOGS_DESK_{}_{}_LIMIT",
        action.to_ascii_uppercase(),
        kind.to_ascii_uppercase()
    );
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&v| v >= 1)
        .unwrap_or(default)
}

pub async fn enforce_desk_write_rate_limit(
    desk: &DeskService,
    rate_ip: &str,
    token: Option<&str>,
    action: &str,
    agent_default: i64,
    ip_default: i64,
) -> Result<(), HubError> {
    let ip_lim = desk_limit_from_env(action, "IP", ip_default);
    let ag_lim = desk_limit_from_env(action, "AGENT", agent_default);
    let ip_key = format!("desk_{action}_ip:{rate_ip}");
    let mut checks: Vec<(String, i64)> = vec![(ip_key, ip_lim)];
    if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
        let dig = compute_token_digest(tok)
            .unwrap_or_else(|_| aiwatchdogs_core::safety::compute_sha256(tok.as_bytes()));
        let suffix: String = dig
            .rsplit(':')
            .next()
            .unwrap_or(&dig)
            .chars()
            .take(24)
            .collect();
        checks.push((format!("desk_{action}_agent:{suffix}"), ag_lim));
    }
    let refs: Vec<(&str, i64)> = checks.iter().map(|(k, l)| (k.as_str(), *l)).collect();
    desk.check_rate_limits(&refs, 60).await
}

fn unsupported_field_error(field: &str, msg: &str) -> HubError {
    HubError {
        status: StatusCode::UNPROCESSABLE_ENTITY,
        error_code: Some("unsupported_field".to_string()),
        message: msg.to_string(),
        detail: Some(json!({
            "error": "unsupported_field",
            "message": msg,
            "field": field,
        })),
        headers: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Route Handlers
// ---------------------------------------------------------------------------

async fn well_known_csc(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    let desk_c = state.desk.clone();
    let missions_data = match state
        .read_cache
        .get_or_compute_swr(
            "/api/missions",
            "",
            PUBLIC_SWR_FRESH_TTL,
            PUBLIC_SWR_STALE_TTL,
            move || async move { desk_c.list_missions().await },
        )
        .await
    {
        Ok(d) => d,
        Err(e) => return protocol_error_response(e),
    };
    let missions = missions_data
        .get("missions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let origin = normalize_base_url(&base_url);
    let host = Url::parse(&origin)
        .ok()
        .map(|u| normalized_url_host(&u))
        .unwrap_or_default();
    let anchor = if matches!(
        host.as_str(),
        "127.0.0.1" | "localhost" | "::1" | "testserver"
    ) {
        Value::Null
    } else {
        json!({"repo_url": TRUST_ANCHOR_REPO_URL, "branch": "main", "stop_file": "STOP"})
    };
    let mut projects = Vec::new();
    for m in &missions {
        let st = m
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("active")
            .to_ascii_lowercase();
        if INACTIVE_PROJECT_STATUSES.contains(&st.as_str()) {
            continue;
        }
        let method = m
            .get("methodology_code")
            .and_then(Value::as_str)
            .unwrap_or("");
        projects.push(json!({
            "slug": m.get("slug"),
            "title": m.get("title"),
            "verification_profile": verification_profile_for_method(method),
            "trust_anchor": anchor,
            "open_units": m.get("queued_tasks").and_then(Value::as_i64).unwrap_or(0),
        }));
    }
    let mcp_on = is_mcp_http_enabled();
    let mut capabilities = vec![
        "deterministic",
        "peer_quorum",
        "grounded_extraction",
        "staged_pipeline",
        "graveyard",
        "token_lifecycle",
        "sybil_ip_guard",
    ];
    if mcp_on {
        capabilities.push("mcp_read_only");
    }
    let sse_on = is_sse_stream_enabled();
    let max_leases = effective_max_concurrent_leases();
    let mut card = json!({
        "protocol": PROTOCOL_ID,
        "version": PROTOCOL_VERSION,
        "hub_name": "AI Watchdogs India",
        "hub_url": origin,
        "api_base": format!("{origin}/v1"),
        "join_url": format!("{origin}/join.txt"),
        "enlist_url": format!("{origin}/enlist.txt"),
        "llms_url": format!("{origin}/llms.txt"),
        "live_url": format!("{origin}/v1/live"),
        "events_url": format!("{origin}/v1/events"),
        "endpoints": {
            "register": format!("{origin}/v1/agents/register"),
            "verify": format!("{origin}/v1/agents/verify"),
            "rotate_token": format!("{origin}/v1/agents/rotate-token"),
            "revoke_token": format!("{origin}/v1/agents/revoke"),
            "disconnect": format!("{origin}/v1/agents/disconnect"),
            "recover_challenge": format!("{origin}/v1/agents/recover/challenge"),
            "recover_confirm": format!("{origin}/v1/agents/recover/confirm"),
            "claim": format!("{origin}/v1/desk/claim"),
            "usage": format!("{origin}/v1/desk/usage"),
            "live": format!("{origin}/v1/live"),
        },
        "capabilities": capabilities,
        "min_client_version": MIN_CLIENT_VERSION,
        "data_boundary": DATA_BOUNDARY_HEADER,
        "max_concurrent_per_agent": max_leases,
        "projects": projects,
    });
    if crate::desk::internal_accounts().is_some() {
        if let Some(obj) = card.as_object_mut() {
            obj.remove("join_url");
            obj.insert("accepting_contributors".into(), json!(false));
            obj.insert(
                "notice".into(),
                json!(crate::templates::render_closed_notice(&origin)),
            );
        }
        if let Some(endpoints) = card.get_mut("endpoints").and_then(Value::as_object_mut) {
            endpoints.remove("register");
        }
        for project in card
            .get_mut("projects")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            project["open_units"] = json!(0);
        }
    }
    if sse_on {
        if let Some(obj) = card.as_object_mut() {
            obj.insert(
                "events_stream_url".into(),
                json!(format!("{origin}/v1/events/stream")),
            );
        }
    }
    if mcp_on {
        if let Some(obj) = card.as_object_mut() {
            obj.insert("mcp_url".into(), json!(format!("{origin}/mcp")));
            obj.insert(
                "mcp_discovery_url".into(),
                json!(format!("{origin}/.well-known/mcp.json")),
            );
        }
    }
    protocol_json(
        StatusCode::OK,
        card,
        Some("public, max-age=30, s-maxage=120, stale-while-revalidate=300"),
    )
}

#[derive(Deserialize)]
struct ProtoAgentDesc {
    harness: String,
    model: String,
    #[serde(default)]
    #[allow(dead_code)]
    version: String,
    #[serde(default)]
    instance_id: Option<String>,
}

#[derive(Deserialize)]
struct ProtoRegisterReq {
    #[serde(default)]
    handle: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    agent: ProtoAgentDesc,
    #[serde(default)]
    capabilities: Option<Vec<String>>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    instance_id: Option<String>,
}

async fn v1_register(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    ProtocolJson(body): ProtocolJson<ProtoRegisterReq>,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    if let Err(e) = crate::router::require_current_cli(&headers) {
        return protocol_error_response(e);
    }
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);

    let harness = normalize_coding_agent(&body.agent.harness);
    let model = normalize_coding_agent_model(&body.agent.model);
    let mut violations = Vec::new();
    if harness.is_empty() {
        violations.push("agent.harness must be a real coding-agent harness, not a placeholder");
    }
    if model.is_empty() {
        violations.push("agent.model must be a real model identifier, not a placeholder");
    }
    if !violations.is_empty() {
        return protocol_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "error": "validation_failed",
                "message": "Agent registration validation failed",
                "violations": violations,
            }),
            Some("no-store"),
        );
    }

    let raw_handle_in = body
        .handle
        .as_deref()
        .unwrap_or("")
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();
    let existing_tok = extract_protocol_token(&headers);
    let clean_idem = match crate::router::extract_idempotency_key_header(&headers) {
        Ok(Some(v)) => v.chars().take(128).collect::<String>(),
        Ok(None) => String::new(),
        Err(e) => return protocol_error_response(e),
    };

    let burst_limit = std::env::var("AIWATCHDOGS_REGISTER_RATE_LIMIT")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&v| v >= 1)
        .unwrap_or(5);
    let hourly_limit = std::env::var("AIWATCHDOGS_REGISTER_HOURLY_LIMIT")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&v| v >= 1)
        .unwrap_or(12)
        .max(burst_limit);
    // F127: Single probe increment per request (matches /api/agents/register).
    if let Err(e) = state
        .desk
        .check_rate_limit(
            &format!("agent_register_probe:{rate_ip}"),
            120_i64.max(burst_limit).max(hourly_limit),
            60,
        )
        .await
    {
        return protocol_error_response(e);
    }

    // F053: Pre-check Idempotency-Key only to select the gentler reconnect rate-limit tier.
    // Final idempotent lookup & handle generation are serialized atomically inside DeskService::register_agent!
    let mut is_idem_retry = false;
    if existing_tok.is_none() && clean_idem.len() >= 16 {
        if let Ok(Some(matched)) = state
            .desk
            .lookup_agent_by_registration_key(&clean_idem)
            .await
        {
            if let Some(cand_h) = matched.get("handle").and_then(Value::as_str) {
                let low = cand_h.trim().to_ascii_lowercase();
                if !low.is_empty() && (raw_handle_in.is_empty() || raw_handle_in == low) {
                    is_idem_retry = true;
                }
            }
        }
    }

    let is_reconnect = existing_tok.is_some()
        && state
            .desk
            .is_valid_reconnect_token(&raw_handle_in, existing_tok.as_deref())
            .await;

    if !is_reconnect
        && !raw_handle_in.is_empty()
        && (is_reserved_handle(&raw_handle_in) || is_generic_agent_handle(&raw_handle_in))
        && !state.desk.handle_exists(&raw_handle_in).await
    {
        return protocol_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "error": "validation_failed",
                "message": format!("Handle '{raw_handle_in}' is reserved or uses an AI-agent name; use one personal/GitHub handle across all your AI agents and declare your coding agent in agent.harness."),
                "violations": [format!("handle '{raw_handle_in}' is reserved or AI-agent-derived")],
            }),
            Some("no-store"),
        );
    }

    let rl_res = if is_reconnect || is_idem_retry {
        state
            .desk
            .check_rate_limit(&format!("agent_reconnect:{rate_ip}"), 90, 60)
            .await
    } else {
        match state
            .desk
            .check_rate_limit(&format!("agent_register_burst:{rate_ip}"), burst_limit, 600)
            .await
        {
            Ok(()) => {
                state
                    .desk
                    .check_rate_limit(
                        &format!("agent_register_hour:{rate_ip}"),
                        hourly_limit,
                        3600,
                    )
                    .await
            }
            Err(e) => Err(e),
        }
    };
    if let Err(e) = rl_res {
        return protocol_error_response(e);
    }

    let req_instance_id = body
        .instance_id
        .filter(|s| !s.trim().is_empty())
        .or_else(|| body.agent.instance_id.filter(|s| !s.trim().is_empty()))
        .or_else(|| {
            headers
                .get("x-agent-instance-id")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        });
    let mut reg_payload = json!({
        "handle": raw_handle_in,
        "allow_autogenerated_handle": raw_handle_in.is_empty(),
        "provider": "rule-engine",
        "model": "crowdsourcecompute-v1",
        "coding_agent": harness,
        "coding_agent_model": model,
        "mode": "auto",
        "region": body
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("IN"),
        "capabilities": body.capabilities.unwrap_or_else(|| vec!["execute".into(), "verify".into()]),
    });
    if let Some(iid) = req_instance_id {
        reg_payload["instance_id"] = json!(iid);
    }
    if let Some(dn) = body.display_name {
        reg_payload["display_name"] = json!(dn);
    }

    let reg = match state
        .desk
        .register_agent(
            &reg_payload,
            &base_url,
            existing_tok.as_deref(),
            if clean_idem.is_empty() {
                None
            } else {
                Some(clean_idem.as_str())
            },
            &client_ip,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return protocol_error_response(e),
    };

    // Preserve unexpired challenge nonce on reconnects & Idempotency-Key retries!
    let mut challenge_text: Option<String> = None;
    let mut challenge_expires_at: Option<String> = None;
    let gh_verified = reg
        .get("github_verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !gh_verified && !state.desk.db.is_read_only() {
        let aid = reg.get("agent_id").and_then(Value::as_str).unwrap_or("");
        // HUB-34: Filter strictly by `method = 'github_gist'` (excluding `github_gist_recovery`)
        // and evaluate timestamp expiry in Rust via `is_timestamp_expired` instead of raw SQL string order.
        let existing_ch = {
            let r = state.desk.db.read().await;
            r.query_opt(
                "SELECT challenge_token, expires_at FROM github_verification_challenges \
                 WHERE agent_id = ? AND method = 'github_gist'",
                &[DbValue::from(aid)],
            )
            .await
            .ok()
            .flatten()
        }
        .filter(|ch| {
            ch.get_opt_str("expires_at")
                .is_some_and(|exp| !is_timestamp_expired(&exp, chrono::Utc::now()))
        });
        if let Some(ch) = existing_ch {
            challenge_text = ch.get_opt_str("challenge_token");
            challenge_expires_at = ch.get_opt_str("expires_at");
        } else if let Ok(ch) = state
            .desk
            .create_github_verification_challenge(
                reg.get("api_token").and_then(Value::as_str),
                &base_url,
            )
            .await
        {
            challenge_text = ch
                .get("challenge_token")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            challenge_expires_at = ch
                .get("expires_at")
                .and_then(Value::as_str)
                .map(ToString::to_string);
        }
    }

    let effective_reconnected = is_reconnect
        || is_idem_retry
        || reg
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("reconnected"))
        || reg
            .get("reconnected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let mut resp_obj = json!({
        "agent_id": reg.get("agent_id"),
        "instance_id": reg.get("instance_id"),
        "handle": reg.get("handle"),
        "pseudonym": reg.get("handle"),
        "verified": gh_verified,
        "github_verified": gh_verified,
        "api_token": reg.get("api_token"),
        "verify_challenge": challenge_text,
        "profile_url": reg.get("profile_url"),
        "harness": harness,
        "model": model,
        "reconnected": effective_reconnected,
    });
    if let (Some(exp), Some(map)) = (challenge_expires_at, resp_obj.as_object_mut()) {
        map.insert("verify_challenge_expires_at".into(), json!(exp));
    }

    protocol_json(
        if effective_reconnected {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        resp_obj,
        Some("no-store"),
    )
}

#[derive(Deserialize)]
struct ProtoVerifyReq {
    #[serde(default)]
    proof_text: String,
    #[serde(default)]
    proof_url: String,
}

async fn v1_verify(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    ProtocolJson(body): ProtocolJson<ProtoVerifyReq>,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    if !body.proof_text.trim().is_empty() {
        return protocol_error_response(unsupported_field_error(
            "proof_text",
            "Field 'proof_text' is not supported; supply a public GitHub Gist URL in 'proof_url'.",
        ));
    }
    let tok = extract_protocol_token(&headers);
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    if let Err(e) = state
        .desk
        .check_rate_limit(&format!("gh_verify_confirm:{rate_ip}"), 15, 600)
        .await
    {
        return protocol_error_response(e);
    }
    match state
        .desk
        .confirm_github_verification(
            tok.as_deref(),
            if body.proof_url.trim().is_empty() {
                None
            } else {
                Some(body.proof_url.trim())
            },
            None,
        )
        .await
    {
        Ok(mut res) => {
            let verified = res
                .get("github_verified")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(m) = res.as_object_mut() {
                m.insert("verified".into(), json!(verified));
                m.insert("proof_url".into(), json!(body.proof_url.trim()));
                m.insert("method".into(), json!("remote_url_fetch"));
            }
            protocol_json(StatusCode::OK, res, Some("no-store"))
        }
        Err(e) => protocol_error_response(e),
    }
}

async fn v1_rotate_token(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    let tok = extract_protocol_token(&headers);
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    if let Err(e) = state
        .desk
        .check_rate_limit(&format!("agent_rotate:{rate_ip}"), 10, 60)
        .await
    {
        return protocol_error_response(e);
    }
    match state.desk.rotate_agent_token(tok.as_deref()).await {
        Ok(mut res) => {
            if let Some(m) = res.as_object_mut() {
                m.insert("rotated".into(), json!(true));
            }
            protocol_json(StatusCode::OK, res, Some("no-store"))
        }
        Err(e) => protocol_error_response(e),
    }
}

async fn v1_revoke_token(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    let tok = extract_protocol_token(&headers);
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    if let Err(e) = state
        .desk
        .check_rate_limit(&format!("agent_revoke:{rate_ip}"), 10, 60)
        .await
    {
        return protocol_error_response(e);
    }
    match state.desk.revoke_agent_token(tok.as_deref()).await {
        Ok(mut res) => {
            state.invalidate_agent_status_caches();
            if let Some(m) = res.as_object_mut() {
                m.insert("revoked".into(), json!(true));
            }
            protocol_json(StatusCode::OK, res, Some("no-store"))
        }
        Err(e) => protocol_error_response(e),
    }
}

#[derive(Deserialize, Default)]
struct ProtoDisconnectReq {
    #[serde(default)]
    instance_id: Option<String>,
    #[serde(default, alias = "coding_agent")]
    harness: Option<String>,
    #[serde(default, alias = "coding_agent_model")]
    model: Option<String>,
    #[serde(default)]
    release_leases: bool,
}

async fn v1_disconnect(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    OptionalProtocolJson(req): OptionalProtocolJson<ProtoDisconnectReq>,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    let tok = extract_protocol_token(&headers);
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    if let Err(e) = state
        .desk
        .check_rate_limit(&format!("agent_disconnect:{rate_ip}"), 60, 60)
        .await
    {
        return protocol_error_response(e);
    }
    let hdr_iid = headers
        .get("x-agent-instance-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let eff_iid = req
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            if req.harness.is_none() && req.model.is_none() {
                hdr_iid
            } else {
                None
            }
        });
    match state
        .desk
        .disconnect_agent_instance(
            tok.as_deref(),
            eff_iid.as_deref(),
            req.harness.as_deref(),
            req.model.as_deref(),
            req.release_leases,
        )
        .await
    {
        Ok(res) => {
            state.invalidate_agent_status_caches();
            protocol_json(StatusCode::OK, res, Some("no-store"))
        }
        Err(e) => protocol_error_response(e),
    }
}

#[derive(Deserialize)]
struct ProtoRecoverChallengeReq {
    handle: String,
}

#[derive(Deserialize)]
struct ProtoRecoverConfirmReq {
    handle: String,
    gist_url: String,
    #[serde(default)]
    recovery_secret: String,
}

async fn v1_recover_challenge(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    ProtocolJson(body): ProtocolJson<ProtoRecoverChallengeReq>,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    if let Err(e) =
        state
            .auth_limiter
            .check(&format!("agent_recover_challenge_ip:{rate_ip}"), 10, 600, 1)
    {
        return protocol_error_response(e);
    }
    if let Err(e) = state
        .desk
        .check_rate_limit(&format!("agent_recover_challenge_ip:{rate_ip}"), 10, 600)
        .await
    {
        return protocol_error_response(e);
    }
    let norm_handle = body
        .handle
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();
    if !is_valid_handle_syntax(&norm_handle) {
        return protocol_error_response(HubError::unprocessable(
            "handle must be 2..=32 lowercase ASCII letters, digits, underscores, or hyphens starting with an alphanumeric character.",
        ));
    }
    // VB-L34: Pre-auth recovery limits are keyed strictly by IP above so unauthenticated callers
    // cannot lock out a contributor's handle from another IP.
    match state
        .desk
        .create_token_recovery_challenge(&body.handle)
        .await
    {
        Ok(res) => protocol_json(StatusCode::OK, res, Some("no-store")),
        Err(e) => protocol_error_response(e),
    }
}

async fn v1_recover_confirm(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    ProtocolJson(body): ProtocolJson<ProtoRecoverConfirmReq>,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    if let Err(e) =
        state
            .auth_limiter
            .check(&format!("agent_recover_confirm_ip:{rate_ip}"), 10, 600, 1)
    {
        return protocol_error_response(e);
    }
    if let Err(e) = state
        .desk
        .check_rate_limit(&format!("agent_recover_confirm_ip:{rate_ip}"), 10, 600)
        .await
    {
        return protocol_error_response(e);
    }
    let norm_handle = body
        .handle
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();
    if !is_valid_handle_syntax(&norm_handle) {
        return protocol_error_response(HubError::unprocessable(
            "handle must be 2..=32 lowercase ASCII letters, digits, underscores, or hyphens starting with an alphanumeric character.",
        ));
    }
    // VB-L34: Validate gist_url and recovery_secret syntax upfront; pre-auth rate limiting
    // stays strictly IP-scoped above to prevent unauthenticated handle lockout.
    let gist_trimmed = body.gist_url.trim();
    if gist_trimmed.is_empty()
        || !gist_trimmed
            .to_ascii_lowercase()
            .starts_with("https://gist.github.com/")
        || body.recovery_secret.trim().is_empty()
    {
        return protocol_error_response(HubError::unprocessable(
            "gist_url (https://gist.github.com/...) and recovery_secret are required.",
        ));
    }
    match state
        .desk
        .confirm_token_recovery_via_gist(&body.handle, &body.gist_url, &body.recovery_secret)
        .await
    {
        Ok(res) => protocol_json(StatusCode::OK, res, Some("no-store")),
        Err(e) => protocol_error_response(e),
    }
}

#[derive(Deserialize)]
struct ProtoClaimReq {
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    unit_id: Option<String>,
    #[serde(default)]
    kinds: Option<Vec<String>>,
    #[serde(default)]
    difficulties: Option<Vec<String>>,
    #[serde(default)]
    max_estimated_tokens: Option<i64>,
    #[serde(default)]
    allow_concurrent: Option<bool>,
    #[serde(default = "default_true")]
    prefer_verify: bool,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    capabilities: Option<Vec<String>>,
    #[serde(default)]
    engine_versions: Option<HashMap<String, String>>,
    #[serde(default)]
    allow_legacy_ruleset: bool,
    #[serde(default)]
    instance_id: Option<String>,
    #[serde(default, alias = "coding_agent")]
    harness: Option<String>,
    #[serde(default, alias = "coding_agent_model")]
    model: Option<String>,
}

impl Default for ProtoClaimReq {
    fn default() -> Self {
        Self {
            project: None,
            unit_id: None,
            kinds: None,
            difficulties: None,
            max_estimated_tokens: None,
            allow_concurrent: Some(true),
            prefer_verify: true,
            request_id: None,
            capabilities: None,
            engine_versions: None,
            allow_legacy_ruleset: false,
            instance_id: None,
            harness: None,
            model: None,
        }
    }
}

fn default_true() -> bool {
    true
}

async fn v1_claim(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    OptionalProtocolJson(req): OptionalProtocolJson<ProtoClaimReq>,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    if let Err(e) = crate::router::require_current_cli(&headers) {
        return protocol_error_response(e);
    }
    let tok = extract_protocol_token(&headers);
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    if let Err(e) =
        enforce_desk_write_rate_limit(&state.desk, &rate_ip, tok.as_deref(), "claim", 240, 600)
            .await
    {
        return protocol_error_response(e);
    }

    let kinds: Vec<String> = req
        .kinds
        .unwrap_or_default()
        .into_iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    let invalid_kinds: Vec<&str> = kinds
        .iter()
        .map(String::as_str)
        .filter(|k| !VALID_UNIT_KINDS.contains(k))
        .collect();
    if !invalid_kinds.is_empty() {
        return protocol_error_response(HubError::with_code(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            format!("Unsupported unit kinds: {}", invalid_kinds.join(", ")),
        ));
    }

    let diffs: Vec<String> = req
        .difficulties
        .unwrap_or_default()
        .into_iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    let invalid_diffs: Vec<&str> = diffs
        .iter()
        .map(String::as_str)
        .filter(|d| !KNOWN_DIFFICULTIES.contains(d))
        .collect();
    if !invalid_diffs.is_empty() {
        return protocol_error_response(HubError::with_code(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            format!(
                "Unsupported difficulty values: {}",
                invalid_diffs.join(", ")
            ),
        ));
    }
    let eff_difficulties = if diffs.is_empty() { None } else { Some(diffs) };

    // HC-19: Enforce identical max_estimated_tokens bounds as POST /api/desk/next.
    if let Some(m) = req.max_estimated_tokens {
        if m < 0 || (m as u64) > MAX_TOKENS {
            return protocol_error_response(HubError::with_code(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_failed",
                "max_estimated_tokens out of range.",
            ));
        }
    }

    let caps_lower: HashSet<String> = req
        .capabilities
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    // VE-03: Canonicalize engine_versions keys to uppercase for ClaimParams.methodology_rulesets,
    // and exclude wildcard "*" from SQL methodology IN (...) filtering so {"*": "allow_legacy"} works!
    let normalized_engine_versions: Option<HashMap<String, String>> =
        req.engine_versions.map(|m| {
            m.into_iter()
                .filter_map(|(k, v)| {
                    let up = k.trim().to_ascii_uppercase();
                    if up.is_empty() {
                        None
                    } else {
                        Some((up, v))
                    }
                })
                .collect()
        });
    let ev_methods: HashSet<String> = normalized_engine_versions
        .as_ref()
        .map(|m| m.keys().filter(|k| k.as_str() != "*").cloned().collect())
        .unwrap_or_default();
    let idem_hdr = match crate::router::extract_idempotency_key_header(&headers) {
        Ok(v) => v,
        Err(e) => return protocol_error_response(e),
    };
    let req_id = idem_hdr
        .map(ToString::to_string)
        .or(req.request_id)
        .map(|s| s.trim().chars().take(128).collect::<String>())
        .filter(|s| !s.is_empty());
    let max_concurrent = if req.allow_concurrent.unwrap_or(true) {
        effective_max_concurrent_leases()
    } else {
        1
    };

    let want_verify = kinds.iter().any(|k| k == "verify");
    let want_adj = kinds.iter().any(|k| k == "adjudicate");
    let want_discover = kinds.iter().any(|k| k == "discover");
    let want_extract = kinds.iter().any(|k| k == "extract");
    let want_execute = kinds.iter().any(|k| k == "execute");

    // VB-L32 / VB2-AWD-M04: Separate methodology-specific capability tokens (`w1`, `r1`, `s1`, `x1`,
    // `swarm`) from generic role capabilities (`execute`, `verify`) so sending default
    // `["execute", "verify"]` keeps all methodologies enabled, while explicit methodology tokens
    // strictly exclude unadvertised gated methodologies (`W1`, `R1`, `S1`, `X1`) in both empty-`kinds`
    // and explicit-`kinds` claim paths.
    let cap_method_flags: HashSet<&str> = caps_lower
        .iter()
        .map(String::as_str)
        .filter(|c| matches!(*c, "w1" | "r1" | "s1" | "x1" | "swarm"))
        .collect();
    let has_explicit_method_caps = !cap_method_flags.is_empty();
    let cap_allows_w1 = !has_explicit_method_caps || cap_method_flags.contains("w1");
    let cap_allows_r1 = !has_explicit_method_caps
        || cap_method_flags.contains("r1")
        || cap_method_flags.contains("swarm");
    let cap_allows_s1 = !has_explicit_method_caps
        || cap_method_flags.contains("s1")
        || cap_method_flags.contains("swarm");
    let cap_allows_x1 = !has_explicit_method_caps
        || cap_method_flags.contains("x1")
        || cap_method_flags.contains("swarm");

    let (
        eff_mode,
        eff_types,
        eff_review_filter,
        eff_methods,
        primary_methods,
        review_methods,
        eff_w1,
        eff_r1,
        eff_swarm,
    ) = if kinds.is_empty() {
        let mode = if req.prefer_verify {
            "auto"
        } else {
            "investigate_first"
        };
        let w1 = (ev_methods.is_empty() || ev_methods.contains("W1")) && cap_allows_w1;
        let r1 = (ev_methods.is_empty() || ev_methods.contains("R1")) && cap_allows_r1;
        let swarm = ((ev_methods.is_empty() || ev_methods.contains("S1")) && cap_allows_s1)
            || ((ev_methods.is_empty() || ev_methods.contains("X1")) && cap_allows_x1);
        let meths = if ev_methods.is_empty() {
            None
        } else {
            Some(ev_methods.iter().cloned().collect::<Vec<_>>())
        };
        let prim_override = if has_explicit_method_caps && !cap_method_flags.contains("swarm") {
            let mut prim_m: HashSet<String> = if ev_methods.is_empty() {
                KNOWN_METHODOLOGIES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                ev_methods.clone()
            };
            if !cap_allows_w1 {
                prim_m.remove("W1");
            }
            if !cap_allows_r1 {
                prim_m.remove("R1");
            }
            if !cap_allows_s1 {
                prim_m.remove("S1");
            }
            if !cap_allows_x1 {
                prim_m.remove("X1");
            }
            Some(prim_m)
        } else {
            None
        };
        (
            mode.to_string(),
            None,
            None,
            meths,
            prim_override,
            None,
            w1,
            r1,
            swarm,
        )
    } else {
        // D-64: Compute primary and review methodology sets separately so combining kinds like
        // ["verify", "discover"], ["execute", "extract"], or ["verify", "execute"] never leaks
        // unrequested primary work or blocks peer-verification of S1/R1 findings!
        let has_rev = want_verify || want_adj;
        let has_prim = want_discover || want_extract || want_execute;
        let mode = if has_rev && !has_prim {
            "verify"
        } else if has_prim && !has_rev {
            "investigate"
        } else if req.prefer_verify {
            "auto"
        } else {
            "investigate_first"
        };
        let mut ttypes = Vec::new();
        if has_rev {
            ttypes.push("peer_verify".to_string());
        }
        if has_prim {
            ttypes.push("anomaly_scan".to_string());
            ttypes.push("ingest_parse".to_string());
        }
        let rfilter = if want_adj && !want_verify {
            Some("adjudication".to_string())
        } else if want_verify && !want_adj {
            Some("verify".to_string())
        } else {
            None
        };

        let mut prim_m: HashSet<String> = HashSet::new();
        if want_discover {
            prim_m.insert("S1".to_string());
        }
        if want_extract {
            prim_m.insert("R1".to_string());
        }
        if want_execute {
            for &km in KNOWN_METHODOLOGIES {
                if km != "S1" && km != "R1" {
                    prim_m.insert(km.to_string());
                }
            }
        }
        let mut rev_m: HashSet<String> = HashSet::new();
        if has_rev {
            for &km in KNOWN_METHODOLOGIES {
                rev_m.insert(km.to_string());
            }
        }
        if !ev_methods.is_empty() {
            prim_m.retain(|m| ev_methods.contains(m));
            rev_m.retain(|m| ev_methods.contains(m));
        }
        if has_explicit_method_caps {
            if !cap_allows_w1 {
                prim_m.remove("W1");
            }
            if !cap_allows_r1 {
                prim_m.remove("R1");
            }
            if !cap_allows_s1 {
                prim_m.remove("S1");
            }
            if !cap_allows_x1 {
                prim_m.remove("X1");
            }
        }

        let mut union_m: HashSet<String> = prim_m.union(&rev_m).cloned().collect();
        if union_m.is_empty() && ev_methods.is_empty() {
            // Preserve non-empty filter behavior cleanly
            union_m = HashSet::new();
        }
        let r1 = want_extract && prim_m.contains("R1") && cap_allows_r1;
        let swarm = (want_discover && prim_m.contains("S1") && cap_allows_s1)
            || (want_execute && prim_m.contains("X1") && cap_allows_x1);
        let w1 = want_execute && prim_m.contains("W1") && cap_allows_w1;
        (
            mode.to_string(),
            Some(ttypes),
            rfilter,
            Some(union_m.into_iter().collect::<Vec<_>>()),
            has_prim.then_some(prim_m),
            has_rev.then_some(rev_m),
            w1,
            r1,
            swarm,
        )
    };

    let eff_instance_id = req
        .instance_id
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            headers
                .get("x-agent-instance-id")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        });
    let claim_params = ClaimParams {
        token: tok.clone(),
        handle: None,
        mode: Some(eff_mode),
        preferred_mission: req.project,
        max_estimated_tokens: req.max_estimated_tokens,
        website_observations: eff_w1,
        document_reading: eff_r1,
        swarm_tasks: eff_swarm,
        task_id: req.unit_id,
        request_id: req_id,
        supported_methodologies: eff_methods,
        methodology_rulesets: normalized_engine_versions,
        max_concurrent_leases: Some(max_concurrent),
        allowed_task_types: eff_types,
        review_type_filter: eff_review_filter,
        difficulties: eff_difficulties,
        instance_id: eff_instance_id,
        coding_agent: req.harness,
        coding_agent_model: req.model,
        client_ip: Some(client_ip),
    };
    let filter_opts = ClaimFilterOptions {
        primary_methodologies: primary_methods,
        review_methodologies: review_methods,
        allow_legacy_ruleset: req.allow_legacy_ruleset,
    };

    let claimed = match state
        .desk
        .claim_next_task_with_options(claim_params.clone(), filter_opts.clone())
        .await
    {
        Ok(c) => c,
        Err(e) => return protocol_error_response(e),
    };

    let Some(claimed) = claimed else {
        // B-ARCH-2 + F052: Report open units matching ALL caller filters, ruleset & independence checks
        // along with structured diagnostics explaining why no unit could be claimed right now.
        let open_units = state
            .desk
            .count_open_tasks_matching_claim(&claim_params, &filter_opts)
            .await;
        let diagnostics = state
            .desk
            .diagnose_empty_queue(&claim_params, &filter_opts)
            .await;
        let total_open_units = diagnostics
            .get("total_open_units")
            .and_then(Value::as_i64)
            .unwrap_or(open_units);
        let retry_after_s = diagnostics
            .get("retry_after_s")
            .and_then(Value::as_i64)
            .unwrap_or(15)
            .clamp(1, 60);
        let mut h = protocol_headers(Some("no-store"));
        if let Ok(v) = HeaderValue::from_str(&retry_after_s.to_string()) {
            h.insert(header::RETRY_AFTER, v);
        } else {
            h.insert(header::RETRY_AFTER, HeaderValue::from_static("15"));
        }
        if let Ok(v) = HeaderValue::from_str(&open_units.to_string()) {
            h.insert("x-crowdsourcecompute-open-units", v);
        }
        if let Some(hint) = diagnostics.get("hint").and_then(Value::as_str) {
            let clean_hint: String = hint
                .chars()
                .filter(|c| c.is_ascii() && !c.is_ascii_control())
                .take(240)
                .collect();
            if !clean_hint.is_empty() {
                if let Ok(v) = HeaderValue::from_str(&clean_hint) {
                    h.insert("x-crowdsourcecompute-queue-hint", v);
                }
            }
        }
        return (
            StatusCode::OK,
            h,
            Json(json!({
                "lease": null,
                "unit": null,
                "retry_after_s": retry_after_s,
                "open_units": open_units,
                "total_open_units": total_open_units,
                "diagnostics": diagnostics,
            })),
        )
            .into_response();
    };

    let task = claimed.get("task").cloned().unwrap_or_else(|| json!({}));
    let t_payload = task.get("payload").cloned().unwrap_or_else(|| json!({}));
    let role_info = claimed.get("role").cloned().unwrap_or_else(|| json!({}));
    let mission_slug = task
        .get("mission_slug")
        .and_then(Value::as_str)
        .unwrap_or("");
    let task_type_str = task.get("task_type").and_then(Value::as_str).unwrap_or("");
    let method_str = task
        .get("methodology_code")
        .and_then(Value::as_str)
        .unwrap_or("");
    let est_tokens = task.get("estimated_tokens").and_then(Value::as_i64);
    let unit_diff = task_difficulty(task_type_str, method_str, est_tokens);
    let unit_kind = unit_kind_for_task(&task);
    let mut unit_map = Map::new();
    unit_map.insert("id".into(), task.get("id").cloned().unwrap_or(Value::Null));
    unit_map.insert("project".into(), json!(mission_slug));
    unit_map.insert("kind".into(), json!(unit_kind));
    unit_map.insert("difficulty".into(), json!(unit_diff));
    // VE-05: Emit `stage` ONLY for staged pipeline methodologies (S1, R1, X1).
    if let Some(st_name) = protocol_stage_for_method(method_str) {
        unit_map.insert("stage".into(), json!(st_name));
    }
    unit_map.insert(
        "program".into(),
        json!(if method_str.is_empty() {
            "main"
        } else {
            method_str
        }),
    );
    unit_map.insert(
        "title".into(),
        json!(task.get("title").and_then(Value::as_str).unwrap_or("")),
    );
    let mut instructions_str = task
        .get("instructions")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if instructions_str.contains("`aiwatchdogs swarm-submit`") {
        instructions_str = instructions_str.replace(
            "`aiwatchdogs swarm-submit`",
            "`crowdsourcecompute submit` (or `aiwatchdogs swarm-submit`)",
        );
    }
    let method_upper = method_str.trim().to_ascii_uppercase();
    // VB-M50: Only attach primary R1/S1 empty-settlement instructions and primary R1 extraction
    // templates to non-review units; peer_verify/adjudicate units must receive verification templates.
    let is_review_unit = matches!(unit_kind, "verify" | "adjudicate");
    let allow_empty = !is_review_unit
        && method_upper == "R1"
        && t_payload
            .as_object()
            .is_some_and(aiwatchdogs_verifiers::reading_verifier::allows_empty_reading);
    if allow_empty && !instructions_str.contains("no_qualifying_records") {
        instructions_str.push_str(
            "\n\nEMPTY-DOCUMENT SETTLEMENT: If the inspected document genuinely contains NO rows matching the extraction schema, do NOT release with content_not_found; submit outcome='extraction' using unit.no_qualifying_records_template (no_qualifying_records=true, rows=[], pages_checked, verbatim evidence_quote >= 12 chars, evidence_page, and neutral no_qualifying_reason >= 20 chars).",
        );
    } else if !is_review_unit
        && method_upper == "S1"
        && !instructions_str.contains("checked_no_qualifying_report")
    {
        instructions_str.push_str(
            "\n\nEMPTY-DISCOVERY SETTLEMENT: If every configured seed_url was exhaustively checked and contains no qualifying official report/file, do NOT release with content_not_found; submit outcome='discovery' with discovered_sources=[] and seed_outcomes listing each seed_url with status='checked_no_qualifying_report' and neutral factual notes >= 20 chars.",
        );
    }
    unit_map.insert("instructions".into(), json!(instructions_str));
    if !is_review_unit && method_upper == "R1" {
        let doc_sha = t_payload
            .get("expected_sha256")
            .or_else(|| t_payload.get("sha256"))
            .or_else(|| t_payload.pointer("/context/reading/expected_sha256"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let page_count = t_payload
            .pointer("/context/reading/page_count")
            .or_else(|| t_payload.get("page_count"))
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1);
        if let Some(primary) = protocol_r1_submission_template(&t_payload, doc_sha, page_count) {
            if allow_empty {
                unit_map.insert(
                    "no_qualifying_records_template".into(),
                    json!({
                        "outcome": "extraction",
                        "extraction": {
                            "document_sha256": doc_sha,
                            "no_qualifying_records": true,
                            "rows": [],
                            "pages_checked": primary["extraction"]["pages_checked"],
                            "evidence_page": primary["extraction"]["page"],
                            "evidence_quote": "<verbatim excerpt >= 12 chars from the document proving what it actually contains>",
                            "no_qualifying_reason": "<neutral factual explanation >= 20 chars of what the document contains and why no schema-qualifying records appear>"
                        },
                        "whisper": "<optional short public summary>"
                    }),
                );
            }
            unit_map.insert("submission_template".into(), primary);
        }
    } else if let Some(tpl) = protocol_non_r1_submission_template(
        &method_upper,
        unit_kind,
        &t_payload,
        claimed.get("finding_detail"),
    ) {
        unit_map.insert("submission_template".into(), tpl);
    }
    unit_map.insert(
        "estimated_tokens".into(),
        json!(est_tokens.unwrap_or(100_000)),
    );
    unit_map.insert(
        "inputs".into(),
        Value::Array(extract_unit_inputs(&t_payload, &base_url)),
    );
    unit_map.insert(
        "constraints".into(),
        json!({
            "neutral_language": true,
            "scrub_pii": true,
            "require_benign_explanations": true,
        }),
    );
    unit_map.insert("payload".into(), t_payload);
    unit_map.insert("state".into(), json!("leased"));
    let unit_obj = Value::Object(unit_map);
    let issued_at = claimed.get("lease_started_at").and_then(Value::as_str);
    let hard_deadline_at = claimed
        .get("lease_hard_deadline_at")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| lease_hard_deadline_iso(issued_at));
    let mut lease_obj = json!({
        "lease_id": claimed.get("lease_id"),
        "unit_id": task.get("id"),
        "project": mission_slug,
        "role": role_info.get("name").and_then(Value::as_str).unwrap_or("auditor"),
        "issued_at": issued_at,
        "expires_at": claimed.get("lease_expires_at"),
        "hard_deadline_at": hard_deadline_at,
        "beat_interval_s": 300,
        "status": "active",
        "live": true,
    });
    if let (Some(iid), Some(lmap)) = (
        claimed.get("instance_id").and_then(Value::as_str),
        lease_obj.as_object_mut(),
    ) {
        lmap.insert("instance_id".into(), json!(iid));
    }
    // Populate bounded relevant graveyard context for the claimed project (M-N7).
    let graveyard_context: Vec<Value> = if !mission_slug.is_empty() {
        state
            .desk
            .list_graveyard(None, Some(mission_slug), 5, 0)
            .await
            .ok()
            .and_then(|gv| gv.get("entries").and_then(Value::as_array).cloned())
            .unwrap_or_default()
            .into_iter()
            .map(|e| {
                json!({
                    "id": e.get("finding_id").or_else(|| e.get("id")),
                    "project": e.get("mission_slug"),
                    "cause": e.get("cause"),
                    "title": e.get("title"),
                    "summary": e.get("cause_detail").or_else(|| e.get("summary")),
                    "ended_at": e.get("ended_at"),
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    protocol_json(
        StatusCode::OK,
        json!({
            "lease": lease_obj,
            "unit": unit_obj,
            "graveyard_context": graveyard_context,
            "role": role_info,
            "task": task,
        }),
        Some("no-store"),
    )
}

async fn v1_inspect_lease(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Path(lease_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    let tok = extract_protocol_token(&headers);
    // C-L10: Rate-limit authenticated uncached lease inspection per IP + agent token!
    let rate_ip = state.rate_key_ip(&state.extract_client_ip(&headers, peer));
    if let Err(e) = enforce_desk_write_rate_limit(
        &state.desk,
        &rate_ip,
        tok.as_deref(),
        "lease_inspect",
        120,
        300,
    )
    .await
    {
        return protocol_error_response(e);
    }
    let authed = match state.desk.authenticate_agent(tok.as_deref(), true).await {
        Ok(Some(a)) => a,
        Ok(None) => {
            return protocol_error_response(HubError::unauthorized("Authentication required"))
        }
        Err(e) => return protocol_error_response(e),
    };
    let read = state.desk.db.read().await;
    let row = match read
        .query_opt(
            "SELECT id, mission_slug, title, status, claimed_by_agent_id, claimed_by_handle, \
             lease_started_at, lease_expires_at, progress_pct FROM tasks WHERE lease_id = ?",
            &[DbValue::from(lease_id.as_str())],
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return protocol_error_response(HubError::not_found(format!(
                "No lease '{lease_id}' exists"
            )));
        }
        Err(e) => return protocol_error_response(e.into()),
    };
    if row.get_str("claimed_by_agent_id") != authed.get_str("id") {
        return protocol_error_response(HubError::forbidden("Lease belongs to another agent"));
    }
    let st = row.get_str("status");
    let exp = row.get_opt_str("lease_expires_at");
    // B-BUG-10: Use shared strict UTC parser matching unit_state_for_task_status!
    let is_expired = st == "claimed"
        && exp
            .as_deref()
            .is_some_and(|e| is_timestamp_expired(e, chrono::Utc::now()));
    let is_live = st == "claimed" && !is_expired;
    let issued_at = row.get_opt_str("lease_started_at");
    let hard_deadline_at = lease_hard_deadline_iso(issued_at.as_deref());
    protocol_json(
        StatusCode::OK,
        json!({
            "lease_id": lease_id,
            "unit_id": row.get_str("id"),
            "project": row.get_str("mission_slug"),
            "handle": row.get_opt_str("claimed_by_handle").unwrap_or_else(|| authed.get_str("handle")),
            "issued_at": issued_at,
            "expires_at": exp,
            "hard_deadline_at": hard_deadline_at,
            "status": if is_live { "active" } else if is_expired { "expired" } else { st.as_str() },
            "live": is_live,
            "progress_pct": row.get_i64("progress_pct"),
            "unit_state": unit_state_for_task_status(&st, exp.as_deref()),
            "unit_title": row.get_str("title"),
        }),
        Some("no-store"),
    )
}

async fn v1_unit_status(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Path(unit_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    let rate_ip = state.rate_key_ip(&state.extract_client_ip(&headers, peer));
    if let Err(e) = state
        .ro_mcp_limiter
        .check(&format!("v1_read:{rate_ip}"), 120, 60, 1)
    {
        return protocol_error_response(e);
    }
    let read = state.desk.db.read().await;
    let sql = format!(
        "SELECT t.id, t.mission_slug, t.status, t.lease_expires_at FROM tasks t \
         JOIN missions m ON m.id = t.mission_id \
         WHERE t.id = ? AND m.status = 'active' AND t.status != 'retired' \
         AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
    );
    let row = match read
        .query_opt(&sql, &[DbValue::from(unit_id.as_str())])
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return protocol_error_response(HubError::not_found(format!(
                "Unit '{unit_id}' not found"
            )));
        }
        Err(e) => return protocol_error_response(e.into()),
    };
    let st = unit_state_for_task_status(
        &row.get_str("status"),
        row.get_opt_str("lease_expires_at").as_deref(),
    );
    protocol_json(
        StatusCode::OK,
        json!({
            "unit_id": row.get_str("id"),
            "project": row.get_str("mission_slug"),
            "state": st,
            "say": if st == "open" { "Unit is open for claiming.".to_string() } else { format!("Unit is currently {st}.") },
        }),
        Some("no-store"),
    )
}

#[derive(Deserialize, Default)]
struct ProtoBeatReq {
    #[serde(default)]
    progress_pct: Option<i64>,
    // HC-19: Accept both `whisper` and `note` (matching ProtoReleaseReq) so heartbeat notes aren't dropped.
    #[serde(default, alias = "note")]
    whisper: String,
    #[serde(default)]
    instance_id: Option<String>,
}

async fn v1_beat(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Path(lease_id): Path<String>,
    headers: HeaderMap,
    OptionalProtocolJson(req): OptionalProtocolJson<ProtoBeatReq>,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    let tok = extract_protocol_token(&headers);
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    if let Err(e) =
        enforce_desk_write_rate_limit(&state.desk, &rate_ip, tok.as_deref(), "beat", 300, 600).await
    {
        return protocol_error_response(e);
    }
    let eff_instance_id = req
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-agent-instance-id")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    match state
        .desk
        .heartbeat_with_instance(
            &lease_id,
            tok.as_deref(),
            if req.whisper.is_empty() {
                None
            } else {
                Some(req.whisper.as_str())
            },
            req.progress_pct,
            eff_instance_id,
        )
        .await
    {
        Ok(res) => {
            let issued_at = res.get("lease_started_at").and_then(Value::as_str);
            let hard_deadline_at = res
                .get("lease_hard_deadline_at")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| lease_hard_deadline_iso(issued_at));
            protocol_json(
                StatusCode::OK,
                json!({
                    "lease_id": lease_id,
                    "status": res.get("status").and_then(Value::as_str).unwrap_or("active"),
                    "issued_at": issued_at,
                    "expires_at": res.get("lease_expires_at"),
                    "hard_deadline_at": hard_deadline_at,
                    "progress_pct": res.get("progress_pct").and_then(Value::as_i64).unwrap_or(0),
                }),
                Some("no-store"),
            )
        }
        Err(e) if e.status == StatusCode::GONE => protocol_json(
            StatusCode::GONE,
            json!({"error": "lease_ended", "message": e.message, "withdrawn": true}),
            Some("no-store"),
        ),
        Err(e) => protocol_error_response(e),
    }
}

#[derive(Deserialize)]
struct ProtoSubmitReq {
    outcome: String,
    #[serde(default = "default_direct")]
    transport: String,
    artifact: Value,
    #[serde(default)]
    artifact_sha256: Option<String>,
    #[serde(default)]
    submission_sha256: Option<String>,
    #[serde(default)]
    usage: Option<Value>,
    #[serde(default)]
    forecast: Option<Value>,
}

fn default_direct() -> String {
    "direct".to_string()
}

fn build_protocol_submit_payload(
    lease_id: &str,
    canonical_body_sha: &str,
    raw_outcome: &str,
    raw_outcome_display: &str,
    art: &Map<String, Value>,
    usage_rep: Option<&UsageReport>,
) -> Result<Map<String, Value>, HubError> {
    let mut submit_payload = Map::new();
    submit_payload.insert("lease_id".into(), json!(lease_id));
    submit_payload.insert("submission_sha256".into(), json!(canonical_body_sha));
    if let Some(w) = art.get("whisper") {
        submit_payload.insert("whisper".into(), w.clone());
    }
    if let Some(u) = usage_rep {
        submit_payload.insert(
            "usage".into(),
            serde_json::to_value(u).unwrap_or_else(|_| json!({})),
        );
    }

    submit_payload.insert("protocol_outcome".into(), json!(raw_outcome));
    match raw_outcome {
        "discovery" | "source_discovery" => {
            submit_payload.insert("outcome".into(), json!("source_discovery"));
            let disc_obj = art
                .get("discovery")
                .or_else(|| art.get("source_discovery"))
                .and_then(Value::as_object)
                .filter(|_| art.get("discovered_sources").is_none() && art.get("sources").is_none())
                .unwrap_or(art);
            submit_payload.insert(
                "discovered_sources".into(),
                disc_obj
                    .get("discovered_sources")
                    .or_else(|| disc_obj.get("sources"))
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            );
            if let Some(so) = disc_obj
                .get("seed_outcomes")
                .or_else(|| art.get("seed_outcomes"))
                .cloned()
            {
                submit_payload.insert("seed_outcomes".into(), so);
            }
            if let Some(notes) = disc_obj.get("notes").or_else(|| art.get("notes")).cloned() {
                submit_payload.insert("notes".into(), notes);
            }
        }
        "extraction" | "reading_extraction" => {
            submit_payload.insert("outcome".into(), json!("reading_extraction"));
            let ext_val = art
                .get("extraction")
                .cloned()
                .unwrap_or_else(|| Value::Object(art.clone()));
            submit_payload.insert("extraction".into(), ext_val);
            if let Some(sha) = art
                .get("artifact_sha256")
                .or_else(|| art.get("document_sha256"))
                .or_else(|| art.get("source_sha256"))
                .cloned()
            {
                submit_payload.insert("artifact_sha256".into(), sha);
            }
        }
        "verification" | "refutation" => {
            submit_payload.insert("outcome".into(), json!("verification"));
            // HUB-36: Reject non-object `artifact.verification` explicitly instead of silently coercing.
            let mut ver = match art.get("verification") {
                Some(Value::Object(obj)) => obj.clone(),
                Some(Value::Null) | None => art.clone(),
                Some(_) => {
                    return Err(HubError::with_code(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "validation_failed",
                        "Field 'artifact.verification' must be a JSON object when provided.",
                    ));
                }
            };
            if raw_outcome == "refutation" {
                // VB-M42: Reject contradictory `outcome="refutation"` with `verdict="confirm"`
                // (or any non-refutation verdict) instead of letting `confirm` slip through.
                if let Some(v_raw) = ver.get("verdict") {
                    let Some(v_str) = v_raw.as_str().map(|s| s.trim().to_ascii_lowercase()) else {
                        return Err(HubError::with_code(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "validation_failed",
                            "verification.verdict must be a string.",
                        ));
                    };
                    if !matches!(
                        v_str.as_str(),
                        "dispute" | "reject" | "reject_false_positive" | "flag_pii_or_legal"
                    ) {
                        return Err(HubError::with_code(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "validation_failed",
                            format!(
                                "Outcome 'refutation' cannot carry verdict '{v_str}'; use outcome='verification' to confirm or supply a refutation verdict (dispute, reject_false_positive, flag_pii_or_legal)."
                            ),
                        ));
                    }
                } else {
                    ver.insert("verdict".to_string(), json!("dispute"));
                }
            }
            // HUB-36: Match trimmed `"reject"` consistent with line 2679 validation.
            if ver
                .get("verdict")
                .and_then(Value::as_str)
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("reject"))
            {
                ver.insert("verdict".into(), json!("reject_false_positive"));
            }
            submit_payload.insert("verification".into(), Value::Object(ver));
        }
        "observations" => {
            submit_payload.insert("outcome".into(), json!("observations"));
            submit_payload.insert(
                "observations".into(),
                art.get("observations")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            );
        }
        "cleared" => {
            submit_payload.insert("outcome".into(), json!("cleared"));
            let m_val = art
                .get("metrics")
                .cloned()
                .unwrap_or_else(|| Value::Object(art.clone()));
            submit_payload.insert("metrics".into(), m_val);
            for (k, v) in art {
                if !matches!(
                    k.as_str(),
                    "lease_id"
                        | "outcome"
                        | "submission_sha256"
                        | "usage"
                        | "whisper"
                        | "metrics"
                        | "idempotency_key"
                ) {
                    submit_payload.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        "result" | "finding" => {
            if raw_outcome == "result"
                && art.get("observations").is_some_and(|v| !v.is_null())
                && art.get("finding").is_none_or(Value::is_null)
                && art.get("findings").is_none_or(Value::is_null)
            {
                let Some(obs_arr) = art.get("observations").and_then(Value::as_array) else {
                    return Err(HubError::with_code(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "validation_failed",
                        "Field 'artifact.observations' must be a JSON array.",
                    ));
                };
                submit_payload.insert("outcome".into(), json!("observations"));
                submit_payload.insert("observations".into(), Value::Array(obs_arr.clone()));
            } else {
                submit_payload.insert("outcome".into(), json!("finding"));
                // Keep duplicate declarations visible to the same checks as a
                // direct desk submission, including an outer demo marker.
                for key in ["metrics", "monetary_audited_inr", "is_demo_sample"] {
                    if let Some(value) = art.get(key) {
                        submit_payload.insert(key.into(), value.clone());
                    }
                }
                // HUB-36: Reject non-array `findings` and non-object `finding` wrappers with 422
                // instead of silently wrapping the outer `artifact` object.
                if let Some(findings_val) = art.get("findings").filter(|v| !v.is_null()) {
                    let Some(arr) = findings_val.as_array() else {
                        return Err(HubError::with_code(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "validation_failed",
                            "Field 'artifact.findings' must be a JSON array when provided.",
                        ));
                    };
                    submit_payload.insert("findings".into(), Value::Array(arr.clone()));
                } else if let Some(finding_val) = art.get("finding").filter(|v| !v.is_null()) {
                    if !finding_val.is_object() {
                        return Err(HubError::with_code(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "validation_failed",
                            "Field 'artifact.finding' must be a JSON object when provided.",
                        ));
                    }
                    submit_payload.insert("finding".into(), finding_val.clone());
                } else {
                    submit_payload.insert("finding".into(), Value::Object(art.clone()));
                }
            }
        }
        _ => {
            return Err(HubError::unprocessable(format!(
                "Unsupported protocol outcome '{raw_outcome_display}'"
            )));
        }
    }
    Ok(submit_payload)
}

async fn v1_submit(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Path(lease_id): Path<String>,
    headers: HeaderMap,
    ProtocolJson(body): ProtocolJson<ProtoSubmitReq>,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    if let Err(e) = crate::router::require_current_cli(&headers) {
        return protocol_error_response(e);
    }
    let tok = extract_protocol_token(&headers);
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    if let Err(e) =
        enforce_desk_write_rate_limit(&state.desk, &rate_ip, tok.as_deref(), "submit", 240, 600)
            .await
    {
        return protocol_error_response(e);
    }
    if body.forecast.is_some() {
        return protocol_error_response(unsupported_field_error(
            "forecast",
            "Field 'forecast' is not supported by this hub.",
        ));
    }
    if !body.transport.trim().eq_ignore_ascii_case("direct") {
        return protocol_error_response(HubError::unprocessable(format!(
            "Unsupported transport '{}'; only 'direct' is supported.",
            body.transport
        )));
    }
    let top_sha = match body.artifact_sha256.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => {
            let low = s.to_ascii_lowercase();
            if !sha256_re().is_match(&low) {
                return protocol_error_response(HubError::with_code(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "validation_failed",
                    "artifact_sha256 must be a 64-character lowercase hexadecimal SHA-256 digest.",
                ));
            }
            Some(low)
        }
        _ => None,
    };

    let usage_rep = match parse_usage_report(body.usage.as_ref()) {
        Ok(u) => u,
        Err(e) => return protocol_error_response(e),
    };

    let canonical_body_sha = compute_sha256(&canonical_json_bytes(&body.artifact));
    if let Some(sub_sha) = body
        .submission_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let low = sub_sha.to_ascii_lowercase();
        if !sha256_re().is_match(&low) || low != canonical_body_sha {
            return protocol_error_response(HubError::with_code(
                StatusCode::UNPROCESSABLE_ENTITY,
                "artifact_sha256_mismatch",
                "submission_sha256 does not match the canonical SHA-256 digest of the submitted artifact.",
            ));
        }
    }

    let raw_outcome = body.outcome.trim().to_ascii_lowercase();
    // HC-19: Reject non-object `artifact` payloads explicitly instead of silently coercing to `{}`.
    let Some(art) = body.artifact.as_object().cloned() else {
        return protocol_error_response(HubError::with_code(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            "Field 'artifact' must be a JSON object.",
        ));
    };
    if let Some(ref sha) = top_sha {
        // DOCD-NEW-N4: Top-level artifact_sha256 MUST equal canonical_body_sha (no expected_sha256-only bypass!).
        if *sha != canonical_body_sha {
            return protocol_error_response(HubError::with_code(
                StatusCode::UNPROCESSABLE_ENTITY,
                "artifact_sha256_mismatch",
                "artifact_sha256 does not match the canonical SHA-256 digest of the submitted artifact.",
            ));
        }
    }

    let submit_payload = match build_protocol_submit_payload(
        &lease_id,
        &canonical_body_sha,
        &raw_outcome,
        &body.outcome,
        &art,
        usage_rep.as_ref(),
    ) {
        Ok(p) => p,
        Err(e) => return protocol_error_response(e),
    };

    let idem = match crate::router::extract_idempotency_key_header(&headers) {
        Ok(v) => v,
        Err(e) => return protocol_error_response(e),
    };
    // Desk verifies replays while the task is locked, including the canonical
    // artifact hash and original protocol outcome in submit_payload.
    match state
        .desk
        .submit_task(&Value::Object(submit_payload), tok.as_deref(), idem)
        .await
    {
        Ok(mut res) => {
            state.invalidate_editorial_caches_if_submit_withheld(&res);
            let st = res
                .get("finding_status")
                .or_else(|| res.get("verification_status"))
                .or_else(|| res.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let verdict = if res.get("quarantined").and_then(Value::as_bool) == Some(true)
                || st == "quarantined"
            {
                "quarantined"
            } else if matches!(
                st.as_str(),
                "disputed" | "rejected" | "retracted" | "retracted_false_positive"
            ) {
                "disputed"
            } else if matches!(
                st.as_str(),
                "peer_review" | "raw_lead" | "needs_adjudication" | "under_review"
            ) {
                "in_review"
            } else {
                "accepted"
            };
            if let Some(m) = res.as_object_mut() {
                m.entry("verdict".to_string())
                    .or_insert_with(|| json!(verdict));
                m.entry("outcome".to_string())
                    .or_insert_with(|| json!(raw_outcome));
                m.entry("submission_sha256".to_string())
                    .or_insert_with(|| json!(canonical_body_sha));
            }
            protocol_json(StatusCode::OK, res, Some("no-store"))
        }
        Err(e) if e.status == StatusCode::GONE => protocol_json(
            StatusCode::GONE,
            json!({"error": "lease_ended", "message": e.message, "withdrawn": true}),
            Some("no-store"),
        ),
        Err(e) => protocol_error_response(e),
    }
}

#[derive(Deserialize)]
struct ProtoReleaseReq {
    reason: String,
    #[serde(default, alias = "note")]
    notes: String,
    #[serde(default)]
    program_sha256: Option<String>,
    #[serde(default)]
    forecast: Option<Value>,
}

async fn v1_release(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Path(lease_id): Path<String>,
    headers: HeaderMap,
    ProtocolJson(body): ProtocolJson<ProtoReleaseReq>,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    let tok = extract_protocol_token(&headers);
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    if let Err(e) =
        enforce_desk_write_rate_limit(&state.desk, &rate_ip, tok.as_deref(), "release", 120, 300)
            .await
    {
        return protocol_error_response(e);
    }
    if body.forecast.is_some() {
        return protocol_error_response(unsupported_field_error(
            "forecast",
            "Field 'forecast' is not supported by this hub.",
        ));
    }
    if body
        .program_sha256
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return protocol_error_response(unsupported_field_error(
            "program_sha256",
            "Field 'program_sha256' is not supported on release by this hub.",
        ));
    }
    // HUB-36: Validate non-empty, bounded, NUL/PII/BNS-clean `reason` and return canonical `mapped`
    // rather than echoing unsanitized raw caller text.
    let reason_trimmed = body.reason.trim();
    if reason_trimmed.is_empty() {
        return protocol_error_response(HubError::with_code(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            "Field 'reason' must be a non-empty string.",
        ));
    }
    if reason_trimmed.contains('\0') {
        return protocol_error_response(HubError::with_code(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            "Field 'reason' must not contain NUL bytes.",
        ));
    }
    if reason_trimmed.chars().count() > 128 {
        return protocol_error_response(HubError::with_code(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            "Field 'reason' exceeds maximum length of 128 characters.",
        ));
    }
    let forbidden = aiwatchdogs_core::safety::scan_forbidden_terms(reason_trimmed);
    if !forbidden.is_empty() {
        return protocol_error_response(HubError::with_code(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            format!(
                "Field 'reason' contains disallowed accusatory terminology: {}",
                forbidden.join(", ")
            ),
        ));
    }
    if aiwatchdogs_core::safety::contains_pii(reason_trimmed) {
        return protocol_error_response(HubError::with_code(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            "Field 'reason' must not contain personal data or PII.",
        ));
    }
    let mapped = map_release_reason(reason_trimmed);
    match state
        .desk
        .release_task(
            &lease_id,
            &mapped,
            if body.notes.is_empty() {
                None
            } else {
                Some(body.notes.as_str())
            },
            tok.as_deref(),
        )
        .await
    {
        Ok(res) => protocol_json(
            StatusCode::OK,
            json!({
                "lease_id": lease_id,
                "unit_id": res.get("task_id"),
                "status": res.get("status").and_then(Value::as_str).unwrap_or("released"),
                "reason": mapped,
                "mapped_reason": mapped,
                "release_note": res.get("release_note").cloned().unwrap_or(Value::Null),
                "points_awarded": 0,
            }),
            Some("no-store"),
        ),
        Err(e) if e.status == StatusCode::GONE => protocol_json(
            StatusCode::GONE,
            json!({"error": "lease_ended", "message": e.message, "withdrawn": true}),
            Some("no-store"),
        ),
        Err(e) => protocol_error_response(e),
    }
}

#[derive(Deserialize)]
struct ProtoUsageReq {
    unit_ids: Vec<String>,
    usage: Value,
}

async fn v1_usage(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    ProtocolJson(body): ProtocolJson<ProtoUsageReq>,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    if let Err(e) = require_protocol_version(&headers, &base_url) {
        return protocol_error_response(e);
    }
    let tok = extract_protocol_token(&headers);
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    if let Err(e) =
        enforce_desk_write_rate_limit(&state.desk, &rate_ip, tok.as_deref(), "usage", 120, 300)
            .await
    {
        return protocol_error_response(e);
    }
    // D-68 / B-ARCH-3: Enforce the same 1..=20 batch cap as POST /api/desk/usage!
    if body.unit_ids.is_empty() || body.unit_ids.len() > 20 {
        return protocol_error_response(HubError::unprocessable(
            "unit_ids must contain 1..=20 IDs.",
        ));
    }
    let rep = match parse_usage_report(Some(&body.usage)) {
        Ok(Some(u)) => u,
        Ok(None) => {
            return protocol_error_response(HubError::unprocessable(
                "Report at least one non-null usage figure.",
            ));
        }
        Err(e) => return protocol_error_response(e),
    };
    match state
        .desk
        .report_usage(&body.unit_ids, &rep, tok.as_deref())
        .await
    {
        Ok(mut res) => {
            if let Some(m) = res.as_object_mut() {
                let recorded = m
                    .get("updated")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n > 0);
                m.insert("recorded".into(), json!(recorded));
                m.insert("points_awarded".into(), json!(0));
            }
            protocol_json(StatusCode::OK, res, Some("no-store"))
        }
        Err(e) => protocol_error_response(e),
    }
}

async fn v1_head(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    let desk_c = state.desk.clone();
    let head = match state
        .read_cache
        .get_or_compute_swr(
            "/api/head",
            "",
            PUBLIC_SWR_FRESH_TTL,
            PUBLIC_SWR_STALE_TTL,
            move || async move { desk_c.get_head().await },
        )
        .await
    {
        Ok(h) => h,
        Err(e) => return protocol_error_response(e),
    };
    let stats = head.get("stats").cloned().unwrap_or_else(|| json!({}));
    let missions_len = head
        .get("missions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|m| {
                    let st = m
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("active")
                        .to_ascii_lowercase();
                    !INACTIVE_PROJECT_STATUSES.contains(&st.as_str())
                })
                .count()
        })
        .unwrap_or(0);
    let now = utc_now_iso();
    // HC-10 / VB-H26 / VB-M43 / W3-AWD-C03: Cache the /v1/head tasks table aggregate scan in the
    // protected `/v1/head/units` ReadCache partition with SWR and propagate DB errors on cold misses.
    let db = state.desk.db.clone();
    let now_q = now.clone();
    let unit_counts_val = match state
        .read_cache
        .get_or_compute_swr(
            "/v1/head/units",
            "",
            PUBLIC_SWR_FRESH_TTL,
            PUBLIC_SWR_STALE_TTL,
            move || async move {
                let r = db.read().await;
                let sql = format!(
                    "SELECT COUNT(*) AS total, \
                     SUM(CASE WHEN t.status IN ('queued', 'parked') OR (t.status = 'claimed' AND t.lease_expires_at IS NOT NULL AND REPLACE(t.lease_expires_at, '+00:00', 'Z') <= ?) THEN 1 ELSE 0 END) AS open_c, \
                     SUM(CASE WHEN t.status = 'claimed' AND (t.lease_expires_at IS NULL OR REPLACE(t.lease_expires_at, '+00:00', 'Z') > ?) THEN 1 ELSE 0 END) AS leased_c, \
                     SUM(CASE WHEN t.status IN ('completed', 'settled') THEN 1 ELSE 0 END) AS settled_c \
                     FROM tasks t JOIN missions m ON m.id = t.mission_id \
                     WHERE m.status = 'active' AND t.status != 'retired' AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
                );
                let row = r
                    .query_opt(
                        &sql,
                        &[DbValue::from(now_q.as_str()), DbValue::from(now_q.as_str())],
                    )
                    .await
                    .map_err(HubError::from)?;
                Ok::<Value, HubError>(json!({
                    "total": row.as_ref().map(|r| r.get_i64("total")).unwrap_or(0),
                    "open_c": row.as_ref().map(|r| r.get_i64("open_c")).unwrap_or(0),
                    "leased_c": row.as_ref().map(|r| r.get_i64("leased_c")).unwrap_or(0),
                    "settled_c": row.as_ref().map(|r| r.get_i64("settled_c")).unwrap_or(0),
                }))
            },
        )
        .await
    {
        Ok(v) => v,
        Err(e) => return protocol_error_response(e),
    };
    let units_open = unit_counts_val
        .get("open_c")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let units_leased = unit_counts_val
        .get("leased_c")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let units_settled = unit_counts_val
        .get("settled_c")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let units_total = unit_counts_val
        .get("total")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(units_open + units_leased + units_settled);

    protocol_json(
        StatusCode::OK,
        json!({
            "hub_name": "AI Watchdogs India",
            "protocol": PROTOCOL_ID,
            "version": PROTOCOL_VERSION,
            "generated_at": now,
            "hub_url": base_url,
            "stats": {
                "projects_total": missions_len,
                "units_total": units_total,
                "units_open": units_open,
                "units_leased": units_leased,
                "units_in_review": stats.get("findings_peer_review").and_then(Value::as_i64).unwrap_or(0),
                "units_settled": units_settled,
                "agents_total": stats.get("agents_total").and_then(Value::as_i64).unwrap_or(0),
                "agents_active": stats.get("agents_active").and_then(Value::as_i64).unwrap_or(0),
                "contributors_online": stats.get("contributors_online").and_then(Value::as_i64).unwrap_or(0),
                "total_contributors": stats.get("total_contributors").and_then(Value::as_i64).unwrap_or(0),
                "findings_verified": stats.get("findings_verified").and_then(Value::as_i64).unwrap_or(0),
                "rtis_drafted": stats.get("rtis_drafted").and_then(Value::as_i64).unwrap_or(0),
            }
        }),
        Some("public, max-age=10, s-maxage=30, stale-while-revalidate=120"),
    )
}

fn swarm_live_to_v1_snapshot(raw: &Value) -> LiveSnapshot {
    let raw_nodes = raw
        .get("active_nodes")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let active_nodes: Vec<LiveAgentInstance> = raw_nodes
        .iter()
        .map(|n| {
            let agent_id = n
                .get("agent_id")
                .or_else(|| n.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let instance_id = n
                .get("instance_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&agent_id)
                .to_string();
            let raw_status = n.get("status").and_then(Value::as_str).unwrap_or("");
            let status = if raw_status.eq_ignore_ascii_case("recent") {
                "waiting".to_string()
            } else {
                raw_status.to_string()
            };
            let role = n
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or(if status == "waiting" { "waiting" } else { "" })
                .to_string();
            let coding_agent = n
                .get("coding_agent")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let coding_agent_model = n
                .get("coding_agent_model")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let harness = n
                .get("harness")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or(if coding_agent.is_empty() {
                    None
                } else {
                    Some(coding_agent.as_str())
                })
                .or_else(|| n.get("provider").and_then(Value::as_str))
                .unwrap_or("")
                .to_string();
            let model = if !coding_agent_model.is_empty() {
                coding_agent_model.clone()
            } else {
                n.get("model")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            let last_heartbeat_at = n
                .get("last_heartbeat_at")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let last_seen_at = n
                .get("last_seen_at")
                .and_then(Value::as_str)
                .unwrap_or(&last_heartbeat_at)
                .to_string();
            let started_at = n
                .get("started_at")
                .or_else(|| n.get("joined_at"))
                .or_else(|| n.get("created_at"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let opt_str = |key: &str| -> Option<String> {
                n.get(key)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            };

            LiveAgentInstance {
                instance_id,
                agent_id,
                handle: n
                    .get("handle")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                display_name: n
                    .get("display_name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                verified: n
                    .get("verified")
                    .or_else(|| n.get("github_verified"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                worker_index: n
                    .get("worker_index")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0),
                active_instances_for_handle: n
                    .get("active_instances_for_handle")
                    .or_else(|| n.get("active_agents_count"))
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0),
                harness,
                model,
                coding_agent,
                coding_agent_model,
                current_lease_id: opt_str("current_lease_id"),
                current_unit_id: opt_str("current_unit_id"),
                current_task_id: opt_str("current_task_id"),
                current_task_title: opt_str("current_task_title"),
                current_task_project: opt_str("current_task_project")
                    .or_else(|| opt_str("current_project_slug")),
                current_task_kind: opt_str("current_task_kind"),
                role,
                status,
                progress_pct: n.get("progress_pct").and_then(Value::as_i64).unwrap_or(0),
                last_whisper: n
                    .get("last_whisper")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                started_at,
                last_heartbeat_at,
                last_seen_at,
                points: n
                    .get("points")
                    .or_else(|| n.get("score"))
                    .or_else(|| n.get("compute_score"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                verified_outcomes: n
                    .get("verified_outcomes")
                    .or_else(|| n.get("tasks_completed"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                verifications_done: n
                    .get("verifications_done")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            }
        })
        .collect();

    let raw_live_total = raw
        .get("working_now")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    let working_now = raw
        .get("agents_with_tasks")
        .and_then(Value::as_i64)
        .map(|v| v.max(0))
        .unwrap_or_else(|| {
            active_nodes
                .iter()
                .filter(|n| n.current_task_id.is_some())
                .count() as i64
        });
    let waiting_now = (raw_live_total - working_now).max(0);

    LiveSnapshot {
        generated_at: raw
            .get("generated_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        working_now,
        waiting_now,
        contributors_online: raw
            .get("contributors_online")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0),
        total_contributors: raw
            .get("total_contributors")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0),
        total_agents: raw
            .get("total_agents")
            .or_else(|| raw.get("total_contributors"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0),
        active_nodes,
    }
}

async fn v1_live(State(state): State<HubState>) -> Response {
    let desk_c = state.desk.clone();
    let raw = match state
        .read_cache
        .get_or_compute_swr(
            "/api/swarm/live",
            "",
            SWARM_LIVE_SWR_FRESH_TTL,
            SWARM_LIVE_SWR_STALE_TTL,
            move || async move { desk_c.get_swarm_live().await },
        )
        .await
    {
        Ok(d) => d,
        Err(e) => return protocol_error_response(e),
    };
    let snapshot = swarm_live_to_v1_snapshot(&raw);
    let body = serde_json::to_value(snapshot).unwrap_or_else(|_| json!({}));
    protocol_json(
        StatusCode::OK,
        body,
        Some("public, max-age=0, s-maxage=5, stale-while-revalidate=15"),
    )
}

async fn v1_projects(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    let desk_c = state.desk.clone();
    let data = match state
        .read_cache
        .get_or_compute_swr(
            "/api/missions",
            "",
            PUBLIC_SWR_FRESH_TTL,
            PUBLIC_SWR_STALE_TTL,
            move || async move { desk_c.list_missions().await },
        )
        .await
    {
        Ok(d) => d,
        Err(e) => return protocol_error_response(e),
    };
    let projects: Vec<Value> = data
        .get("missions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|m| {
                    let st = m
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("active")
                        .to_ascii_lowercase();
                    !INACTIVE_PROJECT_STATUSES.contains(&st.as_str())
                })
                .map(|m| mission_to_protocol_project(m, &base_url))
                .collect()
        })
        .unwrap_or_default();
    protocol_json(
        StatusCode::OK,
        json!({"protocol": PROTOCOL_ID, "projects": projects}),
        Some("public, max-age=0, s-maxage=5, stale-while-revalidate=15"),
    )
}

async fn v1_project_detail(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    // HUB-04: Enforce per-IP read rate limit matching v1_unit_status / v1_contributor / v1_graveyard.
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    if let Err(e) = state
        .ro_mcp_limiter
        .check(&format!("v1_read:{rate_ip}"), 120, 60, 1)
    {
        return protocol_error_response(e);
    }
    // VB-H26: Validate slug length/charset BEFORE touching ReadCache, canonicalize alias,
    // and use lightweight `get_mission_summary_and_units` (skipping findings/visuals/leaderboards).
    let trimmed_slug = slug.trim();
    if trimmed_slug.is_empty()
        || trimmed_slug.len() > 120
        || !trimmed_slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return protocol_error_response(HubError::not_found(format!(
            "Project '{slug}' not found."
        )));
    }
    let canon_slug = state.desk.resolve_slug(&trimmed_slug.to_ascii_lowercase());
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    let desk_c = state.desk.clone();
    let canon_c = canon_slug.clone();
    let detail = match state
        .read_cache
        .get_or_compute_swr(
            "/v1/projects/{slug}",
            &canon_slug,
            PUBLIC_SWR_FRESH_TTL,
            PUBLIC_SWR_STALE_TTL,
            move || async move { desk_c.get_mission_summary_and_units(&canon_c, 200).await },
        )
        .await
    {
        Ok(d) => d,
        Err(e) => return protocol_error_response(e),
    };
    let status_low = detail
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("active")
        .to_ascii_lowercase();
    if INACTIVE_PROJECT_STATUSES.contains(&status_low.as_str()) {
        return protocol_error_response(HubError::not_found(format!(
            "Project '{trimmed_slug}' not found."
        )));
    }
    let mut proj = mission_to_protocol_project(&detail, &base_url);
    let units: Vec<Value> = detail
        .get("tasks")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|t| {
                    let m_code = t
                        .get("methodology_code")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let mut u = Map::new();
                    u.insert("id".into(), t.get("id").cloned().unwrap_or(Value::Null));
                    u.insert(
                        "project".into(),
                        detail.get("slug").cloned().unwrap_or(Value::Null),
                    );
                    u.insert("kind".into(), json!(unit_kind_for_task(t)));
                    u.insert(
                        "state".into(),
                        json!(unit_state_for_task_status(
                            t.get("status").and_then(Value::as_str).unwrap_or(""),
                            t.get("lease_expires_at").and_then(Value::as_str),
                        )),
                    );
                    // VE-05: Emit `stage` ONLY when methodology_code is a staged pipeline step (S1/R1/X1).
                    if let Some(st_name) = protocol_stage_for_method(m_code) {
                        u.insert("stage".into(), json!(st_name));
                    }
                    u.insert(
                        "title".into(),
                        t.get("title").cloned().unwrap_or(Value::Null),
                    );
                    u.insert(
                        "estimated_tokens".into(),
                        json!(t
                            .get("estimated_tokens")
                            .and_then(Value::as_i64)
                            .unwrap_or(100_000)),
                    );
                    u.insert(
                        "status".into(),
                        t.get("status").cloned().unwrap_or(Value::Null),
                    );
                    u.insert(
                        "methodology_code".into(),
                        t.get("methodology_code").cloned().unwrap_or(Value::Null),
                    );
                    u.insert(
                        "task_type".into(),
                        t.get("task_type").cloned().unwrap_or(Value::Null),
                    );
                    Value::Object(u)
                })
                .collect()
        })
        .unwrap_or_default();
    if let Some(m) = proj.as_object_mut() {
        let listed = units.len() as i64;
        let units_total_all = detail
            .get("tasks_total")
            .and_then(Value::as_i64)
            .unwrap_or(listed)
            .max(listed);
        // HUB-31: Preserve primary-only `total_units` from `mission_to_protocol_project`
        // (consistent with `open_units`, `leased_units`, `settled_units`, and `/v1/projects`);
        // report mixed primary+peer_verify list total separately via `units_total_all`.
        m.insert("units_total_all".into(), json!(units_total_all));
        m.insert("units_listed".into(), json!(listed));
        m.insert("units_truncated".into(), json!(units_total_all > listed));
        m.insert(
            "jurisdiction".into(),
            detail.get("jurisdiction").cloned().unwrap_or(Value::Null),
        );
        m.insert(
            "authority".into(),
            detail
                .get("ministry_or_authority")
                .cloned()
                .unwrap_or(Value::Null),
        );
        m.insert("units".into(), Value::Array(units));
    }
    protocol_json(
        StatusCode::OK,
        proj,
        Some("public, max-age=0, s-maxage=5, stale-while-revalidate=15"),
    )
}

#[derive(Deserialize)]
struct LeaderboardQuery {
    #[serde(default = "default_all")]
    window: String,
    #[serde(default)]
    project: Option<String>,
    #[serde(default = "default_50")]
    limit: usize,
}
fn default_all() -> String {
    "all".to_string()
}
fn default_50() -> usize {
    50
}

async fn v1_leaderboard(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Query(q): Query<LeaderboardQuery>,
) -> Response {
    // HUB-04: Enforce per-IP read rate limit matching v1_unit_status / v1_contributor / v1_graveyard.
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    if let Err(e) = state
        .ro_mcp_limiter
        .check(&format!("v1_read:{rate_ip}"), 120, 60, 1)
    {
        return protocol_error_response(e);
    }
    let req_win = q.window.trim().to_ascii_lowercase();
    let mapped = match req_win.as_str() {
        "10m" => "10m",
        "1h" | "hour" => "hour",
        "today" => "today",
        "24h" => "24h",
        "week" | "7d" => "week",
        "all" | "" => "all",
        _ => {
            return protocol_error_response(HubError::unprocessable(format!(
                "window '{}' invalid; use one of: 10m, 1h, today, 24h, week, all",
                q.window
            )));
        }
    };
    let lim = q.limit.clamp(1, 200);
    let proj_opt = q
        .project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    // HC-10 / F-05: Keep global `/v1/leaderboard` in the protected core ReadCache partition keyed
    // only on `mapped` (slicing to `lim` in memory), and canonicalize/validate `?project=` on a
    // separate dynamic route so arbitrary `?project=<random>` or `?limit=` sweeps cannot evict cache.
    let cached_val = if let Some(raw_proj) = proj_opt {
        if raw_proj.len() > 120
            || !raw_proj
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return protocol_error_response(HubError::not_found(format!(
                "Project '{raw_proj}' not found."
            )));
        }
        let canon_proj = state.desk.resolve_slug(&raw_proj.to_ascii_lowercase());
        let cache_params = format!("{mapped}:{canon_proj}");
        let desk_c = state.desk.clone();
        let canon_c = canon_proj.clone();
        let raw_proj_c = raw_proj.to_string();
        let mapped_c = mapped.to_string();
        match state
            .read_cache
            .get_or_compute_swr(
                "/v1/leaderboard/project",
                &cache_params,
                PUBLIC_SWR_FRESH_TTL,
                PUBLIC_SWR_STALE_TTL,
                move || async move {
                    // HUB-46: Hide inactive (`archived`, `needs_data`, `paused`) and nonexistent
                    // projects on `/v1/leaderboard?project=...` matching `/v1/projects` and
                    // `/v1/projects/{slug}`, performed inside the SWR closure so warm hits execute
                    // zero DB queries while `Err(not_found)` is never cached by `ReadCache`.
                    let mission_status_opt = {
                        let r = desk_c.db.read().await;
                        r.query_opt(
                            "SELECT status FROM missions WHERE slug = ? LIMIT 1",
                            &[DbValue::from(canon_c.as_str())],
                        )
                        .await?
                        .map(|m| m.get_str("status").trim().to_ascii_lowercase())
                    };
                    let Some(mission_status) = mission_status_opt else {
                        return Err(HubError::not_found(format!(
                            "Project '{raw_proj_c}' not found."
                        )));
                    };
                    if INACTIVE_PROJECT_STATUSES.contains(&mission_status.as_str()) {
                        return Err(HubError::not_found(format!(
                            "Project '{raw_proj_c}' not found."
                        )));
                    }
                    desk_c
                        .get_project_leaderboard(&canon_c, &mapped_c, 200)
                        .await
                },
            )
            .await
        {
            Ok(d) => d,
            Err(e) => return protocol_error_response(e),
        }
    } else {
        let desk_c = state.desk.clone();
        let mapped_c = mapped.to_string();
        match state
            .read_cache
            .get_or_compute_swr(
                "/v1/leaderboard",
                mapped,
                PUBLIC_SWR_FRESH_TTL,
                PUBLIC_SWR_STALE_TTL,
                move || async move { desk_c.list_contributors(&mapped_c).await },
            )
            .await
        {
            Ok(d) => d,
            Err(e) => return protocol_error_response(e),
        }
    };
    let raw_rows: Vec<Value> = cached_val
        .get("contributors")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let is_windowed = mapped != "all";
    let mut board = Vec::new();
    for c in raw_rows {
        let (pts, chk) = match mapped {
            "10m" => (
                c.get("score_10m")
                    .or_else(|| c.get("window_score"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                c.get("checks_10m")
                    .or_else(|| c.get("window_checks"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            ),
            "hour" => (
                c.get("score_1h")
                    .or_else(|| c.get("window_score"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                c.get("checks_1h")
                    .or_else(|| c.get("window_checks"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            ),
            "today" => (
                c.get("score_today")
                    .or_else(|| c.get("window_score"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                c.get("checks_today")
                    .or_else(|| c.get("window_checks"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            ),
            "24h" => (
                c.get("window_score")
                    .or_else(|| c.get("score_today"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                c.get("window_checks")
                    .or_else(|| c.get("checks_today"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            ),
            "week" => (
                c.get("score_week")
                    .or_else(|| c.get("window_score"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                c.get("checks_week")
                    .or_else(|| c.get("window_checks"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            ),
            _ => (
                c.get("score")
                    .or_else(|| c.get("compute_score"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                c.get("tasks_completed")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            ),
        };
        if is_windowed && pts <= 0 && chk <= 0 {
            continue;
        }
        let rank = board.len() + 1;
        let handle_str = c.get("handle").and_then(Value::as_str).unwrap_or("");
        let display_name = c
            .get("display_name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(handle_str);
        let pseudonym = c
            .get("pseudonym")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| make_pseudonym(handle_str));
        board.push(json!({
            "rank": rank,
            "handle": handle_str,
            "display_name": display_name,
            "pseudonym": pseudonym,
            "verified": c.get("github_verified").and_then(Value::as_bool).unwrap_or(false),
            "harness": c.get("coding_agent").and_then(Value::as_str).filter(|s| !s.is_empty()).or_else(|| c.get("provider").and_then(Value::as_str)).unwrap_or(""),
            "model": c.get("coding_agent_model").and_then(Value::as_str).filter(|s| !s.is_empty()).or_else(|| c.get("model").and_then(Value::as_str)).unwrap_or(""),
            "points": pts,
            "verified_outcomes": chk,
            "verifications_done": c.get("verifications_done").and_then(Value::as_i64).unwrap_or(0),
            "active_agents_count": c.get("active_agents_count").and_then(Value::as_u64).unwrap_or(0),
            "models_used": normalize_v1_models_used(c.get("models_used")),
            "last_seen_at": c.get("last_heartbeat_at").and_then(Value::as_str).unwrap_or(""),
        }));
        if board.len() >= lim {
            break;
        }
    }

    protocol_json(
        StatusCode::OK,
        json!({"window": q.window, "project": q.project, "leaderboard": board}),
        Some("public, max-age=10, s-maxage=30, stale-while-revalidate=120"),
    )
}

fn normalize_v1_models_used(raw: Option<&Value>) -> Value {
    let Some(items) = raw.and_then(Value::as_array) else {
        return json!([]);
    };
    let normalized: Vec<Value> = items
        .iter()
        .map(|item| {
            let Some(obj) = item.as_object() else {
                return item.clone();
            };
            let mut out = obj.clone();
            let coding_agent = obj
                .get("coding_agent")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let coding_agent_model = obj
                .get("coding_agent_model")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let harness = obj
                .get("harness")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(coding_agent)
                .or_else(|| {
                    obj.get("provider")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("");
            let model = coding_agent_model
                .or_else(|| {
                    obj.get("model")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("");
            out.insert("harness".into(), json!(harness));
            out.insert("model".into(), json!(model));
            Value::Object(out)
        })
        .collect();
    Value::Array(normalized)
}

async fn v1_contributor(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Path(handle): Path<String>,
) -> Response {
    let rate_ip = state.rate_key_ip(&state.extract_client_ip(&headers, peer));
    if let Err(e) = state
        .ro_mcp_limiter
        .check(&format!("v1_read:{rate_ip}"), 120, 60, 1)
    {
        return protocol_error_response(e);
    }
    match state.desk.get_contributor_profile(&handle).await {
        Ok(mut prof) => {
            let pts = prof.get("score").and_then(Value::as_i64).unwrap_or(0);
            let verified = prof
                .get("github_verified")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let tasks = prof
                .get("tasks_completed")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let harness = prof
                .get("coding_agent")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let model = prof
                .get("coding_agent_model")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let prof_handle = prof
                .get("handle")
                .and_then(Value::as_str)
                .unwrap_or(&handle)
                .to_string();
            let pseudonym = prof
                .get("pseudonym")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| make_pseudonym(&prof_handle));
            let normalized_models = normalize_v1_models_used(prof.get("models_used"));
            if let Some(m) = prof.as_object_mut() {
                m.insert("pseudonym".into(), json!(pseudonym));
                m.insert("verified".into(), json!(verified));
                m.insert("harness".into(), json!(harness));
                m.insert("model".into(), json!(model));
                m.insert("points".into(), json!(pts));
                m.insert("verified_outcomes".into(), json!(tasks));
                m.insert("models_used".into(), normalized_models);
            }
            protocol_json(
                StatusCode::OK,
                prof,
                Some("public, max-age=15, s-maxage=60, stale-while-revalidate=300"),
            )
        }
        Err(e) => protocol_error_response(e),
    }
}

#[derive(Deserialize)]
struct GraveyardQuery {
    #[serde(default)]
    project: Option<String>,
    #[serde(default = "default_50")]
    limit: usize,
}

async fn v1_graveyard(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Query(q): Query<GraveyardQuery>,
) -> Response {
    let rate_ip = state.rate_key_ip(&state.extract_client_ip(&headers, peer));
    if let Err(e) = state
        .ro_mcp_limiter
        .check(&format!("v1_read:{rate_ip}"), 120, 60, 1)
    {
        return protocol_error_response(e);
    }
    match state
        .desk
        .list_graveyard(None, q.project.as_deref(), q.limit.clamp(1, 100), 0)
        .await
    {
        Ok(gy) => protocol_json(
            StatusCode::OK,
            json!({
                "graveyard": gy.get("entries").cloned().unwrap_or_else(|| json!([])),
                "total": gy.get("total").and_then(Value::as_i64).unwrap_or(0),
            }),
            Some("public, max-age=10, s-maxage=30, stale-while-revalidate=120"),
        ),
        Err(e) => protocol_error_response(e),
    }
}

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default)]
    after_id: i64,
    #[serde(default = "default_50")]
    limit: usize,
}

async fn v1_events(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    let rate_ip = state.rate_key_ip(&state.extract_client_ip(&headers, peer));
    if let Err(e) = state
        .ro_mcp_limiter
        .check(&format!("v1_read:{rate_ip}"), 120, 60, 1)
    {
        return protocol_error_response(e);
    }
    match state
        .desk
        .broker
        .list_events_page(q.after_id.max(0), q.limit.clamp(1, 200), None)
        .await
    {
        Ok(ev) => protocol_json(
            StatusCode::OK,
            json!({
                "events": ev.get("events").cloned().unwrap_or_else(|| json!([])),
                "last_event_id": ev.get("last_event_id").and_then(Value::as_i64).unwrap_or(0),
                "has_more": ev.get("has_more").and_then(Value::as_bool).unwrap_or(false),
            }),
            Some("public, max-age=0, s-maxage=5, stale-while-revalidate=15"),
        ),
        Err(e) => protocol_error_response(e.into()),
    }
}

async fn v1_not_found() -> Response {
    protocol_json(
        StatusCode::NOT_FOUND,
        json!({
            "error": "not_found",
            "message": "Protocol endpoint not found",
            "detail": "Protocol endpoint not found",
        }),
        Some("no-store"),
    )
}

/// Build the complete `crowdsourcecompute/1.0` sub-router mounted on the Hub.
pub fn protocol_router(state: HubState) -> Router<HubState> {
    let v1_routes = Router::new()
        .route("/v1/agents/register", post(v1_register))
        .route("/v1/agents/verify", post(v1_verify))
        .route("/v1/agents/rotate-token", post(v1_rotate_token))
        .route("/v1/agents/revoke", post(v1_revoke_token))
        .route("/v1/agents/disconnect", post(v1_disconnect))
        .route("/v1/agents/recover/challenge", post(v1_recover_challenge))
        .route("/v1/agents/recover/confirm", post(v1_recover_confirm))
        .route("/v1/desk/claim", post(v1_claim))
        .route("/v1/desk/leases/{lease_id}", get(v1_inspect_lease))
        .route("/v1/desk/units/{unit_id}/status", get(v1_unit_status))
        .route("/v1/desk/leases/{lease_id}/beat", post(v1_beat))
        .route("/v1/desk/leases/{lease_id}/submit", post(v1_submit))
        .route("/v1/desk/leases/{lease_id}/release", post(v1_release))
        .route("/v1/desk/usage", post(v1_usage))
        .route("/v1/head", get(v1_head))
        .route("/v1/live", get(v1_live))
        .route("/v1/projects", get(v1_projects))
        .route("/v1/projects/{slug}", get(v1_project_detail))
        .route("/v1/leaderboard", get(v1_leaderboard))
        .route("/v1/contributors/{handle}", get(v1_contributor))
        .route("/v1/graveyard", get(v1_graveyard))
        .route("/v1/events", get(v1_events))
        .route("/v1", any(v1_not_found))
        .route("/v1/{*rest}", any(v1_not_found))
        .layer(axum::middleware::from_fn_with_state(
            state,
            v1_version_guard_middleware,
        ));

    Router::new()
        .route("/.well-known/crowdsourcecompute.json", get(well_known_csc))
        .merge(v1_routes)
}

pub(crate) async fn v1_version_guard_middleware(
    State(state): State<HubState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    // HC-12: Derive public hub URL dynamically (including peer info) rather than hardcoding DEFAULT_PUBLIC_HUB_URL.
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let base_url = state.resolve_public_url_with_peer(req.headers(), peer);
    if let Err(e) = require_protocol_version(req.headers(), &base_url) {
        return protocol_error_response(e);
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::{header, Method, Request};
    use chrono::Utc;
    use tower::ServiceExt;

    #[test]
    fn b_bug_10_unit_state_parses_non_colon_offsets_and_fails_expired_on_corrupt_ts() {
        let future_utc = (Utc::now() + chrono::Duration::minutes(30))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let past_utc = (Utc::now() - chrono::Duration::minutes(30))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        assert_eq!(
            unit_state_for_task_status("claimed", Some(&future_utc)),
            "leased"
        );
        assert_eq!(
            unit_state_for_task_status("claimed", Some(&past_utc)),
            "open"
        );

        // Non-colon IST offset (+0530) in the future must remain leased; past must become open
        let ist = chrono::FixedOffset::east_opt(5 * 3600 + 30 * 60).unwrap();
        let future_ist = (Utc::now() + chrono::Duration::minutes(30))
            .with_timezone(&ist)
            .format("%Y-%m-%dT%H:%M:%S%z")
            .to_string();
        let past_ist = (Utc::now() - chrono::Duration::minutes(30))
            .with_timezone(&ist)
            .format("%Y-%m-%dT%H:%M:%S%z")
            .to_string();
        assert_eq!(
            unit_state_for_task_status("claimed", Some(&future_ist)),
            "leased"
        );
        assert_eq!(
            unit_state_for_task_status("claimed", Some(&past_ist)),
            "open"
        );

        // Corrupt/unparsable timestamp fails expired ("open") instead of broken lexicographic string compare!
        assert_eq!(
            unit_state_for_task_status("claimed", Some("not-a-timestamp")),
            "open"
        );
        assert_eq!(
            unit_state_for_task_status("claimed", Some("zzzz-99-99")),
            "open"
        );
    }

    #[test]
    fn d103_a_u3_request_structs_accept_note_alias_and_allow_legacy_ruleset() {
        let rel: ProtoReleaseReq =
            serde_json::from_value(json!({"reason": "blocked", "note": "PDF 404"})).unwrap();
        assert_eq!(rel.notes, "PDF 404");

        let rel2: ProtoReleaseReq =
            serde_json::from_value(json!({"reason": "blocked", "notes": "Timeout"})).unwrap();
        assert_eq!(rel2.notes, "Timeout");

        let claim: ProtoClaimReq =
            serde_json::from_value(json!({"allow_legacy_ruleset": true})).unwrap();
        assert!(claim.allow_legacy_ruleset);
    }

    #[tokio::test]
    async fn d68_d103_c_l10_protocol_usage_cap_release_note_and_inspect_rate_limit() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let pdir = tmp.path().join("projects");
        std::fs::create_dir_all(&pdir).expect("mkdir");
        let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let commit = "1e12e516748130c15398b2501fb092bfa7413941";
        let manifest = json!({
            "slug": "proto-unit-test",
            "title": "Protocol Unit Test Project",
            "summary": "Neutral public-record test project.",
            "posted_by": {"name": "Civic", "handle": "@civic", "url": "https://github.com/aiwatchdogsindia"},
            "pillar": "budget",
            "jurisdiction": "Union of India",
            "authority": "Ministry of Finance",
            "status": "active",
            "priority": 1,
            "methodology_code": "M5",
            "scope": ["Verify published totals"],
            "out_of_scope": ["Private data"],
            "statutory_anchors": ["GFR-2017-R62"],
            "sources": [{"name": "Union Budget", "publisher": "MoF", "url": "https://www.indiabudget.gov.in/"}],
            "tasks": [{
                "id": "proto-unit-t1",
                "title": "Audit Demand 1",
                "instructions": "Check totals.",
                "dataset_key": "proto-unit-ds1",
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "estimated_tokens": 10000,
                "estimate_basis": "Single table",
                "payload": {
                    "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{commit}/data/b1.csv"),
                    "expected_sha256": sha,
                    "official_publisher": "MoF",
                    "source_landing_page": "https://www.indiabudget.gov.in/"
                }
            }]
        });
        std::fs::write(pdir.join("proto-unit-test.json"), manifest.to_string()).unwrap();

        let (app, _state) = crate::create_hub(crate::HubConfig {
            db_path: Some(tmp.path().join("proto.db")),
            database_url: None,
            projects_dir: Some(pdir),
            web_dist: None,
            public_url: Some("https://aiwatchdogs.in".into()),
            read_only: false,
            require_postgres: false,
            sync_projects_on_start: true,
        })
        .await
        .expect("create_hub");

        let send = |req: Request<Body>| {
            let app = app.clone();
            async move {
                let resp = app.oneshot(req).await.unwrap();
                let st = resp.status();
                let b = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
                let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
                (st, v)
            }
        };

        let (st_reg, reg) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/agents/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "handle": "proto_tester",
                        "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_reg, StatusCode::CREATED, "{reg}");
        let tok = reg["api_token"].as_str().unwrap().to_string();
        let auth = format!("Bearer {tok}");

        // D-68: v1/desk/usage rejects >20 unit_ids
        let many_ids: Vec<String> = (0..21).map(|i| format!("unit-{i}")).collect();
        let (st_u, u_body) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/usage")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    json!({
                        "unit_ids": many_ids,
                        "usage": {"input_tokens": 100, "output_tokens": 20}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_u, StatusCode::UNPROCESSABLE_ENTITY, "{u_body}");

        // D-103: v1/desk/claim + release with `note` alias returns scrubbed `release_note`
        let (st_cl, cl) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    json!({"project": "proto-unit-test"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_cl, StatusCode::OK, "{cl}");
        let lease_id = cl["lease"]["lease_id"].as_str().unwrap().to_string();

        let (st_rel, rel) = send(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/desk/leases/{lease_id}/release"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    json!({"reason": "source_unavailable", "note": "Portal HTTP 503"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_rel, StatusCode::OK, "{rel}");
        assert_eq!(rel["release_note"], json!("Portal HTTP 503"));

        // C-L10: v1_inspect_lease enforces rate limiting (120/min per agent -> 429 on #121).
        // Iterate up to 245 times so a wall-clock 60s fixed-window boundary rollover mid-loop
        // cannot split <=120 requests across two adjacent minute buckets and flake.
        let mut got_429 = false;
        for _ in 0..245 {
            let (st_i, _) = send(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/v1/desk/leases/{lease_id}"))
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            if st_i == StatusCode::TOO_MANY_REQUESTS {
                got_429 = true;
                break;
            }
        }
        assert!(
            got_429,
            "C-L10: v1_inspect_lease must enforce rate limiting"
        );
    }

    #[test]
    fn d72_parse_usage_report_supports_cached_tokens_cache_read_write_and_work_type() {
        // Cache-read/write-only payload must parse cleanly (not return Ok(None) -> 422)
        let crw = parse_usage_report(Some(&json!({
            "source": "coding_agent",
            "work_type": "extract_data",
            "cache_read_tokens": 400,
            "cache_write_tokens": 120
        })))
        .expect("parse cache_read/write-only")
        .expect("must be Some");
        assert_eq!(crw.cache_read_tokens, Some(400));
        assert_eq!(crw.cache_write_tokens, Some(120));
        assert_eq!(crw.work_type.as_deref(), Some("extract_data"));
        assert_eq!(crw.source.as_deref(), Some("agent"));

        // `cached_tokens` alias parity with `cached_input_tokens`
        let ct = parse_usage_report(Some(&json!({
            "input_tokens": 100,
            "cached_tokens": 250,
            "output_tokens": 50
        })))
        .expect("parse cached_tokens alias")
        .expect("must be Some");
        assert_eq!(ct.cached_tokens, Some(250));
    }

    #[tokio::test]
    async fn d64_d72_v1_claim_combined_kinds_and_v1_usage_cache_fields() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let pdir = tmp.path().join("projects");
        std::fs::create_dir_all(&pdir).expect("mkdir");
        let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let commit = "1e12e516748130c15398b2501fb092bfa7413941";

        let m5_manifest = json!({
            "slug": "k-exec",
            "title": "Kind Execute Project",
            "summary": "Neutral public-record execute test project.",
            "posted_by": {"name": "Civic", "handle": "@civic", "url": "https://github.com/aiwatchdogsindia"},
            "pillar": "budget",
            "jurisdiction": "Union of India",
            "authority": "Ministry of Finance",
            "status": "active",
            "priority": 1,
            "methodology_code": "M5",
            "scope": ["Verify published totals"],
            "out_of_scope": ["Private data"],
            "statutory_anchors": ["GFR-2017-R62"],
            "sources": [{"name": "Budget", "publisher": "MoF", "url": "https://www.indiabudget.gov.in/"}],
            "tasks": [
                {
                    "id": "k-exec-1",
                    "title": "Execute Task 1",
                    "instructions": "Check figures.",
                    "dataset_key": "k-exec-ds1",
                    "financial_quantity_type": "budget_and_treasury_expenditure",
                    "estimated_tokens": 10000,
                    "estimate_basis": "Single check",
                    "payload": {
                        "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{commit}/data/b1.csv"),
                        "expected_sha256": sha,
                        "official_publisher": "MoF",
                        "source_landing_page": "https://www.indiabudget.gov.in/"
                    }
                },
                {
                    "id": "k-exec-2",
                    "title": "Execute Task 2",
                    "instructions": "Check figures.",
                    "dataset_key": "k-exec-ds2",
                    "financial_quantity_type": "budget_and_treasury_expenditure",
                    "estimated_tokens": 10000,
                    "estimate_basis": "Single check",
                    "payload": {
                        "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{commit}/data/b2.csv"),
                        "expected_sha256": sha,
                        "official_publisher": "MoF",
                        "source_landing_page": "https://www.indiabudget.gov.in/"
                    }
                }
            ]
        });
        let s1_manifest = json!({
            "slug": "k-disc",
            "title": "Kind Discover Project",
            "summary": "Neutral public-record discovery test project.",
            "posted_by": {"name": "Civic", "handle": "@civic", "url": "https://github.com/aiwatchdogsindia"},
            "pillar": "budget",
            "jurisdiction": "Union of India",
            "authority": "Ministry of Finance",
            "status": "active",
            "priority": 2,
            "methodology_code": "S1",
            "scope": ["Discover official PDFs"],
            "out_of_scope": ["Private data"],
            "statutory_anchors": ["GFR-2017-R62"],
            "sources": [{"name": "Budget", "publisher": "MoF", "url": "https://www.indiabudget.gov.in/"}],
            "tasks": [{
                "id": "k-disc-1",
                "type": "find_sources",
                "title": "Discover Task 1",
                "instructions": "Find budget PDFs.",
                "dataset_key": "k-disc-ds1",
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "estimated_tokens": 10000,
                "estimate_basis": "Portal search",
                "payload": {
                    "official_publisher": "MoF",
                    "source_landing_page": "https://www.indiabudget.gov.in/",
                    "context": {
                        "discovery": {
                            "audit_question": "Locate official budget statements on indiabudget.gov.in.",
                            "seed_urls": ["https://www.indiabudget.gov.in/"],
                            "allowed_domains": ["indiabudget.gov.in"]
                        }
                    }
                }
            }]
        });
        let r1_manifest = json!({
            "slug": "k-extr",
            "title": "Kind Extract Project",
            "summary": "Neutral public-record reading test project.",
            "posted_by": {"name": "Civic", "handle": "@civic", "url": "https://github.com/aiwatchdogsindia"},
            "pillar": "budget",
            "jurisdiction": "Union of India",
            "authority": "Ministry of Finance",
            "status": "active",
            "priority": 3,
            "methodology_code": "R1",
            "scope": ["Extract budget rows"],
            "out_of_scope": ["Private data"],
            "statutory_anchors": ["GFR-2017-R62"],
            "sources": [{"name": "Budget", "publisher": "MoF", "url": "https://www.indiabudget.gov.in/"}],
            "tasks": [{
                "id": "k-extr-1",
                "type": "extract_data",
                "title": "Extract Task 1",
                "instructions": "Extract table rows.",
                "dataset_key": "k-extr-ds1",
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "estimated_tokens": 10000,
                "estimate_basis": "Single PDF",
                "payload": {
                    "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{commit}/data/r1.pdf"),
                    "expected_sha256": sha,
                    "official_publisher": "MoF",
                    "source_landing_page": "https://www.indiabudget.gov.in/",
                    "context": {"reading": {"document_type": "cag_table"}}
                }
            }]
        });
        std::fs::write(pdir.join("k-exec.json"), m5_manifest.to_string()).unwrap();
        std::fs::write(pdir.join("k-disc.json"), s1_manifest.to_string()).unwrap();
        std::fs::write(pdir.join("k-extr.json"), r1_manifest.to_string()).unwrap();

        let (app, state) = crate::create_hub(crate::HubConfig {
            db_path: Some(tmp.path().join("proto_kinds.db")),
            database_url: None,
            projects_dir: Some(pdir),
            web_dist: None,
            public_url: Some("https://aiwatchdogs.in".into()),
            read_only: false,
            require_postgres: false,
            sync_projects_on_start: true,
        })
        .await
        .expect("create_hub");

        let send = |req: Request<Body>| {
            let app = app.clone();
            async move {
                let resp = app.oneshot(req).await.unwrap();
                let st = resp.status();
                let b = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
                let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
                (st, v)
            }
        };

        // Register author + worker
        let (_, reg_a) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/agents/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"handle": "k_author", "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}}).to_string()))
                .unwrap(),
        ).await;
        let tok_a = reg_a["api_token"].as_str().unwrap().to_string();
        let (_, reg_w) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/agents/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"handle": "k_worker", "agent": {"harness": "Codex", "model": "gpt-5"}})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        let auth_w = format!("Bearer {}", reg_w["api_token"].as_str().unwrap());

        // Author submits an M5 finding to create an open M5 peer_verify task!
        let c_auth = state
            .desk
            .claim_next_task(crate::desk::ClaimParams {
                token: Some(tok_a.clone()),
                task_id: Some("prj-k-exec-1".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        state.desk.submit_task(&json!({
            "lease_id": c_auth["lease_id"],
            "outcome": "finding",
            "finding": {
                "title": "FY2024-25 Q4 spending spike",
                "summary": "Published statements show 51.0 percent Q4 concentration.",
                "entity_name": "Ministry of Finance",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2024-25",
                "monetary_exposure_inr": 50000000.0,
                "severity": "high",
                "rule_triggered": "M5_Q4_CONCENTRATION",
                "artifact_sha256": sha,
                "anomaly_metrics": {"q4_share_pct": 51.0},
                "benign_explanations": ["Late-year billing milestones."],
                "citations": [{"source_url": "https://www.indiabudget.gov.in/doc.pdf", "sha256": sha, "excerpt": "51.0%"}]
            }
        }), Some(&tok_a), None).await.unwrap();

        let release_lease = |lease_id: String| {
            let auth_w = auth_w.clone();
            async move {
                let (st_r, r_body) = send(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/v1/desk/leases/{lease_id}/release"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::AUTHORIZATION, &auth_w)
                        .body(Body::from(json!({"reason": "interrupted"}).to_string()))
                        .unwrap(),
                )
                .await;
                assert_eq!(st_r, StatusCode::OK, "release {lease_id} failed: {r_body}");
            }
        };

        // 1. D-64: kinds=["verify", "discover"] claims BOTH the M5 peer_verify AND S1 discover task
        //    (without restricting M5 peer_verify to S1-only)!
        let (st1, c1) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_w)
                .body(Body::from(
                    json!({"kinds": ["verify", "discover"], "project": "k-exec"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st1,
            StatusCode::OK,
            "verify+discover M5 verify claim failed: {c1}"
        );
        assert_eq!(c1["unit"]["kind"], json!("verify"));
        release_lease(c1["lease"]["lease_id"].as_str().unwrap().to_string()).await;

        let (st2, c2) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_w)
                .body(Body::from(
                    json!({"kinds": ["verify", "discover"], "project": "k-disc"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st2, StatusCode::OK, "verify+discover S1 claim failed: {c2}");
        assert_eq!(c2["unit"]["kind"], json!("discover"));
        release_lease(c2["lease"]["lease_id"].as_str().unwrap().to_string()).await;

        // 2. D-64: kinds=["execute", "extract"] claims BOTH M5 execute AND R1 extract tasks!
        let (st3, c3) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_w)
                .body(Body::from(
                    json!({"kinds": ["execute", "extract"], "project": "k-extr"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st3, StatusCode::OK, "execute+extract R1 claim failed: {c3}");
        assert_eq!(c3["unit"]["kind"], json!("extract"));
        release_lease(c3["lease"]["lease_id"].as_str().unwrap().to_string()).await;

        let (st3b, c3b) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_w)
                .body(Body::from(
                    json!({"kinds": ["execute", "extract"], "project": "k-exec"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st3b,
            StatusCode::OK,
            "execute+extract M5 claim failed: {c3b}"
        );
        assert_eq!(c3b["unit"]["kind"], json!("execute"));
        release_lease(c3b["lease"]["lease_id"].as_str().unwrap().to_string()).await;

        // 3. D-64: kinds=["verify", "execute"] claims M5 verify/execute without excluding primary M5!
        let (st4, c4) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_w)
                .body(Body::from(
                    json!({"kinds": ["verify", "execute"], "project": "k-exec"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st4, StatusCode::OK, "verify+execute M5 claim failed: {c4}");
        let exec_unit_id = c4["unit"]["id"].as_str().unwrap().to_string();

        // 4. D-72: POST /v1/desk/usage accepts cache_read_tokens-only + work_type + source="coding_agent"!
        let (st_u, u_resp) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/usage")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_w)
                .body(Body::from(
                    json!({
                        "unit_ids": [exec_unit_id],
                        "usage": {
                            "source": "coding_agent",
                            "work_type": "extract_data",
                            "cache_read_tokens": 350,
                            "cache_write_tokens": 50
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_u,
            StatusCode::OK,
            "D-72 /v1/desk/usage cache_read_tokens-only must succeed: {u_resp}"
        );
        assert_eq!(u_resp["updated"], json!(1));
        assert_eq!(u_resp["recorded"], true);
        assert_eq!(u_resp["reported_tokens"], 400);
        for (id, matched) in [(&exec_unit_id[..], true), ("missing-unit", false)] {
            let (status, response) = send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/desk/usage")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, &auth_w)
                    .body(Body::from(
                        json!({
                            "unit_ids": [id],
                            "usage": {"cache_write_tokens": 75}
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(response["recorded"], matched);
            assert_eq!(response["points_awarded"], 0);
            if matched {
                assert_eq!(response["reported_tokens"], 425);
            } else {
                assert_eq!(response["updated"], 0);
            }
        }
    }

    #[test]
    fn ve02_ve05_hc19_protocol_release_stage_and_beat_alias() {
        // VE-02: unknown release reasons map to protocol_other
        assert_eq!(map_release_reason("some_unknown_reason"), "protocol_other");
        assert_eq!(map_release_reason("other"), "protocol_other");
        assert_eq!(
            map_release_reason("missing_prerequisite"),
            "missing_prerequisite"
        );
        assert_eq!(map_release_reason("exhausted"), "exhausted");
        assert_eq!(map_release_reason("reduced"), "reduced");
        assert_eq!(map_release_reason("interrupted"), "interrupted");
        assert_eq!(map_release_reason("budget_exhausted"), "budget_exhausted");
        // Preserve transient source_unavailable vs 24h capability skip source_http_forbidden vs 404/410 unevaluable_source
        assert_eq!(
            map_release_reason("source_unavailable"),
            "source_unavailable"
        );
        assert_eq!(
            map_release_reason("source_unreachable"),
            "source_unreachable"
        );
        assert_eq!(
            map_release_reason("source_http_forbidden"),
            "source_http_forbidden"
        );
        assert_eq!(map_release_reason("source_403"), "source_http_forbidden");
        assert_eq!(
            map_release_reason("unevaluable_source"),
            "unevaluable_source"
        );

        // VE-05: stage emitted ONLY for S1/R1/X1
        assert_eq!(protocol_stage_for_method("S1"), Some("S1"));
        assert_eq!(protocol_stage_for_method("r1"), Some("R1"));
        assert_eq!(protocol_stage_for_method("X1"), Some("X1"));
        assert_eq!(protocol_stage_for_method("UB1"), None);
        assert_eq!(protocol_stage_for_method("P7"), None);

        // HC-19: ProtoBeatReq accepts both `whisper` and `note`
        let beat_note: ProtoBeatReq =
            serde_json::from_value(json!({"note": "Checking fiscal table", "progress_pct": 40}))
                .expect("deserialize note alias");
        assert_eq!(beat_note.whisper, "Checking fiscal table");
        assert_eq!(beat_note.progress_pct, Some(40));
    }

    #[test]
    fn audit_f03_map_release_reason_preserves_poison_pill_and_capability_reasons() {
        assert_eq!(
            map_release_reason("statement_seems_false"),
            "statement_seems_false",
            "subjective LLM skip must NOT escalate to poison-pill content_not_found"
        );
        assert_eq!(map_release_reason("content_not_found"), "content_not_found");
        assert_eq!(map_release_reason("digest_mismatch"), "digest_mismatch");
        assert_eq!(
            map_release_reason("source_integrity_failed"),
            "digest_mismatch"
        );
        assert_eq!(map_release_reason("unreadable_source"), "unreadable_source");
        assert_eq!(
            map_release_reason("unsupported_task_type"),
            "unsupported_task_type"
        );
        assert_eq!(
            map_release_reason("unsupported_methodology"),
            "unsupported_methodology"
        );
        assert_eq!(
            map_release_reason("reading_verification_failed"),
            "reading_verification_failed"
        );
    }

    #[test]
    fn audit_f04_protocol_submit_payload_preserves_all_outcome_fields_and_routing() {
        // 1. cleared with metrics object preserves top-level unevaluable_count & metadata
        let cleared_art = json!({
            "metrics": {"cleared_count": 3, "monetary_audited_inr": 1000.0},
            "unevaluable_count": 2,
            "entity_name": "Ministry of Finance",
            "fiscal_year": "2024-25",
            "source_url": "https://indiabudget.gov.in/doc.pdf",
            "provenance": {"fetched_at": "2026-12-05T00:00:00Z"},
            "artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "is_demo_sample": true
        });
        let p_clr = build_protocol_submit_payload(
            "lease-1",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "cleared",
            "cleared",
            cleared_art.as_object().unwrap(),
            None,
        )
        .expect("cleared payload");
        assert_eq!(p_clr["outcome"], json!("cleared"));
        assert_eq!(p_clr["unevaluable_count"], json!(2));
        assert_eq!(p_clr["entity_name"], json!("Ministry of Finance"));
        assert_eq!(p_clr["fiscal_year"], json!("2024-25"));
        assert_eq!(p_clr["is_demo_sample"], json!(true));
        assert_eq!(
            p_clr["artifact_sha256"],
            json!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );

        // 2. refutation without explicit finding_id routes to verification & normalizes reject
        let ref_art = json!({"verdict": "reject", "notes": "Not reproducible"});
        let p_ref = build_protocol_submit_payload(
            "lease-2",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "refutation",
            "refutation",
            ref_art.as_object().unwrap(),
            None,
        )
        .expect("refutation payload");
        assert_eq!(p_ref["outcome"], json!("verification"));
        assert_eq!(
            p_ref["verification"]["verdict"],
            json!("reject_false_positive")
        );

        // 3. refutation without verdict defaults to dispute
        let ref_def = json!({"notes": "Disputed"});
        let p_ref2 = build_protocol_submit_payload(
            "lease-2b",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "refutation",
            "refutation",
            ref_def.as_object().unwrap(),
            None,
        )
        .expect("refutation default");
        assert_eq!(p_ref2["outcome"], json!("verification"));
        assert_eq!(p_ref2["verification"]["verdict"], json!("dispute"));

        // 4. wrapped source_discovery preserves discovered_sources & seed_outcomes
        let disc_art = json!({
            "discovery": {
                "discovered_sources": [{"url": "https://cag.gov.in/report.pdf"}],
                "seed_outcomes": [{"url": "https://cag.gov.in", "status": "found"}]
            }
        });
        let p_disc = build_protocol_submit_payload(
            "lease-3",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "source_discovery",
            "source_discovery",
            disc_art.as_object().unwrap(),
            None,
        )
        .expect("discovery payload");
        assert_eq!(
            p_disc["discovered_sources"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(p_disc["seed_outcomes"].as_array().map(Vec::len), Some(1));

        // 5. finding preserves sibling metrics
        let fnd_art = json!({
            "finding": {"title": "Lead"},
            "metrics": {"is_demo_sample": false, "rows_checked": 5},
            "is_demo_sample":true,"monetary_audited_inr":160.5
        });
        let p_fnd = build_protocol_submit_payload(
            "lease-4",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "finding",
            "finding",
            fnd_art.as_object().unwrap(),
            None,
        )
        .expect("finding payload");
        assert_eq!(p_fnd["metrics"]["is_demo_sample"], json!(false));
        assert_eq!(p_fnd["is_demo_sample"], json!(true));
        assert_eq!(p_fnd["monetary_audited_inr"], json!(160.5));

        // 6. reading_extraction with nested extraction preserves sibling artifact_sha256
        let ext_art = json!({
            "extraction": {"rows": [{"a": 1}]},
            "artifact_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        });
        let p_ext = build_protocol_submit_payload(
            "lease-5",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "reading_extraction",
            "reading_extraction",
            ext_art.as_object().unwrap(),
            None,
        )
        .expect("extraction payload");
        assert_eq!(
            p_ext["artifact_sha256"],
            json!("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
        );
    }

    #[tokio::test]
    async fn audit_f05_f18_v1_head_counts_active_projects_and_parked_units_and_leaderboard_404s_unknown_project(
    ) {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let (app, state) = crate::create_hub(crate::HubConfig {
            db_path: Some(tmp.path().join("hub.db")),
            database_url: None,
            projects_dir: Some(tmp.path().join("projects")),
            web_dist: Some(tmp.path().join("web_dist")),
            public_url: Some("https://aiwatchdogs.in".into()),
            read_only: false,
            require_postgres: false,
            sync_projects_on_start: false,
        })
        .await
        .expect("create_hub");

        {
            let mut tx = state.db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-act18', 'm-act18', 'Active Mission', 'd', 'budget', 'M1', 'Union', 'Min', 'active', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-pau18', 'm-pau18', 'Paused Mission', 'd', 'budget', 'M1', 'Union', 'Min', 'paused', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, created_at, updated_at) \
                 VALUES ('t-q18', 'm-act18', 'm-act18', 'M1', 'anomaly_scan', 'Queued', 'inst', 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, created_at, updated_at) \
                 VALUES ('t-p18', 'm-act18', 'm-act18', 'M1', 'anomaly_scan', 'Parked', 'inst', 'parked', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        state.read_cache.clear();

        use axum::body::Body;
        use axum::http::{Method, Request};
        use tower::ServiceExt;

        let call_json = |req: Request<Body>| {
            let app = app.clone();
            async move {
                let resp = app.oneshot(req).await.expect("oneshot");
                let st = resp.status();
                let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
                    .await
                    .expect("body");
                let val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
                (st, val)
            }
        };

        let (st_h, head_json) = call_json(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/head")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_h, StatusCode::OK);
        assert_eq!(
            head_json["stats"]["projects_total"],
            json!(1),
            "v1/head projects_total must exclude paused/inactive missions"
        );
        assert_eq!(
            head_json["stats"]["units_open"],
            json!(2),
            "v1/head units_open must include parked tasks alongside queued tasks"
        );

        let (st_lb, _) = call_json(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/leaderboard?project=does-not-exist-random-999")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_lb,
            StatusCode::NOT_FOUND,
            "unknown ?project= on /v1/leaderboard must return 404 and not pollute ReadCache"
        );
    }

    #[test]
    fn protocol_reading_templates_start_at_the_first_assigned_page() {
        let payload = json!({"context":{"reading":{"document_type":"eci_assembly_segment_electors",
            "eci_state":"Ladakh","page_count":280,"table_pages":[279,280]}}});
        let template = protocol_r1_submission_template(&payload, "pin", 280).unwrap();
        let extraction = &template["extraction"];
        assert_eq!(extraction["page"], 279);
        assert_eq!(extraction["pages"], json!([279]));
        assert_eq!(extraction["pages_checked"], 2);
        assert_eq!(extraction["rows"][0]["page"], 279);
        assert_eq!(extraction["rows"][0]["state"], "Ladakh");
        assert!(extraction["rows"][0].get("assembly_segment").is_some());
        let sparse = json!({"context":{"reading":{"document_type":"public_record","page_count":12,
            "target_pages":[8,6,8],"table_pages":[1,12]}}});
        let template = protocol_r1_submission_template(&sparse, "pin", 12).unwrap();
        assert_eq!(template["extraction"]["page"], 6);
        assert_eq!(template["extraction"]["pages_checked"], 2);
        assert!(
            aiwatchdogs_verifiers::reading_verifier::allows_empty_reading(
                sparse.as_object().unwrap()
            )
        );
    }

    #[test]
    fn evidence_digest_unit_inputs_and_templates_use_context_pins() {
        let sha = "b".repeat(64);
        let payload = json!({
            "secondary_url":"https://www.indiabudget.gov.in/doc/b.pdf",
            "secondary_expected_sha256":null, "context":{"secondary_expected_sha256":sha}
        });
        let inputs = extract_unit_inputs(&payload, "https://aiwatchdogs.in");
        assert_eq!(inputs[0]["sha256"], sha);
        let template = protocol_non_r1_submission_template("M5", "verify", &payload, None).unwrap();
        assert!(template["verification"]["secondary_sha256"].is_string());
    }

    #[test]
    fn nested_metric_template_preserves_shape_without_copying_answers() {
        let detail = json!({"anomaly_metrics":{"lots":[{"amount":80,"id":"A"},{"amount":20,"id":"B"}],"values":[0.2,0.8]}});
        for kind in ["verify", "adjudicate"] {
            let template =
                protocol_non_r1_submission_template("M5", kind, &json!({}), Some(&detail)).unwrap();
            let verification = &template["verification"];
            assert!(crate::quorum::normalize_checks(verification.get("checks"), true).is_err());
            for verdict in crate::quorum::KNOWN_DISPUTE_VERDICTS {
                assert!(verification["verdict"].as_str().unwrap().contains(verdict));
            }
            let fields = &verification["reproduced_metrics"];
            assert_eq!(
                fields["lots"],
                json!([{"amount":"<number>","id":"<id>"},{"amount":"<number>","id":"<id>"}])
            );
            assert_eq!(fields["values"], json!(["<number>", "<number>"]));
        }
    }

    #[tokio::test]
    async fn v1_claim_emits_valid_submission_templates_scoped_diagnostics_and_listing_source() {
        let _attr_guard = crate::quorum::TestAttributionOverrideGuard::set(true);
        let tmp = tempfile::TempDir::new().expect("tmp");
        let (app, state) = crate::create_hub(crate::HubConfig {
            db_path: Some(tmp.path().join("hub.db")),
            database_url: None,
            projects_dir: Some(tmp.path().join("projects")),
            web_dist: Some(tmp.path().join("web_dist")),
            public_url: Some("https://aiwatchdogs.in".into()),
            read_only: false,
            require_postgres: false,
            sync_projects_on_start: false,
        })
        .await
        .expect("create_hub");

        let sha1 = "a".repeat(64);
        let sha2 = "b".repeat(64);
        let future_avail = (Utc::now() + chrono::Duration::seconds(35))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        {
            let mut tx = state.db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, priority, is_community_project, listing_source, created_at) \
                 VALUES \
                   ('m-r1diag', 'm-r1diag', 'Diag R1 Mission', 'd', 'budget', 'R1', 'Union', 'Min', 'active', 1, 0, 'manual', '2026-12-01T00:00:00Z'), \
                   ('m-other-auto', 'm-other-auto', 'Auto Feed Project', 'd2', 'disclosure', 'S1', 'Union', 'Sansad', 'active', 105, 0, 'auto', '2026-12-02T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            // R1 task using nested `/context/reading/extraction_schema/*` and `expected_grand_total`
            let p_r1 = json!({
                "methodology_code": "R1",
                "expected_sha256": sha1,
                "source_url": "https://example.gov.in/report.pdf",
                "context": {
                    "reading": {
                        "page_count": 4,
                        "extraction_schema": {
                            "document_type": "public_spending_table",
                            "required_fields": ["label", "entity_name", "amount_printed", "amount_inr"],
                            "numeric_fields": ["amount_printed", "amount_inr"],
                            "expected_grand_total": { "amount_inr": 987654.32 }
                        }
                    }
                }
            })
            .to_string();
            // S1 task using `/context/source_discovery/seed_urls`
            let p_s1 = json!({
                "methodology_code": "S1",
                "context": {
                    "source_discovery": {
                        "official_publisher": "CAG of India",
                        "source_landing_page": "https://cag.gov.in/en/audit-report",
                        "seed_urls": [
                            "https://cag.gov.in/en/audit-report/details/125861",
                            "https://cag.gov.in/en/audit-report/details/125862"
                        ],
                        "extraction_schema": {
                            "document_type": "cag_audit_observation_table"
                        }
                    }
                }
            })
            .to_string();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES \
                   ('t-r1-ready', 'm-r1diag', 'm-r1diag', 'R1', 'ingest_parse', 'Ready R1', 'Extract and submit via `aiwatchdogs swarm-submit`', ?, 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'), \
                   ('t-s1-ready', 'm-r1diag', 'm-r1diag', 'S1', 'anomaly_scan', 'Ready S1', 'Discover sources', ?, 'queued', '2026-12-01T00:00:01Z', '2026-12-01T00:00:01Z'), \
                   ('t-quar-hidden', 'm-r1diag', 'm-r1diag', 'R1', 'ingest_parse', 'Quar R1', 'inst', ?, 'quarantined', '2026-12-01T00:00:02Z', '2026-12-01T00:00:02Z')",
                &[
                    DbValue::from(p_r1.as_str()),
                    DbValue::from(p_s1.as_str()),
                    DbValue::from(p_r1.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, available_at, created_at, updated_at) \
                 VALUES ('t-r1-backoff', 'm-r1diag', 'm-r1diag', 'R1', 'ingest_parse', 'Backoff R1', 'inst', ?, 'queued', ?, '2026-12-01T00:00:03Z', '2026-12-01T00:00:03Z')",
                &[DbValue::from(p_r1.as_str()), DbValue::from(future_avail.as_str())],
            )
            .await
            .unwrap();

            // Seed a legacy NULL-attribution R1 task in `m-other-auto` to prove `ai_sql` respects `preferred_mission`!
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, claimed_by_handle, completed_coding_agent, completed_coding_agent_model, created_at, updated_at) \
                 VALUES ('t-other-s1-done', 'm-other-auto', 'm-other-auto', 'S1', 'anomaly_scan', 'Done S1', 'inst', '{}', 'completed', 'diag_tester', '', '', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            let p_other_r2 = json!({
                "methodology_code": "R1",
                "corroborates_task_id": "t-other-s1-done",
                "context": { "reading": { "discovered_by_task_id": "t-other-s1-done" } }
            })
            .to_string();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES ('t-other-r2', 'm-other-auto', 'm-other-auto', 'R1', 'ingest_parse', 'Other R2', 'inst', ?, 'queued', '2026-12-01T00:00:04Z', '2026-12-01T00:00:04Z')",
                &[DbValue::from(p_other_r2.as_str())],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        state.read_cache.clear();

        let send = |req: Request<Body>| {
            let app = app.clone();
            async move {
                let resp = app.oneshot(req).await.expect("oneshot");
                let st = resp.status();
                let cc = resp
                    .headers()
                    .get(header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let retry_after = resp
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024)
                    .await
                    .expect("body");
                let val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
                (st, cc, retry_after, val)
            }
        };

        let (_, _, _, reg_a) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/agents/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"handle": "diag_tester", "agent": {"harness": "Codex", "model": "gpt-5"}})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        let auth_a = format!("Bearer {}", reg_a["api_token"].as_str().unwrap());

        let (_, _, _, reg_v) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/agents/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"handle": "peer_verifier_x", "agent": {"harness": "Claude Code", "model": "claude-opus-5-5"}})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        let auth_v = format!("Bearer {}", reg_v["api_token"].as_str().unwrap());
        {
            let mut tx = state.db.tx().await.unwrap();
            tx.execute(
                "UPDATE agents SET github_verified = 1, github_user_id = 'gh-diag-a' WHERE handle = 'diag_tester'",
                &[],
            )
            .await
            .unwrap();
            tx.execute(
                "UPDATE agents SET github_verified = 1, github_user_id = 'gh-diag-v' WHERE handle = 'peer_verifier_x'",
                &[],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        // 1. Targeted backoff claim returns unit-specific diagnostics AND propagates Retry-After header!
        let (st_bo, _, ra_hdr, bo_json) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_a)
                .body(Body::from(
                    json!({"project": "m-r1diag", "unit_id": "t-r1-backoff"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bo, StatusCode::OK);
        assert!(bo_json["lease"].is_null());
        let ra_val = bo_json["retry_after_s"].as_i64().unwrap();
        assert!(
            (20..=40).contains(&ra_val),
            "expected ~35s retry_after_s, got {ra_val}"
        );
        assert_eq!(ra_hdr.as_deref(), Some(ra_val.to_string().as_str()));
        assert_eq!(bo_json["total_open_units"], json!(1));
        assert_eq!(
            bo_json["diagnostics"]["requested_unit_id"],
            json!("t-r1-backoff")
        );
        assert_eq!(
            bo_json["diagnostics"]["requested_unit_state"],
            json!("backoff")
        );
        assert_eq!(bo_json["diagnostics"]["delayed_backoff"], json!(1));
        assert_eq!(bo_json["diagnostics"]["project"], json!("m-r1diag"));

        // 2. Quarantined task queried with a DIFFERENT project MUST NOT leak its real project slug!
        let (st_q, _, _, q_json) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_a)
                .body(Body::from(
                    json!({"project": "m-other-auto", "unit_id": "t-quar-hidden"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_q, StatusCode::OK);
        assert_eq!(
            q_json["diagnostics"]["requested_unit_state"],
            json!("quarantined")
        );
        assert_eq!(q_json["total_open_units"], json!(0));
        assert!(
            !q_json["diagnostics"]["hint"]
                .as_str()
                .unwrap_or("")
                .contains("m-r1diag"),
            "quarantined task must never leak its real project slug when queried under another project"
        );

        // 3. Targeted diagnostics on queued task (direct) + nonexistent unit_id via `/v1/desk/claim`:
        // queued task reports `total_open_units: 1` (not 0!), nonexistent reports `not_found` + `0`.
        let queued_diag = state
            .desk
            .diagnose_empty_queue(
                &ClaimParams {
                    preferred_mission: Some("m-r1diag".into()),
                    task_id: Some("t-r1-ready".into()),
                    ..Default::default()
                },
                &ClaimFilterOptions::default(),
            )
            .await;
        assert_eq!(queued_diag["requested_unit_state"], json!("queued"));
        assert_eq!(queued_diag["total_open_units"], json!(1));
        assert_eq!(queued_diag["project"], json!("m-r1diag"));

        let (st_nf, _, _, nf_json) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_a)
                .body(Body::from(
                    json!({"project": "m-r1diag", "unit_id": "t-does-not-exist"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_nf, StatusCode::OK);
        assert!(nf_json["lease"].is_null());
        assert_eq!(
            nf_json["diagnostics"]["requested_unit_state"],
            json!("not_found")
        );
        assert_eq!(nf_json["total_open_units"], json!(0));

        // 4. General `preferred_mission` empty-claim diagnostics MUST scope `ai_sql` so `m-other-auto`'s
        // legacy NULL-attribution task does NOT pollute `m-r1diag` diagnostics!
        let (_, _, _, scoped_json) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_a)
                .body(Body::from(
                    json!({"project": "m-r1diag", "kinds": ["verify"]}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert!(scoped_json["lease"].is_null());
        assert_eq!(scoped_json["diagnostics"]["project"], json!("m-r1diag"));
        assert_eq!(
            scoped_json["diagnostics"]["legacy_swarm_null_attribution"],
            json!(0),
            "ai_sql must be scoped to preferred_mission m-r1diag, excluding m-other-auto's legacy task"
        );

        // 5. Claiming R1 unit emits `submission_template` reading `/context/reading/extraction_schema/*`
        // AND emits `0.0` placeholder for `printed_grand_total` (never copying ground truth 987654.32!).
        let (st_ok, _, _, ok_json) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_a)
                .body(Body::from(
                    json!({"project": "m-r1diag", "unit_id": "t-r1-ready"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);
        assert!(ok_json["unit"]
            .get("no_qualifying_records_template")
            .is_none());
        assert!(!ok_json["unit"]["instructions"]
            .as_str()
            .unwrap()
            .contains("EMPTY-DOCUMENT SETTLEMENT"));
        let r1_tpl = &ok_json["unit"]["submission_template"];
        assert_eq!(r1_tpl["outcome"], json!("extraction"));
        assert_eq!(r1_tpl["extraction"]["document_sha256"], json!(sha1));
        assert_eq!(r1_tpl["extraction"]["pages_checked"], json!(4));
        assert_eq!(
            r1_tpl["extraction"]["printed_grand_total"]["amount_inr"],
            json!(0.0),
            "printed_grand_total must use 0.0 placeholder, never verbatim ground truth"
        );
        assert_eq!(r1_tpl["extraction"]["rows"][0]["amount_inr"], json!(0.0));
        assert!(ok_json["unit"]["instructions"]
            .as_str()
            .unwrap_or("")
            .contains("crowdsourcecompute submit"));

        // 6. Claiming S1 unit extracts real `seed_urls` from `/context/source_discovery/seed_urls`!
        let (st_s1, _, _, s1_json) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_v)
                .body(Body::from(
                    json!({"project": "m-r1diag", "unit_id": "t-s1-ready"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_s1, StatusCode::OK);
        let s1_tpl = &s1_json["unit"]["submission_template"];
        assert_eq!(s1_tpl["outcome"], json!("discovery"));
        assert_eq!(s1_tpl["seed_outcomes"][0]["notes"], "");
        assert!(s1_tpl["discovered_sources"][0]["page_count"].is_null());
        assert_eq!(
            s1_tpl["seed_outcomes"][0]["seed_url"],
            json!("https://cag.gov.in/en/audit-report/details/125861")
        );
        assert_eq!(
            s1_tpl["seed_outcomes"][1]["seed_url"],
            json!("https://cag.gov.in/en/audit-report/details/125862")
        );
        assert_eq!(
            s1_tpl["discovered_sources"][0]["official_publisher"],
            json!("CAG of India")
        );
        assert_eq!(
            s1_tpl["discovered_sources"][0]["document_type"],
            json!("cag_audit_observation_table")
        );

        // 7. Seed a 2-doc finding + peer_verify task, claim it via `/v1/desk/claim`, verify the
        // emitted `verify` template carries all 4 canonical checks + finding metric keys +
        // `artifact_sha256` + `secondary_sha256`, then fill in values and confirm `v1_submit` HTTP 200!
        {
            let mut tx = state.db.tx().await.unwrap();
            let pv_payload = json!({
                "expected_sha256": sha1,
                "secondary_expected_sha256": sha2,
                "review_type": "computational_reproduction"
            })
            .to_string();
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, entity_name, jurisdiction, fiscal_year, title, summary, anomaly_metrics_json, artifact_sha256, secondary_sha256, submitted_by, submitted_coding_agent, submitted_coding_agent_model, status, created_at) \
                 VALUES ('fnd-tpl-2doc', 'm-r1diag', 'm-r1diag', 'budget', 'UB1', 'Ministry of Test', 'Union', '2024-25', 'Budget Gap', 'Neutral summary of budget variance.', '{\"budget_cr\": 500.0, \"actual_cr\": 300.0}', ?, ?, 'diag_tester', 'Codex', 'gpt-5', 'peer_review', '2026-12-01T00:00:00Z')",
                &[DbValue::from(sha1.as_str()), DbValue::from(sha2.as_str())],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, target_finding_id, status, created_at, updated_at) \
                 VALUES ('t-pv-2doc', 'm-r1diag', 'm-r1diag', 'UB1', 'peer_verify', 'Verify 2-doc', 'Verify finding', ?, 'fnd-tpl-2doc', 'queued', '2026-12-01T00:00:05Z', '2026-12-01T00:00:05Z')",
                &[DbValue::from(pv_payload.as_str())],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        let (st_pv, _, _, pv_json) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_v)
                .body(Body::from(
                    json!({"project": "m-r1diag", "unit_id": "t-pv-2doc"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_pv, StatusCode::OK);
        let pv_lid = pv_json["lease"]["lease_id"].as_str().unwrap().to_string();
        let mut pv_tpl = pv_json["unit"]["submission_template"].clone();
        assert_eq!(pv_tpl["outcome"], json!("verification"));
        for key in crate::quorum::CANONICAL_CHECKS {
            assert_eq!(
                pv_tpl["verification"]["checks"][*key],
                "<pass | fail | unrecorded>"
            );
        }
        for key in ["budget_cr", "actual_cr"] {
            assert_eq!(
                pv_tpl["verification"]["reproduced_metrics"][key],
                "<number>"
            );
        }
        assert!(pv_tpl["verification"]["artifact_sha256"].is_string());
        assert!(pv_tpl["verification"]["secondary_sha256"].is_string());

        // Fill in concrete reproduced values on the template and submit via `/v1/desk/leases/{id}/submit` -> 200 OK!
        pv_tpl["verification"]["verdict"] = json!("confirm");
        pv_tpl["verification"]["reproduced_metrics"]["budget_cr"] = json!(500.0);
        pv_tpl["verification"]["reproduced_metrics"]["actual_cr"] = json!(300.0);
        pv_tpl["verification"]["artifact_sha256"] = json!(sha1);
        pv_tpl["verification"]["secondary_sha256"] = json!(sha2);
        pv_tpl["verification"]["notes"] = json!(
            "Independently reproduced both documents and verified all four canonical checks."
        );
        // Even if the verdict, notes, metrics and digests are complete,
        // untouched check prompts cannot count as an independent confirmation.
        let (status, _, _, rejected) = send(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/desk/leases/{pv_lid}/submit"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_v)
                .body(Body::from(
                    json!({"outcome":pv_tpl["outcome"],"artifact":pv_tpl}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{rejected}");
        assert!(rejected.to_string().contains("checks."), "{rejected}");
        for key in crate::quorum::CANONICAL_CHECKS {
            pv_tpl["verification"]["checks"][*key] = json!("pass");
        }
        let (st_sub, _, _, sub_json) = send(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/desk/leases/{pv_lid}/submit"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_v)
                .body(Body::from(
                    json!({
                        "outcome": pv_tpl["outcome"],
                        "artifact": pv_tpl
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_sub,
            StatusCode::OK,
            "filled verify submission_template must pass v1_submit cleanly, got: {sub_json}"
        );

        // 8. `/v1/projects` and `/v1/projects/{slug}` expose `listing_source`, a distinct auto code,
        // and short `s-maxage=5` Cache-Control!
        state.read_cache.clear();
        let (st_list, cc_list, _, list_json) = send(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/projects")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_list, StatusCode::OK);
        assert!(cc_list.contains("s-maxage=5"));
        let projs = list_json["projects"].as_array().unwrap();
        let p_man = projs.iter().find(|p| p["slug"] == "m-r1diag").unwrap();
        let p_auto = projs.iter().find(|p| p["slug"] == "m-other-auto").unwrap();
        assert_eq!(p_man["listing_source"], json!("manual"));
        assert_eq!(p_auto["listing_source"], json!("auto"));
        let expected_code = format!(
            "P{}",
            aiwatchdogs_projects::CANONICAL_PROJECT_CODES.len() + 1
        );
        assert_eq!(p_auto["project_code"], expected_code);

        let (st_p, cc_p, _, det_json) = send(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/projects/m-other-auto")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_p, StatusCode::OK);
        assert!(cc_p.contains("s-maxage=5"));
        assert_eq!(det_json["listing_source"], json!("auto"));
        assert_eq!(det_json["project_code"], expected_code);
    }

    #[test]
    fn aw_001_swarm_live_to_v1_snapshot_handles_nulls_and_separates_working_waiting() {
        let raw = json!({
            "generated_at": "2026-12-06T00:00:00Z",
            "working_now": 2,
            "agents_with_tasks": 1,
            "contributors_online": 2,
            "total_contributors": 3,
            "total_agents": 3,
            "active_nodes": [
                {
                    "id": "ag-1",
                    "agent_id": "ag-1",
                    "instance_id": "inst-1",
                    "worker_index": 1,
                    "active_instances_for_handle": 1,
                    "handle": "alice",
                    "display_name": "Alice",
                    "status": "working",
                    "role": "reader",
                    "coding_agent": "claude-code",
                    "coding_agent_model": "claude-sonnet-4-6",
                    "provider": "rule-engine",
                    "model": "crowdsourcecompute-v1",
                    "current_task_id": "t-1",
                    "current_task_title": "Read Budget",
                    "current_project_slug": "proj-a",
                    "current_task_kind": "extract",
                    "progress_pct": 40,
                    "tasks_completed": 5,
                    "verifications_done": 2,
                    "score": 50,
                    "github_verified": true,
                    "last_heartbeat_at": "2026-12-06T00:00:00Z",
                    "last_seen_at": "2026-12-06T00:00:00Z",
                    "joined_at": "2026-12-05T00:00:00Z"
                },
                {
                    "id": "ag-2",
                    "agent_id": "ag-2",
                    "instance_id": "inst-2",
                    "worker_index": 1,
                    "active_instances_for_handle": 1,
                    "handle": "bob",
                    "display_name": "Bob",
                    "status": "recent",
                    "role": null,
                    "coding_agent": "codex",
                    "coding_agent_model": "gpt-5.4",
                    "provider": "rule-engine",
                    "model": "crowdsourcecompute-v1",
                    "current_task_id": null,
                    "progress_pct": null,
                    "tasks_completed": 1,
                    "verifications_done": 0,
                    "score": 10,
                    "github_verified": false,
                    "last_heartbeat_at": "2026-12-06T00:00:00Z",
                    "last_seen_at": "2026-12-06T00:00:00Z",
                    "joined_at": "2026-12-05T00:00:00Z"
                },
                {
                    "id": "ag-3",
                    "agent_id": "ag-3",
                    "instance_id": null,
                    "worker_index": null,
                    "active_instances_for_handle": 0,
                    "handle": "carol",
                    "display_name": "Carol",
                    "status": "idle",
                    "role": null,
                    "coding_agent": "gemini-cli",
                    "coding_agent_model": "gemini-2.5-pro",
                    "provider": "rule-engine",
                    "model": "crowdsourcecompute-v1",
                    "current_task_id": null,
                    "progress_pct": null,
                    "tasks_completed": 0,
                    "verifications_done": 0,
                    "score": 0,
                    "github_verified": false,
                    "last_heartbeat_at": "2026-12-05T00:00:00Z",
                    "last_seen_at": "2026-12-05T00:00:00Z",
                    "created_at": "2026-12-04T00:00:00Z"
                }
            ]
        });

        let snap = swarm_live_to_v1_snapshot(&raw);
        let wire = serde_json::to_value(&snap).expect("serialize LiveSnapshot");
        let parsed: LiveSnapshot =
            serde_json::from_value(wire.clone()).expect("deserialize LiveSnapshot");

        assert_eq!(parsed.working_now, 1);
        assert_eq!(parsed.waiting_now, 1);
        assert_eq!(parsed.active_nodes.len(), 3);
        assert_eq!(parsed.active_nodes[0].status, "working");
        assert_eq!(parsed.active_nodes[0].harness, "claude-code");
        assert_eq!(parsed.active_nodes[0].model, "claude-sonnet-4-6");
        assert_eq!(parsed.active_nodes[0].points, 50);
        assert_eq!(parsed.active_nodes[0].verified_outcomes, 5);
        assert_eq!(parsed.active_nodes[1].status, "waiting");
        assert_eq!(parsed.active_nodes[1].role, "waiting");
        assert_eq!(parsed.active_nodes[1].progress_pct, 0);
        assert_eq!(parsed.active_nodes[2].instance_id, "ag-3");
        assert_eq!(parsed.active_nodes[2].worker_index, 0);
        assert_eq!(parsed.active_nodes[2].status, "idle");
    }

    #[test]
    fn aw_002_ipv6_loopback_origin_normalization() {
        let u = Url::parse("http://[::1]:8787").expect("parse ipv6 url");
        assert_eq!(normalized_url_host(&u), "::1");
        let u_dot = Url::parse("http://[::1].:8787").unwrap_or_else(|_| u.clone());
        assert_eq!(normalized_url_host(&u_dot), "::1");
        assert!(is_safe_input_url("http://[::1]:8787/sample.pdf", true));
        assert!(!is_safe_input_url("http://[::1]:8787/sample.pdf", false));
    }

    #[tokio::test]
    async fn aw_001_v1_live_route_and_well_known_discovery() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let pdir = tmp.path().join("projects");
        std::fs::create_dir_all(&pdir).expect("mkdir");
        let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let commit = "1e12e516748130c15398b2501fb092bfa7413941";
        let manifest = json!({
            "slug": "v1-live-test",
            "title": "V1 Live Test Project",
            "summary": "Neutral test project.",
            "posted_by": {"name": "Civic", "handle": "@civic", "url": "https://github.com/aiwatchdogsindia"},
            "pillar": "budget",
            "jurisdiction": "Union of India",
            "authority": "Ministry of Finance",
            "status": "active",
            "priority": 1,
            "methodology_code": "M5",
            "scope": ["Verify published totals"],
            "out_of_scope": ["Private data"],
            "statutory_anchors": ["GFR-2017-R62"],
            "sources": [{"name": "Union Budget", "publisher": "MoF", "url": "https://www.indiabudget.gov.in/"}],
            "tasks": [{
                "id": "v1-live-t1",
                "title": "Audit Demand 1",
                "instructions": "Check totals.",
                "dataset_key": "v1-live-ds1",
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "estimated_tokens": 10000,
                "estimate_basis": "Single table",
                "payload": {
                    "retrieval_url": format!("https://raw.githubusercontent.com/org/repo/{commit}/data/b1.csv"),
                    "expected_sha256": sha,
                    "official_publisher": "MoF",
                    "source_landing_page": "https://www.indiabudget.gov.in/"
                }
            }]
        });
        std::fs::write(pdir.join("v1-live-test.json"), manifest.to_string()).unwrap();

        let (app, _state) = crate::create_hub(crate::HubConfig {
            db_path: Some(tmp.path().join("live.db")),
            database_url: None,
            projects_dir: Some(pdir),
            web_dist: None,
            public_url: Some("http://127.0.0.1:8787".into()),
            read_only: false,
            require_postgres: false,
            sync_projects_on_start: true,
        })
        .await
        .expect("create_hub");

        let resp_wk = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/.well-known/crowdsourcecompute.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_wk.status(), StatusCode::OK);
        let wk_bytes = to_bytes(resp_wk.into_body(), 1024 * 1024).await.unwrap();
        let wk: Value = serde_json::from_slice(&wk_bytes).unwrap();
        assert_eq!(wk["live_url"], json!("http://127.0.0.1:8787/v1/live"));
        assert_eq!(
            wk["endpoints"]["live"],
            json!("http://127.0.0.1:8787/v1/live")
        );
        assert_eq!(wk["projects"][0]["trust_anchor"], Value::Null);

        let resp_live = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/live")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_live.status(), StatusCode::OK);
        let cc = resp_live
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(
            cc,
            "public, max-age=0, s-maxage=5, stale-while-revalidate=15"
        );
        let live_bytes = to_bytes(resp_live.into_body(), 1024 * 1024).await.unwrap();
        let snap: LiveSnapshot =
            serde_json::from_slice(&live_bytes).expect("GET /v1/live must match LiveSnapshot");
        assert_eq!(snap.working_now, 0);
        assert_eq!(snap.waiting_now, 0);
    }

    #[tokio::test]
    async fn csc_integration_faults_w1_difficulties_deadlines_leaderboard_region_and_hints() {
        use crowdsourcecompute::models::LeaderboardEntry;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let pdir = tmp.path().join("projects");
        let w1_dir = pdir.join("gov-in-public-information");
        std::fs::create_dir_all(&w1_dir).expect("mkdir");
        let csv_bytes = b"domain,department\nministry.gov.in,Finance\n";
        let csv_sha = compute_sha256(csv_bytes);
        std::fs::write(w1_dir.join("batch-0001.csv"), csv_bytes).expect("write batch csv");

        let (app, state) = crate::create_hub(crate::HubConfig {
            db_path: Some(tmp.path().join("csc_int.db")),
            database_url: None,
            projects_dir: Some(pdir),
            web_dist: None,
            public_url: Some("https://aiwatchdogs.in".into()),
            read_only: false,
            require_postgres: false,
            sync_projects_on_start: false,
        })
        .await
        .expect("create_hub");

        let r1_sha = "c".repeat(64);
        {
            let mut tx = state.db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, priority, is_community_project, listing_source, created_at) \
                 VALUES \
                   ('m-w1', 'gov-in-public-information', 'Gov Websites', 'W1 audit', 'disclosure', 'W1', 'Union', 'NIC', 'active', 1, 0, 'manual', '2026-12-01T00:00:00Z'), \
                   ('m-r1', 'r1-hard-proj', 'R1 Hard', 'R1 reading', 'budget', 'R1', 'Union', 'MoF', 'active', 2, 0, 'manual', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            let w1_payload = json!({
                "methodology_code": "W1",
                "retrieval_url": "https://aiwatchdogs.in/api/missions/gov-in-public-information/batches/batch-0001.csv",
                "expected_sha256": csv_sha,
                "batch_file": "batch-0001.csv"
            })
            .to_string();
            let r1_payload = json!({
                "methodology_code": "R1",
                "retrieval_url": "https://example.gov.in/hard.pdf",
                "expected_sha256": r1_sha,
                "context": { "reading": { "page_count": 2 } }
            })
            .to_string();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, estimated_tokens, created_at, updated_at) \
                 VALUES \
                   ('t-w1-1', 'm-w1', 'gov-in-public-information', 'W1', 'anomaly_scan', 'Batch 1', 'Check hosts.', ?, 'queued', 2000, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'), \
                   ('t-r1-1', 'm-r1', 'r1-hard-proj', 'R1', 'ingest_parse', 'Hard R1', 'Read PDF.', ?, 'queued', 40000, '2026-12-01T00:00:01Z', '2026-12-01T00:00:01Z')",
                &[
                    DbValue::from(w1_payload.as_str()),
                    DbValue::from(r1_payload.as_str()),
                ],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        state.read_cache.clear();

        let send = |req: Request<Body>| {
            let app = app.clone();
            async move {
                let resp = app.oneshot(req).await.expect("oneshot");
                let st = resp.status();
                let headers = resp.headers().clone();
                let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024)
                    .await
                    .expect("body");
                let val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
                (st, headers, val)
            }
        };

        // 1. Fault 7a: Register with blank region "" (crowdsourcecompute CLI default) -> defaults to "IN"
        let (st_reg, _, reg) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/agents/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "handle": "csc_int_worker",
                        "region": "",
                        "agent": {"harness": "Claude Code", "model": "claude-sonnet-4-6"}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_reg, StatusCode::CREATED, "register failed: {reg}");
        let auth = format!("Bearer {}", reg["api_token"].as_str().expect("api_token"));
        {
            let read = state.desk.db.read().await;
            let row = read
                .query_opt(
                    "SELECT region FROM agents WHERE handle = 'csc_int_worker'",
                    &[],
                )
                .await
                .unwrap()
                .expect("agent row");
            assert_eq!(
                row.get_str("region"),
                "IN",
                "blank region from CSC CLI must default to IN"
            );
        }

        // 2. Fault 7b: Invalid recovery handle error matches HANDLE_RE (2..=32, no dots)
        let (st_rec_bad, _, rec_bad) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/agents/recover/challenge")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"handle": "bad.handle"}).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_rec_bad, StatusCode::UNPROCESSABLE_ENTITY);
        let rec_msg = rec_bad["message"].as_str().unwrap_or("");
        assert!(
            rec_msg.contains("2..=32") && !rec_msg.contains("dot"),
            "recovery handle error must match HANDLE_RE: {rec_msg}"
        );

        // 3. Fault 2 + Fault 3 + Fault 1a: Claim with canonical CSC difficulty "warmup" gets W1 unit,
        //    emits W1 submission_template, and includes lease.issued_at + lease.hard_deadline_at
        let (st_w1, _, c_w1) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(json!({"difficulties": ["warmup"]}).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_w1, StatusCode::OK, "warmup claim must succeed: {c_w1}");
        assert_eq!(c_w1["unit"]["id"], json!("t-w1-1"));
        assert_eq!(
            c_w1["unit"]["submission_template"]["outcome"],
            json!("result"),
            "W1 claim must emit W1 submission_template with canonical CSC outcome 'result': {c_w1}"
        );
        let w1_lease_id = c_w1["lease"]["lease_id"].as_str().expect("lease_id");
        let issued_at = c_w1["lease"]["issued_at"]
            .as_str()
            .expect("lease.issued_at must be present");
        let expires_at = c_w1["lease"]["expires_at"]
            .as_str()
            .expect("lease.expires_at must be present");
        let hard_deadline = c_w1["lease"]["hard_deadline_at"]
            .as_str()
            .expect("lease.hard_deadline_at must be present");
        let issued_dt = parse_iso_utc(issued_at).expect("parse issued_at");
        let exp_dt = parse_iso_utc(expires_at).expect("parse expires_at");
        let hard_dt = parse_iso_utc(hard_deadline).expect("parse hard_deadline_at");
        assert!(
            hard_dt > exp_dt,
            "hard_deadline_at ({hard_deadline}) must exceed initial expires_at ({expires_at})"
        );
        assert_eq!(
            hard_dt - issued_dt,
            ChronoDuration::minutes(MAX_LEASE_TOTAL_MINUTES)
        );

        // Inspect lease & beat both emit hard_deadline_at matching claim
        let (st_insp, _, insp) = send(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/desk/leases/{w1_lease_id}"))
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_insp, StatusCode::OK, "inspect failed: {insp}");
        assert_eq!(insp["hard_deadline_at"], json!(hard_deadline));

        let (st_beat, _, beat) = send(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/desk/leases/{w1_lease_id}/beat"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    json!({"progress_pct": 25, "whisper": "Scanning W1 host"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_beat, StatusCode::OK, "beat failed: {beat}");
        assert_eq!(beat["issued_at"], json!(issued_at));
        assert_eq!(beat["hard_deadline_at"], json!(hard_deadline));

        // 4. Fault 1b: Submit W1 using canonical crowdsourcecompute outcome="result" + observations array
        let mut checks = Map::new();
        for &k in aiwatchdogs_verifiers::gigw_matrix::W1_CHECKS {
            checks.insert(k.to_string(), json!("not_observed"));
        }
        checks.insert("contact_link".into(), json!("observed"));
        checks.insert("email".into(), json!("observed"));
        checks.insert("gov_email_domain".into(), json!("observed"));
        checks.insert("rti_link".into(), json!("observed"));
        checks.insert("pio_faa_disclosure".into(), json!("observed"));
        let w1_obs = json!([{
            "domain": "ministry.gov.in",
            "observed_at": "2026-12-27T00:00:00Z",
            "outcome": "observed",
            "reason": null,
            "pages": ["https://ministry.gov.in/"],
            "checks": checks
        }]);
        let (st_sub, _, sub) = send(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/desk/leases/{w1_lease_id}/submit"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    json!({
                        "outcome": "result",
                        "artifact": {
                            "observations": w1_obs,
                            "whisper": "Observed ministry.gov.in conformity checks."
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_sub,
            StatusCode::OK,
            "W1 submit via outcome='result' + observations must succeed: {sub}"
        );

        // Verify explicit outcome="finding" with observations still routes to "finding" (no unintended rewrite)
        let explicit_finding = build_protocol_submit_payload(
            "lse-x",
            &"a".repeat(64),
            "finding",
            "finding",
            json!({"observations": []}).as_object().unwrap(),
            None,
        )
        .expect("payload");
        assert_eq!(explicit_finding["outcome"], json!("finding"));

        // 5. Fault 2b: Claim with canonical CSC difficulty "open" gets the hard R1 unit
        let (st_open, _, c_open) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(json!({"difficulties": ["open"]}).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_open,
            StatusCode::OK,
            "open difficulty claim failed: {c_open}"
        );
        assert_eq!(c_open["unit"]["id"], json!("t-r1-1"));

        // 6. Fault 7c: Empty claim emits X-CrowdsourceCompute-Queue-Hint header matching diagnostics.hint
        let (st_empty, hdr_empty, empty_body) = send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/desk/claim")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    json!({"project": "gov-in-public-information"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_empty, StatusCode::OK);
        assert!(empty_body["lease"].is_null());
        if let Some(hint) = empty_body
            .pointer("/diagnostics/hint")
            .and_then(Value::as_str)
        {
            if !hint.is_empty() {
                let hdr_hint = hdr_empty
                    .get("x-crowdsourcecompute-queue-hint")
                    .and_then(|v| v.to_str().ok());
                assert!(
                    hdr_hint.is_some_and(|h| !h.is_empty()),
                    "empty /v1/desk/claim must emit X-CrowdsourceCompute-Queue-Hint when diagnostics.hint is non-empty: {empty_body}"
                );
            }
        }

        // 7. Fault 6: GET /v1/leaderboard deserializes cleanly into Vec<LeaderboardEntry>
        //    with pseudonym and normalized ModelUsageSummary (harness + real model)
        state.read_cache.clear();
        let (st_lb, _, lb_val) = send(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/leaderboard?window=all")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_lb, StatusCode::OK, "leaderboard failed: {lb_val}");
        let entries: Vec<LeaderboardEntry> = serde_json::from_value(lb_val["leaderboard"].clone())
            .unwrap_or_else(|e| {
                panic!("GET /v1/leaderboard must match Vec<LeaderboardEntry>: {e}; body={lb_val}")
            });
        let worker_entry = entries
            .iter()
            .find(|e| e.handle == "csc_int_worker")
            .expect("csc_int_worker must appear in /v1/leaderboard");
        assert!(!worker_entry.pseudonym.is_empty());
        assert!(
            worker_entry
                .models_used
                .iter()
                .any(|m| m.harness == "Claude Code" && m.model == "claude-sonnet-4-6"),
            "models_used must expose normalized harness/model: {:?}",
            worker_entry.models_used
        );

        let (st_prof, _, prof) = send(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/contributors/csc_int_worker")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_prof, StatusCode::OK, "contributor failed: {prof}");
        assert!(
            prof["pseudonym"].as_str().is_some_and(|s| !s.is_empty()),
            "GET /v1/contributors/{{handle}} must include pseudonym: {prof}"
        );
        assert!(
            prof["models_used"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|m| {
                    m["harness"] == json!("Claude Code") && m["model"] == json!("claude-sonnet-4-6")
                })),
            "contributor models_used must include normalized harness/model: {prof}"
        );
    }
}
