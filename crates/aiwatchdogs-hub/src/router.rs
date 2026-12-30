//! Complete Axum HTTP router, security/CORS/body-size/read-only middlewares,
//! all `/api/*` + `/v1/events/stream` + Atom + Markdown + MCP endpoints, and
//! static `web/dist` + HTML-escaped OG metadata SPA serving.

use crate::agent_access::{
    build_link_header, canonicalize_public_handle_param, estimate_markdown_tokens,
    handle_mcp_post_value, is_mcp_http_enabled, markdown_response,
    markdown_response_with_cdn_policy, mcp_parse_error_response, prefers_markdown,
    query_requests_markdown, render_back_md, render_brief_md_cached, render_changelog_md,
    render_contributor_md, render_finding_detail_md, render_findings_md, render_graveyard_md,
    render_how_it_works_md, render_index_md_cached, render_leaderboard_md, render_live_md_cached,
    render_markdown_for_path_cached, render_mcp_discovery, render_mcp_markdown,
    render_project_detail_md, render_projects_md_cached, render_releases_md,
    resolve_spa_markdown_path, MCP_MAX_BATCH_SIZE,
};
use crate::cache::{
    DETAIL_SWR_FRESH_TTL, DETAIL_SWR_STALE_TTL, LIVE_SWR_FRESH_TTL, LIVE_SWR_STALE_TTL,
    PUBLIC_SWR_FRESH_TTL, PUBLIC_SWR_STALE_TTL, SWARM_LIVE_SWR_FRESH_TTL, SWARM_LIVE_SWR_STALE_TTL,
};
use crate::db::{utc_now_iso, DbValue};
use crate::desk::{
    ClaimFilterOptions, ClaimParams, DeskService, EditorialCorrectionParams, FindingListParams,
    MAX_TASK_PAGE,
};
use crate::feed::{feed_entries, graveyard_feed_entries, render_atom};
use crate::protocol::{
    protocol_error_response, protocol_headers, protocol_router, v1_version_guard_middleware,
};
use crate::releases;
use crate::templates::{
    render_api_catalog, render_enlist_txt, render_join_sh, render_join_txt, render_llms_txt,
    render_robots_txt, render_sitemap_xml,
};
use crate::{
    configured_vercel_hosts, extra_allowed_hosts, is_https_request, is_production_env,
    is_release_watch_configured, vercel_team_host_re, HubError, HubState, HUB_VERSION,
};
use aiwatchdogs_core::constants::is_valid_handle_syntax;
use aiwatchdogs_core::rti::{
    apply_editorial_hold_notice, is_finding_under_editorial_hold, DEFAULT_EDITORIAL_HOLD_NOTICE,
};
use aiwatchdogs_core::safety::compute_token_digest;
use aiwatchdogs_core::usage::{UsageReport, MAX_TOKENS};
use aiwatchdogs_projects::{
    AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG, INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG,
    SOVEREIGN_LIES_PROJECT_SLUG,
};
use axum::body::Body;
use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::Sse;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::SeekFrom;
use std::net::SocketAddr;
use std::path::{Path as StdPath, PathBuf};
use std::sync::{Arc, OnceLock};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::compression::predicate::{DefaultPredicate, NotForContentType, Predicate};
use tower_http::compression::CompressionLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use url::Url;

pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;
pub const READING_VERIFY_MAX_BODY_BYTES: usize = 512 * 1024;
pub const READING_VERIFY_MAX_PAGE_CHARS: usize = 100_000;
pub const SPONSOR_PLEDGE_MAX_BODY_BYTES: usize = 16 * 1024;
pub const MAX_PUBLIC_PLEDGE_INR: f64 = 10_000_000.0;
pub const PROTOCOL_SUBMIT_MAX_BODY_BYTES: usize = 589_824;

pub const SECURITY_CSP: &str = "default-src 'self'; \
script-src 'self' https://www.googletagmanager.com/gtag/js; \
script-src-attr 'none'; \
style-src 'self'; \
style-src-elem 'self'; \
style-src-attr 'unsafe-inline'; \
img-src 'self' data: https://www.google-analytics.com https://www.googletagmanager.com \
https://github.com https://avatars.githubusercontent.com; \
font-src 'self'; \
media-src 'self' https://media.aiwatchdogs.in; \
connect-src 'self' https://www.google-analytics.com https://*.google-analytics.com \
https://*.analytics.google.com https://www.googletagmanager.com; \
object-src 'none'; \
frame-src 'none'; \
frame-ancestors 'none'; \
base-uri 'self'; \
form-action 'self'; \
upgrade-insecure-requests";

const PUBLIC_READ_CACHE: &str = "public, max-age=10, s-maxage=30, stale-while-revalidate=120";
const DETAIL_READ_CACHE: &str = "public, max-age=15, s-maxage=60, stale-while-revalidate=300";
const LIVE_SWARM_CACHE: &str = "public, max-age=0, s-maxage=5, stale-while-revalidate=15";
const EVENTS_READ_CACHE: &str = "public, max-age=0, s-maxage=5, stale-while-revalidate=15";
const OBSERVATIONS_CACHE: &str = "public, max-age=300, s-maxage=3600, stale-while-revalidate=86400";
// Matrix responses include live results. Revalidate against the generation-aware
// ReadCache when the dashboard requests fresh scores after a batch.
const MATRIX_CACHE: &str = "public, max-age=0, must-revalidate";
const HASHED_ASSET_CACHE: &str = "public, max-age=31536000, s-maxage=31536000, immutable";
const STATIC_FILE_CACHE: &str =
    "public, max-age=86400, s-maxage=604800, stale-while-revalidate=86400";
const UNHASHED_TEXT_CACHE: &str = "public, max-age=0, s-maxage=86400, must-revalidate";
const HEALTH_PUBLIC_CACHE: &str = "public, max-age=15, s-maxage=30, stale-while-revalidate=30";
const SPA_HTML_BROWSER_CACHE: &str = "public, max-age=0, must-revalidate";
const SPA_HTML_CDN_CACHE: &str = "public, max-age=300, stale-while-revalidate=3600";

/// Derive a standards-compliant `CDN-Cache-Control` / `Cloudflare-CDN-Cache-Control` header from
/// an origin `Cache-Control` value so shared CDNs (Cloudflare & Vercel) honor edge TTLs even when
/// an intermediate proxy strips `s-maxage`. Returns `None` for `no-store`, `private`, or zero-TTL
/// responses.
fn derive_cdn_cache_control(cache_control: &str) -> Option<String> {
    let trimmed = cache_control.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("no-store") || lower.contains("private") {
        return None;
    }
    let mut is_public = false;
    let mut max_age: Option<u64> = None;
    let mut s_maxage: Option<u64> = None;
    let mut swr: Option<u64> = None;
    let mut immutable = false;

    for raw_part in trimmed.split(',') {
        let part = raw_part.trim();
        let part_lower = part.to_ascii_lowercase();
        if part_lower == "public" {
            is_public = true;
        } else if part_lower == "immutable" {
            immutable = true;
        } else if let Some(val) = part_lower.strip_prefix("s-maxage=") {
            if let Ok(n) = val.trim().parse::<u64>() {
                s_maxage = Some(n);
            }
        } else if let Some(val) = part_lower.strip_prefix("max-age=") {
            if let Ok(n) = val.trim().parse::<u64>() {
                max_age = Some(n);
            }
        } else if let Some(val) = part_lower.strip_prefix("stale-while-revalidate=") {
            if let Ok(n) = val.trim().parse::<u64>() {
                swr = Some(n);
            }
        }
    }

    if !is_public {
        return None;
    }
    let edge_ttl = s_maxage.or(max_age)?;
    if edge_ttl == 0 {
        return None;
    }
    let mut out = format!("public, max-age={edge_ttl}");
    if let Some(s) = swr.filter(|&v| v > 0) {
        out.push_str(&format!(", stale-while-revalidate={s}"));
    }
    if immutable {
        out.push_str(", immutable");
    }
    Some(out)
}

pub(crate) const MIN_OFFICIAL_CLI_VERSION: (u32, u32) = (1, 1);

const MCP_DISABLED_DETAIL: &str = "Streamable HTTP MCP is disabled on serverless deployments; \
use /llms.txt, .md pages, or cached /api/* endpoints.";

const URL_SEG_ENCODE: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'&')
    .add(b'=');

static PROTOCOL_SUBMIT_PATH_RE: OnceLock<Regex> = OnceLock::new();
static OFFICIAL_CLI_UA_RE: OnceLock<Regex> = OnceLock::new();
static WEBSITE_BATCH_FILENAME_RE: OnceLock<Regex> = OnceLock::new();
static PUBLIC_CROSS_ORIGIN_ASSET_RE: OnceLock<Regex> = OnceLock::new();
static DATE_YYYY_MM_DD_RE: OnceLock<Regex> = OnceLock::new();
static MONTH_YYYY_MM_RE: OnceLock<Regex> = OnceLock::new();
static VOTER_ID_RE: OnceLock<Regex> = OnceLock::new();
static HEAD_CANONICAL_RE: OnceLock<Regex> = OnceLock::new();
static HEAD_OG_URL_RE: OnceLock<Regex> = OnceLock::new();
static HEAD_MD_ALT_RE: OnceLock<Regex> = OnceLock::new();
static HEAD_TITLE_RE: OnceLock<Regex> = OnceLock::new();
static HEAD_OG_TITLE_RE: OnceLock<Regex> = OnceLock::new();
static HEAD_TW_TITLE_RE: OnceLock<Regex> = OnceLock::new();
static HEAD_DESC_RE: OnceLock<Regex> = OnceLock::new();
static HEAD_OG_DESC_RE: OnceLock<Regex> = OnceLock::new();
static HEAD_TW_DESC_RE: OnceLock<Regex> = OnceLock::new();
static HEAD_CLOSE_RE: OnceLock<Regex> = OnceLock::new();
static RELEASE_SCAN_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();
static READING_VERIFY_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn release_scan_lock() -> &'static AsyncMutex<()> {
    RELEASE_SCAN_LOCK.get_or_init(|| AsyncMutex::new(()))
}

fn reading_verify_semaphore() -> &'static Arc<Semaphore> {
    READING_VERIFY_SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(4)))
}

fn protocol_submit_path_re() -> &'static Regex {
    PROTOCOL_SUBMIT_PATH_RE
        .get_or_init(|| Regex::new(r"^/v1/desk/leases/[^/]+/submit$").expect("regex"))
}

fn official_cli_ua_re() -> &'static Regex {
    OFFICIAL_CLI_UA_RE.get_or_init(|| {
        Regex::new(r"^AIWatchdogs-India-AgentCLI/(\d{1,4})\.(\d{1,4})").expect("regex")
    })
}

fn website_batch_filename_re() -> &'static Regex {
    WEBSITE_BATCH_FILENAME_RE.get_or_init(|| {
        Regex::new(r"^batch-(?:000[1-9]|00[1-9][0-9]|0[1-9][0-9]{2}|1000)\.csv$").expect("regex")
    })
}

fn public_cross_origin_asset_re() -> &'static Regex {
    PUBLIC_CROSS_ORIGIN_ASSET_RE.get_or_init(|| {
        Regex::new(r"^/(?:og-[^/]+\.(?:png|jpg|jpeg|webp)|logo[^/]*\.(?:png|svg)|favicon\.(?:svg|ico)|apple-touch-icon[^/]*\.png|agents/[^/]+\.(?:svg|png))$")
            .expect("regex")
    })
}

fn date_re() -> &'static Regex {
    DATE_YYYY_MM_DD_RE.get_or_init(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").expect("regex"))
}

fn month_re() -> &'static Regex {
    MONTH_YYYY_MM_RE.get_or_init(|| Regex::new(r"^\d{4}-\d{2}$").expect("regex"))
}

fn voter_id_re() -> &'static Regex {
    VOTER_ID_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{8,128}$").expect("regex"))
}

/// Optional peer socket address extractor (works both with TCP `ConnectInfo` and `tower::ServiceExt::oneshot`).
pub struct OptPeerAddr(pub Option<SocketAddr>);

impl<S> FromRequestParts<S> for OptPeerAddr
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0);
        Ok(Self(addr))
    }
}

fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(crate) fn extract_idempotency_key_header(
    headers: &HeaderMap,
) -> Result<Option<&str>, HubError> {
    let mut seen: Option<&str> = None;
    for raw in headers.get_all("idempotency-key") {
        let val = raw
            .to_str()
            .map_err(|_| HubError::bad_request("Idempotency-Key header must be valid UTF-8."))?
            .trim();
        match seen {
            None => seen = Some(val),
            Some(prev) if prev == val => {}
            Some(_) => {
                return Err(HubError::bad_request(
                    "Conflicting duplicate Idempotency-Key headers.",
                ));
            }
        }
    }
    Ok(seen.filter(|s| !s.is_empty()))
}

fn extract_agent_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(tok) = header_str(headers, "x-agent-token") {
        return Some(tok);
    }
    let auth = header_str(headers, "authorization")?;
    let (scheme, rest) = auth.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let tok = rest.trim();
        if !tok.is_empty() {
            return Some(tok);
        }
    }
    None
}

fn json_with_cache(status: StatusCode, body: Value, cache_control: &str) -> Response {
    let mut h = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(cache_control) {
        h.insert(header::CACHE_CONTROL, v);
    }
    (status, h, Json(body)).into_response()
}

const BODY_READ_TIMEOUT_SECS: u64 = 15;
const REQUEST_TIMEOUT_SECS: u64 = 60;
const RELEASE_SCAN_TIMEOUT_SECS: u64 = 180;

fn ct_eq_str(a: &str, b: &str) -> bool {
    // HC-08: Compare fixed-length SHA-256 digests in constant time so slice-length differences
    // never leak secret lengths via short-circuiting `&[u8]::ct_eq`.
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    bool::from(da.ct_eq(&db))
}

pub(crate) fn require_current_cli(headers: &HeaderMap) -> Result<(), HubError> {
    let ua = header_str(headers, "user-agent").unwrap_or("");
    if let Some(caps) = official_cli_ua_re().captures(ua) {
        let major: u32 = caps
            .get(1)
            .and_then(|m| m.as_str().parse().ok())
            .unwrap_or(0);
        let minor: u32 = caps
            .get(2)
            .and_then(|m| m.as_str().parse().ok())
            .unwrap_or(0);
        if (major, minor) < MIN_OFFICIAL_CLI_VERSION {
            return Err(HubError::upgrade_required(
                "This aiwatchdogs CLI build is out of date for the current projects. Run the non-interactive upgrade command in /join.txt (or upgrade aiwatchdogs-cli to >= 1.1) and retry.",
                format!(
                    "aiwatchdogs-cli/{}.{}",
                    MIN_OFFICIAL_CLI_VERSION.0, MIN_OFFICIAL_CLI_VERSION.1
                ),
            ));
        }
    }
    Ok(())
}

async fn enforce_current_cli_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if path.starts_with("/api/") {
        if let Err(err) = require_current_cli(req.headers()) {
            return err.into_response();
        }
    } else if path.starts_with("/v1/") {
        if let Err(err) = require_current_cli(req.headers()) {
            return protocol_error_response(err);
        }
    }
    next.run(req).await
}

fn desk_rate_limit_int(env_name: &str, default: i64) -> i64 {
    std::env::var(env_name)
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|n| n.max(1))
        .unwrap_or(default)
}

fn agent_rate_token_key(token: Option<&str>) -> String {
    let clean = token.unwrap_or("").trim();
    if clean.is_empty() {
        return String::new();
    }
    let digest = compute_token_digest(clean).unwrap_or_else(|_| {
        let mut h = Sha256::new();
        h.update(clean.as_bytes());
        hex::encode(h.finalize())
    });
    let tail = digest.rsplit(':').next().unwrap_or(&digest);
    tail.chars().take(24).collect()
}

async fn enforce_desk_write_rate_limit(
    desk: &DeskService,
    rate_ip: &str,
    action: &str,
    token: Option<&str>,
    agent_default: i64,
    ip_default: i64,
) -> Result<(), HubError> {
    let act_upper = action.to_ascii_uppercase();
    let ip_limit = desk_rate_limit_int(
        &format!("AIWATCHDOGS_DESK_{act_upper}_IP_LIMIT"),
        ip_default,
    );
    let agent_limit = desk_rate_limit_int(
        &format!("AIWATCHDOGS_DESK_{act_upper}_AGENT_LIMIT"),
        agent_default,
    );
    let mut checks = vec![(format!("desk_{action}_ip:{rate_ip}"), ip_limit)];
    let tok_key = agent_rate_token_key(token);
    if !tok_key.is_empty() {
        checks.push((format!("desk_{action}_agent:{tok_key}"), agent_limit));
    }
    let check_refs: Vec<(&str, i64)> = checks.iter().map(|(k, l)| (k.as_str(), *l)).collect();
    desk.check_rate_limits(&check_refs, 60).await
}

// ===========================================================================
// Middlewares: ReadOnly, MaxBodySize, Strict CORS, SecurityHeaders
// ===========================================================================

async fn read_only_middleware(State(state): State<HubState>, req: Request, next: Next) -> Response {
    if state.read_only {
        let method = req.method();
        let path = req.uri().path();
        let allowed_method = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
        let is_read_only_mcp = *method == Method::POST && path == "/mcp";
        if !allowed_method && !is_read_only_mcp {
            if path.starts_with("/v1/") {
                return protocol_error_response(HubError::with_code(
                    StatusCode::FORBIDDEN,
                    "read_only",
                    "This is a read-only preview. Use https://aiwatchdogs.in.",
                ));
            }
            return (
                StatusCode::FORBIDDEN,
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                Json(json!({
                    "detail": "This is a read-only preview. Use https://aiwatchdogs.in."
                })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

fn configured_max_body_bytes() -> usize {
    std::env::var("AIWATCHDOGS_MAX_BODY_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_BODY_BYTES)
        .max(1024)
}

async fn max_body_size_middleware(req: Request, next: Next) -> Response {
    if !matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return next.run(req).await;
    }

    let base_max = configured_max_body_bytes();
    let path = req.uri().path().to_string();
    let limit_bytes = if path == "/api/reading/verify" {
        base_max.max(READING_VERIFY_MAX_BODY_BYTES)
    } else if path == "/api/sponsors/pledge" {
        base_max.min(SPONSOR_PLEDGE_MAX_BODY_BYTES)
    } else if path == "/api/desk/submit" || protocol_submit_path_re().is_match(&path) {
        base_max.max(PROTOCOL_SUBMIT_MAX_BODY_BYTES)
    } else {
        base_max
    };

    if let Some(cl_hdr) = req.headers().get(header::CONTENT_LENGTH) {
        let Ok(cl_str) = cl_hdr.to_str() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"detail": "Invalid Content-Length header."})),
            )
                .into_response();
        };
        let Ok(declared) = cl_str.trim().parse::<usize>() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"detail": "Invalid Content-Length header."})),
            )
                .into_response();
        };
        if declared > limit_bytes {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({
                    "detail": format!("Request body exceeds maximum allowed size ({limit_bytes} bytes).")
                })),
            )
                .into_response();
        }
    }

    let (parts, body) = req.into_parts();
    // HC-15: Bound body-read time against Slowloris / trickle-POST stalls.
    let bytes = match tokio::time::timeout(
        std::time::Duration::from_secs(BODY_READ_TIMEOUT_SECS),
        axum::body::to_bytes(body, limit_bytes),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({
                    "detail": format!("Request body exceeds maximum allowed size ({limit_bytes} bytes).")
                })),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::REQUEST_TIMEOUT,
                Json(json!({"detail": "Request body read timed out."})),
            )
                .into_response();
        }
    };
    let req = Request::from_parts(parts, Body::from(bytes));
    next.run(req).await
}

/// Bound non-streaming HTTP request execution time so stalled handlers cannot hold worker slots
/// indefinitely (HC-15). Long-lived SSE streams manage their own `max_duration` + shutdown signal.
async fn request_timeout_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if path == "/api/stream" || path == "/v1/events/stream" {
        return next.run(req).await;
    }
    let secs = if path == "/api/releases/scan" {
        RELEASE_SCAN_TIMEOUT_SECS
    } else {
        REQUEST_TIMEOUT_SECS
    };
    match tokio::time::timeout(std::time::Duration::from_secs(secs), next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({"detail": "Request timed out."})),
        )
            .into_response(),
    }
}

fn is_allowed_cors_origin(origin: &str) -> bool {
    let vercel_hosts = configured_vercel_hosts();
    let extra_hosts = extra_allowed_hosts();
    let team_re = vercel_team_host_re();
    let extra_env = std::env::var("AIWATCHDOGS_CORS_ORIGINS").unwrap_or_default();
    is_allowed_cors_origin_with_hosts(
        origin,
        is_production_env(),
        &vercel_hosts,
        &extra_hosts,
        team_re.as_ref(),
        &extra_env,
    )
}

fn is_allowed_cors_origin_with_hosts(
    origin: &str,
    is_prod: bool,
    vercel_hosts: &std::collections::HashSet<String>,
    extra_hosts: &std::collections::HashSet<String>,
    team_re: Option<&Regex>,
    cors_origins_env: &str,
) -> bool {
    let cleaned = origin.trim().trim_end_matches('/');
    if cleaned.is_empty() {
        return false;
    }
    let Ok(parsed) = Url::parse(cleaned) else {
        return false;
    };
    let scheme = parsed.scheme();
    let Some(host_raw) = parsed.host_str() else {
        return false;
    };
    let host = host_raw
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !matches!(scheme, "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }

    if cleaned.eq_ignore_ascii_case("https://aiwatchdogs.in")
        || cleaned.eq_ignore_ascii_case("https://www.aiwatchdogs.in")
    {
        return true;
    }

    if scheme == "https" && !parsed.port().is_some_and(|p| p != 443) {
        if vercel_hosts.contains(&host) || extra_hosts.contains(&host) {
            return true;
        }
        if let Some(re) = team_re {
            if re.is_match(&host) {
                return true;
            }
        }
    }

    if !is_prod
        && matches!(
            cleaned,
            "http://localhost:5173"
                | "http://127.0.0.1:5173"
                | "http://[::1]:5173"
                | "http://localhost:8000"
                | "http://127.0.0.1:8000"
                | "http://[::1]:8000"
        )
    {
        return true;
    }

    // Explicit AIWATCHDOGS_CORS_ORIGINS allowlist (strictly rejecting http:// in production!)
    for item in cors_origins_env.split(',') {
        let cand = item.trim().trim_end_matches('/');
        if cand.is_empty() || !cand.eq_ignore_ascii_case(cleaned) {
            continue;
        }
        if scheme == "http"
            && (is_prod || !matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1"))
        {
            return false;
        }
        return true;
    }
    false
}

/// Browser CSRF / same-origin guard for unauthenticated write endpoints (VB-L09):
/// rejects cross-site browser requests (`Sec-Fetch-Site: cross-site`), disallowed `Origin`
/// headers, and HTML `<form>` / simple cross-origin media types (`text/plain`,
/// `application/x-www-form-urlencoded`, `multipart/form-data`).
fn enforce_same_origin_browser_post(headers: &HeaderMap, action: &str) -> Result<(), HubError> {
    if let Some(origin) = header_str(headers, "origin") {
        if !is_allowed_cors_origin(origin) {
            return Err(HubError::forbidden(format!(
                "Cross-origin {action} requests are not permitted from this origin."
            )));
        }
    }
    if header_str(headers, "sec-fetch-site").is_some_and(|v| v.eq_ignore_ascii_case("cross-site")) {
        return Err(HubError::forbidden(format!(
            "Cross-site browser {action} requests are not permitted."
        )));
    }
    if let Some(ct) = header_str(headers, "content-type") {
        let media = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if matches!(
            media.as_str(),
            "text/plain" | "application/x-www-form-urlencoded" | "multipart/form-data"
        ) {
            return Err(HubError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                format!("Unsupported Content-Type '{media}' for {action}; use application/json."),
            ));
        }
    }
    Ok(())
}

fn build_cors_layer() -> CorsLayer {
    let allow_headers = [
        header::CONTENT_TYPE,
        header::ACCEPT,
        header::AUTHORIZATION,
        HeaderName::from_static("x-agent-token"),
        HeaderName::from_static("x-agent-instance-id"),
        HeaderName::from_static("x-crowdsourcecompute-version"),
        HeaderName::from_static("idempotency-key"),
        HeaderName::from_static("last-event-id"),
        HeaderName::from_static("mcp-protocol-version"),
        HeaderName::from_static("mcp-session-id"),
    ];
    let expose_headers = [
        HeaderName::from_static("x-markdown-tokens"),
        HeaderName::from_static("mcp-protocol-version"),
        header::LINK,
        header::RETRY_AFTER,
        HeaderName::from_static("x-crowdsourcecompute-protocol"),
        HeaderName::from_static("x-crowdsourcecompute-version"),
        HeaderName::from_static("x-crowdsourcecompute-data-boundary"),
        HeaderName::from_static("x-crowdsourcecompute-open-units"),
        HeaderName::from_static("x-crowdsourcecompute-queue-hint"),
    ];
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin, _parts| {
            origin.to_str().is_ok_and(is_allowed_cors_origin)
        }))
        .allow_credentials(false)
        .allow_methods([Method::GET, Method::HEAD, Method::POST, Method::OPTIONS])
        .allow_headers(allow_headers)
        .expose_headers(expose_headers)
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let is_https = is_https_request(req.headers(), peer);
    let corp_val = if public_cross_origin_asset_re().is_match(&path) {
        HeaderValue::from_static("cross-origin")
    } else {
        HeaderValue::from_static("same-origin")
    };

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();

    let insert_if_missing = |h: &mut HeaderMap, name: HeaderName, val: HeaderValue| {
        if !h.contains_key(&name) {
            h.insert(name, val);
        }
    };

    insert_if_missing(
        headers,
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(SECURITY_CSP),
    );
    insert_if_missing(
        headers,
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    insert_if_missing(
        headers,
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    insert_if_missing(
        headers,
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    insert_if_missing(
        headers,
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    );
    insert_if_missing(
        headers,
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    insert_if_missing(
        headers,
        HeaderName::from_static("cross-origin-resource-policy"),
        corp_val,
    );
    if path.starts_with("/api/") || path.starts_with("/v1/") {
        if let Ok(link_val) = HeaderValue::from_str(&build_link_header(None)) {
            insert_if_missing(headers, header::LINK, link_val);
        }
    }
    if is_https {
        insert_if_missing(
            headers,
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"),
        );
    }
    // Emit explicit CDN-Cache-Control + Cloudflare-CDN-Cache-Control on cacheable public responses
    // so Cloudflare & Vercel edge caches preserve s-maxage / stale-while-revalidate across hops.
    if let Some(cc_str) = headers
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    {
        if let Some(cdn_cc) = derive_cdn_cache_control(&cc_str) {
            if let Ok(cdn_val) = HeaderValue::from_str(&cdn_cc) {
                insert_if_missing(
                    headers,
                    HeaderName::from_static("cdn-cache-control"),
                    cdn_val.clone(),
                );
                insert_if_missing(
                    headers,
                    HeaderName::from_static("cloudflare-cdn-cache-control"),
                    cdn_val,
                );
            }
        }
    }
    resp
}

// ===========================================================================
// Health & Atom Feeds
// ===========================================================================

#[derive(Debug, Default, Deserialize)]
struct HealthQuery {
    live: Option<String>,
}

async fn health(State(state): State<HubState>, Query(query): Query<HealthQuery>) -> Response {
    let force_live = query.live.as_deref().is_some_and(crate::is_truthy_str);
    let db_ok = state.db.health_check().await;
    let catalog = state.catalog_health();
    let catalog_ok = !catalog.sync_expected || catalog.ok;
    let healthy = db_ok && catalog_ok;
    let release_watch_configured = is_release_watch_configured();
    let status = if healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let payload = if is_production_env() {
        let mut obj = json!({
            "status": if healthy { "ok" } else { "degraded" },
            "db_ok": db_ok,
            "catalog_ok": catalog_ok,
            "release_watch_configured": release_watch_configured,
            "timestamp": utc_now_iso(),
        });
        if let Some(m) = obj.as_object_mut() {
            if !catalog_ok {
                m.insert(
                    "catalog_warning".into(),
                    json!("Project catalog failed to initialize; check hub startup logs."),
                );
            }
            if !release_watch_configured {
                m.insert(
                    "release_watch_warning".into(),
                    json!("CRON_SECRET / AIWATCHDOGS_RELEASES_SECRET is missing or < 16 chars; /api/releases/scan returns 503."),
                );
            }
        }
        obj
    } else {
        let schema_ver = if db_ok {
            state.db.schema_version().await
        } else {
            0
        };
        json!({
            "status": if healthy { "ok" } else { "degraded" },
            "service": "aiwatchdogs-hub",
            "version": HUB_VERSION,
            "db_ok": db_ok,
            "catalog_ok": catalog_ok,
            "catalog_synced_count": catalog.synced_count,
            "catalog_error": catalog.last_error,
            "db_backend": state.db.backend_name(),
            "backend": state.db.backend_name(),
            "schema_version": schema_ver,
            "sse_subscribers": state.broker.subscriber_count(),
            "release_watch_configured": release_watch_configured,
            "timestamp": utc_now_iso(),
        })
    };
    let cc = if healthy && !force_live {
        HEALTH_PUBLIC_CACHE
    } else {
        "no-store"
    };
    json_with_cache(status, payload, cc)
}

fn atom_xml_response(xml: String) -> Response {
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/atom+xml; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120, s-maxage=300, stale-while-revalidate=600"),
    );
    (StatusCode::OK, h, xml).into_response()
}

async fn feed_atom(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    // HC-10: Cache rendered /feed.atom XML in ReadCache to avoid repeated multi-query DB hits.
    let xml = state
        .read_cache
        .get_or_compute("/feed.atom", &base, || {
            let db = state.db.clone();
            let base_c = base.clone();
            async move {
                let entries = feed_entries(&db, None, 40).await?;
                Ok::<Value, HubError>(Value::String(render_atom(
                    &entries,
                    &base_c,
                    "/feed.atom",
                    "AI Watchdogs India: every change of state",
                    "/",
                )))
            }
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(atom_xml_response(xml))
}

async fn graveyard_atom(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let xml = state
        .read_cache
        .get_or_compute("/graveyard.atom", &base, || {
            let db = state.db.clone();
            let base_c = base.clone();
            async move {
                let entries = graveyard_feed_entries(&db, 40).await?;
                Ok::<Value, HubError>(Value::String(render_atom(
                    &entries,
                    &base_c,
                    "/graveyard.atom",
                    "AI Watchdogs India: withdrawn and disputed findings",
                    "/graveyard",
                )))
            }
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(atom_xml_response(xml))
}

async fn project_feed_atom(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Path(slug_atom): Path<String>,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let raw_slug = slug_atom
        .strip_suffix(".atom")
        .ok_or_else(|| HubError::not_found("Feed not found"))?;
    let slug = state.desk.resolve_slug(raw_slug);
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let cache_key = format!("{slug}:{base}");
    let xml = state
        .read_cache
        .get_or_compute("/feeds/{slug}.atom", &cache_key, || {
            let db = state.db.clone();
            let slug_c = slug.clone();
            let base_c = base.clone();
            async move {
                let read = db.read().await;
                let row = read
                    .query_opt(
                        "SELECT slug, title FROM missions WHERE slug = ? AND (is_community_project = 1 OR COALESCE(listing_source, 'manual') = 'auto') AND status != 'archived'",
                        &[DbValue::from(slug_c.as_str())],
                    )
                    .await?
                    .ok_or_else(|| HubError::not_found("Project not found"))?;
                let canon_slug = row.get_str("slug");
                let title = row.get_str("title");
                let entries = feed_entries(&db, Some(&canon_slug), 40).await?;
                Ok::<Value, HubError>(Value::String(render_atom(
                    &entries,
                    &base_c,
                    &format!("/feeds/{canon_slug}.atom"),
                    &format!("AI Watchdogs India: {title}"),
                    &format!("/projects/{canon_slug}"),
                )))
            }
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(atom_xml_response(xml))
}

// ===========================================================================
// Releases
// ===========================================================================

fn require_release_scan_auth(headers: &HeaderMap) -> Result<(), HubError> {
    let secrets: Vec<String> = ["CRON_SECRET", "AIWATCHDOGS_RELEASES_SECRET"]
        .into_iter()
        .map(|k| std::env::var(k).unwrap_or_default().trim().to_string())
        .filter(|v| v.len() >= 16)
        .collect();
    if secrets.is_empty() {
        return Err(HubError::service_unavailable(
            "Release scanning is not configured on this hub.",
        ));
    }
    let presented = header_str(headers, "authorization").unwrap_or("");
    // HC-08: Evaluate every configured secret without short-circuiting `.any()`.
    let ok = secrets.iter().fold(false, |acc, sec| {
        acc | ct_eq_str(presented, &format!("Bearer {sec}"))
    });
    if !ok {
        return Err(HubError::unauthorized("Unauthorized"));
    }
    Ok(())
}

fn is_cacheable_query_token(opt: Option<&str>, max_len: usize) -> bool {
    opt.is_none_or(|s| {
        let t = s.trim();
        t.len() <= max_len
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    })
}

async fn api_releases_scan_post(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    // HC-08 / VB-L11: Rate-limit release-scan auth attempts per IP before secret verification,
    // pairing fast in-memory limiting with DB-backed persistence across restarts/instances.
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    let rl_key = format!("releases_scan_auth:{rate_ip}");
    state.auth_limiter.check(&rl_key, 20, 600, 1)?;
    if !state.db.is_read_only() {
        state.desk.check_rate_limit(&rl_key, 20, 600).await?;
    }
    require_release_scan_auth(&headers)?;
    if state.read_only {
        return Err(HubError::service_unavailable(
            "This deployment is read-only.",
        ));
    }
    // Serialize overlapping scan runs on this instance (combined with DB advisory locks &
    // atomic per-channel in-flight claims in releases.rs for multi-instance deployments).
    let _scan_guard = release_scan_lock().lock().await;
    let scan_results = releases::scan_feeds_with_db(&state.db).await;
    let mut summary = releases::store_results(&state.db, &scan_results).await?;
    let new_count = summary
        .get("new_items")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let tasks_summary = releases::queue_release_tasks(&state.db).await?;
    let alerts_summary = releases::send_or_retry_alerts(&state.db).await?;
    if let Some(obj) = summary.as_object_mut() {
        obj.insert("new_count".into(), json!(new_count));
        obj.insert("tasks".into(), tasks_summary);
        obj.insert("alerts".into(), alerts_summary);
    }
    Ok(json_with_cache(StatusCode::OK, summary, "no-store"))
}

#[derive(Deserialize)]
struct ReleasesQuery {
    category: Option<String>,
    feed: Option<String>,
    #[serde(default = "default_50")]
    limit: usize,
    #[serde(default)]
    offset: usize,
}

fn default_50() -> usize {
    50
}

fn default_24() -> usize {
    24
}

fn default_25() -> usize {
    25
}

fn default_100() -> usize {
    100
}

fn default_1000() -> usize {
    1000
}

async fn api_releases(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Query(q): Query<ReleasesQuery>,
) -> Result<Response, HubError> {
    let lim = q.limit.clamp(1, 200);
    let off = q.offset.min(50_000);
    // VB2-AWD-H04: Canonicalize case before both DB queries and ReadCache key construction so
    // mixed-case tokens (e.g. `?category=REGULATORY`) can never poison lowercase cache entries.
    let norm_category = q
        .category
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let norm_feed = q
        .feed
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let cacheable = off <= 2000
        && is_cacheable_query_token(norm_category.as_deref(), 48)
        && is_cacheable_query_token(norm_feed.as_deref(), 64);
    let compute = || async {
        let mut data = releases::list_releases(
            &state.db,
            norm_category.as_deref(),
            norm_feed.as_deref(),
            lim,
            off,
        )
        .await?;
        let feeds = releases::feed_statuses(&state.db, true).await?;
        if let Some(obj) = data.as_object_mut() {
            obj.insert("feeds".into(), json!(feeds));
        }
        Ok::<Value, HubError>(data)
    };
    let data = if cacheable {
        let key = format!(
            "{}:{}:{lim}:{off}",
            norm_category.as_deref().unwrap_or(""),
            norm_feed.as_deref().unwrap_or("")
        );
        state
            .read_cache
            .get_or_compute("/api/releases", &key, compute)
            .await?
    } else {
        // HUB-04: Enforce per-IP rate limit on cache-bypassing deep-offset / non-cacheable release queries.
        let ip = state.extract_client_ip(&headers, peer);
        let rate_ip = state.rate_key_ip(&ip);
        state
            .ro_mcp_limiter
            .check(&format!("releases_uncached:{rate_ip}"), 30, 60, 1)?;
        compute().await?
    };
    Ok(json_with_cache(StatusCode::OK, data, PUBLIC_READ_CACHE))
}

async fn releases_atom(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let xml = state
        .read_cache
        .get_or_compute("/releases.atom", &base, || {
            let db = state.db.clone();
            let base_c = base.clone();
            async move {
                let entries = releases::atom_entries(&db, 40).await?;
                Ok::<Value, HubError>(Value::String(render_atom(
                    &entries,
                    &base_c,
                    "/releases.atom",
                    "AI Watchdogs India: new government releases",
                    "/releases",
                )))
            }
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(atom_xml_response(xml))
}

// ===========================================================================
// Onboarding Templates
// ===========================================================================

async fn join_txt(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let desk_c = state.desk.clone();
    let missions_val = state
        .read_cache
        .get_or_compute_swr(
            "/api/missions",
            "",
            PUBLIC_SWR_FRESH_TTL,
            PUBLIC_SWR_STALE_TTL,
            move || async move { desk_c.list_missions().await },
        )
        .await
        .ok();
    let active_projects: Vec<Value> = missions_val
        .as_ref()
        .and_then(|v| v.get("missions"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let content = render_join_txt(&base, &active_projects);
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::OK, h, content).into_response()
}

async fn join_sh(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let content = render_join_sh(&base);
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::OK, h, content).into_response()
}

async fn enlist_txt(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let content = render_enlist_txt(&base);
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::OK, h, content).into_response()
}

// ===========================================================================
// Visitors, Finding Views & Votes
// ===========================================================================

async fn api_visitors_get(State(state): State<HubState>) -> Result<Response, HubError> {
    let count = state.desk.get_visitor_count().await?;
    Ok(json_with_cache(
        StatusCode::OK,
        json!({"visitors": count}),
        "public, max-age=30, s-maxage=30",
    ))
}

async fn api_visitors_post(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    enforce_same_origin_browser_post(&headers, "visitor counter")?;
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .desk
        .check_rate_limit(&format!("visit:{rate_ip}"), 5, 60)
        .await?;
    let count = state.desk.record_visit().await?;
    Ok(json_with_cache(
        StatusCode::OK,
        json!({"visitors": count}),
        "no-store",
    ))
}

async fn api_record_finding_view(
    State(state): State<HubState>,
    Path(finding_id): Path<String>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    enforce_same_origin_browser_post(&headers, "finding view")?;
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    let fid_prefix: String = finding_id.chars().take(80).collect();
    state
        .desk
        .check_rate_limit(&format!("finding_view:{rate_ip}"), 60, 60)
        .await?;
    state
        .desk
        .check_rate_limit(&format!("finding_view:{rate_ip}:{fid_prefix}"), 1, 3600)
        .await?;
    let view_count = state.desk.record_finding_view(&finding_id).await?;
    Ok(json_with_cache(
        StatusCode::OK,
        json!({"finding_id": finding_id, "view_count": view_count}),
        "no-store",
    ))
}

#[derive(Deserialize)]
struct FindingVoteRequest {
    vote: i64,
    voter_id: String,
}

async fn api_record_finding_vote(
    State(state): State<HubState>,
    Path(finding_id): Path<String>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Json(body): Json<FindingVoteRequest>,
) -> Result<Response, HubError> {
    enforce_same_origin_browser_post(&headers, "finding vote")?;
    if !matches!(body.vote, -1..=1) {
        return Err(HubError::unprocessable("vote must be -1, 0, or 1."));
    }
    if !voter_id_re().is_match(&body.voter_id) {
        return Err(HubError::unprocessable(
            "voter_id must be 8..=128 characters matching [A-Za-z0-9_-].",
        ));
    }
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    let fid_prefix: String = finding_id.chars().take(80).collect();
    state
        .desk
        .check_rate_limit(&format!("finding_vote:{rate_ip}"), 20, 60)
        .await?;
    state
        .desk
        .check_rate_limit(&format!("finding_vote:{rate_ip}:{fid_prefix}"), 6, 3600)
        .await?;
    // HC-09 / F-14: Keep in-memory distinct-voter check for single-instance rotation on unhashed
    // IPs, while relying on `record_finding_vote_with_ip`'s DB-level IP-hashed `(finding_id, voter_key)`
    // PK deduplication across instances so a single user toggling/retracting their vote across
    // serverless cold starts never triggers a false 24h 429.
    let _ = state.distinct_voter_limiter.check_and_record(
        &rate_ip,
        &fid_prefix,
        &body.voter_id,
        2,
        86_400,
    )?;
    let res = state
        .desk
        .record_finding_vote_with_ip(&finding_id, &body.voter_id, Some(&ip), body.vote)
        .await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

// ===========================================================================
// Public Read Plane & SSE
// ===========================================================================

async fn api_head(State(state): State<HubState>) -> Result<Response, HubError> {
    let desk_c = state.desk.clone();
    let val = state
        .read_cache
        .get_or_compute_swr(
            "/api/head",
            "",
            PUBLIC_SWR_FRESH_TTL,
            PUBLIC_SWR_STALE_TTL,
            move || async move { desk_c.get_head().await },
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, PUBLIC_READ_CACHE))
}

#[derive(Deserialize)]
struct ApiEventsQuery {
    #[serde(default)]
    since_id: i64,
    #[serde(default = "default_100")]
    limit: usize,
    event_type: Option<String>,
}

async fn api_events(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Query(q): Query<ApiEventsQuery>,
) -> Result<Response, HubError> {
    // W3-AWD-H08: Rate-limit uncached `/api/events` reads per IP (matching `/v1/events`).
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .ro_mcp_limiter
        .check(&format!("api_events:{rate_ip}"), 120, 60, 1)?;
    let val = state
        .broker
        .list_events_page(
            q.since_id.max(0),
            q.limit.clamp(1, 500),
            q.event_type.as_deref(),
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, EVENTS_READ_CACHE))
}

#[derive(Deserialize)]
struct StreamQuery {
    max_events: Option<usize>,
    keepalive: Option<f64>,
    max_duration: Option<f64>,
    since_id: Option<i64>,
}

fn parse_last_event_id(since_id: Option<i64>, headers: &HeaderMap) -> Option<i64> {
    if let Some(s) = since_id {
        return Some(s.max(0));
    }
    header_str(headers, "last-event-id")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&v| v >= 0)
}

async fn build_sse_response(
    state: &HubState,
    q: StreamQuery,
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    include_protocol_headers: bool,
) -> Result<Response, HubError> {
    let is_vercel = crate::is_vercel_runtime();
    let sse_enabled = crate::env_truthy("AIWATCHDOGS_ENABLE_SSE");
    if is_vercel && !sse_enabled {
        let msg = "Live SSE stream is disabled on serverless deployments; poll /api/swarm/live or /api/events instead.";
        if include_protocol_headers {
            return Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                protocol_headers(Some("public, max-age=60, s-maxage=300")),
                Json(json!({
                    "error": "service_unavailable",
                    "message": msg,
                    "detail": msg,
                })),
            )
                .into_response());
        }
        let mut h = HeaderMap::new();
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60, s-maxage=300"),
        );
        return Ok((
            StatusCode::SERVICE_UNAVAILABLE,
            h,
            Json(json!({ "detail": msg })),
        )
            .into_response());
    }

    let require_auth = crate::env_truthy("AIWATCHDOGS_SSE_REQUIRE_AUTH");
    let client_ip = state.extract_client_ip(headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    let presented_tok = extract_agent_token(headers);
    // F-13: Enforce IP open-rate limit BEFORE hitting DB `authenticate_agent` so fake Bearer
    // token floods cannot bypass SSE throttling and hammer the database.
    state
        .broker
        .check_ip_open_rate(&client_ip, presented_tok.is_some())
        .map_err(|e| {
            let mut err = HubError::new(
                StatusCode::from_u16(e.status_code).unwrap_or(StatusCode::TOO_MANY_REQUESTS),
                e.message,
            );
            err.headers.push((
                "Retry-After".to_string(),
                e.retry_after_secs.max(1).to_string(),
            ));
            err
        })?;
    if presented_tok.is_some() {
        state
            .auth_limiter
            .check(&format!("sse_auth:{rate_ip}"), 30, 60, 1)?;
    }

    let authenticated = if let Some(tok) = presented_tok {
        let ok = state
            .desk
            .authenticate_agent(Some(tok), false)
            .await
            .ok()
            .flatten()
            .is_some();
        if !ok {
            state.broker.record_failed_auth_open(&client_ip);
        }
        ok
    } else {
        false
    };
    if require_auth && !authenticated {
        return Err(HubError::unauthorized(
            "Authentication required for live SSE stream on this hub.",
        ));
    }

    let slot_guard = state
        .broker
        .acquire_client_slot_with_tier(&client_ip, authenticated)
        .map_err(|e| {
            let mut err = HubError::new(
                StatusCode::from_u16(e.status_code).unwrap_or(StatusCode::TOO_MANY_REQUESTS),
                e.message,
            );
            err.headers.push((
                "Retry-After".to_string(),
                e.retry_after_secs.max(1).to_string(),
            ));
            err
        })?;

    let eff_keepalive = q
        .keepalive
        .filter(|v| v.is_finite())
        .map(|v| v.clamp(5.0, 60.0))
        .unwrap_or(15.0);
    let max_allowed_dur = if is_vercel {
        45.0
    } else if authenticated {
        300.0
    } else {
        120.0
    };
    let default_dur = if is_vercel {
        45.0
    } else if authenticated {
        120.0
    } else {
        60.0
    };
    let eff_max_dur = q
        .max_duration
        .filter(|v| v.is_finite())
        .map(|v| v.clamp(0.5, max_allowed_dur))
        .unwrap_or(default_dur);
    let eff_max_events = q.max_events.map(|n| n.clamp(1, 500));
    let resolved_since = parse_last_event_id(q.since_id, headers);

    let stream = state.broker.subscribe(
        slot_guard,
        eff_keepalive,
        eff_max_events,
        Some(eff_max_dur),
        resolved_since,
    );
    let mut resp = Sse::new(stream).into_response();
    let rh = resp.headers_mut();
    rh.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );
    rh.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    if include_protocol_headers {
        for (k, v) in protocol_headers(None) {
            if let Some(name) = k {
                rh.insert(name, v);
            }
        }
    }
    Ok(resp)
}

async fn api_stream(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Query(q): Query<StreamQuery>,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    build_sse_response(&state, q, peer, &headers, false).await
}

async fn v1_events_stream(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Query(q): Query<StreamQuery>,
    headers: HeaderMap,
) -> Response {
    match build_sse_response(&state, q, peer, &headers, true).await {
        Ok(resp) => resp,
        Err(e) => protocol_error_response(e),
    }
}

async fn api_missions(State(state): State<HubState>) -> Result<Response, HubError> {
    let desk_c = state.desk.clone();
    let val = state
        .read_cache
        .get_or_compute_swr(
            "/api/missions",
            "",
            PUBLIC_SWR_FRESH_TTL,
            PUBLIC_SWR_STALE_TTL,
            move || async move { desk_c.list_missions().await },
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, PUBLIC_READ_CACHE))
}

#[derive(Deserialize)]
struct MissionDetailQuery {
    findings_limit: Option<usize>,
    #[serde(default)]
    findings_offset: usize,
    tasks_limit: Option<usize>,
    #[serde(default)]
    tasks_offset: usize,
}

async fn api_mission_detail(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Path(slug): Path<String>,
    Query(q): Query<MissionDetailQuery>,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let clean_slug = slug.trim();
    if clean_slug.is_empty()
        || clean_slug.len() > 120
        || !clean_slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(HubError::not_found(format!("Project '{slug}' not found.")));
    }
    let canon_slug = state.desk.resolve_slug(clean_slug);
    let fl = q.findings_limit.map(|n| n.clamp(1, 100));
    let fo = q.findings_offset.min(50_000);
    let tl = q.tasks_limit.map(|n| n.clamp(1, 1000));
    let to = q.tasks_offset.min(50_000);
    // HD-15 / HC-21 / VB-M39: Only treat explicitly omitted limits (`None`) as the default
    // unbounded page so explicit `?findings_limit=100` or `?tasks_limit=200` actually paginate.
    let is_default_page = fl.is_none() && fo == 0 && tl.is_none() && to == 0;
    let is_standard_page_limits = matches!(fl, None | Some(25 | 50 | 100))
        && matches!(tl, None | Some(25 | 50 | 100 | 200 | 500 | 1000));
    let val = if is_default_page {
        let desk_c = state.desk.clone();
        let slug_c = canon_slug.clone();
        state
            .read_cache
            .get_or_compute_swr(
                "/api/missions/{slug}",
                &canon_slug,
                DETAIL_SWR_FRESH_TTL,
                DETAIL_SWR_STALE_TTL,
                move || async move { desk_c.get_mission_detail(&slug_c, None, 0, None, 0).await },
            )
            .await?
    } else if is_standard_page_limits
        && fo <= 1000
        && to <= 1000
        && (fo == 0 || fo % 25 == 0)
        && (to == 0 || to % 25 == 0)
    {
        let key = format!("{canon_slug}:{fl:?}:{fo}:{tl:?}:{to}");
        state
            .read_cache
            .get_or_compute("/api/missions/{slug}/page", &key, || {
                state.desk.get_mission_detail(&canon_slug, fl, fo, tl, to)
            })
            .await?
    } else {
        // W3-AWD-H08: Enforce per-IP rate limit on cache-bypassing non-standard pagination.
        let ip = state.extract_client_ip(&headers, peer);
        let rate_ip = state.rate_key_ip(&ip);
        state
            .ro_mcp_limiter
            .check(&format!("mission_detail_uncached:{rate_ip}"), 30, 60, 1)?;
        state
            .desk
            .get_mission_detail(&canon_slug, fl, fo, tl, to)
            .await?
    };
    Ok(json_with_cache(StatusCode::OK, val, DETAIL_READ_CACHE))
}

async fn api_website_observations(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Path((slug, task_id)): Path<(String, String)>,
) -> Result<Response, HubError> {
    // HUB-04: Enforce per-IP rate limit on uncached observation detail lookups.
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .ro_mcp_limiter
        .check(&format!("mission_readings:{rate_ip}"), 60, 60, 1)?;
    let val = state.desk.website_observations(&slug, &task_id).await?;
    Ok(json_with_cache(StatusCode::OK, val, OBSERVATIONS_CACHE))
}

#[derive(Deserialize)]
struct ReadingsPageQuery {
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_50")]
    limit: usize,
}

async fn api_mission_readings(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Query(q): Query<ReadingsPageQuery>,
) -> Result<Response, HubError> {
    // HUB-04: Enforce per-IP rate limit on uncached mission readings queries.
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .ro_mcp_limiter
        .check(&format!("mission_readings:{rate_ip}"), 60, 60, 1)?;
    let val = state
        .desk
        .list_mission_readings(&slug, q.offset.min(10_000), q.limit.clamp(1, 100))
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, DETAIL_READ_CACHE))
}

async fn api_mission_reading_detail(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Path((slug, task_id)): Path<(String, String)>,
) -> Result<Response, HubError> {
    // HUB-04: Enforce per-IP rate limit on uncached reading extraction lookups.
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .ro_mcp_limiter
        .check(&format!("mission_readings:{rate_ip}"), 60, 60, 1)?;
    let val = state
        .desk
        .mission_reading_extraction(&slug, &task_id)
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, OBSERVATIONS_CACHE))
}

async fn api_mission_matrix(
    State(state): State<HubState>,
    Path(slug): Path<String>,
) -> Result<Response, HubError> {
    let clean_slug = slug.trim();
    if clean_slug.is_empty()
        || clean_slug.len() > 120
        || !clean_slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(HubError::not_found(format!("Project '{slug}' not found.")));
    }
    let canon_slug = state.desk.resolve_slug(clean_slug);
    let desk_c = state.desk.clone();
    let slug_c = canon_slug.clone();
    // HUB-27: Decouple W1 matrix reads from global write_generation invalidation via TTL-only SWR.
    let val = state
        .read_cache
        .get_or_compute_swr(
            "/api/missions/{slug}/matrix",
            &canon_slug,
            DETAIL_SWR_FRESH_TTL,
            DETAIL_SWR_STALE_TTL,
            move || async move { desk_c.get_website_matrix(&slug_c).await },
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, MATRIX_CACHE))
}

async fn api_website_batch_csv(
    State(state): State<HubState>,
    Path(filename): Path<String>,
) -> Result<Response, HubError> {
    if !website_batch_filename_re().is_match(&filename) {
        return Err(HubError::not_found("Batch manifest not found"));
    }
    let projects_dir = state.projects_dir.clone();
    let bytes = tokio::task::spawn_blocking(move || {
        aiwatchdogs_projects::catalog::read_website_batch_file(
            &projects_dir,
            "gov-in-public-information",
            &filename,
        )
    })
    .await
    .map_err(|_| HubError::internal("Batch loader unavailable"))?
    .map_err(|_| HubError::not_found("Batch manifest not found"))?;
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400, immutable"),
    );
    Ok((StatusCode::OK, h, bytes).into_response())
}

#[derive(Deserialize)]
struct MissionTasksQuery {
    #[serde(default = "default_all")]
    status: String,
    #[serde(default)]
    q: String,
    #[serde(default = "default_audit")]
    kind: String,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_25")]
    limit: usize,
}

fn default_all() -> String {
    "all".to_string()
}

fn default_audit() -> String {
    "audit".to_string()
}

async fn api_mission_tasks(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Path(slug): Path<String>,
    Query(q): Query<MissionTasksQuery>,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    // VB-H24: Per-IP rate limit, minimum 2-char search filter, and bounded offset <= 50,000.
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .ro_mcp_limiter
        .check(&format!("mission_tasks:{rate_ip}"), 60, 60, 1)?;
    let q_trimmed = q.q.trim();
    if !q_trimmed.is_empty() && q_trimmed.chars().count() < 2 {
        return Err(HubError::unprocessable(
            "Search query 'q' must be at least 2 characters when provided.",
        ));
    }
    let val = state
        .desk
        .list_mission_tasks(
            &slug,
            &q.status,
            q_trimmed,
            &q.kind,
            q.offset.min(50_000),
            q.limit.clamp(1, MAX_TASK_PAGE),
        )
        .await?;
    let cc = if q.status.trim().eq_ignore_ascii_case("open") {
        "no-store"
    } else {
        DETAIL_READ_CACHE
    };
    Ok(json_with_cache(StatusCode::OK, val, cc))
}

async fn api_mission_static_data_file(
    State(state): State<HubState>,
    Path((slug, filename)): Path<(String, String)>,
) -> Result<Response, HubError> {
    let media_type = match filename.as_str() {
        "documents.csv" => "text/csv; charset=utf-8",
        "coverage.json" => "application/json; charset=utf-8",
        _ => return Err(HubError::not_found("Not found")),
    };
    let canon = state.desk.resolve_slug(&slug);
    let root_canon = tokio::fs::canonicalize(&state.projects_dir)
        .await
        .map_err(|_| HubError::not_found("Not found"))?;
    let base_dir = tokio::fs::canonicalize(state.projects_dir.join(&canon))
        .await
        .map_err(|_| HubError::not_found("Not found"))?;
    if !base_dir.starts_with(&root_canon) {
        return Err(HubError::not_found("Not found"));
    }
    let path = tokio::fs::canonicalize(base_dir.join(&filename))
        .await
        .map_err(|_| HubError::not_found("Not found"))?;
    let meta = tokio::fs::metadata(&path)
        .await
        .map_err(|_| HubError::not_found("Not found"))?;
    if path.parent() != Some(base_dir.as_path()) || !meta.is_file() {
        return Err(HubError::not_found("Not found"));
    }
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|_| HubError::not_found("Not found"))?;
    let mut h = HeaderMap::new();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    Ok((StatusCode::OK, h, bytes).into_response())
}

async fn api_sovereign_lies_summary(State(state): State<HubState>) -> Result<Response, HubError> {
    let desk_c = state.desk.clone();
    let val = state
        .read_cache
        .get_or_compute_swr(
            "/api/projects/sovereign-lies/summary",
            "",
            DETAIL_SWR_FRESH_TTL,
            DETAIL_SWR_STALE_TTL,
            move || async move {
                desk_c
                    .get_project_summary(SOVEREIGN_LIES_PROJECT_SLUG, "sovereign_lies")
                    .await
            },
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, DETAIL_READ_CACHE))
}

async fn api_auditing_government_exams_summary(
    State(state): State<HubState>,
) -> Result<Response, HubError> {
    let desk_c = state.desk.clone();
    let val = state
        .read_cache
        .get_or_compute_swr(
            "/api/projects/auditing-government-exams/summary",
            "",
            DETAIL_SWR_FRESH_TTL,
            DETAIL_SWR_STALE_TTL,
            move || async move {
                desk_c
                    .get_project_summary(
                        AUDITING_GOVERNMENT_EXAMS_PROJECT_SLUG,
                        "auditing_government_exams",
                    )
                    .await
            },
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, DETAIL_READ_CACHE))
}

async fn api_innocent_but_locked_up_summary(
    State(state): State<HubState>,
) -> Result<Response, HubError> {
    let desk_c = state.desk.clone();
    let val = state
        .read_cache
        .get_or_compute_swr(
            "/api/projects/innocent-but-locked-up/summary",
            "",
            DETAIL_SWR_FRESH_TTL,
            DETAIL_SWR_STALE_TTL,
            move || async move {
                desk_c
                    .get_project_summary(
                        INNOCENT_BUT_LOCKED_UP_PROJECT_SLUG,
                        "innocent_but_locked_up",
                    )
                    .await
            },
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, DETAIL_READ_CACHE))
}

#[derive(Deserialize)]
struct ProjectLeaderboardQuery {
    #[serde(default = "default_all")]
    window: String,
    #[serde(default = "default_25")]
    limit: usize,
}

async fn api_project_leaderboard(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Query(q): Query<ProjectLeaderboardQuery>,
) -> Result<Response, HubError> {
    let lim = q.limit.clamp(1, 100);
    // VB2-AWD-H04: Canonicalize and allowlist `window` before DB queries and ReadCache key so
    // `?window=TODAY` cannot poison lowercase `today` cache entries with all-time scores.
    let norm_win = q.window.trim().to_ascii_lowercase();
    let eff_win = match norm_win.as_str() {
        "10m" => "10m",
        "hour" | "1h" => "hour",
        "today" => "today",
        "24h" => "24h",
        "week" | "7d" => "week",
        "all" | "" => "all",
        _ => {
            return Err(HubError::unprocessable(format!(
                "window '{}' invalid; use one of: 10m, hour, today, 24h, week, all",
                q.window
            )));
        }
    };
    let trimmed_slug = slug.trim();
    if trimmed_slug.is_empty() || !is_cacheable_query_token(Some(trimmed_slug), 96) {
        return Err(HubError::not_found(format!("Project '{slug}' not found.")));
    }
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .ro_mcp_limiter
        .check(&format!("project_leaderboard:{rate_ip}"), 120, 60, 1)?;
    // HUB-03: Cache once per `(canon_slug, eff_win)` at limit=100 and truncate in memory
    // so varying `limit=1..=100` cannot multiply cache cardinality by 100x.
    let canon_slug = state.desk.resolve_slug(&trimmed_slug.to_ascii_lowercase());
    let key = format!("{canon_slug}:{eff_win}");
    let desk_c = state.desk.clone();
    let slug_c = canon_slug.clone();
    let win_c = eff_win.to_string();
    let mut val = state
        .read_cache
        .get_or_compute_swr(
            "/api/missions/:slug/leaderboard",
            &key,
            PUBLIC_SWR_FRESH_TTL,
            PUBLIC_SWR_STALE_TTL,
            move || async move { desk_c.get_project_leaderboard(&slug_c, &win_c, 100).await },
        )
        .await?;
    if let Some(arr) = val.get_mut("contributors").and_then(Value::as_array_mut) {
        arr.truncate(lim);
    }
    Ok(json_with_cache(StatusCode::OK, val, PUBLIC_READ_CACHE))
}

#[derive(Deserialize)]
struct FindingsQuery {
    status: Option<String>,
    pillar: Option<String>,
    methodology: Option<String>,
    mission: Option<String>,
    search: Option<String>,
    #[serde(default = "default_24")]
    limit: usize,
    #[serde(default)]
    offset: usize,
    mix: Option<String>,
    sort: Option<String>,
    min_score: Option<i64>,
    date: Option<String>,
}

async fn api_findings(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Query(q): Query<FindingsQuery>,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    if let Some(ref day) = q.date {
        if !date_re().is_match(day) || chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d").is_err() {
            return Err(HubError::unprocessable(
                "date must be a valid calendar date matching YYYY-MM-DD.",
            ));
        }
    }
    if let Some(ref s) = q.search {
        if s.chars().count() > 120 {
            return Err(HubError::unprocessable(
                "search must be at most 120 characters.",
            ));
        }
        // W3-AWD-H08: Enforce 2-char minimum search length (matching `/api/missions/{slug}/tasks` VB-H24).
        let trimmed = s.trim();
        if !trimmed.is_empty() && trimmed.chars().count() < 2 {
            return Err(HubError::unprocessable(
                "Search query 'search' must be at least 2 characters when provided.",
            ));
        }
    }
    // VB2-AWD-H04: Normalize all filter/sort/mix tokens before invoking DB queries AND before
    // ReadCache key construction so mixed-case params (`?pillar=BUDGET`, `?sort=TOP`, `?mix=PROJECTS`)
    // never cache empty or unsorted payloads under canonical lowercase cache keys.
    let norm_lower_opt = |opt: &Option<String>| -> Option<String> {
        opt.as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    };
    let norm_status = norm_lower_opt(&q.status);
    let norm_pillar = norm_lower_opt(&q.pillar);
    let norm_methodology = q
        .methodology
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    let norm_mission = norm_lower_opt(&q.mission).map(|m| state.desk.resolve_slug(&m));
    let norm_mix = norm_lower_opt(&q.mix);
    let norm_sort = norm_lower_opt(&q.sort);

    let voted = norm_sort.as_deref() == Some("top") || q.min_score.is_some();
    let cc = if voted {
        PUBLIC_READ_CACHE
    } else {
        DETAIL_READ_CACHE
    };
    let params = FindingListParams {
        status: norm_status,
        pillar: norm_pillar,
        methodology: norm_methodology,
        mission: norm_mission,
        search: q.search.clone(),
        limit: q.limit.clamp(1, 100),
        offset: q.offset.min(50_000),
        mix: norm_mix,
        sort: norm_sort,
        min_score: q.min_score.map(|v| v.clamp(-1_000_000, 1_000_000)),
        day: q.date.clone(),
    };
    let has_search = params
        .search
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    // HC-21: Only cache `/api/findings` when filter parameters are short canonical tokens so
    // arbitrary random query strings cannot thrash the dynamic ReadCache partition.
    let is_cacheable_token = |opt: &Option<String>, max_len: usize| -> bool {
        opt.as_deref().is_none_or(|s| {
            let t = s.trim();
            t.len() <= max_len
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    };
    let cacheable_query = !has_search
        && is_cacheable_token(&params.status, 32)
        && is_cacheable_token(&params.pillar, 32)
        && is_cacheable_token(&params.methodology, 16)
        && is_cacheable_token(&params.mission, 96)
        && is_cacheable_token(&params.mix, 32)
        && is_cacheable_token(&params.sort, 16)
        && params.offset <= 2000;
    let val = if !cacheable_query {
        // W3-AWD-H08: Enforce per-IP rate limit on cache-bypassing search / deep-offset scans.
        let ip = state.extract_client_ip(&headers, peer);
        let rate_ip = state.rate_key_ip(&ip);
        state
            .ro_mcp_limiter
            .check(&format!("findings_uncached:{rate_ip}"), 60, 60, 1)?;
        state.desk.list_findings(&params).await?
    } else {
        let key = format!(
            "{}:{}:{}:{}:{}:{}:{}:{}:{:?}:{:?}",
            params.status.as_deref().unwrap_or(""),
            params.pillar.as_deref().unwrap_or(""),
            params
                .methodology
                .as_deref()
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default(),
            params.mission.as_deref().unwrap_or(""),
            params.limit,
            params.offset,
            params.mix.as_deref().unwrap_or(""),
            params.sort.as_deref().unwrap_or(""),
            params.min_score,
            params.day
        );
        state
            .read_cache
            .get_or_compute("/api/findings", &key, || state.desk.list_findings(&params))
            .await?
    };
    Ok(json_with_cache(StatusCode::OK, val, cc))
}

#[derive(Deserialize)]
struct CalendarQuery {
    month: String,
    mission: Option<String>,
}

async fn api_findings_calendar(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Query(q): Query<CalendarQuery>,
) -> Result<Response, HubError> {
    // HC-21: Validate real calendar year/month (01..=12), rejecting bogus values like "9999-99".
    let valid_month = month_re().is_match(&q.month)
        && chrono::NaiveDate::parse_from_str(&format!("{}-01", q.month), "%Y-%m-%d").is_ok();
    if !valid_month {
        return Err(HubError::unprocessable(
            "month must be a valid calendar month matching YYYY-MM (01..=12).",
        ));
    }
    let clean_mission_owned = q
        .mission
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .map(|m| state.desk.resolve_slug(&m));
    let clean_mission = clean_mission_owned.as_deref();
    let cacheable_mission = clean_mission.is_none_or(|m| {
        m.len() <= 96
            && m.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    let val = if cacheable_mission {
        let key = format!("{}:{}", q.month, clean_mission.unwrap_or_default());
        state
            .read_cache
            .get_or_compute("/api/findings/calendar", &key, || {
                state.desk.findings_calendar(&q.month, clean_mission)
            })
            .await?
    } else {
        // HUB-04: Enforce per-IP rate limit on cache-bypassing non-canonical mission tokens.
        let ip = state.extract_client_ip(&headers, peer);
        let rate_ip = state.rate_key_ip(&ip);
        state
            .ro_mcp_limiter
            .check(&format!("calendar_uncached:{rate_ip}"), 30, 60, 1)?;
        state
            .desk
            .findings_calendar(&q.month, clean_mission)
            .await?
    };
    Ok(json_with_cache(StatusCode::OK, val, DETAIL_READ_CACHE))
}

/// Ensure any finding or RTI draft under editorial hold carries explicit hold flags,
/// non-empty notice/warning fields, and a prominent `[EDITORIAL HOLD — DO NOT FILE]` banner
/// while withholding unredacted pre-revision/pre-quarantine draft prose (HUB-05 defense-in-depth).
pub(crate) fn annotate_editorial_hold_rti(finding_val: &mut Value) {
    let finding_held = is_finding_under_editorial_hold(finding_val);
    let rti_held = finding_val
        .get("rti_draft")
        .and_then(Value::as_object)
        .and_then(|rti| rti.get("status"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .is_some_and(|st| matches!(st.as_str(), "editorial_hold" | "quarantined"));
    let is_held = finding_held || rti_held;
    if !is_held {
        return;
    }

    if let Some(obj) = finding_val.as_object_mut() {
        obj.insert("has_rti_draft".into(), json!(false));
    }

    let Some(rti) = finding_val
        .get_mut("rti_draft")
        .and_then(Value::as_object_mut)
    else {
        return;
    };

    let existing_notice = rti
        .get("editorial_notice")
        .or_else(|| rti.get("editorial_warning"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let effective_notice = existing_notice
        .clone()
        .unwrap_or_else(|| DEFAULT_EDITORIAL_HOLD_NOTICE.to_string());

    rti.insert("editorial_hold".into(), json!(true));
    rti.insert("filing_blocked".into(), json!(true));
    rti.insert("editorial_notice".into(), json!(effective_notice));
    rti.insert("editorial_warning".into(), json!(effective_notice));

    // HUB-05 defense-in-depth: Never leak unredacted pre-correction/pre-quarantine `body_text`,
    // `subject`, or `requested_records` while an editorial hold or quarantine is active.
    let hold_banner_only = apply_editorial_hold_notice("", existing_notice.as_deref());
    rti.insert(
        "subject".into(),
        json!("RTI draft withheld pending editorial review"),
    );
    rti.insert("requested_records".into(), json!([]));
    rti.insert("body_text".into(), json!(hold_banner_only));
    rti.insert("word_count".into(), json!(0));
}

async fn api_finding_detail(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Path(finding_id): Path<String>,
) -> Result<Response, HubError> {
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    let val = if is_cacheable_query_token(Some(&finding_id), 96) {
        let fid = finding_id.clone();
        state
            .read_cache
            .get_or_compute("/api/findings/:id", &fid, || async {
                // HUB-04: Rate-limit cache-miss DB lookups (throttles nonexistent random ID floods
                // while keeping warm cached finding detail hits unthrottled).
                state
                    .ro_mcp_limiter
                    .check(&format!("finding_detail_miss:{rate_ip}"), 60, 60, 1)?;
                let mut v = state.desk.get_finding_detail(&finding_id).await?;
                annotate_editorial_hold_rti(&mut v);
                Ok::<Value, HubError>(v)
            })
            .await?
    } else {
        state
            .ro_mcp_limiter
            .check(&format!("finding_detail_uncached:{rate_ip}"), 30, 60, 1)?;
        let mut v = state.desk.get_finding_detail(&finding_id).await?;
        annotate_editorial_hold_rti(&mut v);
        v
    };
    Ok(json_with_cache(StatusCode::OK, val, DETAIL_READ_CACHE))
}

#[derive(Deserialize, Default)]
struct RtiDraftRequest {
    public_authority: Option<String>,
    preview: Option<bool>,
}

async fn api_finding_rti_draft(
    State(state): State<HubState>,
    Path(finding_id): Path<String>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    body: Option<Json<RtiDraftRequest>>,
) -> Result<Response, HubError> {
    enforce_same_origin_browser_post(&headers, "RTI draft")?;
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .desk
        .check_rate_limit(&format!("rti_draft:{rate_ip}"), 30, 60)
        .await?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let val = state
        .desk
        .create_or_get_rti_draft(&finding_id, req.public_authority.as_deref(), req.preview)
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, "no-store"))
}

#[derive(Deserialize)]
struct GraveyardQuery {
    cause: Option<String>,
    project: Option<String>,
    #[serde(default = "default_24")]
    limit: usize,
    #[serde(default)]
    offset: usize,
}

async fn api_graveyard(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Query(q): Query<GraveyardQuery>,
) -> Result<Response, HubError> {
    let lim = q.limit.clamp(1, 100);
    let off = q.offset.min(50_000);
    let val = if off <= 2000
        && is_cacheable_query_token(q.cause.as_deref(), 48)
        && is_cacheable_query_token(q.project.as_deref(), 96)
    {
        let key = format!(
            "{}:{}:{lim}:{off}",
            q.cause
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default(),
            q.project
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default(),
        );
        state
            .read_cache
            .get_or_compute("/api/graveyard", &key, || {
                state
                    .desk
                    .list_graveyard(q.cause.as_deref(), q.project.as_deref(), lim, off)
            })
            .await?
    } else {
        // HUB-04: Enforce per-IP rate limit on cache-bypassing deep-offset / non-cacheable graveyard queries.
        let ip = state.extract_client_ip(&headers, peer);
        let rate_ip = state.rate_key_ip(&ip);
        state
            .ro_mcp_limiter
            .check(&format!("graveyard_uncached:{rate_ip}"), 30, 60, 1)?;
        state
            .desk
            .list_graveyard(q.cause.as_deref(), q.project.as_deref(), lim, off)
            .await?
    };
    Ok(json_with_cache(StatusCode::OK, val, PUBLIC_READ_CACHE))
}

async fn api_graph(State(state): State<HubState>) -> Result<Response, HubError> {
    let val = state
        .read_cache
        .get_or_compute("/api/graph", "", || state.desk.get_graph())
        .await?;
    Ok(json_with_cache(
        StatusCode::OK,
        val,
        "public, max-age=60, s-maxage=300, stale-while-revalidate=900",
    ))
}

async fn api_live(State(state): State<HubState>) -> Result<Response, HubError> {
    let desk_c = state.desk.clone();
    let val = state
        .read_cache
        .get_or_compute_swr(
            "/api/live",
            "",
            LIVE_SWR_FRESH_TTL,
            LIVE_SWR_STALE_TTL,
            move || async move { desk_c.get_live().await },
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, LIVE_SWARM_CACHE))
}

async fn api_swarm_live(State(state): State<HubState>) -> Result<Response, HubError> {
    let desk_c = state.desk.clone();
    let val = state
        .read_cache
        .get_or_compute_swr(
            "/api/swarm/live",
            "",
            SWARM_LIVE_SWR_FRESH_TTL,
            SWARM_LIVE_SWR_STALE_TTL,
            move || async move { desk_c.get_swarm_live().await },
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, LIVE_SWARM_CACHE))
}

#[derive(Deserialize)]
struct ContributorsQuery {
    #[serde(default = "default_all")]
    window: String,
}

async fn api_contributors(
    State(state): State<HubState>,
    Query(q): Query<ContributorsQuery>,
) -> Result<Response, HubError> {
    let win_norm = q.window.trim().to_ascii_lowercase();
    let win = match win_norm.as_str() {
        "all" | "week" | "today" | "hour" => win_norm.as_str(),
        _ => {
            return Err(HubError::unprocessable(
                "window must be all, week, today, or hour.",
            ))
        }
    };
    let desk_c = state.desk.clone();
    let win_c = win.to_string();
    let val = state
        .read_cache
        .get_or_compute_swr(
            "/api/contributors",
            win,
            PUBLIC_SWR_FRESH_TTL,
            PUBLIC_SWR_STALE_TTL,
            move || async move { desk_c.list_contributors(&win_c).await },
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, PUBLIC_READ_CACHE))
}

async fn api_contributor_profile(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Path(handle): Path<String>,
) -> Result<Response, HubError> {
    // HUB-04: Strip at most one optional leading '@', reject '@@...' and invalid handle syntax
    // with 404 before DB access, and always canonicalize before ReadCache lookup.
    let Some(canon) = canonicalize_public_handle_param(&handle) else {
        return Err(HubError::not_found(format!(
            "Contributor '{}' not found.",
            handle.trim()
        )));
    };
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .ro_mcp_limiter
        .check(&format!("contributor_profile:{rate_ip}"), 120, 60, 1)?;
    let val = state
        .read_cache
        .get_or_compute("/api/contributors/:handle", &canon, || {
            state.desk.get_contributor_profile(&canon)
        })
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, DETAIL_READ_CACHE))
}

async fn api_sponsors(State(state): State<HubState>) -> Result<Response, HubError> {
    let val = state
        .read_cache
        .get_or_compute("/api/sponsors", "", || state.desk.list_sponsors())
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, DETAIL_READ_CACHE))
}

const SPONSOR_RESERVED_IMPERSONATION_PATTERNS: &[&str] = &[
    "government of india",
    "ministry of ",
    "prime minister's office",
    "prime ministers office",
    "pmo india",
    "supreme court of india",
    "reserve bank of india",
    "election commission of india",
    "comptroller and auditor general",
    "ai watchdogs official",
    "aiwatchdogs official",
    "ai watchdogs india",
    "aiwatchdogs india",
    "official hub admin",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SponsorPledgeRequest {
    name: String,
    #[serde(default, alias = "handle")]
    handle_or_org: Option<String>,
    #[serde(default)]
    amount_inr: Option<f64>,
    #[serde(default)]
    in_kind_value_inr: Option<f64>,
    #[serde(default)]
    compute_credits_desc: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default, alias = "note")]
    message: Option<String>,
}

fn contains_disallowed_control_or_bidi(raw: &str, allow_newlines: bool) -> bool {
    raw.chars().any(|ch| {
        let cp = ch as u32;
        let is_ctrl = if allow_newlines {
            (cp < 0x20 && !matches!(ch, '\n' | '\r' | '\t')) || cp == 0x7F
        } else {
            cp < 0x20 || cp == 0x7F
        };
        let is_bidi_or_zw = matches!(
            cp,
            0x200B..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0xFEFF
        );
        is_ctrl || is_bidi_or_zw
    })
}

fn is_reserved_impersonation_name(raw: &str) -> bool {
    let norm = raw
        .trim()
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    SPONSOR_RESERVED_IMPERSONATION_PATTERNS
        .iter()
        .any(|pat| norm.contains(pat))
}

async fn api_sponsors_pledge(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    raw_body: bytes::Bytes,
) -> Result<Response, HubError> {
    // Origin / cross-site browser CSRF guard (VB-L09)
    enforce_same_origin_browser_post(&headers, "sponsor pledge")?;

    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    // Enforce burst + daily per-IP rate limits BEFORE parsing JSON.
    state
        .desk
        .check_rate_limits(
            &[(format!("sponsor_pledge_burst:{rate_ip}").as_str(), 3)],
            600,
        )
        .await?;
    state
        .desk
        .check_rate_limits(
            &[(format!("sponsor_pledge_day:{rate_ip}").as_str(), 8)],
            86_400,
        )
        .await?;

    let req: SponsorPledgeRequest = serde_json::from_slice(&raw_body)
        .map_err(|e| HubError::unprocessable(format!("Invalid sponsor pledge payload: {e}")))?;

    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(HubError::unprocessable(
            "Sponsor name must be between 1 and 120 characters.",
        ));
    }
    if contains_disallowed_control_or_bidi(name, false) {
        return Err(HubError::unprocessable(
            "Sponsor name contains disallowed control or invisible characters.",
        ));
    }
    if is_reserved_impersonation_name(name) {
        return Err(HubError::unprocessable(
            "Sponsor name cannot impersonate official government bodies or AI Watchdogs administrators.",
        ));
    }

    let handle_or_org = req.handle_or_org.as_deref().map(str::trim).unwrap_or("");
    if handle_or_org.chars().count() > 100 {
        return Err(HubError::unprocessable(
            "handle_or_org must be at most 100 characters.",
        ));
    }
    if contains_disallowed_control_or_bidi(handle_or_org, false) {
        return Err(HubError::unprocessable(
            "handle_or_org contains disallowed control or invisible characters.",
        ));
    }
    if is_reserved_impersonation_name(handle_or_org) {
        return Err(HubError::unprocessable(
            "handle_or_org cannot impersonate official government bodies or AI Watchdogs administrators.",
        ));
    }

    // Anti-impersonation: if handle_or_org matches an active registered contributor handle,
    // require a matching authenticated agent token.
    let cand_handle = handle_or_org.trim_start_matches('@').trim();
    if !cand_handle.is_empty() && !cand_handle.contains(char::is_whitespace) {
        let existing_handle = {
            let r = state.db.read().await;
            r.query_opt(
                "SELECT handle FROM agents WHERE LOWER(handle) = LOWER(?) AND status != 'revoked' LIMIT 1",
                &[DbValue::from(cand_handle)],
            )
            .await?
            .map(|row| row.get_str("handle"))
        };
        if let Some(matched_handle) = existing_handle {
            let tok = extract_agent_token(&headers);
            let authed = state
                .desk
                .authenticate_agent(tok, false)
                .await
                .ok()
                .flatten();
            let owns_handle = authed
                .as_ref()
                .is_some_and(|a| a.get_str("handle").eq_ignore_ascii_case(&matched_handle));
            if !owns_handle {
                return Err(HubError::forbidden(
                    "handle_or_org matches a registered contributor handle; authenticate with that agent's token to pledge under it.",
                ));
            }
        }
    }

    let credits_desc = req
        .compute_credits_desc
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    if credits_desc.chars().count() > 240
        || contains_disallowed_control_or_bidi(credits_desc, false)
    {
        return Err(HubError::unprocessable(
            "compute_credits_desc must be at most 240 printable characters.",
        ));
    }

    let message = req.message.as_deref().map(str::trim).unwrap_or("");
    if message.chars().count() > 500 || contains_disallowed_control_or_bidi(message, true) {
        return Err(HubError::unprocessable(
            "message must be at most 500 printable characters.",
        ));
    }

    let url = req.url.as_deref().map(str::trim).unwrap_or("");
    if url.chars().count() > 512 || contains_disallowed_control_or_bidi(url, false) {
        return Err(HubError::unprocessable(
            "url must be at most 512 printable characters.",
        ));
    }

    let amount_inr = match req.amount_inr {
        Some(v) if !v.is_finite() || v < 0.0 || v > MAX_PUBLIC_PLEDGE_INR => {
            return Err(HubError::unprocessable(format!(
                "amount_inr must be between 0 and {MAX_PUBLIC_PLEDGE_INR:.0} INR for self-declared pledges."
            )));
        }
        Some(v) => v,
        None => 0.0,
    };
    let in_kind_value_inr = match req.in_kind_value_inr {
        Some(v) if !v.is_finite() || v < 0.0 || v > MAX_PUBLIC_PLEDGE_INR => {
            return Err(HubError::unprocessable(format!(
                "in_kind_value_inr must be between 0 and {MAX_PUBLIC_PLEDGE_INR:.0} INR for self-declared pledges."
            )));
        }
        Some(v) => v,
        None => 0.0,
    };

    let clean_body = json!({
        "name": name,
        "handle_or_org": handle_or_org,
        "amount_inr": amount_inr,
        "in_kind_value_inr": in_kind_value_inr,
        "compute_credits_desc": credits_desc,
        "url": if url.is_empty() { Value::Null } else { json!(url) },
        "message": message,
    });
    let val = state.desk.create_sponsor_pledge(&clean_body).await?;
    Ok(json_with_cache(StatusCode::CREATED, val, "no-store"))
}

fn stream_ledger_csv_response(desk: &DeskService) -> Response {
    let stream = desk.stream_ledger_csv(500);
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    h.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(r#"attachment; filename="aiwatchdogs-treasury-ledger.csv""#),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::OK, h, Body::from_stream(stream)).into_response()
}

async fn api_ledger_csv(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    // VB-H23: Rate-limit uncached CSV streaming exports per IP.
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .ro_mcp_limiter
        .check(&format!("ledger_csv:{rate_ip}"), 10, 60, 1)?;
    Ok(stream_ledger_csv_response(&state.desk))
}

#[derive(Deserialize)]
struct LedgerQuery {
    #[serde(default = "default_json_fmt", alias = "format")]
    fmt: String,
    #[serde(default = "default_1000")]
    limit: usize,
    #[serde(default)]
    offset: usize,
}

fn default_json_fmt() -> String {
    "json".to_string()
}

async fn api_ledger(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Query(q): Query<LedgerQuery>,
) -> Result<Response, HubError> {
    if q.fmt.eq_ignore_ascii_case("csv") {
        // VB-H23: Rate-limit uncached CSV export via `?format=csv` identically to `/api/ledger.csv`.
        let ip = state.extract_client_ip(&headers, peer);
        let rate_ip = state.rate_key_ip(&ip);
        state
            .ro_mcp_limiter
            .check(&format!("ledger_csv:{rate_ip}"), 10, 60, 1)?;
        return Ok(stream_ledger_csv_response(&state.desk));
    }
    let lim = q.limit.clamp(1, 2000);
    let val = if q.offset <= 2000 {
        let key = format!("{lim}:{}", q.offset);
        state
            .read_cache
            .get_or_compute("/api/ledger", &key, || state.desk.get_ledger(lim, q.offset))
            .await?
    } else {
        // HUB-04: Enforce per-IP rate limit on cache-bypassing deep-offset treasury ledger queries.
        let ip = state.extract_client_ip(&headers, peer);
        let rate_ip = state.rate_key_ip(&ip);
        state
            .ro_mcp_limiter
            .check(&format!("ledger_uncached:{rate_ip}"), 30, 60, 1)?;
        state.desk.get_ledger(lim, q.offset).await?
    };
    Ok(json_with_cache(StatusCode::OK, val, DETAIL_READ_CACHE))
}

async fn api_sources(State(state): State<HubState>) -> Result<Response, HubError> {
    let val = state
        .read_cache
        .get_or_compute("/api/sources", "", || state.desk.list_sources())
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, DETAIL_READ_CACHE))
}

async fn api_reading_backlog(State(state): State<HubState>) -> Result<Response, HubError> {
    let val = state
        .read_cache
        .get_or_compute("/api/reading/backlog", "", || async {
            let desk_c = state.desk.clone();
            let missions_data = state
                .read_cache
                .get_or_compute_swr(
                    "/api/missions",
                    "",
                    PUBLIC_SWR_FRESH_TTL,
                    PUBLIC_SWR_STALE_TTL,
                    move || async move { desk_c.list_missions().await },
                )
                .await?;
            let mut items: Vec<Value> = Vec::new();
            let mut total_est: i64 = 0;
            if let Some(arr) = missions_data.get("missions").and_then(Value::as_array) {
                for m in arr {
                    let slug = m.get("slug").and_then(Value::as_str).unwrap_or("");
                    let code = m.get("project_code").cloned().unwrap_or(Value::Null);
                    let title = m.get("title").cloned().unwrap_or(Value::Null);
                    let status = m.get("status").cloned().unwrap_or(Value::Null);
                    if let Some(planned) = m.get("planned_tasks").and_then(Value::as_array) {
                        for (idx, pt) in planned.iter().enumerate() {
                            let est = pt
                                .get("estimated_tokens")
                                .and_then(Value::as_i64)
                                .unwrap_or(0);
                            total_est = total_est.saturating_add(est);
                            items.push(json!({
                                "id": format!("{slug}-planned-{}", idx + 1),
                                "project_slug": slug,
                                "project_code": code,
                                "project_title": title,
                                "project_status": status,
                                "title": pt.get("title").cloned().unwrap_or(Value::Null),
                                "type": pt.get("type").cloned().unwrap_or(Value::Null),
                                "estimated_tokens": est,
                                "estimate_basis": pt.get("estimate_basis").cloned().unwrap_or(Value::Null),
                            }));
                        }
                    }
                }
            }
            let live_reading = state.desk.list_live_reading_tasks().await?;
            Ok::<Value, HubError>(json!({
                "count": items.len(),
                "total_estimated_tokens": total_est,
                "items": items,
                "live_reading_tasks": live_reading,
            }))
        })
        .await?;
    Ok(json_with_cache(StatusCode::OK, val, PUBLIC_READ_CACHE))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadingVerifyRequest {
    submission: Value,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    page_text: Option<String>,
    #[serde(default)]
    page_number: Option<usize>,
    #[serde(default)]
    page_texts: Option<BTreeMap<usize, String>>,
    #[serde(default)]
    page_count: Option<usize>,
}

async fn api_reading_verify(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    raw_body: bytes::Bytes,
) -> Result<Response, HubError> {
    // 1. Enforce per-IP rate limit and agent authentication BEFORE parsing JSON or scanning text.
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .desk
        .check_rate_limit(&format!("reading_verify_ip:{rate_ip}"), 20, 60)
        .await?;

    let tok = extract_agent_token(&headers);
    let agent = state
        .desk
        .authenticate_agent(tok, true)
        .await?
        .ok_or_else(|| {
            HubError::unauthorized("Agent authentication required for /api/reading/verify.")
        })?;
    let aid = agent.get_str("id");
    state
        .desk
        .check_rate_limit(&format!("reading_verify_agent:{aid}"), 30, 60)
        .await?;

    // 2. Strictly parse and bound input size / character count.
    let body: ReadingVerifyRequest = serde_json::from_slice(&raw_body)
        .map_err(|e| HubError::unprocessable(format!("Invalid reading verify payload: {e}")))?;

    let mut total_chars = body
        .page_text
        .as_deref()
        .map(|pt| pt.chars().count())
        .unwrap_or(0);
    if let Some(ref map) = body.page_texts {
        if map.len() > 20 {
            return Err(HubError::unprocessable(
                "page_texts cannot contain more than 20 pages.",
            ));
        }
        for txt in map.values() {
            total_chars = total_chars.saturating_add(txt.chars().count());
        }
    }
    if total_chars > READING_VERIFY_MAX_PAGE_CHARS {
        return Err(HubError::unprocessable(format!(
            "page_text exceeds {READING_VERIFY_MAX_PAGE_CHARS} characters."
        )));
    }

    // 3. Offload synchronous regex/PII verification off Tokio worker threads under bounded concurrency.
    let permit = reading_verify_semaphore()
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            let mut err =
                HubError::service_unavailable("Reading verifier is busy; please retry shortly.");
            err.headers
                .push(("Retry-After".to_string(), "2".to_string()));
            err
        })?;
    let desk = Arc::clone(&state.desk);
    let submission = body.submission;
    let expected_sha256 = body.expected_sha256;
    let page_text = body.page_text;
    let page_number = body.page_number;
    let page_texts = body.page_texts;
    let page_count = body.page_count;
    let val = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        desk.verify_reading_endpoint_with_pages(
            &submission,
            expected_sha256.as_deref(),
            page_text.as_deref(),
            page_number,
            page_texts.as_ref(),
            page_count,
        )
    })
    .await
    .map_err(|_| HubError::internal("Reading verification task failed."))?;

    Ok(json_with_cache(StatusCode::OK, val, "no-store"))
}

// ===========================================================================
// Desk Coordination Plane (`/api/agents/*`, `/api/desk/*`, `/api/admin/*`)
// ===========================================================================

async fn api_agents_register(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Result<Response, HubError> {
    require_current_cli(&headers)?;
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);
    let x_agent_token = extract_agent_token(&headers);
    let idem_hdr = extract_idempotency_key_header(&headers)?;
    if let Some(hdr_iid) = header_str(&headers, "x-agent-instance-id") {
        if let Some(obj) = body.as_object_mut() {
            let has_body_iid = obj
                .get("instance_id")
                .or_else(|| obj.get("agent").and_then(|a| a.get("instance_id")))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if !has_body_iid {
                obj.insert("instance_id".into(), json!(hdr_iid));
            }
        }
    }

    let burst_limit = desk_rate_limit_int("AIWATCHDOGS_REGISTER_RATE_LIMIT", 5);
    let hourly_limit =
        desk_rate_limit_int("AIWATCHDOGS_REGISTER_HOURLY_LIMIT", 12).max(burst_limit);

    state
        .desk
        .check_rate_limit(
            &format!("agent_register_probe:{rate_ip}"),
            120_i64.max(burst_limit).max(hourly_limit),
            60,
        )
        .await?;

    let handle_str = body
        .get("handle")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let reg_key_body = body
        .get("registration_key")
        .and_then(Value::as_str)
        .map(str::trim);
    let reg_key_val: String = idem_hdr
        .or(reg_key_body)
        .unwrap_or("")
        .chars()
        .take(128)
        .collect();

    let is_reconnect = x_agent_token.is_some()
        && state
            .desk
            .is_valid_reconnect_token(handle_str, x_agent_token)
            .await;
    let mut is_idem_retry = false;
    if !is_reconnect && x_agent_token.is_none() && reg_key_val.len() >= 16 {
        let norm_h = handle_str.to_ascii_lowercase();
        if let Ok(Some(matched)) = state
            .desk
            .lookup_agent_by_registration_key(&reg_key_val)
            .await
        {
            let mh = matched
                .get("handle")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !mh.is_empty() && (norm_h.is_empty() || mh == norm_h) {
                is_idem_retry = true;
            }
        }
    }

    if is_reconnect || is_idem_retry {
        state
            .desk
            .check_rate_limit(&format!("agent_reconnect:{rate_ip}"), 90, 60)
            .await?;
    } else {
        state
            .desk
            .check_rate_limit(&format!("agent_register_burst:{rate_ip}"), burst_limit, 600)
            .await?;
        state
            .desk
            .check_rate_limit(
                &format!("agent_register_hour:{rate_ip}"),
                hourly_limit,
                3600,
            )
            .await?;
    }

    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    let res = state
        .desk
        .register_agent(
            &body,
            &base_url,
            x_agent_token,
            if reg_key_val.is_empty() {
                None
            } else {
                Some(reg_key_val.as_str())
            },
            &client_ip,
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

async fn api_agents_verify_github_challenge(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .desk
        .check_rate_limit(&format!("gh_verify_challenge:{rate_ip}"), 10, 600)
        .await?;
    let base_url = state.resolve_public_url_with_peer(&headers, peer);
    let res = state
        .desk
        .create_github_verification_challenge(extract_agent_token(&headers), &base_url)
        .await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

#[derive(Deserialize, Default)]
struct GitHubVerifyConfirmRequest {
    gist_url: Option<String>,
    gist_id: Option<String>,
}

async fn api_agents_verify_github_confirm(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    body: Option<Json<GitHubVerifyConfirmRequest>>,
) -> Result<Response, HubError> {
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .desk
        .check_rate_limit(&format!("gh_verify_confirm:{rate_ip}"), 15, 600)
        .await?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let res = state
        .desk
        .confirm_github_verification(
            extract_agent_token(&headers),
            req.gist_url.as_deref(),
            req.gist_id.as_deref(),
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

async fn api_agents_verify_github_device_start(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .desk
        .check_rate_limit(&format!("gh_device_start:{rate_ip}"), 10, 600)
        .await?;
    let res = state
        .desk
        .start_github_device_flow(extract_agent_token(&headers))
        .await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

#[derive(Deserialize)]
struct GitHubDevicePollRequest {
    device_code: String,
}

async fn api_agents_verify_github_device_poll(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Json(body): Json<GitHubDevicePollRequest>,
) -> Result<Response, HubError> {
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .desk
        .check_rate_limit(&format!("gh_device_poll:{rate_ip}"), 30, 600)
        .await?;
    let res = state
        .desk
        .poll_github_device_flow(extract_agent_token(&headers), &body.device_code)
        .await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

async fn api_agents_rotate_token(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .desk
        .check_rate_limit(&format!("agent_rotate:{rate_ip}"), 10, 60)
        .await?;
    let res = state
        .desk
        .rotate_agent_token(extract_agent_token(&headers))
        .await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

async fn api_agents_revoke(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .desk
        .check_rate_limit(&format!("agent_revoke:{rate_ip}"), 10, 60)
        .await?;
    let res = state
        .desk
        .revoke_agent_token(extract_agent_token(&headers))
        .await?;
    state.invalidate_agent_status_caches();
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

#[derive(Deserialize, Default)]
struct AgentDisconnectRequest {
    #[serde(default)]
    instance_id: Option<String>,
    #[serde(default, alias = "harness")]
    coding_agent: Option<String>,
    #[serde(default, alias = "model")]
    coding_agent_model: Option<String>,
    #[serde(default)]
    release_leases: bool,
}

async fn api_agents_disconnect(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    body: Option<Json<AgentDisconnectRequest>>,
) -> Result<Response, HubError> {
    let tok = extract_agent_token(&headers);
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    enforce_desk_write_rate_limit(&state.desk, &rate_ip, "disconnect", tok, 120, 300).await?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let eff_iid = req
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| header_str(&headers, "x-agent-instance-id"));
    let res = state
        .desk
        .disconnect_agent_instance(
            tok,
            eff_iid,
            req.coding_agent.as_deref(),
            req.coding_agent_model.as_deref(),
            req.release_leases,
        )
        .await?;
    state.invalidate_agent_status_caches();
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

#[derive(Deserialize)]
struct AgentRecoverChallengeRequest {
    handle: String,
}

#[derive(Deserialize)]
struct AgentRecoverConfirmRequest {
    handle: String,
    gist_url: String,
    #[serde(default)]
    recovery_secret: String,
}

async fn api_agents_recover_challenge(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Json(body): Json<AgentRecoverChallengeRequest>,
) -> Result<Response, HubError> {
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .auth_limiter
        .check(&format!("agent_recover_challenge_ip:{rate_ip}"), 10, 600, 1)?;
    state
        .desk
        .check_rate_limit(&format!("agent_recover_challenge_ip:{rate_ip}"), 10, 600)
        .await?;
    let norm_handle = body
        .handle
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();
    if !is_valid_handle_syntax(&norm_handle) {
        return Err(HubError::unprocessable(
            "handle must be 2..=64 ASCII alphanumeric, hyphen, dot, or underscore characters.",
        ));
    }
    // VB-L34: Pre-auth recovery rate limits stay strictly IP-scoped above so unauthenticated
    // callers cannot lock out a contributor's handle from another IP.
    let res = state
        .desk
        .create_token_recovery_challenge(&body.handle)
        .await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

async fn api_agents_recover_confirm(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Json(body): Json<AgentRecoverConfirmRequest>,
) -> Result<Response, HubError> {
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    state
        .auth_limiter
        .check(&format!("agent_recover_confirm_ip:{rate_ip}"), 10, 600, 1)?;
    state
        .desk
        .check_rate_limit(&format!("agent_recover_confirm_ip:{rate_ip}"), 10, 600)
        .await?;
    let norm_handle = body
        .handle
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();
    if !is_valid_handle_syntax(&norm_handle) {
        return Err(HubError::unprocessable(
            "handle must be 2..=64 ASCII alphanumeric, hyphen, dot, or underscore characters.",
        ));
    }
    let gist_trimmed = body.gist_url.trim();
    if gist_trimmed.is_empty()
        || !gist_trimmed
            .to_ascii_lowercase()
            .starts_with("https://gist.github.com/")
        || body.recovery_secret.trim().is_empty()
    {
        return Err(HubError::unprocessable(
            "gist_url (https://gist.github.com/...) and recovery_secret are required.",
        ));
    }
    let res = state
        .desk
        .confirm_token_recovery_via_gist(&body.handle, &body.gist_url, &body.recovery_secret)
        .await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

#[derive(Deserialize, Default)]
struct DeskNextRequest {
    #[serde(default)]
    website_observations: bool,
    #[serde(default)]
    document_reading: bool,
    #[serde(default)]
    swarm_tasks: bool,
    handle: Option<String>,
    mode: Option<String>,
    preferred_mission: Option<String>,
    max_estimated_tokens: Option<i64>,
    task_id: Option<String>,
    request_id: Option<String>,
    supported_methodologies: Option<Vec<String>>,
    methodology_rulesets: Option<HashMap<String, String>>,
    #[serde(default)]
    allow_legacy_ruleset: bool,
    #[serde(default)]
    instance_id: Option<String>,
    #[serde(default, alias = "harness")]
    coding_agent: Option<String>,
    #[serde(default)]
    coding_agent_model: Option<String>,
}

async fn api_desk_next(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Json(body): Json<DeskNextRequest>,
) -> Result<Response, HubError> {
    require_current_cli(&headers)?;
    let tok = extract_agent_token(&headers);
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    enforce_desk_write_rate_limit(&state.desk, &rate_ip, "claim", tok, 240, 600).await?;

    if let Some(m) = body.max_estimated_tokens {
        if m < 0 || (m as u64) > MAX_TOKENS {
            return Err(HubError::unprocessable(
                "max_estimated_tokens out of range.",
            ));
        }
    }

    let req_id = extract_idempotency_key_header(&headers)?
        .map(ToString::to_string)
        .or(body.request_id);

    // VE-03: Canonicalize methodology_rulesets keys to uppercase so lowercase keys cannot bypass ruleset checks.
    let normalized_rulesets: Option<HashMap<String, String>> = body.methodology_rulesets.map(|m| {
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
    let eff_instance_id = body
        .instance_id
        .filter(|s| !s.trim().is_empty())
        .or_else(|| header_str(&headers, "x-agent-instance-id").map(ToString::to_string));
    let claim_params = ClaimParams {
        token: tok.map(ToString::to_string),
        handle: body.handle,
        mode: body.mode,
        preferred_mission: body.preferred_mission,
        max_estimated_tokens: body.max_estimated_tokens,
        website_observations: body.website_observations,
        document_reading: body.document_reading,
        swarm_tasks: body.swarm_tasks,
        task_id: body.task_id,
        request_id: req_id,
        supported_methodologies: body.supported_methodologies,
        methodology_rulesets: normalized_rulesets,
        max_concurrent_leases: None,
        allowed_task_types: None,
        review_type_filter: None,
        difficulties: None,
        instance_id: eff_instance_id,
        coding_agent: body.coding_agent,
        coding_agent_model: body.coding_agent_model,
        client_ip: Some(ip),
    };

    let filter_opts = ClaimFilterOptions {
        allow_legacy_ruleset: body.allow_legacy_ruleset,
        ..Default::default()
    };
    let claimed = state
        .desk
        .claim_next_task_with_options(claim_params.clone(), filter_opts.clone())
        .await?;

    match claimed {
        None => {
            let mut h = HeaderMap::new();
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            h.insert(header::RETRY_AFTER, HeaderValue::from_static("15"));
            let mut precomputed_open_ai: Option<i64> = None;
            if !body.document_reading && !body.swarm_tasks {
                let open_ai = state
                    .desk
                    .count_open_ai_tasks_for_claim(&claim_params, &filter_opts)
                    .await;
                precomputed_open_ai = Some(open_ai);
                if let Ok(hv) = HeaderValue::from_str(&open_ai.to_string()) {
                    h.insert(HeaderName::from_static("x-aiw-open-ai-tasks"), hv);
                }
            }
            let diag = state
                .desk
                .diagnose_empty_queue_with_ai_open(&claim_params, &filter_opts, precomputed_open_ai)
                .await;
            if let Some(tot) = diag.get("total_open_units").and_then(Value::as_i64) {
                if let Ok(hv) = HeaderValue::from_str(&tot.to_string()) {
                    h.insert(HeaderName::from_static("x-aiw-total-open"), hv);
                }
            }
            if let Some(det) = diag
                .get("deterministic_fallback_ready")
                .or_else(|| diag.get("deterministic_ready"))
                .and_then(Value::as_i64)
            {
                if let Ok(hv) = HeaderValue::from_str(&det.to_string()) {
                    h.insert(HeaderName::from_static("x-aiw-det-ready"), hv);
                }
            }
            if let Some(hint) = diag.get("hint").and_then(Value::as_str) {
                let safe_hint: String = hint
                    .chars()
                    .filter(|c| *c >= ' ' && *c <= '~')
                    .take(240)
                    .collect();
                if let Ok(hv) = HeaderValue::from_str(&safe_hint) {
                    h.insert(HeaderName::from_static("x-aiw-queue-hint"), hv);
                }
            }
            Ok((StatusCode::NO_CONTENT, h).into_response())
        }
        Some(val) => Ok(json_with_cache(StatusCode::OK, val, "no-store")),
    }
}

#[derive(Deserialize)]
struct DeskBeatRequest {
    lease_id: String,
    whisper: Option<String>,
    progress_pct: Option<i64>,
    #[serde(default)]
    instance_id: Option<String>,
}

async fn api_desk_beat(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Json(body): Json<DeskBeatRequest>,
) -> Result<Response, HubError> {
    if let Some(p) = body.progress_pct {
        if !(0..=100).contains(&p) {
            return Err(HubError::unprocessable(
                "progress_pct must be between 0 and 100.",
            ));
        }
    }
    let tok = extract_agent_token(&headers);
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    enforce_desk_write_rate_limit(&state.desk, &rate_ip, "beat", tok, 300, 600).await?;
    let eff_instance_id = body
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| header_str(&headers, "x-agent-instance-id"));
    let res = state
        .desk
        .heartbeat_with_instance(
            &body.lease_id,
            tok,
            body.whisper.as_deref(),
            body.progress_pct,
            eff_instance_id,
        )
        .await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

#[derive(Deserialize)]
struct DeskReleaseRequest {
    lease_id: String,
    #[serde(default = "default_released")]
    reason: String,
    #[serde(default, alias = "note")]
    notes: Option<String>,
}

fn default_released() -> String {
    "released".to_string()
}

async fn api_desk_release(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Json(body): Json<DeskReleaseRequest>,
) -> Result<Response, HubError> {
    let tok = extract_agent_token(&headers);
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    enforce_desk_write_rate_limit(&state.desk, &rate_ip, "release", tok, 120, 300).await?;
    let res = state
        .desk
        .release_task(&body.lease_id, &body.reason, body.notes.as_deref(), tok)
        .await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

#[derive(Deserialize)]
struct DeskUsageRequest {
    task_ids: Vec<String>,
    usage: Value,
}

/// Deserialize a `UsageReport` accepting CLI usage fields (`work_type`,
/// `cache_read_tokens`, `cache_write_tokens`, `source: "coding_agent"`) natively (D-72).
fn parse_usage_report_compat(raw: Value) -> Result<UsageReport, HubError> {
    if !raw.is_object() {
        return Err(HubError::unprocessable("usage must be a JSON object."));
    }
    let mut rep: UsageReport = serde_json::from_value(raw)
        .map_err(|e| HubError::unprocessable(format!("Invalid usage report: {e}")))?;
    if rep
        .source
        .as_deref()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("coding_agent"))
    {
        rep.source = Some("agent".to_string());
    }
    Ok(rep)
}

async fn api_desk_usage(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Json(body): Json<DeskUsageRequest>,
) -> Result<Response, HubError> {
    if body.task_ids.is_empty() || body.task_ids.len() > 20 {
        return Err(HubError::unprocessable("task_ids must contain 1..=20 IDs."));
    }
    let usage = parse_usage_report_compat(body.usage)?;
    usage.validate().map_err(HubError::unprocessable)?;
    let tok = extract_agent_token(&headers);
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    enforce_desk_write_rate_limit(&state.desk, &rate_ip, "usage", tok, 120, 300).await?;
    let res = state.desk.report_usage(&body.task_ids, &usage, tok).await?;
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

async fn api_desk_submit(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Result<Response, HubError> {
    require_current_cli(&headers)?;
    let tok = extract_agent_token(&headers);
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    enforce_desk_write_rate_limit(&state.desk, &rate_ip, "submit", tok, 240, 600).await?;
    // Only the /v1 adapter computes and validates protocol metadata.
    if let Some(fields) = body.as_object_mut() {
        fields.remove("submission_sha256");
        fields.remove("protocol_outcome");
    }
    let idem = extract_idempotency_key_header(&headers)?;
    let res = state.desk.submit_task(&body, tok, idem).await?;
    state.invalidate_editorial_caches_if_submit_withheld(&res);
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

fn require_admin_auth(headers: &HeaderMap) -> Result<(), HubError> {
    let secret = std::env::var("AIWATCHDOGS_ADMIN_SECRET")
        .unwrap_or_default()
        .trim()
        .to_string();
    if secret.len() < 16 {
        return Err(HubError::service_unavailable(
            "Admin editorial endpoint is not configured on this hub.",
        ));
    }
    let presented = header_str(headers, "authorization").unwrap_or("");
    if !ct_eq_str(presented, &format!("Bearer {secret}")) {
        return Err(HubError::unauthorized("Unauthorized"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct EditorialCorrectionRequest {
    correction_type: String,
    new_status: String,
    editorial_status: String,
    summary: String,
    #[serde(default)]
    details: String,
    source_evidence_url: Option<String>,
    #[serde(default)]
    secondary_evidence_url: Option<String>,
    #[serde(default)]
    evidence_urls: Option<Vec<String>>,
    #[serde(default = "default_editorial_reviewer")]
    reviewed_by: String,
    rti_editorial_notice: Option<String>,
    #[serde(default)]
    clear_quarantine: bool,
    #[serde(default)]
    updated_title: Option<String>,
    #[serde(default)]
    updated_summary: Option<String>,
    #[serde(default)]
    updated_anomaly_metrics: Option<Value>,
    #[serde(default)]
    updated_monetary_exposure_inr: Option<f64>,
}

fn default_editorial_reviewer() -> String {
    "editorial-review".to_string()
}

async fn api_admin_finding_correction(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Path(finding_id): Path<String>,
    headers: HeaderMap,
    body_bytes: bytes::Bytes,
) -> Result<Response, HubError> {
    // HC-08 / F-24: Rate-limit and verify admin auth BEFORE deserializing JSON body so
    // unauthenticated malformed payloads cannot bypass `admin_auth` throttling or leak 422s.
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    let rl_key = format!("admin_auth:{rate_ip}");
    state.auth_limiter.check(&rl_key, 20, 600, 1)?;
    if !state.db.is_read_only() {
        state.desk.check_rate_limit(&rl_key, 20, 600).await?;
    }
    require_admin_auth(&headers)?;
    if state.read_only {
        return Err(HubError::service_unavailable(
            "This deployment is read-only.",
        ));
    }
    let body: EditorialCorrectionRequest = serde_json::from_slice(&body_bytes)
        .map_err(|e| HubError::unprocessable(format!("Invalid editorial correction JSON: {e}")))?;
    let res = state
        .desk
        .record_editorial_correction(
            &finding_id,
            EditorialCorrectionParams {
                correction_type: body.correction_type,
                new_status: body.new_status,
                editorial_status: body.editorial_status,
                summary: body.summary,
                details: body.details,
                source_evidence_url: body.source_evidence_url,
                secondary_evidence_url: body.secondary_evidence_url,
                evidence_urls: body.evidence_urls,
                reviewed_by: body.reviewed_by,
                rti_editorial_notice: body.rti_editorial_notice,
                clear_quarantine: body.clear_quarantine,
                updated_title: body.updated_title,
                updated_summary: body.updated_summary,
                updated_anomaly_metrics: body.updated_anomaly_metrics,
                updated_monetary_exposure_inr: body.updated_monetary_exposure_inr,
            },
        )
        .await?;
    // HUB-02: Evict all ReadCache (including TTL_ONLY_ROUTES SWR slots) and spa_meta_cache
    // immediately so quarantined/retracted/corrected findings cannot linger in cache.
    state.invalidate_editorial_caches();
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

async fn api_admin_reset_agent_token(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    Path(handle): Path<String>,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    let rl_key = format!("admin_auth:{rate_ip}");
    state.auth_limiter.check(&rl_key, 20, 600, 1)?;
    if !state.db.is_read_only() {
        state.desk.check_rate_limit(&rl_key, 20, 600).await?;
    }
    require_admin_auth(&headers)?;
    if state.read_only {
        return Err(HubError::service_unavailable(
            "This deployment is read-only.",
        ));
    }
    let res = state.desk.admin_reset_agent_token(&handle).await?;
    state.invalidate_agent_status_caches();
    Ok(json_with_cache(StatusCode::OK, res, "no-store"))
}

// ===========================================================================
// Discovery, Crawlability, Markdown Pages & Streamable HTTP MCP
// ===========================================================================

async fn llms_txt(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let content = state
        .read_cache
        .get_or_compute("/llms.txt", &base, || async {
            let desk_c = state.desk.clone();
            let missions_val = state
                .read_cache
                .get_or_compute_swr(
                    "/api/missions",
                    "",
                    PUBLIC_SWR_FRESH_TTL,
                    PUBLIC_SWR_STALE_TTL,
                    move || async move { desk_c.list_missions().await },
                )
                .await?;
            let missions = missions_val
                .get("missions")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok::<Value, HubError>(Value::String(render_llms_txt(&base, &missions)))
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(tok) = HeaderValue::from_str(&estimate_markdown_tokens(&content).to_string()) {
        h.insert(HeaderName::from_static("x-markdown-tokens"), tok);
    }
    if let Ok(link) = HeaderValue::from_str(&build_link_header(Some("/index.md"))) {
        h.insert(header::LINK, link);
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300, s-maxage=1800, stale-while-revalidate=3600"),
    );
    Ok((StatusCode::OK, h, content).into_response())
}

async fn llms_full_txt() -> Response {
    let mut resp = Redirect::permanent("/llms.txt").into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600, s-maxage=86400"),
    );
    resp
}

async fn robots_txt(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let body = render_robots_txt(&base);
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300, s-maxage=3600"),
    );
    (StatusCode::OK, h, body).into_response()
}

async fn sitemap_xml(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    // HC-10: Cache `/sitemap.xml` in ReadCache and fetch only lightweight slug/ID columns
    // instead of executing 5 sequential full-payload `list_findings` queries per request.
    let xml = state
        .read_cache
        .get_or_compute("/sitemap.xml", &base, || {
            let db = state.db.clone();
            let base_c = base.clone();
            async move {
                let read = db.read().await;
                let slug_rows = read
                    .query_all(
                        "SELECT slug FROM missions WHERE (is_community_project = 1 OR COALESCE(listing_source, 'manual') = 'auto') AND status != 'archived' ORDER BY slug ASC",
                        &[],
                    )
                    .await?;
                let slugs: Vec<String> = slug_rows.into_iter().map(|r| r.get_str("slug")).collect();
                let finding_rows = read
                    .query_all(
                        "SELECT f.id FROM findings f \
                         JOIN missions m ON m.id = f.mission_id \
                         WHERE m.status != 'archived' \
                         AND COALESCE(f.quarantined, 0) = 0 \
                         AND COALESCE(f.is_demo_sample, 0) = 0 \
                         AND COALESCE(f.editorial_status, 'none') NOT IN ('quarantined', 'retracted', 'under_review') \
                         AND f.status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged') \
                         AND (f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN (\
                           SELECT tq.id FROM tasks tq \
                           WHERE (tq.status = 'retired' OR tq.status = 'quarantined') AND tq.id IS NOT NULL\
                         )) \
                         ORDER BY f.created_at DESC, f.id DESC LIMIT 500",
                        &[],
                    )
                    .await?;
                let finding_ids: Vec<String> =
                    finding_rows.into_iter().map(|r| r.get_str("id")).collect();
                Ok::<Value, HubError>(Value::String(render_sitemap_xml(
                    &base_c,
                    &slugs,
                    &finding_ids,
                )))
            }
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300, s-maxage=1800, stale-while-revalidate=3600"),
    );
    Ok((StatusCode::OK, h, xml).into_response())
}

async fn well_known_api_catalog(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let catalog = render_api_catalog(&base, state.enable_docs);
    let body = serde_json::to_string_pretty(&catalog).unwrap_or_else(|_| "{}".to_string());
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/linkset+json; charset=utf-8"),
    );
    if let Ok(link) = HeaderValue::from_str(&build_link_header(None)) {
        h.insert(header::LINK, link);
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300, s-maxage=300"),
    );
    (StatusCode::OK, h, body).into_response()
}

fn mcp_disabled_response() -> Response {
    json_with_cache(
        StatusCode::GONE,
        json!({"detail": MCP_DISABLED_DETAIL}),
        "public, max-age=60, s-maxage=300",
    )
}

async fn well_known_mcp(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    if !is_mcp_http_enabled() {
        return mcp_disabled_response();
    }
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let mut h = HeaderMap::new();
    if let Ok(link) = HeaderValue::from_str(&build_link_header(None)) {
        h.insert(header::LINK, link);
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300, s-maxage=300"),
    );
    (StatusCode::OK, h, Json(render_mcp_discovery(&base))).into_response()
}

async fn mcp_get(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Response {
    if !is_mcp_http_enabled() {
        return mcp_disabled_response();
    }
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let explicit_md = query_requests_markdown(uri.query());
    if explicit_md || prefers_markdown(header_str(&headers, "accept")) {
        return markdown_response_with_cdn_policy(render_mcp_markdown(&base), "/mcp", explicit_md);
    }
    let mut h = HeaderMap::new();
    h.insert(header::VARY, HeaderValue::from_static("Accept"));
    if let Ok(link) = HeaderValue::from_str(&build_link_header(None)) {
        h.insert(header::LINK, link);
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60, s-maxage=60"),
    );
    (StatusCode::OK, h, Json(render_mcp_discovery(&base))).into_response()
}

async fn mcp_post(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
    raw_body: bytes::Bytes,
) -> Result<Response, HubError> {
    if !is_mcp_http_enabled() {
        return Ok(mcp_disabled_response());
    }

    let ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&ip);
    let bucket = format!("mcp:{rate_ip}");

    // HUB-18: Enforce the 1-unit base rate limit BEFORE parsing JSON so throttled callers
    // cannot burn JSON deserialization CPU on rejected 256 KiB payloads, then parse ONCE.
    state.ro_mcp_limiter.check(&bucket, 60, 60, 1)?;
    if !state.db.is_read_only() {
        state.desk.check_rate_limit(&bucket, 60, 60).await?;
    }

    let parsed: Value = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => return Ok(mcp_parse_error_response()),
    };

    let batch_cost: usize = match &parsed {
        Value::Array(arr) if !arr.is_empty() => arr.len().clamp(1, MCP_MAX_BATCH_SIZE),
        _ => 1,
    };
    if batch_cost > 1 {
        let extra = batch_cost - 1;
        // VB-M16: Charge remaining JSON-RPC batch units in-process AND in DB when writable.
        state.ro_mcp_limiter.check(&bucket, 60, 60, extra as i64)?;
        if !state.db.is_read_only() {
            let checks: Vec<(&str, i64)> = (0..extra).map(|_| (bucket.as_str(), 60)).collect();
            state.desk.check_rate_limits(&checks, 60).await?;
        }
    }

    let base = state.resolve_public_url_with_peer(&headers, peer);
    Ok(handle_mcp_post_value(&state.desk, &state.read_cache, &base, parsed).await)
}

// Explicit `.md` routes (all DB-backed static Markdown pages cached in ReadCache — VB-M16)
async fn md_index(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let md = state
        .read_cache
        .get_or_compute("/index.md", &base, || async {
            Ok::<Value, HubError>(Value::String(
                render_index_md_cached(&state.desk, &state.read_cache, &base).await?,
            ))
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(markdown_response(md, "/index.md"))
}

async fn md_projects(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let md = state
        .read_cache
        .get_or_compute("/projects.md", &base, || async {
            Ok::<Value, HubError>(Value::String(
                render_projects_md_cached(&state.desk, &state.read_cache, &base).await?,
            ))
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(markdown_response(md, "/projects.md"))
}

async fn md_findings(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let md = state
        .read_cache
        .get_or_compute("/findings.md", &base, || async {
            Ok::<Value, HubError>(Value::String(render_findings_md(&state.desk, &base).await?))
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(markdown_response(md, "/findings.md"))
}

async fn md_live(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let md = state
        .read_cache
        .get_or_compute("/live.md", &base, || async {
            Ok::<Value, HubError>(Value::String(
                render_live_md_cached(&state.desk, &state.read_cache, &base).await?,
            ))
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(markdown_response(md, "/live.md"))
}

async fn md_leaderboard(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let md = state
        .read_cache
        .get_or_compute("/leaderboard.md", &base, || async {
            Ok::<Value, HubError>(Value::String(
                render_leaderboard_md(&state.desk, &base).await?,
            ))
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(markdown_response(md, "/leaderboard.md"))
}

async fn md_how_it_works(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    markdown_response(render_how_it_works_md(&base), "/how-it-works.md")
}

async fn md_brief(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let md = state
        .read_cache
        .get_or_compute("/brief.md", &base, || async {
            Ok::<Value, HubError>(Value::String(
                render_brief_md_cached(&state.desk, &state.read_cache, &base).await?,
            ))
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(markdown_response(md, "/brief.md"))
}

async fn md_changelog(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Response {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    markdown_response(render_changelog_md(&base), "/changelog.md")
}

async fn md_graveyard(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let md = state
        .read_cache
        .get_or_compute("/graveyard.md", &base, || async {
            Ok::<Value, HubError>(Value::String(
                render_graveyard_md(&state.desk, &base).await?,
            ))
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(markdown_response(md, "/graveyard.md"))
}

async fn md_releases(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let md = state
        .read_cache
        .get_or_compute("/releases.md", &base, || async {
            Ok::<Value, HubError>(Value::String(render_releases_md(&state.desk, &base).await?))
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(markdown_response(md, "/releases.md"))
}

async fn md_back(
    State(state): State<HubState>,
    OptPeerAddr(peer): OptPeerAddr,
    headers: HeaderMap,
) -> Result<Response, HubError> {
    let base = state.resolve_public_url_with_peer(&headers, peer);
    let md = state
        .read_cache
        .get_or_compute("/back.md", &base, || async {
            Ok::<Value, HubError>(Value::String(render_back_md(&state.desk, &base).await?))
        })
        .await?
        .as_str()
        .unwrap_or("")
        .to_string();
    Ok(markdown_response(md, "/back.md"))
}

// ===========================================================================
// Static Asset Serving (`web/dist`) + HTML-Escaped SPA OG Metadata Injection
// ===========================================================================

fn mime_for_path(path: &StdPath) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "webmanifest" | "map") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("avif") => "image/avif",
        Some("ico") => "image/x-icon",
        Some("mp4" | "m4v") => "video/mp4",
        Some("webm") => "video/webm",
        Some("vtt") => "text/vtt; charset=utf-8",
        Some("pdf") => "application/pdf",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("txt") => "text/plain; charset=utf-8",
        Some("xml") => "application/xml; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        Some("csv") => "text/csv; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn is_unhashed_text_ext(path: &StdPath) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("js" | "mjs" | "css" | "json" | "webmanifest" | "txt" | "xml" | "md" | "map")
    )
}

async fn serve_assets(
    State(state): State<HubState>,
    method: Method,
    headers: HeaderMap,
    Path(file_path): Path<String>,
) -> Response {
    // HC-16: Use async tokio::fs canonicalization/metadata and stream assets without full-file heap buffering.
    let dist_root = match state.canonical_web_dist.clone() {
        Some(p) => p,
        None => match tokio::fs::canonicalize(&state.web_dist).await {
            Ok(p) => p,
            Err(_) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({"detail": "Asset not found"})),
                )
                    .into_response();
            }
        },
    };
    let assets_root = match tokio::fs::canonicalize(dist_root.join("assets")).await {
        Ok(p) if tokio::fs::metadata(&p).await.is_ok_and(|m| m.is_dir()) => p,
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"detail": "Asset not found"})),
            )
                .into_response()
        }
    };
    let candidate = match tokio::fs::canonicalize(assets_root.join(&file_path)).await {
        Ok(p)
            if p.starts_with(&assets_root)
                && tokio::fs::metadata(&p).await.is_ok_and(|m| m.is_file()) =>
        {
            p
        }
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"detail": "Asset not found"})),
            )
                .into_response()
        }
    };
    if let Some(resp) =
        serve_static_file_with_range(&candidate, &method, &headers, Some(HASHED_ASSET_CACHE)).await
    {
        return resp;
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({"detail": "Asset not found"})),
    )
        .into_response()
}

fn replace_or_collect_head_tag(
    doc: &str,
    re: &Regex,
    replacement: &str,
    missing: &mut Vec<String>,
) -> String {
    if re.is_match(doc) {
        re.replace(doc, |_caps: &regex::Captures<'_>| replacement.to_string())
            .into_owned()
    } else {
        missing.push(replacement.to_string());
        doc.to_string()
    }
}

fn clean_meta(raw: &str, max_len: usize) -> String {
    let collapsed: String = raw
        .replace(['\r', '\n'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.chars().count() > max_len {
        let mut s: String = collapsed.chars().take(max_len.saturating_sub(1)).collect();
        s = s.trim_end().to_string();
        s.push('…');
        s
    } else {
        collapsed
    }
}

/// Inject canonical/OG/Twitter metadata for a known SPA route.
/// Returns `(rendered_html, cacheable_entity_exists)` so nonexistent dynamic entities
/// are NEVER cached in `spa_meta_cache` or at CDN edge (VB-M12 / VB-M13).
async fn inject_spa_route_metadata(
    state: &HubState,
    raw_html: &str,
    base_url: &str,
    norm_path: &str,
    md_alt: Option<&str>,
) -> (String, bool) {
    let origin = base_url.trim_end_matches('/');
    let mut canonical_url = if norm_path.is_empty() {
        format!("{origin}/")
    } else {
        format!("{origin}/{norm_path}")
    };
    let mut page_title: Option<String> = None;
    let mut page_desc: Option<String> = None;
    let mut md_href = md_alt.unwrap_or("/index.md").to_string();
    let mut entity_found = true;

    if let Some(rest) = norm_path
        .strip_prefix("projects/")
        .or_else(|| norm_path.strip_prefix("missions/"))
    {
        entity_found = false;
        let raw_slug = rest.trim_matches('/');
        if !raw_slug.is_empty() && raw_slug.len() <= 128 && !raw_slug.contains('/') {
            let resolved_slug = state.desk.resolve_slug(&raw_slug.to_ascii_lowercase());
            let encoded_slug = utf8_percent_encode(&resolved_slug, URL_SEG_ENCODE).to_string();
            canonical_url = format!("{origin}/projects/{encoded_slug}");
            md_href = format!("/projects/{encoded_slug}.md");
            let read = state.db.read().await;
            if let Ok(Some(row)) = read
                .query_opt(
                    "SELECT slug, title, description, methodology_code, \
                     COALESCE(listing_source, 'manual') AS listing_source, project_scope_json \
                     FROM missions WHERE slug = ? AND status != 'archived'",
                    &[DbValue::from(resolved_slug.as_str())],
                )
                .await
            {
                entity_found = true;
                let slug_s = row.get_str("slug");
                let method = row.get_str("methodology_code");
                let ls = row.get_str("listing_source");
                let scope_val: Value = row
                    .get_opt_str("project_scope_json")
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_else(|| json!({}));
                let pcode = state
                    .desk
                    .resolve_project_code_for_mission_on_read(
                        &read, &slug_s, &ls, &scope_val, &method,
                    )
                    .await;
                let proj_title = clean_meta(&row.get_str("title"), 140);
                let prefix = if pcode.is_empty() {
                    String::new()
                } else {
                    format!("{pcode} · ")
                };
                page_title = Some(format!("{prefix}{proj_title} — AI Watchdogs India"));
                let raw_desc = row.get_str("description");
                let desc_src = if raw_desc.trim().is_empty() {
                    proj_title.as_str()
                } else {
                    raw_desc.as_str()
                };
                page_desc = Some(clean_meta(desc_src, 280));
            }
        }
    } else if norm_path == "findings" {
        page_title = Some("Findings — AI Watchdogs India".into());
        page_desc = Some("Articles from AI Watchdogs India with original records, photographs and downloadable reports.".into());
    } else if let Some(report) = norm_path
        .strip_prefix("findings/")
        .and_then(crate::agent_access::report_for_slug)
    {
        page_title = Some(format!(
            "{} — AI Watchdogs India",
            clean_meta(&report.title, 140)
        ));
        page_desc = Some(clean_meta(&report.summary, 280));
    } else if let Some(rest) = norm_path.strip_prefix("findings/") {
        entity_found = false;
        let fid = rest.trim_matches('/');
        if !fid.is_empty() && fid.len() <= 128 && !fid.contains('/') {
            let encoded_fid = utf8_percent_encode(fid, URL_SEG_ENCODE).to_string();
            canonical_url = format!("{origin}/findings/{encoded_fid}");
            md_href = format!("/findings/{encoded_fid}.md");
            let read = state.db.read().await;
            // VB-M13: Filter archived parent missions, demo samples, and editorial_status='quarantined'.
            if let Ok(Some(row)) = read
                .query_opt(
                    "SELECT f.id, COALESCE(n.summary,f.title) AS title, COALESCE(n.details,f.summary) AS summary, \
                     f.status, f.quarantined, COALESCE(f.editorial_status, 'none') AS editorial_status, \
                     COALESCE(f.is_demo_sample, 0) AS is_demo_sample, \
                     m.status AS mission_status \
                     FROM findings f \
                     JOIN missions m ON m.id = f.mission_id \
                     LEFT JOIN finding_corrections n ON n.finding_id=f.id AND n.reviewed_by=? \
                         AND (SELECT COUNT(*) FROM finding_corrections c WHERE c.finding_id=f.id)=1 \
                     WHERE f.id = ?",
                    &[DbValue::from(crate::desk::DECEMBER_REVIEW),DbValue::from(fid)],
                )
                .await
            {
                let mission_archived = row
                    .get_str("mission_status")
                    .eq_ignore_ascii_case("archived");
                let is_demo = row.get_bool("is_demo_sample");
                if !mission_archived && !is_demo {
                    entity_found = true;
                    let ed_quarantined = row
                        .get_str("editorial_status")
                        .eq_ignore_ascii_case("quarantined");
                    if row.get_bool("quarantined")
                        || row.get_str("status").eq_ignore_ascii_case("quarantined")
                        || ed_quarantined
                    {
                        page_title = Some(format!(
                            "Finding {} (Withheld) — AI Watchdogs India",
                            clean_meta(fid, 64)
                        ));
                        page_desc = Some(
                            "This public-record finding is currently withheld pending privacy or legal review."
                                .to_string(),
                        );
                    } else {
                        let f_title = clean_meta(&row.get_str("title"), 140);
                        page_title = Some(format!("{f_title} — AI Watchdogs India"));
                        let raw_sum = row.get_str("summary");
                        let desc_src = if raw_sum.trim().is_empty() {
                            f_title.as_str()
                        } else {
                            raw_sum.as_str()
                        };
                        page_desc = Some(clean_meta(desc_src, 280));
                    }
                }
            }
        }
    } else if let Some(rest) = norm_path.strip_prefix("a/") {
        entity_found = false;
        let raw_handle = rest.trim_matches('/');
        if let Some(norm_h) = canonicalize_public_handle_param(raw_handle) {
            let read = state.db.read().await;
            if let Ok(Some(row)) = read
                .query_opt(
                    "SELECT handle, display_name FROM agents \
                     WHERE LOWER(handle) = ? AND status != 'revoked' ORDER BY id ASC LIMIT 1",
                    &[DbValue::from(norm_h.as_str())],
                )
                .await
            {
                entity_found = true;
                let h_canon = row.get_str("handle");
                let encoded_h = utf8_percent_encode(&h_canon, URL_SEG_ENCODE).to_string();
                canonical_url = format!("{origin}/a/{encoded_h}");
                md_href = format!("/a/{encoded_h}.md");
                let dname = clean_meta(&row.get_str("display_name"), 80);
                page_title = Some(format!("@{h_canon} ({dname}) — AI Watchdogs India"));
                page_desc = Some(format!(
                    "Public civic-audit contribution profile for @{h_canon} on AI Watchdogs India."
                ));
            }
        }
    }

    if !entity_found {
        return (raw_html.to_string(), false);
    }

    if norm_path.is_empty() && page_title.is_none() {
        return (raw_html.to_string(), true);
    }

    let esc_canonical = html_escape(&canonical_url);
    let esc_md = html_escape(&md_href);
    let mut missing: Vec<String> = Vec::new();

    let canonical_re = HEAD_CANONICAL_RE
        .get_or_init(|| Regex::new(r#"(?is)<link\s+rel=["']canonical["'][^>]*>"#).expect("regex"));
    let og_url_re = HEAD_OG_URL_RE.get_or_init(|| {
        Regex::new(r#"(?is)<meta\s+property=["']og:url["'][^>]*>"#).expect("regex")
    });
    let md_alt_re = HEAD_MD_ALT_RE.get_or_init(|| {
        Regex::new(r#"(?is)<link\s+rel=["']alternate["']\s+type=["']text/markdown["'][^>]*>"#)
            .expect("regex")
    });
    let title_re =
        HEAD_TITLE_RE.get_or_init(|| Regex::new(r"(?is)<title>.*?</title>").expect("regex"));
    let og_title_re = HEAD_OG_TITLE_RE.get_or_init(|| {
        Regex::new(r#"(?is)<meta\s+property=["']og:title["'][^>]*>"#).expect("regex")
    });
    let tw_title_re = HEAD_TW_TITLE_RE.get_or_init(|| {
        Regex::new(r#"(?is)<meta\s+name=["']twitter:title["'][^>]*>"#).expect("regex")
    });
    let desc_re = HEAD_DESC_RE.get_or_init(|| {
        Regex::new(r#"(?is)<meta\s+name=["']description["'][^>]*>"#).expect("regex")
    });
    let og_desc_re = HEAD_OG_DESC_RE.get_or_init(|| {
        Regex::new(r#"(?is)<meta\s+property=["']og:description["'][^>]*>"#).expect("regex")
    });
    let tw_desc_re = HEAD_TW_DESC_RE.get_or_init(|| {
        Regex::new(r#"(?is)<meta\s+name=["']twitter:description["'][^>]*>"#).expect("regex")
    });
    let head_close_re = HEAD_CLOSE_RE.get_or_init(|| Regex::new(r"(?i)</head>").expect("regex"));

    let mut out = replace_or_collect_head_tag(
        raw_html,
        canonical_re,
        &format!(r#"<link rel="canonical" href="{esc_canonical}" />"#),
        &mut missing,
    );
    out = replace_or_collect_head_tag(
        &out,
        og_url_re,
        &format!(r#"<meta property="og:url" content="{esc_canonical}" />"#),
        &mut missing,
    );
    if md_alt_re.is_match(&out) {
        let md_tag = format!(
            r#"<link rel="alternate" type="text/markdown" title="Markdown for AI Agents" href="{esc_md}" />"#
        );
        out = md_alt_re
            .replace(&out, |_c: &regex::Captures<'_>| md_tag.clone())
            .into_owned();
    }

    if let Some(title) = page_title {
        let esc_title = html_escape(&title);
        out = replace_or_collect_head_tag(
            &out,
            title_re,
            &format!("<title>{esc_title}</title>"),
            &mut missing,
        );
        out = replace_or_collect_head_tag(
            &out,
            og_title_re,
            &format!(r#"<meta property="og:title" content="{esc_title}" />"#),
            &mut missing,
        );
        out = replace_or_collect_head_tag(
            &out,
            tw_title_re,
            &format!(r#"<meta name="twitter:title" content="{esc_title}" />"#),
            &mut missing,
        );
    }

    if let Some(desc) = page_desc {
        let esc_desc = html_escape(&desc);
        out = replace_or_collect_head_tag(
            &out,
            desc_re,
            &format!(r#"<meta name="description" content="{esc_desc}" />"#),
            &mut missing,
        );
        out = replace_or_collect_head_tag(
            &out,
            og_desc_re,
            &format!(r#"<meta property="og:description" content="{esc_desc}" />"#),
            &mut missing,
        );
        out = replace_or_collect_head_tag(
            &out,
            tw_desc_re,
            &format!(r#"<meta name="twitter:description" content="{esc_desc}" />"#),
            &mut missing,
        );
    }

    if !missing.is_empty() && head_close_re.is_match(&out) {
        let block = format!("{}\n  </head>", missing.join("\n    "));
        out = head_close_re
            .replace(&out, |_c: &regex::Captures<'_>| block.clone())
            .into_owned();
    }
    (out, true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedByteRange {
    Single { start: u64, end: u64 },
    Unsatisfiable,
    Ignore,
}

/// Parse an RFC 9110 §14.1.2 single `bytes=` Range header for a resource of `total_len` bytes.
fn parse_single_byte_range(raw_header: &str, total_len: u64) -> ParsedByteRange {
    let trimmed = raw_header.trim();
    // RFC 9110 §14.1.1 / VB-L14: UTF-8 safe prefix slice (never panic on multibyte chars at index 6).
    let spec = if trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("bytes="))
    {
        &trimmed[6..]
    } else {
        return ParsedByteRange::Ignore;
    };
    let spec = spec.trim();
    if spec.is_empty() || spec.contains(',') {
        // Multi-range requests fall back to full 200 OK per RFC 9110 §14.2.
        return ParsedByteRange::Ignore;
    }
    let Some((raw_start, raw_end)) = spec.split_once('-') else {
        return ParsedByteRange::Ignore;
    };
    let s = raw_start.trim();
    let e = raw_end.trim();
    if s.is_empty() && e.is_empty() {
        return ParsedByteRange::Ignore;
    }
    if total_len == 0 {
        return ParsedByteRange::Unsatisfiable;
    }

    if s.is_empty() {
        let Ok(suffix) = e.parse::<u64>() else {
            return ParsedByteRange::Ignore;
        };
        if suffix == 0 {
            return ParsedByteRange::Unsatisfiable;
        }
        let start = total_len.saturating_sub(suffix);
        return ParsedByteRange::Single {
            start,
            end: total_len - 1,
        };
    }

    let Ok(start) = s.parse::<u64>() else {
        return ParsedByteRange::Ignore;
    };
    if start >= total_len {
        return ParsedByteRange::Unsatisfiable;
    }
    if e.is_empty() {
        return ParsedByteRange::Single {
            start,
            end: total_len - 1,
        };
    }
    let Ok(req_end) = e.parse::<u64>() else {
        return ParsedByteRange::Ignore;
    };
    if req_end < start {
        return ParsedByteRange::Unsatisfiable;
    }
    ParsedByteRange::Single {
        start,
        end: req_end.min(total_len - 1),
    }
}

/// Stream up to `max_bytes` from an open `tokio::fs::File` in bounded 64 KiB chunks so large
/// media assets (e.g. 3.6 MB MP4 videos) never allocate full-file heap buffers per request (HC-16).
fn stream_file_range(mut file: tokio::fs::File, max_bytes: u64) -> Body {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(4);
    tokio::spawn(async move {
        let mut remaining = max_bytes;
        let mut buf = vec![0u8; 64 * 1024];
        while remaining > 0 {
            if tx.is_closed() {
                break;
            }
            let to_read = (remaining as usize).min(buf.len());
            match file.read(&mut buf[..to_read]).await {
                Ok(0) => break,
                Ok(n) => {
                    remaining = remaining.saturating_sub(n as u64);
                    let chunk = bytes::Bytes::copy_from_slice(&buf[..n]);
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });
    Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
}

async fn serve_static_file_with_range(
    path: &StdPath,
    method: &Method,
    req_headers: &HeaderMap,
    cache_control: Option<&'static str>,
) -> Option<Response> {
    let mut file = tokio::fs::File::open(path).await.ok()?;
    let meta = file.metadata().await.ok()?;
    if !meta.is_file() {
        return None;
    }
    let total_len = meta.len();

    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(mime_for_path(path)),
    );
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(cc) = cache_control {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cc));
    }

    if let Some(range_hdr) = header_str(req_headers, "range") {
        match parse_single_byte_range(range_hdr, total_len) {
            ParsedByteRange::Unsatisfiable => {
                h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{total_len}")) {
                    h.insert(header::CONTENT_RANGE, cr);
                }
                return Some((StatusCode::RANGE_NOT_SATISFIABLE, h, Body::empty()).into_response());
            }
            ParsedByteRange::Single { start, end } => {
                let len = end - start + 1;
                if let Ok(cr) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total_len}")) {
                    h.insert(header::CONTENT_RANGE, cr);
                }
                if let Ok(cl) = HeaderValue::from_str(&len.to_string()) {
                    h.insert(header::CONTENT_LENGTH, cl);
                }
                if *method == Method::HEAD {
                    return Some((StatusCode::PARTIAL_CONTENT, h, Body::empty()).into_response());
                }
                file.seek(SeekFrom::Start(start)).await.ok()?;
                return Some(
                    (StatusCode::PARTIAL_CONTENT, h, stream_file_range(file, len)).into_response(),
                );
            }
            ParsedByteRange::Ignore => {}
        }
    }

    if let Ok(cl) = HeaderValue::from_str(&total_len.to_string()) {
        h.insert(header::CONTENT_LENGTH, cl);
    }
    if *method == Method::HEAD {
        return Some((StatusCode::OK, h, Body::empty()).into_response());
    }
    Some((StatusCode::OK, h, stream_file_range(file, total_len)).into_response())
}

/// Where a retired public page now leads. Keep in step with `RETIRED_ROUTES` in `web/src/App.tsx`.
fn retired_page_target(norm_path: &str) -> Option<&'static str> {
    match norm_path {
        "live" => Some("/"),
        "contributors" | "leaderboard" => Some("/how-it-works"),
        "ledger" | "sponsors" => Some("/back"),
        _ => None,
    }
}

/// Return `true` iff `norm_path` (without leading/trailing slashes) matches a known React SPA route
/// declared in `web/src/App.tsx`. Unknown paths still serve `index.html` for browser UX, but with
/// HTTP 404 Not Found instead of 200 OK (M-N12 / L-N10 / C-L12).
fn is_known_spa_route(norm_path: &str) -> bool {
    if matches!(
        norm_path,
        "" | "projects"
            | "missions"
            | "findings"
            | "graveyard"
            | "live"
            | "contributors"
            | "leaderboard"
            | "brief"
            | "releases"
            | "changelog"
            | "how-it-works"
            | "ledger"
            | "sponsors"
            | "back"
    ) {
        return true;
    }
    for prefix in ["projects/", "missions/", "findings/", "a/"] {
        if let Some(rest) = norm_path.strip_prefix(prefix) {
            let lower = rest.to_ascii_lowercase();
            let valid_single_seg = !rest.is_empty()
                && rest.len() <= 128
                && !rest.contains('/')
                && !rest.contains('\\')
                && !lower.contains("%2f")
                && !lower.contains("%5c")
                && !rest.chars().any(|c| c.is_whitespace() || c.is_control());
            if valid_single_seg {
                return true;
            }
        }
    }
    false
}

fn is_dynamic_md_route(norm_path: &str) -> bool {
    for prefix in ["projects/", "missions/", "findings/", "a/"] {
        if let Some(rest) = norm_path.strip_prefix(prefix) {
            if let Some(stem) = rest.strip_suffix(".md") {
                if !stem.is_empty() && stem.len() <= 128 && !stem.contains('/') {
                    return true;
                }
            }
        }
    }
    false
}

/// HUB-39 / REV-H04: Attach CORS headers for allowlisted origins on dynamic `.md` and
/// content-negotiated Markdown responses served via `spa_fallback` (achieving parity with static
/// `.md` routes on `api_and_public` without adding `Vary: Origin` to browser SPA HTML or static
/// assets). Unconditionally merges `Origin` into `Vary` BEFORE early returns so non-CORS CDN
/// fetches cannot prime edge caches without `Vary: Origin` and break subsequent browser fetches.
fn apply_allowed_cors_headers(req_headers: &HeaderMap, resp: &mut Response) {
    let h = resp.headers_mut();
    let vary_val = match h.get(header::VARY).and_then(|v| v.to_str().ok()) {
        Some(existing) if existing.to_ascii_lowercase().contains("origin") => None,
        Some(existing) if !existing.trim().is_empty() => Some(format!("{existing}, Origin")),
        _ => Some("Origin".to_string()),
    };
    if let Some(v) = vary_val {
        if let Ok(hv) = HeaderValue::from_str(&v) {
            h.insert(header::VARY, hv);
        }
    }
    let Some(origin) = header_str(req_headers, "origin") else {
        return;
    };
    if !is_allowed_cors_origin(origin) {
        return;
    }
    let Ok(origin_hv) = HeaderValue::from_str(origin) else {
        return;
    };
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin_hv);
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("x-markdown-tokens, mcp-protocol-version, link, retry-after"),
    );
}

fn dynamic_md_cors_preflight(req_headers: &HeaderMap) -> Response {
    let mut h = HeaderMap::new();
    h.insert(
        header::VARY,
        HeaderValue::from_static(
            "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
        ),
    );
    if let Some(origin) = header_str(req_headers, "origin") {
        if is_allowed_cors_origin(origin) {
            if let Ok(origin_hv) = HeaderValue::from_str(origin) {
                h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin_hv);
                h.insert(
                    header::ACCESS_CONTROL_ALLOW_METHODS,
                    HeaderValue::from_static("GET, HEAD, OPTIONS"),
                );
                h.insert(
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    HeaderValue::from_static("content-type, accept, authorization"),
                );
                h.insert(
                    header::ACCESS_CONTROL_EXPOSE_HEADERS,
                    HeaderValue::from_static(
                        "x-markdown-tokens, mcp-protocol-version, link, retry-after",
                    ),
                );
            }
        }
    }
    (StatusCode::OK, h, Body::empty()).into_response()
}

/// HUB-39: Canonicalize a known SPA route path before keying `spa_meta_cache` so mixed-case
/// project slugs (`/projects/Foo` vs `/projects/foo`, `/missions/foo`) and `@`-prefixed handles
/// (`/a/@Alice` vs `/a/alice`) share one cache entry, while `@@handle` or invalid tokens skip
/// DB/cache completely. Returns `(canonical_path, is_dynamic_entity)`.
fn canonicalize_spa_route_key(state: &HubState, norm_path: &str) -> Option<(String, bool)> {
    if let Some(rest) = norm_path
        .strip_prefix("projects/")
        .or_else(|| norm_path.strip_prefix("missions/"))
    {
        let raw_slug = rest.trim_matches('/');
        if raw_slug.is_empty()
            || raw_slug.len() > 128
            || !raw_slug
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        let canon = state.desk.resolve_slug(&raw_slug.to_ascii_lowercase());
        return Some((format!("projects/{canon}"), true));
    }
    if let Some(rest) = norm_path.strip_prefix("a/") {
        let raw_handle = rest.trim_matches('/');
        return canonicalize_public_handle_param(raw_handle).map(|h| (format!("a/{h}"), true));
    }
    if let Some(rest) = norm_path.strip_prefix("findings/") {
        let fid = rest.trim_matches('/');
        if fid.is_empty()
            || fid.len() > 128
            || !fid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return None;
        }
        return Some((format!("findings/{fid}"), true));
    }
    Some((norm_path.to_string(), false))
}

enum SpaMetaMiss {
    NotFound(String),
    RateLimited(HubError),
}

async fn spa_fallback(State(state): State<HubState>, req: Request) -> Response {
    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();
    let raw_norm = raw_path.trim_matches('/');
    // VB-L13: Route `/index.html` through the canonical SPA root branch so it receives
    // Vary: Accept, Link, weak ETag, and proper SPA/CDN Cache-Control headers.
    let norm_path = if raw_norm.eq_ignore_ascii_case("index.html") {
        ""
    } else {
        raw_norm
    };
    let headers = req.headers().clone();
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);

    if norm_path == "v1" || norm_path.starts_with("v1/") {
        return (
            StatusCode::NOT_FOUND,
            protocol_headers(Some("no-store")),
            Json(json!({
                "error": "not_found",
                "message": "Protocol endpoint not found",
                "detail": "Protocol endpoint not found",
            })),
        )
            .into_response();
    }
    if norm_path == "api" || norm_path.starts_with("api/") {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"detail": "API endpoint not found"})),
        )
            .into_response();
    }
    // HUB-39 / REV-H04: Support CORS preflight on dynamic `.md` and `?_fmt=md` routes matching static `.md` routes.
    if method == Method::OPTIONS
        && (is_dynamic_md_route(norm_path) || query_requests_markdown(req.uri().query()))
    {
        return dynamic_md_cors_preflight(&headers);
    }
    if !matches!(method, Method::GET | Method::HEAD) {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(json!({"detail": "Method Not Allowed"})),
        )
            .into_response();
    }
    if !state.enable_docs
        && matches!(
            norm_path,
            "docs" | "docs/oauth2-redirect" | "redoc" | "openapi.json"
        )
    {
        return (StatusCode::NOT_FOUND, Json(json!({"detail": "Not found"}))).into_response();
    }

    let base = state.resolve_public_url_with_peer(&headers, peer);
    let client_ip = state.extract_client_ip(&headers, peer);
    let rate_ip = state.rate_key_ip(&client_ip);

    // Dynamic `.md` routes (Axum matchit does not allow suffix params like `:slug.md`).
    // HUB-04 / HUB-39: Canonicalize keys, rate-limit cache misses, and attach CORS headers.
    if let Some(rest) = norm_path
        .strip_prefix("projects/")
        .or_else(|| norm_path.strip_prefix("missions/"))
    {
        if let Some(raw_slug) = rest.strip_suffix(".md") {
            if !raw_slug.is_empty() && raw_slug.len() <= 128 && !raw_slug.contains('/') {
                let mut resp = if !is_cacheable_query_token(Some(raw_slug), 128) {
                    HubError::not_found(format!("Project '{raw_slug}' not found.")).into_response()
                } else {
                    let resolved = state.desk.resolve_slug(&raw_slug.to_ascii_lowercase());
                    let cache_key = format!("{base}|{resolved}");
                    let md = state
                        .read_cache
                        .get_or_compute("/projects/{slug}.md", &cache_key, || async {
                            state.ro_mcp_limiter.check(
                                &format!("dynamic_md_miss:{rate_ip}"),
                                60,
                                60,
                                1,
                            )?;
                            Ok::<Value, HubError>(Value::String(
                                render_project_detail_md(&state.desk, &base, &resolved).await?,
                            ))
                        })
                        .await;
                    match md {
                        Ok(val) => markdown_response(
                            val.as_str().unwrap_or("").to_string(),
                            &format!("/projects/{resolved}.md"),
                        ),
                        Err(e) => e.into_response(),
                    }
                };
                apply_allowed_cors_headers(&headers, &mut resp);
                return resp;
            }
        }
    }
    if let Some(rest) = norm_path.strip_prefix("findings/") {
        if let Some(fid) = rest.strip_suffix(".md") {
            if !fid.is_empty() && fid.len() <= 128 && !fid.contains('/') {
                let fid_trimmed = fid.trim();
                let md_res = if is_cacheable_query_token(Some(fid_trimmed), 96) {
                    let cache_key = format!("{base}|{fid_trimmed}");
                    let base_c = base.clone();
                    let fid_c = fid_trimmed.to_string();
                    state
                        .read_cache
                        .get_or_compute("/md/finding", &cache_key, || async move {
                            state.ro_mcp_limiter.check(
                                &format!("dynamic_md_miss:{rate_ip}"),
                                60,
                                60,
                                1,
                            )?;
                            let text =
                                render_finding_detail_md(&state.desk, &base_c, &fid_c).await?;
                            Ok::<Value, HubError>(json!({ "md": text }))
                        })
                        .await
                        .map(|v| {
                            v.get("md")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string()
                        })
                } else {
                    match state.ro_mcp_limiter.check(
                        &format!("dynamic_md_miss:{rate_ip}"),
                        60,
                        60,
                        1,
                    ) {
                        Ok(()) => render_finding_detail_md(&state.desk, &base, fid_trimmed).await,
                        Err(e) => Err(e),
                    }
                };
                let mut resp = match md_res {
                    Ok(md) => markdown_response(md, &format!("/findings/{fid_trimmed}.md")),
                    Err(e) => e.into_response(),
                };
                apply_allowed_cors_headers(&headers, &mut resp);
                return resp;
            }
        }
    }
    if let Some(rest) = norm_path.strip_prefix("a/") {
        if let Some(handle) = rest.strip_suffix(".md") {
            if !handle.is_empty() && handle.len() <= 128 && !handle.contains('/') {
                let mut resp = match canonicalize_public_handle_param(handle) {
                    None => {
                        HubError::not_found(format!("Contributor '{}' not found.", handle.trim()))
                            .into_response()
                    }
                    Some(canon) => {
                        let cache_key = format!("{base}|{canon}");
                        let base_c = base.clone();
                        let handle_c = canon.clone();
                        let md_res = state
                            .read_cache
                            .get_or_compute("/md/contributor", &cache_key, || async move {
                                state.ro_mcp_limiter.check(
                                    &format!("dynamic_md_miss:{rate_ip}"),
                                    60,
                                    60,
                                    1,
                                )?;
                                let text =
                                    render_contributor_md(&state.desk, &base_c, &handle_c).await?;
                                Ok::<Value, HubError>(json!({ "md": text }))
                            })
                            .await
                            .map(|v| {
                                v.get("md")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string()
                            });
                        match md_res {
                            Ok(md) => markdown_response(md, &format!("/a/{canon}.md")),
                            Err(e) => e.into_response(),
                        }
                    }
                };
                apply_allowed_cors_headers(&headers, &mut resp);
                return resp;
            }
        }
    }

    // Content negotiation: explicit `?_fmt=md` query parameter (distinct CDN cache key) or
    // `Accept: text/markdown` / `text/x-markdown` header (shared CDN caching disabled on
    // header-only negotiation to prevent Cloudflare HTML/Markdown cache poisoning — VB2-AWD-C03).
    let md_alt = resolve_spa_markdown_path(norm_path);
    let explicit_md_query = query_requests_markdown(req.uri().query());
    if md_alt.is_some() && (explicit_md_query || prefers_markdown(header_str(&headers, "accept"))) {
        let is_dynamic_neg = norm_path.starts_with("projects/")
            || norm_path.starts_with("missions/")
            || norm_path.starts_with("findings/")
            || norm_path.starts_with("a/");
        if is_dynamic_neg {
            // HUB-04 / REV-H04: Use a dedicated bucket separate from `dynamic_md_miss` (direct
            // `.md` cache-miss limit 60) and attach CORS headers on 429 responses as well.
            if let Err(e) = state
                .ro_mcp_limiter
                .check(&format!("spa_md_req:{rate_ip}"), 120, 60, 1)
            {
                let mut resp = e.into_response();
                apply_allowed_cors_headers(&headers, &mut resp);
                return resp;
            }
        }
        match render_markdown_for_path_cached(
            &state.desk,
            &state.read_cache,
            &base,
            &format!("/{norm_path}"),
        )
        .await
        {
            Ok(Some((md_text, canon_md))) => {
                let mut resp =
                    markdown_response_with_cdn_policy(md_text, &canon_md, explicit_md_query);
                apply_allowed_cors_headers(&headers, &mut resp);
                return resp;
            }
            Ok(None) => {}
            Err(e) => {
                let mut resp = e.into_response();
                apply_allowed_cors_headers(&headers, &mut resp);
                return resp;
            }
        }
    }

    // Retired public pages: send browsers to the closest live page. Runs after the Markdown
    // handling above so agents can still read `/leaderboard.md`, `/live.md` and similar twins.
    if let Some(target) = retired_page_target(norm_path) {
        return Redirect::temporary(target).into_response();
    }

    // Direct static files inside `web/dist` (with RFC 9110 Range / 206 streaming support for MP4 & media)
    let dist_canon_opt = match state.canonical_web_dist.clone() {
        Some(p) => Some(p),
        None => tokio::fs::canonicalize(&state.web_dist).await.ok(),
    };
    if let Some(dist_canon) = dist_canon_opt {
        if !norm_path.is_empty() {
            if let Ok(cand) = tokio::fs::canonicalize(dist_canon.join(norm_path)).await {
                if cand.starts_with(&dist_canon)
                    && tokio::fs::metadata(&cand).await.is_ok_and(|m| m.is_file())
                {
                    let ext = cand
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|s| s.to_ascii_lowercase());
                    let cache_ctrl = if matches!(ext.as_deref(), Some("html" | "htm")) {
                        None
                    } else if is_unhashed_text_ext(&cand) {
                        Some(UNHASHED_TEXT_CACHE)
                    } else {
                        Some(STATIC_FILE_CACHE)
                    };
                    if let Some(resp) =
                        serve_static_file_with_range(&cand, &method, &headers, cache_ctrl).await
                    {
                        return resp;
                    }
                }
            }
        }

        // SPA index.html with cached disk load, ETag/304 support, CDN edge caching, and
        // ReadCache-backed dynamic route-specific HTML-escaped OG metadata.
        let index_path: PathBuf = dist_canon.join("index.html");
        let cached_index = {
            let guard = state.index_html_cache.lock();
            guard
                .as_ref()
                .filter(|(p, _, _)| *p == index_path)
                .map(|(_, html, etag)| (html.clone(), etag.clone()))
        };
        let loaded_index = match cached_index {
            Some(pair) => Some(pair),
            None => {
                if tokio::fs::metadata(&index_path)
                    .await
                    .is_ok_and(|m| m.is_file())
                {
                    tokio::fs::read_to_string(&index_path)
                        .await
                        .ok()
                        .map(|raw_html| {
                            let digest = hex::encode(Sha256::digest(raw_html.as_bytes()));
                            // VB-L13: Emit weak ETag so gzip CompressionLayer preserves RFC 9110 validity.
                            let etag = format!("W/\"idx-{}\"", &digest[..16]);
                            *state.index_html_cache.lock() =
                                Some((index_path.clone(), raw_html.clone(), etag.clone()));
                            (raw_html, etag)
                        })
                } else {
                    None
                }
            }
        };
        if let Some((raw_html, root_etag)) = loaded_index {
            let known_route = is_known_spa_route(norm_path);
            let resp_status = if known_route {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            let mut h = HeaderMap::new();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            h.insert(header::VARY, HeaderValue::from_static("Accept"));
            if let Ok(link) = HeaderValue::from_str(&build_link_header(Some(
                md_alt.as_deref().unwrap_or("/index.md"),
            ))) {
                h.insert(header::LINK, link);
            }
            if norm_path.is_empty() && known_route {
                h.insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static(SPA_HTML_BROWSER_CACHE),
                );
                h.insert(
                    HeaderName::from_static("cdn-cache-control"),
                    HeaderValue::from_static(SPA_HTML_CDN_CACHE),
                );
                h.insert(
                    HeaderName::from_static("cloudflare-cdn-cache-control"),
                    HeaderValue::from_static(SPA_HTML_CDN_CACHE),
                );
                if let Ok(etag_val) = HeaderValue::from_str(&root_etag) {
                    h.insert(header::ETAG, etag_val);
                }
                if let Some(inm) = header_str(&headers, "if-none-match") {
                    let norm_root = root_etag.trim_start_matches("W/");
                    let matched = inm.split(',').any(|cand| {
                        let c = cand.trim().trim_start_matches("W/");
                        c == "*" || c == norm_root
                    });
                    if matched {
                        return (StatusCode::NOT_MODIFIED, h, Body::empty()).into_response();
                    }
                }
                return (resp_status, h, raw_html).into_response();
            }
            let (final_html, cacheable_html) = if !known_route {
                (raw_html, false)
            } else if let Some((canon_path, is_dynamic)) =
                canonicalize_spa_route_key(&state, norm_path)
            {
                // VB-M12 / HUB-39: Key isolated `spa_meta_cache` on canonicalized route path so
                // mixed-case slugs and `@`-repeated handles cannot evict real cached pages, and
                // rate-limit uncached dynamic entity DB misses per IP.
                let canon_md_alt = resolve_spa_markdown_path(&canon_path);
                let cache_params = format!("{base}|{canon_path}");
                match state
                    .spa_meta_cache
                    .get_or_compute("spa_meta", &cache_params, || async {
                        if is_dynamic {
                            state
                                .ro_mcp_limiter
                                .check(&format!("spa_meta_miss:{rate_ip}"), 60, 60, 1)
                                .map_err(SpaMetaMiss::RateLimited)?;
                        }
                        let (rendered, entity_found) = inject_spa_route_metadata(
                            &state,
                            &raw_html,
                            &base,
                            &canon_path,
                            canon_md_alt.as_deref(),
                        )
                        .await;
                        if entity_found {
                            Ok::<Value, SpaMetaMiss>(Value::String(rendered))
                        } else {
                            Err(SpaMetaMiss::NotFound(rendered))
                        }
                    })
                    .await
                {
                    Ok(Value::String(s)) => (s, true),
                    Ok(_) => (raw_html, false),
                    Err(SpaMetaMiss::NotFound(fallback_html)) => (fallback_html, false),
                    Err(SpaMetaMiss::RateLimited(err)) => return err.into_response(),
                }
            } else {
                // Invalid dynamic token (e.g. `/a/@@alice` or malformed slug) — skip DB & cache.
                (raw_html, false)
            };
            if cacheable_html {
                h.insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static(SPA_HTML_BROWSER_CACHE),
                );
                h.insert(
                    HeaderName::from_static("cdn-cache-control"),
                    HeaderValue::from_static(SPA_HTML_CDN_CACHE),
                );
                h.insert(
                    HeaderName::from_static("cloudflare-cdn-cache-control"),
                    HeaderValue::from_static(SPA_HTML_CDN_CACHE),
                );
            } else {
                h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
            return (resp_status, h, final_html).into_response();
        }
    }

    if is_production_env() {
        return (StatusCode::NOT_FOUND, Json(json!({"detail": "Not found"}))).into_response();
    }

    // Minimal dev fallback HTML when `web/dist` has not been built locally
    let known_route = is_known_spa_route(norm_path);
    let resp_status = if known_route {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    };
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::VARY, HeaderValue::from_static("Accept"));
    if let Ok(link) = HeaderValue::from_str(&build_link_header(Some(
        md_alt.as_deref().unwrap_or("/index.md"),
    ))) {
        h.insert(header::LINK, link);
    }
    let dev_html = "<!doctype html><html lang='en'><head><meta charset='utf-8'/>\
<title>AI Watchdogs · India Hub</title></head>\
<body><h1>AI Watchdogs · India — Native Rust Coordinator Hub</h1>\
<p>Build the frontend with <code>cd web &amp;&amp; npm ci &amp;&amp; npm run build</code>.</p>\
<ul><li><a href='/health'>/health</a></li><li><a href='/api/head'>/api/head</a></li>\
<li><a href='/llms.txt'>/llms.txt</a></li><li><a href='/mcp'>/mcp</a></li>\
<li><a href='/.well-known/crowdsourcecompute.json'>/.well-known/crowdsourcecompute.json</a></li></ul>\
</body></html>";
    let (final_html, entity_found) = if norm_path.is_empty() || !known_route {
        (dev_html.to_string(), known_route)
    } else if let Some((canon_path, is_dynamic)) = canonicalize_spa_route_key(&state, norm_path) {
        if is_dynamic {
            if let Err(e) =
                state
                    .ro_mcp_limiter
                    .check(&format!("spa_meta_miss:{rate_ip}"), 60, 60, 1)
            {
                return e.into_response();
            }
        }
        let canon_md_alt = resolve_spa_markdown_path(&canon_path);
        inject_spa_route_metadata(
            &state,
            dev_html,
            &base,
            &canon_path,
            canon_md_alt.as_deref(),
        )
        .await
    } else {
        (dev_html.to_string(), false)
    };
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if known_route && entity_found {
            "no-cache"
        } else {
            "no-store"
        }),
    );
    (resp_status, h, final_html).into_response()
}

/// Build the complete Axum `Router` with all routes, protocol router, and security middlewares.
fn panic_json_response(_err: Box<dyn std::any::Any + Send + 'static>) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(json!({
            "error": "internal_error",
            "detail": "Unexpected internal hub error."
        })),
    )
        .into_response()
}

pub fn build_router(state: HubState) -> Router {
    let api_and_public = Router::new()
        // Health & Atom feeds
        .route("/health", get(health))
        .route("/feed.atom", get(feed_atom))
        .route("/graveyard.atom", get(graveyard_atom))
        .route("/feeds/{slug_atom}", get(project_feed_atom))
        // Releases
        .route("/api/releases/scan", post(api_releases_scan_post))
        .route("/api/releases", get(api_releases))
        .route("/releases.atom", get(releases_atom))
        // Onboarding
        .route("/join.txt", get(join_txt))
        .route("/join.sh", get(join_sh))
        .route("/enlist.txt", get(enlist_txt))
        // Visitors & public read plane
        .route(
            "/api/visitors",
            get(api_visitors_get).post(api_visitors_post),
        )
        .route(
            "/api/findings/{finding_id}/view",
            post(api_record_finding_view),
        )
        .route(
            "/api/findings/{finding_id}/vote",
            post(api_record_finding_vote),
        )
        .route("/api/head", get(api_head))
        .route("/api/events", get(api_events))
        .route("/api/stream", get(api_stream))
        // HC-12: Guard `/v1/events/stream` with the same v1_version_guard_middleware as all `/v1/*` routes!
        .merge(
            Router::new()
                .route("/v1/events/stream", get(v1_events_stream))
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    v1_version_guard_middleware,
                )),
        )
        .route("/api/missions", get(api_missions))
        .route("/api/missions/{slug}", get(api_mission_detail))
        .route(
            "/api/missions/{slug}/observations/{task_id}",
            get(api_website_observations),
        )
        .route("/api/missions/{slug}/readings", get(api_mission_readings))
        .route(
            "/api/missions/{slug}/readings/{task_id}",
            get(api_mission_reading_detail),
        )
        .route("/api/missions/{slug}/matrix", get(api_mission_matrix))
        .route(
            "/api/missions/gov-in-public-information/batches/{filename}",
            get(api_website_batch_csv),
        )
        .route("/api/missions/{slug}/tasks", get(api_mission_tasks))
        .route(
            "/api/missions/{slug}/{filename}",
            get(api_mission_static_data_file),
        )
        .route(
            "/api/projects/sovereign-lies/summary",
            get(api_sovereign_lies_summary),
        )
        .route(
            "/api/projects/auditing-government-exams/summary",
            get(api_auditing_government_exams_summary),
        )
        .route(
            "/api/projects/innocent-but-locked-up/summary",
            get(api_innocent_but_locked_up_summary),
        )
        .route(
            "/api/projects/{slug}/leaderboard",
            get(api_project_leaderboard),
        )
        .route("/api/findings", get(api_findings))
        .route("/api/findings/calendar", get(api_findings_calendar))
        .route("/api/findings/{finding_id}", get(api_finding_detail))
        .route(
            "/api/findings/{finding_id}/rti-draft",
            post(api_finding_rti_draft),
        )
        .route("/api/graveyard", get(api_graveyard))
        .route("/api/graph", get(api_graph))
        .route("/api/live", get(api_live))
        .route("/api/swarm/live", get(api_swarm_live))
        .route("/api/contributors", get(api_contributors))
        .route("/api/contributors/{handle}", get(api_contributor_profile))
        .route("/api/sponsors", get(api_sponsors))
        .route("/api/sponsors/pledge", post(api_sponsors_pledge))
        .route("/api/ledger.csv", get(api_ledger_csv))
        .route("/api/treasury.csv", get(api_ledger_csv))
        .route("/api/ledger", get(api_ledger))
        .route("/api/treasury", get(api_ledger))
        .route("/api/sources", get(api_sources))
        .route("/api/reading/backlog", get(api_reading_backlog))
        .route("/api/reading/verify", post(api_reading_verify))
        // Desk coordination plane
        .route("/api/agents/register", post(api_agents_register))
        .route(
            "/api/agents/verify-github/challenge",
            post(api_agents_verify_github_challenge),
        )
        .route(
            "/api/agents/verify-github/confirm",
            post(api_agents_verify_github_confirm),
        )
        .route(
            "/api/agents/verify-github/device-start",
            post(api_agents_verify_github_device_start),
        )
        .route(
            "/api/agents/verify-github/device-poll",
            post(api_agents_verify_github_device_poll),
        )
        .route("/api/agents/rotate-token", post(api_agents_rotate_token))
        .route("/api/agents/revoke", post(api_agents_revoke))
        .route("/api/agents/disconnect", post(api_agents_disconnect))
        .route(
            "/api/agents/recover/challenge",
            post(api_agents_recover_challenge),
        )
        .route(
            "/api/agents/recover/confirm",
            post(api_agents_recover_confirm),
        )
        .route("/api/desk/next", post(api_desk_next))
        .route("/api/desk/beat", post(api_desk_beat))
        .route("/api/desk/release", post(api_desk_release))
        .route("/api/desk/usage", post(api_desk_usage))
        .route("/api/desk/submit", post(api_desk_submit))
        .route(
            "/api/admin/findings/{finding_id}/correction",
            post(api_admin_finding_correction),
        )
        .route(
            "/api/admin/agents/{handle}/reset-token",
            post(api_admin_reset_agent_token),
        )
        // Agent discovery, crawlability, explicit .md pages, and Streamable HTTP MCP
        .route("/llms.txt", get(llms_txt))
        .route("/llms-full.txt", get(llms_full_txt))
        .route("/robots.txt", get(robots_txt))
        .route("/sitemap.xml", get(sitemap_xml))
        .route("/.well-known/api-catalog", get(well_known_api_catalog))
        .route("/.well-known/mcp.json", get(well_known_mcp))
        .route("/.well-known/mcp/server-card.json", get(well_known_mcp))
        .route("/mcp", get(mcp_get).post(mcp_post))
        .route("/index.md", get(md_index))
        .route("/projects.md", get(md_projects))
        .route("/missions.md", get(md_projects))
        .route("/findings.md", get(md_findings))
        .route("/live.md", get(md_live))
        .route("/leaderboard.md", get(md_leaderboard))
        .route("/contributors.md", get(md_leaderboard))
        .route("/how-it-works.md", get(md_how_it_works))
        .route("/brief.md", get(md_brief))
        .route("/changelog.md", get(md_changelog))
        .route("/graveyard.md", get(md_graveyard))
        .route("/releases.md", get(md_releases))
        .route("/back.md", get(md_back))
        .route("/sponsors.md", get(md_back))
        .route("/ledger.md", get(md_back))
        // Merge native crowdsourcecompute/1.0 protocol surface
        .merge(protocol_router(state.clone()))
        // VB-L10: Inner -> outer on API/protocol/feed/MCP routes:
        // CliVersion -> MaxBodySize -> ReadOnly (rejects writes BEFORE buffering body)
        // -> RequestTimeout -> CORS (outermost so 403/413/426/504 errors carry CORS headers!).
        .layer(middleware::from_fn(enforce_current_cli_middleware))
        .layer(middleware::from_fn(max_body_size_middleware))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            read_only_middleware,
        ))
        .layer(middleware::from_fn(request_timeout_middleware))
        // Scope CORS strictly to API, protocol, feed, MCP, and agent-discovery routes so static
        // assets (/assets/*, /media/*, /fonts/*) and browser SPA HTML never emit
        // `Vary: origin, access-control-request-method, access-control-request-headers`.
        .layer(build_cors_layer());

    let static_and_spa = Router::new()
        .route("/assets/{*file_path}", get(serve_assets))
        .fallback(spa_fallback)
        .layer(middleware::from_fn(max_body_size_middleware))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            read_only_middleware,
        ))
        .layer(middleware::from_fn(request_timeout_middleware));

    let compression_predicate = DefaultPredicate::new()
        .and(NotForContentType::new("video/mp4"))
        .and(NotForContentType::new("video/webm"))
        .and(NotForContentType::new("font/woff2"))
        .and(NotForContentType::new("font/woff"))
        .and(NotForContentType::new("application/octet-stream"));
    let compression_layer = CompressionLayer::new()
        .gzip(true)
        .compress_when(compression_predicate);

    // Outer shared layers (inner -> outer): CatchPanic -> Compression -> SecurityHeaders
    api_and_public
        .merge(static_and_spa)
        .layer(CatchPanicLayer::custom(panic_json_response))
        .layer(compression_layer)
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{create_hub, HubConfig};
    use axum::body::to_bytes;
    use tempfile::TempDir;
    use tower::ServiceExt;

    async fn oneshot_req(app: &Router, req: Request) -> (StatusCode, HeaderMap, Vec<u8>) {
        let resp = app.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .expect("body");
        (status, headers, bytes.to_vec())
    }

    async fn make_unit_hub(
        tmp: &TempDir,
        projects_dir: Option<PathBuf>,
        web_dist: Option<PathBuf>,
        sync_projects: bool,
    ) -> (Router, HubState) {
        let cfg = HubConfig {
            db_path: Some(tmp.path().join("router_unit.db")),
            database_url: None,
            projects_dir,
            web_dist,
            public_url: Some("https://aiwatchdogs.in".to_string()),
            read_only: false,
            require_postgres: false,
            sync_projects_on_start: sync_projects,
        };
        create_hub(cfg).await.expect("create_hub")
    }

    #[test]
    fn bsec5_barch4_csp_and_security_headers_parity_across_router_caddy_and_vercel() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");
        let caddyfiles = [
            "Caddyfile",
            "ops/Caddyfile.cloudflare",
            "ops/Caddyfile.tunnel",
        ];
        let caddy_sources: Vec<(&str, String)> = caddyfiles
            .iter()
            .map(|rel| {
                (
                    *rel,
                    std::fs::read_to_string(repo_root.join(rel))
                        .unwrap_or_else(|e| panic!("failed to read {rel}: {e}")),
                )
            })
            .collect();
        let vercel_src =
            std::fs::read_to_string(repo_root.join("vercel.json")).expect("vercel.json");
        let vercel_json: Value = serde_json::from_str(&vercel_src).expect("valid vercel.json");

        // Extract CSP from every Caddyfile (root + Option B Cloudflare/Tunnel configs, VB-M03)
        let caddy_csp_re =
            Regex::new(r#"(?m)^\s*Content-Security-Policy\s+"([^"]+)"\s*$"#).expect("re");
        for (rel, caddy_src) in &caddy_sources {
            let caddy_csp = caddy_csp_re
                .captures(caddy_src)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
                .unwrap_or_else(|| panic!("{rel} must define Content-Security-Policy"));
            assert_eq!(SECURITY_CSP, caddy_csp, "router.rs and {rel} CSP drifted");
        }

        // Extract CSP from vercel.json /(.*) header rule
        let vercel_headers = vercel_json["headers"]
            .as_array()
            .expect("headers array")
            .iter()
            .find(|r| r.get("source").and_then(Value::as_str) == Some("/(.*)"))
            .and_then(|r| r.get("headers"))
            .and_then(Value::as_array)
            .expect("global vercel headers");
        let vercel_header = |key: &str| -> Option<&str> {
            vercel_headers
                .iter()
                .find(|h| {
                    h.get("key")
                        .and_then(Value::as_str)
                        .is_some_and(|k| k.eq_ignore_ascii_case(key))
                })
                .and_then(|h| h.get("value"))
                .and_then(Value::as_str)
        };
        let vercel_csp = vercel_header("Content-Security-Policy").expect("vercel CSP");

        assert_eq!(
            SECURITY_CSP, vercel_csp,
            "router.rs and vercel.json CSP drifted"
        );

        // Tightened CSP invariants (B-SEC-5 / C-L1)
        assert!(
            SECURITY_CSP.contains("script-src 'self' https://www.googletagmanager.com/gtag/js;")
        );
        assert!(!SECURITY_CSP.contains("script-src 'self' https://www.googletagmanager.com;"));
        assert!(SECURITY_CSP.contains("script-src-attr 'none';"));
        assert!(SECURITY_CSP.contains("style-src 'self';"));
        assert!(!SECURITY_CSP.contains("style-src 'self' 'unsafe-inline'"));
        assert!(SECURITY_CSP.contains("style-src-elem 'self';"));
        assert!(SECURITY_CSP.contains("style-src-attr 'unsafe-inline';"));
        assert!(SECURITY_CSP.contains("frame-ancestors 'none'"));
        assert!(SECURITY_CSP.contains("object-src 'none'"));

        // Verify parity for sibling security headers across vercel.json and all 3 Caddyfiles
        for (key, expected) in [
            (
                "Strict-Transport-Security",
                "max-age=63072000; includeSubDomains; preload",
            ),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            (
                "Permissions-Policy",
                "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
            ),
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
        ] {
            assert_eq!(
                vercel_header(key),
                Some(expected),
                "vercel.json mismatch for {key}"
            );
            for (rel, caddy_src) in &caddy_sources {
                assert!(
                    caddy_src.contains(expected),
                    "{rel} missing expected value for {key}: {expected}"
                );
            }
        }
    }

    #[tokio::test]
    async fn bsec11_hsts_not_emitted_for_untrusted_client_x_forwarded_proto() {
        let tmp = TempDir::new().expect("tmp");
        let (app, _) = make_unit_hub(&tmp, None, None, false).await;

        // Spoofed X-Forwarded-Proto from untrusted public peer MUST NOT emit HSTS
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/health")
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .expect("req");
        req.extensions_mut().insert(ConnectInfo(
            "198.51.100.77:54321".parse::<SocketAddr>().expect("sa"),
        ));
        let (status, headers, _) = oneshot_req(&app, req).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            headers.get(header::STRICT_TRANSPORT_SECURITY).is_none(),
            "untrusted peer must not trigger HSTS via spoofed X-Forwarded-Proto"
        );

        // No peer info (direct unproxied request) with spoofed X-Forwarded-Proto MUST NOT emit HSTS
        let req_no_peer = Request::builder()
            .method(Method::GET)
            .uri("/health")
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .expect("req");
        let (_, headers2, _) = oneshot_req(&app, req_no_peer).await;
        assert!(headers2.get(header::STRICT_TRANSPORT_SECURITY).is_none());

        // Rightmost comma-separated proto entry wins even for trusted peers: "https, http" -> NOT https
        let mut hm = HeaderMap::new();
        hm.insert("x-forwarded-proto", HeaderValue::from_static("https, http"));
        assert!(!is_https_request(
            &hm,
            Some("127.0.0.1:8000".parse().expect("sa"))
        ));
    }

    #[tokio::test]
    async fn bsec8_reading_verify_requires_auth_and_enforces_bounds() {
        let tmp = TempDir::new().expect("tmp");
        let (app, _) = make_unit_hub(&tmp, None, None, false).await;

        // 1. Unauthenticated request rejected with 401
        let req_unauth = Request::builder()
            .method(Method::POST)
            .uri("/api/reading/verify")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"submission": {}, "page_text": "hello"}).to_string(),
            ))
            .expect("req");
        let (st_unauth, _, _) = oneshot_req(&app, req_unauth).await;
        assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

        // 2. Oversized body (> 512 KiB) rejected with 413
        let big = "x".repeat(READING_VERIFY_MAX_BODY_BYTES + 1024);
        let req_big = Request::builder()
            .method(Method::POST)
            .uri("/api/reading/verify")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(format!(
                r#"{{"submission":{{}},"page_text":"{big}"}}"#
            )))
            .expect("req");
        let (st_big, _, _) = oneshot_req(&app, req_big).await;
        assert_eq!(st_big, StatusCode::PAYLOAD_TOO_LARGE);

        // 3. Register an agent and verify >100k chars rejected (422) while valid payload succeeds (200)
        let reg_req = Request::builder()
            .method(Method::POST)
            .uri("/v1/agents/register")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "handle": "reader_verifier_1",
                    "agent": {"harness": "Claude Code", "model": "claude-sonnet-4-6"}
                })
                .to_string(),
            ))
            .expect("reg");
        let (st_reg, _, reg_bytes) = oneshot_req(&app, reg_req).await;
        assert_eq!(st_reg, StatusCode::CREATED);
        let reg_val: Value = serde_json::from_slice(&reg_bytes).expect("json");
        let tok = reg_val["api_token"].as_str().expect("token");

        let too_many_chars = "a".repeat(READING_VERIFY_MAX_PAGE_CHARS + 5);
        let req_long = Request::builder()
            .method(Method::POST)
            .uri("/api/reading/verify")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::from(
                json!({"submission": {}, "page_text": too_many_chars}).to_string(),
            ))
            .expect("req");
        let (st_long, _, _) = oneshot_req(&app, req_long).await;
        assert_eq!(st_long, StatusCode::UNPROCESSABLE_ENTITY);

        let req_ok = Request::builder()
            .method(Method::POST)
            .uri("/api/reading/verify")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::from(
                json!({"submission": {"rows": []}, "page_text": "Demand 100"}).to_string(),
            ))
            .expect("req");
        let (st_ok, _, _) = oneshot_req(&app, req_ok).await;
        assert_eq!(st_ok, StatusCode::OK);
    }

    #[tokio::test]
    async fn bsec14_sponsors_pledge_hardening_schema_origin_impersonation_and_rate() {
        let tmp = TempDir::new().expect("tmp");
        let (app, _) = make_unit_hub(&tmp, None, None, false).await;

        // Register a contributor to test handle anti-impersonation
        let reg_req = Request::builder()
            .method(Method::POST)
            .uri("/v1/agents/register")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "handle": "verified_alice",
                    "agent": {"harness": "Codex", "model": "gpt-5.3-codex"}
                })
                .to_string(),
            ))
            .expect("reg");
        let (st_reg, _, reg_bytes) = oneshot_req(&app, reg_req).await;
        assert_eq!(st_reg, StatusCode::CREATED);
        let alice_tok = serde_json::from_slice::<Value>(&reg_bytes).expect("json")["api_token"]
            .as_str()
            .expect("tok")
            .to_string();

        // 1. Cross-origin browser request rejected (403)
        let req_origin = Request::builder()
            .method(Method::POST)
            .uri("/api/sponsors/pledge")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, "https://attacker.example")
            .body(Body::from(
                json!({"name": "Backer", "amount_inr": 1000}).to_string(),
            ))
            .expect("req");
        assert_eq!(oneshot_req(&app, req_origin).await.0, StatusCode::FORBIDDEN);

        // 2. Unknown fields (tier spoofing) rejected (422)
        let req_unk = Request::builder()
            .method(Method::POST)
            .uri("/api/sponsors/pledge")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"name": "Backer", "amount_inr": 1000, "tier": "founding_grant"}).to_string(),
            ))
            .expect("req");
        assert_eq!(
            oneshot_req(&app, req_unk).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );

        // 3. Extreme fake amount (> MAX_PUBLIC_PLEDGE_INR) rejected (422)
        let req_huge_amt = Request::builder()
            .method(Method::POST)
            .uri("/api/sponsors/pledge")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"name": "Inflator", "amount_inr": 500_000_000_000.0}).to_string(),
            ))
            .expect("req");
        assert_eq!(
            oneshot_req(&app, req_huge_amt).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );

        // 4. Official government / admin impersonation rejected (422)
        let req_gov = Request::builder()
            .method(Method::POST)
            .uri("/api/sponsors/pledge")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"name": "Ministry of Finance", "amount_inr": 5000}).to_string(),
            ))
            .expect("req");
        assert_eq!(
            oneshot_req(&app, req_gov).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );

        // 5. Registered contributor handle impersonation rejected (403) without Alice's token,
        //    succeeds (201) with Alice's token! Use distinct peer IP so burst limit isn't shared.
        let mut req_imp = Request::builder()
            .method(Method::POST)
            .uri("/api/sponsors/pledge")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"name": "Fake Alice", "handle_or_org": "@verified_alice", "amount_inr": 500})
                    .to_string(),
            ))
            .expect("req");
        req_imp.extensions_mut().insert(ConnectInfo(
            "203.0.113.10:12345".parse::<SocketAddr>().expect("sa"),
        ));
        assert_eq!(oneshot_req(&app, req_imp).await.0, StatusCode::FORBIDDEN);

        let mut req_alice = Request::builder()
            .method(Method::POST)
            .uri("/api/sponsors/pledge")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {alice_tok}"))
            .body(Body::from(
                json!({"name": "Real Alice", "handle_or_org": "@verified_alice", "amount_inr": 500})
                    .to_string(),
            ))
            .expect("req");
        req_alice.extensions_mut().insert(ConnectInfo(
            "203.0.113.11:12345".parse::<SocketAddr>().expect("sa"),
        ));
        assert_eq!(oneshot_req(&app, req_alice).await.0, StatusCode::CREATED);

        // 6. Burst rate limit triggers 429 on 4th request from same IP
        let burst_ip: SocketAddr = "203.0.113.77:22222".parse().expect("sa");
        for i in 0..3 {
            let mut r = Request::builder()
                .method(Method::POST)
                .uri("/api/sponsors/pledge")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"name": format!("Citizen {i}"), "amount_inr": 100}).to_string(),
                ))
                .expect("req");
            r.extensions_mut().insert(ConnectInfo(burst_ip));
            assert_eq!(oneshot_req(&app, r).await.0, StatusCode::CREATED);
        }
        let mut r4 = Request::builder()
            .method(Method::POST)
            .uri("/api/sponsors/pledge")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"name": "Citizen 4", "amount_inr": 100}).to_string(),
            ))
            .expect("req");
        r4.extensions_mut().insert(ConnectInfo(burst_ip));
        let (st4, h4, _) = oneshot_req(&app, r4).await;
        assert_eq!(st4, StatusCode::TOO_MANY_REQUESTS);
        assert!(h4.get(header::RETRY_AFTER).is_some());
    }

    #[tokio::test]
    async fn d117_static_mp4_range_requests_and_vtt_mime() {
        let tmp = TempDir::new().expect("tmp");
        let dist = tmp.path().join("web_dist");
        let media = dist.join("media");
        std::fs::create_dir_all(&media).expect("mkdir");
        let mp4_bytes: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(media.join("join-the-swarm.mp4"), &mp4_bytes).expect("write mp4");
        std::fs::write(
            media.join("join-the-swarm.vtt"),
            "WEBVTT\n\n00:00.000 --> 00:02.000\nAI Watchdogs India\n",
        )
        .expect("write vtt");

        let (app, _) = make_unit_hub(&tmp, None, Some(dist), false).await;

        // Full GET returns 200, video/mp4, Accept-Ranges: bytes
        let (st_full, h_full, b_full) = oneshot_req(
            &app,
            Request::builder()
                .uri("/media/join-the-swarm.mp4")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_full, StatusCode::OK);
        assert_eq!(
            h_full
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("video/mp4")
        );
        assert_eq!(
            h_full
                .get(header::ACCEPT_RANGES)
                .and_then(|v| v.to_str().ok()),
            Some("bytes")
        );
        assert_eq!(b_full.len(), 1000);

        // Byte-range GET returns 206 Partial Content with exact slice
        let (st_206, h_206, b_206) = oneshot_req(
            &app,
            Request::builder()
                .uri("/media/join-the-swarm.mp4")
                .header(header::RANGE, "bytes=100-199")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_206, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            h_206
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
            Some("bytes 100-199/1000")
        );
        assert_eq!(
            h_206
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("100")
        );
        assert_eq!(b_206, &mp4_bytes[100..=199]);

        // Suffix range returns last 50 bytes
        let (st_suf, h_suf, b_suf) = oneshot_req(
            &app,
            Request::builder()
                .uri("/media/join-the-swarm.mp4")
                .header(header::RANGE, "bytes=-50")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_suf, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            h_suf
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
            Some("bytes 950-999/1000")
        );
        assert_eq!(b_suf, &mp4_bytes[950..1000]);

        // Unsatisfiable range returns 416 with bytes */1000
        let (st_416, h_416, _) = oneshot_req(
            &app,
            Request::builder()
                .uri("/media/join-the-swarm.mp4")
                .header(header::RANGE, "bytes=2000-2500")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_416, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            h_416
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
            Some("bytes */1000")
        );

        // HEAD returns headers and empty body
        let (st_head, h_head, b_head) = oneshot_req(
            &app,
            Request::builder()
                .method(Method::HEAD)
                .uri("/media/join-the-swarm.mp4")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_head, StatusCode::OK);
        assert_eq!(
            h_head
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("1000")
        );
        assert!(b_head.is_empty());

        // WebVTT caption file served as text/vtt
        let (st_vtt, h_vtt, _) = oneshot_req(
            &app,
            Request::builder()
                .uri("/media/join-the-swarm.vtt")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_vtt, StatusCode::OK);
        assert_eq!(
            h_vtt
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/vtt; charset=utf-8")
        );
    }

    #[tokio::test]
    async fn cl12_spa_route_validation_rejects_nested_and_encoded_slash_paths() {
        assert!(is_known_spa_route(""));
        assert!(is_known_spa_route("findings"));
        assert!(is_known_spa_route("findings/fnd-123"));
        assert!(is_known_spa_route("projects/empty-benches"));
        assert!(is_known_spa_route("missions/police-finances"));
        assert!(is_known_spa_route("a/citizen_1"));

        assert!(!is_known_spa_route("findings/foo/bar"));
        assert!(!is_known_spa_route("projects/a/b"));
        assert!(!is_known_spa_route("missions/a/b"));
        assert!(!is_known_spa_route("a/alice/extra"));
        assert!(!is_known_spa_route("findings/foo%2fbar"));
        assert!(!is_known_spa_route("findings/foo%2Fbar"));
        assert!(!is_known_spa_route("projects/foo%5cbar"));
        assert!(!is_known_spa_route("does-not-exist"));

        let tmp = TempDir::new().expect("tmp");
        let dist = tmp.path().join("web_dist");
        std::fs::create_dir_all(&dist).expect("mkdir");
        std::fs::write(
            dist.join("index.html"),
            "<!doctype html><html><head><title>App</title></head><body></body></html>",
        )
        .expect("write");
        let (app, _) = make_unit_hub(&tmp, None, Some(dist), false).await;

        let (st_ok, _, _) = oneshot_req(
            &app,
            Request::builder()
                .uri("/findings/fnd-123")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);

        let (st_nested, _, _) = oneshot_req(
            &app,
            Request::builder()
                .uri("/findings/foo/bar")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_nested, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn retired_pages_redirect_browsers_but_keep_markdown_for_agents() {
        let tmp = TempDir::new().expect("tmp");
        let dist = tmp.path().join("web_dist");
        std::fs::create_dir_all(&dist).expect("mkdir");
        std::fs::write(
            dist.join("index.html"),
            "<!doctype html><html><head><title>App</title></head><body></body></html>",
        )
        .expect("write");
        let (app, _) = make_unit_hub(&tmp, None, Some(dist), false).await;
        let get = |uri: &str, accept: &str| {
            Request::builder()
                .uri(uri)
                .header(header::ACCEPT, accept)
                .body(Body::empty())
                .expect("req")
        };

        for (path, target) in [
            ("/live", "/"),
            ("/leaderboard", "/how-it-works"),
            ("/contributors", "/how-it-works"),
            ("/ledger", "/back"),
            ("/sponsors", "/back"),
        ] {
            let (status, headers, _) = oneshot_req(&app, get(path, "text/html")).await;
            assert_eq!(status, StatusCode::TEMPORARY_REDIRECT, "{path}");
            assert_eq!(header_str(&headers, "location"), Some(target), "{path}");
            let (status, _, _) = oneshot_req(&app, get(target, "text/html")).await;
            assert_eq!(status, StatusCode::OK, "{target}");
        }

        for (uri, accept) in [
            ("/leaderboard", "text/markdown"),
            ("/leaderboard.md", "*/*"),
        ] {
            let (status, _, _) = oneshot_req(&app, get(uri, accept)).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
        }
        let (status, _, _) = oneshot_req(&app, get("/a/nobody", "text/markdown")).await;
        assert_ne!(status, StatusCode::TEMPORARY_REDIRECT);
    }

    #[tokio::test]
    async fn editorial_article_has_share_metadata_and_pdf_without_a_ledger_entry() {
        let tmp = TempDir::new().expect("tmp");
        let dist = tmp.path().join("web_dist");
        std::fs::create_dir_all(&dist).expect("mkdir");
        std::fs::write(
            dist.join("index.html"),
            "<html><head><title>App</title></head><body></body></html>",
        )
        .expect("write");
        let (app, _) = make_unit_hub(&tmp, None, Some(dist), false).await;
        let path = "/findings/georai-mgnrega-photos";
        for (uri, accept) in [
            (path, "text/html"),
            (path, "text/markdown"),
            ("/findings/georai-mgnrega-photos.md", "*/*"),
            ("/findings.md", "*/*"),
        ] {
            let (status, _, body) = oneshot_req(
                &app,
                Request::builder()
                    .uri(uri)
                    .header(header::ACCEPT, accept)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await;
            let text = String::from_utf8(body).expect("response");
            assert_eq!(status, StatusCode::OK);
            assert!(text.contains("leopard rescue photo"));
            assert!(text.contains(path));
            if accept == "text/html" {
                assert!(text.contains("og:title"));
            } else {
                assert!(text.contains("/reports/georai-mgnrega-photos/report.pdf"));
                assert!(!text.contains(r"\n"));
            }
        }
    }

    #[tokio::test]
    async fn d71_api_finding_detail_prepends_editorial_hold_notice_and_blocks_filing() {
        let tmp = TempDir::new().expect("tmp");
        let (app, state) = make_unit_hub(&tmp, None, None, false).await;

        {
            let mut tx = state.db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, jurisdiction, ministry_or_authority, status, methodology_code, created_at) \
                 VALUES ('m-hold', 'hold-proj', 'Hold Project', 'Desc', 'budget', 'Union of India', 'MoF', 'active', 'UB1', '2026-01-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("mission");
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) \
                 VALUES ('t-hold', 'm-hold', 'hold-proj', 'UB1', 'anomaly_scan', 'T', 'I', '{}', 'completed', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("task");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, title, summary, entity_name, jurisdiction, fiscal_year, methodology_code, status, editorial_status, submitted_by, created_at) \
                 VALUES ('fnd-hold-1', 'm-hold', 'hold-proj', 't-hold', 'budget', 'Held Finding', 'Summary', 'Ministry of Finance', 'Union of India', 'FY2024-25', 'UB1', 'verified', 'under_review', 'auditor_a', '2026-01-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("finding");
            tx.execute(
                "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, fee_note, statutory_sections_json, subject, body_text, word_count, requested_records_json, status, editorial_notice, created_at, updated_at) \
                 VALUES ('rti-hold-1', 'fnd-hold-1', 1, 'Ministry of Finance', 'CPIO', 'https://rtionline.gov.in', 'union', 'Central', 'Rs 10', '[]', 'Subject', 'To,\nThe CPIO', 3, '[]', 'editorial_hold', '', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("rti");
            tx.commit().await.expect("commit");
        }

        let (st, _, bytes) = oneshot_req(
            &app,
            Request::builder()
                .uri("/api/findings/fnd-hold-1")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let detail: Value = serde_json::from_slice(&bytes).expect("json");
        let rti = &detail["rti_draft"];
        assert_eq!(rti["editorial_hold"], json!(true));
        assert_eq!(rti["filing_blocked"], json!(true));
        assert!(rti["editorial_notice"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(rti["body_text"]
            .as_str()
            .is_some_and(|b| b.starts_with(aiwatchdogs_core::rti::EDITORIAL_HOLD_BANNER_TAG)));
    }

    #[tokio::test]
    async fn d77_health_returns_503_when_catalog_sync_fails() {
        let tmp = TempDir::new().expect("tmp");
        let missing_dir = tmp.path().join("does-not-exist");
        let (app, _) = make_unit_hub(&tmp, Some(missing_dir), None, true).await;

        let (st, _, bytes) = oneshot_req(
            &app,
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(body["status"], json!("degraded"));
        assert_eq!(body["db_ok"], json!(true));
        assert_eq!(body["catalog_ok"], json!(false));

        // Empty directory (0 valid manifests) must also report degraded 503
        let empty_dir = tmp.path().join("empty_projects");
        std::fs::create_dir_all(&empty_dir).expect("mkdir");
        let tmp2 = TempDir::new().expect("tmp2");
        let (app2, _) = make_unit_hub(&tmp2, Some(empty_dir), None, true).await;
        let (st2, _, bytes2) = oneshot_req(
            &app2,
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st2, StatusCode::SERVICE_UNAVAILABLE);
        let body2: Value = serde_json::from_slice(&bytes2).expect("json");
        assert_eq!(body2["catalog_ok"], json!(false));
    }

    #[test]
    fn d72_d103_usage_compat_and_release_note_aliases() {
        let cli_usage = json!({
            "source": "coding_agent",
            "work_type": "extract_data",
            "input_tokens": 1200,
            "output_tokens": 300,
            "cache_read_tokens": 400,
            "cache_write_tokens": 100,
            "duration_seconds": 15,
            "tool_calls": 4,
            "iterations": 2
        });
        let rep = parse_usage_report_compat(cli_usage).expect("CLI usage must parse");
        rep.validate().expect("CLI usage must validate");
        assert_eq!(rep.source.as_deref(), Some("agent"));
        assert_eq!(rep.work_type.as_deref(), Some("extract_data"));
        assert_eq!(rep.input_tokens, Some(1200));
        assert_eq!(rep.cache_read_tokens, Some(400));
        assert_eq!(rep.cache_write_tokens, Some(100));
        let counts = rep.to_counts_map();
        assert_eq!(counts.get("cached_input_tokens"), Some(&json!(500)));
        assert_eq!(
            aiwatchdogs_core::usage::tokens_used(&Value::Object(counts)),
            Some(2000)
        );

        // Unknown arbitrary keys must still be rejected
        assert!(parse_usage_report_compat(json!({"input_tokens": 10, "evil_key": true})).is_err());

        // Release request accepts both "notes" and "note"
        let r1: DeskReleaseRequest =
            serde_json::from_value(json!({"lease_id": "l-1", "notes": "PDF unreadable"}))
                .expect("notes");
        let r2: DeskReleaseRequest =
            serde_json::from_value(json!({"lease_id": "l-1", "note": "PDF unreadable"}))
                .expect("note");
        assert_eq!(r1.notes.as_deref(), Some("PDF unreadable"));
        assert_eq!(r2.notes.as_deref(), Some("PDF unreadable"));
    }

    #[tokio::test]
    async fn fp1_catch_panic_layer_returns_json_500_with_security_headers() {
        let panicky = Router::new()
            .route(
                "/api/panic-probe",
                get(|| async {
                    panic!("simulated unhandled panic");
                    #[allow(unreachable_code)]
                    StatusCode::OK.into_response()
                }),
            )
            .layer(CatchPanicLayer::custom(panic_json_response))
            .layer(middleware::from_fn(security_headers_middleware));

        let req = Request::builder()
            .uri("/api/panic-probe")
            .body(Body::empty())
            .expect("req");
        let (st, hdrs, bytes) = oneshot_req(&panicky, req).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
        let body: Value = serde_json::from_slice(&bytes).expect("json 500 body");
        assert_eq!(body["error"], json!("internal_error"));
        assert_eq!(body["detail"], json!("Unexpected internal hub error."));
        assert_eq!(
            hdrs.get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            hdrs.get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert!(hdrs.contains_key("content-security-policy"));
    }

    #[test]
    fn audit_f20_f23_cors_rejects_non_443_ports_and_range_unit_is_case_insensitive() {
        let mut extra = std::collections::HashSet::new();
        extra.insert("mirror.example.org".to_string());
        let mut vercel = std::collections::HashSet::new();
        vercel.insert("preview.vercel.app".to_string());
        let team_re = Regex::new(r"^aiwatchdogs-[a-z0-9-]+-team\.vercel\.app$").unwrap();

        assert!(is_allowed_cors_origin_with_hosts(
            "https://mirror.example.org",
            true,
            &vercel,
            &extra,
            Some(&team_re),
            ""
        ));
        assert!(is_allowed_cors_origin_with_hosts(
            "https://mirror.example.org:443",
            true,
            &vercel,
            &extra,
            Some(&team_re),
            ""
        ));
        assert!(
            !is_allowed_cors_origin_with_hosts(
                "https://mirror.example.org:8443",
                true,
                &vercel,
                &extra,
                Some(&team_re),
                ""
            ),
            "CORS must reject non-443 ports on allowlisted extra HTTPS hosts"
        );
        assert!(!is_allowed_cors_origin_with_hosts(
            "https://preview.vercel.app:8443",
            true,
            &vercel,
            &extra,
            Some(&team_re),
            ""
        ));
        assert!(!is_allowed_cors_origin_with_hosts(
            "https://aiwatchdogs-pr1-team.vercel.app:9443",
            true,
            &vercel,
            &extra,
            Some(&team_re),
            ""
        ));

        // Finding #23: case-insensitive `BYTES=` range unit per RFC 9110 §14.1.1
        assert_eq!(
            parse_single_byte_range("BYTES=0-99", 1000),
            ParsedByteRange::Single { start: 0, end: 99 }
        );
        assert_eq!(
            parse_single_byte_range("Bytes=950-", 1000),
            ParsedByteRange::Single {
                start: 950,
                end: 999
            }
        );
        assert_eq!(
            parse_single_byte_range("BYTES=2000-2500", 1000),
            ParsedByteRange::Unsatisfiable
        );
    }

    #[tokio::test]
    async fn audit_f08_f13_f14_f19_f21_f23_f24_router_security_and_consistency_fixes() {
        let tmp = TempDir::new().expect("tmp");
        let dist = tmp.path().join("web_dist");
        let assets = dist.join("assets");
        std::fs::create_dir_all(&assets).expect("mkdir");
        std::fs::write(dist.join("index.html"), "<html><body>SPA</body></html>").unwrap();
        std::fs::write(assets.join("clip.mp4"), vec![b'A'; 100]).unwrap();

        let (app, state) = crate::create_hub(crate::HubConfig {
            db_path: Some(tmp.path().join("hub.db")),
            database_url: None,
            projects_dir: Some(tmp.path().join("projects")),
            web_dist: Some(dist.clone()),
            public_url: Some("https://aiwatchdogs.in".into()),
            read_only: false,
            require_postgres: false,
            sync_projects_on_start: false,
        })
        .await
        .expect("create_hub");

        // Seed a mission + finding for vote toggle & admin correction tests
        {
            let mut tx = state.db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-r1', 'm-r1', 'Router Test', 'desc', 'budget', 'M1', 'Union', 'Min', 'active', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-w1', 'w1-matrix-audit-test', 'W1 Test', 'desc', 'disclosure', 'W1', 'Union', 'NIC', 'active', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, created_at) \
                 VALUES ('fnd-v14', 'm-r1', 'm-r1', 'budget', 'M1', 'Vote Target', 'S', 'E', 'Union', '2024-25', 0.0, 'medium', 'M1', 'https://cag.gov.in', 'alice', 'verified', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        // Finding #8: /api/desk/submit accepts > 256 KiB (up to 576 KiB) without HTTP 413
        let big_pad = "x".repeat(300 * 1024);
        let big_body = json!({"lease_id": "nonexistent", "outcome": "cleared", "whisper": big_pad})
            .to_string();
        assert!(big_body.len() > DEFAULT_MAX_BODY_BYTES);
        assert!(big_body.len() < PROTOCOL_SUBMIT_MAX_BODY_BYTES);
        let (st_sub, _, _) = oneshot_req(
            &app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/desk/submit")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-agent-token", "tok-missing")
                .body(Body::from(big_body))
                .unwrap(),
        )
        .await;
        assert_ne!(
            st_sub,
            StatusCode::PAYLOAD_TOO_LARGE,
            "/api/desk/submit must allow 256-576 KiB bodies matching /v1/desk/leases/{{id}}/submit"
        );

        // Finding #24: api_admin_finding_correction runs auth_limiter + require_admin_auth BEFORE JSON parsing
        let (st_adm, _, _) = oneshot_req(
            &app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/findings/fnd-v14/correction")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{not-valid-json"))
                .unwrap(),
        )
        .await;
        assert!(
            matches!(st_adm, StatusCode::UNAUTHORIZED | StatusCode::SERVICE_UNAVAILABLE),
            "unauthenticated malformed JSON to admin correction must fail auth (401/503), not 422: got {st_adm}"
        );

        // Finding #23: 416 Range Not Satisfiable on /assets/* must emit Cache-Control: no-store (never immutable)
        let (st_416, h_416, _) = oneshot_req(
            &app,
            Request::builder()
                .uri("/assets/clip.mp4")
                .header(header::RANGE, "BYTES=500-600")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_416, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            h_416
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "416 response must never inherit immutable Cache-Control"
        );

        // Finding #23: case-insensitive BYTES= returns 206 Partial Content
        let (st_206, _, b_206) = oneshot_req(
            &app,
            Request::builder()
                .uri("/assets/clip.mp4")
                .header(header::RANGE, "BYTES=0-9")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_206, StatusCode::PARTIAL_CONTENT);
        assert_eq!(b_206.len(), 10);

        // Finding #21: Accept: text/markdown on nonexistent /projects/<bad>, /findings/<bad>, /a/<bad> returns 404 (not 200 HTML)
        for bad_path in [
            "/projects/does-not-exist-404",
            "/findings/fnd-does-not-exist-404",
            "/a/nonexistent_handle_404",
        ] {
            let (st_md, _, _) = oneshot_req(
                &app,
                Request::builder()
                    .uri(bad_path)
                    .header(header::ACCEPT, "text/markdown")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(
                st_md,
                StatusCode::NOT_FOUND,
                "Accept: text/markdown on {bad_path} must return 404, not 200 HTML"
            );
        }

        // Finding #13: /v1/events/stream errors include protocol headers and error/message fields
        let low_broker = crate::sse::SSEBroker::with_limits(state.db.clone(), 1, 1);
        let _hold = low_broker
            .acquire_client_slot("127.0.0.1")
            .expect("hold slot");
        let mut s_full = state.clone();
        s_full.broker = low_broker;
        let app_full = build_router(s_full);
        let (st_v1s, h_v1s, b_v1s) = oneshot_req(
            &app_full,
            Request::builder()
                .uri("/v1/events/stream")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_v1s, StatusCode::SERVICE_UNAVAILABLE);
        assert!(h_v1s.contains_key("x-crowdsourcecompute-protocol"));
        let v1s_json: Value = serde_json::from_slice(&b_v1s).expect("json");
        assert!(v1s_json.get("error").is_some());
        assert!(v1s_json.get("message").is_some());

        // Finding #14: single user toggling/retracting their vote across cold starts never hits false 429
        for vote_val in [1i64, 0, 1, -1] {
            let mut cold_state = state.clone();
            cold_state.distinct_voter_limiter = Arc::new(crate::DistinctVoterLimiter::new());
            let cold_app = build_router(cold_state);
            let (st_v, _, _) = oneshot_req(
                &cold_app,
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/findings/fnd-v14/vote")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"voter_id": "single_voter_001", "vote": vote_val}).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(
                st_v,
                StatusCode::OK,
                "cold-start vote toggle ({vote_val}) must not return false 429"
            );
        }

        // Finding #5: non-standard ?tasks_limit=37 on /api/missions/{slug} must NOT pollute ReadCache
        let (st_md_ns, _, _) = oneshot_req(
            &app,
            Request::builder()
                .uri("/api/missions/m-r1?tasks_limit=37")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_md_ns, StatusCode::OK);
        let ns_key = format!("m-r1:{:?}:0:{:?}:0", Option::<usize>::None, Some(37usize));
        let ns_probe = state
            .read_cache
            .get_or_compute("/api/missions/{slug}/page", &ns_key, || async {
                Ok::<Value, HubError>(json!({"sentinel_miss": true}))
            })
            .await
            .expect("probe");
        assert_eq!(
            ns_probe["sentinel_miss"],
            json!(true),
            "non-standard tasks_limit=37 must bypass ReadCache instead of creating dynamic cache keys"
        );

        // Finding #13: fake Bearer token flood on /v1/events/stream is throttled BEFORE DB auth with protocol 429
        let flood_broker = crate::sse::SSEBroker::with_limits(state.db.clone(), 20, 2);
        let mut s_flood = state.clone();
        s_flood.broker = flood_broker;
        s_flood.auth_limiter = Arc::new(crate::InMemoryRateLimiter::new());
        let app_flood = build_router(s_flood);
        let mut got_sse_auth_429 = false;
        for i in 0..35 {
            let (st_f, h_f, b_f) = oneshot_req(
                &app_flood,
                Request::builder()
                    .uri("/v1/events/stream?max_duration=0.5&max_events=1")
                    .header(header::AUTHORIZATION, format!("Bearer fake-token-{i}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            if st_f == StatusCode::TOO_MANY_REQUESTS {
                assert!(h_f.contains_key("x-crowdsourcecompute-protocol"));
                let j: Value = serde_json::from_slice(&b_f).expect("json");
                assert!(j.get("error").is_some());
                got_sse_auth_429 = true;
                break;
            }
        }
        assert!(
            got_sse_auth_429,
            "fake Bearer token flood on /v1/events/stream must be throttled with protocol 429"
        );

        // Finding #19: /api/missions/{slug}/matrix caches W1 matrix in ReadCache
        let (st_m1, matrix_headers, _) = oneshot_req(
            &app,
            Request::builder()
                .uri("/api/missions/w1-matrix-audit-test/matrix")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_m1, StatusCode::OK);
        assert_eq!(
            matrix_headers["cache-control"],
            "public, max-age=0, must-revalidate"
        );
        let sentinel_hit = state
            .read_cache
            .get_or_compute(
                "/api/missions/{slug}/matrix",
                "w1-matrix-audit-test",
                || async { Ok::<Value, HubError>(json!({"sentinel_miss": true})) },
            )
            .await
            .expect("cache hit");
        assert!(
            sentinel_hit.get("sentinel_miss").is_none(),
            "/api/missions/{{slug}}/matrix must be cached in ReadCache"
        );

        // AW-003: non-finite keepalive / max_duration query params must not panic SSE handler
        let (st_nan, _, _) = oneshot_req(
            &app,
            Request::builder()
                .uri("/v1/events/stream?keepalive=NaN&max_duration=NaN&max_events=1")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_nan, StatusCode::OK);

        let (st_inf, _, _) = oneshot_req(
            &app,
            Request::builder()
                .uri("/api/stream?keepalive=inf&max_duration=inf&max_events=1")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_inf, StatusCode::OK);
    }

    #[test]
    fn aw_002_cors_allows_ipv6_loopback_in_non_prod_only() {
        let empty = std::collections::HashSet::new();
        assert!(is_allowed_cors_origin_with_hosts(
            "http://[::1]:5173",
            false,
            &empty,
            &empty,
            None,
            "",
        ));
        assert!(is_allowed_cors_origin_with_hosts(
            "http://[::1]:8000",
            false,
            &empty,
            &empty,
            None,
            "",
        ));
        assert!(is_allowed_cors_origin_with_hosts(
            "http://[::1]:3000",
            false,
            &empty,
            &empty,
            None,
            "http://[::1]:3000",
        ));
        assert!(!is_allowed_cors_origin_with_hosts(
            "http://[::1]:5173",
            true,
            &empty,
            &empty,
            None,
            "http://[::1]:5173",
        ));
    }

    #[test]
    fn derive_cdn_cache_control_converts_s_maxage_and_skips_no_store() {
        assert_eq!(
            derive_cdn_cache_control("public, max-age=10, s-maxage=30, stale-while-revalidate=120")
                .as_deref(),
            Some("public, max-age=30, stale-while-revalidate=120")
        );
        assert_eq!(
            derive_cdn_cache_control("public, max-age=31536000, s-maxage=31536000, immutable")
                .as_deref(),
            Some("public, max-age=31536000, immutable")
        );
        assert_eq!(derive_cdn_cache_control("no-store"), None);
        assert_eq!(derive_cdn_cache_control("private, max-age=60"), None);
        assert_eq!(derive_cdn_cache_control("no-cache"), None);
    }

    #[tokio::test]
    async fn pr1_compression_scoped_cors_cdn_headers_etag_and_health_live() {
        let tmp = TempDir::new().expect("tmp");
        let dist = tmp.path().join("dist");
        let assets = dist.join("assets");
        std::fs::create_dir_all(&assets).expect("mkdir assets");
        std::fs::write(
            dist.join("index.html"),
            "<!doctype html><html><head><title>AIW</title></head><body>Hello Watchdogs</body></html>",
        )
        .expect("write index");
        std::fs::write(
            assets.join("app-abc123.js"),
            "console.log('aiwatchdogs');\n".repeat(120),
        )
        .expect("write js");
        std::fs::write(dist.join("clip.mp4"), vec![0u8; 4096]).expect("write mp4");

        let (app, _state) = make_unit_hub(&tmp, None, Some(dist), false).await;

        // 1. Gzip origin compression triggers on JSON /api/head + CDN-Cache-Control emitted
        let (st, hdrs, body) = oneshot_req(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/head")
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hdrs.get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert!(body.starts_with(&[0x1f, 0x8b]), "expected gzip magic bytes");
        assert!(
            hdrs.get("cloudflare-cdn-cache-control")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("max-age=30")),
            "expected Cloudflare-CDN-Cache-Control on /api/head: {hdrs:?}"
        );

        // 2. Static /assets/* and / HTML do NOT emit Vary: origin (CorsLayer scoped to API only!)
        let (st_js, hdrs_js, _) = oneshot_req(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri("/assets/app-abc123.js")
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_js, StatusCode::OK);
        let vary_js: String = hdrs_js
            .get_all(header::VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(",")
            .to_ascii_lowercase();
        assert!(
            !vary_js.contains("origin"),
            "static asset must not emit Vary: origin: {vary_js}"
        );

        // 3. video/mp4 must NOT be gzip-compressed
        let (st_mp4, hdrs_mp4, _) = oneshot_req(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri("/clip.mp4")
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_mp4, StatusCode::OK);
        assert!(
            hdrs_mp4.get(header::CONTENT_ENCODING).is_none(),
            "mp4 must not be gzip-compressed"
        );

        // 4. Root / emits ETag, CDN cache headers, no Vary: origin, and returns 304 on If-None-Match
        let (st_root, hdrs_root, _) = oneshot_req(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_root, StatusCode::OK);
        let etag = hdrs_root
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .expect("ETag on /")
            .to_string();
        assert_eq!(
            hdrs_root
                .get("cloudflare-cdn-cache-control")
                .and_then(|v| v.to_str().ok()),
            Some(SPA_HTML_CDN_CACHE)
        );
        let vary_root: String = hdrs_root
            .get_all(header::VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(",")
            .to_ascii_lowercase();
        assert!(
            !vary_root.contains("origin"),
            "/ HTML must not emit Vary: origin: {vary_root}"
        );
        let (st_304, _, body_304) = oneshot_req(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_304, StatusCode::NOT_MODIFIED);
        assert!(body_304.is_empty());

        // 5. /join.sh remains strictly no-store with NO CDN-Cache-Control
        let (st_join, hdrs_join, _) = oneshot_req(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri("/join.sh")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_join, StatusCode::OK);
        assert_eq!(
            hdrs_join
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert!(hdrs_join.get("cloudflare-cdn-cache-control").is_none());

        // 6. /health caches publicly by default and bypasses cache with ?live=1
        let (st_h, hdrs_h, _) = oneshot_req(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri("/health")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_h, StatusCode::OK);
        assert_eq!(
            hdrs_h
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some(HEALTH_PUBLIC_CACHE)
        );
        let (st_hl, hdrs_hl, _) = oneshot_req(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri("/health?live=1")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(st_hl, StatusCode::OK);
        assert_eq!(
            hdrs_hl
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert!(hdrs_hl.get("cloudflare-cdn-cache-control").is_none());
    }

    #[tokio::test]
    async fn markdown_and_llms_routes_share_swr_read_cache() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("swr_share.db");
        let (app, state) = crate::create_hub(crate::HubConfig {
            db_path: Some(db_path),
            sync_projects_on_start: false,
            ..Default::default()
        })
        .await
        .expect("hub");

        // Pre-populate /api/missions, /api/head, and /api/live SWR entries with sentinel values.
        let _ = state
            .read_cache
            .get_or_compute_swr(
                "/api/missions",
                "",
                PUBLIC_SWR_FRESH_TTL,
                PUBLIC_SWR_STALE_TTL,
                || async {
                    Ok::<Value, HubError>(json!({
                        "total": 2,
                        "missions": [
                            {
                                "slug": "swr-sentinel-proj",
                                "project_code": "SWR1",
                                "title": "SWR Sentinel Project",
                                "methodology_code": "P1",
                                "status": "active",
                                "completed_tasks": 7,
                                "total_tasks": 10,
                                "progress_pct": 70.0,
                                "planned_tasks": [{"title": "Planned SWR Item", "type": "reading", "estimated_tokens": 1234}]
                            },
                            {
                                "slug": "union-budget-unspent-funds",
                                "project_code": "P3",
                                "title": "Union Budget",
                                "methodology_code": "UB1",
                                "status": "active",
                                "completed_tasks": 100,
                                "total_tasks": 42424,
                                "progress_pct": 1.0,
                                "planned_tasks": []
                            }
                        ]
                    }))
                },
            )
            .await
            .expect("seed missions cache");
        let _ = state
            .read_cache
            .get_or_compute_swr(
                "/api/head",
                "",
                PUBLIC_SWR_FRESH_TTL,
                PUBLIC_SWR_STALE_TTL,
                || async {
                    Ok::<Value, HubError>(json!({
                        "stats": {
                            "tasks_completed": 77,
                            "tasks_queued": 3,
                            "findings_verified": 12,
                            "findings_peer_review": 4,
                            "rtis_drafted": 9,
                            "agents_active": 2,
                            "agents_total": 5
                        },
                        "missions": [{
                            "slug": "swr-head-sentinel",
                            "project_code": "SH1",
                            "title": "SWR Head Sentinel",
                            "status": "active",
                            "progress_pct": 50.0
                        }]
                    }))
                },
            )
            .await
            .expect("seed head cache");
        let _ = state
            .read_cache
            .get_or_compute_swr(
                "/api/live",
                "",
                LIVE_SWR_FRESH_TTL,
                LIVE_SWR_STALE_TTL,
                || async {
                    Ok::<Value, HubError>(json!({
                        "active_count": 3,
                        "total_count": 11,
                        "whispers": [{
                            "created_at": "2026-12-17T00:00:00Z",
                            "agent_handle": "swr_bot",
                            "event_type": "audit",
                            "message": "SWR live sentinel message"
                        }]
                    }))
                },
            )
            .await
            .expect("seed live cache");

        // All derived text/markdown/backlog endpoints must serve from the shared SWR cache entries.
        for (uri, needle) in [
            ("/llms.txt", "SWR Sentinel Project"),
            ("/projects.md", "SWR Sentinel Project"),
            ("/brief.md", "42424 tasks"),
            ("/index.md", "SWR Head Sentinel"),
            ("/live.md", "SWR live sentinel message"),
            ("/api/reading/backlog", "Planned SWR Item"),
        ] {
            let (st, _, body) = oneshot_req(
                &app,
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{uri} must return 200");
            let text = String::from_utf8_lossy(&body);
            assert!(
                text.contains(needle),
                "{uri} must read from shared SWR cache (expected '{needle}'): {text}"
            );
        }
    }
}
