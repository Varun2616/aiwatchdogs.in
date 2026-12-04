#![forbid(unsafe_code)]
#![recursion_limit = "256"]
//! Native Axum + Tokio Coordinator Hub for AI Watchdogs India.
//!
//! Built on top of `crowdsourcecompute` (`crowdsourcecompute/1.0`) with dual
//! Neon PostgreSQL (`sqlx`) + SQLite WAL (`rusqlite`) storage, 3-of-3 pairwise
//! quorum & Sybil independence, monotonic single-flight read caching, real-time
//! DB-backed SSE streaming, read-only Streamable HTTP MCP, and full compatibility
//! with the existing React frontend (`web/dist`).

pub mod agent_access;
pub mod cache;
pub mod db;
pub mod desk;
pub mod feed;
pub mod protocol;
pub mod quorum;
pub mod releases;
pub mod router;
pub mod sse;
pub mod templates;

use crate::cache::ReadCache;
use crate::db::{redact_database_url, Database, DbError};
use crate::desk::DeskService;
use crate::sse::SSEBroker;
use crate::templates::{normalize_base_url, DEFAULT_PUBLIC_HUB_URL};
use aiwatchdogs_core::safety::{
    compute_client_ip_hash, is_strict_production_env, validate_production_crypto_secrets_opts,
    MIN_CRYPTO_SECRET_LENGTH,
};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use url::Url;

pub const HUB_VERSION: &str = env!("CARGO_PKG_VERSION");

const CANONICAL_HOSTS: &[&str] = &["aiwatchdogs.in", "www.aiwatchdogs.in"];
const LOCAL_DEV_HOSTS: &[&str] = &["localhost", "127.0.0.1", "testserver"];

static SAFE_VERCEL_TEAM_SLUG_RE: OnceLock<Regex> = OnceLock::new();
static SAFE_HOST_PORT_RE: OnceLock<Regex> = OnceLock::new();
static DEFAULT_TRUSTED_PROXY_NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
static CLOUDFLARE_PROXY_NETS: OnceLock<Vec<IpNet>> = OnceLock::new();

fn safe_vercel_team_slug_re() -> &'static Regex {
    SAFE_VERCEL_TEAM_SLUG_RE.get_or_init(|| {
        Regex::new(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$").expect("valid team slug regex")
    })
}

fn safe_host_port_re() -> &'static Regex {
    SAFE_HOST_PORT_RE.get_or_init(|| {
        Regex::new(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?$")
            .expect("valid host:port regex")
    })
}

fn default_trusted_proxy_nets() -> &'static [IpNet] {
    DEFAULT_TRUSTED_PROXY_NETS.get_or_init(|| {
        [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ]
        .into_iter()
        .filter_map(|s| s.parse::<IpNet>().ok())
        .collect()
    })
}

/// Published Cloudflare edge egress ranges (`https://www.cloudflare.com/ips-v4`, `/ips-v6`).
fn cloudflare_proxy_nets() -> &'static [IpNet] {
    CLOUDFLARE_PROXY_NETS.get_or_init(|| {
        let v4 = [
            "173.245.48.0/20",
            "103.21.244.0/22",
            "103.22.200.0/22",
            "103.31.4.0/22",
            "141.101.64.0/18",
            "108.162.192.0/18",
            "190.93.240.0/20",
            "188.114.96.0/20",
            "197.234.240.0/22",
            "198.41.128.0/17",
            "162.158.0.0/15",
            "104.16.0.0/13",
            "104.24.0.0/14",
            "172.64.0.0/13",
            "131.0.72.0/22",
        ];
        let v6 = [
            "2400:cb00::/32",
            "2606:4700::/32",
            "2803:f800::/32",
            "2405:b500::/32",
            "2405:8100::/32",
            "2a06:98c0::/29",
            "2c0f:f248::/32",
        ];
        let mut out = Vec::with_capacity(v4.len() + v6.len());
        for s in v4 {
            if let Ok(net) = s.parse::<Ipv4Net>() {
                out.push(IpNet::V4(net));
            }
        }
        for s in v6 {
            if let Ok(net) = s.parse::<Ipv6Net>() {
                out.push(IpNet::V6(net));
            }
        }
        out
    })
}

/// Structured HTTP error shared by `DeskService`, `protocol`, `agent_access`, and `router`.
#[derive(Debug, Clone)]
pub struct HubError {
    pub status: StatusCode,
    pub error_code: Option<String>,
    pub message: String,
    pub detail: Option<Value>,
    pub headers: Vec<(String, String)>,
}

impl HubError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            error_code: None,
            message: message.into(),
            detail: None,
            headers: Vec::new(),
        }
    }

    pub fn with_code(
        status: StatusCode,
        error_code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            error_code: Some(error_code.into()),
            message: message.into(),
            detail: None,
            headers: Vec::new(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub fn gone(message: impl Into<String>) -> Self {
        Self::new(StatusCode::GONE, message)
    }

    pub fn unprocessable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, message)
    }

    pub fn too_many_requests(message: impl Into<String>, retry_after_secs: i64) -> Self {
        let mut err = Self::new(StatusCode::TOO_MANY_REQUESTS, message);
        err.headers.push((
            "Retry-After".to_string(),
            retry_after_secs.max(1).to_string(),
        ));
        err
    }

    pub fn upgrade_required(message: impl Into<String>, upgrade_header: impl Into<String>) -> Self {
        let mut err = Self::new(StatusCode::UPGRADE_REQUIRED, message);
        err.error_code = Some("upgrade_required".to_string());
        err.headers
            .push(("Upgrade".to_string(), upgrade_header.into()));
        err
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }

    pub fn bad_gateway(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, message)
    }

    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, message)
    }
}

impl std::fmt::Display for HubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status.as_u16(), self.message)
    }
}

impl std::error::Error for HubError {}

impl From<DbError> for HubError {
    fn from(err: DbError) -> Self {
        if err.is_transient_lock() {
            let mut hub_err = Self::service_unavailable(
                "Database is busy with a concurrent update; please retry shortly.",
            );
            hub_err
                .headers
                .push(("Retry-After".to_string(), "2".to_string()));
            return hub_err;
        }
        match err {
            DbError::ReadOnly => {
                Self::forbidden("This is a read-only preview. Use https://aiwatchdogs.in.")
            }
            other => {
                tracing::error!(
                    error = %redact_database_url(&other.to_string()),
                    "Database error in Hub request"
                );
                if is_production_env() {
                    Self::internal("Internal database error.")
                } else {
                    Self::internal(redact_database_url(&other.to_string()))
                }
            }
        }
    }
}

impl IntoResponse for HubError {
    fn into_response(self) -> Response {
        let mut headers = HeaderMap::new();
        for (k, v) in &self.headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.insert(hn, hv);
            }
        }
        let body = match self.detail {
            Some(d) => json!({ "detail": d }),
            None => json!({ "detail": self.message }),
        };
        (self.status, headers, Json(body)).into_response()
    }
}

/// Thread-safe fixed-window in-memory fallback limiter used on read-only preview deployments
/// (e.g. `POST /mcp`) and static-secret authentication endpoints.
pub struct InMemoryRateLimiter {
    /// Key -> `(win_start, win_end, count)` so multi-window callers never wipe longer active windows.
    buckets: Mutex<HashMap<String, (i64, i64, i64)>>,
    max_buckets: usize,
}

type DistinctVoterBuckets = HashMap<(String, String), (i64, HashSet<String>)>;

/// Bounded per-`(ip, resource)` distinct-identity tracker used to stop single-IP vote stuffing
/// while still permitting a single `voter_id` to toggle/retract its own vote cleanly (HC-09).
pub struct DistinctVoterLimiter {
    /// Key `(rate_ip, finding_id_prefix)` -> `(win_end, distinct_voter_ids)`
    buckets: Mutex<DistinctVoterBuckets>,
    max_buckets: usize,
}

impl DistinctVoterLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            max_buckets: 4096,
        }
    }

    /// Returns `Ok(is_new_voter)` when allowed, or `Err(429)` if `max_distinct` distinct
    /// `voter_id`s have already voted on this `(rate_ip, resource_key)` in the current window.
    pub fn check_and_record(
        &self,
        rate_ip: &str,
        resource_key: &str,
        voter_id: &str,
        max_distinct: usize,
        window_seconds: i64,
    ) -> Result<bool, HubError> {
        if is_rate_limit_disabled() {
            return Ok(false);
        }
        let now_sec = chrono::Utc::now().timestamp();
        let win = window_seconds.max(1);
        let win_start = (now_sec / win) * win;
        let win_end = win_start + win;
        let retry_after = (win_end - now_sec).max(1);
        let key = (
            rate_ip.chars().take(80).collect::<String>(),
            resource_key.chars().take(80).collect::<String>(),
        );
        let voter_norm: String = voter_id.chars().take(128).collect();

        let mut map = self.buckets.lock();
        if map.len() >= self.max_buckets && !map.contains_key(&key) {
            map.retain(|_, (end_ts, _)| *end_ts > now_sec);
            if map.len() >= self.max_buckets {
                if let Some(evict_key) = map
                    .iter()
                    .min_by_key(|(_, (end_ts, set))| (*end_ts, set.len()))
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&evict_key);
                }
            }
        }
        let entry = map.entry(key).or_insert_with(|| (win_end, HashSet::new()));
        if entry.0 <= now_sec {
            entry.0 = win_end;
            entry.1.clear();
        }
        if entry.1.contains(&voter_norm) {
            return Ok(false);
        }
        if entry.1.len() >= max_distinct.max(1) {
            return Err(HubError::too_many_requests(
                "Too many distinct voter identities from this network for this finding; please retry later.",
                retry_after,
            ));
        }
        entry.1.insert(voter_norm);
        Ok(true)
    }
}

impl Default for DistinctVoterLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// Return `true` when `AIWATCHDOGS_DISABLE_RATE_LIMIT` is truthy AND the hub is NOT running
/// in a production environment. Never disables rate limits in production.
pub fn is_rate_limit_disabled() -> bool {
    let requested = matches!(
        std::env::var("AIWATCHDOGS_DISABLE_RATE_LIMIT")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    if !requested {
        return false;
    }
    if is_production_env() || is_strict_production_env() {
        static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::warn!(
                "Ignoring AIWATCHDOGS_DISABLE_RATE_LIMIT in production environment; rate limits remain active."
            );
        }
        return false;
    }
    true
}

impl InMemoryRateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            max_buckets: 4096,
        }
    }

    pub fn with_max_buckets(max_buckets: usize) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            max_buckets: max_buckets.max(1),
        }
    }

    pub fn check(
        &self,
        bucket_key: &str,
        limit: i64,
        window_seconds: i64,
        cost: i64,
    ) -> Result<(), HubError> {
        if is_rate_limit_disabled() {
            return Ok(());
        }
        let now_sec = chrono::Utc::now().timestamp();
        let win = window_seconds.max(1);
        let win_start = (now_sec / win) * win;
        let win_end = win_start + win;
        let retry_after = (win_end - now_sec).max(1);
        let charge = cost.max(1);
        let key: String = bucket_key.chars().take(160).collect();

        let new_count = {
            let mut map = self.buckets.lock();
            if map.len() >= self.max_buckets && !map.contains_key(&key) {
                // HC-17: Prune only genuinely expired buckets using each bucket's own `win_end`
                // so short-window callers never wipe active longer-window counters.
                map.retain(|_, (_, end_ts, _)| *end_ts > now_sec);
                if map.len() >= self.max_buckets {
                    // Evict the earliest-expiring / lowest-count bucket instead of arbitrary `keys().next()`.
                    if let Some(evict_key) = map
                        .iter()
                        .min_by_key(|(_, (_, end_ts, count))| (*end_ts, *count))
                        .map(|(k, _)| k.clone())
                    {
                        map.remove(&evict_key);
                    }
                }
            }
            let entry = map.entry(key).or_insert((win_start, win_end, 0));
            if entry.0 == win_start && entry.1 == win_end {
                entry.2 = entry.2.saturating_add(charge);
            } else {
                *entry = (win_start, win_end, charge);
            }
            entry.2
        };

        if new_count > limit {
            return Err(HubError::too_many_requests(
                "Rate limit exceeded; please retry shortly.",
                retry_after,
            ));
        }
        Ok(())
    }
}

impl Default for InMemoryRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// Return `true` when running on Vercel or `AIWATCHDOGS_ENV=prod|production`.
pub fn is_production_env() -> bool {
    aiwatchdogs_core::safety::is_production_env()
}

/// Fail closed at startup in production (including Vercel deployments) when required crypto
/// secrets are missing or `< 16` chars.
pub fn validate_hub_production_secrets(force: bool) -> Result<(), String> {
    if !force && !is_production_env() && !is_strict_production_env() {
        return Ok(());
    }
    validate_production_crypto_secrets_opts(true)?;
    let pepper = std::env::var("AIWATCHDOGS_TOKEN_PEPPER")
        .unwrap_or_default()
        .trim()
        .to_string();
    let ip_secret = std::env::var("AIWATCHDOGS_IP_HASH_SECRET")
        .unwrap_or_default()
        .trim()
        .to_string();
    let vote_salt = std::env::var("AIWATCHDOGS_VOTE_SALT")
        .unwrap_or_default()
        .trim()
        .to_string();
    if vote_salt.is_empty() {
        return Err(
            "Production cryptographic secret validation failed: AIWATCHDOGS_VOTE_SALT is missing."
                .to_string(),
        );
    }
    if vote_salt.len() < MIN_CRYPTO_SECRET_LENGTH {
        return Err(format!(
            "Production cryptographic secret validation failed: AIWATCHDOGS_VOTE_SALT must be at least {MIN_CRYPTO_SECRET_LENGTH} characters."
        ));
    }
    let low = vote_salt.to_ascii_lowercase();
    if low.starts_with("replace-with-")
        || low.contains("replace-with-64-hex-char-")
        || matches!(
            low.as_str(),
            "changeme" | "change-me" | "placeholder" | "example-secret" | "your-secret-here"
        )
    {
        return Err(
            "Production cryptographic secret validation failed: AIWATCHDOGS_VOTE_SALT uses a placeholder template value and must be replaced with a real secret."
                .to_string(),
        );
    }
    if vote_salt == pepper {
        return Err(
            "Production cryptographic secret validation failed: AIWATCHDOGS_VOTE_SALT and AIWATCHDOGS_TOKEN_PEPPER must be distinct."
                .to_string(),
        );
    }
    if vote_salt == ip_secret {
        return Err(
            "Production cryptographic secret validation failed: AIWATCHDOGS_VOTE_SALT and AIWATCHDOGS_IP_HASH_SECRET must be distinct."
                .to_string(),
        );
    }
    Ok(())
}

/// Return `true` iff `CRON_SECRET` or `AIWATCHDOGS_RELEASES_SECRET` is configured with `>= 16` chars.
pub fn is_release_watch_configured() -> bool {
    ["CRON_SECRET", "AIWATCHDOGS_RELEASES_SECRET"]
        .into_iter()
        .any(|var| std::env::var(var).unwrap_or_default().trim().len() >= MIN_CRYPTO_SECRET_LENGTH)
}

fn extract_hostname(raw: &str) -> Option<String> {
    let cleaned = raw.trim().to_ascii_lowercase();
    if cleaned.is_empty() {
        return None;
    }
    let host = if cleaned.contains("://") {
        Url::parse(&cleaned)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))?
    } else {
        cleaned
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
    };
    if host.is_empty() || host.len() > 255 || !safe_host_port_re().is_match(&host) {
        return None;
    }
    Some(host)
}

pub(crate) fn extra_allowed_hosts() -> HashSet<String> {
    std::env::var("AIWATCHDOGS_ALLOWED_HOSTS")
        .unwrap_or_default()
        .split(',')
        .filter_map(extract_hostname)
        .collect()
}

pub(crate) fn configured_vercel_hosts() -> HashSet<String> {
    [
        "VERCEL_URL",
        "VERCEL_BRANCH_URL",
        "VERCEL_PROJECT_PRODUCTION_URL",
    ]
    .into_iter()
    .filter_map(|k| extract_hostname(&std::env::var(k).unwrap_or_default()))
    .collect()
}

pub(crate) fn vercel_team_host_re() -> Option<Regex> {
    let team_slug = std::env::var("AIWATCHDOGS_VERCEL_TEAM_SLUG")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if team_slug.is_empty() || !safe_vercel_team_slug_re().is_match(&team_slug) {
        return None;
    }
    let escaped = regex::escape(&team_slug);
    Regex::new(&format!(r"^aiwatchdogs-[a-z0-9-]+-{escaped}\.vercel\.app$")).ok()
}

fn is_vercel_runtime() -> bool {
    env_truthy("VERCEL")
}

fn split_host_and_port(cleaned: &str) -> Option<(&str, Option<u16>)> {
    if let Some((host, port_str)) = cleaned.split_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        Some((host, Some(port)))
    } else {
        Some((cleaned, None))
    }
}

fn is_trusted_host_with_flags(host_header: &str, allow_local_dev: bool) -> bool {
    let cleaned = host_header.trim().to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.len() > 255 || !safe_host_port_re().is_match(&cleaned) {
        return false;
    }
    let Some((hostname, port_opt)) = split_host_and_port(&cleaned) else {
        return false;
    };
    if LOCAL_DEV_HOSTS.contains(&hostname) {
        return allow_local_dev;
    }
    // HC-04: Non-local trusted hosts must not accept arbitrary non-standard ports (prevents
    // Host: aiwatchdogs.in:10001..10512 origin poisoning and ReadCache cardinality attacks).
    if let Some(port) = port_opt {
        if port != 80 && port != 443 {
            return false;
        }
    }
    if CANONICAL_HOSTS.contains(&hostname) {
        return true;
    }
    if configured_vercel_hosts().contains(hostname) {
        return true;
    }
    if extra_allowed_hosts().contains(hostname) {
        return true;
    }
    if let Some(re) = vercel_team_host_re() {
        if re.is_match(hostname) {
            return true;
        }
    }
    false
}

fn is_trusted_host(host_header: &str) -> bool {
    // HC-04: Never trust localhost/127.0.0.1/testserver in production (Vercel or self-hosted prod).
    let allow_local_dev = !is_vercel_runtime()
        && !is_production_env()
        && !is_strict_production_env()
        && !env_truthy("AIWATCHDOGS_REQUIRE_POSTGRES");
    is_trusted_host_with_flags(host_header, allow_local_dev)
}

fn normalize_ip(raw: &str) -> Option<IpAddr> {
    let parsed = raw.trim().parse::<IpAddr>().ok()?;
    match parsed {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => Some(IpAddr::V4(v4)),
            None => Some(IpAddr::V6(v6)),
        },
        IpAddr::V4(v4) => Some(IpAddr::V4(v4)),
    }
}

pub(crate) fn is_trusted_proxy_peer(peer_host: Option<&str>) -> bool {
    let raw_peer = peer_host.unwrap_or("").trim();
    if raw_peer.is_empty() {
        return false;
    }
    let configured = std::env::var("AIWATCHDOGS_TRUSTED_PROXY_IPS")
        .unwrap_or_default()
        .trim()
        .to_string();
    if !configured.is_empty() {
        let Some(peer_ip) = normalize_ip(raw_peer) else {
            return false;
        };
        for entry in configured.split(',') {
            let tok = entry.trim();
            if tok.is_empty() {
                continue;
            }
            if tok.contains('/') {
                if let Ok(net) = tok.parse::<IpNet>() {
                    if net.contains(&peer_ip) {
                        return true;
                    }
                }
            } else if let Some(target_ip) = normalize_ip(tok) {
                if peer_ip == target_ip {
                    return true;
                }
            }
        }
        return false;
    }
    if raw_peer.eq_ignore_ascii_case("testclient") {
        return true;
    }
    let Some(peer_ip) = normalize_ip(raw_peer) else {
        return false;
    };
    default_trusted_proxy_nets()
        .iter()
        .any(|net| net.contains(&peer_ip))
}

fn is_cloudflare_peer(peer_host: Option<&str>) -> bool {
    let Some(peer_ip) = peer_host.and_then(normalize_ip) else {
        return false;
    };
    cloudflare_proxy_nets()
        .iter()
        .any(|net| net.contains(&peer_ip))
}

pub(crate) fn is_trusted_cloudflare_peer(peer_host: Option<&str>) -> bool {
    is_trusted_proxy_peer(peer_host) || is_cloudflare_peer(peer_host)
}

/// Read the rightmost non-empty UTF-8 occurrence of a possibly-repeated header line (HC-02).
fn last_header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(name)
        .iter()
        .rev()
        .find_map(|v| v.to_str().ok().map(str::trim).filter(|s| !s.is_empty()))
}

/// Return `true` iff the direct TCP peer (or Vercel edge runtime) is authorized to supply
/// `X-Forwarded-Proto` for HSTS emission and public URL scheme resolution.
pub fn is_trusted_forwarded_proto_peer(peer: Option<SocketAddr>) -> bool {
    if is_vercel_runtime() {
        return true;
    }
    let peer_str = peer.map(|s| s.ip().to_string());
    let peer_ref = peer_str.as_deref();
    (env_truthy("AIWATCHDOGS_TRUST_PROXY") && is_trusted_proxy_peer(peer_ref))
        || (env_truthy("AIWATCHDOGS_TRUST_CLOUDFLARE") && is_trusted_cloudflare_peer(peer_ref))
}

/// Return `true` iff the incoming request arrived over HTTPS according to Vercel edge runtime
/// or an `X-Forwarded-Proto` header from a verified trusted proxy / Cloudflare peer.
pub fn is_https_request(headers: &HeaderMap, peer: Option<SocketAddr>) -> bool {
    if is_vercel_runtime() {
        return true;
    }
    if !is_trusted_forwarded_proto_peer(peer) {
        return false;
    }
    last_header_value(headers, "x-forwarded-proto")
        .and_then(|s| s.split(',').next_back())
        .map(|s| s.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

fn parse_proxy_client_ip(raw_header: &str, take_last: bool) -> Option<String> {
    let parts: Vec<&str> = raw_header
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return None;
    }
    let mut cand: String = (if take_last {
        parts[parts.len() - 1]
    } else {
        parts[0]
    })
    .chars()
    .take(64)
    .collect();
    cand = cand.trim().to_string();
    if cand.starts_with('[') {
        if let Some(close) = cand.find(']') {
            cand = cand[1..close].to_string();
        }
    } else if cand.matches(':').count() == 1 && cand.contains('.') {
        if let Some((host, _)) = cand.split_once(':') {
            cand = host.to_string();
        }
    }
    let ip = normalize_ip(&cand)?;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    Some(ip.to_string())
}

fn env_truthy(var: &str) -> bool {
    matches!(
        std::env::var(var)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    )
}

/// Configuration for bootstrapping the native Hub.
#[derive(Debug, Clone)]
pub struct HubConfig {
    pub db_path: Option<PathBuf>,
    pub database_url: Option<String>,
    pub projects_dir: Option<PathBuf>,
    pub web_dist: Option<PathBuf>,
    pub public_url: Option<String>,
    pub read_only: bool,
    pub require_postgres: bool,
    pub sync_projects_on_start: bool,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            db_path: None,
            database_url: None,
            projects_dir: None,
            web_dist: None,
            public_url: None,
            read_only: db::is_read_only_deployment(),
            require_postgres: db::is_postgres_required(),
            sync_projects_on_start: true,
        }
    }
}

/// Health snapshot of startup / background project catalog synchronization (D-77).
#[derive(Debug, Clone)]
pub struct CatalogSyncState {
    pub sync_expected: bool,
    pub ok: bool,
    pub synced_count: u64,
    pub last_error: Option<String>,
}

impl Default for CatalogSyncState {
    fn default() -> Self {
        Self {
            sync_expected: false,
            ok: true,
            synced_count: 0,
            last_error: None,
        }
    }
}

/// Shared application state cloned cheaply across Axum handlers.
#[derive(Clone)]
pub struct HubState {
    pub db: Database,
    pub broker: SSEBroker,
    pub desk: Arc<DeskService>,
    pub read_cache: Arc<ReadCache>,
    pub ro_mcp_limiter: Arc<InMemoryRateLimiter>,
    pub auth_limiter: Arc<InMemoryRateLimiter>,
    pub distinct_voter_limiter: Arc<DistinctVoterLimiter>,
    pub catalog_sync: Arc<Mutex<CatalogSyncState>>,
    pub projects_dir: PathBuf,
    pub web_dist: PathBuf,
    pub canonical_web_dist: Option<PathBuf>,
    pub public_url: Option<String>,
    pub read_only: bool,
    pub enable_docs: bool,
}

impl HubState {
    /// Snapshot the current project catalog synchronization health.
    pub fn catalog_health(&self) -> CatalogSyncState {
        self.catalog_sync.lock().clone()
    }

    /// Resolve a strictly validated public origin for `/join.sh`, `/join.txt`, Atom feeds,
    /// Markdown links, and SPA canonical tags. Never interpolates untrusted `Host` headers
    /// or untrusted `X-Forwarded-Proto` headers.
    pub fn resolve_public_url(&self, headers: &HeaderMap) -> String {
        self.resolve_public_url_with_peer(headers, None)
    }

    /// Resolve a strictly validated public origin, honoring `X-Forwarded-Proto` only when the
    /// direct peer is a verified trusted proxy (or running on Vercel).
    pub fn resolve_public_url_with_peer(
        &self,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
    ) -> String {
        if let Some(ref configured) = self.public_url {
            let trimmed = configured.trim();
            if !trimmed.is_empty() {
                return normalize_base_url(trimmed);
            }
        }
        let env_url = std::env::var("AIWATCHDOGS_PUBLIC_URL")
            .unwrap_or_default()
            .trim()
            .to_string();
        if !env_url.is_empty() {
            return normalize_base_url(&env_url);
        }

        let is_vercel = is_vercel_runtime();
        let mut candidates: Vec<String> = Vec::new();
        if let Some(host) = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            candidates.push(host.to_string());
        }
        if is_trusted_forwarded_proto_peer(peer) {
            if let Some(fwd) = last_header_value(headers, "x-forwarded-host") {
                if let Some(last) = fwd.split(',').map(str::trim).rfind(|s| !s.is_empty()) {
                    candidates.push(last.to_string());
                }
            }
        }

        let chosen = candidates
            .into_iter()
            .find(|c| is_trusted_host(c))
            .map(|c| c.to_ascii_lowercase());
        let Some(chosen_host) = chosen else {
            return DEFAULT_PUBLIC_HUB_URL.to_string();
        };

        let hostname = chosen_host.split(':').next().unwrap_or("");
        let is_local = LOCAL_DEV_HOSTS.contains(&hostname);
        let effective_host = if is_local {
            chosen_host.as_str()
        } else {
            // Strip `:80`/`:443` from non-local trusted hosts so `Host: aiwatchdogs.in:80`
            // never produces `https://aiwatchdogs.in:80` or splits cache keys.
            hostname
        };
        let team_match = vercel_team_host_re().is_some_and(|re| re.is_match(hostname));
        let scheme = if is_vercel
            || CANONICAL_HOSTS.contains(&hostname)
            || configured_vercel_hosts().contains(hostname)
            || team_match
            || is_https_request(headers, peer)
        {
            "https"
        } else {
            "http"
        };
        normalize_base_url(&format!("{scheme}://{effective_host}"))
    }

    /// Extract a trusted client IP for rate limiting, Sybil identity hashing, and SSE slot caps.
    ///
    /// - Under `VERCEL`: reads the rightmost IP from `x-vercel-forwarded-for`. When
    ///   `AIWATCHDOGS_TRUST_CLOUDFLARE=1`, `CF-Connecting-IP` is trusted ONLY if that rightmost
    ///   `x-vercel-forwarded-for` IP belongs to `cloudflare_proxy_nets()` (blocking direct
    ///   `*.vercel.app` callers from spoofing `CF-Connecting-IP`).
    /// - Outside `VERCEL`: `CF-Connecting-IP` is trusted ONLY when `AIWATCHDOGS_TRUST_CLOUDFLARE=1`
    ///   AND the direct TCP peer matches a trusted proxy OR Cloudflare CIDR ranges; `X-Real-IP` is
    ///   trusted ONLY when `AIWATCHDOGS_TRUST_PROXY=1` AND the direct peer is trusted.
    pub fn extract_client_ip(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
        extract_client_ip_with_flags(
            headers,
            peer,
            is_vercel_runtime(),
            env_truthy("AIWATCHDOGS_TRUST_CLOUDFLARE"),
            env_truthy("AIWATCHDOGS_TRUST_PROXY"),
        )
    }

    /// Compute the salted hash stored in DB rate-limit buckets (never the raw client IP).
    pub fn rate_key_ip(&self, client_ip: &str) -> String {
        match compute_client_ip_hash(client_ip) {
            Ok(h) if !h.is_empty() => h,
            _ => "local".to_string(),
        }
    }
}

/// Resolve the default `projects/` directory (env override -> repo root -> cwd).
pub fn resolve_projects_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_dir) = std::env::var("AIWATCHDOGS_PROJECTS_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    aiwatchdogs_projects::default_projects_dir()
}

/// Resolve the built frontend `web/dist` directory.
pub fn resolve_web_dist(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_dir) = std::env::var("AIWATCHDOGS_WEB_DIST") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let manifest_dist = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("web")
        .join("dist");
    if manifest_dist.is_dir() {
        return manifest_dist;
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("web")
        .join("dist")
}

/// Initialize database, broker, desk, cache, project sync, and complete Axum `Router`.
pub async fn create_hub(config: HubConfig) -> Result<(Router, HubState), HubError> {
    validate_hub_production_secrets(false).map_err(HubError::internal)?;
    if !is_release_watch_configured() {
        if is_production_env() {
            tracing::error!(
                "Release watcher cron auth is not configured in production (CRON_SECRET / AIWATCHDOGS_RELEASES_SECRET missing or < 16 chars); scheduled POST /api/releases/scan will fail with HTTP 503."
            );
        } else {
            tracing::warn!(
                "Release watcher cron auth is not configured (CRON_SECRET / AIWATCHDOGS_RELEASES_SECRET missing or < 16 chars); POST /api/releases/scan will return HTTP 503."
            );
        }
    }

    let db = Database::open(
        config.db_path.as_deref(),
        config.database_url.as_deref(),
        config.read_only,
        config.require_postgres,
    )
    .await?;
    let broker = SSEBroker::new(db.clone());

    let projects_dir = resolve_projects_dir(config.projects_dir.as_deref());
    let web_dist = resolve_web_dist(config.web_dist.as_deref());

    let desk = Arc::new(DeskService::new(
        db.clone(),
        broker.clone(),
        projects_dir.clone(),
    ));

    let catalog_sync = Arc::new(Mutex::new(CatalogSyncState {
        sync_expected: config.sync_projects_on_start && !config.read_only,
        ok: !(config.sync_projects_on_start && !config.read_only),
        synced_count: 0,
        last_error: None,
    }));

    if config.sync_projects_on_start && !config.read_only {
        if !projects_dir.is_dir() {
            let err_msg = format!(
                "Project catalog directory is missing or unreadable: {}",
                projects_dir.display()
            );
            tracing::error!(projects_dir = %projects_dir.display(), "{err_msg}");
            desk.record_catalog_sync_error(&err_msg);
            let mut st = catalog_sync.lock();
            st.ok = false;
            st.synced_count = 0;
            st.last_error = Some(err_msg);
        } else {
            let on_vercel = is_vercel_runtime();
            let existing_mission_count = db
                .read()
                .await
                .query_opt(
                    "SELECT COUNT(*) AS c FROM missions WHERE is_community_project = 1 AND status != 'archived'",
                    &[],
                )
                .await
                .ok()
                .flatten()
                .map(|r| r.get_i64("c").max(0) as u64)
                .unwrap_or(0);

            if on_vercel && existing_mission_count > 0 {
                // Hydrate lightweight headers immediately so Vercel's container binds port 80 in <300ms,
                // while checking/syncing any manifest delta in the background.
                let hydrated = desk.hydrate_project_headers(&projects_dir);
                {
                    let mut st = catalog_sync.lock();
                    st.ok = true;
                    st.synced_count = existing_mission_count;
                    st.last_error = None;
                }
                tracing::info!(
                    projects_dir = %projects_dir.display(),
                    hydrated,
                    "Hydrated project headers for fast Vercel cold start; spawning background catalog sync"
                );
                let bg_desk = Arc::clone(&desk);
                let bg_dir = projects_dir.clone();
                let bg_sync = Arc::clone(&catalog_sync);
                tokio::spawn(async move {
                    match bg_desk.sync_projects_from_dir(&bg_dir).await {
                        Ok(summary) => {
                            let synced = summary
                                .get("synced")
                                .or_else(|| summary.get("projects_synced"))
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            let mut st = bg_sync.lock();
                            if synced > 0 {
                                st.synced_count = synced;
                                st.ok = true;
                                st.last_error = None;
                            }
                            tracing::info!(summary = %summary, "Background project catalog sync finished");
                        }
                        Err(e) => {
                            let mut st = bg_sync.lock();
                            st.last_error = Some(e.to_string());
                            if st.synced_count == 0 {
                                st.ok = false;
                            }
                            tracing::warn!(error = %e, "Background project catalog sync failed");
                        }
                    }
                });
            } else {
                match desk.sync_projects_from_dir(&projects_dir).await {
                    Ok(summary) => {
                        let synced = summary
                            .get("synced")
                            .or_else(|| summary.get("projects_synced"))
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let db_count = db
                            .read()
                            .await
                            .query_opt(
                                "SELECT COUNT(*) AS c FROM missions WHERE is_community_project = 1 AND status != 'archived'",
                                &[],
                            )
                            .await
                            .ok()
                            .flatten()
                            .map(|r| r.get_i64("c").max(0) as u64)
                            .unwrap_or(0);
                        let total_loaded = synced.max(db_count);
                        let mut st = catalog_sync.lock();
                        if total_loaded == 0 {
                            let msg = format!(
                                "Project catalog sync loaded 0 valid projects from {}.",
                                projects_dir.display()
                            );
                            tracing::error!(projects_dir = %projects_dir.display(), "{msg}");
                            st.ok = false;
                            st.synced_count = 0;
                            st.last_error = Some(msg);
                        } else {
                            st.ok = true;
                            st.synced_count = total_loaded;
                            st.last_error = None;
                            tracing::info!(
                                projects_dir = %projects_dir.display(),
                                synced,
                                total_loaded,
                                "Synced project catalog into Hub database"
                            );
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        tracing::error!(
                            projects_dir = %projects_dir.display(),
                            error = %msg,
                            "Project catalog sync failed during startup"
                        );
                        let mut st = catalog_sync.lock();
                        st.ok = false;
                        st.synced_count = 0;
                        st.last_error = Some(msg);
                    }
                }
            }
        }
    }

    let read_cache = Arc::new(ReadCache::new(db.write_generation_arc(), None));
    let ro_mcp_limiter = Arc::new(InMemoryRateLimiter::new());
    let auth_limiter = Arc::new(InMemoryRateLimiter::new());
    let distinct_voter_limiter = Arc::new(DistinctVoterLimiter::new());
    let canonical_web_dist = std::fs::canonicalize(&web_dist).ok();

    let enable_docs = !is_production_env()
        || std::env::var("AIWATCHDOGS_ENABLE_DOCS")
            .unwrap_or_default()
            .trim()
            == "1";

    let state = HubState {
        db,
        broker,
        desk,
        read_cache,
        ro_mcp_limiter,
        auth_limiter,
        distinct_voter_limiter,
        catalog_sync,
        projects_dir,
        web_dist,
        canonical_web_dist,
        public_url: config.public_url,
        read_only: config.read_only,
        enable_docs,
    };

    let app = router::build_router(state.clone());
    Ok((app, state))
}

pub(crate) fn extract_client_ip_with_flags(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    is_vercel: bool,
    trust_cf: bool,
    trust_proxy: bool,
) -> String {
    let peer_str = peer.map(|s| s.ip().to_string());
    let peer_ref = peer_str.as_deref();

    if is_vercel {
        let vercel_ip = last_header_value(headers, "x-vercel-forwarded-for")
            .and_then(|v| parse_proxy_client_ip(v, true));
        if trust_cf && is_cloudflare_peer(vercel_ip.as_deref()) {
            if let Some(cf) = last_header_value(headers, "cf-connecting-ip")
                .and_then(|v| parse_proxy_client_ip(v, true))
            {
                return cf;
            }
        }
        if let Some(vip) = vercel_ip {
            return vip;
        }
    } else if trust_cf && is_trusted_cloudflare_peer(peer_ref) {
        if let Some(cf) = last_header_value(headers, "cf-connecting-ip")
            .and_then(|v| parse_proxy_client_ip(v, true))
        {
            return cf;
        }
    }

    if trust_proxy && is_trusted_proxy_peer(peer_ref) {
        if let Some(real_ip) =
            last_header_value(headers, "x-real-ip").and_then(|v| parse_proxy_client_ip(v, true))
        {
            return real_ip;
        }
    }

    if let Some(p) = peer_str {
        return p.chars().take(64).collect();
    }
    "127.0.0.1".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn hc02_io01_vercel_cloudflare_spoofing_and_multi_header_rightmost() {
        let vercel_peer: SocketAddr = "10.0.0.5:44321".parse().unwrap();

        // 1. Direct *.vercel.app caller forging CF-Connecting-IP (non-Cloudflare x-vercel-forwarded-for)
        let mut spoofed = HeaderMap::new();
        spoofed.insert(
            "x-vercel-forwarded-for",
            HeaderValue::from_static("198.51.100.42"),
        );
        spoofed.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.99"));
        assert_eq!(
            extract_client_ip_with_flags(&spoofed, Some(vercel_peer), true, true, false),
            "198.51.100.42",
            "direct *.vercel.app request must NOT trust forged CF-Connecting-IP"
        );

        // 2. Genuine Cloudflare-proxied request (Cloudflare CIDR in x-vercel-forwarded-for)
        let mut cf_proxied = HeaderMap::new();
        cf_proxied.insert(
            "x-vercel-forwarded-for",
            HeaderValue::from_static("173.245.48.10"),
        );
        cf_proxied.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.77"));
        assert_eq!(
            extract_client_ip_with_flags(&cf_proxied, Some(vercel_peer), true, true, false),
            "203.0.113.77",
            "Cloudflare-proxied Vercel request must resolve CF-Connecting-IP"
        );

        // 3. Duplicate header lines: must read RIGHTMOST header, never client-spoofed first header
        let mut dup = HeaderMap::new();
        dup.append(
            "x-vercel-forwarded-for",
            HeaderValue::from_static("198.51.100.1"),
        );
        dup.append(
            "x-vercel-forwarded-for",
            HeaderValue::from_static("203.0.113.55"),
        );
        assert_eq!(
            extract_client_ip_with_flags(&dup, Some(vercel_peer), true, false, false),
            "203.0.113.55",
            "duplicate x-vercel-forwarded-for lines must take rightmost header"
        );
    }

    #[test]
    fn hc04_trusted_host_rejects_arbitrary_ports_and_prod_localhost() {
        assert!(is_trusted_host_with_flags("aiwatchdogs.in", false));
        assert!(is_trusted_host_with_flags("aiwatchdogs.in:443", false));
        assert!(!is_trusted_host_with_flags("aiwatchdogs.in:12345", false));
        assert!(!is_trusted_host_with_flags("aiwatchdogs.in:0", false));
        assert!(!is_trusted_host_with_flags("localhost:8000", false));
        assert!(is_trusted_host_with_flags("localhost:8000", true));
    }

    #[test]
    fn hc17_in_memory_rate_limiter_preserves_long_window_and_evicts_oldest() {
        let limiter = InMemoryRateLimiter::with_max_buckets(3);
        // Active 1-hour bucket that reaches limit (2/2)
        limiter.check("long_key", 2, 3600, 1).expect("1/2");
        limiter.check("long_key", 2, 3600, 1).expect("2/2");
        assert!(limiter.check("long_key", 2, 3600, 1).is_err());

        // Add two 10s-window buckets, then a third: eviction must remove an earliest-expiring
        // 10s bucket, NEVER the active 3600s `long_key`!
        limiter.check("short_a", 5, 10, 1).expect("short_a");
        limiter.check("short_b", 5, 10, 1).expect("short_b");
        limiter.check("short_c", 5, 10, 1).expect("short_c");

        assert!(
            limiter.check("long_key", 2, 3600, 1).is_err(),
            "short-window pressure must never evict active longer-window throttled bucket"
        );
    }
}
