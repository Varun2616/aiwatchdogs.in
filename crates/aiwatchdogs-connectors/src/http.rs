//! SSRF-safe, DNS-pinned, compression-bomb-immune, Slow-Loris-hardened HTTP fetcher,
//! RFC 9309 `robots.txt` parser, and per-host polite rate limiter.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::error::Error as StdError;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, NaiveDateTime, Utc};
use flate2::read::MultiGzDecoder;
use futures_util::StreamExt;
use parking_lot::Mutex;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{
    HeaderMap, HeaderValue, ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, LOCATION, RETRY_AFTER, USER_AGENT as USER_AGENT_HEADER,
};
use url::{Host, Url};

use aiwatchdogs_core::safety::{compute_sha256, is_public_ip, validate_safe_http_url_opts};

use crate::decompress::{decompress_gzip_bounded, DEFAULT_MAX_COMPRESSION_RATIO};
use crate::formats::is_access_denied_block_page;
use crate::ConnectorError;

/// Identifies the project honestly. Bare domain contact avoids WAFs (e.g. indiabudget.gov.in)
/// that reject `https://` embedded inside User-Agent strings.
pub const USER_AGENT: &str =
    "AIWatchdogs-India-OpenAudit/0.1 (aiwatchdogs.in; lawful-public-audit)";

/// Default maximum remote download size (100 MiB).
pub const DEFAULT_MAX_DOWNLOAD_BYTES: usize = 100 * 1024 * 1024;
/// Default maximum manual redirect hops validated per fetch.
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
/// Default per-request / total timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: f64 = 60.0;
/// Maximum allowed `robots.txt` body size (512 KiB).
pub const MAX_ROBOTS_BYTES: usize = 512 * 1024;
/// Default polite spacing interval (seconds) when `strict-polite-1rps` applies.
pub const DEFAULT_POLITE_INTERVAL_SECS: f64 = 1.0;
/// Maximum allowed `Crawl-delay` or `Request-rate` spacing honored from `robots.txt` (seconds).
pub const MAX_CRAWL_DELAY_SECONDS: f64 = 30.0;

const CAPTCHA_MARKERS: &[&str] = &[
    "recaptcha",
    "hcaptcha",
    "cf-turnstile",
    "verify you are human",
    "enter captcha",
    "captcha image",
];

const REDIRECT_STATUSES: &[u16] = &[301, 302, 303, 307, 308];
const RETRYABLE_STATUSES: &[u16] = &[429, 500, 502, 503, 504];

/// Maximum TCP connect timeout applied per hop (capped to `hop_timeout.min(15s)`).
const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum `Retry-After` delta-seconds parsed before deadline capping (24 hours).
const MAX_RETRY_AFTER_SECS: u64 = 24 * 60 * 60;
/// TTL for DNS-pinned entries in the pooled validating resolver.
const DNS_PIN_TTL: Duration = Duration::from_secs(30);
/// Maximum number of host entries held in each pooled resolver's pin table.
const DNS_PIN_MAX_ENTRIES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RateLimitEntry {
    /// Timestamp when the most recently scheduled request for this host is permitted to fire.
    last_slot: Instant,
    /// Expiry instant (`last_slot + min_interval`) while the host remains within active cooldown.
    cooldown_until: Instant,
}

static RATE_LIMIT_MAP: LazyLock<Mutex<HashMap<String, RateLimitEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
const RATE_LIMIT_MAP_MAX_ENTRIES: usize = 4096;
const MAX_POLITE_INTERVAL_FALLBACK: Duration = Duration::from_secs(365 * 24 * 60 * 60);

fn saturating_add_interval(base: Instant, interval: Duration) -> Instant {
    base.checked_add(interval).unwrap_or_else(|| {
        base.checked_add(MAX_POLITE_INTERVAL_FALLBACK)
            .unwrap_or(base)
    })
}

/// Result of a validated, bounded HTTP fetch.
#[derive(Debug, Clone)]
pub struct FetchedBytes {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub final_url: String,
    pub sha256: String,
    pub status_code: u16,
}

/// Configuration for SSRF-safe HTTP fetching.
#[derive(Debug, Clone)]
pub struct FetchOptions {
    pub max_download_bytes: usize,
    pub timeout: Duration,
    pub total_timeout: Option<Duration>,
    pub max_redirects: usize,
    pub require_https: bool,
    pub allow_private: bool,
    pub respect_robots: bool,
    pub min_request_interval: Duration,
    pub user_agent: String,
    pub check_captcha_and_waf: bool,
    pub max_retries: usize,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            max_download_bytes: DEFAULT_MAX_DOWNLOAD_BYTES,
            timeout: Duration::from_secs_f64(DEFAULT_TIMEOUT_SECS),
            total_timeout: None,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            require_https: true,
            allow_private: false,
            respect_robots: true,
            min_request_interval: Duration::from_secs_f64(DEFAULT_POLITE_INTERVAL_SECS),
            user_agent: USER_AGENT.to_string(),
            check_captcha_and_waf: true,
            max_retries: 2,
        }
    }
}

/// Enforce polite per-host request spacing without holding the lock across `.await`.
pub async fn polite_wait(host: &str, min_interval: Duration) {
    if min_interval.is_zero() {
        return;
    }
    struct RateLimitRollback {
        key: String,
        entry: RateLimitEntry,
        prev: Option<RateLimitEntry>,
        armed: bool,
    }
    impl Drop for RateLimitRollback {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            let mut guard = RATE_LIMIT_MAP.lock();
            if guard.get(&self.key).copied() == Some(self.entry) {
                if let Some(prev) = self.prev {
                    guard.insert(self.key.clone(), prev);
                } else {
                    guard.remove(&self.key);
                }
            }
        }
    }

    let key = host.trim().to_ascii_lowercase();
    let (sleep_until, entry, prev) = {
        let mut guard = RATE_LIMIT_MAP.lock();
        let now = Instant::now();
        let prev = guard.get(&key).copied();
        if guard.len() >= RATE_LIMIT_MAP_MAX_ENTRIES {
            // Retain entries still within their active cooldown (`cooldown_until > now`).
            guard.retain(|k, v| k == &key || v.cooldown_until > now);
            while guard.len() >= RATE_LIMIT_MAP_MAX_ENTRIES {
                if let Some(oldest_key) = guard
                    .iter()
                    .filter(|(k, _)| *k != &key)
                    .min_by_key(|(_, v)| v.cooldown_until)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }
        let target = match prev {
            Some(p) => {
                let from_last = saturating_add_interval(p.last_slot, min_interval);
                from_last.max(p.cooldown_until).max(now)
            }
            None => now,
        };
        let cooldown_until = saturating_add_interval(target, min_interval);
        let entry = RateLimitEntry {
            last_slot: target,
            cooldown_until,
        };
        guard.insert(key.clone(), entry);
        (target, entry, prev)
    };
    let mut rollback = RateLimitRollback {
        key,
        entry,
        prev,
        armed: true,
    };
    let now = Instant::now();
    if sleep_until > now {
        tokio::time::sleep(sleep_until.duration_since(now)).await;
    }
    rollback.armed = false;
}

/// Validate URL syntax/policy and resolve DNS via `tokio::net::lookup_host`, verifying ALL
/// resolved IP addresses pass [`is_public_ip`] unless `allow_private` is `true`.
///
/// Returns `(parsed_url, normalized_host, validated_socket_addrs)` with IPv4 addresses sorted first.
pub async fn resolve_and_validate_url(
    url: &str,
    require_https: bool,
    allow_private: bool,
) -> Result<(Url, String, Vec<SocketAddr>), ConnectorError> {
    let cleaned = validate_safe_http_url_opts(url, require_https, allow_private, 2048)
        .map_err(ConnectorError::SsrfBlocked)?;
    let parsed = Url::parse(&cleaned).map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?;
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| ConnectorError::InvalidUrl("URL missing hostname".to_string()))?;
    let host_clean = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim()
        .to_ascii_lowercase();
    if host_clean.contains("..") {
        return Err(ConnectorError::SsrfBlocked(format!(
            "Refused malformed hostname with consecutive dots '{host_raw}' in {url:?}."
        )));
    }
    let host_nodot = host_clean.trim_end_matches('.').to_string();
    if host_nodot.is_empty() {
        return Err(ConnectorError::InvalidUrl(
            "URL missing hostname".to_string(),
        ));
    }
    let port = parsed.port_or_known_default().unwrap_or(443);

    match parsed.host() {
        Some(Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            if !allow_private && !is_public_ip(ip) {
                return Err(ConnectorError::SsrfBlocked(format!(
                    "Refused non-public IP address '{ip}' in {url:?}."
                )));
            }
            return Ok((parsed, host_nodot, vec![SocketAddr::new(ip, port)]));
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            if !allow_private && !is_public_ip(ip) {
                return Err(ConnectorError::SsrfBlocked(format!(
                    "Refused non-public IP address '{ip}' in {url:?}."
                )));
            }
            return Ok((parsed, host_nodot, vec![SocketAddr::new(ip, port)]));
        }
        Some(Host::Domain(_)) => {}
        None => {
            return Err(ConnectorError::InvalidUrl(
                "URL missing hostname".to_string(),
            ));
        }
    }

    let lookup_iter = tokio::net::lookup_host((host_nodot.as_str(), port))
        .await
        .map_err(|e| {
            ConnectorError::SsrfBlocked(format!(
                "Could not resolve hostname '{host_nodot}' for {url:?}: {e}"
            ))
        })?;

    let mut addrs: Vec<SocketAddr> = Vec::new();
    for addr in lookup_iter {
        if !allow_private && !is_public_ip(addr.ip()) {
            return Err(ConnectorError::SsrfBlocked(format!(
                "Refused URL {url:?}: hostname '{host_nodot}' resolved to non-public IP address '{}'.",
                addr.ip()
            )));
        }
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    if addrs.is_empty() {
        return Err(ConnectorError::SsrfBlocked(format!(
            "Could not resolve any IP address for hostname '{host_nodot}' in {url:?}."
        )));
    }
    // Prefer IPv4 addresses first (matches Python transport pinning).
    addrs.sort_by_key(|a| a.is_ipv6());
    Ok((parsed, host_nodot, addrs))
}

#[derive(Debug)]
struct SsrfDnsError(String);

impl fmt::Display for SsrfDnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl StdError for SsrfDnsError {}

struct ValidatingDnsResolver {
    allow_private: bool,
    pins: Mutex<HashMap<String, (Vec<SocketAddr>, Instant)>>,
}

impl ValidatingDnsResolver {
    fn new(allow_private: bool) -> Self {
        Self {
            allow_private,
            pins: Mutex::new(HashMap::new()),
        }
    }

    fn normalize_host_key(raw: &str) -> String {
        raw.trim_start_matches('[')
            .trim_end_matches(']')
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
    }

    fn pin_host(&self, host: &str, addrs: &[SocketAddr]) {
        if addrs.is_empty() {
            return;
        }
        if !self.allow_private && !addrs.iter().all(|a| is_public_ip(a.ip())) {
            return;
        }
        let key = Self::normalize_host_key(host);
        if key.is_empty() {
            return;
        }
        let now = Instant::now();
        let expires = now + DNS_PIN_TTL;
        let mut pins = self.pins.lock();
        if pins.len() >= DNS_PIN_MAX_ENTRIES {
            pins.retain(|k, (_, exp)| k == &key || *exp > now);
            while pins.len() >= DNS_PIN_MAX_ENTRIES {
                if let Some(oldest) = pins
                    .iter()
                    .filter(|(k, _)| *k != &key)
                    .min_by_key(|(_, (_, exp))| *exp)
                    .map(|(k, _)| k.clone())
                {
                    pins.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        pins.insert(key, (addrs.to_vec(), expires));
    }
}

impl Resolve for ValidatingDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host_key = Self::normalize_host_key(name.as_str());
        let allow_private = self.allow_private;

        if host_key.is_empty() || host_key.contains("..") {
            return Box::pin(async move {
                Err(Box::new(SsrfDnsError(format!(
                    "Refused malformed hostname '{host_key}' during DNS resolution."
                ))) as Box<dyn StdError + Send + Sync>)
            });
        }

        let pinned = {
            let mut pins = self.pins.lock();
            if let Some((addrs, exp)) = pins.get(&host_key) {
                if *exp > Instant::now() && !addrs.is_empty() {
                    Some(addrs.clone())
                } else {
                    pins.remove(&host_key);
                    None
                }
            } else {
                None
            }
        };

        if let Some(addrs) = pinned {
            if !allow_private && !addrs.iter().all(|a| is_public_ip(a.ip())) {
                return Box::pin(async move {
                    Err(Box::new(SsrfDnsError(format!(
                        "Refused non-public pinned IP address for hostname '{host_key}'."
                    ))) as Box<dyn StdError + Send + Sync>)
                });
            }
            return Box::pin(async move { Ok(Box::new(addrs.into_iter()) as Addrs) });
        }

        Box::pin(async move {
            let lookup_iter = tokio::net::lookup_host((host_key.as_str(), 0))
                .await
                .map_err(|e| {
                    Box::new(SsrfDnsError(format!(
                        "Could not resolve hostname '{host_key}': {e}"
                    ))) as Box<dyn StdError + Send + Sync>
                })?;

            let mut addrs: Vec<SocketAddr> = Vec::new();
            for addr in lookup_iter {
                if !allow_private && !is_public_ip(addr.ip()) {
                    return Err(Box::new(SsrfDnsError(format!(
                        "Refused hostname '{host_key}': resolved to non-public IP address '{}'.",
                        addr.ip()
                    ))) as Box<dyn StdError + Send + Sync>);
                }
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
            if addrs.is_empty() {
                return Err(Box::new(SsrfDnsError(format!(
                    "Could not resolve any IP address for hostname '{host_key}'."
                ))) as Box<dyn StdError + Send + Sync>);
            }
            addrs.sort_by_key(|a| a.is_ipv6());
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

struct SharedHttpPool {
    client: reqwest::Client,
    resolver: Arc<ValidatingDnsResolver>,
}

fn build_shared_http_pool(allow_private: bool) -> Result<SharedHttpPool, String> {
    let resolver = Arc::new(ValidatingDnsResolver::new(allow_private));
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(MAX_CONNECT_TIMEOUT)
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(8)
        .dns_resolver(Arc::clone(&resolver))
        .build()
        .map_err(|e| format!("Failed building pooled HTTP client: {e}"))?;
    Ok(SharedHttpPool { client, resolver })
}

static PUBLIC_HTTP_POOL: LazyLock<Result<SharedHttpPool, String>> =
    LazyLock::new(|| build_shared_http_pool(false));
static PRIVATE_HTTP_POOL: LazyLock<Result<SharedHttpPool, String>> =
    LazyLock::new(|| build_shared_http_pool(true));

fn pooled_client_for_hop(
    parsed: &Url,
    host_nodot: &str,
    addrs: &[SocketAddr],
    allow_private: bool,
) -> Result<&'static reqwest::Client, FetchAttemptError> {
    let pool_res = if allow_private {
        &*PRIVATE_HTTP_POOL
    } else {
        &*PUBLIC_HTTP_POOL
    };
    let pool = pool_res
        .as_ref()
        .map_err(|e| FetchAttemptError::Permanent(ConnectorError::Http(e.clone())))?;

    if matches!(parsed.host(), Some(Host::Domain(_))) {
        pool.resolver.pin_host(host_nodot, addrs);
        if let Some(raw_host) = parsed.host_str() {
            if raw_host != host_nodot {
                pool.resolver.pin_host(raw_host, addrs);
            }
        }
    }
    Ok(&pool.client)
}

/// Internal classification separating retryable status/transport errors from permanent errors
/// (such as TLS certificate failures, invalid headers/builders, SSRF blocks, and timeouts).
#[derive(Debug)]
enum FetchAttemptError {
    RetryableStatus {
        url: String,
        status: u16,
        retry_after: Option<Duration>,
    },
    TransientHttp(String),
    Permanent(ConnectorError),
}

impl FetchAttemptError {
    fn into_connector_error(self) -> ConnectorError {
        match self {
            Self::RetryableStatus { url, status, .. } => ConnectorError::HttpStatus { url, status },
            Self::TransientHttp(msg) => ConnectorError::Http(msg),
            Self::Permanent(err) => err,
        }
    }
}

impl From<ConnectorError> for FetchAttemptError {
    fn from(err: ConnectorError) -> Self {
        Self::Permanent(err)
    }
}

fn extract_ssrf_dns_error(err: &(dyn StdError + 'static)) -> Option<String> {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    let mut depth = 0usize;
    while let Some(e) = cur {
        if depth >= 16 {
            break;
        }
        if let Some(ssrf) = e.downcast_ref::<SsrfDnsError>() {
            return Some(ssrf.0.clone());
        }
        cur = e.source();
        depth += 1;
    }
    None
}

fn collect_error_chain_lower(err: &(dyn StdError + 'static)) -> String {
    let mut out = err.to_string().to_ascii_lowercase();
    let mut cur = err.source();
    let mut depth = 0usize;
    while let Some(src) = cur {
        if depth >= 16 {
            break;
        }
        out.push_str(" | ");
        out.push_str(&src.to_string().to_ascii_lowercase());
        cur = src.source();
        depth += 1;
    }
    out
}

/// Return `true` for permanent `reqwest` failures (builder/redirect/decode/TLS cert or handshake
/// protocol errors) that must NOT be retried.
fn is_permanent_reqwest_error(err: &reqwest::Error) -> bool {
    if err.is_builder() || err.is_redirect() || err.is_decode() {
        return true;
    }
    let chain = collect_error_chain_lower(err);
    const PERMANENT_TLS_MARKERS: &[&str] = &[
        "invalid peer certificate",
        "invalid certificate",
        "certificate verify failed",
        "certificate expired",
        "certificate has expired",
        "certificate is not valid",
        "not valid for name",
        "notvalidforname",
        "unknown issuer",
        "unknownissuer",
        "unknown ca",
        "unknownca",
        "self signed",
        "self-signed",
        "bad certificate",
        "badcertificate",
        "unsupported certificate",
        "certificate revoked",
        "certificate unknown",
        "certificateunknown",
        "unrecognized name",
        "unrecognizedname",
        "handshake failure",
        "handshakefailure",
        "protocol version",
        "protocolversion",
        "peer is incompatible",
        "insufficient security",
        "no application protocol",
        "invalid dns name",
        "invalid message",
        "invalidcontenttype",
        "invalid content type",
        "corrupt message",
        "webpki",
        "tls handshake",
        "ssl handshake",
        "invalidservercert",
    ];
    if PERMANENT_TLS_MARKERS.iter().any(|m| chain.contains(m)) {
        return true;
    }
    chain.contains("received fatal alert") && !chain.contains("internalerror")
}

/// Parse RFC 9110 `Retry-After` header (non-negative delta-seconds or HTTP-date).
fn parse_retry_after_header(headers: &HeaderMap, now_utc: DateTime<Utc>) -> Option<Duration> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.bytes().all(|b| b.is_ascii_digit()) {
        let secs = raw.parse::<u64>().ok()?;
        return Some(Duration::from_secs(secs.min(MAX_RETRY_AFTER_SECS)));
    }
    let parsed_utc = DateTime::parse_from_rfc2822(raw)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
        .or_else(|| {
            NaiveDateTime::parse_from_str(raw, "%a, %d %b %Y %H:%M:%S GMT")
                .ok()
                .map(|ndt| ndt.and_utc())
        })
        .or_else(|| {
            NaiveDateTime::parse_from_str(raw, "%A, %d-%b-%y %H:%M:%S GMT")
                .ok()
                .map(|ndt| ndt.and_utc())
        })
        .or_else(|| {
            let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
            NaiveDateTime::parse_from_str(&collapsed, "%a %b %e %H:%M:%S %Y")
                .ok()
                .map(|ndt| ndt.and_utc())
        })?;
    if parsed_utc <= now_utc {
        Some(Duration::ZERO)
    } else {
        (parsed_utc - now_utc)
            .to_std()
            .ok()
            .map(|d| d.min(Duration::from_secs(MAX_RETRY_AFTER_SECS)))
    }
}

/// Dependency-free pseudo-random unit float in `[0.0, 1.0)` seeded from OS entropy (`RandomState`).
fn jitter_unit_f64() -> f64 {
    static JITTER_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = JITTER_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(seq);
    hasher.write_u128(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    let bits = hasher.finish() >> 11;
    (bits as f64) / ((1u64 << 53) as f64)
}

fn compute_retry_delay_with_unit(
    attempt: usize,
    retry_after: Option<Duration>,
    remaining: Duration,
    jitter_unit: f64,
) -> Duration {
    if remaining.is_zero() {
        return Duration::ZERO;
    }
    let u = jitter_unit.clamp(0.0, 1.0);
    let delay = match retry_after {
        Some(ra) => {
            // Honor Retry-After as the minimum floor, plus small positive jitter (0..25%, capped at 1s)
            // to desynchronize concurrent workers without exceeding the remaining wall-clock budget.
            let extra_max_secs = (ra.as_secs_f64() * 0.25).min(1.0);
            let extra = Duration::from_secs_f64(extra_max_secs * u);
            ra.saturating_add(extra)
        }
        None => {
            let exp_base_secs = 1.5_f64 * f64::from(1u32 << attempt.min(4));
            let factor = 0.75 + 0.5 * u; // [0.75, 1.25]
            Duration::from_secs_f64(exp_base_secs * factor)
        }
    };
    delay.min(remaining)
}

fn parse_user_agent_header(user_agent: &str) -> Result<HeaderValue, FetchAttemptError> {
    HeaderValue::from_str(user_agent).map_err(|e| {
        FetchAttemptError::Permanent(ConnectorError::Http(format!(
            "Invalid User-Agent header: {e}"
        )))
    })
}

fn classify_reqwest_error(
    err: reqwest::Error,
    context_label: &str,
    timeout_label: &str,
) -> FetchAttemptError {
    if let Some(ssrf_msg) = extract_ssrf_dns_error(&err) {
        FetchAttemptError::Permanent(ConnectorError::SsrfBlocked(ssrf_msg))
    } else if err.is_timeout() {
        FetchAttemptError::Permanent(ConnectorError::Timeout(format!("{timeout_label}: {err}")))
    } else if is_permanent_reqwest_error(&err) {
        FetchAttemptError::Permanent(ConnectorError::Http(format!("{context_label}: {err}")))
    } else {
        FetchAttemptError::TransientHttp(format!("{context_label}: {err}"))
    }
}

// ============================================================================
// Lightweight RFC 9309 robots.txt parser
// ============================================================================

#[derive(Debug, Clone)]
struct RobotsDirective {
    allow: bool,
    pattern: String,
}

#[derive(Debug, Clone, Default)]
struct RobotsGroup {
    agents: Vec<String>,
    directives: Vec<RobotsDirective>,
    crawl_delay: Option<f64>,
    request_rate: Option<(u32, u32)>,
}

/// Lightweight, ReDoS-free `robots.txt` parser supporting `User-agent`, `Allow`,
/// `Disallow`, `Crawl-delay`, and `Request-rate`.
#[derive(Debug, Clone, Default)]
pub struct RobotsRules {
    groups: Vec<RobotsGroup>,
}

impl RobotsRules {
    /// Parse a `robots.txt` document body.
    pub fn parse(body: &str) -> Self {
        let body = body.strip_prefix('\u{feff}').unwrap_or(body);
        let mut groups: Vec<RobotsGroup> = Vec::new();
        let mut current = RobotsGroup::default();
        let mut seen_non_agent = false;

        for raw_line in body.lines() {
            let trimmed_raw = raw_line.trim();
            if trimmed_raw.is_empty() {
                if seen_non_agent && !current.agents.is_empty() {
                    groups.push(std::mem::take(&mut current));
                    seen_non_agent = false;
                }
                continue;
            }
            if trimmed_raw.starts_with('#') {
                continue;
            }
            let line = match trimmed_raw.find('#') {
                Some(idx) => trimmed_raw[..idx].trim(),
                None => trimmed_raw,
            };
            if line.is_empty() {
                continue;
            }
            let Some((raw_field, raw_val)) = line.split_once(':') else {
                continue;
            };
            let field = raw_field.trim().to_ascii_lowercase();
            let val = raw_val.trim();

            match field.as_str() {
                "user-agent" => {
                    if seen_non_agent && !current.agents.is_empty() {
                        groups.push(std::mem::take(&mut current));
                        seen_non_agent = false;
                    }
                    if !val.is_empty() {
                        current.agents.push(val.to_ascii_lowercase());
                    }
                }
                "disallow" if !current.agents.is_empty() => {
                    seen_non_agent = true;
                    if !val.is_empty() {
                        current.directives.push(RobotsDirective {
                            allow: false,
                            pattern: val.to_string(),
                        });
                    }
                }
                "allow" if !current.agents.is_empty() => {
                    seen_non_agent = true;
                    if !val.is_empty() {
                        current.directives.push(RobotsDirective {
                            allow: true,
                            pattern: val.to_string(),
                        });
                    }
                }
                "crawl-delay" if !current.agents.is_empty() => {
                    seen_non_agent = true;
                    if let Ok(d) = val.parse::<f64>() {
                        if d.is_finite() && d >= 0.0 {
                            current.crawl_delay = Some(d.min(MAX_CRAWL_DELAY_SECONDS));
                        }
                    }
                }
                "request-rate" if !current.agents.is_empty() => {
                    seen_non_agent = true;
                    if let Some((req_s, sec_s)) = val.split_once('/') {
                        let req_tok = req_s.trim();
                        let sec_tok = sec_s.split_whitespace().next().unwrap_or("").trim();
                        if let (Ok(r), Ok(s)) = (req_tok.parse::<u32>(), sec_tok.parse::<u32>()) {
                            if r > 0 && s > 0 {
                                current.request_rate = Some((r, s));
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if !current.agents.is_empty() {
            groups.push(current);
        }

        Self { groups }
    }

    fn matching_groups(&self, user_agent: &str) -> Vec<&RobotsGroup> {
        let ua_lower = user_agent.trim().to_ascii_lowercase();
        let product_token = ua_lower
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or(&ua_lower);

        let mut best_len: usize = 0;
        let mut matched: Vec<&RobotsGroup> = Vec::new();
        let mut wildcards: Vec<&RobotsGroup> = Vec::new();

        for group in &self.groups {
            let mut group_best = 0usize;
            let mut has_wildcard = false;
            for agent in &group.agents {
                if agent == "*" {
                    has_wildcard = true;
                } else if !agent.is_empty() {
                    let agent_token = agent
                        .split(|c: char| c.is_whitespace() || c == '/')
                        .next()
                        .unwrap_or(agent.as_str());
                    if !agent_token.is_empty()
                        && (product_token == agent_token
                            || product_token
                                .strip_prefix(agent_token)
                                .is_some_and(|rest| rest.starts_with('-') || rest.starts_with('_')))
                    {
                        group_best = group_best.max(agent_token.len());
                    }
                }
            }
            if group_best > 0 {
                if group_best > best_len {
                    best_len = group_best;
                    matched.clear();
                    matched.push(group);
                } else if group_best == best_len {
                    matched.push(group);
                }
            } else if has_wildcard {
                wildcards.push(group);
            }
        }

        if !matched.is_empty() {
            matched
        } else {
            wildcards
        }
    }

    /// Return `true` if `url_or_path` is permitted to be fetched by `user_agent`.
    pub fn can_fetch(&self, url_or_path: &str, user_agent: &str) -> bool {
        let path_and_query = if let Ok(u) = Url::parse(url_or_path) {
            match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_string(),
            }
        } else if url_or_path.starts_with('/') {
            url_or_path.to_string()
        } else {
            format!("/{url_or_path}")
        };

        let groups = self.matching_groups(user_agent);
        if groups.is_empty() {
            return true;
        }

        let mut best_match_len: Option<usize> = None;
        let mut best_allow = true;

        for group in groups {
            for dir in &group.directives {
                if robots_pattern_matches(&dir.pattern, &path_and_query) {
                    let pat_len = dir.pattern.len();
                    let replace = match best_match_len {
                        None => true,
                        Some(prev) if pat_len > prev => true,
                        Some(prev) if pat_len == prev => dir.allow && !best_allow,
                        _ => false,
                    };
                    if replace {
                        best_match_len = Some(pat_len);
                        best_allow = dir.allow;
                    }
                }
            }
        }

        best_allow
    }

    /// Return the configured `Crawl-delay` in seconds for `user_agent`, if any.
    pub fn crawl_delay(&self, user_agent: &str) -> Option<f64> {
        let mut max_delay: Option<f64> = None;
        for g in self.matching_groups(user_agent) {
            if let Some(d) = g.crawl_delay {
                max_delay = Some(max_delay.map_or(d, |cur| cur.max(d)));
            }
        }
        max_delay
    }

    /// Return the configured `Request-rate` `(requests, seconds)` for `user_agent`, if any.
    pub fn request_rate(&self, user_agent: &str) -> Option<(u32, u32)> {
        self.matching_groups(user_agent)
            .into_iter()
            .find_map(|g| g.request_rate)
    }
}

/// Linear-time wildcard matcher for RFC 9309 `robots.txt` path patterns (`*` and trailing `$`).
fn robots_pattern_matches(pattern: &str, path: &str) -> bool {
    let (anchored_end, core) = match pattern.strip_suffix('$') {
        Some(stripped) => (true, stripped),
        None => (false, pattern),
    };
    let segments: Vec<&str> = core.split('*').collect();
    if anchored_end && segments.len() == 1 {
        return path == core;
    }

    let (prefix_end, search_slice, must_match_count) = if anchored_end {
        let last = *segments.last().unwrap_or(&"");
        if last.is_empty() {
            (path.len(), path, segments.len())
        } else {
            if !path.ends_with(last) {
                return false;
            }
            let end = path.len() - last.len();
            (end, &path[..end], segments.len() - 1)
        }
    } else {
        (path.len(), path, segments.len())
    };

    let mut pos = 0usize;
    for (idx, seg) in segments.iter().take(must_match_count).enumerate() {
        if idx == 0 {
            if !search_slice.starts_with(seg) {
                return false;
            }
            pos = seg.len();
        } else if seg.is_empty() {
            continue;
        } else if let Some(rel) = search_slice[pos..].find(seg) {
            pos += rel + seg.len();
        } else {
            return false;
        }
    }

    pos <= prefix_end
}

/// Parse all `Content-Encoding` header values via `get_all`, filtering out `"identity"`.
/// Returns `Err` if any `Content-Encoding` header contains non-ASCII/unparseable bytes.
fn collect_non_identity_encodings(
    headers: &reqwest::header::HeaderMap,
) -> Result<Vec<String>, String> {
    let mut encodings = Vec::new();
    for raw_val in headers.get_all(CONTENT_ENCODING) {
        let s = raw_val
            .to_str()
            .map_err(|_| "non-ASCII Content-Encoding header".to_string())?;
        for tok in s.split(',') {
            let norm = tok.trim().to_ascii_lowercase();
            if !norm.is_empty() && norm != "identity" {
                encodings.push(norm);
            }
        }
    }
    Ok(encodings)
}

/// Bounded decompression of at most `max_bytes` from a gzip stream for WAF/CAPTCHA inspection.
fn decompress_gzip_prefix(raw_bytes: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let decoder = MultiGzDecoder::new(raw_bytes);
    let mut out = Vec::new();
    decoder
        .take(max_bytes as u64)
        .read_to_end(&mut out)
        .map_err(|e| format!("invalid gzip stream: {e}"))?;
    Ok(out)
}

/// Fetch and verify `/robots.txt` for `url` using the pinned SSRF-safe client, failing closed
/// on HTTP errors, HTML responses, or disallowed paths. Returns the required polite wait duration.
pub async fn check_robots_permission<F>(
    target_url: &str,
    opts: &FetchOptions,
    deadline: Instant,
    robots_cache: &mut HashMap<String, RobotsRules>,
    url_validator: &mut F,
) -> Result<Duration, ConnectorError>
where
    F: FnMut(&str) -> Result<(), ConnectorError>,
{
    check_robots_permission_inner(target_url, opts, deadline, robots_cache, url_validator)
        .await
        .map_err(FetchAttemptError::into_connector_error)
}

async fn check_robots_permission_inner<F>(
    target_url: &str,
    opts: &FetchOptions,
    deadline: Instant,
    robots_cache: &mut HashMap<String, RobotsRules>,
    url_validator: &mut F,
) -> Result<Duration, FetchAttemptError>
where
    F: FnMut(&str) -> Result<(), ConnectorError>,
{
    let parsed_target =
        Url::parse(target_url).map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?;
    let scheme = parsed_target.scheme().to_ascii_lowercase();
    let host_raw = parsed_target
        .host_str()
        .ok_or_else(|| ConnectorError::InvalidUrl("URL missing host".to_string()))?
        .to_ascii_lowercase();
    let host_key = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string();
    let effective_port = parsed_target
        .port_or_known_default()
        .unwrap_or(match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => 0,
        });
    let cache_key = format!("{scheme}|{host_key}|{effective_port}");

    if !robots_cache.contains_key(&cache_key) {
        let port_part = parsed_target
            .port()
            .map(|p| format!(":{p}"))
            .unwrap_or_default();
        let mut current_robots = format!("{scheme}://{host_raw}{port_part}/robots.txt");
        let mut body = String::new();
        let mut fetched_ok = false;

        for _hop in 0..=opts.max_redirects {
            if Instant::now() >= deadline {
                return Err(ConnectorError::Timeout(format!(
                    "robots.txt fetch for '{host_key}' exceeded wall-clock deadline."
                ))
                .into());
            }
            url_validator(&current_robots)?;
            let tokio_deadline = tokio::time::Instant::from_std(deadline);
            let (parsed_r, host_r, addrs_r) = tokio::time::timeout_at(
                tokio_deadline,
                resolve_and_validate_url(&current_robots, opts.require_https, opts.allow_private),
            )
            .await
            .map_err(|_| {
                ConnectorError::Timeout(format!(
                    "robots.txt DNS resolution for '{host_key}' exceeded wall-clock deadline."
                ))
            })??;

            tokio::time::timeout_at(
                tokio_deadline,
                polite_wait(&host_r, opts.min_request_interval),
            )
            .await
            .map_err(|_| {
                ConnectorError::Timeout(format!(
                    "robots.txt polite wait for '{host_key}' exceeded wall-clock deadline."
                ))
            })?;

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ConnectorError::Timeout(format!(
                    "robots.txt fetch for '{host_key}' exceeded wall-clock deadline."
                ))
                .into());
            }
            let hop_timeout = remaining.min(opts.timeout);
            let ua_val = parse_user_agent_header(&opts.user_agent)?;
            let client = pooled_client_for_hop(&parsed_r, &host_r, &addrs_r, opts.allow_private)?;
            let resp = tokio::time::timeout_at(
                tokio_deadline,
                client
                    .get(current_robots.as_str())
                    .timeout(hop_timeout.max(Duration::from_millis(10)))
                    .header(USER_AGENT_HEADER, ua_val)
                    .header(ACCEPT_ENCODING, "identity")
                    .send(),
            )
            .await
            .map_err(|_| {
                ConnectorError::Timeout(format!(
                    "robots.txt request for '{host_key}' exceeded wall-clock deadline."
                ))
            })?
            .map_err(|e| {
                classify_reqwest_error(
                    e,
                    &format!("Unable to fetch robots.txt for '{host_key}'"),
                    &format!("robots.txt request for '{host_key}' timed out"),
                )
            })?;

            let status = resp.status().as_u16();
            if REDIRECT_STATUSES.contains(&status) {
                let location = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .unwrap_or("");
                if location.is_empty() {
                    return Err(ConnectorError::AccessDenied(format!(
                        "robots.txt redirect from {current_robots} missing Location header."
                    ))
                    .into());
                }
                let next_url = parsed_r
                    .join(location)
                    .map_err(|e| ConnectorError::InvalidRedirect(e.to_string()))?;
                let next_path_low = next_url.path().to_ascii_lowercase();
                let same_origin_404 = next_url
                    .host_str()
                    .is_some_and(|h| h.trim_end_matches('.').eq_ignore_ascii_case(&host_r))
                    && matches!(
                        next_path_low.as_str(),
                        "/404"
                            | "/404/"
                            | "/404.html"
                            | "/404.htm"
                            | "/not-found"
                            | "/error/404"
                            | "/pagenotfound"
                    );
                if same_origin_404 {
                    body.clear();
                    fetched_ok = true;
                    break;
                }
                if next_url.path() != "/robots.txt" {
                    return Err(ConnectorError::AccessDenied(format!(
                        "Refused non-robots.txt redirect target '{}'.",
                        next_url.as_str()
                    ))
                    .into());
                }
                current_robots = next_url.to_string();
                continue;
            }
            if matches!(status, 404 | 410) {
                body.clear();
                fetched_ok = true;
                break;
            }
            if status == 403 {
                // AWS S3 / CloudFront buckets without `s3:ListBucket` (e.g. CAG India and State Finance
                // public PDF CDNs) return HTTP 403 `application/xml` `<Error><Code>AccessDenied</Code>`
                // or `<Code>NoSuchKey</Code>` for any absent key such as `/robots.txt`, while serving
                // public PDF objects with HTTP 200. Per RFC 9309 §2.3.1.3, treat that exact S3 missing-key
                // XML response on `/robots.txt` as absent (while keeping HTML/WAF/auth 403 fail-closed).
                let ct_403 = resp
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if ct_403.contains("xml") {
                    if let Ok(err_bytes) =
                        read_bounded_stream(resp, 4096, deadline, &current_robots).await
                    {
                        let err_txt = String::from_utf8_lossy(&err_bytes);
                        if err_txt.contains("<Error>")
                            && (err_txt.contains("<Code>AccessDenied</Code>")
                                || err_txt.contains("<Code>NoSuchKey</Code>"))
                        {
                            body.clear();
                            fetched_ok = true;
                            break;
                        }
                    }
                }
                return Err(ConnectorError::AccessDenied(format!(
                    "Unable to verify robots.txt for '{host_key}' (HTTP 403); failing closed."
                ))
                .into());
            }
            if status == 429 || (500..=599).contains(&status) {
                let retry_after = matches!(status, 429 | 503)
                    .then(|| parse_retry_after_header(resp.headers(), Utc::now()))
                    .flatten();
                if RETRYABLE_STATUSES.contains(&status) {
                    return Err(FetchAttemptError::RetryableStatus {
                        url: current_robots.clone(),
                        status,
                        retry_after,
                    });
                }
                return Err(ConnectorError::HttpStatus {
                    url: current_robots.clone(),
                    status,
                }
                .into());
            }
            if status != 200 {
                return Err(ConnectorError::AccessDenied(format!(
                    "Unable to verify robots.txt for '{host_key}' (HTTP {status}); failing closed."
                ))
                .into());
            }
            let ct = resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            let encodings = collect_non_identity_encodings(resp.headers()).map_err(|reason| {
                ConnectorError::AccessDenied(format!(
                    "robots.txt for '{host_key}' had invalid Content-Encoding ({reason}); failing closed."
                ))
            })?;
            let raw_robots = read_bounded_stream(resp, MAX_ROBOTS_BYTES, deadline, &current_robots)
                .await
                .map_err(|e| match e.into_connector_error() {
                    ConnectorError::Timeout(m) => ConnectorError::Timeout(m),
                    other => ConnectorError::AccessDenied(format!(
                        "robots.txt for '{host_key}' failed validation: {other}"
                    )),
                })?;
            let effective_robots: Vec<u8> = if encodings.is_empty() {
                if raw_robots.starts_with(&[0x1f, 0x8b]) {
                    return Err(ConnectorError::AccessDenied(format!(
                        "robots.txt for '{host_key}' returned compressed gzip payload without identity text; failing closed."
                    ))
                    .into());
                }
                raw_robots
            } else if encodings.len() == 1 && matches!(encodings[0].as_str(), "gzip" | "x-gzip") {
                decompress_gzip_bounded(
                    &raw_robots,
                    &current_robots,
                    MAX_ROBOTS_BYTES,
                    DEFAULT_MAX_COMPRESSION_RATIO,
                    None,
                )
                .map_err(|e| {
                    ConnectorError::AccessDenied(format!(
                        "robots.txt for '{host_key}' gzip decompression failed: {e}; failing closed."
                    ))
                })?
            } else {
                return Err(ConnectorError::AccessDenied(format!(
                    "robots.txt for '{host_key}' returned unsupported Content-Encoding ({}); failing closed.",
                    encodings.join(", ")
                ))
                .into());
            };
            let decoded = String::from_utf8_lossy(&effective_robots).into_owned();
            let decoded_trimmed =
                decoded.trim_start_matches(|c: char| c == '\u{feff}' || c.is_whitespace());
            if ct.contains("html") || decoded_trimmed.starts_with('<') {
                return Err(ConnectorError::AccessDenied(format!(
                    "robots.txt for '{host_key}' returned HTML instead of robots directives; failing closed."
                ))
                .into());
            }
            body = decoded;
            fetched_ok = true;
            break;
        }

        if !fetched_ok {
            return Err(ConnectorError::AccessDenied(format!(
                "robots.txt for '{host_key}' exceeded maximum redirects."
            ))
            .into());
        }

        robots_cache.insert(cache_key.clone(), RobotsRules::parse(&body));
    }

    let rules = robots_cache.get(&cache_key);
    if let Some(r) = rules {
        if !r.can_fetch(target_url, &opts.user_agent) {
            return Err(ConnectorError::AccessDenied(format!(
                "robots.txt on '{host_key}' disallows fetching {target_url:?} for {}.",
                opts.user_agent
            ))
            .into());
        }
        let mut delay_secs = opts.min_request_interval.as_secs_f64();
        if let Some(cd) = r.crawl_delay(&opts.user_agent) {
            if cd.is_finite() && cd >= 0.0 {
                delay_secs = delay_secs.max(cd.min(MAX_CRAWL_DELAY_SECONDS));
            }
        }
        if let Some((reqs, secs)) = r.request_rate(&opts.user_agent) {
            if reqs > 0 {
                let rate_delay = f64::from(secs) / f64::from(reqs);
                if rate_delay.is_finite() && rate_delay >= 0.0 {
                    delay_secs = delay_secs.max(rate_delay.min(MAX_CRAWL_DELAY_SECONDS));
                }
            }
        }
        let safe_delay = if delay_secs.is_finite() && delay_secs >= 0.0 {
            Duration::try_from_secs_f64(delay_secs)
                .unwrap_or_else(|_| Duration::from_secs_f64(MAX_CRAWL_DELAY_SECONDS))
        } else {
            Duration::ZERO
        };
        return Ok(safe_delay);
    }

    Ok(opts.min_request_interval)
}

async fn read_bounded_stream(
    resp: reqwest::Response,
    max_bytes: usize,
    deadline: Instant,
    url_label: &str,
) -> Result<Vec<u8>, FetchAttemptError> {
    if let Some(cl_val) = resp.headers().get(CONTENT_LENGTH) {
        if let Ok(cl_str) = cl_val.to_str() {
            if let Ok(cl_num) = cl_str.trim().parse::<u64>() {
                if cl_num > max_bytes as u64 {
                    return Err(ConnectorError::SizeLimitExceeded(format!(
                        "Remote artifact {url_label} declares Content-Length={cl_num} bytes, exceeding limit of {max_bytes} bytes."
                    ))
                    .into());
                }
            }
        }
    }

    let tokio_deadline = tokio::time::Instant::from_std(deadline);
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();

    loop {
        if Instant::now() >= deadline {
            return Err(ConnectorError::Timeout(format!(
                "Remote download {url_label} exceeded total wall-clock deadline."
            ))
            .into());
        }
        let next_item = tokio::time::timeout_at(tokio_deadline, stream.next())
            .await
            .map_err(|_| {
                ConnectorError::Timeout(format!(
                    "Remote download {url_label} exceeded total wall-clock deadline."
                ))
            })?;
        match next_item {
            None => break,
            Some(Ok(chunk)) => {
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(ConnectorError::SizeLimitExceeded(format!(
                        "Remote artifact {url_label} exceeded maximum allowed download size of {max_bytes} bytes."
                    ))
                    .into());
                }
                buf.extend_from_slice(&chunk);
            }
            Some(Err(err)) => {
                if err.is_timeout() || Instant::now() >= deadline {
                    return Err(ConnectorError::Timeout(format!(
                        "Remote download {url_label} exceeded total wall-clock deadline: {err}"
                    ))
                    .into());
                }
                return Err(classify_reqwest_error(
                    err,
                    &format!("Stream read error for {url_label}"),
                    &format!("Remote download {url_label} timed out"),
                ));
            }
        }
    }

    Ok(buf)
}

/// Fetch a URL using full SSRF protection, DNS IP pinning, manual redirect validation,
/// `Accept-Encoding: identity`, streaming byte cap, and Slow-Loris wall-clock deadline.
pub async fn fetch_url(url: &str, opts: &FetchOptions) -> Result<FetchedBytes, ConnectorError> {
    fetch_url_with_validator(url, opts, |_| Ok(())).await
}

/// Same as [`fetch_url`], additionally invoking `url_validator` on the initial URL,
/// every redirect target (including `robots.txt` redirects), and the final URL.
pub async fn fetch_url_with_validator<F>(
    url: &str,
    opts: &FetchOptions,
    mut url_validator: F,
) -> Result<FetchedBytes, ConnectorError>
where
    F: FnMut(&str) -> Result<(), ConnectorError>,
{
    let effective_total = opts
        .total_timeout
        .unwrap_or(opts.timeout)
        .max(Duration::from_millis(10));
    let deadline = Instant::now() + effective_total;
    let tokio_deadline = tokio::time::Instant::from_std(deadline);

    // Pre-validate URL syntax/policy & custom validator before any retries or network I/O.
    url_validator(url)?;
    let _ = validate_safe_http_url_opts(url, opts.require_https, opts.allow_private, 2048)
        .map_err(ConnectorError::SsrfBlocked)?;

    let accept_header = "application/json, text/csv, application/pdf, application/zip, application/vnd.openxmlformats-officedocument.spreadsheetml.sheet, text/html;q=0.9, text/plain;q=0.8, */*;q=0.5";

    let max_attempts = opts.max_retries.saturating_add(1);
    let mut robots_cache: HashMap<String, RobotsRules> = HashMap::new();

    for attempt in 0..max_attempts {
        if Instant::now() >= deadline {
            return Err(ConnectorError::Timeout(format!(
                "Remote download {url} exceeded total wall-clock deadline ({:.2}s).",
                effective_total.as_secs_f64()
            )));
        }

        let attempt_res: Result<FetchedBytes, FetchAttemptError> = async {
            let mut current_url = url.to_string();

            for _hop in 0..=opts.max_redirects {
                if Instant::now() >= deadline {
                    return Err(ConnectorError::Timeout(format!(
                        "Remote download {current_url} exceeded total wall-clock deadline ({:.2}s).",
                        effective_total.as_secs_f64()
                    ))
                    .into());
                }

                url_validator(&current_url)?;
                let (parsed, host_nodot, addrs) = tokio::time::timeout_at(
                    tokio_deadline,
                    resolve_and_validate_url(&current_url, opts.require_https, opts.allow_private),
                )
                .await
                .map_err(|_| {
                    ConnectorError::Timeout(format!(
                        "DNS lookup for {current_url} exceeded total wall-clock deadline."
                    ))
                })??;

                if opts.respect_robots {
                    let delay = check_robots_permission_inner(
                        &current_url,
                        opts,
                        deadline,
                        &mut robots_cache,
                        &mut url_validator,
                    )
                    .await?;
                    tokio::time::timeout_at(tokio_deadline, polite_wait(&host_nodot, delay))
                        .await
                        .map_err(|_| {
                            ConnectorError::Timeout(format!(
                                "Polite wait for {current_url} exceeded total wall-clock deadline."
                            ))
                        })?;
                } else if !opts.min_request_interval.is_zero() {
                    tokio::time::timeout_at(
                        tokio_deadline,
                        polite_wait(&host_nodot, opts.min_request_interval),
                    )
                    .await
                    .map_err(|_| {
                        ConnectorError::Timeout(format!(
                            "Polite wait for {current_url} exceeded total wall-clock deadline."
                        ))
                    })?;
                }

                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(ConnectorError::Timeout(format!(
                        "Remote download {current_url} exceeded total wall-clock deadline."
                    ))
                    .into());
                }
                let hop_timeout = remaining.min(opts.timeout);
                let ua_val = parse_user_agent_header(&opts.user_agent)?;
                let client =
                    pooled_client_for_hop(&parsed, &host_nodot, &addrs, opts.allow_private)?;

                let resp = tokio::time::timeout_at(
                    tokio_deadline,
                    client
                        .get(current_url.as_str())
                        .timeout(hop_timeout.max(Duration::from_millis(10)))
                        .header(USER_AGENT_HEADER, ua_val)
                        .header(ACCEPT, accept_header)
                        .header(ACCEPT_ENCODING, "identity")
                        .send(),
                )
                .await
                .map_err(|_| {
                    ConnectorError::Timeout(format!(
                        "Remote download {current_url} exceeded total wall-clock deadline."
                    ))
                })?
                .map_err(|e| {
                    classify_reqwest_error(
                        e,
                        &format!("HTTP request failed for {current_url}"),
                        &format!("HTTP timeout for {current_url}"),
                    )
                })?;

                let status = resp.status().as_u16();
                if REDIRECT_STATUSES.contains(&status) {
                    let location = resp
                        .headers()
                        .get(LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .unwrap_or("");
                    if location.is_empty() {
                        return Err(ConnectorError::InvalidRedirect(format!(
                            "Redirect response from {current_url} missing Location header."
                        ))
                        .into());
                    }
                    let next_parsed = parsed
                        .join(location)
                        .map_err(|e| ConnectorError::InvalidRedirect(e.to_string()))?;
                    let next_url = next_parsed.to_string();
                    // Validate next hop URL immediately before continuing loop
                    let _ = validate_safe_http_url_opts(
                        &next_url,
                        opts.require_https,
                        opts.allow_private,
                        2048,
                    )
                    .map_err(ConnectorError::SsrfBlocked)?;
                    url_validator(&next_url)?;
                    current_url = next_url;
                    continue;
                }

                if matches!(status, 401 | 403) {
                    return Err(ConnectorError::AccessDenied(format!(
                        "Remote source {current_url} returned HTTP {status}. AI Watchdogs does not bypass authentication walls or access controls (IT Act Sec 43)."
                    ))
                    .into());
                }

                if !(200..300).contains(&status) {
                    if RETRYABLE_STATUSES.contains(&status) {
                        let retry_after = matches!(status, 429 | 503)
                            .then(|| parse_retry_after_header(resp.headers(), Utc::now()))
                            .flatten();
                        return Err(FetchAttemptError::RetryableStatus {
                            url: current_url.clone(),
                            status,
                            retry_after,
                        });
                    }
                    return Err(ConnectorError::HttpStatus {
                        url: current_url.clone(),
                        status,
                    }
                    .into());
                }

                let content_type = resp
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let resp_encodings =
                    collect_non_identity_encodings(resp.headers()).map_err(|reason| {
                        ConnectorError::AccessDenied(format!(
                            "Remote source {current_url} returned invalid Content-Encoding ({reason}); failing closed."
                        ))
                    })?;

                let raw_bytes =
                    read_bounded_stream(resp, opts.max_download_bytes, deadline, &current_url)
                        .await?;

                let ct_is_html = content_type.to_ascii_lowercase().contains("text/html")
                    || content_type.to_ascii_lowercase().contains("application/xhtml");
                let is_gzip_encoded = resp_encodings.len() == 1
                    && matches!(resp_encodings[0].as_str(), "gzip" | "x-gzip");
                if !resp_encodings.is_empty() && !is_gzip_encoded {
                    return Err(ConnectorError::AccessDenied(format!(
                        "Remote source {current_url} returned unsupported Content-Encoding ({}); failing closed.",
                        resp_encodings.join(", ")
                    ))
                    .into());
                }
                let raw_bytes = if is_gzip_encoded {
                    decompress_gzip_bounded(
                        &raw_bytes,
                        &current_url,
                        opts.max_download_bytes,
                        DEFAULT_MAX_COMPRESSION_RATIO,
                        None,
                    )?
                } else {
                    raw_bytes
                };

                if opts.check_captcha_and_waf {
                    let inspect_owned: Option<Vec<u8>> =
                        if ct_is_html && raw_bytes.starts_with(&[0x1f, 0x8b]) {
                            match decompress_gzip_prefix(&raw_bytes, 65_536) {
                                Ok(prefix) => Some(prefix),
                                Err(reason) => {
                                    return Err(ConnectorError::AccessDenied(format!(
                                        "Remote source {current_url} returned unreadable gzip HTML payload ({reason}); failing closed."
                                    ))
                                    .into());
                                }
                            }
                        } else {
                            None
                        };
                    let inspect_slice: &[u8] = inspect_owned.as_deref().unwrap_or(&raw_bytes);
                    let head_str =
                        String::from_utf8_lossy(&inspect_slice[..inspect_slice.len().min(512)]);
                    let head_low = head_str
                        .trim_start_matches(|c: char| c == '\u{feff}' || c.is_whitespace())
                        .to_ascii_lowercase();
                    if ct_is_html
                        || head_low.starts_with("<!doctype html")
                        || head_low.starts_with("<html")
                    {
                        let snippet_lower = String::from_utf8_lossy(
                            &inspect_slice[..inspect_slice.len().min(8192)],
                        )
                        .to_ascii_lowercase();
                        for marker in CAPTCHA_MARKERS {
                            if snippet_lower.contains(marker) {
                                return Err(ConnectorError::AccessDenied(format!(
                                    "Remote source {url} is gated by a CAPTCHA/anti-bot check ('{marker}'). Per IT Act Sec 43 policy, please download the official file manually and audit locally."
                                ))
                                .into());
                            }
                        }
                        if is_access_denied_block_page(inspect_slice, &snippet_lower) {
                            return Err(ConnectorError::AccessDenied(format!(
                                "Remote source {url} is gated by a CAPTCHA/anti-bot check ('access denied'). Per IT Act Sec 43 policy, please download the official file manually and audit locally."
                            ))
                            .into());
                        }
                    }
                }

                let sha256 = compute_sha256(&raw_bytes);
                return Ok(FetchedBytes {
                    bytes: raw_bytes,
                    content_type,
                    final_url: current_url,
                    sha256,
                    status_code: status,
                });
            }

            Err(ConnectorError::TooManyRedirects(opts.max_redirects).into())
        }
        .await;

        match attempt_res {
            Ok(fetched) => return Ok(fetched),
            Err(err) => {
                let retry_plan = match &err {
                    FetchAttemptError::RetryableStatus { retry_after, .. } => Some(*retry_after),
                    FetchAttemptError::TransientHttp(_) => Some(None),
                    FetchAttemptError::Permanent(_) => None,
                };
                if let Some(retry_after) = retry_plan {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if attempt + 1 < max_attempts && !remaining.is_zero() {
                        if let Some(ra) = retry_after {
                            if ra >= remaining {
                                return Err(err.into_connector_error());
                            }
                        }
                        let delay = compute_retry_delay_with_unit(
                            attempt,
                            retry_after,
                            remaining,
                            jitter_unit_f64(),
                        );
                        if delay >= remaining {
                            return Err(err.into_connector_error());
                        }
                        if !delay.is_zero() {
                            tracing::debug!(
                                url,
                                attempt = attempt + 1,
                                backoff_secs = delay.as_secs_f64(),
                                retry_after_honored = retry_after.is_some(),
                                "Retrying transient HTTP fetch error"
                            );
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                }
                return Err(err.into_connector_error());
            }
        }
    }

    Err(ConnectorError::Http(format!(
        "Exhausted retries fetching {url}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_one_shot_http<F, Fut>(handler: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Vec<u8>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let handler = std::sync::Arc::new(handler);
        let handle = tokio::spawn(async move {
            for _ in 0..16 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let h = handler.clone();
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 4096];
                    let n = sock.read(&mut req_buf).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&req_buf[..n]).into_owned();
                    let resp = h(req_str).await;
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn ssrf_blocks_private_loopback_metadata_and_plain_http() {
        let opts = FetchOptions::default(); // require_https=true, allow_private=false
        for bad in [
            "http://example.com/a.csv",
            "https://127.0.0.1/secret",
            "https://localhost/secret",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://[::1]/secret",
            "https://user:pass@example.com/a.csv",
            "https://0x7f000001/a.csv",
        ] {
            let err = fetch_url(bad, &opts)
                .await
                .expect_err(&format!("must block {bad}"));
            assert!(
                matches!(err, ConnectorError::SsrfBlocked(_)),
                "unexpected error for {bad}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn accept_encoding_identity_enforced_on_wire() {
        let seen_req = std::sync::Arc::new(Mutex::new(String::new()));
        let seen_clone = seen_req.clone();
        let (addr, _h) = spawn_one_shot_http(move |req| {
            let s = seen_clone.clone();
            async move {
                *s.lock() = req;
                b"HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\nContent-Length: 8\r\nConnection: close\r\n\r\na,b\n1,2\n".to_vec()
            }
        })
        .await;

        let opts = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: false,
            min_request_interval: Duration::ZERO,
            max_retries: 0,
            ..Default::default()
        };
        let fetched = fetch_url(&format!("http://{addr}/data.csv"), &opts)
            .await
            .expect("fetch ok");
        assert_eq!(fetched.bytes, b"a,b\n1,2\n");
        let captured = seen_req.lock().to_ascii_lowercase();
        assert!(
            captured.contains("accept-encoding: identity"),
            "missing Accept-Encoding: identity in {captured}"
        );
    }

    #[tokio::test]
    async fn slow_loris_drip_aborted_by_wall_clock_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\nConnection: close\r\n\r\na,b\n")
                    .await;
                let _ = sock.flush().await;
                // Drip slowly far past total_timeout
                for _ in 0..20 {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    if sock.write_all(b"1,2\n").await.is_err() {
                        break;
                    }
                    let _ = sock.flush().await;
                }
            }
        });

        let opts = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: false,
            min_request_interval: Duration::ZERO,
            timeout: Duration::from_secs(10),
            total_timeout: Some(Duration::from_millis(250)),
            max_retries: 0,
            ..Default::default()
        };
        let err = fetch_url(&format!("http://{addr}/slow.csv"), &opts)
            .await
            .expect_err("must timeout on Slow-Loris drip");
        assert!(matches!(err, ConnectorError::Timeout(_)), "got: {err:?}");
    }

    #[tokio::test]
    async fn streaming_size_cap_and_redirect_limit_enforced() {
        let (addr, _h) = spawn_one_shot_http(|req| async move {
            if req.starts_with("GET /big ") {
                let body = vec![b'x'; 2000];
                let mut resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n".to_vec();
                resp.extend_from_slice(&body);
                resp
            } else if req.starts_with("GET /loop ") {
                b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            }
        })
        .await;

        let opts = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: false,
            min_request_interval: Duration::ZERO,
            max_download_bytes: 500,
            max_redirects: 3,
            max_retries: 0,
            ..Default::default()
        };
        let err_big = fetch_url(&format!("http://{addr}/big"), &opts)
            .await
            .expect_err("oversized stream must fail");
        assert!(matches!(err_big, ConnectorError::SizeLimitExceeded(_)));

        let err_loop = fetch_url(&format!("http://{addr}/loop"), &opts)
            .await
            .expect_err("redirect loop must fail");
        assert!(matches!(err_loop, ConnectorError::TooManyRedirects(3)));
    }

    #[tokio::test]
    async fn robots_txt_disallow_and_crawl_delay_honored() {
        let rules = RobotsRules::parse(
            "User-agent: *\nDisallow: /private/\nAllow: /private/public.csv\nCrawl-delay: 2.5\nRequest-rate: 1/4\n",
        );
        assert!(!rules.can_fetch("https://example.gov.in/private/secret.csv", USER_AGENT));
        assert!(rules.can_fetch("https://example.gov.in/private/public.csv", USER_AGENT));
        assert!(rules.can_fetch("https://example.gov.in/open/data.csv", USER_AGENT));
        assert_eq!(rules.crawl_delay(USER_AGENT), Some(2.5));
        assert_eq!(rules.request_rate(USER_AGENT), Some((1, 4)));

        // Live wire test against local HTTP server with robots.txt disallowing /blocked
        let (addr, _h) = spawn_one_shot_http(|req| async move {
            if req.starts_with("GET /robots.txt ") {
                let b = b"User-agent: *\nDisallow: /blocked\n";
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len())
                    .into_bytes()
                    .into_iter()
                    .chain(b.iter().copied())
                    .collect()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
            }
        })
        .await;

        let opts = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: true,
            min_request_interval: Duration::ZERO,
            max_retries: 0,
            ..Default::default()
        };
        let err = fetch_url(&format!("http://{addr}/blocked"), &opts)
            .await
            .expect_err("robots.txt disallow must fail closed");
        assert!(matches!(err, ConnectorError::AccessDenied(_)));

        let ok = fetch_url(&format!("http://{addr}/allowed"), &opts)
            .await
            .expect("allowed path succeeds");
        assert_eq!(ok.bytes, b"ok");
    }

    #[tokio::test]
    async fn waf_access_denied_blocked_but_rti_prose_allowed() {
        let (addr, _h) = spawn_one_shot_http(|req| async move {
            if req.starts_with("GET /waf ") {
                let body = "<!DOCTYPE html><html><head><title>Access Denied</title></head><body><h1>Access Denied</h1><p>You don't have permission. Reference #123</p></body></html>";
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
            } else {
                let mut body = String::from("<!DOCTYPE html><html><head><title>CIC Order</title></head><body><h1>CIC Order</h1><p>Appellant challenged access denied under Sec 8(1)(j). ");
                for _ in 0..200 {
                    body.push_str("Public record detail. ");
                }
                body.push_str("</p></body></html>");
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
            }
        })
        .await;

        let opts = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: false,
            min_request_interval: Duration::ZERO,
            max_retries: 0,
            ..Default::default()
        };
        let err = fetch_url(&format!("http://{addr}/waf"), &opts)
            .await
            .expect_err("WAF block page must be rejected");
        assert!(matches!(err, ConnectorError::AccessDenied(_)));

        let ok = fetch_url(&format!("http://{addr}/rti"), &opts)
            .await
            .expect("legitimate RTI order must pass");
        assert!(String::from_utf8_lossy(&ok.bytes).contains("CIC Order"));
    }

    #[tokio::test]
    async fn redirect_blocked_before_connecting_and_403_and_html_robots_fail_closed() {
        let hit_forbidden_target = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hit_clone = hit_forbidden_target.clone();
        let (addr, _h) = spawn_one_shot_http(move |req| {
            let hit = hit_clone.clone();
            async move {
                if req.starts_with("GET /redir-evil ") {
                    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                } else if req.starts_with("GET /evil ") {
                    hit.store(true, std::sync::atomic::Ordering::SeqCst);
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nevil".to_vec()
                } else if req.starts_with("GET /auth ") {
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                } else if req.starts_with("GET /robots.txt ") {
                    let b = b"<html><body>Not robots</body></html>";
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len())
                        .into_bytes()
                        .into_iter()
                        .chain(b.iter().copied())
                        .collect()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
                }
            }
        })
        .await;

        let opts = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: false,
            min_request_interval: Duration::ZERO,
            max_retries: 0,
            ..Default::default()
        };

        // 1. Custom validator blocks redirect hop BEFORE connecting to /evil
        let err_redir =
            fetch_url_with_validator(&format!("http://{addr}/redir-evil"), &opts, |u| {
                if u.contains("/evil") {
                    return Err(ConnectorError::SsrfBlocked(
                        "off-host redirect blocked".into(),
                    ));
                }
                Ok(())
            })
            .await
            .expect_err("redirect to /evil must be blocked");
        assert!(matches!(err_redir, ConnectorError::SsrfBlocked(_)));
        assert!(!hit_forbidden_target.load(std::sync::atomic::Ordering::SeqCst));

        // 2. HTTP 403 fails closed with AccessDenied
        let err_403 = fetch_url(&format!("http://{addr}/auth"), &opts)
            .await
            .expect_err("403 must return AccessDenied");
        assert!(matches!(err_403, ConnectorError::AccessDenied(_)));

        // 3. HTML robots.txt fails closed with AccessDenied
        let opts_robots = FetchOptions {
            respect_robots: true,
            ..opts
        };
        let err_robots = fetch_url(&format!("http://{addr}/ok"), &opts_robots)
            .await
            .expect_err("HTML robots.txt must fail closed");
        assert!(matches!(err_robots, ConnectorError::AccessDenied(_)));
    }

    #[tokio::test]
    async fn fetch_options_default_enforces_robots_and_polite_spacing_d52() {
        let def = FetchOptions::default();
        assert!(
            def.respect_robots,
            "FetchOptions::default() must enforce robots.txt"
        );
        assert_eq!(
            def.min_request_interval,
            Duration::from_secs_f64(DEFAULT_POLITE_INTERVAL_SECS),
            "FetchOptions::default() must enforce conservative polite request spacing"
        );

        let robots_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let robots_hits_clone = robots_hits.clone();
        let (addr, _h) = spawn_one_shot_http(move |req| {
            let hits = robots_hits_clone.clone();
            async move {
                if req.starts_with("GET /robots.txt ") {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let b = b"User-agent: *\nDisallow: /disallowed\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        b.len()
                    )
                    .into_bytes()
                    .into_iter()
                    .chain(b.iter().copied())
                    .collect()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
                }
            }
        })
        .await;

        // Rely directly on Default::default() for respect_robots and min_request_interval
        let opts = FetchOptions {
            require_https: false,
            allow_private: true,
            max_retries: 0,
            ..Default::default()
        };

        let err = fetch_url(&format!("http://{addr}/disallowed"), &opts)
            .await
            .expect_err("default FetchOptions must honor robots.txt Disallow");
        assert!(matches!(err, ConnectorError::AccessDenied(_)));
        assert!(
            robots_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "default FetchOptions must fetch /robots.txt"
        );

        // Allowed path fetches /robots.txt then enforces >=1s polite spacing before fetching /ok
        let started = Instant::now();
        let ok = fetch_url(&format!("http://{addr}/ok"), &opts)
            .await
            .expect("allowed path succeeds with default FetchOptions");
        let elapsed = started.elapsed();
        assert_eq!(ok.bytes, b"ok");
        assert!(
            elapsed >= Duration::from_millis(850),
            "default FetchOptions must enforce polite spacing between requests (elapsed={elapsed:?})"
        );
    }

    #[test]
    fn robots_parse_handles_comments_blank_lines_and_clamps_crawl_delay_f108_f109() {
        // F109: comments and blank lines between User-agent lines must not split group or drop rules
        let rules = RobotsRules::parse(
            "User-agent: CustomBot\n\
             # comment between user-agents\n\
             \n\
             User-agent: *\n\
             # comment before disallow\n\
             Disallow: /secret/\n\
             Crawl-delay: 9999999999999999999999999\n\
             Request-rate: 1/999999\n\
             \n\
             Disallow: /orphan/\n",
        );
        assert!(!rules.can_fetch("https://example.gov.in/secret/a.csv", USER_AGENT));
        assert!(!rules.can_fetch("https://example.gov.in/secret/a.csv", "CustomBot/1.0"));
        assert!(rules.can_fetch("https://example.gov.in/orphan/a.csv", USER_AGENT));
        assert_eq!(rules.crawl_delay(USER_AGENT), Some(MAX_CRAWL_DELAY_SECONDS));

        // Negative, NaN, and Inf Crawl-delay rejected cleanly
        let bad_delays = RobotsRules::parse(
            "User-agent: *\nCrawl-delay: -5\n\nUser-agent: Other\nCrawl-delay: NaN\n\nUser-agent: Third\nCrawl-delay: inf\n",
        );
        assert_eq!(bad_delays.crawl_delay(USER_AGENT), None);
        assert_eq!(bad_delays.crawl_delay("Other/1.0"), None);
        assert_eq!(bad_delays.crawl_delay("Third/1.0"), None);
    }

    #[tokio::test]
    async fn robots_cache_keyed_by_scheme_host_port_and_polite_wait_respects_deadline_f108_f110() {
        // F110: Same host on two different ports must use separate robots_cache entries
        let (addr1, _h1) = spawn_one_shot_http(|req| async move {
            if req.starts_with("GET /robots.txt ") {
                let b = b"User-agent: *\nAllow: /\n";
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len())
                    .into_bytes()
                    .into_iter()
                    .chain(b.iter().copied())
                    .collect()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
            }
        })
        .await;
        let (addr2, _h2) = spawn_one_shot_http(|req| async move {
            if req.starts_with("GET /robots.txt ") {
                let b = b"User-agent: *\nDisallow: /private\n";
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len())
                    .into_bytes()
                    .into_iter()
                    .chain(b.iter().copied())
                    .collect()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
            }
        })
        .await;

        let opts = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: true,
            min_request_interval: Duration::ZERO,
            max_retries: 0,
            ..Default::default()
        };
        let mut cache: HashMap<String, RobotsRules> = HashMap::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut noop = |_: &str| Ok(());
        check_robots_permission(
            &format!("http://{addr1}/private"),
            &opts,
            deadline,
            &mut cache,
            &mut noop,
        )
        .await
        .expect("port 1 allows /private");
        let err = check_robots_permission(
            &format!("http://{addr2}/private"),
            &opts,
            deadline,
            &mut cache,
            &mut noop,
        )
        .await
        .expect_err("port 2 disallows /private");
        assert!(matches!(err, ConnectorError::AccessDenied(_)));

        // F108: Excessive Crawl-delay (even 1e30) is clamped and bounded by total_timeout
        let (addr_slow, _hs) = spawn_one_shot_http(|req| async move {
            if req.starts_with("GET /robots.txt ") {
                let b = b"User-agent: *\nCrawl-delay: 1e30\n";
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len())
                    .into_bytes()
                    .into_iter()
                    .chain(b.iter().copied())
                    .collect()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
            }
        })
        .await;

        let slow_opts = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: true,
            min_request_interval: Duration::from_millis(10),
            timeout: Duration::from_secs(10),
            total_timeout: Some(Duration::from_millis(200)),
            max_retries: 0,
            ..Default::default()
        };
        let started = Instant::now();
        let err_to = fetch_url(&format!("http://{addr_slow}/data"), &slow_opts)
            .await
            .expect_err("must timeout at total_timeout instead of sleeping 30s");
        assert!(matches!(err_to, ConnectorError::Timeout(_)));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "must abort promptly at deadline (elapsed={:?})",
            started.elapsed()
        );
    }

    #[test]
    fn robots_end_anchor_and_rfc9309_ua_matching_cp06_cp15() {
        // CP-06: `Disallow: /` + `Allow: /$` must allow ONLY `/` and disallow `/admin/`, `/a/b/`
        let rules = RobotsRules::parse("User-agent: *\nDisallow: /\nAllow: /$\n");
        assert!(rules.can_fetch("/", USER_AGENT));
        assert!(!rules.can_fetch("/admin/", USER_AGENT));
        assert!(!rules.can_fetch("/private/data/", USER_AGENT));
        assert!(!rules.can_fetch("/index.html", USER_AGENT));

        // CP-06: single-segment `$` and bare `$`
        assert!(robots_pattern_matches("/a$", "/a"));
        assert!(!robots_pattern_matches("/a$", "/a/anything/a"));
        assert!(!robots_pattern_matches("$", "/anything"));
        assert!(robots_pattern_matches("/*.pdf$", "/docs/report.pdf"));
        assert!(!robots_pattern_matches("/*.pdf$", "/docs/report.pdf?v=1"));
        assert!(!robots_pattern_matches("/ab*b$", "/ab"));

        // CP-15: `User-agent: ai` / `open` / `audit` / `in` must NOT match USER_AGENT comment
        let ua_rules = RobotsRules::parse(
            "User-agent: *\nDisallow: /private\n\nUser-agent: ai\nAllow: /\n\nUser-agent: audit\nAllow: /\n",
        );
        assert!(
            !ua_rules.can_fetch("/private/secret", USER_AGENT),
            "unrelated `User-agent: ai` / `audit` must not override `User-agent: *`"
        );
        assert!(ua_rules.can_fetch("/public/ok", USER_AGENT));
    }

    #[tokio::test]
    async fn content_encoding_gzip_robots_and_waf_and_double_dot_ip_cp07_cp25() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let gz = |data: &[u8]| -> Vec<u8> {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };

        // CP-07a: gzip-encoded robots.txt must be decompressed & enforced (never fail open!)
        let gz_robots = gz(b"User-agent: *\nDisallow: /secret\n");
        let gz_waf = gz(
            b"<!doctype html><html><head><title>Verify</title></head><body>Please complete recaptcha challenge</body></html>",
        );
        let (addr, _h) = spawn_one_shot_http(move |req| {
            let r_bytes = gz_robots.clone();
            let w_bytes = gz_waf.clone();
            async move {
                if req.starts_with("GET /robots.txt ") {
                    let mut resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        r_bytes.len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(&r_bytes);
                    resp
                } else {
                    let mut resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        w_bytes.len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(&w_bytes);
                    resp
                }
            }
        })
        .await;

        let opts = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: true,
            min_request_interval: Duration::ZERO,
            max_retries: 0,
            ..Default::default()
        };
        let err_robots = fetch_url(&format!("http://{addr}/secret/doc.pdf"), &opts)
            .await
            .expect_err("gzipped robots.txt Disallow must be enforced");
        assert!(matches!(err_robots, ConnectorError::AccessDenied(_)));

        // CP-07b: gzipped HTML CAPTCHA page must be detected & blocked
        let err_waf = fetch_url(&format!("http://{addr}/allowed/page.html"), &opts)
            .await
            .expect_err("gzipped HTML CAPTCHA page must be blocked");
        assert!(matches!(err_waf, ConnectorError::AccessDenied(_)));

        // CP-07c: unsupported Content-Encoding: br on robots.txt must fail closed
        let (addr_br, _h_br) = spawn_one_shot_http(|_| async move {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: br\r\nContent-Length: 4\r\nConnection: close\r\n\r\n\x01\x02\x03\x04".to_vec()
        })
        .await;
        let err_br = fetch_url(&format!("http://{addr_br}/any"), &opts)
            .await
            .expect_err("br-encoded robots.txt must fail closed");
        assert!(matches!(err_br, ConnectorError::AccessDenied(_)));

        // CP-25: double-dot IP literal must be rejected
        let err_dd = resolve_and_validate_url("https://8.8.8.8../data.csv", true, false)
            .await
            .expect_err("8.8.8.8.. must be refused");
        assert!(matches!(err_dd, ConnectorError::SsrfBlocked(_)));
    }

    #[tokio::test]
    async fn robots_s3_xml_403_same_origin_404_redirect_and_503_transient() {
        let base_opts = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: true,
            min_request_interval: Duration::ZERO,
            max_retries: 0,
            ..Default::default()
        };

        // 1. S3/CloudFront XML 403 AccessDenied for absent /robots.txt allows public PDF
        let (addr_s3, _h1) = spawn_one_shot_http(|req| async move {
            if req.starts_with("GET /robots.txt ") {
                let body = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"#;
                format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .into_bytes()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: 5\r\nConnection: close\r\n\r\n%PDF-".to_vec()
            }
        })
        .await;
        let fetched_s3 = fetch_url(&format!("http://{addr_s3}/report.pdf"), &base_opts)
            .await
            .expect("S3/CloudFront XML 403 on /robots.txt must be treated as absent robots.txt");
        assert_eq!(fetched_s3.bytes, b"%PDF-");

        // 2. HTML 403 on /robots.txt (WAF/auth) STILL fails closed with AccessDenied
        let (addr_waf403, _h2) = spawn_one_shot_http(|_| async move {
            let body = "<html><body>Access Denied</body></html>";
            format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        })
        .await;
        let err_waf403 = fetch_url(&format!("http://{addr_waf403}/report.pdf"), &base_opts)
            .await
            .expect_err("HTML 403 on /robots.txt must still fail closed");
        assert!(matches!(err_waf403, ConnectorError::AccessDenied(_)));

        // 3. Same-origin /robots.txt -> 302 /404 is treated as absent robots.txt
        let (addr_404r, _h3) = spawn_one_shot_http(|req| async move {
            if req.starts_with("GET /robots.txt ") {
                b"HTTP/1.1 302 Found\r\nLocation: /404\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
            }
        })
        .await;
        let fetched_404r = fetch_url(&format!("http://{addr_404r}/ok"), &base_opts)
            .await
            .expect("same-origin /robots.txt -> /404 redirect must be treated as absent");
        assert_eq!(fetched_404r.bytes, b"ok");

        // 4. HTTP 503 on /robots.txt fails closed as transient HttpStatus(503), NOT AccessDenied
        let (addr_503, _h4) = spawn_one_shot_http(|_| async move {
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec()
        })
        .await;
        let err_503 = fetch_url(&format!("http://{addr_503}/ok"), &base_opts)
            .await
            .expect_err("503 on /robots.txt must fail closed");
        assert!(matches!(
            err_503,
            ConnectorError::HttpStatus { status: 503, .. }
        ));
    }

    #[tokio::test]
    async fn content_encoding_gzip_returns_decompressed_bytes_and_enforces_limits_audit_f2() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let gz = |data: &[u8]| -> Vec<u8> {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };

        let plain_html =
            b"<!doctype html><html><body><a href=\"/doc/1.pdf\">Report 2024-25</a></body></html>";
        let gz_html = gz(plain_html);
        let plain_csv = b"dept,amount\nHealth,1000\n";
        let inner_gz_csv = gz(plain_csv);
        let double_wire_gz = gz(&inner_gz_csv);
        let big_plain = vec![b'A'; 4096];
        let gz_big = gz(&big_plain);

        let (addr, _h) = spawn_one_shot_http(move |req| {
            let h = gz_html.clone();
            let d = double_wire_gz.clone();
            let b = gz_big.clone();
            async move {
                if req.starts_with("GET /index.html ") {
                    let mut resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        h.len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(&h);
                    resp
                } else if req.starts_with("GET /data.csv.gz ") {
                    let mut resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Encoding: x-gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        d.len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(&d);
                    resp
                } else {
                    let mut resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        b.len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(&b);
                    resp
                }
            }
        })
        .await;

        let opts = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: false,
            min_request_interval: Duration::ZERO,
            max_retries: 0,
            ..Default::default()
        };

        // 1. Content-Encoding: gzip returns decompressed HTML bytes & matching sha256
        let fetched_html = fetch_url(&format!("http://{addr}/index.html"), &opts)
            .await
            .expect("gzip Content-Encoding must decompress body");
        assert_eq!(fetched_html.bytes, plain_html);
        assert_eq!(fetched_html.sha256, compute_sha256(plain_html));

        // 2. .gz artifact served with Content-Encoding: x-gzip strips only the HTTP wire layer
        let fetched_gz = fetch_url(&format!("http://{addr}/data.csv.gz"), &opts)
            .await
            .expect("x-gzip Content-Encoding on .gz file must strip wire layer");
        assert_eq!(fetched_gz.bytes, inner_gz_csv);

        // 3. Decompressed payload exceeding max_download_bytes fails with SizeLimitExceeded
        let small_opts = FetchOptions {
            max_download_bytes: 1024,
            ..opts
        };
        let err_big = fetch_url(&format!("http://{addr}/big.txt"), &small_opts)
            .await
            .expect_err("gzipped body expanding past max_download_bytes must fail closed");
        assert!(matches!(err_big, ConnectorError::SizeLimitExceeded(_)));
    }

    #[tokio::test]
    async fn robots_orphan_directives_and_bom_html_waf_guards_audit_f9() {
        // 1. Orphan directives before first User-agent must NOT drop subsequent User-agent rules
        let rules_multi = RobotsRules::parse(
            "Disallow: /orphan\n\
             Crawl-delay: 9\n\
             User-agent: *\n\
             User-agent: OtherBot\n\
             Disallow: /secret/\n",
        );
        assert!(
            !rules_multi.can_fetch("https://example.gov.in/secret/a.pdf", USER_AGENT),
            "leading orphan directives must not detach User-agent: * from Disallow: /secret/"
        );
        assert!(
            !rules_multi.can_fetch("https://example.gov.in/secret/a.pdf", "OtherBot/1.0"),
            "sibling User-agent must keep Disallow: /secret/"
        );

        let rules_blank = RobotsRules::parse(
            "Disallow: /orphan\n\
             User-agent: *\n\
             \n\
             Disallow: /restricted/\n",
        );
        assert!(
            !rules_blank.can_fetch("https://example.gov.in/restricted/a.pdf", USER_AGENT),
            "orphan directive + blank line after User-agent must not drop Disallow"
        );

        // 2. UTF-8 BOM-prefixed HTML in /robots.txt (with text/plain Content-Type) must fail closed
        let bom_robots_html = b"\xef\xbb\xbf<!DOCTYPE html><html><body>Not found</body></html>";
        let bom_waf_html =
            b"\xef\xbb\xbf<!DOCTYPE html><html><body>Please solve recaptcha challenge</body></html>";

        let (addr_robots, _h1) = spawn_one_shot_http(move |req| async move {
            if req.starts_with("GET /robots.txt ") {
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bom_robots_html.len()
                )
                .into_bytes();
                resp.extend_from_slice(bom_robots_html);
                resp
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
            }
        })
        .await;

        let opts_robots = FetchOptions {
            require_https: false,
            allow_private: true,
            respect_robots: true,
            min_request_interval: Duration::ZERO,
            max_retries: 0,
            ..Default::default()
        };
        let err_bom_robots = fetch_url(&format!("http://{addr_robots}/ok"), &opts_robots)
            .await
            .expect_err("BOM-prefixed HTML robots.txt must fail closed");
        assert!(matches!(err_bom_robots, ConnectorError::AccessDenied(_)));

        // 3. UTF-8 BOM-prefixed HTML CAPTCHA without text/html Content-Type must be blocked by WAF check
        let (addr_waf, _h2) = spawn_one_shot_http(move |_| async move {
            let mut resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bom_waf_html.len()
            )
            .into_bytes();
            resp.extend_from_slice(bom_waf_html);
            resp
        })
        .await;

        let opts_waf = FetchOptions {
            respect_robots: false,
            ..opts_robots
        };
        let err_bom_waf = fetch_url(&format!("http://{addr_waf}/doc.csv"), &opts_waf)
            .await
            .expect_err("BOM-prefixed HTML CAPTCHA must be blocked");
        assert!(matches!(err_bom_waf, ConnectorError::AccessDenied(_)));
    }

    #[tokio::test]
    async fn polite_wait_avoids_duration_overflow_and_prunes_expired_entries_aw011() {
        // 1. Duration::MAX must never panic on Instant + Duration overflow
        let overflow_host = "aw011-overflow.invalid";
        polite_wait(overflow_host, Duration::MAX).await;
        let res = tokio::time::timeout(
            Duration::from_millis(20),
            polite_wait(overflow_host, Duration::MAX),
        )
        .await;
        assert!(
            res.is_err(),
            "second polite_wait with Duration::MAX should clamp cleanly and wait instead of panicking"
        );
        RATE_LIMIT_MAP.lock().remove(overflow_host);

        // 2. RATE_LIMIT_MAP prunes expired entries (cooldown_until <= now) once cap is reached
        {
            let mut guard = RATE_LIMIT_MAP.lock();
            let past = Instant::now() - Duration::from_secs(5);
            let expired_entry = RateLimitEntry {
                last_slot: past,
                cooldown_until: past,
            };
            for i in 0..(RATE_LIMIT_MAP_MAX_ENTRIES + 64) {
                guard.insert(format!("aw011-expired-{i}.invalid"), expired_entry);
            }
        }
        let fresh_host = "aw011-fresh.invalid";
        polite_wait(fresh_host, Duration::from_nanos(1)).await;
        {
            let mut guard = RATE_LIMIT_MAP.lock();
            assert!(
                guard.len() <= RATE_LIMIT_MAP_MAX_ENTRIES,
                "RATE_LIMIT_MAP exceeded cap after pruning: {}",
                guard.len()
            );
            assert!(
                !guard.contains_key("aw011-expired-0.invalid"),
                "expired entries must be pruned when cap is exceeded"
            );
            guard.remove(fresh_host);
        }
    }

    #[tokio::test]
    async fn polite_wait_retains_active_cooldowns_on_overflow_vb_l52() {
        let active_host = "vb-l52-active-cooldown.invalid";
        let trigger_host = "vb-l52-trigger-overflow.invalid";
        RATE_LIMIT_MAP.lock().remove(active_host);
        RATE_LIMIT_MAP.lock().remove(trigger_host);

        // First request schedules immediately and starts a 10s cooldown window.
        polite_wait(active_host, Duration::from_secs(10)).await;

        // Fill RATE_LIMIT_MAP past capacity with expired entries.
        {
            let mut guard = RATE_LIMIT_MAP.lock();
            let past = Instant::now() - Duration::from_secs(30);
            let expired = RateLimitEntry {
                last_slot: past,
                cooldown_until: past,
            };
            for i in 0..(RATE_LIMIT_MAP_MAX_ENTRIES + 32) {
                guard.insert(format!("vb-l52-exp-{i}.invalid"), expired);
            }
        }

        // Trigger overflow pruning via another host.
        polite_wait(trigger_host, Duration::from_millis(1)).await;

        // Active cooldown entry MUST survive overflow pruning and still enforce waiting.
        assert!(
            RATE_LIMIT_MAP.lock().contains_key(active_host),
            "host still inside active cooldown must NOT be evicted on overflow"
        );
        let second = tokio::time::timeout(
            Duration::from_millis(30),
            polite_wait(active_host, Duration::from_secs(10)),
        )
        .await;
        assert!(
            second.is_err(),
            "second polite_wait for active host must still wait for remaining cooldown"
        );

        let mut guard = RATE_LIMIT_MAP.lock();
        guard.remove(active_host);
        guard.remove(trigger_host);
    }

    #[tokio::test]
    async fn http_pooled_client_retry_after_jitter_and_no_tls_retry_vb_m80() {
        use std::sync::atomic::AtomicUsize;

        // 1. Retry-After parser: delta seconds, HTTP-date (future & past), and invalid values.
        let now_utc = DateTime::parse_from_rfc3339("2026-10-21T07:28:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut h = HeaderMap::new();
        h.insert(RETRY_AFTER, HeaderValue::from_static("45"));
        assert_eq!(
            parse_retry_after_header(&h, now_utc),
            Some(Duration::from_secs(45))
        );
        h.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Wed, 21 Oct 2026 07:28:12 GMT"),
        );
        assert_eq!(
            parse_retry_after_header(&h, now_utc),
            Some(Duration::from_secs(12))
        );
        h.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Wed, 21 Oct 2026 07:27:00 GMT"),
        );
        assert_eq!(parse_retry_after_header(&h, now_utc), Some(Duration::ZERO));
        h.insert(RETRY_AFTER, HeaderValue::from_static("not-a-date"));
        assert_eq!(parse_retry_after_header(&h, now_utc), None);

        // 2. Backoff jitter spans [0.75, 1.25] of exponential base and honors Retry-After capped by remaining.
        let low = compute_retry_delay_with_unit(0, None, Duration::from_secs(30), 0.0);
        let high = compute_retry_delay_with_unit(0, None, Duration::from_secs(30), 1.0);
        assert!(
            low < high,
            "jitter must vary backoff delay ({low:?} vs {high:?})"
        );
        assert_eq!(low, Duration::from_millis(1125));
        assert_eq!(high, Duration::from_millis(1875));
        let ra_capped = compute_retry_delay_with_unit(
            0,
            Some(Duration::from_secs(10)),
            Duration::from_secs(3),
            0.5,
        );
        assert_eq!(ra_capped, Duration::from_secs(3));
        assert_eq!(MAX_CONNECT_TIMEOUT, Duration::from_secs(15));

        // 3. Shared pooled client is reused across hops (identical pointer, no per-hop rebuild).
        let u1 = Url::parse("https://example.gov.in/a").unwrap();
        let u2 = Url::parse("https://example.gov.in/b").unwrap();
        let pub_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let c1 = pooled_client_for_hop(&u1, "example.gov.in", &[pub_addr], false).expect("c1");
        let c2 = pooled_client_for_hop(&u2, "example.gov.in", &[pub_addr], false).expect("c2");
        assert!(
            std::ptr::eq(c1, c2),
            "pooled public client must be reused across hops without rebuilding rustls stores"
        );

        // ValidatingDnsResolver refuses pinning non-public IP when allow_private == false.
        let resolver = ValidatingDnsResolver::new(false);
        let priv_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        resolver.pin_host("evil.example", &[priv_addr]);
        assert!(
            resolver.pins.lock().is_empty(),
            "public resolver must refuse pinning private IPs"
        );

        // 4. Live 429 with `Retry-After: 0` retries immediately without sleeping 1.5s.
        let hits_429 = Arc::new(AtomicUsize::new(0));
        let hits_429_srv = Arc::clone(&hits_429);
        let (addr_429, _h429) = spawn_one_shot_http(move |_| {
            let cnt = Arc::clone(&hits_429_srv);
            async move {
                let n = cnt.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
                }
            }
        })
        .await;
        let start_429 = Instant::now();
        let res_429 = fetch_url(
            &format!("http://{addr_429}/rate"),
            &FetchOptions {
                require_https: false,
                allow_private: true,
                respect_robots: false,
                min_request_interval: Duration::ZERO,
                max_retries: 2,
                ..Default::default()
            },
        )
        .await
        .expect("429 Retry-After: 0 should retry and succeed");
        assert_eq!(res_429.bytes, b"ok");
        assert_eq!(hits_429.load(Ordering::SeqCst), 2);
        assert!(
            start_429.elapsed() < Duration::from_secs(1),
            "Retry-After: 0 should retry immediately without waiting 1.5s (elapsed={:?})",
            start_429.elapsed()
        );

        // 5. Live 503 with `Retry-After: 300` exceeding tight total_timeout fails fast without sleeping 300s.
        let hits_503 = Arc::new(AtomicUsize::new(0));
        let hits_503_srv = Arc::clone(&hits_503);
        let (addr_503, _h503) = spawn_one_shot_http(move |_| {
            let cnt = Arc::clone(&hits_503_srv);
            async move {
                cnt.fetch_add(1, Ordering::SeqCst);
                b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 300\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            }
        })
        .await;
        let start_503 = Instant::now();
        let err_503 = fetch_url(
            &format!("http://{addr_503}/busy"),
            &FetchOptions {
                require_https: false,
                allow_private: true,
                respect_robots: false,
                min_request_interval: Duration::ZERO,
                total_timeout: Some(Duration::from_millis(300)),
                max_retries: 2,
                ..Default::default()
            },
        )
        .await
        .expect_err("503 with Retry-After > remaining deadline must fail without sleeping 300s");
        assert!(matches!(
            err_503,
            ConnectorError::HttpStatus { status: 503, .. }
        ));
        assert!(start_503.elapsed() < Duration::from_secs(1));
        assert_eq!(hits_503.load(Ordering::SeqCst), 1);

        // 6. Permanent TLS failure (talking HTTPS to a plain-HTTP endpoint -> InvalidContentType)
        //    MUST NOT be retried even with max_retries = 3.
        let tls_hits = Arc::new(AtomicUsize::new(0));
        let tls_hits_srv = Arc::clone(&tls_hits);
        let tls_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let tls_addr = tls_listener.local_addr().expect("addr");
        let _tls_srv = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = tls_listener.accept().await else {
                    break;
                };
                tls_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = sock.shutdown().await;
            }
        });
        let err_tls = fetch_url(
            &format!("https://{tls_addr}/tls-check"),
            &FetchOptions {
                require_https: true,
                allow_private: true,
                respect_robots: false,
                min_request_interval: Duration::ZERO,
                timeout: Duration::from_secs(5),
                max_retries: 3,
                ..Default::default()
            },
        )
        .await
        .expect_err("HTTPS to plain HTTP endpoint must fail TLS handshake");
        assert!(
            matches!(err_tls, ConnectorError::Http(_)),
            "expected ConnectorError::Http, got {err_tls:?}"
        );
        assert_eq!(
            tls_hits.load(Ordering::SeqCst),
            1,
            "permanent TLS failure must NOT be retried (expected 1 attempt)"
        );

        // 7. Transient transport failure (immediate TCP drop before response) IS retried and succeeds.
        let drop_hits = Arc::new(AtomicUsize::new(0));
        let drop_hits_srv = Arc::clone(&drop_hits);
        let drop_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let drop_addr = drop_listener.local_addr().expect("addr");
        let _drop_srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = drop_listener.accept().await else {
                    break;
                };
                let n = drop_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                if n == 0 {
                    // Abruptly drop socket without sending HTTP response (transient transport error)
                    drop(sock);
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nrecovered")
                        .await;
                    let _ = sock.shutdown().await;
                }
            }
        });
        let ok_drop = fetch_url(
            &format!("http://{drop_addr}/transient"),
            &FetchOptions {
                require_https: false,
                allow_private: true,
                respect_robots: false,
                min_request_interval: Duration::ZERO,
                timeout: Duration::from_secs(5),
                max_retries: 2,
                ..Default::default()
            },
        )
        .await
        .expect("transient TCP drop should be retried and succeed");
        assert_eq!(ok_drop.bytes, b"recovered");
        assert_eq!(drop_hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn backoff_exceeding_remaining_deadline_short_circuits_vb2_awd_l12() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        // 1. HTTP 503 WITHOUT Retry-After under a tight total_timeout (< min 1.125s exponential backoff)
        //    must short-circuit immediately and preserve ConnectorError::HttpStatus instead of sleeping
        //    until deadline and returning ConnectorError::Timeout.
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let (addr, _h) = spawn_one_shot_http(move |_| {
            let cnt = Arc::clone(&hits_srv);
            async move {
                cnt.fetch_add(1, Ordering::SeqCst);
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec()
            }
        })
        .await;

        let start = Instant::now();
        let err = fetch_url(
            &format!("http://{addr}/no-retry-after-503"),
            &FetchOptions {
                require_https: false,
                allow_private: true,
                respect_robots: false,
                min_request_interval: Duration::ZERO,
                total_timeout: Some(Duration::from_millis(450)),
                max_retries: 2,
                ..Default::default()
            },
        )
        .await
        .expect_err("503 with exponential backoff >= remaining must fail fast");

        assert!(
            matches!(err, ConnectorError::HttpStatus { status: 503, .. }),
            "expected ConnectorError::HttpStatus(503), got {err:?}"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "must not attempt a second request after backoff >= remaining"
        );
        assert!(
            start.elapsed() < Duration::from_millis(350),
            "must short-circuit immediately instead of sleeping remaining deadline (elapsed={:?})",
            start.elapsed()
        );

        // 2. Transient TCP drop WITHOUT Retry-After under a tight total_timeout (< 1.125s backoff)
        //    must short-circuit and return ConnectorError::Http instead of ConnectorError::Timeout.
        let drop_hits = Arc::new(AtomicUsize::new(0));
        let drop_hits_srv = Arc::clone(&drop_hits);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let drop_addr = listener.local_addr().expect("addr");
        let _drop_srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                drop_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                drop(sock);
            }
        });

        let start_drop = Instant::now();
        let err_drop = fetch_url(
            &format!("http://{drop_addr}/transient-tight"),
            &FetchOptions {
                require_https: false,
                allow_private: true,
                respect_robots: false,
                min_request_interval: Duration::ZERO,
                total_timeout: Some(Duration::from_millis(450)),
                max_retries: 2,
                ..Default::default()
            },
        )
        .await
        .expect_err("transient drop with backoff >= remaining must fail fast");
        assert!(
            matches!(err_drop, ConnectorError::Http(_)),
            "expected ConnectorError::Http, got {err_drop:?}"
        );
        assert_eq!(drop_hits.load(Ordering::SeqCst), 1);
        assert!(
            start_drop.elapsed() < Duration::from_millis(350),
            "must short-circuit immediately on transient error (elapsed={:?})",
            start_drop.elapsed()
        );
    }
}
