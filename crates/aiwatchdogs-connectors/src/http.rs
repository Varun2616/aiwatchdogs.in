//! SSRF-safe, DNS-pinned, compression-bomb-immune, Slow-Loris-hardened HTTP fetcher,
//! RFC 9309 `robots.txt` parser, and per-host polite rate limiter.

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use flate2::read::MultiGzDecoder;
use futures_util::StreamExt;
use parking_lot::Mutex;
use reqwest::header::{
    ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, LOCATION,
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

static RATE_LIMIT_MAP: LazyLock<Mutex<HashMap<String, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
const RATE_LIMIT_MAP_MAX_ENTRIES: usize = 4096;
const MAX_POLITE_INTERVAL_FALLBACK: Duration = Duration::from_secs(365 * 24 * 60 * 60);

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
        target: Instant,
        prev: Option<Instant>,
        armed: bool,
    }
    impl Drop for RateLimitRollback {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            let mut guard = RATE_LIMIT_MAP.lock();
            if guard.get(&self.key).copied() == Some(self.target) {
                if let Some(prev) = self.prev {
                    guard.insert(self.key.clone(), prev);
                } else {
                    guard.remove(&self.key);
                }
            }
        }
    }

    let key = host.trim().to_ascii_lowercase();
    let (sleep_until, prev) = {
        let mut guard = RATE_LIMIT_MAP.lock();
        let now = Instant::now();
        let prev = guard.get(&key).copied();
        if guard.len() >= RATE_LIMIT_MAP_MAX_ENTRIES {
            guard.retain(|k, v| k == &key || *v > now);
            while guard.len() >= RATE_LIMIT_MAP_MAX_ENTRIES {
                if let Some(oldest_key) = guard
                    .iter()
                    .filter(|(k, _)| *k != &key)
                    .min_by_key(|(_, v)| *v)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }
        let target = match prev {
            Some(last) => match last.checked_add(min_interval) {
                Some(next) if next > now => next,
                Some(_) => now,
                None => last
                    .checked_add(MAX_POLITE_INTERVAL_FALLBACK)
                    .filter(|&next| next > now)
                    .unwrap_or(now),
            },
            None => now,
        };
        guard.insert(key.clone(), target);
        (target, prev)
    };
    let mut rollback = RateLimitRollback {
        key,
        target: sleep_until,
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

fn build_pinned_client(
    parsed: &Url,
    host_nodot: &str,
    addrs: &[SocketAddr],
    user_agent: &str,
    hop_timeout: Duration,
) -> Result<reqwest::Client, ConnectorError> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(hop_timeout.max(Duration::from_millis(10)))
        .user_agent(user_agent);

    if matches!(parsed.host(), Some(Host::Domain(_))) {
        if let Some(raw_host) = parsed.host_str() {
            builder = builder.resolve_to_addrs(raw_host, addrs);
            if raw_host != host_nodot {
                builder = builder.resolve_to_addrs(host_nodot, addrs);
            }
        } else {
            builder = builder.resolve_to_addrs(host_nodot, addrs);
        }
    }

    builder
        .build()
        .map_err(|e| ConnectorError::Http(format!("Failed building pinned HTTP client: {e}")))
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
                )));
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
                )));
            }
            let client =
                build_pinned_client(&parsed_r, &host_r, &addrs_r, &opts.user_agent, remaining)?;
            let resp = tokio::time::timeout_at(
                tokio_deadline,
                client
                    .get(current_robots.as_str())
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
                if e.is_timeout() {
                    ConnectorError::Timeout(format!(
                        "robots.txt request for '{host_key}' timed out: {e}"
                    ))
                } else {
                    ConnectorError::Http(format!(
                        "Unable to fetch robots.txt for '{host_key}': {e}; failing closed."
                    ))
                }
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
                    )));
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
                    )));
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
                )));
            }
            if status == 429 || (500..=599).contains(&status) {
                return Err(ConnectorError::HttpStatus {
                    url: current_robots.clone(),
                    status,
                });
            }
            if status != 200 {
                return Err(ConnectorError::AccessDenied(format!(
                    "Unable to verify robots.txt for '{host_key}' (HTTP {status}); failing closed."
                )));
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
                .map_err(|e| match e {
                    ConnectorError::Timeout(m) => ConnectorError::Timeout(m),
                    other => ConnectorError::AccessDenied(format!(
                        "robots.txt for '{host_key}' failed validation: {other}"
                    )),
                })?;
            let effective_robots: Vec<u8> = if encodings.is_empty() {
                if raw_robots.starts_with(&[0x1f, 0x8b]) {
                    return Err(ConnectorError::AccessDenied(format!(
                        "robots.txt for '{host_key}' returned compressed gzip payload without identity text; failing closed."
                    )));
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
                )));
            };
            let decoded = String::from_utf8_lossy(&effective_robots).into_owned();
            let decoded_trimmed =
                decoded.trim_start_matches(|c: char| c == '\u{feff}' || c.is_whitespace());
            if ct.contains("html") || decoded_trimmed.starts_with('<') {
                return Err(ConnectorError::AccessDenied(format!(
                    "robots.txt for '{host_key}' returned HTML instead of robots directives; failing closed."
                )));
            }
            body = decoded;
            fetched_ok = true;
            break;
        }

        if !fetched_ok {
            return Err(ConnectorError::AccessDenied(format!(
                "robots.txt for '{host_key}' exceeded maximum redirects."
            )));
        }

        robots_cache.insert(cache_key.clone(), RobotsRules::parse(&body));
    }

    let rules = robots_cache.get(&cache_key);
    if let Some(r) = rules {
        if !r.can_fetch(target_url, &opts.user_agent) {
            return Err(ConnectorError::AccessDenied(format!(
                "robots.txt on '{host_key}' disallows fetching {target_url:?} for {}.",
                opts.user_agent
            )));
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
) -> Result<Vec<u8>, ConnectorError> {
    if let Some(cl_val) = resp.headers().get(CONTENT_LENGTH) {
        if let Ok(cl_str) = cl_val.to_str() {
            if let Ok(cl_num) = cl_str.trim().parse::<u64>() {
                if cl_num > max_bytes as u64 {
                    return Err(ConnectorError::SizeLimitExceeded(format!(
                        "Remote artifact {url_label} declares Content-Length={cl_num} bytes, exceeding limit of {max_bytes} bytes."
                    )));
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
            )));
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
                    )));
                }
                buf.extend_from_slice(&chunk);
            }
            Some(Err(err)) => {
                if err.is_timeout() || Instant::now() >= deadline {
                    return Err(ConnectorError::Timeout(format!(
                        "Remote download {url_label} exceeded total wall-clock deadline: {err}"
                    )));
                }
                return Err(ConnectorError::Http(format!(
                    "Stream read error for {url_label}: {err}"
                )));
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

        let attempt_res: Result<FetchedBytes, ConnectorError> = async {
            let mut current_url = url.to_string();

            for _hop in 0..=opts.max_redirects {
                if Instant::now() >= deadline {
                    return Err(ConnectorError::Timeout(format!(
                        "Remote download {current_url} exceeded total wall-clock deadline ({:.2}s).",
                        effective_total.as_secs_f64()
                    )));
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
                    let delay = check_robots_permission(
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
                    )));
                }
                let hop_timeout = remaining.min(opts.timeout);
                let client =
                    build_pinned_client(&parsed, &host_nodot, &addrs, &opts.user_agent, hop_timeout)?;

                let resp = tokio::time::timeout_at(
                    tokio_deadline,
                    client
                        .get(current_url.as_str())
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
                    if e.is_timeout() {
                        ConnectorError::Timeout(format!("HTTP timeout for {current_url}: {e}"))
                    } else {
                        ConnectorError::Http(format!("HTTP request failed for {current_url}: {e}"))
                    }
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
                        )));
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
                    )));
                }

                if !(200..300).contains(&status) {
                    return Err(ConnectorError::HttpStatus {
                        url: current_url.clone(),
                        status,
                    });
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
                    )));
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
                                    )));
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
                                )));
                            }
                        }
                        if is_access_denied_block_page(inspect_slice, &snippet_lower) {
                            return Err(ConnectorError::AccessDenied(format!(
                                "Remote source {url} is gated by a CAPTCHA/anti-bot check ('access denied'). Per IT Act Sec 43 policy, please download the official file manually and audit locally."
                            )));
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

            Err(ConnectorError::TooManyRedirects(opts.max_redirects))
        }
        .await;

        match attempt_res {
            Ok(fetched) => return Ok(fetched),
            Err(err) => {
                let retryable = match &err {
                    ConnectorError::HttpStatus { status, .. } => {
                        RETRYABLE_STATUSES.contains(status)
                    }
                    ConnectorError::Http(_) => true,
                    _ => false,
                };
                if retryable && attempt + 1 < max_attempts && Instant::now() < deadline {
                    let backoff_secs = (1.5_f64 * (1u32 << attempt.min(4)) as f64).min(
                        deadline
                            .saturating_duration_since(Instant::now())
                            .as_secs_f64(),
                    );
                    if backoff_secs > 0.0 {
                        tracing::debug!(
                            url,
                            attempt = attempt + 1,
                            backoff_secs,
                            "Retrying transient HTTP fetch error"
                        );
                        tokio::time::sleep(Duration::from_secs_f64(backoff_secs)).await;
                    }
                    continue;
                }
                return Err(err);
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

        // 2. RATE_LIMIT_MAP prunes expired entries (*v <= now) once cap is reached
        {
            let mut guard = RATE_LIMIT_MAP.lock();
            let past = Instant::now() - Duration::from_secs(5);
            for i in 0..(RATE_LIMIT_MAP_MAX_ENTRIES + 64) {
                guard.insert(format!("aw011-expired-{i}.invalid"), past);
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
}
