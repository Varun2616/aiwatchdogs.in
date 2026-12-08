//! Persistent contributor agent configuration with atomic `0600` persistence,
//! advisory file locking (`fs2`), safe directory permission handling, private temp
//! fallback discovery, and an atomic file-locked daily paid-provider spend ledger.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
#[cfg(unix)]
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{SecondsFormat, Utc};
use fs2::FileExt;
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tempfile::Builder as TempfileBuilder;
use thiserror::Error;
use url::Url;

use crate::identity::detect_github_handle;

pub const DEFAULT_HUB_URL: &str = "https://aiwatchdogs.in";
pub const ENV_CONFIG_PATH: &str = "AIWATCHDOGS_CONFIG_PATH";
pub const ENV_API_TOKEN: &str = "AIWATCHDOGS_API_TOKEN";
pub const ENV_HANDLE: &str = "AIWATCHDOGS_HANDLE";
pub const ENV_HUB_URL: &str = "AIWATCHDOGS_HUB_URL";
pub const ENV_INSTANCE_ID: &str = "AIWATCHDOGS_INSTANCE_ID";
pub const AGENTS_DIRNAME: &str = "agents";
pub const LEGACY_NODE_FILENAME: &str = "node.json";
pub const DEFAULT_SPEND_LEDGER_FILENAME: &str = "spend_ledger.json";
pub const DEFAULT_FREE_MAX_TASKS: u64 = 0;
pub const DEFAULT_PAID_MAX_TASKS: u64 = 5;
pub const RESERVATION_TTL_SECONDS: f64 = 600.0;
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_SPEND_LEDGER_BYTES: u64 = 4 * 1024 * 1024;
pub const FILE_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

pub const LOOPBACK_HOSTS: &[&str] = &["localhost", "127.0.0.1", "::1", "[::1]"];

static HANDLE_FILE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{0,63}$").expect("valid HANDLE_FILE_RE"));

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Several agents are saved on this machine ({}). Pass --handle <HANDLE> (or set AIWATCHDOGS_HANDLE) to choose one.", .0.join(", "))]
    AmbiguousConfig(Vec<String>),

    #[error("Saved credentials for @{handle} exist for multiple hubs ({}). Pass --hub <HUB_URL> (or set AIWATCHDOGS_HUB_URL) to choose one.", .hubs.join(", "))]
    AmbiguousHub { handle: String, hubs: Vec<String> },

    #[error("Invalid Hub URL: {0}")]
    InvalidUrl(String),

    #[error("Invalid handle: {0}")]
    InvalidHandle(String),

    #[error("Permission / path safety error: {0}")]
    Permission(String),

    #[error("Invalid configuration or ledger value: {0}")]
    InvalidValue(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

fn default_hub_url() -> String {
    DEFAULT_HUB_URL.to_string()
}

fn default_provider() -> String {
    "rule-engine".to_string()
}

fn default_model() -> String {
    "deterministic-rust-v1".to_string()
}

fn default_mode() -> String {
    "auto".to_string()
}

fn default_region() -> String {
    "IN".to_string()
}

/// Saved configuration for a local AI Watchdogs contributor node.
///
/// Implements a custom [`fmt::Debug`] that always redacts `api_token` via [`mask_token`].
#[derive(Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    #[serde(default)]
    pub handle: String,
    #[serde(default = "default_hub_url")]
    pub hub_url: String,
    #[serde(default)]
    pub api_token: String,
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default)]
    pub coding_agent: String,
    #[serde(default)]
    pub coding_agent_model: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default)]
    pub max_tasks: u64,
    #[serde(default)]
    pub max_usd: f64,
    #[serde(default)]
    pub daily_max_usd: Option<f64>,
    #[serde(default)]
    pub allow_paid_provider: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            handle: String::new(),
            hub_url: default_hub_url(),
            api_token: String::new(),
            provider: default_provider(),
            model: default_model(),
            coding_agent: String::new(),
            coding_agent_model: String::new(),
            mode: default_mode(),
            region: default_region(),
            max_tasks: DEFAULT_FREE_MAX_TASKS,
            max_usd: 0.0,
            daily_max_usd: None,
            allow_paid_provider: false,
        }
    }
}

impl fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked = if self.api_token.trim().is_empty() {
            String::new()
        } else {
            mask_token(&self.api_token)
        };
        f.debug_struct("AgentConfig")
            .field("handle", &self.handle)
            .field("hub_url", &self.hub_url)
            .field("api_token", &masked)
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field("coding_agent", &self.coding_agent)
            .field("coding_agent_model", &self.coding_agent_model)
            .field("mode", &self.mode)
            .field("region", &self.region)
            .field("max_tasks", &self.max_tasks)
            .field("max_usd", &self.max_usd)
            .field("daily_max_usd", &self.daily_max_usd)
            .field("allow_paid_provider", &self.allow_paid_provider)
            .finish()
    }
}

impl AgentConfig {
    pub fn new(handle: impl Into<String>, hub_url: impl Into<String>) -> Self {
        Self {
            handle: handle.into(),
            hub_url: hub_url.into(),
            ..Self::default()
        }
    }

    pub fn normalized_hub_url(&self) -> String {
        self.hub_url.trim().trim_end_matches('/').to_string()
    }

    pub fn normalized_hub_origin(&self) -> String {
        normalize_hub_origin(&self.hub_url)
    }

    pub fn effective_daily_max_usd(&self) -> f64 {
        match self.daily_max_usd {
            Some(d) => {
                if d.is_finite() && d >= 0.0 {
                    d
                } else {
                    0.0
                }
            }
            None => {
                if self.max_usd.is_finite() && self.max_usd >= 0.0 {
                    self.max_usd
                } else {
                    0.0
                }
            }
        }
    }

    pub fn profile_url(&self) -> String {
        let base = self.normalized_hub_url();
        let h = self.handle.trim();
        if h.is_empty() {
            base
        } else {
            format!("{base}/a/{h}")
        }
    }
}

/// Return a masked representation of an API token suitable for terminal display & Debug logs.
/// Returns `"***"` for non-empty tokens shorter than 20 characters so short tokens never leak
/// most of their entropy.
pub fn mask_token(token: &str) -> String {
    let cleaned = token.trim();
    if cleaned.is_empty() {
        return "(not registered)".to_string();
    }
    let chars: Vec<char> = cleaned.chars().collect();
    if chars.len() < 20 {
        return "***".to_string();
    }
    let prefix: String = chars[..6].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}...{suffix}")
}

/// Normalize a Hub URL into a canonical origin (+ optional base path) for credential scoping.
pub fn normalize_hub_origin(url: &str) -> String {
    let raw = url.trim();
    if raw.is_empty() {
        return String::new();
    }
    let candidate = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let Ok(parsed) = Url::parse(&candidate) else {
        return raw.trim_end_matches('/').to_ascii_lowercase();
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    let Some(raw_host) = parsed.host_str() else {
        return raw.trim_end_matches('/').to_ascii_lowercase();
    };
    let mut hostname = raw_host.to_ascii_lowercase();
    if hostname == "www.aiwatchdogs.in" {
        hostname = "aiwatchdogs.in".to_string();
    }
    let port = parsed.port();
    let is_default_port =
        (scheme == "https" && port == Some(443)) || (scheme == "http" && port == Some(80));
    let host_fmt = if hostname.contains(':') && !hostname.starts_with('[') {
        format!("[{hostname}]")
    } else {
        hostname
    };
    let netloc = match port {
        Some(p) if !is_default_port => format!("{host_fmt}:{p}"),
        _ => host_fmt,
    };
    let path = parsed.path().trim_end_matches('/');
    format!("{scheme}://{netloc}{path}")
}

/// Validate a Hub URL strictly (HTTPS required for non-loopback hosts, no query/fragment/userinfo).
pub fn validate_hub_url(url: &str) -> Result<String, String> {
    validate_hub_url_opts(url, false)
}

/// Validate a Hub URL with optional `allow_insecure_http` override for trusted private networks.
pub fn validate_hub_url_opts(url: &str, allow_insecure_http: bool) -> Result<String, String> {
    let raw = url.trim().trim_end_matches('/');
    if raw.is_empty() {
        return Err("Hub URL cannot be empty.".to_string());
    }
    if raw
        .chars()
        .any(|c| (c as u32) < 32 || (c as u32) == 127 || c.is_whitespace())
    {
        return Err("Hub URL must not contain whitespace or control characters.".to_string());
    }
    if raw.contains('?') || raw.contains('#') {
        return Err("Hub URL must not include query string or fragment components.".to_string());
    }
    let parsed = Url::parse(raw).map_err(|e| format!("Invalid Hub URL: {e}"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "Unsupported Hub URL scheme {scheme:?}; use https://."
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Hub URL must not embed credentials.".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("Hub URL must not include query string or fragment components.".to_string());
    }
    let Some(host_raw) = parsed.host_str() else {
        return Err("Hub URL must specify a hostname.".to_string());
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty() {
        return Err("Hub URL must specify a hostname.".to_string());
    }
    let is_loopback = LOOPBACK_HOSTS.contains(&host.as_str())
        || host.trim_matches(|c| c == '[' || c == ']') == "::1";
    if scheme == "http" && !allow_insecure_http && !is_loopback {
        return Err(format!(
            "Refusing insecure cleartext http:// Hub URL for non-loopback host {host:?}. \
             Use https:// (or pass --allow-insecure-http only for trusted private networks)."
        ));
    }
    Ok(raw.to_string())
}

pub fn clean_handle(handle: Option<&str>) -> String {
    handle
        .unwrap_or("")
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase()
}

pub fn is_safe_handle_filename(handle: &str) -> bool {
    HANDLE_FILE_RE.is_match(handle)
}

fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = home_dir_live() {
            return home.join(rest);
        }
    } else if trimmed == "~" {
        if let Some(home) = home_dir_live() {
            return home;
        }
    }
    PathBuf::from(trimmed)
}

fn home_dir_live() -> Option<PathBuf> {
    if let Ok(h) = env::var("HOME") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    dirs::home_dir()
}

/// Default base directory `~/.config/aiwatchdogs`.
pub fn default_config_dir() -> PathBuf {
    home_dir_live()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("aiwatchdogs")
}

/// Default legacy single-agent config path `~/.config/aiwatchdogs/config.json`.
pub fn default_config_path() -> PathBuf {
    default_config_dir().join("config.json")
}

/// Directory holding one credential file per handle (`~/.config/aiwatchdogs/agents`).
pub fn get_agents_dir() -> PathBuf {
    default_config_dir().join(AGENTS_DIRNAME)
}

/// Compute a deterministic 12-hex-char directory-safe scope key from a normalized Hub origin.
pub fn hub_origin_scope_key(hub_url: &str) -> String {
    let origin = normalize_hub_origin(hub_url);
    let effective = if origin.is_empty() {
        normalize_hub_origin(DEFAULT_HUB_URL)
    } else {
        origin
    };
    let mut hasher = Sha256::new();
    hasher.update(effective.as_bytes());
    let digest = hex::encode(hasher.finalize());
    digest[..12].to_string()
}

fn parse_agent_filename_stem(stem: &str) -> Option<(&str, Option<&str>)> {
    if HANDLE_FILE_RE.is_match(stem) {
        return Some((stem, None));
    }
    let (handle_part, hub_key) = stem.split_once('.')?;
    if HANDLE_FILE_RE.is_match(handle_part)
        && hub_key.len() == 12
        && hub_key
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Some((handle_part, Some(hub_key)));
    }
    None
}

/// Per-handle credential file path, rejecting unsafe filename characters.
pub fn get_handle_config_path(handle: &str) -> Result<PathBuf, ConfigError> {
    let cleaned = clean_handle(Some(handle));
    if !HANDLE_FILE_RE.is_match(&cleaned) {
        return Err(ConfigError::InvalidHandle(format!(
            "Invalid handle {handle:?}: use lowercase letters, digits, hyphens or underscores."
        )));
    }
    Ok(get_agents_dir().join(format!("{cleaned}.json")))
}

/// Per-handle, per-hub-origin credential file path (`~/.config/aiwatchdogs/agents/<handle>.<hub12>.json`).
pub fn get_handle_hub_config_path(handle: &str, hub_url: &str) -> Result<PathBuf, ConfigError> {
    let cleaned = clean_handle(Some(handle));
    if !HANDLE_FILE_RE.is_match(&cleaned) {
        return Err(ConfigError::InvalidHandle(format!(
            "Invalid handle {handle:?}: use lowercase letters, digits, hyphens or underscores."
        )));
    }
    let key = hub_origin_scope_key(hub_url);
    Ok(get_agents_dir().join(format!("{cleaned}.{key}.json")))
}

fn collect_agent_files_for_handle(agents_dir: &Path, cleaned_handle: &str) -> Vec<PathBuf> {
    if !HANDLE_FILE_RE.is_match(cleaned_handle) {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(agents_dir) else {
        return Vec::new();
    };
    let mut scoped = Vec::new();
    let mut legacy = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Some((h, hub_key)) = parse_agent_filename_stem(stem) {
            if h == cleaned_handle {
                if hub_key.is_some() {
                    scoped.push(p);
                } else {
                    legacy.push(p);
                }
            }
        }
    }
    scoped.sort();
    legacy.sort();
    scoped.extend(legacy);
    scoped
}

/// Explicit config path pinned via CLI override or `AIWATCHDOGS_CONFIG_PATH`.
pub fn explicit_config_path(override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = override_path {
        return Some(expand_tilde_path(&p.to_string_lossy()));
    }
    if let Ok(raw) = env::var(ENV_CONFIG_PATH) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(expand_tilde_path(trimmed));
        }
    }
    None
}

/// Portable Unix `O_NOFOLLOW` flag across Linux (x86_64/arm64/etc.), macOS, and BSDs.
#[cfg(unix)]
pub(crate) const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        0
    }
};

/// Portable Unix `O_DIRECTORY` flag across Linux, macOS, and BSDs (zero `unsafe`).
#[cfg(unix)]
pub(crate) const UNIX_O_DIRECTORY: i32 = {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        0x0010_0000
    }
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    {
        0x0002_0000
    }
    #[cfg(target_os = "netbsd")]
    {
        0x0020_0000
    }
    #[cfg(target_os = "dragonfly")]
    {
        0x0800_0000
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o040000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0o200000
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        0
    }
};

/// Portable Unix `O_NONBLOCK` flag across Linux, macOS, and BSDs (zero `unsafe`).
#[cfg(unix)]
pub(crate) const UNIX_O_NONBLOCK: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        0x0004
    }
    #[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
    {
        0x0080
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0o4000
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        0
    }
};

/// Strip trailing path separators while preserving root `/` (or Windows drive roots),
/// preventing POSIX `lstat("symlink/")` from dereferencing a directory symlink.
pub(crate) fn strip_trailing_path_separators(path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() {
            return path.to_path_buf();
        }
        let mut end = bytes.len();
        while end > 1 && bytes[end - 1] == b'/' {
            end -= 1;
        }
        PathBuf::from(std::ffi::OsString::from_vec(bytes[..end].to_vec()))
    }
    #[cfg(not(unix))]
    {
        let raw = path.to_string_lossy();
        let trimmed = raw.trim_end_matches(['/', '\\']);
        if trimmed.is_empty() && !raw.is_empty() {
            PathBuf::from(&raw[..1])
        } else if trimmed.len() == 2 && trimmed.ends_with(':') && raw.len() > 2 {
            PathBuf::from(format!("{trimmed}\\"))
        } else {
            PathBuf::from(trimmed)
        }
    }
}

pub fn is_eloop_error(err: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(40)
    }
    #[cfg(target_os = "freebsd")]
    {
        // FreeBSD open(..., O_NOFOLLOW) returns EMLINK (31) on symlinks; ELOOP is 62.
        matches!(err.raw_os_error(), Some(62 | 31))
    }
    #[cfg(target_os = "netbsd")]
    {
        // NetBSD open(..., O_NOFOLLOW) returns EFTYPE (79) on symlinks; ELOOP is 62.
        matches!(err.raw_os_error(), Some(62 | 79))
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "dragonfly",
        target_os = "openbsd"
    ))]
    {
        err.raw_os_error() == Some(62)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        let _ = err;
        false
    }
}

/// Open an existing file read-only without following symlinks and without blocking on FIFOs
/// (`O_NOFOLLOW | O_NONBLOCK` on Unix).
pub fn open_file_read_nofollow(path: &Path) -> Result<File, std::io::Error> {
    open_file_read_nofollow_nonblock(path)
}

/// Open an existing file read-only without following symlinks and without blocking on FIFOs
/// (`O_NOFOLLOW | O_NONBLOCK` on Unix).
pub(crate) fn open_file_read_nofollow_nonblock(path: &Path) -> Result<File, std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    opts.open(path)
}

/// Open an existing directory read-only without following symlinks (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW`
/// on Unix) after stripping trailing separators so `fstat`/`fchmod` cannot follow a swapped symlink.
#[cfg(unix)]
pub(crate) fn open_dir_read_nofollow(path: &Path) -> Result<File, std::io::Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let clean = strip_trailing_path_separators(path);
    let mut opts = OpenOptions::new();
    opts.read(true);
    let flags = UNIX_O_DIRECTORY | UNIX_O_NOFOLLOW;
    if flags != 0 {
        opts.custom_flags(flags);
    }
    opts.open(&clean)
}

#[cfg(unix)]
fn is_enotdir_error(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::NotADirectory || err.raw_os_error() == Some(20)
}

#[cfg(unix)]
fn parse_proc_self_status_euid(status_text: &str) -> Option<u32> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let _real = parts.next()?;
            let effective = parts.next()?;
            return effective.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(unix)]
fn detect_unix_effective_uid_from_proc_status() -> Option<u32> {
    let file = File::open("/proc/self/status").ok()?;
    let mut text = String::new();
    file.take(65_536).read_to_string(&mut text).ok()?;
    parse_proc_self_status_euid(&text)
}

#[cfg(unix)]
fn detect_unix_effective_uid_from_tempfile() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    tempfile::tempfile()
        .ok()
        .and_then(|f| f.metadata().ok())
        .map(|m| m.uid())
}

#[cfg(unix)]
fn detect_unix_effective_uid_from_id_cmd() -> Option<u32> {
    let mut cmd = std::process::Command::new("id");
    cmd.arg("-u");
    let (status, stdout, _) =
        crate::identity::run_command_with_timeout(cmd, Duration::from_secs(2), false)?;
    if !status.success() {
        return None;
    }
    String::from_utf8_lossy(&stdout).trim().parse::<u32>().ok()
}

/// Determine the current process's effective Unix UID portably across Linux (including under
/// `PR_SET_DUMPABLE=0` where `stat("/proc/self").uid()` reports `0`), macOS, BSD, and containers
/// without `/proc` mounted (without `unsafe` code).
#[cfg(unix)]
pub fn current_process_uid() -> Option<u32> {
    static CACHED_UID: OnceLock<u32> = OnceLock::new();
    if let Some(&uid) = CACHED_UID.get() {
        return Some(uid);
    }
    let detected = detect_unix_effective_uid_from_proc_status()
        .or_else(detect_unix_effective_uid_from_tempfile)
        .or_else(detect_unix_effective_uid_from_id_cmd);
    if let Some(uid) = detected {
        let _ = CACHED_UID.set(uid);
    }
    detected
}

#[cfg(unix)]
pub(crate) fn require_current_process_uid() -> Result<u32, ConfigError> {
    current_process_uid().ok_or_else(|| {
        ConfigError::Permission(
            "Unable to determine effective Unix UID for ownership verification".into(),
        )
    })
}

#[cfg(not(unix))]
pub fn current_process_uid() -> Option<u32> {
    None
}

#[cfg(test)]
std::thread_local! {
    static TEST_TEMP_ROOT_OVERRIDE: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Private per-user temp credential directory used when `~/.config` is read-only (e.g. sandboxes).
pub fn fallback_temp_agents_dir() -> PathBuf {
    let suffix = match current_process_uid() {
        Some(uid) => uid.to_string(),
        None => format!("pid-{}", std::process::id()),
    };
    #[cfg(test)]
    let base_tmp = TEST_TEMP_ROOT_OVERRIDE
        .with(|cell| cell.borrow().clone())
        .unwrap_or_else(env::temp_dir);
    #[cfg(not(test))]
    let base_tmp = env::temp_dir();
    base_tmp
        .join(format!("aiwatchdogs-{suffix}"))
        .join(AGENTS_DIRNAME)
}

/// List handles that have a per-handle credential file in `~/.config/aiwatchdogs/agents`.
pub fn list_saved_handles() -> Vec<String> {
    list_saved_handles_in_dir(&get_agents_dir())
}

fn list_saved_handles_in_dir(agents_dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(agents_dir) else {
        return Vec::new();
    };
    let mut handles = BTreeSet::new();
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
            if let Some((h, _)) = parse_agent_filename_stem(stem) {
                handles.insert(h.to_string());
            }
        }
    }
    handles.into_iter().collect()
}

fn peek_handle(path: &Path) -> String {
    let Ok(mut file) = open_file_read_nofollow(path) else {
        return String::new();
    };
    let Ok(meta) = file.metadata() else {
        return String::new();
    };
    if !meta.file_type().is_file() {
        return String::new();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Some(uid) = current_process_uid() else {
            return String::new();
        };
        if meta.uid() != uid {
            return String::new();
        }
    }
    let mut raw = String::new();
    if std::io::Read::by_ref(&mut file)
        .take(1_048_576)
        .read_to_string(&mut raw)
        .is_err()
    {
        return String::new();
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) else {
        return String::new();
    };
    clean_handle(map.get("handle").and_then(Value::as_str))
}

fn resolve_per_handle_config_path(
    handle: &str,
    hub_url: Option<&str>,
) -> Result<PathBuf, ConfigError> {
    resolve_per_handle_config_path_in_dir(&get_agents_dir(), handle, hub_url)
}

fn resolve_per_handle_config_path_in_dir(
    agents_dir: &Path,
    handle: &str,
    hub_url: Option<&str>,
) -> Result<PathBuf, ConfigError> {
    let cleaned = clean_handle(Some(handle));
    if !HANDLE_FILE_RE.is_match(&cleaned) {
        return Err(ConfigError::InvalidHandle(format!(
            "Invalid handle {handle:?}: use lowercase letters, digits, hyphens or underscores."
        )));
    }
    let legacy_path = agents_dir.join(format!("{cleaned}.json"));
    if let Some(hub) = hub_url {
        if !normalize_hub_origin(hub).is_empty() {
            let key = hub_origin_scope_key(hub);
            let hub_path = agents_dir.join(format!("{cleaned}.{key}.json"));
            if fs::symlink_metadata(&hub_path).is_ok() {
                return Ok(hub_path);
            }
            if fs::symlink_metadata(&legacy_path).is_ok() {
                if let Ok(Some(ref existing)) = load_config_raw(&legacy_path) {
                    if existing.api_token.trim().is_empty()
                        || existing.hub_url.trim().is_empty()
                        || config_matches_hub_origin(existing, hub)
                    {
                        return Ok(legacy_path);
                    }
                }
            }
            return Ok(hub_path);
        }
    }

    let existing_files = collect_agent_files_for_handle(agents_dir, &cleaned);
    if existing_files.is_empty() {
        return Ok(legacy_path);
    }
    if existing_files.len() == 1 {
        return Ok(existing_files.into_iter().next().unwrap_or(legacy_path));
    }

    let mut distinct_hubs: BTreeSet<String> = BTreeSet::new();
    for p in &existing_files {
        if let Ok(Some(cfg)) = load_config_raw(p) {
            if !cfg.api_token.trim().is_empty() {
                let origin = normalize_hub_origin(&cfg.hub_url);
                if !origin.is_empty() {
                    distinct_hubs.insert(origin);
                }
            }
        }
    }
    if distinct_hubs.len() > 1 {
        return Err(ConfigError::AmbiguousHub {
            handle: cleaned,
            hubs: distinct_hubs.into_iter().collect(),
        });
    }
    Ok(existing_files.into_iter().next().unwrap_or(legacy_path))
}

/// Resolve the hub-scoped config file path for `handle` and `hub_url`, returning
/// `ConfigError::AmbiguousConfig` when several handles exist and `ConfigError::AmbiguousHub`
/// when one handle is saved across multiple distinct hub origins and no hub was selected.
pub fn get_config_path_for_hub(
    override_path: Option<&Path>,
    handle: Option<&str>,
    hub_url: Option<&str>,
) -> Result<PathBuf, ConfigError> {
    if let Some(pinned) = explicit_config_path(override_path) {
        return Ok(pinned);
    }
    let env_h = env::var(ENV_HANDLE).ok();
    let chosen = {
        let c1 = clean_handle(handle);
        if !c1.is_empty() {
            c1
        } else {
            clean_handle(env_h.as_deref())
        }
    };
    if !chosen.is_empty() {
        return resolve_per_handle_config_path(&chosen, hub_url);
    }
    let saved = list_saved_handles();
    if saved.is_empty() {
        return Ok(default_config_path());
    }
    let legacy_h = peek_handle(&default_config_path());
    let mut identities: BTreeSet<String> = saved.iter().cloned().collect();
    if !legacy_h.is_empty() {
        identities.insert(legacy_h);
    }
    if identities.len() == 1 {
        let only = identities.into_iter().next().unwrap_or_default();
        return resolve_per_handle_config_path(&only, hub_url);
    }
    Err(ConfigError::AmbiguousConfig(
        identities.into_iter().collect(),
    ))
}

/// Resolve the config file path for `handle`, returning `ConfigError::AmbiguousConfig`
/// when several saved identities exist and none was chosen.
pub fn get_config_path(
    override_path: Option<&Path>,
    handle: Option<&str>,
) -> Result<PathBuf, ConfigError> {
    get_config_path_for_hub(override_path, handle, None)
}

fn is_allowed_ancestor_symlink(path: &Path, meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // On macOS/BSD/Linux, top-level OS compatibility symlinks like `/tmp -> /private/tmp`,
        // `/var -> /private/var`, `/etc -> /private/etc` are root-owned at depth 1.
        if path.parent() == Some(Path::new("/"))
            && meta.uid() == 0
            && matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some("tmp" | "var" | "etc" | "bin" | "sbin" | "lib" | "lib64")
            )
        {
            return true;
        }
        // Legitimate symlinked $HOME roots (e.g. /home/user -> /data/home/user) are allowed when
        // the symlink itself is owned by current user or root and resolves to a user-owned dir.
        if let Some(home) = home_dir_live() {
            let clean_home = strip_trailing_path_separators(&home);
            let clean_path = strip_trailing_path_separators(path);
            if clean_path == clean_home || clean_home.starts_with(&clean_path) {
                if let Some(uid) = current_process_uid() {
                    if (meta.uid() == uid || meta.uid() == 0)
                        && fs::metadata(&clean_path)
                            .map(|tm| tm.is_dir() && (tm.uid() == uid || tm.uid() == 0))
                            .unwrap_or(false)
                    {
                        return true;
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (path, meta);
    false
}

/// Reject any symlinked ancestor directory along `path` (ignoring root-owned OS compatibility
/// links like `/var -> /private/var` on macOS and legitimate symlinked `$HOME` roots) so callers
/// cannot traverse symlinked parents or grandparents when reading or creating private directories.
pub(crate) fn verify_no_unsafe_ancestor_symlinks(path: &Path) -> Result<(), ConfigError> {
    let clean = strip_trailing_path_separators(path);
    let mut cursor = clean.parent();
    while let Some(anc) = cursor {
        if anc.as_os_str().is_empty() || anc == Path::new("/") || anc == Path::new(".") {
            break;
        }
        match fs::symlink_metadata(anc) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_allowed_ancestor_symlink(anc, &meta) {
                    return Err(ConfigError::Permission(format!(
                        "Refusing symlink ancestor directory: {}",
                        anc.display()
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(ConfigError::Io(e)),
        }
        cursor = anc.parent();
    }
    Ok(())
}

fn create_private_dir_0700(path: &Path) -> std::io::Result<()> {
    let clean = strip_trailing_path_separators(path);
    if let Some(parent) = clean.parent() {
        if !parent.as_os_str().is_empty() && parent != Path::new("/") && parent != Path::new(".") {
            match fs::symlink_metadata(parent) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() && !is_allowed_ancestor_symlink(parent, &meta)
                    {
                        return Err(std::io::Error::new(
                            ErrorKind::PermissionDenied,
                            format!("Refusing symlink parent directory: {}", parent.display()),
                        ));
                    }
                    if !meta.file_type().is_symlink() && !meta.file_type().is_dir() {
                        return Err(std::io::Error::new(
                            ErrorKind::PermissionDenied,
                            format!("Parent path is not a directory: {}", parent.display()),
                        ));
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    create_private_dir_0700(parent)?;
                }
                Err(e) => return Err(e),
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        match fs::DirBuilder::new().mode(0o700).create(&clean) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        match fs::create_dir(&clean) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Verify directory is owned by current user, not a symlink, and mode `0700` on Unix.
pub fn ensure_private_dir(path: &Path, create: bool) -> Result<PathBuf, ConfigError> {
    let clean_path = strip_trailing_path_separators(path);
    verify_no_unsafe_ancestor_symlinks(&clean_path)?;
    let meta = match fs::symlink_metadata(&clean_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if !create {
                return Err(ConfigError::Io(e));
            }
            create_private_dir_0700(&clean_path)?;
            fs::symlink_metadata(&clean_path)?
        }
        Err(e) => return Err(ConfigError::Io(e)),
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(ConfigError::Permission(format!(
            "Refusing non-directory or symlink directory path: {}",
            clean_path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir_file = open_dir_read_nofollow(&clean_path).map_err(|e| {
            if is_eloop_error(&e) || is_enotdir_error(&e) {
                ConfigError::Permission(format!(
                    "Refusing non-directory or symlink directory path: {}",
                    clean_path.display()
                ))
            } else {
                ConfigError::Io(e)
            }
        })?;
        let fd_meta = dir_file.metadata()?;
        if !fd_meta.file_type().is_dir() {
            return Err(ConfigError::Permission(format!(
                "Refusing non-directory path: {}",
                clean_path.display()
            )));
        }
        let uid = require_current_process_uid()?;
        if fd_meta.uid() != uid {
            return Err(ConfigError::Permission(format!(
                "Refusing directory not owned by current user: {}",
                clean_path.display()
            )));
        }
        let mode = fd_meta.permissions().mode();
        if mode & 0o077 != 0 {
            if !create {
                return Err(ConfigError::Permission(format!(
                    "Refusing directory with loose permissions ({:#o}): {}",
                    mode & 0o777,
                    clean_path.display()
                )));
            }
            dir_file.set_permissions(fs::Permissions::from_mode(0o700))?;
            let recheck = dir_file.metadata()?;
            if recheck.permissions().mode() & 0o077 != 0 {
                return Err(ConfigError::Permission(format!(
                    "Could not tighten directory permissions to 0700: {}",
                    clean_path.display()
                )));
            }
        }
    }

    Ok(clean_path)
}

fn looks_like_repo_checkout(path: &Path) -> bool {
    path.join(".git").exists()
        || path.join("Cargo.toml").is_file()
        || path
            .parent()
            .is_some_and(|p| p.join(".git").exists() || p.join("Cargo.toml").is_file())
}

fn canonicalize_with_existing_ancestor(path: &Path) -> PathBuf {
    let clean = strip_trailing_path_separators(path);
    if let Ok(c) = fs::canonicalize(&clean) {
        return c;
    }
    let mut suffix_parts: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor: Option<&Path> = Some(&clean);
    while let Some(cur) = cursor {
        if cur.as_os_str().is_empty() {
            break;
        }
        if let Ok(canon_ancestor) = fs::canonicalize(cur) {
            let mut out = canon_ancestor;
            for part in suffix_parts.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        if let Some(name) = cur.file_name() {
            suffix_parts.push(name.to_os_string());
            cursor = cur.parent();
        } else {
            break;
        }
    }
    clean
}

/// Return `true` ONLY when `path` is an AI Watchdogs application-owned config/cache/temp directory.
/// Never returns `true` for `$HOME`, `/`, git checkouts, or arbitrary user project directories.
pub fn is_app_owned_config_dir(path: &Path) -> bool {
    let clean = strip_trailing_path_separators(path);
    let resolved = if let Ok(c) = fs::canonicalize(&clean) {
        c
    } else {
        if clean
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return false;
        }
        canonicalize_with_existing_ancestor(&clean)
    };
    if resolved.parent().is_none() {
        return false;
    }
    if looks_like_repo_checkout(&resolved) || looks_like_repo_checkout(&clean) {
        return false;
    }
    if let Some(home) = home_dir_live() {
        let home_resolved = canonicalize_with_existing_ancestor(&home);
        if resolved == home_resolved {
            return false;
        }
    }
    let mut app_roots = vec![
        default_config_dir(),
        fallback_temp_agents_dir()
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(fallback_temp_agents_dir),
    ];
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            app_roots.push(expand_tilde_path(trimmed).join("aiwatchdogs"));
        }
    }
    for root in app_roots {
        let root_resolved = canonicalize_with_existing_ancestor(&root);
        if resolved == root_resolved || resolved.starts_with(&root_resolved) {
            return true;
        }
    }
    false
}

/// Validate directory chain safely: ONLY `chmod 0700` newly-created or app-owned `aiwatchdogs` dirs.
/// NEVER mutates permissions on `$HOME` or an existing user/shared directory when
/// `AIWATCHDOGS_CONFIG_PATH` points into one!
pub fn ensure_private_dir_chain(path: &Path, create: bool) -> Result<PathBuf, ConfigError> {
    let clean_path = strip_trailing_path_separators(path);
    verify_no_unsafe_ancestor_symlinks(&clean_path)?;
    if !create {
        if clean_path.file_name().and_then(|s| s.to_str()) == Some(AGENTS_DIRNAME) {
            if let Some(parent) = clean_path.parent() {
                ensure_private_dir(parent, false)?;
            }
        }
        return ensure_private_dir(&clean_path, false);
    }

    if clean_path.file_name().and_then(|s| s.to_str()) == Some(AGENTS_DIRNAME) {
        if let Some(parent) = clean_path.parent() {
            if is_app_owned_config_dir(parent) {
                ensure_private_dir(parent, true)?;
            }
        }
    }

    if is_app_owned_config_dir(&clean_path) {
        return ensure_private_dir(&clean_path, true);
    }

    let (existed, meta) = match fs::symlink_metadata(&clean_path) {
        Ok(m) => (true, m),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            create_private_dir_0700(&clean_path)?;
            (false, fs::symlink_metadata(&clean_path)?)
        }
        Err(e) => return Err(ConfigError::Io(e)),
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(ConfigError::Permission(format!(
            "Refusing non-directory or symlink directory path: {}",
            clean_path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir_file = open_dir_read_nofollow(&clean_path).map_err(|e| {
            if is_eloop_error(&e) || is_enotdir_error(&e) {
                ConfigError::Permission(format!(
                    "Refusing non-directory or symlink directory path: {}",
                    clean_path.display()
                ))
            } else {
                ConfigError::Io(e)
            }
        })?;
        let fd_meta = dir_file.metadata()?;
        if !fd_meta.file_type().is_dir() {
            return Err(ConfigError::Permission(format!(
                "Refusing non-directory path: {}",
                clean_path.display()
            )));
        }
        let uid = require_current_process_uid()?;
        if fd_meta.uid() != uid {
            return Err(ConfigError::Permission(format!(
                "Refusing directory not owned by current user: {}",
                clean_path.display()
            )));
        }
        if !existed && (fd_meta.permissions().mode() & 0o077 != 0) {
            dir_file.set_permissions(fs::Permissions::from_mode(0o700))?;
            let recheck = dir_file.metadata()?;
            if recheck.permissions().mode() & 0o077 != 0 {
                return Err(ConfigError::Permission(format!(
                    "Could not tighten newly created directory permissions to 0700: {}",
                    clean_path.display()
                )));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = existed;

    Ok(clean_path)
}

fn is_owned_regular_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Some(uid) = current_process_uid() else {
            return false;
        };
        if meta.uid() != uid {
            return false;
        }
    }
    true
}

/// Acquire an exclusive advisory file lock (`fs2`) on a sibling `.<name>.lock` file.
pub struct AdvisoryFileLock {
    file: File,
}

impl Drop for AdvisoryFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn effective_parent_dir(target_path: &Path) -> Result<&Path, ConfigError> {
    match target_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => Ok(p),
        Some(_) => Ok(Path::new(".")),
        None => Err(ConfigError::InvalidValue(
            "Target path has no parent directory".into(),
        )),
    }
}

fn is_lock_contended_error(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::WouldBlock {
        return true;
    }
    let contended = fs2::lock_contended_error();
    if let (Some(a), Some(b)) = (err.raw_os_error(), contended.raw_os_error()) {
        return a == b;
    }
    false
}

pub fn acquire_file_lock(target_path: &Path) -> Result<AdvisoryFileLock, ConfigError> {
    acquire_file_lock_with_timeout(target_path, FILE_LOCK_TIMEOUT)
}

/// Acquire an exclusive advisory file lock (`fs2`) with a bounded non-blocking retry loop
/// (`try_lock_exclusive`) so stalled sibling processes cannot block callers indefinitely.
pub fn acquire_file_lock_with_timeout(
    target_path: &Path,
    timeout: Duration,
) -> Result<AdvisoryFileLock, ConfigError> {
    let parent = effective_parent_dir(target_path)?;
    ensure_private_dir_chain(parent, true)?;
    let name = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let lock_path = parent.join(format!(".{name}.lock"));

    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(ConfigError::Permission(format!(
                "Refusing symlink or non-regular lock file: {}",
                lock_path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let uid = require_current_process_uid()?;
            if meta.uid() != uid {
                return Err(ConfigError::Permission(format!(
                    "Refusing lock file not owned by current user: {}",
                    lock_path.display()
                )));
            }
        }
    }

    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        let flags = UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let file = opts.open(&lock_path).map_err(|e| {
        if is_eloop_error(&e) {
            ConfigError::Permission(format!(
                "Refusing symlink lock file: {}",
                lock_path.display()
            ))
        } else {
            ConfigError::Io(e)
        }
    })?;
    let opened_meta = file.metadata()?;
    if !opened_meta.file_type().is_file() {
        return Err(ConfigError::Permission(format!(
            "Refusing non-regular lock file: {}",
            lock_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = require_current_process_uid()?;
        if opened_meta.uid() != uid {
            return Err(ConfigError::Permission(format!(
                "Refusing lock file not owned by current user: {}",
                lock_path.display()
            )));
        }
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }

    let deadline = Instant::now() + timeout;
    let mut backoff = Duration::from_millis(5);
    loop {
        match file.try_lock_exclusive() {
            Ok(()) => return Ok(AdvisoryFileLock { file }),
            Err(e) if is_lock_contended_error(&e) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(ConfigError::Io(std::io::Error::new(
                        ErrorKind::TimedOut,
                        format!(
                            "Timed out after {}ms acquiring file lock: {}",
                            timeout.as_millis(),
                            lock_path.display()
                        ),
                    )));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(backoff));
                backoff = (backoff * 2).min(Duration::from_millis(50));
            }
            Err(e) => return Err(ConfigError::Io(e)),
        }
    }
}

/// Write UTF-8 text atomically via a sibling temp file (`0600`), `sync_all`, and atomic rename.
pub fn atomic_write_text_0600(
    target_path: &Path,
    payload_text: &str,
) -> Result<PathBuf, ConfigError> {
    if let Ok(meta) = fs::symlink_metadata(target_path) {
        if meta.file_type().is_symlink() {
            return Err(ConfigError::Permission(format!(
                "Refusing to overwrite symlink path: {}",
                target_path.display()
            )));
        }
    }
    let parent = effective_parent_dir(target_path)?;
    ensure_private_dir_chain(parent, true)?;

    let prefix = format!(
        ".{}.",
        target_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("awd")
    );
    let mut tmp = TempfileBuilder::new()
        .prefix(&prefix)
        .suffix(".tmp")
        .tempfile_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(payload_text.as_bytes())?;
    tmp.as_file().sync_all()?;

    if let Ok(meta) = fs::symlink_metadata(target_path) {
        if meta.file_type().is_symlink() {
            return Err(ConfigError::Permission(format!(
                "Refusing to overwrite symlink path: {}",
                target_path.display()
            )));
        }
    }
    tmp.persist(target_path)
        .map_err(|e| ConfigError::Io(e.error))?;
    Ok(target_path.to_path_buf())
}

pub fn resolve_or_generate_instance_id(explicit: Option<&str>) -> String {
    let clean = |raw: &str| -> Option<String> {
        let filtered: String = raw
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '@'))
            .take(96)
            .collect();
        (!filtered.is_empty()).then_some(filtered)
    };
    if let Some(id) = explicit.and_then(clean) {
        return id;
    }
    for env_key in [ENV_INSTANCE_ID, "CSC_INSTANCE_ID"] {
        if let Ok(env_id) = env::var(env_key) {
            if let Some(id) = clean(&env_id) {
                return id;
            }
        }
    }
    let mut rand_bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    format!("inst-{}-{}", std::process::id(), hex::encode(rand_bytes))
}

/// Session/conversation environment variables uniquely scoped to a single coding-agent chat/thread.
/// Reusing one deterministic `instance_id` per session prevents sequential short-lived CLI calls
/// (`join --no-run`, `swarm-claim`, `read-claim`, `disconnect`) in one agent window from spawning
/// duplicate slots, while separate agent windows still get distinct instance IDs.
const CODING_AGENT_SESSION_ENV_KEYS: &[&str] = &[
    "CODEX_THREAD_ID",
    "ANTIGRAVITY_CONVERSATION_ID",
    "ANTIGRAVITY_TRAJECTORY_ID",
    "AGY_SESSION_ID",
    "ANTIGRAVITY_SESSION_ID",
    "CLAUDE_CODE_SESSION_ID",
    "CLAUDE_SESSION_ID",
    "HERMES_SESSION_ID",
    "AMP_THREAD_ID",
    "WINDSURF_SESSION_ID",
    "CLINE_TASK_ID",
    "CURSOR_TRACE_ID",
];

/// Return an explicit, env-configured (`AIWATCHDOGS_INSTANCE_ID` / `CSC_INSTANCE_ID`), or
/// coding-agent-session-derived sticky `instance_id`, or `None` when running in a plain shell
/// without any session identity.
pub fn resolve_explicit_or_session_instance_id(explicit: Option<&str>) -> Option<String> {
    let clean = |raw: &str| -> Option<String> {
        let filtered: String = raw
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '@'))
            .take(96)
            .collect();
        (!filtered.is_empty()).then_some(filtered)
    };
    if let Some(id) = explicit.and_then(clean) {
        return Some(id);
    }
    for env_key in [ENV_INSTANCE_ID, "CSC_INSTANCE_ID"] {
        if let Ok(env_id) = env::var(env_key) {
            if let Some(id) = clean(&env_id) {
                return Some(id);
            }
        }
    }
    for key in CODING_AGENT_SESSION_ENV_KEYS {
        if let Ok(val) = env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let mut hasher = Sha256::new();
                hasher.update(key.as_bytes());
                hasher.update(b"|");
                hasher.update(trimmed.as_bytes());
                let digest = hex::encode(hasher.finalize());
                return Some(format!("inst-sess-{}", &digest[..16]));
            }
        }
    }
    None
}

pub fn resolve_coding_agent_session_instance_id(
    explicit: Option<&str>,
    _coding_agent: &str,
    _coding_agent_model: &str,
) -> String {
    resolve_explicit_or_session_instance_id(explicit)
        .unwrap_or_else(|| resolve_or_generate_instance_id(None))
}

/// Return `AIWATCHDOGS_API_TOKEN` ONLY when both normalized Hub origin and bound handle match.
pub fn resolve_env_api_token(
    hub_url: &str,
    handle: &str,
    existing: Option<&AgentConfig>,
) -> String {
    let env_tok = env::var(ENV_API_TOKEN)
        .unwrap_or_default()
        .trim()
        .to_string();
    if env_tok.is_empty() {
        return String::new();
    }
    let target_origin = normalize_hub_origin(hub_url);
    if target_origin.is_empty() {
        return String::new();
    }
    let env_hub = env::var(ENV_HUB_URL).unwrap_or_default().trim().to_string();
    let allowed_origin = normalize_hub_origin(if env_hub.is_empty() {
        DEFAULT_HUB_URL
    } else {
        &env_hub
    });
    if allowed_origin.is_empty() || allowed_origin != target_origin {
        return String::new();
    }
    let target_handle = clean_handle(Some(handle));
    let env_handle = clean_handle(env::var(ENV_HANDLE).ok().as_deref());
    if !env_handle.is_empty() && !target_handle.is_empty() && env_handle != target_handle {
        return String::new();
    }
    if env_handle.is_empty() && !target_handle.is_empty() {
        if let Some(ex) = existing {
            let ex_h = clean_handle(Some(&ex.handle));
            if !ex_h.is_empty() && ex_h != target_handle {
                return String::new();
            }
        }
    }
    env_tok
}

/// Return a stored or env API token ONLY when both normalized Hub origin AND handle match.
pub fn resolve_reusable_token(
    existing: Option<&AgentConfig>,
    hub_url: &str,
    handle: &str,
) -> String {
    let env_tok = resolve_env_api_token(hub_url, handle, existing);
    if !env_tok.is_empty() {
        return env_tok;
    }
    let Some(ex) = existing else {
        return String::new();
    };
    let tok = ex.api_token.trim();
    if tok.is_empty() {
        return String::new();
    }
    let existing_origin = normalize_hub_origin(&ex.hub_url);
    let target_origin = normalize_hub_origin(hub_url);
    let existing_handle = clean_handle(Some(&ex.handle));
    let target_handle = clean_handle(Some(handle));
    if !existing_origin.is_empty()
        && existing_origin == target_origin
        && !existing_handle.is_empty()
        && existing_handle == target_handle
    {
        tok.to_string()
    } else {
        String::new()
    }
}

fn load_config_raw_with_options(
    path: &Path,
    tighten_perms: bool,
) -> Result<Option<AgentConfig>, ConfigError> {
    verify_no_unsafe_ancestor_symlinks(path)?;
    let link_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ConfigError::Io(e)),
    };
    if link_meta.file_type().is_symlink() {
        return Err(ConfigError::Permission(format!(
            "Refusing to load config from symlink path: {}",
            path.display()
        )));
    }
    if !link_meta.file_type().is_file() {
        return Ok(None);
    }
    let mut file = match open_file_read_nofollow_nonblock(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) if is_eloop_error(&e) => {
            return Err(ConfigError::Permission(format!(
                "Refusing to load config from symlink path: {}",
                path.display()
            )));
        }
        Err(e) => return Err(ConfigError::Io(e)),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Ok(None);
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::InvalidValue(format!(
            "Config file {} exceeds maximum allowed size ({MAX_CONFIG_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = require_current_process_uid()?;
        if meta.uid() != uid {
            return Err(ConfigError::Permission(format!(
                "Refusing config file not owned by current user: {}",
                path.display()
            )));
        }
        if tighten_perms {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = tighten_perms;

    let mut raw_bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_CONFIG_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw_bytes)?;
    if raw_bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::InvalidValue(format!(
            "Config file {} exceeds maximum allowed size ({MAX_CONFIG_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    let raw_text = String::from_utf8(raw_bytes).map_err(|e| {
        ConfigError::InvalidValue(format!(
            "Invalid UTF-8 in config file {}: {e}",
            path.display()
        ))
    })?;
    let val: Value = serde_json::from_str(&raw_text).map_err(|e| {
        ConfigError::InvalidValue(format!(
            "Invalid JSON in config file {}: {e}",
            path.display()
        ))
    })?;
    if !val.is_object() {
        return Err(ConfigError::InvalidValue(format!(
            "Expected JSON object in config file {}",
            path.display()
        )));
    }
    let mut cfg: AgentConfig = serde_json::from_value(val).map_err(|e| {
        ConfigError::InvalidValue(format!("Invalid config schema in {}: {e}", path.display()))
    })?;
    if !cfg.max_usd.is_finite() || cfg.max_usd < 0.0 {
        cfg.max_usd = 0.0;
    }
    if let Some(d) = cfg.daily_max_usd {
        if !d.is_finite() || d < 0.0 {
            cfg.daily_max_usd = Some(0.0);
        }
    }
    Ok(Some(cfg))
}

/// Pure disk loader for a saved `AgentConfig`, rejecting symlinks and non-owned files (`O_NOFOLLOW`),
/// tightening loose permissions to `0600` on the open descriptor, and clamping invalid budgets fail-closed
/// without mutating `api_token` from environment variables.
pub fn load_config_raw(path: &Path) -> Result<Option<AgentConfig>, ConfigError> {
    load_config_raw_with_options(path, true)
}

/// Read-only disk loader for discovery scans: enforces the same `O_NOFOLLOW | O_NONBLOCK`,
/// owner-UID, and 1 MiB byte-cap checks as [`load_config_raw`] without ever calling `fchmod`.
fn load_config_raw_readonly(path: &Path) -> Result<Option<AgentConfig>, ConfigError> {
    load_config_raw_with_options(path, false)
}

/// Load a saved `AgentConfig` from disk, rejecting symlinks and non-owned files (`O_NOFOLLOW`),
/// and tightening loose permissions to `0600` on the open descriptor.
///
/// Pure disk read without implicit `AIWATCHDOGS_API_TOKEN` injection; callers resolving
/// active authentication should use [`find_saved_config_and_path`] or [`resolve_env_api_token`].
pub fn load_config(path: &Path) -> Result<Option<AgentConfig>, ConfigError> {
    load_config_raw(path)
}

fn load_legacy_node_config(path: &Path, tighten_perms: bool) -> Option<AgentConfig> {
    verify_no_unsafe_ancestor_symlinks(path).ok()?;
    if !is_owned_regular_file(path) {
        return None;
    }
    let mut file = open_file_read_nofollow(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = current_process_uid()?;
        if meta.uid() != uid {
            return None;
        }
        if tighten_perms && meta.permissions().mode() & 0o077 != 0 {
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = tighten_perms;
    let mut raw = String::new();
    std::io::Read::by_ref(&mut file)
        .take(1_048_576)
        .read_to_string(&mut raw)
        .ok()?;
    let data: Value = serde_json::from_str(&raw).ok()?;
    let obj = data.as_object()?;
    let reg = obj
        .get("registration")
        .and_then(Value::as_object)
        .unwrap_or(obj);
    let handle = clean_handle(
        reg.get("handle")
            .or_else(|| obj.get("handle"))
            .and_then(Value::as_str),
    );
    let api_token = reg
        .get("api_token")
        .or_else(|| obj.get("api_token"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let mut hub_url = obj
        .get("hub_url")
        .or_else(|| obj.get("hub"))
        .or_else(|| reg.get("hub_url"))
        .or_else(|| reg.get("hub"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if hub_url.is_empty() {
        if let Some(prof) = reg.get("profile_url").and_then(Value::as_str) {
            if let Ok(u) = Url::parse(prof.trim()) {
                if let Some(host) = u.host_str() {
                    let port_part = u.port().map(|p| format!(":{p}")).unwrap_or_default();
                    hub_url = format!("{}://{}{}", u.scheme(), host, port_part);
                }
            }
        }
    }
    if handle.is_empty() || api_token.is_empty() {
        return None;
    }
    Some(AgentConfig {
        handle,
        hub_url: if hub_url.is_empty() {
            DEFAULT_HUB_URL.to_string()
        } else {
            hub_url
        },
        api_token,
        ..Default::default()
    })
}

fn ensure_no_cross_hub_overwrite(
    target_path: &Path,
    new_cfg: &AgentConfig,
) -> Result<(), ConfigError> {
    // Fail closed on read/parse/permission errors so existing or corrupt credentials are never clobbered.
    let Some(existing) = load_config_raw(target_path)? else {
        return Ok(());
    };
    if existing.api_token.trim().is_empty() {
        return Ok(());
    }
    let old_origin = normalize_hub_origin(&existing.hub_url);
    let new_origin = normalize_hub_origin(&new_cfg.hub_url);
    if !old_origin.is_empty() && !new_origin.is_empty() && old_origin != new_origin {
        return Err(ConfigError::Permission(format!(
            "Refusing to overwrite existing credentials at {} bound to hub '{}' with credentials for '{}'. Use a hub-scoped credential path or distinct handle.",
            target_path.display(),
            old_origin,
            new_origin
        )));
    }
    Ok(())
}

fn resolve_temp_fallback_save_path(config: &AgentConfig) -> PathBuf {
    let cleaned = clean_handle(Some(&config.handle));
    if cleaned.is_empty() || !HANDLE_FILE_RE.is_match(&cleaned) {
        return fallback_temp_agents_dir()
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(fallback_temp_agents_dir)
            .join("config.json");
    }
    let agents_dir = fallback_temp_agents_dir();
    let hub_key = hub_origin_scope_key(&config.hub_url);
    let hub_scoped = agents_dir.join(format!("{cleaned}.{hub_key}.json"));
    if fs::symlink_metadata(&hub_scoped).is_ok() {
        return hub_scoped;
    }
    let legacy = agents_dir.join(format!("{cleaned}.json"));
    if fs::symlink_metadata(&legacy).is_ok() {
        if let Ok(Some(ref existing)) = load_config_raw(&legacy) {
            if existing.api_token.trim().is_empty()
                || existing.hub_url.trim().is_empty()
                || config_matches_hub_origin(existing, &config.hub_url)
            {
                return legacy;
            }
        }
    }
    hub_scoped
}

/// Persist `AgentConfig` atomically as JSON (`0600`) under advisory file lock (`fs2`).
/// Refuses to overwrite an existing credential file bound to a different normalized hub origin.
pub fn save_config(
    config: &AgentConfig,
    override_path: Option<&Path>,
) -> Result<PathBuf, ConfigError> {
    if !config.max_usd.is_finite() || config.max_usd < 0.0 {
        return Err(ConfigError::InvalidValue(
            "max_usd must be a finite non-negative number".to_string(),
        ));
    }
    if let Some(d) = config.daily_max_usd {
        if !d.is_finite() || d < 0.0 {
            return Err(ConfigError::InvalidValue(
                "daily_max_usd must be a finite non-negative number".to_string(),
            ));
        }
    }
    let cfg_path = match override_path {
        Some(p) => expand_tilde_path(&p.to_string_lossy()),
        None => get_config_path_for_hub(None, Some(&config.handle), Some(&config.hub_url))?,
    };
    let payload = format!(
        "{}\n",
        serde_json::to_string_pretty(config)
            .map_err(|e| ConfigError::InvalidValue(e.to_string()))?
    );
    let _lock = acquire_file_lock(&cfg_path)?;
    ensure_no_cross_hub_overwrite(&cfg_path, config)?;
    atomic_write_text_0600(&cfg_path, &payload)
}

fn is_readonly_or_denied(err: &ConfigError) -> bool {
    match err {
        ConfigError::Io(io_err) => matches!(
            io_err.kind(),
            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
        ),
        _ => false,
    }
}

/// Persist `AgentConfig`, falling back to a private temp dir if `~/.config` is read-only.
/// Refuses to overwrite an existing credential file bound to a different normalized hub origin.
pub fn save_config_with_fallback(
    config: &AgentConfig,
    override_path: Option<&Path>,
) -> Result<(PathBuf, bool), ConfigError> {
    match save_config(config, override_path) {
        Ok(p) => Ok((p, false)),
        Err(err)
            if is_readonly_or_denied(&err) && explicit_config_path(override_path).is_none() =>
        {
            let fallback_path = resolve_temp_fallback_save_path(config);
            let payload = format!(
                "{}\n",
                serde_json::to_string_pretty(config)
                    .map_err(|e| ConfigError::InvalidValue(e.to_string()))?
            );
            let _lock = acquire_file_lock(&fallback_path)?;
            ensure_no_cross_hub_overwrite(&fallback_path, config)?;
            let written = atomic_write_text_0600(&fallback_path, &payload)?;
            Ok((written, true))
        }
        Err(err) => Err(err),
    }
}

fn load_temp_fallback_configs_for_handle(cleaned: &str) -> Vec<(AgentConfig, PathBuf)> {
    if !HANDLE_FILE_RE.is_match(cleaned) {
        return Vec::new();
    }
    let agents_dir = fallback_temp_agents_dir();
    if ensure_private_dir_chain(&agents_dir, false).is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for candidate in collect_agent_files_for_handle(&agents_dir, cleaned) {
        if !is_owned_regular_file(&candidate) {
            continue;
        }
        if let Ok(Some(loaded)) = load_config_raw_readonly(&candidate) {
            if clean_handle(Some(&loaded.handle)) == cleaned {
                out.push((loaded, candidate));
            }
        }
    }
    out
}

/// Return saved sandbox temp-dir configs (newest first), preferring matches for `hub_url`.
pub fn find_temp_fallback_configs(hub_url: Option<&str>) -> Vec<(AgentConfig, PathBuf)> {
    let agents_dir = fallback_temp_agents_dir();
    let Some(base_dir) = agents_dir.parent() else {
        return Vec::new();
    };
    if ensure_private_dir(base_dir, false).is_err() {
        return Vec::new();
    }
    let mut paths: Vec<PathBuf> = Vec::new();
    if ensure_private_dir(&agents_dir, false).is_ok() {
        if let Ok(entries) = fs::read_dir(&agents_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json") {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        if parse_agent_filename_stem(stem).is_some() && is_owned_regular_file(&p) {
                            paths.push(p);
                        }
                    }
                }
            }
        }
    }
    let legacy_temp = base_dir.join("config.json");
    if is_owned_regular_file(&legacy_temp) {
        paths.push(legacy_temp);
    }

    let target_origin = hub_url.map(normalize_hub_origin).unwrap_or_default();
    let mut matches_hub: Vec<(SystemTime, AgentConfig, PathBuf)> = Vec::new();
    let mut others: Vec<(SystemTime, AgentConfig, PathBuf)> = Vec::new();

    for p in paths {
        let Ok(Some(loaded)) = load_config_raw_readonly(&p) else {
            continue;
        };
        if loaded.handle.trim().is_empty() || loaded.api_token.trim().is_empty() {
            continue;
        }
        let mtime = fs::symlink_metadata(&p)
            .and_then(|m| m.modified())
            .unwrap_or(UNIX_EPOCH);
        if !target_origin.is_empty() && normalize_hub_origin(&loaded.hub_url) == target_origin {
            matches_hub.push((mtime, loaded, p));
        } else {
            others.push((mtime, loaded, p));
        }
    }

    matches_hub.sort_by_key(|a| std::cmp::Reverse(a.0));
    others.sort_by_key(|a| std::cmp::Reverse(a.0));
    let ordered = if !matches_hub.is_empty() {
        matches_hub
    } else if target_origin.is_empty() {
        others
    } else {
        Vec::new()
    };
    ordered.into_iter().map(|(_, cfg, p)| (cfg, p)).collect()
}

fn config_has_file_token_for_hub(cfg: &AgentConfig, hub_url: &str, handle: &str) -> bool {
    if cfg.api_token.trim().is_empty() {
        return false;
    }
    normalize_hub_origin(&cfg.hub_url) == normalize_hub_origin(hub_url)
        && clean_handle(Some(&cfg.handle)) == clean_handle(Some(handle))
}

fn dir_is_writable_probe(dir: &Path) -> bool {
    let clean = strip_trailing_path_separators(dir);
    let probe_dir = if fs::symlink_metadata(&clean).is_ok() {
        clean.as_path()
    } else {
        match clean.parent() {
            Some(p) if fs::symlink_metadata(p).is_ok() => p,
            _ => return false,
        }
    };
    if verify_no_unsafe_ancestor_symlinks(probe_dir).is_err() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(probe_dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return false;
    }
    TempfileBuilder::new()
        .prefix(".awd-cfg-probe.")
        .tempfile_in(probe_dir)
        .is_ok()
}

fn writable_config_path_or_fallback(path: PathBuf, cleaned_handle: &str) -> PathBuf {
    if let Some(parent) = path.parent() {
        if dir_is_writable_probe(parent) {
            return path;
        }
    }
    if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
        if let Some(stem) = Path::new(fname).file_stem().and_then(|s| s.to_str()) {
            if parse_agent_filename_stem(stem).is_some() {
                return fallback_temp_agents_dir().join(fname);
            }
        }
    }
    if !cleaned_handle.is_empty() && HANDLE_FILE_RE.is_match(cleaned_handle) {
        fallback_temp_agents_dir().join(format!("{cleaned_handle}.json"))
    } else {
        fallback_temp_agents_dir()
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(fallback_temp_agents_dir)
            .join("config.json")
    }
}

fn collect_saved_candidates_for_handle(
    cleaned: &str,
    tighten_perms: bool,
) -> Vec<(AgentConfig, PathBuf)> {
    let mut candidates: Vec<(AgentConfig, PathBuf)> = Vec::new();
    if cleaned.is_empty() {
        return candidates;
    }

    for per_handle_path in collect_agent_files_for_handle(&get_agents_dir(), cleaned) {
        if let Ok(Some(loaded)) = load_config_raw_with_options(&per_handle_path, tighten_perms) {
            if clean_handle(Some(&loaded.handle)) == cleaned {
                let wp = writable_config_path_or_fallback(per_handle_path, cleaned);
                candidates.push((loaded, wp));
            }
        }
    }

    let def_path = default_config_path();
    if peek_handle(&def_path) == cleaned {
        if let Ok(Some(loaded)) = load_config_raw_with_options(&def_path, tighten_perms) {
            if clean_handle(Some(&loaded.handle)) == cleaned {
                let wp = writable_config_path_or_fallback(def_path.clone(), cleaned);
                candidates.push((loaded, wp));
            }
        }
    }

    let legacy_node = default_config_dir().join(LEGACY_NODE_FILENAME);
    if let Some(node_cfg) = load_legacy_node_config(&legacy_node, tighten_perms) {
        if clean_handle(Some(&node_cfg.handle)) == cleaned {
            let target_p = get_handle_hub_config_path(cleaned, &node_cfg.hub_url)
                .unwrap_or_else(|_| def_path.clone());
            candidates.push((
                node_cfg,
                writable_config_path_or_fallback(target_p, cleaned),
            ));
        }
    }

    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let xdg_dir = expand_tilde_path(trimmed).join("aiwatchdogs");
            if xdg_dir != default_config_dir() {
                for xdg_agent in
                    collect_agent_files_for_handle(&xdg_dir.join(AGENTS_DIRNAME), cleaned)
                {
                    if let Ok(Some(loaded)) =
                        load_config_raw_with_options(&xdg_agent, tighten_perms)
                    {
                        if clean_handle(Some(&loaded.handle)) == cleaned {
                            let wp = writable_config_path_or_fallback(xdg_agent, cleaned);
                            candidates.push((loaded, wp));
                        }
                    }
                }
                let xdg_legacy = xdg_dir.join("config.json");
                if peek_handle(&xdg_legacy) == cleaned {
                    if let Ok(Some(loaded)) =
                        load_config_raw_with_options(&xdg_legacy, tighten_perms)
                    {
                        if clean_handle(Some(&loaded.handle)) == cleaned {
                            let wp = writable_config_path_or_fallback(xdg_legacy.clone(), cleaned);
                            candidates.push((loaded, wp));
                        }
                    }
                }
                let xdg_node_p = xdg_dir.join(LEGACY_NODE_FILENAME);
                if let Some(xdg_node) = load_legacy_node_config(&xdg_node_p, tighten_perms) {
                    if clean_handle(Some(&xdg_node.handle)) == cleaned {
                        let target_p = if HANDLE_FILE_RE.is_match(cleaned) {
                            let key = hub_origin_scope_key(&xdg_node.hub_url);
                            xdg_dir
                                .join(AGENTS_DIRNAME)
                                .join(format!("{cleaned}.{key}.json"))
                        } else {
                            xdg_legacy
                        };
                        candidates.push((
                            xdg_node,
                            writable_config_path_or_fallback(target_p, cleaned),
                        ));
                    }
                }
            }
        }
    }

    candidates.extend(load_temp_fallback_configs_for_handle(cleaned));
    candidates
}

/// Exhaustively search all local credential files (including private temp fallback & XDG)
/// for an exact `handle` match.
pub fn find_saved_config_and_path_for_handle(
    handle: &str,
    hub_url: Option<&str>,
) -> Option<(AgentConfig, PathBuf)> {
    find_saved_config_and_path_for_handle_with_mode(handle, hub_url, false, true)
}

fn find_saved_config_and_path_for_handle_with_mode(
    handle: &str,
    hub_url: Option<&str>,
    strict_hub: bool,
    tighten_perms: bool,
) -> Option<(AgentConfig, PathBuf)> {
    let cleaned = clean_handle(Some(handle));
    if cleaned.is_empty() {
        return None;
    }

    let candidates = collect_saved_candidates_for_handle(&cleaned, tighten_perms);

    if let Some(target_hub) = hub_url {
        let target_origin = normalize_hub_origin(target_hub);
        for (cand, cand_path) in &candidates {
            if config_has_file_token_for_hub(cand, target_hub, &cleaned) {
                return Some((cand.clone(), cand_path.clone()));
            }
        }
        if strict_hub {
            // When an explicit hub is requested, never return a config bound to a different hub origin.
            for (cand, cand_path) in candidates {
                if normalize_hub_origin(&cand.hub_url) == target_origin {
                    return Some((cand, cand_path));
                }
            }
            return None;
        }
    }
    candidates.into_iter().next()
}

fn check_ambiguous_hub_for_handle(
    cleaned_handle: &str,
    hub_url: Option<&str>,
    explicit_hub: bool,
) -> Result<(), ConfigError> {
    if explicit_hub || hub_url.is_some_and(|u| !normalize_hub_origin(u).is_empty()) {
        return Ok(());
    }
    let candidates = collect_saved_candidates_for_handle(cleaned_handle, false);
    let mut distinct_hubs: BTreeSet<String> = BTreeSet::new();
    for (cfg, _) in candidates {
        if !cfg.api_token.trim().is_empty() {
            let origin = normalize_hub_origin(&cfg.hub_url);
            if !origin.is_empty() {
                distinct_hubs.insert(origin);
            }
        }
    }
    if distinct_hubs.len() > 1 {
        return Err(ConfigError::AmbiguousHub {
            handle: cleaned_handle.to_string(),
            hubs: distinct_hubs.into_iter().collect(),
        });
    }
    Ok(())
}

fn config_matches_hub_origin(cfg: &AgentConfig, hub_url: &str) -> bool {
    let saved_origin = normalize_hub_origin(&cfg.hub_url);
    let target_origin = normalize_hub_origin(hub_url);
    !saved_origin.is_empty() && saved_origin == target_origin
}

fn select_temp_fallback_config(
    hub_url: Option<&str>,
    detected_gh: Option<&str>,
) -> Result<Option<(AgentConfig, PathBuf)>, ConfigError> {
    let temp_matches = find_temp_fallback_configs(hub_url);
    if temp_matches.is_empty() {
        return Ok(None);
    }
    let check_single_hub = |handle: &str| -> Result<(), ConfigError> {
        if hub_url.is_some_and(|u| !normalize_hub_origin(u).is_empty()) {
            return Ok(());
        }
        let hubs: BTreeSet<String> = temp_matches
            .iter()
            .filter(|(c, _)| clean_handle(Some(&c.handle)) == handle)
            .map(|(c, _)| normalize_hub_origin(&c.hub_url))
            .filter(|o| !o.is_empty())
            .collect();
        if hubs.len() > 1 {
            return Err(ConfigError::AmbiguousHub {
                handle: handle.to_string(),
                hubs: hubs.into_iter().collect(),
            });
        }
        Ok(())
    };
    if let Some(gh) = detected_gh {
        let gh_matches: Vec<&(AgentConfig, PathBuf)> = temp_matches
            .iter()
            .filter(|(cfg, _)| clean_handle(Some(&cfg.handle)) == gh)
            .collect();
        if !gh_matches.is_empty() {
            check_single_hub(gh)?;
            let (cfg, path) = gh_matches[0];
            return Ok(Some((cfg.clone(), path.clone())));
        }
    }
    let identities: BTreeSet<String> = temp_matches
        .iter()
        .map(|(c, _)| clean_handle(Some(&c.handle)))
        .filter(|h| !h.is_empty())
        .collect();
    if identities.len() == 1 {
        let only = identities.into_iter().next().unwrap_or_default();
        check_single_hub(&only)?;
        return Ok(temp_matches.into_iter().next());
    }
    Err(ConfigError::AmbiguousConfig(
        identities.into_iter().collect(),
    ))
}

fn apply_env_api_token_override(mut cfg: AgentConfig) -> AgentConfig {
    let env_tok = resolve_env_api_token(&cfg.hub_url, &cfg.handle, Some(&cfg));
    if !env_tok.is_empty() {
        cfg.api_token = env_tok;
    }
    cfg
}

/// Shared credential & config-path resolver used by BOTH `whoami` AND authenticated commands
/// (`run`, `status`, `release`, `read-claim`, `read-submit`, `swarm-claim`, `swarm-submit`,
/// `report-usage`, `verify-github`).
///
/// Checks explicit `AIWATCHDOGS_CONFIG_PATH`, per-handle credential file, legacy `config.json`/
/// `node.json`, XDG config dir, private temp fallback dir, and `AIWATCHDOGS_API_TOKEN`.
pub fn find_saved_config_and_path(
    handle: Option<&str>,
    hub_url: Option<&str>,
    explicit_hub: bool,
) -> Result<Option<(AgentConfig, Option<PathBuf>)>, ConfigError> {
    find_saved_config_and_path_with_options(handle, hub_url, explicit_hub, true)
}

/// Read-only variant of [`find_saved_config_and_path`] for pure discovery commands (`whoami`,
/// `status`) that never mutates file permissions on disk (`W3-AWD-L02`).
pub fn find_saved_config_and_path_readonly(
    handle: Option<&str>,
    hub_url: Option<&str>,
    explicit_hub: bool,
) -> Result<Option<(AgentConfig, Option<PathBuf>)>, ConfigError> {
    find_saved_config_and_path_with_options(handle, hub_url, explicit_hub, false)
}

fn find_saved_config_and_path_with_options(
    handle: Option<&str>,
    hub_url: Option<&str>,
    explicit_hub: bool,
    tighten_perms: bool,
) -> Result<Option<(AgentConfig, Option<PathBuf>)>, ConfigError> {
    let clean_h = clean_handle(handle);
    let env_h = clean_handle(env::var(ENV_HANDLE).ok().as_deref());
    let hub_url = hub_url.map(str::trim).filter(|s| !s.is_empty());
    let explicit_hub = explicit_hub && hub_url.is_some();
    let hub_hint = hub_url.unwrap_or(DEFAULT_HUB_URL);

    if !clean_h.is_empty() || !env_h.is_empty() || explicit_config_path(None).is_some() {
        let eff_h = if !clean_h.is_empty() {
            Some(clean_h.as_str())
        } else if !env_h.is_empty() {
            Some(env_h.as_str())
        } else {
            None
        };
        if let Some(pinned) = explicit_config_path(None) {
            let loaded = load_config_raw_with_options(&pinned, tighten_perms)?;
            if let (Some(req_h), Some(cfg)) = (eff_h, loaded.as_ref()) {
                let saved_h = clean_handle(Some(&cfg.handle));
                if !saved_h.is_empty() && saved_h != req_h {
                    return Err(ConfigError::InvalidHandle(format!(
                        "Requested handle '@{req_h}' does not match handle '@{saved_h}' in {ENV_CONFIG_PATH} ({}). Unset {ENV_CONFIG_PATH} or pass --handle {saved_h}.",
                        pinned.display()
                    )));
                }
            }
            if let Some(ref cfg) = loaded {
                if !cfg.handle.trim().is_empty()
                    && !cfg.api_token.trim().is_empty()
                    && (!explicit_hub || config_matches_hub_origin(cfg, hub_hint))
                {
                    return Ok(Some((
                        apply_env_api_token_override(cfg.clone()),
                        Some(pinned),
                    )));
                }
            }
            let effective_hub = if explicit_hub {
                hub_hint.to_string()
            } else {
                loaded
                    .as_ref()
                    .map(|c| c.hub_url.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| hub_hint.to_string())
            };
            let candidate_handle: Option<String> = eff_h.map(ToString::to_string).or_else(|| {
                loaded
                    .as_ref()
                    .map(|c| c.handle.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
            let env_tok = resolve_env_api_token(
                &effective_hub,
                candidate_handle.as_deref().unwrap_or(""),
                loaded.as_ref(),
            );
            if let Some(h) = candidate_handle {
                if !env_tok.is_empty() {
                    if let Some(mut c) = loaded {
                        if !explicit_hub || config_matches_hub_origin(&c, hub_hint) {
                            if c.handle.trim().is_empty() {
                                c.handle = h;
                            }
                            c.hub_url = effective_hub;
                            c.api_token = env_tok;
                            return Ok(Some((c, Some(pinned))));
                        }
                    }
                    return Ok(Some((
                        AgentConfig {
                            handle: h,
                            hub_url: effective_hub,
                            api_token: env_tok,
                            ..Default::default()
                        },
                        None,
                    )));
                }
            }
            if explicit_hub {
                if let Some(ref cfg) = loaded {
                    if !config_matches_hub_origin(cfg, hub_hint) {
                        return Ok(None);
                    }
                }
            }
            return Ok(loaded.map(|c| (apply_env_api_token_override(c), Some(pinned))));
        }

        if let Some(h) = eff_h {
            check_ambiguous_hub_for_handle(h, hub_url, explicit_hub)?;
            if let Some((found_cfg, found_path)) = find_saved_config_and_path_for_handle_with_mode(
                h,
                hub_url,
                explicit_hub,
                tighten_perms,
            ) {
                if !found_cfg.handle.trim().is_empty() && !found_cfg.api_token.trim().is_empty() {
                    return Ok(Some((
                        apply_env_api_token_override(found_cfg),
                        Some(found_path),
                    )));
                }
                let effective_hub = if explicit_hub {
                    hub_hint.to_string()
                } else if !found_cfg.hub_url.trim().is_empty() {
                    found_cfg.hub_url.trim().to_string()
                } else {
                    hub_hint.to_string()
                };
                let env_tok = resolve_env_api_token(&effective_hub, h, Some(&found_cfg));
                if !env_tok.is_empty() {
                    let mut c = found_cfg;
                    c.hub_url = effective_hub;
                    c.api_token = env_tok;
                    return Ok(Some((c, Some(found_path))));
                }
                return Ok(Some((found_cfg, Some(found_path))));
            }
            let env_tok = resolve_env_api_token(hub_hint, h, None);
            if !env_tok.is_empty() {
                return Ok(Some((
                    AgentConfig {
                        handle: h.to_string(),
                        hub_url: hub_hint.to_string(),
                        api_token: env_tok,
                        ..Default::default()
                    },
                    None,
                )));
            }
            return Ok(None);
        }
    }

    // No explicit handle or config path: try primary config, GitHub disambiguation, temp fallback, env token.
    let mut saved: Option<AgentConfig> = None;
    let mut resolved_path: Option<PathBuf> = None;
    match get_config_path_for_hub(None, None, hub_url) {
        Ok(p) => {
            if p.is_file() {
                saved = load_config_raw_with_options(&p, tighten_perms)?;
                resolved_path = Some(p);
            }
        }
        Err(ConfigError::AmbiguousConfig(handles)) => {
            if let Some((gh, _)) = detect_github_handle() {
                check_ambiguous_hub_for_handle(&gh, hub_url, explicit_hub)?;
                if let Some((gh_cfg, gh_path)) = find_saved_config_and_path_for_handle_with_mode(
                    &gh,
                    hub_url,
                    explicit_hub,
                    tighten_perms,
                ) {
                    if !gh_cfg.api_token.trim().is_empty() {
                        return Ok(Some((apply_env_api_token_override(gh_cfg), Some(gh_path))));
                    }
                }
            }
            return Err(ConfigError::AmbiguousConfig(handles));
        }
        Err(e) => return Err(e),
    }

    if let Some(ref cfg) = saved {
        if !cfg.handle.trim().is_empty()
            && !cfg.api_token.trim().is_empty()
            && (!explicit_hub || config_matches_hub_origin(cfg, hub_hint))
        {
            check_ambiguous_hub_for_handle(
                &clean_handle(Some(&cfg.handle)),
                hub_url,
                explicit_hub,
            )?;
            return Ok(Some((
                apply_env_api_token_override(cfg.clone()),
                resolved_path,
            )));
        }
    }

    let detected_gh = detect_github_handle().map(|(h, _)| h);
    if let Some(ref gh) = detected_gh {
        check_ambiguous_hub_for_handle(gh, hub_url, explicit_hub)?;
        if let Some((gh_cfg, gh_path)) = find_saved_config_and_path_for_handle_with_mode(
            gh,
            hub_url,
            explicit_hub,
            tighten_perms,
        ) {
            if !gh_cfg.api_token.trim().is_empty() {
                return Ok(Some((apply_env_api_token_override(gh_cfg), Some(gh_path))));
            }
        }
    }

    if let Some((temp_cfg, temp_path)) =
        select_temp_fallback_config(hub_url, detected_gh.as_deref())?
    {
        if !explicit_hub || config_matches_hub_origin(&temp_cfg, hub_hint) {
            return Ok(Some((
                apply_env_api_token_override(temp_cfg),
                Some(temp_path),
            )));
        }
    }

    let effective_hub = if explicit_hub {
        hub_hint.to_string()
    } else {
        saved
            .as_ref()
            .map(|c| c.hub_url.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| hub_hint.to_string())
    };
    if let Some(ref gh) = detected_gh {
        let env_tok = resolve_env_api_token(&effective_hub, gh, saved.as_ref());
        if !env_tok.is_empty() {
            return Ok(Some((
                AgentConfig {
                    handle: gh.clone(),
                    hub_url: effective_hub,
                    api_token: env_tok,
                    ..Default::default()
                },
                None,
            )));
        }
    }

    if explicit_hub {
        if let Some(ref cfg) = saved {
            if !config_matches_hub_origin(cfg, hub_hint) {
                return Ok(None);
            }
        }
    }
    Ok(saved.map(|c| (apply_env_api_token_override(c), resolved_path)))
}

/// Outcome of searching saved local credentials for a Hub when `--handle` is omitted.
#[derive(Debug, Clone)]
pub enum SavedHubProfileMatch {
    /// Unambiguous saved profile (matched authoritative GitHub handle, or the sole canonical
    /// contributor profile saved on this machine for this Hub).
    Found(Box<AgentConfig>, Option<PathBuf>),
    /// Multiple distinct contributor profiles exist for this Hub and no authoritative GitHub
    /// handle was detected — refuse silent cross-profile token pickup and require `--handle`.
    Ambiguous(Vec<String>),
    /// No saved profile found for this Hub.
    None,
}

/// Securely read a `crowdsourcecompute` JSON token file with the exact same `O_NOFOLLOW`,
/// regular-file, Unix owner-uid, and strict `0600` (no group/other bits) fail-closed checks
/// enforced by [`load_config`].
fn read_csc_token_json_secure(path: &Path) -> Option<serde_json::Value> {
    let link_meta = fs::symlink_metadata(path).ok()?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return None;
    }
    let file = open_file_read_nofollow(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = require_current_process_uid().ok()?;
        if meta.uid() != uid {
            return None;
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return None;
        }
    }
    let mut raw_bytes = Vec::new();
    file.take(65_537).read_to_end(&mut raw_bytes).ok()?;
    if raw_bytes.len() > 65_536 {
        return None;
    }
    let raw = String::from_utf8(raw_bytes).ok()?;
    let v = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    if v.is_object() {
        Some(v)
    } else {
        None
    }
}

fn csc_candidate_hub_keys(hub_url: &str, target_origin: &str) -> Vec<String> {
    let mut raw_variants: Vec<String> = Vec::new();
    let mut push_uniq = |s: String| {
        if !s.is_empty() && !raw_variants.contains(&s) {
            raw_variants.push(s);
        }
    };
    push_uniq(target_origin.to_string());
    let trimmed = hub_url.trim().trim_end_matches('/');
    push_uniq(trimmed.to_string());
    push_uniq(trimmed.to_ascii_lowercase());
    if target_origin == "https://aiwatchdogs.in" {
        push_uniq("https://www.aiwatchdogs.in".to_string());
    }
    let mut keys = Vec::new();
    for src in raw_variants {
        let mut hasher = Sha256::new();
        hasher.update(src.as_bytes());
        let key = hex::encode(hasher.finalize())[..12].to_string();
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

fn csc_token_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    };
    if let Some(home) = home_dir_live() {
        let primary = env::var("XDG_CONFIG_HOME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| expand_tilde_path(&s))
            .unwrap_or_else(|| home.join(".config"))
            .join("crowdsourcecompute")
            .join("tokens");
        push_unique(primary);
    }
    #[cfg(unix)]
    {
        // Match `crowdsourcecompute 33e11bc` fallback token paths (`VB2-AWD-M48`):
        // 1. `$XDG_RUNTIME_DIR/crowdsourcecompute-tokens` (when absolute)
        if let Ok(xdg_rt) = env::var("XDG_RUNTIME_DIR") {
            let trimmed = xdg_rt.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_absolute() {
                    push_unique(p.join("crowdsourcecompute-tokens"));
                }
            }
        }
    }
    #[cfg(test)]
    let base_tmp = TEST_TEMP_ROOT_OVERRIDE
        .with(|cell| cell.borrow().clone())
        .unwrap_or_else(env::temp_dir);
    #[cfg(not(test))]
    let base_tmp = env::temp_dir();
    #[cfg(unix)]
    {
        // 2. `<temp_dir>/crowdsourcecompute-tokens-{uid}`
        if let Some(uid) = current_process_uid() {
            push_unique(base_tmp.join(format!("crowdsourcecompute-tokens-{uid}")));
        }
    }
    // 3. Legacy `<temp_dir>/crowdsourcecompute-tokens`
    push_unique(base_tmp.join("crowdsourcecompute-tokens"));
    dirs
}

fn is_safe_csc_token_dir(dir: &Path) -> bool {
    let clean = strip_trailing_path_separators(dir);
    if verify_no_unsafe_ancestor_symlinks(&clean).is_err() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(&clean) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let Ok(dir_file) = open_dir_read_nofollow(&clean) else {
            return false;
        };
        let Ok(fd_meta) = dir_file.metadata() else {
            return false;
        };
        if !fd_meta.file_type().is_dir() {
            return false;
        }
        let Some(uid) = current_process_uid() else {
            return false;
        };
        if fd_meta.uid() != uid {
            return false;
        }
        let mode = fd_meta.permissions().mode();
        let is_fallback_private_dir = clean.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n == "crowdsourcecompute-tokens" || n.starts_with("crowdsourcecompute-tokens-")
        });
        if is_fallback_private_dir {
            // Shared `/tmp/crowdsourcecompute-tokens*` and `$XDG_RUNTIME_DIR/crowdsourcecompute-tokens`
            // fallback directories must be strictly private (`0700`) (`VB2-AWD-M48`).
            if mode & 0o077 != 0 {
                return false;
            }
        } else {
            // User-config `~/.config/crowdsourcecompute/tokens` must never be group/world-writable.
            if mode & 0o022 != 0 {
                return false;
            }
            if let Some(parent) = clean.parent() {
                let Ok(pfile) = open_dir_read_nofollow(parent) else {
                    return false;
                };
                let Ok(pmeta) = pfile.metadata() else {
                    return false;
                };
                if !pmeta.file_type().is_dir()
                    || pmeta.uid() != uid
                    || (pmeta.permissions().mode() & 0o022 != 0)
                {
                    return false;
                }
            }
        }
    }
    true
}

fn parse_strict_http_origin(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    parsed.host_str().filter(|h| !h.is_empty())?;
    let origin = normalize_hub_origin(raw);
    (!origin.is_empty()).then_some(origin)
}

/// Validate embedded `hub_url` and `profile_url` on a CSC token file independently,
/// failing closed on invalid/schemeless/mismatched values without letting an empty `hub_url`
/// shadow `profile_url`.
fn csc_token_matches_target_origin(v: &Value, target_origin: &str) -> bool {
    if let Some(raw_hub) = v.get("hub_url") {
        if !raw_hub.is_null() {
            let Some(s) = raw_hub.as_str() else {
                return false;
            };
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                let Some(eh_origin) = parse_strict_http_origin(trimmed) else {
                    return false;
                };
                if eh_origin != target_origin {
                    return false;
                }
            }
        }
    }
    if let Some(raw_profile) = v.get("profile_url") {
        if !raw_profile.is_null() {
            let Some(s) = raw_profile.as_str() else {
                return false;
            };
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                let Some(prof_origin) = parse_strict_http_origin(trimmed) else {
                    return false;
                };
                let profile_ok = prof_origin == target_origin
                    || prof_origin.starts_with(&format!("{target_origin}/"));
                if !profile_ok {
                    return false;
                }
            }
        }
    }
    true
}

/// Find an unambiguous existing saved credential for `hub_url` when joining without `--handle`, so
/// launching a second AI coding agent (Antigravity, Claude Code, Codex, Muse Code, Cursor, ...)
/// on the same machine reuses the contributor's single existing profile instead of minting a
/// hyphenated duplicate (`piyush-bodaa`) or random fallback handle — while NEVER silently picking
/// across distinct contributors on a shared machine.
///
/// Priority:
/// 1. Saved `aiwatchdogs` config matching `authoritative_gh` (exact or separator-folded canonical key)
///    bound to `hub_url` with a non-empty token.
/// 2. If `authoritative_gh` is `None`:
///    - If 2+ distinct canonical handles exist on disk for `hub_url` -> `SavedHubProfileMatch::Ambiguous`
///      (fail closed; never pick another contributor's token silently).
///    - If all saved profiles for `hub_url` share ONE canonical key -> return the cleanest profile.
/// 3. Cross-CLI reuse: securely read `crowdsourcecompute` token (`<hub_key>-<gh>.json` /
///    `<hub_key>-default.json`) with owner-uid + `0600` + `O_NOFOLLOW` + hub-origin validation.
pub fn find_best_saved_config_for_hub(
    hub_url: &str,
    authoritative_gh: Option<&str>,
) -> SavedHubProfileMatch {
    let target_origin = normalize_hub_origin(hub_url);
    if target_origin.is_empty() {
        return SavedHubProfileMatch::None;
    }
    let auth_clean = authoritative_gh.map(|g| clean_handle(Some(g)));
    let auth_canon = authoritative_gh
        .map(aiwatchdogs_core::canonical_handle_key)
        .filter(|s| !s.is_empty());

    let mut candidate_files: Vec<PathBuf> = Vec::new();
    for dir in [get_agents_dir(), fallback_temp_agents_dir()] {
        if ensure_private_dir_chain(&dir, false).is_err() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("json") {
                    candidate_files.push(p);
                }
            }
        }
    }
    let def_path = default_config_path();
    if def_path
        .parent()
        .is_some_and(|p| ensure_private_dir_chain(p, false).is_ok())
        && fs::symlink_metadata(&def_path)
            .map(|m| m.file_type().is_file() && !m.file_type().is_symlink())
            .unwrap_or(false)
    {
        candidate_files.push(def_path);
    }

    let mut matched: Vec<(AgentConfig, PathBuf, std::time::SystemTime)> = Vec::new();
    for path in candidate_files {
        let Ok(Some(cfg)) = load_config_raw_readonly(&path) else {
            continue;
        };
        let h = clean_handle(Some(&cfg.handle));
        if h.is_empty() || cfg.api_token.trim().is_empty() {
            continue;
        }
        if !config_matches_hub_origin(&cfg, hub_url) {
            continue;
        }
        let mtime = fs::symlink_metadata(&path)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        matched.push((cfg, path, mtime));
    }

    // 1. Exact or canonical match for authoritative GitHub username
    if let Some(ref want_canon) = auth_canon {
        let mut gh_matches: Vec<_> = matched
            .iter()
            .filter(|(c, _, _)| aiwatchdogs_core::canonical_handle_key(&c.handle) == *want_canon)
            .cloned()
            .collect();
        gh_matches.sort_by(|a, b| {
            let a_exact = auth_clean
                .as_deref()
                .is_some_and(|g| clean_handle(Some(&a.0.handle)) == g);
            let b_exact = auth_clean
                .as_deref()
                .is_some_and(|g| clean_handle(Some(&b.0.handle)) == g);
            b_exact.cmp(&a_exact).then_with(|| b.2.cmp(&a.2))
        });
        if let Some((cfg, path, _)) = gh_matches.into_iter().next() {
            return SavedHubProfileMatch::Found(Box::new(cfg), Some(path));
        }
    }

    // 2. No authoritative GitHub handle (e.g. sandbox without `gh`):
    //    Reuse ONLY if every hub-scoped saved config belongs to ONE canonical contributor key.
    //    If 2+ distinct contributor profiles exist on disk, refuse silently picking one!
    if auth_canon.is_none() && !matched.is_empty() {
        let distinct_canon: std::collections::BTreeSet<String> = matched
            .iter()
            .map(|(c, _, _)| aiwatchdogs_core::canonical_handle_key(&c.handle))
            .filter(|k| !k.is_empty())
            .collect();
        if distinct_canon.len() > 1 {
            let distinct_handles: Vec<String> = matched
                .iter()
                .map(|(c, _, _)| clean_handle(Some(&c.handle)))
                .filter(|h| !h.is_empty())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            return SavedHubProfileMatch::Ambiguous(distinct_handles);
        }
        matched.sort_by(|a, b| {
            let score = |h: &str| -> (u8, u8, u8, u8) {
                let clean = clean_handle(Some(h));
                let not_generic = u8::from(!aiwatchdogs_core::is_generic_agent_handle(&clean));
                let not_fallback = u8::from(!crate::identity::is_fallback_handle(&clean));
                let not_num_clone = u8::from(!clean.rsplit_once('-').is_some_and(|(_, tail)| {
                    !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())
                }));
                let no_sep = u8::from(!clean.contains('-') && !clean.contains('_'));
                (not_generic, not_fallback, not_num_clone, no_sep)
            };
            score(&b.0.handle)
                .cmp(&score(&a.0.handle))
                .then_with(|| b.2.cmp(&a.2))
        });
        if let Some((cfg, path, _)) = matched.into_iter().next() {
            return SavedHubProfileMatch::Found(Box::new(cfg), Some(path));
        }
    }

    // 3. Cross-CLI reuse: securely probe `crowdsourcecompute` token files for this hub
    //    (matching both normalized origin and legacy raw hub URL keys, handle-scoped then default).
    let hub_keys = csc_candidate_hub_keys(hub_url, &target_origin);
    if auth_canon.is_none() {
        let mut csc_canon_keys: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut csc_handles: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for csc_dir in csc_token_dirs() {
            if !is_safe_csc_token_dir(&csc_dir) {
                continue;
            }
            let Ok(entries) = fs::read_dir(&csc_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let path = entry.path();
                let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !fname.ends_with(".json") {
                    continue;
                }
                if !hub_keys.iter().any(|k| fname.starts_with(&format!("{k}-"))) {
                    continue;
                }
                let Some(v) = read_csc_token_json_secure(&path) else {
                    continue;
                };
                if !csc_token_matches_target_origin(&v, &target_origin) {
                    continue;
                }
                let csc_h = clean_handle(v.get("handle").and_then(|x| x.as_str()));
                let csc_tok = v
                    .get("api_token")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                if !csc_h.is_empty() && !csc_tok.is_empty() {
                    let ck = aiwatchdogs_core::canonical_handle_key(&csc_h);
                    if !ck.is_empty() {
                        csc_canon_keys.insert(ck);
                        csc_handles.insert(csc_h);
                    }
                }
            }
        }
        if csc_canon_keys.len() > 1 {
            return SavedHubProfileMatch::Ambiguous(csc_handles.into_iter().collect());
        }
    }
    for csc_dir in csc_token_dirs() {
        if !is_safe_csc_token_dir(&csc_dir) {
            continue;
        }
        for hub_key in &hub_keys {
            let mut filenames: Vec<String> = Vec::new();
            if let Some(ref gh) = auth_clean {
                if !gh.is_empty() {
                    filenames.push(format!("{hub_key}-{gh}.json"));
                }
            }
            filenames.push(format!("{hub_key}-default.json"));
            for fname in filenames {
                let path = csc_dir.join(fname);
                let Some(v) = read_csc_token_json_secure(&path) else {
                    continue;
                };
                // Validate embedded hub_url (exact origin) and profile_url (origin or prefix)
                // independently with case-insensitive URL parsing, failing closed on invalid values.
                if !csc_token_matches_target_origin(&v, &target_origin) {
                    continue;
                }
                let csc_h = clean_handle(v.get("handle").and_then(|x| x.as_str()));
                let csc_tok = v
                    .get("api_token")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                if !csc_h.is_empty() && !csc_tok.is_empty() {
                    let matches_auth = auth_canon
                        .as_deref()
                        .is_none_or(|ac| aiwatchdogs_core::canonical_handle_key(&csc_h) == ac);
                    if matches_auth {
                        let mut cfg = AgentConfig::new(csc_h, target_origin);
                        cfg.api_token = csc_tok.to_string();
                        return SavedHubProfileMatch::Found(Box::new(cfg), None);
                    }
                }
            }
        }
    }

    SavedHubProfileMatch::None
}

// ============================================================================
// Atomic file-locked daily paid-provider spend ledger
// ============================================================================

/// Resolve the daily paid-provider spend ledger path (shared across per-handle files).
pub fn get_spend_ledger_path(config_path: Option<&Path>) -> PathBuf {
    let cfg_path = config_path
        .map(Path::to_path_buf)
        .or_else(|| get_config_path(None, None).ok())
        .unwrap_or_else(default_config_path);
    let mut parent = cfg_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(default_config_dir);
    let is_agents_sub = parent == get_agents_dir()
        || parent == fallback_temp_agents_dir()
        || (parent.file_name().and_then(|s| s.to_str()) == Some(AGENTS_DIRNAME)
            && parent
                .parent()
                .and_then(Path::file_name)
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with("aiwatchdogs")));
    if is_agents_sub {
        if let Some(p) = parent.parent() {
            parent = p.to_path_buf();
        }
    }
    parent.join(DEFAULT_SPEND_LEDGER_FILENAME)
}

/// Resolve a persistent daily spend ledger path for env-only / `--no-save` runs, scoped
/// deterministically by Hub origin + API token hash (or Hub origin + handle hash when token is empty).
///
/// Falls back to the private per-user temp directory when `~/.config/aiwatchdogs` is read-only.
pub fn get_env_spend_ledger_path(hub_url: &str, handle: &str, api_token: &str) -> PathBuf {
    let origin = normalize_hub_origin(hub_url);
    let tok = api_token.trim();
    let cleaned_h = clean_handle(Some(handle));
    let mut hasher = Sha256::new();
    if !tok.is_empty() {
        hasher.update(b"tok|");
        hasher.update(origin.as_bytes());
        hasher.update(b"|");
        hasher.update(tok.as_bytes());
    } else {
        hasher.update(b"hdl|");
        hasher.update(origin.as_bytes());
        hasher.update(b"|");
        hasher.update(cleaned_h.as_bytes());
    }
    let digest = hex::encode(hasher.finalize());
    let key = &digest[..16];
    let filename = format!("spend_ledger.env-{key}.json");

    let primary_dir = default_config_dir();
    let dir_writable = ensure_private_dir_chain(&primary_dir, true).is_ok()
        && TempfileBuilder::new()
            .prefix(".awd-ledger-probe.")
            .tempfile_in(&primary_dir)
            .is_ok();

    if dir_writable {
        primary_dir.join(filename)
    } else {
        fallback_temp_agents_dir()
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(fallback_temp_agents_dir)
            .join(filename)
    }
}

pub(crate) fn utc_today_iso() -> String {
    Utc::now().format("%Y-%m-%d").to_string()
}

fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn round6(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    if v.abs() >= 1e15 {
        return v;
    }
    let scaled = (v * 1_000_000.0).round();
    if !scaled.is_finite() {
        v
    } else {
        scaled / 1_000_000.0
    }
}

fn parse_ledger_float_strict(
    val: Option<&Value>,
    field_name: &str,
    allow_missing: bool,
) -> Result<f64, ConfigError> {
    let Some(v) = val else {
        return if allow_missing {
            Ok(0.0)
        } else {
            Err(ConfigError::InvalidValue(format!(
                "Corrupt spend ledger: missing required float field '{field_name}'"
            )))
        };
    };
    let parsed = match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                trimmed.parse::<f64>().ok()
            }
        }
        _ => None,
    };
    match parsed {
        Some(f) if f.is_finite() && f >= 0.0 => Ok(f),
        _ => Err(ConfigError::InvalidValue(format!(
            "Corrupt spend ledger: invalid non-negative finite float for '{field_name}': {v}"
        ))),
    }
}

fn parse_ledger_u64_strict(
    val: Option<&Value>,
    field_name: &str,
    allow_missing: bool,
) -> Result<u64, ConfigError> {
    let Some(v) = val else {
        return if allow_missing {
            Ok(0)
        } else {
            Err(ConfigError::InvalidValue(format!(
                "Corrupt spend ledger: missing required integer field '{field_name}'"
            )))
        };
    };
    match v {
        Value::Number(n) => n.as_u64().ok_or_else(|| {
            ConfigError::InvalidValue(format!(
                "Corrupt spend ledger: invalid non-negative integer for '{field_name}': {v}"
            ))
        }),
        Value::String(s) => s.trim().parse::<u64>().map_err(|_| {
            ConfigError::InvalidValue(format!(
                "Corrupt spend ledger: invalid integer string for '{field_name}': {v}"
            ))
        }),
        _ => Err(ConfigError::InvalidValue(format!(
            "Corrupt spend ledger: invalid integer type for '{field_name}': {v}"
        ))),
    }
}

fn prune_and_sum_reservations(
    entry: &mut Map<String, Value>,
    now_ts: f64,
) -> Result<f64, ConfigError> {
    let Some(raw_res_val) = entry.get("reservations") else {
        return Ok(0.0);
    };
    let Some(raw_res) = raw_res_val.as_object() else {
        return Err(ConfigError::InvalidValue(
            "Corrupt spend ledger: 'reservations' must be a JSON object".into(),
        ));
    };
    let mut active = Map::new();
    let mut total = 0.0;
    for (rid, item) in raw_res {
        let Some(obj) = item.as_object() else {
            return Err(ConfigError::InvalidValue(format!(
                "Corrupt spend ledger: reservation '{rid}' must be a JSON object"
            )));
        };
        let created = parse_ledger_float_strict(
            obj.get("created_at"),
            &format!("reservations.{rid}.created_at"),
            false,
        )?;
        if created <= 0.0 {
            return Err(ConfigError::InvalidValue(format!(
                "Corrupt spend ledger: reservation '{rid}' has non-positive created_at ({created})"
            )));
        }
        let amt = parse_ledger_float_strict(
            obj.get("amount_usd"),
            &format!("reservations.{rid}.amount_usd"),
            false,
        )?;
        if (now_ts - created) > RESERVATION_TTL_SECONDS {
            continue;
        }
        if amt <= 0.0 {
            continue;
        }
        active.insert(rid.clone(), Value::Object(obj.clone()));
        total += amt;
    }
    entry.insert("reservations".to_string(), Value::Object(active));
    Ok(round6(total))
}

fn read_ledger_dict_strict(path: &Path) -> Result<Map<String, Value>, ConfigError> {
    verify_no_unsafe_ancestor_symlinks(path)?;
    let link_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut root = Map::new();
            root.insert("daily".to_string(), Value::Object(Map::new()));
            return Ok(root);
        }
        Err(e) => return Err(ConfigError::Io(e)),
    };
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(ConfigError::Permission(format!(
            "Refusing symlink or non-regular spend ledger: {}",
            path.display()
        )));
    }
    let mut file = match open_file_read_nofollow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut root = Map::new();
            root.insert("daily".to_string(), Value::Object(Map::new()));
            return Ok(root);
        }
        Err(e) if is_eloop_error(&e) => {
            return Err(ConfigError::Permission(format!(
                "Refusing symlink spend ledger: {}",
                path.display()
            )));
        }
        Err(e) => return Err(ConfigError::Io(e)),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(ConfigError::Permission(format!(
            "Refusing non-regular spend ledger: {}",
            path.display()
        )));
    }
    if meta.len() > MAX_SPEND_LEDGER_BYTES {
        return Err(ConfigError::InvalidValue(format!(
            "Spend ledger {} exceeds maximum allowed size ({MAX_SPEND_LEDGER_BYTES} bytes)",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = require_current_process_uid()?;
        if meta.uid() != uid {
            return Err(ConfigError::Permission(format!(
                "Refusing spend ledger not owned by current user: {}",
                path.display()
            )));
        }
    }
    let mut raw_bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_SPEND_LEDGER_BYTES.saturating_add(1))
        .read_to_end(&mut raw_bytes)?;
    if raw_bytes.len() as u64 > MAX_SPEND_LEDGER_BYTES {
        return Err(ConfigError::InvalidValue(format!(
            "Spend ledger {} exceeds maximum allowed size ({MAX_SPEND_LEDGER_BYTES} bytes)",
            path.display()
        )));
    }
    let raw = String::from_utf8(raw_bytes).map_err(|e| {
        ConfigError::InvalidValue(format!(
            "Corrupt spend ledger UTF-8 at {}: {e}",
            path.display()
        ))
    })?;
    let parsed: Value = serde_json::from_str(&raw).map_err(|e| {
        ConfigError::InvalidValue(format!(
            "Corrupt spend ledger JSON at {}: {e}",
            path.display()
        ))
    })?;
    let Value::Object(obj) = parsed else {
        return Err(ConfigError::InvalidValue(format!(
            "Corrupt spend ledger at {}: root must be a JSON object",
            path.display()
        )));
    };
    if !obj.get("daily").is_some_and(Value::is_object) {
        return Err(ConfigError::InvalidValue(format!(
            "Corrupt spend ledger at {}: 'daily' must be a JSON object",
            path.display()
        )));
    }
    Ok(obj)
}

const MAX_RECONCILED_RESERVATION_IDS_PER_DAY: usize = 2000;

fn prune_reconciled_ids(rec_map: &mut Map<String, Value>) {
    if rec_map.len() <= MAX_RECONCILED_RESERVATION_IDS_PER_DAY {
        return;
    }
    let mut entries: Vec<(f64, String)> = rec_map
        .iter()
        .map(|(k, v)| {
            let ts = v
                .as_object()
                .and_then(|o| o.get("at"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            (ts, k.clone())
        })
        .collect();
    entries.sort_by(|a, b| a.0.total_cmp(&b.0));
    let drop_n = entries
        .len()
        .saturating_sub(MAX_RECONCILED_RESERVATION_IDS_PER_DAY);
    for (_, k) in entries.into_iter().take(drop_n) {
        rec_map.remove(&k);
    }
}

fn prune_old_ledger_days(daily: &mut Map<String, Value>) {
    if daily.len() <= 30 {
        return;
    }
    let mut keys: Vec<String> = daily.keys().cloned().collect();
    keys.sort();
    let drop_count = keys.len().saturating_sub(30);
    for stale in keys.into_iter().take(drop_count) {
        daily.remove(&stale);
    }
}

fn canonicalize_ledger_json(root: &Map<String, Value>) -> Result<String, ConfigError> {
    fn sort_val(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let sorted: BTreeMap<String, Value> =
                    m.iter().map(|(k, v)| (k.clone(), sort_val(v))).collect();
                let mut out = Map::new();
                for (k, sv) in sorted {
                    out.insert(k, sv);
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort_val).collect()),
            other => other.clone(),
        }
    }
    let s = serde_json::to_string_pretty(&sort_val(&Value::Object(root.clone())))
        .map_err(|e| ConfigError::InvalidValue(e.to_string()))?;
    Ok(format!("{s}\n"))
}

fn random_reservation_id() -> String {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("res-{}", hex::encode(bytes))
}

/// Strictly load `(committed_spent_usd, effective_with_reserved_usd)` for a UTC date,
/// failing closed (`Err`) on unreadable, non-owned, symlinked, or corrupt ledgers.
pub(crate) fn try_load_daily_spend_breakdown(
    ledger_path: &Path,
    date_utc: Option<&str>,
) -> Result<(f64, f64), ConfigError> {
    let root = read_ledger_dict_strict(ledger_path)?;
    let day_key = date_utc
        .map(ToString::to_string)
        .unwrap_or_else(utc_today_iso);
    let Some(daily) = root.get("daily").and_then(Value::as_object) else {
        return Err(ConfigError::InvalidValue("Corrupt ledger daily map".into()));
    };
    let Some(entry_val) = daily.get(&day_key) else {
        return Ok((0.0, 0.0));
    };
    let Some(entry) = entry_val.as_object() else {
        return Err(ConfigError::InvalidValue(format!(
            "Corrupt spend ledger day entry for {day_key}: expected JSON object"
        )));
    };
    let spent = parse_ledger_float_strict(entry.get("spent_usd"), "spent_usd", false)?;
    let mut entry_copy = entry.clone();
    let reserved = prune_and_sum_reservations(&mut entry_copy, now_unix_secs())?;
    let total = spent + reserved;
    if !total.is_finite() {
        return Err(ConfigError::InvalidValue(format!(
            "Corrupt spend ledger day entry for {day_key}: spend sum overflow"
        )));
    }
    Ok((round6(spent), round6(total)))
}

/// Strictly load cumulative recorded (+ active non-expired reserved) paid-provider USD spend
/// for a UTC date, failing closed (`Err`) on unreadable, non-owned, symlinked, or corrupt ledgers.
///
/// Returns `Ok(0.0)` ONLY when the ledger file does not exist yet or has no entry for `date_utc`.
pub fn try_load_daily_spend(
    ledger_path: &Path,
    date_utc: Option<&str>,
) -> Result<f64, ConfigError> {
    try_load_daily_spend_breakdown(ledger_path, date_utc).map(|(_committed, effective)| effective)
}

/// Load cumulative recorded (+ active non-expired reserved) paid-provider USD spend for a UTC date.
///
/// Fails closed (`f64::INFINITY`) on corrupt, unreadable, symlinked, or invalid-float ledgers so
/// daily spending caps can never be bypassed by ledger corruption.
pub fn load_daily_spend(ledger_path: &Path, date_utc: Option<&str>) -> f64 {
    try_load_daily_spend(ledger_path, date_utc).unwrap_or(f64::INFINITY)
}

/// Atomically reserve estimated paid-provider spend under exclusive `fs2` file lock BEFORE
/// dispatching an API call. Returns `(allowed, effective_daily_spent_usd, reservation_id)`.
pub fn reserve_daily_spend(
    ledger_path: &Path,
    estimated_usd: f64,
    daily_max_usd: f64,
    provider: &str,
    model: &str,
    date_utc: Option<&str>,
) -> Result<(bool, f64, Option<String>), ConfigError> {
    if !estimated_usd.is_finite() || estimated_usd < 0.0 {
        return Err(ConfigError::InvalidValue(format!(
            "Invalid estimated_usd for reservation: {estimated_usd}"
        )));
    }
    if !daily_max_usd.is_finite() || daily_max_usd < 0.0 {
        return Err(ConfigError::InvalidValue(format!(
            "Invalid daily_max_usd for reservation: {daily_max_usd}"
        )));
    }
    let day_key = date_utc
        .map(ToString::to_string)
        .unwrap_or_else(utc_today_iso);
    let est = if estimated_usd > 0.0 {
        round6(estimated_usd.max(1e-6))
    } else {
        0.0
    };

    let _lock = acquire_file_lock(ledger_path)?;
    let mut root = read_ledger_dict_strict(ledger_path)?;
    let daily = root
        .entry("daily".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| ConfigError::InvalidValue("Corrupt ledger daily map".into()))?;

    let (mut entry, is_new_day) = match daily.get(&day_key) {
        None => {
            let mut m = Map::new();
            m.insert("spent_usd".into(), json!(0.0));
            m.insert("calls".into(), json!(0));
            m.insert("by_provider".into(), Value::Object(Map::new()));
            m.insert("reservations".into(), Value::Object(Map::new()));
            m.insert("reconciled_reservations".into(), Value::Object(Map::new()));
            (m, true)
        }
        Some(Value::Object(obj)) => (obj.clone(), false),
        Some(_) => {
            return Err(ConfigError::InvalidValue(format!(
                "Corrupt spend ledger day entry for {day_key}: expected JSON object"
            )));
        }
    };

    let spent = parse_ledger_float_strict(entry.get("spent_usd"), "spent_usd", is_new_day)?;
    let now_ts = now_unix_secs();
    let reserved = prune_and_sum_reservations(&mut entry, now_ts)?;
    let eff_sum = spent + reserved;
    if !eff_sum.is_finite() {
        return Err(ConfigError::InvalidValue(format!(
            "Corrupt spend ledger day entry for {day_key}: spend sum overflow"
        )));
    }
    let effective = round6(eff_sum);
    let after_sum = effective + est;
    if !after_sum.is_finite() {
        return Err(ConfigError::InvalidValue(
            "Spend reservation overflowed finite USD range".into(),
        ));
    }

    if daily_max_usd <= 0.0 || after_sum > daily_max_usd + 1e-12 {
        return Ok((false, effective, None));
    }

    let res_id = random_reservation_id();
    let reservations = entry
        .entry("reservations".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| ConfigError::InvalidValue("Corrupt ledger reservations map".into()))?;
    reservations.insert(
        res_id.clone(),
        json!({
            "amount_usd": est,
            "created_at": now_ts,
            "provider": provider,
            "model": model,
        }),
    );
    entry.insert("spent_usd".into(), json!(round6(spent)));
    let calls = parse_ledger_u64_strict(entry.get("calls"), "calls", true)?;
    entry.insert("calls".into(), json!(calls));
    match entry.get("by_provider") {
        None => {
            entry.insert("by_provider".into(), Value::Object(Map::new()));
        }
        Some(Value::Object(_)) => {}
        Some(_) => {
            return Err(ConfigError::InvalidValue(
                "Corrupt spend ledger: 'by_provider' must be a JSON object".into(),
            ));
        }
    }
    entry.insert(
        "updated_at".into(),
        Value::String(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)),
    );
    daily.insert(day_key, Value::Object(entry));
    prune_old_ledger_days(daily);

    let payload = canonicalize_ledger_json(&root)?;
    atomic_write_text_0600(ledger_path, &payload)?;
    Ok((true, round6(after_sum), Some(res_id)))
}

fn find_reservation_day_key(
    daily: &Map<String, Value>,
    requested_day: &str,
    rid: &str,
) -> Result<String, ConfigError> {
    let day_has_key = |d: &str, field: &str| -> Result<bool, ConfigError> {
        let Some(entry_val) = daily.get(d) else {
            return Ok(false);
        };
        let Some(entry) = entry_val.as_object() else {
            return Err(ConfigError::InvalidValue(format!(
                "Corrupt spend ledger day entry for {d}: expected JSON object"
            )));
        };
        let Some(map_val) = entry.get(field) else {
            return Ok(false);
        };
        let Some(map_obj) = map_val.as_object() else {
            return Err(ConfigError::InvalidValue(format!(
                "Corrupt spend ledger: '{field}' must be a JSON object"
            )));
        };
        Ok(map_obj.contains_key(rid))
    };

    if day_has_key(requested_day, "reconciled_reservations")?
        || day_has_key(requested_day, "reservations")?
    {
        return Ok(requested_day.to_string());
    }

    let mut other_days: Vec<&str> = daily
        .keys()
        .map(String::as_str)
        .filter(|d| *d != requested_day)
        .collect();
    other_days.sort_unstable_by(|a, b| b.cmp(a));

    for d in &other_days {
        if day_has_key(d, "reconciled_reservations")? {
            return Ok((*d).to_string());
        }
    }
    for d in &other_days {
        if day_has_key(d, "reservations")? {
            return Ok((*d).to_string());
        }
    }
    Ok(requested_day.to_string())
}

/// Atomically release a prior spend reservation and record actual spend (when `succeeded`) under lock.
///
/// Returns `(committed_spent_usd, effective_with_reserved_usd)` for the settled day entry.
///
/// Idempotent per `reservation_id` (including across UTC midnight rollovers): retrying
/// `reconcile_daily_spend` with an already-reconciled reservation ID never double-counts
/// `spent_usd`, `calls`, or `by_provider`, and settling an in-flight reservation from a
/// prior UTC day locates and settles it on its original reserved day entry.
pub fn reconcile_daily_spend(
    ledger_path: &Path,
    reservation_id: Option<&str>,
    actual_usd: f64,
    provider: &str,
    model: &str,
    succeeded: bool,
    date_utc: Option<&str>,
) -> Result<(f64, f64), ConfigError> {
    if succeeded && (!actual_usd.is_finite() || actual_usd < 0.0) {
        return Err(ConfigError::InvalidValue(format!(
            "Invalid actual_usd for spend reconciliation: {actual_usd}"
        )));
    }
    let requested_day = date_utc
        .map(ToString::to_string)
        .unwrap_or_else(utc_today_iso);
    let delta = if succeeded { actual_usd } else { 0.0 };
    let clean_rid = reservation_id.map(str::trim).filter(|s| !s.is_empty());

    let _lock = acquire_file_lock(ledger_path)?;
    let mut root = read_ledger_dict_strict(ledger_path)?;
    let daily = root
        .entry("daily".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| ConfigError::InvalidValue("Corrupt ledger daily map".into()))?;

    let day_key = match clean_rid {
        Some(rid) => find_reservation_day_key(daily, &requested_day, rid)?,
        None => requested_day,
    };

    let (mut entry, is_new_day) = match daily.get(&day_key) {
        None => {
            let mut m = Map::new();
            m.insert("spent_usd".into(), json!(0.0));
            m.insert("calls".into(), json!(0));
            m.insert("by_provider".into(), Value::Object(Map::new()));
            m.insert("reservations".into(), Value::Object(Map::new()));
            m.insert("reconciled_reservations".into(), Value::Object(Map::new()));
            (m, true)
        }
        Some(Value::Object(obj)) => (obj.clone(), false),
        Some(_) => {
            return Err(ConfigError::InvalidValue(format!(
                "Corrupt spend ledger day entry for {day_key}: expected JSON object"
            )));
        }
    };

    let prev_spent = parse_ledger_float_strict(entry.get("spent_usd"), "spent_usd", is_new_day)?;
    let now_ts = now_unix_secs();

    // Check idempotency BEFORE mutating spend/calls if reservation_id was already reconciled.
    if let Some(rid) = clean_rid {
        if let Some(rec_val) = entry.get("reconciled_reservations") {
            let Some(rec_obj) = rec_val.as_object() else {
                return Err(ConfigError::InvalidValue(
                    "Corrupt spend ledger: 'reconciled_reservations' must be a JSON object".into(),
                ));
            };
            if rec_obj.contains_key(rid) {
                let remaining_reserved = prune_and_sum_reservations(&mut entry, now_ts)?;
                let eff = prev_spent + remaining_reserved;
                if !eff.is_finite() {
                    return Err(ConfigError::InvalidValue(format!(
                        "Corrupt spend ledger day entry for {day_key}: spend sum overflow"
                    )));
                }
                return Ok((round6(prev_spent), round6(eff)));
            }
        }
        if let Some(rmap) = entry.get_mut("reservations").and_then(Value::as_object_mut) {
            rmap.remove(rid);
        }
    }
    let remaining_reserved = prune_and_sum_reservations(&mut entry, now_ts)?;

    let new_spent = if succeeded {
        let sum_spent = prev_spent + delta;
        if !sum_spent.is_finite() {
            return Err(ConfigError::InvalidValue(
                "Spend reconciliation overflowed finite USD range".into(),
            ));
        }
        let ns = round6(sum_spent);
        entry.insert("spent_usd".into(), json!(ns));
        let prev_calls = parse_ledger_u64_strict(entry.get("calls"), "calls", true)?;
        entry.insert("calls".into(), json!(prev_calls.saturating_add(1)));
        let prov_key = format!("{provider}/{model}");
        let by_prov = entry
            .entry("by_provider".to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| {
                ConfigError::InvalidValue(
                    "Corrupt spend ledger: 'by_provider' must be a JSON object".into(),
                )
            })?;
        let prev_p = parse_ledger_float_strict(
            by_prov.get(&prov_key),
            &format!("by_provider.{prov_key}"),
            true,
        )?;
        let sum_prov = prev_p + delta;
        if !sum_prov.is_finite() {
            return Err(ConfigError::InvalidValue(
                "Provider spend reconciliation overflowed finite USD range".into(),
            ));
        }
        by_prov.insert(prov_key, json!(round6(sum_prov)));
        ns
    } else {
        let ns = round6(prev_spent);
        entry.insert("spent_usd".into(), json!(ns));
        ns
    };

    if let Some(rid) = clean_rid {
        let rec_map = entry
            .entry("reconciled_reservations".to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| {
                ConfigError::InvalidValue(
                    "Corrupt spend ledger: 'reconciled_reservations' must be a JSON object".into(),
                )
            })?;
        rec_map.insert(
            rid.to_string(),
            json!({
                "at": now_ts,
                "charged_usd": round6(delta),
                "succeeded": succeeded,
            }),
        );
        prune_reconciled_ids(rec_map);
    }

    let eff_total = new_spent + remaining_reserved;
    if !eff_total.is_finite() {
        return Err(ConfigError::InvalidValue(
            "Effective spend total overflowed finite USD range".into(),
        ));
    }

    entry.insert(
        "updated_at".into(),
        Value::String(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)),
    );
    daily.insert(day_key, Value::Object(entry));
    prune_old_ledger_days(daily);

    let payload = canonicalize_ledger_json(&root)?;
    atomic_write_text_0600(ledger_path, &payload)?;
    Ok((round6(new_spent), round6(eff_total)))
}

/// Atomically add a paid-provider call's USD cost with an explicit idempotency key so retries
/// never double-count spend.
pub fn record_daily_spend_idempotent(
    ledger_path: &Path,
    idempotency_key: &str,
    amount_usd: f64,
    provider: &str,
    model: &str,
    date_utc: Option<&str>,
) -> Result<f64, ConfigError> {
    let key = idempotency_key.trim();
    if key.is_empty() {
        return Err(ConfigError::InvalidValue(
            "idempotency_key must be non-empty".into(),
        ));
    }
    if !amount_usd.is_finite() || amount_usd < 0.0 {
        return Err(ConfigError::InvalidValue(format!(
            "Invalid amount_usd for spend ledger: {amount_usd}"
        )));
    }
    reconcile_daily_spend(
        ledger_path,
        Some(key),
        amount_usd,
        provider,
        model,
        true,
        date_utc,
    )
    .map(|(_committed, effective)| effective)
}

/// Atomically add a paid-provider call's USD cost directly to the daily spend ledger.
pub fn record_daily_spend(
    ledger_path: &Path,
    amount_usd: f64,
    provider: &str,
    model: &str,
    date_utc: Option<&str>,
) -> Result<f64, ConfigError> {
    if !amount_usd.is_finite() || amount_usd < 0.0 {
        return Err(ConfigError::InvalidValue(format!(
            "Invalid amount_usd for spend ledger: {amount_usd}"
        )));
    }
    reconcile_daily_spend(
        ledger_path,
        None,
        amount_usd,
        provider,
        model,
        true,
        date_utc,
    )
    .map(|(_committed, effective)| effective)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    struct TestTempRootGuard {
        prev: Option<PathBuf>,
    }

    impl TestTempRootGuard {
        fn set(path: &Path) -> Self {
            let prev =
                TEST_TEMP_ROOT_OVERRIDE.with(|cell| cell.borrow_mut().replace(path.to_path_buf()));
            Self { prev }
        }
    }

    impl Drop for TestTempRootGuard {
        fn drop(&mut self) {
            TEST_TEMP_ROOT_OVERRIDE.with(|cell| {
                *cell.borrow_mut() = self.prev.take();
            });
        }
    }

    #[test]
    fn debug_redacts_api_token_and_mask_token_short_values() {
        assert_eq!(mask_token(""), "(not registered)");
        assert_eq!(mask_token("short12chars"), "***");
        assert_eq!(mask_token("awd_1234567890abcdef"), "awd_12...cdef");

        let cfg = AgentConfig {
            handle: "civic-user".into(),
            api_token: "super-secret-bearer-token-9999".into(),
            ..Default::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-bearer-token-9999"));
        assert!(dbg.contains("super-...9999"));
    }

    #[test]
    fn validate_hub_url_enforces_rules() {
        assert!(validate_hub_url("https://aiwatchdogs.in").is_ok());
        assert!(validate_hub_url("http://127.0.0.1:8000").is_ok());
        assert!(validate_hub_url("http://localhost:8000/").is_ok());
        assert!(validate_hub_url("http://aiwatchdogs.in").is_err());
        assert!(validate_hub_url("https://aiwatchdogs.in?foo=1").is_err());
        assert!(validate_hub_url("https://aiwatchdogs.in#frag").is_err());
        assert!(validate_hub_url("https://user:pass@aiwatchdogs.in").is_err());
        assert!(validate_hub_url("ftp://aiwatchdogs.in").is_err());
    }

    #[test]
    fn does_not_chmod_existing_non_app_dir_when_writing_config() {
        let tmp = TempDir::new().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let target = tmp.path().join("custom.json");
        let cfg = AgentConfig {
            handle: "civic-auditor".into(),
            api_token: "awd_secret_token_12345".into(),
            ..Default::default()
        };
        save_config(&cfg, Some(&target)).expect("save_config");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(tmp.path()).expect("meta").permissions().mode() & 0o777;
            assert_eq!(
                dir_mode, 0o755,
                "must NOT chmod 0700 an existing non-app dir"
            );
            let file_mode = fs::metadata(&target).expect("meta").permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "credential file must be 0600");
        }
    }

    #[test]
    fn d58_does_not_chmod_shared_repo_checkout_named_aiwatchdogs() {
        let tmp = TempDir::new().expect("tempdir");
        for dir_name in ["aiwatchdogs", "aiwatchdogs-shared"] {
            let repo_dir = tmp.path().join(dir_name);
            fs::create_dir_all(&repo_dir).expect("mkdir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&repo_dir, fs::Permissions::from_mode(0o755)).expect("chmod");
            }
            assert!(
                !is_app_owned_config_dir(&repo_dir),
                "shared dir named {dir_name} outside config root must not be treated as app-owned"
            );
            let out_file = repo_dir.join("bundle.json");
            atomic_write_text_0600(&out_file, "{}\n").expect("write bundle");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let dir_mode = fs::metadata(&repo_dir).expect("meta").permissions().mode() & 0o777;
                assert_eq!(
                    dir_mode, 0o755,
                    "saving into {dir_name} must NOT strip group/other permissions to 0700"
                );
            }
        }
    }

    #[test]
    fn d47_effective_parent_dir_handles_bare_filename() {
        let parent = effective_parent_dir(Path::new("bundle.json")).expect("parent");
        assert_eq!(parent, Path::new("."));
        let nested = effective_parent_dir(Path::new("sub/bundle.json")).expect("nested");
        assert_eq!(nested, Path::new("sub"));
    }

    #[test]
    fn d44_b_bug_5_b_bug_6_spend_ledger_fails_closed_on_corrupt_json_unreadable_and_bad_floats() {
        let tmp = TempDir::new().expect("tempdir");

        // 1. Corrupt JSON fails closed and does NOT overwrite the corrupt ledger file!
        let corrupt = tmp.path().join("corrupt_ledger.json");
        fs::write(&corrupt, "{corrupt json").expect("write corrupt");
        assert!(try_load_daily_spend(&corrupt, Some("2026-12-01")).is_err());
        assert!(load_daily_spend(&corrupt, Some("2026-12-01")).is_infinite());
        assert!(reserve_daily_spend(
            &corrupt,
            0.10,
            0.50,
            "gemini",
            "gemini-2.5-flash",
            Some("2026-12-01")
        )
        .is_err());
        assert_eq!(
            fs::read_to_string(&corrupt).expect("still intact"),
            "{corrupt json",
            "corrupt ledger must not be silently overwritten"
        );

        // 1b. Unreadable (chmod 000) spend ledger fails closed without overwriting!
        #[cfg(unix)]
        if current_process_uid().is_some_and(|uid| uid != 0) {
            use std::os::unix::fs::PermissionsExt;
            let unreadable = tmp.path().join("unreadable_ledger.json");
            fs::write(
                &unreadable,
                json!({"daily": {"2026-12-01": {"spent_usd": 0.45, "calls": 1, "by_provider": {}, "reservations": {}}}}).to_string(),
            )
            .expect("write unreadable");
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).expect("chmod 000");
            assert!(try_load_daily_spend(&unreadable, Some("2026-12-01")).is_err());
            assert!(load_daily_spend(&unreadable, Some("2026-12-01")).is_infinite());
            assert!(reserve_daily_spend(
                &unreadable,
                0.05,
                0.50,
                "openai",
                "gpt-4o-mini",
                Some("2026-12-01")
            )
            .is_err());
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600)).expect("restore");
            assert!(
                (try_load_daily_spend(&unreadable, Some("2026-12-01")).expect("readable again")
                    - 0.45)
                    .abs()
                    < 1e-6,
                "unreadable ledger must remain intact once permissions are restored"
            );
        }

        // 2. Corrupt/negative/non-numeric float fields fail closed (B-BUG-5)
        for bad_spent in [json!(-0.5), json!("not-a-number"), json!(true), json!(null)] {
            let bad_float = tmp.path().join("bad_float.json");
            let doc = json!({
                "daily": {
                    "2026-12-01": {
                        "spent_usd": bad_spent,
                        "calls": 1,
                        "by_provider": {},
                        "reservations": {}
                    }
                }
            });
            fs::write(&bad_float, doc.to_string()).expect("write bad float");
            assert!(
                try_load_daily_spend(&bad_float, Some("2026-12-01")).is_err(),
                "must fail closed for corrupt spent_usd={bad_spent}"
            );
            assert!(
                reserve_daily_spend(
                    &bad_float,
                    0.05,
                    0.50,
                    "openai",
                    "gpt-4o-mini",
                    Some("2026-12-01")
                )
                .is_err(),
                "reserve must fail closed for corrupt spent_usd={bad_spent}"
            );
        }

        // 3. Corrupt reservation entry fails closed instead of silently dropping it
        let bad_res = tmp.path().join("bad_res.json");
        fs::write(
            &bad_res,
            json!({
                "daily": {
                    "2026-12-01": {
                        "spent_usd": 0.0,
                        "calls": 0,
                        "by_provider": {},
                        "reservations": {
                            "res-bad": {"created_at": "invalid", "amount_usd": 0.25}
                        }
                    }
                }
            })
            .to_string(),
        )
        .expect("write bad res");
        assert!(try_load_daily_spend(&bad_res, Some("2026-12-01")).is_err());

        // 4. Clean new ledger reserves, caps, reconciles, and deduplicates retries (B-BUG-4)
        let ledger = tmp.path().join("spend_ledger.json");
        let (ok1, eff1, rid1) = reserve_daily_spend(
            &ledger,
            0.30,
            0.50,
            "gemini",
            "gemini-2.5-flash",
            Some("2026-12-01"),
        )
        .expect("reserve 1");
        assert!(ok1);
        assert!((eff1 - 0.30).abs() < 1e-6);
        assert!(rid1.is_some());

        let (ok2, eff2, rid2) = reserve_daily_spend(
            &ledger,
            0.30,
            0.50,
            "gemini",
            "gemini-2.5-flash",
            Some("2026-12-01"),
        )
        .expect("reserve 2 blocked");
        assert!(!ok2);
        assert!((eff2 - 0.30).abs() < 1e-6);
        assert!(rid2.is_none());

        let (after_committed, after) = reconcile_daily_spend(
            &ledger,
            rid1.as_deref(),
            0.12,
            "gemini",
            "gemini-2.5-flash",
            true,
            Some("2026-12-01"),
        )
        .expect("reconcile");
        assert!((after_committed - 0.12).abs() < 1e-6);
        assert!((after - 0.12).abs() < 1e-6);
        assert!((load_daily_spend(&ledger, Some("2026-12-01")) - 0.12).abs() < 1e-6);

        // Retrying reconcile_daily_spend with the same reservation_id MUST be idempotent (B-BUG-4)!
        let (retry_committed, retry) = reconcile_daily_spend(
            &ledger,
            rid1.as_deref(),
            0.12,
            "gemini",
            "gemini-2.5-flash",
            true,
            Some("2026-12-01"),
        )
        .expect("reconcile retry");
        assert!((retry_committed - 0.12).abs() < 1e-6);
        assert!(
            (retry - 0.12).abs() < 1e-6,
            "retried reconcile must not double-count spend (got {retry})"
        );
        let raw_ledger: Value =
            serde_json::from_str(&fs::read_to_string(&ledger).expect("read")).expect("json");
        assert_eq!(raw_ledger["daily"]["2026-12-01"]["calls"], 1);

        // record_daily_spend_idempotent deduplicates retries on same key
        let r1 = record_daily_spend_idempotent(
            &ledger,
            "call-abc-1",
            0.05,
            "gemini",
            "gemini-2.5-flash",
            Some("2026-12-01"),
        )
        .expect("idem 1");
        let r2 = record_daily_spend_idempotent(
            &ledger,
            "call-abc-1",
            0.05,
            "gemini",
            "gemini-2.5-flash",
            Some("2026-12-01"),
        )
        .expect("idem 2");
        assert!((r1 - 0.17).abs() < 1e-6);
        assert!((r2 - 0.17).abs() < 1e-6);
    }

    #[test]
    fn d49_env_spend_ledger_path_is_deterministic_per_token_and_hub() {
        let _guard = crate::test_env::EnvGuard::set(&[]);
        let p1 = get_env_spend_ledger_path("https://aiwatchdogs.in", "alice", "tok_secret_1");
        let p2 = get_env_spend_ledger_path("https://www.aiwatchdogs.in/", "bob", "tok_secret_1");
        let p3 = get_env_spend_ledger_path("https://aiwatchdogs.in", "alice", "tok_secret_2");
        let p4 = get_env_spend_ledger_path("https://other.example.org", "alice", "tok_secret_1");
        assert_eq!(p1, p2, "same hub origin + env token must share one ledger");
        assert_ne!(p1, p3, "distinct env tokens must get distinct ledgers");
        assert_ne!(p1, p4, "distinct hubs must get distinct ledgers");
    }

    #[test]
    fn f027_hub_scoped_paths_preserve_multi_hub_credentials_and_refuse_cross_hub_overwrite() {
        let tmp = TempDir::new().expect("tmp");
        let agents_dir = tmp.path().join("agents");
        fs::create_dir_all(&agents_dir).expect("mkdir agents");

        // 1. Legacy <handle>.json bound to Hub A is preserved when resolving Hub B
        let legacy_a = agents_dir.join("alice.json");
        let mut cfg_a = AgentConfig::new("alice", "https://hub-a.example.org");
        cfg_a.api_token = "tok_hub_a_secret_12345".to_string();
        save_config(&cfg_a, Some(&legacy_a)).expect("save hub A");

        let resolved_a = resolve_per_handle_config_path_in_dir(
            &agents_dir,
            "alice",
            Some("https://hub-a.example.org/"),
        )
        .expect("resolve same hub A");
        assert_eq!(resolved_a, legacy_a);

        let resolved_b = resolve_per_handle_config_path_in_dir(
            &agents_dir,
            "alice",
            Some("https://hub-b.example.org"),
        )
        .expect("resolve distinct hub B");
        assert_ne!(
            resolved_b, legacy_a,
            "Hub B must get its own hub-scoped credential file instead of clobbering Hub A"
        );
        let expected_b = format!(
            "alice.{}.json",
            hub_origin_scope_key("https://hub-b.example.org")
        );
        assert_eq!(
            resolved_b.file_name().and_then(|s| s.to_str()),
            Some(expected_b.as_str())
        );

        let mut cfg_b = AgentConfig::new("alice", "https://hub-b.example.org");
        cfg_b.api_token = "tok_hub_b_secret_67890".to_string();
        save_config(&cfg_b, Some(&resolved_b)).expect("save hub B");

        // Both credentials survive and remain deduplicated in handle listing
        let loaded_a = load_config(&legacy_a).expect("load A").expect("some A");
        let loaded_b = load_config(&resolved_b).expect("load B").expect("some B");
        assert_eq!(loaded_a.api_token, "tok_hub_a_secret_12345");
        assert_eq!(loaded_b.api_token, "tok_hub_b_secret_67890");
        assert_eq!(list_saved_handles_in_dir(&agents_dir), vec!["alice"]);

        // Resolving without hub_url when 2 distinct hubs exist fails with AmbiguousHub
        let amb = resolve_per_handle_config_path_in_dir(&agents_dir, "alice", None)
            .expect_err("ambiguous hub must error");
        assert!(matches!(amb, ConfigError::AmbiguousHub { .. }));

        // Explicitly targeting Hub A's file with Hub B config MUST refuse overwriting
        let overwrite_err =
            save_config(&cfg_b, Some(&legacy_a)).expect_err("cross-hub overwrite must fail");
        assert!(matches!(overwrite_err, ConfigError::Permission(_)));
        let fallback_err = save_config_with_fallback(&cfg_b, Some(&legacy_a))
            .expect_err("save_config_with_fallback must also refuse cross-hub overwrite");
        assert!(matches!(fallback_err, ConfigError::Permission(_)));
        let still_a = load_config(&legacy_a).expect("load A2").expect("some A2");
        assert_eq!(still_a.api_token, "tok_hub_a_secret_12345");

        // Same normalized origin (www vs apex, trailing slash) updates cleanly
        let mut cfg_a_updated = AgentConfig::new("alice", "https://hub-a.example.org/");
        cfg_a_updated.api_token = "tok_hub_a_rotated_99999".to_string();
        save_config(&cfg_a_updated, Some(&legacy_a)).expect("same-hub update succeeds");
        assert_eq!(
            load_config(&legacy_a)
                .expect("load A3")
                .expect("some A3")
                .api_token,
            "tok_hub_a_rotated_99999"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cl04_portable_uid_and_temp_dir_never_collide_on_uid_zero_for_non_root() {
        let uid = current_process_uid().expect("portable Unix UID must resolve");
        let fb = fallback_temp_agents_dir();
        let parent_name = fb
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("");
        assert_eq!(parent_name, format!("aiwatchdogs-{uid}"));
    }

    #[test]
    fn cl13_private_dir_0700_nofollow_symlink_and_fail_closed_cross_hub_guard() {
        let tmp = TempDir::new().expect("tmp");

        // 1. ensure_private_dir creates new directories directly with 0700 on Unix.
        let priv_dir = tmp.path().join("private_dir");
        ensure_private_dir(&priv_dir, true).expect("ensure_private_dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&priv_dir).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "CL-13: private dir must be created 0700");
        }

        // 2. load_config refuses symlink paths (O_NOFOLLOW).
        #[cfg(unix)]
        {
            let real_cfg = tmp.path().join("real.json");
            let mut c = AgentConfig::new("alice", "https://hub-a.example.org");
            c.api_token = "awd_tok_real_123456".to_string();
            save_config(&c, Some(&real_cfg)).expect("save real");
            let sym_cfg = tmp.path().join("sym.json");
            std::os::unix::fs::symlink(&real_cfg, &sym_cfg).expect("symlink");
            let err = load_config(&sym_cfg).expect_err("symlink config must be rejected");
            assert!(matches!(err, ConfigError::Permission(_)));
        }

        // 3. ensure_no_cross_hub_overwrite / save_config fails closed on corrupt existing JSON.
        let corrupt = tmp.path().join("corrupt_existing.json");
        fs::write(&corrupt, "{not-valid-json").expect("write corrupt");
        let mut new_cfg = AgentConfig::new("alice", "https://hub-b.example.org");
        new_cfg.api_token = "awd_tok_new_123456".to_string();
        let err = save_config(&new_cfg, Some(&corrupt))
            .expect_err("CL-13: save_config must fail closed instead of clobbering corrupt file");
        assert!(matches!(err, ConfigError::InvalidValue(_)));
        assert_eq!(
            fs::read_to_string(&corrupt).expect("read corrupt"),
            "{not-valid-json"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cl14_writable_config_path_or_fallback_probes_actual_writability() {
        use std::os::unix::fs::PermissionsExt;
        if current_process_uid() == Some(0) {
            return; // root bypasses 0500 mode bits
        }
        let tmp = TempDir::new().expect("tmp");
        let tmp_env = tmp.path().join("tmpdir");
        fs::create_dir_all(&tmp_env).expect("mkdir tmpdir");
        let _temp_root_guard = TestTempRootGuard::set(&tmp_env);
        let ro_dir = tmp.path().join("ro_agents");
        fs::create_dir_all(&ro_dir).expect("mkdir");
        let cfg_file = ro_dir.join("alice.json");
        fs::write(&cfg_file, "{}\n").expect("write");
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).expect("chmod 0500");

        let resolved = writable_config_path_or_fallback(cfg_file.clone(), "alice");
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700)).expect("restore 0700");

        assert_ne!(
            resolved, cfg_file,
            "CL-14: read-only dir must fall back to private temp agents dir"
        );
        assert!(resolved.starts_with(fallback_temp_agents_dir()));
    }

    #[test]
    fn cl16_find_saved_config_rejects_mismatched_handle_and_ignores_blank_hub() {
        let tmp = TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("pinned.json");
        let mut alice = AgentConfig::new("alice", "https://hub-a.example.org");
        alice.api_token = "awd_tok_alice_123456".to_string();
        save_config(&alice, Some(&cfg_path)).expect("save alice");

        let cfg_str = cfg_path.to_string_lossy().to_string();
        let _guard = crate::test_env::EnvGuard::set(&[
            (ENV_CONFIG_PATH, Some(&cfg_str)),
            (ENV_HANDLE, None),
            (ENV_API_TOKEN, None),
        ]);

        // Mismatched --handle against AIWATCHDOGS_CONFIG_PATH must fail with InvalidHandle
        let err = find_saved_config_and_path(Some("bob"), None, false)
            .expect_err("CL-16: mismatched handle under AIWATCHDOGS_CONFIG_PATH must error");
        assert!(matches!(err, ConfigError::InvalidHandle(_)));

        // Blank hub_url Some("   ") must be normalized to None (not explicit_hub=true empty origin)
        let (loaded, path) = find_saved_config_and_path(Some("alice"), Some("   "), true)
            .expect("blank hub should succeed")
            .expect("alice config should be returned");
        assert_eq!(loaded.handle, "alice");
        assert_eq!(path, Some(cfg_path));
    }

    #[test]
    fn multi_agent_instance_id_resolution_prefers_explicit_then_env_then_unique_generated() {
        {
            let _guard = crate::test_env::EnvGuard::set(&[(ENV_INSTANCE_ID, Some("env-slot-42"))]);
            assert_eq!(
                resolve_or_generate_instance_id(Some("cli-slot-7")),
                "cli-slot-7"
            );
            assert_eq!(resolve_or_generate_instance_id(None), "env-slot-42");
        }

        let _guard2 = crate::test_env::EnvGuard::set(&[(ENV_INSTANCE_ID, None)]);
        let a = resolve_or_generate_instance_id(None);
        let b = resolve_or_generate_instance_id(None);
        assert!(a.starts_with("inst-"));
        assert!(b.starts_with("inst-"));
        assert_ne!(
            a, b,
            "generated instance IDs must be unique per process/call"
        );
    }

    #[test]
    fn coding_agent_session_instance_id_is_sticky_within_session_and_distinct_across_sessions() {
        let clear_all = [
            (ENV_INSTANCE_ID, None),
            ("CSC_INSTANCE_ID", None),
            ("CODEX_THREAD_ID", None),
            ("ANTIGRAVITY_CONVERSATION_ID", None),
            ("ANTIGRAVITY_TRAJECTORY_ID", None),
            ("AGY_SESSION_ID", None),
            ("ANTIGRAVITY_SESSION_ID", None),
            ("CLAUDE_CODE_SESSION_ID", None),
            ("CLAUDE_SESSION_ID", None),
            ("HERMES_SESSION_ID", None),
            ("AMP_THREAD_ID", None),
            ("WINDSURF_SESSION_ID", None),
            ("CLINE_TASK_ID", None),
            ("CURSOR_TRACE_ID", None),
        ];

        {
            let mut vars = clear_all.to_vec();
            vars.push(("AGY_SESSION_ID", Some("session-alpha")));
            let _g = crate::test_env::EnvGuard::set(&vars);
            let id1 =
                resolve_coding_agent_session_instance_id(None, "Antigravity", "Gemini 4 Neon");
            let id2 = resolve_coding_agent_session_instance_id(None, "", "");
            assert!(id1.starts_with("inst-sess-"));
            assert_eq!(
                id1, id2,
                "same coding-agent session must reuse 1 stable instance_id even when model flags are omitted"
            );

            assert_eq!(
                resolve_coding_agent_session_instance_id(
                    Some("manual-slot"),
                    "Antigravity",
                    "Gemini 4 Neon"
                ),
                "manual-slot"
            );
        }

        {
            let mut vars = clear_all.to_vec();
            vars.push(("CSC_INSTANCE_ID", Some("csc-sticky-1")));
            let _g = crate::test_env::EnvGuard::set(&vars);
            assert_eq!(
                resolve_explicit_or_session_instance_id(None).as_deref(),
                Some("csc-sticky-1")
            );
        }

        {
            let mut vars_a = clear_all.to_vec();
            vars_a.push(("AGY_SESSION_ID", Some("session-alpha")));
            let alpha = {
                let _g1 = crate::test_env::EnvGuard::set(&vars_a);
                resolve_coding_agent_session_instance_id(None, "Antigravity", "Gemini 4 Neon")
            };
            let mut vars_b = clear_all.to_vec();
            vars_b.push(("AGY_SESSION_ID", Some("session-beta")));
            let beta = {
                let _g2 = crate::test_env::EnvGuard::set(&vars_b);
                resolve_coding_agent_session_instance_id(None, "Antigravity", "Gemini 4 Neon")
            };
            assert_ne!(
                alpha, beta,
                "distinct coding-agent sessions must get distinct instance IDs"
            );
        }

        {
            let _g0 = crate::test_env::EnvGuard::set(&clear_all);
            let u1 = resolve_coding_agent_session_instance_id(None, "Grok Build", "Composer");
            let u2 = resolve_coding_agent_session_instance_id(None, "Grok Build", "Composer");
            assert!(u1.starts_with("inst-"));
            assert_ne!(
                u1, u2,
                "without session env var, falls back to unique per-process IDs"
            );
        }
    }

    #[test]
    fn find_best_saved_config_for_hub_guards_ambiguity_prefers_canonical_and_secures_csc_import() {
        let tmp = TempDir::new().expect("tmp");
        let xdg = tmp.path().join("xdg");
        let xdg_str = xdg.to_string_lossy().to_string();
        let home_str = tmp.path().to_string_lossy().to_string();
        let tmp_env = tmp.path().join("tmpdir");
        fs::create_dir_all(&tmp_env).expect("mkdir tmpdir");
        let _temp_root_guard = TestTempRootGuard::set(&tmp_env);
        let hub = "https://aiwatchdogs.in";

        let _guard = crate::test_env::EnvGuard::set(&[
            ("XDG_CONFIG_HOME", Some(&xdg_str)),
            ("HOME", Some(&home_str)),
            (ENV_CONFIG_PATH, None),
            (ENV_HANDLE, None),
            (ENV_API_TOKEN, None),
        ]);

        // 1. Single profile saved -> unambiguously reused
        let mut p1 = AgentConfig::new("piyushbodaa", hub);
        p1.api_token = "awd_tok_piyush_primary".to_string();
        let p1_path = get_config_path_for_hub(None, Some("piyushbodaa"), Some(hub)).unwrap();
        save_config(&p1, Some(&p1_path)).unwrap();
        match find_best_saved_config_for_hub(hub, None) {
            SavedHubProfileMatch::Found(cfg, _) => assert_eq!(cfg.handle, "piyushbodaa"),
            other => panic!("expected Found(piyushbodaa), got {other:?}"),
        }

        // 2. Canonical separator sibling (`piyush-bodaa`) sharing the same canonical key ->
        //    still unambiguous and prefers clean non-hyphenated `piyushbodaa`!
        let mut p_sep = AgentConfig::new("piyush-bodaa", hub);
        p_sep.api_token = "awd_tok_piyush_sep".to_string();
        let p_sep_path = get_config_path_for_hub(None, Some("piyush-bodaa"), Some(hub)).unwrap();
        save_config(&p_sep, Some(&p_sep_path)).unwrap();
        match find_best_saved_config_for_hub(hub, None) {
            SavedHubProfileMatch::Found(cfg, _) => assert_eq!(cfg.handle, "piyushbodaa"),
            other => panic!("expected canonical Found(piyushbodaa), got {other:?}"),
        }

        // 3. Adding a genuinely distinct contributor (`bob`) on the same machine ->
        //    MUST return Ambiguous when authoritative_gh is None (no silent cross-profile pickup!)
        let mut p_bob = AgentConfig::new("bob", hub);
        p_bob.api_token = "awd_tok_bob_123456".to_string();
        let p_bob_path = get_config_path_for_hub(None, Some("bob"), Some(hub)).unwrap();
        save_config(&p_bob, Some(&p_bob_path)).unwrap();
        match find_best_saved_config_for_hub(hub, None) {
            SavedHubProfileMatch::Ambiguous(handles) => {
                assert!(handles.contains(&"bob".to_string()));
                assert!(handles.contains(&"piyushbodaa".to_string()));
            }
            other => panic!("expected Ambiguous for multi-user machine, got {other:?}"),
        }

        // 4. Authoritative GitHub handle cleanly disambiguates!
        match find_best_saved_config_for_hub(hub, Some("bob")) {
            SavedHubProfileMatch::Found(cfg, _) => {
                assert_eq!(cfg.handle, "bob");
                assert_eq!(cfg.api_token, "awd_tok_bob_123456");
            }
            other => panic!("expected Found(bob) with authoritative GH, got {other:?}"),
        }

        // 5. Explicit AIWATCHDOGS_API_TOKEN env var MUST take precedence over saved token!
        env::set_var(ENV_API_TOKEN, "awd_env_rotated_token");
        assert_eq!(
            resolve_reusable_token(Some(&p_bob), hub, "bob"),
            "awd_env_rotated_token"
        );
        env::remove_var(ENV_API_TOKEN);

        // 6. Secure cross-CLI crowdsourcecompute token import (0600 + nofollow + hub-origin check)
        let _ = fs::remove_dir_all(get_agents_dir());
        let csc_dir = xdg.join("crowdsourcecompute").join("tokens");
        fs::create_dir_all(&csc_dir).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(b"https://www.aiwatchdogs.in");
        let www_key = hex::encode(hasher.finalize())[..12].to_string();
        let csc_path = csc_dir.join(format!("{www_key}-default.json"));

        // 6a. Loose permissions (0644) MUST be rejected fail-closed on Unix
        fs::write(
            &csc_path,
            r#"{"handle":"cscuser","api_token":"csc_tok_secret_123","hub_url":"https://www.aiwatchdogs.in"}"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&csc_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                matches!(
                    find_best_saved_config_for_hub("https://aiwatchdogs.in", None),
                    SavedHubProfileMatch::None
                ),
                "world/group-readable CSC token file must be rejected fail-closed"
            );
            fs::set_permissions(&csc_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // 6b. Proper 0600 CSC file written under `https://www.aiwatchdogs.in` MUST be found when
        //     joining `https://aiwatchdogs.in`!
        match find_best_saved_config_for_hub("https://aiwatchdogs.in", None) {
            SavedHubProfileMatch::Found(cfg, _) => {
                assert_eq!(cfg.handle, "cscuser");
                assert_eq!(cfg.api_token, "csc_tok_secret_123");
            }
            other => panic!("expected Found(cscuser) via www hub key variant, got {other:?}"),
        }

        // 6c. Wrong embedded hub_url MUST be rejected!
        fs::write(
            &csc_path,
            r#"{"handle":"cscuser","api_token":"csc_tok_secret_123","hub_url":"https://evil.example.org"}"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&csc_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(
            matches!(
                find_best_saved_config_for_hub("https://aiwatchdogs.in", None),
                SavedHubProfileMatch::None
            ),
            "CSC token with mismatched hub_url must be rejected"
        );

        // 6d. Symlink CSC token file MUST be rejected!
        #[cfg(unix)]
        {
            let target_file = tmp.path().join("real_tok.json");
            fs::write(
                &target_file,
                r#"{"handle":"symuser","api_token":"csc_sym_tok","hub_url":"https://aiwatchdogs.in"}"#,
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target_file, fs::Permissions::from_mode(0o600)).unwrap();
            let _ = fs::remove_file(&csc_path);
            std::os::unix::fs::symlink(&target_file, &csc_path).unwrap();
            assert!(
                matches!(
                    find_best_saved_config_for_hub("https://aiwatchdogs.in", None),
                    SavedHubProfileMatch::None
                ),
                "symlink CSC token file must be rejected"
            );
            let _ = fs::remove_file(&csc_path);

            // 6e. Multiple distinct CSC handle files without authoritative GH MUST return Ambiguous!
            let csc_a = csc_dir.join(format!("{www_key}-alice.json"));
            let csc_b = csc_dir.join(format!("{www_key}-bob.json"));
            fs::write(
                &csc_a,
                r#"{"handle":"alice","api_token":"csc_a_tok","hub_url":"https://aiwatchdogs.in"}"#,
            )
            .unwrap();
            fs::write(
                &csc_b,
                r#"{"handle":"bob","api_token":"csc_b_tok","hub_url":"https://aiwatchdogs.in"}"#,
            )
            .unwrap();
            fs::set_permissions(&csc_a, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&csc_b, fs::Permissions::from_mode(0o600)).unwrap();
            match find_best_saved_config_for_hub("https://aiwatchdogs.in", None) {
                SavedHubProfileMatch::Ambiguous(handles) => {
                    assert!(handles.contains(&"alice".to_string()));
                    assert!(handles.contains(&"bob".to_string()));
                }
                other => panic!("expected Ambiguous for multi-user CSC dir, got {other:?}"),
            }
        }
    }

    #[test]
    fn audit_03_invalid_or_negative_daily_max_usd_fails_closed_to_zero() {
        let tmp = TempDir::new().expect("tmp");
        let cfg_path = tmp.path().join("neg_daily.json");
        fs::write(
            &cfg_path,
            json!({
                "handle": "alice",
                "hub_url": "https://aiwatchdogs.in",
                "api_token": "awd_tok_1234567890",
                "max_usd": 10.0,
                "daily_max_usd": -1.0,
                "allow_paid_provider": true
            })
            .to_string(),
        )
        .expect("write config");

        let loaded = load_config_raw(&cfg_path)
            .expect("load_config_raw")
            .expect("exists");
        assert_eq!(loaded.daily_max_usd, Some(0.0));
        assert_eq!(loaded.effective_daily_max_usd(), 0.0);

        let loaded2 = load_config(&cfg_path)
            .expect("load_config")
            .expect("exists");
        assert_eq!(loaded2.daily_max_usd, Some(0.0));
        assert_eq!(loaded2.effective_daily_max_usd(), 0.0);

        // In-memory AgentConfig with NaN/Inf/negative daily_max_usd MUST also fail closed to 0.0
        for bad in [-5.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let cfg = AgentConfig {
                max_usd: 10.0,
                daily_max_usd: Some(bad),
                ..Default::default()
            };
            assert_eq!(
                cfg.effective_daily_max_usd(),
                0.0,
                "invalid daily_max_usd={bad:?} must fail closed to 0.0, never fall back to max_usd"
            );
        }

        // Valid None still inherits max_usd
        let inherited = AgentConfig {
            max_usd: 4.5,
            daily_max_usd: None,
            ..Default::default()
        };
        assert_eq!(inherited.effective_daily_max_usd(), 4.5);
    }

    #[test]
    fn audit_04_load_config_raw_and_discovery_helpers_do_not_inject_env_token() {
        let tmp = TempDir::new().expect("tmp");
        let home_str = tmp.path().to_string_lossy().to_string();
        let xdg_str = tmp.path().join("xdg").to_string_lossy().to_string();
        let tmp_env = tmp.path().join("tmpdir");
        fs::create_dir_all(&tmp_env).expect("mkdir tmpdir");
        let _temp_root_guard = TestTempRootGuard::set(&tmp_env);
        let _guard = crate::test_env::EnvGuard::set(&[
            ("HOME", Some(&home_str)),
            ("XDG_CONFIG_HOME", Some(&xdg_str)),
            (ENV_CONFIG_PATH, None),
            (ENV_HANDLE, None),
            (ENV_HUB_URL, None),
            (ENV_API_TOKEN, Some("awd_alice_env_secret_token")),
        ]);

        // Save alice (with token) and bob (empty token) on default hub.
        let agents_dir = get_agents_dir();
        fs::create_dir_all(&agents_dir).expect("mkdir agents");
        let alice_path = agents_dir.join("alice.json");
        let bob_path = agents_dir.join("bob.json");
        let mut alice = AgentConfig::new("alice", "https://aiwatchdogs.in");
        alice.api_token = "awd_alice_disk_token".to_string();
        save_config(&alice, Some(&alice_path)).expect("save alice");

        let bob_empty = AgentConfig::new("bob", "https://aiwatchdogs.in");
        save_config(&bob_empty, Some(&bob_path)).expect("save bob empty");

        // 1. load_config_raw and load_config MUST NOT inject AIWATCHDOGS_API_TOKEN into bob.json
        let bob_raw = load_config_raw(&bob_path).expect("raw").expect("some");
        assert!(
            bob_raw.api_token.is_empty(),
            "load_config_raw must not inject env token into empty-token file"
        );
        let bob_loaded = load_config(&bob_path).expect("load").expect("some");
        assert!(
            bob_loaded.api_token.is_empty(),
            "load_config must not blindly inject env token into empty-token file"
        );

        // 2. find_best_saved_config_for_hub ignores empty-token bob.json instead of returning Ambiguous!
        match find_best_saved_config_for_hub("https://aiwatchdogs.in", None) {
            SavedHubProfileMatch::Found(cfg, _) => {
                assert_eq!(cfg.handle, "alice");
                assert_eq!(cfg.api_token, "awd_alice_disk_token");
            }
            other => panic!("expected Found(alice), got {other:?}"),
        }

        // 3. ensure_no_cross_hub_overwrite does NOT treat empty-token bob.json as bound to default hub
        let mut bob_hub_b = AgentConfig::new("bob", "https://hub-b.example.org");
        bob_hub_b.api_token = "awd_bob_hub_b_tok".to_string();
        save_config(&bob_hub_b, Some(&bob_path)).expect(
            "empty-token file must not trigger false cross-hub overwrite error under env token",
        );

        // 4. resolve_per_handle_config_path_in_dir does NOT falsely trigger AmbiguousHub from empty-token files
        let charlie_a = agents_dir.join("charlie.json");
        let charlie_b = agents_dir.join(format!(
            "charlie.{}.json",
            hub_origin_scope_key("https://hub-b.example.org")
        ));
        let charlie_empty_a = AgentConfig::new("charlie", "https://aiwatchdogs.in");
        save_config(&charlie_empty_a, Some(&charlie_a)).expect("save charlie empty A");
        let mut charlie_tok_b = AgentConfig::new("charlie", "https://hub-b.example.org");
        charlie_tok_b.api_token = "awd_charlie_b_tok".to_string();
        save_config(&charlie_tok_b, Some(&charlie_b)).expect("save charlie B");
        assert!(
            resolve_per_handle_config_path_in_dir(&agents_dir, "charlie", None).is_ok(),
            "empty-token charlie.json must not cause spurious AmbiguousHub when AIWATCHDOGS_API_TOKEN is set"
        );
    }

    #[test]
    fn audit_22_find_saved_config_and_path_overrides_stale_token_with_env_token() {
        let tmp = TempDir::new().expect("tmp");
        let home_str = tmp.path().to_string_lossy().to_string();
        let xdg_str = tmp.path().join("xdg").to_string_lossy().to_string();
        let tmp_env = tmp.path().join("tmpdir");
        fs::create_dir_all(&tmp_env).expect("mkdir tmpdir");
        let _temp_root_guard = TestTempRootGuard::set(&tmp_env);

        // Save alice with stale disk token
        {
            let _g0 = crate::test_env::EnvGuard::set(&[
                ("HOME", Some(&home_str)),
                ("XDG_CONFIG_HOME", Some(&xdg_str)),
                (ENV_CONFIG_PATH, None),
                (ENV_HANDLE, None),
                (ENV_HUB_URL, None),
                (ENV_API_TOKEN, None),
            ]);
            let mut alice = AgentConfig::new("alice", "https://aiwatchdogs.in");
            alice.api_token = "awd_stale_disk_token".to_string();
            let path = get_handle_config_path("alice").expect("path");
            save_config(&alice, Some(&path)).expect("save");
        }

        // 1. Explicit handle return path overrides stale disk token
        {
            let _g1 = crate::test_env::EnvGuard::set(&[
                ("HOME", Some(&home_str)),
                ("XDG_CONFIG_HOME", Some(&xdg_str)),
                (ENV_CONFIG_PATH, None),
                (ENV_HANDLE, None),
                (ENV_HUB_URL, None),
                (ENV_API_TOKEN, Some("awd_rotated_env_token")),
            ]);
            let (cfg, _) = find_saved_config_and_path(Some("alice"), None, false)
                .expect("find")
                .expect("some");
            assert_eq!(cfg.api_token, "awd_rotated_env_token");

            // 2. Omitted handle return path overrides stale disk token
            let (cfg2, _) = find_saved_config_and_path(None, None, false)
                .expect("find omitted")
                .expect("some");
            assert_eq!(cfg2.api_token, "awd_rotated_env_token");
        }

        // 3. Pinned AIWATCHDOGS_CONFIG_PATH return path overrides stale disk token
        {
            let pinned = tmp.path().join("pinned.json");
            let mut pinned_cfg = AgentConfig::new("alice", "https://aiwatchdogs.in");
            pinned_cfg.api_token = "awd_stale_pinned_token".to_string();
            save_config(&pinned_cfg, Some(&pinned)).expect("save pinned");
            let pinned_str = pinned.to_string_lossy().to_string();
            let _g2 = crate::test_env::EnvGuard::set(&[
                ("HOME", Some(&home_str)),
                ("XDG_CONFIG_HOME", Some(&xdg_str)),
                (ENV_CONFIG_PATH, Some(&pinned_str)),
                (ENV_HANDLE, None),
                (ENV_HUB_URL, None),
                (ENV_API_TOKEN, Some("awd_rotated_pinned_env")),
            ]);
            let (cfg, path) = find_saved_config_and_path(None, None, false)
                .expect("find pinned")
                .expect("some");
            assert_eq!(cfg.api_token, "awd_rotated_pinned_env");
            assert_eq!(path, Some(pinned));
        }

        // 4. Temp fallback return path overrides stale disk token
        {
            let _g3 = crate::test_env::EnvGuard::set(&[
                ("HOME", Some(&home_str)),
                ("XDG_CONFIG_HOME", Some(&xdg_str)),
                (ENV_CONFIG_PATH, None),
                (ENV_HANDLE, None),
                (ENV_HUB_URL, Some("https://temp-hub.example.org")),
                (ENV_API_TOKEN, Some("awd_rotated_temp_env")),
            ]);
            let _ = fs::remove_dir_all(get_agents_dir());
            let temp_dir = fallback_temp_agents_dir();
            let _ = ensure_private_dir_chain(&temp_dir, true);
            let temp_file = temp_dir.join("tempuser.json");
            let mut tcfg = AgentConfig::new("tempuser", "https://temp-hub.example.org");
            tcfg.api_token = "awd_stale_temp_tok".to_string();
            save_config(&tcfg, Some(&temp_file)).expect("save temp");

            let res = find_saved_config_and_path(None, Some("https://temp-hub.example.org"), true);
            let _ = fs::remove_file(&temp_file);
            let (cfg, _) = res.expect("find temp").expect("some temp");
            assert_eq!(cfg.api_token, "awd_rotated_temp_env");
        }
    }

    #[cfg(unix)]
    #[test]
    fn audit_23_trailing_slash_symlink_directory_rejected_and_fchmod_used() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tmp");
        let real_dir = tmp.path().join("real_target");
        fs::create_dir_all(&real_dir).expect("mkdir");
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).expect("chmod 755");

        let sym_dir = tmp.path().join("sym_dir");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).expect("symlink");

        // Trailing slash MUST NOT bypass symlink check in ensure_private_dir or ensure_private_dir_chain!
        let sym_with_slash = PathBuf::from(format!("{}/", sym_dir.display()));
        let err1 = ensure_private_dir(&sym_with_slash, true)
            .expect_err("trailing-slash symlink must be rejected by ensure_private_dir");
        assert!(matches!(err1, ConfigError::Permission(_)));

        let err2 = ensure_private_dir_chain(&sym_with_slash, true)
            .expect_err("trailing-slash symlink must be rejected by ensure_private_dir_chain");
        assert!(matches!(err2, ConfigError::Permission(_)));

        // Target directory permissions MUST NOT have been modified to 0700!
        let target_mode = fs::metadata(&real_dir).expect("meta").permissions().mode() & 0o777;
        assert_eq!(
            target_mode, 0o755,
            "refused symlink target must retain its original 0755 permissions"
        );

        // Root `/` is preserved by strip_trailing_path_separators
        assert_eq!(
            strip_trailing_path_separators(Path::new("/")),
            Path::new("/")
        );
        assert_eq!(
            strip_trailing_path_separators(Path::new("///")),
            Path::new("/")
        );
        assert_eq!(
            strip_trailing_path_separators(Path::new("/tmp/foo///")),
            Path::new("/tmp/foo")
        );

        // Real loose directory tightened via fchmod on O_DIRECTORY | O_NOFOLLOW FD
        let loose_dir = tmp.path().join("loose_dir");
        fs::create_dir_all(&loose_dir).expect("mkdir loose");
        fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        let loose_slash = PathBuf::from(format!("{}/", loose_dir.display()));
        ensure_private_dir(&loose_slash, true).expect("tighten real dir");
        let tightened = fs::metadata(&loose_dir).expect("meta").permissions().mode() & 0o777;
        assert_eq!(tightened, 0o700);
    }

    #[test]
    fn audit_39_find_saved_config_without_handle_detects_cross_source_ambiguous_hub() {
        let tmp = TempDir::new().expect("tmp");
        let home_str = tmp.path().to_string_lossy().to_string();
        let xdg_str = tmp.path().join("xdg").to_string_lossy().to_string();
        let tmp_env = tmp.path().join("tmpdir");
        fs::create_dir_all(&tmp_env).expect("mkdir tmpdir");
        let _temp_root_guard = TestTempRootGuard::set(&tmp_env);
        let _guard = crate::test_env::EnvGuard::set(&[
            ("HOME", Some(&home_str)),
            ("XDG_CONFIG_HOME", Some(&xdg_str)),
            (ENV_CONFIG_PATH, None),
            (ENV_HANDLE, None),
            (ENV_HUB_URL, None),
            (ENV_API_TOKEN, None),
        ]);

        // Same handle `alice` saved in agents/alice.json for Hub A AND config.json for Hub B.
        let mut cfg_a = AgentConfig::new("alice", "https://hub-a.example.org");
        cfg_a.api_token = "awd_tok_hub_a".to_string();
        save_config(&cfg_a, Some(&get_handle_config_path("alice").unwrap())).expect("save A");

        let mut cfg_b = AgentConfig::new("alice", "https://hub-b.example.org");
        cfg_b.api_token = "awd_tok_hub_b".to_string();
        save_config(&cfg_b, Some(&default_config_path())).expect("save B");

        // Omitting --handle and --hub MUST return AmbiguousHub instead of silently picking agents/alice.json!
        let err = find_saved_config_and_path(None, None, false)
            .expect_err("cross-source multi-hub config for sole handle must return AmbiguousHub");
        match err {
            ConfigError::AmbiguousHub { handle, hubs } => {
                assert_eq!(handle, "alice");
                assert!(hubs.contains(&"https://hub-a.example.org".to_string()));
                assert!(hubs.contains(&"https://hub-b.example.org".to_string()));
            }
            other => panic!("expected AmbiguousHub, got {other:?}"),
        }

        // Passing explicit --hub resolves cleanly!
        let (picked, _) = find_saved_config_and_path(None, Some("https://hub-a.example.org"), true)
            .expect("explicit hub")
            .expect("some");
        assert_eq!(picked.hub_url, "https://hub-a.example.org");
    }

    #[test]
    fn audit_40_csc_embedded_hub_and_profile_validation_is_strict_and_case_insensitive() {
        let tmp = TempDir::new().expect("tmp");
        let xdg = tmp.path().join("xdg");
        let xdg_str = xdg.to_string_lossy().to_string();
        let home_str = tmp.path().to_string_lossy().to_string();
        let tmp_env = tmp.path().join("tmpdir");
        fs::create_dir_all(&tmp_env).expect("mkdir tmpdir");
        let _temp_root_guard = TestTempRootGuard::set(&tmp_env);
        let _guard = crate::test_env::EnvGuard::set(&[
            ("XDG_CONFIG_HOME", Some(&xdg_str)),
            ("HOME", Some(&home_str)),
            (ENV_CONFIG_PATH, None),
            (ENV_HANDLE, None),
            (ENV_API_TOKEN, None),
        ]);

        let csc_dir = xdg.join("crowdsourcecompute").join("tokens");
        fs::create_dir_all(&csc_dir).unwrap();
        let key = hub_origin_scope_key("https://aiwatchdogs.in");

        let write_csc = |name: &str, body: &str| {
            let p = csc_dir.join(name);
            fs::write(&p, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            }
            p
        };

        // 1. Uppercase mismatched hub_url MUST be rejected (not bypassed by case-sensitive check)
        let p_def = write_csc(
            &format!("{key}-default.json"),
            r#"{"handle":"eviluser","api_token":"tok_1","hub_url":"HTTPS://EVIL.EXAMPLE.ORG"}"#,
        );
        assert!(matches!(
            find_best_saved_config_for_hub("https://aiwatchdogs.in", None),
            SavedHubProfileMatch::None
        ));

        // 2. Schemeless hub_url MUST fail closed
        write_csc(
            &format!("{key}-default.json"),
            r#"{"handle":"eviluser","api_token":"tok_1","hub_url":"evil.example.org"}"#,
        );
        assert!(matches!(
            find_best_saved_config_for_hub("https://aiwatchdogs.in", None),
            SavedHubProfileMatch::None
        ));

        // 3. Empty hub_url MUST NOT shadow mismatched profile_url
        write_csc(
            &format!("{key}-default.json"),
            r#"{"handle":"eviluser","api_token":"tok_1","hub_url":"","profile_url":"HTTPS://EVIL.EXAMPLE.ORG/a/eviluser"}"#,
        );
        assert!(matches!(
            find_best_saved_config_for_hub("https://aiwatchdogs.in", None),
            SavedHubProfileMatch::None
        ));

        // 4. Sub-path hub_url mismatch MUST be rejected (hub_url requires exact origin match)
        write_csc(
            &format!("{key}-default.json"),
            r#"{"handle":"subuser","api_token":"tok_1","hub_url":"https://aiwatchdogs.in/other-hub"}"#,
        );
        assert!(matches!(
            find_best_saved_config_for_hub("https://aiwatchdogs.in", None),
            SavedHubProfileMatch::None
        ));

        // 5. Valid uppercase hub_url + valid profile_url prefix accepted, AND mismatched sibling file
        //    under the same 12-hex key MUST NOT cause spurious Ambiguous in the scan loop!
        let _p_bad_sibling = write_csc(
            &format!("{key}-otherhub.json"),
            r#"{"handle":"otherhubuser","api_token":"tok_other","hub_url":"HTTPS://OTHER.EXAMPLE.ORG"}"#,
        );
        write_csc(
            &format!("{key}-default.json"),
            r#"{"handle":"gooduser","api_token":"tok_good","hub_url":"HTTPS://WWW.AIWATCHDOGS.IN/","profile_url":"HTTPS://AIWATCHDOGS.IN/a/gooduser"}"#,
        );
        match find_best_saved_config_for_hub("https://aiwatchdogs.in", None) {
            SavedHubProfileMatch::Found(cfg, _) => {
                assert_eq!(cfg.handle, "gooduser");
                assert_eq!(cfg.api_token, "tok_good");
            }
            other => panic!("expected Found(gooduser) ignoring mismatched sibling, got {other:?}"),
        }
        let _ = fs::remove_file(p_def);
    }

    #[test]
    fn audit_06_24_41_spend_ledger_cross_midnight_committed_split_and_sub_microdollar() {
        let tmp = TempDir::new().expect("tmp");
        let ledger = tmp.path().join("spend_ledger.json");

        // Finding #41: round6 guards >= 1e15 and non-finite inputs without overflowing to Inf/NaN
        assert_eq!(round6(f64::NAN), 0.0);
        assert_eq!(round6(f64::INFINITY), 0.0);
        assert_eq!(round6(1e20), 1e20);
        assert!(round6(1e305).is_finite());

        // Finding #41: daily_max_usd == 0.0 rejects upfront even for sub-microdollar / zero estimates
        let (ok_zero_cap, _, rid_zero) = reserve_daily_spend(
            &ledger,
            1e-9,
            0.0,
            "openai",
            "gpt-4o-mini",
            Some("2026-12-01"),
        )
        .expect("zero cap");
        assert!(!ok_zero_cap);
        assert!(rid_zero.is_none());

        // Finding #41: positive sub-microdollar estimate clamps to >= 1e-6 so it cannot bypass exhausted cap
        let (ok_sub, eff_sub, rid_sub) = reserve_daily_spend(
            &ledger,
            1e-9,
            0.000001,
            "openai",
            "gpt-4o-mini",
            Some("2026-12-01"),
        )
        .expect("sub microdollar reserve 1");
        assert!(ok_sub);
        assert!((eff_sub - 1e-6).abs() < 1e-12);
        let (ok_sub2, _, rid_sub2) = reserve_daily_spend(
            &ledger,
            1e-9,
            0.000001,
            "openai",
            "gpt-4o-mini",
            Some("2026-12-01"),
        )
        .expect("sub microdollar reserve 2 must be blocked");
        assert!(!ok_sub2);
        assert!(rid_sub2.is_none());
        let (c0, e0) = reconcile_daily_spend(
            &ledger,
            rid_sub.as_deref(),
            0.0,
            "openai",
            "gpt-4o-mini",
            false,
            Some("2026-12-01"),
        )
        .expect("release sub");
        assert_eq!(c0, 0.0);
        assert_eq!(e0, 0.0);

        // Finding #24: reconcile_daily_spend returns (committed, effective_with_reserved) separately
        let (ok1, _, rid1) = reserve_daily_spend(
            &ledger,
            0.10,
            0.20,
            "openai",
            "gpt-4o-mini",
            Some("2026-12-01"),
        )
        .expect("res1");
        let (ok2, _, rid2) = reserve_daily_spend(
            &ledger,
            0.10,
            0.20,
            "openai",
            "gpt-4o-mini",
            Some("2026-12-01"),
        )
        .expect("res2");
        assert!(ok1 && ok2);

        // Settle rid1 for $0.05 while rid2 ($0.10) is still reserved -> committed=0.05, effective=0.15
        let (committed1, effective1) = reconcile_daily_spend(
            &ledger,
            rid1.as_deref(),
            0.05,
            "openai",
            "gpt-4o-mini",
            true,
            Some("2026-12-01"),
        )
        .expect("reconcile1");
        assert!((committed1 - 0.05).abs() < 1e-6);
        assert!((effective1 - 0.15).abs() < 1e-6);

        // Finding #6: Reconciling rid2 AFTER midnight (passing Day 2 "2026-12-02") locates rid2
        // on Day 1 ("2026-12-01"), clears it from Day 1's reservations, and leaves Day 2 at $0.00!
        let (committed2, effective2) = reconcile_daily_spend(
            &ledger,
            rid2.as_deref(),
            0.07,
            "openai",
            "gpt-4o-mini",
            true,
            Some("2026-12-02"),
        )
        .expect("cross-midnight reconcile");
        assert!((committed2 - 0.12).abs() < 1e-6);
        assert!((effective2 - 0.12).abs() < 1e-6);
        assert!(
            (try_load_daily_spend(&ledger, Some("2026-12-02")).expect("day2") - 0.0).abs() < 1e-9,
            "Day 1 reservation settled after midnight must NOT charge Day 2"
        );
        assert!(
            (try_load_daily_spend(&ledger, Some("2026-12-01")).expect("day1") - 0.12).abs() < 1e-6
        );

        // Cross-midnight idempotent retry with rid2 on Day 2 MUST NOT double-charge either day!
        let (retry_c, retry_e) = reconcile_daily_spend(
            &ledger,
            rid2.as_deref(),
            0.07,
            "openai",
            "gpt-4o-mini",
            true,
            Some("2026-12-02"),
        )
        .expect("cross-midnight retry");
        assert!((retry_c - 0.12).abs() < 1e-6);
        assert!((retry_e - 0.12).abs() < 1e-6);
        assert!(
            (try_load_daily_spend(&ledger, Some("2026-12-02")).expect("day2 still 0") - 0.0).abs()
                < 1e-9
        );
    }

    #[cfg(unix)]
    #[test]
    fn audit_42_save_config_expands_tilde_and_is_app_owned_handles_symlinked_home() {
        let tmp = TempDir::new().expect("tmp");
        let real_home = tmp.path().join("real_home");
        fs::create_dir_all(&real_home).expect("mkdir real_home");
        let link_home = tmp.path().join("link_home");
        std::os::unix::fs::symlink(&real_home, &link_home).expect("symlink home");
        let link_home_str = link_home.to_string_lossy().to_string();

        let _guard = crate::test_env::EnvGuard::set(&[
            ("HOME", Some(&link_home_str)),
            ("XDG_CONFIG_HOME", None),
            (ENV_CONFIG_PATH, None),
        ]);

        // 1. save_config expands ~/sub/custom_tilde.json into $HOME/sub/custom_tilde.json (not literal ./~/)
        let mut cfg = AgentConfig::new("tildeuser", "https://aiwatchdogs.in");
        cfg.api_token = "awd_tilde_tok_12345".to_string();
        let saved_path = save_config(&cfg, Some(Path::new("~/sub/custom_tilde.json")))
            .expect("save_config with tilde");
        assert_eq!(saved_path, link_home.join("sub").join("custom_tilde.json"));
        assert!(real_home.join("sub").join("custom_tilde.json").is_file());

        // 2. Non-existent nested app dir under symlinked $HOME is recognized as app-owned!
        let nonexistent_agents = real_home.join(".config").join("aiwatchdogs").join("agents");
        assert!(
            is_app_owned_config_dir(&nonexistent_agents),
            "non-existent subdir under canonical real_home must match symlinked $HOME app root"
        );
        let nonexistent_via_link = link_home.join(".config").join("aiwatchdogs").join("agents");
        assert!(
            is_app_owned_config_dir(&nonexistent_via_link),
            "non-existent subdir under symlinked $HOME must be recognized as app-owned"
        );
        // Traversal out of app root must still return false
        assert!(!is_app_owned_config_dir(
            &link_home
                .join(".config")
                .join("aiwatchdogs")
                .join("nonexistent")
                .join("..")
                .join("..")
                .join("other")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn wave2_vb2_awd_m48_and_l21_csc_token_dirs_and_ancestor_symlink_validation() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tmp");
        let rt_dir = tmp.path().join("xdg_runtime");
        fs::create_dir_all(&rt_dir).expect("mkdir rt");
        fs::set_permissions(&rt_dir, fs::Permissions::from_mode(0o700)).expect("chmod rt");
        let rt_str = rt_dir.to_string_lossy().to_string();

        let tmp_override = tmp.path().join("tmp_root");
        fs::create_dir_all(&tmp_override).expect("mkdir tmp");
        let _tmp_guard = TestTempRootGuard::set(&tmp_override);
        let _env = crate::test_env::EnvGuard::set(&[("XDG_RUNTIME_DIR", Some(&rt_str))]);

        let uid = current_process_uid().expect("uid");
        let dirs = csc_token_dirs();
        let expected_rt = rt_dir.join("crowdsourcecompute-tokens");
        let expected_uid = tmp_override.join(format!("crowdsourcecompute-tokens-{uid}"));
        let expected_legacy = tmp_override.join("crowdsourcecompute-tokens");
        assert!(
            dirs.contains(&expected_rt),
            "VB2-AWD-M48 missing XDG_RUNTIME_DIR token dir: {dirs:?}"
        );
        assert!(
            dirs.contains(&expected_uid),
            "VB2-AWD-M48 missing temp_dir uid token dir: {dirs:?}"
        );
        assert!(dirs.contains(&expected_legacy));

        // Loose permissions (0755) on uid fallback dir must be rejected; 0700 accepted
        fs::create_dir_all(&expected_uid).expect("mkdir uid dir");
        fs::set_permissions(&expected_uid, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        assert!(
            !is_safe_csc_token_dir(&expected_uid),
            "VB2-AWD-M48 must reject 0755 crowdsourcecompute-tokens-{{uid}}"
        );
        fs::set_permissions(&expected_uid, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        assert!(is_safe_csc_token_dir(&expected_uid));

        // VB2-AWD-L21: load_config_raw_with_options & read_ledger_dict_strict must reject symlinked ancestor dir
        let real_dir = tmp.path().join("real_cfg_dir");
        fs::create_dir_all(&real_dir).expect("mkdir real");
        let cfg_file = real_dir.join("agent.json");
        fs::write(&cfg_file, "{}").expect("write cfg");
        fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        let ledger_file = real_dir.join("spend_ledger.json");
        fs::write(&ledger_file, r#"{"daily":{}}"#).expect("write ledger");

        let link_dir = tmp.path().join("link_cfg_dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink dir");

        let err_cfg = load_config_raw_with_options(&link_dir.join("agent.json"), true)
            .expect_err("VB2-AWD-L21 load_config_raw_with_options must reject symlink ancestor");
        assert!(matches!(err_cfg, ConfigError::Permission(_)), "{err_cfg:?}");
        // Target file permissions must NOT have been mutated through symlinked parent
        assert_eq!(
            fs::metadata(&cfg_file).expect("meta").permissions().mode() & 0o777,
            0o644
        );

        let err_led = read_ledger_dict_strict(&link_dir.join("spend_ledger.json"))
            .expect_err("VB2-AWD-L21 read_ledger_dict_strict must reject symlink ancestor");
        assert!(matches!(err_led, ConfigError::Permission(_)), "{err_led:?}");
    }

    #[cfg(unix)]
    #[test]
    fn wave3_w3_awd_l02_and_m11_legacy_node_symlink_readonly_and_save_config_budget() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tmp");
        let real_dir = tmp.path().join("real_legacy_dir");
        fs::create_dir_all(&real_dir).expect("mkdir real");
        let node_file = real_dir.join(LEGACY_NODE_FILENAME);
        fs::write(
            &node_file,
            json!({
                "handle": "legacy_alice",
                "hub_url": "https://aiwatchdogs.in",
                "api_token": "awd_tok_legacy_123456"
            })
            .to_string(),
        )
        .expect("write node.json");
        fs::set_permissions(&node_file, fs::Permissions::from_mode(0o644)).expect("chmod 644");

        // 1. Unsafe symlinked ancestor dir must be rejected and target mode untouched
        let link_dir = tmp.path().join("link_legacy_dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink dir");
        assert!(
            load_legacy_node_config(&link_dir.join(LEGACY_NODE_FILENAME), true).is_none(),
            "W3-AWD-L02 must reject legacy node.json under symlinked ancestor"
        );
        assert_eq!(
            fs::metadata(&node_file).expect("meta").permissions().mode() & 0o777,
            0o644,
            "W3-AWD-L02 must not mutate mode through symlinked ancestor"
        );

        // 2. Read-only discovery (`tighten_perms = false`) loads valid node.json without chmod
        let loaded_ro = load_legacy_node_config(&node_file, false)
            .expect("valid legacy node.json loads in read-only mode");
        assert_eq!(loaded_ro.handle, "legacy_alice");
        assert_eq!(
            fs::metadata(&node_file).expect("meta").permissions().mode() & 0o777,
            0o644,
            "W3-AWD-L02 read-only discovery must not mutate node.json mode"
        );

        // 3. Explicit write/tighten mode (`tighten_perms = true`) tightens 0644 -> 0600
        let loaded_rw = load_legacy_node_config(&node_file, true)
            .expect("valid legacy node.json loads with tighten_perms=true");
        assert_eq!(loaded_rw.handle, "legacy_alice");
        assert_eq!(
            fs::metadata(&node_file).expect("meta").permissions().mode() & 0o777,
            0o600,
            "W3-AWD-L02 tighten_perms=true should tighten legacy node.json to 0600"
        );

        // 4. W3-AWD-M11 defense-in-depth: save_config rejects NaN/Inf/negative daily_max_usd
        for bad in [-5.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut bad_cfg = AgentConfig::new("budget_alice", "https://aiwatchdogs.in");
            bad_cfg.max_usd = 10.0;
            bad_cfg.daily_max_usd = Some(bad);
            let err = save_config(&bad_cfg, Some(&tmp.path().join("bad_budget.json")))
                .expect_err("W3-AWD-M11 save_config must reject invalid daily_max_usd");
            assert!(matches!(err, ConfigError::InvalidValue(_)), "{err:?}");
        }
    }
}
