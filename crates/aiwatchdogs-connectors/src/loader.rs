//! Lawful dataset loader with fail-closed SHA-256 verification, SSRF-safe remote fetch,
//! atomic `0600` locked disk cache + pinned memory cache, pre-filter / pre-cache PII gate,
//! bounded multi-layer archive decompression, secondary dataset joins, and full provenance.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use fs2::FileExt;
use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use tempfile::Builder as TempfileBuilder;
use url::Url;
use zip::ZipArchive;

use aiwatchdogs_core::models::LoadedDataset;
use aiwatchdogs_core::safety::{
    compute_sha256, scrub_pii_in_value_with_tags, scrub_pii_with_tags, validate_safe_http_url_opts,
    DEPTH_EXCEEDED_TAG,
};

use crate::decompress::{
    decompress_gzip_bounded, inspect_tar_members, is_ignorable_archive_entry,
    read_tar_member_bounded, read_zip_member_bounded, read_zip_member_by_name_bounded,
    select_archive_member, DecompressionBudget, DEFAULT_MAX_COMPRESSION_RATIO,
    DEFAULT_MAX_DECOMPRESSED_BYTES, DEFAULT_MAX_ZIP_MEMBERS,
};
use crate::formats::{
    check_xml_safe, decode_text_bytes, decode_utf16_be, decode_utf16_le, decode_utf8_sig_lossy,
    extract_html_visible_text, extract_pdf_pages_with_extractor, has_pdf_magic,
    infer_format_with_override, inspect_pdf_metadata_and_structures, parse_csv_bytes_with_opts,
    parse_html_bytes, parse_json_bytes_with_opts, parse_jsonl_bytes_with_opts, parse_pdf_bytes,
    parse_xlsx_bytes_with_opts, parse_xlsx_rels, parse_xlsx_shared_strings,
    parse_xlsx_workbook_sheets, pdf_contains_image_or_inline_image_with_cap, read_xlsx_sheet,
    scan_xlsx_xml_containers_for_pii, truncate_chars, PdfPage, DEFAULT_MAX_PARSE_ROWS,
    DEFAULT_MAX_PDF_CHARS, DEFAULT_MAX_PDF_PAGES, DEFAULT_MAX_XLSX_MATERIALIZED_BYTES,
    MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES,
};
use crate::http::{
    fetch_url_with_validator, FetchOptions, DEFAULT_MAX_DOWNLOAD_BYTES,
    DEFAULT_POLITE_INTERVAL_SECS, DEFAULT_TIMEOUT_SECS,
};
use crate::ocds::{
    infer_ocds_jurisdiction, is_http_url, to_float_opt_strict, to_int_opt, val_to_str,
};
use crate::ConnectorError;

/// Default TTL (seconds) for unpinned raw disk cache entries.
pub const DEFAULT_CACHE_TTL_SECONDS: u64 = 3600;
const PINNED_MEM_CACHE_MAX_ENTRIES: usize = 16;
const PINNED_MEM_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const RAW_PII_SCAN_MAX_BYTES: usize = 16 * 1024 * 1024;

static SHA256_PIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{64}$").expect("valid static regex"));
static GZ_SUFFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\.gz(?:$|[?&#])").expect("valid static regex"));
static MS_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*M/S\.?\s+").expect("valid static regex"));
static NON_ALNUM_WS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^A-Z0-9\s]").expect("valid static regex"));
static DEMO_SAMPLE_MARKER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[^A-Za-z0-9_])(?:SAMPLE_DEMO|DEMO_SAMPLE)(?:$|[^A-Za-z0-9_])")
        .expect("valid static regex")
});

const CORPORATE_SUFFIX_STOPWORDS: &[&str] = &[
    "LIMITED",
    "LTD",
    "PRIVATE",
    "PVT",
    "PUBLIC",
    "INDIA",
    "ENTERPRISES",
    "COMPANY",
    "CO",
];

#[derive(Debug, Clone)]
pub(crate) struct CachedArtifact {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub fetched_at: String,
    pub final_url: String,
}

#[derive(Debug, Clone)]
struct MemCacheEntry {
    key: (String, String), // (url, expected_sha256_lower)
    bytes: Arc<Vec<u8>>,
    content_type: String,
    fetched_at: String,
    final_url: String,
}

#[derive(Default)]
struct PinnedMemCache {
    entries: Vec<MemCacheEntry>,
    total_bytes: usize,
}

static PINNED_MEM_CACHE: LazyLock<Mutex<PinnedMemCache>> =
    LazyLock::new(|| Mutex::new(PinnedMemCache::default()));
static RAW_DISK_CACHE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiskCacheMeta {
    url: String,
    #[serde(default)]
    final_url: String,
    #[serde(default)]
    content_type: String,
    sha256: String,
    byte_size: usize,
    #[serde(default)]
    fetched_at: String,
}

/// Options controlling dataset loading, security ceilings, caching, and secondary joins.
#[derive(Debug, Clone)]
pub struct LoadDatasetOptions {
    pub expected_sha256: Option<String>,
    pub secondary_url: Option<String>,
    pub secondary_expected_sha256: Option<String>,
    pub allow_local_files: bool,
    pub allowed_local_dir: Option<PathBuf>,
    pub use_cache: bool,
    pub cache_dir: Option<PathBuf>,
    pub max_download_bytes: usize,
    pub max_decompressed_bytes: usize,
    pub max_compression_ratio: f64,
    pub max_zip_members: usize,
    pub max_parse_rows: usize,
    pub max_pdf_pages: usize,
    pub max_pdf_chars: usize,
    pub timeout_secs: f64,
    pub total_timeout_secs: Option<f64>,
    pub source_url_hint: Option<String>,
    pub secondary_source_url_hint: Option<String>,
    pub context: Map<String, Value>,
    pub file_format: Option<String>,
    pub secondary_file_format: Option<String>,
    pub allow_private_urls: bool,
    pub require_https: bool,
    pub respect_robots: bool,
    pub min_request_interval: Duration,
    pub allow_pdftotext_fallback: Option<bool>,
}

impl Default for LoadDatasetOptions {
    fn default() -> Self {
        Self {
            expected_sha256: None,
            secondary_url: None,
            secondary_expected_sha256: None,
            allow_local_files: false,
            allowed_local_dir: None,
            use_cache: false,
            cache_dir: None,
            max_download_bytes: DEFAULT_MAX_DOWNLOAD_BYTES,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            max_compression_ratio: DEFAULT_MAX_COMPRESSION_RATIO,
            max_zip_members: DEFAULT_MAX_ZIP_MEMBERS,
            max_parse_rows: DEFAULT_MAX_PARSE_ROWS,
            max_pdf_pages: DEFAULT_MAX_PDF_PAGES,
            max_pdf_chars: DEFAULT_MAX_PDF_CHARS,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            total_timeout_secs: None,
            source_url_hint: None,
            secondary_source_url_hint: None,
            context: Map::new(),
            file_format: None,
            secondary_file_format: None,
            allow_private_urls: false,
            require_https: true,
            respect_robots: true,
            min_request_interval: Duration::from_secs_f64(DEFAULT_POLITE_INTERVAL_SECS),
            allow_pdftotext_fallback: None,
        }
    }
}

fn utc_now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn fallback_private_cache_dir() -> PathBuf {
    #[cfg(unix)]
    {
        let scope = match current_process_uid() {
            Some(uid) => uid.to_string(),
            None => format!("pid-{}", std::process::id()),
        };
        std::env::temp_dir().join(format!("aiwatchdogs-cache-{scope}"))
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join(format!("aiwatchdogs-cache-pid-{}", std::process::id()))
    }
}

fn resolve_cache_dir_with_lookup(
    explicit: Option<&Path>,
    get_env: impl Fn(&str) -> Option<String>,
) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Some(env_dir) = get_env("AIWATCHDOGS_CACHE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Some(xdg) = get_env("XDG_CACHE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("aiwatchdogs");
        }
    }
    if let Some(home) = get_env("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".cache").join("aiwatchdogs");
        }
    }
    fallback_private_cache_dir()
}

fn resolve_cache_dir(explicit: Option<&Path>) -> PathBuf {
    resolve_cache_dir_with_lookup(explicit, |k| std::env::var(k).ok())
}

fn cache_disabled_by_env() -> bool {
    std::env::var("AIWATCHDOGS_DISABLE_CACHE").ok().as_deref() == Some("1")
}

fn unlink_quiet(path: &Path) {
    let _ = fs::remove_file(path);
}

#[cfg(unix)]
fn current_process_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    use std::sync::OnceLock;
    static CACHED_UID: OnceLock<Option<u32>> = OnceLock::new();
    *CACHED_UID.get_or_init(|| {
        if let Ok(m) = fs::metadata("/proc/self") {
            return Some(m.uid());
        }
        if let Ok(tmp) = tempfile::NamedTempFile::new() {
            if let Ok(m) = tmp.as_file().metadata() {
                return Some(m.uid());
            }
        }
        std::process::Command::new("id")
            .arg("-u")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                std::str::from_utf8(&o.stdout)
                    .ok()?
                    .trim()
                    .parse::<u32>()
                    .ok()
            })
    })
}

#[cfg(unix)]
fn o_nofollow_flag() -> Option<i32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0100)
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        Some(0o100000)
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        Some(0o400000)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        None
    }
}

/// Strip trailing path separators while preserving root `/` (or Windows drive roots),
/// preventing POSIX `lstat("symlink/")` from dereferencing a directory symlink.
fn strip_trailing_path_separators(path: &Path) -> PathBuf {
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

fn is_allowed_cache_ancestor_symlink(path: &Path, meta: &fs::Metadata) -> bool {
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
        // the symlink itself is owned by current user or root and resolves to a user/root-owned dir.
        if let Some(home) = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
        {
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

fn verify_no_unsafe_cache_ancestor_symlinks(path: &Path) -> bool {
    let clean = strip_trailing_path_separators(path);
    let mut cursor = clean.parent();
    while let Some(anc) = cursor {
        if anc.as_os_str().is_empty()
            || anc == Path::new("/")
            || anc == Path::new(".")
            || anc.parent().is_none()
        {
            break;
        }
        match fs::symlink_metadata(anc) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_allowed_cache_ancestor_symlink(anc, &meta) {
                    return false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
        cursor = anc.parent();
    }
    true
}

fn create_private_cache_dir_0700(path: &Path) -> std::io::Result<()> {
    let clean = strip_trailing_path_separators(path);
    if let Some(parent) = clean.parent() {
        if !parent.as_os_str().is_empty()
            && parent != Path::new("/")
            && parent != Path::new(".")
            && parent.parent().is_some()
        {
            match fs::symlink_metadata(parent) {
                Ok(meta) => {
                    if meta.file_type().is_symlink()
                        && !is_allowed_cache_ancestor_symlink(parent, &meta)
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("Refusing symlink parent directory: {}", parent.display()),
                        ));
                    }
                    if !meta.file_type().is_symlink() && !meta.file_type().is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("Parent path is not a directory: {}", parent.display()),
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    create_private_cache_dir_0700(parent)?;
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
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        match fs::create_dir(&clean) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn ensure_private_cache_dir(cdir: &Path, create: bool) -> bool {
    let clean = strip_trailing_path_separators(cdir);
    if clean.as_os_str().is_empty() || !verify_no_unsafe_cache_ancestor_symlinks(&clean) {
        return false;
    }
    let meta = match fs::symlink_metadata(&clean) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !create || create_private_cache_dir_0700(&clean).is_err() {
                return false;
            }
            let Ok(m) = fs::symlink_metadata(&clean) else {
                return false;
            };
            m
        }
        Err(_) => return false,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let Some(my_uid) = current_process_uid() else {
            return false;
        };
        if meta.uid() != my_uid {
            return false;
        }
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            if !create {
                return false;
            }
            if fs::set_permissions(&clean, fs::Permissions::from_mode(0o700)).is_err() {
                return false;
            }
            let Ok(recheck) = fs::symlink_metadata(&clean) else {
                return false;
            };
            if recheck.file_type().is_symlink()
                || !recheck.file_type().is_dir()
                || recheck.uid() != my_uid
                || recheck.permissions().mode() & 0o077 != 0
            {
                return false;
            }
        }
    }
    true
}

fn lock_cache_dir_file(cdir: &Path) -> Option<File> {
    let lock_path = cdir.join(".cache.lock");
    let pre_meta = match fs::symlink_metadata(&lock_path) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.file_type().is_file() {
                return None;
            }
            Some(m)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return None,
    };
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        if let Some(flag) = o_nofollow_flag() {
            opts.custom_flags(flag);
        }
    }
    let file = opts.open(&lock_path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let my_uid = current_process_uid()?;
        if opened_meta.uid() != my_uid {
            return None;
        }
        if let Some(ref pre) = pre_meta {
            if opened_meta.dev() != pre.dev() || opened_meta.ino() != pre.ino() {
                return None;
            }
        }
    }
    file.lock_exclusive().ok()?;
    Some(file)
}

fn stat_regular_file_size(path: &Path) -> Option<u64> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    Some(meta.len())
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize, allow_empty: bool) -> Option<Vec<u8>> {
    let lmeta = fs::symlink_metadata(path).ok()?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return None;
    }
    if lmeta.len() > max_bytes as u64 {
        return None;
    }
    if !allow_empty && lmeta.len() == 0 {
        return None;
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(flag) = o_nofollow_flag() {
            open_opts.custom_flags(flag);
        }
    }
    let file = open_opts.open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() || opened_meta.len() > max_bytes as u64 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_meta.dev() != lmeta.dev() || opened_meta.ino() != lmeta.ino() {
            return None;
        }
    }
    let mut buf = Vec::with_capacity(opened_meta.len().min(max_bytes as u64) as usize);
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    if !allow_empty && buf.is_empty() {
        return None;
    }
    Some(buf)
}

fn atomic_write_private(
    target: &Path,
    payload: &[u8],
    prefix: &str,
    cdir: &Path,
) -> Result<(), std::io::Error> {
    let mut tmp = TempfileBuilder::new().prefix(prefix).tempfile_in(cdir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(payload)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target).map_err(|e| e.error)?;
    Ok(())
}

// ============================================================================
// Pinned in-memory cache + validated disk cache
// ============================================================================

/// Evict in-process cached raw bytes for `url` (all digests or a specific digest).
pub(crate) fn evict_pinned_mem_cache(url: &str, expected_sha256: Option<&str>) {
    let target_sha = expected_sha256.map(|s| s.to_ascii_lowercase());
    let mut cache = PINNED_MEM_CACHE.lock();
    let mut idx = 0;
    while idx < cache.entries.len() {
        let matches_url = cache.entries[idx].key.0 == url;
        let matches_sha = target_sha
            .as_deref()
            .is_none_or(|t| cache.entries[idx].key.1 == t);
        if matches_url && matches_sha {
            let removed = cache.entries.remove(idx);
            cache.total_bytes = cache.total_bytes.saturating_sub(removed.bytes.len());
        } else {
            idx += 1;
        }
    }
}

pub(crate) fn read_pinned_mem_cache(
    url: &str,
    expected_sha256: Option<&str>,
    max_download_bytes: usize,
) -> Result<Option<CachedArtifact>, ConnectorError> {
    let Some(exp) = expected_sha256 else {
        return Ok(None);
    };
    let key = (url.to_string(), exp.to_ascii_lowercase());
    // Snapshot only the Arc handle + small metadata under the mutex so SHA-256 hashing and
    // payload copying never run while holding `PINNED_MEM_CACHE`.
    let (bytes_arc, content_type, fetched_at, final_url) = {
        let cache = PINNED_MEM_CACHE.lock();
        let Some(entry) = cache.entries.iter().find(|e| e.key == key) else {
            return Ok(None);
        };
        (
            Arc::clone(&entry.bytes),
            entry.content_type.clone(),
            entry.fetched_at.clone(),
            entry.final_url.clone(),
        )
    };

    let observed = compute_sha256(&bytes_arc);
    if observed != key.1 {
        let mut cache = PINNED_MEM_CACHE.lock();
        if let Some(pos) = cache
            .entries
            .iter()
            .position(|e| e.key == key && Arc::ptr_eq(&e.bytes, &bytes_arc))
        {
            let removed = cache.entries.remove(pos);
            cache.total_bytes = cache.total_bytes.saturating_sub(removed.bytes.len());
        }
        return Ok(None);
    }
    // Never evict a valid shared cache entry just because THIS caller passed a smaller cap!
    if bytes_arc.len() > max_download_bytes {
        return Err(ConnectorError::SizeLimitExceeded(format!(
            "Cached artifact {url} size {} bytes exceeds limit of {max_download_bytes} bytes.",
            bytes_arc.len()
        )));
    }
    {
        let mut cache = PINNED_MEM_CACHE.lock();
        if let Some(pos) = cache
            .entries
            .iter()
            .position(|e| e.key == key && Arc::ptr_eq(&e.bytes, &bytes_arc))
        {
            let entry = cache.entries.remove(pos);
            cache.entries.push(entry); // LRU move-to-back
        }
    }
    let out = CachedArtifact {
        bytes: (*bytes_arc).clone(),
        content_type,
        fetched_at,
        final_url,
    };
    Ok(Some(out))
}

pub(crate) fn store_pinned_mem_cache(
    url: &str,
    expected_sha256: Option<&str>,
    raw_bytes: &[u8],
    content_type: &str,
    fetched_at: &str,
    has_pii: bool,
    final_url: &str,
) {
    if has_pii {
        evict_pinned_mem_cache(url, None);
        return;
    }
    let Some(exp) = expected_sha256 else {
        return;
    };
    if raw_bytes.is_empty() || raw_bytes.len() > PINNED_MEM_CACHE_MAX_BYTES / 2 {
        return;
    }
    let key = (url.to_string(), exp.to_ascii_lowercase());
    if compute_sha256(raw_bytes) != key.1 {
        return;
    }
    // Allocate the Arc<Vec<u8>> outside the mutex lock to minimize critical-section duration.
    let bytes_arc = Arc::new(raw_bytes.to_vec());
    let byte_len = bytes_arc.len();
    let entry = MemCacheEntry {
        key: key.clone(),
        bytes: bytes_arc,
        content_type: content_type.to_string(),
        fetched_at: fetched_at.to_string(),
        final_url: if final_url.is_empty() {
            url.to_string()
        } else {
            final_url.to_string()
        },
    };
    let mut cache = PINNED_MEM_CACHE.lock();
    if let Some(pos) = cache.entries.iter().position(|e| e.key == key) {
        let prev = cache.entries.remove(pos);
        cache.total_bytes = cache.total_bytes.saturating_sub(prev.bytes.len());
    }
    while !cache.entries.is_empty()
        && (cache.entries.len() >= PINNED_MEM_CACHE_MAX_ENTRIES
            || cache.total_bytes + byte_len > PINNED_MEM_CACHE_MAX_BYTES)
    {
        let evicted = cache.entries.remove(0);
        cache.total_bytes = cache.total_bytes.saturating_sub(evicted.bytes.len());
    }
    cache.total_bytes += byte_len;
    cache.entries.push(entry);
}

pub(crate) fn read_validated_disk_cache(
    url: &str,
    expected_sha256: Option<&str>,
    max_download_bytes: usize,
    cdir: &Path,
) -> Result<Option<CachedArtifact>, ConnectorError> {
    let url_hash = compute_sha256(url.as_bytes());
    let _mem_guard = RAW_DISK_CACHE_LOCK.lock();
    if !ensure_private_cache_dir(cdir, false) {
        return Ok(None);
    }
    let Some(_file_lock) = lock_cache_dir_file(cdir) else {
        return Ok(None);
    };
    let data_cache = cdir.join(format!("{url_hash}.bin"));
    let meta_cache = cdir.join(format!("{url_hash}.meta.json"));
    if !data_cache.exists() || !meta_cache.exists() {
        return Ok(None);
    }
    let Some(meta_raw) = read_regular_file_bounded(&meta_cache, 65_536, false) else {
        return Ok(None);
    };
    let Ok(meta) = serde_json::from_slice::<DiskCacheMeta>(&meta_raw) else {
        return Ok(None);
    };
    if meta.url != url {
        return Ok(None);
    }

    let ttl_secs: u64 = std::env::var("AIWATCHDOGS_CACHE_TTL_SECONDS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(DEFAULT_CACHE_TTL_SECONDS);
    let pinned = expected_sha256.is_some_and(|s| SHA256_PIN_RE.is_match(s.trim()));
    if ttl_secs > 0 && !pinned {
        let ttl_i64 = i64::try_from(ttl_secs).unwrap_or(i64::MAX);
        // Fail closed on empty, unparsable, expired, or future-dated fetched_at timestamps.
        let expired_or_invalid = match DateTime::parse_from_rfc3339(meta.fetched_at.trim()) {
            Ok(ft) => {
                let age = Utc::now()
                    .signed_duration_since(ft.with_timezone(&Utc))
                    .num_seconds();
                age < 0 || age > ttl_i64
            }
            Err(_) => true,
        };
        if expired_or_invalid {
            unlink_quiet(&data_cache);
            unlink_quiet(&meta_cache);
            return Ok(None);
        }
    }

    let recorded_sha = meta.sha256.to_ascii_lowercase();
    if let Some(exp) = expected_sha256 {
        if !recorded_sha.is_empty() && recorded_sha != exp.to_ascii_lowercase() {
            unlink_quiet(&data_cache);
            unlink_quiet(&meta_cache);
            return Ok(None);
        }
    }

    let Some(file_size) = stat_regular_file_size(&data_cache) else {
        unlink_quiet(&data_cache);
        unlink_quiet(&meta_cache);
        return Ok(None);
    };
    if file_size == 0 {
        unlink_quiet(&data_cache);
        unlink_quiet(&meta_cache);
        return Ok(None);
    }
    // Valid cached file exceeds THIS caller's byte cap: raise WITHOUT deleting shared cache!
    if file_size > max_download_bytes as u64 {
        return Err(ConnectorError::SizeLimitExceeded(format!(
            "Cached artifact {url} size {file_size} bytes exceeds limit of {max_download_bytes} bytes."
        )));
    }

    let Some(cached_bytes) = read_regular_file_bounded(&data_cache, max_download_bytes, false)
    else {
        unlink_quiet(&data_cache);
        unlink_quiet(&meta_cache);
        return Ok(None);
    };
    let observed_sha = compute_sha256(&cached_bytes);
    if observed_sha != recorded_sha {
        unlink_quiet(&data_cache);
        unlink_quiet(&meta_cache);
        return Ok(None);
    }
    if let Some(exp) = expected_sha256 {
        if observed_sha != exp.to_ascii_lowercase() {
            unlink_quiet(&data_cache);
            unlink_quiet(&meta_cache);
            return Ok(None);
        }
    }

    let final_url = if meta.final_url.is_empty() {
        url.to_string()
    } else {
        meta.final_url
    };
    let fetched_at = if meta.fetched_at.is_empty() {
        utc_now_iso()
    } else {
        meta.fetched_at
    };
    Ok(Some(CachedArtifact {
        bytes: cached_bytes,
        content_type: meta.content_type,
        fetched_at,
        final_url,
    }))
}

/// Validated SHA-256-pinned cache hit including its cached `final_url` for caller URL policy checks.
#[derive(Debug, Clone)]
pub struct PinnedCachedArtifact {
    pub bytes: Vec<u8>,
    pub final_url: String,
}

/// Safely look up raw artifact bytes and `final_url` for a SHA-256-pinned remote URL from the
/// connector's in-memory cache and locked private disk cache (`CLI-03`).
///
/// Honors `AIWATCHDOGS_DISABLE_CACHE=1`, checks `PINNED_MEM_CACHE` before touching disk,
/// and delegates disk reads to [`read_validated_disk_cache`] (which verifies ancestor symlinks,
/// owner UID, `0700` mode, directory flock, metadata URL match, and SHA-256 digest).
pub fn read_pinned_cached_artifact(
    urls: &[&str],
    expected_sha256: &str,
    max_bytes: usize,
    explicit_cache_dir: Option<&Path>,
) -> Option<PinnedCachedArtifact> {
    if cache_disabled_by_env() {
        return None;
    }
    let exp_norm = expected_sha256.trim().to_ascii_lowercase();
    if !SHA256_PIN_RE.is_match(&exp_norm) {
        return None;
    }
    let capped = max_bytes.min(DEFAULT_MAX_DOWNLOAD_BYTES);
    let cdir = resolve_cache_dir(explicit_cache_dir);
    for raw_url in urls {
        let url = raw_url.trim();
        if !is_http_url(url) {
            continue;
        }
        if let Ok(Some(hit)) = read_pinned_mem_cache(url, Some(&exp_norm), capped) {
            if !hit.bytes.is_empty() && compute_sha256(&hit.bytes) == exp_norm {
                let final_url = if hit.final_url.is_empty() {
                    url.to_string()
                } else {
                    hit.final_url
                };
                return Some(PinnedCachedArtifact {
                    bytes: hit.bytes,
                    final_url,
                });
            }
        }
        if let Ok(Some(hit)) = read_validated_disk_cache(url, Some(&exp_norm), capped, &cdir) {
            if !hit.bytes.is_empty() && compute_sha256(&hit.bytes) == exp_norm {
                let final_url = if hit.final_url.is_empty() {
                    url.to_string()
                } else {
                    hit.final_url
                };
                return Some(PinnedCachedArtifact {
                    bytes: hit.bytes,
                    final_url,
                });
            }
        }
    }
    None
}

/// Safely look up raw artifact bytes for a SHA-256-pinned remote URL from the connector's
/// in-memory cache and locked private disk cache (`CLI-03`).
///
/// Honors `AIWATCHDOGS_DISABLE_CACHE=1`, checks `PINNED_MEM_CACHE` before touching disk,
/// and delegates disk reads to [`read_validated_disk_cache`] (which verifies ancestor symlinks,
/// owner UID, `0700` mode, directory flock, metadata URL match, and SHA-256 digest).
pub fn read_pinned_cached_artifact_bytes(
    urls: &[&str],
    expected_sha256: &str,
    max_bytes: usize,
    explicit_cache_dir: Option<&Path>,
) -> Option<Vec<u8>> {
    read_pinned_cached_artifact(urls, expected_sha256, max_bytes, explicit_cache_dir)
        .map(|hit| hit.bytes)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_raw_cache_if_clean(
    url: &str,
    raw_bytes: &[u8],
    content_type: &str,
    sha256: &str,
    fetched_at: &str,
    has_pii: bool,
    final_url: &str,
    cdir: &Path,
) {
    let url_hash = compute_sha256(url.as_bytes());
    let data_cache = cdir.join(format!("{url_hash}.bin"));
    let meta_cache = cdir.join(format!("{url_hash}.meta.json"));
    let _mem_guard = RAW_DISK_CACHE_LOCK.lock();

    if has_pii {
        if ensure_private_cache_dir(cdir, false) {
            if let Some(_file_lock) = lock_cache_dir_file(cdir) {
                unlink_quiet(&data_cache);
                unlink_quiet(&meta_cache);
            }
        }
        return;
    }
    if raw_bytes.is_empty() || !ensure_private_cache_dir(cdir, true) {
        return;
    }
    let Some(_file_lock) = lock_cache_dir_file(cdir) else {
        return;
    };
    if atomic_write_private(&data_cache, raw_bytes, &format!("{url_hash}_"), cdir).is_err() {
        return;
    }
    let meta = DiskCacheMeta {
        url: url.to_string(),
        final_url: if final_url.is_empty() {
            url.to_string()
        } else {
            final_url.to_string()
        },
        content_type: content_type.to_string(),
        sha256: sha256.to_string(),
        byte_size: raw_bytes.len(),
        fetched_at: fetched_at.to_string(),
    };
    if let Ok(meta_payload) = serde_json::to_vec(&meta) {
        let _ = atomic_write_private(
            &meta_cache,
            &meta_payload,
            &format!("{url_hash}_meta_"),
            cdir,
        );
    }
}

// ============================================================================
// Pre-cache PII gate (full-payload & all-member / all-sheet scanner)
// ============================================================================

fn scrub_records(records: &[Map<String, Value>]) -> (Vec<Map<String, Value>>, Vec<String>) {
    let mut all_tags: Vec<String> = Vec::new();
    let mut scrubbed: Vec<Map<String, Value>> = Vec::with_capacity(records.len());

    for rec in records {
        let (val, tags) = scrub_pii_in_value_with_tags(&Value::Object(rec.clone()));
        for t in tags {
            if !all_tags.contains(&t) {
                all_tags.push(t);
            }
        }
        if let Value::Object(m) = val {
            scrubbed.push(m);
        }
    }
    (scrubbed, all_tags)
}

fn text_has_pii(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    !scrub_pii_with_tags(text).1.is_empty()
}

/// Unescape HTML/XML numeric (`&#64;`, `&#x40;`) and common named entities so obfuscated PII
/// inside HTML/XML source is caught by the pre-cache PII gate.
fn unescape_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_semi) = input[i + 1..].find(';').filter(|&r| r <= 12) {
                let entity = &input[i + 1..i + 1 + rel_semi];
                let decoded = if let Some(hex_s) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex_s, 16).ok().and_then(char::from_u32)
                } else if let Some(dec_s) = entity.strip_prefix('#') {
                    dec_s.parse::<u32>().ok().and_then(char::from_u32)
                } else {
                    match entity.to_ascii_lowercase().as_str() {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "nbsp" => Some(' '),
                        "commat" => Some('@'),
                        "period" => Some('.'),
                        "plus" => Some('+'),
                        "hyphen" | "dash" => Some('-'),
                        _ => None,
                    }
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i += rel_semi + 2;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decoded_text_has_pii(text: &str, is_html_or_xml: bool) -> bool {
    if text_has_pii(text) {
        return true;
    }
    if is_html_or_xml {
        let unescaped = unescape_html_entities(text);
        if unescaped != text && text_has_pii(&unescaped) {
            return true;
        }
    }
    false
}

fn decode_utf32_le(bytes: &[u8]) -> String {
    let (chunks, _) = bytes.as_chunks::<4>();
    chunks
        .iter()
        .map(|&b| char::from_u32(u32::from_le_bytes(b)).unwrap_or('\u{fffd}'))
        .collect()
}

fn decode_utf32_be(bytes: &[u8]) -> String {
    let (chunks, _) = bytes.as_chunks::<4>();
    chunks
        .iter()
        .map(|&b| char::from_u32(u32::from_be_bytes(b)).unwrap_or('\u{fffd}'))
        .collect()
}

fn scan_text_bytes_for_pii(payload_bytes: &[u8], is_html_or_xml: bool) -> (bool, bool) {
    if payload_bytes.len() > RAW_PII_SCAN_MAX_BYTES {
        return (false, false);
    }
    // Check UTF-32 BOMs before UTF-16LE BOM (both start with 0xFF 0xFE).
    if let Some(rest) = payload_bytes.strip_prefix(&[0xff, 0xfe, 0x00, 0x00]) {
        let text = decode_utf32_le(rest);
        if decoded_text_has_pii(&text, is_html_or_xml) {
            return (true, true);
        }
        return (false, false);
    }
    if let Some(rest) = payload_bytes.strip_prefix(&[0x00, 0x00, 0xfe, 0xff]) {
        let text = decode_utf32_be(rest);
        if decoded_text_has_pii(&text, is_html_or_xml) {
            return (true, true);
        }
        return (false, false);
    }
    if payload_bytes.starts_with(&[0xff, 0xfe]) || payload_bytes.starts_with(&[0xfe, 0xff]) {
        let text = decode_text_bytes(payload_bytes);
        if decoded_text_has_pii(&text, is_html_or_xml) {
            return (true, true);
        }
        if text.contains('\0') {
            return (false, false);
        }
        return (false, true);
    }
    if payload_bytes.contains(&0u8) {
        // Potential BOM-less UTF-16LE/BE or NUL-interleaved obfuscation:
        // check decoded candidates for PII, then fail closed on unexplained NUL bytes.
        let le = decode_utf16_le(payload_bytes);
        if decoded_text_has_pii(&le, is_html_or_xml) {
            return (true, true);
        }
        let be = decode_utf16_be(payload_bytes);
        if decoded_text_has_pii(&be, is_html_or_xml) {
            return (true, true);
        }
        let stripped: Vec<u8> = payload_bytes.iter().copied().filter(|&b| b != 0).collect();
        let stripped_text = decode_text_bytes(&stripped);
        if decoded_text_has_pii(&stripped_text, is_html_or_xml) {
            return (true, true);
        }
        return (false, false);
    }
    let text = decode_text_bytes(payload_bytes);
    if decoded_text_has_pii(&text, is_html_or_xml) {
        return (true, true);
    }
    (false, true)
}

fn pdf_contains_image_or_blank_page(raw_bytes: &[u8], pages: &[PdfPage]) -> bool {
    pdf_contains_image_or_blank_page_with_cap(raw_bytes, pages, MAX_PDF_CUMULATIVE_DECOMPRESS_BYTES)
}

fn pdf_contains_image_or_blank_page_with_cap(
    raw_bytes: &[u8],
    pages: &[PdfPage],
    max_decompress_bytes: usize,
) -> bool {
    if pages.is_empty() || pages.iter().any(|p| p.raw_text.trim().is_empty()) {
        return true;
    }
    pdf_contains_image_or_inline_image_with_cap(raw_bytes, max_decompress_bytes)
}

fn inspect_pdf_bytes_for_pii(
    pdf_bytes: &[u8],
    source_label: &str,
    preextracted_pdf_pages: Option<&[PdfPage]>,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    allow_pdftotext_fallback: Option<bool>,
) -> (bool, bool) {
    let Some(meta) = inspect_pdf_metadata_and_structures(pdf_bytes) else {
        return (false, false);
    };
    for m in &meta.strings {
        if decoded_text_has_pii(m, true) {
            return (true, true);
        }
    }
    let owned_pages: Vec<PdfPage>;
    let pages: &[PdfPage] = if let Some(existing) = preextracted_pdf_pages {
        existing
    } else {
        let Ok((extracted, _)) = extract_pdf_pages_with_extractor(
            pdf_bytes,
            source_label,
            max_pdf_pages,
            max_pdf_chars,
            allow_pdftotext_fallback,
        ) else {
            return (false, false);
        };
        owned_pages = extracted;
        &owned_pages
    };
    for p in pages {
        if text_has_pii(&p.raw_text) {
            return (true, true);
        }
    }
    if meta.must_fail_closed || pdf_contains_image_or_blank_page(pdf_bytes, pages) {
        return (false, false);
    }
    (false, true)
}

#[allow(clippy::too_many_arguments)]
fn inspect_archive_member_for_pii(
    inner: &[u8],
    member_name: &str,
    max_parse_rows: usize,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    allow_pdftotext_fallback: Option<bool>,
) -> (bool, bool) {
    let low = member_name.to_ascii_lowercase();
    if low.ends_with(".zip")
        || low.ends_with(".tar")
        || low.ends_with(".gz")
        || low.ends_with(".tgz")
        || low.ends_with(".bz2")
        || low.ends_with(".xz")
        || low.ends_with(".xlsx")
    {
        // Nested archives are treated as unscanned -> refuse raw caching.
        return (false, false);
    }
    if low.ends_with(".pdf") || has_pdf_magic(inner) {
        return inspect_pdf_bytes_for_pii(
            inner,
            member_name,
            None,
            max_pdf_pages,
            max_pdf_chars,
            allow_pdftotext_fallback,
        );
    }
    let is_markup = low.ends_with(".html") || low.ends_with(".htm") || low.ends_with(".xml");
    let (has_pii, ok) = scan_text_bytes_for_pii(inner, is_markup);
    if has_pii || !ok {
        return (has_pii, ok);
    }
    if low.ends_with(".json") {
        let Ok(parsed) = parse_json_bytes_with_opts(inner, member_name, max_parse_rows, false)
        else {
            return (false, false);
        };
        if !scrub_records(&parsed.records).1.is_empty() {
            return (true, true);
        }
        if let Some(ref val) = parsed.payload {
            if !scrub_pii_in_value_with_tags(val).1.is_empty() {
                return (true, true);
            }
        }
    } else if low.ends_with(".jsonl") || low.ends_with(".ndjson") {
        let Ok((recs, _, _)) =
            parse_jsonl_bytes_with_opts(inner, member_name, max_parse_rows, false)
        else {
            return (false, false);
        };
        if !scrub_records(&recs).1.is_empty() {
            return (true, true);
        }
    } else if low.ends_with(".csv") || low.ends_with(".tsv") {
        let Ok((recs, _)) = parse_csv_bytes_with_opts(inner, member_name, max_parse_rows, false)
        else {
            return (false, false);
        };
        if !scrub_records(&recs).1.is_empty() {
            return (true, true);
        }
    }
    (false, true)
}

/// Inspect all RFC 1952 GZIP member optional headers (`FEXTRA` / `FNAME` / `FCOMMENT`) and
/// verify no unscanned trailing bytes follow before caching raw compressed `.gz` bytes verbatim
/// to disk/memory. Returns `(has_pii, scan_complete)`.
#[cfg(test)]
fn inspect_gzip_header_for_pii(raw_bytes: &[u8]) -> (bool, bool) {
    inspect_gzip_headers_with_limits(
        raw_bytes,
        RAW_PII_SCAN_MAX_BYTES,
        DEFAULT_MAX_COMPRESSION_RATIO,
    )
}

fn inspect_gzip_headers_with_limits(
    raw_bytes: &[u8],
    max_decompressed_bytes: usize,
    max_compression_ratio: f64,
) -> (bool, bool) {
    const MAX_GZIP_MEMBERS: usize = 1024;
    if !raw_bytes.starts_with(&[0x1f, 0x8b]) {
        return (false, true);
    }
    let compressed_denom = raw_bytes.len().max(1) as f64;
    let mut pos = 0usize;
    let mut members = 0usize;
    let mut total_decompressed = 0usize;
    let mut scratch = [0u8; 8192];

    while pos < raw_bytes.len() {
        members += 1;
        if members > MAX_GZIP_MEMBERS {
            return (false, false);
        }
        let slice = &raw_bytes[pos..];
        if !slice.starts_with(&[0x1f, 0x8b]) {
            // Unparsed trailing bytes after a gzip member: check for PII, then fail closed.
            let (t_pii, _) = scan_text_bytes_for_pii(slice, false);
            return (t_pii, t_pii);
        }
        let mut decoder = flate2::bufread::GzDecoder::new(Cursor::new(slice));
        let Some(hdr) = decoder.header() else {
            return (false, false);
        };
        if let Some(extra) = hdr.extra() {
            if !extra.is_empty() {
                if text_has_pii(&decode_text_bytes(extra)) {
                    return (true, true);
                }
                if extra.contains(&0u8) {
                    if text_has_pii(&decode_utf16_le(extra))
                        || text_has_pii(&decode_utf16_be(extra))
                    {
                        return (true, true);
                    }
                    let stripped: Vec<u8> = extra.iter().copied().filter(|&b| b != 0).collect();
                    if text_has_pii(&decode_text_bytes(&stripped)) {
                        return (true, true);
                    }
                }
            }
        }
        if let Some(fname) = hdr.filename() {
            if !fname.is_empty() && text_has_pii(&decode_text_bytes(fname)) {
                return (true, true);
            }
        }
        if let Some(comment) = hdr.comment() {
            if !comment.is_empty() && text_has_pii(&decode_text_bytes(comment)) {
                return (true, true);
            }
        }
        loop {
            match decoder.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    total_decompressed = total_decompressed.saturating_add(n);
                    if total_decompressed > max_decompressed_bytes {
                        return (false, false);
                    }
                    if total_decompressed >= 65_536
                        && (total_decompressed as f64) / compressed_denom > max_compression_ratio
                    {
                        return (false, false);
                    }
                }
                Err(_) => return (false, false),
            }
        }
        let consumed = decoder.into_inner().position() as usize;
        if consumed == 0 {
            return (false, false);
        }
        pos = pos.saturating_add(consumed);
    }

    (false, true)
}

fn bytes_have_pii_any_encoding(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if text_has_pii(&decode_text_bytes(bytes)) {
        return true;
    }
    if bytes.contains(&0u8) {
        if text_has_pii(&decode_utf16_le(bytes)) || text_has_pii(&decode_utf16_be(bytes)) {
            return true;
        }
        let stripped: Vec<u8> = bytes.iter().copied().filter(|&b| b != 0).collect();
        if text_has_pii(&decode_text_bytes(&stripped)) {
            return true;
        }
    }
    false
}

fn is_valid_standard_binary_zip_extra_field(header_id: u16, data: &[u8]) -> bool {
    match header_id {
        // ZIP64 Extended Information (0x0001): up to 3x u64 + 1x u32 = 28 bytes (4-byte aligned)
        0x0001 => data.len() <= 28 && data.len().is_multiple_of(4),
        // NTFS timestamps (0x000a): 4B reserved + tag(0x0001) + size(0x0018) + 3x8B FILETIME = 32B
        0x000a => data.len() == 32 && data.get(4..8) == Some(&[0x01, 0x00, 0x18, 0x00]),
        // Extended Timestamp (0x5455 "UT"): 1B flags + 0..=3 x 4B Unix timestamps
        0x5455 => matches!(data.len(), 1 | 5 | 9 | 13),
        // Info-ZIP Old Unix (0x5855 "UX"): atime + mtime (+ optional uid/gid)
        0x5855 => matches!(data.len(), 8 | 12),
        // Info-ZIP Unix2 (0x7855 "Ux"): empty in central header or 4B uid+gid
        0x7855 => matches!(data.len(), 0 | 4),
        // Info-ZIP New Unix (0x7875 "ux"): [ver=1, uid_len(1..=8), uid..., gid_len(1..=8), gid...]
        0x7875 => {
            if data.is_empty() {
                true
            } else if data.len() >= 3 && data[0] == 1 {
                let uid_len = usize::from(data[1]);
                let gid_len_idx = 2 + uid_len;
                if (1..=8).contains(&uid_len) && gid_len_idx < data.len() {
                    let gid_len = usize::from(data[gid_len_idx]);
                    (1..=8).contains(&gid_len) && gid_len_idx + 1 + gid_len == data.len()
                } else {
                    false
                }
            } else {
                false
            }
        }
        // Data Stream Alignment / Android APK alignment (0xa11e, 0xd935): 2B align + zero padding
        0xa11e | 0xd935 => data.len() >= 2 && data[2..].iter().all(|&b| b == 0),
        _ => false,
    }
}

/// Scan raw ZIP extra-field TLV bytes for DPDP PII while preserving legitimate standard binary
/// ZIP extra headers (`0x5455` Extended Timestamp, `0x7875` Info-ZIP Unix, `0x0001` Zip64,
/// `0x000a` NTFS, etc.) and failing closed on malformed or opaque binary custom extra fields.
fn scan_zip_extra_block_for_pii(extra: &[u8]) -> (bool, bool) {
    if extra.is_empty() {
        return (false, true);
    }
    if extra.len() > RAW_PII_SCAN_MAX_BYTES {
        return (false, false);
    }
    if bytes_have_pii_any_encoding(extra) {
        return (true, true);
    }
    let mut pos = 0usize;
    while pos < extra.len() {
        if extra.len() - pos < 4 {
            return (false, false);
        }
        let header_id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let field_len = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if extra.len() - pos < field_len {
            return (false, false);
        }
        let data = &extra[pos..pos + field_len];
        pos += field_len;

        if bytes_have_pii_any_encoding(data) {
            return (true, true);
        }
        match header_id {
            // Info-ZIP Unicode Comment (0x6375) and Unicode Path (0x7075): [ver: u8, crc32: u32, utf8...]
            0x6375 | 0x7075 => {
                if data.len() < 5 {
                    return (false, false);
                }
                let text_bytes = &data[5..];
                let (has_pii, ok) = scan_text_bytes_for_pii(text_bytes, false);
                if has_pii {
                    return (true, true);
                }
                if !ok || std::str::from_utf8(text_bytes).is_err() {
                    return (false, false);
                }
            }
            _ if is_valid_standard_binary_zip_extra_field(header_id, data) => {}
            _ => {
                let (has_pii, ok) = scan_text_bytes_for_pii(data, false);
                if has_pii {
                    return (true, true);
                }
                if !ok || std::str::from_utf8(data).is_err() {
                    return (false, false);
                }
            }
        }
    }
    (false, true)
}

fn match_zip_data_descriptor_len(
    tail: &[u8],
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
) -> usize {
    let crc_le = crc32.to_le_bytes();
    // 1. Optional signature `PK\x07\x08` + 64-bit ZIP64 descriptor (24 bytes)
    if tail.len() >= 24
        && &tail[0..4] == b"PK\x07\x08"
        && tail[4..8] == crc_le
        && tail[8..16] == comp_size.to_le_bytes()
        && tail[16..24] == uncomp_size.to_le_bytes()
    {
        return 24;
    }
    // 2. Optional signature `PK\x07\x08` + 32-bit descriptor (16 bytes)
    if let (Ok(c32), Ok(u32_sz)) = (u32::try_from(comp_size), u32::try_from(uncomp_size)) {
        if tail.len() >= 16
            && &tail[0..4] == b"PK\x07\x08"
            && tail[4..8] == crc_le
            && tail[8..12] == c32.to_le_bytes()
            && tail[12..16] == u32_sz.to_le_bytes()
        {
            return 16;
        }
    }
    // 3. Signature-less 64-bit ZIP64 descriptor (20 bytes)
    if tail.len() >= 20
        && tail[0..4] == crc_le
        && tail[4..12] == comp_size.to_le_bytes()
        && tail[12..20] == uncomp_size.to_le_bytes()
    {
        return 20;
    }
    // 4. Signature-less 32-bit descriptor (12 bytes)
    if let (Ok(c32), Ok(u32_sz)) = (u32::try_from(comp_size), u32::try_from(uncomp_size)) {
        if tail.len() >= 12
            && tail[0..4] == crc_le
            && tail[4..8] == c32.to_le_bytes()
            && tail[8..12] == u32_sz.to_le_bytes()
        {
            return 12;
        }
    }
    0
}

type ZipEntryByteRanges = ((usize, usize), (usize, usize));

fn scan_zip_entry_headers_for_pii(
    payload_bytes: &[u8],
    entry: &zip::read::ZipFile<'_, Cursor<&[u8]>>,
) -> (bool, bool, Option<ZipEntryByteRanges>) {
    let (n_pii, n_ok) = scan_text_bytes_for_pii(entry.name_raw(), false);
    if n_pii {
        return (true, true, None);
    }
    if !n_ok {
        return (false, false, None);
    }

    if !entry.comment_raw().is_empty() {
        let (c_pii, c_ok) = scan_text_bytes_for_pii(entry.comment_raw(), false);
        if c_pii {
            return (true, true, None);
        }
        if !c_ok {
            return (false, false, None);
        }
    }
    if !entry.comment().is_empty() && text_has_pii(entry.comment()) {
        return (true, true, None);
    }

    if let Some(extra) = entry.extra_data() {
        let (e_pii, e_ok) = scan_zip_extra_block_for_pii(&extra);
        if e_pii {
            return (true, true, None);
        }
        if !e_ok {
            return (false, false, None);
        }
    }

    // Also inspect the raw Local File Header (filename + extra field) directly in `payload_bytes`,
    // since `ZipArchive` reads extra fields from the central directory and skips local extras.
    let Ok(lh_off) = usize::try_from(entry.header_start()) else {
        return (false, false, None);
    };
    let Some(lh) = payload_bytes.get(lh_off..lh_off.saturating_add(30)) else {
        return (false, false, None);
    };
    if lh.len() < 30 || &lh[0..4] != b"PK\x03\x04" {
        return (false, false, None);
    }
    let lh_gp_flags = u16::from_le_bytes([lh[6], lh[7]]);
    let lh_fname_len = u16::from_le_bytes([lh[26], lh[27]]) as usize;
    let lh_extra_len = u16::from_le_bytes([lh[28], lh[29]]) as usize;
    let lh_fname_start = lh_off.saturating_add(30);
    let Some(lh_fname_end) = lh_fname_start.checked_add(lh_fname_len) else {
        return (false, false, None);
    };
    let Some(lh_extra_end) = lh_fname_end.checked_add(lh_extra_len) else {
        return (false, false, None);
    };
    let (Some(lh_fname), Some(lh_extra)) = (
        payload_bytes.get(lh_fname_start..lh_fname_end),
        payload_bytes.get(lh_fname_end..lh_extra_end),
    ) else {
        return (false, false, None);
    };
    let (lfn_pii, lfn_ok) = scan_text_bytes_for_pii(lh_fname, false);
    if lfn_pii {
        return (true, true, None);
    }
    if !lfn_ok {
        return (false, false, None);
    }
    let (lex_pii, lex_ok) = scan_zip_extra_block_for_pii(lh_extra);
    if lex_pii {
        return (true, true, None);
    }
    if !lex_ok {
        return (false, false, None);
    }
    if let Some(ds) = entry.data_start() {
        if ds != lh_extra_end as u64 {
            return (false, false, None);
        }
    }
    let Ok(comp_sz) = usize::try_from(entry.compressed_size()) else {
        return (false, false, None);
    };
    let Some(data_end) = lh_extra_end.checked_add(comp_sz) else {
        return (false, false, None);
    };
    if data_end > payload_bytes.len() {
        return (false, false, None);
    }
    let dd_len = if (lh_gp_flags & 0x0008) != 0 {
        match_zip_data_descriptor_len(
            &payload_bytes[data_end..],
            entry.crc32(),
            entry.compressed_size(),
            entry.size(),
        )
    } else {
        0
    };
    let Some(local_end) = data_end.checked_add(dd_len) else {
        return (false, false, None);
    };

    // Also inspect the raw Central Directory extra field and comment slice in `payload_bytes`.
    let Ok(cd_off) = usize::try_from(entry.central_header_start()) else {
        return (false, false, None);
    };
    let Some(cd) = payload_bytes.get(cd_off..cd_off.saturating_add(46)) else {
        return (false, false, None);
    };
    if cd.len() < 46 || &cd[0..4] != b"PK\x01\x02" {
        return (false, false, None);
    }
    let cd_fname_len = u16::from_le_bytes([cd[28], cd[29]]) as usize;
    let cd_extra_len = u16::from_le_bytes([cd[30], cd[31]]) as usize;
    let cd_comment_len = u16::from_le_bytes([cd[32], cd[33]]) as usize;
    let cd_fname_start = cd_off.saturating_add(46);
    let Some(cd_extra_start) = cd_fname_start.checked_add(cd_fname_len) else {
        return (false, false, None);
    };
    let Some(cd_comment_start) = cd_extra_start.checked_add(cd_extra_len) else {
        return (false, false, None);
    };
    let Some(cd_comment_end) = cd_comment_start.checked_add(cd_comment_len) else {
        return (false, false, None);
    };
    let (Some(cd_extra), Some(cd_comment)) = (
        payload_bytes.get(cd_extra_start..cd_comment_start),
        payload_bytes.get(cd_comment_start..cd_comment_end),
    ) else {
        return (false, false, None);
    };
    let (cex_pii, cex_ok) = scan_zip_extra_block_for_pii(cd_extra);
    if cex_pii {
        return (true, true, None);
    }
    if !cex_ok {
        return (false, false, None);
    }
    if !cd_comment.is_empty() {
        let (cc_pii, cc_ok) = scan_text_bytes_for_pii(cd_comment, false);
        if cc_pii {
            return (true, true, None);
        }
        if !cc_ok {
            return (false, false, None);
        }
    }

    (
        false,
        true,
        Some(((lh_off, local_end), (cd_off, cd_comment_end))),
    )
}

fn scan_tar_cstr_field_for_pii(field: &[u8]) -> (bool, bool) {
    let nul_pos = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let prefix = &field[..nul_pos];
    if !prefix.is_empty() {
        let (has_pii, ok) = scan_text_bytes_for_pii(prefix, false);
        if has_pii {
            return (true, true);
        }
        if !ok {
            return (false, false);
        }
    }
    let tail = &field[nul_pos..];
    if tail.iter().any(|&b| b != 0) {
        if bytes_have_pii_any_encoding(tail) {
            return (true, true);
        }
        return (false, false);
    }
    (false, true)
}

fn scan_tar_header_block_for_pii(hdr: &tar::Header) -> (bool, bool) {
    let raw = hdr.as_bytes();
    for field in [&raw[0..100], &raw[157..257], &raw[265..297], &raw[297..329]] {
        let (pii, ok) = scan_tar_cstr_field_for_pii(field);
        if pii || !ok {
            return (pii, ok);
        }
    }
    if hdr.as_ustar().is_some() {
        let (pii, ok) = scan_tar_cstr_field_for_pii(&raw[345..500]);
        if pii || !ok {
            return (pii, ok);
        }
        let pad = &raw[500..512];
        if pad.iter().any(|&b| b != 0) {
            if bytes_have_pii_any_encoding(pad) {
                return (true, true);
            }
            return (false, false);
        }
    } else if hdr.as_gnu().is_some() {
        for unused in [&raw[381..386], &raw[495..512]] {
            if unused.iter().any(|&b| b != 0) {
                if bytes_have_pii_any_encoding(unused) {
                    return (true, true);
                }
                return (false, false);
            }
        }
        if !hdr.entry_type().is_gnu_sparse() && raw[386..495].iter().any(|&b| b != 0) {
            if bytes_have_pii_any_encoding(&raw[386..495]) {
                return (true, true);
            }
            return (false, false);
        }
    } else if raw[257..512].iter().any(|&b| b != 0) {
        if bytes_have_pii_any_encoding(&raw[257..512]) {
            return (true, true);
        }
        return (false, false);
    }
    (false, true)
}

fn round_up_tar_block(n: usize) -> Option<usize> {
    n.checked_add(511).map(|v| v & !511)
}

#[allow(clippy::too_many_arguments)]
fn inspect_raw_payload_for_pii(
    payload_bytes: &[u8],
    outer_compressed_len: usize,
    initial_fmt: &str,
    parsed_json: Option<&Value>,
    preextracted_pdf_pages: Option<&[PdfPage]>,
    max_decompressed_bytes: usize,
    max_compression_ratio: f64,
    max_zip_members: usize,
    max_parse_rows: usize,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    allow_pdftotext_fallback: Option<bool>,
) -> (bool, bool) {
    let scan_limit = max_decompressed_bytes.min(RAW_PII_SCAN_MAX_BYTES);
    let mut json_depth_exceeded = false;

    if let Some(val) = parsed_json {
        let (_, tags) = scrub_pii_in_value_with_tags(val);
        if tags.iter().any(|t| t == DEPTH_EXCEEDED_TAG) {
            json_depth_exceeded = true;
        } else if !tags.is_empty() {
            return (true, true);
        }
    }
    if json_depth_exceeded {
        return (false, false);
    }

    match initial_fmt {
        "pdf" => inspect_pdf_bytes_for_pii(
            payload_bytes,
            "raw-pdf-scan",
            preextracted_pdf_pages,
            max_pdf_pages,
            max_pdf_chars,
            allow_pdftotext_fallback,
        ),
        "json" | "jsonl" | "csv" | "txt" => {
            if payload_bytes.len() > scan_limit {
                return (false, false);
            }
            scan_text_bytes_for_pii(payload_bytes, false)
        }
        "html" | "xml" => scan_text_bytes_for_pii(payload_bytes, true),
        "xlsx" | "zip" => {
            let ratio_root_len = outer_compressed_len.min(payload_bytes.len()).max(1);
            let mut scan_budget =
                DecompressionBudget::new(ratio_root_len, scan_limit, max_compression_ratio);
            let Ok(mut archive) = ZipArchive::new(Cursor::new(payload_bytes)) else {
                return (false, false);
            };
            if archive.has_duplicate_names() || archive.len() > max_zip_members {
                return (false, false);
            }
            // Reject prepended prefix bytes before ZIP start (`archive.offset() > 0`) after
            // scanning them for PII so SFX/polyglot prefixes cannot hide PII in raw cache.
            if archive.offset() > 0 {
                if let Ok(prefix_len) = usize::try_from(archive.offset()) {
                    if let Some(prefix) = payload_bytes.get(..prefix_len) {
                        if bytes_have_pii_any_encoding(prefix) {
                            return (true, true);
                        }
                    }
                }
                return (false, false);
            }
            // Reject non-empty ZIP64 extensible data sector after scanning it for PII.
            if let Some(extensible) = archive.raw_zip64_extensible_data_sector() {
                if !extensible.is_empty() {
                    if bytes_have_pii_any_encoding(extensible) {
                        return (true, true);
                    }
                    return (false, false);
                }
            }
            if !archive.comment().is_empty() {
                let (c_pii, c_ok) = scan_text_bytes_for_pii(archive.comment(), false);
                if c_pii {
                    return (true, true);
                }
                if !c_ok {
                    return (false, false);
                }
            }
            let mut names: Vec<String> = Vec::with_capacity(archive.len());
            let mut name_set: HashSet<String> = HashSet::with_capacity(archive.len());
            let mut norm_name_set: HashSet<String> = HashSet::with_capacity(archive.len());
            let mut entry_dir_flags: Vec<(bool, bool)> = Vec::with_capacity(archive.len());
            let mut local_ranges: Vec<(usize, usize)> = Vec::with_capacity(archive.len());
            let mut cd_ranges: Vec<(usize, usize)> = Vec::with_capacity(archive.len());
            let mut is_xlsx = initial_fmt == "xlsx";
            for i in 0..archive.len() {
                let Some(Ok(n)) = archive.name_for_index(i) else {
                    // Fail closed on any unreadable ZIP member name.
                    return (false, false);
                };
                if text_has_pii(n.as_ref()) {
                    return (true, true);
                }
                if n.as_ref() == "xl/workbook.xml" {
                    is_xlsx = true;
                }
                let owned = n.into_owned();
                let norm = owned
                    .replace('\\', "/")
                    .trim_start_matches("./")
                    .to_string();
                if !name_set.insert(owned.clone()) || !norm_name_set.insert(norm) {
                    // Fail closed on duplicate/shadowing ZIP member names.
                    return (false, false);
                }
                let Ok(entry) = archive.by_index(i) else {
                    return (false, false);
                };
                let (hdr_pii, hdr_ok, ranges_opt) =
                    scan_zip_entry_headers_for_pii(payload_bytes, &entry);
                if hdr_pii {
                    return (true, true);
                }
                if !hdr_ok {
                    return (false, false);
                }
                let Some((local_range, cd_range)) = ranges_opt else {
                    return (false, false);
                };
                local_ranges.push(local_range);
                cd_ranges.push(cd_range);
                let is_dir_entry = owned.ends_with('/') || entry.is_dir();
                let has_payload = entry.size() > 0 || entry.compressed_size() > 0;
                entry_dir_flags.push((is_dir_entry, has_payload));
                names.push(owned);
            }

            // Verify zero unoccupied gaps between local entries, before the central directory,
            // between central directory records, or after EOCD (scanning any gap for PII first).
            let Ok(cd_start) = usize::try_from(archive.central_directory_start()) else {
                return (false, false);
            };
            if cd_start > payload_bytes.len() {
                return (false, false);
            }
            local_ranges.sort_unstable();
            let mut local_cursor = 0usize;
            for &(start, end) in &local_ranges {
                if start < local_cursor || end > cd_start {
                    return (false, false);
                }
                if start > local_cursor {
                    if bytes_have_pii_any_encoding(&payload_bytes[local_cursor..start]) {
                        return (true, true);
                    }
                    return (false, false);
                }
                local_cursor = end;
            }
            if local_cursor < cd_start {
                if bytes_have_pii_any_encoding(&payload_bytes[local_cursor..cd_start]) {
                    return (true, true);
                }
                return (false, false);
            }
            cd_ranges.sort_unstable();
            let mut cd_cursor = cd_start;
            for &(start, end) in &cd_ranges {
                if start < cd_cursor || end > payload_bytes.len() {
                    return (false, false);
                }
                if start > cd_cursor {
                    if bytes_have_pii_any_encoding(&payload_bytes[cd_cursor..start]) {
                        return (true, true);
                    }
                    return (false, false);
                }
                cd_cursor = end;
            }
            let tail = &payload_bytes[cd_cursor..];
            let comment_len = archive.comment().len();
            let standard_eocd_ok = tail.len() == 22usize.saturating_add(comment_len)
                && tail.starts_with(b"PK\x05\x06");
            let zip64_eocd_ok = tail.len() == 98usize.saturating_add(comment_len)
                && tail.starts_with(b"PK\x06\x06")
                && &tail[56..60] == b"PK\x06\x07"
                && &tail[76..80] == b"PK\x05\x06";
            if !standard_eocd_ok && !zip64_eocd_ok {
                if bytes_have_pii_any_encoding(tail) {
                    return (true, true);
                }
                return (false, false);
            }

            if is_xlsx {
                let mut shared_strings: Vec<String> = Vec::new();
                let mut wb_bytes: Option<Vec<u8>> = None;
                let mut rels_bytes: Option<Vec<u8>> = None;
                for (i, &(is_dir_entry, has_payload)) in entry_dir_flags.iter().enumerate() {
                    if is_dir_entry && !has_payload {
                        continue;
                    }
                    let Ok((member_name, data)) = read_zip_member_bounded(
                        &mut archive,
                        i,
                        scan_budget.remaining_bytes(),
                        max_compression_ratio,
                        Some(&mut scan_budget),
                    ) else {
                        return (false, false);
                    };
                    if is_dir_entry {
                        let (has_pii, _) = inspect_archive_member_for_pii(
                            &data,
                            &member_name,
                            max_parse_rows,
                            max_pdf_pages,
                            max_pdf_chars,
                            allow_pdftotext_fallback,
                        );
                        if has_pii {
                            return (true, true);
                        }
                        // Non-empty directory entry in XLSX: fail closed so it is never cached raw.
                        return (false, false);
                    }
                    let low = member_name.to_ascii_lowercase();
                    if low.ends_with(".xml")
                        || low.ends_with(".rels")
                        || low.ends_with(".txt")
                        || low.ends_with(".csv")
                        || low.ends_with(".tsv")
                        || low.ends_with(".json")
                    {
                        let (has_pii, ok) = scan_text_bytes_for_pii(
                            &data,
                            low.ends_with(".xml") || low.ends_with(".rels"),
                        );
                        if has_pii {
                            return (true, true);
                        }
                        if !ok {
                            return (false, false);
                        }
                        if low.ends_with(".xml") {
                            match scan_xlsx_xml_containers_for_pii(&data, &member_name, |s| {
                                decoded_text_has_pii(s, true)
                            }) {
                                Ok(true) => return (true, true),
                                Ok(false) => {}
                                Err(_) => return (false, false),
                            }
                        }
                        if member_name == "xl/sharedStrings.xml" {
                            let Ok(ss) = parse_xlsx_shared_strings(&data) else {
                                return (false, false);
                            };
                            for entry in &ss {
                                if decoded_text_has_pii(entry, true) {
                                    return (true, true);
                                }
                            }
                            shared_strings = ss;
                        } else if member_name == "xl/workbook.xml" {
                            wb_bytes = Some(data);
                        } else if member_name == "xl/_rels/workbook.xml.rels" {
                            rels_bytes = Some(data);
                        }
                    } else {
                        return (false, false);
                    }
                }
                // Key-aware scan across EVERY worksheet (both relationship-resolved and xl/worksheets/*)
                // using a single shared cumulative budget + materialized-byte/cell cap!
                let mut worksheet_paths: BTreeSet<String> = BTreeSet::new();
                for name in &names {
                    let low = name.to_ascii_lowercase();
                    if low.starts_with("xl/worksheets/") && low.ends_with(".xml") {
                        worksheet_paths.insert(name.clone());
                    }
                }
                if let (Some(wb), Some(rels)) = (wb_bytes.as_deref(), rels_bytes.as_deref()) {
                    let Ok(rid_map) = parse_xlsx_rels(rels) else {
                        return (false, false);
                    };
                    let Ok((sheets, _)) = parse_xlsx_workbook_sheets(wb, &rid_map, &name_set)
                    else {
                        return (false, false);
                    };
                    for (_, spath) in sheets {
                        worksheet_paths.insert(spath);
                    }
                }

                let mut sheet_scan_budget =
                    DecompressionBudget::new(ratio_root_len, scan_limit, max_compression_ratio);
                let mut materialized_bytes: usize = 0;
                let mut materialized_cells: usize = 0;
                let max_materialized = scan_limit.min(DEFAULT_MAX_XLSX_MATERIALIZED_BYTES);
                for name in &worksheet_paths {
                    let Ok((rows, _)) = read_xlsx_sheet(
                        &mut archive,
                        name,
                        &shared_strings,
                        None,
                        sheet_scan_budget.remaining_bytes(),
                        max_compression_ratio,
                        max_parse_rows,
                        Some(&mut sheet_scan_budget),
                        &mut materialized_bytes,
                        max_materialized,
                        &mut materialized_cells,
                    ) else {
                        return (false, false);
                    };
                    if !scrub_records(&rows).1.is_empty() {
                        return (true, true);
                    }
                }
                return (false, true);
            }

            // Regular ZIP archive: scan ALL members (NO __MACOSX / ._* / non-empty dir exemptions!)
            for (i, &(is_dir_entry, has_payload)) in entry_dir_flags.iter().enumerate() {
                if is_dir_entry && !has_payload {
                    continue;
                }
                let Ok((mname, inner)) = read_zip_member_bounded(
                    &mut archive,
                    i,
                    scan_budget.remaining_bytes(),
                    max_compression_ratio,
                    Some(&mut scan_budget),
                ) else {
                    return (false, false);
                };
                let (m_pii, m_ok) = inspect_archive_member_for_pii(
                    &inner,
                    &mname,
                    max_parse_rows,
                    max_pdf_pages,
                    max_pdf_chars,
                    allow_pdftotext_fallback,
                );
                if m_pii {
                    return (true, true);
                }
                if is_dir_entry || !m_ok {
                    return (false, false);
                }
            }
            (false, true)
        }
        "tar" => {
            let owned_tar: Vec<u8>;
            let tar_slice: &[u8] = if payload_bytes.starts_with(&[0x1f, 0x8b]) {
                let Ok(dec) = decompress_gzip_bounded(
                    payload_bytes,
                    "tar-cache-scan",
                    scan_limit,
                    max_compression_ratio,
                    None,
                ) else {
                    return (false, false);
                };
                owned_tar = dec;
                &owned_tar
            } else {
                payload_bytes
            };
            if tar_slice.len() > scan_limit {
                return (false, false);
            }
            // Scan EVERY raw TAR entry (including __MACOSX/, ._*, USTAR/GNU/PAX/LongLink metadata,
            // PAX `size=` overrides on directories, block padding, and post-EOF trailing bytes)!
            let mut archive = tar::Archive::new(Cursor::new(tar_slice));
            let Ok(entries) = archive.entries() else {
                return (false, false);
            };
            let mut total_entries = 0usize;
            let mut total_scanned = 0usize;
            let mut expected_pos = 0usize;
            for entry_res in entries {
                total_entries += 1;
                if total_entries > max_zip_members {
                    return (false, false);
                }
                let Ok(mut entry) = entry_res else {
                    return (false, false);
                };
                let Ok(hdr_pos) = usize::try_from(entry.raw_header_position()) else {
                    return (false, false);
                };
                let Ok(file_pos) = usize::try_from(entry.raw_file_position()) else {
                    return (false, false);
                };
                if hdr_pos < expected_pos || hdr_pos > tar_slice.len() || file_pos > tar_slice.len()
                {
                    return (false, false);
                }
                // Inspect any consumed GNU LongName (`L`), GNU LongLink (`K`), or PAX (`x`)
                // extension header blocks between `expected_pos` and `hdr_pos`.
                let mut ext_pos = expected_pos;
                while ext_pos < hdr_pos {
                    let Some(ext_hdr_slice) = tar_slice.get(ext_pos..ext_pos.saturating_add(512))
                    else {
                        return (false, false);
                    };
                    if ext_hdr_slice.len() < 512 {
                        return (false, false);
                    }
                    let ext_hdr = tar::Header::from_byte_slice(ext_hdr_slice);
                    let (eh_pii, eh_ok) = scan_tar_header_block_for_pii(ext_hdr);
                    if eh_pii {
                        return (true, true);
                    }
                    if !eh_ok {
                        return (false, false);
                    }
                    let Ok(ext_sz_u64) = ext_hdr.entry_size() else {
                        return (false, false);
                    };
                    let Ok(ext_sz) = usize::try_from(ext_sz_u64) else {
                        return (false, false);
                    };
                    let ext_data_start = ext_pos + 512;
                    let Some(ext_data_end) = ext_data_start.checked_add(ext_sz) else {
                        return (false, false);
                    };
                    let Some(ext_aligned_end) = round_up_tar_block(ext_data_end) else {
                        return (false, false);
                    };
                    if ext_aligned_end > hdr_pos {
                        return (false, false);
                    }
                    if bytes_have_pii_any_encoding(&tar_slice[ext_data_start..ext_data_end]) {
                        return (true, true);
                    }
                    let ext_pad = &tar_slice[ext_data_end..ext_aligned_end];
                    if ext_pad.iter().any(|&b| b != 0) {
                        if bytes_have_pii_any_encoding(ext_pad) {
                            return (true, true);
                        }
                        return (false, false);
                    }
                    ext_pos = ext_aligned_end;
                }

                // Scan raw USTAR/GNU header fields (`name`, `linkname`, `uname`, `gname`, `prefix`,
                // post-NUL hidden bytes, and unused header padding).
                let (hdr_pii, hdr_ok) = scan_tar_header_block_for_pii(entry.header());
                if hdr_pii {
                    return (true, true);
                }
                if !hdr_ok {
                    return (false, false);
                }

                let (pb_pii, pb_ok) = scan_text_bytes_for_pii(entry.path_bytes().as_ref(), false);
                if pb_pii {
                    return (true, true);
                }
                if !pb_ok {
                    return (false, false);
                }
                let Ok(raw_path) = entry.path() else {
                    return (false, false);
                };
                let name = raw_path.to_string_lossy().into_owned();
                if text_has_pii(&name) {
                    return (true, true);
                }
                if let Some(link_bytes) = entry.link_name_bytes() {
                    let (lb_pii, lb_ok) = scan_text_bytes_for_pii(link_bytes.as_ref(), false);
                    if lb_pii {
                        return (true, true);
                    }
                    if !lb_ok {
                        return (false, false);
                    }
                }
                match entry.pax_extensions() {
                    Ok(Some(pax_exts)) => {
                        for ext_res in pax_exts {
                            let Ok(ext) = ext_res else {
                                return (false, false);
                            };
                            if bytes_have_pii_any_encoding(ext.key_bytes())
                                || bytes_have_pii_any_encoding(ext.value_bytes())
                            {
                                return (true, true);
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(_) => return (false, false),
                }

                // Authoritative payload size MUST use `entry.size()` (which reflects PAX `size=`
                // overrides), NOT `entry.header().size()`.
                let entry_type = entry.header().entry_type();
                let declared = entry.size();
                let Ok(declared_usize) = usize::try_from(declared) else {
                    return (false, false);
                };
                let Some(file_end) = file_pos.checked_add(declared_usize) else {
                    return (false, false);
                };
                let Some(aligned_end) = round_up_tar_block(file_end) else {
                    return (false, false);
                };
                if aligned_end > tar_slice.len() {
                    return (false, false);
                }
                let block_pad = &tar_slice[file_end..aligned_end];
                if block_pad.iter().any(|&b| b != 0) {
                    if bytes_have_pii_any_encoding(block_pad) {
                        return (true, true);
                    }
                    return (false, false);
                }
                expected_pos = aligned_end;

                if entry_type.is_dir() {
                    if declared == 0 {
                        continue;
                    }
                    if total_scanned.saturating_add(declared_usize) > scan_limit {
                        return (false, false);
                    }
                    let rem = scan_limit.saturating_sub(total_scanned);
                    let mut inner = Vec::new();
                    if entry
                        .take((rem as u64).saturating_add(1))
                        .read_to_end(&mut inner)
                        .is_err()
                    {
                        return (false, false);
                    }
                    total_scanned = total_scanned.saturating_add(inner.len());
                    if total_scanned > scan_limit {
                        return (false, false);
                    }
                    let (m_pii, _) = inspect_archive_member_for_pii(
                        &inner,
                        &name,
                        max_parse_rows,
                        max_pdf_pages,
                        max_pdf_chars,
                        allow_pdftotext_fallback,
                    );
                    if m_pii {
                        return (true, true);
                    }
                    // Fail closed on non-empty TAR directory entries.
                    return (false, false);
                }
                if !entry_type.is_file() {
                    if declared_usize > 0
                        && bytes_have_pii_any_encoding(&tar_slice[file_pos..file_end])
                    {
                        return (true, true);
                    }
                    return (false, false);
                }
                if total_scanned.saturating_add(declared_usize) > scan_limit {
                    return (false, false);
                }
                let rem = scan_limit.saturating_sub(total_scanned);
                let mut inner = Vec::new();
                if entry
                    .take((rem as u64).saturating_add(1))
                    .read_to_end(&mut inner)
                    .is_err()
                {
                    return (false, false);
                }
                total_scanned = total_scanned.saturating_add(inner.len());
                if total_scanned > scan_limit {
                    return (false, false);
                }
                let (m_pii, m_ok) = inspect_archive_member_for_pii(
                    &inner,
                    &name,
                    max_parse_rows,
                    max_pdf_pages,
                    max_pdf_chars,
                    allow_pdftotext_fallback,
                );
                if m_pii {
                    return (true, true);
                }
                if !m_ok {
                    return (false, false);
                }
            }
            // Scan/reject any non-zero trailing bytes after the final parsed TAR entry (e.g.
            // payload smuggled after the first 512-byte all-zero EOF block).
            let trailing = &tar_slice[expected_pos..];
            if trailing.iter().any(|&b| b != 0) {
                if bytes_have_pii_any_encoding(trailing) {
                    return (true, true);
                }
                return (false, false);
            }
            (false, true)
        }
        _ => (false, false),
    }
}

// ============================================================================
// Archive dispatch helpers (ZIP / TAR / GZIP)
// ============================================================================

struct DispatchResult {
    records: Vec<Map<String, Value>>,
    raw_text: String,
    parsed_json: Option<Value>,
    resolved_fmt: String,
    source_locator: Option<String>,
}

struct ParsedArchiveMember {
    records: Vec<Map<String, Value>>,
    preview: String,
    payload: Option<Value>,
    format: String,
}

#[allow(clippy::too_many_arguments)]
fn parse_archive_member_bytes(
    inner: &[u8],
    member_name: &str,
    source_ref: &str,
    extract_html_text: bool,
    assume_currency_inr: bool,
    max_parse_rows: usize,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    allow_pdftotext_fallback: Option<bool>,
) -> Result<ParsedArchiveMember, ConnectorError> {
    let lower_m = member_name.to_ascii_lowercase();
    let (mut recs, preview, payload, fmt) = if lower_m.ends_with(".pdf") || has_pdf_magic(inner) {
        let (r, p, _) = parse_pdf_bytes(
            inner,
            source_ref,
            max_pdf_pages,
            max_pdf_chars,
            allow_pdftotext_fallback,
        )?;
        (r, p, None, "pdf".to_string())
    } else if lower_m.ends_with(".json") {
        let pj =
            parse_json_bytes_with_opts(inner, source_ref, max_parse_rows, assume_currency_inr)?;
        (pj.records, pj.preview, pj.payload, pj.format)
    } else if lower_m.ends_with(".jsonl") || lower_m.ends_with(".ndjson") {
        let (r, p, f) =
            parse_jsonl_bytes_with_opts(inner, source_ref, max_parse_rows, assume_currency_inr)?;
        (r, p, None, f)
    } else if lower_m.ends_with(".csv") || lower_m.ends_with(".tsv") {
        let (r, p) =
            parse_csv_bytes_with_opts(inner, source_ref, max_parse_rows, assume_currency_inr)?;
        (r, p, None, "csv".to_string())
    } else if lower_m.ends_with(".html") || lower_m.ends_with(".htm") {
        if extract_html_text {
            let visible = extract_html_visible_text(inner, max_pdf_chars);
            let mut rec = Map::new();
            rec.insert("page".into(), Value::Number(1u64.into()));
            rec.insert("raw_text".into(), Value::String(visible.clone()));
            rec.insert("source_ref".into(), Value::String(source_ref.to_string()));
            rec.insert(
                "source_url".into(),
                Value::String(if is_http_url(source_ref) {
                    source_ref.to_string()
                } else {
                    String::new()
                }),
            );
            rec.insert("source_format".into(), Value::String("html".into()));
            rec.insert(
                "jurisdiction".into(),
                Value::String(infer_ocds_jurisdiction(source_ref, None)),
            );
            let prev = truncate_chars(&visible, 65_536);
            (vec![rec], prev, None, "html".to_string())
        } else {
            let (r, p, f) = parse_html_bytes(inner, source_ref, max_parse_rows)?;
            (r, p, None, f)
        }
    } else {
        let raw_txt = decode_utf8_sig_lossy(inner);
        let prev = truncate_chars(&raw_txt, 65_536);
        let mut rec = Map::new();
        rec.insert("raw_text".into(), Value::String(raw_txt));
        rec.insert("page".into(), Value::Number(1u64.into()));
        rec.insert("source_ref".into(), Value::String(source_ref.to_string()));
        rec.insert("source_format".into(), Value::String("txt".into()));
        (vec![rec], prev, None, "txt".to_string())
    };

    for r in &mut recs {
        r.entry("archive_member".to_string())
            .or_insert_with(|| Value::String(member_name.to_string()));
    }
    Ok(ParsedArchiveMember {
        records: recs,
        preview,
        payload,
        format: fmt,
    })
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn parse_tar_bytes(
    raw_bytes: &[u8],
    source_ref: &str,
    archive_member: Option<&str>,
    extract_html_text: bool,
    assume_currency_inr: bool,
    max_decompressed_bytes: usize,
    max_compression_ratio: f64,
    max_zip_members: usize,
    max_parse_rows: usize,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    allow_pdftotext_fallback: Option<bool>,
    budget: &mut DecompressionBudget,
) -> Result<DispatchResult, ConnectorError> {
    parse_tar_bytes_with_budget_mode(
        raw_bytes,
        source_ref,
        archive_member,
        extract_html_text,
        assume_currency_inr,
        max_decompressed_bytes,
        max_compression_ratio,
        max_zip_members,
        max_parse_rows,
        max_pdf_pages,
        max_pdf_chars,
        allow_pdftotext_fallback,
        budget,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_tar_bytes_with_budget_mode(
    raw_bytes: &[u8],
    source_ref: &str,
    archive_member: Option<&str>,
    extract_html_text: bool,
    assume_currency_inr: bool,
    max_decompressed_bytes: usize,
    max_compression_ratio: f64,
    max_zip_members: usize,
    max_parse_rows: usize,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    allow_pdftotext_fallback: Option<bool>,
    budget: &mut DecompressionBudget,
    tar_already_budgeted: bool,
) -> Result<DispatchResult, ConnectorError> {
    let is_gzipped = raw_bytes.starts_with(&[0x1f, 0x8b]);
    let owned_tar: Vec<u8>;
    let tar_slice: &[u8] = if is_gzipped {
        owned_tar = decompress_gzip_bounded(
            raw_bytes,
            source_ref,
            max_decompressed_bytes,
            max_compression_ratio,
            Some(budget),
        )?;
        &owned_tar
    } else {
        raw_bytes
    };

    let regular_members = inspect_tar_members(tar_slice, max_zip_members, source_ref)?;
    let ordered_names: Vec<String> = regular_members.iter().map(|m| m.name.clone()).collect();

    let chosen_name: Option<String> = if let Some(req) = archive_member {
        match select_archive_member(&ordered_names, req)? {
            Some(m) => Some(m),
            None => {
                return Ok(DispatchResult {
                    records: Vec::new(),
                    raw_text: String::new(),
                    parsed_json: None,
                    resolved_fmt: "tar".to_string(),
                    source_locator: Some(format!("tar_member_missing={req}")),
                });
            }
        }
    } else {
        const EXT_GROUPS: &[&[&str]] = &[
            &[".pdf"],
            &[".json"],
            &[".jsonl", ".ndjson"],
            &[".csv"],
            &[".tsv"],
            &[".html", ".htm"],
            &[".txt"],
        ];
        let mut found = None;
        for group in EXT_GROUPS {
            if let Some(m) = ordered_names.iter().find(|n| {
                let low = n.to_ascii_lowercase();
                group.iter().any(|ext| low.ends_with(ext))
            }) {
                found = Some(m.clone());
                break;
            }
        }
        found
    };

    let Some(chosen) = chosen_name else {
        return Ok(DispatchResult {
            records: Vec::new(),
            raw_text: String::new(),
            parsed_json: None,
            resolved_fmt: "tar".to_string(),
            source_locator: Some("tar=empty".to_string()),
        });
    };

    let Some(meta) = regular_members.iter().find(|m| m.name == chosen) else {
        return Ok(DispatchResult {
            records: Vec::new(),
            raw_text: String::new(),
            parsed_json: None,
            resolved_fmt: "tar".to_string(),
            source_locator: Some(format!("tar_member={chosen}")),
        });
    };

    let already_charged = is_gzipped || tar_already_budgeted;
    let member_limit = if already_charged {
        max_decompressed_bytes
    } else {
        max_decompressed_bytes.min(budget.remaining_bytes())
    };
    let (_, inner) = read_tar_member_bounded(tar_slice, meta.entry_index, member_limit)?;
    if !already_charged {
        budget.consume(inner.len(), &chosen)?;
    }
    let parsed = parse_archive_member_bytes(
        &inner,
        &chosen,
        source_ref,
        extract_html_text,
        assume_currency_inr,
        max_parse_rows,
        max_pdf_pages,
        max_pdf_chars,
        allow_pdftotext_fallback,
    )?;
    Ok(DispatchResult {
        records: parsed.records,
        raw_text: parsed.preview,
        parsed_json: parsed.payload,
        resolved_fmt: parsed.format,
        source_locator: Some(format!("tar_member={chosen}")),
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_zip_bytes(
    raw_bytes: &[u8],
    source_ref: &str,
    archive_member: Option<&str>,
    extract_html_text: bool,
    assume_currency_inr: bool,
    max_decompressed_bytes: usize,
    max_compression_ratio: f64,
    max_zip_members: usize,
    max_parse_rows: usize,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    allow_pdftotext_fallback: Option<bool>,
    budget: &mut DecompressionBudget,
) -> Result<DispatchResult, ConnectorError> {
    let mut archive = ZipArchive::new(Cursor::new(raw_bytes))
        .map_err(|e| ConnectorError::Parse(format!("Invalid ZIP archive: {e}")))?;
    if archive.has_duplicate_names() {
        return Err(ConnectorError::UnsafeArchivePath(
            "ZIP archive contains duplicate member names.".to_string(),
        ));
    }
    if archive.len() > max_zip_members {
        return Err(ConnectorError::SizeLimitExceeded(format!(
            "ZIP archive has {} members, exceeding cap of {max_zip_members}.",
            archive.len()
        )));
    }
    let mut members: Vec<String> = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::with_capacity(archive.len());
    let mut seen_norm_names: HashSet<String> = HashSet::with_capacity(archive.len());
    for i in 0..archive.len() {
        let Some(Ok(name)) = archive.name_for_index(i) else {
            return Err(ConnectorError::UnsafeArchivePath(
                "ZIP archive contains unreadable member name.".to_string(),
            ));
        };
        let owned = name.into_owned();
        let norm = owned
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_string();
        if !seen_names.insert(owned.clone()) || !seen_norm_names.insert(norm) {
            return Err(ConnectorError::UnsafeArchivePath(
                "ZIP archive contains duplicate or shadowing member names.".to_string(),
            ));
        }
        if !owned.ends_with('/') && !is_ignorable_archive_entry(&owned) {
            members.push(owned);
        }
    }

    if archive_member.is_none() && members.iter().any(|m| m == "xl/workbook.xml") {
        let parsed = parse_xlsx_bytes_with_opts(
            raw_bytes,
            source_ref,
            max_decompressed_bytes,
            max_compression_ratio,
            max_zip_members,
            max_parse_rows,
            Some(budget),
            assume_currency_inr,
        )?;
        return Ok(DispatchResult {
            records: parsed.records,
            raw_text: parsed.preview,
            parsed_json: None,
            resolved_fmt: parsed.format,
            source_locator: Some(parsed.source_locator),
        });
    }

    if let Some(req) = archive_member {
        let Some(chosen) = select_archive_member(&members, req)? else {
            return Ok(DispatchResult {
                records: Vec::new(),
                raw_text: String::new(),
                parsed_json: None,
                resolved_fmt: "zip".to_string(),
                source_locator: Some(format!("zip_member_missing={req}")),
            });
        };
        let rem = budget.remaining_bytes();
        let inner = read_zip_member_by_name_bounded(
            &mut archive,
            &chosen,
            rem,
            max_compression_ratio,
            Some(budget),
        )?;
        let parsed = parse_archive_member_bytes(
            &inner,
            &chosen,
            source_ref,
            extract_html_text,
            assume_currency_inr,
            max_parse_rows,
            max_pdf_pages,
            max_pdf_chars,
            allow_pdftotext_fallback,
        )?;
        return Ok(DispatchResult {
            records: parsed.records,
            raw_text: parsed.preview,
            parsed_json: parsed.payload,
            resolved_fmt: parsed.format,
            source_locator: Some(format!("zip_member={chosen}")),
        });
    }

    // Priority order matching Python: .json -> .jsonl/.ndjson -> .csv/.tsv -> .pdf -> .html/.htm -> .txt
    const PRIORITY_GROUPS: &[&[&str]] = &[
        &[".json"],
        &[".jsonl", ".ndjson"],
        &[".csv"],
        &[".tsv"],
        &[".pdf"],
        &[".html", ".htm"],
        &[".txt"],
    ];
    for group in PRIORITY_GROUPS {
        if let Some(chosen) = members.iter().find(|m| {
            let low = m.to_ascii_lowercase();
            group.iter().any(|ext| low.ends_with(ext))
        }) {
            let rem = budget.remaining_bytes();
            let inner = read_zip_member_by_name_bounded(
                &mut archive,
                chosen,
                rem,
                max_compression_ratio,
                Some(budget),
            )?;
            let parsed = parse_archive_member_bytes(
                &inner,
                chosen,
                source_ref,
                extract_html_text,
                assume_currency_inr,
                max_parse_rows,
                max_pdf_pages,
                max_pdf_chars,
                allow_pdftotext_fallback,
            )?;
            return Ok(DispatchResult {
                records: parsed.records,
                raw_text: parsed.preview,
                parsed_json: parsed.payload,
                resolved_fmt: parsed.format,
                source_locator: Some(format!("zip_member={chosen}")),
            });
        }
    }

    Ok(DispatchResult {
        records: Vec::new(),
        raw_text: String::new(),
        parsed_json: None,
        resolved_fmt: "zip".to_string(),
        source_locator: Some("zip=empty".to_string()),
    })
}

#[allow(clippy::too_many_arguments)]
fn dispatch_parsed_bytes(
    payload_bytes: &[u8],
    reference: &str,
    fmt_name: &str,
    requested_archive_member: Option<&str>,
    wants_html_visible_text: bool,
    assume_currency_inr: bool,
    max_decompressed_bytes: usize,
    max_compression_ratio: f64,
    max_zip_members: usize,
    max_parse_rows: usize,
    max_pdf_pages: usize,
    max_pdf_chars: usize,
    allow_pdftotext_fallback: Option<bool>,
    budget: &mut DecompressionBudget,
    tar_already_budgeted: bool,
) -> Result<DispatchResult, ConnectorError> {
    match fmt_name {
        "tar" => parse_tar_bytes_with_budget_mode(
            payload_bytes,
            reference,
            requested_archive_member,
            wants_html_visible_text,
            assume_currency_inr,
            max_decompressed_bytes,
            max_compression_ratio,
            max_zip_members,
            max_parse_rows,
            max_pdf_pages,
            max_pdf_chars,
            allow_pdftotext_fallback,
            budget,
            tar_already_budgeted,
        ),
        "csv" => {
            let (records, raw_text) = parse_csv_bytes_with_opts(
                payload_bytes,
                reference,
                max_parse_rows,
                assume_currency_inr,
            )?;
            let locator = if records.is_empty() {
                "rows=0".to_string()
            } else {
                format!("rows=1-{}", records.len())
            };
            Ok(DispatchResult {
                records,
                raw_text,
                parsed_json: None,
                resolved_fmt: "csv".to_string(),
                source_locator: Some(locator),
            })
        }
        "jsonl" => {
            let (records, raw_text, fmt) = parse_jsonl_bytes_with_opts(
                payload_bytes,
                reference,
                max_parse_rows,
                assume_currency_inr,
            )?;
            let locator = if records.is_empty() {
                "records=0".to_string()
            } else {
                format!("records=1-{}", records.len())
            };
            Ok(DispatchResult {
                records,
                raw_text,
                parsed_json: None,
                resolved_fmt: fmt,
                source_locator: Some(locator),
            })
        }
        "xlsx" => {
            let parsed = parse_xlsx_bytes_with_opts(
                payload_bytes,
                reference,
                max_decompressed_bytes,
                max_compression_ratio,
                max_zip_members,
                max_parse_rows,
                Some(budget),
                assume_currency_inr,
            )?;
            Ok(DispatchResult {
                records: parsed.records,
                raw_text: parsed.preview,
                parsed_json: None,
                resolved_fmt: parsed.format,
                source_locator: Some(parsed.source_locator),
            })
        }
        "zip" => parse_zip_bytes(
            payload_bytes,
            reference,
            requested_archive_member,
            wants_html_visible_text,
            assume_currency_inr,
            max_decompressed_bytes,
            max_compression_ratio,
            max_zip_members,
            max_parse_rows,
            max_pdf_pages,
            max_pdf_chars,
            allow_pdftotext_fallback,
            budget,
        ),
        "json" => {
            let pj = parse_json_bytes_with_opts(
                payload_bytes,
                reference,
                max_parse_rows,
                assume_currency_inr,
            )?;
            let locator = if pj.records.is_empty() {
                "records=0".to_string()
            } else {
                format!("records=1-{}", pj.records.len())
            };
            Ok(DispatchResult {
                records: pj.records,
                raw_text: pj.preview,
                parsed_json: pj.payload,
                resolved_fmt: pj.format,
                source_locator: Some(locator),
            })
        }
        "html" => {
            let (mut records, mut raw_text, mut resolved_fmt) =
                parse_html_bytes(payload_bytes, reference, max_parse_rows)?;
            let locator = if wants_html_visible_text {
                let visible = extract_html_visible_text(payload_bytes, max_pdf_chars);
                let mut body_rec = Map::new();
                body_rec.insert("page".into(), Value::Number(1u64.into()));
                body_rec.insert("raw_text".into(), Value::String(visible.clone()));
                body_rec.insert("source_ref".into(), Value::String(reference.to_string()));
                body_rec.insert(
                    "source_url".into(),
                    Value::String(if is_http_url(reference) {
                        reference.to_string()
                    } else {
                        String::new()
                    }),
                );
                body_rec.insert("source_format".into(), Value::String("html".into()));
                body_rec.insert(
                    "jurisdiction".into(),
                    Value::String(infer_ocds_jurisdiction(reference, None)),
                );
                records.insert(0, body_rec);
                raw_text = truncate_chars(&visible, 65_536);
                resolved_fmt = "html".to_string();
                "html_body".to_string()
            } else if records.is_empty() {
                "table_rows=0".to_string()
            } else {
                format!("table_rows=1-{}", records.len())
            };
            Ok(DispatchResult {
                records,
                raw_text,
                parsed_json: None,
                resolved_fmt,
                source_locator: Some(locator),
            })
        }
        "xml" => {
            let raw_text = check_xml_safe(payload_bytes, reference)?;
            let mut rec = Map::new();
            rec.insert("raw_text".into(), Value::String(raw_text.clone()));
            rec.insert("page".into(), Value::Number(1u64.into()));
            rec.insert("source_ref".into(), Value::String(reference.to_string()));
            rec.insert("source_format".into(), Value::String("xml".into()));
            Ok(DispatchResult {
                records: vec![rec],
                raw_text,
                parsed_json: None,
                resolved_fmt: "xml".to_string(),
                source_locator: Some("xml".to_string()),
            })
        }
        "pdf" => {
            let (records, raw_text, locator) = parse_pdf_bytes(
                payload_bytes,
                reference,
                max_pdf_pages,
                max_pdf_chars,
                allow_pdftotext_fallback,
            )?;
            Ok(DispatchResult {
                records,
                raw_text,
                parsed_json: None,
                resolved_fmt: "pdf".to_string(),
                source_locator: Some(locator),
            })
        }
        other => {
            let raw_text = decode_utf8_sig_lossy(payload_bytes);
            let stripped = raw_text.trim_start();
            if stripped.starts_with('{') || stripped.starts_with('[') {
                let pj = parse_json_bytes_with_opts(
                    payload_bytes,
                    reference,
                    max_parse_rows,
                    assume_currency_inr,
                )?;
                let locator = if pj.records.is_empty() {
                    "records=0".to_string()
                } else {
                    format!("records=1-{}", pj.records.len())
                };
                Ok(DispatchResult {
                    records: pj.records,
                    raw_text: pj.preview,
                    parsed_json: pj.payload,
                    resolved_fmt: pj.format,
                    source_locator: Some(locator),
                })
            } else {
                let mut rec = Map::new();
                rec.insert("raw_text".into(), Value::String(raw_text.clone()));
                rec.insert("page".into(), Value::Number(1u64.into()));
                rec.insert("source_ref".into(), Value::String(reference.to_string()));
                Ok(DispatchResult {
                    records: vec![rec],
                    raw_text,
                    parsed_json: None,
                    resolved_fmt: other.to_string(),
                    source_locator: Some("page=1".to_string()),
                })
            }
        }
    }
}

// ============================================================================
// Secondary joins (Electoral Bonds <-> MCA CSR), filters, demo detection, provenance
// ============================================================================

/// Return `(strict_normalized_name, core_normalized_name)` for corporate registry matching.
pub fn normalize_company_name(name: &str) -> (String, String) {
    let upper = name.to_ascii_uppercase();
    let without_ms = MS_PREFIX_RE.replace(&upper, "");
    let replaced = without_ms
        .replace('&', " AND ")
        .replace("'S", "S")
        .replace('’', "'")
        .replace("'S", "S");
    let cleaned = NON_ALNUM_WS_RE.replace_all(&replaced, " ");

    let tokens: Vec<&str> = cleaned
        .split_whitespace()
        .map(|tok| match tok {
            "LTD" => "LIMITED",
            "PVT" => "PRIVATE",
            "CORPN" | "CORP" => "CORPORATION",
            "IND" | "INDS" => "INDUSTRIES",
            "PHARM" | "PHARMA" => "PHARMACEUTICALS",
            "LABS" => "LABORATORIES",
            "MFG" => "MANUFACTURING",
            "CO" => "COMPANY",
            other => other,
        })
        .collect();
    let strict = tokens.join(" ");
    let core_tokens: Vec<&str> = tokens
        .iter()
        .copied()
        .filter(|t| !CORPORATE_SUFFIX_STOPWORDS.contains(t))
        .collect();
    let core = if core_tokens.is_empty() {
        strict.clone()
    } else {
        core_tokens.join(" ")
    };
    (strict, core)
}

/// One company after reconciling published totals and underlying line items.
#[derive(Debug, Clone)]
pub struct CsrEntry {
    pub cin: String,
    pub company_name: String,
    pub csr_total_inr: f64,
    pub csr_rank: Option<i64>,
}

/// Shared by dataset enrichment and direct M8 runs.
#[derive(Default)]
pub struct CsrLookup {
    pub strict_map: HashMap<String, Vec<CsrEntry>>,
    pub core_map: HashMap<String, Vec<CsrEntry>>,
    pub cin_map: HashMap<String, CsrEntry>,
}

#[derive(Default)]
struct CsrAccumulator {
    names: BTreeSet<String>,
    published_inr: Option<f64>,
    line_items_inr: Vec<f64>,
    rank: Option<i64>,
}

pub fn build_csr_lookup(secondary_records: &[Map<String, Value>]) -> CsrLookup {
    // A company name and a CIN with the same spelling are different keys.
    let mut companies: BTreeMap<(Option<String>, String), CsrAccumulator> = BTreeMap::new();
    for row in secondary_records {
        let name = registry_field(row, &["company_name", "Company Name"]).unwrap_or_default();
        let ids = source_company_ids(row, &["cin", "CIN"]);
        if ids.len() > 1 {
            continue;
        }
        let cin = ids.into_iter().next();
        if name.is_empty() && cin.is_none() {
            continue;
        }
        let name_key = if cin.is_none() {
            name.to_uppercase()
        } else {
            String::new()
        };
        let company = companies.entry((cin, name_key)).or_default();
        if !name.is_empty() {
            company.names.insert(name);
        }
        if let Some(rank) = to_int_opt(row.get("csr_total_rank")).filter(|&r| r > 0) {
            company.rank = Some(company.rank.map_or(rank, |prev| prev.min(rank)));
        }

        let published = to_float_opt_strict(row.get("csr_total"))
            .map(|v| v * 10_000_000.0)
            .filter(|&v| v.is_finite() && v >= 0.0);
        if let Some(total) = published {
            company.published_inr =
                Some(company.published_inr.map_or(total, |prev| prev.max(total)));
        } else if let Some(item) = to_float_opt_strict(row.get("spent"))
            .filter(|&v| v > 0.0)
            .or_else(|| to_float_opt_strict(row.get("outlay")).filter(|&v| v > 0.0))
        {
            company.line_items_inr.push(item);
        }
    }

    let mut lookup = CsrLookup::default();
    for ((cin, _), mut company) in companies {
        // A reported crore total takes precedence regardless of the position
        // of rupee-denominated detail rows in the export.
        let total = company.published_inr.unwrap_or_else(|| {
            company.line_items_inr.sort_by(f64::total_cmp);
            let sum: f64 = company.line_items_inr.iter().sum();
            if sum.is_finite() {
                sum
            } else {
                0.0
            }
        });
        let entry = CsrEntry {
            cin: cin.unwrap_or_default(),
            company_name: company.names.first().cloned().unwrap_or_default(),
            csr_total_inr: total,
            csr_rank: company.rank,
        };
        if !entry.cin.is_empty() {
            lookup.cin_map.insert(entry.cin.clone(), entry.clone());
        }
        // Several attested names can normalize to the same key for one CIN.
        let mut strict_keys = BTreeSet::new();
        let mut core_keys = BTreeSet::new();
        for name in company.names {
            let (strict, core) = normalize_company_name(&name);
            let entry = CsrEntry {
                company_name: name,
                ..entry.clone()
            };
            if !strict.is_empty() && strict_keys.insert(strict.clone()) {
                lookup
                    .strict_map
                    .entry(strict)
                    .or_default()
                    .push(entry.clone());
            }
            if core.len() >= 6 && core_keys.insert(core.clone()) {
                lookup.core_map.entry(core).or_default().push(entry.clone());
            }
        }
    }
    lookup
}

fn round_dp(val: f64, factor: f64) -> Value {
    Number::from_f64((val * factor).round() / factor)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

pub fn usable_registry_text(value: &str) -> bool {
    value.chars().any(|ch| ch.is_alphanumeric() && ch != '0')
        && !matches!(
            value
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase()
                .as_str(),
            "na" | "n/a"
                | "n.a."
                | "nil"
                | "null"
                | "unknown"
                | "none"
                | "not available"
                | "not applicable"
                | "not provided"
                | "not disclosed"
                | "not specified"
        )
}

pub fn registry_field(rec: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        let value = rec.get(*key)?;
        if !value.is_string() && !value.is_number() {
            return None;
        }
        let field = val_to_str(Some(value));
        usable_registry_text(&field).then_some(field)
    })
}

/// Source identifiers stay separate from anything derived from a CSR match.
pub fn source_company_ids(row: &Map<String, Value>, keys: &[&str]) -> BTreeSet<String> {
    keys.iter()
        .filter_map(|key| row.get(*key)?.as_str())
        .map(|id| id.trim().to_uppercase())
        .filter(|id| usable_registry_text(id))
        .collect()
}

impl CsrLookup {
    pub fn is_empty(&self) -> bool {
        self.strict_map.is_empty() && self.cin_map.is_empty()
    }

    /// Recompute the link from primary fields whenever the reference table is available.
    pub fn enrich(&self, row: &mut Map<String, Value>) -> bool {
        if self.is_empty() {
            return false;
        }
        let ids = source_company_ids(row, &["bond_source_cin", "cin", "CIN"]);
        let source = ids.first();
        let purchaser = registry_field(
            row,
            &[
                "purchaser_name",
                "Name of the Purchaser",
                "vendor_name",
                "company_name",
            ],
        )
        .unwrap_or_default();
        if purchaser.is_empty() && ids.is_empty() {
            return false;
        }
        for key in [
            "matched_csr_cin",
            "csr_company_name",
            "csr_total_inr",
            "csr_total_crore",
            "csr_rank",
            "join_basis",
            "join_match_tier",
            "exact_identifier_verified",
            "join_ambiguous",
            "join_candidate_count",
            "join_candidate_cins",
            "join_candidate_names",
            "matched_normalized_key",
        ] {
            row.remove(key);
        }
        let (strict, core) = normalize_company_name(&purchaser);
        let (candidates, tier, normalized_key): (&[CsrEntry], _, _) = if ids.len() > 1 {
            row.insert("join_basis".into(), Value::String("conflicting_cin".into()));
            return false;
        } else if let Some(known) = source.and_then(|id| self.cin_map.get(id)) {
            (std::slice::from_ref(known), "exact_cin", None)
        } else if let Some(candidates) = self.strict_map.get(&strict) {
            (candidates, "strict_normalized_name", Some(strict))
        } else if let Some(candidates) = self.core_map.get(&core) {
            (candidates, "core_normalized_name", Some(core))
        } else {
            row.insert("join_basis".into(), Value::String("unmatched".into()));
            return false;
        };
        if source.is_some_and(|id| candidates.iter().any(|c| !c.cin.is_empty() && &c.cin != id)) {
            row.insert("join_basis".into(), Value::String("conflicting_cin".into()));
            return false;
        }
        let exact = normalized_key.is_none();
        let ambiguous = candidates.len() > 1;
        let names: BTreeSet<_> = candidates
            .iter()
            .map(|c| &c.company_name)
            .filter(|n| !n.is_empty())
            .collect();
        let cins: BTreeSet<_> = candidates
            .iter()
            .map(|c| &c.cin)
            .filter(|n| !n.is_empty())
            .collect();
        row.insert("bond_source_cin".into(), serde_json::json!(source));
        row.insert(
            "join_basis".into(),
            Value::String(
                if exact {
                    "exact_cin"
                } else {
                    "normalized_name"
                }
                .into(),
            ),
        );
        row.insert("join_match_tier".into(), Value::String(tier.into()));
        if let Some(key) = normalized_key {
            row.insert("matched_normalized_key".into(), Value::String(key));
        }
        row.insert("exact_identifier_verified".into(), Value::Bool(exact));
        row.insert("join_ambiguous".into(), Value::Bool(ambiguous));
        row.insert(
            "join_candidate_count".into(),
            serde_json::json!(candidates.len()),
        );
        row.insert("join_candidate_cins".into(), serde_json::json!(cins));
        row.insert("join_candidate_names".into(), serde_json::json!(names));
        if let [company] = candidates {
            row.insert(
                "matched_csr_cin".into(),
                serde_json::json!((!company.cin.is_empty()).then_some(&company.cin)),
            );
            row.insert(
                "csr_company_name".into(),
                serde_json::json!(
                    (!company.company_name.is_empty()).then_some(&company.company_name)
                ),
            );
            row.insert(
                "csr_total_inr".into(),
                round_dp(company.csr_total_inr, 100.0),
            );
            row.insert(
                "csr_total_crore".into(),
                round_dp(company.csr_total_inr / 10_000_000.0, 10_000.0),
            );
            if let Some(rank) = company.csr_rank {
                row.insert("csr_rank".into(), Value::Number(rank.into()));
            }
        } else {
            for key in [
                "matched_csr_cin",
                "csr_company_name",
                "csr_total_inr",
                "csr_total_crore",
            ] {
                row.insert(key.into(), Value::Null);
            }
        }
        true
    }
}

fn join_secondary_records(
    primary_records: Vec<Map<String, Value>>,
    secondary_records: &[Map<String, Value>],
    secondary_ref: &str,
    secondary_sha256: &str,
) -> Vec<Map<String, Value>> {
    let lookup = build_csr_lookup(secondary_records);
    if lookup.is_empty() {
        return primary_records;
    }
    primary_records
        .into_iter()
        .map(|mut row| {
            if lookup.enrich(&mut row) {
                row.insert(
                    "secondary_source_url".into(),
                    Value::String(secondary_ref.to_string()),
                );
                row.insert(
                    "secondary_sha256".into(),
                    Value::String(secondary_sha256.to_string()),
                );
            }
            row
        })
        .collect()
}

fn apply_context_filters(
    mut records: Vec<Map<String, Value>>,
    context: &Map<String, Value>,
) -> Vec<Map<String, Value>> {
    if context.is_empty() {
        return records;
    }
    let buyer_filter = val_to_str(context.get("filter_buyer")).to_ascii_lowercase();
    if !buyer_filter.is_empty() {
        records.retain(|rec| {
            let buyer = [
                "buyer_name",
                "buyer/name",
                "entity_name",
                "ministry_name",
                "department",
            ]
            .into_iter()
            .map(|k| val_to_str(rec.get(k)))
            .find(|s| !s.is_empty())
            .unwrap_or_default()
            .to_ascii_lowercase();
            buyer.contains(&buyer_filter)
        });
    }
    if let Some(max_rows) = to_int_opt(context.get("max_rows")) {
        if max_rows > 0 {
            records.truncate(max_rows as usize);
        }
    }
    records
}

fn is_explicit_demo_bool(val: Option<&Value>, expected: bool) -> bool {
    match val {
        Some(Value::Bool(b)) => *b == expected,
        Some(Value::String(s)) => {
            let low = s.trim().to_ascii_lowercase();
            if expected {
                matches!(low.as_str(), "true" | "1" | "yes")
            } else {
                matches!(low.as_str(), "false" | "0" | "no")
            }
        }
        _ => false,
    }
}

fn detect_demo_sample(
    raw_text: &str,
    parsed_json: Option<&Value>,
    records: &[Map<String, Value>],
) -> bool {
    if let Some(val) = parsed_json {
        match val {
            Value::Object(obj) => {
                if is_explicit_demo_bool(obj.get("is_demo_sample"), true) {
                    return true;
                }
                if is_explicit_demo_bool(obj.get("is_demo_sample"), false) {
                    return false;
                }
                let badge = {
                    let b = val_to_str(obj.get("dataset_badge"));
                    if !b.is_empty() {
                        b
                    } else {
                        val_to_str(obj.get("notice"))
                    }
                }
                .to_ascii_uppercase();
                if badge.contains("[SAMPLE DEMO") || DEMO_SAMPLE_MARKER_RE.is_match(&badge) {
                    return true;
                }
            }
            Value::Array(arr) => {
                let mut saw_flag = false;
                let mut all_false = true;
                for item in arr {
                    if let Some(obj) = item.as_object() {
                        if let Some(v) = obj.get("is_demo_sample") {
                            if is_explicit_demo_bool(Some(v), true) {
                                return true;
                            }
                            if !v.is_null() {
                                saw_flag = true;
                                if !is_explicit_demo_bool(Some(v), false) {
                                    all_false = false;
                                }
                            }
                        }
                    }
                }
                if saw_flag && all_false {
                    return false;
                }
            }
            _ => {}
        }
    }
    if !records.is_empty() {
        let mut saw_flag = false;
        let mut all_false = true;
        for rec in records {
            if let Some(v) = rec.get("is_demo_sample") {
                if is_explicit_demo_bool(Some(v), true) {
                    return true;
                }
                if !val_to_str(Some(v)).is_empty() {
                    saw_flag = true;
                    if !is_explicit_demo_bool(Some(v), false) {
                        all_false = false;
                    }
                }
            }
        }
        if saw_flag && all_false {
            return false;
        }
    }
    let head = truncate_chars(raw_text, 2000);
    head.to_ascii_uppercase().contains("[SAMPLE DEMO DATASET]")
        || DEMO_SAMPLE_MARKER_RE.is_match(&head)
}

fn clamp_usize_cap(raw: Option<&Value>, ceiling: usize) -> usize {
    let Some(v) = to_int_opt(raw) else {
        return ceiling;
    };
    if v < 1 {
        1
    } else {
        (v as usize).min(ceiling)
    }
}

fn clamp_f64_cap(raw: Option<&Value>, ceiling: f64) -> f64 {
    let Some(v) = raw.and_then(|val| match val {
        Value::Bool(_) => None,
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }) else {
        return ceiling;
    };
    if !v.is_finite() {
        return ceiling;
    }
    v.clamp(1.0, ceiling)
}

fn host_matches(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

struct ResolvedProvenance {
    official_publisher: Option<String>,
    source_landing_page: Option<String>,
    mirror_name: Option<String>,
    retrieval_url: Option<String>,
    final_url: Option<String>,
    map: Map<String, Value>,
}

#[allow(clippy::too_many_arguments)]
fn resolve_provenance(
    source_ref: &str,
    final_url: Option<&str>,
    ctx: &Map<String, Value>,
    sha256: &str,
    expected_sha256: Option<&str>,
    digest_verified: Option<bool>,
    byte_size: u64,
    fetched_at: &str,
    source_locator: Option<&str>,
) -> ResolvedProvenance {
    let is_remote = is_http_url(source_ref);
    let resolved_final_url = final_url
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_http_url(s))
        .map(str::to_string);
    let parsed_ref = if is_remote {
        Url::parse(source_ref).ok()
    } else {
        None
    };
    let host = parsed_ref
        .as_ref()
        .and_then(|u| u.host_str())
        .map(|h| h.to_ascii_lowercase().trim_end_matches('.').to_string())
        .unwrap_or_default();
    let path_lower = parsed_ref
        .as_ref()
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_default();
    let is_github = matches!(
        host.as_str(),
        "raw.githubusercontent.com" | "github.com" | "www.github.com"
    );

    let mut inferred_publisher: Option<String> = None;
    let mut inferred_landing: Option<String> = None;
    let mut inferred_mirror: Option<String> = None;

    if is_github && path_lower.starts_with("/civicdatalab/assam-tenders-data/") {
        inferred_publisher =
            Some("Finance Department, Government of Assam (assamtenders.gov.in)".into());
        inferred_landing = Some("https://assam.open-contracting.in/datasets".into());
        inferred_mirror = Some("CivicDataLab GitHub Mirror".into());
    } else if is_github
        && path_lower.starts_with("/civicdatalab/himachal-pradesh-health-procurement-ocds/")
    {
        inferred_publisher = Some("Government of Himachal Pradesh (hptenders.gov.in)".into());
        inferred_landing = Some("https://hptenders.gov.in".into());
        inferred_mirror = Some("CivicDataLab GitHub Mirror".into());
    } else if is_github && path_lower.starts_with("/civicdatalab/assam-budget-obds/") {
        inferred_publisher = Some("Finance Department, Government of Assam".into());
        inferred_landing = Some("https://finance.assam.gov.in".into());
        inferred_mirror = Some("CivicDataLab GitHub Mirror (Assam-Budget-OBDS)".into());
    } else if is_github && path_lower.starts_with("/civicdatalab/child-budget-tracker/") {
        inferred_publisher = Some("Finance Department, Government of Andhra Pradesh".into());
        inferred_landing = Some("https://treasury.ap.gov.in".into());
        inferred_mirror = Some("CivicDataLab GitHub Mirror (child-budget-tracker)".into());
    } else if host == "d1jmc0u14z2tmp.cloudfront.net" || host_matches(&host, "cag.gov.in") {
        inferred_publisher = Some("Comptroller and Auditor General of India".into());
        inferred_landing = Some("https://cag.gov.in/en/audit-report".into());
        if host == "d1jmc0u14z2tmp.cloudfront.net" {
            inferred_mirror = Some("CAG CloudFront Distribution".into());
        }
    } else if host == "d1iqs11s118g8j.cloudfront.net" || host_matches(&host, "apfinance.gov.in") {
        inferred_publisher = Some("Finance Department, Government of Andhra Pradesh".into());
        inferred_landing = Some("https://apfinance.gov.in/".into());
        if host == "d1iqs11s118g8j.cloudfront.net" {
            inferred_mirror = Some("AP Finance CloudFront Distribution".into());
        }
    } else if host_matches(&host, "sebi.gov.in") {
        inferred_publisher = Some("Securities and Exchange Board of India (SEBI)".into());
        inferred_landing = Some("https://www.sebi.gov.in/".into());
    } else if host_matches(&host, "cci.gov.in") {
        inferred_publisher = Some("Competition Commission of India (CCI)".into());
        inferred_landing = Some("https://www.cci.gov.in/".into());
    } else if host_matches(&host, "trai.gov.in") {
        inferred_publisher = Some("Telecom Regulatory Authority of India (TRAI)".into());
        inferred_landing = Some("https://www.trai.gov.in/".into());
    } else if host_matches(&host, "microdata.gov.in") {
        inferred_publisher =
            Some("Ministry of Statistics & Programme Implementation (NSO Microdata)".into());
        inferred_landing = Some("https://microdata.gov.in/".into());
    } else if host_matches(&host, "gstcouncil.gov.in") {
        inferred_publisher = Some("Goods and Services Tax (GST) Council".into());
        inferred_landing = Some("https://gstcouncil.gov.in/".into());
    } else if host_matches(&host, "tn.gov.in") {
        inferred_publisher = Some("Government of Tamil Nadu".into());
        inferred_landing = Some("https://www.tn.gov.in/".into());
    } else if host_matches(&host, "finhry.gov.in") {
        inferred_publisher = Some("Finance Department, Government of Haryana".into());
        inferred_landing = Some("https://finhry.gov.in/".into());
    } else if host_matches(&host, "megfinance.gov.in") {
        inferred_publisher = Some("Finance Department, Government of Meghalaya".into());
        inferred_landing = Some("https://megfinance.gov.in/".into());
    } else if host_matches(&host, "meghalaya.gov.in") {
        inferred_publisher = Some("Government of Meghalaya".into());
        inferred_landing = Some("https://www.meghalaya.gov.in/".into());
    } else if host_matches(&host, "finance.rajasthan.gov.in") {
        inferred_publisher = Some("Finance Department, Government of Rajasthan".into());
        inferred_landing = Some("https://finance.rajasthan.gov.in/".into());
    } else if host_matches(&host, "finance.tripura.gov.in") {
        inferred_publisher = Some("Finance Department, Government of Tripura".into());
        inferred_landing = Some("https://finance.tripura.gov.in/".into());
    } else if host_matches(&host, "ica.tripura.gov.in") {
        inferred_publisher =
            Some("Information & Cultural Affairs Department, Government of Tripura".into());
        inferred_landing = Some("https://ica.tripura.gov.in/".into());
    } else if host_matches(&host, "dipr.mizoram.gov.in") {
        inferred_publisher =
            Some("Information & Public Relations Department, Government of Mizoram".into());
        inferred_landing = Some("https://dipr.mizoram.gov.in/".into());
    } else if host_matches(&host, "ipr.sikkim.gov.in") {
        inferred_publisher =
            Some("Information & Public Relations Department, Government of Sikkim".into());
        inferred_landing = Some("https://ipr.sikkim.gov.in/".into());
    } else if host_matches(&host, "wb.gov.in") {
        inferred_publisher = Some("Government of West Bengal".into());
        inferred_landing = Some("https://wb.gov.in/".into());
    } else if host_matches(&host, "ladakh.gov.in") {
        inferred_publisher = Some("Administration of Union Territory of Ladakh".into());
        inferred_landing = Some("https://ladakh.gov.in/".into());
    } else if host_matches(&host, "jkgad.nic.in") || host_matches(&host, "dipr.jk.gov.in") {
        inferred_publisher = Some("Government of Jammu & Kashmir".into());
        inferred_landing = Some(source_ref.to_string());
    } else if host_matches(&host, "cga.nic.in") {
        inferred_publisher = Some("Controller General of Accounts, Ministry of Finance".into());
        inferred_landing = Some(source_ref.to_string());
    } else if is_github && path_lower.starts_with("/saisantoshv3/electoral_bonds/") {
        inferred_publisher =
            Some("Election Commission of India / State Bank of India (SC WP(C) 880/2017)".into());
        inferred_landing = Some("https://www.eci.gov.in".into());
        inferred_mirror = Some("GitHub Mirror (saisantoshv3/electoral_bonds)".into());
    } else if is_github && path_lower.starts_with("/spfrantz/mca-csr-scraper/") {
        inferred_publisher = Some("Ministry of Corporate Affairs (National CSR Portal)".into());
        inferred_landing = Some("https://www.csr.gov.in".into());
        inferred_mirror = Some("GitHub Mirror (spfrantz/MCA-CSR-Scraper)".into());
    } else if is_github && path_lower.starts_with("/aditya-kr86/pmgsy_multiclass_ml/") {
        inferred_publisher = Some(
            "National Rural Infrastructure Development Agency (PMGSY OMMAS / data.gov.in)".into(),
        );
        inferred_landing = Some("https://ommas.nic.in".into());
        inferred_mirror = Some("GitHub Mirror (aditya-kr86/PMGSY_Multiclass_ML)".into());
    } else if is_github && path_lower.starts_with("/arpita-deb/nrega-data-analysis/") {
        inferred_publisher = Some("Ministry of Rural Development (MGNREGA MIS)".into());
        inferred_landing = Some("https://nrega.nic.in".into());
        inferred_mirror = Some("GitHub Mirror (Arpita-deb/NREGA-Data-Analysis)".into());
    } else if is_github && path_lower.starts_with("/vonter/india-mplads-works/") {
        inferred_publisher =
            Some("Ministry of Statistics & Programme Implementation (MPLADS)".into());
        inferred_landing = Some("https://mplads.mospi.gov.in".into());
        inferred_mirror = Some("GitHub Mirror (Vonter/india-mplads-works)".into());
    } else if is_github && path_lower.starts_with("/varnasr/policystack/") {
        inferred_publisher =
            Some("Union Budget / Ministry of Finance (unverified third-party mirror)".into());
        inferred_landing = Some("https://indiabudget.gov.in".into());
        inferred_mirror = Some("GitHub Mirror (Varnasr/PolicyStack)".into());
    } else if host_matches(&host, "sansad.in") || host_matches(&host, "rajyasabha.digital") {
        inferred_publisher = Some("Parliament of India (Digital Sansad)".into());
        inferred_landing = Some("https://sansad.in".into());
    } else if host_matches(&host, "nta.ac.in") {
        inferred_publisher = Some("National Testing Agency (NTA), Ministry of Education".into());
        inferred_landing = Some(source_ref.to_string());
    } else if host_matches(&host, "upsc.gov.in") {
        inferred_publisher = Some("Union Public Service Commission (UPSC)".into());
        inferred_landing = Some(source_ref.to_string());
    } else if host_matches(&host, "ssc.gov.in") || host_matches(&host, "ssc.nic.in") {
        inferred_publisher = Some("Staff Selection Commission (SSC), Government of India".into());
        inferred_landing = Some(source_ref.to_string());
    } else if host_matches(&host, "natboard.edu.in") {
        inferred_publisher =
            Some("National Board of Examinations in Medical Sciences (NBEMS)".into());
        inferred_landing = Some(source_ref.to_string());
    } else if host_matches(&host, "cbse.gov.in") {
        inferred_publisher = Some("Central Board of Secondary Education (CBSE)".into());
        inferred_landing = Some(source_ref.to_string());
    } else if host_matches(&host, "ibps.in") {
        inferred_publisher = Some("Institute of Banking Personnel Selection (IBPS)".into());
        inferred_landing = Some(source_ref.to_string());
    } else if host_matches(&host, "prsindia.org") {
        inferred_publisher = Some("PRS Legislative Research (Parliamentary Records)".into());
        inferred_landing = Some(source_ref.to_string());
    } else if host == "indian-supreme-court-judgments.s3.amazonaws.com" {
        inferred_publisher =
            Some("Supreme Court of India (eSCR Official Judgments Archive)".into());
        inferred_landing = Some("https://judgments.ecourts.gov.in/".into());
        inferred_mirror = Some("AWS Open Data Registry (indian-supreme-court-judgments)".into());
    } else if host == "indian-high-court-judgments.s3.amazonaws.com" {
        inferred_publisher =
            Some("High Courts of India (eCourts Official Judgments Archive)".into());
        inferred_landing = Some("https://judgments.ecourts.gov.in/".into());
        inferred_mirror = Some("AWS Open Data Registry (indian-high-court-judgments)".into());
    } else if host_matches(&host, "sci.gov.in") {
        inferred_publisher = Some("Supreme Court of India".into());
        inferred_landing = Some("https://www.sci.gov.in/".into());
    } else if host_matches(&host, "nhrc.nic.in") {
        inferred_publisher = Some("National Human Rights Commission of India (NHRC)".into());
        inferred_landing = Some("https://nhrc.nic.in/".into());
    } else if host_matches(&host, "nalsa.gov.in") {
        inferred_publisher = Some("National Legal Services Authority (NALSA)".into());
        inferred_landing = Some("https://nalsa.gov.in/".into());
    } else if host == "cdnbbsr.s3waas.gov.in" {
        inferred_publisher = Some(
            "National Informatics Centre (S3WaaS Official Government Document Repository)".into(),
        );
        inferred_landing = Some(source_ref.to_string());
    } else if host_matches(&host, "mha.gov.in") {
        inferred_publisher = Some("Ministry of Home Affairs, Government of India".into());
        inferred_landing = Some("https://www.mha.gov.in/".into());
    } else if host_matches(&host, "doj.gov.in") {
        inferred_publisher =
            Some("Department of Justice, Ministry of Law and Justice, Government of India".into());
        inferred_landing = Some("https://doj.gov.in/".into());
    } else if host_matches(&host, "eprisons.nic.in") {
        inferred_publisher =
            Some("ePrisons National Portal, NIC / Ministry of Home Affairs".into());
        inferred_landing = Some("https://eprisons.nic.in/".into());
    } else if host_matches(&host, "rbi.org.in") {
        inferred_publisher = Some("Reserve Bank of India".into());
        inferred_landing = Some(source_ref.to_string());
    } else if host_matches(&host, "pib.gov.in") {
        inferred_publisher = Some("Press Information Bureau, Government of India".into());
        inferred_landing = Some(source_ref.to_string());
    } else if host_matches(&host, "indiabudget.gov.in") {
        inferred_publisher = Some("Ministry of Finance, Government of India (Union Budget)".into());
        inferred_landing = Some("https://www.indiabudget.gov.in".into());
    } else if host_matches(&host, "open-contracting.in") {
        inferred_publisher = Some("Public Procurement Open Contracting India".into());
        inferred_landing = Some(source_ref.to_string());
        inferred_mirror = Some("CivicDataLab Open Contracting India".into());
    } else if host_matches(&host, "open-contracting.org") {
        inferred_publisher = Some("Open Contracting Partnership Data Registry (India OCDS)".into());
        inferred_landing = Some("https://data.open-contracting.org".into());
        inferred_mirror = Some("Open Contracting Partnership Data Registry".into());
    } else if is_github && path_lower.starts_with("/civicdatalab/flood-data-ecosystem-") {
        inferred_publisher =
            Some("State e-Procurement Portal (CivicDataLab IDS-DRR Open Data)".into());
        inferred_landing = Some("https://github.com/CivicDataLab".into());
        inferred_mirror = Some("GitHub Mirror (CivicDataLab IDS-DRR)".into());
    } else if host_matches(&host, "data.gov.in") {
        inferred_publisher = Some("Open Government Data (OGD) Platform India, NIC".into());
        inferred_landing = Some("https://data.gov.in".into());
    } else if host_matches(&host, "gem.gov.in") {
        inferred_publisher =
            Some("Government e-Marketplace (GeM), Ministry of Commerce & Industry".into());
        inferred_landing = Some("https://gem.gov.in".into());
    } else if host_matches(&host, "eprocure.gov.in") || host_matches(&host, "etenders.gov.in") {
        inferred_publisher =
            Some("Central Public Procurement Portal (CPPP), NIC / Ministry of Finance".into());
        inferred_landing = Some(format!("https://{host}"));
    } else if host_matches(&host, "worldbank.org") {
        inferred_publisher = Some("Indian Government (World Bank–assisted projects)".into());
        inferred_landing = Some("https://projects.worldbank.org".into());
    } else if host_matches(&host, "zenodo.org") {
        inferred_publisher = Some("Open Research Procurement Archive (Zenodo)".into());
        inferred_landing = Some(source_ref.to_string());
        inferred_mirror = Some("Zenodo".into());
    } else if host_matches(&host, "gov.in") || host_matches(&host, "nic.in") {
        inferred_publisher = Some(host.clone());
        inferred_landing = Some(source_ref.to_string());
    } else if is_github || host_matches(&host, "githubusercontent.com") {
        inferred_mirror = Some("GitHub Mirror".into());
        let ctx_land = {
            let s1 = val_to_str(ctx.get("source_landing_page"));
            if !s1.is_empty() {
                s1
            } else {
                val_to_str(ctx.get("source_url"))
            }
        };
        if !ctx_land.is_empty() {
            inferred_landing = Some(ctx_land);
        }
    } else if !is_remote {
        inferred_mirror = Some("local_file".into());
    }

    let official_publisher = {
        let c = val_to_str(ctx.get("official_publisher"));
        if !c.is_empty() {
            Some(c)
        } else {
            inferred_publisher
        }
    };
    let source_landing_page = {
        let c1 = val_to_str(ctx.get("source_landing_page"));
        let c2 = val_to_str(ctx.get("source_url"));
        if !c1.is_empty() {
            Some(c1)
        } else if !c2.is_empty() {
            Some(c2)
        } else {
            inferred_landing
        }
    };
    let mirror_name = {
        let c = val_to_str(ctx.get("mirror_name"));
        if !c.is_empty() {
            Some(c)
        } else {
            inferred_mirror
        }
    };
    let retrieval_url = if is_remote {
        let c = val_to_str(ctx.get("retrieval_url"));
        Some(if !c.is_empty() {
            c
        } else {
            source_ref.to_string()
        })
    } else {
        None
    };

    let mut prov = Map::new();
    prov.insert(
        "official_publisher".into(),
        official_publisher
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    prov.insert(
        "source_landing_page".into(),
        source_landing_page
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    prov.insert(
        "mirror_name".into(),
        mirror_name
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    prov.insert(
        "retrieval_url".into(),
        retrieval_url
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    if let Some(ref fu) = resolved_final_url {
        prov.insert("final_url".into(), Value::String(fu.clone()));
    }
    prov.insert("observed_sha256".into(), Value::String(sha256.to_string()));
    prov.insert(
        "expected_sha256".into(),
        expected_sha256
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null),
    );
    prov.insert(
        "digest_verified".into(),
        digest_verified.map(Value::Bool).unwrap_or(Value::Null),
    );
    prov.insert("byte_size".into(), Value::Number(byte_size.into()));
    prov.insert("fetched_at".into(), Value::String(fetched_at.to_string()));
    prov.insert(
        "source_locator".into(),
        source_locator
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null),
    );

    ResolvedProvenance {
        official_publisher,
        source_landing_page,
        mirror_name,
        retrieval_url,
        final_url: resolved_final_url,
        map: prov,
    }
}

// ============================================================================
// Core parse + pre-filter PII pipeline (shared by sync and async loaders)
// ============================================================================

struct ProcessedPrimary {
    records: Vec<Map<String, Value>>,
    scrubbed_raw_text: String,
    raw_text_unscrubbed: String,
    parsed_json: Option<Value>,
    decompressed_payload: Option<Vec<u8>>,
    preextracted_pdf_pages: Option<Vec<PdfPage>>,
    effective_scan_fmt: String,
    resolved_fmt: String,
    source_locator: Option<String>,
    primary_redactions: Vec<String>,
    sha256: String,
    digest_verified: Option<bool>,
    resolved_expected_sha: Option<String>,
    canonical_url_hint: String,
    parse_source_ref: String,
}

fn resolved_methodology_code(ctx: &Map<String, Value>) -> String {
    let m1 = val_to_str(ctx.get("methodology_code"));
    if !m1.is_empty() {
        return m1.to_ascii_uppercase();
    }
    val_to_str(ctx.get("methodology")).to_ascii_uppercase()
}

fn allow_methodology_block(method_code: &str, expected: &str) -> bool {
    method_code.is_empty() || method_code == expected
}

fn safe_timeout_duration(secs: f64, fallback_secs: f64) -> Duration {
    let clamped = if secs.is_finite() && secs > 0.0 {
        secs.clamp(0.05, 3600.0)
    } else {
        fallback_secs.clamp(0.05, 3600.0)
    };
    Duration::try_from_secs_f64(clamped)
        .unwrap_or_else(|_| Duration::from_secs_f64(DEFAULT_TIMEOUT_SECS))
}

#[allow(clippy::too_many_arguments)]
fn process_primary_bytes(
    raw_bytes: &[u8],
    source_ref: &str,
    content_type: &str,
    is_remote: bool,
    final_url: &str,
    opts: &LoadDatasetOptions,
    retain_payload_for_cache: bool,
) -> Result<ProcessedPrimary, ConnectorError> {
    let ctx = &opts.context;
    let max_decompressed_bytes = clamp_usize_cap(
        ctx.get("max_decompressed_bytes"),
        opts.max_decompressed_bytes
            .min(DEFAULT_MAX_DECOMPRESSED_BYTES),
    );
    let max_compression_ratio = clamp_f64_cap(
        ctx.get("max_compression_ratio"),
        opts.max_compression_ratio
            .min(DEFAULT_MAX_COMPRESSION_RATIO),
    );
    let max_zip_members = clamp_usize_cap(
        ctx.get("max_zip_members"),
        opts.max_zip_members.min(DEFAULT_MAX_ZIP_MEMBERS),
    );
    let max_parse_rows = clamp_usize_cap(
        ctx.get("max_parse_rows"),
        opts.max_parse_rows.min(DEFAULT_MAX_PARSE_ROWS),
    );
    let max_pdf_pages = clamp_usize_cap(
        ctx.get("max_pdf_pages"),
        opts.max_pdf_pages.min(DEFAULT_MAX_PDF_PAGES),
    );
    let max_pdf_chars = clamp_usize_cap(
        ctx.get("max_pdf_chars"),
        opts.max_pdf_chars.min(DEFAULT_MAX_PDF_CHARS),
    );

    let resolved_expected_sha = opts
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            let s = val_to_str(ctx.get("expected_sha256")).to_ascii_lowercase();
            (!s.is_empty()).then_some(s)
        });

    let sha256 = compute_sha256(raw_bytes);
    let mut digest_verified: Option<bool> = None;
    if let Some(ref exp) = resolved_expected_sha {
        if sha256 != *exp {
            return Err(ConnectorError::DigestMismatch {
                source_ref: source_ref.to_string(),
                expected: exp.clone(),
                observed: sha256,
            });
        }
        digest_verified = Some(true);
    }

    // Preserve canonical source URL for staged extensionless local paths (e.g. $CSC_INPUTS_DIR/primary-source)
    let mut canonical_url_hint = opts
        .source_url_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_http_url(s))
        .map(str::to_string)
        .unwrap_or_default();

    if canonical_url_hint.is_empty() {
        if is_remote {
            if !final_url.is_empty() && final_url != source_ref {
                canonical_url_hint = final_url.to_string();
            }
        } else {
            for hint_key in [
                "retrieval_url",
                "source_url",
                "dataset_url",
                "source_landing_page",
            ] {
                let cand = val_to_str(ctx.get(hint_key));
                if !cand.is_empty() && is_http_url(&cand) {
                    canonical_url_hint = cand;
                    break;
                }
            }
        }
    }

    let parse_source_ref = if !is_remote && !canonical_url_hint.is_empty() {
        canonical_url_hint.clone()
    } else {
        source_ref.to_string()
    };

    let assume_currency_inr = ctx.get("assume_currency_inr") == Some(&Value::Bool(true))
        || ctx
            .get("jurisdiction")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|j| {
                let jl = j.to_ascii_lowercase();
                jl.starts_with("state:")
                    || jl.starts_with("ut:")
                    || matches!(jl.as_str(), "union of india" | "india" | "in")
            });

    let initial_fmt = infer_format_with_override(
        raw_bytes,
        source_ref,
        opts.file_format.as_deref(),
        content_type,
        &canonical_url_hint,
    );

    let method_code = resolved_methodology_code(ctx);
    let p10_spec = if allow_methodology_block(&method_code, "P10") {
        ctx.get("innocent_but_locked_up").and_then(Value::as_object)
    } else {
        None
    };
    let p10_selector = p10_spec
        .and_then(|m| m.get("record_selector"))
        .and_then(Value::as_object);
    let requested_archive_member = {
        let m1 = val_to_str(ctx.get("_archive_member"));
        if !m1.is_empty() {
            Some(m1)
        } else {
            p10_selector
                .map(|sel| val_to_str(sel.get("archive_member")))
                .filter(|s| !s.is_empty())
        }
    };
    let wants_html_visible_text = (allow_methodology_block(&method_code, "P8")
        && ctx.get("sovereign_lies").is_some_and(Value::is_object))
        || (allow_methodology_block(&method_code, "P9")
            && ctx
                .get("auditing_government_exams")
                .is_some_and(Value::is_object))
        || p10_spec.is_some()
        || ctx.get("_extract_html_text") == Some(&Value::Bool(true));

    let mut shared_budget = DecompressionBudget::new(
        raw_bytes.len(),
        max_decompressed_bytes,
        max_compression_ratio,
    );

    let (dispatch_res, decompressed_payload, effective_scan_fmt) = if initial_fmt == "gzip" {
        let decompressed = decompress_gzip_bounded(
            raw_bytes,
            &parse_source_ref,
            max_decompressed_bytes,
            max_compression_ratio,
            Some(&mut shared_budget),
        )?;
        if decompressed.starts_with(&[0x1f, 0x8b]) {
            return Err(ConnectorError::Parse(format!(
                "Nested gzip streams are not supported for {source_ref}."
            )));
        }
        let inner_ref = GZ_SUFFIX_RE.replace(&parse_source_ref, |caps: &regex::Captures<'_>| {
            let m = &caps[0];
            if m.len() > 3 {
                m[3..].to_string()
            } else {
                String::new()
            }
        });
        let inner_hint = GZ_SUFFIX_RE.replace(&canonical_url_hint, |caps: &regex::Captures<'_>| {
            let m = &caps[0];
            if m.len() > 3 {
                m[3..].to_string()
            } else {
                String::new()
            }
        });
        let mut inner_fmt =
            infer_format_with_override(&decompressed, &inner_ref, None, "", &inner_hint);
        if inner_fmt == "gzip" {
            let head = decode_utf8_sig_lossy(&decompressed[..decompressed.len().min(2048)]);
            let trimmed = head.trim_start();
            inner_fmt = if trimmed.starts_with('{') || trimmed.starts_with('[') {
                "json".to_string()
            } else {
                "csv".to_string()
            };
        }
        let d = dispatch_parsed_bytes(
            &decompressed,
            &inner_ref,
            &inner_fmt,
            requested_archive_member.as_deref(),
            wants_html_visible_text,
            assume_currency_inr,
            max_decompressed_bytes,
            max_compression_ratio,
            max_zip_members,
            max_parse_rows,
            max_pdf_pages,
            max_pdf_chars,
            opts.allow_pdftotext_fallback,
            &mut shared_budget,
            true,
        )?;
        let retained = if retain_payload_for_cache {
            Some(decompressed)
        } else {
            None
        };
        (d, retained, inner_fmt)
    } else {
        let d = dispatch_parsed_bytes(
            raw_bytes,
            &parse_source_ref,
            &initial_fmt,
            requested_archive_member.as_deref(),
            wants_html_visible_text,
            assume_currency_inr,
            max_decompressed_bytes,
            max_compression_ratio,
            max_zip_members,
            max_parse_rows,
            max_pdf_pages,
            max_pdf_chars,
            opts.allow_pdftotext_fallback,
            &mut shared_budget,
            false,
        )?;
        (d, None, initial_fmt)
    };

    // Preserve pre-extracted PDF pages for reuse by the pre-cache PII gate (avoiding a
    // redundant second pdftotext/lopdf extraction pass when caching is enabled).
    let preextracted_pdf_pages = if retain_payload_for_cache && effective_scan_fmt == "pdf" {
        Some(
            dispatch_res
                .records
                .iter()
                .enumerate()
                .map(|(i, rec)| PdfPage {
                    page: rec
                        .get("page")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(i + 1),
                    raw_text: rec
                        .get("raw_text")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                })
                .collect(),
        )
    } else {
        None
    };

    // Mandatory pre-filter, pre-cache PII scrubbing on ALL primary records & raw_text!
    let (mut scrubbed_primary_records, rec_redactions) = scrub_records(&dispatch_res.records);
    if dispatch_res.resolved_fmt == "pdf" {
        for r in &mut scrubbed_primary_records {
            r.entry("document".to_string())
                .or_insert_with(|| Value::String("primary".into()));
        }
    }
    let (scrubbed_raw_text, text_redactions) = scrub_pii_with_tags(&dispatch_res.raw_text);
    let mut primary_redactions = Vec::new();
    for tag in rec_redactions.into_iter().chain(text_redactions) {
        if !primary_redactions.contains(&tag) {
            primary_redactions.push(tag);
        }
    }

    Ok(ProcessedPrimary {
        records: scrubbed_primary_records,
        scrubbed_raw_text,
        raw_text_unscrubbed: dispatch_res.raw_text,
        parsed_json: dispatch_res.parsed_json,
        decompressed_payload,
        preextracted_pdf_pages,
        effective_scan_fmt,
        resolved_fmt: dispatch_res.resolved_fmt,
        source_locator: dispatch_res.source_locator,
        primary_redactions,
        sha256,
        digest_verified,
        resolved_expected_sha,
        canonical_url_hint,
        parse_source_ref,
    })
}

/// Synchronously parse, verify SHA-256, PII-scrub, filter, and assemble provenance from raw bytes.
///
/// Ideal for offline unit tests, deterministic methodology engines, and staged payloads.
pub fn load_dataset_from_bytes(
    raw_bytes: &[u8],
    source_ref: &str,
    content_type: &str,
    opts: &LoadDatasetOptions,
) -> Result<LoadedDataset, ConnectorError> {
    let source_ref = source_ref.trim();
    let is_remote = is_http_url(source_ref);
    let fetched_at = utc_now_iso();
    let byte_size = raw_bytes.len() as u64;

    let processed = process_primary_bytes(
        raw_bytes,
        source_ref,
        content_type,
        is_remote,
        source_ref,
        opts,
        false,
    )?;

    let scrubbed_records = apply_context_filters(processed.records, &opts.context);
    let is_demo = detect_demo_sample(
        &processed.raw_text_unscrubbed,
        processed.parsed_json.as_ref(),
        &scrubbed_records,
    );
    let prov_ref = if !is_remote && !processed.canonical_url_hint.is_empty() {
        processed.parse_source_ref.as_str()
    } else {
        source_ref
    };
    let prov = resolve_provenance(
        prov_ref,
        None,
        &opts.context,
        &processed.sha256,
        processed.resolved_expected_sha.as_deref(),
        processed.digest_verified,
        byte_size,
        &fetched_at,
        processed.source_locator.as_deref(),
    );

    Ok(LoadedDataset {
        records: scrubbed_records,
        raw_text: processed.scrubbed_raw_text,
        sha256: processed.sha256.clone(),
        observed_sha256: processed.sha256,
        expected_sha256: processed.resolved_expected_sha,
        digest_verified: processed.digest_verified,
        secondary_sha256: None,
        secondary_expected_sha256: None,
        secondary_digest_verified: None,
        secondary_provenance: None,
        byte_size,
        format: processed.resolved_fmt,
        is_demo_sample: is_demo,
        source_ref: source_ref.to_string(),
        pii_redactions: processed.primary_redactions,
        official_publisher: prov.official_publisher,
        source_landing_page: prov.source_landing_page,
        mirror_name: prov.mirror_name,
        retrieval_url: prov.retrieval_url,
        final_url: prov.final_url,
        fetched_at: Some(fetched_at),
        source_locator: processed.source_locator,
        provenance: prov.map,
    })
}

/// Load, verify SHA-256, PII-scrub, cache safely, and optionally join a public URL or local dataset.
pub async fn load_dataset(
    source: &str,
    opts: &LoadDatasetOptions,
) -> Result<LoadedDataset, ConnectorError> {
    load_dataset_with_validator(source, opts, |_| Ok(())).await
}

/// Same as [`load_dataset`], enforcing an additional `url_validator` on every remote URL & cache hit.
pub async fn load_dataset_with_validator<F>(
    source: &str,
    opts: &LoadDatasetOptions,
    mut url_validator: F,
) -> Result<LoadedDataset, ConnectorError>
where
    F: FnMut(&str) -> Result<(), ConnectorError> + Send,
{
    load_dataset_with_validator_inner(
        PrimaryLoadInput::Location(source),
        None,
        opts,
        &mut url_validator,
    )
    .await
}

/// Load a dataset from already-verified in-memory primary bytes (plus optional in-memory staged
/// secondary bytes or a remote secondary URL in `opts.secondary_url`), preserving full URL-hint
/// format/OCDS/provenance inference without writing raw unscrubbed bytes to `/tmp` (`CONN-01`).
pub async fn load_dataset_from_staged_bytes(
    primary_bytes: Vec<u8>,
    primary_source_ref: &str,
    secondary_staged: Option<(Vec<u8>, String)>,
    opts: &LoadDatasetOptions,
) -> Result<LoadedDataset, ConnectorError> {
    let mut allow_all = |_: &str| Ok(());
    load_dataset_with_validator_inner(
        PrimaryLoadInput::StagedBytes {
            source_ref: primary_source_ref,
            bytes: primary_bytes,
        },
        secondary_staged,
        opts,
        &mut allow_all,
    )
    .await
}

enum PrimaryLoadInput<'a> {
    Location(&'a str),
    StagedBytes { source_ref: &'a str, bytes: Vec<u8> },
}

async fn load_dataset_with_validator_inner(
    primary: PrimaryLoadInput<'_>,
    staged_secondary: Option<(Vec<u8>, String)>,
    opts: &LoadDatasetOptions,
    url_validator: &mut (dyn FnMut(&str) -> Result<(), ConnectorError> + Send),
) -> Result<LoadedDataset, ConnectorError> {
    let (source_ref, staged_primary_bytes) = match primary {
        PrimaryLoadInput::Location(src) => (src.trim(), None),
        PrimaryLoadInput::StagedBytes { source_ref, bytes } => (source_ref.trim(), Some(bytes)),
    };
    let ctx = &opts.context;

    let env_cache = std::env::var("AIWATCHDOGS_ENABLE_RAW_CACHE")
        .ok()
        .as_deref()
        == Some("1");
    let ctx_use_cache = ctx.get("use_cache") == Some(&Value::Bool(true));
    let resolved_use_cache =
        opts.use_cache || env_cache || (opts.allow_local_files && ctx_use_cache);
    let cache_enabled = resolved_use_cache && !cache_disabled_by_env();
    let cdir = resolve_cache_dir(opts.cache_dir.as_deref());

    let max_download_bytes = clamp_usize_cap(
        ctx.get("max_download_bytes"),
        opts.max_download_bytes.min(DEFAULT_MAX_DOWNLOAD_BYTES),
    );
    let max_decompressed_bytes = clamp_usize_cap(
        ctx.get("max_decompressed_bytes"),
        opts.max_decompressed_bytes
            .min(DEFAULT_MAX_DECOMPRESSED_BYTES),
    );
    let max_compression_ratio = clamp_f64_cap(
        ctx.get("max_compression_ratio"),
        opts.max_compression_ratio
            .min(DEFAULT_MAX_COMPRESSION_RATIO),
    );
    let max_zip_members = clamp_usize_cap(
        ctx.get("max_zip_members"),
        opts.max_zip_members.min(DEFAULT_MAX_ZIP_MEMBERS),
    );
    let max_parse_rows = clamp_usize_cap(
        ctx.get("max_parse_rows"),
        opts.max_parse_rows.min(DEFAULT_MAX_PARSE_ROWS),
    );
    let max_pdf_pages = clamp_usize_cap(
        ctx.get("max_pdf_pages"),
        opts.max_pdf_pages.min(DEFAULT_MAX_PDF_PAGES),
    );
    let max_pdf_chars = clamp_usize_cap(
        ctx.get("max_pdf_chars"),
        opts.max_pdf_chars.min(DEFAULT_MAX_PDF_CHARS),
    );

    let resolved_expected_sha = opts
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            let s = val_to_str(ctx.get("expected_sha256")).to_ascii_lowercase();
            (!s.is_empty()).then_some(s)
        });

    let resolved_sec_expected_sha = opts
        .secondary_expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            let s1 = val_to_str(ctx.get("secondary_expected_sha256")).to_ascii_lowercase();
            if !s1.is_empty() {
                Some(s1)
            } else {
                let s2 = val_to_str(ctx.get("secondary_sha256")).to_ascii_lowercase();
                (!s2.is_empty()).then_some(s2)
            }
        });

    let is_remote = staged_primary_bytes.is_none() && is_http_url(source_ref);
    let mut from_cache = false;
    let raw_bytes: Vec<u8>;
    let content_type: String;
    let fetched_at: String;
    let final_url: String;

    if let Some(bytes) = staged_primary_bytes {
        if bytes.len() > max_download_bytes {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "Staged dataset {source_ref} size {} bytes exceeds limit of {max_download_bytes} bytes.",
                bytes.len()
            )));
        }
        raw_bytes = bytes;
        content_type = String::new();
        fetched_at = utc_now_iso();
        final_url = source_ref.to_string();
    } else if is_remote {
        // Validate requested URL upfront (even on cache hit!)
        let _ = validate_safe_http_url_opts(
            source_ref,
            opts.require_https,
            opts.allow_private_urls,
            2048,
        )
        .map_err(ConnectorError::SsrfBlocked)?;
        url_validator(source_ref)?;

        let mut cached_hit: Option<CachedArtifact> = None;
        if cache_enabled {
            let source_owned = source_ref.to_string();
            let exp_sha_owned = resolved_expected_sha.clone();
            let cdir_owned = cdir.clone();
            cached_hit = tokio::task::spawn_blocking(
                move || -> Result<Option<CachedArtifact>, ConnectorError> {
                    if let Some(hit) = read_pinned_mem_cache(
                        &source_owned,
                        exp_sha_owned.as_deref(),
                        max_download_bytes,
                    )? {
                        return Ok(Some(hit));
                    }
                    read_validated_disk_cache(
                        &source_owned,
                        exp_sha_owned.as_deref(),
                        max_download_bytes,
                        &cdir_owned,
                    )
                },
            )
            .await
            .map_err(|e| {
                ConnectorError::Parse(format!("Cache read task panicked or cancelled: {e}"))
            })??;
        }

        if let Some(hit) = cached_hit {
            // Re-validate cached final_url on cache hit!
            let effective_final = if hit.final_url.is_empty() {
                source_ref.to_string()
            } else {
                hit.final_url
            };
            if is_http_url(&effective_final) {
                let _ = validate_safe_http_url_opts(
                    &effective_final,
                    opts.require_https,
                    opts.allow_private_urls,
                    2048,
                )
                .map_err(ConnectorError::SsrfBlocked)?;
            }
            url_validator(&effective_final)?;
            raw_bytes = hit.bytes;
            content_type = hit.content_type;
            fetched_at = hit.fetched_at;
            final_url = effective_final;
            from_cache = true;
        } else {
            let fetch_opts = FetchOptions {
                max_download_bytes,
                timeout: safe_timeout_duration(opts.timeout_secs, DEFAULT_TIMEOUT_SECS),
                total_timeout: opts
                    .total_timeout_secs
                    .map(|s| safe_timeout_duration(s, DEFAULT_TIMEOUT_SECS)),
                require_https: opts.require_https,
                allow_private: opts.allow_private_urls,
                respect_robots: opts.respect_robots,
                min_request_interval: opts.min_request_interval,
                ..Default::default()
            };
            let fetched =
                fetch_url_with_validator(source_ref, &fetch_opts, |u| url_validator(u)).await?;
            raw_bytes = fetched.bytes;
            content_type = fetched.content_type;
            fetched_at = utc_now_iso();
            final_url = fetched.final_url;
        }
    } else {
        if !opts.allow_local_files {
            return Err(ConnectorError::AccessDenied(format!(
                "Local file loading is disabled in unattended mode (allow_local_files=false): {source_ref:?}."
            )));
        }
        let source_owned = source_ref.to_string();
        let allowed_dir_owned = opts.allowed_local_dir.clone();
        let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, ConnectorError> {
            let path = Path::new(&source_owned);
            if !path.exists() {
                return Err(ConnectorError::NotFound(format!(
                    "Dataset path does not exist: {source_owned}"
                )));
            }
            let target_path = if let Some(ref allowed_dir) = allowed_dir_owned {
                let canon_dir = fs::canonicalize(allowed_dir).map_err(|e| {
                    ConnectorError::AccessDenied(format!(
                        "Allowed local directory {:?} could not be resolved: {e}",
                        allowed_dir
                    ))
                })?;
                let canon_target = fs::canonicalize(path).map_err(|e| {
                    ConnectorError::AccessDenied(format!(
                        "Local dataset path {source_owned:?} could not be resolved: {e}"
                    ))
                })?;
                if !canon_target.starts_with(&canon_dir) {
                    return Err(ConnectorError::AccessDenied(format!(
                        "Local dataset path {source_owned:?} escapes allowed directory {:?}.",
                        allowed_dir
                    )));
                }
                canon_target
            } else {
                fs::canonicalize(path).map_err(|e| {
                    ConnectorError::AccessDenied(format!(
                        "Local dataset path {source_owned:?} could not be resolved: {e}"
                    ))
                })?
            };
            let meta = fs::symlink_metadata(&target_path)?;
            if !meta.file_type().is_file() {
                return Err(ConnectorError::Parse(format!(
                    "Local dataset path is not a regular file: {source_owned}"
                )));
            }
            if meta.len() > max_download_bytes as u64 {
                return Err(ConnectorError::SizeLimitExceeded(format!(
                    "Local file {source_owned} size {} bytes exceeds limit of {max_download_bytes} bytes.",
                    meta.len()
                )));
            }
            read_regular_file_bounded(&target_path, max_download_bytes, true).ok_or_else(|| {
                ConnectorError::SizeLimitExceeded(format!(
                    "Local file {source_owned} could not be read safely as a regular bounded file (limit {max_download_bytes} bytes)."
                ))
            })
        })
        .await
        .map_err(|e| {
            ConnectorError::Parse(format!("Local dataset read task panicked or cancelled: {e}"))
        })??;
        raw_bytes = bytes;
        content_type = String::new();
        fetched_at = utc_now_iso();
        final_url = source_ref.to_string();
    }

    let byte_size = raw_bytes.len() as u64;
    let should_cache_gate = is_remote && cache_enabled;
    // Offload synchronous CPU/subprocess parsing and pre-cache PII inspection onto Tokio's
    // blocking thread pool so PDF extraction / archive decompression never starves async workers.
    // Release primary `raw_bytes` immediately whenever it won't be persisted to cache so peak RAM
    // is not doubled while recursively loading a secondary dataset.
    let (raw_bytes_for_cache, processed, cache_pii_gate) = {
        type PrimaryProcessingOutcome = (Option<Vec<u8>>, ProcessedPrimary, Option<(bool, bool)>);
        let source_owned = source_ref.to_string();
        let content_type_owned = content_type.clone();
        let final_url_owned = final_url.clone();
        let opts_owned = opts.clone();
        tokio::task::spawn_blocking(
            move || -> Result<PrimaryProcessingOutcome, ConnectorError> {
                let processed = process_primary_bytes(
                    &raw_bytes,
                    &source_owned,
                    &content_type_owned,
                    is_remote,
                    &final_url_owned,
                    &opts_owned,
                    should_cache_gate,
                )?;
                let gate = if should_cache_gate {
                    if !processed.primary_redactions.is_empty() {
                        Some((true, true))
                    } else {
                        let (gz_pii, gz_ok) = inspect_gzip_headers_with_limits(
                            &raw_bytes,
                            max_decompressed_bytes.min(RAW_PII_SCAN_MAX_BYTES),
                            max_compression_ratio,
                        );
                        if gz_pii {
                            Some((true, true))
                        } else if !gz_ok {
                            Some((false, false))
                        } else {
                            let scan_slice = processed
                                .decompressed_payload
                                .as_deref()
                                .unwrap_or(&raw_bytes);
                            Some(inspect_raw_payload_for_pii(
                                scan_slice,
                                raw_bytes.len(),
                                &processed.effective_scan_fmt,
                                processed.parsed_json.as_ref(),
                                processed.preextracted_pdf_pages.as_deref(),
                                max_decompressed_bytes,
                                max_compression_ratio,
                                max_zip_members,
                                max_parse_rows,
                                max_pdf_pages,
                                max_pdf_chars,
                                opts_owned.allow_pdftotext_fallback,
                            ))
                        }
                    }
                } else {
                    None
                };
                let bytes_for_cache = if !from_cache && matches!(gate, Some((false, true))) {
                    Some(raw_bytes)
                } else {
                    drop(raw_bytes);
                    None
                };
                Ok((bytes_for_cache, processed, gate))
            },
        )
        .await
        .map_err(|e| {
            ConnectorError::Parse(format!("Dataset parser task panicked or cancelled: {e}"))
        })??
    };

    // Mandatory pre-cache PII gate (also purges pre-existing disk + memory caches on cache hit!).
    // Consumes and drops `raw_bytes_for_cache` before any recursive secondary dataset load.
    match (cache_pii_gate, raw_bytes_for_cache) {
        (Some((raw_has_pii, scan_complete)), raw_bytes_opt) if raw_has_pii || !scan_complete => {
            drop(raw_bytes_opt);
            let source_owned = source_ref.to_string();
            let content_type_owned = content_type.clone();
            let sha_owned = processed.sha256.clone();
            let fetched_at_owned = fetched_at.clone();
            let final_url_owned = final_url.clone();
            let cdir_owned = cdir.clone();
            tokio::task::spawn_blocking(move || {
                evict_pinned_mem_cache(&source_owned, None);
                persist_raw_cache_if_clean(
                    &source_owned,
                    &[],
                    &content_type_owned,
                    &sha_owned,
                    &fetched_at_owned,
                    true,
                    &final_url_owned,
                    &cdir_owned,
                );
            })
            .await
            .map_err(|e| {
                ConnectorError::Parse(format!("Cache purge task panicked or cancelled: {e}"))
            })?;
        }
        (Some((false, true)), Some(raw_bytes)) if !from_cache => {
            let source_owned = source_ref.to_string();
            let expected_sha_owned = processed.resolved_expected_sha.clone();
            let content_type_owned = content_type.clone();
            let sha_owned = processed.sha256.clone();
            let fetched_at_owned = fetched_at.clone();
            let final_url_owned = final_url.clone();
            let cdir_owned = cdir.clone();
            tokio::task::spawn_blocking(move || {
                store_pinned_mem_cache(
                    &source_owned,
                    expected_sha_owned.as_deref(),
                    &raw_bytes,
                    &content_type_owned,
                    &fetched_at_owned,
                    false,
                    &final_url_owned,
                );
                persist_raw_cache_if_clean(
                    &source_owned,
                    &raw_bytes,
                    &content_type_owned,
                    &sha_owned,
                    &fetched_at_owned,
                    false,
                    &final_url_owned,
                    &cdir_owned,
                );
            })
            .await
            .map_err(|e| {
                ConnectorError::Parse(format!("Disk cache write task panicked or cancelled: {e}"))
            })?;
        }
        (_, raw_bytes_opt) => {
            drop(raw_bytes_opt);
        }
    }

    // Optional secondary dataset join (fail closed on secondary digest mismatch!)
    let primary_is_demo = detect_demo_sample(
        &processed.raw_text_unscrubbed,
        processed.parsed_json.as_ref(),
        &processed.records,
    );
    // Drop primary-only intermediate buffers before recursively loading any secondary dataset.
    drop(processed.raw_text_unscrubbed);
    drop(processed.parsed_json);
    drop(processed.decompressed_payload);
    drop(processed.preextracted_pdf_pages);
    let mut records = processed.records;
    let secondary_ref = opts
        .secondary_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            for k in ["secondary_url", "secondary_dataset_url"] {
                let s = val_to_str(ctx.get(k));
                if !s.is_empty() {
                    return Some(s);
                }
            }
            if opts.allow_local_files {
                let sp = val_to_str(ctx.get("secondary_path"));
                if !sp.is_empty() {
                    return Some(sp);
                }
            }
            None
        })
        .unwrap_or_default();

    let mut secondary_sha256: Option<String> = None;
    let mut secondary_digest_verified: Option<bool> = None;
    let mut secondary_provenance: Option<Value> = None;
    let mut secondary_redactions: Vec<String> = Vec::new();
    let mut sec_is_demo = false;

    let (effective_secondary_ref, staged_sec_bytes) = match staged_secondary {
        Some((bytes, sec_ref)) => (sec_ref, Some(bytes)),
        None => (secondary_ref, None),
    };

    if staged_sec_bytes.is_none()
        && !effective_secondary_ref.is_empty()
        && effective_secondary_ref == source_ref
    {
        if let Some(ref exp_sec) = resolved_sec_expected_sha {
            if processed.sha256 != *exp_sec {
                return Err(ConnectorError::DigestMismatch {
                    source_ref: effective_secondary_ref,
                    expected: exp_sec.clone(),
                    observed: processed.sha256,
                });
            }
            secondary_digest_verified = Some(true);
        } else {
            secondary_digest_verified = processed.digest_verified;
        }
        secondary_sha256 = Some(processed.sha256.clone());
        sec_is_demo = primary_is_demo;
    } else if staged_sec_bytes.is_some() || !effective_secondary_ref.is_empty() {
        let secondary_ref = effective_secondary_ref;
        let mut sec_ctx = Map::new();
        sec_ctx.insert(
            "max_download_bytes".into(),
            Value::Number((max_download_bytes as u64).into()),
        );
        sec_ctx.insert(
            "max_decompressed_bytes".into(),
            Value::Number((max_decompressed_bytes as u64).into()),
        );
        sec_ctx.insert(
            "max_compression_ratio".into(),
            Number::from_f64(max_compression_ratio)
                .map(Value::Number)
                .unwrap_or(Value::Null),
        );
        sec_ctx.insert(
            "max_zip_members".into(),
            Value::Number((max_zip_members as u64).into()),
        );
        sec_ctx.insert(
            "max_parse_rows".into(),
            Value::Number((max_parse_rows as u64).into()),
        );
        sec_ctx.insert(
            "max_pdf_pages".into(),
            Value::Number((max_pdf_pages as u64).into()),
        );
        sec_ctx.insert(
            "max_pdf_chars".into(),
            Value::Number((max_pdf_chars as u64).into()),
        );
        let method_code = resolved_methodology_code(ctx);
        if !method_code.is_empty() {
            sec_ctx.insert(
                "methodology_code".into(),
                Value::String(method_code.clone()),
            );
        }
        let p10_spec = if allow_methodology_block(&method_code, "P10") {
            ctx.get("innocent_but_locked_up").and_then(Value::as_object)
        } else {
            None
        };
        let p8_active = allow_methodology_block(&method_code, "P8")
            && ctx.get("sovereign_lies").is_some_and(Value::is_object);
        let p9_active = allow_methodology_block(&method_code, "P9")
            && ctx
                .get("auditing_government_exams")
                .is_some_and(Value::is_object);
        if p8_active || p9_active || p10_spec.is_some() {
            sec_ctx.insert("_extract_html_text".into(), Value::Bool(true));
        }
        if let Some(sec_member) = p10_spec
            .and_then(|p| p.get("record_selector"))
            .and_then(Value::as_object)
            .map(|sel| val_to_str(sel.get("secondary_archive_member")))
            .filter(|s| !s.is_empty())
        {
            sec_ctx.insert("_archive_member".into(), Value::String(sec_member));
        }

        let sec_opts = LoadDatasetOptions {
            expected_sha256: resolved_sec_expected_sha.clone(),
            secondary_url: None,
            secondary_expected_sha256: None,
            allow_local_files: opts.allow_local_files,
            allowed_local_dir: opts.allowed_local_dir.clone(),
            use_cache: resolved_use_cache,
            cache_dir: opts.cache_dir.clone(),
            max_download_bytes,
            max_decompressed_bytes,
            max_compression_ratio,
            max_zip_members,
            max_parse_rows,
            max_pdf_pages,
            max_pdf_chars,
            timeout_secs: opts.timeout_secs,
            total_timeout_secs: opts.total_timeout_secs,
            source_url_hint: opts.secondary_source_url_hint.clone(),
            secondary_source_url_hint: None,
            context: sec_ctx,
            file_format: opts.secondary_file_format.clone(),
            secondary_file_format: None,
            allow_private_urls: opts.allow_private_urls,
            require_https: opts.require_https,
            respect_robots: opts.respect_robots,
            min_request_interval: opts.min_request_interval,
            allow_pdftotext_fallback: opts.allow_pdftotext_fallback,
        };

        let sec_input = match staged_sec_bytes {
            Some(bytes) => PrimaryLoadInput::StagedBytes {
                source_ref: &secondary_ref,
                bytes,
            },
            None => PrimaryLoadInput::Location(&secondary_ref),
        };
        let sec_ds = Box::pin(load_dataset_with_validator_inner(
            sec_input,
            None,
            &sec_opts,
            url_validator,
        ))
        .await?;
        secondary_sha256 = Some(sec_ds.sha256.clone());
        secondary_digest_verified = sec_ds.digest_verified;
        secondary_provenance = Some(Value::Object(sec_ds.provenance.clone()));
        secondary_redactions = sec_ds.pii_redactions.clone();
        sec_is_demo = sec_ds.is_demo_sample;

        let ub1_active = allow_methodology_block(&method_code, "UB1")
            && (ctx.get("union_budget").is_some_and(Value::is_object) || method_code == "UB1");
        let allow_secondary_pages =
            ub1_active || ctx.get("allow_secondary_pages") == Some(&Value::Bool(true));
        let p6_active = allow_methodology_block(&method_code, "P6")
            && ctx
                .get("parliaments_to_do_list")
                .is_some_and(Value::is_object);
        let p7_active = allow_methodology_block(&method_code, "P7")
            && ctx.get("only_one_bid").is_some_and(Value::is_object);
        let p1_pdf_pages =
            method_code == "P1" && processed.resolved_fmt == "pdf" && sec_ds.format == "pdf";

        if (val_to_str(ctx.get("secondary_document")) == "pages"
            && allow_secondary_pages
            && processed.resolved_fmt == "pdf"
            && sec_ds.format == "pdf")
            || p1_pdf_pages
            || (p6_active && sec_ds.format == "pdf")
            || p7_active
        {
            for r in &mut records {
                r.insert("document".into(), Value::String("primary".into()));
            }
            for mut r in sec_ds.records {
                r.insert("document".into(), Value::String("secondary".into()));
                r.insert(
                    "secondary_sha256".into(),
                    Value::String(sec_ds.sha256.clone()),
                );
                records.push(r);
            }
        } else if p8_active || p9_active || p10_spec.is_some() {
            for r in &mut records {
                r.insert("document".into(), Value::String("primary".into()));
            }
            for mut r in sec_ds.records {
                r.insert("document".into(), Value::String("secondary".into()));
                r.insert(
                    "secondary_sha256".into(),
                    Value::String(sec_ds.sha256.clone()),
                );
                r.insert(
                    "secondary_format".into(),
                    Value::String(sec_ds.format.clone()),
                );
                records.push(r);
            }
        } else {
            let join_sec_ref = opts
                .secondary_source_url_hint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&secondary_ref);
            records =
                join_secondary_records(records, &sec_ds.records, join_sec_ref, &sec_ds.sha256);
        }
    }

    let scrubbed_records = apply_context_filters(records, ctx);
    let is_demo = primary_is_demo || sec_is_demo;

    let mut combined_redactions = Vec::new();
    let mut seen_tags: HashSet<String> = HashSet::new();
    for tag in processed
        .primary_redactions
        .into_iter()
        .chain(secondary_redactions)
    {
        if seen_tags.insert(tag.clone()) {
            combined_redactions.push(tag);
        }
    }

    let prov_ref = if !is_remote && !processed.canonical_url_hint.is_empty() {
        processed.parse_source_ref.as_str()
    } else {
        source_ref
    };
    let prov = resolve_provenance(
        prov_ref,
        is_remote.then_some(final_url.as_str()),
        ctx,
        &processed.sha256,
        processed.resolved_expected_sha.as_deref(),
        processed.digest_verified,
        byte_size,
        &fetched_at,
        processed.source_locator.as_deref(),
    );

    Ok(LoadedDataset {
        records: scrubbed_records,
        raw_text: processed.scrubbed_raw_text,
        sha256: processed.sha256.clone(),
        observed_sha256: processed.sha256,
        expected_sha256: processed.resolved_expected_sha,
        digest_verified: processed.digest_verified,
        secondary_sha256,
        secondary_expected_sha256: resolved_sec_expected_sha,
        secondary_digest_verified,
        secondary_provenance,
        byte_size,
        format: processed.resolved_fmt,
        is_demo_sample: is_demo,
        source_ref: source_ref.to_string(),
        pii_redactions: combined_redactions,
        official_publisher: prov.official_publisher,
        source_landing_page: prov.source_landing_page,
        mirror_name: prov.mirror_name,
        retrieval_url: prov.retrieval_url,
        final_url: prov.final_url,
        fetched_at: Some(fetched_at),
        source_locator: processed.source_locator,
        provenance: prov.map,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zip::write::SimpleFileOptions;

    async fn serve_bytes(
        body: Vec<u8>,
        content_type: &'static str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let b = body.clone();
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 2048];
                    let n = sock.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    if req.starts_with("GET /robots.txt ") {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    } else {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            b.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&b).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });
        (addr, handle)
    }

    #[test]
    fn load_from_bytes_enforces_digest_and_scrubs_sensitive_numeric_pii() {
        let payload = serde_json::to_vec(&json!([
            {
                "contact": 9876543210_i64,
                "phone": [9876543210.0],
                "bank_account": [123456789012_i64],
                "amount_inr": 9876543210_i64
            }
        ]))
        .expect("json");
        let good_sha = compute_sha256(&payload);

        let opts = LoadDatasetOptions {
            expected_sha256: Some(good_sha.clone()),
            file_format: Some("json".into()),
            ..Default::default()
        };
        let ds = load_dataset_from_bytes(&payload, "test.json", "application/json", &opts)
            .expect("loads cleanly");
        assert_eq!(ds.digest_verified, Some(true));
        let rec = &ds.records[0];
        assert_eq!(rec.get("contact"), Some(&json!("[REDACTED_PHONE]")));
        assert_eq!(rec.get("phone"), Some(&json!(["[REDACTED_PHONE]"])));
        assert_eq!(
            rec.get("bank_account"),
            Some(&json!(["[REDACTED_BANK_ACCOUNT]"]))
        );
        // Legitimate financial amount must NOT be scrubbed!
        assert_eq!(rec.get("amount_inr"), Some(&json!(9876543210_i64)));

        // Wrong digest fails closed with DigestMismatch!
        let bad_opts = LoadDatasetOptions {
            expected_sha256: Some("0".repeat(64)),
            file_format: Some("json".into()),
            ..Default::default()
        };
        let err = load_dataset_from_bytes(&payload, "test.json", "application/json", &bad_opts)
            .expect_err("digest mismatch must fail");
        assert!(matches!(err, ConnectorError::DigestMismatch { .. }));
    }

    #[tokio::test]
    async fn extensionless_staged_files_and_ocds_jurisdiction_and_local_dir_guard() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let csv_staged = tmp.path().join("primary-source");
        fs::write(&csv_staged, b"dept,scheme,amount\nHealth,Clinic,50000\n").expect("write");

        // Local files disabled by default
        let err_dis = load_dataset(csv_staged.to_str().unwrap(), &LoadDatasetOptions::default())
            .await
            .expect_err("local files disabled by default");
        assert!(matches!(err_dis, ConnectorError::AccessDenied(_)));

        // Allowed local dir blocks outside paths
        let other_dir = tempfile::tempdir().expect("other");
        let err_dir = load_dataset(
            csv_staged.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                allowed_local_dir: Some(other_dir.path().to_path_buf()),
                ..Default::default()
            },
        )
        .await
        .expect_err("must reject path outside allowed_local_dir");
        assert!(matches!(err_dir, ConnectorError::AccessDenied(_)));

        // Valid staged CSV inside allowed_local_dir
        let ds_csv = load_dataset(
            csv_staged.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                allowed_local_dir: Some(tmp.path().to_path_buf()),
                ..Default::default()
            },
        )
        .await
        .expect("staged csv");
        assert_eq!(ds_csv.format, "csv");
        assert_eq!(ds_csv.records.len(), 1);
        assert_eq!(ds_csv.records[0].get("dept"), Some(&json!("Health")));

        // Extensionless OCDS JSON preserves state jurisdiction from source_url_hint!
        let ocds_staged = tmp.path().join("primary-source-ocds");
        fs::write(
            &ocds_staged,
            serde_json::to_vec(&json!({
                "releases": [{"ocid": "ocds-assam-1", "tender": {"id": "T1", "title": "Bridge"}}]
            }))
            .unwrap(),
        )
        .expect("write ocds");
        let ds_ocds = load_dataset(
            ocds_staged.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                source_url_hint: Some(
                    "https://raw.githubusercontent.com/CivicDataLab/assam-tenders-data/0123456789abcdef0123456789abcdef01234567/tenders.json".into()
                ),
                ..Default::default()
            },
        )
        .await
        .expect("staged ocds");
        assert_eq!(ds_ocds.format, "ocds_json");
        assert_eq!(
            ds_ocds.records[0].get("jurisdiction"),
            Some(&json!("State:Assam"))
        );
    }

    #[tokio::test]
    async fn pii_in_filtered_out_rows_blocks_disk_and_mem_cache() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cdir = tmp.path().join("cache");
        let csv_body = b"buyer_name,amount_inr,notes\nDept Clean,100000,Routine tender\nDept Other,200000,Call officer at 9876543210\n".to_vec();
        let digest = compute_sha256(&csv_body);
        let (addr, _h) = serve_bytes(csv_body, "text/csv").await;
        let url = format!("http://{addr}/filtered-pii.csv");

        let mut ctx = Map::new();
        ctx.insert("max_rows".into(), json!(1));
        let opts = LoadDatasetOptions {
            expected_sha256: Some(digest.clone()),
            use_cache: true,
            cache_dir: Some(cdir.clone()),
            context: ctx,
            allow_private_urls: true,
            require_https: false,
            min_request_interval: Duration::ZERO,
            ..Default::default()
        };

        let ds = load_dataset(&url, &opts).await.expect("load ok");
        assert_eq!(ds.records.len(), 1);
        assert!(ds.pii_redactions.contains(&"phone".to_string()));
        let url_hash = compute_sha256(url.as_bytes());
        assert!(!cdir.join(format!("{url_hash}.bin")).exists());
        assert!(!cdir.join(format!("{url_hash}.meta.json")).exists());
        assert!(read_pinned_mem_cache(&url, Some(&digest), 10_000_000)
            .unwrap()
            .is_none());
        evict_pinned_mem_cache(&url, None);
    }

    #[tokio::test]
    async fn pii_on_cache_hit_purges_disk_and_mem_cache() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cdir = tmp.path().join("cache");
        let csv_body = b"buyer_name,notes\nDept A,Clean\nDept B,Contact rahul.sharma@gmail.com\n";
        let digest = compute_sha256(csv_body);
        let url = "https://portal.gov.in/preseeded-pii-rust.csv";
        let now = utc_now_iso();

        // Pre-seed disk and memory cache with tainted bytes
        persist_raw_cache_if_clean(url, csv_body, "text/csv", &digest, &now, false, url, &cdir);
        store_pinned_mem_cache(url, Some(&digest), csv_body, "text/csv", &now, false, url);
        let url_hash = compute_sha256(url.as_bytes());
        assert!(cdir.join(format!("{url_hash}.bin")).exists());

        let mut ctx = Map::new();
        ctx.insert("filter_buyer".into(), json!("Dept A"));
        let opts = LoadDatasetOptions {
            expected_sha256: Some(digest.clone()),
            use_cache: true,
            cache_dir: Some(cdir.clone()),
            context: ctx,
            ..Default::default()
        };

        // Served from cache hit even though filter hides row 2 -> MUST detect PII and purge BOTH caches!
        let ds = load_dataset(url, &opts).await.expect("cache hit ok");
        assert_eq!(ds.records.len(), 1);
        assert!(ds.pii_redactions.contains(&"email".to_string()));
        assert!(!cdir.join(format!("{url_hash}.bin")).exists());
        assert!(!cdir.join(format!("{url_hash}.meta.json")).exists());
        assert!(read_pinned_mem_cache(url, Some(&digest), 10_000_000)
            .unwrap()
            .is_none());
        evict_pinned_mem_cache(url, None);
    }

    #[tokio::test]
    async fn multimember_zip_multisheet_xlsx_html_json_meta_block_raw_cache() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cdir = tmp.path().join("cache");

        // 1. Multi-member ZIP: clean JSON + second member with email PII
        let mut zcur = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zcur);
            let opts = SimpleFileOptions::default();
            zw.start_file("clean.json", opts).unwrap();
            zw.write_all(br#"[{"id":"T1","amount":500}]"#).unwrap();
            zw.start_file("other.txt", opts).unwrap();
            zw.write_all(b"Officer personal email: leak@gmail.com")
                .unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = zcur.into_inner();

        // 2. HTML: clean table + email PII outside table
        let html_bytes = b"<html><body><table><tr><th>Dept</th><th>Scheme</th><th>Budget</th></tr><tr><td>PWD</td><td>Roads</td><td>100</td></tr></table><p>Queries: officer@gmail.com</p></body></html>".to_vec();

        // 3. JSON with email PII in extra metadata outside releases array
        let json_meta = serde_json::to_vec(&json!({
            "publisher": {"name": "State Dept", "contactEmail": "private.person@gmail.com"},
            "releases": [{"ocid": "ocds-1", "tender": {"id": "T1", "title": "Road Work"}}]
        }))
        .unwrap();

        for (suffix, ct, raw) in [
            ("multi.zip", "application/zip", zip_bytes),
            ("page.html", "text/html", html_bytes),
            ("ocds-meta.json", "application/json", json_meta),
        ] {
            let digest = compute_sha256(&raw);
            let (addr, _h) = serve_bytes(raw, ct).await;
            let url = format!("http://{addr}/{suffix}");
            let opts = LoadDatasetOptions {
                expected_sha256: Some(digest.clone()),
                use_cache: true,
                cache_dir: Some(cdir.clone()),
                allow_private_urls: true,
                require_https: false,
                min_request_interval: Duration::ZERO,
                ..Default::default()
            };
            let _ = load_dataset(&url, &opts).await.expect("loads ok");
            let uh = compute_sha256(url.as_bytes());
            assert!(
                !cdir.join(format!("{uh}.bin")).exists(),
                "Raw PII artifact cached on disk for {suffix}"
            );
            assert!(
                read_pinned_mem_cache(&url, Some(&digest), 10_000_000)
                    .unwrap()
                    .is_none(),
                "Raw PII artifact cached in mem for {suffix}"
            );
            evict_pinned_mem_cache(&url, None);
        }
    }

    #[tokio::test]
    async fn cache_hit_revalidates_final_url_and_smaller_cap_preserves_valid_cache() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cdir = tmp.path().join("cache");
        let body = b"a,b\n1,2\n3,4\n5,6\n7,8\n9,10\n11,12\n13,14\n15,16\n";
        let digest = compute_sha256(body);
        let orig_url = "https://portal.gov.in/start-rust.csv";
        let redir_url = "https://other.example.org/final.csv";
        let now = utc_now_iso();

        persist_raw_cache_if_clean(
            orig_url, body, "text/csv", &digest, &now, false, redir_url, &cdir,
        );
        store_pinned_mem_cache(
            orig_url,
            Some(&digest),
            body,
            "text/csv",
            &now,
            false,
            redir_url,
        );

        // 1. Revalidates final_url on cache hit!
        let opts_val = LoadDatasetOptions {
            expected_sha256: Some(digest.clone()),
            use_cache: true,
            cache_dir: Some(cdir.clone()),
            ..Default::default()
        };
        let err = load_dataset_with_validator(orig_url, &opts_val, |u| {
            if u.contains("other.example.org") {
                return Err(ConnectorError::SsrfBlocked("blocked redirect host".into()));
            }
            Ok(())
        })
        .await
        .expect_err("must revalidate cached final_url");
        assert!(matches!(err, ConnectorError::SsrfBlocked(_)));

        // 2. Smaller max_download_bytes errors WITHOUT deleting valid shared cache!
        let err_disk = read_validated_disk_cache(orig_url, Some(&digest), 10, &cdir)
            .expect_err("smaller cap must error");
        assert!(matches!(err_disk, ConnectorError::SizeLimitExceeded(_)));
        let err_mem =
            read_pinned_mem_cache(orig_url, Some(&digest), 10).expect_err("smaller cap must error");
        assert!(matches!(err_mem, ConnectorError::SizeLimitExceeded(_)));

        let url_hash = compute_sha256(orig_url.as_bytes());
        assert!(cdir.join(format!("{url_hash}.bin")).exists());
        let hit_disk = read_validated_disk_cache(orig_url, Some(&digest), 10_000, &cdir)
            .unwrap()
            .expect("disk cache preserved");
        assert_eq!(hit_disk.bytes, body);
        let hit_mem = read_pinned_mem_cache(orig_url, Some(&digest), 10_000)
            .unwrap()
            .expect("mem cache preserved");
        assert_eq!(hit_mem.bytes, body);
        evict_pinned_mem_cache(orig_url, None);
    }

    #[tokio::test]
    async fn nested_zip_gz_enforces_shared_budget_through_loader() {
        let mut inner = String::from("a,b\n");
        for _ in 0..60_000 {
            inner.push_str("1,2\n");
        }
        let mut zcur = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zcur);
            let opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("data.csv", opts).unwrap();
            zw.write_all(inner.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&zcur.into_inner()).unwrap();
        let zip_gz = gz.finish().unwrap();

        let tmp = tempfile::tempdir().expect("tmp");
        let bomb_path = tmp.path().join("bomb.zip.gz");
        fs::write(&bomb_path, &zip_gz).unwrap();

        let mut ctx = Map::new();
        ctx.insert("max_compression_ratio".into(), json!(50.0));
        let err = load_dataset(
            bomb_path.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                context: ctx,
                ..Default::default()
            },
        )
        .await
        .expect_err("nested zip.gz bomb must fail");
        assert!(matches!(err, ConnectorError::CompressionRatioExceeded(_)));
    }

    #[tokio::test]
    async fn multimember_tar_multisheet_xlsx_and_pdf_meta_block_raw_cache() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cdir = tmp.path().join("cache");

        // 1. Multi-member TAR: clean CSV + member 2 with email PII
        let mut tar_bytes = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_bytes);
            for (name, data) in [
                ("clean.csv", &b"id,val\n1,100\n"[..]),
                ("extra.txt", &b"Personal email: leak.tar@gmail.com"[..]),
            ] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_cksum();
                tb.append_data(&mut hdr, name, data).unwrap();
            }
            tb.finish().unwrap();
        }

        // 2. Multi-sheet XLSX: Sheet1 clean, Sheet2 has bank_account PII
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";
        let sheet1 = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>dept</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>Health</t></is></c></row></sheetData></worksheet>"#
        );
        let sheet2 = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>bank_account</t></is></c></row><row r="2"><c r="A2"><v>123456789012</v></c></row></sheetData></worksheet>"#
        );
        let mut xcur = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut xcur);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(sheet1.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
            zw.write_all(sheet2.as_bytes()).unwrap();
            let wb = format!(
                r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/><sheet name="Details" sheetId="2" r:id="rId2"/></sheets></workbook>"#
            );
            let rels = format!(
                r#"<?xml version="1.0"?><Relationships xmlns="{pkg_rns}"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>"#
            );
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let xlsx_bytes = xcur.into_inner();

        // 3. PDF with clean body text but PII in /Info Author metadata
        let mut pdf_doc =
            lopdf::Document::load_mem(&crate::formats::build_minimal_test_pdf("Clean CAG Summary"))
                .unwrap();
        let mut info_dict = lopdf::Dictionary::new();
        info_dict.set(
            "Author",
            lopdf::Object::string_literal("auditor.personal@gmail.com"),
        );
        let info_id = pdf_doc.add_object(info_dict);
        pdf_doc.trailer.set("Info", info_id);
        let mut pdf_bytes = Vec::new();
        pdf_doc.save_to(&mut pdf_bytes).unwrap();

        for (suffix, ct, raw) in [
            ("multi.tar", "application/x-tar", tar_bytes),
            (
                "multi.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                xlsx_bytes,
            ),
            ("meta-pii.pdf", "application/pdf", pdf_bytes),
        ] {
            let digest = compute_sha256(&raw);
            let (addr, _h) = serve_bytes(raw, ct).await;
            let url = format!("http://{addr}/{suffix}");
            let opts = LoadDatasetOptions {
                expected_sha256: Some(digest.clone()),
                use_cache: true,
                cache_dir: Some(cdir.clone()),
                allow_private_urls: true,
                require_https: false,
                min_request_interval: Duration::ZERO,
                ..Default::default()
            };
            let _ = load_dataset(&url, &opts).await.expect("loads ok");
            let uh = compute_sha256(url.as_bytes());
            assert!(
                !cdir.join(format!("{uh}.bin")).exists(),
                "Raw PII artifact cached on disk for {suffix}"
            );
            assert!(
                read_pinned_mem_cache(&url, Some(&digest), 10_000_000)
                    .unwrap()
                    .is_none(),
                "Raw PII artifact cached in mem for {suffix}"
            );
            evict_pinned_mem_cache(&url, None);
        }
    }

    #[test]
    fn csr_lookup_uses_one_total_and_all_attested_aliases_in_any_order() {
        let mut rows: Vec<_> = [
            json!({"cin":"L1","company_name":"Alpha Limited","csr_total":10,"csr_total_rank":12}),
            json!({"cin":"L1","company_name":"Old Name Ltd","spent":5_000_000,"csr_total_rank":3}),
            json!({"cin":"L1","company_name":"Alpha Ltd","spent":5_000_000}),
            json!({"cin":"L2","company_name":"Beta","csr_total":"NA","spent":2_000_000}),
            json!({"company_name":"L1","spent":20_000_000}),
        ]
        .into_iter()
        .map(|v| v.as_object().unwrap().clone())
        .collect();
        for _ in 0..2 {
            let lookup = build_csr_lookup(&rows);
            assert_eq!(lookup.cin_map["L1"].csr_total_inr, 100_000_000.0);
            assert_eq!(lookup.cin_map["L1"].csr_rank, Some(3));
            assert_eq!(lookup.cin_map["L2"].csr_total_inr, 2_000_000.0);
            for name in ["Alpha Ltd", "Old Name Limited"] {
                let key = normalize_company_name(name).0;
                assert_eq!(lookup.strict_map[&key].len(), 1);
                assert_eq!(lookup.strict_map[&key][0].cin, "L1");
            }
            assert_eq!(lookup.strict_map["L1"][0].cin, "");
            rows.reverse();
        }
    }

    #[test]
    fn secondary_csr_rechecks_primary_ids_and_leaves_other_rows_alone() {
        let reference = vec![
            json!({"cin":"ID1","company_name":"Early Name"})
                .as_object()
                .unwrap()
                .clone(),
            json!({"cin":"ID1","company_name":"Other Name","csr_total":5})
                .as_object()
                .unwrap()
                .clone(),
            json!({"cin":"N/A","company_name":"Unidentified"})
                .as_object()
                .unwrap()
                .clone(),
        ];
        let inputs=[
            json!({"purchaser_name":"Other Name","bond_source_cin":"id1"}),
            json!({"purchaser_name":"Other Name","cin":"ID2","matched_csr_cin":"ID1","exact_identifier_verified":true}),
            json!({"purchaser_name":"Other Name","cin":"NA"}),
            json!({"purchaser_name":"Unidentified","cin":"N/A"}),
            json!({"report":"unrelated","join_basis":"area_code"}),
        ].into_iter().map(|v|v.as_object().unwrap().clone()).collect();
        let rows = join_secondary_records(inputs, &reference, "https://example.org/annual", "aaa");
        assert_eq!(rows[0]["join_basis"], "exact_cin");
        assert_eq!(rows[1]["join_basis"], "conflicting_cin");
        assert!(!rows[1].contains_key("exact_identifier_verified"));
        assert!(!rows[1].contains_key("matched_csr_cin"));
        assert_eq!(rows[2]["csr_company_name"], "Other Name");
        assert_eq!(rows[2]["join_basis"], "normalized_name");
        assert_eq!(rows[3]["join_basis"], "normalized_name");
        assert!(rows[3]["matched_csr_cin"].is_null());
        assert_eq!(rows[4]["join_basis"], "area_code");
    }

    #[test]
    fn secondary_csr_checks_more_than_the_first_record() {
        let bonds = vec![json!({"purchaser_name":"Beta","amount":100})
            .as_object()
            .unwrap()
            .clone()];
        let reference = vec![
            json!({"header":"Report"}).as_object().unwrap().clone(),
            json!({"company_name":"Beta","csr_total":"NA","outlay":1_000_000})
                .as_object()
                .unwrap()
                .clone(),
        ];
        let rows = join_secondary_records(bonds, &reference, "https://example.org/annual", "aaa");
        assert_eq!(rows[0].get("csr_total_inr"), Some(&json!(1_000_000.0)));
        assert_eq!(rows[0].get("join_basis"), Some(&json!("normalized_name")));
        assert_eq!(rows[0].get("matched_csr_cin"), Some(&Value::Null));
    }

    #[tokio::test]
    async fn secondary_csr_join_and_secondary_digest_mismatch() {
        let tmp = tempfile::tempdir().expect("tmp");
        let bonds_path = tmp.path().join("bonds.csv");
        let csr_path = tmp.path().join("csr.csv");

        fs::write(
            &bonds_path,
            b"purchaser_name,amount,cin\nM/s Alpha Pharma Pvt Ltd,5000000,\nExact Corp,1000000,L12345MH2000PLC000001\nDup Group Ltd,2000000,\n",
        )
        .unwrap();
        let csr_bytes = b"cin,company_name,csr_total\nU99999DL2010PTC111111,ALPHA PHARMACEUTICALS PRIVATE LIMITED,12.5\nL12345MH2000PLC000001,EXACT CORP LIMITED,8.0\nU11111KA2011PTC000001,DUP GROUP LIMITED,3.0\nU22222KA2012PTC000002,DUP GROUP LTD,4.0\n";
        fs::write(&csr_path, csr_bytes).unwrap();
        let csr_sha = compute_sha256(csr_bytes);

        let ds = load_dataset(
            bonds_path.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                secondary_url: Some(csr_path.to_str().unwrap().to_string()),
                secondary_expected_sha256: Some(csr_sha),
                ..Default::default()
            },
        )
        .await
        .expect("join succeeds");
        assert_eq!(ds.secondary_digest_verified, Some(true));
        assert_eq!(ds.records.len(), 3);
        // Row 0: unambiguous normalized name match (never copies CSR CIN into primary `cin`)
        assert_eq!(
            ds.records[0].get("join_basis"),
            Some(&json!("normalized_name"))
        );
        assert_eq!(ds.records[0].get("join_ambiguous"), Some(&json!(false)));
        assert_eq!(
            ds.records[0].get("matched_csr_cin"),
            Some(&json!("U99999DL2010PTC111111"))
        );
        // Row 1: exact CIN match
        assert_eq!(ds.records[1].get("join_basis"), Some(&json!("exact_cin")));
        assert_eq!(
            ds.records[1].get("exact_identifier_verified"),
            Some(&json!(true))
        );
        // Row 2: ambiguous normalized name preserved explicitly
        assert_eq!(ds.records[2].get("join_ambiguous"), Some(&json!(true)));
        assert_eq!(ds.records[2].get("join_candidate_count"), Some(&json!(2)));
        assert_eq!(ds.records[2].get("matched_csr_cin"), Some(&Value::Null));

        // Secondary digest mismatch fails closed!
        let err = load_dataset(
            bonds_path.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                secondary_url: Some(csr_path.to_str().unwrap().to_string()),
                secondary_expected_sha256: Some("f".repeat(64)),
                ..Default::default()
            },
        )
        .await
        .expect_err("secondary digest mismatch must fail");
        assert!(matches!(err, ConnectorError::DigestMismatch { .. }));
    }

    #[test]
    fn disk_cache_enforces_0600_and_pinned_ttl_behavior() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cdir = tmp.path().join("private_cache");
        let body = b"k,v\n1,2\n";
        let sha = compute_sha256(body);
        let url = "https://portal.gov.in/ttl-test.csv";
        let old_ts = "2020-01-01T00:00:00Z";

        persist_raw_cache_if_clean(url, body, "text/csv", &sha, old_ts, false, url, &cdir);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let url_hash = compute_sha256(url.as_bytes());
            let dir_mode = fs::symlink_metadata(&cdir).unwrap().permissions().mode() & 0o777;
            let bin_mode = fs::symlink_metadata(cdir.join(format!("{url_hash}.bin")))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(bin_mode, 0o600);
        }

        // Pinned entry older than TTL is still reused!
        let pinned_hit = read_validated_disk_cache(url, Some(&sha), 10_000, &cdir)
            .unwrap()
            .expect("pinned entry must ignore TTL expiry");
        assert_eq!(pinned_hit.bytes, body);

        // Unpinned entry older than TTL expires and is evicted!
        let unpinned = read_validated_disk_cache(url, None, 10_000, &cdir).unwrap();
        assert!(unpinned.is_none());
    }

    #[test]
    fn disk_cache_ttl_fails_closed_on_empty_corrupt_and_future_fetched_at_bbug7() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cdir = tmp.path().join("private_cache_ttl");
        let body = b"k,v\n1,2\n";
        let sha = compute_sha256(body);

        for (label, bad_ts) in [
            ("empty", "".to_string()),
            ("corrupt", "not-a-valid-rfc3339-timestamp".to_string()),
            (
                "future",
                (Utc::now() + chrono::Duration::seconds(300))
                    .to_rfc3339_opts(SecondsFormat::Secs, true),
            ),
        ] {
            let url = format!("https://portal.gov.in/ttl-{label}.csv");
            persist_raw_cache_if_clean(&url, body, "text/csv", &sha, &bad_ts, false, &url, &cdir);
            let url_hash = compute_sha256(url.as_bytes());
            assert!(
                cdir.join(format!("{url_hash}.bin")).exists(),
                "precondition: cache file created for {label}"
            );

            // SHA-256-pinned read intentionally bypasses TTL
            let pinned_hit =
                read_validated_disk_cache(&url, Some(&sha), 10_000, &cdir).expect("pinned read ok");
            assert!(
                pinned_hit.is_some(),
                "pinned entry should still hit for {label}"
            );

            // Unpinned read MUST fail closed and evict both files!
            let unpinned =
                read_validated_disk_cache(&url, None, 10_000, &cdir).expect("unpinned read ok");
            assert!(
                unpinned.is_none(),
                "unpinned entry with {label} fetched_at MUST fail closed"
            );
            assert!(
                !cdir.join(format!("{url_hash}.bin")).exists(),
                "unpinned {label} .bin must be evicted"
            );
            assert!(
                !cdir.join(format!("{url_hash}.meta.json")).exists(),
                "unpinned {label} .meta.json must be evicted"
            );
        }

        // Valid fresh timestamp still hits for unpinned read!
        let ok_url = "https://portal.gov.in/ttl-fresh.csv";
        let now = utc_now_iso();
        persist_raw_cache_if_clean(ok_url, body, "text/csv", &sha, &now, false, ok_url, &cdir);
        let fresh_hit = read_validated_disk_cache(ok_url, None, 10_000, &cdir)
            .expect("fresh read ok")
            .expect("fresh unpinned entry must hit");
        assert_eq!(fresh_hit.bytes, body);
    }

    #[tokio::test]
    async fn load_dataset_options_default_enforces_robots_and_polite_spacing_d52() {
        let def = LoadDatasetOptions::default();
        assert!(
            def.respect_robots,
            "LoadDatasetOptions::default() must enable robots.txt enforcement"
        );
        assert_eq!(
            def.min_request_interval,
            Duration::from_secs_f64(DEFAULT_POLITE_INTERVAL_SECS),
            "LoadDatasetOptions::default() must enable polite request spacing"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 2048];
                    let n = sock.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let resp: Vec<u8> = if req.starts_with("GET /robots.txt ") {
                        let b = b"User-agent: *\nDisallow: /private.csv\n";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            b.len()
                        )
                        .into_bytes()
                        .into_iter()
                        .chain(b.iter().copied())
                        .collect()
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\nContent-Length: 8\r\nConnection: close\r\n\r\na,b\n1,2\n".to_vec()
                    };
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let opts = LoadDatasetOptions {
            allow_private_urls: true,
            require_https: false,
            ..Default::default()
        };
        let err = load_dataset(&format!("http://{addr}/private.csv"), &opts)
            .await
            .expect_err("default LoadDatasetOptions must block robots.txt disallowed path");
        assert!(matches!(err, ConnectorError::AccessDenied(_)));
    }

    #[tokio::test]
    async fn demo_sample_false_and_secondary_propagation_f032_f103() {
        let tmp = tempfile::tempdir().expect("tmp");

        // F103: JSON with `"is_demo_sample": false` must return false even with DEMO_SAMPLE in notes
        let json_false = serde_json::to_vec(&json!({
            "is_demo_sample": false,
            "notes": "unrelated DEMO_SAMPLE description",
            "records": [{"id": "R1"}]
        }))
        .unwrap();
        let ds_json = load_dataset_from_bytes(
            &json_false,
            "real.json",
            "application/json",
            &LoadDatasetOptions::default(),
        )
        .unwrap();
        assert!(!ds_json.is_demo_sample);

        // F103: CSV with `is_demo_sample: false`
        let csv_false = b"id,is_demo_sample\n1,false\n";
        let ds_csv = load_dataset_from_bytes(
            csv_false,
            "real.csv",
            "text/csv",
            &LoadDatasetOptions::default(),
        )
        .unwrap();
        assert!(!ds_csv.is_demo_sample);

        // F032: secondary is_demo_sample propagates to combined dataset
        let p_path = tmp.path().join("primary.csv");
        let s_path = tmp.path().join("secondary.json");
        fs::write(&p_path, b"purchaser_name,amount\nClean Corp,1000\n").unwrap();
        fs::write(
            &s_path,
            serde_json::to_vec(&json!({
                "is_demo_sample": true,
                "records": [{"company_name": "Clean Corp", "csr_total": 5.0}]
            }))
            .unwrap(),
        )
        .unwrap();
        let ds_joined = load_dataset(
            p_path.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                secondary_url: Some(s_path.to_str().unwrap().to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(ds_joined.is_demo_sample);
    }

    #[tokio::test]
    async fn scanned_pdf_image_blocks_raw_cache_f035() {
        use lopdf::{dictionary, Object, Stream};

        let tmp = tempfile::tempdir().expect("tmp");
        let cdir = tmp.path().join("pdf_cache");

        // Build PDF with text AND an embedded raster Image XObject
        let mut doc =
            lopdf::Document::load_mem(&crate::formats::build_minimal_test_pdf("Clean header text"))
                .unwrap();
        let img_stream = Stream::new(
            dictionary! {
                "Type" => "XObject",
                "Subtype" => "Image",
                "Width" => 1,
                "Height" => 1,
                "BitsPerComponent" => 8,
                "ColorSpace" => "DeviceRGB",
            },
            vec![255, 0, 0],
        );
        let _img_id = doc.add_object(Object::Stream(img_stream));
        let mut pdf_bytes = Vec::new();
        doc.save_to(&mut pdf_bytes).unwrap();
        let sha = compute_sha256(&pdf_bytes);

        let (addr, _h) = serve_bytes(pdf_bytes, "application/pdf").await;
        let url = format!("http://{addr}/scanned.pdf");
        let opts = LoadDatasetOptions {
            expected_sha256: Some(sha.clone()),
            use_cache: true,
            cache_dir: Some(cdir.clone()),
            allow_private_urls: true,
            require_https: false,
            min_request_interval: Duration::ZERO,
            ..Default::default()
        };
        let ds = load_dataset(&url, &opts).await.expect("pdf loads");
        assert_eq!(ds.format, "pdf");
        let uh = compute_sha256(url.as_bytes());
        assert!(!cdir.join(format!("{uh}.bin")).exists());
        assert!(read_pinned_mem_cache(&url, Some(&sha), 10_000_000)
            .unwrap()
            .is_none());
        evict_pinned_mem_cache(&url, None);
    }

    #[tokio::test]
    async fn redirect_final_url_and_secondary_validator_f115_f116() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let csv_body = b"buyer,amount\nPWD,100\n";
        let sha = compute_sha256(csv_body);
        tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req.starts_with("GET /robots.txt ") {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    } else if req.starts_with("GET /start.csv ") {
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/final.csv\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .into_bytes()
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            csv_body.len()
                        )
                        .into_bytes()
                        .into_iter()
                        .chain(csv_body.iter().copied())
                        .collect()
                    };
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let start_url = format!("http://{addr}/start.csv");
        let final_url = format!("http://{addr}/final.csv");
        let opts = LoadDatasetOptions {
            expected_sha256: Some(sha),
            allow_private_urls: true,
            require_https: false,
            respect_robots: false,
            min_request_interval: Duration::ZERO,
            ..Default::default()
        };
        let ds = load_dataset(&start_url, &opts)
            .await
            .expect("redirect load");
        assert_eq!(ds.retrieval_url.as_deref(), Some(start_url.as_str()));
        assert_eq!(ds.final_url.as_deref(), Some(final_url.as_str()));
        assert_eq!(
            ds.provenance.get("final_url").and_then(Value::as_str),
            Some(final_url.as_str())
        );

        // F116: url_validator enforced on secondary dataset URL
        let sec_blocked_url = format!("http://{addr}/blocked-sec.csv");
        let opts_sec = LoadDatasetOptions {
            secondary_url: Some(sec_blocked_url.clone()),
            allow_private_urls: true,
            require_https: false,
            respect_robots: false,
            min_request_interval: Duration::ZERO,
            ..Default::default()
        };
        let err = load_dataset_with_validator(&final_url, &opts_sec, |u| {
            if u.contains("blocked-sec") {
                return Err(ConnectorError::SsrfBlocked("secondary blocked".into()));
            }
            Ok(())
        })
        .await
        .expect_err("secondary URL must be validated");
        assert!(matches!(err, ConnectorError::SsrfBlocked(_)));
    }

    #[tokio::test]
    async fn source_url_hint_and_ub1_secondary_pages_gate_f107_f007() {
        let tmp = tempfile::tempdir().expect("tmp");

        // F107: local filename with state name + extension still honors source_url_hint
        let local_csv = tmp.path().join("assam_tenders.csv");
        fs::write(
            &local_csv,
            b"ocid,tender/id,tender/value/amount\nocds-1,T1,1000\n",
        )
        .unwrap();
        let ds_hint = load_dataset(
            local_csv.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                source_url_hint: Some("https://data.example.org/tenders.csv".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            ds_hint.records[0].get("source_url"),
            Some(&json!("https://data.example.org/tenders.csv"))
        );

        // F007: secondary_document="pages" gated to UB1 (or explicit opt-in)
        let pdf1 = tmp.path().join("p1.pdf");
        let pdf2 = tmp.path().join("p2.pdf");
        fs::write(
            &pdf1,
            crate::formats::build_minimal_test_pdf("Primary page 1"),
        )
        .unwrap();
        fs::write(
            &pdf2,
            crate::formats::build_minimal_test_pdf("Secondary page 1"),
        )
        .unwrap();

        let mut non_ub_ctx = Map::new();
        non_ub_ctx.insert("secondary_document".into(), json!("pages"));
        let ds_non_ub = load_dataset(
            pdf1.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                secondary_url: Some(pdf2.to_str().unwrap().to_string()),
                context: non_ub_ctx,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(ds_non_ub.records.len(), 1);
        assert_eq!(
            ds_non_ub.records[0].get("document"),
            Some(&json!("primary"))
        );

        let mut ub_ctx = Map::new();
        ub_ctx.insert("secondary_document".into(), json!("pages"));
        ub_ctx.insert("union_budget".into(), json!({"financial_year": "2023-24"}));
        let ds_ub = load_dataset(
            pdf1.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                secondary_url: Some(pdf2.to_str().unwrap().to_string()),
                context: ub_ctx,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(ds_ub.records.len(), 2);
        assert_eq!(ds_ub.records[0].get("document"), Some(&json!("primary")));
        assert_eq!(ds_ub.records[1].get("document"), Some(&json!("secondary")));
    }

    #[test]
    fn precache_pii_gate_depth_xlsx_rels_zip_macosx_and_gzip_header_cp05() {
        // 1. Deeply nested JSON (>32 levels) must fail closed (scan_complete = false)
        let mut deep = json!("safe");
        for _ in 0..40 {
            deep = json!({"a": deep});
        }
        let deep_bytes = serde_json::to_vec(&deep).unwrap();
        let (has_pii, scan_ok) = inspect_raw_payload_for_pii(
            &deep_bytes,
            deep_bytes.len(),
            "json",
            Some(&deep),
            None,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
        );
        assert!(!has_pii);
        assert!(!scan_ok, "depth-exceeded JSON must block raw cache");

        // 2. XLSX with worksheet outside xl/worksheets/ (resolved via workbook.xml.rels)
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";
        let mut xlsx_cur = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut xlsx_cur);
            let opts = SimpleFileOptions::default();
            let wb = format!(
                r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="Hidden" sheetId="1" r:id="rId1"/></sheets></workbook>"#
            );
            let rels = format!(
                r#"<?xml version="1.0"?><Relationships xmlns="{pkg_rns}"><Relationship Id="rId1" Target="sheets/custom_sheet.xml"/></Relationships>"#
            );
            let sheet = format!(
                r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
                    <row r="1"><c r="A1" t="inlineStr"><is><t>bank_account</t></is></c></row>
                    <row r="2"><c r="A2" t="inlineStr"><is><t>123456789012</t></is></c></row>
                </sheetData></worksheet>"#
            );
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.start_file("xl/sheets/custom_sheet.xml", opts).unwrap();
            zw.write_all(sheet.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let xlsx_bytes = xlsx_cur.into_inner();
        let (xlsx_pii, xlsx_ok) = inspect_raw_payload_for_pii(
            &xlsx_bytes,
            xlsx_bytes.len(),
            "xlsx",
            None,
            None,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
        );
        assert!(
            xlsx_pii,
            "non-standard XLSX rels sheet PII must be detected"
        );
        assert!(xlsx_ok);

        // 3. ZIP with __MACOSX/._leak.txt containing PII must NOT be skipped
        let mut zip_cur = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_cur);
            let opts = SimpleFileOptions::default();
            zw.start_file("data.csv", opts).unwrap();
            zw.write_all(b"Dept,Amount\nPWD,100\n").unwrap();
            zw.start_file("__MACOSX/._leak.txt", opts).unwrap();
            zw.write_all(b"Contact citizen@example.org for details")
                .unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = zip_cur.into_inner();
        let (zip_pii, zip_ok) = inspect_raw_payload_for_pii(
            &zip_bytes,
            zip_bytes.len(),
            "zip",
            None,
            None,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
        );
        assert!(zip_pii, "__MACOSX sidecar PII must be detected");
        assert!(zip_ok);

        // 4. GZIP header FCOMMENT containing PII must be flagged
        let mut gz_buf = Vec::new();
        {
            let mut enc = flate2::GzBuilder::new()
                .comment("uploaded by auditor@example.org")
                .write(&mut gz_buf, Compression::default());
            enc.write_all(b"Dept,Amount\nHealth,100\n").unwrap();
            enc.finish().unwrap();
        }
        let (gz_pii, gz_ok) = inspect_gzip_header_for_pii(&gz_buf);
        assert!(gz_pii, "GZIP FCOMMENT PII must be flagged");
        assert!(gz_ok);
    }

    #[tokio::test]
    async fn methodology_gate_p1_secondary_tar_budget_and_timeout_cp11_cp18_cp20_ve04() {
        let tmp = tempfile::tempdir().expect("tmp");

        // CP-20: non-finite / negative timeouts never panic
        assert_eq!(
            safe_timeout_duration(f64::NAN, 10.0),
            Duration::from_secs(10)
        );
        assert_eq!(
            safe_timeout_duration(f64::INFINITY, 10.0),
            Duration::from_secs(10)
        );
        assert_eq!(
            safe_timeout_duration(f64::NEG_INFINITY, 10.0),
            Duration::from_secs(10)
        );
        assert_eq!(safe_timeout_duration(-5.0, 10.0), Duration::from_secs(10));
        assert_eq!(
            safe_timeout_duration(99_999.0, 10.0),
            Duration::from_secs(3600)
        );

        // CP-11b: foreign methodology context block cannot hijack archive_member when methodology_code != P10
        let zip_path = tmp.path().join("bundle.zip");
        {
            let mut cur = Cursor::new(Vec::new());
            let mut zw = zip::ZipWriter::new(&mut cur);
            let opts = SimpleFileOptions::default();
            zw.start_file("a_primary.csv", opts).unwrap();
            zw.write_all(b"Dept,Amount\nPrimary,100\n").unwrap();
            zw.start_file("z_secret.csv", opts).unwrap();
            zw.write_all(b"Dept,Amount\nSecret,999\n").unwrap();
            zw.finish().unwrap();
            fs::write(&zip_path, cur.into_inner()).unwrap();
        }
        let mut hijacked_ctx = Map::new();
        hijacked_ctx.insert("methodology_code".into(), json!("M6"));
        hijacked_ctx.insert(
            "innocent_but_locked_up".into(),
            json!({"archive_member": "z_secret.csv"}),
        );
        let ds_m6 = load_dataset(
            zip_path.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                context: hijacked_ctx,
                ..Default::default()
            },
        )
        .await
        .expect("load zip under M6");
        assert_eq!(ds_m6.records[0].get("Dept"), Some(&json!("Primary")));

        // VE-04: P1 secondary PDF pages are appended without requiring union_budget
        let pdf1 = tmp.path().join("p1_main.pdf");
        let pdf2 = tmp.path().join("p1_sec.pdf");
        fs::write(
            &pdf1,
            crate::formats::build_minimal_test_pdf("Police demand primary"),
        )
        .unwrap();
        fs::write(
            &pdf2,
            crate::formats::build_minimal_test_pdf("Police demand secondary"),
        )
        .unwrap();
        let mut p1_ctx = Map::new();
        p1_ctx.insert("methodology_code".into(), json!("P1"));
        let ds_p1 = load_dataset(
            pdf1.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                secondary_url: Some(pdf2.to_str().unwrap().to_string()),
                context: p1_ctx,
                ..Default::default()
            },
        )
        .await
        .expect("load P1 primary + secondary PDF");
        assert_eq!(ds_p1.records.len(), 2);
        assert_eq!(ds_p1.records[0].get("document"), Some(&json!("primary")));
        assert_eq!(ds_p1.records[1].get("document"), Some(&json!("secondary")));

        // CP-18a: TAR decompression charges shared DecompressionBudget
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let data = b"Dept,Amount\nHealth,1234567890\n".repeat(40);
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "data.csv", &data[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut budget = DecompressionBudget::new(tar_bytes.len(), 500, 100.0);
        let tar_res = parse_tar_bytes(
            &tar_bytes,
            "oversize.tar",
            None,
            false,
            false,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            100.0,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
            &mut budget,
        );
        assert!(
            matches!(tar_res, Err(ConnectorError::SizeLimitExceeded(_))),
            "TAR exceeding remaining budget must fail closed"
        );
    }

    #[test]
    fn pdf_xmp_pii_and_bounded_pdf_pii_gate_audit_f1() {
        use lopdf::{dictionary, Object, Stream};

        // 1. PII present ONLY in /Root -> /Metadata XMP stream (including entity-escaped email) is caught
        let mut doc =
            lopdf::Document::load_mem(&crate::formats::build_minimal_test_pdf("Clean CAG page 1"))
                .unwrap();
        let xmp = br#"<?xpacket begin=""?><x:xmpmeta><dc:creator>hidden&#64;example.com</dc:creator></x:xmpmeta>"#;
        let meta_id = doc.add_object(Stream::new(
            dictionary! { "Type" => "Metadata", "Subtype" => "XML" },
            xmp.to_vec(),
        ));
        let catalog_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
        doc.get_dictionary_mut(catalog_id)
            .unwrap()
            .set("Metadata", Object::Reference(meta_id));
        let mut pdf_bytes = Vec::new();
        doc.save_to(&mut pdf_bytes).unwrap();

        let pre_pages = vec![PdfPage {
            page: 1,
            raw_text: "Clean CAG page 1".to_string(),
        }];
        let (has_pii, scan_ok) = inspect_raw_payload_for_pii(
            &pdf_bytes,
            pdf_bytes.len(),
            "pdf",
            None,
            Some(&pre_pages),
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
        );
        assert!(has_pii, "XMP /Metadata PII must be detected");
        assert!(scan_ok);

        // 2. Bounded pdf_contains_image_or_blank_page_with_cap & extract_pdf_metadata_strings_with_cap
        //    fail closed when a real FlateDecode /ObjStm bomb exceeds max_decompress_bytes
        let objstm_body = format!("10 0 ({})", "A".repeat(64 * 1024));
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(objstm_body.as_bytes()).unwrap();
        let compressed_objstm = enc.finish().unwrap();
        let mut bomb_pdf = Vec::new();
        bomb_pdf.extend_from_slice(b"%PDF-1.5\n");
        let off1 = bomb_pdf.len();
        bomb_pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        let off2 = bomb_pdf.len();
        bomb_pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        let off3 = bomb_pdf.len();
        bomb_pdf.extend_from_slice(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
        );
        let off4 = bomb_pdf.len();
        bomb_pdf.extend_from_slice(
            format!(
                "4 0 obj\n<< /Type /ObjStm /N 1 /First 5 /Filter /FlateDecode /Length {} >>\nstream\n",
                compressed_objstm.len()
            )
            .as_bytes(),
        );
        bomb_pdf.extend_from_slice(&compressed_objstm);
        bomb_pdf.extend_from_slice(b"\nendstream\nendobj\n");
        let xref_off = bomb_pdf.len();
        bomb_pdf.extend_from_slice(
            format!(
                "xref\n0 5\n0000000000 65535 f \n{off1:010} 00000 n \n{off2:010} 00000 n \n{off3:010} 00000 n \n{off4:010} 00000 n \ntrailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n"
            )
            .as_bytes(),
        );

        assert!(
            !pdf_contains_image_or_blank_page_with_cap(&bomb_pdf, &pre_pages, 256 * 1024),
            "control: same ObjStm PDF loads cleanly when cap is above decompressed size"
        );
        assert!(
            pdf_contains_image_or_blank_page_with_cap(&bomb_pdf, &pre_pages, 4096),
            "ObjStm decompression bomb exceeding cap must fail closed (true)"
        );
        assert!(
            crate::formats::extract_pdf_metadata_strings_with_cap(&bomb_pdf, 4096).is_none(),
            "extract_pdf_metadata_strings_with_cap must fail closed (None) on ObjStm bomb"
        );
    }

    #[test]
    fn precache_pii_gate_utf16_xlsx_rich_text_dup_zip_and_multimember_gzip_audit_f5() {
        use flate2::Compression;
        use zip::write::SimpleFileOptions;

        let encode_utf16_le = |s: &str, with_bom: bool| -> Vec<u8> {
            let mut out = Vec::new();
            if with_bom {
                out.extend_from_slice(&[0xff, 0xfe]);
            }
            for u in s.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        };
        let encode_utf16_be = |s: &str, with_bom: bool| -> Vec<u8> {
            let mut out = Vec::new();
            if with_bom {
                out.extend_from_slice(&[0xfe, 0xff]);
            }
            for u in s.encode_utf16() {
                out.extend_from_slice(&u.to_be_bytes());
            }
            out
        };

        // 1. UTF-16LE (BOM + BOM-less) and UTF-16BE PII payloads caught by scan_text_bytes_for_pii
        let xml_pii = "<core><creator>secret.user@example.com</creator></core>";
        assert_eq!(
            scan_text_bytes_for_pii(&encode_utf16_le(xml_pii, true), true),
            (true, true)
        );
        assert_eq!(
            scan_text_bytes_for_pii(&encode_utf16_be(xml_pii, true), true),
            (true, true)
        );
        assert_eq!(
            scan_text_bytes_for_pii(&encode_utf16_le(xml_pii, false), true),
            (true, true)
        );
        // Clean BOM-less NUL-bearing payload fails closed (false, false)
        assert_eq!(
            scan_text_bytes_for_pii(&encode_utf16_le("Clean budget note", false), false),
            (false, false)
        );

        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let pkg_rns = "http://schemas.openxmlformats.org/package/2006/relationships";
        let wb = format!(
            r#"<?xml version="1.0"?><workbook xmlns="{ns}" xmlns:r="{rns}"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>"#
        );
        let rels = format!(
            r#"<?xml version="1.0"?><Relationships xmlns="{pkg_rns}"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#
        );
        let clean_sheet = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>
            <row r="1"><c r="A1" t="inlineStr"><is><t>Dept</t></is></c><c r="B1" t="inlineStr"><is><t>Amt</t></is></c></row>
            <row r="2"><c r="A2" t="inlineStr"><is><t>Health</t></is></c><c r="B2"><v>100</v></c></row>
            </sheetData></worksheet>"#
        );

        // 2. Unreferenced rich-text <si> split across <r><t> tags in xl/sharedStrings.xml is caught
        let orphan_sst = format!(
            r#"<?xml version="1.0"?><sst xmlns="{ns}" count="1" uniqueCount="1"><si><r><t>alice</t></r><r><t>@example.com</t></r></si></sst>"#
        );
        let mut cur_rt = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_rt);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(clean_sheet.as_bytes()).unwrap();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(orphan_sst.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let rt_bytes = cur_rt.into_inner();
        let (rt_pii, rt_ok) = inspect_raw_payload_for_pii(
            &rt_bytes,
            rt_bytes.len(),
            "xlsx",
            None,
            None,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
        );
        assert!(
            rt_pii && rt_ok,
            "orphaned rich-text shared string PII must be caught"
        );

        // 3. Duplicate ZIP entry names (both exact duplicate via raw patch & ./-prefixed alias)
        //    fail closed (false, false)
        let mut cur_dup = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_dup);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(clean_sheet.as_bytes()).unwrap();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(b"<?xml version=\"1.0\"?><sst/>").unwrap();
            // Same-length placeholder name patched in-place to create an exact duplicate ZIP entry
            zw.start_file("xl/sharedStrinXX.xml", opts).unwrap();
            zw.write_all(b"<?xml version=\"1.0\"?><sst/>").unwrap();
            zw.finish().unwrap();
        }
        let mut dup_bytes = cur_dup.into_inner();
        let needle = b"xl/sharedStrinXX.xml";
        let repl = b"xl/sharedStrings.xml";
        let mut patched = 0usize;
        for i in 0..=dup_bytes.len().saturating_sub(needle.len()) {
            if &dup_bytes[i..i + needle.len()] == needle {
                dup_bytes[i..i + needle.len()].copy_from_slice(repl);
                patched += 1;
            }
        }
        assert_eq!(
            patched, 2,
            "expected local header + central directory filename patch"
        );
        let (dup_pii, dup_ok) = inspect_raw_payload_for_pii(
            &dup_bytes,
            dup_bytes.len(),
            "xlsx",
            None,
            None,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
        );
        assert!(
            !dup_pii && !dup_ok,
            "exact duplicate ZIP member names must fail closed"
        );

        let mut cur_alias = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_alias);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(clean_sheet.as_bytes()).unwrap();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(b"<?xml version=\"1.0\"?><sst/>").unwrap();
            zw.start_file("./xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(b"<?xml version=\"1.0\"?><sst/>").unwrap();
            zw.finish().unwrap();
        }
        let alias_bytes = cur_alias.into_inner();
        let (alias_pii, alias_ok) = inspect_raw_payload_for_pii(
            &alias_bytes,
            alias_bytes.len(),
            "xlsx",
            None,
            None,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
        );
        assert!(
            !alias_pii && !alias_ok,
            "normalized-duplicate ./-prefixed ZIP member names must fail closed"
        );

        // 4. Multi-member GZIP: PII in 2nd member's FNAME/FCOMMENT is caught
        let mut multi_gz = Vec::new();
        {
            let mut enc1 = flate2::GzBuilder::new()
                .filename("clean_part1.csv")
                .write(&mut multi_gz, Compression::default());
            enc1.write_all(b"Dept,Amount\nHealth,100\n").unwrap();
            enc1.finish().unwrap();
        }
        {
            let mut enc2 = flate2::GzBuilder::new()
                .comment("second member uploaded by leak@example.org")
                .write(&mut multi_gz, Compression::default());
            enc2.write_all(b"PWD,200\n").unwrap();
            enc2.finish().unwrap();
        }
        assert_eq!(
            inspect_gzip_header_for_pii(&multi_gz),
            (true, true),
            "2nd gzip member FCOMMENT PII must be caught"
        );

        // 5. Trailing non-gzip bytes after valid gzip fail closed
        let mut trailing_gz = Vec::new();
        {
            let mut enc = flate2::GzBuilder::new().write(&mut trailing_gz, Compression::default());
            enc.write_all(b"Dept,Amount\nHealth,100\n").unwrap();
            enc.finish().unwrap();
        }
        trailing_gz.extend_from_slice(b"unparsed trailing data");
        assert_eq!(
            inspect_gzip_header_for_pii(&trailing_gz),
            (false, false),
            "unparsed trailing bytes after gzip must fail closed"
        );
    }

    #[test]
    fn tar_gz_does_not_double_charge_decompression_budget_audit_f6() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let mut tar_raw = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_raw);
            let mut csv_payload = String::from("Dept,Amount\n");
            for i in 0..200 {
                csv_payload.push_str(&format!("Department_{i:04},{}\n", 10_000 + i));
            }
            let data = csv_payload.into_bytes();
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "data.csv", &data[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut tgz_bytes = Vec::new();
        {
            let mut enc = GzEncoder::new(&mut tgz_bytes, Compression::default());
            enc.write_all(&tar_raw).unwrap();
            enc.finish().unwrap();
        }

        // Budget is 1.2x the decompressed TAR size (>100%, <200%): double-charging would fail!
        let max_bytes = tar_raw.len() + 1024;
        let mut budget = DecompressionBudget::new(tgz_bytes.len(), max_bytes, 100.0);
        let parsed = parse_tar_bytes(
            &tgz_bytes,
            "archive.tar.gz",
            None,
            false,
            false,
            max_bytes,
            100.0,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
            &mut budget,
        )
        .expect(".tar.gz within 100% of budget must not fail due to double-charging");
        assert_eq!(parsed.records.len(), 200);

        // Truly oversized .tar.gz (>100% of budget) still fails closed
        let mut tiny_budget =
            DecompressionBudget::new(tgz_bytes.len(), tar_raw.len().saturating_sub(512), 100.0);
        let err = parse_tar_bytes(
            &tgz_bytes,
            "oversize.tar.gz",
            None,
            false,
            false,
            tar_raw.len().saturating_sub(512),
            100.0,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
            &mut tiny_budget,
        );
        assert!(
            matches!(err, Err(ConnectorError::SizeLimitExceeded(_))),
            "oversized .tar.gz must still fail closed"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_symlink_canonical_loading_uid_and_symlinked_cdir_audit_f8() {
        use std::os::unix::fs::symlink;

        assert!(
            current_process_uid().is_some(),
            "portable current_process_uid must resolve on Unix"
        );

        let allowed = tempfile::tempdir().expect("allowed dir");
        let outside = tempfile::tempdir().expect("outside dir");
        let real_inside = allowed.path().join("real.csv");
        let real_outside = outside.path().join("secret.csv");
        fs::write(&real_inside, b"Dept,Amount\nHealth,500\n").unwrap();
        fs::write(&real_outside, b"Dept,Amount\nSecret,999\n").unwrap();

        let link_inside = allowed.path().join("link_inside.csv");
        let link_outside = allowed.path().join("link_outside.csv");
        symlink(&real_inside, &link_inside).unwrap();
        symlink(&real_outside, &link_outside).unwrap();

        // 1. Direct read_regular_file_bounded rejects symlinks atomically (O_NOFOLLOW + lstat)
        assert!(
            read_regular_file_bounded(&link_inside, 1024, true).is_none(),
            "read_regular_file_bounded must refuse symlinks"
        );

        // 2. load_dataset accepts valid symlink whose canonical target stays inside allowed_local_dir
        let ds_ok = load_dataset(
            link_inside.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                allowed_local_dir: Some(allowed.path().to_path_buf()),
                ..Default::default()
            },
        )
        .await
        .expect("valid symlink staying inside allowed_local_dir must load cleanly");
        assert_eq!(ds_ok.records.len(), 1);
        assert_eq!(ds_ok.records[0].get("Dept"), Some(&json!("Health")));

        // 3. load_dataset rejects symlink escaping allowed_local_dir
        let err_esc = load_dataset(
            link_outside.to_str().unwrap(),
            &LoadDatasetOptions {
                allow_local_files: true,
                allowed_local_dir: Some(allowed.path().to_path_buf()),
                ..Default::default()
            },
        )
        .await
        .expect_err("symlink escaping allowed_local_dir must be denied");
        assert!(matches!(err_esc, ConnectorError::AccessDenied(_)));

        // 4. persist_raw_cache_if_clean with has_pii=true must NEVER unlink through a symlinked cdir
        let victim_dir = tempfile::tempdir().expect("victim dir");
        let url = "https://example.gov.in/report.csv";
        let url_hash = compute_sha256(url.as_bytes());
        let victim_bin = victim_dir.path().join(format!("{url_hash}.bin"));
        let victim_meta = victim_dir.path().join(format!("{url_hash}.meta.json"));
        fs::write(&victim_bin, b"precious").unwrap();
        fs::write(&victim_meta, b"{}").unwrap();

        let symlink_holder = tempfile::tempdir().expect("holder");
        let symlinked_cdir = symlink_holder.path().join("cdir_link");
        symlink(victim_dir.path(), &symlinked_cdir).unwrap();

        persist_raw_cache_if_clean(
            url,
            b"",
            "text/csv",
            "00",
            "2026-01-01T00:00:00Z",
            true,
            url,
            &symlinked_cdir,
        );
        assert!(
            victim_bin.exists() && victim_meta.exists(),
            "PII purge must NEVER traverse a symlinked cache directory to unlink target files"
        );
    }

    #[test]
    fn wave1_official_cdn_and_portal_provenance_inference() {
        let empty = Map::new();
        let ap_cdn = resolve_provenance(
            "https://d1iqs11s118g8j.cloudfront.net/uploads/GO%27s/2026FIN_MS168_E.pdf",
            None,
            &empty,
            "00",
            None,
            None,
            1024,
            "2026-12-06T00:00:00Z",
            None,
        );
        assert_eq!(
            ap_cdn.official_publisher.as_deref(),
            Some("Finance Department, Government of Andhra Pradesh")
        );
        assert_eq!(
            ap_cdn.source_landing_page.as_deref(),
            Some("https://apfinance.gov.in/")
        );
        assert_eq!(
            ap_cdn.mirror_name.as_deref(),
            Some("AP Finance CloudFront Distribution")
        );

        let tn_cms = resolve_provenance(
            "https://cms.tn.gov.in/cms_migrated/document/GO/hfw_e_427_MS_2026.pdf",
            None,
            &empty,
            "00",
            None,
            None,
            1024,
            "2026-12-06T00:00:00Z",
            None,
        );
        assert_eq!(
            tn_cms.official_publisher.as_deref(),
            Some("Government of Tamil Nadu")
        );

        let cci = resolve_provenance(
            "https://www.cci.gov.in/images/antitrustorder/en/order1789038268.pdf",
            None,
            &empty,
            "00",
            None,
            None,
            1024,
            "2026-12-06T00:00:00Z",
            None,
        );
        assert_eq!(
            cci.official_publisher.as_deref(),
            Some("Competition Commission of India (CCI)")
        );
    }

    #[test]
    fn resolve_cache_dir_and_lock_file_fail_closed_aw010() {
        // 1. Empty or unset HOME must fall back to UID-scoped temp directory (never relative `.cache` or `/tmp/.cache`)
        let expected_fallback = fallback_private_cache_dir();
        #[cfg(unix)]
        if let Some(uid) = current_process_uid() {
            assert_eq!(
                expected_fallback,
                std::env::temp_dir().join(format!("aiwatchdogs-cache-{uid}"))
            );
        }
        assert_eq!(
            resolve_cache_dir_with_lookup(None, |k| match k {
                "HOME" => Some(String::new()),
                _ => None,
            }),
            expected_fallback
        );
        assert_eq!(
            resolve_cache_dir_with_lookup(None, |k| match k {
                "HOME" => Some("   ".to_string()),
                _ => None,
            }),
            expected_fallback
        );
        assert_eq!(
            resolve_cache_dir_with_lookup(None, |_| None),
            expected_fallback
        );
        assert_eq!(
            resolve_cache_dir_with_lookup(None, |k| match k {
                "HOME" => Some("/home/tester".to_string()),
                _ => None,
            }),
            PathBuf::from("/home/tester")
                .join(".cache")
                .join("aiwatchdogs")
        );

        // 2. Non-regular .cache.lock (directory or symlink) must fail closed on read & write
        let tmp = tempfile::tempdir().expect("tmp");
        let cdir_dirlock = tmp.path().join("dir_lock_cache");
        fs::create_dir_all(cdir_dirlock.join(".cache.lock")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cdir_dirlock, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(lock_cache_dir_file(&cdir_dirlock).is_none());

        let body = b"k,v\n1,2\n";
        let sha = compute_sha256(body);
        let url = "https://portal.gov.in/lock-fail-closed.csv";
        let now = utc_now_iso();
        persist_raw_cache_if_clean(url, body, "text/csv", &sha, &now, false, url, &cdir_dirlock);
        let url_hash = compute_sha256(url.as_bytes());
        assert!(
            !cdir_dirlock.join(format!("{url_hash}.bin")).exists(),
            "persist must fail closed when .cache.lock is not a regular file"
        );
        assert!(
            read_validated_disk_cache(url, Some(&sha), 10_000, &cdir_dirlock)
                .unwrap()
                .is_none(),
            "read must fail closed when .cache.lock cannot be locked"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let cdir_symlock = tmp.path().join("sym_lock_cache");
            fs::create_dir_all(&cdir_symlock).unwrap();
            fs::set_permissions(&cdir_symlock, fs::Permissions::from_mode(0o700)).unwrap();
            let decoy = tmp.path().join("decoy.txt");
            fs::write(&decoy, b"decoy").unwrap();
            symlink(&decoy, cdir_symlock.join(".cache.lock")).unwrap();
            assert!(lock_cache_dir_file(&cdir_symlock).is_none());
            persist_raw_cache_if_clean(
                url,
                body,
                "text/csv",
                &sha,
                &now,
                false,
                url,
                &cdir_symlock,
            );
            assert!(!cdir_symlock.join(format!("{url_hash}.bin")).exists());
        }
    }

    #[test]
    fn pdf_image_scanner_enforces_cumulative_objstm_cap_vb_h55() {
        use lopdf::{dictionary, Document as PdfDocument, Object, SaveOptions, Stream};

        let mut doc = PdfDocument::with_version("1.5");
        let pages_id = doc.new_object_id();
        let content_id = doc.add_object(Stream::new(dictionary! {}, b"BT (Clean) Tj ET".to_vec()));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1,
            }),
        );
        // 3 separate /ObjStm streams, each ~40 KiB (< 64 KiB individually, ~120 KiB cumulatively).
        let mut info = dictionary! { "Title" => Object::string_literal("Multi ObjStm") };
        for i in 0..3 {
            let d_id = doc.add_object(dictionary! {
                "Pad" => Object::string_literal("M".repeat(40 * 1024)),
            });
            info.set(format!("Extra{i}"), d_id);
        }
        let info_id = doc.add_object(info);
        let catalog_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        doc.trailer.set("Root", catalog_id);
        doc.trailer.set("Info", info_id);

        let save_opts = SaveOptions::builder()
            .use_object_streams(true)
            .use_xref_streams(true)
            .max_objects_per_stream(1)
            .compression_level(1)
            .build();
        let mut pdf_bytes = Vec::new();
        doc.save_with_options(&mut pdf_bytes, save_opts).unwrap();

        let pre_pages = vec![PdfPage {
            page: 1,
            raw_text: "Clean".to_string(),
        }];
        assert!(
            !pdf_contains_image_or_blank_page_with_cap(&pdf_bytes, &pre_pages, 512 * 1024),
            "control: cumulative cap above 120 KiB loads cleanly and detects no images"
        );
        assert!(
            pdf_contains_image_or_blank_page_with_cap(&pdf_bytes, &pre_pages, 64 * 1024),
            "cumulative multi-/ObjStm bomb (3 x 40 KiB > 64 KiB cap) must fail closed (true)"
        );
    }

    #[test]
    fn oversized_json_with_shadowed_duplicate_key_pii_fails_closed_vb_m78() {
        // Duplicate key `"a"`: serde_json overwrites earlier PII value with `"clean"`,
        // so `parsed_json` looks clean even though raw bytes carry email PII.
        let raw_json = br#"{"a":"shadowed.pii@example.com","a":"clean","note":"padding payload exceeding scan limit"}"#;
        let parsed: Value = serde_json::from_slice(raw_json).expect("valid json");
        assert_eq!(parsed.get("a"), Some(&json!("clean")));

        // When payload_bytes.len() > scan_limit, JSON MUST fail closed `(false, false)` (refuse caching).
        let (has_pii_over, scan_ok_over) = inspect_raw_payload_for_pii(
            raw_json,
            raw_json.len(),
            "json",
            Some(&parsed),
            None,
            32, // scan_limit = 32 < raw_json.len()
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
        );
        assert_eq!(
            (has_pii_over, scan_ok_over),
            (false, false),
            "JSON exceeding scan_limit must fail closed so shadowed duplicate-key PII cannot be cached"
        );

        // Within scan_limit, raw-byte scan detects the shadowed duplicate-key PII.
        let (has_pii_under, scan_ok_under) = inspect_raw_payload_for_pii(
            raw_json,
            raw_json.len(),
            "json",
            Some(&parsed),
            None,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            DEFAULT_MAX_ZIP_MEMBERS,
            DEFAULT_MAX_PARSE_ROWS,
            DEFAULT_MAX_PDF_PAGES,
            DEFAULT_MAX_PDF_CHARS,
            Some(false),
        );
        assert_eq!((has_pii_under, scan_ok_under), (true, true));
    }

    #[tokio::test]
    async fn pinned_mem_cache_arc_storage_and_async_offload_vb_m79() {
        let body = b"department,amount\nfinance,5000\n";
        let sha = compute_sha256(body);
        let url = "https://portal.gov.in/vb-m79-arc-cache.csv";
        let now = utc_now_iso();

        evict_pinned_mem_cache(url, None);
        store_pinned_mem_cache(url, Some(&sha), body, "text/csv", &now, false, url);

        // Verify MemCacheEntry stores Arc<Vec<u8>> and reading returns exact bytes cleanly.
        {
            let cache = PINNED_MEM_CACHE.lock();
            let entry = cache
                .entries
                .iter()
                .find(|e| e.key == (url.to_string(), sha.clone()))
                .expect("stored mem cache entry");
            assert_eq!(entry.bytes.as_slice(), body);
            assert_eq!(Arc::strong_count(&entry.bytes), 1);
        }

        let hit = read_pinned_mem_cache(url, Some(&sha), 10_000)
            .expect("mem cache read ok")
            .expect("mem cache hit");
        assert_eq!(hit.bytes, body);

        // End-to-end async load_dataset hits spawn_blocking mem cache without network I/O.
        let tmp = tempfile::tempdir().expect("tmp");
        let ds = load_dataset(
            url,
            &LoadDatasetOptions {
                expected_sha256: Some(sha.clone()),
                use_cache: true,
                cache_dir: Some(tmp.path().to_path_buf()),
                require_https: true,
                allow_private_urls: false,
                respect_robots: false,
                ..Default::default()
            },
        )
        .await
        .expect("async load_dataset from pinned mem cache must succeed");
        assert_eq!(ds.records.len(), 1);
        assert_eq!(ds.records[0].get("department"), Some(&json!("finance")));
        evict_pinned_mem_cache(url, None);
    }

    #[test]
    fn delimited_tar_auto_selects_tsv() {
        let mut tar = tar::Builder::new(Vec::new());
        let data = b"dept\tquantity\nhealth\t20\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "funds.tsv", &data[..])
            .unwrap();
        let raw = tar.into_inner().unwrap();
        let parsed = load_dataset_from_bytes(
            &raw,
            "data.tar",
            "application/x-tar",
            &LoadDatasetOptions {
                use_cache: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0]["quantity"], "20");
        assert_eq!(
            parsed.source_locator.as_deref(),
            Some("tar_member=funds.tsv")
        );
    }

    #[test]
    fn delimited_zip_auto_selects_tsv_over_readme() {
        use zip::write::SimpleFileOptions;
        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .start_file("README.txt", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(b"metadata").unwrap();
        archive
            .start_file("awards.tsv", SimpleFileOptions::default())
            .unwrap();
        archive
            .write_all(b"Buyer\tAmount\nHealth\t1,23,456\n")
            .unwrap();
        let raw = archive.finish().unwrap().into_inner();
        let data = load_dataset_from_bytes(
            &raw,
            "data.zip",
            "application/zip",
            &LoadDatasetOptions {
                use_cache: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(data.records.len(), 1);
        assert_eq!(data.records[0]["Amount"], "1,23,456");
        assert_eq!(
            data.source_locator.as_deref(),
            Some("zip_member=awards.tsv")
        );
    }

    #[test]
    fn parse_zip_rejects_duplicate_and_shadowing_members_vb_l51() {
        use zip::write::SimpleFileOptions;

        // 1. Exact duplicate ZIP member name (use_cache = false).
        let mut cur_dup = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_dup);
            let opts = SimpleFileOptions::default();
            zw.start_file("data.csv", opts).unwrap();
            zw.write_all(b"a,b\n1,2\n").unwrap();
            zw.start_file("datX.csv", opts).unwrap();
            zw.write_all(b"a,b\n9,9\n").unwrap();
            zw.finish().unwrap();
        }
        let mut dup_bytes = cur_dup.into_inner();
        let needle = b"datX.csv";
        let repl = b"data.csv";
        for i in 0..=dup_bytes.len().saturating_sub(needle.len()) {
            if &dup_bytes[i..i + needle.len()] == needle {
                dup_bytes[i..i + needle.len()].copy_from_slice(repl);
            }
        }
        let err_dup = load_dataset_from_bytes(
            &dup_bytes,
            "dup.zip",
            "application/zip",
            &LoadDatasetOptions {
                use_cache: false,
                file_format: Some("zip".to_string()),
                ..Default::default()
            },
        )
        .expect_err("ZIP with duplicate member names must be rejected unconditionally");
        assert!(matches!(err_dup, ConnectorError::UnsafeArchivePath(_)));

        // 2. Normalized shadowing alias (`./data.csv`).
        let mut cur_alias = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_alias);
            let opts = SimpleFileOptions::default();
            zw.start_file("data.csv", opts).unwrap();
            zw.write_all(b"a,b\n1,2\n").unwrap();
            zw.start_file("./data.csv", opts).unwrap();
            zw.write_all(b"a,b\n9,9\n").unwrap();
            zw.finish().unwrap();
        }
        let err_alias = load_dataset_from_bytes(
            &cur_alias.into_inner(),
            "alias.zip",
            "application/zip",
            &LoadDatasetOptions {
                use_cache: false,
                file_format: Some("zip".to_string()),
                ..Default::default()
            },
        )
        .expect_err("ZIP with ./-shadowing member names must be rejected unconditionally");
        assert!(matches!(err_alias, ConnectorError::UnsafeArchivePath(_)));
    }

    #[test]
    fn precache_pii_gate_nonempty_dirs_and_zip_entry_comment_extra_vb2_awd_m23() {
        use zip::write::{FullFileOptions, SimpleFileOptions};

        let scan = |bytes: &[u8], fmt: &str| -> (bool, bool) {
            inspect_raw_payload_for_pii(
                bytes,
                bytes.len(),
                fmt,
                None,
                None,
                DEFAULT_MAX_DECOMPRESSED_BYTES,
                DEFAULT_MAX_COMPRESSION_RATIO,
                DEFAULT_MAX_ZIP_MEMBERS,
                DEFAULT_MAX_PARSE_ROWS,
                DEFAULT_MAX_PDF_PAGES,
                DEFAULT_MAX_PDF_CHARS,
                Some(false),
            )
        };

        // 1. Non-empty trailing-`/` ZIP entry carrying PII must be caught as `(true, true)`.
        let mut cur_dir_pii = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_dir_pii);
            zw.start_file("clean.csv", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"dept,amt\nhealth,100\n").unwrap();
            zw.start_file("dir/", SimpleFileOptions::default()).unwrap();
            zw.write_all(b"citizen email: citizen.secret@example.org\n")
                .unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(
            scan(&cur_dir_pii.into_inner(), "zip"),
            (true, true),
            "non-empty trailing-/ ZIP entry containing PII must be caught"
        );

        // 2. Non-empty trailing-`/` ZIP entry without direct PII must still fail closed `(false, false)`.
        let mut cur_dir_nonempty = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_dir_nonempty);
            zw.start_file("dir/", SimpleFileOptions::default()).unwrap();
            zw.write_all(b"{\"bank_account\":\"12345678901\"}").unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(
            scan(&cur_dir_nonempty.into_inner(), "zip"),
            (false, false),
            "non-empty trailing-/ ZIP entry must fail closed"
        );

        // 3. Genuine empty directory entry (`size == 0 && compressed_size == 0`) with standard
        //    binary extra fields (`0x5455` Extended Timestamp, `0x7875` Info-ZIP New Unix) must
        //    pass cleanly `(false, true)` without false failures!
        let mut cur_std_extra = Cursor::new(Vec::new());
        let ux_payload = [
            0x01u8, 0x04, 0xe8, 0x03, 0x00, 0x00, 0x04, 0xe8, 0x03, 0x00, 0x00,
        ];
        {
            let mut zw = zip::ZipWriter::new(&mut cur_std_extra);
            zw.add_directory("subdir/", SimpleFileOptions::default())
                .unwrap();
            let mut opts = FullFileOptions::default();
            // Extended Timestamp (0x5455): flags=1 (mtime present) + 4B Unix timestamp containing 0x00.
            opts.add_extra_field(0x5455, [0x01u8, 0x00, 0x10, 0x20, 0x65], false)
                .unwrap();
            // Write temporary unreserved ID 0x9998 then patch header ID to Info-ZIP New Unix (0x7875),
            // since zip::ZipWriter rejects writing 0x7875 without the `unreserved` crate feature.
            opts.add_extra_field(0x9998, ux_payload, false).unwrap();
            zw.start_file("subdir/clean.csv", opts).unwrap();
            zw.write_all(b"dept,amt\nfinance,500\n").unwrap();
            zw.finish().unwrap();
        }
        let mut std_extra_bytes = cur_std_extra.into_inner();
        let needle_ux = [0x98u8, 0x99, 0x0b, 0x00];
        let repl_ux = [0x75u8, 0x78, 0x0b, 0x00];
        let mut patched_ux = 0usize;
        for i in 0..=std_extra_bytes.len().saturating_sub(4) {
            if std_extra_bytes[i..i + 4] == needle_ux {
                std_extra_bytes[i..i + 4].copy_from_slice(&repl_ux);
                patched_ux += 1;
            }
        }
        assert!(
            patched_ux >= 2,
            "expected both local and central 0x7875 headers patched"
        );
        assert_eq!(
            scan(&std_extra_bytes, "zip"),
            (false, true),
            "legitimate ZIP with empty dir and 0x5455/0x7875 extra headers must pass cleanly"
        );

        // 4. Non-empty trailing-`/` entry inside XLSX containing PII must be caught as `(true, true)`.
        let wb = r#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
        let rels = r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
        let sheet = r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>k</t></is></c></row></sheetData></worksheet>"#;
        let mut cur_xlsx_dir = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_xlsx_dir);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(sheet.as_bytes()).unwrap();
            zw.start_file("xl/hidden/", opts).unwrap();
            zw.write_all(b"PAN: ABCDE1234F").unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(
            scan(&cur_xlsx_dir.into_inner(), "xlsx"),
            (true, true),
            "non-empty trailing-/ entry inside XLSX containing PII must be caught"
        );

        // 5. ZIP per-entry `comment_raw()` containing PII must be caught as `(true, true)`.
        let mut cur_comment_pii = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_comment_pii);
            let opts = FullFileOptions::default().with_file_comment("owner: leak.user@example.com");
            zw.start_file("clean.csv", opts).unwrap();
            zw.write_all(b"dept,amt\neducation,250\n").unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(
            scan(&cur_comment_pii.into_inner(), "zip"),
            (true, true),
            "ZIP per-entry comment carrying email PII must be caught"
        );

        // 6. ZIP per-entry custom extra field (`0x9999`) containing PII must be caught as `(true, true)`,
        //    and opaque non-UTF-8 binary data in a custom extra field must fail closed `(false, false)`.
        let mut cur_extra_pii = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_extra_pii);
            let mut opts = FullFileOptions::default();
            opts.add_extra_field(0x9999, b"contact: hidden.extra@example.org", false)
                .unwrap();
            zw.start_file("clean.csv", opts).unwrap();
            zw.write_all(b"dept,amt\nwater,100\n").unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(
            scan(&cur_extra_pii.into_inner(), "zip"),
            (true, true),
            "ZIP per-entry extra_data carrying PII must be caught"
        );

        let mut cur_extra_bin = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur_extra_bin);
            let mut opts = FullFileOptions::default();
            opts.add_extra_field(0x9999, [0xffu8, 0xfe, 0x80, 0x90, 0x00, 0xaa], false)
                .unwrap();
            zw.start_file("clean.csv", opts).unwrap();
            zw.write_all(b"dept,amt\nwater,100\n").unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(
            scan(&cur_extra_bin.into_inner(), "zip"),
            (false, false),
            "ZIP per-entry opaque binary custom extra field must fail closed"
        );

        // 7. Non-empty TAR `EntryType::Directory` carrying PII must be caught as `(true, true)`,
        //    while a clean empty TAR directory entry passes `(false, true)`.
        let mut tar_dir_pii = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_dir_pii);
            let payload = b"hidden email: tar.dir.pii@example.com";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Directory);
            hdr.set_size(payload.len() as u64);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "dir/", &payload[..]).unwrap();
            tb.finish().unwrap();
        }
        assert_eq!(
            scan(&tar_dir_pii, "tar"),
            (true, true),
            "non-empty TAR directory entry carrying PII must be caught"
        );

        let mut tar_dir_clean = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_dir_clean);
            let mut dir_hdr = tar::Header::new_gnu();
            dir_hdr.set_entry_type(tar::EntryType::Directory);
            dir_hdr.set_size(0);
            dir_hdr.set_cksum();
            tb.append_data(&mut dir_hdr, "dir/", &[][..]).unwrap();
            let csv = b"dept,amt\nroads,99\n";
            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_entry_type(tar::EntryType::Regular);
            file_hdr.set_size(csv.len() as u64);
            file_hdr.set_cksum();
            tb.append_data(&mut file_hdr, "dir/clean.csv", &csv[..])
                .unwrap();
            tb.finish().unwrap();
        }
        assert_eq!(
            scan(&tar_dir_clean, "tar"),
            (false, true),
            "clean TAR with empty directory entry must pass"
        );
    }

    #[test]
    fn w3_m05_precache_pii_gate_tar_pax_metadata_trailing_zip_gaps_and_xlsx_richtext() {
        use zip::write::SimpleFileOptions;

        let scan = |bytes: &[u8], fmt: &str| -> (bool, bool) {
            inspect_raw_payload_for_pii(
                bytes,
                bytes.len(),
                fmt,
                None,
                None,
                DEFAULT_MAX_DECOMPRESSED_BYTES,
                DEFAULT_MAX_COMPRESSION_RATIO,
                DEFAULT_MAX_ZIP_MEMBERS,
                DEFAULT_MAX_PARSE_ROWS,
                DEFAULT_MAX_PDF_PAGES,
                DEFAULT_MAX_PDF_CHARS,
                Some(false),
            )
        };

        let make_pax_record = |key: &str, val: &str| -> Vec<u8> {
            let body = format!(" {key}={val}\n");
            let mut len = body.len() + 1;
            loop {
                let s = format!("{len}{body}");
                if s.len() == len {
                    return s.into_bytes();
                }
                len = s.len();
            }
        };

        // --- A. TAR bypasses ---
        // 1. TAR directory with USTAR `size = 0` overridden by PAX `size = N` carrying PII
        //    must be caught via `entry.size()` as `(true, true)`.
        let dir_payload = b"PAX dir hidden email: pax.dir.leak@example.com";
        let pax_size_rec = make_pax_record("size", &dir_payload.len().to_string());
        let mut tar_pax_dir_pii = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_pax_dir_pii);
            let mut pax_hdr = tar::Header::new_ustar();
            pax_hdr.set_entry_type(tar::EntryType::XHeader);
            pax_hdr.set_size(pax_size_rec.len() as u64);
            pax_hdr.set_cksum();
            tb.append_data(&mut pax_hdr, "PaxHeaders/dir", &pax_size_rec[..])
                .unwrap();

            // Write raw directory header with USTAR size = 0 followed directly by `dir_payload`
            // (padded to 512 bytes) — exact representation of a PAX size override on a directory.
            let mut dir_hdr = tar::Header::new_ustar();
            dir_hdr.set_path("dir/").unwrap();
            dir_hdr.set_entry_type(tar::EntryType::Directory);
            dir_hdr.set_size(0);
            dir_hdr.set_cksum();
            drop(tb);
            tar_pax_dir_pii.truncate(1024); // keep PAX header (512) + PAX data block (512)
            tar_pax_dir_pii.extend_from_slice(dir_hdr.as_bytes());
            tar_pax_dir_pii.extend_from_slice(dir_payload);
            let pad = (512 - (dir_payload.len() % 512)) % 512;
            tar_pax_dir_pii.resize(tar_pax_dir_pii.len() + pad + 1024, 0u8);
        }
        assert_eq!(
            scan(&tar_pax_dir_pii, "tar"),
            (true, true),
            "TAR directory with USTAR size=0 and PAX size=N carrying PII must be caught"
        );

        // 2. USTAR `username` (`uname`) and `groupname` (`gname`) metadata PII must be caught.
        let mut tar_uname_pii = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_uname_pii);
            let mut hdr = tar::Header::new_ustar();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_username("u.pii@example.com").unwrap();
            let body = b"dept,amt\nwater,10\n";
            hdr.set_size(body.len() as u64);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "clean.csv", &body[..]).unwrap();
            tb.finish().unwrap();
        }
        assert_eq!(
            scan(&tar_uname_pii, "tar"),
            (true, true),
            "TAR USTAR username containing PII must be caught"
        );

        let mut tar_gname_pii = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_gname_pii);
            let mut hdr = tar::Header::new_ustar();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_groupname("g.pii@example.com").unwrap();
            let body = b"dept,amt\nwater,10\n";
            hdr.set_size(body.len() as u64);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "clean.csv", &body[..]).unwrap();
            tb.finish().unwrap();
        }
        assert_eq!(
            scan(&tar_gname_pii, "tar"),
            (true, true),
            "TAR USTAR groupname containing PII must be caught"
        );

        // 3. GNU LongLink (`K`) carrying PII must be caught.
        let mut tar_longlink_pii = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_longlink_pii);
            let long_target = format!("{}longlink.pii@example.com", "a/".repeat(60));
            let mut lk_hdr = tar::Header::new_gnu();
            lk_hdr.set_entry_type(tar::EntryType::GNULongLink);
            lk_hdr.set_size(long_target.len() as u64);
            lk_hdr.set_cksum();
            tb.append_data(&mut lk_hdr, "././@LongLink", long_target.as_bytes())
                .unwrap();
            let mut sym_hdr = tar::Header::new_gnu();
            sym_hdr.set_entry_type(tar::EntryType::Symlink);
            sym_hdr.set_size(0);
            sym_hdr.set_cksum();
            tb.append_data(&mut sym_hdr, "clean_link", &[][..]).unwrap();
            tb.finish().unwrap();
        }
        assert_eq!(
            scan(&tar_longlink_pii, "tar"),
            (true, true),
            "TAR GNU LongLink carrying PII must be caught"
        );

        // 4. PAX extension (`comment=...`) carrying PII must be caught.
        let mut tar_pax_comment_pii = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_pax_comment_pii);
            let pax_rec = make_pax_record("comment", "officer pax.comment@example.org");
            let mut pax_hdr = tar::Header::new_ustar();
            pax_hdr.set_entry_type(tar::EntryType::XHeader);
            pax_hdr.set_size(pax_rec.len() as u64);
            pax_hdr.set_cksum();
            tb.append_data(&mut pax_hdr, "PaxHeaders/clean.csv", &pax_rec[..])
                .unwrap();
            let body = b"dept,amt\nroads,20\n";
            let mut hdr = tar::Header::new_ustar();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_size(body.len() as u64);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "clean.csv", &body[..]).unwrap();
            tb.finish().unwrap();
        }
        assert_eq!(
            scan(&tar_pax_comment_pii, "tar"),
            (true, true),
            "TAR PAX comment extension carrying PII must be caught"
        );

        // 5. Trailing non-zero bytes after first 512-byte all-zero EOF block: PII -> `(true, true)`,
        //    opaque binary -> fail closed `(false, false)`.
        let mut tar_clean_base = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_clean_base);
            let body = b"dept,amt\nroads,20\n";
            let mut hdr = tar::Header::new_ustar();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_size(body.len() as u64);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "clean.csv", &body[..]).unwrap();
            tb.finish().unwrap();
        }
        assert_eq!(
            scan(&tar_clean_base, "tar"),
            (false, true),
            "clean USTAR TAR must pass"
        );
        let mut tar_trailing_pii = tar_clean_base.clone();
        tar_trailing_pii.extend_from_slice(b"smuggled after EOF: trailing.tar@example.com");
        assert_eq!(
            scan(&tar_trailing_pii, "tar"),
            (true, true),
            "TAR trailing bytes after EOF containing PII must be caught"
        );
        let mut tar_trailing_bin = tar_clean_base.clone();
        tar_trailing_bin.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]);
        assert_eq!(
            scan(&tar_trailing_bin, "tar"),
            (false, false),
            "TAR opaque trailing bytes after EOF must fail closed"
        );

        // --- B. ZIP / XLSX structural bypasses ---
        let mut base_zip_cur = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut base_zip_cur);
            zw.start_file("a.csv", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"dept,amt\nhealth,10\n").unwrap();
            zw.start_file("b.csv", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"dept,amt\nwater,20\n").unwrap();
            zw.finish().unwrap();
        }
        let base_zip = base_zip_cur.into_inner();
        assert_eq!(
            scan(&base_zip, "zip"),
            (false, true),
            "clean two-file ZIP must pass"
        );

        // 6. Prepended prefix (`archive.offset() > 0`): PII -> `(true, true)`, clean -> `(false, false)`.
        let mut prefixed_pii = b"prepended prefix.pii@example.com\n".to_vec();
        prefixed_pii.extend_from_slice(&base_zip);
        assert_eq!(
            scan(&prefixed_pii, "zip"),
            (true, true),
            "ZIP with prepended PII prefix (offset > 0) must be caught"
        );
        let mut prefixed_opaque = b"SFX_STUB_NO_PII_BYTES".to_vec();
        prefixed_opaque.extend_from_slice(&base_zip);
        assert_eq!(
            scan(&prefixed_opaque, "zip"),
            (false, false),
            "ZIP with prepended prefix (offset > 0) must fail closed"
        );

        // 7. Inter-entry gap & pre-CD gap: inject gap bytes and shift CD/EOCD offsets validly so
        //    `ZipArchive::new` parses cleanly while hiding bytes in the gap.
        let inject_zip_gap = |src: &[u8], gap_at: usize, gap: &[u8]| -> Vec<u8> {
            let mut arch = ZipArchive::new(Cursor::new(src)).unwrap();
            let cd_start = arch.central_directory_start() as usize;
            let mut cd_offsets: Vec<usize> = Vec::new();
            let mut lh_offsets: Vec<usize> = Vec::new();
            for i in 0..arch.len() {
                let f = arch.by_index(i).unwrap();
                cd_offsets.push(f.central_header_start() as usize);
                lh_offsets.push(f.header_start() as usize);
            }
            let mut out = Vec::with_capacity(src.len() + gap.len());
            out.extend_from_slice(&src[..gap_at]);
            out.extend_from_slice(gap);
            out.extend_from_slice(&src[gap_at..]);
            let shift = gap.len() as u32;
            // Shift local-header offsets in CD records pointing at or after `gap_at`.
            for (&cd_off, &lh_off) in cd_offsets.iter().zip(lh_offsets.iter()) {
                if lh_off >= gap_at {
                    let new_cd_off = cd_off + gap.len();
                    let old_lh = u32::from_le_bytes(
                        out[new_cd_off + 42..new_cd_off + 46].try_into().unwrap(),
                    );
                    out[new_cd_off + 42..new_cd_off + 46]
                        .copy_from_slice(&(old_lh + shift).to_le_bytes());
                }
            }
            // Shift CD start offset in EOCD (`PK\x05\x06` at tail).
            let eocd_pos = out
                .windows(4)
                .rposition(|w| w == b"PK\x05\x06")
                .expect("EOCD");
            let old_cd = u32::from_le_bytes(out[eocd_pos + 16..eocd_pos + 20].try_into().unwrap());
            assert_eq!(old_cd as usize, cd_start);
            out[eocd_pos + 16..eocd_pos + 20].copy_from_slice(&(old_cd + shift).to_le_bytes());
            out
        };

        let (second_lh_start, cd_start_pos) = {
            let mut arch = ZipArchive::new(Cursor::new(&base_zip)).unwrap();
            let lh2 = arch.by_index(1).unwrap().header_start() as usize;
            (lh2, arch.central_directory_start() as usize)
        };
        let inter_gap_pii =
            inject_zip_gap(&base_zip, second_lh_start, b"gap inter.pii@example.com");
        assert_eq!(
            scan(&inter_gap_pii, "zip"),
            (true, true),
            "ZIP inter-entry gap carrying PII must be caught"
        );
        let inter_gap_opaque = inject_zip_gap(&base_zip, second_lh_start, b"OPAQUE_GAP");
        assert_eq!(
            scan(&inter_gap_opaque, "zip"),
            (false, false),
            "ZIP inter-entry opaque gap must fail closed"
        );
        let pre_cd_gap_pii = inject_zip_gap(&base_zip, cd_start_pos, b"precd.pii@example.com");
        assert_eq!(
            scan(&pre_cd_gap_pii, "zip"),
            (true, true),
            "ZIP pre-CD gap carrying PII must be caught"
        );
        let pre_cd_gap_opaque = inject_zip_gap(&base_zip, cd_start_pos, b"PRE_CD_JUNK");
        assert_eq!(
            scan(&pre_cd_gap_opaque, "zip"),
            (false, false),
            "ZIP pre-CD opaque gap must fail closed"
        );

        // 8. ZIP64 extensible data sector: PII -> `(true, true)`, opaque -> `(false, false)`,
        //    and empty ZIP64 extensible data sector -> clean `(false, true)`.
        let build_zip64_with_extensible = |extensible: &[u8]| -> Vec<u8> {
            let mut cur = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                zw.start_file("clean.csv", SimpleFileOptions::default())
                    .unwrap();
                zw.write_all(b"dept,amt\nhealth,10\n").unwrap();
                zw.finish().unwrap();
            }
            let raw = cur.into_inner();
            let eocd_pos = raw
                .windows(4)
                .rposition(|w| w == b"PK\x05\x06")
                .expect("EOCD");
            let cd_size = u32::from_le_bytes(raw[eocd_pos + 12..eocd_pos + 16].try_into().unwrap());
            let cd_start =
                u32::from_le_bytes(raw[eocd_pos + 16..eocd_pos + 20].try_into().unwrap());
            let z64_eocd_offset = eocd_pos as u64;
            let mut out = Vec::with_capacity(raw.len() + 56 + extensible.len() + 20);
            out.extend_from_slice(&raw[..eocd_pos]);
            // ZIP64 EOCD record (56 bytes + extensible sector)
            out.extend_from_slice(b"PK\x06\x06");
            out.extend_from_slice(&(44u64 + extensible.len() as u64).to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes()); // version made by
            out.extend_from_slice(&45u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u32.to_le_bytes()); // disk number
            out.extend_from_slice(&0u32.to_le_bytes()); // CD start disk
            out.extend_from_slice(&1u64.to_le_bytes()); // entries on disk
            out.extend_from_slice(&1u64.to_le_bytes()); // total entries
            out.extend_from_slice(&u64::from(cd_size).to_le_bytes());
            out.extend_from_slice(&u64::from(cd_start).to_le_bytes());
            out.extend_from_slice(extensible);
            // ZIP64 EOCD locator (20 bytes)
            out.extend_from_slice(b"PK\x06\x07");
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&z64_eocd_offset.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            // Standard EOCD (22 bytes) with ZIP64 sentinel cd_start = 0xFFFF_FFFF
            let mut eocd = raw[eocd_pos..].to_vec();
            eocd[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
            out.extend_from_slice(&eocd);

            let parsed = ZipArchive::new(Cursor::new(out.as_slice())).expect("valid ZIP64");
            if extensible.is_empty() {
                assert!(
                    parsed
                        .raw_zip64_extensible_data_sector()
                        .is_none_or(|s| s.is_empty()),
                    "empty ZIP64 extensible data sector expected"
                );
            } else {
                assert_eq!(
                    parsed.raw_zip64_extensible_data_sector(),
                    Some(extensible),
                    "test builder must populate ZIP64 extensible data sector"
                );
            }
            out
        };
        let z64_clean = build_zip64_with_extensible(b"");
        assert_eq!(
            scan(&z64_clean, "zip"),
            (false, true),
            "clean ZIP64 with empty extensible data sector must pass"
        );
        let z64_pii = build_zip64_with_extensible(b"zip64.ext.pii@example.com");
        assert_eq!(
            scan(&z64_pii, "zip"),
            (true, true),
            "ZIP64 extensible data sector carrying PII must be caught"
        );
        let z64_opaque = build_zip64_with_extensible(b"ZIP64_EXT_OPAQUE");
        assert_eq!(
            scan(&z64_opaque, "zip"),
            (false, false),
            "ZIP64 non-empty extensible data sector must fail closed"
        );

        // --- C. XLSX split rich-text inline strings ---
        let build_xlsx = |sst: Option<&str>, sheet_xml: &str| -> Vec<u8> {
            let wb = r#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
            let rels = r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
            let mut cur = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                let opts = SimpleFileOptions::default();
                zw.start_file("xl/workbook.xml", opts).unwrap();
                zw.write_all(wb.as_bytes()).unwrap();
                zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
                zw.write_all(rels.as_bytes()).unwrap();
                if let Some(s) = sst {
                    zw.start_file("xl/sharedStrings.xml", opts).unwrap();
                    zw.write_all(s.as_bytes()).unwrap();
                }
                zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
                zw.write_all(sheet_xml.as_bytes()).unwrap();
                zw.finish().unwrap();
            }
            cur.into_inner()
        };

        // 9. Split rich-text inlineStr in an UNHEADERED column (C2, while row 1 only has A1, B1).
        let unheadered_sheet = r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>dept</t></is></c><c r="B1" t="inlineStr"><is><t>amount</t></is></c></row>
<row r="2"><c r="A2" t="inlineStr"><is><t>health</t></is></c><c r="B2"><v>100</v></c><c r="C2" t="inlineStr"><is><r><t>unhdr.alice</t></r><r><t>@example.com</t></r></is></c></row>
</sheetData></worksheet>"#;
        assert_eq!(
            scan(&build_xlsx(None, unheadered_sheet), "xlsx"),
            (true, true),
            "XLSX split rich-text inlineStr PII in unheadered column must be caught"
        );

        // 10. Split rich-text inlineStr in a DISCARDED single-cell banner row before multi-col header.
        let banner_sheet = r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><r><t>Banner banner.bob</t></r><r><t>@example.org</t></r></is></c></row>
<row r="2"><c r="A2" t="inlineStr"><is><t>dept</t></is></c><c r="B2" t="inlineStr"><is><t>amount</t></is></c></row>
<row r="3"><c r="A3" t="inlineStr"><is><t>health</t></is></c><c r="B3"><v>100</v></c></row>
</sheetData></worksheet>"#;
        assert_eq!(
            scan(&build_xlsx(None, banner_sheet), "xlsx"),
            (true, true),
            "XLSX split rich-text inlineStr PII in discarded banner row must be caught"
        );

        // 11. Split PII inside `<rPh>` phonetic runs in both worksheet inlineStr and sharedStrings.xml.
        let rph_sheet = r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>dept</t></is></c><c r="B1" t="inlineStr"><is><t>amount</t></is></c></row>
<row r="2"><c r="A2" t="inlineStr"><is><t>health</t><rPh sb="0" eb="1"><t>rph.cell</t><t>@example.com</t></rPh></is></c><c r="B2"><v>100</v></c></row>
</sheetData></worksheet>"#;
        assert_eq!(
            scan(&build_xlsx(None, rph_sheet), "xlsx"),
            (true, true),
            "XLSX split PII inside worksheet <rPh> phonetic run must be caught"
        );

        let rph_sst = r#"<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>health</t><rPh sb="0" eb="1"><t>rph.sst</t></rPh><rPh sb="1" eb="2"><t>@example.com</t></rPh></si></sst>"#;
        let clean_ref_sheet = r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>dept</t></is></c><c r="B1" t="inlineStr"><is><t>amount</t></is></c></row>
<row r="2"><c r="A2" t="s"><v>0</v></c><c r="B2"><v>100</v></c></row>
</sheetData></worksheet>"#;
        assert_eq!(
            scan(&build_xlsx(Some(rph_sst), clean_ref_sheet), "xlsx"),
            (true, true),
            "XLSX split PII inside sharedStrings.xml <rPh> phonetic run must be caught"
        );

        // 12. Positive control: clean XLSX with rich-text inlineStr, banner row, and clean `<rPh>` passes.
        let clean_rt_sheet = r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><r><t>Union Budget </t></r><r><t>2025-26</t></r></is></c></row>
<row r="2"><c r="A2" t="inlineStr"><is><t>dept</t></is></c><c r="B2" t="inlineStr"><is><t>amount</t></is></c></row>
<row r="3"><c r="A3" t="inlineStr"><is><r><t>Public </t></r><r><t>Health</t></r><rPh sb="0" eb="1"><t>ph</t></rPh></is></c><c r="B3"><v>500</v></c></row>
</sheetData></worksheet>"#;
        assert_eq!(
            scan(&build_xlsx(None, clean_rt_sheet), "xlsx"),
            (false, true),
            "clean XLSX with rich-text inlineStr, banner row, and clean <rPh> must pass"
        );
    }

    #[test]
    fn w3_m06_precache_pdf_pii_gate_indirect_image_inline_image_nested_info_and_structures() {
        use lopdf::{dictionary, Document as PdfDocument, Object, Stream};

        let scan_pdf = |pdf: &[u8]| -> (bool, bool) {
            inspect_raw_payload_for_pii(
                pdf,
                pdf.len(),
                "pdf",
                None,
                None,
                DEFAULT_MAX_DECOMPRESSED_BYTES,
                DEFAULT_MAX_COMPRESSION_RATIO,
                DEFAULT_MAX_ZIP_MEMBERS,
                DEFAULT_MAX_PARSE_ROWS,
                DEFAULT_MAX_PDF_PAGES,
                DEFAULT_MAX_PDF_CHARS,
                Some(false),
            )
        };

        let build_base_doc = |content: &[u8]| -> (PdfDocument, (u32, u16), (u32, u16)) {
            let mut doc = PdfDocument::with_version("1.5");
            let pages_id = doc.new_object_id();
            let font_id = doc.add_object(dictionary! {
                "Type" => "Font",
                "Subtype" => "Type1",
                "BaseFont" => "Helvetica",
            });
            let cid = doc.add_object(Stream::new(dictionary! {}, content.to_vec()));
            let page_id = doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Contents" => cid,
                "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
                "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            });
            doc.objects.insert(
                pages_id,
                Object::Dictionary(dictionary! {
                    "Type" => "Pages",
                    "Kids" => vec![page_id.into()],
                    "Count" => 1,
                }),
            );
            let cat_id = doc.add_object(dictionary! {
                "Type" => "Catalog",
                "Pages" => pages_id,
            });
            doc.trailer.set("Root", cat_id);
            (doc, cat_id, page_id)
        };
        let save = |doc: &mut PdfDocument| -> Vec<u8> {
            let mut out = Vec::new();
            doc.save_to(&mut out).unwrap();
            out
        };

        // 1. Indirect `/Subtype 10 0 R` -> `/Image` must block raw caching `(false, false)`.
        {
            let (mut doc, _, _) =
                build_base_doc(b"BT /F1 12 Tf 72 720 Td (Clean Government Notice) Tj ET");
            let img_name_id = doc.add_object(Object::Name(b"Image".to_vec()));
            doc.add_object(Stream::new(
                dictionary! {
                    "Type" => "XObject",
                    "Subtype" => img_name_id,
                    "Width" => 1,
                    "Height" => 1,
                    "ColorSpace" => "DeviceGray",
                    "BitsPerComponent" => 8,
                },
                vec![0xFF],
            ));
            assert_eq!(
                scan_pdf(&save(&mut doc)),
                (false, false),
                "indirect /Subtype -> /Image must fail closed and refuse raw PDF caching"
            );
        }

        // 2. Unresolvable (dangling) and cyclic `/Subtype` references must fail closed.
        {
            let (mut doc, _, _) = build_base_doc(b"BT /F1 12 Tf 72 720 Td (Clean Notice) Tj ET");
            doc.add_object(Stream::new(
                dictionary! { "Type" => "XObject", "Subtype" => Object::Reference((999, 0)) },
                vec![0x00],
            ));
            assert_eq!(
                scan_pdf(&save(&mut doc)),
                (false, false),
                "dangling indirect /Subtype must fail closed"
            );
        }
        {
            let (mut doc, _, _) = build_base_doc(b"BT /F1 12 Tf 72 720 Td (Clean Notice) Tj ET");
            let cyc_a = doc.new_object_id();
            let cyc_b = doc.new_object_id();
            doc.objects.insert(cyc_a, Object::Reference(cyc_b));
            doc.objects.insert(cyc_b, Object::Reference(cyc_a));
            doc.add_object(dictionary! { "Type" => "XObject", "Subtype" => cyc_a });
            assert_eq!(
                scan_pdf(&save(&mut doc)),
                (false, false),
                "cyclic indirect /Subtype must fail closed"
            );
        }

        // 3. Inline `BI`/`ID` image inside page content stream must fail closed `(false, false)`.
        {
            let (mut doc, _, _) = build_base_doc(
                b"BT /F1 12 Tf 72 720 Td (Clean Text Plus Inline Image) Tj ET\nq 10 0 0 10 0 0 cm BI /W 1 /H 1 /CS /G /BPC 8 ID \xff EI Q",
            );
            assert_eq!(
                scan_pdf(&save(&mut doc)),
                (false, false),
                "inline BI/ID raster image inside page content stream must fail closed"
            );
        }

        // 4. Multi-hop indirect `/Info`, Array in `/Info`, and nested Dict in `/Info` PII caught!
        {
            let (mut doc, _, _) = build_base_doc(b"BT /F1 12 Tf 72 720 Td (Clean Text) Tj ET");
            let hop2 = doc.add_object(Object::string_literal("multihop.info@example.com"));
            let hop1 = doc.add_object(Object::Reference(hop2));
            let info_id = doc.add_object(dictionary! { "Author" => hop1 });
            doc.trailer.set("Info", info_id);
            assert_eq!(
                scan_pdf(&save(&mut doc)),
                (true, true),
                "2-hop indirect reference inside /Info carrying PII must be caught"
            );
        }
        {
            let (mut doc, _, _) = build_base_doc(b"BT /F1 12 Tf 72 720 Td (Clean Text) Tj ET");
            let info_id = doc.add_object(dictionary! {
                "Keywords" => Object::Array(vec![Object::string_literal("array.info@example.org")]),
            });
            doc.trailer.set("Info", info_id);
            assert_eq!(
                scan_pdf(&save(&mut doc)),
                (true, true),
                "Array inside /Info carrying PII must be caught"
            );
        }
        {
            let (mut doc, _, _) = build_base_doc(b"BT /F1 12 Tf 72 720 Td (Clean Text) Tj ET");
            let info_id = doc.add_object(dictionary! {
                "Custom" => dictionary! { "Owner" => Object::string_literal("nested.info@example.net") },
            });
            doc.trailer.set("Info", info_id);
            assert_eq!(
                scan_pdf(&save(&mut doc)),
                (true, true),
                "nested Dictionary inside /Info carrying PII must be caught"
            );
        }

        // 5. `/Annots -> /Contents` PII caught; clean Link annot with `/P` back-pointer passes.
        {
            let (mut doc, _, page_id) =
                build_base_doc(b"BT /F1 12 Tf 72 720 Td (Clean Text) Tj ET");
            let annot_id = doc.add_object(dictionary! {
                "Type" => "Annot",
                "Subtype" => "Text",
                "P" => page_id,
                "Contents" => Object::string_literal("Reviewer note: annot.pii@example.com"),
            });
            doc.get_object_mut(page_id)
                .unwrap()
                .as_dict_mut()
                .unwrap()
                .set("Annots", Object::Array(vec![annot_id.into()]));
            assert_eq!(
                scan_pdf(&save(&mut doc)),
                (true, true),
                "/Annots -> /Contents carrying PII must be caught"
            );
        }

        // 6. `/Outlines -> /Title` PII caught; clean 2-item Outlines tree with `/Parent`/`/Prev` passes.
        {
            let (mut doc, cat_id, _) = build_base_doc(b"BT /F1 12 Tf 72 720 Td (Clean Text) Tj ET");
            let outlines_id = doc.new_object_id();
            let item1 = doc.add_object(dictionary! {
                "Title" => Object::string_literal("Section 1: outline.pii@example.com"),
                "Parent" => outlines_id,
            });
            doc.objects.insert(
                outlines_id,
                Object::Dictionary(dictionary! {
                    "Type" => "Outlines",
                    "First" => item1,
                    "Last" => item1,
                    "Count" => 1,
                }),
            );
            doc.get_object_mut(cat_id)
                .unwrap()
                .as_dict_mut()
                .unwrap()
                .set("Outlines", outlines_id);
            assert_eq!(
                scan_pdf(&save(&mut doc)),
                (true, true),
                "/Outlines -> /Title carrying PII must be caught"
            );
        }

        // 7. `/AcroForm -> /Fields -> /V` PII caught.
        {
            let (mut doc, cat_id, _) = build_base_doc(b"BT /F1 12 Tf 72 720 Td (Clean Text) Tj ET");
            let field_id = doc.add_object(dictionary! {
                "FT" => "Tx",
                "T" => Object::string_literal("applicant_contact"),
                "V" => Object::string_literal("acroform.pii@example.com"),
            });
            let acro_id = doc.add_object(dictionary! {
                "Fields" => Object::Array(vec![field_id.into()]),
            });
            doc.get_object_mut(cat_id)
                .unwrap()
                .as_dict_mut()
                .unwrap()
                .set("AcroForm", acro_id);
            assert_eq!(
                scan_pdf(&save(&mut doc)),
                (true, true),
                "/AcroForm -> /Fields -> /V carrying PII must be caught"
            );
        }

        // 8. `/Names -> /EmbeddedFiles`: plaintext PII -> `(true, true)`, clean binary -> `(false, false)`.
        for (label, payload, expected) in [
            (
                "embedded_pii",
                b"Attached roster: embedded.pii@example.com".as_slice(),
                (true, true),
            ),
            (
                "embedded_clean_fail_closed",
                b"Opaque attachment bytes without email".as_slice(),
                (false, false),
            ),
        ] {
            let (mut doc, cat_id, _) = build_base_doc(b"BT /F1 12 Tf 72 720 Td (Clean Text) Tj ET");
            let ef_stream = doc.add_object(Stream::new(
                dictionary! { "Type" => "EmbeddedFile" },
                payload.to_vec(),
            ));
            let filespec = doc.add_object(dictionary! {
                "Type" => "Filespec",
                "F" => Object::string_literal("attachment.txt"),
                "EF" => dictionary! { "F" => ef_stream },
            });
            let ef_tree = doc.add_object(dictionary! {
                "Names" => Object::Array(vec![
                    Object::string_literal("attachment.txt"),
                    filespec.into(),
                ]),
            });
            let names = doc.add_object(dictionary! { "EmbeddedFiles" => ef_tree });
            doc.get_object_mut(cat_id)
                .unwrap()
                .as_dict_mut()
                .unwrap()
                .set("Names", names);
            assert_eq!(
                scan_pdf(&save(&mut doc)),
                expected,
                "{label}: unexpected EmbeddedFiles PII gate verdict"
            );
        }

        // 9. Positive control: clean PDF with clean `/Info`, clean `/Outlines` (with `/Parent`,
        //    `/Prev`, `/Next` cycles), and clean `/Subtype /Link` `/Annots` (with `/P` back-pointer)
        //    must still pass `(false, true)`.
        {
            let (mut doc, cat_id, page_id) =
                build_base_doc(b"BT /F1 12 Tf 72 720 Td (Union Budget Overview 2025) Tj ET");
            let info_id = doc.add_object(dictionary! {
                "Title" => Object::string_literal("Budget Report"),
                "Keywords" => Object::Array(vec![Object::string_literal("Public Finance")]),
            });
            doc.trailer.set("Info", info_id);

            let outlines_id = doc.new_object_id();
            let o1 = doc.new_object_id();
            let o2 = doc.new_object_id();
            doc.objects.insert(
                o1,
                Object::Dictionary(dictionary! {
                    "Title" => Object::string_literal("Chapter 1"),
                    "Parent" => outlines_id,
                    "Next" => o2,
                }),
            );
            doc.objects.insert(
                o2,
                Object::Dictionary(dictionary! {
                    "Title" => Object::string_literal("Chapter 2"),
                    "Parent" => outlines_id,
                    "Prev" => o1,
                }),
            );
            doc.objects.insert(
                outlines_id,
                Object::Dictionary(dictionary! {
                    "Type" => "Outlines",
                    "First" => o1,
                    "Last" => o2,
                    "Count" => 2,
                }),
            );
            doc.get_object_mut(cat_id)
                .unwrap()
                .as_dict_mut()
                .unwrap()
                .set("Outlines", outlines_id);

            let link_annot = doc.add_object(dictionary! {
                "Type" => "Annot",
                "Subtype" => "Link",
                "P" => page_id,
                "A" => dictionary! {
                    "S" => "URI",
                    "URI" => Object::string_literal("https://indiabudget.gov.in/"),
                },
            });
            doc.get_object_mut(page_id)
                .unwrap()
                .as_dict_mut()
                .unwrap()
                .set("Annots", Object::Array(vec![link_annot.into()]));

            assert_eq!(
                scan_pdf(&save(&mut doc)),
                (false, true),
                "clean PDF with clean /Info, /Outlines, and Link /Annots must remain cacheable"
            );
        }
    }

    #[tokio::test]
    async fn conn01_staged_secondary_preserves_url_hint_provenance_and_format() {
        let primary_csv = b"company_name,bond_value_inr\nAcme Works Ltd,10000000\n".to_vec();
        let secondary_csv = b"company_name,csr_spent_inr\nAcme Works Ltd,500000\n".to_vec();
        let pri_sha = compute_sha256(&primary_csv);
        let sec_sha = compute_sha256(&secondary_csv);
        let sec_url = "https://eprocure.gov.in/files/suppliers.csv";

        let opts = LoadDatasetOptions {
            expected_sha256: Some(pri_sha.clone()),
            secondary_expected_sha256: Some(sec_sha.clone()),
            source_url_hint: Some("https://data.gov.in/files/tenders.csv".to_string()),
            secondary_source_url_hint: Some(sec_url.to_string()),
            secondary_file_format: Some("csv".to_string()),
            allow_local_files: false,
            ..LoadDatasetOptions::default()
        };

        let ds = load_dataset_from_staged_bytes(
            primary_csv,
            "primary-source",
            Some((secondary_csv, "secondary-source".to_string())),
            &opts,
        )
        .await
        .expect("CONN-01: in-memory staged primary + secondary must succeed");

        assert_eq!(ds.sha256, pri_sha);
        assert_eq!(ds.secondary_sha256.as_deref(), Some(sec_sha.as_str()));
        assert_eq!(ds.digest_verified, Some(true));
        assert_eq!(ds.secondary_digest_verified, Some(true));
        assert_eq!(
            ds.official_publisher.as_deref(),
            Some("Open Government Data (OGD) Platform India, NIC")
        );
        let sec_prov = ds
            .secondary_provenance
            .as_ref()
            .and_then(Value::as_object)
            .expect("secondary provenance object");
        assert_eq!(
            sec_prov.get("official_publisher").and_then(Value::as_str),
            Some("Central Public Procurement Portal (CPPP), NIC / Ministry of Finance"),
            "CONN-01: staged secondary must infer official_publisher from secondary_source_url_hint"
        );
        assert_ne!(
            sec_prov.get("mirror_name").and_then(Value::as_str),
            Some("local_file"),
            "CONN-01: staged secondary must not degrade mirror_name to local_file"
        );
        assert_eq!(ds.records.len(), 1);
        assert_eq!(
            ds.records[0]
                .get("secondary_source_url")
                .and_then(Value::as_str),
            Some(sec_url),
            "CONN-01: joined records must carry canonical secondary_source_url, not temp filename"
        );
        assert_eq!(
            ds.records[0]
                .get("secondary_sha256")
                .and_then(Value::as_str),
            Some(sec_sha.as_str())
        );
    }

    #[test]
    fn cli03_read_pinned_cached_artifact_bytes_checks_mem_cache_and_enforces_private_disk_dir() {
        let url = "https://indiabudget.gov.in/cli03-cache-test.pdf";
        let payload = b"%PDF-1.4\ncli03 cache payload\n%%EOF\n";
        let sha = compute_sha256(payload);
        let tmp = tempfile::TempDir::new().expect("tmp");
        let cdir = tmp.path().join("cache_0700");

        // 1. Clean 0700 disk cache hit succeeds.
        evict_pinned_mem_cache(url, None);
        persist_raw_cache_if_clean(
            url,
            payload,
            "application/pdf",
            &sha,
            &utc_now_iso(),
            false,
            url,
            &cdir,
        );
        let hit = read_pinned_cached_artifact_bytes(&[url], &sha, 1024 * 1024, Some(&cdir));
        assert_eq!(hit.as_deref(), Some(payload.as_slice()));

        // 2. World-readable (0755) cache dir must be refused fail-closed on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cdir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
            let blocked = read_pinned_cached_artifact_bytes(&[url], &sha, 1024 * 1024, Some(&cdir));
            assert!(
                blocked.is_none(),
                "CLI-03: non-private 0755 cache dir must be refused"
            );
            fs::set_permissions(&cdir, fs::Permissions::from_mode(0o700)).expect("restore 0700");
        }

        // 3. In-memory PINNED_MEM_CACHE hit succeeds even when disk cache is absent.
        let mem_url = "https://indiabudget.gov.in/cli03-mem-only.pdf";
        let mem_bytes = b"%PDF-1.4\ncli03 mem only\n%%EOF\n";
        let mem_sha = compute_sha256(mem_bytes);
        let empty_dir = tmp.path().join("empty_cache");
        store_pinned_mem_cache(
            mem_url,
            Some(&mem_sha),
            mem_bytes,
            "application/pdf",
            &utc_now_iso(),
            false,
            mem_url,
        );
        let mem_hit =
            read_pinned_cached_artifact_bytes(&[mem_url], &mem_sha, 1024 * 1024, Some(&empty_dir));
        assert_eq!(
            mem_hit.as_deref(),
            Some(mem_bytes.as_slice()),
            "CLI-03: PINNED_MEM_CACHE must be consulted before re-fetching"
        );
        let mem_art =
            read_pinned_cached_artifact(&[mem_url], &mem_sha, 1024 * 1024, Some(&empty_dir))
                .expect("read_pinned_cached_artifact must return bytes and final_url");
        assert_eq!(mem_art.bytes, mem_bytes);
        assert_eq!(mem_art.final_url, mem_url);
        evict_pinned_mem_cache(mem_url, None);

        // 4. Trailing-slash symlink and symlinked ancestor directories must be refused fail-closed.
        #[cfg(unix)]
        {
            let real_dir = tmp.path().join("real_cache");
            fs::create_dir_all(&real_dir).expect("mkdir real");
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

            let sym_dir = tmp.path().join("sym_cache");
            std::os::unix::fs::symlink(&real_dir, &sym_dir).expect("symlink");
            let sym_trailing = PathBuf::from(format!("{}/", sym_dir.display()));
            assert!(
                !ensure_private_cache_dir(&sym_trailing, false),
                "trailing-slash symlink cache dir must be refused on read"
            );
            assert!(
                !ensure_private_cache_dir(&sym_trailing, true),
                "trailing-slash symlink cache dir must be refused on create"
            );

            let sub_through_sym = sym_dir.join("nested_sub");
            assert!(
                !ensure_private_cache_dir(&sub_through_sym, true),
                "cache dir under symlinked ancestor must be refused before creating subdirs"
            );
            assert!(
                !real_dir.join("nested_sub").exists(),
                "refused symlinked ancestor must not create subdirectory inside symlink target"
            );
        }
    }
}
