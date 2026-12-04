//! Dual-backend database layer (Neon PostgreSQL via `sqlx` + SQLite WAL via `rusqlite`)
//! with Schema v32 idempotent bootstrap, strict PostgreSQL TLS enforcement, credential redaction,
//! SQLite-to-PostgreSQL SQL translation, and monotonic write-generation tracking.

use chrono::{SecondsFormat, Utc};
use regex::Regex;
use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgRow};
use sqlx::{Column, Row, TypeInfo};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{Mutex, MutexGuard};
use url::Url;

pub const LATEST_SCHEMA_VERSION: i64 = 32;
pub const PG_SCHEMA_ADVISORY_LOCK_KEY: i64 = 84_729_104;
pub const PG_PROJECT_SYNC_ADVISORY_LOCK_KEY: i64 = 84_729_106;
pub const PG_RELEASE_SCAN_ADVISORY_LOCK_KEY: i64 = 84_729_107;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("Invalid PostgreSQL URL: {0}")]
    InvalidUrl(String),
    #[error("Insecure PostgreSQL TLS configuration: {0}")]
    InsecureTls(String),
    #[error("Read-only database refused write operation")]
    ReadOnly,
    #[error("Permission / path safety error: {0}")]
    PathSecurity(String),
    #[error("Database integrity error: {0}")]
    Integrity(String),
    #[error("Database temporarily locked/busy: {0}")]
    TransientLock(String),
    #[error("SQLite error: {0}")]
    Sqlite(String),
    #[error("PostgreSQL error: {0}")]
    Postgres(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl DbError {
    pub fn is_integrity(&self) -> bool {
        matches!(self, Self::Integrity(_))
    }

    pub fn is_transient_lock(&self) -> bool {
        matches!(self, Self::TransientLock(_))
    }
}

fn map_sqlite_err(err: rusqlite::Error) -> DbError {
    if let rusqlite::Error::SqliteFailure(code, ref msg) = err {
        let lower = msg.as_deref().unwrap_or("").to_lowercase();
        if matches!(code.code, rusqlite::ErrorCode::ConstraintViolation)
            || lower.contains("unique constraint")
            || lower.contains("foreign key constraint")
            || lower.contains("check constraint")
        {
            return DbError::Integrity(redact_database_url(&err.to_string()));
        }
        if matches!(
            code.code,
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
        ) || lower.contains("locked")
            || lower.contains("busy")
        {
            return DbError::TransientLock(redact_database_url(&err.to_string()));
        }
    }
    DbError::Sqlite(redact_database_url(&err.to_string()))
}

fn map_sqlx_err(err: sqlx::Error) -> DbError {
    if let sqlx::Error::Database(ref db_err) = err {
        if let Some(code) = db_err.code() {
            match code.as_ref() {
                "23505" | "23503" | "23514" | "23502" => {
                    return DbError::Integrity(redact_database_url(&err.to_string()));
                }
                "55P03" | "40P01" | "40001" => {
                    return DbError::TransientLock(redact_database_url(&err.to_string()));
                }
                _ => {}
            }
        }
    }
    DbError::Postgres(redact_database_url(&err.to_string()))
}

/// UTC ISO-8601 timestamp with `Z` suffix (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn utc_now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Recursively strip NUL (`\0`) characters so PostgreSQL TEXT/JSONB never fails with UntranslatableCharacter.
pub fn strip_nul_chars(value: &Value) -> Value {
    match value {
        Value::String(s) => {
            if s.contains('\0') {
                Value::String(s.replace('\0', ""))
            } else {
                Value::String(s.clone())
            }
        }
        Value::Array(arr) => Value::Array(arr.iter().map(strip_nul_chars).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_k = if k.contains('\0') {
                    k.replace('\0', "")
                } else {
                    k.clone()
                };
                out.insert(clean_k, strip_nul_chars(v));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Serialize a JSON value strictly (stripping NUL bytes).
pub fn dumps_json(value: &Value) -> String {
    let cleaned = strip_nul_chars(value);
    serde_json::to_string(&cleaned).unwrap_or_else(|_| "{}".to_string())
}

/// Deserialize a JSON column string with fallback default.
pub fn loads_json(raw: Option<&str>, default: Value) -> Value {
    match raw {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(s).unwrap_or(default),
        _ => default,
    }
}

/// Parameter value portable across SQLite and PostgreSQL.
///
/// PostgreSQL requires typed NULL parameter OIDs (e.g. `COALESCE($1, reported_tokens)` where
/// `reported_tokens` is `BIGINT` fails with SQLSTATE `42804` if `$1` is bound as `Option<String>`).
/// Use `NullInt` for `INTEGER`/`BIGINT` columns, `NullFloat` for `DOUBLE PRECISION`/`REAL` columns,
/// and `Null` for `TEXT` columns. The typed `From<Option<...>>` impls select the matching variant.
#[derive(Debug, Clone, PartialEq)]
pub enum DbValue {
    Null,
    NullInt,
    NullFloat,
    Int(i64),
    Float(f64),
    Text(String),
    Bool(bool),
}

impl From<String> for DbValue {
    fn from(v: String) -> Self {
        Self::Text(if v.contains('\0') {
            v.replace('\0', "")
        } else {
            v
        })
    }
}

impl From<&str> for DbValue {
    fn from(v: &str) -> Self {
        Self::Text(if v.contains('\0') {
            v.replace('\0', "")
        } else {
            v.to_string()
        })
    }
}

impl From<&String> for DbValue {
    fn from(v: &String) -> Self {
        Self::from(v.as_str())
    }
}

impl From<i64> for DbValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<i32> for DbValue {
    fn from(v: i32) -> Self {
        Self::Int(i64::from(v))
    }
}

impl From<usize> for DbValue {
    fn from(v: usize) -> Self {
        Self::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}

impl From<u64> for DbValue {
    fn from(v: u64) -> Self {
        Self::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}

impl From<f64> for DbValue {
    fn from(v: f64) -> Self {
        if v.is_finite() {
            Self::Float(v)
        } else {
            Self::Float(0.0)
        }
    }
}

impl From<bool> for DbValue {
    fn from(v: bool) -> Self {
        Self::Int(if v { 1 } else { 0 })
    }
}

impl From<Option<String>> for DbValue {
    fn from(v: Option<String>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::Null,
        }
    }
}

impl From<Option<&str>> for DbValue {
    fn from(v: Option<&str>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::Null,
        }
    }
}

impl From<Option<&String>> for DbValue {
    fn from(v: Option<&String>) -> Self {
        match v {
            Some(inner) => Self::from(inner.as_str()),
            None => Self::Null,
        }
    }
}

impl From<Option<i64>> for DbValue {
    fn from(v: Option<i64>) -> Self {
        match v {
            Some(inner) => Self::Int(inner),
            None => Self::NullInt,
        }
    }
}

impl From<Option<i32>> for DbValue {
    fn from(v: Option<i32>) -> Self {
        match v {
            Some(inner) => Self::Int(i64::from(inner)),
            None => Self::NullInt,
        }
    }
}

impl From<Option<usize>> for DbValue {
    fn from(v: Option<usize>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::NullInt,
        }
    }
}

impl From<Option<u64>> for DbValue {
    fn from(v: Option<u64>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::NullInt,
        }
    }
}

impl From<Option<f64>> for DbValue {
    fn from(v: Option<f64>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::NullFloat,
        }
    }
}

impl From<Option<bool>> for DbValue {
    fn from(v: Option<bool>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::NullInt,
        }
    }
}

/// Portable result row returned by both SQLite and PostgreSQL backends.
#[derive(Debug, Clone, Default)]
pub struct DbRow {
    cols: HashMap<String, DbValue>,
}

impl DbRow {
    pub fn new(cols: HashMap<String, DbValue>) -> Self {
        Self { cols }
    }

    pub fn get(&self, key: &str) -> Option<&DbValue> {
        self.cols.get(key)
    }

    pub fn get_str(&self, key: &str) -> String {
        match self.cols.get(key) {
            Some(DbValue::Text(s)) => s.clone(),
            Some(DbValue::Int(i)) => i.to_string(),
            Some(DbValue::Float(f)) => f.to_string(),
            Some(DbValue::Bool(b)) => {
                if *b {
                    "1".to_string()
                } else {
                    "0".to_string()
                }
            }
            _ => String::new(),
        }
    }

    pub fn get_opt_str(&self, key: &str) -> Option<String> {
        match self.cols.get(key) {
            Some(DbValue::Text(s)) => Some(s.clone()),
            Some(DbValue::Int(i)) => Some(i.to_string()),
            Some(DbValue::Float(f)) => Some(f.to_string()),
            Some(DbValue::Bool(b)) => Some(if *b { "1" } else { "0" }.to_string()),
            _ => None,
        }
    }

    pub fn get_i64(&self, key: &str) -> i64 {
        match self.cols.get(key) {
            Some(DbValue::Int(i)) => *i,
            Some(DbValue::Float(f)) if f.is_finite() => *f as i64,
            Some(DbValue::Bool(b)) => i64::from(*b),
            Some(DbValue::Text(s)) => s.trim().parse::<i64>().unwrap_or(0),
            _ => 0,
        }
    }

    pub fn get_opt_i64(&self, key: &str) -> Option<i64> {
        match self.cols.get(key) {
            Some(DbValue::Int(i)) => Some(*i),
            Some(DbValue::Float(f)) if f.is_finite() => Some(*f as i64),
            Some(DbValue::Bool(b)) => Some(i64::from(*b)),
            Some(DbValue::Text(s)) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn get_f64(&self, key: &str) -> f64 {
        match self.cols.get(key) {
            Some(DbValue::Float(f)) if f.is_finite() => *f,
            Some(DbValue::Int(i)) => *i as f64,
            Some(DbValue::Bool(b)) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            Some(DbValue::Text(s)) => s
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite())
                .unwrap_or(0.0),
            _ => 0.0,
        }
    }

    pub fn get_opt_f64(&self, key: &str) -> Option<f64> {
        match self.cols.get(key) {
            Some(DbValue::Float(f)) if f.is_finite() => Some(*f),
            Some(DbValue::Int(i)) => Some(*i as f64),
            Some(DbValue::Text(s)) => s.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
            _ => None,
        }
    }

    pub fn get_bool(&self, key: &str) -> bool {
        match self.cols.get(key) {
            Some(DbValue::Bool(b)) => *b,
            Some(DbValue::Int(i)) => *i != 0,
            Some(DbValue::Float(f)) => f.is_finite() && *f != 0.0,
            Some(DbValue::Text(s)) => {
                let low = s.trim().to_lowercase();
                matches!(low.as_str(), "1" | "true" | "yes" | "on" | "t" | "y")
            }
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------------
// URL Validation, TLS Enforcement & Credential Redaction
// ---------------------------------------------------------------------------

static EMBEDDED_URL_RE: OnceLock<Regex> = OnceLock::new();
static LIBPQ_SECRET_KV_RE: OnceLock<Regex> = OnceLock::new();
static QUERY_SECRET_RE: OnceLock<Regex> = OnceLock::new();
static BARE_URL_SCHEME_RE: OnceLock<Regex> = OnceLock::new();
static DOLLAR_TAG_RE: OnceLock<Regex> = OnceLock::new();
static SQL_IDENT_WORD_RE: OnceLock<Regex> = OnceLock::new();
static AUTOINC_RE: OnceLock<Regex> = OnceLock::new();
static INSERT_OR_IGNORE_RE: OnceLock<Regex> = OnceLock::new();
static DDL_REAL_RE: OnceLock<Regex> = OnceLock::new();
static REAL_TYPE_RE: OnceLock<Regex> = OnceLock::new();
static ON_CONFLICT_KW_RE: OnceLock<Regex> = OnceLock::new();
static RETURNING_KW_RE: OnceLock<Regex> = OnceLock::new();

fn embedded_url_re() -> &'static Regex {
    EMBEDDED_URL_RE
        .get_or_init(|| Regex::new(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\x22<>]+").expect("regex"))
}

fn libpq_secret_kv_re() -> &'static Regex {
    LIBPQ_SECRET_KV_RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(password|passwd|pgpassword)\s*=\s*(?:'[^']*'|"[^"]*"|[^\s,;)]+)"#)
            .expect("regex")
    })
}

fn query_secret_re() -> &'static Regex {
    QUERY_SECRET_RE.get_or_init(|| {
        Regex::new(r"(?i)([?&](?:password|passwd|pwd|secret|token|api[-_]?key)=)([^&#\s'\x22<>)]*)")
            .expect("regex")
    })
}

fn bare_url_scheme_re() -> &'static Regex {
    BARE_URL_SCHEME_RE
        .get_or_init(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$").expect("regex"))
}

fn dollar_tag_re() -> &'static Regex {
    DOLLAR_TAG_RE.get_or_init(|| Regex::new(r"^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$").expect("regex"))
}

fn sql_ident_word_re() -> &'static Regex {
    SQL_IDENT_WORD_RE.get_or_init(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_$]*").expect("regex"))
}

fn autoinc_re() -> &'static Regex {
    AUTOINC_RE.get_or_init(|| {
        Regex::new(r"(?i)\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b").expect("regex")
    })
}

fn insert_or_ignore_re() -> &'static Regex {
    INSERT_OR_IGNORE_RE
        .get_or_init(|| Regex::new(r"(?i)^\s*INSERT\s+OR\s+IGNORE\s+INTO\b").expect("regex"))
}

fn ddl_real_re() -> &'static Regex {
    DDL_REAL_RE.get_or_init(|| Regex::new(r"(?i)^\s*(?:CREATE|ALTER)\s+TABLE\b").expect("regex"))
}

fn real_type_re() -> &'static Regex {
    REAL_TYPE_RE.get_or_init(|| Regex::new(r"\bREAL\b").expect("regex"))
}

fn on_conflict_kw_re() -> &'static Regex {
    ON_CONFLICT_KW_RE.get_or_init(|| Regex::new(r"(?i)^ON\s+CONFLICT\b").expect("regex"))
}

fn returning_kw_re() -> &'static Regex {
    RETURNING_KW_RE.get_or_init(|| Regex::new(r"(?i)^RETURNING\b").expect("regex"))
}

fn redact_url_token(token: &str) -> String {
    let Some(scheme_sep) = token.find("://") else {
        return token.to_string();
    };
    let scheme_prefix = &token[..scheme_sep + 3];
    let rest = &token[scheme_sep + 3..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = rest[..auth_end].to_string();
    let mut tail = rest[auth_end..].to_string();
    if let Some((userinfo, hostpart)) = authority.rsplit_once('@') {
        if let Some((user, _)) = userinfo.split_once(':') {
            authority = format!("{user}:***@{hostpart}");
        } else {
            authority = format!("***@{hostpart}");
        }
    }
    if !tail.is_empty() {
        tail = query_secret_re().replace_all(&tail, "${1}***").into_owned();
    }
    format!("{scheme_prefix}{authority}{tail}")
}

/// Redact embedded URL credentials and libpq `password=` pairs without blanking free-text diagnostics.
pub fn redact_database_url(msg: &str) -> String {
    let stripped = msg.trim();
    if stripped.is_empty() {
        return String::new();
    }
    if bare_url_scheme_re().is_match(stripped) {
        if let Ok(parsed) = Url::parse(stripped) {
            if let Some(host) = parsed.host_str() {
                let host_fmt = if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]")
                } else {
                    host.to_string()
                };
                let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
                let user_part = if !parsed.username().is_empty() || parsed.password().is_some() {
                    format!("{}:***@", parsed.username())
                } else {
                    String::new()
                };
                return format!(
                    "{}://{}{}{}{}",
                    parsed.scheme(),
                    user_part,
                    host_fmt,
                    port_part,
                    parsed.path()
                );
            }
        }
        let redacted = redact_url_token(stripped);
        return redacted.split('?').next().unwrap_or(&redacted).to_string();
    }
    let step1 = embedded_url_re()
        .replace_all(msg, |caps: &regex::Captures<'_>| redact_url_token(&caps[0]))
        .into_owned();
    libpq_secret_kv_re()
        .replace_all(&step1, "${1}=***")
        .into_owned()
}

pub fn is_postgres_url(value: &str) -> bool {
    let low = value.trim().to_ascii_lowercase();
    low.starts_with("postgres://") || low.starts_with("postgresql://")
}

/// Strictly validate an explicit PostgreSQL URL; never silently falls back to SQLite.
pub fn validate_postgres_url(url: &str) -> Result<String, DbError> {
    let cleaned = url.trim();
    if cleaned.is_empty() {
        return Err(DbError::InvalidUrl(
            "expected a non-empty postgres:// or postgresql:// URL".to_string(),
        ));
    }
    if !is_postgres_url(cleaned) {
        return Err(DbError::InvalidUrl(
            "must start with 'postgres://' or 'postgresql://'".to_string(),
        ));
    }
    if cleaned.chars().any(char::is_whitespace) {
        return Err(DbError::InvalidUrl(
            "URL must not contain whitespace".to_string(),
        ));
    }
    // Check netloc + query + path carefully even for multi-host libpq URLs (host1:5432,host2:5432)
    let after_scheme = cleaned.split_once("://").map(|(_, r)| r).unwrap_or("");
    let (authority_and_path, query_and_frag) = match after_scheme.split_once('?') {
        Some((a, q)) => (a, Some(q.split('#').next().unwrap_or(""))),
        None => (after_scheme.split('#').next().unwrap_or(""), None),
    };
    let (authority, path) = match authority_and_path.split_once('/') {
        Some((a, p)) => (a, p),
        None => (authority_and_path, ""),
    };
    let hostport_list = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let mut has_netloc_host = false;
    if !hostport_list.is_empty() {
        for entry in hostport_list.split(',') {
            let e = entry.trim();
            if e.is_empty() {
                continue;
            }
            if e.starts_with('[') {
                let Some(end) = e.find(']') else {
                    return Err(DbError::InvalidUrl(
                        "malformed IPv6 host bracket".to_string(),
                    ));
                };
                let rest = &e[end + 1..];
                if let Some(port_s) = rest.strip_prefix(':') {
                    if !port_s.is_empty() && port_s.parse::<u16>().is_err() {
                        return Err(DbError::InvalidUrl("malformed port number".to_string()));
                    }
                } else if !rest.is_empty() {
                    return Err(DbError::InvalidUrl("malformed host/port".to_string()));
                }
                if end > 1 {
                    has_netloc_host = true;
                }
            } else if let Some((h, port_s)) = e.rsplit_once(':') {
                if !port_s.is_empty() && port_s.parse::<u16>().is_err() {
                    return Err(DbError::InvalidUrl("malformed port number".to_string()));
                }
                if !h.is_empty() {
                    has_netloc_host = true;
                }
            } else {
                has_netloc_host = true;
            }
        }
    }
    let query_items = parse_query_items(query_and_frag.unwrap_or(""));
    let has_query_host = query_items.iter().any(|(k, v)| {
        matches!(k.to_ascii_lowercase().as_str(), "host" | "hostaddr") && !v.trim().is_empty()
    });
    let has_db_path = !path.trim_matches('/').is_empty();
    if !has_netloc_host && !has_query_host && !has_db_path {
        return Err(DbError::InvalidUrl(
            "missing host or database name".to_string(),
        ));
    }
    Ok(cleaned.to_string())
}

fn parse_query_items(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn is_loopback_pg_host(host: &str) -> bool {
    let cleaned = host.trim();
    if cleaned.is_empty() {
        return false;
    }
    if cleaned.starts_with('/') {
        return true;
    }
    let lowered = cleaned
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    matches!(lowered.as_str(), "localhost" | "127.0.0.1" | "::1") || lowered.ends_with(".localhost")
}

fn extract_pg_effective_hosts(authority: &str, query_items: &[(String, String)]) -> Vec<String> {
    let mut hosts = Vec::new();
    let hostport_list = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if !hostport_list.is_empty() {
        for entry in hostport_list.split(',') {
            let raw = entry.trim();
            if raw.is_empty() {
                continue;
            }
            let h = if raw.starts_with('[') {
                match raw.find(']') {
                    Some(end) => &raw[1..end],
                    None => raw.trim_matches(|c| c == '[' || c == ']'),
                }
            } else if let Some((left, _)) = raw.rsplit_once(':') {
                left
            } else {
                raw
            };
            let decoded = percent_encoding::percent_decode_str(h)
                .decode_utf8_lossy()
                .trim()
                .to_string();
            if !decoded.is_empty() {
                hosts.push(decoded);
            }
        }
    }
    for (k, v) in query_items {
        if matches!(k.to_ascii_lowercase().as_str(), "host" | "hostaddr") {
            for piece in v.split(',') {
                let cleaned = piece.trim();
                if !cleaned.is_empty() {
                    hosts.push(cleaned.to_string());
                }
            }
        }
    }
    if hosts.is_empty() {
        for env_key in ["PGHOST", "PGHOSTADDR"] {
            if let Ok(raw_env) = std::env::var(env_key) {
                for piece in raw_env.split(',') {
                    let cleaned = piece.trim();
                    if !cleaned.is_empty() {
                        hosts.push(cleaned.to_string());
                    }
                }
            }
        }
    }
    hosts
}

/// Enforce PostgreSQL TLS (`sslmode` in `require` / `verify-ca` / `verify-full`) for all non-loopback/non-socket hosts.
pub fn enforce_pg_sslmode(url: &str) -> Result<String, DbError> {
    let allow_insecure_raw = matches!(
        std::env::var("AIWATCHDOGS_ALLOW_INSECURE_PG")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    enforce_pg_sslmode_with_flags(
        url,
        allow_insecure_raw,
        aiwatchdogs_core::safety::is_strict_production_env(),
    )
}

pub(crate) fn enforce_pg_sslmode_with_flags(
    url: &str,
    allow_insecure_raw: bool,
    strict_prod: bool,
) -> Result<String, DbError> {
    let validated = validate_postgres_url(url)?;
    let normalized = if validated.to_ascii_lowercase().starts_with("postgres://") {
        format!("postgresql://{}", &validated["postgres://".len()..])
    } else if validated.to_ascii_lowercase().starts_with("postgresql://") {
        format!("postgresql://{}", &validated["postgresql://".len()..])
    } else {
        validated
    };
    let after_scheme = &normalized["postgresql://".len()..];
    let (before_frag, frag) = match after_scheme.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (after_scheme, None),
    };
    let (auth_and_path, raw_query) = match before_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (before_frag, ""),
    };
    let (authority, path_with_slash) = match auth_and_path.find('/') {
        Some(idx) => (&auth_and_path[..idx], &auth_and_path[idx..]),
        None => (auth_and_path, ""),
    };
    let mut query_items = parse_query_items(raw_query);
    let effective_hosts = extract_pg_effective_hosts(authority, &query_items);
    let is_loopback =
        effective_hosts.is_empty() || effective_hosts.iter().all(|h| is_loopback_pg_host(h));
    if !is_loopback && allow_insecure_raw && strict_prod {
        return Err(DbError::InsecureTls(
            "Refusing AIWATCHDOGS_ALLOW_INSECURE_PG in production environment; PostgreSQL TLS (sslmode=require/verify-full) is mandatory.".to_string(),
        ));
    }
    let allow_insecure = allow_insecure_raw && !strict_prod;
    if is_loopback || allow_insecure {
        return Ok(normalized);
    }

    let sslmodes: Vec<String> = query_items
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("sslmode"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .collect();
    let host_label = effective_hosts
        .first()
        .cloned()
        .unwrap_or_else(|| "<remote>".to_string());
    if !sslmodes.is_empty() {
        for mode in &sslmodes {
            if !matches!(mode.as_str(), "require" | "verify-ca" | "verify-full") {
                return Err(DbError::InsecureTls(format!(
                    "Refusing insecure PostgreSQL sslmode '{mode}' for non-loopback host '{host_label}'. Use sslmode=verify-full (or sslmode=require)."
                )));
            }
            if mode == "require" && strict_prod {
                tracing::warn!(
                    host = %host_label,
                    "PostgreSQL connection uses sslmode=require (encrypts transport without CA/hostname verification); prefer sslmode=verify-full in production."
                );
            }
        }
        return Ok(normalized);
    }

    // HC-18: Default omitted sslmode to verify-full in strict production so active MITM is blocked
    // by default while explicit sslmode=require remains accepted for Neon/self-signed compatibility.
    let default_mode = if strict_prod {
        "verify-full"
    } else {
        "require"
    };
    query_items.push(("sslmode".to_string(), default_mode.to_string()));
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in &query_items {
        ser.append_pair(k, v);
    }
    let encoded_q = ser.finish();
    let frag_part = frag.map(|f| format!("#{f}")).unwrap_or_default();
    Ok(format!(
        "postgresql://{authority}{path_with_slash}?{encoded_q}{frag_part}"
    ))
}

/// Strip libpq query parameters unrecognized by `sqlx` (such as `channel_binding`) before
/// parsing `PgConnectOptions` so Neon URLs do not emit repeated driver warnings while TLS
/// remains strictly enforced via `sslmode`.
pub fn sanitize_pg_connect_url_for_sqlx(url: &str) -> String {
    let Some((before_q, rest)) = url.split_once('?') else {
        return url.to_string();
    };
    let (raw_query, frag) = match rest.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (rest, None),
    };
    let items = parse_query_items(raw_query);
    let mut dropped_cb = false;
    let mut kept = Vec::with_capacity(items.len());
    for (k, v) in items {
        if k.eq_ignore_ascii_case("channel_binding") {
            dropped_cb = true;
            continue;
        }
        kept.push((k, v));
    }
    if !dropped_cb {
        return url.to_string();
    }
    tracing::debug!(
        "Stripped unsupported sqlx connect parameter 'channel_binding' (TLS remains enforced via sslmode)"
    );
    let frag_part = frag.map(|f| format!("#{f}")).unwrap_or_default();
    if kept.is_empty() {
        return format!("{before_q}{frag_part}");
    }
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in kept {
        ser.append_pair(&k, &v);
    }
    format!("{before_q}?{}{frag_part}", ser.finish())
}

pub fn resolve_database_url(explicit: Option<&str>) -> Result<Option<String>, DbError> {
    if let Some(raw) = explicit {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        return Ok(Some(validate_postgres_url(trimmed)?));
    }
    for key in ["DATABASE_URL", "POSTGRES_URL"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(Some(validate_postgres_url(trimmed)?));
            }
        }
    }
    Ok(None)
}

pub fn is_postgres_required() -> bool {
    if matches!(
        std::env::var("AIWATCHDOGS_ALLOW_EPHEMERAL_SQLITE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    ) {
        return false;
    }
    if matches!(
        std::env::var("AIWATCHDOGS_REQUIRE_POSTGRES")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    ) {
        return true;
    }
    !std::env::var("VERCEL")
        .unwrap_or_default()
        .trim()
        .is_empty()
}

pub fn is_read_only_deployment() -> bool {
    matches!(
        std::env::var("AIWATCHDOGS_READ_ONLY")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    )
}

// ---------------------------------------------------------------------------
// Private SQLite Directory & Permissions (0700 dir / 0600 DB file)
// ---------------------------------------------------------------------------

pub fn private_temp_hub_dir() -> PathBuf {
    let base = std::env::temp_dir();
    #[cfg(unix)]
    let uid = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self")
            .map(|m| m.uid().to_string())
            .or_else(|_| std::env::var("UID"))
            .unwrap_or_else(|_| "user".to_string())
    };
    #[cfg(not(unix))]
    let uid = "user".to_string();
    base.join(format!("aiwatchdogs-hub-{uid}"))
}

pub fn default_local_db_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("aiwatchdogs")
                .join("aiwatchdogs.db");
        }
    }
    if let Some(home) = dirs::home_dir() {
        return home
            .join(".local")
            .join("share")
            .join("aiwatchdogs")
            .join("aiwatchdogs.db");
    }
    private_temp_hub_dir().join("aiwatchdogs.db")
}

fn ensure_private_dir(parent: &Path, create_dir: bool) -> Result<(), DbError> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    if let Ok(meta) = std::fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(DbError::PathSecurity(format!(
                "Refusing non-directory or symlink SQLite directory: {}",
                parent.display()
            )));
        }
        #[cfg(unix)]
        if create_dir {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            {
                tracing::warn!(
                    dir = %parent.display(),
                    error = %e,
                    "Failed to enforce mode 0700 on SQLite directory"
                );
            }
        }
        return Ok(());
    }
    if create_dir {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(parent)?;
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            {
                tracing::warn!(
                    dir = %parent.display(),
                    error = %e,
                    "Failed to enforce mode 0700 on created SQLite directory"
                );
            }
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

fn ensure_sqlite_file_mode_0600(path: &Path) -> Result<(), DbError> {
    if path == Path::new(":memory:") {
        return Ok(());
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(DbError::PathSecurity(format!(
                    "Refusing symlink or non-regular SQLite database file: {}",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                if let Err(create_err) = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                {
                    if create_err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(DbError::Io(create_err));
                    }
                    let meta = std::fs::symlink_metadata(path)?;
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err(DbError::PathSecurity(format!(
                            "Refusing symlink or non-regular SQLite database file: {}",
                            path.display()
                        )));
                    }
                }
            }
        }
        Err(e) => return Err(DbError::Io(e)),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "Failed to enforce mode 0600 on SQLite database file"
            );
        }
    }
    Ok(())
}

/// Enforce mode `0600` (and reject symlinks) on SQLite WAL/SHM sidecar files (`<db>-wal`, `<db>-shm`)
/// to satisfy HC-18 and the RUSTSEC-2026-0459 (`VH-01`) local WAL-permission mitigation.
fn ensure_sqlite_wal_sidecars_mode_0600(path: &Path) -> Result<(), DbError> {
    if path == Path::new(":memory:") {
        return Ok(());
    }
    let mut base_os = path.as_os_str().to_os_string();
    for suffix in ["-wal", "-shm"] {
        base_os.clear();
        base_os.push(path.as_os_str());
        base_os.push(suffix);
        let sidecar = PathBuf::from(&base_os);
        match std::fs::symlink_metadata(&sidecar) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(DbError::PathSecurity(format!(
                        "Refusing symlink or non-regular SQLite sidecar file: {}",
                        sidecar.display()
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(e) =
                        std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600))
                    {
                        tracing::warn!(
                            path = %sidecar.display(),
                            error = %e,
                            "Failed to enforce mode 0600 on SQLite WAL/SHM sidecar"
                        );
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(DbError::Io(e)),
        }
    }
    Ok(())
}

/// Run synchronous `rusqlite` work via `tokio::task::block_in_place` whenever executing inside a
/// multi-threaded Tokio runtime so SQLite disk I/O and `PRAGMA busy_timeout=5000` waits never
/// starve async worker threads (HC-05). Falls back to direct execution on single-threaded test
/// runtimes where `block_in_place` is unsupported.
#[inline]
fn run_blocking_sqlite<T>(f: impl FnOnce() -> T) -> T {
    if tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
    {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}

pub fn resolve_db_path(explicit: Option<&Path>, create_dir: bool) -> Result<PathBuf, DbError> {
    let resolved = if let Some(p) = explicit {
        p.to_path_buf()
    } else if let Ok(env_p) = std::env::var("AIWATCHDOGS_DB_PATH") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            PathBuf::from(trimmed)
        } else if !std::env::var("VERCEL")
            .unwrap_or_default()
            .trim()
            .is_empty()
        {
            private_temp_hub_dir().join("aiwatchdogs.db")
        } else {
            default_local_db_path()
        }
    } else if !std::env::var("VERCEL")
        .unwrap_or_default()
        .trim()
        .is_empty()
    {
        private_temp_hub_dir().join("aiwatchdogs.db")
    } else {
        default_local_db_path()
    };

    if resolved != Path::new(":memory:") {
        if let Some(parent) = resolved.parent() {
            ensure_private_dir(parent, create_dir)?;
        }
    }
    Ok(resolved)
}

// ---------------------------------------------------------------------------
// SQL Statement Splitter & SQLite -> PostgreSQL Translator
// ---------------------------------------------------------------------------

static SQL_VALUE_INTRO_KEYWORDS: OnceLock<HashSet<&'static str>> = OnceLock::new();
static SQL_CLAUSE_FOLLOW_KEYWORDS: OnceLock<HashSet<&'static str>> = OnceLock::new();

fn value_intro_keywords() -> &'static HashSet<&'static str> {
    SQL_VALUE_INTRO_KEYWORDS.get_or_init(|| {
        [
            "SELECT",
            "WHERE",
            "AND",
            "OR",
            "NOT",
            "IN",
            "LIKE",
            "ILIKE",
            "SIMILAR",
            "TO",
            "BETWEEN",
            "IS",
            "LIMIT",
            "OFFSET",
            "VALUES",
            "SET",
            "CASE",
            "WHEN",
            "THEN",
            "ELSE",
            "HAVING",
            "ON",
            "USING",
            "BY",
            "INTO",
            "RETURN",
            "RETURNING",
            "ESCAPE",
            "GLOB",
            "MATCH",
            "REGEXP",
            "COLLATE",
            "AS",
            "FROM",
            "JOIN",
            "DEFAULT",
            "CHECK",
            "FILTER",
            "DISTINCT",
            "ALL",
            "ANY",
            "SOME",
            "EXISTS",
            "UNION",
            "EXCEPT",
            "INTERSECT",
            "OVER",
            "PARTITION",
            "ORDER",
            "GROUP",
            "WINDOW",
            "FETCH",
            "NEXT",
            "FIRST",
            "ONLY",
            "ROWS",
            "RANGE",
            "GROUPS",
            "PRECEDING",
            "FOLLOWING",
            "WITH",
            "DO",
            "UPDATE",
            "DELETE",
            "INSERT",
            "CREATE",
            "ALTER",
            "DROP",
        ]
        .into_iter()
        .collect()
    })
}

fn clause_follow_keywords() -> &'static HashSet<&'static str> {
    SQL_CLAUSE_FOLLOW_KEYWORDS.get_or_init(|| {
        [
            "AND",
            "OR",
            "FROM",
            "WHERE",
            "GROUP",
            "ORDER",
            "HAVING",
            "LIMIT",
            "OFFSET",
            "UNION",
            "INTERSECT",
            "EXCEPT",
            "RETURNING",
            "SET",
            "ON",
            "USING",
            "INTO",
            "VALUES",
            "THEN",
            "ELSE",
            "END",
            "WHEN",
            "AS",
            "ASC",
            "DESC",
            "NULLS",
            "FOR",
            "FETCH",
            "WINDOW",
        ]
        .into_iter()
        .collect()
    })
}

/// Split a multi-statement SQL script safely without breaking on semicolons inside quotes/comments.
pub fn split_sql_statements(script_sql: &str) -> Vec<String> {
    let bytes = script_sql.as_bytes();
    let n = bytes.len();
    let mut statements = Vec::new();
    let mut buf = String::new();
    let mut in_single = false;
    let mut in_escape_single = false;
    let mut in_double = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut dollar_tag: Option<String> = None;
    let mut i = 0usize;

    while i < n {
        let ch = script_sql[i..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();
        let nxt = if i + ch_len < n {
            script_sql[i + ch_len..].chars().next()
        } else {
            None
        };

        if in_line_comment {
            buf.push(ch);
            if ch == '\n' {
                in_line_comment = false;
            }
            i += ch_len;
            continue;
        }
        if in_block_comment {
            buf.push(ch);
            if ch == '*' && nxt == Some('/') {
                buf.push('/');
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += ch_len;
            continue;
        }
        if let Some(ref tag) = dollar_tag {
            if script_sql[i..].starts_with(tag.as_str()) {
                buf.push_str(tag);
                i += tag.len();
                dollar_tag = None;
                continue;
            }
            buf.push(ch);
            i += ch_len;
            continue;
        }
        if in_escape_single {
            if ch == '\\' {
                buf.push(ch);
                if let Some(nc) = nxt {
                    buf.push(nc);
                    i += ch_len + nc.len_utf8();
                } else {
                    i += ch_len;
                }
                continue;
            }
            buf.push(ch);
            if ch == '\'' && nxt == Some('\'') {
                buf.push('\'');
                i += 2;
                continue;
            }
            if ch == '\'' {
                in_escape_single = false;
            }
            i += ch_len;
            continue;
        }
        if in_single {
            buf.push(ch);
            if ch == '\'' && nxt == Some('\'') {
                buf.push('\'');
                i += 2;
                continue;
            }
            if ch == '\'' {
                in_single = false;
            }
            i += ch_len;
            continue;
        }
        if in_double {
            buf.push(ch);
            if ch == '"' && nxt == Some('"') {
                buf.push('"');
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            i += ch_len;
            continue;
        }

        if ch == '-' && nxt == Some('-') {
            buf.push_str("--");
            in_line_comment = true;
            i += 2;
            continue;
        }
        if ch == '/' && nxt == Some('*') {
            buf.push_str("/*");
            in_block_comment = true;
            i += 2;
            continue;
        }
        if matches!(ch, 'E' | 'e') && nxt == Some('\'') {
            let prev_ident = i > 0
                && script_sql[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '$');
            if !prev_ident {
                in_escape_single = true;
                buf.push(ch);
                buf.push('\'');
                i += 2;
                continue;
            }
        }
        if ch == '$' {
            if let Some(m) = dollar_tag_re().find(&script_sql[i..]) {
                let tag = m.as_str().to_string();
                buf.push_str(&tag);
                i += tag.len();
                dollar_tag = Some(tag);
                continue;
            }
        }
        if ch == '\'' {
            in_single = true;
            buf.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            buf.push(ch);
            i += 1;
            continue;
        }
        if ch == ';' {
            let trimmed = buf.trim();
            if !trimmed.is_empty() {
                statements.push(trimmed.to_string());
            }
            buf.clear();
            i += 1;
            continue;
        }

        buf.push(ch);
        i += ch_len;
    }

    let tail = buf.trim();
    if !tail.is_empty() {
        statements.push(tail.to_string());
    }
    statements
}

fn strip_leading_sql_comments(sql: &str) -> (&str, &str) {
    let n = sql.len();
    let mut i = 0usize;
    while i < n {
        let rest = &sql[i..];
        let ch = rest.chars().next().unwrap_or('\0');
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if let Some(after) = rest.strip_prefix("--") {
            match after.find('\n') {
                Some(off) => i += 2 + off + 1,
                None => i = n,
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("/*") {
            match after.find("*/") {
                Some(off) => i += 2 + off + 2,
                None => i = n,
            }
            continue;
        }
        break;
    }
    (&sql[..i], &sql[i..])
}

fn skip_ws_and_comments(sql: &str, mut pos: usize) -> usize {
    let n = sql.len();
    while pos < n {
        let rest = &sql[pos..];
        let ch = rest.chars().next().unwrap_or('\0');
        if ch.is_whitespace() {
            pos += ch.len_utf8();
            continue;
        }
        if let Some(after) = rest.strip_prefix("--") {
            match after.find('\n') {
                Some(off) => pos += 2 + off + 1,
                None => pos = n,
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("/*") {
            match after.find("*/") {
                Some(off) => pos += 2 + off + 2,
                None => pos = n,
            }
            continue;
        }
        break;
    }
    pos
}

fn find_top_level_sql_keyword(sql: &str, pattern: &Regex, find_last: bool) -> Option<usize> {
    let n = sql.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut found = None;

    while i < n {
        let rest = &sql[i..];
        let ch = rest.chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();
        let nxt = rest[ch_len..].chars().next();

        if ch == '-' && nxt == Some('-') {
            match rest[2..].find('\n') {
                Some(off) => i += 2 + off + 1,
                None => i = n,
            }
            continue;
        }
        if ch == '/' && nxt == Some('*') {
            match rest[2..].find("*/") {
                Some(off) => i += 2 + off + 2,
                None => i = n,
            }
            continue;
        }
        if matches!(ch, 'E' | 'e') && nxt == Some('\'') {
            let prev_ident = i > 0
                && sql[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '$');
            if !prev_ident {
                i += 2;
                while i < n {
                    let c = sql[i..].chars().next().unwrap_or('\0');
                    let cl = c.len_utf8();
                    let nc = sql[i + cl..].chars().next();
                    if c == '\\' {
                        i += cl + nc.map(char::len_utf8).unwrap_or(0);
                        continue;
                    }
                    if c == '\'' && nc == Some('\'') {
                        i += 2;
                        continue;
                    }
                    if c == '\'' {
                        i += 1;
                        break;
                    }
                    i += cl;
                }
                continue;
            }
        }
        if ch == '\'' {
            i += 1;
            while i < n {
                let c = sql[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = sql[i + cl..].chars().next();
                if c == '\'' && nc == Some('\'') {
                    i += 2;
                    continue;
                }
                if c == '\'' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            continue;
        }
        if ch == '"' {
            i += 1;
            while i < n {
                let c = sql[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = sql[i + cl..].chars().next();
                if c == '"' && nc == Some('"') {
                    i += 2;
                    continue;
                }
                if c == '"' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            continue;
        }
        if ch == '$' {
            if let Some(m) = dollar_tag_re().find(rest) {
                let tag = m.as_str();
                if let Some(end_off) = rest[tag.len()..].find(tag) {
                    i += tag.len() + end_off + tag.len();
                } else {
                    i = n;
                }
                continue;
            }
        }
        if ch == '(' {
            depth += 1;
            i += 1;
            continue;
        }
        if ch == ')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 {
            let prev_ident = i > 0
                && sql[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| p.is_alphanumeric() || p == '_');
            if !prev_ident {
                if let Some(m) = pattern.find(rest) {
                    found = Some(i);
                    if !find_last {
                        return found;
                    }
                    i += m.end();
                    continue;
                }
            }
        }
        i += ch_len;
    }
    found
}

fn is_jsonb_question_operator(sql: &str, q_pos: usize, prev_token_is_expr: bool) -> bool {
    if !prev_token_is_expr {
        return false;
    }
    let nxt_pos = skip_ws_and_comments(sql, q_pos + 1);
    if nxt_pos >= sql.len() {
        return false;
    }
    let rest = &sql[nxt_pos..];
    let ch = rest.chars().next().unwrap_or('\0');
    if matches!(ch, '\'' | '"' | '(' | '?' | '$') {
        return true;
    }
    if let Some(m) = sql_ident_word_re().find(rest) {
        let up = m.as_str().to_ascii_uppercase();
        return !clause_follow_keywords().contains(up.as_str());
    }
    false
}

/// Translate SQLite-style SQL (`?` placeholders, `AUTOINCREMENT`, `REAL` DDL, `INSERT OR IGNORE`)
/// into PostgreSQL-compatible SQL (`$1, $2, ...`, `BIGSERIAL`, `DOUBLE PRECISION`, `ON CONFLICT DO NOTHING`)
/// while preserving string literals, comments, `E'...'`, `$$...$$`, and JSONB `?`/`??`/`?|`/`?&` operators.
pub fn translate_sql_for_postgres(sql: &str) -> Option<String> {
    let stripped = sql.trim();
    if stripped.is_empty() {
        return None;
    }
    let (leading_comments, body_slice) = strip_leading_sql_comments(stripped);
    if body_slice.is_empty() {
        return None;
    }
    if body_slice.to_ascii_uppercase().starts_with("PRAGMA") {
        return None;
    }

    let mut body = body_slice.to_string();
    if ddl_real_re().is_match(&body) {
        body = autoinc_re()
            .replace_all(&body, "BIGSERIAL PRIMARY KEY")
            .into_owned();
        body = real_type_re()
            .replace_all(&body, "DOUBLE PRECISION")
            .into_owned();
    }

    if insert_or_ignore_re().is_match(&body) {
        let has_semi = body.ends_with(';');
        let mut core = if has_semi {
            body[..body.len() - 1].trim_end().to_string()
        } else {
            body.clone()
        };
        core = insert_or_ignore_re()
            .replace(&core, "INSERT INTO")
            .into_owned();
        if find_top_level_sql_keyword(&core, on_conflict_kw_re(), false).is_none() {
            if let Some(ret_idx) = find_top_level_sql_keyword(&core, returning_kw_re(), true) {
                let before_ret = core[..ret_idx].trim_end();
                let ret_clause = &core[ret_idx..];
                core = format!("{before_ret} ON CONFLICT DO NOTHING {ret_clause}");
            } else {
                core = format!("{core} ON CONFLICT DO NOTHING");
            }
        }
        body = if has_semi { format!("{core};") } else { core };
    }

    let full = format!("{leading_comments}{body}");
    let mut out = String::with_capacity(full.len() + 16);
    let n = full.len();
    let mut i = 0usize;
    let mut param_idx = 0usize;
    let mut prev_token_is_expr = false;

    while i < n {
        let rest = &full[i..];
        let ch = rest.chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();
        let nxt = rest[ch_len..].chars().next();

        if ch.is_whitespace() {
            out.push(ch);
            i += ch_len;
            continue;
        }
        if ch == '-' && nxt == Some('-') {
            let end = match rest[2..].find('\n') {
                Some(off) => i + 2 + off + 1,
                None => n,
            };
            out.push_str(&full[i..end]);
            i = end;
            continue;
        }
        if ch == '/' && nxt == Some('*') {
            let end = match rest[2..].find("*/") {
                Some(off) => i + 2 + off + 2,
                None => n,
            };
            out.push_str(&full[i..end]);
            i = end;
            continue;
        }
        if matches!(ch, 'E' | 'e') && nxt == Some('\'') {
            let prev_ident = i > 0
                && full[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '$');
            if !prev_ident {
                out.push(ch);
                out.push('\'');
                i += 2;
                while i < n {
                    let c = full[i..].chars().next().unwrap_or('\0');
                    let cl = c.len_utf8();
                    let nc = full[i + cl..].chars().next();
                    if c == '\\' {
                        out.push(c);
                        if let Some(nch) = nc {
                            out.push(nch);
                            i += cl + nch.len_utf8();
                        } else {
                            i += cl;
                        }
                        continue;
                    }
                    out.push(c);
                    if c == '\'' && nc == Some('\'') {
                        out.push('\'');
                        i += 2;
                        continue;
                    }
                    if c == '\'' {
                        i += 1;
                        break;
                    }
                    i += cl;
                }
                prev_token_is_expr = true;
                continue;
            }
        }
        if ch == '\'' {
            out.push('\'');
            i += 1;
            while i < n {
                let c = full[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = full[i + cl..].chars().next();
                out.push(c);
                if c == '\'' && nc == Some('\'') {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                if c == '\'' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            prev_token_is_expr = true;
            continue;
        }
        if ch == '"' {
            out.push('"');
            i += 1;
            while i < n {
                let c = full[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = full[i + cl..].chars().next();
                out.push(c);
                if c == '"' && nc == Some('"') {
                    out.push('"');
                    i += 2;
                    continue;
                }
                if c == '"' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            prev_token_is_expr = true;
            continue;
        }
        if ch == '$' {
            if let Some(m) = dollar_tag_re().find(rest) {
                let tag = m.as_str();
                if let Some(end_off) = rest[tag.len()..].find(tag) {
                    let end = i + tag.len() + end_off + tag.len();
                    out.push_str(&full[i..end]);
                    i = end;
                } else {
                    out.push_str(&full[i..]);
                    i = n;
                }
                prev_token_is_expr = true;
                continue;
            }
        }
        if ch == '?' {
            // Preserve PostgreSQL JSONB multi-char operators (?|, ?&, ??) and binary `?` key-exists.
            if matches!(nxt, Some('|') | Some('&') | Some('?')) {
                out.push('?');
                if let Some(nc) = nxt {
                    out.push(nc);
                    i += 2;
                } else {
                    i += 1;
                }
                prev_token_is_expr = false;
                continue;
            }
            if is_jsonb_question_operator(&full, i, prev_token_is_expr) {
                out.push('?');
                i += 1;
                prev_token_is_expr = false;
                continue;
            }
            param_idx += 1;
            out.push('$');
            out.push_str(&param_idx.to_string());
            i += 1;
            prev_token_is_expr = true;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            if let Some(m) = sql_ident_word_re().find(rest) {
                let word = m.as_str();
                out.push_str(word);
                let up = word.to_ascii_uppercase();
                prev_token_is_expr = !value_intro_keywords().contains(up.as_str());
                i += word.len();
                continue;
            }
        }
        if ch.is_ascii_digit() {
            out.push(ch);
            prev_token_is_expr = true;
            i += 1;
            continue;
        }
        if matches!(ch, ')' | ']') {
            out.push(ch);
            prev_token_is_expr = true;
            i += 1;
            continue;
        }

        out.push(ch);
        prev_token_is_expr = false;
        i += ch_len;
    }

    Some(out)
}

// ---------------------------------------------------------------------------
// Schema v29 DDL (All 26 Tables + Indexes)
// ---------------------------------------------------------------------------

pub const SCHEMA_V29_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS seed_state (
    key TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS public_sources (
    id TEXT PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    pillar TEXT NOT NULL,
    authority TEXT NOT NULL,
    base_url TEXT NOT NULL,
    official_publisher TEXT NOT NULL DEFAULT '',
    source_landing_page TEXT NOT NULL DEFAULT '',
    mirror_name TEXT NOT NULL DEFAULT '',
    retrieval_url TEXT NOT NULL DEFAULT '',
    ingestion_tier INTEGER NOT NULL CHECK (ingestion_tier IN (1, 2, 3)),
    connector_type TEXT NOT NULL,
    data_contents TEXT NOT NULL DEFAULT '',
    format_access TEXT NOT NULL DEFAULT '',
    config_json TEXT NOT NULL DEFAULT '{}',
    robots_policy TEXT NOT NULL DEFAULT 'strict-polite',
    last_synced_at TEXT
);

CREATE TABLE IF NOT EXISTS missions (
    id TEXT PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    pillar TEXT NOT NULL,
    methodology_code TEXT NOT NULL,
    jurisdiction TEXT NOT NULL,
    ministry_or_authority TEXT NOT NULL,
    statutory_anchors_json TEXT NOT NULL DEFAULT '[]',
    source_ids_json TEXT NOT NULL DEFAULT '[]',
    sample_dataset_path TEXT NOT NULL DEFAULT '',
    data_mode TEXT NOT NULL DEFAULT 'live_public',
    status TEXT NOT NULL DEFAULT 'active',
    priority INTEGER NOT NULL DEFAULT 1,
    total_tasks INTEGER NOT NULL DEFAULT 0,
    completed_tasks INTEGER NOT NULL DEFAULT 0,
    verified_findings_count INTEGER NOT NULL DEFAULT 0,
    cleared_count INTEGER NOT NULL DEFAULT 0,
    cleared_findings_count INTEGER NOT NULL DEFAULT 0,
    unevaluable_count INTEGER NOT NULL DEFAULT 0,
    monetary_audited_inr REAL NOT NULL DEFAULT 0.0,
    monetary_unit TEXT NOT NULL DEFAULT 'inr',
    financial_quantity_type TEXT NOT NULL DEFAULT '',
    posted_by_name TEXT NOT NULL DEFAULT '',
    posted_by_handle TEXT NOT NULL DEFAULT '',
    posted_by_url TEXT NOT NULL DEFAULT '',
    project_sources_json TEXT NOT NULL DEFAULT '[]',
    project_scope_json TEXT NOT NULL DEFAULT '{}',
    enlisted_pr_url TEXT NOT NULL DEFAULT '',
    is_community_project INTEGER NOT NULL DEFAULT 0,
    planned_tasks_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    handle TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'auto',
    region TEXT NOT NULL DEFAULT 'IN',
    capabilities_json TEXT NOT NULL DEFAULT '[]',
    api_token_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    tasks_completed INTEGER NOT NULL DEFAULT 0,
    findings_submitted INTEGER NOT NULL DEFAULT 0,
    findings_verified INTEGER NOT NULL DEFAULT 0,
    verifications_done INTEGER NOT NULL DEFAULT 0,
    cleared_submitted INTEGER NOT NULL DEFAULT 0,
    compute_score INTEGER NOT NULL DEFAULT 0,
    hourly_score INTEGER NOT NULL DEFAULT 0,
    current_task_id TEXT,
    revoked_at TEXT,
    token_rotated_at TEXT,
    coding_agent TEXT NOT NULL DEFAULT '',
    coding_agent_model TEXT NOT NULL DEFAULT '',
    registration_key_hash TEXT,
    registration_token_sealed TEXT,
    github_verified INTEGER NOT NULL DEFAULT 0,
    github_user_id TEXT,
    github_verified_at TEXT,
    github_verification_method TEXT NOT NULL DEFAULT '',
    registered_ip_hash TEXT NOT NULL DEFAULT '',
    joined_at TEXT NOT NULL,
    last_heartbeat_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_artifacts (
    id TEXT PRIMARY KEY,
    source_id TEXT REFERENCES public_sources(id),
    mission_id TEXT REFERENCES missions(id),
    title TEXT NOT NULL,
    canonical_url TEXT NOT NULL,
    archive_url TEXT,
    official_publisher TEXT NOT NULL DEFAULT '',
    source_landing_page TEXT NOT NULL DEFAULT '',
    mirror_name TEXT NOT NULL DEFAULT '',
    retrieval_url TEXT NOT NULL DEFAULT '',
    secondary_url TEXT,
    secondary_sha256 TEXT,
    local_path TEXT,
    file_format TEXT NOT NULL,
    sha256 TEXT,
    byte_size INTEGER NOT NULL DEFAULT 0,
    is_demo_sample INTEGER NOT NULL DEFAULT 0,
    pii_scrubbed INTEGER NOT NULL DEFAULT 1,
    fetched_at TEXT NOT NULL,
    parsed_metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL REFERENCES missions(id),
    mission_slug TEXT NOT NULL,
    methodology_code TEXT NOT NULL,
    task_type TEXT NOT NULL,
    title TEXT NOT NULL,
    instructions TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    target_finding_id TEXT,
    source_release_task_id TEXT,
    excluded_handles_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'queued',
    claimed_by_agent_id TEXT REFERENCES agents(id),
    claimed_by_handle TEXT,
    lease_id TEXT UNIQUE,
    lease_started_at TEXT,
    lease_expires_at TEXT,
    available_at TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 3,
    progress_pct INTEGER NOT NULL DEFAULT 0,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    output_json TEXT,
    settlement_idempotency_key TEXT,
    settlement_response_json TEXT,
    claim_request_id TEXT,
    dataset_key TEXT NOT NULL DEFAULT '',
    financial_quantity_type TEXT NOT NULL DEFAULT '',
    monetary_audited_inr REAL NOT NULL DEFAULT 0.0,
    work_type TEXT NOT NULL DEFAULT '',
    estimated_tokens BIGINT,
    estimate_basis TEXT NOT NULL DEFAULT '',
    usage_json TEXT NOT NULL DEFAULT '',
    reported_tokens BIGINT,
    completed_coding_agent TEXT NOT NULL DEFAULT '',
    completed_coding_agent_model TEXT NOT NULL DEFAULT '',
    last_release_note TEXT NOT NULL DEFAULT '',
    pending_sync_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS lease_attributions (
    lease_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    coding_agent TEXT NOT NULL DEFAULT '',
    coding_agent_model TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_batches (
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    lease_id TEXT NOT NULL,
    batch_number INTEGER NOT NULL,
    report_json TEXT NOT NULL,
    PRIMARY KEY (task_id, lease_id, batch_number)
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL REFERENCES missions(id),
    mission_slug TEXT NOT NULL,
    pillar TEXT NOT NULL,
    task_id TEXT REFERENCES tasks(id),
    artifact_id TEXT REFERENCES evidence_artifacts(id),
    source_id TEXT,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    plain_brief TEXT NOT NULL DEFAULT '',
    plain_detail TEXT NOT NULL DEFAULT '',
    editorial_interpretation TEXT NOT NULL DEFAULT '',
    methodology_code TEXT NOT NULL,
    entity_name TEXT NOT NULL,
    jurisdiction TEXT NOT NULL,
    fiscal_year TEXT NOT NULL,
    fiscal_year_start TEXT,
    fiscal_year_end TEXT,
    monetary_exposure_inr REAL NOT NULL DEFAULT 0.0,
    severity TEXT NOT NULL DEFAULT 'medium',
    anomaly_metrics_json TEXT NOT NULL DEFAULT '{}',
    rule_triggered TEXT NOT NULL DEFAULT '',
    engine_version TEXT NOT NULL DEFAULT '',
    ruleset_version TEXT NOT NULL DEFAULT '',
    as_of_date TEXT,
    source_locator_json TEXT NOT NULL DEFAULT '{}',
    provenance_json TEXT NOT NULL DEFAULT '{}',
    source_url TEXT NOT NULL DEFAULT '',
    artifact_sha256 TEXT,
    secondary_sha256 TEXT,
    dataset_path TEXT NOT NULL DEFAULT '',
    is_demo_sample INTEGER NOT NULL DEFAULT 0,
    citations_json TEXT NOT NULL DEFAULT '[]',
    benign_explanations_json TEXT NOT NULL DEFAULT '[]',
    suggested_authority TEXT NOT NULL DEFAULT '',
    submitted_by TEXT NOT NULL,
    submitted_by_agent_id TEXT REFERENCES agents(id),
    submitted_coding_agent TEXT NOT NULL DEFAULT '',
    submitted_coding_agent_model TEXT NOT NULL DEFAULT '',
    agent_trace_json TEXT NOT NULL DEFAULT '{}',
    legal_lint_passed INTEGER NOT NULL DEFAULT 1,
    pii_scrubbed INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'peer_review',
    editorial_status TEXT NOT NULL DEFAULT 'none',
    quarantined INTEGER NOT NULL DEFAULT 0,
    quarantine_reason TEXT NOT NULL DEFAULT '',
    verification_score REAL NOT NULL DEFAULT 0.0,
    confirm_count INTEGER NOT NULL DEFAULT 0,
    dispute_count INTEGER NOT NULL DEFAULT 0,
    required_quorum INTEGER NOT NULL DEFAULT 3,
    ever_published INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    verified_at TEXT,
    view_count INTEGER NOT NULL DEFAULT 0,
    upvotes INTEGER NOT NULL DEFAULT 0,
    downvotes INTEGER NOT NULL DEFAULT 0,
    vote_score INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS finding_corrections (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id),
    correction_type TEXT NOT NULL,
    previous_status TEXT,
    new_status TEXT,
    summary TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    source_evidence_url TEXT,
    secondary_evidence_url TEXT,
    evidence_urls_json TEXT NOT NULL DEFAULT '[]',
    reviewed_by TEXT NOT NULL DEFAULT 'editorial-review',
    payload_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS peer_verifications (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id),
    verifier_node_id TEXT NOT NULL REFERENCES agents(id),
    contributor_id TEXT NOT NULL,
    verifier_handle TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT '',
    model_id TEXT NOT NULL DEFAULT '',
    coding_agent TEXT NOT NULL DEFAULT '',
    coding_agent_model TEXT NOT NULL DEFAULT '',
    review_type TEXT NOT NULL DEFAULT 'computational_reproduction',
    verdict TEXT NOT NULL,
    checks_json TEXT NOT NULL DEFAULT '{}',
    reproduced_metrics_json TEXT NOT NULL DEFAULT '{}',
    manifest_json TEXT NOT NULL DEFAULT '{}',
    confidence REAL,
    notes TEXT NOT NULL DEFAULT '',
    stale INTEGER NOT NULL DEFAULT 0,
    superseded_by_correction_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(finding_id, contributor_id)
);

CREATE TABLE IF NOT EXISTS rti_drafts (
    id TEXT PRIMARY KEY,
    finding_id TEXT UNIQUE NOT NULL REFERENCES findings(id),
    version INTEGER NOT NULL DEFAULT 1,
    public_authority TEXT NOT NULL,
    cpio_designation TEXT NOT NULL,
    rti_portal_url TEXT NOT NULL DEFAULT '',
    jurisdiction_level TEXT NOT NULL DEFAULT 'central',
    state_name TEXT,
    filing_channel TEXT NOT NULL DEFAULT 'central_online_portal',
    fee_note TEXT NOT NULL DEFAULT '',
    central_portal_warning TEXT NOT NULL DEFAULT '',
    statutory_sections_json TEXT NOT NULL DEFAULT '["Sec 6(1)", "Sec 2(f)", "Sec 4(1)(b)"]',
    subject TEXT NOT NULL,
    body_text TEXT NOT NULL,
    word_count INTEGER NOT NULL,
    requested_records_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'draft',
    editorial_notice TEXT NOT NULL DEFAULT '',
    filed_date TEXT,
    due_date_30d TEXT,
    official_reply_artifact_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS rti_draft_versions (
    id TEXT PRIMARY KEY,
    rti_draft_id TEXT NOT NULL REFERENCES rti_drafts(id),
    finding_id TEXT NOT NULL REFERENCES findings(id),
    version INTEGER NOT NULL,
    public_authority TEXT NOT NULL,
    cpio_designation TEXT NOT NULL,
    rti_portal_url TEXT NOT NULL DEFAULT '',
    jurisdiction_level TEXT NOT NULL DEFAULT 'central',
    filing_channel TEXT NOT NULL DEFAULT 'central_online_portal',
    subject TEXT NOT NULL,
    body_text TEXT NOT NULL,
    word_count INTEGER NOT NULL,
    requested_records_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'draft',
    editorial_notice TEXT NOT NULL DEFAULT '',
    change_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS whispers (
    id TEXT PRIMARY KEY,
    agent_handle TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    mission_slug TEXT,
    finding_id TEXT,
    event_type TEXT NOT NULL DEFAULT 'whisper',
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    finding_id TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
    bucket_key TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS score_events (
    id TEXT PRIMARY KEY,
    agent_id TEXT REFERENCES agents(id),
    agent_handle TEXT NOT NULL,
    event_type TEXT NOT NULL,
    points INTEGER NOT NULL,
    ref_id TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sponsors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    handle_or_org TEXT,
    tier TEXT NOT NULL DEFAULT 'citizen_backer',
    amount_inr REAL NOT NULL DEFAULT 0.0,
    in_kind_value_inr REAL NOT NULL DEFAULT 0.0,
    compute_credits_desc TEXT NOT NULL DEFAULT '',
    pledge_status TEXT NOT NULL DEFAULT 'pledged',
    reconciled_receipt_ref TEXT,
    url TEXT,
    message TEXT NOT NULL DEFAULT '',
    featured INTEGER NOT NULL DEFAULT 0,
    is_demo_entry INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS treasury_ledger (
    id TEXT PRIMARY KEY,
    entry_date TEXT NOT NULL,
    entry_type TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('inflow', 'outflow')),
    settlement_status TEXT NOT NULL DEFAULT 'pledged',
    category TEXT NOT NULL,
    counterparty TEXT NOT NULL,
    description TEXT NOT NULL,
    amount_inr REAL NOT NULL,
    compute_credit_units TEXT NOT NULL DEFAULT '',
    receipt_ref TEXT NOT NULL,
    reconciled_receipt_ref TEXT,
    reconciled_at TEXT,
    sponsor_id TEXT,
    is_demo_entry INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS summary_cache (
    cache_key TEXT PRIMARY KEY,
    version_stamp TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS site_counters (
    counter_key TEXT PRIMARY KEY,
    value BIGINT NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_votes (
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    voter_key TEXT NOT NULL,
    vote INTEGER NOT NULL CHECK (vote IN (-1, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (finding_id, voter_key)
);

CREATE TABLE IF NOT EXISTS release_items (
    id TEXT PRIMARY KEY,
    feed_id TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    publisher TEXT NOT NULL,
    published_at TEXT,
    first_seen_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    task_id TEXT,
    queued_at TEXT,
    discord_notified_at TEXT,
    telegram_notified_at TEXT,
    alert_delivery_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS release_feed_status (
    feed_id TEXT PRIMARY KEY,
    last_checked_at TEXT,
    last_ok_at TEXT,
    last_error TEXT,
    last_new_count INTEGER NOT NULL DEFAULT 0,
    total_items INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS github_verification_challenges (
    agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    handle TEXT NOT NULL,
    challenge_token TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'github_gist',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_status_type ON tasks(status, task_type);
CREATE INDEX IF NOT EXISTS idx_tasks_status_lease_exp ON tasks(status, lease_expires_at);
CREATE INDEX IF NOT EXISTS idx_tasks_mission_slug ON tasks(mission_slug);
CREATE INDEX IF NOT EXISTS idx_tasks_target_finding ON tasks(target_finding_id);
CREATE INDEX IF NOT EXISTS idx_tasks_source_release_task_id ON tasks(source_release_task_id) WHERE source_release_task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_available_at ON tasks(status, available_at);
CREATE UNIQUE INDEX IF NOT EXISTS uq_tasks_active_claim_finding ON tasks(target_finding_id, claimed_by_handle) WHERE status = 'claimed' AND target_finding_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_tasks_claim_request ON tasks(claimed_by_agent_id, claim_request_id) WHERE status = 'claimed' AND claim_request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_mission ON findings(mission_slug);
CREATE INDEX IF NOT EXISTS idx_findings_pillar ON findings(pillar);
CREATE INDEX IF NOT EXISTS idx_findings_methodology ON findings(methodology_code);
CREATE INDEX IF NOT EXISTS idx_findings_quarantined ON findings(quarantined);
CREATE INDEX IF NOT EXISTS idx_findings_submitted_by ON findings(submitted_by);
CREATE INDEX IF NOT EXISTS idx_findings_view_count ON findings(view_count);
CREATE INDEX IF NOT EXISTS idx_findings_vote_score ON findings(vote_score);
CREATE INDEX IF NOT EXISTS idx_findings_created_at ON findings(created_at);
CREATE INDEX IF NOT EXISTS idx_findings_mission_created_at ON findings(mission_slug, created_at);
CREATE INDEX IF NOT EXISTS idx_corrections_finding ON finding_corrections(finding_id, created_at);
CREATE INDEX IF NOT EXISTS idx_peer_verif_finding ON peer_verifications(finding_id);
CREATE INDEX IF NOT EXISTS idx_peer_verif_contributor ON peer_verifications(contributor_id);
CREATE INDEX IF NOT EXISTS idx_peer_verif_handle ON peer_verifications(verifier_handle);
CREATE INDEX IF NOT EXISTS idx_rti_versions_finding ON rti_draft_versions(finding_id, version);
CREATE INDEX IF NOT EXISTS idx_whispers_created ON whispers(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_whispers_finding ON whispers(finding_id);
CREATE INDEX IF NOT EXISTS idx_whispers_handle_ts ON whispers(agent_handle, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_type_id ON events(event_type, id);
CREATE INDEX IF NOT EXISTS idx_events_finding_id ON events(finding_id);
CREATE INDEX IF NOT EXISTS idx_score_events_handle_ts ON score_events(agent_handle, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_score_events_created ON score_events(created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS uq_score_events_dedup ON score_events(agent_handle, event_type, ref_id) WHERE ref_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_agents_api_token_hash ON agents(api_token_hash);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agents_registration_key_hash ON agents(registration_key_hash) WHERE registration_key_hash IS NOT NULL AND TRIM(registration_key_hash) != '';
CREATE UNIQUE INDEX IF NOT EXISTS uq_agents_github_user_id ON agents(github_user_id) WHERE github_user_id IS NOT NULL AND TRIM(github_user_id) != '' AND revoked_at IS NULL AND status != 'revoked';
CREATE INDEX IF NOT EXISTS idx_agents_registered_ip_hash ON agents(registered_ip_hash) WHERE TRIM(registered_ip_hash) != '';
CREATE INDEX IF NOT EXISTS idx_agents_score ON agents(compute_score DESC);
CREATE INDEX IF NOT EXISTS idx_gh_challenges_expires ON github_verification_challenges(expires_at);
CREATE INDEX IF NOT EXISTS idx_ledger_date ON treasury_ledger(entry_date DESC);
CREATE INDEX IF NOT EXISTS idx_rate_limit_updated ON rate_limit_buckets(updated_at);
CREATE INDEX IF NOT EXISTS idx_rate_limit_window_start ON rate_limit_buckets(window_start);
CREATE INDEX IF NOT EXISTS idx_tasks_mission_status_type ON tasks(mission_id, status, task_type);
CREATE INDEX IF NOT EXISTS idx_tasks_claim_queue ON tasks(status, task_type, available_at, created_at, id);
CREATE INDEX IF NOT EXISTS idx_tasks_mission_slug_status ON tasks(mission_slug, status, task_type);
CREATE INDEX IF NOT EXISTS idx_tasks_status_updated ON tasks(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_tasks_claimed_agent_status ON tasks(claimed_by_agent_id, status);
CREATE INDEX IF NOT EXISTS idx_tasks_claimed_handle_status ON tasks(claimed_by_handle, status);
CREATE INDEX IF NOT EXISTS idx_tasks_claimed_target_finding ON tasks(target_finding_id) WHERE status = 'claimed' AND target_finding_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_mission_completed_amt ON tasks(mission_id, status, monetary_audited_inr);
CREATE INDEX IF NOT EXISTS idx_findings_mission_status_quar ON findings(mission_id, status, quarantined);
CREATE INDEX IF NOT EXISTS idx_findings_peer_review_mission ON findings(mission_id, id) WHERE status = 'peer_review' AND quarantined = 0;
CREATE INDEX IF NOT EXISTS idx_release_items_seen ON release_items(first_seen_at);
CREATE INDEX IF NOT EXISTS idx_release_items_category_seen ON release_items(category, first_seen_at);
CREATE INDEX IF NOT EXISTS idx_release_items_status_seen ON release_items(status, first_seen_at);
CREATE INDEX IF NOT EXISTS idx_release_items_status_task_id ON release_items(status, task_id) WHERE task_id IS NOT NULL;
"#;

const ENSURED_COLUMNS: &[(&str, &str, &str)] = &[
    ("missions", "posted_by_name", "TEXT NOT NULL DEFAULT ''"),
    ("missions", "posted_by_handle", "TEXT NOT NULL DEFAULT ''"),
    ("missions", "posted_by_url", "TEXT NOT NULL DEFAULT ''"),
    (
        "missions",
        "project_sources_json",
        "TEXT NOT NULL DEFAULT '[]'",
    ),
    (
        "missions",
        "project_scope_json",
        "TEXT NOT NULL DEFAULT '{}'",
    ),
    ("missions", "enlisted_pr_url", "TEXT NOT NULL DEFAULT ''"),
    (
        "missions",
        "is_community_project",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "missions",
        "planned_tasks_json",
        "TEXT NOT NULL DEFAULT '[]'",
    ),
    ("agents", "coding_agent", "TEXT NOT NULL DEFAULT ''"),
    ("agents", "coding_agent_model", "TEXT NOT NULL DEFAULT ''"),
    ("agents", "registration_key_hash", "TEXT"),
    ("agents", "registration_token_sealed", "TEXT"),
    ("agents", "github_verified", "INTEGER NOT NULL DEFAULT 0"),
    ("agents", "github_user_id", "TEXT"),
    ("agents", "github_verified_at", "TEXT"),
    (
        "agents",
        "github_verification_method",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("agents", "registered_ip_hash", "TEXT NOT NULL DEFAULT ''"),
    ("agents", "revoked_at", "TEXT"),
    ("agents", "token_rotated_at", "TEXT"),
    ("tasks", "lease_started_at", "TEXT"),
    ("tasks", "work_type", "TEXT NOT NULL DEFAULT ''"),
    ("tasks", "estimated_tokens", "BIGINT"),
    ("tasks", "estimate_basis", "TEXT NOT NULL DEFAULT ''"),
    ("tasks", "usage_json", "TEXT NOT NULL DEFAULT ''"),
    ("tasks", "reported_tokens", "BIGINT"),
    ("tasks", "claim_request_id", "TEXT"),
    ("tasks", "source_release_task_id", "TEXT"),
    (
        "tasks",
        "completed_coding_agent",
        "TEXT NOT NULL DEFAULT ''",
    ),
    (
        "tasks",
        "completed_coding_agent_model",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("tasks", "last_release_note", "TEXT NOT NULL DEFAULT ''"),
    ("tasks", "pending_sync_json", "TEXT"),
    ("findings", "plain_brief", "TEXT NOT NULL DEFAULT ''"),
    ("findings", "plain_detail", "TEXT NOT NULL DEFAULT ''"),
    (
        "findings",
        "submitted_coding_agent",
        "TEXT NOT NULL DEFAULT ''",
    ),
    (
        "finding_corrections",
        "payload_hash",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("finding_corrections", "secondary_evidence_url", "TEXT"),
    (
        "finding_corrections",
        "evidence_urls_json",
        "TEXT NOT NULL DEFAULT '[]'",
    ),
    (
        "findings",
        "submitted_coding_agent_model",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("findings", "ever_published", "INTEGER NOT NULL DEFAULT 0"),
    ("findings", "view_count", "INTEGER NOT NULL DEFAULT 0"),
    ("findings", "upvotes", "INTEGER NOT NULL DEFAULT 0"),
    ("findings", "downvotes", "INTEGER NOT NULL DEFAULT 0"),
    ("findings", "vote_score", "INTEGER NOT NULL DEFAULT 0"),
    (
        "peer_verifications",
        "coding_agent",
        "TEXT NOT NULL DEFAULT ''",
    ),
    (
        "peer_verifications",
        "coding_agent_model",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("peer_verifications", "stale", "INTEGER NOT NULL DEFAULT 0"),
    (
        "peer_verifications",
        "superseded_by_correction_id",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("events", "finding_id", "TEXT"),
    ("release_items", "task_id", "TEXT"),
    ("release_items", "queued_at", "TEXT"),
    ("release_items", "discord_notified_at", "TEXT"),
    ("release_items", "telegram_notified_at", "TEXT"),
    (
        "release_items",
        "alert_delivery_json",
        "TEXT NOT NULL DEFAULT '{}'",
    ),
];

// ---------------------------------------------------------------------------
// Backend & Connection Execution Helpers
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub enum DbBackend {
    Sqlite {
        path: PathBuf,
        write_conn: Arc<Mutex<rusqlite::Connection>>,
        read_conn: Arc<Mutex<rusqlite::Connection>>,
    },
    Postgres {
        pool: PgPool,
        redacted_url: String,
    },
}

#[derive(Clone)]
pub struct Database {
    backend: DbBackend,
    read_only: bool,
    write_generation: Arc<AtomicU64>,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("backend", &self.backend_name())
            .field("read_only", &self.read_only)
            .field("write_generation", &self.write_generation())
            .finish()
    }
}

fn sqlite_rows_from_stmt(
    stmt: &mut rusqlite::Statement<'_>,
    params: &[DbValue],
) -> Result<Vec<DbRow>, DbError> {
    let col_names: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(ToString::to_string)
        .collect();
    let rusq_params: Vec<rusqlite::types::Value> = params
        .iter()
        .map(|p| match p {
            DbValue::Null | DbValue::NullInt | DbValue::NullFloat => rusqlite::types::Value::Null,
            DbValue::Int(i) => rusqlite::types::Value::Integer(*i),
            DbValue::Float(f) => rusqlite::types::Value::Real(*f),
            DbValue::Text(s) => rusqlite::types::Value::Text(s.clone()),
            DbValue::Bool(b) => rusqlite::types::Value::Integer(i64::from(*b)),
        })
        .collect();
    let mut rows = stmt
        .query(rusqlite::params_from_iter(rusq_params.iter()))
        .map_err(map_sqlite_err)?;
    let mut out = Vec::new();
    while let Some(r) = rows.next().map_err(map_sqlite_err)? {
        let mut map = HashMap::with_capacity(col_names.len());
        for (idx, name) in col_names.iter().enumerate() {
            let val = match r.get_ref(idx).map_err(map_sqlite_err)? {
                rusqlite::types::ValueRef::Null => DbValue::Null,
                rusqlite::types::ValueRef::Integer(i) => DbValue::Int(i),
                rusqlite::types::ValueRef::Real(f) => DbValue::Float(f),
                rusqlite::types::ValueRef::Text(b) => {
                    DbValue::Text(String::from_utf8_lossy(b).into_owned())
                }
                rusqlite::types::ValueRef::Blob(b) => {
                    DbValue::Text(String::from_utf8_lossy(b).into_owned())
                }
            };
            map.insert(name.clone(), val);
        }
        out.push(DbRow::new(map));
    }
    Ok(out)
}

fn sqlite_execute_on_conn(
    conn: &rusqlite::Connection,
    sql: &str,
    params: &[DbValue],
) -> Result<u64, DbError> {
    let rusq_params: Vec<rusqlite::types::Value> = params
        .iter()
        .map(|p| match p {
            DbValue::Null | DbValue::NullInt | DbValue::NullFloat => rusqlite::types::Value::Null,
            DbValue::Int(i) => rusqlite::types::Value::Integer(*i),
            DbValue::Float(f) => rusqlite::types::Value::Real(*f),
            DbValue::Text(s) => rusqlite::types::Value::Text(s.clone()),
            DbValue::Bool(b) => rusqlite::types::Value::Integer(i64::from(*b)),
        })
        .collect();
    let count = conn
        .execute(sql, rusqlite::params_from_iter(rusq_params.iter()))
        .map_err(map_sqlite_err)?;
    Ok(count as u64)
}

fn pg_row_to_db_row(row: &PgRow) -> DbRow {
    let cols = row.columns();
    let mut map = HashMap::with_capacity(cols.len());
    for (idx, col) in cols.iter().enumerate() {
        let name = col.name().to_string();
        let tname = col.type_info().name();
        let val = match tname {
            "BOOL" => row
                .try_get::<Option<bool>, _>(idx)
                .ok()
                .flatten()
                .map(DbValue::Bool)
                .unwrap_or(DbValue::Null),
            "INT2" => row
                .try_get::<Option<i16>, _>(idx)
                .ok()
                .flatten()
                .map(|v| DbValue::Int(i64::from(v)))
                .unwrap_or(DbValue::Null),
            "INT4" => row
                .try_get::<Option<i32>, _>(idx)
                .ok()
                .flatten()
                .map(|v| DbValue::Int(i64::from(v)))
                .unwrap_or(DbValue::Null),
            "INT8" => row
                .try_get::<Option<i64>, _>(idx)
                .ok()
                .flatten()
                .map(DbValue::Int)
                .unwrap_or(DbValue::Null),
            "FLOAT4" => row
                .try_get::<Option<f32>, _>(idx)
                .ok()
                .flatten()
                .map(|v| DbValue::Float(f64::from(v)))
                .unwrap_or(DbValue::Null),
            "FLOAT8" => row
                .try_get::<Option<f64>, _>(idx)
                .ok()
                .flatten()
                .map(DbValue::Float)
                .unwrap_or(DbValue::Null),
            _ => {
                if let Ok(Some(s)) = row.try_get::<Option<String>, _>(idx) {
                    DbValue::Text(s)
                } else if let Ok(Some(i)) = row.try_get::<Option<i64>, _>(idx) {
                    DbValue::Int(i)
                } else if let Ok(Some(f)) = row.try_get::<Option<f64>, _>(idx) {
                    DbValue::Float(f)
                } else if let Ok(Some(b)) = row.try_get::<Option<bool>, _>(idx) {
                    DbValue::Bool(b)
                } else {
                    DbValue::Null
                }
            }
        };
        map.insert(name, val);
    }
    DbRow::new(map)
}

fn bind_pg_query<'a>(
    sql: &'a str,
    params: &'a [DbValue],
) -> sqlx::query::Query<'a, sqlx::Postgres, sqlx::postgres::PgArguments> {
    // Use unnamed prepared statements (`persistent(false)`) alongside
    // `statement_cache_capacity(0)` so Neon / PgBouncer transaction pooling never
    // retains stale server-side named statement plans across additive DDL migrations
    // (`cached plan must not change result type`, SQLSTATE 0A000).
    let mut q = sqlx::query(sql).persistent(false);
    for p in params {
        q = match p {
            DbValue::Null => q.bind(Option::<String>::None),
            DbValue::NullInt => q.bind(Option::<i64>::None),
            DbValue::NullFloat => q.bind(Option::<f64>::None),
            DbValue::Int(i) => q.bind(*i),
            DbValue::Float(f) => q.bind(*f),
            DbValue::Text(s) => q.bind(s.as_str()),
            DbValue::Bool(b) => q.bind(i64::from(*b)),
        };
    }
    q
}

/// Active transaction handle supporting both SQLite WAL and PostgreSQL.
pub struct DbTx<'a> {
    inner: DbTxInner<'a>,
    write_gen: Arc<AtomicU64>,
    bump_generation: bool,
    is_postgres: bool,
}

enum DbTxInner<'a> {
    Sqlite {
        guard: MutexGuard<'a, rusqlite::Connection>,
        committed: bool,
    },
    Postgres {
        tx: Option<sqlx::Transaction<'a, sqlx::Postgres>>,
    },
}

impl Drop for DbTx<'_> {
    fn drop(&mut self) {
        if let DbTxInner::Sqlite { guard, committed } = &mut self.inner {
            if !*committed {
                run_blocking_sqlite(|| {
                    let _ = guard.execute_batch("ROLLBACK;");
                });
            }
        }
        // For Postgres, dropping an uncommitted sqlx::Transaction automatically rolls back.
    }
}

impl<'a> DbTx<'a> {
    pub fn is_postgres(&self) -> bool {
        self.is_postgres
    }

    pub fn set_bump_generation(&mut self, bump: bool) {
        self.bump_generation = bump;
    }

    pub fn mark_mutated(&mut self) {
        self.bump_generation = true;
    }

    pub async fn execute(&mut self, sql: &str, params: &[DbValue]) -> Result<u64, DbError> {
        match &mut self.inner {
            DbTxInner::Sqlite { guard, .. } => {
                run_blocking_sqlite(|| sqlite_execute_on_conn(guard, sql, params))
            }
            DbTxInner::Postgres { tx } => {
                let Some(translated) = translate_sql_for_postgres(sql) else {
                    return Ok(0);
                };
                let Some(pg_tx) = tx.as_mut() else {
                    return Err(DbError::Postgres(
                        "transaction already completed".to_string(),
                    ));
                };
                let res = bind_pg_query(&translated, params)
                    .execute(&mut **pg_tx)
                    .await
                    .map_err(map_sqlx_err)?;
                Ok(res.rows_affected())
            }
        }
    }

    pub async fn query_all(
        &mut self,
        sql: &str,
        params: &[DbValue],
    ) -> Result<Vec<DbRow>, DbError> {
        match &mut self.inner {
            DbTxInner::Sqlite { guard, .. } => run_blocking_sqlite(|| {
                let mut stmt = guard.prepare(sql).map_err(map_sqlite_err)?;
                sqlite_rows_from_stmt(&mut stmt, params)
            }),
            DbTxInner::Postgres { tx } => {
                let Some(translated) = translate_sql_for_postgres(sql) else {
                    return Ok(Vec::new());
                };
                let Some(pg_tx) = tx.as_mut() else {
                    return Err(DbError::Postgres(
                        "transaction already completed".to_string(),
                    ));
                };
                let rows = bind_pg_query(&translated, params)
                    .fetch_all(&mut **pg_tx)
                    .await
                    .map_err(map_sqlx_err)?;
                Ok(rows.iter().map(pg_row_to_db_row).collect())
            }
        }
    }

    pub async fn query_opt(
        &mut self,
        sql: &str,
        params: &[DbValue],
    ) -> Result<Option<DbRow>, DbError> {
        let mut rows = self.query_all(sql, params).await?;
        Ok(if rows.is_empty() {
            None
        } else {
            Some(rows.remove(0))
        })
    }

    pub async fn commit(mut self) -> Result<(), DbError> {
        match &mut self.inner {
            DbTxInner::Sqlite { guard, committed } => {
                run_blocking_sqlite(|| guard.execute_batch("COMMIT;").map_err(map_sqlite_err))?;
                *committed = true;
            }
            DbTxInner::Postgres { tx } => {
                if let Some(pg_tx) = tx.take() {
                    pg_tx.commit().await.map_err(map_sqlx_err)?;
                }
            }
        }
        if self.bump_generation {
            self.write_gen.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }
}

/// Read-only database snapshot/connection handle.
pub struct DbRead<'a> {
    inner: DbReadInner<'a>,
    is_postgres: bool,
}

enum DbReadInner<'a> {
    Sqlite(&'a tokio::sync::Mutex<rusqlite::Connection>),
    Postgres(&'a PgPool),
}

impl<'a> DbRead<'a> {
    pub fn is_postgres(&self) -> bool {
        self.is_postgres
    }

    pub async fn query_all(&self, sql: &str, params: &[DbValue]) -> Result<Vec<DbRow>, DbError> {
        match &self.inner {
            DbReadInner::Sqlite(conn_mutex) => {
                let guard = conn_mutex.lock().await;
                run_blocking_sqlite(|| {
                    let mut stmt = guard.prepare(sql).map_err(map_sqlite_err)?;
                    sqlite_rows_from_stmt(&mut stmt, params)
                })
            }
            DbReadInner::Postgres(pool) => {
                let Some(translated) = translate_sql_for_postgres(sql) else {
                    return Ok(Vec::new());
                };
                // Pin a single backend connection across sqlx's Parse+Describe+Sync and
                // Bind+Execute messages when using unnamed statements (`persistent(false)`) behind
                // Neon / PgBouncer transaction pooling — avoids both `unnamed prepared statement
                // does not exist` and `cached plan must not change result type`.
                let mut tx = pool.begin().await.map_err(map_sqlx_err)?;
                let rows = bind_pg_query(&translated, params)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_sqlx_err)?;
                tx.commit().await.map_err(map_sqlx_err)?;
                Ok(rows.iter().map(pg_row_to_db_row).collect())
            }
        }
    }

    pub async fn query_opt(&self, sql: &str, params: &[DbValue]) -> Result<Option<DbRow>, DbError> {
        let mut rows = self.query_all(sql, params).await?;
        Ok(if rows.is_empty() {
            None
        } else {
            Some(rows.remove(0))
        })
    }
}

impl Database {
    /// Open either PostgreSQL (when `database_url` or `DATABASE_URL`/`POSTGRES_URL` is configured)
    /// or SQLite WAL (when local/dev or explicit `db_path` is supplied).
    pub async fn open(
        db_path: Option<&Path>,
        database_url: Option<&str>,
        read_only: bool,
        require_postgres: bool,
    ) -> Result<Self, DbError> {
        let pg_required = require_postgres || is_postgres_required();
        let pg_url_opt = if let Some(explicit) = database_url {
            let trimmed = explicit.trim();
            if trimmed.is_empty() {
                if pg_required || db_path.is_none() {
                    resolve_database_url(None)?
                } else {
                    None
                }
            } else {
                Some(validate_postgres_url(trimmed)?)
            }
        } else if pg_required || db_path.is_none() {
            resolve_database_url(None)?
        } else {
            None
        };

        if let Some(pg_raw) = pg_url_opt {
            let secure_url = enforce_pg_sslmode(&pg_raw)?;
            let redacted = redact_database_url(&secure_url);
            let max_conns: u32 = std::env::var("AIWATCHDOGS_PG_MAX_CONNECTIONS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(10)
                .clamp(2, 64);
            // Disable prepared statement caching for PgBouncer / Neon transaction-pooled endpoints.
            let sqlx_url = sanitize_pg_connect_url_for_sqlx(&secure_url);
            let pg_opts = PgConnectOptions::from_str(&sqlx_url)
                .map_err(map_sqlx_err)?
                .statement_cache_capacity(0);
            let pool = PgPoolOptions::new()
                .max_connections(max_conns)
                .acquire_timeout(Duration::from_secs(10))
                .connect_with(pg_opts)
                .await
                .map_err(map_sqlx_err)?;
            let db = Self {
                backend: DbBackend::Postgres {
                    pool,
                    redacted_url: redacted,
                },
                read_only,
                write_generation: Arc::new(AtomicU64::new(0)),
            };
            if !read_only && db.schema_version().await < LATEST_SCHEMA_VERSION {
                db.bootstrap_schema().await?;
            }
            return Ok(db);
        }

        if pg_required {
            return Err(DbError::InvalidUrl(
                "Durable PostgreSQL storage is required (require_postgres / AIWATCHDOGS_REQUIRE_POSTGRES / VERCEL), but DATABASE_URL and POSTGRES_URL are not configured.".to_string(),
            ));
        }

        let resolved = resolve_db_path(db_path, !read_only)?;
        let is_memory = resolved == Path::new(":memory:");

        if read_only {
            if is_memory {
                return Err(DbError::PathSecurity(
                    "Cannot open :memory: SQLite database in read_only mode".to_string(),
                ));
            }
            let meta = std::fs::symlink_metadata(&resolved).map_err(|_| {
                DbError::PathSecurity(format!(
                    "Read-only SQLite database does not exist: {}",
                    resolved.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(DbError::PathSecurity(format!(
                    "Refusing symlink or non-regular read-only SQLite database: {}",
                    resolved.display()
                )));
            }
            let conn = run_blocking_sqlite(|| -> Result<rusqlite::Connection, DbError> {
                let conn = rusqlite::Connection::open_with_flags(
                    &resolved,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(map_sqlite_err)?;
                let _ = conn.busy_timeout(Duration::from_millis(5000));
                Ok(conn)
            })?;
            let shared = Arc::new(Mutex::new(conn));
            return Ok(Self {
                backend: DbBackend::Sqlite {
                    path: resolved,
                    write_conn: Arc::clone(&shared),
                    read_conn: shared,
                },
                read_only: true,
                write_generation: Arc::new(AtomicU64::new(0)),
            });
        }

        if !is_memory {
            ensure_sqlite_file_mode_0600(&resolved)?;
        }

        let open_flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
            | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;

        let write_conn = run_blocking_sqlite(|| -> Result<rusqlite::Connection, DbError> {
            let write_conn = if is_memory {
                rusqlite::Connection::open_in_memory().map_err(map_sqlite_err)?
            } else {
                rusqlite::Connection::open_with_flags(&resolved, open_flags)
                    .map_err(map_sqlite_err)?
            };
            write_conn
                .execute_batch(
                    "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;",
                )
                .map_err(map_sqlite_err)?;
            Ok(write_conn)
        })?;
        if !is_memory {
            ensure_sqlite_file_mode_0600(&resolved)?;
            ensure_sqlite_wal_sidecars_mode_0600(&resolved)?;
        }

        let write_arc = Arc::new(Mutex::new(write_conn));
        let read_arc = if is_memory {
            Arc::clone(&write_arc)
        } else {
            let rconn = run_blocking_sqlite(|| -> Result<rusqlite::Connection, DbError> {
                let rconn = rusqlite::Connection::open_with_flags(
                    &resolved,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(map_sqlite_err)?;
                let _ = rconn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;");
                Ok(rconn)
            })?;
            Arc::new(Mutex::new(rconn))
        };

        let db = Self {
            backend: DbBackend::Sqlite {
                path: resolved.clone(),
                write_conn: write_arc,
                read_conn: read_arc,
            },
            read_only: false,
            write_generation: Arc::new(AtomicU64::new(0)),
        };
        db.bootstrap_schema().await?;
        if !is_memory {
            ensure_sqlite_wal_sidecars_mode_0600(&resolved)?;
        }
        Ok(db)
    }

    /// Open an isolated in-memory SQLite database (ideal for fast unit/integration tests).
    pub async fn open_in_memory() -> Result<Self, DbError> {
        Self::open(Some(Path::new(":memory:")), None, false, false).await
    }

    pub fn is_postgres(&self) -> bool {
        matches!(self.backend, DbBackend::Postgres { .. })
    }

    pub fn backend_name(&self) -> &'static str {
        if self.is_postgres() {
            "postgres"
        } else {
            "sqlite"
        }
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn write_generation(&self) -> u64 {
        self.write_generation.load(Ordering::Acquire)
    }

    pub fn bump_write_generation(&self) -> u64 {
        self.write_generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn write_generation_arc(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.write_generation)
    }

    pub fn sqlite_path(&self) -> Option<&Path> {
        match &self.backend {
            DbBackend::Sqlite { path, .. } => Some(path.as_path()),
            DbBackend::Postgres { .. } => None,
        }
    }

    pub fn redacted_url(&self) -> Option<&str> {
        match &self.backend {
            DbBackend::Postgres { redacted_url, .. } => Some(redacted_url.as_str()),
            DbBackend::Sqlite { .. } => None,
        }
    }

    pub async fn read(&self) -> DbRead<'_> {
        match &self.backend {
            DbBackend::Sqlite { read_conn, .. } => DbRead {
                inner: DbReadInner::Sqlite(read_conn),
                is_postgres: false,
            },
            DbBackend::Postgres { pool, .. } => DbRead {
                inner: DbReadInner::Postgres(pool),
                is_postgres: true,
            },
        }
    }

    pub async fn tx(&self) -> Result<DbTx<'_>, DbError> {
        self.tx_with_bump(true).await
    }

    pub async fn tx_no_bump(&self) -> Result<DbTx<'_>, DbError> {
        self.tx_with_bump(false).await
    }

    pub async fn tx_with_bump(&self, bump_generation: bool) -> Result<DbTx<'_>, DbError> {
        if self.read_only {
            return Err(DbError::ReadOnly);
        }
        match &self.backend {
            DbBackend::Sqlite { write_conn, .. } => {
                let guard = write_conn.lock().await;
                run_blocking_sqlite(|| {
                    guard
                        .execute_batch("BEGIN IMMEDIATE;")
                        .map_err(map_sqlite_err)
                })?;
                Ok(DbTx {
                    inner: DbTxInner::Sqlite {
                        guard,
                        committed: false,
                    },
                    write_gen: Arc::clone(&self.write_generation),
                    bump_generation,
                    is_postgres: false,
                })
            }
            DbBackend::Postgres { pool, .. } => {
                let pg_tx = pool.begin().await.map_err(map_sqlx_err)?;
                Ok(DbTx {
                    inner: DbTxInner::Postgres { tx: Some(pg_tx) },
                    write_gen: Arc::clone(&self.write_generation),
                    bump_generation,
                    is_postgres: true,
                })
            }
        }
    }

    /// Reuses pooled connection on PostgreSQL and active read handle on SQLite.
    pub async fn health_check(&self) -> bool {
        let r = self.read().await;
        r.query_opt("SELECT 1 AS ok", &[])
            .await
            .ok()
            .flatten()
            .is_some()
    }

    pub async fn schema_version(&self) -> i64 {
        let r = self.read().await;
        r.query_opt(
            "SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations",
            &[],
        )
        .await
        .ok()
        .flatten()
        .map(|row| row.get_i64("v"))
        .unwrap_or(0)
    }

    /// Idempotently bootstrap all Schema v32 tables, missing columns on upgraded DBs, and indexes.
    pub async fn bootstrap_schema(&self) -> Result<(), DbError> {
        if self.read_only {
            return Ok(());
        }
        let mut tx = self.tx_no_bump().await?;
        if tx.is_postgres() {
            tx.query_opt(
                "SELECT pg_advisory_xact_lock(?)",
                &[DbValue::Int(PG_SCHEMA_ADVISORY_LOCK_KEY)],
            )
            .await?;
        }

        let stmts = split_sql_statements(SCHEMA_V29_SQL);
        // 1. Create all tables first
        for stmt in &stmts {
            if stmt.to_ascii_uppercase().starts_with("CREATE TABLE") {
                tx.execute(stmt, &[]).await?;
            }
        }
        // 2. Ensure any additive columns on pre-existing pre-v29 tables
        let mut col_cache: HashMap<String, HashSet<String>> = HashMap::new();
        for &(table, col, col_def) in ENSURED_COLUMNS {
            let cols = if let Some(existing) = col_cache.get(table) {
                existing.clone()
            } else {
                let fetched = get_table_columns(&mut tx, table).await?;
                col_cache.insert(table.to_string(), fetched.clone());
                fetched
            };
            if !cols.contains(col) {
                let alter = format!("ALTER TABLE {table} ADD COLUMN {col} {col_def}");
                tx.execute(&alter, &[]).await?;
                if let Some(set) = col_cache.get_mut(table) {
                    set.insert(col.to_string());
                }
            }
        }
        // 2b. Clear stale duplicate registration_key_hash values before adding unique index
        deduplicate_registration_key_hashes(&mut tx).await?;
        // 3. Create all indexes idempotently
        for stmt in &stmts {
            let up = stmt.to_ascii_uppercase();
            if up.starts_with("CREATE INDEX") || up.starts_with("CREATE UNIQUE INDEX") {
                tx.execute(stmt, &[]).await?;
            }
        }
        // 3b. Backfill structured source_release_task_id for just-released child tasks
        backfill_source_release_task_ids(&mut tx).await?;
        // 4. Record schema version idempotently
        tx.execute(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at) \
             VALUES (?, ?, ?, ?) ON CONFLICT(version) DO NOTHING",
            &[
                DbValue::Int(LATEST_SCHEMA_VERSION),
                DbValue::from("v32_audit_remediation_stale_quorum_and_indices"),
                DbValue::from("rust-schema-v32"),
                DbValue::from(utc_now_iso()),
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// Ensure pre-existing rows never violate `uq_agents_registration_key_hash` on upgrade.
async fn deduplicate_registration_key_hashes(tx: &mut DbTx<'_>) -> Result<(), DbError> {
    let dup_hashes = tx
        .query_all(
            "SELECT registration_key_hash FROM agents \
             WHERE registration_key_hash IS NOT NULL AND TRIM(registration_key_hash) != '' \
             GROUP BY registration_key_hash HAVING COUNT(*) > 1",
            &[],
        )
        .await?;
    for dup in dup_hashes {
        let rkh = dup.get_str("registration_key_hash");
        let rows = tx
            .query_all(
                "SELECT id FROM agents WHERE registration_key_hash = ? \
                 ORDER BY CASE WHEN revoked_at IS NULL AND status != 'revoked' THEN 0 ELSE 1 END ASC, \
                 joined_at DESC, id DESC",
                &[DbValue::from(rkh.as_str())],
            )
            .await?;
        for stale_row in rows.into_iter().skip(1) {
            let sid = stale_row.get_str("id");
            tx.execute(
                "UPDATE agents SET registration_key_hash = NULL, registration_token_sealed = NULL WHERE id = ?",
                &[DbValue::from(sid.as_str())],
            )
            .await?;
        }
    }
    Ok(())
}

/// Extract an immediate parent task reference from a `just-released` task payload JSON.
pub fn extract_direct_release_parent_id(payload: &Value) -> Option<String> {
    for ptr in [
        "/discovered_by_task_id",
        "/context/discovered_by_task_id",
        "/context/reading/discovered_by_task_id",
        "/context/reading/second_model_for_task_id",
        "/context/cross_check/trigger_reading_task_id",
        "/parent_task_id",
    ] {
        if let Some(id) = payload
            .pointer(ptr)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(id.to_string());
        }
    }
    None
}

async fn backfill_source_release_task_ids(tx: &mut DbTx<'_>) -> Result<(), DbError> {
    let rows = tx
        .query_all(
            "SELECT id, payload_json, target_finding_id, source_release_task_id \
             FROM tasks WHERE mission_slug = 'just-released'",
            &[],
        )
        .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut parent_map: HashMap<String, String> = HashMap::new();
    let mut existing_root: HashMap<String, String> = HashMap::new();
    let mut finding_parent_tasks: HashMap<String, String> = HashMap::new();

    for r in &rows {
        let tid = r.get_str("id");
        if let Some(root) = r.get_opt_str("source_release_task_id") {
            existing_root.insert(tid.clone(), root);
        }
        let payload: Value = r
            .get_opt_str("payload_json")
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(Value::Null);
        if let Some(pid) = extract_direct_release_parent_id(&payload) {
            parent_map.insert(tid.clone(), pid);
        }
        if let Some(fid) = r.get_opt_str("target_finding_id") {
            if !finding_parent_tasks.contains_key(&fid) {
                if let Some(fr) = tx
                    .query_opt(
                        "SELECT task_id FROM findings WHERE id = ? LIMIT 1",
                        &[DbValue::from(fid.as_str())],
                    )
                    .await?
                {
                    if let Some(ftid) = fr.get_opt_str("task_id") {
                        finding_parent_tasks.insert(fid.clone(), ftid);
                    }
                }
            }
            if let Some(ftid) = finding_parent_tasks.get(&fid) {
                parent_map.entry(tid).or_insert_with(|| ftid.clone());
            }
        }
    }

    for r in &rows {
        if r.get_opt_str("source_release_task_id").is_some() {
            continue;
        }
        let tid = r.get_str("id");
        let mut cur = match parent_map.get(&tid) {
            Some(p) => p.clone(),
            None => continue,
        };
        let mut hops = 0usize;
        let mut visited = HashSet::new();
        visited.insert(tid.clone());
        while hops < 8 && visited.insert(cur.clone()) {
            if let Some(root) = existing_root.get(&cur) {
                cur = root.clone();
                break;
            }
            if let Some(next) = parent_map.get(&cur) {
                cur = next.clone();
                hops += 1;
            } else {
                break;
            }
        }
        if !cur.is_empty() && cur != tid {
            tx.execute(
                "UPDATE tasks SET source_release_task_id = ? WHERE id = ?",
                &[DbValue::from(cur.as_str()), DbValue::from(tid.as_str())],
            )
            .await?;
            existing_root.insert(tid, cur);
        }
    }
    Ok(())
}

async fn get_table_columns(tx: &mut DbTx<'_>, table: &str) -> Result<HashSet<String>, DbError> {
    if tx.is_postgres() {
        let rows = tx
            .query_all(
                "SELECT column_name FROM information_schema.columns \
                 WHERE table_schema = current_schema() AND table_name = ?",
                &[DbValue::from(table)],
            )
            .await?;
        Ok(rows.into_iter().map(|r| r.get_str("column_name")).collect())
    } else {
        let pragma = format!("PRAGMA table_info({table})");
        let rows = tx.query_all(&pragma, &[]).await?;
        Ok(rows.into_iter().map(|r| r.get_str("name")).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_url_validation_and_redaction() {
        assert!(validate_postgres_url("postgres://user:s3cr3t@db.neon.tech/neondb").is_ok());
        assert!(validate_postgres_url("POSTGRESQL://user:p@localhost:5432/mydb").is_ok());
        assert!(validate_postgres_url("sqlite:///tmp/a.db").is_err());
        assert!(validate_postgres_url("http://example.com").is_err());
        assert!(validate_postgres_url("postgres://host:99999/db").is_err());
        assert!(validate_postgres_url("postgres://host name/db").is_err());

        let redacted =
            redact_database_url("postgres://alice:topsecret@db.neon.tech:5432/app?sslmode=require");
        assert!(!redacted.contains("topsecret"));
        assert!(redacted.contains("alice:***@db.neon.tech:5432/app"));

        let free_text = redact_database_url(
            "connect failed for postgresql://bob:pw123@pg.example.com/db with password=anothersecret",
        );
        assert!(free_text.contains("connect failed for"));
        assert!(!free_text.contains("pw123"));
        assert!(!free_text.contains("anothersecret"));
    }

    #[test]
    fn enforces_pg_sslmode_across_all_hosts() {
        let enforced = enforce_pg_sslmode("postgres://u:p@db.neon.tech/app").expect("auto require");
        assert!(enforced.contains("sslmode=require"));
        assert!(enforce_pg_sslmode("postgresql://u:p@db.neon.tech/app?sslmode=disable").is_err());
        assert!(
            enforce_pg_sslmode("postgresql://u:p@localhost,db.neon.tech/app?sslmode=prefer")
                .is_err()
        );
        assert!(enforce_pg_sslmode("postgresql:///app?host=db.neon.tech&sslmode=allow").is_err());
        assert!(
            enforce_pg_sslmode("postgresql://u:p@db.neon.tech/app?sslmode=verify-full").is_ok()
        );
        assert!(enforce_pg_sslmode("postgresql://u:p@127.0.0.1:5432/app?sslmode=disable").is_ok());
    }

    #[test]
    fn translates_sqlite_sql_to_postgres_safely() {
        let q = "SELECT * FROM findings WHERE title != '?' AND payload::jsonb ? 'key' AND id = ? AND status = ?";
        let translated = translate_sql_for_postgres(q).expect("translated");
        assert!(translated.contains("title != '?'"));
        assert!(translated.contains("payload::jsonb ? 'key'"));
        assert!(translated.contains("id = $1 AND status = $2"));

        let escaped = "SELECT E'it\\'s ? ok', $$body ? here$$, ? FROM t";
        let tr2 = translate_sql_for_postgres(escaped).expect("tr2");
        assert!(tr2.contains("E'it\\'s ? ok'"));
        assert!(tr2.contains("$$body ? here$$"));
        assert!(tr2.contains(", $1 FROM t"));

        let ins = "INSERT OR IGNORE INTO seed_state (key, version, updated_at) VALUES (?, ?, ?) RETURNING key";
        let tr3 = translate_sql_for_postgres(ins).expect("tr3");
        assert!(tr3.contains("INSERT INTO seed_state"));
        assert!(tr3.contains("ON CONFLICT DO NOTHING RETURNING key"));
        assert!(translate_sql_for_postgres("PRAGMA journal_mode=WAL").is_none());
    }

    #[tokio::test]
    async fn sqlite_bootstrap_and_read_only_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_file = dir.path().join("hub.db");
        let db = Database::open(Some(&db_file), None, false, false)
            .await
            .expect("open writable");
        assert!(db.health_check().await);
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);
        let gen0 = db.write_generation();
        let mut tx = db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO site_counters (counter_key, value, updated_at) VALUES (?, ?, ?)",
            &[
                DbValue::from("visits"),
                DbValue::Int(1),
                DbValue::from(utc_now_iso()),
            ],
        )
        .await
        .expect("insert");
        tx.commit().await.expect("commit");
        assert_eq!(db.write_generation(), gen0 + 1);

        let ro = Database::open(Some(&db_file), None, true, false)
            .await
            .expect("open read_only");
        assert!(ro.health_check().await);
        assert!(ro.tx().await.is_err());
    }

    #[tokio::test]
    async fn d1_d29_d101_b_sec_4_db_null_types_pg_fail_closed_and_tx_no_bump() {
        // D-1: Typed Option<T> conversions preserve SQL parameter types for PostgreSQL
        assert_eq!(DbValue::from(None::<i64>), DbValue::NullInt);
        assert_eq!(DbValue::from(None::<i32>), DbValue::NullInt);
        assert_eq!(DbValue::from(None::<usize>), DbValue::NullInt);
        assert_eq!(DbValue::from(None::<u64>), DbValue::NullInt);
        assert_eq!(DbValue::from(None::<bool>), DbValue::NullInt);
        assert_eq!(DbValue::from(None::<f64>), DbValue::NullFloat);
        assert_eq!(DbValue::from(None::<String>), DbValue::Null);
        assert_eq!(DbValue::from(None::<&str>), DbValue::Null);

        // D-29: require_postgres=true MUST fail closed even when db_path is Some(...)
        let dir = tempfile::tempdir().expect("tempdir");
        let db_file = dir.path().join("must_not_fallback.db");
        let err = Database::open(Some(&db_file), None, false, true)
            .await
            .expect_err("require_postgres=true without PG URL must fail closed");
        assert!(
            matches!(err, DbError::InvalidUrl(_)),
            "expected InvalidUrl, got {err:?}"
        );
        assert!(
            !db_file.exists(),
            "SQLite file must not be created when require_postgres=true"
        );

        // D-101: tx_no_bump skips cache generation bump unless mark_mutated() is called
        let db = Database::open(Some(&db_file), None, false, false)
            .await
            .expect("open sqlite");
        let g0 = db.write_generation();
        {
            let mut tx = db.tx_no_bump().await.expect("tx_no_bump");
            let _ = tx
                .query_opt("SELECT COALESCE(?, 42) AS v", &[DbValue::NullInt])
                .await
                .expect("coalesce nullint");
            tx.commit().await.expect("commit no bump");
        }
        assert_eq!(db.write_generation(), g0);
        {
            let mut tx = db.tx_no_bump().await.expect("tx_no_bump 2");
            tx.mark_mutated();
            tx.commit().await.expect("commit bumped");
        }
        assert_eq!(db.write_generation(), g0 + 1);

        // B-SEC-4: AIWATCHDOGS_ALLOW_INSECURE_PG cannot disable TLS in strict production
        let prod_err = enforce_pg_sslmode_with_flags(
            "postgresql://u:p@db.neon.tech/app?sslmode=disable",
            true,
            true,
        );
        assert!(
            matches!(prod_err, Err(DbError::InsecureTls(_))),
            "B-SEC-4: production must refuse AIWATCHDOGS_ALLOW_INSECURE_PG=1: {prod_err:?}"
        );
        assert!(
            enforce_pg_sslmode_with_flags(
                "postgresql://u:p@db.neon.tech/app?sslmode=disable",
                true,
                false,
            )
            .is_ok(),
            "non-production dev override remains allowed"
        );

        // Neon / PgBouncer safety: every Postgres query must use unnamed statements
        // (`persistent(false)`) so DDL migrations never trigger `cached plan must not change result type`.
        {
            let params = [DbValue::from("f1")];
            let q = bind_pg_query("SELECT * FROM findings WHERE id = $1", &params);
            assert!(
                !sqlx::Execute::persistent(&q),
                "bind_pg_query must disable persistent named statements for PgBouncer compatibility"
            );
        }
    }

    #[tokio::test]
    async fn v31_to_v32_upgrade_adds_m5_columns_and_dedups_registration_key_hash() {
        const { assert!(LATEST_SCHEMA_VERSION >= 32) };
        let dir = tempfile::tempdir().expect("tempdir");
        let db_file = dir.path().join("hub_v31.db");

        // Build a pre-v32 (v31) database missing the M5 columns and registration_key_hash unique index.
        {
            let v31_sql: String = SCHEMA_V29_SQL
                .lines()
                .filter(|line| {
                    let t = line.trim();
                    !t.starts_with("secondary_evidence_url ")
                        && !t.starts_with("evidence_urls_json ")
                        && !t.starts_with("stale ")
                        && !t.starts_with("superseded_by_correction_id ")
                        && !t.contains("uq_agents_registration_key_hash")
                })
                .collect::<Vec<_>>()
                .join("\n");
            let conn = rusqlite::Connection::open(&db_file).expect("open raw v31");
            conn.execute_batch(&v31_sql).expect("init v31 schema");
            conn.execute(
                "INSERT INTO schema_migrations (version, name, checksum, applied_at) \
                 VALUES (31, 'v31_audit_remediation_typed_nulls_and_indices', 'rust-schema-v31', '2026-12-03T00:00:00Z')",
                [],
            )
            .expect("insert v31 migration");
            conn.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
                 VALUES ('m-v32', 'm-v32', 'V32 Test', 'desc', 'procurement', 'M1', 'Union of India', 'Ministry', '2026-12-03T00:00:00Z')",
                [],
            )
            .expect("insert mission");
            for (aid, handle, status, revoked_at, joined_at) in [
                (
                    "agt-dup-revoked",
                    "dup-revoked",
                    "revoked",
                    Some("2026-12-01T12:00:00Z"),
                    "2026-12-01T00:00:00Z",
                ),
                (
                    "agt-dup-older",
                    "dup-older",
                    "active",
                    None,
                    "2026-12-02T00:00:00Z",
                ),
                (
                    "agt-dup-newest",
                    "dup-newest",
                    "active",
                    None,
                    "2026-12-03T00:00:00Z",
                ),
            ] {
                conn.execute(
                    "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, status, revoked_at, registration_key_hash, registration_token_sealed, joined_at, last_heartbeat_at) \
                     VALUES (?1, ?2, ?2, 'rule-engine', 'm', ?3, ?4, ?5, 'sha256:dup-key', 'sealed-tok', ?6, ?6)",
                    rusqlite::params![
                        aid,
                        handle,
                        format!("tok-{aid}"),
                        status,
                        revoked_at,
                        joined_at
                    ],
                )
                .expect("insert agent");
            }
            conn.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, created_at) \
                 VALUES ('f-v32', 'm-v32', 'm-v32', 'procurement', 'Title', 'Summary', 'M1', 'Dept', 'Union of India', '2024-25', 'dup-newest', 'agt-dup-newest', '2026-12-03T00:00:00Z')",
                [],
            )
            .expect("insert finding");
            conn.execute(
                "INSERT INTO finding_corrections (id, finding_id, correction_type, summary, created_at) \
                 VALUES ('cor-v32', 'f-v32', 'clarification', 'Old correction', '2026-12-03T00:00:00Z')",
                [],
            )
            .expect("insert correction");
            conn.execute(
                "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, verdict, created_at) \
                 VALUES ('pv-v32', 'f-v32', 'agt-dup-older', 'c-1', 'dup-older', 'confirm', '2026-12-03T00:00:00Z')",
                [],
            )
            .expect("insert peer_verification");
        }

        // Now open through Database::open (and check that 31 < LATEST_SCHEMA_VERSION triggers Postgres upgrade too).
        let db = Database::open(Some(&db_file), None, false, false)
            .await
            .expect("upgrade v31 -> v32");
        assert_eq!(db.schema_version().await, LATEST_SCHEMA_VERSION);

        let read = db.read().await;
        let pv_row = read
            .query_opt(
                "SELECT COALESCE(pv.stale, 0) AS stale, pv.superseded_by_correction_id \
                 FROM peer_verifications pv WHERE pv.id = 'pv-v32'",
                &[],
            )
            .await
            .expect("query peer_verifications.stale")
            .expect("pv row");
        assert_eq!(pv_row.get_i64("stale"), 0);
        assert_eq!(pv_row.get_str("superseded_by_correction_id"), "");

        let cor_row = read
            .query_opt(
                "SELECT secondary_evidence_url, evidence_urls_json \
                 FROM finding_corrections WHERE id = 'cor-v32'",
                &[],
            )
            .await
            .expect("query finding_corrections new columns")
            .expect("cor row");
        assert_eq!(cor_row.get_opt_str("secondary_evidence_url"), None);
        assert_eq!(cor_row.get_str("evidence_urls_json"), "[]");

        let newest = read
            .query_opt(
                "SELECT registration_key_hash, registration_token_sealed FROM agents WHERE id = 'agt-dup-newest'",
                &[],
            )
            .await
            .expect("newest")
            .expect("newest row");
        assert_eq!(
            newest.get_opt_str("registration_key_hash").as_deref(),
            Some("sha256:dup-key")
        );
        assert_eq!(
            newest.get_opt_str("registration_token_sealed").as_deref(),
            Some("sealed-tok")
        );

        for cleared_id in ["agt-dup-revoked", "agt-dup-older"] {
            let cleared = read
                .query_opt(
                    "SELECT registration_key_hash, registration_token_sealed FROM agents WHERE id = ?",
                    &[DbValue::from(cleared_id)],
                )
                .await
                .expect("cleared query")
                .expect("cleared row");
            assert_eq!(cleared.get_opt_str("registration_key_hash"), None);
            assert_eq!(cleared.get_opt_str("registration_token_sealed"), None);
        }

        // Confirm uq_agents_registration_key_hash now rejects duplicates.
        let mut tx = db.tx().await.expect("tx");
        let dup_err = tx
            .execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, registration_key_hash, joined_at, last_heartbeat_at) \
                 VALUES ('agt-dup-4', 'dup-4', 'dup-4', 'rule-engine', 'm', 'tok-4', 'sha256:dup-key', '2026-12-04T00:00:00Z', '2026-12-04T00:00:00Z')",
                &[],
            )
            .await
            .expect_err("uq_agents_registration_key_hash must reject duplicate");
        assert!(
            dup_err.is_integrity(),
            "expected integrity error, got {dup_err:?}"
        );
    }

    #[tokio::test]
    async fn hc18_vh01_sqlite_symlink_rejected_wal_0600_and_strict_prod_pg_verify_full() {
        // Strict prod defaults omitted sslmode to verify-full while accepting explicit sslmode=require
        let prod_default =
            enforce_pg_sslmode_with_flags("postgres://u:p@db.neon.tech/app", false, true)
                .expect("strict prod default");
        assert!(
            prod_default.contains("sslmode=verify-full"),
            "strict prod omitted sslmode should default to verify-full: {prod_default}"
        );
        assert!(
            enforce_pg_sslmode_with_flags(
                "postgres://u:p@db.neon.tech/app?sslmode=require",
                false,
                true,
            )
            .is_ok(),
            "explicit sslmode=require remains accepted for Neon/self-signed compatibility"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let dir = tempfile::tempdir().expect("tempdir");
            let real_target = dir.path().join("target.db");
            std::fs::write(&real_target, b"").expect("write target");
            let link_db = dir.path().join("symlink.db");
            symlink(&real_target, &link_db).expect("symlink");
            let err = Database::open(Some(&link_db), None, false, false)
                .await
                .expect_err("symlink SQLite file must be rejected");
            assert!(matches!(err, DbError::PathSecurity(_)), "got {err:?}");

            // Regular WAL DB must enforce 0600 on both main file and materialized -wal/-shm sidecars
            let ok_db_path = dir.path().join("secure.db");
            let db = Database::open(Some(&ok_db_path), None, false, false)
                .await
                .expect("open secure db");
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO seed_state (key, version, updated_at) VALUES ('k', '1', '2026-12-04T00:00:00Z')",
                &[],
            )
            .await
            .expect("insert");
            tx.commit().await.expect("commit");
            ensure_sqlite_wal_sidecars_mode_0600(&ok_db_path).expect("sidecar mode");
            for suffix in ["", "-wal", "-shm"] {
                let mut os = ok_db_path.as_os_str().to_os_string();
                os.push(suffix);
                let p = PathBuf::from(os);
                if p.exists() {
                    let mode = std::fs::metadata(&p).expect("meta").permissions().mode() & 0o777;
                    assert_eq!(mode, 0o600, "expected 0600 on {}", p.display());
                }
            }
        }
    }
}
