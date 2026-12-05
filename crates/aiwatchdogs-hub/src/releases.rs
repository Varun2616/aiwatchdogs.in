//! Official government release watcher (CAG, PIB, RBI, SEBI, data.gov.in):
//! SSRF-safe async feed scanning, 0-item bootstrap guard, word-based English filtering,
//! Stage 1 S1 task queuing into `just-released`, per-destination Discord/Telegram delivery state
//! with retry, and live `task_status` joins.

use crate::db::{
    dumps_json, loads_json, utc_now_iso, Database, DbError, DbValue,
    PG_RELEASE_SCAN_ADVISORY_LOCK_KEY,
};
use crate::desk::{HIDDEN_RELEASE_TASK_SQL, TASK_NOT_QUARANTINED_SQL};
use crate::feed::FeedEntry;
use aiwatchdogs_core::safety::{
    compute_sha256, is_public_ip, scrub_pii, validate_safe_http_url_opts,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;
use url::Url;

pub const RELEASES_PROJECT_SLUG: &str = "just-released";
pub const NON_ENGLISH_STATUS: &str = "non_english";
pub const RELEASE_LANGUAGE_RULE_KEY: &str = "release_language_rule";
pub const RELEASE_LANGUAGE_RULE_VERSION: i64 = 1;
pub const MAX_FEED_BYTES: usize = 3 * 1024 * 1024;
pub const MAX_FEED_REDIRECTS: usize = 3;
pub const MAX_ITEMS_PER_FEED: usize = 200;
pub const MAX_TITLE_CHARS: usize = 300;
pub const ALERT_BATCH_LIMIT_PER_CHANNEL: usize = 10;
pub const MAX_ALERT_ATTEMPTS: u32 = 5;
pub const ALERT_BACKOFF_BASE_SECS: i64 = 300;
pub const ALERT_BACKOFF_MAX_SECS: i64 = 3600;
pub const ALERT_CLAIM_TTL_SECS: i64 = 120;
pub const USER_AGENT: &str = "AIWatchdogsIndia-ReleaseWatcher/1.0";

pub const RELEASE_CATEGORIES: &[(&str, &str)] = &[
    ("press", "Press releases"),
    ("bill", "Bills and Acts"),
    ("audit", "Audit reports"),
    ("dataset", "New datasets"),
    ("finance", "Money and banking"),
    ("regulation", "Regulations and circulars"),
];

pub const AUDITABLE_CATEGORIES: &[&str] = &["audit", "dataset", "bill"];

/// Official CAG CloudFront PDF CDN domain permitted for `cag` feed S1 tasks.
pub const CAG_PDF_CDN_HOST: &str = "d1jmc0u14z2tmp.cloudfront.net";

/// Release feed hosts that currently block automated `/robots.txt` checks (HTTP 418 WAF) or
/// serve F5/TSPD anti-bot JS challenges on PDFs. Releases from these hosts remain visible in
/// `/api/releases` (`status = 'manual_only'`) for human inspection under our Zero Bypass Policy,
/// without wasting automated S1 task slots that fail closed immediately.
pub const NON_AUTOMATABLE_RELEASE_HOSTS: &[&str] = &[
    "rbi.org.in",
    "www.rbi.org.in",
    "rbidocs.rbi.org.in",
    "goir.ap.gov.in",
];

fn is_non_automatable_release_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .is_some_and(|h| NON_AUTOMATABLE_RELEASE_HOSTS.contains(&h.as_str()))
}

#[derive(Debug, Clone)]
pub struct ReleaseFeed {
    pub id: &'static str,
    pub name: &'static str,
    pub publisher: &'static str,
    pub url: &'static str,
    pub kind: &'static str,
    pub category: &'static str,
    pub hosts: &'static [&'static str],
    pub exclude_pattern: Option<&'static str>,
    pub requires_env: Option<&'static str>,
    pub classify_titles: bool,
}

pub const FEEDS: &[ReleaseFeed] = &[
    ReleaseFeed {
        id: "pib",
        name: "PIB press releases",
        publisher: "Press Information Bureau",
        url: "https://pib.gov.in/RssMain.aspx?ModId=6&Lang=2&Regid=3",
        kind: "rss",
        category: "press",
        hosts: &["pib.gov.in", "www.pib.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: true,
    },
    ReleaseFeed {
        id: "cag",
        name: "CAG audit reports",
        publisher: "Comptroller and Auditor General of India",
        url: "https://cag.gov.in/en/audit-report",
        kind: "cag_html",
        category: "audit",
        hosts: &["cag.gov.in", "www.cag.gov.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
    },
    ReleaseFeed {
        id: "rbi-press",
        name: "RBI press releases",
        publisher: "Reserve Bank of India",
        url: "https://rbi.org.in/pressreleases_rss.xml",
        kind: "rss",
        category: "finance",
        hosts: &["rbi.org.in", "www.rbi.org.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: true,
    },
    ReleaseFeed {
        id: "rbi-publications",
        name: "RBI publications and data",
        publisher: "Reserve Bank of India",
        url: "https://rbi.org.in/Publication_rss.xml",
        kind: "rss",
        category: "dataset",
        hosts: &["rbi.org.in", "www.rbi.org.in"],
        exclude_pattern: None,
        requires_env: None,
        classify_titles: false,
    },
    ReleaseFeed {
        id: "sebi",
        name: "SEBI circulars, reports and regulations",
        publisher: "Securities and Exchange Board of India",
        url: "https://www.sebi.gov.in/sebirss.xml",
        kind: "rss",
        category: "regulation",
        hosts: &["sebi.gov.in", "www.sebi.gov.in"],
        exclude_pattern: Some("/enforcement/"),
        requires_env: None,
        classify_titles: true,
    },
    ReleaseFeed {
        id: "data-gov-in",
        name: "New datasets on data.gov.in",
        publisher: "Open Government Data Platform India",
        url: "https://api.data.gov.in/lists?format=json&limit=50&filters%5Bactive%5D=1&sort%5Bcreated%5D=desc",
        kind: "datagovin",
        category: "dataset",
        hosts: &["api.data.gov.in", "data.gov.in", "www.data.gov.in"],
        exclude_pattern: None,
        requires_env: Some("AIWATCHDOGS_DATA_GOV_IN_API_KEY"),
        classify_titles: false,
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseItem {
    pub id: String,
    pub feed_id: String,
    pub category: String,
    pub title: String,
    pub url: String,
    pub publisher: String,
    pub published_at: Option<String>,
}

impl ReleaseItem {
    pub fn compute_id(url: &str) -> String {
        compute_sha256(url.as_bytes()).chars().take(24).collect()
    }
}

#[derive(Debug, Clone, Default)]
pub struct FeedScanResult {
    pub feed_id: String,
    pub items: Vec<ReleaseItem>,
    pub error: Option<String>,
    pub skipped: bool,
}

static TAG_RE: OnceLock<Regex> = OnceLock::new();
static WS_RE: OnceLock<Regex> = OnceLock::new();
static BILL_RE: OnceLock<Regex> = OnceLock::new();
static DATA_RE: OnceLock<Regex> = OnceLock::new();
static BRACKETED_RE: OnceLock<Regex> = OnceLock::new();
static CAG_ANCHOR_RE: OnceLock<Regex> = OnceLock::new();
static SECRET_QUERY_RE: OnceLock<Regex> = OnceLock::new();
static TELEGRAM_BOT_PATH_RE: OnceLock<Regex> = OnceLock::new();
static DISCORD_WEBHOOK_RE: OnceLock<Regex> = OnceLock::new();
static URL_USERINFO_RE: OnceLock<Regex> = OnceLock::new();

fn secret_query_re() -> &'static Regex {
    SECRET_QUERY_RE.get_or_init(|| {
        Regex::new(r#"(?i)([?&](?:api[-_]?key|key|token|access_token|secret|auth)=)[^&\s"'<>]+"#)
            .expect("regex")
    })
}

fn telegram_bot_path_re() -> &'static Regex {
    TELEGRAM_BOT_PATH_RE
        .get_or_init(|| Regex::new(r"(?i)(/bot)[0-9]{5,16}:[A-Za-z0-9_-]{10,}").expect("regex"))
}

fn discord_webhook_re() -> &'static Regex {
    DISCORD_WEBHOOK_RE.get_or_init(|| {
        Regex::new(r#"(?i)(discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d+/)[^\s"'<>/?#]+"#)
            .expect("regex")
    })
}

fn url_userinfo_re() -> &'static Regex {
    URL_USERINFO_RE.get_or_init(|| Regex::new(r"(?i)(https?://)[^@\s/]+@").expect("regex"))
}

/// Strip feed API keys, Discord webhook tokens, Telegram bot tokens, URL userinfo,
/// and any explicit secret values from an error or diagnostic message before storage or logging.
pub fn redact_release_secrets(raw: &str, extra_secrets: &[&str]) -> String {
    let mut out = raw.to_string();
    for secret in extra_secrets {
        let s = secret.trim();
        if s.len() >= 4 {
            out = out.replace(s, "[REDACTED]");
        }
    }
    out = secret_query_re()
        .replace_all(&out, "${1}[REDACTED]")
        .into_owned();
    out = telegram_bot_path_re()
        .replace_all(&out, "${1}[REDACTED]")
        .into_owned();
    out = discord_webhook_re()
        .replace_all(&out, "${1}[REDACTED]")
        .into_owned();
    out = url_userinfo_re()
        .replace_all(&out, "${1}[REDACTED]@")
        .into_owned();
    let trimmed = out.trim();
    if trimmed.chars().count() > 400 {
        let mut cut: String = trimmed.chars().take(399).collect();
        cut.push('…');
        cut
    } else {
        trimmed.to_string()
    }
}

/// Convert a `reqwest::Error` to a safe message with the request URL stripped via `without_url()`
/// and all credentials/tokens redacted.
pub fn sanitize_reqwest_error(err: reqwest::Error, extra_secrets: &[&str]) -> String {
    let stripped = err.without_url().to_string();
    redact_release_secrets(&stripped, extra_secrets)
}

fn tag_re() -> &'static Regex {
    TAG_RE.get_or_init(|| Regex::new(r"<[^>]+>").expect("regex"))
}
fn ws_re() -> &'static Regex {
    WS_RE.get_or_init(|| Regex::new(r"\s+").expect("regex"))
}
fn bill_re() -> &'static Regex {
    BILL_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(bill|bills|act,?\s+20\d\d|ordinance)\b|विधेयक|अधिनियम|अध्यादेश")
            .expect("regex")
    })
}
fn data_re() -> &'static Regex {
    DATA_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(index|indices|data|dataset|statistics|statistical|survey|estimates?|gdp|inflation|cpi|wpi|iip|census|bulletin)\b|सूचकांक|आंकड़े|आँकड़े|सर्वेक्षण",
        )
        .expect("regex")
    })
}
fn bracketed_re() -> &'static Regex {
    BRACKETED_RE.get_or_init(|| Regex::new(r"\([^()]*\)|\[[^\[\]]*\]").expect("regex"))
}
fn cag_anchor_re() -> &'static Regex {
    CAG_ANCHOR_RE.get_or_init(|| {
        Regex::new(
            r#"(?is)<a\s+[^>]*href=["']([^"']+/audit-report/details/\d+[^"']*)["'][^>]*>(.*?)</a>"#,
        )
        .expect("regex")
    })
}

fn clean_text(raw: &str) -> String {
    let stripped = tag_re().replace_all(raw, " ");
    let collapsed = ws_re().replace_all(&stripped, " ");
    // Replace `&amp;` LAST so double-encoded HTML tags (`&amp;lt;tag&amp;gt;`) decode to
    // `&lt;tag&gt;` rather than literal `<tag>` after `tag_re()` already ran.
    let unescaped = collapsed
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&");
    let scrubbed = scrub_pii(unescaped.trim());
    scrubbed
        .chars()
        .take(MAX_TITLE_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

fn script_word_counts(text: &str) -> (usize, usize) {
    let mut english_words = 0usize;
    let mut other_words = 0usize;
    let mut word: Vec<char> = Vec::new();

    let close = |w: &mut Vec<char>, eng: &mut usize, oth: &mut usize| {
        if w.is_empty() {
            return;
        }
        if (w[0] as u32) < 0x0250 {
            if w.iter().any(|c| c.is_lowercase()) {
                *eng += 1;
            }
        } else {
            *oth += 1;
        }
        w.clear();
    };

    for ch in text.chars() {
        if ch.is_alphabetic() {
            word.push(ch);
        } else if !word.is_empty()
            && !ch.is_whitespace()
            && !ch.is_ascii_punctuation()
            && !ch.is_numeric()
        {
            // Combining marks (e.g. Indic matras) stay attached to the current word
            word.push(ch);
        } else {
            close(&mut word, &mut english_words, &mut other_words);
        }
    }
    close(&mut word, &mut english_words, &mut other_words);
    (english_words, other_words)
}

/// Word-based English title filter (matching Python release_language_rule v1 / migration v27).
pub fn is_english_title(title: &str) -> bool {
    let (_, oth_all) = script_word_counts(title);
    if oth_all == 0 {
        return true;
    }
    let outside = bracketed_re().replace_all(title, " ");
    let (eng_out, oth_out) = script_word_counts(&outside);
    if oth_out == 0 {
        return eng_out >= 1;
    }
    eng_out > oth_out
}

fn classify(feed: &ReleaseFeed, title: &str) -> String {
    if feed.classify_titles {
        if bill_re().is_match(title) {
            return "bill".to_string();
        }
        if matches!(feed.category, "press" | "regulation") && data_re().is_match(title) {
            return "dataset".to_string();
        }
    }
    feed.category.to_string()
}

fn clean_link(raw: &str, base: &str, feed: &ReleaseFeed) -> Option<String> {
    let mut href = raw.trim();
    if href.is_empty() {
        return None;
    }
    // Some RSS feeds (notably SEBI) emit malformed absolute URLs with 1+ leading slashes,
    // e.g. `/https://www.sebi.gov.in/...` or `//https://www.sebi.gov.in/...`; strip leading slashes before scheme.
    let stripped = href.trim_start_matches('/');
    let stripped_low = stripped.to_ascii_lowercase();
    if stripped_low.starts_with("https://") || stripped_low.starts_with("http://") {
        href = stripped;
    }
    let base_url = Url::parse(base).ok()?;
    let joined = base_url.join(href).ok()?;
    let mut url_str = joined.to_string();
    if let Some(rest) = url_str.strip_prefix("http://") {
        url_str = format!("https://{rest}");
    }
    let safe = validate_safe_http_url_opts(&url_str, true, false, 2048).ok()?;
    let parsed = Url::parse(&safe).ok()?;
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !feed.hosts.iter().any(|h| *h == host) {
        return None;
    }
    if let Some(excl) = feed.exclude_pattern {
        if safe.to_ascii_lowercase().contains(excl) {
            return None;
        }
    }
    Some(safe)
}

fn bytes_contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

fn extract_link_href_and_rel(
    e: &quick_xml::events::BytesStart<'_>,
) -> (Option<String>, Option<String>) {
    let mut href: Option<String> = None;
    let mut rel: Option<String> = None;
    for attr in e.attributes().flatten() {
        let key = attr.key.as_ref();
        if key == b"href" {
            let val = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| String::from_utf8_lossy(&attr.value).into_owned());
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                href = Some(trimmed.to_string());
            }
        } else if key == b"rel" {
            let val = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| String::from_utf8_lossy(&attr.value).into_owned());
            rel = Some(val.trim().to_ascii_lowercase());
        }
    }
    (href, rel)
}

fn adopt_atom_link(
    link: &mut String,
    link_is_alternate: &mut bool,
    href: String,
    rel: Option<&str>,
) {
    let is_preferred = rel.is_none_or(|r| r.is_empty() || r == "alternate");
    if is_preferred && !*link_is_alternate {
        *link = href;
        *link_is_alternate = true;
    } else if link.is_empty() {
        *link = href;
    }
}

pub fn parse_rss(body: &[u8], feed: &ReleaseFeed) -> Result<Vec<ReleaseItem>, String> {
    // HC-13: Scan full buffer case-insensitively without allocating a 3 MB lowercase string
    // and without a 4 KB bypass window for `<!DOCTYPE`.
    if bytes_contains_ascii_ci(body, b"<!doctype") || bytes_contains_ascii_ci(body, b"<!entity") {
        return Err("feed declares a DOCTYPE/ENTITY; refusing to parse".to_string());
    }
    let mut reader = Reader::from_reader(body);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut in_item = false;
    let mut tag_stack: Vec<String> = Vec::new();
    let mut title = String::new();
    let mut link = String::new();
    let mut link_is_alternate = false;
    let mut current_link_has_href = false;
    let mut current_link_text = String::new();
    let mut rss_pub_date = String::new();
    let mut atom_published = String::new();
    let mut atom_updated = String::new();
    let mut items = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if !in_item && (name == "item" || name == "entry") {
                    in_item = true;
                    tag_stack.clear();
                    title.clear();
                    link.clear();
                    link_is_alternate = false;
                    current_link_has_href = false;
                    current_link_text.clear();
                    rss_pub_date.clear();
                    atom_published.clear();
                    atom_updated.clear();
                } else if in_item {
                    tag_stack.push(name.clone());
                    // Only capture direct-child `<link href="...">` of `<item>`/`<entry>` (depth == 1).
                    if tag_stack.len() == 1 && name == "link" {
                        current_link_text.clear();
                        let (href_opt, rel_opt) = extract_link_href_and_rel(&e);
                        if let Some(href) = href_opt {
                            current_link_has_href = true;
                            adopt_atom_link(
                                &mut link,
                                &mut link_is_alternate,
                                href,
                                rel_opt.as_deref(),
                            );
                        } else {
                            current_link_has_href = false;
                        }
                    }
                }
            }
            Ok(Event::Empty(e)) if in_item => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if tag_stack.is_empty() && name == "link" {
                    let (href_opt, rel_opt) = extract_link_href_and_rel(&e);
                    if let Some(href) = href_opt {
                        adopt_atom_link(
                            &mut link,
                            &mut link_is_alternate,
                            href,
                            rel_opt.as_deref(),
                        );
                    }
                }
            }
            Ok(Event::Text(e)) if in_item && tag_stack.len() == 1 => {
                let txt = e.decode().map(|c| c.into_owned()).unwrap_or_default();
                match tag_stack.last().map(String::as_str).unwrap_or("") {
                    "title" => title.push_str(&txt),
                    "link" if !current_link_has_href => current_link_text.push_str(&txt),
                    "pubdate" => rss_pub_date.push_str(&txt),
                    "published" => atom_published.push_str(&txt),
                    "updated" => atom_updated.push_str(&txt),
                    _ => {}
                }
            }
            Ok(Event::GeneralRef(e)) if in_item && tag_stack.len() == 1 => {
                let txt = if let Ok(Some(ch)) = e.resolve_char_ref() {
                    ch.to_string()
                } else if let Ok(name) = e.decode() {
                    quick_xml::escape::resolve_xml_entity(&name)
                        .unwrap_or_default()
                        .to_string()
                } else {
                    String::new()
                };
                match tag_stack.last().map(String::as_str).unwrap_or("") {
                    "title" => title.push_str(&txt),
                    "link" if !current_link_has_href => current_link_text.push_str(&txt),
                    "pubdate" => rss_pub_date.push_str(&txt),
                    "published" => atom_published.push_str(&txt),
                    "updated" => atom_updated.push_str(&txt),
                    _ => {}
                }
            }
            Ok(Event::CData(e)) if in_item && tag_stack.len() == 1 => {
                let txt = String::from_utf8_lossy(&e).into_owned();
                match tag_stack.last().map(String::as_str).unwrap_or("") {
                    "title" => title.push_str(&txt),
                    "link" if !current_link_has_href => current_link_text.push_str(&txt),
                    "pubdate" => rss_pub_date.push_str(&txt),
                    "published" => atom_published.push_str(&txt),
                    "updated" => atom_updated.push_str(&txt),
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if in_item && tag_stack.is_empty() && (name == "item" || name == "entry") {
                    in_item = false;
                    let cleaned_title = clean_text(&title);
                    if cleaned_title.len() >= 6 && is_english_title(&cleaned_title) {
                        if let Some(url) = clean_link(&link, feed.url, feed) {
                            let category = classify(feed, &cleaned_title);
                            let id = ReleaseItem::compute_id(&url);
                            let published_at = [
                                atom_published.trim(),
                                rss_pub_date.trim(),
                                atom_updated.trim(),
                            ]
                            .into_iter()
                            .filter(|s| !s.is_empty())
                            .find_map(|raw| {
                                chrono::DateTime::parse_from_rfc2822(raw)
                                    .or_else(|_| chrono::DateTime::parse_from_rfc3339(raw))
                                    .ok()
                                    .map(|dt| {
                                        dt.with_timezone(&chrono::Utc)
                                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                                    })
                            });
                            items.push(ReleaseItem {
                                id,
                                feed_id: feed.id.to_string(),
                                category,
                                title: cleaned_title,
                                url,
                                publisher: feed.publisher.to_string(),
                                published_at,
                            });
                            if items.len() >= MAX_ITEMS_PER_FEED {
                                break;
                            }
                        }
                    }
                } else if in_item {
                    if tag_stack.len() == 1 && tag_stack.last().map(String::as_str) == Some("link")
                    {
                        if !current_link_has_href {
                            let trimmed = current_link_text.trim();
                            if !trimmed.is_empty() && !link_is_alternate {
                                link = trimmed.to_string();
                                link_is_alternate = true;
                            }
                        }
                        current_link_has_href = false;
                        current_link_text.clear();
                    }
                    tag_stack.pop();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("XML parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(items)
}

fn parse_cag_html(body: &[u8], feed: &ReleaseFeed) -> Vec<ReleaseItem> {
    let html = String::from_utf8_lossy(body);
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for caps in cag_anchor_re().captures_iter(&html) {
        let href = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let raw_title = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let title = clean_text(raw_title);
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let Some(url) = clean_link(href, feed.url, feed) else {
            continue;
        };
        if !seen.insert(url.clone()) {
            continue;
        }
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category: feed.category.to_string(),
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at: None,
        });
        if items.len() >= MAX_ITEMS_PER_FEED {
            break;
        }
    }
    items
}

fn parse_datagovin(body: &[u8], feed: &ReleaseFeed) -> Result<Vec<ReleaseItem>, String> {
    let parsed: Value =
        serde_json::from_slice(body).map_err(|e| format!("JSON parse error: {e}"))?;
    let records = parsed
        .get("records")
        .or_else(|| parsed.get("data"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut items = Vec::new();
    for rec in records.into_iter().take(MAX_ITEMS_PER_FEED) {
        let title_raw = rec
            .get("title")
            .or_else(|| rec.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let title = clean_text(title_raw);
        let raw_url = rec
            .get("url")
            .or_else(|| rec.get("catalog_url"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if title.len() < 6 || !is_english_title(&title) {
            continue;
        }
        let Some(url) = clean_link(raw_url, "https://data.gov.in/", feed) else {
            continue;
        };
        let id = ReleaseItem::compute_id(&url);
        items.push(ReleaseItem {
            id,
            feed_id: feed.id.to_string(),
            category: feed.category.to_string(),
            title,
            url,
            publisher: feed.publisher.to_string(),
            published_at: None,
        });
    }
    Ok(items)
}

/// Validate URL policy and resolve DNS via `tokio::net::lookup_host`, requiring EVERY
/// resolved IP address to pass `is_public_ip` unless `allow_private` is `true` (test-only).
async fn resolve_and_validate_url(
    raw_url: &str,
    require_https: bool,
    allow_private: bool,
    secrets: &[&str],
) -> Result<(Url, String, Vec<SocketAddr>), String> {
    let cleaned = validate_safe_http_url_opts(raw_url, require_https, allow_private, 2048)
        .map_err(|e| format!("SSRF blocked: {}", redact_release_secrets(&e, secrets)))?;
    let parsed = Url::parse(&cleaned).map_err(|e| {
        format!(
            "Invalid URL: {}",
            redact_release_secrets(&e.to_string(), secrets)
        )
    })?;
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| "Invalid URL: missing hostname".to_string())?;
    let host_clean = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim()
        .to_ascii_lowercase();
    let host_nodot = host_clean.trim_end_matches('.').to_string();
    if host_nodot.is_empty() {
        return Err("Invalid URL: missing hostname".to_string());
    }
    let port = parsed.port_or_known_default().unwrap_or(443);

    if let Ok(ip) = host_nodot.parse::<IpAddr>() {
        if !allow_private && !is_public_ip(ip) {
            return Err(format!(
                "SSRF blocked: refused non-public IP address '{ip}'."
            ));
        }
        return Ok((parsed, host_nodot, vec![SocketAddr::new(ip, port)]));
    }

    let lookup_iter = tokio::net::lookup_host((host_nodot.as_str(), port))
        .await
        .map_err(|e| format!("DNS resolution failed for '{host_nodot}': {e}"))?;

    let mut addrs: Vec<SocketAddr> = Vec::new();
    for addr in lookup_iter {
        if !allow_private && !is_public_ip(addr.ip()) {
            return Err(format!(
                "SSRF blocked: hostname '{host_nodot}' resolved to non-public IP '{}'.",
                addr.ip()
            ));
        }
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    if addrs.is_empty() {
        return Err(format!(
            "DNS resolution returned no addresses for '{host_nodot}'."
        ));
    }
    addrs.sort_by_key(|a| a.is_ipv6());
    Ok((parsed, host_nodot, addrs))
}

fn build_pinned_client(
    parsed: &Url,
    host_nodot: &str,
    addrs: &[SocketAddr],
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout.max(Duration::from_millis(50)))
        .user_agent(USER_AGENT);

    if host_nodot.parse::<IpAddr>().is_err() {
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
        .map_err(|e| format!("HTTP client error: {}", sanitize_reqwest_error(e, &[])))
}

/// Perform an SSRF-safe, DNS-pinned GET validating EVERY redirect hop against public IP rules
/// and streaming the response body with an immediate bounded byte limit (never buffering unbounded data).
#[allow(dead_code)]
async fn fetch_url_ssrf_safe_bounded(
    initial_url: &str,
    max_bytes: usize,
    timeout: Duration,
    max_redirects: usize,
    require_https: bool,
    allow_private: bool,
    secrets: &[&str],
) -> Result<Vec<u8>, String> {
    fetch_url_ssrf_safe_bounded_with_hosts(
        initial_url,
        max_bytes,
        timeout,
        max_redirects,
        require_https,
        allow_private,
        secrets,
        None,
    )
    .await
}

/// Same as `fetch_url_ssrf_safe_bounded`, additionally enforcing `allowed_hosts` on the initial URL
/// and EVERY redirect hop so feed redirects cannot escape the configured official domain boundary (HC-13).
#[allow(clippy::too_many_arguments)]
async fn fetch_url_ssrf_safe_bounded_with_hosts(
    initial_url: &str,
    max_bytes: usize,
    timeout: Duration,
    max_redirects: usize,
    require_https: bool,
    allow_private: bool,
    secrets: &[&str],
    allowed_hosts: Option<&[&str]>,
) -> Result<Vec<u8>, String> {
    let mut current_url = initial_url.to_string();

    for hop in 0..=max_redirects {
        let (parsed, host_nodot, addrs) =
            resolve_and_validate_url(&current_url, require_https, allow_private, secrets).await?;
        if let Some(hosts) = allowed_hosts {
            let host_low = host_nodot.to_ascii_lowercase();
            if !hosts.iter().any(|h| h.eq_ignore_ascii_case(&host_low)) {
                return Err(format!(
                    "Refusing redirect to disallowed feed host '{host_low}'"
                ));
            }
        }
        let client = build_pinned_client(&parsed, &host_nodot, &addrs, timeout)?;
        let mut resp = client
            .get(parsed.clone())
            .send()
            .await
            .map_err(|e| format!("Fetch failed: {}", sanitize_reqwest_error(e, secrets)))?;

        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop >= max_redirects {
                return Err(format!("Too many redirects (max {max_redirects})"));
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("HTTP {status} redirect missing Location header"))?;
            let next_url = parsed
                .join(loc)
                .map_err(|_| "Invalid redirect Location URL".to_string())?;
            current_url = next_url.to_string();
            continue;
        }

        if !resp.status().is_success() {
            return Err(format!("HTTP {status}"));
        }

        if let Some(cl) = resp.content_length() {
            if cl > max_bytes as u64 {
                return Err("Response exceeded MAX_FEED_BYTES".to_string());
            }
        }

        let init_cap = resp
            .content_length()
            .map(|cl| (cl as usize).min(max_bytes).min(64 * 1024))
            .unwrap_or(0);
        let mut buf: Vec<u8> = Vec::with_capacity(init_cap);
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("Body read failed: {}", sanitize_reqwest_error(e, secrets)))?
        {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err("Response exceeded MAX_FEED_BYTES".to_string());
            }
            buf.extend_from_slice(&chunk);
        }
        return Ok(buf);
    }

    Err(format!("Too many redirects (max {max_redirects})"))
}

/// Perform an SSRF-safe, DNS-pinned JSON POST with redirects disabled (`Policy::none()`).
async fn post_json_ssrf_safe(
    target_url: &str,
    payload: &Value,
    timeout: Duration,
    require_https: bool,
    allow_private: bool,
    secrets: &[&str],
) -> Result<u16, String> {
    let (parsed, host_nodot, addrs) =
        resolve_and_validate_url(target_url, require_https, allow_private, secrets).await?;
    let client = build_pinned_client(&parsed, &host_nodot, &addrs, timeout)?;
    let resp = client
        .post(parsed)
        .json(payload)
        .send()
        .await
        .map_err(|e| sanitize_reqwest_error(e, secrets))?;
    Ok(resp.status().as_u16())
}

/// Asynchronously scan all configured official feeds with SSRF-safe DNS-pinned per-hop redirect
/// validation, bounded streaming reads, and credential-redacted error recording.
pub async fn scan_feeds() -> Vec<FeedScanResult> {
    let mut handles = Vec::new();
    for feed in FEEDS {
        handles.push(tokio::spawn(async move { scan_single_feed(feed).await }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            results.push(res);
        }
    }
    results
}

async fn scan_single_feed(feed: &ReleaseFeed) -> FeedScanResult {
    let mut url = feed.url.to_string();
    let mut api_key_secret = String::new();
    if let Some(env_var) = feed.requires_env {
        let val = std::env::var(env_var).unwrap_or_default();
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return FeedScanResult {
                feed_id: feed.id.to_string(),
                items: Vec::new(),
                error: None,
                skipped: true,
            };
        }
        api_key_secret = trimmed.to_string();
        if let Ok(mut parsed_feed_url) = Url::parse(&url) {
            parsed_feed_url
                .query_pairs_mut()
                .append_pair("api-key", trimmed);
            url = parsed_feed_url.to_string();
        } else {
            return FeedScanResult {
                feed_id: feed.id.to_string(),
                items: Vec::new(),
                error: Some("Invalid configured feed URL".to_string()),
                skipped: false,
            };
        }
    }

    let secrets: Vec<&str> = if api_key_secret.is_empty() {
        Vec::new()
    } else {
        vec![api_key_secret.as_str()]
    };

    let bytes = match fetch_url_ssrf_safe_bounded_with_hosts(
        &url,
        MAX_FEED_BYTES,
        Duration::from_secs(12),
        MAX_FEED_REDIRECTS,
        true,
        false,
        &secrets,
        Some(feed.hosts),
    )
    .await
    {
        Ok(b) => b,
        Err(e) => {
            return FeedScanResult {
                feed_id: feed.id.to_string(),
                items: Vec::new(),
                error: Some(redact_release_secrets(&e, &secrets)),
                skipped: false,
            };
        }
    };

    match feed.kind {
        "rss" => match parse_rss(&bytes, feed) {
            Ok(items) => FeedScanResult {
                feed_id: feed.id.to_string(),
                items,
                error: None,
                skipped: false,
            },
            Err(e) => FeedScanResult {
                feed_id: feed.id.to_string(),
                items: Vec::new(),
                error: Some(redact_release_secrets(&e, &secrets)),
                skipped: false,
            },
        },
        "cag_html" => FeedScanResult {
            feed_id: feed.id.to_string(),
            items: parse_cag_html(&bytes, feed),
            error: None,
            skipped: false,
        },
        "datagovin" => match parse_datagovin(&bytes, feed) {
            Ok(items) => FeedScanResult {
                feed_id: feed.id.to_string(),
                items,
                error: None,
                skipped: false,
            },
            Err(e) => FeedScanResult {
                feed_id: feed.id.to_string(),
                items: Vec::new(),
                error: Some(redact_release_secrets(&e, &secrets)),
                skipped: false,
            },
        },
        _ => FeedScanResult {
            feed_id: feed.id.to_string(),
            items: Vec::new(),
            error: Some(format!("Unsupported feed kind {}", feed.kind)),
            skipped: false,
        },
    }
}

/// Store scanned feed items with 0-item bootstrap guard: the first successful scan with >0 items
/// records a baseline (`baseline = true`) and emits zero alerts so new feeds never flood channels.
pub async fn store_results(db: &Database, results: &[FeedScanResult]) -> Result<Value, DbError> {
    let now = utc_now_iso();
    let mut new_items: Vec<Value> = Vec::new();
    let mut feed_summaries: Vec<Value> = Vec::new();

    let mut tx = db.tx().await?;
    if tx.is_postgres() {
        tx.query_opt(
            "SELECT pg_advisory_xact_lock(?)",
            &[DbValue::Int(PG_RELEASE_SCAN_ADVISORY_LOCK_KEY)],
        )
        .await?;
    }

    for res in results {
        if res.skipped {
            continue;
        }
        let existing_status = tx
            .query_opt(
                "SELECT last_ok_at, total_items FROM release_feed_status WHERE feed_id = ?",
                &[DbValue::from(res.feed_id.as_str())],
            )
            .await?;
        let prev_total = existing_status
            .as_ref()
            .map(|r| r.get_i64("total_items"))
            .unwrap_or(0);
        let prev_ok = existing_status
            .as_ref()
            .and_then(|r| r.get_opt_str("last_ok_at"))
            .is_some();

        if let Some(ref err) = res.error {
            let safe_err = redact_release_secrets(err, &[]);
            tx.execute(
                "INSERT INTO release_feed_status (feed_id, last_checked_at, last_error, last_new_count, total_items) \
                 VALUES (?, ?, ?, 0, ?) \
                 ON CONFLICT(feed_id) DO UPDATE SET last_checked_at = excluded.last_checked_at, \
                 last_error = excluded.last_error, last_new_count = 0",
                &[
                    DbValue::from(res.feed_id.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(safe_err.as_str()),
                    DbValue::Int(prev_total),
                ],
            )
            .await?;
            feed_summaries.push(json!({
                "feed_id": res.feed_id,
                "ok": false,
                "new": 0,
                "error": safe_err,
            }));
            continue;
        }

        // 0-item bootstrap guard: never mark baseline established until a feed actually returns >= 1 item!
        let is_bootstrap = (!prev_ok) || (prev_total == 0);
        let mut inserted_for_feed = 0i64;
        for item in &res.items {
            let status_val = if is_bootstrap { "baseline" } else { "new" };
            let affected = tx
                .execute(
                    "INSERT INTO release_items \
                     (id, feed_id, category, title, url, publisher, published_at, first_seen_at, status) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(url) DO NOTHING",
                    &[
                        DbValue::from(item.id.as_str()),
                        DbValue::from(item.feed_id.as_str()),
                        DbValue::from(item.category.as_str()),
                        DbValue::from(item.title.as_str()),
                        DbValue::from(item.url.as_str()),
                        DbValue::from(item.publisher.as_str()),
                        DbValue::from(item.published_at.as_deref()),
                        DbValue::from(now.as_str()),
                        DbValue::from(status_val),
                    ],
                )
                .await?;
            if affected > 0 {
                inserted_for_feed += 1;
                if !is_bootstrap {
                    new_items.push(json!({
                        "id": item.id,
                        "feed_id": item.feed_id,
                        "category": item.category,
                        "title": item.title,
                        "url": item.url,
                        "publisher": item.publisher,
                        "published_at": item.published_at,
                        "first_seen_at": now,
                    }));
                }
            }
        }

        let cnt_row = tx
            .query_opt(
                "SELECT COUNT(*) AS c FROM release_items WHERE feed_id = ? AND status != ?",
                &[
                    DbValue::from(res.feed_id.as_str()),
                    DbValue::from(NON_ENGLISH_STATUS),
                ],
            )
            .await?;
        let new_total = cnt_row.map(|r| r.get_i64("c")).unwrap_or(0);
        let eff_last_ok = if new_total > 0 || prev_ok {
            Some(now.as_str())
        } else {
            None
        };
        tx.execute(
            "INSERT INTO release_feed_status (feed_id, last_checked_at, last_ok_at, last_error, last_new_count, total_items) \
             VALUES (?, ?, ?, NULL, ?, ?) \
             ON CONFLICT(feed_id) DO UPDATE SET last_checked_at = excluded.last_checked_at, \
             last_ok_at = COALESCE(excluded.last_ok_at, release_feed_status.last_ok_at), \
             last_error = NULL, last_new_count = excluded.last_new_count, total_items = excluded.total_items",
            &[
                DbValue::from(res.feed_id.as_str()),
                DbValue::from(now.as_str()),
                DbValue::from(eff_last_ok),
                DbValue::Int(if is_bootstrap { 0 } else { inserted_for_feed }),
                DbValue::Int(new_total),
            ],
        )
        .await?;
        feed_summaries.push(json!({
            "feed_id": res.feed_id,
            "ok": true,
            "baseline": is_bootstrap,
            "new": if is_bootstrap { 0 } else { inserted_for_feed },
            "total": new_total,
        }));
    }

    tx.commit().await?;
    Ok(json!({
        "scanned_at": now,
        "feeds": feed_summaries,
        "new_items": new_items,
        "new_count": new_items.len(),
    }))
}

/// Queue Stage 1 S1 tasks in `just-released` for newly seen auditable releases.
pub async fn queue_release_tasks(db: &Database) -> Result<Value, DbError> {
    if matches!(
        std::env::var("AIWATCHDOGS_DISABLE_RELEASE_TASKS")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    ) {
        return Ok(json!({"queued": [], "queued_count": 0, "disabled": true}));
    }

    let now = utc_now_iso();
    let daily_cap: i64 = std::env::var("AIWATCHDOGS_RELEASE_DAILY_TASK_CAP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20)
        .clamp(1, 200);

    let mut tx = db.tx().await?;
    if tx.is_postgres() {
        tx.query_opt(
            "SELECT pg_advisory_xact_lock(?)",
            &[DbValue::Int(PG_RELEASE_SCAN_ADVISORY_LOCK_KEY)],
        )
        .await?;
    }
    let Some(mission) = tx
        .query_opt(
            "SELECT id, slug FROM missions WHERE slug = ? AND status != 'archived'",
            &[DbValue::from(RELEASES_PROJECT_SLUG)],
        )
        .await?
    else {
        tx.commit().await?;
        return Ok(json!({"queued": [], "queued_count": 0}));
    };
    let mission_id = mission.get_str("id");
    let today_prefix = &now[..10];
    let already_today = tx
        .query_opt(
            "SELECT COUNT(*) AS c FROM release_items WHERE queued_at LIKE ?",
            &[DbValue::from(format!("{today_prefix}%"))],
        )
        .await?
        .map(|r| r.get_i64("c"))
        .unwrap_or(0);
    let remaining = (daily_cap - already_today).max(0);
    if remaining == 0 {
        tx.commit().await?;
        return Ok(json!({"queued": [], "queued_count": 0, "capped": true}));
    }

    // Mark non-automatable release items (e.g. RBI hosts returning HTTP 418 on /robots.txt or
    // F5/TSPD anti-bot JS challenges) as `manual_only` so they remain visible on `/releases`
    // without consuming automated S1 task slots or starving CAG/SEBI/data.gov.in releases.
    let pending_new = tx
        .query_all(
            "SELECT id, url FROM release_items WHERE status = 'new' AND task_id IS NULL \
             AND category IN ('audit', 'dataset', 'bill')",
            &[],
        )
        .await?;
    for nr in pending_new {
        let nr_url = nr.get_str("url");
        if is_non_automatable_release_url(&nr_url) {
            let nr_id = nr.get_str("id");
            tx.execute(
                "UPDATE release_items SET status = 'manual_only' WHERE id = ? AND status = 'new' AND task_id IS NULL",
                &[DbValue::from(nr_id.as_str())],
            )
            .await?;
        }
    }

    let rows = tx
        .query_all(
            "SELECT id, feed_id, category, title, url, publisher, published_at, first_seen_at \
             FROM release_items WHERE status = 'new' AND task_id IS NULL \
             AND category IN ('audit', 'dataset', 'bill') \
             ORDER BY first_seen_at ASC LIMIT ?",
            &[DbValue::Int(remaining)],
        )
        .await?;

    let mut queued = Vec::new();
    for r in rows {
        let rid = r.get_str("id");
        let feed_id = r.get_str("feed_id");
        let title = r.get_str("title");
        let url = r.get_str("url");
        let publisher = r.get_str("publisher");
        let category = r.get_str("category");
        let is_cag_release = feed_id == "cag"
            || Url::parse(&url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                .is_some_and(|h| h == "cag.gov.in" || h == "www.cag.gov.in");
        // HC-22: Use full 24-hex (96-bit) release ID instead of truncated 12-hex prefix to eliminate
        // collision stranding, and reconcile cleanly if a matching task row already exists.
        let mut task_id = format!("tsk-sw-s1-rel-{}", &rid[..rid.len().min(24)]);
        let mut discovery_ctx = json!({
            "seed_urls": [url],
            "publisher": publisher,
            "release_title": title,
        });
        if is_cag_release {
            if let Some(dobj) = discovery_ctx.as_object_mut() {
                dobj.insert(
                    "allowed_domains".into(),
                    json!(["cag.gov.in", CAG_PDF_CDN_HOST]),
                );
            }
        }
        let payload = json!({
            "hub_spawned": true,
            "release_id": rid,
            "release_url": url,
            "release_category": category,
            "official_publisher": publisher,
            "context": {
                "source_discovery": discovery_ctx
            }
        });
        let instructions = if is_cag_release {
            format!(
                "Locate and fingerprint official downloadable PDF documents for '{title}' ({url}) published by {publisher} using `aiwatchdogs fetch-source --allow-domain {CAG_PDF_CDN_HOST} '<PDF_URL>'`."
            )
        } else {
            format!(
                "Locate and fingerprint official downloadable documents for '{title}' ({url}) published by {publisher} (prefer static PDF/CSV/XLSX/JSON files over dynamic HTML pages)."
            )
        };
        let mut affected = tx
            .execute(
                "INSERT INTO tasks \
                 (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, \
                  payload_json, status, work_type, estimated_tokens, estimate_basis, created_at, updated_at) \
                 VALUES (?, ?, ?, 'S1', 'anomaly_scan', ?, ?, ?, 'queued', 'source_discovery', 80000, \
                         'Stage 1 source discovery for newly published official release', ?, ?) \
                 ON CONFLICT(id) DO NOTHING",
                &[
                    DbValue::from(task_id.as_str()),
                    DbValue::from(mission_id.as_str()),
                    DbValue::from(RELEASES_PROJECT_SLUG),
                    DbValue::from(format!("Discover official files: {title}")),
                    DbValue::from(instructions.as_str()),
                    DbValue::from(dumps_json(&payload)),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
        let mut linked_existing = false;
        if affected == 0 {
            let existing_task = tx
                .query_opt(
                    "SELECT payload_json FROM tasks WHERE id = ?",
                    &[DbValue::from(task_id.as_str())],
                )
                .await?;
            let matches_same_release = existing_task.as_ref().is_some_and(|row| {
                let p = loads_json(row.get_opt_str("payload_json").as_deref(), json!({}));
                p.get("release_id").and_then(Value::as_str) == Some(rid.as_str())
            });
            if matches_same_release {
                linked_existing = true;
            } else {
                // Disambiguate rare task-ID collision so the release item never remains stuck in `'new'`.
                task_id = format!(
                    "tsk-sw-s1-rel-{}-{:08x}",
                    &rid[..rid.len().min(16)],
                    rand::random::<u32>()
                );
                affected = tx
                    .execute(
                        "INSERT INTO tasks \
                         (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, \
                          payload_json, status, work_type, estimated_tokens, estimate_basis, created_at, updated_at) \
                         VALUES (?, ?, ?, 'S1', 'anomaly_scan', ?, ?, ?, 'queued', 'source_discovery', 80000, \
                                 'Stage 1 source discovery for newly published official release', ?, ?) \
                         ON CONFLICT(id) DO NOTHING",
                        &[
                            DbValue::from(task_id.as_str()),
                            DbValue::from(mission_id.as_str()),
                            DbValue::from(RELEASES_PROJECT_SLUG),
                            DbValue::from(format!("Discover official files: {title}")),
                            DbValue::from(instructions.as_str()),
                            DbValue::from(dumps_json(&payload)),
                            DbValue::from(now.as_str()),
                            DbValue::from(now.as_str()),
                        ],
                    )
                    .await?;
            }
        }
        if affected > 0 || linked_existing {
            tx.execute(
                "UPDATE release_items SET status = 'queued', task_id = ?, queued_at = ? WHERE id = ?",
                &[
                    DbValue::from(task_id.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(rid.as_str()),
                ],
            )
            .await?;
            if affected > 0 {
                queued.push(json!({
                    "id": rid,
                    "task_id": task_id,
                    "category": category,
                    "title": title,
                    "url": url,
                    "publisher": publisher,
                }));
            }
        }
    }

    if !queued.is_empty() {
        let cnt_sql = format!(
            "SELECT COUNT(*) AS c FROM tasks t \
             WHERE t.mission_id = ? AND t.task_type != 'peer_verify' \
             AND t.status NOT IN ('retired', 'quarantined') \
             AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL}"
        );
        let cnt = tx
            .query_opt(&cnt_sql, &[DbValue::from(mission_id.as_str())])
            .await?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        tx.execute(
            "UPDATE missions SET total_tasks = ? WHERE id = ?",
            &[DbValue::Int(cnt), DbValue::from(mission_id.as_str())],
        )
        .await?;
    }

    tx.commit().await?;
    Ok(json!({
        "queued": queued,
        "queued_count": queued.len(),
    }))
}

#[derive(Debug, Clone, Default)]
struct ChannelDeliveryState {
    ok: bool,
    attempts: u32,
    dead_letter: bool,
    next_attempt_at: Option<DateTime<Utc>>,
    in_flight_until: Option<DateTime<Utc>>,
}

fn parse_rfc3339_utc(raw: Option<&str>) -> Option<DateTime<Utc>> {
    raw.and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn parse_channel_state(delivery: &Map<String, Value>, channel: &str) -> ChannelDeliveryState {
    let Some(obj) = delivery.get(channel).and_then(Value::as_object) else {
        return ChannelDeliveryState::default();
    };
    let ok = obj.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let attempts = obj
        .get("attempts")
        .and_then(Value::as_u64)
        .map(|v| v.min(u32::MAX as u64) as u32)
        .unwrap_or_else(|| u32::from(!ok && obj.contains_key("at")));
    let dead_letter = obj
        .get("dead_letter")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || attempts >= MAX_ALERT_ATTEMPTS;
    let next_attempt_at = parse_rfc3339_utc(obj.get("next_attempt_at").and_then(Value::as_str));
    let in_flight_until = parse_rfc3339_utc(obj.get("in_flight_until").and_then(Value::as_str));
    ChannelDeliveryState {
        ok,
        attempts,
        dead_letter,
        next_attempt_at,
        in_flight_until,
    }
}

fn is_channel_eligible(
    notified_at: Option<&str>,
    st: &ChannelDeliveryState,
    now: DateTime<Utc>,
) -> bool {
    if notified_at.is_some() || st.ok || st.dead_letter || st.attempts >= MAX_ALERT_ATTEMPTS {
        return false;
    }
    if st.in_flight_until.is_some_and(|until| until > now) {
        return false;
    }
    if st.next_attempt_at.is_some_and(|next| next > now) {
        return false;
    }
    true
}

fn compute_retry_backoff_secs(attempts: u32, base_secs: i64) -> i64 {
    let shift = attempts.saturating_sub(1).min(6);
    base_secs
        .saturating_mul(1_i64 << shift)
        .clamp(0, ALERT_BACKOFF_MAX_SECS)
}

#[derive(Debug, Clone)]
struct ClaimedAlert {
    id: String,
    title: String,
    url: String,
    publisher: String,
    claim_discord: bool,
    claim_telegram: bool,
}

#[derive(Debug, Clone)]
struct AlertDeliveryConfig {
    discord_url: Option<String>,
    telegram_url: Option<String>,
    telegram_chat_id: Option<String>,
    telegram_secret: Option<String>,
    require_https: bool,
    allow_private: bool,
    batch_limit_per_channel: usize,
    backoff_base_secs: i64,
    now: DateTime<Utc>,
}

/// Deliver alerts to configured Discord / Telegram channels with:
/// - atomic per-channel in-flight lease claiming guarded by advisory/write locking (no duplicate sends),
/// - non-overwriting `COALESCE(*_notified_at, ?)` updates (committed timestamps can never be clobbered),
/// - independent per-channel fair FIFO retry scheduling with exponential backoff & dead-letter cap,
/// - SSRF-safe DNS-pinned HTTP POSTs with redirects disabled and credential-stripped error records.
pub async fn send_or_retry_alerts(db: &Database) -> Result<Value, DbError> {
    let discord_url = std::env::var("AIWATCHDOGS_DISCORD_WEBHOOK_URL")
        .unwrap_or_default()
        .trim()
        .to_string();
    let tg_token = std::env::var("AIWATCHDOGS_TELEGRAM_BOT_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string();
    let tg_chat = std::env::var("AIWATCHDOGS_TELEGRAM_CHAT_ID")
        .unwrap_or_default()
        .trim()
        .to_string();
    let has_discord = !discord_url.is_empty()
        && validate_safe_http_url_opts(&discord_url, true, false, 2048).is_ok();
    let has_telegram = !tg_token.is_empty() && !tg_chat.is_empty();
    if !has_discord && !has_telegram {
        return Ok(json!({"discord_sent": 0, "telegram_sent": 0, "configured": false}));
    }

    let cfg = AlertDeliveryConfig {
        discord_url: has_discord.then_some(discord_url),
        telegram_url: has_telegram
            .then(|| format!("https://api.telegram.org/bot{tg_token}/sendMessage")),
        telegram_chat_id: has_telegram.then_some(tg_chat),
        telegram_secret: has_telegram.then_some(tg_token),
        require_https: true,
        allow_private: false,
        batch_limit_per_channel: ALERT_BATCH_LIMIT_PER_CHANNEL,
        backoff_base_secs: ALERT_BACKOFF_BASE_SECS,
        now: Utc::now(),
    };
    send_or_retry_alerts_with_config(db, &cfg).await
}

async fn send_or_retry_alerts_with_config(
    db: &Database,
    cfg: &AlertDeliveryConfig,
) -> Result<Value, DbError> {
    let has_discord = cfg.discord_url.is_some();
    let has_telegram = cfg.telegram_url.is_some() && cfg.telegram_chat_id.is_some();
    if !has_discord && !has_telegram {
        return Ok(json!({"discord_sent": 0, "telegram_sent": 0, "configured": false}));
    }

    let now = cfg.now;
    let batch_cap = cfg.batch_limit_per_channel.max(1);
    // HC-07: Scale in-flight claim TTL safely above worst-case Phase 2 webhook timeout budget
    // (concurrent 4-way dispatch finishes 20 calls in <= 40s, plus wide safety margin).
    let effective_claim_ttl_secs = ALERT_CLAIM_TTL_SECS.max(((batch_cap as i64) * 16) + 60);
    let in_flight_until_iso = (now + ChronoDuration::seconds(effective_claim_ttl_secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let claim_id = format!("clm-{:016x}", rand::random::<u64>());

    // Phase 1: Atomically select & lease eligible per-channel items inside a locked DB transaction
    // so concurrent scans never dispatch duplicate alerts and failing items cannot starve older ones.
    let mut skipped_backoff = 0usize;
    let mut dead_lettered = 0usize;
    let mut claimed_items: Vec<ClaimedAlert> = Vec::new();
    {
        let mut tx = db.tx_no_bump().await?;
        if tx.is_postgres() {
            tx.query_opt(
                "SELECT pg_advisory_xact_lock(?)",
                &[DbValue::Int(PG_RELEASE_SCAN_ADVISORY_LOCK_KEY)],
            )
            .await?;
        }

        // Scan queued pending items in FIFO order (oldest first) across bounded pages so
        // dead-lettered or backed-off items never block older or newer pending deliveries.
        struct Candidate {
            id: String,
            title: String,
            url: String,
            publisher: String,
            first_seen_at: String,
            delivery: Map<String, Value>,
            discord_attempts: Option<(u32, i64)>,
            telegram_attempts: Option<(u32, i64)>,
        }

        let mut candidates: Vec<Candidate> = Vec::new();
        let page_size: i64 = 500;
        let max_pages: usize = 100;
        let max_candidates_in_tx: usize = 2_000;
        let mut fresh_discord_found: usize = 0;
        let mut fresh_telegram_found: usize = 0;
        let mut cursor: Option<(String, String)> = None;
        for _ in 0..max_pages {
            let rows = if let Some((ref seen_at, ref item_id)) = cursor {
                tx.query_all(
                    "SELECT id, title, url, publisher, first_seen_at, \
                     discord_notified_at, telegram_notified_at, alert_delivery_json \
                     FROM release_items WHERE status = 'queued' \
                     AND ((? = 1 AND discord_notified_at IS NULL) OR (? = 1 AND telegram_notified_at IS NULL)) \
                     AND (first_seen_at > ? OR (first_seen_at = ? AND id > ?)) \
                     ORDER BY first_seen_at ASC, id ASC LIMIT ?",
                    &[
                        DbValue::from(has_discord),
                        DbValue::from(has_telegram),
                        DbValue::from(seen_at.as_str()),
                        DbValue::from(seen_at.as_str()),
                        DbValue::from(item_id.as_str()),
                        DbValue::Int(page_size),
                    ],
                )
                .await?
            } else {
                tx.query_all(
                    "SELECT id, title, url, publisher, first_seen_at, \
                     discord_notified_at, telegram_notified_at, alert_delivery_json \
                     FROM release_items WHERE status = 'queued' \
                     AND ((? = 1 AND discord_notified_at IS NULL) OR (? = 1 AND telegram_notified_at IS NULL)) \
                     ORDER BY first_seen_at ASC, id ASC LIMIT ?",
                    &[
                        DbValue::from(has_discord),
                        DbValue::from(has_telegram),
                        DbValue::Int(page_size),
                    ],
                )
                .await?
            };
            let fetched = rows.len() as i64;
            let mut next_cursor: Option<(String, String)> = None;
            for r in rows {
                next_cursor = Some((r.get_str("first_seen_at"), r.get_str("id")));
                let delivery =
                    loads_json(r.get_opt_str("alert_delivery_json").as_deref(), json!({}))
                        .as_object()
                        .cloned()
                        .unwrap_or_default();
                let d_notified = r.get_opt_str("discord_notified_at");
                let t_notified = r.get_opt_str("telegram_notified_at");
                let d_state = parse_channel_state(&delivery, "discord");
                let t_state = parse_channel_state(&delivery, "telegram");

                let d_eligible =
                    has_discord && is_channel_eligible(d_notified.as_deref(), &d_state, now);
                let t_eligible =
                    has_telegram && is_channel_eligible(t_notified.as_deref(), &t_state, now);

                if has_discord && d_notified.is_none() && !d_eligible {
                    if d_state.dead_letter || d_state.attempts >= MAX_ALERT_ATTEMPTS {
                        dead_lettered += 1;
                    } else if d_state.next_attempt_at.is_some_and(|t| t > now) {
                        skipped_backoff += 1;
                    }
                }
                if has_telegram && t_notified.is_none() && !t_eligible {
                    if t_state.dead_letter || t_state.attempts >= MAX_ALERT_ATTEMPTS {
                        dead_lettered += 1;
                    } else if t_state.next_attempt_at.is_some_and(|t| t > now) {
                        skipped_backoff += 1;
                    }
                }

                if d_eligible || t_eligible {
                    if d_eligible && d_state.attempts == 0 {
                        fresh_discord_found += 1;
                    }
                    if t_eligible && t_state.attempts == 0 {
                        fresh_telegram_found += 1;
                    }
                    candidates.push(Candidate {
                        id: r.get_str("id"),
                        title: r.get_str("title"),
                        url: r.get_str("url"),
                        publisher: r.get_str("publisher"),
                        first_seen_at: r.get_str("first_seen_at"),
                        delivery,
                        discord_attempts: d_eligible.then_some((
                            d_state.attempts,
                            d_state
                                .next_attempt_at
                                .map(|dt| dt.timestamp())
                                .unwrap_or(0),
                        )),
                        telegram_attempts: t_eligible.then_some((
                            t_state.attempts,
                            t_state
                                .next_attempt_at
                                .map(|dt| dt.timestamp())
                                .unwrap_or(0),
                        )),
                    });
                }
            }
            // HC-22: Stop scanning inside the write transaction as soon as every enabled channel
            // already has `batch_cap` fresh 0-attempt FIFO items (or memory cap reached).
            let discord_saturated = !has_discord || fresh_discord_found >= batch_cap;
            let telegram_saturated = !has_telegram || fresh_telegram_found >= batch_cap;
            if (discord_saturated && telegram_saturated)
                || candidates.len() >= max_candidates_in_tx
                || fetched < page_size
                || next_cursor.is_none()
            {
                break;
            }
            cursor = next_cursor;
        }

        // Fair per-channel prioritization: fresh items (0 attempts) first, then fewest attempts,
        // then earliest due time, then oldest first_seen_at. Channels are selected independently
        // so failures on one channel never starve deliveries on the other channel.
        let mut discord_order: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.discord_attempts.map(|_| i))
            .collect();
        discord_order.sort_by(|&a, &b| {
            let ca = &candidates[a];
            let cb = &candidates[b];
            ca.discord_attempts
                .cmp(&cb.discord_attempts)
                .then_with(|| ca.first_seen_at.cmp(&cb.first_seen_at))
                .then_with(|| ca.id.cmp(&cb.id))
        });
        let discord_selected: HashSet<usize> = discord_order.into_iter().take(batch_cap).collect();

        let mut telegram_order: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.telegram_attempts.map(|_| i))
            .collect();
        telegram_order.sort_by(|&a, &b| {
            let ca = &candidates[a];
            let cb = &candidates[b];
            ca.telegram_attempts
                .cmp(&cb.telegram_attempts)
                .then_with(|| ca.first_seen_at.cmp(&cb.first_seen_at))
                .then_with(|| ca.id.cmp(&cb.id))
        });
        let telegram_selected: HashSet<usize> =
            telegram_order.into_iter().take(batch_cap).collect();

        for (idx, mut cand) in candidates.into_iter().enumerate() {
            let claim_d = discord_selected.contains(&idx);
            let claim_t = telegram_selected.contains(&idx);
            if !claim_d && !claim_t {
                continue;
            }
            if claim_d {
                let mut obj = cand
                    .delivery
                    .get("discord")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                obj.insert("in_flight_until".into(), json!(in_flight_until_iso));
                obj.insert("claim_id".into(), json!(claim_id));
                cand.delivery.insert("discord".into(), Value::Object(obj));
            }
            if claim_t {
                let mut obj = cand
                    .delivery
                    .get("telegram")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                obj.insert("in_flight_until".into(), json!(in_flight_until_iso));
                obj.insert("claim_id".into(), json!(claim_id));
                cand.delivery.insert("telegram".into(), Value::Object(obj));
            }
            tx.execute(
                "UPDATE release_items SET alert_delivery_json = ? WHERE id = ?",
                &[
                    DbValue::from(dumps_json(&Value::Object(cand.delivery))),
                    DbValue::from(cand.id.as_str()),
                ],
            )
            .await?;
            claimed_items.push(ClaimedAlert {
                id: cand.id,
                title: cand.title,
                url: cand.url,
                publisher: cand.publisher,
                claim_discord: claim_d,
                claim_telegram: claim_t,
            });
        }

        tx.commit().await?;
    }

    let mut discord_sent = 0usize;
    let mut telegram_sent = 0usize;
    let mut newly_dead_lettered = 0usize;

    // Phase 2: Dispatch external HTTP POSTs outside any DB lock with bounded concurrency (4 workers,
    // Discord + Telegram concurrent per item) so worst-case wall time stays far below claim TTL (HC-07).
    let phase2_start = std::time::Instant::now();
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    let mut join_set = tokio::task::JoinSet::new();
    for item in claimed_items {
        let sem_c = std::sync::Arc::clone(&sem);
        let discord_url = cfg.discord_url.clone();
        let telegram_url = cfg.telegram_url.clone();
        let telegram_chat_id = cfg.telegram_chat_id.clone();
        let telegram_secret = cfg.telegram_secret.clone();
        let require_https = cfg.require_https;
        let allow_private = cfg.allow_private;
        join_set.spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            let msg = format!(
                "[AI Watchdogs India] New release ({}): {}\n{}",
                item.publisher, item.title, item.url
            );
            let discord_fut = async {
                if item.claim_discord {
                    if let Some(ref d_url) = discord_url {
                        let secrets = [d_url.as_str()];
                        Some(
                            post_json_ssrf_safe(
                                d_url,
                                &json!({"content": msg}),
                                Duration::from_secs(8),
                                require_https,
                                allow_private,
                                &secrets,
                            )
                            .await,
                        )
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            let telegram_fut = async {
                if item.claim_telegram {
                    if let (Some(ref tg_url), Some(ref tg_chat)) =
                        (&telegram_url, &telegram_chat_id)
                    {
                        let mut secrets: Vec<&str> = vec![tg_url.as_str()];
                        if let Some(ref tok) = telegram_secret {
                            secrets.push(tok.as_str());
                        }
                        Some(
                            post_json_ssrf_safe(
                                tg_url,
                                &json!({
                                    "chat_id": tg_chat,
                                    "text": msg,
                                    "disable_web_page_preview": true
                                }),
                                Duration::from_secs(8),
                                require_https,
                                allow_private,
                                &secrets,
                            )
                            .await,
                        )
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            let (discord_outcome, telegram_outcome) = tokio::join!(discord_fut, telegram_fut);
            (item, discord_outcome, telegram_outcome)
        });
    }

    let mut dispatched = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        if let Ok(res) = joined {
            dispatched.push(res);
        }
    }

    // Phase 3: Merge outcomes atomically, verifying `fresh["claim_id"] == claim_id` before
    // overwriting non-success state and computing retry backoff from post-HTTP elapsed time (HC-07).
    for (item, discord_outcome, telegram_outcome) in dispatched {
        let mut tx = db.tx_no_bump().await?;
        if tx.is_postgres() {
            tx.query_opt(
                "SELECT pg_advisory_xact_lock(?)",
                &[DbValue::Int(PG_RELEASE_SCAN_ADVISORY_LOCK_KEY)],
            )
            .await?;
        }
        let Some(fresh) = tx
            .query_opt(
                "SELECT discord_notified_at, telegram_notified_at, alert_delivery_json \
                 FROM release_items WHERE id = ?",
                &[DbValue::from(item.id.as_str())],
            )
            .await?
        else {
            tx.commit().await?;
            continue;
        };

        let eff_now = now
            + ChronoDuration::from_std(phase2_start.elapsed())
                .unwrap_or_else(|_| ChronoDuration::zero());
        let eff_now_iso = eff_now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        let existing_d_at = fresh.get_opt_str("discord_notified_at");
        let existing_t_at = fresh.get_opt_str("telegram_notified_at");
        let mut delivery = loads_json(
            fresh.get_opt_str("alert_delivery_json").as_deref(),
            json!({}),
        )
        .as_object()
        .cloned()
        .unwrap_or_default();

        let mut set_discord_at: Option<String> = None;
        let mut set_telegram_at: Option<String> = None;

        if let Some(outcome) = discord_outcome {
            if existing_d_at.is_none() {
                let fresh_claim_id = delivery
                    .get("discord")
                    .and_then(|v| v.get("claim_id"))
                    .and_then(Value::as_str);
                let claim_owned = fresh_claim_id == Some(claim_id.as_str());
                let prev = parse_channel_state(&delivery, "discord");
                match outcome {
                    Ok(code) if (200..300).contains(&code) => {
                        set_discord_at = Some(eff_now_iso.clone());
                        delivery.insert(
                            "discord".into(),
                            json!({
                                "ok": true,
                                "at": eff_now_iso,
                                "attempts": prev.attempts + 1,
                            }),
                        );
                        discord_sent += 1;
                    }
                    Ok(code) if claim_owned => {
                        let attempts = prev.attempts + 1;
                        let is_dl = attempts >= MAX_ALERT_ATTEMPTS;
                        if is_dl {
                            newly_dead_lettered += 1;
                        }
                        let next_at = (!is_dl).then(|| {
                            let delay = compute_retry_backoff_secs(attempts, cfg.backoff_base_secs);
                            (eff_now + ChronoDuration::seconds(delay))
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                        });
                        delivery.insert(
                            "discord".into(),
                            json!({
                                "ok": false,
                                "status": code,
                                "at": eff_now_iso,
                                "attempts": attempts,
                                "dead_letter": is_dl,
                                "next_attempt_at": next_at,
                            }),
                        );
                    }
                    Err(err_msg) if claim_owned => {
                        let attempts = prev.attempts + 1;
                        let is_dl = attempts >= MAX_ALERT_ATTEMPTS;
                        if is_dl {
                            newly_dead_lettered += 1;
                        }
                        let next_at = (!is_dl).then(|| {
                            let delay = compute_retry_backoff_secs(attempts, cfg.backoff_base_secs);
                            (eff_now + ChronoDuration::seconds(delay))
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                        });
                        delivery.insert(
                            "discord".into(),
                            json!({
                                "ok": false,
                                "error": redact_release_secrets(&err_msg, &[]),
                                "at": eff_now_iso,
                                "attempts": attempts,
                                "dead_letter": is_dl,
                                "next_attempt_at": next_at,
                            }),
                        );
                    }
                    _ => {
                        // Claim was superseded by another worker after TTL expiry; do not clobber its active lease!
                    }
                }
            }
        }

        if let Some(outcome) = telegram_outcome {
            if existing_t_at.is_none() {
                let fresh_claim_id = delivery
                    .get("telegram")
                    .and_then(|v| v.get("claim_id"))
                    .and_then(Value::as_str);
                let claim_owned = fresh_claim_id == Some(claim_id.as_str());
                let prev = parse_channel_state(&delivery, "telegram");
                match outcome {
                    Ok(code) if (200..300).contains(&code) => {
                        set_telegram_at = Some(eff_now_iso.clone());
                        delivery.insert(
                            "telegram".into(),
                            json!({
                                "ok": true,
                                "at": eff_now_iso,
                                "attempts": prev.attempts + 1,
                            }),
                        );
                        telegram_sent += 1;
                    }
                    Ok(code) if claim_owned => {
                        let attempts = prev.attempts + 1;
                        let is_dl = attempts >= MAX_ALERT_ATTEMPTS;
                        if is_dl {
                            newly_dead_lettered += 1;
                        }
                        let next_at = (!is_dl).then(|| {
                            let delay = compute_retry_backoff_secs(attempts, cfg.backoff_base_secs);
                            (eff_now + ChronoDuration::seconds(delay))
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                        });
                        delivery.insert(
                            "telegram".into(),
                            json!({
                                "ok": false,
                                "status": code,
                                "at": eff_now_iso,
                                "attempts": attempts,
                                "dead_letter": is_dl,
                                "next_attempt_at": next_at,
                            }),
                        );
                    }
                    Err(err_msg) if claim_owned => {
                        let attempts = prev.attempts + 1;
                        let is_dl = attempts >= MAX_ALERT_ATTEMPTS;
                        if is_dl {
                            newly_dead_lettered += 1;
                        }
                        let next_at = (!is_dl).then(|| {
                            let delay = compute_retry_backoff_secs(attempts, cfg.backoff_base_secs);
                            (eff_now + ChronoDuration::seconds(delay))
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                        });
                        delivery.insert(
                            "telegram".into(),
                            json!({
                                "ok": false,
                                "error": redact_release_secrets(&err_msg, &[]),
                                "at": eff_now_iso,
                                "attempts": attempts,
                                "dead_letter": is_dl,
                                "next_attempt_at": next_at,
                            }),
                        );
                    }
                    _ => {
                        // Claim was superseded by another worker after TTL expiry; do not clobber its active lease!
                    }
                }
            }
        }

        tx.execute(
            "UPDATE release_items \
             SET discord_notified_at = COALESCE(discord_notified_at, ?), \
                 telegram_notified_at = COALESCE(telegram_notified_at, ?), \
                 alert_delivery_json = ? \
             WHERE id = ?",
            &[
                DbValue::from(set_discord_at.as_deref()),
                DbValue::from(set_telegram_at.as_deref()),
                DbValue::from(dumps_json(&Value::Object(delivery))),
                DbValue::from(item.id.as_str()),
            ],
        )
        .await?;
        tx.commit().await?;
    }

    Ok(json!({
        "discord_sent": discord_sent,
        "telegram_sent": telegram_sent,
        "skipped_backoff": skipped_backoff,
        "dead_lettered": dead_lettered + newly_dead_lettered,
        "configured": true,
    }))
}

/// List stored English releases with live `task_status` joined from `tasks`.
pub async fn list_releases(
    db: &Database,
    category: Option<&str>,
    feed_id: Option<&str>,
    limit: usize,
    offset: usize,
) -> Result<Value, DbError> {
    let eff_limit = limit.clamp(1, 200) as i64;
    let eff_offset = offset.min(50_000) as i64;
    let read = db.read().await;

    let mut clauses = vec!["r.status != ?".to_string()];
    let mut params: Vec<DbValue> = vec![DbValue::from(NON_ENGLISH_STATUS)];
    if let Some(cat) = category.map(str::trim).filter(|s| !s.is_empty()) {
        clauses.push("r.category = ?".to_string());
        params.push(DbValue::from(cat));
    }
    if let Some(fid) = feed_id.map(str::trim).filter(|s| !s.is_empty()) {
        clauses.push("r.feed_id = ?".to_string());
        params.push(DbValue::from(fid));
    }
    let where_sql = clauses.join(" AND ");

    let count_sql = format!("SELECT COUNT(*) AS c FROM release_items r WHERE {where_sql}");
    let total = read
        .query_opt(&count_sql, &params)
        .await?
        .map(|r| r.get_i64("c"))
        .unwrap_or(0);

    let mut page_params = params;
    page_params.push(DbValue::Int(eff_limit));
    page_params.push(DbValue::Int(eff_offset));
    let query_sql = format!(
        "SELECT r.id, r.feed_id, r.category, r.title, r.url, r.publisher, r.published_at, \
         r.first_seen_at, r.status, r.task_id, t.status AS task_status \
         FROM release_items r \
         LEFT JOIN tasks t ON t.id = r.task_id \
         WHERE {where_sql} \
         ORDER BY COALESCE(r.published_at, r.first_seen_at) DESC, r.first_seen_at DESC, r.id DESC \
         LIMIT ? OFFSET ?"
    );
    let rows = read.query_all(&query_sql, &page_params).await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get_str("id"),
                "feed_id": r.get_str("feed_id"),
                "category": r.get_str("category"),
                "title": r.get_str("title"),
                "url": r.get_str("url"),
                "publisher": r.get_str("publisher"),
                "published_at": r.get_opt_str("published_at"),
                "first_seen_at": r.get_str("first_seen_at"),
                "status": r.get_str("status"),
                "task_id": r.get_opt_str("task_id"),
                "task_status": r.get_opt_str("task_status"),
            })
        })
        .collect();

    let cat_rows = read
        .query_all(
            "SELECT category, COUNT(*) AS c FROM release_items WHERE status != ? GROUP BY category",
            &[DbValue::from(NON_ENGLISH_STATUS)],
        )
        .await?;
    let cat_counts: HashMap<String, i64> = cat_rows
        .into_iter()
        .map(|r| (r.get_str("category"), r.get_i64("c")))
        .collect();
    let categories: Vec<Value> = RELEASE_CATEGORIES
        .iter()
        .map(|&(id, label)| {
            json!({
                "id": id,
                "label": label,
                "count": cat_counts.get(id).copied().unwrap_or(0),
            })
        })
        .collect();

    Ok(json!({
        "items": items,
        "total": total,
        "limit": eff_limit,
        "offset": eff_offset,
        "categories": categories,
    }))
}

pub async fn feed_statuses(db: &Database, sanitize_errors: bool) -> Result<Vec<Value>, DbError> {
    let read = db.read().await;
    let rows = read
        .query_all("SELECT * FROM release_feed_status", &[])
        .await?;
    let by_id: HashMap<String, Map<String, Value>> = rows
        .into_iter()
        .map(|r| {
            let mut m = Map::new();
            m.insert(
                "last_checked_at".into(),
                json!(r.get_opt_str("last_checked_at")),
            );
            m.insert("last_ok_at".into(), json!(r.get_opt_str("last_ok_at")));
            let err = r.get_opt_str("last_error").map(|e| {
                if sanitize_errors {
                    "Feed temporarily unavailable".to_string()
                } else {
                    e
                }
            });
            m.insert("last_error".into(), json!(err));
            m.insert("last_new_count".into(), json!(r.get_i64("last_new_count")));
            m.insert("total_items".into(), json!(r.get_i64("total_items")));
            (r.get_str("feed_id"), m)
        })
        .collect();

    let out = FEEDS
        .iter()
        .map(|f| {
            let st = by_id.get(f.id);
            let configured = f
                .requires_env
                .is_none_or(|k| !std::env::var(k).unwrap_or_default().trim().is_empty());
            json!({
                "id": f.id,
                "name": f.name,
                "publisher": f.publisher,
                "category": f.category,
                "configured": configured,
                "enabled": configured,
                "source_url": f.url,
                "last_checked_at": st.and_then(|m| m.get("last_checked_at")).cloned().unwrap_or(Value::Null),
                "last_ok_at": st.and_then(|m| m.get("last_ok_at")).cloned().unwrap_or(Value::Null),
                "last_error": st.and_then(|m| m.get("last_error")).cloned().unwrap_or(Value::Null),
                "last_new_count": st.and_then(|m| m.get("last_new_count")).cloned().unwrap_or(json!(0)),
                "total_items": st.and_then(|m| m.get("total_items")).cloned().unwrap_or(json!(0)),
            })
        })
        .collect();
    Ok(out)
}

pub async fn atom_entries(db: &Database, limit: usize) -> Result<Vec<FeedEntry>, DbError> {
    let read = db.read().await;
    let rows = read
        .query_all(
            "SELECT id, category, title, url, publisher, published_at, first_seen_at \
             FROM release_items WHERE status != ? \
             ORDER BY COALESCE(published_at, first_seen_at) DESC, first_seen_at DESC LIMIT ?",
            &[
                DbValue::from(NON_ENGLISH_STATUS),
                DbValue::Int(limit.clamp(1, 200) as i64),
            ],
        )
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| FeedEntry {
            key: format!("release-{}", r.get_str("id")),
            updated: r
                .get_opt_str("published_at")
                .or_else(|| r.get_opt_str("first_seen_at"))
                .unwrap_or_else(|| crate::feed::EPOCH.to_string()),
            term: format!("release_{}", r.get_str("category")),
            title: r.get_str("title"),
            path: "/releases".to_string(),
            href: Some(r.get_str("url")),
            summary: format!("{} · {}", r.get_str("publisher"), r.get_str("category")),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_based_english_classifier_matches_v27() {
        assert!(is_english_title("Union Budget 2026-27 Demand for Grants"));
        assert!(is_english_title(
            "Launch of the PM-KISAN (पीएम-किसान) portal for farmers"
        ));
        assert!(!is_english_title("PM-KISAN (पीएम किसान की किस्त जारी)"));
        assert!(!is_english_title("प्रेस विज्ञप्ति: नई योजना की घोषणा"));
    }

    #[tokio::test]
    async fn release_bootstrap_guard_and_live_task_status_join() {
        let db = Database::open_in_memory().await.expect("db");
        let item = ReleaseItem {
            id: ReleaseItem::compute_id("https://cag.gov.in/en/audit-report/details/999"),
            feed_id: "cag".into(),
            category: "audit".into(),
            title: "Union Government Audit Report No. 1 of 2026".into(),
            url: "https://cag.gov.in/en/audit-report/details/999".into(),
            publisher: "CAG".into(),
            published_at: Some("2026-11-20T00:00:00Z".into()),
        };

        // 0-item scan must NOT consume bootstrap baseline
        let r0 = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "cag".into(),
                items: vec![],
                error: None,
                skipped: false,
            }],
        )
        .await
        .expect("0-item");
        assert_eq!(r0["new_count"], json!(0));

        // First real scan is baseline -> 0 alerts / new_items
        let r1 = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "cag".into(),
                items: vec![item],
                error: None,
                skipped: false,
            }],
        )
        .await
        .expect("baseline");
        assert_eq!(r1["new_count"], json!(0));

        // Second scan with a new item -> recorded as 'new'
        let item2 = ReleaseItem {
            id: ReleaseItem::compute_id("https://cag.gov.in/en/audit-report/details/1000"),
            feed_id: "cag".into(),
            category: "audit".into(),
            title: "Union Government Audit Report No. 2 of 2026".into(),
            url: "https://cag.gov.in/en/audit-report/details/1000".into(),
            publisher: "CAG".into(),
            published_at: Some("2026-11-21T00:00:00Z".into()),
        };
        let r2 = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "cag".into(),
                items: vec![item2],
                error: None,
                skipped: false,
            }],
        )
        .await
        .expect("second");
        assert_eq!(r2["new_count"], json!(1));

        let listed = list_releases(&db, None, None, 20, 0).await.expect("list");
        assert_eq!(listed["total"], json!(2));
    }

    #[test]
    fn d31_bsec2_redacts_feed_discord_and_telegram_credentials() {
        let feed_err = "error sending request for url (https://api.data.gov.in/lists?format=json&api-key=SUPERSECRETKEY999): timed out";
        let scrubbed_feed = redact_release_secrets(feed_err, &["SUPERSECRETKEY999"]);
        assert!(
            !scrubbed_feed.contains("SUPERSECRETKEY999"),
            "got {scrubbed_feed}"
        );
        assert!(scrubbed_feed.contains("[REDACTED]"));

        let discord_err =
            "POST https://discord.com/api/webhooks/1234567890/AbCdEfGhIjKlMnOpQrStUvWxYz failed";
        let scrubbed_discord = redact_release_secrets(discord_err, &[]);
        assert!(
            !scrubbed_discord.contains("AbCdEfGhIjKlMnOpQrStUvWxYz"),
            "got {scrubbed_discord}"
        );

        let tg_err =
            "POST https://api.telegram.org/bot123456789:AAHsecretToken_9999999/sendMessage refused";
        let scrubbed_tg = redact_release_secrets(tg_err, &[]);
        assert!(
            !scrubbed_tg.contains("AAHsecretToken_9999999"),
            "got {scrubbed_tg}"
        );
    }

    #[tokio::test]
    async fn d31_store_results_redacts_secrets_in_db_and_summary() {
        let db = Database::open_in_memory().await.expect("db");
        let summary = store_results(
            &db,
            &[FeedScanResult {
                feed_id: "data-gov-in".into(),
                items: vec![],
                error: Some(
                    "Fetch failed: https://api.data.gov.in/lists?format=json&api-key=TOPSECRET1234"
                        .into(),
                ),
                skipped: false,
            }],
        )
        .await
        .expect("store");
        let sum_str = summary.to_string();
        assert!(
            !sum_str.contains("TOPSECRET1234"),
            "summary leaked key: {sum_str}"
        );

        let statuses = feed_statuses(&db, false).await.expect("statuses");
        let st_str = json!(statuses).to_string();
        assert!(
            !st_str.contains("TOPSECRET1234"),
            "DB status leaked key: {st_str}"
        );
    }

    #[tokio::test]
    async fn bsec3_ssrf_blocks_private_and_metadata_ips() {
        let err_loopback = fetch_url_ssrf_safe_bounded(
            "https://127.0.0.1/feed.xml",
            MAX_FEED_BYTES,
            Duration::from_secs(2),
            MAX_FEED_REDIRECTS,
            true,
            false,
            &[],
        )
        .await
        .expect_err("must block loopback");
        assert!(
            err_loopback.to_ascii_lowercase().contains("ssrf")
                || err_loopback.to_ascii_lowercase().contains("private")
                || err_loopback.to_ascii_lowercase().contains("public")
        );

        let err_meta = fetch_url_ssrf_safe_bounded(
            "https://169.254.169.254/latest/meta-data/",
            MAX_FEED_BYTES,
            Duration::from_secs(2),
            MAX_FEED_REDIRECTS,
            true,
            false,
            &[],
        )
        .await
        .expect_err("must block metadata IP");
        assert!(!err_meta.is_empty());

        let err_http = fetch_url_ssrf_safe_bounded(
            "http://example.com/feed.xml",
            MAX_FEED_BYTES,
            Duration::from_secs(2),
            MAX_FEED_REDIRECTS,
            true,
            false,
            &[],
        )
        .await
        .expect_err("must require https");
        assert!(!err_http.is_empty());

        // Verify redirect hop limit enforcement & that webhook POSTs never follow redirects (Policy::none)
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/loop\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let err_redir = fetch_url_ssrf_safe_bounded(
            &format!("http://{addr}/start"),
            MAX_FEED_BYTES,
            Duration::from_secs(3),
            2,
            false,
            true,
            &[],
        )
        .await
        .expect_err("must enforce max_redirects");
        assert!(err_redir.contains("Too many redirects"), "got {err_redir}");

        let post_status = post_json_ssrf_safe(
            &format!("http://{addr}/webhook"),
            &json!({"content": "hi"}),
            Duration::from_secs(3),
            false,
            true,
            &[],
        )
        .await
        .expect("POST must return 302 without following redirect");
        assert_eq!(post_status, 302);
    }

    #[tokio::test]
    async fn d86_bounded_streaming_rejects_oversized_content_length_and_chunked_body() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        // 1. Server advertising oversized Content-Length
        let listener1 = TcpListener::bind("127.0.0.1:0").await.expect("bind1");
        let addr1 = listener1.local_addr().expect("addr1");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener1.accept().await {
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\nhello")
                    .await;
            }
        });
        let err1 = fetch_url_ssrf_safe_bounded(
            &format!("http://{addr1}/huge"),
            1024,
            Duration::from_secs(3),
            3,
            false,
            true,
            &[],
        )
        .await
        .expect_err("must reject large Content-Length");
        assert!(err1.contains("MAX_FEED_BYTES"), "got {err1}");

        // 2. Server streaming chunked body exceeding limit without Content-Length
        let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
        let addr2 = listener2.local_addr().expect("addr2");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener2.accept().await {
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .await;
                let chunk = "A".repeat(600);
                let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                for _ in 0..5 {
                    if sock.write_all(frame.as_bytes()).await.is_err() {
                        break;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            }
        });
        let err2 = fetch_url_ssrf_safe_bounded(
            &format!("http://{addr2}/chunked"),
            1024,
            Duration::from_secs(3),
            3,
            false,
            true,
            &[],
        )
        .await
        .expect_err("must abort oversized chunked stream");
        assert!(err2.contains("MAX_FEED_BYTES"), "got {err2}");

        // 3. Server returning small valid body succeeds
        let listener3 = TcpListener::bind("127.0.0.1:0").await.expect("bind3");
        let addr3 = listener3.local_addr().expect("addr3");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener3.accept().await {
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                    .await;
            }
        });
        let ok = fetch_url_ssrf_safe_bounded(
            &format!("http://{addr3}/small"),
            1024,
            Duration::from_secs(3),
            3,
            false,
            true,
            &[],
        )
        .await
        .expect("small ok");
        assert_eq!(ok, b"hello");
    }

    #[tokio::test]
    async fn d83_d85_concurrent_alert_claim_no_duplicates_no_clobber_and_fair_retry_queue() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let db = Database::open_in_memory().await.expect("db");
        let base_ts = DateTime::parse_from_rfc3339("2026-12-01T10:00:00Z")
            .expect("ts")
            .with_timezone(&Utc);

        // Insert 12 queued release items (2 older + 10 newer)
        {
            let mut tx = db.tx().await.expect("tx");
            for i in 0..12 {
                let ts = (base_ts + ChronoDuration::minutes(i))
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                let id = format!("rel-item-{i:02}");
                let url = format!("https://cag.gov.in/en/audit-report/details/{}", 5000 + i);
                tx.execute(
                    "INSERT INTO release_items \
                     (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                     VALUES (?, 'cag', 'audit', ?, ?, 'CAG', ?, 'queued')",
                    &[
                        DbValue::from(id.as_str()),
                        DbValue::from(format!("Audit Report {i:02}")),
                        DbValue::from(url.as_str()),
                        DbValue::from(ts.as_str()),
                    ],
                )
                .await
                .expect("insert");
            }
            tx.commit().await.expect("commit");
        }

        // Mock Discord server that FAILS (500) on items 00..=09 and SUCCEEDS (200) on items 10..=11,
        // and mock Telegram server that ALWAYS succeeds (200) with a brief delay to exercise concurrency.
        let discord_hits = Arc::new(AtomicUsize::new(0));
        let telegram_hits = Arc::new(AtomicUsize::new(0));

        let d_listener = TcpListener::bind("127.0.0.1:0").await.expect("d_bind");
        let d_addr = d_listener.local_addr().expect("d_addr");
        let d_hits_srv = Arc::clone(&discord_hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = d_listener.accept().await {
                let hits = Arc::clone(&d_hits_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    hits.fetch_add(1, Ordering::SeqCst);
                    let ok = req.contains("Audit Report 10") || req.contains("Audit Report 11");
                    let resp = if ok {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                    } else {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nfail"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let t_listener = TcpListener::bind("127.0.0.1:0").await.expect("t_bind");
        let t_addr = t_listener.local_addr().expect("t_addr");
        let t_hits_srv = Arc::clone(&telegram_hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = t_listener.accept().await {
                let hits = Arc::clone(&t_hits_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                });
            }
        });

        let cfg1 = AlertDeliveryConfig {
            discord_url: Some(format!("http://{d_addr}/discord")),
            telegram_url: Some(format!(
                "http://{t_addr}/bot123456:SECRETTOKEN999999/sendMessage"
            )),
            telegram_chat_id: Some("chat-1".into()),
            telegram_secret: Some("123456:SECRETTOKEN999999".into()),
            require_https: false,
            allow_private: true,
            batch_limit_per_channel: 10,
            backoff_base_secs: 300,
            now: base_ts + ChronoDuration::hours(1),
        };

        // Run TWO overlapping scans concurrently (D-83): total Telegram deliveries across both
        // concurrent scans for all 12 items must be EXACTLY 12 (zero duplicates!).
        let (r1, r2) = tokio::join!(
            send_or_retry_alerts_with_config(&db, &cfg1),
            send_or_retry_alerts_with_config(&db, &cfg1)
        );
        let r1 = r1.expect("r1");
        let r2 = r2.expect("r2");
        let total_tg =
            r1["telegram_sent"].as_u64().unwrap_or(0) + r2["telegram_sent"].as_u64().unwrap_or(0);
        let total_dc =
            r1["discord_sent"].as_u64().unwrap_or(0) + r2["discord_sent"].as_u64().unwrap_or(0);
        assert_eq!(
            total_tg, 12,
            "all 12 Telegram alerts delivered with zero duplicates"
        );
        assert_eq!(telegram_hits.load(Ordering::SeqCst), 12);
        // Because the 10 failing Discord items (00..09) get backed off immediately on scan 1,
        // the remaining 2 healthy items (10..11) are NOT starved and succeed on Discord!
        assert_eq!(
            total_dc, 2,
            "healthy Discord items must not be starved by 10 failing items"
        );

        // Verify committed timestamp is preserved and cannot be overwritten on subsequent scans
        let saved_ts = {
            let r = db.read().await;
            r.query_opt(
                "SELECT discord_notified_at FROM release_items WHERE id = 'rel-item-10'",
                &[],
            )
            .await
            .expect("q")
            .expect("row")
            .get_opt_str("discord_notified_at")
            .expect("notified_at")
        };

        // Advance time through remaining retries until items 00..09 reach dead_letter (D-85)
        for step in 1..=MAX_ALERT_ATTEMPTS {
            let mut cfg_next = cfg1.clone();
            cfg_next.now = base_ts + ChronoDuration::hours(1 + (step as i64) * 2);
            let _ = send_or_retry_alerts_with_config(&db, &cfg_next)
                .await
                .expect("retry");
        }
        let check_row = {
            let r = db.read().await;
            let row0 = r
                .query_opt(
                    "SELECT alert_delivery_json FROM release_items WHERE id = 'rel-item-00'",
                    &[],
                )
                .await
                .expect("q0")
                .expect("r0");
            let row10 = r
                .query_opt(
                    "SELECT discord_notified_at FROM release_items WHERE id = 'rel-item-10'",
                    &[],
                )
                .await
                .expect("q10")
                .expect("r10");
            (
                row0.get_str("alert_delivery_json"),
                row10.get_opt_str("discord_notified_at").unwrap_or_default(),
            )
        };
        let dl_json: Value = serde_json::from_str(&check_row.0).expect("json");
        assert_eq!(dl_json["discord"]["dead_letter"], json!(true));
        assert_eq!(dl_json["discord"]["attempts"], json!(MAX_ALERT_ATTEMPTS));
        assert!(!check_row.0.contains("SECRETTOKEN999999"));
        assert_eq!(
            check_row.1, saved_ts,
            "committed timestamp must never change"
        );
    }

    #[test]
    fn f128_parse_rss_prefers_atom_published_over_updated_and_keeps_valid_fallback() {
        let feed = ReleaseFeed {
            id: "test-atom",
            name: "Test Atom",
            publisher: "RBI",
            url: "https://www.rbi.org.in/rss.xml",
            kind: "atom",
            category: "circular",
            hosts: &["rbi.org.in"],
            exclude_pattern: None,
            requires_env: None,
            classify_titles: false,
        };
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <title>Reserve Bank Notification on Sovereign Gold Bonds</title>
    <link href="https://rbi.org.in/scripts/NotificationUser.aspx?Id=101" />
    <published>2026-08-01T10:00:00Z</published>
    <updated>2026-10-15T12:00:00Z</updated>
  </entry>
  <entry>
    <title>Reserve Bank Circular Updated Date Only</title>
    <link href="https://rbi.org.in/scripts/NotificationUser.aspx?Id=102" />
    <published>not-a-valid-date</published>
    <updated>2026-09-12T08:30:00Z</updated>
  </entry>
</feed>"#;
        let items = parse_rss(xml, &feed).expect("parse atom");
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[0].published_at.as_deref(),
            Some("2026-08-01T10:00:00Z"),
            "F128: must use Atom <published> over <updated>"
        );
        assert_eq!(
            items[1].published_at.as_deref(),
            Some("2026-09-12T08:30:00Z"),
            "F128: must fall back to valid <updated> if <published> is invalid"
        );
    }

    #[tokio::test]
    async fn f130_alert_delivery_cursor_reaches_past_first_500_rows() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let db = Database::open_in_memory().await.expect("db");
        let base_ts = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .expect("ts")
            .with_timezone(&Utc);
        let dead_json = json!({
            "discord": {
                "dead_letter": true,
                "attempts": MAX_ALERT_ATTEMPTS,
                "next_retry_at": "2099-01-01T00:00:00Z"
            }
        })
        .to_string();

        {
            let mut tx = db.tx().await.expect("tx");
            for i in 0..512 {
                let ts = (base_ts + ChronoDuration::seconds(i))
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                let id = format!("rel-cursor-{i:04}");
                let url = format!("https://cag.gov.in/en/audit-report/details/{}", 9000 + i);
                if i < 510 {
                    tx.execute(
                        "INSERT INTO release_items \
                         (id, feed_id, category, title, url, publisher, first_seen_at, status, alert_delivery_json) \
                         VALUES (?, 'cag', 'audit', ?, ?, 'CAG', ?, 'queued', ?)",
                        &[
                            DbValue::from(id.as_str()),
                            DbValue::from(format!("Dead-lettered Report {i:04}")),
                            DbValue::from(url.as_str()),
                            DbValue::from(ts.as_str()),
                            DbValue::from(dead_json.as_str()),
                        ],
                    )
                    .await
                    .expect("insert dead row");
                } else {
                    tx.execute(
                        "INSERT INTO release_items \
                         (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                         VALUES (?, 'cag', 'audit', ?, ?, 'CAG', ?, 'queued')",
                        &[
                            DbValue::from(id.as_str()),
                            DbValue::from(format!("Tail Eligible Report {i:04}")),
                            DbValue::from(url.as_str()),
                            DbValue::from(ts.as_str()),
                        ],
                    )
                    .await
                    .expect("insert eligible tail row");
                }
            }
            tx.commit().await.expect("commit");
        }

        let delivered = Arc::new(AtomicUsize::new(0));
        let delivered_srv = delivered.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let delivered_req = delivered_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    delivered_req.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });

        let cfg = AlertDeliveryConfig {
            discord_url: Some(format!("http://{addr}/webhook")),
            telegram_url: None,
            telegram_chat_id: None,
            telegram_secret: None,
            require_https: false,
            allow_private: true,
            batch_limit_per_channel: 5,
            backoff_base_secs: 60,
            now: base_ts + ChronoDuration::hours(1),
        };
        let res = send_or_retry_alerts_with_config(&db, &cfg)
            .await
            .expect("send alerts");
        assert_eq!(
            res["discord_sent"],
            json!(2),
            "F130: cursor pagination must scan past 500 dead-lettered rows to send tail items: {res}"
        );
        assert_eq!(delivered.load(Ordering::SeqCst), 2);
        srv.abort();
    }

    #[tokio::test]
    async fn hc13_vw02_rss_tag_stack_full_doctype_redirect_hosts_and_feed_statuses() {
        let feed = &FEEDS[0]; // pib.gov.in

        // 1. Nested <source><title> / <media:title> must NOT corrupt item title/link (HC-13).
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/">
          <channel>
            <item>
              <title>Union Budget Expenditure Report 2026</title>
              <link>https://pib.gov.in/PressReleasePage.aspx?PRID=99999</link>
              <source url="https://evil.example"><title>Nested Source Noise</title></source>
              <media:content url="https://evil.example/img.png"><media:title>Nested Media Title</media:title></media:content>
            </item>
          </channel>
        </rss>"#;
        let items = parse_rss(xml, feed).expect("parse_rss");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "Union Budget Expenditure Report 2026");
        assert_eq!(
            items[0].url,
            "https://pib.gov.in/PressReleasePage.aspx?PRID=99999"
        );

        // 2. DOCTYPE placed past 4096 bytes of leading comments must STILL be rejected (HC-13).
        let mut late_doctype = vec![b' '; 5000];
        late_doctype.extend_from_slice(b"<!DOCTYPE rss><rss><channel></channel></rss>");
        assert!(
            parse_rss(&late_doctype, feed).is_err(),
            "late DOCTYPE past 4KB must be rejected"
        );

        // 3. Redirect host-boundary allowlist blocks redirects outside allowed_hosts (HC-13).
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: http://localhost:9/evil\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
            }
        });
        let err = fetch_url_ssrf_safe_bounded_with_hosts(
            &format!("http://{addr}/feed"),
            MAX_FEED_BYTES,
            Duration::from_secs(5),
            3,
            false,
            true,
            &[],
            Some(&["127.0.0.1"]),
        )
        .await
        .expect_err("disallowed redirect host must fail");
        assert!(err.contains("disallowed feed host"), "got: {err}");
        srv.abort();

        // 4. VW-02: feed_statuses emits `enabled` and `source_url` alongside `configured`.
        let db = Database::open_in_memory().await.expect("db");
        let statuses = feed_statuses(&db, true).await.expect("feed_statuses");
        assert!(!statuses.is_empty());
        let pib = statuses
            .iter()
            .find(|f| f["id"] == "pib")
            .expect("pib feed");
        assert_eq!(pib["configured"], json!(true));
        assert_eq!(pib["enabled"], json!(true));
        assert_eq!(pib["source_url"], json!(FEEDS[0].url));
    }

    #[tokio::test]
    async fn clean_link_strips_leading_slash_on_sebi_and_queue_release_handles_cag_cdn_and_rbi_manual_only(
    ) {
        let sebi_feed = FEEDS.iter().find(|f| f.id == "sebi").expect("sebi feed");
        let fixed = clean_link(
            "/https://www.sebi.gov.in/sebi_data/attachdocs/dec-2026/sample.pdf",
            "https://www.sebi.gov.in/sebirss.xml",
            sebi_feed,
        );
        assert_eq!(
            fixed.as_deref(),
            Some("https://www.sebi.gov.in/sebi_data/attachdocs/dec-2026/sample.pdf")
        );

        let db = Database::open_in_memory().await.expect("db");
        let mut tx = db.tx().await.expect("tx");
        tx.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
             VALUES ('mis-jr', 'just-released', 'Just Released', 'desc', 'disclosure', 'S1', 'Union of India', 'CAG', '2026-12-01T00:00:00Z')",
            &[],
        )
        .await
        .expect("insert mission");
        tx.execute(
            "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
             VALUES ('rel-rbi-1', 'rbi-publications', 'dataset', 'RBI Table 14', 'https://www.rbi.org.in/scripts/AnnualReportPublications.aspx?Id=1', 'RBI', '2026-12-05T01:00:00Z', 'new')",
            &[],
        )
        .await
        .expect("insert rbi");
        tx.execute(
            "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
             VALUES ('rel-cag-1', 'cag', 'audit', 'CAG Report 12 of 2026', 'https://cag.gov.in/en/audit-report/details/125861', 'CAG', '2026-12-05T01:01:00Z', 'new')",
            &[],
        )
        .await
        .expect("insert cag");
        tx.commit().await.expect("commit");

        let res = queue_release_tasks(&db).await.expect("queue_release_tasks");
        assert_eq!(
            res["queued_count"],
            json!(1),
            "only CAG should be auto-queued: {res}"
        );

        let read = db.read().await;
        let rbi_row = read
            .query_opt(
                "SELECT status, task_id FROM release_items WHERE id = 'rel-rbi-1'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rbi_row.get_str("status"), "manual_only");
        assert_eq!(rbi_row.get_opt_str("task_id"), None);

        let cag_task = read
            .query_opt(
                "SELECT payload_json, instructions FROM tasks WHERE id = 'tsk-sw-s1-rel-rel-cag-1'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert!(cag_task.get_str("payload_json").contains(CAG_PDF_CDN_HOST));
        assert!(cag_task.get_str("instructions").contains(CAG_PDF_CDN_HOST));
    }

    #[test]
    fn audit_f09_f10_atom_link_unescaping_rel_precedence_no_doubling_clean_link_and_clean_text() {
        let sebi_feed = ReleaseFeed {
            id: "sebi-test",
            name: "SEBI test",
            publisher: "SEBI",
            url: "https://www.sebi.gov.in/sebirss.xml",
            kind: "rss",
            category: "regulation",
            hosts: &["www.sebi.gov.in"],
            exclude_pattern: None,
            requires_env: None,
            classify_titles: false,
        };
        let atom_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <title>SEBI Circular on Mutual Funds 2026</title>
    <link rel="self" href="https://www.sebi.gov.in/self/1"/>
    <link rel="alternate" href="https://www.sebi.gov.in/web/?ModId=6&amp;PRID=123"/>
  </entry>
  <entry>
    <title>SEBI Order With Both Href And Text</title>
    <link href="https://www.sebi.gov.in/web/?ModId=7&amp;PRID=456">https://www.sebi.gov.in/web/?ModId=7&amp;PRID=456</link>
  </entry>
</feed>"#;
        let parsed = parse_rss(atom_xml, &sebi_feed).expect("parse atom");
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed[0].url, "https://www.sebi.gov.in/web/?ModId=6&PRID=123",
            "must unescape &amp; and prefer rel=alternate over rel=self"
        );
        assert_eq!(
            parsed[1].url, "https://www.sebi.gov.in/web/?ModId=7&PRID=456",
            "must not double URL when both href attr and element text exist"
        );

        // Finding #10: clean_link handles multiple leading slashes before https://
        assert_eq!(
            clean_link(
                "//https://www.sebi.gov.in/sebi_data/doc.pdf",
                sebi_feed.url,
                &sebi_feed
            )
            .as_deref(),
            Some("https://www.sebi.gov.in/sebi_data/doc.pdf")
        );
        // Finding #10: clean_text does not double-unescape `&amp;lt;tag&amp;gt;` into `<tag>`
        assert_eq!(
            clean_text("Report &amp;lt;script&amp;gt; <b>Title</b>"),
            "Report &lt;script&gt; Title"
        );
    }

    #[tokio::test]
    async fn audit_f11_queue_release_tasks_total_tasks_excludes_hidden_and_quarantined() {
        let db = Database::open_in_memory().await.expect("db");
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
                 VALUES ('mis-jr11', 'just-released', 'Just Released', 'desc', 'disclosure', 'S1', 'Union of India', 'CAG', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("mission");
            // Hidden non_english release item + linked task
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, created_at, updated_at) \
                 VALUES ('tsk-hidden-1', 'mis-jr11', 'just-released', 'S1', 'anomaly_scan', 'Hidden Task', 'inst', 'queued', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("hidden task");
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status, task_id) \
                 VALUES ('rel-noneng', 'cag', 'audit', 'Hindi Title', 'https://cag.gov.in/en/audit-report/details/1', 'CAG', '2026-12-01T00:00:00Z', 'non_english', 'tsk-hidden-1')",
                &[],
            )
            .await
            .expect("non_english rel");
            // Task whose finding is quarantined
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, created_at, updated_at) \
                 VALUES ('tsk-qfind-1', 'mis-jr11', 'just-released', 'S1', 'anomaly_scan', 'Quarantined Finding Task', 'inst', 'completed', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("qfind task");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, quarantined, created_at) \
                 VALUES ('fnd-q11', 'mis-jr11', 'just-released', 'disclosure', 'tsk-qfind-1', 'S1', 'Q', 'S', 'E', 'Union', '2024-25', 0.0, 'high', 'S1', 'https://cag.gov.in', 'alice', 'quarantined', 1, '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("q finding");
            // One valid new CAG item to trigger queue_release_tasks total_tasks recalculation
            tx.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) \
                 VALUES ('rel-cag-11', 'cag', 'audit', 'CAG Audit Report 11 of 2026', 'https://cag.gov.in/en/audit-report/details/111111', 'CAG', '2026-12-05T01:01:00Z', 'new')",
                &[],
            )
            .await
            .expect("new cag");
            tx.commit().await.expect("commit");
        }
        let res = queue_release_tasks(&db).await.expect("queue");
        assert_eq!(res["queued_count"], json!(1));
        let read = db.read().await;
        let total_tasks = read
            .query_opt(
                "SELECT total_tasks FROM missions WHERE id = 'mis-jr11'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get_i64("total_tasks");
        assert_eq!(
            total_tasks, 1,
            "missions.total_tasks must exclude non_english hidden tasks and quarantined-finding tasks"
        );
    }
}
