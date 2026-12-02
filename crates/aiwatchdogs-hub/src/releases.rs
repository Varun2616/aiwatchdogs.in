//! Official government release watcher (CAG, PIB, RBI, SEBI, data.gov.in):
//! SSRF-safe async feed scanning, 0-item bootstrap guard, word-based English filtering,
//! Stage 1 S1 task queuing into `just-released`, per-destination Discord/Telegram delivery state
//! with retry, and live `task_status` joins.

use crate::db::{
    dumps_json, loads_json, utc_now_iso, Database, DbError, DbValue,
    PG_RELEASE_SCAN_ADVISORY_LOCK_KEY,
};
use crate::feed::FeedEntry;
use aiwatchdogs_core::safety::{compute_sha256, scrub_pii, validate_safe_http_url_opts};
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::Duration;
use url::Url;

pub const RELEASES_PROJECT_SLUG: &str = "just-released";
pub const NON_ENGLISH_STATUS: &str = "non_english";
pub const RELEASE_LANGUAGE_RULE_KEY: &str = "release_language_rule";
pub const RELEASE_LANGUAGE_RULE_VERSION: i64 = 1;
pub const MAX_FEED_BYTES: usize = 3 * 1024 * 1024;
pub const MAX_ITEMS_PER_FEED: usize = 200;
pub const MAX_TITLE_CHARS: usize = 300;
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
        classify_titles: false,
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
        Regex::new(r#"(?is)<a\s+[^>]*href=["']([^"']+/audit-report/details/\d+[^"']*)["'][^>]*>(.*?)</a>"#)
            .expect("regex")
    })
}

fn clean_text(raw: &str) -> String {
    let stripped = tag_re().replace_all(raw, " ");
    let collapsed = ws_re().replace_all(&stripped, " ");
    let unescaped = collapsed
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ");
    let scrubbed = scrub_pii(unescaped.trim());
    scrubbed.chars().take(MAX_TITLE_CHARS).collect::<String>().trim().to_string()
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
        } else if !word.is_empty() && !ch.is_whitespace() && !ch.is_ascii_punctuation() && !ch.is_numeric() {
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
        if feed.category == "press" && data_re().is_match(title) {
            return "dataset".to_string();
        }
    }
    feed.category.to_string()
}

fn clean_link(raw: &str, base: &str, feed: &ReleaseFeed) -> Option<String> {
    let href = raw.trim();
    if href.is_empty() {
        return None;
    }
    let base_url = Url::parse(base).ok()?;
    let joined = base_url.join(href).ok()?;
    let mut url_str = joined.to_string();
    if let Some(rest) = url_str.strip_prefix("http://") {
        url_str = format!("https://{rest}");
    }
    let safe = validate_safe_http_url_opts(&url_str, true, false, 2048).ok()?;
    let parsed = Url::parse(&safe).ok()?;
    let host = parsed.host_str()?.trim_end_matches('.').to_ascii_lowercase();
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

pub fn parse_rss(body: &[u8], feed: &ReleaseFeed) -> Result<Vec<ReleaseItem>, String> {
    let lower_head = String::from_utf8_lossy(&body[..body.len().min(4096)]).to_ascii_lowercase();
    let lower_all = String::from_utf8_lossy(body).to_ascii_lowercase();
    if lower_head.contains("<!doctype") || lower_all.contains("<!entity") {
        return Err("feed declares a DOCTYPE/ENTITY; refusing to parse".to_string());
    }
    let mut reader = Reader::from_reader(body);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut in_item = false;
    let mut current_tag = String::new();
    let mut title = String::new();
    let mut link = String::new();
    let mut pub_date = String::new();
    let mut items = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if name == "item" || name == "entry" {
                    in_item = true;
                    title.clear();
                    link.clear();
                    pub_date.clear();
                } else if in_item {
                    current_tag = name.clone();
                    if name == "link" && link.is_empty() {
                        for attr in e.attributes().flatten() {
                            if attr.key.as_ref() == b"href" {
                                link = String::from_utf8_lossy(&attr.value).into_owned();
                            }
                        }
                    }
                }
            }
            Ok(Event::Empty(e)) if in_item => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if name == "link" && link.is_empty() {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"href" {
                            link = String::from_utf8_lossy(&attr.value).into_owned();
                        }
                    }
                }
            }
            Ok(Event::Text(e)) if in_item => {
                let txt = e.decode().map(|c| c.into_owned()).unwrap_or_default();
                match current_tag.as_str() {
                    "title" => title.push_str(&txt),
                    "link" => link.push_str(&txt),
                    "pubdate" | "published" | "updated" => pub_date.push_str(&txt),
                    _ => {}
                }
            }
            Ok(Event::GeneralRef(e)) if in_item => {
                let txt = if let Ok(Some(ch)) = e.resolve_char_ref() {
                    ch.to_string()
                } else if let Ok(name) = e.decode() {
                    quick_xml::escape::resolve_xml_entity(&name)
                        .unwrap_or_default()
                        .to_string()
                } else {
                    String::new()
                };
                match current_tag.as_str() {
                    "title" => title.push_str(&txt),
                    "link" => link.push_str(&txt),
                    "pubdate" | "published" | "updated" => pub_date.push_str(&txt),
                    _ => {}
                }
            }
            Ok(Event::CData(e)) if in_item => {
                let txt = String::from_utf8_lossy(&e).into_owned();
                match current_tag.as_str() {
                    "title" => title.push_str(&txt),
                    "link" => link.push_str(&txt),
                    "pubdate" | "published" | "updated" => pub_date.push_str(&txt),
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if name == "item" || name == "entry" {
                    in_item = false;
                    let cleaned_title = clean_text(&title);
                    if cleaned_title.len() >= 6 && is_english_title(&cleaned_title) {
                        if let Some(url) = clean_link(&link, feed.url, feed) {
                            let category = classify(feed, &cleaned_title);
                            let id = ReleaseItem::compute_id(&url);
                            let published_at = if pub_date.trim().is_empty() {
                                None
                            } else {
                                chrono::DateTime::parse_from_rfc2822(pub_date.trim())
                                    .or_else(|_| chrono::DateTime::parse_from_rfc3339(pub_date.trim()))
                                    .ok()
                                    .map(|dt| {
                                        dt.with_timezone(&chrono::Utc)
                                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                                    })
                            };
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
                } else if in_item && current_tag == name {
                    current_tag.clear();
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
    let parsed: Value = serde_json::from_slice(body).map_err(|e| format!("JSON parse error: {e}"))?;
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

/// Asynchronously scan all configured official feeds with bounded timeouts & size caps.
pub async fn scan_feeds() -> Vec<FeedScanResult> {
    let client = match reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return FEEDS
                .iter()
                .map(|f| FeedScanResult {
                    feed_id: f.id.to_string(),
                    items: Vec::new(),
                    error: Some(format!("HTTP client error: {e}")),
                    skipped: false,
                })
                .collect();
        }
    };

    let mut handles = Vec::new();
    for feed in FEEDS {
        let cli = client.clone();
        handles.push(tokio::spawn(async move { scan_single_feed(&cli, feed).await }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            results.push(res);
        }
    }
    results
}

async fn scan_single_feed(client: &reqwest::Client, feed: &ReleaseFeed) -> FeedScanResult {
    let mut url = feed.url.to_string();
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
        url = format!("{url}&api-key={trimmed}");
    }

    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            return FeedScanResult {
                feed_id: feed.id.to_string(),
                items: Vec::new(),
                error: Some(format!("Fetch failed: {e}")),
                skipped: false,
            };
        }
    };
    if !resp.status().is_success() {
        return FeedScanResult {
            feed_id: feed.id.to_string(),
            items: Vec::new(),
            error: Some(format!("HTTP {}", resp.status().as_u16())),
            skipped: false,
        };
    }
    let bytes = match resp.bytes().await {
        Ok(b) if b.len() <= MAX_FEED_BYTES => b,
        Ok(_) => {
            return FeedScanResult {
                feed_id: feed.id.to_string(),
                items: Vec::new(),
                error: Some("Response exceeded MAX_FEED_BYTES".to_string()),
                skipped: false,
            };
        }
        Err(e) => {
            return FeedScanResult {
                feed_id: feed.id.to_string(),
                items: Vec::new(),
                error: Some(format!("Body read failed: {e}")),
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
                error: Some(e),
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
                error: Some(e),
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
        let _ = tx
            .query_opt(
                "SELECT pg_advisory_xact_lock(?)",
                &[DbValue::Int(PG_RELEASE_SCAN_ADVISORY_LOCK_KEY)],
            )
            .await;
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
            tx.execute(
                "INSERT INTO release_feed_status (feed_id, last_checked_at, last_error, last_new_count, total_items) \
                 VALUES (?, ?, ?, 0, ?) \
                 ON CONFLICT(feed_id) DO UPDATE SET last_checked_at = excluded.last_checked_at, \
                 last_error = excluded.last_error, last_new_count = 0",
                &[
                    DbValue::from(res.feed_id.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(err.as_str()),
                    DbValue::Int(prev_total),
                ],
            )
            .await?;
            feed_summaries.push(json!({
                "feed_id": res.feed_id,
                "ok": false,
                "new": 0,
                "error": err,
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
        let title = r.get_str("title");
        let url = r.get_str("url");
        let publisher = r.get_str("publisher");
        let category = r.get_str("category");
        let task_id = format!("tsk-sw-s1-rel-{}", &rid[..rid.len().min(12)]);
        let payload = json!({
            "hub_spawned": true,
            "release_id": rid,
            "release_url": url,
            "release_category": category,
            "official_publisher": publisher,
            "context": {
                "source_discovery": {
                    "seed_urls": [url],
                    "publisher": publisher,
                    "release_title": title,
                }
            }
        });
        let affected = tx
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
                    DbValue::from(format!(
                        "Locate and fingerprint official downloadable documents for '{title}' ({url}) published by {publisher}."
                    )),
                    DbValue::from(dumps_json(&payload)),
                    DbValue::from(now.as_str()),
                    DbValue::from(now.as_str()),
                ],
            )
            .await?;
        if affected > 0 {
            tx.execute(
                "UPDATE release_items SET status = 'queued', task_id = ?, queued_at = ? WHERE id = ?",
                &[
                    DbValue::from(task_id.as_str()),
                    DbValue::from(now.as_str()),
                    DbValue::from(rid.as_str()),
                ],
            )
            .await?;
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

    if !queued.is_empty() {
        let cnt = tx
            .query_opt(
                "SELECT COUNT(*) AS c FROM tasks WHERE mission_id = ? AND task_type != 'peer_verify' AND status != 'retired'",
                &[DbValue::from(mission_id.as_str())],
            )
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

/// Deliver alerts to configured Discord / Telegram channels, persisting per-destination delivery state
/// (`discord_notified_at`, `telegram_notified_at`, `alert_delivery_json`) so failures are cleanly retried.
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

    let pending = {
        let read = db.read().await;
        read.query_all(
            "SELECT id, title, url, publisher, category, discord_notified_at, telegram_notified_at, alert_delivery_json \
             FROM release_items WHERE status = 'queued' \
             AND ((? = 1 AND discord_notified_at IS NULL) OR (? = 1 AND telegram_notified_at IS NULL)) \
             ORDER BY first_seen_at DESC LIMIT 10",
            &[DbValue::from(has_discord), DbValue::from(has_telegram)],
        )
        .await?
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let now = utc_now_iso();
    let mut discord_sent = 0usize;
    let mut telegram_sent = 0usize;

    for r in pending {
        let id = r.get_str("id");
        let title = r.get_str("title");
        let url = r.get_str("url");
        let publisher = r.get_str("publisher");
        let msg = format!("[AI Watchdogs India] New release ({publisher}): {title}\n{url}");
        let mut delivery = loads_json(r.get_opt_str("alert_delivery_json").as_deref(), json!({}))
            .as_object()
            .cloned()
            .unwrap_or_default();

        let mut new_discord_at = r.get_opt_str("discord_notified_at");
        let mut new_tg_at = r.get_opt_str("telegram_notified_at");

        if has_discord && new_discord_at.is_none() {
            match client.post(&discord_url).json(&json!({"content": msg})).send().await {
                Ok(resp) if resp.status().is_success() => {
                    new_discord_at = Some(now.clone());
                    delivery.insert("discord".into(), json!({"ok": true, "at": now}));
                    discord_sent += 1;
                }
                Ok(resp) => {
                    delivery.insert("discord".into(), json!({"ok": false, "status": resp.status().as_u16(), "at": now}));
                }
                Err(e) => {
                    delivery.insert("discord".into(), json!({"ok": false, "error": e.to_string(), "at": now}));
                }
            }
        }

        if has_telegram && new_tg_at.is_none() {
            let tg_url = format!("https://api.telegram.org/bot{tg_token}/sendMessage");
            match client
                .post(&tg_url)
                .json(&json!({"chat_id": tg_chat, "text": msg, "disable_web_page_preview": true}))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    new_tg_at = Some(now.clone());
                    delivery.insert("telegram".into(), json!({"ok": true, "at": now}));
                    telegram_sent += 1;
                }
                Ok(resp) => {
                    delivery.insert("telegram".into(), json!({"ok": false, "status": resp.status().as_u16(), "at": now}));
                }
                Err(e) => {
                    delivery.insert("telegram".into(), json!({"ok": false, "error": e.to_string(), "at": now}));
                }
            }
        }

        let mut tx = db.tx_no_bump().await?;
        tx.execute(
            "UPDATE release_items SET discord_notified_at = ?, telegram_notified_at = ?, alert_delivery_json = ? WHERE id = ?",
            &[
                DbValue::from(new_discord_at.as_deref()),
                DbValue::from(new_tg_at.as_deref()),
                DbValue::from(dumps_json(&Value::Object(delivery))),
                DbValue::from(id.as_str()),
            ],
        )
        .await?;
        tx.commit().await?;
    }

    Ok(json!({
        "discord_sent": discord_sent,
        "telegram_sent": telegram_sent,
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
            m.insert("last_checked_at".into(), json!(r.get_opt_str("last_checked_at")));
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
            json!({
                "id": f.id,
                "name": f.name,
                "publisher": f.publisher,
                "category": f.category,
                "configured": f.requires_env.is_none_or(|k| !std::env::var(k).unwrap_or_default().trim().is_empty()),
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
            &[DbValue::from(NON_ENGLISH_STATUS), DbValue::Int(limit.clamp(1, 200) as i64)],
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
        assert!(is_english_title("Launch of the PM-KISAN (पीएम-किसान) portal for farmers"));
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
        let r0 = store_results(&db, &[FeedScanResult { feed_id: "cag".into(), items: vec![], error: None, skipped: false }])
            .await
            .expect("0-item");
        assert_eq!(r0["new_count"], json!(0));

        // First real scan is baseline -> 0 alerts / new_items
        let r1 = store_results(&db, &[FeedScanResult { feed_id: "cag".into(), items: vec![item], error: None, skipped: false }])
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
        let r2 = store_results(&db, &[FeedScanResult { feed_id: "cag".into(), items: vec![item2], error: None, skipped: false }])
            .await
            .expect("second");
        assert_eq!(r2["new_count"], json!(1));

        let listed = list_releases(&db, None, None, 20, 0).await.expect("list");
        assert_eq!(listed["total"], json!(2));
    }
}
