//! Kerala Finance Department budget-document connector (Tier 1).
//!
//! Parses the public budget index at `https://www.finance.kerala.gov.in/bdgtDcs.jsp`,
//! resolves official `fileViewer.jsp?dId=...` download URLs, and fetches documents
//! through the pinned SSRF-safe HTTP pipeline and fail-closed dataset loader.

use std::collections::HashSet;
use std::sync::LazyLock;
use std::time::Duration;

use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use regex::Regex;
use scraper::{ElementRef, Html, Node, Selector};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use aiwatchdogs_core::models::LoadedDataset;
use aiwatchdogs_core::safety::validate_safe_http_url_opts;

use crate::formats::collapse_ws;
use crate::http::{
    fetch_url_with_validator, FetchOptions, DEFAULT_POLITE_INTERVAL_SECS,
};
use crate::loader::{load_dataset, LoadDatasetOptions};
use crate::ConnectorError;

/// Official Kerala Finance Department hostnames permitted for budget index & viewer requests.
pub const KERALA_FINANCE_HOSTS: &[&str] = &["www.finance.kerala.gov.in", "finance.kerala.gov.in"];
/// Official Kerala Finance Department budget landing page URL.
pub const KERALA_BUDGET_LANDING_URL: &str = "https://www.finance.kerala.gov.in/bdgtDcs.jsp";
/// Relative path to the official PDF file viewer endpoint.
pub const KERALA_BUDGET_VIEWER_PATH: &str = "includeWeb/fileViewer.jsp";
/// Official publisher label attached to loaded Kerala budget records.
pub const KERALA_BUDGET_PUBLISHER: &str = "Finance Department, Government of Kerala";
/// Canonical jurisdiction tag for Kerala state budget documents.
pub const KERALA_BUDGET_JURISDICTION: &str = "State:Kerala";
/// Maximum allowed HTML index page size (5 MiB).
pub const MAX_INDEX_BYTES: usize = 5 * 1024 * 1024;
/// Maximum allowed redirects on the Kerala budget index.
pub const MAX_INDEX_REDIRECTS: usize = 5;

static DOC_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9]{6,64}$").expect("valid static regex"));
static DWLD_DOC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"dwldDoc\(\s*['"]([A-Za-z0-9]{6,64})['"]\s*\)"#).expect("valid static regex")
});
static DID_QUERY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[?&]dId=([A-Za-z0-9]{6,64})").expect("valid static regex"));
static DATE_ISO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(20\d{2})-(\d{2})-(\d{2})\b").expect("valid static regex"));
static DATE_DMY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(\d{2})-(\d{2})-(20\d{2})\b").expect("valid static regex"));
static FY_CANDIDATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(20\d{2})\s*[-–]\s*(20\d{2}|\d{2})").expect("valid static regex"));
static TRAILING_ISO_DAY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*[-–]\s*\d{2}").expect("valid static regex"));
static DISPLAY_NONE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)display\s*:\s*none").expect("valid static regex"));

/// One document listed on the Kerala Finance Department budget index page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeralaBudgetDocument {
    pub doc_id: String,
    pub title: String,
    pub published_on: Option<String>,
    pub fiscal_year: Option<String>,
    pub download_url: String,
    pub landing_page: String,
}

impl KeralaBudgetDocument {
    /// Return a provenance-friendly JSON record map for downstream dataset pipelines.
    pub fn as_record(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert(
            "record_type".into(),
            Value::String("kerala_budget_document".into()),
        );
        m.insert("doc_id".into(), Value::String(self.doc_id.clone()));
        m.insert("title".into(), Value::String(self.title.clone()));
        m.insert(
            "published_on".into(),
            self.published_on
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        m.insert(
            "fiscal_year".into(),
            self.fiscal_year
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        m.insert(
            "download_url".into(),
            Value::String(self.download_url.clone()),
        );
        m.insert(
            "landing_page".into(),
            Value::String(self.landing_page.clone()),
        );
        m.insert(
            "official_publisher".into(),
            Value::String(KERALA_BUDGET_PUBLISHER.into()),
        );
        m.insert(
            "jurisdiction".into(),
            Value::String(KERALA_BUDGET_JURISDICTION.into()),
        );
        m.insert("source_url".into(), Value::String(self.download_url.clone()));
        m
    }
}

/// Validate that `url` is a safe HTTPS URL on an official Kerala Finance Department host.
pub fn validate_kerala_finance_url(url: &str) -> Result<String, ConnectorError> {
    let cleaned = validate_safe_http_url_opts(url, true, false, 2048)
        .map_err(ConnectorError::SsrfBlocked)?;
    let parsed = Url::parse(&cleaned).map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?;
    let host = parsed
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
    if !KERALA_FINANCE_HOSTS.contains(&host.as_str()) {
        return Err(ConnectorError::SsrfBlocked(format!(
            "Refusing non-Kerala Finance Department host {host:?} in {url:?}."
        )));
    }
    Ok(cleaned)
}

/// Validate a Kerala Finance document id (`6-64` ASCII alphanumeric characters).
pub fn validate_kerala_doc_id(doc_id: &str) -> Result<String, ConnectorError> {
    let cleaned = doc_id.trim();
    if !DOC_ID_RE.is_match(cleaned) {
        return Err(ConnectorError::InvalidUrl(format!(
            "Kerala budget document id must be 6-64 ASCII letters/digits (got {doc_id:?})."
        )));
    }
    Ok(cleaned.to_string())
}

/// Build the official `fileViewer.jsp?dId=...` URL for a Kerala budget document id.
pub fn resolve_kerala_budget_download_url(
    doc_id: &str,
    landing_page: Option<&str>,
) -> Result<String, ConnectorError> {
    let base_str = validate_kerala_finance_url(landing_page.unwrap_or(KERALA_BUDGET_LANDING_URL))?;
    let clean_id = validate_kerala_doc_id(doc_id)?;
    let encoded_id = utf8_percent_encode(&clean_id, NON_ALPHANUMERIC).to_string();
    let base = Url::parse(&base_str).map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?;
    let joined = base
        .join(&format!("{KERALA_BUDGET_VIEWER_PATH}?dId={encoded_id}"))
        .map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?;
    Ok(joined.to_string())
}

fn parse_kerala_date(value: &str) -> Option<String> {
    if let Some(caps) = DATE_ISO_RE.captures(value) {
        return Some(format!("{}-{}-{}", &caps[1], &caps[2], &caps[3]));
    }
    if let Some(caps) = DATE_DMY_RE.captures(value) {
        return Some(format!("{}-{}-{}", &caps[3], &caps[2], &caps[1]));
    }
    None
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Strictly parse a consecutive Indian fiscal year (`YYYY-YY` or `YYYY-YYYY`), rejecting ISO dates
/// such as `2024-05-15` or `2011-12-05`.
pub fn parse_kerala_fiscal_year(value: &str) -> Option<String> {
    for caps in FY_CANDIDATE_RE.captures_iter(value) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        // Word-boundary checks without regex lookaround
        if full.start() > 0 {
            if let Some(prev) = value[..full.start()].chars().next_back() {
                if is_word_char(prev) {
                    continue;
                }
            }
        }
        let after = &value[full.end()..];
        if let Some(next_ch) = after.chars().next() {
            if is_word_char(next_ch) {
                continue;
            }
        }
        // Reject ISO dates like `2011-12-05` or `2024-05-15` where `-DD` immediately follows!
        if TRAILING_ISO_DAY_RE.is_match(after) {
            continue;
        }

        let start_year: u32 = match caps[1].parse() {
            Ok(y) => y,
            Err(_) => continue,
        };
        let end_str = &caps[2];
        let end_num: u32 = match end_str.parse() {
            Ok(n) => n,
            Err(_) => continue,
        };
        let consecutive = if end_str.len() == 4 {
            end_num == start_year + 1
        } else {
            end_num == (start_year + 1) % 100
        };
        if !consecutive {
            continue;
        }
        let suffix = &end_str[end_str.len().saturating_sub(2)..];
        return Some(format!("{start_year}-{suffix}"));
    }
    None
}

fn is_break_tag(tag: &str) -> bool {
    matches!(tag, "br" | "p" | "div" | "li" | "hr")
}

fn extract_cell_text_no_inline_space(el_ref: ElementRef<'_>, out: &mut String) {
    for child in el_ref.children() {
        match child.value() {
            Node::Text(txt) => out.push_str(txt),
            Node::Element(el) => {
                let tag = el.name().to_ascii_lowercase();
                let is_hidden = el
                    .attr("style")
                    .is_some_and(|s| DISPLAY_NONE_RE.is_match(s));
                let add_space = is_break_tag(&tag) || is_hidden;
                if add_space {
                    out.push(' ');
                }
                if let Some(child_el) = ElementRef::wrap(child) {
                    extract_cell_text_no_inline_space(child_el, out);
                }
                if add_space {
                    out.push(' ');
                }
            }
            _ => {}
        }
    }
}

fn capture_doc_id_from_attrs(el: &scraper::node::Element) -> Option<String> {
    for attr_name in ["onclick", "href"] {
        if let Some(val) = el.attr(attr_name) {
            if let Some(caps) = DWLD_DOC_RE.captures(val) {
                return Some(caps[1].to_string());
            }
            if let Some(caps) = DID_QUERY_RE.captures(val) {
                return Some(caps[1].to_string());
            }
        }
    }
    None
}

fn capture_doc_id_in_cell(cell_el: ElementRef<'_>) -> Option<String> {
    if let Some(id) = capture_doc_id_from_attrs(cell_el.value()) {
        return Some(id);
    }
    static A_SEL: LazyLock<Selector> =
        LazyLock::new(|| Selector::parse("a").expect("valid a selector"));
    for a in cell_el.select(&A_SEL) {
        if let Some(id) = capture_doc_id_from_attrs(a.value()) {
            return Some(id);
        }
    }
    None
}

/// Parse Kerala Finance Department budget index HTML into deduplicated [`KeralaBudgetDocument`] rows.
///
/// Uses HTML5 tree construction (`scraper`) so unclosed `<tr>` and `<td>` elements flush cleanly
/// without inserting stray spaces inside words split across inline tags (`<b>Rev</b>ised`).
pub fn parse_kerala_budget_documents(
    html: &str,
    landing_page: Option<&str>,
) -> Result<Vec<KeralaBudgetDocument>, ConnectorError> {
    let base = validate_kerala_finance_url(landing_page.unwrap_or(KERALA_BUDGET_LANDING_URL))?;
    parse_kerala_budget_documents_unchecked_base(html, &base, true)
}

fn parse_kerala_budget_documents_unchecked_base(
    html: &str,
    base_url: &str,
    strict_kerala_host: bool,
) -> Result<Vec<KeralaBudgetDocument>, ConnectorError> {
    static TR_SEL: LazyLock<Selector> =
        LazyLock::new(|| Selector::parse("tr").expect("valid tr selector"));

    let doc = Html::parse_document(html);
    let mut documents: Vec<KeralaBudgetDocument> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    for tr in doc.select(&TR_SEL) {
        let mut cells: Vec<String> = Vec::new();
        let mut row_doc_id: Option<String> = None;

        for child in tr.children() {
            let Some(child_el) = ElementRef::wrap(child) else {
                continue;
            };
            let tag = child_el.value().name();
            if tag.eq_ignore_ascii_case("td") || tag.eq_ignore_ascii_case("th") {
                if let Some(id) = capture_doc_id_in_cell(child_el) {
                    row_doc_id = Some(id);
                }
                let mut raw = String::new();
                extract_cell_text_no_inline_space(child_el, &mut raw);
                cells.push(collapse_ws(&raw));
            } else if tag.eq_ignore_ascii_case("a") {
                if let Some(id) = capture_doc_id_from_attrs(child_el.value()) {
                    row_doc_id = Some(id);
                }
            }
        }

        let Some(doc_id) = row_doc_id else {
            continue;
        };
        if !seen_ids.insert(doc_id.clone()) {
            continue;
        }
        let title = cells.first().cloned().unwrap_or_default();
        if title.is_empty() {
            continue;
        }
        let published_on = cells.get(1).and_then(|c| parse_kerala_date(c));
        let fiscal_year = cells
            .get(2)
            .and_then(|c| parse_kerala_fiscal_year(c))
            .or_else(|| parse_kerala_fiscal_year(&title));

        let download_url = if strict_kerala_host {
            resolve_kerala_budget_download_url(&doc_id, Some(base_url))?
        } else {
            let clean_id = validate_kerala_doc_id(&doc_id)?;
            let encoded_id = utf8_percent_encode(&clean_id, NON_ALPHANUMERIC).to_string();
            let base =
                Url::parse(base_url).map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?;
            base.join(&format!("{KERALA_BUDGET_VIEWER_PATH}?dId={encoded_id}"))
                .map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?
                .to_string()
        };

        documents.push(KeralaBudgetDocument {
            doc_id,
            title,
            published_on,
            fiscal_year,
            download_url,
            landing_page: base_url.to_string(),
        });
    }

    Ok(documents)
}

/// Fetch and parse the live Kerala Finance Department budget index using pinned SSRF-safe HTTP
/// (`no_proxy`, `Accept-Encoding: identity`, hop-by-hop Kerala host validation, and `robots.txt`).
pub async fn fetch_kerala_budget_documents(
    timeout: Duration,
    max_bytes: usize,
    respect_robots: bool,
    min_request_interval: Duration,
) -> Result<Vec<KeralaBudgetDocument>, ConnectorError> {
    let landing = validate_kerala_finance_url(KERALA_BUDGET_LANDING_URL)?;
    let opts = FetchOptions {
        max_download_bytes: max_bytes,
        timeout,
        total_timeout: Some(timeout),
        max_redirects: MAX_INDEX_REDIRECTS,
        require_https: true,
        allow_private: false,
        respect_robots,
        min_request_interval,
        check_captcha_and_waf: true,
        max_retries: 1,
        ..Default::default()
    };
    fetch_kerala_budget_documents_from_url(&landing, &opts, true).await
}

/// Fetch and parse a Kerala budget index from an explicit URL and [`FetchOptions`] (enabling
/// deterministic offline integration tests against local servers while enforcing identical checks).
pub async fn fetch_kerala_budget_documents_from_url(
    url: &str,
    opts: &FetchOptions,
    enforce_kerala_host: bool,
) -> Result<Vec<KeralaBudgetDocument>, ConnectorError> {
    let fetched = fetch_url_with_validator(url, opts, |candidate| {
        if enforce_kerala_host {
            validate_kerala_finance_url(candidate).map(|_| ())
        } else {
            Ok(())
        }
    })
    .await?;

    let ct_low = fetched.content_type.to_ascii_lowercase();
    if !ct_low.is_empty() && !ct_low.contains("html") && !ct_low.contains("text/plain") {
        return Err(ConnectorError::Parse(format!(
            "Kerala budget index returned non-HTML content type {:?}.",
            fetched.content_type
        )));
    }

    // Safe UTF-8 decoding tolerates bogus charset headers (e.g. `charset=bogus-charset-999`).
    let html = String::from_utf8_lossy(&fetched.bytes);
    parse_kerala_budget_documents_unchecked_base(&html, &fetched.final_url, enforce_kerala_host)
}

/// Load one official Kerala budget PDF through the fail-closed [`load_dataset`] pipeline.
pub async fn load_kerala_budget_document(
    doc_id: &str,
    expected_sha256: Option<&str>,
    landing_page: Option<&str>,
) -> Result<LoadedDataset, ConnectorError> {
    let base = validate_kerala_finance_url(landing_page.unwrap_or(KERALA_BUDGET_LANDING_URL))?;
    let url = resolve_kerala_budget_download_url(doc_id, Some(&base))?;

    let mut ctx = Map::new();
    ctx.insert(
        "official_publisher".into(),
        Value::String(KERALA_BUDGET_PUBLISHER.into()),
    );
    ctx.insert("source_landing_page".into(), Value::String(base));
    ctx.insert("retrieval_url".into(), Value::String(url.clone()));
    ctx.insert(
        "jurisdiction".into(),
        Value::String(KERALA_BUDGET_JURISDICTION.into()),
    );

    let opts = LoadDatasetOptions {
        expected_sha256: expected_sha256.map(str::to_string),
        file_format: Some("pdf".into()),
        context: ctx,
        ..Default::default()
    };
    load_dataset(&url, &opts).await
}

/// Helper returning default polite spacing interval for Kerala Finance Department requests.
pub fn default_kerala_polite_interval() -> Duration {
    Duration::from_secs_f64(DEFAULT_POLITE_INTERVAL_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn kerala_parser_handles_unclosed_tags_inline_words_and_iso_date_fy() {
        let html = r#"
        <table>
          <tr>
            <td onclick="dwldDoc('doc00001')"><b>Rev</b>ised <span>Bud</span>get Order dated 2024-05-15
            <td>15-05-2024
            <td>Order 2011-12-05
          <tr>
            <td onclick="dwldDoc('doc00002')">Annual Financial Statement 2024-05-15 for 2024-25
            <td>15-05-2024
        "#;
        let docs = parse_kerala_budget_documents(html, None).expect("parse ok");
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0].doc_id, "doc00001");
        assert_eq!(docs[0].title, "Revised Budget Order dated 2024-05-15");
        assert_eq!(docs[0].published_on.as_deref(), Some("2024-05-15"));
        assert_eq!(
            docs[0].fiscal_year, None,
            "ISO dates 2024-05-15 and 2011-12-05 must NOT be misparsed as FY"
        );
        assert_eq!(docs[1].doc_id, "doc00002");
        assert_eq!(docs[1].fiscal_year.as_deref(), Some("2024-25"));
    }

    #[test]
    fn kerala_fiscal_year_strict_consecutive_and_iso_date_rejection() {
        assert_eq!(parse_kerala_fiscal_year("Budget 2024-25"), Some("2024-25".into()));
        assert_eq!(parse_kerala_fiscal_year("Budget 2024–2025"), Some("2024-25".into()));
        assert_eq!(parse_kerala_fiscal_year("Order 2024-05-15"), None);
        assert_eq!(parse_kerala_fiscal_year("Order 2011-12-05"), None);
        assert_eq!(parse_kerala_fiscal_year("Span 2024-27"), None);
        assert_eq!(
            parse_kerala_fiscal_year("Dated 2024-05-15 for FY 2025-26"),
            Some("2025-26".into())
        );
    }

    #[test]
    fn kerala_url_and_doc_id_validation_and_dedup() {
        assert!(validate_kerala_finance_url("https://www.finance.kerala.gov.in/bdgtDcs.jsp").is_ok());
        assert!(validate_kerala_finance_url("https://evil.example.com/bdgtDcs.jsp").is_err());
        assert!(validate_kerala_finance_url("http://www.finance.kerala.gov.in/bdgtDcs.jsp").is_err());

        assert!(validate_kerala_doc_id("abc12345").is_ok());
        assert!(validate_kerala_doc_id("short").is_err());
        assert!(validate_kerala_doc_id("bad/id/123").is_err());
        assert!(validate_kerala_doc_id("bad&id=123").is_err());

        let url = resolve_kerala_budget_download_url("abc12345", None).expect("resolve");
        assert_eq!(
            url,
            "https://www.finance.kerala.gov.in/includeWeb/fileViewer.jsp?dId=abc12345"
        );

        let dup_html = r#"<table>
            <tr><td onclick="dwldDoc('dup12345')">First Title 2024-25</td><td>01-04-2024</td></tr>
            <tr><td onclick="dwldDoc('dup12345')">Duplicate Row</td><td>02-04-2024</td></tr>
        </table>"#;
        let docs = parse_kerala_budget_documents(dup_html, None).expect("dedup");
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].title, "First Title 2024-25");
        let rec = docs[0].as_record();
        assert_eq!(
            rec.get("jurisdiction"),
            Some(&Value::String("State:Kerala".into()))
        );
    }

    #[tokio::test]
    async fn kerala_fetch_honors_robots_and_tolerates_bogus_charset() {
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
                        let b = b"User-agent: *\nDisallow: /blocked.jsp\n";
                        format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len())
                            .into_bytes()
                            .into_iter()
                            .chain(b.iter().copied())
                            .collect()
                    } else if req.starts_with("GET /bdgtDcs.jsp ") {
                        let b = br#"<table><tr><td onclick="dwldDoc('abc12345')">Budget 2025-26</td><td>19-06-2025</td><td>2025-26</td></tr></table>"#;
                        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=bogus-charset-999\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len())
                            .into_bytes()
                            .into_iter()
                            .chain(b.iter().copied())
                            .collect()
                    } else if req.starts_with("GET /pdf.jsp ") {
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: 5\r\nConnection: close\r\n\r\n%PDF-".to_vec()
                    } else {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                    };
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let opts = FetchOptions {
            max_download_bytes: MAX_INDEX_BYTES,
            timeout: Duration::from_secs(10),
            total_timeout: Some(Duration::from_secs(10)),
            max_redirects: MAX_INDEX_REDIRECTS,
            require_https: false,
            allow_private: true,
            respect_robots: true,
            min_request_interval: Duration::ZERO,
            max_retries: 0,
            ..Default::default()
        };

        // 1. Disallowed path fails closed
        let err_robots = fetch_kerala_budget_documents_from_url(
            &format!("http://{addr}/blocked.jsp"),
            &opts,
            false,
        )
        .await
        .expect_err("robots disallow must fail");
        assert!(matches!(err_robots, ConnectorError::AccessDenied(_)));

        // 2. Bogus charset succeeds and extracts row
        let docs = fetch_kerala_budget_documents_from_url(
            &format!("http://{addr}/bdgtDcs.jsp"),
            &opts,
            false,
        )
        .await
        .expect("bogus charset ok");
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].doc_id, "abc12345");
        assert_eq!(docs[0].fiscal_year.as_deref(), Some("2025-26"));

        // 3. Non-HTML content type rejected on index endpoint
        let err_ct = fetch_kerala_budget_documents_from_url(
            &format!("http://{addr}/pdf.jsp"),
            &opts,
            false,
        )
        .await
        .expect_err("non-HTML index must fail");
        assert!(matches!(err_ct, ConnectorError::Parse(_)));
    }
}
