//! Generic data-driven HTML document-index connector for public government portals.
//!
//! Portal hostnames, landing URLs, viewer paths, query parameters, `onclick` handlers,
//! publisher labels, and jurisdictions are supplied via [`PortalIndexConfig`] (e.g.
//! deserialized from project manifest JSON) rather than hardcoded per state.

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
use crate::http::{fetch_url_with_validator, FetchOptions, DEFAULT_POLITE_INTERVAL_SECS};
use crate::loader::{load_dataset_with_validator, LoadDatasetOptions};
use crate::ConnectorError;

/// Default maximum allowed HTML index page size (5 MiB).
pub const DEFAULT_MAX_INDEX_BYTES: usize = 5 * 1024 * 1024;
/// Default maximum allowed redirects on a portal document index.
pub const DEFAULT_MAX_INDEX_REDIRECTS: usize = 5;

static DOC_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9]{6,64}$").expect("valid static regex"));
static IDENT_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$").expect("valid static regex"));
static DATE_ISO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(20\d{2})-(\d{2})-(\d{2})\b").expect("valid static regex"));
static DATE_DMY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(\d{2})-(\d{2})-(20\d{2})\b").expect("valid static regex"));
static FY_CANDIDATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(20\d{2})\s*[-–]\s*(20\d{2}|\d{2})").expect("valid static regex")
});
static TRAILING_ISO_DAY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*[-–]\s*\d{2}").expect("valid static regex"));
static DISPLAY_NONE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)display\s*:\s*none").expect("valid static regex"));

fn default_record_type() -> String {
    "portal_document".to_string()
}

fn default_max_index_bytes() -> usize {
    DEFAULT_MAX_INDEX_BYTES
}

fn default_max_index_redirects() -> usize {
    DEFAULT_MAX_INDEX_REDIRECTS
}

fn default_file_format() -> Option<String> {
    Some("pdf".to_string())
}

/// Data-driven configuration describing a public government HTML document-index portal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalIndexConfig {
    /// Official hostnames permitted for index & viewer requests (case-insensitive).
    pub allowed_hosts: Vec<String>,
    /// Official HTTPS landing page URL listing the portal's documents.
    pub landing_url: String,
    /// Relative or absolute path to the document viewer/download endpoint.
    pub viewer_path: String,
    /// Query parameter carrying the document identifier (e.g. `"dId"`).
    pub doc_id_query_param: String,
    /// Optional JavaScript `onclick` function name carrying the document id (e.g. `"dwldDoc"`).
    #[serde(default)]
    pub onclick_fn_name: Option<String>,
    /// Official publisher label attached to loaded provenance records.
    pub publisher: String,
    /// Canonical jurisdiction tag (e.g. `"State:Kerala"`, `"Union of India"`).
    pub jurisdiction: String,
    /// Record type tag emitted by [`PortalDocument::as_record`].
    #[serde(default = "default_record_type")]
    pub record_type: String,
    /// Maximum allowed HTML index page size in bytes.
    #[serde(default = "default_max_index_bytes")]
    pub max_index_bytes: usize,
    /// Maximum allowed HTTP redirect hops on the index page.
    #[serde(default = "default_max_index_redirects")]
    pub max_index_redirects: usize,
    /// Expected downloaded document format (defaults to `"pdf"`).
    #[serde(default = "default_file_format")]
    pub file_format: Option<String>,
}

/// One document entry extracted from a configured government portal index page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalDocument {
    pub doc_id: String,
    pub title: String,
    pub published_on: Option<String>,
    pub fiscal_year: Option<String>,
    pub download_url: String,
    pub landing_page: String,
    pub publisher: String,
    pub jurisdiction: String,
    pub record_type: String,
}

impl PortalDocument {
    /// Return a provenance-friendly JSON record map for downstream dataset pipelines.
    pub fn as_record(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert(
            "record_type".into(),
            Value::String(self.record_type.clone()),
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
            Value::String(self.publisher.clone()),
        );
        m.insert(
            "jurisdiction".into(),
            Value::String(self.jurisdiction.clone()),
        );
        m.insert(
            "source_url".into(),
            Value::String(self.download_url.clone()),
        );
        m
    }
}

fn validate_config_tokens(
    cfg: &PortalIndexConfig,
) -> Result<(Regex, Option<Regex>), ConnectorError> {
    let param = cfg.doc_id_query_param.trim();
    if !IDENT_TOKEN_RE.is_match(param) {
        return Err(ConnectorError::InvalidUrl(format!(
            "Portal doc_id_query_param must be a safe identifier token (got {param:?})."
        )));
    }
    let query_pat = format!(
        r"[?&]{}=([A-Za-z0-9]{{6,64}})(?:[&#]|$)",
        regex::escape(param)
    );
    let query_re = Regex::new(&query_pat)
        .map_err(|e| ConnectorError::Parse(format!("Invalid query regex: {e}")))?;

    let onclick_re = if let Some(ref fn_name) = cfg.onclick_fn_name {
        let trimmed = fn_name.trim();
        if trimmed.is_empty() {
            None
        } else {
            if !IDENT_TOKEN_RE.is_match(trimmed) {
                return Err(ConnectorError::InvalidUrl(format!(
                    "Portal onclick_fn_name must be a safe identifier token (got {trimmed:?})."
                )));
            }
            let pat = format!(
                r#"{}\(\s*['"]([A-Za-z0-9]{{6,64}})['"]\s*\)"#,
                regex::escape(trimmed)
            );
            Some(
                Regex::new(&pat)
                    .map_err(|e| ConnectorError::Parse(format!("Invalid onclick regex: {e}")))?,
            )
        }
    } else {
        None
    };

    Ok((query_re, onclick_re))
}

/// Validate that `url` is a safe HTTPS URL on one of `cfg.allowed_hosts`.
pub fn validate_portal_url(url: &str, cfg: &PortalIndexConfig) -> Result<String, ConnectorError> {
    if cfg.allowed_hosts.is_empty() {
        return Err(ConnectorError::SsrfBlocked(
            "PortalIndexConfig.allowed_hosts must not be empty.".to_string(),
        ));
    }
    let cleaned =
        validate_safe_http_url_opts(url, true, false, 2048).map_err(ConnectorError::SsrfBlocked)?;
    let parsed = Url::parse(&cleaned).map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?;
    let host = parsed
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
    let host_allowed = cfg
        .allowed_hosts
        .iter()
        .any(|h| h.trim().trim_end_matches('.').eq_ignore_ascii_case(&host));
    if !host_allowed {
        return Err(ConnectorError::SsrfBlocked(format!(
            "Refusing disallowed portal host {host:?} in {url:?}."
        )));
    }
    Ok(cleaned)
}

/// Validate a portal document id (`6-64` ASCII alphanumeric characters).
pub fn validate_portal_doc_id(doc_id: &str) -> Result<String, ConnectorError> {
    let cleaned = doc_id.trim();
    if !DOC_ID_RE.is_match(cleaned) {
        return Err(ConnectorError::InvalidUrl(format!(
            "Portal document id must be 6-64 ASCII letters/digits (got {doc_id:?})."
        )));
    }
    Ok(cleaned.to_string())
}

/// Build the configured document viewer/download URL for a validated document id.
pub fn resolve_portal_download_url(
    doc_id: &str,
    cfg: &PortalIndexConfig,
    landing_page: Option<&str>,
) -> Result<String, ConnectorError> {
    let _ = validate_config_tokens(cfg)?;
    let base_str = validate_portal_url(landing_page.unwrap_or(&cfg.landing_url), cfg)?;
    let clean_id = validate_portal_doc_id(doc_id)?;
    let encoded_id = utf8_percent_encode(&clean_id, NON_ALPHANUMERIC).to_string();
    let base = Url::parse(&base_str).map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?;
    let joined = base
        .join(&format!(
            "{}?{}={encoded_id}",
            cfg.viewer_path.trim(),
            cfg.doc_id_query_param.trim()
        ))
        .map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?;
    validate_portal_url(joined.as_str(), cfg)
}

fn parse_portal_date(value: &str) -> Option<String> {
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
pub fn parse_portal_fiscal_year(value: &str) -> Option<String> {
    for caps in FY_CANDIDATE_RE.captures_iter(value) {
        let Some(full) = caps.get(0) else {
            continue;
        };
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

fn capture_doc_id_from_attrs(
    el: &scraper::node::Element,
    query_re: &Regex,
    onclick_re: Option<&Regex>,
) -> Option<String> {
    for attr_name in ["onclick", "href"] {
        if let Some(val) = el.attr(attr_name) {
            if let Some(re) = onclick_re {
                if let Some(caps) = re.captures(val) {
                    return Some(caps[1].to_string());
                }
            }
            if let Some(caps) = query_re.captures(val) {
                return Some(caps[1].to_string());
            }
        }
    }
    None
}

fn capture_doc_id_in_cell(
    cell_el: ElementRef<'_>,
    query_re: &Regex,
    onclick_re: Option<&Regex>,
) -> Option<String> {
    if let Some(id) = capture_doc_id_from_attrs(cell_el.value(), query_re, onclick_re) {
        return Some(id);
    }
    static A_SEL: LazyLock<Selector> =
        LazyLock::new(|| Selector::parse("a").expect("valid a selector"));
    for a in cell_el.select(&A_SEL) {
        if let Some(id) = capture_doc_id_from_attrs(a.value(), query_re, onclick_re) {
            return Some(id);
        }
    }
    None
}

/// Parse portal index HTML into deduplicated [`PortalDocument`] rows according to `cfg`.
pub fn parse_portal_documents(
    html: &str,
    cfg: &PortalIndexConfig,
    landing_page: Option<&str>,
) -> Result<Vec<PortalDocument>, ConnectorError> {
    let base = validate_portal_url(landing_page.unwrap_or(&cfg.landing_url), cfg)?;
    parse_portal_documents_unchecked_base(html, cfg, &base, true)
}

fn parse_portal_documents_unchecked_base(
    html: &str,
    cfg: &PortalIndexConfig,
    base_url: &str,
    strict_allowed_hosts: bool,
) -> Result<Vec<PortalDocument>, ConnectorError> {
    static TR_SEL: LazyLock<Selector> =
        LazyLock::new(|| Selector::parse("tr").expect("valid tr selector"));

    let (query_re, onclick_re) = validate_config_tokens(cfg)?;
    let doc = Html::parse_document(html);
    let mut documents: Vec<PortalDocument> = Vec::new();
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
                if let Some(id) = capture_doc_id_in_cell(child_el, &query_re, onclick_re.as_ref()) {
                    row_doc_id = Some(id);
                }
                let mut raw = String::new();
                extract_cell_text_no_inline_space(child_el, &mut raw);
                cells.push(collapse_ws(&raw));
            } else if tag.eq_ignore_ascii_case("a") {
                if let Some(id) =
                    capture_doc_id_from_attrs(child_el.value(), &query_re, onclick_re.as_ref())
                {
                    row_doc_id = Some(id);
                }
            }
        }

        let Some(doc_id) = row_doc_id else {
            continue;
        };
        let title = cells.first().cloned().unwrap_or_default();
        if title.is_empty() {
            continue;
        }
        if !seen_ids.insert(doc_id.clone()) {
            continue;
        }
        let published_on = cells.get(1).and_then(|c| parse_portal_date(c));
        let fiscal_year = cells
            .get(2)
            .and_then(|c| parse_portal_fiscal_year(c))
            .or_else(|| parse_portal_fiscal_year(&title));

        let download_url = if strict_allowed_hosts {
            resolve_portal_download_url(&doc_id, cfg, Some(base_url))?
        } else {
            let clean_id = validate_portal_doc_id(&doc_id)?;
            let encoded_id = utf8_percent_encode(&clean_id, NON_ALPHANUMERIC).to_string();
            let base =
                Url::parse(base_url).map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?;
            base.join(&format!(
                "{}?{}={encoded_id}",
                cfg.viewer_path.trim(),
                cfg.doc_id_query_param.trim()
            ))
            .map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?
            .to_string()
        };

        documents.push(PortalDocument {
            doc_id,
            title,
            published_on,
            fiscal_year,
            download_url,
            landing_page: base_url.to_string(),
            publisher: cfg.publisher.clone(),
            jurisdiction: cfg.jurisdiction.clone(),
            record_type: cfg.record_type.clone(),
        });
    }

    Ok(documents)
}

/// Fetch and parse a configured portal index page using pinned SSRF-safe HTTP,
/// hop-by-hop host allowlist enforcement, `robots.txt`, and polite request spacing.
pub async fn fetch_portal_documents(
    cfg: &PortalIndexConfig,
    timeout: Duration,
    respect_robots: bool,
    min_request_interval: Duration,
) -> Result<Vec<PortalDocument>, ConnectorError> {
    let landing = validate_portal_url(&cfg.landing_url, cfg)?;
    let opts = FetchOptions {
        max_download_bytes: cfg.max_index_bytes,
        timeout,
        total_timeout: Some(timeout),
        max_redirects: cfg.max_index_redirects,
        require_https: true,
        allow_private: false,
        respect_robots,
        min_request_interval,
        check_captcha_and_waf: true,
        max_retries: 1,
        ..Default::default()
    };
    fetch_portal_documents_from_url(&landing, cfg, &opts, true).await
}

/// Fetch and parse a portal index from an explicit URL and [`FetchOptions`].
pub async fn fetch_portal_documents_from_url(
    url: &str,
    cfg: &PortalIndexConfig,
    opts: &FetchOptions,
    enforce_allowed_hosts: bool,
) -> Result<Vec<PortalDocument>, ConnectorError> {
    let fetched = fetch_url_with_validator(url, opts, |candidate| {
        if enforce_allowed_hosts {
            validate_portal_url(candidate, cfg).map(|_| ())
        } else {
            Ok(())
        }
    })
    .await?;

    let ct_low = fetched.content_type.to_ascii_lowercase();
    if !ct_low.is_empty() && !ct_low.contains("html") && !ct_low.contains("text/plain") {
        return Err(ConnectorError::Parse(format!(
            "Portal document index returned non-HTML content type {:?}.",
            fetched.content_type
        )));
    }

    let html = String::from_utf8_lossy(&fetched.bytes);
    parse_portal_documents_unchecked_base(&html, cfg, &fetched.final_url, enforce_allowed_hosts)
}

/// Load one document from a configured portal through the fail-closed dataset loader
/// (enforcing host allowlist, `robots.txt`, polite spacing, and optional SHA-256 pinning).
pub async fn load_portal_document(
    doc_id: &str,
    cfg: &PortalIndexConfig,
    expected_sha256: Option<&str>,
    landing_page: Option<&str>,
) -> Result<LoadedDataset, ConnectorError> {
    let base = validate_portal_url(landing_page.unwrap_or(&cfg.landing_url), cfg)?;
    let url = resolve_portal_download_url(doc_id, cfg, Some(&base))?;

    let mut ctx = Map::new();
    ctx.insert(
        "official_publisher".into(),
        Value::String(cfg.publisher.clone()),
    );
    ctx.insert("source_landing_page".into(), Value::String(base));
    ctx.insert("retrieval_url".into(), Value::String(url.clone()));
    ctx.insert(
        "jurisdiction".into(),
        Value::String(cfg.jurisdiction.clone()),
    );

    let opts = LoadDatasetOptions {
        expected_sha256: expected_sha256.map(str::to_string),
        file_format: cfg.file_format.clone(),
        context: ctx,
        ..Default::default()
    };
    load_dataset_with_validator(&url, &opts, |candidate| {
        validate_portal_url(candidate, cfg).map(|_| ())
    })
    .await
}

/// Helper returning the default polite spacing interval for portal index requests.
pub fn default_portal_polite_interval() -> Duration {
    Duration::from_secs_f64(DEFAULT_POLITE_INTERVAL_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_state_a_config() -> PortalIndexConfig {
        serde_json::from_value(json!({
            "allowed_hosts": ["www.finance.kerala.gov.in", "finance.kerala.gov.in"],
            "landing_url": "https://www.finance.kerala.gov.in/bdgtDcs.jsp",
            "viewer_path": "includeWeb/fileViewer.jsp",
            "doc_id_query_param": "dId",
            "onclick_fn_name": "dwldDoc",
            "publisher": "Finance Department, Government of Kerala",
            "jurisdiction": "State:Kerala",
            "record_type": "kerala_budget_document"
        }))
        .expect("valid state A config")
    }

    fn sample_state_b_config() -> PortalIndexConfig {
        serde_json::from_value(json!({
            "allowed_hosts": ["finance.karnataka.gov.in"],
            "landing_url": "https://finance.karnataka.gov.in/budget/index.html",
            "viewer_path": "download.aspx",
            "doc_id_query_param": "fileId",
            "onclick_fn_name": "openBudgetPdf",
            "publisher": "Finance Department, Government of Karnataka",
            "jurisdiction": "State:Karnataka"
        }))
        .expect("valid state B config")
    }

    #[test]
    fn data_driven_configs_support_multiple_state_portals_barch14() {
        let cfg_a = sample_state_a_config();
        let html_a = r#"
        <table>
          <tr>
            <td onclick="dwldDoc('doc00001')"><b>Rev</b>ised <span>Bud</span>get Order dated 2024-05-15
            <td>15-05-2024
            <td>Order 2011-12-05
          <tr>
            <td onclick="dwldDoc('doc00002')">Annual Financial Statement 2024-05-15 for 2024-25
            <td>15-05-2024
        "#;
        let docs_a = parse_portal_documents(html_a, &cfg_a, None).expect("parse state A");
        assert_eq!(docs_a.len(), 2);
        assert_eq!(docs_a[0].doc_id, "doc00001");
        assert_eq!(docs_a[0].title, "Revised Budget Order dated 2024-05-15");
        assert_eq!(docs_a[0].published_on.as_deref(), Some("2024-05-15"));
        assert_eq!(docs_a[0].fiscal_year, None);
        assert_eq!(docs_a[0].jurisdiction, "State:Kerala");
        assert_eq!(
            docs_a[0].download_url,
            "https://www.finance.kerala.gov.in/includeWeb/fileViewer.jsp?dId=doc00001"
        );
        assert_eq!(docs_a[1].fiscal_year.as_deref(), Some("2024-25"));

        // Different state portal configured purely via JSON (different host, path, param, onclick)
        let cfg_b = sample_state_b_config();
        let html_b = r#"
        <table>
          <tr>
            <td><a href="download.aspx?fileId=ka987654" onclick="openBudgetPdf('ka987654')">Demand for Grants FY 2025-26</a></td>
            <td>2025-03-07</td>
            <td>2025-26</td>
          </tr>
        </table>
        "#;
        let docs_b = parse_portal_documents(html_b, &cfg_b, None).expect("parse state B");
        assert_eq!(docs_b.len(), 1);
        assert_eq!(docs_b[0].doc_id, "ka987654");
        assert_eq!(docs_b[0].jurisdiction, "State:Karnataka");
        assert_eq!(
            docs_b[0].download_url,
            "https://finance.karnataka.gov.in/budget/download.aspx?fileId=ka987654"
        );
        let rec_b = docs_b[0].as_record();
        assert_eq!(rec_b.get("jurisdiction"), Some(&json!("State:Karnataka")));
        assert_eq!(rec_b.get("record_type"), Some(&json!("portal_document")));
    }

    #[test]
    fn portal_fiscal_year_strict_consecutive_and_iso_date_rejection() {
        assert_eq!(
            parse_portal_fiscal_year("Budget 2024-25"),
            Some("2024-25".into())
        );
        assert_eq!(
            parse_portal_fiscal_year("Budget 2024–2025"),
            Some("2024-25".into())
        );
        assert_eq!(parse_portal_fiscal_year("Order 2024-05-15"), None);
        assert_eq!(parse_portal_fiscal_year("Order 2011-12-05"), None);
        assert_eq!(parse_portal_fiscal_year("Span 2024-27"), None);
        assert_eq!(
            parse_portal_fiscal_year("Dated 2024-05-15 for FY 2025-26"),
            Some("2025-26".into())
        );
    }

    #[test]
    fn portal_url_and_doc_id_validation_and_dedup() {
        let cfg = sample_state_a_config();
        assert!(validate_portal_url("https://www.finance.kerala.gov.in/bdgtDcs.jsp", &cfg).is_ok());
        assert!(validate_portal_url("https://evil.example.com/bdgtDcs.jsp", &cfg).is_err());
        assert!(validate_portal_url("http://www.finance.kerala.gov.in/bdgtDcs.jsp", &cfg).is_err());

        assert!(validate_portal_doc_id("abc12345").is_ok());
        assert!(validate_portal_doc_id("short").is_err());
        assert!(validate_portal_doc_id("bad/id/123").is_err());
        assert!(validate_portal_doc_id("bad&id=123").is_err());

        let url = resolve_portal_download_url("abc12345", &cfg, None).expect("resolve");
        assert_eq!(
            url,
            "https://www.finance.kerala.gov.in/includeWeb/fileViewer.jsp?dId=abc12345"
        );

        let dup_html = r#"<table>
            <tr><td onclick="dwldDoc('dup12345')">First Title 2024-25</td><td>01-04-2024</td></tr>
            <tr><td onclick="dwldDoc('dup12345')">Duplicate Row</td><td>02-04-2024</td></tr>
        </table>"#;
        let docs = parse_portal_documents(dup_html, &cfg, None).expect("dedup");
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].title, "First Title 2024-25");
    }

    #[tokio::test]
    async fn portal_fetch_honors_robots_and_tolerates_bogus_charset() {
        let cfg = sample_state_a_config();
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
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    };
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let opts = FetchOptions {
            max_download_bytes: cfg.max_index_bytes,
            timeout: Duration::from_secs(10),
            total_timeout: Some(Duration::from_secs(10)),
            max_redirects: cfg.max_index_redirects,
            require_https: false,
            allow_private: true,
            respect_robots: true,
            min_request_interval: Duration::ZERO,
            max_retries: 0,
            ..Default::default()
        };

        let err_robots = fetch_portal_documents_from_url(
            &format!("http://{addr}/blocked.jsp"),
            &cfg,
            &opts,
            false,
        )
        .await
        .expect_err("robots disallow must fail");
        assert!(matches!(err_robots, ConnectorError::AccessDenied(_)));

        let docs = fetch_portal_documents_from_url(
            &format!("http://{addr}/bdgtDcs.jsp"),
            &cfg,
            &opts,
            false,
        )
        .await
        .expect("bogus charset ok");
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].doc_id, "abc12345");
        assert_eq!(docs[0].fiscal_year.as_deref(), Some("2025-26"));

        let err_ct =
            fetch_portal_documents_from_url(&format!("http://{addr}/pdf.jsp"), &cfg, &opts, false)
                .await
                .expect_err("non-HTML index must fail");
        assert!(matches!(err_ct, ConnectorError::Parse(_)));
    }

    #[test]
    fn query_param_regex_rejects_oversized_or_delimited_ids_and_empty_row_does_not_poison_dedup_f148_f149(
    ) {
        let mut cfg = sample_state_a_config();
        cfg.onclick_fn_name = None;

        // F148: over-64 char, hyphenated, and dotted query param values must NOT prefix-truncate
        let too_long = "A".repeat(65);
        let html_bad_ids = format!(
            r#"<table>
                <tr><td><a href="includeWeb/fileViewer.jsp?dId=doc12345-v2">Hyphenated ID</a></td><td>2025-01-01</td></tr>
                <tr><td><a href="includeWeb/fileViewer.jsp?dId=doc12345.pdf">Dotted ID</a></td><td>2025-01-01</td></tr>
                <tr><td><a href="includeWeb/fileViewer.jsp?dId={too_long}">Oversized ID</a></td><td>2025-01-01</td></tr>
                <tr><td><a href="includeWeb/fileViewer.jsp?dId=valid123#frag">Valid Hash ID</a></td><td>2025-01-01</td></tr>
                <tr><td><a href="includeWeb/fileViewer.jsp?dId=valid456&extra=1">Valid Amp ID</a></td><td>2025-01-01</td></tr>
            </table>"#
        );
        let docs = parse_portal_documents(&html_bad_ids, &cfg, None).expect("parse ok");
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0].doc_id, "valid123");
        assert_eq!(docs[1].doc_id, "valid456");

        // F149: empty-title row or direct <a> under <tr> must NOT insert into seen_ids and suppress later valid row
        let html_empty_first = r#"<table>
            <tr><a href="includeWeb/fileViewer.jsp?dId=abc99999">Direct anchor outside td</a></tr>
            <tr><td></td><td><a href="includeWeb/fileViewer.jsp?dId=abc99999">Link in second cell</a></td></tr>
            <tr><td><a href="includeWeb/fileViewer.jsp?dId=abc99999">Valid Title 2025-26</a></td><td>01-04-2025</td><td>2025-26</td></tr>
        </table>"#;
        let docs2 = parse_portal_documents(html_empty_first, &cfg, None).expect("parse ok");
        assert_eq!(docs2.len(), 1);
        assert_eq!(docs2[0].doc_id, "abc99999");
        assert_eq!(docs2[0].title, "Valid Title 2025-26");
    }
}
