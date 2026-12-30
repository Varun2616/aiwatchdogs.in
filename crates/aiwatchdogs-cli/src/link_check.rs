//! `check-links`: test whether the document links printed on one official page open.
//!
//! A link counts as `not_found` only when the server answers HTTP 404 or 410 twice, on two
//! separate passes. Refusals (robots.txt, login, CAPTCHA), timeouts, server errors and links
//! outside approved official domains are reported as unchecked, never as broken.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;

use aiwatchdogs_connectors::http::{fetch_url_with_validator, FetchOptions};
use aiwatchdogs_connectors::{extract_html_visible_text, ConnectorError};
use aiwatchdogs_core::safety::{compute_sha256, scrub_pii};
use aiwatchdogs_engines::swarm_verifier::is_official_public_record_url;
use scraper::{Html, Selector};
use serde_json::{json, Value};
use url::Url;

pub const DEFAULT_MAX_LINKS: usize = 25;
pub const MAX_LINKS: usize = 100;
/// Enough to see what a response is without downloading whole documents.
const LINK_PROBE_BYTES: usize = 1024 * 1024;
const MAX_LABEL_CHARS: usize = 160;
const DOCUMENT_EXTENSIONS: &[&str] = &[
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".odt", ".ods", ".rtf", ".zip",
];

pub struct LinkCheckOptions {
    pub allowed_domains: BTreeSet<String>,
    pub max_links: usize,
    /// Pause before the second pass over links that were not found.
    pub recheck_delay: Duration,
    pub fetch: FetchOptions,
}

impl LinkCheckOptions {
    pub fn new(allowed_domains: BTreeSet<String>, max_links: usize) -> Self {
        Self {
            allowed_domains,
            max_links: max_links.clamp(1, MAX_LINKS),
            recheck_delay: Duration::from_secs(10),
            fetch: FetchOptions {
                timeout: Duration::from_secs(30),
                max_retries: 1,
                ..FetchOptions::default()
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentLink {
    pub label: String,
    pub url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkResult {
    Opens,
    OpensAsWebPage,
    NotFound(u16),
    CouldNotCheck(&'static str),
}

fn ends_with_document_extension(value: &str) -> bool {
    let low = value.trim_end_matches('/').to_ascii_lowercase();
    DOCUMENT_EXTENSIONS.iter().any(|ext| low.ends_with(ext))
}

fn is_document_url(url: &Url) -> bool {
    ends_with_document_extension(url.path())
        || url
            .query_pairs()
            .any(|(_, value)| ends_with_document_extension(&value))
}

/// Document links in page order, resolved against the page (or its `<base>`), without repeats.
pub fn document_links(html: &str, page_url: &Url) -> Vec<DocumentLink> {
    let document = Html::parse_document(html);
    let (Ok(anchor), Ok(base)) = (Selector::parse("a[href]"), Selector::parse("base[href]")) else {
        return Vec::new();
    };
    let base_url = document
        .select(&base)
        .next()
        .and_then(|el| el.value().attr("href"))
        .and_then(|href| page_url.join(href.trim()).ok())
        .unwrap_or_else(|| page_url.clone());

    let mut seen = HashSet::new();
    let mut links = Vec::new();
    for el in document.select(&anchor) {
        let href = el.value().attr("href").unwrap_or("").trim();
        if href.is_empty() || href.starts_with('#') {
            continue;
        }
        let Ok(mut url) = base_url.join(href) else {
            continue;
        };
        url.set_fragment(None);
        if !matches!(url.scheme(), "http" | "https") || !is_document_url(&url) {
            continue;
        }
        if !seen.insert(url.to_string()) {
            continue;
        }
        let text = el.text().collect::<Vec<_>>().join(" ");
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let label = if text.is_empty() {
            el.value()
                .attr("title")
                .or_else(|| el.value().attr("aria-label"))
                .unwrap_or("")
                .trim()
                .to_string()
        } else {
            text
        };
        links.push(DocumentLink {
            label: scrub_pii(&label).chars().take(MAX_LABEL_CHARS).collect(),
            url: url.to_string(),
        });
    }
    links
}

fn validate(url: &str, allowed: &BTreeSet<String>) -> Result<(), ConnectorError> {
    if is_official_public_record_url(url, allowed) {
        Ok(())
    } else {
        Err(ConnectorError::SsrfBlocked(format!(
            "{url} is not an approved official public-record HTTPS URL"
        )))
    }
}

async fn test_link<F>(url: &str, fetch: &FetchOptions, validator: &F) -> LinkResult
where
    F: Fn(&str) -> Result<(), ConnectorError>,
{
    match fetch_url_with_validator(url, fetch, validator).await {
        Ok(fetched) => {
            let is_html = fetched.content_type.to_ascii_lowercase().contains("html");
            if is_html {
                LinkResult::OpensAsWebPage
            } else {
                LinkResult::Opens
            }
        }
        // The size cap applies only after the server has started sending the document.
        Err(ConnectorError::SizeLimitExceeded(_)) => LinkResult::Opens,
        Err(ConnectorError::HttpStatus { url: at, status })
            if matches!(status, 404 | 410) && !at.ends_with("/robots.txt") =>
        {
            LinkResult::NotFound(status)
        }
        Err(ConnectorError::HttpStatus { .. }) => LinkResult::CouldNotCheck("server_error"),
        Err(ConnectorError::AccessDenied(_)) => LinkResult::CouldNotCheck("access_restricted"),
        Err(ConnectorError::SsrfBlocked(_) | ConnectorError::InvalidUrl(_)) => {
            LinkResult::CouldNotCheck("outside_approved_https_sites")
        }
        Err(ConnectorError::Timeout(_)) => LinkResult::CouldNotCheck("timed_out"),
        Err(_) => LinkResult::CouldNotCheck("connection_problem"),
    }
}

/// Test the document links on `page_url` against approved official domains.
pub async fn check_links(page_url: &str, opts: &LinkCheckOptions) -> Result<Value, ConnectorError> {
    check_links_with(page_url, opts, |url| validate(url, &opts.allowed_domains)).await
}

async fn check_links_with<F>(
    page_url: &str,
    opts: &LinkCheckOptions,
    validator: F,
) -> Result<Value, ConnectorError>
where
    F: Fn(&str) -> Result<(), ConnectorError>,
{
    let page = fetch_url_with_validator(page_url, &opts.fetch, &validator).await?;
    if !page.content_type.to_ascii_lowercase().contains("html") {
        return Err(ConnectorError::Parse(format!(
            "{page_url} is not a web page; give the page that lists the documents"
        )));
    }
    let final_url =
        Url::parse(&page.final_url).map_err(|e| ConnectorError::InvalidUrl(e.to_string()))?;
    let html = String::from_utf8_lossy(&page.bytes);
    let links = document_links(&html, &final_url);

    let mut probe = opts.fetch.clone();
    probe.max_download_bytes = LINK_PROBE_BYTES;
    let mut results = Vec::new();
    for link in links.iter().take(opts.max_links) {
        results.push(test_link(&link.url, &probe, &validator).await);
    }

    if results.iter().any(|r| matches!(r, LinkResult::NotFound(_))) {
        tokio::time::sleep(opts.recheck_delay).await;
        for (link, result) in links.iter().zip(results.iter_mut()) {
            if matches!(result, LinkResult::NotFound(_)) {
                let second = test_link(&link.url, &probe, &validator).await;
                if !matches!(second, LinkResult::NotFound(_)) {
                    *result = LinkResult::CouldNotCheck("answers_differed");
                }
            }
        }
    }

    let mut counts: BTreeMap<&str, usize> = BTreeMap::from([
        ("opens", 0),
        ("opens_as_web_page", 0),
        ("not_found", 0),
        ("could_not_check", 0),
    ]);
    let rows: Vec<Value> = links
        .iter()
        .zip(&results)
        .map(|(link, result)| {
            let (name, status, reason) = match *result {
                LinkResult::Opens => ("opens", None, None),
                LinkResult::OpensAsWebPage => ("opens_as_web_page", None, None),
                LinkResult::NotFound(code) => ("not_found", Some(code), None),
                LinkResult::CouldNotCheck(why) => ("could_not_check", None, Some(why)),
            };
            *counts.entry(name).or_default() += 1;
            json!({
                "label": link.label,
                "url": link.url,
                "result": name,
                "http_status": status,
                "reason": reason,
            })
        })
        .collect();

    let note = if links.is_empty() {
        if extract_html_visible_text(&page.bytes, 400).chars().count() < 200 {
            "No document links found. The page shows little text without JavaScript, so its links may not be visible to this check."
        } else {
            "No document links found on this page."
        }
    } else {
        "Only `not_found` (HTTP 404 or 410 on two passes) supports saying that a link does not open. `opens_as_web_page` means a web page came back where a document was linked: open it and read it. `could_not_check` says nothing about the link."
    };
    Ok(json!({
        "page_url": page.final_url,
        "page_sha256": compute_sha256(&page.bytes),
        "checked_at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "document_links_found": links.len(),
        "links_tested": rows.len(),
        "counts": counts,
        "links": rows,
        "note": note,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::{header, StatusCode, Uri};
    use axum::response::{IntoResponse, Response};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn document_links_resolve_once_in_page_order_and_skip_other_links() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let page = Url::parse("https://dept.gov.in/rules/list.html").unwrap();
        let html = r##"
            <a href="a.pdf">Rule  <b>A</b></a>
            <a href="/files/B.PDF#page=2" title="Rule B"></a>
            <a href="a.pdf">again</a>
            <a href="/download?file=c.docx">Rule C</a>
            <a href="about.html">About</a><a href="#top">Top</a>
            <a href="mailto:x@dept.gov.in">Mail</a>"##;
        let links = document_links(html, &page);
        let got: Vec<_> = links
            .iter()
            .map(|l| (l.label.as_str(), l.url.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("Rule A", "https://dept.gov.in/rules/a.pdf"),
                ("Rule B", "https://dept.gov.in/files/B.PDF"),
                ("Rule C", "https://dept.gov.in/download?file=c.docx"),
            ]
        );
        let based = r#"<base href="/docs/"><a href="a.pdf">A</a>"#;
        assert_eq!(
            document_links(based, &page)[0].url,
            "https://dept.gov.in/docs/a.pdf"
        );
    }

    #[tokio::test]
    async fn unapproved_pages_are_refused_before_any_request() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        let opts = LinkCheckOptions::new(BTreeSet::new(), 5);
        for url in ["https://example.com/list", "http://dept.gov.in/list"] {
            assert!(matches!(
                check_links(url, &opts).await,
                Err(ConnectorError::SsrfBlocked(_))
            ));
        }
    }

    async fn serve(State(flaky): State<Arc<AtomicUsize>>, uri: Uri) -> Response {
        let pdf = [(header::CONTENT_TYPE, "application/pdf")];
        let html = [(header::CONTENT_TYPE, "text/html; charset=utf-8")];
        match uri.path() {
            "/list" => (
                html,
                r#"<main>Rules and circulars</main>
                <a href="/ok.pdf">Opens</a><a href="/gone.pdf">Gone</a>
                <a href="/moved.pdf">Moved</a><a href="/soft.pdf">Soft</a>
                <a href="/login.pdf">Login</a><a href="/flaky.pdf">Flaky</a>
                <a href="/big.pdf">Big</a><a href="/private/x.pdf">Robots</a>
                <a href="/error.pdf">Error</a><a href="https://other.example/x.pdf">Other</a>
                <a href="/untested.pdf">Beyond the limit</a>"#,
            )
                .into_response(),
            "/robots.txt" => (
                [(header::CONTENT_TYPE, "text/plain")],
                "User-agent: *\nDisallow: /private/\n",
            )
                .into_response(),
            "/ok.pdf" => (pdf, "%PDF-1.4 small").into_response(),
            "/big.pdf" => (pdf, vec![b'x'; LINK_PROBE_BYTES + 1]).into_response(),
            "/moved.pdf" => (StatusCode::FOUND, [(header::LOCATION, "/gone.pdf")]).into_response(),
            "/soft.pdf" => (html, "<p>Page under maintenance</p>").into_response(),
            "/login.pdf" => StatusCode::FORBIDDEN.into_response(),
            "/error.pdf" => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            "/flaky.pdf" if flaky.fetch_add(1, Ordering::SeqCst) > 0 => {
                (pdf, "%PDF-1.4 back").into_response()
            }
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    }

    #[tokio::test]
    async fn only_links_not_found_twice_are_reported_as_not_found() {
        let _env = crate::test_env::EnvGuard::read_async().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .fallback(serve)
            .with_state(Arc::new(AtomicUsize::new(0)));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        let mut opts = LinkCheckOptions::new(BTreeSet::new(), 10);
        opts.recheck_delay = Duration::ZERO;
        opts.fetch.require_https = false;
        opts.fetch.allow_private = true;
        opts.fetch.min_request_interval = Duration::ZERO;
        opts.fetch.max_retries = 0;
        let prefix = format!("http://{addr}/");
        let report = check_links_with(&format!("{prefix}list"), &opts, |url| {
            if url.starts_with(&prefix) {
                Ok(())
            } else {
                Err(ConnectorError::SsrfBlocked(url.into()))
            }
        })
        .await
        .unwrap();
        server.abort();

        assert_eq!(report["document_links_found"], 11);
        assert_eq!(report["links_tested"], 10);
        let got: Vec<_> = report["links"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| {
                (
                    l["label"].as_str().unwrap(),
                    l["result"].as_str().unwrap(),
                    l["reason"].as_str().unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("Opens", "opens", ""),
                ("Gone", "not_found", ""),
                ("Moved", "not_found", ""),
                ("Soft", "opens_as_web_page", ""),
                ("Login", "could_not_check", "access_restricted"),
                ("Flaky", "could_not_check", "answers_differed"),
                ("Big", "opens", ""),
                ("Robots", "could_not_check", "access_restricted"),
                ("Error", "could_not_check", "server_error"),
                ("Other", "could_not_check", "outside_approved_https_sites"),
            ]
        );
        assert_eq!(report["links"][1]["http_status"], 404);
        assert_eq!(report["counts"]["not_found"], 2);
    }
}
