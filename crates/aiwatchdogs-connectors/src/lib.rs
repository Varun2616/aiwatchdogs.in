//! SSRF-safe public dataset connectors, compression-safe archives,
//! PDF/CSV/XLSX/XML/HTML/OCDS parsers, Kerala Finance connector, and pre-cache PII gate.

pub mod decompress;
pub mod formats;
pub mod http;
pub mod kerala;
pub mod loader;
pub mod ocds;

use thiserror::Error;

/// Unified error type for public dataset connectors, HTTP fetching, archive decompression,
/// document parsing, digest verification, and security guardrails.
#[derive(Debug, Error)]
pub enum ConnectorError {
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),

    #[error("SSRF / network policy blocked request: {0}")]
    SsrfBlocked(String),

    #[error("Access denied: {0}")]
    AccessDenied(String),

    #[error("SHA-256 digest mismatch for {source_ref}: expected {expected}, observed {observed}")]
    DigestMismatch {
        source_ref: String,
        expected: String,
        observed: String,
    },

    #[error("Download timed out: {0}")]
    Timeout(String),

    #[error("Size limit exceeded: {0}")]
    SizeLimitExceeded(String),

    #[error("Compression ratio limit exceeded: {0}")]
    CompressionRatioExceeded(String),

    #[error("Too many redirects (limit {0})")]
    TooManyRedirects(usize),

    #[error("Invalid redirect: {0}")]
    InvalidRedirect(String),

    #[error("Unsafe archive member path: {0}")]
    UnsafeArchivePath(String),

    #[error("Unsafe XML DTD/ENTITY rejected: {0}")]
    UnsafeXml(String),

    #[error("Row limit exceeded: {0}")]
    RowLimitExceeded(String),

    #[error("PDF limit exceeded: {0}")]
    PdfLimitExceeded(String),

    #[error("HTTP status {status} from {url}")]
    HttpStatus { url: String, status: u16 },

    #[error("HTTP error: {0}")]
    Http(String),

    #[error("Parse error: {0}")]
    Parse(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub use decompress::{
    decompress_gzip_bounded, read_zip_member_bounded, select_archive_member,
    validate_archive_member_path, DecompressionBudget, DEFAULT_MAX_COMPRESSION_RATIO,
    DEFAULT_MAX_DECOMPRESSED_BYTES, DEFAULT_MAX_ZIP_MEMBERS,
};
pub use formats::{
    check_xml_safe, extract_html_visible_text, extract_pdf_pages_pure_rust,
    extract_pdf_pages_with_fallback, infer_format, is_access_denied_block_page, parse_csv_bytes,
    parse_html_bytes, parse_json_bytes, parse_jsonl_bytes, parse_xlsx_bytes,
    resolve_xlsx_rel_target, PdfPage, DEFAULT_MAX_PARSE_ROWS, DEFAULT_MAX_PDF_CHARS,
    DEFAULT_MAX_PDF_PAGES, DEFAULT_MAX_SHARED_STRINGS,
};
pub use http::{
    check_robots_permission, fetch_url, fetch_url_with_validator, polite_wait,
    resolve_and_validate_url, FetchOptions, FetchedBytes, RobotsRules,
    DEFAULT_MAX_DOWNLOAD_BYTES, DEFAULT_MAX_REDIRECTS, DEFAULT_POLITE_INTERVAL_SECS,
    DEFAULT_TIMEOUT_SECS, MAX_ROBOTS_BYTES, USER_AGENT,
};
pub use kerala::{
    fetch_kerala_budget_documents, fetch_kerala_budget_documents_from_url,
    load_kerala_budget_document, parse_kerala_budget_documents, parse_kerala_fiscal_year,
    resolve_kerala_budget_download_url, validate_kerala_doc_id, validate_kerala_finance_url,
    KeralaBudgetDocument, KERALA_BUDGET_JURISDICTION, KERALA_BUDGET_LANDING_URL,
    KERALA_BUDGET_PUBLISHER, KERALA_BUDGET_VIEWER_PATH, KERALA_FINANCE_HOSTS, MAX_INDEX_BYTES,
};
pub use loader::{
    load_dataset, load_dataset_from_bytes, normalize_company_name, LoadDatasetOptions,
    DEFAULT_CACHE_TTL_SECONDS,
};
pub use ocds::{
    flatten_ocds_release, infer_ocds_jurisdiction, is_ocds_flat_row, looks_like_ocds_release,
    normalize_ocds_flat_row,
};
