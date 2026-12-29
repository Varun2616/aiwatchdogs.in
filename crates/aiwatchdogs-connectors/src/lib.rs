//! SSRF-safe public dataset connectors, compression-safe archives,
//! PDF/CSV/XLSX/XML/HTML/OCDS parsers, data-driven portal index connector, and pre-cache PII gate.

pub mod decompress;
pub mod formats;
pub mod http;
pub mod loader;
pub mod ocds;
pub mod portal_index;

use std::sync::OnceLock;

use aiwatchdogs_core::safety::compute_sha256;
use thiserror::Error;

/// Deterministic SHA-256 fingerprint covering all connector parsers, HTTP/SSRF/robots fetching,
/// archive decompression, OCDS normalization, portal indexing, and dataset loading.
pub fn source_fingerprint() -> &'static str {
    static FP: OnceLock<String> = OnceLock::new();
    FP.get_or_init(|| {
        let mut buf = Vec::new();
        for (path, src) in [
            ("decompress.rs", include_str!("decompress.rs")),
            ("formats.rs", include_str!("formats.rs")),
            ("http.rs", include_str!("http.rs")),
            ("lib.rs", include_str!("lib.rs")),
            ("loader.rs", include_str!("loader.rs")),
            ("ocds.rs", include_str!("ocds.rs")),
            ("portal_index.rs", include_str!("portal_index.rs")),
        ] {
            buf.extend_from_slice(path.as_bytes());
            buf.push(0);
            buf.extend_from_slice(src.as_bytes());
            buf.push(0);
        }
        compute_sha256(&buf)
    })
    .as_str()
}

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
    audit_pdf_for_scan_render, check_xml_safe, extract_html_visible_text,
    extract_pdf_pages_pure_rust, extract_pdf_pages_with_fallback, infer_format,
    is_access_denied_block_page, parse_csv_bytes, parse_html_bytes, parse_json_bytes,
    parse_jsonl_bytes, parse_xlsx_bytes, resolve_xlsx_rel_target, PdfPage, DEFAULT_MAX_PARSE_ROWS,
    DEFAULT_MAX_PDF_CHARS, DEFAULT_MAX_PDF_PAGES, DEFAULT_MAX_SHARED_STRINGS,
};
pub use http::{
    check_robots_permission, fetch_url, fetch_url_with_validator, polite_wait,
    resolve_and_validate_url, FetchOptions, FetchedBytes, RobotsRules, DEFAULT_MAX_DOWNLOAD_BYTES,
    DEFAULT_MAX_REDIRECTS, DEFAULT_POLITE_INTERVAL_SECS, DEFAULT_TIMEOUT_SECS, MAX_ROBOTS_BYTES,
    USER_AGENT,
};
pub use loader::{
    load_dataset, load_dataset_from_bytes, load_dataset_from_staged_bytes, normalize_company_name,
    read_pinned_cached_artifact, read_pinned_cached_artifact_bytes, LoadDatasetOptions,
    PinnedCachedArtifact, DEFAULT_CACHE_TTL_SECONDS,
};
pub use ocds::{
    flatten_ocds_release, infer_ocds_jurisdiction, is_ocds_flat_row, looks_like_ocds_release,
    normalize_ocds_flat_row,
};
pub use portal_index::{
    default_portal_polite_interval, fetch_portal_documents, fetch_portal_documents_from_url,
    load_portal_document, parse_portal_documents, parse_portal_fiscal_year,
    resolve_portal_download_url, validate_portal_doc_id, validate_portal_url, PortalDocument,
    PortalIndexConfig, DEFAULT_MAX_INDEX_BYTES, DEFAULT_MAX_INDEX_REDIRECTS,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_fingerprint_is_64_char_hex_and_deterministic() {
        let fp1 = source_fingerprint();
        let fp2 = source_fingerprint();
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 64);
        assert!(fp1.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn source_fingerprint_includes_lib_rs_vb_i18() {
        let mut without_lib = Vec::new();
        for (path, src) in [
            ("decompress.rs", include_str!("decompress.rs")),
            ("formats.rs", include_str!("formats.rs")),
            ("http.rs", include_str!("http.rs")),
            ("loader.rs", include_str!("loader.rs")),
            ("ocds.rs", include_str!("ocds.rs")),
            ("portal_index.rs", include_str!("portal_index.rs")),
        ] {
            without_lib.extend_from_slice(path.as_bytes());
            without_lib.push(0);
            without_lib.extend_from_slice(src.as_bytes());
            without_lib.push(0);
        }
        assert_ne!(
            source_fingerprint(),
            compute_sha256(&without_lib),
            "source_fingerprint must include lib.rs"
        );
    }
}
